package dev.siere.auth.firebase

import android.app.Application
import com.google.firebase.FirebasePlatform
import com.sun.net.httpserver.HttpServer
import dev.gitlive.firebase.Firebase
import dev.gitlive.firebase.FirebaseOptions
import dev.gitlive.firebase.auth.auth
import dev.gitlive.firebase.initialize
import dev.siere.auth.AuthSession
import dev.siere.auth.AuthUser
import dev.siere.auth.DefaultDispatcherProvider
import dev.siere.auth.SiereAuth
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.io.File
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.util.Base64
import java.util.concurrent.LinkedBlockingQueue
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

class JvmGoogleIntegrationTest {
    @Test
    fun googleSignInCreatesAFirebaseSession() =
        withFirebase(authResponse("google-firebase-token", "google.com")) {
            val user = assertIs<AuthUser>(auth.signInWithGoogle().getOrNull())
            assertEquals("google-link-user", user.uid)
            assertEquals(setOf("google.com"), user.providerIds.toSet())
            assertEquals(user.uid, Firebase.auth.currentUser?.uid)
            assertEquals(1, oauthClient.authorizationCount)
            assertGoogleRequest(requests.remove())
            assertTrue(requests.isEmpty())
        }

    @Test
    fun anonymousUserLinksGoogleThroughSiereAuth() =
        withFirebase(
            authResponse("anonymous-firebase-token", "anonymous"),
            authResponse("linked-firebase-token", "google.com"),
        ) {
            val anonymous = assertIs<AuthUser>(auth.signInAnonymously().getOrNull())
            assertTrue(anonymous.isAnonymous)

            val linked = assertIs<AuthUser>(auth.linkWithGoogle().getOrNull())
            assertEquals("google-link-user", linked.uid)
            assertEquals(anonymous.uid, linked.uid)
            assertEquals(setOf("anonymous", "google.com"), linked.providerIds.toSet())
            assertEquals(1, oauthClient.authorizationCount)
            assertTrue(requests.remove().first.endsWith("accounts:signUp"))
            val linkRequest = requests.remove()
            assertGoogleRequest(linkRequest)
            assertTrue(linkRequest.second.contains("anonymous-firebase-token"))
        }

    @Test
    fun sessionFromSiereBridgeRefreshesOnceAndPreservesLinkedAccount() =
        withFirebase(
            refreshResponse("rotated-token"),
            refreshResponse("next-token"),
            storedSession = legacySession(),
        ) {
            assertEquals("google-link-user", Firebase.auth.currentUser?.uid)
            val session = assertIs<AuthSession>(auth.currentSession().getOrNull())
            assertEquals("google-link-user", session.user.uid)
            assertEquals(setOf("google.com"), session.user.providerIds.toSet())
            val refresh = requests.remove()
            assertTrue(refresh.first.endsWith("/v1/token"))
            assertTrue(refresh.second.contains("legacy-refresh-token"))
            assertTrue(platform.retrieve(SESSION_KEY).orEmpty().contains("rotated-token"))

            assertEquals(session.accessToken, auth.currentSession().getOrNull()?.accessToken)
            assertTrue(requests.isEmpty())
            assertTrue(auth.currentSession(forceRefresh = true).isSuccess)
            assertTrue(requests.remove().second.contains("rotated-token"))
            assertTrue(auth.signOut().isSuccess)
            assertNull(platform.retrieve(SESSION_KEY))
        }

    // The Siere bridge stored the user without tokenIssuedAt, even for a fresh token.
    private fun legacySession(): String =
        """
        {
          "isAnonymous": false, "uid": "google-link-user", "idToken": "legacy-id-token",
          "refreshToken": "legacy-refresh-token", "expiresIn": 3600, "createdAt": ${System.currentTimeMillis()},
          "email": "linked@example.com", "photoUrl": null, "displayName": "Test User",
          "isEmailVerified": true, "providerIds": ["google.com"]
        }
        """.trimIndent()

    private fun refreshResponse(refreshToken: String): String {
        val claims = """{"aud":"local-test-project","sub":"google-link-user"}"""
        val payload = Base64.getUrlEncoder().withoutPadding().encodeToString(claims.toByteArray())
        return """
            {
              "user_id": "google-link-user", "id_token": "header.$payload.signature",
              "refresh_token": "$refreshToken", "expires_in": "3600"
            }
            """.trimIndent()
    }

    private fun assertGoogleRequest(request: Pair<String, String>) {
        assertTrue(request.first.endsWith("accounts:signInWithIdp"))
        assertTrue(request.second.contains("providerId=google.com"))
        assertTrue(request.second.contains("google-id-token"))
        assertTrue(request.second.contains("google-access-token"))
    }

    private class Fixture {
        val requests = LinkedBlockingQueue<Pair<String, String>>()
        val platform = InMemoryFirebasePlatform()
        val oauthClient = RecordingGoogleOAuthClient()
        val auth: SiereAuth by lazy {
            SiereAuth(
                JvmFirebaseAuthProvider(
                    oauthClient = oauthClient,
                    authBroker = null,
                    dispatcherProvider = DefaultDispatcherProvider(),
                ),
            )
        }
    }

    private fun withFirebase(
        vararg responses: String,
        storedSession: String? = null,
        test: suspend Fixture.() -> Unit,
    ) = runBlocking {
        val fixture = Fixture()
        storedSession?.let { fixture.platform.store(SESSION_KEY, it) }
        FirebasePlatform.initializeFirebasePlatform(fixture.platform)
        val app =
            Firebase.initialize(
                Application(),
                FirebaseOptions(
                    applicationId = "1:123456789:jvm:google-link-test",
                    apiKey = "local-test-key",
                    projectId = "local-test-project",
                ),
            )
        val server = authServer(fixture.requests, LinkedBlockingQueue(responses.toList()))
        try {
            Firebase.auth.useEmulator("127.0.0.1", server.address.port)
            withTimeout(15.seconds) { fixture.test() }
        } finally {
            fixture.auth.signOut()
            fixture.auth.close()
            app.delete()
            server.stop(0)
        }
        assertTrue(fixture.oauthClient.closed)
    }

    private fun authServer(
        requests: LinkedBlockingQueue<Pair<String, String>>,
        responses: LinkedBlockingQueue<String>,
    ): HttpServer =
        HttpServer
            .create(InetSocketAddress("127.0.0.1", 0), 0)
            .apply {
                createContext("/") { exchange ->
                    val requestBody = exchange.requestBody.bufferedReader().use { it.readText() }
                    requests.add(exchange.requestURI.path to requestBody)
                    val response = responses.poll()
                    val bytes = response.orEmpty().toByteArray()
                    exchange.responseHeaders.set("Content-Type", "application/json")
                    val status =
                        if (response == null) HttpURLConnection.HTTP_INTERNAL_ERROR else HttpURLConnection.HTTP_OK
                    exchange.sendResponseHeaders(status, bytes.size.toLong())
                    exchange.responseBody.use { it.write(bytes) }
                }
                start()
            }

    private fun authResponse(
        idToken: String,
        providerId: String,
    ): String =
        """
        {
          "localId": "google-link-user",
          "idToken": "$idToken",
          "refreshToken": "refresh-token",
          "expiresIn": "3600",
          "email": "linked@example.com",
          "emailVerified": true,
          "providerId": "$providerId"
        }
        """.trimIndent()

    private class RecordingGoogleOAuthClient : JvmGoogleOAuthClient {
        var authorizationCount = 0
        var closed = false

        override suspend fun authorize(): JvmGoogleTokens {
            authorizationCount += 1
            return JvmGoogleTokens("google-id-token", "google-access-token")
        }

        override fun close() {
            closed = true
        }
    }

    private class InMemoryFirebasePlatform : FirebasePlatform() {
        private val values = mutableMapOf<String, String>()

        override val mainDispatcher = Dispatchers.Default

        override fun store(
            key: String,
            value: String,
        ) {
            values[key] = value
        }

        override fun retrieve(key: String): String? = values[key]

        override fun clear(key: String) {
            values.remove(key)
        }

        override fun log(msg: String): Unit = Unit

        override fun getDatabasePath(name: String): File = File("./build/$name")
    }

    private companion object {
        const val SESSION_KEY = "com.google.firebase.auth.FIREBASE_USER"
    }
}
