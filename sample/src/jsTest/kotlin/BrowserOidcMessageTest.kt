import kotlin.js.json
import kotlin.test.Test
import kotlin.test.assertNull

class BrowserOidcMessageTest {
    @Test
    fun domPayloadParsingRejectsWrongTypesAndFractionalVersions() {
        val source = Any()
        val wrongTypes =
            browserOidcMessage(
                BROWSER_SAMPLE_ORIGIN,
                source,
                json("type" to 7, "version" to "1", "callbackUrl" to 42),
            )
        val fractional =
            browserOidcMessage(
                BROWSER_SAMPLE_ORIGIN,
                source,
                json(
                    "type" to "siere-oidc-callback",
                    "version" to 1.5,
                    "callbackUrl" to "$BROWSER_OIDC_REDIRECT_URI?code=code&state=state",
                ),
            )

        assertNull(wrongTypes.type)
        assertNull(wrongTypes.version)
        assertNull(wrongTypes.callbackUrl)
        assertNull(fractional.version)
        assertNull(validatedCallbackUrl(fractional, source))
    }
}
