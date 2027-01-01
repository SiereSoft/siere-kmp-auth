@file:OptIn(kotlin.js.ExperimentalWasmJsInterop::class)
@file:Suppress("UnusedParameter") // Parameters referenced inside js() expressions.

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

private fun payload(
    version: Double,
    url: String,
): JsAny = js("({type: 'siere-oidc-callback', version: version, callbackUrl: url})")

private fun stringVersion(url: String): JsAny = js("({type: 'siere-oidc-callback', version: '1', callbackUrl: url})")

private fun wrongTypes(): JsAny = js("({type: 7, version: '1', callbackUrl: 42})")

private const val FRACTIONAL_VERSION = 1.5

class BrowserOidcMessageTest {
    @Test
    fun acceptsOnlyTypedMessagesAndExactVersions() {
        val popup = Any()
        val callback = "$BROWSER_OIDC_REDIRECT_URI?code=code&state=state"

        fun validate(data: JsAny?) = validatedCallbackUrl(browserOidcMessage(BROWSER_SAMPLE_ORIGIN, popup, data), popup)

        assertEquals(callback, validate(payload(1.0, callback)))
        assertNull(validate(payload(FRACTIONAL_VERSION, callback)))
        assertNull(validate(stringVersion(callback)))
        assertNull(validate(wrongTypes()))
        assertNull(validate(null))
    }
}
