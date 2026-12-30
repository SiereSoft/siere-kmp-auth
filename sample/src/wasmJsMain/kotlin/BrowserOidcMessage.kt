@file:OptIn(kotlin.js.ExperimentalWasmJsInterop::class)
@file:Suppress("UnusedParameter") // Parameters referenced inside js() expressions.

import kotlinx.browser.window
import org.w3c.dom.MessageEvent
import org.w3c.dom.events.Event
import org.w3c.dom.events.EventListener

internal const val BROWSER_SAMPLE_ORIGIN = "http://127.0.0.1:8082"
internal const val BROWSER_OIDC_REDIRECT_URI = "$BROWSER_SAMPLE_ORIGIN/oidc-callback.html"
internal const val BROWSER_OIDC_CLIENT_ID = "siere-wasm-oidc"

// Check JavaScript types before conversion. In particular, 1.5 must never become version 1.
private fun messageType(data: JsAny?): String? = js("data && typeof data.type === 'string' ? data.type : null")

private fun isVersionOne(data: JsAny?): Boolean = js("data != null && data.version === 1")

private fun callbackUrl(m: JsAny?): String? = js("m && typeof m.callbackUrl === 'string' ? m.callbackUrl : null")

internal fun browserOidcMessage(
    message: MessageEvent,
    popup: BrowserOidcPopup,
): BrowserOidcMessage = browserOidcMessage(message.origin, popup, message.data)

internal fun browserOidcMessage(
    origin: String,
    source: Any?,
    data: JsAny?,
): BrowserOidcMessage =
    BrowserOidcMessage(
        origin = origin,
        source = source,
        type = messageType(data),
        version = if (isVersionOne(data)) 1 else null,
        callbackUrl = callbackUrl(data),
    )

// Keep the same JS object for addEventListener and removeEventListener.
internal fun browserListener(callback: (Event) -> Unit): EventListener = js("({ handleEvent: callback })")

internal fun browserInterval(
    block: () -> Unit,
    millis: Int,
): Int =
    window.setInterval({
        block()
        null
    }, millis)
