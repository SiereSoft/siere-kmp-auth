@file:Suppress("UnsafeCastFromDynamic")

import kotlinx.browser.window
import org.w3c.dom.MessageEvent
import org.w3c.dom.events.Event
import org.w3c.dom.events.EventListener

internal const val BROWSER_SAMPLE_ORIGIN = "http://127.0.0.1:8081"
internal const val BROWSER_OIDC_REDIRECT_URI = "$BROWSER_SAMPLE_ORIGIN/oidc-callback.html"
internal const val BROWSER_OIDC_CLIENT_ID = "siere-js-oidc"

internal fun browserOidcMessage(
    message: MessageEvent,
    popup: BrowserOidcPopup,
): BrowserOidcMessage = browserOidcMessage(message.origin, popup, message.data)

internal fun browserOidcMessage(
    origin: String,
    source: Any?,
    data: Any?,
): BrowserOidcMessage {
    val payload = data?.asDynamic()
    val payloadType: Any? = payload?.type
    val payloadVersion: Any? = payload?.version
    val payloadCallbackUrl: Any? = payload?.callbackUrl
    val numericVersion = (payloadVersion as? Number)?.toDouble()
    val exactVersion =
        numericVersion
            ?.takeIf { it.isFinite() && it % 1.0 == 0.0 }
            ?.toInt()
    return BrowserOidcMessage(
        origin = origin,
        source = source,
        type = payloadType as? String,
        version = exactVersion,
        callbackUrl = payloadCallbackUrl as? String,
    )
}

internal fun browserListener(callback: (Event) -> Unit): EventListener = EventListener { callback(it) }

internal fun browserInterval(
    block: () -> Unit,
    millis: Int,
): Int = window.setInterval(block, millis)
