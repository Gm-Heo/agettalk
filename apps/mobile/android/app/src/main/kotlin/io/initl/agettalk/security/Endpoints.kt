package io.initl.agettalk.security

import java.net.URI
import java.net.URISyntaxException
import okhttp3.HttpUrl

/** Strict endpoint parsing: TLS schemes only, explicit port, no userinfo/query/fragment. */
object Endpoints {
    private const val MAX_LENGTH = 512
    private val SIMPLE_PATH = Regex("(/[A-Za-z0-9._~-]+)+/?")

    /** `https://host:port` without a path. */
    fun pairing(text: String): HttpUrl = parse(text, "https", allowPath = false)

    /** `wss://host:port[/path]`, returned as the equivalent `https` URL that OkHttp uses. */
    fun service(text: String): HttpUrl = parse(text, "wss", allowPath = true)

    private fun parse(text: String, scheme: String, allowPath: Boolean): HttpUrl {
        if (text.length > MAX_LENGTH || text.any { it.code !in 0x21..0x7e }) invalid()
        val uri = try {
            URI(text)
        } catch (_: URISyntaxException) {
            invalid()
        }
        val path = uri.rawPath.orEmpty()
        val pathOk = path.isEmpty() || path == "/" ||
            (
                allowPath && SIMPLE_PATH.matches(path) &&
                    path.split('/').none { it == "." || it == ".." }
                )
        val host = uri.host.orEmpty()
        if (uri.scheme != scheme || host.isEmpty() || uri.port !in 1..65535 ||
            uri.rawUserInfo != null || uri.rawQuery != null || uri.rawFragment != null || !pathOk
        ) {
            invalid()
        }
        return try {
            HttpUrl.Builder()
                .scheme("https")
                .host(host.removeSurrounding("[", "]"))
                .port(uri.port)
                .encodedPath(path.ifEmpty { "/" })
                .build()
        } catch (_: IllegalArgumentException) {
            invalid()
        }
    }

    private fun invalid(): Nothing = fail(ErrorCodes.INVALID_ARGUMENT)
}
