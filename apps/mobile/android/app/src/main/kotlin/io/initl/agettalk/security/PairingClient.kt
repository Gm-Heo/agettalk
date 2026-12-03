package io.initl.agettalk.security

import java.io.IOException
import okhttp3.MediaType
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.RequestBody
import okio.BufferedSink

class PairingReply(val status: Int, val body: ByteArray, val serverSpki: ByteArray)

/**
 * The pairing calls (PROTOCOL.md §2). Paths are fixed here, so the caller cannot steer the token
 * elsewhere. The token is only in the CSR body or the reveal/status header, and OkHttp writes
 * neither until both checks in [PinnedServerIdentity] have passed.
 */
object PairingClient {
    const val MAX_BODY_BYTES = 16 * 1024
    private const val TOKEN_HEADER = "X-Agettalk-Pairing-Token"
    private val TOKEN = Regex("[A-Za-z0-9_-]{43}")
    private val UUID = Regex("[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
    private val JSON = "application/json".toMediaType()

    /**
     * The pinned server's SPKI, from a full handshake without any HTTP. The commitment in the CSR
     * request covers the SPKI itself, but the QR code only has its hash.
     */
    fun serverKey(endpoint: String, pin: SpkiPin): ByteArray {
        val request = Request.Builder().url(Endpoints.pairing(endpoint)).build()
        PinnedTransport(pin).use { transport ->
            // Network interceptors run after both pin checks and before the request is written.
            val client = transport.client.newBuilder()
                .addNetworkInterceptor { throw HandshakeOnly() }
                .build()
            try {
                client.newCall(request).execute().close()
            } catch (_: HandshakeOnly) {
                return transport.server.verifiedSpki ?: fail(ErrorCodes.INTERNAL)
            } catch (e: IOException) {
                throw transport.classify(e)
            }
            fail(ErrorCodes.INTERNAL)
        }
    }

    private class HandshakeOnly : IOException()

    fun submitCsr(endpoint: String, pin: SpkiPin, body: ByteArray): PairingReply =
        execute(pin, post(endpoint, "/pair/v1/csr", body))

    /** The body holds the pairing id and the client nonce; the token goes in the header. */
    fun reveal(endpoint: String, pin: SpkiPin, token: String, body: ByteArray): PairingReply {
        if (!TOKEN.matches(token)) fail(ErrorCodes.INVALID_ARGUMENT)
        return execute(
            pin,
            post(endpoint, "/pair/v1/reveal", body).header(TOKEN_HEADER, token),
        )
    }

    private fun post(endpoint: String, path: String, body: ByteArray): Request.Builder {
        if (body.isEmpty() || body.size > MAX_BODY_BYTES) fail(ErrorCodes.INVALID_ARGUMENT)
        val url = Endpoints.pairing(endpoint).newBuilder().encodedPath(path).build()
        return Request.Builder().url(url).post(OneShotJson(body))
    }

    fun status(endpoint: String, pin: SpkiPin, pairingId: String, token: String): PairingReply {
        // Validated first: OkHttp's error for an illegal header value would quote the value.
        if (!UUID.matches(pairingId) || !TOKEN.matches(token)) fail(ErrorCodes.INVALID_ARGUMENT)
        val url = Endpoints.pairing(endpoint).newBuilder()
            .encodedPath("/pair/v1/status/$pairingId")
            .build()
        return execute(pin, Request.Builder().url(url).get().header(TOKEN_HEADER, token))
    }

    private fun execute(pin: SpkiPin, builder: Request.Builder): PairingReply {
        val request = builder
            .header("Connection", "close")
            // Turns off OkHttp's transparent gzip, so the size limit applies to what is received.
            .header("Accept-Encoding", "identity")
            .build()
        PinnedTransport(pin).use { transport ->
            try {
                transport.client.newCall(request).execute().use { response ->
                    val spki = transport.server.verifiedSpki ?: fail(ErrorCodes.INTERNAL)
                    val source = response.body.source()
                    if (source.request(MAX_BODY_BYTES + 1L)) fail(ErrorCodes.HTTP_INVALID)
                    return PairingReply(response.code, source.readByteArray(), spki)
                }
            } catch (e: IOException) {
                throw transport.classify(e)
            }
        }
    }

    /** One-shot: OkHttp must never resend a CSR or a reveal on its own. */
    private class OneShotJson(private val bytes: ByteArray) : RequestBody() {
        override fun contentType(): MediaType = JSON

        override fun contentLength(): Long = bytes.size.toLong()

        override fun isOneShot(): Boolean = true

        override fun writeTo(sink: BufferedSink) {
            sink.write(bytes)
        }
    }
}
