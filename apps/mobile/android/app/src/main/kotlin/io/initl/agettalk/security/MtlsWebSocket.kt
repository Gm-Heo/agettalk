package io.initl.agettalk.security

import java.io.IOException
import java.net.ProtocolException
import java.util.concurrent.atomic.AtomicBoolean
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import okio.utf8Size

/**
 * One WSS connection with a device certificate. Callbacks run on OkHttp threads, and
 * [Listener.onEnd] is called exactly once.
 *
 * In TLS 1.3 the client finishes its handshake *before* the bridge has checked the client
 * certificate. Only the HTTP 101 response shows that the bridge accepted it, so
 * [Listener.onOpen] waits for that.
 */
class MtlsWebSocket(
    endpoint: String,
    pin: SpkiPin,
    identity: DeviceIdentity,
    private val listener: Listener,
) {
    interface Listener {
        fun onOpen(serverSpki: ByteArray)

        fun onText(text: String)

        /** [closeCode] is set for a peer close frame; otherwise [error] says what failed. */
        fun onEnd(closeCode: Int?, error: String?)
    }

    // Events can arrive before the constructor returns, so `socket` must stay the last property.
    private val ended = AtomicBoolean()
    private val gate = InboundGate()
    private val url = Endpoints.service(endpoint)
    private val transport = PinnedTransport(pin, identity)
    private val socket: WebSocket =
        transport.client.newWebSocket(Request.Builder().url(url).build(), Events())

    /** False if the frame is too large, the outgoing buffer is full, or the socket is closing. */
    fun send(text: String): Boolean {
        val size = text.utf8Size()
        if (ended.get() || size > MAX_FRAME_BYTES) return false
        synchronized(this) {
            return socket.queueSize() + size <= MAX_OUTGOING_BYTES && socket.send(text)
        }
    }

    /** Dart consumed the oldest delivered message. */
    fun ack() = gate.ack()

    /** Sends a close frame, then reports the end straight away without waiting for the peer. */
    fun close(code: Int) {
        val closing = try {
            socket.close(code, null)
        } catch (_: IllegalArgumentException) {
            false
        }
        if (!closing) socket.cancel()
        end(null, ErrorCodes.WS_CLOSED)
    }

    fun cancel() {
        socket.cancel()
        end(null, ErrorCodes.WS_CLOSED)
    }

    private fun end(closeCode: Int?, error: String?) {
        if (!ended.compareAndSet(false, true)) return
        gate.close()
        transport.close()
        listener.onEnd(closeCode, error)
    }

    private inner class Events : WebSocketListener() {
        override fun onOpen(webSocket: WebSocket, response: Response) {
            val spki = transport.server.verifiedSpki
            if (spki == null) {
                webSocket.cancel()
                end(null, ErrorCodes.INTERNAL)
            } else if (!ended.get()) {
                listener.onOpen(spki)
            }
        }

        override fun onMessage(webSocket: WebSocket, text: String) {
            if (ended.get()) return
            if (!gate.acquire(text.utf8Size(), BACKPRESSURE_TIMEOUT_MS)) {
                webSocket.cancel()
                end(null, ErrorCodes.WS_BACKPRESSURE)
            } else if (!ended.get()) {
                listener.onText(text)
            }
        }

        override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
            webSocket.cancel()
            end(null, ErrorCodes.WS_PROTOCOL)
        }

        override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
            webSocket.close(1000, null)
            end(code, null)
        }

        override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
            val error = when {
                transport.server.rejected -> ErrorCodes.PIN_MISMATCH
                response != null && response.code != 101 -> ErrorCodes.WS_REJECTED
                t is ProtocolException -> ErrorCodes.WS_PROTOCOL
                t is IOException -> transport.classify(t).code
                else -> ErrorCodes.INTERNAL
            }
            end(null, error)
        }
    }

    private companion object {
        const val MAX_OUTGOING_BYTES = 1024L * 1024
        const val BACKPRESSURE_TIMEOUT_MS = 10_000L
    }
}
