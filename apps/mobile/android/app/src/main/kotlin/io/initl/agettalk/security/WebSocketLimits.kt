package io.initl.agettalk.security

import java.net.ProtocolException
import java.util.ArrayDeque
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import okhttp3.Interceptor
import okhttp3.Response
import okio.Buffer
import okio.ForwardingSource
import okio.Socket
import okio.Source

/** Same value as `ProtocolLimits.maxFrameBytes` (PROTOCOL.md §3). */
const val MAX_FRAME_BYTES = 256 * 1024

/**
 * OkHttp's WebSocketReader buffers a whole message with no size limit and always offers
 * permessage-deflate. This interceptor withdraws the offer, refuses any negotiated extension,
 * and puts [BoundedWebSocketSource] under the reader, so an oversized frame fails at its header.
 * The reader also replaces invalid UTF-8 in text messages with U+FFFD, so the source rejects
 * invalid text before the reader decodes it.
 */
internal object WebSocketGuard : Interceptor {
    private const val EXTENSIONS = "Sec-WebSocket-Extensions"

    override fun intercept(chain: Interceptor.Chain): Response {
        val request = chain.request().newBuilder().removeHeader(EXTENSIONS).build()
        val response = chain.proceed(request)
        if (response.code != 101) return response
        val socket = response.socket
        if (socket == null || response.header(EXTENSIONS) != null) {
            socket?.cancel()
            throw ProtocolException("unexpected WebSocket upgrade")
        }
        return response.newBuilder().socket(BoundedSocket(socket)).build()
    }

    private class BoundedSocket(delegate: Socket) : Socket by delegate {
        override val source: Source = BoundedWebSocketSource(delegate.source)
    }
}

/** Passes server-to-client bytes on unchanged once [WebSocketFrameScanner] has accepted them. */
internal class BoundedWebSocketSource(delegate: Source) : ForwardingSource(delegate) {
    private val scanner = WebSocketFrameScanner()

    override fun read(sink: Buffer, byteCount: Long): Long {
        val chunk = Buffer()
        val read = super.read(chunk, minOf(byteCount, 8192L))
        if (read > 0) {
            scanner.accept(chunk.snapshot().toByteArray())
            sink.writeAll(chunk)
        }
        return read
    }
}

/** Tracks RFC 6455 frames in an unmasked stream; enforces message limits and valid UTF-8 text. */
internal class WebSocketFrameScanner(
    private val maxMessageBytes: Long = MAX_FRAME_BYTES.toLong(),
    private val maxFragments: Int = 1024,
) {
    private val header = ByteArray(10)
    private var headerSize = 0
    private var headerNeeded = 2
    private var payloadLeft = 0L
    private var messageBytes = 0L
    private var fragments = 0

    /** Null unless a text message is in progress. It may span frames, split mid-character. */
    private var text: Utf8Validator? = null
    private var isData = false
    private var isFinal = false

    fun accept(bytes: ByteArray) {
        var i = 0
        while (i < bytes.size) {
            if (payloadLeft > 0) {
                val end = i + minOf(payloadLeft, (bytes.size - i).toLong()).toInt()
                if (isData) text?.accept(bytes, i, end)
                payloadLeft -= end - i
                i = end
                if (payloadLeft == 0L) finishPayload()
                continue
            }
            header[headerSize++] = bytes[i++]
            if (headerSize == 2) {
                headerNeeded = when (header[1].toInt() and 0x7f) {
                    126 -> 4
                    127 -> 10
                    else -> 2
                }
            }
            if (headerSize >= 2 && headerSize == headerNeeded) finishHeader()
        }
    }

    private fun finishHeader() {
        val b0 = header[0].toInt()
        val b1 = header[1].toInt()
        // RSV bits need an extension, and server frames are never masked.
        if (b0 and 0x70 != 0 || b1 and 0x80 != 0) throw ProtocolException("invalid frame header")
        var length = (b1 and 0x7f).toLong()
        if (headerNeeded > 2) {
            length = 0
            for (k in 2 until headerNeeded) {
                length = (length shl 8) or (header[k].toLong() and 0xff)
            }
        }
        // Negative means a 64-bit length with the top bit set.
        if (length < 0 || length > maxMessageBytes) throw ProtocolException("frame too large")
        isData = b0 and 0x08 == 0
        isFinal = b0 and 0x80 != 0
        if (isData) {
            // Opcode 0 continues the current message. OkHttp rejects opcodes out of sequence.
            if (b0 and 0x0f != 0) text = if (b0 and 0x0f == 1) Utf8Validator() else null
            messageBytes += length
            fragments++
            if (messageBytes > maxMessageBytes || fragments > maxFragments) {
                throw ProtocolException("message too large")
            }
            if (isFinal) {
                messageBytes = 0
                fragments = 0
            }
        }
        payloadLeft = length
        headerSize = 0
        headerNeeded = 2
        if (payloadLeft == 0L) finishPayload()
    }

    private fun finishPayload() {
        if (!isData || !isFinal) return
        text?.finish()
        text = null
    }
}

/** Strict incremental UTF-8 (RFC 3629): no overlong forms, surrogates or values > U+10FFFF. */
internal class Utf8Validator {
    private var continuations = 0

    // Allowed range for the next continuation byte. Only the first one is ever narrower.
    private var low = 0x80
    private var high = 0xbf

    fun accept(bytes: ByteArray, from: Int, to: Int) {
        for (i in from until to) accept(bytes[i].toInt() and 0xff)
    }

    private fun accept(b: Int) {
        if (continuations > 0) {
            if (b !in low..high) invalid()
            continuations--
            low = 0x80
            high = 0xbf
            return
        }
        continuations = when (b) {
            in 0x00..0x7f -> 0
            in 0xc2..0xdf -> 1
            in 0xe0..0xef -> 2
            in 0xf0..0xf4 -> 3
            else -> invalid()
        }
        when (b) {
            0xe0 -> low = 0xa0
            0xed -> high = 0x9f
            0xf0 -> low = 0x90
            0xf4 -> high = 0x8f
        }
    }

    /** The message is over, so no character may be incomplete. */
    fun finish() {
        if (continuations != 0) invalid()
    }

    private fun invalid(): Nothing = throw ProtocolException("text is not UTF-8")
}

/**
 * Bounds messages handed to Dart but not yet consumed. [acquire] blocks the socket reader, so
 * TCP backpressure reaches the bridge. Acknowledgements are FIFO, one per message.
 */
internal class InboundGate(
    private val maxMessages: Int = 32,
    private val maxBytes: Long = 1024L * 1024,
) {
    private val lock = ReentrantLock()
    private val changed = lock.newCondition()
    private val pending = ArrayDeque<Long>()
    private var pendingBytes = 0L
    private var closed = false

    /** False when closed or when no room became free within [timeoutMs]. */
    fun acquire(size: Long, timeoutMs: Long): Boolean {
        lock.withLock {
            var left = TimeUnit.MILLISECONDS.toNanos(timeoutMs)
            while (!closed && (pending.size >= maxMessages || pendingBytes + size > maxBytes)) {
                if (left <= 0) return false
                left = changed.awaitNanos(left)
            }
            if (closed) return false
            pending.addLast(size)
            pendingBytes += size
            return true
        }
    }

    fun ack() {
        lock.withLock {
            pending.pollFirst()?.let { pendingBytes -= it }
            changed.signalAll()
        }
    }

    fun close() {
        lock.withLock {
            closed = true
            changed.signalAll()
        }
    }
}
