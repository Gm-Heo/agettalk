package io.initl.agettalk.security

import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.Socket
import java.security.MessageDigest
import java.security.Principal
import java.security.PrivateKey
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509ExtendedKeyManager
import javax.net.ssl.X509ExtendedTrustManager
import kotlin.concurrent.thread

/**
 * TEST ONLY. Loopback TLS server that counts decrypted application bytes. Give it a [signingKey]
 * that does not belong to [certificate] to imitate an attacker who only copied the certificate.
 * [respond] gets the request (headers and body) and the raw streams.
 */
class TestTlsServer(
    private val certificate: X509Certificate,
    private val signingKey: PrivateKey,
    private val clientCa: X509Certificate? = null,
    protocol: String = "TLSv1.3",
    private val respond: (Exchange) -> Unit,
) : Closeable {

    class Exchange(val request: String, val input: InputStream, val output: OutputStream) {
        fun http(status: String, body: String, vararg headers: String) {
            val head = (listOf("HTTP/1.1 $status", "Content-Length: ${body.length}") + headers)
                .joinToString("\r\n")
            output.write("$head\r\nConnection: close\r\n\r\n$body".toByteArray())
            output.flush()
        }

        /** [firstFrames] go out in the same TLS write as the 101 response. */
        fun upgradeToWebSocket(
            vararg extraHeaders: String,
            firstFrames: ByteArray = ByteArray(0),
        ) {
            val key = request.lines()
                .first { it.startsWith("Sec-WebSocket-Key:", ignoreCase = true) }
                .substringAfter(':').trim()
            val accept = Base64.getEncoder().encodeToString(
                MessageDigest.getInstance("SHA-1")
                    .digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").toByteArray()),
            )
            val headers = listOf(
                "HTTP/1.1 101 Switching Protocols", "Upgrade: websocket", "Connection: Upgrade",
                "Sec-WebSocket-Accept: $accept",
            ) + extraHeaders
            output.write((headers.joinToString("\r\n") + "\r\n\r\n").toByteArray() + firstFrames)
            output.flush()
        }
    }

    /** What the server saw on one TCP connection. */
    class Connection(
        val handshakeCompleted: Boolean,
        val protocol: String?,
        val applicationBytes: Int,
        val request: String?,
        val clientChain: List<X509Certificate>,
    )

    /** Full client-certificate checks. A resumed session would skip this check. */
    val clientCertificateChecks = AtomicInteger()

    private val finished = LinkedBlockingQueue<Connection>()
    private val socket: SSLServerSocket
    val port: Int get() = socket.localPort

    init {
        val context = SSLContext.getInstance("TLS")
        context.init(arrayOf(ServerKey()), arrayOf(ClientCheck()), null)
        socket = context.serverSocketFactory
            .createServerSocket(0, 8, InetAddress.getByName("127.0.0.1")) as SSLServerSocket
        socket.enabledProtocols = arrayOf(protocol)
        socket.needClientAuth = clientCa != null
        thread(isDaemon = true) {
            while (true) {
                val client = try {
                    socket.accept() as SSLSocket
                } catch (_: IOException) {
                    break
                }
                thread(isDaemon = true) { finished.add(serve(client)) }
            }
        }
    }

    fun awaitConnection(): Connection =
        finished.poll(20, TimeUnit.SECONDS) ?: throw AssertionError("server saw no connection")

    override fun close() = socket.close()

    private fun serve(client: SSLSocket): Connection {
        var handshake = false
        var chain = emptyList<X509Certificate>()
        val received = StringBuilder()
        client.use {
            try {
                client.soTimeout = 10_000
                client.startHandshake()
                handshake = true
                if (clientCa != null) {
                    chain = client.session.peerCertificates.map { it as X509Certificate }
                }
                val input = client.inputStream
                while (!received.endsWith("\r\n\r\n")) {
                    val b = input.read()
                    if (b < 0) return@use
                    received.append(b.toChar())
                }
                val length = Regex("(?i)content-length: (\\d+)").find(received)
                    ?.groupValues?.get(1)?.toInt() ?: 0
                repeat(length) {
                    val b = input.read()
                    if (b < 0) return@use
                    received.append(b.toChar())
                }
                respond(Exchange(received.toString(), input, client.outputStream))
            } catch (_: IOException) {
                // Expected when the client rejects this server.
            }
        }
        return Connection(
            handshake,
            if (handshake) client.session.protocol else null,
            received.length,
            received.toString().ifEmpty { null },
            chain,
        )
    }

    private inner class ServerKey : X509ExtendedKeyManager() {
        override fun chooseServerAlias(t: String?, i: Array<out Principal>?, s: Socket?) = choose(t)
        override fun chooseEngineServerAlias(
            t: String?,
            i: Array<out Principal>?,
            e: SSLEngine?,
        ) = choose(t)

        private fun choose(type: String?): String? =
            if (type != null && type.startsWith("EC")) "server" else null

        override fun getServerAliases(t: String?, i: Array<out Principal>?) = arrayOf("server")
        override fun getCertificateChain(alias: String?) = arrayOf(certificate)
        override fun getPrivateKey(alias: String?) = signingKey
        override fun getClientAliases(t: String?, i: Array<out Principal>?): Array<String>? = null
        override fun chooseClientAlias(
            t: Array<out String>?,
            i: Array<out Principal>?,
            s: Socket?,
        ): String? = null
    }

    /** Like the bridge: exactly one certificate, signed by the Device CA. */
    private inner class ClientCheck : X509ExtendedTrustManager() {
        private fun check(chain: Array<out X509Certificate>?) {
            clientCertificateChecks.incrementAndGet()
            if (clientCa == null || chain?.size != 1) throw CertificateException("client chain")
            try {
                chain[0].verify(clientCa.publicKey)
            } catch (e: Exception) {
                throw CertificateException(e)
            }
        }

        override fun checkClientTrusted(c: Array<out X509Certificate>?, a: String?) = check(c)
        override fun checkClientTrusted(c: Array<out X509Certificate>?, a: String?, s: Socket?) =
            check(c)

        override fun checkClientTrusted(
            c: Array<out X509Certificate>?,
            a: String?,
            e: SSLEngine?,
        ) = check(c)

        override fun checkServerTrusted(c: Array<out X509Certificate>?, a: String?): Unit =
            throw CertificateException()

        override fun checkServerTrusted(
            c: Array<out X509Certificate>?,
            a: String?,
            s: Socket?,
        ): Unit = throw CertificateException()

        override fun checkServerTrusted(
            c: Array<out X509Certificate>?,
            a: String?,
            e: SSLEngine?,
        ): Unit = throw CertificateException()

        override fun getAcceptedIssuers(): Array<X509Certificate> =
            if (clientCa == null) emptyArray() else arrayOf(clientCa)
    }
}

/** TEST ONLY. Records the events of a [MtlsWebSocket]. */
class RecordingListener : MtlsWebSocket.Listener {
    val events = LinkedBlockingQueue<String>()

    @Volatile
    var serverSpki: ByteArray? = null

    override fun onOpen(serverSpki: ByteArray) {
        this.serverSpki = serverSpki
        events.add("open")
    }

    override fun onText(text: String) {
        events.add("text:$text")
    }

    override fun onEnd(closeCode: Int?, error: String?) {
        events.add("end:$closeCode:$error")
    }

    fun next(): String = events.poll(20, TimeUnit.SECONDS) ?: throw AssertionError("no event")
}
