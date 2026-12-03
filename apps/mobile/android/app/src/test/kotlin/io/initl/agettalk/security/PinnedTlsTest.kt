package io.initl.agettalk.security

import java.io.DataInputStream
import java.lang.reflect.Proxy
import java.net.ServerSocket
import java.security.cert.Certificate
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.UUID
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLSession
import kotlin.concurrent.thread
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Real TLS handshakes over loopback, using the JDK's TLS stack (SunJSSE) and software keys.
 *
 * **This is not Android Conscrypt and not a Keystore key.** It tests our trust, key and limit
 * code; it says nothing about how Conscrypt behaves on a phone. `HardwareKeyTlsTest`
 * (androidTest) covers that and needs a real device.
 */
class PinnedTlsTest {
    private val serverKey = TestPki.ecKey()
    private val serverCert = TestPki.serverCertificate(serverKey)
    private val pin = SpkiPin.parse(SpkiPin.fingerprintOf(serverKey.public.encoded))
    private val wrongPin = SpkiPin.parse(SpkiPin.fingerprintOf(TestPki.ecKey().public.encoded))
    private val ca = TestPki.authority()
    private val deviceKey = TestPki.ecKey()
    private val token = "A".repeat(43)
    private val pairingId = UUID.randomUUID().toString()
    private val csrBody = """{"pairingToken":"$token"}""".toByteArray()
    private val revealBody = """{"clientNonce":"${"B".repeat(43)}"}""".toByteArray()

    /** The two calls with a body. They must share every protection. */
    private val posts = listOf<(String, SpkiPin) -> PairingReply>(
        { endpoint, pin -> PairingClient.submitCsr(endpoint, pin, csrBody) },
        { endpoint, pin -> PairingClient.reveal(endpoint, pin, token, revealBody) },
    )

    private fun identity(signedBy: TestPki.Authority = ca): DeviceIdentity {
        val deviceId = UUID.randomUUID().toString()
        val cert = TestPki.deviceCertificate(signedBy, deviceKey.public, deviceId)
        return DeviceIdentity(UUID.randomUUID().toString(), deviceKey.private, cert)
    }

    private fun server(
        key: java.security.PrivateKey = serverKey.private,
        clientCa: X509Certificate? = null,
        protocol: String = "TLSv1.3",
        respond: (TestTlsServer.Exchange) -> Unit = { it.http("200 OK", "{}") },
    ) = TestTlsServer(serverCert, key, clientCa, protocol, respond)

    private fun https(s: TestTlsServer) = "https://127.0.0.1:${s.port}"

    private fun wss(s: TestTlsServer) = "wss://127.0.0.1:${s.port}/v1/ws"

    private fun codeOf(block: () -> Unit): String =
        assertThrows(BridgeSecurityException::class.java) { block() }.code

    // --- server authentication ---

    @Test
    fun wrongPinSendsNoApplicationBytes() = server().use { s ->
        val calls = posts + { endpoint, pin ->
            PairingClient.serverKey(endpoint, pin)
            throw AssertionError("not rejected")
        }
        for (call in calls) {
            assertEquals(ErrorCodes.PIN_MISMATCH, codeOf { call(https(s), wrongPin) })
            s.awaitConnection().let {
                assertEquals(0, it.applicationBytes)
                // Rejected by the trust manager inside the handshake, not by the later check.
                assertFalse(it.handshakeCompleted)
            }
        }
        assertEquals(
            ErrorCodes.PIN_MISMATCH,
            codeOf { PairingClient.status(https(s), wrongPin, pairingId, token) },
        )
        assertEquals(0, s.awaitConnection().applicationBytes)
    }

    @Test
    fun copiedCertificateWithoutItsKeyIsRejected() =
        server(key = TestPki.ecKey().private).use { s ->
            // The pin matches, so only the CertificateVerify signature check can catch this.
            assertEquals(
                ErrorCodes.TLS_FAILURE,
                codeOf { PairingClient.submitCsr(https(s), pin, csrBody) },
            )
            s.awaitConnection().let {
                assertFalse(it.handshakeCompleted)
                assertEquals(0, it.applicationBytes)
            }
        }

    @Test
    fun tls12ServerIsRejectedBeforeAnyApplicationData() = server(protocol = "TLSv1.2").use { s ->
        assertEquals(
            ErrorCodes.TLS_FAILURE,
            codeOf { PairingClient.submitCsr(https(s), pin, csrBody) },
        )
        s.awaitConnection().let {
            assertFalse(it.handshakeCompleted)
            assertEquals(0, it.applicationBytes)
        }
    }

    @Test
    fun plaintextServerNeverSeesTheToken() = ServerSocket(0).use { plain ->
        val seen = StringBuilder()
        val reader = thread {
            plain.accept().use { c ->
                val buffer = ByteArray(4096)
                val n = c.getInputStream().read(buffer)
                if (n > 0) seen.append(String(buffer, 0, n, Charsets.ISO_8859_1))
                c.getOutputStream().write("HTTP/1.1 200 OK\r\n\r\n".toByteArray())
            }
        }
        codeOf { PairingClient.submitCsr("https://127.0.0.1:${plain.localPort}", pin, csrBody) }
        reader.join(5000)
        assertFalse(seen.contains(token))
        assertFalse(seen.contains("HTTP/1.1"))
    }

    @Test
    fun trustManagerFailsClosed() {
        val tm = PinnedServerIdentity(pin).trustManager
        tm.checkServerTrusted(arrayOf(serverCert), "UNKNOWN")
        val other = TestPki.serverCertificate(TestPki.ecKey())
        // Only the leaf counts: the pinned certificate further down the chain is no help.
        val bad = listOf(null, emptyArray(), arrayOf(other), arrayOf(other, serverCert))
        for (chain in bad) {
            val server = PinnedServerIdentity(pin)
            assertThrows(CertificateException::class.java) {
                server.trustManager.checkServerTrusted(chain, "UNKNOWN")
            }
            assertTrue(server.rejected)
            assertNull(server.verifiedSpki)
        }
        assertThrows(CertificateException::class.java) {
            tm.checkClientTrusted(arrayOf(serverCert), "UNKNOWN")
        }
        assertEquals(0, tm.acceptedIssuers.size)
    }

    /** The second check alone, as it would run for a resumed session. */
    @Test
    fun hostnameVerifierAlsoRequiresThePinAndTls13() {
        val other = TestPki.serverCertificate(TestPki.ecKey())

        fun session(protocol: String, vararg chain: X509Certificate) = Proxy.newProxyInstance(
            SSLSession::class.java.classLoader,
            arrayOf(SSLSession::class.java),
        ) { _, method, _ ->
            when (method.name) {
                "getProtocol" -> protocol
                "getPeerCertificates" -> arrayOf<Certificate>(*chain)
                else -> throw UnsupportedOperationException(method.name)
            }
        } as SSLSession

        fun verify(session: SSLSession): ByteArray? = PinnedServerIdentity(pin).let {
            assertEquals(it.hostnameVerifier.verify("any-host", session), it.verifiedSpki != null)
            it.verifiedSpki
        }
        assertArrayEquals(serverKey.public.encoded, verify(session("TLSv1.3", serverCert)))
        assertNull(verify(session("TLSv1.2", serverCert)))
        assertNull(verify(session("TLSv1.3", other)))
        assertNull(verify(session("TLSv1.3", other, serverCert)))
        assertNull(verify(session("TLSv1.3")))
    }

    // --- pairing calls ---

    @Test
    fun serverKeyCompletesThePinnedHandshakeButSendsNoHttp() = server().use { s ->
        assertArrayEquals(serverKey.public.encoded, PairingClient.serverKey(https(s), pin))
        s.awaitConnection().let {
            assertTrue(it.handshakeCompleted)
            assertEquals("TLSv1.3", it.protocol)
            assertEquals(0, it.applicationBytes)
        }
    }

    @Test
    fun rightPinSendsTokenOnlyWhereTheProtocolSays() = server().use { s ->
        val reply = PairingClient.submitCsr(https(s), pin, csrBody)
        assertEquals(200, reply.status)
        assertArrayEquals(serverKey.public.encoded, reply.serverSpki)
        s.awaitConnection().let {
            assertEquals("TLSv1.3", it.protocol)
            assertTrue(it.request!!.startsWith("POST /pair/v1/csr HTTP/1.1\r\n"))
            assertTrue(it.request.endsWith(String(csrBody)))
            assertEquals(1, it.request.split(token).size - 1)
        }
        assertEquals(200, PairingClient.reveal(https(s), pin, token, revealBody).status)
        s.awaitConnection().let {
            assertEquals("TLSv1.3", it.protocol)
            assertTrue(it.request!!.startsWith("POST /pair/v1/reveal HTTP/1.1\r\n"))
            assertTrue(it.request.contains("X-Agettalk-Pairing-Token: $token\r\n"))
            assertTrue(it.request.endsWith("\r\n\r\n" + String(revealBody)))
            assertEquals(1, it.request.split(token).size - 1)
        }
        PairingClient.status(https(s), pin, pairingId, token)
        s.awaitConnection().let {
            assertTrue(it.request!!.startsWith("GET /pair/v1/status/$pairingId HTTP/1.1\r\n"))
            assertTrue(it.request.contains("X-Agettalk-Pairing-Token: $token\r\n"))
            assertEquals(1, it.request.split(token).size - 1)
        }
        Unit
    }

    @Test
    fun redirectsAreNotFollowed() = server { it.http("307 Moved", "", "Location: /elsewhere") }
        .use { s ->
            for (post in posts) {
                assertEquals(307, post(https(s), pin).status)
                s.awaitConnection()
            }
        }

    @Test
    fun csrAndRevealAreNotResentOnRetryAfterZero() {
        val requests = AtomicInteger()
        server {
            requests.incrementAndGet()
            it.http("503 Unavailable", "", "Retry-After: 0")
        }.use { s ->
            for ((i, post) in posts.withIndex()) {
                assertEquals(503, post(https(s), pin).status)
                assertEquals(i + 1, requests.get())
            }
        }
    }

    @Test
    fun oversizedResponseIsRejected() =
        server { it.http("200 OK", "x".repeat(PairingClient.MAX_BODY_BYTES + 1)) }.use { s ->
            for (post in posts) {
                assertEquals(ErrorCodes.HTTP_INVALID, codeOf { post(https(s), pin) })
            }
        }

    @Test
    fun emptyAndOversizedBodiesAreNotSent() = server().use { s ->
        for (body in listOf(ByteArray(0), ByteArray(PairingClient.MAX_BODY_BYTES + 1))) {
            val invalid = ErrorCodes.INVALID_ARGUMENT
            assertEquals(invalid, codeOf { PairingClient.submitCsr(https(s), pin, body) })
            assertEquals(invalid, codeOf { PairingClient.reveal(https(s), pin, token, body) })
        }
    }

    @Test
    fun badTokenIsRejectedWithoutEchoingIt() = server().use { s ->
        val bad = "secret\r\nX-Evil: 1"
        val calls = listOf(
            { PairingClient.status(https(s), pin, pairingId, bad) },
            { PairingClient.reveal(https(s), pin, bad, revealBody) },
        )
        for (call in calls) {
            val e = assertThrows(BridgeSecurityException::class.java) { call() }
            assertEquals(ErrorCodes.INVALID_ARGUMENT, e.code)
            assertFalse(e.toString().contains("secret"))
        }
    }

    // --- WSS with a client certificate ---

    @Test
    fun rightPinAuthenticatesClientAndExchangesFrames() {
        val echoed = StringBuilder()
        server(clientCa = ca.certificate) { x ->
            x.upgradeToWebSocket()
            x.output.write(textFrame("hello"))
            x.output.flush()
            echoed.append(readMaskedText(x))
            x.output.write(closeFrame(4401))
            x.output.flush()
            x.input.read()
        }.use { s ->
            val listener = RecordingListener()
            val id = identity()
            val ws = MtlsWebSocket(wss(s), pin, id, listener)
            assertEquals("open", listener.next())
            assertArrayEquals(serverKey.public.encoded, listener.serverSpki)
            assertEquals("text:hello", listener.next())
            assertTrue(ws.send("ping"))
            assertEquals("end:4401:null", listener.next())
            assertFalse(ws.send("after the end"))
            s.awaitConnection().let {
                assertEquals("TLSv1.3", it.protocol)
                assertEquals(listOf(id.certificate), it.clientChain)
                assertTrue(it.request!!.startsWith("GET /v1/ws HTTP/1.1\r\n"))
                assertFalse(it.request.contains("Sec-WebSocket-Extensions", ignoreCase = true))
            }
            assertEquals("ping", echoed.toString())
        }
    }

    @Test
    fun wrongPinOnWebSocketSendsNoApplicationDataOrClientCertificate() =
        server(clientCa = ca.certificate).use { s ->
            val listener = RecordingListener()
            MtlsWebSocket(wss(s), wrongPin, identity(), listener)
            assertEquals("end:null:${ErrorCodes.PIN_MISMATCH}", listener.next())
            s.awaitConnection().let {
                assertFalse(it.handshakeCompleted)
                assertEquals(0, it.applicationBytes)
            }
            assertEquals(0, s.clientCertificateChecks.get())
        }

    @Test
    fun clientCertificateFromAnotherCaNeverOpens() = server(clientCa = ca.certificate).use { s ->
        val listener = RecordingListener()
        MtlsWebSocket(wss(s), pin, identity(signedBy = TestPki.authority()), listener)
        assertTrue(listener.next().startsWith("end:null:"))
        assertFalse(s.awaitConnection().handshakeCompleted)
    }

    @Test
    fun eachConnectionDoesAFullHandshake() =
        server(clientCa = ca.certificate) { x ->
            x.upgradeToWebSocket()
            x.output.write(closeFrame(1000))
            x.output.flush()
            x.input.read()
        }.use { s ->
            val id = identity()
            repeat(3) {
                val listener = RecordingListener()
                MtlsWebSocket(wss(s), pin, id, listener)
                assertEquals("open", listener.next())
                assertEquals("end:1000:null", listener.next())
                s.awaitConnection()
            }
            // A resumed session would have skipped the client-certificate check.
            assertEquals(3, s.clientCertificateChecks.get())
        }

    @Test
    fun oversizedFrameEndsTheConnectionAtItsHeader() =
        server(clientCa = ca.certificate) { x ->
            x.upgradeToWebSocket()
            // Claims 1 GiB and sends no payload. Without our limit, the client would wait for it.
            x.output.write(byteArrayOf(0x81.toByte(), 127, 0, 0, 0, 0, 0x40, 0, 0, 0))
            x.output.flush()
            x.input.read()
        }.use { s ->
            val listener = RecordingListener()
            MtlsWebSocket(wss(s), pin, identity(), listener)
            assertEquals("open", listener.next())
            assertEquals("end:null:${ErrorCodes.WS_PROTOCOL}", listener.next())
        }

    @Test
    fun largestAllowedFrameIsDeliveredAndLargerOnesAreNotSent() =
        server(clientCa = ca.certificate) { x ->
            x.upgradeToWebSocket()
            x.output.write(textFrame("x".repeat(MAX_FRAME_BYTES)))
            x.output.flush()
            x.input.read()
        }.use { s ->
            val listener = RecordingListener()
            val ws = MtlsWebSocket(wss(s), pin, identity(), listener)
            assertEquals("open", listener.next())
            assertEquals("text:".length + MAX_FRAME_BYTES, listener.next().length)
            assertFalse(ws.send("x".repeat(MAX_FRAME_BYTES + 1)))
            ws.close(1000)
            assertEquals("end:null:${ErrorCodes.WS_CLOSED}", listener.next())
        }

    @Test
    fun compressionExtensionIsRefused() = server(clientCa = ca.certificate) { x ->
        x.upgradeToWebSocket("Sec-WebSocket-Extensions: permessage-deflate")
    }.use { s ->
        val listener = RecordingListener()
        MtlsWebSocket(wss(s), pin, identity(), listener)
        assertEquals("end:null:${ErrorCodes.WS_PROTOCOL}", listener.next())
    }

    @Test
    fun nonUpgradeResponseIsARejection() =
        server(clientCa = ca.certificate) { it.http("401 Unauthorized", "{}") }.use { s ->
            val listener = RecordingListener()
            MtlsWebSocket(wss(s), pin, identity(), listener)
            assertEquals("end:null:${ErrorCodes.WS_REJECTED}", listener.next())
        }

    /** The HTTP reader may already have buffered these bytes; none may be lost or unchecked. */
    @Test
    fun firstFrameInTheSameWriteAsThe101IsDeliveredAndChecked() {
        val invalidUtf8 = byteArrayOf(0x81.toByte(), 1, -1)
        val hugeHeader = byteArrayOf(0x81.toByte(), 127, 0, 0, 0, 0, 0x40, 0, 0, 0)
        val rejected = "end:null:${ErrorCodes.WS_PROTOCOL}"
        val cases = listOf(
            textFrame("hello") + closeFrame(1000) to listOf("open", "text:hello", "end:1000:null"),
            hugeHeader to listOf("open", rejected),
            invalidUtf8 to listOf("open", rejected),
        )
        for ((frames, expected) in cases) {
            server(clientCa = ca.certificate) { x ->
                x.upgradeToWebSocket(firstFrames = frames)
                x.input.read()
            }.use { s ->
                val listener = RecordingListener()
                MtlsWebSocket(wss(s), pin, identity(), listener)
                assertEquals(expected, List(expected.size) { listener.next() })
            }
        }
    }

    @Test
    fun pingInsideAFragmentedMessageIsAnsweredAndTheMessageIsDelivered() {
        val pong = LinkedBlockingQueue<Int>()
        server(clientCa = ca.certificate) { x ->
            x.upgradeToWebSocket()
            x.output.write(byteArrayOf(0x01, 1, 0xe2.toByte())) // first byte of U+20AC
            x.output.write(byteArrayOf(0x89.toByte(), 1, 'p'.code.toByte()))
            x.output.flush()
            // The pong must come back before the message is complete.
            pong.add(x.input.read())
            x.output.write(byteArrayOf(0x80.toByte(), 2, 0x82.toByte(), 0xac.toByte()))
            x.output.write(closeFrame(1000))
            x.output.flush()
            while (x.input.read() >= 0) { /* wait for the client to close */ }
        }.use { s ->
            val listener = RecordingListener()
            MtlsWebSocket(wss(s), pin, identity(), listener)
            assertEquals("open", listener.next())
            assertEquals("text:\u20ac", listener.next())
            assertEquals("end:1000:null", listener.next())
            assertEquals(0x8a, pong.poll(20, TimeUnit.SECONDS))
        }
    }

    private fun textFrame(text: String): ByteArray {
        val payload = text.toByteArray()
        val n = payload.size
        val header = if (n < 126) {
            byteArrayOf(0x81.toByte(), n.toByte())
        } else {
            byteArrayOf(0x81.toByte(), 127) + ByteArray(8) { (n.toLong() shr (56 - 8 * it)).toByte() }
        }
        return header + payload
    }

    private fun closeFrame(code: Int) =
        byteArrayOf(0x88.toByte(), 2, (code shr 8).toByte(), code.toByte())

    private fun readMaskedText(x: TestTlsServer.Exchange): String {
        val input = DataInputStream(x.input)
        assertEquals(0x81, input.readUnsignedByte())
        val length = input.readUnsignedByte() and 0x7f
        val mask = ByteArray(4).also(input::readFully)
        val data = ByteArray(length).also(input::readFully)
        return String(ByteArray(length) { (data[it].toInt() xor mask[it % 4].toInt()).toByte() })
    }
}
