package io.initl.agettalk.security

import java.net.ProtocolException
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.security.KeyPair
import java.security.Signature
import java.util.Date
import java.util.UUID
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder
import org.bouncycastle.pkcs.PKCS10CertificationRequest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class CryptoFormatsTest {
    private fun codeOf(block: () -> Unit): String =
        assertThrows(BridgeSecurityException::class.java) { block() }.code

    private fun sign(key: KeyPair, data: ByteArray): ByteArray =
        Signature.getInstance("SHA256withECDSA").run {
            initSign(key.private)
            update(data)
            sign()
        }

    // --- pin ---

    @Test
    fun pinMatchesOnlyItsOwnKey() {
        val key = TestPki.ecKey()
        val cert = TestPki.serverCertificate(key)
        val pin = SpkiPin.parse(SpkiPin.fingerprintOf(key.public.encoded))
        assertArrayEquals(key.public.encoded, Der.spkiFromCertificate(cert.encoded))
        assertTrue(pin.matchesCertificate(cert.encoded))
        assertFalse(pin.matchesCertificate(TestPki.serverCertificate(TestPki.ecKey()).encoded))
        assertFalse(pin.matchesCertificate(cert.encoded.copyOf(cert.encoded.size - 1)))
        assertFalse(pin.matchesCertificate(cert.encoded + 0))
        assertFalse(pin.matchesCertificate(ByteArray(0)))
    }

    @Test
    fun malformedPinsAreRejected() {
        val good = SpkiPin.fingerprintOf(TestPki.ecKey().public.encoded)
        val bad = listOf(
            "", "sha256:", good.uppercase(), "$good=", good.dropLast(1), " $good", "$good\n",
            good.replace("sha256", "sha1"),
            // 43 base64url characters hold 2 spare bits, which must be zero.
            good.dropLast(1) + "B",
        )
        for (text in bad) {
            assertEquals(text, ErrorCodes.INVALID_ARGUMENT, codeOf { SpkiPin.parse(text) })
        }
    }

    // --- CSR ---

    @Test
    fun csrIsValidForAnIndependentParser() {
        val key = TestPki.ecKey()
        val der = Pkcs10.create(key.public.encoded) { sign(key, it) }
        val csr = PKCS10CertificationRequest(der)
        assertArrayEquals(der, csr.encoded)
        assertEquals(
            X9ObjectIdentifiers.ecdsa_with_SHA256,
            csr.signatureAlgorithm.algorithm,
        )
        assertArrayEquals(key.public.encoded, csr.subjectPublicKeyInfo.encoded)
        val verifier = JcaContentVerifierProviderBuilder()
        assertTrue(csr.isSignatureValid(verifier.build(key.public)))
        assertFalse(csr.isSignatureValid(verifier.build(TestPki.ecKey().public)))
    }

    @Test
    fun csrRefusesOtherCurvesAndWrongSignatures() {
        val p384 = TestPki.ecKey("secp384r1")
        assertEquals(
            ErrorCodes.KEY_FAILURE,
            codeOf { Pkcs10.create(p384.public.encoded) { sign(p384, it) } },
        )
        val spki = TestPki.ecKey().public.encoded
        val other = TestPki.ecKey()
        assertEquals(
            ErrorCodes.KEY_FAILURE,
            codeOf { Pkcs10.create(spki) { sign(other, it) } },
        )
        assertEquals(
            ErrorCodes.KEY_FAILURE,
            codeOf { Pkcs10.create(spki) { ByteArray(3) } },
        )
    }

    // --- issued certificate ---

    @Test
    fun issuedCertificateMustMatchKeyIdentityUsageAndIssuer() {
        val ca = TestPki.authority()
        val key = TestPki.ecKey()
        val id = UUID.randomUUID().toString()
        val now = System.currentTimeMillis()
        val caDer = ca.certificate.encoded

        fun check(cert: ByteArray, keySpki: ByteArray = key.public.encoded, caCert: ByteArray = caDer) =
            DeviceCertificate.verifyIssued(cert, caCert, keySpki, id, now)

        val good = TestPki.deviceCertificate(ca, key.public, id).encoded
        check(good)

        assertEquals(
            ErrorCodes.CERT_KEY_MISMATCH,
            codeOf { check(good, keySpki = TestPki.ecKey().public.encoded) },
        )
        val expired = TestPki.deviceCertificate(
            ca, key.public, id, notBefore = Date(now - 10_000), notAfter = Date(now - 2_000),
        )
        assertEquals(ErrorCodes.CERT_EXPIRED, codeOf { check(expired.encoded) })

        val other = UUID.randomUUID().toString()
        val impostor = TestPki.authority()
        val invalid = mapOf(
            "other CN and SAN" to TestPki.deviceCertificate(ca, key.public, other),
            "other SAN" to TestPki.deviceCertificate(ca, key.public, id, sanDeviceId = other),
            "serverAuth" to TestPki.deviceCertificate(
                ca, key.public, id, purpose = KeyPurposeId.id_kp_serverAuth,
            ),
            // Same issuer name but another CA key: only the signature check can tell.
            "wrong CA key" to TestPki.deviceCertificate(impostor, key.public, id),
            "other issuer name" to TestPki.deviceCertificate(
                ca, key.public, id, issuerName = "CN=Other",
            ),
            "far future" to TestPki.deviceCertificate(
                ca, key.public, id, notBefore = Date(now + 2L * 24 * 60 * 60_000),
            ),
        )
        for ((name, cert) in invalid) {
            assertEquals(name, ErrorCodes.CERT_INVALID, codeOf { check(cert.encoded) })
        }
        assertEquals("trailing", ErrorCodes.CERT_INVALID, codeOf { check(good + 0) })
        assertEquals("garbage", ErrorCodes.CERT_INVALID, codeOf { check(ByteArray(5)) })
        assertEquals("leaf as CA", ErrorCodes.CERT_INVALID, codeOf { check(good, caCert = good) })
    }

    // --- endpoints ---

    @Test
    fun onlyStrictTlsEndpointsAreAccepted() {
        assertEquals(
            "https://192.168.0.10:18443/v1/ws",
            Endpoints.service("wss://192.168.0.10:18443/v1/ws").toString(),
        )
        assertEquals("https://[::1]:8443/", Endpoints.pairing("https://[::1]:8443").toString())
        val badPairing = listOf(
            "http://h:1", "wss://h:1", "HTTPS://h:1", "https://h", "https://h:0", "https://h:65536",
            "https://u@h:1", "https://u:p@h:1", "https://h:1/x", "https://h:1?x", "https://h:1#x",
            "https://:1", "https://h:1\n", " https://h:1", "https://h:1/../x", "https://h\\@e:1",
            "https://" + "a".repeat(600) + ":1", "file:///etc/hosts", "",
        )
        for (text in badPairing) {
            assertEquals(text, ErrorCodes.INVALID_ARGUMENT, codeOf { Endpoints.pairing(text) })
        }
        val badService = listOf(
            "ws://h:1/v1/ws", "https://h:1/v1/ws", "wss://h/v1/ws", "wss://h:1/../x",
            "wss://h:1/%2e%2e/x", "wss://h:1//x", "wss://h:1/v1/ws?token=1", "wss://u@h:1/v1/ws",
        )
        for (text in badService) {
            assertEquals(text, ErrorCodes.INVALID_ARGUMENT, codeOf { Endpoints.service(text) })
        }
    }

    @Test
    fun explicitPort443IsAcceptedAndAMissingPortIsNot() {
        for (host in listOf("192.168.0.10", "[2001:db8::1]", "bridge.example")) {
            val pairing = Endpoints.pairing("https://$host:443")
            assertEquals(443, pairing.port)
            assertEquals(host.removeSurrounding("[", "]"), pairing.host)
            val service = Endpoints.service("wss://$host:443/v1/ws")
            assertEquals(443, service.port)
            assertEquals("/v1/ws", service.encodedPath)
            for (text in listOf("https://$host", "https://$host:", "https://$host/")) {
                assertEquals(text, ErrorCodes.INVALID_ARGUMENT, codeOf { Endpoints.pairing(text) })
            }
            for (text in listOf("wss://$host", "wss://$host:/v1/ws", "wss://$host/v1/ws")) {
                assertEquals(text, ErrorCodes.INVALID_ARGUMENT, codeOf { Endpoints.service(text) })
            }
        }
    }

    // --- WebSocket limits ---

    private fun frame(b0: Int, length: Long): ByteArray = when {
        length < 126 -> byteArrayOf(b0.toByte(), length.toByte())
        length < 65536 ->
            byteArrayOf(b0.toByte(), 126, (length shr 8).toByte(), length.toByte())
        else -> byteArrayOf(b0.toByte(), 127) + ByteArray(8) { (length shr (56 - 8 * it)).toByte() }
    }

    @Test
    fun scannerCountsFragmentsAndIgnoresControlFrames() {
        // Text(600) + ping(5) + continuation(400, FIN), then a new message: each within 1000.
        // Control payloads are not text, so 0xff is fine there.
        val stream = frame(0x01, 600) + ByteArray(600) { 0x7f } +
            frame(0x89, 5) + ByteArray(5) { -1 } +
            frame(0x80, 400) + ByteArray(400) { 0x7f } +
            frame(0x81, 1000) + ByteArray(1000)
        WebSocketFrameScanner(1000).accept(stream)
        // The same stream one byte at a time, so every header is split.
        WebSocketFrameScanner(1000).let { s -> stream.forEach { s.accept(byteArrayOf(it)) } }

        assertThrows(ProtocolException::class.java) {
            WebSocketFrameScanner(1000)
                .accept(frame(0x01, 600) + ByteArray(600) + frame(0x80, 401))
        }
    }

    @Test
    fun scannerRejectsIllegalHeaders() {
        val bad = listOf(
            frame(0x81, 1001), // too large
            frame(0x81, 1L shl 40),
            frame(0x81, Long.MIN_VALUE.inv()),
            byteArrayOf(0x81.toByte(), 127, -1, -1, -1, -1, -1, -1, -1, -1), // top bit set
            frame(0xc1, 1), // RSV1 (compression)
            byteArrayOf(0x81.toByte(), 0x81.toByte()), // masked
        )
        for (bytes in bad) {
            assertThrows(ProtocolException::class.java) {
                WebSocketFrameScanner(1000).accept(bytes)
            }
        }
        assertThrows(ProtocolException::class.java) {
            WebSocketFrameScanner(1000, maxFragments = 3).let { s ->
                s.accept(frame(0x01, 0))
                repeat(3) { s.accept(frame(0x00, 0)) }
            }
        }
    }

    @Test
    fun utf8ValidatorAgreesWithTheStrictJdkDecoder() {
        // Every boundary in the UTF-8 grammar, in all sequences of up to four bytes.
        val edges = intArrayOf(
            0x00, 0x7f, 0x80, 0x8f, 0x90, 0x9f, 0xa0, 0xbf, 0xc0, 0xc1, 0xc2, 0xdf,
            0xe0, 0xe1, 0xec, 0xed, 0xee, 0xef, 0xf0, 0xf1, 0xf3, 0xf4, 0xf5, 0xff,
        )

        fun jdkAccepts(b: ByteArray) = try {
            Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(b))
            true
        } catch (_: CharacterCodingException) {
            false
        }

        fun weAccept(b: ByteArray) = try {
            Utf8Validator().apply {
                accept(b, 0, b.size)
                finish()
            }
            true
        } catch (_: ProtocolException) {
            false
        }

        fun check(prefix: ByteArray) {
            if (jdkAccepts(prefix) != weAccept(prefix)) {
                throw AssertionError(prefix.joinToString(" ") { "%02x".format(it) })
            }
            if (prefix.size < 4) edges.forEach { check(prefix + it.toByte()) }
        }
        check(ByteArray(0))
    }

    @Test
    fun scannerChecksTextAcrossFramesAndResetsForEachMessage() {
        val euro = "\u20ac".toByteArray() // 3 bytes
        val valid = frame(0x01, 1) + euro.copyOf(1) +
            frame(0x89, 1) + byteArrayOf(-1) +
            frame(0x00, 0) +
            frame(0x80, 2) + euro.copyOfRange(1, 3) +
            frame(0x82, 1) + byteArrayOf(-1) + // binary messages are not text
            frame(0x81, 3) + euro
        WebSocketFrameScanner(1000).accept(valid)
        WebSocketFrameScanner(1000).let { s -> valid.forEach { s.accept(byteArrayOf(it)) } }

        val invalid = listOf(
            frame(0x81, 1) + byteArrayOf(-1),
            frame(0x81, 2) + euro.copyOf(2), // cut off at the end of the message
            frame(0x01, 2) + euro.copyOf(2) + frame(0x80, 0), // same, with an empty last frame
            frame(0x01, 1) + euro.copyOf(1) + frame(0x80, 1) + byteArrayOf(0x41),
        )
        for (bytes in invalid) {
            assertThrows(ProtocolException::class.java) {
                WebSocketFrameScanner(1000).accept(bytes)
            }
        }
    }

    @Test
    fun inboundGateBoundsMessagesAndBytes() {
        val byCount = InboundGate(maxMessages = 2, maxBytes = 1000)
        assertTrue(byCount.acquire(1, 0))
        assertTrue(byCount.acquire(1, 0))
        assertFalse(byCount.acquire(1, 10))
        byCount.ack()
        assertTrue(byCount.acquire(1, 0))

        val byBytes = InboundGate(maxMessages = 100, maxBytes = 1000)
        assertTrue(byBytes.acquire(900, 0))
        assertFalse(byBytes.acquire(101, 10))
        // Extra acknowledgements must not create credit.
        repeat(5) { byBytes.ack() }
        assertTrue(byBytes.acquire(1000, 0))
        assertFalse(byBytes.acquire(1, 0))

        byBytes.close()
        byBytes.ack()
        assertFalse(byBytes.acquire(1, 0))
    }
}
