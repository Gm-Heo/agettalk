package io.initl.agettalk.security

import android.os.Build
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.util.UUID
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder
import org.bouncycastle.pkcs.PKCS10CertificationRequest
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Real Android Keystore key and the platform's Conscrypt TLS, against a local TLS 1.3 server.
 *
 * Must run on a **physical phone** (steps in ADR-0005). With a software-backed key, as on most
 * emulators, these tests fail on purpose: such a run is not evidence of hardware protection.
 * They use random bridge ids and a separate record folder, so existing pairings are unaffected.
 */
@RunWith(AndroidJUnit4::class)
class HardwareKeyTlsTest {
    private val keys = AndroidDeviceKeys()
    private val bridgeId = UUID.randomUUID().toString()
    private val alias =
        KeyAliases.prefixFor(bridgeId) + UUID.randomUUID().toString().replace("-", "")
    private val serverKey = TestPki.ecKey()
    private val pin = SpkiPin.parse(SpkiPin.fingerprintOf(serverKey.public.encoded))
    private val ca = TestPki.authority()
    private lateinit var dir: File
    private lateinit var manager: CredentialManager
    private lateinit var key: DeviceKeyInfo

    @Before
    fun setUp() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        dir = File(context.cacheDir, "hardware-key-test-$bridgeId")
        manager = CredentialManager(keys, CredentialStore(dir, CredentialStore::fsyncDirectory))
        key = manager.ensureKey(alias)
        Log.i(
            "AgettalkHwTest",
            "securityLevel=${key.level.wire} api=${Build.VERSION.SDK_INT} " +
                "device=${Build.MANUFACTURER} ${Build.MODEL}",
        )
    }

    @After
    fun tearDown() {
        manager.remove(bridgeId)
        dir.deleteRecursively()
        assertNull(keys.info(alias))
    }

    /** Takes the production path: every check in `commit`, then `identityFor`. */
    private fun pairedIdentity(): DeviceIdentity {
        val deviceId = UUID.randomUUID().toString()
        val cert = TestPki.deviceCertificate(ca, Pkcs10.publicKey(key.spki), deviceId)
        manager.commit(
            bridgeId, alias, pin, deviceId, "wss://127.0.0.1:1/v1/ws",
            cert.encoded, ca.certificate.encoded,
        )
        return manager.identityFor(alias, pin)
    }

    private fun server() = TestTlsServer(
        TestPki.serverCertificate(serverKey), serverKey.private, ca.certificate,
    ) { x ->
        x.upgradeToWebSocket()
        x.output.write(byteArrayOf(0x81.toByte(), 2, 'h'.code.toByte(), 'i'.code.toByte()))
        x.output.write(byteArrayOf(0x88.toByte(), 2, 0x03, 0xe8.toByte())) // close 1000
        x.output.flush()
        x.input.read()
    }

    @Test
    fun osReportsHardwareBackingAndTheKeyHandleHasNoEncodedForm() {
        assertTrue("level=${key.level.wire}", key.level.hardwareBacked)
        assertTrue(Pkcs10.isP256Spki(key.spki))
        val handle = keys.privateKey(alias)
        assertNull(handle.encoded)
        assertNull(handle.format)
    }

    /** A failed sync only keeps the old key, so nothing else would reveal it. */
    @Test
    fun directoryFsyncIsAllowedHere() {
        assertTrue(dir.mkdirs())
        CredentialStore.fsyncDirectory(dir)
        CredentialStore.fsyncDirectory(dir.parentFile!!)
    }

    @Test
    fun csrIsSignedByTheKeystoreKey() {
        val csr = PKCS10CertificationRequest(manager.createCsr(alias))
        assertArrayEquals(key.spki, csr.subjectPublicKeyInfo.encoded)
        val verifier = JcaContentVerifierProviderBuilder().build(Pkcs10.publicKey(key.spki))
        assertTrue(csr.isSignatureValid(verifier))
    }

    @Test
    fun keystoreKeyAuthenticatesTls13ClientWithoutResumption() = server().use { s ->
        val identity = pairedIdentity()
        repeat(2) {
            val listener = RecordingListener()
            MtlsWebSocket("wss://127.0.0.1:${s.port}/v1/ws", pin, identity, listener)
            assertEquals("open", listener.next())
            assertEquals("text:hi", listener.next())
            assertEquals("end:1000:null", listener.next())
            s.awaitConnection().let {
                assertEquals("TLSv1.3", it.protocol)
                assertArrayEquals(
                    key.spki,
                    Der.spkiFromCertificate(it.clientChain.single().encoded),
                )
            }
        }
        // A resumed session would have skipped the client-certificate check.
        assertEquals(2, s.clientCertificateChecks.get())
    }

    @Test
    fun wrongPinSendsNoApplicationBytes() = server().use { s ->
        val wrongPin = SpkiPin.parse(SpkiPin.fingerprintOf(TestPki.ecKey().public.encoded))
        val listener = RecordingListener()
        MtlsWebSocket("wss://127.0.0.1:${s.port}/v1/ws", wrongPin, pairedIdentity(), listener)
        assertEquals("end:null:${ErrorCodes.PIN_MISMATCH}", listener.next())
        s.awaitConnection().let {
            assertFalse(it.handshakeCompleted)
            assertEquals(0, it.applicationBytes)
        }
        assertEquals(0, s.clientCertificateChecks.get())
    }

    @Test
    fun copiedCertificateWithoutItsKeyIsRejected() = TestTlsServer(
        TestPki.serverCertificate(serverKey), TestPki.ecKey().private, ca.certificate,
    ) { it.http("200 OK", "{}") }.use { s ->
        val listener = RecordingListener()
        MtlsWebSocket("wss://127.0.0.1:${s.port}/v1/ws", pin, pairedIdentity(), listener)
        assertTrue(listener.next().startsWith("end:null:"))
        s.awaitConnection().let {
            assertFalse(it.handshakeCompleted)
            assertEquals(0, it.applicationBytes)
        }
    }
}
