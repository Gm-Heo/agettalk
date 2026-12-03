package io.initl.agettalk.security

import java.io.File
import java.security.KeyPair
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.time.Instant
import java.util.Base64
import java.util.UUID
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.RuleChain
import org.junit.rules.Timeout

/**
 * The production Kotlin client against the **real Rust bridge**. Opt-in: ADR-0005 has the
 * command. Without the setting, every test here is skipped.
 *
 * Production code: pinned TLS, the SPKI connection, the pairing calls, the CSR, certificate
 * validation and storage ([CredentialManager]), and WSS over mTLS.
 *
 * **Not covered:** Android's Conscrypt and Keystore (this uses the JDK's TLS and [SoftwareKeys]),
 * directory fsync, platform channels, and everything in Dart. In the app, Dart builds and parses
 * the JSON, enforces the order of the steps, computes the code and checks what the user typed.
 * [Attempt] and [PairingHash] only stand in for that here.
 *
 * Assertions never put the token, a request body, a nonce or a code in their messages.
 */
class BridgeInteropTest {
    private val sandbox = BridgeSandbox()

    /** The sandbox is outermost, so it also cleans up after a timeout. */
    @get:Rule
    val rules: RuleChain = RuleChain.outerRule(sandbox).around(Timeout.seconds(120))

    private val sockets = mutableListOf<MtlsWebSocket>()

    @After
    fun closeSockets() = sockets.forEach { it.cancel() }

    // --- Scenarios ---

    @Test
    fun fullPairingThenWssOverMtls() {
        val bridge = sandbox.start()
        assertTrue(bridge.firstRun)
        val phone = Phone("a")
        val qr = openPairing(bridge)
        assertEquals("wss://127.0.0.1:${bridge.servicePort}/v1/ws", qr.endpoint)

        // More than the bridge's 4 pairing slots and its limit of 5 failures. These connections
        // must give their slot back and must not count as failures (PROTOCOL.md §2 step 1).
        repeat(6) {
            val spki = PairingClient.serverKey(qr.pairingEndpoint, qr.pin)
            assertEquals(bridge.fingerprint, SpkiPin.fingerprintOf(spki))
        }
        assertTrue("no pending pairing" in bridge.run("pending"))

        val attempt = Attempt(qr, phone)
        attempt.submitCsr()
        assertNoCode(bridge, attempt)
        assertEquals("awaiting_reveal", attempt.statusText())
        val beforeReveal = bridge.history.toList()

        attempt.reveal()
        val code = codeOnPc(bridge, attempt)
        assertTrue("the PC and the phone have different codes", code == attempt.sas())
        // As a separate word: timestamps, ids and tokens can contain the same digits.
        val wholeCode = Regex("(?<![\\w.-])$code(?![\\w.-])")
        assertFalse(
            "the PC printed the code before the reveal",
            beforeReveal.any { wholeCode.containsMatchIn(it) },
        )
        val pending = attempt.status()
        assertEquals("pending_approval", jsonString(pending, "status"))
        assertFalse("certificate before approval", "certificateDer" in pending)

        val deviceId = approve(bridge, attempt)
        val first = attempt.storeCertificate(deviceId)
        // PROTOCOL.md §2.1: the result is sent 3 times in all, the first plus exactly 2 repeats.
        repeat(APPROVAL_REPEATS) { assertSameApproval(first, attempt.fetchApproved()) }
        // After that the bridge closes the listener.
        awaitPairingClosed(attempt)

        val record = phone.credentials.get(bridge.bridgeId)!!
        assertEquals(deviceId, record.deviceId)
        assertEquals(qr.endpoint, record.serviceEndpoint)
        assertConnects(phone, bridge)
    }

    @Test
    fun afterTheFirstApprovedResponseOnlyTheRepeatsAreServed() {
        val bridge = sandbox.start()
        val phone = Phone("a")
        val qr = openPairing(bridge)
        val attempt = Attempt(qr, phone)
        attempt.submitCsr()
        val deviceId = finishPairingWithoutFetching(bridge, attempt)
        val first = attempt.fetchApproved()
        assertEquals(deviceId, first.deviceId)

        // The session is only waiting for the repeats now (PROTOCOL.md §2.1).
        assertError(410, "pairing.closed", attempt.sendCsr())
        assertError(410, "pairing.closed", attempt.sendReveal())

        // Not counted, whatever the number: 5 failures would close the session, and closing it
        // would withdraw the approved device.
        val wrong = base64Url(newNonce())
        repeat(6) { assertError(401, "pairing.unauthorized", attempt.sendStatus(wrong)) }
        assertSameApproval(first, attempt.fetchApproved())
        assertError(401, "pairing.unauthorized", attempt.sendStatus(wrong))
        // The wrong tokens did not use up the last repeat either.
        val last = attempt.fetchApproved()
        assertSameApproval(first, last)
        attempt.storeApproved(last)

        awaitPairingClosed(attempt)
        val devices = deviceLines(bridge)
        assertEquals(1, devices.size)
        assertTrue("the device was withdrawn", " revoked=false " in devices.single())
        assertEquals(deviceId, phone.credentials.get(bridge.bridgeId)!!.deviceId)
        assertConnects(phone, bridge)
    }

    @Test
    fun wrongPinSendsNoToken() {
        val bridge = sandbox.start()
        val qr = openPairing(bridge)
        val attempt = Attempt(qr, Phone("a"))
        val wrong = SpkiPin.parse(SpkiPin.fingerprintOf(TestPki.ecKey().public.encoded))

        assertPinMismatch { PairingClient.serverKey(qr.pairingEndpoint, wrong) }
        // The complete, valid request. If it had arrived, it would have used up the token.
        assertPinMismatch {
            PairingClient.submitCsr(qr.pairingEndpoint, wrong, attempt.csrBody)
        }
        assertTrue("no pending pairing" in bridge.run("pending"))
        attempt.submitCsr()

        // The same for the reveal: it is valid too, so it would have produced a code.
        assertPinMismatch {
            PairingClient.reveal(qr.pairingEndpoint, wrong, qr.token, attempt.revealBody())
        }
        assertNoCode(bridge, attempt)
        assertPinMismatch {
            PairingClient.status(qr.pairingEndpoint, wrong, attempt.pairingId, qr.token)
        }
        assertEquals("awaiting_reveal", attempt.statusText())
    }

    @Test
    fun approvalBeforeTheRevealIsRefusedAndPairingContinues() {
        val bridge = sandbox.start()
        val phone = Phone("a")
        val attempt = Attempt(openPairing(bridge), phone)
        attempt.submitCsr()

        val refused = bridge.run("approve ${attempt.pairingId}")
        assertTrue(
            "the early approval was not refused as expected",
            refused.any {
                it.startsWith("approve failed:") && "has not proven its commitment" in it
            },
        )
        assertEquals(0, deviceLines(bridge).size)
        assertNoCode(bridge, attempt)
        assertEquals("awaiting_reveal", attempt.statusText())

        finishPairing(bridge, attempt)
        assertEquals(1, deviceLines(bridge).size)
        assertConnects(phone, bridge)
    }

    @Test
    fun mismatchedRevealClosesTheSession() {
        val bridge = sandbox.start()
        val attempt = Attempt(openPairing(bridge), Phone("a"))
        attempt.submitCsr()

        assertError(401, "pairing.commitment_mismatch", attempt.sendReveal(newNonce()))

        // Checked on the console too: the phone may just find the listener already closed.
        assertTrue("no pending pairing" in bridge.run("pending"))
        val approval = bridge.run("approve ${attempt.pairingId}")
        assertTrue("approve failed: the pairing session is closed" in approval)
        // Even the right value is too late.
        awaitPairingClosed(attempt) { attempt.sendReveal() }
        assertEquals(0, deviceLines(bridge).size)
    }

    @Test
    fun reusedTokenIsRefused() {
        val bridge = sandbox.start()
        val qr = openPairing(bridge)
        val phone = Phone("a")
        val first = Attempt(qr, phone)
        first.submitCsr()

        // A different key and commitment, valid except for the used token.
        val second = Attempt(qr, Phone("b"))
        assertError(401, "pairing.already_used", second.sendCsr())
        assertEquals("awaiting_reveal", first.statusText())
        finishPairing(bridge, first)
        assertEquals(1, deviceLines(bridge).size)
        assertConnects(phone, bridge)

        // The used token does not work in a later pairing session either.
        val later = openPairing(bridge)
        assertFalse("the token was repeated", later.token == qr.token)
        val stale = Attempt(later.withToken(qr.token), Phone("c"))
        assertError(401, "pairing.unauthorized", stale.sendCsr())
        Attempt(later, Phone("d")).submitCsr()
    }

    @Test
    fun rejectionReachesThePhone() {
        val bridge = sandbox.start()
        for (revealed in listOf(false, true)) {
            val phone = Phone("revealed-$revealed")
            val attempt = Attempt(openPairing(bridge), phone)
            attempt.submitCsr()
            if (revealed) attempt.reveal()

            assertTrue("rejected" in bridge.run("reject ${attempt.pairingId}"))
            val status = attempt.status()
            assertEquals("rejected", jsonString(status, "status"))
            assertFalse("certificate after a rejection", "certificateDer" in status)
            awaitPairingClosed(attempt)
            assertNull(phone.credentials.get(bridge.bridgeId))
        }
        assertEquals(0, deviceLines(bridge).size)
    }

    @Test
    fun revocationClosesTheConnectionAndBlocksReconnecting() {
        val bridge = sandbox.start()
        val revoked = Phone("revoked")
        val other = Phone("other")
        val revokedId = pair(bridge, revoked)
        pair(bridge, other)
        val revokedEvents = assertConnects(revoked, bridge).events
        val otherConnection = assertConnects(other, bridge)

        revoke(bridge, revokedId)
        assertEquals("end:4401:null", revokedEvents.next())
        assertRefusedAsRevoked(revoked, bridge)

        // So it is this device that is refused, not every connection.
        otherConnection.requestRooms()
        assertConnects(other, bridge)
    }

    @Test
    fun emergencyLockClosesConnectionsUntilUnlockedLocally() {
        val bridge = sandbox.start()
        val phone = Phone("a")
        pair(bridge, phone)
        val events = assertConnects(phone, bridge).events

        val lock = lock(bridge)
        assertTrue("the lock did not cut a connection", lock.cut > 0)
        assertEquals("end:4408:null", events.next())
        repeat(2) {
            val mark = bridge.history.size
            assertRefused(phone, bridge)
            bridge.awaitLog(mark, "connection refused: emergency lock")
        }
        val pairing = bridge.run("pair")
        assertTrue("cannot start pairing: emergency lock is active" in pairing)

        unlock(bridge, lock.epoch)
        assertConnects(phone, bridge)
    }

    @Test
    fun savedEmergencyLockSurvivesARestartUntilUnlocked() {
        val first = sandbox.start()
        val phone = Phone("a")
        pair(first, phone)
        assertConnects(phone, first)
        // lock() returns only after the console reported "saved", not just "Saving...".
        val lock = lock(first)
        first.quit()

        val second = sandbox.start(first.servicePort)
        assertFalse("the bridge created a new identity", second.firstRun)
        assertTrue(
            "the lock was not reported as kept",
            second.startupLines.any {
                it.startsWith("EMERGENCY LOCK IS ACTIVE (kept from before the restart)")
            },
        )
        // The number is not kept across a restart, so this is whatever the console shows now.
        val shown = shownSavedLock(second)
        val mark = second.history.size
        assertRefused(phone, second)
        second.awaitLog(mark, "connection refused: emergency lock")
        assertTrue(
            "cannot start pairing: emergency lock is active" in second.run("pair"),
        )

        unlock(second, shown)
        assertTrue("not unlocked", "not locked" in second.run("status"))
        assertConnects(phone, second)
    }

    @Test
    fun cancelledSessionRevokesAnApprovedDeviceThatWasNeverFetched() {
        val bridge = sandbox.start()
        val phone = Phone("a")
        val attempt = Attempt(openPairing(bridge), phone)
        attempt.submitCsr()
        val deviceId = finishPairingWithoutFetching(bridge, attempt)
        // Approved and saved, but the phone never asked for the result.
        assertTrue(" revoked=false " in deviceLines(bridge).single())

        val output = bridge.run("cancel")
        assertTrue("pairing cancelled" in output)
        assertRevocationSaved(output, deviceId, "withdrawing unused device")
        val devices = deviceLines(bridge)
        assertEquals(1, devices.size)
        assertTrue(devices.single().startsWith("$deviceId "))
        assertTrue("the device is not revoked", " revoked=true " in devices.single())
        awaitPairingClosed(attempt)
        assertNull(phone.credentials.get(bridge.bridgeId))
    }

    @Test
    fun restartKeepsThePinAndTheDevices() {
        val first = sandbox.start()
        assertTrue(first.firstRun)
        val active = Phone("active")
        val revoked = Phone("revoked")
        pair(first, active)
        val revokedId = pair(first, revoked)
        assertConnects(active, first)
        assertConnects(revoked, first)
        revoke(first, revokedId)
        first.quit()

        // The phones stored the service address, so the port must stay the same.
        val second = sandbox.start(first.servicePort)
        assertFalse("the bridge created a new identity", second.firstRun)
        assertEquals(first.bridgeId, second.bridgeId)
        assertEquals(first.fingerprint, second.fingerprint)

        // Like restarting the app: the credential comes from the stored file.
        active.restart()
        revoked.restart()
        assertConnects(active, second)
        assertRefusedAsRevoked(revoked, second)
    }

    // --- PC side ---

    private class Qr(
        val bridgeId: String,
        val endpoint: String,
        val pairingEndpoint: String,
        val pin: SpkiPin,
        val token: String,
    ) {
        fun withToken(other: String) = Qr(bridgeId, endpoint, pairingEndpoint, pin, other)
    }

    private fun openPairing(bridge: BridgeConsole): Qr {
        val json = bridge.run("pair").singleOrNull { it.startsWith("{\"v\":1,") }
            ?: throw AssertionError("'pair' did not print one QR payload")
        val pin = jsonString(json, "serverKeyFingerprint")
        assertEquals(bridge.fingerprint, pin)
        assertEquals(bridge.bridgeId, jsonString(json, "bridgeId"))
        return Qr(
            bridge.bridgeId,
            jsonString(json, "endpoint"),
            jsonString(json, "pairingEndpoint"),
            SpkiPin.parse(pin),
            jsonString(json, "pairingToken"),
        )
    }

    /** The PC knows about the request, but shows no code and does not suggest approving. */
    private fun assertNoCode(bridge: BridgeConsole, attempt: Attempt) {
        val output = bridge.run("pending")
        assertTrue(output.any { it.startsWith("pairingId=${attempt.pairingId} ") })
        assertTrue(output.any { "There is no code yet" in it })
        assertFalse("a code before the reveal", output.any { "Code:" in it })
        assertFalse("approval suggested too early", output.any { "approve " in it })
    }

    private fun codeOnPc(bridge: BridgeConsole, attempt: Attempt): String {
        val output = bridge.run("pending")
        assertTrue(output.any { it.startsWith("pairingId=${attempt.pairingId} ") })
        val pattern = Regex("  Code: (\\d{6})")
        return output.mapNotNull { pattern.matchEntire(it)?.groupValues?.get(1) }.singleOrNull()
            ?: throw AssertionError("the PC does not show exactly one code")
    }

    /**
     * `run` returns only after every earlier result was printed. Still, the immediate line
     * ("approving: saving the registration...") is not the result: this needs the line that says
     * the device was approved, after it.
     */
    private fun approve(bridge: BridgeConsole, attempt: Attempt): String {
        val output = bridge.run("approve ${attempt.pairingId}")
        val pattern = Regex("approved device ([0-9a-f-]{36})")
        val index = output.indexOfFirst { pattern.matches(it) }
        if (index < 0) throw AssertionError("the approval failed")
        assertTrue(
            "no immediate line before the result",
            output.take(index).contains("approving: saving the registration..."),
        )
        return pattern.matchEntire(output[index])!!.groupValues[1]
    }

    /** The immediate line, then the line that says it was saved. Neither alone is enough. */
    private fun assertRevocationSaved(output: List<String>, deviceId: String, what: String) {
        val immediate = output.indexOf("$what $deviceId: access is cut off now. Saving...")
        val saved = output.indexOf("  $deviceId: saved")
        assertTrue("no immediate line for $what", immediate >= 0)
        assertTrue("$what was not reported as saved", saved > immediate)
        assertTrue("no result line", output.subList(immediate, saved).contains("revoke: Revoked"))
        assertFalse("a warning", output.any { it.startsWith("WARNING:") })
    }

    private fun revoke(bridge: BridgeConsole, deviceId: String) =
        assertRevocationSaved(bridge.run("revoke $deviceId"), deviceId, "revoking")

    private class Lock(val epoch: Long, val cut: Int)

    /** "LOCKED NOW ... Saving..." is only the start: this waits for "emergency lock #N: saved". */
    private fun lock(bridge: BridgeConsole): Lock {
        val output = bridge.run("lock")
        val cutPattern = Regex("emergency lock: (\\d+) connection\\(s\\) cut")
        val nowPattern = Regex("\\s*LOCKED NOW \\(lock #(\\d+)\\)\\. Saving\\.\\.\\.")
        val cut = output.mapNotNull { cutPattern.matchEntire(it)?.groupValues?.get(1) }
            .singleOrNull()?.toInt() ?: throw AssertionError("no 'connection(s) cut' line")
        val now = output.indexOfFirst { nowPattern.matches(it) }
        if (now < 0) throw AssertionError("no immediate lock line")
        val epoch = nowPattern.matchEntire(output[now])!!.groupValues[1].toLong()
        val saved = output.indexOf("emergency lock #$epoch: saved")
        assertTrue("the lock was not reported as saved", saved > now)
        assertFalse("a warning", output.any { it.startsWith("WARNING:") })
        assertEquals("status shows another lock", epoch, shownSavedLock(bridge))
        return Lock(epoch, cut)
    }

    /** The lock number that `status` shows for a lock that is saved. `unlock` applies to it. */
    private fun shownSavedLock(bridge: BridgeConsole): Long {
        val status = bridge.run("status")
        val pattern =
            Regex("EMERGENCY LOCK #(\\d+) IS ACTIVE \\(saved: it also applies after a restart\\)")
        return status.mapNotNull { pattern.matchEntire(it)?.groupValues?.get(1) }.singleOrNull()
            ?.toLong()
            ?: throw AssertionError(
                "the lock is not shown as saved: " +
                    status.filter { "EMERGENCY LOCK" in it || it == "not locked" },
            )
    }

    /** `unlock` applies to the lock the console showed last. It prints which one it lifted. */
    private fun unlock(bridge: BridgeConsole, epoch: Long) {
        val output = bridge.run("unlock")
        assertTrue("emergency lock lifted" in output)
        assertTrue("  (lock #$epoch)" in output)
    }

    private fun deviceLines(bridge: BridgeConsole): List<String> =
        bridge.run("devices").filter { " revoked=" in it && " notAfter=" in it }

    // --- Phone side ---

    /**
     * Stands in for Android Keystore, and is the only fake in the key handling. It must report
     * a hardware level because [CredentialManager] refuses anything else, so these tests say
     * nothing about hardware protection.
     */
    private class SoftwareKeys : DeviceKeys {
        private val pairs = LinkedHashMap<String, KeyPair>()

        override fun aliases() = pairs.keys.toList()

        override fun generate(alias: String) {
            check(alias !in pairs)
            pairs[alias] = TestPki.ecKey()
        }

        override fun info(alias: String) = pairs[alias]?.let {
            DeviceKeyInfo(it.public.encoded, KeySecurityLevel.TRUSTED_ENVIRONMENT)
        }

        override fun privateKey(alias: String): PrivateKey =
            pairs[alias]?.private ?: fail(ErrorCodes.KEY_MISSING)

        override fun signSha256(alias: String, message: ByteArray): ByteArray =
            Signature.getInstance("SHA256withECDSA").run {
                initSign(privateKey(alias))
                update(message)
                sign()
            }

        override fun delete(alias: String) {
            pairs.remove(alias)
        }
    }

    private inner class Phone(name: String) {
        private val keys = SoftwareKeys()
        private val dir = File(sandbox.root, "phone-$name")

        var credentials = load()
            private set

        /** Keeps the keys, as Keystore does, and reads everything else from disk again. */
        fun restart() {
            credentials = load()
        }

        // Directory fsync needs Android's `Os`.
        private fun load() = CredentialManager(keys, CredentialStore(dir) {})

        fun connect(bridge: BridgeConsole): Connection {
            val record = credentials.get(bridge.bridgeId) ?: throw AssertionError("not paired")
            val identity = credentials.identityFor(record.keyAlias, record.pin)
            val listener = RecordingListener()
            val socket = MtlsWebSocket(record.serviceEndpoint, record.pin, identity, listener)
            sockets += socket
            return Connection(socket, listener, record)
        }
    }

    private class Connection(
        private val socket: MtlsWebSocket,
        val events: RecordingListener,
        val record: BridgeCredential,
    ) {
        fun nextMessage(): String {
            val event = events.next()
            assertTrue("expected a message, got $event", event.startsWith("text:"))
            socket.ack()
            return event.removePrefix("text:")
        }

        fun requestRooms() {
            val requestId = UUID.randomUUID().toString()
            val sent = socket.send(
                """{"protocolVersion":1,"eventId":"${UUID.randomUUID()}","type":"room.list",""" +
                    """"roomId":null,"sessionId":null,"clientRequestId":"$requestId",""" +
                    """"sequence":null,"timestamp":"${Instant.now()}","payload":{}}""",
            )
            assertTrue("room.list was not sent", sent)
            val reply = nextMessage()
            assertEquals("room.list.result", jsonString(reply, "type"))
            assertEquals(requestId, jsonString(reply, "clientRequestId"))
            assertTrue("no room list in $reply", "\"payload\":{\"rooms\":[]}" in reply)
        }
    }

    /** What an `approved` status response carries (without the permissions). */
    private class Approved(
        val deviceId: String,
        val serviceEndpoint: String,
        val certificate: ByteArray,
        val caCertificate: ByteArray,
    )

    /** One pairing attempt, in the order that the app's Dart code enforces. */
    private class Attempt(private val qr: Qr, private val phone: Phone) {
        private val alias =
            KeyAliases.prefixFor(qr.bridgeId) + UUID.randomUUID().toString().replace("-", "")
        private val serverSpki = PairingClient.serverKey(qr.pairingEndpoint, qr.pin)
        private val deviceSpki = phone.credentials.ensureKey(alias).spki
        private val clientNonce = newNonce()
        private lateinit var serverNonce: ByteArray

        lateinit var pairingId: String
            private set

        val csrBody: ByteArray = run {
            val csr = Base64.getEncoder().encodeToString(phone.credentials.createCsr(alias))
            val commitment =
                PairingHash.commitment(qr.bridgeId, serverSpki, deviceSpki, clientNonce)
            """{"pairingToken":"${qr.token}","csrDer":"$csr","deviceName":"Interop phone",""" +
                """"platform":"android","clientCommitment":"${base64Url(commitment)}"}"""
        }.toByteArray()

        fun revealBody(nonce: ByteArray = clientNonce): ByteArray =
            """{"pairingId":"$pairingId","clientNonce":"${base64Url(nonce)}"}""".toByteArray()

        fun sendCsr() = PairingClient.submitCsr(qr.pairingEndpoint, qr.pin, csrBody)

        fun submitCsr() {
            val body = ok(sendCsr())
            pairingId = jsonString(body, "pairingId")
            serverNonce = Base64.getUrlDecoder().decode(jsonString(body, "serverNonce"))
            assertEquals(32, serverNonce.size)
        }

        fun sendReveal(nonce: ByteArray = clientNonce) =
            PairingClient.reveal(qr.pairingEndpoint, qr.pin, qr.token, revealBody(nonce))

        fun reveal() {
            assertEquals("""{"status":"pending_approval"}""", ok(sendReveal()))
        }

        fun sas() = PairingHash.sas(qr.bridgeId, serverSpki, deviceSpki, clientNonce, serverNonce)

        fun sendStatus(token: String = qr.token) =
            PairingClient.status(qr.pairingEndpoint, qr.pin, pairingId, token)

        fun status(): String = ok(sendStatus())

        fun statusText(): String = jsonString(status(), "status")

        /** Asks for the result, and requires that it is an approval. Stores nothing. */
        fun fetchApproved(): Approved {
            val body = status()
            assertEquals("approved", jsonString(body, "status"))
            return Approved(
                jsonString(body, "deviceId"),
                jsonString(body, "serviceEndpoint"),
                Base64.getDecoder().decode(jsonString(body, "certificateDer")),
                Base64.getDecoder().decode(jsonString(body, "caCertDer")),
            )
        }

        /** Production code checks the certificate before storing it. */
        fun storeApproved(approved: Approved) {
            phone.credentials.commit(
                qr.bridgeId,
                alias,
                qr.pin,
                approved.deviceId,
                approved.serviceEndpoint,
                approved.certificate,
                approved.caCertificate,
            )
        }

        fun storeCertificate(deviceId: String): Approved {
            val approved = fetchApproved()
            assertEquals(deviceId, approved.deviceId)
            storeApproved(approved)
            return approved
        }

        /** Like the app, also checks that the reply came from the server key seen first. */
        private fun ok(reply: PairingReply): String {
            assertArrayEquals(serverSpki, reply.serverSpki)
            if (reply.status != 200) {
                throw AssertionError("HTTP ${reply.status} ${jsonString(text(reply), "error")}")
            }
            return text(reply)
        }
    }

    /** Reveal, compare the codes, approve, and store the certificate. Returns the device id. */
    private fun finishPairing(bridge: BridgeConsole, attempt: Attempt): String =
        finishPairingWithoutFetching(bridge, attempt).also(attempt::storeCertificate)

    /** Like [finishPairing], but the phone does not ask for the result. */
    private fun finishPairingWithoutFetching(bridge: BridgeConsole, attempt: Attempt): String {
        attempt.reveal()
        assertTrue(
            "the PC and the phone have different codes",
            codeOnPc(bridge, attempt) == attempt.sas(),
        )
        return approve(bridge, attempt)
    }

    private fun pair(bridge: BridgeConsole, phone: Phone): String {
        val attempt = Attempt(openPairing(bridge), phone)
        attempt.submitCsr()
        return finishPairing(bridge, attempt)
    }

    private fun assertConnects(phone: Phone, bridge: BridgeConsole): Connection {
        val connection = phone.connect(bridge)
        assertEquals("open", connection.events.next())
        assertEquals(
            bridge.fingerprint,
            SpkiPin.fingerprintOf(connection.events.serverSpki!!),
        )
        val hello = connection.nextMessage()
        assertEquals("hello", jsonString(hello, "type"))
        assertEquals(connection.record.deviceId, jsonString(hello, "deviceId"))
        assertEquals(bridge.bridgeId, jsonString(hello, "bridgeId"))
        connection.requestRooms()
        return connection
    }

    /**
     * Never opens. Depending on timing, the JDK sees the bridge's TLS alert or only the closed
     * connection, so both codes are fine. The callers check the reason in the bridge's log.
     */
    private fun assertRefused(phone: Phone, bridge: BridgeConsole) {
        val event = phone.connect(bridge).events.next()
        val allowed = listOf(ErrorCodes.TLS_FAILURE, ErrorCodes.NET_FAILURE)
        assertTrue("expected a refusal, got $event", event in allowed.map { "end:null:$it" })
    }

    private fun assertRefusedAsRevoked(phone: Phone, bridge: BridgeConsole) {
        val mark = bridge.history.size
        assertRefused(phone, bridge)
        bridge.awaitLog(mark, "tls handshake rejected", "Revoked")
    }

    private fun assertSameApproval(expected: Approved, actual: Approved) {
        assertEquals(expected.deviceId, actual.deviceId)
        assertEquals(expected.serviceEndpoint, actual.serviceEndpoint)
        assertArrayEquals(expected.certificate, actual.certificate)
        assertArrayEquals(expected.caCertificate, actual.caCertificate)
    }

    private fun assertPinMismatch(call: () -> Unit) {
        val e = assertThrows(BridgeSecurityException::class.java) { call() }
        assertEquals(ErrorCodes.PIN_MISMATCH, e.code)
    }

    private fun assertError(status: Int, code: String, reply: PairingReply) {
        assertEquals(status, reply.status)
        assertEquals("""{"error":"$code"}""", text(reply))
    }

    /**
     * The bridge closes the listener shortly after the session. Until then, every reply must be
     * `410 pairing.closed`.
     */
    private fun awaitPairingClosed(
        attempt: Attempt,
        call: () -> PairingReply = attempt::sendStatus,
    ) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(20)
        while (System.nanoTime() < deadline) {
            try {
                assertError(410, "pairing.closed", call())
            } catch (e: BridgeSecurityException) {
                if (e.code == ErrorCodes.NET_FAILURE) return
                // The listener closed during the handshake. Try again.
                assertEquals(ErrorCodes.TLS_FAILURE, e.code)
            }
            Thread.sleep(50)
        }
        throw AssertionError("the pairing listener is still open")
    }

    private companion object {
        /** PROTOCOL.md §2.1: after the first approved response, at most 2 repeats. */
        const val APPROVAL_REPEATS = 2

        fun newNonce() = ByteArray(32).also { SecureRandom().nextBytes(it) }

        fun base64Url(bytes: ByteArray): String =
            Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

        fun text(reply: PairingReply) = reply.body.toString(Charsets.UTF_8)

        /**
         * Just enough for the bridge's compact JSON; `org.json` is only a stub in JVM tests. The
         * field must appear exactly once, without escapes. The message never quotes the JSON.
         */
        fun jsonString(json: String, name: String): String =
            Regex("\"$name\":\"([^\"\\\\]*)\"").findAll(json).singleOrNull()?.groupValues?.get(1)
                ?: throw AssertionError("expected one JSON string '$name'")
    }
}
