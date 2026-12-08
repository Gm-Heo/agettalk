package io.initl.agettalk.security

import java.io.File
import java.io.IOException
import java.security.KeyPair
import java.security.PrivateKey
import java.security.Signature
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** Key and record lifecycle, using software keys that stand in for Keystore. */
class CredentialManagerTest {
    @get:Rule
    val folder = TemporaryFolder()

    private class FakeKeys : DeviceKeys {
        val pairs = LinkedHashMap<String, KeyPair>()
        var level = KeySecurityLevel.TRUSTED_ENVIRONMENT
        var failDelete = false
        var crashOnDelete = false
        var onGenerate = {}

        override fun aliases() = pairs.keys.toList()

        override fun generate(alias: String) {
            check(alias !in pairs)
            onGenerate()
            pairs[alias] = TestPki.ecKey()
        }

        override fun info(alias: String) =
            pairs[alias]?.let { DeviceKeyInfo(it.public.encoded, level) }

        override fun privateKey(alias: String): PrivateKey =
            pairs[alias]?.private ?: fail(ErrorCodes.KEY_MISSING)

        override fun signSha256(alias: String, message: ByteArray): ByteArray =
            Signature.getInstance("SHA256withECDSA").run {
                initSign(privateKey(alias))
                update(message)
                sign()
            }

        override fun delete(alias: String) {
            if (failDelete) fail(ErrorCodes.KEY_FAILURE)
            if (crashOnDelete) throw SimulatedCrash()
            pairs.remove(alias)
        }
    }

    /** Not an Exception, so no cleanup code can handle it. */
    private class SimulatedCrash : Error()

    private val keys = FakeKeys()
    private val synced = mutableListOf<File>()
    private var failSync = false
    private val ca = TestPki.authority()
    private val bridge = UUID.randomUUID().toString()
    private val pin = newPin()
    private val endpoint = "wss://192.168.0.10:18443/v1/ws"
    private lateinit var dir: File
    private lateinit var manager: CredentialManager

    @Before
    fun setUp() {
        dir = File(folder.root, "credentials")
        manager = newManager()
    }

    private fun newStore() = CredentialStore(dir) {
        synced += it
        if (failSync) throw IOException("sync")
    }

    private fun newManager() = CredentialManager(keys, newStore())

    private fun newPin() = SpkiPin.parse(SpkiPin.fingerprintOf(TestPki.ecKey().public.encoded))

    private fun newAlias(bridgeId: String = bridge) =
        KeyAliases.prefixFor(bridgeId) + UUID.randomUUID().toString().replace("-", "")

    private fun codeOf(block: () -> Unit): String =
        assertThrows(BridgeSecurityException::class.java) { block() }.code

    private fun commit(
        alias: String,
        usePin: SpkiPin = pin,
        certKeyAlias: String = alias,
        bridgeId: String = bridge,
        name: String? = null,
    ) {
        val deviceId = UUID.randomUUID().toString()
        val cert =
            TestPki.deviceCertificate(ca, keys.pairs.getValue(certKeyAlias).public, deviceId)
        manager.commit(
            bridgeId, alias, usePin, deviceId, endpoint, cert.encoded, ca.certificate.encoded,
            name,
        )
    }

    @Test
    fun displayNameSurvivesARestartAndARepairWithoutOne() {
        val first = newAlias()
        manager.ensureKey(first)
        commit(first, name = "집 PC · 서재")
        manager = newManager()
        assertEquals("집 PC · 서재", manager.get(bridge)!!.displayName)
        assertTrue(File(dir, "$bridge.cred").readText().startsWith("agettalk-credential-v2\n"))

        // A later pairing that sends no name keeps the stored one; a new name replaces it.
        val second = newAlias()
        manager.ensureKey(second)
        commit(second)
        assertEquals("집 PC · 서재", manager.get(bridge)!!.displayName)
        val third = newAlias()
        manager.ensureKey(third)
        commit(third, name = "Office")
        assertEquals("Office", newManager().get(bridge)!!.displayName)
    }

    @Test
    fun v1RecordsWithoutANameStillLoad() {
        val alias = pair()
        val file = File(dir, "$bridge.cred")
        // Rewrite as an older build did: v1 magic, no name line.
        val lines = file.readText().split('\n').toMutableList()
        assertEquals(9, lines.size)
        lines[0] = "agettalk-credential-v1"
        lines.removeAt(7)
        file.writeText(lines.joinToString("\n"))

        manager = newManager()
        val record = manager.get(bridge)!!
        assertNull(record.displayName)
        assertEquals(alias, record.keyAlias)
        assertEquals(listOf(bridge), manager.list().map { it.bridgeId })
        assertEquals(bridge, manager.identityFor(alias, pin).bridgeId)

        // A v1 header with a v2 body (or the reverse) is damaged, not guessed at.
        file.writeText(file.readText().replaceFirst("-v1", "-v2"))
        assertEquals(ErrorCodes.CREDENTIAL_CORRUPT, codeOf { manager.get(bridge) })
    }

    @Test
    fun badNamesAreRefusedAndADamagedNameIsCorrupt() {
        val alias = newAlias()
        manager.ensureKey(alias)
        for (bad in listOf("", "a\nb", "tab\there", "x".repeat(CredentialStore.MAX_NAME_BYTES + 1))) {
            assertEquals(ErrorCodes.INVALID_ARGUMENT, codeOf { commit(alias, name = bad) })
        }
        assertNull(manager.get(bridge))
        commit(alias, name = "가".repeat(CredentialStore.MAX_NAME_BYTES / 3))

        val file = File(dir, "$bridge.cred")
        val lines = file.readText().split('\n').toMutableList()
        lines[7] = "not base64!"
        file.writeText(lines.joinToString("\n"))
        assertEquals(ErrorCodes.CREDENTIAL_CORRUPT, codeOf { manager.get(bridge) })
    }

    private fun pair(bridgeId: String = bridge): String =
        newAlias(bridgeId).also {
            manager.ensureKey(it)
            commit(it, bridgeId = bridgeId)
        }

    @Test
    fun listReturnsReadableRecordsInBridgeOrder() {
        assertTrue(manager.list().isEmpty())
        val other = UUID.randomUUID().toString()
        pair()
        pair(other)
        // A damaged record and a stray file are skipped.
        File(dir, "${UUID.randomUUID()}.cred").writeText("garbage")
        File(dir, "notes.txt").writeText("x")
        val listed = manager.list()
        assertEquals(listOf(bridge, other).sorted(), listed.map { it.bridgeId })
        assertTrue(listed.all { KeyAliases.isUuid(it.deviceId) })
    }

    @Test
    fun newManagerReadsTheStoredCredential() {
        val alias = pair()
        manager = newManager()
        val record = manager.get(bridge)!!
        assertEquals(alias, record.keyAlias)
        assertEquals(endpoint, record.serviceEndpoint)
        assertTrue(record.pin.sameAs(pin))
        val identity = manager.identityFor(alias, pin)
        assertEquals(bridge, identity.bridgeId)
        assertArrayEquals(
            keys.pairs.getValue(alias).public.encoded,
            identity.certificate.publicKey.encoded,
        )
    }

    @Test
    fun softwareKeysAreRefusedAndRemoved() {
        for (level in listOf(KeySecurityLevel.SOFTWARE, KeySecurityLevel.UNKNOWN)) {
            keys.level = level
            assertEquals(
                ErrorCodes.KEY_NOT_HARDWARE_BACKED,
                codeOf { manager.ensureKey(newAlias()) },
            )
            assertTrue(keys.pairs.isEmpty())
        }
        // A key that stops being reported as hardware-backed can no longer be used.
        keys.level = KeySecurityLevel.STRONGBOX
        val alias = pair()
        keys.level = KeySecurityLevel.SOFTWARE
        val refused = ErrorCodes.KEY_NOT_HARDWARE_BACKED
        assertEquals(refused, codeOf { manager.identityFor(alias, pin) })
        assertEquals(refused, codeOf { manager.createCsr(alias) })
    }

    @Test
    fun ensureKeyReturnsTheExistingKey() {
        val alias = newAlias()
        assertArrayEquals(manager.ensureKey(alias).spki, manager.ensureKey(alias).spki)
        assertEquals(1, keys.pairs.size)
    }

    @Test
    fun certificateForAnotherKeyKeepsTheWorkingKey() {
        val active = pair()
        val candidate = newAlias()
        manager.ensureKey(candidate)

        // The certificate was issued for a different key.
        assertEquals(
            ErrorCodes.CERT_KEY_MISMATCH,
            codeOf { commit(candidate, certKeyAlias = active) },
        )
        manager.discard(candidate)
        assertEquals(setOf(active), keys.pairs.keys)
        assertEquals(active, manager.get(bridge)!!.keyAlias)
        assertNotNull(manager.identityFor(active, pin))
    }

    @Test
    fun failedTemporaryFileWriteKeepsTheWorkingKey() {
        val active = pair()
        val candidate = newAlias()
        manager.ensureKey(candidate)
        // A directory in place of the temporary file makes the write fail.
        val blocker = File(dir, "$bridge.tmp")
        assertTrue(blocker.mkdir() && File(blocker, "x").createNewFile())

        assertEquals(ErrorCodes.CREDENTIAL_STORAGE, codeOf { commit(candidate) })
        assertEquals(active, manager.get(bridge)!!.keyAlias)
        assertNotNull(manager.identityFor(active, pin))
    }

    @Test
    fun successfulRePairingReplacesTheKeyAndOldAliasStopsWorking() {
        val old = pair()
        val new = pair()
        assertEquals(setOf(new), keys.pairs.keys)
        assertEquals(new, manager.get(bridge)!!.keyAlias)
        assertEquals(ErrorCodes.CREDENTIAL_MISSING, codeOf { manager.identityFor(old, pin) })
    }

    @Test
    fun failedCleanupAfterCommitIsNotAPairingFailure() {
        val old = pair()
        val new = newAlias()
        manager.ensureKey(new)
        keys.failDelete = true
        commit(new)
        assertEquals(new, manager.get(bridge)!!.keyAlias)
        assertTrue(old in keys.pairs)

        // The next pairing attempt cleans up the leftover key but not the active one.
        keys.failDelete = false
        val next = newAlias()
        manager.ensureKey(next)
        assertEquals(setOf(new, next), keys.pairs.keys)
    }

    @Test
    fun discardNeverDeletesAnActiveKey() {
        val active = pair()
        manager.discard(active)
        assertNotNull(manager.identityFor(active, pin))
    }

    @Test
    fun differentPinForAKnownBridgeNeedsExplicitRemoval() {
        val active = pair()
        val candidate = newAlias()
        manager.ensureKey(candidate)
        val otherPin = newPin()
        val conflict = ErrorCodes.CREDENTIAL_PIN_CONFLICT
        assertEquals(conflict, codeOf { commit(candidate, usePin = otherPin) })
        assertEquals(conflict, codeOf { manager.identityFor(active, otherPin) })
        assertEquals(active, manager.get(bridge)!!.keyAlias)

        manager.remove(bridge)
        assertNull(manager.get(bridge))
        assertTrue(keys.pairs.isEmpty())
        manager.ensureKey(candidate)
        commit(candidate, usePin = otherPin)
        assertTrue(manager.get(bridge)!!.pin.sameAs(otherPin))
    }

    @Test
    fun commitAndRemoveStayWithinOneBridge() {
        val otherBridge = UUID.randomUUID().toString()
        val other = pair(otherBridge)
        val candidate = newAlias()
        manager.ensureKey(candidate)
        // An alias of one bridge cannot be committed for another.
        assertEquals(
            ErrorCodes.INVALID_ARGUMENT,
            codeOf { commit(candidate, bridgeId = otherBridge) },
        )
        manager.remove(bridge)
        assertNotNull(manager.identityFor(other, pin))
    }

    @Test
    fun damagedRecordIsAnErrorAndCanBeRemoved() {
        val active = pair()
        val file = File(dir, "$bridge.cred")
        val original = file.readText()
        val damaged = listOf(
            "", "garbage", original + "x", original.replace("wss://", "ws://"),
            original.replace(bridge, UUID.randomUUID().toString()),
            original.replace(pin.text, "sha256:short"),
        )
        for (text in damaged) {
            file.writeText(text)
            assertEquals(ErrorCodes.CREDENTIAL_CORRUPT, codeOf { manager.get(bridge) })
            // Nothing may be cleaned up when it is unclear which key is active.
            assertEquals(ErrorCodes.CREDENTIAL_CORRUPT, codeOf { manager.ensureKey(newAlias()) })
            assertEquals(ErrorCodes.CREDENTIAL_CORRUPT, codeOf { manager.discard(active) })
            assertEquals(setOf(active), keys.pairs.keys)
        }
        manager.remove(bridge)
        assertNull(manager.get(bridge))
        assertTrue(keys.pairs.isEmpty())
    }

    /** Security review S7 #7: `credential.delete` also deletes the bridge's approval keys. */
    @Test
    fun removeAlsoDeletesTheBridgesApprovalKeys() {
        val deleted = mutableListOf<String>()
        var failApproval = false
        manager = CredentialManager(keys, newStore(), approvalKeys = {
            if (failApproval) fail(ErrorCodes.KEY_FAILURE)
            deleted += it
        })
        pair()
        failApproval = true
        assertEquals(ErrorCodes.KEY_FAILURE, codeOf { manager.remove(bridge) })
        // Not finished: the record stays, so the removal can be retried.
        assertNotNull(manager.get(bridge))
        failApproval = false
        manager.remove(bridge)
        assertEquals(listOf(bridge), deleted)
        assertNull(manager.get(bridge))
    }

    @Test
    fun lostActiveKeyIsNotSilentlyRecreated() {
        val active = pair()
        keys.pairs.remove(active)
        assertEquals(ErrorCodes.KEY_MISSING, codeOf { manager.identityFor(active, pin) })
        assertEquals(ErrorCodes.KEY_MISSING, codeOf { manager.ensureKey(active) })
        assertTrue(keys.pairs.isEmpty())
    }

    @Test
    fun expiredCertificateIsNotUsed() {
        val alias = pair()
        val later = System.currentTimeMillis() + 91L * 24 * 60 * 60_000
        val future = CredentialManager(keys, newStore()) { later }
        assertEquals(ErrorCodes.CERT_EXPIRED, codeOf { future.identityFor(alias, pin) })
    }

    @Test
    fun arbitraryAliasesAndBridgeIdsAreRejected() {
        val bad = listOf(
            "", "x", "agettalk.device.$bridge", newAlias().uppercase(), newAlias() + "0",
            "agettalk.device.../../x." + "0".repeat(32),
        )
        for (alias in bad) {
            val invalid = ErrorCodes.INVALID_ARGUMENT
            assertEquals(invalid, codeOf { manager.ensureKey(alias) })
            assertEquals(invalid, codeOf { manager.createCsr(alias) })
            assertEquals(invalid, codeOf { manager.discard(alias) })
        }
        for (id in listOf("", "..", "../x", bridge.uppercase() + "x")) {
            assertEquals(ErrorCodes.INVALID_ARGUMENT, codeOf { manager.get(id) })
            assertEquals(ErrorCodes.INVALID_ARGUMENT, codeOf { manager.remove(id) })
        }
    }

    @Test
    fun crashBetweenRecordWriteAndOldKeyDeletionKeepsTheNewCredential() {
        val old = pair()
        val new = newAlias()
        manager.ensureKey(new)
        keys.crashOnDelete = true
        assertThrows(SimulatedCrash::class.java) { commit(new) }

        // "Restart": same keys and files, new objects.
        keys.crashOnDelete = false
        manager = newManager()
        assertEquals(setOf(old, new), keys.pairs.keys)
        assertEquals(new, manager.get(bridge)!!.keyAlias)
        assertNotNull(manager.identityFor(new, pin))
        assertEquals(ErrorCodes.CREDENTIAL_MISSING, codeOf { manager.identityFor(old, pin) })

        val next = newAlias()
        manager.ensureKey(next)
        assertEquals(setOf(new, next), keys.pairs.keys)
    }

    @Test
    fun directoryIsSyncedBeforeTheOldKeyIsDeleted() {
        val old = pair()
        // The directory itself was new the first time, so its parent is synced too.
        assertEquals(listOf(dir, dir.parentFile), synced)

        synced.clear()
        failSync = true
        val new = pair()
        assertEquals(listOf(dir), synced)
        assertEquals(new, manager.get(bridge)!!.keyAlias)
        // The old record could come back after a power loss, so its key must still exist.
        assertEquals(setOf(old, new), keys.pairs.keys)
    }

    @Test
    fun allManagersInTheProcessShareOneLock() {
        val generating = CountDownLatch(1)
        val release = CountDownLatch(1)
        val done = CountDownLatch(1)
        keys.onGenerate = {
            generating.countDown()
            release.await(20, TimeUnit.SECONDS)
        }
        val other = newManager()
        val first = thread { manager.ensureKey(newAlias()) }
        assertTrue(generating.await(20, TimeUnit.SECONDS))
        val second = thread {
            other.get(bridge)
            done.countDown()
        }
        try {
            assertFalse(done.await(300, TimeUnit.MILLISECONDS))
        } finally {
            release.countDown()
        }
        assertTrue(done.await(20, TimeUnit.SECONDS))
        first.join()
        second.join()
    }

    /** Covers which connections are picked. Closing them needs Flutter, so it is not covered. */
    @Test
    fun retiringSelectsOnlyOldIdentitiesInEveryEngine() {
        val old = newAlias()
        val new = newAlias()
        val other = newAlias(UUID.randomUUID().toString())
        val closed = List(2) { mutableListOf<String>() }
        val engines = closed.map { list ->
            RetiredIdentities.Listener { isRetired ->
                list += listOf(old, new, other).filter(isRetired)
            }
        }
        engines.forEach(RetiredIdentities::register)
        try {
            RetiredIdentities.retire(bridge, new)
            assertEquals(List(2) { listOf(old) }, closed.map { it.toList() })
            RetiredIdentities.unregister(engines[1])
            RetiredIdentities.retire(bridge, null)
            assertEquals(listOf(old, old, new), closed[0])
            assertEquals(listOf(old), closed[1])
        } finally {
            engines.forEach(RetiredIdentities::unregister)
        }
    }

    /** SEC-RENEW-08: a renewal replaces only the certificate, for the same key, CA and device. */
    @Test
    fun renewReplacesOnlyTheCertificateOfTheSameKey() {
        val alias = pair()
        val before = manager.get(bridge)!!
        val deviceId = before.deviceId
        val key = keys.pairs.getValue(alias).public
        val day = 24L * 60 * 60_000
        fun cert(
            publicKey: java.security.PublicKey = key,
            authority: TestPki.Authority = ca,
            id: String = deviceId,
            days: Long = 180,
        ) = TestPki.deviceCertificate(
            authority, publicKey, id,
            notAfter = java.util.Date(System.currentTimeMillis() + days * day),
        ).encoded

        // Refused, record unchanged: another key, another CA, another device, not later, wrong
        // alias, no record.
        val otherCa = TestPki.authority()
        val refusals = listOf(
            { manager.renew(bridge, alias, deviceId, cert(publicKey = TestPki.ecKey().public), ca.certificate.encoded) },
            { manager.renew(bridge, alias, deviceId, cert(authority = otherCa), otherCa.certificate.encoded) },
            { manager.renew(bridge, alias, deviceId, cert(id = UUID.randomUUID().toString()), ca.certificate.encoded) },
            { manager.renew(bridge, alias, deviceId, cert(days = 30), ca.certificate.encoded) },
            { manager.renew(bridge, newAlias(), deviceId, cert(), ca.certificate.encoded) },
            { manager.renew(UUID.randomUUID().toString(), alias, deviceId, cert(), ca.certificate.encoded) },
        )
        for (attempt in refusals) {
            codeOf { attempt() }
            assertArrayEquals(before.certificateDer, manager.get(bridge)!!.certificateDer)
        }

        val renewed = cert()
        manager.renew(bridge, alias, deviceId, renewed, ca.certificate.encoded)
        val after = newManager().get(bridge)!!
        assertArrayEquals(renewed, after.certificateDer)
        assertEquals(alias, after.keyAlias)
        assertEquals(before.serviceEndpoint, after.serviceEndpoint)
        assertTrue(before.pin.sameAs(after.pin))
        // The key is kept and usable with the new certificate.
        assertNotNull(keys.pairs[alias])
        assertNotNull(manager.identityFor(alias, pin))
    }

    // ---- server key handover (PROTOCOL.md §1.4, SEC-KEY-04/04) ----

    private fun handoverSignature(
        signer: KeyPair,
        current: KeyPair,
        next: KeyPair,
        until: String,
        bridgeId: String = bridge,
    ): ByteArray = Signature.getInstance("SHA256withECDSA").run {
        initSign(signer.private)
        update(
            ServerKeyHandover.signingInput(
                bridgeId, current.public.encoded, next.public.encoded, until,
            ),
        )
        sign()
    }

    private fun untilIn(days: Long): String =
        java.time.Instant.now().plusSeconds(days * 86_400)
            .truncatedTo(java.time.temporal.ChronoUnit.SECONDS).toString()

    @Test
    fun secKey04TheNextPinIsKeptOnlyWhenThePinnedKeySignedIt() {
        val server = TestPki.ecKey()
        val serverPin = SpkiPin.parse(SpkiPin.fingerprintOf(server.public.encoded))
        val alias = newAlias()
        manager.ensureKey(alias)
        commit(alias, usePin = serverPin)
        val next = TestPki.ecKey()
        val other = TestPki.ecKey()
        val until = untilIn(90)
        val good = handoverSignature(server, server, next, until)
        // Signed by another key, for another bridge, over other bytes, or by a key nobody pinned.
        val refused = listOf(
            { manager.pinNext(bridge, next.public.encoded, server.public.encoded, until, handoverSignature(other, server, next, until)) },
            { manager.pinNext(bridge, next.public.encoded, server.public.encoded, until, handoverSignature(server, server, next, until, UUID.randomUUID().toString())) },
            { manager.pinNext(bridge, other.public.encoded, server.public.encoded, until, good) },
            { manager.pinNext(bridge, next.public.encoded, other.public.encoded, until, handoverSignature(other, other, next, until)) },
        )
        for (attempt in refused) assertEquals(ErrorCodes.PIN_MISMATCH, codeOf { attempt() })
        // Past, or far too late, or not a time.
        for (bad in listOf(untilIn(-1), untilIn(200), "soon")) {
            assertEquals(
                ErrorCodes.INVALID_ARGUMENT,
                codeOf { manager.pinNext(bridge, next.public.encoded, server.public.encoded, bad, handoverSignature(server, server, next, bad)) },
            )
        }
        assertNull(manager.nextPin(bridge))
        val kept = manager.pinNext(bridge, next.public.encoded, server.public.encoded, until, good)
        assertTrue(kept.pin.matches(next.public.encoded))
        assertTrue(newManager().nextPin(bridge)!!.pin.sameAs(kept.pin))
        // The record and its pin are unchanged until a connection with the next key works.
        assertTrue(manager.get(bridge)!!.pin.sameAs(serverPin))
        manager.clearNext(bridge)
        assertNull(manager.nextPin(bridge))
    }

    @Test
    fun secKey05TheNextPinConnectsAndBecomesThePin() {
        val server = TestPki.ecKey()
        val serverPin = SpkiPin.parse(SpkiPin.fingerprintOf(server.public.encoded))
        val alias = newAlias()
        manager.ensureKey(alias)
        commit(alias, usePin = serverPin)
        val next = TestPki.ecKey()
        val nextPin = SpkiPin.parse(SpkiPin.fingerprintOf(next.public.encoded))
        // Not announced: neither a connection nor a promotion.
        assertEquals(ErrorCodes.CREDENTIAL_PIN_CONFLICT, codeOf { manager.identityFor(alias, nextPin) })
        assertEquals(ErrorCodes.PIN_MISMATCH, codeOf { manager.promote(bridge, nextPin) })
        val until = untilIn(90)
        manager.pinNext(
            bridge, next.public.encoded, server.public.encoded, until,
            handoverSignature(server, server, next, until),
        )
        assertNotNull(manager.identityFor(alias, nextPin))
        assertEquals(ErrorCodes.PIN_MISMATCH, codeOf { manager.promote(bridge, newPin()) })
        manager.promote(bridge, nextPin)
        val record = newManager().get(bridge)!!
        assertTrue(record.pin.sameAs(nextPin))
        assertNull(manager.nextPin(bridge))
        assertEquals(ErrorCodes.CREDENTIAL_PIN_CONFLICT, codeOf { manager.identityFor(alias, serverPin) })
        // Removing the bridge removes a next pin too.
        val again = TestPki.ecKey()
        val until2 = untilIn(90)
        manager.pinNext(bridge, again.public.encoded, next.public.encoded, until2, handoverSignature(next, next, again, until2))
        manager.remove(bridge)
        assertFalse(File(dir, "$bridge.next").exists())
    }
}
