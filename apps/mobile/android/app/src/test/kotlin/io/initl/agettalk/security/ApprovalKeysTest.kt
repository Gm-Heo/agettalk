package io.initl.agettalk.security

import io.initl.agettalk.security.ApprovalSigningInputTest.Companion.BRIDGE
import io.initl.agettalk.security.ApprovalSigningInputTest.Companion.unhex
import io.initl.agettalk.security.ApprovalSigningInputTest.Companion.vectorFields
import java.security.KeyPair
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.time.Instant
import java.util.concurrent.Executor
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** The approval key flow with software keys and a scripted prompt (no Keystore, no UI). */
class ApprovalKeysTest {
    private class FakeStore : ApprovalKeyStore {
        val pairs = LinkedHashMap<String, KeyPair>()
        val invalidated = HashSet<String>()
        val weak = HashSet<String>()
        var weakOnGenerate = false
        var signerCalls = 0
        val events = mutableListOf<String>()

        /** Replaces what the key's signer produces (bad signatures). */
        var editSignature: ((ByteArray) -> ByteArray)? = null

        override fun aliases(bridgeId: String) =
            pairs.keys.filter { ApprovalAliases.bridgeIdOf(it) == bridgeId }

        override fun generate(alias: String) {
            check(alias !in pairs)
            events += "generate"
            pairs[alias] = TestPki.ecKey()
            if (weakOnGenerate) weak += alias
        }

        override fun spki(alias: String): ByteArray =
            pairs[alias]?.public?.encoded ?: fail(ErrorCodes.KEY_MISSING)

        override fun signer(alias: String): Signature {
            signerCalls++
            if (alias in invalidated) fail(ErrorCodes.APPROVAL_KEY_INVALIDATED)
            val key = pairs[alias]?.private ?: fail(ErrorCodes.KEY_MISSING)
            val real = Signature.getInstance("SHA256withECDSA").apply { initSign(key) }
            val edit = editSignature ?: return real
            return EditedSignature(real, edit).apply { initSign(key) }
        }

        override fun policyProblem(alias: String): String? {
            if (alias !in pairs) fail(ErrorCodes.KEY_MISSING)
            if (alias in invalidated) return ErrorCodes.APPROVAL_KEY_INVALIDATED
            if (alias in weak) return ErrorCodes.KEY_NOT_HARDWARE_BACKED
            return null
        }

        override fun delete(alias: String) {
            if (alias in pairs) events += "delete"
            pairs.remove(alias)
        }
    }

    /** Signs with [real], then hands the signature to [edit]. */
    private class EditedSignature(
        private val real: Signature,
        private val edit: (ByteArray) -> ByteArray,
    ) : Signature("SHA256withECDSA") {
        override fun engineInitSign(privateKey: PrivateKey?) {}

        override fun engineInitVerify(publicKey: PublicKey?) {
            throw UnsupportedOperationException()
        }

        override fun engineUpdate(b: Byte) {
            real.update(b)
        }

        override fun engineUpdate(b: ByteArray, off: Int, len: Int) {
            real.update(b, off, len)
        }

        override fun engineSign(): ByteArray = edit(real.sign())

        override fun engineVerify(sigBytes: ByteArray?): Boolean =
            throw UnsupportedOperationException()

        @Deprecated("SignatureSpi")
        override fun engineSetParameter(param: String?, value: Any?) {
            throw UnsupportedOperationException()
        }

        @Deprecated("SignatureSpi")
        override fun engineGetParameter(param: String?): Any? = throw UnsupportedOperationException()
    }

    private class MemoryIndex : ApprovalKeyIndex {
        val map = HashMap<String, String>()
        override fun active(bridgeId: String) = map[bridgeId]
        override fun setActive(bridgeId: String, alias: String) {
            map[bridgeId] = alias
        }
        override fun clear(bridgeId: String) {
            map.remove(bridgeId)
        }
    }

    private class FakePrompter : ApprovalPrompter {
        var problem: String? = null
        var answer: String? = null
        var onPrompt: () -> Unit = {}
        val prompts = mutableListOf<String>()

        override fun credentialProblem() = problem

        override fun authorize(
            signature: Signature,
            title: String,
            description: String,
            done: (String?) -> Unit,
        ) {
            prompts += "$title\n$description"
            onPrompt()
            done(answer)
        }
    }

    private val direct = Executor { it.run() }
    private val store = FakeStore()
    private val index = MemoryIndex()
    private val prompter = FakePrompter()
    private var now = Instant.parse("2026-12-02T00:00:10Z").toEpochMilli()
    private val keys = ApprovalKeys(store, index, prompter, direct, direct, { now })

    private fun <T> await(start: ((Result<T>) -> Unit) -> Unit): Result<T> {
        var out: Result<T>? = null
        start { check(out == null) { "answered twice" }; out = it }
        return out ?: error("not answered")
    }

    private fun codeOf(r: Result<*>) = (r.exceptionOrNull() as BridgeSecurityException).code

    private fun codeOf(block: () -> Unit): String =
        assertThrows(BridgeSecurityException::class.java) { block() }.code

    private fun create() = await<ApprovalKeys.Created> { keys.create(BRIDGE, "dev-a", it) }

    private fun enroll(): ByteArray {
        val created = create().getOrThrow()
        prompter.prompts.clear()
        store.signerCalls = 0
        store.events.clear()
        return created.spki
    }

    private fun readySpki(): ByteArray = (keys.status(BRIDGE) as ApprovalKeys.Status.Ready).spki

    @Test
    fun createReturnsSpkiAndAVerifiedProofOfPossession() {
        val created = create().getOrThrow()
        assertTrue(Pkcs10.isP256Spki(created.spki))
        val pop = ApprovalSigningInput.enrollmentPop(BRIDGE, "dev-a", created.spki)
        assertTrue(Pkcs10.verify(created.spki, "SHA256withECDSA", pop, created.popSignature))
        assertEquals(1, prompter.prompts.size)
        assertEquals(store.pairs.keys.single(), index.map[BRIDGE])
        assertArrayEquals(created.spki, readySpki())
    }

    /** S7 #4: the old key goes only after the new one is enrolled. */
    @Test
    fun reEnrollmentDeletesTheOldKeyOnlyAfterSuccess() {
        val first = enroll()
        val second = create().getOrThrow().spki
        assertEquals(listOf("generate", "delete"), store.events)
        assertArrayEquals(second, readySpki())
        assertFalse(first.contentEquals(second))
        assertEquals(1, store.pairs.size)
    }

    @Test
    fun cancelledReEnrollmentKeepsTheOldKey() {
        val first = enroll()
        prompter.answer = ErrorCodes.APPROVAL_CANCELLED
        assertEquals(ErrorCodes.APPROVAL_CANCELLED, codeOf(create()))
        assertEquals(1, store.pairs.size)
        assertArrayEquals(first, readySpki())
        // The old key still signs.
        prompter.answer = null
        val sig = await<ByteArray> { keys.sign(vectorFields(), it) }.getOrThrow()
        assertTrue(Pkcs10.verify(first, "SHA256withECDSA", ApprovalSigningInput.build(vectorFields()), sig))
    }

    @Test
    fun failedVerificationLeavesNoNewKeyAndKeepsTheOldOne() {
        val first = enroll()
        // A signature by another key: the proof of possession does not verify.
        val other = TestPki.ecKey()
        store.editSignature = { input ->
            Signature.getInstance("SHA256withECDSA").run {
                initSign(other.private)
                update(input)
                sign()
            }
        }
        assertEquals(ErrorCodes.KEY_FAILURE, codeOf(create()))
        assertEquals(1, store.pairs.size)
        assertArrayEquals(first, readySpki())
    }

    @Test
    fun failedVerificationOnFirstEnrollmentLeavesNoKey() {
        store.editSignature = { it.copyOf(it.size).also { s -> s[s.size - 1] = (s[s.size - 1] + 1).toByte() } }
        assertEquals(ErrorCodes.KEY_FAILURE, codeOf(create()))
        assertTrue(store.pairs.isEmpty())
        assertTrue(keys.status(BRIDGE) is ApprovalKeys.Status.None)
    }

    /** S7 #1: a key whose KeyInfo fails the policy is refused before the prompt and deleted. */
    @Test
    fun keyFailingThePolicyIsRefusedAndDeleted() {
        val first = enroll()
        store.weakOnGenerate = true
        assertEquals(ErrorCodes.KEY_NOT_HARDWARE_BACKED, codeOf(create()))
        assertTrue(prompter.prompts.isEmpty())
        assertEquals(1, store.pairs.size)
        assertArrayEquals(first, readySpki())
    }

    @Test
    fun keyNoLongerMeetingThePolicyIsNotUsedForSigning() {
        enroll()
        store.weak += store.pairs.keys
        assertEquals(ErrorCodes.KEY_NOT_HARDWARE_BACKED, codeOf(await<ByteArray> { keys.sign(vectorFields(), it) }))
        assertTrue(prompter.prompts.isEmpty())
        assertEquals(0, store.signerCalls)
        assertTrue(keys.status(BRIDGE) is ApprovalKeys.Status.Invalidated)
    }

    @Test
    fun createWithoutScreenLockMakesNoKeyAndKeepsTheOldOne() {
        assertEquals(ErrorCodes.APPROVAL_NO_CREDENTIAL, codeOf(run {
            prompter.problem = ErrorCodes.APPROVAL_NO_CREDENTIAL
            create()
        }))
        assertTrue(store.pairs.isEmpty())
        assertTrue(prompter.prompts.isEmpty())
        prompter.problem = null
        val first = enroll()
        prompter.problem = ErrorCodes.APPROVAL_NO_CREDENTIAL
        assertEquals(ErrorCodes.APPROVAL_NO_CREDENTIAL, codeOf(create()))
        assertTrue(store.events.isEmpty())
        assertArrayEquals(first, readySpki())
    }

    @Test
    fun leftoversOfAnInterruptedCreateAreIgnoredThenCleanedUp() {
        val first = enroll()
        val leftover = ApprovalAliases.new(BRIDGE, java.security.SecureRandom())
        store.pairs[leftover] = TestPki.ecKey()
        assertArrayEquals(first, readySpki())
        val second = create().getOrThrow().spki
        assertEquals(setOf(index.map[BRIDGE]), store.pairs.keys)
        assertArrayEquals(second, readySpki())
    }

    @Test
    fun signReturnsADerSignatureOverTheProtocolInput() {
        val spki = enroll()
        val sig = await<ByteArray> { keys.sign(vectorFields(), it) }.getOrThrow()
        assertEquals(0x30, sig[0].toInt())
        assertTrue(sig.size <= 72)
        val input = ApprovalSigningInput.build(vectorFields())
        assertTrue(Pkcs10.verify(spki, "SHA256withECDSA", input, sig))
        assertTrue(prompter.prompts.single().contains("rm -rf /tmp/x"))
    }

    @Test
    fun signaturesOver72BytesOrNotDerAreRejected() {
        enroll()
        // DER with a trailing byte: 0x30 first, but longer than any P-256 DER signature.
        store.editSignature = { it + ByteArray(73 - it.size) }
        assertEquals(ErrorCodes.KEY_FAILURE, codeOf(await<ByteArray> { keys.sign(vectorFields(), it) }))
        // Raw r‖s (64 B), not DER.
        store.editSignature = { ByteArray(64) { 1 } }
        assertEquals(ErrorCodes.KEY_FAILURE, codeOf(await<ByteArray> { keys.sign(vectorFields(), it) }))
        // 0x30 first but not a valid encoding.
        store.editSignature = { ByteArray(70).also { s -> s[0] = 0x30 } }
        assertEquals(ErrorCodes.KEY_FAILURE, codeOf(await<ByteArray> { keys.sign(vectorFields(), it) }))
        store.editSignature = { ByteArray(0) }
        assertEquals(ErrorCodes.KEY_FAILURE, codeOf(await<ByteArray> { keys.sign(vectorFields(), it) }))
    }

    @Test
    fun signatureCheckBoundsAndFormat() {
        val pair = TestPki.ecKey()
        val spki = pair.public.encoded
        val input = "x".toByteArray()
        val good = Signature.getInstance("SHA256withECDSA").run {
            initSign(pair.private)
            update(input)
            sign()
        }
        assertTrue(ApprovalKeys.isAcceptableSignature(spki, input, good))
        assertFalse(ApprovalKeys.isAcceptableSignature(spki, input, good + ByteArray(73 - good.size)))
        assertFalse(ApprovalKeys.isAcceptableSignature(spki, input, byteArrayOf(0x31) + good.copyOfRange(1, good.size)))
        assertFalse(ApprovalKeys.isAcceptableSignature(spki, "y".toByteArray(), good))
        assertFalse(ApprovalKeys.isAcceptableSignature(spki, input, ByteArray(0)))
    }

    @Test
    fun digestMismatchIsRefusedBeforeAnyKeyUseOrPrompt() {
        enroll()
        val fields = vectorFields(text = "rm -rf /", textDigest = unhex("56e9568a063f756214288981d1d1a7eaa6bf8feb375c6e4c64a6843deadabc6e"))
        assertEquals(ErrorCodes.APPROVAL_DIGEST_MISMATCH, codeOf { keys.sign(fields) { error("answered") } })
        assertTrue(prompter.prompts.isEmpty())
        assertEquals(0, store.signerCalls)
    }

    @Test
    fun expiredChallengeIsRefusedBeforeThePrompt() {
        enroll()
        now = Instant.parse("2026-12-02T00:01:00.001Z").toEpochMilli() // expiresAt + 30 s + 1 ms
        assertEquals(ErrorCodes.APPROVAL_EXPIRED, codeOf { keys.sign(vectorFields()) { error("answered") } })
        assertTrue(prompter.prompts.isEmpty())
        assertEquals(0, store.signerCalls)
    }

    @Test
    fun promptAnsweredAfterTheDeadlineSignsNothing() {
        enroll()
        prompter.onPrompt = { now = Instant.parse("2026-12-02T00:01:01Z").toEpochMilli() }
        val r = await<ByteArray> { keys.sign(vectorFields(), it) }
        assertEquals(ErrorCodes.APPROVAL_EXPIRED, codeOf(r))
    }

    @Test
    fun cancelAndMissingAndInvalidatedKeysMapToContractCodes() {
        assertEquals(ErrorCodes.KEY_MISSING, codeOf(await<ByteArray> { keys.sign(vectorFields(), it) }))
        assertTrue(prompter.prompts.isEmpty())
        enroll()
        prompter.answer = ErrorCodes.APPROVAL_CANCELLED
        assertEquals(ErrorCodes.APPROVAL_CANCELLED, codeOf(await<ByteArray> { keys.sign(vectorFields(), it) }))
        prompter.answer = null
        store.invalidated += store.pairs.keys
        assertTrue(keys.status(BRIDGE) is ApprovalKeys.Status.Invalidated)
        assertEquals(
            ErrorCodes.APPROVAL_KEY_INVALIDATED,
            codeOf(await<ByteArray> { keys.sign(vectorFields(), it) }),
        )
    }

    /** S7 #8: status starts no Keystore operation. */
    @Test
    fun statusUsesNoSigner() {
        enroll()
        keys.status(BRIDGE)
        assertEquals(0, store.signerCalls)
    }

    @Test
    fun statusAndDelete() {
        assertTrue(keys.status(BRIDGE) is ApprovalKeys.Status.None)
        val spki = enroll()
        assertTrue(readySpki().contentEquals(spki))
        // Uncommitted keys go too.
        store.pairs[ApprovalAliases.new(BRIDGE, java.security.SecureRandom())] = TestPki.ecKey()
        keys.delete(BRIDGE)
        keys.delete(BRIDGE) // no key is fine
        assertTrue(store.pairs.isEmpty())
        assertNull(index.map[BRIDGE])
        assertTrue(keys.status(BRIDGE) is ApprovalKeys.Status.None)
        assertEquals(ErrorCodes.INVALID_ARGUMENT, codeOf { keys.status("not-a-uuid") })
    }

    @Test
    fun indexNamingAMissingKeyReadsAsNone() {
        enroll()
        store.pairs.clear()
        assertTrue(keys.status(BRIDGE) is ApprovalKeys.Status.None)
        assertEquals(ErrorCodes.KEY_MISSING, codeOf(await<ByteArray> { keys.sign(vectorFields(), it) }))
    }

    @Test
    fun aliasesAreScopedToTheBridge() {
        val alias = ApprovalAliases.new(BRIDGE, java.security.SecureRandom())
        assertEquals(BRIDGE, ApprovalAliases.bridgeIdOf(alias))
        assertNull(ApprovalAliases.bridgeIdOf(alias + "0"))
        assertNull(ApprovalAliases.bridgeIdOf("agettalk.device.$BRIDGE." + "a".repeat(32)))
    }
}
