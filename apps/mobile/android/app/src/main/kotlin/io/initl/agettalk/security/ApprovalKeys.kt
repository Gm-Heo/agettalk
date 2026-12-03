package io.initl.agettalk.security

import java.security.GeneralSecurityException
import java.security.ProviderException
import java.security.SecureRandom
import java.security.Signature
import java.util.concurrent.Executor
import java.util.concurrent.RejectedExecutionException

/**
 * Approval key storage, one hardware P-256 key per bridge. Production: [KeystoreApprovalKeys].
 * JVM tests use software keys.
 */
internal interface ApprovalKeyStore {
    /** Every stored approval key alias for this bridge, committed or not. */
    fun aliases(bridgeId: String): List<String>

    /**
     * Generates a new hardware key under [alias] (StrongBox, else TEE); never a software key, and
     * never one whose `KeyInfo` fails [ApprovalKeyPolicy] (that key is deleted again).
     */
    fun generate(alias: String)

    fun spki(alias: String): ByteArray

    /**
     * A `SHA256withECDSA` [Signature] initialised for signing with [alias]. Its use still needs
     * user authentication through the prompt. Throws `approval.key_invalidated` if the OS has
     * permanently invalidated the key, `key.missing` if there is none.
     */
    fun signer(alias: String): Signature

    /**
     * Null if [alias] still meets [ApprovalKeyPolicy] (secure hardware, per-use user
     * authentication enforced by that hardware), else an error code (`key.not_hardware_backed`,
     * or `approval.key_invalidated` if the OS no longer lets its `KeyInfo` be read). `key.missing`
     * if there is no such key. Reads `KeyInfo` only: it starts no Keystore operation (security
     * review S7 #8).
     */
    fun policyProblem(alias: String): String?

    fun delete(alias: String)
}

/** The system authentication UI. Production: [BiometricPrompts]. */
internal interface ApprovalPrompter {
    /** Null if the device can show the prompt for an approval key; else an error code. */
    fun credentialProblem(): String?

    /**
     * Shows the prompt bound to [signature] (BiometricPrompt `CryptoObject`). [done] gets null once
     * the user authenticated (the signature may then be used once), or a fixed error code.
     */
    fun authorize(signature: Signature, title: String, description: String, done: (String?) -> Unit)
}

/**
 * Approval keys (PROTOCOL.md §10.3, docs/design/mobile-approval-key-channel.md). Separate from the
 * device TLS key; every use needs user authentication (biometric, or the device PIN where the OS
 * allows it with a key, see [KeystoreApprovalKeys]).
 *
 * Nothing signs bytes chosen by Dart: inputs are built here from fields. Validation, the digest
 * check and the expiry check run before any key access or prompt. Signatures are verified against
 * the stored public key before they are returned.
 *
 * Re-enrollment never loses the working key first (security review S7 #4). Keystore cannot rename
 * an entry, so the new key gets a fresh, uncommitted alias; only after the prompt and the
 * proof-of-possession check succeed does [index] name it, and then the old key is deleted. Any
 * failure deletes the new key and leaves the old one committed. The new SPKI still needs the PC
 * owner's approval on the Bridge (PROTOCOL.md §10.3 `approvalKey.enroll` → `pending`); until Dart
 * sends it, the Bridge keeps the old key, which therefore must (and does) keep working here.
 *
 * Threads: [keyExecutor] runs Keystore work in order; [mainExecutor] shows the prompt. [done] is
 * called exactly once, on any thread.
 */
internal class ApprovalKeys(
    private val store: ApprovalKeyStore,
    private val index: ApprovalKeyIndex,
    private val prompter: ApprovalPrompter,
    private val keyExecutor: Executor,
    private val mainExecutor: Executor,
    private val clock: () -> Long = System::currentTimeMillis,
    private val random: SecureRandom = SecureRandom(),
) {
    sealed class Status {
        object None : Status()
        object Invalidated : Status()
        class Ready(val spki: ByteArray) : Status()
    }

    class Created(val spki: ByteArray, val popSignature: ByteArray)

    fun create(bridgeId: String, deviceId: String, done: (Result<Created>) -> Unit) {
        if (!KeyAliases.isUuid(bridgeId) || deviceId.isEmpty() ||
            deviceId.toByteArray(Charsets.UTF_8).size > MAX_DEVICE_ID_BYTES
        ) {
            done(Result.failure(BridgeSecurityException(ErrorCodes.INVALID_ARGUMENT)))
            return
        }
        background(done) {
            // Before any key is generated or deleted (security review S7 #5).
            prompter.credentialProblem()?.let { fail(it) }
            val old = activeAlias(bridgeId)
            // Leftovers of an interrupted create; the committed key stays.
            store.aliases(bridgeId).filter { it != old }.forEach(store::delete)
            val alias = ApprovalAliases.new(bridgeId, random)
            val prepared = try {
                store.generate(alias)
                val spki = store.spki(alias)
                if (!Pkcs10.isP256Spki(spki)) fail(ErrorCodes.KEY_FAILURE)
                store.policyProblem(alias)?.let { fail(it) }
                spki to store.signer(alias)
            } catch (e: Exception) {
                deleteQuietly(alias)
                throw e
            }
            val (spki, signer) = prepared
            val input = ApprovalSigningInput.enrollmentPop(bridgeId, deviceId, spki)
            authorizeAndSign(
                signer, spki, input, ApprovalPrompt.ENROLL_TITLE,
                ApprovalPrompt.ENROLL_DESCRIPTION, notAfter = null,
            ) { result ->
                val outcome = try {
                    result.map { pop ->
                        // Deleted (approvalKey.delete, credential.delete) while the prompt showed.
                        if (alias !in store.aliases(bridgeId)) fail(ErrorCodes.KEY_MISSING)
                        index.setActive(bridgeId, alias)
                        Created(spki, pop)
                    }
                } catch (e: BridgeSecurityException) {
                    Result.failure(e)
                } catch (e: Exception) {
                    Result.failure(BridgeSecurityException(ErrorCodes.INTERNAL, e))
                }
                if (outcome.isSuccess) {
                    // Committed. A failed delete leaves an uncommitted key for the next create.
                    if (old != null) deleteQuietly(old)
                } else {
                    // A key whose enrollment was not completed is useless; the old key stays.
                    deleteQuietly(alias)
                }
                done(outcome)
            }
        }
    }

    /**
     * Throws (synchronously, before any key access or prompt) `invalid_argument`,
     * `approval.digest_mismatch` or `approval.expired`.
     */
    fun sign(fields: ApprovalSigningFields, done: (Result<ByteArray>) -> Unit) {
        val input = ApprovalSigningInput.build(fields)
        ApprovalSigningInput.checkNotExpired(fields, clock())
        val deadline = ApprovalSigningInput.deadlineMillis(fields)
        val text = ApprovalPrompt.text(fields)
        background(done) {
            val alias = activeAlias(fields.bridgeId) ?: fail(ErrorCodes.KEY_MISSING)
            store.policyProblem(alias)?.let { fail(it) }
            val spki = store.spki(alias)
            val signer = store.signer(alias)
            authorizeAndSign(signer, spki, input, text.title, text.description, deadline, done)
        }
    }

    /** Every key of this bridge, committed or not, then the index. No key is fine. */
    fun delete(bridgeId: String) {
        if (!KeyAliases.isUuid(bridgeId)) fail(ErrorCodes.INVALID_ARGUMENT)
        // Keys first: if interrupted, the index names a missing key, which reads as none.
        store.aliases(bridgeId).forEach(store::delete)
        index.clear(bridgeId)
    }

    /**
     * From `KeyInfo` and the certificate only; no Keystore operation is started (S7 #8). So a key
     * the OS invalidated after a biometric change may read as ready on devices whose `KeyInfo` is
     * still readable; `sign` then answers `approval.key_invalidated`.
     */
    fun status(bridgeId: String): Status {
        if (!KeyAliases.isUuid(bridgeId)) fail(ErrorCodes.INVALID_ARGUMENT)
        val alias = activeAlias(bridgeId) ?: return Status.None
        return try {
            if (store.policyProblem(alias) != null) {
                Status.Invalidated
            } else {
                Status.Ready(store.spki(alias))
            }
        } catch (e: BridgeSecurityException) {
            if (e.code != ErrorCodes.KEY_MISSING) throw e
            Status.None
        }
    }

    /** The committed key, if it still exists. */
    private fun activeAlias(bridgeId: String): String? =
        index.active(bridgeId)?.takeIf { it in store.aliases(bridgeId) }

    /**
     * Shows the prompt, then signs [input] with the authenticated [signer] on [keyExecutor]. With
     * [notAfter], a prompt answered after that time signs nothing (`approval.expired`).
     */
    private fun authorizeAndSign(
        signer: Signature,
        spki: ByteArray,
        input: ByteArray,
        title: String,
        description: String,
        notAfter: Long?,
        done: (Result<ByteArray>) -> Unit,
    ) {
        val onMain = Runnable {
            try {
                prompter.authorize(signer, title, description) { error ->
                    if (error != null) {
                        done(Result.failure(BridgeSecurityException(error)))
                        return@authorize
                    }
                    background(done) {
                        if (notAfter != null && clock() > notAfter) fail(ErrorCodes.APPROVAL_EXPIRED)
                        val signature = try {
                            signer.update(input)
                            signer.sign()
                        } catch (e: GeneralSecurityException) {
                            fail(ErrorCodes.KEY_FAILURE, e)
                        } catch (e: ProviderException) {
                            fail(ErrorCodes.KEY_FAILURE, e)
                        }
                        if (!isAcceptableSignature(spki, input, signature)) fail(ErrorCodes.KEY_FAILURE)
                        done(Result.success(signature))
                    }
                }
            } catch (e: BridgeSecurityException) {
                done(Result.failure(e))
            } catch (e: Exception) {
                done(Result.failure(BridgeSecurityException(ErrorCodes.INTERNAL, e)))
            }
        }
        try {
            mainExecutor.execute(onMain)
        } catch (_: RejectedExecutionException) {
            done(Result.failure(BridgeSecurityException(ErrorCodes.BUSY)))
        }
    }

    /**
     * Runs [block] on [keyExecutor]. A thrown error completes [done]; on success [block] itself
     * completes it (now or later).
     */
    private fun <T> background(done: (Result<T>) -> Unit, block: () -> Unit) {
        try {
            keyExecutor.execute {
                try {
                    block()
                } catch (e: BridgeSecurityException) {
                    done(Result.failure(e))
                } catch (e: Exception) {
                    done(Result.failure(BridgeSecurityException(ErrorCodes.INTERNAL, e)))
                }
            }
        } catch (_: RejectedExecutionException) {
            done(Result.failure(BridgeSecurityException(ErrorCodes.BUSY)))
        }
    }

    private fun deleteQuietly(alias: String) {
        try {
            store.delete(alias)
        } catch (_: Exception) {
            // Not committed (or no longer): the next create() deletes it.
        }
    }

    internal companion object {
        const val MAX_DEVICE_ID_BYTES = 256
        const val MAX_SIGNATURE_BYTES = 72
        const val DER_SEQUENCE: Byte = 0x30

        /** A DER `ECDSA-Sig-Value` of at most 72 B that verifies with [spki] over [input]. */
        fun isAcceptableSignature(spki: ByteArray, input: ByteArray, signature: ByteArray): Boolean =
            signature.isNotEmpty() && signature[0] == DER_SEQUENCE &&
                signature.size <= MAX_SIGNATURE_BYTES &&
                Pkcs10.verify(spki, "SHA256withECDSA", input, signature)
    }
}

/** `agettalk.approve.<bridgeId>.<32 hex>`: one committed key per bridge, a fresh suffix each time. */
internal object ApprovalAliases {
    private const val PREFIX = "agettalk.approve."
    private val ALIAS = Regex(
        "agettalk\\.approve\\.([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\\.[0-9a-f]{32}",
    )

    fun new(bridgeId: String, random: SecureRandom): String {
        val suffix = ByteArray(16).also(random::nextBytes).joinToString("") {
            (it.toInt() and 0xff).toString(16).padStart(2, '0')
        }
        return "$PREFIX$bridgeId.$suffix"
    }

    fun bridgeIdOf(alias: String): String? = ALIAS.matchEntire(alias)?.groupValues?.get(1)
}
