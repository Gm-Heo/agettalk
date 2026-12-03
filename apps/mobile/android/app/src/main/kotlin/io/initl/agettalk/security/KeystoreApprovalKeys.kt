package io.initl.agettalk.security

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.Signature
import java.security.UnrecoverableKeyException
import java.security.spec.ECGenParameterSpec

/**
 * Approval keys in Android Keystore (design doc §5.2, ADR-0005).
 *
 * - P-256, `PURPOSE_SIGN`, `DIGEST_SHA256` only (`SHA256withECDSA`). StrongBox first, then the TEE
 *   once ([StrongBoxFallback]); a software or unknown level is refused (`key.not_hardware_backed`).
 * - `setUserAuthenticationRequired(true)`: every signature needs its own authentication through
 *   BiometricPrompt with a `CryptoObject` (timeout 0, nothing is reused).
 *   - API 30+: `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG or AUTH_DEVICE_CREDENTIAL)`,
 *     so the device PIN/pattern/password may stand in for a Class 3 biometric (owner decision
 *     2026-12-02 "기기 PIN 대체 허용").
 *   - API 29 (minSdk): the platform cannot bind a device-credential authentication to a key
 *     operation, so the key is biometric-only (Class 3, per use). A phone without an enrolled
 *     strong biometric gets `approval.no_credential` there (design doc §10 "Android 10은 생체만").
 * - After generation the `KeyInfo` must show the request was honoured ([ApprovalKeyPolicy],
 *   security review S7 #1): user authentication required and enforced by secure hardware, per use
 *   (validity 0, or -1 on API 29–30), and on API 30+ exactly the requested authenticator types.
 *   Otherwise the key is deleted and `key.not_hardware_backed` returned. The device TLS key
 *   ([AndroidDeviceKeys]) has no user authentication by design and keeps its level-only rule.
 * - `setInvalidatedByBiometricEnrollment(true)` (design doc §5.2): enrolling a new fingerprint or
 *   face permanently invalidates the key; `approvalKey.sign` then reports
 *   `approval.key_invalidated` ([ApprovalKeys.status] reads `KeyInfo` only, so it says
 *   `invalidated` only where the OS also refuses `KeyInfo`). The key must be re-enrolled (and
 *   approved on the PC again). Removing the screen lock invalidates it too. Unlike iOS
 *   (`.userPresence`), adding a biometric is therefore a re-enrollment event here.
 * - No key attestation is sent: the `approvalKey.create` reply has exactly `{spkiDer,
 *   popSignature}` (contract §3), and the Bridge does not verify attestation (design doc §6 T32).
 */
internal class KeystoreApprovalKeys : ApprovalKeyStore {

    private fun keyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    override fun aliases(bridgeId: String): List<String> = guarded {
        keyStore().aliases().toList().filter { ApprovalAliases.bridgeIdOf(it) == bridgeId }
    }

    override fun generate(alias: String) = guarded {
        if (keyStore().containsAlias(alias)) fail(ErrorCodes.KEY_FAILURE)
        try {
            StrongBoxFallback.create(
                object : KeySlot {
                    override fun generate(strongBox: Boolean) =
                        this@KeystoreApprovalKeys.generate(alias, strongBox)

                    override fun selfTest() = this@KeystoreApprovalKeys.selfTest(alias)

                    /** The level, after the user-authentication policy (S7 #1) has passed. */
                    override fun level(): KeySecurityLevel {
                        val info = keyInfo(alias)
                        val level = keySecurityLevelOf(info)
                        ApprovalKeyPolicy.problem(level, authOf(info), Build.VERSION.SDK_INT)
                            ?.let { fail(it) }
                        return level
                    }

                    override fun delete() = keyStore().deleteEntry(alias)
                },
            )
        } catch (e: Exception) {
            // Never leave a key that failed a check (software level, auth not enforced, ...).
            try {
                keyStore().deleteEntry(alias)
            } catch (_: Exception) {
                // ApprovalKeys deletes the uncommitted alias again; the next create() too.
            }
            if (e is IllegalStateException) {
                // Keystore refuses auth-bound keys without a secure lock screen (or, on API 29,
                // without an enrolled strong biometric).
                fail(ErrorCodes.APPROVAL_NO_CREDENTIAL, e)
            }
            throw e
        }
    }

    /**
     * Create-time only: the key type, and that the key opens for signing. The operation started
     * by `initSign` is finished at once (security review S7 #8): without an authentication it
     * must fail, which also aborts it. A signature made without the user means the hardware does
     * not enforce authentication, so the key is refused.
     */
    private fun selfTest(alias: String) {
        val spki = spki(alias)
        if (!Pkcs10.isP256Spki(spki)) fail(ErrorCodes.KEY_FAILURE)
        val probe = signer(alias)
        val signedWithoutUser = try {
            probe.update(PROBE)
            probe.sign()
            true
        } catch (_: GeneralSecurityException) {
            false
        } catch (_: RuntimeException) {
            // ProviderException and the like: refused, so the operation is gone too.
            false
        }
        if (signedWithoutUser) fail(ErrorCodes.KEY_NOT_HARDWARE_BACKED)
    }

    override fun policyProblem(alias: String): String? = guarded {
        val info = try {
            keyInfo(alias)
        } catch (_: KeyPermanentlyInvalidatedException) {
            return@guarded ErrorCodes.APPROVAL_KEY_INVALIDATED
        } catch (_: UnrecoverableKeyException) {
            return@guarded ErrorCodes.APPROVAL_KEY_INVALIDATED
        }
        ApprovalKeyPolicy.problem(keySecurityLevelOf(info), authOf(info), Build.VERSION.SDK_INT)
    }

    private fun authOf(info: KeyInfo) = ApprovalKeyAuth(
        required = info.isUserAuthenticationRequired,
        enforcedBySecureHardware = info.isUserAuthenticationRequirementEnforcedBySecureHardware,
        type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            info.userAuthenticationType
        } else {
            null
        },
        validitySeconds = info.userAuthenticationValidityDurationSeconds,
    )

    private fun generate(alias: String, strongBox: Boolean) {
        val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
            .setIsStrongBoxBacked(strongBox)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(
                0,
                KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
            )
        }
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
            .apply { initialize(builder.build()) }
            .generateKeyPair()
    }

    private fun keyInfo(alias: String): KeyInfo {
        val key = privateKey(alias)
        return KeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java)
    }

    override fun spki(alias: String): ByteArray = guarded {
        keyStore().getCertificate(alias)?.publicKey?.encoded ?: fail(ErrorCodes.KEY_MISSING)
    }

    override fun signer(alias: String): Signature = guarded {
        try {
            Signature.getInstance("SHA256withECDSA").apply { initSign(privateKey(alias)) }
        } catch (e: KeyPermanentlyInvalidatedException) {
            fail(ErrorCodes.APPROVAL_KEY_INVALIDATED, e)
        }
    }

    override fun delete(alias: String) = guarded { keyStore().deleteEntry(alias) }

    private fun privateKey(alias: String): PrivateKey =
        keyStore().getKey(alias, null) as? PrivateKey ?: fail(ErrorCodes.KEY_MISSING)

    private inline fun <T> guarded(block: () -> T): T = try {
        block()
    } catch (e: GeneralSecurityException) {
        fail(ErrorCodes.KEY_FAILURE, e)
    } catch (e: ProviderException) {
        fail(ErrorCodes.KEY_FAILURE, e)
    } catch (e: IOException) {
        fail(ErrorCodes.KEY_FAILURE, e)
    }

    private companion object {
        const val PROVIDER = "AndroidKeyStore"
        val PROBE = "agettalk-approve-selftest".toByteArray(Charsets.UTF_8)
    }
}
