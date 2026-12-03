package io.initl.agettalk.security

import android.app.Activity
import android.app.KeyguardManager
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import java.security.Signature

/**
 * The platform `android.hardware.biometrics.BiometricPrompt` (no AndroidX download, the activity
 * stays a `FlutterActivity`; design doc §5.2). Each call builds a new prompt, so no earlier
 * authentication is reused. Main thread only.
 *
 * - Approval keys: `CryptoObject(Signature)`. API 30+ allows `BIOMETRIC_STRONG or
 *   DEVICE_CREDENTIAL`, matching the key's `setUserAuthenticationParameters`. API 29 cannot bind a
 *   device credential to a key operation, so it is biometric-only with a "취소" button.
 * - App lock (`appLock.authenticate`): no `CryptoObject`. API 30+ `BIOMETRIC_STRONG or
 *   DEVICE_CREDENTIAL`; API 29 `setDeviceCredentialAllowed(true)` (biometric or device PIN).
 */
internal class BiometricPrompts(private val activity: () -> Activity?) : ApprovalPrompter {
    private val showing = HashSet<CancellationSignal>()

    /**
     * Checked before any approval key is generated (security review S7 #5). Every failure is
     * `approval.no_credential`.
     *
     * - API 30+: `canAuthenticate(BIOMETRIC_STRONG or DEVICE_CREDENTIAL)`, exactly the key's
     *   authenticators (the device PIN may stand in, owner decision).
     * - API 29: `canAuthenticate(int)` does not exist yet; the platform's `canAuthenticate()` is the
     *   only check. Android 10 lets only Class 3 (strong) biometrics into BiometricPrompt and
     *   Keystore refuses to create a per-use auth-bound key without one (→ `no_credential`);
     *   [ApprovalKeyPolicy] then checks the `KeyInfo`.
     */
    override fun credentialProblem(): String? {
        val a = activity() ?: return ErrorCodes.INTERNAL
        if (a.getSystemService(KeyguardManager::class.java)?.isDeviceSecure != true) {
            return ErrorCodes.APPROVAL_NO_CREDENTIAL
        }
        val manager = a.getSystemService(BiometricManager::class.java)
            ?: return ErrorCodes.APPROVAL_NO_CREDENTIAL
        val status = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            manager.canAuthenticate(PromptCodes.KEY_AUTHENTICATORS)
        } else {
            @Suppress("DEPRECATION")
            manager.canAuthenticate()
        }
        return PromptCodes.credentialCode(status)
    }

    override fun authorize(
        signature: Signature,
        title: String,
        description: String,
        done: (String?) -> Unit,
    ) {
        val a = activity() ?: fail(ErrorCodes.INTERNAL)
        val builder = BiometricPrompt.Builder(a)
            .setTitle(title)
            .setDescription(description)
            .setConfirmationRequired(true)
        val api29 = Build.VERSION.SDK_INT < Build.VERSION_CODES.R
        if (!api29) builder.setAllowedAuthenticators(PromptCodes.KEY_AUTHENTICATORS)
        show(a, builder, BiometricPrompt.CryptoObject(signature), negativeButton = api29, done)
    }

    /** [done] gets null after a successful device-owner authentication, else an error code. */
    fun authenticateOwner(reason: String, done: (String?) -> Unit) {
        val a = activity() ?: fail(ErrorCodes.INTERNAL)
        if (a.getSystemService(KeyguardManager::class.java)?.isDeviceSecure != true) {
            fail(ErrorCodes.APPROVAL_NO_CREDENTIAL)
        }
        val builder = BiometricPrompt.Builder(a).setTitle(reason)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setAllowedAuthenticators(PromptCodes.KEY_AUTHENTICATORS)
        } else {
            @Suppress("DEPRECATION")
            builder.setDeviceCredentialAllowed(true)
        }
        show(a, builder, null, negativeButton = false, done)
    }

    /** Cancels prompts that are showing (engine shutdown). Their callbacks report a cancel. */
    fun cancelAll() {
        val signals = showing.toList()
        showing.clear()
        signals.forEach { it.cancel() }
    }

    private fun show(
        a: Activity,
        builder: BiometricPrompt.Builder,
        crypto: BiometricPrompt.CryptoObject?,
        negativeButton: Boolean,
        done: (String?) -> Unit,
    ) {
        val signal = CancellationSignal()
        val answer = PromptAnswer { code ->
            showing.remove(signal)
            done(code)
        }
        if (negativeButton) {
            builder.setNegativeButton(PromptCodes.CANCEL_LABEL, a.mainExecutor) { _, _ ->
                answer.negativeButton()
            }
        }
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) =
                answer.succeeded()

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) =
                answer.error(errorCode)

            override fun onAuthenticationFailed() = answer.failed()
        }
        val prompt = builder.build()
        showing.add(signal)
        if (crypto != null) {
            prompt.authenticate(crypto, signal, a.mainExecutor, callback)
        } else {
            prompt.authenticate(signal, a.mainExecutor, callback)
        }
    }
}

/**
 * One prompt's answer: the first final event wins, later ones are ignored. A biometric that did
 * not match ([failed]) is not final: the prompt stays up and the user may retry. Pure, so the JVM
 * tests cover it.
 */
internal class PromptAnswer(private val done: (String?) -> Unit) {
    private var answered = false

    fun succeeded() = answer(null)

    fun error(platformCode: Int) = answer(PromptCodes.authErrorCode(platformCode))

    fun negativeButton() = answer(ErrorCodes.APPROVAL_CANCELLED)

    /** `onAuthenticationFailed`: not an answer. */
    fun failed() = Unit

    private fun answer(code: String?) {
        if (answered) return
        answered = true
        done(code)
    }
}

/** Platform codes → contract codes (§4). The OS message is never passed on. Pure. */
internal object PromptCodes {
    const val CANCEL_LABEL = "취소"

    const val KEY_AUTHENTICATORS =
        BiometricManager.Authenticators.BIOMETRIC_STRONG or
            BiometricManager.Authenticators.DEVICE_CREDENTIAL

    /** BiometricPrompt error → contract code. */
    fun authErrorCode(errorCode: Int): String = when (errorCode) {
        BiometricPrompt.BIOMETRIC_ERROR_CANCELED,
        BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED,
        BiometricPrompt.BIOMETRIC_ERROR_TIMEOUT,
        -> ErrorCodes.APPROVAL_CANCELLED
        BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT,
        BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT,
        -> ErrorCodes.APPROVAL_LOCKED_OUT
        BiometricPrompt.BIOMETRIC_ERROR_NO_BIOMETRICS,
        BiometricPrompt.BIOMETRIC_ERROR_HW_NOT_PRESENT,
        BiometricPrompt.BIOMETRIC_ERROR_NO_DEVICE_CREDENTIAL,
        -> ErrorCodes.APPROVAL_NO_CREDENTIAL
        else -> ErrorCodes.INTERNAL
    }

    /** `BiometricManager.canAuthenticate` → null (usable) or `approval.no_credential`. */
    fun credentialCode(status: Int): String? =
        if (status == BiometricManager.BIOMETRIC_SUCCESS) null else ErrorCodes.APPROVAL_NO_CREDENTIAL
}
