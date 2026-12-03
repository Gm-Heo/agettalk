package io.initl.agettalk.security

import java.security.GeneralSecurityException
import java.security.ProviderException

/** One key slot. Production: [AndroidDeviceKeys] with a fixed alias. */
internal interface KeySlot {
    fun generate(strongBox: Boolean)

    /** Makes the same kind of signature TLS needs, and verifies it. */
    fun selfTest()

    fun level(): KeySecurityLevel

    fun delete()
}

/**
 * Tries StrongBox, then the TEE once (ADR-0005).
 *
 * Some StrongBox chips advertise support but cannot generate this key or sign with
 * `NONEwithECDSA`. Their errors are not reliably distinguishable, so any Keystore failure in
 * either step falls back. A general Keystore fault makes the TEE attempt fail too, and that error
 * carries the StrongBox one as suppressed. Programming errors do not fall back.
 *
 * Both attempts must pass the same checks. A software or unknown level never falls back.
 */
internal object StrongBoxFallback {
    fun create(slot: KeySlot) {
        val first = try {
            attempt(slot, strongBox = true)
            return
        } catch (e: GeneralSecurityException) {
            e
        } catch (e: ProviderException) {
            e
        } catch (e: BridgeSecurityException) {
            if (e.code != ErrorCodes.KEY_FAILURE) throw e
            e
        }
        try {
            // If the failed key cannot be deleted, there is no second attempt.
            slot.delete()
            attempt(slot, strongBox = false)
        } catch (e: Exception) {
            e.addSuppressed(first)
            throw e
        }
    }

    private fun attempt(slot: KeySlot, strongBox: Boolean) {
        slot.generate(strongBox)
        slot.selfTest()
        if (!slot.level().hardwareBacked) fail(ErrorCodes.KEY_NOT_HARDWARE_BACKED)
    }
}
