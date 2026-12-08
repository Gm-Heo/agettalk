package io.initl.agettalk.security

import java.security.PrivateKey

/**
 * `agettalk.device.<bridgeId>.<32 hex>`. Each bridge has its own keys, and each pairing attempt
 * gets a new random suffix, so a new attempt can never overwrite the key in use.
 */
object KeyAliases {
    private const val PREFIX = "agettalk.device."
    private const val UUID = "[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
    private val UUID_PATTERN = Regex(UUID)
    private val ALIAS_PATTERN = Regex("agettalk\\.device\\.($UUID)\\.[0-9a-f]{32}")

    /** Canonical lowercase form only. */
    fun isUuid(s: String): Boolean = UUID_PATTERN.matches(s)

    fun bridgeIdOf(alias: String): String? = ALIAS_PATTERN.matchEntire(alias)?.groupValues?.get(1)

    fun prefixFor(bridgeId: String): String = "$PREFIX$bridgeId."
}

/** What the OS reports through `KeyInfo`. This is not remote attestation. */
enum class KeySecurityLevel(val wire: String, val hardwareBacked: Boolean) {
    STRONGBOX("strongbox", true),
    TRUSTED_ENVIRONMENT("trusted_environment", true),

    /** Secure hardware of unspecified kind; API 29–30 cannot tell a TEE from StrongBox. */
    UNKNOWN_SECURE("unknown_secure", true),
    SOFTWARE("software", false),
    UNKNOWN("unknown", false),
}

class DeviceKeyInfo(val spki: ByteArray, val level: KeySecurityLevel)

/** Key operations. Production: [AndroidDeviceKeys]. JVM tests use software keys. */
interface DeviceKeys {
    fun aliases(): List<String>

    /** Must only be called for an alias that does not exist yet. */
    fun generate(alias: String)

    /** Null if there is no such key. */
    fun info(alias: String): DeviceKeyInfo?

    /** An opaque handle. Fails with [ErrorCodes.KEY_MISSING] if there is no such key. */
    fun privateKey(alias: String): PrivateKey

    /** ECDSA P-256 with SHA-256 over [message]; returns a DER signature. */
    fun signSha256(alias: String, message: ByteArray): ByteArray

    fun delete(alias: String)
}

/**
 * Ties keys to stored credentials.
 *
 * - **Candidate** key: no credential record refers to it. **Active** key: the one the bridge's
 *   record names.
 * - Pairing always uses a new candidate. [commit] checks everything and atomically replaces the
 *   record, and only then deletes the old key. Any earlier failure leaves the old key and record
 *   working.
 * - [discard] refuses active keys. Leftover candidates (for example after the app was killed)
 *   are deleted when the next pairing with that bridge starts.
 * - A different pin for a known bridge is refused. The user must call [remove] first, so a
 *   swapped QR code cannot replace a trusted bridge.
 * - [remove] is the only operation that deletes an active key without a replacement.
 *
 * Key and record changes go through this class only. Every Flutter engine creates its own
 * instance over the same Keystore and files, so all instances share one process-wide lock.
 */
class CredentialManager(
    private val keys: DeviceKeys,
    private val store: CredentialStore,
    /** Deletes every approval key of a bridge, committed or not ([ApprovalKeys.delete]). */
    private val approvalKeys: (bridgeId: String) -> Unit = {},
    // Last, so existing callers' trailing lambda still means the clock.
    private val clock: () -> Long = System::currentTimeMillis,
) {
    /** Returns the key, creating a candidate if needed. A damaged record blocks creation. */
    fun ensureKey(alias: String): DeviceKeyInfo = locked {
        val bridgeId = bridgeIdOf(alias)
        if (keys.info(alias) != null) return@locked requireHardware(alias)
        val active = store.read(bridgeId)?.keyAlias
        // Never recreate a lost active key under its old name: its certificate would not match.
        if (active == alias) fail(ErrorCodes.KEY_MISSING)
        val prefix = KeyAliases.prefixFor(bridgeId)
        keys.aliases().filter { it.startsWith(prefix) && it != active }.forEach(keys::delete)
        try {
            keys.generate(alias)
            requireHardware(alias)
        } catch (e: Exception) {
            deleteQuietly(alias)
            throw e
        }
    }

    fun createCsr(alias: String): ByteArray = locked {
        bridgeIdOf(alias)
        Pkcs10.create(requireHardware(alias).spki) { keys.signSha256(alias, it) }
    }

    /** Deletes an unused candidate. Does nothing to an active key. */
    fun discard(alias: String) = locked {
        if (store.read(bridgeIdOf(alias))?.keyAlias != alias) keys.delete(alias)
    }

    fun commit(
        bridgeId: String,
        alias: String,
        pin: SpkiPin,
        deviceId: String,
        serviceEndpoint: String,
        certificateDer: ByteArray,
        caCertDer: ByteArray,
        /** The bridge's name for the list. Null keeps the name of an earlier record, if any. */
        displayName: String? = null,
    ) = locked {
        if (bridgeIdOf(alias) != bridgeId || !KeyAliases.isUuid(deviceId)) {
            fail(ErrorCodes.INVALID_ARGUMENT)
        }
        CredentialStore.requireValidName(displayName)
        Endpoints.service(serviceEndpoint)
        val previous = store.read(bridgeId)
        if (previous != null && !previous.pin.sameAs(pin)) fail(ErrorCodes.CREDENTIAL_PIN_CONFLICT)
        if (previous?.keyAlias == alias) fail(ErrorCodes.INVALID_ARGUMENT)
        val spki = requireHardware(alias).spki
        DeviceCertificate.verifyIssued(certificateDer, caCertDer, spki, deviceId, clock())
        val durable = store.write(
            BridgeCredential(
                bridgeId, pin, alias, deviceId, serviceEndpoint, certificateDer,
                displayName ?: previous?.displayName,
            ),
        )
        // Already committed: a failed cleanup must not be reported as a failed pairing. The old
        // key is now an unused candidate and is removed when the next pairing starts. If the
        // rename may not survive a power loss, keep the old key: the old record could come back.
        if (durable && previous != null) deleteQuietly(previous.keyAlias)
    }

    /**
     * Device certificate renewal (PROTOCOL.md §1.3): replaces only the certificate of the active
     * record, for the **same** key. The record must name [alias] and [deviceId]; the new
     * certificate must pass [DeviceCertificate.verifyIssued] for that key and device; [caCertDer]
     * must also have signed the certificate stored now (the Device CA that the pairing trusted,
     * so a different CA can't slip in); and the new one must end later. The record is replaced
     * atomically; any failure leaves it, and the certificate in use, unchanged. No key is
     * created or deleted, and connections need not be retired: the key stays the same.
     */
    fun renew(
        bridgeId: String,
        alias: String,
        deviceId: String,
        certificateDer: ByteArray,
        caCertDer: ByteArray,
    ) = locked {
        if (bridgeIdOf(alias) != bridgeId || !KeyAliases.isUuid(deviceId)) {
            fail(ErrorCodes.INVALID_ARGUMENT)
        }
        val record = store.read(bridgeId) ?: fail(ErrorCodes.CREDENTIAL_MISSING)
        if (record.keyAlias != alias || record.deviceId != deviceId) {
            fail(ErrorCodes.INVALID_ARGUMENT)
        }
        val spki = requireHardware(alias).spki
        val renewed =
            DeviceCertificate.verifyIssued(certificateDer, caCertDer, spki, deviceId, clock())
        val current = DeviceCertificate.parse(record.certificateDer)
        try {
            current.verify(DeviceCertificate.parse(caCertDer).publicKey)
        } catch (e: java.security.GeneralSecurityException) {
            fail(ErrorCodes.CERT_INVALID, e)
        }
        if (!renewed.notAfter.after(current.notAfter)) fail(ErrorCodes.CERT_INVALID)
        store.write(
            BridgeCredential(
                record.bridgeId, record.pin, alias, deviceId, record.serviceEndpoint,
                certificateDer, record.displayName,
            ),
        )
        Unit
    }

    fun get(bridgeId: String): BridgeCredential? = locked { store.read(bridgeId) }

    /**
     * The Bridge announced its next server key (PROTOCOL.md §1.4, SEC-KEY-04), signed by the key
     * that [ServerKeyHandover.verify] checks against the **stored** pin. Kept beside the record
     * until [until]; replaces an earlier announcement. Returns the next pin and its end.
     */
    fun pinNext(
        bridgeId: String,
        nextSpki: ByteArray,
        currentSpki: ByteArray,
        until: String,
        signature: ByteArray,
    ): NextPin = locked {
        val record = store.read(bridgeId) ?: fail(ErrorCodes.CREDENTIAL_MISSING)
        val untilMillis = ServerKeyHandover.untilMillis(until, clock())
        val next = ServerKeyHandover.verify(
            bridgeId, record.pin, currentSpki, nextSpki, until, signature,
        )
        NextPin(next, untilMillis).also { store.writeNext(bridgeId, it) }
    }

    /** The Bridge no longer announces a next key (it was cancelled): forget it. */
    fun clearNext(bridgeId: String) = locked {
        store.deleteNext(bridgeId)
    }

    /** The announced next pin, while it is still accepted. */
    fun nextPin(bridgeId: String): NextPin? = locked { liveNext(bridgeId) }

    /**
     * A connection with the announced next pin worked (the Bridge switched keys, SEC-KEY-05):
     * it becomes the pin. Only the stored, unexpired next pin is taken; anything else is refused
     * and changes nothing.
     */
    fun promote(bridgeId: String, pin: SpkiPin) = locked {
        val record = store.read(bridgeId) ?: fail(ErrorCodes.CREDENTIAL_MISSING)
        val next = liveNext(bridgeId) ?: fail(ErrorCodes.PIN_MISMATCH)
        if (!next.pin.sameAs(pin)) fail(ErrorCodes.PIN_MISMATCH)
        store.write(
            BridgeCredential(
                record.bridgeId, next.pin, record.keyAlias, record.deviceId,
                record.serviceEndpoint, record.certificateDer, record.displayName,
            ),
        )
        store.deleteNext(bridgeId)
    }

    private fun liveNext(bridgeId: String): NextPin? =
        store.readNext(bridgeId)?.takeIf { clock() < it.untilMillis }

    /**
     * Readable records only, in bridge id order, at most [MAX_LIST] (`credential.list`). A damaged
     * record is skipped here; `credential.get` still reports it.
     */
    fun list(): List<BridgeCredential> = locked {
        store.bridgeIds().asSequence().mapNotNull {
            try {
                store.read(it)
            } catch (_: BridgeSecurityException) {
                null
            }
        }.take(MAX_LIST).toList()
    }

    /**
     * Keys go first (device keys, then the bridge's approval keys, security review S7 #7): if this
     * is interrupted or a delete fails, the record stays and a retry finishes the job. Works on
     * damaged records.
     */
    fun remove(bridgeId: String) = locked {
        if (!KeyAliases.isUuid(bridgeId)) fail(ErrorCodes.INVALID_ARGUMENT)
        val prefix = KeyAliases.prefixFor(bridgeId)
        keys.aliases().filter { it.startsWith(prefix) }.forEach(keys::delete)
        approvalKeys(bridgeId)
        store.delete(bridgeId)
    }

    /**
     * Client identity for a connection. The alias must be active and bound to this [pin], or to
     * the announced next pin while it is accepted.
     */
    fun identityFor(alias: String, pin: SpkiPin): DeviceIdentity = locked {
        val bridgeId = bridgeIdOf(alias)
        val record = store.read(bridgeId)
        if (record == null || record.keyAlias != alias) fail(ErrorCodes.CREDENTIAL_MISSING)
        // The announced next pin too (SEC-KEY-05): only while it is accepted.
        if (!record.pin.sameAs(pin) && liveNext(bridgeId)?.pin?.sameAs(pin) != true) {
            fail(ErrorCodes.CREDENTIAL_PIN_CONFLICT)
        }
        val spki = requireHardware(alias).spki
        val cert = DeviceCertificate.parse(record.certificateDer)
        DeviceCertificate.requireUsable(cert, spki, clock())
        DeviceIdentity(bridgeId, keys.privateKey(alias), cert)
    }

    private fun requireHardware(alias: String): DeviceKeyInfo {
        val info = keys.info(alias) ?: fail(ErrorCodes.KEY_MISSING)
        if (!info.level.hardwareBacked) fail(ErrorCodes.KEY_NOT_HARDWARE_BACKED)
        return info
    }

    private fun bridgeIdOf(alias: String): String =
        KeyAliases.bridgeIdOf(alias) ?: fail(ErrorCodes.INVALID_ARGUMENT)

    private fun deleteQuietly(alias: String) {
        try {
            keys.delete(alias)
        } catch (_: Exception) {
            // Left for the cleanup in the next ensureKey().
        }
    }

    private companion object {
        val LOCK = Any()
        const val MAX_LIST = 64

        inline fun <T> locked(block: () -> T): T = synchronized(LOCK, block)
    }
}
