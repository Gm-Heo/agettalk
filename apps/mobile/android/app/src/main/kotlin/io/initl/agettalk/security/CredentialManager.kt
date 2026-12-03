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

    fun get(bridgeId: String): BridgeCredential? = locked { store.read(bridgeId) }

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

    /** Client identity for a connection. The alias must be active and bound to this [pin]. */
    fun identityFor(alias: String, pin: SpkiPin): DeviceIdentity = locked {
        val bridgeId = bridgeIdOf(alias)
        val record = store.read(bridgeId)
        if (record == null || record.keyAlias != alias) fail(ErrorCodes.CREDENTIAL_MISSING)
        if (!record.pin.sameAs(pin)) fail(ErrorCodes.CREDENTIAL_PIN_CONFLICT)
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
