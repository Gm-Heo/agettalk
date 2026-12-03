package io.initl.agettalk.security

import android.security.keystore.KeyProperties
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/** The user-authentication fields of an approval key's `KeyInfo` (security review S7 #1). */
internal class ApprovalKeyAuth(
    /** `KeyInfo.isUserAuthenticationRequired`. */
    val required: Boolean,
    /** `KeyInfo.isUserAuthenticationRequirementEnforcedBySecureHardware`. */
    val enforcedBySecureHardware: Boolean,
    /** `KeyInfo.getUserAuthenticationType` (API 30+); null on API 29, which cannot report it. */
    val type: Int?,
    /** `KeyInfo.getUserAuthenticationValidityDurationSeconds`. */
    val validitySeconds: Int,
)

/**
 * Whether a Keystore key may serve as an approval key. Pure, so the JVM tests cover it; the
 * Keystore code only reads `KeyInfo` into its arguments.
 */
internal object ApprovalKeyPolicy {
    /** What [KeystoreApprovalKeys] requests on API 30+. */
    const val REQUESTED_TYPE = KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL

    /** First API level whose `KeyInfo` reports the authentication type (Android 11, R). */
    const val TYPE_REPORTED_FROM_SDK = 30

    /**
     * Null if the key is acceptable; else `key.not_hardware_backed`. Required: secure hardware,
     * user authentication required **and** enforced by that hardware, authentication for every use
     * (validity 0; API 29–30 report "every use" as -1, so anything above 0 is refused), and on
     * API 30+ exactly [REQUESTED_TYPE].
     */
    fun problem(level: KeySecurityLevel, auth: ApprovalKeyAuth, sdk: Int): String? {
        val ok = level.hardwareBacked &&
            auth.required &&
            auth.enforcedBySecureHardware &&
            auth.validitySeconds <= 0 &&
            (sdk < TYPE_REPORTED_FROM_SDK || auth.type == REQUESTED_TYPE)
        return if (ok) null else ErrorCodes.KEY_NOT_HARDWARE_BACKED
    }
}

/**
 * Which approval key alias is the bridge's committed key. Android Keystore cannot rename an
 * entry, so a re-enrollment creates the new key under a fresh, uncommitted alias and makes it
 * current only after the prompt and the proof-of-possession check succeed (security review S7 #4).
 */
internal interface ApprovalKeyIndex {
    /** The committed alias, or null. Never an alias of another bridge. */
    fun active(bridgeId: String): String?

    fun setActive(bridgeId: String, alias: String)

    fun clear(bridgeId: String)
}

/** One small file per bridge in `noBackupFilesDir`, replaced atomically. Holds only an alias. */
internal class FileApprovalKeyIndex(private val dir: File) : ApprovalKeyIndex {

    override fun active(bridgeId: String): String? {
        val file = file(bridgeId)
        return try {
            if (!file.exists() || file.length() > MAX_FILE_BYTES) return null
            val lines = file.readText(Charsets.UTF_8).split('\n')
            val alias = lines.getOrNull(1)
            if (lines.size == 3 && lines[0] == MAGIC && lines[2].isEmpty() &&
                alias != null && ApprovalAliases.bridgeIdOf(alias) == bridgeId
            ) {
                alias
            } else {
                // Damaged: no committed key. status says none and the user enrolls again.
                null
            }
        } catch (_: IOException) {
            fail(ErrorCodes.KEY_FAILURE)
        }
    }

    override fun setActive(bridgeId: String, alias: String) {
        if (ApprovalAliases.bridgeIdOf(alias) != bridgeId) fail(ErrorCodes.INVALID_ARGUMENT)
        val target = file(bridgeId)
        val temp = File(dir, "$bridgeId.tmp")
        try {
            Files.createDirectories(dir.toPath())
            FileOutputStream(temp).use {
                it.write("$MAGIC\n$alias\n".toByteArray(Charsets.UTF_8))
                it.fd.sync()
            }
            Files.move(
                temp.toPath(),
                target.toPath(),
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING,
            )
        } catch (e: IOException) {
            temp.delete()
            fail(ErrorCodes.KEY_FAILURE, e)
        }
    }

    override fun clear(bridgeId: String) {
        try {
            Files.deleteIfExists(file(bridgeId).toPath())
        } catch (e: IOException) {
            fail(ErrorCodes.KEY_FAILURE, e)
        }
    }

    private fun file(bridgeId: String): File {
        // Only canonical lowercase UUIDs become file names (no path traversal).
        if (!KeyAliases.isUuid(bridgeId)) fail(ErrorCodes.INVALID_ARGUMENT)
        return File(dir, "$bridgeId$SUFFIX")
    }

    private companion object {
        const val MAGIC = "agettalk-approval-key-v1"
        const val SUFFIX = ".active"
        const val MAX_FILE_BYTES = 4096L
    }
}
