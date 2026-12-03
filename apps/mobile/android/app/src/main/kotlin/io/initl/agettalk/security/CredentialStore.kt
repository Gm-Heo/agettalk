package io.initl.agettalk.security

import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.Base64

/** Everything needed to reconnect to one bridge. It holds no secrets: [keyAlias] is a name. */
class BridgeCredential(
    val bridgeId: String,
    val pin: SpkiPin,
    val keyAlias: String,
    val deviceId: String,
    val serviceEndpoint: String,
    val certificateDer: ByteArray,
)

/**
 * One file per bridge in app-private storage that is excluded from backups. A write replaces the
 * record atomically, so a crash leaves either the old record or the new one.
 *
 * [syncDirectory] makes a rename inside a directory survive a power loss, or throws
 * [IOException]. Production: [fsyncDirectory]. JVM tests pass their own.
 */
class CredentialStore(private val dir: File, private val syncDirectory: (File) -> Unit) {

    /** Null if there is no record. A damaged record is an error, never "not paired". */
    fun read(bridgeId: String): BridgeCredential? {
        val file = file(bridgeId)
        if (!file.exists()) return null
        val lines = try {
            if (file.length() > MAX_FILE_BYTES) fail(ErrorCodes.CREDENTIAL_CORRUPT)
            file.readText(Charsets.UTF_8).split('\n')
        } catch (e: IOException) {
            fail(ErrorCodes.CREDENTIAL_STORAGE, e)
        }
        if (lines.size != 8 || lines[0] != MAGIC || lines[1] != bridgeId || lines[7].isNotEmpty()) {
            fail(ErrorCodes.CREDENTIAL_CORRUPT)
        }
        return try {
            BridgeCredential(
                bridgeId = bridgeId,
                pin = SpkiPin.parse(lines[2]),
                keyAlias = lines[3].also { require(KeyAliases.bridgeIdOf(it) == bridgeId) },
                deviceId = lines[4].also { require(KeyAliases.isUuid(it)) },
                serviceEndpoint = lines[5].also { Endpoints.service(it) },
                certificateDer = Base64.getDecoder().decode(lines[6]),
            )
        } catch (e: IllegalArgumentException) {
            fail(ErrorCodes.CREDENTIAL_CORRUPT, e)
        } catch (e: BridgeSecurityException) {
            fail(ErrorCodes.CREDENTIAL_CORRUPT, e)
        }
    }

    /**
     * Throws if the record was not replaced. Returns false if it was replaced but the directory
     * could not be synced, so after a power loss the old record could come back.
     */
    fun write(c: BridgeCredential): Boolean {
        val lines = listOf(
            MAGIC, c.bridgeId, c.pin.text, c.keyAlias, c.deviceId, c.serviceEndpoint,
            Base64.getEncoder().encodeToString(c.certificateDer), "",
        )
        val target = file(c.bridgeId)
        val temp = File(dir, "${c.bridgeId}.tmp")
        val newDirectory = !dir.exists()
        try {
            Files.createDirectories(dir.toPath())
            FileOutputStream(temp).use {
                it.write(lines.joinToString("\n").toByteArray(Charsets.UTF_8))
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
            fail(ErrorCodes.CREDENTIAL_STORAGE, e)
        }
        return try {
            syncDirectory(dir)
            if (newDirectory) dir.parentFile?.let(syncDirectory)
            true
        } catch (_: IOException) {
            false
        }
    }

    /**
     * The bridge ids that have a record file, in order. Says nothing about
     * whether each record is readable.
     */
    fun bridgeIds(): List<String> =
        (dir.list() ?: emptyArray())
            .filter { it.endsWith(SUFFIX) }
            .map { it.removeSuffix(SUFFIX) }
            .filter(KeyAliases::isUuid)
            .sorted()

    fun delete(bridgeId: String) {
        try {
            Files.deleteIfExists(file(bridgeId).toPath())
        } catch (e: IOException) {
            fail(ErrorCodes.CREDENTIAL_STORAGE, e)
        }
    }

    private fun file(bridgeId: String): File {
        // Also stops path traversal: only canonical lowercase UUIDs become file names.
        if (!KeyAliases.isUuid(bridgeId)) fail(ErrorCodes.INVALID_ARGUMENT)
        return File(dir, "$bridgeId$SUFFIX")
    }

    companion object {
        private const val MAGIC = "agettalk-credential-v1"
        private const val SUFFIX = ".cred"
        private const val MAX_FILE_BYTES = 64 * 1024L

        /** `fsync` on the directory itself, through Android's public system call API. */
        fun fsyncDirectory(dir: File) {
            try {
                val fd = Os.open(dir.path, OsConstants.O_RDONLY, 0)
                try {
                    Os.fsync(fd)
                } finally {
                    Os.close(fd)
                }
            } catch (e: ErrnoException) {
                throw IOException(e)
            }
        }
    }
}
