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

/** An announced next server pin (PROTOCOL.md §1.4) and when it stops being accepted. */
class NextPin(val pin: SpkiPin, val untilMillis: Long)

/** Everything needed to reconnect to one bridge. It holds no secrets: [keyAlias] is a name. */
class BridgeCredential(
    val bridgeId: String,
    val pin: SpkiPin,
    val keyAlias: String,
    val deviceId: String,
    val serviceEndpoint: String,
    val certificateDer: ByteArray,
    /** Shown in the bridge list. Null for v1 records, which were written without one. */
    val displayName: String? = null,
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
        // v1: 8 lines, no name. v2: 9 lines, the name (base64 UTF-8, may be empty) is line 7.
        val v1 = lines.size == 8 && lines[0] == MAGIC_V1
        val v2 = lines.size == 9 && lines[0] == MAGIC
        if (!(v1 || v2) || lines[1] != bridgeId || lines.last().isNotEmpty()) {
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
                displayName = if (v2) decodeName(lines[7]) else null,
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
        requireValidName(c.displayName)
        val name = c.displayName?.let {
            Base64.getEncoder().encodeToString(it.toByteArray(Charsets.UTF_8))
        } ?: ""
        val lines = listOf(
            MAGIC, c.bridgeId, c.pin.text, c.keyAlias, c.deviceId, c.serviceEndpoint,
            Base64.getEncoder().encodeToString(c.certificateDer), name, "",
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
            // The announced next pin first: it is never used without its record.
            Files.deleteIfExists(nextFile(bridgeId).toPath())
            Files.deleteIfExists(file(bridgeId).toPath())
        } catch (e: IOException) {
            fail(ErrorCodes.CREDENTIAL_STORAGE, e)
        }
    }

    /**
     * The bridge's announced next server pin (PROTOCOL.md §1.4), kept beside the record until
     * [untilMillis]. Null if there is none. A damaged file is an error.
     */
    fun readNext(bridgeId: String): NextPin? {
        val file = nextFile(bridgeId)
        if (!file.exists()) return null
        val lines = try {
            if (file.length() > 1024) fail(ErrorCodes.CREDENTIAL_CORRUPT)
            file.readText(Charsets.UTF_8).split('\n')
        } catch (e: IOException) {
            fail(ErrorCodes.CREDENTIAL_STORAGE, e)
        }
        if (lines.size != 5 || lines[0] != NEXT_MAGIC || lines[1] != bridgeId || lines[4] != "") {
            fail(ErrorCodes.CREDENTIAL_CORRUPT)
        }
        return try {
            NextPin(SpkiPin.parse(lines[2]), lines[3].toLong())
        } catch (e: NumberFormatException) {
            fail(ErrorCodes.CREDENTIAL_CORRUPT, e)
        } catch (e: BridgeSecurityException) {
            fail(ErrorCodes.CREDENTIAL_CORRUPT, e)
        }
    }

    /** Replaces the next pin atomically. Throws if it was not written. */
    fun writeNext(bridgeId: String, next: NextPin) {
        val text = listOf(NEXT_MAGIC, bridgeId, next.pin.text, next.untilMillis.toString(), "")
            .joinToString("\n")
        val target = nextFile(bridgeId)
        val temp = File(dir, "$bridgeId.next.tmp")
        try {
            Files.createDirectories(dir.toPath())
            FileOutputStream(temp).use {
                it.write(text.toByteArray(Charsets.UTF_8))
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
        try {
            syncDirectory(dir)
        } catch (_: IOException) {
            // The pin is only a convenience: without it the phone pairs again.
        }
    }

    fun deleteNext(bridgeId: String) {
        try {
            Files.deleteIfExists(nextFile(bridgeId).toPath())
        } catch (e: IOException) {
            fail(ErrorCodes.CREDENTIAL_STORAGE, e)
        }
    }

    private fun nextFile(bridgeId: String): File {
        if (!KeyAliases.isUuid(bridgeId)) fail(ErrorCodes.INVALID_ARGUMENT)
        return File(dir, "$bridgeId$NEXT_SUFFIX")
    }

    private fun file(bridgeId: String): File {
        // Also stops path traversal: only canonical lowercase UUIDs become file names.
        if (!KeyAliases.isUuid(bridgeId)) fail(ErrorCodes.INVALID_ARGUMENT)
        return File(dir, "$bridgeId$SUFFIX")
    }

    companion object {
        /** Written by older builds: no display name. Still read. */
        private const val MAGIC_V1 = "agettalk-credential-v1"
        private const val MAGIC = "agettalk-credential-v2"
        private const val SUFFIX = ".cred"
        private const val NEXT_SUFFIX = ".next"
        private const val NEXT_MAGIC = "agettalk-next-pin-v1"
        private const val MAX_FILE_BYTES = 64 * 1024L

        /** Same limit as Dart `BridgeCredential.maxDisplayNameBytes`. */
        const val MAX_NAME_BYTES = 256

        /**
         * A display name is 1..[MAX_NAME_BYTES] UTF-8 bytes without line breaks or other control
         * characters. Dart checks the full name rules; this only keeps the record sane.
         */
        fun isValidName(name: String): Boolean {
            val bytes = name.toByteArray(Charsets.UTF_8)
            return name.isNotEmpty() &&
                bytes.size <= MAX_NAME_BYTES &&
                // An unpaired surrogate would not survive the UTF-8 round trip.
                String(bytes, Charsets.UTF_8) == name &&
                name.none { it.isISOControl() }
        }

        fun requireValidName(name: String?) {
            if (name != null && !isValidName(name)) fail(ErrorCodes.INVALID_ARGUMENT)
        }

        /** Empty → no name. Bad base64 or a bad name throws [IllegalArgumentException] (corrupt). */
        private fun decodeName(field: String): String? {
            if (field.isEmpty()) return null
            val name = String(Base64.getDecoder().decode(field), Charsets.UTF_8)
            require(isValidName(name))
            return name
        }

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
