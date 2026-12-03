package io.initl.agettalk.security

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.SecureRandom

/** What we know of the current clip: its description only, never its text. */
internal class ClipView(val token: String?, val label: CharSequence?)

/** Our last clip: its token and when it must be gone (epoch ms). Never the clip text. */
internal class PendingClip(val token: String, val deadlineMillis: Long)

/** Where a clear that is still owed survives engine shutdown and process death. */
internal interface PendingClipStore {
    fun load(): PendingClip?

    fun save(clip: PendingClip)

    fun delete()
}

/**
 * `{token, deadline}` in one small file in `noBackupFilesDir`, replaced atomically. Best effort:
 * an I/O failure only loses the after-restart clear, so it is not reported.
 */
internal class PendingClipFile(private val file: File) : PendingClipStore {
    override fun load(): PendingClip? = try {
        if (!file.exists() || file.length() > MAX_FILE_BYTES) {
            null
        } else {
            val lines = file.readText(Charsets.UTF_8).split('\n')
            val deadline = lines.getOrNull(2)?.toLongOrNull()
            if (lines.size == 4 && lines[0] == MAGIC && TOKEN.matches(lines[1]) &&
                deadline != null && lines[3].isEmpty()
            ) {
                PendingClip(lines[1], deadline)
            } else {
                null
            }
        }
    } catch (_: IOException) {
        null
    }

    override fun save(clip: PendingClip) {
        val temp = File(file.parentFile, "${file.name}.tmp")
        try {
            file.parentFile?.let { Files.createDirectories(it.toPath()) }
            FileOutputStream(temp).use {
                it.write("$MAGIC\n${clip.token}\n${clip.deadlineMillis}\n".toByteArray(Charsets.UTF_8))
                it.fd.sync()
            }
            Files.move(
                temp.toPath(),
                file.toPath(),
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING,
            )
        } catch (_: IOException) {
            temp.delete()
        }
    }

    override fun delete() {
        try {
            Files.deleteIfExists(file.toPath())
        } catch (_: IOException) {
            // A stale record only causes a token comparison at the next start.
        }
    }

    private companion object {
        const val MAGIC = "agettalk-clip-v1"
        const val MAX_FILE_BYTES = 1024L
        val TOKEN = Regex("[0-9a-f]{32}")
    }
}

/**
 * Which clip is ours, and whether clearing is allowed (security review L1: never wipe what the
 * user copied in another app). Pure logic, so the JVM tests cover it.
 *
 * - Android 10+ hides the clipboard from apps that do not have input focus, so in the background
 *   the current clip cannot be compared. Then nothing is cleared; the request is remembered and
 *   decided when the app has focus again. Only the `ClipDescription` (token and label) is read,
 *   never the text, so there is no Android 12+ "pasted from clipboard" notice.
 * - The owed clear is persisted ([store]) when we copy and removed once settled, so engine
 *   shutdown or process death does not lose it (security review S7 #2): a new [OwnClip] loads it
 *   as due and settles it at the first focus.
 * - Token loss (S7 #9): if the description extras are gone (some clipboard paths drop them) but
 *   the clip still has our [label] and our deadline has not passed, it is taken as ours. Residual
 *   risk: within that window another clip labelled exactly [label] without extras would be cleared
 *   too, and after it a clip of ours that lost its extras is left (it is still marked sensitive
 *   where the OS kept that, and Android 13+ drops clips after an hour).
 */
internal class OwnClip(
    private val store: PendingClipStore,
    private val label: String,
    private val clock: () -> Long,
) {
    private var pending: PendingClip? = store.load()
    // A record left by an earlier engine or process is owed now: its timer is gone.
    private var clearDue = pending != null

    /** For tests and the expiry timer. */
    val owned: Boolean get() = pending != null

    /** We just put a clip carrying [token]; it must be gone by [deadlineMillis]. */
    fun copied(token: String, deadlineMillis: Long) {
        val clip = PendingClip(token, deadlineMillis)
        pending = clip
        clearDue = false
        store.save(clip)
    }

    /**
     * Asked to clear (app lock, expiry, shutdown). [readable] is whether the clipboard can be read
     * now; [current] the current clip's description, if any. True means "clear now". If it cannot
     * be decided now, the persisted record stays and the clear waits for focus (or the next start).
     */
    fun requestClear(readable: Boolean, current: ClipView?): Boolean {
        if (pending == null) return false
        clearDue = true
        return decide(readable, current)
    }

    /** The app has focus: settle a clear that had to wait. True means "clear now". */
    fun onReadable(current: ClipView?): Boolean =
        if (clearDue) decide(readable = true, current = current) else false

    private fun decide(readable: Boolean, current: ClipView?): Boolean {
        val own = pending ?: return false
        if (!readable) return false
        // Settled either way: ours is cleared now, or someone else's clip replaced it.
        pending = null
        clearDue = false
        store.delete()
        return current != null && isOurs(own, current, label, clock())
    }

    companion object {
        fun isOurs(own: PendingClip, current: ClipView, label: String, now: Long): Boolean {
            val token = current.token
            if (token != null) return token == own.token
            return current.label?.toString() == label && now <= own.deadlineMillis
        }
    }
}

/**
 * `clipboard.copySensitive` / `clipboard.clearOwn` (contract §7). Main thread only.
 *
 * The clip is marked `ClipDescription.EXTRA_IS_SENSITIVE` (API 33+ honours it: no preview in the
 * copy overlay, keyboards keep it out of their history; older keyboards may read the same key)
 * and carries a random token in its description extras. After the expiry, on app lock, at engine
 * shutdown and when focus returns with a clear pending, the clip is cleared only if it is still
 * ours ([OwnClip]). [pendingFile] keeps an owed clear across shutdown and process death.
 */
internal class SensitiveClipboard(context: Context, pendingFile: File) {
    private val manager = context.getSystemService(ClipboardManager::class.java)
    private val main = Handler(Looper.getMainLooper())
    private val random = SecureRandom()
    private val own = OwnClip(PendingClipFile(pendingFile), LABEL, System::currentTimeMillis)
    // Unknown until the activity reports it; until then nothing is cleared.
    private var hasFocus = false
    private val expire = Runnable { clearOwn() }

    fun copy(text: String, expirySeconds: Int) {
        val manager = manager ?: fail(ErrorCodes.INTERNAL)
        val token = ByteArray(16).also(random::nextBytes).joinToString("") {
            (it.toInt() and 0xff).toString(16).padStart(2, '0')
        }
        val clip = ClipData.newPlainText(LABEL, text)
        clip.description.extras = PersistableBundle().apply {
            putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            putString(EXTRA_TOKEN, token)
        }
        manager.setPrimaryClip(clip)
        own.copied(token, System.currentTimeMillis() + expirySeconds * 1000L)
        main.removeCallbacks(expire)
        main.postDelayed(expire, expirySeconds * 1000L)
    }

    fun clearOwn() {
        main.removeCallbacks(expire)
        if (own.requestClear(hasFocus, current())) clear()
    }

    /** From the activity's `onWindowFocusChanged`. */
    fun onWindowFocusChanged(focused: Boolean) {
        hasFocus = focused
        if (focused && own.onReadable(current())) clear()
    }

    /** Engine shutdown: clear now if we can and it is ours; else the persisted record stays. */
    fun dispose() {
        main.removeCallbacks(expire)
        if (own.requestClear(hasFocus, current())) clear()
    }

    /** Reads only the description, never the clip text. Null if there is none or no access. */
    private fun current(): ClipView? = try {
        manager?.primaryClipDescription?.let {
            ClipView(it.extras?.getString(EXTRA_TOKEN), it.label)
        }
    } catch (_: RuntimeException) {
        null
    }

    private fun clear() {
        try {
            manager?.clearPrimaryClip()
        } catch (_: RuntimeException) {
            // Nothing else to do; the OS also drops old clips eventually.
        }
    }

    companion object {
        const val MAX_EXPIRY_SECONDS = 600
        const val MAX_TEXT_BYTES = 1024 * 1024
        private const val LABEL = "AGETTALK"

        private const val EXTRA_TOKEN = "io.initl.agettalk.clipToken"
    }
}
