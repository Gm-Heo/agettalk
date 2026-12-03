package io.initl.agettalk.security

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * Security review L1: the app clears only its own clip, never what was copied elsewhere. S7 #2/#9:
 * an owed clear survives engine shutdown and process death, and survives the loss of the token.
 */
class OwnClipTest {
    @get:Rule
    val folder = TemporaryFolder()

    private class MemoryStore : PendingClipStore {
        var saved: PendingClip? = null
        override fun load() = saved
        override fun save(clip: PendingClip) {
            saved = clip
        }
        override fun delete() {
            saved = null
        }
    }

    private val label = "AGETTALK"
    private var now = 1_000_000L
    private val store = MemoryStore()
    private val clip = newClip()

    private fun newClip() = OwnClip(store, label, { now })

    private fun ours(token: String) = ClipView(token, label)

    private val t1 = "1".repeat(32)
    private val t2 = "2".repeat(32)
    private val t3 = "3".repeat(32)
    private val deadline = now + 60_000

    @Test
    fun clearsItsOwnClip() {
        clip.copied(t1, deadline)
        assertTrue(clip.requestClear(readable = true, current = ours(t1)))
        assertFalse(clip.owned)
        assertFalse("nothing of ours left", clip.requestClear(readable = true, current = ours(t1)))
        assertNull(store.saved)
    }

    @Test
    fun neverClearsAnotherAppsClip() {
        clip.copied(t1, deadline)
        assertFalse(clip.requestClear(readable = true, current = ClipView("other", "x")))
        assertFalse(clip.requestClear(readable = true, current = null))
        assertFalse(clip.owned)
        // Even if ours somehow came back later, the ownership was given up.
        assertFalse(clip.onReadable(ours(t1)))
    }

    @Test
    fun aForeignTokenUnderOurLabelIsNotOurs() {
        clip.copied(t1, deadline)
        assertFalse(clip.requestClear(readable = true, current = ClipView(t2, label)))
    }

    @Test
    fun emptyClipboardIsNotCleared() {
        clip.copied(t1, deadline)
        assertFalse(clip.requestClear(readable = true, current = null))
    }

    @Test
    fun withoutAccessItWaitsForFocus() {
        clip.copied(t1, deadline)
        assertFalse(clip.requestClear(readable = false, current = null))
        assertTrue(clip.owned)
        assertTrue(clip.onReadable(ours(t1)))
        assertFalse(clip.owned)
    }

    @Test
    fun aCopyInAnotherAppWhileInTheBackgroundIsKept() {
        clip.copied(t1, deadline)
        assertFalse(clip.requestClear(readable = false, current = null))
        assertFalse(clip.onReadable(ClipView("someone-else", null)))
        assertFalse(clip.owned)
        assertNull(store.saved)
    }

    @Test
    fun focusAloneClearsNothing() {
        clip.copied(t1, deadline)
        assertFalse("no clear was requested", clip.onReadable(ours(t1)))
        assertTrue(clip.owned)
    }

    @Test
    fun aNewCopyReplacesTheToken() {
        clip.copied(t1, deadline)
        clip.copied(t2, deadline)
        assertFalse(clip.requestClear(readable = true, current = ours(t1)))
        clip.copied(t3, deadline)
        assertTrue(clip.requestClear(readable = true, current = ours(t3)))
    }

    // Persistence (S7 #2)

    @Test
    fun theOwedClearIsPersistedWithoutTheText() {
        clip.copied(t1, deadline)
        assertEquals(t1, store.saved!!.token)
        assertEquals(deadline, store.saved!!.deadlineMillis)
    }

    @Test
    fun shutdownWithoutFocusLeavesTheRecordAndTheNextStartClearsAtFirstFocus() {
        clip.copied(t1, deadline)
        // Engine shutdown in the background: cannot read, so nothing is cleared...
        assertFalse(clip.requestClear(readable = false, current = null))
        assertTrue(store.saved != null)
        // ...and the next engine (or process) settles it at its first focus, before any expiry.
        val next = newClip()
        assertTrue(next.owned)
        assertTrue(next.onReadable(ours(t1)))
        assertNull(store.saved)
        assertFalse(newClip().owned)
    }

    @Test
    fun processDeathAfterCopyIsSettledAtTheNextStart() {
        clip.copied(t1, deadline)
        // No shutdown call at all.
        now = deadline + 3_600_000
        assertTrue(newClip().onReadable(ours(t1)))
        assertNull(store.saved)
    }

    @Test
    fun theNextStartKeepsAClipCopiedElsewhere() {
        clip.copied(t1, deadline)
        val next = newClip()
        assertFalse(next.onReadable(ClipView(null, "notes")))
        assertNull(store.saved)
    }

    @Test
    fun shutdownWithFocusClearsAndForgets() {
        clip.copied(t1, deadline)
        assertTrue(clip.requestClear(readable = true, current = ours(t1)))
        assertNull(store.saved)
        assertFalse(newClip().owned)
    }

    // Token loss (S7 #9)

    @Test
    fun ourLabelWithoutExtrasIsOursUntilTheDeadline() {
        clip.copied(t1, deadline)
        now = deadline
        assertTrue(clip.requestClear(readable = true, current = ClipView(null, label)))
    }

    @Test
    fun ourLabelWithoutExtrasAfterTheDeadlineIsLeft() {
        clip.copied(t1, deadline)
        now = deadline + 1
        assertFalse(clip.requestClear(readable = true, current = ClipView(null, label)))
        assertFalse(clip.owned)
    }

    @Test
    fun anotherLabelWithoutExtrasIsNotOurs() {
        clip.copied(t1, deadline)
        assertFalse(clip.requestClear(readable = true, current = ClipView(null, "AGETTALK2")))
        assertFalse(OwnClip.isOurs(PendingClip(t1, deadline), ClipView(null, null), label, now))
    }

    // File store

    @Test
    fun fileStoreRoundTripsAndDeletes() {
        val file = File(folder.root, "clipboard-pending")
        val files = PendingClipFile(file)
        assertNull(files.load())
        files.save(PendingClip(t1, 1234L))
        val loaded = PendingClipFile(file).load()!!
        assertEquals(t1, loaded.token)
        assertEquals(1234L, loaded.deadlineMillis)
        assertEquals("agettalk-clip-v1\n$t1\n1234\n", file.readText())
        files.delete()
        files.delete()
        assertNull(files.load())
    }

    @Test
    fun fileStoreIgnoresDamage() {
        val file = File(folder.root, "clipboard-pending")
        for (text in listOf("", "garbage", "agettalk-clip-v1\nshort\n1\n", "agettalk-clip-v1\n$t1\nx\n")) {
            file.writeText(text)
            assertNull(text, PendingClipFile(file).load())
        }
    }

    @Test
    fun aRestartThroughTheFileClearsAtFirstFocus() {
        val file = File(folder.root, "clipboard-pending")
        OwnClip(PendingClipFile(file), label, { now }).copied(t1, deadline)
        val next = OwnClip(PendingClipFile(file), label, { now })
        assertTrue(next.onReadable(ours(t1)))
        assertFalse(file.exists())
    }
}
