package io.initl.agettalk.security

import java.time.Instant
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** PROTOCOL.md §10.3 signing input, the shared reveal rule and the expiry check (S7). */
class ApprovalSigningInputTest {
    private fun codeOf(block: () -> Unit): String =
        assertThrows(BridgeSecurityException::class.java) { block() }.code

    @Test
    fun vectorMatchesProtocol() {
        val input = ApprovalSigningInput.build(vectorFields())
        assertEquals(413, input.size)
        assertEquals(
            "5e66dd522a463b408459cb1ca647c5d25c94bc22a61eb6d09120d099f68f12d5",
            hex(ApprovalSigningInput.sha256(input)),
        )
    }

    @Test
    fun vectorStartsWithDomainAndEndsWithExpiry() {
        val input = ApprovalSigningInput.build(vectorFields())
        assertArrayEquals(byteArrayOf(0, 0, 0, 19), input.copyOfRange(0, 4))
        assertArrayEquals("agettalk-approve-v1".toByteArray(), input.copyOfRange(4, 23))
        assertArrayEquals(
            byteArrayOf(0, 0, 0, 24) + "2026-12-02T00:00:30.000Z".toByteArray(),
            input.copyOfRange(input.size - 28, input.size),
        )
    }

    @Test
    fun everyFieldChangesTheInput() {
        val base = hex(ApprovalSigningInput.build(vectorFields()))
        val variants = listOf(
            vectorFields(deviceId = "dev-b"),
            vectorFields(generation = 4),
            vectorFields(hostKey = ""),
            vectorFields(cwd = "/home"),
            vectorFields(kind = "ssh.connect"),
        )
        for (v in variants) assertFalse(base == hex(ApprovalSigningInput.build(v)))
    }

    @Test
    fun digestMismatchIsRejected() {
        assertEquals(
            ErrorCodes.APPROVAL_DIGEST_MISMATCH,
            codeOf { ApprovalSigningInput.build(vectorFields(text = "rm -rf /tmp/y")) },
        )
    }

    @Test
    fun badArgumentsAreRejected() {
        val bad = listOf(
            vectorFields(kind = "ssh.shell"),
            vectorFields(textDigest = ByteArray(31)),
            vectorFields(nonce = ByteArray(33)),
            vectorFields(profileDigest = ByteArray(0)),
            vectorFields(generation = -1),
            vectorFields(bridgeId = "00000000-0000-4000-8000-00000000000A"),
            vectorFields(target = "x".repeat(ApprovalSigningInput.MAX_FIELD_BYTES + 1)),
        )
        for (f in bad) assertEquals(ErrorCodes.INVALID_ARGUMENT, codeOf { ApprovalSigningInput.build(f) })
    }

    /** PROTOCOL.md §11.5: `ai.approve` binds `keyId = hostKey = ""`; anything else is refused. */
    @Test
    fun aiApproveRequiresEmptyKeyIdAndHostKey() {
        ApprovalSigningInput.build(vectorFields(kind = "ai.approve", hostKey = ""))
        for (f in listOf(
            vectorFields(kind = "ai.approve", hostKey = "SHA256:AQEB"),
            vectorFields(kind = "ai.approve", hostKey = "", keyId = "key-1"),
        )) {
            assertEquals(ErrorCodes.INVALID_ARGUMENT, codeOf { ApprovalSigningInput.build(f) })
        }
        // Other kinds keep their host key and key id (with the key's fingerprint, L3).
        ApprovalSigningInput.build(vectorFields(keyId = "key-1", keyFingerprint = KEY_FP))
    }

    /** L3: the SSH key's fingerprint is signed, comes exactly with keyId, and is shown. */
    @Test
    fun keyFingerprintIsBoundAndShown() {
        val a = hex(ApprovalSigningInput.build(vectorFields(keyId = "key-1", keyFingerprint = KEY_FP)))
        val b = hex(
            ApprovalSigningInput.build(
                vectorFields(keyId = "key-1", keyFingerprint = "SHA256:" + "B".repeat(43)),
            ),
        )
        assertFalse(a == b)
        for (f in listOf(
            vectorFields(keyId = "key-1"),
            vectorFields(keyFingerprint = KEY_FP),
            vectorFields(keyId = "key-1", keyFingerprint = "sha256:x"),
            vectorFields(kind = "ai.approve", hostKey = "", keyFingerprint = KEY_FP),
        )) {
            assertEquals(ErrorCodes.INVALID_ARGUMENT, codeOf { ApprovalSigningInput.build(f) })
        }
        val d = ApprovalPrompt.text(
            vectorFields(kind = "ssh.connect", keyId = "key-1", keyFingerprint = KEY_FP, text = "",
                textDigest = ApprovalSigningInput.sha256(ByteArray(0))),
        ).description
        assertTrue(d, d.contains("SSH 키 지문: $KEY_FP"))
    }

    /** A long AI working folder keeps its end (the folder itself), with `…` in front. */
    @Test
    fun longWorkingFolderKeepsItsEnd() {
        val cwd = "C:\\Users\\someone\\" + "x".repeat(200) + "\\projects\\agettalk"
        val text = "Overwrite? [y/N]"
        val d = ApprovalPrompt.text(
            vectorFields(
                kind = "ai.approve", hostKey = "", cwd = cwd, target = "Claude Code",
                text = text, textDigest = ApprovalSigningInput.sha256(text.toByteArray()),
            ),
        ).description
        val line = d.lines().first { it.startsWith("작업 폴더: ") }
        assertTrue(line, line.startsWith("작업 폴더: …"))
        assertTrue(line, line.endsWith("\\projects\\agettalk"))
        assertEquals("작업 폴더: …".length + ApprovalPrompt.MAX_HOST_KEY_CHARACTERS, line.length)
        assertTrue(d.endsWith(ApprovalPrompt.FULL_TEXT_NOTE))

        // Short folders are shown whole; hidden characters are revealed, never split.
        assertEquals("D:\\work", ApprovalPrompt.revealTail("D:\\work", 80).text)
        val tag = String(Character.toChars(0xE0041))
        val tail = ApprovalPrompt.revealTail("a" + tag.repeat(10), maxShown = 20)
        assertEquals("…⟨U+E0041⟩⟨U+E0041⟩", tail.text)
        assertTrue(tail.truncated)
        assertEquals("…cd", ApprovalPrompt.revealTail("abcd", 2).text)
        assertFalse(ApprovalPrompt.revealTail("abcd", 4).truncated)

        // Non-AI prompts are unchanged (no folder line).
        assertFalse(ApprovalPrompt.text(vectorFields()).description.contains("작업 폴더"))
    }

    @Test
    fun enrollmentPopLayout() {
        val spki = SPKI_PREFIX + byteArrayOf(0x04) + ByteArray(64) { 7 }
        assertEquals(91, spki.size)
        val input = ApprovalSigningInput.enrollmentPop(BRIDGE, "dev-a", spki)
        // LP(26-byte domain) + LP(36) + LP(5) + LP(91)
        assertEquals(30 + 40 + 9 + 95, input.size)
        assertArrayEquals(byteArrayOf(0, 0, 0, 91), input.copyOfRange(input.size - 95, input.size - 91))
    }

    /** Same vector as Dart `security_review_ui_test.dart` and Swift `testRevealRuleMatchesDart`. */
    @Test
    fun revealRuleMatchesDartAndSwift() {
        val input = "ls\nrm‮x\t​${String(Character.toChars(0xE0041))}\r é"
        val r = ApprovalPrompt.reveal(input)
        assertEquals("ls↵\nrm⟨U+202E⟩x⟨U+0009⟩⟨U+200B⟩⟨U+E0041⟩⟨U+000D⟩⟨U+2028⟩é", r.text)
        assertFalse(r.truncated)
    }

    @Test
    fun revealNeverDeletes() {
        for (v in listOf(0x00, 0x1B, 0x7F, 0x85, 0x00AD, 0x034F, 0x061C, 0x200D, 0x2060, 0x2066, 0xFEFF, 0xE0001)) {
            val shown = ApprovalPrompt.reveal("a" + String(Character.toChars(v)) + "b").text
            assertTrue(Integer.toHexString(v), shown.contains("⟨U+"))
            assertTrue(shown.startsWith("a") && shown.endsWith("b"))
        }
        assertEquals("a b", ApprovalPrompt.reveal("a b").text)
    }

    @Test
    fun promptShowsKindTargetHostKeyAndCommandAndMarksTruncation() {
        val text = ApprovalPrompt.text(vectorFields())
        assertEquals("AGETTALK SSH 명령 승인", text.title)
        assertTrue(text.description.contains("support@host.example:22"))
        assertTrue(text.description.contains("SHA256:AQEB"))
        assertTrue(text.description.contains("rm -rf /tmp/x"))
        assertFalse(text.description.contains(ApprovalPrompt.FULL_TEXT_NOTE))

        assertEquals(201, ApprovalPrompt.reveal("a".repeat(250), 200).text.length)
        val long = "a".repeat(250)
        val cut = ApprovalPrompt.text(
            vectorFields(text = long, textDigest = ApprovalSigningInput.sha256(long.toByteArray())),
        )
        assertTrue(cut.description.endsWith(ApprovalPrompt.FULL_TEXT_NOTE))
    }

    /** S7 #6: hidden characters expand ~10×, yet the description stays bounded and keeps the note. */
    @Test
    fun revealedPromptStaysBoundedAndKeepsTheTruncationNote() {
        val tag = String(Character.toChars(0xE0041)) // shown as ⟨U+E0041⟩ (9 units)
        val worst = tag.repeat(500)
        val f = vectorFields(
            target = worst,
            hostKey = "​".repeat(500),
            text = worst,
            textDigest = ApprovalSigningInput.sha256(worst.toByteArray()),
        )
        val d = ApprovalPrompt.text(f).description
        assertTrue("${d.length}", d.length <= ApprovalPrompt.MAX_DESCRIPTION_CHARS)
        assertTrue(d.endsWith("\n" + ApprovalPrompt.FULL_TEXT_NOTE))
        assertTrue(d.contains("대상: ⟨U+E0041⟩"))
        assertTrue(d.contains("호스트 키: ⟨U+200B⟩"))
        assertTrue(d.contains("명령: ⟨U+E0041⟩"))
        // Revealed characters are never split by the cap.
        for (line in d.lines().dropLast(1)) {
            assertTrue(line, line.endsWith("⟩…"))
        }

        // Few hidden characters: expanded, nothing cut, no note.
        val short = "rm‮x\ty"
        val s = ApprovalPrompt.text(
            vectorFields(text = short, textDigest = ApprovalSigningInput.sha256(short.toByteArray())),
        ).description
        assertTrue(s.contains("명령: rm⟨U+202E⟩x⟨U+0009⟩y"))
        assertFalse(s.contains(ApprovalPrompt.FULL_TEXT_NOTE))

        // The output cap alone also marks truncation.
        val capped = ApprovalPrompt.reveal(tag.repeat(10), maxShown = 20)
        assertEquals("⟨U+E0041⟩⟨U+E0041⟩…", capped.text)
        assertTrue(capped.truncated)
    }

    @Test
    fun expiryIsCheckedWithThirtySecondsOfSkew() {
        val f = vectorFields() // expiresAt 2026-12-02T00:00:30.000Z
        val expires = Instant.parse("2026-12-02T00:00:30Z").toEpochMilli()
        assertEquals(expires, ApprovalSigningInput.expiryMillis(f.expiresAt))
        ApprovalSigningInput.checkNotExpired(f, expires)
        ApprovalSigningInput.checkNotExpired(f, expires + 30_000)
        assertEquals(
            ErrorCodes.APPROVAL_EXPIRED,
            codeOf { ApprovalSigningInput.checkNotExpired(f, expires + 30_001) },
        )
        for (bad in listOf("2026-12-02T00:00:30Z", "2026-12-02T00:00:30.000+00:00", "2026-13-02T00:00:30.000Z", "")) {
            assertNull(bad, ApprovalSigningInput.expiryMillis(bad))
            assertEquals(
                ErrorCodes.INVALID_ARGUMENT,
                codeOf { ApprovalSigningInput.checkNotExpired(vectorFields(expiresAt = bad), 0) },
            )
        }
    }

    companion object {
        const val BRIDGE = "00000000-0000-4000-8000-000000000001"
        const val KEY_FP = "SHA256:AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM"
        val SPKI_PREFIX = unhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")

        /** PROTOCOL.md §10.3 cross-language vector (same fields as Dart and Swift). */
        fun vectorFields(
            bridgeId: String = BRIDGE,
            deviceId: String = "dev-a",
            kind: String = "ssh.exec",
            generation: Long = 3,
            profileDigest: ByteArray = ByteArray(32) { 2 },
            cwd: String = "/home/test",
            hostKey: String = "SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
            keyId: String = "",
            keyFingerprint: String = "",
            target: String = "support@host.example:22",
            text: String = "rm -rf /tmp/x",
            textDigest: ByteArray =
                unhex("56e9568a063f756214288981d1d1a7eaa6bf8feb375c6e4c64a6843deadabc6e"),
            nonce: ByteArray = ByteArray(32) { 1 },
            expiresAt: String = "2026-12-02T00:00:30.000Z",
        ) = ApprovalSigningFields(
            bridgeId = bridgeId,
            deviceId = deviceId,
            challengeId = "ch-00112233445566778899aabbccddeeff",
            requestId = "req-1",
            kind = kind,
            roomId = "room-1",
            sessionId = "sess-1",
            generation = generation,
            target = target,
            profileId = "prof-1",
            profileDigest = profileDigest,
            cwd = cwd,
            keyId = keyId,
            keyFingerprint = keyFingerprint,
            hostKey = hostKey,
            text = text,
            textDigest = textDigest,
            nonce = nonce,
            expiresAt = expiresAt,
        )

        fun hex(b: ByteArray) = b.joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }

        fun unhex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    }
}
