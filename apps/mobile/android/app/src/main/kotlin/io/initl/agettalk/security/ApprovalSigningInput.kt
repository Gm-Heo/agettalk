package io.initl.agettalk.security

import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.time.Instant
import java.time.format.DateTimeParseException
import java.util.Locale

/**
 * The challenge fields that `approvalKey.sign` binds (docs/design/mobile-approval-key-channel.md
 * §3). Dart passes fields, never bytes to sign. Pure Kotlin, so the JVM tests cover it.
 */
class ApprovalSigningFields(
    val bridgeId: String,
    val deviceId: String,
    val challengeId: String,
    val requestId: String,
    val kind: String,
    val roomId: String,
    val sessionId: String,
    /** Non-negative (checked when read from the channel). */
    val generation: Long,
    val target: String,
    val profileId: String,
    /** 32 B. */
    val profileDigest: ByteArray,
    val cwd: String,
    /** `""` when absent. */
    val keyId: String,
    /**
     * OpenSSH `SHA256:...` fingerprint of the SSH key [keyId] names (L3); `""` exactly when
     * [keyId] is.
     */
    val keyFingerprint: String,
    /** `""` when absent. */
    val hostKey: String,
    val text: String,
    /** 32 B; must equal SHA-256(UTF-8(text)). */
    val textDigest: ByteArray,
    /** 32 B. */
    val nonce: ByteArray,
    val expiresAt: String,
)

/** `LP(x)` = u32 big-endian byte length ‖ x (PROTOCOL.md §2.1). */
internal class LpWriter {
    private val out = ByteArrayOutputStream()

    fun data(field: ByteArray) {
        val n = field.size
        out.write(n ushr 24)
        out.write(n ushr 16)
        out.write(n ushr 8)
        out.write(n)
        out.write(field)
    }

    fun text(s: String) = data(s.toByteArray(Charsets.UTF_8))

    /** `LP(u64be(v))` (8 bytes). */
    fun u64(v: Long) = data(ByteArray(8) { (v ushr (56 - 8 * it)).toByte() })

    fun bytes(): ByteArray = out.toByteArray()
}

/**
 * Builds the approve-v1 signing input natively from the fields (PROTOCOL.md §10.3). Same bytes as
 * Dart `approvalSigningInput`, Swift `ApprovalSigningInput` and Rust `bridge_rooms::challenge`.
 */
object ApprovalSigningInput {
    const val DOMAIN = "agettalk-approve-v1"
    const val ENROLL_DOMAIN = "agettalk-approve-enroll-v1"
    /**
     * `db.export` (L7): the same fields as `db.query`, its own kind (an unmasked result).
     * `ai.approve`: AI room answer (PROTOCOL.md §11.5); keyId and hostKey are always `""`.
     * [ORCH_KINDS]: the AI talk group's approvals (PROTOCOL.md §13.2), enabled 2026-12-10 by the
     * owner's decision together with the Rust build gates, Dart `ApproveV1Gates.enabled` and Swift
     * `ApprovalSigningInput.kinds` (vectors: `gatedVectors` of approve-v1-vectors.json).
     */
    val ORCH_KINDS = setOf("delegation.approve", "schedule.approve", "agent.confirm")
    val KINDS = setOf("ssh.connect", "ssh.exec", "db.connect", "db.query", "db.export", "ai.approve") +
        ORCH_KINDS

    /**
     * `browser.credential` (PROTOCOL.md §13.9): known, but gated off with the Rust
     * `browser_credentials` build gate and Dart `ApproveV1Gates`: **not** in [KINDS], so it is
     * refused (`invalid_argument`). To enable it, add it to [KINDS]; its field rules below
     * already apply (vectors: `browserVectors`).
     */
    val BROWSER_KINDS = setOf("browser.credential")

    /** §13.9: `site:` + `site-` + 32 lowercase hex. */
    private val BROWSER_CWD = Regex("site:site-[0-9a-f]{32}")

    /** §13.2: an orchestration approval's `cwd` is `project:<name>`, never a path. */
    const val ORCH_CWD_PREFIX = "project:"

    /** `project:` + a project name of at most 128 bytes (Dart `OrchChallengeLimits.maxCwdBytes`). */
    const val ORCH_MAX_CWD_BYTES = 8 + 128

    /** Far above any wire limit (§10.2 `input.submit` text ≤ 16 KiB); stops absurd channel input. */
    const val MAX_FIELD_BYTES = 64 * 1024

    /**
     * How far the phone's wall clock may be behind the Bridge's before an unexpired challenge is
     * refused here. The Bridge measures the 30 s with its monotonic clock and is the authority;
     * this check only stops the prompt for a challenge that is clearly stale.
     */
    const val CLOCK_SKEW_ALLOWANCE_MS = 30_000L

    private val OPENSSH_FINGERPRINT = Regex("SHA256:[A-Za-z0-9+/]{43}")

    private val EXPIRES_AT = Regex("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3}Z")

    /** Step 1 of the contract: types and lengths. Throws `invalid_argument`. */
    fun validate(f: ApprovalSigningFields) {
        val strings = listOf(
            f.bridgeId, f.deviceId, f.challengeId, f.requestId, f.kind, f.roomId, f.sessionId,
            f.target, f.profileId, f.cwd, f.keyId, f.keyFingerprint, f.hostKey, f.text,
            f.expiresAt,
        )
        if (!KeyAliases.isUuid(f.bridgeId) ||
            f.kind !in KINDS ||
            f.generation < 0 ||
            f.profileDigest.size != 32 ||
            f.textDigest.size != 32 ||
            f.nonce.size != 32 ||
            strings.any { it.toByteArray(Charsets.UTF_8).size > MAX_FIELD_BYTES } ||
            // PROTOCOL.md §11.5: an AI answer never binds an SSH key or host key.
            (f.kind == "ai.approve" && (f.keyId.isNotEmpty() || f.hostKey.isNotEmpty())) ||
            // PROTOCOL.md §13.2: no key, no host key, `cwd` = `project:<name>`.
            (f.kind in ORCH_KINDS && (
                f.keyId.isNotEmpty() || f.keyFingerprint.isNotEmpty() || f.hostKey.isNotEmpty() ||
                    !f.cwd.startsWith(ORCH_CWD_PREFIX) ||
                    f.cwd.toByteArray(Charsets.UTF_8).size > ORCH_MAX_CWD_BYTES
                )) ||
            // PROTOCOL.md §13.9: no key, no host key, `cwd` = `site:<siteId>`.
            (f.kind in BROWSER_KINDS && (
                f.keyId.isNotEmpty() || f.keyFingerprint.isNotEmpty() || f.hostKey.isNotEmpty() ||
                    !BROWSER_CWD.matches(f.cwd)
                )) ||
            // L3: the key's fingerprint comes exactly with its id.
            f.keyId.isEmpty() != f.keyFingerprint.isEmpty() ||
            (f.keyFingerprint.isNotEmpty() && !OPENSSH_FINGERPRINT.matches(f.keyFingerprint))
        ) {
            fail(ErrorCodes.INVALID_ARGUMENT)
        }
    }

    /** Step 2: `SHA-256(text) == textDigest`, in constant time. Throws `approval.digest_mismatch`. */
    fun checkDigest(f: ApprovalSigningFields) {
        if (!MessageDigest.isEqual(sha256(f.text.toByteArray(Charsets.UTF_8)), f.textDigest)) {
            fail(ErrorCodes.APPROVAL_DIGEST_MISMATCH)
        }
    }

    /** `expiresAt` (`YYYY-MM-DDTHH:MM:SS.mmmZ`) in epoch milliseconds; null if malformed. */
    fun expiryMillis(s: String): Long? {
        if (!EXPIRES_AT.matches(s)) return null
        return try {
            Instant.parse(s).toEpochMilli()
        } catch (_: DateTimeParseException) {
            null
        }
    }

    /**
     * The latest time (epoch ms) at which a signature may still be made: `expiresAt` + 30 s.
     * Throws `invalid_argument` if `expiresAt` is malformed.
     */
    fun deadlineMillis(f: ApprovalSigningFields): Long =
        (expiryMillis(f.expiresAt) ?: fail(ErrorCodes.INVALID_ARGUMENT)) + CLOCK_SKEW_ALLOWANCE_MS

    /** Step 3: `approval.expired` if [nowMillis] is later than `expiresAt` + 30 s. */
    fun checkNotExpired(f: ApprovalSigningFields, nowMillis: Long) {
        if (nowMillis > deadlineMillis(f)) fail(ErrorCodes.APPROVAL_EXPIRED)
    }

    /**
     * `LP("agettalk-approve-v1") ‖ LP(bridgeId) ‖ LP(deviceId) ‖ LP(challengeId) ‖
     * LP(requestId) ‖ LP(kind) ‖ LP(roomId) ‖ LP(sessionId) ‖ LP(u64be(generation)) ‖
     * LP(target) ‖ LP(profileId) ‖ LP(profileDigest) ‖ LP(cwd) ‖ LP(keyId|"") ‖
     * LP(keyFingerprint|"") ‖ LP(hostKey|"") ‖ LP(SHA-256(text)) ‖ LP(nonce) ‖ LP(expiresAt)`. Validates and checks the
     * digest first.
     */
    fun build(f: ApprovalSigningFields): ByteArray {
        validate(f)
        checkDigest(f)
        val w = LpWriter()
        w.text(DOMAIN)
        w.text(f.bridgeId)
        w.text(f.deviceId)
        w.text(f.challengeId)
        w.text(f.requestId)
        w.text(f.kind)
        w.text(f.roomId)
        w.text(f.sessionId)
        w.u64(f.generation)
        w.text(f.target)
        w.text(f.profileId)
        w.data(f.profileDigest)
        w.text(f.cwd)
        w.text(f.keyId)
        w.text(f.keyFingerprint)
        w.text(f.hostKey)
        w.data(sha256(f.text.toByteArray(Charsets.UTF_8)))
        w.data(f.nonce)
        w.text(f.expiresAt)
        return w.bytes()
    }

    /** `LP("agettalk-approve-enroll-v1") ‖ LP(bridgeId) ‖ LP(deviceId) ‖ LP(spkiDer)`. */
    fun enrollmentPop(bridgeId: String, deviceId: String, spki: ByteArray): ByteArray {
        val w = LpWriter()
        w.text(ENROLL_DOMAIN)
        w.text(bridgeId)
        w.text(deviceId)
        w.data(spki)
        return w.bytes()
    }

    fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)
}

/**
 * The text the OS authentication prompt shows (contract §3 step 4): kind, target, host key for
 * SSH, and the start of a command with hidden characters made visible by [reveal]. Same rule as
 * the Dart approval sheet (`revealHidden`) and Swift `ApprovalPrompt`.
 */
object ApprovalPrompt {
    const val MAX_COMMAND_CHARACTERS = 200
    const val MAX_TARGET_CHARACTERS = 120
    const val MAX_HOST_KEY_CHARACTERS = 80

    /**
     * Caps on the *shown* text (UTF-16 units) after the reveal rule, which can turn one source
     * character into ten (`⟨U+E0041⟩`). With the labels, line breaks and [FULL_TEXT_NOTE] the
     * description stays below [MAX_DESCRIPTION_CHARS] (security review S7 #6).
     */
    const val MAX_TARGET_SHOWN = 240
    const val MAX_HOST_KEY_SHOWN = 160
    const val MAX_COMMAND_SHOWN = 400

    /** A safe total for the BiometricPrompt description. */
    const val MAX_DESCRIPTION_CHARS = 1000

    /** Added whenever any field was cut for the prompt. */
    const val FULL_TEXT_NOTE = "(전체 내용은 앱 화면에서 확인)"
    const val ENROLL_TITLE = "AGETTALK 승인 키 등록"
    const val ENROLL_DESCRIPTION = "이 휴대폰의 승인 키를 만듭니다. PC에서 6자리 코드를 확인해 승인해야 쓸 수 있습니다."

    /** Title and description for BiometricPrompt. */
    class Text(val title: String, val description: String) {
        /** Title and description as one string (the iOS `localizedReason`). */
        val reason: String get() = "$title\n$description"
    }

    fun text(f: ApprovalSigningFields): Text {
        var truncated = false
        fun shown(s: String, limit: Int, maxShown: Int): String {
            val r = reveal(s, limit, maxShown)
            if (r.truncated) truncated = true
            return r.text
        }
        val ai = f.kind == "ai.approve"
        val target = shown(f.target, MAX_TARGET_CHARACTERS, MAX_TARGET_SHOWN)
        val lines = mutableListOf(if (ai) "프로필: $target" else "대상: $target")
        if (ai && f.cwd.isNotEmpty()) {
            // Same total budget as the host key line, which AI rooms never have. A long folder
            // keeps its end (the folder itself), not its drive or home prefix.
            val r = revealTail(f.cwd, MAX_HOST_KEY_CHARACTERS, MAX_HOST_KEY_SHOWN)
            if (r.truncated) truncated = true
            lines += "작업 폴더: ${r.text}"
        }
        if (f.hostKey.isNotEmpty()) {
            lines += "호스트 키: ${shown(f.hostKey, MAX_HOST_KEY_CHARACTERS, MAX_HOST_KEY_SHOWN)}"
        }
        if (f.keyFingerprint.isNotEmpty()) {
            // L3: the user's SSH key, by its public fingerprint (validated: ASCII, 50 chars).
            lines += "SSH 키 지문: ${f.keyFingerprint}"
        }
        if (f.text.isNotEmpty()) {
            val label = if (ai) "감지된 질문" else "명령"
            lines += "$label: ${shown(f.text, MAX_COMMAND_CHARACTERS, MAX_COMMAND_SHOWN)}"
        }
        if (truncated) lines += FULL_TEXT_NOTE
        return Text("AGETTALK ${kindLabel(f.kind)} 승인", lines.joinToString("\n"))
    }

    private fun kindLabel(kind: String): String = when (kind) {
        "ssh.connect" -> "SSH 연결"
        "ssh.exec" -> "SSH 명령"
        "db.connect" -> "DB 연결"
        "db.query" -> "DB 쿼리"
        "db.export" -> "DB 내보내기(가리지 않은 결과)"
        "ai.approve" -> "AI CLI 응답"
        "delegation.approve" -> "위임 작업"
        "schedule.approve" -> "스케줄 등록"
        "agent.confirm" -> "에이전트 확인 요청 답"
        "browser.credential" -> "저장된 로그인 사용"
        else -> "작업"
    }

    /**
     * Characters the Bridge strips from remote text (PROTOCOL.md §10.9, Rust `keep`), Dart
     * `isHiddenRemoteChar` and Swift `ApprovalPrompt.isHidden`: C0/C1 controls and DEL (except LF
     * and TAB, which [reveal] handles itself), the listed format characters, U+034F and
     * U+2028/2029. An explicit list, not `Character.getType`, so the languages cannot disagree.
     */
    fun isHidden(v: Int): Boolean {
        if (v == 0x0A || v == 0x09) return false
        if (v < 0x20 || v in 0x7F..0x9F) return true
        return v == 0x00AD || v == 0x034F || v in 0x0600..0x0605 || v == 0x061C || v == 0x06DD ||
            v == 0x070F || v in 0x0890..0x0891 || v == 0x08E2 || v == 0x180E ||
            v in 0x200B..0x200F || v in 0x2028..0x202E || v in 0x2060..0x2064 ||
            v in 0x2066..0x206F || v == 0xFEFF || v in 0xFFF9..0xFFFB || v == 0x110BD ||
            v == 0x110CD || v in 0x13430..0x1343F || v in 0x1BCA0..0x1BCA3 ||
            v in 0x1D173..0x1D17A || v in 0xE0000..0xE007F
    }

    class Revealed(val text: String, val truncated: Boolean)

    /**
     * The shared "reveal" rule: LF becomes `↵` followed by a line break; TAB and every [isHidden]
     * character become `⟨U+XXXX⟩` (upper-case hex, at least 4 digits); everything else is kept.
     * Nothing is deleted, so what is shown maps one to one onto the signed bytes. At most [limit]
     * source code points are shown, and at most [maxShown] UTF-16 units before the `…` (a
     * revealed character is never split); then `…`.
     */
    fun reveal(s: String, limit: Int = Int.MAX_VALUE, maxShown: Int = Int.MAX_VALUE): Revealed {
        val out = StringBuilder()
        var count = 0
        var i = 0
        while (i < s.length) {
            if (count == limit) return Revealed(out.append('…').toString(), true)
            val v = s.codePointAt(i)
            val piece = when {
                v == 0x0A -> "↵\n"
                v == 0x09 || isHidden(v) -> "⟨U+${hex4(v)}⟩"
                else -> String(Character.toChars(v))
            }
            if (out.length + piece.length > maxShown) {
                return Revealed(out.append('…').toString(), true)
            }
            out.append(piece)
            count++
            i += Character.charCount(v)
        }
        return Revealed(out.toString(), false)
    }

    /**
     * [reveal] that keeps the **end**: at most [limit] source code points and [maxShown] UTF-16
     * units counted from the end, then `…` in front (a revealed character is never split). Used
     * for paths, where the last folder is the part that matters.
     */
    fun revealTail(s: String, limit: Int = Int.MAX_VALUE, maxShown: Int = Int.MAX_VALUE): Revealed {
        val pieces = ArrayList<String>()
        var length = 0
        var i = s.length
        while (i > 0) {
            if (pieces.size == limit) return Revealed("…" + pieces.asReversed().joinToString(""), true)
            val v = s.codePointBefore(i)
            val piece = revealOne(v)
            if (length + piece.length > maxShown) {
                return Revealed("…" + pieces.asReversed().joinToString(""), true)
            }
            pieces += piece
            length += piece.length
            i -= Character.charCount(v)
        }
        return Revealed(pieces.asReversed().joinToString(""), false)
    }

    private fun revealOne(v: Int): String = when {
        v == 0x0A -> "↵\n"
        v == 0x09 || isHidden(v) -> "⟨U+${hex4(v)}⟩"
        else -> String(Character.toChars(v))
    }

    private fun hex4(v: Int): String =
        Integer.toHexString(v).uppercase(Locale.ROOT).padStart(4, '0')
}
