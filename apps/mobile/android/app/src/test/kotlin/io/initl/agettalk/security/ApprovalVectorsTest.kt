package io.initl.agettalk.security

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Cross-language approve-v1 vectors (docs/security/approve-v1-vectors.json, S10): the native
 * signing input must match Rust, Dart and Swift byte for byte, `ai.approve` included.
 */
class ApprovalVectorsTest {
    @Test
    fun everyVectorMatchesByteForByte() {
        val vectors = loadVectors()
        assertEquals(
            listOf("ssh.exec", "ssh.connect", "db.connect", "db.query", "db.export", "ai.approve"),
            vectors.map { it["kind"] },
        )
        assertEquals(
            ApprovalSigningInput.KINDS - ApprovalSigningInput.ORCH_KINDS,
            vectors.map { it["kind"] }.toSet(),
        )
        for (v in vectors) {
            @Suppress("UNCHECKED_CAST")
            val e = v["expect"] as Map<String, Any?>
            val name = v["name"] as String
            val input = ApprovalSigningInput.build(fields(v, e))
            assertEquals(name, (e["length"] as Long).toInt(), input.size)
            assertEquals(name, e["sha256"], hex(ApprovalSigningInput.sha256(input)))
            assertEquals(name, e["hex"], hex(input))
        }
    }

    @Test
    fun aiApprovePromptShowsProfileFolderAndExcerpt() {
        val v = loadVectors().first { it["kind"] == "ai.approve" }
        @Suppress("UNCHECKED_CAST")
        val e = v["expect"] as Map<String, Any?>
        val text = ApprovalPrompt.text(fields(v, e))
        assertEquals("AGETTALK AI CLI 응답 승인", text.title)
        assertTrue(text.description, text.description.contains("프로필: Claude Code"))
        assertTrue(text.description, text.description.contains("작업 폴더: D:work프로젝트"))
        assertTrue(text.description, text.description.contains("감지된 질문: Working...↵\nOverwrite 한글.txt? [y/N]"))
        assertTrue(!text.description.contains("호스트 키"))
    }

    @Test
    fun aiApprovePromptStaysBounded() {
        val tag = String(Character.toChars(0xE0041))
        val worst = tag.repeat(500)
        val v = loadVectors().first { it["kind"] == "ai.approve" }
        @Suppress("UNCHECKED_CAST")
        val e = v["expect"] as Map<String, Any?>
        val base = fields(v, e)
        val f = ApprovalSigningFields(
            bridgeId = base.bridgeId, deviceId = base.deviceId, challengeId = base.challengeId,
            requestId = base.requestId, kind = base.kind, roomId = base.roomId,
            sessionId = base.sessionId, generation = base.generation, target = worst,
            profileId = base.profileId, profileDigest = base.profileDigest, cwd = worst,
            keyId = "", keyFingerprint = "", hostKey = "", text = worst,
            textDigest = ApprovalSigningInput.sha256(worst.toByteArray()), nonce = base.nonce,
            expiresAt = base.expiresAt,
        )
        val d = ApprovalPrompt.text(f).description
        assertTrue("${d.length}", d.length <= ApprovalPrompt.MAX_DESCRIPTION_CHARS)
        assertTrue(d.endsWith(ApprovalPrompt.FULL_TEXT_NOTE))
    }

    private fun fields(v: Map<String, Any?>, e: Map<String, Any?>) = ApprovalSigningFields(
        bridgeId = v["bridgeId"] as String,
        deviceId = v["deviceId"] as String,
        challengeId = v["challengeId"] as String,
        requestId = v["requestId"] as String,
        kind = v["kind"] as String,
        roomId = v["roomId"] as String,
        sessionId = v["sessionId"] as String,
        generation = v["generation"] as Long,
        target = v["target"] as String,
        profileId = v["profileId"] as String,
        profileDigest = unhex(v["profileDigestHex"] as String),
        cwd = v["cwd"] as String,
        keyId = v["keyId"] as String,
        keyFingerprint = v["keyFingerprint"] as String,
        hostKey = v["hostKey"] as String,
        text = v["text"] as String,
        textDigest = unhex((e["textDigest"] as String).removePrefix("sha256:")),
        nonce = unhex(v["nonceHex"] as String),
        expiresAt = v["expiresAt"] as String,
    )

    /**
     * `gatedVectors` (delegation.approve, schedule.approve, agent.confirm): enabled 2026-12-10 by
     * the owner's decision (Rust build gates, Dart `ApproveV1Gates.enabled`, Swift `kinds`). The
     * native signer accepts them and builds exactly the vector's signing input. The phone has no
     * native text builder for these kinds (and needs none: the native signer gets `text` and
     * checks its digest), so only the signing input is compared.
     */
    @Test
    fun gatedVectorsMatchByteForByte() {
        val gated = loadGatedVectors()
        assertEquals(ApprovalSigningInput.ORCH_KINDS, gated.map { it["kind"] }.toSet())
        for (v in gated) {
            @Suppress("UNCHECKED_CAST")
            val e = v["expect"] as Map<String, Any?>
            val name = v["name"] as String
            assertTrue(name, v["kind"] in ApprovalSigningInput.KINDS)
            val input = ApprovalSigningInput.build(fields(v, e))
            assertEquals(name, (e["length"] as Long).toInt(), input.size)
            assertEquals(name, e["sha256"], hex(ApprovalSigningInput.sha256(input)))
            assertEquals(name, e["hex"], hex(input))
        }
    }

    /** §13.2 field rules: a path as `cwd`, or any key or host key, is refused (valid digest). */
    @Test
    fun gatedKindsFieldRules() {
        val v = loadGatedVectors().first()
        @Suppress("UNCHECKED_CAST")
        val e = v["expect"] as Map<String, Any?>
        val ok = fields(v, e)
        fun with(cwd: String = ok.cwd, hostKey: String = ok.hostKey) = ApprovalSigningFields(
            bridgeId = ok.bridgeId, deviceId = ok.deviceId, challengeId = ok.challengeId,
            requestId = ok.requestId, kind = ok.kind, roomId = ok.roomId,
            sessionId = ok.sessionId, generation = ok.generation, target = ok.target,
            profileId = ok.profileId, profileDigest = ok.profileDigest, cwd = cwd,
            keyId = ok.keyId, keyFingerprint = ok.keyFingerprint, hostKey = hostKey,
            text = ok.text, textDigest = ok.textDigest, nonce = ok.nonce,
            expiresAt = ok.expiresAt,
        )
        ApprovalSigningInput.build(ok)
        for (bad in listOf(with(cwd = "/home/x"), with(hostKey = "SHA256:AQEB"))) {
            val err = assertThrows(BridgeSecurityException::class.java) {
                ApprovalSigningInput.build(bad)
            }
            assertEquals(ErrorCodes.INVALID_ARGUMENT, err.code)
        }
    }

    private fun loadVectors(): List<Map<String, Any?>> = loadList("vectors")

    /**
     * `browserVectors` (browser.credential, §13.9): gated off. The native signer refuses them
     * (not in [ApprovalSigningInput.KINDS]) until the gate is turned on.
     */
    @Test
    fun browserVectorsAreRefusedWhileGatedOff() {
        val vs = loadList("browserVectors")
        assertEquals(ApprovalSigningInput.BROWSER_KINDS, vs.map { it["kind"] }.toSet())
        for (v in vs) {
            @Suppress("UNCHECKED_CAST")
            val e = v["expect"] as Map<String, Any?>
            assertTrue(v["kind"] !in ApprovalSigningInput.KINDS)
            val err = assertThrows(BridgeSecurityException::class.java) {
                ApprovalSigningInput.build(fields(v, e))
            }
            assertEquals(ErrorCodes.INVALID_ARGUMENT, err.code)
        }
    }

    private fun loadGatedVectors(): List<Map<String, Any?>> = loadList("gatedVectors")

    private fun loadList(key: String): List<Map<String, Any?>> {
        var dir: File? = File("").absoluteFile
        while (dir != null) {
            val f = File(dir, "docs/security/approve-v1-vectors.json")
            if (f.isFile) {
                @Suppress("UNCHECKED_CAST")
                val doc = MiniJson(f.readText(Charsets.UTF_8)).parse() as Map<String, Any?>
                assertEquals("approve-v1", doc["format"])
                @Suppress("UNCHECKED_CAST")
                return doc[key] as List<Map<String, Any?>>
            }
            dir = dir.parentFile
        }
        throw AssertionError("approve-v1-vectors.json not found")
    }

    private fun hex(b: ByteArray) = b.joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }

    private fun unhex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    /** A small JSON reader for the vector file (org.json is a stub in JVM unit tests). */
    private class MiniJson(private val s: String) {
        private var i = 0

        fun parse(): Any? {
            val v = value()
            ws()
            check(i == s.length) { "trailing data" }
            return v
        }

        private fun ws() {
            while (i < s.length && s[i].isWhitespace()) i++
        }

        private fun value(): Any? {
            ws()
            return when (val c = s[i]) {
                '{' -> obj()
                '[' -> arr()
                '"' -> str()
                't' -> lit("true", true)
                'f' -> lit("false", false)
                'n' -> lit("null", null)
                else -> if (c == '-' || c.isDigit()) num() else error("bad json at $i")
            }
        }

        private fun lit(w: String, v: Any?): Any? {
            check(s.startsWith(w, i))
            i += w.length
            return v
        }

        private fun num(): Long {
            val start = i
            if (s[i] == '-') i++
            while (i < s.length && s[i].isDigit()) i++
            return s.substring(start, i).toLong()
        }

        private fun obj(): Map<String, Any?> {
            val m = LinkedHashMap<String, Any?>()
            i++
            ws()
            if (s[i] == '}') { i++; return m }
            while (true) {
                ws()
                val k = str()
                ws()
                check(s[i++] == ':')
                m[k] = value()
                ws()
                when (s[i++]) {
                    ',' -> continue
                    '}' -> return m
                    else -> error("bad object at $i")
                }
            }
        }

        private fun arr(): List<Any?> {
            val l = ArrayList<Any?>()
            i++
            ws()
            if (s[i] == ']') { i++; return l }
            while (true) {
                l += value()
                ws()
                when (s[i++]) {
                    ',' -> continue
                    ']' -> return l
                    else -> error("bad array at $i")
                }
            }
        }

        private fun str(): String {
            check(s[i++] == '"')
            val b = StringBuilder()
            while (true) {
                val c = s[i++]
                when (c) {
                    '"' -> return b.toString()
                    '\\' -> when (val e = s[i++]) {
                        'n' -> b.append('\n')
                        't' -> b.append('\t')
                        'r' -> b.append('\r')
                        'b' -> b.append('\b')
                        'f' -> b.append('\u000C')
                        'u' -> { b.append(s.substring(i, i + 4).toInt(16).toChar()); i += 4 }
                        else -> b.append(e)
                    }
                    else -> b.append(c)
                }
            }
        }
    }
}
