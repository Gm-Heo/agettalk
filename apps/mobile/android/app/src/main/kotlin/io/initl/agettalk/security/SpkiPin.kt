package io.initl.agettalk.security

import java.security.MessageDigest
import java.util.Base64

/** `sha256:` + base64url(no pad, canonical) of SHA-256(SPKI DER) — PROTOCOL.md §1.1. */
class SpkiPin private constructor(val text: String, private val digest: ByteArray) {

    /** Constant-time comparison ([MessageDigest.isEqual]) of the SPKI hash with the pin. */
    fun matches(spkiDer: ByteArray): Boolean = MessageDigest.isEqual(sha256(spkiDer), digest)

    /** Unparseable certificates never match. */
    fun matchesCertificate(certificateDer: ByteArray): Boolean {
        val spki = try {
            Der.spkiFromCertificate(certificateDer)
        } catch (_: IllegalArgumentException) {
            return false
        }
        return matches(spki)
    }

    fun sameAs(other: SpkiPin): Boolean = MessageDigest.isEqual(digest, other.digest)

    companion object {
        private const val PREFIX = "sha256:"
        private val PATTERN = Regex("sha256:[A-Za-z0-9_-]{43}")

        fun parse(text: String): SpkiPin {
            if (!PATTERN.matches(text)) fail(ErrorCodes.INVALID_ARGUMENT)
            val b64 = text.substring(PREFIX.length)
            val digest = try {
                Base64.getUrlDecoder().decode(b64)
            } catch (_: IllegalArgumentException) {
                fail(ErrorCodes.INVALID_ARGUMENT)
            }
            // Decoders may ignore non-zero trailing bits; only the canonical form is valid.
            if (digest.size != 32 || encode(digest) != b64) fail(ErrorCodes.INVALID_ARGUMENT)
            return SpkiPin(text, digest)
        }

        fun fingerprintOf(spkiDer: ByteArray): String = PREFIX + encode(sha256(spkiDer))

        private fun encode(b: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(b)

        private fun sha256(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b)
    }
}
