package io.initl.agettalk.security

import java.nio.ByteBuffer
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import java.time.OffsetDateTime
import java.time.format.DateTimeParseException

/**
 * The server key handover (PROTOCOL.md §1.4, SEC-KEY-04): the Bridge's **current** key signs its
 * next key over the connection that the phone already trusts by pin. Mirrors Rust
 * `bridge_security::identity::server_key_handover_input`.
 *
 * `LP(label) || LP(bridgeId) || LP(currentSpki) || LP(nextSpki) || LP(until)`, where LP is a 4-byte
 * big-endian length then the bytes, and `until` is the RFC 3339 text exactly as received.
 */
object ServerKeyHandover {
    const val LABEL = "agettalk-server-key-next-v1"

    /** The Bridge announces 90 days; anything far later is refused. */
    const val MAX_VALID_MILLIS = 100L * 24 * 60 * 60 * 1000
    private const val MAX_SPKI = 1024
    private const val MAX_SIGNATURE = 128
    private const val MAX_UNTIL = 64

    fun signingInput(bridgeId: String, current: ByteArray, next: ByteArray, until: String): ByteArray {
        val parts = listOf(
            LABEL.toByteArray(Charsets.UTF_8),
            bridgeId.toByteArray(Charsets.UTF_8),
            current,
            next,
            until.toByteArray(Charsets.UTF_8),
        )
        val out = ByteBuffer.allocate(parts.sumOf { 4 + it.size })
        for (p in parts) {
            out.putInt(p.size)
            out.put(p)
        }
        return out.array()
    }

    /** An EC P-256 public key from SPKI DER, or [ErrorCodes.INVALID_ARGUMENT]. */
    fun p256(spki: ByteArray): ECPublicKey {
        if (spki.isEmpty() || spki.size > MAX_SPKI) fail(ErrorCodes.INVALID_ARGUMENT)
        val key = try {
            KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))
        } catch (e: GeneralSecurityException) {
            fail(ErrorCodes.INVALID_ARGUMENT, e)
        }
        if (key !is ECPublicKey || key.params.curve.field.fieldSize != 256) {
            fail(ErrorCodes.INVALID_ARGUMENT)
        }
        return key
    }

    /** `until` as unix milliseconds; must be in the future and at most [MAX_VALID_MILLIS] away. */
    fun untilMillis(until: String, now: Long): Long {
        if (until.isEmpty() || until.length > MAX_UNTIL) fail(ErrorCodes.INVALID_ARGUMENT)
        val at = try {
            OffsetDateTime.parse(until).toInstant().toEpochMilli()
        } catch (e: DateTimeParseException) {
            fail(ErrorCodes.INVALID_ARGUMENT, e)
        }
        if (at <= now || at - now > MAX_VALID_MILLIS) fail(ErrorCodes.INVALID_ARGUMENT)
        return at
    }

    /**
     * Checks the announcement against [currentPin] (the pin the phone trusts now): the current
     * SPKI must be the pinned one, the signature by it must verify, and the next key must be
     * another P-256 key. Returns the next pin. Fails closed: [ErrorCodes.PIN_MISMATCH] for a key
     * or signature that doesn't check out, [ErrorCodes.INVALID_ARGUMENT] for malformed input.
     */
    fun verify(
        bridgeId: String,
        currentPin: SpkiPin,
        currentSpki: ByteArray,
        nextSpki: ByteArray,
        until: String,
        signature: ByteArray,
    ): SpkiPin {
        if (!currentPin.matches(currentSpki)) fail(ErrorCodes.PIN_MISMATCH)
        if (signature.isEmpty() || signature.size > MAX_SIGNATURE) fail(ErrorCodes.INVALID_ARGUMENT)
        val current = p256(currentSpki)
        p256(nextSpki)
        val ok = try {
            Signature.getInstance("SHA256withECDSA").run {
                initVerify(current)
                update(signingInput(bridgeId, currentSpki, nextSpki, until))
                verify(signature)
            }
        } catch (_: GeneralSecurityException) {
            false
        }
        if (!ok) fail(ErrorCodes.PIN_MISMATCH)
        val next = SpkiPin.parse(SpkiPin.fingerprintOf(nextSpki))
        if (next.sameAs(currentPin)) fail(ErrorCodes.INVALID_ARGUMENT)
        return next
    }
}
