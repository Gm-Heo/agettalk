package io.initl.agettalk.security

import java.io.ByteArrayOutputStream

/** Minimal strict DER reader/writer (same rules as `lib/security/x509_spki.dart`). */
internal object Der {
    const val INTEGER = 0x02
    const val BIT_STRING = 0x03
    const val OID = 0x06
    const val UTF8_STRING = 0x0c
    const val SEQUENCE = 0x30
    const val SET = 0x31
    const val CONTEXT_0 = 0xa0

    class Tlv(val tag: Int, val start: Int, val valueStart: Int, val end: Int)

    /** Throws [IllegalArgumentException] on anything malformed or out of bounds. */
    fun read(d: ByteArray, start: Int, limit: Int): Tlv {
        require(start >= 0 && limit <= d.size && start <= limit - 2) { "truncated" }
        val tag = d[start].toInt() and 0xff
        require(tag and 0x1f != 0x1f) { "multi-byte tag" }
        var p = start + 1
        val first = d[p++].toInt() and 0xff
        var length = first
        if (first >= 0x80) {
            val n = first and 0x7f
            // Three length bytes (16 MiB) are far beyond any certificate and cannot overflow Int.
            require(n in 1..3) { "length form" }
            require(p + n <= limit) { "truncated length" }
            length = 0
            repeat(n) { length = (length shl 8) or (d[p++].toInt() and 0xff) }
            require(length >= 0x80) { "non-minimal length" }
        }
        val end = p + length
        require(end <= limit) { "value exceeds bounds" }
        return Tlv(tag, start, p, end)
    }

    /** Raw SubjectPublicKeyInfo TLV exactly as it appears in the certificate. */
    fun spkiFromCertificate(der: ByteArray): ByteArray {
        val cert = read(der, 0, der.size)
        require(cert.tag == SEQUENCE && cert.end == der.size) { "certificate" }
        val tbs = read(der, cert.valueStart, cert.end)
        require(tbs.tag == SEQUENCE) { "tbsCertificate" }
        var field = read(der, tbs.valueStart, tbs.end)
        if (field.tag == CONTEXT_0) field = read(der, field.end, tbs.end)
        // serialNumber, signature, issuer, validity, subject
        for (tag in intArrayOf(INTEGER, SEQUENCE, SEQUENCE, SEQUENCE, SEQUENCE)) {
            require(field.tag == tag) { "unexpected TBS field" }
            field = read(der, field.end, tbs.end)
        }
        require(field.tag == SEQUENCE) { "SPKI" }
        return der.copyOfRange(field.start, field.end)
    }

    fun encode(tag: Int, vararg parts: ByteArray): ByteArray {
        val length = parts.sumOf { it.size }
        val out = ByteArrayOutputStream(length + 5)
        out.write(tag)
        when {
            length < 0x80 -> out.write(length)
            length < 0x100 -> {
                out.write(0x81)
                out.write(length)
            }
            length < 0x10000 -> {
                out.write(0x82)
                out.write(length shr 8)
                out.write(length and 0xff)
            }
            else -> throw IllegalArgumentException("too long")
        }
        parts.forEach { out.write(it, 0, it.size) }
        return out.toByteArray()
    }
}
