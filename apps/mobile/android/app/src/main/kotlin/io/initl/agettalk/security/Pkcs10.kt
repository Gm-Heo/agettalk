package io.initl.agettalk.security

import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.PublicKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

/** PKCS#10 request as accepted by Rust `verify_csr`: P-256 key, `ecdsa-with-SHA256`. */
object Pkcs10 {
    /** DER header of an uncompressed `id-ecPublicKey` + `prime256v1` SPKI (91 bytes in total). */
    private val P256_SPKI_PREFIX = byteArrayOf(
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86.toByte(), 0x48, 0xce.toByte(), 0x3d, 0x02,
        0x01, 0x06, 0x08, 0x2a, 0x86.toByte(), 0x48, 0xce.toByte(), 0x3d, 0x03, 0x01, 0x07, 0x03,
        0x42, 0x00, 0x04,
    )
    private val OID_COMMON_NAME = byteArrayOf(0x55, 0x04, 0x03)
    private val OID_ECDSA_SHA256 =
        byteArrayOf(0x2a, 0x86.toByte(), 0x48, 0xce.toByte(), 0x3d, 0x04, 0x03, 0x02)

    fun isP256Spki(spki: ByteArray): Boolean =
        spki.size == 91 && spki.copyOf(P256_SPKI_PREFIX.size).contentEquals(P256_SPKI_PREFIX)

    /** The bridge ignores and replaces the subject, so it carries no device information. */
    fun create(spkiDer: ByteArray, signSha256Ecdsa: (ByteArray) -> ByteArray): ByteArray {
        if (!isP256Spki(spkiDer)) fail(ErrorCodes.KEY_FAILURE)
        val commonName = Der.encode(
            Der.SEQUENCE,
            Der.encode(Der.OID, OID_COMMON_NAME),
            Der.encode(Der.UTF8_STRING, "agettalk-device".toByteArray()),
        )
        val info = Der.encode(
            Der.SEQUENCE,
            Der.encode(Der.INTEGER, byteArrayOf(0)),
            Der.encode(Der.SEQUENCE, Der.encode(Der.SET, commonName)),
            spkiDer,
            Der.encode(Der.CONTEXT_0),
        )
        val signature = signSha256Ecdsa(info)
        if (!verify(spkiDer, "SHA256withECDSA", info, signature)) fail(ErrorCodes.KEY_FAILURE)
        return Der.encode(
            Der.SEQUENCE,
            info,
            Der.encode(Der.SEQUENCE, Der.encode(Der.OID, OID_ECDSA_SHA256)),
            Der.encode(Der.BIT_STRING, byteArrayOf(0), signature),
        )
    }

    fun publicKey(spkiDer: ByteArray): PublicKey =
        KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spkiDer))

    /** Verifies with the public key only; malformed signatures count as invalid. */
    fun verify(spkiDer: ByteArray, algorithm: String, data: ByteArray, sig: ByteArray): Boolean =
        try {
            Signature.getInstance(algorithm).run {
                initVerify(publicKey(spkiDer))
                update(data)
                verify(sig)
            }
        } catch (_: GeneralSecurityException) {
            false
        }
}
