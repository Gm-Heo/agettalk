package io.initl.agettalk.security

import java.io.ByteArrayInputStream
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/** Checks on the certificate the bridge issued for this device (PROTOCOL.md §1.2). */
object DeviceCertificate {
    private const val CLIENT_AUTH = "1.3.6.1.5.5.7.3.2"
    private const val SAN_URI = 6
    private const val DAY_MS = 24L * 60 * 60 * 1000

    /**
     * Full check at issuance: the key is ours, the identity and usage match §1.2, and the Device
     * CA that came with it really signed it. The pinned connection is what makes that CA
     * trustworthy; this check catches a mismatched pair, it does not add trust.
     */
    fun verifyIssued(
        certificateDer: ByteArray,
        caDer: ByteArray,
        keySpki: ByteArray,
        deviceId: String,
        nowMs: Long,
    ): X509Certificate {
        val cert = parse(certificateDer)
        requireUsable(cert, keySpki, nowMs)
        val ca = parse(caDer)
        val sans = try {
            cert.subjectAlternativeNames?.map { it[0] to it[1] }
        } catch (_: CertificateException) {
            null
        }
        val eku = try {
            cert.extendedKeyUsage
        } catch (_: CertificateException) {
            null
        }
        val ok = cert.subjectX500Principal.getName("RFC2253") == "CN=$deviceId" &&
            sans == listOf<Pair<Any?, Any?>>(SAN_URI to "urn:agettalk:device:$deviceId") &&
            eku == listOf(CLIENT_AUTH) &&
            cert.basicConstraints == -1 &&
            cert.keyUsage?.firstOrNull() == true &&
            ca.basicConstraints >= 0 &&
            cert.issuerX500Principal == ca.subjectX500Principal
        if (!ok) fail(ErrorCodes.CERT_INVALID)
        try {
            cert.verify(ca.publicKey)
        } catch (e: GeneralSecurityException) {
            fail(ErrorCodes.CERT_INVALID, e)
        }
        return cert
    }

    /** Check before each connection: same key, inside the validity period. */
    fun requireUsable(cert: X509Certificate, keySpki: ByteArray, nowMs: Long) {
        val spki = try {
            Der.spkiFromCertificate(cert.encoded)
        } catch (e: IllegalArgumentException) {
            fail(ErrorCodes.CERT_INVALID, e)
        }
        if (!MessageDigest.isEqual(spki, keySpki)) fail(ErrorCodes.CERT_KEY_MISMATCH)
        if (nowMs >= cert.notAfter.time) fail(ErrorCodes.CERT_EXPIRED)
        // The bridge backdates by only 5 minutes, so allow for a phone clock that runs behind.
        // The bridge enforces notBefore against its own clock.
        if (cert.notBefore.time - nowMs > DAY_MS) fail(ErrorCodes.CERT_INVALID)
    }

    /** Exactly one DER certificate with no trailing bytes. */
    fun parse(der: ByteArray): X509Certificate {
        val cert = try {
            CertificateFactory.getInstance("X.509")
                .generateCertificate(ByteArrayInputStream(der)) as X509Certificate
        } catch (e: CertificateException) {
            fail(ErrorCodes.CERT_INVALID, e)
        }
        if (!cert.encoded.contentEquals(der)) fail(ErrorCodes.CERT_INVALID)
        return cert
    }
}
