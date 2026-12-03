package io.initl.agettalk.security

import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

/** TEST ONLY. Software keys, with certificates shaped like the ones the Rust bridge issues. */
object TestPki {
    class Authority(val key: KeyPair, val certificate: X509Certificate)

    fun ecKey(curve: String = "secp256r1"): KeyPair =
        KeyPairGenerator.getInstance("EC")
            .apply { initialize(ECGenParameterSpec(curve)) }
            .generateKeyPair()

    /** Self-signed; its names deliberately never match the address the tests connect to. */
    fun serverCertificate(key: KeyPair): X509Certificate = build(
        "CN=AGETTALK Bridge test", key, "CN=AGETTALK Bridge test", key.public,
    ) {
        addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
        addExtension(
            Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth),
        )
        addExtension(
            Extension.subjectAlternativeName, false,
            GeneralNames(GeneralName(GeneralName.dNSName, "not-this-host.example")),
        )
    }

    fun authority(): Authority {
        val key = ecKey()
        val name = "CN=AGETTALK Device CA test"
        val certificate = build(name, key, name, key.public) {
            addExtension(Extension.basicConstraints, true, BasicConstraints(true))
            addExtension(
                Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign),
            )
        }
        return Authority(key, certificate)
    }

    fun deviceCertificate(
        ca: Authority,
        publicKey: PublicKey,
        deviceId: String,
        sanDeviceId: String = deviceId,
        purpose: KeyPurposeId = KeyPurposeId.id_kp_clientAuth,
        notBefore: Date = Date(System.currentTimeMillis() - 5 * 60_000),
        notAfter: Date = Date(System.currentTimeMillis() + 90L * 24 * 60 * 60_000),
        issuerName: String = ca.certificate.subjectX500Principal.name,
    ): X509Certificate =
        build(issuerName, ca.key, "CN=$deviceId", publicKey, notBefore, notAfter) {
            addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
            addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(purpose))
            addExtension(
                Extension.subjectAlternativeName, false,
                GeneralNames(
                    GeneralName(
                        GeneralName.uniformResourceIdentifier,
                        "urn:agettalk:device:$sanDeviceId",
                    ),
                ),
            )
        }

    private fun build(
        issuer: String,
        issuerKey: KeyPair,
        subject: String,
        publicKey: PublicKey,
        notBefore: Date = Date(System.currentTimeMillis() - 5 * 60_000),
        notAfter: Date = Date(System.currentTimeMillis() + 90L * 24 * 60 * 60_000),
        extensions: JcaX509v3CertificateBuilder.() -> Unit,
    ): X509Certificate {
        val builder = JcaX509v3CertificateBuilder(
            X500Name(issuer), BigInteger(120, SecureRandom()).add(BigInteger.ONE),
            notBefore, notAfter, X500Name(subject), publicKey,
        )
        builder.extensions()
        val signer = JcaContentSignerBuilder("SHA256withECDSA").build(issuerKey.private)
        return DeviceCertificate.parse(builder.build(signer).encoded)
    }
}
