package io.initl.agettalk.security

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * Non-exportable P-256 signing keys in Android Keystore.
 *
 * Digests: Conscrypt hashes the TLS 1.3 transcript itself and signs the result with
 * `NONEwithECDSA` (`CryptoUpcalls.ecSignDigestWithPrivateKey`), so TLS needs `DIGEST_NONE`.
 * The CSR uses `SHA256withECDSA`, so it needs `DIGEST_SHA256`. Nothing else is allowed. Either
 * digest could forge a TLS CertificateVerify, so Dart gets no operation that signs its bytes.
 *
 * User authentication is not required per use, because connections are re-established without
 * user interaction. Whether to require it is a separate policy decision (ADR-0005).
 */
class AndroidDeviceKeys : DeviceKeys {

    private fun keyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    override fun aliases(): List<String> = guarded { keyStore().aliases().toList() }

    override fun generate(alias: String) = guarded {
        if (keyStore().containsAlias(alias)) fail(ErrorCodes.KEY_FAILURE)
        StrongBoxFallback.create(
            object : KeySlot {
                override fun generate(strongBox: Boolean) =
                    this@AndroidDeviceKeys.generate(alias, strongBox)

                override fun selfTest() = this@AndroidDeviceKeys.selfTest(alias)

                override fun level() = info(alias)?.level ?: fail(ErrorCodes.KEY_FAILURE)

                override fun delete() = this@AndroidDeviceKeys.delete(alias)
            },
        )
    }

    private fun generate(alias: String, strongBox: Boolean) {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256)
            .setIsStrongBoxBacked(strongBox)
            .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
            .apply { initialize(spec) }
            .generateKeyPair()
    }

    /** Makes the signature TLS will need now, before a one-time pairing token is spent. */
    private fun selfTest(alias: String) {
        val spki = keyStore().getCertificate(alias).publicKey.encoded
        val digest = ByteArray(32) { it.toByte() }
        val signature = Signature.getInstance("NONEwithECDSA").run {
            initSign(privateKey(alias))
            update(digest)
            sign()
        }
        if (!Pkcs10.isP256Spki(spki) || !Pkcs10.verify(spki, "NONEwithECDSA", digest, signature)) {
            fail(ErrorCodes.KEY_FAILURE)
        }
    }

    override fun info(alias: String): DeviceKeyInfo? = guarded {
        val store = keyStore()
        if (!store.containsAlias(alias)) return@guarded null
        val key = store.getKey(alias, null) as? PrivateKey ?: fail(ErrorCodes.KEY_FAILURE)
        val certificate = store.getCertificate(alias) ?: fail(ErrorCodes.KEY_FAILURE)
        val info = KeyFactory.getInstance(key.algorithm, PROVIDER)
            .getKeySpec(key, KeyInfo::class.java)
        DeviceKeyInfo(certificate.publicKey.encoded, keySecurityLevelOf(info))
    }

    override fun privateKey(alias: String): PrivateKey = guarded {
        keyStore().getKey(alias, null) as? PrivateKey ?: fail(ErrorCodes.KEY_MISSING)
    }

    override fun signSha256(alias: String, message: ByteArray): ByteArray = guarded {
        Signature.getInstance("SHA256withECDSA").run {
            initSign(privateKey(alias))
            update(message)
            sign()
        }
    }

    override fun delete(alias: String) = guarded { keyStore().deleteEntry(alias) }

    private inline fun <T> guarded(block: () -> T): T = try {
        block()
    } catch (e: GeneralSecurityException) {
        fail(ErrorCodes.KEY_FAILURE, e)
    } catch (e: ProviderException) {
        fail(ErrorCodes.KEY_FAILURE, e)
    } catch (e: IOException) {
        fail(ErrorCodes.KEY_FAILURE, e)
    }

    private companion object {
        const val PROVIDER = "AndroidKeyStore"
    }
}

/** What `KeyInfo` reports. Shared by the device TLS keys and the approval keys. */
internal fun keySecurityLevelOf(info: KeyInfo): KeySecurityLevel {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
        @Suppress("DEPRECATION")
        return if (info.isInsideSecureHardware) {
            KeySecurityLevel.UNKNOWN_SECURE
        } else {
            KeySecurityLevel.SOFTWARE
        }
    }
    return when (info.securityLevel) {
        KeyProperties.SECURITY_LEVEL_STRONGBOX -> KeySecurityLevel.STRONGBOX
        KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ->
            KeySecurityLevel.TRUSTED_ENVIRONMENT
        KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> KeySecurityLevel.UNKNOWN_SECURE
        KeyProperties.SECURITY_LEVEL_SOFTWARE -> KeySecurityLevel.SOFTWARE
        else -> KeySecurityLevel.UNKNOWN
    }
}
