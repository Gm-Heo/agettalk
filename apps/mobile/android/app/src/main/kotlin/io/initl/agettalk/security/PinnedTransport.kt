package io.initl.agettalk.security

import java.io.Closeable
import java.io.IOException
import java.io.InterruptedIOException
import java.net.ProtocolException
import java.net.Proxy
import java.net.Socket
import java.security.Principal
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.CertificateEncodingException
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSession
import javax.net.ssl.X509ExtendedKeyManager
import javax.net.ssl.X509ExtendedTrustManager
import okhttp3.Authenticator
import okhttp3.CipherSuite
import okhttp3.ConnectionPool
import okhttp3.ConnectionSpec
import okhttp3.CookieJar
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.TlsVersion

/**
 * Server authentication for one connection attempt: the leaf's SPKI must equal the pin.
 *
 * The bridge certificate is self-signed and the bridge may move between IPs and DDNS names, so
 * neither CA chains nor host names identify it; the pinned key does (PROTOCOL.md §1.1). Both
 * hooks below therefore *replace* CA/hostname checks with the pin, and neither can succeed
 * without it. Instances are created per attempt by [PinnedTransport] and never installed as a
 * process-wide default, so no other connection in the app is affected.
 *
 * Proof of possession is the TLS stack's job: in TLS 1.3 it verifies CertificateVerify (a
 * signature over the handshake transcript) with this same leaf's public key. Copying the
 * bridge's public certificate is thus not enough to impersonate it.
 */
class PinnedServerIdentity(private val pin: SpkiPin) {

    /** True once any check rejected a certificate; tells a pin failure from other errors. */
    @Volatile
    var rejected = false
        private set

    /** SPKI of the authenticated server; set only after a completed handshake. */
    @Volatile
    var verifiedSpki: ByteArray? = null
        private set

    /** First check: runs inside the handshake, before the client Finished or any HTTP byte. */
    val trustManager: X509ExtendedTrustManager = PinTrustManager()

    /**
     * Second check: OkHttp calls this after the handshake and before it writes the request. The
     * host name is deliberately unused (see class docs); TLS 1.3 and the pin are both required.
     * It also covers resumed sessions, for which a trust manager would not be called.
     */
    val hostnameVerifier = HostnameVerifier { _, session -> verifySession(session) }

    private fun verifySession(session: SSLSession): Boolean {
        if (session.protocol != "TLSv1.3") return false
        val spki = try {
            Der.spkiFromCertificate(session.peerCertificates.first().encoded)
        } catch (_: SSLPeerUnverifiedException) {
            null
        } catch (_: CertificateEncodingException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        } catch (_: NoSuchElementException) {
            null
        }
        if (spki == null || !pin.matches(spki)) {
            rejected = true
            return false
        }
        verifiedSpki = spki
        return true
    }

    private inner class PinTrustManager : X509ExtendedTrustManager() {
        private fun check(chain: Array<out X509Certificate>?) {
            val leaf = chain?.firstOrNull()
            val ok = try {
                leaf != null && pin.matchesCertificate(leaf.encoded)
            } catch (_: CertificateEncodingException) {
                false
            }
            if (!ok) {
                rejected = true
                throw CertificateException("server key does not match the pin")
            }
        }

        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) =
            check(chain)

        override fun checkServerTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            socket: Socket?,
        ) = check(chain)

        override fun checkServerTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            engine: SSLEngine?,
        ) = check(chain)

        private fun clientOnly(): Nothing = throw CertificateException("not a TLS server")

        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
            clientOnly()
        }

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            socket: Socket?,
        ) {
            clientOnly()
        }

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            engine: SSLEngine?,
        ) {
            clientOnly()
        }

        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }
}

/** An issued certificate and its key. For Keystore keys [privateKey] is only an opaque handle. */
class DeviceIdentity(
    val bridgeId: String,
    val privateKey: PrivateKey,
    val certificate: X509Certificate,
)

/** Offers exactly one client identity. Only the leaf is sent: the bridge rejects intermediates. */
class DeviceKeyManager(private val identity: DeviceIdentity) : X509ExtendedKeyManager() {
    private fun choose(keyTypes: Array<out String>?): String? =
        if (keyTypes != null && "EC" in keyTypes) ALIAS else null

    override fun chooseClientAlias(
        keyTypes: Array<out String>?,
        issuers: Array<out Principal>?,
        socket: Socket?,
    ): String? = choose(keyTypes)

    override fun chooseEngineClientAlias(
        keyTypes: Array<out String>?,
        issuers: Array<out Principal>?,
        engine: SSLEngine?,
    ): String? = choose(keyTypes)

    override fun getClientAliases(
        keyType: String?,
        issuers: Array<out Principal>?,
    ): Array<String>? = if (keyType == "EC") arrayOf(ALIAS) else null

    override fun getCertificateChain(alias: String?): Array<X509Certificate>? =
        if (alias == ALIAS) arrayOf(identity.certificate) else null

    override fun getPrivateKey(alias: String?): PrivateKey? =
        if (alias == ALIAS) identity.privateKey else null

    override fun getServerAliases(
        keyType: String?,
        issuers: Array<out Principal>?,
    ): Array<String>? = null

    override fun chooseServerAlias(
        keyType: String?,
        issuers: Array<out Principal>?,
        socket: Socket?,
    ): String? = null

    private companion object {
        const val ALIAS = "device"
    }
}

/**
 * OkHttp client for **one** connection attempt. It must not be reused: a fresh [SSLContext] has
 * an empty client session cache, which is the only dependable way to prevent TLS resumption
 * here. (A cache size of 0 means "unlimited", and OkHttp's Android 10+ adapter turns session
 * tickets on for every socket.) `SSLSocket` has no API for sending 0-RTT data.
 */
class PinnedTransport(pin: SpkiPin, identity: DeviceIdentity? = null) : Closeable {
    val server = PinnedServerIdentity(pin)

    val client: OkHttpClient

    init {
        // An empty array, not null: null would load the platform's default key managers.
        val keyManagers: Array<KeyManager> =
            if (identity == null) emptyArray() else arrayOf(DeviceKeyManager(identity))
        val context = SSLContext.getInstance("TLSv1.3")
        context.init(keyManagers, arrayOf(server.trustManager), SecureRandom())
        client = OkHttpClient.Builder()
            .sslSocketFactory(context.socketFactory, server.trustManager)
            .hostnameVerifier(server.hostnameVerifier)
            .connectionSpecs(listOf(TLS13_ONLY))
            .protocols(listOf(Protocol.HTTP_1_1))
            .proxy(Proxy.NO_PROXY)
            .proxyAuthenticator(Authenticator.NONE)
            .authenticator(Authenticator.NONE)
            .cookieJar(CookieJar.NO_COOKIES)
            .cache(null)
            .followRedirects(false)
            .followSslRedirects(false)
            .retryOnConnectionFailure(false)
            .connectionPool(ConnectionPool(0, 1, TimeUnit.SECONDS))
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(10, TimeUnit.SECONDS)
            .writeTimeout(10, TimeUnit.SECONDS)
            // Covers the whole call; for WebSockets it ends at the 101 upgrade.
            .callTimeout(20, TimeUnit.SECONDS)
            .pingInterval(20, TimeUnit.SECONDS)
            .addInterceptor(WebSocketGuard)
            .build()
    }

    fun classify(e: IOException): BridgeSecurityException = BridgeSecurityException(
        when {
            server.rejected -> ErrorCodes.PIN_MISMATCH
            e is InterruptedIOException -> ErrorCodes.NET_TIMEOUT
            e is SSLException -> ErrorCodes.TLS_FAILURE
            e is ProtocolException -> ErrorCodes.HTTP_INVALID
            else -> ErrorCodes.NET_FAILURE
        },
        e,
    )

    override fun close() {
        client.dispatcher.executorService.shutdown()
        client.connectionPool.evictAll()
    }

    private companion object {
        val TLS13_ONLY: ConnectionSpec = ConnectionSpec.Builder(ConnectionSpec.RESTRICTED_TLS)
            .tlsVersions(TlsVersion.TLS_1_3)
            .cipherSuites(
                CipherSuite.TLS_AES_128_GCM_SHA256,
                CipherSuite.TLS_AES_256_GCM_SHA384,
                CipherSuite.TLS_CHACHA20_POLY1305_SHA256,
            )
            .build()
    }
}
