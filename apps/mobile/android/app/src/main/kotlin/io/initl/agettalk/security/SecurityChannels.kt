package io.initl.agettalk.security

import android.app.Activity
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.view.WindowManager
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.File
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.Executor
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/**
 * Platform channels between Dart and the native security code.
 *
 * Only public data (SPKI, CSR, certificates, signatures), the pairing token and revealed nonce
 * (Dart to native only) and message frames cross the channels; a private key never does. Nothing
 * here signs bytes chosen by Dart: the device key is the TLS identity, so that could forge a TLS
 * CertificateVerify, and approval keys only sign inputs built natively from challenge fields
 * ([ApprovalSigningInput]). Errors carry a fixed code and nothing else. Arguments, frames
 * (`ws.send`, including `secret.submit`) and errors are never logged, and OkHttp has no logging
 * interceptor.
 *
 * [connections], [events] and the prompt gates ([PromptGate]) are only touched on the main thread.
 * [activity] is the window for `FLAG_SECURE`, the BiometricPrompt host and the [QrScanner] host.
 * The scanned QR text holds the pairing token: it goes from native to Dart only, in the reply.
 */
class SecurityChannels(
    context: Context,
    messenger: BinaryMessenger,
    private var activity: Activity?,
) : MethodChannel.MethodCallHandler, EventChannel.StreamHandler {

    private val main = Handler(Looper.getMainLooper())
    private val methodChannel = MethodChannel(messenger, METHOD_CHANNEL)
    private val eventChannel = EventChannel(messenger, EVENT_CHANNEL)
    // Keystore calls can take seconds (StrongBox), so they get their own ordered queue.
    private val keyExecutor = executor(1)
    private val networkExecutor = executor(2)

    private val prompts = BiometricPrompts { activity }
    private val approvalKeys = ApprovalKeys(
        KeystoreApprovalKeys(),
        FileApprovalKeyIndex(File(context.noBackupFilesDir, "approval-keys")),
        prompts,
        keyExecutor,
        { main.post(it) },
    )
    private val credentials = CredentialManager(
        AndroidDeviceKeys(),
        CredentialStore(
            File(context.noBackupFilesDir, "bridge-credentials"),
            CredentialStore::fsyncDirectory,
        ),
        // credential.delete also deletes the bridge's approval keys (security review S7 #7).
        approvalKeys = approvalKeys::delete,
    )
    private val clipboard =
        SensitiveClipboard(context, File(context.noBackupFilesDir, "clipboard-pending"))
    private val approvalGate = PromptGate { main.post(it) }
    private val appLockGate = PromptGate { main.post(it) }
    private val qrScanner = QrScanner { activity }

    private val connections = HashMap<String, Connection>()
    private var events: EventChannel.EventSink? = null
    private val retired = RetiredIdentities.Listener { isRetired ->
        cancelConnections { isRetired(it.alias) }
    }

    init {
        RetiredIdentities.register(retired)
        methodChannel.setMethodCallHandler(this)
        eventChannel.setStreamHandler(this)
    }

    fun dispose() {
        RetiredIdentities.unregister(retired)
        methodChannel.setMethodCallHandler(null)
        eventChannel.setStreamHandler(null)
        events = null
        cancelConnections { true }
        // No reply after shutdown; the prompts' cancel callbacks then find nothing in flight.
        approvalGate.dispose()
        appLockGate.dispose()
        prompts.cancelAll()
        qrScanner.dispose()
        // Clears our clip now if it can; otherwise the owed clear stays persisted.
        clipboard.dispose()
        activity = null
        keyExecutor.shutdown()
        networkExecutor.shutdown()
    }

    /** From the activity: the clipboard can only be checked while the app has input focus. */
    fun onWindowFocusChanged(hasFocus: Boolean) = clipboard.onWindowFocusChanged(hasFocus)

    /** From the activity; true if the result belonged to the QR scanner. */
    fun onRequestPermissionsResult(requestCode: Int, grantResults: IntArray): Boolean =
        qrScanner.onRequestPermissionsResult(requestCode, grantResults)

    /** From the activity: leaving the screen ends a QR scan and releases the camera. */
    fun onStop() = qrScanner.onStop()

    /** From the activity; true if the QR scanner was open and is now cancelled. */
    fun onBackPressed(): Boolean = qrScanner.onBackPressed()

    override fun onListen(arguments: Any?, sink: EventChannel.EventSink) {
        // A new listener means Dart restarted; nothing owns the old connections any more.
        cancelConnections { true }
        events = sink
    }

    override fun onCancel(arguments: Any?) {
        events = null
        cancelConnections { true }
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        try {
            dispatch(call, result)
        } catch (e: BridgeSecurityException) {
            result.error(e.code, null, null)
        } catch (_: Exception) {
            result.error(ErrorCodes.INTERNAL, null, null)
        }
    }

    private fun dispatch(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "key.ensure" -> {
                val alias = call.string("alias")
                run(keyExecutor, result) {
                    val info = credentials.ensureKey(alias)
                    mapOf("spki" to info.spki, "securityLevel" to info.level.wire)
                }
            }
            "key.csr" -> {
                val alias = call.string("alias")
                run(keyExecutor, result) { credentials.createCsr(alias) }
            }
            "key.discard" -> {
                val alias = call.string("alias")
                run(keyExecutor, result) {
                    credentials.discard(alias)
                    null
                }
            }
            "pairing.server_key" -> {
                val endpoint = call.string("endpoint")
                val pin = call.pin()
                run(networkExecutor, result) {
                    mapOf("serverSpki" to PairingClient.serverKey(endpoint, pin))
                }
            }
            "pairing.reveal" -> {
                val endpoint = call.string("endpoint")
                val pin = call.pin()
                val token = call.string("token")
                val body = call.bytes("body")
                run(networkExecutor, result) {
                    PairingClient.reveal(endpoint, pin, token, body).toMap()
                }
            }
            "pairing.csr" -> {
                val endpoint = call.string("endpoint")
                val pin = call.pin()
                val body = call.bytes("body")
                run(networkExecutor, result) {
                    PairingClient.submitCsr(endpoint, pin, body).toMap()
                }
            }
            "pairing.status" -> {
                val endpoint = call.string("endpoint")
                val pin = call.pin()
                val pairingId = call.string("pairingId")
                val token = call.string("token")
                run(networkExecutor, result) {
                    PairingClient.status(endpoint, pin, pairingId, token).toMap()
                }
            }
            "credential.commit" -> commit(call, result)
            "credential.renew" -> {
                val bridgeId = call.string("bridgeId")
                val alias = call.string("alias")
                val deviceId = call.string("deviceId")
                val certificate = call.bytes("certificateDer")
                val caCertificate = call.bytes("caCertDer")
                // Same key and alias: open connections keep working and are not retired.
                run(keyExecutor, result) {
                    credentials.renew(bridgeId, alias, deviceId, certificate, caCertificate)
                    null
                }
            }
            // PROTOCOL.md §1.4: the announced next server key, checked against the stored pin.
            "credential.pinNext" -> {
                val bridgeId = call.string("bridgeId")
                val next = call.bytes("spkiDer")
                val current = call.bytes("currentSpkiDer")
                val until = call.string("until")
                val signature = call.bytes("signature")
                run(keyExecutor, result) {
                    val pinned = credentials.pinNext(bridgeId, next, current, until, signature)
                    mapOf("pin" to pinned.pin.text, "untilMillis" to pinned.untilMillis)
                }
            }
            "credential.pinNextClear" -> {
                val bridgeId = call.string("bridgeId")
                run(keyExecutor, result) {
                    credentials.clearNext(bridgeId)
                    null
                }
            }
            "credential.pinPromote" -> {
                val bridgeId = call.string("bridgeId")
                val pin = call.pin()
                run(keyExecutor, result) {
                    credentials.promote(bridgeId, pin)
                    null
                }
            }
            "credential.get" -> {
                val bridgeId = call.string("bridgeId")
                run(keyExecutor, result) {
                    credentials.get(bridgeId)?.let {
                        val reply = mutableMapOf<String, Any>(
                            "bridgeId" to it.bridgeId,
                            "pin" to it.pin.text,
                            "alias" to it.keyAlias,
                            "deviceId" to it.deviceId,
                            "serviceEndpoint" to it.serviceEndpoint,
                        )
                        // Only records written with a name have one (v1 records do not).
                        it.displayName?.let { name -> reply["displayName"] = name }
                        // Only while an announced next pin is accepted (PROTOCOL.md §1.4).
                        credentials.nextPin(bridgeId)?.let { next ->
                            reply["nextPin"] = next.pin.text
                            reply["nextPinUntil"] = next.untilMillis
                        }
                        reply
                    }
                }
            }
            "credential.delete" -> {
                val bridgeId = call.string("bridgeId")
                RetiredIdentities.retire(bridgeId, null)
                // Again afterwards: another engine may have connected while this was queued.
                run(keyExecutor, result, { RetiredIdentities.retire(bridgeId, null) }) {
                    credentials.remove(bridgeId)
                    null
                }
            }
            "ws.connect" -> connect(call, result)
            "ws.send" -> {
                val text = call.string("text")
                val accepted = connection(call)?.socket?.send(text) ?: false
                if (accepted) result.success(null) else fail(ErrorCodes.WS_CLOSED)
            }
            "ws.ack" -> {
                connection(call)?.socket?.ack()
                result.success(null)
            }
            "ws.close" -> {
                val code = call.argument<Any>("code") as? Int ?: fail(ErrorCodes.INVALID_ARGUMENT)
                val connection = connection(call)
                val socket = connection?.socket
                when {
                    socket != null -> socket.close(code)
                    connection != null -> finish(connection, null, ErrorCodes.WS_CLOSED)
                }
                result.success(null)
            }
            "credential.list" -> run(keyExecutor, result) {
                // Only ids: no pin, alias, endpoint or certificate.
                credentials.list().map { mapOf("bridgeId" to it.bridgeId, "deviceId" to it.deviceId) }
            }
            "approvalKey.create" -> {
                val bridgeId = call.string("bridgeId")
                val deviceId = call.string("deviceId")
                approval(result) { done -> approvalKeys.create(bridgeId, deviceId, done) }
            }
            "approvalKey.sign" -> {
                val fields = call.signingFields()
                approval(result) { done -> approvalKeys.sign(fields, done) }
            }
            "approvalKey.delete" -> {
                val bridgeId = call.string("bridgeId")
                run(keyExecutor, result) {
                    approvalKeys.delete(bridgeId)
                    null
                }
            }
            "approvalKey.status" -> {
                val bridgeId = call.string("bridgeId")
                run(keyExecutor, result) {
                    when (val s = approvalKeys.status(bridgeId)) {
                        is ApprovalKeys.Status.None -> mapOf("state" to "none")
                        is ApprovalKeys.Status.Invalidated -> mapOf("state" to "invalidated")
                        is ApprovalKeys.Status.Ready ->
                            mapOf("state" to "ready", "spkiDer" to s.spki)
                    }
                }
            }
            "privacy.setSecure" -> {
                setSecure(call.bool("enabled"))
                result.success(null)
            }
            "appLock.authenticate" -> authenticateOwner(call.string("reason"), result)
            "clipboard.copySensitive" -> {
                val text = call.string("text")
                val seconds = call.argument<Any>("expirySeconds") as? Int
                    ?: fail(ErrorCodes.INVALID_ARGUMENT)
                if (text.toByteArray(Charsets.UTF_8).size > SensitiveClipboard.MAX_TEXT_BYTES ||
                    seconds !in 1..SensitiveClipboard.MAX_EXPIRY_SECONDS
                ) {
                    fail(ErrorCodes.INVALID_ARGUMENT)
                }
                clipboard.copy(text, seconds)
                result.success(null)
            }
            "clipboard.clearOwn" -> {
                clipboard.clearOwn()
                result.success(null)
            }
            "qr.scan" -> qrScanner.scan(result)
            "qr.cancel" -> {
                qrScanner.cancel()
                result.success(null)
            }
            // `privacy.setSnapshotBlur` is iOS only (contract §7): not implemented here.
            else -> result.notImplemented()
        }
    }

    // Approval prompts (one at a time)

    /**
     * Runs one approval-key operation that shows a prompt. A second one while the first is
     * showing is `busy`. Errors found before any work (arguments, digest, expiry) are thrown.
     */
    private fun <T : Any> approval(
        result: MethodChannel.Result,
        start: ((Result<T>) -> Unit) -> Unit,
    ) {
        approvalGate.start(start) { outcome ->
            val value = try {
                outcome.map(::reply)
            } catch (e: BridgeSecurityException) {
                Result.failure(e)
            }
            value.fold(
                { result.success(it) },
                { result.error(codeOf(it), null, null) },
            )
        }
    }

    private fun reply(value: Any): Any = when (value) {
        is ApprovalKeys.Created ->
            mapOf("spkiDer" to value.spki, "popSignature" to value.popSignature)
        is ByteArray -> mapOf("signature" to value)
        else -> fail(ErrorCodes.INTERNAL)
    }

    private fun codeOf(e: Throwable): String =
        (e as? BridgeSecurityException)?.code ?: ErrorCodes.INTERNAL

    /**
     * `appLock.authenticate {reason}` → `{ok: bool}`. A new BiometricPrompt each time, so no
     * earlier success is reused. Cancel is `{ok: false}`; no screen lock and lockout are error
     * codes; a second call while one is showing is `busy`.
     */
    private fun authenticateOwner(reason: String, result: MethodChannel.Result) {
        if (reason.isEmpty() || reason.toByteArray(Charsets.UTF_8).size > MAX_REASON_BYTES) {
            fail(ErrorCodes.INVALID_ARGUMENT)
        }
        appLockGate.start<String?>(
            { done -> prompts.authenticateOwner(reason) { code -> done(Result.success(code)) } },
        ) { outcome ->
            when (val code = outcome.getOrNull()) {
                null -> result.success(mapOf("ok" to true))
                ErrorCodes.APPROVAL_CANCELLED -> result.success(mapOf("ok" to false))
                else -> result.error(code, null, null)
            }
        }
    }

    /**
     * `FLAG_SECURE` (no screenshots, screen recording or recents thumbnail). [MainActivity] sets
     * it before the first frame and it stays on for the whole app: Android has no separate
     * app-switcher cover (iOS `privacy.setSnapshotBlur`, on by default), and the recents
     * thumbnail is taken before Flutter can paint its cover. So `enabled: false` keeps the
     * baseline instead of clearing the flag.
     */
    private fun setSecure(enabled: Boolean) {
        val window = activity?.window ?: fail(ErrorCodes.INTERNAL)
        if (enabled || SECURE_BASELINE) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    private fun commit(call: MethodCall, result: MethodChannel.Result) {
        val bridgeId = call.string("bridgeId")
        val alias = call.string("alias")
        val pin = call.pin()
        val deviceId = call.string("deviceId")
        val serviceEndpoint = call.string("serviceEndpoint")
        val certificate = call.bytes("certificateDer")
        val caCertificate = call.bytes("caCertDer")
        val displayName = call.optionalString("displayName")
        // Connections made with the old identity must not outlive it. An attempt that already
        // loaded the old identity is also in `connections`, so its `open` will do nothing.
        run(keyExecutor, result, { RetiredIdentities.retire(bridgeId, alias) }) {
            credentials.commit(
                bridgeId,
                alias,
                pin,
                deviceId,
                serviceEndpoint,
                certificate,
                caCertificate,
                displayName,
            )
            null
        }
    }

    /** [pending] is answered once, by the first of open, failure or close. */
    private class Connection(
        val id: String,
        val alias: String,
        var pending: MethodChannel.Result?,
    ) {
        var socket: MtlsWebSocket? = null
    }

    private fun connection(call: MethodCall): Connection? = connections[call.string("connectionId")]

    private fun connect(call: MethodCall, result: MethodChannel.Result) {
        val id = call.string("connectionId")
        val endpoint = call.string("endpoint")
        val pin = call.pin()
        val alias = call.string("alias")
        Endpoints.service(endpoint)
        if (!KeyAliases.isUuid(id) || KeyAliases.bridgeIdOf(alias) == null || id in connections) {
            fail(ErrorCodes.INVALID_ARGUMENT)
        }
        if (events == null || connections.size >= MAX_CONNECTIONS) fail(ErrorCodes.BUSY)
        val connection = Connection(id, alias, result)
        connections[id] = connection
        try {
            keyExecutor.execute {
                try {
                    val identity = credentials.identityFor(alias, pin)
                    main.post { open(connection, endpoint, pin, identity) }
                } catch (e: BridgeSecurityException) {
                    main.post { finish(connection, null, e.code) }
                } catch (_: Exception) {
                    main.post { finish(connection, null, ErrorCodes.INTERNAL) }
                }
            }
        } catch (_: RejectedExecutionException) {
            finish(connection, null, ErrorCodes.BUSY)
        }
    }

    private fun open(c: Connection, endpoint: String, pin: SpkiPin, identity: DeviceIdentity) {
        // Closed, or its credential deleted, while the key was loading.
        if (connections[c.id] !== c) return
        val listener = object : MtlsWebSocket.Listener {
            override fun onOpen(serverSpki: ByteArray) {
                main.post {
                    c.pending?.success(mapOf("serverSpki" to serverSpki))
                    c.pending = null
                }
            }

            override fun onText(text: String) {
                main.post {
                    if (connections[c.id] === c) {
                        emit(mapOf("connectionId" to c.id, "type" to "frame", "text" to text))
                    }
                }
            }

            override fun onEnd(closeCode: Int?, error: String?) {
                main.post { finish(c, closeCode, error) }
            }
        }
        try {
            c.socket = MtlsWebSocket(endpoint, pin, identity, listener)
        } catch (e: BridgeSecurityException) {
            finish(c, null, e.code)
        } catch (_: Exception) {
            finish(c, null, ErrorCodes.INTERNAL)
        }
    }

    /** Ends the connection once: as the `ws.connect` error if still pending, else as an event. */
    private fun finish(c: Connection, closeCode: Int?, error: String?) {
        if (connections[c.id] !== c) return
        connections.remove(c.id)
        val pending = c.pending
        c.pending = null
        if (pending != null) {
            pending.error(error ?: ErrorCodes.WS_REJECTED, null, null)
        } else if (closeCode != null) {
            emit(mapOf("connectionId" to c.id, "type" to "closed", "code" to closeCode))
        } else {
            emit(
                mapOf(
                    "connectionId" to c.id,
                    "type" to "failed",
                    "error" to (error ?: ErrorCodes.INTERNAL),
                ),
            )
        }
    }

    private fun cancelConnections(filter: (Connection) -> Boolean) {
        connections.values.filter(filter).forEach {
            finish(it, null, ErrorCodes.WS_CLOSED)
            it.socket?.cancel()
        }
    }

    private fun emit(event: Map<String, Any>) {
        events?.success(event)
    }

    /** Runs [block] on [executor], then on success [onSuccess] on the main thread. */
    private fun run(
        executor: Executor,
        result: MethodChannel.Result,
        onSuccess: () -> Unit = {},
        block: () -> Any?,
    ) {
        try {
            executor.execute {
                try {
                    val value = block()
                    main.post {
                        onSuccess()
                        result.success(value)
                    }
                } catch (e: BridgeSecurityException) {
                    main.post { result.error(e.code, null, null) }
                } catch (_: Exception) {
                    main.post { result.error(ErrorCodes.INTERNAL, null, null) }
                }
            }
        } catch (_: RejectedExecutionException) {
            fail(ErrorCodes.BUSY)
        }
    }

    private fun PairingReply.toMap() =
        mapOf("status" to status, "body" to body, "serverSpki" to serverSpki)

    private fun MethodCall.string(name: String): String =
        argument<Any>(name) as? String ?: fail(ErrorCodes.INVALID_ARGUMENT)

    /** Absent → null. Present but not a string (including null) → `invalid_argument`. */
    private fun MethodCall.optionalString(name: String): String? =
        if (!hasArgument(name)) null else argument<Any>(name) as? String ?: fail(ErrorCodes.INVALID_ARGUMENT)

    private fun MethodCall.bytes(name: String): ByteArray =
        argument<Any>(name) as? ByteArray ?: fail(ErrorCodes.INVALID_ARGUMENT)

    private fun MethodCall.pin(): SpkiPin = SpkiPin.parse(string("pin"))

    private fun MethodCall.bool(name: String): Boolean =
        argument<Any>(name) as? Boolean ?: fail(ErrorCodes.INVALID_ARGUMENT)

    /** A non-negative integer; Dart sends `int` as Kotlin `Int` or `Long` depending on its size. */
    private fun MethodCall.nonNegativeLong(name: String): Long {
        val v = when (val raw = argument<Any>(name)) {
            is Int -> raw.toLong()
            is Long -> raw
            else -> fail(ErrorCodes.INVALID_ARGUMENT)
        }
        if (v < 0) fail(ErrorCodes.INVALID_ARGUMENT)
        return v
    }

    /** `approvalKey.sign` arguments, exactly the fields of contract §3. */
    private fun MethodCall.signingFields() = ApprovalSigningFields(
        bridgeId = string("bridgeId"),
        deviceId = string("deviceId"),
        challengeId = string("challengeId"),
        requestId = string("requestId"),
        kind = string("kind"),
        roomId = string("roomId"),
        sessionId = string("sessionId"),
        generation = nonNegativeLong("generation"),
        target = string("target"),
        profileId = string("profileId"),
        profileDigest = bytes("profileDigest"),
        cwd = string("cwd"),
        keyId = string("keyId"),
        keyFingerprint = string("keyFingerprint"),
        hostKey = string("hostKey"),
        text = string("text"),
        textDigest = bytes("textDigest"),
        nonce = bytes("nonce"),
        expiresAt = string("expiresAt"),
    )

    private companion object {
        const val METHOD_CHANNEL = "io.initl.agettalk/security"
        const val EVENT_CHANNEL = "io.initl.agettalk/ws_events"
        const val MAX_CONNECTIONS = 4
        const val MAX_REASON_BYTES = 256

        /** See [setSecure]. Set to false to let Dart turn `FLAG_SECURE` off outside rooms. */
        const val SECURE_BASELINE = true

        /** A bounded queue: extra work is rejected (`busy`) instead of piling up. */
        fun executor(threads: Int) = ThreadPoolExecutor(
            threads,
            threads,
            30,
            TimeUnit.SECONDS,
            ArrayBlockingQueue(16),
        ).apply { allowCoreThreadTimeOut(true) }
    }
}
