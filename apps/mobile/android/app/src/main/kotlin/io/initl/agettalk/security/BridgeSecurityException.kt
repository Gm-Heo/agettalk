package io.initl.agettalk.security

/**
 * Failure with a fixed, non-sensitive [code]. This is the only error text that crosses the
 * platform channel: library exception messages can contain URLs or header values.
 */
class BridgeSecurityException(val code: String, cause: Throwable? = null) : Exception(code, cause)

/** Must match `SecurityErrorCodes` in `lib/security/security_exception.dart`. */
object ErrorCodes {
    const val INVALID_ARGUMENT = "invalid_argument"
    const val INTERNAL = "internal"
    const val BUSY = "busy"
    const val KEY_NOT_HARDWARE_BACKED = "key.not_hardware_backed"
    const val KEY_MISSING = "key.missing"
    const val KEY_FAILURE = "key.failure"
    const val PIN_MISMATCH = "pin.mismatch"
    const val TLS_FAILURE = "tls.failure"
    const val NET_FAILURE = "net.failure"
    const val NET_TIMEOUT = "net.timeout"

    /** Only iOS sends it (per-app network denied); kept here so the code lists match. */
    const val NET_DENIED = "net.denied"
    const val HTTP_INVALID = "http.invalid_response"
    const val CERT_INVALID = "cert.invalid"
    const val CERT_KEY_MISMATCH = "cert.key_mismatch"
    const val CERT_EXPIRED = "cert.expired"
    const val CREDENTIAL_MISSING = "credential.missing"
    const val CREDENTIAL_CORRUPT = "credential.corrupt"
    const val CREDENTIAL_STORAGE = "credential.storage"
    const val CREDENTIAL_PIN_CONFLICT = "credential.pin_conflict"
    const val WS_REJECTED = "ws.rejected"
    const val WS_PROTOCOL = "ws.protocol"
    const val WS_BACKPRESSURE = "ws.backpressure"
    const val WS_CLOSED = "ws.closed"

    // Approval keys and device-owner authentication (docs/design/mobile-approval-key-channel.md §4).
    const val APPROVAL_CANCELLED = "approval.cancelled"
    const val APPROVAL_NO_CREDENTIAL = "approval.no_credential"
    const val APPROVAL_KEY_INVALIDATED = "approval.key_invalidated"
    const val APPROVAL_DIGEST_MISMATCH = "approval.digest_mismatch"
    const val APPROVAL_LOCKED_OUT = "approval.locked_out"
    const val APPROVAL_EXPIRED = "approval.expired"

    // QR camera scan (`qr.scan`, docs/design/mobile-approval-key-channel.md §9).
    const val QR_NO_CAMERA = "qr.no_camera"
    const val QR_PERMISSION_DENIED = "qr.permission_denied"
    const val QR_PERMISSION_PERMANENTLY_DENIED = "qr.permission_permanently_denied"
    const val QR_CAMERA_FAILED = "qr.camera_failed"
    const val QR_TOO_LARGE = "qr.too_large"
}

internal fun fail(code: String, cause: Throwable? = null): Nothing =
    throw BridgeSecurityException(code, cause)
