// 미검증 (Mac 빌드 필요) — written on Windows without a Swift compiler.
import Foundation

/// Failure with a fixed, non-sensitive code (Kotlin `BridgeSecurityException`). This is the only
/// error text that crosses the platform channel. Nothing in `Runner/Security` logs anything:
/// no `print`, `NSLog` or `os_log`, so frames (including `secret.submit`), tokens and approval
/// fields never reach a log.
struct SecurityError: Error, Equatable {
  let code: String

  init(_ code: String) {
    self.code = code
  }
}

/// Must match `SecurityErrorCodes` in `lib/security/security_exception.dart` and Kotlin `ErrorCodes`.
enum ErrorCodes {
  static let invalidArgument = "invalid_argument"
  static let internalError = "internal"
  static let busy = "busy"
  static let keyNotHardwareBacked = "key.not_hardware_backed"
  static let keyMissing = "key.missing"
  static let keyFailure = "key.failure"
  static let pinMismatch = "pin.mismatch"
  static let tlsFailure = "tls.failure"
  static let netFailure = "net.failure"
  static let netTimeout = "net.timeout"
  /// The system denies this app the network (per-app Cellular Data, Wi-Fi or Local Network).
  static let netDenied = "net.denied"
  static let httpInvalid = "http.invalid_response"
  static let certInvalid = "cert.invalid"
  static let certKeyMismatch = "cert.key_mismatch"
  static let certExpired = "cert.expired"
  static let credentialMissing = "credential.missing"
  static let credentialCorrupt = "credential.corrupt"
  static let credentialStorage = "credential.storage"
  static let credentialPinConflict = "credential.pin_conflict"
  static let wsRejected = "ws.rejected"
  static let wsProtocol = "ws.protocol"
  static let wsBackpressure = "ws.backpressure"
  static let wsClosed = "ws.closed"

  // Approval key (docs/design/mobile-approval-key-channel.md §4).
  static let approvalCancelled = "approval.cancelled"
  static let approvalNoCredential = "approval.no_credential"
  static let approvalKeyInvalidated = "approval.key_invalidated"
  static let approvalDigestMismatch = "approval.digest_mismatch"
  static let approvalLockedOut = "approval.locked_out"
  /// The challenge's `expiresAt` has passed (checked before the prompt and again before signing).
  static let approvalExpired = "approval.expired"

  // QR camera scan (`qr.scan`, docs/design/mobile-approval-key-channel.md §9).
  static let qrNoCamera = "qr.no_camera"
  static let qrPermissionDenied = "qr.permission_denied"
  static let qrPermissionPermanentlyDenied = "qr.permission_permanently_denied"
  static let qrCameraFailed = "qr.camera_failed"
  static let qrTooLarge = "qr.too_large"
}

/// Any error that is not a [SecurityError] becomes `internal`, without its message.
func securityCode(of error: Error) -> String {
  (error as? SecurityError)?.code ?? ErrorCodes.internalError
}
