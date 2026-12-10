// 미검증 (Mac 빌드 필요) — written on Windows without a Swift compiler.
import Foundation
import Network
import Security

/// Server authentication for one connection attempt: the leaf's SPKI must equal the pin
/// (Kotlin `PinnedServerIdentity`).
///
/// The bridge certificate is self-signed and the bridge may move between IPs and DDNS names, so
/// neither CA chains nor host names identify it; the pinned key does (PROTOCOL.md §1.1). The
/// verify block therefore *replaces* trust evaluation with the pin and cannot succeed without
/// it. Instances are per attempt; nothing is installed process-wide.
///
/// **What this code cannot verify:** proof of possession of the pinned key. In TLS 1.3 the
/// server proves it with CertificateVerify, which the TLS stack (Network.framework / BoringSSL)
/// checks against the leaf; there is no API to observe that check from here. A server that
/// presents the real certificate but signs with another key must be refused by the stack, and
/// that is a **release blocker** to test on a device (AGETTALK_IOS_NOTES.md §2.2 item 4).
final class PinnedServerIdentity {
  private let pin: SpkiPin
  private let lock = NSLock()
  private var _rejected = false
  private var _verifiedSpki: [UInt8]?

  init(pin: SpkiPin) {
    self.pin = pin
  }

  /// True once a check rejected a certificate; tells a pin failure from other errors.
  var rejected: Bool {
    lock.lock()
    defer { lock.unlock() }
    return _rejected
  }

  /// SPKI of the authenticated server; set only by a successful check.
  var verifiedSpki: [UInt8]? {
    lock.lock()
    defer { lock.unlock() }
    return _verifiedSpki
  }

  /// First check, inside the handshake (verify block): before the client Finished and before any
  /// application data.
  func verify(_ metadata: sec_protocol_metadata_t, _ trust: sec_trust_t) -> Bool {
    let secTrust = sec_trust_copy_ref(trust).takeRetainedValue()
    let leaf = (SecTrustCopyCertificateChain(secTrust) as? [SecCertificate])?.first
    return record(metadata, leaf)
  }

  /// Second look after `.ready`, before this code sends any application data of its own. It is
  /// **not independent** of [verify]: it reads the same leaf from the same handshake's metadata, so
  /// it only covers a path on which the verify block did not run. It adds one check the verify
  /// block does not make: the negotiated cipher suite must be a TLS 1.3 suite.
  ///
  /// It runs **after** bytes were written: the client Finished and client certificate, and for
  /// the WebSocket the HTTP upgrade request (Network.framework sends it before `.ready`; it carries
  /// no secret). For pairing nothing of ours (no token, no CSR) is written before this passes.
  func verifyEstablished(_ connection: NWConnection) -> Bool {
    guard let tls = connection.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata
    else { return false }
    let metadata = tls.securityProtocolMetadata
    var leaf: SecCertificate?
    _ = sec_protocol_metadata_access_peer_certificate_chain(metadata) { certificate in
      if leaf == nil { leaf = sec_certificate_copy_ref(certificate).takeRetainedValue() }
    }
    let suite = sec_protocol_metadata_get_negotiated_tls_ciphersuite(metadata).rawValue
    // Not a pin failure: callers report `tls.failure`.
    guard Self.tls13Suites.contains(suite) else { return false }
    return record(metadata, leaf)
  }

  /// TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256 (RFC 8446).
  static let tls13Suites: Set<UInt16> = [0x1301, 0x1302, 0x1303]

  private func record(_ metadata: sec_protocol_metadata_t, _ leaf: SecCertificate?) -> Bool {
    let tls13 = sec_protocol_metadata_get_negotiated_tls_protocol_version(metadata) == .TLSv13
    var spki: [UInt8]?
    if let leaf { spki = try? Der.spkiFromCertificate(Array(SecCertificateCopyData(leaf) as Data)) }
    lock.lock()
    defer { lock.unlock() }
    guard tls13, let spki, pin.matches(spki: spki) else {
      _rejected = true
      return false
    }
    _verifiedSpki = spki
    return true
  }
}

/// Network.framework parameters for **one** connection attempt (Kotlin `PinnedTransport`):
/// TLS 1.3 only, no resumption or tickets (so no 0-RTT), no proxy, the pin in the handshake,
/// and optionally exactly one client identity (the leaf only; the bridge rejects intermediates).
enum PinnedTls {
  static let connectTimeout: TimeInterval = 20

  static func tlsOptions(
    server: PinnedServerIdentity, identity: SecIdentity?, queue: DispatchQueue
  ) throws -> NWProtocolTLS.Options {
    let tls = NWProtocolTLS.Options()
    let sec = tls.securityProtocolOptions
    sec_protocol_options_set_min_tls_protocol_version(sec, .TLSv13)
    sec_protocol_options_set_max_tls_protocol_version(sec, .TLSv13)
    sec_protocol_options_set_tls_resumption_enabled(sec, false)
    sec_protocol_options_set_tls_tickets_enabled(sec, false)
    if let identity {
      guard let secIdentity = sec_identity_create(identity) else {
        throw SecurityError(ErrorCodes.keyFailure)
      }
      sec_protocol_options_set_local_identity(sec, secIdentity)
    }
    sec_protocol_options_set_verify_block(
      sec,
      { metadata, trust, complete in complete(server.verify(metadata, trust)) },
      queue)
    return tls
  }

  static func parameters(tls: NWProtocolTLS.Options) -> NWParameters {
    let tcp = NWProtocolTCP.Options()
    tcp.connectionTimeout = Int(connectTimeout)
    let parameters = NWParameters(tls: tls, tcp: tcp)
    parameters.preferNoProxies = true
    return parameters
  }

  /// What to do with `.waiting(error)` before `.ready`.
  ///
  /// `.waiting` is not a final state: Network.framework reports it when the current path cannot
  /// be used (no route yet, cellular still coming up, refused) and tries again by itself when the
  /// path changes. On cellular it can arrive within milliseconds of `start()`, before any packet
  /// was sent, so treating it as fatal fails a connection that would have worked.
  ///
  /// Returns a code to fail with now, or nil to keep waiting until [connectTimeout]:
  /// - a rejected pin or a TLS error: fail now, never reconnect to that server;
  /// - the system denies this app the network (iPhone Settings: Cellular Data / Wi-Fi / Local
  ///   Network off for the app): `net.denied` now, waiting cannot fix it;
  /// - anything else: keep waiting. Only connection setup is retried; no application data has
  ///   been written before `.ready`, so nothing of ours is sent twice.
  static func waitingCode(
    _ error: NWError, _ connection: NWConnection, server: PinnedServerIdentity
  ) -> String? {
    let code = classify(error, server: server)
    if code == ErrorCodes.pinMismatch || code == ErrorCodes.tlsFailure { return code }
    if let path = connection.currentPath, path.status == .unsatisfied {
      switch path.unsatisfiedReason {
      case .cellularDenied, .wifiDenied, .localNetworkDenied:
        return ErrorCodes.netDenied
      default:
        break
      }
    }
    return nil
  }

  /// Fixed error code for a failed attempt. Never includes the error text.
  static func classify(_ error: NWError?, server: PinnedServerIdentity) -> String {
    if server.rejected { return ErrorCodes.pinMismatch }
    switch error {
    case .some(.tls):
      return ErrorCodes.tlsFailure
    case .some(.posix(let code)) where code == .ETIMEDOUT:
      return ErrorCodes.netTimeout
    default:
      return ErrorCodes.netFailure
    }
  }
}

/// Answers a completion exactly once from any thread.
final class Once<T> {
  private let lock = NSLock()
  private var done = false
  private let body: (T) -> Void

  init(_ body: @escaping (T) -> Void) {
    self.body = body
  }

  func callAsFunction(_ value: T) {
    lock.lock()
    let first = !done
    done = true
    lock.unlock()
    if first { body(value) }
  }
}
