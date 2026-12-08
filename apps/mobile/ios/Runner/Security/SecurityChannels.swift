// 미검증 (Mac 빌드 필요) — written on Windows without a Swift compiler.
import Flutter
import Foundation
import LocalAuthentication
import Security

/// Platform channels between Dart and the native security code. Same methods, arguments,
/// replies and error codes as Kotlin `SecurityChannels`, plus `approvalKey.*`, `privacy.*`,
/// `appLock.authenticate`, `clipboard.*`, `credential.list` and `qr.*` ([QrScanner]) (contract:
/// docs/design/mobile-approval-key-channel.md; Dart names: lib/security/channel_methods.dart).
///
/// Only public data (SPKI, CSR, certificates, signatures), the pairing token and revealed nonce
/// (Dart to native only) and message frames cross the channels; a private key never does. No
/// method signs bytes chosen by Dart. Errors carry a fixed code and nothing else. Arguments,
/// frames (`ws.send`, including `secret.submit`) and errors are never logged.
///
/// `connections`, `events` and the job counters are only touched on the main thread.
final class SecurityChannels: NSObject, FlutterStreamHandler {
  private static let methodChannelName = "io.initl.agettalk/security"
  private static let eventChannelName = "io.initl.agettalk/ws_events"
  private static let maxConnections = 4
  /// Like Android's bounded executor queues: extra work is refused (`busy`).
  private static let maxPendingJobs = 16
  /// Every live instance (one per Flutter engine). Main thread only.
  private static let instances = NSHashTable<SecurityChannels>.weakObjects()
  /// The Secure Enclave level is not one of Dart's Android-derived levels; see the notes file.
  private static let secureEnclaveLevel = "unknown_secure"

  private let methodChannel: FlutterMethodChannel
  private let eventChannel: FlutterEventChannel
  /// Keychain and Secure Enclave work, in order.
  private let keyQueue: DispatchQueue
  /// Pairing requests block while they wait for the network.
  private let networkQueue = DispatchQueue(label: "io.initl.agettalk.net", attributes: .concurrent)
  private let approvalKeys: ApprovalKeys
  private let qrScanner = QrScanner()

  private var connections: [String: Connection] = [:]
  private var events: FlutterEventSink?
  private var pendingJobs = 0
  private var approvalInFlight = false
  private var appLockInFlight = false

  init(messenger: FlutterBinaryMessenger) {
    methodChannel = FlutterMethodChannel(name: Self.methodChannelName, binaryMessenger: messenger)
    eventChannel = FlutterEventChannel(name: Self.eventChannelName, binaryMessenger: messenger)
    let keyQueue = DispatchQueue(label: "io.initl.agettalk.keys")
    self.keyQueue = keyQueue
    approvalKeys = ApprovalKeys(queue: keyQueue)
    super.init()
    methodChannel.setMethodCallHandler { [weak self] call, result in
      self?.onMethodCall(call, result)
    }
    eventChannel.setStreamHandler(self)
    Self.instances.add(self)
  }

  // MARK: FlutterStreamHandler

  func onListen(withArguments arguments: Any?, eventSink: @escaping FlutterEventSink) -> FlutterError? {
    // A new listener means Dart restarted; nothing owns the old connections any more.
    cancelConnections { _ in true }
    events = eventSink
    return nil
  }

  func onCancel(withArguments arguments: Any?) -> FlutterError? {
    events = nil
    cancelConnections { _ in true }
    return nil
  }

  // MARK: Methods

  private func onMethodCall(_ call: FlutterMethodCall, _ result: @escaping FlutterResult) {
    do {
      try dispatch(call, Arguments(call.arguments), result)
    } catch {
      result(Self.error(securityCode(of: error)))
    }
  }

  // swiftlint:disable:next cyclomatic_complexity function_body_length
  private func dispatch(_ call: FlutterMethodCall, _ a: Arguments, _ result: @escaping FlutterResult) throws {
    switch call.method {
    case "key.ensure":
      let alias = try a.string("alias")
      run(keyQueue, result) {
        let spki = try CredentialManager.ensureKey(alias: alias)
        return ["spki": Self.typed(spki), "securityLevel": Self.secureEnclaveLevel] as [String: Any]
      }
    case "key.csr":
      let alias = try a.string("alias")
      run(keyQueue, result) { Self.typed(try CredentialManager.createCsr(alias: alias)) }
    case "key.discard":
      let alias = try a.string("alias")
      run(keyQueue, result) {
        try CredentialManager.discard(alias: alias)
        return nil
      }
    case "pairing.server_key":
      let endpoint = try a.string("endpoint")
      let pin = try a.pin()
      run(networkQueue, result) {
        ["serverSpki": Self.typed(try PairingClient.serverKey(endpoint: endpoint, pin: pin))]
      }
    case "pairing.reveal":
      let endpoint = try a.string("endpoint")
      let pin = try a.pin()
      let token = try a.string("token")
      let body = try a.bytes("body")
      run(networkQueue, result) {
        Self.map(try PairingClient.reveal(endpoint: endpoint, pin: pin, token: token, body: body))
      }
    case "pairing.csr":
      let endpoint = try a.string("endpoint")
      let pin = try a.pin()
      let body = try a.bytes("body")
      run(networkQueue, result) {
        Self.map(try PairingClient.submitCsr(endpoint: endpoint, pin: pin, body: body))
      }
    case "pairing.status":
      let endpoint = try a.string("endpoint")
      let pin = try a.pin()
      let pairingId = try a.string("pairingId")
      let token = try a.string("token")
      run(networkQueue, result) {
        Self.map(
          try PairingClient.status(endpoint: endpoint, pin: pin, pairingId: pairingId, token: token))
      }
    case "credential.commit":
      try commit(a, result)
    case "credential.renew":
      let bridgeId = try a.string("bridgeId")
      let alias = try a.string("alias")
      let deviceId = try a.string("deviceId")
      let certificate = try a.bytes("certificateDer")
      let caCertificate = try a.bytes("caCertDer")
      // Same key and alias: open connections keep working and are not retired.
      run(keyQueue, result) {
        try CredentialManager.renew(
          bridgeId: bridgeId, alias: alias, deviceId: deviceId, certificateDer: certificate,
          caCertDer: caCertificate)
        return nil
      }
    // PROTOCOL.md §1.4: the announced next server key. 미검증 (Mac 빌드 필요).
    case "credential.pinNext":
      let bridgeId = try a.string("bridgeId")
      let next = try a.bytes("spkiDer")
      let current = try a.bytes("currentSpkiDer")
      let until = try a.string("until")
      let signature = try a.bytes("signature")
      run(keyQueue, result) {
        let pinned = try CredentialManager.pinNext(
          bridgeId: bridgeId, nextSpki: next, currentSpki: current, until: until,
          signature: signature)
        return ["pin": pinned.pin.text, "untilMillis": pinned.untilMillis] as [String: Any]
      }
    case "credential.pinNextClear":
      let bridgeId = try a.string("bridgeId")
      run(keyQueue, result) {
        try CredentialManager.clearNext(bridgeId: bridgeId)
        return nil
      }
    case "credential.pinPromote":
      let bridgeId = try a.string("bridgeId")
      let pin = try a.pin()
      run(keyQueue, result) {
        try CredentialManager.promote(bridgeId: bridgeId, pin: pin)
        return nil
      }
    case "credential.get":
      let bridgeId = try a.string("bridgeId")
      run(keyQueue, result) {
        guard let c = try CredentialManager.get(bridgeId: bridgeId) else { return nil }
        var reply: [String: Any] = [
          "bridgeId": c.bridgeId, "pin": c.pin.text, "alias": c.keyAlias,
          "deviceId": c.deviceId, "serviceEndpoint": c.serviceEndpoint,
        ]
        // Only records written with a name have one (v1 records do not).
        if let name = c.displayName { reply["displayName"] = name }
        // Only while an announced next pin is accepted (PROTOCOL.md §1.4).
        if let next = try CredentialManager.nextPin(bridgeId: bridgeId) {
          reply["nextPin"] = next.pin.text
          reply["nextPinUntil"] = next.untilMillis
        }
        return reply
      }
    case "credential.list":
      // Only ids: no pin, alias, endpoint or certificate.
      run(keyQueue, result) {
        try CredentialManager.list().map { ["bridgeId": $0.bridgeId, "deviceId": $0.deviceId] }
      }
    case "credential.delete":
      let bridgeId = try a.string("bridgeId")
      Self.retire(bridgeId: bridgeId, activeAlias: nil)
      // Again afterwards: another engine may have connected while this was queued.
      run(keyQueue, result, onSuccess: { Self.retire(bridgeId: bridgeId, activeAlias: nil) }) {
        [approvalKeys] in
        // Keys first, the record last (as Kotlin, security review S7 #7): a failure leaves the
        // record, so a retry finishes the job.
        try approvalKeys.delete(bridgeId: bridgeId)
        try CredentialManager.remove(bridgeId: bridgeId)
        return nil
      }
    case "ws.connect":
      try connect(a, result)
    case "ws.send":
      let text = try a.string("text")
      let accepted = try connection(a)?.socket?.send(text) ?? false
      guard accepted else { throw SecurityError(ErrorCodes.wsClosed) }
      result(nil)
    case "ws.ack":
      try connection(a)?.socket?.ack()
      result(nil)
    case "ws.close":
      let code = try a.int("code")
      let c = try connection(a)
      if let socket = c?.socket {
        socket.close(code: code)
      } else if let c {
        finish(c, closeCode: nil, error: ErrorCodes.wsClosed)
      }
      result(nil)
    case "approvalKey.create":
      let bridgeId = try a.string("bridgeId")
      let deviceId = try a.string("deviceId")
      try beginApproval()
      approvalKeys.create(bridgeId: bridgeId, deviceId: deviceId) { [weak self] outcome in
        self?.endApproval(result, outcome.map { (created) -> Any in
          ["spkiDer": Self.typed(created.spki), "popSignature": Self.typed(created.popSignature)]
        })
      }
    case "approvalKey.sign":
      let fields = try a.signingFields()
      try beginApproval()
      approvalKeys.sign(fields) { [weak self] outcome in
        self?.endApproval(result, outcome.map { (signature) -> Any in ["signature": Self.typed(signature)] })
      }
    case "approvalKey.delete":
      let bridgeId = try a.string("bridgeId")
      run(keyQueue, result) { [approvalKeys] in
        try approvalKeys.delete(bridgeId: bridgeId)
        return nil
      }
    case "approvalKey.status":
      let bridgeId = try a.string("bridgeId")
      run(keyQueue, result) { [approvalKeys] in
        switch try approvalKeys.status(bridgeId: bridgeId) {
        case .absent: return ["state": "none"]
        case .invalidated: return ["state": "invalidated"]
        case .ready(let spki): return ["state": "ready", "spkiDer": Self.typed(spki)] as [String: Any]
        }
      }
    case "privacy.setSecure":
      PrivacyShield.shared.setSecure(try a.bool("enabled"))
      result(nil)
    case "privacy.setSnapshotBlur":
      PrivacyShield.shared.setSnapshotBlur(try a.bool("enabled"))
      result(nil)
    case "appLock.authenticate":
      try authenticateDeviceOwner(reason: try a.string("reason"), result)
    case "clipboard.copySensitive":
      let text = try a.string("text")
      let seconds = try a.int("expirySeconds")
      guard text.utf8.count <= 1024 * 1024, seconds > 0,
        TimeInterval(seconds) <= SensitivePasteboard.maxExpiry
      else { throw SecurityError(ErrorCodes.invalidArgument) }
      SensitivePasteboard.copy(text, expiry: TimeInterval(seconds))
      result(nil)
    case "clipboard.clearOwn":
      SensitivePasteboard.clearOwn()
      result(nil)
    case "qr.scan":
      // The text holds the pairing token: only into the reply, never logged.
      try qrScanner.scan { outcome in
        switch outcome {
        case .scanned(let text): result(["text": text])
        case .cancelled: result(nil)
        case .failed(let code): result(Self.error(code))
        }
      }
    case "qr.cancel":
      qrScanner.cancel()
      result(nil)
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  private func commit(_ a: Arguments, _ result: @escaping FlutterResult) throws {
    let bridgeId = try a.string("bridgeId")
    let alias = try a.string("alias")
    let pin = try a.pin()
    let deviceId = try a.string("deviceId")
    let serviceEndpoint = try a.string("serviceEndpoint")
    let certificate = try a.bytes("certificateDer")
    let caCertificate = try a.bytes("caCertDer")
    let displayName = try a.optionalString("displayName")
    // Connections made with the old identity must not outlive it.
    run(keyQueue, result, onSuccess: { Self.retire(bridgeId: bridgeId, activeAlias: alias) }) {
      try CredentialManager.commit(
        bridgeId: bridgeId, alias: alias, pin: pin, deviceId: deviceId,
        serviceEndpoint: serviceEndpoint, certificateDer: certificate, caCertDer: caCertificate,
        displayName: displayName)
      return nil
    }
  }

  // MARK: Approval prompts (one at a time)

  private func beginApproval() throws {
    guard !approvalInFlight else { throw SecurityError(ErrorCodes.busy) }
    approvalInFlight = true
  }

  private func endApproval(_ result: @escaping FlutterResult, _ outcome: Result<Any, SecurityError>) {
    DispatchQueue.main.async {
      self.approvalInFlight = false
      switch outcome {
      case .success(let value): result(value)
      case .failure(let error): result(Self.error(error.code))
      }
    }
  }

  // MARK: App lock

  /// `appLock.authenticate {reason}` → `{ok: bool}`. Device-owner authentication (biometry or the
  /// device passcode) with a fresh `LAContext` each time, so no earlier success is reused.
  /// Cancel and failure are `{ok: false}`; a missing passcode or a lockout are error codes.
  private func authenticateDeviceOwner(reason: String, _ result: @escaping FlutterResult) throws {
    guard !reason.isEmpty, reason.utf8.count <= 256 else {
      throw SecurityError(ErrorCodes.invalidArgument)
    }
    guard !appLockInFlight else { throw SecurityError(ErrorCodes.busy) }
    appLockInFlight = true
    let context = LAContext()
    context.touchIDAuthenticationAllowableReuseDuration = 0
    context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, error in
      DispatchQueue.main.async {
        self.appLockInFlight = false
        context.invalidate()
        if ok {
          result(["ok": true])
          return
        }
        let code = ApprovalKeys.code(forAuthError: error)
        if code == ErrorCodes.approvalCancelled {
          result(["ok": false])
        } else {
          result(Self.error(code))
        }
      }
    }
  }

  // MARK: WebSocket connections

  /// `pending` is answered once, by the first of open, failure or close.
  private final class Connection {
    let id: String
    let alias: String
    var pending: FlutterResult?
    var socket: MtlsWebSocket?

    init(id: String, alias: String, pending: @escaping FlutterResult) {
      self.id = id
      self.alias = alias
      self.pending = pending
    }
  }

  private func connection(_ a: Arguments) throws -> Connection? {
    connections[try a.string("connectionId")]
  }

  private func connect(_ a: Arguments, _ result: @escaping FlutterResult) throws {
    let id = try a.string("connectionId")
    let endpoint = try a.string("endpoint")
    let pin = try a.pin()
    let alias = try a.string("alias")
    _ = try Endpoints.service(endpoint)
    guard KeyAliases.isUuid(id), KeyAliases.bridgeId(ofDeviceAlias: alias) != nil,
      connections[id] == nil
    else { throw SecurityError(ErrorCodes.invalidArgument) }
    guard events != nil, connections.count < Self.maxConnections else {
      throw SecurityError(ErrorCodes.busy)
    }
    let c = Connection(id: id, alias: alias, pending: result)
    connections[id] = c
    keyQueue.async {
      do {
        let identity = try CredentialManager.identityFor(alias: alias, pin: pin)
        DispatchQueue.main.async { self.open(c, endpoint, pin, identity) }
      } catch {
        let code = securityCode(of: error)
        DispatchQueue.main.async { self.finish(c, closeCode: nil, error: code) }
      }
    }
  }

  private func open(_ c: Connection, _ endpoint: String, _ pin: SpkiPin, _ identity: SecIdentity) {
    // Closed, or its credential deleted, while the key was loading.
    guard connections[c.id] === c else { return }
    let listener = MtlsWebSocket.Listener(
      onOpen: { spki in
        DispatchQueue.main.async {
          c.pending?(["serverSpki": Self.typed(spki)])
          c.pending = nil
        }
      },
      onText: { [weak self] text in
        DispatchQueue.main.async {
          guard let self, self.connections[c.id] === c else { return }
          self.emit(["connectionId": c.id, "type": "frame", "text": text] as [String: Any])
        }
      },
      onEnd: { [weak self] closeCode, error in
        DispatchQueue.main.async { self?.finish(c, closeCode: closeCode, error: error) }
      })
    do {
      let socket = try MtlsWebSocket(
        endpoint: endpoint, pin: pin, identity: identity, listener: listener)
      c.socket = socket
      socket.start()
    } catch {
      finish(c, closeCode: nil, error: securityCode(of: error))
    }
  }

  /// Ends the connection once: as the `ws.connect` error if still pending, else as an event.
  private func finish(_ c: Connection, closeCode: Int?, error: String?) {
    guard connections[c.id] === c else { return }
    connections[c.id] = nil
    if let pending = c.pending {
      c.pending = nil
      pending(Self.error(error ?? ErrorCodes.wsRejected))
    } else if let closeCode {
      emit(["connectionId": c.id, "type": "closed", "code": closeCode] as [String: Any])
    } else {
      emit(["connectionId": c.id, "type": "failed", "error": error ?? ErrorCodes.internalError] as [String: Any])
    }
  }

  private func cancelConnections(_ filter: (Connection) -> Bool) {
    for c in connections.values where filter(c) {
      finish(c, closeCode: nil, error: ErrorCodes.wsClosed)
      c.socket?.cancel()
    }
  }

  /// Closes, in every engine, connections of [bridgeId] except those using [activeAlias]
  /// (nil closes all of them).
  private static func retire(bridgeId: String, activeAlias: String?) {
    for instance in instances.allObjects {
      instance.cancelConnections { c in
        KeyAliases.bridgeId(ofDeviceAlias: c.alias) == bridgeId && c.alias != activeAlias
      }
    }
  }

  private func emit(_ event: [String: Any]) {
    events?(event)
  }

  // MARK: Helpers

  /// Runs [block] on [queue], then answers on the main thread ([onSuccess] first).
  private func run(
    _ queue: DispatchQueue, _ result: @escaping FlutterResult,
    onSuccess: @escaping () -> Void = {}, _ block: @escaping () throws -> Any?
  ) {
    guard pendingJobs < Self.maxPendingJobs else {
      result(Self.error(ErrorCodes.busy))
      return
    }
    pendingJobs += 1
    queue.async {
      let outcome: Result<Any?, SecurityError>
      do {
        outcome = .success(try block())
      } catch {
        outcome = .failure(SecurityError(securityCode(of: error)))
      }
      DispatchQueue.main.async {
        self.pendingJobs -= 1
        switch outcome {
        case .success(let value):
          onSuccess()
          result(value)
        case .failure(let error):
          result(Self.error(error.code))
        }
      }
    }
  }

  private static func error(_ code: String) -> FlutterError {
    FlutterError(code: code, message: nil, details: nil)
  }

  static func typed(_ bytes: [UInt8]) -> FlutterStandardTypedData {
    FlutterStandardTypedData(bytes: Data(bytes))
  }

  private static func map(_ reply: PairingReply) -> [String: Any] {
    ["status": reply.status, "body": typed(reply.body), "serverSpki": typed(reply.serverSpki)] as [String: Any]
  }
}

/// Strict readers for method arguments. Anything missing or of the wrong type is
/// `invalid_argument`. Values are never logged or echoed.
struct Arguments {
  private let map: [String: Any]

  init(_ raw: Any?) throws {
    // `credential.get` etc. always pass a map; a call without one is a programming error.
    guard let map = raw as? [String: Any] else { throw SecurityError(ErrorCodes.invalidArgument) }
    self.map = map
  }

  func string(_ name: String) throws -> String {
    guard let s = map[name] as? String else { throw SecurityError(ErrorCodes.invalidArgument) }
    return s
  }

  /// Absent → nil. Present but not a string (including `NSNull`) → `invalid_argument`.
  func optionalString(_ name: String) throws -> String? {
    guard let raw = map[name] else { return nil }
    guard let s = raw as? String else { throw SecurityError(ErrorCodes.invalidArgument) }
    return s
  }

  func bytes(_ name: String) throws -> [UInt8] {
    guard let d = map[name] as? FlutterStandardTypedData, d.type == .uInt8 else {
      throw SecurityError(ErrorCodes.invalidArgument)
    }
    return Array(d.data)
  }

  /// An integer; booleans and floating-point numbers are refused.
  func int(_ name: String) throws -> Int {
    guard let n = map[name] as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID(),
      !CFNumberIsFloatType(n as CFNumber)
    else { throw SecurityError(ErrorCodes.invalidArgument) }
    return n.intValue
  }

  /// A non-negative 64-bit integer (Dart sends `int` as a 32- or 64-bit number).
  func uint64(_ name: String) throws -> UInt64 {
    let v = Int64(try int(name))
    guard v >= 0 else { throw SecurityError(ErrorCodes.invalidArgument) }
    return UInt64(v)
  }

  func bool(_ name: String) throws -> Bool {
    guard let n = map[name] as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() else {
      throw SecurityError(ErrorCodes.invalidArgument)
    }
    return n.boolValue
  }

  func pin() throws -> SpkiPin {
    try SpkiPin.parse(try string("pin"))
  }

  /// `approvalKey.sign` arguments, exactly the fields of contract §3.
  func signingFields() throws -> ApprovalSigningFields {
    ApprovalSigningFields(
      bridgeId: try string("bridgeId"),
      deviceId: try string("deviceId"),
      challengeId: try string("challengeId"),
      requestId: try string("requestId"),
      kind: try string("kind"),
      roomId: try string("roomId"),
      sessionId: try string("sessionId"),
      generation: try uint64("generation"),
      target: try string("target"),
      profileId: try string("profileId"),
      profileDigest: try bytes("profileDigest"),
      cwd: try string("cwd"),
      keyId: try string("keyId"),
      keyFingerprint: try string("keyFingerprint"),
      hostKey: try string("hostKey"),
      text: try string("text"),
      textDigest: try bytes("textDigest"),
      nonce: try bytes("nonce"),
      expiresAt: try string("expiresAt"))
  }
}
