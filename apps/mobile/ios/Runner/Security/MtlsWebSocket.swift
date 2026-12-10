// 미검증 (Mac 빌드 필요) — written on Windows without a Swift compiler.
import Foundation
import Network
import Security

/// One WSS connection with a device certificate (Kotlin `MtlsWebSocket`). Listener callbacks run
/// on this connection's private queue, and `onEnd` is called exactly once.
///
/// In TLS 1.3 the client finishes its handshake *before* the bridge has checked the client
/// certificate. The connection only becomes `.ready` after the WebSocket upgrade (HTTP 101), so
/// `onOpen` waits for that.
///
/// Frames are never logged or inspected beyond size and UTF-8 validity; that includes
/// `secret.submit` frames passed to [send].
final class MtlsWebSocket {
  struct Listener {
    let onOpen: ([UInt8]) -> Void
    let onText: (String) -> Void
    /// `closeCode` is set for a peer close frame; otherwise `error` says what failed.
    let onEnd: (_ closeCode: Int?, _ error: String?) -> Void
  }

  /// Same value as `ProtocolLimits.maxFrameBytes` (PROTOCOL.md §3).
  static let maxFrameBytes = 256 * 1024
  private static let maxOutgoingBytes = 1024 * 1024
  private static let maxPendingMessages = 32
  private static let maxPendingBytes = 1024 * 1024
  private static let backpressureTimeout: TimeInterval = 10
  private static let pingInterval: TimeInterval = 20

  private let queue: DispatchQueue
  private let server: PinnedServerIdentity
  private let connection: NWConnection
  private let listener: Listener

  // Confined to `queue`.
  private var opened = false
  private var ended = false
  private var queuedBytes = 0
  private var pending: [Int] = []
  private var pendingBytes = 0
  private var backpressureTimer: DispatchWorkItem?
  private var pingTimer: DispatchSourceTimer?
  private var awaitingPong = false
  /// Last `.waiting` error before the TLS handshake got anywhere.
  private var waitingError: NWError?

  init(endpoint: String, pin: SpkiPin, identity: SecIdentity, listener: Listener) throws {
    let target = try Endpoints.service(endpoint)
    guard let url = URL(string: "wss://\(target.authority)\(target.path)") else {
      throw SecurityError(ErrorCodes.invalidArgument)
    }
    let queue = DispatchQueue(label: "io.initl.agettalk.ws")
    let server = PinnedServerIdentity(pin: pin)
    let tls = try PinnedTls.tlsOptions(server: server, identity: identity, queue: queue)
    let parameters = PinnedTls.parameters(tls: tls)
    let ws = NWProtocolWebSocket.Options()
    ws.autoReplyPing = true
    ws.maximumMessageSize = Self.maxFrameBytes
    parameters.defaultProtocolStack.applicationProtocols.insert(ws, at: 0)
    self.queue = queue
    self.server = server
    self.connection = NWConnection(to: .url(url), using: parameters)
    self.listener = listener
  }

  /// Separate from `init`, so no event can arrive before the caller has stored this object.
  func start() {
    connection.stateUpdateHandler = { [weak self] state in self?.onState(state) }
    connection.start(queue: queue)
    queue.asyncAfter(deadline: .now() + PinnedTls.connectTimeout) { [weak self] in
      guard let self, !self.opened else { return }
      // Still waiting for a usable path: report why, not just that time ran out.
      self.fail(
        self.waitingError.map { PinnedTls.classify($0, server: self.server) }
          ?? ErrorCodes.netTimeout)
    }
  }

  /// False if the frame is too large, the outgoing buffer is full, or the socket is not open.
  func send(_ text: String) -> Bool {
    let data = Data(text.utf8)
    guard data.count <= Self.maxFrameBytes else { return false }
    return queue.sync { () -> Bool in
      guard self.opened, !self.ended,
        self.queuedBytes + data.count <= Self.maxOutgoingBytes
      else { return false }
      self.queuedBytes += data.count
      let metadata = NWProtocolWebSocket.Metadata(opcode: .text)
      let context = NWConnection.ContentContext(identifier: "text", metadata: [metadata])
      self.connection.send(
        content: data, contentContext: context, isComplete: true,
        completion: .contentProcessed { [weak self] error in
          guard let self else { return }
          self.queuedBytes -= data.count
          if let error { self.fail(PinnedTls.classify(error, server: self.server)) }
        })
      return true
    }
  }

  /// Dart consumed the oldest delivered message.
  func ack() {
    queue.async { [weak self] in
      guard let self, !self.ended, !self.pending.isEmpty else { return }
      self.pendingBytes -= self.pending.removeFirst()
      if self.backpressureTimer != nil, self.hasRoom {
        self.backpressureTimer?.cancel()
        self.backpressureTimer = nil
        self.receiveNext()
      }
    }
  }

  /// Sends a close frame, then reports the end straight away without waiting for the peer.
  func close(code: Int) {
    queue.async { [weak self] in
      guard let self, !self.ended else { return }
      // Not open yet: there is no WebSocket to send a close frame on.
      self.end(nil, ErrorCodes.wsClosed, cancel: !self.opened)
      guard self.opened else { return }
      let metadata = NWProtocolWebSocket.Metadata(opcode: .close)
      metadata.closeCode = Self.closeCode(code)
      let context = NWConnection.ContentContext(identifier: "close", metadata: [metadata])
      let connection = self.connection
      connection.send(
        content: nil, contentContext: context, isComplete: true,
        completion: .contentProcessed { _ in connection.cancel() })
      self.queue.asyncAfter(deadline: .now() + 1) { connection.cancel() }
    }
  }

  func cancel() {
    queue.async { [weak self] in self?.fail(ErrorCodes.wsClosed) }
  }

  // MARK: Private, on `queue`

  private var hasRoom: Bool {
    pending.count < Self.maxPendingMessages && pendingBytes < Self.maxPendingBytes
  }

  private func onState(_ state: NWConnection.State) {
    switch state {
    case .ready:
      onReady()
    case .waiting(let error) where !opened && server.verifiedSpki == nil:
      // Before any TLS progress `.waiting` is not final: Network.framework retries the
      // connection setup by itself (see `PinnedTls.waitingCode`). Later it keeps the old rule.
      if let code = PinnedTls.waitingCode(error, connection, server: server) {
        fail(code)
      } else {
        waitingError = error
      }
    case .waiting(let error), .failed(let error):
      // No automatic retry. A failure after the pin check but before `.ready` is most likely
      // the upgrade being refused, unless TLS itself reported it.
      var code = PinnedTls.classify(error, server: server)
      if !opened, server.verifiedSpki != nil, code == ErrorCodes.netFailure {
        code = ErrorCodes.wsRejected
      }
      fail(code)
    case .cancelled:
      fail(ErrorCodes.wsClosed)
    default:
      break
    }
  }

  private func onReady() {
    guard !ended else { return }
    guard server.verifyEstablished(connection), let spki = server.verifiedSpki else {
      fail(server.rejected ? ErrorCodes.pinMismatch : ErrorCodes.tlsFailure)
      return
    }
    opened = true
    startPing()
    listener.onOpen(spki)
    receiveNext()
  }

  private func receiveNext() {
    guard !ended else { return }
    connection.receiveMessage { [weak self] data, context, _, error in
      self?.onMessage(data, context, error)
    }
  }

  private func onMessage(_ data: Data?, _ context: NWConnection.ContentContext?, _ error: NWError?) {
    guard !ended else { return }
    if let error {
      fail(PinnedTls.classify(error, server: server))
      return
    }
    guard let metadata = context?.protocolMetadata(definition: NWProtocolWebSocket.definition)
      as? NWProtocolWebSocket.Metadata
    else {
      fail(ErrorCodes.wsProtocol)
      return
    }
    switch metadata.opcode {
    case .text:
      let bytes = data ?? Data()
      // `String(data:encoding:)` returns nil for invalid UTF-8 instead of substituting U+FFFD.
      guard bytes.count <= Self.maxFrameBytes, let text = String(data: bytes, encoding: .utf8)
      else {
        fail(ErrorCodes.wsProtocol)
        return
      }
      deliver(text, size: bytes.count)
    case .close:
      end(Self.code(of: metadata.closeCode), nil, cancel: false)
      close(afterPeer: connection)
    case .ping, .pong:
      receiveNext()
    default:
      // Binary or a stray continuation frame.
      fail(ErrorCodes.wsProtocol)
    }
  }

  private func deliver(_ text: String, size: Int) {
    pending.append(size)
    pendingBytes += size
    listener.onText(text)
    if hasRoom {
      receiveNext()
      return
    }
    // Stop reading until Dart catches up; give up after the timeout.
    let timer = DispatchWorkItem { [weak self] in self?.fail(ErrorCodes.wsBackpressure) }
    backpressureTimer = timer
    queue.asyncAfter(deadline: .now() + Self.backpressureTimeout, execute: timer)
  }

  private func close(afterPeer connection: NWConnection) {
    let metadata = NWProtocolWebSocket.Metadata(opcode: .close)
    metadata.closeCode = .protocolCode(.normalClosure)
    let context = NWConnection.ContentContext(identifier: "close", metadata: [metadata])
    connection.send(
      content: nil, contentContext: context, isComplete: true,
      completion: .contentProcessed { _ in connection.cancel() })
  }

  /// Fails the connection if the previous ping got no pong within one interval.
  private func startPing() {
    let timer = DispatchSource.makeTimerSource(queue: queue)
    timer.schedule(deadline: .now() + Self.pingInterval, repeating: Self.pingInterval)
    timer.setEventHandler { [weak self] in self?.ping() }
    pingTimer = timer
    timer.resume()
  }

  private func ping() {
    guard !ended else { return }
    if awaitingPong {
      fail(ErrorCodes.netTimeout)
      return
    }
    awaitingPong = true
    let metadata = NWProtocolWebSocket.Metadata(opcode: .ping)
    metadata.setPongHandler(queue) { [weak self] error in
      if error == nil { self?.awaitingPong = false }
    }
    let context = NWConnection.ContentContext(identifier: "ping", metadata: [metadata])
    connection.send(
      content: Data(), contentContext: context, isComplete: true,
      completion: .contentProcessed { _ in })
  }

  private func fail(_ code: String) {
    end(nil, code, cancel: true)
  }

  private func end(_ closeCode: Int?, _ error: String?, cancel: Bool) {
    guard !ended else { return }
    ended = true
    backpressureTimer?.cancel()
    backpressureTimer = nil
    pingTimer?.cancel()
    pingTimer = nil
    if cancel { connection.cancel() }
    listener.onEnd(closeCode, error)
  }

  private static func closeCode(_ code: Int) -> NWProtocolWebSocket.CloseCode {
    switch code {
    case 3000...3999: return .applicationCode(UInt16(code))
    case 4000...4999: return .privateCode(UInt16(code))
    default: return .protocolCode(.normalClosure)
    }
  }

  private static func code(of closeCode: NWProtocolWebSocket.CloseCode) -> Int {
    switch closeCode {
    case .protocolCode(let defined): return Int(defined.rawValue)
    case .applicationCode(let value): return Int(value)
    case .privateCode(let value): return Int(value)
    @unknown default: return 1005
    }
  }
}
