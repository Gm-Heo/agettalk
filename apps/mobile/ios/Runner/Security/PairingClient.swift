// 미검증 (Mac 빌드 필요) — written on Windows without a Swift compiler.
import Foundation
import Network

struct PairingReply {
  let status: Int
  let body: [UInt8]
  let serverSpki: [UInt8]
}

/// The pairing calls (PROTOCOL.md §2), same contract as Kotlin `PairingClient`. Paths are fixed
/// here, so the caller cannot steer the token elsewhere. The token is only in the CSR body or the
/// reveal/status header, and nothing is written until both pin checks have passed.
///
/// Each call is one fresh TLS 1.3 connection with `Connection: close`; there is no retry,
/// redirect, cookie, cache, proxy or compression. The calls block, so run them off the main thread.
enum PairingClient {
  static let maxBodyBytes = 16 * 1024
  private static let tokenHeader = "X-Agettalk-Pairing-Token"

  /// The pinned server's SPKI, from a full handshake without any HTTP. The commitment in the CSR
  /// request covers the SPKI itself, but the QR code only has its hash.
  static func serverKey(endpoint: String, pin: SpkiPin) throws -> [UInt8] {
    let exchange = TlsExchange(endpoint: try Endpoints.pairing(endpoint), pin: pin, request: nil)
    return try withExtendedLifetime(exchange) { try exchange.run().spki }
  }

  static func submitCsr(endpoint: String, pin: SpkiPin, body: [UInt8]) throws -> PairingReply {
    try execute(endpoint, pin, try request("POST", "/pair/v1/csr", endpoint, body: body, token: nil))
  }

  /// The body holds the pairing id and the client nonce; the token goes in the header.
  static func reveal(endpoint: String, pin: SpkiPin, token: String, body: [UInt8]) throws
    -> PairingReply
  {
    guard isToken(token) else { throw SecurityError(ErrorCodes.invalidArgument) }
    return try execute(
      endpoint, pin, try request("POST", "/pair/v1/reveal", endpoint, body: body, token: token))
  }

  static func status(endpoint: String, pin: SpkiPin, pairingId: String, token: String) throws
    -> PairingReply
  {
    guard isUuidAnyCase(pairingId), isToken(token) else {
      throw SecurityError(ErrorCodes.invalidArgument)
    }
    return try execute(
      endpoint, pin,
      try request("GET", "/pair/v1/status/\(pairingId)", endpoint, body: nil, token: token))
  }

  private static func execute(_ endpoint: String, _ pin: SpkiPin, _ request: [UInt8]) throws
    -> PairingReply
  {
    let exchange = TlsExchange(endpoint: try Endpoints.pairing(endpoint), pin: pin, request: request)
    let (response, spki) = try exchange.run()
    guard case .complete(let status, let body) = Http1.parse(response, eof: true, maxBody: maxBodyBytes)
    else { throw SecurityError(ErrorCodes.httpInvalid) }
    return PairingReply(status: status, body: body, serverSpki: spki)
  }

  private static func request(
    _ method: String, _ path: String, _ endpoint: String, body: [UInt8]?, token: String?
  ) throws -> [UInt8] {
    let authority = try Endpoints.pairing(endpoint).authority
    var head = "\(method) \(path) HTTP/1.1\r\nHost: \(authority)\r\n"
    head += "Connection: close\r\nAccept-Encoding: identity\r\n"
    if let body {
      guard !body.isEmpty, body.count <= maxBodyBytes else {
        throw SecurityError(ErrorCodes.invalidArgument)
      }
      head += "Content-Type: application/json\r\nContent-Length: \(body.count)\r\n"
    }
    if let token { head += "\(tokenHeader): \(token)\r\n" }
    head += "\r\n"
    return Array(head.utf8) + (body ?? [])
  }

  private static func isToken(_ s: String) -> Bool {
    s.utf8.count == 43 && s.utf8.allSatisfy { c in
      (0x41...0x5a).contains(c) || (0x61...0x7a).contains(c) || (0x30...0x39).contains(c)
        || c == 0x2d || c == 0x5f
    }
  }

  private static func isUuidAnyCase(_ s: String) -> Bool {
    KeyAliases.isUuid(s.lowercased())
  }
}

/// One pinned TLS connection: handshake, optional request, read until the response is complete.
private final class TlsExchange {
  private static let maxResponseBytes = 32 * 1024
  private let endpoint: Endpoint
  private let server: PinnedServerIdentity
  private let request: [UInt8]?
  private let queue = DispatchQueue(label: "io.initl.agettalk.pairing")
  private var received: [UInt8] = []
  /// Last `.waiting` error before `.ready`; only touched on [queue].
  private var waitingError: NWError?

  init(endpoint: Endpoint, pin: SpkiPin, request: [UInt8]?) {
    self.endpoint = endpoint
    self.server = PinnedServerIdentity(pin: pin)
    self.request = request
  }

  /// Blocks until done. Returns the raw response (empty for handshake only) and the server SPKI.
  func run() throws -> (response: [UInt8], spki: [UInt8]) {
    guard let port = endpoint.nwPort else { throw SecurityError(ErrorCodes.invalidArgument) }
    let tls = try PinnedTls.tlsOptions(server: server, identity: nil, queue: queue)
    let connection = NWConnection(
      host: endpoint.nwHost, port: port, using: PinnedTls.parameters(tls: tls))
    let semaphore = DispatchSemaphore(value: 0)
    var outcome: Result<[UInt8], SecurityError> = .failure(SecurityError(ErrorCodes.internalError))
    let finish = Once<Result<[UInt8], SecurityError>> { result in
      outcome = result
      connection.stateUpdateHandler = nil
      connection.cancel()
      semaphore.signal()
    }
    connection.stateUpdateHandler = { [weak self] state in
      self?.onState(state, connection, finish)
    }
    connection.start(queue: queue)
    queue.asyncAfter(deadline: .now() + PinnedTls.connectTimeout) { [weak self] in
      // Still waiting for a usable path: report why, not just that time ran out.
      var code = ErrorCodes.netTimeout
      if let self, let error = self.waitingError {
        code = PinnedTls.classify(error, server: self.server)
      }
      finish(.failure(SecurityError(code)))
    }
    semaphore.wait()
    let response = try outcome.get()
    guard let spki = server.verifiedSpki else { throw SecurityError(ErrorCodes.internalError) }
    return (response, spki)
  }

  private func onState(
    _ state: NWConnection.State, _ connection: NWConnection,
    _ finish: Once<Result<[UInt8], SecurityError>>
  ) {
    switch state {
    case .ready:
      guard server.verifyEstablished(connection) else {
        finish(.failure(SecurityError(PinnedTls.classify(nil, server: server))))
        return
      }
      guard let request else {
        finish(.success([]))
        return
      }
      connection.send(
        content: Data(request),
        completion: .contentProcessed { [weak self] error in
          guard let self else { return }
          if let error {
            finish(.failure(SecurityError(PinnedTls.classify(error, server: self.server))))
          } else {
            self.receive(connection, finish)
          }
        })
    case .waiting(let error):
      // Not final: Network.framework retries the connection setup by itself (see
      // `PinnedTls.waitingCode`). Nothing of ours has been sent before `.ready`.
      if let code = PinnedTls.waitingCode(error, connection, server: server) {
        finish(.failure(SecurityError(code)))
      } else {
        waitingError = error
      }
    case .failed(let error):
      // No automatic retry: report the first failure.
      finish(.failure(SecurityError(PinnedTls.classify(error, server: server))))
    case .cancelled:
      finish(.failure(SecurityError(ErrorCodes.netFailure)))
    default:
      break
    }
  }

  private func receive(_ connection: NWConnection, _ finish: Once<Result<[UInt8], SecurityError>>) {
    connection.receive(minimumIncompleteLength: 1, maximumLength: 16 * 1024) {
      [weak self] data, _, isComplete, error in
      guard let self else { return }
      if let data { self.received += Array(data) }
      guard self.received.count <= Self.maxResponseBytes else {
        finish(.failure(SecurityError(ErrorCodes.httpInvalid)))
        return
      }
      let eof = isComplete || error != nil
      switch Http1.parse(self.received, eof: eof, maxBody: PairingClient.maxBodyBytes) {
      case .complete:
        finish(.success(self.received))
      case .invalid:
        finish(.failure(SecurityError(ErrorCodes.httpInvalid)))
      case .incomplete:
        if let error {
          finish(.failure(SecurityError(PinnedTls.classify(error, server: self.server))))
        } else {
          self.receive(connection, finish)
        }
      }
    }
  }
}

/// Just enough HTTP/1.1 response parsing for the pairing replies: status line, headers,
/// `Content-Length`, `chunked`, or body until EOF. Compressed bodies are refused.
enum Http1 {
  enum Parsed {
    case incomplete
    case invalid
    case complete(status: Int, body: [UInt8])
  }

  private static let maxHeaderBytes = 8 * 1024
  private static let crlf: [UInt8] = [13, 10]

  static func parse(_ b: [UInt8], eof: Bool, maxBody: Int) -> Parsed {
    guard let headerEnd = find(b, crlf + crlf, from: 0) else {
      return b.count > maxHeaderBytes || eof ? .invalid : .incomplete
    }
    guard headerEnd <= maxHeaderBytes,
      let head = String(bytes: b[0..<headerEnd], encoding: .isoLatin1),
      let parsed = parseHead(head)
    else { return .invalid }
    let status = parsed.status
    let headers = parsed.headers
    if let encoding = headers["content-encoding"], encoding.lowercased() != "identity" {
      return .invalid
    }
    let rest = Array(b[(headerEnd + 4)...])
    if let te = headers["transfer-encoding"] {
      guard te.lowercased() == "chunked", headers["content-length"] == nil else { return .invalid }
      return chunked(rest, eof: eof, status: status, maxBody: maxBody)
    }
    if let lengthText = headers["content-length"] {
      guard let length = Int(lengthText), length >= 0, length <= maxBody, rest.count <= length
      else { return .invalid }
      if rest.count == length { return .complete(status: status, body: rest) }
      return eof ? .invalid : .incomplete
    }
    guard rest.count <= maxBody else { return .invalid }
    return eof ? .complete(status: status, body: rest) : .incomplete
  }

  /// Status code and lowercase header names. Repeated headers are refused.
  private struct Head {
    let status: Int
    let headers: [String: String]
  }

  private static func parseHead(_ head: String) -> Head? {
    let lines = head.components(separatedBy: "\r\n")
    let statusLine = lines[0].split(separator: " ", maxSplits: 2, omittingEmptySubsequences: false)
    guard statusLine.count >= 2, statusLine[0] == "HTTP/1.1" || statusLine[0] == "HTTP/1.0",
      statusLine[1].utf8.count == 3, let status = Int(statusLine[1]), (200...599).contains(status)
    else { return nil }
    var headers: [String: String] = [:]
    for line in lines.dropFirst() {
      guard let colon = line.firstIndex(of: ":") else { return nil }
      let name = line[..<colon].lowercased()
      let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
      guard !name.isEmpty, headers[name] == nil else { return nil }
      headers[name] = value
    }
    return Head(status: status, headers: headers)
  }

  private static func chunked(_ b: [UInt8], eof: Bool, status: Int, maxBody: Int) -> Parsed {
    var body: [UInt8] = []
    var p = 0
    while true {
      guard let lineEnd = find(b, crlf, from: p) else { return eof ? .invalid : .incomplete }
      guard let sizeLine = String(bytes: b[p..<lineEnd], encoding: .isoLatin1),
        let sizeText = sizeLine.split(separator: ";").first,
        sizeText.utf8.count <= 8, let size = Int(sizeText, radix: 16), size >= 0
      else { return .invalid }
      p = lineEnd + 2
      if size == 0 {
        // Trailers are not expected; the body ends with an empty line.
        guard b.count >= p + 2 else { return eof ? .invalid : .incomplete }
        return Array(b[p..<(p + 2)]) == crlf ? .complete(status: status, body: body) : .invalid
      }
      guard body.count + size <= maxBody else { return .invalid }
      guard b.count >= p + size + 2 else { return eof ? .invalid : .incomplete }
      guard Array(b[(p + size)..<(p + size + 2)]) == crlf else { return .invalid }
      body += b[p..<(p + size)]
      p += size + 2
    }
  }

  private static func find(_ b: [UInt8], _ needle: [UInt8], from start: Int) -> Int? {
    guard b.count >= needle.count, start <= b.count - needle.count else { return nil }
    var i = start
    while i <= b.count - needle.count {
      if Array(b[i..<(i + needle.count)]) == needle { return i }
      i += 1
    }
    return nil
  }
}
