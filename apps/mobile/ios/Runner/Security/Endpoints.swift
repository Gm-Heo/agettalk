// 미검증 (Mac 빌드 필요) — written on Windows without a Swift compiler.
import Foundation
import Network

/// A parsed endpoint. [host] has no IPv6 brackets.
struct Endpoint {
  let host: String
  let port: UInt16
  /// `/` or a simple absolute path.
  let path: String

  var nwHost: NWEndpoint.Host { NWEndpoint.Host(host) }

  var nwPort: NWEndpoint.Port? { NWEndpoint.Port(rawValue: port) }

  /// `host:port` as written in a `Host` header or URL authority.
  var authority: String {
    let h = host.contains(":") ? "[\(host)]" : host
    return "\(h):\(port)"
  }
}

/// Strict endpoint parsing, same rules as Kotlin `Endpoints`: TLS schemes only, explicit port,
/// no userinfo/query/fragment.
enum Endpoints {
  private static let maxLength = 512

  /// `https://host:port` without a path.
  static func pairing(_ text: String) throws -> Endpoint {
    try parse(text, scheme: "https", allowPath: false)
  }

  /// `wss://host:port[/path]`.
  static func service(_ text: String) throws -> Endpoint {
    try parse(text, scheme: "wss", allowPath: true)
  }

  private static func parse(_ text: String, scheme: String, allowPath: Bool) throws -> Endpoint {
    let invalid = SecurityError(ErrorCodes.invalidArgument)
    guard text.utf8.count <= maxLength, text.utf8.allSatisfy({ (0x21...0x7e).contains($0) }),
      let c = URLComponents(string: text), c.scheme == scheme,
      c.user == nil, c.password == nil, c.query == nil, c.fragment == nil,
      let port = c.port, (1...65535).contains(port),
      var host = c.percentEncodedHost
    else { throw invalid }
    if host.hasPrefix("["), host.hasSuffix("]") {
      host = String(host.dropFirst().dropLast())
    }
    guard !host.isEmpty, !host.contains("%"), !host.contains("[") else { throw invalid }
    let path = c.percentEncodedPath
    guard path.isEmpty || path == "/" || (allowPath && isSimplePath(path)) else { throw invalid }
    return Endpoint(host: host, port: UInt16(port), path: path.isEmpty ? "/" : path)
  }

  /// `(/[A-Za-z0-9._~-]+)+/?` without `.` or `..` segments.
  private static func isSimplePath(_ path: String) -> Bool {
    guard path.hasPrefix("/") else { return false }
    var segments = path.split(separator: "/", omittingEmptySubsequences: false).dropFirst()
    if segments.count > 1, segments.last == "" { segments = segments.dropLast() }
    guard !segments.isEmpty else { return false }
    return segments.allSatisfy { s in
      !s.isEmpty && s != "." && s != ".."
        && s.utf8.allSatisfy { c in
          (0x41...0x5a).contains(c) || (0x61...0x7a).contains(c) || (0x30...0x39).contains(c)
            || c == 0x2e || c == 0x5f || c == 0x7e || c == 0x2d
        }
    }
  }
}
