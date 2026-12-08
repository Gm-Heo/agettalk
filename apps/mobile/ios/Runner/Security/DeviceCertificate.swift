// 미검증 (Mac 빌드 필요) — written on Windows without a Swift compiler.
import Foundation
import Security

/// The few X.509 fields the device certificate checks need. iOS has no public API for SAN, EKU,
/// key usage or validity (`SecCertificateCopyValues` is macOS only), so they are read here.
struct X509 {
  let tbs: [UInt8]
  let tbsSignatureAlgorithm: [UInt8]
  let signatureAlgorithm: [UInt8]
  let signature: [UInt8]
  let issuer: [UInt8]
  let subject: [UInt8]
  let notBefore: Date
  let notAfter: Date
  let spki: [UInt8]
  /// extnID DER contents (hex) → extnValue contents. Duplicates are rejected.
  let extensions: [String: [UInt8]]

  /// Exactly one DER certificate with no trailing bytes. Throws [Der.Malformed].
  static func parse(_ d: [UInt8]) throws -> X509 {
    let cert = try Der.read(d, 0, d.count)
    guard cert.tag == Der.sequence, cert.end == d.count else { throw Der.Malformed() }
    let top = try Der.children(d, of: cert)
    guard top.count == 3, top[0].tag == Der.sequence, top[1].tag == Der.sequence,
      top[2].tag == Der.bitString
    else { throw Der.Malformed() }
    let sigBits = top[2].value(in: d)
    guard sigBits.count > 1, sigBits[0] == 0 else { throw Der.Malformed() }

    var fields = try Der.children(d, of: top[0])
    if fields.first?.tag == Der.context0 { fields.removeFirst() }
    // serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    let expected: [UInt8] = [
      Der.integer, Der.sequence, Der.sequence, Der.sequence, Der.sequence, Der.sequence,
    ]
    guard fields.count >= expected.count else { throw Der.Malformed() }
    for (i, tag) in expected.enumerated() where fields[i].tag != tag {
      throw Der.Malformed()
    }
    let validity = try Der.children(d, of: fields[3])
    guard validity.count == 2 else { throw Der.Malformed() }
    var extensions: [String: [UInt8]] = [:]
    for field in fields.dropFirst(expected.count) where field.tag == Der.context3 {
      extensions = try parseExtensions(d, field)
    }
    return X509(
      tbs: top[0].raw(in: d),
      tbsSignatureAlgorithm: fields[1].raw(in: d),
      signatureAlgorithm: top[1].raw(in: d),
      signature: Array(sigBits.dropFirst()),
      issuer: fields[2].raw(in: d),
      subject: fields[4].raw(in: d),
      notBefore: try time(d, validity[0]),
      notAfter: try time(d, validity[1]),
      spki: fields[5].raw(in: d),
      extensions: extensions
    )
  }

  private static func parseExtensions(_ d: [UInt8], _ wrapper: Der.Tlv) throws -> [String: [UInt8]] {
    let inner = try Der.children(d, of: wrapper)
    guard inner.count == 1, inner[0].tag == Der.sequence else { throw Der.Malformed() }
    var out: [String: [UInt8]] = [:]
    for ext in try Der.children(d, of: inner[0]) {
      guard ext.tag == Der.sequence else { throw Der.Malformed() }
      let parts = try Der.children(d, of: ext)
      guard parts.count == 2 || parts.count == 3, parts[0].tag == Der.oid,
        let value = parts.last, value.tag == Der.octetString
      else { throw Der.Malformed() }
      if parts.count == 3, parts[1].tag != Der.boolean { throw Der.Malformed() }
      let key = hex(parts[0].value(in: d))
      guard out[key] == nil else { throw Der.Malformed() }
      out[key] = value.value(in: d)
    }
    return out
  }

  /// UTCTime `YYMMDDHHMMSSZ` or GeneralizedTime `YYYYMMDDHHMMSSZ` (RFC 5280 forms only).
  private static func time(_ d: [UInt8], _ t: Der.Tlv) throws -> Date {
    let s = t.value(in: d)
    let yearDigits: Int
    if t.tag == Der.utcTime, s.count == 13 {
      yearDigits = 2
    } else if t.tag == Der.generalizedTime, s.count == 15 {
      yearDigits = 4
    } else {
      throw Der.Malformed()
    }
    guard s.last == 0x5a else { throw Der.Malformed() }  // 'Z'
    var p = 0
    func next(_ n: Int) throws -> Int {
      var v = 0
      for _ in 0..<n {
        let c = s[p]
        guard c >= 0x30, c <= 0x39 else { throw Der.Malformed() }
        v = v * 10 + Int(c - 0x30)
        p += 1
      }
      return v
    }
    var year = try next(yearDigits)
    if yearDigits == 2 { year += year < 50 ? 2000 : 1900 }
    var c = DateComponents()
    c.year = year
    c.month = try next(2)
    c.day = try next(2)
    c.hour = try next(2)
    c.minute = try next(2)
    c.second = try next(2)
    guard let month = c.month, (1...12).contains(month), let day = c.day, (1...31).contains(day),
      let hour = c.hour, hour <= 23, let minute = c.minute, minute <= 59,
      let second = c.second, second <= 59
    else { throw Der.Malformed() }
    var calendar = Calendar(identifier: .gregorian)
    guard let utc = TimeZone(identifier: "UTC") else { throw Der.Malformed() }
    calendar.timeZone = utc
    guard let date = calendar.date(from: c) else { throw Der.Malformed() }
    return date
  }

  static func hex(_ b: [UInt8]) -> String {
    b.map { String(format: "%02x", $0) }.joined()
  }
}

/// Checks on the certificate the bridge issued for this device (PROTOCOL.md §1.2). Same rules as
/// Kotlin `DeviceCertificate`.
enum DeviceCertificate {
  private static let oidSubjectAltName = "551d11"
  private static let oidExtendedKeyUsage = "551d25"
  private static let oidBasicConstraints = "551d13"
  private static let oidKeyUsage = "551d0f"
  private static let oidCommonName: [UInt8] = [0x55, 0x04, 0x03]
  private static let oidClientAuth: [UInt8] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]
  /// AlgorithmIdentifier { ecdsa-with-SHA256 } with absent parameters.
  private static let ecdsaWithSha256: [UInt8] = [
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
  ]
  private static let day: TimeInterval = 24 * 60 * 60

  /// Full check at issuance: the key is ours, the identity and usage match §1.2, and the Device
  /// CA that came with it really signed it. The pinned connection is what makes that CA
  /// trustworthy; this check catches a mismatched pair, it does not add trust.
  static func verifyIssued(
    certificateDer: [UInt8], caDer: [UInt8], keySpki: [UInt8], deviceId: String, now: Date
  ) throws {
    let cert = try parse(certificateDer)
    try requireUsable(cert, keySpki: keySpki, now: now)
    let ca = try parse(caDer)
    let d = cert.extensions
    let uri = "urn:agettalk:device:\(deviceId)"
    let identityOk: Bool = (try? subjectIsOnlyCommonName(cert.subject, deviceId)) == true
    let sanOk: Bool = (try? sanIsOnlyUri(d[oidSubjectAltName], uri)) == true
    let ekuOk: Bool = (try? ekuIsOnlyClientAuth(d[oidExtendedKeyUsage])) == true
    let leafOk: Bool = (try? isCa(d[oidBasicConstraints])) == false
    let usageOk: Bool = (try? hasDigitalSignature(d[oidKeyUsage])) == true
    let caOk: Bool = (try? isCa(ca.extensions[oidBasicConstraints])) == true
    let issuerOk: Bool = cert.issuer == ca.subject
    let algOk: Bool = cert.signatureAlgorithm == ecdsaWithSha256
      && cert.tbsSignatureAlgorithm == ecdsaWithSha256
    guard identityOk, sanOk, ekuOk, leafOk, usageOk, caOk, issuerOk, algOk,
      signedBy(caDer, cert)
    else { throw SecurityError(ErrorCodes.certInvalid) }
  }

  /// Check before each connection: same key, inside the validity period.
  static func requireUsable(_ cert: X509, keySpki: [UInt8], now: Date) throws {
    guard Bytes.constantTimeEquals(cert.spki, keySpki) else {
      throw SecurityError(ErrorCodes.certKeyMismatch)
    }
    guard now < cert.notAfter else { throw SecurityError(ErrorCodes.certExpired) }
    // The bridge backdates by only 5 minutes, so allow for a phone clock that runs behind.
    guard cert.notBefore.timeIntervalSince(now) <= day else {
      throw SecurityError(ErrorCodes.certInvalid)
    }
  }

  /// Our parser and the system's must both accept it.
  static func parse(_ der: [UInt8]) throws -> X509 {
    guard SecCertificateCreateWithData(nil, Data(der) as CFData) != nil,
      let cert = try? X509.parse(der)
    else { throw SecurityError(ErrorCodes.certInvalid) }
    return cert
  }

  /// Whether the CA certificate [caDer] signed [cert] (renewal: the stored certificate must be
  /// from the same Device CA as the new one).
  static func isSigned(_ cert: X509, byCa caDer: [UInt8]) -> Bool {
    signedBy(caDer, cert)
  }

  private static func signedBy(_ caDer: [UInt8], _ cert: X509) -> Bool {
    guard let ca = SecCertificateCreateWithData(nil, Data(caDer) as CFData),
      let key = SecCertificateCopyKey(ca)
    else { return false }
    return SecKeyVerifySignature(
      key, .ecdsaSignatureMessageX962SHA256, Data(cert.tbs) as CFData,
      Data(cert.signature) as CFData, nil)
  }

  /// `Name` with exactly one RDN holding exactly one `CN` attribute equal to [value].
  private static func subjectIsOnlyCommonName(_ name: [UInt8], _ value: String) throws -> Bool {
    let seq = try Der.read(name, 0, name.count)
    let rdns = try Der.children(name, of: seq)
    guard rdns.count == 1, rdns[0].tag == Der.set else { return false }
    let atvs = try Der.children(name, of: rdns[0])
    guard atvs.count == 1, atvs[0].tag == Der.sequence else { return false }
    let parts = try Der.children(name, of: atvs[0])
    guard parts.count == 2, parts[0].tag == Der.oid, parts[0].value(in: name) == oidCommonName,
      parts[1].tag == Der.utf8String || parts[1].tag == Der.printableString
    else { return false }
    return parts[1].value(in: name) == Array(value.utf8)
  }

  private static func sanIsOnlyUri(_ ext: [UInt8]?, _ uri: String) throws -> Bool {
    guard let ext else { return false }
    let names = try Der.children(ext, of: try Der.read(ext, 0, ext.count))
    // [6] IMPLICIT IA5String uniformResourceIdentifier
    return names.count == 1 && names[0].tag == 0x86 && names[0].value(in: ext) == Array(uri.utf8)
  }

  private static func ekuIsOnlyClientAuth(_ ext: [UInt8]?) throws -> Bool {
    guard let ext else { return false }
    let oids = try Der.children(ext, of: try Der.read(ext, 0, ext.count))
    return oids.count == 1 && oids[0].tag == Der.oid && oids[0].value(in: ext) == oidClientAuth
  }

  /// Absent basicConstraints means "not a CA".
  private static func isCa(_ ext: [UInt8]?) throws -> Bool {
    guard let ext else { return false }
    let seq = try Der.read(ext, 0, ext.count)
    guard seq.tag == Der.sequence else { throw Der.Malformed() }
    let parts = try Der.children(ext, of: seq)
    guard let first = parts.first, first.tag == Der.boolean else { return false }
    return first.value(in: ext) == [0xff]
  }

  private static func hasDigitalSignature(_ ext: [UInt8]?) throws -> Bool {
    guard let ext else { return false }
    let bits = try Der.read(ext, 0, ext.count)
    let v = bits.value(in: ext)
    return bits.tag == Der.bitString && v.count >= 2 && v[1] & 0x80 != 0
  }
}
