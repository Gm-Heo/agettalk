// 미검증 (Mac 빌드 필요) — written on Windows without a Swift compiler.
import Foundation
import Security

/// Ties keys to stored credentials. Same rules as Kotlin `CredentialManager`:
///
/// - **Candidate** key: no record refers to it. **Active** key: the one the bridge's record names.
/// - Pairing always uses a new candidate. [commit] checks everything and replaces the record,
///   and only then deletes the old key. Any earlier failure leaves the old key and record working.
/// - [discard] refuses active keys. Leftover candidates are deleted when the next pairing with
///   that bridge starts.
/// - A different pin for a known bridge is refused; the user must [remove] first, so a swapped
///   QR code cannot replace a trusted bridge.
///
/// All calls share one process-wide lock (every Flutter engine has its own channel instance).
enum CredentialManager {
  private static let lock = NSLock()

  private static func locked<T>(_ block: () throws -> T) rethrows -> T {
    lock.lock()
    defer { lock.unlock() }
    return try block()
  }

  /// Returns the key's SPKI, creating a candidate if needed. A damaged record blocks creation.
  static func ensureKey(alias: String) throws -> [UInt8] {
    try locked {
      let bridgeId = try bridgeIdOf(alias)
      if let spki = try DeviceKeys.spki(alias: alias) { return spki }
      let active = try CredentialStore.read(bridgeId)?.keyAlias
      // Never recreate a lost active key under its old name: its certificate would not match.
      if active == alias { throw SecurityError(ErrorCodes.keyMissing) }
      let prefix = KeyAliases.devicePrefix(for: bridgeId)
      for tag in try SecureEnclaveKeys.tags(withPrefix: prefix) where tag != active {
        try SecureEnclaveKeys.delete(tag: tag)
      }
      try CredentialStore.deleteCertificates { $0.hasPrefix(prefix) && $0 != active }
      do {
        try DeviceKeys.generate(alias: alias)
        guard let spki = try DeviceKeys.spki(alias: alias) else {
          throw SecurityError(ErrorCodes.keyMissing)
        }
        return spki
      } catch {
        try? SecureEnclaveKeys.delete(tag: alias)
        throw error
      }
    }
  }

  static func createCsr(alias: String) throws -> [UInt8] {
    try locked {
      _ = try bridgeIdOf(alias)
      let spki = try requireKey(alias)
      return try Pkcs10.create(spki: spki) { try DeviceKeys.signSha256(alias: alias, $0) }
    }
  }

  /// Deletes an unused candidate. Does nothing to an active key.
  static func discard(alias: String) throws {
    try locked {
      if try CredentialStore.read(try bridgeIdOf(alias))?.keyAlias != alias {
        try SecureEnclaveKeys.delete(tag: alias)
        try CredentialStore.deleteCertificates { $0 == alias }
      }
    }
  }

  // swiftlint:disable:next function_parameter_count
  static func commit(
    bridgeId: String, alias: String, pin: SpkiPin, deviceId: String, serviceEndpoint: String,
    certificateDer: [UInt8], caCertDer: [UInt8], displayName: String? = nil
  ) throws {
    try locked {
      guard try bridgeIdOf(alias) == bridgeId, KeyAliases.isUuid(deviceId) else {
        throw SecurityError(ErrorCodes.invalidArgument)
      }
      if let displayName, !CredentialStore.isValidName(displayName) {
        throw SecurityError(ErrorCodes.invalidArgument)
      }
      _ = try Endpoints.service(serviceEndpoint)
      let previous = try CredentialStore.read(bridgeId)
      if let previous, !previous.pin.sameAs(pin) {
        throw SecurityError(ErrorCodes.credentialPinConflict)
      }
      if previous?.keyAlias == alias { throw SecurityError(ErrorCodes.invalidArgument) }
      let spki = try requireKey(alias)
      try DeviceCertificate.verifyIssued(
        certificateDer: certificateDer, caDer: caCertDer, keySpki: spki, deviceId: deviceId,
        now: Date())
      try CredentialStore.addCertificate(certificateDer, label: alias)
      guard (try? CredentialStore.identity(certificateDer: certificateDer, keySpki: spki)) != nil
      else {
        try? CredentialStore.deleteCertificates { $0 == alias }
        throw SecurityError(ErrorCodes.keyFailure)
      }
      do {
        try CredentialStore.write(
          BridgeCredential(
            bridgeId: bridgeId, pin: pin, keyAlias: alias, deviceId: deviceId,
            serviceEndpoint: serviceEndpoint, certificateDer: certificateDer,
            // No name keeps the earlier record's name (same as Kotlin).
            displayName: displayName ?? previous?.displayName))
      } catch {
        try? CredentialStore.deleteCertificates { $0 == alias }
        throw error
      }
      // Already committed: a failed cleanup must not be reported as a failed pairing. A leftover
      // old key is an unused candidate and is removed when the next pairing starts.
      if let old = previous?.keyAlias {
        try? SecureEnclaveKeys.delete(tag: old)
        try? CredentialStore.deleteCertificates { $0 == old }
      }
    }
  }

  static func get(bridgeId: String) throws -> BridgeCredential? {
    try locked { try CredentialStore.read(bridgeId) }
  }

  /// Every readable record (damaged ones are left out; `credential.get` reports them), sorted by
  /// bridge id, at most [CredentialStore.maxListed]. `credential.list` returns only the ids.
  static func list() throws -> [BridgeCredential] {
    try locked { try CredentialStore.list() }
  }

  /// Keys go first: if this is interrupted, no usable key is left. Works on damaged records.
  static func remove(bridgeId: String) throws {
    try locked {
      guard KeyAliases.isUuid(bridgeId) else { throw SecurityError(ErrorCodes.invalidArgument) }
      let prefix = KeyAliases.devicePrefix(for: bridgeId)
      for tag in try SecureEnclaveKeys.tags(withPrefix: prefix) {
        try SecureEnclaveKeys.delete(tag: tag)
      }
      try CredentialStore.deleteCertificates { $0.hasPrefix(prefix) }
      try CredentialStore.delete(bridgeId)
    }
  }

  /// Client identity for a connection. The alias must be active and bound to this [pin].
  static func identityFor(alias: String, pin: SpkiPin) throws -> SecIdentity {
    try locked {
      let bridgeId = try bridgeIdOf(alias)
      guard let record = try CredentialStore.read(bridgeId), record.keyAlias == alias else {
        throw SecurityError(ErrorCodes.credentialMissing)
      }
      guard record.pin.sameAs(pin) else { throw SecurityError(ErrorCodes.credentialPinConflict) }
      let spki = try requireKey(alias)
      let cert = try DeviceCertificate.parse(record.certificateDer)
      try DeviceCertificate.requireUsable(cert, keySpki: spki, now: Date())
      guard let identity = try CredentialStore.identity(
        certificateDer: record.certificateDer, keySpki: spki)
      else { throw SecurityError(ErrorCodes.keyMissing) }
      return identity
    }
  }

  private static func requireKey(_ alias: String) throws -> [UInt8] {
    guard let spki = try DeviceKeys.spki(alias: alias) else {
      throw SecurityError(ErrorCodes.keyMissing)
    }
    return spki
  }

  private static func bridgeIdOf(_ alias: String) throws -> String {
    guard let id = KeyAliases.bridgeId(ofDeviceAlias: alias) else {
      throw SecurityError(ErrorCodes.invalidArgument)
    }
    return id
  }
}
