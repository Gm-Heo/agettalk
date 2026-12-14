# Document index

Index of the design, protocol, security and operations documents. Start
with `SPEC.md`, then `security/THREAT_MODEL.md` and `PROTOCOL.md`. Documents marked "design" in their header describe intent;
check the status line at the top of each file, and `security/SECURITY_TEST_RESULTS.md` for what was actually verified.

Check the status label at the top of each document first (design draft, implemented, not verified, etc.). A design document is not an implementation result.
The scope that was actually tested is determined by [security/SECURITY_TEST_RESULTS.md](security/SECURITY_TEST_RESULTS.md).

## Getting started

| Document | Contents |
|---|---|
| [../README.md](../README.md) | Project introduction, status table, quick start |
| [INSTALL.md](INSTALL.md) | Development build, test environment variables, data folder rules |
| [BUILDING.md](BUILDING.md) | Step-by-step builds for Windows, Android, iOS, and the homepage |
| [NETWORK.md](NETWORK.md) | Direct connection, ports, external access setup |
| [RECOVERY.md](RECOVERY.md) | Lost device, emergency block, key/storage recovery |

## Specifications and plans

| Document | Contents |
|---|---|
| [SPEC.md](SPEC.md) | Summary of functional specification and security conditions, out of scope |
| [PROTOCOL.md](PROTOCOL.md) | The single contract between Bridge and mobile (protocol v1 draft). When changing it, update both sides together |
| [DEV_PLAN.md](DEV_PLAN.md) | Staged development plan and security gates (G0-G5) |

## Security

| Document | Contents |
|---|---|
| [security/THREAT_MODEL.md](security/THREAT_MODEL.md) | Assets, entry points, attackers, defenses, out of scope |
| [security/SECURITY_REQUIREMENTS.md](security/SECURITY_REQUIREMENTS.md) | Requirements, implementation locations, test ID mapping |
| [security/SECURITY_TEST_RESULTS.md](security/SECURITY_TEST_RESULTS.md) | Tests actually run and their results, unverified items |
| [../SECURITY.md](../SECURITY.md) | How to privately report a vulnerability |

## Architecture decision records (ADR)

| Document | Contents |
|---|---|
| [adr/0001-rust-native-bridge.md](adr/0001-rust-native-bridge.md) | Adopted Rust Bridge; Node/Electron dropped |
| [adr/0002-tls-pairing-listener.md](adr/0002-tls-pairing-listener.md) | TLS policy and a pairing listener separated from it |
| [adr/0003-isolation-labels.md](adr/0003-isolation-labels.md) | Conditions for using isolation labels |
| [adr/0004-db-encryption-and-keys.md](adr/0004-db-encryption-and-keys.md) | Storage encryption (SQLCipher) and key storage |
| [adr/0005-mobile-hardware-key-mtls.md](adr/0005-mobile-hardware-key-mtls.md) | Mobile hardware key and mTLS |
| [adr/0006-sas-commitment.md](adr/0006-sas-commitment.md) | Pairing confirmation code (SAS) commitment |

## Design documents (`design/`)

| Document | Contents |
|---|---|
| [design/admin-ipc-and-gui.md](design/admin-ipc-and-gui.md) | Original design text for admin IPC and the egui admin screen |
| [design/admin-gui.md](design/admin-gui.md) | PC admin GUI (`agettalk-desktop`) design |
| [design/storage-rollback-and-acl.md](design/storage-rollback-and-acl.md) | Backup restore rollback detection and data folder permissions |
| [design/ssh-db-rooms-and-mobile.md](design/ssh-db-rooms-and-mobile.md) | SSH, DB rooms, and mobile integration |
| [design/ai-talk-group.md](design/ai-talk-group.md) | AI group room design (lanes, routing, order, limits) |
| [design/ai-talk-orchestration.md](design/ai-talk-orchestration.md) | Design for MCP, delegation, CLI auto-registration, and scheduler (not implemented, disabled by default) |
| [design/mobile-approval-key-channel.md](design/mobile-approval-key-channel.md) | Mobile approval key MethodChannel contract |
| `design/shutdown-endings.json` | Shutdown reason text data |

## Releases

| Document | Contents |
|---|---|
| [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md) | Blocking conditions before publication and per-platform checks |
| [RELEASING.md](RELEASING.md) | GitHub Releases procedure, asset names, checksums, signing |
| [../CHANGELOG.md](../CHANGELOG.md) | Change history |

## Documents in other locations

| Document | Contents |
|---|---|
| [../CONTRIBUTING.md](../CONTRIBUTING.md) | Contribution method and security rules |
| [../THIRD_PARTY.md](../THIRD_PARTY.md) | Vendored external crates and licenses |
| [../apps/mobile/ios/AGETTALK_IOS_NOTES.md](../apps/mobile/ios/AGETTALK_IOS_NOTES.md) | iOS native security code and Mac verification procedure |
