# AGETTALK

AGETTALK connects AI agent CLIs (and plain SSH / database sessions) running on your own PC to a
messenger-style mobile app. There is no central server, account or relay: the phone talks directly to the *Bridge*
daemon on your PC over TLS 1.3 with per-device mutual TLS. The project is **pre-release (v0.1.0, nothing published),
has had no independent security review, and has only been verified on Windows 11 with automated tests**. iOS has never
been built, no real-device or real SSH/DB server tests exist yet. Do not use it with real data. Dual-licensed
MIT OR Apache-2.0.

> **Status: pre-release.** No public release exists, and no independent security review has been done. Do not use real data or production
> servers. Please read [Platform status](#platform-status) below first.

## What AGETTALK is

A standalone tool that brings AI agent CLIs (including general-purpose CLIs), SSH terminals and database connections running on the user's PC into a mobile messenger-style screen.
**There is no central server, sign-up or message relay.** The mobile app connects directly to the Bridge on the PC and handles authentication with per-device certificates (mTLS) and hardware keys.
PTY output parsing and approval-request decisions are both done in the Bridge; the mobile app only
displays standard events.

## Components

| Component | Location | Technology | Description |
|---|---|---|---|
| Bridge daemon (`agettalk-bridge`) | `crates/bridge-*` | Rust, Tokio, Axum, rustls | The actual server. Pairing, mTLS, PTY rooms, SSH/DB rooms, encrypted storage |
| Admin CLI (`agettalk-admin`) | `crates/bridge-admin-cli` | Rust | Controls the Bridge through a local admin IPC (device registration and revocation, emergency block, etc.) |
| Admin GUI (`agettalk-desktop`) | `apps/desktop` | Rust, egui | Admin screen. Closing the GUI does not stop the Bridge, which keeps running (on Windows, closing the window hides it to a notification-area icon) |
| Mobile app | `apps/mobile` | Flutter, Kotlin, Swift | Android, iOS. Keystore / Secure Enclave keys |
| Vendored libraries | `third_party/` | Rust | External crates with security patches applied. [THIRD_PARTY.md](THIRD_PARTY.md) |

## Security model summary

Security takes priority over feature count and convenience. For details, see the [threat model](docs/security/THREAT_MODEL.md) and
[security requirements](docs/security/SECURITY_REQUIREMENTS.md).

- Binds to `127.0.0.1` by default. External access must be explicitly enabled on the PC.
- Uses TLS 1.3 only, and issues an mTLS certificate for each mobile device. Revoking a device takes effect immediately, even during a connection.
- Pairing proceeds with a QR code (address, server key pin, one-time token) and two-sided confirmation codes (SAS).
- Storage is encrypted with SQLCipher, and the key is kept in OS protection (currently Windows only).
- SSH/DB passwords are not stored. Important operations require device authentication such as biometrics.
- Invalid input is rejected (strict decoding, fail-closed). Secret values are not written to logs.
- Limitation: the isolation (sandbox) label is not used before it is verified ([ADR-0003](docs/adr/0003-isolation-labels.md)). No independent security review has
  been performed.

Please report vulnerabilities privately, not as public issues: [SECURITY.md](SECURITY.md).

## Features

- Run AI agent CLIs from the mobile messenger screen as independent sessions per chat room (a PTY per room, with an input queue)
- AI Talk group rooms: converse with multiple AI CLI agents in one room (routes only the `@handle`, `@all`, and `#project` prefix tokens, with a lane per agent). `all`, `owner`, `schedule`, `system`, and `bridge` are reserved handles and cannot be used as agent names. The folder an agent uses (root) is set only on the PC, and the CLI config folder (`ai_cli_config`) is rejected as a root
- MCP servers, inter-agent delegation, the scheduler, and always-on approval are implemented in code and automated tests (with a fake environment), but **the build gates (`bridge-rooms/src/features.rs`) are all off, so they do not work in this build**. Not verified with real CLIs or phones (`docs/security/SECURITY_REQUIREMENTS.md`)
- Approval request handling: the mobile app only sends the option IDs (optionId) created by the Bridge, and the server consumes each one once
- Event synchronization (ordered cursor, replay after reconnect)
- File transfer (chunks, SHA-256, overwrite approval, no automatic execution)
- SSH terminal rooms, DB connection rooms (MySQL, PostgreSQL, Oracle). Rule-based lookups that do not go through AI/LLM, and direct commands with `@c`
- DB connections are made directly or through an SSH tunnel
- Emergency block, device management, backup restore rollback detection and recovery commands
- Admin CLI and egui admin GUI

Features that are not implemented or not verified follow the status notation in [SPEC](docs/SPEC.md), the [development plan](docs/DEV_PLAN.md), and each design document.

## Platform status

"Verified" means only cases where the automated tests were actually run and passed. The basis is
[SECURITY_TEST_RESULTS](docs/security/SECURITY_TEST_RESULTS.md).

| Target | Status | Notes |
|---|---|---|
| Bridge, admin CLI (Windows 11 x64) | Verified (automated tests) | Starts only on Windows. No installer for a release build yet |
| Admin GUI (Windows) | Verified (32 automated tests) | Built with `-p agettalk-desktop` (no record of manual screen checks in the docs) |
| Bridge (Linux) | Verified (container automated tests) | Confirmation on real hardware is done by the owner, [LINUX-ko.md](docs/LINUX-ko.md) |
| Bridge and admin GUI (macOS) | **Not verified** | Never built or run on a Mac, [MACOS-ko.md](docs/MACOS-ko.md) |
| Mobile Dart code | Verified (`flutter analyze`, `flutter test`) | Run on a Windows PC |
| Android (JVM unit tests, Bridge integration tests) | Verified | Uses software keys |
| Android real device (hardware-key mTLS, biometric auth) | **Not verified** | No real-device testing |
| iOS | **Not verified** | Never built even once. Swift code was written without a compiler ([iOS notes](apps/mobile/ios/AGETTALK_IOS_NOTES.md)) |
| SSH/DB rooms (real servers) | **Not verified** | Not tested against real SSH, MySQL, PostgreSQL, or Oracle servers |
| Code signing, store distribution | None | All builds are unsigned development builds |

## Downloads

There is no public release yet. Once a release exists, download it from [GitHub Releases](https://github.com/Gm-Heo/agettalk/releases).
Each release includes `SHA256SUMS`; check the hash of the file you received. Unsigned builds show an OS warning.
To build from source, see [docs/BUILDING.md](docs/BUILDING.md). The OS-specific scripts that create installers
(`installers/*/build.*`, `scripts/build-all.*`) are in the [build scripts](docs/BUILDING.md#build-scripts-installers-per-os) section.

The official website is managed separately from this repository, and downloads point to this repository's GitHub Releases.

## Quick start (development build)

Development builds are not for real data. Detailed setup (including test environment variables) is in [docs/INSTALL.md](docs/INSTALL.md) and
[docs/BUILDING.md](docs/BUILDING.md).

```sh
git clone https://github.com/Gm-Heo/agettalk.git
cd agettalk

# Bridge and admin CLI (Rust stable 1.89+; on Windows, MSVC Build Tools)
cargo build --workspace

# Mobile
cd apps/mobile && flutter pub get && flutter test
```

`cargo test --workspace` requires a test folder environment variable ([docs/INSTALL.md](docs/INSTALL.md)). Before reading the recovery procedure and data
folder rules, do not run `agettalk-bridge` at the real data location.

## Documentation

The full index is in [docs/README.md](docs/README.md). Frequently visited documents:

- [Feature spec](docs/SPEC.md), [protocol](docs/PROTOCOL.md), [network setup](docs/NETWORK.md), [recovery](docs/RECOVERY.md)
- [Threat model](docs/security/THREAT_MODEL.md), [security requirements](docs/security/SECURITY_REQUIREMENTS.md)
- [ADR (architecture decision records)](docs/adr/), [design documents](docs/design/)
- [Build](docs/BUILDING.md), [release procedure](docs/RELEASING.md), [changelog](CHANGELOG.md)

## License

Choose [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) and use it under whichever you prefer (`MIT OR Apache-2.0`).
Vendored crates under `third_party/` follow their original licenses: [THIRD_PARTY.md](THIRD_PARTY.md).

Contributions are provided under the same two licenses unless stated otherwise.

**Trademark:** The license applies only to the code. The "agettalk" name, logo and icons are not included in the license.
When distributing a fork, use a different name and different icons. For details, see [TRADEMARKS.md](TRADEMARKS.md).

## Contributing

Please read [CONTRIBUTING.md](CONTRIBUTING.md). The security rules (no logging of secret values, strict decoding, fail-closed, and new dependencies
discussed first) apply to every change. Vulnerability reports follow [SECURITY.md](SECURITY.md).
