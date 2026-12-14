# AGETTALK Functional Specification (implementation baseline)

**AGETTALK — One messenger. Any agent.** An independent platform that directly connects AI agents / general-purpose CLIs on the user's PC with a mobile messenger. No central server, accounts, or message relay.

Original requirements: `AGETTALK_CLAUDE_CODE_REQUEST.md`. Protocol: `PROTOCOL.md`. Security: `security/`.

## Components

| Component | Location | Technology |
|---|---|---|
| Bridge Daemon (the actual server) | `crates/bridge-*` | Rust, Tokio, Axum, rustls (TLS 1.3, mTLS), portable-pty, vt100 |
| Desktop GUI (admin screen) | `apps/desktop` | Rust + egui, controls the Daemon via Admin IPC (closing the GUI ≠ stopping the Daemon) |
| Mobile | `apps/mobile` | Flutter, `io.initl.agettalk` |

## Summary of core features and security conditions

1. **Pairing**: start on the PC → QR (address, SPKI pin, one-time token) → mobile verifies pin → CSR → SAS confirmation on both sides → PC approval → device certificate issued. (PROTOCOL §2)
2. **Authentication**: mTLS required; registration, revocation, and expiry are re-checked even during a connection. On revocation, active connections are terminated.
3. **Chat room = independent CLI session**: created only from execution profiles approved on the PC. executable+args are separated; shell profiles are high-risk. Each room has its own PTY, parser, and input queue; concurrent writes are serialized by a control lease. Input is locked when the CLI exits.
4. **Conversion**: PTY → vt100 state → cleaned text/snapshot → `message.output`. The mobile app has no parser.
5. **Approval**: distinguishes verified (Bridge control layer) from detected (PTY detection). The mobile app sends only optionId; the server consumes it once and then decides the input bytes. On `delivery_unknown`, there is no retransmission.
6. **Sync**: per-bridge sequence cursor, live after replay.
7. **Files**: mTLS HTTPS, chunk + SHA-256 + staging + atomic commit, overwrite requires approval, no automatic execution or decompression.
8. **Emergency block**: can only be set and released locally.
9. **Update**: Ed25519-signed manifest, downgrade blocked.
10. **Storage**: the Bridge SQLite is the source of record (SQLCipher target); raw terminal logs are not stored by default.

## Explicit non-functional requirements / out of scope
Central sign-up/login/JWT server, external messengers such as Telegram, telemetry/ads/analytics SDKs, APNs/FCM relay (MVP), UPnP, automatic relay.

## Isolation labels
See ADR-0003 — do not use the "Restricted/Workspace" label before actual isolation has been verified.
