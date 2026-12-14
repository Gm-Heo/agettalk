# AGETTALK development plan

Based on `AGETTALK_CLAUDE_CODE_REQUEST.md` v2.0. The security gates (G0–G5) take precedence over the phases. Features that have not passed a gate are not exposed externally.

| Phase | Work | Dependency | Completion criteria (gate) |
|---|---|---|---|
| 0 Technical verification | Windows ConPTY / macOS·Linux PTY handling, vt100 conversion, Korean/UTF-8 split handling, Rust TLS 1.3 mTLS server, Flutter mTLS + hardware key PoC, direct connection over the external network | — | **G0**: loopback only. Record each PoC's success/failure and constraints in an ADR |
| 1 Secure connection | Daemon, server/CA key separation, QR pairing (separate listener), device registration and revocation, mTLS, blocking active connections, WS protocol, Admin IPC, egui GUI (pairing approval, device management, emergency block) | Phase 0 TLS | **G1**: SEC-AUTH-*, SEC-PAIR-*, SEC-REVOKE-* pass |
| 2 CLI messenger | Run profile + PC-approved digest, room creation state machine, PTY session, Universal Parser, streaming, storage (SQLCipher), reconnect sync | G1 | **G2**: SEC-AUTHZ-*, SEC-PROF-*, SEC-PROC-* pass |
| 3 Approval | Approval/Interaction engine, verified/detected distinction, single-use consumption, device-key challenge signing | Phase 2 | **G3**: SEC-APPR-*, SEC-REPLAY-*, SEC-CONV-* pass |
| 4 Permissions and PC control | Real isolation evaluation (AppContainer/sandbox/container), file transfer, PC status, audit log, emergency block | G3 | **G4**: SEC-DOS-*, SEC-FILE-*, SEC-EMERG-* pass; external bind is allowed only after the real external network test passes |
| 5 Commercialization | MSI/EXE, DMG/PKG, deb/rpm+systemd, code signing, signed updates, homepage distribution, cargo-audit/deny, independent security review | G4 | **G5**: all items in `RELEASE_CHECKLIST.md` |

## Current progress

Progress is recorded in `docs/security/SECURITY_TEST_RESULTS.md` and in the stage reports (implemented / actually verified / not verified / blocked / known limitations).

## External-impact work (requires explicit owner approval)

Opening public ports, public distribution, code-signing certificates and store accounts, generating the update signing key, and confirming ownership of the package identifier `io.initl.agettalk` — this plan is not approval for any of this work.
