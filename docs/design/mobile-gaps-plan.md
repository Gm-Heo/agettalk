# Remaining feature implementation plan (2026-12-03, design only, before implementation)

Most of the features still missing on mobile also require Bridge work. They are split and built in the order below.
Gates: G2 after S1–S5, G3 after S6–S7, G4 after S8–S9. Opening the router port is not done before G4 and the real external-network test.

| Piece | Content | Size | Owner |
|---|---|---|---|
| S0 | PROTOCOL §11 and Rust·Dart types: `message.output`, `room.state`, `session.ended`, `input.key`, `room.resize`, `interaction.detected`, `sync.snapshot` | S | implementer |
| S1 | AI run profiles created only on the PC (absolute path, argv, cwd, env allow list, mode). The digest includes the executable's SHA-256. Storage schema V4, management IPC·GUI | M | senior-coder |
| S2 | AI room, PTY session, input and lease. `bridge-pty` connection, Job Object, output merging·limits, digest re-check right before execution | L | senior-coder |
| S3 | Universal Parser (`bridge-pty/converter.rs`): streaming·screen mode distinction, shows when completion is uncertain | M | implementer |
| S4 | History, event log, replay·sync, retention period·deletion. Only converted output is stored | L | senior-coder |
| S5 | Mobile AI chat UI, reconnect·sync state, local cache | L | implementer + senior-coder |
| S6 | Signed `control.*` (new domain `agettalk-ctl-v2`, field length prefix) | M | senior-coder |
| S7 | Actual PTY delivery of detected input requests (always `detected`) and `approval.response`. Afterwards, optionally a Claude adapter (`verified`) | M+M | senior-coder |
| S8 | File upload·download: chunks, SHA-256, quota, atomic commit, overwrite signed under S6. Block junction/symlink | L | senior-coder |
| S9 | PC status, process·session management (termination signed under S6). Screen capture last | M | implementer + senior-coder |
| S10 | Device certificate renewal (independent of S1–S9) | M | senior-coder |
| S11 | SSH keyboard-interactive/OTP (independent) | M | senior-coder |

## Owner decision items (not yet final; recommendations in parentheses)

1. Where to store conversation history (a separate history DB, sealed per row. However, a history rolled back to an old backup is not detected)
2. `control.*` signing key (the approve-v1 key with biometric authentication attached. PROTOCOL §5 revision)
3. Mobile conversation cache (encrypted storage + delete button)
4. Claude adapter (in S7, after the general path is complete)
5. Process scope (user process list; termination only for non-elevated owned processes, signed each time)
6. Screen capture (works only when turned on on the PC, signed each time, implemented last)
7. Isolation label (first only the work folder, Full Access and Shell; AppContainer is a separate piece)
8. iOS can be verified only with a Mac build

Separately: the mobile emergency block is excluded from SPEC.

## Main risks

- Executable replaced between hash check and execution: restrict the profile folder ACL, re-check after execution
- Output flood: limits, merging, missing-output notice
- Approval text imitated through CLI output: a detection result is not marked as verified, and the bytes to send are held by the server
