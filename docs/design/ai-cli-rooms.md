# AI CLI chat room design

2026-12-07 · design proposal (before implementation) · architect review. At design time, the code was only read; no build or test was run. Basis: `AGETTALK_CLAUDE_CODE_REQUEST.md` (hereinafter CC) E(72-79), F(81-92), G(94-105), §11(601-655), §12(659-712), §13(716-771), §14(775-853). Status table: `docs/design/gap-audit-2026-12-04.md` E·F·G·H. **The structure of the SSH·DB room design (`ssh-db-rooms-and-mobile.md`) (PC-only profile, profile digest, room ACL, approve-v1 challenge, pre-recorded audit, `unknown` result, no automatic re-execution) is reused as is.**

Owner decision (2026-12-07): "Once the design is finished, go straight into implementation" ("설계 끝나면 바로 구현 진행해"). AI-D1 to AI-D15 below **all proceed with the recommended option**. If the owner wants to change any, they can say so. Items decided with the recommended option are recorded in the completion report.

**AI group room (`ai_group`) and agent lane (2026-12-08):** Extending to talk with several AI CLIs in one room is designed in [ai-talk-group.md](ai-talk-group.md). The lane reuses the AI room (actor, queue, lease, approval, assembler, detector) in this document as is, and does not touch DB or SSH rooms. The protocol is `PROTOCOL.md` §12, the threats are T66~T73, and the tests are SEC-TALK-01~14.

**Status (2026-12-09):** The AI Talk group room is implemented (automated tests use a fake environment only; real CLI and phone verification was not done). The reserved handles (`all`, `owner`, `schedule`, `system`, `bridge`) cannot be used as agent names. The root folder is set only by the PC management command, and the CLI settings folder (`ai_cli_config`) is rejected as a root. The MCP server, delegation, scheduler, always-allow approval, and automatic writing of CLI settings are implemented. By the owner's decision on 2026-12-10 (to test with real CLIs), all 11 build gates in `bridge-rooms/src/features.rs` were turned on ([ai-talk-orchestration.md](ai-talk-orchestration.md)). Each feature still requires both the owner switch (off by default, turned on by entering "enable feature" ("기능 켜기") in the PC app) and its dependency features to be on in order to work. The phone signs `delegation.approve`, `schedule.approve`, and `agent.confirm`. SEC-OPEN-01~05 (`docs/security/SECURITY_REQUIREMENTS.md`) still need decisions.


## 0. Decision summary

| # | Decision | Adopted (recommended) |
|---|---|---|
| AI-D1 | Where execution profiles are registered | PC only (management GUI and CLI). The phone selects only `profileId` |
| AI-D2 | When the binary is replaced (automatic update) | Always re-approved on the PC. Automatic re-approval tied to the code signer is outside this scope (a later option) |
| AI-D3 | Interpreter-type CLIs (`node x.js`, npm `.cmd` shim) | Reject `.cmd/.bat/.ps1` and paths without an extension. For interpreter profiles, include the hash of the entry file and show "partial verification" ("부분 확인") |
| AI-D4 | CLI approval response signature | Only the allowed choices are signed with approve-v1 (`ai.approve`); rejection carries only the optionId |
| AI-D5 | Conversation history storage | Separate `history.db` (SQLCipher, key derived from the store key) |
| AI-D6 | Storage of user input | Stored by default; per-room "do not record" ("기록 안 함"); secret input is not stored |
| AI-D7 | Retention limit | 20,000 events / 32 MiB per room, 512 MiB total; duration after H4 |
| AI-D8 | Control lease | Acquired automatically on send; if another device holds it, a confirmation "take control" ("제어 가져오기") |
| AI-D9 | Detected detector | v1 has only a key button and 3 fixed patterns |
| AI-D10 | Permission level display | Unified into one label, "set work folder (not isolation, user account permissions)" ("작업 폴더 지정(격리 아님, 사용자 계정 권한)") (ADR-0003 wording updated) |
| AI-D11 | PTY size | Set by the device holding the lease; default 100×40, range 40..200 × 10..60 |
| AI-D12 | Claude adapter (stream-json, permission-prompt-tool) | A separate PoC slice after Universal (outside this scope) |
| AI-D13 | Work folder | The phone selects from the PC-registered folder list of the profile (≤16). 2026-12-10: the list is optional (0 allowed), and group rooms do not use it (§3 `cwdChoices`) |
| AI-D14 | Mobile history cache | Memory only (cleared when the app is locked or closed); replayed on restart |
| AI-D15 | Markdown renderer | Own subset (no new public package) |

## 1. Verification of the current state (2026-12-07 source)

| Claim | Result | Basis |
|---|---|---|
| AI profile is NotImplemented | Correct | `crates/bridge-rooms/src/profile.rs:287` |
| `message.send` and Lease are not_implemented | Correct | `crates/bridge-daemon/src/service.rs:594-604` (`MessageSend`, `LeaseAcquire/Release`, `InteractionInput`, `Control*`) |
| `approval.response` only consumes and does not deliver | Correct | `service.rs:574-593` `delivered:false`. Engine `crates/bridge-security/src/approval.rs` (states `Delivered`·`DeliveryUnknown`·`Stale` defined, in-memory only) |
| Router refuses AI | Correct | `crates/bridge-rooms/src/route.rs:166-168`, `:189` |
| Daemon does not call bridge-pty | Correct | No daemon dependency |
| bridge-pty features | Correct | `session.rs`: absolute path enforced, argv separated, dedicated read thread + bounded channel, input locked at exit, ConPTY answers the startup DSR only once, Unix `session/unix.rs`. `converter.rs`: vt100 0.18.1, OSC52/OSC8/title blocked, Korean split handling, CR·erase, alternate screen tracking, bidi removal |
| Admin ProfileKind is Ssh·Db | Correct | `crates/bridge-admin/src/proto.rs:2651` |
| No mobile AI screen | Correct + **correction** | The `RoomKind` enum itself has no `ai` value (`apps/mobile/lib/protocol/rooms.dart:108-110`) |
| Sequence increments: 0 | Correct | `crates/bridge-daemon/src/state.rs:81-82,106` |
| No message table | Correct | `crates/bridge-storage/src/db.rs` SCHEMA = V1..V4 |
| Daemon refuses admin and root execution | Already present | Windows `process_token.rs`, Unix `bridge-os/src/ids.rs`. Children inherit this privilege |
| gap-audit A (macOS·Linux do not start) | **Outdated** | After unix-bridge merge (a9cd313) |

**Newly found risks (portable-pty 0.9.0 `cmdbuilder.rs`)**

| # | Content | Countermeasure (§3.5) |
|---|---|---|
| N1 | If cwd is not a directory, it **silently runs in HOME/USERPROFILE** | Check before execution, and check cwd after execution on Linux and macOS. Run while keeping a folder handle open |
| N2 | Windows `search_path`: if the path does not exist, it **changes the extension via PATHEXT** to find it → if `claude.exe` is deleted, `claude.cmd` or `.bat` could run | Keep file handles open with sharing that forbids delete and rename, from hash until execution. After execution, compare the image path and file ID. Reject extensions other than `.exe` |
| N3 | `CommandBuilder::new` passes on the **entire Bridge environment** (on Windows, including registry environment variables) | After `env_clear()`, minimal defaults plus only what the profile declares |

## 2. Options and recommendations

### 2.1 Execution profile registration (AI-D1)
- **Adopted: PC-only registration.** Same as the SSH·DB decision ("connection targets are on the PC only" ("접속 대상은 PC에만")). The phone message has no path or argument field, so it is structurally blocked. Registration is itself the "first PC approval".
- Rejected: phone draft → PC approval. It would give an attacker holding only the TLS key a way to propose a malicious path.

### 2.2 Binary replacement (AI-D2)
- **Adopted: when the hash, canonical path, or link target changes, `needs_reapproval`.** The PC shows the previous and new hash and path for approval. This is exactly the wording of CC E(74). Each update requires PC work.
- Later option: if the Windows Authenticode, or macOS Team ID, is the same, re-approve automatically. Not possible on Linux. Not built this time.

### 2.3 Conversation history storage (AI-D5)
- Putting a message table into the existing store schema is **unsuitable**. Each commit recalculates the root of all rows, updates the anchor file and HKCU records, and loads the entire state into memory.
- **Adopted: separate `history.db`.** Same data folder, SQLCipher, key = HKDF(store seal key, `"agettalk-history-v1"`). A dedicated worker thread and group commits (≤ 50 ms). It is separate from permission and settings data, so it is not a target of rollback defense (anchor) and is detected by epoch and checkpoint (§5.3). Because conversation history is not used for permission decisions, this is acceptable.

### 2.4 CLI approval response signature (AI-D4)
- **Adopted: allowed choices are signed with approve-v1 (new kind `ai.approve`); rejection and cancellation carry only optionId.** This is consistent with the SSH·DB rule "biometrics only for important commands" ("중요 명령에만 생체"), and rejection is the safe direction.

### 2.5 Command path
- `room.create` uses the existing RoomFrame (`{profileId, name, strict?}`) and finds `profileId` in two registries (connection profiles and execution profiles). IDs are checked against both registries together to forbid duplicates. In an AI room, `strict` is rejected and `cwdIndex?` is added.
- The already-typed `message.send`·`lease.*`·`approval.response`·`interaction.input` (`crates/bridge-protocol/src/messages.rs`) are used as is, and sent from `service.rs::dispatch` to the AI module.
- New AI-only RoomFrame types (§6.4): `room.start`, `room.stop`, `room.ready`, `message.key`, `room.resize`, `history.page`.

## 3. Execution profiles

### 3.1 Fields (new `bridge-rooms/src/exec_profile.rs`, pure logic)

| Field | Rule |
|---|---|
| `profileId` | Random; shares an ID space with connection profiles |
| `name` | Name rule (PROTOCOL §9) |
| `class` | `cli` or `shell` (high risk, §3.4) |
| `requestedPath` / `canonicalPath` | Store both the input path and the canonical path (after resolving links). Absolute paths only. On Windows it must end in `.exe`. `.cmd/.bat/.ps1/.vbs/.lnk` and paths without an extension are rejected (N2) |
| `fileSha256`, `fileSize`, `fileId` | Values at approval time. `fileId` = Windows (volume serial number + 128-bit file ID), Unix (dev, ino). The hash is computed from an open handle |
| `entryFiles[]` | Interpreter profiles only (AI-D3). Each absolute path and SHA-256, up to 8 |
| `args[]` | Used exactly as argv elements. Up to 64, 4 KiB per element, no NUL. User messages never become arguments |
| `resumeArgs?[]` | argv used for "start continuing" ("이어서 시작"). Approved together by the PC |
| `cwdChoices[]` | 0..16 items (optional), canonical absolute directories. Used only for 1:1 rooms; the phone sends only the index. The group room (AI chat) lane does not use it and runs in the AI root folder or a project folder directly under it (`cwdPolicy=root`). By the owner's decision on 2026-12-10, the input field was removed from the PC registration screen, and new profiles are registered with an empty list. Previously saved folders are left as they are (the existing rule applies to each item, and the digest encoding is unchanged: an empty list only contributes a count of 0). If a 1:1 room is created with an empty-list profile, it is rejected with `exec.cwd` |
| `env.set[]` | Non-secret `(name, value)` pairs. Names match `[A-Za-z_][A-Za-z0-9_]*`, values ≤ 4 KiB |
| `env.pass[]` | **Reference**: only a name is specified, and the value is passed from the Bridge environment (API keys, etc.). The value is not stored or digested |
| `access` | AI-D10. Single value `workdir` (display: "Set work folder: not isolation, user account permissions" ("작업 폴더 지정: 격리 아님, 사용자 계정 권한")) |
| `converter` | `universal` (the only one in v1) |
| `approval` | `signAllow: bool` (AI-D4), `detectors: off/basic`, `interactionTtlSec` (default 300; kept in the profile and its digest but not used since 2026-12-14: requests do not expire) |
| `readiness` | `user_confirm` (default) / `first_output` |
| `ptyDefault` | rows, cols |
| `state` | `approved` / `needs_reapproval{reasons}` / `disabled` |

A single management command request cannot exceed 4 KiB in total (frame limit). So the per-field limits above cannot all be filled, and the total is hit first. The review screen (`ExecProfileReview`) shows all the values to be saved (arguments, resume arguments, environment values, environment names, approval summary, readiness signal, and PTY).

Default environment (N3): After `env_clear()`, Windows adds only `SystemRoot, SystemDrive, windir, ComSpec, PATHEXT, PATH, TEMP, TMP, USERPROFILE, HOMEDRIVE, HOMEPATH, APPDATA, LOCALAPPDATA, USERNAME, PROCESSOR_ARCHITECTURE, NUMBER_OF_PROCESSORS`, and Unix adds only `PATH, HOME, USER, LOGNAME, LANG, LC_ALL (if present), TMPDIR, SHELL`. Common to both: `TERM=xterm-256color`, with no `COLORTERM`. Also common to both, the fixed value `CLAUDE_CODE_DISABLE_ALTERNATE_SCREEN=1` is added (2026-12-11): it makes Claude Code draw on the main screen regardless of the setting (`"tui": "fullscreen"`), which prevents the problem where, on an alternate screen, no response blocks are created at all (§6.1 screen mode). It is a fixed value that contains no Bridge information, other programs ignore it, and if a profile declares the same name, its value wins. Bridge-internal variables such as `AGETTALK_*` are never passed.

**Turn off CLI self-update (SEC-PROC-11, 2026-12-11).** Every 1:1 AI room and group room lane that Bridge launches starts with the CLI's self-update check turned off. The Codex group room lane showed an update menu on its startup screen (`› 1. Update now (runs \`powershell -ExecutionPolicy Bypass -c '…; irm https://chatgpt.com/codex/install.ps1 | iex'\`)`, default is option 1), and pressing Enter on a chat message written over it selected the default, which ran a remote install script. Updates are performed by the owner directly on the PC.
- **Codex** (`adapterKind: codex`): `-c check_for_update_on_startup=false` (key present in codex.exe 0.175). The Bridge argument order is unchanged: the subcommand (`resume <id>`) first, then this argument, then the MCP `-c` arguments, then the profile arguments (`rooms/ai/mod.rs` `with_bridge_args`·`no_update_args`).
- **Claude Code**: The fixed value `DISABLE_AUTOUPDATER=1` in the default environment (`bridge_pty::env::NO_AUTOUPDATE`, for all child processes). `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` is not used because it also turns off other features.
- **Gemini**: Not added. The configuration key that turns off automatic updates and notifications could not be confirmed on this PC (no CLI or source), and an unknown key may become a configuration error when the CLI starts (**device verification required**).
- If the owner's profile already sets the same key (`check_for_update_on_startup` in arguments, `DISABLE_AUTOUPDATER` in the environment), that value wins and Bridge does not add its own. Profiles whose `adapterKind` is `generic` do not receive the Codex arguments (they do receive the environment values).

### 3.2 digest
`LP("agettalk-exec-profile-v1") ‖ LP(profileId) ‖ LP(class) ‖ LP(canonicalPath) ‖ LP(fileSha256) ‖ entryFiles (sorted, path + hash) ‖ args (count + each LP) ‖ resumeArgs ‖ cwdChoices ‖ env.set (sorted) ‖ env.pass names (sorted) ‖ access ‖ converter ‖ approval ‖ readiness`. `LP` is the same as PROTOCOL §2.1. The implementation uses the same method as `profile.rs::profile_digest_with`. The phone only signs the digest as opaque bytes.

### 3.3 Re-approval conditions
- The list of changes is computed with one rule, like `profile.rs::loosenings`. **Only changes that narrow** (deleting a cwd item, deleting `env.pass`, turning on `signAllow`, turning off detectors, disabling) are applied without re-approval. All other changes are shown item by item on the PC, and a confirmation word is entered.
- Cases that automatically become `needs_reapproval` at execution time: hash mismatch, canonical path change (link target change), setuid or setgid bit appearing (Unix), `entryFiles` hash mismatch.
- In the `needs_reapproval` state, a new start or restart is refused (`profile.reapproval_required`). A running process is left as is, but a warning is shown at the top of the room. Pending approvals and challenges for that profile are invalidated.

### 3.4 Shell profiles (high risk, CC E(75), G(98), §11.1(633))
- Classification: if the canonical file name (case-insensitive, `.exe` removed) is `cmd, powershell, pwsh, bash, sh, dash, zsh, fish, ksh, csh, tcsh, nu, wsl, busybox`, it is `shell`. Also `shell` are `python, node, deno, bun, ruby, perl, php` when `entryFiles` is absent (REPL).
- `shell` can be turned on only on the PC; the risk text is shown and a confirmation word is entered. On the mobile room header, a fixed badge "Shell: sent text runs as commands" ("셸: 보낸 글이 명령으로 실행됨") is shown.
- `sudo, doas, su, runas, pkexec, gsudo` are refused at registration.
- The name tables are compared after stripping the `.bin/.real/.static` tails and `.name-wrapped`, and after handling version and hyphen tails (`pwsh-preview`, `python3.12`, `node18`). The shell table includes `rbash, ash, mksh, oksh, yash, elvish, xonsh, wt, mshta, wscript, cscript` and WSL distribution launcher names (`ubuntu, debian, kali, opensuse, sles, oracle`), and wrappers that run other commands (`env, xargs, ssh, nsenter, script, expect, nohup, timeout, setsid, runuser`) are also treated as shells. The interpreter table adds `pythonw, py, pypy, nodejs, ipython, lua, tclsh, osascript`, and `python*` and `node*` are treated as prefixes including version tails.
- Even if an interpreter has `entryFiles`, it is `cli` only when `args[0]` (and `resumeArgs[0]`) is exactly the entry file path. If any interpreter option such as `-i -c -e -m -r --eval --interactive --require --import -` appears before it (that is, the entry is not the first argument), it is treated as `shell`.
- **Residual risk:** Copying the shell under another name, or renaming it and registering it, evades name classification. Registration itself is an action of the PC owner, so this is accepted and recorded in THREAT_MODEL (T55 accepted). The name table is a guard against mistakes, not a barrier.

### 3.5 Identity check immediately before execution (T23, N1·N2)
1. Recompute the canonical path and compare it with `canonicalPath`.
2. Open the file. On Windows, only `FILE_SHARE_READ` is allowed, blocking delete, rename, and write; on Unix, it is opened with `O_RDONLY|O_NOFOLLOW|O_CLOEXEC`. With the same handle, check the size, `fileId`, and hash. On Unix, also check that there is no setuid or setgid, that the owner is the current user or root, and that there is no group or other write permission (for the file and its parent directory). `entryFiles` are checked the same way.
3. Open the cwd directory. On Windows, open it with `FILE_FLAG_BACKUP_SEMANTICS` and remove delete from sharing. On Unix, open it with `O_DIRECTORY|O_NOFOLLOW`. Check that the canonical path equals the registered value.
4. Spawn.
5. Perform the check after execution **before writing even one byte of input**. Windows: `QueryFullProcessImageNameW` and the `fileId` of that path. Linux: stat (dev, ino) of `/proc/<pid>/exe`, and `/proc/<pid>/cwd`. macOS: `proc_pidpath` and the cwd from `proc_pidinfo(PROC_PIDVNODEPATHINFO)`. If they differ, kill immediately, send `room.create.failed{stage:"identity"}`, and record it in the audit.
6. Close the open handles once the check is finished.

**S3 implementation item (review finding 4):** On Unix, the cwd is made the child's working folder by using, with `fchdir` at spawn time, the directory handle opened in stage 3 (it does not `chdir` again by path string).
**Check before opening on Windows:** `measure` and `open_*` reject the `\\.\` prefix and device name components (`CON`, `NUL`, `COM1`, etc.) before opening.

**Residual:** On Windows the cwd cannot be checked after execution (the handle kept open is used instead). It cannot prevent the child from changing itself immediately after startup. This is not isolation, but protection against substitution.

## 4. Room creation state machine and behavior while running

### 4.1 Creation
```
draft ──validate──▶ validating ──▶ starting ──▶ awaiting_ready ──confirm──▶ active
  │                 │              │               │
  └──── failure, cancellation, or timeout at any stage ──▶ failed (room not created, reason code)
```
| Stage | Checks (CC §11.1, 7 items) | Failure code |
|---|---|---|
| draft | Device permission `room.create`, room count limit (Bridge 256 / device 16), not under emergency block | `perm.denied`, `room.limit`, `emergency.locked` |
| validating | Profile `approved` and active, `cwdIndex` in range, current digest = approved digest, §3.5 items 1–3, limit on running AI processes (Bridge 8, device 4), start rate (4 per minute per device) | `profile.*`, `exec.identity`, `exec.cwd`, `rate.limited` |
| starting | Spawn succeeds, §3.5 item 5 | `exec.spawn_failed{osCode}`, `exec.identity` |
| awaiting_ready | Process is alive. The first output and screen snapshot are shown to the requesting device. No automatic run such as `--version`. If `user_confirm`, waits for `room.ready{roomId, generation}` (60 seconds). Even with no output, it does not presume "ready" ("준비됨") | `exec.exited_early{exitCode}`, `room.ready_timeout` (process exits) |
| active | **Only at this point**, commit `RoomRecord{kind:"ai", profileId, cwdIndex}` to the store and record the audit `aiRoomCreated`. If the commit fails, end the process and `failed` | `store.*` |

Up to awaiting_ready, the draft exists only in memory. If Bridge stops during this time, the child ends through ConPTY closing or SIGHUP and nothing remains. A restart of the same room after the first start goes through validating again, and the generation is incremented by 1.

### 4.2 Execution structure per room
- **One room actor thread** (a std thread, outside Tokio) holds the `PtySession` and its receiver, the `TerminalConverter`, the assembler (§6.1), and the input queue receiver.
- Result events are passed to the daemon's async side through a bounded `tokio::mpsc` (64). If a slow consumer exists, deltas and snapshots are merged and discarded. Durable events go to the sequencer (§5.2).
- The PTY read channel is 64 × 8 KiB. The actor always drains it quickly regardless of the mobile device. A slow mobile device catches up with `stream.gap` and a snapshot.
- **Write worker** (one std thread per room): `write_input` can block if the child does not read, so it is separated from the actor. The time limit per write is 5 seconds. If it is exceeded, that item becomes `delivery_unknown` and the queue is closed (input locked, "input blocked" ("입력 막힘")). Automatic resend is not done.
- **Input queue**: 16 items per room, 256 KiB total. If exceeded, `room.busy`. The item kinds are `UserText{messageId, bytes}`, `Key{name}`, and `InteractionReply{requestId, bytes}`. The order is arrival order.
- **Rule for converting user text to bytes**: Remove all control characters except `\n` and `\t` (since there is no ESC, injection of a bracketed-paste end sequence is impossible).
  - If the child has enabled bracketed paste (`vt100::Screen::bracketed_paste()`): `ESC[200~ + 텍스트 + ESC[201~ + \r`
  - Otherwise, send `\n` as is and append `\r` at the end. Shell profiles reject multiple lines.
  - Maximum 16 KiB.
- **Key buttons** (`message.key`): Only the server's fixed table is used: `enter=\r, esc=\x1b, tab=\t, up=\x1b[A, down=\x1b[B, left, right, ctrl_c=\x03, ctrl_d=\x04, y, n`. Cursor keys use `\x1bO?` depending on the application cursor mode enabled by the child.

### 4.3 Control lease (E3, AI-D8)
- The state is one `{holderDeviceId, expiresAt}` per room. It is 120 seconds, and is renewed when `message.send`, `message.key`, `interaction.input`, or `room.resize` occurs. It is not renewed by output or ping.
- When `message.send` is received and the lease is empty or expired, it is acquired automatically. If another device holds it, `lease.not_held{holder:"다른 기기 이름"}` is returned. `lease.acquire{takeover:true}` requires the room ACL `exec`, and leaves a `lease.lost` event and an audit record on the previous holder device.
- If all WS connections of the holding device are lost, it is released after 30 seconds. On discard, emergency block, room deletion, or process exit, it is released immediately.
- Queue items remember the device that put them in. When the lease leaves that device (takeover, `lease.release`, discard; before 2026-12-14 also the 120-second expiry or 30-second offline, which since then renew the lease instead while that device still has waiting items, so they are written in turn), that device's waiting items become `message.delivery{failed, reason:"lease_lost"}` and are not written for the new holder. Items already handed to the write worker stay as `sent` or `delivery_unknown`. Items are taken off the queue inside the room lock, and just before handing an item to the write worker, the room lock is taken again to re-check the emergency block, input lock, and that device's lease (if an emergency block occurs in between, it becomes `failed{emergency}`). Discarded devices are remembered while Bridge runs, so even a command that has just passed the connection check is refused for lease, input, and start (`perm.denied`).
- Reading (`view`) does not require a lease.

### 4.4 Termination and input lock (E6, SEC-PROC-02)
- When the child ends, `PtySession` locks input immediately. When the actor receives `Exited`, it empties the queue and changes the remaining items to `failed{reason:"exited"}`. Pending approvals and interactions become `stale`, and `session.ended{exitCode}` is sent, and the state changes to `ended`.
- A normal CLI is run directly, so there is structurally no case of a parent shell remaining. A shell profile's target is the shell itself, and when the shell ends, the same as above applies.
- Restart (`room.start{resume:false}`) or continue starting (`resume:true`, only when `resumeArgs` exists) is done only when the user explicitly requests it. The required permission is the room ACL `connect`.
- When Bridge restarts, all saved AI rooms are loaded as `interrupted` and are not run automatically.
- Emergency block: Reject new input, invalidate the queue, make approvals stale, and release the lease. **The CLI continues to run.** This fact is shown on the PC and mobile. Ending the CLI is a separate choice on the PC.
- Device discard: Invalidate that device's lease and pending response rights. The process is kept.
- **Known limit**: On Windows, closing the ConPTY ends only the processes attached to the console. Detached GUI or service child processes may remain. Unix sends SIGKILL to the process group. Grandchild processes that daemonized may remain.

## 5. Message storage, server sequence, replay

### 5.1 Store changes (schema 5)
- Add `exec_profile(id TEXT PRIMARY KEY NOT NULL, body BLOB NOT NULL)` as `V5` in `bridge-storage/src/db.rs`, and change `SCHEMA` to `[V1..V5]`. As in the existing method, in a single transaction, all records are sealed again and the anchor is updated.
- Direct change to `V5` (AI group room, [ai-talk-group.md](ai-talk-group.md), 2026-12-08, no migration): `ai_participant(id TEXT PRIMARY KEY NOT NULL, body BLOB NOT NULL)` — participants, row id `<groupId>:<profileId>`.
- Direct change to `V5`: `agent_icon(id TEXT PRIMARY KEY NOT NULL, body BLOB NOT NULL)` — user icon PNG, row id = sha256 hex.
- Direct change to `V5`: optional state row `ai_settings` — root folder `{rootCanonical, rootFileId, revision}`.
- Direct change to `V5` (AI conversation orchestration, [ai-talk-orchestration.md](ai-talk-orchestration.md) §2.1, no migration, `orchestration.rs`): `schedule` (row id = scheduleId, including a CAS for the utterance cursor), `standing_approval` (row id = id, CAS for use count), `mcp_registration` (row id = agentProfileId, target file is label only), `cli_verified_version` (row id `<adapter>@<version>`) — all `(id TEXT PRIMARY KEY NOT NULL, body BLOB NOT NULL)`, sealed, with root included. Optional state rows `ai_features` (`{ownerToggles, revision}`, only the names that are on) and `mcp_settings` (`{port, revision}`). There are 16 store tables in total.
- Allow `"ai"` in `RoomRecord.kind` and add `cwd_index: Option<u8>` (because of `deny_unknown_fields`, `null` is written for all room records when re-sealing in V5).
- **Impact**: A schema 4 build rejects a schema 5 store as `Newer` (cannot be reverted → release notes). The migration runs only once. macOS and Linux stores take the same path, so migration tests are needed on all three OSes.
- Added audit kinds: `execProfileCreated/Updated/Approved/Disabled`, `execIdentityMismatch`, `aiRoomCreated/Started/Ended`, `leaseTakeover`, `aiApproval{requestId, option, result}`. Original message text and output are not kept in the audit. The store enforces the grammar: the detail of `aiApproval` must be exactly `request=<id> option=<id> result=<id>`; other AI events allow only a list of `key=value` pairs (key `[a-z][a-zA-Z0-9]{0,31}`, value `[A-Za-z0-9._:-]{1,128}`, separated by one space, same key may repeat), and values containing spaces, quotes, or path separators are refused.

### 5.2 `history.db` (AI-D5)
- Location: `history.db` in the data folder. Same ACL, SQLCipher, `secure_delete=ON`, WAL.
- Tables: `event(seq INTEGER PRIMARY KEY, room_id TEXT, kind TEXT, body BLOB)` (body is an AES-GCM seal bound to the row key (roomId, seq), reusing `seal.rs`), `meta(k, v)` (`historyEpoch` is a random 128-bit value generated at creation, `oldestSeq`), `room_trim(room_id, first_seq)`. VERSION 1 is modified directly (orchestration §2.2, `history/tasks.rs`): `task(task_id, root_task_id, origin_ref, idem_key, state, finished, updated_at, body, UNIQUE(origin_ref, idem_key))`, `task_dep(task_id, depends_on, body)`, `run(run_id, task_id, ended, body)`, `occurrence(schedule_id, occurrence_key, claimed_at, body, PK(schedule_id, occurrence_key))`, `outbox(id, acked, body)`. The body is sealed JSON bound to the table and row id; the plaintext columns are for indexing and are checked against body when read. A file without these tables is treated as damaged and is rebuilt.
- **sequencer** (daemon, one instance): receives persistent events, assigns seq, and sends them to the worker. The worker commits in units of ≤ 50 ms or 64 items, and sends to connections **only after the commit finishes**. If the commit fails, it locks room input and sends `history.unavailable` (it does not continue the conversation without recording it; fail closed).
- At startup, `next = max(seq)+1`. `state.sequence` is initialized to this value, and only the sequencer advances it.
- Persistent targets: `room.state` (phase changes), `message.user`, `message.delivery`, `message.output`, `interaction.detected`, `approval.request`, `*.resolved`, `session.ended`, `room.deleted`. AI Talk group rooms also persist the task and schedule events `task.state`, `message.agent`, `schedule.card`, `schedule.card.update`, `schedule.state`, `schedule.occurrence`, `schedule.clock` (only when `needsCheck` changes) under the group room id (owner decision 2026-12-08, PROTOCOL §13.1 "persistent"; these are not output kinds, so they are not pushed out first by an output flood). **Non-persistent** (seq=null): `message.delta`, `screen.snapshot`, `room.activity`, errors, generation progress, `schedule.list.result`.
- Raw PTY bytes are not stored (CC G(100)).
- Retention (AI-D7): 20,000 events / 32 MiB per room, 512 MiB total. When exceeded, delete the oldest first and update `room_trim`. Deleting room history (H3) is done by the room ACL `connect` or by the PC, and leaves `room.history_cleared` as a persistent event.

### 5.3 Rollback detection
- In the store's state record, `historyCheckpoint{epoch, seq}` is updated on normal shutdown and every 4,096 items.
- At startup, if `history.max(seq) < checkpoint.seq` or the epoch differs, it is treated as rolled back: a new `historyEpoch` is created and an audit entry is left. Clients, when the epoch differs, resync with a full snapshot.
- If `history.db` is missing or damaged, it is recreated (new epoch) and the PC is notified. Permission and settings data (store) is not affected. A damaged file is not deleted; it is renamed to `history.db.damaged` (`history.db.damaged-wal` if `-wal` exists), keeping only one generation (overwriting any existing one). If renaming fails, the file is left as is and startup fails (fail closed).
- If a new epoch was created, or no saved checkpoint exists, or the epoch differs, `OpenReport.needs_checkpoint` is set, so a checkpoint is saved right after startup. After that, `History::checkpoint_due()` is called periodically, and it saves when the value has moved 4,096 or more from the last saved one, then notifies with `checkpoint_saved`. The "must not go backwards" rejection from `save_history_checkpoint` is treated as "the store already has a newer value".
- When a room is deleted, history is not deleted along with it: the caller must separately call `History::clear_room`.

### 5.4 replay protocol (CC G(101-102), PROTOCOL §6)
- Add `{sequence, historyEpoch}` to `hello`.
- `sync.request{afterSequence, historyEpoch}`:
  1. The server first registers the live subscription for that connection and fixes watermark W (current seq).
  2. If the epoch differs or `afterSequence + 1 < oldestSeq` (i.e., unless `A+1 >= S`), send `sync.snapshot{rooms:[{room.state, latest N=50 messages}], sequence:W, historyEpoch}`. **Always also check each room's `first_seq` (`room_trim`)**: replay is complete only if `A+1 >= floor` holds for both the global `oldestSeq` and the floor of each requested room (`History::replay_complete`), because even if only one room has been trimmed heavily, the global value may still be low.
  3. Otherwise, send `afterSequence+1..W` in order, **only for rooms the current ACL grants `view`**, with each frame ≤ 200 KiB.
  4. Send `sync.complete{sequence:W}`.
  5. After that, send live events with seq greater than W.
- If `afterSequence` is greater than the current seq, handle it as `sync.snapshot`. In this case `History::range` returns `RangeFrame.ahead = true` rather than an empty `done`, and the caller must handle it as a snapshot.
- Client rule: discard events whose seq is at or below hwm, and send `sync.request` when an empty gap is detected.
- `history.page{roomId, beforeSeq, limit≤100}` fetches a page of older history (requires `view`).
- Client commands are de-duplicated by `(deviceId, clientRequestId)` as now. If `message.send` is a duplicate, the state of the already-created `messageId` is returned.
- **S7 notes (S4b review, not fixed this time):**
  - L3: `range`/`page`/`recent` fail as a whole call even if only one tampered row (seal verification failure, `Corrupt`) exists. S7 will treat this as a room-level error and replace that room with a snapshot.
  - L4: Reads (`page`/`range`/`recent`) use the same worker thread as writes, so a long read blocks `append`. S7 will look at read load (page size, number of concurrent replays) and, if needed, provide a separate read-only connection.
  - L5: Startup cost (the full `GROUP BY` in `read_facts`, open time on large files) must be measured. Measure near the 512 MiB limit, and if slow, cache per-room statistics in `meta`.
  - L8: A `history.db` created by a development build cannot be opened by a build with a lower schema (`user_version`) (`Newer`), and there is no way to revert. Downgrade during development is not supported (delete the file and recreate it).
- **S7 notes (S6a review: room event channel and sequencer backpressure):** Right now (S6a) the room actor puts persistent events (`room.state`, `message.delivery`, `session.ended`, etc.) into a bounded channel (64) using `try_send`, and if there is no room it retries every `POLL` (20 ms). If no room frees up and `CONSUMER_STALL` (room clock 30 seconds) passes, the consumer is considered stalled and that room's process is ended (`session.ended{reason:"consumer_stalled"}` is best effort, phase `ended`, slot released). During Bridge shutdown it does not wait and discards. Separately, events that can be discarded: a missed snapshot is followed by the next snapshot sent as full rows (`rev` and the diff base only follow what was delivered), and a missed `RawOutput` is reported as `OutputGap`. If S7 introduces the sequencer: (1) for persistent events, the waiting criterion becomes "whether the sequencer received it", not "whether the S6b pump empties the channel", so the sequencer input queue is also kept bounded, and the per-room waiting limit (currently 30 seconds) is applied to that queue. (2) A history commit failure (`history.unavailable`) locks only the input and keeps the process, unlike consumer_stalled (§5.2 fail closed), and the reason codes of the two paths must not be mixed. (3) So that one slow device does not block the sequencer, sending after commit is handled by a per-connection outbox (`try_send`) and `sync.request` resync, and backpressure is not propagated to the room actor. (4) If the `await` on `outbox.send(..)` in the pump (`ai_rooms.rs::pump`) takes long because of one connection, the consumption of the whole room is slowed now. When S7 moves persistent events to the sequencer, this await is removed too.

## 6. Output conversion, standard events, approval round trip

### 6.1 Conversion stages (CC §13.1)
| Stage | Location | Content |
|---|---|---|
| PTY Stream | `bridge-pty/session.rs` (exists) | 8 KiB chunks, bounded |
| ANSI/VT Parser + Virtual Terminal | `converter.rs` (exists) | vt100. Added: `bracketed_paste()`, `application_cursor()`, cursor position, per-row text, incremental scrollback exposure |
| Output Classification | `bridge-pty/src/assemble.rs` (new) | Room mode: **line** / **screen** (alternate screen, or the same row redrawn more than N times per second within 1 second). With hysteresis |
| Message Assembly | same file | line mode: lines pushed out of scrollback, and lines above the cursor that have not changed for 700 ms, are "confirmed" and appended to the current output message (`message.delta`). The message is closed as `message.output` when user input occurs, after 1.5 seconds of quiet, or upon reaching 32 KiB. screen mode: no message is created; only `screen.snapshot` (≤ 4 Hz, changed rows only), and on exit the last screen is persisted as a single collapsed card |
| Standard Event | Daemon AI module | §6.2 |
| Detector | `bridge-pty/src/detect.rs` (new, AI-D9) | Applied only to the bottom 6 lines of the last screen: (1) line endings `[y/N]`, `(y/n)`, `[Y/n]`, (2) fixed phrases like `Press Enter`, (3) menus with numbered lists and a selection cursor (`❯`, `>`). Otherwise no card is created. Always `verificationLevel=detected` |

- CLI output is always data. Even when it looks like JSON, it is not promoted to an event (SEC-APPR-05).
- Silence is not completion. Only `room.activity{state:"quiet", sinceMs}` is sent, and the mobile app shows "Output paused (completion cannot be confirmed)" (「출력 멈춤 (완료 여부 확인 불가)」).
- The output format is always `plain` in universal. Markdown rendering is done only when the adapter sends `format:"markdown"`, and when the user turns on "View as Markdown" (「Markdown으로 보기」) for each message.
- Files and images: even if a path appears in the output, it is not read or sent automatically (CC G(100)).
- **S8 notes (S6a review, secret input masking is only a minimal implementation):** Right now (S6a), after a `message.send{secret}` item has been passed to the write worker, until the next Enter (the `enter` key or a non-secret message), or for `SECRET_MASK_FOR` (10 seconds), the text of changed rows is remembered, and rows showing the same text are sent from `RawOutput` and `screen.snapshot` (including the full snapshot) as an empty string with `masked`. The `Debug` output of queue items hides the body. Limitations: once masking ends, if characters are appended to the same row (the text changes), the original is shown again; because it works per row, it cannot mask only part of a row; before writing, the queue and the vt100 screen and scrollback memory still hold the original; and the `screen.snapshot` JSON in S6b does not yet have a `masked` field. S8 will track the echo span after secret input cell by cell in the assembler stage and mask it in `message.delta`, `message.output`, snapshots, and persisted records alike, apply the same rule to lines pushed out of scrollback, and add client display (`masked`) to the protocol.

### 6.1a Reply source: CLI session log (2026-12-11)

In screen mode, the "last screen card" includes everything in CLIs like Claude Code and Codex where the whole screen is UI, including the input box, footer, spinner, tips, prompt echo, and borders. So for rooms whose `adapterKind` (agent information in the profile, outside the digest, used for display and path selection) is `claude` or `codex`, only the assistant text is read from the JSONL session log that the CLI itself writes, and turned into `message.output` (`crates/bridge-daemon/src/rooms/ai/reply/`). Each adapter has one `LogFormat` (folder, file name, single-line interpretation), and there is one shared `ReplySource` (find, group, tail, limits).

| Adapter | Log | One line | Reply |
|---|---|---|---|
| claude | `<CLAUDE_CONFIG_DIR or ~/.claude>/projects/<slug>/<session>.jsonl`. slug: every character in the working folder that is not ASCII letter or digit becomes `-` per UTF-16 unit (`E:\AI_CHAT\chat-x` → `E--AI-CHAT-chat-x`, confirmed against the actual folder). A slug over 200 characters is shortened by the CLI into a hash, so there is no source. The file is created at the first prompt | `type`, `cwd`, `isSidechain`, `message{role,content}`. Assistant blocks (thinking, text, tool_use) are separate per line | `text` block of assistant lines in the main conversation (`isSidechain:false`) |
| codex | `<CODEX_HOME or ~/.codex>/sessions/YYYY/MM/DD/rollout-*.jsonl` (folders for yesterday, today, and tomorrow in UTC). Finished sessions are later compressed to `.jsonl.zst` and are not read | `{type, payload}`. `payload.cwd` of `session_meta` and `turn_context` | `output_text` of `response_item` `message` with `role:assistant` (`event_msg.agent_message` is the same text, so it is ignored) |
| gemini, generic | None (no Gemini CLI on this PC, so it cannot be checked) | — | Screen assembler, as now |

Grouping rules (all must hold for a log to belong to that room): (1) The folder is determined only by the child environment of the profile approved at startup and the room's own working folder (in `cli_path` form). Paths in CLI output or log contents are never used. (2) The CLI-specific file name, a regular file that is not a link, and created after process start (wall-clock just before spawn), with 2 seconds of allowance because of file timestamp precision. (3) Every line that records a working folder matches the room folder (ignoring the `\\?\` prefix and trailing separators; case-insensitive on Windows; since 2026-12-14 the Git Bash form `/e/AI_CHAT/...` is read as `e:\AI_CHAT\...` on Windows). While grouping by text, exactly the room folder; once grouped, the room folder or a folder below it (the CLI ran `cd design`; never a parent, a sibling, or a path with `.`/`..`); a file Bridge named itself (Claude Code's `--session-id` file, a resumed log) is not discarded for a later folder at all once grouped (2026-12-14: a Claude lane that ran `cd design` lost its log and the raw screen was posted). Otherwise, if even one line shows a different folder, that file is discarded (the WARN names the room and the reason). (4) No Bridge source has ever grouped that file (a file once grouped is not grouped again until Bridge ends, so that a finished lane's conversation is not picked up again by another lane). (5) It is this session's file (2026-12-11 review fix: all lanes in a group room run in one folder of the room and receive the same text, so folder and text alone cannot tell them apart). **Claude Code**: Bridge creates a new UUID at every start and passes it as `--session-id=<uuid>` (`reply::session_args`, same place as MCP arguments: at the front, and for a `node cli.js` profile right after the entry file; regardless of whether MCP is used; chosen by `adapterKind`. It is outside the digest, for the same reason as the MCP arguments: a different kind only causes that CLI to reject an option it does not know, and does not change what runs). It looks only at the single file `<slug>/<uuid>.jsonl`. It never guesses from text, and that whole file belongs to this session. If the profile arguments include `--resume`, `-r`, `--continue`, `-c`, `--session-id`, `--fork-session`, `--from-pr`, `--teleport` (or bundled short options such as `-cp`), no ID is inserted and there is no source (screen). **Codex** (no session ID or rollout path option appears in `codex --help` or `codex exec --help`): a file creation no more than 2 seconds before this room's first write, a user message containing the text this room wrote (first 64 characters after collapsing whitespace), and that text has **not been written by another ungrouped source in the same folder** (lines like that group nothing). If two files in one folder could be grouped together, neither is grouped and that source is given up (screen; safer than guessing). Reading starts only from the grouped line onward. While two Codex lanes in a group room receive only the same text, both are screen; if text that went to only one lane appears, that lane is grouped first and the other lane is grouped with its next text. **`/clear`, `/new`, `/resume` inside the CLI**: the CLI creates a new session file on its own. The grouped source remembers texts it wrote after grouping that have not yet appeared as user messages in the grouped log, and when the oldest of them is 3 seconds old (`SWITCH_AFTER`), it looks for a new file in the same folder by text (created after 2 seconds before that write, grouped by no one, containing that text as a user line, and no other pending or switching source of the same folder and kind wrote the same text). If exactly one matches, it moves to that file and the old file retires (stays taken). If two match together, that lane goes back to screen.

Limits: each poll reopens the file read-only (a file that has shrunk or changed is discarded). Lines over 1 MiB are skipped; per poll, 1 MiB per file; 64 MiB per file not yet grouped (a grouped file is read on from its offset however large it grows, 2026-12-14: a long Codex rollout passed 64 MiB); 4 MiB before grouping; 8 files; 4096 names per folder. When busy (2 minutes after a write or reply), it reads every 250 ms; otherwise every 2 seconds; and it does not read before anything has been written. Text is treated only as data after `sanitize_text` (removing control, bidi, and invisible characters). It is never written to child input, paths, or events. After a secret message is written, the reply read is an empty `masked` block until normal text appears as a user message in the grouped log (a reply to a secret may be written to the log only after the next text has been passed; since it does not remember the secret and search for it, it fails closed).

Relation to the screen: while a log is grouped, the assembler blocks of that generation (delta, output, screen card) are not sent. Screen blocks are not discarded (owner decision 2026-12-11; `ReplySource::screen`): before the first text (the starting screen), they are sent immediately. While waiting for a written text to appear in the log (before grouping, or while the grouped log has a text not yet shown), they are held, and if the text appears within 20 seconds they are discarded (the log replaces them); otherwise they are sent afterward (if queued text is recorded late, the screen and log may briefly overlap). Blocks are withheld only while the grouped log has shown all written text. When the process ends, held items are sent. When the held blocks reach 32 items or 256 KiB, all blocks held so far are sent as they are (oldest first) and holding starts again: screen output is not discarded (owner decision 2026-12-11). `screen.snapshot`, approval card detection (`interaction.detected`), and `room.activity` continue to be produced from the screen.

**Resume (owner request 2026-12-11)**: Even if an AI group room lane (same room, same agent) is stopped and started again, or Bridge is restarted or reinstalled, that lane's CLI conversation continues.
- **Recording**: For each lane, it is kept in the store's selection state row `ai_lane_sessions` (sealed, covered by root, no audit record, key is the lane room id; `bridge_storage::ai_group::LaneSessionRecord{adapterKind, session, log}`). When a lane first becomes `active`, "has been started before" (no session) is recorded. Each time a source groups a file (the first file, and a file moved to after `/clear`, `/new`, or `/resume`; `LogFormat::remember`), the session of that file is recorded. For Claude it is only the UUID of `<uuid>.jsonl`; for Codex it is the UUID at the end of the rollout name and the relative path under `sessions` (`YYYY/MM/DD/rollout-…-<uuid>.jsonl`). When a lane is deleted (participant removed or room deleted), its record is deleted in the same commit (`ai_group::settle`). The record comes only from files that Bridge itself grouped. Values sent by the phone, and paths in CLI output or log contents, are not used. The daemon keeps the records in memory (`StoreLaneSessions`), reads them from the store when the group connects, and whenever they change, a task writes them to the store in order. Things recorded before connecting are written at connection time. A write rejected by the store is written again at that lane's next recording (even if the value is the same). Memory records of deleted lanes are also deleted (`reconcile`). Even on file systems without file creation time (Linux without statx), continuation still works, and in that case only the length is used to see whether the file changed.
- **Next start** (`reply::plan_session`): **Claude Code**: if the recorded UUID's `<config>/projects/<slug>/<uuid>.jsonl` exists as a regular, non-link file, `--resume=<uuid>` (`claude --help` 2.1.345: `-r, --resume [value]`; without `--fork-session` it is the same ID and the same file) is inserted in the same place instead of a new `--session-id`. **Codex**: if the recorded rollout exists (as `.jsonl` as is; if it was compressed to `.zst` in the meantime, it is treated as missing, a new session starts, and a notice is given once. Because it cannot be grouped from the end, old replies may appear again), `resume <uuid>` (`codex resume --help` 0.175: `codex resume [OPTIONS] [SESSION_ID] [PROMPT]`, same options as `codex`) is inserted at the very front (before MCP arguments; subcommands come first). If the profile arguments contain a Codex subcommand (`exec`, `resume`, `fork`, etc.), it does not continue. `--last` is not used (even if folders differ per room, it may mix with other lanes of the same room). A UUID enters argv only after it has been verified, and paths are built only from names confirmed under the CLI's own folder. **Gemini CLI** and generic do not continue (no Gemini CLI on this PC, so `--resume` and `--checkpoint` cannot be verified, and there is no reply source). Records of a lane changed to a different `adapterKind` are not used either.
- **Source**: A continued start groups that log immediately and reads from **the current end** (the "created after start" in rule (2) and rule (5) do not apply, because Bridge's own record determined the name; rule (3) still applies; rule (4) means only the file grouped by an earlier start of the same lane can be grouped again, and files grouped by another room are not grouped). Lines the CLI appends to the log before the first write are treated as old conversation and skipped, so old replies are not shown again as new messages. Before the first write, the screen passes through as usual (so that a failed resume is visible). After that, if it moves on via `/clear` or similar, it follows the new file per the rules above and records that session again.
- **Failure**: If no recorded log exists, it starts a new session (`--session-id`), leaves one notice in the room (`NOTICE_LOST`), and the record becomes "no session". If a process started to resume ends on its own within 30 seconds (`RESUME_GRACE`) before writing anything, it forgets that conversation and leaves one notice (`NOTICE_RESUME_FAILED`). Restarting is done by a person (no automatic restart, SEC-TALK-03). A case where a person stopped it is not treated as a failure.
- **New conversation**: No separate UI is provided. When `/clear` (or `/new`) is sent in the chat, the CLI creates a new session, the source moves to that file, and the record changes. The next start continues that new session.
- **Start banner** (owner request 2026-12-11): For a lane that already has a record (from the second start onward), the closed block of the screen is held and no delta is sent until the first input (text, secret, key, or card response, all of them) is written. At the first input, or 20 seconds (`START_HOLD`, room clock) after `active` with no input, only the banner among the held blocks is discarded, and the rest are sent as they are (no gate, oldest first) (review M2: so that errors and warnings such as "Invalid API key · run /login", a nonexistent model, or a resume fallback that appear while the process has not exited do not disappear). Banner judgment is conservative (`start_banner`): it is a banner only when every line is an empty line, a horizontal rule, a box border, a logo (no letters or digits), a version (`2.1.345`, `v0.46`, the `5.5` of a model), a `model:`/`directory:`/`cwd:` line, a folder path, or a start guide (lines beginning with `Welcome`, `Tips`, or `To get started`, and the lines after them, or `/command` guidance). If error or warning words (`error`, `fail`, `invalid`, `warn`, `not found`, `/login`, `unable`, `⚠`, etc., `problem_text`) are present, it is sent even if it looks like a banner. After 20 seconds, new blocks are not held. If the process ends on its own first, everything held is sent (so that failures are visible). When it reaches 32 items or 256 KiB, it is sent as is. Approval cards (`interaction.detected`: folder trust, login, cursor menus) are not blocks, so they are sent as is. Even on the first start, in blocks before the first input, lines consisting only of horizontal rules (three or more of `─`, `━`, `═`, `-`, `_`, `=`, etc.) are removed (so that long underlines do not appear on the phone). A block made only of horizontal rules is removed, except that if its delta has already been sent (the first start of a room with no reply source), it is sent as is (review M1: so that the phone's message bubble is not left open)

**Turn-end marker (2026-12-11, group room reply-in-turn §6.1).** A line in the grouped log signals that "this turn has ended". Claude Code: the `message.stop_reason` of an assistant line in the main conversation is `end_turn`, `stop_sequence`, `max_tokens`, or `refusal` (`tool_use`, which calls a tool, is not an end), or it is a user line whose content starts with `[Request interrupted by user` (Esc interrupt). Sub-agent (`isSidechain:true`) and system lines do not count. Codex: `payload.type` of `event_msg` is `task_complete` or `turn_aborted`. Lines before the first write of a resume (old conversation) are not counted. Nor is the line `claude --resume` adds by itself to close a conversation that was cut in the middle of a turn (model `<synthetic>`, `stop_sequence`, text `No response requested.`, not an API error; 2026-12-27): it can be read after the first write, and ended the owner's turn before it began. It is not posted either. The source only counts these (`ReplySource::take_turn_ends`), and the actor reports them with the internal event `AiEvent::ReplyMark{Bound|Unbound|TurnEnd}`. This event is not stored or sent and does not change `message.output` (it is used only for turn-taking decisions in the group room). The names of these items were chosen from the CLI source and local logs, but they have not been confirmed in every version: if the marker does not arrive, the 10-minute and 30-minute clocks in group room §6 pass the turn on.

Remaining risks: (a) If, after two Codex lanes have received the same text, one source ends before grouping, that file could be grouped with the same text by the other lane (the ended source's text is removed from the waiting list). (b) What the log sends in place of the screen: assistant text (API errors and limit messages are recorded by the CLI as `isApiErrorMessage` assistant records), and output of owner commands (Claude `<bash-stdout>`/`<bash-stderr>` and `<local-command-stdout>`/`<local-command-stderr>`, Codex `exec_command_end` with `source:"user_shell"`) is shown as code-block bubbles; CLI notices (Claude `system` `informational`, `api_error`, `away_summary`, level warning/error; Codex `event_msg` `error`, `stream_error`, `warning`) are shown as regular bubbles. Anything else that is visible only on the screen may not be visible while the log is grouped. The Codex item names have not been confirmed against an actual rollout (device verification needed). (c) Phone: for 1:1 AI rooms, three dots (`ai-working`) appear at the end of the conversation while `room.activity` is output (not quiet); for group rooms, the existing typing dots appear (after delivery and before the first output). `room.activity` is sent before the gate for screen output, so it continues to flow even while the log is grouped.

### 6.2 Server → client events (all `"v":1`)
| Event | Persistent | Payload summary |
|---|---|---|
| `room.state` | Only on phase change | `{roomId, kind:"ai", phase: validating/starting/awaiting_ready/active/ended/interrupted/failed, generation, sessionId, inputLocked, lease{mine, holderName?, expiresAt?}, pty{rows,cols}, access:"workdir", shell:bool, profileName}` |
| `room.create.failed` | No (requesting device) | `{stage, code, osCode?}` |
| `message.user` | Yes | `{messageId, deviceId, text or redacted:true, clientRequestId}` |
| `message.delivery` | Yes | `{messageId, state: queued/sent/failed/delivery_unknown}` |
| `message.delta` | No | `{messageId, text, replaceFrom?}` |
| `message.output` | Yes | `{messageId, origin:"cli", format:"plain", text ≤ 32 KiB, confidence:"normal"/"low", truncated}` |
| `screen.snapshot` | No | `{generation, rev, rows:[{i, text}], cursor, alt}` |
| `room.activity` | No | `{state:"output"/"quiet", sinceMs}` |
| `interaction.detected` / `approval.request` | Yes | PROTOCOL §4 format + `screenDigest` (detection area) |
| `interaction.resolved` / `approval.resolved` | Yes | `{requestId, state, deviceId}` |
| `lease.lost` | No | `{roomId, byDeviceName}` |
| `session.ended` | Yes | `{generation, exitCode?, reason: exited/killed/bridge_restart/identity}` |
| `stream.gap` | No | Reuse existing |

### 6.3 Approval round trip (CC F(83-92), §14)
```
CLI screen → detector/adapter → ApprovalEngine.create (source=pty_detected|cli_adapter|bridge)
  → interaction.detected / approval.request (persistent, to all devices with view on that room)
  → mobile selection: approval.response{requestId, selectedOptionId, actionDigest}  (for allow + signAllow, approval.sign comes first)
  → server check: principal, room ACL exec + device room.approve, lease, current generation/sessionId,
               not expired, option ∈ actual options, detection area screenDigest same as current screen (otherwise stale), CAS pending→consumed
  → server-mapped bytes (optionId→bytes) put into input queue
  → write worker write_input succeeds: sent ("Response sent" (「응답 전송됨」)) / over 5 seconds or error: delivery_unknown (no resend)
  → if the actor sees the detection area change within 5 seconds: handled ("CLI handled it" (「CLI가 처리함」)), otherwise unconfirmed ("Sent, handling not confirmed" (「전송됨, 처리 확인 안 됨」))
```
- States: `pending → consumed → sent → handled|unconfirmed`; on failure `delivery_unknown`; otherwise `stale` (process ended, generation changed, screen changed) and `expired` (default 300 seconds). Add `Handled` and `Unconfirmed` to `ApprovalState` in `approval.rs`.
- Crash boundary: `message.user` and `message.delivery{queued}` are persisted first, then written. On restart, every item without a final state is persisted as `delivery_unknown`.
- Reconnect: a pending request is in memory, the card reappears through replay, and its state is checked against `room.state`. If Bridge restarts, all of them become stale.
- Even if the CLI prints "the user has already approved", that is just output. Only the Bridge engine changes approval state.
- Signing (AI-D4): add `ChallengeKind::AiApprove = "ai.approve"`. Keep the approve-v1 signing input format as is and fill in the fields: `target` = profile name, `profileId/profileDigest` = execution profile, `cwd` = selected working folder, `text` = `rawExcerpt`, `requestId` = approval requestId, `keyId·hostKey` = "". Kotlin and Swift are changed to display the new kind, and test vectors are added.
- There is no automatic approval by default. Bridge cannot prevent what the CLI does without approval. This fact is written on the profile registration screen and in THREAT_MODEL.
- **Do not use chat text for open questions (SEC-PROC-12, 2026-12-11).** When a question that the server can produce answer bytes for is showing on the CLI screen (numbered menu, cursor menu, `Press Enter`, y/n on a cursor line, i.e., one whose card has options), text input whose turn has come (1:1 `message.send`, group room lane delivery, input of a task run) is not written, and becomes `message.delivery{failed, reason:"interaction_pending"}` (not put back in the queue; the owner resends after answering the card). The decision is made just before writing (`hand_over`, inside the room lock): a question that has been detected and is showing, or even one not yet a card (§6.1 `DETECT_SETTLE`) but found on the current screen as the same kind of question. Keys (`message.key`) and card answers pass through as they are. A profile with detection turned off (`detectors: off`) and shell rooms do not look for questions, so this protection does not apply to them. Cards without options (y/n that the server cannot build an answer for) can still be answered with text as before. A numbered menu is treated as a menu even when item lines wrap onto the next line past the CLI width (indented to the label column), and if a key guide line (such as `enter continue · esc skip`) is below the menu, it is treated as a menu regardless of cursor position (full-screen CLIs hide the cursor and leave it anywhere). The answer to a numbered menu is only one digit (no Enter).

### 6.4 Client → server (AI room)
| type | payload | Permission (device / room ACL) |
|---|---|---|
| `room.create` | `{profileId, name, cwdIndex?}` | `room.create` / — |
| `room.ready` | `{roomId, generation}` | `room.write` / `connect` |
| `room.start` | `{roomId, resume:bool}` | `room.write` / `connect` |
| `room.stop` | `{roomId}` | `room.write` / `connect` |
| `message.send` | `{text ≤ 16 KiB, secret?:bool}` + envelope `roomId` | `room.write` / `exec` + lease |
| `message.key` | `{roomId, key}` | `room.write` / `exec` + lease |
| `room.resize` | `{roomId, rows, cols}` | `room.write` / `exec` + lease |
| `lease.acquire` / `lease.release` | `{takeover?:bool}` | `room.write` / `exec` |
| `approval.response`, `approval.sign` | Existing | `room.approve` / `exec` |
| `interaction.input` | `{interactionId, optionId}` or `{interactionId, text}` | `room.write` / `exec` + lease |
| `history.page` | `{roomId, beforeSeq, limit}` | `room.read` / `view` |
| `room.delete` | Existing | Existing |

For every command, the envelope `roomId` and the payload `roomId` must be the same (if they differ, `proto.invalid`).

## 7. Mobile AI room screen scope (E9)

| File (planned) | Content |
|---|---|
| `lib/protocol/rooms.dart` | Add `RoomKind.ai('ai')`; unknown kinds are hidden from the list |
| `lib/protocol/ai_events.dart` | §6.2 parser (`StrictJsonReader`, limits) |
| `lib/session/sync_client.dart` | hwm, `historyEpoch`, replay and snapshot, empty gap detection. Memory cache only |
| `lib/session/ai_room_model.dart` | Phase, lease, queue state, message list (merging deltas), draft |
| `lib/ui/screens/ai_room_screen.dart` | Chat format: CLI messages on the left, my messages on the right. In-progress messages show a cursor. At the top: profile name, phase, "Working folder specified · not isolated" (「작업 폴더 지정 · 격리 아님」) badge, shell badge, lease indicator |
| `lib/ui/widgets/terminal_screen_view.dart` | Fixed-width view of `screen.snapshot`. Automatically expands in screen mode |
| `lib/ui/widgets/key_bar.dart` | Enter, Esc, ↑, ↓, Tab, Ctrl+C, y, n |
| `lib/ui/widgets/interaction_card.dart` | Detected: "Detected input request (not verified)" (「감지된 입력 요청 (검증 안 됨)」), original text, actual options, "Type directly" (「직접 입력」). Verified: reuse existing `approval_sheet.dart` and signing |
| `lib/ui/widgets/delivery_chip.dart` | Waiting / Response sent (「응답 전송됨」) / CLI handled it (「CLI가 처리함」) / Handling not confirmed (「처리 확인 안 됨」) / Delivery uncertain, not resent (「전달 불확실(다시 보내지 않음)」) / Expired (「만료」) / Invalid (「무효」) |
| `lib/ui/widgets/safe_markdown.dart` | Own subset: paragraphs, headings, lists, bold/italic, inline code, code blocks. No HTML or images. Links appear as text only; tapping offers only the full URL and copy |
| `lib/ui/screens/ai_room_create_screen.dart` | Profile selection, working folder selection, name. On the awaiting_ready screen, look at the first output and "Confirm start" (「시작 확인」) |
| Draft (H6) | If the connection is lost or input is locked, do not send; keep as a draft. No automatic sending |
| Secret input | Existing `secret_input.dart` rules as is, `message.send{secret:true}`, not recorded |

Out of scope (v1): attaching files and images, push notifications, offline record cache, simultaneous screens for multiple rooms.

## 8. Isolation display principles (F1~F6, ADR-0003)

- Until real OS, container, or VM boundaries and escape tests (SEC-ISO-*) exist, do not use "Restricted", "Workspace", "restricted mode" (「제한 모드」), "isolated" (「격리됨」), or "sandbox" (「샌드박스」) anywhere: GUI, CLI, mobile, documents, or the homepage. The only display is **"Working folder set: not isolated, runs with this PC's user account permissions" (「작업 폴더 지정: 격리 아님, 이 PC 사용자 계정 권한으로 실행」)**.
- Full Access and working folder designation currently behave the same in practice, so they are merged (ADR-0003 updated).
- Do not quietly switch to another mode on the grounds that isolation is not possible. Admin/root execution is already rejected at the daemon stage.
- Fix this with a test (SEC-ISO-LABEL): zero banned words in `admin-view/src/text.rs` and in the mobile text files.
- Implementing F1~F6 (AppContainer, Restricted Token, bubblewrap·Landlock, a separate macOS user, Docker·VM) is a separate design.

## 9. Slices

Common rules: during development, test only the crates that changed. Run the full test suite once at the end. Change only one slice of `Cargo.toml` and `Cargo.lock` at a time. Keep temporary files and builds on the D drive only. Linux checks are run in a Docker container on the D drive; macOS checks are run on the owner's Mac.

| # | Content | Crate / files | Risk | Owner |
|---|---|---|---|---|
| S0 | Finalize documents and protocol: PROTOCOL (AI room), THREAT_MODEL T43~T55, SECURITY_REQUIREMENTS IDs, ADR-0003 update | `docs/*` | Low | implementer |
| S1 | Pure logic for execution profiles: spec, validation, shell classification, digest, loosening rules, state | `bridge-rooms/src/exec_profile.rs` etc. | Medium | senior-coder |
| S2 | Executable identity check: canonical, open-handle hash, fileId, mode check, post-execution image, cwd check | `bridge-os/src/exe_identity.rs` | **High** | senior-coder |
| S3 | bridge-pty hardening: `env_clear` + default environment, cwd pre-check, identity check callback, converter exposure API, key table, user text sanitization | `bridge-pty/src/*` | Medium | implementer (standalone review) |
| S4a | store schema 5: `exec_profile`, `RoomRecord.kind="ai"`·`cwd_index`, migration, audit kinds | `bridge-storage` | **High** | senior-coder |
| S4b | `history.db`: key derivation, worker, group commit, epoch·checkpoint, retention and deletion, page query | `bridge-storage/src/history.rs` | **High** | senior-coder |
| S5 | PC management: execution profile admin commands, re-approval diff screen, shell and risk confirmation words, CLI commands | `bridge-admin`, `bridge-daemon/src/admin`, `admin-view`, `apps/desktop`, `bridge-admin-cli` | Medium to high | senior-coder (protocol·daemon) / implementer (screens) |
| S6 | Daemon AI room core: creation state machine, room actor and write worker, input queue, lease, shutdown lock, restart, emergency block and revoke hooks, limits, dispatch connection | `bridge-daemon/src/rooms/ai/*` | **High** | senior-coder (standalone review) |
| S7 | Sequencer and replay: persistent events, send after commit, `hello`·`sync.*` epoch, snapshot, ACL filter, `history.page` | `bridge-daemon`, `bridge-protocol` | **High** | senior-coder |
| S8 | Output assembly and detectors: line·screen classification, confirmation rules, delta·output·snapshot, activity, 3 detectors | `bridge-pty/src/{assemble,detect}.rs` | Medium to high | senior-coder |
| S9 | Approval round trip: connect ApprovalEngine, screen digest stale, sent·handled·unconfirmed·delivery_unknown, `ai.approve` | `bridge-security`, `bridge-rooms`, `rooms/ai/*` | **High** | senior-coder (standalone review) |
| S10 | Mobile protocol and session: `RoomKind.ai`, parser, sync client, AI room model, draft, Kotlin·Swift approve kind | Dart/Kotlin/Swift | Medium to high | senior-coder |
| S11 | Mobile screens: AI room, key bar, terminal view, interaction cards, delivery status, creation screen, safe Markdown | Dart UI | Medium | implementer |
| S12 | Finish security tests, record SECURITY_TEST_RESULTS, **full test suite once** | All | — | reviewer + implementer |

**S6 required:** (a) `exec_apply` must end a running AI session when it performs disable/update/reapprove/mark, (b) a restored Approved profile must also re-check `open_and_hash`·`open_entry_file`·`snapshot_of` (size·fileId) immediately before start; passing `startable` alone must not allow execution.

Order: S0 → S1∥S2 → S3 → S4a → S4b → S5 → S6 → S7 → S8 (can run in parallel with S6) → S9 → S10 → S11 → S12. Change only one slice of bridge-storage at a time.

## 10. Security threats and tests

### 10.1 Threats (additions to THREAT_MODEL)
| # | Scenario | Defense | Residual |
|---|---|---|---|
| T43 | After approval, the executable, link, or entry script is swapped | digest, open-handle hash, no sharing, image comparison after execution, kill before input on failure | Very short window between handle and execution (Unix); on Windows, cwd cannot be verified after execution |
| T44 | `.cmd` executed through PATHEXT substitution (N2) | `.exe` only, no deletion while a handle is open, comparison after execution | — |
| T45 | cwd replaced with HOME (N1) | Pre-check and handle, post-execution check on Unix | Windows relies only on the handle |
| T46 | Bridge environment variables leak (N3) | `env_clear` + only declared ones | Declared `env.pass` values are visible to the CLI and its child processes |
| T47 | Phone specifies path, arguments, or environment | No such fields in `room.create`; unknown fields rejected | — |
| T48 | Paste injection of end-of-paste or control sequences via user message | Control characters removed; keys only from the server table | The CLI interpreting text as commands |
| T49 | Another device inputs at the same time and moves the approval screen to the wrong place | lease, queue serialization, screen digest stale | Takeover by the same owner |
| T50 | Fake approval or "already approved" inside output | Output is data; detection is Detected only; screen-area digest | The user trusts a Detected card and allows it |
| T51 | Output flood or escape-sequence bomb | bounded channel, vt100 state machine, message 32 KiB, snapshot ≤ 4 Hz | CPU usage |
| T52 | Runaway process creation | Bridge 8 / device 4, 4 starts per minute per device | — |
| T53 | history.db rolled back or deleted | epoch·checkpoint, records not used for permission decisions | Loss of records for the rolled-back period |
| T54 | CLI keeps acting after emergency block | Display, separate termination | The CLI's own actions |
| T55 | Renamed shell used to evade shell classification | PC-only registration | Owner's actions |

### 10.2 Tests (added to SECURITY_REQUIREMENTS)
**SEC-PROF**: 01 content fields (path, hash, arguments, environment, folder, access, conversion, approval, ready policy) are included in the digest (every variant that changes only one field yields a different digest; fixed vectors). Name, requestedPath, size, fileId, and default PTY size are outside the digest but appear in the re-approval list. 02 After approval, binary changed → start refused. 03 Symlink target changed → refused. 04 Replacement attempt between hash and spawn (Windows: deletion or rename fails; Unix: mismatch after execution → kill, 0 bytes of input; Unix ctime is a coarse clock, so changes within the same tick cannot be seen, and only the owner and root can write, so size and hash are checked separately). 05 Windows `.cmd/.bat/.ps1` and paths with no extension are refused at registration. 06 Unix setuid/setgid, group- or other-writable files, parent folders → refused. 07 Shell classification table; `sudo` and similar refused; shell cannot be activated without the confirmation word. 08 `executable`, `args`, `env`, or `cwd` fields in `room.create` → `proto.invalid`; `cwdIndex` out of range refused. 09 Child environment = default list + declared items. 10 Nonexistent cwd → failure (does not run from HOME).

**SEC-PROC**: 03 Control characters removed; `ESC[201~` cannot be injected. 04 Queue limit → `room.busy`. 05 Process limit and start rate. 06 Emergency block → input refused, queue invalidated, CLI kept running (displayed). 07 Bridge restart → `interrupted`, no automatic execution. 08 Write blocked → `delivery_unknown` after 5 seconds, no blocking of Tokio threads. 09 Child token is not admin / euid ≠ 0. 10 100 MB output with a slow phone → memory limit, `stream.gap` and snapshot.

**SEC-AUTHZ**: 02 Table test of room ACL for every AI command. 03 Phone cannot grant ACL. 04 lease (non-holder refused, takeover audited, revoked device released). 05 replay and `history.page` exclude rooms without `view`, and mid-stream revocation is reflected. 06 Responses from devices without `room.approve` or `exec` are refused. 07 Mismatch between envelope and payload `roomId` is refused.

**SEC-APPR**: 09 Screen digest change, generation change, or process end → stale. 10 `delivery_unknown` is not resent; unfinished items after restart → unknown. 11 Approval text or JSON in output does not change state. 12 `ai.approve` signature is bound to profileDigest, generation, and text digest; allow without signature refused.

**SEC-SYNC**: 01 seq stays monotonic across restarts; send after commit. 02 Duplicates, reversed order, or empty gaps → client resync. 03 history rolled back → new epoch → snapshot.

**SEC-CONV**: 03 Does not respond to DSR or queries sent by the child process. 04 Mobile Markdown: HTML and images are not interpreted, links are not opened automatically.

**SEC-ISO-LABEL**: Zero banned words (PC GUI, CLI, and mobile text).

## 11. Risks and mitigations
| Risk | Mitigation |
|---|---|
| TUI CLIs (e.g., Claude Code) do not assemble lines well | Default to screen mode and the key bar to guarantee use. Improve through the adapter PoC (AI-D12) |
| Re-approval burden with every auto-update | Keep the re-approval screen short (previous/new hash and path). Fixing the signer is a follow-up |
| store schema 5 cannot be reverted | Release notes, migration fault tests, tests on all three OSes |
| Conflict with `rooms/live.rs` (5,324 lines) | AI goes in a separate `rooms/ai/` module. Sharing is limited to a `RoomsState` field and one dispatch point |
| Daemon async runtime blocked | PTY read, write, and conversion use std threads, SQLite uses a worker, and all channels are bounded |
| Wrong input due to ambiguous detection | Only the 3 detectors, Detected display, screen digest stale, no automatic approval by default |
| No macOS verification | Display "unverified" until tested on the owner's Mac; release prohibited |
