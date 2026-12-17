> Status: **Design proposal, not yet implemented** (2026-12-02). Only the code was read; no build or test was run. Basis documents: §4, §5, and A14~A30-가 of `admin-ipc-and-gui.md`, appendices 5~7-나 of `storage-rollback-and-acl.md`, `RECOVERY.md`, and the public API of `crates/bridge-admin`. **If this document differs from them, follow the appendices of `admin-ipc-and-gui.md`.**

# PC management GUI design (`agettalk-desktop`)

## 0. Summary
- The location is `apps/desktop`, using eframe 0.37 and glow. The code that decides what to show on screen lives in a **view-model crate** (`crates/admin-view`) that does not depend on egui. egui only draws the results.
- The GUI connects to an already running Bridge. If no Bridge is connected, the owner's [Start Bridge] (「Bridge 시작」) button launches `agettalk-bridge.exe` next to the GUI as a separate process (§5 B, implemented 2026-12-03).
- The GUI does nothing automatically. The emergency block button is never disabled in any state.

## 1. Rules that must be followed
| Rule | Basis | How the GUI follows it |
|---|---|---|
| Emergency block must always be sendable | A25, A30.7 | The block button in the global bar has no disabled state. The safety worker sends `transport::lock_now` on the first frame, so it works regardless of session, status query, or version |
| Do not write "not confirmed" as "not run" | A15, A20, `ChangeResult`, `ActionState` | Display `NotSent`, `NotRun`, `Answered`, `AnsweredEarlier`, and `Unconfirmed` with different wording (§6). Do not use the word "failed" |
| Do not act automatically | A21 | Timers, warnings, and reconnection code have no path that sends change commands. Verified by tests (§10) |
| Forced shutdown shows all warnings and requires confirmation by typing | A14, A15, A28 | All 7 parts of `ForceWarningScreen` are shown, and a confirmation phrase is typed. The result shows the exit code |
| Abandon after confirmation | A30-가 | If shutdown does not finish even though there are no unsaved items, the owner confirms and then it ends with exit code 5 |
| Status warnings | A26, A30.4, `Health` document | Follow the 5-minute rule. When recommending a restart, say to disconnect the network first. Do not write "normal" when there is no warning |
| Exit codes and recovery guidance | RECOVERY, appendices 5·6 | Explain the meaning of each exit code. If startup is refused, guide to `agettalk-bridge recover` |
| Pairing approval is tied to the values shown | §1, §5, A30.3(f) | All 6 fields of `Shown` are displayed on screen, and the exact values at the moment the owner clicks are sent as-is |

## 2. Structure
```
┌ agettalk-desktop ─ UI thread: only updates the model and draws (no I/O) ───────────┐
│  egui screen  ←  AppVm (crates/admin-view, no egui, time passed in as an argument)  │
└──────┬──────────────────────┬─────────────────────┬────────────────────────┘
  control worker         safety worker          launcher worker
  Session·polling·Action    lock_now only (separate thread   daemon launch, child exit code,
  one StateLog shared      · runtime, merges into one slot)     open recover console
       └────────── named pipe (bridge-admin) ─────┘
```
- `StateLog` exists once per process. It is created in `main` and passed to every `Session::open` that the control worker opens. The safety worker does not use sessions.
- Each owner action has one `Action`. The `Action` is held by `AppVm` and is not changed when reconnecting or when the daemon restarts. **It is never automatically resent.** When the app is run again, the outcome of a previous attempt cannot be known, so nothing is shown for it.

## 3. Screens
```
┌──────────────────────────────────────────────────────────────────────────┐
│ [■ Remote access emergency block  Ctrl+Shift+L]  ■ Blocked #4 · saving to disk     │ ← global bar
│ Connected · checked 1 second ago · admin channel: no known issues · ▲ warnings 2   │   (outside scrolling / dialogs)
├─────────────┬────────────────────────────────────────────────────────────┤
│ Status      │                                                            │
│ Devices     │                (selected screen, scrolls)                  │
│ Pairing     │                                                            │
│ Audit log   │                                                            │
│ Shutdown    │                                                            │
│ Warnings (2)│                                                            │
│ Help·recovery│                                                           │
│ ─ SSH·DB ─  │                                                            │
│ Connection profiles│                                                     │
│ SSH keys    │                                                            │
│ Host keys   │                                                            │
│ Approval keys│                                                           │
│ SSH·DB rooms│                                                            │
└─────────────┴────────────────────────────────────────────────────────────┘
```

### 3.1 Global bar
- **The block button** works with a single click. Blocking is the safe direction.
  - It can be pressed even if the connection is lost, the version differs, the server cannot be trusted, or the mode is unknown. It can also be pressed while a dialog is open.
  - Repeated presses are merged into the safety worker's single slot.
- **Result display**
  - If `Confirmed`, use the wording matching `persistence`.
  - `NothingThisTime`, `Unconfirmed`, and cases with no response within 2 seconds are all shown as "not confirmed," with guidance to disconnect the network.
  - A confirmation sent by a previous instance is shown as "confirmed by the previous Bridge," and the status is read again.
- The block status line is built from the `LockView` of the most recent snapshot. If the status could not be read, it shows "unknown whether blocked."

### 3.2 Status (home)
```
 Bridge             "Living room PC" · 127.0.0.1:18443 · server key sha256:12ab…ef
 Emergency block    ■ Blocked (#4) — blocked now. Saving to disk.      [Release block…]
 Connection         Registered devices 2 · connected devices 1  (not the last connection time)
 External access    Turned on and off on the network screen (off by default). Current status and connection address are shown on the network screen.
 Shutdown stage     Running   |  Shutting down: reason for waiting ▸ unsaved changes, other reason (1)
 Unsaved blocks/revocations  0 (as of 1 second ago)  /  unknown
 ⓘ The current development build can only connect within this PC. Normal phone pairing is not yet available.
```
- **Release block** (「차단 해제」) can only be done from the dialog on this screen.
  - The dialog shows the block number visible on screen. The checkbox ("I have checked the device list") starts unchecked.
  - The default button is Cancel, and pressing Enter does nothing.
  - The epoch sent is **the value from the snapshot seen when the dialog was opened**. If the snapshot changes or the state becomes stale, the dialog is closed.
- An unknown `ExitBlocker` is shown as "other reason" and is not omitted. Even if the list is empty, do not write "can shut down."

### 3.3 Devices
- **Open:**
  - Name: enclosed in quotes on a separate line, and labeled "name sent by the phone (not verified)."
  - Short ID and fingerprint, platform, serial number.
  - Registration, expiry, and revocation times.
  - Permission (read-only), connection count, revocation save state, hidden duplicate count.
- The name is re-checked with `bridge_protocol::text`, and rejected characters are shown in the form `U+XXXX`.
- 50 items are shown per page. When `devicesRevision` changes, it is read again from the beginning.
- The **revoke** dialog shows the full device ID and fingerprint. Confirmation is tied to that ID, not to the list row. The result shows `revokeApplied` and the save result (`revoked`, `alreadyRevoked{save}`, not saved, unknown).

### 3.4 Pairing
The steps are: start → QR and remaining time → "waiting for phone response" → SAS confirmation → approving → result.
```
 Pairing request   session 3f2a… · request 9c1d… · time remaining 1:11
 Name sent by the phone (not verified):
   "Pixel"
 Platform: android     device key fingerprint: sha256:ab12 cd34 ef56 …
 ┌─────────────┐  ① Type this code into the phone directly.
 │   012 345   │  ② Check that ‘Match’ appears on the phone.
 └─────────────┘  ③ Approve only when they match.
 [ ] I directly confirmed that ‘Match’ is shown on my phone.
 [Reject]                                [Approve]  ← disabled before the box is checked and for 1 second after the SAS is shown
```
- **Approve only the values shown**
  - All 6 values of `Shown` (sessionId, pairingId, sas, fingerprint, name, platform) are **all displayed on screen**, and the displayed values are passed as-is to `pairingApprove`.
  - In the following cases, the checkbox is turned off and the 1-second delay restarts from the beginning: when any one of the 6 values changes, or when the session, connection, or instance changes.
  - When a `pairingChanged` response arrives, the values are cleared and the owner is asked to confirm again from the beginning.
- **Display of QR and SAS**
  - The QR is shown only in the `open` stage, and the SAS only in the `pending` stage.
  - In the following cases, both are cleared: expiry, lock, cancellation, shutdown, change of connection or instance, navigation to another screen, window minimization.
  - The QR is drawn as a shape, and its content is not passed to AccessKit. The clipboard is not used.
- Result wording follows §6. For example, `registeredAwaitingCollection` does not mean "connected."

### 3.5 Audit log
- `auditList` may write during storage recovery, so it is **classified as a change command** (A24). For that reason it is not read periodically. Each time the owner presses [Load recent records], it is sent as a new `Action`.
- When a `storageBusy` response arrives, write "The storage is busy, so it could not be read now."
- Always show the notice "Only 5 kinds of events are recorded, and this is not a full access log."

### 3.6 Shutdown
```
 [Shut down Bridge (normal)]  → disconnect the network first, then wait for saves.
 Stage: shutting down (waiting to save) · unsaved blocks 1, revocations 2 (pending 1, notSaved 1, unknown 1)
 Reason for waiting: unsaved changes · running operations (approvals 1)
 [Retry save]        [Forced shutdown…]        [Shutdown does not finish: confirm and shut down…]
```
- **Normal shutdown** (「정상 종료」)
  - Sends the session's `shutdown` as a new `Action`. If the versions differ, `stop_gracefully` is used.
  - [Retry save] (「저장 다시 시도」) also sends `shutdown` again. Because it is a new action by the owner, a new `Action` is used.
  - If `SavingStopped::Stopped`, this button is hidden, and it is noted that retrying will not help.
- **Forced shutdown** (「강제 종료」): the button is shown only when `Reply::force_warning()` is `Ok`.
```
 ┌ Forced shutdown — unsaved changes may be lost ──────────────────┐
 │ ▲ Unsaved blocks may be released.                              │ risk ×4
 │ ▲ Revoked devices may be able to connect again.                │
 │ ▲ The results of running writes are unknown (they may finish just before shutdown). │
 │ ▲ Forced shutdown saves nothing, and audit records may not remain. │
 │ Counts by type/state / items (up to 50, N others) / running operations / save interruption │
 │ Confirmation targets: uncertain results · protection info behind · missing rejection records n (+possible m) · shutdown work error │
 │ Reference (not a confirmation target, read at 12:03:41, may have changed): observed …   │
 │ To confirm, type: FORCE 0412   [__________]                            │
 │ [Cancel](default)                                   [Forced shutdown](disabled until typed) │
 └────────────────────────────────────────────────────────────────────────┘
```
  - The VM's `ForceScreenRecorder` implements `ForceWarningScreen`, receives all 7 parts, and egui only draws those values.
  - Each time the state is received, `ShownWarning::check(&log)` is called. If the state has changed, the dialog is closed and "The state you were shown has changed. Check the new state" is written. It is also checked once more immediately before confirming.
  - The typed phrase is the same as the CLI: `FORCE <revision 끝 4자리>`. It is sent once and is not resent automatically.
  - **Result wording**
    - `Committed` or `CommittedEarlier`: "Forced shutdown has been confirmed. The Bridge will end with exit code 3 shortly (this does not mean it has ended yet)."
    - `Refused`: "Forced shutdown did not happen: reason"
    - `Unconfirmed`: "Could not confirm whether forced shutdown happened."
    - If the daemon was run by the GUI, the actual exit code is also displayed (§5).
- **Abandon after confirmation (abandon, A30-가)**
  - Conditions for showing the button: shutdown is in progress, there are 0 unsaved items, and one of the following applies.
    - `ShutdownFailed` is present.
    - `StoreClosing` has been **observed continuously for more than 30 seconds.**
  - The dialog shows both concerns and exitBlockers and requires typing `ABANDON <4자리>`. It states: "It ends with exit code 5 (result uncertain). The results of running writes are unknown."
  - This feature is enabled only after a `shutdownAbandon` command is added to bridge-admin and the daemon (G7).

### 3.7 Warnings
| Source | Display |
|---|---|
| GUI could not read the status | "Could not check the Bridge status. This does not mean ‘normal’." |
| `adminChannel.problem = none` | "Admin channel: no known issues (this is not a guarantee that there are no issues)" |
| `uncertain` (sent by the server after two consecutive checks) | "The admin channel may be slow or not responding. If emergency block is not confirmed, disconnect the PC's network connection." |
| `proven`, `lostInstances > 0` | "N admin channel connection slots have been permanently lost. Emergency block may not be received. It can only be recovered with a normal restart." |
| `restartAdvised` (5-minute rule) | "Stopped for more than 5 minutes. ① First disconnect the PC's network connection. ② On the ‘Shutdown’ screen, check unsaved blocks and revocations. ③ Then shut down the Bridge normally and restart it. Do not end it with Task Manager." |
| `SavingStopped::Stopped` | "Saving has stopped (permanent error). Retrying or restarting will not fix it. First disconnect the network and follow ‘When saving has stopped’ in Help." |
| `protectionBehind` | "The save succeeded, but the protection information that prevents restoring earlier data could not be updated." |
- Warnings remain on screen until they disappear in the next state. They are also shown on other screens as "▲ warnings N" in the global bar. No code runs anything because of a warning.

### 3.8 Help and recovery
- **Daemon exit codes**: the actual values can be known only when the GUI ran the daemon.

| Code | Message |
|---|---|
| 0 | Normal shutdown. Blocks and revocations were all saved. This does not guarantee that the next startup will succeed. |
| 1 | The Bridge could not start. Service and pairing did not open. The cause is shown only in the console. Run again with [Start from console], or run `agettalk-bridge recover`. |
| 3 | Forced shutdown occurred. Saving is not guaranteed. **First disconnect the network**, then after restarting, check the device list and block state. |
| 5 | There are changes that were not saved or whose save status is unknown (including after confirmed shutdown). **First disconnect the network**, then follow ‘When saving has stopped’. |
| 6 | Blocks and revocations were saved, but the protection information was not updated. The next startup may be refused. Keep the folder as it is and do not replace it with an earlier copy. |
| 7 | When the last state is `RecordsMayBeMissing` or unknown: some records from this run may not have been saved. **First disconnect the network**, then after restarting, check the device list and block state. When `AuditEntriesOnly`: only some audit records of rejected pairings are missing. Blocks, revocations, and approvals were saved. |
| 101, 0xC0000409 | Stopped due to an internal error. Changes being saved may have been lost. **First disconnect the network** and check. |
| 4, others | Unknown exit (it may have been ended externally, e.g. by Task Manager). Check as for 3. |
- If the daemon was not run by the GUI, show "exit code unknown," and show the last `ShutdownMeaning::daemon_exit_code()` as the "expected code."
- **If startup is refused**, guide the owner to `agettalk-bridge recover`.
  - This command runs only in an interactive console; if piped or connected to a file, it ends with code 2. So the GUI does not run it directly; it opens it only in a new console window (G6).
  - recover exit codes:

| Code | Meaning |
|---|---|
| 0 | FORGET completed |
| 1 | Could not judge, or the same refusal as at startup |
| 2 | Not a console |
| 8 | Confirmation phrase not typed. Also the case when the console window is closed before the answer is read (while looking at the folder or waiting for the question). Nothing changed |
| 9 | FORGET did not finish, or the result is unknown. Also the case when the console window is closed after the answer is read (while FORGET is running) |
| 10 | Nothing to do |
| 11 | Owner review required (revert to the latest copy or start over from the beginning) |
| 101 | Internal error |
  - Shows a summary of steps 1–5 of "When saving has stopped" in RECOVERY.md. The step to disconnect the network is always placed first.

### 3.9 SSH·DB settings (connection profiles, SSH keys, host keys, approval keys, rooms) — implemented 2026-12-03
- Five screens under the menu "─ SSH·DB ─". Decisions are made in `config` (lists and dialogs) and `profile_form` (profile form) in `admin-view`; drawing is in `apps/desktop/src/ui/{config,config_dialog}.rs`.
- **Lists are read-only** (`profilesList`, `sshKeysList`, `hostKeysList`, `approvalKeysList`, `roomsList`). They are read from the control worker only when entering the screen, on [Reload] (「다시 읽기」), and after the result of a change on that screen arrives. Lists read from another Bridge run are discarded and read again. If a reload is requested during a read (for example, when a change result arrives), that read and any pages that follow are discarded on arrival and read again from the beginning, so pages from before and after a change are not mixed. Rows of a list read from a run different from the current one are greyed out, and their target (`ConfigTarget`) carries the run it was read from, so if the run differs the dialog does not open. If a screen's last change has no response yet or is unconfirmed, that screen does not accept new changes.
- **All changes go through one dialog** (`Dialog::Config`, the same rules as other risky dialogs: it closes if the state is more than 5 seconds old or the run changes; Esc cancels, Enter is ignored, no automatic focus). The confirmation phrases are the same as the CLI (`config_run.rs`).
  - Profile register/edit: `yes`. If PostgreSQL channel binding is relaxed to `if-offered`, the 4 CLI warning lines are shown and `if-offered` must also be typed. **Edit** shows, for each item that changes, the current value → the new value side by side, and each loosening found by the same rule as the daemon (`bridge_rooms::profile::loosenings`; the daemon's `narrows` also uses this function) is shown one at a time (removing read-only, adding logging, relaxing channel binding, removing/adding/changing TLS certificates, changing the TLS server name, adding/changing/removing tunnels, changing target, DB name, DB kind, authentication, or production/development classification). If there is at least one loosening, or if the current value is unknown, `완화` must also be typed (the CLI `profile update` also reads the list and asks in the same way). If a new TLS certificate file is selected, it is shown as a change even if the contents are the same (the GUI does not know the file contents, which is the safer side). When register or edit ends with `configSaved`, the form is closed. Disable (cannot be undone): the full profile ID. There is no command to re-enable.
  - Importing an SSH key: only an absolute path on the PC (the CLI rules and the daemon's path rules are displayed on screen). The passphrase is not asked for, and the encrypted file is sent as-is. There is no confirmation input; the dialog's button is the confirmation (same as the CLI). A dialog button that has nothing to type becomes enabled only 300 ms (`ARM_DELAY`) after it is first drawn, so that the second click of a double-click does not count as confirmation. Delete: the full key ID; if `inUse`, the button is disabled and the reason is shown.
  - Trust a host key: the fingerprint is shown **in full** and the **last 8 characters** must be typed. Forget (both trusted and pending): `host:port`. The daemon forgets **all** keys for that address, so the dialog shows the trusted and pending counts from the list, and when rejecting a pending key while a trusted key exists, it emphasizes "the existing trusted key will also be deleted."
  - Approve an approval key: pending keys only. The 6-digit code from the phone + `yes`. The code field is drawn masked (●), and the input is handled only as a `Zeroizing` buffer in GUI state (up to `UiAction::SetConfigTyped`); when the dialog closes (confirm, cancel, stale state, or run change), it is cleared. Each dialog gets a newly assigned field ID, and after closing, egui's state for that field (**including undo history, which holds a copy of the text**) is cleared. What remains: copies held temporarily by the egui and platform layers (text layout, accessibility, input events) cannot be overwritten with zeros, only released. The limit of 5 wrong entries is counted by the daemon (after 5 attempts, `tooMany` is shown with the message "register again from the phone" (「휴대폰에서 다시 등록」)). A pending key shows its expiry time (24 hours after registration) and the remaining time. Revoke: the full device ID.
  - Delete a room: the full room ID.
- **Profile form checks use the same rules as the daemon**: value formats use the wire types and CLI rules and wording, and the two shape rules (SSH has no DB name or tunnels; a TLS server name needs a certificate, and keeping it only when one is registered) are the same as the daemon's `profile_input`/`plan_profile`; the rest goes through `bridge_rooms::profile::validate_spec` (the very function used by the registry's create/update). Whether keys have been imported and the TLS file contents are checked only by the daemon.
- No secrets are in GUI state (no password or key passphrase fields). All values sent by the daemon and all typed input pass through `text::safe_name` (control characters, bidi, all `Cf`, U+034F, and U+2028/2029 are shown as `U+XXXX`).
- **During an emergency block**, the daemon refuses, before writing, changes that widen settings (profile registration, edits that do not only narrow, host key trust, approval key approval, SSH key import, room creation from the phone and approval key registration) (`configLocked`, not started). Disable, delete, forget, revoke, and edits that only narrow are allowed. The GUI disables those buttons and shows the reason, and any such dialog that was open is closed when the block arrives.
- The result is "complete" only for `configSaved`; the rest is exactly the §6 wording.

### 3.11 Network and device permissions — implemented 2026-12-03 (gap audit P0 #1·#2)
- **[Network] (「네트워크」) screen** (under [Help·recovery] (「도움말·복구」) in the menu): shows the settings saved via `networkGet`, the current private address candidates of this PC, the running state (`loopbackOnly`, `lan`, `addressMissing`, `refused`, `bindFailed`, `notUsed`), and "takes effect after restart". `addressMissing`, `refused`, and `bindFailed` are emphasized (`bindFailed`: "Could not open the saved address/port, so it is only receiving on the default port inside this PC. Save a different port or address and restart.").
  - **Turning it off takes effect on restart**: if the running Bridge is receiving on the same network (`lan`) and the connection is turned off, the screen and the dialog warning (outside scrolling) state "Devices on the same router can connect until restart" and "To block immediately, use emergency block (immediately disconnects all connections)".
  - **When the save result is unknown** (`configSaveUnknown` or no response, for a save this window sent to that run): the screen shows "Unknown whether it was written to disk". For a save that turns off a connection, even if the saved value looks the same, it can be sent again even if earlier changes on that screen were not confirmed. A save that turns it on is still blocked, and the dialog treats the previous value as "off" and requires typing `같은 네트워크`. It is cleared when a `configSaved` reply for the same settings arrives.
  - Form: server name (blank for default), service and pairing ports, [Accept phone connections on the same network (home router)], candidate address radio buttons. If the saved address is not among the candidates, it is shown separately as "(not on this PC now)" and is not treated as selected.
  - Form checks are the same as the daemon's `saved_ok` (name rules, port 1024 or above and different, and to turn on, one of the current candidates).
  - When turned on, the 4 warning lines (other devices on the same router; filtering sources before TLS and the limits; no port forwarding; firewall "private network" only) and guidance on firewall, source NAT, and restart are shown.
  - [Save…] (「저장…」) → dialog. Shows, for each item, current value → new value. Turning on the same-network connection anew, or changing the address or port while it stays on, requires typing `같은 네트워크` as is, and two short warning lines are shown outside the scroll area. Turning off, and changing only the name while on, require only the button (enabled after 300 ms).
  - Saving while it is on is blocked during an emergency block (button disabled; the daemon also refuses with `configLocked`). If it is the same as saved, the button is disabled.
  - **Internet access (owner decision 2026-12-08, actual toggle):** a [Accept phone connections from the internet (outside the router)] checkbox (default off) and [External address] (public IP or DDNS name). When turned on, it shows 4 lines of security guidance (internet exposure is the owner's responsibility; pairing approval, mutual TLS, and the limits remain unchanged; port forwarding is done by the owner directly; external address and NAT loopback). The dialog requires typing `인터넷 접속` as is when turning it on or when changing the external address or port while on (if same-network is also turned on, both phrases, internet first), and shows two short warning lines. Turning it off while running (`external`) shows "Connectable from the internet until restart; to block now, use emergency block and close port forwarding." The running state card shows the listening address and TLS state (mutual TLS, server key fingerprint).
  - **Windows firewall (owner decision 2026-12-07):** Only after a save that turns on same-network or internet access and includes the typed phrase is confirmed with `configSaved`, the app asks Windows for administrator rights once, only for `netsh.exe` (system folder), using a command line the app builds itself (2026-12-08 A1: programs in user folders are not run as administrator; the GUI itself is not administrator; this runs outside the UI thread). The result line and [Re-apply firewall rules…] (「방화벽 규칙 다시 맞추기…」) are kept on screen. For the rule contents, see "Windows firewall" in NETWORK.md.
- **Room creation permission on the device screen**: each card shows "Room creation permission: granted / not granted (default)" and [Grant room creation permission…] (「방 만들기 권한 주기…」) / [Revoke room creation permission…] (「방 만들기 권한 빼기…」). It is not shown on revoked devices.
  - Granting requires a 2-line warning and typing `yes`, and it is blocked during an emergency block. Revoking requires only the button.
  - If the result of that device's last permission change is unknown (`configSaveUnknown` or no response), the card shows "The permission may return after restart" and shows [Revoke room creation permission again…] even if the device currently has no permission. Revoking can be sent even if earlier changes on that screen were unconfirmed; granting remains blocked. This marker is something the window remembers, so it disappears when the window is reopened.
  - Tied to the full device ID and the run whose list was read. The result is shown in the device screen's "Last permission change request", and the device list is read again because `devicesRevision` changed.
  - Applies to a connected phone from its next request (the daemon rereads the permission for each command).
- **Bottom line**: theme selection, "Keep Bridge running after closing the window" (「창을 닫아도 Bridge는 계속 실행」), and "Stop Bridge before logoff" (「로그오프 전에 Bridge 종료」) are placed on a full-width line at the bottom of the window, outside the menu scroll area. At 1000×700, nothing below the menu is cut off, and at 720×480 it is visible without scrolling.
- Dialog warnings (relaxations, trusted keys deleted together, same network) are placed above the scroll area.
- The pairing QR is enlarged from 240pt up to 340pt at most so that each module is at least 3 physical pixels (actual payload about 380 bytes; 81–85 cells including the quiet zone). If the space is narrower than that, only what is available is used.

### 3.12 Activity, retention, and starting at Windows sign-in — implemented 2026-12-08 (J1–J4·B5·B6·L4·H4·B1)
- **[Devices] (「기기」)**: each card shows "Last connected …" (`Device.lastSeen`; if connected now, the current time; if not, "No last connection record" (「마지막 접속 기록 없음」)). It is recorded in 30-second units and saved at most once every 5 minutes, so it may be a few minutes behind.
- **[Activity·retention] (「활동·보관」) screen** (bottom of the settings menu): reads `pcActivity` and `retentionGet` (read only, memory only). For each AI room: name, profile, stage ("running", "ended", etc.), the start time of that stage, pending approval count, and operating devices; plus rejected connections (time, reason, source address, consecutive count) and running totals by reason. Output, messages, and process numbers are not shown.
  - **[End all running AI CLIs…] (「실행 중인 AI CLI 모두 종료…」)**: enabled only when there are running rooms. The dialog shows the count from the list and "Different from emergency block (device connections stay as they are; rooms can be restarted)" (「긴급 차단과 다름(기기 접속 그대로, 방은 다시 시작 가능)」), and requires typing `모두 종료`. It can be done even during an emergency block.
  - For each room, **[Clear chat history…] (「대화 기록 지우기…」)**: the button is disabled and the reason is shown if the CLI is running in that room. The dialog shows a warning that this cannot be undone and requires typing `기록 삭제`. Audit record: "chat history cleared (PC)" (「대화 기록 지움(PC)」).
  - **Retention period**: number of days for chat history and audit records (blank means default: not deleted by period, 1–3650). Shortening or setting it anew shows the warning "Old records will be deleted within 1 hour" and requires typing `yes`; increasing or clearing requires only the button.
  - **Start Bridge at Windows sign-in** (Windows only): one checkbox. When on, the path of `agettalk-bridge.exe` next to this GUI is written to the value `AGETTALK Bridge` under `HKCU\…\Run` of the current user; when off, it is deleted. It is not a service or a task scheduler entry, and it does not store passwords. If an existing value points to another location, this is shown, and turning it on changes it to this installation. The note that the Bridge also stops during sleep, hibernation, or lid closure is shown together with it. The uninstaller removes this value.
- **[SSH keys] (「SSH 키」)**: each card shows the active profiles that use that key (up to 16, then the count of the rest) and the number of remote sessions that will end. **[Replace key file…] (「키 파일 바꾸기…」)** opens the new file path field; the dialog shows the current fingerprint, the new file, the scope of impact, and "the new public key must be put on the server; previous approvals are not used", and then requires the full key ID to be typed (blocked during an emergency block). The delete dialog also shows the scope of impact.
- **[Audit log] (「감사 기록」)**: new events "connection rejected (authentication failed)" (「연결 거부(인증 실패)」), "chat history cleared (PC)" (「대화 기록 지움(PC)」), and "all CLI sessions ended (PC)" (「CLI 세션 모두 종료(PC)」).
- **B6**: the line "allowed-answer signing · detector · approval request validity time" (「허용 답 서명·감지기·승인 요청 유효 시간」) on an AI CLI profile card is a read-only display of the per-profile approval policy (nothing changed).
- CLI equivalents: `activity`, `cli end-all`, `room history-clear`, `retention [set]`, `key replace` (the same dialog's lines, warnings, and confirmation input).

### 3.13 Sensitive columns and backup — admin connection (gap audit L8·L5, 2026-12-08)
- Commands, errors, and rules are in `docs/PROTOCOL.md` §10.15. Only the screen-side commitments are written here.
- **Dialog parts (admin-view, implemented):** `ConfigTarget::profile_sensitive_set` (saves names of sensitive columns, `yes`), `backup_create` (new file, passphrase), `backup_inspect` (shows content and SHA-256, passphrase), and `backup_restore` (opened with the summary given by `backup_inspect`, requires typing `백업 복원`). The passphrase field is `Expect::Passphrase`: drawn masked (`password(true)`), the confirm button is enabled only when it is 12 characters or more, it is held only in a `Zeroizing` buffer, and it is cleared when the dialog closes. It does not appear in any line, log, or `Debug` on screen.
- **Same guidance on every backup dialog:** what goes in (the connection profiles in use and encrypted SSH key files), what does not go in (passwords, registered phones, approval keys, audit records, trusted host keys, rooms), and that the passphrase is not stored and that if it is lost the backup cannot be opened. The restore dialog additionally says "add only what is missing" (「없는 것만 더함」), "SSH host keys of restored profiles must be approved again on the PC at first connection", and "phones must be paired again". During an emergency block, creating or restoring backups and changes that remove sensitive column names are not done (the create and restore dialogs close during a block; saving a pattern is hidden by the daemon's `configLocked`).
- **The "Backup" (「백업」) screen (implemented; compilation and tests not yet run):** the "Backup" item in the menu group "SSH·DB·AI CLI" (`Screen::Backup`, `ui/config.rs::backup`). The list and result line use those of the connection profiles screen (`ConfigScreen::Profiles`). The screen has guidance (what goes in and what does not), **one absolute-path field**, passphrase guidance, and three buttons.
  - **The passphrase has no field on this screen.** It is typed only into the masked field of the dialog opened by the buttons (12 characters or more, `Zeroizing`, cleared when closed), and when creating, it is entered once more. It does not appear in screen state (`ConfigUi`), logs, or `Debug`.
  - **[Create backup…] (「백업 만들기…」)** opens a new-file dialog. It is disabled during an emergency block, and the screen shows `BACKUP_LOCKED_NOTE` (the daemon rejects with `configLocked`, and that note is the existing one). **[Inspect file…] (「파일 검사…」)** only reads the contents (works even during a block). The result (creation time, SHA-256, number of profiles, number of SSH keys) remains with the path in the "last inspected backup" (「마지막으로 검사한 백업」) field.
  - **[Restore…] (「복원…」)** is enabled **only if the same path was just inspected** (changing the path disables it and shows "inspect first" (「먼저 검사하세요」)). The dialog shows the file contents, SHA-256, and warnings (host keys must be approved again at first connection; passwords, phones, approval keys, and audit records are not restored). After the passphrase and `백업 복원` input, it sends the SHA-256 seen during inspection as `sha256Confirm`. After restore finishes, the inspection result is cleared (to repeat, inspect again). A wrong passphrase or changed file shows the `wrongPassphrase` wording in the result line; if the hash differs, the `fingerprintMismatch` wording appears.
  - **The GUI does not have a screen for sensitive column names** (owner decision, 2026-12-08). That change is only available via the CLI `profile sensitive set <프로필 ID> <패턴>...|--none`. CLI for checking backup files: `backup create|verify|restore --file <절대 경로>`.
  - Tests: `screen_tests.rs::the_backup_screen_keeps_the_inspected_file_until_it_is_restored`; the wording is covered by `all_texts` in `wording_tests` and by the backup wording tests in `config_tests`.

### 3.14 AI chat settings and agents — admin connection (G6, 2026-12-08)

The menu gains `AI 채팅 설정` (`Screen::AiChat`), and an agent section is attached below the `AI CLI 프로필` screen. As before, every change is sent only from the confirmation dialog (`ConfigDialog`) opened by a click; during an emergency block, root and agent changes are all blocked (`loosens`). Only safe reads (`aiSettingsGet`, `aiProjectsList`, `aiParticipantsList`, `aiModelCatalogGet`) are done automatically when the screen opens.

- **Root folder**: the current root and an input field (absolute path), `[변경…]`. The first send sends `aiSettingsSet` without confirmation, only to receive a check (nothing is saved). If the reply is `aiRootRefused`, the reason is shown in plain words. If it is `aiRootReview`, the actual path, warnings, and number of sessions that will end are shown, and then `루트 변경` must be typed before `confirm{word, review}` is sent. Before the root changes, it is announced first that all running AI sessions will end. The "Working folder designation (not isolation)" (「작업 폴더 지정 (격리 아님)」) label is kept, and it states that agents run with the same permissions as this PC's user.
- **Project list**: only folder names directly under the root (shows truncated, no root, or cannot open).
- **Agent area**: for each agent, handle, kind (generic/claude/codex/gemini), icon, default model, model argument template, and run location (fixed/root). `[정보 수정…]` saves the handle, kind, and icon (outside the digest, no new approval) via `execProfileAgentSet`. For icons, 24 presets are drawn as shapes by the PC and chosen (`agent_icon.rs`, a constant table in the same order as `PRESET_ICON_IDS`), and a custom PNG is applied by typing its absolute path and pressing `[적용]` (`aiAgentIconSet`). The path is not kept in saves, records, logs, or `Debug`; the PC does not draw the PNG, and only "custom icon" and the first 8 characters of its hash are shown. The `[모델·실행 위치 변경…]` form has a single `MCP 사용` checkbox (there is no read-only mode, per owner decision 2026-12-10; `mcp{on, rw}` is always sent — an already enabled value is sent as shown in the list, and when newly enabled, `rw:true`). When MCP is turned on, a `재승인` confirmation is required, and it states that turning it off applies immediately. The agent line and the confirmation screen show `MCP: off/on` (old value → new value). `[모델·실행 위치 변경…]` requires an `execProfileModelSet` check first → after showing the old and new values and the sessions that will end, `재승인` must be typed before the confirmation is sent. The model list comes from `aiModelCatalogGet` (read in order by kind); for now there are no suggestions and it is shown as "unconfirmed value" (「확인되지 않은 값」). `[목록 새로고침]` is disabled with the reason "waiting for CLI confirmation". The argument template is editable only for generic (one element per line, `{model}` once); for the others, the kind defaults are shown read-only.
- **Errors**: `itemNotFound` = the list changed (read again), `alreadyExists` = handle in use, `fileUnreadable`, `invalidProfile`, `tooMany`, and `configLocked` are each shown in plain words.
- **Participant overview** (read only): handle, name, status (`알 수 없음`), and whether invited to a group. Creating rooms and inviting are done from the phone.

### 3.15 MCP connection — admin connection (P3g2, 2026-12-08, compile and test not yet done)

Commands, answers and errors are in `docs/PROTOCOL.md` §13.5. The AI group in the menu gains `MCP 연결` (`Screen::Mcp`, short name `MCP`, `ui/mcp.rs`). The decisions are in `mcp.rs` of `admin-view` (rules, token window, model list steps) and in `config.rs` (`ConfigScreen::Mcp`, `McpDetect`, `McpPreview`, `ConfigTarget::mcp_*`). Because this screen shows a confirmation phrase, it is `calm` (appears immediately, no effect).

- **Reading**: When the screen opens, only `mcpStatus` is read automatically. `[감지]` (`mcpDetect`) and `[미리보기]` (`mcpPreview`) are read only when the owner presses them for each agent (`UiAction::ConfigRead`, `ConfigLists::ask`; if the same kind is already in flight, only one is sent). Neither makes the daemon run or write anything. Answers for an agent other than the one asked about are not shown and are marked as a problem. When a result of a change on this screen arrives, discard the status, detect and preview data, and re-read the status (detect and preview are read again when pressed).
- **Top notice** (shown in Korean): detect and preview only read; **unless the version was directly confirmed, Bridge never automatically edits the CLI config file**; **this build does not check the connection with the actual CLI** (guidance and the compatibility table are based on the docs, values not confirmed); manual guidance can always be used. When the MCP server feature is not in use right now (not in the build, or turned off), it emphasizes "even if an entry is added, it is not connected for now" (「항목을 넣어도 지금은 연결되지 않음」).
- **Agent table**: agent, CLI, connection (`연결 없음` / `수동` / `자동` / `조회용 토큰` / `알 수 없음`), recorded version, directly confirmed yes/no, lane running, read token. Below the table, for each agent: target file and buttons `[감지]` `[미리보기]` `[제거…]` (only when the connection is `자동`) `[복원…]` `[읽기 토큰 발급…]` / `[토큰 폐기…]`.
- **Automatic connection from AI room** (2026-12-11, `laneConfig`): For CLIs that receive the server through the command line when a lane starts, there is nothing to put in the config file. The screen decides only from the `laneConfig` the daemon sends, not from the CLI name (all CLIs that use MCP fall in this group). For these agents:
  - In the table, the connection column reads "AI 방에서 자동 연결" (「AI 방에서 자동 연결」) and `연결 없음` and `적용 안 됨` are not shown; the recorded version and directly confirmed columns, which are used only for applying, show `—`.
  - The card has no `[감지]` `[미리보기]` `[적용…]` `[복원…]` and no apply notice. What detection provided (version and basis) is used only for applying; whether an old entry remains is already reported by `connection` (`auto`, `manual`) in `mcpStatus`. The card shows only the connection line "AI 방에서 자동 연결".
  - If an old `agettalk` entry remains in the config file, the 401 explanation is shown emphasized. If Bridge wrote it (`자동`), `[제거…]` is shown; if the owner added it by hand (`수동`), a command that removes it is shown (`text::mcp_lane_remove_command`, `[복사]` button; Bridge does not run it; unverified guidance).
  - `[읽기 토큰 발급…]` / `[토큰 폐기…]` remain. They are tokens the owner puts in by hand so that a session the owner started directly, outside an AI room, can use read tools. They have nothing to do with Bridge's config file write (`mcpApply`).
  - When every agent in the list is `laneConfig`, the detection result and preview sections, and the apply-related notice at the top (except its first line), are also hidden.
  - The daemon keeps rejecting `mcpApply` sent by the old GUI or CLI with `laneConfig` (a safety net). For the CLI's `mcp detect|preview|apply`, if the reason in the answer is `laneConfig`, only "AI 방에서 자동 연결 — 적용할 필요 없음" is shown and nothing more is sent. `mcp remove` is unchanged.
  - CLIs that are not `laneConfig` work as below, unchanged.
- **Preview and manual guidance**: target file, current connection, what changes (newly added / changed / already the same), hashes before and after, the entries to put in (Bridge entries only), whether automatic apply is possible and why (the 18 `McpReason` values, explained in words). **Manual guidance is always shown with every preview and with every `mcpManual` answer**, and each step has its content and a `[복사]` button (copy gives the text exactly as the daemon sent it; the displayed line goes through `safe_name`). Bridge does not run the steps of the guidance on the owner's behalf.
- **`[적용…]`**: enabled only when the daemon sends `autoApply: true` and there is something to change (`plan`, not `unchanged`). The dialog shows the preview's lines, the entries to put in, the confirmation number, and three warning lines (writes after a backup and reads back; does not write if the file has changed; only environment variable references, never the token value). The owner must type **`설정 파일 수정`** (「설정 파일 수정」) before `mcpApply{expectedBeforeHash, confirm{word, review}}` is sent. If the answer is a new `mcpPreview` (phrase mismatch or file changed), it is replaced by that preview; if it is `mcpManual`, its guidance is shown below the result line.
- **`[제거…]`**: button only (turns on 300 ms later). **`[복원…]`**: the first send goes out without confirmation; if the file was changed after Bridge wrote it, `mcpReview` arrives and the owner types **`설정 복원`** (「설정 복원」).
- **`[읽기 토큰 발급…]`**: first send → `mcpReview` → the owner types **`읽기 토큰 발급`** (「읽기 토큰 발급」). When `mcpStaticTokenIssued` arrives, Model takes the value straight from the answer (`mcp::take_token`) and places it in a window shown only once (`TokenReveal`, drawn regardless of language or screen). The answer that stays in the action list keeps only `TOKEN_PLACEHOLDER`. The window has the value (selectable text, not an input box), `[토큰 복사]`, a note that the value stays on the clipboard, and `[확인했습니다. 닫기]`. When closed, the value is erased (`Zeroizing`). The value never appears in the result line, `Debug`, or logs. An agent has only one token, so if one exists, `[토큰 폐기…]` (button only) is shown instead of issuing.
- **Feature switches**: for each feature, its name, wire name, and state (not included in this build / off / on but not yet used because a required feature is off / on). A feature not included shows "this build does not include this feature (cannot be turned on)" and has no button to turn it on (if it is off, its button is also off). To turn on: first send → `mcpReview` → **`기능 켜기`** (「기능 켜기」). Turning off is button only.
- **Port**: current port (default 47123 if none is saved), input of 1024 or above, `[포트 저장…]` (button only). It opens only inside this PC (127.0.0.1), and if it cannot open, the screen states that no other port is tried.
- **Directly confirmed CLI versions**: the list and `[삭제…]` (button only), choosing a CLI and entering a version, `[검증 버전 추가…]` → first send → `mcpReview` → **`실제 확인 완료`** (「실제 확인 완료」). The section, dialogs, and confirmation boxes all emphasize **"실제 CLI로 직접 써 보고 확인한 버전만 표시하세요"** (「Show only versions you have confirmed by using the actual CLI directly」).
- **Emergency block active** (PROTOCOL §13.5): enabling features, port, adding verified versions, apply, and token issue have their buttons disabled, and any dialog already open is closed (`loosens`). Turning features off, deleting versions, removal, restore, and token revoke still work. `configLocked`, `itemNotFound`, `invalidSetting`, `alreadyExists`, `tooMany`, and `fileUnreadable` are shown with this screen's wording (`text::mcp_error`).
- **`[MCP 연결과 모델 목록…]`** on each AI CLI profile screen (per agent, optional): pressing it reads that agent's `mcpDetect` (generic is not a target), and if the kind has an `aiModelCatalogGet` suggestion list, it shows a list to choose from and a free-entry field. It always states: "The model list is a static suggestion list built into Bridge, not read from the CLI; values not confirmed." `[기본 모델로 저장…]` follows the same flow as the model form: `execProfileModelSet` check → `재승인` input (`ConfigTarget::ai_model_default`). The config file connection is done on the MCP connection screen.
- Tests: `admin-view` `tests/mcp_tests.rs` (reading, dialogs and wrong phrase, block, manual guidance, feature off, token, model list step, wording — also included in `all_texts` of `wording_tests`), desktop `screen_tests.rs::mcp_screen`.
- **Audit log names**: `mcpFeatureChanged` "MCP feature switch changed" ("MCP 기능 스위치 변경"), `mcpSettingsChanged` "MCP port changed" ("MCP 포트 변경"), `cliVerifiedChanged` "Directly confirmed CLI version changed" ("직접 확인한 CLI 버전 변경"), `mcpRegistrationChanged` "MCP entry in CLI config file changed (apply, remove, restore)" ("CLI 설정 파일의 MCP 항목 변경(적용·제거·복원)"), `mcpStaticTokenChanged` "MCP read token issued or revoked" ("MCP 읽기 토큰 발급·폐기") (`text::audit_event`).

### 3.16 AI schedule — PC screen (P4e, 2026-12-08, connection code written, compile and test not yet done)

The AI group in the menu gains `AI 예약` (`Screen::Schedules`, short name `예약`, `ui/schedule.rs`). The decisions and wording are in `schedule.rs` and `text.rs` (`SCHEDULE_*`, `schedule_*`) of `admin-view`. The command format is in `docs/PROTOCOL.md` §13.6 appendix "Admin channel (PC) side", and the daemon answers in `admin/schedule.rs` (`schedule::ADMIN_COMMANDS_WIRED = true`). When the screen opens, it reads `scheduleList` (`ConfigScreen::Schedules`, `ConfigList::Schedules`, `model.config.schedules`).

- **Top notice**: on this PC it only pauses, resumes and deletes. **Approval (creating and re-approving) is done only on the phone and is signed with the phone's approval key, so the PC cannot approve.** Runs happen only while the PC and Bridge are on, and missed runs are not made up later. There is no approve button anywhere.
- **Table**: agent (`@handle "이름"`), project, rule, time zone, next run, status (reason), last result (status, time, reason). All are display lines sent by the daemon and go through `safe_name`. If `schedulerOn=false`, it emphasizes "scheduled run feature is off" ("예약 실행 기능이 꺼져 있음"); if `omitted>0`, it emphasizes the number that could not be shown.
- **Buttons** (per schedule, in the card below the table): `[일시정지…]` (only when active, button only), `[다시 시작…]` (only when paused, button only, with a warning that missed runs are not performed; not available during the emergency block), `[삭제…]` (excluding finished and draft items; the owner must type **`예약 삭제`** exactly; cannot be undone). In the `다시 승인 필요` state (re-approval needed), resume shows the reason "only on the phone" and is disabled. Resume is a loosening change (`loosens`), so it is disabled during the emergency block. Buttons in a list read from another run are disabled. Buttons only open the `ConfigTarget::schedule` dialog (the content comes from `schedule::dialog`, the values to send from `schedule::request`, `ConfigChange::SchedulePause|ScheduleResume|ScheduleDelete`); only the dialog's button sends.
- **Result wording**: `configSaved` with `schedulePaused`, `scheduleResumed`, `scheduleDeleted`; refusal `scheduleRefused` ("no change" + reason). Audit log name `scheduleChanged` "Scheduled job changed (pause, resume, delete)" ("예약 작업 변경(일시정지·재개·삭제)").
- The daemon in this build always sends `lastRun` and `reason` empty (the table shows "none"). CLI subcommands do not exist yet.
- Tests: `admin-view` `tests/schedule_tests.rs` (allowed actions per state, delete phrase, table cells, wording — also included in `all_texts`, reading the list, the dialogs for the three changes, result wording), desktop `screen_tests.rs::schedule_screen` (menu and reading, other list's buttons disabled, a click only opens the dialog, resume disabled while locked).

### 3.17 Saved logins — PC screen (agent browser step 5, 2026-12-15)

The AI group in the menu gains `저장된 로그인` (`Screen::BrowserSites`, short name `로그인`, `ui/browser_sites.rs`); the rules and wording are `admin_view::browser_site` and `text.rs` (`BROWSER_SITE*`). It reads `browserSiteList` (never a value: only whether a user name and a password are set) and the participants (to pick agents).

- **Form** (no value in it): name, origins (one per line, https only, `*.domain` for subdomains, no wildcard over a public suffix; checked with `bridge_browser::origin`), origins allowed after a fill, agents, headed, and the terms checkbox. Punycode hosts are shown in both forms; mixed scripts get a look-alike warning; every wildcard gets a subdomain warning.
- **Dialog**: the user name and the password are typed there, masked (`Expect::SiteSecret`, a new widget id per dialog, wiped when it closes); then `로그인 저장` typed. An edit asks for a value only when "새로 입력" is ticked and is bound to the listed revision. Removing needs `로그인 삭제`; revoking a remembered phone approval is the button only.
- Saving loosens (refused during the emergency lock); removing and revoking narrow.
- **Owner decision 2026-12-17** (agent-browser.md §7.1): no agents in the form (any agent with the browser may use any saved login), no remembered-approval list or revoke, and no "로그인 승인 권한" on the device list; the CLI has `browser-site list|add|edit|remove` (`--agent` accepted and ignored) and `device permission <id> room.create` only. The agent form has a "브라우저 사용" box and the agent card a "브라우저 켜기…" button; the review lists the switches turned on with it.
- (Earlier) The device list gained "로그인 승인 권한 주기/빼기" for `browser.credential` (default not granted), with its own warning and `yes` prompt.
- CLI: `agettalk-admin browser-site list|add|edit|remove|revoke` and `device permission <id> browser.credential on|off`, through the same dialog.

### 3.10 Actions allowed per connection state
| State | Display | Allowed actions |
|---|---|---|
| Connected | latest status | all |
| Starting (15 s) | "Bridge starting…" ("Bridge 시작 중…") | blocked |
| Disconnected / status is stale | "last confirmed state (12:03:41)" ("마지막으로 확인한 상태 (12:03:41)"), gray | blocked; start (if the §5 conditions are met) |
| Shutting down | shutdown stage | blocked, discard, shutdown screen |
| Version mismatch | both versions | blocked, normal shutdown only |
| Untrusted server | "Another program on this PC may be pretending to be Bridge" ("이 PC의 다른 프로그램이 Bridge인 척할 수 있습니다") | blocked (checked again when connecting) |
| Unknown mode | normal controls hidden | blocked |

## 4. Polling and status
| Request | Interval / condition |
|---|---|
| `snapshot` | 500 ms while the window is active, 2 s when minimized. Request limit 2 s |
| `operationGet` | for each unfinished `Action` operation, after each snapshot in each cycle, at most 2 |
| `devicesList` | when the devices screen is open and `devicesRevision` has changed, or when entering the devices screen |
| `pairingQr` | once, when the session enters the `open` stage on the pairing screen |
| `auditList` | only when the owner clicks (change commands) |
- **Freshness**
  - If 2 s pass after the last successful call, it changes to "confirmation delayed" ("확인 지연"); after 5 s, to "not confirmed" ("확인되지 않음").
  - When "not confirmed", the saved state is shown as a gray "last confirmed state" ("마지막으로 확인한 상태"). Change buttons other than block are turned off, and the unlock, approve, revoke, and force-quit dialogs are closed.
- **Order**
  - Responses with an old connection number, a different instance, or `seq <= lastSeq` are discarded. The connection number keeps increasing across both workers.
  - Operation results are matched by `(instanceId, operationId)`.
- **Contradictory state**
  - `LockPersistence::Unclear`: shown as "Locked · saved state unknown" ("차단됨 · 저장 상태 알 수 없음"). Whether it is locked follows only the `locked` value.
  - `NoDetails`: shown as "unknown" ("알 수 없음") even when the count is 0.
  - `ShutdownMeaning::Unclear`: does not say how it shut down or whether it was saved.
  - `SavingStopped::Unknown`: does not recommend retrying.
  - If strict decoding fails, shown as "whether locked is unknown" ("차단 여부 알 수 없음"), and the block button is left as is.
- **Reconnect**: when the session closes as `Unconfirmed`, it reopens after 0.5 s, 1 s, and 2 s, and after that at intervals of up to 5 s. Change commands are not sent again.
- **New instanceId** (daemon restarted)
  - Shows a banner: "Bridge has restarted. The results of the previous run cannot be confirmed." ("Bridge가 다시 시작되었습니다. 이전 실행의 결과는 확인할 수 없습니다.")
  - Clears the QR, SAS, checkboxes, and open dialogs. `ShownWarning` is invalidated by StateLog.
  - An `Action` in progress keeps its state. If that operation is `OperationLost`, it is shown as "not confirmed".

## 5. Starting and stopping the daemon
| Method | Pros | Cons |
|---|---|---|
| A. Connect only (started from CLI or console) | can be used safely right now | owner must run it separately, and the exit code is unknown |
| B. GUI launches it detached (null stdio, `DETACHED_PROCESS`…) | keeps running when the window is closed, and the child's exit code can be read | **the daemon now exits immediately when it receives stdin EOF** (A30.1 #2). Requires slice 5 |
| C. Launch in a new console window (`CREATE_NEW_CONSOLE`) | startup error text is visible | closing the window starts shutdown and ends with code 5 after 4 s (A30-가). Creates one more window |
- **Decision**
  - **B is turned on (G6, 2026-12-03).** The real process test `a_daemon_without_a_console_is_not_shut_down_by_the_end_of_its_input` (bridge-daemon `exit_tests.rs`), which was the premise, passes. A (connecting to a Bridge already running) is unchanged.
  - Implementation: `apps/desktop/src/launch.rs` (rules in `Supervisor`, tested with a fake spawner). It starts only when the owner presses the button, and does not restart on timeout or warning. If the start is refused (code 1, cause shown only in the console), it guides the user to the console shortcut 'agettalk Bridge' in the Start menu.
  - **C** is used only for [Start in console (for diagnosis)] and for opening `recover`. In that case it shows "If you close this console window, Bridge will shut down." ("이 콘솔 창을 닫으면 Bridge가 종료됩니다"). **Not yet implemented**: std's `Command` passes the standard handles, so for the new console to become an interactive console, `CreateProcessW` must be called directly.
- **Rules for method B**
  - Uses only the canonical path of the GUI exe folder currently running, and does not search PATH. Arguments are passed separately and do not go through a shell.
  - If breakaway is refused, retries only once and warns. Error 740 is treated as a failure.
  - Tries to connect for 15 s. If the child process is still alive after that time, it is reported as "starting" and **no second daemon is started.**
  - Only one instance running is guaranteed by DirLock. If `InUse` appears, connect to the one that started first. (Implementation: the GUI uses null stdio, so it cannot read the refusal reason. The new daemon ends with code 1, and as the control worker did before, reconnects to the existing Bridge. The banner explains this case together with the meaning of code 1.)
  - The only argument is `--data-dir <folder the GUI uses>` (there is no address option, so the saved network settings are used). If the daemon cannot open the service port with the saved settings, it does not end startup and opens the default port on 127.0.0.1 (`bindFailed`; fix and save on the [Network] screen, then restart). If even the default port cannot be opened, it ends with code 1, and recovery means starting once from the console with an unused loopback port (NETWORK.md "when a saved port or address cannot be opened"). If the folder does not exist, the daemon creates it (first run). If the process is one the management channel refuses (for example, administrator rights) or the data folder is unknown, [Start Bridge] is turned off (so the child does not inherit the rights).
- **Start result display (2026-12-03 review fix)**
  - Failure to start (`NotStarted`) is not shown while Bridge is connected, and is cleared once connected.
  - Exit codes 0, 1, and 6 are cleared once connected. Codes 3, 5, 7, internal errors (101, 0xC0000409, shown as-is with the number), unknown codes, and no code remain until the owner presses [Close start result].
  - The meaning of 7 (whether only the audit record was lost) uses only the last state read from **the run that child opened**. A run different from the one visible when pressed is treated as the child's run; if that run could not be read, it is read as the bad case (`None`).
  - The "exit code" in help and the shutdown screen shows the actual code (`ExitKnowledge::Known`) if this window saw the child start and end; otherwise it shows only the expected code. A child that ended with code 1 never opened a run, so it is not used.
  - The reason [Start Bridge] is off is shown separately: the data folder is unknown, or it was run in a way the management channel does not accept (for example, administrator rights).
  - Banner text scrolls within 15% of the window height (48–180 pt). Even at 720×480 the buttons of the dangerous dialog remain inside the window (`abandon_dialog_buttons_fit_the_smallest_window_with_long_start_lines`).
- **Known limits (method B)**
  - **Handle inheritance:** std's `Command` calls `CreateProcessW` with `bInheritHandles=TRUE` to pass standard I/O. So **inheritable** handles of the GUI process all go to the child. Handles opened by Rust std and tokio are not inherited by default, and the GUI does not create inheritable handles separately. However, the mechanism that guarantees this (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`) requires calling `CreateProcessW` directly, so it was not used.
  - **Nested jobs:** breakaway requires that every job in the chain the GUI belongs to allows it. If any refuses, it restarts once inside the job and warns. It does not check whether that job kills processes when closed (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), so the warning says only "Bridge may also end when the GUI is closed". Job information query (`QueryInformationJobObject`) was not done.
- **Closing the GUI** only disconnects. It informs: "Bridge keeps running even if you close this window. To end it, select ‘Bridge 종료’ (Stop Bridge)." The GUI does not forcibly end the process (it does not use `TerminateProcess`).
- **Notification area icon (B2, 2026-12-08, Windows only)** — `tray-icon =0.28.0` (owner approval 2026-12-08), `apps/desktop/src/tray/`
  - Closing the window (X, Alt+F4) hides the window only when the icon exists (`CancelClose` + `Visible(false)`). While hidden it is treated like minimized: slow status reading (`POLL_MINIMIZED`), and pairing values and the QR are erased. A left click on the icon, or the menu item [관리 창 열기] (Open admin window), shows the window again and brings it to the front.
  - Ending the program is done only by the menu item [관리 창 끝내기] (End admin window; Bridge keeps running) and by the OS session end. **If the icon cannot be created (or on Linux or macOS), closing ends the program as before.** No process is left with neither a window nor an icon.
  - The menu item [원격 접속 긴급 차단…] (Emergency remote access block…) only opens the window. The block is still sent only as before, via the window's global bar button or Ctrl+Shift+L. The tray sends nothing.
  - Icon: connected = original icon; not connected, starting, shutdown stage, or confirmation needed = gray; block read within the last 5 s = white ■ at the bottom right. A pairing request from the phone (`awaitingReveal`, `pending`, while connected) is signaled by an orange ▲ at the top right and a tooltip line; opening the window then goes to the [Pairing] screen (the request's confirmation screen). Toast notifications are not used. The tooltip stays within 127 UTF-16 units.
  - Status is made only from the latest state the window already has (not read separately). Wording is `admin_view::text::TRAY_*`, `tray_state`. Decisions (close, shape and tooltip, click and menu → action, icon pixels) are tested in `tray/mod.rs`; `tray/os.rs` only displays. Icon and menu events are passed through a channel from the window procedure on the UI thread, and `request_repaint` wakes egui.
  - Known limit: an icon created while Explorer is absent waits for `TaskbarCreated` (during that time, closing the window hides it with an invisible icon).
- **Log off and Windows shutdown**
  - A detached daemon does not receive console events, so it is the same as ending it with Task Manager (A30.5).
  - The shutdown screen and the close notice state: "Before logging off or turning off Windows, end with ‘Bridge 종료’ and confirm it has saved" ("로그오프하거나 Windows를 끄기 전에 ‘Bridge 종료’로 끝내고 저장을 확인하세요").
  - There is no feature yet where the GUI detects session end and stops automatically (tray B2 was added, but session-end handling is not done).

## 6. Wording
| Situation | Korean wording |
|---|---|
| `ActionState::NotSent` | Could not send. This action was not run. (보내지 못했습니다. 이 작업은 실행되지 않았습니다.) |
| `NotRun` | Bridge did not run this action: {reason} (Bridge가 이 작업을 실행하지 않았습니다: {이유}) |
| `Answered` | {response wording}. If `accepted`, "Accepted — not finished yet" ("접수됨 — 아직 끝나지 않았습니다."). If `earlier_unknown`, append "The result of the earlier request is not confirmed" ("앞선 요청의 결과는 확인되지 않았습니다") |
| `AnsweredEarlier` | Shown based on the response to the earlier request. This request did nothing. (앞선 요청의 응답을 기준으로 표시합니다. 이번 요청은 아무 일도 하지 않았습니다.) |
| `Unconfirmed` | **Result not confirmed.** It may have been run. Check the status. (Not sent again automatically.) (**결과 확인 안 됨.** 실행됐을 수도 있습니다. 상태를 확인하세요. (자동으로 다시 보내지 않음)) |
| Block / save | Use the table in admin-ipc-and-gui.md §5 "Safety wording" as is |
| Block failed | **Could not confirm whether it was blocked.** Press again. If it keeps failing, disconnect the PC's network connection. Even if the network is disconnected, a running CLI keeps working, and the block is not saved. (**차단되었는지 확인하지 못했습니다.** 다시 누르세요. 계속 실패하면 PC의 네트워크 연결을 끊으세요. 네트워크를 끊어도 실행 중인 CLI는 계속 동작하며, 차단이 저장되지는 않습니다.) |
| Unlock result | Unlocked (saved) (해제됨(저장됨)) / still blocked (계속 차단됨) / blocked now but may be released on restart; block again (지금은 차단돼 있지만 재시작하면 풀릴 수 있습니다. 다시 차단하세요) / still blocked because a newer block exists (더 새로운 차단이 있어 계속 차단됨) / already unlocked (this does not mean the earlier request was not run) (이미 해제된 상태(이전 요청이 실행되지 않았다는 뜻은 아님)) |
| Waiting to shut down | Remote access has stopped, but there are unsaved blocks or revokes. Retry saving. Forcing shutdown may discard the changes. (원격 접속은 중지했지만 저장되지 않은 차단·폐기가 있습니다. 저장을 다시 시도하세요. 강제로 종료하면 변경 내용이 사라질 수 있습니다.) |
| Shutdown operation error | The shutdown operation stopped with an internal error. Bridge does not end by itself. **First disconnect the network**, then press ‘확인 후 종료’ (Shut down after checking) or follow the help. (종료 작업이 내부 오류로 멈췄습니다. Bridge는 스스로 끝나지 않습니다. **먼저 네트워크를 끊고** ‘확인 후 종료’를 하거나 도움말을 따르세요.) |
| All guidance that requires a restart | Always use this order: ① disconnect the network → ② check the saved state → ③ normal shutdown and restart. Task Manager is not recommended. |
| Font failed to load | Change all safety wording to English and show the Windows default message box (§5) (글꼴을 불러오지 못함) |
- All wording is produced by functions in `admin-view::text`. Each enum is written with a `match` that has no wildcard, so a new value causes a compile error.

## 7. Accessibility and layout
- **Window size**
  - Minimum 720×480 logical px. On a 1080p screen at 200% scale, it fits within the height minus the taskbar.
  - Default size is 1000×700; it is reduced to fit when the screen is small.
  - The global bar is fixed at two lines, and only the content area scrolls. When the window is narrower than 800 px, the left menu is shortened to short names.
- **Keyboard**
  - `Ctrl+Shift+L` is handled before other widgets, and it also works inside dialogs.
  - `Ctrl+1~7` moves between menus. Tab order is global bar → menu → content.
  - In dangerous dialogs (unlock, approve, revoke, force quit, abandon), Esc cancels, Enter does nothing, and there is no automatic focus.
- **Colors**
  - Do not rely on telling red and green apart. Each state uses **a shape, text, and color** together: ■ blocked (blue), ▲ warning (orange), ? unknown (gray, hatched), !! confirmed abnormality (magenta).
  - Do not use a green indicator meaning "safe" or "normal".
  - Both light and dark themes keep contrast at 4.5:1 or higher. Follow the system theme, but also let the user change it directly.
  - Include the ■ and ▲ characters in the font check.
- **Accessibility tools**
  - Turn on AccessKit. SAS is made readable, and QR content is made not readable.
  - Check manually with 200% scale, both themes, keyboard-only use, and Narrator: block, reject, approve, unlock.

## 8. crate
- The installed toolchain is stable rustc **1.100.1** in `D:\Rust\rustup`. It meets the desktop's MSRV 1.95 (A14). The core crate stays at 1.89.
- The `D:\Rust\cargo\registry` cache (469 items) contains **none** of eframe, egui, epaint, emath, ecolor, egui_glow, egui-winit, winit, glow, glutin, accesskit*, image, png, skrifa, qrcode, winresource. The entire GUI dependency tree has to be downloaded, so **owner approval is required.**

| crate | purpose | settings |
|---|---|---|
| `eframe =0.37.0` | window, egui (re-exported as `eframe::egui`), glow | `default-features=false`, `accesskit, glow, default_fonts` |
| `qrcode =0.15.0` | draws QR as shapes | `default-features=false` |
| `winresource =0.1.34`(build) | exe icon and manifest | alternative is `embed-resource 3.0.12` |
| `tray-icon =0.28.0`(Windows only) | notification area icon and menu (B2) | `default-features=false`. Transitive: `muda 0.22.2`, `keyboard-types 0.8.3`, `crossbeam-channel 0.5.17` (Cargo.lock also adds `objc2-core-graphics 0.3.2` for macOS, but it is not built). Icon pixels are read by eframe's PNG reading |
- The icon PNG is read with eframe's `icon_data::from_png_bytes`. This function uses the image/png included in eframe, so `image` is not added directly.
- The exact list of transitive dependencies (winit, glutin, accesskit_windows, skrifa/read-fonts, image/png, etc.) can only be known by fetching the index. **Index lookup also uses the network, so it is included in the same approval.**
- `CARGO_HOME` and target use only D. Set `CARGO_BUILD_JOBS=1`, and in `default-members`, leave out the desktop.
- Not downloaded: egui_kittest, egui_extras, rfd, arboard (clipboard is not used), toast notification crate. tray-icon was approved in B2 (2026-12-08).
- **Icon**
  - From the root `icon.png` (1254×1254, same file as `assets/icon.png`), create a 256 px PNG and 16–256 px ICO **only once**, and commit them to `apps/desktop/assets`.
  - Make them with the Windows built-in PowerShell (System.Drawing), which needs no download, and record the tool used.

## 9. Implementation slices
| slice | content / files | owner | must finish first | download |
|---|---|---|---|---|
| G1 view-model | `crates/admin-view` (lib, depends only on bridge-admin, MSRV 1.89): `status_vm(snapshot, now)`, freshness, wording functions, exit code table, health warnings, pairing approval gate state machine, `ForceScreenRecorder`, dialog invalidation rules, allowed actions per connection state | senior-coder (including safety judgments) | none. Can start now | not needed |
| G2 worker | `apps/desktop/src/worker/{control,safety}.rs`, `AdminPort` trait to plug in test fakes | senior-coder | G1 | not needed (admin-view side) |
| G3 shell | `main.rs`, `fonts.rs`, `ui/shell.rs` (global bar, menu, connection state), window icon | implementer, separate review | G1, download approval | needed |
| G4 simple screens | `ui/{status,devices,audit,warnings,help,placeholder}.rs` | implementer | G3 | – |
| G5 dangerous screens | `ui/{pairing,unlock,shutdown}.rs` | senior-coder, separate review | G3 | – |
| G6 launch | `launch.rs`: method B, child exit code, method C console and recover | senior-coder | A30 slice 5, G2 | – |
| G7 abandon | screen and VM rules | senior-coder | `shutdownAbandon` in bridge-admin and daemon | – |
| G8 resources | `build.rs`, ICO, `asInvoker` manifest | implementer | G3 | – |
- G4 and G5 do not overlap in files, so they can be worked on at the same time. Cargo runs one at a time: `-p admin-view` → `-p agettalk-desktop`.
- **Quick tests**
  - All judgment code is in `admin-view`, so `cargo test -p admin-view` does not build eframe.
  - Time is passed in as an `Instant` argument.
  - Status input is made by reading a JSON example with the public function `decode_response`.
  - `ChangeResult` and `LockNowResult` cannot be made outside the crate. So one thin conversion function turns them into the VM's own enum, and that function is checked by review.
  - For egui, draw one frame with `egui::Context::run` without a window. Check only that there is no panic, and that the block button is enabled in every state.

## 10. Verification
- **Wording table tests (VM)**: check the wording for every `ActionState`, `LockNowResult`, `ShutdownMeaning`, `LockPersistence`, exit code (0·1·3·4·5·6·7·101·0xC0000409·other), and unknown blocker and mode. Check by string that no wording saying "not blocked" or "failed" appears.
- **Block button**: must be enabled in every combination of the 7 connection states and whether a dialog is open.
- **No automatic action**: while replaying warnings, the 5-minute rule, reconnects, a new instance, and timeouts with a fake port, there must be 0 change commands.
- **Approval**: changing each of the 6 `Shown` fields one by one must uncheck the checkbox and restart the 1 s delay. The value from the frame where the click happened must be sent.
- **Force quit**
  - A new state received by another session must invalidate the warning.
  - If the typed phrase is wrong, nothing must be sent.
  - Each result must show its wording and code.
- **Stale responses**: responses with an old seq, instance, or connection number must be discarded. A block confirmation from a previous instance must be shown as "confirmed by the previous Bridge" ("이전 Bridge에서 확인됨").
- **Manual check (Windows)**: 200% scale, both themes, keyboard-only use, Narrator, whether it switches to English when the font is missing, whether the daemon stays running after the GUI is closed (G6), and the log-off warning wording.

## 11. Open questions
1. **The GUI cannot know the cause of a start failure (code 1).** Recommendation: later, assign a separate exit code to each start refusal the daemon often produces (InUse, needs review, unsafe folder, key locked). Until then, guide the user to [Start in console].
2. **Whether to put a button in the GUI that opens the `recover` console.** Recommendation: yes (G6). Open it only in a new console, and receive the confirmation phrase in the console.
3. **When the abandon button should appear.** Recommendation: `ShutdownFailed` shows it right away, and `StoreClosing` shows it after being observed for more than 30 seconds. This is only a display rule; the actual decision is made by the daemon's gate.
4. **Whether the GUI should shut Bridge down normally at log-off.** Recommendation: before the tray and lifecycle slice, do not do this; only warn (A21).
5. **Whether to use a UI test crate such as egui_kittest.** Recommendation: do not download it now. The VM tests and frame tests drawn without a window are sufficient.
