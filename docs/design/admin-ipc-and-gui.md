> 상태: **설계안, 미구현** (2026-12-01). 관리 IPC와 egui 관리 화면의 설계 원문이다. 테스트 결과가 아니며, 줄 번호는 작성 당시 기준이다.

# Admin IPC and egui desktop: design

**What I did:** read-only review. I edited, built and ran nothing, and never opened `%LOCALAPPDATA%\AGETTALK`. Line numbers are from my read on 2026-12-01. **The pairing agent may have moved them, so re-read before editing.** Labels:
- **[DOC]**: I read the official page.
- **[SRC]**: I read the source (project code or the locked crate).
- **[미확인]**: needs a test. It isn't established by what I read.

Everything else is a design choice or inference. The numeric limits in §3 are proposals; I measured none of them.

## 0. Fix these first
1. **An older unlock can undo a newer lock** [SRC, traced but not run].
   - `Ops::unlock` reads `lock_epoch` only *after* it gets `emergency_writes` (`bridge.rs:240-242`). Tokio's mutex is FIFO [SRC].
   - With L1's write stuck, U1 queues, then the owner locks again (L2, which updates memory at once and queues its disk write). U1 gets the mutex, reads **L2's** epoch, writes `false` and lifts L2.
   - L2's `persist_lock` then sees "unlocked" and returns **`Ok`** (`:219-220`). The owner is told the lock succeeded while the bridge is unlocked.
   - The serial console hides this; concurrent IPC would expose it. The existing test only covers a lock that arrives *during* the unlock write.
   - **Don't ship IPC before S0 fixes this.**
2. **`start_pairing` isn't safe to run concurrently** (`:430-513`). Overlapping starts can replace the shared session or stop token. The `pairing.close()` at `:466` may close another session. A quick restart can also try to bind before the old `serve` task drops its listener. `stop_pairing` isn't tied to a session.
3. **F6:** `close()` (`handle.rs:132-139`) finishes jobs already queued. It doesn't wait for detached work that hasn't been queued yet: work waiting on `emergency_writes` or queue space, or `approve` → `withdraw`'s second write. That work can get `Closed`.
4. **Some results lose information.** `UnlockError::NotPersisted` hides a failed attempt to put the lock back on disk (`:244-250`), where a restart may clear the lock. `LockError`/`RevokeError::NotPersisted` can wrap `AnchorBehind`, which **was saved**. Map the inner `StoreError`, not the outer name.
5. **The network starts before admin control could.** `Bridge::start` opens the store and starts the service listener in one step (`:305-342`).
6. **Current eframe doesn't fit the workspace MSRV.** 0.37.0 needs Rust **1.95**; the workspace is on 1.89 (§6).

F5 cause: each console command is awaited inside the loop's `match`, so nothing polls stdin or Ctrl-C meanwhile (`main.rs:107-181`). Storage calls have no timeout. The pairing token is printed at `main.rs:120`.

## 1. Recommended design
```
agettalk-desktop ─┐                              ┌ control: up to 5 connections
agettalk-admin ───┴ bridge-admin ─ local pipe ───┤
                                                 └ spare slots: LockNow/StopGracefully
             agettalk-bridge: admin adapter → BridgeHandle → Ops → StoreHandle
```
- **One pipe, 8 instances.** Connections are separate tasks, with one request in flight each. Handlers never wait for a save. Changes run as detached operations, and clients read their progress. Audit reads are the one exception: at most one at a time, with a 3 s reply limit. The single slot stays taken until the read really ends.
- **The GUI polls** every 500 ms (2 s when minimised). The server keeps no per-client event queue.
- **LockNow uses a new connection.** It doesn't wait on control requests, storage, the pairing-start mutex, the operation table or the rate limit. It takes only short in-memory mutexes.
- **The daemon has no stdin console.**

| Rejected | Why |
|---|---|
| Loopback HTTP/TCP | Other local users can connect, and it is a network surface. |
| Push events | Needs slow-client buffers. Polling is enough at this scale. |
| Separate safety pipe | Adds a second name to squat. Same-user code could fill both. Reserved slots are simpler. |
| `interprocess` crate | Tokio already has pipes. We need our own security descriptor and owner checks anyway. |
| Capability token in a file | Same-user malware can read it. The DACL already blocks other users. It adds leak and stale-file risks. **Decision: no token.** |
| PID, image path or signature as identity | PIDs can be spoofed (§2). Same-user code can run or inject into a genuine client. |
| Logon-SID DACL | MS recommends this to block other sessions [DOC]. It would also stop the owner locking from another of their own sessions. Use the user SID; see owner decision 2. |
| Timeout means "failed" | A blocked disk write can't be cancelled. A timeout means "still unknown". |

### Crates and modules
```
crates/bridge-admin/           # must not depend on bridge-daemon/security/storage
  src/{lib,proto,frame,client}.rs
  src/transport/{mod,windows}.rs
  src/process_token.rs         # elevation, integrity level (IL), SID
  src/bin/agettalk-admin.rs
crates/bridge-daemon/src/admin/{mod,server,ops,map}.rs
apps/desktop/{Cargo.toml,build.rs,assets/agettalk.ico}
apps/desktop/src/{main,model,worker,launch,fonts,text}.rs
apps/desktop/src/ui/{shell,pairing,devices,lock,audit,unavailable}.rs
```
Check that `cargo tree -p agettalk-desktop` contains no `rusqlite`, `bridge-storage` or `bridge-daemon`. The client and server code shares these interfaces:
```rust
trait AdminListener { type Conn: AsyncRead + AsyncWrite + Unpin + Send;
  async fn accept(&mut self) -> io::Result<(Self::Conn, PeerInfo)>; }
async fn connect(target: &AdminTarget, deadline: Instant) -> Result<VerifiedConn, ConnectError>;
```
Non-Windows builds return `Unsupported`. There is no Unix stub that looks finished. On Windows, `accept` returns only a connected pipe. The peer check must follow the first read (§2.4), so make `PeerInfo` available through a `verify_after_first_read` step, not before it.

### Daemon API changes (S0/S1)
```rust
Bridge::open(cfg) -> PreparedBridge          // store + state, no network
PreparedBridge::start_network() -> BridgeHandle
fn lock_now(&self) -> LockApplied            // sync; returns before any save
fn begin_unlock(&self, expected_epoch: u64) -> Result<OpId, Refused>
fn begin_revoke(&self, id: &str) -> Result<RevokeApplied, NotFound>
fn begin_approve(&self, shown: PendingShown) -> Result<OpId, Refused>
fn pairing_snapshot(&self) -> PairingSnapshot
fn cancel_pairing(&self, session_id: Uuid) -> Result<(), PairingError>
fn begin_shutdown(&self) -> ShutdownView
fn force_shutdown(&self, unsaved_revision: u64) -> Result<(), Refused>
```
`Bridge::start` can stay as `open` + `start_network` for the tests. Startup order:
1. Refuse unsafe process tokens.
2. Open the store, which takes `DirLock`.
3. Create **all** pipe instances.
4. Start accepting admin connections.
5. Start the network.

If any step fails, the network never starts. Quarantine should build on `open`. **This design does not define how to leave quarantine.** When that design lands, add a command allow-list for each mode. During quarantine, keep lock, status, devices, revoke, audit and stop available. Block pairing and approval.

### Saving locks and shutting down (F5/F6)
**Lock:**
- `lock_now` gets an operation permit first, then sets the in-memory lock and closes connections, then stops pairing. It returns the new epoch from the same conns mutex section that set the lock. If shutdown has already closed admission, it still locks in memory and reports `notSaved`.
- Keep at most one running and one waiting lock save. The waiting one saves the newest epoch, so repeated clicks don't pile up tasks.
- If an unlock replaced a waiting lock, report `superseded`, never `Ok`.

**Unlock:**
- Unlock carries `expectedLockEpoch` from the owner's screen. Check it synchronously on arrival, before the write and at the final compare-and-clear. **Never re-read the epoch after waiting.**
- Refuse an unlock while a lock save is pending.
- Report `StillLockedOnDisk` and `LockMayBeLostOnRestart` separately.

**Revoke:** look the device up in memory, cut it off immediately and merge pending saves per device. `withdraw` must use the same save tracking, so `NotWithdrawn` blocks shutdown.

**Save tracking:**
- Track the lock and each revocation as `pending | saved | notSaved | unknown | savedRollbackProtectionBehind`.
- A drop guard turns an interrupted or panicking save into `unknown`. Increase `unsavedRevision` whenever the unsaved set changes.

**Admission gate:** a short mutex holds `{phase: Running|Draining|Closed, inflight}`. The permit lives until the whole operation ends, including any `withdraw`. Switching to `Closed` when `inflight == 0` is atomic with admission. Only then call `store.close()`. Checking a counter and closing separately would leave the race in place.

**Shutdown:**
1. Switch to `Draining`. Refuse new pairing, approval and unlock requests. Keep accepting lock and revoke, and keep the admin pipe open.
2. Stop the network and pairing straight away.
3. Wait for running operations. **A wait limit only updates the status; it never forces an exit.**
4. Retry each `notSaved` or `unknown` lock or revocation once. If any still fail, stay in `blockedUnsaved` with the network off. `AnchorBehind` is saved, so show a warning but don't block on it.
5. When nothing is pending or unsaved, atomically switch to `Closed`, close the store and exit.

A forced exit needs the current `unsavedRevision` plus a separate confirmation, and uses its own exit code. Ctrl-C starts a graceful stop. A second Ctrl-C reports what is still unsaved but doesn't force an exit; forcing needs the CLI or GUI. Crashes, power loss, Task Manager and forced exits can still lose unsaved state. Stuck kernel I/O may even delay a forced exit [미확인].

**Signing out:** MS says interactive applications are ended at sign-out before `CTRL_LOGOFF_EVENT` is sent; only services receive it. The console-close timeout is 5 s [DOC]. Don't promise a clean stop at sign-out. Handling session-end window messages belongs in the later tray/lifecycle slice.

**Pairing:**
- Serialise starts with an async mutex. Lock and cancel never wait for it.
- If a session is active, return `pairingActive` instead of replacing it. Wait for the old listener task to finish, with a limit, before binding again.
- Install the session's stop token so that lock → stop/recheck still holds. Cleanup must target that session only.
- Give each session an ID. Add `remainingMs` and the states `open, awaitingReveal, pending, approving, approvedNotCollected, resultReturned, rejected, closed`.
- `status()` marks the session closed when it builds the reply, not when the phone receives it. So never show "delivered" or "phone connected" based on that state.
- Expiry uses wall-clock time, so moving the PC clock back can extend a session. Ask the pairing owner to add a monotonic deadline.

**Approval binding:**
- The client returns exactly what it showed: `{sessionId, pairingId, sas, deviceSpkiFingerprint, deviceName, platform}`. The server compares every field with current state **in the same mutex section** as `begin_approval`, using server time. Today `approve` checks only `pairingId`.
- Any mismatch returns `pairingChanged` and issues nothing. The client must not fill in fresh values and retry.
- Today's fields are fixed within one pairing, so this is defence in depth that also guards against future changes. A digest adds nothing over comparing the fields. If one is ever used, the client must compute it from what it showed, never echo one from the server.
- None of this proves that the owner checked the phone.

## 2. Windows security
### 2.1 Name and instances
`\\.\pipe\agettalk-admin-<32 hex>`. The hex is the first 16 bytes of `SHA256("agettalk-admin-pipe-v1\0" || LP(user SID string) || volumeSerial u64le || FILE_ID_128)`.
- Get the directory ID with `GetFileInformationByHandleEx(FileIdInfo)` on a directory handle. This handles aliases and junctions without comparing path strings. If the ID can't be read, refuse to start. Clients must **not** create a missing directory.
- Different data directories get different pipes. Copying or recreating a directory may change its ID. Default ports can still conflict, so report the bind failure separately.
- Leave the protocol version out of the name so clients can detect a mismatch. **The name is not a secret.**

Create all 8 duplex, byte-mode, overlapped, non-inheritable instances before starting the network, with `nMaxInstances=8`. Use `FILE_FLAG_FIRST_PIPE_INSTANCE` on the **first only**, and `PIPE_REJECT_REMOTE_CLIENTS` on all. With the first-instance flag, creation fails with `ERROR_ACCESS_DENIED` if the pipe already exists. Remote clients are rejected, and every instance must use the same maximum [DOC]. If any creation fails, close them all, release the store and exit with "the admin channel name is in use or couldn't be created". Never fall back to another name.

Keep all instances open and reuse them with `disconnect` → `connect`. That leaves no free slot for another process to create an instance. Locked mio **1.2.5** cancels pending I/O and discards unread data on disconnect [SRC]. **Re-check this whenever mio changes.** If an instance breaks, don't close it and leave a gap: start a graceful stop or keep running with fewer instances. After replying, wait up to 1 s for the client to close before disconnecting. Don't use a blocking `FlushFileBuffers`.

### 2.2 Security descriptor
```
O:<USER_SID>D:P(D;;GA;;;NU)(A;;0x0012019f;;;<USER_SID>)S:(ML;;NWNR;;;ME)
```
- `0x12019f` = `FILE_GENERIC_READ | FILE_GENERIC_WRITE`. It includes `FILE_CREATE_PIPE_INSTANCE`, because that has the same bit as `FILE_APPEND_DATA`. MS recommends individual rights to avoid this [DOC]. Here the daemon needs that right to create instances 2–8, and Tokio's client opens with `GENERIC_WRITE` [SRC]. The daemon and clients also share one SID. Full instance slots prevent accidental extra servers, but this is **not** a boundary against same-user code.
- **Other users, SYSTEM and Administrators get no allow ACE** unless they are the daemon's own SID, which startup refuses. Privileged code can still bypass this or read process memory, so it is out of scope. Never use a NULL security descriptor: the default gives SYSTEM, Administrators and the creator full control, and Everyone and anonymous read access [DOC].
- **Other sessions:** the same user is allowed, including over RDP. Network logons get the explicit `NU` deny. Windows OpenSSH may create a network-type token, so admin commands may fail over SSH [미확인]. Don't weaken the ACL to make SSH work.
- **Integrity:** an unlabelled object is treated as medium, with no-write-up by default [DOC]. The explicit label also blocks reads from below. Whether an unprivileged process can set it when creating the pipe is [미확인]; an S3 test decides. If Windows refuses, use a reviewed build without the label plus the peer IL check. **Never drop it silently at runtime.** The DACL grants nothing to AppContainers. Test that denial instead of assuming it.

Build the descriptor with `ConvertStringSecurityDescriptorToSecurityDescriptorW`. After creation, read back and check the owner and exact DACL. Test the label separately. Free OS allocations with RAII.

### 2.3 How the client checks the server
1. Open the pipe with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`. Tokio sets both by default [SRC], but set them explicitly. At this level the server can read the client's identity but can't act as the client; the default is SecurityImpersonation [DOC]. SecurityAnonymous would break our server's peer check.
2. **Before sending anything**, read the owner SID from the **open handle** with `GetSecurityInfo`. Require it to equal the client's `TokenUser`. Otherwise close and report `untrustedServer`. .NET's client `CurrentUserOnly` check also compares the pipe owner, using `WindowsIdentity.Owner` [SRC, via a fetch summary]. That an ordinary other user can't assign our SID as owner is [미확인] from the docs I read. Test it with a second account before claiming a verified cross-user guarantee.
3. Send Hello only after that check. Save `instanceId`, and make every later request include it.

**This doesn't prove the server is our binary.** Same-user code can create the pipe first, use the correct owner and fake replies, including "locked". That is a remaining risk, not a solved one. If another user squats the name, the daemon refuses to start (denial of service), while the owner check is meant to reject that server. A name left free after the daemon exits gets the same check.

### 2.4 How the server checks the client
The kernel checks the DACL on open. After reading the first bounded frame, and before acting on it (**including LockNow**):
1. Call `ImpersonateNamedPipeClient`, which uses the security context of the last message read [DOC]. Then `OpenThreadToken(TOKEN_QUERY, OpenAsSelf=TRUE)`, then immediately `RevertToSelf`.
2. Keep this synchronous, with no `.await`, callbacks or logging. Use a guard. If reverting fails, abort the process.
3. Query the token **after** reverting. Require the same user SID, at least medium IL, no AppContainer and a level of at least Identification. Any failure closes the connection without running the command. Record the session ID for diagnostics only.

**PIDs aren't used for authorisation.** Project Zero shows ways to spoof `GetNamedPipeClientProcessId`, including handle duplication with PID reuse. Its advice is not to rely on that PID. I read this through a fetch summary, which didn't cover server PIDs. The summary doesn't say whether `PIPE_REJECT_REMOTE_CLIENTS` stops the SMB technique, so that is [미확인]. I'd treat server PIDs with the same caution. Process handles can give diagnostics, not trust.

### 2.5 Process token
Daemon, GUI and CLI share a pure policy, `evaluate(TokenFacts)`. The **daemon** refuses an elevated token, IL of high or above, IL below medium, AppContainer, and service accounts such as SYSTEM. The GUI and CLI also refuse to launch a daemon or send admin commands from those tokens. If a token can't be queried, refuse. This intentionally blocks the built-in Administrator and many accounts with UAC off. Don't add a bypass flag.

## 3. Wire protocol, v1
**Frame:** `u32 LE length || UTF-8 JSON`. Reject zero or oversized lengths **before allocating**. Reject a BOM, invalid UTF-8, trailing data and depth over 8.

| Limit | Value |
|---|---|
| Request / response | 4 KiB / 256 KiB |
| Pipe instances / control connections after Hello | 8 / 5; more get `busy` |
| First frame / rest of a frame / write | 2 s each, total deadlines that small chunks can't extend |
| Idle control connection | 30 s |
| Requests per control connection | 20/s, burst 40. LockNow is exempt |
| Normal reply / audit reply | 500 ms / 3 s |
| Page size | devices 50, audit 100 (newest) |
| Operation table | 256. Evict only finished entries. Lock and revoke have separate bounded tracking |

Same-user code can still fill all 8 slots. **The reserve protects against ordinary stuck clients, not hostile same-user code.**

Run the existing depth scan before Serde. Use externally tagged enums whose variants are `deny_unknown_fields` **structs**, with `{}` for empty commands. Don't parse into `serde_json::Value` first: it accepts duplicate keys and keeps only the last. Don't use internally tagged enums with unit variants. Test unknown and duplicate fields at **every** level. IDs are canonical lowercase UUIDs. Re-check the length and name rules on the client too. Limit u64 values to `2^53-1`.

### Frozen first frames
Keep these the same in every future protocol version:
```json
{"hello":{"magic":"agettalk-admin","protocol":1,"client":"gui","clientVersion":"0.1.0"}}
{"lockNow":{"magic":"agettalk-admin","requestId":"<uuid>"}}
{"stopGracefully":{"magic":"agettalk-admin","requestId":"<uuid>","instanceId":"<uuid>"}}

{"helloOk":{"protocol":1,"daemonVersion":"0.1.0","instanceId":"<uuid>","bridgeId":"<uuid>","seq":12}}
{"helloMismatch":{"supported":[1],"daemonVersion":"0.1.0","instanceId":"<uuid>"}}
{"lockApplied":{"requestId":"<uuid>","instanceId":"<uuid>","seq":13,"lockEpoch":4,"connectionsCut":2,"persistence":"pending"}}
{"stopAccepted":{"requestId":"<uuid>","instanceId":"<uuid>","seq":14}}
{"refused":{"code":"invalidFrame"}}
```
`lockApplied` means **locked in memory at that moment**, not saved. The frozen frames let a GUI with a different version still lock and stop gracefully. They never allow approval, unlock or a forced stop. With a mismatch, show both versions and only those two actions. Never end or replace a daemon automatically.

### Requests and replies after Hello
```json
{"id":"<uuid>","instanceId":"<uuid>","cmd":{"pairingStart":{}}}
{"id":"<uuid>","instanceId":"<uuid>","seq":42,"result":{"ok":{"accepted":{"operationId":"<same id>"}}}}
{"id":"<uuid>","instanceId":"<uuid>","seq":43,"result":{"error":{"code":"pairingChanged"}}}
```
`seq` is one daemon-wide counter. **Read the state and assign `seq` in the same short critical section as the lock, unlock and save-state updates.** Otherwise an old "unlocked" snapshot could be numbered after a newer lock. Don't hold that mutex during I/O, and document one mutex order.

| Command | Arguments | Result |
|---|---|---|
| `snapshot` | `{}` | Immediate snapshot |
| `devicesList` | `{after:null\|id, limit:1..50}` | Page sorted by ID, plus `devicesRevision`. Restart paging if it changes |
| `auditList` | `{limit:1..100}` | Newest entries; may return `storageBusy` |
| `operationGet` | `{operationId}` | `running`, `done{outcome}` or `unknownId` |
| `pairingStart` | `{}` | Operation → `pairingStarted{sessionId}`, **no token** |
| `pairingQr` | `{sessionId}` | QR payload, only while that session is `open` |
| `pairingCancel` | `{sessionId}` | `cancelled`, or a stale-session error |
| `pairingApprove` | `{shown:{sessionId,pairingId,sas,deviceSpkiFingerprint,deviceName,platform}}` | Operation |
| `pairingReject` | `{sessionId,pairingId}` | Rejected immediately; audit write tracked separately |
| `deviceRevoke` | `{deviceId}` | Cut off immediately, plus a save operation |
| `emergencyLock` | `{}` | Same as `lockApplied`. GUI uses LockNow |
| `emergencyUnlock` | `{expectedLockEpoch}` | Operation |
| `shutdown` | `{}` | Draining status. Repeating it retries failed saves |
| `shutdownForce` | `{unsavedRevision}` | Accepted only in `Draining` with a matching revision |

No commands exist for external access, bind addresses, arbitrary paths, rooms, processes, updates or leaving quarantine. Snapshot shape:
```json
{"lifecycle":"running","mode":"normal","serverName":"거실 PC","serviceAddr":"127.0.0.1:18443",
 "serverKeyFingerprint":"sha256:...","firstRun":false,
 "emergency":{"locked":true,"lockEpoch":4,"persistence":"pending"},
 "pairing":{"sessionId":"<uuid>","phase":"pending","remainingMs":71000,
   "request":{"pairingId":"<uuid>","deviceName":"Pixel","platform":"android",
              "deviceSpkiFingerprint":"sha256:...","sas":"012345"}},
 "deviceCount":2,"connectedDeviceCount":1,"devicesRevision":9,
 "unsaved":{"revision":6,"count":1}}
```
`sas` is `null` in `awaitingReveal` and present only in `pending`. Outside those two phases, `request` is `null`. With no session, `pairing` is `null`. Device rows contain ID, name, platform, serial, registered/expiry/revoked times, permissions, connection count and revocation save state. The connection count needs a new `ConnectionTracker` accessor. A connection isn't a "last seen" time.

**Secrets:** only the explicit `pairingQr` reply contains the token. Keep the retained QR payload in a zeroising wrapper. Drop it when the session leaves `open`, is cancelled or expires, or when the bridge locks or shuts down. Redact `Debug` for QR, SAS and raw frames; never log frame bodies or Serde input. The existing `QrPayload` is cloneable, so wrap it and limit copies. Operation results never contain the token. Serde and pipe buffers may still hold copies, so don't promise complete erasure.

**Retries and disconnects:** `id` is also the operation ID.
- Same ID and same arguments: return the existing operation. Same ID with different arguments: `idConflict`. Wrong `instanceId`: `instanceChanged`, and nothing runs.
- Accepted operations continue if the client disconnects. After reconnecting, use `operationGet` and then `snapshot`. **Never repeat an action automatically.**
- IDs aren't kept forever. Evicted commands stay safe because of state checks: approval needs a matching pending pairing, unlock needs its epoch, revoke is idempotent, and a repeated lock only locks again. A later pairing start may open a *new* session, so clients mustn't automatically retry an old start.
- A command is accepted only once its full frame has been read and checked. If a reply is lost, the client reports "결과 확인 안 됨", not failure.

### What each result means
| Source | Wire result | What the UI may say |
|---|---|---|
| Lock applied, not saved yet | `applied, pending` | Blocked **now**; still saving |
| Lock/revoke `Ok` | `saved` (lock may be `superseded`) | Saved. Revoke keeps `Revoked`, `AlreadyRevoked` and `NotFound` distinct |
| Lock/revoke with `NotSaved`, `Refused` or `Closed` | `notSaved{reason}` | Blocked now, not saved; may be undone by a restart |
| … with `Unknown` | `unknown` | Blocked now; can't tell whether it was saved |
| … with `AnchorBehind` | `savedRollbackProtectionBehind` | Saved, but rollback protection is behind |
| `ApproveError::Storage`, nothing written | `notRegistered{retry:"checkSnapshot"}` | Not registered. Approve again only if the **new** snapshot is still pending |
| `ApproveError::Storage`, other | `endedAndWithdrawn` | Pairing ended. Any registration was revoked **and that revocation was stored** |
| `NotWithdrawn{id,source}` | `notWithdrawn{deviceId,persistence}` | Cut off now; its revocation may be unsaved. Nobody holds the certificate. Revoke again |
| `EmergencyLocked` / `Pairing(e)` / `Internal` | specific error | No certificate issued to the phone; refresh. Don't call `Internal` "nothing stored" |
| Approval `Ok` | `registeredAwaitingCollection` | Registered; the phone still has to collect the certificate. **Not** "connected" |
| Unlock failed, lock still on disk | `stillLocked` | Still locked |
| Unlock failed, disk state uncertain | `stillLockedRestartUncertain` | Locked now; a restart may clear it. Lock again |
| Unlock replaced by a newer lock | `superseded` | Still locked by the newer lock |
| Lost reply, or ID no longer stored | client `unconfirmed` / `unknownId` | Result not confirmed; check the state |

If approval becomes `AnchorBehind` or `Unknown`, current code withdraws the registration. Report the result of that withdrawal, not just the original error.

## 4. Daemon lifecycle and CLI
- **Single instance:** `DirLock` decides, not the pipe name or a PID file. If two launches race, the loser exits with `InUse` and the GUI connects to the winner. Multiple GUI windows are fine because risky actions are bound to IDs.
- **GUI launch:** run `agettalk-bridge.exe` from the **canonical folder of the current GUI executable**. Use a verified absolute path and never search PATH. Reject UNC/network paths and unexpected reparse targets. Pass `--data-dir` and its absolute path as separate `Command` arguments. No shell, `ShellExecute` or `runas`. Resolve the default directory with Windows' known-folder API, not an inherited variable. Set a safe working directory. Keep the normal user environment for future CLI children. Checking then launching still leaves a swap window, and same-user code can replace user-writable binaries. Installer ACLs, signing and DLL loading belong in the packaging slice.
- **Detaching:** null stdio plus `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB`. Breakaway has no effect outside a job; inside one, the job must allow it [DOC]. If it is refused, retry **once** without it, but only for that specific error. Show: "이 환경에서는 창을 닫으면 Bridge도 종료될 수 있습니다." S9 must also test non-inheritable handles. Error 740 (elevation required) is a failure; never launch elevated.
- **Starting:** try to connect for up to 15 s and watch the child process. Map a fixed set of exit codes (`InUse`, key locked, corrupt, rolled back, pipe in use, port in use, elevated, forced while unsaved) to messages without private paths. If it times out but the child is alive, show "still starting", not failed, and **don't start another**. This slice has no log file; add a size-limited, redacted one later.
- **Closing the GUI** only disconnects it. Stopping Bridge is a separate action. Don't kill a daemon for a version mismatch or failed connection.
- **Not in this slice:** autostart, installer, updates and tray. They need a signed install location, upgrade/rollback and sign-out design. The GUI must clearly say Bridge keeps running after the window closes. Until there is a tray, reopening the GUI or running the CLI is how to check or stop it. (B2, 2026-12-08: on Windows the GUI now has a notification-area icon; closing the window hides it there, and only the icon menu's Quit ends the GUI. See admin-gui.md section 5.)
- **Remove the stdin console**, including its token output. Closing stdin must never stop the daemon. Move the SEC-PAIR-11 wording tests to the CLI and GUI.

`agettalk-admin [--data-dir ABS]` supports `status | pair | devices | revoke ID | lock | unlock | audit | stop | stop --force`.
- `pair` stays in one process. It shows a Unicode QR only in an interactive terminal, so a redirect can't capture the token. There is no raw-token option. It then shows the request and SAS, and asks for typed confirmation after the phone shows a match. It sends back **that displayed request**. There is **no non-interactive approve command**; tests use the library. `unlock` and `stop --force` also need interactive confirmation tied to the displayed epoch/revision. Scrollback and terminal recording can still capture the QR and SAS, so warn the user.
- `lock` sends LockNow directly, then may use Hello to watch saving. Proposed exit codes: 0 saved; 3 blocked but pending, unsaved or unknown; 4 unreachable or unconfirmed; 5 untrusted server; 6 version mismatch; 2 usage. A version mismatch after `lockApplied` returns 3, not 6. Print the detailed state too.

## 5. GUI
### Real today, or not available
| Real today | Show as "아직 제공되지 않음" |
|---|---|
| Start/stop Bridge; server name, loopback address, server **key fingerprint** (don't call it "TLS status OK") | Edit server name, address or port; DDNS |
| Device and active-connection counts; devices, expiry, serial, **read-only** permissions | Last seen, failed-connection history, editing permissions, certificate renewal |
| QR pairing, approve/reject, revoke | Rooms, execution profiles, processes, stopping CLI sessions |
| Emergency lock/unlock and recent audit entries | Approval policies and pending CLI approvals |
| | Updates, autostart, tray |

External access: **read-only text with no toggle, address field or "enable" button.** Use "외부 접속: 차단됨 — 보안 검증(G4)이 끝나지 않아 켤 수 없습니다." Unavailable items are plain text, not greyed-out controls that look ready. The audit log currently has only five event types, so don't call it a complete access history. Phones can't reach a loopback-only bridge over the LAN, so don't imply normal phone pairing works today. Say: "현재 개발 빌드는 이 PC 안에서만 연결됩니다. 일반 휴대폰 페어링은 아직 사용할 수 없습니다."

### Screens
- **Global bar:** always visible, outside scroll areas, dialogs and tabs, including when disconnected. It holds the emergency lock button, `Ctrl+Shift+L` and the latest lock/save status. Locking takes one action, since it is the safe direction. Unlocking is on a different page, starts unchecked, needs confirmation and uses the shown epoch. Being reachable doesn't mean it worked. If no valid reply arrives within 2 s, say it is unconfirmed.
- **Connection states:** disconnected, starting, connected, draining, version mismatch, untrusted server. When disconnected, label cached state "마지막으로 확인한 상태" and never show a green "안전함".
- **Quarantine:** add its screen only after that design is approved. Until then, an unknown mode must hide normal controls but keep Lock visible.
- **Pairing:** start → QR and countdown → "휴대폰 응답을 기다리는 중" → SAS and instructions → saving → result. Show the code **only** in `pending`. Count down from `remainingMs` with `Instant`, subtracting the full request round trip. At zero, hide secrets and refresh; the daemon still decides.
- **Approval:** the checkbox starts unchecked and resets if **any shown field**, the session, connection or instance changes. Wait 1 s after a new SAS before enabling approval. Nothing starts focused, and Enter does nothing by default. Approve is separate from Reject. Clicking sends the saved `shown` value from that frame, never the latest snapshot. After `pairingChanged`, clear it and start the check again. None of this can make the owner look at the phone.
- **Devices:** show a short fingerprint or ID next to the untrusted name. Revoking needs confirmation bound to the **device ID**, not its row. Show the save result.

Re-check names with `bridge_protocol::text`. Show them as plain text in quotes on a separate line, limited by width and length. No Markdown, links, icons or layout control. Show rejected characters as `U+XXXX`. Mixed-script lookalikes remain possible, so label names "휴대폰이 보낸 이름(확인되지 않음)".

### Threads and stale replies
- The UI thread only updates the model and draws. **No file, process, token or pipe I/O** (load the font before the first frame).
- The **control worker** has a current-thread Tokio runtime, a bounded command queue of 8 (`try_send`) and the poller. The **safety worker** has its own thread, runtime, connection and one-slot merged lock request. It works while the control worker is stuck. A **launcher worker** handles files and processes.
- Keep only the newest snapshot in a one-value slot. Queue up to 32 operation results; if full, record "refresh needed" and use `operationGet` rather than dropping a result unnoticed. Request a repaint for each change.
- Tag replies with a local connection number. Drop replies from an old connection, the wrong `instanceId`, or with `seq <= lastSeq`. Connection numbers must be **ordered across both workers**. A late reply from an older daemon must not replace a newer instance, but mustn't hide a valid lock result either: show it as "이전 Bridge에서 확인됨" and refresh. Operation results match on `(instanceId, operationId)`, so snapshot ordering must not discard them.
- The safety worker connects and checks the pipe owner on every use. It never uses cached trust. A hung Windows call can still block this worker, though not the UI. After 2 s, show "unconfirmed".

**Clear the QR** when the session leaves `open`. **Clear the SAS** when it leaves `pending`. Clear both on expiry, a session or instance change, disconnect, lock, cancel, shutdown, leaving the page or minimising. Returning to the page needs a new `pairingQr` request. Draw the QR as shapes, not a saved texture. Give it an AccessKit label but never its payload; the SAS must be readable by screen readers. Disable clipboard features. **Can't be prevented:** screenshots, screen sharing, cameras, accessibility tools, same-user memory reads, or leftover copies in egui, GPU, OS or crash-dump memory. Capture blocking isn't a reliable protection, so don't claim it.

### Korean font, accessibility, startup failure
- **Font:** load Malgun Gothic from the folder returned by `GetSystemWindowsDirectoryW`, at `Fonts\malgun.ttf`. Microsoft lists it as shipped with Windows 11 [DOC], and this PC has it. Loading the installed font doesn't redistribute it. Don't use environment variables or per-user fonts. Read a regular file up to 32 MiB. Before giving it to egui, check that it parses, using the same `skrifa` version as epaint, and that it contains the UI's characters. Use `catch_unwind` only as a backup, since a panic may come later. If it is missing or invalid, switch **all safety text to plain English** and show a native Windows message. Never show Korean as empty boxes. Keep egui's default fonts; their crate licence is `(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0`. Include the required notices.
- Rejected: bundling Noto Sans KR now (a larger binary with a source and OFL notice to track; reconsider for macOS/Linux or the installer), and eframe `system_fonts` (extra fontique code, font choice outside our control).
- Enable AccessKit, use a sensible focus order, show text as well as colour, and follow the system theme with a manual override. Test at 200% scaling and in both themes. Test lock, reject, approve and unlock with Narrator and keyboard only. **AccessKit being enabled doesn't prove the app is accessible.**
- If graphics fail to start, show a native message naming the `agettalk-admin lock` command. Don't report that anything was locked.

### Safety wording
| Situation | Korean |
|---|---|
| Lock button | **원격 접속 긴급 차단** — 실행 중인 CLI는 종료되지 않습니다 |
| Lock requested | 차단 요청 중… 아직 차단이 확인되지 않았습니다. |
| Applied, saving | **지금 차단되었습니다.** 디스크에 저장 중입니다. 저장이 확인되기 전에 재시작하면 차단이 풀릴 수 있습니다. |
| Applied, saved | 차단되었고, 디스크에도 저장되었습니다. |
| Not saved | **지금은 차단되어 있지만 저장하지 못했습니다.** 재시작하면 풀릴 수 있습니다. 종료하지 말고 다시 시도하세요. |
| Save unknown | **지금은 차단되어 있습니다.** 저장 여부는 확인할 수 없습니다. 재시작하면 풀릴 수 있습니다. |
| Rollback protection behind | 저장했지만 이전 데이터 복원을 막는 보호 정보는 갱신하지 못했습니다. |
| No lock reply | **차단되었는지 확인하지 못했습니다.** 다시 시도하세요. 계속 실패하면 PC의 네트워크 연결을 끊으세요. Bridge를 강제 종료하면 저장되지 않은 차단·폐기가 사라질 수 있습니다. |
| Pairing code | ① 이 코드를 휴대폰에 직접 입력하세요. ② 휴대폰에 ‘일치’가 표시되는지 확인하세요. ③ 일치할 때만 승인하세요. |
| Checkbox | 내 휴대폰에 ‘일치’가 표시된 것을 직접 확인했습니다. |
| Warning | 휴대폰에서 확인하지 않고 승인하면 다른 사람의 기기가 등록될 수 있습니다. 일치하지 않거나 내 휴대폰이 아니면 거절하세요. |
| Changed | 화면에 표시된 요청이 바뀌었거나 끝나 승인하지 않았습니다. 처음부터 다시 확인하세요. |
| Approved | 기기를 등록했습니다. 휴대폰이 인증서를 받았는지는 아직 확인되지 않았습니다. 휴대폰에서 연결되지 않으면 이 기기를 폐기하세요. |
| Revoke not saved | 지금은 접속이 차단되어 있지만 폐기를 저장하지 못했습니다. 재시작하면 다시 접속할 수 있으니 다시 폐기하세요. |
| NotWithdrawn | 승인에 실패했습니다. 이 등록은 지금 차단되어 있고 인증서를 받은 사람은 없습니다. 폐기가 저장되었는지 확실하지 않으니 이 기기를 다시 폐기하세요. |
| Unlock prompt | 차단을 해제하면 등록된 기기가 다시 접속할 수 있습니다. 기기 목록을 확인했나요? |
| Unlock uncertain | 지금은 계속 차단되어 있지만 재시작하면 풀릴 수 있습니다. 다시 차단하세요. |
| Stop blocked | 원격 접속은 중지했지만 저장되지 않은 차단·폐기가 있습니다. 저장을 다시 시도하세요. 강제로 종료하면 변경 내용이 사라질 수 있습니다. |
| Closing the window | 이 창을 닫아도 Bridge는 계속 실행됩니다. 끝내려면 ‘Bridge 종료’를 선택하세요. |

If the launch warning about job restrictions applies, show it instead of the normal close message. Use the actual save result for NotWithdrawn: `AnchorBehind` means the revocation was saved.

## 6. Dependencies, checked against crates.io on 2026-12-01
| Crate | Decision |
|---|---|
| **eframe/egui** | `=0.37.0`, the latest (2026-10-15), MIT OR Apache-2.0, **MSRV 1.95**. 0.33.3 is MSRV 1.88 but from 2025-12; 0.34 and 0.35 need 1.92. **Recommended:** set `rust-version="1.95"` only for `apps/desktop`, keep the core crates at 1.89, and pin eframe/egui with `=`. Docs list Rust 1.100.1 here, but I couldn't run `rustc`. |
| eframe features | `default-features=false`, with `accesskit,glow,default_fonts`. Leave out `clipboard`, `links`, `persistence`, `system_fonts`, `wgpu` and `inspection`. S6 must confirm that this set builds on Windows. The `App` API changed in 0.34 (`update` → `logic`/`ui`), so older examples may not work. |
| QR | `qrcode =0.15.0`, `default-features=false`, with `std` if needed. MIT OR Apache-2.0, MSRV 1.85, 2026-11-19. It's very new, so review the release. `qrcodegen` 1.8.0 (MIT) dates from 2022. |
| Exe icon | Build dependency `winresource =0.1.34`, `default-features=false` if enough. MIT, 2026-10-12, no declared MSRV. Alternative: `embed-resource` 3.0.12, MIT, MSRV 1.76. |
| IPC | Existing Tokio 1.54.1 and windows-sys 0.61.2. Add only the needed Win32 features to `bridge-admin`. |

**Advisories:** RustSec had no page (404) for eframe, egui, epaint, egui_glow, egui-winit, winit, glow, glutin, wgpu, accesskit/accesskit_winit/accesskit_windows, skrifa, read-fonts, qrcode, winresource, embed-resource, png or windows-sys. **A 404 is not a full audit.** Tokio 1.54.1 has the fixes for RUSTSEC-2026-0384 and -0386. I didn't compare the older Tokio, mio or `image` advisories with the final lockfile. After it's updated, run `cargo audit` and a licence check on **all** dependencies. Path crates still need manual review. eframe always pulls in `image` on desktop. eframe 0.37 uses `glow` 0.17, so don't add 0.18 directly.

**Renderer: use glow.** It avoids the wgpu stack and should use less build memory, but **I have no measurements**. Its tradeoff is OpenGL support on remote desktops, VMs and old drivers. eframe 0.37 added an OpenGL compatibility-profile fallback, but that doesn't guarantee support there. wgpu is eframe's default (since 0.34) and may suit some Direct3D systems better, but adds a larger dependency tree. Reconsider if supported-PC tests fail. Don't build both in this slice. The CLI remains the fallback.

**Memory:** about 4.4 GB was free when I checked. Use `CARGO_BUILD_JOBS=1` for the first GUI build, and no release/LTO build alongside other builds. Record peak memory before trying 2 jobs. Set workspace `default-members` to exclude desktop. **`--workspace` still builds it**, so use `-p` for routine checks. Check the core crates separately on 1.89, excluding desktop. Review Cargo.lock: adding a 1.95 crate must not move core dependencies beyond 1.89.

**Icon:** `assets/icon.png` is 1254×1254 RGBA. Create and commit a 256×256 PNG and a multi-size ICO (16–256 px) once, recording the tool used. Load the PNG through eframe's `icon_data` into the window icon, and check for errors instead of unwrapping. `build.rs` embeds the ICO, version info and an `asInvoker`, per-monitor-DPI-aware manifest. **MSVC builds need a build script and `rc.exe`**; this PC has the x64 10.0.26100 SDK version. Check for duplicate manifest resources [미확인]. Never generate images during a build. Add an `asInvoker` manifest to the daemon and CLI too, when their build scripts are in scope.

## 7. Threats and remaining risks
| Threat | Protection | Remaining risk |
|---|---|---|
| Another local user (T21) | User-only DACL, peer token check, owner check | Not tested with a real second account yet; SYSTEM/admin out of scope |
| Same-user malware (T21/T22) | Strict limits only | **Can approve, unlock, inject, squat, imitate or read memory. Not a security boundary.** A UI prompt doesn't stop it |
| Network access | No TCP, remote clients rejected, NETWORK denied | No test from a second PC yet; remote-control software acts as the local user |
| Name taken before start or after exit | First-instance flag, owner check, no alternate name | DoS; same-user imitation |
| Extra server instance | All 8 slots created before the network starts and kept open | Privileged or same-user attacks |
| Misused client identity | Identification level; immediate revert | OS or privileged compromise |
| PID spoofing or reuse | PIDs never grant access | Diagnostics may be wrong |
| Large, malformed or slow input | Size checks before allocation, strict schema, total deadlines, 8 slots | Same-user code can fill every slot |
| Stuck disk (F5) | Locks and cuts off in memory; saves tracked separately | A process-wide stall, crash or power loss can still lose the save |
| Lost save at shutdown (F6) | Admission gate, drain, retry, bound force | Forced kill, sign-out, power loss |
| Old unlock (T28) | Epoch captured at request and rechecked | Needs the S0 regression test |
| Changed pairing | Exact `shown` values checked in the mutex | Owner may skip the phone check; same-user automation |
| Lost or old reply | Operation ID, instance, ordered `seq`, connection number | Result stays unknown after a crash or restart |
| Token exposure | Explicit QR request, redaction, no raw CLI output | Screen, terminal and memory copies |
| Elevated or injected launch | Token check, direct absolute executable, separate arguments | User-writable files/DLLs and swap races until installer hardening |
| Untrusted names | Validation, plain limited text, fingerprint | Lookalike characters |

Update T21/T22/T28 with these limits. Never say "only AGETTALK can connect" or "malware is blocked".

## 8. Implementation order
`senior` = senior-coder; `impl` = implementer. For each revert check, remove only the named protection, confirm that **the named test fails for the expected reason**, then restore it and re-run. Use unique temp data directories and loopback port 0, never the real data directory. Use channels or hooks instead of sleeps to control races. Give every wait a deadline.

| Slice | Files / owner | Tests | Revert check |
|---|---|---|---|
| **S0 Save safety** (after pairing agent) | `bridge-daemon/src/{bridge,conns,state}.rs`; storage only if hooks need it. **senior** | `queued_unlock_cannot_lift_newer_lock`: hold L1's write, queue U1, apply L2, release, check memory and after restart. Locks merge while saving is stuck; superseded lock isn't `Ok`; revoke is immediate. Shutdown waits for work held **before** queueing and for `withdraw`'s second write; admission/Closed race; retry/force; disk state after failed unlock; concurrent pairing starts and quick restart; no network before `start_network`. | Read epoch after the mutex; remove the gate; treat superseded as `Ok`; remove start serialisation |
| **S1 Pairing snapshot/approval** (after S0) | `bridge-security/src/pairing.rs`, then `bridge.rs`. **senior** | Every phase; no SAS before reveal; change **each** `shown` field, including the session; same pairing ID with changed test data; conflicting reveal and expiry during approval; old cancel; QR dropped when not `open`. | Compare only `pairingId`; compare outside the mutex |
| **S2 Protocol/framing** | new `bridge-admin/src/{proto,frame}.rs`. **impl**, then careful review | Schema examples for every type. Zero/4097-byte/`u32::MAX` length with no allocation; truncated, split and combined frames; BOM, bad UTF-8, depth 9; unknown/duplicate nested fields; ID/u64 limits; maximum pages with worst-case escaping fit; drip-fed bytes hit the total deadline; redacted `Debug`. | Remove length check; restart timeout on each byte; allow unknown fields |
| **S3 Windows pipe** | `transport/{mod,windows}.rs`, `process_token.rs`. **senior** | Exact owner/DACL and label; first-instance squatting; instance 9 refused; wrong owner rejected **before any client byte**; Identification works, Anonymous refused; revert guard; reuse doesn't leak old bytes; aliases match, different directories don't; token rules table. Add the local restricted-token, low-IL and SMB-loopback checks below. | Remove first-instance flag; leave a spare slot; send before checking owner; skip peer check |
| **S4 Admin server** (S0–S3) | `bridge-daemon/src/admin/*`, `lib.rs`, `main.rs`, manifest. **senior** | Result mapping for every variant; duplicate/conflicting ID; old instance; full table; audit read stuck beyond its reply limit still uses the only slot; full control slots still leave LockNow available; client doesn't read replies; client drops before/after acceptance; changed-pairing approval; LockNow returns pending while storage **and** other calls are stuck, then saves after release. Secret marker never appears in logs, lists, errors or results. Stdin EOF doesn't stop the daemon. | Wait for saving before lock reply; tie the operation to the connection; release audit slot on timeout |
| **S5 CLI** (S2/S3, integrate after S4) | `bin/agettalk-admin.rs`. **impl**; review confirmation flow | Exit codes; lock on mismatch; refuse redirected QR/approval; old pairing/epoch; no token option; wording/order tests. | Refetch before approving; print QR when redirected |
| **S6 GUI model/worker** (S2/S3) | `apps/desktop/src/{model,worker}.rs`, manifest. **senior**. Keep the model testable without opening a window | Old-unlocked/new-locked reply order; old connection or instance; overfull result queue triggers refresh; lock worker runs while control worker is stuck; lost reply never shows "blocked"; QR/SAS cleared for each trigger; checkbox/`shown` reset. | Remove seq, instance or connection checks; share one worker; send latest values instead of shown ones |
| **S7 GUI screens** (S6) | `main.rs`, `fonts.rs`, `text.rs`, `ui/*`. Pairing/lock: **senior**; devices/audit/unavailable: **impl**, after shared UI types are fixed | Model/view tests where practical; no external-access control; approval off without SAS/confirmation; lock bar on every page; bidi, emoji, control and long names; missing, oversized, corrupt or incomplete font uses English; Windows checks at 200%, both themes, keyboard and Narrator. | Remove reveal gate/checkbox reset; hide lock bar; use Korean after font failure |
| **S8 Icon/resources** (after S6 creates package) | desktop `build.rs`, assets and package resource settings. **impl** | Icon loads; final exe contains icon and one `asInvoker` manifest; daemon/CLI manifests too, if included. | Remove icon/resource step and inspect the exe |
| **S9 Launch** (S4/S6) | `apps/desktop/src/launch.rs`, then one-line hooks in `worker.rs`/UI. **senior** | Planted PATH exe ignored; spaces, quotes and Unicode stay one argument; UNC/reparse/elevated refused; handles closed; launch race; timeout doesn't start a duplicate; early-exit mapping. **Start from GUI, close or kill GUI, check same daemon PID/instance and lock through CLI, then stop.** Test jobs that allow and block breakaway; the blocked case must warn. | Search PATH; combine arguments; tie child to GUI; hide breakaway failure |
| **S10 Docs/security review** | PROTOCOL, SPEC, DEV_PLAN, INSTALL, RECOVERY, threat/requirements/results and ADR. **impl**, then reviewer | Split SEC-IPC-01 into ACL, remote, squatting, framing, save and shutdown items. Also fix old docs: PROTOCOL §1.2 says the registry is memory-only; SECURITY_TEST_RESULTS says DB storage/encryption is missing and keys are memory-only. Keep historical test evidence dated. | Check every claim against recorded results |

**Review:** review S0/S1, S3, S4, S6's lock/approval logic and S9 separately as high risk. S5, S7's simple screens, S8 and S10 can be reviewed together. Pairing and lock screens need their own review.

### What can be tested here
**Expected to run here without admin rights or a second account. Nothing has run yet:**
- Framing, slow-client, disconnect, race and fault tests; real same-user pipes and squatting by another same-user process; exact DACL checks; GUI-close/daemon-survival and job tests.
- **Partial substitutes only:** a restricted token with the user SID disabled, a lowered-IL token, and connecting through `\\localhost\pipe\...`. These token operations should work without admin rights, but that is [미확인]. SMB loopback needs the Windows Server service and may not match a remote PC. For the loopback case, test the reject flag **without** the `NU` deny, the deny **without** the flag, then both. Otherwise one protection can hide a fault in the other. First check that an unprotected test pipe accepts the connection; a failed connection alone doesn't prove either protection works. Skip and record the reason if setup isn't possible. **Skipped is not passed.**
- Windows UI checks need an interactive desktop. Record what was run by hand.

**Mark 미검증 until really run:** a different Windows account connecting or squatting (including setting our SID as owner); another PC over SMB; real elevated/built-in Administrator/UAC-off/service tokens (pure policy tests don't count); a second session, RDP or OpenSSH; AppContainer unless a real one is used; sign-out and power loss; OpenGL on RDP, VMs and old drivers; signed installs; every Unix pipe, key or GUI path. Don't create accounts, enable services or change firewall settings just for these tests.

### Parallel work and builds
1. The pairing agent finishes first. One senior-coder then does S0 → S1 in order. Both touch pairing or daemon files, so don't overlap with that agent.
2. One integrator first creates the `bridge-admin` package and module files, and **alone edits root `Cargo.toml` and `Cargo.lock`**. S2 and S3 can then run alongside S0/S1 in separate new files. Fix the `lib.rs` exports beforehand or leave them to the integrator.
3. S4 waits for S0–S3. S5 can be written against the fixed client API alongside S4, then tested afterwards.
4. S6 can be written alongside S4 in desktop files. Once S6 fixes the interfaces, its owner sets up `launch.rs` and the module hooks. S7's simple and safety screens, S8 and S9 then use **separate files**. The integrator makes shared hook and package changes.
5. Writing can run in parallel. **Cargo builds, tests, clippy and audits can't:** one person runs them one at a time. Don't run them beside Gradle, Flutter or Next.js builds. Start with `cargo test -p bridge-admin`, then the changed daemon/security packages, then desktop. Run the full workspace check last, alone. S10 waits for actual results.

## 9. Proposed ADR-0007
> **ADR-0007: 로컬 관리 IPC와 데스크톱 프로세스 분리**
> **상태:** 제안됨(구현 및 검증 전)
>
> **결정:** Windows 관리 기능은 현재 사용자용 Named Pipe로만 제공하고, TCP 관리 포트는 열지 않는다. 명시적 DACL, 원격 클라이언트 거부, 첫 인스턴스 확인, 클라이언트의 파이프 소유자 확인, 서버의 토큰 확인을 사용한다. PID와 capability token은 인증에 쓰지 않는다. 같은 사용자 권한의 악성 코드와 관리자/SYSTEM은 막지 못한다.
>
> 요청과 저장 작업의 수명을 분리한다. 긴급 차단과 기기 폐기는 메모리에 먼저 적용한 뒤 바로 응답하고, 저장 상태는 따로 표시한다. 차단 해제는 화면에 표시된 lock epoch에 묶는다. 페어링 승인은 화면에 표시된 모든 값을 같은 mutex 안에서 비교한다. 종료할 때는 네트워크를 먼저 닫고 저장을 기다린다. 저장되지 않은 차단·폐기가 있으면 자동으로 종료하지 않는다. 강제 종료하려면 현재 미저장 목록을 확인해야 한다.
>
> GUI는 서버 로직이 없는 별도 egui/glow 프로세스다. GUI를 닫아도 daemon은 계속 실행된다. 실행 환경이 프로세스 분리를 막으면 사용자에게 경고한다. stdin 콘솔은 제거하고 관리 CLI를 제공한다. daemon은 관리자 권한으로 실행하지 않는다. 자동 실행, 트레이, 설치, 업데이트, 외부 접속은 이 범위에 포함하지 않는다.
>
> **결과:** 화면에서 ‘지금 차단됨’과 ‘저장됨’을 구분한다. 같은 사용자의 코드는 여전히 관리 명령을 실행하거나 서버를 사칭할 수 있다. 전원 차단이나 강제 종료 시 저장되지 않은 변경이 사라질 수 있다. Unix socket과 실제 다른 사용자·원격 PC 시험은 미검증이다. desktop crate에만 Rust 1.95를 요구한다(제품 책임자 승인 필요). core crate는 1.89를 유지한다.
>
> **대안:** loopback HTTP, PID 인증, token 파일, push 이벤트, 별도 안전 파이프, wgpu, 이전 버전의 eframe. 위 설계의 이유로 채택하지 않았다.

If quarantine also needs ADR-0007, agree on the numbers before either is added.

## 10. Product owner decisions
Only these need a product owner decision. The defaults below can guide planning, but **they are not approval**:
1. **Rust 1.95 for desktop only?** Recommended: yes, for current eframe 0.37.0. Otherwise use 0.33.3 and accept an older release line. S6 waits for this.
2. **Allow approval and unlock from the owner's RDP session?** "Local only" could mean a process on this PC or someone physically at it. Recommended: allow RDP, always keep Lock available, and document this. To require physical presence, add a reliable session check for approval/unlock and test it. That still wouldn't detect all remote-control software. Settle this before S4.
3. **Confirm that the built-in Administrator and UAC-off accounts aren't supported.** The current rule against running as administrator requires this. Don't add an exception without changing that rule.
4. **Allow a confirmed forced exit when lock or revocation saves are stuck?** Recommended: yes, with the exact warning and current unsaved revision. Without it, a permanently stuck disk can leave only Task Manager or a reboot, which lose the same unsaved state without the warning. Settle this before S4.

Everything else here is an engineering default. Autostart, tray, installer and update choices can wait for their own slice. **G4 stays closed.** Approving this design doesn't authorise external access, signing, publishing or account changes.

## Sources
- Windows: [CreateNamedPipe](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createnamedpipew), [pipe security](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights), [client impersonation](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-impersonatenamedpipeclient), [impersonation levels](https://learn.microsoft.com/en-us/windows/win32/secauthz/impersonation-levels), [CreateFile](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew), [integrity levels](https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control), [SDDL](https://learn.microsoft.com/en-us/windows/win32/secauthz/ace-strings), [SetSecurityInfo](https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-setsecurityinfo), [token elevation](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-token_elevation), [process flags](https://learn.microsoft.com/en-us/windows/win32/procthread/process-creation-flags), [console events](https://learn.microsoft.com/en-us/windows/console/handlerroutine), [Windows 11 fonts](https://learn.microsoft.com/en-us/typography/fonts/windows_11_font_list)
- Precedents and PID spoofing: [.NET PipeOptions](https://learn.microsoft.com/en-us/dotnet/api/system.io.pipes.pipeoptions), [.NET client source](https://raw.githubusercontent.com/dotnet/runtime/main/src/libraries/System.IO.Pipes/src/System/IO/Pipes/NamedPipeClientStream.Windows.cs), [Project Zero](https://projectzero.google/2019/09/windows-exploitation-tricks-spoofing.html)
- Crates: crates.io API pages for the crates in §6, [eframe changelog](https://raw.githubusercontent.com/emilk/egui/0.37.0/crates/eframe/CHANGELOG.md), [egui system fonts](https://docs.rs/crate/egui_system_font_provider/0.37.0), [RUSTSEC-2026-0384](https://rustsec.org/advisories/RUSTSEC-2026-0384.html), [RUSTSEC-2026-0386](https://rustsec.org/advisories/RUSTSEC-2026-0386.html)
- Main local files:
  - `D:\Project\prj_agettalk\crates\bridge-daemon\src\{bridge,main,conns,state,config,server}.rs`
  - `D:\Project\prj_agettalk\crates\bridge-security\src\pairing.rs`
  - `D:\Project\prj_agettalk\crates\bridge-storage\src\{handle,store,fsutil}.rs`
  - `D:\Project\prj_agettalk\crates\bridge-protocol\src\{validate,text,pairing}.rs`
  - `D:\Project\prj_agettalk\Cargo.toml` and `D:\Project\prj_agettalk\Cargo.lock`
- Tokio 1.54.1 and mio 1.2.5: local Cargo registry source
---

## 부록 A. S2 리뷰 후 결정 (2026-12-01, 구현 전)

본문과 다르면 이 부록을 따른다. 모두 S4(서버)를 만들기 전에 구현하고 다시 리뷰한다.

### A1. 정상이지만 특이한 데이터가 상태를 가리지 않게 한다
- 구조, 타입, 범위, 크기, 깊이, 중복 키, 페어링 단계별 SAS 규칙은 계속 엄격하게 검사한다.
- 데이터 사이의 관계만 확인하는 규칙은 디코딩 오류로 처리하지 않는다: `connectedDeviceCount <= deviceCount`, `registeredAt <= expiresAt`, `revokedAt >= registeredAt`. 값을 맞추려고 실제 데이터를 바꾸거나 잘라내지도 않는다. `connectedDeviceCount`는 연결 수가 아니라 **서로 다른 기기 수**다.
- 기기 이름이 현재 규칙에 맞지 않으면 `name: null`로 보내고, 화면에는 "표시할 수 없는 이름"과 기기 ID를 보여준다. 그 기기도 폐기할 수 있어야 한다. 플랫폼, 권한, 감사 이벤트는 모르는 값도 받되 "알 수 없음"으로만 표시한다. 정상이나 성공으로 해석하지 않는다.
- 보낼 수 없는 행은 조용히 빼지 않는다. 페이지에 `omitted` 개수를 넣고 화면에 경고한다. `snapshot`은 기기 행이나 감사 기록에 의존하지 않는다.
- 응답을 만들 수 없으면 침묵하지 않고 작은 오류를 보낸다. 목록을 만들지 못해도 LockNow와, ID를 지정한 폐기는 동작해야 한다.
- daemon의 변환은 실패하지 않아야 한다. 위의 특이한 데이터를 모두 테스트한다.

### A2. 고정된 첫 프레임의 호환성
- `hello`와 `lockNow` 요청, 그리고 모든 첫 응답은 **모르는 추가 필드를 무시한다.** 알려진 필드가 중복되거나 빠지거나 타입이 틀리면 거부한다. 최상위에는 여전히 키가 정확히 하나만 있어야 한다. 크기, UTF-8, 깊이 제한도 같다. 무시한 필드는 어떤 동작에도 쓰지 않는다.
- `stopGracefully`와 Hello 이후의 모든 메시지는 계속 엄격하다. 고정된 프레임으로는 승인, 차단 해제, 강제 종료를 할 수 없다.
- `lockApplied.persistence`는 `pending | notSaved`이며, 모르는 값은 **"지금 차단됨, 저장 여부 알 수 없음"**으로 처리한다. "차단되지 않음"으로 처리하지 않는다.
- LockNow를 보낸 뒤 응답을 해석할 수 없으면 실패가 아니라 **"확인되지 않음"**이다.
- 오류 코드는 모르는 값도 받을 수 있지만 보내지는 않으며, 절대 성공으로 처리하지 않는다.
- Hello 이후의 형식이 바뀌면 프로토콜 버전을 올린다. 버전이 다르면 LockNow와 정상 종료만 허용한다.

### A3. 중간에 취소된 읽기와 쓰기
- 상태를 가진 `FrameReader`/`FrameWriter`를 쓴다. 오류, 시간 초과, 프레임 중간의 취소가 발생하면 그 연결은 더 이상 쓸 수 없다. 첫 바이트를 기다리는 동안의 취소는 안전해야 한다.

### A4. 결과의 의미
- `unlocked`에 저장 결과를 넣어, 저장됐지만 롤백 보호 갱신이 늦은 경우를 구분한다.
- `notWithdrawn`의 저장 상태에는 최종 결과만 쓴다: `notSaved`, `unknown`, `savedRollbackProtectionBehind`.
- `internal`은 **저장 여부를 알 수 없음**을 뜻한다. "등록되지 않음"으로 표시하는 결과와 분리한다.
- 없는 기기를 나타내는 방법은 즉시 오류 하나로 통일한다.
- `alreadyRevoked`에는 저장 결과를 넣는다. 이전 저장이 끝나기 전에는 작업을 완료로 표시하지 않는다. 디스크에서 폐기 상태로 불러온 기기는 저장된 것으로 본다.
- `pairingReject`는 바로 적용한다. 감사 기록 저장이 실패해도 응답이나 종료를 막지 않는다.
- 해석할 수 없는 요청에는 `invalidRequest`를 보내고 연결을 닫는다.

### A5. 기타
- JSON 깊이 제한을 8에서 **10**으로 올린다. 지금 가장 깊은 정상 응답이 정확히 8단계라서 여유가 없다.
- 시간은 unix 초 단위로 보내고, 순서는 `seq`로만 판단한다. 1970년 이전 시간은 0으로 바꾸지 않고 `null`로 보낸다.
- QR JSON 버퍼는 처음부터 16 KiB로 잡고, 비밀값을 담은 버퍼가 커지지 않는지 테스트한다.
- `PageLimit`의 최댓값은 컴파일할 때 검사한다. 모르는 mode 이름에는 하이픈도 허용한다. 소스 문자열을 검색하는 테스트 대신 실제 파싱 결과를 테스트한다.
- 패키지를 루트 워크스페이스에 합칠 때 `serde_json`의 `arbitrary_precision` 기능이 켜지지 않았는지 확인한다.

### A6. Windows pipe 구현에서 확인된 사항 (§2.2, §2.4, §7보다 우선)
- **peer 검사가 끝날 때까지 클라이언트의 어떤 데이터도 미리 읽지 않는다.** impersonation은 pipe에서 마지막으로 읽은 데이터의 보안 문맥을 쓴다. Tokio/mio가 미리 읽으면 첫 프레임을 보낸 쪽이 아닌 다른 쪽의 권한을 검사할 수 있다. 재현 결과, 권한이 낮은(low IL) 쪽이 보낸 프레임이 medium IL로 허용되었다. 읽기를 취소하는 방법도 막지 못했다. 취소된 읽기가 문맥을 바꾼 경우가 4,000회 중 3회였고, 실제 검사에서도 low IL 프레임이 허용되었다.
- 첫 프레임은 정확한 크기만큼만 읽고, 검사하는 동안 대기 중인 읽기가 없어야 한다. 검사를 통과한 뒤에만 Tokio로 넘긴다. `FrameReader`는 첫 프레임보다 많이 읽으면 안 된다. 이 규칙은 현재 Windows 빌드의 실측 동작에 의존하므로, Windows를 크게 업데이트하거나 mio/Tokio 버전을 바꾸면 경쟁 테스트를 다시 실행한다.
- 이 PC의 SMB loopback에서는 `PIPE_REJECT_REMOTE_CLIENTS`가 접속을 막았다. loopback token에 NETWORK 그룹이 없어 **`NU` deny만으로는 막지 못했다.** `NU` deny는 DACL에 들어 있는 것만 확인했고, 실제 효과는 미검증이다. 다른 PC에서의 접속도 시험하지 않았다.
- 서버가 pipe를 disconnect하면 클라이언트에는 EOF가 아니라 `ERROR_PIPE_NOT_CONNECTED`(233)가 올 수 있다. 전송 계층은 원래 OS 오류 코드를 보고, 첫 바이트 전이면 연결 종료로, 프레임 도중이면 `Truncated`로 처리한다. 다른 I/O 오류를 EOF로 바꾸지 않는다. 쓰기 성공은 상대가 받았다는 뜻이 아니다. LockNow를 보낸 뒤 응답을 받기 전에 연결이 끝나면 항상 **"확인되지 않음"**이다.
- 서버는 마지막 응답 뒤에 `finish`를 호출해야 한다. 바로 연결을 닫으면 응답이 사라질 수 있다. S4는 store를 연 뒤 pipe를 열고, 쓸 수 없는 인스턴스가 생기면 경고한다.

### A7. S3 리뷰 후 결정 (2026-12-01, 구현 전)
**S4 전에 끝낼 일**
- **스레드 수명:** Windows는 I/O를 시작한 스레드가 끝나면 대기 중인 overlapped I/O를 취소할 수 있다. completion port에 연결된 handle에서도 그런지는 **미확인**이다. 별도 스레드에서 `bind`한 뒤 그 스레드를 끝내고 접속하는 시험을 만든다. 연결을 정리(drop)한 스레드가 끝나는 경우도 시험한다. 취소된다면 I/O를 전용 스레드에서 시작하도록 바꾼다. 취소되지 않더라도 S4의 `bind`, `accept`, 연결 정리는 계속 유지되는 런타임 스레드에서 한다. multi-thread Tokio runtime에서도 시험한다.
- **첫 프레임 이후의 요청:** peer 검사는 **첫 프레임만** 확인한다. 이후 요청을 누가 보냈는지는 보장하지 않는다. 다른 프로세스가 이후 요청을 보내려면, pipe를 열 수 있는 같은 사용자 프로세스가 handle을 넘겨줘야 한다. 같은 사용자의 악성 코드에 해당하므로 범위 밖으로 두고 한계로 적는다. 클라이언트 handle은 상속되지 않게 유지한다. 문서와 화면에서 "모든 요청의 발신자를 확인한다"고 설명하지 않는다.
- 진단용 `session_id`를 읽지 못해도 LockNow를 거부하지 않도록 선택 값으로 바꾼다. 권한 판단에 쓰는 정보를 읽지 못하면 계속 거부한다.
- 로컬에서 할 수 있는 시험을 추가한다: 다른 SID를 owner로 지정한 pipe 생성, restricting SID가 있는 token과 `TokenIsRestricted` 검사, 실제 AppContainer(관리자 권한이나 설정 변경 없이 만들고 정리할 수 있을 때만), 첫 프레임을 여러 writer가 나눠 보내는 경우, `DirectOp`를 읽는 중의 0바이트 쓰기, `hEvent` low bit의 효과와 low bit가 없는 대조군, 생성 직후와 disconnect 사이의 접속.
- `DirectOp`는 작업이 끝났다는 것을 명확히 확인한 뒤에만 메모리를 해제한다. 확실하지 않으면 해제하지 않고, 그런 경우를 시험에서 셀 수 있게 한다.
- volume serial이 0이면 거부할지 문서와 실제 동작을 확인해 정한다. mio 버전이 바뀌면 시험이 실패하게 한다.
- 건너뛴 시험은 통과로 세지 않는다. 검증 보고에서는 출력에 `SKIPPED`가 있는지 반드시 확인한다.

**G4 전에 끝낼 일 (실제 환경이 필요함)**
- 두 번째 Windows 계정: 접속, 이름 선점, 우리 SID를 owner로 지정, 접근 권한 0 또는 `FILE_READ_ATTRIBUTES`만으로 열어 인스턴스를 차지할 수 있는지.
- 다른 PC의 SMB 접속과 NETWORK token에 대한 `NU` deny, RDP, OpenSSH, 관리자 권한 프로세스.
- 출시할 Windows 빌드에서 경쟁 시험을 다시 실행한다. 관련 시험을 건너뛴 채로 통과 처리하지 않는다. Application Verifier 또는 page heap으로 `DirectOp`를 점검한다.

### A8. S2 수정 후 확정 (2026-12-01)
- **`superseded`는 현재 차단 상태를 뜻하지 않는다.** 차단 저장의 `superseded`는 나중의 유효한 해제로 그 차단이 이미 풀렸다는 뜻이고, 해제의 `unlockSuperseded`는 더 새로운 차단 때문에 해제되지 않았다는 뜻이다. 화면은 이 결과만으로 "차단됨"이나 "해제됨"을 표시하지 않고, 항상 새 `snapshot`의 현재 상태를 보여준다. 본문 표의 "Still locked by the newer lock" 설명은 이 규칙으로 바꾼다.
- `pairingCancelled`에는 철회된 기기 목록을 넣지 않는다. 취소와 watchdog이 동시에 철회하면 목록이 빠질 수 있기 때문이다. 클라이언트는 취소 후 기기 목록과 `unsaved`를 새로 읽어야 하며, 빈 결과를 "철회된 기기 없음"으로 해석하지 않는다.
- `snapshotMinimal`에는 페어링과 기기 정보가 없다. 이는 **알 수 없음**이지 "없음"이 아니다. `locked=true`이고 저장 상태가 null이면 차단 중이지만 저장 여부는 알 수 없는 것이다.
- `refused`의 `busy`와 `invalidFrame`은 요청을 실행하지 않았을 때만 보낸다. 한 연결에서는 LockNow를 하나만 보내고, 거부되었다고 "차단되지 않음"으로 표시하지 않는다.
- 저장된 기기 ID가 정식 UUID가 아니면 IPC로 폐기할 수 없으며 `omitted`로 경고한다. 그런 ID로는 인증서 로그인을 할 수 없다.

### A9. S2 재검토 후 결정 (2026-12-01, A7 작업이 끝난 뒤 구현)
**S4 전에 고칠 것**
- **시작하지 않은 작업:** 다른 해제가 진행 중이거나(`UnlockError::InProgress`) 작업 한도에 닿았을 때(`ApproveError::Busy` 등)는 접수하지 않고 즉시 오류 `notStarted{reason: inProgress | tooManyOperations}`를 보낸다. 이 오류는 **요청한 작업이 실행되지 않았다**는 뜻이다. 작업이 실행됐을 수 있으면 쓰지 않으며, `internal`로 바꾸지도 않는다. 모르는 reason은 "확인되지 않음"으로 처리한다. daemon의 실제 오류 종류는 폐기 버그 수정이 끝난 뒤 다시 대조한다.
- **차단 번호 불일치:** 작업을 접수하기 전에 확인하면 `lockEpochMismatch`, 접수한 뒤 더 새로운 차단에 밀리면 `unlockSuperseded`다. 두 경우 모두 화면은 새 `snapshot`으로 현재 상태를 확인한다.
- **LockNow API:** 연결을 넘겨받아 보내기부터 응답 읽기까지 한 번에 처리한다. 한 연결에서 한 번만 쓸 수 있고, request ID는 내부에서 새로 만든다. 보내기 전 실패만 `NotSent`다. 호출자가 프레임과 응답을 직접 짝짓는 API는 공개하지 않는다.
- **중복된 기기 ID:** 같은 ID의 기록이 여러 개면, 그중 하나라도 폐기된 경우 **폐기된 상태로 표시한다.** 나머지는 `omitted`에 포함하고 화면에 경고한다. 중복된 감사 `seq`는 어느 쪽이 맞는지 알 수 없으므로 하나를 고르지 않고 모두 `omitted`로 센다.
- 관대한 첫 프레임에서 escape로 표기한 알려진 키가 중복된 경우, 취소 후 다시 읽을 때 전체 시간 제한이 늘어나지 않는 경우, 패닉 중 읽기·쓰기가 중단된 경우의 시험을 추가한다.

**S4 규칙 (각각 시험한다)**
- 실행을 시작한 뒤에는 `busy`나 `invalidFrame`을 보내지 않는다. LockNow에는 예약된 슬롯을 쓰며 `busy`를 보내지 않는다.
- 읽기를 취소하고 다시 호출해도 시간 제한을 새로 시작하지 않는다. 제한 시간은 반복문 밖에서 한 번만 계산한다. 쓰기 제한은 일반 응답 500ms, 감사 응답 3초로 하며, 시간이 지나면 연결을 닫는다. LockNow 응답을 보내지 못하더라도 적용한 차단은 취소하지 않는다.
- `NotPersisted`는 안쪽 `StoreError`를 보고 변환한다. `AnchorBehind`는 저장된 것이다. 모르는 값을 나타내는 `Unrecognized`는 보내지 않으며, daemon이 만들 수 있는 모든 결과가 인코딩되는지 시험한다.
- 길이 오류, 잘린 프레임, 시간 초과, peer 거부가 발생하면 응답 없이 닫을 수 있다. LockNow를 보낸 클라이언트는 이를 "확인되지 않음"으로 표시한다.
- `replyUnavailable`과 모르는 오류는 실패가 아니라 "확인되지 않음"으로 표시한다. 취소 결과는 "등록된 기기가 없음"을 뜻하지 않는다.
- 버전 문자열은 32자, 지원 버전 목록은 8개까지라는 규칙도 고정된 형식의 일부다. 출시 전에 바꿀 필요가 있는지 확인한다.

### A10. A7 실측 결과와 S4 규칙 (2026-12-01)
- **스레드 종료:** 이 PC(Windows 11 26200)에서는 I/O를 시작한 스레드가 끝나면 event를 쓰는 overlapped I/O가 취소되었다. completion port에 연결한 handle과 `DirectOp`의 low bit 방식도 마찬가지였다. 그래서 예전 코드는 `bind`한 스레드가 끝나면 pipe 8개를 모두 잃었다. 이제 모든 `DirectOp`는 전용 I/O 스레드에서 시작한다. mio는 event를 쓰지 않으며, 이 빌드에서 시험한 mio 작업은 계속 진행되었다. 다른 Windows 빌드에도 같다고 보지 않는다.
- **restricting SID:** peer와 프로세스 검사 모두 `TokenRestrictedSids` 목록이 비어 있지 않거나 읽을 수 없으면 거부한다. `TokenHasRestrictions`는 일반 split-token 프로세스에서도 true였으므로 쓰지 않는다.
- **첫 프레임을 여러 writer가 나눠 보내는 경우:** dynamic tracking에서는 마지막으로 읽은 바이트를 쓴 쪽만 검사한다. 앞부분을 low IL이 쓰고 마지막 바이트를 medium IL이 쓴 프레임은 **허용된다.** handle을 공유한 medium 프로세스가 있어야 하므로 같은 사용자의 악성 코드에 해당하며, 한계로 남긴다. static tracking에서는 연 쪽을 검사한다.
- **S4:** multi-thread Tokio runtime을 쓰고, `bind`, `accept`, 연결 정리는 계속 유지되는 런타임 스레드에서 한다. mutex를 잡은 채 연결을 정리하지 않는다. 연결 정리는 약 4초, listener 정리는 약 16초까지 막힐 수 있다(코드상 제한, 실측 아님). `DisconnectNamedPipe`가 멈추면 제한이 없다. **LockNow 처리가 이 작업을 기다리지 않도록 하고, 정리 작업이 멈춘 상태에서 시험한다.** `accept`에는 시간 제한을 두고 매번 `usable_instances()`를 확인해, 줄어들면 경고한다. `AllInstancesBroken`이면 정상 종료를 시작하고, IPC로 긴급 차단을 보낼 수 없다고 알린다.
- mio 버전 시험은 Tokio 버전을 확인하지 않는다. Tokio를 바꿀 때도 같은 시험을 다시 한다.

### A11. 폐기·연결 차단 수정 재검토 후 결정 (2026-12-01, 구현 전)
**daemon에서 S4 전에 고칠 것**
- **다른 실행에서 온 요청:** Hello 이후의 모든 요청과 `stopGracefully`는 먼저 `instanceId`가 일치해야 한다(강제 종료를 만든다면 강제 종료도 포함). LockNow만 예외다. 미저장 변경의 `revision`도 실행할 때마다 무작위로 시작한다. 범위는 2^53-1을 넘지 않게 하며, 다른 실행의 값으로 강제 종료할 수 없게 한다.
- **서명 중에 닫힌 페어링:** 서명이 끝나면 같은 mutex 안에서 세션이 열려 있고 상태가 여전히 `Approving`인지 다시 확인한다. 아니면 디스크에 등록하거나 "승인됨" 감사 기록을 남기지 않는다. 확인 후 등록을 저장하는 동안 닫히는 경우는 기존 철회 과정으로 처리한다.
- **읽기 작업 때문에 종료가 멈추는 경우:** `audit_log`, `update_state` 등의 읽기도 개수를 제한하고 추적한다. 저장되지 않은 변경과 진행 중인 쓰기가 **모두 없을 때만**, store 닫기가 10초를 넘으면 "저장할 것은 없지만 저장소를 닫지 못함"으로 표시하고 별도 종료 코드로 프로세스를 끝낼 수 있다. 저장할 것이 남아 있거나 상태를 알 수 없으면 쓰지 않는다. 이 조건은 프로세스를 끝내기 직전에 원자적으로 다시 확인하고, 그 뒤에는 새 작업을 받지 않는다. 차단·폐기는 끝낼 때까지 메모리에 적용하고, 저장되지 않으면 그대로 알린다. 종료를 확정하기 전에 차단이나 폐기가 들어오면 확정을 취소한다. `start_pairing` 대기 수도 제한한다.
- **우회 방지:** registry와 connection의 상태 변경 함수는 저장 추적을 거치지 않고 호출할 수 없게 타입이나 공개 범위로 막는다.
- **Closed와 미저장 상태:** `Closed`만 보고 모두 저장됐다고 판단하지 않는다. `unsaved`가 비어 있는지도 확인한다.
- **차단 번호:** 내부 `epoch`와 화면용 `number`를 서로 다른 타입으로 만든다. IPC에는 epoch를 `lockEpoch`로 보내고, 화면용 번호는 `lockNumber`로 따로 보낸다. 해제에는 epoch만 쓴다. 본문의 작은 epoch 예시는 옛 형식이다.
- **이미 저장된 폐기:** 디스크에 저장된 증거가 있는 기기를 다시 폐기하면 추가 쓰기에 실패해도 미저장으로 바꾸지 않는다. 추가 쓰기를 하지 않는 방법을 우선 검토한다.
- **감사 기록 누락:** 거절은 항상 적용한다. 거절 기록을 남기지 못하면 빠진 개수를 세고, 다음에 감사 기록을 쓸 때 누락 사실을 남기는 방법을 검토한다. 저장 형식이나 스키마를 바꿔야 하면 바꾸지 말고 보고한다. 프로세스가 끝나면 메모리에 센 개수는 사라진다.
- 차단 후에는 종료 중의 ping도 새로 보내지 않는다. OS 난수를 얻지 못하면 패닉 대신 시작 오류를 반환한다.
- 시험: 서명 중 종료·취소·차단, 멈춘 읽기와 store 닫기, 입력이 계속 들어올 때의 차단·만료, 멈춘 101 응답, 실제로 겹치는 저장 작업, 값의 최대 범위. pong이 쌓이는 문제의 시험은 수동 pong 처리를 없앴을 때 실패하는지 다시 확인한다.

**롤백 기록을 연결할 때 다시 확인할 것:** 모든 store 쓰기(변경이 없는 호출 포함)는 DB, anchor, 롤백 기록을 모두 맞춘 뒤에만 `Ok`를 반환해야 한다. 작업자는 하나이고 순서대로 처리해야 하며, 모든 쓰기는 `Ops::write`를 거쳐야 한다. 이 조건이 바뀌면 보호 경고를 지우는 규칙도 다시 검토한다.

**G4 전에 해결할 것:** 일반 서비스의 응답 쓰기·본문·요청 시간 제한, handshake 자리와 IP별 연결 제한, 프레임과 ping 속도 제한, ping으로 유휴 시간을 계속 연장하는 문제, SEC-DOS-04, 읽지 않은 요청 본문에 대한 hyper의 동작, 부하가 있는 PC에서 멈춘 송신 시험을 다시 실행하는 것.

### A12. Windows 전용 I/O 스레드 리뷰 후 결정 (2026-12-01, A9 작업이 끝난 뒤 구현)
**S4 전에 고칠 것**
- **일시적인 오류로 연결 자리를 잃지 않게 한다.** I/O가 **시작되지 않은 것이 확실한 경우**(대기열이 가득 참, 자원 부족, 시작 전 시간 초과)에는 인스턴스를 disconnect된 상태로 보관하고, 간격을 늘려가며 다시 시도한다. 시작했는지 확실하지 않은 인스턴스만 재사용하지 않는다. 재시도가 이름을 비우거나 미리 읽기를 허용해서는 안 된다.
- **I/O 스레드가 살아 있지만 멈춘 경우도 알아낸다.** 정해진 시간 안에 응답하는지 확인하는 요청과, 죽은 스레드와 멈춘 스레드를 모두 반영하는 `health()`를 만든다. `usable_instances()`만으로 정상이라고 판단하지 않는다. 확인 작업이 일반 I/O를 막아서는 안 된다. 비정상 상태가 되면 S4는 긴급 차단을 IPC로 받지 못할 수 있다고 경고한다. 자동으로 차단하거나 해제하지 않는다.
- **연결 정리로 Tokio 스레드를 막지 않는다.** 취소, 대기, `DisconnectNamedPipe`, 다시 대기하는 작업은 I/O 스레드와 다른 전용 정리 스레드로 옮긴다. 정리 대기열과 인스턴스 수의 상한을 지키고, 정리가 끝나기 전에는 인스턴스를 다시 쓰지 않는다. 정리 스레드가 멈추거나 죽은 것도 `health()`에 반영한다. 정리가 멈춰도 **사용할 수 있는 다른 인스턴스에서는** `accept`와 LockNow가 동작해야 한다. `disconnect`를 시험에서 멈출 수 있게 해 이 상황을 시험한다. `accept`도 동기적으로 기다리지 않게 한다.
- **인스턴스 수:** 8개에서 16개로 늘릴지 검토한다. 늘리면 LockNow용 여유 자리도 함께 정하고 I/O 스레드의 한도와 메모리를 확인한다. 인스턴스가 많아도 같은 사용자의 악성 코드는 모두 차지할 수 있다.
- low bit를 쓴 작업을 취소하거나 pipe를 disconnect해도 별도 completion port에 패킷이 오지 않는지 시험하고, low bit가 없는 대조군도 둔다. 대조군에 패킷이 오지 않으면 통과로 처리하지 않는다.
- 첫 읽기가 끝나지 않았거나 결과가 확실하지 않으면 `check_peer`가 거부하는지 직접 시험한다. I/O 시작 제한 시간(`START_WAIT`) 전후의 경쟁도 반복해 시험한다.
- `AGETTALK_REQUIRE_ALL=1`의 동작은 유지한다. 로컬에서 돌릴 수 없는 시험(실제 원격 PC가 필요한 `NU` 시험)은 별도 G4 항목으로 나누고, G4 시험을 마치기 전에는 통과로 세지 않는다. 로컬 시험만 면제할 때는 시험 이름과 이유를 출력하며, 면제도 통과로 세지 않는다.
- 되돌려 보는 시험은 실제 소스가 아니라 격리된 사본에서 한다. mio와 Tokio 버전을 모두 확인한다. AppContainer 프로필은 시험이 만든 정확한 이름만 지우고, 강제 종료로 남은 것은 자동으로 추측해 지우지 않는다.

**S4 규칙:** `accept` 직후 별도 task에서 첫 프레임을 검사하고, `accept` 루프에서 연결을 정리하지 않는다. LockNow를 적용한 **뒤에** 응답을 기다린다. LockNow용 자리를 남기되 첫 프레임을 읽기 전에는 어떤 요청인지 알 수 없다는 한계를 지킨다. pipe 이름에 주기적으로 접속해 동작을 확인한다면 실제 요청과 자리를 빼앗지 않게 한다. 첫 프레임 이후의 요청은 발신자를 다시 확인하지 않으므로 차단 해제·폐기·승인에는 GUI/CLI의 확인 절차를 둔다. 이 절차도 같은 사용자의 악성 코드를 막는 보안 경계는 아니다.

**G4 전:** Application Verifier 또는 page heap으로 `DirectOp`와 I/O·정리 스레드를 점검하고, 출시할 Windows 빌드에서 경쟁 시험을 5회 이상 반복한다. 이 도구들은 시스템 설정을 바꾸므로 **실행 전에 소유자의 승인을 받는다.** 두 번째 계정, 다른 PC, RDP, OpenSSH 시험도 포함한다.

**남는 한계:** 첫 프레임을 나눠 보내는 문제는 medium 프로세스가 dynamic tracking으로 연 handle을 공유하고, 마지막 바이트를 직접 쓰거나 내용을 확인하지 않고 전달해야 생긴다. AGETTALK 클라이언트는 이렇게 열지 않는다. 매 바이트마다 검사하지 않고 한계로 남긴다.

### A13. A9 구현 후 A12에 추가할 것 (2026-12-01)
- `connect`와 `VerifiedConn`의 원시 프레임 전송은 transport 안에서만 쓰게 하고, 외부에는 `FreshConn`에서 만든 일반 세션만 공개한다. 일반 세션으로는 첫 프레임 LockNow를 보낼 수 없어야 한다. 원시 프레임을 만들어 우회하는 방법도 막고, 컴파일 실패 시험에는 반드시 컴파일되는 대조군을 둔다.
- `ReadDeadline::Until(Instant)`를 추가해 취소 후 다시 호출해도 전체 시간이 늘어나지 않게 한다. 일반 세션에서도 전체 제한을 한 번만 계산하게 강제한다. 첫 바이트를 기다리는 제한과 첫 바이트 이후의 제한을 혼동하지 않는다.
- 첫 바이트를 읽기 전이라도 읽기 중에 패닉이 발생하면 연결을 닫는다. `thread::panicking()`은 다른 패닉을 처리하는 중에도 true일 수 있다. 관련 없는 패닉 때문에 정상 연결이 닫혀도 안전한지 검토하고, 정상적인 취소와 구분한다.
- LockNow request ID는 OS 난수로 만든다. 연결마다 새로 만들며, 난수를 얻지 못하면 아무것도 보내지 않고 `NotSent`를 반환한다. `RandomState`로 만든 ID는 쓰지 않는다. 새 외부 의존성 없이 가능한지 먼저 확인한다.
- `busy`와 `storageBusy`처럼 실행 여부가 불명확한 오류는 계속 "확인되지 않음"으로 둔다. `PairingPortBusy`는 daemon이 실제로 아무것도 시작하지 않았다고 확인될 때만 새 결과를 검토한다. `ErrorCode`와 `FailureCode`에 같은 이름이 있으면 즉시 거부와 실행 후 결과의 의미를 각각 문서화하고, 혼동될 수 있으면 나눈다.

### A14. 제품 책임자 결정 (2026-12-01, 사용자가 "권장대로 진행"으로 승인)
> **대체됨(2026-12-02):** 4번 항목이 가리키는 A11의 "저장할 것은 없지만 저장소를 닫지 못함"(StoreStuck) 규칙과 그 종료 코드 4, 그리고 A15의 `process::exit(3)`은 `storage-rollback-and-acl.md`의 부록 4~6으로 대체됐다. 자동 종료와 종료 코드 4는 없고, 종료 결과는 3·5·7·6·0 순서로 정한다. 나머지 조건은 그대로다.

§10의 결정 1~4를 권장안대로 확정한다. 본문에 "결정 전"이나 "승인 필요"라고 적힌 부분은 이 내용으로 바꾼다.

1. **Rust 1.95 이상은 `apps/desktop`에만 요구한다.** core crate의 MSRV는 1.89로 유지한다. GUI를 추가해도 core 의존성이 1.89를 넘지 않는지 따로 확인한다.
2. **RDP 세션에서도 페어링 승인과 차단 해제를 허용한다.** 긴급 차단은 항상 허용한다. `session_id`는 허용 여부를 판단하는 데 쓰지 않는다. 문서와 화면에서 RDP 사용을 "PC 앞에 사람이 있음"의 증거로 설명하지 않는다. "로컬"은 이 PC의 같은 Windows 사용자로 실행되는 프로그램을 뜻한다.
3. **Windows 기본 관리자 계정(RID 500)과 UAC를 끈 관리자 계정은 지원하지 않는다.** 예외를 두지 않고, 이유를 알려 주는 오류를 표시한다.
4. **저장되지 않은 차단·폐기가 있을 때의 강제 종료를 허용한다.** 조건은 다음과 같다.
   - Hello 이후의 엄격한 명령 `shutdownForce{unsavedRevision}`만 쓴다. 고정된 첫 프레임, 원격 프로토콜, 자동 처리, 시간 초과로는 실행할 수 없다.
   - `instanceId`와 사용자가 화면에서 본 **현재** `unsavedRevision`이 모두 일치해야 하고, daemon이 종료 절차를 진행 중이어야 한다. 둘 중 하나라도 바뀌었으면 거부하고 다시 확인받는다. 클라이언트는 값을 새로 읽어 자동으로 다시 시도하지 않는다.
   - 미저장 항목이 없으면 거부한다. 닫기가 멈춘 경우에는 A11의 "저장할 것은 없지만 저장소를 닫지 못함" 규칙을 쓴다. 둘의 결과와 종료 코드는 구분한다.
   - GUI와 CLI는 **저장되지 않은 차단이 풀리거나 폐기된 기기가 되살아날 수 있다**고 경고하고, 저장되지 않은 항목의 종류와 개수를 보여준 뒤 한 번 더 확인받는다. 기본 버튼은 취소이며, Enter만 눌러서는 실행되지 않는다. CLI는 대화형 터미널에서 정확한 확인 문구를 입력해야 하고, `--yes`, 환경 변수, pipe 입력은 허용하지 않는다. 대화형인지 확인하는 것은 보안 경계가 아니다.
   - 강제 종료를 확정하기 전까지 들어온 차단·폐기는 메모리에 적용하고 `unsavedRevision`을 바꾼다. 그러면 이전 확인은 무효가 된다. 확정과 값 비교는 한 번에 처리한다. 확정 후 들어온 요청은 저장됐다고 보고하지 않는다.
   - 확정됐다는 응답이 유실되면 "확인되지 않음"이며, 종료됐다고 단정하지 않는다. 강제 종료는 성공적인 저장으로 표시하지 않고 감사 기록에 남았다고 주장하지 않는다.

**이번 승인에 포함되지 않는 것:** G4나 외부 접속 활성화, 디스크 이미지·VM 전체 복원을 탐지하지 못하는 한계의 수용(백업 복원 설계의 결정 3), Application Verifier·page heap 실행, 계정·방화벽·Windows 정책 변경, 코드 서명, 공개 배포, git 커밋과 push. 필요할 때 각각 따로 승인받는다. 백업 복원 설계의 결정 1·2는 앞서 안내한 권장안대로 진행하며, 저장소에 연결하기 전까지 바꿀 수 있다.

### A15. A9·강제 종료 리뷰 후 결정 (2026-12-01, 구현 전)
> **대체됨(2026-12-02):** 이 부록의 종료 코드 4, `process::exit(3)`, `storeStuck`(StoreStuck) 규칙은 `storage-rollback-and-acl.md`의 부록 4~6으로 대체됐다. 모든 종료는 `exit.rs`의 `TerminateProcess`로 끝나고, 자동 종료와 종료 코드 4는 없다. 확정부터 종료까지 1.5초 한도는 그대로다.

본문과 앞선 부록보다 우선한다. 단, A14의 강제 종료 조건은 그대로 지킨다.

**전송 API (A12·A13과 함께 구현)**
- 공개 API로는 원시 프레임을 만들거나 보낼 수 없게 한다. `connect`, 원시 읽기·쓰기, `encode_first_frame`은 crate 밖에 공개하지 않는다. LockNow는 `lock_now(target, total)` 하나로 연결부터 응답까지 처리하고, `stopGracefully`도 별도의 일회용 API로 만든다. 두 작업 모두 **연결을 포함한 전체 제한 시간**을 한 번만 정한다. 호출자가 `NotSent`를 만들 수 있는 `lock_now_connect_failed`는 없앤다.
- 일반 세션은 요청 하나를 보내고 그 응답까지 받아야 다음 요청을 보낼 수 있다. 응답을 기다리다 취소되거나 시간이 초과되면 연결을 닫는다. 라이브러리가 `id`, `instanceId`, `seq`를 검사한다. 첫 바이트를 기다리다 취소해도 전체 제한 시간은 늘어나지 않으며, 서버의 유휴 제한에도 같은 규칙을 적용한다.
- 제한 시간 직전의 정상 응답, 첫 바이트 전의 패닉, OS 난수 실패(`NotSent`)를 시험한다. 컴파일 실패 시험에는 import와 경로마다 컴파일되는 대조군을 둔다. 안정 버전 rustdoc은 오류 코드를 검사하지 않는다는 한계를 적는다.

**결과의 의미**
- 실행 여부는 **보낸 요청과 응답을 함께 받아** 판단한다. ID나 instance가 다르거나 응답이 늦었거나 어떤 요청의 응답인지 모르면 판단하지 않는다. "실행되지 않음"은 **이번 전송**에만 해당한다. 같은 작업의 이전 전송 결과를 모르면 전체 작업은 계속 "확인되지 않음"이다. 다른 instance의 작업을 조회했다면 `operationLost`로 처리하며, 실행되지 않았다고 하지 않는다.
- S4의 검사 순서는 instance → 작업 ID와 **명령 종류·인자** → 속도 제한 → 접수 → 상태다. 이미 접수한 ID에는 기존 작업을 돌려주고, 같은 ID로 다른 명령이나 인자를 보내면 `idConflict`다. 거부한 요청은 작업 표에 넣지 않는다. 작업 ID가 표에서 사라졌더라도 실행되지 않았다고 보지 않는다.
- 긴급 차단, 폐기, 종료, 강제 종료에는 속도 제한과 일반 작업 한도를 적용하지 않는다. Hello 뒤의 `emergencyLock`은 `instanceId`를 검사하지만, 첫 프레임 LockNow는 검사하지 않는다(A11). 종료 중에도 `snapshot`과 `operationGet`에 응답한다. 이미 해제된 상태에서 온 해제 요청은 `notLocked`다. `notLocked`도 이전 해제 요청이 실행되지 않았다는 뜻은 아니다.
- `FailureCode`는 명령별 타입으로 나눈다. 이미 쓰기를 시작한 승인은 실제 철회 결과로 알린다. `StartError::TooManyStarts`는 시작하지 않은 것이 확실할 때만 `notStarted`로 보낸다.
- `Lifecycle`에 `closedUnsaved`와 `storeStuck`을 추가한다. 중복된 기기 ID는 저장소와 registry를 불러올 때 **손상으로 보고 시작을 거부한다.** 기기 페이지의 기존 중복 처리 규칙은 추가 방어로만 쓴다. 기기마다 숨겨진 중복 개수와 활성·미저장 기록이 있는지를 표시하고, 실제 활성 연결이 있으면 "연결 없음"으로 표시하지 않는다. 폐기가 그 ID의 모든 기록에 적용된다고 단정하지 않는다.

**강제 종료**
- 요청: `shutdownForce{unsavedRevision}`. 성공은 `shutdownForced{unsavedRevision, abandoned:{locks,revocations,count,pending,notSaved,unknown}, runningOperations}`다. `abandoned`는 확정 시점의 값이며, 저장됐거나 반드시 사라진다는 뜻이 아니다.
- 오류는 `notShuttingDown`, `unsavedChanged`, `nothingUnsaved`, `shutdownFinished`, 기존 `instanceChanged`와 `idConflict` 등이다. 오류에 현재 revision을 넣지 않는다. `shutdownFinished`는 "확인되지 않음"이다.
- 허용 상태는 `draining`, `blockedUnsaved`, 미저장 항목이 있는 `closing`뿐이다. **daemon의 `force()`도 미저장 항목이 없으면 모든 상태에서 원자적으로 거부해야 한다.** 서버가 미리 확인하는 것으로 대신하지 않는다.
- 스냅샷의 미저장 정보에는 종류별·상태별 개수, 폐기할 기기 ID 등 최대 50개의 항목과 `itemsOmitted`, `runningOperations`를 넣고 `revision`과 같은 임계 구역에서 읽는다. 표시할 때 "알 수 없음"을 "저장 안 됨"으로 바꾸지 않는다. 미저장 항목의 **상태가 바뀔 때마다** revision도 바뀌어야 한다. 경고의 근거인 실행 중 작업 수가 달라질 때도 다시 확인받도록 revision에 반영한다.
- 쓰기가 진행 중이어도 경고하고 확인받은 뒤 강제 종료할 수 있다. 진행 중인 쓰기의 결과는 알 수 없으며, 종료 직전에 끝날 수도 있다고 경고한다.
- 성공 응답은 **강제 종료를 확정하기 전에** 버퍼까지 준비하고, 확정한 값과 일치하는지 임계 구역에서 확인한다. 인코딩할 수 없으면 확정하지 않는다. 확정 후에는 새 연결을 받지 않고, 응답을 최대 500ms 동안 보낸 뒤 `process::exit(3)`을 호출한다. 확정부터 호출까지 최대 1.5초다. store나 runtime의 정리를 기다리지 않는다. Windows가 프로세스를 끝내는 시간까지 보장하지는 않으며, 실제 프로세스로 시험한다. 확정 후에도 종료 전까지 받은 차단·폐기는 메모리에 적용하되 저장되지 않았다고 알린다.
- 같은 ID, 명령, revision의 재전송에는 확정 때의 응답을 돌려준다. 확정 후 같은 revision으로 새 ID가 오면 같은 확정 결과를, 다른 revision이 오면 `shutdownFinished`를 보낸다. 이 규칙은 재전송에 대비한 것이며, **클라이언트는 자동으로 재전송하지 않는다.**
- daemon 종료 코드는 3(강제 종료), 4(저장할 것은 없지만 저장소를 닫지 못함), 5(닫은 뒤 미저장 변경 발생)다. CLI의 종료 코드는 따로 정하며, 강제 종료는 확정되더라도 0을 반환하지 않는다.
- 시험: 화면 표시와 확인 사이의 차단·폐기·저장 완료·작업 수 변화, 저장 중 강제 종료, 승인 철회 중, 응답 유실·연결 끊김·재전송, 모든 종료 상태, 잘못된 instance와 revision, 멈춘 저장 작업이 있는 실제 프로세스, RDP 세션, 대화형이 아닌 CLI, 확인 창을 띄운 사이의 상태 변화.
- §3의 강제 종료 표와 §10의 미결정 문구, 소스 주석의 "owner decision 2 is open" 등 옛 설명은 구현할 때 이 내용에 맞게 고친다.

### A16. A11 리뷰 후 결정 (2026-12-01, 구현 전)
> **대체됨(2026-12-02):** 이 부록의 StoreStuck 종료와 "`late`가 StoreStuck 종료를 막는다"는 설명은 `storage-rollback-and-acl.md`의 부록 4~6으로 대체됐다. StoreStuck 자동 종료는 없다. 저장소가 닫힌 뒤 들어온 차단·폐기는 메모리에만 적용되고 `Closed`로 답하며, 종료 결과를 `ClosedUnsaved`(종료 코드 5)로 바꾼다. 콘솔은 끝나지 않은 최종 상태로는 종료하지 않고 다시 기다린다(A29 1.1). `process::exit(3)`도 없으며 모든 종료는 `exit.rs`의 `TerminateProcess`로 끝난다. 나머지 내용은 그대로다.
- **영향이 없는 반복 요청이 안전한 종료를 막지 않게 한다(F1).** 종료 중에 들어온 차단·폐기 요청이 보안 상태를 바꾸지 않고 **이미 디스크에 저장됐다는 증거도 있으면** `late`로 보지 않는다. 저장할 것이 생기거나, 상태가 바뀌거나, 증거가 불확실하면 지금처럼 `late`로 보고 StoreStuck 종료를 막는다. 긴급 차단을 다시 요청하면 epoch이나 저장 작업이 바뀌는지도 확인해, 바뀌면 영향이 없는 요청으로 보지 않는다. 차단·폐기를 즉시 적용하고 결과를 정확히 알리는 동작은 바꾸지 않는다. StoreStuck 종료가 막힌 이유를 상태 정보에 넣는다.
- **강제 종료 오류에는 현재 revision을 넣지 않는다(F2).** `ForceError::Changed`에서 값을 없앤다. 클라이언트는 새 상태와 항목을 사용자에게 보여주고 다시 확인받는다. 거부되어도 자동으로 다시 시도하지 않는다(F4).
- **저장되지 않은 차단·폐기는 없지만 쓰기가 멈춘 경우에는 계속 종료를 거부한다(F3).** "감사 기록만 포기"하는 규칙은 지금 만들지 않는다. 등록, 승인 철회, `AnchorBehind` 등이 섞이지 않았는지 안전하게 증명할 수 없기 때문이다. 화면에는 실행 중인 작업의 종류와 개수, 가장 오래 기다린 시간, 종료할 수 없는 이유를 보여준다. 작업 관리자로 종료하면 결과를 알 수 없다고 설명한다. 자동으로 종료하지 않는다.
- **시험의 범위(F5):** 종료 코드 시험은 `test-hooks`를 켠 보조 프로세스로 한다. 출시할 실행 파일에는 장애를 주입할 수 없으므로 이 시험이 출시 파일의 동작을 증명한다고 설명하지 않는다. 출시 파일에는 별도로 정상 종료와 `test-hooks` 미포함을 확인한다. 중요한 경쟁 조건마다 실행 순서를 제어하는 시험을 하나 이상 둔다(F6).
- 시험용 폴더는 D를 사용하며(F8), 3단계에서 저장소와 daemon이 함께 쓸 시험 도우미를 만든다. 경로를 지정하지 않았을 때 C를 사용하지 않게 한다.
- S4는 승인 시간을 클라이언트에서 받지 않고 서버 시계로 정한다. 작업을 받을지는 `Saves`에서만 결정한다. 상태 정보에 `late`와 종료가 막힌 이유를 포함한다.

**롤백 기록을 연결하면 "쓰기가 끝났다"는 증명을 처음부터 다시 해야 한다.** `ready()`와 커밋에 레지스트리 쓰기와 flush가 추가되기 때문이다. `Ok`는 DB, anchor, 롤백 기록이 모두 최신이라는 뜻이어야 한다. 기록 쓰기가 실패했거나 결과를 알 수 없으면 settled로 보지 않는다. 안전함을 증명하지 못하면 StoreStuck 종료를 허용하지 않는다. `audit_log`도 settled 상태에서만 쓰기 없이 실행된다고 볼 수 있다. 새 쓰기의 모든 경계에서 강제 종료 시험을 하고, 이 부분만 따로 독립 리뷰한다.

### A17. Windows 연결 구조 확정 (2026-12-01, A12·A13·A15 전송 작업 구현 후, 독립 리뷰 전)
본문과 A6·A7·A10·A12의 이전 설명보다 우선한다.
- **서버 pipe는 Tokio/mio를 쓰지 않는다.** mio 1.2.5는 disconnect하는 동안 pipe mutex를 잡고 있다. mio의 완료 처리에도 같은 mutex가 필요하므로 멈춘 disconnect가 **LockNow를 포함한 전체 런타임 I/O를 막을 수 있다.** 이는 소스를 읽고 확인한 것이며 실제로 재현하지는 않았다. 서버는 completion port에 연결하지 않은 overlapped handle만 쓰고, peer 검사 **뒤에도 미리 읽지 않는다.** 클라이언트만 Tokio pipe를 쓴다. A6의 "검사 후 Tokio로 넘김"은 폐기한다.
- **전용 스레드:** I/O 스레드는 I/O를 시작하고 완료를 기다린다. 별도의 정리 스레드 하나가 취소, 대기, disconnect, 다시 대기, 닫기, 재시도를 순서대로 처리한다. 연결이나 listener를 정리하거나 `accept`를 poll할 때 Tokio 스레드는 이 작업을 기다리지 않는다. 다만 peer 검사의 Windows 호출과 클라이언트 handle을 닫는 작업은 여전히 Tokio 스레드에서 실행될 수 있고 시간 제한이 없다.
- **인스턴스는 16개, 일반 세션은 최대 5개다.** 남는 11개는 첫 프레임을 읽는 데 쓰지만 LockNow만을 위한 자리는 아니다. 정리 스레드가 멈추면 닫힌 연결마다 사용할 수 있는 인스턴스가 하나씩 줄어든다.
- **재시도:** 시작되지 않은 것이 확실한 실패는 50ms부터 최대 5초까지 간격을 늘리며 재시도한다. 실행 중일 가능성이 있는 인스턴스는 다시 쓰지 않는다. I/O 스레드가 죽으면 복구하지 않고 이미 검증한 연결도 실패한다. 정리 스레드가 패닉으로 끝나도 다시 시작하지 않는다.
- **상태:** 500ms를 넘으면 느림, 5초를 넘으면 멈춤으로 표시한다. PC가 잠깐 멈췄을 때도 이렇게 표시될 수 있으며 다시 정상으로 돌아올 수 있다. S4는 별도 task에서 약 1초마다 `health()`를 확인한다. `is_healthy()`가 false면 이상이 있다고 경고하고, `can_take_lock_now()`도 false면 긴급 차단을 받지 못할 수 있다고 따로 경고한다. 이 검사로는 S4의 accept loop가 멈춘 것을 알 수 없으므로 accept loop도 따로 확인한다. 검사 결과에 따라 자동으로 차단하거나 해제하지 않는다.
- **클라이언트:** `lock_now(target, total)`, `stop_gracefully(target, instance, total)`, 타입이 있는 `Session`만 공개한다. `LOCK_NOW_TOTAL`은 연결을 포함해 5초이며, 모든 작업은 최대 60초다. **쓰기를 시작한 뒤의 오류·취소·시간 초과는 "확인되지 않음"이다.** 일반 요청은 보내기 전에 ID를 저장한다. 연결은 별도 스레드에서 열며 LockNow 8개, 종료 2개, 세션 4개까지 동시에 열 수 있다. 같은 사용자의 프로그램은 이 API를 쓰지 않고도 pipe를 열 수 있으므로, 원시 API를 숨기는 것은 보안 경계가 아니다.
- **시간 제한:** 첫 프레임은 `accept`부터 2초다. 일반 세션은 Hello나 마지막 응답 뒤 30초까지 기다리고, 프레임의 첫 바이트를 받은 뒤 2초 안에 끝내야 한다. 응답은 500ms, 감사 응답은 3초 안에 써야 한다. 읽기를 취소하고 다시 호출해도 제한은 다시 시작하지 않는다. 서버는 제한 시간 안에 도착한 데이터를 조금 늦게 처리할 수 있지만, 클라이언트는 제한 시각이 지나면 거부한다. 서버 쓰기는 pipe가 모든 바이트를 받을 때까지 끝나지 않으므로 64KiB보다 큰 응답을 보내려면 클라이언트가 계속 읽어야 한다.
- **S4:** `bind`는 동기 함수이므로 요청을 받기 전이나 blocking thread에서 호출한다. 대기 시간에는 상한이 있지만 Windows 호출에는 없다. `PendingConn`은 `accept` 직후 별도 task에 넘기고, LockNow는 **적용한 뒤** 응답한다. 요청마다 `instanceId`를 확인하고 `seq`를 원자적으로 정하며 일반 세션 수를 제한한다. listener를 정리한 뒤에도 이름과 폴더가 잠시 남을 수 있다.
- **시험:** `AGETTALK_REQUIRE_ALL=1`에서는 건너뛴 시험이 있으면 실패한다. `AGETTALK_REQUIRE_LOCAL=1`은 원격 PC가 필요한 `NU` 시험 하나만 면제하고 `WAIVED (not passed)`로 표시한다. AppContainer 시험은 `AGETTALK_TEST_APP_CONTAINER=1`일 때만 실행한다. 실행하면 C에 임시 프로필이 생기므로 **소유자의 동의 없이 실행하지 않는다.** 건너뛰거나 면제한 시험은 통과로 세지 않는다.
- **남은 위험:** Windows 전체나 여러 인스턴스가 함께 쓰는 커널 잠금이 멈추면 긴급 차단도 막힐 수 있다. 정리 스레드가 죽으면 연결된 클라이언트에 응답하지 못하거나 인스턴스를 되찾지 못할 수 있다. 이런 문제를 감지해도 모두 복구할 수는 없다. 다른 계정, 다른 PC, RDP, OpenSSH, 관리자 권한 프로그램, Application Verifier, page heap 시험은 A12의 조건대로 남아 있다.

### A18. 새 Windows 연결 구조 리뷰 후 결정 (2026-12-01, A15·A16 메시지 작업이 끝난 뒤 구현)
리뷰에서 확인된 메모리 오류나 peer·owner 검사 우회는 없었다. 리뷰에서는 시험을 실행하지 않았다. 지금 있는 "멈춘 정리" 시험은 **실제 Windows 호출 전에** 시험 코드에서 멈춘다. 따라서 멈춘 커널 호출이 다른 연결을 막지 않는다는 증거가 아니다.

**S4 전에 고칠 것**
- **peer 검사를 Tokio 스레드에서 실행하지 않는다.** 연결 자리마다 있는 전용 작업 스레드에서 실행하고, 요청한 쪽은 제한 시간까지만 기다린다. 첫 프레임의 마지막 바이트를 읽은 뒤부터 검사가 끝날 때까지 그 연결에서 다른 읽기나 쓰기를 시작하지 않는다. impersonation을 시작한 스레드에서 되돌려야 하며, 되돌리지 못하면 프로세스를 중단한다. 시간이 지나도 검사를 통과한 것으로 보지 않는다. 늦게 끝난 결과는 버리고, 끝났는지 모르는 인스턴스는 다시 쓰지 않는다.
- **정리 작업을 연결 자리마다 나눈다.** 정리 스레드 하나가 모든 자리를 처리하지 않게 하여, disconnect 하나가 멈춰도 **그 자리만** 쓸 수 없게 한다. 각 자리에서는 peer 검사와 정리를 순서대로 처리하고 인스턴스의 소유자는 항상 하나다. 16개 작업 스레드의 메모리 사용량, 시작 실패, 종료, 패닉을 확인한다. 작업 스레드가 죽거나 멈춘 자리는 다시 쓰지 않는다. 이렇게 나눠도 커널에서 함께 쓰는 잠금이 멈추면 전체가 막힐 수 있다.
- **상태를 자세히 나눈다.** `can_take_lock_now()`는 I/O 스레드가 응답하고 대기 중인 자리가 있다는 뜻일 뿐, **LockNow를 확실히 처리할 수 있다는 보장이 아니다.** 이름과 설명도 이에 맞게 바꾼다. 느리거나 멈춘 작업 스레드, 부족한 연결 자리, 다시 쓸 수 없는 자리를 따로 알린다. S4는 accept loop도 확인하고, 성능이 떨어지면 경고하며 정상 재시작을 안내한다. 자동으로 재시작하지는 않는다.
- **영구히 잃은 자리:** 실제로 시작됐는지 모르거나 패닉이 발생한 자리는 다시 쓰지 않는 규칙을 유지한다. 줄어든 자리 수를 표시하고 정상 재시작을 안내한다. 메모리 안전을 위해 억지로 되살리지 않는다.
- **시험:** 실제 `IoThread::start`와 claim 상태 전환을 호출하는 경쟁 시험, `LOST`와 종료 중인 분기, peer 검사가 멈춘 경우, 자리마다 정리가 멈춘 경우, 실제 연결 16개에서의 LockNow를 시험한다. 시험 코드에서 일부러 멈춘 결과를 실제 커널 호출이 멈춘 증거로 쓰지 않는다. 건너뛴 시험이 보이지 않는 시험 실행기를 쓰지 않는다.
- **시험 폴더:** 시험은 C를 기본값으로 쓰지 않으며, 안전한 시험 위치가 없으면 실패한다. `locked_versions` 시험은 의존성의 출처와 checksum도 확인한다. 다만 실제 빌드에 `--locked`를 썼다는 증거는 아니므로 빌드 명령을 따로 확인한다.

**S4 규칙:** 연결마다 별도 task를 쓰고 accept loop의 동작을 확인한다. `AcceptError`가 발생해도 종료를 마칠 때까지 listener를 유지해 이름을 비우지 않는다. 일반 세션 수는 연결 처리를 마친 뒤 줄이고, 정리하느라 쓸 수 없는 자리는 `health()`로 따로 확인한다. 멈춘 정리 때문에 일반 세션 한도나 LockNow 처리가 막히지 않는지 시험한다. 클라이언트에서 `TooManyAttempts`가 나오면 이번 시도는 보내지 않았다는 뜻이지만, 전체 긴급 차단 상태는 **"확인되지 않음"**으로 표시한다. "차단되지 않음"으로 표시하지 않는다.

**제품 책임자 결정:** 긴급 차단을 IPC로 받지 못하는 상태가 계속되어도 **경고만 하고 자동으로 차단하지 않는다** (2026-12-02 승인, A21).

**G4 전:** A12·A17의 환경 시험과 함께 Application Verifier 또는 page heap, 실제 커널 잠금 경합을 확인한다. 시스템 설정을 바꾸는 도구나 C에 파일을 만드는 AppContainer 시험은 소유자가 승인하기 전에 실행하지 않는다. Windows 11 26200에서만 측정한 pipe 동작은 출시할 Windows 버전에서 다시 시험한다.

### A19. A14~A16 메시지 구현 결과와 S4 조건 (2026-12-02, 독립 리뷰 전)
- 강제 종료 명령, 요청과 응답을 함께 확인하는 실행 여부 판단, 명령별 실패 결과, 미저장 항목의 상세 정보, 숨겨진 중복 기기 표시를 구현했다. 고정된 첫 프레임의 JSON은 바꾸지 않았다. 출시 전이므로 Hello 이후 메시지는 프로토콜 1을 유지한다. 출시한 뒤 바꾸려면 새 버전이 필요하다.
- **실행 여부:** "실행되지 않음"은 보낸 요청과 받은 응답의 ID와 instance가 모두 일치하고, **그 명령에서 실행되지 않은 것이 확실한 오류**일 때만 해당하며 이번 전송에만 적용된다. 같은 작업을 여러 번 보냈다면 `Action`으로 묶는다. 이전 전송 결과를 모르면 이후 응답을 받아도 "확인되지 않음"을 유지한다. `instanceChanged`를 "실행되지 않음"으로 보지 않는다.
- **S4 시작 전 (차단 조건):** daemon에 새로 생긴 `ExitBlocker::SavingStopped`와 `StartError::SavingStopped`의 의미를 확인한다. `ExitBlocker::SavingStopped`를 IPC에 추가하고, `StartError::SavingStopped`도 어떤 결과로 알릴지 정한다. **빼거나 다른 이유로 바꾸어 보내지 않는다.** 모르는 종료 차단 이유도 "없음"으로 표시하지 않는다.
- **강제 종료를 확정하는 daemon API:** 지금의 `force_shutdown`만으로는 S4가 준비한 응답과 확정된 상태를 비교할 수 없다. 응답을 먼저 준비한다. 그다음 **하나의 daemon 임계 구역에서** 단계, revision, 종류별·상태별 개수, 실행 중 작업, 미저장 여부를 다시 확인하고 일치할 때만 확정해 `ForceRecord`도 저장하는 API를 만든다. revision은 개별 항목과 상태가 바뀔 때마다 바뀌어야 한다. 하나라도 다르면 확정하지 않는다. 확정한 뒤에는 오류를 반환하지 않는다. 재전송과 거의 동시에 온 다른 연결의 요청도 구분하고 시험한다. mutex를 잡은 채 응답을 보내지 않는다.
- **오류가 생긴 시점을 구분한다.** daemon의 승인 오류 `EmergencyLocked`, `Pairing(_)`은 쓰기 전과 후에 모두 나올 수 있으므로, 구분하기 전에는 `approvalStopped`로 보내지 않는다. 해제 `Superseded`, 페어링 시작 실패, `TooManyStarts`, 이미 해제된 상태의 요청도 접수 전후와 실행 여부를 나눈다. `notLocked`는 접수와 같은 임계 구역에서 판단한다. 철회 결과의 `RollbackProtectionBehind`를 잃지 않게 한다. 증명할 수 없으면 `internal` 또는 "확인되지 않음"으로 알린다.
- S4는 작업 ID와 **명령 전체**를 비교한다. 승인 코드가 들어 있는 `StoredRequest`는 기록하거나 로그에 남기지 않고 작업 표에서 지울 때까지만 보관한다. 작업 표의 크기와 보관 시간을 제한하고 이 메모리 노출을 THREAT_MODEL에 적는다.
- S4는 미저장 항목을 개수만 받는 이전 입력 대신 `UnsavedInput`만 쓴다. `tests/alloc.rs`도 50개 항목으로 시험하고, 이전 입력은 제거한다. 화면용 `lockNumber`는 아직 메시지에 없으므로 S4 전에 A11대로 추가한다.
- GUI와 CLI는 새 상태를 받을 때마다 강제 종료 경고가 아직 유효한지 확인하고, 작업마다 하나의 `Action`을 유지한다. 거부되거나 결과를 모르면 자동으로 다시 보내지 않는다. 이 타입들은 실수를 막기 위한 것이며 **같은 사용자의 악성 코드를 막는 보안 경계가 아니다.**
- **간헐적 실패:** 첫 전체 시험에서 `ending_an_operation_while_it_is_being_taken_never_loses_its_instance`가 `QueueFull`로 한 번 실패했다. 이후 서브에이전트의 단독 시험 6회와 전체 시험, 메인 에이전트의 전체 시험과 단독 시험 40회에서는 통과했다. **원인은 확인되지 않았다.** 시작을 포기한 요청이 큐에 남는 것이 원인인지, 실제 연결 자리에도 영향을 주는지 확인한다. 다시 실행해 통과했다는 이유로 해결된 것으로 보지 않는다.
- 되돌려 보는 시험을 할 때는 실제 소스와 사본이 **서로 다른 target 폴더**를 써야 한다. 이번에는 같은 폴더를 써서 일부러 망가뜨린 빌드가 실제 소스의 시험에 쓰였고, 해당 결과는 사용하지 않았다. 메인 에이전트의 재실행에는 이 폴더를 쓰지 않았다.

### A20. A14~A16 메시지 리뷰 후 결정 (2026-12-02, 구현 전)
리뷰에서는 시험을 실행하지 않았다. A19보다 우선하며, 아래 내용은 모두 **S4 전에** 처리한다. daemon에 관한 내용은 3단계 작업이 끝난 뒤의 코드와 다시 대조한다.

**IPC 패키지 (A18 작업이 끝난 뒤)**
- **이전 전송을 잊지 않게 한다 (F1, 가장 중요).** 예를 들어 해제 요청은 실행됐지만 응답이 유실된 뒤 다시 요청해 `notLocked`를 받으면, 지금의 `send`는 "실행되지 않음"을 반환할 수 있다. 상태를 바꾸는 명령은 `Action`과 함께 **보내는 방법만** 공개한다. 결과에는 `Action`의 이전 전송까지 반영하고, 하나라도 결과를 모르면 전체를 "확인되지 않음"으로 한다. 이번 전송의 결과만 꺼내 "실행되지 않음"으로 표시하는 방법은 없앤다. `send`는 읽기 명령에만 공개하고, 새 명령을 추가할 때는 읽기인지 변경인지 반드시 정하게 한다. LockNow와 stopGracefully도 이전 시도를 잊지 않도록 같은 기준으로 다시 확인한다.
- **차단 저장 상태의 모순을 막는다 (F2).** `emergency.persistence`와 미저장 차단 항목은 같은 값에서 만든다. 받은 값이 서로 맞지 않으면 차단 여부는 보여주되 저장 상태는 "알 수 없음"으로 표시하고, 강제 종료 확인을 만들지 않는다. 미저장 정보를 받지 못했다고 "저장됨"으로 추정하지 않는다.
- **강제 종료 확정에 필요한 값을 모두 비교한다 (F3).** `decide`에 준비한 응답의 개수, 상태, 실행 중인 작업을 전달한다. daemon은 이를 임계 구역의 실제 상태와 비교한다. 실패할 수 있는 검사와 실패하지 않는 확정을 타입으로 나누고, 확정과 `ForceRecord` 저장을 한 번에 처리한다. 확정 후에는 오류나 패닉 때문에 확정하지 않은 것처럼 처리하지 않는다.
- **새 daemon 상태를 모두 표현한다 (F4).** `ExitBlocker::SavingStopped`, `StartError::SavingStopped`, 평상시에도 저장이 중단됐다는 표시, `lockNumber`를 추가한다. `SavingStopped`의 의미와 해제 조건은 3단계 보고를 확인한 뒤 정한다. 이 상태에서 다시 시도하면 해결될 것처럼 안내하지 않는다.
- **서버도 명령에 맞는 오류만 보낸다 (F5).** 명령마다 보낼 수 있는 오류와 `notStarted` 이유를 wildcard 없이 정한다. `internal`, `replyUnavailable`, `idConflict`, `instanceChanged`처럼 공통으로 필요한 오류도 명시한다. `snapshot`에 `shuttingDown`을 보내는 시험은 고친다. 이 검사로 S4가 실제로 작업을 시작했는지는 확인할 수 없으므로 daemon 시험으로 따로 증명한다.
- 자신과 같은 instance를 보낸 모순된 `instanceChanged`는 `OperationLost`가 아니라 "확인되지 않음"으로 처리한다(F6). 개수만 받는 이전 `Unsaved`와 제네릭 `SnapshotInput`은 없애고 `tests/alloc.rs`도 바꾼다(F8). 앞서 확정된 강제 종료를 이후의 `NotSent` 결과 때문에 실행되지 않은 것으로 표시하지 않는다(F9).
- 경고의 최소 표시 시간은 정하지 않는다(F7). A14의 두 번째 확인과 daemon의 원자적 검사를 유지하며, 확인 대상이 아닌 `observed`는 언제 읽었는지와 바뀔 수 있다는 점을 표시한다.
- 시험: 응답이 유실된 뒤 모든 변경 명령을 다시 보내는 경우, 쓰기 도중의 취소와 첫 poll의 패닉, 서로 맞지 않는 상태, 잘못된 타입 값, 모든 명령과 오류 조합, 서로 다른 세션에서 동시에 확정하는 경우, 실제 프로덕션 API를 쓰는 경우. 기대 결과를 코드에서 그대로 가져오지 않고 설계에서 따로 정한다.

**daemon API (3단계 작업이 끝난 뒤)**
- 해제, 페어링 시작, 승인을 **접수 전 거부와 접수 후 결과**로 나눈다. 페어링을 시작하면 이전 세션을 닫거나 저장 작업을 할 수 있으므로, 이런 일이 일어나기 전의 거부만 "시작하지 않음"으로 처리한다. 해제 `Superseded`와 승인 `EmergencyLocked`·`Pairing(_)`은 쓰기 전후를 구분하고, 이미 해제된 상태의 `notLocked`는 접수와 같은 임계 구역에서 판단한다.
- 승인은 사용자가 본 `sessionId`, `pairingId`, SAS, 지문, 이름, 플랫폼을 같은 mutex 안에서 모두 비교한 뒤 시작한다.
- 강제 종료는 단계, revision, 종류별·상태별 개수, 실행 중 작업, 실제 미저장 여부를 **한 임계 구역에서 검사하고 확정하며 `ForceRecord`도 저장한다.** 검사는 실패할 수 있지만 확정은 실패하지 않아야 한다. 이 임계 구역에서 I/O나 await를 하지 않고, 패닉으로 상태가 어긋나지 않게 한다. poison된 mutex를 아무 검사 없이 정상으로 보지 않는다. 한 기기의 폐기가 저장되고 **상태가 같은 다른 기기의 폐기가 추가**되면 revision이 바뀌는지 시험한다.

**S4와 화면**
- S4는 모든 daemon 결과를 wildcard 없이 변환한다. "실행되지 않음"으로 보내는 결과마다 daemon 상태가 바뀌지 않았는지 시험한다. 강제 종료 요청이 겹쳤을 때의 처리 순서는 A15·A19를 따른다.
- `StoredRequest`는 최대 256개로 제한하고 승인 코드는 작업이 끝난 뒤 필요한 재전송 시간 동안만 보관한다. 로그나 디버그 출력에 남기지 않는다. 크래시 덤프에는 메모리의 코드가 포함될 수 있다. 시스템 설정을 바꾸지 않고 제외할 수 있는지 먼저 확인하고, 막을 수 없으면 한계로 문서화한다.
- GUI와 CLI는 세션이나 daemon을 다시 시작해도 사용자 작업 하나에 하나의 `Action`을 유지한다. 앱을 다시 시작해 이전 기록이 없으면 "확인되지 않음"에서 시작한다. 새 상태를 받은 **모든 세션에서** 기존 경고의 유효성을 다시 확인한다. 강제 종료를 자동으로 다시 시도하지 않는다.

### A21. 제품 책임자 결정: 긴급 차단 통로에 문제가 생기면 경고만 한다 (2026-12-02, 사용자 승인)
A18에서 남겨 둔 결정을 확정한다. 긴급 차단을 IPC로 받지 못하거나, 받을 수 있는지 확인할 수 없는 상태가 계속되어도 **자동으로 차단하거나 해제하지 않는다.** 기기를 폐기하거나 Bridge를 종료·재시작하지도 않는다. 사용자가 직접 요청한 긴급 차단은 지금처럼 즉시 적용한다.
- daemon은 I/O 스레드, 연결 자리별 작업 스레드, 남은 자리, accept loop를 확인하고 이상이 생기면 로그에 남긴다. 같은 경고가 로그를 채우지 않게 하고, 로그에 비밀값을 넣지 않는다. 상태가 바뀌거나 정상으로 돌아와도 기록한다.
- GUI를 열어 둔 동안 이상을 확인하면 다른 화면에서도 보이는 경고를 표시한다. Bridge와 통신할 수 없으면 "정상"이 아니라 **"확인되지 않음"**으로 표시한다. CLI의 `status`와 `lock`도 확인한 이상을 알린다. 상태 조회도 같은 pipe를 쓰므로 pipe가 멈추면 daemon이 보고한 상태를 받을 수 없다. **화면에 경고가 없다고 정상이라는 뜻은 아니다.**
- GUI와 CLI는 확인된 이상과 알 수 없는 상태를 구분한다. 긴급 차단 요청이 실패하면 "차단되지 않음"이 아니라 **"차단되었는지 확인하지 못함"**으로 표시한다. 기존 연결이 남아 있을 수 있음을 알리고, **PC의 네트워크 연결을 끊도록** 안내한다. 네트워크를 끊어도 실행 중인 CLI는 계속 동작하고 긴급 차단이 저장되지는 않는다고 설명한다.
- Bridge가 응답하면 정상 종료 후 재시작하도록 안내하되, 저장되지 않은 차단과 폐기를 먼저 확인하게 한다. 작업 관리자로 종료하면 저장되지 않은 변경이 사라질 수 있다고 경고한다.
- GUI를 닫아 두었거나 MVP에 트레이 알림이 없으면 사용자가 경고를 제때 보지 못할 수 있다. 외부 서버로 알림을 보내지 않는다. 이를 남은 위험으로 THREAT_MODEL에 적고, 경고하는 방법은 G4 전에 다시 검토한다. **이 결정은 G4나 외부 접속을 승인하는 것이 아니다.**
- 시험: 스레드·연결 자리·accept loop의 이상과 복구, IPC를 쓸 수 없는 상태, 잠깐 멈췄다가 복구되는 상태에서 차단 여부가 자동으로 바뀌지 않고 올바르게 경고하는지 확인한다. pipe의 문제가 daemon의 다른 차단·폐기·연결 종료를 막지 않는지도 확인한다.

### A22. A18 구현 결과 (2026-12-02, 독립 리뷰 전)
A17·A18·A19에서 이 내용과 다른 부분보다 우선한다. 별도로 적지 않은 시험 결과와 측정값은 서브에이전트가 보고한 것이다.
- **`QueueFull` 원인:** 모든 연결 자리가 시작 대기열 32칸을 함께 썼고, 호출한 쪽이 시작을 포기해도 I/O 스레드가 처리할 때까지 대기열 칸을 차지했다. I/O 스레드를 멈추면 포기한 요청만으로 대기열이 가득 차 **다른 정상 연결의 LockNow도 실패할 수 있었다.** 실제 listener를 써서 재현했으며, 이때 시작 대기 시간만 2초에서 20ms로 줄였다. 실제 2초 설정에서 얼마나 걸리는지는 재지 않았다. 원래 실패했을 때 I/O 스레드가 실제로 멈췄다는 증거는 없다.
- **수정:** 연결 자리마다 connect/read용과 write용 시작 자리를 하나씩 둔다. 요청을 포기하면 **바로 그 요청만** 시작 자리에서 뺀다. 메모리를 해제해도 되는지는 여전히 claim 상태로만 판단한다. 공용 대기열을 키우거나 `QueueFull`을 무조건 다시 시도하는 방법은 쓰지 않는다.
- **스레드:** 연결 자리마다 작업 스레드 하나씩 모두 16개와 공용 I/O 스레드 하나를 둔다. 각 작업 스레드는 자기 인스턴스의 peer 검사, 정리, 재시도, 닫기만 순서대로 처리한다. 멈춘 작업 스레드를 새로 교체하지 않는다. 스레드 17개의 private memory는 debug build에서 약 0.9MB였다(커널 스택 제외). I/O 스레드는 최대 33개 handle을 기다린다.
- **peer 검사:** 첫 프레임을 정확히 읽은 뒤 await 없이 작업 스레드로 인스턴스 전체를 넘긴다. 검사하는 동안 그 인스턴스의 다른 작업은 시작하지 않는다. 제한 시간은 `accept`부터 2초다. 시간이 지난 결과나 요청한 쪽이 포기한 검사는 사용하지 않고, 검사가 끝난 뒤에만 정리한다. 검사가 끝나지 않으면 다시 쓰지 않는다. **첫 프레임이 제한 시간 안에 도착했더라도 검사 결과를 처리할 때 제한 시간이 지났으면 거부한다.**
- **상태:** `can_take_lock_now()` 대신 `cannot_serve_new_clients()`를 쓴다. `true`는 경고이고 `false`는 **정상이라는 증거가 아니다.** I/O 스레드, 각 작업 스레드, 자리별 상태, 영구히 잃은 자리 수, 복구 방법(`NotNeeded`, `MayRecover`, `OnlyRestart`)을 따로 표시한다. accept loop, 아직 accept하지 않은 클라이언트, 서버가 차단을 적용하는 코드, 커널 잠금 등의 문제는 알 수 없다. 자동으로 차단, 해제, 재시작하지 않는다(A21).
- **S4:** 응답하지 않고 연결이 닫히는 `CheckTimedOut`과 `WorkerGone`을 처리하고 화면에는 "확인되지 않음"으로 표시한다. 이미 검사를 통과한 세션이 있어도 `AllInstancesBroken`이 발생할 수 있으므로 정상 종료가 끝날 때까지 listener를 유지한다. accept loop를 따로 확인하고 `OnlyRestart`이면 정상 재시작을 안내한다.
- **종료:** 작업 스레드가 멈추면 전체 인스턴스를 닫는 시점이 늦어진다. 죽으면 프로세스가 끝날 때까지 이름과 폴더를 계속 차지한다. 이미 대기 중인 자리의 작업 스레드가 죽으면 그 자리에 클라이언트가 하나 연결될 수 있지만, 서버는 accept하지 않으므로 그 클라이언트는 응답을 받지 못한다. listener를 정리하는 쪽은 이를 기다리지 않는다.
- **남은 한계:** Windows가 I/O 시작 자체에서 멈추면 공용 I/O 스레드를 통한 모든 연결과 LockNow가 막힌다. 여러 인스턴스가 공유하는 커널 잠금이나 16개 연결을 모두 차지하는 같은 사용자의 프로그램도 LockNow를 막을 수 있다. 이런 문제 중 일부만 감지할 수 있으며 모두 복구할 수는 없다. 시험 hook은 Windows 호출 전에 멈추므로 실제 커널 호출이 멈춘 상황은 재현하지 않았다. 멈춘 `CloseHandle`도 시험하지 않았다.
- **시험 폴더:** `AGETTALK_ADMIN_TEST_ROOT`에 미리 만든 안전한 D 폴더를 지정해야 하며, 지정하지 않으면 실패한다. 현재 `.work/env.sh`에 설정했다. `INSTALL.md`는 3단계 작업이 끝난 뒤 고친다.

### A23. A18 리뷰 후 결정 (2026-12-02, A20 작업이 끝난 뒤 구현)
리뷰에서는 메모리를 잘못 사용하거나 다른 클라이언트의 권한을 검사하는 문제, 멈춘 작업 스레드가 다른 자리의 작업이나 Tokio를 막는 문제를 찾지 못했다. 리뷰어는 시험을 실행하지 않았고, `windows_tests.rs`와 API 문서는 일부만 확인했다.

**S4 전에 고칠 것**
- **늦게 시작된 작업을 실제 pipe에서 시험한다(F2).** 시작 대기 시간이 지난 뒤 listening이 실제로 시작되도록 만들고, 작업 스레드의 `Work::Late` 정리까지 거친 다음 클라이언트가 응답 없이 연결된 채 남지 않는지 확인한다. `DisconnectNamedPipe`가 대기 중인 `ConnectNamedPipe`를 취소한다고 가정하지 않는다. 안전하게 정리할 수 없으면 이름과 인스턴스를 유지하되 다시 사용하지 않고, 정상 재시작을 안내한다.
- **I/O 스레드가 잠깐 멈췄을 때의 손실을 줄인다(F1).** 늦게 시작된 작업의 메모리와 인스턴스를 안전하게 되찾을 수 있는지 먼저 검토한다. 시작했는지 확인하고 해당 작업을 취소한 뒤, event로 **정말 끝났는지 확인해야만** 메모리를 해제하고 인스턴스를 다시 쓸 수 있다. 소유권을 한 번만 넘기고 I/O 스레드나 작업 스레드가 멈추거나 죽어도 안전해야 한다. 이를 증명할 수 없으면 지금처럼 그 자리를 다시 쓰지 않고 재시작을 안내한다. 시작할 때 응답이 이미 도착했다면 불필요하게 자리를 잃지 않게 한다.
- **포기한 요청의 경쟁을 실제 코드로 시험한다(F3).** 이전 요청을 포기하고 같은 자리에 새 요청을 넣는 순서와 실제 `withdraw`, `DirectOp`의 소멸, I/O 스레드를 모두 시험한다. 기존 20,000회 시험은 `withdraw`를 없애도 통과할 수 있으므로 이 동작의 증거로 쓰지 않는다. 포기한 직후 자리가 비는지도 확인한다.
- 작업 스레드의 스택은 1MiB로 늘린다. 실제 예약 크기와 사용한 메모리를 측정하고 패닉과 backtrace 때문에 프로세스가 중단되지 않는지 시험한다. 스택이 모자라 중단되지 않는다고 보장하지는 않는다. 멈춘 `CloseHandle`, 시간에 의존하는 시험, D가 C의 폴더를 가리키는 `subst`도 검토한다. 이름이 이미 사용 중이라는 오류에는 이전 Bridge가 아직 종료되지 않았을 가능성도 알려 준다.
- S4의 상태 경고는 한 번의 느린 응답만으로 확정하지 않고 최소 두 번 연속으로 확인한다. 죽은 스레드나 영구히 잃은 자리처럼 확인된 문제는 바로 경고한다. 다시 정상이 되기 전까지 확인된 경고를 숨기지 않고, 경고가 없다고 정상으로 표시하지 않는다.

**유지하는 한계:** 첫 프레임이 제시간에 도착해도 검사가 2초 제한을 넘으면 거부하고 "확인되지 않음"으로 표시한다. I/O 스레드가 하나라는 공용 위험은 S4까지 유지한다. 커널 내부의 공용 잠금과 실제 멈춘 커널 호출은 G4 전에 별도로 검토하며, 시스템 진단 도구는 승인받아 사용한다. A22의 I/O 대기 handle "최대 33개"는 현재 설계에서 사용하는 값이다. 코드에서 허용하는 한도는 작업 event 63개와 깨우는 event 1개, 모두 64개다.

### A24. A20 구현 결과와 S4 전에 맞출 것 (2026-12-02, 독립 리뷰 전)
아래 내용은 구현 에이전트의 보고이며 독립 리뷰 전이다. 구현 세부 내용은 코드와 코드의 문서 주석을 기준으로 한다.

**A20에서 바뀐 것**
- **읽기와 변경을 나눈다.** 변경은 소유자의 행동 하나를 나타내는 `Action`으로만 보낸다. 앞선 전송 중 하나라도 결과를 모르면 이후에 거부되거나 보내지 못해도 전체를 "실행되지 않음"으로 표시하지 않는다. `auditList`는 저장소를 복구하며 쓸 수 있으므로 변경으로 본다. `pairingQr`은 읽기다. S4에서 QR 조회가 무언가를 만들거나 연장하거나 소모하면 변경으로 바꾼다.
- LockNow와 정상 종료는 이력을 남기지 않는다. 이전 요청 때문에 긴급 차단이 늦어지거나 거부되지 않는다.
- 명령마다 허용된 응답과 operation 결과만 보낼 수 있다. 잘못된 응답은 `WrongReply`로 거부하고 다른 응답으로 바꾸지 않는다. `snapshot`에는 `ShuttingDown`을 보낼 수 없다. 이 응답을 쓰던 시험 두 개는 메인 에이전트가 `Internal`로 바꿨다. 두 시험은 이 오류의 의미를 검사하지 않는다.
- 저장 오류의 영구 여부(`storeError`)는 디스크 결과와 따로 보낸다. 오류 문구는 보낼 수 없다. `savingStopped: false`는 저장할 수 있다는 뜻이 아니다.
- 강제 종료는 `ForceGate`·`ForcePermit`으로 확인한다. mutex가 poison되면 확정하지 않는다. 실제 daemon에는 아직 구현되지 않았다.
- 저장된 요청의 한도는 256개다. **S4가 이 한도를 지키고 승인 코드를 지워야 한다.** 코드를 지운 뒤 같은 승인 요청이 오면 `idConflict`로 답하며 "실행되지 않음"으로 보지 않는다. 6자리 코드는 해시로도 추측할 수 있으므로 해시를 저장하지 않는다. 크래시 덤프에 코드가 남을 수 있는 위험은 THREAT_MODEL에 추가해야 한다.

**부록 4(저장소 설계) 작업이 끝나면 최종 daemon 코드와 다시 비교하고 S4 전에 맞출 것.** 보고 당시 daemon은 수정 중이었으므로 아래 이름과 동작은 바뀔 수 있다.
- `LateChange`가 없어지고 `StoreClosing`이 생겼다고 한다. 알려지지 않은 blocker를 빼거나 다른 이유로 바꾸지 않는다.
- `storeStuck`과 종료 코드 4를 새로 보낼 수 있는 경로를 없앤다. 번호 4를 다른 뜻으로 다시 쓰지 않는다.
- `ClosedProtectionBehind`를 나타낼 값이 필요하다. **`closed`로 바꿔 보내면 안 된다.** "복원 보호까지 저장됨"이라는 잘못된 뜻이 된다.
- 저장되지 않은 항목 없이 결과만 불확실한 `ClosedUnsaved`의 의미를 정한다.
- `protection_behind`와 `uncertain`을 보낼지, 강제 종료 경고·revision·최종 확인에 넣을지 정한다. 소유자에게 보여 준 값은 최종 확인에서도 반드시 비교한다. 이 값만으로 강제 종료를 허용하지 않는다.
- S4는 daemon의 종료 함수만 사용한다. A15의 `process::exit(3)`은 부록 4의 최종 결과에 맞춰 고친다.
- 페어링 시작은 mutex를 기다리므로 현재 결과는 operation 접수 **뒤**에 나온다. 접수 전 확인을 따로 추가하지 않았다면 `notStarted{savingStopped}`를 보내지 않는다.

이 항목과 A20 리뷰에서 나온 수정, daemon API가 끝나기 전에는 S4를 시작하지 않는다. A23의 pipe 수정은 A20 코드의 확인 시험이 끝난 뒤 시작한다.

### A25. A20 리뷰 후 결정 (2026-12-02, 구현 전)
리뷰에서는 실행됐을 수 있는 작업이 `NotSent`나 `NotRun`이 되는 경로를 찾지 못했다. 리뷰어는 시험을 실행하지 않았고, `proto.rs` 일부와 시험 대부분을 끝까지 읽지 않았다. 아래 수정과 시험이 끝나기 전에는 daemon API와 S4를 시작하지 않는다.

**daemon API 작업 전에 고칠 것**
- **강제 종료를 확정한 뒤에는 "강제 종료하지 않음"으로 답할 수 없게 한다.** commit에 성공하면 세션은 확정 응답 전송이나 `replay_forced`만 할 수 있다. 응답을 보내지 않고 `CommittedForce`를 버리면 연결을 닫고, 클라이언트는 "확인되지 않음"으로 표시한다. 버리는 경우와 이후 거부 응답을 보내려는 경우를 시험한다.
- **페어링 시작의 `notStarted{savingStopped}`를 "실행되지 않음"으로 보지 않는다.** 현재 daemon은 요청을 받은 뒤 이 오류를 알 수 있다. 요청을 받기 전에 확인하고 그 결과를 시험으로 증명하기 전까지는 이 이유를 `Unclear`로 처리하거나 없앤다. 요청을 받은 뒤에는 `nothingCanBeSaved` 결과를 사용한다.
- **복원 보호가 뒤처졌다면 "닫힘, 저장할 것 없음, 종료 코드 0"으로 보지 않는다.** 클라이언트에서는 우선 `Unclear`로 처리한다. 최종 wire 값은 부록 4의 daemon 결과와 함께 정한다.
- 강제 종료 확정에서 이전 phase를 **mutex 안에서 해제하지 않는다.** `mem::replace`로 바꾼 뒤 guard를 놓고 나서 이전 값을 버리는 방법을 문서와 시험 모델에 반영한다. 확정한 뒤 실패하거나 panic이 나서 반쯤 확정된 상태가 남지 않아야 한다. 이 규칙은 실제 daemon에서도 검토한다.
- **모든 세션이 같은 경고 기록(`StateLog`)을 쓰게 한다.** 세션을 열거나 강제 종료를 확인할 때 이 기록을 반드시 넘기게 해서, 빠뜨리면 컴파일되지 않게 한다. 다른 세션에서 상태가 바뀌었는데도 오래된 경고를 사용할 수 있는 시험은 기대 결과를 고친다.

**S4 전에 할 것**
- A24에 적은 daemon 차이를 맞춘다. 최종 daemon에 따라 `storeStuck`, 종료 코드 4, `LateChange`, `protectionBehind`, `uncertain`을 바꾸고, `ShutdownMeaning`에 고정한 종료 코드도 고친다.
- 저장되지 않은 폐기 항목의 순서가 달라도 강제 종료가 계속 거부되지 않게 한다. 정렬 규칙을 실제 자료형으로 지키거나, mutex 안에서 할당하지 않고 순서와 관계없이 비교한다. 순서를 섞은 폐기 항목이 3개 이상인 시험을 추가한다.
- **`seq`는 상태를 읽은 것과 같은 critical section에서 정한다.** 여러 세션이 동시에 상태를 읽는 시험을 추가한다.
- 첫 프레임을 정상적으로 해석했다면 `invalidFrame`으로 답하지 않는다. 서버가 현재 daemon 실행의 instance ID를 확인해 다른 실행에서 온 요청을 받았다고 잘못 답하지 않게 한다.
- mutex가 poison되면 새 강제 종료를 확정하지 않는다. 이미 확정된 `ForceRecord`만 다시 보낼 수 있으며 그 방법을 문서에 적는다.
- **저장된 요청 표와 승인 코드를 보관하는 시간을 코드로 강제한다.** 256개 한도와 replay window를 상수와 자료형으로 정하고, 지우지 않은 승인 코드를 복사하기 어렵게 한다. 크래시 덤프에 승인 코드가 남을 수 있다는 위험을 THREAT_MODEL에 추가한다.
- 비밀 응답의 메모리 할당 시험에서 작은 복사본을 놓치지 않게 허용 범위를 줄인다. 요청 ID 재사용과 `CommittedForce`를 보내지 않고 버리는 경우도 시험한다.

**CLI와 GUI 전에 할 것**
- 상태 응답을 읽지 못하면 "차단 여부 알 수 없음"으로 표시하고 **긴급 차단 버튼은 항상 사용할 수 있게** 한다. 이 경우 잠금이 해제됐다고 표시하지 않는다. 엄격한 디코딩은 유지하며, 차단 정보만 골라 읽는 예외 해석은 추가하지 않는다. 이 결정은 기존 원칙("확인되지 않음을 잠기지 않음으로 표시하지 않는다")에 따른 것이므로 소유자 승인은 따로 받지 않는다.
- 소유자의 작업 하나마다 `Action` 하나를 쓴다. 재시작한 뒤에도 앞선 시도는 확인되지 않은 것으로 남긴다. 복원 보호 상태, 종료 단계, 관찰한 정보는 따로 표시한다.

daemon 쪽 강제 종료 확인(`ForceGate`), poison, panic 처리는 부록 4의 결과가 반영된 뒤 senior-coder나 architect가 다시 리뷰한다.

### A26. A23 구현과 리뷰 후 결정 (2026-12-02, 일부 구현 전)
**구현 결과(구현 에이전트 보고, 메인 에이전트가 시험 재실행):** 시작 작업이 늦어져도 `LOST`로 확정하지 않고 `LATE`로 바꾼다. I/O 스레드가 응답을 보내면 `OpState` 소유권이 원래 요청자에게 돌아간다. claim 상태는 메모리 해제 여부를 정하지 않으며, 작업을 시작할지와 작업 스레드에 늦은 응답을 알릴지(`Workers::late`)만 정한다. 작업 스레드는 해당 인스턴스를 `Phase::Unanswered`로 유지한다. 응답이 오면 해당 OVERLAPPED를 취소하고 event와 `GetOverlappedResult`로 작업이 끝났는지 확인한다. 끝난 것이 확인된 뒤에만 연결을 끊고 다시 listen한다. 응답이 오지 않거나 취소가 확인되지 않은 인스턴스는 메모리를 해제하지 않고 다시 쓰지 않는다. I/O 스레드가 멈추면 종료와 실패한 `bind` 처리도 이름, 폴더, 모든 인스턴스를 놓지 않는다. 응답을 기다리는 인스턴스는 `stuck`으로 세며 사용할 수 있는 인스턴스에는 넣지 않는다. 스레드 스택은 1MiB다. 시험 폴더가 subst, 네트워크 드라이브, 마운트 폴더이거나 C와 같은 볼륨이면 거부한다. 다만 C에 저장된 VHD 안의 드라이브는 구별하지 못한다. **이 부록은 A17, A18, A22에 있는 `LOST`, "다시 쓰지 않는다", "claim 상태만으로 메모리 해제를 정한다"는 설명보다 우선한다.**

**리뷰 결과:** 메모리를 잘못 사용하는 경로나 소유자가 둘이 되는 경로는 찾지 못했다. 그래서 늦게 끝난 작업의 인스턴스를 다시 쓰는 방식은 유지한다. 리뷰어는 시험을 실행하지 않았다. 동작이 정의되지 않은 코드를 일부러 넣는 되돌림 시험은 실행하지 않았고 코드를 읽어 확인했다. `windows.rs` 일부와 일부 시험 파일은 끝까지 읽지 않았다.

**S4 전에 고칠 것**
- **`clean` 중에 늦은 응답이 오면 인스턴스를 잃는다.** 예를 들어 읽기와 쓰기 작업이 모두 늦은 상황에서, 두 번째 작업을 기다리는 동안 첫 번째 응답이 오면 `is_unanswered()`가 그 응답을 가져가 버린다. 이 작업은 취소되지 않은 채 메모리를 해제하지 않은 상태로 남고, 인스턴스는 다시 쓰지 않는다. 안전 문제는 아니지만 이 수정으로 얻으려던 회수가 일어나지 않는다. 확인 함수는 응답을 가져가지 않고 상태만 확인하거나, 모든 작업이 끝났음을 확인한 뒤에만 정리하도록 고친다. 읽기와 쓰기가 모두 늦는 시험을 추가한다.
- I/O 스레드가 응답하지 않아 `bind`가 실패하면 "인스턴스를 만들지 못했다"고 하지 않고 별도의 오류를 낸다. 오류에는 이 프로세스가 아직 이름을 사용하고 있을 수 있다는 내용을 넣는다. S4는 이 오류가 나도 `bind`를 반복해서 다시 시도하지 않는다.
- 시험 감시 스레드의 메시지는 stderr에 바로 쓰고 시험 이름도 함께 남긴다. 경쟁 시험에서는 `Answered`와 `Late`가 모두 실제로 일어났는지 확인한다. 오래된 주석과 중복된 머리말을 고친다.
- I/O 스레드가 계속 `stuck` 상태이면 S4는 "정상 재시작을 권장한다"는 **경고만** 표시한다. 자동으로 재시작하거나 차단하지 않는다(A21). 재시작하면 저장되지 않은 변경이 사라질 수 있으므로, 사용자가 저장 상태를 먼저 확인하게 안내한다.

**G4 전:** 늦게 끝나는 작업과 인스턴스 회수 시험을 Application Verifier나 page heap으로 실행한다. 이 도구를 쓰려면 소유자 승인이 필요하다. 출시 대상 Windows 버전마다 `DisconnectNamedPipe`, connect event가 설정되는 시점, `CancelIoEx`의 동작을 다시 측정한다. 실제로 멈춘 커널 호출도 시험한다. 이 PC는 크래시 덤프를 C의 `%LOCALAPPDATA%\CrashDumps`에 저장한다. 덤프 설정은 바꾸지 않았고, 바꾸려면 소유자 승인이 필요하다. 그래서 프로세스를 비정상 종료시킬 수 있는 시험은 실행하지 않는다.

### A27. A25 리뷰 후 결정 (2026-12-02, 구현 전)
리뷰에서는 확정된 강제 종료가 "확정되지 않음"이 되거나, 응답을 잃은 요청이 "잠기지 않음"이 되는 경로를 찾지 못했다. 리뷰어는 시험을 실행하지 않았고 `proto.rs`의 약 3분의 1, `client.rs`의 약 4분의 1, 시험 대부분은 끝까지 읽지 않았다. 아래 항목을 고치고 다시 리뷰하기 전에는 daemon API 작업을 시작하지 않는다.

**daemon API 작업 전에 고칠 것(메인 에이전트 결정)**
- **replay window 안의 요청은 표에서 밀어내지 않는다.** 끝난 지 `REPLAY_WINDOW`가 지나지 않은 항목은 밀어내지 않는다. 모두 이 조건이면 새 요청을 `tooManyOperations`로 거부한다. 같은 요청이 다시 와도 새 요청으로 처리돼 두 번 실행되지 않게 하는 쪽이 새 요청 하나를 거부하는 것보다 안전하다. 기존 시험의 기대 결과를 바꾼다.
- **긴급 차단과 폐기는 이 표의 한도 때문에 거부하지 않는다.** 따로 한도가 있는 구조로 추적하거나 표에 넣지 않는다. 두 명령은 `tooManyOperations`를 받을 수 없다. 표가 가득 차도 긴급 차단과 폐기가 되는 시험을 추가한다. 작업이 오류, 취소, panic으로 끝나도 `ended()`를 반드시 호출하도록 문서와 시험에 넣는다.
- **`savingStopped`가 `NotReported`가 아니면 `Closed`를 깨끗한 종료로 보지 않고 `Unclear`로 처리한다.** `true`, `null`, 알 수 없는 값을 각각 시험한다. 종료 코드 7을 wire에서 표시하는 방법은 A24에서 정한다.
- **종료 코드 4를 만들지 않는다.** `StoreStuck`은 `None`으로 처리하고 4는 다시 쓰지 않는다. 6과 7은 A24에서 daemon과 맞춘다.
- **예전 첫 프레임 응답 `reply()`를 운영 코드에서 쓰지 않는다.** `#[cfg(test)] pub(crate)`로 바꿔 운영 코드는 `reply_as`만 쓰게 한다.

**S4 전에 할 것**
- 같은 세션이 강제 종료를 이미 확정했더라도, 다른 daemon 실행에서 온 요청이면 `instanceChanged`로 답할 수 있게 실행 ID를 먼저 확인한다.
- 처음 보는 `OperationKind`가 와도 mutex 안에서 panic이 나지 않게 한다.
- `REPLAY_WINDOW`는 클라이언트의 최대 시간 이상이어야 하며 시험으로 확인한다. S4에는 표를 호출하지 않아도 시간이 지난 승인 코드를 지우는 timer가 필요하다. 끝나지 않은 작업의 승인 코드도 보관할 수 있는 최대 시간을 정한다.
- 메모리 할당 시험의 `realloc` 검사와 이미 있던 블록을 해제하는 경우를 대조 시험으로 확인한다.
- 이전 phase를 해제하는 시점과 poison 처리는 모델 시험만으로 충분하지 않다. 실제 daemon gate에서 시험한다.
- 읽기 전용 세션도 공유 `StateLog`를 쓰게 한다. `Session::open`에 `&StateLog`를 추가하고 Windows 시험의 호출부도 바꾼다.
- 순서를 섞은 폐기 항목 3개 이상으로 강제 종료가 실제로 확정되는 시험을 추가한다.
- THREAT_MODEL T21에 다음을 추가한다. WER 제외 API는 다른 덤프 도구, 페이지 파일, 최대 절전 파일을 막지 못한다. timer가 없으면 승인 코드가 60초보다 오래 남을 수 있다. 끝나지 않은 작업의 승인 코드는 보관 시간 한도가 없다.

같은 요청 ID에 대해 `Same`과 `Conflict` 결과가 달라 승인 코드에 대한 정보가 드러날 수 있다. 그래도 같은 사용자 권한의 코드는 원래 범위 밖이라 바꾸지 않는다.

### A28. 최종 daemon과 맞춘 admin 프로토콜 (2026-12-02, 독립 리뷰 전)
구현 에이전트의 보고이며 독립 리뷰 전이다. 기준은 저장소 설계 부록 4~6이 끝난 daemon 코드(`saves.rs`의 `ShutdownPhase`·`ShutdownView`·`ExitBlocker`, `main.rs`의 `ending`, `exit.rs`)다. protocol은 1 그대로이며(미출시), 고정된 첫 프레임은 바뀌지 않았다. **A14·A15·A24·A27의 종료 코드 4, `storeStuck`, `lateChange`, `process::exit(3)` 설명은 이 부록으로 대체된다.**

**wire 값**
- `lifecycle`: `running`, `draining`, `blockedUnsaved`, `closing`, `closed`(0), `closedProtectionBehind`(6), `closedSavingFailed`(7), `closedUnsaved`(5), `forced`(3). `storeStuck`은 없앴다. 예전 값이 오면 알 수 없는 값으로 받아 `Unclear`가 되고 종료 코드는 없다. 이 이름과 4는 다시 쓰지 않는다.
- `exitBlockers`: `operationsRunning`, `unsaved`, `savingStopped`, `shutdownFailed`, `storeClosing`, `auditEntriesRunning`, `writesRunning`, `storeUnsettled`. `lateChange`는 없앴다. 알 수 없는 값은 빼지 않고 "다른 이유"(`None`)로 둔다.
- 모든 상태 응답의 `unsaved`에 `uncertain`, `protectionBehind`, `missedRejections{missing, maybeMissing}`, `storeClosed`, `shutdownFailed`를 추가했다. 모두 필수이며 `null`을 받지 않는다. 개수는 2^53-1에서 멈춘다. revision에는 포함되지 않는다.
- `shutdownForce`와 `shutdownForced`에도 보여 준 `uncertain`, `protectionBehind`, `missedRejections`, `shutdownFailed`를 넣었다. revision이 이 값을 덮지 않기 때문이다.

**의미와 종료 코드(`ShutdownMeaning::daemon_exit_code`)**: daemon의 `ending`과 같은 순서로 정한다. 3 > 5 > 7 > 6 > 0이다.
- `Forced` 3. `ClosedUnsaved` 5: 저장되지 않은 항목, `uncertain`, `shutdownFailed` 중 하나라도 있거나 `closedUnsaved`이면 5다. 목록이 비어 있어도 5다.
- `ClosedSavingFailed` 7: `savingStopped`가 `true`이거나, 거부 감사 기록이 빠졌거나 빠졌을 수 있거나, `closedSavingFailed`이면 7이다. `AuditEntriesOnly`는 `savingStopped`가 `NotReported`이고 감사 기록만 빠진 경우다. 그 밖에는 `RecordsMayBeMissing`이다.
- `ClosedProtectionBehind` 6. `ClosedClean` 0은 닫혔고 저장되지 않은 항목, `uncertain`, 보호 지연(잠금의 `savedRollbackProtectionBehind` 포함), 감사 기록 누락, `shutdownFailed`가 모두 없고 `savingStopped`가 `NotReported`일 때만이다.
- 끝나기 전(`Running`, `InProgress`, `ShutdownFailed`)과 `Unclear`에는 코드가 없다. `savingStopped`를 읽을 수 없어 7과 6·0 중 하나를 정할 수 없으면 `Unclear`다. 서버는 닫힌 lifecycle을 상태보다 깨끗하게 보내지 않는다.
- 시험은 daemon의 phase 목록과 `ending`을 시험 코드에 복사해 9개 phase와 256개 조합을 비교한다(`tests/protocol.rs`). **daemon이 바뀌면 이 복사본도 함께 고친다.** phase나 lifecycle을 추가하면 결정하기 전까지 컴파일되지 않는다.

**강제 종료**: 경고 화면은 네 값을 반드시 보여 준다(`ForceWarningScreen::concerns`). 서버는 응답을 준비할 때 요청의 값과 상태를 비교하고, `ForceExpectation::check`는 `ForceNow::concerns`와 다시 비교한다. 어느 값이든 바뀌면 `unsavedChanged`다. `StateLog`는 이 값이나 `storeClosed`만 바뀌어도 새 상태로 본다. `storeClosed`이면 경고를 만들지 않는다. 이 값과 `savingStopped`만으로는 강제 종료를 허용하지도 막지도 않는다. 종료 중에는 감사 기록 개수가 늘 수 있으므로 소유자가 다시 확인해야 할 수 있다.

**S4가 할 것**
- daemon의 `force()` 안에서 같은 mutex로 revision과 네 값을 함께 비교한다. 지금 `Saves::force`는 revision만 비교한다. 미리 비교한 뒤 `force()`를 따로 호출하지 않는다.
- `ending`을 라이브러리로 옮겨 콘솔과 IPC가 같은 결정을 쓰게 한다. 최종 상태는 새 요청을 막은 뒤 읽고, 끝내기 직전에 다시 확인한다.
- 종료 스레드가 mutex 없이 읽는 atomic 종료 표시를 `force()`가 설정하게 한다.
- `begin_drain` 뒤의 `stop_connections`·`stop_pairing_now` panic도 감독해 `ShutdownFailed`로 표시한다.
- 콘솔 닫기, 로그오프, Windows 종료를 처리한다.
- 종료 경로 검사를 부록 6대로 넓힌다.
- 저장소 설계 부록 6의 소유자 결정(저장되지 않은 항목 없이 끝나지 않는 경우 코드 5로 강제 종료)이 승인되면 `nothingUnsaved` 규칙과 이 프로토콜을 다시 정한다.

### A29. 부록 6·A26·A27·A24 묶음 리뷰 후 결정 (2026-12-02)
리뷰에서는 정상이 아닌 종료를 정상으로 보고하거나 긴급 차단·폐기를 거부하는 버그를 찾지 못했다. 리뷰어는 시험을 실행하지 않았다. `windows.rs`의 I/O 스레드 쪽과 시험 파일 대부분은 끝까지 읽지 않았다.

**바로 고칠 것(bridge-admin)**
- **종료 상태 정합성(4.1):** `closed*` 계열 lifecycle인데 `storeClosed`가 false이거나 종료를 막는 이유(blocker)가 있으면 `Unclear`로 처리한다. 잘못된 서버가 보낸 값 때문에 "모두 저장됨"으로 표시하지 않기 위해서다.
- **거부·취소 재시도(3.1):** 응답을 받지 못한 `pairingReject`/`pairingCancel`을 다시 보냈을 때 `pairingChanged`나 `staleSession`이 오면 `Unclear`로 처리한다. 앞선 요청이 실행됐을 수 있기 때문이다.
- **5분 정지 경고 문구(2.1):** 재시작을 권하기 전에 "먼저 네트워크를 끊으라"를 쓴다.
- **공통 기준표(4.2):** daemon과 IPC가 함께 쓰는 기준표 `docs/design/shutdown-endings.json`을 만든다. 각 항목은 phase, 상태 값, 종료 결과, 종료 코드다. 이번에는 IPC 시험만 이 표를 사용하고, daemon 시험은 다음 daemon 수정 때 연결한다.

**다음 daemon 수정 때 할 것(복구 1단계가 끝난 뒤)**
- **최종 상태 확인(1.1):** 최종 상태가 아직 끝나지 않은 상태라면 콘솔이 바로 종료하지 않고 다시 기다린다. worker가 이미 끝났으므로 계속 기다리게 되지는 않는다. 해당 시험이 순서에 따라 결과가 달라지지 않게 고친다.
- **감사 기록만 빠진 종료 코드 7의 문구(1.4):** "every approved device"가 실제 보장보다 넓다. "every lock, revocation and approval"로 고친다.
- **시간 여유(1.5):** 1.5초 강제 종료 시험이 부하 때문에 실패하는지 확인한다. 한도는 늘리지 않는다.
- **RECOVERY.md:** 종료 코드 1을 설명하는 행을 추가한다.
- **문서 정리:** 이 문서의 오래된 StoreStuck, `process::exit(3)`, `late` 설명에 "대체됨" 표시를 단다.

**S4 설계 때 할 것(architect 검토)**
- **강제 종료 비교(S4-a):** daemon의 `force()`가 revision과 concerns를 같은 critical section에서 비교한다. 또는 check와 commit을 한 mutex 안에서 처리하는 gate를 제공한다.
- **차단 상태 일관성(S4-b):** `ShutdownView`에 lock epoch, number, 저장 상태를 넣는다. 그래야 차단 상태와 저장되지 않은 목록, `seq`를 같은 순간에 읽을 수 있다.
- **필드 채우기(S4-c):** `protectionBehind`는 `ShutdownView.protection_behind`에서 그대로 가져온다. `Over(StoreClosed)`는 `ForcePhase::Over`로 보낸다.
- **S4의 책임:** `wipe_expired` timer를 돌린다. 작업이 어떤 경로로 끝나든 `ended()`를 호출한다. 표에서 밀려난 ID도 처리한다.

### A30. S4 구현 설계 (2026-12-02, 설계안, 구현 전)
architect 검토 결과다. 코드를 읽기만 했고 빌드·시험은 하지 않았다. 줄 번호는 작성 당시 기준이며, 다른 작업이 진행 중인 `bridge-storage`와 `recover.rs`의 줄 번호는 쓰지 않았다. **A28·A29와 다르면 이 부록을 따른다.** [SRC]는 직접 읽은 소스다.

#### A30.1 현재 코드에서 찾은 문제 (S4가 반드시 고칠 것)
| # | 위치 | 문제 | slice |
|---|---|---|---|
| 1 | `main.rs:803-832`, `:951` | 콘솔이 `Forced`를 보면 바로 반환하고 `exit::end(3)`을 부른다. IPC의 확정 응답(최대 1초)을 보내기 전에 프로세스가 끝날 수 있고, 자기가 만들지 않은 강제 종료도 끝낸다 | 5 |
| 2 | `main.rs:786-793` | stdin EOF가 정상 종료를 시작한다. GUI가 null stdio로 띄우면 시작 직후 종료된다(§4 위반) | 5 |
| 3 | `saves.rs:924` | `Saves::lock()`은 poison을 무시한다. ForceGate에서 쓰면 A25·A27 위반 | 2 |
| 4 | `saves.rs:1393` | `force(revision)`은 revision만 비교한다. `Phase`가 `Copy`라 `ForceRecord`를 넣을 수 없다 | 2 |
| 5 | `exit.rs:214-236` | 종료 스레드가 `watch.phase()`로 mutex를 잡고 할당한다(A28 위반) | 2 |
| 6 | `bridge.rs:883-905` | `begin_drain` 뒤 `stop_connections`·`stop_pairing_now`가 panic하면 종료 task가 생기지 않고 `shutdown_failed`도 켜지지 않는다. `first`는 이미 소비되어 영원히 `Draining`에 머문다 | 2 |
| 7 | `bridge-security/src/pairing.rs:734` | `begin_approval`은 `pairingId`만 비교한다(S1 미완). 관리 화면용 세션 ID·단계·남은 시간 조회도 없다 | 3 |
| 8 | `saves.rs:1149`, `bridge.rs:641-645` | 접수 전 epoch 불일치와 접수 후 밀림이 둘 다 `UnlockError::Superseded`다. 이미 해제된 상태는 `Ok(())`다 | 3 |
| 9 | `bridge-admin/src/transport/windows.rs:3381` | `RevertToSelf` 실패 시 `std::process::abort()`. 워크스페이스에 합치면 종료 경로 검사(`exit_tests.rs:1191`)가 실패한다 | 1 |
| 10 | `proto.rs` | 관리 채널 상태를 보낼 필드가 없다. A21의 "CLI `status`와 GUI가 daemon이 확인한 이상을 알린다"를 할 수 없다 | 4 |
| 11 | `transport/mod.rs:191-192` | `AcceptError` 문서는 "정상 종료하라"인데 A21(나중 부록)은 종료하지 말라고 한다 | 4 |

#### A30.2 crate 구성과 워크스페이스
- **서버 위치: `crates/bridge-daemon/src/admin/` 새 모듈.** ForceGate는 `Saves::inner`를 직접 잡아야 하고 `Inner`는 crate 내부 타입이라 별도 crate로 뺄 수 없다. 의존 방향은 `bridge-daemon → bridge-admin → bridge-protocol`. bridge-admin은 계속 daemon·security·storage에 의존하지 않는다.
- **CLI: 새 member `crates/bridge-admin-cli`** (bin `agettalk-admin`). QR 렌더러 같은 CLI 전용 의존성을 라이브러리에 넣지 않기 위해 §1의 `src/bin/` 대신 쓴다. GUI는 §6대로 `apps/desktop`이며 `default-members`에서 뺀다.

| 항목 | 변경 |
|---|---|
| root `Cargo.toml` | members에 `crates/bridge-admin`, `crates/bridge-admin-cli`. `[workspace.dependencies]`에 `bridge-admin = { path }`, `windows-sys = "=0.61.2"`(기능은 crate마다 지정) |
| `bridge-admin/Cargo.toml` | `[workspace]` 표와 TODO 삭제, 필드·의존성·lints를 `.workspace = true`로. tokio도 workspace 값(`full`)을 쓴다: daemon이 실제로 쓰는 기능 조합으로 시험하는 편이 맞다 |
| 남는 파일 | crate의 `Cargo.lock`, `.gitignore` 삭제. `crates/bridge-admin/target`은 더 쓰지 않는다(지우는 것은 소유자 판단) |
| root `Cargo.lock` | mio 1.2.5, tokio 1.54.1, windows-sys 0.61.2는 이미 root에 있다. `cargo update` 없이 한 번 빌드해 새 항목만 추가하고, diff에서 **기존 package의 version·checksum 변경이 0개**인지 확인한 뒤 `--locked`로 시험한다. 혼자서만 편집한다(§8) |
| `locked_versions.rs` | `lock_file()`이 `[workspace]`가 있는 root를 찾으므로 코드는 그대로다. tokio `full`로 늘어난 의존 트리 전체가 crates.io·checksum 조건을 다시 통과해야 한다. TO_DO 목록에 "tokio의 콘솔 handler가 종료 신호에서 반환하지 않는 동작"(A30.5)을 추가한다 |
| `arbitrary_precision` | 기존 시험(`tests/protocol.rs:3162`)은 `-p bridge-admin` 기능 조합만 본다. 같은 시험을 `bridge-daemon/tests/admin_wire.rs`에도 두고, `cargo tree -p bridge-daemon -e features -i serde_json` 결과를 검증 보고에 남긴다 |
| 종료 경로 검사 | members 검사에 두 crate 추가. `ALLOWED_ENDS`에 이유와 함께 추가(개수는 scan 결과로 고정): `transport/windows.rs` `abort`(다른 사용자 권한으로 계속 실행하지 않기 위함. fastfail은 CRT·DLL 정리를 하지 않아 `TerminateProcess`와 같은 수준으로 안전하지만 종료 코드가 0xC0000409이고 WER 덤프에 SAS·QR이 남을 수 있다 → RECOVERY·THREAT_MODEL), `windows_tests.rs` `exit`(시험 watchdog), `windows_identity_tests.rs` `TerminateProcess`(자식 handle), CLI의 `exit`. 부록 6의 확장(glob import, `RaiseFailFastException`, `TerminateJobObject`, member의 `.cargo/config`, `panic = "immediate-abort"`, `third_party`)도 함께 한다 |
| `test-support` feature | bridge-admin에 추가. 시험에서 `ForceExpectation`과 `ForceRecord`를 만들 수 있게 한다. daemon의 `test-hooks`처럼 release 빌드에서는 `compile_error!` |

#### A30.3 daemon API 변경
**(a) 원자적 강제 종료 (S4-a), `saves.rs`**
```rust
enum End { StoreClosed, Forced(Option<ForceRecord>) } // None은 test-hooks 경로뿐
// Phase는 Copy가 아니게 된다. `g.phase == Phase::X`는 matches!로 바꾼다.
impl Inner { fn concerns(&self, locked: bool) -> Concerns }  // view_of와 gate가 함께 쓴다
pub(crate) struct SavesGate<'a>(&'a Saves);
pub(crate) struct SavesPermit<'g> { guard: MutexGuard<'g, Inner>, saves: &'g Saves }
impl ForceGate for SavesGate<'_> { type Permit<'g> = SavesPermit<'g> where Self: 'g; /* check */ }
impl ForcePermit for SavesPermit<'_> { fn commit(self, record: ForceRecord) }
pub fn BridgeHandle::force_gate(&self) -> SavesGate<'_>;
pub fn BridgeHandle::force_record(&self) -> Option<ForceRecord>;
```
- `check`: `self.0.inner.lock()`가 poison이면 `StateUnclear`. `Saves::lock()`은 쓰지 않는다. `ForceNow`는 `Inner`를 빌려 할당 없이 만든다: phase(`Running`→`Running`, `Draining|Closing`→`ShuttingDown`, `Over(_)`→`Over`), `revision`, `stopped.is_some()`, `Inner::concerns`, lock(`conns.lock_state()`·`lock_number`·`on_disk.state()`; `Saves::inner → conns` 순서는 허용됨), 미저장 revocation의 `(id, state)` 반복자, `permits`의 `Role::Shown(kind)`마다 `(kind, 1)`. daemon→wire 변환은 wildcard 없는 `match`.
- `commit`: `let old = mem::replace(&mut guard.phase, Phase::Over(End::Forced(Some(record))));` → `saves.forced.store(true, Release)` → `drop(guard)` → `drop(old)` → `notify()`. 대입까지는 할당·로그·panic할 수 있는 호출이 없다.
- 기존 `force(u64)`와 `BridgeHandle::force_shutdown`은 `#[cfg(feature = "test-hooks")]`로만 남기고 같은 commit 경로(`Forced(None)`)를 쓴다(`exit_tests.rs`의 `force_now`).
- `force_record()`: poison이어도 `into_inner`로 record만 clone하고 바로 놓는다(ForceGate 문서의 유일한 예외).

**(b) 한 번의 상태 읽기 (S4-b)**
```rust
pub struct ShutdownView { /* 기존 */ pub lock: LockView, pub devices_revision: u64 }
pub struct AdminView { pub seq: u64, pub view: ShutdownView, pub poisoned: bool }
pub fn BridgeHandle::admin_view(&self) -> AdminView;   // view_of와 seq 증가를 한 guard 안에서
pub fn BridgeHandle::next_seq(&self) -> u64;          // 같은 mutex
pub fn ConnectionTracker::connected_devices(&self) -> usize; // 서로 다른 기기 수
```
- `Inner::seq`는 1부터 시작해 `MAX_WIRE`에서 멈춘다. 더 올릴 수 없으면 상태 응답 대신 `internal`. 모든 응답의 seq가 이 하나의 순서를 따른다.
- `lock_view()`는 `view.lock`과 같은 함수로 계산한다. `devices_revision`은 registry를 바꾸는 곳(모두 `Saves::inner` 안, `saves.rs:171`)에서 올린다.
- `poisoned`이면 서버는 상태 응답에 `internal`(확인되지 않음)을 보내고 한 번만 로그를 남긴다. 차단·폐기는 계속 적용한다(안전한 방향).
- 스냅샷의 페어링·기기 수·연결 수는 이 구역 **전에** 따로 읽는다(`PairingManager::session`과 `Saves::inner`는 함께 잡지 않음). **seq가 순서를 보장하는 것은 차단·미저장·종료 상태뿐**이라고 주석과 문서에 적는다.

**(c) `ending`을 라이브러리로**: 새 `crates/bridge-daemon/src/ending.rs`(pub). `Ending`, `fn ending(&ShutdownView) -> Ending`(`main.rs:319` 그대로), `Ending::exit_code(self) -> Option<u8>`(`NotOver`는 `None`), `only_audit_entries_missing`, 종료 코드 상수(`exit.rs`는 재수출). 문구 함수는 `main.rs`에 남긴다. 공통 기준표 시험(`main.rs:1447`)은 lib 시험으로 옮긴다.

**(d) 잠금 없는 종료 표시**: `Saves::forced: AtomicBool`, `ShutdownWatch::is_forced(&self) -> bool`(Acquire load만). `end_when_forced`는 이것만 읽고 반환하지 않는다. 다른 종료는 main이 끝낸다.

**(e) `begin_drain` 감독**: `Ops::begin_shutdown`에서 `begin_drain` 뒤의 `network.cancel()`·`stop_connections()`·`stop_pairing_now()`를 `catch_unwind`로 감싼다. panic이면 `shutdown_task_failed()`를 호출하고 종료 task를 시작하지 않는다(상태를 모르므로). 두 번째 호출에도 같은 감독을 하고, panic이 IPC 세션 task로 번지지 않게 한다.

**(f) 접수 전·후 분리 (A20)**. 접수 전 거부는 아무것도 바꾸지 않는다.
```rust
pub enum UnlockRefusal { ShuttingDown, EpochMismatch, NotLocked, LockSavePending, InProgress }
pub enum UnlockOutcome { Unlocked, StillLocked(StoreError), LockMayBeLost(StoreError), Superseded, Internal }
pub fn begin_unlock(&self, expected: LockEpoch) -> Result<UnlockTicket, UnlockRefusal>;
pub enum StartRefusal { TooManyStarts, EmergencyLocked, ShuttingDown, SavingStopped, PairingActive }
pub fn begin_pairing_start(&self) -> Result<StartTicket, StartRefusal>;
pub enum ApproveRefusal { ShuttingDown, Busy, EmergencyLocked, Changed }
pub fn begin_approve(&self, shown: &ApprovalShown) -> Result<ApproveTicket, ApproveRefusal>;
pub fn reject_shown(&self, session: Uuid, pairing_id: &str) -> Result<RejectAudit, RejectRefusal>;
pub fn pairing_qr(&self, session: Uuid) -> Result<QrPayloadSecret, QrRefusal>; // Stale, NotOpen
// bridge-security
pub fn PairingManager::reserve_approval(&self, shown: &ApprovalShown, now: OffsetDateTime) -> Result<Reserved, PairingError>;
pub fn PairingManager::admin_view(&self, now: OffsetDateTime) -> Option<AdminPairing>; // 세션 ID, 단계, remaining_ms, 요청
```
- **해제**: `admit_unlock`의 한 guard 안에서 `ShuttingDown` → epoch 불일치(또는 `!names_one_lock`) → `!locked`이면 `NotLocked` → `LockSavePending` → `InProgress` 순서로 판단한다. 접수 후 epoch가 다르면 `Superseded`(→ `unlockSuperseded`), 접수 후 `!locked`는 일어날 수 없으므로 `Internal`. 기존 `emergency_unlock`은 콘솔용 wrapper로 남긴다.
- **페어링 시작**: 동기 사전 검사(slot `try_acquire` → 차단 → `network.is_cancelled()` → `saves.stopped()` → 활성 세션)는 상태를 바꾸지 않는다. task 안의 기존 검사(`bridge.rs:681-700`)는 그대로 두고, 그 결과는 접수 후의 `pairingStartFailed{…}`다. `SavingStopped`를 접수 전에 판단하므로 bridge-admin `not_started_rule`에서 `SavingStopped`를 **`PairingStart`만 `NotRun`**으로 바꾼다(daemon 불변 시험과 같은 slice에서).
- **승인**: `reserve_approval`은 같은 mutex 구역에서 sessionId·pairingId·SAS(상수 시간)·지문·이름·플랫폼을 모두 비교하고 `Approving`으로 바꾼다. 실패하면 아무것도 바꾸지 않는다. 서명은 그 뒤 mutex 밖에서 한다. 접수 전: `admit(Normal)`(→ `tooManyOperations`·`shuttingDown`) → 차단(→ `emergencyLocked`, 표에서 Unclear) → `reserve_approval` 실패는 모두 `pairingChanged`. 접수 후: 등록 write 전의 차단·세션 종료는 `approvalStopped{lockedBeforeWrite|pairingEndedBeforeWrite}`(`bridge.rs:427-438`), write 뒤는 기존 철회 결과(`:440-477`). 어느 쪽인지 증명할 수 없으면 `internal`.
- **QR**: `Ops`가 `Mutex<Option<(Uuid, QrPayloadSecret)>>`에 보관한다(다른 mutex와 함께 잡지 않음). lock, cancel, 종료, 세션이 `open`을 벗어날 때 비운다. 만료는 서버의 정리 타이머가 확인한다.
- `LockApplied`에 `pub seq: u64`, `pub persistence: AppliedPersistence`(`apply_lock`의 같은 `update` 안에서 정함)를 추가한다.

#### A30.4 서버 구조
파일: `admin/{mod,accept,session,table,map,health,limit}.rs`. 프로세스당 `instance_id`는 OS 난수 UUID 하나다.

**시작 순서**: ① `process_token::check_current_process()` ② `Ends::prepare()`(종료 스레드, 신호 구독) ③ `Bridge::open` ④ `AdminListener::bind`를 `spawn_blocking`에서. 실패하면 `prepared.close().await` 후 메시지와 코드 1. **다시 시도하지 않는다**(`IoThreadSlow`면 "이 프로세스가 이름을 잡고 있을 수 있음") ⑤ `start_network()` ⑥ `AdminServer::start(listener, handle, instance_id)`. 이름은 ④에서 잡고, ⑤~⑥ 사이에 접속한 클라이언트는 기다린다.

**accept loop**: `select!{ accept(), sleep(1s) }`(accept는 cancel-safe, `windows.rs:3221`)로 돌며 매번 heartbeat를 기록한다. `PendingConn`은 바로 새 task로 넘기고 loop에서 정리하지 않는다. `AcceptError`는 로그와 `adminChannel=proven`으로만 알린다. listener는 프로세스가 끝날 때까지 보관하고, 자동으로 종료하지 않는다(A21). transport 주석도 이에 맞게 고친다.

**첫 프레임**: 읽을 수 없으면 `refuse_unreadable`. LockNow는 `handle.lock_now()`로 **먼저 적용**한 뒤 `lockApplied{seq: applied.seq, lockEpoch, connectionsCut, persistence}`를 보낸다. 작업 표, 속도 제한, 세션 semaphore를 쓰지 않는다. stopGracefully는 instance가 다르면 `instanceChanged`, 같으면 `begin_shutdown()` 후 `stopAccepted`. Hello는 버전이 다르면 `helloMismatch`, 세션 semaphore(5)가 없으면 `busy`, 그 밖에는 `helloOk{seq: next_seq()}`.

**요청 순서 (A15)**: instance → 작업 표의 ID·명령 비교(`find`·`compare`, 강제 종료는 `ForceRecord::compare`) → 속도 제한 → 접수(daemon 사전 검사와 `insert`) → 상태. 상태를 바꾸는 모든 접수는 **표 mutex 안에서** 사전 검사·`reserve`·`insert`를 한 번에 한다. 표 mutex가 가장 바깥이며(표 → `Saves::inner`·`PairingManager::session`), 그 안에서 await하지 않고 daemon은 서버를 다시 부르지 않는다. 거부한 요청은 표에 넣지 않으므로, 승인은 bridge-admin에 추가할 `StoredRequests::can_insert(&Request, now)`로 **먼저 자리를 확인**한 뒤 `reserve_approval`, 그다음 `insert`한다(같은 mutex 안이라 결과가 바뀌지 않음).

| 명령 | daemon 호출 | 즉시 응답 | `operationGet` 결과 |
|---|---|---|---|
| `snapshot` | 페어링·기기 수 → `admin_view()` | `snapshot`·`snapshotMinimal`(seq는 admin_view의 값) | – |
| `devicesList` | registry 목록 → `DevicesPage::build` | `devices`, `devicesRevision` | – |
| `auditList` | `audit_log(limit)`. slot 1개, 읽기가 실제로 끝날 때까지 보유 | `audit`. 3초 초과·slot 없음은 `storageBusy`, 종료 중은 `shuttingDown` | – |
| `operationGet` | 표와 결과 map | `operationRunning`·`operationUnknown`·`reply_done` | – |
| `pairingStart` | `begin_pairing_start` | `accepted`, `notStarted{tooManyStarts, savingStopped, tooManyOperations}`, `pairingActive`, `emergencyLocked`, `shuttingDown` | `pairingStarted{sessionId}`, `pairingStartFailed{code}` |
| `pairingQr` | `pairing_qr(session)` | `pairingQr`, `staleSession`, `sessionNotOpen` | – |
| `pairingCancel` | `cancel_pairing(session)` | `pairingCancelled`, `staleSession` | – |
| `pairingApprove` | `begin_approve(shown)` | `accepted`, `pairingChanged`, `notStarted{tooManyOperations}`, `emergencyLocked`, `shuttingDown` | A30.3(f) |
| `pairingReject` | `reject_shown` | `pairingRejected`(감사 기록은 분리), `staleSession`, `pairingChanged` | – |
| `deviceRevoke` | `begin_revoke(id)` | `revokeApplied`, `deviceNotFound` | `revoked`, `alreadyRevoked{save}` |
| `emergencyLock` | `lock_now()` | `lockApplied` | `lockSave{…}` |
| `emergencyUnlock` | `begin_unlock(epoch)` | `accepted`, `lockEpochMismatch`, `notLocked`, `lockSavePending`, `notStarted{inProgress, tooManyOperations}`, `shuttingDown` | `unlocked{saved}`, `stillLocked`, `stillLockedRestartUncertain`, `unlockSuperseded`, `internal` |
| `shutdown` | `begin_shutdown()` → `admin_view()` | `shutdown` | – |
| `shutdownForce` | `force_record()` 비교 → `admin_view()`로 `ForceState` → `prepare_force` → `commit(&force_gate())` → mutex를 놓은 뒤 `send` | `shutdownForced`(replay 포함), `notShuttingDown`, `unsavedChanged`, `nothingUnsaved`, `shutdownFinished`, `internal` | – |

공통 응답 `instanceChanged`, `idConflict`, `internal`, `replyUnavailable`, `rateLimited`(면제 명령 제외)는 bridge-admin의 `error_rule`을 그대로 따른다. 결과 변환(`map.rs`)은 wildcard 없이 쓴다.

**작업 표**: `Mutex<StoredRequests>` 옆에 `HashMap<RequestId, OpRecord{first: OkResult, done: Option<(Outcome, StoreErrorKind)>}>`를 둔다(비밀값 없음). `insert`가 밀어낸 ID는 map에서도 지운다. 같은 요청의 반복(`Same`)에는 저장한 `first`를 새 seq로 보낸다.
- **`ended()`는 모든 경로에서**: 작업 task가 `EndGuard{table, id}`를 갖고 `Drop`에서 `ended(id, now)`를 부른다. 결과를 기록하지 못한 채 끝나면(오류·panic·취소) `Drop`이 `internal`·`unknown`을 기록한다. `ended`가 `false`(밀려난 ID)이거나 map에 없으면 무시한다. guard는 표 mutex를 잡은 채 drop하지 않는다.
- **`wipe_expired` 타이머**: 5초마다 `wipe_expired(Instant::now())`(missed tick은 `Delay`)와 QR 만료를 확인한다. 코드는 작업이 끝난 뒤 최대 약 65초, 끝나지 않으면 약 125초 남는다. runtime이 멈추면 더 남을 수 있다(THREAT_MODEL).

**seq**: 상태 응답은 `admin_view().seq`, LockNow와 `emergencyLock`은 `LockApplied::seq`, 나머지는 보내기 직전의 `next_seq()`. `ForceState.seq`도 같은 `admin_view`에서 가져온다.

**상태 감시 (A21·A23·A26)**: `health.rs` task가 1초마다 `monitor.health()`와 accept heartbeat를 본다.
- 확정된 이상(`lost_for_good() > 0`, `AcceptError`)은 바로 경고한다. 불확실한 이상(`!is_healthy()`의 각 이유, heartbeat 5초 초과)은 **두 번 연속**일 때 경고한다. 경고는 다음 검사에서 사라질 때까지 유지하고, 검사가 실패하면 "확인되지 않음"이다.
- **5분 규칙**: 5분 동안 모든 검사에서 I/O 스레드가 `Stuck`이거나 같은 worker가 `Stuck`이면 `restartAdvised`를 켠다. 문구는 "먼저 네트워크를 끊고, 저장 상태를 확인한 뒤 정상 재시작"이며 작업 관리자는 권하지 않는다.
- 로그는 상태가 바뀔 때만 남기고 비밀값은 넣지 않는다. 자동으로 차단·해제·재시작·종료하지 않는다.
- wire: Snapshot·MinimalSnapshot·ShutdownView에 `"adminChannel":{"problem":"none|uncertain|proven","restartAdvised":false,"lostInstances":0}`를 추가한다(프로토콜 1 유지, 미출시). 모르는 값은 `uncertain`이다. 화면은 `none`을 "알려진 이상 없음"으로 표시하고 "정상"이라고 하지 않는다.

**속도 제한 (A15·A27)**: 세션마다 token bucket(20/s, burst 40). `emergencyLock`, `deviceRevoke`, `shutdown`, `shutdownForce`와 저장된 요청의 반복은 면제한다. 작업 표 `Full`은 제한된 부분(`pairingStart`, `pairingApprove`, `emergencyUnlock`)에만 해당한다.

**서버 종료**: listener와 세션은 프로세스가 끝날 때까지 둔다(이름을 비우지 않음). `AdminServer::close_admission()`은 `std::sync::RwLock<bool>`을 쓴다. daemon을 호출하는 모든 dispatch(LockNow 포함)는 **동기 호출 동안만** read guard를 잡고, 닫기는 write guard로 `true`를 쓴다. 그 뒤 첫 프레임은 `refused internal`, 요청은 `internal`(확인되지 않음)을 받고 아무것도 적용되지 않는다.

#### A30.5 프로세스 종료
- **끝내는 곳은 하나다**: `main.rs`의 `run_to_end(handle, admin, console)`.
  1. `watch_changes`로 phase가 끝날 때까지 기다린다.
  2. `Forced`면 **`exit::end`를 부르지 않고** 계속 기다린다. 끝내는 것은 종료 스레드뿐이다(`FORCED_OUTPUT_LIMIT` 1초 뒤 코드 3).
  3. 그 밖에는 `admin.close_admission()`과 콘솔 명령 중단으로 **새 요청을 막은 뒤** `final_view(handle.shutdown_view())`를 읽는다. 끝나지 않았으면 1로 돌아간다(A29 1.1).
  4. `shutdown_text`를 출력하고 `tracing`에도 ending과 코드를 남긴다. **직전에 한 번 더** 읽어 ending이 같을 때만 `exit::end(ending.exit_code())`. 다르면 3부터 다시 한다.
- IPC, 콘솔, Ctrl-C 중 무엇으로 시작한 종료든 같은 경로·코드·문구를 쓴다. 분리 실행(stdout null)이면 출력은 사라지고 로그와 종료 코드만 남는다.
- **신호**(`Ends::prepare`, store를 열기 전): `ctrl_c`, `ctrl_break`, `ctrl_close`, `ctrl_logoff`, `ctrl_shutdown`을 구독한다. tokio 1.54.1 [SRC, `signal/windows/sys.rs`]: 구독자가 있으면 Ctrl-C·Break의 handler는 TRUE를 반환하고(기본 `ExitProcess` 없음), **close·logoff·shutdown은 handler 스레드가 영원히 park**해 Windows가 제한 시간(창 닫기 5초 [DOC]) 뒤에 프로세스를 끝낸다. 구독하지 않으면 기본 handler가 `ExitProcess`를 부른다.
  - Ctrl-C·Break: 지금처럼 정상 종료를 시작하고, 반복하면 상태만 보여준다.
  - 창 닫기: 즉시 `begin_shutdown()`(네트워크가 먼저 끊김) 후 최대 4초 기다린다. 끝나면 위 경로로 끝내고, 끝나지 않으면 소유자 결정 2를 따른다. 강제 종료가 확정됐으면 종료 스레드가 처리한다.
  - logoff·Windows 종료: MS 문서상 이 이벤트는 서비스만 받는다. 대화형 프로세스는 sign-out 때 이벤트 없이 끝난다. GUI가 분리 실행한 daemon에는 콘솔 이벤트가 전혀 없다. `WM_QUERYENDSESSION`은 숨은 창이 필요하므로 트레이·lifecycle slice로 넘기고, RECOVERY에는 "작업 관리자와 같음"을 유지한다.
- **콘솔과 함께 쓰기**: stdin이 터미널일 때만 콘솔 thread를 띄운다. EOF는 입력만 끄고 종료를 시작하지 않는다. 콘솔은 강제 종료를 만들지 않으며, 강제 종료로 프로세스를 끝내지도 않는다. **제거 계획**: CLI(S5)와 GUI(S7)가 검증되면 콘솔과 토큰 출력을 지우고 SEC-PAIR-11 시험을 CLI·GUI로 옮긴다. 신호 처리는 남긴다.
- RECOVERY.md: 창 닫기 동작, 관리 채널을 잃었을 때의 안내, `abort`의 종료 코드를 고친다.

#### A30.6 CLI (`agettalk-admin`)
`check_current_process()` → `AdminTarget::for_existing_dir`(폴더를 만들지 않음). 프로세스당 `StateLog` 하나를 모든 세션에 넘긴다. 상태를 바꾸는 명령마다 실행 동안 `Action` 하나를 유지하며, 다시 연결해도 바꾸지 않고 **자동으로 다시 보내지 않는다.** CLI를 다시 실행하면 이전 시도는 "확인되지 않음"에서 시작한다.

| 명령 | 보내는 것 | 확인 | 종료 코드 |
|---|---|---|---|
| `status` | `snapshot` | – | 0, 4 |
| `devices` | `devicesList`(revision이 바뀌면 처음부터) | – | 0, 4 |
| `audit [N]` | `auditList`(A24에 따라 `Action`) | – | 0, 3(`storageBusy`), 4 |
| `lock [--wait]` | `transport::lock_now`(이력 없음). `--wait`이면 세션으로 저장 결과를 본다 | 없음 | 0 저장됨, 3 적용됐지만 미저장·대기·불명, 4 확인되지 않음 |
| `unlock` | `snapshot` → 화면의 epoch로 `emergencyUnlock` → `operationGet` | 표시한 차단 번호 입력 | 0, 1, 3, 4 |
| `pair` | 시작 → QR(터미널일 때만 Unicode) → SAS → **표시한 값 그대로** `pairingApprove`. Ctrl-C는 `pairingCancel` | 대화형 입력 | 0, 1, 3, 4 |
| `revoke ID` | `deviceRevoke` → 결과 | 기기 ID 입력 | 0, 1(`deviceNotFound`), 3, 4 |
| `stop` | `transport::stop_gracefully` → 상태와 blocker 표시 | – | 0, 4 |
| `stop --force` | `force_warning()` → `show` → 확인 → `ForceConfirmation` → 한 번만 전송 | `FORCE <revision 끝 4자리>` 입력 | **0 없음**: 3 확정, 1 거부, 4 확인되지 않음 |

- 종료 코드: 0 성공·저장됨, 1 이번 요청은 실행되지 않음, 2 사용법 오류·대화형이 아님, 3 적용됐지만 저장되지 않음·불명·강제 종료 확정, 4 연결 안 됨·확인되지 않음, 5 신뢰할 수 없는 서버, 6 버전 불일치(`lockApplied` 뒤면 3).
- 모르는 값은 성공으로 표시하지 않는다. raw token 옵션, `--yes`, 환경 변수, pipe 입력으로 하는 확인은 없다.
- 출력을 모두 쓴 뒤 `std::process::exit`로 끝낸다. store를 열지 않으므로 종료 경로 허용 목록에 넣는다.

#### A30.7 GUI (개략, 별도 설계에서 다시 정함)
- `apps/desktop`, eframe 0.37과 glow. Rust 1.95는 desktop에만 요구한다(A14).
- 화면: 전역 바(긴급 차단, `Ctrl+Shift+L`, 차단·저장 상태, `adminChannel` 경고), 상태·종료, 페어링, 기기, 감사, 연결 안 됨·버전 불일치·신뢰할 수 없는 서버.
- control worker가 500ms(최소화하면 2초)마다 `snapshot`을 읽는다. safety worker는 별도 스레드에서 `lock_now`만 한다. **긴급 차단은 연결이 끊겼거나, 상태를 읽을 수 없거나, 버전이 다를 때도 항상 누를 수 있다.**
- 경고: daemon이 보낸 `proven`은 바로, `uncertain`은 그대로 표시한다. GUI가 연결하지 못하면 "확인되지 않음"이다. `restartAdvised` 문구는 네트워크를 먼저 끊으라고 한다. 프로세스당 `StateLog` 하나, 소유자의 행동 하나마다 `Action` 하나.
- 아이콘: 저장소 루트의 `icon.png`에서 256px PNG와 여러 크기의 ICO를 **한 번** 만들어 `apps/desktop/assets`에 커밋하고, 사용한 도구를 기록한다. 창 아이콘은 `icon_data`, exe는 `build.rs`로 넣는다(S8).

#### A30.8 시험
| 종류 | 시험 | 되돌림 확인 |
|---|---|---|
| seq 순서 | 세션 4개가 여러 스레드에서 상태를 계속 읽는 동안 lock·unlock·revoke·저장 hook을 풀어 준다. 모든 응답 쌍에서 seq가 큰 쪽의 (`unsavedRevision`, `lockEpoch`)가 작지 않고, seq는 겹치지 않는다 | seq를 guard 밖에서 정함 |
| 강제 종료 경쟁 | prepare와 commit 사이의 lock, revoke, 저장 완료, concerns false→true, 실행 중 작업 수 변화 → 모두 `unsavedChanged`이고 확정 없음. 두 세션이 같은 revision으로 동시에 commit → 하나만 확정, 다른 쪽은 replay 또는 `shutdownFinished`. commit과 `store_closed`의 경쟁. 순서를 섞은 폐기 3개 이상은 확정됨 | concerns 비교 제거, 미리 비교한 뒤 따로 force |
| poison | test hook으로 guard를 잡은 채 panic → gate는 `StateUnclear`, 상태 응답은 `internal`, LockNow는 계속 적용. 확정 뒤 poison이어도 record replay | gate에서 `Saves::lock()` 사용 |
| 표·타이머 | 작업이 정상·오류·panic·취소로 끝나면 `ended`와 `done`. 표가 가득 찬 상태에서 lock·revoke 성공. 밀려난 ID. paused time으로 요청 없이도 코드가 지워짐 | panic 경로의 `ended` 생략, 타이머 제거 |
| 접수 전 거부 | 거부마다 revision·epoch·페어링 단계·registry가 그대로인지(A20) | 사전 검사를 task 안으로 옮김 |
| 실제 pipe E2E | `AGETTALK_ADMIN_TEST_ROOT`(D), port 0. 세션 5개, 멈춘 감사 읽기, 멈춘 저장에서도 LockNow가 `pending`으로 적용되고 나중에 저장됨. 오래된 epoch와 `notLocked`, `shown` 필드를 하나씩 바꾼 승인, 반복된 거부·취소. 로그·오류·`Debug`에 비밀 표지가 없음 | LockNow가 저장을 기다림 |
| 실제 프로세스 | 강제 종료: 클라이언트가 `shutdownForced`를 받은 **뒤** 코드 3, 확정부터 1.5초 이내, 콘솔이 먼저 끝내지 않음. IPC 종료: 0·5·6·7과 마지막 출력이 final view와 일치. admission을 닫은 뒤의 LockNow는 `internal`. 파이프 stdin의 EOF로 끝나지 않음. 창 닫기는 hook으로 주입(실제 창 닫기는 수동, 미검증) | 콘솔이 `Forced`에서 반환, EOF가 종료 시작 |
| 공통 기준표 | `shutdown-endings.json`의 모든 행에서 daemon `ending`의 코드와, 서버 변환 → 클라이언트 `ShutdownMeaning::daemon_exit_code`가 같다. 서버는 상태보다 깨끗한 lifecycle을 보내지 않는다 | 변환 하나를 바꿈 |

되돌림 확인은 격리된 사본과 **별도의 target 폴더**에서 한다(A19). commit 뒤 이전 phase를 guard 밖에서 버리는지는 시험으로 보기 어려우므로 리뷰 항목으로 둔다. 건너뛴 시험은 통과로 세지 않는다.

#### A30.9 slice
| slice | 파일 | 담당 | 크기(대략) | 리뷰 |
|---|---|---|---|---|
| 1 워크스페이스 합치기 | root `Cargo.toml`·`Cargo.lock`, `bridge-admin/Cargo.toml`, `locked_versions.rs`, `exit_tests.rs`, bridge-admin `test-support`, `bridge-daemon/tests/admin_wire.rs` | implementer | 200~300줄 | CLI(S5)와 묶어서 |
| 2 daemon 상태·강제 종료 | `saves.rs`, `bridge.rs`, 새 `ending.rs`, `lib.rs`, `exit.rs` | senior-coder | 700줄과 시험 | **단독**(force gate, 상태 읽기) |
| 3 접수 전·후 분리, 페어링 결합 | `bridge-security/src/pairing.rs`, `bridge.rs`, `saves.rs`, bridge-admin `not_started_rule`·`can_insert` | senior-coder | 600줄과 시험 | **단독**(승인 흐름) |
| 4 admin 서버 | `bridge-daemon/src/admin/*`, `conns.rs`, bridge-admin `adminChannel` | senior-coder | 1,200줄과 E2E | **단독** |
| 5 프로세스 종료·콘솔·신호 | `main.rs`, `exit.rs`, `RECOVERY.md` | senior-coder | 400줄과 실제 프로세스 시험 | **단독**(프로세스 종료) |

- 순서는 1 → 2 → 3 → 4 → 5다. 2·3·5는 같은 파일을 고치므로 겹치지 않는다. 1은 저장소 작업 에이전트가 끝난 뒤 `Cargo.lock`을 혼자 고친다. `main.rs`에는 `recover_main`이 있으므로 slice 5도 그 작업이 끝난 뒤 한다.
- CLI(S5)는 slice 1 뒤 새 crate에서 slice 4와 함께 쓸 수 있고, slice 4 뒤에 시험한다. GUI는 §8의 S6~S9대로 한다.
- 빌드와 시험은 한 번에 하나씩 한다: `-p bridge-admin` → `-p bridge-daemon` → 전체(§8).

**slice 3 구현 결과 (2026-12-02, 구현 에이전트 보고, 독립 리뷰 전).** 해제·페어링 시작·승인을 접수 전 거부(`UnlockRefusal`·`StartRefusal`·`ApproveRefusal`·`RejectRefusal`·`QrRefusal`)와 접수 후 결과(`UnlockOutcome`·`StartFailure`·`ApproveFailure`)로 나눴다. `begin_unlock`은 `admit_unlock`의 한 guard 안에서 (f)의 순서로 판단하고 `notLocked`를 따로 낸다. 예전 `UnlockError::Superseded`(접수 전·후 혼합)는 없앴다. `begin_pairing_start`는 slot·차단·종료·`savingStopped`·활성 세션을 읽기만 해서 거부하므로 bridge-admin `not_started_rule`에서 `savingStopped`를 `pairingStart`만 `NotRun`으로 바꿨다. `LockApplied`에 `seq`·`persistence`를 추가했다. **(f)와 다른 점:** 작업 범위가 bridge-daemon·bridge-admin으로 제한되어 `bridge-security`의 `reserve_approval`·`PairingManager::admin_view`는 만들지 않았다. 대신 `begin_approve`는 페어링 요청 → 세션 → 요청을 다시 읽어 같은 순간의 여섯 값을 모두 비교한 뒤 접수한다. pairing id는 유일하고 요청과 SAS는 바뀌지 않으므로 접수 뒤 서명 단계에서는 비교한 그 페어링만 승인될 수 있고, 그 사이 바뀌면 `StoppedBeforeWrite`가 된다. 한 mutex 비교, 관리 화면의 단계·남은 시간, `PairingManager` 내부 SAS의 zeroize, QR의 "open" 판정(지금은 요청이 없는 활성 세션이면 open으로 봄)은 bridge-security 변경이 필요하며 S4 전에 결정한다. 같은 작업에서 slice 2 리뷰 지적도 반영했다: `ShutdownView::poisoned`(이때 `ending`은 강제 종료가 아니면 코드 5), `begin_drain`의 panic 감독, `SavesPermit`의 `#[must_use]`, `commit_forced`에서 이전 phase를 버리기 전에 알림, `devices_revision` 소진 시 `None`(S4는 `internal`), 결정적인 gate 경쟁·poison·실행 중 작업·`savingStopped` 시험.

**slice 3 승인 결합 보완 (2026-12-02, 구현 에이전트 보고, 독립 리뷰 전).** 위의 "(f)와 다른 점"을 해소했다. `PairingManager::reserve_approval(&Arc<Self>, &ShownApproval, now) -> Result<Reserved, NotShown>`는 한 mutex 구역에서 sessionId·pairingId·SAS(상수 시간)·지문·이름·플랫폼을 비교하고 요청을 `Approving`으로 바꾼다. 불일치는 아무것도 바꾸지 않는다(만료된 세션을 닫는 것은 다른 읽기와 같다). `begin_approve`는 세 번 읽는 비교를 없애고 이것을 쓴다(`NotShown`은 모두 `Changed`). 접수 후 결과(`StoppedBeforeWrite`·`NotRegistered`·`Withdrawn`·`NotWithdrawn`)는 그대로다. **예약의 끝: 해제를 택했다.** `Reserved`가 서명 전에 drop되면(작업이 실행되지 않음, 예약 뒤 `admit` 거부, 서명 중 panic) 세션이 열려 있고 같은 승인일 때만 `Pending`으로 돌아간다. 닫힌 세션은 다시 열지 않는다. 세션이 끝나면 서명 전·후 검사가 `Closed` 등으로 실패한다. 서명 뒤의 `PreparedApproval`은 예전대로다. 예약 뒤 `admit`이 거부하면 그 순간에만 `approving`이 보일 수 있다. `PairingManager::reject_shown(session, pairingId, now)`도 같은 mutex에서 비교·거부한다. `PairingManager::admin_view(now) -> Option<AdminPairing>`(세션 ID, `SessionPhase` 8단계 = 와이어 `PairingPhase`와 1:1, `remaining_ms`, `awaitingReveal`·`pending`의 요청, `pending`의 SAS)를 추가했고 daemon은 `BridgeHandle::pairing_view()`로 내보낸다. `pairing_shown`도 이 한 번의 읽기로 바꿨다. `pairing_qr`은 단계가 정확히 `open`일 때만 QR을 준다. SAS는 `Session::sas: Option<Zeroizing<String>>` 하나에만 두고, 승인 완료·거부·취소·close·전달 거부(잠금·폐기, `NotDeliverable`)·중단·lockout·충돌 reveal·교체·만료(읽기가 만료를 알아챌 때)에서 지운다. `begin_approval(pairing_id)`는 시험 전용이 되었다. 시험: bridge-security 6개(여섯 필드, 결정적 경쟁, 예약 해제, SAS 삭제, admin view, `reject_shown`), daemon 2개(승인 중·승인됨·거부됨의 QR, `reject_shown`). 되돌림 확인 4개(mutex 밖 비교, 필드 하나 생략, 승인 중 QR, 거부 뒤 SAS 유지)는 각각 해당 시험이 실패했다. **S4에 남은 것:** 서버는 `pairing_view()`를 와이어 `PairingInput`으로 옮긴다. 만료 시 SAS 삭제는 읽기가 있어야 일어나므로 서버의 정리 타이머가 `admin_view`를 주기적으로 부른다.

**slice 4 구현 결과 (2026-12-02, 구현 에이전트 보고, 독립 리뷰 전).** 새 모듈 `bridge-daemon/src/admin/`(`mod`·`accept`·`session`·`table`·`map`·`health`·`limit`·`tests`). **시작:** `admin::start_with_server`(프로그램은 `admin::start`)가 process token 검사 → instance ID(OS 난수) → `Bridge::open` → `AdminListener::bind`(`spawn_blocking`, 실패하면 `prepared.close()` 후 `StartError::Admin`, 다시 시도하지 않음) → `start_network` → `AdminServer::start` 순서로 한다. 서버는 소유권 없는 `BridgeHandle::shared()`를 쓰며(drop해도 네트워크를 끊지 않음), accept task가 listener를 프로세스가 끝날 때까지 갖는다. `main.rs`는 `Bridge::start`를 `admin::start`로만 바꿨고 콘솔 동작은 그대로다. **IPC로 시작한 정상 종료는 프로세스를 끝내지 않는다**(누가 `exit::end`를 부를지는 slice 5). 강제 종료는 gate로 확정하고, 끝내는 것은 기존 종료 스레드다. `AdminServer::close_admission()`(RwLock)을 만들었지만 부르는 곳은 slice 5다. **명령:** 모든 명령과 daemon 결과를 wildcard 없는 `match`로 옮긴다(`map.rs`). 표로 제한되는 명령(`pairingStart`·`pairingApprove`·`emergencyUnlock`)은 표 mutex 안에서 `can_insert` → daemon 접수 → `insert`를 한 번에 한다(bridge-admin에 `StoredRequests::can_insert` 추가). 접수 전 거부만 즉시 코드이고, 접수 후 결과는 `operationDone`의 outcome과 `storeError`(안쪽 `StoreError`에서 계산)뿐이다. `StartTicket`은 task로 spawn해 끝까지 poll한다(A31). 차단·폐기는 표 한도와 무관하게 적용한다. `poisoned`, `seq`·`devices_revision` 소진은 `internal`이다. **`ended()`:** 작업 task마다 `EndGuard`가 있고, 결과 없이 drop되면(오류·취소·panic) `internal`/`unknown`을 기록한 뒤 `ended()`를 부른다. guard를 가진 task는 표 mutex를 놓은 뒤에 spawn한다. 5초 타이머가 `wipe_expired`와 `pairing_view()`를 부른다. **상태 감시:** `health.rs`가 1초마다 `HealthMonitor::health()`와 accept heartbeat를 보고 A26/A29 규칙(확정은 즉시, 불확실은 두 번 연속, 5분 규칙)으로 `AdminServer::channel()`을 갱신하고 바뀔 때만 로그를 남긴다. 자동 동작은 없다(A21). `AcceptError` 뒤에도 listener를 유지한다(transport 주석도 고침). **하지 않은 것:** wire의 `adminChannel` 필드는 protocol 1 상태 응답과 `admin-view`를 바꾸므로 넣지 않았다(결정 필요). 그 밖에 bridge-daemon 변경: `conns.rs`의 `connected_devices`·`connections_by_device`, `bridge.rs`의 `shared`·`server_name`·연결 수 접근자·`RevokeApplied::newly_cut`·`StartError::Admin`, 시험용 `Phone` 공개 범위. 시험 10개(`admin::`)와 되돌림 확인 4개는 보고서에 적는다.

**slice 5 구현 결과 (2026-12-02, 구현 에이전트 보고, 독립 리뷰 전).** A30.5·A30-가·A32를 반영했다. **끝내는 곳:** `main.rs`의 `run_to_end`(콘솔을 함께 돌림) 하나가 콘솔·Ctrl-C/Break·창 닫기·관리 채널(`stopGracefully`, `shutdown`) 어느 쪽에서 시작한 정상 종료든 끝낸다. phase가 끝나면 "shutdown finished"를 로그로 남기고 `AdminServer::close_admission()` → 결과 대기(2초, 창 닫기 중이면 0.3초) → final view → 문구·ending·코드 로그 → **직전 재확인(view 전체가 같을 때만)** → `exit::end`. 다르면 다시 돈다. `Forced`는 문구만 출력하고 끝내지 않으며 종료 스레드가 끝낸다(`shutdownAbandon`은 이 분기에 같은 방식으로 추가하면 된다). main은 `admin::start_with_server`로 서버를 보관한다. **stdin:** `io::stdin().is_terminal()`일 때만 콘솔 명령을 읽는다. 콘솔이 있어도 EOF는 명령만 끄고 종료를 시작하지 않는다(A30.5). **창 닫기·로그오프·Windows 종료:** tokio 1.54.1 handler는 이 세 이벤트에서 handler 스레드를 영원히 park하므로(소스 확인), `exit.rs`의 `CloseEnd`가 `SetConsoleCtrlHandler`(kernel32 직접 선언, Cargo 변경 없음)를 tokio 다음에 등록해 먼저 받는다. Ctrl-C·Break는 FALSE로 tokio에 넘긴다. 세 이벤트에서는 runtime에 알려 정상 종료를 시작하고, handler 스레드가 4초(`CLOSE_LIMIT`) 뒤 강제 종료가 확정됐으면 3, 아니면 문구(`CLOSE_TEXT`, 최대 0.4초)를 쓰고 5로 `TerminateProcess`한다. mutex·runtime을 쓰지 않고 panic은 모두 잡는다. **wire:** `Snapshot`·`MinimalSnapshot`·`ShutdownView`에 strict `adminChannel{problem: none|uncertain|proven, restartAdvised, lostInstances}`(모르는 문자열은 `uncertain`, `lostInstances>0`은 `shown_problem()`에서 항상 proven). 고정 첫 프레임은 그대로다. 서버는 `snapshot_with_channel`·`shutdown_with_channel`로 `AdminServer::channel()` 값을 넣고, 확인되지 않은 보고는 `uncertain`이다. 기존 `OkResult::snapshot`/`shutdown`은 `NOT_CONFIRMED`(uncertain)를 넣는다(admin-view 시험 호환). **health:** 확인되지 않은 검사는 5분 타이머를 지우지 않는다. `AcceptError`는 즉시 `restartAdvised`(A30.4와 다름). **표:** `emergencyLock`·`deviceRevoke`는 같은 표 hold 안에서 다시 lookup한 뒤 insert한다. **idle:** transport가 이미 `CONTROL_IDLE_TIMEOUT`(30초, 마지막 응답부터)으로 유휴 세션을 끊으므로 추가하지 않았다. **미검증:** 실제 창 닫기·로그오프·종료 이벤트(handler 코드만 시험), Windows의 실제 제한 시간, 콘솔이 닫히는 중의 출력.

**slice 5 리뷰 반영과 `shutdownAbandon` 구현 결과 (2026-12-02, 구현 에이전트 보고, 독립 리뷰 전).** A30-가·A31의 멈춘 종료 끝내기와 slice 5 리뷰 지적을 반영했다. **프로토콜:** 새 명령 `shutdownAbandon{shown}`과 결과 `shutdownAbandoned{shown}`(같은 값을 되돌려 줌), 새 lifecycle `abandoned`(`ShutdownMeaning::Abandoned`, 코드 5), 새 오류 `notStuck`. `shown`은 보여 준 상태 하나(`lifecycle`, 알려진 `exitBlockers` 전체(순서대로·중복 없음, strict), `unsavedRevision`, 네 우려)이거나, 상태 요청이 `internal`이었을 때(상태를 믿을 수 없음) `null`이다. 클라이언트는 `Reply::abandon_warning`/`ChangeAnswer::abandon_warning` → `AbandonWarning::show(AbandonWarningScreen)` → `ShownAbandon::check(&StateLog)` → `confirm` → `Session::abandon_shutdown(confirmation, &StateLog, action, total)`(`Action::abandon_shutdown`, 한 번만 전송, `AbandonResult`)로만 보낸다. `ForceWarningScreen`은 재사용하지 않았다: 미저장 개수·항목과 그 위험을 보여 주는 화면이라, 미저장이 있으면 거부되는 abandon에는 맞지 않는다. 경고는 단계가 `draining|blockedUnsaved|closing`(store 닫히기 전), 세부와 차단 상태가 분명하고, **미저장 0**, 모든 차단 이유가 알려져 있고, `shutdownFailed`·`storeClosing`(또는 `shutdownFailed` 플래그)이 있을 때만 만든다(미저장이 있으면 `SomethingUnsaved`로 강제 종료를 안내). 표: `notShuttingDown`·`unsavedChanged`·`notStuck`은 abandon에 NotRun, `shutdownFinished`는 Unclear, `nothingUnsaved`·`rateLimited`·`shuttingDown`은 NotAllowed. 고정 첫 프레임은 그대로다. **gate:** `AbandonExpectation::check`가 한 mutex 구역에서 순서대로 본다: 단계(실행 중 `notShuttingDown`, 끝남 `shutdownFinished`) → **미저장이 하나라도 있으면 `unsavedChanged`(언제나)** → 보여 준 값 전체가 같은지(`null`이면 실제로 poison일 때만) → 멈춤(poison, `shutdown_failed`, `StoreClosing`) 아니면 `notStuck`. commit은 `End::Abandoned(record)`를 `mem::replace`로 넣고 `abandoned` 원자 플래그를 켠 뒤 mutex를 놓고 알리고 이전 phase를 버린다. 기록은 `AbandonRecord`(replay·`idConflict`·`shutdownFinished`는 force와 같다). **poison 결정:** force gate와 달리 abandon gate는 poison된 mutex를 `into_inner`로 읽는다(poison이 abandon의 이유이므로). 읽은 값은 거부에만 쓰고(단계만 허용 조건), 보이는 미저장이 있으면 poison이어도 거부한다. 그래서 abandon은 daemon이 볼 수 있는 미저장 항목을 숨기지 않는다. 찢어진 상태가 숨긴 것은 화면이 "상태를 읽을 수 없음, 무엇이 저장되지 않았는지 모름"으로 알리고 끝은 코드 5다. 실행 중에는 poison이어도 거부한다. force는 여전히 poison에서 확정하지 않는다. **daemon:** `ShutdownPhase::Abandoned`(`ending` 5, 강제 종료 다음 순서), 종료 스레드가 `is_forced`와 `is_abandoned`를 함께 보고 1초 뒤 3 또는 5로 끝낸다. `run_to_end`와 창 닫기 handler도 둘 다 보며, 콘솔은 abandon을 만들지도 끝내지도 않는다. 서버는 wildcard 없이 `shutdownAbandon`을 `next_seq` → `prepare_abandon` → `commit(abandon_gate())` → 전송으로 처리하고, 상태 읽기를 먼저 하지 않는다(poison이면 `internal`뿐이므로). 공통 기준표에 `abandoned` 한 행을 추가했다(파일 상한 301). **리뷰 반영:** (1) `lift_lock`·`add_registered`는 guard 안에서 poison이면 false·`Err(Poisoned)`(차단 유지, 등록은 기존 철회 경로). 접수된 해제가 poison으로 적용되지 않으면 결과는 `Superseded`가 아니라 `Internal`. (2) 창 닫기 handler는 문구를 쓴 뒤 `terminate` 직전에 force·abandon 플래그를 다시 본다. (3) 시작이 끝나기 전의 창 닫기는 별도 문구(`CLOSE_START_TEXT`: 이 실행의 차단·폐기는 없음, 시작 진행 정도·네트워크 서비스·시작 중 쓰기의 중단 여부는 모름)와 코드 5. (4) 등록 쓰기가 store 큐에 있는 동안 승인 future가 drop되어도 철회 저장이 그 뒤에 줄을 서므로(등록 → 폐기, 또는 큐에 들어가지 않았으면 `NotFound` → `Proof::Absent`) 미저장이 남지 않는다. 코드 변경 없이 시험으로 확인했다(시험을 위해 승인 접수와 실행을 `approval_at`로 나눔). (5) `recover`도 `CloseEnd::prepare_for_recover`로 세 이벤트를 받아 4초 뒤 코드 9와 문구로 끝낸다(기본 handler의 `ExitProcess` 방지). (6) health: transport 문서는 `lost_for_good`이 줄지 않는다고 하지만, `counts_as`는 phase가 `Closed`인 인스턴스의 죽은 worker를 `Broken`이 아니라 `Closed`로 세므로 코드만으로 단조 증가를 증명하지 못했다. 그래서 `Watch`가 `Proven`을 지금까지의 최대 개수로 고정한다. (7) `from_ctrl`·Ctrl-C/Break의 FALSE 반환 단위 시험, 로그오프·Windows 종료·두 번의 창 닫기, 시작 중 창 닫기, 창 닫기 문구 중의 강제 종료(3) 실제 프로세스 시험을 추가했다. **남은 것:** admin-view(`text.rs`의 `error_code`·`ok_result`·`shutdown_meaning`, `actions.rs:208`)는 새 값을 다루기 전까지 컴파일되지 않는다. CLI·GUI(G7)의 abandon 화면과 명령은 아직 없다.

#### A30.10 소유자 결정 (권장안. 승인 전에는 구현하지 않음)
1. **부록 6: 저장되지 않은 항목은 없지만 종료를 끝낼 수 없을 때(`ShutdownFailed`, store close 멈춤), 소유자 확인 후 코드 5로 끝내기.** **권장: 허용.** 지금은 작업 관리자만 남는데, 결과는 같은 `TerminateProcess`이면서 기록과 안내가 없다. 설계: `shutdownForce`를 넓히지 않고 새 명령 `shutdownAbandon{보여 준 concerns와 exitBlockers}`를 둔다. 같은 gate 방식으로 한 mutex 안에서 "종료 중, 미저장 없음, `shutdownFailed` 또는 `storeClosing`"을 확인하고 `End::Abandoned(record)`로 확정한다. 새 lifecycle은 `abandoned`이고 종료 스레드가 코드 5로 끝낸다. `nothingUnsaved`는 "이 명령으로는 안 됨"이라는 뜻 그대로 두고 화면이 새 명령을 안내한다. S4 core 뒤의 별도 slice로 한다.
2. **창을 닫았는데 4초 안에 종료가 끝나지 않으면 daemon이 스스로 코드 5로 끝낼지.** **권장: 예.** Windows는 어차피 약 5초 뒤에 끝내며, 그 경로가 정리 코드를 실행하는지는 미확인이다. 스스로 끝내면 정리 코드 없이 종료 코드와 로그를 남긴다. 확인 없는 종료이므로 A14 원칙의 예외로 명시한다.
3. **관리 채널을 영구히 잃었을 때(`AcceptError`)의 동작.** **권장: A21대로 경고만 한다**(로그, 콘솔, 기존 세션의 `adminChannel=proven`). A10과 transport 주석의 "정상 종료"는 고친다. 콘솔 없이 분리 실행된 daemon은 이때 정상 종료할 방법도 없으므로 이 위험을 THREAT_MODEL에 적는다. 자동 정상 종료는 안전한 방향이지만, 원하면 A21을 바꿔야 한다.

#### A30-가. 소유자 결정 (2026-12-02)
- **종료가 멈춘 경우의 소유자 확인 종료를 허용한다.** 저장되지 않은 차단·폐기는 없지만 종료가 끝나지 않을 때 소유자가 확인하면 Bridge가 스스로 끝난다. 종료 코드는 5(결과 불확실)이고 안내 문구를 남긴다. A14의 "강제 종료는 저장되지 않은 항목이 있을 때만 허용" 조건을 이 경우에만 넓힌다. 구현은 A30의 권장안(`shutdownAbandon`과 같은 gate 방식)을 따르며 S4 다음 단계로 진행한다.
- **콘솔 창 닫기, 로그오프, Windows 종료 때 Bridge가 스스로 마무리한다.** 정상 종료를 시도하고, 4초 안에 끝나지 않으면 스스로 끝난다. 이때 종료 코드는 5다. 문서와 화면의 "창 닫기는 작업 관리자와 같다"는 경고는 5단계에서 이 동작에 맞게 고친다.
- **관리 채널이 영구히 끊겨도 경고만 표시한다(A21 유지).** transport 주석에서 종료하라고 안내하는 부분을 고친다.

### A31. slice 3과 승인 결합 리뷰 후 결정 (2026-12-02, 4단계 뒤 구현)
리뷰에서는 owner가 본 것과 다른 기기를 승인하는 경로, 두 번 승인하는 경로, 거절 뒤 승인하는 경로를 찾지 못했다. 리뷰어는 시험을 실행하지 않았다.

**고칠 것**
- **mutex가 poison되면 차단을 푸는 쪽의 동작은 거부한다.** 대상은 차단 해제, 페어링 승인, 페어링 시작이다. 이 경우 아무것도 바꾸지 않았으므로 NotRun이고 wire에는 `internal`로 보낸다. 긴급 차단과 기기 폐기는 계속 적용한다. `lock_view`와 `missed_rejections`는 poison 상태를 함께 알려 주게 한다.
- **`ending()`은 phase가 끝났을 때만 poison을 5로 처리한다.** 실행 중이거나 종료 중인 phase는 `NotOver`로 둔다. `Forced`가 가장 우선한다.
- **종료가 끝나지 않는 경우를 처리한다.** 종료 작업이 실패했거나 poison 상태라 끝낼 수 없으면, A30-가의 `shutdownAbandon`(소유자가 확인하면 종료 코드 5)으로 끝낼 수 있게 한다. poison 상태에서도 허용한다. 5단계와 그다음 단계에서 구현한다.
- **승인은 permit을 먼저 받고 그다음 예약한다.** `admit`가 거부되면 pairing을 아예 건드리지 않는다. 그래야 다른 동작이 일시적인 `Changed`를 받지 않는다.
- **등록을 기록한 뒤 승인 작업이 panic하면 drop guard가 등록을 철회한다.** 주인이 없는 등록 기록이 남지 않게 한다.
- **QR 비밀은 Open 상태를 벗어나는 즉시 지운다.** `watch_session`에서 처리한다.
- **SAS 사본을 모두 지울 수 있게 한다.** `PendingView.sas`는 `Zeroizing`으로 바꾸고, `compute_sas`의 중간값도 지운다.
- **시험을 보강한다.** 다음 경우를 시험한다. admit이 거부된 뒤에도 Pending이 그대로 남는지, unlock과 lock이 경쟁할 때, poison 상태에서 해제·승인·시작이 거부되는지, 등록을 기록한 뒤 panic이 나는 경우. 지금의 8회 경쟁 시험은 결정론적 시험으로 바꾸거나 없앤다.

**S4(4단계)에 바로 반영할 것:** `StartTicket`은 poll할 때만 진행된다. 서버가 accepted를 보낸 뒤에도 끝날 때까지 poll해야 한다.

### A32. slice 4 리뷰 후 결정 (2026-12-02, 5단계에서 구현)
리뷰에서는 명령 매핑, 강제 종료, `ended()`, 시작 순서에서 확인된 버그를 찾지 못했다. 리뷰어는 시험을 실행하지 않았다.

**5단계에서 함께 처리할 것(메인 에이전트 결정)**
- **IPC로 시작한 정상 종료가 끝나면 프로세스도 끝낸다.** 누가 `exit::end`를 부르고 어떤 코드를 쓸지는 A30 slice 5 설계를 따른다. 종료가 끝났는데 프로세스가 남아 있는 동안에는 "종료 완료" 로그를 남긴다. 그래야 같은 이름의 pipe를 계속 잡고 있는 이유를 알 수 있다.
- **`adminChannel`을 wire에 추가한다.** 프로토콜 1은 아직 출시 전이므로 지금 바꿔도 된다. snapshot에 관리 채널의 상태를 싣고(`none`, `uncertain`, `proven`, `restartAdvised`, `lostInstances`), daemon은 `AdminServer::channel()`을 버리지 않고 보관해서 그 값을 채운다. admin-view의 `AdminChannelReport`는 이 값을 읽도록 바꾼다. A21의 "CLI와 GUI에 표시"를 충족하기 위해서다.
- **health 규칙**
  - 확인하지 못한 검사가 있어도 5분 타이머를 지우지 않는다.
  - `AcceptError`처럼 손실이 확인된 경우에는 바로 재시작을 권한다. A30.4와 다른 점이므로 문서에 적는다.
- **`emergencyLock`과 `deviceRevoke`는 같은 table hold 안에서 lookup과 insert를 함께 한다.** 같은 요청 ID가 두 번 적용되지 않게 하기 위해서다.
- **세션 idle 제한**: transport가 유휴 세션을 끊는지 확인한다. 끊지 않으면 idle 제한을 추가해 한 클라이언트가 5개 슬롯을 모두 붙잡지 못하게 한다. LockNow는 슬롯을 쓰지 않으므로 영향을 받지 않는다.
- **시험을 보강한다.**
  - 6번째 Hello에 `busy`를 보내는지
  - 요청 수 제한과 그 예외
  - `stopGracefully`, `instanceChanged`, `idConflict`
  - 저장된 요청을 다시 받았을 때의 응답(replay)
  - bind에 실패하면 store를 해제하는지
  - `AcceptError` 뒤에도 listener를 유지하는지
  - 작업 task의 panic 경로
  - `pairingStart`의 `tooManyOperations`
  - `health::Watch` 규칙
  - wipe timer가 서버에서 실제로 시작되는지
  - 두 세션이 동시에 강제 종료를 확정하는 경우
- A31이 반영된 뒤 force gate의 `ForceNow`와 `unsaved_input`이 같은 값을 쓰는지, poison 매핑이 맞는지 다시 확인한다.

**A31 구현 결과 (2026-12-02, 구현 에이전트 보고, 독립 리뷰 전).** "고칠 것" 중 `shutdownAbandon`(5단계 이후)을 뺀 나머지를 반영했다. **poison:** `Saves::sound()`(poison이면 `None`)를 두고, `admit_unlock`·새 `Saves::admit_checked`가 이것을 쓴다. `UnlockRefusal`·`ApproveRefusal`·`StartRefusal`에 `Poisoned`를 추가했고(`begin_pairing_start`는 가장 먼저 `is_poisoned()`를 본다), 서버는 셋 다 `internal`로 보낸다(`admin/map.rs` 세 줄). 긴급 차단·폐기·철회는 계속 poison을 무시하는 `Saves::lock()`을 쓴다. `LockView::poisoned`를 추가했고 `missed_rejections()`는 시험 전용(비공개)으로 바꿨다(사용처는 `ShutdownView`). **`ending()`:** poison은 끝난 phase에서만 `Unsaved`(5), 끝나지 않은 phase에서는 다른 값과 상관없이 `NotOver`. `Forced`가 먼저다. **승인 순서:** `admit_checked`가 `Saves` mutex 하나 안에서 poison → admission → 차단 → `reserve_approval` 순으로 보고, 예약이 성공해야 permit을 만든다. 그래서 거부된 admission은 pairing을 건드리지 않고, 예약 실패에는 놓을 permit이 없어 revision도 바뀌지 않는다(A20). 이 때문에 잠금 순서 `Saves` → pairing(→ 연결·registry)이 새로 생겼다. pairing mutex를 잡은 채 `Saves`를 잡는 곳은 없다. **drop guard:** 등록 쓰기 직전부터 `Unowned`가 기록을 갖고, 결과 없이 drop되면(panic, task drop) `abort_approval(.., false)`로 세션을 `rejected`로 끝내고 `cut_off`(철회와 같은 경로)로 등록을 철회한다. **QR:** `watch_session`이 tick(200ms)마다 새 `PairingManager::is_open`을 보고 `open`을 벗어나면 QR을 지운다. **SAS:** `PendingView.sas`는 `Option<Zeroizing<String>>`, `compute_sas`의 digest와 중간 숫자는 지운다(sha2 내부 상태는 Cargo 변경이 필요해 그대로). 8회 경쟁 시험은 hook으로 순서를 정한 시험으로 바꿨고, admission 거부·동시 거절, unlock과 lock 경쟁, poison 거부, 쓰기 뒤 panic, QR 삭제 시험을 추가했다. 되돌림 확인 5개(unlock의 poison 무시, 실행 중 poison을 5로, 예약 뒤 admission, panic 뒤 철회 없음, Open 뒤 QR 유지)는 각각 해당 시험이 실패했다. **남은 것:** 접수된 뒤에 poison이 되면 `StartTicket`·승인 task·`lift_lock`은 그대로 진행한다. `admin/map.rs`의 `approve_refusal` 주석("Changed가 일시적일 수 있음")은 이제 맞지 않으므로 admin 리뷰 때 고친다. 콘솔(`main.rs`)은 `LockView::poisoned`를 아직 표시하지 않는다.

### A33. shutdownAbandon 리뷰 후 결정 (2026-12-02, 클라이언트 연결 작업 뒤 구현)
리뷰에서는 daemon이 저장되지 않은 항목을 볼 수 있는데도 abandon이 끝나는 경로를 찾지 못했다. 리뷰어는 시험을 실행하지 않았다.

**고칠 것(메인 에이전트 결정)**
- **`StoreClosing`은 `Closing`이 시작된 지 30초가 지나야 "멈춤"으로 본다.** gate 안에서 단조 시계로 확인하고, 할당은 하지 않는다. 남은 시간을 wire로 보내 소유자에게 보여 준다. `ShutdownFailed`와 poison은 지금처럼 바로 허용한다. GUI의 표시 규칙(admin-gui.md §3.6)과 같은 값을 쓴다.
- **`Some(shown)`으로 확인했는데 지금 상태가 poison이면 `unsavedChanged`로 거부한다.** 소유자는 상태를 다시 읽고 `null`(상태를 읽을 수 없음) 경고를 확인해야 한다.
- 문구를 정리한다.
  - abandon 종료 문구에는 "상태를 읽을 수 없으면 무엇이 저장되지 않았는지 알 수 없다"는 내용과 네트워크를 먼저 끊으라는 안내가 있어야 한다. 빠져 있으면 추가한다.
  - `CLOSE_START_TEXT`는 실제 시작 순서와 맞춘다. 네트워크 서비스가 이미 시작됐을 수 있으면 네트워크를 먼저 끊으라고 안내하고, 이전 실행에서 저장된 긴급 차단이 남아 있다는 점도 함께 알린다.
  - `RECOVER_CLOSE_TEXT`는 질문을 기다리던 중이었는지, FORGET을 실행하던 중이었는지 구분한다.
- **시험을 보강한다.** 다음을 시험한다.
  - 30초 최소 시간
  - `Some(shown)` 확인 뒤 poison이 된 경우
  - blocker, concerns, revision이 하나씩 바뀐 경우
  - abandon 두 개가 동시에 들어오는 경우와 force와 abandon이 동시에 들어오는 경우
  - replay와 `idConflict`
  - poison 상태에서의 `cut_off`
- `abandon_now`에서 `inner` 안에서 `conns` mutex를 잡는 순서가 다른 곳과 같은지 확인한다.
- 같은 사용자 권한의 프로세스가 pipe로 abandon을 보낼 수 있다. 이는 force와 같은 설계상 범위이며 바꾸지 않는다.

**A33 구현 결과 (2026-12-03, 구현 에이전트 보고, 독립 리뷰 전).** **30초:** `Phase::Closing`이 시작 시각(tokio `Instant`, 단조 시계)을 갖는다. abandon gate는 mutex 안에서 `Saves::now()`로 경과 시간을 읽어(할당 없음) `AbandonNow::store_closing_for`에 넣고, `AbandonExpectation::check`는 `storeClosing`을 `STORE_CLOSE_STUCK_AFTER`(30초, bridge-admin) 이상일 때만 멈춤으로 본다. `ShutdownFailed`·poison은 그대로 바로 허용한다. 판단은 `ExitBlockerSet::shows_stuck(store_close_stuck)` 하나를 daemon gate와 클라이언트가 같이 쓴다. **wire:** `UnsavedObserved`(세 상태 응답의 `unsaved.observed`)에 `stuckAfterMs`를 추가했다. `storeClosing`이 있을 때만 남은 시간(ms, 올림, 30초가 지나면 0), 없거나 모르면 `null`이다. revision에 포함되지 않고 확인 대상(`AbandonShown`)도 아니다. daemon `ShutdownView::store_closing_since`(plain 시계 기준 시작 시각)를 `map::unsaved_input`이 다른 경과 시간과 같은 `now`로 바꾼다. 시험용 시계는 `test-hooks`의 `Saves::advance_clock`/`BridgeHandle::advance_clock_for_test`이며, 실제 프로세스 시험("ipc abandon")은 `Closing`에 들어간 뒤 시계를 30초 옮긴다. **클라이언트:** `abandon_warning()`은 `stuckAfterMs == 0`일 때만 `storeClosing`을 멈춤으로 보고, 남은 시간이 있으면 새 `NoAbandon::NotStuckYet(남은 시간)`을 낸다. admin-view `AppVm::abandon_wait(now)`가 최신 상태의 남은 시간을 읽은 시각부터 줄여 주고(`text::abandon_wait`), `abandon_allowed`는 그 값이 있으면 거부한다(그 뒤에 온 `internal` 제안은 예외). GUI 종료 화면과 CLI(`no_abandon`)가 남은 시간을 보여 준다. **poison:** `Some(shown)` 확인은 지금 poison이면 값이 같아도 `unsavedChanged`다. **문구:** abandon 끝 문구(콘솔·GUI `ABANDONED`·`ABANDON_COMMITTED`)에 "상태를 읽을 수 없었다면 무엇이 저장되지 않았는지 아무도 모른다"와 네트워크 먼저 안내를 넣었다. `CLOSE_START_TEXT`는 실제 시작 순서(데이터 디렉터리 → 관리 채널 → 네트워크 서비스)를 말하고, 네트워크 서비스가 이미 시작됐을 수 있으니 먼저 끊으라고, 이전 실행에서 저장된 긴급 차단은 그대로 남는다고 알린다. `recover`는 답을 읽은 직후 `exit::recover_forget_started()`를 부르고, 창 닫기 handler는 그 전이면 `RECOVER_CLOSE_TEXT`(살펴보기·답 기다리는 중, 바뀐 것 없음), 그 뒤면 새 `RECOVER_FORGET_CLOSE_TEXT`(FORGET이 끝나지 않았을 수 있음)를 쓴다. 코드는 둘 다 9 그대로다. **잠금 순서:** `abandon_now`는 `Saves` mutex 안에서 연결 mutex(`conns.lock_state`)를 잡는다. `view_of`·`lock_view_of`·`next_step`과 `ConnectionControl`(Inner 안)을 거치는 모든 차단·끊기가 같은 순서이고, `conns.rs`는 `Saves`를 부르지 않으므로 역순은 없다(주석 추가). **서버:** committed force/abandon 기록 비교를 `session::end_repeat`로 뽑아 시험할 수 있게 했고(동작 같음), abandon 경로에도 시험용 `before_commit` hook을 넣었다. **시험:** bridge-admin(30초 경계·poison 뒤 `Some(shown)`·`NotStuckYet`과 wire 값), daemon gate(30초, poison 뒤 확인, blocker·네 우려·revision 각각, abandon 두 개 동시, force와 abandon 동시 양방향), admin(30초 전 `NotStuckYet`, 두 세션 동시 확정 한 번과 replay, `idConflict`·`shutdownFinished`·새 ID replay), bridge(poison 뒤 `cut_off`: 연결 끊김·registry·저장·재시작 뒤 폐기 유지), exit(문구), admin-view(남은 시간과 버튼). **남은 것:** 창 닫기 시 `recover`가 답을 기다리던 중이어도 코드는 9다(8이 더 정확하지만 문서화된 계약이라 바꾸지 않음). `idConflict`는 서버가 쓰는 `end_repeat`로 시험했고, 같은 ID를 wire로 다시 보내는 시험은 typed client가 ID를 정하지 못해 하지 않았다.

**기기 키 지문 저장 (2026-12-03, admin-gui.md 3.3, 구현 에이전트 보고, 독립 리뷰 전).** `DeviceRecord::device_spki_fingerprint: Option<String>`을 추가했다. `PairingManager::sign`이 인증서를 발급한 바로 그 공개키로 `fingerprint::spki_fingerprint`(`sha256:` + base64url(SHA-256(SPKI)))를 넣는다. 이 값은 `reserve_approval`이 소유자가 본 값과 비교하는 것과 같다. 저장소는 스키마 2로 올렸다(storage-rollback-and-acl.md 부록 8). `devicesList`는 저장된 값을 보내고, 스키마 1에서 옮겨진 기기는 `null`("알 수 없음")이다. 형식이 틀린 값은 기존 `Fingerprint::new(..).ok()`로 `null`이 된다.
