> Status: **design proposal, not implemented** (2026-12-01). This is the original design text for the admin IPC and the egui admin screen. It is not a test result, and line numbers are as of when it was written.

# Admin IPC and egui desktop: design

**What I did:** read-only review. I edited, built and ran nothing, and never opened `%LOCALAPPDATA%\AGETTALK`. Line numbers are from my read on 2026-12-01. **The pairing agent may have moved them, so re-read before editing.** Labels:
- **[DOC]**: I read the official page.
- **[SRC]**: I read the source (project code or the locked crate).
- **[Unverified]**: needs a test. It isn't established by what I read.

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

A forced exit requires the current `unsavedRevision` plus a separate confirmation, and uses its own exit code. Ctrl-C starts a graceful stop. A second Ctrl-C reports what is still unsaved but does not force an exit; forcing requires the CLI or GUI. Crashes, power loss, Task Manager and forced exits can still lose unsaved state. Stuck kernel I/O may even delay a forced exit [Unverified].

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
- **Other sessions:** the same user is allowed, including over RDP. Network logons get the explicit `NU` deny. Windows OpenSSH may create a network-type token, so admin commands may fail over SSH [Unverified]. Don't weaken the ACL to make SSH work.
- **Integrity:** an unlabelled object is treated as medium, with no-write-up by default [DOC]. The explicit label also blocks reads from below. Whether an unprivileged process can set it when creating the pipe is [Unverified]; an S3 test decides. If Windows refuses, use a reviewed build without the label plus the peer IL check. **Never drop it silently at runtime.** The DACL grants nothing to AppContainers. Test that denial instead of assuming it.

Build the descriptor with `ConvertStringSecurityDescriptorToSecurityDescriptorW`. After creation, read back and check the owner and exact DACL. Test the label separately. Free OS allocations with RAII.

### 2.3 How the client checks the server
1. Open the pipe with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`. Tokio sets both by default [SRC], but set them explicitly. At this level the server can read the client's identity but can't act as the client; the default is SecurityImpersonation [DOC]. SecurityAnonymous would break our server's peer check.
2. **Before sending anything**, read the owner SID from the **open handle** with `GetSecurityInfo`. Require it to equal the client's `TokenUser`. Otherwise close and report `untrustedServer`. .NET's client `CurrentUserOnly` check also compares the pipe owner, using `WindowsIdentity.Owner` [SRC, via a fetch summary]. That an ordinary other user can't assign our SID as owner is [Unverified] from the docs I read. Test it with a second account before claiming a verified cross-user guarantee.
3. Send Hello only after that check. Save `instanceId`, and make every later request include it.

**This doesn't prove the server is our binary.** Same-user code can create the pipe first, use the correct owner and fake replies, including "locked". That is a remaining risk, not a solved one. If another user squats the name, the daemon refuses to start (denial of service), while the owner check is meant to reject that server. A name left free after the daemon exits gets the same check.

### 2.4 How the server checks the client
The kernel checks the DACL on open. After reading the first bounded frame, and before acting on it (**including LockNow**):
1. Call `ImpersonateNamedPipeClient`, which uses the security context of the last message read [DOC]. Then `OpenThreadToken(TOKEN_QUERY, OpenAsSelf=TRUE)`, then immediately `RevertToSelf`.
2. Keep this synchronous, with no `.await`, callbacks or logging. Use a guard. If reverting fails, abort the process.
3. Query the token **after** reverting. Require the same user SID, at least medium IL, no AppContainer and a level of at least Identification. Any failure closes the connection without running the command. Record the session ID for diagnostics only.

**PIDs aren't used for authorisation.** Project Zero shows ways to spoof `GetNamedPipeClientProcessId`, including handle duplication with PID reuse. Its advice is not to rely on that PID. I read this through a fetch summary, which didn't cover server PIDs. The summary doesn't say whether `PIPE_REJECT_REMOTE_CLIENTS` stops the SMB technique, so that is [Unverified]. I'd treat server PIDs with the same caution. Process handles can give diagnostics, not trust.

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
{"lifecycle":"running","mode":"normal","serverName":"Living room PC","serviceAddr":"127.0.0.1:18443",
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
- A command is accepted only once its full frame has been read and checked. If a reply is lost, the client reports "result not confirmed" ("결과 확인 안 됨"), not failure.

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
- **Detaching:** null stdio plus `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB`. Breakaway has no effect outside a job; inside one, the job must allow it [DOC]. If it is refused, retry **once** without it, but only for that specific error. Show: "This environment: closing the window may also end Bridge." ("이 환경에서는 창을 닫으면 Bridge도 종료될 수 있습니다."). S9 must also test non-inheritable handles. Error 740 (elevation required) is a failure; never launch elevated.
- **Starting:** try to connect for up to 15 s and watch the child process. Map a fixed set of exit codes (`InUse`, key locked, corrupt, rolled back, pipe in use, port in use, elevated, forced while unsaved) to messages without private paths. If it times out but the child is alive, show "still starting", not failed, and **don't start another**. This slice has no log file; add a size-limited, redacted one later.
- **Closing the GUI** only disconnects it. Stopping Bridge is a separate action. Don't kill a daemon for a version mismatch or failed connection.
- **Not in this slice:** autostart, installer, updates and tray. They need a signed install location, upgrade/rollback and sign-out design. The GUI must clearly say Bridge keeps running after the window closes. Until there is a tray, reopening the GUI or running the CLI is how to check or stop it. (B2, 2026-12-08: on Windows the GUI now has a notification-area icon; closing the window hides it there, and only the icon menu's Quit ends the GUI. See admin-gui.md section 5.)
- **Remove the stdin console**, including its token output. Closing stdin must never stop the daemon. Move the SEC-PAIR-11 wording tests to the CLI and GUI.

`agettalk-admin [--data-dir ABS]` supports `status | pair | devices | revoke ID | lock | unlock | audit | stop | stop --force`.
- `pair` stays in one process. It shows a Unicode QR only in an interactive terminal, so a redirect can't capture the token. There is no raw-token option. It then shows the request and SAS, and asks for typed confirmation after the phone shows a match. It sends back **that displayed request**. There is **no non-interactive approve command**; tests use the library. `unlock` and `stop --force` also need interactive confirmation tied to the displayed epoch/revision. Scrollback and terminal recording can still capture the QR and SAS, so warn the user.
- `lock` sends LockNow directly, then may use Hello to watch saving. Proposed exit codes: 0 saved; 3 blocked but pending, unsaved or unknown; 4 unreachable or unconfirmed; 5 untrusted server; 6 version mismatch; 2 usage. A version mismatch after `lockApplied` returns 3, not 6. Print the detailed state too.

## 5. GUI
### Real today, or not available
| Real today | Shown as "not yet available" ("아직 제공되지 않음") |
|---|---|
| Start/stop Bridge; server name, loopback address, server **key fingerprint** (don't call it "TLS status OK") | Edit server name, address or port; DDNS |
| Device and active-connection counts; devices, expiry, serial, **read-only** permissions | Last seen, failed-connection history, editing permissions, certificate renewal |
| QR pairing, approve/reject, revoke | Rooms, execution profiles, processes, stopping CLI sessions |
| Emergency lock/unlock and recent audit entries | Approval policies and pending CLI approvals |
| | Updates, autostart, tray |

External access: **read-only text with no toggle, address field or "enable" button.** Use "External access: blocked — it cannot be turned on because security verification (G4) is not finished" ("외부 접속: 차단됨 — 보안 검증(G4)이 끝나지 않아 켤 수 없습니다."). Unavailable items are plain text, not greyed-out controls that look ready. The audit log currently has only five event types, so don't call it a complete access history. Phones can't reach a loopback-only bridge over the LAN, so don't imply normal phone pairing works today. Say: "The current development build is reachable only inside this PC. Normal phone pairing is not yet available." ("현재 개발 빌드는 이 PC 안에서만 연결됩니다. 일반 휴대폰 페어링은 아직 사용할 수 없습니다.")

### Screens
- **Global bar:** always visible, outside scroll areas, dialogs and tabs, including when disconnected. It holds the emergency lock button, `Ctrl+Shift+L` and the latest lock/save status. Locking takes one action, since it is the safe direction. Unlocking is on a different page, starts unchecked, needs confirmation and uses the shown epoch. Being reachable doesn't mean it worked. If no valid reply arrives within 2 s, say it is unconfirmed.
- **Connection states:** disconnected, starting, connected, draining, version mismatch, untrusted server. When disconnected, label the cached state "last confirmed state" ("마지막으로 확인한 상태") and never show a green "safe" ("안전함").
- **Quarantine:** add its screen only after that design is approved. Until then, an unknown mode must hide normal controls but keep Lock visible.
- **Pairing:** start → QR and countdown → "waiting for phone response" ("휴대폰 응답을 기다리는 중") → SAS and instructions → saving → result. Show the code **only** in `pending`. Count down from `remainingMs` with `Instant`, subtracting the full request round trip. At zero, hide secrets and refresh; the daemon still decides.
- **Approval:** the checkbox starts unchecked and resets if **any shown field**, the session, connection or instance changes. Wait 1 s after a new SAS before enabling approval. Nothing starts focused, and Enter does nothing by default. Approve is separate from Reject. Clicking sends the saved `shown` value from that frame, never the latest snapshot. After `pairingChanged`, clear it and start the check again. None of this can make the owner look at the phone.
- **Devices:** show a short fingerprint or ID next to the untrusted name. Revoking needs confirmation bound to the **device ID**, not its row. Show the save result.

Re-check names with `bridge_protocol::text`. Show them as plain text in quotes on a separate line, limited by width and length. No Markdown, links, icons or layout control. Show rejected characters as `U+XXXX`. Mixed-script lookalikes remain possible, so label names "name sent by the phone (not verified)" ("휴대폰이 보낸 이름(확인되지 않음)").

### Threads and stale replies
- The UI thread only updates the model and draws. **No file, process, token or pipe I/O** (load the font before the first frame).
- The **control worker** has a current-thread Tokio runtime, a bounded command queue of 8 (`try_send`) and the poller. The **safety worker** has its own thread, runtime, connection and one-slot merged lock request. It works while the control worker is stuck. A **launcher worker** handles files and processes.
- Keep only the newest snapshot in a one-value slot. Queue up to 32 operation results; if full, record "refresh needed" and use `operationGet` rather than dropping a result unnoticed. Request a repaint for each change.
- Tag replies with a local connection number. Drop replies from an old connection, the wrong `instanceId`, or with `seq <= lastSeq`. Connection numbers must be **ordered across both workers**. A late reply from an older daemon must not replace a newer instance, but mustn't hide a valid lock result either: show it as "confirmed by the previous Bridge" ("이전 Bridge에서 확인됨") and refresh. Operation results match on `(instanceId, operationId)`, so snapshot ordering must not discard them.
- The safety worker connects and checks the pipe owner on every use. It never uses cached trust. A hung Windows call can still block this worker, though not the UI. After 2 s, show "unconfirmed".

**Clear the QR** when the session leaves `open`. **Clear the SAS** when it leaves `pending`. Clear both on expiry, a session or instance change, disconnect, lock, cancel, shutdown, leaving the page or minimising. Returning to the page needs a new `pairingQr` request. Draw the QR as shapes, not a saved texture. Give it an AccessKit label but never its payload; the SAS must be readable by screen readers. Disable clipboard features. **Can't be prevented:** screenshots, screen sharing, cameras, accessibility tools, same-user memory reads, or leftover copies in egui, GPU, OS or crash-dump memory. Capture blocking isn't a reliable protection, so don't claim it.

### Korean font, accessibility, startup failure
- **Font:** load Malgun Gothic from the folder returned by `GetSystemWindowsDirectoryW`, at `Fonts\malgun.ttf`. Microsoft lists it as shipped with Windows 11 [DOC], and this PC has it. Loading the installed font doesn't redistribute it. Don't use environment variables or per-user fonts. Read a regular file up to 32 MiB. Before giving it to egui, check that it parses, using the same `skrifa` version as epaint, and that it contains the UI's characters. Use `catch_unwind` only as a backup, since a panic may come later. If it is missing or invalid, switch **all safety text to plain English** and show a native Windows message. Never show Korean as empty boxes. Keep egui's default fonts; their crate licence is `(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0`. Include the required notices.
- Rejected: bundling Noto Sans KR now (a larger binary with a source and OFL notice to track; reconsider for macOS/Linux or the installer), and eframe `system_fonts` (extra fontique code, font choice outside our control).
- Enable AccessKit, use a sensible focus order, show text as well as colour, and follow the system theme with a manual override. Test at 200% scaling and in both themes. Test lock, reject, approve and unlock with Narrator and keyboard only. **AccessKit being enabled doesn't prove the app is accessible.**
- If graphics fail to start, show a native message naming the `agettalk-admin lock` command. Don't report that anything was locked.

### Safety wording
| Situation | Wording |
|---|---|
| Lock button | **Emergency remote access block** — running CLIs are not stopped (**원격 접속 긴급 차단** — 실행 중인 CLI는 종료되지 않습니다) |
| Lock requested | Block request in progress… the block is not confirmed yet (차단 요청 중… 아직 차단이 확인되지 않았습니다.) |
| Applied, saving | **Now blocked.** Saving to disk. If Bridge restarts before the save is confirmed, the block may be lifted (**지금 차단되었습니다.** 디스크에 저장 중입니다. 저장이 확인되기 전에 재시작하면 차단이 풀릴 수 있습니다.) |
| Applied, saved | Blocked, and also saved to disk (차단되었고, 디스크에도 저장되었습니다.) |
| Not saved | **Blocked now, but the save failed.** It may be lifted on restart. Do not shut down; retry (**지금은 차단되어 있지만 저장하지 못했습니다.** 재시작하면 풀릴 수 있습니다. 종료하지 말고 다시 시도하세요.) |
| Save unknown | **Blocked now.** Whether it was saved cannot be confirmed. It may be lifted on restart (**지금은 차단되어 있습니다.** 저장 여부는 확인할 수 없습니다. 재시작하면 풀릴 수 있습니다.) |
| Rollback protection behind | Saved, but the protection data that prevents restoring old data could not be updated (저장했지만 이전 데이터 복원을 막는 보호 정보는 갱신하지 못했습니다.) |
| No lock reply | **Could not confirm whether it was blocked.** Try again. If it keeps failing, disconnect the PC's network connection. Force-quitting Bridge may lose unsaved blocks and revokes (**차단되었는지 확인하지 못했습니다.** 다시 시도하세요. 계속 실패하면 PC의 네트워크 연결을 끊으세요. Bridge를 강제 종료하면 저장되지 않은 차단·폐기가 사라질 수 있습니다.) |
| Pairing code | ① Enter this code directly on your phone. ② Check that the phone shows "match" ("일치"). ③ Approve only when it matches (① 이 코드를 휴대폰에 직접 입력하세요. ② 휴대폰에 ‘일치’가 표시되는지 확인하세요. ③ 일치할 때만 승인하세요.) |
| Checkbox | I directly checked that "match" is shown on my phone (내 휴대폰에 ‘일치’가 표시된 것을 직접 확인했습니다.) |
| Warning | If you approve without checking on the phone, another person's device may be registered. Reject if it does not match or is not your phone (휴대폰에서 확인하지 않고 승인하면 다른 사람의 기기가 등록될 수 있습니다. 일치하지 않거나 내 휴대폰이 아니면 거절하세요.) |
| Changed | The request shown on screen has changed or ended, so nothing was approved. Check again from the start (화면에 표시된 요청이 바뀌었거나 끝나 승인하지 않았습니다. 처음부터 다시 확인하세요.) |
| Approved | The device is registered. It is not yet confirmed whether the phone received the certificate. If it does not connect from the phone, revoke this device (기기를 등록했습니다. 휴대폰이 인증서를 받았는지는 아직 확인되지 않았습니다. 휴대폰에서 연결되지 않으면 이 기기를 폐기하세요.) |
| Revoke not saved | Access is blocked now, but the revoke could not be saved. It may connect again after a restart, so revoke again (지금은 접속이 차단되어 있지만 폐기를 저장하지 못했습니다. 재시작하면 다시 접속할 수 있으니 다시 폐기하세요.) |
| NotWithdrawn | Approval failed. This registration is blocked now, and no one has received a certificate. It is not certain that the revoke was saved, so revoke this device again (승인에 실패했습니다. 이 등록은 지금 차단되어 있고 인증서를 받은 사람은 없습니다. 폐기가 저장되었는지 확실하지 않으니 이 기기를 다시 폐기하세요.) |
| Unlock prompt | If you lift the block, registered devices can connect again. Did you check the device list? (차단을 해제하면 등록된 기기가 다시 접속할 수 있습니다. 기기 목록을 확인했나요?) |
| Unlock uncertain | It stays blocked for now, but it may be lifted on restart. Block again (지금은 계속 차단되어 있지만 재시작하면 풀릴 수 있습니다. 다시 차단하세요.) |
| Stop blocked | Remote access has stopped, but there are unsaved blocks or revokes. Retry saving. Forcing a shutdown may discard the changes (원격 접속은 중지했지만 저장되지 않은 차단·폐기가 있습니다. 저장을 다시 시도하세요. 강제로 종료하면 변경 내용이 사라질 수 있습니다.) |
| Closing the window | Bridge keeps running even if you close this window. To end it, select ‘Bridge 종료’ (Stop Bridge) (이 창을 닫아도 Bridge는 계속 실행됩니다. 끝내려면 ‘Bridge 종료’를 선택하세요.) |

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

**Icon:** `assets/icon.png` is 1254×1254 RGBA. Create and commit a 256×256 PNG and a multi-size ICO (16–256 px) once, recording the tool used. Load the PNG through eframe's `icon_data` into the window icon, and check for errors instead of unwrapping. `build.rs` embeds the ICO, version info and an `asInvoker`, per-monitor-DPI-aware manifest. **MSVC builds need a build script and `rc.exe`**; this PC has the x64 10.0.26100 SDK version. Check for duplicate manifest resources [Unverified]. Never generate images during a build. Add an `asInvoker` manifest to the daemon and CLI too, when their build scripts are in scope.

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
- **Partial substitutes only:** a restricted token with the user SID disabled, a lowered-IL token, and connecting through `\\localhost\pipe\...`. These token operations should work without admin rights, but that is [Unverified]. SMB loopback needs the Windows Server service and may not match a remote PC. For the loopback case, test the reject flag **without** the `NU` deny, the deny **without** the flag, then both. Otherwise one protection can hide a fault in the other. First check that an unprotected test pipe accepts the connection; a failed connection alone doesn't prove either protection works. Skip and record the reason if setup isn't possible. **Skipped is not passed.**
- Windows UI checks need an interactive desktop. Record what was run by hand.

**Mark as unverified (미검증) until really run:** a different Windows account connecting or squatting (including setting our SID as owner); another PC over SMB; real elevated/built-in Administrator/UAC-off/service tokens (pure policy tests don't count); a second session, RDP or OpenSSH; AppContainer unless a real one is used; sign-out and power loss; OpenGL on RDP, VMs and old drivers; signed installs; every Unix pipe, key or GUI path. Don't create accounts, enable services or change firewall settings just for these tests.

### Parallel work and builds
1. The pairing agent finishes first. One senior-coder then does S0 → S1 in order. Both touch pairing or daemon files, so don't overlap with that agent.
2. One integrator first creates the `bridge-admin` package and module files, and **alone edits root `Cargo.toml` and `Cargo.lock`**. S2 and S3 can then run alongside S0/S1 in separate new files. Fix the `lib.rs` exports beforehand or leave them to the integrator.
3. S4 waits for S0–S3. S5 can be written against the fixed client API alongside S4, then tested afterwards.
4. S6 can be written alongside S4 in desktop files. Once S6 fixes the interfaces, its owner sets up `launch.rs` and the module hooks. S7's simple and safety screens, S8 and S9 then use **separate files**. The integrator makes shared hook and package changes.
5. Writing can run in parallel. **Cargo builds, tests, clippy and audits can't:** one person runs them one at a time. Don't run them beside Gradle, Flutter or Next.js builds. Start with `cargo test -p bridge-admin`, then the changed daemon/security packages, then desktop. Run the full workspace check last, alone. S10 waits for actual results.

## 9. Proposed ADR-0007
> **ADR-0007: Local admin IPC and separation of the desktop process**
> **Status:** Proposed (before implementation and verification)
>
> **Decision:** The Windows admin feature is provided only as a Named Pipe for the current user; no TCP admin port is opened. It uses an explicit DACL, rejection of remote clients, first-instance checks, the client's check of the pipe owner, and the server's token check. PIDs and capability tokens are not used for authentication. It cannot stop malicious code running as the same user, or administrators/SYSTEM.
>
> Request and save operation lifetimes are separated. Emergency lock and device revoke are applied in memory first and respond immediately, and save status is shown separately. Lock release is bound to the lock epoch shown on screen. Pairing approval compares every shown value inside the same mutex. On shutdown, the network is closed first and saves are awaited. If unsaved locks or revokes exist, it does not shut down automatically. A forced shutdown requires checking the current list of unsaved items first.
>
> The GUI is a separate egui/glow process with no server logic. Closing the GUI does not stop the daemon. If the execution environment prevents process separation, the user is warned. The stdin console is removed, and a management CLI is provided. The daemon does not run with administrator rights. Autostart, tray, installation, updates and external access are not included in this scope.
>
> **Consequences:** The screen distinguishes "blocked now" (‘지금 차단됨’) from "saved" (‘저장됨’). Code running as the same user can still run management commands or impersonate the server. On power loss or forced shutdown, unsaved changes may be lost. Unix socket support and tests with a real different user or remote PC are unverified. Only the desktop crate requires Rust 1.95 (product owner approval required). The core crates stay at 1.89.
>
> **Alternatives:** loopback HTTP, PID authentication, token file, push events, a separate safety pipe, wgpu, older eframe versions. Not adopted, for the reasons in the design above.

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

## Appendix A. Decisions after S2 review (2026-12-01, before implementation)

If this differs from the main text, follow this appendix. All of these are to be implemented and reviewed again before S4 (the server) is built.

### A1. Unusual but valid data must not hide the state
- Structure, types, ranges, sizes, depth, duplicate keys, and the per-phase SAS rules for pairing are still checked strictly.
- Rules that check only relationships between data are not treated as decode errors: `connectedDeviceCount <= deviceCount`, `registeredAt <= expiresAt`, `revokedAt >= registeredAt`. Real data is not changed or truncated to make values fit. `connectedDeviceCount` is the **number of distinct devices**, not the number of connections.
- If a device name does not fit the current rules, send `name: null`, and the screen shows "name cannot be displayed" ("표시할 수 없는 이름") and the device ID. That device must still be revocable. Platform, permissions and audit events accept unknown values too, but they are shown only as "unknown" ("알 수 없음"). They are not interpreted as normal or successful.
- Rows that cannot be sent are not silently removed. The page includes an `omitted` count, and the screen shows a warning. `snapshot` does not depend on device rows or audit records.
- If a response cannot be built, do not stay silent; send a small error. Even if the list cannot be built, LockNow and revoke by ID must still work.
- The daemon's conversion must not fail. Test all of the unusual data above.

### A2. Compatibility of the frozen first frames
- The `hello` and `lockNow` requests, and all first responses, **ignore unknown extra fields.** If a known field is duplicated, missing, or of the wrong type, reject it. The top level must still have exactly one key. Size, UTF-8 and depth limits are the same. Ignored fields are not used for any action.
- `stopGracefully` and all messages after Hello remain strict. Approval, unlock and forced stop cannot be done with the frozen frames.
- `lockApplied.persistence` is `pending | notSaved`; an unknown value is treated as **"blocked now, whether saved is unknown"** ("지금 차단됨, 저장 여부 알 수 없음"). It is not treated as "not blocked".
- If the response to a sent LockNow cannot be interpreted, it is not a failure but **"not confirmed"** ("확인되지 않음").
- Error codes may accept unknown values but are never sent, and are never treated as success.
- If the format after Hello changes, raise the protocol version. If the versions differ, only LockNow and normal shutdown are allowed.

### A3. Reads and writes cancelled midway
- Use stateful `FrameReader`/`FrameWriter`. If an error, timeout, or cancellation occurs in the middle of a frame, that connection can no longer be used. Cancellation while waiting for the first byte must be safe.

### A4. Meaning of results
- Put the save result in `unlocked`, to distinguish a case where the save succeeded but the rollback-protection update was late.
- For the save state of `notWithdrawn`, use only final results: `notSaved`, `unknown`, `savedRollbackProtectionBehind`.
- `internal` means **whether it was saved is unknown**. Keep it separate from the result shown as "not registered" ("등록되지 않음").
- Use a single immediate error to represent a device that does not exist.
- Put the save result in `alreadyRevoked`. Do not mark an operation complete before an earlier save has finished. A device loaded from disk in the revoked state is considered saved.
- `pairingReject` is applied immediately. Even if saving the audit record fails, it does not block the response or shutdown.
- For a request that cannot be interpreted, send `invalidRequest` and close the connection.

### A5. Other
- Raise the JSON depth limit from 8 to **10**. The deepest normal response is currently exactly 8 levels, which leaves no margin.
- Send times as unix seconds, and decide order only by `seq`. A time before 1970 is sent as `null`, not changed to 0.
- Start the QR JSON buffer at 16 KiB from the beginning, and test that the buffer holding the secret does not grow.
- The maximum of `PageLimit` is checked at compile time. Unknown mode names also allow hyphens. Test the actual parsing result instead of a test that searches the source string.
- When merging the package into the root workspace, check that the `arbitrary_precision` feature of `serde_json` is not turned on.

### A6. Findings from the Windows pipe implementation (takes precedence over §2.2, §2.4, §7)
- **Do not read any client data in advance until the peer check is finished.** impersonation uses the security context of the data last read from the pipe. If Tokio/mio read ahead, the permission checked may belong to a side other than the one that sent the first frame. In reproduction, a frame sent by the low-IL side was accepted as medium IL. Cancelling a read also did not prevent this. A cancelled read changed the context in 3 of 4,000 cases, and in the actual check a low-IL frame was accepted.
- Read the first frame only up to its exact size, and there must be no pending read while the check runs. Hand it to Tokio only after the check passes. `FrameReader` must not read more than the first frame. This rule depends on the measured behaviour of the current Windows build, so when Windows is significantly updated or the mio/Tokio version changes, run the race tests again.
- On this PC's SMB loopback, `PIPE_REJECT_REMOTE_CLIENTS` blocked the connection. Because the loopback token has no NETWORK group, **the `NU` deny alone did not block it.** The `NU` deny only confirmed what is in the DACL; its actual effect is unverified. A connection from another PC was not tested either.
- When the server disconnects the pipe, the client may receive `ERROR_PIPE_NOT_CONNECTED` (233) instead of EOF. The transport layer reports the original OS error code; before the first byte, it is treated as connection closed, and in the middle of a frame, as `Truncated`. Do not convert other I/O errors into EOF. A successful write does not mean the other side received it. If the connection ends after LockNow is sent and before its response is received, the result is always **"not confirmed"** ("확인되지 않음").
- The server must call `finish` after the last response. If the connection is closed right away, the response may disappear. S4 opens the pipe after opening the store, and warns if an instance that cannot be written to appears.

### A7. Decisions after S3 review (2026-12-01, before implementation)
**Work to finish before S4**
- **Thread lifetime:** on Windows, pending overlapped I/O can be cancelled when the thread that started it ends. Whether this also applies to a handle attached to a completion port is **unverified**. Create a test that binds on a separate thread, ends that thread, and then connects. Also test the case where the thread that dropped the connection ends. If cancellation happens, change so that I/O is started on a dedicated thread. Even if it is not cancelled, S4's `bind`, `accept` and connection cleanup should be done on a runtime thread that keeps running. Test with a multi-thread Tokio runtime too.
- **Requests after the first frame:** the peer check confirms **only the first frame**. Who sent later requests is not guaranteed. For another process to send later requests, a same-user process that can open the pipe would have to pass the handle along. That is same-user malware, so it is out of scope and recorded as a limit. Keep the client handle non-inheritable. Do not state in the docs or on screen that "the sender of every request is verified."
- Change the diagnostic `session_id` to an optional value, so that failing to read it does not reject LockNow. If information used for the permission decision cannot be read, keep refusing.
- Add local tests that can be done: creating a pipe with a different SID as owner; a token with a restricting SID and the `TokenIsRestricted` check; a real AppContainer (only when it can be created and cleaned up without admin rights or settings changes); a first frame sent in parts by several writers; a 0-byte write while `DirectOp` is reading; the effect of the `hEvent` low bit, with a control case without the low bit; a connection between creation and disconnect.
- Free the memory of `DirectOp` only after clearly confirming that the operation has finished. If it is not certain, do not free it, and make the test able to count such cases.
- Decide whether to reject a volume serial of 0 after checking the documentation and actual behaviour. Make the test fail if the mio version changes.
- Skipped tests are not counted as passed. In the verification report, always check whether the output contains `SKIPPED`.

**Work to finish before G4 (needs a real environment)**
- Second Windows account: connecting, taking the name first, setting our SID as owner, and whether it can occupy an instance by opening with zero access rights or only `FILE_READ_ATTRIBUTES`.
- SMB connection from another PC and the `NU` deny against the NETWORK token; RDP; OpenSSH; processes with administrator rights.
- Run the race tests again on the Windows build to be shipped. Do not mark related tests as passed while they are skipped. Check `DirectOp` with Application Verifier or page heap.

### A8. Confirmed after the S2 fix (2026-12-01)
- **`superseded` does not mean the current block state.** For a lock save, `superseded` means the block has already been lifted by a later valid unlock; for an unlock, `unlockSuperseded` means it was not lifted because of a newer block. The screen does not show "blocked" or "unlocked" from this result alone; it always shows the current state from a new `snapshot`. The description "Still locked by the newer lock" in the main table is changed to follow this rule.
- `pairingCancelled` does not include the list of withdrawn devices, because if a cancel and the watchdog withdraw at the same time, the list could be missing entries. The client must re-read the device list and `unsaved` after a cancel, and must not interpret an empty result as "no devices withdrawn".
- `snapshotMinimal` has no pairing or device information. This means **unknown**, not "none". If `locked=true` and the save state is null, it is blocked, but whether it was saved is unknown.
- `busy` and `invalidFrame` in `refused` are sent only when the request was not executed. Only one LockNow is sent per connection, and a refusal is not shown as "not blocked".
- A stored device ID that is not a canonical UUID cannot be revoked through IPC, and is warned about with `omitted`. Certificate login cannot be done with such an ID.

### A9. Decisions after the S2 re-review (2026-12-01, implemented after the A7 work is finished)
**Fix before S4**
- **Work not started:** when another unlock is in progress (`UnlockError::InProgress`) or the operation limit has been reached (`ApproveError::Busy`, etc.), the request is not accepted, and an immediate error `notStarted{reason: inProgress | tooManyOperations}` is sent. This error means **the requested operation was not executed**. It is not used if the operation may have run, and it is not converted to `internal` either. An unknown reason is treated as "not confirmed". The daemon's actual error kinds are checked again after the revoke bug fix is complete.
- **Lock number mismatch:** if checked before accepting the operation, it is `lockEpochMismatch`; if it was accepted and then overtaken by a newer block, it is `unlockSuperseded`. In both cases the screen checks the current state with a new `snapshot`.
- **LockNow API:** takes the connection and handles everything in one go, from sending to reading the response. It can be written only once per connection, and the request ID is created internally. Only a failure before sending is `NotSent`. An API where the caller pairs frames and responses directly is not made public.
- **Duplicate device IDs:** if there are several records with the same ID and any one of them is revoked, show it **as revoked**. The others are counted in `omitted` and a warning is shown on screen. Duplicate audit `seq` values cannot tell which one is correct, so neither is chosen; all of them are counted as `omitted`.
- Add tests for: a known key written with escape sequences and duplicated in a lenient first frame; cancel and re-read not increasing the total time limit; reads and writes interrupted during a panic.

**S4 rules (each one tested)**
- Once execution has started, do not send `busy` or `invalidFrame`. LockNow uses a reserved slot and does not send `busy`.
- Cancelling a read and calling it again does not restart the time limit. The time limit is calculated once, outside the loop. Write limits are 500 ms for normal replies and 3 s for audit replies; when the time passes, the connection is closed. Even if the LockNow reply cannot be sent, the block that was applied is not cancelled.
- `NotPersisted` is converted by looking at the inner `StoreError`. `AnchorBehind` means it was saved. `Unrecognized`, which represents an unknown value, is not sent; test that every result the daemon can produce is encoded.
- If a length error, truncated frame, timeout, or peer rejection occurs, the connection may be closed without a response. A client that sent LockNow shows this as "not confirmed".
- `replyUnavailable` and unknown errors are shown as "not confirmed", not as failure. A cancelled result does not mean "no registered device".
- The rules that the version string is at most 32 characters and the supported-version list is at most 8 entries are also part of the fixed format. Check whether they need to change before release.

### A10. Measured results for A7 and the S4 rules (2026-12-01)
- **Thread end:** on this PC (Windows 11 26200), when the thread that started the I/O ended, overlapped I/O that writes to an event was cancelled. Handles attached to a completion port, and the low-bit method of `DirectOp`, behaved the same way. So the old code lost all 8 pipes when the thread that ran `bind` ended. Now every `DirectOp` is started on a dedicated I/O thread. mio does not write to an event, and the mio operations tested on this build continued to run. Do not assume the same holds on other Windows builds.
- **restricting SID:** both the peer and process checks reject when the `TokenRestrictedSids` list is non-empty or cannot be read. `TokenHasRestrictions` was also true for ordinary split-token processes, so it is not used.
- **A first frame sent in parts by several writers:** with dynamic tracking, only the side that wrote the last byte read is checked. A frame where the early part is written by low IL and the last byte by medium IL is **allowed.** This requires a medium process that shares the handle, which is same-user malware, so it is left as a limit. With static tracking, the side that opened it is checked.
- **S4:** use a multi-thread Tokio runtime, and do `bind`, `accept` and connection cleanup on a runtime thread that keeps running. Do not clean up a connection while holding a mutex. Connection cleanup may block for up to about 4 s, and listener cleanup up to about 16 s (code limits, not measured). If `DisconnectNamedPipe` stalls, there is no limit. **LockNow processing must not wait for this work, and test it while cleanup is stalled.** Put a time limit on `accept`, and check `usable_instances()` every time; if it drops, warn. On `AllInstancesBroken`, start a normal shutdown and report that an emergency block cannot be sent over IPC.
- The mio version test does not check the Tokio version. When Tokio is changed, run the same tests again.

### A11. Decisions after the re-review of the revoke and connection-block fixes (2026-12-01, before implementation)
**Fix in the daemon before S4**
- **Requests from another run:** every request after Hello and `stopGracefully` must first match `instanceId` (including a forced stop, if one is made). Only LockNow is the exception. The `revision` of unsaved changes also starts at a random value each run. The range must not exceed 2^53-1, and a forced stop cannot be done with a value from another run.
- **Pairing closed during signing:** when signing finishes, check again, within the same mutex, that the session is still open and the state is still `Approving`. If not, do not register on disk or leave an "approved" audit record. If it closes while the registration is being saved after that check, handle it with the existing withdrawal process.
- **Shutdown blocked by read operations:** count and track reads such as `audit_log` and `update_state` too. Only when there are **no** unsaved changes and **no** writes in progress, if closing the store takes more than 10 s, it may be shown as "nothing to save, but the store could not be closed" and the process may end with a separate exit code. If something remains to be saved or the state is unknown, do not do this. This condition is checked again atomically just before the process ends, and after that no new work is accepted. Blocks and revokes are applied in memory until finished, and if they are not saved, that is reported as is. If a block or revoke arrives before the shutdown is confirmed, cancel the confirmation. Also limit the number of waiting `start_pairing` calls.
- **Bypass prevention:** make the state-changing functions of the registry and connection impossible to call without going through save tracking, by type or visibility.
- **Closed and unsaved state:** do not judge that everything was saved just from seeing `Closed`. Also check that `unsaved` is empty.
- **Lock number:** make the internal `epoch` and the screen `number` different types. Over IPC, send the epoch as `lockEpoch`, and send the screen number separately as `lockNumber`. Only the epoch is used for unlock. The small epoch examples in the main text are the old format.
- **Already saved revoke:** when a device that has evidence stored on disk is revoked again, a failure of the additional write must not change it to unsaved. First consider a way to avoid the additional write altogether.
- **Missing audit record:** rejection is always applied. If a rejection record cannot be written, count the missing number, and consider a way to record the fact of the omission the next time an audit record is written. If the storage format or schema would need to change, do not change it; report it. When the process ends, the count held in memory is lost.
- After a block, do not send a new ping during shutdown either. If OS random numbers cannot be obtained, return a start error instead of panicking.
- Tests: shutdown, cancel and block during signing; stalled reads and store close; block and expiry while input keeps arriving; a stalled 101 response; actually overlapping save operations; maximum value range. For the test of accumulating pongs, re-check that it fails when manual pong handling is removed.

**Items to re-check when connecting the rollback record:** every store write (including calls that change nothing) must return `Ok` only after the DB, anchor and rollback record are all aligned. There is one worker, which must process in order, and every write must go through `Ops::write`. If this condition changes, re-review the rule for clearing protection warnings too.

**To resolve before G4:** response write/body/request time limits for the normal service, the handshake slot and per-IP connection limits, frame and ping rate limits, the problem of ping keeping extending idle time, SEC-DOS-04, hyper's behaviour for unread request bodies, and re-running the stalled-send test on a PC under load.

### A12. Decisions after the review of the Windows-only I/O thread (2026-12-01, implemented after the A9 work is finished)
**Fix before S4**
- **Do not lose a connection slot to a temporary error.** When it is **certain that I/O did not start** (the queue is full, resources are short, timeout before start), keep the instance in a disconnected state and retry at increasing intervals. Do not reuse an instance unless it is certain whether it started. The retry must not empty the name or allow read-ahead.
- **Also detect when the I/O thread is alive but stalled.** Build a request that checks it responds within a set time, and a `health()` that reflects both dead and stalled threads. Do not judge it healthy by `usable_instances()` alone. The check work must not block normal I/O. When the state becomes abnormal, S4 warns that an emergency block may not be receivable over IPC. Do not automatically block or unblock.
- **Do not block Tokio threads with connection cleanup.** Move cancellation, waiting, `DisconnectNamedPipe`, and the waiting again into a dedicated cleanup thread separate from the I/O thread. Keep the limits on the cleanup queue and the number of instances, and do not reuse an instance before its cleanup is finished. Reflect in `health()` if the cleanup thread stalls or dies. Even if cleanup stalls, `accept` and LockNow must work on **the other usable instances**. Make `disconnect` able to stall in tests, and test this situation. `accept` must also not wait synchronously.
- **Number of instances:** consider raising from 8 to 16. If raised, also decide the spare slots for LockNow, and check the I/O thread limit and memory. Even with more instances, same-user malware can still occupy all of them.
- Test that no packet arrives at the separate completion port when a write using the low bit is cancelled or the pipe is disconnected, and also keep a control case without the low bit. If the control case receives no packet, do not treat the test as passed.
- Test directly that `check_peer` rejects when the first read has not finished or its result is uncertain. Also repeat races around the I/O start time limit (`START_WAIT`), both before and after it.
- Keep the behaviour of `AGETTALK_REQUIRE_ALL=1`. Tests that cannot run locally (the `NU` test that needs a real remote PC) are split into a separate G4 item and are not counted as passed until the G4 tests are finished. When only local tests are exempted, print the test name and reason; an exemption is also not counted as passed.
- Run the reverse-check tests on an isolated copy, not the real source. Check both mio and Tokio versions. For AppContainer profiles, delete only the exact name the test created; anything left behind by a forced termination is not guessed and deleted automatically.

**S4 rule:** check the first frame in a separate task right after `accept`, and do not clean up connections inside the `accept` loop. Wait for the response **after** applying LockNow. Keep a slot for LockNow, but respect the limit that the request kind cannot be known before the first frame is read. If you check that it works by periodically connecting to the pipe name, make sure it does not take a real request's slot. Requests after the first frame do not re-verify the sender, so unlock release, revoke and approval have the GUI/CLI confirmation steps. This confirmation step is also not a security boundary against same-user malware.

**Before G4:** check `DirectOp` and the I/O and cleanup threads with Application Verifier or page heap, and repeat the race tests 5 or more times on the Windows build to be shipped. These tools change system settings, so **get the owner's approval before running them.** Include the second account, another PC, RDP and OpenSSH tests.

**Remaining limit:** splitting the first frame into parts requires a medium process that shares a handle opened with dynamic tracking, and that either writes the last byte directly or passes content on without checking it. AGETTALK clients do not open it this way. It is left as a limit rather than checked on every byte.

### A13. What to add to A12 after the A9 implementation (2026-12-01)
- Use raw frame sending of `connect` and `VerifiedConn` only inside the transport, and expose externally only the ordinary session made from `FreshConn`. An ordinary session must not be able to send a first-frame LockNow. Also block bypass by making raw frames, and always include a compiling control case in the compile-failure tests.
- Add `ReadDeadline::Until(Instant)` so that calling again after cancellation does not extend the total time. Force the ordinary session to calculate the total limit only once too. Do not confuse the limit for waiting for the first byte with the limit after the first byte.
- Close the connection if a panic happens during a read, even before the first byte has been read. `thread::panicking()` may be true even while handling a different panic. Review whether it is safe for a normal connection to be closed because of an unrelated panic, and distinguish it from a normal cancellation.
- Make the LockNow request ID from OS random numbers. Create a new one for each connection; if random numbers cannot be obtained, send nothing and return `NotSent`. Do not use IDs made with `RandomState`. First confirm whether this is possible without new external dependencies.
- Errors whose execution status is unclear, such as `busy` and `storageBusy`, stay as "not confirmed". Review a new result for `PairingPortBusy` only when it is confirmed that the daemon did not start anything. If `ErrorCode` and `FailureCode` have the same name, document separately the meaning of an immediate refusal and of a result after execution, and split them if they could be confused.

### A14. Product owner decisions (2026-12-01, approved by the user as "proceed as recommended")
> **Superseded (2026-12-02):** the A11 rule "nothing to save, but the store could not be closed" (저장할 것은 없지만 저장소를 닫지 못함, StoreStuck) referenced by item 4, its exit code 4, and the `process::exit(3)` in A15 are replaced by appendices 4–6 of `storage-rollback-and-acl.md`. There is no automatic exit and no exit code 4; the exit results are ordered 3·5·7·6·0. The remaining conditions are unchanged.

Decisions 1–4 in §10 are confirmed as recommended. Parts of the main text that say "before the decision" or "approval needed" are replaced with this content.

1. **Rust 1.95 or later is required only for `apps/desktop`.** The MSRV of the core crates stays at 1.89. Separately confirm that the core dependencies do not exceed 1.89 even after the GUI is added.
2. **Allow pairing approval and unlock in an RDP session too.** Emergency block is always allowed. `session_id` is not used to decide whether something is allowed. In the docs and on screen, RDP use is not described as evidence that "someone is at the PC". "Local" means a program running as the same Windows user on this PC.
3. **The built-in Windows administrator account (RID 500) and administrator accounts with UAC turned off are not supported.** No exceptions; an error showing the reason is displayed.
4. **Allow a forced shutdown when there are unsaved blocks or revokes.** The conditions are as follows.
   - Only the strict command after Hello, `shutdownForce{unsavedRevision}`, is used. It cannot be run by the frozen first frame, a remote protocol, automatic processing, or a timeout.
   - Both `instanceId` and the **current** `unsavedRevision` the user saw on screen must match, and the daemon must be in the middle of the shutdown procedure. If either has changed, reject and ask for confirmation again. The client does not re-read the value and retry automatically.
   - If there are no unsaved items, reject. When shutdown is stuck, use the rule from A11 "nothing to save, but the store could not be closed". The results and exit codes of the two must be distinguished.
   - The GUI and CLI warn that **unsaved blocks may be lifted or revoked devices may come back**, show the kind and count of unsaved items, and ask for confirmation once more. The default button is cancel, and pressing only Enter does not run it. The CLI requires typing the exact confirmation phrase in an interactive terminal, and does not allow `--yes`, environment variables, or pipe input. Checking whether it is interactive is not a security boundary.
   - Until the forced shutdown is confirmed, blocks and revokes that arrive are applied in memory and change `unsavedRevision`. Previous confirmations then become invalid. Confirmation and the value comparison are handled at once. A request that arrives after confirmation is not reported as saved.
   - If the response confirming the shutdown is lost, the result is "not confirmed", and it is not concluded that the process ended. A forced shutdown is not shown as a successful save, and it is not claimed to be recorded in the audit log.

**Not included in this approval:** enabling G4 or external access; accepting the limit that disk images and full VM restores cannot be detected (decision 3 of the backup-restore design); running Application Verifier or page heap; changing accounts, firewall or Windows policy; code signing; public release; git commit and push. Each is approved separately when needed. Decisions 1 and 2 of the backup-restore design proceed as the recommendations given earlier, and can be changed until it is connected to the storage.

### A15. Decisions after the review of A9 and forced shutdown (2026-12-01, before implementation)
> **Superseded (2026-12-02):** exit code 4, `process::exit(3)` and the `storeStuck` (StoreStuck) rule in this appendix are replaced by appendices 4–6 of `storage-rollback-and-acl.md`. All exits end with `TerminateProcess` in `exit.rs`, and there is no automatic exit or exit code 4. The 1.5 s limit from confirmation to exit is unchanged.

Takes precedence over the main text and the earlier appendices. However, the forced-shutdown conditions of A14 are still kept as they are.

**Transport API (implemented together with A12 and A13)**
- The public API must not allow building or sending raw frames. `connect`, raw read/write, and `encode_first_frame` are not exposed outside the crate. LockNow is handled in one call, `lock_now(target, total)`, from connection to response, and `stopGracefully` is also made as a separate one-shot API. Both operations set the **total time limit, including connection,** only once. Remove `lock_now_connect_failed`, which would let a caller produce `NotSent`.
- An ordinary session may send the next request only after receiving the response to the current one. If it is cancelled or times out while waiting for a response, close the connection. The library checks `id`, `instanceId` and `seq`. Cancelling while waiting for the first byte does not extend the total time limit, and the same rule applies to the server's idle limit.
- Test a normal response just before the time limit, a panic before the first byte, and an OS random-number failure (`NotSent`). For the compile-failure tests, include a compiling control case for each import and path. Note the limit that stable-version rustdoc does not check error codes.

**Meaning of results**
- Whether an operation ran is decided only by **receiving both the request sent and its response**. If the ID or instance differs, the response is late, or it is unknown which request the response belongs to, do not decide. "Not run" applies **only to this transmission**. If the result of an earlier transmission of the same operation is unknown, the whole operation remains "not confirmed". If an operation of another instance was looked up, treat it as `operationLost`, and do not say that it did not run.
- The check order on the S4 side is: instance → operation ID and **command kind and arguments** → rate limit → acceptance → state. For an ID already accepted, return the existing operation; if the same ID is sent with a different command or arguments, it is `idConflict`. Do not put a rejected request in the operation table. Even if an operation ID has disappeared from the table, do not assume it did not run.
- Emergency lock, revoke, shutdown and forced shutdown do not get the rate limit or the general operation limit. `emergencyLock` after Hello checks `instanceId`, but the first-frame LockNow does not check it (A11). During shutdown, `snapshot` and `operationGet` still respond. A revoke request that arrives when already unlocked is `notLocked`. `notLocked` also does not mean that an earlier unlock request did not run.
- `FailureCode` is split into a type per command. An approval that has already started writing is reported with its actual withdrawal result. `StartError::TooManyStarts` is sent as `notStarted` only when it is certain that nothing was started.
- Add `closedUnsaved` and `storeStuck` to `Lifecycle`. Duplicate device IDs are treated as **corruption, and the start is refused,** when the store and registry are loaded. The existing duplicate handling rule on the device page is used only as an extra safeguard. For each device, show whether a hidden duplicate count and active or unsaved records exist, and if a real active connection exists, do not show "no connection". Do not conclude that a revoke applies to all records of that ID.

**Forced shutdown**
- Request: `shutdownForce{unsavedRevision}`. Success is `shutdownForced{unsavedRevision, abandoned:{locks,revocations,count,pending,notSaved,unknown}, runningOperations}`. `abandoned` is the value at the moment of confirmation, and does not mean that the items were saved or will certainly disappear.
- Errors are `notShuttingDown`, `unsavedChanged`, `nothingUnsaved`, `shutdownFinished`, the existing `instanceChanged` and `idConflict`, and so on. Do not include the current revision in an error. `shutdownFinished` means "not confirmed".
- The only allowed states are `draining`, `blockedUnsaved`, and `closing` with unsaved items. **The daemon's `force()` must also atomically reject, in every state, when there are no unsaved items.** Do not substitute a check that the server makes in advance.
- The unsaved information in the snapshot includes counts by kind and state, up to 50 items such as device IDs to revoke, plus `itemsOmitted` and `runningOperations`, and is read in the same critical section as `revision`. When displayed, do not change "unknown" into "not saved". The revision must change **every time the state of an unsaved item changes**. Also reflect the number of running operations, which is the basis of the warning, in the revision, so that confirmation is requested again when that number changes.
- Even if a write is in progress, the process can be forcibly shut down after a warning and confirmation. The result of an in-progress write is unknown, and the warning says it could finish just before shutdown.
- For a success response, prepare the buffer **before confirming the forced shutdown**, and check in the critical section that it matches the confirmed values. If it cannot be encoded, do not confirm. After confirmation, do not accept new connections; send the response for up to 500 ms, then call `process::exit(3)`. The time from confirmation to the call is at most 1.5 s. Do not wait for store or runtime cleanup. Windows is not guaranteed to end the process within that time, so test it with a real process. Even after confirmation, blocks and revokes received before exit are applied in memory, but reported as not saved.
- A retransmission with the same ID, command and revision returns the response from the time of confirmation. After confirmation, a new ID with the same revision gets the same confirmed result, and a different revision gets `shutdownFinished`. This rule is for retransmission, and **the client does not retransmit automatically.**
- Daemon exit codes are 3 (forced shutdown), 4 (nothing to save, but the store could not be closed), and 5 (an unsaved change occurred after closing). The CLI's exit codes are set separately, and a forced shutdown does not return 0 even when confirmed.
- Tests: changes in blocks, revokes, save completion and operation count between display and confirmation; forced shutdown during a save; during approval withdrawal; lost response, dropped connection, and retransmission; all shutdown states; wrong instance and revision; a real process with a stalled save operation; an RDP session; a non-interactive CLI; state changes while the confirmation window is open.
- Old descriptions, such as the forced-shutdown table in §3, the open-decision wording in §10, and the "owner decision 2 is open" in source comments, are corrected during implementation to match this content.

### A16. Decisions after the review of A11 (2026-12-01, before implementation)
> **Superseded (2026-12-02):** the StoreStuck shutdown in this appendix and the explanation that "`late` blocks the StoreStuck shutdown" are replaced by appendices 4–6 of `storage-rollback-and-acl.md`. There is no automatic StoreStuck shutdown. A block or revoke that arrives after the store is closed is applied only in memory and answered with `Closed`, and the shutdown result changes to `ClosedUnsaved` (exit code 5). The console does not exit with a final state that is not finished; it keeps waiting (A29 1.1). There is also no `process::exit(3)`; all exits end with `TerminateProcess` in `exit.rs`. The rest is unchanged.
- **Do not let repeated requests with no effect block a safe shutdown (F1).** A block or revoke request that arrives during shutdown, which does not change the security state and **for which there is also evidence that it was already saved to disk**, is not treated as `late`. If there is something new to save, the state changes, or the evidence is uncertain, it is treated as `late` as now, and blocks the StoreStuck shutdown. When an emergency block is requested again, also check whether the epoch or the save operation changed; if it did, do not treat it as a request with no effect. Keep the behaviour of applying blocks and revokes immediately and reporting the result exactly. Put the reason a StoreStuck shutdown is blocked into the status information.
- **Do not include the current revision in a forced-shutdown error (F2).** Remove the value from `ForceError::Changed`. The client shows the user the new state and items and asks for confirmation again. Even when rejected, do not retry automatically (F4).
- **If there are no unsaved blocks or revokes but a write is stalled, keep refusing shutdown (F3).** The rule "give up only the audit record" is not made now, because it cannot be safely proven that registration, approval withdrawal, `AnchorBehind` and so on are not mixed in. The screen shows the kind and count of running operations, the longest wait time, and the reason shutdown cannot happen. Explain that if the process is ended with Task Manager, the result cannot be known. Do not shut down automatically.
- **Scope of tests (F5):** run the exit-code tests in a helper process with `test-hooks` enabled. Since faults cannot be injected into the executable to be shipped, do not describe these tests as proving the shipped file's behaviour. For the shipped file, separately confirm normal exit and that `test-hooks` is not included. Keep at least one test per important race condition that controls the order of execution (F6).
- Use drive D for test folders (F8), and in step 3 make a test helper shared by the store and the daemon. Make sure C is not used when no path is specified.
- S4 does not take the approval time from the client; it is decided by the server clock. Whether a request is accepted is decided only by `Saves`. Include `late` and the reason shutdown is blocked in the status information.

**Connecting the rollback record means the proof that "the write is finished" must be redone from the start.** This is because a registry write and flush are added to `ready()` and to the commit. `Ok` must mean that the DB, anchor and rollback record are all up to date. If the record write failed or its result is unknown, it is not regarded as settled. If safety cannot be proven, do not allow a StoreStuck shutdown. `audit_log` can also be considered to run without writes only in the settled state. Run the forced-shutdown test at every boundary of the new writes, and review this part separately and independently.

### A17. Confirmed Windows connection structure (2026-12-01, after the A12, A13 and A15 transport work was implemented, before independent review)
This takes precedence over the main text and the earlier descriptions in A6, A7, A10 and A12.
- **The server pipe does not use Tokio/mio.** mio 1.2.5 holds the pipe mutex while disconnecting. Completion handling in mio also needs the same mutex, so a stalled disconnect **can block all runtime I/O, including LockNow.** This was confirmed by reading the source; it was not reproduced in practice. The server writes only to overlapped handles not attached to a completion port, and **does not read ahead even after the peer check.** Only the client uses the Tokio pipe. The "pass to Tokio after the check" in A6 is discarded.
- **Dedicated threads:** the I/O thread starts I/O and waits for completion. One separate cleanup thread handles cancel, wait, disconnect, wait again, close, and retry, in order. When cleaning up a connection or listener, or polling `accept`, Tokio threads do not wait for this work. However, the Windows calls for the peer check and the work that closes the client handle may still run on a Tokio thread and have no time limit.
- **16 instances, at most 5 ordinary sessions.** The remaining 11 are used to read the first frame, but they are not reserved only for LockNow. If the cleanup thread stalls, the number of usable instances drops by one for each connection that closes.
- **Retry:** a failure that is certain not to have started is retried with intervals increasing from 50 ms up to a maximum of 5 s. An instance that may be running is not reused. If the I/O thread dies, it is not recovered, and connections already verified also fail. Even if the cleanup thread ends with a panic, it is not restarted.
- **Status:** over 500 ms is shown as slow, over 5 s as stalled. This can also appear when the PC briefly freezes, and it can return to normal. S4 checks `health()` about every second in a separate task. If `is_healthy()` is false, it warns that there is a problem; if `can_take_lock_now()` is also false, it separately warns that an emergency block may not be received. Because this check cannot tell whether S4's accept loop has stopped, the accept loop is checked separately too. Do not automatically block or unblock based on the results of these checks.
- **Client:** only `lock_now(target, total)`, `stop_gracefully(target, instance, total)`, and a typed `Session` are public. `LOCK_NOW_TOTAL` is 5 s including connection, and every operation is at most 60 s. **An error, cancellation, or time-out after writing has started is "not confirmed".** An ordinary request saves its ID before sending. Connections are opened on a separate thread, and up to 8 LockNow, 2 stop, and 4 session connections can be open at the same time. A program of the same user can open the pipe without using this API, so hiding the raw API is not a security boundary.
- **Time limits:** the first frame is 2 s from `accept`. An ordinary session waits up to 30 s after Hello or the last response, and must finish within 2 s after receiving the first byte of a frame. A response must be written within 500 ms, and an audit response within 3 s. Cancelling a read and calling it again does not restart the limit. The server may process data that arrived within the time limit a little late, but the client rejects it after the limit time has passed. Server writes do not finish until the pipe has received every byte, so to send a response larger than 64 KiB the client must keep reading.
- **S4:** `bind` is a synchronous function, so call it before accepting requests or on a blocking thread. The waiting time has an upper limit, but the Windows call does not. Hand `PendingConn` to a separate task right after `accept`, and LockNow replies **after** applying it. For each request, check `instanceId`, decide `seq` atomically, and limit the number of ordinary sessions. Even after the listener is cleaned up, the name and folder may remain for a short time.
- **Tests:** with `AGETTALK_REQUIRE_ALL=1`, if any test is skipped, the run fails. `AGETTALK_REQUIRE_LOCAL=1` exempts only the one `NU` test that needs a remote PC, and marks it `WAIVED (not passed)`. AppContainer tests run only when `AGETTALK_TEST_APP_CONTAINER=1`. Running them creates a temporary profile on C, so **do not run them without the owner's consent.** Skipped or exempted tests are not counted as passed.
- **Remaining risks:** if Windows as a whole, or a kernel lock shared by several instances, stalls, an emergency block may also be blocked. If the cleanup thread dies, it may be unable to respond to a connected client or to reclaim an instance. Even when these problems are detected, not all of them can be recovered. Tests with another account, another PC, RDP, OpenSSH, programs with administrator rights, Application Verifier, and page heap remain under the conditions of A12.

### A18. Decisions after the review of the new Windows connection structure (2026-12-01, implemented after the A15 and A16 message work is finished)
The review found no memory errors and no bypass of the peer or owner check. The tests were not run during the review. The existing "stalled cleanup" test stalls in the test code **before the actual Windows call.** So it is not evidence that a stalled kernel call does not block other connections.

**Fix before S4**
- **Do not run the peer check on a Tokio thread.** Run it on the dedicated worker thread for each connection slot, and the requesting side waits only up to the time limit. From the moment the last byte of the first frame is read until the check finishes, do not start any other read or write on that connection. The impersonation must be reverted on the thread that started it; if it cannot be reverted, abort the process. Do not treat a check as passed just because time has run out. Discard a result that finishes late, and do not reuse an instance whose state after the check is unknown.
- **Split cleanup work per connection slot.** Do not let one cleanup thread handle every slot; then if one disconnect stalls, **only that slot** becomes unusable. In each slot, peer check and cleanup are handled in order, and each instance always has exactly one owner. Check memory use, start failures, shutdown and panics of the 16 worker threads. A slot whose worker thread has died or stalled is not reused. Even with this split, if a lock shared by the kernel stalls, the whole system may still be blocked.
- **Split the status more finely.** `can_take_lock_now()` only means that the I/O thread responds and there is a waiting slot; it is **not a guarantee that LockNow will certainly be processed.** Change its name and description to match. Report separately a slow or stalled worker thread, an insufficient number of connection slots, and slots that cannot be reused. S4 also checks the accept loop, and if performance drops it warns and guides the user to a normal restart. It does not restart automatically.
- **Permanently lost slots:** keep the rule that slots whose start is uncertain, or that hit a panic, are not reused. Show the reduced number of slots and guide the user to a normal restart. Do not force them back for memory safety.
- **Tests:** a race test that calls the real `IoThread::start` and the claim state transitions; the `LOST` and shutting-down branches; the case where the peer check stalls; the case where cleanup stalls in each slot; LockNow with 16 real connections. Do not use a result deliberately stalled in test code as evidence that a real kernel call stalls. A skipped test must not use a test runner that hides it.
- **Test folders:** tests do not use C as the default, and fail if no safe test location exists. The `locked_versions` test also checks the source and checksum of dependencies. However, that is not evidence that `--locked` was used in the actual build, so check the build command separately.

**S4 rule:** Use a separate task for each connection and confirm the accept loop's behavior. Even when `AcceptError` occurs, keep the listener until shutdown finishes so the name is not released. Reduce the general session count after connection handling is finished, and check separately with `health()` the slots that cannot be used because of cleanup. Test whether a stuck cleanup blocks the general session limit or LockNow handling. If `TooManyAttempts` appears on the client, it means this attempt was not sent, but the overall emergency block state is shown as **"unverified" (확인되지 않음)**. Do not show it as **"not blocked" (차단되지 않음)**.

**Product owner decision:** Even if the state where the emergency block cannot be received over IPC continues, **only warn and do not block automatically** (approved 2026-12-02, A21).

**Before G4:** Along with the environment tests for A12·A17, check Application Verifier or page heap and actual kernel lock contention. Do not run tools that change system settings, or AppContainer tests that create files on C:, before the owner approves. Pipe behavior measured only on Windows 11 26200 must be re-tested on the Windows version to be released.

### A19. Implementation results of messages A14~A16 and S4 conditions (2026-12-02, before independent review)
- Implemented the forced shutdown command, the execution-status judgment that checks the request and response together, per-command failure results, detailed information for unsaved items, and hidden duplicate device display. The JSON of the fixed first frame was not changed. Since this is before release, messages after Hello keep protocol 1. Changing it after release requires a new version.
- **Execution status:** "not executed" applies only when the IDs and instance of the sent request and the received response all match, **and the error is certainly one that means the command was not executed**, and it applies only to this transmission. If the same operation was sent several times, group them with `Action`. If the result of a previous transmission is unknown, keep "unverified" even if a later response is received. Do not treat `instanceChanged` as "not executed".
- **S4 precondition (blocking condition):** Confirm the meaning of `ExitBlocker::SavingStopped` and `StartError::SavingStopped`, which are newly added in the daemon. Add `ExitBlocker::SavingStopped` to IPC, and decide what result `StartError::SavingStopped` will report. **Do not drop it or send it with a different reason.** Do not mark an exit-blocking reason that is unknown as "none".
- **Daemon API that confirms forced shutdown:** With the current `force_shutdown` alone, S4 cannot compare the prepared response with the confirmed state. Prepare the response first. Then, **inside a single daemon critical section**, re-check the stage, revision, counts by kind and state, running operations, and unsaved status, and confirm only if they all match, and save `ForceRecord` at the same time. Build an API that does this. The revision must change every time an individual item or state changes. If any value differs, do not confirm. After confirming, do not return an error. Distinguish and test requests from other connections that arrive nearly simultaneously with a retransmission. Do not send a response while holding the mutex.
- **Distinguish the point at which an error occurred.** The daemon's approval errors `EmergencyLocked` and `Pairing(_)` can occur both before and after writing, so until they are distinguished, do not send them as `approvalStopped`. The `Superseded` release, pairing start failure, `TooManyStarts`, and requests for an already-released state must also be split into before and after acceptance, and by whether they were executed. Judge `notLocked` in the same critical section as acceptance. Do not lose `RollbackProtectionBehind` in the withdrawal result. If it cannot be proven, report it as `internal` or as "unverified".
- S4 compares the operation ID and the **entire command**. A `StoredRequest` containing the approval code must not be recorded or written to logs; keep it only until the entry is removed from the operation table. Limit the size and retention time of the operation table, and record this memory exposure in THREAT_MODEL.
- S4 uses only `UnsavedInput` instead of the previous input that received only a count of unsaved items. Test `tests/alloc.rs` with 50 items, and remove the previous input. The `lockNumber` for the screen is not yet in the message, so add it per A11 before S4.
- GUI and CLI check, each time they receive a new state, whether the forced-shutdown warning is still valid, and keep one `Action` per operation. If it is rejected or the result is unknown, do not resend automatically. These types are meant to prevent mistakes; they are **not a security boundary against malicious code of the same user**.
- **Intermittent failure:** In the first full test run, `ending_an_operation_while_it_is_being_taken_never_loses_its_instance` failed once with `QueueFull`. Afterward it passed in six standalone runs by a subagent and in the full test, and in 40 standalone runs and a full run by the main agent. **The cause has not been confirmed.** Check whether a request that gave up starting remains in the queue, and whether it also affects the actual connection slots. Do not treat it as resolved merely because it passed on re-run.
- When running a revert-and-check test, the actual source and the copy must use **different target folders**. This time the same folder was used, so an intentionally broken build was used for the test on the actual source, and that result was not used. The main agent's re-run did not use this folder.

### A20. Decisions after review of messages A14~A16 (2026-12-02, before implementation)
No tests were run during the review. This takes precedence over A19, and all items below are handled **before S4**. Items concerning the daemon are re-checked against the code after the stage 3 work is finished.

**IPC package (after A18 work is finished)**
- **Do not forget previous transmissions (F1, most important).** For example, if a release request was executed but its response was lost, and the request is made again and `notLocked` is received, the current `send` may return "not executed". Only make public the method of **sending** a state-changing command, together with `Action`. The result must also include earlier transmissions of the same `Action`, and if the result of any one of them is unknown, the whole result is "unverified". Remove any method that takes only the result of this transmission and reports it as "not executed". Expose `send` only for read commands, and when adding a new command, require that it be explicitly classified as read or change. LockNow and stopGracefully must also be re-checked by the same standard so that earlier attempts are not forgotten.
- **Prevent contradictions in the blocked and unsaved state (F2).** `emergency.persistence` and the unsaved blocking items are created from the same value. If the received values do not agree with each other, show whether blocking is active but mark the save state as "unknown" (알 수 없음), and do not create the forced-shutdown confirmation. Do not presume "saved" when unsaved information was not received.
- **Compare all values needed to confirm forced shutdown (F3).** Pass the count of prepared responses, their states, and the running operations to `decide`. The daemon compares them with the actual state inside the critical section. Split the checks that can fail and the confirmation that does not fail into separate types, and handle confirmation and the `ForceRecord` save together. After confirmation, do not treat it as unconfirmed because of an error or panic.
- **Represent all new daemon states (F4).** Add `ExitBlocker::SavingStopped`, `StartError::SavingStopped`, the indication that saving is stopped even in normal times, and `lockNumber`. Decide the meaning of `SavingStopped` and its release condition after checking the stage 3 report. Do not guide the user to believe that retrying in this state will resolve it.
- **The server also sends only errors that fit the command (F5).** For each command, decide without wildcards which errors it may send and which `notStarted` reasons apply. Explicitly specify the errors common to all, such as `internal`, `replyUnavailable`, `idConflict`, and `instanceChanged`. Fix the test that sends `shuttingDown` for `snapshot`. This check cannot confirm whether S4 actually started the operation, so prove it separately with a daemon test.
- A contradictory `instanceChanged` that carries the same instance as the sent one is treated as "unverified", not as `OperationLost` (F6). Remove the previous `Unsaved`, which received only a count, and the generic `SnapshotInput`, and also change `tests/alloc.rs` (F8). Do not mark a forced shutdown that was already confirmed as not executed because of a later `NotSent` result (F9).
- Do not set a minimum display time for the warning (F7). Keep the second check of A14 and the atomic check of the daemon. For `observed`, which is not a check target, indicate when it was read and that it may change.
- Tests: the case where all change commands are re-sent after a response was lost, cancellation during a write and a panic in the first poll, mutually inconsistent states, wrong-type values, every combination of command and error, the case of simultaneous confirmation from different sessions, and the case of using the actual production API. Do not take expected results directly from the code; decide them separately from the design.

**daemon API (after stage 3 work is finished)**
- Split release, pairing start, and approval into **rejection before acceptance** and **result after acceptance**. Once pairing starts, a previous session may be closed or a save may run, so only rejections made before any of that happens are treated as "not started" (시작하지 않음). Distinguish before-and-after-write for the release `Superseded` and the approval `EmergencyLocked`·`Pairing(_)`, and judge a `notLocked` for an already-released state in the same critical section as acceptance.
- Approval starts only after comparing, all within the same mutex, the `sessionId`, `pairingId`, SAS, fingerprint, name, and platform that the user saw.
- Forced shutdown **checks and confirms, in a single critical section, the stage, revision, counts by kind and state, running operations, and actual unsaved status, and also saves `ForceRecord`.** The check can fail, but the confirmation must not fail. Do no I/O or await inside this critical section, and prevent the state from becoming inconsistent through a panic. Do not treat a poisoned mutex as normal without any check. Test that when the discard of one device is saved and the **discard of another device in the same state is added**, the revision changes.

**S4 and screen**
- S4 converts every daemon result without wildcards. For each result sent as "not executed" (실행되지 않음), test that the daemon state did not change. The processing order when forced-shutdown requests overlap follows A15·A19.
- Limit `StoredRequest` to a maximum of 256 entries, and keep approval codes only for the resend time needed after the operation ends. Do not leave them in logs or debug output. Crash dumps may include codes in memory. First check whether they can be excluded without changing system settings, and if they cannot be prevented, document this as a limitation.
- The GUI and CLI keep one `Action` per user operation even when a session or the daemon restarts. If the app restarts and there is no earlier record, start from "unverified" (확인되지 않음). Re-check the validity of the existing warning in **every session** that receives the new state. Do not automatically retry forced shutdown.

### A21. Product owner decision: if a problem occurs in the emergency block path, only warn (2026-12-02, approved by the user)
Confirm the decision left open in A18. Even if the state continues where an emergency block cannot be received over IPC, or where it cannot be confirmed whether it can be received, **do not automatically block or release.** Also do not discard a device or stop or restart the Bridge. An emergency block that the user requests directly is applied immediately, as now.
- The daemon checks the I/O thread, the per-connection-slot worker threads, the remaining slots, and the accept loop, and if a problem occurs, records it in the log. Prevent the same warning from filling the log, and do not put secret values in the log. Also record when the state changes or returns to normal.
- While the GUI is open, if a problem is confirmed, show a warning that is also visible on other screens. If the app cannot communicate with the Bridge, show "unverified", not "normal" ("정상"). The CLI's `status` and `lock` also report the problems confirmed. State queries use the same pipe, so if the pipe stops, the state reported by the daemon cannot be received. **The absence of a warning on screen does not mean that things are normal.**
- The GUI and CLI distinguish confirmed problems from unknown states. If an emergency block request fails, show **"not confirmed whether blocked" (차단되었는지 확인하지 못함)**, not **"not blocked" (차단되지 않음)**. Tell the user that existing connections may remain, and guide them to **disconnect the PC's network connection**. Explain that even if the network is disconnected, a running CLI continues to operate, and the emergency block is not saved.
- If the Bridge responds, guide the user to restart it after a normal shutdown, but first have them check for unsaved blocks and discards. Warn that if it is ended from Task Manager, unsaved changes may be lost.
- If the GUI is closed, or the MVP has no tray notification, the user may not see the warning in time. Do not send notifications to an external server. Record this as a remaining risk in THREAT_MODEL, and review the warning method again before G4. **This decision does not approve G4 or external access.**
- Test: thread, connection slot, and accept loop problems and their recovery; and, in a state where IPC cannot be used, and in a state where it stops briefly and then recovers, confirm that the block state does not change automatically and that the warning is correct. Also confirm that a pipe problem does not block other blocks, discards, or connection terminations in the daemon.

### A22. A18 implementation results (2026-12-02, before independent review)
These take precedence over any part of A17·A18·A19 that differs from this content. Test results and measurements not separately described were reported by the subagent.
- **Cause of `QueueFull`:** All connection slots shared a 32-slot start queue, and even when the caller gave up starting, the slot stayed occupied until the I/O thread processed it. If the I/O thread stopped, the queue could fill with abandoned requests alone, so **LockNow from other normal connections could also fail.** It was reproduced using a real listener, and at that time only the start wait time was reduced from 2 seconds to 20 ms. How long it takes with the actual 2-second setting was not measured. There is no evidence that the I/O thread actually stopped when the original failure occurred.
- **Fix:** Give each connection slot one start slot for connect/read and one for write. When a request is abandoned, remove **only that request** from the start slot. Whether memory may be released is still judged only by the claim state. Do not use methods that enlarge the shared queue or retry `QueueFull` unconditionally.
- **Threads:** Each connection slot has one worker thread, 16 in total, plus one shared I/O thread. Each worker thread processes, in order, only the peer check, cleanup, retry, and close for its own instance. A stuck worker thread is not replaced with a new one. The private memory of 17 threads was about 0.9 MB in a debug build (excluding kernel stacks). The I/O thread waits for up to 33 handles.
- **Peer check:** After the first frame is read exactly, the whole instance is handed to the worker thread without await. While the check runs, no other operation of that instance is started. The time limit is 2 seconds from `accept`. A result that is stale, or a check the requesting side gave up on, is not used, and cleanup is done only after the check finishes. If the check does not finish, it is not written again. **Even if the first frame arrived within the time limit, if the time limit has passed when the check result is processed, reject it.**
- **State:** Use `cannot_serve_new_clients()` instead of `can_take_lock_now()`. `true` is a warning, and `false` is **not evidence of normal operation**. Separately display the I/O thread, each worker thread, the state per slot, the number of slots permanently lost, and the recovery method (`NotNeeded`, `MayRecover`, `OnlyRestart`). Problems in the accept loop, clients not yet accepted, the code by which the server applies blocks, and kernel locks are unknown. Do not automatically block, release, or restart (A21).
- **S4:** Handle `CheckTimedOut` and `WorkerGone`, where the connection closes without a response, and show them on screen as "unverified". Even when some sessions have already passed the check, `AllInstancesBroken` can occur, so keep the listener until normal shutdown finishes. Check the accept loop separately, and if the recovery method is `OnlyRestart`, guide the user to a normal restart.
- **Shutdown:** If a worker thread stalls, the point at which all instances are closed is delayed. If it dies, the name and folder remain occupied until the process ends. If the worker thread of a slot that is already waiting dies, one client may connect to that slot, but since the server does not accept, that client receives no response. The side cleaning up the listener does not wait for this.
- **Remaining limits:** If Windows stops at the start of I/O itself, all connections through the shared I/O thread and LockNow are blocked. A kernel lock shared by several instances, or a program of the same user occupying all 16 connections, can also block LockNow. Only some of these problems can be detected, and not all can be recovered. The test hook stops before the Windows call, so the situation where the actual kernel call stalls was not reproduced. A stuck `CloseHandle` was also not tested.
- **Test folder:** `AGETTALK_ADMIN_TEST_ROOT` must point to a safe D folder created in advance, and it fails if not specified. It is currently set in `.work/env.sh`. `INSTALL.md` will be fixed after stage 3 work is finished.

### A23. Decisions after A18 review (2026-12-02, implemented after A20 work is finished)
The review did not find problems of wrongly using memory or of checking another client's permissions, nor problems where a stuck worker thread blocks work in another slot or Tokio. The reviewer did not run tests, and checked only part of `windows_tests.rs` and the API documents.

**Fix before S4**
- **Test late-started operations on a real pipe (F2).** Make listening actually start after the start wait time has passed, go through the worker thread's `Work::Late` cleanup, and then confirm that no client remains connected without a response. Do not assume that `DisconnectNamedPipe` cancels a pending `ConnectNamedPipe`. If cleanup cannot be done safely, keep the name and instance but do not reuse them, and guide the user to a normal restart.
- **Reduce losses when the I/O thread briefly stalls (F1).** First review whether the memory and instance of a late-started operation can be safely reclaimed. After confirming whether it started and cancelling that operation, the memory may be released and the instance reused **only after confirming with an event that it has really finished**. Ownership must be transferred only once, and it must remain safe even if the I/O thread or a worker thread stalls or dies. If this cannot be proven, do not reuse that slot as now, and guide the user to restart. If the response has already arrived at start time, do not lose the slot unnecessarily.
- **Test the race of abandoned requests with actual code (F3).** Test all of: the order of abandoning a previous request and putting a new request into the same slot, the actual `withdraw`, the drop of `DirectOp`, and the I/O thread. The existing 20,000-run test can pass even without `withdraw`, so do not use it as evidence for this behavior. Also confirm that the slot is freed immediately after abandonment.
- Increase the worker thread stack to 1 MiB. Measure the actual reserved size and the memory used, and test that a panic or backtrace does not abort the process. Do not guarantee that it will not abort due to insufficient stack. Also review the stuck `CloseHandle`, time-dependent tests, and `subst` where D points to a folder on C. For the error that the name is already in use, also tell the user that the previous Bridge may not have exited yet.
- A state warning in S4 is not confirmed from a single slow response; confirm it at least twice in a row. Confirmed problems, such as a dead thread or a slot permanently lost, are warned about immediately. Do not hide a confirmed warning until normal operation returns, and do not mark the state as normal just because there is no warning.

**Limit kept:** Even if the first frame arrives on time, if the check exceeds the 2-second limit, reject it and show it as "unverified" (확인되지 않음). The shared risk of there being a single I/O thread is kept until S4. The shared kernel-internal locks and actually stalled kernel calls will be reviewed separately before G4, and system diagnostic tools will be used only with approval. The "up to 33" I/O wait handles in A22 is the value used in the current design. The limit the code allows is 64 in total: 63 operation events and 1 wake-up event.

### A24. A20 implementation results and items to align before S4 (2026-12-02, before independent review)
The content below is the implementation agent's report and is before independent review. For implementation details, the code and the document comments in the code are the reference.

**Changes from A20**
- **Separate reads and changes.** Changes are sent only as `Action`, which represents one owner action. If the result of any earlier transmission is unknown, do not mark the whole as "not executed" (실행되지 않음), even if later attempts are rejected or cannot be sent. `auditList` can restore storage and is therefore treated as a change. `pairingQr` is a read. If in S4 the QR lookup creates, extends, or consumes anything, change it to a change.
- LockNow and normal shutdown do not leave a history. Emergency blocking is not delayed or rejected because of earlier requests.
- For each command, only the responses and operation results allowed for it can be sent. An invalid response is rejected with `WrongReply` and is not replaced with another response. `ShuttingDown` cannot be sent for `snapshot`. The main agent changed two tests that used that response to `Internal`. Those two tests do not check the meaning of this error.
- Whether a storage error is permanent (`storeError`) is sent separately from the disk result. Error text cannot be sent. `savingStopped: false` does not mean that saving is possible.
- Forced shutdown is confirmed with `ForceGate`·`ForcePermit`. If the mutex is poisoned, it is not confirmed. This is not yet implemented in the actual daemon.
- The limit for stored requests is 256. **S4 must keep to this limit and erase approval codes.** If the same approval request arrives after the code has been erased, answer with `idConflict`, and do not treat it as "not executed". A 6-digit code can be guessed even from a hash, so do not store a hash. The risk that codes may remain in crash dumps must be added to THREAT_MODEL.

**After the Appendix 4 (storage design) work is finished, compare again with the final daemon code and align before S4.** At the time of the report the daemon was being modified, so the names and behaviors below may change.
- The report says `LateChange` was removed and `StoreClosing` was created. Do not drop an unknown blocker or change it to another reason.
- Remove any path that can newly send `storeStuck` and exit code 4. Do not reuse number 4 with another meaning.
- A value is needed to represent `ClosedProtectionBehind`. **Do not send it by changing it to `closed`.** That would mean the wrong thing: "restore protection saved" (복원 보호까지 저장됨).
- Decide the meaning of `ClosedUnsaved`, where there are no unsaved items but the result is uncertain.
- Decide whether to send `protection_behind` and `uncertain`, or to include them in the forced-shutdown warning, revision, and final confirmation. Values shown to the owner must always be compared again at final confirmation. These values alone must not allow forced shutdown.
- S4 uses only the daemon's shutdown function. The `process::exit(3)` in A15 is changed to match the final result of Appendix 4.
- Pairing start waits for the mutex, so the current result comes **after** the operation is accepted. If no check was added separately before acceptance, do not send `notStarted{savingStopped}`.

Do not start S4 until these items, the fixes from the A20 review, and the daemon API are finished. The pipe fix of A23 starts after the confirmation tests of the A20 code are finished.

### A25. Decisions after A20 review (2026-12-02, before implementation)
The review did not find a path by which an operation that may have executed becomes `NotSent` or `NotRun`. The reviewer did not run tests, and did not read all of `proto.rs` and most of the tests to the end. Do not start the daemon API or S4 until the fixes and tests below are finished.

**Fix before the daemon API work**
- **After forced shutdown is confirmed, make it impossible to answer "do not force shutdown" ("강제 종료하지 않음").** If commit succeeds, the session may only send the confirmation response or `replay_forced`. If `CommittedForce` is dropped without sending a response, close the connection, and the client shows "unverified". Test the cases of dropping it and of attempting to send a later rejection response.
- **Do not treat `notStarted{savingStopped}` for pairing start as "not executed".** The current daemon can know this error only after receiving the request. Until it is checked before the request is received and the result is proven by test, handle this reason as `Unclear` or remove it. After the request is received, use the `nothingCanBeSaved` result.
- **If restore protection is behind, do not treat it as "closed, nothing to save, exit code 0" ("닫힘, 저장할 것 없음, 종료 코드 0").** On the client side, first handle it as `Unclear`. The final wire value is decided together with the daemon result of Appendix 4.
- In forced-shutdown confirmation, **do not release the previous phase inside the mutex.** Reflect in the documentation and test model the method of replacing it with `mem::replace`, releasing the guard, and then dropping the previous value. After confirmation, a failure or panic must not leave a half-confirmed state behind. This rule is also reviewed in the actual daemon.
- **Make all sessions use the same warning record (`StateLog`).** Require this record to be passed whenever a session is opened or forced shutdown is confirmed, so that omitting it causes a compile error. For tests that could use an old warning even after the state changed in another session, correct the expected results.

**Before S4**
- Align the daemon differences described in A24. Depending on the final daemon, change `storeStuck`, exit code 4, `LateChange`, `protectionBehind`, and `uncertain`, and also change the exit code fixed in `ShutdownMeaning`.
- Make sure forced shutdown is not rejected continuously even when the order of unsaved discard items differs. Either keep the sort rule with the actual data type, or compare regardless of order without allocating inside the mutex. Add a test with three or more discard items in mixed order.
- **Decide `seq` in the same critical section in which the state is read.** Add a test in which several sessions read the state at the same time.
- If the first frame was interpreted correctly, do not answer with `invalidFrame`. Make sure the server checks the instance ID of the current daemon run, so that it does not wrongly answer that it received a request from another run.
- If the mutex is poisoned, do not confirm a new forced shutdown. Only the already confirmed `ForceRecord` may be sent again, and document this method.
- **Enforce in code the retention time for the stored request table and approval codes.** Define the 256-entry limit and the replay window as constants and types, and make it hard to copy approval codes that have not been erased. Add to THREAT_MODEL the risk that approval codes may remain in crash dumps.
- Reduce the allowed range in the memory allocation test for secret responses so that small copies are not missed. Also test request ID reuse, and the case where `CommittedForce` is dropped without being sent.

**Before CLI and GUI**
- If the status response cannot be read, show "unknown whether blocked" (차단 여부 알 수 없음), and **keep the "emergency block button" (긴급 차단 버튼) always available**. In this case, do not show that the lock has been released. Keep strict decoding, and do not add an exceptional interpretation that reads only the block information. This decision follows the existing principle (do not show "unverified" (확인되지 않음) as "not locked" (잠기지 않음)), so separate owner approval is not requested.
- Use one `Action` for each owner operation. Even after a restart, earlier attempts remain as unconfirmed. Display the restore-protection state, the shutdown stage, and the observed information separately.

The daemon-side forced shutdown confirmation (`ForceGate`), poison, and panic handling will be reviewed again by senior-coder or architect after the Appendix 4 results are reflected.

### A26. A23 implementation and decisions after review (2026-12-02, partly before implementation)
**Implementation results (implementation agent report; the main agent re-ran the tests):** Even if a start operation is late, it is not confirmed as `LOST`; it is changed to `LATE`. When the I/O thread sends the response, `OpState` ownership returns to the original requester. The claim state does not decide whether memory is released; it only decides whether to start an operation and whether to notify the worker thread of the late response (`Workers::late`). The worker thread keeps that instance in `Phase::Unanswered`. When a response arrives, cancel the corresponding OVERLAPPED, and check with the event and `GetOverlappedResult` whether the operation has finished. Only after finishing is confirmed does it disconnect the connection and listen again. For an instance for which no response arrives or whose cancellation is not confirmed, memory is not released and the instance is not reused. If the I/O thread stalls, shutdown and failed-`bind` handling also do not release the name, folder, or any instance. An instance waiting for a response is counted as `stuck` and is not included among usable instances. The thread stack is 1 MiB. If the test folder is a subst, a network drive, or a mount folder, or is on the same volume as C, it is rejected. However, drives inside a VHD stored on C cannot be distinguished. **This appendix takes precedence over the descriptions in A17, A18, and A22 of `LOST`, "not reused", and "the claim state alone decides memory release".**

**Review result:** No path was found that misuses memory or that creates two owners. So the method of reusing the instance of an operation that finished late is kept. The reviewer did not run tests. The rollback test that deliberately inserts code with undefined behavior was not run; the code was read and checked instead. Part of `windows.rs` and some test files were not read to the end.

**Fix before S4**
- **If a late response arrives during `clean`, the instance is lost.** For example, when both read and write operations are late, if the first response arrives while waiting for the second operation, `is_unanswered()` takes that response. The operation is left uncancelled with its memory not released, and the instance is not reused. This is not a safety problem, but the reclamation this fix was meant to obtain does not happen. Change the check function so that it only checks the state without taking the response, or so that cleanup is done only after confirming that all operations have finished. Add a test in which both reads and writes are late.
- If `bind` fails because the I/O thread does not respond, do not report it as "could not create the instance" ("인스턴스를 만들지 못했다"); report a separate error. Include in the error that this process may still be using the name. S4 must not retry `bind` repeatedly even when this error occurs.
- Write messages from the test watcher thread directly to stderr, and record the test name along with them. In the race test, confirm that both `Answered` and `Late` actually occurred. Fix outdated comments and duplicate headers.
- If the I/O thread stays `stuck`, S4 shows **only a warning** recommending a normal restart ("정상 재시작을 권장한다"). It does not restart or block automatically (A21). Restarting may lose unsaved changes, so guide the user to check the save state first.

**Before G4:** Run the late-completing operation and instance reclamation tests with Application Verifier or page heap. Using this tool requires owner approval. For each Windows version to be released, re-measure the timing at which `DisconnectNamedPipe` and the connect event are set, and the behavior of `CancelIoEx`. Also test an actually stalled kernel call. This PC saves crash dumps to `%LOCALAPPDATA%\CrashDumps` on C. The dump settings have not been changed, and changing them requires owner approval. For that reason, tests that could abnormally terminate the process are not run.

### A27. Decisions after A25 review (2026-12-02, before implementation)
The review did not find a path by which a confirmed forced shutdown becomes "not confirmed" ("확정되지 않음"), or by which a request that lost its response becomes "not locked". The reviewer did not run tests, and did not read to the end about one third of `proto.rs`, about one quarter of `client.rs`, and most of the tests. Do not start the daemon API work until the items below are fixed and reviewed again.

**Fix before daemon API work (main agent decision)**
- **Do not evict requests within the replay window from the table.** Do not evict entries that have not been finished for at least `REPLAY_WINDOW`. If all entries meet this condition, reject the new request with `tooManyOperations`. Keeping the entries so that, even when the same request arrives again and is processed as a new request, it does not run twice is safer than rejecting one new request. Change the expected results of existing tests.
- **Emergency block and discard are not rejected because of this table's limit.** Do not track them with a separate limited structure or put them in the table. The two commands cannot receive `tooManyOperations`. Add a test in which emergency block and discard still work even when the table is full. Include in the documentation and tests that `ended()` must always be called even when an operation ends by error, cancellation, or panic.
- **If `savingStopped` is not `NotReported`, do not treat `Closed` as a clean shutdown; handle it as `Unclear`.** Test `true`, `null`, and unknown values each. How exit code 7 is shown on the wire is decided in A24.
- **Do not create exit code 4.** Handle `StoreStuck` as `None`, and do not reuse 4. Align 6 and 7 with the daemon in A24.
- **Do not use the old first-frame response `reply()` in production code.** Change it to `#[cfg(test)] pub(crate)` so that production code uses only `reply_as`.

**Before S4**
- Even if the same session has already confirmed forced shutdown, first check the run ID so that a request from a different daemon run can be answered with `instanceChanged`.
- Make sure no panic occurs inside the mutex even when an unfamiliar `OperationKind` arrives.
- `REPLAY_WINDOW` must be at least the client's maximum time, and this is confirmed by test. S4 needs a timer that erases approval codes whose time has passed, even without calling the table. Decide the maximum time for which approval codes of unfinished operations may be kept.
- Confirm with a control test: the `realloc` check of the memory allocation test, compared against the case of freeing a block that already existed.
- Testing only the model is not enough for the timing of releasing the previous phase and for poison handling. Test them on the actual daemon gate.
- Make even read-only sessions use the shared `StateLog`. Add `&StateLog` to `Session::open`, and change the call sites in the Windows tests as well.
- Add a test in which forced shutdown is actually confirmed with three or more unsaved discard items in mixed order.
- Add the following to THREAT_MODEL T21. The WER-excluding API does not prevent other dump tools, the page file, or the hibernation file. If there is no timer, approval codes may remain for longer than 60 seconds. Approval codes of unfinished operations have no retention time limit.

The same request ID gives different `Same` and `Conflict` results, so information about approval codes may be revealed. Even so, codes of the same user's permission are outside the original scope, so this is not changed.

### A28. Admin protocol aligned with the final daemon (2026-12-02, before independent review)
This is the implementation agent's report and is before independent review. The baseline is the daemon code after the storage design Appendices 4–6 are finished (`ShutdownPhase`, `ShutdownView`, and `ExitBlocker` in `saves.rs`, `ending` in `main.rs`, and `exit.rs`). The protocol remains 1 as it is (unreleased), and the fixed first frame has not changed. **The explanations of exit code 4, `storeStuck`, `lateChange`, and `process::exit(3)` in A14·A15·A24·A27 are replaced by this appendix.**

**Wire values**
- `lifecycle`: `running`, `draining`, `blockedUnsaved`, `closing`, `closed`(0), `closedProtectionBehind`(6), `closedSavingFailed`(7), `closedUnsaved`(5), `forced`(3). `storeStuck` has been removed. If an old value arrives, it is received as an unknown value and becomes `Unclear`, with no exit code. This name and 4 are not reused.
- `exitBlockers`: `operationsRunning`, `unsaved`, `savingStopped`, `shutdownFailed`, `storeClosing`, `auditEntriesRunning`, `writesRunning`, `storeUnsettled`. `lateChange` has been removed. Unknown values are not dropped; they are kept as "another reason" (`None`).
- Added `uncertain`, `protectionBehind`, `missedRejections{missing, maybeMissing}`, `storeClosed`, and `shutdownFailed` to `unsaved` in every status response. All are required, and `null` is not accepted. Counts stop at 2^53-1. They are not included in the revision.
- Also added the `uncertain`, `protectionBehind`, `missedRejections`, and `shutdownFailed` values shown to the owner to `shutdownForce` and `shutdownForced`, because the revision does not cover these values.

**Meaning and exit code (`ShutdownMeaning::daemon_exit_code`)**: Decided in the same order as `ending` in the daemon. The order is 3 > 5 > 7 > 6 > 0.
- `Forced` 3. `ClosedUnsaved` 5: If any unsaved item, `uncertain`, or `shutdownFailed` is present, or if `closedUnsaved`, the code is 5. It is 5 even when the list is empty.
- `ClosedSavingFailed` 7: If `savingStopped` is `true`, or audit records are missing or may be missing, or `closedSavingFailed`, the code is 7. `AuditEntriesOnly` is the case where `savingStopped` is `NotReported` and only audit records are missing. Otherwise it is `RecordsMayBeMissing`.
- `ClosedProtectionBehind` 6. `ClosedClean` 0 applies only when it is closed and there are no unsaved items, no `uncertain`, no protection delay (including the lock's `savedRollbackProtectionBehind`), no missing audit records, and no `shutdownFailed`, and `savingStopped` is `NotReported`.
- Before shutdown is finished (`Running`, `InProgress`, `ShutdownFailed`) and for `Unclear`, there is no code. If `savingStopped` cannot be read so that one of 7, 6, or 0 cannot be chosen, the result is `Unclear`. The server does not send a closed lifecycle as cleaner than its status.
- The test copies the daemon's phase list and `ending` into the test code and compares 9 phases and 256 combinations (`tests/protocol.rs`). **When the daemon changes, update this copy too.** If a phase or lifecycle is added, it does not compile until a decision is made.

**Forced shutdown**: The warning screen must always show four values (`ForceWarningScreen::concerns`). When preparing a response, the server compares the request's values and state, and `ForceExpectation::check` compares them again with `ForceNow::concerns`. If any value changes, it is `unsavedChanged`. `StateLog` treats it as a new state even if only these values or `storeClosed` change. If `storeClosed`, no warning is created. These values and `savingStopped` alone neither allow nor block forced shutdown. During shutdown the number of audit records may increase, so the owner may need to check again.

**What S4 does**
- Inside the daemon's `force()`, compare the revision and the four values together under the same mutex. Currently `Saves::force` compares only the revision. Do not call `force()` separately after a prior comparison.
- Move `ending` into the library so that the console and IPC use the same decision. Read the final state after blocking new requests, and check it again just before ending.
- Have `force()` set the atomic shutdown flag that the shutdown thread reads without taking the mutex.
- Also supervise panics from `stop_connections` and `stop_pairing_now` after `begin_drain`, and mark them as `ShutdownFailed`.
- Handle console close, logoff, and Windows shutdown.
- Widen the shutdown path checks to Appendix 6.
- If the owner decision in storage design Appendix 6 (forced shutdown with code 5 when shutdown cannot finish without saving unsaved items) is approved, the `nothingUnsaved` rule and this protocol will be decided again.

### A29. Decisions after the combined review of Appendix 6, A26, A27, and A24 (2026-12-02)
The review did not find bugs that report an abnormal shutdown as normal, or that reject emergency blocks or discards. The reviewer did not run tests. The I/O thread part of `windows.rs` and most of the test files were not read to the end.

**Fix immediately (bridge-admin)**
- **Shutdown state consistency (4.1):** If the lifecycle is in the `closed*` family but `storeClosed` is false, or there is a blocker that prevents shutdown, handle it as `Unclear`. This is so that a value sent by a faulty server does not lead to showing "all saved" ("모두 저장됨").
- **Reject and cancel retries (3.1):** When `pairingReject` or `pairingCancel`, which did not receive a response, is sent again and `pairingChanged` or `staleSession` comes back, handle it as `Unclear`, because the earlier request may have been executed.
- **Five-minute stall warning text (2.1):** Before recommending a restart, write "disconnect the network first" ("먼저 네트워크를 끊으라").
- **Common reference table (4.2):** Create `docs/design/shutdown-endings.json`, the reference table shared by the daemon and IPC. Each entry has a phase, a status value, a shutdown result, and an exit code. For now only the IPC tests use this table; the daemon tests will be connected at the next daemon change.

**To do at the next daemon change (after recovery step 1 is finished)**
- **Final state check (1.1):** If the final state is still not finished, the console does not exit immediately but waits again. Since the worker has already finished, it does not keep waiting. Fix the test so that its result does not change depending on order.
- **Wording of exit code 7 for missing audit records only (1.4):** "every approved device" is broader than what is actually guaranteed. Change it to "every lock, revocation and approval".
- **Time margin (1.5):** Check whether the 1.5-second forced-shutdown test fails under load. Do not increase the limit.
- **RECOVERY.md:** Add a row explaining exit code 1.
- **Document cleanup:** Mark the outdated explanations of StoreStuck, `process::exit(3)`, and `late` in this document as "superseded" ("대체됨").

**To do in the S4 design (architect review)**
- **Forced shutdown comparison (S4-a):** The daemon's `force()` compares the revision and concerns in the same critical section. Alternatively, provide a gate that handles check and commit inside one mutex.
- **Block state consistency (S4-b):** Put the lock epoch, number, and save state in `ShutdownView`. That way the block state, the list of unsaved items, and `seq` can be read at the same moment.
- **Filling fields (S4-c):** `protectionBehind` is taken as-is from `ShutdownView.protection_behind`. `Over(StoreClosed)` is sent as `ForcePhase::Over`.
- **S4's responsibilities:** Run the `wipe_expired` timer. Call `ended()` no matter which path the operation ends by. Also handle IDs that were pushed out of the table.

### A30. S4 implementation design (2026-12-02, design proposal, before implementation)
This is the result of architect review. Code was only read; no build or test was run. Line numbers are as of when this was written. Line numbers in `bridge-storage` and `recover.rs`, where other work is in progress, were not used. **If it differs from A28·A29, follow this appendix.** [SRC] marks sources that were read directly.

#### A30.1 Problems found in the current code (S4 must fix)
| # | Location | Problem | slice |
|---|---|---|---|
| 1 | `main.rs:803-832`, `:951` | When the console sees `Forced`, it returns immediately and calls `exit::end(3)`. The process may end before the IPC confirmation response (up to 1 second) is sent, and it also ends a forced shutdown that it did not itself create | 5 |
| 2 | `main.rs:786-793` | stdin EOF starts a normal shutdown. If the GUI launches with null stdio, it shuts down right after starting (violates §4) | 5 |
| 3 | `saves.rs:924` | `Saves::lock()` ignores poison. Using it in ForceGate violates A25·A27 | 2 |
| 4 | `saves.rs:1393` | `force(revision)` compares only the revision. Because `Phase` is `Copy`, `ForceRecord` cannot be placed in it | 2 |
| 5 | `exit.rs:214-236` | The shutdown thread takes the mutex with `watch.phase()` and allocates (violates A28) | 2 |
| 6 | `bridge.rs:883-905` | If `stop_connections` or `stop_pairing_now` panics after `begin_drain`, no shutdown task is created and `shutdown_failed` is not turned on. `first` has already been consumed, so it stays in `Draining` forever | 2 |
| 7 | `bridge-security/src/pairing.rs:734` | `begin_approval` compares only `pairingId` (S1 not finished). There is also no lookup of the session ID, stage, or remaining time for the admin screen | 3 |
| 8 | `saves.rs:1149`, `bridge.rs:641-645` | A pre-acceptance epoch mismatch and a post-acceptance shift both produce `UnlockError::Superseded`. An already released state gives `Ok(())` | 3 |
| 9 | `bridge-admin/src/transport/windows.rs:3381` | `std::process::abort()` when `RevertToSelf` fails. If merged into the workspace, the exit-path check (`exit_tests.rs:1191`) fails | 1 |
| 10 | `proto.rs` | There is no field to send the admin channel state. The "CLI `status` and GUI report the problems the daemon confirmed" from A21 cannot be done | 4 |
| 11 | `transport/mod.rs:191-192` | The `AcceptError` documentation says "shut down normally", but A21 (a later appendix) says not to shut down | 4 |

#### A30.2 Crate layout and workspace
- **Server location: new module `crates/bridge-daemon/src/admin/`.** ForceGate must lock `Saves::inner` directly, and `Inner` is a crate-internal type, so it cannot be moved to a separate crate. The dependency direction is `bridge-daemon → bridge-admin → bridge-protocol`. bridge-admin continues not to depend on daemon, security, or storage.
- **CLI: new member `crates/bridge-admin-cli`** (bin `agettalk-admin`). It is used instead of `src/bin/` from §1, so that CLI-only dependencies such as the QR renderer are not put into the library. The GUI is `apps/desktop` as per §6 and is removed from `default-members`.

| Item | Change |
|---|---|
| root `Cargo.toml` | members: `crates/bridge-admin`, `crates/bridge-admin-cli`. In `[workspace.dependencies]`: `bridge-admin = { path }`, `windows-sys = "=0.61.2"` (features are specified per crate) |
| `bridge-admin/Cargo.toml` | Delete the `[workspace]` table and the TODO; make fields, dependencies, and lints `.workspace = true`. tokio also uses the workspace value (`full`): it is better to test with the feature combination the daemon actually uses |
| Remaining files | Delete the crate's `Cargo.lock` and `.gitignore`. `crates/bridge-admin/target` is no longer used (deleting it is the owner's decision) |
| root `Cargo.lock` | mio 1.2.5, tokio 1.54.1, and windows-sys 0.61.2 are already in the root. Build once without `cargo update`, add only the new entries, confirm that the diff shows **zero changes to the version or checksum of existing packages**, and then test with `--locked`. Edit only alone (§8) |
| `locked_versions.rs` | `lock_file()` finds the root that has `[workspace]`, so the code stays as is. The whole dependency tree expanded by tokio `full` must pass the crates.io and checksum conditions again. Add to the TO_DO list "the behavior in which tokio's console handler does not return on a termination signal" (A30.5) |
| `arbitrary_precision` | The existing test (`tests/protocol.rs:3162`) checks only the `-p bridge-admin` feature combination. Place the same test also in `bridge-daemon/tests/admin_wire.rs`, and record the result of `cargo tree -p bridge-daemon -e features -i serde_json` in the verification report |
| Shutdown path check | Add the two crates to the members check. Add to `ALLOWED_ENDS` with reasons (the count is fixed from the scan result): `abort` in `transport/windows.rs` (so that it does not keep running under another user's permissions. fastfail does no CRT or DLL cleanup, so it is as safe as `TerminateProcess`, but its exit code is 0xC0000409 and a WER dump may leave SAS or QR behind → RECOVERY and THREAT_MODEL), `exit` in `windows_tests.rs` (test watchdog), `TerminateProcess` in `windows_identity_tests.rs` (child handle), and `exit` in the CLI. The Appendix 6 extensions (glob import, `RaiseFailFastException`, `TerminateJobObject`, the member's `.cargo/config`, `panic = "immediate-abort"`, and `third_party`) are also done together |
| `test-support` feature | Add to bridge-admin. Lets tests create `ForceExpectation` and `ForceRecord`. As with the daemon's `test-hooks`, it is a `compile_error!` in release builds |

#### A30.3 daemon API changes
**(a) Atomic forced shutdown (S4-a), `saves.rs`**
```rust
enum End { StoreClosed, Forced(Option<ForceRecord>) } // None is only on the test-hooks path
// Phase is no longer Copy. `g.phase == Phase::X` is changed to matches!.
impl Inner { fn concerns(&self, locked: bool) -> Concerns }  // used together by view_of and gate
pub(crate) struct SavesGate<'a>(&'a Saves);
pub(crate) struct SavesPermit<'g> { guard: MutexGuard<'g, Inner>, saves: &'g Saves }
impl ForceGate for SavesGate<'_> { type Permit<'g> = SavesPermit<'g> where Self: 'g; /* check */ }
impl ForcePermit for SavesPermit<'_> { fn commit(self, record: ForceRecord) }
pub fn BridgeHandle::force_gate(&self) -> SavesGate<'_>;
pub fn BridgeHandle::force_record(&self) -> Option<ForceRecord>;
```
- `check`: if `self.0.inner.lock()` is poisoned, return `StateUnclear`. Do not use `Saves::lock()`. `ForceNow` is built by borrowing `Inner` without allocation: phase (`Running`→`Running`, `Draining|Closing`→`ShuttingDown`, `Over(_)`→`Over`), `revision`, `stopped.is_some()`, `Inner::concerns`, lock (`conns.lock_state()`, `lock_number`, `on_disk.state()`; the order `Saves::inner → conns` is allowed), an iterator over `(id, state)` of unsaved revocations, and `(kind, 1)` for each `Role::Shown(kind)` in `permits`. The daemon-to-wire conversion is a `match` with no wildcard.
- `commit`: `let old = mem::replace(&mut guard.phase, Phase::Over(End::Forced(Some(record))));` → `saves.forced.store(true, Release)` → `drop(guard)` → `drop(old)` → `notify()`. Up to the assignment, there is no call that can allocate, log, or panic.
- The existing `force(u64)` and `BridgeHandle::force_shutdown` remain only under `#[cfg(feature = "test-hooks")]`, and use the same commit path (`Forced(None)`) (`force_now` in `exit_tests.rs`).
- `force_record()`: Even if poisoned, only the record is cloned with `into_inner` and the lock is released immediately (the only exception in the ForceGate documentation).

**(b) One state read (S4-b)**
```rust
pub struct ShutdownView { /* existing */ pub lock: LockView, pub devices_revision: u64 }
pub struct AdminView { pub seq: u64, pub view: ShutdownView, pub poisoned: bool }
pub fn BridgeHandle::admin_view(&self) -> AdminView;   // view_of and the seq increment within one guard
pub fn BridgeHandle::next_seq(&self) -> u64;          // same mutex
pub fn ConnectionTracker::connected_devices(&self) -> usize; // number of distinct devices
```
- `Inner::seq` starts at 1 and stops at `MAX_WIRE`. If it can no longer be increased, reply with `internal` instead of a status response. The seq of every response follows this one ordering.
- `lock_view()` is computed with the same function as `view.lock`. `devices_revision` is incremented wherever the registry changes (all inside `Saves::inner`, `saves.rs:171`).
- If `poisoned`, the server sends `internal` (shown as unverified: 확인되지 않음) in the status response and logs once. Blocking and discards continue to apply (the safe direction).
- The pairing, device count, and connection count in the snapshot are read separately **before** this section (`PairingManager::session` and `Saves::inner` are not locked together). State in a comment and in the documentation that **only the block, unsaved, and shutdown states are ordered by seq**.

**(c) `ending` moved to the library**: New `crates/bridge-daemon/src/ending.rs` (pub). `Ending`, `fn ending(&ShutdownView) -> Ending` (exactly as `main.rs:319`), `Ending::exit_code(self) -> Option<u8>` (`NotOver` gives `None`), `only_audit_entries_missing`, and the exit-code constants (`exit.rs` re-exports them). The message functions stay in `main.rs`. The common reference table test (`main.rs:1447`) moves to a lib test.

**(d) Lock-free shutdown flag**: `Saves::forced: AtomicBool`, `ShutdownWatch::is_forced(&self) -> bool` (Acquire load only). `end_when_forced` reads only this and does not return. Other shutdowns are ended by main.

**(e) Supervising `begin_drain`**: In `Ops::begin_shutdown`, wrap `network.cancel()`, `stop_connections()`, and `stop_pairing_now()` after `begin_drain` in `catch_unwind`. On panic, call `shutdown_task_failed()` and do not start a shutdown task (since the state is unknown). The same supervision applies to the second call, and it ensures a panic does not spread to the IPC session task.

**(f) Separating before and after acceptance (A20)**. A rejection before acceptance changes nothing.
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
pub fn PairingManager::admin_view(&self, now: OffsetDateTime) -> Option<AdminPairing>; // session ID, stage, remaining_ms, request
```
- **Unlock**: Within one guard of `admit_unlock`, decide in this order: `ShuttingDown` → epoch mismatch (or `!names_one_lock`) → if `!locked`, `NotLocked` → `LockSavePending` → `InProgress`. If the epoch differs after acceptance, `Superseded` (→ `unlockSuperseded`); after acceptance, `!locked` cannot happen, so `Internal`. The existing `emergency_unlock` remains as a console wrapper.
- **Pairing start**: The synchronous pre-check (slot `try_acquire` → block → `network.is_cancelled()` → `saves.stopped()` → active session) does not change state. The existing check inside the task (`bridge.rs:681-700`) stays as is, and its result after acceptance is `pairingStartFailed{…}`. Because `SavingStopped` is judged before acceptance, change `SavingStopped` in bridge-admin's `not_started_rule` to `NotRun` **only for `PairingStart`** (in the same slice as the daemon invariant test).
- **Approval**: `reserve_approval` compares, in the same mutex section, sessionId, pairingId, SAS (constant time), fingerprint, name, and platform, and changes the state to `Approving`. If it fails, nothing is changed. Signing is done afterward, outside the mutex. Before acceptance: `admit(Normal)` (→ `tooManyOperations`, `shuttingDown`) → block (→ `emergencyLocked`, Unclear in the table) → any failure of `reserve_approval` is `pairingChanged`. After acceptance: a block or session end before the registration write is `approvalStopped{lockedBeforeWrite|pairingEndedBeforeWrite}` (`bridge.rs:427-438`); after the write, the existing withdrawal result (`:440-477`). If it cannot be proven which case applies, `internal`.
- **QR**: `Ops` holds it in `Mutex<Option<(Uuid, QrPayloadSecret)>>` (not locked together with other mutexes). Clear it on lock, cancel, shutdown, or when the session leaves `open`. Expiry is checked by the server's cleanup timer.
- Add `pub seq: u64` and `pub persistence: AppliedPersistence` (decided inside the same `update` of `apply_lock`) to `LockApplied`.

#### A30.4 Server structure
Files: `admin/{mod,accept,session,table,map,health,limit}.rs`. Each process has one `instance_id`, a random UUID from the OS.

**Startup order**: ① `process_token::check_current_process()` ② `Ends::prepare()` (shutdown thread, signal subscription) ③ `Bridge::open` ④ `AdminListener::bind` in `spawn_blocking`. If it fails, `prepared.close().await`, then the message and code 1. **Do not retry** (for `IoThreadSlow`, "this process may still be holding the name"). ⑤ `start_network()` ⑥ `AdminServer::start(listener, handle, instance_id)`. The name is taken at ④, and clients that connect between ⑤ and ⑥ wait.

**Accept loop**: Runs with `select!{ accept(), sleep(1s) }` (accept is cancel-safe, `windows.rs:3221`) and records a heartbeat each time. A `PendingConn` is passed immediately to a new task and is not cleaned up in the loop. `AcceptError` is reported only through the log and `adminChannel=proven`. The listener is kept until the process ends and is not shut down automatically (A21). The transport comments are also fixed to match.

**First frame**: If it cannot be read, `refuse_unreadable`. LockNow is **applied first** with `handle.lock_now()`, and then `lockApplied{seq: applied.seq, lockEpoch, connectionsCut, persistence}` is sent. It does not use the operation table, the rate limit, or the session semaphore. stopGracefully returns `instanceChanged` if the instance differs; if it is the same, it calls `begin_shutdown()` and then `stopAccepted`. Hello returns `helloMismatch` if the version differs, `busy` if there is no session semaphore (5), and otherwise `helloOk{seq: next_seq()}`.

**Request order (A15)**: instance → compare ID and command in the operation table (`find`·`compare`; forced shutdown uses `ForceRecord::compare`) → rate limit → acceptance (daemon pre-check and `insert`) → state. Every acceptance that changes state does its pre-check, `reserve`, and `insert` **inside the table mutex** in one step. The table mutex is the outermost one (table → `Saves::inner`·`PairingManager::session`); no await is done inside it, and the daemon does not call the server again. A rejected request is not put in the table, so for approval, first confirm a slot with `StoredRequests::can_insert(&Request, now)` (to be added in bridge-admin), then `reserve_approval`, then `insert`. Because all of this is inside the same mutex, the result does not change.

| Command | daemon call | Immediate reply | `operationGet` result |
|---|---|---|---|
| `snapshot` | pairing and device counts → `admin_view()` | `snapshot`·`snapshotMinimal` (seq is the value from admin_view) | – |
| `devicesList` | registry list → `DevicesPage::build` | `devices`, `devicesRevision` | – |
| `auditList` | `audit_log(limit)`. Holds one slot until the read actually finishes | `audit`. Over 3 seconds or no slot gives `storageBusy`; during shutdown gives `shuttingDown` | – |
| `operationGet` | table and result map | `operationRunning`·`operationUnknown`·`reply_done` | – |
| `pairingStart` | `begin_pairing_start` | `accepted`, `notStarted{tooManyStarts, savingStopped, tooManyOperations}`, `pairingActive`, `emergencyLocked`, `shuttingDown` | `pairingStarted{sessionId}`, `pairingStartFailed{code}` |
| `pairingQr` | `pairing_qr(session)` | `pairingQr`, `staleSession`, `sessionNotOpen` | – |
| `pairingCancel` | `cancel_pairing(session)` | `pairingCancelled`, `staleSession` | – |
| `pairingApprove` | `begin_approve(shown)` | `accepted`, `pairingChanged`, `notStarted{tooManyOperations}`, `emergencyLocked`, `shuttingDown` | A30.3(f) |
| `pairingReject` | `reject_shown` | `pairingRejected` (audit record is separate), `staleSession`, `pairingChanged` | – |
| `deviceRevoke` | `begin_revoke(id)` | `revokeApplied`, `deviceNotFound` | `revoked`, `alreadyRevoked{save}` |
| `emergencyLock` | `lock_now()` | `lockApplied` | `lockSave{…}` |
| `emergencyUnlock` | `begin_unlock(epoch)` | `accepted`, `lockEpochMismatch`, `notLocked`, `lockSavePending`, `notStarted{inProgress, tooManyOperations}`, `shuttingDown` | `unlocked{saved}`, `stillLocked`, `stillLockedRestartUncertain`, `unlockSuperseded`, `internal` |
| `shutdown` | `begin_shutdown()` → `admin_view()` | `shutdown` | – |
| `shutdownForce` | compare `force_record()` → `admin_view()` to `ForceState` → `prepare_force` → `commit(&force_gate())` → after releasing the mutex, `send` | `shutdownForced` (includes replay), `notShuttingDown`, `unsavedChanged`, `nothingUnsaved`, `shutdownFinished`, `internal` | – |

Common replies `instanceChanged`, `idConflict`, `internal`, `replyUnavailable`, and `rateLimited` (except for exempt commands) follow bridge-admin's `error_rule` as is. Result conversion (`map.rs`) is written without wildcards.

**Operation table**: Next to `Mutex<StoredRequests>`, keep a `HashMap<RequestId, OpRecord{first: OkResult, done: Option<(Outcome, StoreErrorKind)>}>` (no secret values). An ID pushed out by `insert` is also removed from the map. A repeat of the same request (`Same`) sends the stored `first` with a new seq.
- **`ended()` on every path**: The operation task holds an `EndGuard{table, id}`, and its `Drop` calls `ended(id, now)`. If it ends without recording a result (error, panic, or cancellation), `Drop` records `internal` and `unknown`. If `ended` returns `false` (an ID that was pushed out) or the ID is not in the map, it is ignored. The guard is not dropped while holding the table mutex.
- **`wipe_expired` timer**: Every 5 seconds, run `wipe_expired(Instant::now())` (missed ticks use `Delay`) and check QR expiry. Code stays for at most about 65 seconds after an operation finishes, and about 125 seconds if it does not finish. If the runtime stalls, it may stay longer (THREAT_MODEL).

**seq**: Status responses use `admin_view().seq`; LockNow and `emergencyLock` use `LockApplied::seq`; everything else uses `next_seq()` just before sending. `ForceState.seq` is also taken from the same `admin_view`.

**Status monitoring (A21·A23·A26)**: The `health.rs` task checks `monitor.health()` and the accept heartbeat every second.
- A confirmed problem (`lost_for_good() > 0`, `AcceptError`) is warned about immediately. An uncertain problem (each reason from `!is_healthy()`, heartbeat over 5 seconds) is warned about only when it happens **twice in a row**. The warning is kept until it disappears in a later check; if the check itself fails, the state is "unverified" (확인되지 않음).
- **5-minute rule**: If for 5 minutes every check shows the I/O thread `Stuck`, or the same worker `Stuck`, set `restartAdvised`. The text is "First disconnect the network, check the save state, then restart normally" ("먼저 네트워크를 끊고, 저장 상태를 확인한 뒤 정상 재시작"), and Task Manager is not recommended.
- Log only when the state changes, and put no secret values in the log. Do not automatically block, release, restart, or shut down.
- wire: Add `"adminChannel":{"problem":"none|uncertain|proven","restartAdvised":false,"lostInstances":0}` to Snapshot, MinimalSnapshot, and ShutdownView (protocol 1 is kept, unreleased). An unknown value is `uncertain`. The screen shows `none` as "no known problem" ("알려진 이상 없음") and does not say "normal".

**Rate limit (A15·A27)**: Each session has a token bucket (20/s, burst 40). `emergencyLock`, `deviceRevoke`, `shutdown`, `shutdownForce`, and retries of stored requests are exempt. The operation table `Full` applies only to the limited commands (`pairingStart`, `pairingApprove`, `emergencyUnlock`).

**Server shutdown**: The listener and sessions are kept until the process ends (the name is not released). `AdminServer::close_admission()` uses `std::sync::RwLock<bool>`. Every dispatch that calls the daemon (including LockNow) holds the read guard **only during the synchronous call**; closing writes `true` with the write guard. After that, the first frame receives `refused internal`, requests receive `internal` ("unverified"), and nothing is applied.

#### A30.5 Process termination
- **There is one place that ends the process**: `run_to_end(handle, admin, console)` in `main.rs`.
  1. Wait with `watch_changes` until the phase ends.
  2. If `Forced`, **do not call `exit::end`**, and keep waiting. Only the shutdown thread ends the process (exit code 3 after `FORCED_OUTPUT_LIMIT`, 1 second).
  3. Otherwise, **block new requests** with `admin.close_admission()` and by stopping console commands, and then read `final_view(handle.shutdown_view())`. If it has not finished, go back to 1 (A29 1.1).
  4. Print `shutdown_text` and also record the ending and code in `tracing`. Read once **more just before**, and call `exit::end(ending.exit_code())` only if the ending is the same. If it differs, start again from 3.
- Whichever starts the shutdown (IPC, console, or Ctrl-C), the same path, code, and text are used. In a detached run (stdout null), output disappears and only the log and exit code remain.
- **Signals** (`Ends::prepare`, before the store is opened): Subscribe to `ctrl_c`, `ctrl_break`, `ctrl_close`, `ctrl_logoff`, and `ctrl_shutdown`. tokio 1.54.1 [SRC, `signal/windows/sys.rs`]: when there is a subscriber, the Ctrl-C and Break handlers return TRUE (no default `ExitProcess`), and **the handler thread parks forever for close, logoff, and shutdown**, so Windows ends the process after its time limit (5 seconds for closing a window [DOC]). Without a subscription, the default handler calls `ExitProcess`.
  - Ctrl-C and Break: Start a normal shutdown as now; if repeated, only show the state.
  - Closing the window: Immediately `begin_shutdown()` (the network is disconnected first), then wait up to 4 seconds. If it finishes, end by the path above; if it does not finish, follow owner decision 2. If forced shutdown has been confirmed, the shutdown thread handles it.
  - Logoff and Windows shutdown: According to MS documentation, only services receive this event. An interactive process ends at sign-out with no event. A daemon run detached by the GUI receives no console events at all. `WM_QUERYENDSESSION` needs a hidden window, so it is passed to the tray and lifecycle slice, and RECOVERY keeps "same as Task Manager" ("작업 관리자와 같음").
- **Coexistence with the console**: Start the console thread only when stdin is a terminal. EOF only turns off input and does not start a shutdown. The console does not create a forced shutdown, and does not end the process with a forced shutdown. **Removal plan**: once the CLI (S5) and GUI (S7) are verified, remove the console and token output and move the SEC-PAIR-11 test to the CLI and GUI. Signal handling stays.
- RECOVERY.md: Fix the window-closing behavior, the guidance for when the admin channel is lost, and the exit code of `abort`.

#### A30.6 CLI (`agettalk-admin`)
`check_current_process()` → `AdminTarget::for_existing_dir` (does not create the folder). One `StateLog` per process is passed to all sessions. For each command that changes state, one `Action` is kept for the duration of the run; reconnecting does not change it, and it is **not sent again automatically.** When the CLI is run again, earlier attempts start from "unverified" (확인되지 않음).

| Command | What is sent | Confirmation | Exit code |
|---|---|---|---|
| `status` | `snapshot` | – | 0, 4 |
| `devices` | `devicesList` (starts over if the revision changes) | – | 0, 4 |
| `audit [N]` | `auditList` (`Action` per A24) | – | 0, 3 (`storageBusy`), 4 |
| `lock [--wait]` | `transport::lock_now` (no history). With `--wait`, the save result is checked through the session | None | 0 saved ("저장됨"), 3 applied but unsaved, waiting, or unknown, 4 unverified |
| `unlock` | `snapshot` → `emergencyUnlock` with the epoch on screen → `operationGet` | Enter the block number shown | 0, 1, 3, 4 |
| `pair` | start → QR (Unicode only when on a terminal) → SAS → `pairingApprove` with **exactly the values shown**. Ctrl-C sends `pairingCancel` | Interactive input | 0, 1, 3, 4 |
| `revoke ID` | `deviceRevoke` → result | Enter the device ID | 0, 1 (`deviceNotFound`), 3, 4 |
| `stop` | `transport::stop_gracefully` → show state and blockers | – | 0, 4 |
| `stop --force` | `force_warning()` → `show` → confirm → `ForceConfirmation` → sent once only | Enter `FORCE <last 4 characters of revision>` | **0 none**: 3 confirmed, 1 rejected, 4 unverified |

- Exit codes: 0 success, saved; 1 this request was not executed; 2 usage error or not interactive; 3 applied but not saved, unknown, or forced shutdown confirmed; 4 not connected or unverified; 5 untrusted server; 6 version mismatch (3 if after `lockApplied`).
- An unknown value is not shown as success. There is no confirmation by raw token option, `--yes`, environment variable, or pipe input.
- After all output is written, end with `std::process::exit`. Because it does not open the store, it is added to the shutdown path allowlist.

#### A30.7 GUI (outline; to be decided again in a separate design)
- `apps/desktop`, eframe 0.37 and glow. Rust 1.95 is required only for desktop (A14).
- Screens: global bar (emergency block, `Ctrl+Shift+L`, block and save state, `adminChannel` warning), status and shutdown, pairing, devices, audit, not connected (연결 안 됨), version mismatch (버전 불일치), untrusted server (신뢰할 수 없는 서버).
- The control worker reads `snapshot` every 500 ms (every 2 seconds when minimized). The safety worker runs only `lock_now`, on a separate thread. **The emergency block can always be pressed, even when the connection is lost, the state cannot be read, or the version differs.**
- Warnings: `proven` reported by the daemon is shown immediately, and `uncertain` is shown as is. If the GUI cannot connect, it shows "unverified". The `restartAdvised` text says to disconnect the network first. One `StateLog` per process, and one `Action` per owner action.
- Icon: From `icon.png` in the repository root, create a 256 px PNG and ICO in several sizes **once**, commit them to `apps/desktop/assets`, and record the tool used. The window icon is embedded with `icon_data`, and the exe icon with `build.rs` (S8).

#### A30.8 Tests
| Kind | Test | Revert check |
|---|---|---|
| seq order | While 4 sessions keep reading state from several threads, release lock, unlock, revoke, and save hooks. In every pair of responses, the (`unsavedRevision`, `lockEpoch`) of the larger seq is not smaller, and seqs do not overlap | seq decided outside the guard |
| Forced shutdown race | Lock, revoke, save completion, concerns false→true, and change in the number of running operations between prepare and commit → all are `unsavedChanged`, with no confirmation. Two sessions commit at the same revision at once → only one confirms; the other gets replay or `shutdownFinished`. Race between commit and `store_closed`. Three or more discard items in mixed order are confirmed | Removing the concerns comparison; separate force after pre-comparison |
| poison | With a test hook, panic while holding the guard → gate returns `StateUnclear`, status response is `internal`, LockNow keeps applying. Even if poisoned after confirmation, the record is replayed | Using `Saves::lock()` in the gate |
| Table and timer | When an operation ends normally, with an error, panic, or cancellation, `ended` and `done`. Lock and revoke succeed while the table is full. Pushed-out IDs. Code is erased without any request, using paused time | Omitting `ended` on the panic path; removing the timer |
| Rejection before acceptance | For each rejection, confirm that the revision, epoch, pairing stage, and registry are unchanged (A20) | Moving the pre-check into the task |
| Real pipe E2E | `AGETTALK_ADMIN_TEST_ROOT` (D), port 0. 5 sessions, a stalled audit read, and even with a stalled save, LockNow is applied as `pending` and saved later. Stale epoch, `notLocked`, and approval with each `shown` field changed one at a time. Repeated rejection and cancellation. No secret marker in logs, errors, or `Debug` | LockNow waits for the save |
| Real process | Forced shutdown: exit code 3 **after** the client receives `shutdownForced`, within 1.5 seconds of confirmation, and the console does not finish first. IPC shutdown: 0, 5, 6, 7, and the last output matches the final view. LockNow after admission is closed gives `internal`. Does not end on EOF of piped stdin. Closing the window is injected by hook (real window closing is manual, not verified) | Console returns on `Forced`; EOF starts shutdown |
| Common reference table | For every row of `shutdown-endings.json`, the daemon `ending` code matches the server conversion → client `ShutdownMeaning::daemon_exit_code`. The server does not send a lifecycle that is cleaner than its state | Change one conversion |

Revert checks are run on an isolated copy and in a **separate target folder** (A19). Whether the previous phase is dropped outside the guard after commit is hard to test, so it is left as a review item. Skipped tests are not counted as passed.

#### A30.9 Slices
| Slice | Files | Owner | Size (approx.) | Review |
|---|---|---|---|---|
| 1 Workspace merge | root `Cargo.toml`·`Cargo.lock`, `bridge-admin/Cargo.toml`, `locked_versions.rs`, `exit_tests.rs`, bridge-admin `test-support`, `bridge-daemon/tests/admin_wire.rs` | implementer | 200~300 lines | Together with CLI (S5) |
| 2 Daemon state and forced shutdown | `saves.rs`, `bridge.rs`, new `ending.rs`, `lib.rs`, `exit.rs` | senior-coder | 700 lines plus tests | **Alone** (force gate, state read) |
| 3 Separate before and after acceptance, pairing binding | `bridge-security/src/pairing.rs`, `bridge.rs`, `saves.rs`, bridge-admin `not_started_rule`·`can_insert` | senior-coder | 600 lines plus tests | **Alone** (approval flow) |
| 4 Admin server | `bridge-daemon/src/admin/*`, `conns.rs`, bridge-admin `adminChannel` | senior-coder | 1,200 lines plus E2E | **Alone** |
| 5 Process termination, console, signals | `main.rs`, `exit.rs`, `RECOVERY.md` | senior-coder | 400 lines plus real process tests | **Alone** (process termination) |

- The order is 1 → 2 → 3 → 4 → 5. Slices 2, 3, and 5 edit the same files, so they do not overlap. Slice 1 is done alone by editing `Cargo.lock` after the storage work agent finishes. `main.rs` has `recover_main`, so slice 5 is also done after that work finishes.
- The CLI (S5) can be used in a new crate together with slice 4 after slice 1, and is tested after slice 4. The GUI follows S6–S9 in §8.
- Build and test one at a time: `-p bridge-admin` → `-p bridge-daemon` → all (§8).

**Slice 3 implementation results (2026-12-02, implementation agent report, before independent review).** Split unlock, pairing start, and approval into rejections before acceptance (`UnlockRefusal`·`StartRefusal`·`ApproveRefusal`·`RejectRefusal`·`QrRefusal`) and results after acceptance (`UnlockOutcome`·`StartFailure`·`ApproveFailure`). `begin_unlock` judges in the order of (f) within one guard of `admit_unlock` and reports `notLocked` separately. The old `UnlockError::Superseded` (mixing before and after acceptance) has been removed. `begin_pairing_start` only reads the slot, block, shutdown, `savingStopped`, and active session to reject, so in bridge-admin's `not_started_rule`, only `savingStopped` for `pairingStart` was changed to `NotRun`. `seq` and `persistence` were added to `LockApplied`. **Differences from (f):** Because the work scope was limited to bridge-daemon and bridge-admin, `reserve_approval` and `PairingManager::admin_view` in `bridge-security` were not created. Instead, `begin_approve` re-reads the pairing request → session → request, compares all six values at the same moment, and then accepts. The pairing id is unique and the request and SAS do not change, so during the signing step after acceptance, only the pairing that was compared can be approved; if it changes in between, it becomes `StoppedBeforeWrite`. The single-mutex comparison, the stage and remaining time for the admin screen, SAS zeroizing inside `PairingManager`, and the QR "open" judgment (currently an active session with no request is treated as open) require changes in bridge-security and will be decided before S4. In the same work, the slice 2 review findings were also reflected: `ShutdownView::poisoned` (in this case `ending` gives code 5 unless it is a forced shutdown), panic supervision of `begin_drain`, `#[must_use]` on `SavesPermit`, notification before dropping the previous phase in `commit_forced`, `None` when `devices_revision` is exhausted (S4 uses `internal`), and deterministic tests of the gate race, poison, running operations, and `savingStopped`.

**slice 3 approval binding completion (2026-12-02, implementation agent report, before independent review).** The "difference from (f)" above has been resolved. `PairingManager::reserve_approval(&Arc<Self>, &ShownApproval, now) -> Result<Reserved, NotShown>` compares sessionId, pairingId, SAS (constant time), fingerprint, name, and platform inside one mutex section, and changes the request to `Approving`. A mismatch changes nothing (closing an expired session is the same as the other reads). `begin_approve` removes the comparison that read three times and uses this instead (all `NotShown` become `Changed`). Results after acceptance (`StoppedBeforeWrite`, `NotRegistered`, `Withdrawn`, `NotWithdrawn`) are unchanged. **End of the reservation: release was chosen.** If `Reserved` is dropped before signing (the task did not run, `admit` rejected it after reservation, or there was a panic during signing), it returns to `Pending` only if the session is still open and it is the same approval. A closed session is not reopened. When the session ends, the checks before and after signing fail with `Closed` and similar. `PreparedApproval` after signing is as before. If `admit` rejects after reservation, `approving` may be visible only at that moment. `PairingManager::reject_shown(session, pairingId, now)` also compares and rejects in the same mutex. `PairingManager::admin_view(now) -> Option<AdminPairing>` (session ID, `SessionPhase` with 8 stages = 1:1 with the wire `PairingPhase`, `remaining_ms`, the request of `awaitingReveal`·`pending`, and the SAS of `pending`) was added, and the daemon exports it as `BridgeHandle::pairing_view()`. `pairing_shown` was also changed to this single read. `pairing_qr` gives a QR only when the stage is exactly `open`. The SAS is kept in only one place, `Session::sas: Option<Zeroizing<String>>`, and is erased on approval completion, rejection, cancellation, close, delivery refusal (lock or discard, `NotDeliverable`), interruption, lockout, conflicting reveal, replacement, and expiry (when a read notices the expiry). `begin_approval(pairing_id)` is now test-only. Tests: 6 in bridge-security (six fields, deterministic race, reservation release, SAS deletion, admin view, `reject_shown`), 2 in the daemon (QR while approving, approved, and rejected, and `reject_shown`). The 4 revert checks (comparison outside the mutex, one field omitted, QR during approval, SAS kept after rejection) each caused their test to fail. **What remains for S4:** the server moves `pairing_view()` into the wire `PairingInput`. Because SAS deletion on expiry happens only when a read occurs, the server's cleanup timer calls `admin_view` periodically.

**slice 4 implementation results (2026-12-02, implementation agent report, before independent review).** New module `bridge-daemon/src/admin/` (`mod`·`accept`·`session`·`table`·`map`·`health`·`limit`·`tests`). **Startup:** `admin::start_with_server` (the program uses `admin::start`) performs, in order: process token check → instance ID (OS random) → `Bridge::open` → `AdminListener::bind` (`spawn_blocking`; on failure, `prepared.close()` and then `StartError::Admin`, with no retry) → `start_network` → `AdminServer::start`. The server uses the non-owning `BridgeHandle::shared()` (dropping it does not disconnect the network), and the accept task holds the listener until the process ends. `main.rs` only changed `Bridge::start` to `admin::start`; console behavior is unchanged. **A normal shutdown started over IPC does not end the process** (who calls `exit::end` is decided in slice 5). Forced shutdown is confirmed through the gate, and the existing shutdown thread ends the process. `AdminServer::close_admission()` (RwLock) was created, but the only callers are in slice 5. **Commands:** Every command and daemon result is moved into a `match` without wildcards (`map.rs`). Commands limited by the table (`pairingStart`, `pairingApprove`, `emergencyUnlock`) do `can_insert` → daemon acceptance → `insert` in one step inside the table mutex (`StoredRequests::can_insert` added to bridge-admin). Only rejections before acceptance are immediate codes; results after acceptance are only the outcome of `operationDone` and `storeError` (computed from the inner `StoreError`). `StartTicket` is spawned as a task and polled to the end (A31). Blocks and discards apply regardless of the table limit. `poisoned`, and exhaustion of `seq` or `devices_revision`, give `internal`. **`ended()`:** Each operation task has an `EndGuard`; if it is dropped without a result (error, cancellation, or panic), it records `internal`/`unknown` and then calls `ended()`. A task holding a guard is spawned after the table mutex has been released. A 5-second timer calls `wipe_expired` and `pairing_view()`. **Status monitoring:** `health.rs` checks `HealthMonitor::health()` and the accept heartbeat every second, and updates `AdminServer::channel()` with the A26/A29 rules (confirmed immediately, uncertain only after two in a row, 5-minute rule), logging only when it changes. There are no automatic actions (A21). The listener is kept even after `AcceptError` (the transport comment was also fixed). **Not done:** The `adminChannel` field on the wire was not added, because it changes the protocol 1 status response and `admin-view` (decision needed). Other bridge-daemon changes: `connected_devices` and `connections_by_device` in `conns.rs`, `shared`, `server_name`, the connection-count accessors, `RevokeApplied::newly_cut`, and `StartError::Admin` in `bridge.rs`, and the public scope of the test-only `Phone`. The 10 tests (`admin::`) and the 4 revert checks are listed in the report.

**slice 5 implementation results (2026-12-02, implementation agent report, before independent review).** A30.5, A30-가, and A32 are reflected. **Where the process ends:** A single `run_to_end` in `main.rs` (run together with the console) ends the process for a normal shutdown started from the console, Ctrl-C/Break, window closing, or the admin channel (`stopGracefully`, `shutdown`), whichever it was. When the phase finishes, it records "shutdown finished" in the log, then `AdminServer::close_admission()` → waits for the result (2 seconds, or 0.3 seconds if the window is closing) → final view → logs the text, ending, and code → **a re-check just before (only when the whole view is the same)** → `exit::end`. If they differ, it goes around again. `Forced` only prints the text and does not end the process; the shutdown thread ends it (`shutdownAbandon` can be added to this branch in the same way). main holds the server via `admin::start_with_server`. **stdin:** Console commands are read only when `io::stdin().is_terminal()`. Even with a console, EOF only turns off commands and does not start a shutdown (A30.5). **Window closing, logoff, and Windows shutdown:** The tokio 1.54.1 handler parks the handler thread forever for these three events (confirmed in source), so `CloseEnd` in `exit.rs` registers `SetConsoleCtrlHandler` (declared directly from kernel32, no Cargo change) after tokio so that it receives the events first. Ctrl-C and Break are passed to tokio as FALSE. For these three events, it notifies the runtime to start a normal shutdown; if the forced shutdown was confirmed after 4 seconds (`CLOSE_LIMIT`) in the handler thread, it ends with 3, otherwise it writes the text (`CLOSE_TEXT`, at most 0.4 seconds) and then `TerminateProcess`es with 5. It uses no mutex or runtime, and catches all panics. **Wire:** Strict `adminChannel{problem: none|uncertain|proven, restartAdvised, lostInstances}` is added to `Snapshot`, `MinimalSnapshot`, and `ShutdownView` (an unknown string is `uncertain`; `lostInstances>0` is always proven in `shown_problem()`). The fixed first frame is unchanged. The server puts the `AdminServer::channel()` value in with `snapshot_with_channel` and `shutdown_with_channel`, and an unconfirmed report is `uncertain`. The existing `OkResult::snapshot`/`shutdown` put in `NOT_CONFIRMED` (uncertain), for compatibility with the admin-view tests. **Health:** An unconfirmed check does not clear the 5-minute timer. `AcceptError` gives `restartAdvised` immediately (different from A30.4). **Table:** `emergencyLock` and `deviceRevoke` look up again inside the same table hold and then insert. **Idle:** Because the transport already disconnects idle sessions after `CONTROL_IDLE_TIMEOUT` (30 seconds, from the last response), nothing was added. **Not verified:** Actual window closing, logoff, and shutdown events (only the handler code was tested), the actual time limit on Windows, and output while the console is closing.

**slice 5 review fixes and `shutdownAbandon` implementation results (2026-12-02, implementation agent report, before independent review).** The stopped-shutdown ending from A30-가 and A31 and the slice 5 review findings were reflected. **Protocol:** New command `shutdownAbandon{shown}`, result `shutdownAbandoned{shown}` (returns the same value), new lifecycle `abandoned` (`ShutdownMeaning::Abandoned`, code 5), and new error `notStuck`. `shown` is either one state the user saw (`lifecycle`, all known `exitBlockers` (in order, no duplicates, strict), `unsavedRevision`, and the four concerns), or `null` when the state request had returned `internal` (the state cannot be trusted). The client sends it only through `Reply::abandon_warning`/`ChangeAnswer::abandon_warning` → `AbandonWarning::show(AbandonWarningScreen)` → `ShownAbandon::check(&StateLog)` → `confirm` → `Session::abandon_shutdown(confirmation, &StateLog, action, total)` (`Action::abandon_shutdown`, sent once only, `AbandonResult`). `ForceWarningScreen` was not reused: it shows the unsaved count, items, and their risk, so it does not fit an abandon that is rejected when there are unsaved items. The warning is created only when the stage is `draining|blockedUnsaved|closing` (before the store closes), the details and blocking state are clear, **there are zero unsaved items**, all blocking reasons are known, and `shutdownFailed` or `storeClosing` (or the `shutdownFailed` flag) is present (if there are unsaved items, it guides the user to forced shutdown with `SomethingUnsaved`). Table: `notShuttingDown`, `unsavedChanged`, and `notStuck` are NotRun for abandon; `shutdownFinished` is Unclear; `nothingUnsaved`, `rateLimited`, and `shuttingDown` are NotAllowed. The fixed first frame is unchanged. **Gate:** `AbandonExpectation::check` checks, in one mutex section and in this order: the stage (running → `notShuttingDown`, finished → `shutdownFinished`) → **if any unsaved item exists, `unsavedChanged` (always)** → whether the whole shown value is the same (`null` only when actually poisoned) → stuck (poison, `shutdown_failed`, `StoreClosing`), otherwise `notStuck`. The commit puts `End::Abandoned(record)` in with `mem::replace`, turns on the `abandoned` atomic flag, releases the mutex, notifies, and then drops the previous phase. The record is `AbandonRecord` (replay, `idConflict`, and `shutdownFinished` are the same as force). **Poison decision:** Unlike the force gate, the abandon gate reads a poisoned mutex with `into_inner` (because poison is the reason for abandon). The value read is used only for rejection (only the stage matters for allowing), and if visible unsaved items exist, it rejects even when poisoned. So abandon does not hide unsaved items the daemon can see. What the torn state hides is reported by the screen as "state cannot be read, unknown what was not saved" ("상태를 읽을 수 없음, 무엇이 저장되지 않았는지 모름"), and the end is code 5. During running, it rejects even if poisoned. Force still does not confirm on poison. **Daemon:** `ShutdownPhase::Abandoned` (`ending` 5, next after forced shutdown); the shutdown thread checks both `is_forced` and `is_abandoned` together and ends with 3 or 5 after 1 second. `run_to_end` and the window-closing handler also check both; the console neither creates nor ends an abandon. The server handles `shutdownAbandon` without wildcards as `next_seq` → `prepare_abandon` → `commit(abandon_gate())` → send, and does not read the state first (if poisoned, it only has `internal`). One `abandoned` row was added to the common reference table (file limit 301). **Review fixes:** (1) `lift_lock` and `add_registered` return false or `Err(Poisoned)` if poisoned inside the guard (the block stays, and registration uses the existing withdrawal path). If an accepted unlock is not applied because of poison, the result is `Internal`, not `Superseded`. (2) The window-closing handler checks the force and abandon flags again right before `terminate`, after writing the text. (3) Window closing before startup finishes uses a separate text, `CLOSE_START_TEXT` (text: "no blocks or discards in this run" (이 실행의 차단·폐기는 없음); unknown how far startup progressed, network services, or whether writes during startup were interrupted), and code 5. (4) Even if the approval future is dropped while the registration write is in the store queue, the withdrawal save queues behind it (registration → discard, or if it did not enter the queue, `NotFound` → `Proof::Absent`), so no unsaved item remains. Confirmed by test without code change (approval acceptance and execution are split into `approval_at` for the test). (5) `recover` also receives the three events through `CloseEnd::prepare_for_recover` and ends after 4 seconds with code 9 and the text (preventing the default handler's `ExitProcess`). (6) Health: the transport documentation says `lost_for_good` does not decrease, but `counts_as` counts dead workers of an instance in the `Closed` phase as `Closed`, not `Broken`, so monotonic increase could not be proven from the code alone. So `Watch` pins `Proven` to the maximum count so far. (7) Added unit tests for `from_ctrl` and the FALSE return for Ctrl-C/Break, and real process tests for logoff, Windows shutdown, two window closings, window closing during startup, and forced shutdown (3) during the window-closing text. **Remaining:** The admin view (`error_code`, `ok_result`, `shutdown_meaning` in `text.rs`, `actions.rs:208`) does not compile until it handles the new values. The CLI and GUI (G7) do not yet have the abandon screen or command.

#### A30.10 Owner decisions (recommendations; not implemented before approval)
1. **Appendix 6: when there are no unsaved items but shutdown cannot finish (`ShutdownFailed`, store close stuck), end with code 5 after owner confirmation.** **Recommended: allow.** Right now only Task Manager remains, and the result is the same `TerminateProcess`, but with no record and no guidance. Design: do not widen `shutdownForce`; add a new command `shutdownAbandon{concerns and exitBlockers shown}`. In the same gate style, confirm within one mutex "shutting down, no unsaved items, `shutdownFailed` or `storeClosing`", and confirm with `End::Abandoned(record)`. The new lifecycle is `abandoned`, and the shutdown thread ends with code 5. `nothingUnsaved` keeps its exact meaning, "not possible with this command", and the screen guides the user to the new command. This is a separate slice after the S4 core.
2. **If the window is closed and shutdown does not finish within 4 seconds, should the daemon end itself with code 5?** **Recommended: yes.** Windows ends the process after about 5 seconds anyway, and whether that path runs cleanup code is unverified. If the daemon ends itself, it leaves the exit code and log without cleanup code. Because this shutdown is without confirmation, it is stated explicitly as an exception to the A14 principle.
3. **Behavior when the admin channel is permanently lost (`AcceptError`).** **Recommended: as A21, only warn** (log, console, and `adminChannel=proven` for existing sessions). The "normal shutdown" in A10 and the transport comments is fixed. A daemon run detached without a console then has no way to shut down normally at that point, so this risk is recorded in THREAT_MODEL. Automatic normal shutdown is the safe direction, but if desired, A21 must be changed.

#### A30-가. Owner decisions (2026-12-02)
- **Allow owner-confirmed shutdown when shutdown is stuck.** When there are no blocked or discarded unsaved items but shutdown does not finish, if the owner confirms, Bridge ends by itself. The exit code is 5 (outcome uncertain), and a guidance text is left. This widens the A14 condition "forced shutdown only when there are unsaved items" only in this case. Implementation follows A30's recommendation (the same gate approach as `shutdownAbandon`) and proceeds as the next step after S4.
- **When the console window is closed, on logoff, or at Windows shutdown, Bridge finishes by itself.** It tries a normal shutdown, and if it does not finish within 4 seconds, it ends by itself. The exit code is then 5. The warning in the document and on screen that "window closing is the same as Task Manager" ("창 닫기는 작업 관리자와 같다") will be fixed in slice 5 to match this behavior.
- **Even if the admin channel is permanently lost, only show a warning (A21 kept).** Fix the parts of the transport comments that tell it to shut down.

### A31. Decisions after review of slice 3 and approval binding (2026-12-02, implemented after stage 4)
The review did not find a path that approves a different device from the one the owner saw, a path that approves twice, or a path that approves after rejection. The reviewer did not run tests.

**Fix**
- **If the mutex is poisoned, reject the operations that lift a block.** The targets are lock release, pairing approval, and pairing start. In this case nothing is changed, so the result is NotRun, and `internal` is sent on the wire. Emergency blocks and device discards continue to apply. `lock_view` and `missed_rejections` must also report the poisoned state together.
- **`ending()` treats poison as 5 only when the phase has ended.** A phase that is running or shutting down is kept as `NotOver`. `Forced` takes precedence.
- **Handle the case where shutdown does not finish.** If the shutdown task failed, or it cannot finish because of poison, it must be possible to end with `shutdownAbandon` from A30-가 (exit code 5 if the owner confirms). Allow this even in the poisoned state. Implement it in slice 5 and the step after.
- **For approval, get the permit first and then reserve.** If `admit` rejects, do not touch the pairing at all. That way other operations do not receive a temporary `Changed`.
- **If the approval task panics after the registration is recorded, the drop guard withdraws the registration.** This prevents a registration record with no owner from remaining.
- **Erase the QR secret as soon as it leaves the Open state.** Handle it in `watch_session`.
- **Make it possible to erase all copies of the SAS.** Change `PendingView.sas` to `Zeroizing`, and also erase the intermediate values of `compute_sas`.
- **Strengthen the tests.** Test the following cases: whether Pending stays as is after admit is rejected; when unlock and lock race; whether unlock, approval, and start are rejected in the poisoned state; and a panic after the registration is recorded. Replace the current 8-run race test with a deterministic test, or remove it.

**Apply directly in S4 (stage 4):** `StartTicket` progresses only when polled. After the server sends `accepted`, it must keep polling until it finishes.

### A32. Decisions after slice 4 review (2026-12-02, implemented in slice 5)
The review did not find bugs in command mapping, forced shutdown, `ended()`, or the startup order. The reviewer did not run tests.

**To handle together in slice 5 (main agent decision)**
- **When a normal shutdown started over IPC finishes, the process also ends.** Who calls `exit::end` and which code is used follow the A30 slice 5 design. While the process remains after shutdown has finished, record a "shutdown complete" log. That way, the reason it keeps holding the same-named pipe can be known.
- **Add `adminChannel` to the wire.** Protocol 1 has not been released yet, so changing it now is fine. Include the admin channel state in the snapshot (`none`, `uncertain`, `proven`, `restartAdvised`, `lostInstances`). The daemon keeps `AdminServer::channel()` rather than discarding it and fills the value from it. The `AdminChannelReport` in admin-view is changed to read this value. This is to satisfy A21's "show in CLI and GUI".
- **Health rules**
  - Even when there is a check that could not be confirmed, do not clear the 5-minute timer.
  - When a loss is confirmed, such as `AcceptError`, recommend a restart immediately. This differs from A30.4, so it is written in the document.
- **`emergencyLock` and `deviceRevoke` do the lookup and the insert together within the same table hold.** This is so that the same request ID is not applied twice.
- **Session idle limit**: Check whether the transport disconnects idle sessions. If it does not, add an idle limit so that one client cannot occupy all 5 slots. LockNow does not use a slot, so it is not affected.
- **Strengthen the tests.**
  - Whether `busy` is sent for the 6th Hello
  - The request count limit and its exceptions
  - `stopGracefully`, `instanceChanged`, `idConflict`
  - The response when a stored request is received again (replay)
  - Whether the store is released when bind fails
  - Whether the listener is kept even after `AcceptError`
  - The panic path of the operation task
  - `tooManyOperations` for `pairingStart`
  - The `health::Watch` rules
  - Whether the wipe timer actually starts on the server
  - The case where two sessions confirm forced shutdown at the same time
- After A31 is reflected, check again that `ForceNow` in the force gate and `unsaved_input` use the same values, and that the poison mapping is correct.

**A31 implementation results (2026-12-02, implementation agent report, before independent review).** Of the "to fix" items, all except `shutdownAbandon` (after stage 5) were reflected. **Poison:** `Saves::sound()` (returns `None` if poisoned) was added, and `admit_unlock` and the new `Saves::admit_checked` use it. `Poisoned` was added to `UnlockRefusal`, `ApproveRefusal`, and `StartRefusal` (`begin_pairing_start` checks `is_poisoned()` first), and the server sends all three as `internal` (three lines in `admin/map.rs`). Emergency blocks, discards, and withdrawals continue to use `Saves::lock()`, which ignores poison. `LockView::poisoned` was added, and `missed_rejections()` was changed to test-only (private) (its use is in `ShutdownView`). **`ending()`:** poison gives `Unsaved` (5) only in an ended phase; in a phase that has not ended it is `NotOver` regardless of other values. `Forced` comes first. **Approval order:** `admit_checked` checks, inside a single `Saves` mutex, in the order poison → admission → block → `reserve_approval`, and creates a permit only if the reservation succeeds. So a rejected admission does not touch the pairing, and since a failed reservation has no permit to release, the revision does not change either (A20). Because of this, a new lock order `Saves` → pairing (→ connections, registry) was created. No place holds `Saves` while holding the pairing mutex. **Drop guard:** From just before the registration write, `Unowned` holds the record, and if it is dropped without a result (panic or task drop), `abort_approval(.., false)` ends the session as `rejected` and withdraws the registration with `cut_off` (the same path as withdrawal). **QR:** `watch_session` checks the new `PairingManager::is_open` every tick (200 ms) and clears the QR when it leaves `open`. **SAS:** `PendingView.sas` is `Option<Zeroizing<String>>`, and the digest and intermediate numbers of `compute_sas` are also erased (the sha2 internal state is left as is, since erasing it would require a Cargo change). The 8-run race test was changed to a test that orders steps with hooks, and tests were added for admission rejection and simultaneous rejection, the unlock/lock race, poison rejection, panic after write, and QR deletion. The 5 revert checks (unlock ignoring poison, treating poison during running as 5, admission after reservation, no withdrawal after panic, QR kept after Open) each caused their respective test to fail. **Remaining:** If poison occurs after acceptance, `StartTicket`, the approval task, and `lift_lock` still proceed. The comment on `approve_refusal` in `admin/map.rs` ("Changed may be temporary") is no longer accurate, so it will be fixed during the admin review. The console (`main.rs`) does not yet display `LockView::poisoned`.

### A33. Decisions after shutdownAbandon review (2026-12-02, implemented after the client connection work)
The review did not find a path by which abandon finishes even though the daemon can see unsaved items. The reviewer did not run tests.

**Fix (main agent decision)**
- **`StoreClosing` is treated as "stuck" ("멈춤") only after 30 seconds have passed since `Closing` started.** Check it with a monotonic clock inside the gate, and do not allocate. Send the remaining time to the owner over the wire. `ShutdownFailed` and poison are still allowed immediately, as before. Use the same values as the GUI display rule (admin-gui.md §3.6).
- **If the state was confirmed with `Some(shown)` and the current state is poisoned, reject with `unsavedChanged`.** The owner must read the state again and confirm the `null` warning (`null`, "the state cannot be read" (상태를 읽을 수 없음)).
- Clean up the wording.
  - The abandon end text must include the statement that "if the state cannot be read, one cannot tell what was not saved" ("상태를 읽을 수 없으면 무엇이 저장되지 않았는지 알 수 없다") and the guidance to disconnect the network first. If it is missing, add it.
  - Match `CLOSE_START_TEXT` to the actual startup order. Tell the user to disconnect the network first if network services may already have started, and also tell them that the emergency block saved in an earlier run remains.
  - Distinguish whether `RECOVER_CLOSE_TEXT` was waiting for an answer or running FORGET.
- **Strengthen the tests.** Test the following.
  - Minimum 30-second time
  - Poison after confirmation with `Some(shown)`
  - Each of blocker, concerns, and revision changed one at a time
  - Two abandons arriving at the same time, and force and abandon arriving at the same time
  - replay and `idConflict`
  - `cut_off` in the poisoned state
- Check that the order in which `abandon_now` takes the `conns` mutex inside `inner` is the same as everywhere else.
- A process with the same user permissions can send abandon through the pipe. This is the same design scope as force, and it is not changed.

**A33 implementation results (2026-12-03, implementation agent report, before independent review).** **30 seconds:** `Phase::Closing` holds its start time (tokio `Instant`, monotonic clock). The abandon gate reads the elapsed time inside the mutex with `Saves::now()` (no allocation) and passes it to `AbandonNow::store_closing_for`, and `AbandonExpectation::check` treats `storeClosing` as stuck only when it is at least `STORE_CLOSE_STUCK_AFTER` (30 seconds, bridge-admin). `ShutdownFailed` and poison are still allowed immediately. The decision uses one function, `ExitBlockerSet::shows_stuck(store_close_stuck)`, which both the daemon gate and the client use. **Wire:** `stuckAfterMs` was added to `UnsavedObserved` (`unsaved.observed` in the three status responses). It is present only when `storeClosing` is there: the remaining time in ms (rounded up, 0 after 30 seconds); otherwise, or if unknown, `null`. It is not included in the revision and is not a confirmation target (`AbandonShown`). `map::unsaved_input` converts the daemon's `ShutdownView::store_closing_since` (start time on the plain clock) using the same `now` as the other elapsed times. The test clock is `Saves::advance_clock`/`BridgeHandle::advance_clock_for_test` under `test-hooks`, and the actual process test ("ipc abandon") moves the clock forward 30 seconds after entering `Closing`. **Client:** `abandon_warning()` treats `storeClosing` as stuck only when `stuckAfterMs == 0`; if there is remaining time, it produces a new `NoAbandon::NotStuckYet(remaining time)`. admin-view's `AppVm::abandon_wait(now)` counts down the remaining time from when the latest state was read (`text::abandon_wait`), and `abandon_allowed` rejects if that value is present (except for a later `internal` suggestion, which is an exception). The GUI shutdown screen and the CLI (`no_abandon`) show the remaining time. **Poison:** Confirming with `Some(shown)` gives `unsavedChanged` if the state is poisoned now, even if the values are the same. **Text:** The abandon end text (console, GUI `ABANDONED`, `ABANDON_COMMITTED`) includes "if the state could not be read, one cannot tell what was not saved" and the guidance to disconnect the network first. `CLOSE_START_TEXT` describes the actual startup order (data directory → admin channel → network services), tells the user to disconnect the network first because network services may already have started, and notes that an emergency block saved in an earlier run remains as is. `recover` calls `exit::recover_forget_started()` right after reading the answer. The window-closing handler writes `RECOVER_CLOSE_TEXT` (examining or waiting for an answer, nothing changed) if that call has not happened yet, and the new `RECOVER_FORGET_CLOSE_TEXT` (FORGET may not have finished) if it has. Both still use code 9. **Lock order:** `abandon_now` takes the connection mutex (`conns.lock_state`) inside the `Saves` mutex. Every block and disconnect that goes through `view_of`, `lock_view_of`, `next_step`, and `ConnectionControl` (inside `Inner`) uses this same order, and `conns.rs` does not call `Saves`, so there is no reverse order (comment added). **Server:** The comparison of committed force/abandon records was extracted as `session::end_repeat` so it can be tested (behavior unchanged), and a test-only `before_commit` hook was also added to the abandon path. **Tests:** bridge-admin (30-second boundary, `Some(shown)` after poison, `NotStuckYet` and its wire values); daemon gate (30 seconds, confirmation after poison, each of blocker, four concerns, and revision, two abandons at the same time, force and abandon at the same time in both directions); admin (`NotStuckYet` before 30 seconds, two sessions confirming at the same time once and replay, `idConflict`, `shutdownFinished`, replay of a new ID); bridge (`cut_off` after poison: connections disconnected, registry, save, discard kept after restart); exit (text); admin-view (remaining time and button). **Remaining:** Even if `recover` was waiting for an answer when the window was closed, the code is 9 (8 would be more accurate, but it is a documented contract, so it is not changed). `idConflict` was tested with `end_repeat`, which the server uses; a test that sends the same ID again over the wire was not done because the typed client cannot choose the ID.

**Device key fingerprint storage (2026-12-03, admin-gui.md 3.3, implementation agent report, before independent review).** Added `DeviceRecord::device_spki_fingerprint: Option<String>`. `PairingManager::sign` puts in `fingerprint::spki_fingerprint` (`sha256:` + base64url(SHA-256(SPKI))) computed from the same public key for which it issued the certificate. This value is the same as what `reserve_approval` compares with the value the owner saw. The storage was raised to schema 2 (storage-rollback-and-acl.md appendix 8). `devicesList` sends the stored value; devices migrated from schema 1 are `null` (shown as "unknown" (알 수 없음)). A value with a wrong format becomes `null` through the existing `Fingerprint::new(..).ok()`.
