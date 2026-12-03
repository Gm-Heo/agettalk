> 상태: **설계안, 미구현** (2026-12-01). 백업 복원 롤백(F1)과 데이터 폴더 권한(F2)의 설계 원문이다. 테스트 결과가 아니며, 구현과 검증이 끝나면 ADR-0004에 반영한다.
> 진행 기준: 결정 1·2는 권장안을 따른다. 결정 3은 G4 전에 소유자가 정하며, 그때까지 외부 접속은 열지 않는다.

# F1/F2 design: rollback detection and data-directory permissions

This was design only: I edited nothing and ran no builds or tests. I never opened `%LOCALAPPDATA%\AGETTALK`; I only read ACLs on its parents, D:\, TEMP and HKCU.

**Re-read before editing.** Line numbers are from 18:16 on 2026-12-01. While I was working, `store.rs` and `db.rs` also changed, not just the pairing files. `store.rs` is now 772 lines and `db.rs` 891. From the parts I re-read and the new function list, the `db.rs` change looks limited to SQLCipher settings and hiding key errors. I did not read those new functions. The schema, rows, audit events and root logic I rely on are unchanged.

## 1. Recommendation

> **대체됨 (2026-12-02):** 이 절의 `--recover`, `REVOKE ALL`, 오래된 사본을 받아들이는 복구 설명은 부록 7-가와 7-나로 대체됐다. 현재 복구는 `agettalk-bridge recover`로 진단만 하고 최신 사본, FORGET, 최신 Bridge 설치 중 하나를 안내한다. 소유자 안내로 옮겨 쓰지 않는다.

1. **F2: check the directory before opening anything in it.** Create new directories with a protected DACL. On every open, check the volume, every ancestor, the data directory and everything in it. Refuse unsafe directories and never change an existing ACL.
2. **F1: keep a small record of the last commit in HKCU.** It holds the store ID, generation and root, protected by DPAPI. It is keyed by the directory's canonical path and updated **after** the DB and the anchor.
3. **On a mismatch, `Bridge::start` returns an error before any socket is bound.** There is no quarantine mode inside the running daemon.
4. **The only way forward is an offline `--recover` command.** After a typed confirmation, it **revokes every device in the restored DB, sets the emergency lock**, then accepts the store. Unlocking and re-pairing are separate steps. If the owner has the newest copy, putting it back also works and needs no re-pairing.

**Why revoke everything instead of keeping a list of revocations outside the directory**
- It needs no second revocation list, merge logic, expiry rule or DB schema change.
- The owner can't keep the wrong device by mistake. If the record is missing, no revocation list would be available anyway.
- A forged confirmation can't restore access. It can only cut access off, so it's a denial of service. With a "keep this device" option, confirming would be worth attacking.
- The cost is re-pairing phones after a detected restore (decision 1 in section 11).

**What it can't detect:** a rollback that also restores HKCU to the matching point, such as a full disk image or VM snapshot. Same-user malware and administrators can also defeat it. No software-only record on the same PC can fix this.

## 2. Current state

| Finding | Where |
|---|---|
| Startup creates the directory with inherited ACLs, then locks it. Any directory holding only the lock file counts as a first run | `crates/bridge-storage/src/store.rs:374-422` |
| The only rollback check is the anchor. Migration and anchor repair follow directly | `store.rs:354`, `:472-481`, and later in `load_existing` |
| Commits go DB, then anchor. `ready()` repairs the anchor **before** the next operation | `store.rs:530-617` |
| An anchor failure returns `AnchorBehind`, so `nothing_written()` is false. The daemon then already does the right thing: `approve` withdraws the device and delivers no certificate | `store.rs:228`, `crates/bridge-daemon/src/bridge.rs:136-195` |
| The store opens before the service socket is bound, so an open error means no listener. Pairing needs a `BridgeHandle` | `bridge.rs:309`, `:318`, `:438` |
| Device rows can't be deleted. Each manifest is freshly sealed with a random nonce, and changed rows and audit entries are re-sealed too. The root also covers the generation and the previous root | `db.rs:376`, `:415-433` |
| Unknown devices are refused, so phones paired after the backup can't connect | `crates/bridge-security/src/registry.rs`, `DeviceRegistry::check` |
| Device certificates last 90 days. Renewal isn't implemented | `crates/bridge-security/src/lib.rs:37-39` |
| `data_dir` has no library default, so tests can't touch the real one. The record location should work the same way | `crates/bridge-daemon/src/config.rs:21-23` |
| The "known limit" test currently expects the rollback to succeed | `crates/bridge-storage/src/store/tests.rs:422` |

**ACLs on this PC (read-only check)**

| Location | Result under the proposed rules |
|---|---|
| `D:\` | Authenticated Users have `0x1301bf` on the root and inheritable Modify. This excludes `FILE_DELETE_CHILD` (`0x40`). **A newly created `D:\agettalk-dev` passes** because its protected DACL blocks inheritance. An existing one that inherited this ACL is refused |
| `D:\Project` | Authenticated Users inherit Modify, including DELETE, so they can rename it. **Anything below it is refused** |
| `C:\`, `C:\Users`, the profile, `AppData`, `AppData\Local` | Pass. `C:\` is owned by TrustedInstaller and lets Authenticated Users add subdirectories; both must be allowed. The AGETTALK directory itself wasn't checked; a store that simply inherits from `AppData\Local` would pass |
| `%TEMP%` | Six unresolved or unfamiliar SIDs have inheritable Modify (I tried to resolve two; neither did). I can't show they're harmless, so `%TEMP%` fails as an ancestor. **The current fixtures would be refused** and must move. Don't weaken the production rule for them |
| `HKCU\Software` | Full control only for the user, SYSTEM and Administrators. RESTRICTED (`RC`) and app packages (`AC`) have read access, so the registry rule must allow reads |

**Related risk outside F2: the program file.** The repo is under `D:\Project`, so `target\...\agettalk-bridge.exe` probably inherits Modify for Authenticated Users too (I didn't check that file). If so, another local user could replace the program, which is worse than F2. **Don't run G4 external tests from this tree.** Use a build in a directory that other users can't modify. The G5 installer needs the same protection.

## 3. Options

**Y** = detected, **N** = missed, **?** = not established. This assumes the store itself is at risk and, for detectors, that the stored value survives unless the scenario says otherwise. Short certificates and "review before serving" aren't detectors, so they're covered below.

| Scenario | **HKCU (chosen)** | Second file in LocalAppData | Credential Manager | Physical TPM NV counter | Owner review at every start |
|---|---|---|---|---|---|
| `bridge.db` + anchor, or whole data directory, copied back | Y | Y | Y | Y | Y |
| File History, Previous Versions or Windows Backup restoring only the data directory | Y | Y | Y | Y | Y |
| File-level restore of all `AppData\Local`, without the user hive | Y | **N** | ? | Y | Y |
| Image of the D: volume only, record on C: | Y | Y | Y | Y | Y |
| System Restore | ? | ? | ? | Y if the store rolls back | Y if the store rolls back |
| Full image including HKCU, or offline restore of the whole profile | **N** | **N** | **N** if its store is included | Y on the same PC and TPM | Y at the next start |
| VM snapshot, powered off | **N** | **N** | **N** | ? (a vTPM may roll back too) | Y |
| VM snapshot including memory | **N** | **N** | **N** | ? (no startup check runs) | **N** (nothing restarts) |
| Another local user | F2 prevents this; otherwise Y | Same, if its location is safe | Y (per-user store) | Y | Y |
| Same-user malware | N | N | N | N: it can forge the DB or use our access | N |
| Roaming profile | HKCU can roam or become stale. Usually a false alarm; matching old data is missed | Expected not to roam; not checked | `LOCAL_MACHINE` credentials are documented as limited to this computer | Per PC | Works |
| AGETTALK reset or reinstall | Kept; an emptied directory is refused until explicitly forgotten | Kept only if cleanup leaves it | Kept | Needs NV index cleanup | No stored value |
| Several stores | One key per canonical path | One file per store | One target per store | One scarce NV index per store | Review each store |
| New PC | Usually blocked by DPAPI; otherwise no matching record, so review | Same if the file isn't copied | Same | Needs provisioning | Review |

**Rejected or not enough alone**
- **Second file:** the simplest option, and it could reuse `fsutil::replace`. But with the default data directory, one `AppData` restore can roll back both copies. Covering that case justifies a small registry module. **If simplicity matters more than that case, this is the best fallback.**
- **Credential Manager:** offers no extra protection against same-user malware. The `CREDENTIALW` page I checked doesn't describe a flush or durability guarantee. I didn't establish where it stores data or whether backups include it.
- **TPM NV counter:** the right kind of protection on physical hardware. But Windows allows only certain TPM 2.0 commands, with separate lists for admins and standard users. Since Windows 10 1809 those lists are fixed in the TPM driver. The docs don't say whether a standard user can define or increment an NV counter, so admin-free use is **unproven**. It would also need NV authorization and quota, crash ordering between the counter and DB, and handling for TPM clear, replacement and vTPMs. Not for G4.
- **Per-start epoch:** an epoch stored in the DB rolls back with it. Requiring review or re-pairing at every start does work without a detector, but blocks unattended start. It still misses memory snapshots.
- **Shorter certificates:** limit exposure but detect nothing, and renewal doesn't exist yet. Once it does, **a restored device could keep renewing, so the 90-day limit would no longer apply**.
- **Serve nothing after a restore until reviewed:** this is a response, so it needs a detector. I use it with the HKCU record.
- **NTFS file IDs, with no outside record:** overwriting a file in place can keep its ID, so this misses the simplest F1 attack.
- **Phones reporting the last generation they saw:** this could help with image and VM rollback, but needs a protocol change. A revoked phone could connect before an honest one reports anything. Consider it only after G5.

**Limit:** detecting a full-state rollback needs a trusted value that doesn't roll back with the PC: monotonic hardware or an outside witness. Even a TPM can't protect against malware that can use the Bridge's own keys and TPM access, and a vTPM may roll back with its VM.

## 4. Record

**Location:** `HKCU\<record_root>\<path_id>`, with REG_BINARY values `A` and `B`.
- The binary sets `record_root` to `Software\AGETTALK\Bridge\Rollback`. The library default is `None`, which refuses to start. Tests use `Software\AGETTALK-Test-<uuid>`.
- `path_id` is lowercase hex of `SHA-256("agettalk-data-dir-v1\0" || UTF-16LE final path)`. Get the path from the verified directory handle using `FILE_NAME_NORMALIZED | VOLUME_NAME_GUID`. This avoids drive-letter changes.
- Moving the directory, renaming it (including letter case), or changing its volume GUID means no matching record. Starting then requires review, or a first run if the directory is empty.

**Contents:** reuse `wrap_key`/`unwrap_key` with a new `KeyPurpose::RollbackRecord`, label `rollback-record`. Its DPAPI entropy is therefore separate too. Add the new case to the `match` at `store.rs:732` as an error. Don't add it to `KEYS`.

```
AGTKEY01 || DPAPI-CurrentUser( "rollback-record" || 0 || store_id[16] || body )
body (82 bytes, exact, big-endian) =
  format u8 = 1 | state u8 (1 = Active, 2 = ReviewPending) | path_id[32]
  | seq u64 | generation u64 | root[32]
```

- Check the label, exact length, state, path ID and store ID. For `ReviewPending`, set generation and root to zero. An authenticated format above 1 means a newer version: refuse, don't review. Anything unreadable counts as damaged.
- **No device data, lock state or timestamps are needed.** The root already covers the device rows and lock state, and recovery always revokes every device and sets the lock.
- **Before the updater ships (G5),** add `highest_counter` and `floor_version` in format 2. On recovery, use the higher value from the DB and record. Otherwise an accepted restore also rolls back downgrade protection. If no record is readable, require a separate update-security decision.

**Keys:** use DPAPI directly, not the sealing key in `db.key`.
- The `db.key` sealing key could authenticate the record after a normal restore because it never rotates. But it can't read the record if the directory is missing or replaced, and copying it adds no protection against replay.
- Microsoft documents that DPAPI adds a MAC. DPAPI blocks other normal users, **but not same-user malware**. Neither key prevents replay of an older valid record. Keeping the record outside the data directory helps only if it isn't rolled back too.
- DPAPI may also work on another PC with a roaming profile, so it doesn't prove which PC this is.

**Why path-based keys:** they identify an emptied directory, and a copied store at a new path can't reuse the original's record. Each path also has its own directory lock, so stores don't share a writer. Checking the store ID catches swapped stores. **Limit:** if both a store and its record are missing, or a new path is empty, it looks like a real first run. That creates a new pin and CA, so old phones aren't trusted.

**Slots and flushing**
- The registry docs describe hive logs and flushing, but not that a single value survives power loss intact. Use two slots, and write to the one that isn't the **last confirmed flushed** record.
- Write with `RegSetValueExW`, then `RegFlushKey`. Only a successful flush confirms the write. If it fails, retry **the same slot**, so the last confirmed record is never overwritten.
- At startup, flush any slots already present before relying on either. They may have been set before a crash but not flushed. If the flush fails, refuse.
- `RegFlushKey` is documented to return only after the hive's data is written to its on-disk store. It's also documented as expensive and blocks changes to the hive. That's fine for rare owner actions. **Future messages (§18) must not use this commit path for every write.**
- Use the highest valid `seq`. **Treat a damaged slot as possibly newer:** if an Active record survives, accept it only when the DB is exactly one linked commit ahead. Otherwise require review. A torn normal write produces that one-commit gap.
- If the DB is at generation 1 and neither slot is usable, delete both values and flush, then write and flush `A`. A crash in between just repeats this step.

**Registry permissions:** on every open, check the final key and each AGETTALK parent below `HKCU\Software`. Check `HKCU\Software` itself too.
- The owner must be the user, SYSTEM or Administrators. No one else may have set-value, create-subkey, create-link, DELETE, WRITE_DAC, WRITE_OWNER or equivalent generic rights. Check inherit-only entries too. Others may have read access.
- Refuse a NULL DACL or an unsupported allow ACE. Never repair permissions automatically. New keys inherit their parent's ACL. If packaging ever moves to MSIX, recheck how it handles the registry.

## 5. Write order and crashes

**For every commit: DB, anchor, record (set, then flush), then report success.** `ready()` must bring both the anchor and record up to date before the next commit, so neither can fall more than one commit behind. During migration, sync both **before and after every step**. Check the record before migration or any other write, including the `initialized` marker and `raise_installed_version`.

Register, revoke, lock and unlock share this order. The existing memory order stays: revoke and lock take effect in memory first; unlock only after storage succeeds. Writing revocations to the record first would only help if it held its own revocation list, which this design doesn't need.

Here `g` is the old generation.

| Process stops, or the step fails | DB / anchor / record | Next start |
|---|---|---|
| Before the DB commit | g / g / g | The old state. A new revocation or lock is lost, **but success was never reported**. If still running, memory stays restricted and the owner sees `NotPersisted` |
| During the DB commit | g or g+1 / g / g | SQLite recovery gives g or g+1; both are handled. While running, the existing `recover()` settles it or reports `Unknown` |
| After the DB, before or during the anchor | g+1 / g, or possibly g+1 / g | Check the link, then repair the anchor and record before serving. The existing `MoveFileExW` power-loss limit still applies |
| After the anchor, before the record | g+1 / g+1 / g | Check the link, then update the record before serving |
| During the record write | g+1 / g+1 / g, torn, or g+1 | A torn slot leaves g, linked to g+1: repair. If g+1 is readable, flush it |
| Record set, not flushed | After a process kill, g+1 is normally visible; after power loss, g or g+1 | Either is accepted; flush before serving |
| Record flushed, success not yet reported | g+1 / g+1 / g+1 | Normal start |
| **After success is reported** | g+1 / g+1 / g+1 | The change is stored in all three places, and any older DB and anchor pair is detected. This relies on the disk honouring flushes and HKCU not being rolled back |

**If the record can't be written while running:**
- Keep returning `AnchorBehind`, but change its message to cover both protection files. Treat it as **saved but not protected**. New restrictions stay active in memory, and further commits are refused until `ready()` succeeds.
- For approvals, `withdraw` also fails for now, so the existing `NotWithdrawn` error applies and no certificate is delivered.
- An unlock may have reached the DB, but memory stays locked. After a restart it may be unlocked, which the owner asked for. If a new lock wins during that write but can't be saved, the owner must see `NotPersisted`, as today.
- If the record can't be read or written at startup, **refuse to start and change nothing to work around it**. Once HKCU works again, a retry repairs a valid one-commit gap without re-pairing.

**Remaining gap:** before success is reported, the record may still point to `g`. If the DB and anchor are put back to `g` then, this isn't detected. Errors must not be shown as success. If several protected commits are lost because storage ignored flushes, starting may require review.

**First run:** build `store.init`, rename it to `store`, load and check it, create the generation-1 record and flush it. Only then write the marker and allow later commits.

| Crash point | Next start |
|---|---|
| Before the rename | `InterruptedFirstRun`, as today. No record exists yet, so deleting only `store.init` still works |
| After the rename, before or during the first record write | Generation 1 with no readable record: create it safely and continue |
| After the record, before the marker | The record matches; recreate the marker |

**Why generation 1 is safe without a record:** it's the initial commit, before any device can be registered. Someone who can remove the record and roll back to it could also delete everything and get a first run. No old device comes back. A **valid** newer record still requires review, which preserves a lock set before the first pairing.

**Crashes during `--recover`:** keep the directory lock from inspection through completion. Check the store, anchor and identity **before the first write**.

| Step | If it stops here |
|---|---|
| 0. Before confirmation | Nothing has changed, so the newest copy can still be put back |
| 1. Write and flush `ReviewPending` to a damaged or missing slot, otherwise the older one | If torn or not flushed, stop. The original mismatch remains, or the next start sees `ReviewPending`; both require review |
| 2. Run migrations, updating only the anchor | `ReviewPending` still blocks startup, even if the DB is now one linked commit ahead |
| 3. Commit all revocations and the lock together, with existing audit events | Either the old state or the full result is stored. Both still require review |
| 4. Update the anchor | Still blocked; `--recover` can repair a one-commit gap and repeat safely |
| 5. Write and flush the new Active record | If it's torn, `ReviewPending` is still the newest valid record, so review is still required. If complete, start with every device revoked and the lock on |

**Implementation trap:** recovery must **never call the normal `ready()` while `ReviewPending` is set**. It would mark the unrevoked DB as trusted before step 3. Use a dedicated recovery commit that can write Active only after the revocation commit and anchor both succeed. Add kill tests at each boundary. This also prevents a migration from turning a review case into a seemingly normal one-commit gap.

If the outcome of step 3 is unknown, report it, exit and leave `ReviewPending` in place. Rerunning must be safe.

## 6. Startup decisions

Order: check the path and ancestors → create missing directories → lock → check everything inside → **check registry permissions and read the record** → classify the directory → open or create the store. No listener can start before this succeeds.

For any row below, refuse if permissions are unsafe, the record can't be accessed, or its format is newer. Don't fall back to a first run or review.

"Record present" includes damaged or `ReviewPending` records.

| Directory or store | Record | Result |
|---|---|---|
| Only the lock file, or a new directory | None | **First run** |
| Only the lock file, or a new directory | Present | **Refuse** with the new `StoreRemoved` error. `--recover` can forget the record after confirmation |
| Marker present, store missing | Any | **Refuse** with `StoreMissing`. Restore a copy, or move the directory away for a reset |
| `store.init` only | Any | **Refuse** with `InterruptedFirstRun`. If a record exists, clearing it later needs explicit confirmation |
| `store` and `store.init`, or other unexpected contents | Any | **Refuse**, as today |
| Missing parts, bad keys, corruption, or a newer schema | Any | **Refuse**, as today. `--recover` can't bypass this |
| DB and anchor don't match or link | Any | **Refuse** with `RolledBack`. Restore a matching pair; the new record must not bypass this |
| Valid generation 1 | None, or no readable slot | **Create the record, then serve** |
| Valid generation above 1 | None, or no readable slot | **Review** |
| Valid store, any generation | `ReviewPending` is the newest valid record | **Review** |
| Valid store, any generation | Different store ID | **Review** |
| Same generation and root | Active, no damaged slot | **Serve** (repair the anchor first if it is one behind) |
| Exactly one generation ahead, and `prev_root` matches | Active, with or without a damaged slot | **Update the anchor and record, then serve** |
| Same generation and root | Active, other slot damaged | **Review**, because the damaged slot could be newer |
| Older, forked, unlinked, or more than one ahead | Active | **Review** |

A copied store at a new path has no record there, so it needs review once past generation 1. Putting the **newest** copy back at the original path works without changes, unless `--recover` has already been confirmed.

## 7. Review, acknowledgement and recovery

> **대체됨 (2026-12-02):** 이 절의 `--recover`, `REVOKE ALL`, 오래된 사본을 받아들이는 복구 설명은 부록 7-가와 7-나로 대체됐다. 현재 복구는 `agettalk-bridge recover`로 진단만 하고 최신 사본, FORGET, 최신 Bridge 설치 중 하나를 안내한다. 소유자 안내로 옮겨 쓰지 않는다.

- **No network:** `Store::open` returns `ReviewRequired`, so there is no `BridgeHandle`, service listener or pairing. A background start exits with an error telling the owner to run `agettalk-bridge --recover [--data-dir PATH]`.
- **`--recover` uses only the storage layer:** it doesn't call `Bridge::start`, open sockets or start CLIs. It shows the path, bridge ID, reason, available generations, lock state, and each device's name, ID, revoked state and expiry. Escape control characters in device names. **Clearly state that the restored list may be incomplete and old names can't be trusted as proof of a device's identity.**
- **Confirmation:** after the warning, the owner types `REVOKE ALL <first 8 hex digits of the DB root>` exactly, in a terminal. There is no `--yes`, environment variable or network API. The lock stays held, so the confirmed state is the state shown. EOF or a wrong phrase changes nothing. Require a terminal to prevent accidental piped input. **It's not a security boundary**, because a program can create its own terminal.
- **Why a remote device can't confirm:** there is no protocol action, listener or bridge-controlled PTY for this store during review. A phone with Full Access through **another** Bridge, or leftover same-user code, might still run the local command. It can revoke devices and lock the store, **but can't restore a device through this flow**. Same-user code can still forge the store directly, which remains outside the threat model. Any future GUI or IPC must be local and follow the same rule.
- **Result:** every device is revoked and the lock is on, even if the restored DB was unlocked. The command doesn't unlock or start the Bridge. The owner later starts it, checks the result, runs `unlock`, and pairs the phones they trust again.
- **Devices paired after the backup:** the restored DB doesn't know them, so it refuses them. They need to be paired again and get a new ID. If a later DB that includes them is restored, its root no longer matches and review revokes them too.
- **How long revocations are kept:** device rows, including revocations, stay in the DB forever, and the outside record has no list to expire. A separate revocation list would need to cover **every certificate issued to the device, including renewals and unknown delivery outcomes**, until the latest expiry plus clock-error margin. Because the clock can go backwards and old DBs can return, never deleting entries would be safer. Ninety days after revocation isn't a safe general rule.
- **Voluntary recovery:** `--recover` must also offer `REVOKE ALL` when the record matches. After an image or VM restore, the owner needs this **before connecting to the network**. It's optional only when nothing is wrong. Normal startup must never show it as optional when review is required.
- **Forgetting a removed store:** this is allowed only for an empty, checked directory (the lock file is fine) that still has a record. Show the path and require `FORGET <first 8 hex of path_id>`. Never use this for a present, incomplete or corrupt store. Delete the record, flush and exit. If flushing fails, report that the outcome is unknown; the next start checks again. A later first run creates a new pin and CA.

### Existing stores, reset and uninstall
- **Existing stores:** generation 1 gets a record automatically. Later generations need one review, so **all phones must be paired again once**. Automatically trusting a missing record would also trust an old backup with no record. The DB schema stays at v1, with no new audit event. Recovery messages go to the console, and the DB uses the existing `DeviceRevoked` and `EmergencyLocked` events. The project has no public release, so this is the best time to make the change (decision 2).
- **Older builds:** they ignore the record. If one makes several changes, the next new build will require review. Never run an old build on an adopted store. This design can't make old builds enforce the new check, and v1 doesn't block them.
- **Reset:** stop the Bridge, move the whole data directory away, run `--recover`, confirm `FORGET`, then start normally. Don't edit the registry by hand.
- **Uninstall:** keep the data and record by default, so reinstalling works at the same path. An explicit "delete all data" option must run as the owning user: stop, verify the directory, delete it, then delete and flush the exact record. If interrupted in between, the next start refuses until confirmed. An elevated uninstaller may be using another account's HKCU.
- **Moving:** moving to another path on the same PC needs review once past generation 1. Moving to another PC remains unsupported. If DPAPI happens to work there, the missing record triggers review. Roaming and mandatory profiles are unsupported. Stale profile state usually causes review, but matching old data can be missed. A temporary profile must not be used for recovery.

## 8. F2 permission rules

### Path and volume
- Accept only a normal absolute drive path such as `X:\dir`. Refuse UNC, `\\?\`, device paths, the volume root, `..`, alternate data streams (`:`) and ambiguous trailing dots or spaces.
- The root must be a fixed drive (`DRIVE_FIXED`) with the **NTFS** name and `FILE_PERSISTENT_ACLS`. Query the opened root with `GetVolumeInformationByHandleW`. Microsoft documents that FAT doesn't enforce ACLs. Refuse FAT, exFAT, network drives, missing volume information and other filesystems, including ReFS until tested. `DRIVE_FIXED` doesn't prove that a disk is internal.
- The opened root's GUID path must be exactly `\\?\Volume{...}\`. **This catches `subst` drives whose real parent directories would otherwise be skipped.** Refuse if no GUID path is available.

### Every existing part of the path, from the root down
- Open each part with `READ_CONTROL | FILE_READ_ATTRIBUTES`, `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT`, and read/write/delete sharing. Query the **opened handle** with `GetSecurityInfo`. Require a directory that isn't a reparse point. If it can't be checked, refuse.
- **The order matters.** Once a parent is safe, only trusted accounts can replace the next name, so it can then be opened safely. Checking only the final path isn't enough.

| Object | Allowed owners | Access allowed to anyone else |
|---|---|---|
| Volume root | User, SYSTEM, Administrators or TrustedInstaller | Anything except `FILE_DELETE_CHILD`, `WRITE_DAC`, `WRITE_OWNER` or generic rights that include them. DELETE on the root is allowed; D:\ needs this. Adding files is also allowed |
| Other parents | Same | Only rights within `0x1200ad` (read, traverse and add subdirectories). This refuses DELETE, DELETE_CHILD, adding files, attribute/EA writes, and DAC or owner changes |
| Data directory and everything inside it | User, SYSTEM or Administrators | **None, not even read.** A reader could open `anchor` without sharing and block its replacement, preventing a revocation from being protected |

ACE rules:
- Compare SIDs, not names. The user comes from the process token; get the TrustedInstaller SID from a tested well-known SID.
- Map generic rights to file rights. Refuse a missing or NULL DACL and any unsupported allow ACE, including object, callback and conditional types. Ignoring deny ACEs is conservative.
- On parents, ignore inherit-only ACEs; the child is checked itself. **In the data directory, count them**, because they affect new files. Allow `CREATOR OWNER` only when it's inherit-only, and allow `OWNER RIGHTS` once the owner is trusted.
- Treat every other SID as untrusted, including unresolved, package and capability SIDs and other groups the user belongs to. Harmless cases may be refused, but the check stays simple and safe. An inherited ACL is fine if its resulting access is safe; don't require a protected DACL on existing directories.

### Creating directories
- Check the deepest existing parent, then create each missing directory with this SDDL (no `O:` owner, so Windows uses the token's default): `D:P(A;OICI;FA;;;<user SID>)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`. Pass it to `CreateDirectoryW`, which applies it at creation on filesystems that support security. **Never create the directory first and then tighten its ACL.**
- If it already exists, don't trust or change it. Open it and apply the same checks, as with a directory planted by another user. Reopen and check each new directory.
- Replace `create_dir_all`. The default directory uses the same code. Directories created below the protected parent inherit its access. Check them after creation too.

### On every open, including `--recover`
- Check the path **before** opening or creating `bridge.lock`. Check the lock file through its own open handle, because a second open may conflict with its sharing mode of 0.
- **Before** reading a key, anchor, journal or DB, list the data directory, `store` and `store.init`, including unknown names. Then check every entry without following reparse points. Require the correct type, owner and DACL. Refuse unexpected directories; regular files must have exactly one hard link (`GetFileInformationByHandle`).
- This includes `bridge.db-journal`, `anchor.tmp` and `initialized.tmp`. A safe leftover file or SQLite journal after a crash must still work. Don't delete suspicious files.
- Check again after creating a store, before reading its keys. Later writes stay safe because only trusted accounts can change the checked path. Normal `File::create`, `fsutil::replace` and SQLite path opens rely on that rule. Keep the directory lock open, but **don't rely on it to prevent directory renames**.

### Loose existing directories
- **Refuse and leave the ACL unchanged.** Name the path, SID and problem. If the directory is empty, the owner can remove it and let AGETTALK create a safe one. Otherwise, choose a safe path or fix every reported entry.
- **Fixing an ACL doesn't cancel handles opened while it was loose.** After a manual fix, restart Windows before using the directory. It must then pass all checks. This doesn't prove nobody changed it before: the existing crypto checks find edits, and the HKCU record or review handles rollbacks. A copy at a new path also needs review once past generation 1.
- A safe ACL can't undo a rollback, deletion or program-file change that already happened.

**TOCTOU claim and limit:** after the top-down checks, an untrusted account has no permission to change a checked parent name or anything in the store. This assumes it has no older handle with those rights. A protected directory created by this code starts with no such handles. SYSTEM, administrators, backup/restore privileges, the same user, and malicious filesystem drivers are out of scope. This doesn't make later path opens atomic against the same user.

### Testing without admin rights
- Run a pure SDDL checker on the real ACLs listed above, plus wrong owners, NULL DACLs, generic rights, inherit-only ACEs and unsupported ACEs. This covers owner cases a normal user can't create.
- In owned scratch directories, test creation and bad DACLs, including read-only access for others. Also test a loose parent, junctions at each level, hard links, an unsafe existing directory, and planted `anchor.tmp`, staging and journal entries. Junctions normally don't need admin rights, but fail the setup clearly if one can't be created. The official `FSCTL_SET_REPARSE_POINT` page mentions a symlink privilege, so test the exact junction method. Skip file symlinks only with a clear "not tested" result.
- Test volume decisions with injected root paths, drive types, filesystem names and flags. Real FAT/exFAT, network, `subst` and second-user attacks need separate manual tests. Creating an account or VHD may need admin rights, but the product never does.

**Moving test fixtures:** put them under `%LOCALAPPDATA%\agettalk-tests\<uuid>`, created by the production directory code, or under an explicit safe `AGETTALK_TEST_ROOT`. Never use the AGETTALK directory. If that root is unsafe, **fail; don't add a bypass**. Use one shared test helper for `store/tests.rs`, the tests in `bridge.rs`, and `bridge-daemon/tests/security.rs`. It must also create and remove its own registry test root. Child processes must receive both paths explicitly. Cleanup must verify the exact generated prefix and never delete a shared or production root. Update INSTALL.md, which says tests only use the system temp directory.

## 9. Implementation steps

Steps 1-5 are sequential. Wait until the other agent's `store.rs`, `db.rs`, `bridge.rs` and `config.rs` changes settle, then read them again. Before step 1 enforces the new directory rules, the fixtures must move; do that as part of step 1.

| # | Work | Files and functions | Who |
|---|---|---|---|
| 1 | **F2 and fixtures.** Add the SDDL checker, volume and path checks, safe creation, and data-directory checks; connect them before and after locking. Return the canonical `path_id` | New `crates/bridge-storage/src/acl.rs`; `fsutil.rs` (`DirLock` handle access); `store.rs` (`open_with_schema`, post-create check, `OpenError::UnsafeDirectory`); `lib.rs`; storage `Cargo.toml`; shared test helper and all three fixture users | senior-coder |
| 2 | **Record module.** Add slots, flush/retry rules, registry permissions, strict decoding, and test-only fault points | New `crates/bridge-storage/src/record.rs`; `protect.rs` (`KeyPurpose`); `store.rs` (`wrap_key`/`unwrap_key` visibility if needed, the `create_store` match); storage `Cargo.toml` | senior-coder |
| 3 | **Use the record during startup and commits.** Pass in `record_root`, read the record before choosing first run, and decide before migration. Sync both protections around each migration, in `ready()` and after commits. Add `ReviewRequired`, `StoreRemoved`, and error messages for both protections | `store.rs` (`StoreOptions::new`, `open_with_schema`, `load_existing`, `raise_installed_version`, `ready`, `sync_anchor` → `sync_protection`, `recover`, `commit`, `create_store`); `handle.rs` only if the API needs it; `config.rs` (`record_root`, `NoRecordRoot`); `bridge.rs` (`store_options`); `main.rs` default root | senior-coder |
| 4 | **Offline recovery.** Inspect while holding the lock; add recovery commits, voluntary revoke-all, `FORGET`, and the terminal command. It must not use `Bridge::start` or the normal `ready()` | `store.rs` or new `crates/bridge-storage/src/recovery.rs`; storage `lib.rs`; new `crates/bridge-daemon/src/recover.rs`; daemon `lib.rs`; `main.rs` (`--recover` mode and startup errors) | senior-coder |
| 5 | **Finish cross-layer tests and review steps 1-4.** Give F2, startup/commit behavior, and recovery separate high-risk reviews before G4 | Storage tests; `bridge.rs` tests; `bridge-daemon/tests/security.rs`; possibly a small process-test helper | senior-coder; reviewer for each slice |
| 6 | **Update docs after behavior is confirmed.** Change the "known limit" text, requirements, test results, gates, recovery steps, and safe dev paths | ADR-0004; RECOVERY; THREAT_MODEL; SECURITY_REQUIREMENTS; SECURITY_TEST_RESULTS; RELEASE_CHECKLIST; INSTALL; G4 comment in `config.rs` | implementer; can draft alongside step 5, but only mark tests passed after they run |

**Dependencies:** no new crate is needed. The installed `windows-sys` 0.61.2 has the likely extra features: `Win32_Security`, `Win32_Security_Authorization`, `Win32_System_Registry` and `Win32_System_Threading`. ACE constants may also need `Win32_System_SystemServices`. I checked that the main API signatures exist but compiled nothing. Keep FFI in small, documented blocks and free the buffers Windows allocates. Never use an ACE's length or SID before validating its bounds.

## 10. Test matrix

Use real DPAPI, files and an isolated HKCU root in integration tests. Existing tests must still pass. **Kill tests don't simulate power loss**, because hive and file caches can survive them.

| Area | Required checks |
|---|---|
| F1 detection | Replace the old "known limit" test: restoring `bridge.db` + anchor, all of `store`, or the whole data directory must block a revoked phone. Also test a restored unlock, fork, changed store ID, two-commit gap, missing record, copied store at another path, and two stores. Putting back the newest copy before confirmation must work |
| No network | With fixed service and pairing ports, `Bridge::start` must fail without opening either. Test a store whose old device was revoked after the backup, and one whose lock was set after it. Recovery must not open a socket |
| Startup | Test every row in section 6. Refusal and review must not write the DB, anchor, marker, schema or record; opening SQLite may still complete normal hot-journal recovery. An authenticated newer format and record access errors must refuse even in an empty directory |
| Slots | Corrupt A, B and both, with the DB equal to, one ahead of, and forked from the surviving record. Cover bad length, purpose, store ID, path ID, state and `seq`; replay valid blobs under another path. Fail set and flush separately, then retry **the same unconfirmed slot** |
| Commit kills | Kill before the DB commit, after it, after the anchor, after record set, after record flush and before success, for **register, revoke, lock and unlock**. Verify each result against section 5. Only an unreported revocation or lock may be missing. No certificate may be delivered before success |
| Live failures | Fail DB, anchor, record set and flush separately. Check memory, reported errors, blocked commits and retry. Cover both approval rollback and a new lock arriving while an unlock can't be protected |
| First run and migration | Kill at every existing init point, after the rename, between deleting damaged slots and writing the first record, between record set and flush, and before the marker. With test schema v2, kill before and after every DB, anchor and record step. Normal crashes must recover without re-pairing |
| Recovery kills | Kill before confirmation, during and after `ReviewPending`, after each migration commit and anchor, before and after the revoke-and-lock commit, after its anchor, and between record set and flush. Startup must remain blocked until the final Active record exists. Then every device must be revoked and the store locked, even if the DB was one linked commit ahead. Rerun after every failure |
| Confirmation | Wrong phrase, EOF, changed code, no terminal, voluntary recovery, and repeat recovery. A device unknown to the backup stays refused, and its later DB triggers review. There is no network confirmation endpoint. Also test a real terminal manually; don't use terminal detection as proof of who confirmed |
| Reset | `FORGET` works only for an empty, checked directory with a record; refuse a marker, staging directory or damaged store. Fail or kill before delete, after delete and after flush. The old pin must not trust the new identity. Test uninstall and reinstall under the same user |
| F2 | Run the tests in section 8, including all real ACL examples. Test read-only leaf access, `AD` on `C:\`, TrustedInstaller ownership, D:\ accepted and D:\Project refused, at both first run and reopen. Plant entries **before** the lock and before key reads. Confirm that refusals don't change the ACL |
| Registry permissions | Use SDDL cases for owner, write, inherit-only and unsupported ACEs, while allowing `RC`/`AC` read access. Also test loose ACLs on an owned test key |

**Revert checks.** Make each change temporarily, confirm that its named test fails, then restore it:
1. Skip the record comparison: F1 detection fails.
2. Write the record before the DB commit: the crash test must report a false rollback.
3. Report success before the record is flushed: the live flush-failure test fails.
4. Let `ready()` skip the record: the two-commit-gap test fails.
5. Ignore a damaged slot when the surviving slot matches the DB: the damaged-newer-slot test fails.
6. Automatically accept a missing record at generation above 1: the missing-record and new-path tests fail.
7. Let an empty directory ignore its record: the removed-store test fails.
8. Use normal `ready()` during recovery: a recovery kill test finds an unrevoked device being served.
9. Keep one restored device active, or don't set the lock: recovery assertions fail.
10. Check only the data directory, follow a junction, allow other-user reads, or use `create_dir_all`: the matching F2 test fails. For `create_dir_all`, use an inheritable loose ACL on an otherwise valid parent. It must not give untrusted accounts non-inherit-only rights that the ancestor rule forbids.

**Unproven Windows behavior: test before making claims**

| Question | How to test |
|---|---|
| Does System Restore roll back HKCU, the store, or both? Microsoft says it restores the registry and that Vista and later save a copy of the volume, but doesn't settle the user hive and store behavior. It also warns against registry data that blocks apps after a restore | In a disposable VM, create a restore point, then revoke and lock. Restore, record both states, and confirm the offline recovery path works. Until then, **don't claim System Restore detection** |
| Do slots and flushes survive power loss? | Cut VM power at each write boundary, **without restoring a snapshot**. Repeat with disk caching on and off. This tests tolerance, not a universal guarantee |
| What do real backup tools restore? | Test Windows Backup, File History, Previous Versions, whole-AppData, D:-only, and full-image restores. For each, note whether HKCU was included |
| Roaming, mandatory and temporary profiles, and reset/reinstall | Test each on separate accounts or VMs. Check for stale records and which HKCU uninstall uses. Until then, don't support those profile types |
| Reparse changes on non-empty directories or the volume root | The page I checked doesn't say whether the directory must be empty. Non-root parents already refuse the relevant write rights. Test a loose **root** from a second account in a VM; if it can be changed, tighten the rule |
| Handles opened before an ACL was tightened | Use a second account to open handles for writing, renaming and changing permissions, then tighten the ACL. Confirm that a restart clears them |
| Hard links and real second-user access | From a second account, try planting, renaming, deleting, hard-linking, and blocking `anchor` by opening it without sharing. SDDL tests alone don't prove these attacks fail |
| Drive edge cases | Test `subst`, mapped, mounted-folder, USB fixed/removable, ReFS and real FAT/exFAT volumes. Check the returned types and GUID paths |
| TPM NV as a standard user | Only if decision 3 asks for it: test define, read, increment and clear on physical PCs, plus vTPM snapshots. **Don't assume it needs no admin rights** |

## 11. Gates, remaining risks and decisions

**Before G4 external binds or tests:** finish steps 1-5 and all automated tests, then update the docs. Also complete:
- A real second-user F2 test and the System Restore test. If System Restore misses rollback, document that clearly; it doesn't block G4 by itself if decision 3 accepts it.
- A data-directory restore with a once-trusted phone revoked after the backup. Confirm that the phone can't reach either listener.
- Running the tested program from a directory other users can't modify.

Don't change `G4_GATE_PASSED` as part of this work. The other G4 tests still apply.

**By G5:**
- Broader backup, power-loss, reset and profile tests.
- A safe installer location and same-user cleanup. Local GUI/IPC must not add a "keep device" option or remote confirmation.
- Update rollback fields in the record **before the updater ships, if that happens earlier**.
- Before certificate renewal ships, set a limit based on the original pairing date or another non-renewable limit. Otherwise an undetected restored phone could renew indefinitely. The current 90-day limit also assumes the PC clock is correct.
- TPM or phone witnesses are optional research, not G5 requirements unless the owner decides otherwise.

**Remaining risks**
- HKCU and the store can roll back together, and a memory snapshot can skip startup checks. **Today, an undetected restored phone has access until its certificate expires, at most 90 days from issue with a correct clock. A lost lock has no such limit.** Unlocked pairing still needs local approval.
- Same-user malware, administrators and SYSTEM can bypass this. A change whose success wasn't reported may be lost. Storage that ignores flushes can cause review or, if all copies roll back together, a missed rollback.
- If both a store and its record are removed, it looks like a first run. Old phones don't trust its new identity, but local audit and update history are lost. An old build also ignores the new checks.
- HKCU problems can stop startup. Once fixed, normal one-commit gaps recover without re-pairing. A missing or stale record may require revoking everything. Recovery can also let same-user code cause a denial of service, but not restore a phone.
- Refusing unresolved, package and capability SIDs may reject safe directories. The error should name the SID instead of granting an exception.

**Product owner decisions**
1. **After a detected restore, should every phone need pairing again?** I recommend yes. Keeping selected phones needs an outside revocation list, retention and merge rules, and stronger confirmation. Without a readable record, it still wouldn't be safe.
2. **Is it OK to pair all phones again once when existing stores adopt this?** I recommend yes before release. Automatic adoption would mean trusting the current DB without proof that it is the newest.
3. **Is it acceptable for G4 that a full image or VM restore may go undetected?** I recommend accepting this only with the disconnect-and-`REVOKE ALL` steps below. If not, choose owner review at every start, which prevents unattended startup and still misses memory snapshots. The other choice is delaying G4 for a proven hardware or outside witness, which may conflict with the no-admin rule.

If any answer changes, revisit the design before coding. Decisions 1 and 2 affect the record and recovery format. Decision 3 doesn't block steps 1-4, but must be settled before G4.

## 12. Proposed document text

> **대체됨 (2026-12-02):** 이 절의 `--recover`, `REVOKE ALL`, 오래된 사본을 받아들이는 복구 설명은 부록 7-가와 7-나로 대체됐다. 현재 복구는 `agettalk-bridge recover`로 진단만 하고 최신 사본, FORGET, 최신 Bridge 설치 중 하나를 안내한다. 소유자 안내로 옮겨 쓰지 않는다.

Use this text only after the code and listed tests are done. Until then, mark it as planned. Keep the old warnings in place, and don't list tests as passed until they run.

### ADR-0004: new section; replace the old rollback row and ACL limit

> ## 디렉터리 밖의 롤백 기록
>
> `bridge.db`와 `anchor`를 함께 예전 사본으로 바꾸는 것을 찾기 위해 마지막 커밋을 HKCU에도 기록한다. 기록은 데이터 디렉터리의 정규 경로(볼륨 GUID 기준)마다 따로 두며, store id·경로 id·상태·순번·generation·root를 DPAPI CurrentUser로 보호한다. `db.key`의 키는 쓰지 않는다. 그 키로도 복원된 store의 기록을 인증할 수 있지만, 디렉터리가 없어지면 기록을 읽을 수 없고 재생 공격도 막지 못하기 때문이다. DPAPI는 같은 사용자로 실행되는 악성 코드를 막지 못한다.
>
> 쓰기 순서는 **DB → anchor → HKCU 기록(쓰기 후 flush) → 성공 보고**다. 다음 커밋 전에 anchor와 기록을 모두 최신으로 맞춘다. DB가 기록보다 정확히 한 세대 앞서고 `prev_root`가 이어질 때만 정상적인 중단으로 보고 복구한다. 기록은 두 슬롯에 번갈아 쓴다. 손상된 슬롯은 더 최신이었을 수 있다고 본다. 마이그레이션도 단계마다 같은 규칙을 따른다.
>
> 그 밖의 불일치가 있거나 generation이 1보다 큰데 읽을 수 있는 기록이 없으면 `ReviewRequired`로 거부한다. **서비스와 페어링 listener를 모두 열지 않는다.** generation 1에 읽을 수 있는 기록이 없으면 기록을 새로 만든다. 이때는 등록된 기기가 없으며, 기록과 store를 모두 지울 수 있는 사람은 어차피 첫 실행을 만들 수 있기 때문이다. 빈 디렉터리에 기록이 남아 있으면 첫 실행으로 보지 않는다. 안전하지 않은 권한, 접근 오류, 더 최신 형식의 기록은 검토로 넘기지 않고 시작을 거부한다. DB와 `anchor`의 불일치 등 기존 store 검사의 실패도 우회하지 않는다.
>
> 소유자가 로컬 `--recover`에서 확인 문구를 입력하면 먼저 `ReviewPending`을 저장한다. 그다음 **복원된 DB의 모든 기기를 폐기하고 긴급 차단을 켜는 변경을 한 번에 커밋한다.** anchor까지 갱신한 뒤에만 정상 기록으로 바꾼다. 중간에 멈추면 다시 검토해야 한다. 확인만으로 차단이 풀리거나 Bridge가 시작되지는 않는다. 백업 이후 페어링한 기기는 DB에 없으므로 계속 거부된다. 폐기 기록은 DB에서 삭제하지 않는다. HKCU에는 폐기 목록을 두지 않으므로 따로 정할 보관 기간도 없다.
>
> **한계:** HKCU까지 같은 시점으로 돌아간 디스크 이미지·VM 스냅샷·오프라인 프로필 복원은 탐지하지 못한다. 메모리를 포함한 VM 스냅샷은 시작 검사를 거치지 않을 수 있다. System Restore에서의 동작은 시험 결과가 나오기 전까지 탐지한다고 주장하지 않는다. 같은 사용자로 실행되는 악성 코드와 관리자는 범위 밖이다. 로밍·필수·임시 프로필은 지원하지 않는다. 성공을 보고하기 전의 변경은 저장되지 않았을 수 있다. flush를 지키지 않는 저장 장치도 보장하지 않는다. 이런 전체 상태의 롤백을 탐지하려면 함께 되돌아가지 않는 신뢰할 수 있는 하드웨어나 외부 기록이 필요하다. vTPM은 VM과 함께 되돌아갈 수 있다.
>
> 업데이트 기능을 배포하기 전에 이 기록에 업데이트 롤백 방지 값도 추가해야 한다. 인증서 갱신을 도입하기 전에는 갱신을 반복해도 넘을 수 없는 최대 기간을 정해야 한다. 빈번한 메시지 저장에는 이 커밋 경로를 쓰지 않는다.
>
> ## 데이터 디렉터리 권한
>
> 새 디렉터리는 현재 사용자, SYSTEM, Administrators만 접근할 수 있는 보호된 DACL로 **생성과 동시에** 만든다. 열 때마다 로컬 고정 NTFS 볼륨인지와 ACL 지원 여부를 확인하고, 볼륨 루트부터 모든 상위 폴더를 차례로 검사한다. `subst`, 네트워크 경로, reparse point는 거부한다. 다른 계정이 상위 폴더의 이름·권한·항목을 위험하게 바꿀 수 있어도 거부한다. 데이터 디렉터리 안의 모든 항목은 소유자, DACL, reparse point를 검사하고 파일의 하드 링크 수도 확인한다. 다른 계정에는 **읽기 권한도 허용하지 않는다.** 파일을 공유 없이 열어 anchor 갱신을 막을 수 있기 때문이다. 기본 위치와 `--data-dir`에 같은 규칙을 적용하며, HKCU 기록 키의 쓰기 권한도 확인한다.
>
> 안전하지 않은 기존 ACL은 **바꾸지 않고 시작을 거부한다.** 상위 폴더부터 검사하므로 신뢰하지 않는 계정은 검사한 경로를 바꿀 권한이 없다. 단, ACL을 고치기 전에 열린 핸들은 계속 유효할 수 있으므로 수동으로 고친 뒤 Windows를 다시 시작해야 한다. 관리자와 같은 사용자는 막지 못한다. 실행 파일도 다른 사용자가 수정할 수 없는 위치에 두어야 한다.

Replace these parts of ADR-0004:
- **Old rollback row:** `bridge.db`와 `anchor`만 함께 복원하면 HKCU 기록과 달라 시작을 거부한다. HKCU도 같은 시점으로 돌아가면 탐지하지 못한다.
- **"Known limit" test text and the paragraph after it:** refer to the new detection test. Also update the anchor-failure text for both protections and remove the claim that only TPM can stop the F1 attack.
- **First-run text:** "lock file only" also requires **no HKCU record**. The limit applies only when both are gone, or when the path is new and empty.
- **Existing stores:** generation 1 gets a record automatically. For later generations, the owner runs `--recover` and pairs all phones again.
- **Other text to update:** remove statements that ACLs are unchecked, and add the new order and failure results to the write-order table. Replace the `AnchorBehind` explanation with "DB saved, but a protection file wasn't updated."

In THREAT_MODEL T29, describe HKCU detection and its full-rollback limit. Update T30 for an empty directory with a remaining record. Add T31 for another local user changing the data directory, with F2 as the defense. Add SEC-DATA-09 and SEC-DATA-10, checking that those IDs are still unused, and update SEC-REVOKE-04. Record only tests that actually ran.

### RECOVERY.md: replace the backup/restore and start-over sections

> ## 백업과 복원
>
> - 백업하기 전에 Bridge를 종료하고 데이터 디렉터리 **전체**를 복사한다. 다른 PC나 다른 경로로 옮기는 용도로는 쓰지 않는다. 레지스트리 기록을 직접 복사하거나 지우거나 되돌리지 않는다.
> - **복원하기 전에 PC의 네트워크를 끊고 Bridge 자동 실행을 끈다.** Bridge를 종료한 상태에서 같은 시점의 파일 전체를 원래 경로에 복원한다. 파일을 섞지 않는다.
> - `ReviewRequired`가 표시되면 서비스와 페어링이 모두 꺼진 상태다. **더 최신인 정상 사본이 있으면 먼저 그 사본을 전체 복원한다.** 확인 문구를 입력하기 전이라면 최신 사본을 되돌려 다시 페어링하지 않고 시작할 수 있다.
> - 최신 사본이 없으면 PC에서 직접 `agettalk-bridge --recover`를 실행한다. 사용자 지정 경로를 쓴다면 같은 `--data-dir`도 지정한다. 목록에는 백업 이후의 기기나 변경이 빠져 있을 수 있다. 화면에 나온 `REVOKE ALL <코드>`를 정확히 입력하면 **모든 기기가 폐기되고 긴급 차단이 켜진다.** 이후에는 예전 상태로 되돌릴 수 없다. 완료 메시지가 나오지 않으면 같은 명령을 다시 실행한다.
> - 완료되면 Bridge를 시작해 모든 기기가 폐기되고 긴급 차단이 켜졌는지 확인한다. 준비가 되면 `unlock`을 실행하고 필요한 휴대폰만 다시 페어링한다. 원격 기기로는 이 과정을 승인할 수 없다.
> - **디스크 이미지, VM 스냅샷, System Restore, Windows 프로필 전체를 복원했다면 Bridge가 정상이라고 표시해도 네트워크를 연결하기 전에 `--recover`를 실행하고 `REVOKE ALL`을 입력한다.** 레지스트리까지 함께 되돌아가면 Bridge가 복원을 알아차리지 못할 수 있다. 메모리를 포함한 VM 스냅샷은 실행 중인 Bridge를 그대로 되살릴 수 있다. 복원된 VM은 네트워크를 끊은 채 열고, Bridge부터 종료한 뒤 `--recover`를 실행한다. 끝날 때까지 네트워크를 연결하지 않는다.
> - 임시 Windows 프로필로 로그인했다면 `--recover`를 실행하지 않는다. 원래 프로필로 로그인해 다시 시도한다. 로밍 프로필과 필수 프로필은 지원하지 않는다.
> - `does not match its rollback anchor`가 나오면 `--recover`로 건너뛸 수 없다. 같은 시점의 `store` 전체를 복원한다. 손상된 store나 파일이 빠진 store도 마찬가지다.
> - 롤백 기록을 읽거나 저장할 수 없다면 데이터나 레지스트리를 지우지 말고 HKCU의 권한과 저장 공간 문제를 해결한 뒤 다시 시작한다. 정상적인 중단이었다면 다시 페어링하지 않아도 자동으로 복구된다.
> - `saved, but ... could not be updated`가 나오면 변경은 DB에 저장됐지만 롤백 보호가 완료되지 않은 것이다. **재시작하기 전에 원인을 해결하고 같은 작업을 다시 시도한다.** 성공 메시지가 나오기 전에는 완료된 것으로 보지 않는다.
>
> ## 안전하지 않은 데이터 디렉터리
>
> Bridge는 안전하지 않은 폴더 권한을 자동으로 고치지 않는다. 오류에 나온 경로, SID, 이유를 확인한다. 비어 있는 폴더라면 삭제한 뒤 Bridge가 다시 만들게 하거나, 안전한 다른 경로를 쓴다. 상위 폴더가 안전하지 않으면 하위 폴더의 권한만 고쳐서는 안 된다. 기존 데이터가 있으면 먼저 백업하고 모든 항목의 권한과 소유자를 고친다. **다른 사용자가 이미 열어 둔 파일이나 폴더가 있을 수 있으므로 권한을 고친 뒤 Windows를 다시 시작한다.** 그 뒤에도 거부되면 사용하지 않는다. 권한을 고쳐도 이미 일어난 변조나 삭제는 되돌릴 수 없다. FAT/exFAT, 네트워크 드라이브, `subst` 드라이브, 링크나 junction이 포함된 경로는 지원하지 않는다.
>
> ## 처음부터 다시 시작
>
> 1. Bridge를 종료하고 데이터 디렉터리 **전체**를 안전한 곳으로 옮긴다.
> 2. 같은 경로로 `agettalk-bridge --recover`를 실행한다. 저장된 롤백 기록이 있으면 화면에 나온 `FORGET <코드>`를 입력한다. 파일이나 폴더가 남아 있으면 이 작업은 거부된다. 레지스트리를 직접 수정하지 않는다.
> 3. Bridge를 정상적으로 시작해 `FIRST RUN`이 표시되는지 확인한다. 새 신원(pin, Device CA)이 만들어지므로 모든 휴대폰을 다시 페어링해야 한다. 긴급 차단, 감사 로그, 업데이트 롤백 방지 상태도 초기화된다.
>
> 기본 제거에서는 데이터와 롤백 기록이 유지된다. 데이터까지 모두 지우려면 Bridge를 사용한 Windows 계정에서 삭제해야 한다. 중간에 멈췄다면 위 순서로 정리한다.
>
> **기존 store를 새 버전으로 업데이트할 때:** 이미 변경이 저장된 store(generation 2 이상)라면 처음 시작할 때 `--recover`를 실행하고 휴대폰을 한 번 다시 페어링해야 한다. 예전 버전의 Bridge로 다시 열지 않는다. 예전 버전은 새 보호 기능을 적용하지 않는다.

Update the situation table to match. Keep the existing steps for an interrupted first run, with one addition: if deleting **only** `store.init` later causes a "store removed" error, use `FORGET`. Keep the note that secure deletion isn't guaranteed. Remove the old advice to check the device list after restore and to move only the data directory for a reset.

INSTALL.md should say: 새로 만드는 `D:\agettalk-dev`는 현재 PC의 ACL에서 규칙상 허용된다. 하지만 `D:\Project` 아래의 데이터 디렉터리는 거부되며, 그 아래에서 실행한 프로그램으로 외부 접속을 시험해서는 안 된다. Keep this marked as planned until tested. Also explain the new safe test root and the isolated HKCU test key.

## 13. Sources

I checked these Microsoft pages:
- [RegFlushKey](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regflushkey), [RegCreateKeyExW](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regcreatekeyexw) and [registry hives](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives): flushing, inherited key ACLs and hive files. They don't promise that one value survives power loss intact.
- [CryptProtectData](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata): DPAPI's MAC, normal user/computer limits, and the roaming exception.
- [CREDENTIALW](https://learn.microsoft.com/en-us/windows/win32/api/wincred/ns-wincred-credentialw) and [TPM command blocking](https://learn.microsoft.com/en-us/windows/win32/tbs/command-blocking): credential persistence and TPM command limits. Neither proves the missing durability or standard-user NV behavior.
- [User profiles](https://learn.microsoft.com/en-us/windows/win32/shell/about-user-profiles), [restoring the system](https://learn.microsoft.com/en-us/windows/win32/sr/restoring-the-system) and [System Restore monitoring](https://learn.microsoft.com/en-us/windows/win32/sr/monitoring-the-system): `NTuser.dat` is HKCU, and roaming profiles sync at logoff. They also cover registry replacement and volume copies, but not the user-hive question above.
- [File security](https://learn.microsoft.com/en-us/windows/win32/fileio/file-security-and-access-rights), [file rights](https://learn.microsoft.com/en-us/windows/win32/fileio/file-access-rights-constants), [object owners](https://learn.microsoft.com/en-us/windows/win32/secauthz/owner-of-a-new-object) and [CreateDirectoryW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createdirectoryw): default ACLs, rights, owners' implicit WRITE_DAC, and applying an ACL at creation.
- [CreateFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew), [GetFinalPathNameByHandleW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfinalpathnamebyhandlew) and [GetVolumeInformationByHandleW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getvolumeinformationbyhandlew): directory handles, no-follow opens, sharing, GUID paths and ACL support. SMB has no volume GUID paths or volume information.
- [Hard links and junctions](https://learn.microsoft.com/en-us/windows/win32/fileio/hard-links-and-junctions) and [FSCTL_SET_REPARSE_POINT](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_set_reparse_point): link behavior and the documented reparse privilege. They don't answer the non-empty-directory question.

I didn't check the docs for exact hard-link permissions, handles kept after ACL changes, AppContainer ACL rules, GetDriveTypeW return values, or whether Local AppData roams. I also didn't check the docs for registry ACL/link details, uninstall accounts, MSIX, or every API error. Where behavior matters, the design refuses conservatively or requires testing. The implementer must check the docs for each remaining API before using it. Nothing here proves how Windows behaves until the tests run.

## Relevant files

Code:
- `D:\Project\prj_agettalk\crates\bridge-storage\src\store.rs`
- `D:\Project\prj_agettalk\crates\bridge-storage\src\store\tests.rs`
- `D:\Project\prj_agettalk\crates\bridge-storage\src\db.rs`
- `D:\Project\prj_agettalk\crates\bridge-storage\src\protect.rs`
- `D:\Project\prj_agettalk\crates\bridge-storage\src\fsutil.rs`
- `D:\Project\prj_agettalk\crates\bridge-storage\src\handle.rs`
- `D:\Project\prj_agettalk\crates\bridge-storage\src\lib.rs`
- `D:\Project\prj_agettalk\crates\bridge-storage\Cargo.toml`
- `D:\Project\prj_agettalk\crates\bridge-security\src\registry.rs`
- `D:\Project\prj_agettalk\crates\bridge-security\src\safe_path.rs` (existing no-follow and final-path code to use as a reference; it doesn't check ACLs)
- `D:\Project\prj_agettalk\crates\bridge-daemon\src\bridge.rs`
- `D:\Project\prj_agettalk\crates\bridge-daemon\src\config.rs`
- `D:\Project\prj_agettalk\crates\bridge-daemon\src\main.rs`
- `D:\Project\prj_agettalk\crates\bridge-daemon\src\lib.rs`
- `D:\Project\prj_agettalk\crates\bridge-daemon\tests\security.rs`

Docs:
- `D:\Project\prj_agettalk\docs\adr\0004-db-encryption-and-keys.md`
- `D:\Project\prj_agettalk\docs\RECOVERY.md`
- `D:\Project\prj_agettalk\docs\INSTALL.md`
- `D:\Project\prj_agettalk\docs\RELEASE_CHECKLIST.md`
- `D:\Project\prj_agettalk\docs\security\THREAT_MODEL.md`
- `D:\Project\prj_agettalk\docs\security\SECURITY_REQUIREMENTS.md`
- `D:\Project\prj_agettalk\docs\security\SECURITY_TEST_RESULTS.md`

Proposed new files (not created):
- `D:\Project\prj_agettalk\crates\bridge-storage\src\acl.rs`
- `D:\Project\prj_agettalk\crates\bridge-storage\src\record.rs`
- `D:\Project\prj_agettalk\crates\bridge-storage\src\recovery.rs` (optional)
- `D:\Project\prj_agettalk\crates\bridge-daemon\src\recover.rs`
---

# 부록: 1·2단계 리뷰 후 결정 (2026-12-01, 구현 전)

본문과 다르면 이 부록을 따른다.

- **generation 1의 `prev_root`:** 0이 아니라 실제 초기 DB의 빈 index 해시다. 0이 아니면 거부하던 조건을 없애고, 실제로 초기화한 DB의 값으로 시험한다.
- **순서를 타입으로 강제:** 경로 검사 → 잠금 → 폴더 내용 검사 → 기록 읽기 순서를 API로 강제한다. 검사한 디렉터리만 잠글 수 있고, 내용 검사가 끝나야 기록을 열 수 있어야 한다. 잠금 파일은 링크를 따라가지 않고 연다.
- **이어진 커밋만 기록:** `advance`는 다음 generation이고 `prev_root`가 확인된 root와 같을 때만 허용한다. `UpdateRecord`와 `CreateRecord`에는 판단에 쓴 사실을 담아, 다른 값으로 기록할 수 없게 한다. `finish_review`는 실제 store id를 받아 비교한다.
- **DB 커밋 후 기록에 실패:** 항상 "저장됨, 보호 정보가 늦음"(`AnchorBehind`)으로 변환한다. `NotSaved`로 변환할 수 없게 하고, 재시도해도 소용없는 오류를 구분한다.
- **시작 중의 커밋:** 마이그레이션의 각 단계와 `raise_installed_version` 전후에도 anchor와 기록을 차례로 맞춘다. 모든 경계에서 강제 종료를 시험해, 정상적인 중단이 복구 요청으로 이어지지 않게 한다.
- **FORGET:** 빈 디렉터리와 남은 기록을 확인한 결과로만 만들 수 있는 허가 값과, 사용자가 입력한 코드가 있어야 한다. 삭제 직전에 잠금을 유지한 채 다시 확인한다.
- **DPAPI 오류:** 문서와 실제 시험으로 blob 손상임을 확인한 오류만 손상으로 본다. 그 밖의 오류와 모르는 오류는 모두 시작을 거부한다. 일시적인 장애 때문에 모든 기기를 폐기하게 해서는 안 된다.
- **너무 큰 기록:** 더 새로운 형식일 수 있으므로 손상이 아니라 거부로 처리하고, 절대 지우지 않는다.
- **서로 모순되는 정상 슬롯:** 같은 사용자가 조작한 뒤 복구 중 정전까지 발생하면 검토가 필요한 상태가 사라질 수 있다. 같은 사용자의 조작은 범위 밖이므로 한계로 문서화한다.
- **부작용:** 볼륨 GUID가 바뀌는 복제·이미지 작업을 하면 검토가 필요하고, ReFS·Dev Drive·junction 프로필은 거부된다. 오류 메시지와 RECOVERY.md에 설명한다. 레지스트리 하위 키를 만들 때 필요한 권한도 문서와 실제 동작을 확인한다.

## 부록 2: DPAPI 실측 후 결정 (2026-12-01, 구현 전)

- **근거:** Microsoft 문서는 특정 오류 코드로 변조를 판단하지 말라고 한다. 이 PC에서도 손상된 blob이 여러 오류를 반환했고, 일부는 복호화에 성공했다. 따라서 **어떤 DPAPI 오류도 손상의 증거로 쓰지 않는다.**
- **형식:** 롤백 기록 전용 형식 `AGTREC01 || SHA-256("agettalk-rollback-record-checksum-v1\0" || blob) || blob`을 쓴다. `blob`은 순수한 DPAPI blob이며 안쪽의 purpose, store id, 본문 형식은 바꾸지 않는다. key 파일이 쓰는 `AGTKEY01` 형식도 바꾸지 않는다. 아직 실제로 저장된 롤백 기록이 없으므로 이전 형식을 지원하지 않는다. 전체 크기 상한은 4096바이트로 유지한다.
- **검사값의 의미:** 실수로 손상된 데이터(정전으로 잘린 기록 등)를 찾는 용도이며, 인증이나 변조 방지가 아니다. 검사값이 맞아도 DPAPI와 안쪽 검사를 모두 통과해야 한다.
- **손상으로 판단하는 경우:** `REG_BINARY`로 전체를 읽었고 크기 상한을 넘지 않으며, (a) `AGTREC`로 시작하지 않거나 8바이트보다 짧은 경우, (b) `AGTREC01`이지만 검사값이 없거나 맞지 않는 경우, (c) 검사값과 DPAPI 검증을 모두 통과했지만 다른 경로에 속한 기록인 경우다. 손상된 슬롯에는 기존 §6 규칙을 적용한다. 더 최신 기록이었을 수 있으므로 검토나 안전한 복구를 거치며, 그대로 정상으로 보지 않는다.
- **거부하는 경우:** 검사값은 맞지만 DPAPI가 실패한 경우, `AGTREC` 뒤의 버전을 모르는 경우, 크기 초과, 잘못된 registry 타입, 읽기 오류, 알 수 없는 안쪽 형식. 모두 기록을 바꾸거나 지우지 않고 시작을 거부하며, 복구 명령으로도 건너뛸 수 없다.
- **앞으로의 모든 형식에 적용하는 고정 규칙:** 롤백 기록은 항상 `REG_BINARY`이고 `AGTREC`로 시작하며 8바이트 이상이다. 그다음 2바이트는 버전이다. 새 버전은 이 값을 바꿔야 한다. 이 규칙을 바꾸면 이전 버전이 새 기록을 손상으로 오해해 지울 수 있다.
- **한계:** 정전으로 버전 2바이트만 바뀌면 손상과 새 버전을 구분할 수 없어 시작을 거부한다. 같은 사용자의 변조는 막지 못한다. 실제 정전은 아직 시험하지 않았다.

### 3단계에서 꼭 지킬 것
- 첫 쓰기 전에 DB, anchor, 키, 신원 검사를 **모두** 마친다. 현재 `load_existing`은 신원 검사 전에 마이그레이션과 anchor 복구를 하므로 나눠야 한다.
- `catch_up`은 커밋 전에, `advance`는 커밋과 anchor 갱신 후에만 호출한다. 호출하는 곳마다 리뷰한다. 자신의 커밋 뒤에 `catch_up`을 호출하면 이미 저장된 변경을 저장되지 않았다고 보고할 수 있다.
- `Store`에서 `RecordStore`는 마지막 필드로 두어, DB를 닫은 뒤 잠금이 풀리게 한다. daemon의 "다시 시도" 안내가 다시 시도할 수 없는 오류에는 나오지 않게 한다.
- `begin_review`는 실제 `Review` 판단과 소유자가 입력한 확인 코드가 모두 있어야 호출할 수 있게 한다. 일치하는 기록에서도 소유자가 원할 때 모든 기기를 폐기하는 경우(§7)는 `Serve` 판단과 확인 코드로 만든 별도 허가만 쓴다. `Refuse`에서는 절대 진행하지 않는다.

## 부록 3: 검사값 리뷰 후 결정 (2026-12-01, 구현 전)

리뷰에서는 일시적인 DPAPI 오류나 새 형식을 손상으로 잘못 판단하는 경로를 찾지 못했다. 저장소에 연결하려면 다음을 해결해야 한다.

**3단계 전 또는 함께**
- `StoreError`에 **다시 시도해도 소용없는 오류인지**를 타입으로 전달한다. daemon은 그런 오류에 "다시 시도"를 안내하지 않고 추가 쓰기를 막는다. 긴급 차단과 폐기의 메모리 적용은 막지 않는다.
- 저장소와 daemon의 시험이 안전한 시험용 폴더와 고유한 HKCU 키를 함께 쓰도록 `test-hooks` 도우미를 만든다. 시험 폴더는 `AGETTALK_TEST_ROOT`로 **반드시 지정**하며, C로 자동 전환하지 않는다. 롤백 기록의 장애 시험도 daemon에서 할 수 있게 한다. 출시 빌드에는 포함하지 않는다.
- 먼저 쓰기 없이 DB, anchor, 키, 신원을 모두 확인하고 `decide`를 한 번 호출한다. 그다음 anchor 복구, 롤백 기록, 마이그레이션, marker 순서로 진행한다. 쓰기 전후로 `decide`를 다시 호출하지 않는다. `ready()`에서는 anchor를 맞춘 뒤 `catch_up`, 커밋에서는 anchor를 갱신한 뒤 `advance`를 호출한다. 별도 marker 확인과 `InUse`, `NotAbsolute` 오류를 유지한다. 잠금 파일을 두 번 잠그지 않고, `RecordStore`는 `Store`의 마지막 필드로 둔다.
- 빈 DPAPI blob은 쓰기 전에 거부한다. 읽은 값이 검사값은 맞지만 blob이 비어 있다면 계속 손상으로 본다. 부록 2의 손상 조건 (b)에 이 예외를 추가한 것이다.
- `update`, `catch_up`, `advance`도 쓰기 직전에 대상 슬롯을 다시 읽는다. 새 버전이나 알 수 없는 값, 읽기 오류, 더 높은 `seq`가 보이면 덮어쓰지 않는다. 이 검사와 쓰기는 원자적이지 않다. 같은 사용자의 변조를 막는 기능도 아니다.
- 3단계만 적용하면 generation 2 이상의 개발용 저장소는 열 수 없고 복구할 방법도 없다. 실제 데이터 폴더는 아직 없지만, **3단계와 4단계를 모두 검증하기 전에는 배포하거나 실제 데이터에 쓰지 않는다.**

**4단계 전**
- `begin_review`는 실제 `Review` 판단과 확인 코드, 또는 `Serve`에서 소유자가 요청한 경우의 별도 허가와 확인 코드로만 호출할 수 있다. `finish_review`는 **모든 기기 폐기와 차단을 한 번에 저장한 커밋의 증거**가 있어야 한다. 마이그레이션만으로는 완료할 수 없다.
- 새 버전이거나 해석할 수 없는 값 때문에 시작할 수 없을 때의 안내를 RECOVERY.md에 적는다. 먼저 최신 Bridge를 설치하도록 안내한다. 레지스트리 값을 직접 지우라는 안내는 별도 보안 리뷰와 소유자 승인 전에는 넣지 않는다. 자동 삭제나 우회는 만들지 않는다.

**모든 미래 형식에 적용할 규칙:** 기록 위치, 슬롯 수, 경로 ID 계산, DPAPI 용도를 바꾸려면 먼저 기존 `A`와 `B` 슬롯 **모두에** 이전 버전이 거부하는 새 버전 값을 안전하게 저장해야 한다. 그러지 않으면 이전 버전이 예전 기록만 보고 시작할 수 있다. 이 전환 과정은 중간에 멈춰도 안전하게 설계하고 시험한다.

**G4 전:** 커밋할 때마다 HKCU를 flush하는 비용을 측정하고, 원격에서 반복한 페어링 거절로 디스크나 레지스트리 쓰기가 폭주하지 않는지 확인한다. 실제 정전, VM, 두 번째 계정, 시스템 복원 시험도 필요하다. 시스템 설정을 바꾸는 시험은 먼저 승인받는다.

## 부록 4: 3단계 리뷰 후 결정 (2026-12-02, 구현 전)

리뷰에서는 커밋 순서, 시작 순서, 오류 분류에서 복원된 백업을 정상으로 받아들이거나 저장되지 않은 변경을 저장됐다고 하는 문제를 찾지 못했다. 리뷰어는 시험을 실행하지 않았고 일부 파일과 문서는 끝까지 확인하지 못했다. 따라서 이 결과를 전체 검증 완료로 보지 않는다.

**4단계 전에 고칠 것**
- **StoreStuck 자동 종료를 끈다.** Windows 문서와 실제로 사용하는 std·CRT 코드를 확인하지 못해 안전하다고 증명하지 못했다. A11과 A16의 "증명하지 못하면 허용하지 않는다"는 규칙에 따른다. 10초가 지나도 자동으로 종료하지 않으며 이유를 계속 표시한다. `StoreStuck`, 종료 코드 4, IPC의 `storeStuck`을 새로 보낼 수 있는 경로가 없는지도 확인한다. 이 기능을 다시 켜려면 새 증거와 별도 리뷰가 필요하다.
- **종료할 때 SQLCipher 정리 코드가 실행될 수 있는지 확인한다.** `process::exit`가 안전하다고 추측하지 않는다. 실제 Rust std, 링크한 CRT, DLL 종료 처리, SQLCipher `atexit` 등록과 Microsoft 문서를 확인한다. 저장 작업이 모두 끝나고 저장소를 닫은 정상 종료와, A14에서 승인한 **강제 종료**를 나눠 판단한다. 강제 종료는 다른 스레드가 쓰는 중일 수 있으므로 정리 코드와 동시에 실행되지 않는 방법을 찾아 시험한다. `TerminateProcess`도 검토하되 파일, 콘솔 출력, 잠금이 정리되지 않거나 저장이 중단될 수 있다는 점을 정확히 설명한다. 정상 종료 때 출력이 사라지거나 성공으로 잘못 표시되지 않게 한다. 안전하다고 증명하지 못하면 강제 종료도 출시하지 않는다.
- **저장은 됐지만 보호 정보가 늦은 경우를 "모두 저장됨"과 구분한다.** "DB에는 저장됐지만 복원 보호 정보는 갱신되지 않았다. 다음 시작이 거부될 수 있으니 현재 폴더를 보관하고 이전 사본으로 바꾸지 말라"는 내용을 보여준다. 종료 코드 0을 쓰지 않는다. 미저장 변경의 종료 코드 5와도 구분하고 관련 문서와 시험을 고친다.
- 영구 저장 오류나 `BlockedUnsaved`에서 무엇이 사라질 수 있고 무엇을 확인해야 하는지 RECOVERY.md에 적는다. 긴급 차단과 폐기가 메모리에만 적용됐을 수 있으므로, 재시작하기 **전에 네트워크를 끊고** 다시 시작한 뒤 기기와 차단 상태를 확인하도록 안내한다. 네트워크를 끊어도 실행 중인 CLI는 계속 동작할 수 있다고 알린다. 해결될지 모르는 재시작을 복구 방법으로 안내하지 않는다.
- "아무것도 바뀌지 않았다"는 문구를 정확히 고친다. 검사 전에도 빈 폴더나 잠금 파일이 생길 수 있고 SQLite가 복구 작업을 할 수 있다. `SavingStopped`가 바로 설정되지 않는 경우가 있으므로, 표시가 없다고 저장할 수 있다는 뜻은 아니라고 설명한다.
- 시험 폴더를 지정하지 않거나 시스템 드라이브로 지정하면 거부한다. 요구 사항 문서의 중복 ID도 고친다.

**확인한 뒤 4단계에 반영할 것:** 이번 리뷰에서 충분히 확인하지 못한 원격 요청의 저장 경로, 연결 종료, 요구 사항·위협 모델 전체를 다시 검토한다. 영구 오류의 분류와 `Proof`, `unsettled_at`, 강제 종료 코드도 별도로 검토한다. anchor 임시 파일을 쓰는 중이거나 인증서를 전달할 때의 강제 종료 시험, 폴더 이름의 대소문자만 바꾼 경우의 시험도 추가한다. 시험하지 않은 것은 통과로 적지 않는다.

**4단계:** §7과 부록 3을 따른다. 소유자가 확인하기 전에는 쓰기 작업을 하지 않는다. 단, 시작할 때처럼 폴더와 잠금 파일을 만들거나 SQLite 복구 작업을 할 수 있으며, 사용자에게 이를 정확히 알린다. 복구할 수 있는 모든 이유와 거부할 이유를 빠짐없이 나눈다. `Refuse`를 우회하거나 레지스트리를 수동으로 지우게 하지 않는다. **모든 기기를 폐기하고 긴급 차단을 켠 커밋의 증거가 있어야** 복구를 끝낼 수 있다. 실제 `Store::open`을 쓰는 시험과 쓰기 경계마다 강제 종료하는 시험을 한다. 설계와 구현을 각각 독립 리뷰한다.

**S4 전:** 콘솔 닫기, 로그오프, 시스템 종료 이벤트를 처리한다. Windows가 주는 짧은 시간 안에 정상 종료와 저장을 끝낼 수 있다고 보장하지 않는다. 처리하지 못한 변경은 미저장 또는 알 수 없음으로 본다. 원격 요청이 허용된 경우에만 저장 작업을 시작하며, 긴급 차단과 폐기를 막지 않는지 다시 확인한다.

**G4 전:** 원격 요청으로 발생하는 저장 횟수와 속도를 제한하고, 긴급 차단과 폐기에는 적용하지 않는다. 실제 정전, VM, 두 번째 계정, HKCU를 포함한 전체 복원은 아직 시험하지 않았거나 탐지할 수 없다. HKCU까지 함께 되돌아간 복원의 한계를 받아들일지는 소유자가 따로 결정한다.

## 부록 5: "4단계 전" 작업의 구현 결과와 리뷰 후 결정 (2026-12-02)

**구현 결과(구현 에이전트 보고, 독립 리뷰 완료, 메인 에이전트가 전체 시험 재실행 중):** StoreStuck 자동 종료를 없앴다. 저장소가 닫히지 않으면 네트워크를 끈 채 `Closing` 상태로 기다리고 `StoreClosing` 이유를 표시한다. 모든 종료는 출력을 비운 뒤 `exit::end`에서 `TerminateProcess`로 끝낸다. CRT의 atexit와 DLL detach는 실행하지 않는다. `StoreHandle::close`는 worker 스레드가 실제로 끝난 뒤에만 돌아온다. `ClosedProtectionBehind`(종료 코드 6)를 추가했다. 종료 결과는 강제 종료(3), 미저장 또는 결과를 알 수 없음(5), 보호 정보 갱신 안 됨(6), 정상 종료(0) 순서로 우선한다. 영구 읽기 오류와 worker 종료도 `saving_stopped`를 설정한다. 강제 종료는 전용 스레드가 `Forced`를 확인한 지 1초 뒤에 프로세스를 끝낸다. **지금은 강제 종료를 실행하는 명령이 없다.**

리뷰에서는 `TerminateProcess` 사용, worker 종료 대기, StoreStuck 제거, 종료 코드 우선순위의 문제를 찾지 못했다. 리뷰어는 시험을 실행하지 않았고 `acl.rs`, `record.rs`, `store.rs`의 많은 부분과 긴 시험 파일은 끝까지 읽지 않았다.

**4단계 전에 고칠 것(메인 에이전트 결정, 소유자가 바꿀 수 있음)**
- **저장을 멈춘 상태에서 정상 종료로 보이는 문제를 막는다.** 다음 중 하나라도 있으면 종료 코드 0이나 "모두 저장됨"을 쓰지 않는다.
  - `saving_stopped`
  - 기록하지 못했거나 기록 여부를 알 수 없는 거부 감사 항목
- 이 경우 **종료 코드 7**을 쓴다. 강제 종료나 미저장(5)이 있으면 그 결과를 우선하고, 7은 6보다 우선한다. 종료 코드 4는 다시 쓰지 않는다.
- 문구 예시: "저장할 수 없는 오류가 있었다. 이 실행에서 일부 기록이 저장되지 않았을 수 있다. 다시 시작하기 전에 네트워크를 끊고, 시작한 뒤 기기 목록과 긴급 차단 상태를 확인하라." 모든 조합을 시험한다. 보호 정보가 갱신되지 않았을 때의 문구에서는 "마지막 변경"을 "마지막 차단 또는 폐기"처럼 실제로 확인한 내용으로 바꾼다.
- **콘솔 창 닫기에 대해 경고한다.** 닫기 버튼, 로그오프, Windows 종료는 S4 전까지 작업 관리자로 끄는 것과 같다. 이 경우 저장하지 않은 차단과 폐기가 사라질 수 있다. 이 위험을 RECOVERY.md와 종료를 막고 있는 이유를 알리는 문구에 함께 적는다.
- **시작이 멈췄을 때의 Ctrl-C:** 시작이 멈춘 동안 Ctrl-C는 처리하지 않는다. 이 동작은 그대로 두고 RECOVERY.md에 적는다. 저장 중에 `ExitProcess`가 실행되는 것보다 안전하기 때문이다. 이때 바로 끝낼 방법은 작업 관리자뿐이며, 결과를 알 수 없다고 적는다.
- **시험을 보강한다.**
  - 멈춘 close 시험의 자식 프로세스는 시험이 실패해도 반드시 종료되게 한다.
  - 종료 경로를 찾는 소스 검사는 모든 워크스페이스 crate를 확인한다. `use` 뒤에 쓴 `exit(`/`_exit`/`abort(`, 그리고 `panic = "abort"` 설정도 찾는다.
  - 종료 스레드가 죽으면 이를 감지하고 프로세스를 끝내는 경로를 추가한다.
  - `finish_shutdown`에서 panic이 나도 원인을 잘못 표시하지 않게 한다.
  - 10초 `within` 시험은 진행 중이면 계속 기다리는 방식(`while_it_progresses`)으로 바꾼다. 리뷰에서는 코드에서 교착이나 Tokio 스레드를 막는 문제를 찾지 못했다. 부하 때문일 가능성이 있지만 원인은 증명하지 못했다.

**S4 전(A24에 반영):** 다음을 정하고 반영한다.
- S4에서 정상 종료를 시작하면 누가 어떤 코드와 문구로 `exit::end`를 호출하는지 정한다. 지금은 콘솔의 `quit`만 프로세스를 끝낸다.
- 콘솔은 자기가 시작하지 않은 `Forced`로 프로세스를 끝내지 않는다. 이 경우 전용 종료 스레드만 프로세스를 끝낸다.
- 강제 종료 응답은 확정 전에 미리 준비하고 1초 안에 보낸다.
- 최종 확인에서는 `uncertain`과 `protection_behind`를 다시 비교한다. 이 값은 revision에 포함되지 않는다.
- 콘솔 닫기, 로그오프, Windows 종료 이벤트를 처리할지 정하고, tokio의 동작도 확인한다.
- IPC의 `SavingStopped` 문구에서 "재시작하면 이 상태가 끝난다"를 없앤다.
- 강제 종료가 끝나기까지 걸리는 시간은 A15의 1.5초 안에서 1초로 정한다.

## 부록 6: 부록 5 리뷰 후 결정 (2026-12-02, 구현 전)

리뷰에서는 각 시점의 상태를 고정해 놓고 보면 종료 코드 0이나 "모두 저장됨"에 잘못 도달하는 경로를 찾지 못했다. 다만 거부 감사 기록이 저장되기 전에 종료가 끝나는 경쟁 하나는 찾았다. 리뷰어는 시험을 실행하지 않았고 `bridge.rs` 시험, `service.rs`, `conns.rs`, 저장소 코드는 끝까지 읽지 않았다.

**4단계 전에 고칠 것(메인 에이전트 결정)**
- **저장소가 닫힌 뒤에도 감사 기록이나 쓰기가 남아 있으면 종료를 끝내지 않는다.** `Over(StoreClosed)` 상태에서 아직 처리되지 않은 `records` 또는 `writes`가 있으면 `inflight`처럼 `Closing`으로 본다. worker는 이미 끝났으므로 그 작업은 곧 `Closed` 오류로 끝나며 기다림이 계속되지 않는다. 감사 기록 작업을 `begin_write` 전에 멈춘 시험을 추가한다. 콘솔은 이미 읽어 둔 상태가 아니라 **종료하기 직전의 최종 상태**로 종료 코드를 정한다.
- **종료 코드 3, 5, 7의 안내에서는 "네트워크를 먼저 끊으라"를 재시작보다 먼저 쓰고 RECOVERY.md를 가리킨다.** 행렬 시험에서 이 순서를 확인한다.
- **감사 기록만 빠진 경우에도 종료 코드는 7이다.** 다만 저장이 멈춘 경우와 문구를 구분한다. 기기와 긴급 차단은 저장됐고 일부 거부 기록만 빠졌다고 사실대로 쓴다. "다음 시작이 거부될 수 있다"는 말과 기기 확인 지시는 넣지 않는다. 다른 사람이 거부 요청을 많이 보내 7이 자주 나오면 소유자가 경고를 무시하게 될 수 있기 때문이다. 같은 사용자의 대량 요청은 G4 전 횟수 제한에서 다룬다.
- RECOVERY.md에서 작업 관리자와 창 닫기를 "최후의 방법"으로 안내하지 않는다. "정상적으로 종료됨"이라는 표현을 종료 코드 0으로만 읽을 수 없게 고친다. 늦게 닫혀도 5, 6, 7로 끝날 수 있다.
- 강제 종료 시험의 시간 한도는 A15의 1.5초에 맞게 줄인다. 부하 때문에 줄일 수 없으면 이유를 적는다.
- A14와 A15의 종료 코드 4와 `process::exit(3)`, StoreStuck 규칙은 이후 부록으로 대체됐다고 표시한다.

**S4 전에 할 것**
- **강제 종료 확인 비교를 atomic하게 한다.** 강제 종료 확인에서 보여준 `uncertain`, `protection_behind`, `missed_rejections`, `shutdown_failed`를 `force()` 안에서 같은 mutex로 함께 비교하거나, 이 값이 false에서 true로 바뀔 때 revision을 올린다. S4가 미리 비교한 뒤 `force()`를 따로 호출하지 않게 한다.
- **종료 결정(`ending`)을 라이브러리로 옮긴다.** 콘솔과 IPC가 같은 종료 결정을 쓰게 한다. 최종 상태는 새 요청을 더 받지 않게 한 뒤 읽고, `TerminateProcess` 직전에 다시 확인한다.
- **종료 스레드가 mutex를 기다리지 않게 한다.** `force()`가 mutex 안에서 atomic 표시를 설정하고, 종료 스레드는 이 표시만 읽는다. 잠금, 할당, panic 출력을 기다리지 않는다.
- **종료 처리 감독을 넓힌다.** `begin_drain` 뒤에 `stop_connections` 또는 `stop_pairing_now`에서 panic이 나도 `ShutdownFailed`로 표시한다.
- **콘솔 닫기, 로그오프, Windows 종료를 처리한다.**
- **다음 값을 wire로 보낸다.** 종료 코드 6과 7, `missedRejections`, `storeClosed`, `shutdownFailed`, `ExitBlocker::ShutdownFailed`. 알 수 없는 blocker도 숨기지 않는다. 감사 기록만 빠진 7도 깨끗한 종료로 보이지 않게 한다.
- **종료 경로 검사를 넓힌다.** `third_party/libsqlite3-sys`도 검사한다. 문자열로 지정한 종료 API, glob import, `RaiseFailFastException`, `TerminateJobObject`, member 폴더의 `.cargo/config`, `panic = "immediate-abort"`도 찾는다. C 코드는 G4 전에 따로 검토한다.
- **실제 프로세스 시험을 추가한다.** 창 닫기 경고, `ShutdownFailed`, 대량 요청 때문에 감사 기록이 빠져 7이 되는 경우를 시험한다.

**소유자 결정이 필요한 것(권장안. 소유자가 바꾸기 전까지 이 방향으로 설계하되 S4 전에는 구현하지 않음)**
- **저장되지 않은 항목은 없지만 종료를 끝낼 수 없는 경우**(`ShutdownFailed`, 저장소 close가 멈춤)에도 지금은 작업 관리자로만 끝낼 수 있다. 권장안은 이때도 소유자가 확인하면 `exit.rs`로 종료하고 **종료 코드 5(결과 불확실)** 를 보고하는 것이다. 작업 관리자와 같은 `TerminateProcess`를 쓰지만 결과와 안내를 정확히 남긴다. A14의 "저장되지 않은 항목이 있어야 강제 종료" 조건을 넓히는 변경이므로 S4 전에 소유자에게 확인한다.
- "네트워크를 먼저 끊으라"는 안내는 loopback만 쓰는 Phase 0에서도 유지한다. 이후 외부 접속을 열 때 필요한 일반 규칙이고, 지금 안내해도 해가 없다.

## 부록 7: 4단계 구현 계획 (2026-12-02, 구현 전)

§5의 복구 순서, §7, 부록 3·4의 "4단계" 항목을 구현하기 위한 계획이다. 본문과 다르면 이 부록을 따른다. 줄 번호는 2026-12-02 기준이며, 코드를 바꾸기 전에 다시 읽는다. 시험은 실행하지 않았다.

### 7.1 현재 코드에서 복구에 영향을 주는 위험

| # | 발견 | 위치 | 4단계 조치 |
|---|---|---|---|
| R1 | `finish_review`는 generation이 `begin_review` 때보다 크기만 하면 Active를 쓴다. **복구 중의 마이그레이션 한 단계만으로도** 조건을 채워, 폐기 커밋 없이 복구가 끝날 수 있다 | `record.rs:1318-1340` | 폐기 커밋의 증명 값(`RevokedAll`)이 있어야만 호출할 수 있게 바꾼다 |
| R2 | `begin_review`는 아무 `StoreFacts`나 받는다. `facts()`는 어떤 `Index`로도 만들 수 있다. 판단이나 확인 코드와 묶여 있지 않다 | `record.rs:1052`, `:1282` | `RevokePermit`를 소비하도록 바꾼다 |
| R3 | `Decision::Review`와 `Serve`에는 판단한 store의 사실이 없어, 허가를 판단과 묶을 수 없다 | `record.rs:524-539` | 두 variant가 `StoreFacts`를 담게 한다 |
| R4 | `open_checked`는 `FirstRun`이면 store를 만든다. 복구가 그대로 쓰면 새 신원이 생긴다 | `store.rs:891-895` | 판단까지를 `inspect`로 나누고, 복구에서는 만들지 않는다 |
| R5 | `ReviewRequired`, `StoreRemoved` 문구가 "복구 기능이 없다"고 말한다 | `store.rs:226-244` | 슬라이스 4에서 `agettalk-bridge recover` 안내로 바꾼다 |
| R6 | 서로 모순되는 두 정상 슬롯에서 `begin_review` 쓰기가 찢어지면 검토 상태가 사라질 수 있다(이미 문서화된 한계) | `record.rs:1274-1281` | 바꾸지 않는다. 복구 화면과 RECOVERY.md에 한계로 적는다 |
| R7 | `check_existing`의 DB 열기는 확인 전에 SQLite hot journal을 되돌릴 수 있다 | `store.rs:479` | 문서화된 예외로 화면에 알린다 |

### 7.2 시작 결과마다 복구가 할 수 있는 일

> **대체됨 (2026-12-02):** 이 절의 `--recover`, `REVOKE ALL`, 오래된 사본을 받아들이는 복구 설명은 부록 7-가와 7-나로 대체됐다. 현재 복구는 `agettalk-bridge recover`로 진단만 하고 최신 사본, FORGET, 최신 Bridge 설치 중 하나를 안내한다. 소유자 안내로 옮겨 쓰지 않는다.

`store::recovery::offer(decision: Decision) -> Offer`는 `Decision`과 그 안의 이유를 **wildcard 없이** 모두 나열한다. 새 variant가 생기면 컴파일이 실패해야 한다. `Refuse`는 어떤 경로로도 계속하지 않는다.

| 시작 판단 | 이유 | 복구 명령 | 종료 코드 |
|---|---|---|---|
| `Review` | `NoRecord`, `NoReadableRecord`, `RecoveryUnfinished`, `DifferentStore`, `DamagedSlot`, `Mismatch`, `ImpossibleSlots` | **허가로 허용.** `REVOKE ALL` 확인 뒤 전체 폐기와 차단. 확인 전에 "최신 사본이 있으면 그것을 되돌리는 편이 낫다"를 먼저 보여 준다. `ImpossibleSlots`는 R6 한계를 함께 표시 | 0 / 8 / 9 |
| `Serve`, `UpdateRecord` | 기록과 일치, 또는 정상적인 한 커밋 차이 | **선택적 허가로 허용**(§7 자발적 복구). "필요한 경우에만"이라고 표시. 확인하지 않으면 아무것도 바꾸지 않음 | 0 / 8 / 9 |
| `CreateRecord` | generation 1, 읽을 수 있는 기록 없음 | 하지 않음. 기기나 차단이 있을 수 없다. "정상 시작하면 기록이 만들어진다"고 안내 | 10 |
| `FirstRun` | 빈 폴더, 기록 없음 | 하지 않음. **store를 만들지 않는다.** "정상 시작하면 새 신원이 생긴다"고 안내 | 10 |
| `StoreRemoved` | 빈 폴더, 기록 남음 | **허가로 FORGET만 허용**(7.5). 최신 사본을 되돌리는 방법을 먼저 안내 | 0 / 8 / 9 |
| `Refuse` | `StoreMissing`, `InterruptedFirstRun`, `UnexpectedContents`, `InvalidStore`, `AnchorMismatch` | **절대 불가.** 시작과 같은 오류와 RECOVERY.md 조치(같은 시점의 전체 사본, `store.init` 삭제 등)를 보여 준다 | 1 |
| `Refuse` | `NewerRecordFormat`, `UnknownRecord`, `NewerRecordVersion`, `ImpossibleStore`, `OutOfDate` | **절대 불가.** 최신 Bridge 설치 안내. 기록을 지우라고 하지 않는다 | 1 |
| 판단 전 오류 | `NotAbsolute`, `InUse`, `UnsafeDirectory`, `RecordRoot`, `Record`, `KeyLocked`, `Io`, `Database`, `Create`, `Worker` | **절대 불가.** 시작과 같은 문구. `InUse`는 "실행 중인 Bridge를 먼저 종료" | 1 |

- `InvalidStore`와 `AnchorMismatch`의 원인 오류(`MissingPart`, `KeyMismatch`, `NewerSchema`, `Corrupt`, `RolledBack`)도 시작과 같이 그대로 보여 준다.
- **최신 사본 없이 예전 사본을 받아들이는 경우:** `Review`의 모든 이유에서 허용한다. 대신 확인 뒤에는 모든 기기를 폐기하고 차단을 켜므로 예전 사본이 접근을 되살릴 수 없다(결정 D1).

### 7.3 명령줄 UX

**형식:** `agettalk-bridge recover [--data-dir ABSOLUTE_PATH]`. `recover`는 첫 인수일 때만 인정한다. `--service-addr`, `--pairing-addr`와 함께 쓰면 사용법 오류(2)다. `--yes`, 환경 변수, IPC, 원격 API는 없다. FORGET도 같은 명령에서 판단 결과에 따라 제시한다(결정 D4).

**순서**
1. stdin과 stdout이 모두 콘솔(`IsTerminal`)이 아니면 **아무것도 열지 않고** 2로 끝낸다. 보안 경계가 아니라 실수로 파이프 입력이 들어가는 것을 막는 장치다.
2. `Bridge::store_options`(공개 범위를 `pub(crate)`로)와 같은 옵션으로 `Recovery::inspect`를 호출한다. `Bridge::open`, `start_network`, tokio 네트워크, 페어링, CLI 실행, admin IPC는 **호출하지 않는다.**
3. 화면을 보여 주고 한 줄을 읽는다. 맞으면 쓰기를 시작하고, 아니면 8로 끝낸다. 다시 묻지 않는다.
4. 결과를 출력하고 `exit::end`로 끝낸다(부록 5의 종료 규칙과 같음).

**확인 전에 바뀔 수 있는 것(정상 시작과 같은 예외만):** 없던 데이터 폴더를 보호된 DACL로 만들기, `bridge.lock` 만들기와 잠금, 기록 키 flush(값은 바꾸지 않음), SQLite의 hot journal 되돌리기. 화면 첫머리에 이 네 가지를 그대로 적는다. 그 밖에 DB, anchor, marker, 키, 기록 값은 바꾸지 않는다. 기록 키가 없으면 만들지 않는다.

**화면에 보여 줄 것**
- 데이터 폴더 경로, 경로 id 앞 8자리, Bridge ID, 판단 이유(`ReviewReason`의 문구 또는 "선택 사항: 문제는 발견되지 않음").
- store generation과 root 앞 8자리, anchor가 한 커밋 늦은지, 기록의 두 슬롯(`RecordStore::view()`: 없음 / 손상 / 검토 중 / Active의 seq·generation·root 앞 8자리), 실행할 마이그레이션(현재 → 지원 스키마).
- 긴급 차단 상태와 기기 목록: ID, 이름, 플랫폼, 등록 시각, 폐기 시각, 인증서 만료. 이름은 C0/C1 제어 문자, DEL, 방향 제어 문자(U+200E/F, U+202A-202E, U+2066-2069), 폭 없는 문자를 `\u{..}`로 바꾸고 64자로 자른다.
- 경고: "이 목록은 예전 사본일 수 있어 백업 이후의 기기와 변경이 빠져 있을 수 있다. 이름은 기기를 증명하지 않는다. 최신 전체 사본이 있으면 확인하지 말고 그 사본을 되돌린다. 확인하면 모든 기기가 폐기되고 긴급 차단이 켜지며 되돌릴 수 없다."

**확인:** 화면에 나온 문구를 정확히 입력한다. `REVOKE ALL <확인 시점 DB root 앞 8자리 hex>` 또는 `FORGET <경로 id 앞 8자리 hex>`(기존 `ForgetRequest::code`). 줄 끝의 CR/LF만 떼고 공백 정리나 대소문자 무시는 하지 않는다. 한 줄은 128바이트까지만 읽는다. 입력 끝, 초과, 틀린 문구는 모두 8이다. 확인부터 끝까지 디렉터리 잠금을 계속 쥐므로 확인한 상태가 보여 준 상태다.

**Ctrl-C:** 확인 전에는 8로 끝낸다. 확인 뒤에는 시작 중과 같이 무시하고 진행을 표시한다. 창 닫기나 작업 관리자는 강제 종료이며 7.4의 중단 표에 따라 다음 실행이 처리한다.

| 코드 | 이름(`exit.rs`) | 의미와 첫 문구 |
|---|---|---|
| 0 | `OK` | `RECOVERY FINISHED: every device is revoked and the emergency lock is on` 또는 `FORGET FINISHED: the next normal start creates a new identity` |
| 1 | `FAILED` | 열 수 없거나 `Refuse`. 시작과 같은 오류 문구. 값은 바꾸지 않음(예외 제외) |
| 2 | `USAGE` | 형식 오류, 또는 `recover must be run in a console window` |
| 8 | `NOT_CONFIRMED`(새) | `NOT CONFIRMED: nothing was changed` |
| 9 | `NOT_FINISHED`(새) | `RECOVERY IS NOT FINISHED` 또는 `FORGET OUTCOME UNKNOWN`. "정상 시작은 계속 거부된다. 원인을 해결하고 같은 명령을 다시 실행하라." 다시 시도해도 소용없는 오류면 그 문장 대신 RECOVERY.md를 가리킴 |
| 10 | `NOTHING_TO_DO`(새) | `NOTHING TO RECOVER`와 7.2의 안내 |
| 101 | `PANICKED` | 결과 모름. 9와 같이 다시 실행 |

3, 5, 6, 7은 실행 중인 Bridge의 종료 결과이므로 복구 명령은 쓰지 않는다. 4는 계속 쓰지 않는다.

### 7.4 타입 허가와 복구 커밋

> **대체됨 (2026-12-02):** 이 절의 `--recover`, `REVOKE ALL`, 오래된 사본을 받아들이는 복구 설명은 부록 7-가와 7-나로 대체됐다. 현재 복구는 `agettalk-bridge recover`로 진단만 하고 최신 사본, FORGET, 최신 Bridge 설치 중 하나를 안내한다. 소유자 안내로 옮겨 쓰지 않는다.

**타입(모두 `Clone`/`Copy` 없음, 필드 비공개, 다른 `RecordStore`의 session이면 거부)**

| 타입·함수 | 위치 | 규칙 |
|---|---|---|
| `Decision::Serve(Matching)`, `Decision::Review(ReviewRequest)` | `record.rs` | `decide`만 만든다. 둘 다 판단한 `StoreFacts`를 담는다. `store.rs`의 match 두 곳만 고친다 |
| `RevokeRequest { kind: Review(ReviewReason) 또는 Voluntary, store: StoreFacts }` | `record.rs` | `ReviewRequest::into_request`, `Matching::voluntary`, `MissingCommit::voluntary`로만 만든다. `code()`는 `REVOKE ALL <root 앞 8자리>` |
| `RevokeRequest::confirm(self, typed) -> Option<RevokePermit>` | `record.rs` | `ForgetRequest::confirm`과 같은 정확 비교. 틀리면 요청을 잃는다 |
| `begin_review(&mut self, RevokePermit) -> Result<Reviewing, StartError>` | `record.rs` | 기존 `&StoreFacts` 판을 대체. `Reviewing { session, store_id, from: generation }`을 돌려준다 |
| `RevokedAll` | `record.rs` | 생성자는 `RevokedAll::check(&Reviewing, facts, &State) -> Option<Self>` 하나. 같은 session·store id, `generation > from`, **모든 기기의 `revoked_at`이 있고 `emergency_locked`가 참**일 때만 만든다 |
| `finish_review(&mut self, Reviewing, RevokedAll) -> Result<(), Behind>` | `record.rs` | 기존 판을 대체. 두 값을 소비한다. 기록이 같은 store의 `ReviewPending`으로 확인돼 있어야 한다 |
| `fn inspect(opts, schema, Purpose::{Start, Recover}) -> Result<Inspection, OpenError>` | `store.rs` | `open_checked`의 판단까지를 옮긴다. `Recover`에서는 `FirstRun`이어도 `create_store`를 부르지 않는다. 시작과 복구가 **같은 판단 코드**를 쓴다 |
| `Recovery::inspect`, `report()`, `revoke_all(self, typed, at)`, `forget(self, typed)` | 새 `store/recovery.rs`, `lib.rs`에서 공개 | `Store`의 비공개 필드를 쓰므로 `store`의 하위 모듈. `Store`, `StoreHandle`, `Loaded`를 밖으로 내주지 않는다 |
| `Store::recovery_prepare(&Reviewing)`, `Store::revoke_all_commit(&Reviewing, at) -> Result<RevokedAll, StoreError>`, `Store::finish_recovery(Reviewing, RevokedAll)` | `store/recovery.rs` | 일반 `ready()`, `catch_up`, `advance`를 **부르지 않는다**. 기록은 `accepted == false`이므로 일반 커밋은 어차피 거부된다 |

**`revoke_all(self, typed, at)`의 순서(한 번의 잠금 안)**

| 단계 | 내용 | 무엇을 보장하나 |
|---|---|---|
| 0 | `confirm`으로 `RevokePermit`. 실패하면 8 | 확인 없이는 쓰기가 없다 |
| 1 | `begin_review(permit)`: `ReviewPending`을 확인된 슬롯이 아닌 쪽에 쓰고 flush | 이후 어떤 중단도 시작을 막는다 |
| 2 | anchor가 늦었으면 맞춘다. 마이그레이션마다 커밋 → anchor만 갱신(기록은 그대로) | 마이그레이션이 generation을 올려도 `RevokedAll`이 없으니 끝낼 수 없다(R1 해결) |
| 3 | 폐기 커밋: 현재 상태에서 `revoked_at`이 없는 모든 기기에 `at`, `emergency_locked = true`. 감사 항목은 새로 폐기한 기기마다 `DeviceRevoked`, 그리고 **항상** `EmergencyLocked` 하나. `db::write` **한 트랜잭션**. 이미 모두 폐기됐어도 감사 항목 때문에 커밋은 생긴다 | 모든 행, manifest, root가 함께 바뀌거나 전혀 안 바뀐다 |
| 4 | 결과 확정: 성공이면 그 snapshot, 오류면 기존 `recover()`로 판정. `Ok(false)`는 미저장, `Err`는 결과 모름 → 9 | 검증된 snapshot만 다음 단계로 간다 |
| 5 | `RevokedAll::check`를 **커밋된 snapshot의 State**로 계산 | 호출자의 주장이 아니라 저장된 상태가 증명한다 |
| 6 | `sync_anchor` | DB와 anchor가 새 generation |
| 7 | `finish_review(reviewing, proof)`: Active{새 generation, 새 root}를 `ReviewPending`이 아닌 슬롯에 seq+1로 쓰고 flush. `finish_recovery`는 `proof`의 root가 `self.current`와 같은지도 확인 | 기록이 새 기준점. `follows`(Pending → Active, seq+1) 규칙과 맞다 |
| 8 | Store를 닫고(기록이 마지막 필드라 잠금이 마지막에 풀림) 0 | 다음 정상 시작은 `Serve`, 차단이 켜진 채 |

**재기준점과 연결 규칙:** DB에서는 폐기 커밋도 이전 root에 이어진 평범한 커밋이다. 기록은 `ReviewPending`을 거쳐 새 Active로 바뀌므로 예전 Active와 이어질 필요가 없다(§5, `finish_review` 주석). 이후 일반 커밋은 기존 `record_next` 규칙대로 새 Active에 이어진다.

**중단 지점과 다음 실행** (`g` = 확인 시점 generation, `m` = 마이그레이션 수)

| 멈춘 곳 | DB / anchor / 기록 | 다음 정상 시작 | 다음 `recover` |
|---|---|---|---|
| 확인 전 | g / g 또는 g-1 / 원래 | 원래 판단 | 같은 화면 |
| `ReviewPending` set 중·flush 전 | g / 그대로 / 원래, 찢어진 값, 또는 Pending | 원래 판단, `DamagedSlot`, `NoReadableRecord`, `RecoveryUnfinished` 중 하나. 모두 Serve가 아니다(자발적 복구에서 찢어지면 `DamagedSlot` 검토) | 다시 확인 |
| Pending 확정 뒤 ~ 마이그레이션·anchor 중 | g..g+m / 같거나 한 커밋 늦음 / Pending | `RecoveryUnfinished` | 다시 확인, 처음부터 |
| 폐기 커밋 중 | g+m 또는 g+m+1 / g+m / Pending | `RecoveryUnfinished` | 같음. 새 커밋을 다시 만든다 |
| 커밋 뒤 anchor 전 | g+m+1 / g+m / Pending | `RecoveryUnfinished`(anchor 한 커밋 늦음은 허용) | 같음 |
| anchor 뒤 Active 전 | g+m+1 / g+m+1 / Pending | `RecoveryUnfinished` | 같음 |
| Active set 중 | 새 값 / 새 값 / Pending + 찢어진 값 또는 Active | 찢어졌으면 `RecoveryUnfinished`, 보이면 flush 뒤 `Serve` | 같거나 `Serve`(선택적) |
| Active flush 뒤, 0 출력 전 | 모두 새 값 | `Serve`, 차단 켜짐, 모든 기기 폐기 | `Serve`. 상태를 보고 확인할 필요 없음 |

- **다시 실행:** 항상 1단계부터 전부 한다. "이미 모두 폐기됨"을 보고 3단계를 건너뛰지 않는다. `RevokedAll`은 이번 `begin_review` 이후의 커밋에서만 나온다.
- **반쯤 끝난 복구의 감지:** 기록의 최신 유효 값이 `ReviewPending`이면 `decide`가 `RecoveryUnfinished`를 낸다. 끝내는 길은 다시 확인하는 것뿐이고, 최신 사본을 되돌려도 Pending 때문에 검토가 필요하다(§6의 "unless `--recover` has already been confirmed").

### 7.5 FORGET

- **의미:** 롤백 기록만 잊는다. 데이터 폴더를 지우거나 store를 버리는 기능이 **아니다.** "처음부터 다시 시작"은 소유자가 Bridge를 끄고 폴더 전체를 다른 곳으로 옮긴 뒤 FORGET을 하는 것이다(§7 Reset). 다음 정상 시작은 `FIRST RUN`으로 새 pin과 Device CA를 만든다.
- **허용 조건:** `StoreRemoved` 판단(잠금 파일 외에 아무것도 없는 폴더 + 남은 기록)에서 나온 `ForgetRequest`와 정확한 `FORGET <경로 id 앞 8자리>`. 폴더가 없으면 정상 시작처럼 보호된 DACL로 만든다(경로 id를 핸들에서 얻기 위해 필요). marker, `store`, `store.init`, 손상된 store, 그 밖의 항목이 있으면 `Refuse`이므로 불가다.
- **검사:** 정상 시작과 같은 `CheckedDir::prepare → lock → check_contents`(볼륨, 모든 상위 폴더, reparse point, 하드 링크, ACL). 기록 키는 `reg::walk`가 `HKCU\Software`부터 한 단계씩 열며 권한과 `SymbolicLinkValue`를 확인한다. 경로 id는 열린 디렉터리 핸들의 볼륨 GUID 경로에서 계산한다.
- **지우는 것과 순서:** 기존 `RecordStore::delete`를 그대로 쓴다. 잠금을 쥔 채 폴더를 다시 검사(`Layout::Empty`)하고 두 값을 처음 읽은 값과 다시 비교한 뒤, **오래된 슬롯 → 최신 슬롯** 순서로 `RegDeleteValueW`를 호출하고 `RegFlushKey`를 한다. 지우는 대상은 검사한 키의 값 `A`, `B`뿐이다.
- **남기는 것:** 빈 기록 키, 상위 키, 데이터 폴더와 `bridge.lock`, 옮겨 둔 예전 폴더(DPAPI로 보호된 키 파일 포함), Windows의 DPAPI 마스터 키. 파일 삭제, 재귀 삭제, 키 삭제(`RegDeleteTree` 등)는 **코드에 넣지 않는다.** 그래서 폴더 밖이나 다른 키를 지울 경로가 없다.
- **보여 줄 것:** 경로, 경로 id 앞 8자리, 기록 키 전체 이름, 각 슬롯의 상태(store id 앞 8자리, generation 포함), "지워지는 것은 이 두 값뿐", "옮겨 둔 폴더를 이 경로에 다시 놓으면 다른 store로 보고 검토가 필요하다", "새 신원이 생기므로 모든 휴대폰을 다시 페어링해야 하고 긴급 차단·감사 기록·업데이트 롤백 방지 상태가 초기화된다".

| 멈춘 곳 | 다음 실행 |
|---|---|
| 확인 전, 재검사 실패 | 아무것도 안 바뀜. `StoreRemoved` |
| 오래된 슬롯 삭제 뒤 | 최신 값이 남아 `StoreRemoved`. 다시 FORGET |
| 두 값 삭제 뒤 flush 전 | 프로세스 종료면 보통 지워진 상태(`FirstRun`), 정전이면 되살아날 수 있음(`StoreRemoved`). 둘 다 안전 |
| flush 실패 | `DeleteError::Unknown` → 9. 다음 열기가 먼저 flush하므로 결과가 정해진다 |
| flush 뒤 | `FirstRun`. `recover`는 10 |

감사 기록은 없다(DB가 없다). 콘솔 출력만 남는다.

### 7.6 복구 뒤

- 확인 문구가 성공해도 Bridge를 시작하거나 차단을 풀지 않는다. 완료 문구 다음에 할 일을 출력한다: 네트워크를 끊은 채 정상 시작 → `devices`로 모두 폐기됐는지, `status`로 차단이 켜졌는지 확인 → 필요한 휴대폰을 정한 뒤 `unlock` → 다시 페어링. 예전 기기 ID는 되살릴 수 없고 새 ID를 받는다.
- 차단은 소유자가 콘솔에서 `unlock`할 때까지 유지된다. 복구 명령에는 해제 기능이 없다.
- 감사 항목(새 `AuditEvent` 없음, 스키마 v1 유지):

| 경우 | 항목 |
|---|---|
| 폐기 커밋 | 아직 폐기되지 않았던 기기마다 `DeviceRevoked(device_id)`, 그리고 항상 `EmergencyLocked` 하나. 시각은 확인 시점의 `at` 하나 |
| 마이그레이션 | 없음(기존과 같음) |
| 다시 실행 | 같은 규칙. 두 번째 실행은 보통 `EmergencyLocked`만 남긴다 |
| FORGET, 확인 안 함, 거부 | 없음. 콘솔 출력만 |

### 7.7 시험

모든 시험은 `TestRoot`(`AGETTALK_TEST_ROOT`, 고유 HKCU 키)와 실제 DPAPI, 실제 `Store::open`을 쓴다. 강제 종료는 기존 `parked_child`/`kill` 도우미를 쓰며 정전 시험이 아니다.

| 파일 | 확인할 것 |
|---|---|
| `crates/bridge-storage/src/record/tests.rs` | `Review`·`Serve`가 facts를 담음, 틀린 코드·다른 session의 허가 거부, `RevokedAll::check`가 기기 하나라도 활성이거나 차단이 꺼져 있거나 generation이 같으면 `None`, 마이그레이션만 하고 `finish_review` 불가 |
| 새 `crates/bridge-storage/src/store/recovery/tests.rs` | 7.2의 **모든 행**을 실제 폴더로 만들어 `Recovery::inspect` 결과와 "확인 전에는 DB·anchor·marker·기록 값이 그대로"를 확인. 각 `ReviewReason`에서 복구 후 `Store::open`이 `Serve`, 모든 기기 폐기, 차단 켜짐. 자발적 복구(`Serve`, `UpdateRecord`), anchor 늦음, 마이그레이션 포함(시험 스키마 v2), 이미 모두 폐기된 store, `FirstRun`에서 store가 생기지 않음 |
| 같은 파일(강제 종료) | 7.4 표의 모든 경계: `RecoveryConfirmed`, 기록 `Set`/`Flush`(Pending), `BeforeMigration`/`AfterMigration`, `BeforeAnchor`/`AfterAnchor`, `BeforeCommit`/`AfterCommit`, `RecoveryBeforeFinish`, 기록 `Set`/`Flush`(Active), `RecoveryDone`. 각 지점 뒤 정상 시작이 Serve가 아님(마지막 두 경우 제외), 다시 `recover` 하면 끝남, 끝난 뒤 모든 기기 폐기와 차단 |
| 같은 파일(FORGET) | 빈 폴더·폴더 없음에서 성공, marker·`store.init`·`store`·알 수 없는 파일·junction·느슨한 ACL에서 거부, `Delete(A/B)`·`DeleteFlush` 실패와 강제 종료, 끝난 뒤 첫 실행의 pin이 예전과 다름, 다른 경로의 기록과 상위 키는 그대로 |
| 같은 파일(복원) | 복구 뒤 복구 전 사본(DB+anchor, 폴더 전체)을 되돌리면 `Review`. Pending 중의 사본도 `Review`. 복구한 폴더를 다른 경로로 옮기면 `NoRecord` |
| `crates/bridge-storage/src/store/tests.rs` | 기존 시작 시험이 `inspect` 분리 뒤에도 같은 결과. 바뀐 오류 문구 |
| 새 `crates/bridge-daemon/src/recover_tests.rs` | 입력을 주입한 `recover::run`: 화면 항목, 이름 escape, 틀린 문구·입력 끝·128바이트 초과 → 8, 종료 코드 표 전체, 고정 포트로 설정해도 복구 중과 뒤에 두 포트가 바인드되지 않음 |
| 새 `crates/bridge-daemon/tests/recover_cli.rs` | 실제 프로세스: 콘솔이 아니면 2이고 폴더를 만들지 않음, 같은 폴더로 Bridge가 실행 중이면 1(`InUse`), `--service-addr`와 함께면 2. 소스 검사: `recover.rs`에 `Bridge::open`/`start`/`start_network`/`TcpListener`/pairing 사용 없음 |
| 수동 | 실제 콘솔에서 확인 입력, Ctrl-C 전후, 창 닫기 |

**되돌림 시험(일시적으로 바꿔 해당 시험이 실패하는지 확인)**
1. `RevokedAll::check`에서 차단 검사를 뺀다 → 복구 후 차단 단언 실패.
2. 폐기 커밋에서 기기 하나를 남긴다 → `check`가 `None`이 되어 9로 끝나야 하며, 성공을 기대하는 시험이 실패.
3. `finish_review`를 마이그레이션 직후 호출하게 한다 → 증명 값이 없어 컴파일 실패. 시험용 우회 값을 만들면 "마이그레이션만으로 끝낼 수 없음" 시험 실패.
4. 복구에서 일반 `ready()`를 쓴다 → 강제 종료 시험에서 폐기 전 상태가 Serve.
5. `inspect(Recover)`가 `FirstRun`에서 store를 만든다 → `FirstRun` 시험 실패.
6. 확인 문구를 `trim`한다 → 문구 시험 실패.
7. FORGET에서 재검사를 뺀다 → 확인 뒤 파일을 넣는 시험 실패.
8. 복원 탐지에서 기록 비교를 뺀다 → 복구 뒤 복원 시험 실패.

### 7.8 슬라이스와 순서

1 → 2 → 3은 순서대로 한다. 4는 3과 함께 초안을 쓸 수 있지만 시험 결과는 실행한 뒤에만 적는다.

| # | 내용 | 파일 | 규모(대략) | 담당·리뷰 |
|---|---|---|---|---|
| 1 | **판단과 허가.** `Decision` variant 변경, `RevokeRequest`/`RevokePermit`/`Reviewing`/`RevokedAll`, `begin_review`·`finish_review` 교체, `RecordStore::view`, `inspect(Purpose)` 분리, `Recovery::inspect`·`offer`(wildcard 없음)·`forget`, `lib.rs`의 `expect(dead_code)` 제거 | `record.rs`, `store.rs`, 새 `store/recovery.rs`, `lib.rs`, `record/tests.rs`, `store/tests.rs` | 코드 350줄, 시험 400줄 | senior-coder. **독립 리뷰(고위험)**: 시작 경로를 건드린다 |
| 2 | **복구 커밋.** `recovery_prepare`, `revoke_all_commit`, `finish_recovery`, 새 `FaultPoint`(`RecoveryConfirmed`, `RecoveryBeforeFinish`, `RecoveryDone`), 7.4 중단 표와 복원·FORGET 시험 | `store/recovery.rs`, `store.rs`(FaultPoint), 새 `store/recovery/tests.rs`, `test_support.rs`(필요하면) | 코드 250줄, 시험 600줄 | senior-coder. **독립 리뷰(고위험)**: 폐기 증명과 중단 처리 |
| 3 | **명령줄.** `recover` 인수, 콘솔 검사, 화면, escape, 확인, Ctrl-C, 종료 코드 8·9·10, `store_options` 재사용, 네트워크 없음 시험 | 새 `crates/bridge-daemon/src/recover.rs`, `recover_tests.rs`, `main.rs`, `exit.rs`, `bridge.rs`(`store_options` 공개 범위), 새 `tests/recover_cli.rs` | 코드 300줄, 시험 300줄 | senior-coder(확인과 네트워크 차단 때문). **독립 리뷰**, 4와 묶어도 됨 |
| 4 | **문구와 문서.** `ReviewRequired`·`StoreRemoved` 문구, RECOVERY.md(표, "처음부터 다시 시작", 복구 절차, 종료 코드), ADR-0004, THREAT_MODEL T29/T30, SECURITY_REQUIREMENTS, SECURITY_TEST_RESULTS(실행한 것만), RELEASE_CHECKLIST, §7·§12의 `--recover`를 `recover`로 | `store.rs`(문구), `docs/` 아래 문서 | 문서 150줄 | implementer. 3과 묶어 리뷰 |

`crates/bridge-admin`과 admin IPC 문서는 이 작업에서 건드리지 않는다. 나중에 GUI가 복구를 제공하더라도 로컬에서 같은 허가 API만 쓰고 원격 확인은 두지 않는다.

### 7.9 소유자 결정(권장안대로 설계함)

| # | 질문 | 권장 |
|---|---|---|
| D1 | 최신 사본 없이 예전 사본을 받아들일 수 있나 | **예**, 모든 기기 폐기와 차단을 전제로. 아니면 최신 사본을 잃은 소유자는 같은 경로를 영영 쓸 수 없다. 화면은 최신 사본 복원을 먼저 권한다 |
| D2 | 소유자가 무엇을 확인하나 | `REVOKE ALL <root 8자리>`, `FORGET <경로 id 8자리>`, 콘솔에서 한 번만. Bridge ID 입력 등을 더해도 보안 경계가 아니므로 추가하지 않는다 |
| D3 | FORGET이 데이터 폴더나 DPAPI 키도 지우나 | **아니요.** 폴더는 소유자가 옮기고 필요하면 직접 지운다. 재귀 삭제 코드는 링크·하드 링크 위험만 늘린다. DPAPI 마스터 키는 Windows 사용자 전체의 것이라 지우면 다른 프로그램이 망가진다. 옮긴 폴더의 키 파일은 그 폴더와 함께 처리한다(SSD 완전 삭제는 보장하지 않음) |
| D4 | `forget`을 별도 명령으로 둘까 | **아니요.** `recover` 하나가 판단에 맞는 것만 제시한다. 잘못된 명령을 고를 여지가 없다 |
| D5 | 문제가 없을 때(`Serve`)도 `REVOKE ALL`을 제시하나 | **예**, "선택 사항"으로. 이미지·VM 복원 뒤에 필요하다(§7). generation 1(`CreateRecord`)에서는 폐기할 것이 없으므로 제시하지 않는다 |
| D6 | 복구를 표시하는 새 감사 이벤트를 둘까 | **아니요(지금은).** `AuditEvent` 추가는 스키마 변경이고 예전 빌드가 읽지 못한다. `DeviceRevoked`와 `EmergencyLocked`로 충분하다 |

결정이 바뀌면 슬라이스 1을 시작하기 전에 이 부록을 고친다. D1·D3은 되돌리기 어려운 동작(폐기, 신원 재생성)에 관한 것이므로 특히 확인한다.

### 부록 7-가: 소유자 결정 (2026-12-02, 부록 7보다 우선)
- **D1: 최신 사본이 없으면 예전 사본으로 복구하지 않는다(소유자 결정, 부록 7의 권장안과 다름).**
  - 롤백·분기·복원이 감지된 저장소는 모든 기기 폐기(REVOKE ALL) 방식으로도 받아들이지 않는다.
  - 소유자가 할 수 있는 일은 두 가지다.
    1. 최신 사본(DB+anchor 또는 데이터 폴더 전체)을 다시 넣고 정상적으로 시작한다.
    2. FORGET으로 처음부터 다시 시작하고 모든 폰을 다시 페어링한다.
  - REVOKE ALL은 롤백 증거가 없는 검토 사유에만 허용한다. 예를 들면 기록이 없거나 손상됐지만 DB와 anchor가 일치하는 경우다. 사유별 허용 여부는 1단계 구현에서 표로 정하고 리뷰를 받는다.
  - 롤백 가능성을 배제할 수 없는 사유는 허용하지 않는다.
- **D3: FORGET은 HKCU의 복원 감지 기록 값 두 개만 지운다.** 데이터 폴더는 소유자가 직접 다른 곳으로 옮긴다. DPAPI 키는 지우지 않는다.
- D2, D4, D5, D6은 부록 7의 권장안을 따른다. 다만 D5(정상 상태에서도 REVOKE ALL 제공)는 D1에 맞춰 롤백 증거가 없는 경우에만 제공한다.

#### 7-가 표: 사유별 복구 동작 (1단계 구현, 2026-12-02, 리뷰 전)
코드: `record.rs`의 `review_action`, `store/recovery.rs`의 `offer`·`refuse`. 모두 wildcard 없는 match다. "최신 사본만"은 그 경로에 최신 사본을 되돌리는 것 외에는 폴더를 옮기고(기록이 남아 있으면 FORGET) 처음부터 다시 시작하는 방법뿐이라는 뜻이다. "FORGET만"은 어떤 사본을 되돌려도 통과하지 못한다는 뜻이다.

| 판단 | 사유 | 동작 | 근거 |
|---|---|---|---|
| Review | `NoRecord` | 최신 사본만 | 옮기거나 복사한 예전 사본, FORGET 뒤 되돌린 예전 사본, 이미지 복원으로 볼륨 ID가 바뀐 경우가 모두 이렇게 보인다. DB와 anchor는 함께 복원되므로 둘이 일치해도 예전 사본이 아니라는 증거가 아니다 |
| Review | `NoReadableRecord` | FORGET만 | 읽을 수 없는 값이 더 새로운 generation이었을 수 있다. generation 2 이상인 어떤 사본도 같은 결과가 된다 |
| Review | `RecoveryUnfinished` | FORGET만 | `ReviewPending`에는 generation과 root가 없어 그 뒤 store가 바뀌었는지 알 수 없다. 무엇을 되돌려도 Pending이 최신으로 남는다 |
| Review | `DifferentStore` | 최신 사본만 | 다른 store로 바뀌었다(교체나 복원) |
| Review | `DamagedSlot` | 최신 사본만 | 손상된 값이 더 새로운 기록이었을 수 있다. 그렇다면 그 사본은 한 커밋 앞서므로 통과한다 |
| Review | `Mismatch` | 최신 사본만 | 예전, 분기, 연결되지 않음, 두 커밋 이상 앞섬: 롤백이나 분기의 증거 |
| Review | `ImpossibleSlots` | FORGET만 | 이 프로그램이 함께 쓰지 않는 두 값. 어떤 사본에도 그대로 남는다 |
| Serve, UpdateRecord | — | REVOKE ALL(선택) | 기록과 일치하거나 정상적인 한 커밋 차이. 탐지할 수 있는 롤백 증거가 없다(D5) |
| CreateRecord, FirstRun | — | 할 일 없음 | store를 만들지 않는다(R4) |
| StoreRemoved | — | FORGET(또는 최신 사본) | 빈 폴더와 남은 기록 |
| Refuse | `NewerRecordFormat`, `UnknownRecord`, `NewerRecordVersion` | 거부 | 새 버전이 썼을 수 있다. 최신 Bridge 설치. 기록을 지우지 않는다 |
| Refuse | `StoreMissing`, `InterruptedFirstRun`, `UnexpectedContents`, `InvalidStore`, `AnchorMismatch`, `ImpossibleStore`, `OutOfDate` | 거부 | 시작과 같은 오류와 조치. 폐기로 고칠 수 없다 |

- **REVOKE ALL을 허용하는 검토 사유는 없다.** 소유자의 예시("기록이 없거나 손상됐지만 DB와 anchor가 일치")는 롤백을 배제하지 못한다. DB와 anchor는 같이 복원되기 때문이다. 허용하려면 소유자가 그 위험을 받아들인다고 다시 결정해야 하며, 그때는 `review_action`의 한 행과 시험의 기대값만 바꾼다.
- **2단계 전에 정할 것:** 자발적 REVOKE ALL이 중간에 멈추면 `RecoveryUnfinished`가 되고, 위 표에 따라 FORGET 외에는 방법이 없다. 이 상태로 2단계를 배포하면 정전 한 번에 신원을 잃는다. 선택지: (가) Pending 기록에 확인 시점의 generation·root를 담는 새 형식(기록 형식 변경, 별도 설계), (나) 복구에서 마이그레이션을 금지하고 다른 슬롯의 Active와 정확히 이어지는 경우만 다시 실행 허용(`decide` 변경), (다) 이 위험을 받아들임. 권장은 (가)다.

### 부록 7-나: 1단계 결과에 따른 범위 축소 (2026-12-02, 부록 7과 7-가보다 우선)
- 1단계의 결정표에 따르면 D1에서는 **어떤 검토 사유에서도 롤백 가능성을 배제할 수 없다.** 따라서 REVOKE ALL로 복구할 수 있는 사유가 없다. 7-가에 예로 든 "기록 손상 + DB·anchor 일치"도 같다. DB와 anchor를 함께 되돌리면 둘은 여전히 일치하기 때문이다. 예시가 틀렸고 7-가 표가 맞다.
- **정상 상태에서 선택적으로 하는 REVOKE ALL(D5)도 없앤다.** 실행 중인 Bridge에서 기기 폐기와 긴급 차단으로 같은 결과를 얻을 수 있다. 이 기능이 중간에 끊기면 FORGET 말고는 빠져나갈 방법이 없고, 막으려면 기록 형식을 바꿔야 한다.
- **4단계에서 남은 일**
  - `recover` 명령: 저장소를 읽기만 하고 진단한 뒤 원인과 선택지(최신 사본, FORGET, 최신 Bridge 설치)를 보여준다.
  - FORGET: HKCU 기록 값 두 개만 삭제하며, 입력 확인을 거친다.
  - 메시지(R5)와 RECOVERY.md를 고친다.
  - 부록 7의 2단계(REVOKE ALL 커밋)는 하지 않는다.
- 1단계에서 만든 REVOKE ALL 관련 타입(`RevokeRequest`, `RevokePermit`, `Reviewing`, `RevokedAll`, `begin_review`/`finish_review`의 복구 경로)은 쓰이지 않으면 제거한다. 남아 있는 경로로 다시 열릴 수 없게 하기 위해서다.

#### 7-나 구현 결과 (2026-12-02, 독립 리뷰 전)
- **지운 것:** `RevokeRequest`, `RevokePermit`, `Reviewing`, `RevokedAll`, `RevokeKind`, `ReviewRequest`, `ReviewOffer`, `Matching`의 facts, `MissingCommit::voluntary`, `ReviewAction::RevokeAll`, `begin_review`·`finish_review`와 `reviewing` 상태, `lib.rs`의 재공개. `begin_review`·`finish_review`는 1단계 이전(3단계)에도 REVOKE ALL 복구만을 위한 것이었으므로 남긴 것은 없다. `Decision::Serve`와 `Decision::Review(ReviewReason)`는 facts를 담지 않는다(R3은 허가를 위한 것이었다). `State::ReviewPending`은 예전 개발 빌드가 쓴 값을 읽기 위해서만 남겼다(쓰는 코드는 시험 전용).
- **결정표(wildcard 없음):** `Serve`→할 일 없음(일치), `UpdateRecord`→할 일 없음(한 커밋 차이), `FirstRun`·`CreateRecord`→할 일 없음, `Review`의 `NoRecord`·`DifferentStore`·`DamagedSlot`·`Mismatch`→최신 사본만, `NoReadableRecord`·`RecoveryUnfinished`·`ImpossibleSlots`→FORGET만, `StoreRemoved`→최신 사본 또는 FORGET, `Refuse`→시작과 같은 오류(더 새로운 기록이면 최신 Bridge 설치). 검토 사유가 "최신 사본 또는 FORGET"으로 가는 행은 없다. FORGET은 저장소를 옮긴 빈 폴더에서만 가능하기 때문이다.
- **FORGET:** `StoreRemoved`(잠금 파일만 있는 폴더)에서만. 콘솔에서 정확한 `FORGET <경로 id 8자리>`. 지우기 전에 같은 잠금 아래 폴더, 키 경로(링크·권한), 키 내용(하위 키와 `A`·`B` 외 값 없음), 두 값(바이트 비교)을 다시 확인. 순서는 아래 리뷰 후 수정을 따른다.
- **`recover` 명령:** `crates/bridge-daemon/src/recover.rs`. 종료 코드 0, 1, 2, 8(확인 안 함), 9(FORGET 미완료), 10(할 일 없음), 11(검토, 여기서 할 일 없음). R5 문구는 `agettalk-bridge recover`를 가리킨다. 실제 콘솔 입력·Ctrl-C·창 닫기는 수동 확인 전이다.

#### 7-나 리뷰 후 수정 (2026-12-02, 재리뷰 전)
- **FORGET 삭제 순서:** 예전에는 "최신 유효 값"의 반대쪽을 먼저 지웠다. 그런데 최신 값은 유효한 값만 보고 정하므로, 유효 N + 손상(N+1이었을 수 있음)에서 손상 값을 먼저 지운 뒤 멈추면 N만 남고, 되돌린 N 사본이 `Serve`가 됐다(FORGET 전에는 `DamagedSlot`으로 거부). 이제 `record.rs::forget_order`가 **유효 값을 먼저(오래된 것 먼저), 손상 값을 마지막에** 지운다. flush 지점 이름은 `DeleteFlushFirst`. 첫 삭제 뒤 남는 것과 그때의 판단:

| 두 값(어느 쪽이든) | 먼저 | 남는 것 | 빈 폴더 | 되돌린 사본 |
|---|---|---|---|---|
| 유효 N-1, 유효 N | N-1 | 유효 N | `StoreRemoved` | N `Serve`, N+1 연결 `UpdateRecord`(전과 같음), 예전 `Mismatch` |
| 유효 N, 손상 | 유효 | 손상 | `StoreRemoved` | generation 2 이상 모두 `NoReadableRecord`(N은 전에 `DamagedSlot`, N+1은 `UpdateRecord`) |
| 손상, 손상 | `A` | 손상 | `StoreRemoved` | `NoReadableRecord`(전과 같음) |
| 유효, 없음 | 유효 | 없음 | 첫 실행 | `NoRecord` |
| 손상, 없음 | 없음(변화 없음) | 손상 | `StoreRemoved` | `NoReadableRecord`(전과 같음) |
| Active, 더 새로운 Pending | Active | Pending | `StoreRemoved` | `RecoveryUnfinished` 또는 `DifferentStore`(전과 같음) |
| Pending, 더 새로운 Active | Pending | Active | `StoreRemoved` | 첫 행과 같음 |
| 함께 쓰지 않는 두 유효 값 | 오래된 쪽 | 다른 쪽 | `StoreRemoved` | 남은 값과 맞는 사본 `Serve`(전에는 `ImpossibleSlots`/`DifferentStore`) |

  - 마지막 행만 멈춤 때문에 거부되던 사본이 열린다. 이 프로그램은 그런 쌍을 쓰지 않는다(같은 사용자의 변조나 프로그램 오류만, 범위 밖). 레지스트리에는 두 값을 한 번에 지울 트랜잭션이 없다.
  - generation 1 사본은 유효 값이 남지 않은 모든 상태에서 받아들인다(`CreateRecord`). generation 1에는 기기도 긴급 차단도 없으므로 의도된 동작이다.
  - 시험: Pending이 오래된 쌍을 뺀 모든 행을 실제 `Store`·레지스트리·자식 프로세스 강제 종료로 시험한다(`store::recovery::tests::forget_stopped_*`, 각 단계 앞과 끝, 되돌린 사본의 판단 포함). 순서 자체는 `record::tests::forgetting_deletes_valid_records_oldest_first_and_damage_last`가 Pending이 오래된 쌍까지 확인한다.
- **시작 문구:** `ReviewRequired`는 선택지를 말하지 않고 "`agettalk-bridge recover` to see which options apply here"만 안내한다. `NoReadableRecord`·`RecoveryUnfinished`·`ImpossibleSlots`에서는 어떤 사본도 통과하지 못하기 때문이다. 사유별 선택지는 `recover`만 보여 준다.
- **미리 입력한 줄:** `recover`는 질문 뒤 읽기 직전에 `FlushConsoleInputBuffer`로 콘솔 입력 버퍼를 비운다. 실패하면 읽지 않고 확인 안 함(8). 실제 콘솔에서 버려지는지는 수동 확인 전이다.
- **확인 뒤 Ctrl-C:** 답을 읽은 뒤 `Checking the answer` 문구를 내고, 그 뒤의 Ctrl-C는 읽지 않는다(시험 있음).

## 부록 8: 스키마 2, 기기 키 지문 (2026-12-03, 구현 에이전트 보고, 독립 리뷰 전)
- **무엇:** 기기 기록에 `device_spki_fingerprint`(nullable)를 더했다(admin-gui.md 3.3). **SQL 열이 아니라 봉인된 기기 기록 안의 필드다.** 다른 필드처럼 봉인되고 root가 덮으므로 변조·되돌림이 드러난다. 평문 SQL 열이면 root 밖이라 인증되지 않는다. 그래서 `db::V2`는 테이블을 더하지 않는 빈 단계이고, 스키마 2의 의미는 "기기 기록에 이 필드가 반드시 있다(문자열 또는 `null`)"이다. 스키마 1 기록은 이 필드가 없어야 하고, 스키마 2 기록은 반드시 있어야 한다(`deny_unknown_fields`, 빠지면 손상으로 거부). 스키마 1 저장소에 알려진 지문을 쓰려 하면 조용히 버리지 않고 `Encode` 오류다.
- **마이그레이션:** 기존 규칙 그대로다. `finish_start`의 단계마다 `catch_up` → `migrate_one`(한 트랜잭션에서 모든 기록을 새 버전으로 다시 봉인, 이때 기존 기기는 `null`로 쓰임) → anchor → `advance`. `user_version`은 2가 되고, 스키마 1 빌드는 스키마 2 저장소를 `NewerSchema { found: 2, supported: 1 }`로 거부하며 건드리지 않는다(손상으로 읽지 않음). 기존 기기는 `null`로 남고 화면은 "알 수 없음"을 보여 준다. 지문을 나중에 채우는 경로는 없다(만들어 내지 않음).
- **시험:** `db::tests::device_records_have_the_form_of_their_schema`(두 형식, 교차 거부, 스키마 1의 지문 거부, 상태 왕복), `store::tests::a_schema_1_store_migrates_to_2_and_keeps_its_devices_without_a_fingerprint`(열기 → 마이그레이션 → 다시 열기, 지문 왕복, 폐기 뒤 유지), `newer_schema_is_refused_and_untouched`(실제 스키마 2와 스키마 1 빌드), 새 단계만의 중단 지점 시험 `record::tests::a_stop_at_any_boundary_of_the_migration_to_schema_2_never_needs_a_review`(프로세스 안, 13개 경계)와 `a_process_killed_while_migrating_to_schema_2_never_needs_a_review`(자식 프로세스 강제 종료, 13개 경계). 둘 다 `BeforeMigration`·`AfterMigration`·`AfterRecord`를 지나고 다음 시작이 검토 없이 끝남을 확인한다. 시험용 스키마(`SCHEMA_3`, `TEST_SCHEMA_2`)는 실제 스키마 뒤에 단계를 붙이도록 바꿨다(세대 수는 같음).

## 부록 9: 스키마 3, SSH·DB 설정 기록 (2026-12-03, S5-1 구현 에이전트 보고, 독립 리뷰 전)
- **무엇:** `db::V3`가 테이블 5개(`profile`, `host_key`, `ssh_key`, `approval_key`, `room`, 모두 `id TEXT PRIMARY KEY, body BLOB`)를 더한다. 기록 형식은 `crates/bridge-storage/src/rooms.rs`. 기기처럼 **봉인된 기록**이고(스키마·테이블·행 ID가 AAD), root가 행 해시를 모두 덮는다(테이블 태그 3~7, 다시 쓰지 않음). 모든 필드가 기록 안에 있고 평문 열은 없다. `null`일 수 있는 필드도 반드시 있어야 하고(`present`), 모르는 필드는 거부, 크기 상한(SSH 키 16 KiB, TLS 인증서 16 KiB 등). 호스트 키와 승인 키의 행 ID는 내용에서 만든다(주소가 행 ID에 드러나지 않음, 같은 키는 한 번만). 읽을 때 행 ID가 내용과 다르면 손상.
- **삭제:** 기기·상태와 달리 이 기록은 지울 수 있다(잊은 호스트 키, 지운 SSH 키, 폐기한 승인 키). 삭제도 커밋 하나이고 root가 바뀐다. `Change`에 삭제 목록이 생겼고, 지울 행이 DB에 없으면 커밋하지 않는다. 기기·상태 행 삭제는 여전히 `Encode` 오류.
- **API:** `Loaded.rooms`, `StoreHandle::save_rooms(Vec<RoomsOp>)`(없는 기록 삭제·형식이 틀린 기록·폐기되었거나 없는 기기의 승인 키는 `Refused`, 아무것도 쓰지 않음). `revoke_device`는 그 기기의 승인 키를 같은 커밋에서 지운다.
- **마이그레이션:** 기존 규칙 그대로(`finish_start`: 단계마다 `catch_up` → `migrate_one` → anchor → `advance`). 스키마 2 저장소에는 이 기록이 없으므로 테이블 생성과 전체 재봉인만 한다. 스키마 2 빌드는 스키마 3 저장소를 `NewerSchema { found: 3, supported: 2 }`로 거부하고 건드리지 않는다.
- **시험:** `store::tests::room_records_round_trip_through_a_restart`, `room_records_are_sealed_and_covered_by_the_root`(평문 없음, 이전 행 되돌림·행 삭제 → 손상), `revoking_a_device_removes_its_approval_keys`, `newer_schema_is_refused_and_untouched`(스키마 3 + 스키마 2 빌드 추가), 중단 지점 `record::tests::a_stop_at_any_boundary_of_the_migration_to_schema_3_never_needs_a_review`와 `a_process_killed_while_migrating_to_schema_3_never_needs_a_review`(스키마 2 시험과 같은 함수로 일반화). 시험용 스키마(`SCHEMA_3`, `TEST_SCHEMA_2`, `SCHEMA_2`)는 실제 스키마 뒤에 단계를 붙이도록 `V3`를 넣었다.
