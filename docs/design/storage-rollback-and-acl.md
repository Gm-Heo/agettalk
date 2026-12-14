> Status: **design proposal, not implemented** (2026-12-01). This is the original design text for backup restore rollback (F1) and data directory permissions (F2). It is not a test result; once implementation and verification are finished, it will be reflected in ADR-0004.
> Progress basis: Decisions 1 and 2 follow the recommended options. Decision 3 is decided by the owner before G4; until then, external access is not opened.

# F1/F2 design: rollback detection and data-directory permissions

This was design only: I edited nothing and ran no builds or tests. I never opened `%LOCALAPPDATA%\AGETTALK`; I only read ACLs on its parents, D:\, TEMP and HKCU.

**Re-read before editing.** Line numbers are from 18:16 on 2026-12-01. While I was working, `store.rs` and `db.rs` also changed, not just the pairing files. `store.rs` is now 772 lines and `db.rs` 891. From the parts I re-read and the new function list, the `db.rs` change looks limited to SQLCipher settings and hiding key errors. I did not read those new functions. The schema, rows, audit events and root logic I rely on are unchanged.

## 1. Recommendation

> **Superseded (2026-12-02):** The `--recover`, `REVOKE ALL`, and the recovery explanation that accepts an older copy in this section are superseded by appendices 7-A and 7-B. Recovery now only diagnoses with `agettalk-bridge recover` and guides the user to one of: the newest copy, FORGET, or a fresh install of the newest Bridge. Do not carry it over into owner guidance.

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

> **Superseded (2026-12-02):** The `--recover`, `REVOKE ALL`, and the recovery explanation that accepts an older copy in this section are superseded by appendices 7-A and 7-B. Recovery now only diagnoses with `agettalk-bridge recover` and guides the user to one of: the newest copy, FORGET, or a fresh install of the newest Bridge. Do not carry it over into owner guidance.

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

> **Superseded (2026-12-02):** The `--recover`, `REVOKE ALL`, and the recovery explanation that accepts an older copy in this section are superseded by appendices 7-A and 7-B. Recovery now only diagnoses with `agettalk-bridge recover` and guides the user to one of: the newest copy, FORGET, or a fresh install of the newest Bridge. Do not carry it over into owner guidance.

Use this text only after the code and listed tests are done. Until then, mark it as planned. Keep the old warnings in place, and don't list tests as passed until they run.

### ADR-0004: new section; replace the old rollback row and ACL limit

> ## Rollback record outside the directory
>
> To catch replacing both `bridge.db` and `anchor` with an older copy together, the last commit is also recorded in HKCU. The record is kept separately for each canonical path of the data directory (based on the volume GUID), and protects the store id, path id, state, sequence number, generation and root with DPAPI CurrentUser. The `db.key` key is not used. That key could authenticate a restored store's record, but if the directory is missing the record cannot be read, and it does not prevent replay attacks. DPAPI does not stop malware running as the same user.
>
> The write order is **DB → anchor → HKCU record (flush after write) → report success**. Before the next commit, bring both the anchor and the record up to date. A mismatch is treated as a normal interruption and recovered only when the DB is exactly one generation ahead and `prev_root` continues. The record alternates writes between two slots. A damaged slot is treated as possibly having been newer. Migrations follow the same rule at each step.
>
> Any other mismatch, or a generation greater than 1 with no readable record, is rejected as `ReviewRequired`. **Neither the service nor the pairing listener is opened.** If generation 1 has no readable record, a record is created. At that point no device is registered, and anyone able to delete both the record and the store could create a first run anyway. An empty directory that still has a record is not treated as a first run. Unsafe permissions, access errors, and a record with a newer format are not sent to review; startup is refused. Failures of existing store checks, such as a DB/`anchor` mismatch, are not bypassed either.
>
> If the owner enters the confirmation phrase in the local `--recover`, `ReviewPending` is saved first. Then **a change that revokes all devices in the restored DB and turns on the emergency lock is committed at once.** Only after the anchor is also updated is it switched to a normal record. If it stops midway, review is required again. Confirmation alone does not lift the block or start the Bridge. Devices paired after the backup are not in the DB, so they remain refused. Revocation records are not deleted from the DB. Since no revocation list is kept in HKCU, there is no retention period to set separately.
>
> **Limits:** Disk images, VM snapshots, and offline profile restores in which HKCU was rolled back to the same point cannot be detected. A VM snapshot that includes memory may skip the startup check. Until test results exist, System Restore behavior is not claimed as detected. Same-user malware and administrators are out of scope. Roaming, mandatory, and temporary profiles are not supported. Changes made before success was reported may not have been saved. Storage devices that do not honor flushes are not guaranteed either. Detecting rollback of this whole state requires trusted hardware or an outside record that does not roll back together. A vTPM can roll back together with its VM.
>
> Before the update feature ships, update rollback-prevention values must also be added to this record. Before certificate renewal is introduced, a maximum period that cannot be extended by repeated renewal must be set. Frequent message storage does not use this commit path.
>
> ## Data directory permissions
>
> A new directory is created **at the same time as** a protected DACL that allows only the current user, SYSTEM, and Administrators. Each time it is opened, the code checks that the volume is a local fixed NTFS volume and whether ACLs are supported, and checks every parent folder in order from the volume root. `subst`, network paths, and reparse points are refused. Even if another account could dangerously change a parent folder's name, permissions, or entries, it is refused. Every entry inside the data directory has its owner, DACL, and reparse point checked, and the file's hard-link count is also checked. **No read permission is given to other accounts**, because a file could be opened without sharing to block anchor updates. The same rules apply to the default location and `--data-dir`, and write permission on the HKCU record key is also checked.
>
> An existing unsafe ACL is **not changed; startup is refused.** Since parents are checked from the top, an untrusted account has no permission to change the path that was checked. However, handles opened before an ACL was fixed may remain valid, so after fixing it manually Windows must be restarted. The same user and administrators cannot be blocked. The executable must also be placed where other users cannot modify it.

Replace these parts of ADR-0004:
- **Old rollback row:** restoring only `bridge.db` and `anchor` together differs from the HKCU record, so startup is refused. If HKCU is also rolled back to the same point, it is not detected.
- **"Known limit" test text and the paragraph after it:** refer to the new detection test. Also update the anchor-failure text for both protections and remove the claim that only TPM can stop the F1 attack.
- **First-run text:** "lock file only" also requires **no HKCU record**. The limit applies only when both are gone, or when the path is new and empty.
- **Existing stores:** generation 1 gets a record automatically. For later generations, the owner runs `--recover` and pairs all phones again.
- **Other text to update:** remove statements that ACLs are unchecked, and add the new order and failure results to the write-order table. Replace the `AnchorBehind` explanation with "DB saved, but a protection file wasn't updated."

In THREAT_MODEL T29, describe HKCU detection and its full-rollback limit. Update T30 for an empty directory with a remaining record. Add T31 for another local user changing the data directory, with F2 as the defense. Add SEC-DATA-09 and SEC-DATA-10, checking that those IDs are still unused, and update SEC-REVOKE-04. Record only tests that actually ran.

### RECOVERY.md: replace the backup/restore and start-over sections

> ## Backup and restore
>
> - Before backing up, stop Bridge and copy the **entire** data directory. Do not use it for moving to another PC or another path. Do not copy, delete, or roll back the registry record directly.
> - **Before restoring, disconnect the PC from the network and turn off Bridge auto-start.** With Bridge stopped, restore the entire set of files from the same point in time to the original path. Do not mix files.
> - When `ReviewRequired` is shown, the service and pairing are both off. **If a newer normal copy exists, first restore that copy in full.** If it is before entering the confirmation phrase, you can start with the newest copy restored, without re-pairing.
> - If there is no newest copy, run `agettalk-bridge --recover` directly on the PC. If you use a custom path, also specify the same `--data-dir`. The list may be missing devices or changes made after the backup. Entering the `REVOKE ALL <코드>` (the code shown on screen) exactly will **revoke all devices and turn on the emergency lock.** After that, the previous state cannot be restored. If no completion message appears, run the same command again.
> - When it completes, start Bridge and confirm that all devices are revoked and the emergency lock is on. When ready, run `unlock` and re-pair only the phones you need. This step cannot be approved from a remote device.
> - **If you restored a disk image, VM snapshot, System Restore, or an entire Windows profile, run `--recover` and enter `REVOKE ALL` before connecting to the network, even if Bridge shows as normal.** If the registry was also rolled back together, Bridge may not notice the restore. A VM snapshot that includes memory can bring back a running Bridge as it was. Open the restored VM with the network disconnected, stop Bridge first, then run `--recover`. Do not connect to the network until this is finished.
> - If you logged in with a temporary Windows profile, do not run `--recover`. Log in with the original profile and try again. Roaming profiles and mandatory profiles are not supported.
> - If `does not match its rollback anchor` appears, it cannot be skipped with `--recover`. Restore the entire `store` from the same point in time. The same applies to a damaged store or a store with missing files.
> - If the rollback record cannot be read or written, do not delete data or the registry. Fix the HKCU permission and storage space problem, then restart. If the stop was a normal interruption, recovery happens automatically without re-pairing.
> - If `saved, but ... could not be updated` appears, the change was saved to the DB, but rollback protection was not completed. **Resolve the cause and retry the same operation before restarting.** Do not treat it as complete until the success message appears.
>
> ## Unsafe data directory
>
> Bridge does not automatically fix unsafe folder permissions. Check the path, SID, and reason shown in the error. If the folder is empty, delete it and let Bridge create it again, or use a different safe path. If a parent folder is unsafe, do not fix only the child folder's permissions. If existing data is present, back it up first, then fix the permissions and owner of every entry. **Other users may already have files or folders open, so restart Windows after fixing permissions.** If it is still refused after that, do not use it. Fixing permissions does not undo tampering or deletion that has already happened. FAT/exFAT, network drives, `subst` drives, and paths containing links or junctions are not supported.
>
> ## Starting over
>
> 1. Stop Bridge and move the **entire** data directory to a safe place.
> 2. Run `agettalk-bridge --recover` at the same path. If a saved rollback record exists, enter the `FORGET <코드>` (the code shown on screen). If files or folders remain, this operation is refused. Do not edit the registry directly.
> 3. Start Bridge normally and confirm that `FIRST RUN` is shown. A new identity (pin, Device CA) is created, so all phones must be paired again. The emergency lock, audit log, and update rollback-prevention state are also reset.
>
> Default uninstall keeps the data and rollback record. To delete all data as well, it must be deleted from the Windows account that used Bridge. If the process was interrupted, clean up in the order above.
>
> **When updating an existing store to the new version:** if the store already has committed changes (generation 2 or higher), run `--recover` on first start and pair the phones once more. Do not reopen it with an older Bridge version. Older versions do not apply the new protections.

Update the situation table to match. Keep the existing steps for an interrupted first run, with one addition: if deleting **only** `store.init` later causes a "store removed" error, use `FORGET`. Keep the note that secure deletion isn't guaranteed. Remove the old advice to check the device list after restore and to move only the data directory for a reset.

INSTALL.md should say: The newly created `D:\agettalk-dev` is allowed by the ACL rules on this PC. However, the data directory under `D:\Project` is refused, and external connections must not be tested with a program run from under it. Keep this marked as planned until tested. Also explain the new safe test root and the isolated HKCU test key.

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

# Appendix: Decisions after the Step 1-2 review (2026-12-01, before implementation)

Where this differs from the main text, follow this appendix.

- **`prev_root` of generation 1:** It is the hash of the empty index of the actual initial DB, not 0. Remove the condition that refused anything other than 0, and test with the value from an actually initialized DB.
- **Enforce the order with types:** The API enforces the order path check → lock → folder content check → record read. Only a directory that was checked can be locked, and the record must be openable only after the content check finishes. The lock file is opened without following links.
- **Record only chained commits:** `advance` is allowed only when it is the next generation and `prev_root` equals the verified root. `UpdateRecord` and `CreateRecord` carry the facts the decision was based on, so they cannot be recorded with different values. `finish_review` receives the actual store id and compares it.
- **If recording fails after a DB commit:** always convert it to `AnchorBehind` ("Saved, protection info behind" (「저장됨, 보호 정보가 늦음」)). It must not be convertible to `NotSaved`, and errors that retrying cannot fix are distinguished.
- **Commits during startup:** Before and after each migration step and `raise_installed_version`, the anchor and record are also brought into line in order. Forced termination is tested at every boundary so that a normal interruption does not lead to a recovery request.
- **FORGET:** It requires an authorization value that can be created only from the result of checking that the directory is empty and no records remain, and the code entered by the user. Immediately before deletion, the check is repeated while the lock is still held.
- **DPAPI errors:** Only errors confirmed by the docs and actual testing to be blob corruption are treated as corruption. All other errors, including unknown ones, refuse startup. A temporary failure must not cause all devices to be discarded.
- **Records that are too large:** They may be a newer format, so they are handled as a refusal, not corruption, and are never deleted.
- **Conflicting normal slots:** If, after the same user's tampering, a power loss also happens during recovery, a state that needs review can disappear. Tampering by the same user is out of scope, so it is documented as a limitation.
- **Side effects:** Cloning or imaging work that changes the volume GUID requires review, and ReFS, Dev Drive and junction profiles are refused. This is explained in the error messages and RECOVERY.md. The permissions needed to create registry subkeys are also checked against the docs and actual behavior.

## Appendix 2: Decisions after DPAPI measurements (2026-12-01, before implementation)

- **Basis:** Microsoft's docs say not to judge tampering by specific error codes. On this PC too, a corrupted blob returned several different errors, and some of them decrypted successfully. Therefore **no DPAPI error is used as evidence of corruption.**
- **Format:** Use the rollback-record-only format `AGTREC01 || SHA-256("agettalk-rollback-record-checksum-v1\0" || blob) || blob`. `blob` is a pure DPAPI blob, and the inner purpose, store id and body format are not changed. The `AGTKEY01` format used by the key file is also not changed. No rollback record has actually been saved yet, so no previous format is supported. The overall size cap stays at 4096 bytes.
- **Meaning of the check value:** It is for finding data accidentally damaged (such as a record cut off by a power loss), not for authentication or tamper prevention. Even when the check value matches, the record must also pass both DPAPI and the inner checks.
- **When it is judged corrupt:** The whole value was read as `REG_BINARY`, does not exceed the size cap, and (a) does not start with `AGTREC` or is shorter than 8 bytes, (b) is `AGTREC01` but the check value is missing or does not match, or (c) passed both the check value and DPAPI verification but belongs to a different path. The existing §6 rules apply to corrupted slots. Because it may have been a newer record, it goes through review or safe recovery and is not treated as normal.
- **When it is refused:** the check value matches but DPAPI fails; the version after `AGTREC` is unknown; size exceeded; wrong registry type; read error; unknown inner format. In all these cases startup is refused without changing or deleting the record, and it cannot be skipped even with a recovery command.
- **Fixed rule for all future formats:** A rollback record is always `REG_BINARY`, starts with `AGTREC`, and is at least 8 bytes. The next 2 bytes are the version. A new version must change this value. If this rule were changed, an older version could mistake a new record for corruption and delete it.
- **Limits:** If a power loss changes only the 2 version bytes, corruption cannot be told apart from a new version, so startup is refused. Tampering by the same user cannot be prevented. An actual power loss has not been tested yet.

### Must-follow points for Step 3
- Finish all checks of the DB, anchor, key and identity **before** the first write. The current `load_existing` runs migration and anchor recovery before the identity check, so they must be split.
- Call `catch_up` only before the commit, and `advance` only after the commit and the anchor update. Review every call site. Calling `catch_up` after your own commit can report changes that were already saved as unsaved.
- In `Store`, keep `RecordStore` as the last field so the lock is released after the DB is closed. The daemon's "retry" guidance (「다시 시도」) must not appear for errors that cannot be retried.
- `begin_review` may be called only when both an actual `Review` decision and the confirmation code entered by the owner are present. Even for a matching record, when the owner wants to revoke all devices (§7), use only the separate permission created from a `Serve` decision and the confirmation code. Never proceed on `Refuse`.

## Appendix 3: Decisions after the check-value review (2026-12-01, before implementation)

The review found no path that wrongly judges a temporary DPAPI error or a new format as corruption. Before connecting to the store, the following must be resolved.

**Before or together with Step 3**
- Pass **whether an error is one that retrying cannot fix** as a type in `StoreError`. The daemon does not suggest "retry" (「다시 시도」) for such errors and blocks further writes. It does not block applying the emergency block and revocation in memory.
- Create a `test-hooks` helper so that the store and daemon tests use a safe test folder and a unique HKCU key together. The test folder must **always be set** with `AGETTALK_TEST_ROOT` and is not automatically switched to C. Make it possible to run rollback-record failure tests in the daemon too. Do not include it in release builds.
- First, without writing, check the DB, anchor, key and identity, and call `decide` once. Then proceed in the order: anchor recovery, rollback record, migration, marker. Do not call `decide` again before or after writes. In `ready()`, call `catch_up` after bringing the anchor into line; in commit, call `advance` after updating the anchor. Keep the separate marker check and the `InUse` and `NotAbsolute` errors. Do not lock the lock file twice, and keep `RecordStore` as the last field of `Store`.
- Refuse an empty DPAPI blob before writing. If the value read has a matching check value but the blob is empty, it is still treated as corrupt. This adds an exception to corruption condition (b) in Appendix 2.
- `update`, `catch_up` and `advance` also re-read the target slot just before writing. If a new version, an unknown value, a read error or a higher `seq` is seen, do not overwrite. This check and the write are not atomic. It is also not a feature that prevents tampering by the same user.
- If only Step 3 is applied, a development store at generation 2 or later cannot be opened, and there is no way to recover it. The real data folder does not exist yet, but **do not ship or write to real data until both Steps 3 and 4 are verified.**

**Before Step 4**
- `begin_review` may be called only with an actual `Review` decision and a confirmation code, or, when the owner requests it on `Serve`, with the separate permission and confirmation code. `finish_review` requires **evidence of a commit that saved the revocation of all devices and the block together**. Migration alone cannot complete it.
- Write in RECOVERY.md the guidance for when startup is impossible because of a new version or an uninterpretable value. First guide the user to install the latest Bridge. Do not include guidance to delete registry values by hand before a separate security review and owner approval. Do not create automatic deletion or bypasses.

**Rule for all future formats:** To change the record location, slot count, path ID calculation or DPAPI purpose, first a new version value that older versions refuse must be safely stored in **both** the existing `A` and `B` slots. Otherwise an older version could start by looking only at old records. This transition is designed and tested to be safe even if it stops partway.

**Before G4:** Measure the cost of flushing HKCU on each commit, and check that repeated pairing rejections from remote do not cause a flood of disk or registry writes. Real power-loss, VM, second-account and System Restore tests are also needed. Tests that change system settings must be approved first.

## Appendix 4: Decisions after the Step 3 review (2026-12-02, before implementation)

The review found no problem in commit order, startup order or error classification where a restored backup is accepted as normal or unsaved changes are reported as saved. The reviewer did not run tests, and some files and documents were not checked through to the end. Therefore this result is not treated as complete verification.

**To fix before Step 4**
- **Turn off automatic exit on StoreStuck.** We could not check the Windows docs or the std and CRT code actually used, so safety could not be proven. Follow the rule in A11 and A16 that what cannot be proven is not allowed. Even after 10 seconds, do not exit automatically, and keep showing the reason. Also check that there is no path that can newly send `StoreStuck`, exit code 4, or IPC `storeStuck`. Turning this feature back on requires new evidence and a separate review.
- **Check whether SQLCipher cleanup code can run on exit.** Do not assume `process::exit` is safe. Check the actual Rust std, the linked CRT, DLL shutdown handling, the SQLCipher `atexit` registration and the Microsoft docs. Judge separately the normal exit, where all save work has finished and the store is closed, and the **forced exit** approved in A14. A forced exit may happen while another thread is writing, so find a way for it not to run concurrently with cleanup code, and test that. `TerminateProcess` may also be considered, but describe exactly that files, console output and locks may not be cleaned up, and saves may be interrupted. Make sure output does not disappear or wrongly show success on normal exit. If safety cannot be proven, do not ship forced exit either.
- **Distinguish the case where the save succeeded but protection info is late from "all saved."** Show the message: "Saved to the DB, but the restore protection info was not updated. The next startup may be refused, so keep the current folder and do not replace it with an earlier copy" (「DB에는 저장됐지만 복원 보호 정보는 갱신되지 않았다. 다음 시작이 거부될 수 있으니 현재 폴더를 보관하고 이전 사본으로 바꾸지 말라」). Do not use exit code 0. Also distinguish it from exit code 5 for unsaved changes, and fix the related docs and tests.
- Write in RECOVERY.md what may be lost and what to check on a permanent save error or `BlockedUnsaved`. Because the emergency block and revocation may have been applied only in memory, guide the user to **disconnect the network before** restarting, then check the devices and block status after restarting. Also state that a running CLI may keep working even after the network is disconnected. Do not guide restarting as a recovery method when it may not fix the problem.
- Correct the wording "nothing has changed" (「아무것도 바뀌지 않았다」). Before the check, an empty folder or lock file may still be created, and SQLite may perform recovery work. Since `SavingStopped` is sometimes not set right away, explain that the absence of the indicator does not mean saving is allowed.
- Refuse if the test folder is not specified or is set to the system drive. Also fix the duplicate IDs in the requirements document.

**Items to reflect in Step 4 after checking:** Re-review the save path of remote requests, connection closing, and the full requirements and threat model, which this review did not check thoroughly enough. Also review separately the classification of permanent errors, `Proof`, `unsettled_at` and the forced-exit code. Add tests for forced exit while an anchor temp file is being written or a certificate is being delivered, and for a folder whose name differs only in letter case. Do not record anything untested as passing.

**Step 4:** Follow §7 and Appendix 3. Do not perform write operations before the owner confirms. However, as at startup, folders and lock files may be created or SQLite recovery work may run, and tell the user this exactly. Split every reason for recovery and every reason for refusal without omission. Do not bypass `Refuse` or have the registry deleted by hand. Recovery can be completed only with **evidence of a commit that revoked all devices and turned on the emergency block**. Run tests that use the real `Store::open`, and forced-exit tests at each write boundary. Review the design and the implementation independently.

**Before S4:** Handle the console close, log-off and system shutdown events. Do not guarantee that a normal exit and save can finish in the short time Windows gives. Changes that are not handled are treated as unsaved or unknown. Start save work only when remote requests are allowed, and re-check that it does not block emergency blocks and revocations.

**Before G4:** Limit the number and rate of saves caused by remote requests, and do not apply this limit to emergency blocks and revocations. Full restore including real power loss, VM, a second account and HKCU has not been tested yet or cannot be detected. Whether to accept the limit of restoring a state where HKCU is also rolled back is decided separately by the owner.

## Appendix 5: Implementation results and post-review decisions for the "before Step 4" work (2026-12-02)

**Implementation results (reported by the implementation agent, independent review complete, main agent re-running the full tests):** Removed automatic exit on StoreStuck. If the store does not close, the app waits in the `Closing` state with the network turned off and shows the `StoreClosing` reason. Every exit flushes output and then ends with `TerminateProcess` in `exit::end`. CRT atexit and DLL detach are not run. `StoreHandle::close` returns only after the worker thread has actually finished. Added `ClosedProtectionBehind` (exit code 6). Exit results take priority in this order: forced exit (3), unsaved or result unknown (5), protection info not updated (6), normal exit (0). A permanent read error and worker exit also set `saving_stopped`. A forced exit ends the process 1 second after the dedicated thread confirms `Forced`. **There is currently no command that runs a forced exit.**

The review found no problem with using `TerminateProcess`, waiting for worker exit, removing StoreStuck, or the exit-code priority. The reviewer did not run tests, and did not read `acl.rs`, `record.rs`, much of `store.rs`, or the long test files to the end.

**To fix before Step 4 (main agent decision, the owner may change it)**
- **Prevent a stopped save from appearing as a normal exit.** If any of the following is present, do not use exit code 0 or "all saved":
  - `saving_stopped`
  - a refused audit entry that was not recorded, or whose recording status is unknown
- In this case use **exit code 7**. If there is a forced exit or unsaved changes (5), that result takes priority; 7 takes priority over 6. Do not reuse exit code 4.
- Example wording: "An error occurred that could not be saved. Some records may not have been saved in this run. Before restarting, disconnect the network, and after starting, check the device list and the emergency block status." (「저장할 수 없는 오류가 있었다. 이 실행에서 일부 기록이 저장되지 않았을 수 있다. 다시 시작하기 전에 네트워크를 끊고, 시작한 뒤 기기 목록과 긴급 차단 상태를 확인하라.」) Test all combinations. In the wording for when protection info was not updated, change "the last change" to what was actually confirmed, such as "the last block or revocation".
- **Warn about closing the console window.** The close button, log-off and Windows shutdown are the same as ending the process from Task Manager until S4. In this case, an unsaved block or revocation may be lost. Write this risk in RECOVERY.md and in the message that explains why exit is being blocked.
- **Ctrl-C while startup is stuck:** Do not handle Ctrl-C while startup is stuck. Keep this behavior as it is and write it in RECOVERY.md, because it is safer than running `ExitProcess` during a save. In this case, the only way to end it immediately is Task Manager, and write that the result is unknown.
- **Strengthen the tests.**
  - The child process in the stuck-close test must always be terminated even if the test fails.
  - The source check that looks for exit paths must cover all workspace crates. It also looks for `exit(`, `_exit`, `abort(` written after `use`, and the `panic = "abort"` setting.
  - Detect when the exit thread dies and add a path that ends the process in that case.
  - Make sure that a panic in `finish_shutdown` does not show the wrong cause.
  - Change the 10-second `within` test to a method that keeps waiting while progress is being made (`while_it_progresses`). The review found no deadlock in the code or problem blocking Tokio threads. Load may be the cause, but the cause has not been proven.

**Before S4 (reflected in A24):** Decide and reflect the following.
- When a normal exit starts in S4, decide who calls `exit::end` with which code and message. Right now only the console's `quit` ends the process.
- The console must not end the process with `Forced` that it did not start itself. In that case, only the dedicated exit thread ends the process.
- Prepare the forced-exit response before the result is confirmed, and send it within 1 second.
- In the final check, compare `uncertain` and `protection_behind` again. These values are not included in the revision.
- Decide whether to handle the console close, log-off and Windows shutdown events, and also confirm tokio's behavior.
- Remove "restarting ends this state" from the IPC `SavingStopped` message.
- The time for a forced exit to complete is set to 1 second, within the 1.5 seconds in A15.

## Appendix 6: Decisions after the review of Appendix 5 (2026-12-02, before implementation)

The review found no path that wrongly reaches exit code 0 or "all saved" when the state at each point is fixed and examined. However, it did find one race in which the exit finishes before the refused-audit record is saved. The reviewer did not run tests, and did not read the `bridge.rs` tests, `service.rs`, `conns.rs`, or the store code to the end.

**To fix before Step 4 (main agent decision)**
- **Do not finish the exit while audit records or writes remain after the store is closed.** In the `Over(StoreClosed)` state, if any `records` or `writes` have not yet been processed, treat it as `Closing`, like `inflight`. The worker has already finished, so that work will end soon with a `Closed` error, and waiting does not continue forever. Add a test that stops the audit-record work before `begin_write`. The console decides the exit code from the **final state just before exiting**, not from a state it read earlier.
- **In the guidance for exit codes 3, 5 and 7, write "disconnect the network first" before restarting, and point to RECOVERY.md.** Confirm this order in the matrix tests.
- **Even when only an audit record is missing, the exit code is 7.** However, distinguish its wording from the case where saving has stopped. State the facts: devices and the emergency block were saved, and only some refusal records are missing. Do not include the statement "the next startup may be refused" or the instruction to check devices. If many refusal requests from someone else make 7 appear often, the owner may come to ignore the warning. Bulk requests from the same user are handled by the count limit before G4.
- In RECOVERY.md, do not guide Task Manager or closing the window as a "last resort." Change the wording so that "exited normally" cannot be read as exit code 0 alone. A late close can still end with 5, 6 or 7.
- Reduce the time limit of the forced-exit test to match the 1.5 seconds in A15. If it cannot be reduced because of load, write the reason.
- Mark the exit code 4 and `process::exit(3)` in A14 and A15, and the StoreStuck rule, as replaced by the later appendices.

**Before S4**
- **Make the forced-exit confirmation comparison atomic.** Compare `uncertain`, `protection_behind`, `missed_rejections` and `shutdown_failed`, which the forced-exit confirmation showed, together under the same mutex inside `force()`, or raise the revision when one of these values changes from false to true. Make sure S4 does not call `force()` separately after its own prior comparison.
- **Move the exit decision (`ending`) into the library.** Make the console and IPC use the same exit decision. Read the final state after it stops accepting new requests, and check it again just before `TerminateProcess`.
- **Make the exit thread not wait on the mutex.** `force()` sets an atomic flag inside the mutex, and the exit thread reads only this flag. It does not wait on locks, allocation, or panic output.
- **Widen the supervision of shutdown handling.** Even if a panic occurs in `stop_connections` or `stop_pairing_now` after `begin_drain`, mark it as `ShutdownFailed`.
- **Handle console close, log-off and Windows shutdown.**
- **Send these values over the wire:** exit codes 6 and 7, `missedRejections`, `storeClosed`, `shutdownFailed`, and `ExitBlocker::ShutdownFailed`. Do not hide unknown blockers. Even 7 caused only by a missing audit record must not look like a clean exit.
- **Widen the exit-path check.** Also check `third_party/libsqlite3-sys`. Also look for exit APIs specified as strings, glob imports, `RaiseFailFastException`, `TerminateJobObject`, a `.cargo/config` in member folders, and `panic = "immediate-abort"`. Review the C code separately before G4.
- **Add real process tests.** Test the console-close warning, `ShutdownFailed`, and the case where bulk requests cause audit records to be missing so the result is 7.

**Decisions the owner needs to make (recommended option. Design in this direction until the owner changes it, but do not implement before S4)**
- **Cases where nothing is unsaved but the exit cannot be completed** (`ShutdownFailed`, store close hangs): Right now these can be ended only from Task Manager. The recommendation is that even in this case, once the owner confirms, the process is ended through `exit.rs` and **exit code 5 (result uncertain)** is reported. It uses the same `TerminateProcess` as Task Manager, but records the result and guidance accurately. This widens the condition in A14 that forced exit requires unsaved items, so confirm with the owner before S4.
- The guidance "disconnect the network first" is kept even in Phase 0, which uses only loopback. It is a general rule needed when external access is opened later, and there is no harm in giving it now.

## Appendix 7: Step 4 implementation plan (2026-12-02, before implementation)

This is a plan for implementing the "Step 4" items in §5's recovery order, §7, and Appendices 3 and 4. Where it differs from the main text, follow this appendix. Line numbers are as of 2026-12-02; re-read the code before changing it. Tests were not run.

### 7.1 Risks in the current code that affect recovery

| # | Finding | Location | Step 4 action |
|---|---|---|---|
| R1 | `finish_review` writes Active as long as the generation is merely greater than at `begin_review`. **A single migration step during recovery alone** satisfies the condition, so recovery could finish without a revocation commit | `record.rs:1318-1340` | Change it so it can be called only with the proof value of the revocation commit (`RevokedAll`) |
| R2 | `begin_review` accepts any `StoreFacts`. `facts()` can be built from any `Index`. It is not tied to a decision or a confirmation code | `record.rs:1052`, `:1282` | Change it to consume `RevokePermit` |
| R3 | `Decision::Review` and `Serve` do not carry the facts of the store they judged, so the permit cannot be tied to the decision | `record.rs:524-539` | Make both variants carry `StoreFacts` |
| R4 | `open_checked` creates the store if the result is `FirstRun`. If recovery uses it as is, a new identity is created | `store.rs:891-895` | Split the process up to the decision into `inspect`, and do not create anything in recovery |
| R5 | The `ReviewRequired` and `StoreRemoved` messages say there is no recovery feature ("복구 기능이 없다") | `store.rs:226-244` | In slice 4, change the guidance to `agettalk-bridge recover` |
| R6 | If the `begin_review` write is torn between two conflicting normal slots, the review state may disappear (an already documented limit) | `record.rs:1274-1281` | Do not change. Document it as a limit on the recovery screen and in RECOVERY.md |
| R7 | Opening the DB in `check_existing` may roll back the SQLite hot journal before confirmation | `store.rs:479` | Notify on screen as a documented exception |

### 7.2 What recovery can do for each startup result

> **Superseded (2026-12-02):** The `--recover`, `REVOKE ALL`, and the explanation of accepting an older copy in this section are superseded by Appendices 7-A and 7-B. Current recovery only diagnoses with `agettalk-bridge recover` and guides the user to one of: the latest copy, FORGET, or installing the latest Bridge. Do not carry this over into owner guidance.

`store::recovery::offer(decision: Decision) -> Offer` lists every `Decision` and every reason inside it **without a wildcard**. Adding a new variant must make compilation fail. `Refuse` never continues by any path.

| Startup decision | Reason | Recovery command | Exit code |
|---|---|---|---|
| `Review` | `NoRecord`, `NoReadableRecord`, `RecoveryUnfinished`, `DifferentStore`, `DamagedSlot`, `Mismatch`, `ImpossibleSlots` | **Allowed with a permit.** Full revocation and block after confirming `REVOKE ALL`. Before confirmation, first show "if a latest copy exists, restoring that is better" (「최신 사본이 있으면 그것을 되돌리는 편이 낫다」). `ImpossibleSlots` also shows the R6 limit | 0 / 8 / 9 |
| `Serve`, `UpdateRecord` | Matches the record, or a normal one-commit difference | **Allowed with an optional permit** (§7 voluntary recovery). Marked "only if needed" ("필요한 경우에만"). If not confirmed, nothing is changed | 0 / 8 / 9 |
| `CreateRecord` | generation 1, no readable record | Do nothing. There can be no devices or blocks. Guide: "a record is created on a normal start" (「정상 시작하면 기록이 만들어진다」) | 10 |
| `FirstRun` | empty folder, no record | Do nothing. **Do not create a store.** Guide: "a new identity is created on a normal start" (「정상 시작하면 새 신원이 생긴다」) | 10 |
| `StoreRemoved` | empty folder, record remains | **Allow only FORGET with a permit** (7.5). First guide how to restore the latest copy | 0 / 8 / 9 |
| `Refuse` | `StoreMissing`, `InterruptedFirstRun`, `UnexpectedContents`, `InvalidStore`, `AnchorMismatch` | **Never allowed.** Show the same error as startup and the RECOVERY.md actions (a full copy from the same point in time, deleting `store.init`, etc.) | 1 |
| `Refuse` | `NewerRecordFormat`, `UnknownRecord`, `NewerRecordVersion`, `ImpossibleStore`, `OutOfDate` | **Never allowed.** Guide to install the latest Bridge. Do not tell the user to delete the record | 1 |
| error before the decision | `NotAbsolute`, `InUse`, `UnsafeDirectory`, `RecordRoot`, `Record`, `KeyLocked`, `Io`, `Database`, `Create`, `Worker` | **Never allowed.** Same wording as startup. For `InUse`: "stop the running Bridge first" (「실행 중인 Bridge를 먼저 종료」) | 1 |

- The root-cause errors of `InvalidStore` and `AnchorMismatch` (`MissingPart`, `KeyMismatch`, `NewerSchema`, `Corrupt`, `RolledBack`) are also shown as is, the same as at startup.
- **Accepting an older copy when no latest copy exists:** Allowed for all reasons under `Review`. However, after confirmation all devices are revoked and the block is turned on, so the older copy cannot revive access (decision D1).

### 7.3 Command-line UX

**Format:** `agettalk-bridge recover [--data-dir ABSOLUTE_PATH]`. `recover` is accepted only as the first argument. Using it together with `--service-addr` or `--pairing-addr` is a usage error (2). There is no `--yes`, environment variable, IPC, or remote API. FORGET is also offered by the same command depending on the decision result (decision D4).

**Steps**
1. If stdin and stdout are both not a console (`IsTerminal`), exit with 2 **without opening anything**. This is not a security boundary; it is a safeguard against piped input entering by mistake.
2. Call `Recovery::inspect` with the same options as `Bridge::store_options` (with its visibility changed to `pub(crate)`). **Do not call** `Bridge::open`, `start_network`, tokio networking, pairing, CLI execution, or admin IPC.
3. Show the screen and read one line. If it matches, start writing; otherwise exit with 8. Do not ask again.
4. Print the result and end with `exit::end` (same exit rules as Appendix 5).

**Things that may change before confirmation (only the same exceptions as a normal start):** creating a missing data folder with a protected DACL, creating and locking `bridge.lock`, flushing the record key (the value is not changed), and rolling back SQLite's hot journal. Write these four items as they are at the top of the screen. Otherwise do not change the DB, anchor, marker, key, or record values. If the record key does not exist, do not create it.

**What to show on screen**
- The data folder path, the first 8 characters of the path id, the Bridge ID, and the decision reason (the `ReviewReason` text, or "Optional: no problem found" (「선택 사항: 문제는 발견되지 않음」)).
- The store generation and the first 8 characters of the root, whether the anchor is one commit behind, the two record slots (`RecordStore::view()`: none (없음) / damaged (손상) / under review (검토 중) / Active's seq, generation and first 8 characters of root), and the migration to run (current → supported schema).
- Emergency block status and device list: ID, name, platform, registration time, revocation time, certificate expiry. Names are converted to `\u{..}` for C0/C1 control characters, DEL, directional control characters (U+200E/F, U+202A-202E, U+2066-2069), and zero-width characters, and truncated to 64 characters.
- Warning: "This list may be from an old copy, so devices and changes made after the backup may be missing. A name does not prove a device. If a latest full copy exists, do not confirm; restore that copy instead. Confirming revokes all devices, turns on the emergency block, and cannot be undone." (이 목록은 예전 사본일 수 있어 백업 이후의 기기와 변경이 빠져 있을 수 있다. 이름은 기기를 증명하지 않는다. 최신 전체 사본이 있으면 확인하지 말고 그 사본을 되돌린다. 확인하면 모든 기기가 폐기되고 긴급 차단이 켜지며 되돌릴 수 없다.)

**Confirmation:** Type exactly the text shown on screen: `REVOKE ALL <first 8 hex characters of the DB root at confirmation time>` or `FORGET <first 8 hex characters of the path id>` (the existing `ForgetRequest::code`). Strip only the CR/LF at the end of the line; do not trim spaces or ignore case. Read at most 128 bytes of a line. End of input, overlong input, and wrong text all exit with 8. The directory lock is held from confirmation to the end, so the confirmed state is the state that was shown.

**Ctrl-C:** Before confirmation, exit with 8. After confirmation, ignore it as during startup and show progress. Closing the window or Task Manager is a forced exit, and the next run handles it according to the interruption table in 7.4.

| Code | Name (`exit.rs`) | Meaning and first message |
|---|---|---|
| 0 | `OK` | `RECOVERY FINISHED: every device is revoked and the emergency lock is on` or `FORGET FINISHED: the next normal start creates a new identity` |
| 1 | `FAILED` | Cannot open, or `Refuse`. Same error wording as startup. Values are not changed (except for the exceptions) |
| 2 | `USAGE` | Format error, or `recover must be run in a console window` |
| 8 | `NOT_CONFIRMED` (new) | `NOT CONFIRMED: nothing was changed` |
| 9 | `NOT_FINISHED` (new) | `RECOVERY IS NOT FINISHED` or `FORGET OUTCOME UNKNOWN`. "A normal start is still refused. Resolve the cause and run the same command again." (「정상 시작은 계속 거부된다. 원인을 해결하고 같은 명령을 다시 실행하라.」) If the error cannot be fixed by retrying, point to RECOVERY.md instead of that sentence |
| 10 | `NOTHING_TO_DO` (new) | `NOTHING TO RECOVER` and the guidance in 7.2 |
| 101 | `PANICKED` | Result unknown. Run again as for 9 |

3, 5, 6 and 7 are exit results of the running Bridge, so the recovery command does not use them. 4 is still not used.

### 7.4 Type permits and recovery commits

> **Superseded (2026-12-02):** The `--recover`, `REVOKE ALL`, and the explanation of accepting an older copy in this section are superseded by Appendices 7-A and 7-B. Current recovery only diagnoses with `agettalk-bridge recover` and guides the user to one of: the latest copy, FORGET, or installing the latest Bridge. Do not carry this over into owner guidance.

**Types (none is `Clone`/`Copy`; fields are private; refused if it belongs to another `RecordStore`'s session)**

| Type / function | Location | Rule |
|---|---|---|
| `Decision::Serve(Matching)`, `Decision::Review(ReviewRequest)` | `record.rs` | Only `decide` creates them. Both carry the `StoreFacts` they judged. Only the two match sites in `store.rs` are changed |
| `RevokeRequest { kind: Review(ReviewReason) or Voluntary, store: StoreFacts }` | `record.rs` | Created only by `ReviewRequest::into_request`, `Matching::voluntary`, or `MissingCommit::voluntary`. `code()` is `REVOKE ALL <first 8 characters of root>` |
| `RevokeRequest::confirm(self, typed) -> Option<RevokePermit>` | `record.rs` | Exact comparison, same as `ForgetRequest::confirm`. A wrong entry loses the request |
| `begin_review(&mut self, RevokePermit) -> Result<Reviewing, StartError>` | `record.rs` | Replaces the existing `&StoreFacts` version. Returns `Reviewing { session, store_id, from: generation }` |
| `RevokedAll` | `record.rs` | The only constructor is `RevokedAll::check(&Reviewing, facts, &State) -> Option<Self>`. It creates the value only when the session and store id match, `generation > from`, and **every device has `revoked_at` and `emergency_locked` is true** |
| `finish_review(&mut self, Reviewing, RevokedAll) -> Result<(), Behind>` | `record.rs` | Replaces the existing version. Consumes both values. The record must be confirmed as `ReviewPending` for the same store |
| `fn inspect(opts, schema, Purpose::{Start, Recover}) -> Result<Inspection, OpenError>` | `store.rs` | Moves the decision part of `open_checked`. Under `Recover`, `create_store` is not called even for `FirstRun`. Startup and recovery use the **same decision code** |
| `Recovery::inspect`, `report()`, `revoke_all(self, typed, at)`, `forget(self, typed)` | new `store/recovery.rs`, public from `lib.rs` | Because it uses `Store`'s private fields, it is a submodule of `store`. Do not expose `Store`, `StoreHandle`, or `Loaded` outside |
| `Store::recovery_prepare(&Reviewing)`, `Store::revoke_all_commit(&Reviewing, at) -> Result<RevokedAll, StoreError>`, `Store::finish_recovery(Reviewing, RevokedAll)` | `store/recovery.rs` | Do **not** call the normal `ready()`, `catch_up`, or `advance`. The record has `accepted == false`, so normal commits are refused anyway |

**Order of `revoke_all(self, typed, at)` (within one lock)**

| Step | Content | What is guaranteed |
|---|---|---|
| 0 | `RevokePermit` via `confirm`. On failure, 8 | No write without confirmation |
| 1 | `begin_review(permit)`: write `ReviewPending` to the slot that is not the verified one, then flush | Any interruption after this blocks startup |
| 2 | If the anchor is behind, bring it into line. For each migration: commit → update only the anchor (the record stays as is) | Even if migration raises the generation, it cannot finish without `RevokedAll` (R1 resolved) |
| 3 | Revocation commit: for all devices in the current state without `revoked_at`, set `at` and `emergency_locked = true`. Audit entries are one `DeviceRevoked` for each newly revoked device, and **always** one `EmergencyLocked`. `db::write` in **one transaction**. Even if all devices were already revoked, a commit is still created because of the audit entries | All rows, the manifest and the root change together, or not at all |
| 4 | Confirm the result: on success use that snapshot; on error, judge with the existing `recover()`. `Ok(false)` is unsaved, `Err` is result unknown → 9 | Only a verified snapshot moves to the next step |
| 5 | Compute `RevokedAll::check` with the **State of the committed snapshot** | The stored state proves it, not the caller's claim |
| 6 | `sync_anchor` | DB and anchor are at the new generation |
| 7 | `finish_review(reviewing, proof)`: write Active{new generation, new root} with seq+1 to the slot that is not `ReviewPending`, then flush. `finish_recovery` also checks that the root of `proof` equals `self.current` | The record becomes the new baseline. Consistent with the `follows` rule (Pending → Active, seq+1) |
| 8 | Close the Store (the record is the last field, so the lock is released last), then 0 | The next normal start is `Serve`, with the block on |

**Re-baseline and chaining rule:** In the DB, the revocation commit is also an ordinary commit chained onto the previous root. The record changes to a new Active via `ReviewPending`, so it does not need to chain onto the old Active (§5, `finish_review` comment). Later normal commits chain onto the new Active under the existing `record_next` rule.

**Interruption points and the next run** (`g` = generation at confirmation time, `m` = number of migrations)

| Stopped at | DB / anchor / record | Next normal start | Next `recover` |
|---|---|---|---|
| Before confirmation | g / g or g-1 / original | Original decision | Same screen |
| While `ReviewPending` is being set, before flush | g / unchanged / original, torn value, or Pending | Original decision, or one of `DamagedSlot`, `NoReadableRecord`, `RecoveryUnfinished`. None of these is Serve (if torn during voluntary recovery, review as `DamagedSlot`) | Confirm again |
| After Pending is confirmed, during migration or anchor update | g..g+m / same or one commit behind / Pending | `RecoveryUnfinished` | Confirm again, from the start |
| During the revocation commit | g+m or g+m+1 / g+m / Pending | `RecoveryUnfinished` | Same. Create a new commit again |
| After commit, before anchor | g+m+1 / g+m / Pending | `RecoveryUnfinished` (anchor being one commit behind is allowed) | Same |
| After anchor, before Active | g+m+1 / g+m+1 / Pending | `RecoveryUnfinished` | Same |
| While Active is being set | new value / new value / Pending + torn value or Active | If torn, `RecoveryUnfinished`; if visible, `Serve` after flush | Same, or `Serve` (optional) |
| After Active flush, before exit 0 is output | all new values | `Serve`, block on, all devices revoked | `Serve`. No need to confirm after viewing the state |

- **Re-running:** Always do everything from step 1. Do not skip step 3 because "already all revoked" (「이미 모두 폐기됨」) is seen. `RevokedAll` comes only from a commit after this `begin_review`.
- **Detecting a half-finished recovery:** If the latest valid record value is `ReviewPending`, `decide` returns `RecoveryUnfinished`. The only way to finish is to confirm again. Even if the latest copy is restored, review is still needed because of Pending (§6, "unless `--recover` has already been confirmed").

### 7.5 FORGET

- **Meaning:** It forgets only the rollback record. It is **not** a function that deletes the data folder or discards the store. "Start over from scratch" (「처음부터 다시 시작」) means the owner stops Bridge, moves the whole folder somewhere else, and then runs FORGET (§7 Reset). The next normal start creates a new pin and Device CA with `FIRST RUN`.
- **Conditions for allowing:** A `ForgetRequest` from a `StoreRemoved` decision (a folder with nothing except the lock file + remaining record), and the exact `FORGET <first 8 characters of path id>`. If the folder does not exist, create it with a protected DACL as in a normal start (needed to get the path id from the handle). If a marker, `store`, `store.init`, a damaged store, or any other item is present, it is `Refuse`, so it is not allowed.
- **Checks:** The same `CheckedDir::prepare → lock → check_contents` as a normal start (volume, all parent folders, reparse points, hard links, ACL). For the record key, `reg::walk` opens step by step from `HKCU\Software`, checking permissions and `SymbolicLinkValue`. The path id is computed from the volume GUID path of the open directory handle.
- **What is deleted and in what order:** Use the existing `RecordStore::delete` as is. While holding the lock, re-check the folder (`Layout::Empty`), compare the two values again with the values first read, then call `RegDeleteValueW` in the order **older slot → newer slot** and call `RegFlushKey`. The only things deleted are the values `A` and `B` of the checked key.
- **What is kept:** the empty record key, parent keys, the data folder and `bridge.lock`, moved-away old folders (including the key file protected by DPAPI), and Windows' DPAPI master key. File deletion, recursive deletion, and key deletion (`RegDeleteTree`, etc.) are **not put into the code.** So there is no path that can delete anything outside the folder or other keys.
- **What to show:** the path, the first 8 characters of the path id, the full name of the record key, each slot's state (first 8 characters of store id, including generation), "only these two values will be deleted" (「지워지는 것은 이 두 값뿐」), "if the moved-away folder is placed back at this path, it is seen as a different store and needs review" (「옮겨 둔 폴더를 이 경로에 다시 놓으면 다른 store로 보고 검토가 필요하다」), "a new identity is created, so all phones must be paired again, and the emergency block, audit records, and update rollback protection state are reset" (「새 신원이 생기므로 모든 휴대폰을 다시 페어링해야 하고 긴급 차단·감사 기록·업데이트 롤백 방지 상태가 초기화된다」).

| Stopped at | Next run |
|---|---|
| Before confirmation, re-check fails | Nothing changed. `StoreRemoved` |
| After deleting the older slot | The newer value remains, so `StoreRemoved`. FORGET again |
| After deleting both values, before flush | On process exit, usually the deleted state (`FirstRun`); on power loss it may come back (`StoreRemoved`). Both are safe |
| Flush fails | `DeleteError::Unknown` → 9. The next open flushes first, so the result is settled |
| After flush | `FirstRun`. `recover` gives 10 |

There are no audit records (there is no DB). Only console output remains.

### 7.6 After recovery

- Even when the confirmation text succeeds, do not start Bridge or lift the block. After the completion message, print the next steps: normal start with the network still disconnected → check with `devices` that all devices were revoked, and with `status` that the block is on → after deciding which phones are needed, `unlock` → pair again. Old device IDs cannot be revived; new IDs are issued.
- The block stays on until the owner runs `unlock` in the console. The recovery command has no way to lift it.
- Audit entries (no new `AuditEvent`; schema v1 is kept):

| Case | Entry |
|---|---|
| Revocation commit | a `DeviceRevoked(device_id)` for each device not yet revoked, and always one `EmergencyLocked`. The time is the single `at` from the confirmation time |
| Migration | None (same as before) |
| Re-run | Same rules. A second run usually leaves only `EmergencyLocked` |
| FORGET, not confirmed, refused | None. Console output only |

### 7.7 Tests

All tests use `TestRoot` (`AGETTALK_TEST_ROOT`, a unique HKCU key), real DPAPI, and the real `Store::open`. Forced exit uses the existing `parked_child`/`kill` helpers, and it is not a power-loss test.

| File | What to check |
|---|---|
| `crates/bridge-storage/src/record/tests.rs` | `Review` and `Serve` carry facts; a wrong code or a permit from another session is refused; `RevokedAll::check` returns `None` if any device is still active, the block is off, or the generation is the same; migration alone cannot `finish_review` |
| new `crates/bridge-storage/src/store/recovery/tests.rs` | Build **every row** of 7.2 as a real folder and check the `Recovery::inspect` result and that "before confirmation, the DB, anchor, marker and record values stay the same" (「확인 전에는 DB·anchor·marker·기록 값이 그대로」). For each `ReviewReason`, after recovery `Store::open` gives `Serve`, all devices revoked, block on. Includes voluntary recovery (`Serve`, `UpdateRecord`), anchor behind, migration included (test schema v2), a store where all devices were already revoked, and no store is created on `FirstRun` |
| same file (forced exit) | Every boundary in the 7.4 table: `RecoveryConfirmed`, record `Set`/`Flush` (Pending), `BeforeMigration`/`AfterMigration`, `BeforeAnchor`/`AfterAnchor`, `BeforeCommit`/`AfterCommit`, `RecoveryBeforeFinish`, record `Set`/`Flush` (Active), `RecoveryDone`. After each point, a normal start is not Serve (except the last two cases), running `recover` again finishes it, and after it finishes all devices are revoked and the block is on |
| same file (FORGET) | Succeeds with an empty folder or no folder; refused with a marker, `store.init`, `store`, an unknown file, a junction, or a loose ACL; `Delete(A/B)` and `DeleteFlush` failures and forced exit; after finishing, the first run's pin differs from before; records of other paths and parent keys are unchanged |
| same file (restore) | After recovery, restoring a copy from before recovery (DB + anchor, whole folder) gives `Review`. A copy taken during Pending also gives `Review`. Moving the recovered folder to another path gives `NoRecord` |
| `crates/bridge-storage/src/store/tests.rs` | Existing startup tests give the same results after the `inspect` split. Changed error wording |
| new `crates/bridge-daemon/src/recover_tests.rs` | `recover::run` with injected input: screen items, name escaping, wrong text, end of input, or over 128 bytes → 8; the whole exit-code table; even if fixed ports are configured, neither port is bound during or after recovery |
| new `crates/bridge-daemon/tests/recover_cli.rs` | Real process: if not a console, 2 and no folder is created; if Bridge is running on the same folder, 1 (`InUse`); with `--service-addr`, 2. Source check: `recover.rs` does not use `Bridge::open`/`start`/`start_network`/`TcpListener`/pairing |
| Manual | Confirmation input in a real console, before and after Ctrl-C, closing the window |

**Reversal tests (temporarily change the code and confirm that the corresponding test fails)**
1. Remove the block check from `RevokedAll::check` → the post-recovery block assertion fails.
2. Leave one device unrevoked in the revocation commit → `check` returns `None` and should end with 9; the test expecting success fails.
3. Make `finish_review` callable right after migration → compilation fails because there is no proof value. If a test bypass value is created, the "migration alone cannot finish" test fails.
4. Use the normal `ready()` in recovery → in the forced-exit test, the pre-revocation state is Serve.
5. `inspect(Recover)` creates a store on `FirstRun` → the `FirstRun` test fails.
6. `trim` the confirmation text → the text test fails.
7. Remove the re-check from FORGET → the test that adds a file after confirmation fails.
8. Remove the record comparison from restore detection → the post-recovery restore test fails.

### 7.8 Slices and order

Do 1 → 2 → 3 in order. 4 can be drafted together with 3, but test results are recorded only after they have been run.

| # | Content | Files | Size (approx.) | Owner and review |
|---|---|---|---|---|
| 1 | **Decisions and permits.** Change `Decision` variants, `RevokeRequest`/`RevokePermit`/`Reviewing`/`RevokedAll`, replace `begin_review`·`finish_review`, `RecordStore::view`, split `inspect(Purpose)`, `Recovery::inspect`·`offer` (no wildcard)·`forget`, remove `expect(dead_code)` in `lib.rs` | `record.rs`, `store.rs`, new `store/recovery.rs`, `lib.rs`, `record/tests.rs`, `store/tests.rs` | Code 350 lines, tests 400 lines | senior-coder. **Independent review (high risk)**: touches the startup path |
| 2 | **Recovery commit.** `recovery_prepare`, `revoke_all_commit`, `finish_recovery`, new `FaultPoint` (`RecoveryConfirmed`, `RecoveryBeforeFinish`, `RecoveryDone`), the 7.4 interruption table, restore and FORGET tests | `store/recovery.rs`, `store.rs` (FaultPoint), new `store/recovery/tests.rs`, `test_support.rs` (if needed) | Code 250 lines, tests 600 lines | senior-coder. **Independent review (high risk)**: revocation proof and interruption handling |
| 3 | **Command line.** `recover` arguments, console check, screen, escaping, confirmation, Ctrl-C, exit codes 8·9·10, reuse of `store_options`, no-network test | new `crates/bridge-daemon/src/recover.rs`, `recover_tests.rs`, `main.rs`, `exit.rs`, `bridge.rs` (`store_options` visibility), new `tests/recover_cli.rs` | Code 300 lines, tests 300 lines | senior-coder (because of the confirmation and network blocking). **Independent review**; may be combined with 4 |
| 4 | **Wording and docs.** `ReviewRequired` and `StoreRemoved` wording; RECOVERY.md (table, "start over from scratch" (「처음부터 다시 시작」), recovery procedure, exit codes); ADR-0004; THREAT_MODEL T29/T30; SECURITY_REQUIREMENTS; SECURITY_TEST_RESULTS (only what was run); RELEASE_CHECKLIST; change `--recover` in §7 and §12 to `recover` | `store.rs` (wording), docs under `docs/` | Docs 150 lines | implementer. Review together with 3 |

`crates/bridge-admin` and the admin IPC docs are not touched in this work. Even if a GUI later provides recovery, it uses only the same permit API locally and has no remote confirmation.

### 7.9 Owner decisions (designed according to the recommendations)

| # | Question | Recommendation |
|---|---|---|
| D1 | Can an older copy be accepted when no latest copy exists? | **Yes**, on the premise of revoking all devices and the block. Otherwise an owner who lost the latest copy could never use the same path again. The screen first recommends restoring the latest copy |
| D2 | What does the owner confirm? | `REVOKE ALL <8 characters of root>`, `FORGET <8 characters of path id>`, once in the console. Adding things like typing the Bridge ID does not form a security boundary, so they are not added |
| D3 | Does FORGET also delete the data folder or the DPAPI key? | **No.** The owner moves the folder and deletes it directly if needed. Recursive deletion code only adds link and hard-link risk. The DPAPI master key belongs to the whole Windows user, so deleting it would break other programs. The key file in a moved folder is handled together with that folder (complete deletion on SSDs is not guaranteed) |
| D4 | Should `forget` be a separate command? | **No.** The single `recover` command offers only what fits the decision. There is no room to choose the wrong command |
| D5 | Offer `REVOKE ALL` even when there is no problem (`Serve`)? | **Yes**, as "optional" (「선택 사항」). It is needed after an image or VM restore (§7). For generation 1 (`CreateRecord`), there is nothing to revoke, so it is not offered |
| D6 | Add a new audit event to mark recovery? | **No (for now).** Adding `AuditEvent` is a schema change, and older builds cannot read it. `DeviceRevoked` and `EmergencyLocked` are enough |

If the decision changes, revise this appendix before starting slice 1. D1 and D3 concern hard-to-reverse actions (revocation, identity regeneration), so check them especially carefully.

### Appendix 7-A: Owner decisions (2026-12-02, takes precedence over Appendix 7)
- **D1: If no latest copy exists, do not recover from an older copy (owner decision, differs from the recommendation in Appendix 7).**
  - Even REVOKE ALL does not accept a store where rollback, fork, or restore has been detected.
  - The owner can do only two things:
    1. Put back the latest copy (DB+anchor or the whole data folder) and start normally.
    2. Start over with FORGET and pair all phones again.
  - REVOKE ALL is allowed only for review reasons with no rollback evidence. For example, when the record is missing or damaged but the DB and anchor match. Whether each reason is allowed is set as a table during slice 1 implementation and reviewed.
  - Reasons where rollback cannot be ruled out are not allowed.
- **D3: FORGET deletes only the two rollback-record values in HKCU.** The owner moves the data folder to another location directly. The DPAPI key is not deleted.
- D2, D4, D5 and D6 follow the recommendations in Appendix 7. However, D5 (offer REVOKE ALL even in the normal state) is offered only when there is no rollback evidence, in line with D1.

#### 7-A table: recovery action per reason (slice 1 implementation, 2026-12-02, before review)
Code: `review_action` in `record.rs`, `offer` and `refuse` in `store/recovery.rs`. All are matches without a wildcard. "Latest copy only" means that on that path the only way is to restore a latest copy, or to move the folder and start over (FORGET, if a record remains). "FORGET only" means that no copy can pass, however it is restored.

| Decision | Reason | Action | Basis |
|---|---|---|---|
| Review | `NoRecord` | Latest copy only | A copied or moved older copy, an older copy restored after FORGET, and a volume ID changed by image restore all look like this. DB and anchor are restored together, so even when both match, that is not evidence that it is not an older copy |
| Review | `NoReadableRecord` | FORGET only | An unreadable value may have been a newer generation. Any copy at generation 2 or later gives the same result |
| Review | `RecoveryUnfinished` | FORGET only | `ReviewPending` has no generation or root, so it is impossible to tell whether the store changed afterward. Whatever is restored, Pending remains the latest |
| Review | `DifferentStore` | Latest copy only | Changed to a different store (replacement or restore) |
| Review | `DamagedSlot` | Latest copy only | The damaged value may have been a newer record. In that case that copy is one commit ahead, so it passes |
| Review | `Mismatch` | Latest copy only | Older, forked, not connected, or two or more commits ahead: evidence of rollback or fork |
| Review | `ImpossibleSlots` | FORGET only | Two values this program does not write together. They remain as they are in any copy |
| Serve, UpdateRecord | — | REVOKE ALL (optional) | Matches the record, or a normal one-commit difference. There is no detectable rollback evidence (D5) |
| CreateRecord, FirstRun | — | Nothing to do | Does not create a store (R4) |
| StoreRemoved | — | FORGET (or latest copy) | Empty folder with a remaining record |
| Refuse | `NewerRecordFormat`, `UnknownRecord`, `NewerRecordVersion` | Refuse | A newer version may have written it. Install the latest Bridge. Do not delete the record |
| Refuse | `StoreMissing`, `InterruptedFirstRun`, `UnexpectedContents`, `InvalidStore`, `AnchorMismatch`, `ImpossibleStore`, `OutOfDate` | Refuse | Same errors and actions as startup. Cannot be fixed by revocation |

- **There is no review reason for which REVOKE ALL is allowed.** The owner's example ("record missing or damaged but DB and anchor match") does not rule out rollback, because the DB and anchor are restored together. To allow it, the owner must decide again to accept that risk; then only one row of `review_action` and the expected value in the tests would change.
- **To decide before Step 2:** If a voluntary REVOKE ALL stops partway, it becomes `RecoveryUnfinished`, and per the table above the only option is FORGET. Deploying Step 2 in this state would lose the identity on a single power loss. Options: (a) a new format where the Pending record holds the generation and root at confirmation time (a record format change, separate design); (b) forbid migration during recovery and allow re-running only when it exactly chains onto the Active in the other slot (change `decide`); (c) accept this risk. (a) is recommended.

### Appendix 7-B: Scope reduction after the results of Step 1 (2026-12-02, takes precedence over Appendix 7 and 7-A)
- According to the decision table of Step 1, under D1 **rollback cannot be ruled out for any review reason.** So there is no reason for which recovery can be done with REVOKE ALL. The "record damaged + DB/anchor match" example given in 7-A is the same. Restoring the DB and anchor together still leaves them matching. The example was wrong, and the 7-A table is correct.
- **The optional REVOKE ALL in the normal state (D5) is also removed.** The same result can be obtained on a running Bridge by revoking devices and emergency blocking. If this feature stops partway, the only way out is FORGET, and preventing that would require changing the record format.
- **Remaining work in Step 4**
  - `recover` command: only reads the store, diagnoses it, and then shows the cause and the options (latest copy, FORGET, installing the latest Bridge).
  - FORGET: deletes only the two HKCU record values, and goes through input confirmation.
  - Fix the message (R5) and RECOVERY.md.
  - Step 2 of Appendix 7 (REVOKE ALL commit) is not done.
- The REVOKE ALL-related types created in Step 1 (`RevokeRequest`, `RevokePermit`, `Reviewing`, `RevokedAll`, and the recovery path of `begin_review`/`finish_review`) are removed if unused. This ensures they cannot be reopened through any remaining path.

#### 7-B implementation results (2026-12-02, before independent review)
- **Removed:** `RevokeRequest`, `RevokePermit`, `Reviewing`, `RevokedAll`, `RevokeKind`, `ReviewRequest`, `ReviewOffer`, the facts of `Matching`, `MissingCommit::voluntary`, `ReviewAction::RevokeAll`, `begin_review`·`finish_review` and the `reviewing` state, and the re-export in `lib.rs`. Before Step 1 (that is, Step 3), `begin_review`·`finish_review` were used only for REVOKE ALL recovery, so nothing remains. `Decision::Serve` and `Decision::Review(ReviewReason)` no longer carry facts (R3 was for the permit). `State::ReviewPending` is kept only to read values written by an older development build (the code that writes it is test-only).
- **Decision table (no wildcard):** `Serve` → nothing to do (matches); `UpdateRecord` → nothing to do (one-commit difference); `FirstRun`·`CreateRecord` → nothing to do; `Review`'s `NoRecord`·`DifferentStore`·`DamagedSlot`·`Mismatch` → latest copy only; `NoReadableRecord`·`RecoveryUnfinished`·`ImpossibleSlots` → FORGET only; `StoreRemoved` → latest copy or FORGET; `Refuse` → same errors as startup (install the latest Bridge if the record is newer). No row of review reasons leads to "latest copy or FORGET," because FORGET is possible only from an empty folder from which the store has been moved.
- **FORGET:** only in `StoreRemoved` (a folder containing only the lock file). On the console, the exact `FORGET <8-digit path id>`. Before deleting, under the same lock, re-check the folder, the key path (links and permissions), the key contents (no values other than the subkeys and `A`·`B`), and the two values (byte comparison). The order follows the post-review fix below.
- **`recover` command:** `crates/bridge-daemon/src/recover.rs`. Exit codes 0, 1, 2, 8 (not confirmed), 9 (FORGET not finished), 10 (nothing to do), 11 (review, nothing to do here). The R5 message points to `agettalk-bridge recover`. Real console input, Ctrl-C and closing the window are before manual confirmation.

#### 7-B fixes after review (2026-12-02, before re-review)
- **FORGET deletion order:** Previously, the opposite of the "latest valid value" was deleted first. But the latest value is decided by looking only at valid values, so with valid N + damaged (which may have been N+1), if the damaged value was deleted first and then it stopped, only N remained, and a copy restored to N became `Serve` (before FORGET it was refused as `DamagedSlot`). Now `record.rs::forget_order` deletes **valid values first (older first), and damaged values last**. The flush point name is `DeleteFlushFirst`. What remains after the first deletion and the decision at that point:

| Two values (either way) | First | Remains | Empty folder | Restored copy |
|---|---|---|---|---|
| valid N-1, valid N | N-1 | valid N | `StoreRemoved` | N `Serve`, N+1 connected `UpdateRecord` (same as before), older `Mismatch` |
| valid N, damaged | valid | damaged | `StoreRemoved` | All copies at generation 2 or later `NoReadableRecord` (N was `DamagedSlot` before, N+1 is `UpdateRecord`) |
| damaged, damaged | `A` | damaged | `StoreRemoved` | `NoReadableRecord` (same as before) |
| valid, none | valid | none | first run | `NoRecord` |
| damaged, none | none (no change) | damaged | `StoreRemoved` | `NoReadableRecord` (same as before) |
| Active, newer Pending | Active | Pending | `StoreRemoved` | `RecoveryUnfinished` or `DifferentStore` (same as before) |
| Pending, newer Active | Pending | Active | `StoreRemoved` | Same as the first row |
| two valid values that do not follow from each other | older one | other one | `StoreRemoved` | A copy matching the remaining value `Serve` (before, `ImpossibleSlots`/`DifferentStore`) |

  - A copy that was refused because only the last row was missing now opens. This program does not write such a pair (only the same user's tampering or program errors, which are out of scope). The registry has no transaction that can delete two values at once.
  - A generation 1 copy is accepted in every state where no valid value remains (`CreateRecord`). Generation 1 has no devices and no emergency block, so this is the intended behavior.
  - Tests: all rows except the one where Pending hides the older pair are tested with the real `Store`, the registry, and forced exit of a child process (`store::recovery::tests::forget_stopped_*`, before and after each step, including the decision for the restored copy). The order itself is checked by `record::tests::forgetting_deletes_valid_records_oldest_first_and_damage_last`, which also checks the Pending-hides-older-pair case.
- **Startup message:** `ReviewRequired` does not name the options; it only guides the user with "`agettalk-bridge recover` to see which options apply here", because no copy passes in `NoReadableRecord`, `RecoveryUnfinished`, or `ImpossibleSlots`. Only `recover` shows the options for each reason.
- **Input typed ahead:** before reading, `recover` clears the console input buffer with `FlushConsoleInputBuffer` after the question. If this fails, it does not read and does not confirm (8). Whether the buffer is actually discarded in a real console is still pending manual confirmation.
- **Ctrl-C after confirmation:** After the answer is read, it prints the `Checking the answer` message, and Ctrl-C after that is not read (there is a test).

## Appendix 8: Schema 2, device key fingerprint (2026-12-03, implementation agent report, before independent review)
- **What:** Added `device_spki_fingerprint` (nullable) to the device record (admin-gui.md 3.3). **It is a field inside the sealed device record, not an SQL column.** Like the other fields, it is sealed and covered by the root, so tampering and rollback are revealed. A plaintext SQL column would be outside the root and not authenticated. So `db::V2` is an empty step that adds no table, and the meaning of schema 2 is "the device record must contain this field (a string or `null`)". A schema 1 record must not have this field, and a schema 2 record must have it (`deny_unknown_fields`; if missing, it is refused as damaged). Writing a known fingerprint into a schema 1 store is not silently dropped; it is an `Encode` error.
- **Migration:** The existing rule as is. At each step of `finish_start`: `catch_up` → `migrate_one` (in one transaction all records are re-sealed in the new version; existing devices are written as `null`) → anchor → `advance`. `user_version` becomes 2. A schema 1 build refuses a schema 2 store with `NewerSchema { found: 2, supported: 1 }` and does not touch it (it is not read as damaged). Existing devices remain `null`, and the screen shows "unknown" (「알 수 없음」). There is no path that fills in fingerprints later (they are not made up).
- **Tests:** `db::tests::device_records_have_the_form_of_their_schema` (both forms, cross-refusal, refusal of fingerprints in schema 1, state round trip), `store::tests::a_schema_1_store_migrates_to_2_and_keeps_its_devices_without_a_fingerprint` (open → migrate → reopen, fingerprint round trip, kept after revocation), `newer_schema_is_refused_and_untouched` (real schema 2 and a schema 1 build), and the interruption-point tests for the new step only: `record::tests::a_stop_at_any_boundary_of_the_migration_to_schema_2_never_needs_a_review` (in-process, 13 boundaries) and `a_process_killed_while_migrating_to_schema_2_never_needs_a_review` (forced exit of a child process, 13 boundaries). Both pass through `BeforeMigration`, `AfterMigration`, and `AfterRecord`, and confirm that the next start finishes without review. The test schemas (`SCHEMA_3`, `TEST_SCHEMA_2`) were changed to add steps after the real schema (the number of generations is the same).

## Appendix 9: Schema 3, SSH and DB setting records (2026-12-03, S5-1 implementation agent report, before independent review)
- **What:** `db::V3` adds 5 tables (`profile`, `host_key`, `ssh_key`, `approval_key`, `room`, each `id TEXT PRIMARY KEY, body BLOB`). The record format is in `crates/bridge-storage/src/rooms.rs`. Like devices, these are **sealed records** (the schema, table, and row ID are the AAD), and the root covers all row hashes (table tags 3–7, not rewritten). Every field is inside the record, with no plaintext columns. Fields that may be `null` must still be present (`present`); unknown fields are refused; size caps apply (SSH key 16 KiB, TLS certificate 16 KiB, etc.). Row IDs for host keys and approval keys are derived from the content (the address is not revealed in the row ID; the same key appears only once). When reading, if the row ID differs from the content, it is damaged.
- **Deletion:** Unlike devices and state, these records can be deleted (a forgotten host key, a deleted SSH key, a revoked approval key). Deletion is also one commit, and the root changes. `Change` now has a deletion list; if the rows to delete are not in the DB, no commit is made. Deleting device or state rows still gives an `Encode` error.
- **API:** `Loaded.rooms`, `StoreHandle::save_rooms(Vec<RoomsOp>)` (deleting a record that does not exist, a record of the wrong form, or an approval key of a revoked or nonexistent device returns `Refused` and writes nothing). `revoke_device` also deletes that device's approval keys in the same commit.
- **Migration:** The existing rule as is (`finish_start`: at each step `catch_up` → `migrate_one` → anchor → `advance`). A schema 2 store has none of these records, so only table creation and a full re-seal are done. A schema 2 build refuses a schema 3 store with `NewerSchema { found: 3, supported: 2 }` and does not touch it.
- **Tests:** `store::tests::room_records_round_trip_through_a_restart`, `room_records_are_sealed_and_covered_by_the_root` (no plaintext; rolling back a previous row or deleting a row → damaged), `revoking_a_device_removes_its_approval_keys`, `newer_schema_is_refused_and_untouched` (schema 3 + schema 2 build added), interruption points `record::tests::a_stop_at_any_boundary_of_the_migration_to_schema_3_never_needs_a_review` and `a_process_killed_while_migrating_to_schema_3_never_needs_a_review` (generalized from the same functions as the schema 2 tests). The test schemas (`SCHEMA_3`, `TEST_SCHEMA_2`, `SCHEMA_2`) were given `V3` so steps are attached after the real schema.
