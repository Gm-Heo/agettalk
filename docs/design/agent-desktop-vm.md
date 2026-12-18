# Agent desktop VM design

2026-12-17 · Slice 1 built (host side: helper service, unattended install, start/stop/window, PC admin screen
"데스크톱 VM") and the desktop slice built (agent `desktop_*` MCP tools, the daemon as a pipe client, phone live view
and remote control; gates `mcp_desktop` and `desktop_live_view`, §2 D9). **Not run on a real VM yet** (see §11).
Isolation, the guest helper and Korean text are later slices.

## 1. What it is

AI agents in a room get desktop tools over the Bridge's local MCP server (click, type, keys, scroll, screenshot, open
an app). The desktop is **not the PC's own**: it is a persistent **Hyper-V Windows 11 VM** that the PC admin GUI
creates and installs, and that is started and stopped on request. A small helper inside the VM (later slice) does the
input and the capture.

Typical jobs: open a file and write something in an office program, use an installed desktop program. Not a goal:
online games (anti-cheat tools detect injected input and VMs; the account may be banned), and the PC's own windows.

## 2. Decisions

| # | Decision |
|---|---|
| D1 | The VM is the safety boundary. **No per-program allow list** (owner, 2026-12-16). Everything installed in the VM can be opened by the agent. |
| D2 | Persistent Hyper-V VM (installed programs, logins and settings stay). Windows Sandbox was rejected: it is wiped on close. |
| D3 | The Bridge and the AI CLIs run with normal rights and the owner is **not** added to "Hyper-V Administrators" (owner, 2026-12-17). The privileged Hyper-V work is done by a small dedicated **VM helper Windows service** (LocalSystem); installing it takes **one administrator prompt** from the admin GUI. |
| D4 | Setup is done on the PC only, in the admin GUI ("데스크톱 VM"). Nothing is set up from the phone. Passwords and keys are typed on the PC only. |
| D5 | The owner can open the VM window (vmconnect) and install or download things by hand. |
| D6 | One driver at a time for the whole PC: one agent (a 60 s lease) or the owner from the phone (remote control); see §7. |
| D7 | Phone live view **with remote control** (owner decision 2026-12-17, as for the agent browser: whoever may view the room may control; one device controls the VM at a time); see §7. |
| D8 | Works while the PC is locked (own guest session). Stops when the host sleeps, hibernates or the owner signs out. |
| D9 | Feature gates in `features.rs`: `mcp_desktop` (the agent tools; needs `mcp_server`) and `desktop_live_view` (the phone's view and control; needs `mcp_desktop`). Build gates on in this build (owner, 2026-12-10: every gate on for testing); owner switches default off; exec profile flag `mcp.desktop` (inside the profile digest). |
| D10 | Guest: **normal Windows 11 from the owner's own ISO** (expected Pro), installed **fully unattended** (owner, 2026-12-17). No automatic download, no evaluation image. The editions are read from the ISO's `install.wim`/`install.esd`; the owner picks one (default "Windows 11 Pro"). |
| D11 | Product key: optional, masked. Without it the edition is installed with its **KMS client setup key (GVLK)** from Microsoft's page "Key Management Services (KMS) client activation and product keys" (learn.microsoft.com/windows-server/get-started/kms-client-activation-keys; Pro, Pro N, Pro for Workstations (N), Pro Education (N), Education (N), Enterprise (N)). It selects the edition and never activates without a KMS host. Home has no such key and gets no key element. The screen says: "인증하지 않아도 동작하지만 워터마크와 개인 설정 제한이 있고, 라이선스 약관상으로는 정품 키가 필요합니다." |
| D12 | Hyper-V is checked whenever the screen reads the PC's state: Home edition → "unsupported"; off → a button that enables it (one administrator prompt for `dism.exe`, then a restart notice); on → the VM can be started. "켜기" is disabled unless Hyper-V is on. |
| D13 | **No daemon involvement in slice 1**: the GUI talks to the helper's pipe directly. The Bridge is not needed to set up or start the VM. The agent tools (slice 4) will make the daemon a second client of the same pipe. |

## 3. Pieces (slice 1)

| Piece | Where | Rights |
|---|---|---|
| `crates/bridge-vm` | protocol, checks, stages (`job.rs`), answer media (`unattend.rs`, `iso9660.rs`), fixed scripts (`scripts.rs`, `ps.rs`), GUI side (`host.rs`) | — |
| `agettalk-vm-helper.exe` | `%ProgramFiles%\agettalk-vm-helper\` (admin-only), service `AgettalkVmHelper`, automatic start, restart on failure | LocalSystem |
| The same exe, per-user copy | `%LOCALAPPDATA%\Programs\agettalk\` (shipped by the installer, **never run from there**) | — |
| Screen "데스크톱 VM" | `apps/desktop/src/ui/desktop_vm.rs`, work in `apps/desktop/src/desktop_vm.rs` | the owner, unelevated |
| VM folder | `<drive>:\AGETTALK-VM\` (admin-only): `install.iso`, `answer.iso`, `disk.vhdx`, the VM's configuration | SYSTEM / Administrators |
| Stage record | `%ProgramFiles%\agettalk-vm-helper\state.json` (stage, drive, VM id, editions; **no secrets**) | SYSTEM |
| Owner record | `HKLM\SOFTWARE\AGETTALK\VmHelper\OwnerSid` (written by the elevated install) | Administrators |

## 4. Setup flow (PC admin screen)

1. **Hyper-V** (D12).
2. **도우미 설치…**: one administrator prompt (below, §6.1).
3. **ISO 가져오기**: the owner picks the drive (default D:, else the fixed NTFS/ReFS drive with most free space) and
   pastes the ISO's full path. The helper copies it into the VM folder (§6.3), checks the ISO 9660 signature bytes,
   mounts the copy read-only, checks that `efi\boot\bootx64.efi` and `sources\setup.exe` carry a valid Authenticode
   signature from "O=Microsoft Corporation", reads the x64 editions with `Get-WindowsImage`, and dismounts it.
4. **설치 설정**: the imported ISO's file name, size and SHA-256 are shown, with the note that the signature check covers the boot files only and does **not** prove that the ISO is genuine (`install.wim`/`install.esd` are not signed; compare the hash with Microsoft's). The install request carries that SHA-256 and the helper refuses it if its copy differs. Then edition, account name (default `agent`), password twice (or "만들기": 16 random characters, shown),
   optional product key, memory (default 4 GB, max half the PC's), disk (default 64 GB, dynamic).
5. **설치 시작**: the helper writes the answer media, makes the VM, starts it and presses Space for 20 s through
   `Msvm_Keyboard.TypeKey` (generation 2 "Press any key to boot from CD or DVD"). Windows setup runs unattended.
6. **Done**: `SetupComplete.cmd` in the guest sets the guest-to-host key-value item `AgettalkSetup=done` (guest registry `HKLM\SOFTWARE\Microsoft\Virtual Machine\Guest`, which the host reads as `Msvm_KvpExchangeComponent.GuestExchangeItems`; `...\Auto` holds only the guest's intrinsic items); the helper
   sees it, ejects both ISOs and deletes them (the answer media holds the encoded password and the key). If the signal
   never comes, "설치 완료로 표시" does the same.
7. **VM**: 켜기 / 끄기 (shutdown through the guest) / VM 창 열기 / 관리자 권한으로 창 열기 / VM 삭제.

### 4.1 The VM

Generation 2; Secure Boot on with the `MicrosoftWindows` template; virtual TPM with a local key protector (what
Windows 11 needs); 2 virtual processors; static memory; the Default Switch (found by its fixed id); automatic
checkpoints off; the host's start/stop actions "nothing"/"shut down"; the Guest Service Interface off; the install ISO
first in the boot order. Name `agettalk-desktop`, notes "agettalk desktop VM". The owner's account is given access to
the VM's window (`Grant-VMConnectAccess`) so that vmconnect may work without rights (§11).

### 4.2 The answer file

`autounattend.xml` (generated in Rust, every value checked and XML-escaped): GPT layout (EFI 300 MB, MSR, Windows),
`/IMAGE/INDEX` of the chosen edition, the key (owner's, else the edition's KMS client setup key, else none), EULA accepted, Setup's
language = the image's default language, Korean keyboard and formats, the host's time zone (`tzutil /g`), OOBE
screens hidden, one local account in Administrators with the owner's password in the answer file's encoding
(Base64 of UTF-16LE + "Password": **not encryption**). The specialize pass copies `AGTSETUP.CMD` from the answer media
to `C:\Windows\Setup\Scripts\SetupComplete.cmd`; that script deletes the answer file copies Setup leaves under
`C:\Windows\Panther` and `Sysprep`, sets the done signal and deletes itself. **Auto sign-in and no sleep (owner,
2026-12-18; new installs only)**: the agents need a signed-in, awake screen without the owner, so the answer file has
`AutoLogon` for the account (same encoding as its password) and `SetupComplete.cmd` deletes `AutoLogonCount` (the
sign-in stays on for good), sets sleep and screen-off to never (`powercfg /change standby-timeout-ac 0`,
`monitor-timeout-ac 0`) and turns off the lock on wake (`CONSOLELOCK 0`). Consequence: the password is stored
inside the guest (Winlogon `DefaultPassword` or the LSA secret, recoverable by anyone with administrator rights in the
guest, i.e. by the agents): use a password used nowhere else (e.g. the "만들기" one). VMs
installed before this change are not changed. Where `SetupComplete.cmd` does not run (some OEM-key installs, §11)
the sign-in count of 1 from the answer file applies and sleep/lock stay at Windows' defaults. Not verified by a real
install (§11). The media is an ISO 9660 + Joliet image
written by `iso9660.rs` (no IMAPI, no script). Edge is the browser (built in; nothing extra is downloaded).

## 5. Progress, limits, restart

Stages: `Importing` (bytes copied / total) → `Verifying` → `IsoReady` → `Building` → `Creating` → `Booting` →
`Installing` (estimate from the VHDX size against 14 GB, marked "추정") → `Ready`. Each working stage has a time limit
(60/15/5/10/5/120 min); past it the screen says it may be stuck (the job is not killed; a late success still counts).
The stage is stored after every step. A helper or PC restart marks a cut job as "interrupted"; an install that was
running is watched again (setup goes on inside the VM). "다시 시도" exists where it is safe: verifying again, the first
start again, and during the install (start the VM again **without** key presses, so setup is never restarted from the
DVD over a half-installed disk). Import and install can be repeated after their own failure (the install form asks
for the password again; it is never stored). Anything else: "VM 삭제" and start over.

## 6. Security (the helper runs as SYSTEM)

### 6.1 Install, update, removal

- The per-user install folder is writable by the owner's account, so nothing there is ever run elevated. The helper's
  SHA-256 is **built into the GUI** at build time: `installers/windows/build.ps1` builds `bridge-vm` first, hashes
  `agettalk-vm-helper.exe`, builds the GUI with `AGETTALK_VM_HELPER_SHA256` set (`option_env!`), and checks that the
  GUI exe contains that hash. A GUI built without it (plain `cargo build`) refuses to install the helper. The GUI
  checks the file next to itself against the built-in hash, then starts **only the system's PowerShell**
  (`GetSystemDirectoryW`, never `PATH`) through the administrator prompt (same pattern as `bridge_admin::firewall`)
  and passes the **built-in** hash (not a hash of what it just read).
- The fixed script stops an existing service, makes `%ProgramFiles%\agettalk-vm-helper` **with** its protected
  descriptor in one call (`[IO.Directory]::CreateDirectory(path, security)`; an existing one must not be a link and
  gets the descriptor again): SYSTEM and Administrators full, Users read/execute, owner Administrators. It copies the
  exe as `.new`, **checks the copy's SHA-256 against the built-in hash**, renames it, writes `OwnerSid` under HKLM,
  creates the service with a **quoted** path, sets restart-on-failure (`sc failure` and `sc failureflag 1`, so a
  service that stops with an error code is restarted too) and starts it. The body runs in `try`/`finally`: on any
  failure the earlier helper (if its program is still there) is started again.
- **Residual risk (no signing certificate)**: the GUI itself lives in the per-user folder. A program of the owner's
  account that replaces `agettalk-desktop.exe` (with a GUI carrying another hash) can get its own helper installed the
  next time the owner clicks "도우미 설치" and confirms the administrator prompt. The built-in hash only stops a
  swapped *helper* next to a genuine GUI. The screen says so in one line. Fix later: a signed GUI and helper, or an
  installer that runs elevated.
- Data reaches the elevated script as one literal `$d='<Base64 of JSON>'` in front of the fixed text: the Base64
  alphabet cannot leave the quotes (tested). This is the only text put into a script at run time; the script checks
  the SID, the hash and the source name again.
- **Residual risk (UAC)**: an elevated .NET process (such as this PowerShell) may honour `COR_*` variables from
  `HKCU\Environment`, so malware running as the same user remains a risk at the administrator prompt.
- **Modules**: the first statement of every script, elevated or run by the helper as SYSTEM, is
  `$env:PSModulePath=[Environment]::SystemDirectory+'\WindowsPowerShell\v1.0\Modules'` (plain .NET and string
  concatenation, before any cmdlet). The helper also starts PowerShell with that `PSModulePath` in its environment.
  So no module is auto-loaded from the user's `Documents\WindowsPowerShell\Modules` (or `%ProgramFiles%\
  WindowsPowerShell\Modules`); `-NoProfile` keeps profiles out. A test (run by hand) checks that every command the
  scripts use resolves with only that path (Hyper-V, Storage, Dism, Security, Management, Utility, CimCmdlets).
- At start the helper refuses to serve unless its own folder passes the admin-only check (not a link, owner SYSTEM or
  Administrators, no write/delete/permission right for any other account).
- Removal (elevated, fixed script) is refused while the stage names a VM or a VM with the helper's name and notes
  exists, so a VM is never left without its record. It also deletes the VM folder of an imported ISO (after the
  admin-only check). Failures start the helper again.
- The per-user uninstaller does not touch the service; it says so and offers to cancel.

### 6.2 The pipe

- `\\.\pipe\agettalk-vm-helper`, created with `FILE_FLAG_FIRST_PIPE_INSTANCE` (no squatting by an earlier pipe),
  `PIPE_REJECT_REMOTE_CLIENTS`, descriptor `D:P(A;;GA;;;SY)(A;;0x0012019b;;;<owner SID>)S:(ML;;NW;;;ME)`: SYSTEM and
  the installing user only (read/write data and attributes, **not** `FILE_CREATE_PIPE_INSTANCE`, so the owner's
  programs cannot add instances of the helper's pipe), nothing below medium integrity. The GUI opens it with
  `FILE_GENERIC_READ | FILE_WRITE_DATA` only. Every request is checked again against the client token's user SID. At
  most 8 connections; one request per connection; a silent client is dropped after 10 s (reads wait with
  `PeekNamedPipe`, they never block).
- The client (GUI) refuses a pipe whose server is not in session 0 **and** whose server process id
  (`GetNamedPipeServerProcessId`) is not the `AgettalkVmHelper` service's (`QueryServiceStatusEx`), before sending
  anything. So a program of the user that creates a pipe of that name (when the helper is not running) never gets a
  request with a password.
- Closed, typed command set (`proto.rs`): `status`, `importIso{drive,isoPath}`, `install{editionIndex,ramMb,diskGb,
  account,password,productKey?,isoSha256}`, `start`, `stop`, `retry`, `confirmInstalled`. Unknown commands and unknown
  fields are refused. There is no command with a script, a program, a VM name, a disk path or a folder: the helper
  works on the **one VM it made** (fixed name and the id it stored), in `<drive>:\AGETTALK-VM` only. Every argument is
  checked (`check.rs`): drive letter; ISO path form (`X:\...\*.iso`, no UNC, device, `\\?\`, ADS, `..`); size 1-16 GiB;
  memory 4-32 GB; disk 64-1024 GB; account; password; key; edition must be one read from the ISO; the ISO hash must be
  the imported copy's.
- Scripts are fixed text run with `-EncodedCommand`; their data is JSON on standard input; paths use `-LiteralPath`.
  No `Invoke-Expression`, no WQL strings built from data. The password and the key never pass through PowerShell.
- Jobs and quick commands (start, stop, retry's start, the end of the install) hold a "busy" mark while they run; the
  import checks the stage again under the lock that takes the job (the ISO is opened without it).

### 6.3 Files, paths, links

- The ISO is opened **while impersonating the pipe client** (read, share-read only): the helper can only read a file
  that the client may read, whatever links the path goes through. The bytes are copied into the admin-only VM folder
  and hashed on the way; only the copy is mounted or attached, so a later swap of the original changes nothing, and
  Hyper-V never sets permissions on a file the user chose. A re-import removes the old answer media first.
- The VM folder must be `X:\AGETTALK-VM` on a fixed NTFS/ReFS drive. The **drive root** must not let any other account
  delete or rename what is in it (no allow entry for delete-child, `WRITE_DAC`, `WRITE_OWNER` or full control that
  applies to the root itself) and its owner must be SYSTEM, Administrators or TrustedInstaller, else the drive is
  refused. A missing folder is created **with** its protected
  SYSTEM/Administrators descriptor in one call (never a moment with inherited user rights); an existing one must pass
  the admin-only check (so a folder or junction that a user made in advance is refused) and may hold only the helper's
  names (`install.iso`, `answer.iso`, `disk.vhdx`, `agettalk-desktop`), none of them a link. The check runs again
  before the answer media is written and before the VM is made. SYSTEM writes only files with fixed names inside it
  (`CREATE_NEW`).
- Checked on this PC (read only): C:\ lets users create folders only; D:\ and E:\ give Authenticated Users "modify"
  without delete-child, which passes (a user may create `AGETTALK-VM` first, but then it fails the owner check and is
  refused; nobody but administrators can rename the admin-only folder away).
- A failed VM creation deletes the disk only if that run made it. A run killed at its time limit is followed by a
  lookup of the helper's VM (name and notes), whose id is then stored so "VM 삭제" finds it. A read of the ISO that
  failed or was killed is followed by a dismount.
- Deleting the VM (elevated, after a confirmation box on the screen) removes the VM only if it has the stored id
  **and** the fixed name, and deletes only that exact folder after the admin-only check. The helper is started again
  in `finally`.

### 6.4 What a non-admin program of the same user can do (including an AI agent run by the Bridge)

It can connect to the pipe like the GUI. Through it, it can: read the stage and the VM's state; import an ISO it can
read itself (a copy into the VM folder, up to 16 GiB, on a drive with enough space); start an install with a password
it chooses (creating the agent VM with bounded memory and disk); start and stop (guest shutdown) that VM; retry a
stage; mark the install done. It **cannot**: run anything as SYSTEM, name another VM or path, read a file it cannot
already read, change the helper, delete the VM or its disks, remove the helper, or turn Hyper-V on — those need the
administrator prompt, which runs on the secure desktop. Starting an install with its own password would give it an
account in a VM it could also make itself with Hyper-V tools if it had rights; it gains no host rights. The VM window
(vmconnect) needs the owner's account or the administrator prompt. Worst case without rights: disk and memory use,
and turning the VM off.

Since protocol 2 (the desktop slice) it can also, through the same pipe: **take screenshots of the VM's screen and
send mouse and keyboard input to it** (`screen`, `input`: the one VM the helper made, once Windows is installed; points
inside the guest screen, keys from a fixed list, text printable ASCII only). This bypasses the daemon's rules (the
`mcp_desktop` and `desktop_live_view` switches, the emergency lock, the one-driver rule, the profile's `mcp.desktop`),
which only govern the Bridge's own agents and phone. So a program of this user can act inside the VM as the signed-in
guest user: whatever the owner signed in to inside the VM is reachable that way. It still gets nothing on the host
and no other VM. The owner accepts this by installing the helper (the same user's programs could already drive a
browser or the user's own desktop). Not storing secrets in the VM that the owner would not give to such a program is
the defence; the isolation slice does not change it.

### 6.5 Network (until the isolation slice)

The VM is on the **Default Switch** (NAT). **Until the isolation slice it can reach the PC's own network** (router
page, NAS, other PCs, the host). The screen shows this at the top. Isolation (dedicated switch, host firewall rules,
checked at every start) is slice "isolation" below.

## 7. Agent tools (desktop slice) and the guest helper (later)

- MCP tools: `desktop_screenshot`, `desktop_click` (click, double, right, middle, move, drag), `desktop_type`,
  `desktop_press_key` (modifiers + a key from a fixed list, 한/영 and 한자 included), `desktop_scroll`, `desktop_wait`.
  Only for a lane run token of an exec profile with `mcp.desktop` (inside the digest) while `mcp_server` and
  `mcp_desktop` are in effect; refused while the emergency lock is on. Points are pixels of the caller's latest
  screenshot (the daemon maps them to the guest screen).
- How: the daemon calls the helper (`screen`, `input`, protocol 2). The helper keeps one PowerShell worker running the
  fixed `desktop worker` script for its own VM id: `Msvm_VirtualSystemManagementService.GetVirtualSystemThumbnailImage`
  (raw RGB565, made into a JPEG by the helper), `Msvm_SyntheticMouse` (`SetAbsolutePosition`, `ClickButton`,
  `SetButtonState`, `SetScrollPosition`; a double click is two `ClickButton` calls 60 ms apart, there is no
  double-click method) and `Msvm_Keyboard` (`PressKey`, `TypeKey`, `ReleaseKey`, `TypeText`). Method and parameter
  names are those of `Get-CimClass` (`scripts::WMI_METHODS`, checked by a unit test against the scripts and by an
  ignored test against this PC's WMI). No guest helper is needed for this.
- One driver at a time for the whole PC: the agent that used the VM keeps it 60 s after its last call (others get
  `desktop.busy`); while the owner controls it from the phone every agent call gets `desktop.human_driving`. Helper
  calls run one at a time; a call whose caller stopped waiting (its 8 s limit, a dropped MCP request) is not sent when
  its turn comes, and an agent's call checks the emergency lock and the owner's control again right before it is sent.
  A point outside the caller's latest screenshot is `desktop.bad_argument`. A VM that is off is started in the
  background by the first call, which gets `desktop.starting` at once (a failed start is told to the next call).
- **Idle shutdown (owner, 2026-12-18: the memory the VM holds; first 30 minutes, then one hour)**: the daemon shuts the
  VM down through the guest (the helper's `stop`) after **one hour** without use. Uses: an agent's `desktop_*` call
  (including `desktop_wait` and calls refused as `desktop.busy`), an open phone view or its control input, and a VM
  window of the owner (`vmconnect.exe` running; an unknown answer counts as open; once a helper answer has shown
  the VM running, the window is looked for every minute, so the hour counts from the last minute it was seen open;
  after a daemon restart with no `desktop_*` call, only from the first status, an hour later). It also needs the helper's status to
  say `Ready`, not busy, running for at least an hour. The last look at the uses and the "stopping" mark are one step
  under the manager's lock; an agent call made while the VM goes down gets `desktop.stopping` (try again in a minute)
  and starts nothing; the next call after it starts the VM again. While the VM is off, not set up, or the helper does
  not answer, the helper's status is asked at most once an hour (it runs PowerShell); a VM started from the PC app
  is looked at again when it has run an hour. **Not counted**: work inside the VM that runs without `desktop_*` calls
  (a long download or install an agent started and left): it is shut down after an hour like any idle VM.
- Pipe deadlines: the helper drops a client that does not read its answer within 10 s, and the client gives a request
  and its answer 30 s (`CancelSynchronousIo` on the blocked thread), so neither side keeps a thread or a pipe instance.
- **Korean text is not supported yet**: `Msvm_Keyboard.TypeText` types ASCII only, so `desktop_type` refuses anything
  else (`desktop.text_not_ascii`) instead of typing something wrong. Agents are told to ask the owner in the chat.
  What it needs: a guest-side helper running in the signed-in guest session that types Unicode with `SendInput`
  (`KEYEVENTF_UNICODE`), reached over a Hyper-V socket with a secret placed at creation (or the KVP channel), installed
  by the unattended setup or added to an installed VM (the session now starts by auto sign-in, §4.2). Pressing 한/영 and typing the jamo keys is not offered
  as a fallback: it depends on the guest IME state and silently types wrong text when that state is unknown.
- Transport Bridge ↔ guest helper: Hyper-V socket (AF_HYPERV), one-time secret placed at creation. The guest helper
  runs without administrator rights in the signed-in guest session (auto sign-in since 2026-12-18, §4.2; slice 1
  did not configure it).
- Screenshots limited in size (1280 wide, 300 KB for agents). The phone's live view and remote control reuse the
  browser's (`browser.*` events with the pseudo agent `desktop-vm`, capability `desktop.view.v1`, switch
  `desktop_live_view`): one frame in flight, rate and size caps, memory only; frames are taken only while a view is
  open, and a frame equal to the room's previous one is not sent again (a newly opened view still gets the current
  one); one device controls the VM at a time; phone text is ASCII only too; a sideways swipe does nothing (the
  synthetic mouse has no horizontal wheel). The phone keeps the VM's row only while its view is open (the VM's state
  is sent to that device only).

## 8. Isolation rules (replace the allow list; later slice)

- Network: internet yes, the PC's own network no (dedicated NAT switch + host firewall rules, checked at every start).
- No clipboard sharing, drive redirection, host folder sharing or enhanced-session redirection, except one transfer
  folder (input read-only, output writable).
- A checkpoint before each agent session; "revert" button; emergency lock pauses the VM.
- Whatever the owner logs in to inside the VM, the agent can use (the screen says so).

## 9. Who drives

One agent (lease) or the owner (phone remote control); see §7.

## 10. Steps

1. ~~Design~~ (this file).
2. **Slice 1 (this change)**: helper service, Hyper-V check/enable, VM create/start/stop/window, unattended install,
   stages, admin screen.
3. Isolation: dedicated switch, host firewall rules, enhanced session off, checkpoint.
4. Guest helper, Hyper-V socket channel, the secret.
5. **Desktop slice (this change)**: MCP tools, profile flag `mcp.desktop`, gates `mcp_desktop` and
   `desktop_live_view` (one-step enable with 재승인), the daemon as a pipe client, phone live view and control.
6. Korean text (guest helper, step 4).
7. Review rounds, then the gates may turn on.

## 11. Not verified / open

Verified here: unit tests (protocol, checks, answer file, ISO writer, stages with a fake system, GUI forms), every
PowerShell script parses with the system PowerShell's parser, the host check script runs unelevated on this PC
(Windows 11 Pro, Hyper-V on), the admin-only folder check rejects user-owned folders, the drive-root check passes C:, D:, E: here, and every command the scripts use resolves from the system module folder alone (unelevated). **Not run anywhere**: the
elevated install/remove/delete scripts, the service and its pipe, the ISO import and signature check, VM creation
(TPM key protector as SYSTEM, Default Switch), the key presses, the unattended install, the done signal, the ejection,
vmconnect without rights after `Grant-VMConnectAccess`, whether Windows Setup reads `autounattend.xml` from the
generated ISO, whether `SetupComplete.cmd` runs (Microsoft documents that it does not run for some OEM-key
installs; then "설치 완료로 표시" is the way out), whether the KMS client setup keys select the edition in a retail ISO's setup as expected (taken from Microsoft's KMS page; Home and unknown editions get no key), whether `HKLM\SOFTWARE\Microsoft\Virtual Machine\Guest` written by `SetupComplete.cmd` reaches `GuestExchangeItems`, the server-PID check and the narrower pipe rights against the real service, the build script's hash embedding (`build.ps1` was only parsed), and the length limit of the elevated command line (about 10k characters for the install).

Desktop slice, verified here: unit tests with a fake worker and a fake helper (protocol, input checks, JPEG
encoding, coordinates, the driver rule, the VM off, Korean refused, the phone's control mapping), the worker script
parses and its commands resolve from the system modules, and the worker's WMI method and parameter names match
`Get-CimClass` on this PC (read only). **Not run anywhere**: the worker against a real VM (the passing of
`TargetSystem` as a CIM instance, the mouse button indexes 1/2/3, the double click's 60 ms gap, the wheel
units and sign of `SetScrollPosition`, the thumbnail's largest size and timing, `TypeText` speed, whether the absolute
position is in guest pixels for every resolution), and the daemon against the real helper.

Auto sign-in, no sleep and the idle shutdown (2026-12-18), verified here: unit tests only (the answer file holds
`AutoLogon`, `SetupComplete.cmd` holds the registry and `powercfg` lines; the idle watch with a fake helper and a fake
window check: shutdown after an hour, uses that keep the VM on, a use during the look, `desktop.stopping` during the
shutdown, no polling while off). **Not run anywhere**: a real install with `AutoLogon` (whether the `AutoLogon`
password encoding is accepted, whether deleting `AutoLogonCount` in `SetupComplete.cmd` keeps the sign-in on after
the first sign-in, whether the `powercfg` lines take effect for the signed-in session), the helper's `stop` timing on
a real VM, and the `tasklist` window check.

Open: the license of the owner's key is the owner's matter; RAM on a 16 GB PC (the screen warns); whether the VM may
reach the internet by default (owner, isolation slice).
