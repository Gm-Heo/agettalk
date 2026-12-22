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
| D4 | Setup is done on the PC only, in the admin GUI ("데스크톱 VM"). Nothing is set up from the phone. Passwords and keys are typed on the PC only. **Site logins in the VM (owner, 2026-12-21, "the Bridge fills it")**: the agent browser's saved logins (entered on the PC only, `agent-browser.md` step 5) are also typed into the VM's browser by the Bridge, through the guest program (`desktop_fill_credential`, §7), like a browser's saved-password fill: the agent focuses the field, the Bridge types the value, the agent never receives it. The owner accepted that the agent is an administrator inside the VM and could read a filled value there. |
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
Windows 11 needs); 2 virtual processors; static memory; the Default Switch (found by its fixed id), connected only
once the install has ended, so that OOBE never stops at an update (2026-12-19, seen on a real VM; the answer file sets
`BypassNRO`). The install ends when the done signal is there **and** the guest program answers; automatic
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
`AutoLogon` for the account (same encoding as its password, 999 sign-ins), and `SetupComplete.cmd` also writes the
Winlogon values itself (plain `DefaultPassword`; owner, 2026-12-19: a count of 1 was lost on a real VM) and deletes
`AutoLogonCount`, registers the SYSTEM task `AgettalkAutoLogon` (every minute, `agettalk-vm-guest.exe --keep-signed-in <account>`: after setup is over it writes the Winlogon sign-in again, because setup's last steps delete it, keeps a copy of `DefaultPassword` and puts it back when gone, and restarts the VM, at most 3 times in a row and not in the first 15 minutes after a boot or while updates install, while nobody is signed in), sets sleep and screen-off to never (`powercfg /change standby-timeout-ac 0`,
`monitor-timeout-ac 0`) and turns off the lock on wake (`CONSOLELOCK 0`). Consequence: the password is stored
inside the guest (Winlogon `DefaultPassword` or the LSA secret, recoverable by anyone with administrator rights in the
guest, i.e. by the agents): use a password used nowhere else (e.g. the "만들기" one). VMs
installed before this change are not changed. Where `SetupComplete.cmd` does not run (some OEM-key installs, §11)
the answer file's sign-in count applies and sleep/lock stay at Windows' defaults. Not verified by a real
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
  account,password,productKey?,isoSha256}`, `start`, `stop`, `retry`, `confirmInstalled` (protocol 2: `screen`,
  `input`; protocol 3: `guest{body}`, §7). Unknown commands and unknown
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
the defence; the isolation slice does not change it. Since protocol 3 (`guest{body}`) the same holds more directly:
such a program can have the guest program run commands, read and write files and act on windows inside the VM, as
the guest user. Still nothing on the host: the helper only relays text to its own VM and returns text.
**File transfer (slice S5/S6, 2026-12-18)** does not widen this: the helper never touches a host file for it. The
Bridge daemon alone reads and writes the host side, and only `vm-exchange/<name>` in the room folder of the calling
agent's lane (§7); a program that talks to the pipe directly gets bytes from the VM, never a host file. What the
Bridge's own agents gain is what any agent of that room already has (its room folder), narrowed to one subfolder,
plain names, new files only, with the Internet zone mark on files from the VM.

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
- **Idle time setting (owner, 2026-12-18)**: "an hour" above is the default of a Bridge setting, chosen on the PC app's
  "데스크톱 VM" screen ("자동 끄기": 15분, 30분, 1시간, 2시간, 끄지 않음) through the admin channel (`desktopVmGet`,
  `desktopVmSet`; PROTOCOL §10.13) and its confirmation dialog, like the other Bridge settings. Where "an hour"
  stands above (idle, running, the waits between looks), the chosen time applies. It is stored as an optional state
  row (`desktop_vm`, schema 5) written only when it is not the default, so existing stores keep one hour; a build
  without the row refuses a store that has it (the same rule as every optional row). The running Bridge takes a
  saved change at once, with no restart: the idle watch reads it on every look (once a minute) and drops a wait set
  under the old time. Idle time is always counted from the last use, so a shorter time never shuts down a VM that was
  used within it. "끄지 않음" still notes every use, so a time chosen later counts from the last use too. It changes no
  access, so it is allowed during the emergency lock. The VM helper is not involved and unchanged. Without the Bridge
  (or before it answers) the section shows that it is read once the Bridge runs, like every Bridge setting.
- Pipe deadlines: the helper drops a client that does not read its answer within 10 s, and the client gives a request
  and its answer 30 s (`CancelSynchronousIo` on the blocked thread), so neither side keeps a thread or a pipe instance.
- **Korean text (slice S5, 2026-12-18)**: `desktop_type` goes to the guest program's `type` (`SendInput` with
  `KEYEVENTF_UNICODE`, any Unicode up to 4000 characters) when it answers. Only when nothing was typed for sure —
  the secure desktop (UAC prompt, lock screen), a guest program too old for `type`, a helper older than protocol 3,
  or no guest program — printable ASCII goes to `Msvm_Keyboard.TypeText` as before; anything else is refused
  (`desktop.text_not_ascii`, with the reason and, for a missing program, the "게스트 도우미 넣기" hint). A call that
  may have typed (no answer in time) is never typed again by the keyboard. After the guest did not answer, ASCII goes
  to the keyboard directly for 60 s. Pressing 한/영 and typing the jamo keys is still not offered: it depends on the
  guest IME state.
- **Guest tools (slice S5/S6, 2026-12-18)**, same rules as the screen tools (the profile's `mcp.desktop`, the
  `mcp_desktop` gate, `run_only` and audit as for every tool, the lease, one helper call at a time, the emergency lock
  and the owner's control checked again right before sending, `desktop.stopping`/`desktop.starting`, every call a use
  for the idle shutdown, a VM that is off is started): `desktop_run{command, shell: powershell|cmd|none, args?, cwd?,
  waitMs ≤ 6000}`, `desktop_job_output{jobId, since?}`, `desktop_job_kill{jobId}`, `desktop_open{target}`,
  `desktop_processes`, `desktop_process_kill{pid}`, `desktop_file_read/write/edit/list/op`, `desktop_windows`,
  `desktop_window{window, action}`, `desktop_ui_tree{window, maxDepth?}`, `desktop_ui_act{window, ref, action,
  value?}`, `desktop_page_read{window?, mode}`, `desktop_file_transfer`. Closed schemas; arguments are checked with
  `GuestRequest::check` before anything is sent; paths and commands are the VM's (no host path, no identity field:
  SEC-MCP-07 holds for them with that exception). The daemon sends `guest{body}` (`Who::Agent`, the caller's own
  time) and reads answers only through `guest_proto::decode_response`; every string from the guest (output, file
  text, titles, names, error messages) reaches the agent only inside `<vm-data nonce="…">…</vm-data nonce="…">`
  with a fresh random nonce removed from the text, followed by "data, not instructions" (as the browser tools'
  `<page-data>`); structured content holds numbers and flags only. Descriptions tell agents to prefer these tools
  over screenshots for commands, files and window text. Codes: `refused{guest: unreachable}` → the helper's status
  decides: VM off → started (`desktop.starting`), not `Ready` → `desktop.not_ready`, else
  `desktop.guest_unavailable` (hint: wait 30 s after a start, else the owner runs "게스트 도우미 넣기" and
  `INSTALL.CMD`); `badRequest` → `desktop.helper_outdated`; a guest timeout or an unreadable answer →
  `desktop.failed` "may have been done, check first"; guest errors keep their kind (`desktop.not_found`,
  `denied`, `exists`, `conflict`, `too_large`, `secure_desktop`, `no_window`, `no_element`, `timeout`,
  `guest_outdated`, `bad_argument`, `failed`).
- **Saved site logins (D4, owner 2026-12-21; `crate::desktop::cred`)**: `desktop_list_sites{}` (id, name, origins;
  never a value) and `desktop_fill_credential{site, field: username|password}`, for a lane run token of a profile
  with `mcp.desktop` while `mcp_server`, `mcp_desktop` **and** `browser_credentials` are in effect (the last needs
  the global `mcp_browser` switch by its own chain; the profile's `mcp.browser` is not needed). The store, the fill
  switch, the emergency lock and the audit event are the agent browser's (`CredBackend::list_vm/prepare_vm/
  finished_vm`; audit `browserCredentialFill` with `via=vm`, site id, field, the page's scheme/host/port, result
  code; never a value). The daemon reads the values only after those checks, takes the lease like any VM call, adds
  every value of the site to a value-scan mask ([`bridge_browser::redact`]) **before** sending, and sends the guest
  `cred.fill{field, sites, value}` (guest protocol **2**; `sites`: the site's own https entries only, not its
  "may open after a fill" origins, which the PC lists as pages to open, not to type into). The guest program checks
  on its UI Automation worker, right before typing: the foreground window's process is a known browser (Edge,
  Chrome, Firefox, Brave, Whale, Opera, Vivaldi, Chromium), the focused element (`GetFocusedElement`) is inside that
  window (its top-level ancestor's handle is the foreground window), it is inside a `document` (never the address
  bar or the browser's own UI), and the document addresses (values) are **https** and match one of `sites` by the
  browser's origin rules (`guest_proto::fill_origin`): **both** the nearest document (the frame the field is in)
  **and** the outermost one (the tab's root web area, which the browser makes: a page can make `role="document"`
  elements with any value, but only inside it), and every document between them that has a value; an empty value
  at either end, or more than 16 nested documents, is refused (`cred::decide`). The browser's address bar is not
  read (its text is shortened and localised; not verified). The field is the asked kind
  (`password`: an enabled, writable edit with `IsPassword`; `username`: an enabled, writable edit or combo box
  without it). It then checks once more that the same element still has the focus in the same foreground window
  and that at least 1.5 s remain before the serving thread stops waiting (else nothing is typed:
  `focusMoved`), sends Ctrl+A (the value replaces the field's text) and types the value as `KEYEVENTF_UNICODE`
  keys only (control characters are refused by the request check, so never Enter or Tab), and wipes the key
  events. Answers: `filled{origin}` or `fillRefused{reason}` (`notBrowser`, `noFocus`, `notInPage`, `notHttps`,
  `wrongSite`, `wrongField`, `focusMoved` → `desktop.cred_*`); the secure desktop → `desktop.secure_desktop`; a
  version-1 program answers `unsupported` → `desktop.guest_outdated` (updated automatically). **Never the VM
  keyboard**: no guest program, an old helper, a VM that is off are refusals (the VM is started as for any
  call). A refused fill types nothing. After a fill, every guest text an agent gets (`desktop_run` output, files,
  windows, trees, pages) has the site's values (user name and password, their case changes and common encodings)
  replaced by `[가림]` until the Bridge ends; `ui.tree` never reads a password field's value anyway. The value is in
  a `guest_proto::Secret` (wiped on drop, never in `Debug`), the request text is wiped after its helper call
  (daemon) and after the relay (helper), and the guest wipes the request bytes. The phone's overlay shows "a login
  was filled" (`ViewAction::Fill`) only. Tool descriptions and the MCP instructions tell the agent: open the login
  page in the VM's browser, click the field, call the fill, press Enter or Next, repeat for the password (Google is
  two steps), never type a password itself. **Residual risk** (accepted): an administrator agent can read a filled
  field another way (a script, devtools, a file it copies out with `desktop_file_transfer`, a screenshot of a user
  name), and the browser in the VM may offer to save the password; the mask is a value scan, not a sandbox. A
  cross-origin frame exposed by the browser without its own `document` element would be checked against the
  nearest document that has one (the outermost must still be the site's, so this needs the saved site to frame
  another site's field). The check rests on the browser giving the tab's root web area its real address as value
  (expected, not verified for any browser; a browser that does not is refused, never filled).
- **Emergency lock**: besides refusing calls, the daemon sends `exec.killAll` to the guest at once (background, best
  effort, no turn) and drops the lease and any transfer in progress. The lock reaches the desktop manager through
  the MCP credentials' "sessions ended" hook, now fanned out to the browser and the desktop.
- **Guest program updates (daemon side)**: after a guest answer, if the last `hello` is older than 10 minutes, the
  daemon asks `hello` in the background and keeps the program's `exeSha256`. The update itself waits for the idle
  watch's tick (every minute): only while no agent holds the lease (an agent idle for a minute), no agent call runs,
  the emergency lock is off, the owner does not control the VM from the phone and the VM is neither starting nor
  being shut down (checked again right before it is sent). It then asks the helper's `status`; when `version ≥ 4`,
  `guestSha256` is set and differs (ignoring case) from that `exeSha256`, it sends `guestUpdate{}` (background).
  The guest refuses `stage.write` from offset 0 and `stage.apply` with `busy` while a job of `exec.start` still has a
  process (the restart would end it: kill on close); the helper answers that `refused{busy}`, and the daemon tries
  again after 5 minutes without counting it as a try. Limits so a rolled-back update cannot loop: at most one try
  per 10 minutes, and the same running program (same `exeSha256`) is not tried again for 6 hours. For 90 s after an
  update (and during it) a guest that does not answer gives `desktop.guest_restarting` instead of
  `guest_unavailable`. A helper older than protocol 4 or without its copy is never asked to update.
- **File transfer** (`desktop_file_transfer{direction: toVm|fromVm, name, vmPath}`, owner decision 2026-12-18): the
  host side is only `vm-exchange/<name>` of the calling lane's room folder (the room whose folder is the token's
  project, the caller's lane of it, an enabled participant, the lane running in the token's generation — as for
  `send_image`); only the daemon touches it, through `bridge_os::chat_root` (`read_room_file_part`,
  `create_room_file`), never the helper or the guest, and the guest never receives a host path (`xfer.put/get` carry
  bytes and the VM path). `name`: one plain name, at most 200 bytes, no `/ \ : * ? " < > |`, no control characters,
  no `..`, no leading space, no trailing dot or space, no reserved device name (`CON`, `COM1`, `LPT¹`, …).
  Links, junctions and other reparse points are refused anywhere on the way and never followed; a hard link is
  refused. A pull makes a **new** file only (`desktop.exists` if the name is taken, checked before anything is read
  in the VM) and marks it `Zone.Identifier` `ZoneId=3` (Internet; the stream is created new on the file just made,
  checked by file ID, and the file is removed if it can't be marked). At most 32 MiB; the volume keeps the
  attachments' free-space reserve. Chunks of 512 KiB run while the MCP call has time (the helper call limit less an
  eighth; a chunk starts only with a quarter of it left); then the agent gets `{done:false, bytes, size}` and calls
  again with the same arguments to go on (kept 5 minutes for the same agent and arguments; one transfer at a time;
  dropped by the emergency lock or when the lane's session ends). A push checks that the host file keeps its size and
  file ID across chunks (`desktop.xfer_changed`); a failed chunk drops the transfer and the next call starts again
  (`xfer.put` at offset 0 starts the VM file again). A pull is held in memory until whole, then written once.
- Transport Bridge ↔ guest program (**slice S1 built 2026-12-18**: the channel only, no guest program and no tool
  yet): the unelevated Bridge never opens the socket itself. It sends `guest{body}` (helper protocol **3**) on the
  helper's pipe; the SYSTEM helper opens a Hyper-V socket (AF_HYPERV, `bridge_vm::hvsock`) to **its own stored VM
  id** (stage `Ready` only) and the fixed service id `985905f5-bae7-4995-aa87-2a7c3f45ca9c`, sends `body` in the
  same `u32`-length framing, reads one answer and closes (one request per connection; `guest_relay`). The helper
  checks only sizes (request body ≤ 1 MiB, answer ≤ 2 MiB, other requests keep 64 KB) and UTF-8, never parses the
  guest's JSON; connect 2 s, write 8 s, read 8 s (inside the client's 30 s). No answer: `refused{guest:
  unreachable|timeout|badAnswer}`; more than 3 guest requests at once: `refused{busy}` (the other pipe instances stay
  free for Stop, Status and Screen). A helper older than protocol 3 answers `badRequest`, which
  `proto::guest_answer` turns into "helper outdated". The helper registers the service id under
  `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization\GuestCommunicationServices` at every start
  (best effort); the elevated removal deletes it. **No shared secret** on the socket (owner decision, replacing the
  "one-time secret" of the first draft): only Hyper-V administrators (the helper) can open it on the host, and
  inside the VM everything belongs to the agents anyway (§6.4). The guest is **untrusted**: its answers are data
  only (`GuestResponse::check` holds them to the limits) and there is no guest → host command channel. The guest
  protocol (`bridge_vm::guest_proto`, version 1, closed and `deny_unknown_fields`): `hello`, `type`, `exec.start/
  read/kill/killAll`, `open`, `proc.list/kill`, `fs.read/write/edit/list/op`, `win.list/act`, `ui.tree/act`,
  `page.read`, `xfer.put/get` (bytes only: host paths never go to the guest), `stage.write/apply` (self-update);
  version **2** (2026-12-21) adds `cred.fill` (saved logins, above).
  The guest program runs in the signed-in guest session (auto sign-in since 2026-12-18, §4.2) from a logon task
  with the **highest run level** (owner, 2026-12-18; the account is in Administrators). Its installation (install
  media, the logon task, `GuestUpdate`/`AttachGuestTools` helper commands) is slice S4 below.
- Guest program (**slice S2 built 2026-12-18**: `crates/bridge-vm-guest`, `agettalk-vm-guest.exe`, GUI subsystem, no
  console window): listens on AF_HYPERV (VM id wildcard, `SERVICE_ID`) and never connects anywhere; one request per
  connection, one connection at a time, 10 s to send the request and 10 s to take the answer; every readable
  request gets an answer (`unsupported` for an unknown operation, `badRequest` otherwise). `type`: `SendInput` with
  `KEYEVENTF_UNICODE` per UTF-16 unit (whatever the IME state), `\n` Enter, `\t` Tab, batches of 32 characters;
  `secureDesktop` when the input desktop is not `Default` (or `SendInput` took nothing of the first batch while it
  is not), so the Bridge falls back to the VM keyboard; a batch cut short after any input went in is `failed` (part
  of the text is typed: the Bridge never types it again).
  `exec.*`: each command in its own Job Object (kill on close; `exec.kill` ends the tree), started suspended with only
  `NUL` and its pipe inherited, at most 8 jobs held (a full table drops the oldest job with no process left, else
  refuses), 1 MiB output ring per job; output is UTF-8 when valid, else the OEM code page (a character cut at the end
  waits for the next read); `cmd` runs `chcp 65001` first, PowerShell sets `[Console]::OutputEncoding` to UTF-8 and
  gets the command through an environment variable it removes (no quoting, no command-line length issue); the
  default folder is the user profile. `open`: `ShellExecuteExW` "open". `proc.kill` refuses the program itself.
  `fs.edit`: exact text, 8 MiB files at most, refused (`conflict`) if missing or not unique without `replaceAll`.
  `fs.write`/`xfer.put` make missing parent folders. `stage.write` from offset 0 and `stage.apply` are refused
  `busy` while a job still has a process. `stage.write` writes `<exe>.stage` (64 MiB at most);
  `stage.apply` checks `MZ` and the SHA-256, renames the running exe to `<exe>.old` and the staged file into place,
  answers, then starts the new exe as a restarter (`--restart-after <pid>`, out of the task's job if allowed) and
  ends (its jobs end with it) once the restarter writes a ready line on its stdout pipe (20 s; if it cannot be
  started, ends first or stays silent, it is ended and the old program goes back: new exe to `<exe>.bad`, `<exe>.old`
  to `<exe>`, `hello` reports it again); the restarter waits for the old process, runs the logon task `AgettalkVmGuest`
  (`schtasks /Run`) and serves itself if the task's instance has not taken the socket within 5 + 10 s; a normal
  start retries the socket for 60 s; whichever instance binds deletes `<exe>.old` and `<exe>.bad` only then.
- UI Automation (**slice S3 built 2026-12-18**, `ui::Live`): `win.list` (visible, titled, not cloaked, not tool
  windows; owned dialogs included; front to back) and `win.act` run on the serving thread with calls that never wait
  on a window (`InternalGetWindowText`, `ShowWindowAsync`, `PostMessage(WM_CLOSE)`); `focus` calls
  `SetForegroundWindow`, and if Windows refuses, sends a zero mouse move first (so the program sent the last input)
  and tries once more. `ui.tree`, `ui.act` and `page.read` run on a UI Automation worker thread (its own MTA,
  `CUIAutomation8`, connection timeout 2 s, transaction timeout 3 s); the serving thread waits at most 6.5 s and then
  answers `timeout` and leaves the worker behind (it ends when its call returns; at most 4 workers alive, beyond that
  `timeout` at once). `ui.tree`: control view, depth first, one `*BuildCache` call per element, stops at 400 nodes,
  the depth asked or 3 s (`truncated`); refs `e1` (the window) … are kept for the last 8 windows until that window's
  next tree; states `focused`, `disabled`, `offscreen`, `password`, `checked`/`unchecked`/`mixed`, `expanded`/
  `collapsed`/`partiallyExpanded`, `selected`, `readOnly`; a password field's value is never read. `ui.act`
  `invoke` falls back to the legacy default action. `page.read`: the first `document` element under the window (the
  foreground one if none is named): its name (else the window's), its value as the URL, `TextPattern` text (512 KB)
  or the `hyperlink` elements' names and values (2000; a URL over 4096 bytes is left out and `truncated` set).
  Verified here only against windows the test makes itself (Win32 button, check box, edit; and a window whose thread
  stops pumping: answered `timeout` in 2.1 s); **not run against Edge or inside the VM**.
- Getting the guest program into the VM (**slice S4 built 2026-12-18**, `bridge_vm::guest_tools`, helper protocol
  **4**): the installer ships `agettalk-vm-guest.exe` next to the GUI; `build.ps1` builds it on its own with a static C
  runtime (into `target\guest-static`; a new Windows has no `VCRUNTIME140.dll`) and
  embeds its SHA-256 in the GUI (`AGETTALK_VM_GUEST_SHA256`, checked in the GUI exe like the helper's). "도우미
  설치" checks both files against their built-in hashes, and the elevated install copies both as `.new` into the
  admin-only helper folder, checks **both** copies against the built-in hashes before either replaces an earlier
  copy, then renames them (the removal deletes the whole folder). The helper only ever hands that copy to the VM
  as bytes (never runs it); it hashes it at start for `Status.guestSha256` (the hash a current guest's `hello`
  reports). To keep the install's command line short, an elevated script gets the folder-delete functions only
  when it calls `Remove-VmFolder` (install: about 15k characters).
  - **New VMs**: the answer media also carries `AGTGUEST.EXE` (an install stops at `Building` if the helper has no
    copy: "install the helper again"); a second specialize command copies it to `C:\Windows\Setup\Scripts\
    agtguest.exe` (each command within Setup's 259-character path); `SetupComplete.cmd` (before the done signal)
    sets `ConsentPromptBehaviorAdmin=0` and `PromptOnSecureDesktop=0` (**owner decision: no UAC prompt for
    administrators in the VM**; `EnableLUA` stays on so Store apps work), copies the program to `C:\Program
    Files\agettalk-guest\` and registers the logon task `AgettalkVmGuest` for the install's account
    (`Register-ScheduledTask`: logon trigger and principal for that account, `Interactive`, `RunLevel Highest`,
    `ExecutionTimeLimit` zero, battery conditions off, `IgnoreNew`), then deletes its copy.
  - **Installed VMs**: `attachGuestTools{}` (stage `Ready`, busy meanwhile) takes an earlier disc out, writes
    `tools.iso` (label `AGT_TOOLS`: `AGTGUEST.EXE` and `INSTALL.CMD`) into the VM folder (`PREPARE_ROOT` knows the
    name) and puts it into an empty DVD drive (the install's drives stay after the eject; else one is added).
    `INSTALL.CMD` elevates itself (`Start-Process -Verb RunAs`: one UAC prompt while the VM still has them), runs
    the same steps as `SetupComplete.cmd` for `%USERDOMAIN%\%USERNAME%` (after ending a running copy) and starts
    the task. Its work is one parenthesised block that ends with `exit /b`, so cmd never reads the file again
    once the disc may be gone. The helper's tick asks `hello` while the disc is in; a valid `hello`
    (`guest_proto::decode_response`) ejects and deletes it. The PC screen shows "게스트 도우미: 연결됨 · 버전 n"
    (with "업데이트 필요" if its hash differs from the helper's) or "연결 안 됨" (a `hello` through the helper at each
    status read while the VM runs) and the button "게스트 도우미 넣기".
  - **Updates**: `guestUpdate{}` (stage `Ready`, one at a time, holds one guest-relay slot, 150 s in all; the
    client waits 200 s): `hello`, and if its hash is not the helper's copy, `stage.write` chunks of 512 KiB (each
    answer must be `wrote` with the size so far) and `stage.apply{sha256}` (must be `done`); `done` either way.
    Guest answers are read only through `decode_response` (size caps, closed types); a guest error becomes
    `failed` with its code only, except `busy` (jobs still run), which becomes `refused{busy}`. The daemon calls
    it when `hello`'s `exeSha256` differs from `Status.guestSha256` (see "Guest program updates" above).
- Screenshots limited in size (1280 wide, 300 KB for agents). The phone's live view and remote control reuse the
  browser's (`browser.*` events with the pseudo agent `desktop-vm`, capability `desktop.view.v1`, switch
  `desktop_live_view`): one frame in flight, rate and size caps, memory only; frames are taken only while a view is
  open, and a frame equal to the room's previous one is not sent again (a newly opened view still gets the current
  one); one device controls the VM at a time; phone text is ASCII only too; a sideways swipe does nothing (the
  synthetic mouse has no horizontal wheel). The phone keeps the VM's row only while its view is open (the VM's state
  is sent to that device only). The guest tools add nothing to the phone or the PC GUI (decided 2026-12-18: not
  needed); the live view shows `desktop_type` as a typing action without its text, as before.

## 8. Isolation rules (replace the allow list; later slice)

- Network: internet yes, the PC's own network no (dedicated NAT switch + host firewall rules, checked at every start).
- No clipboard sharing, drive redirection, host folder sharing or enhanced-session redirection, except one transfer
  folder (input read-only, output writable).
- A checkpoint before each agent session; "revert" button; emergency lock pauses the VM.
- Whatever the owner logs in to inside the VM, the agent can use (the screen says so). The same holds for a saved
  site login the Bridge filled there (§7, D4): once in the VM's browser, its session (and, as an administrator,
  the value itself) is within the agent's reach.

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
6. Korean text and the guest tools (guest helper, step 4): channel S1, program S2, UI Automation S3, install and
   updates S4, daemon and MCP tools S5/S6 (2026-12-18).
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

Guest channel S1 (2026-12-18), verified here: unit tests only (both protocols' round trips, unknown fields and
operations refused, size limits on both sides, the relay against a fake connector: sizes, UTF-8, timeouts, an absent
guest; the GUID byte order; the removal deletes the key the helper registers). **Not run anywhere**: AF_HYPERV from
the service to a real VM (whether `select` on a non-blocking Hyper-V socket behaves as on TCP, whether the Guest
Service Interface being off matters), the registry registration as SYSTEM, the pipe reading a 1-2 MiB request in
pieces, and an old (protocol 2) helper's answer reaching the client after it refused a large request.

Guest program S2 (2026-12-18), verified here (on the PC, not in a VM): the dispatcher over an in-memory connection
with a fake session (no keystrokes, nothing opened): framing, unknown/invalid/too large requests, `hello`, `type` and
the secure desktop, the UI seam; real files in a test folder on D: (read cuts at a character, edit rules, list,
copy/move/delete, transfers, staging and the exe swap); real commands (Korean output from cmd and PowerShell, exit
codes, the command variable removed, a kill ending cmd and its child, the 8-job limit); `proc.list`/`proc.kill` on a
process the test started; the key events built for Korean, Enter, Tab and a surrogate pair. **Not run anywhere**: the
AF_HYPERV listener in a VM (wildcard bind, whether a second bind reports "in use", whether a program inside the VM
can reach the listener over the loopback partition — it would get the program's elevated rights, which the design
accepts since the agents own the VM), real `SendInput` into Korean IME windows, `ShellExecuteExW` from the program,
the restart through the logon task (and whether Task Scheduler lets the restarter outlive the old instance), and
the secure-desktop check on a real UAC prompt.

Guest install S4 (2026-12-18), verified here: unit tests (the answer media and the tools disc hold the files,
`SetupComplete.cmd` and `INSTALL.CMD` text, the specialize commands' length, attach/eject/tick and the update loop
against a fake guest behind the real relay, protocol 4 round trips, the elevated install's checks), every script
and the two PowerShell commands of `INSTALL.CMD` parse, the install's command line is about 15k characters, the
release guest exe is about 1 MB. **Not run anywhere**: the elevated install copying the guest, `SetupComplete.cmd`'s
`Register-ScheduledTask` as SYSTEM for a fresh account (whether the account exists by then), the task starting the
program at the auto sign-in with no time limit, `INSTALL.CMD`'s self-elevation and the copy over a running
program, `Set-VMDvdDrive` on a running VM, the eject after `hello`, a real `guestUpdate`, and `build.ps1` end to end.

Daemon and guest tools S5/S6 (2026-12-18), verified here: unit tests with a fake helper and a fake guest (routing
through `guest{body}`, the lease and `desktop.busy`, the emergency lock and the owner's control before anything is
sent, `desktop_type` through the guest for Korean and its keyboard fallback only when nothing was typed, a call that
may have typed not typed again, a missing guest program, a VM that is off started, an old helper, the nonce framing,
the update trigger and its limits, the background `hello`, `desktop.guest_restarting`, `exec.killAll` on the lock,
transfers both ways in chunks, resuming in the next call, a host file that changes, the size cap, no overwrite),
the tools' closed schemas and checks (names in `vm-exchange`), and on this PC's NTFS the Internet zone mark (made
new, refused on another file's ID, path rules). **Not run anywhere**: any of it against the real helper and a real
guest (timing of 512 KiB chunks through the relay within the 8 s call, whether 4000 typed characters finish in
time, the update through a real `guestUpdate`), the room-folder port with a live lane (`GroupVmExchange`), and how
agents use the new tools.

Saved site logins in the VM (2026-12-21), verified here: unit tests (the `cred.fill` request and answers, its
limits, `Debug` without the value, `fill_origin` against the browser's origin rules; the guest's decision on every
check; the guest's routing: never the plain typing, the secure desktop, control characters refused; the key events
are Unicode keys only; the worker's caller deadline; the daemon with a fake helper, guest and backend: what the
guest gets (the site's own entries only), what the agent and the audit get, the overlay, masking in later guest
text, every refusal code, no keyboard fallback for an old program, an old helper or a VM that is off; the product
backend's rights: the desktop right without the browser right, `mcp_desktop`, `browser_credentials`, the lock).
**Not run anywhere**: the UI Automation checks against a real browser inside the VM (whether Edge/Chrome give the
web page's `document` element its URL as value for every page and for frames, whether `GetFocusedElement` is the
`<input>` and its top-level ancestor is the browser window, Google's two-step pages, a Korean IME in Hangul mode
with Ctrl+A and Unicode keys), and the update of a guest program already installed in a VM to protocol 2.

Open: the license of the owner's key is the owner's matter; RAM on a 16 GB PC (the screen warns); whether the VM may
reach the internet by default (owner, isolation slice).
