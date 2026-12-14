# Using AGETTALK on macOS (Apple Silicon)

> **An unsigned development build, and it has never been built or run on a Mac.** The first build with the commands in this document is the first compilation on macOS. What could be done on the Windows PC was only code review and an `aarch64-apple-darwin` compile check of some crates (`bridge-os`, `bridge-pty`, `bridge-admin`). The rest (the crates that use SQLCipher and ring, and the GUI) need the Apple SDK, so they could not be checked. Therefore, **sending back the checklist in section 12 and the test output** is the core of this stage. Design: `docs/design/unix-bridge.md` (S10, S11, decisions D4·D5). Recovery: "Linux·macOS" in [RECOVERY.md](RECOVERY.md).

## 0. At a glance

- One `AGETTALK.app` contains the admin program (`agettalk-desktop`, the window that opens when the app is launched), the Bridge (`agettalk-bridge`) and the admin command (`agettalk-admin`) (`Contents/MacOS`).
- The keys are in the **login keychain** (service `io.initl.agettalk.bridge`, account `kek-v1`). The Bridge creates them only on its first run (empty data folder), and otherwise only reads them. No password is entered separately.
- "Start Bridge" (「Bridge 시작」) in the admin program starts the Bridge inside the app. Closing the window does not stop the Bridge, which keeps running. To start automatically at login, install the LaunchAgent (section 6).
- There is no menu bar icon yet (decision D4). There is only the window GUI and the LaunchAgent.
- Installing and removing the LaunchAgent **do not delete the data, rollback records, keychain items or logs.** They do not change the firewall either.

| Item | Location |
|---|---|
| App | `/Applications/AGETTALK.app` |
| Data folder | `~/Library/Application Support/AGETTALK` |
| Rollback records | `~/Library/Application Support/AGETTALK Guard/rollback/<path id>/` |
| Key | login keychain, service `io.initl.agettalk.bridge`, account `kek-v1` |
| Admin socket | `$(getconf DARWIN_USER_TEMP_DIR)agettalk/admin-<dev>-<ino>.sock` (`/private/var/folders/…/T/agettalk/`) |
| LaunchAgent | `~/Library/LaunchAgents/io.initl.agettalk.bridge.plist` |
| Logs (when started by LaunchAgent) | `~/Library/Logs/AGETTALK/bridge.out.log`, `bridge.err.log` |
| Ports (when same-network access is on) | service TCP 18443, pairing TCP 18444 |

## 1. Preparation (once)

In the Terminal (Applications → Utilities → Terminal (「응용 프로그램 → 유틸리티 → 터미널」)):

```sh
setopt interactive_comments    # Makes the shell ignore the '# …' notes at the end of lines (see below)
sw_vers                        # macOS version
uname -m                       # must be arm64 (Apple Silicon)
xcode-select --install         # Xcode command line tools (C compiler, codesign, iconutil). If a window appears, click "Install" (「설치」)
xcode-select -p                # a path such as /Library/Developer/CommandLineTools should appear
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh    # Rust. If asked, enter 1 (default installation)
. "$HOME/.cargo/env"
rustup default stable
rustc -V                       # must be 1.95 or later for the GUI to build
```

- **Each time you open a new terminal window, first type `setopt interactive_comments`.** The `# …` at the end of the command lines in this document are notes, but the default macOS shell (zsh) reads everything from `#` onward as arguments to the command if pasted as is, so the command fails or behaves unexpectedly. (If you don't want to type it every time, put that line in `~/.zshrc`.)
- The full Xcode (App Store) is not needed. OpenSSL and Homebrew are not needed either (SQLCipher is compiled with the bundled libtomcrypt).
- Get the source: `git clone https://github.com/Gm-Heo/agettalk.git ~/src/agettalk && cd ~/src/agettalk && git checkout feature/unix-bridge` (or copy the source you received).
- Disk: about 5 GB for the build (`target/`).

## 2. Build (`.app` and `.dmg`)

```sh
cd ~/src/agettalk
installers/macos/build.sh --jobs 4 2>&1 | tee ~/agettalk-mac-build.txt
```

- The first build downloads the crates in Cargo.lock and takes tens of minutes. If you have 8 GB of memory, use `--jobs 2`.
- Output: `dist/macos/AGETTALK.app`, `dist/macos/agettalk-bridge-<버전>-macos-arm64.dmg`, `dist/macos/SHA256SUMS`.
- What the script does: `cargo build --release --locked -p bridge-daemon -p bridge-admin-cli -p agettalk-desktop` → bundle the `.app` (`Info.plist`, icon) → create the `.icns` icon with `sips` and `iconutil` (the source is the 1024 px square `apps/mobile/assets/icon/icon-full.png`, prepared by `installers/windows/make-icon.ps1`. macOS 26 puts it into a rounded shape by itself; earlier versions show it as a square) → **ad-hoc signing** (`codesign --sign -`) → `codesign --verify` → `.dmg` with `hdiutil`.
- **If it fails, send the full output (`~/agettalk-mac-build.txt`).** A compile error may happen only on a Mac, since this is the first build.

## 3. Signing and Gatekeeper

- It is assumed there is no Apple developer account. So only **ad-hoc signing** is done. Apple Silicon does not run programs with no signature at all, but a program with an ad-hoc signature runs. Notarization was not done (it is planned for release stage A8, with a Developer ID).
- **Gatekeeper does not block apps built directly on this Mac** (there is no quarantine mark `com.apple.quarantine` on files you downloaded). This is the recommended method.
- If you use a `.dmg` built on another Mac, it is blocked as "unidentified developer" (「확인되지 않은 개발자」) or "damaged" (「손상됨」). Only when you are certain of the source:
  ```sh
  xattr -dr com.apple.quarantine /Applications/AGETTALK.app
  ```
  (Or System Settings → Privacy & Security (「시스템 설정 → 개인정보 보호 및 보안」) → "Open Anyway" (「그래도 열기」).) Do not do this for builds obtained from unknown sources.
- The ad-hoc signature value (cdhash) changes with every build, so the keychain "Allow" dialog and the firewall prompt may appear again **every time you rebuild** (section 5). Check that the program name shown in the dialog is `agettalk-bridge` and allow it. If the name is different, deny it.

## 4. Installation

```sh
open dist/macos/agettalk-bridge-*-macos-arm64.dmg      # Drag AGETTALK.app into Applications
# Or copy directly:
ditto dist/macos/AGETTALK.app /Applications/AGETTALK.app
```

- To use `agettalk-admin` from the command line (optional): `mkdir -p ~/bin && ln -sf /Applications/AGETTALK.app/Contents/MacOS/agettalk-admin ~/bin/agettalk-admin`, and add `~/bin` to PATH. Below, the full path is shortened to `A=/Applications/AGETTALK.app/Contents/MacOS`.
- **Update:** first shut the Bridge down normally (the admin program's "Stop Bridge" (「Bridge 종료」) or `$A/agettalk-admin shutdown`), replace the app, and then start again. The data, records and keychain items are used as they are. Since it is a new build, the keychain dialog may appear again.

## 5. First run

1. Open `AGETTALK.app`. The window title should be "AGETTALK admin" (「AGETTALK 관리」), and Korean text must not be garbled (font: Apple SD Gothic Neo).
2. Press "Start Bridge". On the first run, the Bridge creates the data folder and **newly creates** a key entry in the login keychain (usually no window appears at this point). Since this first run happens only once, if you are going to do check 11 in section 12, do the first step of check 11 **before pressing** it.
3. After a few seconds the window connects. Check:
   ```sh
   A=/Applications/AGETTALK.app/Contents/MacOS
   "$A/agettalk-admin" status
   security find-generic-password -s io.initl.agettalk.bridge -a kek-v1    # shows only the item attributes (-g is not added, so the key is not printed)
   ls -la ~/Library/Application\ Support/AGETTALK                          # drwx------, files are -rw-------
   ```
4. If you start with a rebuilt Bridge, a dialog "agettalk-bridge wants to use confidential information stored in your keychain" (「agettalk-bridge이(가) 키체인의 기밀 정보를 사용하려고 합니다」) appears. Press **Allow** (「허용」) (or **Always Allow** (「항상 허용」)). If you press **Deny** (「거부」), startup is refused (exit code 1, data unchanged).
5. If startup is refused, the reason appears only in the Bridge's output. Run it directly in a terminal to check (exit normally with Ctrl-C):
   ```sh
   "$A/agettalk-bridge"
   ```
   If the data folder exists but there is no keychain entry, it is refused with `the macOS Keychain holds no key for the Bridge, and this is not a first run` (it does not create a new key). See [RECOVERY.md](RECOVERY.md) "When the key is lost".

- In a shell connected over **SSH**, the keychain password dialog cannot be shown, so it is refused (`KeyLocked`). The Bridge starts while you are logged in to this Mac's screen (from the admin program or the LaunchAgent).
- To stop: on the admin program's "Quit" screen (‘종료’) → "Stop Bridge" (‘Bridge 종료’), or `"$A/agettalk-admin" shutdown`. Do not force-quit it (`kill -9`).

## 6. Start automatically at login (LaunchAgent, optional)

```sh
/Applications/AGETTALK.app/Contents/Resources/launch-agent.sh install
/Applications/AGETTALK.app/Contents/Resources/launch-agent.sh status
```

- It creates `~/Library/LaunchAgents/io.initl.agettalk.bridge.plist` and starts it immediately. After that it starts at every login (`RunAtLoad`). If it stops, it does not restart (`KeepAlive=false`: a refused startup is refused again if retried, and after an abnormal exit the owner checks first).
- It runs only in the logged-in screen session (`Aqua`). That is needed for the login keychain to be open.
- When stopping, launchd sends SIGTERM and after 30 seconds (`ExitTimeOut=30`) sends SIGKILL. If the Bridge does not finish a normal shutdown within 20 seconds after SIGTERM, it ends itself with code 5 (decision D5).
- If the app is placed somewhere else, use `install --app ~/Applications/AGETTALK.app`.
- It can be used together with the admin program's "Start Bridge". Because of the data folder lock, only one Bridge runs, and the one started later ends with code 1.
- Removal:
  ```sh
  "$A/agettalk-admin" shutdown                                            # Shut down normally first, and check the save
  /Applications/AGETTALK.app/Contents/Resources/launch-agent.sh uninstall
  ```
  If the Bridge is running, `uninstall` refuses (adding `--stop` lets launchd end it with SIGTERM). Only the single plist file is removed.

## 7. Phones on the same router, pairing, firewall

- In the admin program's network (「네트워크」) screen, turn on same-network access (enter `같은 네트워크` ("same network")) and restart the Bridge. Command line: `"$A/agettalk-admin" network set --lan on --address 192.168.0.20`. Rules: [NETWORK.md](NETWORK.md).
- If the **macOS firewall** (System Settings → Network → Firewall (「시스템 설정 → 네트워크 → 방화벽」)) is on, the prompt "agettalk-bridge이(가) 들어오는 네트워크 연결을 허용하겠습니까?" (「agettalk-bridge이(가) 들어오는 네트워크 연결을 허용하겠습니까?」) appears at the first start. Allow it (the Bridge itself only accepts sources from private addresses). Because it is ad-hoc signed, it may ask again each time you rebuild. The macOS firewall cannot choose a source range, so never open a port forward on the router.
- Pairing: on the admin program's pairing screen, or `"$A/agettalk-admin" pairing start` → `pairing qr` → `pairing approve`.

## 8. Backup and limits

- After a normal Bridge shutdown, copy the **entire** data folder. To keep the permissions, use `ditto` and put it in a folder that only this account can read: `mkdir -m 700 -p ~/agettalk-backup && ditto ~/Library/Application\ Support/AGETTALK ~/agettalk-backup/AGETTALK-$(date +%Y%m%d)`. Do not keep it in sync folders such as iCloud Drive or Dropbox, in shared folders, or on disks other people also use.
- The data cannot be opened without the key, and the key is in the login keychain. So to restore, the keychain must also be there (Time Machine includes both). Conversely, **anyone who has both can open the data**, so if you turn on Time Machine "backup encryption" and keep a copy on an external disk, use an encrypted (APFS-encrypted) disk. Do not export the keychain item separately and keep it next to a copy of the data.
- Rollback records (`AGETTALK Guard/rollback`) are not rolled back separately. The records are what let you notice that "only the data folder was swapped for an old copy."
- **Limitation (not overstated):** restores where **the data, records and keychain roll back to the same point together, such as a full Time Machine restore or Migration Assistant, are not detected.** In that case, devices revoked after the backup and blocks that were lifted can come back. After such a restore, check the device list and the block status yourself before connecting the network.
- Other programs running under the same account (and programs that received "Always Allow" (「항상 허용」) in the keychain) cannot be blocked (same level as Windows DPAPI).

## 9. Recovery

- Reason for refused startup: run `"$A/agettalk-bridge"` directly in a terminal, or check the LaunchAgent log (`~/Library/Logs/AGETTALK/bridge.err.log`).
- If only the data folder was rolled back to an old copy, startup is refused (this is normal). Check the diagnosis and options with `"$A/agettalk-bridge" recover` in a terminal. [RECOVERY.md](RECOVERY.md) "Recovery command", "Linux·macOS".
- Permission errors (`other accounts have access`, `extended ACL`, `owned by uid`, `ownership ignored`) are **not fixed by the Bridge.** Fix the path shown yourself: owned by this account, `chmod 700` (folders), `chmod 600` (files), and for extended ACLs `chmod -N <path>`. For an external disk, turn off "Ignore ownership on this volume" (「이 볼륨의 소유권 무시」) or use the internal disk.

## 10. Removal

1. Shut the Bridge down normally (section 5), and if you used the LaunchAgent, run `launch-agent.sh uninstall` (section 6).
2. Move `/Applications/AGETTALK.app` to the Trash.
3. The data folder, rollback records, keychain items and logs remain. Delete them manually **only if you really want to discard them** (cannot be undone): `~/Library/Application Support/AGETTALK`, `~/Library/Application Support/AGETTALK Guard`, the `io.initl.agettalk.bridge` item in the Keychain Access (「키체인 접근」) app, and `~/Library/Logs/AGETTALK`. Deleting only the key item leaves the data unopenable.

## 11. Troubleshooting

| Symptom | Cause and action |
|---|---|
| Build: `xcrun: error: invalid active developer path` | Section 1, `xcode-select --install` |
| Build: `package agettalk-desktop cannot be built because it requires rustc 1.95 or newer` | `rustup update stable` |
| App says "is damaged and cannot be opened" (「손상되었기 때문에 열 수 없습니다」) | A file received from another Mac: Gatekeeper in section 3. Building directly is recommended |
| Korean shows as □, or only English notices appear | The font cannot be read. Send the output of step 3 in section 12 (`fonts`) |
| "Start Bridge" (「Bridge 시작」) then "exit code 1" | Another Bridge is already writing to this folder (in that case the window connects to it), or startup was refused. Run it in a terminal as in step 5 of section 5 to see the reason |
| Mistakenly denied in the keychain dialog | Press "Start Bridge" again. If it keeps being denied, in Keychain Access → `io.initl.agettalk.bridge` → Access Control, remove `agettalk-bridge`, then start again and allow it |
| `KeyLocked` over SSH (the keychain does not give the key) | Normal. Start it from the screen session |
| `agettalk-admin status` cannot reach the Bridge | The Bridge is off, or a different `--data-dir` is used. If it has been left on for a few days, check item 15 in section 12 (temporary folder cleanup) and send the result |

## 12. Checklist (owner, on this Mac)

**Collect and send the output (or screenshots) of each step.** The test commands were written to leave their results in `~/agettalk-mac-results/`. The tests do not write to the real data folder or keychain items; they only write to test folders (if a keychain dialog appears, press "Deny" (「거부」) and write that down). **Only the first step of item 11 must be done before the first run in section 5** (read it first).

### Test preparation (once)

```sh
setopt interactive_comments    # section 1: ignore the '# …' notes at line ends
cd ~/src/agettalk
mkdir -m 700 -p ~/agettalk-tests ~/agettalk-admin-tests ~/agettalk-mac-results
export AGETTALK_TEST_ROOT="$HOME/agettalk-tests" AGETTALK_ADMIN_TEST_ROOT="$HOME/agettalk-admin-tests"
R=~/agettalk-mac-results
A=/Applications/AGETTALK.app/Contents/MacOS
```

- Both folders must be directly under home, with no link in the path, and `drwx------` (the tests refuse any other folder). Place them on a default (case-insensitive) APFS volume.
- When you open a new terminal, type the `setopt` line, the `export` line, and `R=` and `A=` again.

### List

- [ ] 1. **Environment**: `{ sw_vers; uname -m; xcode-select -p; rustc -V; cargo -V; } > $R/01-env.txt 2>&1`
- [ ] 2. **Build** (section 2): `~/agettalk-mac-build.txt`. Then check the signing and bundle:
  ```sh
  { codesign -dv --verbose=2 dist/macos/AGETTALK.app; codesign --verify --deep --strict --verbose=2 dist/macos/AGETTALK.app; \
    spctl --assess --type execute -vv dist/macos/AGETTALK.app; plutil -p dist/macos/AGETTALK.app/Contents/Info.plist; \
    ls -la dist/macos dist/macos/AGETTALK.app/Contents/MacOS dist/macos/AGETTALK.app/Contents/Resources; \
    file dist/macos/AGETTALK.app/Contents/MacOS/*; } > $R/02-bundle.txt 2>&1
  ```
  (If `spctl` says "rejected", that is normal for an ad-hoc signature. Send that line as well.)
- [ ] 3. **Full tests** (the first run of the tests on a Mac; tens of minutes):
  ```sh
  cargo test --locked --no-fail-fast -p bridge-os -p bridge-pty -p bridge-security -p bridge-admin -p admin-view \
    -p bridge-admin-cli -p bridge-storage -p bridge-daemon 2>&1 | tee $R/03-tests.txt
  cargo test --locked --no-fail-fast -p agettalk-desktop 2>&1 | tee $R/03-desktop-tests.txt
  cargo clippy --locked --workspace --all-targets -- -D warnings 2>&1 | tee $R/03-clippy.txt
  ```
  `--no-fail-fast`: even if one test group fails, the rest run to the end (the list of failures appears all at once). The `agettalk-desktop` tests include a Korean font check (`the_system_korean_font_covers_every_probe_character`) and a real-process test of the Bridge starter (`the_real_spawner_on_unix_reads_codes_and_signals_and_starts_a_group`: exit codes, signals = 128 + number, and its own process group). If there are failures, also include the output from running only that test again: `cargo test --locked -p <package> <test name> -- --nocapture`.
- [ ] 4. **zsh / bash terminal (PTY)** (S11): `cargo test --locked --no-fail-fast -p bridge-pty -- --nocapture 2>&1 | tee $R/04-pty.txt`. The 7 `unix_shells` tests must pass under both bash and zsh (`/bin/zsh`) (Korean input and output, exit codes, size change, `kill`, termination of a program that ignores `SIGHUP`, and finishing even when leftover background jobs remain). On macOS, `poll` does not work with terminals, so `select` is used there (`bridge_os::child`).
- [ ] 5. **Real paths** (S5 review): `cargo test --locked -p bridge-storage --lib real_paths_on_this_mac -- --nocapture 2>&1 | tee $R/05-real-paths.txt`. The `real path` in the output must be consistent as one of `/Users/...` (or `/System/Volumes/Data/Users/...`), and the `path id` must be the same for all spellings.
- [ ] 6. **uid after the peer closes** (`getpeereid`):
  ```sh
  cargo test --locked -p bridge-os the_peer_uid_survives_the_peer_closing -- --nocapture 2>&1 | tee $R/06-peer-uid.txt
  cargo test --locked -p bridge-admin --lib a_frame_written_and_closed_before_accept_is_still_read -- --nocapture 2>&1 | tee -a $R/06-peer-uid.txt
  ```
- [ ] 7. **Extended ACL refused**: test `cargo test --locked -p bridge-admin --lib a_folder_with_an_extended_acl_is_refused 2>&1 | tee $R/07-acl.txt`. And with the real data folder (with the Bridge turned off):
  ```sh
  chmod +a "everyone allow read" ~/Library/Application\ Support/AGETTALK
  "$A/agettalk-bridge" >> $R/07-acl.txt 2>&1; echo "exit $?" >> $R/07-acl.txt          # must be refused (code 1)
  cat $R/07-acl.txt                                                                    # check on screen
  chmod -a "everyone allow read" ~/Library/Application\ Support/AGETTALK               # revert
  ls -lde ~/Library/Application\ Support/AGETTALK >> $R/07-acl.txt                     # there must be no ACL line
  ```
- [ ] 8. **Full queue** (S8 ③, diagnosis only): `cargo test --locked -p bridge-admin --lib a_full_queue_on_this_mac -- --ignored --nocapture 2>&1 | tee $R/08-full-queue.txt`. Depending on the result, adjust the queue length or the handling of remaining sockets.
- [ ] 9. **`unclear` records and the network / permission flow**: `cargo test --locked -p bridge-admin --lib unclear 2>&1 | tee $R/09-unclear.txt`. And the actual output of `"$A/agettalk-admin" network`, `network set --lan on --address <이 Mac의 사설 주소>` (enter `같은 네트워크`), and `device permission <기기 ID> room.create on` (`yes`) / `off`.
- [ ] 10. **GUI and Korean**: open the app and take a photo of the first screen. Check that the Korean text, the symbols ■▲①②③, and the icon (Dock) display correctly. If the text shows "Windows", "%LOCALAPPDATA%", "Start menu" (「시작 메뉴」), or ".exe", take a photo of that screen.
- [ ] 11. **Keychain first run and window**: the first run that creates the key entry happens **only once**, when the data folder is first created. So the first step is done during the first run in section 5 (before steps 7 and the others).
  - **First step** (before pressing "Start Bridge" in step 2 of section 5; if it is a new terminal, type `setopt interactive_comments` first):
    ```sh
    mkdir -m 700 -p ~/agettalk-mac-results
    { ls -lad ~/Library/Application\ Support/AGETTALK; security find-generic-password -s io.initl.agettalk.bridge -a kek-v1; } > ~/agettalk-mac-results/11-keychain.txt 2>&1    # both must show "none" (「없음」) for a first run
    ```
    Then press "Start Bridge", and append the output of the command in step 3 of section 5 with `>> ~/agettalk-mac-results/11-keychain.txt 2>&1` (to check whether a new key entry was created).
  - **If a data folder or key entry already exists, skip the first step and write "skipped" (「건너뜀」).** For this check, **do not delete or move any of** the data folder, the rollback records (`AGETTALK Guard`) or the keychain items. If the key item is deleted, the data cannot be opened again; if only the data folder is deleted or changed, it no longer matches the rollback records and startup is refused (recovery in section 9 becomes necessary).
  - **Next step** (data kept as is): rebuild and install as in section 2, then start → check whether the "Allow" (「허용」) dialog appears and the name shown in it. Once, **deny** it and check that startup is refused (exit code, photo of the dialog text), then start again and allow it.
- [ ] 12. **The Bridge remains after the GUI is closed**: close the window (⌘Q) and run `"$A/agettalk-admin" status > $R/12-status.txt 2>&1`.
- [ ] 13. **Refused over SSH**: briefly turn on Remote Login (「원격 로그인」) in System Settings → General → Sharing (「시스템 설정 → 일반 → 공유」), and with the Bridge turned off, run `ssh localhost '/Applications/AGETTALK.app/Contents/MacOS/agettalk-bridge; echo exit $?' > $R/13-ssh.txt 2>&1`. It must be refused with `KeyLocked` (the keychain does not give the key). When finished, turn Remote Login off.
- [ ] 14. **LaunchAgent** (section 6): `install`, `status`, after logout and login `status` and `"$A/agettalk-admin" status`, the log permissions `ls -la ~/Library/Logs/AGETTALK` (`-rw-------`), after `launchctl kill TERM gui/$(id -u)/io.initl.agettalk.bridge` the `last exit code` in `status` (must be 0), `uninstall` (check that it is refused while running), and after removal that the data folder and keychain items are unchanged. All into `$R/14-launchagent.txt`.
- [ ] 15. **Temporary folder cleanup (a few days later)**: the admin socket is in the user temporary folder, which macOS cleans of old files. After leaving the Bridge on for **4 days or more** (without a reboot):
  ```sh
  { date; ls -la "$(getconf DARWIN_USER_TEMP_DIR)agettalk/"; "$A/agettalk-admin" status; echo "exit $?"; } > $R/15-tempdir.txt 2>&1
  ```
  If the socket disappears and `status` cannot reach the Bridge, be sure to report it (then the socket location or the way it is recreated must be changed).
- [ ] 16. **Refuse a volume that ignores ownership**:
  ```sh
  hdiutil create -size 50m -fs APFS -volname AGTOWN ~/agt-own.dmg
  hdiutil attach -owners off ~/agt-own.dmg                     # /Volumes/AGTOWN
  mount | grep AGTOWN > $R/16-owners.txt                       # noowners must appear in the parentheses
  "$A/agettalk-bridge" --data-dir /Volumes/AGTOWN/agettalk-data >> $R/16-owners.txt 2>&1; echo "exit $?" >> $R/16-owners.txt
  hdiutil detach /Volumes/AGTOWN && rm ~/agt-own.dmg
  ```
  It must be refused (code 1) with `ownership ignored`, and must not create the folder.
- [ ] 17. **`sun_path` length (104 bytes)**: while the Bridge is running
  ```sh
  for f in "$(getconf DARWIN_USER_TEMP_DIR)"agettalk/*; do p="$(cd "$(dirname "$f")" && pwd -P)/$(basename "$f")"; echo "${#p} $p"; done > $R/17-sun-path.txt
  ```
  The number must be 103 or less (the test `every_spelling_of_a_data_folder_has_one_name` is also included in step 3).
- [ ] 18. **Pairing, emergency block, exit codes**: turn on same-network access (section 7), pair a phone, connect from the phone, emergency block and unblock in the admin program, and check that the block remains after "Stop Bridge" (「Bridge 종료」) and a restart. For a Bridge started with "Start Bridge" (「Bridge 시작」) that is ended with `kill -TERM <pid>`, take a photo of the exit-code message shown in the window.
- [ ] 19. **Firewall prompt**: with the firewall on, turn on same-network access and restart → does the prompt appear (photo)? Does it appear again after a rebuild?
- [ ] 20. **No effect from an extended ACL on home**: `ls -lde ~ ~/Library/Application\ Support >> $R/20-home-acl.txt` (the default "everyone deny delete" on home is on a parent folder, so it is not checked; also write down whether startup is normal).

When done, compress `~/agettalk-mac-results/` and `~/agettalk-mac-build.txt` and send them. Make the archive readable only by this account (the output contains paths and the account name): `(umask 077 && tar -czf ~/agettalk-mac-results.tar.gz -C ~ agettalk-mac-results agettalk-mac-build.txt)`. Delete it after sending. The test folders may be deleted after that: `rm -rf ~/agettalk-tests ~/agettalk-admin-tests` (if anything remains, it is only randomly named test folders).

### 2026-12-09 macOS test results (HEAD 038be68) and fixes

Running the full Rust tests on macOS 27 (Apple Silicon, APFS) (Bridge side 1,872, agettalk-desktop 91, Flutter 930, iOS RunnerTests 22 passed) produced three issues, which were fixed. **There are no results yet from re-running on a Mac** (see "Re-check on Mac" below). What was checked on this PC is only Windows and Linux (Docker).

- [ ] Step 3 test (1) **Deleted record folder**: APFS returns `nlink` of 2 for a deleted folder (so the `nlink == 0` check did not match), and `a_deleted_folder_is_gone_for_good` failed with `Ok(Absent)`. I added `bridge_os::dir::Dir::is_unlinked()`. On macOS it `lstat`s the path obtained with `F_GETPATH` and checks whether (dev, ino) matches the open folder; if the path is missing or different, the folder is treated as deleted. If the path cannot be obtained, it creates a temporary name in the folder with `O_CREAT|O_EXCL`, and if that gives `ENOENT`, the folder is treated as deleted. Linux still uses `nlink == 0` as is. `SlotDir::gone()` uses this function.
- [ ] Step 3 test (2) **Secret-input test hangs**: the macOS pty makes `TCSAFLUSH` wait until the output has been read from the master side (the remaining output is the `\n` from `ECHONL`). I removed `TCSAFLUSH` from the code: the initial setup is now `tcsetattr(TCSANOW)` followed by `tcflush(TCIFLUSH)`, and `Restore::drop` is `tcflush(TCIFLUSH)` followed by `tcsetattr(TCSANOW)`. It no longer hangs in actual use where nothing reads the output. The test's `read_until` now has a 10-second time limit using `poll`, so it fails instead of hanging.
- [ ] Step 3 test (3) **Fails only with concurrent runs**: each test's folder already has a random name, so they are separated. I presume that when one test starts a child process, the child holds a copy of an open file descriptor until `exec`, so the `flock` that was just taken is briefly not released (this was not confirmed on macOS). The test helpers (`store::tests::open`, `acl_unix::tests::locked` and the unlock check) retry `InUse` for up to 10 seconds. The product code was not changed.
- **Checked on this PC**: Windows `cargo test -p bridge-storage -p bridge-os` passes (bridge-storage 383 tests). Linux (Docker): all of `bridge-os` (including 5 tty tests) and `bridge-storage --lib` (315 tests) pass.
- **Re-check on Mac** (owner): run `cargo test --locked --no-fail-fast -p bridge-os -p bridge-storage` with `AGETTALK_TEST_ROOT=$HOME/agettalk-tests`, and check that the four tests above (`a_deleted_folder_is_gone_for_good`, the three tty tests and `tty_restore`) pass and that `bridge-storage --lib` passes even with concurrent runs. The macOS-only branches (`F_GETPATH` and the temporary-file alternative) could not be compiled on this PC.

### 2026-12-09 macOS re-check (HEAD 65c017d) and fixes

Result of the Mac re-check: the 5 terminal-input tests pass (hang resolved), the 3 that failed under concurrent runs pass, all 1,971 tests pass, and the agettalk-desktop tests pass. Three remaining issues were fixed.

- [ ] **`SlotDir::gone()` still checks `nlink == 0`**: the earlier fix (2d572f8) wrongly changed `record/files.rs`, which broke the one-line comment, and `gone()` remained unchanged (the Linux and Windows tests do not go through the macOS branch of this function, so it was missed). I restored the one-line comment and made `gone()` use `Dir::is_unlinked()`. On Mac, the 7 `record::` tests pass (confirmed by the owner). The same 7 pass on Linux (Docker).
- [ ] **macOS clippy `dead_code` (Windows-only code)**: `apps/desktop/src/autostart.rs` (the registry Run key) is used only on Windows, so `mod autostart` and the `ConfigUi::autostart` field were wrapped in `#[cfg(windows)]` (the callers were already `cfg(windows)`). `bridge-storage::db::prepare_next` is used only by the Windows-only test (`record/tests.rs`), so it was wrapped in `#[cfg(all(test, windows))]`. Result: on this PC, Windows `clippy --workspace --all-targets -D warnings` passes, and the same command on Linux (Docker) also passes (**excluding `agettalk-desktop`**: this Linux image lacks the wayland development libraries, so it does not build). The dead_code for `agettalk-desktop` on Linux could not be checked on this PC. Re-run `cargo clippy --locked --workspace --all-targets -- -D warnings` on the Mac to confirm.
- [ ] **`a_websocket_that_lost_events_is_told_the_gap`, which fails only under heavy load**: when a per-device send task is still moving queued events into the channel, the test called `flush_ai_gaps()` only once after emptying the channel. At that point the channel was full again, so `sync.gap` could not get through, and the test waited 10 seconds without calling it again. The test now empties the channel and calls `flush_ai_gaps()` repeatedly until the gap arrives, within a 10-second time limit. No fixed wait is used. The product code was not changed (in the product, the next event and the ticker send it again). On this PC it was confirmed to pass once; the heavy-load condition was not reproduced.
