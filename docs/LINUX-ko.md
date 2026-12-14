# Using the AGETTALK Bridge on Linux (PC without a screen)

> **This is an unsigned development build.** It is neither a signature nor an official release. This document is the order for installing and operating it on an x86_64 Linux PC without a screen, by connecting over SSH. Design: `docs/design/unix-bridge.md` (S7–S9, decisions D1·D5). Recovery: "Linux·macOS" in [RECOVERY.md](RECOVERY.md).

## 0. At a glance

- The Bridge runs as a **user service** (systemd `--user`) and is not run as root.
- **Each time it boots or restarts, it starts with the keys locked.** In that state it opens nothing (no storage, admin channel or network) and waits. To let the phone connect, log in over SSH and enter the key-file password with `agettalk-admin unlock-keys` (decision D1). Automatic start without a password is not provided.
- Install, update and uninstall **never delete or change the data, key files or rollback records.** They do not change the firewall either.

| What | Location (default) |
|---|---|
| Data folder | `~/.local/share/agettalk` (`$XDG_DATA_HOME/agettalk`) |
| Key file | `~/.local/state/agettalk/bridge-key` (`$XDG_STATE_HOME/agettalk`) |
| Rollback record | `~/.local/state/agettalk/rollback/<path id>/` |
| Socket (admin / unlock) | `$XDG_RUNTIME_DIR/agettalk/` (usually `/run/user/<uid>/agettalk/`) |
| Program (.deb) | `/usr/lib/agettalk/`, commands `/usr/bin/agettalk-bridge`, `/usr/bin/agettalk-admin` |
| Program (tar.gz) | `~/.local/lib/agettalk/`, commands in `~/.local/bin/` |
| Service file | .deb: `/usr/lib/systemd/user/agettalk-bridge.service`, tar.gz: `~/.config/systemd/user/agettalk-bridge.service` |
| Ports (when same-network access is on) | service TCP 18443, pairing TCP 18444 |

- **It is recommended not to change `XDG_DATA_HOME` and `XDG_STATE_HOME` from their defaults.** A value only `export`ed in a shell is not visible to the systemd user manager (which runs the Bridge as a service). In that case the service uses the default locations, while `agettalk-admin` and `init-key` in the shell look at other locations, and you get "no waiting Bridge" or a connection failure. If you really must change them, write them in `~/.config/environment.d/agettalk.conf` as `XDG_DATA_HOME=...` (applied from the next time the user manager starts, and after a reboot if linger is on), also tell the currently running manager with `systemctl --user import-environment XDG_DATA_HOME XDG_STATE_HOME`, and check with `systemctl --user show-environment` before starting the service. The same values must also be set in the login shell.

## 1. Preparation

- On an x86_64 Linux system with systemd (user services and `loginctl`) and glibc **2.34 or later** (built on 2026-12-04: Debian 12, Ubuntu 22.04 or later, RHEL 9, etc.), you can use the package built in this PC's (Windows) container as is. Check with `ldd --version`. The exact required version is the `Needs:` line in `BUILD-INFO.txt` inside the package. For older Linux (for example Debian 11 with 2.31, or Ubuntu 20.04 with 2.31), **build directly on that PC as in section 3**.
- One regular account to run the Bridge (for example `agt`). Do not run it as root or with sudo (startup is refused).
- Work by **logging in over SSH** as that account. In a shell switched with `su` or `sudo -u`, `XDG_RUNTIME_DIR` is missing, so `systemctl --user` and `unlock-keys` do not work.
- The data folder and key file must be on **local disk** (NFS, SMB and FUSE are rejected).

## 2. Installation (when a package is available)

Copy the files in `dist/linux/` to the Linux PC (`scp`). First verify the checksums.

```sh
sha256sum -c SHA256SUMS --ignore-missing
```

**.deb (Debian / Ubuntu, recommended).** Installs only the program on the system, and does not enable the service for any account.

```sh
sudo apt install ./agettalk-bridge_0.1.0_amd64.deb      # or sudo dpkg -i ...
```

**tar.gz (without root, for this account only).**

```sh
tar -xzf agettalk-bridge-0.1.0-linux-x64.tar.gz
cd agettalk-bridge-0.1.0-linux-x64
./install.sh                    # no sudo needed. Installs only under ~/.local
```

If it says `~/.local/bin` is not in PATH, log in again. If both are installed, the service file in `~/.config/systemd/user/` (tar.gz) takes precedence over the one in `/usr/lib/systemd/user/` (.deb). Use only one.

## 3. Build directly (on the Linux PC)

```sh
sudo apt install build-essential curl git          # C compiler and headers. OpenSSL is not needed
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh   # Rust (once)
. ~/.cargo/env
git clone <repository> agettalk && cd agettalk         # or copy the source
scripts/package-linux.sh --jobs 1                   # if memory is low, use 1. Output: dist/linux/
```

- The build is for this PC's CPU. **If it is run on an aarch64 (arm64) Linux**, `linux-arm64.tar.gz` and `_arm64.deb` are created as is. Cross-building for aarch64 from x86_64 is not supported by the script (it requires the Rust target `aarch64-unknown-linux-gnu` and an aarch64 C cross compiler and linker setup, which has not been tested).
- On distributions without `dpkg-deb`, use `--no-deb` to create only the tar.gz.
- The first build downloads the crates in Cargo.lock. It needs about 2 GB of memory per job, and the time is tens of minutes depending on the PC.
- When it finishes, install as in section 2.

## 4. Create the key file (once, the first time)

```sh
agettalk-bridge init-key
```

- It asks for the password twice (not shown on screen). **12 characters or more.** If you forget it, you lose the data and all pairings (there is no way to recover it). Use a long, unique sentence to withstand offline guessing.
- If a key file already exists, it is refused (not overwritten). Check: `ls -l ~/.local/state/agettalk/bridge-key` → `-rw-------`.
- To change the password: `agettalk-bridge change-passphrase`. **You may change it while the Bridge is waiting** (it rereads the key file on every attempt, so the new password unlocks it). However, copies (backups) of the old key file will keep unlocking with the old password.

## 5. Start the service and unlock

```sh
systemctl --user daemon-reload
systemctl --user enable --now agettalk-bridge
agettalk-admin status            # "waiting for key file password" (「키 파일 비밀번호 대기 중」), exit code 4
agettalk-admin unlock-keys       # enter the password → "The key file has been unlocked." (「키 파일의 잠금을 풀었습니다」)
agettalk-admin status            # the status is now shown
```

- `unlock-keys` exit codes: 0 unlocked · 1 wrong password or no waiting Bridge (nothing changed) · 2 not a terminal · 4 sent but no reply received (check with `status`) · 5 socket or folder cannot be trusted or cannot be used (the reason is shown too; nothing is sent).
- If the password is wrong, the Bridge keeps waiting, and as wrong attempts increase it delays its answer (up to 30 seconds).
- Pressing Ctrl-C at the prompt restores screen echo and exits with 1 (nothing is sent).
- Logs: `journalctl --user -u agettalk-bridge -e`. If nothing appears (a system where the journal is not split per user), use `sudo journalctl _SYSTEMD_USER_UNIT=agettalk-bridge.service -e`.

**Start at boot without logging in (once):**

```sh
sudo loginctl enable-linger "$USER"
loginctl show-user "$USER" -p Linger     # Linger=yes
```

After a reboot, the Bridge comes up in the unlock-waiting state. Each time, log in over SSH and run `agettalk-admin unlock-keys`.

**Stopping and exit codes:**

```sh
systemctl --user stop agettalk-bridge
systemctl --user status agettalk-bridge     # Main PID: ... (code=exited, status=0/SUCCESS)
```

- On receiving SIGTERM it tries a normal shutdown, and if it does not finish within 20 seconds, it ends itself with code 5. systemd waits 30 seconds (`TimeoutStopSec=30`).
- **Only 0 is success.** With 3, 5, 6, 7 or 101, the service shows as `failed`. For what may not have been saved, see [RECOVERY.md](RECOVERY.md) (cut the network first). **If it is stopped while waiting for unlock, the exit code is 1** (nothing was opened), so it also shows as `failed`. This is normal; clear it with `systemctl --user reset-failed agettalk-bridge`.
- The service **does not restart on its own** (`Restart=no`): a refused startup is refused again if retried, and after an abnormal exit the owner must check before starting it.

## 6. Phones on the same router and pairing

The default Bridge only accepts connections within this PC (127.0.0.1), so on a PC without a screen, **you must first turn on same-network access** for the phone to reach it. Internet access is turned on separately (`agettalk-admin network set --internet on --external-host <public IP or DDNS name>`, confirmation phrase `인터넷 접속` ("Internet access"), owner decision of 2026-12-08, off by default). Port forwarding on the router and allowing the Linux firewall are done by the owner directly (on Linux the firewall is not changed automatically). For detailed rules, see [NETWORK.md](NETWORK.md).

```sh
agettalk-admin network                                  # Shows this PC's private address candidates
agettalk-admin network set --lan on --address 192.168.0.20    # Enter the 'same network' manually
systemctl --user stop agettalk-bridge                   # Stop first, since the change applies from the next start
systemctl --user status agettalk-bridge                 # Check that the stopped run ended with status=0/SUCCESS
systemctl --user start agettalk-bridge                  # Start only if the code was 0
agettalk-admin unlock-keys                              # It locks again every time it starts
agettalk-admin network                                  # Check that the address it is receiving on now is that address
```

- `restart` is not used: it starts a new run before the stopped run's exit code is checked. If the code is not 0 (3, 5, 6, 7, 101), do not start; see [RECOVERY.md](RECOVERY.md) (cut the network first). If it was stopped while waiting for unlock, the code is 1, which is normal (section 5).

- Fix this PC's address on the router (DHCP reservation). If the address changes, the Bridge only listens on 127.0.0.1 and reports it in the log and in `network`.
- Do not turn it on in public or company networks. To turn it off: `agettalk-admin network set --lan off`, then stop, check and start as above. To block immediately, use `agettalk-admin lock` (emergency block).

**Pairing (command line):**

```sh
agettalk-admin pairing start      # Opens the pairing port for 120 seconds
agettalk-admin pairing qr         # QR code in the terminal. Scan it with the phone app
agettalk-admin pairing show       # Check the request from the phone
agettalk-admin pairing approve    # Compare with the 6-digit code shown on the phone, enter it, and answer yes
agettalk-admin devices            # Registered devices
```

- The QR code is shown in a UTF-8 terminal. If the window is small, reduce the font or enlarge the window. If you are sharing your screen, make sure the QR code is not visible to others.
- Permission to create rooms: `agettalk-admin device permission <device ID> room.create on` (enter yes).

**Firewall (not changed automatically).** The Bridge and the installer files do not touch the firewall. If ufw, firewalld or nftables is on, directly allow TCP 18443 and 18444 (or the ports you changed them to) **only from the router's address range**. Example (ufw; use the real range):

```sh
sudo ufw allow from 192.168.0.0/24 to any port 18443,18444 proto tcp
```

Do not allow from anywhere (`allow 18443`) or create a router port forward. The Bridge itself only accepts sources from private addresses, but the firewall is the second wall in front of it.

## 7. Updates

1. Copy the new package and verify the checksum.
2. Install: `sudo apt install ./agettalk-bridge_<new version>_amd64.deb`, or extract the new tar.gz and run `./install.sh`. A running Bridge keeps running the old program as is.
3. The service file may have changed, so have it reread: `systemctl --user daemon-reload`.
4. Stop it and check the exit code of the previous run (do not use `restart`: it starts a new run before you check):
   ```sh
   systemctl --user stop agettalk-bridge
   systemctl --user status agettalk-bridge     # Main PID: ... (code=exited, status=0/SUCCESS)
   ```
   Normal is `status=0/SUCCESS` for a Bridge that was running with unlocked keys, and `status=1` for a Bridge that was waiting for unlock (section 5, `systemctl --user reset-failed agettalk-bridge`). For any other code (3, 5, 6, 7, 101), do not start; see [RECOVERY.md](RECOVERY.md) (cut the network first).
5. `systemctl --user start agettalk-bridge`.
6. `agettalk-admin unlock-keys` → `agettalk-admin status`.

Data, key files and records are kept as they are. Opening data saved by a newer Bridge with an older Bridge is refused (rolling back is not supported).

## 8. Backup

1. `systemctl --user stop agettalk-bridge` (check that the code is 0).
2. Copy the **entire** data folder and the key file. Since the backup file contains the key file, make it readable only by this account (`umask 077`, 0600):
   ```sh
   (umask 077 && tar -C ~ -czf agettalk-backup-$(date +%Y%m%d).tar.gz .local/share/agettalk .local/state/agettalk/bridge-key)
   ls -l agettalk-backup-*.tar.gz      # check that it is -rw-------
   ```
   When moving the backup (`scp`, USB), keep it where no other account on the receiving side can read it.
   Do not back up or restore the rollback records (`~/.local/state/agettalk/rollback`). The records are what let you notice that "only the data folder was swapped for an old copy."
3. Keep the backup file outside this PC. The key file is locked with a password, but it can still be targeted by offline guessing, so store the backup securely too. **Do not write the password down in the same place as the backup.**
4. Start again and run `unlock-keys`.

**Limitation (not overstated):** restores where a whole home-folder backup or snapshot (btrfs, zfs, VM) rolls the **data and the records back to the same point together are not detected.** In that case, devices revoked after the backup and lifted blocks can come back. If you did such a restore, check `agettalk-admin devices` and the block status yourself before connecting the network.

## 9. Recovery

- If startup is refused, check the reason in the log (`journalctl --user -u agettalk-bridge`).
- If you rolled back only the data folder to an old copy, startup is refused (this is normal). Stop the service, and in an SSH terminal run `agettalk-bridge recover` to see the diagnosis and options (it asks for the key-file password first). Details: [RECOVERY.md](RECOVERY.md) "Recovery command", "Linux·macOS".
- If you receive Ctrl-C or SIGTERM at `recover`'s password prompt, it exits immediately with code 1 and restores terminal echo (nothing is opened).
- If you lost the password or the key file: RECOVERY.md "When the key is lost" (new identity, re-pair all phones).
- Permission errors (`unsafe`, `other accounts have access`, `owned by uid`) are **not fixed by the Bridge.** Look at the path shown and fix it yourself: owned by this account, `chmod 700` (folders), `chmod 600` (files). If the folder was one that other accounts could change, do not use it.

## 10. Removal

- First run `systemctl --user disable --now agettalk-bridge` (check that the code is 0).
- .deb: `sudo apt remove agettalk-bridge` (or `purge`). tar.gz: in the unpacked folder, `./install.sh --uninstall` (refused if the Bridge is running). Neither removes data, key files, records, or other accounts' files.
- `sudo loginctl disable-linger "$USER"` (if no longer needed).

**Complete deletion (cannot be undone).** Only when you really want to discard the data and pairings: stop the Bridge, then delete manually `~/.local/share/agettalk` and `~/.local/state/agettalk` (key file and records). Deleting only the key file leaves the data unopenable. Deleting only the data while keeping the records makes the next start refused (RECOVERY.md "Start over from scratch").

## 11. Troubleshooting

| Symptom | Cause and action |
|---|---|
| `there is no key file ... Run agettalk-bridge init-key first` | Section 4, `init-key`. The Bridge does not create the key by itself |
| `unlock-keys`: "No waiting Bridge" (「기다리는 Bridge가 없습니다」) (1) | Already unlocked, or the service stopped: `systemctl --user status agettalk-bridge`. Also check whether it was run with a different `--data-dir` |
| `unlock-keys`: "Cannot be trusted or used ... XDG_RUNTIME_DIR is not set" (「믿을 수 없거나 쓸 수 없습니다 ...」) (5) | A `su` / `sudo -u` shell. Log in over SSH as that account |
| `systemctl --user`: `Failed to connect to bus` | Same as above. Run it in a shell logged in over SSH |
| `another Bridge of this account already waits` | Started twice, once in the service and once in a terminal. Use only one |
| Service `failed (code=exited, status=1)` | Startup refused (reason in the log), or stopped while waiting (normal, `reset-failed`) |
| No Bridge after boot | `loginctl show-user $USER -p Linger`, `systemctl --user is-enabled agettalk-bridge` |
| Phone cannot connect | Check that same-network access is on and that you **restarted and unlocked** (the "currently receiving at" (「지금 받는 곳」) address in `agettalk-admin network`), that the address has not changed, the firewall (section 6), and that the phone is on the same router |
| `agettalk-admin`: `glibc ... not found` | This Linux's glibc is old. Build directly as in section 3 |
| No characters visible in the terminal after entering the password | Only happens after a forced kill (`kill -9`): `stty sane` or `reset` |

## 12. Checklist (by the owner, on a real device)

Record the results. These cannot be checked in this PC's (Windows) Docker (systemd is not PID 1, and there is no reboot, real network or phone).

- [ ] 1. `ldd --version` is at least the glibc in `BUILD-INFO.txt`. Checksum matches. Installation (.deb or tar.gz) succeeds
- [ ] 2. `agettalk-bridge init-key`: an 11-character password is rejected, 12 or more characters succeed, `bridge-key` is `-rw-------`, the folder is `drwx------`
- [ ] 3. After `systemctl --user enable --now agettalk-bridge`, `agettalk-admin status` shows "waiting for password" (「비밀번호 대기 중」) (code 4). `ss -ltn` does **not** show 18443 or 18444 (nothing is opened)
- [ ] 4. `unlock-keys` with a wrong password → code 1, and the Bridge keeps waiting. Correct password → code 0, `status` normal
- [ ] 5. After `change-passphrase` while waiting: old password → 1, new password → 0
- [ ] 6. Ctrl-C at the prompt → code 1, and characters typed afterward are visible on screen (echo restored)
- [ ] 7. Turn on same-network access (`network set --lan on --address …`), restart, unlock, pair the phone with `pairing start`/`qr`/`approve`, and connect from the phone
- [ ] 8. `device permission <id> room.create on` and `off`
- [ ] 9. `systemctl --user stop`: `status=0/SUCCESS`. If `agettalk-admin lock` was run before that, the block remains after restart and unlock
- [ ] 10. `systemctl --user stop` while waiting → code 1, finishes within 30 seconds
- [ ] 11. After `sudo loginctl enable-linger` and a reboot → before any SSH login it is already up in the waiting state (`systemctl --user status`), and it starts with `unlock-keys`
- [ ] 12. Running Bridge: `prlimit --pid $(pidof agettalk-bridge) --core` gives 0, and `stat -c %U /proc/$(pidof agettalk-bridge)/environ` gives root (shown as not dumpable)
- [ ] 13. As another account: `agettalk-admin status`, `unlock-keys`, and reading the data folder → all refused
- [ ] 14. After `chmod g+r ~/.local/share/agettalk`, startup is refused; after reverting it, startup succeeds
- [ ] 15. If only the data folder is rolled back to an old copy, startup is refused and `agettalk-bridge recover` shows the reason (restore to the original state afterward)
- [ ] 16. While the service is stopped, during `recover`'s password prompt, send `pkill -TERM -x agettalk-bridge` from another SSH window → immediately code 1, echo normal
- [ ] 17. After the update (section 7), the same identity (`FIRST RUN` does not appear) and pairings are kept
- [ ] 18. After removal (section 10), `~/.local/share/agettalk` and `~/.local/state/agettalk` remain as they are
- [ ] 19. On a PC with the firewall on, connections work only through the range-restricted rule from section 6, and not from other ranges
