# Linux에서 AGETTALK Bridge 쓰기 (화면 없는 PC)

> **미서명 개발 빌드다.** 서명도 정식 출시도 아니다. 이 문서는 화면 없는 x86_64 Linux PC에 SSH로 접속해 설치·운영하는 순서다. 설계: `docs/design/unix-bridge.md`(S7~S9, 결정 D1·D5). 복구: [RECOVERY.md](RECOVERY.md)의 "Linux·macOS".

## 0. 한눈에 보기

- Bridge는 **사용자 서비스**(systemd `--user`)로 돌고, root로는 실행되지 않는다.
- **부팅·재시작할 때마다 키가 잠긴 채로 시작한다.** 그 상태에서는 저장소·관리 채널·네트워크를 하나도 열지 않고 기다린다. SSH로 들어가 `agettalk-admin unlock-keys`로 키 파일 비밀번호를 넣어야 휴대폰이 접속할 수 있다(결정 D1). 비밀번호 없는 자동 시작은 제공하지 않는다.
- 설치·업데이트·제거는 **데이터, 키 파일, 롤백 기록을 절대 지우거나 바꾸지 않는다.** 방화벽도 바꾸지 않는다.

| 무엇 | 위치(기본값) |
|---|---|
| 데이터 폴더 | `~/.local/share/agettalk` (`$XDG_DATA_HOME/agettalk`) |
| 키 파일 | `~/.local/state/agettalk/bridge-key` (`$XDG_STATE_HOME/agettalk`) |
| 롤백 기록 | `~/.local/state/agettalk/rollback/<경로 id>/` |
| 소켓(관리·잠금 해제) | `$XDG_RUNTIME_DIR/agettalk/` (보통 `/run/user/<uid>/agettalk/`) |
| 프로그램(.deb) | `/usr/lib/agettalk/`, 명령 `/usr/bin/agettalk-bridge`, `/usr/bin/agettalk-admin` |
| 프로그램(tar.gz) | `~/.local/lib/agettalk/`, 명령 `~/.local/bin/` |
| 서비스 파일 | .deb: `/usr/lib/systemd/user/agettalk-bridge.service`, tar.gz: `~/.config/systemd/user/agettalk-bridge.service` |
| 포트(같은 네트워크를 켰을 때) | 서비스 TCP 18443, 페어링 TCP 18444 |

- **`XDG_DATA_HOME`·`XDG_STATE_HOME`을 기본값에서 바꾸지 않는 것을 권한다.** 셸에서만 `export`한 값은 systemd 사용자 관리자(서비스로 도는 Bridge)에 보이지 않는다. 그러면 서비스는 기본 위치를 쓰고, 셸의 `agettalk-admin`·`init-key`는 다른 위치를 보아 "기다리는 Bridge가 없습니다"나 연결 실패가 된다. 꼭 바꾸려면 `~/.config/environment.d/agettalk.conf`에 `XDG_DATA_HOME=...`처럼 적어(다음에 사용자 관리자가 시작될 때부터, linger를 켰다면 재부팅 뒤부터 적용) 지금 도는 관리자에는 `systemctl --user import-environment XDG_DATA_HOME XDG_STATE_HOME`으로도 알리고, `systemctl --user show-environment`로 확인한 뒤 서비스를 시작한다. 로그인 셸에도 같은 값이 설정되어 있어야 한다.

## 1. 준비

- x86_64 Linux, systemd(사용자 서비스와 `loginctl`), glibc **2.34 이상**(2026-12-04 빌드 기준: Debian 12, Ubuntu 22.04 이상, RHEL 9 등)일 때 이 PC(Windows)의 컨테이너에서 만든 패키지를 그대로 쓸 수 있다. `ldd --version`으로 확인한다. 정확한 요구 버전은 패키지 안 `BUILD-INFO.txt`의 `Needs:` 줄이다. 더 오래된 Linux(예: Debian 11은 2.31, Ubuntu 20.04는 2.31)이면 **3절처럼 그 PC에서 직접 빌드**한다.
- Bridge를 돌릴 일반 계정 하나(예: `agt`). root나 sudo로는 실행하지 않는다(시작을 거부한다).
- 그 계정으로 **SSH 로그인**해서 작업한다. `su`나 `sudo -u`로 바꾼 셸에는 `XDG_RUNTIME_DIR`이 없어 `systemctl --user`와 `unlock-keys`가 동작하지 않는다.
- 데이터 폴더와 키 파일은 **로컬 디스크**여야 한다(NFS·SMB·FUSE 거부).

## 2. 설치 (패키지가 있을 때)

`dist/linux/`의 파일을 Linux PC로 복사한다(`scp`). 먼저 체크섬을 확인한다.

```sh
sha256sum -c SHA256SUMS --ignore-missing
```

**.deb (Debian·Ubuntu, 권장).** 프로그램만 시스템에 설치하고, 어떤 계정에서도 서비스를 켜지 않는다.

```sh
sudo apt install ./agettalk-bridge_0.1.0_amd64.deb      # 또는 sudo dpkg -i ...
```

**tar.gz (root 없이, 이 계정에만).**

```sh
tar -xzf agettalk-bridge-0.1.0-linux-x64.tar.gz
cd agettalk-bridge-0.1.0-linux-x64
./install.sh                    # sudo 없이. ~/.local 아래에만 설치
```

`~/.local/bin`이 PATH에 없다고 나오면 다시 로그인한다. 둘 다 설치했다면 `~/.config/systemd/user/`의 서비스 파일(tar.gz)이 `/usr/lib/systemd/user/`의 것(.deb)보다 우선한다. 하나만 쓴다.

## 3. 직접 빌드 (Linux PC에서)

```sh
sudo apt install build-essential curl git          # C 컴파일러, 헤더. OpenSSL은 필요 없음
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh   # Rust (한 번)
. ~/.cargo/env
git clone <저장소> agettalk && cd agettalk         # 또는 소스를 복사
scripts/package-linux.sh --jobs 1                   # 메모리가 적으면 1. 결과: dist/linux/
```

- 빌드는 이 PC의 CPU용이다. **aarch64(arm64) Linux에서 실행하면** 그대로 `linux-arm64.tar.gz`와 `_arm64.deb`가 만들어진다. x86_64에서 aarch64용을 만드는 교차 빌드는 스크립트가 지원하지 않는다(Rust 대상 `aarch64-unknown-linux-gnu`, aarch64용 C 교차 컴파일러와 링커 설정이 필요하며 시험하지 않았다).
- `dpkg-deb`가 없는 배포판은 `--no-deb`로 tar.gz만 만든다.
- 첫 빌드는 Cargo.lock의 crate를 내려받는다. 작업당 메모리 약 2 GB, 시간은 PC에 따라 수십 분.
- 다 되면 2절처럼 설치한다.

## 4. 키 파일 만들기 (처음 한 번)

```sh
agettalk-bridge init-key
```

- 비밀번호를 두 번 묻는다(화면에 보이지 않음). **12자 이상.** 잊으면 데이터와 모든 페어링을 잃는다(되살릴 방법이 없다). 오프라인 추측을 견디도록 길고 고유한 문장을 쓴다.
- 이미 키 파일이 있으면 거부한다(덮어쓰지 않음). 확인: `ls -l ~/.local/state/agettalk/bridge-key` → `-rw-------`.
- 비밀번호 바꾸기: `agettalk-bridge change-passphrase`. **Bridge가 기다리는 중에 바꿔도 된다**(시도할 때마다 키 파일을 다시 읽으므로 새 비밀번호로 풀린다). 단, 예전 키 파일 사본(백업)은 예전 비밀번호로 계속 풀린다.

## 5. 서비스 켜기와 잠금 해제

```sh
systemctl --user daemon-reload
systemctl --user enable --now agettalk-bridge
agettalk-admin status            # "키 파일 비밀번호 대기 중", 종료 코드 4
agettalk-admin unlock-keys       # 비밀번호 입력 → "키 파일의 잠금을 풀었습니다"
agettalk-admin status            # 이제 상태가 보인다
```

- `unlock-keys` 종료 코드: 0 풀림 · 1 틀림이나 기다리는 Bridge 없음(바뀐 것 없음) · 2 터미널이 아님 · 4 보냈지만 답을 못 받음(`status`로 확인) · 5 소켓·폴더를 믿을 수 없거나 쓸 수 없음(이유가 함께 나옴, 보내지 않음).
- 틀리면 Bridge는 계속 기다리고, 틀린 횟수가 늘면 답을 늦춘다(최대 30초).
- 질문에서 Ctrl-C를 누르면 화면 echo를 되돌리고 1로 끝난다(아무것도 보내지 않음).
- 로그: `journalctl --user -u agettalk-bridge -e`. 아무것도 안 보이면(저널이 사용자별로 나뉘지 않은 시스템) `sudo journalctl _SYSTEMD_USER_UNIT=agettalk-bridge.service -e`.

**부팅 때 로그인 없이 시작하기 (한 번):**

```sh
sudo loginctl enable-linger "$USER"
loginctl show-user "$USER" -p Linger     # Linger=yes
```

이제 재부팅하면 Bridge가 잠금 해제 대기 상태로 올라온다. 매번 SSH로 들어가 `agettalk-admin unlock-keys`를 실행한다.

**멈추기와 종료 코드:**

```sh
systemctl --user stop agettalk-bridge
systemctl --user status agettalk-bridge     # Main PID: ... (code=exited, status=0/SUCCESS)
```

- SIGTERM을 받으면 정상 종료를 시도하고, 20초 안에 끝나지 않으면 스스로 코드 5로 끝난다. systemd는 30초를 기다린다(`TimeoutStopSec=30`).
- **0만 성공이다.** 3·5·6·7·101이면 서비스가 `failed`로 보이며, 무엇이 저장되지 않았을 수 있는지는 [RECOVERY.md](RECOVERY.md)를 본다(먼저 네트워크를 끊는다). **잠금 해제 대기 중에 멈추면 코드 1**(아무것도 열지 않았음)이라 역시 `failed`로 보인다. 정상이며 `systemctl --user reset-failed agettalk-bridge`로 지운다.
- 서비스는 **스스로 다시 시작하지 않는다**(`Restart=no`): 거부된 시작은 다시 해도 거부되고, 비정상 종료 뒤에는 소유자가 확인하고 시작해야 하기 때문이다.

## 6. 같은 공유기의 휴대폰과 페어링

기본 Bridge는 이 PC 안(127.0.0.1)에서만 받으므로, 화면 없는 PC에서는 **먼저 같은 네트워크 접속을 켜야** 휴대폰이 닿는다. 인터넷 접속은 따로 켠다(`agettalk-admin network set --internet on --external-host <공인 IP나 DDNS 이름>`, 확인 문구 `인터넷 접속`, 2026-12-08 소유자 결정, 기본 꺼짐). 공유기 포트 포워딩과 Linux 방화벽 허용은 소유자가 직접 한다(Linux에서는 방화벽을 자동으로 바꾸지 않는다). 자세한 규칙: [NETWORK.md](NETWORK.md).

```sh
agettalk-admin network                                  # 이 PC의 사설 주소 후보가 보인다
agettalk-admin network set --lan on --address 192.168.0.20    # '같은 네트워크'를 직접 입력
systemctl --user stop agettalk-bridge                   # 다음 시작부터 적용되므로 멈추고
systemctl --user status agettalk-bridge                 # 멈춘 실행이 status=0/SUCCESS로 끝났는지 확인
systemctl --user start agettalk-bridge                  # 0일 때만 시작한다
agettalk-admin unlock-keys                              # 시작할 때마다 다시 잠긴다
agettalk-admin network                                  # 지금 받는 곳이 그 주소인지 확인
```

- `restart`는 쓰지 않는다: 멈춘 실행의 종료 코드를 보기 전에 새로 시작해 버린다. 0이 아니면(3·5·6·7·101) 시작하지 말고 [RECOVERY.md](RECOVERY.md)를 본다(먼저 네트워크를 끊는다). 잠금 해제 대기 중에 멈췄다면 1이며 정상이다(5절).

- 공유기에서 이 PC의 주소를 고정(DHCP 예약)해 둔다. 주소가 바뀌면 Bridge는 127.0.0.1로만 열고 로그와 `network`에 알린다.
- 공용·회사 네트워크에서는 켜지 않는다. 끄기: `agettalk-admin network set --lan off` 후 위와 같이 멈추기·확인·시작. 당장 막으려면 `agettalk-admin lock`(긴급 차단).

**페어링 (명령줄):**

```sh
agettalk-admin pairing start      # 120초 동안 페어링 포트를 연다
agettalk-admin pairing qr         # 터미널에 QR. 휴대폰 앱으로 찍는다
agettalk-admin pairing show       # 휴대폰의 요청 확인
agettalk-admin pairing approve    # 휴대폰에 보이는 6자리 코드와 비교해 입력하고 yes
agettalk-admin devices            # 등록된 기기
```

- QR은 UTF-8 터미널에서 보인다. 창이 작으면 글꼴을 줄이거나 창을 키운다. 화면을 공유하는 중이라면 QR이 남에게 보이지 않게 한다.
- 방 만들기 권한: `agettalk-admin device permission <기기 ID> room.create on`(yes 입력).

**방화벽 (자동으로 바꾸지 않음).** Bridge와 설치 파일은 방화벽을 건드리지 않는다. ufw·firewalld·nftables가 켜져 있다면 **같은 공유기 주소 대역에서만** TCP 18443·18444(바꿨다면 그 포트)를 직접 허용한다. 예(ufw, 대역은 실제 값으로):

```sh
sudo ufw allow from 192.168.0.0/24 to any port 18443,18444 proto tcp
```

어디서나 허용(`allow 18443`)하거나 공유기 포트 포워딩을 만들지 않는다. Bridge 자신도 사설 주소 출발지만 받지만, 방화벽은 그 앞의 두 번째 벽이다.

## 7. 업데이트

1. 새 패키지를 복사하고 체크섬을 확인한다.
2. 설치: `sudo apt install ./agettalk-bridge_<새 버전>_amd64.deb` 또는 새 tar.gz를 풀고 `./install.sh`. 실행 중인 Bridge는 예전 프로그램 그대로 계속 돈다.
3. 서비스 파일이 바뀌었을 수 있으므로 다시 읽게 한다: `systemctl --user daemon-reload`.
4. 멈추고 이전 실행의 종료 코드를 확인한다(`restart`는 쓰지 않는다: 확인하기 전에 새로 시작해 버린다):
   ```sh
   systemctl --user stop agettalk-bridge
   systemctl --user status agettalk-bridge     # Main PID: ... (code=exited, status=0/SUCCESS)
   ```
   잠금을 풀고 돌던 Bridge는 `status=0/SUCCESS`, 잠금 해제 대기 중이던 Bridge는 `status=1`이 정상이다(5절, `systemctl --user reset-failed agettalk-bridge`). 그 밖의 코드(3·5·6·7·101)면 시작하지 말고 [RECOVERY.md](RECOVERY.md)를 본다(먼저 네트워크를 끊는다).
5. `systemctl --user start agettalk-bridge`.
6. `agettalk-admin unlock-keys` → `agettalk-admin status`.

데이터, 키 파일, 기록은 그대로 쓴다. 더 새로운 Bridge가 저장한 데이터를 예전 Bridge로 열면 거부된다(되돌리기는 지원하지 않음).

## 8. 백업

1. `systemctl --user stop agettalk-bridge`(코드 0 확인).
2. 데이터 폴더 **전체**와 키 파일을 복사한다. 백업 파일에 키 파일이 들어가므로 이 계정만 읽을 수 있게(`umask 077`, 0600) 만든다:
   ```sh
   (umask 077 && tar -C ~ -czf agettalk-backup-$(date +%Y%m%d).tar.gz .local/share/agettalk .local/state/agettalk/bridge-key)
   ls -l agettalk-backup-*.tar.gz      # -rw------- 인지 확인
   ```
   백업을 옮길 때도(`scp`, USB) 받는 쪽에서 다른 계정이 읽을 수 없는 곳에 둔다.
   롤백 기록(`~/.local/state/agettalk/rollback`)은 **백업하지도 되돌리지도 않는다.** 기록이 있어야 "데이터 폴더만 예전 사본으로 바뀐 것"을 알아챈다.
3. 백업 파일은 이 PC 밖에 둔다. 키 파일은 비밀번호로 잠겨 있지만 오프라인 추측을 받을 수 있으므로 백업도 안전하게 보관한다. **비밀번호를 백업과 같은 곳에 적어 두지 않는다.**
4. 다시 시작하고 `unlock-keys`.

**한계(과장하지 않음):** 홈 폴더 전체 백업·스냅샷(btrfs, zfs, VM)처럼 **데이터와 기록이 함께 같은 시점으로 돌아가는 복원은 탐지하지 못한다.** 그러면 백업 뒤에 폐기한 기기와 풀린 차단이 되살아날 수 있다. 그런 복원을 했다면 네트워크를 연결하기 전에 `agettalk-admin devices`와 차단 상태를 직접 확인한다.

## 9. 복구

- 시작이 거부되면 로그의 이유를 본다(`journalctl --user -u agettalk-bridge`).
- 데이터 폴더만 예전 사본으로 되돌렸다면 시작이 거부된다(정상). 서비스를 멈추고 SSH 터미널에서 `agettalk-bridge recover`를 실행해 진단과 선택지를 본다(키 파일 비밀번호를 먼저 묻는다). 자세히: [RECOVERY.md](RECOVERY.md) "복구 명령", "Linux·macOS".
- `recover`의 비밀번호 질문에서 Ctrl-C나 SIGTERM을 받으면 바로 코드 1로 끝나고 터미널 echo를 되돌린다(아무것도 열지 않음).
- 비밀번호나 키 파일을 잃었다면: RECOVERY.md "키를 잃어버렸을 때"(새 신원, 모든 휴대폰 다시 페어링).
- 권한 오류(`unsafe`, `other accounts have access`, `owned by uid`)는 **Bridge가 고치지 않는다.** 나온 경로를 보고 이 계정 소유·`chmod 700`(폴더)·`chmod 600`(파일)으로 직접 고친다. 다른 계정이 바꿀 수 있던 폴더라면 쓰지 않는다.

## 10. 제거

- 먼저 `systemctl --user disable --now agettalk-bridge`(코드 0 확인).
- .deb: `sudo apt remove agettalk-bridge`(또는 `purge`). tar.gz: 압축을 푼 폴더에서 `./install.sh --uninstall`(Bridge가 돌고 있으면 거부한다). 어느 쪽도 데이터, 키 파일, 기록, 다른 계정의 것을 지우지 않는다.
- `sudo loginctl disable-linger "$USER"`(더 이상 필요 없으면).

**완전히 지우기(되돌릴 수 없음).** 데이터와 페어링을 정말 버릴 때만, Bridge를 끈 뒤 직접 지운다: `~/.local/share/agettalk`, `~/.local/state/agettalk`(키 파일과 기록). 키 파일만 지우면 데이터는 다시 열 수 없다. 데이터만 지우고 기록을 남기면 다음 시작이 거부된다(RECOVERY.md "처음부터 다시 시작").

## 11. 문제 해결

| 증상 | 원인과 조치 |
|---|---|
| `there is no key file ... Run agettalk-bridge init-key first` | 4절 `init-key`. Bridge는 키를 스스로 만들지 않는다 |
| `unlock-keys`: "기다리는 Bridge가 없습니다"(1) | 이미 풀렸거나 서비스가 멈춤: `systemctl --user status agettalk-bridge`. 다른 `--data-dir`로 실행했는지도 본다 |
| `unlock-keys`: "믿을 수 없거나 쓸 수 없습니다 ... XDG_RUNTIME_DIR is not set"(5) | `su`/`sudo -u` 셸. 그 계정으로 SSH 로그인한다 |
| `systemctl --user`: `Failed to connect to bus` | 위와 같음. SSH로 로그인한 셸에서 실행한다 |
| `another Bridge of this account already waits` | 서비스와 터미널에서 두 번 실행함. 하나만 쓴다 |
| 서비스 `failed (code=exited, status=1)` | 시작 거부(로그에 이유) 또는 대기 중 멈춤(정상, `reset-failed`) |
| 부팅 뒤 Bridge가 없다 | `loginctl show-user $USER -p Linger`, `systemctl --user is-enabled agettalk-bridge` |
| 휴대폰이 연결하지 못함 | 같은 네트워크 접속을 켜고 **재시작·잠금 해제**했는지(`agettalk-admin network`의 "지금 받는 곳"), 주소가 바뀌지 않았는지, 방화벽(6절), 휴대폰이 같은 공유기에 있는지 |
| `agettalk-admin`: `glibc ... not found` | 이 Linux의 glibc가 오래됨. 3절처럼 직접 빌드 |
| 비밀번호 입력 뒤 터미널에 글자가 안 보임 | 강제 종료(`kill -9`) 뒤에만 생긴다: `stty sane` 또는 `reset` |

## 12. 확인 목록 (실제 기기에서 소유자가)

결과를 표시해 둔다. 이 목록은 이 PC(Windows)의 Docker에서 확인할 수 없는 것들이다(systemd가 PID 1이 아니고, 재부팅·실제 네트워크·휴대폰이 없음).

- [ ] 1. `ldd --version`이 `BUILD-INFO.txt`의 glibc 이상. 체크섬 일치. 설치(.deb 또는 tar.gz) 성공
- [ ] 2. `agettalk-bridge init-key`: 11자 비밀번호 거부, 12자 이상 성공, `bridge-key`가 `-rw-------`, 폴더가 `drwx------`
- [ ] 3. `systemctl --user enable --now agettalk-bridge` 후 `agettalk-admin status`가 "비밀번호 대기 중"(코드 4). `ss -ltn`에 18443·18444가 **없음**(아무것도 열지 않음)
- [ ] 4. `unlock-keys`에 틀린 비밀번호 → 코드 1, Bridge는 계속 대기. 맞는 비밀번호 → 코드 0, `status` 정상
- [ ] 5. 대기 중 `change-passphrase` 뒤: 예전 비밀번호 1, 새 비밀번호 0
- [ ] 6. 질문에서 Ctrl-C → 코드 1, 이어서 입력한 글자가 화면에 보임(echo 복구)
- [ ] 7. 같은 네트워크 켜기(`network set --lan on --address …`), 재시작, 잠금 해제, `pairing start`/`qr`/`approve`로 휴대폰 페어링, 휴대폰에서 접속
- [ ] 8. `device permission <id> room.create on`과 `off`
- [ ] 9. `systemctl --user stop`: `status=0/SUCCESS`. 그 전에 `agettalk-admin lock` 했다면 다시 시작·해제 뒤에도 차단 유지
- [ ] 10. 대기 중 `systemctl --user stop` → 코드 1, 30초 안에 끝남
- [ ] 11. `sudo loginctl enable-linger` 후 재부팅 → SSH 로그인 전에도 대기 상태로 떠 있음(`systemctl --user status`), `unlock-keys`로 시작
- [ ] 12. 실행 중 Bridge: `prlimit --pid $(pidof agettalk-bridge) --core`가 0, `stat -c %U /proc/$(pidof agettalk-bridge)/environ`이 root(덤프 불가 표시)
- [ ] 13. 다른 계정으로 `agettalk-admin status`, `unlock-keys`, 데이터 폴더 읽기 → 모두 거부
- [ ] 14. `chmod g+r ~/.local/share/agettalk` 후 시작 거부, 되돌리면 시작
- [ ] 15. 데이터 폴더만 예전 사본으로 되돌리면 시작 거부, `agettalk-bridge recover`가 이유를 보여 줌(되돌린 뒤 원래대로 복원)
- [ ] 16. 서비스를 멈춘 상태에서 `recover`의 비밀번호 질문 중 다른 SSH 창으로 `pkill -TERM -x agettalk-bridge` → 바로 코드 1, echo 정상
- [ ] 17. 업데이트(7절) 뒤 같은 신원(`FIRST RUN`이 나오지 않음), 페어링 유지
- [ ] 18. 제거(10절) 뒤 `~/.local/share/agettalk`, `~/.local/state/agettalk`가 그대로
- [ ] 19. 방화벽을 켠 PC라면 6절의 대역 제한 규칙으로만 연결됨, 다른 대역에서는 안 됨
