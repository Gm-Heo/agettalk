# macOS에서 AGETTALK 쓰기 (Apple Silicon)

> **미서명 개발 빌드이며, Mac에서 한 번도 빌드·실행되지 않았다.** 이 문서의 명령으로 하는 첫 빌드가 macOS에서의 첫 컴파일이다. Windows PC에서 할 수 있었던 것은 코드 검토와 일부 crate(`bridge-os`, `bridge-pty`, `bridge-admin`)의 `aarch64-apple-darwin` 컴파일 검사뿐이다. 나머지(SQLCipher·ring을 쓰는 crate, GUI)는 Apple SDK가 필요해 검사하지 못했다. 그래서 **12절의 확인 목록과 시험 출력을 보내 주는 것**이 이 단계의 핵심이다. 설계: `docs/design/unix-bridge.md`(S10, S11, 결정 D4·D5). 복구: [RECOVERY.md](RECOVERY.md)의 "Linux·macOS".

## 0. 한눈에 보기

- `AGETTALK.app` 하나에 관리 프로그램(`agettalk-desktop`, 앱을 열면 뜨는 창), Bridge(`agettalk-bridge`), 관리 명령(`agettalk-admin`)이 함께 들어 있다(`Contents/MacOS`).
- 키는 **로그인 키체인**에 있다(서비스 `io.initl.agettalk.bridge`, 계정 `kek-v1`). Bridge가 첫 실행(빈 데이터 폴더)에서만 만들고, 그 밖에는 읽기만 한다. 비밀번호를 따로 입력하지 않는다.
- 관리 프로그램의 "Bridge 시작"은 앱 안의 Bridge를 시작한다. 창을 닫아도 Bridge는 계속 돈다. 로그인할 때 자동으로 시작하려면 LaunchAgent(6절)를 설치한다.
- 메뉴 막대 아이콘은 아직 없다(결정 D4). 창 GUI와 LaunchAgent만 있다.
- 설치·LaunchAgent 제거는 **데이터, 롤백 기록, 키체인 항목, 로그를 지우지 않는다.** 방화벽도 바꾸지 않는다.

| 무엇 | 위치 |
|---|---|
| 앱 | `/Applications/AGETTALK.app` |
| 데이터 폴더 | `~/Library/Application Support/AGETTALK` |
| 롤백 기록 | `~/Library/Application Support/AGETTALK Guard/rollback/<경로 id>/` |
| 키 | 로그인 키체인, 서비스 `io.initl.agettalk.bridge`, 계정 `kek-v1` |
| 관리 소켓 | `$(getconf DARWIN_USER_TEMP_DIR)agettalk/admin-<dev>-<ino>.sock` (`/private/var/folders/…/T/agettalk/`) |
| LaunchAgent | `~/Library/LaunchAgents/io.initl.agettalk.bridge.plist` |
| 로그(LaunchAgent로 시작했을 때) | `~/Library/Logs/AGETTALK/bridge.out.log`, `bridge.err.log` |
| 포트(같은 네트워크를 켰을 때) | 서비스 TCP 18443, 페어링 TCP 18444 |

## 1. 준비 (한 번)

터미널(응용 프로그램 → 유틸리티 → 터미널)에서:

```sh
setopt interactive_comments    # 줄 끝의 '# …' 설명을 무시하게 한다(아래 참고)
sw_vers                        # macOS 버전
uname -m                       # arm64 이어야 함 (Apple Silicon)
xcode-select --install         # Xcode 명령줄 도구(C 컴파일러, codesign, iconutil). 창이 뜨면 "설치"
xcode-select -p                # /Library/Developer/CommandLineTools 등 경로가 나오면 됨
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh    # Rust. 물으면 1(기본 설치)
. "$HOME/.cargo/env"
rustup default stable
rustc -V                       # 1.95 이상이어야 GUI가 빌드됨
```

- **새 터미널 창을 열 때마다 먼저 `setopt interactive_comments`를 입력한다.** 이 문서의 명령 줄 끝 `# …`는 설명인데, macOS 기본 셸(zsh)은 그대로 붙여 넣으면 `#`부터를 명령의 인자로 읽어 명령이 실패하거나 엉뚱하게 동작한다. (매번 입력하기 싫으면 `~/.zshrc`에 그 한 줄을 넣는다.)
- Xcode 전체(App Store)는 필요 없다. OpenSSL, Homebrew도 필요 없다(SQLCipher는 함께 들어 있는 libtomcrypt로 컴파일한다).
- 소스 받기: `git clone https://github.com/Gm-Heo/agettalk.git ~/src/agettalk && cd ~/src/agettalk && git checkout feature/unix-bridge` (또는 받은 소스를 복사).
- 디스크: 빌드에 약 5 GB(`target/`).

## 2. 빌드 (`.app`과 `.dmg`)

```sh
cd ~/src/agettalk
installers/macos/build.sh --jobs 4 2>&1 | tee ~/agettalk-mac-build.txt
```

- 첫 빌드는 Cargo.lock의 crate를 내려받고 수십 분 걸린다. 메모리가 8 GB면 `--jobs 2`.
- 결과: `dist/macos/AGETTALK.app`, `dist/macos/agettalk-bridge-<버전>-macos-arm64.dmg`, `dist/macos/SHA256SUMS`.
- 스크립트가 하는 일: `cargo build --release --locked -p bridge-daemon -p bridge-admin-cli -p agettalk-desktop` → `.app` 묶기(`Info.plist`, 아이콘) → 아이콘 `.icns`를 `sips`와 `iconutil`로 만든다(원본은 `apps/mobile/assets/icon/icon-full.png`, `installers/windows/make-icon.ps1`이 정리한 1024 px 정사각형. macOS 26은 스스로 둥근 모양에 넣고, 그 전 버전은 정사각형으로 보인다) → **ad-hoc 서명**(`codesign --sign -`) → `codesign --verify` → `hdiutil`로 `.dmg`.
- **실패하면 출력 전체(`~/agettalk-mac-build.txt`)를 보내 준다.** 컴파일 오류는 Mac에서만 나는 것일 수 있다(처음 하는 빌드).

## 3. 서명과 Gatekeeper

- Apple 개발자 계정이 없다고 가정한다. 그래서 **ad-hoc 서명**만 한다. Apple Silicon은 서명이 전혀 없는 프로그램을 실행하지 않는데, ad-hoc 서명이면 실행된다. 공증(notarization)은 하지 않았다(출시 단계 A8에서 Developer ID로).
- **이 Mac에서 직접 빌드한 앱은 Gatekeeper가 막지 않는다**(내려받은 파일에 붙는 격리 표시 `com.apple.quarantine`이 없음). 권장 방법이다.
- 다른 Mac에서 만든 `.dmg`를 받아 쓰면 "확인되지 않은 개발자" 또는 "손상됨"으로 막힌다. 출처를 확실히 알 때만:
  ```sh
  xattr -dr com.apple.quarantine /Applications/AGETTALK.app
  ```
  (또는 시스템 설정 → 개인정보 보호 및 보안 → "그래도 열기".) 모르는 곳에서 받은 빌드에는 하지 않는다.
- ad-hoc 서명은 빌드할 때마다 서명 값(cdhash)이 바뀐다. 그래서 **다시 빌드할 때마다** 키체인 "허용" 창과 방화벽 질문이 다시 뜰 수 있다(5절). 창에 나오는 프로그램 이름이 `agettalk-bridge`인지 확인하고 허용한다. 다른 이름이면 거부한다.

## 4. 설치

```sh
open dist/macos/agettalk-bridge-*-macos-arm64.dmg      # AGETTALK.app을 Applications로 끌어 놓기
# 또는 바로 복사:
ditto dist/macos/AGETTALK.app /Applications/AGETTALK.app
```

- 명령줄에서 `agettalk-admin`을 쓰려면(선택): `mkdir -p ~/bin && ln -sf /Applications/AGETTALK.app/Contents/MacOS/agettalk-admin ~/bin/agettalk-admin`, 그리고 `~/bin`을 PATH에 넣는다. 아래에서는 전체 경로를 줄여 `A=/Applications/AGETTALK.app/Contents/MacOS`로 쓴다.
- **업데이트:** 먼저 Bridge를 정상 종료(관리 프로그램의 ‘Bridge 종료’ 또는 `$A/agettalk-admin shutdown`)하고 앱을 바꾼 뒤 다시 시작한다. 데이터·기록·키체인 항목은 그대로 쓴다. 새 빌드라 키체인 창이 다시 뜰 수 있다.

## 5. 처음 실행

1. `AGETTALK.app`을 연다. 창 제목 "AGETTALK 관리", 한글이 깨지지 않아야 한다(글꼴: Apple SD Gothic Neo).
2. "Bridge 시작"을 누른다. 첫 실행이면 Bridge가 데이터 폴더를 만들고 로그인 키체인에 키 항목을 **새로 만든다**(이때는 보통 창이 뜨지 않는다). 이 첫 실행은 한 번뿐이므로, 12절 11번 확인을 할 거라면 **누르기 전에** 11번의 첫 단계를 먼저 한다.
3. 몇 초 뒤 창이 연결된다. 확인:
   ```sh
   A=/Applications/AGETTALK.app/Contents/MacOS
   "$A/agettalk-admin" status
   security find-generic-password -s io.initl.agettalk.bridge -a kek-v1    # 항목 속성만 보임(-g를 붙이지 않음: 키를 출력하지 않음)
   ls -la ~/Library/Application\ Support/AGETTALK                          # drwx------, 파일은 -rw-------
   ```
4. 다시 빌드한 Bridge로 시작하면 "agettalk-bridge이(가) 키체인의 기밀 정보를 사용하려고 합니다" 창이 뜬다. **허용**(또는 항상 허용)을 누른다. **거부**하면 시작이 거부된다(종료 코드 1, 데이터는 그대로).
5. 시작이 거부되면 원인은 Bridge의 출력에만 있다. 터미널에서 직접 실행해 본다(Ctrl-C로 정상 종료):
   ```sh
   "$A/agettalk-bridge"
   ```
   키체인 항목이 없는데 데이터 폴더가 있으면 `the macOS Keychain holds no key for the Bridge, and this is not a first run`으로 거부한다(새 키를 만들지 않음). [RECOVERY.md](RECOVERY.md) "키를 잃어버렸을 때".

- **SSH로 접속한 셸**에서 실행하면 키체인에 묻는 창을 띄울 수 없어 거부된다(`KeyLocked`). Bridge는 이 Mac 화면에 로그인한 상태에서(관리 프로그램이나 LaunchAgent로) 시작한다.
- 종료: 관리 프로그램의 ‘종료’ 화면 → ‘Bridge 종료’, 또는 `"$A/agettalk-admin" shutdown`. 강제로 끝내지(`kill -9`) 않는다.

## 6. 로그인할 때 자동 시작 (LaunchAgent, 선택)

```sh
/Applications/AGETTALK.app/Contents/Resources/launch-agent.sh install
/Applications/AGETTALK.app/Contents/Resources/launch-agent.sh status
```

- `~/Library/LaunchAgents/io.initl.agettalk.bridge.plist`를 만들고 바로 시작한다. 이후 로그인할 때마다 시작한다(`RunAtLoad`). 꺼지면 다시 시작하지 않는다(`KeepAlive=false`: 거부된 시작은 다시 해도 거부되고, 비정상 종료 뒤에는 소유자가 먼저 확인한다).
- 로그인한 화면 세션(`Aqua`)에서만 돈다. 그래야 로그인 키체인이 열려 있다.
- 멈출 때 launchd는 SIGTERM을 보내고 30초(`ExitTimeOut=30`) 뒤 SIGKILL을 보낸다. Bridge는 SIGTERM 뒤 20초 안에 정상 종료를 마치지 못하면 스스로 코드 5로 끝난다(결정 D5).
- 앱을 다른 곳에 두었다면 `install --app ~/Applications/AGETTALK.app`.
- 관리 프로그램의 "Bridge 시작"과 함께 써도 된다. 데이터 폴더 잠금 때문에 Bridge는 하나만 돌고, 나중에 시작한 쪽은 코드 1로 끝난다.
- 제거:
  ```sh
  "$A/agettalk-admin" shutdown                                            # 먼저 정상 종료, 저장 확인
  /Applications/AGETTALK.app/Contents/Resources/launch-agent.sh uninstall
  ```
  Bridge가 돌고 있으면 `uninstall`은 거부한다(`--stop`을 붙이면 launchd가 SIGTERM으로 끝낸다). 지우는 것은 plist 파일 하나뿐이다.

## 7. 같은 공유기의 휴대폰과 페어링, 방화벽

- 관리 프로그램의 네트워크 화면에서 같은 네트워크 접속을 켜고(`같은 네트워크` 입력) Bridge를 다시 시작한다. 명령줄: `"$A/agettalk-admin" network set --lan on --address 192.168.0.20`. 규칙: [NETWORK.md](NETWORK.md).
- **macOS 방화벽**(시스템 설정 → 네트워크 → 방화벽)이 켜져 있으면 처음 시작할 때 "agettalk-bridge이(가) 들어오는 네트워크 연결을 허용하겠습니까?"가 뜬다. 허용한다(Bridge 자신은 사설 주소 출발지만 받는다). ad-hoc 서명이라 다시 빌드할 때마다 다시 물을 수 있다. macOS 방화벽은 출발지 대역을 고를 수 없으므로 공유기의 포트 포워딩은 절대 열지 않는다.
- 페어링: 관리 프로그램의 페어링 화면, 또는 `"$A/agettalk-admin" pairing start` → `pairing qr` → `pairing approve`.

## 8. 백업과 한계

- Bridge를 정상 종료한 뒤 데이터 폴더 **전체**를 복사한다. 권한이 그대로 남도록 `ditto`로, 이 계정만 읽을 수 있는 폴더에 둔다: `mkdir -m 700 -p ~/agettalk-backup && ditto ~/Library/Application\ Support/AGETTALK ~/agettalk-backup/AGETTALK-$(date +%Y%m%d)`. iCloud Drive·Dropbox 같은 동기화 폴더, 공유 폴더, 다른 사람도 쓰는 디스크에는 두지 않는다.
- 데이터는 키 없이 열 수 없고, 키는 로그인 키체인에 있다. 그래서 복원하려면 키체인도 있어야 한다(Time Machine은 둘 다 담는다). 반대로 **둘을 함께 가진 사람은 데이터를 열 수 있으므로**, Time Machine은 "백업 암호화"를 켜고, 사본을 외장 디스크에 둔다면 암호화된(APFS 암호화) 디스크에 둔다. 키체인 항목을 따로 내보내 데이터 사본 옆에 두지 않는다.
- 롤백 기록(`AGETTALK Guard/rollback`)은 따로 되돌리지 않는다. 기록이 있어야 "데이터 폴더만 예전 사본으로 바뀐 것"을 알아챈다.
- **한계(과장하지 않음):** Time Machine 전체 복원이나 Migration Assistant처럼 **데이터·기록·키체인이 함께 같은 시점으로 돌아가는 복원은 탐지하지 못한다.** 그러면 백업 뒤에 폐기한 기기와 풀린 차단이 되살아날 수 있다. 그런 복원 뒤에는 네트워크를 연결하기 전에 기기 목록과 차단 상태를 직접 확인한다.
- 같은 계정에서 도는 다른 프로그램(그리고 키체인에서 "항상 허용"을 받은 프로그램)은 막지 못한다(Windows의 DPAPI와 같은 수준).

## 9. 복구

- 시작 거부의 이유: 터미널에서 `"$A/agettalk-bridge"`를 직접 실행하거나 LaunchAgent 로그(`~/Library/Logs/AGETTALK/bridge.err.log`)를 본다.
- 데이터 폴더만 예전 사본으로 되돌렸다면 시작이 거부된다(정상). 터미널에서 `"$A/agettalk-bridge" recover`로 진단과 선택지를 본다. [RECOVERY.md](RECOVERY.md) "복구 명령", "Linux·macOS".
- 권한 오류(`other accounts have access`, `extended ACL`, `owned by uid`, `ownership ignored`)는 **Bridge가 고치지 않는다.** 나온 경로를 이 계정 소유·`chmod 700`(폴더)·`chmod 600`(파일)으로, 확장 ACL은 `chmod -N <경로>`로 직접 고친다. 외장 디스크는 "이 볼륨의 소유권 무시"를 끄거나 내장 디스크를 쓴다.

## 10. 제거

1. Bridge 정상 종료(5절), LaunchAgent를 썼다면 `launch-agent.sh uninstall`(6절).
2. `/Applications/AGETTALK.app`을 휴지통으로.
3. 데이터 폴더, 롤백 기록, 키체인 항목, 로그는 남는다. **정말 버릴 때만** 직접 지운다(되돌릴 수 없음): `~/Library/Application Support/AGETTALK`, `~/Library/Application Support/AGETTALK Guard`, 키체인 접근 앱에서 `io.initl.agettalk.bridge` 항목, `~/Library/Logs/AGETTALK`. 키 항목만 지우면 데이터는 다시 열 수 없다.

## 11. 문제 해결

| 증상 | 원인과 조치 |
|---|---|
| 빌드: `xcrun: error: invalid active developer path` | 1절 `xcode-select --install` |
| 빌드: `package agettalk-desktop cannot be built because it requires rustc 1.95 or newer` | `rustup update stable` |
| 앱이 "손상되었기 때문에 열 수 없습니다" | 다른 Mac에서 받은 파일: 3절 Gatekeeper. 직접 빌드를 권장 |
| 한글이 □로 보이거나 영어 안내만 나옴 | 글꼴을 못 읽음. 12절 3번 출력(`fonts`)을 보내 준다 |
| "Bridge 시작" 뒤 "종료 코드 1" | 이미 다른 Bridge가 이 폴더를 씀(그러면 창이 그쪽에 연결됨) 또는 시작 거부. 5절 5번처럼 터미널에서 실행해 이유를 본다 |
| 키체인 창에서 실수로 거부 | 다시 "Bridge 시작". 계속 거부되면 키체인 접근 앱 → `io.initl.agettalk.bridge` → 접근 제어에서 `agettalk-bridge`를 지우고 다시 시작해 허용 |
| SSH에서 `KeyLocked`(키체인이 키를 주지 않음) | 정상. 화면 세션에서 시작한다 |
| `agettalk-admin status`가 Bridge에 닿지 않음 | Bridge가 꺼졌거나 다른 `--data-dir`. 며칠 켜 둔 뒤라면 12절 15번(임시 폴더 정리)을 확인해 결과를 보내 준다 |

## 12. 확인 목록 (소유자가 이 Mac에서)

**각 단계의 출력(또는 화면 사진)을 모아 보내 준다.** 시험 명령은 결과를 `~/agettalk-mac-results/`에 남기도록 썼다. 시험은 실제 데이터 폴더·키체인 항목을 쓰지 않고 테스트 폴더만 쓴다(키체인 창이 뜨면 "거부"를 누르고 그 사실을 적어 보낸다). **11번의 첫 단계만은 5절의 처음 실행 전에 해야 한다**(먼저 읽어 둔다).

### 시험 준비 (한 번)

```sh
setopt interactive_comments    # 1절: 줄 끝 '# …' 설명을 무시
cd ~/src/agettalk
mkdir -m 700 -p ~/agettalk-tests ~/agettalk-admin-tests ~/agettalk-mac-results
export AGETTALK_TEST_ROOT="$HOME/agettalk-tests" AGETTALK_ADMIN_TEST_ROOT="$HOME/agettalk-admin-tests"
R=~/agettalk-mac-results
A=/Applications/AGETTALK.app/Contents/MacOS
```

- 두 폴더는 홈 바로 아래, 링크 없는 경로, `drwx------`이어야 한다(시험이 그 밖의 폴더를 거부한다). 기본(대소문자 무시) APFS 볼륨에 둔다.
- 새 터미널을 열면 `setopt` 줄, `export` 줄과 `R=`, `A=`를 다시 입력한다.

### 목록

- [ ] 1. **환경**: `{ sw_vers; uname -m; xcode-select -p; rustc -V; cargo -V; } > $R/01-env.txt 2>&1`
- [ ] 2. **빌드**(2절): `~/agettalk-mac-build.txt`. 그리고 서명·묶음 확인:
  ```sh
  { codesign -dv --verbose=2 dist/macos/AGETTALK.app; codesign --verify --deep --strict --verbose=2 dist/macos/AGETTALK.app; \
    spctl --assess --type execute -vv dist/macos/AGETTALK.app; plutil -p dist/macos/AGETTALK.app/Contents/Info.plist; \
    ls -la dist/macos dist/macos/AGETTALK.app/Contents/MacOS dist/macos/AGETTALK.app/Contents/Resources; \
    file dist/macos/AGETTALK.app/Contents/MacOS/*; } > $R/02-bundle.txt 2>&1
  ```
  (`spctl`이 "rejected"라고 하는 것은 ad-hoc 서명이면 정상이다. 그 줄도 그대로 보낸다.)
- [ ] 3. **전체 시험**(Mac에서 처음 도는 시험; 수십 분):
  ```sh
  cargo test --locked --no-fail-fast -p bridge-os -p bridge-pty -p bridge-security -p bridge-admin -p admin-view \
    -p bridge-admin-cli -p bridge-storage -p bridge-daemon 2>&1 | tee $R/03-tests.txt
  cargo test --locked --no-fail-fast -p agettalk-desktop 2>&1 | tee $R/03-desktop-tests.txt
  cargo clippy --locked --workspace --all-targets -- -D warnings 2>&1 | tee $R/03-clippy.txt
  ```
  `--no-fail-fast`: 한 시험 묶음이 실패해도 나머지를 끝까지 돌린다(실패 목록이 한 번에 나온다). `agettalk-desktop` 시험에는 한글 글꼴 확인(`the_system_korean_font_covers_every_probe_character`)과 Bridge 시작기의 실제 프로세스 시험(`the_real_spawner_on_unix_reads_codes_and_signals_and_starts_a_group`: 종료 코드, 신호 = 128+번호, 자기 프로세스 그룹)이 있다. 실패가 있으면 그 시험만 다시 돌린 출력도 함께: `cargo test --locked -p <패키지> <시험 이름> -- --nocapture`.
- [ ] 4. **zsh·bash 터미널(PTY)**(S11): `cargo test --locked --no-fail-fast -p bridge-pty -- --nocapture 2>&1 | tee $R/04-pty.txt`. `unix_shells`의 7개가 bash와 zsh(`/bin/zsh`) 둘 다로 통과해야 한다(한글 입력·출력, 종료 코드, 크기 변경, `kill`, `SIGHUP`을 무시하는 프로그램 종료, 남겨진 백그라운드 작업이 있어도 끝남). macOS는 터미널에 `poll`이 동작하지 않아 `select`를 쓰는 곳이다(`bridge_os::child`).
- [ ] 5. **실제 경로**(S5 리뷰): `cargo test --locked -p bridge-storage --lib real_paths_on_this_mac -- --nocapture 2>&1 | tee $R/05-real-paths.txt`. 출력의 `real path`가 `/Users/...`(또는 `/System/Volumes/Data/Users/...`) 중 하나로 일정하고, 모든 표기의 `path id`가 같아야 한다.
- [ ] 6. **상대가 닫은 뒤의 uid**(`getpeereid`):
  ```sh
  cargo test --locked -p bridge-os the_peer_uid_survives_the_peer_closing -- --nocapture 2>&1 | tee $R/06-peer-uid.txt
  cargo test --locked -p bridge-admin --lib a_frame_written_and_closed_before_accept_is_still_read -- --nocapture 2>&1 | tee -a $R/06-peer-uid.txt
  ```
- [ ] 7. **확장 ACL 거부**: 시험 `cargo test --locked -p bridge-admin --lib a_folder_with_an_extended_acl_is_refused 2>&1 | tee $R/07-acl.txt`. 그리고 실제 데이터 폴더로(Bridge를 끈 상태에서):
  ```sh
  chmod +a "everyone allow read" ~/Library/Application\ Support/AGETTALK
  "$A/agettalk-bridge" >> $R/07-acl.txt 2>&1; echo "exit $?" >> $R/07-acl.txt          # 거부(코드 1)여야 함
  cat $R/07-acl.txt                                                                    # 화면으로 확인
  chmod -a "everyone allow read" ~/Library/Application\ Support/AGETTALK               # 되돌림
  ls -lde ~/Library/Application\ Support/AGETTALK >> $R/07-acl.txt                     # ACL 줄이 없어야 함
  ```
- [ ] 8. **꽉 찬 대기열**(S8 ③, 진단만): `cargo test --locked -p bridge-admin --lib a_full_queue_on_this_mac -- --ignored --nocapture 2>&1 | tee $R/08-full-queue.txt`. 결과에 따라 대기열 길이나 남은 소켓 처리를 조정한다.
- [ ] 9. **`unclear` 기록과 네트워크·권한 흐름**: `cargo test --locked -p bridge-admin --lib unclear 2>&1 | tee $R/09-unclear.txt`. 그리고 실제로 `"$A/agettalk-admin" network`, `network set --lan on --address <이 Mac의 사설 주소>`(`같은 네트워크` 입력), `device permission <기기 ID> room.create on`(`yes`)/`off`의 출력.
- [ ] 10. **GUI와 한글**: 앱을 열어 첫 화면 사진. 한글, ■▲①②③ 기호, 아이콘(Dock)이 제대로 보이는지. 문구에 "Windows", "%LOCALAPPDATA%", "시작 메뉴", ".exe"가 보이면 그 화면 사진.
- [ ] 11. **키체인 첫 실행과 창**: 키 항목이 생기는 첫 실행은 데이터 폴더가 처음 생길 때 **한 번뿐**이다. 그래서 첫 단계는 5절의 처음 실행 때 한다(7번 등 다른 단계보다 먼저).
  - **첫 단계**(5절 2번에서 "Bridge 시작"을 누르기 **전에**, 새 터미널이면 `setopt interactive_comments` 먼저):
    ```sh
    mkdir -m 700 -p ~/agettalk-mac-results
    { ls -lad ~/Library/Application\ Support/AGETTALK; security find-generic-password -s io.initl.agettalk.bridge -a kek-v1; } > ~/agettalk-mac-results/11-keychain.txt 2>&1    # 둘 다 "없음"이어야 첫 실행
    ```
    그다음 "Bridge 시작" → 5절 3번 명령의 출력을 `>> ~/agettalk-mac-results/11-keychain.txt 2>&1`로 덧붙인다(키 항목이 새로 생겼는지).
  - **이미 데이터 폴더나 키 항목이 있으면 첫 단계는 건너뛰고 "건너뜀"이라고 적는다.** 이 확인을 위해 데이터 폴더, 롤백 기록(`AGETTALK Guard`), 키체인 항목 중 **어느 것도 지우거나 옮기지 않는다.** 키 항목을 지우면 데이터를 다시 열 수 없고, 데이터 폴더만 지우거나 바꾸면 롤백 기록과 어긋나 시작이 거부된다(9절 복구가 필요해진다).
  - **다음 단계**(데이터는 그대로): 2절로 **다시 빌드·설치**하고 시작 → "허용" 창이 뜨는지, 창에 나온 이름. 한 번은 **거부**해서 시작이 거부되는지(종료 코드, 창의 문구 사진), 다시 시작해 허용.
- [ ] 12. **GUI를 닫아도 Bridge가 남음**: 창을 닫고(⌘Q) `"$A/agettalk-admin" status > $R/12-status.txt 2>&1`.
- [ ] 13. **SSH에서 거부**: 시스템 설정 → 일반 → 공유 → 원격 로그인을 잠시 켜고, Bridge를 끈 상태에서 `ssh localhost '/Applications/AGETTALK.app/Contents/MacOS/agettalk-bridge; echo exit $?' > $R/13-ssh.txt 2>&1`. `KeyLocked`(키체인이 키를 주지 않음)로 거부되어야 한다. 끝나면 원격 로그인을 끈다.
- [ ] 14. **LaunchAgent**(6절): `install`, `status`, 로그아웃·로그인 뒤 `status`와 `"$A/agettalk-admin" status`, 로그 권한 `ls -la ~/Library/Logs/AGETTALK`(`-rw-------`), `launchctl kill TERM gui/$(id -u)/io.initl.agettalk.bridge` 뒤 `status`의 `last exit code`(0이어야 함), `uninstall`(돌고 있으면 거부되는지), 제거 뒤 데이터 폴더·키체인 항목이 그대로인지. 모두 `$R/14-launchagent.txt`에.
- [ ] 15. **임시 폴더 정리(며칠 뒤)**: 관리 소켓은 macOS가 오래된 파일을 지우는 사용자 임시 폴더에 있다. Bridge를 **4일 이상** 켜 둔 뒤(재부팅 없이):
  ```sh
  { date; ls -la "$(getconf DARWIN_USER_TEMP_DIR)agettalk/"; "$A/agettalk-admin" status; echo "exit $?"; } > $R/15-tempdir.txt 2>&1
  ```
  소켓이 사라져 `status`가 닿지 않으면 꼭 알려 준다(그러면 소켓 위치나 다시 만들기를 바꿔야 한다).
- [ ] 16. **소유권을 무시하는 볼륨 거부**:
  ```sh
  hdiutil create -size 50m -fs APFS -volname AGTOWN ~/agt-own.dmg
  hdiutil attach -owners off ~/agt-own.dmg                     # /Volumes/AGTOWN
  mount | grep AGTOWN > $R/16-owners.txt                       # 괄호 안에 noowners가 보여야 함
  "$A/agettalk-bridge" --data-dir /Volumes/AGTOWN/agettalk-data >> $R/16-owners.txt 2>&1; echo "exit $?" >> $R/16-owners.txt
  hdiutil detach /Volumes/AGTOWN && rm ~/agt-own.dmg
  ```
  `ownership ignored`로 거부(코드 1)되어야 하고 폴더를 만들지 않아야 한다.
- [ ] 17. **`sun_path` 길이(104바이트)**: Bridge가 도는 중에
  ```sh
  for f in "$(getconf DARWIN_USER_TEMP_DIR)"agettalk/*; do p="$(cd "$(dirname "$f")" && pwd -P)/$(basename "$f")"; echo "${#p} $p"; done > $R/17-sun-path.txt
  ```
  숫자가 103 이하여야 한다(시험 `every_spelling_of_a_data_folder_has_one_name`도 3번에 포함).
- [ ] 18. **페어링, 긴급 차단, 종료 코드**: 같은 네트워크를 켜고(7절) 휴대폰 페어링, 휴대폰에서 접속, 관리 프로그램의 긴급 차단과 해제, ‘Bridge 종료’ 뒤 다시 시작했을 때 차단 유지. "Bridge 시작"으로 띄운 Bridge를 `kill -TERM <pid>`로 끝냈을 때 창에 나오는 종료 코드 문구(사진).
- [ ] 19. **방화벽 질문**: 방화벽을 켠 상태에서 같은 네트워크를 켜고 다시 시작 → 질문이 뜨는지(사진). 다시 빌드 뒤 또 뜨는지.
- [ ] 20. **확장 ACL이 홈에 있을 때의 영향 없음**: `ls -lde ~ ~/Library/Application\ Support >> $R/20-home-acl.txt`(홈의 기본 "everyone deny delete"는 상위 폴더라 검사하지 않는다; 시작이 정상인지 함께 적는다).

다 되면 `~/agettalk-mac-results/`와 `~/agettalk-mac-build.txt`를 압축해 보낸다. 압축 파일은 이 계정만 읽을 수 있게 만든다(출력에 경로·계정 이름이 들어 있다): `(umask 077 && tar -czf ~/agettalk-mac-results.tar.gz -C ~ agettalk-mac-results agettalk-mac-build.txt)`. 보낸 뒤에는 지운다. 시험 폴더는 그 뒤 지워도 된다: `rm -rf ~/agettalk-tests ~/agettalk-admin-tests`(남은 것이 있으면 무작위 이름의 시험 폴더뿐이다).

### 2026-12-09 macOS 시험 결과(HEAD 038be68)와 고친 것

macOS 27(Apple Silicon, APFS)에서 Rust 전체 시험을 돌린 결과(Bridge 쪽 1,872개, agettalk-desktop 91개, Flutter 930개, iOS RunnerTests 22개 통과)에서 나온 세 가지를 고쳤다. **Mac에서 다시 돌린 결과는 아직 없다**(아래 "Mac에서 다시 확인"). 이 PC에서 확인한 것은 Windows와 Linux(Docker)뿐이다.

- [ ] 3번 시험 (1) **지워진 기록 폴더**: APFS는 지워진 폴더의 `nlink`를 2로 돌려줘서(`nlink == 0` 판정이 맞지 않음) `a_deleted_folder_is_gone_for_good`이 `Ok(Absent)`로 실패했다. `bridge_os::dir::Dir::is_unlinked()`를 추가했다. macOS는 `F_GETPATH`로 얻은 경로를 `lstat`해 (dev, ino)가 열린 폴더와 같은지 보고, 경로가 없거나 다르면 지워진 것으로 본다. 경로를 얻지 못하면 폴더 안에 임시 이름을 `O_CREAT|O_EXCL`로 만들어 `ENOENT`면 지워진 것으로 본다. Linux는 `nlink == 0`을 그대로 쓴다. `SlotDir::gone()`이 이 함수를 쓴다.
- [ ] 3번 시험 (2) **비밀 입력 시험이 멈춤**: macOS pty는 `TCSAFLUSH`가 출력이 master 쪽에서 다 읽힐 때까지 기다린다(남은 출력은 `ECHONL`의 `\n`). 코드에서 `TCSAFLUSH`를 없앴다: 처음 설정은 `tcsetattr(TCSANOW)` 뒤 `tcflush(TCIFLUSH)`, `Restore::drop`은 `tcflush(TCIFLUSH)` 뒤 `tcsetattr(TCSANOW)`. 출력을 읽어 줄 쪽이 없는 실제 사용에서도 멈추지 않는다. 시험의 `read_until`은 `poll`로 10초 시간 제한을 걸어, 멈추지 않고 실패한다.
- [ ] 3번 시험 (3) **동시 실행 때만 실패**: 시험마다 폴더는 무작위 이름으로 이미 분리돼 있다. 다른 시험이 자식 프로세스를 띄우는 순간 그 자식이 `exec` 전까지 열린 기술자 사본을 쥐어, 방금 푼 `flock`이 잠깐 풀리지 않는 것으로 추정한다(macOS에서 확인한 것은 아니다). 시험 도우미(`store::tests::open`, `acl_unix::tests::locked`와 잠금 해제 확인)가 `InUse`를 최대 10초 다시 시도한다. 제품 코드는 바꾸지 않았다.
- **이 PC에서 확인**: Windows `cargo test -p bridge-storage -p bridge-os` 통과(bridge-storage 383개). Linux(Docker): `bridge-os` 전체(tty 5개 포함)와 `bridge-storage --lib` 315개 통과.
- **Mac에서 다시 확인**(소유자): `cargo test --locked --no-fail-fast -p bridge-os -p bridge-storage`를 `AGETTALK_TEST_ROOT=$HOME/agettalk-tests`로 돌려, 위 시험 네 개(`a_deleted_folder_is_gone_for_good`, tty 세 개와 `tty_restore`)가 통과하고 `bridge-storage --lib`이 동시 실행에서도 통과하는지 본다. macOS 전용 분기(`F_GETPATH`와 임시 파일 대안)는 이 PC에서 컴파일하지 못했다.

### 2026-12-09 macOS 재확인(HEAD 65c017d)과 고친 것

Mac 재확인 결과: 터미널 입력 시험 5개 통과(멈춤 해결), 동시 실행 때 실패하던 3개 통과, 전체 1,971개 통과, agettalk-desktop 시험 통과. 남은 문제 셋을 고쳤다.

- [ ] **`SlotDir::gone()`이 아직 `nlink == 0`을 봄**: 앞선 수정(2d572f8)이 `record/files.rs`를 잘못 바꿔 1행 주석이 깨지고 `gone()`은 그대로였다(Linux·Windows 시험은 이 함수의 macOS 분기를 거치지 않아 놓쳤다). 1행 주석을 되돌리고 `gone()`이 `Dir::is_unlinked()`를 쓰게 했다. Mac에서 `record::` 시험 7개 통과(소유자 확인). Linux(Docker)에서도 같은 7개 통과.
- [ ] **macOS clippy `dead_code`(Windows 전용 코드)**: `apps/desktop/src/autostart.rs`(레지스트리 Run 키)는 Windows에서만 쓰이므로 `mod autostart`와 `ConfigUi::autostart` 필드를 `#[cfg(windows)]`로 묶었다(호출하는 쪽은 이미 `cfg(windows)`). `bridge-storage::db::prepare_next`는 Windows 전용 시험(`record/tests.rs`)에서만 쓰여 `#[cfg(all(test, windows))]`로 묶었다. 결과: 이 PC의 Windows `clippy --workspace --all-targets -D warnings` 통과, Linux(Docker)의 같은 명령도 통과(**`agettalk-desktop` 제외**: 이 Linux 이미지에는 wayland 개발 라이브러리가 없어 빌드되지 않는다). Linux에서 `agettalk-desktop`의 dead_code는 이 PC에서 확인하지 못했다. Mac에서 `cargo clippy --locked --workspace --all-targets -- -D warnings`를 다시 돌려 확인한다.
- [ ] **부하가 클 때만 실패하는 `a_websocket_that_lost_events_is_told_the_gap`**: 기기마다 있는 전송 작업이 대기열의 이벤트를 아직 채널로 옮기는 중이면, 시험이 채널을 비운 뒤 한 번만 `flush_ai_gaps()`를 부르는 순간 채널이 다시 차 있어 `sync.gap`이 가지 못하고, 시험은 다시 부르지 않은 채 10초를 기다렸다. 시험이 채널을 비우고 `flush_ai_gaps()`를 부르는 일을 gap이 올 때까지 시간 제한(10초) 안에서 반복하게 했다. 고정 대기는 쓰지 않는다. 제품 코드는 바꾸지 않았다(제품에서는 다음 이벤트와 ticker가 다시 보낸다). 이 PC에서는 한 번 통과 확인이며, 부하 상황 재현은 하지 않았다.
