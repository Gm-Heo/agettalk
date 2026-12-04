# 설치 및 개발 환경

> 현재 공개 릴리스는 없다. 아래는 개발 빌드 방법이다. 개발 빌드는 **미서명**이며 정식 출시물이 아니다.
>
> **이 개발 빌드는 실제 데이터에 쓰지 않는다.** 복원된 저장소를 거부하지만 복구 명령(4단계)이 아직 없다. generation 2 이상의 예전 개발용 저장소는 열 수 없다. 자세한 내용은 [RECOVERY.md](RECOVERY.md)를 참고한다.

## 요구 도구
- Rust stable (rustup), Windows는 MSVC Build Tools
- Flutter stable (모바일), Android SDK / Xcode

## Bridge
```sh
cargo build --workspace
cargo test --workspace
```

**4단계가 끝나기 전에는 `cargo run -p bridge-daemon`을 실행하지 않는다.** 기본값으로 실제 데이터 디렉터리(`%LOCALAPPDATA%\AGETTALK`)를 쓴다. `--data-dir`로 다른 폴더를 지정해도 롤백 기록은 실제 위치(`HKCU\Software\AGETTALK\Bridge\Rollback`)에 남는다. 동작은 아래의 테스트로 확인한다.


- Bridge는 **Windows와 Linux에서 시작된다.** Linux는 비밀번호 키 파일과 systemd 사용자 서비스로 돌며 설치·운영 순서는 [LINUX-ko.md](LINUX-ko.md)에 있다(실제 기기 확인은 소유자). macOS는 키체인 키와 `.app`·LaunchAgent가 구현되어 있으나 Mac에서 빌드·실행하지 않았다(미검증, [MACOS-ko.md](MACOS-ko.md)).
- Rust 1.89 이상이 필요하다. Windows에서는 SQLCipher를 libtomcrypt와 함께 컴파일하므로 MSVC Build Tools가 필요하다(첫 빌드 약 1분). OpenSSL, perl, nasm은 필요 없다. 다른 OS의 빌드는 확인하지 않았다.
- 데이터 디렉터리는 로컬 고정 NTFS 드라이브에 있어야 하고, 다른 사용자가 접근할 수 없어야 한다. 안전하지 않으면 권한을 바꾸지 않고 시작을 거부한다. 새 폴더는 현재 사용자, SYSTEM, Administrators만 접근할 수 있게 만든다. `D:\Project` 아래의 폴더는 다른 사용자가 바꿀 수 있으므로 거부된다. 거기서 실행한 프로그램으로 외부 접속을 시험하지 않는다.
- 마지막 커밋은 `HKCU\Software\AGETTALK\Bridge\Rollback`에도 기록된다. 출시할 프로그램만 이 위치를 쓰며, 이를 바꾸는 옵션은 없다. 기록 위치가 없거나 잘못되었으면 시작을 거부한다.

### 테스트 설정

테스트 폴더는 환경 변수 두 개로 지정한다. `cargo test --workspace`는 `bridge-admin`도 실행하므로 **둘 다 필요하다.** **둘 다 기본값이 없으며**, 지정하지 않았거나 안전하지 않으면 테스트가 실패한다. C 드라이브나 temp 디렉터리로 자동 전환하지 않는다.

| 환경 변수 | 쓰는 곳 | 조건 |
|---|---|---|
| `AGETTALK_TEST_ROOT` | `bridge-storage`, `bridge-daemon` | 시스템 드라이브가 아닌 로컬 고정 NTFS 드라이브의 루트 바로 아래 폴더. 다른 사용자가 바꿀 수 없어야 하며, 없으면 테스트가 만든다 |
| `AGETTALK_ADMIN_TEST_ROOT` | `bridge-admin` | **미리 만들어 둔** 안전한 D 드라이브 폴더 |

이 프로젝트의 `.work/env.sh`는 두 값을 이미 설정한다(Git Bash에서 `. .work/env.sh`). 직접 설정할 때는 다음과 같이 한다.

```sh
export AGETTALK_TEST_ROOT='D:\agettalk-tests'   # Git Bash
export AGETTALK_ADMIN_TEST_ROOT='D:\agettalk-admin-tests'   # 미리 만들어 둔 폴더
cargo test -p bridge-storage -p bridge-daemon   # 또는 cargo test --workspace (bridge-admin 포함)
```

- **시스템 드라이브는 거부한다.** 폴더를 만들기 전에 확인하며, Windows에 시스템 드라이브를 물어보고 볼륨도 비교한다. 그래서 시스템 볼륨에 다른 드라이브 문자를 붙였거나 시스템 드라이브의 폴더를 `subst`로 연결해도 거부한다. 저장소의 경로 검사는 다른 `subst` 드라이브와 경로 중간의 junction, 링크, 마운트된 폴더도 거부하며, 그 안에는 아무것도 만들지 않는다. **알아내지 못하는 경우:** 시스템 드라이브와 같은 디스크의 다른 파티션, 시스템 드라이브에 있는 파일로 만든 가상 디스크(VHD). 실제 `subst`와 마운트된 폴더로는 시험하지 않았고, 볼륨 비교는 정해 둔 값과 이 PC의 실제 드라이브로 시험했다. 이 설명은 `bridge-admin`의 검사에는 해당하지 않는다.

- 로컬 고정 NTFS 드라이브의 루트 바로 아래에 있는 폴더를 지정한다. 폴더가 없으면 테스트가 다른 사용자가 접근할 수 없는 권한으로 만든다. 다른 사용자가 바꿀 수 있는 폴더(예: 이 PC의 `D:\Project` 아래), 시스템 temp 디렉터리, 링크나 junction을 거치는 경로는 거부된다. 경로에 `AGETTALK`라는 이름의 폴더가 있어도 거부된다.
- 테스트마다 무작위 이름의 폴더와 레지스트리 키(`HKCU\Software\AGETTALK-Test-<무작위 32자리 16진수>`)를 쓰고, 끝나면 **정확히 그 이름만** 지운다. 실제 데이터(`%LOCALAPPDATA%\AGETTALK`)와 `HKCU\Software\AGETTALK`는 쓰지 않는다. 별도 프로세스를 쓰는 테스트에는 폴더를 명시적으로 전달한다.
- 테스트가 강제로 종료되면 폴더와 키가 남을 수 있다. 다른 테스트가 이것을 추측해서 지우지는 않는다. 실행 중인 테스트가 없는지 확인한 뒤, 이름이 위 형식과 정확히 일치하는 것만 직접 지운다.
- 이 설정과 도우미(`bridge-storage/src/test_support.rs`)는 `test-hooks`에만 있으며 출시 빌드에는 들어가지 않는다.
- 다른 crate의 일부 테스트(예: `bridge-security`의 경로 시험)는 아직 `TEMP`를 쓴다. 저장소를 열지는 않지만, C 드라이브를 쓰지 않으려면 `TEMP`와 `TMP`도 다른 드라이브로 지정한다(`.work/env.sh`가 설정함).
- `bridge-daemon`의 테스트는 실제 프로세스를 실행해 정상 종료, 강제 종료, 패닉, 시작 실패, Ctrl-C를 확인한다. 이 프로세스들도 시험용 폴더와 키만 쓰며, 시험에서 종료하는 것은 자신이 시작한 프로세스뿐이다.

### 같은 네트워크의 휴대폰 (선택)

기본 Bridge는 이 PC 안(127.0.0.1)에서만 받는다. 집 Wi-Fi의 휴대폰을 쓰려면 관리 GUI의 [네트워크] 화면에서 켜고 이 PC의 사설 주소를 골라 저장한 뒤 Bridge를 다시 시작한다. 설치 프로그램과 Bridge는 Windows 방화벽·공유기 설정을 바꾸지 않는다. 처음 시작할 때 방화벽 창이 뜨면 **"개인 네트워크"만** 허용한다. 자세한 조건과 한계: [NETWORK.md](NETWORK.md).

## 모바일
```sh
cd apps/mobile && flutter pub get && flutter test && flutter run
```

## 플랫폼별 실행 형태 (계획)
- Windows: 로그인 시 자동 실행 + 트레이. 관리자 권한 불필요.
- macOS(구현, S10, 미검증): `AGETTALK.app`의 관리 GUI에서 "Bridge 시작", 로그인 자동 시작은 LaunchAgent(`launch-agent.sh install`). 메뉴 막대 아이콘은 미룸(D4). [MACOS-ko.md](MACOS-ko.md).
- Linux(구현, S9): `systemctl --user enable --now agettalk-bridge` 뒤 SSH에서 `agettalk-admin unlock-keys`, 관리는 `agettalk-admin ...`. 부팅 시작은 `loginctl enable-linger`. GUI·트레이 없음. [LINUX-ko.md](LINUX-ko.md).
