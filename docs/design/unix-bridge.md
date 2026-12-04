<!-- 2026-12-04, architect 에이전트의 설계를 그대로 옮김. 읽기 전용 분석이며 아직 구현·검증하지 않았다. -->

# AGETTALK Bridge macOS·Linux 지원 설계 (읽기 전용 분석, 2026-12-04)

파일 수정, 빌드, 실행은 하지 않았습니다. 2026-12-04 조정자 메시지(Linux는 화면 없는 헤드리스 PC, Mac은 Apple Silicon arm64)를 반영했습니다.

**핵심 결론**
- 지금 Windows가 아닌 곳에서는 네 곳이 막혀 있어 Bridge가 시작하지 않습니다: 키 보호, 데이터 폴더 검사·잠금, HKCU 롤백 기록, 관리 IPC.
- 이 넷은 모두 이미 trait이나 stub 경계 뒤에 있습니다. 그래서 Windows 코드를 거의 건드리지 않고 Unix 구현을 옆에 붙일 수 있습니다.
- 예외가 하나 있습니다. `record.rs`는 레지스트리 I/O와 판단 로직이 섞여 있어 리팩터링이 필요합니다. Windows에 가장 큰 위험이 있는 곳입니다.

---

## 1. Windows 전용 지점과 Unix 대체

### bridge-storage

| # | 위치 | 지금 | Unix 대체 |
|---|---|---|---|
| W1 | `crates/bridge-storage/src/protect.rs:66-75` `platform_protector` | DPAPI. 그 밖에는 `Unsupported` | `WrappedKek` 보호기(AES-256-GCM, ring)를 둡니다. KEK는 다음에서 얻습니다: **macOS Keychain**, **Linux 비밀번호 키 파일(Argon2id)**. §2.1 |
| W2 | `crates/bridge-storage/src/lib.rs:30-49` | `acl`, `record`, `test_support`, `Recovery` 재수출이 `cfg(windows)` | `acl_unix`와 기록 파일 백엔드를 추가하고 cfg를 플랫폼별로 나눕니다 |
| W3 | `store.rs:64-69, 168-174, 331-560, 887-899`(`open_checked`가 Unsupported), `905-1105`(`inspect`, `finish_start`가 windows) | 시작·판단·커밋 흐름 전체가 Windows에서만 컴파일됨 | 흐름 자체는 플랫폼과 무관합니다. `#[cfg(windows)]`를 걷어내고 `CheckedDir`, `RecordStore`만 플랫폼별 타입으로 바꿉니다. `store.rs:544-560`의 빈 `RecordStore`는 삭제합니다 |
| W4 | `acl.rs` 전체(1166줄: SDDL/DACL, 볼륨 GUID, reparse, `PathId::of`) | NTFS ACL 검사, 보호 DACL로 생성 | 새 `acl_unix.rs`가 같은 API를 냅니다(`CheckedDir::prepare/lock/path_id`, `LockedDir::check_contents`, `VerifiedDir::{layout,recheck}`, `DirError`). 규칙은 §2.2. `Layout` 판정(`acl.rs:1043-1050`의 match)은 순수 함수라 공용 모듈로 옮깁니다 |
| W5 | `fsutil.rs:62-165` Windows 구현. `167-184`는 Unsupported | `MoveFileExW(WRITE_THROUGH)`, share-mode-0 잠금 | `durable_rename`: 기존 파일을 덮어쓰지 않아야 할 때는 Linux `renameat2(RENAME_NOREPLACE)`, macOS `renamex_np(RENAME_EXCL)`(디렉터리 `store.init→store`에도 필요), 그다음 부모 디렉터리 fsync. `DirLock`: `openat(O_NOFOLLOW\|O_CLOEXEC)`과 `flock(LOCK_EX\|LOCK_NB)` |
| W6 | `fsutil.rs:21-38` `write_new`, `replace`(`File::create`) | Windows에서는 DACL이 상속되어 문제없음 | Unix에서는 umask에 따라 0644가 될 수 있고, 그러면 자기 권한 검사에 걸립니다. 파일은 `OpenOptionsExt::mode(0o600)`, 폴더는 `DirBuilderExt::mode(0o700)`로 명시합니다(`store.rs:1519`의 `create_dir` 포함) |
| W7 | SQLite가 만드는 `bridge.db`와 journal | 기본 권한 0644 & ~umask | `third_party/libsqlite3-sys/build.rs`에서 Unix일 때 `-DSQLITE_DEFAULT_FILE_PERMISSIONS=0600`를 넣습니다. journal은 DB와 같은 모드를 따릅니다. systemd unit에도 `UMask=0077`을 둡니다(이중 방어) |
| W8 | `record.rs`(1960줄). `69-72`와 `1632-1958`의 `reg` 모듈, `RegFlushKey`, `REG_BINARY` 판정(`1216`) | HKCU의 `A`/`B` 값, set 후 flush | 슬롯 백엔드 trait(`flush/read/set/delete/check_permissions`)을 뽑아냅니다. Windows는 지금의 `reg`, Unix는 파일 슬롯입니다. 판단 로직(`decide`, `decode`, 순서 규칙)은 그대로 둡니다. §2.3 |
| W9 | `store.rs:131-137` `record_root`(HKCU 경로 문자열), `daemon config.rs:132` `RECORD_ROOT` | 레지스트리 키 | Unix에서는 절대 디렉터리 경로입니다. `RecordRoot::parse`를 플랫폼별로 두고, `test-hooks` 빌드는 테스트 표식이 있는 경로만 받습니다 |
| W10 | `test_support.rs`, `record/tests.rs`, `acl/tests.rs`, `store/tests.rs`의 `cfg(windows)` | 격리된 HKCU 루트 | Unix 테스트 지원은 임시 디렉터리로 된 기록 루트를 씁니다. 판단 로직 테스트는 백엔드와 무관하게 다시 씁니다 |

### bridge-admin

| # | 위치 | 지금 | Unix 대체 |
|---|---|---|---|
| W11 | `transport/mod.rs:84-87` 재수출, `656-737` `unsupported` 모듈 | Windows에서만 pipe | 새 `transport/unix.rs`가 같은 공개 API(`AdminTarget`, `AdminListener{bind,usable_instances,monitor,accept}`, `HealthMonitor::health`, `PendingConn::verify_after_first_read`, `connect`, `os_random`)를 구현합니다. tokio `UnixListener`/`UnixStream`을 씁니다. §2.4 |
| W12 | `transport/mod.rs:566-580` `PipeReader`의 `ERROR_PIPE_NOT_CONNECTED` | 이미 `cfg!(windows)`로 갈림 | Unix에서는 그대로 EOF로 처리됩니다. 변경 없음 |
| W13 | `transport/windows.rs`(3823줄)와 `windows_*_tests.rs` 6개 | overlapped I/O, 임퍼소네이션 | 손대지 않습니다. Unix 쪽은 대략 600~900줄이면 됩니다 |
| W14 | `process_token.rs:241-262` `AllowedProcess{user: Sid}`, `check_current_process` | 승격, IL, AppContainer, RID 500, restricted SID 거부 | `AllowedProcess`의 사용자를 플랫폼 중립 `UserId`(Windows는 `Sid`, Unix는 `uid_t`)로 바꿉니다. Unix 정책은 `uid==0`, `euid==0`, `uid!=euid`, `gid!=egid`를 거부합니다(root와 setuid 금지). `user()`는 `process_token.rs:229-238`의 doc test에서만 쓰입니다 |
| W15 | `bridge-admin/tests/common/test_dir.rs`, `tests/locked_versions.rs`의 cfg | Windows 전용 | Unix 테스트 디렉터리를 만들고, 의존성을 추가하면 고정 버전 목록도 갱신합니다 |

### bridge-daemon

| # | 위치 | 지금 | Unix 대체 |
|---|---|---|---|
| W16 | `config.rs:136-142` `default_data_dir`(Windows만 `Some`), `bridge-admin-cli/src/lib.rs:27-29`, `apps/desktop/src/main.rs:39-57` | `%LOCALAPPDATA%\AGETTALK`를 세 곳에서 따로 계산 | 한 곳(예: `bridge_admin::paths`)으로 모읍니다. Linux: `$XDG_DATA_HOME/agettalk`(기본 `~/.local/share/agettalk`). macOS: `~/Library/Application Support/AGETTALK`. 기록과 키: Linux `$XDG_STATE_HOME/agettalk/`, macOS `~/Library/Application Support/AGETTALK Guard/`. 환경 변수는 절대경로일 때만 받습니다 |
| W17 | `exit.rs:122-146` `terminate` | Windows는 `TerminateProcess`. Unix는 `std::process::exit` | **Unix에서 `exit`는 SQLCipher의 atexit 핸들러를 돌립니다.** 모듈 설명(`exit.rs:13-16`)이 경고한 바로 그 문제입니다. `libc::_exit(code)`로 바꿉니다 |
| W18 | `exit.rs:523-561` `console::register`(Unix는 아무것도 안 함), `main.rs:976-990` | SIGTERM이 Ctrl-C처럼 `console.quit()`로 갑니다. 저장되지 않은 항목이 있으면 끝나지 않고, systemd가 결국 SIGKILL을 보냅니다 | SIGTERM과 SIGHUP을 `CloseEnd`(정상 종료, 제한 시간 뒤 코드 5)로 옮깁니다. 런타임이 멈춰도 동작하도록 `signal-hook-registry`(이미 Cargo.lock에 있음)와 self-pipe, 전용 스레드를 씁니다. **신호 마스크로 막는 방식은 쓰지 않습니다**(자식 CLI가 막힌 마스크를 물려받기 때문). 등록은 `main`의 맨 처음, 런타임을 만들기 전에 합니다. 제한 시간 숫자는 결정 사항 D5 |
| W19 | `main.rs:16-17`(`mod recover`가 windows), `1115-1147` `recover_main`, `recover.rs:118-150` | Windows만 | W3, W8 뒤에 `cfg` 제한을 풉니다. 문구의 "레지스트리 키·DPAPI"는 플랫폼별로 나눕니다(`recover.rs:279`) |
| W20 | `netif.rs:20-114`(GetAdaptersAddresses), `115-121`(빈 목록) | Windows만 | `getifaddrs`(libc)를 씁니다. `IFF_UP`이고 loopback이 아닌 것만 고르고, 걸러내기는 기존 `is_lan_bindable` 그대로 |
| W21 | `rooms/files.rs:37-60, 122-150` `read_owner_file` | Windows는 모든 상위 폴더를 열어 붙잡고 reparse를 거부합니다. Unix는 마지막 이름의 symlink만 거부 | Unix 규칙: `canonicalize(path) == path`(상위 어디에도 링크 없음), `O_NOFOLLOW\|O_NONBLOCK`으로 열기, 연 핸들의 `fstat` dev/ino가 canonical 경로와 같아야 함, 일반 파일, 크기 제한. 폴더를 붙잡는 Windows 방식(이름 바꾸기 방지)은 Unix에 없습니다. 같은 사용자 범위라 한계로만 적습니다 |
| W22 | `main.rs:181, 1818-1824`, `exit.rs:278-320`, `bridge.rs:2205`의 "console window / Windows" 문구 | Windows 표현 | 플랫폼별 문구로 나눕니다(SIGTERM, 로그아웃, 시스템 종료) |
| W23 | `build.rs`(daemon, cli, desktop) | `msvc`일 때만 `.res`를 링크 | 변경 없음 |

### 기타 crate와 GUI

| # | 위치 | 지금 | Unix 대체 |
|---|---|---|---|
| W24 | `bridge-security/src/safe_path.rs:158-268`(Windows), `270-320`(Unix 구현 있음), Unix 테스트 `577` | 이미 Unix 구현과 테스트가 있지만 실행된 적 없음 | Linux 컨테이너에서 실행합니다. macOS의 대소문자 무시 APFS는 미검증으로 표시합니다 |
| W25 | `bridge-pty/src/session.rs:214` | ConPTY DSR 응답기는 Windows만 | Unix 변경 없음. `tests/pty_session.rs`를 Linux에서 실행합니다(bash/zsh) |
| W26 | `apps/desktop/src/launch.rs:35`(`agettalk-bridge.exe`), `52-66` `plain()`(`\\?\`), `111-125` 생성 플래그, 오류 740과 NTSTATUS 매핑 | Windows | 파일 이름은 `cfg`로 나눕니다(`.app/Contents/MacOS/agettalk-bridge`). `CommandExt::process_group(0)`. 종료 코드는 신호 번호로 매핑합니다 |
| W27 | `apps/desktop/src/main.rs:61-87` MessageBox, `fonts.rs:3-28`(`malgun.ttf`, `gulim.ttc`) | Windows 글꼴 | macOS는 `/System/Library/Fonts/AppleSDGothicNeo.ttc`(index 0). 메시지는 stderr(이미 구현됨) |
| W28 | `admin-view/src/text.rs:63, 80, 272, 1149, 2257, 2278, 2304, 2395`, `admin-view/src/exit.rs:6, 30` | `%LOCALAPPDATA%`, Windows 방화벽, 오류 740, `STATUS_STACK_BUFFER_OVERRUN` | CLI도 이 문구를 씁니다. 상수를 `cfg`로 나누되 Windows 문자열은 글자 하나도 바꾸지 않습니다 |
| W29 | `installers/unix-bridge.sh:1-45` | 기본은 exit 2, 미지원 압축 파일 | §5 패키징으로 바꿉니다 |

### 의존성과 Cargo

**SQLCipher (`third_party/libsqlite3-sys/build.rs:200-280`)**
- Windows가 아니면 upstream 동작을 그대로 탑니다. Linux는 동적 `libcrypto`를 링크해서 빌드 때 `libssl-dev`, 실행 때 OpenSSL이 필요합니다. macOS는 `OPENSSL_DIR`가 없으면 CommonCrypto입니다.
- **권장:** 조건을 "OpenSSL을 명시적으로 요청하지 않으면 libtomcrypt"로 바꿔 모든 OS가 libtomcrypt를 쓰게 합니다. `advapi32` 링크는 Windows만 둡니다. Unix일 때 `SQLITE_DEFAULT_FILE_PERMISSIONS=0600`도 넣습니다.
- 이유: 검토할 provider가 하나로 줄고, 헤드리스 Linux와 Docker에 OpenSSL이 필요 없습니다.
- ADR-0004의 RNG 주의는 그대로 남습니다. Unix에서는 `/dev/urandom`이 실패하면 `_rng_ansic`로 넘어갑니다.
- `AGETTALK_PATCH.md`를 갱신합니다.

**eframe (`apps/desktop/Cargo.toml`, `glow`만)**
- macOS에서는 그대로 컴파일될 것으로 봅니다.
- Linux에서는 winit에 `x11`/`wayland` feature가 없어 **컴파일되지 않습니다.** Linux는 헤드리스라 GUI를 빌드하지 않습니다(결정 사항 D4). desktop은 이미 `default-members` 밖에 있습니다.

**ring, russh(ring), mysql_async, tokio-postgres, oracledb(vendored), portable-pty(nix)**
- Linux와 macOS 모두 지원하는 crate입니다. C 컴파일러만 있으면 됩니다.

**새 직접 의존성 (승인 필요, D3)**
- `argon2 =0.6.0`: 이미 `ssh-key` 경유로 Cargo.lock에 있습니다. 순수 Rust(RustCrypto).
- `security-framework`(macOS 전용, 최신 3.7.0, MIT/Apache): Security.framework에 대한 FFI 바인딩입니다. C 빌드는 없고 링크만 합니다. 순수 Rust는 아닙니다.
- `signal-hook-registry`: tokio 경유로 Cargo.lock에 있습니다.
- `libc =0.2.191`: bridge-security가 Unix에서 이미 씁니다. bridge-storage, bridge-admin, bridge-daemon에 추가합니다.
- `rustix`(안전한 API)는 쓰지 않습니다. 새 직접 의존성이기 때문입니다. 대신 Windows 코드와 같은 방식으로 `#[allow(unsafe_code)]`와 `SAFETY` 주석을 단 libc 래퍼를 씁니다.

**Secret Service**
- 이번 범위에서 제외합니다(헤드리스). 나중에 붙일 때는 `secret-service`(zbus. zbus는 이미 GUI 의존성으로 lock에 있음)를 씁니다.

**새 crate `crates/bridge-os` 권장**
- 내용: Unix 시스템 호출을 모은 작은 crate입니다. 의존성은 `libc`, 그리고 macOS에서만 `security-framework`입니다. **C 빌드 의존성이 없어야 합니다.**
- 이유: ring이나 SQLCipher가 없어서 Linux 컨테이너에서 `cargo check/clippy --target aarch64-apple-darwin -p bridge-os`가 SDK 없이 돌아갑니다. 즉 Mac 전용 FFI를 여기서 컴파일 검사할 수 있습니다.

---

## 2. 보안 설계

### 2.1 키 보호

**공통 핵심 (플랫폼 무관, Windows에서도 테스트 가능)**
- `WrappedKek`가 `KeyProtector`를 구현합니다.
- blob 형식: `AGTWRP01 | nonce(12) | AES-256-GCM(KEK, aad="AGETTALK/bridge-storage/v1/<purpose>", secret)`.
- 다른 용도로 풀기, 변조, 다른 KEK는 모두 인증 실패로 거부됩니다. DPAPI 테스트(`protect.rs:171-191`)와 같은 성질을 이 PC에서 시험할 수 있습니다.
- KEK는 사용자당 하나(32바이트, `getrandom`)이고 프로세스 수명 동안 메모리에 둡니다(Zeroizing).

**macOS: Keychain**
- 로그인 키체인의 generic password에 KEK를 둡니다(service `io.initl.agettalk.bridge`, account `kek-v1`).
- 레거시 키체인은 iCloud와 동기화되지 않습니다.
- `ItemNotFound`일 때만 새로 만듭니다(`SecItemAdd`가 중복이면 거부). 사용자가 거부했거나, 상호작용이 불가능하거나(SSH), 잠겨 있으면 모두 `KeyLocked`로 시작을 거부합니다.
- 새 KEK로 기존 store를 열면 key/record를 풀지 못해 거부됩니다. 그래서 고아 store나 새 identity가 생기지 않습니다(fail-closed).
- **(S2 리뷰 후 추가, 2026-12-04) S5 전까지 macOS의 `platform_protector()`는 Linux처럼 `Unsupported`로 거부하고 Keychain을 전혀 부르지 않습니다.** store가 열리지 않는 시작이 Keychain 항목만 새로 남기면 안 되기 때문입니다. Keychain 코드(`protect.rs`의 `keychain`, `bridge_os::keychain`)는 그대로 둡니다. **S5에서 항목 생성은 빈 데이터 폴더(첫 실행)일 때만 허용합니다.** 기존 store가 있는데 항목이 없으면 새로 만들지 않고 시작을 거부합니다.
- 한계:
  - 미서명 빌드는 다시 빌드할 때마다 cdhash가 바뀌어 "허용" 창이 다시 뜹니다.
  - 같은 사용자가 허용한 프로세스와 Migration Assistant 이전은 범위 밖입니다(DPAPI와 같은 수준).
  - 데이터 보호 키체인은 서명과 entitlement가 필요해 쓸 수 없습니다.

**Linux(헤드리스): 비밀번호로 잠근 키 파일. 평문 대체는 없음**
- 위치: `$XDG_STATE_HOME/agettalk/bridge-key`. 폴더 0700, 파일 0600, 소유자 uid, nlink 1, 링크 없음. 데이터 폴더와 같은 검사기로 확인합니다.
- 형식: `AGTKEK01 | kdf=argon2id | m_kib,t,p | salt16 | nonce12 | GCM(Argon2id(pass), KEK, aad=헤더 전체)`.
- 기본 매개변수는 m=64 MiB, t=3, p=1입니다. 헤더에 저장하므로 나중에 올릴 수 있습니다.
- 비밀번호는 최소 12자입니다.
- 명령:
  - `agettalk-bridge init-key`: TTY에서 두 번 입력. 파일이 이미 있으면 거부.
  - `agettalk-bridge change-passphrase`: KEK를 다시 감싸기만 합니다.
- 키 파일이 없으면 데몬은 "init-key 먼저"라고 안내하고 시작을 거부합니다. 조용히 만들지 않습니다.

**systemd에서의 잠금 해제 흐름 (기본은 자동 시작 + 수동 잠금 해제)**
1. 부팅하면 linger 상태의 user unit이 `agettalk-bridge`를 시작합니다. stdin이 TTY가 아니므로 데몬은 store를 열기 전에 **잠금 해제 소켓**만 엽니다. 위치: `$XDG_RUNTIME_DIR/agettalk/<경로해시>.unlock`(폴더 0700).
2. 이 상태에서는 네트워크도 관리 IPC도 열지 않으므로 아무것도 서비스하지 않습니다.
3. 소유자가 SSH로 `agettalk-admin unlock-keys`를 실행합니다. 이름은 기존 `unlock --epoch`(긴급 차단 해제)와 겹치지 않게 했습니다.
4. 클라이언트가 소켓 폴더의 소유자와 0700을 확인하고 연결합니다. 이어 `peer_cred().uid == 내 uid`를 확인한 뒤에만 비밀번호를 보냅니다.
5. 데몬도 연결한 쪽의 uid를 확인합니다. 받은 비밀번호로 Argon2를 돌려 KEK 복호화를 시도합니다.
   - 틀리면 1초 지연 뒤 계속 기다립니다.
   - 맞으면 OK를 답하고, 소켓을 닫고 unlink한 뒤, 평소의 시작(`Store::open`, 관리 IPC, 네트워크)으로 넘어갑니다.
6. 프로토콜은 작은 고정 형식입니다(`AGTUNL01 | len | pass ≤1024B` → 코드 1바이트). 관리 프로토콜과는 따로 두고, 비밀번호 버퍼는 zeroize합니다.
- 터미널에서 직접 실행하면 TTY에서 echo 없이 입력받습니다(libc termios).
- `agettalk-admin status`는 관리 소켓이 없고 unlock 소켓만 있으면 "잠금 해제 대기 중"이라고 표시합니다.

**A10 장단점 (문서화)**

| 모드 | 보호 | 단점 |
|---|---|---|
| (a) 기본: 수동 해제 | 디스크나 백업을 가져가도 비밀번호 없이는 못 엶 | 재부팅할 때마다 SSH로 잠금 해제해야 함. 그 전에는 모바일 접속 불가 |
| (b) 나중 선택: TPM2 무인 해제 (`systemd-creds --user`, `LoadCredentialEncrypted`) | 디스크 탈취는 막음 | 같은 PC를 부팅한 사람이나 같은 사용자 코드에는 무력. systemd 256 이상 필요 |
| (c) 비밀번호 없는 키 파일 | 사실상 평문 | 제공하지 않음 |

- 같은 사용자의 악성 코드는 (a)에서도 해제 순간을 가로챌 수 있습니다. 범위 밖입니다.
- 오프라인 추측 공격에 대한 강도는 비밀번호 강도와 Argon2 비용에 달려 있습니다.
- 비밀번호를 바꿔도 예전 키 파일 사본과 예전 비밀번호로는 같은 KEK가 풀립니다. KEK 교체는 나중 과제입니다.

### 2.2 데이터 폴더 권한 검사 (`acl_unix.rs`, Windows F2의 의도와 같은 것)

- 절대경로만 받습니다. `/`부터 아래로 각 구성요소를 `openat(O_NOFOLLOW|O_DIRECTORY)`로 열어 **연 핸들을 fstat**합니다. 링크는 따라가지 않고 거부합니다.
- 상위 폴더 조건: 소유자가 root 또는 내 uid. group/other 쓰기 권한이 있으면 거부합니다. 단 sticky 비트가 있고 root 소유인 폴더는 허용합니다. 이렇게 해야 "다른 계정이 다음 이름을 바꿔치기할 수 없다"는 Windows 규칙과 같아집니다.
- 데이터 폴더와 그 안의 모든 항목: 소유자는 내 uid, `mode & 0o077 == 0`(다른 계정은 읽기도 불가), 파일은 일반 파일이고 nlink 1, 하위 폴더는 `store`와 `store.init`만 허용합니다.
- 새로 만들 때는 처음부터 0700/0600으로 만듭니다. 기존의 느슨한 권한은 고치지 않고 거부합니다(Windows와 같음).
- 로컬 파일시스템만 받습니다: Linux는 `statfs`의 f_type이 NFS, CIFS, SMB2, 9P, FUSE이면 거부하고, macOS는 `MNT_LOCAL`이어야 합니다.
- Linux POSIX ACL: 모드의 group 비트가 0이면 mask가 0이라 실제 효력이 없습니다. 모드 검사로 충분합니다.
- **macOS 확장 ACL**은 모드 비트와 상관없이 효력이 있습니다. 데이터 폴더와 그 안의 항목에 확장 ACL이 있으면 거부합니다(`acl_get_fd_np`, Mac 전용 FFI). 상위 폴더의 ACL은 검사하지 않습니다. 이것은 한계로 적습니다(`~`에는 기본으로 "everyone deny delete"가 붙어 있음).
- PathId = SHA-256(`"agettalk-data-dir-unix-v1\0"` ‖ realpath 바이트).
- 단일 인스턴스: 확인된 폴더 fd 기준으로 `openat(bridge.lock, O_NOFOLLOW|O_CLOEXEC, 0600)`을 열고 `flock(LOCK_EX|LOCK_NB)`을 겁니다. 프로세스가 죽으면 커널이 풀고, CLOEXEC라서 PTY 자식에게 넘어가지 않습니다. 잠금 파일의 dev/ino가 목록에 있는 그 파일인지도 확인합니다(Windows의 `LockNotListed`와 같은 역할).

### 2.3 레지스트리 없는 롤백 기록

- 위치: `<guard root>/rollback/<path id hex>/A`, `.../B`. guard root는 데이터 폴더 밖이며 같은 권한 검사를 받습니다.
- "set 후 flush" 의미 그대로 매핑합니다: 임시 파일에 쓰기 → `sync_all` → `rename`(덮어쓰기) → 슬롯 폴더 fsync. macOS의 `sync_all`은 std가 `F_FULLFSYNC`를 씁니다.
- 열 때는 슬롯 폴더와 두 파일을 fsync한 뒤 읽습니다(Windows `OpenFlush`의 대응).
- `.tmp`가 남아 있으면 무시하되 지우지는 않습니다.
- 값 형식(`AGTREC01`, checksum, `KeyPurpose::RollbackRecord`로 보호)과 `decide`, A/B 교대, FORGET 삭제 순서는 Windows와 같은 코드를 씁니다.
- **솔직한 한계:**
  - 같은 사용자와 root는 파일을 고칠 수 있습니다.
  - Time Machine, 홈 전체 백업, btrfs/zfs 스냅샷, VM 이미지처럼 **데이터 폴더와 기록이 함께 돌아가는 복원은 탐지하지 못합니다.** HKCU(NTUSER.DAT)의 한계와 같은 종류이고, Unix에서는 홈 단위 백업이 흔해서 더 자주 해당됩니다.
  - 데이터 폴더만 예전 사본으로 바꾸는 경우만 탐지합니다.
  - 정전 시험은 하지 않았습니다. Linux의 ext4 `data=ordered`와 디렉터리 fsync 동작에 의존합니다.

### 2.4 관리 IPC: Unix 도메인 소켓

- 경로:
  - Linux: `$XDG_RUNTIME_DIR/agettalk/admin-<hash>.sock`. `XDG_RUNTIME_DIR`가 없거나 소유자·0700이 아니면 거부하고 `/tmp`로 대체하지 않습니다.
  - macOS: `confstr(_CS_DARWIN_USER_TEMP_DIR)`/agettalk/. `sun_path` 104바이트 제한을 넘지 않게 hash는 32 hex로 자릅니다.
  - hash는 기존 데이터 폴더의 (dev, ino)와 uid로 만듭니다. Windows pipe 이름이 폴더 ID에서 나오는 것과 같습니다.
- 서버:
  - store를 연 뒤(=flock을 쥔 뒤) bind합니다. 순서는 `daemon/src/admin/mod.rs:290`과 같습니다.
  - 남은 소켓은 "우리 uid 소유 소켓이고 connect가 ECONNREFUSED"일 때만 unlink합니다. 잠금을 쥐고 있으므로 경쟁이 없습니다.
  - bind는 umask 077 아래에서 해서 소켓을 0600으로 만듭니다.
- 연결한 쪽 확인: tokio `UnixStream::peer_cred()`(Linux `SO_PEERCRED`, macOS `getpeereid`)에서 uid가 내 uid와 같아야 합니다. root 연결은 uid가 달라서 자동으로 거부됩니다.
  - Unix 자격 증명은 connect 시점에 고정됩니다. 그래서 **첫 바이트를 읽기 전에** 확인할 수 있습니다. Windows에서 임퍼소네이션 때문에 생긴 "누가 마지막 바이트를 썼나" 경쟁(A6)이 없습니다.
  - API 이름(`verify_after_first_read`)은 유지하고, Unix에서는 확인을 먼저 한다고 문서에 적습니다.
  - PID는 쓰지 않습니다(Windows 원칙과 같음).
- 클라이언트의 서버 확인: 쓰기 전에 소켓 폴더를 lstat해서 내 uid 소유이고 0700인지 보고, 연결 뒤 `peer_cred().uid == 내 uid`를 확인합니다. Windows의 "쓰기 전 pipe 소유자 확인"과 같은 역할입니다.
- 용량: 연결 수를 세마포어로 제한해 `PIPE_INSTANCES=16`, `MAX_CONTROL_CONNECTIONS=5`의 의미를 유지합니다. 나머지는 LockNow 같은 첫 프레임용입니다. `HealthMonitor`는 accept 루프가 살아 있는지와 남은 자리로 계산합니다.
- 한계:
  - AppContainer나 low IL에 해당하는 일반적인 Unix 수단이 없습니다. flatpak, snap 같은 같은 uid 샌드박스가 소켓을 볼 수 있으면 접속할 수 있습니다. macOS App Sandbox 앱은 기본적으로 막힙니다.
  - 같은 사용자의 악성 코드는 범위 밖입니다(기존 문서와 같은 문장).
- 프로세스 정책: §1 W14.

### 2.5 단일 인스턴스

데이터 폴더의 `flock`이 유일한 보증입니다(§2.2). **S9 변경(S7 리뷰):** 잠금 해제 대기에도 잠금을 둡니다. 대기하는 데몬은 소켓을 만들기 전에 `$XDG_RUNTIME_DIR/agettalk/unlock-<16자리>.lock`을 `flock`으로 쥐며, 같은 데이터 폴더의 두 번째 시작은 첫 번째의 소켓을 지우지 않고 `AlreadyWaiting`(코드 1)으로 끝납니다. 잠금 파일은 지우지 않습니다(tmpfs). 해제 뒤에는 지금처럼 데이터 폴더의 잠금이 다시 보증합니다.

---

## 3. 소유자 결정 (짧게)

| # | 결정 | 권장 |
|---|---|---|
| D1 | Linux 기본 잠금 해제 방식 | **자동 시작 + 부팅마다 SSH로 `agettalk-admin unlock-keys`.** TPM2 무인 해제는 나중에 별도 선택(경고 후 켜기). 비밀번호 없는 키 파일은 제공하지 않음. ADR-0004 149행의 방향과 같음 |
| D2 | SQLCipher 암호 provider | **세 OS 모두 libtomcrypt**(OpenSSL과 CommonCrypto는 쓰지 않음) |
| D3 | 새 직접 의존성 | `argon2 =0.6.0`(이미 lock에 있음), `security-framework 3.7.x`(macOS 전용), `signal-hook-registry`(lock에 있음), `libc`를 storage/admin/daemon에 추가. 승인 권장 |
| D4 | Linux GUI, macOS 메뉴바 | Linux GUI는 빌드하지 않음(헤드리스). macOS 메뉴바는 Windows 트레이(B2, tray-icon 승인 필요)와 함께 미루고, 지금은 창 GUI와 LaunchAgent만. 접근성·화면 기록(TCC)은 PC 제어 기능(I2/I3)이 생길 때 |
| D5 | Unix에서 SIGTERM 뒤 정상 종료 유예 | Windows의 4초(OS 제약) 대신 **20초**. systemd `TimeoutStopSec=30`, launchd `ExitTimeOut=30`. Windows 값은 바꾸지 않음 |

---

## 4. 구현 순서 (각각 senior-coder 한 세션 분량)

표기: [여기] = 이 PC의 Windows나 Docker Linux에서 검증. [소유자] = 실제 기기에서 검증. [Mac 필요] = Mac 없이는 실행 확인 불가.

**S0. Linux 빌드 기반과 검사 환경** (implementer. 단 build.rs 패치는 senior 리뷰)
- 파일: `third_party/libsqlite3-sys/build.rs`와 `AGETTALK_PATCH.md`(libtomcrypt 전 OS, `SQLITE_DEFAULT_FILE_PERMISSIONS=0600`), `scripts/linux-check.sh`와 Dockerfile(신규, CI 아님).
- 할 일: `cargo check --workspace --exclude agettalk-desktop`의 Linux 컴파일 오류를 고칩니다. stub 경로라서 대부분 경고 수준일 것으로 봅니다.
- [여기] 컨테이너에서 check, 순수 crate(protocol, rooms, security, pty) 테스트 실행. Windows에서는 storage 테스트를 다시 돌려 Windows 분기가 그대로인지 확인합니다.

**S1. `crates/bridge-os`(Unix 시스템 호출)** (senior)
- 내용: openat 경로 순회, fstat 판정, flock, 기존 파일을 덮어쓰지 않는 rename과 폴더 fsync, getifaddrs, `_exit`, echo 없는 TTY 입력, uid/gid 확인, statfs 로컬 판정. macOS 전용: 확장 ACL, `MNT_LOCAL`, `confstr`.
- 테스트: 두 번째 uid로 만든 파일과 폴더 거부, symlink와 hardlink 거부, flock 경합, rename 충돌.
- [여기] 컨테이너 테스트. root로 `useradd`해서 다른 uid 시험도 실제로 돌릴 수 있습니다. `cargo check/clippy --target aarch64-apple-darwin -p bridge-os`.
- [Mac 필요] 확장 ACL과 `MNT_LOCAL`의 실제 동작.

**S2. 키 보호** (senior, bridge-storage. S3·S4와 순차)
- 파일: `protect.rs`(`WrappedKek`, 키 파일 형식, Argon2), `bridge-os`(Keychain 모듈), `daemon main.rs`(`init-key`, `change-passphrase`).
- 테스트: 왕복, 용도 분리, 변조, 틀린 비밀번호, 매개변수 상한(파일이 지정한 m이 터무니없이 크면 거부), 키 파일 권한 거부.
- [여기] 형식과 암호 테스트는 **Windows에서도** 실행됩니다(플랫폼 무관 코드). 키 파일 권한은 컨테이너에서.
- [Mac 필요] Keychain 생성·읽기, 거부 창, SSH에서의 `KeyLocked`.

**S3. 데이터 폴더 검사, 잠금, fsutil의 Unix 구현과 store 흐름의 cfg 정리** (senior)
- 파일: `acl_unix.rs`, `fsutil.rs`, `store.rs`(cfg 정리. 아직 Unix에서는 기록 단계가 없어서 store가 열리지 않는 상태), `lib.rs`, `Layout` 공용화.
- [여기] 컨테이너에서 권한 위반 표 전체를 시험. Windows `acl`·`store` 테스트는 변화 없이 통과해야 합니다.
- 구현 메모(2026-12-04): `acl_unix.rs`는 데이터 폴더 fd를 쥔 채 이름 단위(`*at`)로만 검사하고, `check_contents`에서 경로를 `/`부터 다시 따라가 같은 폴더(dev/ino)인지 확인합니다(Windows의 `Elsewhere`와 같은 역할). 항목은 `lstat`으로 먼저 판단한 뒤 열어서 같은 객체인지 다시 봅니다. 하위 항목이 데이터 폴더와 다른 장치에 있으면(마운트 지점) 거부합니다. 열 수 없는 폴더는 `lstat`으로 소유자를 판단해 "다른 계정 소유"로 알립니다. PathId의 실제 경로는 `realpath`이고, 그 경로를 다시 검사해 같은 폴더인지 확인합니다(macOS 대소문자 처리는 미검증). Unix `Store::open`은 폴더 검사·잠금·내용 검사까지 한 뒤 `Unsupported`로 거부합니다(기록 백엔드는 S4·S5).

**S4. 기록 백엔드 추상화 (Windows 리팩터링만)** (senior, **Windows에 가장 위험한 단계**)
- `record.rs`의 `reg::Key`/`Value` 사용을 `SlotBackend` trait 뒤로 옮깁니다. 동작 변화 0이 목표입니다.
- 테스트: 기존 `record/tests.rs`, `store/tests.rs`, `recover_tests`, `bridge-daemon` 기록 관련 테스트가 전부 그대로 통과해야 합니다. 변경 전후 diff를 리뷰어가 따로 검토합니다.
- [여기] Windows에서 bridge-storage와 bridge-daemon 테스트.
- 구현 메모(2026-12-04): `record.rs`의 `SlotBackend` trait(`locate`(경로 따라가며 링크·권한 검사, 필요하면 생성), `flush_slots`, `read`, `stored`(값 종류 판정. Windows는 REG_BINARY가 아니면 `OtherType`), `write`, `remove`, `holds_only_slots`, `display_name`, 상수 `ABSENT`·`GONE`)과 `type Backend = reg::Key`. `reg` 모듈은 내용 그대로 `record/reg.rs`로 옮겼습니다. fault 검사와 호출 순서, `decide`/`decode`/`forget_order`는 `record.rs`에 그대로 있습니다. `record`는 아직 Windows 전용입니다(`Sid`, `RecordRoot`, `acl` 의존). S5에서 `locate`의 사용자 인자와 `RecordRoot`(W9)를 플랫폼별로 나눕니다.

**S5. Unix 파일 슬롯 백엔드, Unix store 열기, recover** (senior)
- 파일: `record_unix.rs`(또는 `record/files.rs`), `store.rs`, `test_support`, `daemon recover.rs`와 `main.rs:16, 1143`.
- macOS `platform_protector()`의 거부를 풀 때: Keychain 항목은 빈 데이터 폴더(첫 실행)에서만 만들고, 기존 store에 항목이 없으면 거부합니다(§2.1 "S2 리뷰 후 추가").
- 테스트: 판단 표 전체(백엔드 무관 테스트로 바꿔 두 OS에서 실행), 프로세스를 죽이는 시험(`fault hook`), FORGET 순서.
- [여기] 컨테이너. [소유자] 실제 Linux에서 재부팅 뒤 열기, 데이터 폴더만 복원했을 때 거부.
- 구현 메모(2026-12-04): `record/files.rs`의 `SlotDir`(§2.3: `<root>/<path id>/A`·`B`, `.tmp`에 쓰고 fsync 후 rename, 폴더 fsync, 삭제된 폴더는 `ENOENT`=`GONE`). `RecordRoot`는 Unix에서 절대 경로(이름 하나가 `agettalk`로 시작, 테스트 빌드는 `AGETTALK-Test-`만). Unix에서는 마커가 있는 generation 1 store에 기록이 없으면 새로 만들지 않고 검토(`NoRecord`)로 보냅니다(다른 경로 표기·bind mount로 두 번째 기록이 생기는 것을 막음). macOS Keychain 항목은 `KeyProtector::first_run`(빈 폴더 첫 실행) 뒤에만 만들고, 그 밖에는 조회만 하며 없으면 `KeyMissing`. Linux는 `KeyFile::unlock`의 protector를 `StoreOptions`로 받습니다(데몬 연결은 S7). 데몬 `recover`는 Unix에서도 컴파일되지만 S7 전에는 `store_options`에서 멈춥니다. `record/tests.rs`(판단 표 단위 시험)는 레지스트리에 묶여 있어 아직 Windows 전용이고, 두 OS에서는 같은 표를 실제 store로 도는 `store::recovery::tests`와 `store::tests`가 실행됩니다.

**S6. 관리 IPC(UDS)와 프로세스 정책** (senior, bridge-admin. **S2~S5와 병렬 가능**, crate가 다름)
- 파일: `transport/unix.rs`, `transport/mod.rs`, `process_token.rs`(`UserId`), `tests/common`.
- 테스트: 다른 uid 접속 거부(컨테이너에서 실제 두 번째 사용자), 바이트를 쓰기 전에 서버 uid 확인, 소켓 폴더 권한 이상 시 거부, 남은 소켓 처리, 17번째 연결과 5개 control 제한, LockNow용 자리. 기존 `framed_tests`, `typed_tests`를 Linux에서 실행합니다.
- [여기] 컨테이너. [Mac 필요] `getpeereid`와 `sun_path` 길이.
- 구현 메모(2026-12-04): `transport/unix.rs`가 Windows와 같은 공개 API를 냅니다. 설계와 다른 점: ① 소켓 이름은 hash가 아니라 `admin-<dev hex>-<ino hex>.sock`입니다(충돌이 없고 짧음. macOS 임시 폴더가 이미 약 60바이트라 32 hex hash로는 104바이트를 넘음). 계정은 `<base>`가 이 계정 전용이라는 검사로 갈음합니다. 경로가 `sun_path`를 넘으면 `TargetError::PathTooLong`. ② 소켓 0600은 프로세스 전체 umask 대신 bind 직후 `fchmodat`으로 맞추고 다시 확인합니다(그 사이는 0700 폴더가 막음). ③ `<base>`와 `agettalk` 폴더는 bridge-os `Dir::open_checked`로 `/`부터 링크 없이 걸어 검사하고(상위는 root나 나, 다른 계정 쓰기 불가), 둘 다 내 소유·group/other 권한 없음이어야 합니다. 서버만 `agettalk`를 만들고, 느슨한 권한은 고치지 않고 거부합니다. ④ 남은 소켓은 내 소유 소켓이고 non-blocking connect가 `ECONNREFUSED`일 때만 지웁니다. macOS는 큐가 가득 찬 살아 있는 소켓도 `ECONNREFUSED`라서 구분하지 못합니다(한계로 기록, 미검증). ⑤ 16개 제한은 세마포어로 accept를 막는 방식이라 17번째는 커널 큐에서 기다리고(Linux는 큐가 차면 클라이언트가 `Busy`), 기다리는 동안 쓴 첫 프레임은 클라이언트가 포기한 뒤에도 accept되면 처리됩니다("확인 안 됨"이 나중에 사실이 되는 방향). ⑥ 새 오류 값: `TargetError::{RuntimeDir, PathTooLong}`, `FolderProblem`, `UntrustedReason::UnsafeFolder`, `ProcessRefused::Ids(IdRefusal)`. `UserId`는 Windows에서 `Sid`의 별칭이라 Windows 동작은 같습니다. 다른 계정 시험은 `scripts/linux-check.sh cross-account`(컨테이너를 root로 시작해 uid 1000·1001로 동시에 실행). 컨테이너에는 `XDG_RUNTIME_DIR=/work/run`(0700)을 두었습니다.

**S7. 데몬의 Unix 수명 주기** (senior)
- 파일: `exit.rs`(`_exit`, SIGTERM/SIGHUP → `CloseEnd`, self-pipe 스레드), `main.rs`(잠금 해제 소켓과 TTY 입력, 플랫폼별 문구), `config.rs`(공용 경로), `netif.rs`, `rooms/files.rs`, `admin-view/text.rs`.
- 테스트: 실제 프로세스에 SIGTERM을 보내 종료 코드 확인, 유예 시간 초과 시 5, 자식 프로세스의 신호 마스크가 비어 있는지(`/proc/self/status SigBlk`), 잠금 해제 소켓 거부(다른 uid, 틀린 비밀번호), `exit_tests`의 "종료 경로 소스 검사" 유지.
- [여기] 컨테이너와 Windows(문구 상수가 그대로인지). [소유자] systemd 아래 stop, poweroff.
- 구현 메모(2026-12-04): ① 종료: Unix `terminate` = `bridge_os::process::exit_now`(`_exit`). SIGINT만 인터럽트(Ctrl-C와 같음), SIGTERM·SIGHUP은 `bridge_os::signals`(signal-hook-registry 1.4.8, 이미 Cargo.lock에 있음. 핸들러는 self-pipe에 1바이트만 씀)와 전용 스레드 `agettalk-signals`가 `CloseEnd`의 `end_after_close`로 넘깁니다. `CLOSE_LIMIT`는 Unix 20초(D5), 코드·문구 구조는 Windows와 같고 문구만 신호 이름. 신호는 막지 않으므로 자식의 마스크는 비어 있습니다(`tests/signals.rs`가 `/proc/self/status`로 확인). `recover`도 Unix에서 `CloseEnd::prepare_for_recover`를 씁니다. ② 잠긴 시작(Linux, 데몬 `unlock.rs`): `Ends::prepare` 뒤, 무엇도 열기 전에 `KeyFile::open`(없으면 `init-key` 안내로 1, 키를 만들지 않음) → stdin이 터미널이면 TTY 3회(틀리면 1초), 아니면 `bridge_admin::unlock` 소켓 `$XDG_RUNTIME_DIR/agettalk/unlock-<FNV-1a 64 hex(데이터 폴더 실제 경로)>.sock`(admin 소켓과 같은 폴더 검사, 0600, 서버는 peer uid 확인 전 읽지 않음, 클라이언트는 서버 uid 확인 전 쓰지 않음). 프로토콜 `AGTUNL01|u16 LE 길이|비밀번호(1..=1024)` → 1바이트 응답, 연결당 1회, 한 번에 하나, 요청 10초 제한, 틀리면 1·1·1·2·4·8·16·30초 뒤 응답. 기다리는 중 Ctrl-C·SIGTERM·SIGHUP은 `tty::restore_now` 뒤 1(아무것도 열지 않음). 풀린 protector는 `BridgeConfig::key_protector`(`UnlockedKey`, Debug에 키 없음)로 `store_options`에 들어갑니다. `agettalk-admin unlock-keys`(Linux)는 이 소켓만 씁니다(종료 코드 0/1/2/4/5). S8에서 `status`의 대기 표시가 남았습니다. ③ 경로는 `bridge_admin::paths` 한 곳(데몬 `config::default_data_dir`·`default_record_root`·`default_key_file`, CLI 기본 폴더). ④ `netif`는 Unix에서 `getifaddrs`(`IFF_UP|IFF_RUNNING`, Windows의 OperStatus Up과 맞춤) 뒤 같은 `is_lan_bindable` 필터. ⑤ `rooms/files.rs`는 Unix에서 `Dir::open_checked`로 `/`부터 링크 없이 걸어 `O_NOFOLLOW`로 엽니다. ⑥ S5 리뷰: macOS `real_path`는 장치가 바뀌는 폴더(마운트 지점)에서 커널 이름을 유지(`real_paths_on_this_mac` 시험은 Mac에서 소유자가 실행), 기록 쓰기 위치 찾기 때 기록 루트와 그 상위를 매번 flush, 기록 루트가 데이터 폴더와 같거나 안쪽이면 아무것도 건드리기 전에 `RecordRootInside`, 원격 파일 시스템은 `RecordError::Remote`, `KeyMissing` 문구와 RECOVERY.md "키를 잃어버렸을 때". 설계와 다른 점: 소켓 이름이 SHA가 아닌 FNV-1a(bridge-admin에 해시 의존성이 없음. 이름일 뿐이며 충돌해도 같은 계정의 같은 키 파일). `admin-view/text.rs`의 Windows 문구(GUI·CLI 한국어)는 S8·S10에서 나눕니다. E2E: `scripts/linux-check.sh e2e`.

**S8. 헤드리스 CLI를 GUI와 같은 수준으로** (implementer. 기존 프로토콜 명령을 쓰므로)
- 파일: `bridge-admin-cli`(`network show|set` = `NetworkGet/NetworkSet`, `device permission <id> room.create on|off` = `DevicePermissionSet`, `unlock-keys`, `status`의 잠금 해제 대기 표시). 페어링 QR은 이미 터미널 출력 지원(`pairing qr`).
- 확인 입력 규칙(대화형 콘솔만)을 그대로 지킵니다.
- [여기] Windows와 컨테이너 단위 테스트. **S6 이후, S7과 병렬 가능.**
- 구현 메모(2026-12-04): ① 명령: `network`(= `network show`: 지금 받는 곳, 저장된 설정, 이 PC의 사설 주소, 경고), `network set --lan on|off --address A --service-port N --pairing-port N --name X|--default-name`(저장된 값 위에 준 것만 바꿈, 하나 이상), `device permission <id> room.create on|off`. 모두 GUI와 같은 `admin_view::config::ConfigDialog`를 거쳐 그 줄·경고를 출력하고, 같은 입력(같은 네트워크 접속을 켜거나 켠 채 주소·포트를 바꿀 때 `같은 네트워크`, 권한 줄 때 `yes`)을 대화형 콘솔에서 정확히 받습니다. 전송 직전 새 상태로 `still_valid`(다른 실행, 그사이 켜진 긴급 차단 → 보내지 않음). 한 번만 보냄. 보내기 전 확인: 값 규칙(`NetworkForm::validate`), 바뀌는 것 없음 → 1, 긴급 차단 중 켜기·권한 주기 → 1, 폐기된 기기·목록에 없는 기기 → 1. `devices`는 기기마다 방 만들기 권한 줄을 보입니다. ② 결과를 모르는 저장 뒤 완화 막기(GUI `config_blocks`): GUI는 실행 중 기억하지만 CLI는 매번 새 프로세스라, Linux·macOS는 admin 소켓 폴더에 이 계정 전용 기록 `cli-unclear-<dev>-<ino>`(`bridge_admin::unclear`, 0600, `AGTUNC01 <instanceId>` + `network`/`permission <id>` 줄)를 둡니다. 결과가 `configSaved`면 지우고, 거부(`NotRun`)·미전송이면 그대로, 나머지(결과 모름·이상한 답)는 표시합니다. (리뷰 반영 2026-12-05) 표시는 **보내기 전에** 합니다: 입력 확인 뒤 기록의 잠금(`cli-unclear-<dev>-<ino>.lock`, `flock`, 지우지 않음)을 잡고 기록을 다시 읽어 같은 막기를 다시 적용하고(그사이 이 설정이 결과 모름이 됐으면 대화 상자가 달라질 수 있어 보내지 않음), 표시를 쓴 뒤 보내며, `configSaved`면 지우고, 미전송·거부면 이번에 더한 표시만 되돌리고(예전 표시는 남김), 그 밖은 남깁니다. 잠금은 결과를 기록할 때까지 쥡니다(다른 실행은 최대 30초 기다림). 잠금이나 표시를 못 하면 완화는 보내지 않고, 줄이는 변경은 경고와 함께 보냅니다. SIGHUP·Ctrl-C로 답을 기다리다 끝나도 표시가 남습니다. 같은 데몬 실행 동안 표시된 것이 있으면 켜기·권한 주기를 보내지 않고, 끄기·빼기는 다시 보낼 수 있으며 네트워크 대화 상자는 `saved_unclear`로 엽니다. 다른 실행 ID의 기록은 무시하고 다음 표시 때 바꿉니다. 기록이 손상·느슨하면 고치지 않고 모든 완화를 거부하며 경로를 알립니다. **Windows CLI는 실행 사이에 기억하지 않습니다**(새로 연 GUI와 같음). 클라이언트 사이(GUI와 CLI, 두 CLI)의 공통 규칙은 데몬이 실행마다 기억해야 지킬 수 있어 프로토콜 변경(새 오류 코드)이 필요합니다 → 아키텍처 결정으로 남김. ③ `status`(Linux): 이 데이터 폴더의 잠금 해제 소켓이 이 계정 것이고 실제로 듣고 있으면(`unlock::is_waiting_now`, 연결만 하고 쓰지 않음) "키 파일 비밀번호 대기 중"과 `unlock-keys` 안내, 코드 4. 그래도 관리 채널을 한 번 시도해, 응답하면(방금 풀렸거나 같은 폴더의 다른 실행) 그 상태도 보이고 그 결과로 코드를 정합니다(리뷰 반영 2026-12-05). ④ 페어링은 기존 `pairing start|qr|show|approve|reject|cancel`(QR은 터미널 블록, 확인 코드 비교와 `yes`). QR 내용의 텍스트 출력(휴대폰에 붙여넣기)은 GUI처럼 하지 않습니다(GUI도 클립보드에 두지 않음) — 필요하면 소유자 결정. ⑤ 문구: `admin-view/text.rs`의 Windows 전용 문구(재시작 순서의 작업 관리자, 저장 중단 순서, 로그오프, 데이터 폴더, 시작 오류 740·Windows 오류 N, 방화벽 경고와 안내, BindFailed의 "Windows가 막아 둔 포트")와 bridge-admin 전송 오류(`Windows error N`, WrongDescriptor 등)를 `cfg`로 나눴고 Windows 문자열은 바이트 그대로입니다(`wording_tests::texts_on_linux_and_macos_never_say_windows`). ⑥ S6 리뷰: Linux `listen(fd, 16)`(std 기본 SOMAXCONN 대신, 17번째부터는 큐가 차서 `Busy`), macOS는 그대로(위 ④의 한계). 서버·클라이언트의 상대 uid는 `bridge_os::ids::peer_uid`(Linux `SO_PEERCRED`, macOS `getpeereid` 직접. tokio의 macOS `peer_cred`는 상대가 닫은 뒤 실패하는 `LOCAL_PEEREPID`도 부름). macOS 소켓 폴더는 확장 ACL이 있으면 거부(`FolderProblem::ExtendedAcl`). 닫힌 뒤 accept된 연결의 프레임도 읽히는지 실제 소켓으로 확인(빈 자리, 16개 다 찬 뒤). `cross-account.sh`는 양쪽이 정확히 `1 passed`일 때만 통과하고 잠금 해제 소켓 쌍도 돌립니다. E2E(`scripts/linux-check.sh e2e`)에 대기 중 status, network, 긴급 차단·해제, 페어링, 기기·권한 단계를 더했습니다(포트 공개 없음).
- **Mac 확인 목록(소유자, S8 기준 미검증)**: ① `getpeereid`가 상대가 닫은 뒤에도 uid를 주는지(`bridge-os` `the_peer_uid_survives_the_peer_closing`, `bridge-admin` `a_frame_written_and_closed_before_accept_is_still_read`). ② `chmod +a`로 ACL을 단 소켓 폴더 거부(`a_folder_with_an_extended_acl_is_refused`). ③ 큐가 가득 찬 살아 있는 소켓이 `ECONNREFUSED`로 보여 남은 소켓으로 지워지지 않는지(S6 ④, F4). 결과에 따라 backlog나 남은 소켓 처리 조정. ④ `sun_path` 104바이트와 `$TMPDIR` 경로 길이. ⑤ `cli-unclear` 기록과 `network`·`device permission` 흐름(`bridge-admin` `unclear_tests`, CLI). ⑥ macOS 문구(데이터 폴더 `~/Library/Application Support/AGETTALK`, 방화벽 안내).

**S9. Linux 패키징과 문서** (implementer, 보안 문구는 senior 리뷰)
- 파일: `installers/unix-bridge.sh`, `installers/linux/`(tar.gz, `.deb`, user unit), `docs/INSTALL.md`, ADR-0004(키, 기록, provider), `RECOVERY.md`의 Unix 절, THREAT_MODEL T29~T31, A10 문서.
- [소유자] 실제 설치.
- **구현 메모(2026-12-04):** `scripts/package-linux.sh`(dpkg-deb와 tar만, 그 기기에서 직접 실행 가능. Windows에서는 `scripts/linux-check.sh package`), `installers/linux/agettalk-bridge.service.in`, `installers/linux/install.sh`(계정별, root 거부, 기록한 파일만 지우는 `--uninstall`), 소유자 안내 `docs/LINUX-ko.md`(확인 목록 포함). 설치 시험 `scripts/linux-check.sh pkg-test`(새 컨테이너, `systemd-analyze verify`). unit은 위 §5에 `LimitCORE=0`, `SuccessExitStatus=0`(0만 성공; 1·3·5·6·7·101은 `failed`로 남겨 소유자가 보게 함)을 더했습니다. aarch64는 그 기기에서 직접 빌드합니다(교차 빌드 미지원·미검증). 함께 들어간 S7 리뷰 수정: `recover` 질문 중 신호는 바로 1(터미널 복구), 시도마다 키 파일 다시 읽기, `unlock-keys` 사전 검사의 실제 오류(5), `restore_now`의 `tcflush`, 대기 잠금(§2.5), 비밀번호 전 코어 덤프 끄기, 첨부 파일 소유자 검사(본인·root), `unlock-keys` Ctrl-C의 echo 복구.

**S10. macOS GUI와 패키징** (senior, [Mac 필요])
- 파일: `apps/desktop`(글꼴, `launch.rs`, 종료 코드, 데이터 폴더), `.app` 묶기와 ad-hoc 서명, LaunchAgent, `installers/macos/`(dmg).
- [여기] desktop은 Windows 회귀 테스트만. Mac 빌드와 실행은 소유자.
- 구현 메모(2026-12-05, **Mac에서 빌드·실행 미검증**): ① GUI: 데이터 폴더 기본값은 `bridge_admin::paths::default_data_dir()`(문구의 폴더 표기는 OS별 `DATA_DIR`), Bridge는 GUI 옆의 `agettalk-bridge`(`.app`의 `Contents/MacOS`), Unix에서 자식은 자기 프로세스 그룹(`process_group(0)`, GUI를 닫아도 Bridge가 남음), 신호 종료는 128+신호(`launch.rs` `signal`), 740·오류 5 재시도는 Windows만. 한글 글꼴은 macOS에서 Apple SD Gothic Neo → AppleGothic → Arial Unicode. 키체인은 Bridge가 직접 묻으므로(GUI는 잠금 해제를 하지 않음) GUI 변경 없음. ② `admin-view`: 시작 거부·알 수 없는 종료(`신호 N`, 134=SIGABRT는 내부 오류)·복구 안내·방화벽 문구를 OS별로 나눴고 Windows 문자열은 바이트 그대로. ③ 패키징: `installers/macos/build.sh`(`.app` + ad-hoc 서명 + `hdiutil` dmg, 아이콘은 `icon-full.png`에서 `sips`·`iconutil`), `Info.plist.in`, LaunchAgent `io.initl.agettalk.bridge.plist.in`(Aqua, RunAtLoad, KeepAlive false, ExitTimeOut 30, Umask 077)과 `launch-agent.sh install|uninstall|status`(데이터·기록·키체인·로그를 지우지 않음). 예전 `installers/unix-bridge.sh`(미지원 안내용)는 지웠습니다. 메뉴 막대는 D4로 미룸. ④ 꽉 찬 대기열 진단 `a_full_queue_on_this_mac`(ignored, 출력만). ⑤ 확인: `bridge-os`·`bridge-pty`·`bridge-admin`은 `aarch64-apple-darwin` clippy 통과. SQLCipher·ring을 쓰는 crate와 GUI는 Apple SDK(C 컴파일러)가 필요해 교차 검사하지 못했고 코드 검토만 했습니다. 소유자 순서와 확인 목록은 `docs/MACOS-ko.md` 12절.

**S11. PTY Unix 확인 (A7 일부)** (implementer)
- `bridge-pty` 테스트를 bash와 zsh로 실행합니다. 데몬 연결은 E2 범위라 여기서 하지 않습니다.
- [여기] 컨테이너(bash, zsh 설치). [Mac 필요] zsh.
- 구현 메모(2026-12-05): `tests/unix_shells.rs`(bash, zsh 각각: 한글 입출력, 종료 코드, 크기, `kill`, drop, SIGHUP 무시, 남겨진 백그라운드 작업). 컨테이너는 `AGETTALK_PTY_REQUIRE_ZSH=1`로 zsh가 없으면 실패. 찾은 결함 두 가지와 수정(`session/unix.rs`, `bridge_os::child`): ① portable-pty의 `kill`은 pid에 SIGHUP 한 번뿐이라 SIGHUP을 무시하는 프로그램이 `kill`·drop 뒤에도 살아남음(시험으로 확인) → 대기 스레드(유일한 회수자라 pid 재사용 위험 없음)가 SIGHUP 뒤 3초(`KILL_GRACE`) 안에 끝나지 않으면 그 프로세스 그룹에 SIGKILL. ② 남겨진 작업이 터미널을 쥐고 있으면 읽기가 EOF를 보지 못해 `Exited`가 오지 않음(추론, 수정 전 시험은 다른 이유로 실패해 재현 기록 없음) → Unix 읽기는 `poll`(macOS는 터미널에서 `poll`이 동작하지 않아 `select`)로 100 ms씩 기다리고, 자식이 끝난 뒤 250 ms 조용하거나 10초·1 MiB를 넘으면 끝으로 봄. 대기 스레드는 이제 상태를 먼저 보낸 뒤 writer·master를 닫음(모든 OS. 읽기 쪽은 출력이 끝난 뒤에야 상태를 받으므로 사건 순서는 같고, Unix에서 writer를 닫을 때 쓰는 EOF가 막혀도 `Exited`가 기다리지 않음). 한계: 프로세스 그룹을 떠난(`setsid`) 프로세스는 죽이지 않고 터미널만 잃음.

**의존 관계**
- S0 → S1 → (S2 → S3 → S4 → S5)와 (S6 → S8)을 병렬로.
- 그다음 S7(S2, S5, S6 필요) → S9. S10은 S6과 S7 이후. S11은 S0 이후 아무 때나.
- bridge-storage 안의 S2~S5는 반드시 순서대로 진행합니다.
- 테스트는 바뀐 부분만 돌리고, 전체 테스트는 모든 작업이 끝났을 때 한 번 돌립니다(소유자 규칙).

**이 PC의 Linux 검증 환경 (모두 소유자 동의 후)**
1. Docker Desktop을 켜기 **전에** Settings → Resources → Advanced → *Disk image location*을 `D:\DockerData`로 옮깁니다. 기본값은 C:의 `%LOCALAPPDATA%\Docker\wsl\disk\docker_data.vhdx`입니다.
2. WSL 메모리를 제한합니다(`.wslconfig`: `memory=3GB`, `processors=2`, `swapFile=D:\\wsl\\swap.vhdx`).
   - 주의: `.wslconfig` 자체는 `C:\Users\<사용자>\`에 둬야 하는 작은 설정 파일입니다. 이것이 C: 규칙의 예외로 괜찮은지 소유자 확인이 필요합니다.
   - Docker Desktop의 로그와 설정도 C:에 조금 남습니다.
3. 이미지는 `rust:1.9x-slim-bookworm`과 gcc(약 1 GB)입니다.
   - 소스: `D:\Project\prj_agettalk`를 읽기 전용으로 마운트합니다.
   - `CARGO_HOME`과 `CARGO_TARGET_DIR`는 이름 있는 볼륨에 둡니다(위치는 D:의 vhdx 안).
   - 설정: `CARGO_BUILD_JOBS=2`, `CARGO_PROFILE_DEV_DEBUG=0`, `CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_INCREMENTAL=0`.
   - 예상 디스크는 이미지, registry, target을 합쳐 6~10 GB입니다(전부 D:). 끝나면 볼륨을 지웁니다.
4. 컨테이너 안에서 할 수 있는 것: `useradd`로 두 번째 uid를 만들어 다른 사용자 시험을 실제로 돌릴 수 있습니다.
   - 할 수 없는 것: systemd user 서비스(PID 1이 systemd가 아님), Secret Service, 실제 재부팅과 정전.
5. Mac 검사: 컨테이너에서 `rustup target add aarch64-apple-darwin` 뒤 `bridge-os`(와 C 의존성이 없는 bridge-admin)를 `cargo check`와 `clippy`로 검사합니다.
   - 전체 workspace를 Mac 대상으로 검사하려면 zig를 C 컴파일러로 써야 합니다(선택, 최선 노력).
   - Windows 호스트에 target을 추가하면 rustup이 C:에 쓰므로 하지 않습니다.
   - Mac 전용 표면은 Keychain, 확장 ACL, MNT_LOCAL, confstr, 글꼴, .app/LaunchAgent로 최소화했습니다. 나머지는 `cfg(unix)` 공용 코드라 Linux 테스트로 검증됩니다.

---

## 5. 패키징

### Linux (헤드리스, x86_64)
- 파일:
  - `agettalk-<ver>-linux-x86_64.tar.gz`: `agettalk-bridge`, `agettalk-admin`, `agettalk-bridge.service`, `install.sh`, 라이선스.
  - `.deb`는 `dpkg-deb`로만 만듭니다(새 도구 없음).
  - 미서명 개발 빌드라고 표시합니다.
- 설치 위치: `~/.local/lib/agettalk/` 또는 `/usr/lib/agettalk/`(deb). unit은 `~/.config/systemd/user/agettalk-bridge.service`.
- unit 내용:
  - `Type=simple`
  - `ExecStart=.../agettalk-bridge`
  - `UMask=0077`, `NoNewPrivileges=yes`
  - `KillSignal=SIGTERM`, `TimeoutStopSec=30`
  - `Restart=no`(시작 거부가 반복되지 않게), `LimitCORE=0`, `SuccessExitStatus=0`(S9)
  - `WantedBy=default.target`
- 부팅 시 시작하려면 `sudo loginctl enable-linger <사용자>`를 한 번 실행해야 합니다.

**소유자 Linux 체크리스트**
1. `init-key`를 실행합니다. 키 파일이 0600인지, 짧은 비밀번호가 거부되는지 봅니다.
2. `systemctl --user enable --now agettalk-bridge`를 실행하고 `status`에 잠금 해제 대기가 표시되는지 봅니다.
3. `unlock-keys`에 틀린 비밀번호를 넣으면 거부되고, 맞는 비밀번호를 넣으면 시작되는지 봅니다.
4. `agettalk-admin status`, `pairing start/qr`(터미널 QR), 휴대폰 페어링, `network set`(같은 공유기), `device permission … room.create on`을 확인합니다.
5. 재부팅하면 잠금 해제 대기 상태로 돌아오는지 봅니다.
6. `systemctl --user stop`의 종료 코드를 봅니다. 잠금 상태가 저장된 뒤 다시 시작했을 때 유지되는지도 봅니다.
7. 다른 계정으로 관리 소켓과 데이터 폴더에 접근하면 거부되는지 봅니다.
8. 데이터 폴더만 예전 사본으로 복원하면 시작이 거부되는지, `recover`가 그것을 보여 주는지 봅니다.
9. `chmod g+r`처럼 권한을 느슨하게 하면 시작이 거부되는지 봅니다.

### macOS (Apple Silicon arm64 우선. Intel은 같은 스크립트에 target만 추가)
- Mac에서 직접 빌드합니다(`cargo build --release`).
- `AGETTALK.app/Contents/MacOS/{agettalk-desktop, agettalk-bridge, agettalk-admin}`, `Info.plist`, 아이콘으로 묶고 `codesign --force --deep -s -`로 ad-hoc 서명합니다.
- `hdiutil`로 미서명 `.dmg`를 만듭니다. `.pkg`는 필요 없습니다.
- Developer ID 서명과 공증(A8)은 출시 단계에서 하며, 그때까지 "미서명 개발 빌드"로 표시합니다.
- LaunchAgent `~/Library/LaunchAgents/io.initl.agettalk.bridge.plist`:
  - `ProgramArguments`: `/Applications/AGETTALK.app/Contents/MacOS/agettalk-bridge`
  - `RunAtLoad=true`, `KeepAlive=false`
  - `LimitLoadToSessionType=Aqua`(키체인이 열린 로그인 세션)
  - `ProcessType=Standard`, `ExitTimeOut=30`, `Umask=63`
  - 로그: `~/Library/Logs/AGETTALK/`
  - 설치와 제거는 스크립트나 `launchctl bootstrap/bootout gui/$UID`로 합니다.

**소유자 macOS 체크리스트**
1. .app을 실행합니다(quarantine이 있으면 `xattr -dr com.apple.quarantine`). 한글 글꼴이 나오는지 봅니다.
2. GUI의 "Bridge 시작"에서 Keychain "허용" 창이 뜨는지 봅니다. 거부하면 시작이 거부되는지도 봅니다.
3. GUI를 닫아도 Bridge가 남는지 봅니다(`agettalk-admin status`).
4. LaunchAgent를 설치하고 로그아웃·로그인했을 때 자동 시작되는지 봅니다.
5. 다시 빌드한 뒤 Keychain 창이 다시 뜨는지 확인하고 기록합니다.
6. SSH로 접속해 실행하면 Keychain 상호작용이 불가능해 `KeyLocked`로 거부되는지 봅니다.
7. 페어링, 긴급 차단, 종료 코드를 확인합니다.
8. 데이터 폴더에 확장 ACL을 붙이면(`chmod +a "everyone allow read" …`) 시작이 거부되는지 봅니다.
9. zsh PTY 테스트를 실행합니다(`cargo test -p bridge-pty`).

---

## 6. 위험

**Windows 동작이 바뀔 수 있는 곳**
- **R1. `record.rs` 백엔드 리팩터링(S4).** flush, 순서, `REG_BINARY` 판정이 미묘하게 바뀌면 롤백 보호가 약해집니다.
  - 대응: 동작 변화 0을 목표로 한 별도 슬라이스로 두고, 기존 테스트를 전부 그대로 통과시킨 뒤 리뷰어가 diff를 따로 봅니다. 판단 로직은 옮기지 않습니다.
- **R2. `libsqlite3-sys` 조건 변경.** Windows 분기가 바뀌면 DB를 열 수 없게 됩니다.
  - 대응: Windows 경로는 바이트 단위로 같게 두고 조건만 넓힙니다. Windows에서 storage 테스트를 다시 돌립니다.
- **R3. 공개 API 변경.** `AllowedProcess::user()` 타입, `StoreOptions.record_root`의 의미, 데이터 폴더 함수 통합.
  - 대응: Windows 값(`%LOCALAPPDATA%\AGETTALK`, `RECORD_ROOT`)을 테스트로 고정합니다.
- **R4. 문구 상수 분리(`admin-view/text.rs`).** Windows 문구가 바뀔 수 있습니다.
  - 대응: Windows 문자열은 cfg 한쪽에 그대로 두고 기존 화면 테스트로 확인합니다.
- **R5. Cargo.lock 변경**(argon2 직접 사용, security-framework, libc 추가).
  - 대응: `locked_versions` 테스트를 갱신하고 cargo audit을 돌립니다. Windows 빌드 그래프에는 argon2만 추가됩니다(protect의 공통 코드).

**보안**
- **R6. Unix 종료 경로.** `std::process::exit`가 남아 있으면 SQLCipher atexit 때문에 메모리 손상이 날 수 있습니다. 신호 마스크 방식을 쓰면 자식 CLI가 SIGTERM을 무시하게 됩니다.
  - 대응: `_exit`와 self-pipe를 쓰고, 자식의 신호 마스크를 테스트로 확인합니다.
- **R7. 파일 권한.** SQLite나 `File::create`가 0644로 만들면 시작이 거부됩니다(fail-closed라 안전하지만 기능은 막힘).
  - 대응: W6, W7과 `UMask`.
- **R8. 롤백 탐지의 실효성이 Windows보다 낮습니다.** 홈 단위 백업과 스냅샷이 흔하기 때문입니다.
  - 대응: 문서와 화면에서 과장하지 않습니다. 탐지는 "데이터 폴더만 복원"한 경우뿐이라고 명시합니다.
- **R9. macOS 미서명 Keychain 창.** 사용자가 익숙해져 아무 프로그램에나 "항상 허용"을 누를 수 있습니다.
  - 대응: 창에 표시되는 프로그램 이름을 확인하라고 안내합니다. Developer ID 서명(A8) 뒤에 해소됩니다.
- **R10. 헤드리스 Linux의 오프라인 비밀번호 추측.**
  - 대응: Argon2id 64 MiB, 최소 길이, 문서.
- **R11. 같은 uid 샌드박스(flatpak/snap)가 관리 소켓에 접속할 수 있음.** Windows의 AppContainer 거부에 해당하는 것이 없습니다.
  - 대응: 한계로 명시합니다(`$XDG_RUNTIME_DIR/agettalk`는 flatpak에 기본으로 노출되지 않음).

**검증과 운영**
- **R12. Mac 코드를 실행 검증할 수 없음.**
  - 대응: Mac 전용 표면을 `bridge-os`의 몇 함수와 GUI·패키징으로 최소화하고, 컨테이너에서 aarch64-apple-darwin 컴파일 검사를 합니다. 소유자가 검증하기 전까지 "미검증"으로 기록합니다.
- **R13. 이 PC 자원.** Docker 데이터가 C:를 채울 수 있고 메모리가 부족합니다(여유 4.5 GB).
  - 대응: 디스크 위치를 먼저 옮기고, WSL 3 GB 제한, `-j2`, debug info 끔, 끝나면 볼륨 정리.
- **R14. systemd 버전 차이**(linger, 사용자 credential).
  - 대응: 기본 흐름(D1)은 오래된 systemd에서도 동작합니다. TPM 옵션은 나중으로 미룹니다.

**관련 파일:** `/D:/Project/prj_agettalk/crates/bridge-storage/src/{protect.rs,store.rs,record.rs,acl.rs,fsutil.rs,lib.rs}`, `/D:/Project/prj_agettalk/crates/bridge-admin/src/{process_token.rs,transport/mod.rs,transport/windows.rs}`, `/D:/Project/prj_agettalk/crates/bridge-daemon/src/{main.rs,exit.rs,config.rs,netif.rs,recover.rs,rooms/files.rs,admin/mod.rs}`, `/D:/Project/prj_agettalk/crates/bridge-security/src/safe_path.rs`, `/D:/Project/prj_agettalk/crates/bridge-pty/src/session.rs`, `/D:/Project/prj_agettalk/crates/admin-view/src/text.rs`, `/D:/Project/prj_agettalk/crates/bridge-admin-cli/src/{lib.rs,args.rs}`, `/D:/Project/prj_agettalk/apps/desktop/{Cargo.toml,src/main.rs,src/launch.rs,src/fonts.rs}`, `/D:/Project/prj_agettalk/third_party/libsqlite3-sys/{build.rs,AGETTALK_PATCH.md}`, `/D:/Project/prj_agettalk/installers/{unix-bridge.sh,linux/build.sh,macos/build.sh}`, `/D:/Project/prj_agettalk/docs/adr/0004-db-encryption-and-keys.md`, `/D:/Project/prj_agettalk/docs/RECOVERY.md`, `/D:/Project/prj_agettalk/docs/design/{admin-ipc-and-gui.md,storage-rollback-and-acl.md,gap-audit-2026-12-04.md}`
