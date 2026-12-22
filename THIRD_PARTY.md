# 서드파티 소프트웨어

**English summary.** Five crates are vendored under `third_party/` and wired in through `[patch.crates-io]` in the
workspace `Cargo.toml`. Each keeps its original license and copyright files; AGETTALK's own license (MIT OR Apache-2.0)
does not replace them. Each folder has an `AGETTALK_PATCHES.md` that records why it is vendored and what was changed.
`cargo audit` does not check path crates, so updates are reviewed by hand. A license/advisory tool such as `cargo deny` or
`cargo about` may be added later; none is configured yet.

AGETTALK 자체 코드는 `MIT OR Apache-2.0`입니다(루트의 `LICENSE-MIT`, `LICENSE-APACHE`). `third_party/` 아래 crate는
원래 라이선스를 그대로 유지하며, 이 저장소의 라이선스로 바꾸지 않습니다. 각 폴더의 라이선스 파일을 지우거나 고치지
마세요.

## 벤더링한 crate

| crate | 버전 | 라이선스 | 라이선스 파일 | 패치 기록 |
|---|---|---|---|---|
| libsqlite3-sys | 0.40.0 | MIT | `third_party/libsqlite3-sys/LICENSE` | [AGETTALK_PATCH.md](third_party/libsqlite3-sys/AGETTALK_PATCH.md) |
| mysql_async | 0.37.1 | MIT OR Apache-2.0 | `LICENSE-MIT`, `LICENSE-APACHE` | [AGETTALK_PATCHES.md](third_party/mysql_async/AGETTALK_PATCHES.md) |
| tokio-postgres | 0.7.18 | MIT OR Apache-2.0 | `LICENSE-MIT`, `LICENSE-APACHE` | [AGETTALK_PATCHES.md](third_party/tokio-postgres/AGETTALK_PATCHES.md) |
| postgres-protocol | 0.6.12 | MIT OR Apache-2.0 | `LICENSE-MIT`, `LICENSE-APACHE` | [AGETTALK_PATCHES.md](third_party/postgres-protocol/AGETTALK_PATCHES.md) |
| oracledb | 26.0.0-beta.6 | UPL-1.0 OR Apache-2.0 | `LICENSE.txt`, `NOTICE.txt` | [AGETTALK_PATCHES.md](third_party/oracledb/AGETTALK_PATCHES.md) |

`mysql_common`과 `postgres-types`는 벤더링하지 않고 crates.io 원본을 그대로 씁니다.

### oracledb의 NOTICE

oracledb는 저작권 고지를 담은 `third_party/oracledb/NOTICE.txt`(Copyright (c) 2026, Oracle and/or its affiliates)를
함께 배포합니다. 바이너리나 소스를 재배포할 때 이 파일과 `LICENSE.txt`를 포함하세요.

## 왜 벤더링하고 패치했는가

요약만 적습니다. 정확한 변경 목록, 원본 대비 diff(`AGETTALK_PATCHES.diff`), 갱신 절차는 각 `AGETTALK_PATCHES.md`가
기준입니다.

- **libsqlite3-sys**: 암호화 저장소(SQLCipher, [ADR-0004](docs/adr/0004-db-encryption-and-keys.md))의 Windows 빌드가 원본에서는
  OpenSSL을 요구합니다. `build.rs`만 바꿔 SQLCipher 자체 libtomcrypt 공급자로 컴파일합니다. C 소스는 수정하지 않았습니다.
- **mysql_async**: 원본은 연결 내내 비밀번호를 보관하고 `Debug`로 출력할 수 있으며, TCP/Unix 소켓만 직접 연결합니다.
  호출자가 준 스트림(SSH 터널) 사용, 인증 후 비밀번호 삭제, `Debug` 마스킹을 추가했습니다.
- **tokio-postgres, postgres-protocol**: 비밀번호를 인증 후 zeroize, SCRAM-SHA-256만 허용(md5, 평문, trust 거부), SCRAM
  중간값 zeroize, SQL·파라미터·알림 문구를 로그에 남기지 않기, 메시지 길이 상한을 적용했습니다.
- **oracledb**: 원본은 스스로 주소를 해석·연결하고 리다이렉트를 따르며, 모든 공개 CA와 TLS 1.2, 평문 `tcp`를 허용하고,
  비밀번호를 오래 보관하며, 패킷을 stdout으로 덤프할 수 있습니다. 호출자 스트림만 사용, TLS 1.3(ring), 비밀번호 삭제, 크기
  상한 등의 패치(O1-O8)를 적용했습니다. 이 crate는 베타입니다.

## 갱신할 때

- 새 원본 crate에서 시작해 `AGETTALK_PATCHES.md`의 변경을 다시 적용하고, 문서와 diff를 함께 갱신합니다.
- **`cargo audit`는 path crate를 crates.io 권고와 대조하지 않습니다.** RustSec와 각 프로젝트의 릴리스 노트를 직접 확인하세요.
- 패치를 바꾸면 `AGETTALK_PATCHES.md`에 기록하는 것이 필수입니다([CONTRIBUTING.md](CONTRIBUTING.md)).

## 그 외 의존성

Rust 의존성은 루트 `Cargo.toml`에서 정확한 버전(`=`)으로 고정하고 `Cargo.lock`을 커밋합니다. Flutter(`apps/mobile/pubspec.lock`)도 잠금 파일을 커밋합니다. 의존성 전체의 라이선스 목록을 자동 생성하는 도구
(`cargo deny`, `cargo about` 등)는 아직 도입하지 않았으며, 도입은 [CONTRIBUTING.md](CONTRIBUTING.md)의 절차대로 먼저
논의합니다. 릴리스 전에는 [출시 체크리스트](docs/RELEASE_CHECKLIST.md)에서 라이선스와 취약점 검토를 수행합니다.

libsqlite3-sys가 컴파일하는 SQLCipher, SQLite, libtomcrypt C 코드는 crates.io의 `sqlcipher-src` 패키지에서 오며, 각자의
라이선스(SQLCipher는 BSD 계열 등)를 따릅니다. 배포물에 라이선스 목록을 넣을 때 이 항목도 포함하세요.

## 스케줄 시간 계산·Codex 설정 편집 (bridge-rooms, P4)

루트 `Cargo.toml`의 `[workspace.dependencies]`에서 정확한 버전으로 고정하고 `crates/bridge-rooms`만 씁니다(소유자 승인
2026-12-08). 두 crate 모두 다른 의존성의 전이 의존성으로 이미 `Cargo.lock`에 있던 버전입니다.

| crate | 버전 | 라이선스 | 용도 |
|---|---|---|---|
| `jiff` | 1.1.0 | Unlicense OR MIT | 스케줄 시간 계산(`schedule.rs`): IANA 시간대, DST 건너뜀·반복 처리. `default-features = false`, `std` + `tzdb-bundle-always`만 |
| `jiff-tzdb` | =1.0.0(**직접 의존성**, `[workspace.dependencies]`에서 `default-features = false`로 고정; jiff가 쓰는 것과 같은 crate·버전) | Unlicense OR MIT(시간대 데이터는 IANA tzdb, 공개 도메인) | 실행 파일에 들어가는 시간대 데이터. 시스템 zoneinfo를 읽지 않으므로 결과가 OS에 따라 달라지지 않음. `schedule.rs`가 `jiff_tzdb::VERSION`을 읽고 데이터를 해시해 tzdb 표지를 만들기 때문에 직접 이름을 씀. jiff를 올릴 때 이 고정 버전도 jiff가 요구하는 버전과 맞춰야 함(두 버전이 갈라지면 표지가 실제 데이터와 달라짐) |
| `toml_edit` | 0.25.21 | MIT OR Apache-2.0 | Codex `config.toml`을 주석·배치를 지키며 편집(`mcp_reg`). `default-features = false`, `parse` + `display`만 |
| `toml_writer` | 1.x(전이, `display`) | MIT OR Apache-2.0 | toml_edit의 출력 |

`jiff-tzdb`의 데이터는 jiff-tzdb 버전이 바뀔 때 함께 바뀝니다. 갱신할 때 DST 시험(SEC-SCHED-02)을 다시 돌리고, 저장된
스케줄은 `schedule.rs`의 tzdb 표지가 바뀌면 다음 실행 시각을 원래 의도에서 다시 계산합니다. 첫 빌드 전 라이선스는
crates.io에서 다시 확인하세요(`jiff-tzdb` 1.0.0 원본의 `Cargo.toml`에서 라이선스 `Unlicense OR MIT` 확인함).

## 에이전트 브라우저 (bridge-browser)

루트 `Cargo.toml`의 `[workspace.dependencies]`에서 정확한 버전으로 고정하고 `crates/bridge-browser`만 씁니다(소유자
승인 2026-12-15, [agent-browser.md](docs/design/agent-browser.md)). 세 crate 모두 다른 의존성의 전이 의존성으로 이미
`Cargo.lock`에 있던 같은 버전이라 새로 내려받는 코드는 없습니다. WebSocket crate는 쓰지 않습니다(CDP는 파이프).

| crate | 버전 | 라이선스 | 용도 |
|---|---|---|---|
| `url` | 2.5.9 | MIT OR Apache-2.0 | 로그인 정보 입력의 출처 규칙(`origin.rs`): WHATWG URL 해석, IDNA로 ASCII 호스트 |
| `idna` | 1.1.0 | MIT OR Apache-2.0 | punycode 호스트의 유니코드 표시와 혼합 문자 경고 |
| `percent-encoding` | 2.3.2 | MIT OR Apache-2.0 | 값 검사 가림(`redact.rs`)의 URL 인코딩 형태 |

브라우저 자체는 번들하지 않습니다. 사용자의 PC에 설치된 Microsoft Edge를 실행합니다.

## 관리 GUI 알림 영역 아이콘 (Windows, B2)

`apps/desktop/Cargo.toml`의 `[target.'cfg(windows)'.dependencies]`에서 정확한 버전으로 고정합니다(소유자 승인
2026-12-08). Windows 빌드에만 들어가며, Linux·macOS의 관리 GUI는 이 crate 없이 빌드됩니다.

| crate | 버전 | 라이선스 | 용도 |
|---|---|---|---|
| `tray-icon` | 0.28.0 | MIT OR Apache-2.0 | 알림 영역 아이콘, 툴팁, 오른쪽 클릭 메뉴. `default-features = false` |
| `muda` | 0.22.2 | Apache-2.0 OR MIT | tray-icon의 메뉴(전이) |
| `keyboard-types` | 0.8.3 | MIT OR Apache-2.0 | muda의 단축키 형식(전이, 쓰지 않음) |
| `crossbeam-channel` | 0.5.17 | MIT OR Apache-2.0 | tray-icon·muda의 이벤트 채널(전이) |

`Cargo.lock`에는 macOS 대상의 전이 의존성 `objc2-core-graphics` 0.3.2도 추가되지만, 이 crate는 Windows 전용으로
선언했으므로 빌드하지도 내려받지도 않습니다. 아이콘 그림은 eframe에 이미 들어 있는 PNG 읽기로 풀며, 이미지·알림(토스트)
crate는 추가하지 않았습니다. 추가 당시 `cargo audit`에서 새 권고는 없었습니다.

## 데스크톱 VM 안의 게스트 프로그램 (bridge-vm-guest, Windows)

`crates/bridge-vm-guest/Cargo.toml`의 `[target.'cfg(windows)'.dependencies]`에서 정확한 버전으로 고정하고 이 crate만
씁니다(소유자 승인 2026-12-18, [agent-desktop-vm.md](docs/design/agent-desktop-vm.md) §7). 이미 `Cargo.lock`에 있던
같은 버전이라 새로 내려받는 코드는 없습니다. 다음 단계(UI Automation)의 COM 인터페이스 때문에 `windows-sys`가 아닌
`windows`를 씁니다.

| crate | 버전 | 라이선스 | 용도 |
|---|---|---|---|
| `windows` | 0.62.2 | MIT OR Apache-2.0 | Hyper-V 소켓, `SendInput`, Job Object, 프로세스, 셸 실행 |

## 모바일 앱(Android) 의존성

`apps/mobile/android/app/build.gradle.kts`에서 정확한 버전으로 고정합니다(테스트 전용 의존성은 생략).

| 의존성 | 버전 | 라이선스 | 용도 |
|---|---|---|---|
| `com.squareup.okhttp3:okhttp` | 5.4.0 | Apache-2.0 | Bridge와의 HTTPS·WebSocket(플랫폼 TLS, Keystore 키). [ADR-0005](docs/adr/0005-mobile-hardware-key-mtls.md) |
| `androidx.camera:camera-core`, `camera-camera2`, `camera-lifecycle`, `camera-view` | 1.5.3 | Apache-2.0 | 페어링 QR 카메라 스캔: 카메라 열기, 미리보기(`PreviewView`), 프레임 분석 |
| `com.google.zxing:core` | 3.5.4 | Apache-2.0 | 페어링 QR 해석. 순수 Java 해석기(`QRCodeReader`)만 씁니다 |

**QR 카메라 의존성을 넣은 이유 (2026-12-03, 소유자 요청):** 붙여넣기만으로는 휴대폰에서 페어링하기 어렵습니다.
Camera2를 직접 다루지 않고 CameraX를 쓴 것은 기기별 카메라 차이와 미리보기 회전·비율을 실기기 없이 검증할 수 없기
때문입니다. ZXing `core`는 네트워크, Play 서비스, 모델 파일이 없는 순수 해석기입니다. ML Kit 바코드 스캐너(Play 서비스
또는 내장 모델)와 pub.dev 스캐너 플러그인(추가 네이티브 코드와 전이 의존성)은 쓰지 않습니다.

- CameraX는 1.5.3을 골랐습니다. compileSdk 35면 되고, 1.6.0 이후는 `camera-camera2-pipe`, Dagger, atomicfu까지 가져옵니다.
- `camera-view`는 `camera-video`, AppCompat 1.1.0, Fragment 1.1.0을 전이로 가져옵니다(앱 코드는 쓰지 않음). 그 밖의 전이
  의존성은 AndroidX, Kotlin 코루틴, Guava `listenablefuture`, AutoValue 주석, JSpecify입니다. 이들의 공개 라이선스는
  Apache-2.0이지만 목록을 자동으로 만들지는 않았으므로 릴리스 전에 다시 확인하세요.
- 카메라 권한은 처음 스캔할 때 묻고, 거부해도 붙여넣기로 페어링할 수 있습니다.
- iOS는 AVFoundation만 쓰며 서드파티 코드가 없습니다.
