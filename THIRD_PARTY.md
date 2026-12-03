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
