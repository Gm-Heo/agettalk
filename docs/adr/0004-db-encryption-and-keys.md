# ADR-0004: DB 암호화와 키 보관

- 상태: **채택 — Windows 구현 · Linux 구현(2026-12-04, S2~S9, 실제 기기 검증은 소유자) · macOS 코드만(Mac에서 미실행)** · 2026-12-01
- 구현: `crates/bridge-storage` (`seal.rs`, `db.rs`, `store.rs`, `protect.rs`, `handle.rs`, `acl.rs`, `record.rs`)
- **복구는 진단만 한다(4단계, 부록 7-나).** `agettalk-bridge recover`는 거부된 시작의 원인과 선택지(최신 사본, FORGET, 최신 Bridge 설치)를 보여 줄 뿐 검토가 필요한 저장소를 받아들이지 않는다. 독립 리뷰 전에는 배포하거나 실제 데이터에 쓰지 않는다.

## 결정 요약

1. **SQLCipher 4.20.0으로 DB 전체를 페이지 단위로 암호화한다.** Windows에서는 SQLCipher에 포함된 libtomcrypt provider를 C 컴파일러만으로 빌드한다. OpenSSL, perl, nasm은 필요 없다.
2. SQLCipher는 **예전의 유효한 페이지나 파일을 되돌려 놓는 것**을 탐지하지 못한다. 그래서 각 레코드를 **별도 키의 AES-256-GCM으로 한 번 더 암호화**하고, 커밋마다 갱신하는 **root 해시**와 DB 밖의 **anchor 파일**로 삭제·재생·롤백을 탐지한다.
3. DB 키, 서버 TLS 키, Device CA 키는 각각 별도의 **DPAPI(CurrentUser)** blob으로 보관한다(Windows). Linux는 비밀번호로 잠근 키 파일, macOS는 로그인 키체인의 KEK로 감싼다(아래 "키 보호"). 평문/메모리 대체 경로는 없다.

## SQLCipher 평가 결과 (2026-12-01, 이 PC에서 실제 빌드)

환경: Windows 11 x64, MSVC 2022 Build Tools, Git for Windows의 MSYS perl 5.38.2, nasm 없음. 저장소와 분리된 임시 프로젝트에서 먼저 확인했다.

| 시도 | 결과 |
|---|---|
| `bundled-sqlcipher` (rusqlite 0.38.0, 0.43.0) | 실패: `Missing environment variable OPENSSL_DIR or OPENSSL_DIR is not set` |
| `bundled-sqlcipher-vendored-openssl` (0.38.0, 0.43.0) | 실패: OpenSSL `Configure`가 Git perl에 없는 `Locale/Maketext/Simple.pm`에서 중단. 0.38.0에서 임시 stub으로 진단하니 다음 모듈 `ExtUtils/MakeMaker.pm`에서 중단. 그 이후는 실행하지 못했으므로 MSYS perl로 빌드할 수 있는지는 모른다 |
| **`sqlcipher-src`의 libtomcrypt provider** (rusqlite 0.43.0, 수정한 `libsqlite3-sys` 0.40.0) | **성공.** SQLCipher 4.20.0 community / libtomcrypt 1.18.2 / SQLite 3.54.1. 파일에 평문·SQLite 헤더·스키마 없음. 잘못된 키와 키 없음은 거부, 변조된 페이지는 HMAC 오류로 거부. 첫 빌드 약 1분 |

처음에는 앞의 두 결과만 보고 SQLCipher를 빌드할 수 없다고 판단해 일반 SQLite + 레코드 암호화로 구현했다. 보안 권고 때문에 rusqlite를 올린 뒤 다시 평가하다가 세 번째 방법을 찾아 SQLCipher로 바꿨다. 기존의 레코드 암호화와 root/anchor는 롤백 탐지에 필요하므로 유지했다.

의존성: `rusqlite =0.43.0`, `sqlcipher-src`(정확한 버전과 체크섬은 `Cargo.lock`), 기존 `ring =0.17.14`. RUSTSEC-2026-0459(조작된 `-wal`로 메모리 노출, SQLite < 3.54.0)를 피하려면 rusqlite 0.41 이상이 필요해 **MSRV를 1.88에서 1.89로 올렸다.** 이 저장소는 WAL을 쓰지 않으므로(journal `DELETE` 모드) DB 옆에 `-wal`이나 `-shm`이 있으면 DB를 열기 전에 거부한다.

### `third_party/libsqlite3-sys` (수정본)

upstream은 Windows에서 OpenSSL 없이 SQLCipher를 빌드할 수 없다. 그래서 crates.io의 0.40.0을 저장소에 넣고 `[patch.crates-io]`로 사용한다. C 코드는 바꾸지 않았다. 바꾼 것은 `build.rs`의 Windows 분기(추가·삭제 합계 13줄)와 쓰지 않는 파일 삭제뿐이다(`AGETTALK_PATCH.md`).

- **`cargo audit`은 패치한 path 패키지 `libsqlite3-sys`를 crates.io 권고와 대조하지 않는다.** 따라서 `libsqlite3-sys` 권고는 자동으로 보고되지 않는다. 반면 SQLCipher/SQLite/libtomcrypt의 C 소스를 담은 `sqlcipher-src`는 crates.io registry에서 오므로(`Cargo.lock`에 registry source와 checksum이 있다) audit이 대조한다. 다만 RustSec에 그 crate 이름으로 등록된 권고만 잡히고, C 라이브러리 자체의 공지(SQLite, SQLCipher, libtomcrypt)가 자동으로 반영된다는 뜻은 아니다. audit 결과 0건이 안전을 뜻하지 않으며, 업데이트할 때마다 RustSec과 그 공지를 직접 확인해야 한다.
- 원본 crate를 이 저장소에서 재현 가능하게 비교하는 자동 검사는 아직 없다.
- libtomcrypt 1.18.2는 순수 소프트웨어 구현이다. **AES-NI를 쓰지 않으며, 표 기반 AES는 상수 시간이 아닐 수 있다.** 같은 PC에서 실행되는 공격자의 캐시 타이밍 공격은 방어 대상으로 주장하지 않는다. libtomcrypt의 다른 기능(ASN.1, 공개키 등)도 컴파일되지만 SQLCipher provider는 AES, SHA-1/256/512, HMAC, PBKDF2, Fortuna만 사용한다. libtomcrypt 자체에 대한 감사나 취약점 검토는 하지 않았다.
- **macOS·Linux(설계 D2, S0):** 모든 OS에서 libtomcrypt provider를 쓴다(OpenSSL·CommonCrypto는 명시적으로 요청할 때만, 출시 빌드는 요청하지 않음). Unix에서는 `-DSQLITE_DEFAULT_FILE_PERMISSIONS=0600`을 더한다. Linux 출시 빌드는 glibc와 libgcc_s만 동적으로 링크한다(`scripts/package-linux.sh`가 다른 라이브러리가 있으면 패키지를 만들지 않음). Unix의 난수는 `/dev/urandom`이며, 실패하면 아래와 같이 `_rng_ansic()`으로 넘어간다. macOS 빌드는 실행하지 않았다.

### SQLCipher provider의 난수 (정정, 소스로 확인)

이 ADR의 이전 판은 "난수는 Windows `CryptGenRandom`으로 초기화하고, 실패하면 provider가 오류를 낸다"고 적었다. **틀렸다.** `sqlcipher-src`의 소스는 다음과 같다.

- `libtomcrypt/prngs/rng_get_bytes.c`의 `rng_get_bytes()`는 Windows에서 먼저 `_rng_win32()`(`CryptAcquireContext`/`CryptGenRandom`)를 시도한다. 0바이트를 돌려주면(실패) **오류를 내지 않고** 같은 파일의 `_rng_ansic()`으로 넘어간다. `_rng_ansic()`은 `clock()` 값이 바뀌는 타이밍의 흔들림(jitter)에서 비트를 뽑는다. 암호학적 난수원이 아니며 `_WIN32_WCE`가 아닌 한 `ANSI_RNG`가 정의되어 이 대체 경로가 컴파일된다.
- `sqlcipher.c`의 `sqlcipher_ltc_activate()`는 `rng_get_bytes(random_buffer, FORTUNA_MAX_SZ, NULL)`로 Fortuna를 시드한다(`FORTUNA_MAX_SZ` = 32). 확인하는 것은 **32바이트를 받았는지뿐**이며, 어느 난수원에서 왔는지는 알 수 없다. 실패하는 경우는 32바이트를 못 받았을 때(두 난수원 모두 실패)뿐이다.
- 이후 `sqlcipher_ltc_random()`은 이 Fortuna에서 읽는다. 따라서 Windows의 `CryptGenRandom`이 실패하는 환경에서는 조용히 타이밍 jitter로 시드된 생성기가 쓰인다.

**이 생성기에 의존하는 것**(`sqlcipher.c`의 `provider->random()` 호출 지점 전부): 파일 첫 16바이트의 **SQLCipher salt**(`sqlcipher_codec_ctx_init_kdf_salt`), **페이지마다 쓰는 IV**(`sqlcipher_page_cipher`), 그리고 SQLCipher 내부의 메모리 소거용 난수와 메모리 마스크(`xoshiro` 시드, `sqlcipher_shield_mask`). salt와 IV는 비밀이 아니라 유일성이 중요하므로, 예측 가능해지면 페이지 암호화의 IV 유일성과 salt 유일성이 약해진다. 키 자체의 비밀성은 아래의 이 생성기와 무관한 키에 달려 있다.

**의존하지 않는 것**(코드로 확인): `db.key`의 두 키(레코드 봉인 키와 SQLCipher 키)와 store id는 `store.rs`에서 `bridge_security::rng::random_bytes`로 만들며, 이는 `getrandom::fill`이고 실패하면 `RngError`로 시작을 거부한다(`bridge-security/src/rng.rs`, 약한 난수로 대체하지 않음). 레코드 AES-GCM nonce도 `seal.rs`에서 같은 `random_bytes`를 쓴다. 즉 **SQLCipher 키와 레코드 키, 레코드 nonce는 libtomcrypt의 `rng_get_bytes`를 거치지 않는다.** TLS 키와 Device CA 키는 rcgen/ring이 만든다.

**미해결 보강 항목(이번에 바꾸지 않음):** provider의 난수원을 `getrandom`/`BCryptGenRandom`으로 대체하거나 `_rng_win32()` 실패 시 시작을 거부하도록 `third_party`에서 패치하는 것. 그 전까지는 위 한계를 알고 있어야 한다.

## 암호화 경계

**1계층: SQLCipher.** 페이지별 AES-256-CBC + HMAC-SHA512와 무작위 256비트 raw key를 사용한다(비밀번호에서 키를 유도하지 않음). journal의 페이지도 암호화된다. 일반 SQLite는 `PRAGMA key`를 **조용히 무시하고 평문으로 저장**하므로, `cipher_version`이 없으면 아무것도 읽거나 쓰기 전에 실패한다. `cipher_memory_security=ON`이며, 키 문장이 만들어지기 전에 켠다(이 pragma는 codec context가 필요 없는 프로세스 전역 스위치다. `sqlcipher.c`의 해당 분기에 `ctx` 검사가 없다).

**설정을 고정한다.** SQLCipher 4.20.0의 기본값에 맡기지 않고, 키를 지정한 직후 첫 읽기 전에 `cipher_use_hmac=1`, `cipher_hmac_algorithm=HMAC_SHA512`, `cipher_kdf_algorithm=PBKDF2_HMAC_SHA512`, `kdf_iter=256000`, `cipher_page_size=4096`, `cipher_plaintext_header_size=0`을 명시한다(순서도 이 순서). 이어서 이 값들과, 읽기만 되는 `fast_kdf_iter=2`, `cipher_hmac_pgno=le`, `cipher_hmac_salt_mask=3a`를 다시 읽어 하나라도 다르거나 **결과가 비어 있으면**(codec context가 없을 때 SQLCipher는 오류 없이 행을 돌려주지 않는다) 열기를 거부한다. 저장 형식은 바꾸지 않았으므로 이전에 만든 store와 기본값으로 만든 DB는 그대로 열리고, 다른 페이지 크기·HMAC 설정·KDF 알고리즘·평문 헤더로 만든 DB는 거부된다(`db.rs`의 테스트, 프로세스 기본값 `cipher_default_*`가 달라져도 고정값이 이긴다는 것은 하위 프로세스 테스트로 확인).

**raw key는 passphrase KDF를 거치지 않는다.** `x'<64 hex>'` 형식의 키는 SQLCipher가 그대로 암호화 키로 쓰며(`sqlcipher_cipher_ctx_key_derive`의 raw key 분기), `kdf_iter`(256000회 PBKDF2)는 이 키에 적용되지 않는다. 따라서 **KDF 반복 횟수가 이 키를 보호한다고 주장하지 않는다.** 키의 강도는 무작위 256비트라는 데서 나온다. `kdf_iter`는 형식의 일부로 고정·확인할 뿐이다. raw key에서도 의미가 있는 것은 페이지 HMAC 키를 raw key에서 유도할 때 쓰는 KDF 알고리즘(`fast_kdf_iter`=2회), HMAC 설정, 페이지 크기, 평문 헤더 크기다.

**키 문장의 오류.** `PRAGMA key = "x'..'"`가 실패하면 rusqlite 오류(`SqlInputError`)의 Display에는 SQL 전체, 즉 키가 들어간다. SQLCipher가 이런 오류를 실제로 내는지는 확인하지 못했다. 그래서 키 문장의 모든 오류를 출처도 SQL도 없는 고정 오류(`DbError::KeyRejected`, Display와 Debug 모두 키 없음)로 바꾸고, 오류가 들고 있던 SQL 사본은 버리기 전에 지운다. 다른 문장의 오류에는 키가 들어가지 않는다(키는 이 한 문장에만 있다). 키 문장을 만드는 버퍼는 계속 `Zeroizing`으로 지운다. SQLCipher의 로그 콜백을 켜면 SQLCipher가 `key`/`rekey` pragma만은 로그에서 제외한다(`sqlcipher_codec_pragma` 맨 앞). 이 저장소는 SQLite 로그 콜백을 설정하지 않는다.

**`test-hooks` feature는 release 빌드에 들어가면 안 된다.** `bridge-storage`와 `bridge-daemon`의 `test-hooks`(오류 주입, 내부 접근)는 일반 `cargo build --release -p bridge-daemon`에는 들어가지 않는다. 그러나 workspace 빌드에서 feature 통합으로 켜질 수 있으므로(예: `--all-targets`는 dev-dependency를 빌드하고, 그 dev-dependency가 이 feature를 켠다) 두 crate의 `lib.rs`에 `debug_assertions`가 꺼진 상태에서 `test-hooks`가 켜져 있으면 `compile_error!`이 나게 했다. 결과:

- **`cargo test --release`는 일부러 동작하지 않는다.** 테스트는 debug 프로필로 실행한다: `cargo test -p bridge-storage`, `cargo test -p bridge-daemon`.
- 이 보호는 `debug_assertions`에 의존한다. `debug-assertions = true`로 만든 사용자 정의 프로필(또는 release에서 `debug-assertions`를 켠 설정)은 이 검사를 우회할 수 있다. release로 내보내는 프로필에서 그렇게 하지 않는다.
- 배포 빌드의 feature 트리 확인(dev-dependency를 뺀 트리여야 하므로 `-e normal,build`가 필요하다. 출력이 **0**이어야 한다): `cargo tree -p bridge-daemon -e normal,build,features | grep -c test-hooks`. `-e features`만 쓰면 dev-dependency가 포함되어 `test-hooks`가 보이지만 이는 테스트 빌드의 트리다. 컴파일 확인: `cargo check --release -p bridge-daemon`은 통과해야 하고, `cargo check --release -p bridge-daemon --features test-hooks`는 `the test-hooks feature must not be enabled in a release build` 오류로 실패해야 한다.

**2계층: 레코드 암호화.** AES-256-GCM과 무작위 96비트 nonce를 사용한다. 로컬 관리 작업 빈도는 키당 2^32회 한도에 비해 무시할 만하다. AAD = 도메인 문자열 ‖ store id(무작위 128비트) ‖ **schema 버전** ‖ **테이블** ‖ **행 키**이며, 가변 길이 필드에는 길이를 붙인다. 대상은 기기 레코드 전체, bridgeId, SPKI 지문, Device CA 인증서, 긴급 차단·업데이트 상태, 감사 항목, manifest이다. anchor 파일은 2계층만 사용한다.

`db.key`에는 서로 독립적인 무작위 키 두 개(레코드용, SQLCipher용)가 들어 있다. 하나로 다른 쪽을 열 수 없다. 다만 같은 blob에 보관하므로 blob이 풀리면 둘 다 노출된다. 개인키는 DB에 저장하지 않는다.

**평문으로 남는 메타데이터:**

- 파일 이름, 크기, 수정 시각. DB 크기와 변화로 저장량과 활동 시점을 추정할 수 있다.
- DB 파일 첫 16바이트(SQLCipher salt)
- 쓰기 중에만 있는 rollback journal의 헤더와 페이지 번호(어떤 페이지가 바뀌는지)
- 키 파일의 DPAPI blob에 있는 마스터 키 GUID 같은 메타데이터. `anchor`의 길이는 일정하다.
- `initialized`와 `bridge.lock`의 존재. `initialized`의 내용은 고정된 안내문이다.

테이블 이름, 스키마, 행 키(deviceId), 행 수, 본문 길이, schema 버전은 SQLCipher로 가려진다.

journal은 `DELETE` 모드다(WAL 미사용). `synchronous=EXTRA`, `temp_store=MEMORY`, `secure_delete=ON`. `secure_delete`가 SSD에서의 완전 삭제를 보장하지는 않는다.

## 변조·삭제·교환·롤백

아래의 행 단위 시험은 실제 SQLCipher 키로 DB를 열어 수정한다. 따라서 2계층 검사가 SQLCipher에 의존하지 않는다는 것도 확인한다.

커밋마다 같은 트랜잭션에서 암호화된 manifest를 교체한다. manifest에는 `generation`(+1), 모든 기기/상태 행과 감사 체인을 묶은 `root`, 직전 커밋의 `prev_root`가 있다. 다음 root는 DB에서 다시 읽은 행이 아니라 검증된 메모리 인덱스로 계산하므로, 실행 중 파일이 변조되어도 다음 커밋이 이를 정상으로 승인하지 않는다. `anchor` 파일에는 마지막 커밋의 generation과 root가 암호화되어 있다.

| 공격/사고 | 처리 |
|---|---|
| 파일 비트 변조, 페이지 교환 | SQLCipher 페이지 HMAC 실패 → 시작 거부 |
| SQLCipher 키를 가진 공격자가 본문을 변조하거나 다른 행·테이블·store로 교환, schema 번호 변경 | AEAD 실패(또는 `NewerSchema`) → 시작 거부 |
| 예전의 유효한 페이지를 되돌림 | SQLCipher는 탐지하지 못함 → root 불일치로 시작 거부(행 단위로 시험, 페이지 단위로는 따로 시험하지 않음) |
| DB 옆에 `-wal`/`-shm` 추가 | DB를 열기 전에 거부 |
| 행 삭제, 감사 로그 앞·뒤 잘라내기 | root 불일치 → 시작 거부 |
| **폐기된 기기의 행만 폐기 전 암호문으로 되돌림** | 암호문 자체는 유효하지만 root 불일치 → 시작 거부 |
| trigger/view 추가 | 스키마 SQL이 정확히 일치하지 않음 → 시작 거부 |
| **DB 파일만 예전 사본으로 교체** | anchor와 불일치 → `RolledBack`, 시작 거부 |
| 같은 generation의 다른 이력(fork) | root 불일치 → `RolledBack` |
| anchor가 정확히 한 세대 뒤처짐(커밋 직후 crash) | `prev_root`가 이어질 때만 허용하고 anchor를 갱신 |
| **`bridge.db`와 `anchor`를 같은 시점의 예전 사본으로 함께 복원**(디렉터리 전체 복원 포함) | HKCU 기록과 달라 `ReviewRequired`로 시작 거부. 저장된 변경과 기록의 값은 바꾸지 않으며(아래 "시작" 참고), 최신 사본을 되돌리면 검토 없이 열림 |
| **HKCU도 같은 시점으로 되돌아간 복원**(디스크 이미지, VM 스냅샷, 프로필 전체) | **탐지하지 못한다. 폐기된 기기가 되살아나거나 긴급 차단이 사라질 수 있다** |
| 폴더 이동·복사·이름 변경, generation 2 이상에서 기록 없음, 다른 store의 기록, 손상된 슬롯 | 검토가 필요하므로 시작 거부 |
| 기록은 남아 있는데 폴더가 비어 있음 | `StoreRemoved`. 첫 실행으로 보지 않고 새 신원을 만들지 않음 |
| 레지스트리 접근 오류, 모든 DPAPI 오류, 더 새롭거나 알 수 없는 기록 | 시작 거부. 손상, 삭제, 검토로 바꾸지 않고 기록을 그대로 둠 |

## 디렉터리 밖의 롤백 기록

마지막 커밋의 store id, 경로 id, 상태, 순번, generation, root를 DPAPI CurrentUser로 보호해 `HKCU\<기록 위치>\<경로 id>`의 두 슬롯(`A`, `B`)에 번갈아 쓴다. 형식과 손상 판단 규칙은 `record.rs`에 있다. 출시할 프로그램은 `Software\AGETTALK\Bridge\Rollback`을 쓰며 라이브러리에는 기본값이 없다. `test-hooks`가 켜진 빌드는 시험용 키만 허용한다.

**시작:** 경로와 권한 확인 → 잠금(링크를 따라가지 않음) → 폴더 안의 모든 항목 확인 → 기록 열기(먼저 flush한 뒤 읽음) → 쓰기 없이 부품·키·DB·anchor·신원 확인(`check_existing`) → **`decide` 한 번**. 중단된 트랜잭션을 SQLite가 되돌리는 것은 예외다. **거부하더라도 "아무것도 바뀌지 않았다"고 하지 않는다.** 없던 폴더와 `bridge.lock`이 생기거나, 기록 키가 flush되거나(Windows가 아직 쓰지 않은 값도 함께 써질 수 있음), SQLite가 중단된 트랜잭션을 되돌릴 수 있다. 저장된 변경과 기록의 값은 바꾸지 않는다. `Serve`, `CreateRecord`, `UpdateRecord`일 때만 계속한다. 첫 실행은 빈 폴더이고 기록이 없을 때만 store를 만든 뒤 폴더를 다시 검사하고 같은 확인을 거친다. 그다음 anchor 복구 → 기록 생성·갱신 → 마이그레이션 단계마다 `catch_up`·커밋·anchor·`advance` → `initialized` 표시 → 설치 버전 올리기(일반 커밋) 순서다. 하나라도 실패하면 listener를 열지 않는다.

**커밋:** 요청을 처리하기 전에 `ready()`가 불확실한 DB 결과를 확정하고 anchor를 맞춘 뒤 `catch_up`을 호출한다. 커밋은 **DB → anchor → `advance`(슬롯 다시 확인, 쓰기, flush) → 성공 보고** 순서다. 변경이 없는 호출도 셋이 모두 최신일 때만 `Ok`다. **자신의 커밋 뒤에는 `catch_up`을 호출하지 않는다.** 커밋 뒤에 anchor나 기록이 실패하면 항상 `AnchorBehind`("저장됨, 보호 정보가 늦음")이며, 절대 `NotSaved`가 아니다. 쓰기 직전에 대상 슬롯을 다시 읽어 더 새롭거나 알 수 없는 값, 더 높은 순번, 읽기·DPAPI 오류가 있으면 덮어쓰지 않는다. **이 확인과 쓰기는 원자적이지 않으며 같은 사용자의 변조를 막지 않는다.** `RecordStore`는 `Store`의 마지막 필드라서 DB가 먼저 닫힌 뒤 레지스트리 키와 잠금이 해제된다.

**다시 시도해도 소용없는 오류:** `StoreCause`가 타입으로 구분한다. 여러 오류를 합쳐도 이 정보는 유지된다. 이런 오류가 한 번 나오면 저장소와 daemon은 더 이상 쓰지 않는다. 차단과 폐기는 메모리에서 즉시 적용되고 실제 결과대로 보고되며, 다시 시도하라는 안내는 나오지 않고 승인을 다시 할 수도 없다. 디스크, 레지스트리, DPAPI 오류는 나중에 해결될 수 있으므로 확실한 경우만 포함한다.

`saving_stopped`는 revision과 같은 mutex 구간에서 설정되고 다시 풀리지 않는다. 다음을 확인했을 때 설정된다: (1) 쓰기가 영구 오류로 실패함, (2) **읽기**가 영구 오류로 실패함(결과를 기다리는 쪽이 없어도 확인함), (3) **저장 작업자가 패닉으로 끝남**. (3)은 아무도 저장소를 쓰지 않을 때도 확인한다. 작업자를 기다리는 전용 스레드가 끝을 알려 주며, 저장소를 주기적으로 확인하거나 호출하지 않는다. 일시적인 오류로는 설정하지 않는다. **`saving_stopped`가 false라고 저장할 수 있다는 뜻은 아니다.** 작업자가 멈췄거나, 패닉으로 저장소를 닫는 중에 멈췄거나, 다음 호출에서야 드러날 오류가 있으면 아직 알 수 없다.

**성능:** 이 PC에서 다른 빌드가 실행 중일 때 커밋 300번을 측정했다. HKCU flush는 중앙값 3.8 ms, p99 12.4 ms, 최대 18.0 ms였다. 커밋 전체는 중앙값 174.3 ms, 최대 684.3 ms였고 대부분 느린 디스크의 DB 시간이다. 다른 PC, 큰 hive, 부하가 큰 환경의 값은 아니다. 커밋은 소유자의 승인·거절·폐기·차단·해제와 소유자가 승인한 기기의 철회에서만 발생한다. 페어링 요청, 틀린 token, 세션 종료만으로는 저장소를 호출하지 않는다(`pairing_requests_alone_never_reach_the_store`). G4 전에는 실제 네트워크 부하에서도 확인해야 한다. **빈번한 메시지 저장에는 이 커밋 경로를 쓰지 않는다.**

**한계:** HKCU까지 같은 시점으로 돌아간 복원은 탐지하지 못한다(`known_limit_restoring_the_registry_as_well_is_not_detected`). 같은 사용자의 악성 코드와 관리자는 범위 밖이다. 실제 정전, System Restore, 두 번째 Windows 계정, 로밍·필수·임시 프로필은 시험하지 않았다. **프로세스 강제 종료 시험은 정전 시험이 아니다.** Linux는 같은 판단 표를 Docker 컨테이너의 실제 store로 시험했고(S5), 실제 기기·재부팅·정전은 소유자 확인 전이다. macOS는 실행하지 않았다. 성공을 보고하기 전의 변경은 잃을 수 있다. `AnchorBehind` 상태에서 직전 사본으로 교체하면 탐지하지 못한다.

### 복구 명령 (`agettalk-bridge recover`, 부록 7-나)

**받아들이지 않는다.** 소유자 결정 D1에 따라 롤백·분기·복원 가능성이 있는 저장소는 모든 기기 폐기(REVOKE ALL)로도 받아들이지 않는다. 1단계에서 만든 REVOKE ALL 경로(`RevokeRequest`, `RevokePermit`, `Reviewing`, `RevokedAll`, `begin_review`, `finish_review`, 자발적 복구)는 모두 지웠다. 어떤 빌드도 `ReviewPending`을 쓰지 않으며, 예전 개발 빌드가 쓴 값은 계속 읽어 `RecoveryUnfinished`(FORGET만)로 판단한다.

**진단:** 시작과 같은 옵션(`Bridge::store_options`), 같은 검사, 같은 `decide`를 쓰되 store를 만들지 않는다(`Recovery::inspect`). 판단은 wildcard 없는 표 하나로 정한다: 기록과 일치(`Serve`)·한 커밋 차이(`UpdateRecord`)·첫 실행·generation 1은 할 일 없음(10), 검토 사유는 "최신 사본만"(`NoRecord`, `DifferentStore`, `DamagedSlot`, `Mismatch`) 또는 "FORGET만"(`NoReadableRecord`, `RecoveryUnfinished`, `ImpossibleSlots`)(11), 빈 폴더와 남은 기록(`StoreRemoved`)은 "최신 사본 또는 FORGET", 거부 사유는 시작과 같은 오류(1, 더 새로운 기록이면 최신 Bridge 설치 안내). 네트워크, listener, 페어링, Bridge는 열지 않는다. 확인 전에 바뀔 수 있는 것은 시작과 같다(폴더와 `bridge.lock` 생성, 기록 flush, SQLite hot journal 되돌리기).

**FORGET:** `StoreRemoved`에서만, 즉 저장소를 먼저 옮겨 폴더에 잠금 파일만 남았을 때만 제시한다. 그래서 FORGET 뒤에 저장소가 기록 없이 남는 일이 없고, 옮긴 예전 폴더를 다시 넣으면 `NoRecord`(새 첫 실행 뒤면 `DifferentStore`)로 거부된다. 확인은 대화형 콘솔에서 정확히 `FORGET <경로 id 앞 8자리>`(128바이트 이하 한 줄, 다듬지 않음)이며 그렇지 않으면 8로 끝난다. 타입 허가(`ForgetRequest` → `ForgetPermit`)는 그 검사를 한 `RecordStore`에서만 쓸 수 있다. 지우기 전에 같은 잠금 아래에서 폴더가 여전히 비었는지, 키 경로를 `HKCU\Software`부터 다시 따라가 링크와 느슨한 권한이 없는지, 키에 하위 키나 `A`·`B` 외의 값이 없는지, 두 값이 검사한 값과 바이트 단위로 같은지 확인한다. 하나라도 다르면 아무것도 지우지 않는다(9). 순서는 **한 슬롯 삭제 → flush → 다른 슬롯 삭제 → flush**이며, 유효 값을 먼저(오래된 것 먼저), **손상 값을 마지막에** 지운다(`forget_order`). 손상 값은 유효 값보다 새로운 기록이었을 수 있기 때문이다. 프로세스가 어디서 멈추든 남는 것은 두 값, 최신 유효 값 하나, 손상 값 하나, 또는 없음이다. 없음이 아니면 다시 `StoreRemoved`(FORGET 다시), 없음은 첫 실행이다. 남은 값보다 예전 사본은 계속 거부된다. 유효 값이 남지 않으면 generation 1 사본은 받아들인다(기기와 차단이 없으므로 의도된 동작). 그 밖의 예외는 이 프로그램이 함께 쓰지 않는 두 유효 값(`ImpossibleSlots` 등)뿐으로, 그 사이에서 멈추면 남은 값과 맞는 사본이 열린다(부록 7-나 리뷰 후 수정의 표). 파일, 폴더, 키, DPAPI 키는 지우지 않는다. 프로세스를 각 단계 앞에서 죽이는 시험이 있다(정전 시험은 아니며, 삭제와 flush가 이 순서로 디스크에 남는지는 Microsoft 문서로 확인하지 못했다).

| `recover` 종료 코드 | 의미 |
|---|---|
| 0 | FORGET 완료 |
| 1 | 판단 전 오류(실행 중인 Bridge 포함), 또는 시작과 같은 거부 |
| 2 | 잘못된 명령줄, 또는 콘솔이 아님(아무것도 열지 않음) |
| 8 | FORGET을 확인하지 않음(틀린 문구, 입력 끝, Ctrl-C). 바뀐 것 없음 |
| 9 | FORGET이 끝나지 않음(지우기 전 확인 실패 또는 결과 모름) |
| 10 | 복구할 것 없음 |
| 11 | 검토가 필요하며 `recover`가 여기서 할 수 있는 일은 없음 |

## 키 보호

- `KeyProtector` trait. Windows 구현은 DPAPI `CurrentUser` + `CRYPTPROTECT_UI_FORBIDDEN`이다.
- entropy `AGETTALK/bridge-storage/v1/<용도>`는 코드에 공개된 **용도 구분값이며 비밀이 아니다.**
- 보호되는 내용에는 용도 라벨과 store id도 있다. 키 파일을 서로 바꾸거나 같은 Windows 사용자의 다른 store에서 가져오면 거부한다. 복호화한 개인키의 SPKI도 DB의 값과 대조한다.
- 서버 키와 Device CA 키는 서로 다른 키이고 파일도 다르다. 같은 키이면 거부한다. 서버 인증서는 저장하지 않고 시작할 때마다 같은 키로 다시 만든다. 따라서 pin(SPKI)은 그대로이고 유효기간과 SAN만 새로워진다. Device CA 인증서(10년)는 저장한다.
- **한계:** DPAPI는 다른 사용자와 오프라인 디스크 접근으로부터 보호한다. **같은 사용자로 실행 중인 악성 코드는 DPAPI를 호출해 키를 얻고 store를 위조할 수 있다.** 관리자나 도메인 DPAPI 백업 키를 가진 주체도 범위 밖이다. 관리자가 비밀번호를 강제로 재설정하면 DPAPI 데이터를 잃을 수 있고, 그러면 시작이 거부된다.
- **Zeroize는 가능한 범위에서만 적용한다.** 키를 감싸고 푸는 버퍼, DPAPI 출력 버퍼, 복호화 버퍼는 지운다. `ring`의 확장 키, `PRAGMA key`를 처리하며 rusqlite/SQLCipher가 만든 키 사본, rustls와 rcgen `KeyPair` 내부 사본, 파싱된 구조체는 지우지 못하며 프로세스 메모리에 남는다. 페이지 파일과 크래시 덤프도 보호하지 않는다.
- 기본 위치와 `--data-dir`에 같은 규칙을 쓴다. 로컬 고정 NTFS 볼륨만 허용하고, 볼륨 루트부터 모든 상위 폴더와 데이터 디렉터리 안의 모든 항목을 열기 전에 검사한다. 다른 계정에는 데이터 디렉터리의 읽기 권한도 허용하지 않으며 reparse point와 하드 링크를 거부한다. 새 디렉터리는 보호된 DACL로 만든다. **안전하지 않은 기존 ACL은 바꾸지 않고 시작을 거부한다.** HKCU 기록 키의 권한도 확인한다. ACL을 고치기 전에 열린 핸들과 두 번째 계정의 실제 공격은 시험하지 않았다.
- **macOS·Linux 키 보호(docs/design/unix-bridge.md 2.1, 2026-12-04).** 두 OS 모두 `WrappedKek`를 쓴다. 각 비밀은 KEK(32바이트)로 AES-256-GCM 암호화하며 blob은 `AGTWRP01 | nonce(12) | 암호문 | tag(16)`, AAD는 DPAPI entropy와 같은 `AGETTALK/bridge-storage/v1/<용도>`다. 다른 용도, 변조, 다른 KEK는 모두 인증 실패로 거부한다.
  - **macOS Keychain:** 로그인 키체인의 generic password(service `io.initl.agettalk.bridge`, account `kek-v1`)에 KEK를 둔다. "항목 없음"일 때만 새로 만들고 다시 읽어 확인하며, 그 밖의 실패(거부, 잠김, SSH 등)는 시작 거부다. **Mac에서 한 번도 실행하지 않았다**(Linux에서 `aarch64-apple-darwin` 컴파일 검사와 가짜 키체인 시험만 했다). S5 전까지 `platform_protector()`는 macOS에서도 거부하고 Keychain을 부르지 않는다. S5에서는 빈 데이터 폴더일 때만 항목을 만든다.
  - **Linux 비밀번호 키 파일:** `$XDG_STATE_HOME/agettalk/bridge-key`(폴더 0700, 파일 0600, 소유자 본인, 링크 1개, 경로에 링크 없음, 로컬 파일시스템). 형식은 97바이트 `AGTKEK01 | kdf=1(Argon2id v0x13) | m_kib, t, p(각 u32 LE) | salt(16) | nonce(12) | GCM(Argon2id(비밀번호), KEK)+tag`, AAD는 헤더 전체(0..49)다. 기본 m=64 MiB, t=3, p=1이고, 헤더 값은 Argon2를 돌리기 전에 상한(m 19 MiB~1 GiB, t 1~16, p 1~8)으로 검사한다. 비밀번호는 12자 이상. `agettalk-bridge init-key`로 만들고 `change-passphrase`로 같은 KEK를 다시 감싼다. 데몬은 키를 만들지 않는다(없으면 `init-key` 안내와 함께 거부).
  - **Linux 잠금 해제(S7, 결정 D1):** 시작은 아무것도 열기 전에 키 파일을 검사하고, 터미널이 있으면 echo 없이 묻고(3번), 없으면(systemd 사용자 서비스) `$XDG_RUNTIME_DIR/agettalk/unlock-<16자리>.sock`(0600, 폴더 0700, 서버·클라이언트가 서로의 uid를 확인한 뒤에만 읽고 씀)만 열어 `agettalk-admin unlock-keys`를 기다린다. **키 파일은 시도마다 다시 읽는다**(S7 리뷰: 기다리는 동안 `change-passphrase`를 하면 새 비밀번호만 통함). 같은 데이터 폴더의 대기는 `unlock-<16자리>.lock`의 `flock`으로 하나뿐이며, 두 번째 시작은 첫 번째의 소켓을 건드리지 않고 거부된다. 비밀번호를 받기 전에 코어 덤프를 끈다(`RLIMIT_CORE` 0, `PR_SET_DUMPABLE` 0; CLI의 `unlock-keys`, `init-key`, `change-passphrase`, `recover`도 같음). 무인 잠금 해제는 없다.
  - **Unix 롤백 기록(S5):** 레지스트리 대신 `$XDG_STATE_HOME/agettalk/rollback/<경로 id>/A`·`B`(macOS는 `~/Library/Application Support/AGETTALK Guard/…`). 쓰기는 `.tmp`에 쓰고 fsync → rename → 폴더 fsync로 "set 후 flush"를 대신한다. 값 형식, `decide`, A/B 교대, FORGET 순서는 Windows와 같은 코드다. 기록 폴더가 데이터 폴더와 같거나 안쪽이면 거부한다.
  - **한계:** 비밀번호를 바꿔도 **예전 키 파일 사본과 예전 비밀번호로는 같은 KEK가 풀린다**(백업, 스냅샷). KEK 교체는 나중 과제다. **홈 폴더 전체 백업·스냅샷처럼 데이터와 Unix 기록이 함께 돌아간 복원은 탐지하지 못한다**(HKCU 한계와 같은 종류이며 Linux에서 더 흔함). 코어 덤프 차단은 root, 파이프형 코어 처리기(`fs.suid_dumpable=2`), swap을 막지 못한다. 키 파일은 오프라인 추측 공격을 받을 수 있어 강도는 비밀번호와 Argon2 비용에 달려 있다. 같은 사용자의 프로세스(허용된 Keychain 접근, 잠금 해제된 Bridge 메모리)는 DPAPI와 같이 범위 밖이다. Linux Secret Service와 무인 잠금 해제(TPM2)는 구현하지 않았다. 무인 모드를 만들 때는 경고를 보여준 뒤 사용자가 켤 때만 쓴다.

## 데이터 디렉터리와 첫 실행

```
<data dir>/  bridge.lock  initialized  store/{bridge.db, anchor, db.key, server-tls.key, device-ca.key}
```

- `bridge.lock`은 공유 모드 0으로 열어 둔다. 프로세스가 강제 종료되어도 OS가 해제한다. 다른 경로 표기를 써도 같은 파일이면 거부한다.
- 첫 실행으로 인정하는 조건은 **잠금 파일 외에 아무것도 없고 이 경로의 HKCU 기록도 없을 때뿐이다.** `store.init/`에 전체를 만든 뒤 디렉터리 이름을 한 번에 바꿔(`MOVEFILE_WRITE_THROUGH`) `store/`로 공개한다. 새로 만든 store도 기존 store와 같은 검증을 거쳐 연다.
- 이름 변경 전에 중단되면 `InterruptedFirstRun`으로 거부한다. 이 신원은 사용된 적이 없으므로 페어링된 기기도 없다. 자동으로 지우지 않으며 소유자가 `store.init`을 삭제해야 다시 시작할 수 있다. 이름 변경 후에 중단되면 같은 신원으로 열린다.
- `initialized`가 있는데 `store/`가 없으면 `StoreMissing`이다. 일부 파일이 없거나, 키를 풀 수 없거나, 손상되었거나, schema가 더 새로우면 시작을 거부한다. 존재 여부를 확인할 수 없는 경우(접근 거부 등)도 '없음'이 아니라 오류로 본다.
- **한계:** 디렉터리의 모든 내용(`initialized` 포함)과 HKCU 기록을 모두 지우거나 한 번도 쓰지 않은 경로를 쓰면 첫 실행과 구별할 수 없다. 이때 만들어지는 신원은 pin과 CA가 모두 다르므로 기존 기기는 신뢰되지 않는다. 콘솔에는 `FIRST RUN`이 표시된다.

## 쓰기 순서

| 작업 | 순서 | 실패/중단 시 |
|---|---|---|
| 등록 | 인증서 발급(전달 불가 상태) → 페어링 mutex 안에서 세션이 아직 열려 있고 만료되지 않았으며 **같은 승인**이 진행 중인지 다시 확인 → DB 커밋·anchor → 메모리 → 긴급 차단 재확인 → (페어링 mutex 안에서 차단·폐기를 다시 확인하며) 전달 가능 | 서명하는 동안 세션이 끝났으면 메모리에도 디스크에도 등록하지 않고 감사 기록도 남기지 않는다. 이 확인이 끝난 뒤에 세션이 끝나면 등록을 철회한다. 아무것도 쓰이지 않았고 세션이 아직 열려 있으면 다시 승인할 수 있다. 기록되었거나 결과를 모르면 페어링을 끝내고 등록을 폐기한다. 폐기 기록도 실패하면 `NotWithdrawn`으로 보고하고 목록에 폐기됨으로 표시해 다시 시도할 수 있다. 커밋 후 철회가 저장되기 전에 crash나 강제 종료가 나면, 아무도 인증서를 받지 못한 **활성 등록이 남을 수 있다**(최대 90일, 소유자가 직접 폐기). 이를 구분하는 영구 상태는 두지 않는다. |
| 전달 전 철회 | 인증서가 status 응답에 한 번도 담기지 않고 세션이 끝나면: 세션 종료·인증서 삭제·철회 대상 등록(한 mutex) → 메모리 폐기 → DB 커밋 | 응답 생성과 철회는 둘 중 하나만 일어나며, 철회 대상은 한 번만 꺼낸다. 저장은 아래의 폐기와 같다. **응답을 만들었다는 것은 폰이 받았다는 뜻이 아니다.** 응답을 만든 뒤 잃어버리고 다시 받지 못하면 활성 등록이 남는다. |
| 폐기 | **메모리 폐기와 미저장 등록(한 mutex) → 연결 종료 → 그 기기의 페어링 결과 전달 중단 → DB 커밋** | 차단은 즉시 적용된다. 소유자 폐기, 승인 철회, 전달 전 철회가 모두 이 순서를 쓴다. **시작할 때 폐기 상태로 불러왔거나 저장이 확인된 경우에만 저장된 것으로 본다.** 근거가 없으면 미저장이다. 근거가 있는 기기를 다시 폐기하면 **다시 쓰지 않고** 바로 결과를 반환한다(원래도 감사 기록은 상태가 바뀔 때만 남는다). 쓰지 않으므로 롤백 보호 경고도 지우지 않는다. anchor가 뒤처진 폐기는 이 근거에 포함되지 않아 다시 쓰며, 그 쓰기가 실패하거나 중단되어도 저장된 상태로 유지한다. 같은 기기의 저장이 진행 중이면 합친다. 저장에 실패하면 `NotPersisted`(재시작하면 되살아날 수 있음)를 반환하며, 다시 호출하면 저장을 재시도한다. anchor만 뒤처졌으면 저장된 것이므로 `RollbackProtectionBehind`로 구분한다(경고는 아래 참고). 자동 재시도는 **정상 종료 때 한 번뿐이다.** 저장 전에 crash가 나면 폐기를 잃을 수 있다. |
| 긴급 차단 | 메모리(연결·페어링 즉시 종료) → DB | 디스크가 멈춰도 즉시 적용된다. 저장은 실행 중 1개, 대기 1개까지이며, 대기 중인 저장이 그때까지의 차단을 모두 포함한다. 저장에 실패하면 `NotPersisted`. 저장되기 전에 유효한 해제로 풀렸으면 성공이 아니라 `Superseded`다. |
| 차단 해제 | 요청 시 받은 epoch 확인 → DB 쓰기 전 다시 확인 → DB → 비교 후 메모리 해제(한 단계) | epoch는 **소유자가 본 차단의 값**이며, 기다린 뒤 새 값으로 바꾸지 않는다. epoch는 프로세스마다 무작위 값에서 시작하므로 재시작 전의 값으로는 해제할 수 없다(콘솔은 0부터 세는 짧은 번호를 보여 주고 그 번호와 함께 저장한 epoch를 쓴다). 차단 저장 중이거나 종료 중이면 거부하고, 다른 해제가 진행 중이면 합치지 않고 `InProgress`로 거부한다. 해제 기록 중 새 차단이 들어오거나 기록 결과를 모르면 같은 순서 잠금 안에서 차단을 다시 기록한다. 이것도 저장되지 않으면 `LockMayBeLost`, 디스크에도 차단이 남아 있으면 `StillLocked`로 구분한다. |
| 정상 종료 | 새 작업과 새 읽기 거부·네트워크 즉시 종료 → 받은 작업이 모두 끝날 때까지 대기 → 저장되지 않은 차단·폐기를 한 번 재시도 → 닫기 시작(`Closing`) → DB 닫기 | 작업은 첫 효과 전부터 마지막 쓰기(철회 포함)까지 permit을 갖는다. "실행 중인 작업과 저장되지 않은 항목이 없음"의 확인과 `Closing` 전환은 한 mutex에서 한 번에 이뤄진다. `Closing`을 포함한 종료 중에도 차단과 폐기는 받아서 저장을 시도하고, 실제 결과를 보고한다. DB가 닫힌 뒤의 결과는 아래 "종료 결과"대로 구분한다. 진행 중인 읽기와 거절의 감사 기록은 `Closing` 전환을 늦추지 않지만, 이미 저장소에 전달된 호출이 끝나기 전에는 DB를 닫을 수 없다. **시간 제한으로 쓰기를 건너뛰거나 종료하지 않으며, 자동 종료도 없다**(아래 "닫히지 않는 저장소"). 저장에 계속 실패하면 네트워크를 끈 채 `BlockedUnsaved`로 기다린다. 강제 종료는 소유자가 확인한 `unsaved_revision`이 현재 값과 같고 **저장되지 않은 차단·폐기가 있을 때만** 할 수 있다(IPC용 API, 콘솔에는 없음). 없으면 종료 중 어느 단계에서든, 멈춘 작업이 있어도 `NothingUnsaved`로 거부한다. 이 확인과 확정은 한 단계이므로 직전에 저장이 끝나거나 새 차단·폐기가 들어오면 거부된다. revision은 차단·폐기 요청, 미저장 항목의 상태 변화, 화면에 보이는 실행 중 작업 수의 변화마다 바뀐다. 종료를 다시 요청하거나 읽기를 요청해도 바뀌지 않으며, 종료가 시작되면 새 작업은 차단·폐기와 정해진 재시도·철회뿐이므로 확인할 수 없는 상태가 계속되지 않는다. 그 뒤에도 실행 중인 쓰기가 끝날 때까지 DB를 닫지 않지만, 프로세스가 종료되면 잃을 수 있다. |

**닫히지 않는 저장소:** **자동 종료(`StoreStuck`, 종료 코드 4)를 없앴다.** 안전하다고 증명하지 못했기 때문이다. 종료를 확정하던 함수, 그 상태, 10초 제한을 모두 삭제했다. 강제 종료가 아닌 종료는 `Ops::finish_shutdown`이 저장 작업자의 스레드가 끝날 때까지 기다린 뒤 `Saves::store_closed`를 호출할 때만 이루어진다. 읽기, 쓰기, 닫기가 아무리 오래 멈춰 있고 남은 작업이 없어도 Bridge는 네트워크를 끈 채 `Closing`에 머문다. 차단과 폐기는 계속 메모리에 바로 적용하며 저장도 시도한다. 종료하지 못하는 이유는 `ExitBlocker`로 표시하고, `Closing`에서는 `StoreClosing`이 항상 나온다. 나머지는 무엇이 실행 중일 수 있는지 알려 준다. `StoreUnsettled`는 실패한 쓰기 뒤에는 읽기도 DB, anchor, 기록을 쓰고 있을 수 있다는 뜻이다. 늦게라도 저장소가 닫히면 실제 결과대로 정상 종료한다. 이 기능을 다시 켜려면 새 증거와 별도 리뷰가 필요하다. **종료 코드 4는 다른 뜻으로 다시 쓰지 않는다.**

**종료 결과:** 아래에서 먼저 해당하는 것이 결과다. 상태와 함께 한 mutex에서 결정하며, 콘솔의 문구와 종료 코드도 같은 함수로 정한다.

| 순서 | 단계 | 조건 | 종료 코드 |
|---|---|---|---|
| 1 | `Forced` | 강제 종료를 확정함 | 3 |
| 2 | `ClosedUnsaved` | 저장되지 않은 차단·폐기가 있거나, 확실하지 않은 것(`uncertain`)이 있음. 결과를 모르거나 중단된 쓰기(감사 기록 등 모든 쓰기)가 있고 그 뒤에 성공한 쓰기가 없거나, 저장 작업자가 죽은 경우다 | 5 |
| 3 | `ClosedSavingFailed` | 저장되지 않거나 불확실한 차단·폐기는 없지만, 영구 오류로 저장이 멈췄거나(`saving_stopped`), 거절한 페어링의 감사 기록이 빠졌거나 빠졌을 수 있음(`missed_rejections`). 이 실행의 일부 기록이 저장되지 않았을 수 있다. 롤백 보호가 함께 늦어도 이 결과가 우선한다 | **7** |
| 4 | `ClosedProtectionBehind` | 실행 중인 차단·폐기는 모두 저장됐지만 저장된 변경 중 적어도 하나의 롤백 보호(anchor나 기록)가 갱신되지 않았고 그 뒤에 성공한 쓰기가 없음(`protection_behind`). 경고 목록에 없는 쓰기도 포함한다 | **6** |
| 5 | `Closed` | 위의 어느 것도 아님 | 0 |

시작 실패는 1, 잘못된 옵션은 2, `main`의 패닉은 101이다. **4는 다시 쓰지 않는다.** 8~11은 `recover`만 쓴다(아래 "복구 명령"). 4번(6)은 "실행 중인 차단과 폐기는 모두 DB에 저장됐지만, 저장된 변경의 롤백 보호가 갱신되지 않았다"고 알린다. 코드가 확인하는 것은 저장되지 않은 차단·폐기가 없다는 것과, 보호가 늦은 쓰기가 적어도 하나 있다는 것뿐이므로 "마지막 변경"이라고 하지 않는다. **다음 시작이 거부될 수 있으니 현재 폴더를 그대로 보관하고 이전 사본으로 바꾸지 않도록** 안내하며, 다음 시작이 성공한다고 약속하지 않는다. 3번(7)은 "모두 저장됨"이라고 하지 않는다. 저장이 멈췄으면(감사 기록이 함께 빠진 경우 포함) 이 실행의 일부 기록이 저장되지 않았을 수 있으니 네트워크를 먼저 끊고, 다시 시작하면 기기 목록과 긴급 차단 상태를 확인하라고 안내한다. 다음 시작이 거부될 수 있다고 알리며, 재시작이 문제를 해결한다고 약속하지 않는다. 저장은 멈추지 않았고 거절한 페어링의 감사 기록만 빠졌거나 빠졌을 수 있으면, 적용된 모든 차단·폐기·승인은 저장됐고 그 기록만 빠졌다고 사실대로 알린다(A29 1.4: 예전 문구 "every approved device"는 보장보다 넓었다). 이때는 다음 시작이 거부될 수 있다는 말과 기기 확인 지시를 넣지 않는다(부록 6). 3, 5, 7의 문구는 모두 시작이나 재시작을 말하기 전에 "네트워크를 먼저 끊으라"를 쓰고 RECOVERY.md를 가리킨다. 예전에는 영구 오류나 빠진 감사 기록이 있어도 0("모두 저장됨")이나 6으로 끝났다.

저장소가 닫힌 뒤에도 감사 기록이나 쓰기의 허가가 남아 있으면(`records`, `writes`) 늦은 차단·폐기(`inflight`)처럼 `Closing`으로 본다. 저장소에 닿지 못한 감사 기록은 작업자가 끝났으므로 곧 `Closed`로 끝나고 빠진 기록으로 세어지며, 그 전에는 종료가 끝나지 않는다. 예전에는 그 사이에 `Closed`(0)로 끝날 수 있었다. 콘솔은 종료 직전에 다시 읽은 상태로 문구와 종료 코드를 정한다. 그 상태가 끝나지 않았으면 끝내지 않고 다시 기다린다(A29 1.1). 작업자가 이미 끝났으므로 곧 도착할 결과만 남아 있어 무한히 기다리지 않는다.

`unsaved_revision`은 저장되지 않은 차단·폐기와 그 상태, 실행 중 작업 수, 저장 중단(`saving_stopped`)만 반영한다. `uncertain`, `protection_behind`, 빠진 감사 기록, 종료 작업의 중단(`shutdown_failed`)은 revision을 바꾸지 않는다. 저장 작업자가 죽어 `uncertain`이 될 때도 마찬가지다(저장 중단으로 revision은 한 번 바뀐다). 강제 종료 전에 이 값들을 보여 주는 쪽(S4)은 최종 확인에서 따로 다시 비교해야 한다(A24).

**종료 작업의 패닉:** 정상 종료를 진행하는 작업(`finish_shutdown`)은 감독 작업이 지켜본다. 패닉으로 끝나면 단계는 그대로 두고 `shutdown_failed`와 `ExitBlocker::ShutdownFailed`를 표시한다. 이때 저장소를 기다린다고(`StoreClosing`) 표시하지 않으며, 프로세스를 자동으로 끝내지 않는다. 강제 종료 조건은 바뀌지 않는다. 저장소가 이미 닫혔지만 늦게 들어온 차단·폐기나 저장소에 닿지 못한 감사 기록의 결과를 기다리는 동안에는 `store_closed`로 "저장소를 닫는 중"이 아니라 "닫혔고 결과를 기다리는 중"이라고 표시한다.

**프로세스를 끝내는 방법** (`bridge-daemon/src/exit.rs`): 모든 종료가 `exit.rs`를 거친다. 소스를 검사하는 시험이 다른 종료 호출을 막는다. `main`은 반환할 수 없는 타입(`-> !`)이고 패닉도 `exit::run`이 잡는다. 출력을 flush한 뒤 `TerminateProcess(GetCurrentProcess(), 코드)`를 호출한다.

- **근거:** (1) Microsoft의 `TerminateProcess` 문서에 따르면 자기 프로세스를 끝낼 때는 반환하지 않고, 모든 스레드의 실행을 멈추며, 대기 중인 I/O가 끝나거나 취소될 때까지 프로세스가 끝나지 않는다. `ExitProcess` 문서는 프로세스의 모든 스레드 상태를 알 수 없으면 `TerminateProcess`를 쓰라고 하며, 그때는 DLL에 종료를 알리지 않는다고 한다. (2) 이 툴체인(Rust 1.100.1)의 `libstd` rlib를 역어셈블해, `process::exit`는 `rt::cleanup`(stdout 잠금을 얻을 수 있으면 flush하며 시간 제한이 없음) 뒤에 `ExitProcess`를 직접 호출하고, `JoinHandle::join`은 `WaitForSingleObject(INFINITE)`로 스레드가 끝날 때까지 기다리는 것을 확인했다. (3) 출시용 exe의 import를 확인해 CRT를 DLL로 링크하는 것(`VCRUNTIME140.dll`과 `api-ms-win-crt-*`)을 확인했다. (4) VC와 Windows SDK 10.0.26100.0의 CRT 소스에서, `main`이 반환되면 `exit()`가 `atexit` 처리기를 실행하고 exe의 `atexit`는 이 표에 등록되며, `ExitProcess`로 인한 `ucrtbase`의 분리(terminating) 단계는 stdio만 flush하는 것을 확인했다. SQLCipher 4.20.0의 소스는 첫 초기화에서 `atexit(sqlcipher_atexit)`를 등록하고, 이 함수는 작업자가 쓸 수 있는 메모리와 mutex를 해제한다. 예전에는 시작 실패와 `main`의 패닉이 이 경로로 끝났다.
- **작업자가 끝났다는 증거:** 전용 스레드가 저장 작업자를 `join`한다. `StoreHandle::close`는 이 join이 끝난 뒤에만 반환한다. 다른 호출이 먼저 닫기를 요청했거나 대기열만 닫혔어도 마찬가지다. 열기에 실패했을 때도 작업자가 끝난 뒤에 오류를 반환한다. 작업자가 패닉으로 끝났으면 DB를 닫았는지 알 수 없으므로 `uncertain`으로 처리한다.
- **정상 종료:** 작업자가 끝난 뒤 출력을 시간 제한 없이 flush하고 끝낸다. 콘솔이 멈추면 저장소를 닫은 상태로 기다리므로 출력이 사라지지 않는다.
- **강제 종료:** 확정된 뒤 최대 1초 동안 출력을 기다린다. 무엇을 열기 전에 미리 시작한 전용 스레드가 시간을 재므로, 콘솔이나 모든 런타임 스레드가 출력에서 멈춰도 종료를 막지 못한다. 출력이 잘릴 수는 있다. "저장됨"이라고 표시하지 않는다. Rust 소멸자, `atexit`, DLL 정리를 실행하지 않으므로 SQLCipher가 쓰는 메모리를 해제하지 않는다. 버퍼에 남은 출력은 사라진다. 키가 있던 메모리는 지우지 않은 채 프로세스와 함께 반환된다. 자식 프로세스는 끝나지 않는다(현재 daemon은 자식 프로세스를 만들지 않음). 끝난 위치에 따라 디스크에는 쓰기 순서의 중간 상태가 남을 수 있지만, 시작할 때 모두 처리한다(위 "쓰기 순서"와 강제 종료 시험).
- **종료 스레드가 죽지 않게:** 강제 종료를 끝내는 전용 스레드는 런타임이나 알림을 쓰지 않고 20ms마다 단계를 확인하며, 각 확인을 `catch_unwind`로 감싼다. 확인 중 패닉이 나도 다음 확인을 계속한다. 패닉으로는 절대 종료하지 않고, `Forced`를 본 확인만 1초 뒤에 종료한다. 정상 종료가 끝나면(다시는 `Forced`가 되지 않음) 스레드가 끝난다. 핸들이 아니라 종료 상태만 붙잡으므로 콘솔이 핸들을 놓은 뒤에도 `Forced`를 볼 수 있고, 저장소나 네트워크를 붙잡지 않는다. 실제 프로세스에서 종료 전과 `Forced`를 처음 본 순간에 패닉을 넣어 시험한다(`an_exit_thread_that_panics_still_ends_only_a_forced_shutdown`). **증명하지 못한 것:** 패닉 메시지는 stderr에 쓰이므로 stderr가 멈추면 이 스레드도 멈출 수 있다. 스택 오버플로는 프로세스 전체를 중단한다.
- **Ctrl-C와 Ctrl-Break:** 저장소를 열기 **전에** 처리기를 등록하므로 시작 중에도 Windows의 기본 처리기(`ExitProcess`)가 실행되지 않는다. 시작 중에 받은 신호는 시작한 뒤 정상 종료로 처리한다. 따라서 **시작이 멈추면 Ctrl-C는 아무것도 하지 않으며**, 바로 끝낼 방법은 작업 관리자뿐이고 그 결과는 알 수 없다. 저장 중에 `ExitProcess`가 실행되는 것보다 안전하므로 이 순서를 유지한다. 시작할 때 콘솔에 이 내용을 알린다. 등록에 실패하면 아무것도 열지 않고 시작을 거부한다. **콘솔 닫기, 로그오프, 시스템 종료는 아직 처리하지 않으며**(S4 전 과제), Windows가 `ExitProcess`나 강제 종료로 끝낼 수 있다. 소유자에게는 작업 관리자로 끝내는 것과 같아서 저장되지 않은 차단과 폐기가 사라질 수 있다. 종료할 수 없다고 알리는 콘솔 문구마다 이 경고를 넣고, 창 닫기를 해결 방법으로 안내하지 않는다.
- **소스 검사:** `nothing_else_ends_the_process`는 워크스페이스의 모든 crate(테스트와 `tests.rs` 포함)를 토큰 단위로 검사한다. 주석과 문자열은 제외하며, `use` 뒤의 `exit(`, `std::process::exit`, `libc::abort`, `_exit`, `ExitProcess`, `FatalExit`, `ExitThread`, `TerminateProcess`, `ExitCode`, `#[tokio::main]`과 모든 Cargo 설정의 `panic = "abort"`를 찾는다. 예외는 파일·이름·개수와 이유를 정해 둔 목록(`exit.rs`, 시험 탐지기의 대조군, bridge-pty의 시험용 프로그램)뿐이다.
- **증명하지 못한 것:** 드라이버가 끝내지 않는 커널 I/O가 있으면 프로세스가 남고 `bridge.lock`이 풀리지 않을 수 있다(Microsoft 문서도 이를 보장하지 않으며, 재현하지 않았다). `MoveFileExW`의 원자성은 이전과 같이 문서로 보장되지 않는다. 설치된 `ucrtbase.dll`(10.0.26100.9711)을 SDK 소스와 대조하지 않았지만, `TerminateProcess`는 DLL 정리 코드를 실행하지 않으므로 이 결정에는 영향이 없다. 정전은 시험하지 않았다. 시험은 `test-hooks`를 켠 실제 프로세스로 했고, 출시할 프로그램에서는 실행하지 않았다.
- **강제 종료의 출시 여부:** 프로세스를 끝내는 방법은 위의 근거로 쓸 수 있다고 판단한다. 다만 지금은 강제 종료를 요청하는 명령이 콘솔에도 IPC에도 없으며, A14의 조건은 그대로다. S4에서 연결할 때 응답을 보내는 시간과 이 1초 제한을 함께 다시 검토한다.

**작업 수 제한:** 승인과 업데이트 기록은 합쳐서 8개, 해제는 1개, 읽기(`audit_log`, `update_state`)는 2개, 거절의 감사 기록은 4개까지만 실행되거나 대기한다. 한도는 각각 따로 세며, 모두 합쳐도 저장소 대기열(32)을 채우지 못한다. 읽기는 호출자가 사라져도 실제로 끝날 때까지 센다. 페어링 시작도 4개까지만 실행되거나 대기한다. 넘으면 시작하기 전에 거부하되, 거절은 항상 적용하고 감사 기록만 생략한다(로그에 남기고 개수를 셈). 이 개수는 메모리에만 있어 **프로세스가 끝나면 사라지고**, 감사 로그에는 누락 사실이 남지 않는다. 기록하려면 저장 형식을 바꿔야 한다. 차단, 폐기, 철회는 이 제한으로 거부하지 않는다. 대신 차단 저장은 2개(실행 1, 대기 1), 폐기 저장은 기기당 1개로 제한된다.

**롤백 보호 경고:** 경고를 확인한 **뒤에 시작한** 쓰기가 성공하면 없앤다(`protection_behind`와 `uncertain`도 같다. 단, 작업자가 죽어서 생긴 `uncertain`은 없어지지 않는다). 쓰기는 먼저 anchor와 HKCU 기록을 맞추고, 커밋하면 둘을 다시 갱신하고 기록을 flush한 뒤에만 성공을 반환한다. 먼저 시작했지만 결과가 늦게 온 쓰기, 실패한 쓰기, 모든 읽기(`update_state`는 anchor를 확인하지 않음), 생략한 쓰기는 근거로 쓰지 않는다.

레지스트리와 차단 상태는 저장 추적(`saves.rs`)만 바꿀 수 있다. 변경 권한(`RegistryWriter`, `ConnectionControl`)은 하나씩만 있고 저장 추적의 mutex 안에 있다. 잠금 순서와 종료 조건의 근거는 `bridge-daemon/src/saves.rs`에 있다. handle을 `shutdown` 없이 버리면 정상 종료가 아니다(저장을 기다리거나 철회하지 않는다).

커밋이 실패하면 DB를 다시 열어 전체를 검증하고, 실제로 반영됐는지 확인한 뒤 결과를 판정한다. 확인할 수 없으면 `Unknown`으로 보고한다. 여러 단계로 된 작업은 별도 task에서 실행하므로 호출자가 사라져도 중간에 멈추지 않는다. 런타임 자체가 종료되는 경우는 제외한다.

SQLite, DPAPI, 파일 작업은 전용 스레드 하나에서만 실행하며 대기열은 32개로 제한한다. 디스크가 응답하지 않으면 저장을 기다리는 관리 호출이 timeout 없이 대기하지만, 메모리 차단과 네트워크 처리는 계속된다.

## Schema 변경

버전마다 `Step`을 추가한다. schema 버전이 AAD에 들어가므로 업그레이드할 때는 기존 데이터를 전부 검증한 뒤 한 트랜잭션에서 새 버전으로 **다시 암호화**하고, 단계마다 anchor와 HKCU 기록을 갱신한다. 실제 배포된 schema는 v1뿐이다. 이 절차는 테스트 전용 v2로 확인했다. 현재는 테이블을 추가하는 변경만 지원하며, 레코드 형식을 바꾸려면 변환 코드가 필요하다. 다운그레이드는 지원하지 않는다.

감사 로그는 최근 10,000건만 보관하고 오래된 것부터 삭제한다. 기간별 보관 설정(§18)은 아직 없다.
