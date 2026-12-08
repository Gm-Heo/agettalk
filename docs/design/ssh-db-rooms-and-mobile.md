# SSH·DB 방과 모바일 연동 설계

2026-12-02 · 설계안(구현 전) · architect 검토. 코드는 읽기만 했고 빌드·시험은 하지 않았다. 기준: `AGETTALK_SSH_DB_NEW_REQUEST.md` v1.1(이하 "요청서"), 아래 §0의 소유자 결정. **요청서와 다르면 §0이 우선한다.**

## 0. 소유자 결정 (요청서보다 우선)

| # | 결정 | 이 설계에 미치는 영향 |
|---|---|---|
| D1 | 생체 승인은 **중요 명령에만**. 허용 목록(allowlist)에 맞는 읽기 전용 명령·SQL만 승인 없이 실행 | 요청서 §1·§4의 "모든 `@c` 매번 인증"을 대체한다. THREAT_MODEL에 차이와 잔여 위험을 기록(§6) |
| D2 | Android·iOS는 Flutter 앱 하나. 하드웨어 키·mTLS·pin·명령 서명은 네이티브(Kotlin 있음, Swift 신규) | Swift는 이 PC에서 빌드 불가 → **미검증 (Mac 빌드 필요)** |
| D3 | 실기기 시험은 소유자가 직접 | 빌드 산출물 + 짧은 점검표만 넘긴다(§9) |
| D4 | 라우터 포트는 나중에 개방 | 처음부터 적대적 인터넷 클라이언트를 가정. 외부 바인드는 G4 전까지 계속 거부 |
| D5 | 개발 중 빠른 핵심 시험만, 끝에 전체 1회 | slice마다 "빠른 시험"만 적는다(§8) |

## 1. 현재 구조 (2026-12-02 소스 기준)

| 영역 | 현재 상태 | 근거 |
|---|---|---|
| WS 명령 처리 | `handle_text`가 매 명령 폐기·만료·차단 재확인 → principal 대조 → clientRequestId 중복 제거 → `dispatch` | `crates/bridge-daemon/src/service.rs:441-497` |
| 활성 명령 | `sync.request`, `room.list`(항상 빈 목록), `approval.response`(PTY 전달 없음)뿐. `room.create`·`message.send`·`control.*`는 `proto.not_implemented` | `service.rs:499-555` |
| 권한 | 기기 단위 문자열 4개(`room.read/write/approve/create`). **방 단위 ACL 없음** | `crates/bridge-security/src/registry.rs:52-55` |
| 승인 엔진 | PTY용 optionId 1회 소비 CAS. **기기 키 서명 검증 없음**(PROTOCOL §5 미구현) | `bridge-security/src/approval.rs`, `docs/PROTOCOL.md` §5 |
| PTY | 직접 spawn, 셸 문자열 없음. AI방 전용이며 SSH/DB와 무관 | `crates/bridge-pty/src/session.rs:27-37` |
| TLS | rustls ring, 서버·클라이언트 모두 `with_protocol_versions(&[TLS13])` 명시 | `bridge-security/src/tls.rs:164-181,270`, `Cargo.toml:40` |
| 프레임 제한 | 프레임 256 KiB, 문자열 64 KiB, ID 256 B | `crates/bridge-protocol/src/limits.rs:6-14` |
| 모바일 | `main.dart`가 `DemoStore`로 시작. 채팅·방·승인 화면은 데모. 실제 WSS는 `HardwareKeyMtlsConnector`(네이티브 `ws.*`)에만 있음 | `apps/mobile/lib/main.dart:9`, `lib/security/pinned_tls_connector.dart:80` |
| Android 네이티브 | Keystore P-256 TLS 키, 사용자 인증 **없음**(무인 재연결용). Dart가 고른 바이트 서명 금지 | ADR-0005 "키", `security/AndroidDeviceKeys.kt` |
| iOS 네이티브 | `AppDelegate.swift`, `SceneDelegate.swift`뿐. mTLS·키 미구현 | `apps/mobile/ios/Runner/` |
| PC 관리 | admin IPC 서버(S4)는 A30 설계대로 진행 중. GUI(`apps/desktop`)는 빈 폴더 | `docs/design/admin-ipc-and-gui.md` A30 |
| 캐시된 crate | `D:\Rust\cargo\registry`에 russh·ssh-key·mysql 계열·p256·aes **없음**. ring·sha2·zeroize·x509-parser는 워크스페이스에 있음 | registry 목록 확인 |

## 2. 선택지와 권장

### 2.1 Rust 모듈 배치

| 안 | 내용 | 장점 | 단점 |
|---|---|---|---|
| A | daemon 안에 전부 | crate 수 적음 | `bridge.rs`(4,874줄)·`service.rs`가 S4 작업과 겹친다. 순수 로직 시험도 daemon 빌드를 탄다 |
| **B (권장)** | 새 crate 2개: `bridge-rooms`(순수 로직, 네트워크 없음), `bridge-remote`(russh·mysql_async 격리). daemon은 연결만 | 분류기·상태 기계를 빠르게 단위 시험. 새 외부 의존성이 다른 crate로 안 번짐. S4와 파일 충돌 최소 | workspace members·`Cargo.lock` 변경 |

### 2.2 승인용 서명 키 등록

| 안 | 내용 | 판단 |
|---|---|---|
| A | 페어링 CSR에 승인 키 SPKI 추가(commitment/SAS 새 버전) | 검토가 끝난 페어링 코드와 ADR-0006 벡터를 다시 고쳐야 하고 A30 slice 3과 `pairing.rs`가 겹친다. 생체 등록 변경으로 키가 무효화되면 **재페어링** 필요 |
| **B (권장)** | 페어링 후 `approvalKey.enroll`(mTLS) → Bridge는 `pending` 저장 → **PC에서 6자리 코드 대조 후 승인**(지금은 daemon 콘솔, S4 뒤 admin GUI) | 페어링 무변경, 키 교체 쉬움. TLS 키(사용자 인증 없음)만 가진 사람이 승인 키를 바꿔 넣는 것을 PC 승인으로 막는다 |

### 2.3 MySQL 드라이버

| 안 | 판단 |
|---|---|
| **mysql_async (권장, 다운로드 필요)** | `Conn` 직접 사용(Pool 미사용 → 자동 재연결 없음), rustls+ring 기능 조합 있음. **충돌:** `Opts`가 비밀번호 `String`을 연결 수명 동안 보유(zeroize 안 됨), 취소 API 없음(KILL QUERY는 별도 연결 필요) |
| sqlx-mysql | 의존성이 크고 같은 비밀번호 보유·취소 문제. 이점 없음 |
| 자체 MySQL 프로토콜 | 비밀번호 수명은 완전히 통제되나 인증 플러그인·TLS·타입 범위가 크다. 지금은 과함 |

## 3. Bridge (Rust) 설계

### 3.1 crate·모듈

| 위치 | 모듈 | 책임 |
|---|---|---|
| `crates/bridge-rooms` (신규, 외부 의존성 없음) | `room.rs` | 방 모델 `{id, kind: ai/ssh/db, name, envLabel(운영/개발), target, policy}`. `ai`는 예약만(생성 시 `proto.not_implemented`) |
| | `acl.rs` | 방×기기 권한: `view`, `query`(일반 조회), `exec`(@c), `connect`. 기본: 만든 기기만 전부. 다른 기기는 PC에서 부여 |
| | `lifecycle.rs` | 원격 세션 상태·타이머(주입 가능한 시계) |
| | `command.rs` | 명령 상태 기계, 방당 실행 직렬화 |
| | `challenge.rs` | 승인 challenge 발행·서명 검증(ring `ECDSA_P256_SHA256_ASN1`)·1회 소비 |
| | `route.rs` | `@c` 판별, 일반 조회 규칙 파서 |
| | `classify_sh.rs`, `classify_sql.rs` | 중요 명령 분류기(§3.6) |
| `crates/bridge-remote` (신규) | `ssh.rs`, `sftp.rs`, `exec.rs`, `tunnel.rs`, `mysql.rs`, `secret.rs` | russh·russh-sftp·mysql_async 어댑터. 비밀은 `secret.rs`의 `Zeroizing` 래퍼로만 다룸 |
| `crates/bridge-protocol` | `messages.rs`, `limits.rs` | 새 메시지·이벤트 타입과 상한 |
| `crates/bridge-storage` | 새 레코드 종류 | 방 프로필, 방 ACL, SSH 호스트 키 신뢰, SSH 키 metadata, DB 인증서 pin, 승인 공개키. 기존 레코드 AEAD 사용 |
| `crates/bridge-daemon` | `rooms/`(신규 폴더), `service.rs` dispatch 분기만 | 세션 소유, 이벤트 전송, 감사, 폐기·긴급 차단 시 정리 |

### 3.2 세션 수명 (서버 타이머만 신뢰)

| 상태 | 전이 |
|---|---|
| `idle` → `hostkey_check` → `awaiting_approval` → `awaiting_secret` → `authenticating` → `connected` | 각 단계 실패·취소·시간 초과 → `closed`. 인증 실패 시 비밀 재사용 없이 `idle` |
| `connected` → `detached` | 소유 기기의 WS가 모두 끊김. **2분** 안에 `room.attach`(폐기·권한·수명 재확인)가 없으면 `closed` |
| `connected` → `expiring` → `closed` | 사용자 조작 없이 **10분**, 연결 성공부터 **60분**(갱신 불가). 1분 전에 `session.expiring` |

- "사용자 조작" = `input.submit`, `approval.sign`, `session.keepalive`(사용자가 누른 "계속 보기")뿐. 출력·로그 증가·ping·sync는 아니다.
- 원격 세션은 **연결한 기기가 소유**. 다른 기기는 `view` 권한이 있어도 상태만 보고, 명령하려면 소유 기기가 끊은 뒤 자기 비밀로 연결한다(방당 활성 세션 1개).
- 폐기·긴급 차단·방 삭제·키 비활성화·Bridge 종료 → 새 명령 즉시 차단, 실행 중 명령 취소 시도, SSH/DB 연결 종료. 원격 detached 프로세스 종료는 보장하지 않는다고 표시.
- 상한(서버 강제): 활성 원격 세션 Bridge당 8, 기기당 4. 정책 값은 PC에서 **낮추기만** 가능.

### 3.3 SSH 클라이언트 (russh)

| 항목 | 설계 |
|---|---|
| 호스트 키 | `check_server_key`에서 신뢰 저장소(호스트·포트·알고리즘·SHA256 지문)와 비교. **없음 → 연결 중단 + `hostkey.pending`(PC 승인 대기)**, 다름 → 중단 + 경고, 자동 갱신 없음. 승인 전에는 비밀을 묻지 않는다 |
| 인증 | password, keyboard-interactive(프롬프트마다 `secret.request`), 암호화된 키(publickey). agent·agent forwarding·X11·포트 포워딩 요청 없음 |
| 키 | Bridge 키 폴더의 암호화된 OpenSSH 파일(`keyId` 이름)을 메모리에서만 `ssh-key`로 복호화 → 인증 → 즉시 drop. 형식: OpenSSH `aes256-ctr`/`aes256-gcm` + `bcrypt-pbkdf`만. 알고리즘: ed25519, ecdsa-p256/p384(RSA는 §10) |
| 명령 실행 | 명령마다 새 exec 채널, **PTY 요청 없음**, stdin 즉시 EOF(대화형 프로그램은 끝남). 보내는 문자열은 "관리 cwd로 cd, 실패 시 exit 97" 한 줄 다음 줄에 사용자 원문 그대로. 이 래퍼는 미리보기에 표시 |
| cwd | 관리 cwd는 `cd <경로>`와 폴더 이동 UI만 바꾼다. 이동 후 `pwd -P` 결과로 `cwd.updated{verified:true}`. 복합 명령 속 `cd`는 그 명령 안에서만 유효(UI 표시). 지원 셸: POSIX 계열(bash, dash, zsh). 연결 시 셸을 확인하고 그 외는 직접 명령 비활성 |
| SFTP | 목록(상한 2,000 항목), 등록된 로그 경로의 마지막 N줄(상한 1,000줄/1 MiB), 로그 구독은 SFTP 크기 polling(1초, 최대 30분). 셸 경유 없음 |
| 취소 | 채널 `signal INT` → 3초 뒤 채널 close. 결과는 `cancelled` 또는 `unknown`(서버가 signal을 무시할 수 있음) |
| 터널 | `channel_open_direct_tcpip(dbHost, dbPort)`. 목적지는 DB 프로필에 등록한 host:port **하나**만. 서버가 forwarding을 거부하면 명시적 오류 |

### 3.4 MySQL (mysql_async `Conn`, Pool 금지)

- TLS 필수: `rustls-tls`+`ring`, `default-features=false`. 서버 인증서는 PC에 등록한 CA 또는 자체 서명 leaf로 고정. 불일치 → 차단. TLS 없는 연결·`accept_invalid_certs` 금지.
- 연결 직후 `SET SESSION transaction_read_only=ON`(읽기 전용 프로필), `max_execution_time=30000`, autocommit. 명시적 트랜잭션은 MVP 제외(`BEGIN`은 승인 후에도 거부).
- 취소: 비밀번호가 메모리에 있는 연결 시점에 **제어용 두 번째 `Conn`**을 함께 연다 → `KILL QUERY <id>`. 작업 연결이 1317/3024 오류를 돌려주면 `cancelled`, 먼저 끝나면 `completed`, 그 외 `unknown`.
- 터널: 패치한 mysql_async의 `Conn::new_on_stream`으로 SSH 채널(`TunnelStream`) 위에서 바로 TLS를 연다. local listener는 없다(2026-12-03, 아래 "DB 종류와 MySQL 라이브러리" 반영 참고). TLS 이름은 프로필의 `tlsServerName`.
- 결과: 50행씩 `db.result.rows`, 상한 200행/2 MiB/셀 미리보기 4 KiB. 넘으면 fetch 중단 + `result.truncated`. 자동 `COUNT`·`LIMIT` 덧붙이기 없음.

### 3.5 `@c` 라우터와 일반 조회 파서

- 클라이언트는 `{mode: "query"/"direct", text}`를 보내며 `text`는 입력 원문. Bridge가 다시 판별: **첫 바이트부터 정확히 `@c` + (U+0020 또는 U+000A)**일 때만 direct. 선행 공백, `@C`, 전각 문자, `@cat`, 코드 블록 → direct 아님. `mode`와 판별이 다르면 `proto.invalid`(실행 안 함).
- 일반 조회는 고정 문형만(토큰 규칙, LLM 없음). 미지원 문장 → `query.unsupported{suggestions}`, 셸/SQL fallback 없음.

| 방 | 문형 | 실행 |
|---|---|---|
| SSH | `<경로> 파일목록 보여줘`, `<경로>로 이동`, `상위 폴더`, `현재 위치` | SFTP readdir / 관리 cwd 변경(검증) |
| SSH | `<파일> 마지막 <N>줄 보여줘`, `<파일> 실시간 로그 보여줘`, `로그 중지` | 등록된 로그 경로만, SFTP |
| DB | `테이블 목록 보여줘`, `<테이블> 구조 보여줘`, `<테이블> 처음 <N>개 보여줘` | `information_schema` 고정 쿼리, 값은 바인딩, 식별자는 metadata에 있는 이름만 백틱 quoting |

- 경로: NUL·제어문자 금지, 1,024 B 이하, 관리 cwd 기준 정규화. 셸 문자열에 붙이지 않는다.

### 3.6 중요 명령 분류기 (D1, allowlist, fail-closed)

결과는 `AutoReadOnly` 또는 `NeedsApproval{reason}` 둘뿐이다. **`AutoReadOnly`는 모든 조건을 양성으로 통과할 때만** 반환한다. 파싱 오류, 길이 초과, 허용 밖 문자, 패닉(`catch_unwind`), 분류기 버전 불일치는 모두 `NeedsApproval`이다. 방 정책 `strict=true`이면 항상 `NeedsApproval`. 모바일이 보낸 위험 표시는 무시한다. 승인 없이 실행되어도 방 ACL `exec` 권한은 필요하다.

**셸 (SSH):**
- 원문 ≤ 512 B, ASCII 출력 가능 문자만, 토큰 ≤ 32, 공백으로만 분리.
- 허용 문자는 영숫자와 `. _ / , : = + @ % -`뿐. 그 밖의 문자(세미콜론, 앰퍼샌드, 파이프, 꺾쇠, 백틱, 달러, 괄호류, 별표, 물음표, 물결, 느낌표, 샵, 따옴표, 역슬래시, 줄바꿈)가 하나라도 있으면 승인 필요. 이것으로 `;`·`&&`·`||`·리다이렉션·명령 치환·변수·파이프·glob·따옴표가 모두 걸린다.
- 첫 토큰은 경로 없는 이름이며 아래 표에 있어야 한다. `sudo`, `su`, `env`, `xargs`, `find`, `rm`, `mv`, `chmod`, `kill`, `systemctl` 등은 표에 없으므로 승인 필요.
- 옵션도 **명령별 허용 목록**. 묶음 옵션(`-la`)은 글자마다 검사, `--x=y`는 이름만 대조. 모르는 옵션 → 승인 필요.

| 명령 | 허용 옵션 | 메모 |
|---|---|---|
| `ls` | `-a -l -h -t -r -S -1 -d -F` | `-R`(재귀)은 승인 필요 |
| `pwd`, `whoami`, `id`, `hostname`, `uptime`, `uname` | 없음(`uname`만 `-a -r -m`) | `date`는 `-s` 때문에 제외 |
| `cat`, `head`, `tail`, `wc`, `stat` | head/tail `-n N`(≤ 100,000), `-c N`(≤ 1 MiB); wc `-l -c -w` | 파일 피연산자가 하나 이상 있어야 함(없거나 `-`면 stdin을 읽으므로 승인 필요). `tail -f/-F`는 승인 필요(로그 구독 사용) |
| `grep` | `-i -n -v -c -l -E -F -w` | 패턴과 파일이 모두 있어야 함. `-r`은 승인 필요 |
| `df`, `du`, `free`, `ps` | df/du `-h -s`, free `-h -m`, ps `-e -f` | `du`는 `-s`가 있어야 하고 `/`는 안 됨. `top` 등 대화형 제외 |

- **경로 피연산자(갱신 2026-12-03, 분류기 버전 3):** `/` 기준으로, 상대 경로는 관리 cwd 기준으로 글자만 보고 정규화한다(`.`, `..`, 겹친 `/`). 첫 구성 요소가 `dev`·`proc`·`sys`로 시작하면(대소문자 무시) 승인 필요. cwd가 그 아래일 때 피연산자 없는 `ls`·`du`도 승인 필요. cwd를 모르면 상대 경로와 피연산자 없는 `ls`·`du`는 모두 승인 필요.
- **POSIX 확인:** 셸 allowlist는 POSIX 호스트를 전제로 한다. 세션의 POSIX probe(`bridge-remote` `init_shell`)가 통과했을 때만(`RoomPolicy::posix_verified`, 기본값 false) 적용하고, 아니면 모든 셸 명령이 승인 필요.
- `ps -ef`는 자동 실행으로 둔다. 피연산자가 없고, 그 계정이 이미 볼 수 있는 프로세스 목록만 보여 준다. 다른 사용자의 명령줄 인자에 비밀이 있을 수 있으므로 필요하면 `/proc`을 `hidepid`로 마운트하거나 제한 계정을 쓴다.
- **실행 직전 재분류:** 자동 허용된 명령은 `route::start_direct`로만 시작한다. 그때의 규칙·방 정책·cwd로 원문을 다시 분류하고, 더 이상 `AutoReadOnly`가 아니거나 기록된 분류기 버전이 다르면 거부(`approval.stale`)하고 실행하지 않는다. `CommandBook::start`는 서명 승인된 명령만 시작한다.

**SQL (DB, 읽기 전용 프로필에서만):**
- 원문 ≤ 4 KiB, 자체 토크나이저(외부 SQL parser crate 없음). 문장 1개(끝의 `;` 하나만 허용).
- 첫 키워드: `SELECT`, `SHOW TABLES/DATABASES/COLUMNS/INDEX/CREATE TABLE`, `DESCRIBE`/`DESC`, `EXPLAIN SELECT`(`EXPLAIN ANALYZE`는 실제 실행하므로 제외).
- 승인 필요: 주석(`--`, 샵, 블록 주석, `/*!` 실행 주석), 큰따옴표(ANSI_QUOTES 모호), 사용자 변수·`:=`, `INTO`, `FOR UPDATE`/`FOR SHARE`/`LOCK IN SHARE MODE`, 문자열 밖 비ASCII, **허용 목록 밖의 모든 함수 호출**(`이름(`). 허용 함수: `COUNT SUM MIN MAX AVG COALESCE IFNULL LOWER UPPER LENGTH`. 따라서 `SLEEP`, `BENCHMARK`, `GET_LOCK`, `LOAD_FILE`, 사용자 정의 함수는 승인 필요.
- 읽기 전용이 아닌 프로필에서는 모든 `@c` SQL이 승인 필요.
- **방언별 규칙(갱신 2026-12-03, 분류기 버전 3):** 세부는 `crates/bridge-rooms/src/classify_sql.rs` 모듈 문서. 공통으로 따옴표 식별자(`"SYS"`, `` `mysql` ``, `"pg_read_file"`)에도 금지어·금지 접두어·민감 이름 검사를 대소문자 무시로 적용하고, `WITH`(재귀 포함, 하위 질의 안 포함)는 모든 방언에서 승인 필요(소유자 규칙: 단순 SELECT 하나).
  - MySQL/MariaDB: `mysql.*`, `performance_schema.*`, `sys.*`, `information_schema.processlist`, MariaDB `seq_N_to_M` 가상 테이블은 승인 필요. `SHOW GRANTS`·`SHOW PROCESSLIST`는 허용 문형이 아니다.
  - PostgreSQL: 허용 문형은 `SELECT`, `EXPLAIN SELECT`, `SHOW <이름>`(`SHOW ALL` 제외), `TABLE <이름>`. `pg_authid pg_shadow pg_user_mapping(s) pg_stat_activity pg_settings pg_file_settings pg_hba_file_rules pg_ident_file_mappings pg_subscription`은 승인 필요. 문자열 바로 앞의 단어는 정해진 키워드만 허용한다(`regclass 'x'`, `xml '<a/>'`, `public.t 'x'` 같은 형 리터럴은 형 입력 함수를 실행하므로 승인 필요). 날짜 조건에 흔히 쓰는 `DATE`·`TIMESTAMP`·`INTERVAL '…'`만 남긴다(부작용 없는 내장 형이고, `DATE`는 이미 허용한 `::date`와 같은 방식으로 해석된다).
  - Oracle: `NEXTVAL`·`CURRVAL`(시퀀스를 진행시키는 쓰기), `CONNECT BY`, `MODEL`은 승인 필요. 이름에 `$`가 든 모든 객체(`V$*`, `GV$*`, `X$*`, `USER$`)와 `DBA_*`, `CDB_*`, `SYS.*`도 승인 필요.

**잔여 위험 (THREAT_MODEL에 기록):** 분류기는 사고를 줄일 뿐이다. 최종 방어선은 **읽기 전용 DB 계정·세션**과 **root가 아닌 제한된 SSH 사용자**이며, 출력 상한과 시간 제한은 `bridge-remote`에 있다.
- 원격 alias·함수·PATH 변조: bash는 ssh 비대화형 명령에도 `.bashrc`를 읽을 수 있어 `ls`가 다른 동작을 할 수 있다. 원문을 바꾸지 않는다는 요청서 원칙 때문에 `command -p`로 감싸지 않는다(§10). 그 계정을 이미 장악한 공격자만 가능하다.
- `cat`·`grep`으로 비밀 파일(`~/.ssh/id_*`, `.env`) 열람: 계정 권한 안이면 승인 없이 읽힌다. 결과는 저장하지 않지만 화면·메모리에 남는다. 막으려면 방을 `strict`로.
- 경로 검사는 글자만 본다. `/proc`·`/dev`를 가리키는 심볼릭 링크나 bind mount는 막지 못한다. 제한 계정으로 막는다.
- SELECT가 view를 거쳐 stored function을 부르면 쓰기가 가능하다 → `transaction_read_only=ON`과 **읽기 전용 DB 계정**으로 막는다. Bridge는 계정 권한을 확인하지 못하므로 PC 등록 화면에서 경고한다. 민감 카탈로그 목록은 모든 view·synonym을 다 덮지 못하므로 그 계정의 조회 권한도 좁힌다.
- 무거운 SELECT(큰 조인·곱집합)나 큰 파일 읽기: 부하·DoS. `max_execution_time`/`statement_timeout`, `bridge-remote`의 출력 상한·시간 제한, 취소로만 완화한다.

### 3.7 승인 challenge와 서명

- `approval.challenge` 필드: `challengeId`, `kind`(`ssh.connect`/`ssh.exec`/`db.connect`/`db.query`), `bridgeId`, `deviceId`, `roomId`, `sessionId`, `generation`, `target`(`user@host:port` 또는 `user@host:port/db`), `cwd`, `keyId?`, `text`(원문, 표시용), `textDigest`(`sha256:` hex), `nonce`(32 B), `expiresAt`(**30초**).
- 서명 입력은 네이티브가 필드로 직접 조립한다(Dart는 바이트를 넘길 수 없음): `LP("agettalk-approve-v1") ‖ LP(bridgeId) ‖ LP(deviceId) ‖ LP(challengeId) ‖ LP(kind) ‖ LP(roomId) ‖ LP(sessionId) ‖ LP(u64be generation) ‖ LP(target) ‖ LP(cwd) ‖ LP(keyId 또는 빈 값) ‖ LP(SHA-256(text)) ‖ LP(nonce) ‖ LP(expiresAt)`. `LP`는 PROTOCOL §2.1과 같다. 서명 = ECDSA P-256, **SHA-256 1회**, DER. ADR-0005 "남은 일"의 해시 1회/2회 미결을 이것으로 정한다.
- 네이티브는 `SHA-256(text) == textDigest`를 확인하고 OS 프롬프트에 kind·target·원문 앞 200자를 보여 준 뒤 서명한다.
- Bridge 검증(모두 통과해야 CAS `pending→consumed`): challenge 존재·미만료·미사용, TLS principal = deviceId, **PC가 승인한** 승인 키로 서명 검증, 방·세션·generation·cwd·target이 현재 값과 같음, 방 ACL `exec`(또는 `connect`). 실패·취소·만료 → 미실행. challenge 하나 = 명령 하나. 기기당 대기 challenge 4개.
- 연결 승인: 비밀번호·키 연결 모두 `ssh.connect`/`db.connect` 서명 뒤에만 `secret.request`를 보낸다(요청서 §2A 순서). 키 연결이면 `keyId`가 서명에 들어간다.

### 3.8 명령 상태 기계

`prepared` → (`AutoReadOnly`) `authorized` 또는 `awaiting_auth` → `authorized` → `executing` → `completed`/`failed`/`cancelled`/`unknown`. 그 밖에 `rejected`(정책·권한), `expired`(challenge).
- 원격 세션당 실행 1개, 대기 큐 없음(실행 중이면 `room.busy`). 오래된 승인 재사용 불가.
- 보낸 뒤 응답 유실·WS 단절·crash → `unknown`, 재연결 후 **자동 재실행 없음**.
- 감사 기록을 `executing` 전에 쓰고, 쓰기에 실패하면 실행하지 않는다(요청서 §8).

### 3.9 감사 기록 (기존 감사 로그에 종류 추가)

| 남김 | 남기지 않음 |
|---|---|
| 시각, deviceId, roomId, sessionId, requestId, kind, target, 정책(`auto_readonly`/`approved`/`denied`), 서명 검증 결과, 결과(exit code, 행 수, 오류 코드, `unknown`), 허용 목록 명령이면 명령 이름(`ls`) | 비밀번호·키 암호·복호화 키, 원문 명령·SQL과 그 digest(짧은 명령은 digest로 역추적 가능), 결과 본문, 파일 내용, 원격 오류 메시지 원문(코드만) |

## 4. 프로토콜 변경 (`docs/PROTOCOL.md` §10 신설)

- envelope `protocolVersion`은 1 유지(미출시). `hello`에 `capabilities: ["rooms.v1","ssh.v1","db.v1","approve.v1"]`를 추가하고, 모바일은 없는 기능의 화면을 숨긴다. 새 이벤트 payload마다 `"v":1`.
- 원격 출력·결과는 **sync replay 대상이 아니다**(저장 안 함). 재부착 시 `stream.gap`으로 빠진 구간을 알린다.

| 클라이언트 → 서버 | payload 요지 | 권한 |
|---|---|---|
| `room.create` | `{kind, name, envLabel, target, authMethod, keyId?}` (PROTOCOL §9 이름 규칙) | `room.create` |
| `room.delete`, `room.attach`, `room.disconnect` | `{roomId}` | 방 ACL |
| `room.connect` | `{roomId}` → 호스트 키 확인 → `approval.challenge` | `connect` |
| `secret.submit` | `{attemptId, field, value}`. value ≤ 1 KiB. 이 타입은 로그 금지, 파싱 후 원본 버퍼 zeroize | 그 연결 시도의 기기 |
| `input.submit` | `{mode, text}` (`text` ≤ 16 KiB) | `query` / `exec` |
| `approval.sign` | `{challengeId, signature}` (base64 DER ≤ 128 B) | 해당 challenge의 기기 |
| `command.cancel`, `log.stop`, `session.keepalive` | `{roomId, requestId?}` | 방 ACL |
| `approvalKey.enroll` | `{spkiDer, popSignature}` → `pending`(PC 승인 대기) | 연결된 기기 |

서버 → 클라이언트: `room.state`, `connection.state`, `hostkey.pending{fingerprint}`, `secret.request{attemptId, fields}`, `session.expiring{remainingMs}`, `session.ended{reason}`, `cwd.updated{path, verified}`, `command.prepared{requestId, policy}`, `approval.challenge`, `command.state`, `output.chunk{requestId, stream, text, seq}`, `log.batch`, `stream.gap`, `result.truncated`, `sftp.list`, `db.result.schema{columns}`, `db.result.rows`, `db.result.done{rowCount, affected?, elapsedMs}`, `query.unsupported`.

| 상한 (`limits.rs`) | 값 |
|---|---|
| `output.chunk` / 명령당 출력 | 32 KiB / 1 MiB 뒤 잘림 + `result.truncated` |
| `log.batch` / 서버 로그 버퍼 | 200줄·64 KiB / 5,000줄 |
| DB 셀 | 태그 형식 `{t: null/int/dec/str/bytes/dt/json, v?, len?, trunc?}`. 숫자는 문자열(정밀도 보존), 시간은 변환 없이 원문, BLOB은 길이·타입만 |
| 비밀번호 시도 | (기기, 방)당 5회 실패 → 15분 잠금, 실패마다 지연 1→8초. Bridge 전체 시간당 30회 |
| 출력 정제 | 기존 `message.output`과 같은 ANSI·제어문자·OSC 제거 뒤 전송 |

새 오류 코드: `room.busy`, `room.closed`, `room.expired`, `hostkey.unknown`, `hostkey.mismatch`, `auth.remote_failed`, `approval.signature_invalid`, `approval.key_not_enrolled`, `query.unsupported`, `db.tls_required`, `tunnel.denied`.

## 5. 모바일 (Flutter + 네이티브)

### 5.1 Dart

| 파일(예정) | 내용 |
|---|---|
| `lib/protocol/rooms.dart`, `remote_events.dart` | §4 타입 파서(기존 `json_guard`·`limits` 사용) |
| `lib/session/bridge_session.dart` | `PinnedConnection` 위 세션: hello·capabilities·sync·clientRequestId 상관 |
| `lib/session/room_store.dart` | `DemoStore` 대체. 결과는 메모리에만, 앱 잠금·종료 시 비움 |
| `lib/ui/screens/room_create_screen.dart` | 종류 선택, SSH/DB/터널 입력, 키 선택(이름·지문) |
| `lib/ui/widgets/secret_input_sheet.dart` | `obscureText`, `enableSuggestions:false`, `autocorrect:false`, autofill 없음, `enableIMEPersonalizedLearning:false`, 복사 메뉴 없음. 제출·취소·백그라운드 시 controller를 비우고 dispose |
| `lib/ui/widgets/ssh_header.dart` | `운영 · app-server · support@host · /home/test`, 연결 상태, 남은 시간, cwd 검증 여부(`확인 불가`/`이전 정보`), 경로 복사·상위·새로고침·연결 해제 |
| `lib/ui/widgets/command_input.dart` | `@c` 입력 시 "직접 명령/직접 SQL" 모드 표시, Enter 전송 없음, 실행 버튼. SQL은 여러 줄 편집 |
| `lib/ui/widgets/approval_sheet.dart` | 원문 전체·대상·cwd 표시 → 네이티브 서명 호출. `AutoReadOnly`는 "읽기 전용 자동 허용" 배지 |
| `lib/ui/widgets/terminal_panel.dart`, `log_panel.dart` | 고정폭, 줄바꿈 전환, 접기, 잘림 표시 / 표시 일시정지와 구독 중지 구분, 줄 상한, gap 표시 |
| `lib/ui/widgets/db_result_card.dart`, `db_table_screen.dart` | 요약 → 행 카드(2~4필드, 전체 필드 보기) → 전체 화면 표(가로 스크롤, 열 선택, 행 상세). NULL/빈 문자열/0/false 구분, "표시된 결과에서 정렬" 표기 |

- `demo/`는 시험 fixture로만 남기고 앱 시작 경로에서 뺀다. 새 pub 패키지는 없다(표는 직접 구현).

### 5.2 네이티브 승인 키

| | Android (Kotlin, 기존 폴더에 `ApprovalKeys.kt`) | iOS (Swift, 신규) — **미검증 (Mac 빌드 필요)** |
|---|---|---|
| 키 | 별도 별칭 `agettalk.approve.<bridgeId>.<rand>`, P-256, `PURPOSE_SIGN`, `SHA256`, `setUserAuthenticationRequired(true)`. API 30+ `setUserAuthenticationParameters(0, BIOMETRIC_STRONG or DEVICE_CREDENTIAL)`, API 29는 생체만(사용마다 인증). `setInvalidatedByBiometricEnrollment(true)`. StrongBox→TEE는 `StrongBoxFallback` 재사용 | `SecKeyCreateRandomKey` + `kSecAttrTokenIDSecureEnclave`, `SecAccessControl(.privateKeyUsage + .userPresence)`(§10), `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` |
| 프롬프트 | **플랫폼** `android.hardware.biometrics.BiometricPrompt` + `CryptoObject(Signature)`. 다운로드 없음, `FlutterActivity` 유지 | `LAContext`(재사용 시간 0)를 키 연산에 전달 |
| 서명 | `SHA256withECDSA` (DER) | `.ecdsaSignatureMessageX962SHA256` (DER) |
| 채널 | `approval.enroll`, `approval.sign{필드}`, `approval.delete`. 임의 바이트 입력 없음 | 같은 채널 이름·형식 |
| 화면 보호 | 비밀 입력·결과 화면에 `FLAG_SECURE`, 백그라운드 진입 시 Dart가 UI 잠금 | 앱 전환 화면 가림(SceneDelegate) |

- iOS는 승인 키 말고도 ADR-0005의 **미구현 mTLS 전체**(Secure Enclave TLS 키, CSR, `URLSessionWebSocketTask` + client identity, SPKI pin, TLS 1.3 최소, 세션 재사용 없음)를 함께 써야 Bridge에 연결된다.
- Bridge 검증: 등록 때 P-256 SPKI만 받아 저장, 서명은 ring `ECDSA_P256_SHA256_ASN1`. key attestation은 검증하지 않으므로 "생체에 묶인 키"는 **앱의 주장**이다(§6 T32).

## 6. 보안 (THREAT_MODEL 추가분)

| # | 시나리오 | 방어 | 잔여 위험 |
|---|---|---|---|
| T32 | 잠금 해제된 폰을 잠깐 쥔 사람이 중요 명령 실행 | 사용자 인증에 묶인 키 서명, 30초·1회, 대상 결합 | allowlist 읽기 명령은 승인 없이 실행(D1). attestation 미검증 |
| T33 | Dart 변조로 다른 명령을 승인시킴 | 네이티브가 digest 재계산·원문 표시 후 서명 | OS 프롬프트 글자 수 제한 |
| T34 | TLS 키만으로 승인 키를 바꿔 넣음 | 승인 키 등록은 PC 승인 | 같은 PC 사용자 악성코드 |
| T35 | 분류기 우회(`ls;rm`, 유니코드, 주석 SQL) | 양성 allowlist, 모든 오류 → 승인 필요, 표 기반 시험 | §3.6 잔여 위험 |
| T36 | SSH 서버 사칭·호스트 키 교체 | 지문 고정, 최초는 PC 승인, 변경 시 차단 | 소유자가 최초 지문을 대조하지 않음 |
| T37 | DB 경로 MITM(터널 뒤 구간 포함) | DB TLS 필수 + 인증서 고정 | — |
| T38 | 터널로 내부망 탐색 | 프로필당 목적지 하나, 새 대상은 PC 승인 | 승인된 대상 자체의 위험 |
| T39 | 비밀번호의 메모리 잔존·덤프 | `Zeroizing`, `Secret` 타입의 Debug 가림. DB: 패치한 mysql_async가 인증이 끝나면 비밀번호를 지우고(`Conn::opts().pass()`가 `None`), 인증 패킷 버퍼도 지운다 | russh 내부 `String`, mysql_async 인증 중의 rustls 내부 버퍼·스택 임시값, Dart `String`, WER 덤프(T21과 같음) |
| T40 | 포트 개방 후 원격 비밀번호 추측 | mTLS 선행, §4 시도 제한 | 원격 서버의 계정 잠금과 상호작용 |
| T41 | 출력 속 악성 escape·링크 | 기존 정제, 자동 링크·클립보드 금지 | — |
| T42 | 로그 구독·heartbeat로 세션 무한 연장 | 서버 타이머는 사용자 조작만 셈 | — |

- **fail-closed:** 호스트 키·DB 인증서 미등록/불일치, 서명 검증 실패, 분류 실패, 감사 쓰기 실패, 세션 상태 불명, 드라이버 오류 → 미실행·연결 종료. 시간은 단조 시계로 잰다.
- **절대 저장·기록 금지:** 비밀번호, 키 암호, 복호화 키, OTP 응답, 원문 명령·SQL(감사 포함), 결과 본문·파일 내용(모바일·Bridge 모두), `secret.submit` 프레임. 모바일 Keychain/Keystore에도 넣지 않는다.

## 7. PC 측

| 기능 | 지금 (A30 admin 서버 전) | A30 slice 4·5 뒤 |
|---|---|---|
| SSH 키 가져오기 | daemon 콘솔 `sshkey import <경로>`: no-follow open, 암호화 여부·형식·알고리즘 검사, 평문 키 거부, 키 폴더로 복사(`bridge-storage` ACL, 파일명은 keyId), metadata만 레코드에 | admin IPC `sshKey*`(목록·비활성화·삭제), 사용 중인 방 표시 |
| 호스트 키·DB 인증서 승인 | 콘솔 `hostkeys`, `hostkey approve <id> <지문 앞 8자>` | GUI 승인 화면(지문 전체) |
| 승인 키 등록 | 콘솔 `approvalkeys`, 6자리 코드 대조 후 승인 | GUI |
| 방·권한 | 콘솔 `rooms`, `room grant <roomId> <deviceId> <perm>` | GUI 방 관리 |

- **A30과 조정:** `bridge-admin/src/proto.rs`, `bridge-daemon/src/admin/*`, `main.rs`는 A30 slice 4·5가 끝날 때까지 건드리지 않는다. 콘솔 명령은 `bridge-daemon/src/rooms/console.rs`에 두고 `main.rs`에는 A30 slice 5 뒤 호출 한 줄만 넣는다. 새 admin 메시지는 A30 §3 와이어 규칙(고정 첫 프레임 불변)을 따르는 별도 부록으로 정한다.
- 백업에는 암호화된 키 파일만 들어간다. Bridge에서 키를 지워도 원격 `authorized_keys`는 남는다고 화면에 표시한다.

## 8. Slice

| # | 내용 | 주요 파일 | 크기 | 담당 | 리뷰 | 빠른 핵심 시험 |
|---|---|---|---|---|---|---|
| S1 | 방 코어: 모델·ACL·수명·상태 기계·challenge 검증 + 프로토콜 | 신규 `crates/bridge-rooms/{room,acl,lifecycle,command,challenge}.rs`, `bridge-protocol/{messages,limits}.rs`, `PROTOCOL.md` §10 | 1,200줄+시험 | senior-coder | **단독** | 위조·만료·재사용·대상 변경 서명 거부, 가짜 시계로 10분/60분/2분, 출력이 idle을 늘리지 않음 |
| S2 | 라우터·일반 조회 파서·분류기 | `bridge-rooms/{route,classify_sh,classify_sql}.rs` | 800줄+시험 표 약 300행 | senior-coder | **단독** | 우회 표(`ls;rm`, `$(..)`, 전각 `@c`, `/*!`, `SLEEP(`, `INTO OUTFILE`, `EXPLAIN ANALYZE`) 전부 `NeedsApproval` |
| S3 | SSH 어댑터 + PoC | 신규 `crates/bridge-remote/{ssh,sftp,exec,tunnel,secret}.rs` | 1,200줄 | senior-coder | **단독** | 호스트 키 미등록/불일치 시 비밀 요청 전 중단, 인증 후 키 참조 해제, 틀린 암호·손상 키 |
| S4 | MySQL 어댑터 + PoC | `bridge-remote/mysql.rs` | 900줄 | senior-coder | **단독** | TLS 없음/인증서 불일치 차단, KILL 취소 결과, 200행 잘림, 터널 목적지 고정 |
| S5 | daemon 연결·저장·감사·PC 콘솔 | `bridge-daemon/src/rooms/*`, `service.rs` dispatch, `state.rs`, `bridge-storage` 레코드, `THREAT_MODEL.md`, `SECURITY_REQUIREMENTS.md` | 1,500줄 | senior-coder | **단독** | 폐기·긴급 차단 시 원격 세션 종료, 감사 실패 시 미실행, 로그에 비밀 문자열 0건 |
| S6 | Flutter 실제 연결·방·UI | §5.1 파일, `main.dart` | 2,500줄 | 6a 세션·저장: senior-coder / 6b 화면: implementer | 6a 단독, 6b는 S7과 묶어서 | fixture 이벤트 파서, 비밀 controller 정리, `@c` 판별 Dart=Rust 벡터 |
| S7 | Android 승인 키·화면 보호 | `ApprovalKeys.kt`, `SecurityChannels.kt`, `MainActivity.kt`, Dart 채널 | 600줄 | senior-coder | **단독** | JVM: 서명 입력 조립 벡터(Rust와 같음), 임의 바이트 거부 |
| S8 | iOS mTLS + 승인 키 | `ios/Runner/Security/*.swift`, `AppDelegate.swift` | 1,800줄 | senior-coder | **단독**(코드 읽기만) | **미검증 (Mac 빌드 필요)** |

- **병렬:** S1 → (뼈대 생성 뒤) S2 병렬. S6a·S7·S8은 PROTOCOL §10 초안이 확정되면 S1·S2와 병렬(파일 겹침 없음). S3·S4는 crate 다운로드 승인과 시험 서버 준비 뒤 병렬(S4의 터널 부분은 S3 뒤). S5는 S1~S4 뒤, A30 slice 4·5와 파일이 겹치지 않게. S6b는 S6a 뒤.
- `Cargo.toml`·`Cargo.lock`은 한 번에 한 slice만 고친다(S1: members 추가, S3·S4: 외부 crate). A30 slice 1과 순서를 맞춘다.
- 공통 시험 벡터: `approve-v1` 서명 입력과 `@c` 판별 사례를 PROTOCOL §10에 고정(Rust·Kotlin·Swift·Dart 같은 값).
- **마지막 1회 전체 시험:** `cargo test --workspace --locked`, `flutter test`, Gradle JVM 시험, `BridgeInteropTest`(새 해시 기록), 시험 SSH·MySQL 연동 시험. 모든 작업 파일과 TEMP는 D 드라이브.

## 9. 소유자 전달물과 점검표

- 전달: Android debug APK, Bridge 실행 파일(SHA-256 기록), iOS는 소스만(Mac에서 빌드).
- 실기기 점검표(소유자가 직접):
  1. 페어링 → 앱에서 승인 키 등록 → PC에서 6자리 대조·승인.
  2. SSH 방 생성 → 첫 연결 때 PC에서 호스트 키 승인 → 비밀번호 입력 → 상단 서버·계정·cwd 확인.
  3. `@c ls -al`은 승인 없이 실행, `@c rm x`는 지문 요청, 취소하면 실행 안 됨.
  4. 비밀번호 입력 중 앱 전환 → 입력이 지워지고 최근 앱 화면에 내용 없음.
  5. DB 방: `테이블 목록 보여줘`, `@c SELECT ... LIMIT 20`, 큰 결과의 잘림 표시.
  6. 비행기 모드 2분 넘김 → 재연결 때 비밀번호 다시 요청.
  7. PC에서 기기 폐기 → 앱 연결과 원격 세션 종료.
  8. 기종·OS·보안 수준·결과를 `SECURITY_TEST_RESULTS.md`에 기록.

## 10. 소유자가 제공·결정할 것

| 항목 | 권장 |
|---|---|
| crate 다운로드: `russh` 0.65.1 이상(2026 CVE 수정판) + `russh-sftp` + 전이 의존(`ssh-key`, `ssh-encoding`, `ssh-cipher`, `bcrypt-pbkdf`, `aes`, `ctr`, `aes-gcm`, `p256`, `p384`, `ecdsa` 등). 캐시에 없음 | 승인. 암호 백엔드는 `ring` 기능(aws-lc-rs의 C 빌드 회피), RSA 기능은 끔. `cargo audit`·`deny` 통과를 S3 완료 조건으로 |
| crate 다운로드: `mysql_async` 0.37.x(`default-features=false`, `minimal-rust`, `rustls-tls`, `ring`) + 전이(`mysql_common` 등). 캐시에 없음 | 승인. 추가 뒤 `cargo tree -e features -i rustls`로 `tls12` 활성 여부 확인. 켜지면 `Cargo.toml:40` 주석과 보안 문서를 고치고 서비스 listener의 TLS 1.2 거부 시험을 필수로 |
| 시험 SSH 서버(OpenSSH, 시험 계정, 비밀번호 + 암호화된 ed25519 키, `AllowTcpForwarding yes`) | 다른 PC 또는 D 드라이브의 VM·컨테이너. **운영 서버 금지** |
| 시험 MySQL 8.4(자체 CA TLS, 읽기 전용·쓰기 계정, 가짜 데이터) | 같은 시험 호스트. 터널 시험용으로 SSH 뒤에서만 열린 인스턴스 하나 |
| iOS 빌드 수단 | Mac 한 대 또는 macOS CI. 없으면 S8은 "미검증"으로 남김 |
| 승인 키 등록 방식 | §2.2 B(페어링 후 PC 승인) |
| 기기 PIN 대체 허용 | 허용(요청서 §4 "허용된 OS 보안 인증"). Android 10(API 29)은 생체만 |
| 허용 명령을 `command -p`로 감싸기 | 감싸지 않음(원문 보존). 대신 방마다 `strict` 옵션 |
| RSA SSH 키 | v1은 미지원(ed25519/ecdsa만). 필요하면 `rsa` crate 공지 검토 뒤 추가 |
| mysql_async의 비밀번호 보유 | 먼저 "미충족"으로 기록하고 사용. PoC 뒤 `third_party` 패치(연결 후 비밀번호 비우기) 여부 결정 |
| 방 기본 권한 | 만든 기기만. 다른 기기는 PC에서 부여 |
| 포트 개방 전 조건 | IP당 연결 제한(T3 미구현)과 §4 시도 제한, G4 시험 통과 |

## 11. 위험과 완화

| 위험 | 완화 |
|---|---|
| 분류기 누락으로 위험 명령이 승인 없이 실행 | 양성 allowlist, 표 시험, 단독 리뷰, `strict` 옵션 |
| 드라이버가 요구를 못 맞춤(비밀 보유, 사용자 stream 불가, signal 무시) | S3·S4 첫 단계 PoC. 못 맞추면 "미충족" 기록 후 대안(패치, loopback 1회 리스너) |
| `tls12` 기능 통합으로 "TLS 1.3 전용 빌드" 전제가 깨짐 | 명시적 `with_protocol_versions` 유지 + 시험 |
| A30 작업과 파일 충돌(`main.rs`, `Cargo.lock`, `bridge-admin`) | §7·§8 순서 규칙 |
| iOS 코드를 검증 없이 출시 | 화면·문서에 미검증 표시, Mac 빌드 전 iOS 배포 금지 |
| 포트 개방 후 비밀번호 추측·DoS | 시도 제한, 세션 상한, IP당 연결 제한을 개방 전 필수로 |
| 승인과 원격 실행 사이 crash | 감사 선기록, `unknown` 표시, 자동 재실행 금지 |

## 소유자 결정 (2026-12-02)
- **내려받기 승인:** GUI용 eframe/egui, qrcode, winresource와 SSH·DB용 russh, russh-sftp, mysql_async를 하위 의존성까지 모두 내려받는다. 버전은 정확히 고정하고, 받은 뒤 `cargo audit`로 검사한다. `CARGO_HOME`은 D(`D:\Rust\cargo`)를 쓴다.
- **테스트 서버는 소유자가 준비한다.** 다른 PC나 VM에 OpenSSH 서버와 TLS를 켠 MySQL 8.4를 두고, 주소와 계정을 알려 준다. 운영 서버는 쓰지 않는다. 서버를 받기 전까지는 서버 없이 만들 수 있는 부분을 먼저 진행한다. 방 구조, 명령 분류기, 프로토콜, 화면이 여기에 해당한다.
- **위험 명령 승인에 휴대폰 PIN도 허용한다.** 생체 인증을 쓸 수 없으면 OS 보안 인증(기기 PIN)으로 대신한다. 앱이 직접 만드는 PIN은 쓰지 않는다.
- **iOS는 소유자의 Mac에서 빌드하고 시험한다.** Swift 코드는 이 PC에서 작성하고, Mac에서 확인하기 전까지는 미검증으로 표시한다.
- **위험 명령만 승인받는다.** 허용 목록에 있는 단순 읽기 명령만 승인 없이 실행하고, 그 밖의 명령은 모두 승인을 받는다(위의 분류기 절).

### 소유자 결정 추가 (2026-12-02): 접속 대상은 PC에만 등록
- **SSH·DB 접속 정보는 PC(Bridge)의 관리 화면이나 CLI에서만 등록한다.** 등록하는 정보는 host, port, user, 인증 방식, keyId, DB 이름, 터널 경로, 읽기 전용 여부다.
- **휴대폰은 등록된 접속 프로필(`profileId`)을 골라 방을 만들거나 연결만 한다.** 휴대폰이 보내는 메시지에는 host, port, user, 터널 정보를 담는 필드를 두지 않는다. 등록되지 않은 대상에는 연결하지 않는다.
- 이 결정으로 리뷰 S1 #5(휴대폰에서 임의 주소를 지정해 내부망이나 loopback으로 우회하는 문제)는 구조적으로 막힌다. 다만 PC에서 등록할 때 169.254.x.x 같은 link-local과 메타데이터 주소는 경고한다.
- 비밀번호와 키 암호는 지금처럼 연결할 때마다 휴대폰에서 입력하고, 저장하지 않는다.
- 승인 challenge에는 profileId와 프로필 내용(터널 경유지 포함)의 digest를 묶는다(리뷰 S1 #6).
- **반영(2026-12-02, S1 리뷰 수정):** `crates/bridge-rooms/src/profile.rs`에 `ConnectionProfile`·`ProfileRegistry`(PC 전용 create/update/disable/restore, 안정 `profileId`, 내용 digest, 등록 로그 목록)를 추가했다. `room.create`는 `{profileId, name, strict?}`만 받는다. link-local·메타데이터 주소는 경고가 아니라 **등록 거부**(`profile.forbidden_target`)로 구현했고, loopback·LAN은 허용한다. 해석된 주소 재검사(`is_forbidden_ip`)는 연결 어댑터(S3/S4/S5)의 몫이다. 서명 입력에 `profileId`·`profileDigest`가 들어가 §10.3 벡터가 바뀌었다(355 B). 상세: `docs/PROTOCOL.md` §10.1–10.7.

### 소유자 결정 추가 (2026-12-02): DB 종류와 MySQL 라이브러리
- **지원 DB는 MySQL, MariaDB, PostgreSQL, Oracle이다.**
- **MySQL/MariaDB는 `mysql_async`를 프로젝트에 vendoring하고 패치해서 쓴다.** 패치 목표는 세 가지다.
  - 인증이 끝나면 비밀번호를 즉시 지운다(zeroize).
  - SSH 터널 스트림(`ChannelStream`)으로 바로 연결해서 1회용 local forwarder를 없앤다.
  - Debug 출력에서 비밀번호를 가린다.
  - 패치 내용은 `third_party/`에 기록하고, 업데이트할 때마다 다시 적용하고 리뷰한다(libsqlite3-sys와 같은 방식).
- **PostgreSQL은 `tokio-postgres`를 쓴다.** 이 라이브러리는 임의의 스트림 위에서 연결(`connect_raw`)할 수 있다. 비밀번호를 어떻게 다루는지 확인하고, 필요하면 같은 방식으로 패치한다.
- **Oracle은 방법을 검토 중이다.** 소유자는 Java(JDBC thin) 드라이버를 쓰는 방안을 물었다.
- **SQL 분류기와 일반 조회 문법은 DB 방언별로 만든다.** 지금은 MySQL 문법만 있다.
- **Oracle 갱신 (2026-12-03):** Oracle의 공식 pure-Rust thin 드라이버(`oracledb`, github.com/oracle/rust-oracledb)를 우선 검토한다. Instant Client와 Java가 필요 없다. 다만 아직 beta라서 정확한 버전을 고정해야 한다. thin 모드는 Native Network Encryption과 OS 인증을 지원하지 않으므로 TCPS(TLS)나 SSH 터널로 연결한다. 구현하기 전에 PoC로 다음을 확인한다. 임의 스트림 위에서 연결할 수 있는지(SSH 터널), 비밀번호를 어떻게 보관하는지, 취소 기능, 의존성 audit. 문제가 있으면 mysql_async처럼 vendoring해서 패치한다. Java JDBC는 이 PoC가 실패할 때 쓰는 대안이다.
- **반영(2026-12-03, mysql_async vendoring):** `third_party/mysql_async`(0.37.1, `[patch.crates-io]`)에 패치 다섯 개를 넣었다. 기록은 `third_party/mysql_async/AGETTALK_PATCHES.md`와 `AGETTALK_PATCHES.diff`. (1) `Conn::new_on_stream`: 호출자가 준 stream 위에서 같은 rustls 검증(루트·서버 이름)으로 TLS를 연다. `bridge-remote`의 터널 연결은 `TunnelStream`을 그대로 넘기고, 1회용 loopback forwarder(`db/forward.rs`)와 포트 경쟁은 없앴다. 직접 연결은 지금처럼 검사한 주소만 드라이버가 연결한다. (2) 비밀번호는 `Zeroizing`으로 보관하고, 연결이 시작될 때 `Opts`에서 꺼내 인증에만 쓰고 인증이 끝나면 지운다. 연결의 `Opts`에는 비밀번호가 없다. 새 비밀번호 없이 `change_user`를 부르면 아무것도 보내지 않고 거부하고, 남은 `Opts`로 다시 연결하면 서버가 거부한다. (3) 인증 패킷 버퍼, scramble, 쓰기 버퍼를 지운다. (4) `Opts`·`Conn` 등의 Debug에서 비밀번호를 가리고, URL 주소에서도 비밀번호를 뺀다. (5) `client_ed25519`·`parsec`·`sha256_password` 같은 지원하지 않는 인증 plugin은 아무것도 보내기 전에 `db.auth_unsupported`로 거부한다(패치 전에는 ed25519에서 panic).
- **MariaDB:** 프로필에 종류 필드를 두지 않고 서버 greeting(`...-MariaDB`)으로 판별한다(`DbSession::flavor()`). MariaDB는 `max_statement_time`(초, 모든 문장), `@@session.tx_read_only`(11.1 미만에는 `transaction_read_only`가 없음), 시간 초과 오류 1969를 쓴다. greeting은 TLS 전에 오므로 위조될 수 있지만, 그러면 상대 서버가 모르는 변수를 거부해서 세션이 닫힌다(fail closed). 실제 MariaDB·MySQL 서버로는 아직 시험하지 않았다.
- **반영(2026-12-03, PostgreSQL):** `bridge-remote`의 `db::pg`(`PgTarget`, `PgConnector`, `PgSession`). tokio-postgres 0.7.18을 `default-features = false`(`runtime` 없음: driver가 스스로 이름을 풀거나 접속하지 못함)로 쓰고, postgres-protocol 0.6.12와 함께 `third_party/`에 vendoring해 패치했다(기록: `third_party/tokio-postgres/AGETTALK_PATCHES.md`). 원본은 `Config`에 비밀번호를 평문 `Vec<u8>`로 두고(지우지 않음), `password`(평문)·`md5` 요청에 자동으로 답하며, SQL·파라미터·notice를 로그에 남긴다. 패치: (P1) 비밀번호 `Zeroizing`, `Config::connect_raw_once`가 연결 전에 꺼내 인증 직후 지움, (P2) SCRAM-SHA-256만 허용하고 `trust`·`password`·`md5` 등은 아무것도 보내기 전에 거부(`db.auth_unsupported`), (P3) SQL·파라미터·notice 로그 제거, (P4) SCRAM 중간값 zeroize. 연결: 직접은 검사한 주소만 우리가 TCP로 열어 넘기고, 터널은 `TunnelStream`을 넘긴다. TLS는 `sslmode=require` + 자체 rustls connector(TLS 1.3만, 프로필 anchor만 root, 서버 이름 검증, ALPN `postgresql`, resumption 없음, channel binding 미사용). startup `options`에 `statement_timeout`(30초)·`idle_in_transaction_session_timeout`(60초)·읽기 전용이면 `default_transaction_read_only=on`, 연결 뒤 `SET statement_timeout`과 `SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY`, 연결 뒤와 매 문장 뒤 `VERIFY_SQL`로 다시 확인(어긋나면 세션 종료). 확장 질의 프로토콜만 쓰며(단순 프로토콜은 쓰지 않음: PostgreSQL은 이 어댑터가 실행하는 모든 문장을 prepare할 수 있음), 여러 문장은 서버의 Parse가 거부(42601). 명시적 트랜잭션(`BEGIN`, `START`, `COMMIT`, ...)과 `@c` SQL의 `$n`은 보내기 전에 거부. 취소는 `CancelToken`으로 같은 대상에 새 연결(터널이면 새 채널)을 열어 TLS 검증 후 보낸다. 57014 → `Cancelled`/`TimedOut`, 먼저 끝나면 `Completed`, 응답 없음 → `Unknown`과 세션 종료. 결과 상한은 MySQL과 같다(200행, 2 MiB, 셀 4 KiB). 값은 binary 형식을 OID별로 직접 해석한다: `bool`은 별도 태그, `numeric`은 문자열, `timestamptz`는 UTC와 `+00`, `bytea`는 크기만, 해석하지 않는 형식(배열, composite, range, `money` 등)은 `other`(형식 이름과 크기). 오류는 `RemoteError::DbSqlState`(SQLSTATE만)이며, 28P01·28000은 `auth.remote_failed`. **남은 일(S5):** 결과 형식이 MySQL과 다르다(`PgResult`/`PgCell`, `bool`·`other` 태그). PROTOCOL §10의 셀 태그에 `bool`·`other`를 더하거나 공통 형식으로 합칠지 정해야 한다. MySQL의 `DbTarget::from_registry`는 아직 방언을 확인하지 않는다(PostgreSQL 프로필을 넘기면 MySQL handshake에서 실패해 닫힘). `connect_tunneled`는 `Arc<SshSession>`을 받는다(취소 채널용, 약한 참조). 실제 PostgreSQL 서버로는 아직 시험하지 않았다.
- **반영(2026-12-03, PostgreSQL 리뷰 수정):** (1) 크기: 패치한 codec이 header만 보고 16 MiB 넘는 서버 메시지(오류·notice·알림·인증 64 KiB, `ParameterStatus` 8 KiB)를 거부하고 세션을 닫는다(`db.session_policy`). startup의 `ParameterStatus`는 128개, notice는 32개까지. 결과는 셀마다 2 MiB 예산을 확인해 넘는 행의 나머지 열은 해석하지 않는다. `numeric` 문자열은 1024자까지(넘으면 `other`). MySQL도 같다: `max_allowed_packet` 64 → 16 MiB, 셀마다 예산 확인, `DECIMAL`·정수 문자열 128자 상한, mysql_async 패치 P7(서버가 정한 열 수로 미리 할당하던 것을 열 65535개·정의 16 MiB로 제한). (2) 읽기 전용 프로필: 문장마다 `BEGIN READ ONLY` … `COMMIT`(실패·취소·시간 초과면 `ROLLBACK`), 첫 키워드 `DO`·`CALL`·`SET`·`RESET`과 `set_config`는 보내기 전에 거부. **읽기 전용 프로필의 DB 역할은 SELECT만 가져야 한다**(이것들은 심층 방어). (3) `VERIFY_SQL`은 `pg_catalog.current_setting`·`OPERATOR(pg_catalog.=)`만 쓰고, 연결 직후의 `search_path`·`current_user`·`session_user`를 고정해 매 문장 뒤 비교한다. (4) SCRAM channel binding(`tls-server-end-point`): 서버가 `-PLUS`를 제공하면 반드시 쓰고, 기본값은 제공하지 않는 서버를 거부한다(`db.channel_binding_required`). PgBouncer·RDS Proxy·Cloud SQL Auth Proxy처럼 TLS를 끝내는 중계는 이 기본값에 걸린다. 프로필별 완화는 `PgTarget::with_channel_binding(PgChannelBinding::IfOffered)`로 만들었지만, **프로필에 그 설정을 저장하는 필드는 아직 없다**(bridge-rooms·저장소 변경이 필요해 S5에서 정할 일). 반복 횟수 4096..=100000. (5) 단순 질의·batch 텍스트 로그 제거. (6) TLS 1.2만 하는 서버는 `db.tls_version`(인증서 문제 `db.tls_untrusted`와 구분). `runtime` feature가 켜지면 빌드가 실패한다(컴파일 시 확인). 기록: `third_party/tokio-postgres/AGETTALK_PATCHES.md` P5–P7, `third_party/mysql_async/AGETTALK_PATCHES.md` P7.

## S5-1 구현 결과 (2026-12-03, 구현 에이전트 보고, 독립 리뷰 전)
PC 쪽 등록부와 저장만 했다. 휴대폰 쪽 연결(`room.create`, `secret.submit`, `@c` 실행, 이벤트)은 S5-2다.
- **저장(스키마 3):** 접속 프로필(`ProfileSpec` 전 필드, 방언, `DbTlsTrust`, 등록 로그, 비활성 여부, digest), SSH 호스트 키(신뢰·대기, 호스트·포트·알고리즘·지문), 암호화된 SSH 개인키(가져온 파일 그대로 + 이름·지문·알고리즘·cipher·날짜), 기기별 승인 공개키(대기·승인, 6자리 코드 nonce), 방(방 ID, profileId, 만든 기기, ACL)을 모두 **봉인된 기록**으로 테이블마다 저장하고 root가 덮는다. 평문 열은 없다. 상세는 `storage-rollback-and-acl.md` 부록 9.
- **키 저장 위치(§2A와 다른 점):** 요청서는 "Bridge 전용 키 폴더에 keyId 이름의 파일"이지만, 암호화된 키 파일을 별도 파일 대신 데이터 폴더 안의 저장소(SQLCipher + 기록 봉인 + root + anchor)에 그대로 넣었다. 같은 데이터 폴더 ACL 안에 있고, 추가·삭제가 커밋 하나로 원자적이며, 되돌림·바꿔치기가 검출되고, 파일 경로를 다시 열 일이 없다(symlink·경로 바꿔치기 면이 없음). 백업에는 데이터 폴더와 함께 암호화된 상태로만 들어간다. 키 파일을 PC에서 읽을 때는 절대 경로만, reparse point를 열지 않고(`FILE_FLAG_OPEN_REPARSE_POINT`) 일반 파일만, 같은 핸들로 읽는다.
- **daemon:** `crates/bridge-daemon/src/rooms/`의 `RoomsState`(ProfileRegistry, 기록 사본, 방·ACL, ChallengeBook)를 시작 때 저장소에서 읽는다(digest가 다르거나 규칙에 안 맞는 기록, 폐기·미등록 기기의 승인 키는 쓰지 않음). PC 변경은 `BridgeHandle::config_change`: 파일 읽기 → 검사(거부는 아무것도 바꾸지 않음, unsaved revision도) → `Work::Config` 승인 → 다시 검사 → 저장 → 메모리. 저장 결과를 모르면 조이는 변경(비활성화·삭제·잊기·폐기)만 메모리에 적용한다.
- **호스트 키:** `DaemonHostKeys`가 `bridge_remote::hostkey::HostKeyStore`를 구현한다. 모르는 키는 대기 목록(메모리 즉시, 디스크는 별도 저장)에 넣고, 신뢰 키가 있는 주소의 다른 키는 대기에 넣지 않는다(불일치). PC가 **지문 전체**로 승인해야 신뢰한다.
- **승인 키:** `ChangeRequest::ApprovalKeyEnroll`(S5-2가 `approvalKey.enroll`에서 호출) → PoP 검증 → 서버 nonce로 6자리 코드 → 대기. PC는 휴대폰의 코드를 입력해 승인(상수 시간 비교). 기기당 승인 키 하나(새로 승인하면 이전 것 삭제).
- **폐기·긴급 차단:** `cut_off`가 `Rooms::device_cut`(승인 키 메모리에서 즉시 제거, `invalidate_device`), `lock`이 `Rooms::emergency_locked`(`invalidate_all`)를 부른다. 저장소의 폐기 커밋이 그 기기의 승인 키를 같은 커밋에서 지우고, 폐기·미등록 기기의 승인 키 저장은 거부한다. 프로필 수정·비활성화는 `invalidate_profile`. **S5-2 hook:** `RoomsState::stop_sessions(SessionScope)` — 지금은 challenge만 무효화한다. 세션 종료를 여기에 넣는다(뮤텍스 안, await 없이).
- **admin 프로토콜(v1에 추가):** 읽기 `profilesList`·`sshKeysList`·`hostKeysList`·`approvalKeysList`, 변경 `profileCreate`·`profileUpdate`·`profileDisable`·`sshKeyImport`·`sshKeyRemove`·`hostKeyApprove`·`hostKeyForget`·`approvalKeyApprove`·`approvalKeyRevoke`. 변경은 모두 `Action`으로만 보내고, 저장된 뒤 `configSaved`로 답한다. 새 오류 코드 14개와 `operationKind` `configSave`. 규칙 표: `error_rule`·`config_error_rule`·`not_started_rule`(와일드카드 없음). 파일은 경로로만 보내고 daemon이 읽는다(요청 4 KiB 제한).
- **CLI:** `agettalk-admin profile|key|hostkey|approvalkey …`. 목록과 키 가져오기 말고는 대화형 확인(yes, ID 전체, 호스트:포트, 휴대폰의 6자리 코드 + yes).
- **admin-view(G-slice에서 할 일):** 지금은 새 오류 코드·결과·작업 종류의 문구(`text::error_code`, `text::ok_result`, `text::config_saved`, `text::operation_kind`)만 넣었다. 화면으로 더할 것: 프로필 목록·등록·수정·비활성화(대상 표시, 금지 대상 안내, 읽기 전용 계정 경고, TLS 인증서 파일 선택), SSH 키 목록·가져오기(파일 선택)·삭제(authorized_keys 안내), 호스트 키 목록·승인(지문 전체 대조)·잊기, 승인 키 목록·승인(휴대폰 코드 입력)·폐기, `configSaveUnknown`의 "목록으로 다시 확인" 흐름.
- **미완·주의:** 승인 키 코드 오입력 횟수 제한 없음(PC 같은 사용자만 보낼 수 있고 요청 속도 제한만 있음). 감사 기록에 설정 변경 이벤트 없음. 프로필 로그 목록은 요청 4 KiB 안에 들어가는 만큼만. 실제 SSH 서버로 호스트 키 흐름을 돌려 보지 않았다(S5-2).

### S5-1 리뷰 후 결정 (2026-12-03)
리뷰에서 심각한 문제는 찾지 못했다. seal, root, 마이그레이션, 상수 시간 코드 비교는 이상이 없었다.

**S5-2에 함께 넣는 것(같은 파일을 수정하므로)**
- 저장되지 않은 대기 host key도 승인하거나 지울 수 있게 한다.
- 대기 host key 저장에는 별도의 작은 저장 슬롯을 쓴다. 같은 endpoint에서는 최신 값만 남기고 이전 값은 덮어쓴다. 그래야 키를 자주 바꾸는 서버가 페어링 승인이나 PC 설정 변경을 막지 못한다.
- enrollment는 세션의 기기와 요청한 기기가 같은지 확인하고, 기기별로 횟수를 제한한다. challenge를 검증할 때마다 `device_active`도 확인한다.
- 긴급 차단 중에도 PC 쪽 설정 변경은 허용한다. 소유자가 PC에서 직접 쓰는 로컬 채널이기 때문이다. 휴대폰 쪽 동작은 모두 막는다.

**S5-2 뒤에 한꺼번에 고칠 것**
- 키 파일 경로: 상위 경로의 junction과 hard link를 검사하고, UNC 경로는 거부한다.
- 키 파일: PEM 뒤에 붙은 데이터를 거부하고, bcrypt rounds에 상한을 둔다.
- 대기 중인 승인 키: 잘못 입력할 수 있는 횟수를 제한하고 유효 기간(TTL)을 둔다.
- 폐기와 승인이 동시에 진행될 때는 commit과 같은 잠금 안에서 기기 상태를 다시 확인한다. 로드할 때 오래된 행을 정리한다.
- 범위를 좁히기만 하는 `ProfileUpdate`는 tightening으로 처리한다. 비활성 프로필이 가리키는 key_id가 남지 않게 한다.
- `text_ok`는 Cf 문자와 양방향(bidi) 제어 문자를 거부한다.
- 빠진 시험을 추가한다.
- 등록 증명(PoP)은 설계상 재생이 가능하다는 점을 문서에 적는다.

## S5-2 구현 결과 (2026-12-03, 구현 에이전트 보고, 독립 리뷰 전)
휴대폰 쪽 SSH·DB 방을 daemon에 연결했다. 프로토콜 확정 사항은 `docs/PROTOCOL.md` §10.8.
- **구조:** `crates/bridge-daemon/src/rooms/live.rs`의 `Live`(`BridgeState.live`)가 WS의 방 명령을 처리한다. 방마다 `LiveSession`(lifecycle `RemoteSession`, `CommandBook`, challenge 용도, 비밀 시도, 연결 `Arc<Conn>`)이 `RoomsState` 안(같은 뮤텍스)에 있다. 연결 자체는 세션 task가 갖고, 명령 task는 `Arc`로 빌린다. 뮤텍스를 잡은 채 await하지 않는다. 이벤트는 기기별 `Outbox`(WS마다 큐)로 보내며 rooms 뮤텍스 밖에서만 보낸다. 1초 ticker가 세션 타이머(10분 idle·60분 절대·2분 재부착·준비 단계 2분), 명령 만료, 끊긴 연결, 긴급 차단을 집행한다.
- **연결 승인(§3.7):** 소유자 결정 D1은 명령의 승인만 줄였으므로 연결은 설계대로 `ssh.connect`/`db.connect` 서명 뒤에만 `secret.request`를 보낸다. 그래서 휴대폰은 연결 전에 승인 키를 등록·PC 승인해 두어야 한다.
- **폐기·긴급 차단:** `RoomsState::stop_sessions`가 뮤텍스 안에서 await 없이 신호만 보낸다(`LiveSession::stop`: lifecycle 종료, 실행 중 명령 `unknown`/대기 명령 `cancelled`, exec signal·DB 취소, 대기 비밀 폐기, 세션 token 취소). 세션 task가 연결을 닫고 `session.ended`를 보낸다. 종료(shutdown)도 모든 세션을 닫는다.
- **저장 slot:** 휴대폰 쪽 저장(방 생성, 감사, 승인 키 등록)은 `Work::Remote`(8개), 대기 호스트 키 저장은 `Work::HostKeySave`(1개, 합쳐서 한 번에 저장)로 PC 변경·페어링 승인(`MAX_NORMAL`)과 slot을 나누지 않는다. 한 끝점의 대기 호스트 키는 60초에 한 번만 바뀐다. 메모리에만 있는 대기 키는 승인·잊기 때 디스크 삭제를 계획하지 않는다(S5-1 리뷰 #1·#2).
- **감사(저장소 변경):** `AuditEvent`에 `configChanged`, `roomCreated`, `remoteConnect`, `remoteCommand`, `remoteDenied`를 더하고, 선택 필드 `detail`(인쇄 가능한 ASCII 512 B 이하, ID와 고정 단어만)을 더했다. 예전 기록은 그대로 읽힌다. `remoteCommand`는 실행 **전에** 쓰고, 실패하면 실행하지 않는다. 원문 명령·SQL·그 digest·출력은 남기지 않고, 허용 목록 셸 명령의 이름(`ls`)만 남긴다. PC 설정 변경과 방 생성은 같은 커밋에 감사 기록을 쓴다. admin 프로토콜 v1에는 새 이름이 없으므로 `Label`의 미인식 이름(`remoteCommand` 등)으로 보낸다.
- **PostgreSQL:** `bridge-remote`의 PostgreSQL 어댑터 future는 spawn된 task 안에서 `Send`임을 rustc가 증명하지 못한다("implementation of `Send` is not general enough", 빌린 매개변수 trait object를 await 너머로 가짐). 그래서 daemon은 PostgreSQL 세션마다 전용 스레드(단일 스레드 runtime)에서 연결·실행하고, 작업·결과·취소 handle만 주고받는다(`PgWorker`). MySQL 연결·metadata future는 이름 붙은 lifetime에서 `dyn Future + Send`로 box해 해결했다. **어댑터 쪽에서 고치면 이 우회는 없앨 수 있다(bridge-remote 담당에게 전달).**
- **미완·주의:** keyboard-interactive·Oracle 연결, 실시간 로그 구독, `room.delete`·`log.stop`, `stream.gap`(재부착 시 빠진 출력)은 아직이다(이 중 실시간 로그·`log.stop`·`stream.gap`은 아래 "실시간 로그 반영 (2026-12-03)"). 프레임 버퍼 zeroize는 그 버퍼가 우리만 가진 경우에만 된다(tungstenite 읽기 버퍼와 공유되면 못 지움). tungstenite는 TRACE에서 프레임 전체를 로그로 남기므로 daemon 로그 수준(INFO 고정)을 올리면 `secret.submit`이 로그에 남는다. 실제 OpenSSH·MySQL·PostgreSQL 서버로는 시험하지 않았다(시험용 가짜 서버만).

## S5-1·S5-2 후속 수정 (2026-12-03, 구현 에이전트 보고, 독립 리뷰 전)
- **로그에 프레임이 남지 않게 함:** daemon 로그 설정은 `crates/bridge-daemon/src/logging.rs`다. 수준 필터 뒤에 대상별 상한 필터를 하나 더 둔다. `tungstenite`·`tokio_tungstenite`는 끄고(`off`), `rustls`·`tokio_rustls`·`h2`·`hyper`·`hyper_util`·`axum`·`tower`·`russh`·`russh_sftp`·`russh_cryptovec`·`mysql_async`·`tokio_postgres`·`postgres_protocol`은 `warn`까지만 남긴다. 이 필터는 수준과 상관없이 마지막에 적용되므로, 수준을 TRACE로 올리거나 나중에 환경 변수 필터를 붙여도 프레임(`secret.submit` 포함)은 로그에 남지 않는다. `log` 크레이트로 남기는 기록도 같은 필터를 지난다. 시험(`tests/log_filter.rs`): TRACE 수준에서 실제 tungstenite 연결로 `secret.submit` 프레임을 보내도 로그에 남지 않는다.
- **PostgreSQL 어댑터의 future가 `Send`가 됨, `PgWorker` 제거:** 원인은 빌린 매개변수가 아니라 rustc가 다른 `async fn` 안에서 await한 세 future의 `Send`를 모든 lifetime에 대해 증명하지 못한 것이었다. 세 future는 driver의 `connect_raw_once`와 `cancel_query_raw`, 그리고 russh의 `channel_open_direct_tcpip`(`SshSession::open_tunnel`)다. 이 셋을 이름 붙은 lifetime에서 `Pin<Box<dyn Future + Send>>`로 box했다(`pg::connect_once`, `pg::cancel_once`, `open_tunnel`). 그래서 connect(직접·터널), execute, table 목록이 spawn된 task에서 돈다(시험 `pg_session_runs_inside_a_spawned_task`). daemon은 PostgreSQL 세션을 MySQL처럼 `Conn::Pg { db: Mutex<Option<PgSession>>, ssh }`로 돌리고 세션마다 쓰던 스레드는 없앴다.
- **종료 경로 검사:** `db/pg/tests.rs`의 가짜 서버 함수 `abort`(트랜잭션 블록을 실패 상태로 표시)를 `fail_block`으로 바꿨다. 검사는 원래 `.abort()` 메서드 호출을 제외했고, 이번에 `JoinHandle::abort(&t)`·`AbortHandle::abort(&h)` 경로 호출도 제외했다. 그 밖의 `abort` 이름 함수(지역 함수 포함)는 여전히 찾는다.
- **PostgreSQL channel binding을 프로필별로 설정:** PROTOCOL §10.7. 저장 기록과 digest에는 기본값이 아닐 때만 들어간다. `PgTarget::from_registry`가 프로필 값을 읽는다.
- **키 파일 경로:** 드라이브 문자 경로(`X:\…`)만 받고 `..`를 거부한다. UNC, `\?\UNC\`, `\?\X:\`, `\.\`도 거부한다. 드라이브 루트부터 모든 상위 폴더를 그 폴더 자체로 열어(`FILE_FLAG_OPEN_REPARSE_POINT`) reparse point를 거부하고, 파일을 다 읽을 때까지 `FILE_SHARE_DELETE` 없이 열어 둔다. 그 사이에는 이름을 바꾸거나 junction으로 바꿀 수 없다. 파일의 최종 경로(`std::fs::canonicalize`, 곧 `GetFinalPathNameByHandle`)는 입력 경로와 같아야 한다(대소문자 무시). 그래서 네트워크 드라이브 문자, `subst` 드라이브, 8.3 짧은 이름도 거부된다. **hard link는 검출하지 않는다.** 안정 표준 라이브러리로는 링크 수를 읽을 수 없고, 의존성을 더하지 않기로 했다. hard link는 같은 볼륨에서 소유자가 이미 읽을 수 있는 파일만 가리킬 수 있고, 내용은 평소처럼 검사한다.
- **SSH 키 파일:** 파일은 OpenSSH PEM 블록 하나여야 한다. 앞뒤에는 줄바꿈과 공백만 허용하고, 블록 뒤에 붙은 데이터는 `KeyInvalid`로 거부한다. bcrypt rounds는 1..=200(`MAX_BCRYPT_ROUNDS`, 리뷰 후 64에서 올림)만 받는다. `ssh-keygen` 기본값은 16이고 `-a 100`도 받는다. 200을 넘는 키는 import할 때 지원하지 않는 키로 거부되므로 `ssh-keygen -p -a 200` 이하로 다시 암호화해야 한다. 이미 저장된 키가 이 규칙에 맞지 않으면 시작할 때 읽지 않고, 그 키를 쓰는 프로필도 쓰지 않는다.
- **대기 중인 승인 키:** 24시간이 지나면 만료된다(`PENDING_APPROVAL_TTL`). 로드할 때, PC 목록을 볼 때, 모든 변경 전에 메모리에서 뺀다. 디스크의 행은 다음 변경 커밋에서 `RoomsOp::Purge`로 지운다. `Purge`는 없는 행이어도 실패하지 않으므로, 결과를 모르는 쓰기 뒤에 다시 계획해도 된다. 폐기되었거나 모르는 기기의 승인 키 행도 로드할 때 같은 방식으로 정리한다. 코드 오입력 5번 제한은 그대로다.
- **폐기와 승인이 동시에 진행될 때:** 이미 막혀 있다. 저장소는 승인 키를 쓰는 커밋 안에서 기기가 활성인지 다시 확인하고(`save_rooms`·`save_rooms_audited`), 폐기 커밋은 같은 커밋에서 그 기기의 키를 지운다. 메모리 적용(`RoomsState::apply`)은 rooms 뮤텍스 안에서 registry를 다시 확인한다. registry는 `device_cut`보다 먼저 바뀐다. 시험 `an_approval_racing_a_revocation_never_brings_the_key_back`이 이를 확인한다.
- **좁히기만 하는 `ProfileUpdate`:** 읽기 전용을 켜거나, 로그를 빼거나, channel binding을 `required`로 되돌리는 것만 바뀌고 나머지(대상, 인증, TLS, 방언)가 같으면 tightening으로 처리한다. 쓰기 결과를 몰라도 메모리에 적용한다. `strict`는 방의 설정이라 프로필 변경에 없다.
- **SSH 키 삭제와 dangling key_id:** 비활성 프로필이 가리키는 키도 지울 수 없다(`KeyInUse`). 프로필은 지울 수 없으므로, 그 키는 계속 남는다. 로드할 때 프로필(활성·비활성 모두)이 가리키는 키가 없으면 그 프로필을 쓰지 않는다.
- **보이지 않는 문자:** 저장소의 `text_ok`는 쓸 때 모든 `Cf` 문자(양방향 제어 문자, zero-width 문자, soft hyphen, BOM, tag 문자 등), U+034F, U+2028/2029를 거부한다. 읽을 때는 예전 규칙(`text_loadable`)을 쓴다. 예전 기록 때문에 저장소가 열리지 않는 일은 없고, daemon이 값을 다시 검사한다. CLI는 로그 경로와 PC 파일 경로를 `U+XXXX`로 바꿔 보여 준다(`admin_view::text::safe_name`).
- **등록 증명(PoP)은 설계상 재생할 수 있다:** 서명 입력은 `LP("agettalk-approve-enroll-v1") ‖ LP(bridgeId) ‖ LP(deviceId) ‖ LP(spki)`이고 서버 nonce가 없다. 같은 기기의 TLS 세션에서 같은 키로 다시 보내면 그 키가 다시 대기 상태로 등록되고 새 코드가 나온다. 이렇게 해도 다른 키를 등록하거나 승인 상태를 얻을 수는 없다. 승인은 PC 소유자가 휴대폰 화면의 6자리 코드를 입력해야만 된다. 그 코드는 Bridge가 키를 받은 뒤 만든 nonce로 계산한다. 기기 확인(세션 기기 = 요청 기기)과 기기별 횟수 제한(10분에 3번)이 재생 횟수를 제한한다.

## S5-2 보안 리뷰 수정 (2026-12-03, 구현 에이전트 보고, 독립 리뷰 전)
프로토콜 확정 사항은 `docs/PROTOCOL.md` §10.9.
- **세션 누수(확인됨):** `room.connect`는 스스로 닫힌(idle·절대·준비 시간) 세션을 덮어쓰기만 했다. 그 세션 task는 `stop` token을 영원히 기다리며 SSH/DB 연결을 쥐고 있었고, 상한에서도 빠졌다. 이제 `connect`가 남은 세션을 `stop`(원래 끝난 이유로)한 뒤 새 세션을 넣고, `LiveSession`의 `Drop`이 token을 취소한다(어떤 경로로 map에서 빠져도 task가 연결을 닫는다).
- **경쟁:** `connect`는 세션을 넣는 같은 rooms 임계 구역 안에서 `device_active`, 긴급 차단, `RoomsState::closed`(`shutdown_sessions`가 세움)를 확인한다. 잠금 순서는 rooms → registry/연결 상태(반대 방향은 없음, `RoomsState::plan`이 이미 쓰던 순서). ticker는 소유 기기가 비활성인 세션도 닫는다.
- **제한:** 기기당 인증 시간당 10번(전체 30번과 별도), 기기당 잠금 2번이면 그 기기 전체 차단, 방 기기당 16개, `room.create` 기기당 10분 8번, 방 프레임 기기당 10초 100개, `remoteDenied`는 (기기, 종류)마다 10초에 한 번(`more=N`), 비필수 감사 task 동시 16개. 명령·연결 감사는 `Work::RemoteAudit`(4개) slot을 따로 쓴다.
- **DB 취소:** `bridge-remote`의 취소 상태를 mutex 하나로 바꿨다. 실행 중 문장이 없을 때 온 취소는 남아 있다가 다음 문장을 시작 때 `Cancelled`로 끝낸다(아무것도 보내지 않음). 명령이 끝나면 daemon이 `disarm`해 다음 문장에 번지지 않게 한다. daemon은 취소 handle을 등록하지 못하면(세션이 이미 닫힘) 문장을 시작하지 않고, handle보다 먼저 온 `command.cancel`은 기억했다가 handle이 생길 때 적용한다.
- **비밀 사본:** `secret.submit` payload는 envelope 직후 `RoomFrame`으로 옮겨지고 drop 때 모든 문자열을 0으로 덮는다(`unsafe` 없이 `into_bytes` + `fill(0)` + `black_box`, best effort). `parse_room_command`는 중복 키 검사보다 먼저 값을 `Zeroizing`으로 옮긴다. 남는 사본: serde_json의 escape 임시 버퍼, envelope 파싱 실패 때 serde가 만든 부분 값, tungstenite 읽기 버퍼와 공유된 프레임 버퍼(`wipe_frame`은 단독 소유일 때만 지움), TLS 내부 버퍼.
- **호스트 키 바인딩:** 세션이 확인한 SSH 호스트 키 지문을 challenge에 묶고 `approval.challenge.hostKey`로 보낸다(§10.3 벡터 변경, 409 B). **휴대폰 앱(Kotlin/Swift)의 서명 입력도 같이 바꿔야 한다**(이번 범위 밖).
- **bcrypt rounds 상한 200:** 이 PC(Intel Core i5-11400, release 빌드, `bcrypt-pbkdf` 0.11.0, 48 B 출력 = aes256-ctr 키+IV, 3번 중 최소)에서 16 rounds 0.116초, 64 rounds 0.462초, 100 rounds 0.714초, 200 rounds 1.432초. 복호화는 `SshConnection::authenticate_key`가 tokio worker에서 동기로 하므로 200 rounds 키는 연결마다 worker 하나를 약 1.4초 붙잡는다. 인증 횟수 제한(전체 시간당 30번)으로 최악 시간당 약 43초다. **남은 일:** `bridge-remote`에서 복호화를 `spawn_blocking`으로 옮길 것.
- **기타:** `Clean::keep`이 모든 `Cf` 문자·U+034F·U+2028/2029를 뺀다. 세션의 `uses`는 challenge book이 더는 모르는 것을 지운다. `ROOM_COMMAND_TYPES`는 `bridge-protocol` 하나다. 시험 `log_filter::the_production_binary_installs_the_capped_filter`가 `main`이 상한 필터를 쓰는 `logging::init()`만 부른다는 것을 확인한다.

## Oracle 드라이버 검토: `oracledb` 26.0.0-beta.6 (2026-12-03, PoC 결과, 독립 리뷰 전)

**사실 (crates.io·저장소·소스 확인).** crates.io `oracledb`, 저장소 `github.com/oracle/rust-oracledb`(GitHub `oracle` 조직, "maintained by Oracle Corporation"). 소유자는 Anthony Tuininga(python-oracledb 유지보수자)와 Sharad Chandran R. 최신 `26.0.0-beta.6`(2026-11-12, 안정판 없음, 2026-06 이후 27개 버전), 라이선스 `UPL-1.0 OR Apache-2.0`, Rust 1.89+, edition 2024. 예전 비공식 thin 드라이버를 대체한 것(그쪽은 `oraclemcp-driver-cx`로 개명). Instant Client·JVM·Oracle 라이브러리는 필요 없다. **다만 C 코드는 있다:** `rustls`를 기본 기능으로 쓰므로 `aws-lc-rs`/`aws-lc-sys`(C, `cmake`·`cc`로 빌드해 정적 링크)가 들어온다. 이 PC에서는 MSVC로 빌드됐다.
- **동기(blocking) API다.** tokio 의존성이 없고 future가 없다. `Connection`·`Config`는 `Send + Sync`(PoC에서 컴파일 시 확인). 내부는 `Arc<Mutex<Client>>`.
- **소켓은 드라이버가 직접 연다.** `client/mod.rs`의 `TcpStream::connect(_timeout)`, 전송 계층은 `std::net::TcpStream` 고정(`LowLevelTransport::{Tcp, Tls}`). 임의 스트림(SSH 터널) 주입 API가 없다. 이름 풀이도 드라이버가 한다. **listener redirect**(RAC/SCAN 등)를 받으면 서버가 준 host:port로 검사 없이 새로 접속한다.
- **TLS:** rustls 0.23, 기본 `aws_lc_rs` provider(전역 기본 provider가 있으면 그것), `with_safe_default_protocol_versions`(TLS 1.2 허용), 루트는 `webpki-roots`(공개 CA 전체)에 wallet(`ewallet.pem` 파일 경로만) 인증서를 **더한** 것. 서버 이름은 주소의 host. `tcps`일 때만 TLS이고 `tcp`면 평문으로 인증한다. Native Network Encryption은 지원하지 않는다(문서: "use TLS instead"). OS·Kerberos·토큰·외부 인증 없음.
- **인증 verifier:** 12C(PBKDF2-SHA512)와 11G(SHA-1, 0xb152·0x1b25)를 받는다. 10G 등 그 밖의 형식은 `not_implemented`로 거부한다. 비밀번호는 AUTH_PASSWORD에 combo key로 AES-CBC 암호화해 보낸다(평문 전송 없음).
- **비밀번호:** `Config`에 `SecretValue`(무작위 XOR 가림, Debug는 `SecretValue`)로 둔다. **zeroize하지 않는다.** `Config`는 `Clone`이고 연결 수명 동안 `Client`가 보유하며, 인증 때마다 평문 `Vec<u8>` 사본을 만들고 지우지 않는다(`get_password_bytes`, PBKDF2 키, combo key, 패딩 버퍼).
- **취소:** 다른 스레드에서 부르는 cancel/break API가 없다. `set_call_timeout`이 소켓 read/write timeout을 걸고, 시간이 넘으면 같은 연결로 INTERRUPT marker를 보내 복구한다(실패하면 연결 폐기). `Client` mutex 때문에 실행 중에 다른 스레드가 끼어들 수 없다.
- **기타:** `RSO_DEBUG_PACKETS` 환경 변수가 있으면 모든 패킷(TLS 안쪽 평문, SQL·값·인증 메시지)을 stdout에 hex로 찍는다. `TNS_ADMIN`·`ORACLE_HOME`의 `tnsnames.ora`를 읽는다. 기본 machine/osuser/program은 `whoami`로 이 PC 이름과 OS 사용자를 서버에 보낸다(setter로 바꿀 수 있음). autocommit은 항상 꺼져 있다. 서버가 준 패킷 길이(u32)를 그대로 믿는 부분은 크기 상한·퍼징 검토가 필요하다.

**PoC (`.work/ora`, 독립 crate, 삭제함).** connect(`tcps`)·`SET TRANSACTION READ ONLY`·bind 질의·`set_call_timeout`·rollback을 쓰는 프로그램이 `--locked` 없이 새 lock으로 컴파일되고 실행(접속 없이)됐다. **서버 접속, TLS 검증, 인증, 취소 동작은 미검증**(Oracle 서버 없음). 의존성: lock 116개(PoC 제외), 실제 빌드되는 normal 트리 57개(build 포함 65개). 워크스페이스 `Cargo.lock`에 없는 이름은 `oracledb`, `aws-lc-rs`, `aws-lc-sys`, `cmake`, `dunce`, `fs_extra` 여섯 개다. 새 암호·TLS 계열은 **`aws-lc-rs`·`aws-lc-sys`**(나머지 `aes`·`cbc`·`md-5`·`sha1`·`pbkdf2`·`pkcs8`/`pkcs5`·`scrypt`·`aes-gcm`·`webpki-roots`는 이미 있음). 버전만 다른 것: `rustls` 0.23.47(우리 0.23.46), `sha2` 0.11.3(0.11.0), `uuid` 1.29.3. `cargo audit --no-fetch`(로컬 DB, 2026-12-02 커밋, 1596건): 취약점 0, 경고 1(`chrono` unmaintained RUSTSEC-2026-0543, 워크스페이스에도 같은 버전이 있음).

**어댑터 모양과의 차이 (vendoring·패치가 필요).** MySQL·PostgreSQL처럼 `third_party/oracledb`에 정확한 버전으로 vendoring해야 쓸 수 있다. 필요한 패치:
- (O1) **스트림 주입:** `Connection::connect_on_stream(Config, S: Read + Write + Send)` 같은 진입점. 우리 `TunnelStream`은 tokio `AsyncRead/AsyncWrite`라서 동기 어댑터(전용 blocking 스레드 + 채널 또는 `SyncIoBridge`)가 필요하다. 직접 연결도 우리가 검사한 주소로 연 소켓을 넘긴다. **redirect는 거부**(터널을 벗어나고 `is_forbidden_ip`를 우회함). `tnsnames`·환경 변수 읽기 제거, Easy Connect 문자열 대신 구조체로 대상 지정.
- (O2) **TLS:** `tcp`(평문) 금지, 호출자가 준 rustls `ClientConfig`(TLS 1.3만, 프로필 anchor 하나만 root, `tlsServerName` 검증, resumption 없음, `ring` provider) 사용. `webpki-roots`와 `aws-lc-rs` 기본값을 빼면(rustls `default-features = false`) C 빌드 의존성도 없어진다.
- (O3) **비밀번호:** `Zeroizing`으로 보관, 연결 시작 때 꺼내 인증 직후 지움, 인증 중간값(PBKDF2 키, password hash, session key, combo key, 패딩 버퍼) zeroize, `Config`에서 비밀번호 제거, `Clone`이 비밀을 복사하지 않게. **11G(SHA-1) verifier도 거부**하고 12C만 허용(`db.auth_unsupported`).
- (O4) **로그·Debug:** `RSO_DEBUG_PACKETS` 경로 제거, `Config`·오류 Debug에서 비밀·SQL 가림, 오류는 ORA 번호만.
- (O5) **취소:** 동기 드라이버라 future 취소로는 멈추지 않는다. 우리 쪽에서 스트림 read에 deadline을 두고(= call timeout) 넘으면 INTERRUPT를 보내는 기존 경로를 쓰거나, 외부 스레드가 같은 스트림으로 break marker를 보낼 수 있게 패치한다. 응답이 없으면 `Unknown`과 세션 종료. 같은 연결 out-of-band가 아니므로 별도 제어 연결(`ALTER SYSTEM KILL SESSION`/`CANCEL SQL`)은 권한이 필요해 쓰지 않는다.
- (O6) **결과 상한:** 패킷 크기 상한(SDU 기준), 셀·행 단위 2 MiB 예산, LOB은 크기만(본문 fetch 금지), `NUMBER`는 문자열.
- (O7) **Send future:** 드라이버가 동기라 `spawn_blocking`(세션마다 전용 스레드)으로 감싸고 작업·결과·취소 handle만 주고받는다. 어댑터 public API는 지금처럼 `Send` future로 둘 수 있다.
- (O8) **읽기 전용:** Oracle에는 PostgreSQL의 `default_transaction_read_only` 같은 세션 단위 설정이 일반적으로 없다(23ai 이상의 세션 읽기 전용 기능은 미검증). 그래서 MySQL·PostgreSQL처럼 문장마다 `SET TRANSACTION READ ONLY` → 문장 → `ROLLBACK`(읽기 전용이므로 항상 rollback)으로 감싼다. `SET TRANSACTION`은 트랜잭션 첫 문장이어야 하고 COMMIT/ROLLBACK/DDL(암묵 commit)로 끝나므로, 읽기 전용 프로필에서는 PL/SQL 블록·DDL·트랜잭션 제어를 **어댑터가 보내기 전에 거부**한다(드라이버 parser의 `is_plsql`/`is_ddl`도 함께 확인). `PRAGMA AUTONOMOUS_TRANSACTION` 함수는 이 감싸기를 벗어나므로 SELECT 권한만 가진 계정이 필수다. 연결 직후·매 문장 뒤 `SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA'/'SESSION_USER')` 고정 비교. 시간 제한은 call timeout + 계정의 resource profile.

**분류기.** `classify_sql.rs`의 Oracle 규칙은 이미 `BEGIN`·`DECLARE`·`CALL`·`EXEC[UTE]`·`WITH`(인라인 `WITH FUNCTION`)·`EXPLAIN PLAN`·`SET`·`COMMIT`·`ROLLBACK`을 승인 필요로 둔다. 추가할 것: (1) 읽기 전용 프로필에서는 PL/SQL 블록·`CALL`·`EXECUTE IMMEDIATE`가 든 문장·DDL·`ALTER SESSION`·트랜잭션 제어를 승인 대상이 아니라 **거부**(승인해도 블록 안의 `COMMIT`이 읽기 전용 트랜잭션을 끝내고 쓰기를 할 수 있음, PostgreSQL의 `DO`·`CALL` 거부와 같음). (2) 쓰기 프로필에서는 승인 필요로 유지. (3) 끝의 `/`·`;` 처리는 드라이버로 보내기 전에 떼어야 한다(OCI는 `;`가 붙은 SQL을 ORA-00933/00911로 거부, PL/SQL은 `;`가 필요). (4) 드라이버 parser와 우리 분류기의 문장 종류 판단이 다르면 fail closed.

**beta 드라이버의 위험.** API가 버전마다 바뀔 수 있고(정확히 `=26.0.0-beta.6` 고정), 보안 공지 절차는 있으나(SECURITY.md) 외부 감사 이력이 없다. 서버 응답 파서(패킷 길이, TTC 메시지)가 신생 코드다. 패치 범위가 커서(O1–O6) 버전 올릴 때마다 rebase 비용이 크다. 동기 API라 tokio 세션 모델과 어긋난다.

**권장.** 선택지:
- **A (권장): vendoring + 패치(O1–O6).** pure Rust 조건을 지키고 다른 어댑터와 같은 보안 기준을 맞출 수 있다. 비용은 패치 약 600–900줄과 blocking 스레드 브리지. 실제 Oracle 서버(19c/23ai, TCPS, 12C verifier 계정)를 받은 뒤 연결·취소·상한 시험을 먼저 한다.
- B: 패치 없이 쓰기. 터널 불가(드라이버가 직접 접속), 비밀번호 잔존, 공개 CA 신뢰, 패킷 덤프 환경 변수 때문에 **권장하지 않음**.
- C: Java JDBC thin(소유자 질문안). JVM 필요, 이미 정한 pure Rust 조건과 어긋난다. A의 PoC가 실서버에서 실패할 때만.
- D: Oracle을 뒤로 미루기. MySQL·PostgreSQL이 실서버 시험을 마친 뒤 A를 시작해도 설계상 막히는 것은 없다.

## 모바일 보안 리뷰 수정 (2026-12-03, 구현 에이전트 보고, 독립 리뷰 전)

대상: `apps/mobile` Dart, `apps/mobile/ios/Runner/Security` Swift. Android(`android/`)는 S7 이라 건드리지 않았다. Swift 는 컴파일하지 않았다(**미검증 (Mac 빌드 필요)**).

### 결정: 백그라운드 잠금 (소유자 상시 지시 "권장안 채택"에 따라 메인 에이전트가 결정)

- 앱이 백그라운드(`hidden`·`paused`·`detached`)로 가면 잠근다(`RoomRepository.lock`, `AppLock`). `inactive`(OS 프롬프트·앱 전환기)는 가리기만 한다.
- 잠긴 동안 거부: `input.submit`, 승인 서명, `secret.submit`, `room.create`·`room.delete`, `room.connect`, `session.keepalive`, `approvalKey.enroll`. 줄이는 동작(취소, 연결 해제, 거절)은 보낸다. 답하지 않은 승인은 잠글 때 거절하고(명령은 `command.cancel`, 연결은 `room.disconnect`), 서명 중인 승인은 무효로 만들어 서명이 끝나도 보내지 않는다. 잠긴 동안 온 연결 승인은 연결 해제, 명령 승인은 무시(Bridge 에서 30초 뒤 만료).
- 잠글 때 지움: 결과·출력·로그, 끝나지 않은 명령의 원문(`CommandEntry.text`), 안내의 세부(`NoticeEntry.detail`), 승인 키 등록 코드(등록은 다시 해야 함), 방 입력창, `unsupportedSuggestions`·`dbDone`·`gaps`, 답한 명령 승인(원문), 이 앱이 넣은 클립보드. 잠긴 동안 온 출력·행·목록·로그는 버리고 개수만 남긴다(화면에 "잠긴 동안 받은 결과 N건").
- **Bridge 세션은 끊지 않는다.** Bridge 의 idle 10분·재부착 2분 규칙이 그대로 적용된다(잠금 화면 문구에 적었다). WS 가 끊겨 다시 연결되면 재부착(`room.attach`)은 잠긴 동안에도 한다(새 세션이 아니고 idle 을 늘리지 않는다).
- 잠금 해제는 OS 기기 소유자 인증: 채널 `appLock.authenticate {reason}` → `{ok}` 또는 오류 코드(계약 문서 §7). iOS 는 이번에 Swift 로 구현(`LAContext` `.deviceOwnerAuthentication`, 매번 새 context). **Android 는 S7:** 그때까지 Android 가 `notImplemented` 를 알릴 때만 "기기 인증 미구현 (S7)" 경고와 "인증 없이 열기 (S7 전 임시)" 버튼으로 연다. 다른 오류·거절·취소는 잠금을 유지한다. 인증 중에 다시 백그라운드로 가면 그 결과로는 풀지 않는다.

### 항목별 처리

| # | 처리 |
|---|---|
| M1 | 이름 단일 목록 `lib/security/channel_methods.dart`. `privacy.setSecure{enabled}`(두 플랫폼), `privacy.setSnapshotBlur{enabled}`(iOS). Swift 의 `screen.setSecure{secure}` 를 바꿨다. 구현 없음·실패는 `PrivacyChannel.missing` 에 남기고 방 화면이 경고. 시험이 Dart 호출·Swift·Kotlin `case` 를 목록과 대조 |
| M2 | 위 결정 |
| M3 | 승인 시트: 모든 값을 "보이게 하기" 규칙(계약 문서 §3)으로, 원문은 줄바꿈, 지연 생성 목록 대신 한 번에 배치, 배치 확인 뒤 1초 머무름 후 승인 버튼, 화면보다 길면 "아래에 더 있음" 표시. 시트는 "승인 요청 보기" 배너를 눌러야 열린다. iOS 프롬프트도 같은 규칙 |
| L1 | 터미널·경로 복사는 `SensitiveClipboard` 하나로. iOS `.localOnly` + 60초 만료, 잠금 때 자기 항목만 비움. 경로는 제어 문자·줄바꿈을 빼고 복사. Android 는 S7 까지 일반 클립보드(계약 문서 §7) |
| L2 | `int`/`dec` 셀 형식 검사(정수, 십진·지수, `NaN`·`±Infinity`, 1,024자 이하). 화면 정리 규칙을 Bridge §10.9 목록과 같게(뺀다). 승인 화면만 지우지 않고 보이게 한다 |
| L3 | 표시 줄 4,096자에서 자르고 "[줄 잘림]". SFTP 목록·행 상세·열 선택은 지연 생성, 표는 한 번에 40열까지. 로그는 저장소 전체 4 MiB·방마다 5,000줄, 방 기록은 대략 8 MiB(넘으면 오래된 끝난 항목부터 뺌), 명령마다 누락 구간 32개(나머지는 개수만) |
| L4 | 비밀 입력창은 비울 때 controller 를 새것으로 바꿔 Flutter 되돌리기 기록을 버린다(끄는 설정이 없다). 명령 입력창은 `autocorrect:false`, `enableIMEPersonalizedLearning:false` |
| L5 | 같은 연결 시도에서 첫 요청의 필드를 다 보낸 뒤(`authenticating`) 오는 `secret.request` 도 받는다. 이미 보낸 필드를 다시 묻거나, 답하지 않은 요청이 있거나, 시도당 4개를 넘거나, 이 폰이 승인(서명)하지 않은 연결이면 버린다. 참고: 지금 Bridge 는 SSH 경유 DB 의 두 비밀을 요청 하나에 담아 보낸다(§10.8 `connect_fields`); 이 수정은 나눠 보내도 되게 하는 방어다 |
| L6 | §10 payload 의 JSON `null` 거부(§10.5 "생략"; Rust 는 모두 `skip_serializing_if`). §3 envelope 은 여전히 `null` 허용. envelope `sessionId` 가 payload 와 다르면 `proto.invalid`. challenge 는 방의 sessionId·generation(이 폰의 `connection.state` 로 먼저 알아야 함)·target·profileId·종류가 모두 같아야 받는다 |
| L7 | Swift 가 프롬프트 전에 `expiresAt`(+30초 시계 차 허용)을 확인하고 서명 직전에 다시 확인(`approval.expired`). 프롬프트가 잘리면 `(전체 내용은 앱 화면에서 확인)` |
| L8 | `profile.list` 10초 시간 제한(`timeout`). 요청 ID 없는 `error` 가 오면 기다리던 `profile.list` 를 그 코드로 끝낸다 |
| L9 | Swift `credential.list`(`[{bridgeId, deviceId}]`만). Dart `AppModel.restoreFromNative` 가 시작 때 되살린다(이름은 "브릿지 ID 앞 8자"). Android 는 S7, 그 전에는 빈 목록. **남은 틈:** iOS Keychain 항목은 앱을 지워도 남아 다시 설치하면 되살아난다(아래 iOS 노트 §3.4) |
| M4 | Swift TLS 주석을 고쳤다: CertificateVerify(키 소유 증명)는 이 코드가 확인할 수 없고, `.ready` 전에 Finished·클라이언트 인증서·(WS) 업그레이드 요청이 이미 나간다. `verifyEstablished` 는 독립 확인이 아니라고 적고, TLS 1.3 암호 묶음(0x1301–0x1303) 확인을 더했다. iOS 노트 §2.2 의 3·4·5·7 을 출시 차단 항목으로 표시 |
| 기타 | `Info.plist` 에 `NSLocalNetworkUsageDescription`(한국어) 추가, Face ID 문구에 잠금 해제 포함 |

### 시험 (빠른 핵심 시험만)

- 새 시험: `test/session/room_lock_test.dart`(잠긴 동안 입력·동작 거부, 비밀 제출 거부, 잠금은 서명하지 않음, 지울 것 전부·잠긴 동안 온 결과 버림), `test/ui/security_review_ui_test.dart`(잠금 해제가 `appLock.authenticate` 를 부르고 실패면 잠김 유지, iOS 대체 없음, 숨은 문자 보이기, 머무름 전 승인 비활성, "더 있음" 표시, 비밀 입력 되돌리기 기록, 명령 입력 IME 설정, 클립보드), `test/security/channel_methods_test.dart`(M1), `test/session/app_model_test.dart`(L9), `room_repository_test.dart`(L5 두 요청, L6 잘못된 세션·세대·프로필·종류·대상, envelope sessionId, L8, 로그 바이트 상한), `rooms_test.dart`(null 거부, 숫자 셀, envelope sessionId).
- 일부러 고장 낸 복사본에서 각 시험이 실패하는지 확인: 인증 없는 잠금 해제, 숨은 문자 삭제, 머무름 전 승인, 두 번째 비밀 요청 버림, 다른 세대 challenge 수락.
- Swift XCTest 추가(`ApprovalSigningInputTests`): 보이게 하기 규칙 벡터, 지우지 않음, 프롬프트 잘림 표시, 만료 확인. Mac 에서 실행 필요.

### S7 에 넘기는 것

- Kotlin: `privacy.setSecure`(`FLAG_SECURE`), `appLock.authenticate`(BiometricPrompt `BIOMETRIC_STRONG or DEVICE_CREDENTIAL`, 매번 새로), `clipboard.copySensitive`(`ClipDescription.EXTRA_IS_SENSITIVE`, 만료는 앱이 지움)·`clipboard.clearOwn`, `credential.list`, `approvalKey.*`(이미 계획), 승인 프롬프트의 보이게 하기 규칙과 `expiresAt` 확인. 넣은 뒤 `ChannelMethods.androidPendingS7` 에서 이름을 빼면 `channel_methods_test` 가 맞는지 확인한다.
- **S7 구현 (2026-12-03, 독립 리뷰 전):** 위 메서드를 모두 넣었고 `androidPendingS7` 는 비었다. 잠금 화면의 "인증 없이 열기 (S7 전 임시)" 경로는 지웠다. 키 매개변수·API 29 동작·`FLAG_SECURE` 상시 켜짐·클립보드 "자기 항목만" 규칙과 남은 틈은 계약 문서 §8. Keystore·BiometricPrompt·클립보드·`FLAG_SECURE` 는 JVM 시험으로 확인할 수 없어 실기기 확인이 필요하다.

**구현 (2026-12-03, 선택지 A, 독립 리뷰 전).** `third_party/oracledb`에 26.0.0-beta.6을 vendoring하고(체크섬 `0381…a9fe`, crates.io index와 같음) O1–O8을 패치했다(`third_party/oracledb/AGETTALK_PATCHES.md`). rustls는 ring만 쓰므로 `aws-lc-rs`·`aws-lc-sys`·`cmake`·`dunce`·`fs_extra`가 lock에 들어오지 않는다. `webpki-roots`·`pkcs8`·`whoami`·`sha1` 의존도 뺐다. 새로 받은 crate는 없다(`oracledb` 자신만 lock에 추가). 어댑터는 `bridge-remote`의 `db::oracle`(`OraTarget`·`OraConnector`·`OraSession`, 결과 셀은 PostgreSQL과 같은 `PgCell`)이고 daemon `live.rs`가 `DbDialect::Oracle`을 연결한다.
- **프로필:** 새 필드 없이 DB 이름을 Oracle **서비스 이름**으로 쓴다. 리뷰 수정 뒤 Oracle 프로필만 영문·숫자·`_`·`.`·`$`·`#`·`-`(드라이버 `connect_on_stream`이 받는 문자와 같음, 예: `pdb1.example.com`), 다른 방언은 영문·숫자·`_` 그대로(아래 리뷰 수정 8).
- **취소:** 드라이버의 기존 call-timeout 경로를 쓴다. 우리 스트림(`BridgeStream`)이 문장 중 read를 query timeout이나 `DbCancel`에서 `TimedOut`으로 끝내면 드라이버가 같은 연결로 INTERRUPT marker를 보내고 reset한다(cancel grace 안). 응답이 없으면 `Unknown`, 세션 종료. 시작 전 취소는 아무것도 보내지 않고 `Cancelled`.
- **읽기 전용:** 문장마다 `SET TRANSACTION READ ONLY` → 문장 → `ROLLBACK`. 쓰기 프로필은 문장 → 완료면 `COMMIT`, 아니면 `ROLLBACK`. 거부 목록과 문장 종류 비교는 PROTOCOL §10.6. 분류기(`classify_sql.rs`)는 바꾸지 않았다(PostgreSQL의 `DO`·`CALL` 거부처럼 어댑터에서 거부).
- **미검증(서버 없음):** 실제 Oracle listener와의 TLS 1.3, 12C 인증 성공(가짜 서버는 proof를 검사하지 않는다), 질의 결과 decode, LOB locator, TLS renegotiation, 실제 break/reset 시간, 19c의 TLS 1.3 지원 여부.

### Oracle 보안 리뷰 수정 (2026-12-03, 구현 에이전트 보고, 독립 리뷰 전)

리뷰 지적마다 코드를 먼저 확인했고 모두 실제 문제였다(7의 `set_program` 등은 이미 검사가 있었지만 따옴표·`;` 등이 통과해 더 좁혔다).

1. **읽기 전용 우회(높음):** `sql.rs`가 읽기 전용 프로필에서 **질의만** 허용한다(`Kind::Query`, 주석을 뺀 첫 글자가 영문자, `WITH FUNCTION`/`PROCEDURE` 없음). 라벨 `<<x>> BEGIN ...`, `ADMINISTER KEY MANAGEMENT`, `ASSOCIATE STATISTICS` 등 "기타"는 모두 거부. 종결자는 하나만 떼고, `;`나 `/` 줄이 또 남으면 모든 프로필에서 거부한다(`END;;`). daemon 분류기(`classify_oracle`)는 첫 단어가 `SELECT`일 때만 자동이므로 라벨 블록은 이미 승인 대상이었다(시험 추가).
2. **마감 연장(DoS):** `bridge.rs`의 `Watch`에서 읽을 때마다 늘던 idle 마감을 없앴다. 모든 드라이버 호출이 **절대 마감**으로 arm된다: 연결은 connect timeout, 문장은 query timeout, `COMMIT`/`ROLLBACK`·고정 값 확인·로그오프는 `check_limit`(최소 5초). 리셋 유예(grace)는 한 번만 준다. 문장의 `DbCancel`은 아직 아무것도 중단하지 않았다면 그 문장의 트랜잭션 끝·고정 값 확인도 중단한다. arm되지 않은 읽기는 즉시 실패한다. `close()`와 `Shared::drop`의 로그오프도 같은 절대 마감을 쓴다.
3. **PBKDF2 상한:** VGEN 1..=100,000, SDER 1..=10,000(0 거부).
4. **서버 데이터 panic:** `FromBuf`를 `Result`로 바꾸고 `NUMBER`(빈 값, 21바이트 이상 mantissa, 범위 밖 바이트, 40자리 초과)·날짜·interval·float·bool·정수·object `BINARY_INTEGER`를 검사한다. 짧은 LOB locator는 `get`으로 읽고, `Lob::drop`은 `try_lock`으로 막히거나 panic하지 않는다(unwind 중 두 번째 panic은 abort). 일부러 고장 낸 시험에서 리뷰 목록 밖의 abort 경로를 하나 더 찾았다: `Statement::drop`이 poison된 client에 `lock().unwrap()`을 해서 드라이버 panic이 daemon abort로 번졌다. unwind 중에는 `try_lock`만 쓰고 실패를 무시하게 고쳤고, `ConnImpl::drop`은 unwind 중 로그오프(네트워크·응답 해석)를 하지 않는다. `error_info.rs`·`execute.rs`의 `todo!()`는 오류로. `panic = "abort"` 설정은 워크스페이스에 없고(unwind), `bridge-remote`가 `cfg(panic = "abort")`에서 `compile_error!`를 낸다. **나중 선택지:** 드라이버를 자식 프로세스로 격리(abort·hang·메모리 폭주까지 가둠).
5. **패킷 중간 timeout:** `transport.rs`가 `last_packet_bytes`를 패킷을 돌려줄 때만 기록한다(전에는 헤더만 읽고 기록해, 중단 뒤 reset이 버퍼를 잘못 밀거나 범위 밖 panic).
6. **중단된 DDL/PL/SQL:** 질의·DML은 `Cancelled`/`TimedOut`(rollback으로 되돌림), PL/SQL·DDL·기타는 `Unknown`.
7. **기타:** `AUTH_PID`는 고정값 `1`. `Config::set_program/set_machine/set_osuser`(쓰지 않음)는 영문·숫자·`.`·`_`·`-` 1–64바이트만. `Shared::drop`은 `spawn_blocking` 대신 전용 스레드에서 로그오프하고(runtime 종료 중 `spawn_blocking`은 closure를 호출한 worker에서 drop), 그 스레드의 panic은 잡는다. 고정 값 확인은 tripwire일 뿐이고(문장 뒤 상태만 본다), `AUTH_SVR_RESPONSE`는 검사하지 않는다(서버 인증은 TLS).
8. **점이 든 서비스 이름:** `bridge-rooms` 프로필 검사가 Oracle만 `.`·`$`·`#`·`-`를 더 허용한다. admin 프로토콜의 `DbName`(`bridge-admin`)도 같은 문자를 받게 넓혔다(방언별 규칙은 daemon이 `bridge-rooms`로 검사). digest 함수는 그대로라 기존 digest는 바뀌지 않는다. `bridge-storage`는 일반 텍스트 규칙이라 바꿀 것이 없었다.
9. **시험:** 아래 목록. 16 MiB를 넘는 응답은 드라이버의 이차 복사 때문에 debug 빌드에서 너무 오래 걸려 시험하지 않았다. 고정 값 불일치는 가짜 서버가 질의에 답하지 못해, 고정 값을 읽는 함수를 시험용으로 바꿔 끼워 확인했다.

시험: `cargo test -p oracledb --lib`(5개: NUMBER·날짜·interval·짧은 locator·client를 쥔 채 `Lob::drop`·poison된 client로 unwind 중 `Statement::drop`), `bridge-remote` `db::oracle`(디스크립터 주입, 다른 CA·이름, 길이 0 redirect, PBKDF2 상한, 패킷 중간 취소, 느린 drip의 rollback·commit 취소·`close()`, 고정 값 불일치, SDU 초과 패킷, 중단 상태), `bridge-rooms`(Oracle 서비스 이름, 라벨 블록 분류), `bridge-admin`(`DbName`).

## 실시간 로그 반영 (2026-12-03)

- **구현:** `bridge-remote::follow`(`LogFollower`, `FollowIo`; SFTP 구현은 `sftp::SftpLogIo`, `SftpClient::follow_log`는 등록된 경로만 열고 아니면 서버에 아무것도 보내지 않음), daemon `rooms/live.rs`(`start_follow`·`follow_task`·`log_stop`, 세션의 `Follow`는 세션 token의 자식 token), outbox의 스트림 gap 기록(`Outbox::send_stream`). 규칙은 PROTOCOL §10.10.
- **wire 변경:** `log.batch`에 `requestId`(tail 카드가 "대기"로 남던 문제), `stream.gap`에 `subscriptionId?`·`droppedBytes`, 새 이벤트 `log.state`.
- **폰:** `rooms.dart` 엄격 디코드(`LogStatePayload`, `stream.gap`은 `requestId`·`subscriptionId` 중 하나만), `RoomRepository.stopLog`, `RoomView.follow`(`LogFollowView`)·`logGaps`, 로그 패널의 구독 상태·중지 버튼·누락 구간. 표시 일시정지(화면만)와 구독 중지(`log.stop`)는 그대로 다르다.
- **남은 점:** SFTP v3에 inode가 없어 회전 감지는 최선 노력(크기·mtime·소유자·권한이 모두 같은 새 파일은 커질 때까지 모름). 실제 OpenSSH sftp-server로는 시험하지 않았다(가짜 서버·mock만). 구독은 이전 내용 없이 현재 끝에서 시작한다.

### 실시간 로그 리뷰 수정 (2026-12-03, 구현 에이전트 보고, 독립 리뷰 전)

지적마다 코드를 먼저 확인했고 모두 실제 문제였다. 규칙은 PROTOCOL §10.10.

1. **gap이 기기에 묶임(F1):** 닫힌 WebSocket의 gap, 보내지 못해 되돌린 gap, 기기 전체 손실은 기기에 아직 WebSocket이 있으면 가장 새 WebSocket에 넘긴다(`OutboxState::target`). 기기 기록(`device_gaps`)은 WebSocket이 하나도 없을 때만 쓴다. gap 보내기(`flush_now`·`flush_wait`)는 취소되어도 보내지 못한 gap을 되돌린다(`Unsent`).
2. **긴 줄(F2):** `follow`가 16 KiB 이하 조각으로 나눠 보내고(버리는 바이트 없음) 조각마다 `LogLine{cut, cont}`. daemon 상한에 잘린 줄은 `cut`과 `cutBytes`. wire: `log.batch`에 `cut?`·`cont?`(번호 배열)·`cutBytes?`. 폰은 `…[잘림]`·`[이어짐]…` 표시와 잘린 바이트 안내.
3. **복구(F3):** 건너뛰기(`Skipped`)는 gap 경로(`Outbox::send_gap`)로 기록해 버려지지 않는다. `room.state`에 `follow?`(진행 중, 또는 그 세션에서 마지막으로 끝난 것과 이유). 폰은 `room.list`·`room.attach` 답으로 구독 상태를 고친다(재시작 없음). 명령은 그대로 `unknown`(재전송 없음).
4. **중지 뒤 전송(F4):** follow의 보내기마다 중지 token을 확인하고 기다리는 동안에도 `select!`로 멈춘다. 멈추면 그 확인에서 읽은 줄도 보내지 않고 바로 SFTP를 놓는다.
5. **회전 폭주(F5):** 1분에 회전 5번을 넘으면 `log.state{stopped, rotation_limit}`. 다시 열기 실패는 `failed`. 어느 쪽이든 그 확인의 줄을 먼저 보낸다.
6. **일시정지 새 줄 수(F6):** `RoomView.logLinesReceived` 누적 수로 센다(버퍼가 차도 늘어남).
- **남은 점:** `room.state.follow`는 방을 볼 수 있는 다른 기기의 `room.list`에도 나온다(ID만, 중지는 소유 기기만). 줄 조각마다 따로 정리(escape 제거)하므로 조각 경계에 걸친 escape는 뒷부분 글자가 보일 수 있다(제어 문자는 나가지 않음).

## PC 관리 GUI의 SSH·DB 화면 (2026-12-03, 구현 에이전트 보고, 독립 리뷰 전)
§7의 "A30 slice 4·5 뒤" 열을 GUI로 옮겼다. 상세는 `admin-gui.md` §3.9.
- **화면:** 접속 프로필(목록·SSH와 DB 네 방언 등록·수정·비활성화), SSH 키(PC 경로에서 가져오기·지우기), 호스트 키(대기·신뢰, 지문 전체, 신뢰·잊기), 승인 키(대기·승인, 기기별, 24시간 만료 표시, 코드로 승인·폐기), 방(목록·지우기). admin 프로토콜은 바꾸지 않았다.
- **확인:** CLI와 같다(`yes`, 완화 시 `if-offered`, ID 전체, `호스트:포트`, 6자리 코드 + `yes`). 호스트 키 신뢰만 CLI의 `yes` 대신 지문 마지막 8자 입력이다.
- **검사:** `bridge-rooms`에 `profile::validate_spec`(기존 `validate_profile`을 부르기만 하는 공개 함수)을 더했고, `admin-view`가 `bridge-rooms`에 의존한다. 규칙을 복사하지 않았다. daemon의 모양 규칙 두 개(`profile_input`, `plan_profile`의 TLS 입력)만 같은 내용으로 `admin-view/src/profile_form.rs`에 있다(daemon 쪽을 바꾸면 함께 바꿀 것).
- **승인 코드 5번 제한:** daemon의 `code_blocked`가 `tooMany`로 거부한다. GUI는 세지 않고, 승인 키 화면에서 이 거부를 "5번 틀림, 휴대폰에서 다시 등록"으로 보인다.
- **`safe_name`:** 모든 `Cf`, U+034F를 더해 저장소의 `is_invisible_char`와 같은 범위를 `U+XXXX`로 보인다.

## SSH·DB 남은 항목 L2–L4·L9–L14 (2026-12-08, 구현 에이전트 보고, 독립 리뷰 전)

gap audit 2026-12-04 §L. 와이어는 PROTOCOL.md §10.3·§10.5·§10.6·§10.8·§10.12.

구현 에이전트가 정한 세부 (메인 지시 "세부는 스스로 정하고 보고"):

- **L2 keyboard-interactive:** 연결 승인 뒤 서버의 질문을 라운드마다 `secret.request`로 보낸다(필드 `kbd-<라운드>-<번호>`, 라운드 4번·질문 4개 상한, 질문 문구 256 B). 터널 경유지가 KI이고 DB 비밀번호를 먼저 묻는 경우도 같은 시도 상한(4번)에 센다. 질문이 없는 안내 라운드는 빈 답으로 넘긴다. 휴대폰은 `authenticating`에서도 첫 `secret.request`를 받는다(모든 필드가 `kbd-`일 때만). 답은 다른 비밀과 같다.
- **L3:** `keyFingerprint`를 `keyId` 바로 뒤에 LP로 넣는다(빈 값 = 키 없음). 기존 벡터는 모두 바뀌었다(ssh.exec 413 B). 독립 생성기(node crypto)로 다시 만들었다.
- **L4 (daemon만):** 별도의 "키 비활성화" 상태는 만들지 않았다. 키를 쓰는 프로필을 비활성화하면(기존 `profileDisable`, 세션 종료) 키는 지울 수 있다. 교체는 같은 `keyId`로 새 파일(`SshKeyReplace`): 프로필 digest는 그대로지만 승인은 L3의 지문으로 묶이므로 이전 승인은 쓸 수 없다. 저장 형식(`SshKeyRecord`)은 바꾸지 않았다. admin 프로토콜·GUI·CLI는 다른 작업이 같은 파일을 바꾸고 있어 손대지 않았다(다음 slice).
- **L10:** 거친 코드는 서버 오류 번호에서만 만든다(`mysql:`·`sqlstate:`·`ora:`). 새 코드 `db.timeout`. 일반 DB 조회가 서버에서 실패하면 이전에는 아무 답이 없었고, 이제 `error{db.error, detail}`이 간다(폰은 `failed`로 보인다).
- **L11:** 결과 감사는 최선 노력(시작 전 감사가 필수 조건이고, 결과 감사 실패는 결과를 바꾸지 않음).
- **L12:** 폰 쪽만. 타이머 + 복귀 때 단조·벽시계 확인. 끊을 수 없으면(오프라인) 재부착하지 않게 표시하고 Bridge의 2분 재부착 규칙에 맡긴다.
- **L13:** 디스크 저장에는 네이티브 저장소나 새 의존성이 필요해 메모리 즐겨찾기로 했다(앱 종료 시 사라짐, 사용자가 저장할 때만).
- **L14:** 미리보기 20행, SQL 들여쓰기. 주요 필드 사용자 설정은 안 함.
- **안 함:** L5(백업 도구), L6(crash dump·메모리 보호), L7·L8(민감 조회·내보내기·민감 컬럼).
