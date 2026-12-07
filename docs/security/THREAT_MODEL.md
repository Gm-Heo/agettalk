# AGETTALK Threat Model

버전 0.1 · 2026-12-01 · 상태: **초안**. 테스트 ID는 `SECURITY_REQUIREMENTS.md`와 매핑된다.

> **이 문서의 방어에는 아직 구현하지 않은 계획도 포함된다.** 실제 구현과 시험 상태는 `SECURITY_REQUIREMENTS.md`의 상태를 따른다. "(계획, 미구현)"이라고 표시한 방어는 2026-12-02에 소스를 검색해 없는 것을 확인했다. 표시가 없다고 구현되었다는 뜻은 아니다.

## 1. 자산

| ID | 자산 | 위치 |
|---|---|---|
| A1 | 사용자 계정 권한으로 임의 코드 실행 능력 (PTY/CLI) | Bridge Daemon |
| A2 | 서버 TLS 신원 개인키 | Windows: DPAPI CurrentUser로 보호한 파일. Linux: 비밀번호 키 파일(Argon2id)로 잠근 KEK로 감싼 파일. macOS: 로그인 키체인의 KEK(Mac에서 미실행) |
| A3 | Device CA 개인키 | 동상, A2와 분리 |
| A4 | 모바일 기기 개인키 (P-256) | iOS Secure Enclave/Keychain, Android Keystore |
| A5 | 기기 목록, 긴급 차단 상태, 감사 로그 (대화 기록·승인 이력은 아직 저장하지 않음) | Bridge SQLCipher DB + 레코드별 AEAD (ADR-0004), 모바일 캐시 |
| A6 | 사용자 파일 | 방별 허용 루트 |
| A7 | 업데이트 배포 서명 개인키 | 오프라인/HSM — 저장소·설치물에 없음 |
| A8 | 페어링 토큰 | 메모리, 120초 |

## 2. 진입점과 신뢰 경계

```
[Internet/LAN] --TB1--> Service listener (mTLS) --> Authz --> Session/PTY --TB3--> CLI process (untrusted output)
[Internet/LAN] --TB1--> Pairing listener (token, 임시) --> pairing store only
[Local user procs] --TB2--> Admin IPC (OS ACL), Linux 잠금 해제 소켓 (0600 + peer uid)
[Update host] --TB4--> Update verifier (Ed25519 manifest)
[CLI output / docs / web / email] --TB3--> Converter/Interaction engine (데이터로만 취급)
```

- TB1: 네트워크 ↔ Bridge. TB2: 로컬 프로세스 ↔ Daemon. TB3: CLI(및 CLI가 읽은 외부 콘텐츠) ↔ Bridge 제어 평면. TB4: 배포망 ↔ 설치물.

## 3. 공격자 · 시나리오 · 방어 · 테스트

| # | 공격자 / 시나리오 | 방어 | 잔여 위험 | 테스트 |
|---|---|---|---|---|
| T1 | 미인증 인터넷 공격자: 포트 스캔 | 기본 loopback 바인드, 외부 바인드는 명시 활성화(G4) | 활성화 후 포트 존재는 노출됨 | SEC-NET-01 |
| T2 | 인증서 없이 서비스 접근 | rustls `WebPkiClientVerifier` 필수 인증 — handshake 단계 거부 | — | SEC-AUTH-01 |
| T3 | TLS handshake/연결 폭주 | 전체 동시 연결 상한(handshake 포함, 서비스 64개·페어링 4개), handshake timeout 10초. IP당 연결 제한(계획, 미구현) | 분산 공격엔 대역폭 소진 가능 | SEC-DOS-01 |
| T4 | 페어링 토큰 추측 | 256bit CSPRNG, 120s, 1회, 5회 실패 시 종료, PC에서만 시작 | — | SEC-PAIR-01..04 |
| T5 | 비정상/거대 JSON | 프레임 크기·깊이·필드 길이 제한, deny_unknown_fields | 파서 자체 버그 | SEC-PROTO-01..03 |
| T6 | 대량 파일 전송 | 파일 전송 기능이 아직 없음. 기기별 quota, 동시 업로드 수, 디스크 여유 검사(계획, 미구현) | — | SEC-FILE-05 |
| T7 | LAN MITM 서버 사칭 / 인증서 교체 | SPKI pin (QR로 전달), 불일치 시 연결 중단 | QR 촬영 시점의 화면 교체는 물리 보안 | SEC-AUTH-03 |
| T8 | QR 교체, 코드 값 맞추기, 가짜 Bridge의 자동 승인 | nonce commitment(ADR-0006) + PC 코드를 폰에 직접 입력 + PC 직접 승인 + 코드 일치 전 저장 금지 | 공격자의 화면을 자기 PC로 오인; 폰에서 일치를 확인하지 않고 PC에서 승인 | SEC-PAIR-05, SEC-PAIR-10, SEC-PAIR-11 |
| T9 | DNS/DDNS 변경 | 주소와 신원(pin) 분리, 주소 변경은 pin 유지 | — | SEC-AUTH-03 |
| T10 | 재전송 | clientRequestId 중복 제거, 승인 1회 소비. challenge nonce 1회(계획, 미구현. 관련 명령은 거부함) | — | SEC-REPLAY-01..02 |
| T11 | 분실/해제 기기: 기존 연결 유지 | 폐기하면 새 접속을 거부하고 그 기기의 연결을 끊음. 클라이언트를 기다리지 않으며, 전송이 막혀 있어도 소켓을 닫음(보내지 않은 데이터가 없을 때만 close frame을 최대 500ms 시도하며, 도착은 보장하지 않음). 매 명령 폐기 재확인, 끊은 뒤에는 대기 중인 명령을 처리하지 않음 | **이미 OS 소켓에 넘어간 데이터(보내던 메시지의 앞부분 포함)는 회수할 수 없고, 끊은 뒤에도 도착할 수 있음.** 끊는 순간 다른 스레드에서 실행 중이던 단계 하나, 즉 **명령 하나의 처리 또는 메시지 하나의 전송 시도 중 하나만** 끝날 수 있음(처리를 마친 명령의 응답과 새 ping·pong은 보내지 않음). HTTP도 처리 중이던 요청은 끝날 수 있지만, 그 응답을 새로 보내지는 않음 | SEC-REVOKE-01..02, SEC-REVOKE-06 |
| T12 | 해제 기기: TLS session resumption | 서버 session cache·ticket 비활성 | — | SEC-REVOKE-03 |
| T13 | 장시간 연결 중 인증서 만료 | 주기 재검사 + 명령별 검사, 4401 종료 | ≤30s 지연 창 | SEC-AUTH-05 |
| T14 | 제한 기기의 타 방 접근/권한 확대 | 권한은 서버 부여, payload deviceId 불신. 서버 측 방 ACL(계획, 미구현. 방 기능이 아직 없음) | — | SEC-AUTHZ-01..03 |
| T15 | 악성 CLI: 가짜 승인 화면 | PTY 출력 기반은 `detected`만, 모호하면 카드 미생성 | 사용자가 detected 프롬프트를 신뢰 | SEC-APPR-04 |
| T16 | 악성 CLI: 가짜 JSON 시스템 이벤트 | CLI 출력은 `message.output` 데이터로만 전달 | — | SEC-APPR-05 |
| T17 | 터미널 제어 시퀀스 (OSC 52, 하이퍼링크, title) | vt100 상태 머신 후 평문 추출, 시퀀스 길이 상한 | — | SEC-CONV-01..02 |
| T18 | CLI가 비밀 출력 | 메시지와 원시 로그를 저장하지 않음(저장 기능이 아직 없음). 마스킹(계획, 미구현) | 마스킹 누락 가능 | SEC-DATA-02 |
| T19 | 경로 탈출 (../, symlink, junction, UNC, 대소문자) | 정제 + no-follow open + handle 경계 재검증 | 같은 사용자 권한 경쟁 공격 일부 | SEC-FILE-01..04 |
| T20 | 외부 문서/이메일의 "이미 승인됨" 문구 | 승인은 서버 상태 기계에서만 발생 | — | SEC-APPR-06 |
| T21 | 로컬 비권한 프로세스의 IPC 접근 | daemon에는 아직 IPC 서버가 없음. Pipe DACL(현재 SID), socket 0600 + peer UID(계획, daemon에 미연결) | **같은 사용자 악성 프로세스는 구분 불가.** 관리 IPC 서버(S4, 아직 daemon에 미연결)는 재전송을 알아보려고 페어링 승인 요청의 6자리 승인 코드를 메모리에 보관함(`bridge-admin`의 `StoredRequests`: 승인·시작·해제 요청 256개 상한, 긴급 차단·폐기는 별도 256개, 작업이 끝나고 60초(`REPLAY_WINDOW`)가 지난 뒤 다음 호출에서 지움, 작업이 끝나지 않은 승인은 저장 후 120초(`MAX_CODE_AGE`)가 지난 뒤 다음 호출에서 지움, 해시는 저장하지 않음). **코드는 표를 호출할 때만 지우므로**, S4에 `wipe_expired`를 주기적으로 부르는 timer가 없으면 코드가 60초(끝나지 않은 승인은 120초)보다 오래 남을 수 있음. 서버가 작업 종료(`ended`)를 알리지 않으면 그 승인의 코드는 120초 한도까지 남음. 그동안 daemon이 비정상 종료해 크래시 덤프(WER, 사용자가 설정한 LocalDumps 등)가 생기면 **코드가 덤프 파일에 남을 수 있음.** serde와 pipe 버퍼의 사본은 지운 뒤에도 남을 수 있음. 코드는 해당 페어링이 대기 중일 때만 쓸 수 있지만 덤프 파일은 그 뒤에도 남음. 시스템 설정을 바꾸지 않고 덤프에서 제외하는 방법(예: `WerRegisterExcludedMemoryBlock`)은 아직 구현하거나 시험하지 않았으므로 현재는 한계로 둠. 이 WER 제외 API를 쓰더라도 WER 덤프에만 적용되며, **다른 덤프 도구(디버거, procdump, 작업 관리자의 덤프 파일 만들기 등), 페이지 파일, 최대 절전 파일에 남는 것은 막지 못함** | SEC-IPC-01 |
| T22 | 키 파일 읽기·교체 | 용도별 DPAPI blob, 용도·store id·SPKI 대조, 평문 강등 금지 | **같은 사용자 악성 코드는 DPAPI를 호출해 키를 얻고 store를 위조할 수 있음** | SEC-KEY-01 |
| T23 | 실행 프로필 교체 / 승인 후 바이너리 교체 | 원격 실행은 아직 켜지 않음. 프로필 digest(경로+파일 해시+args+env refs), 실행 직전 재해시(계획, 미구현) | 해시~exec 사이 극소 창 | SEC-PROF-01..02 |
| T24 | 변조 설치물/manifest | Ed25519 서명 manifest, 내장 공개키, artifact sha256+크기 | 서명키 유출 시 | SEC-UPD-01 |
| T25 | 과거 서명 릴리스 재생 (downgrade) | 단조 counter + 최소 버전 + 만료 | — | SEC-UPD-02..03 |
| T26 | 같은 셸이 남은 상태에서 메시지가 셸 명령으로 실행 | CLI 종료 감지 시 입력 잠금, 셸 프로필은 고위험 별도 | 감지 실패 가능 → 프로세스 직접 실행(셸 미경유) 기본 | SEC-PROC-02 |
| T27 | 프로세스/출력 폭주 | 방과 프로세스 기능이 아직 없음. 방 수·프로세스 수·출력 버퍼 상한(계획, 미구현) | — | SEC-DOS-02..03 |
| T28 | 긴급 차단 우회(재시작 포함) | 로컬에서만 해제, 원격 명령 없음, 차단 상태를 저장하고 listener 시작 전에 복원. 해제는 소유자가 본 차단 하나(epoch)에만 적용되며(화면용 번호와 다른 타입이라 번호로는 해제할 수 없음), epoch는 프로세스마다 52비트 무작위 값에서 시작하므로 재시작 전의 해제 요청은 거부됨(우연히 일치할 확률 약 2^-52) | 차단 저장이 실패하거나, 영구 오류 뒤나 저장소가 닫힌 뒤에 차단하거나, 강제 종료·패닉·작업 관리자로 끝나면, 이미 저장된 차단이 없는 한 재시작 시 풀릴 수 있음(가능하면 오류로 보고하고 종료 코드를 구분). 콘솔 닫기, 로그오프, 시스템 종료는 아직 처리하지 않음(S4 전). 이는 작업 관리자 종료와 같아 저장되지 않은 차단이 풀릴 수 있으며, 콘솔은 종료할 수 없다고 알릴 때마다 이를 경고하고 해결 방법으로 안내하지 않음. 시작이 멈춘 동안 Ctrl-C는 아무것도 하지 않음. 영구 오류나 빠진 감사 기록이 있으면 정상 종료(0)로 보고하지 않고 코드 7로 알림. 차단 직전에 OS 소켓에 넘어간 데이터는 T11과 같이 도착할 수 있음. 인증 전인 TLS handshake는 자리를 최대 10초(`handshake_timeout`) 차지할 수 있지만 접근 권한은 얻지 못함 | SEC-EMERG-01..07, SEC-REVOKE-06 |
| T29 | 저장 데이터 변조·롤백으로 폐기 기기 복구 | SQLCipher 페이지 HMAC, 레코드 AEAD, 전체 행 root 해시, 별도 anchor, **디렉터리 밖(HKCU)의 DPAPI 기록**. 맞지 않으면 listener를 열기 전에 시작 거부. 성공은 DB, anchor, 기록(flush 포함)이 모두 최신일 때만 보고하며, 롤백 보호가 늦으면 정상 종료와 다른 결과(코드 6)로 알림 | **HKCU까지 같은 시점으로 되돌아가면(디스크 이미지, VM 스냅샷, 프로필 전체) 탐지 불가.** System Restore와 실제 정전은 시험하지 않음. 최신 사본이 없으면 거부된 저장소를 계속 쓸 수 없음(D1): `agettalk-bridge recover`는 진단하고 최신 사본, FORGET(새 신원), 최신 Bridge 설치만 안내하며 검토가 필요한 저장소를 받아들이는 경로(REVOKE ALL 포함)는 없음. 같은 사용자 악성 코드는 범위 밖. 폐기 저장이 실패하면 재시작 후 복귀 가능(오류로 보고) | SEC-REVOKE-04..05, SEC-DATA-05, SEC-DATA-09, SEC-DATA-11 |
| T30 | 저장소 손실·손상을 이용한 새 신원 생성 | 빈 디렉터리이고 **HKCU 기록도 없을 때만** 첫 실행으로 인정, `initialized` 표시, 원자적 생성, 단일 실행 잠금. DPAPI·레지스트리 오류는 기록 없음으로 보지 않음 | 디렉터리와 기록을 모두 지우거나 새 경로를 쓰면 새 신원이 생김(기존 기기는 신뢰되지 않음). `recover`의 FORGET은 저장소를 옮긴 빈 폴더에서만, 대화형 콘솔의 정확한 문구로만 기록 두 값을 지움. 옮긴 예전 폴더를 되돌리면 기록이 없거나 다른 store라서 거부됨. FORGET 중의 강제 종료는 두 값, 최신 값, 또는 없음만 남김(정전은 시험 안 함) | SEC-DATA-05..06, SEC-DATA-09, SEC-DATA-11 |
| T31 | 같은 PC의 다른 로컬 사용자가 데이터 디렉터리를 교체·변조하거나 파일을 잠가 저장을 방해 | 로컬 고정 NTFS만 허용. 모든 상위 폴더와 모든 항목의 소유자, DACL, reparse point, 하드 링크를 열기 전에 검사. 다른 계정에는 읽기도 허용하지 않음. 새 폴더는 보호된 DACL로 생성. HKCU 기록 키의 권한도 확인 | 실제 두 번째 계정의 공격과 ACL을 고치기 전에 열린 핸들은 시험하지 않음. 관리자, SYSTEM, 같은 사용자는 범위 밖. 프로그램 파일의 위치는 따로 보호해야 함 | SEC-DATA-10 |
| T32 | DB(MySQL/MariaDB) 비밀번호가 연결 중 Bridge 메모리에 남거나 Debug·로그로 새어 나감, 터널용 local 포트를 다른 로컬 프로세스가 가로챔 | 휴대폰에서 연결마다 받고 저장하지 않음. 호출자 버퍼는 첫 네트워크 전송 전에 지움. 패치한 mysql_async(`third_party/mysql_async`)는 비밀번호를 `Zeroizing`으로 보관하고 인증이 끝나면 지움(연결의 `Opts`에는 없음), 인증 패킷 버퍼도 지움, Debug에서 가림. 재연결·`change_user`는 새 비밀번호 없이는 거부. SSH 터널은 채널 stream 위에서 바로 TLS를 열어 local listener가 없음. 지원하지 않는 인증 plugin은 보내기 전에 거부. 크기: packet 상한 16 MiB(`max_allowed_packet`, 넘으면 세션 종료), 결과 열 수 65535·열 정의 16 MiB 상한(패치 P7, 이전에는 서버가 정한 열 수만큼 미리 할당), 셀마다 2 MiB 예산 확인, `DECIMAL`·정수 문자열 128자 상한 | 인증 중 rustls 내부 버퍼, mysql_common scramble 함수의 스택 임시값, 할당기 복사본, swap·덤프. `cargo audit`는 path crate인 mysql_async를 검사하지 않음(수동 확인). 실제 MySQL·MariaDB 서버로는 아직 시험하지 않음 | `bridge-remote` db 시험(가짜 서버) |
| T33 | DB(PostgreSQL) 비밀번호가 Bridge 메모리·로그에 남음, 평문·약한 인증으로 비밀번호가 나감, TLS 없는 서버나 가짜 서버에 연결 | 휴대폰에서 연결마다 받고 저장하지 않음. 호출자 버퍼는 첫 네트워크 전송 전에 지움. 패치한 tokio-postgres·postgres-protocol(`third_party/tokio-postgres`, `third_party/postgres-protocol`): `Config`의 비밀번호는 `Zeroizing`, `connect_raw_once`가 연결 전에 꺼내 인증에만 쓰고 끝나면 지움(이후 `Config`에도 `Client`에도 없음), SCRAM 중간값(정규화한 비밀번호, salted password, 키, proof) 지움. **SCRAM-SHA-256만** 허용하고 `trust`·`password`(평문)·`md5`·Kerberos·GSS·SSPI·그 밖의 방식은 그 요청에 답하기 전에 거부(비밀번호에서 나온 값은 아무것도 나가지 않음). `sslmode=require` + 자체 rustls(TLS 1.3, 프로필 anchor만 root, 서버 이름 검증, ALPN `postgresql`, resumption 없음): 서버가 TLS를 거부하면 startup 패킷 전에 중단. driver는 `runtime` 없이 빌드해 스스로 주소를 풀거나 접속하지 못함(검사한 주소의 소켓이나 SSH 채널만 받음). pool·재연결 없음. 취소 요청도 새 연결에서 같은 TLS 검증을 거침(터널이면 새 채널). SQL·파라미터·notice 로그 제거(단순 질의·batch 텍스트 포함), 오류는 SQLSTATE만. SCRAM channel binding(`tls-server-end-point`, 검증한 서버 인증서의 해시): 서버가 `SCRAM-SHA-256-PLUS`를 제공하면 반드시 사용, 기본값은 제공하지 않는 서버를 SCRAM 시작 전에 거부(`db.channel_binding_required`, 프로필별 완화 `PgChannelBinding::IfOffered`). 반복 횟수 4096..=100000과 서버 nonce를 PBKDF2 전에 확인. TLS 1.3이 없는 서버는 `db.tls_version`. 서버 메시지 길이 상한 16 MiB(오류·notice·알림·인증 64 KiB, `ParameterStatus` 8 KiB, startup 128개), 넘으면 header만 보고 세션 종료. 결과는 셀마다 2 MiB 예산을 확인하고 넘는 행의 나머지 열은 해석하지 않음, `numeric` 1024자 상한 | 비ASCII 비밀번호의 `stringprep` 임시값, 스택 임시값, SASL 메시지가 지나간 write 버퍼(1회용 proof), rustls 내부 버퍼, 할당기 복사본, swap·덤프(지우기 자체는 시험하지 않음). startup 메시지(user·database·`options`·`application_name`)는 서버가 인증 방식을 말하기 전에 검증된 TLS로 나감(비밀번호 없음). 완화한 프로필이나 PSS·EdDSA 인증서 서버는 channel binding 없이 인증서 검증에만 의존. PgBouncer·RDS Proxy 등 TLS를 끝내는 중계는 기본값으로 거부됨. 16 MiB 넘는 한 행·64 KiB 넘는 오류 문구는 세션을 끝냄. `cargo audit`는 path crate를 검사하지 않음(수동 확인). 실제 PostgreSQL 서버로는 아직 시험하지 않음 | `bridge-remote` db::pg 시험(가짜 서버) |
| T33a | PostgreSQL 읽기 전용 프로필에서 쓰기: `DO`·프로시저 안의 `COMMIT`으로 읽기 전용 트랜잭션을 끝내고 새 트랜잭션에서 쓰기, `SET`·`set_config`로 읽기 전용·`search_path`·역할 변경, `search_path`에 만든 `current_setting`으로 확인 질의 속이기 | 문장마다 `BEGIN READ ONLY` … `COMMIT`(실패·취소·시간 초과면 `ROLLBACK`, 끝내기가 실패하면 세션 종료): 명시적 블록 안에서는 프로시저·`DO`의 `COMMIT`이 실패함. 첫 키워드 `DO`·`CALL`·`SET`·`RESET`과 `set_config`라는 단어는 보내기 전에 거부. 매 문장 뒤 `VERIFY_SQL`(schema 지정 `pg_catalog.current_setting`·`OPERATOR(pg_catalog.=)`, 키워드 `current_user`·`session_user`)으로 읽기 전용·`statement_timeout`·`search_path`·두 역할을 확인하고, 연결 직후 값과 다르면 세션 종료 | 문자열 필터는 Unicode escape 등으로 피할 수 있음(확인 질의가 두 번째 방어). 권한 있는 역할로는 `dblink`·`COPY ... PROGRAM`·외부 함수 등으로 다른 세션에서 쓸 수 있음: **읽기 전용 프로필의 DB 역할은 SELECT(와 schema USAGE)만 가져야 함**(소유권·`CREATE`·`pg_write_server_files`·`pg_execute_server_program`·더 넓은 역할로의 `SET ROLE` 없이). 실제 서버로는 아직 시험하지 않음 | `bridge-remote` db::pg 시험(가짜 서버) |
| T34 | (Linux) 잠금 해제 소켓으로 비밀번호를 가로채거나 대기 중인 Bridge를 사칭, 키 파일 오프라인 추측, 코어 덤프로 키·비밀번호 유출, 다른 계정이 넣은 첨부 파일 | 키를 풀기 전에는 잠금 해제 소켓 하나만 연다(`$XDG_RUNTIME_DIR/agettalk/`, 폴더 0700·소켓 0600, 양쪽이 상대의 uid를 확인한 뒤에만 비밀번호를 보내고 받음, 묻기 전에 같은 기준으로 검사해 실패 이유와 코드 5). 같은 데이터 폴더의 대기는 `flock` 잠금으로 하나뿐이라 두 번째 시작이 첫 번째의 소켓을 지우고 바꿔치지 못함. 키 파일은 Argon2id(64 MiB, t=3), 12자 이상, 헤더 비용 상한 검사, 시도마다 다시 읽음, 틀린 횟수에 따라 답을 늦춤(최대 30초). 비밀번호를 받는 모든 프로세스는 먼저 `RLIMIT_CORE` 0과 `PR_SET_DUMPABLE` 0(실패하면 묻지 않음), systemd 유닛도 `LimitCORE=0`. 첨부 파일은 이 계정이나 root 소유 파일만 읽음 | **같은 uid의 프로세스는 구분할 수 없음**(소켓에 먼저 붙거나 가짜 대기 Bridge를 띄울 수 있으며, 잠금 해제된 Bridge의 메모리도 범위 밖). root, 파이프형 코어 처리기(`fs.suid_dumpable=2`의 systemd-coredump·apport), swap은 막지 못함. 키 파일 사본(백업)은 예전 비밀번호로 계속 풀림. 홈 폴더 전체 복원은 롤백으로 탐지하지 못함(T29와 같음). 실제 기기·systemd·재부팅에서는 아직 소유자 확인 전(Docker 컨테이너 e2e만) | `scripts/linux-check.sh e2e`, `cross-account`, `bridge-admin` unlock 시험, `bridge-os` dumps·tty_restore 시험 |
| T43 | (AI 방, 설계 T43) 승인 뒤 실행 파일·링크·진입 스크립트 바꿔치기. T23의 AI 방 구체화 | digest, 열린 핸들 해시, 공유 금지, 실행 후 이미지 대조, 실패 시 입력 전 kill | 핸들과 실행 사이 아주 짧은 창(Unix), Windows cwd 실행 후 확인 불가 | SEC-PROF-02..04 |
| T44 | (AI 방) PATHEXT 대체로 `.cmd` 실행(portable-pty `search_path`, 설계 N2) | `.exe`만 허용, 핸들로 삭제 금지, 실행 후 대조 | — | SEC-PROF-04..05 |
| T45 | (AI 방) cwd가 디렉터리가 아니면 조용히 HOME으로 대체(설계 N1) | 사전 확인과 핸들 유지, Unix는 실행 후 `/proc/<pid>/cwd` 등으로 확인 | Windows는 핸들에만 의존 | SEC-PROF-10 |
| T46 | (AI 방) Bridge 환경 변수 유출(설계 N3) | `env_clear` + 기본 목록 + 프로필 선언분만. `AGETTALK_*`는 넘기지 않음 | 선언한 `env.pass` 값은 CLI와 하위 프로세스가 봄 | SEC-PROF-09 |
| T47 | (AI 방) 휴대폰이 경로·인자·환경 지정 | `room.create`에 해당 필드 없음, 알 수 없는 필드 거부, 프로필은 PC 전용 등록 | — | SEC-PROF-08 |
| T48 | (AI 방) 사용자 메시지로 붙여넣기 종료열·제어열 주입 | 제어문자 제거(`\n`·`\t`만), 키는 서버 고정 표만 | CLI가 텍스트를 명령으로 해석하는 것 | SEC-PROC-03 |
| T49 | (AI 방) 다른 기기가 동시에 입력해 승인 화면을 엉뚱하게 진행 | lease, 입력 큐 직렬화, 화면 digest stale | 같은 소유자의 takeover | SEC-AUTHZ-04, SEC-APPR-09 |
| T50 | (AI 방) 출력 속 가짜 승인·"이미 승인됨" (T15·T16·T20의 AI 방 구체화) | 출력은 데이터, 감지는 Detected만, 화면 영역 digest | 사용자가 Detected 카드를 믿고 허용 | SEC-APPR-09..12 |
| T15b | (AI 방, S9) CLI가 묻지 않고 하는 일(승인 없이 파일 쓰기·명령 실행, 묻는 척만 하고 이미 실행). (S9 리뷰) **raw mode CLI의 남는 Enter**: 키 하나로 답을 받는 CLI에 `y\r`을 한 번에 쓰면 `y`로 답한 뒤 곧바로 뜬 다음 `[Y/n]`에 남은 `\r`이 들어가 서명 없이 다음 질문을 승인할 수 있다. **shell 방**: 명령 출력의 `(y/n)`·목록이 후보가 되어 서명 없는 `no`가 셸에 `n`+Enter를 쓸 수 있다. **지난 출력의 가짜 메뉴**가 후보가 되는 것 | **막지 않는다(CLI 자체 행동).** Bridge는 CLI가 묻는 경우의 답만 중계한다. 답은 서버가 검사(권한 `room.write`+`room.approve`·ACL·lease·세션·만료·선택지·digest·화면·CAS)한 뒤 서버 바이트로만 쓰고, 허용은 `ai.approve` 서명(`signAllow`). 자동 승인 없음. PC 프로필 화면에 "Bridge는 CLI가 승인 없이 하는 일을 막을 수 없음"을 "격리 아님"과 함께 표시. **남는 Enter 완화:** `yes_no`는 글자만 먼저 쓰고, 250 ms 이상(마지막 출력 뒤 100 ms, 최대 1초) 지난 화면에서 질문 영역이 그대로이고 커서 자리에 그 글자 에코가 보이며 커서가 바로 뒤에 있을 때만(줄 입력형) Enter를 쓴다. 질문이 사라지거나 새 질문이 뜨거나 커서가 다른 행이면 Enter를 쓰지 않는다. 그 사이 다른 입력 없음, Enter 직전 긴급 차단·입력 잠금·폐기·lease 재확인. 메뉴는 번호만(Enter 없음). **shell 방:** 후보 감지를 끔(서버의 요청 생성도 거부). **메뉴:** 화면 끝(키 안내 3행까지)이고 커서가 선택 행~마지막 행 바로 아래일 때만 | CLI 자체의 행동 전부(격리 아님, 사용자 계정 권한). 남는 Enter의 잔여: 글자를 에코만 하고(줄바꿈·새 질문 없이) 같은 행에 머문 채 키 하나로 이미 받은 raw CLI는 줄 입력형과 구별할 수 없어 Enter가 쓰이며, 그 Enter가 나중 질문에 읽힐 수 있다. 출력이 1초 넘게 늦거나 에코하지 않는 줄 입력형 CLI는 Enter가 쓰이지 않는다(사용자가 `message.key enter`로 마저 누름, 안전 쪽 실패) | SEC-APPR-09..12, SEC-ISO-LABEL |
| T50b | (AI 방, S9) 서명된 허용의 선택지 바꿔치기 | 서명 입력은 요청 전체(target·cwd·profileDigest·rawExcerpt·requestId·세션), 선택지는 서버의 challengeId→선택지로 묶음. 같은 기기가 두 선택지의 challenge를 받아도 첫 서명은 자기 선택지만 소비하고 둘째는 `already_consumed`(시험). 이미 쓴 challenge는 `approval.not_found`. (S9 리뷰) 무효 서명(`signature_invalid`)만 **기기별·요청별**로 세어 5회면 그 기기만 그 요청에서 막음(`rate.limited`), 요청은 다른 기기에 열려 있음(한 기기가 남의 요청을 닫지 못함). 만료·키 미등록·권한은 세지 않음. 서명 경로도 `room.write`+`room.approve`. 2단계 쓰기의 Enter는 서명된 답의 일부일 뿐 새 승인이 아님(같은 항목, 한 번 소비) | **서명이 선택지에 묶이지 않음(유지):** 장악된 서버가 같은 요청의 다른 허용 선택지로 바꾸는 것(서명 형식을 바꾸지 않기로 한 결정) | SEC-APPR-12 |
| T51 | (AI 방) 출력 홍수·escape 폭탄 (T27의 AI 방 구체화) | bounded 채널, vt100 상태 기계, 메시지 32 KiB, snapshot ≤ 4 Hz | CPU 사용 | SEC-PROC-10, SEC-CONV-03 |
| T52 | (AI 방) 프로세스 생성 폭주 | Bridge 8 / 기기 4, 기기당 분당 시작 4 | — | SEC-PROC-05 |
| T53 | (AI 방) `history.db` 되돌림·삭제 | `historyEpoch`·checkpoint, 권한 판단에 기록을 쓰지 않음 | 되돌린 기간의 기록 손실 | SEC-SYNC-01..03 |
| T54 | (AI 방) 긴급 차단 뒤 CLI가 계속 행동 | PC·모바일에 표시, CLI 종료는 PC의 별도 선택 | CLI 자체 행동(차단은 Bridge 입력만 막음) | SEC-PROC-06 |
| T55 | (AI 방) 이름을 바꾼 셸로 셸 분류 회피 (T26 연관) | 셸 등록은 PC 전용, 고위험 확인 단어 | PC 소유자 행위로 수용 | SEC-PROF-07 |
| T56 | (AI 방, 2026-12-07) `exec.profile.list`로 PC 정보가 휴대폰에 노출: 실행 파일·작업 폴더 경로(사용자 이름·홈 폴더), 인자·환경, 또는 digest로 경로를 짐작 | 기기 `room.create`만 받음(없으면 `perm.denied`), 비활성 프로필 제외, **작업 폴더는 번호와 소유자가 직접 적은 표시 이름만**(경로·경로에서 나온 폴더 이름·마지막 경로 조각을 보내지 않음; 표시 이름 `label`은 PC에서만 입력, UTF-8 64바이트, §9 이름 규칙(제어·bidi·보이지 않는 문자·줄바꿈 금지), `/` `\` `:` 거부, 보낼 때 다시 확인해 어긋나면 뺌, digest 밖이라 바꿔도 재승인 없음, 감사에는 개수만 기록하고 이름 문자열은 남기지 않음, PC 화면·CLI가 "휴대폰에 그대로 보이니 비밀·경로를 적지 말라"고 경고; 한 프로필 안의 같은 이름 거부; 저장 명령은 목록에서 읽은 프로필 digest(`expectedDigest`)를 함께 보내고 Daemon이 `changes` 잠금 아래에서 비교해 다르면 `itemNotFound`로 거절하므로 폴더 순서가 바뀐 뒤 낡은 순서로 이름이 붙지 않음), 경로·인자·`resumeArgs`·환경·해시·크기·fileId 없음, 이름은 §9 규칙 재확인, `profileDigest`는 `approved`이고 `room.approve`가 있는 기기에만(그 기기는 `ai.approve` challenge로 같은 값을 이미 받음), 항목 128개·128 KiB 상한, 프레임 속도 제한 | **노출됨(수용):** PC 소유자가 정한 프로필 이름, 셸 여부, 승인 설정 요약(`signAllow`·감지기·준비 신호), 이어서 시작 가능 여부, 작업 폴더 개수, 소유자가 적은 작업 폴더 표시 이름. 소유자가 프로필 이름이나 폴더 표시 이름에 경로(구분자 없이)·고객명·비밀을 적으면 그대로 보인다(입력 규칙은 경로 구분자만 막고 내용은 판단하지 않음). 표시 이름 변경은 재승인·실행 중 방 종료를 일으키지 않으므로, PC 관리 세션을 가진 공격자는 표시 이름만 바꿔 휴대폰 사용자가 다른 폴더를 고르도록 오도할 수 있다(관리 세션은 이미 프로필 자체를 바꿀 수 있어 새 권한은 아님; 긴급 차단 중에는 거부되고 감사에 남는다). digest는 모든 내용 필드(파일 해시 포함)를 덮으므로 경로만 맞춰 보는 대조는 사실상 불가. 전각 `／` `＼` `：`·`..`·콜론 없는 드라이브 문자처럼 경로처럼 보이기만 하는 이름은 받는다(규칙을 넓히지 않기로 결정). **되돌리기(다운그레이드) 제약(수용):** 스키마 버전은 올리지 않았다. `cwdLabels`가 저장된 실행 프로필 레코드는 이 변경 전 바이너리가 모르는 필드라 읽지 못해 저장소 전체를 손상으로 보고 열지 못한다 → 라벨을 한 번이라도 저장한 뒤에는 옛 빌드로 되돌릴 수 없다. 되돌려야 하면 먼저 새 빌드에서 라벨을 모두 지울 것(`exec-profile labels <id>`를 `--label` 없이, 프로필마다; 비활성 프로필의 레코드에 남은 라벨은 이 방법으로 지울 수 없다) | 시험: `bridge-rooms` `wire::tests::exec_profile_list_*`·`exec_profile::tests::cwd_labels_*`, `bridge-daemon` `rooms::live::ai_tests::profiles`·`rooms::exec::tests::folder_labels_need_no_approval_and_keep_the_digest`·`folder_labels_need_the_digest_that_was_read`·`folder_labels_that_only_look_like_paths_are_allowed`, `rooms::live::ai_tests::profiles::folder_labels_and_an_update_of_the_folders_never_mix_them_up`(Windows), `bridge-storage` `duplicate_cwd_labels_are_not_written_but_still_load`, `bridge-admin` `exec_cwd_labels_are_checked_on_the_wire`, 모바일 `test/protocol/ai_exec_profiles_test.dart` |

> **낮은 위험(S7 리뷰, 2026-12-07):** AI 방 이벤트의 seq는 Bridge 전체에서 하나다. 그래서 한 방만 `view`할 수 있는 기기도 자기가 받은 seq 사이의 차이로 **다른 방들의 활동량(영속 이벤트 수)과 시점**을 짐작할 수 있다. 내용·방 ID는 드러나지 않는다. 기기는 모두 소유자 자신의 것(혼자 사용)이라 수용하며, 방별 seq는 replay 설계를 바꾸므로 하지 않는다.

> AI CLI 방(T43~T55)은 [design/ai-cli-rooms.md](../design/ai-cli-rooms.md) §10.1의 번호를 그대로 쓴다. 기존 최대 번호는 T34(T33a 포함)이고 T35~T42는 SSH·DB 방 설계(`design/ssh-db-rooms-and-mobile.md`)가 쓰므로 겹치지 않으며 매핑은 1:1(T43→T43 … T55→T55)이다. 구현 전 설계 단계의 항목이다(2026-12-07).

## 4. 명시적 비범위 / 한계

- PC 관리자/root 탈취, 또는 같은 OS 사용자로 이미 실행 중인 악성 코드에 대한 완전 방어를 주장하지 않는다.
- Rust·TLS·mTLS는 CLI 자체의 임의 동작을 제한하는 sandbox가 아니다. Full Access 프로필의 CLI는 사용자 권한으로 무엇이든 할 수 있다.
- Bridge는 CLI가 승인 없이 수행하는 동작을 출력 감지로 차단할 수 없다.
- 실제 OS 격리(AppContainer/sandbox-exec/컨테이너)가 탈출 테스트를 통과하기 전까지 "Restricted"/"Workspace" 라벨은 사용하지 않는다 — 현재 유일한 프로필 등급은 **Full Access (사용자 권한)** 와 **작업 폴더 지정** 이다.
- 자동 마스킹은 불완전하며, SSD 상의 완전 삭제는 보장하지 않는다.
- SQLCipher의 libtomcrypt provider는 프로세스마다 한 번 `rng_get_bytes`로 Fortuna를 seed하고, DB salt·페이지 IV·내부 mask를 여기서 얻는다. `rng_get_bytes`는 `/dev/urandom`, 그다음 `/dev/random`(Windows는 `CryptGenRandom`)을 쓰지만, **이를 열거나 읽지 못하면(chroot·sandbox에 `/dev`가 없음, descriptor 한도 초과 등) 알리지 않고 `clock()` 시간 흔들림으로 만든 약하고 일부 예측 가능한 값으로 대신한다.** 시스템 난수원이 정상이면 이 경로는 쓰이지 않는다. C 소스를 바꾸지 않으므로 끌 수 없다(`third_party/libsqlite3-sys/AGETTALK_PATCH.md`). 저장소 키 자체는 Rust의 OS 난수로 만든다.
