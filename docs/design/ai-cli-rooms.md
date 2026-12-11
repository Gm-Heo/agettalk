# AI CLI 채팅방 설계

2026-12-07 · 설계안(구현 전) · architect 검토. 설계 시점에는 코드를 읽기만 했고 빌드·시험은 하지 않았다. 기준: `AGETTALK_CLAUDE_CODE_REQUEST.md`(이하 CC) E(72-79), F(81-92), G(94-105), §11(601-655), §12(659-712), §13(716-771), §14(775-853). 현황표 `docs/design/gap-audit-2026-12-04.md` E·F·G·H. **SSH·DB 방 설계(`ssh-db-rooms-and-mobile.md`)의 구조(PC 전용 프로필, profile digest, 방 ACL, approve-v1 challenge, 감사 선기록, `unknown` 결과, 자동 재실행 금지)를 그대로 재사용한다.**

소유자 결정(2026-12-07): "설계 끝나면 바로 구현 진행해". 아래 AI-D1~D15는 **모두 권장안으로 진행**한다. 소유자가 바꾸고 싶으면 알려 주면 된다. 권장안으로 정한 것은 완료 보고에 적는다.

**AI 단체방(`ai_group`)과 에이전트 lane(2026-12-08):** 한 방에서 여러 AI CLI와 대화하는 확장은 [ai-talk-group.md](ai-talk-group.md)에서 설계한다. lane은 이 문서의 AI 방(actor·큐·lease·승인·assembler·감지기)을 그대로 재사용하며 DB·SSH 방은 건드리지 않는다. 프로토콜은 `PROTOCOL.md` §12, 위협은 T66~T73, 시험은 SEC-TALK-01~14.

**현황(2026-12-09):** AI Talk 단체방은 구현되어 있다(자동 시험은 가짜 환경만, 실제 CLI·휴대폰 검증은 하지 않음). 예약 handle(`all`·`owner`·`schedule`·`system`·`bridge`)은 에이전트 이름으로 쓸 수 없다. root 폴더는 PC 관리 명령으로만 정하고, CLI 설정 폴더(`ai_cli_config`)는 root로 거부한다. MCP 서버·위임·스케줄러·상시 승인·CLI 설정 자동 쓰기는 구현되어 있고, 2026-12-10 소유자 결정(실제 CLI로 시험하기 위해)으로 `bridge-rooms/src/features.rs`의 빌드 게이트 11개를 모두 켰다([ai-talk-orchestration.md](ai-talk-orchestration.md)). 각 기능은 여전히 소유자 스위치(기본 꺼짐, PC 앱에서 "기능 켜기"를 입력해 켬)와 의존 기능이 모두 켜져야 동작하고, 휴대폰은 `delegation.approve`·`schedule.approve`·`agent.confirm`에 서명한다. SEC-OPEN-01~05(`docs/security/SECURITY_REQUIREMENTS.md`)는 여전히 결정이 필요하다.


## 0. 결정 요약

| # | 결정 | 채택(권장) |
|---|---|---|
| AI-D1 | 실행 프로필 등록 위치 | PC 전용(관리 GUI·CLI). 휴대폰은 `profileId`만 고름 |
| AI-D2 | 바이너리 교체(자동 업데이트) 시 | 항상 PC 재승인. 코드 서명자 고정 자동 재승인은 이번 범위 밖(후속 선택) |
| AI-D3 | 인터프리터형 CLI(`node x.js`, npm `.cmd` shim) | `.cmd/.bat/.ps1`·확장자 없는 경로 거부. 인터프리터 프로필은 진입 파일 해시 포함 + "부분 확인" 표시 |
| AI-D4 | CLI 승인 응답 서명 | 허용 선택지만 approve-v1 서명(`ai.approve`), 거절은 optionId만 |
| AI-D5 | 대화 기록 저장소 | 별도 `history.db`(SQLCipher, 키는 store 키에서 파생) |
| AI-D6 | 사용자 입력 저장 | 기본 저장, 방별 "기록 안 함", 비밀 입력은 내용 미저장 |
| AI-D7 | 보존 한도 | 방당 20,000 이벤트/32 MiB, 전체 512 MiB, 기간은 H4 뒤 |
| AI-D8 | 제어 lease | 보내기 시 자동 획득, 다른 기기 보유 중이면 "제어 가져오기" 확인 |
| AI-D9 | Detected 감지기 | v1은 키 버튼 + 고정 패턴 3종만 |
| AI-D10 | 권한 등급 표시 | "작업 폴더 지정(격리 아님, 사용자 계정 권한)" 하나로 통합(ADR-0003 문구 갱신) |
| AI-D11 | PTY 크기 | lease 보유 기기가 정함, 기본 100×40, 범위 40..200 × 10..60 |
| AI-D12 | Claude 어댑터(stream-json, permission-prompt-tool) | Universal 뒤 별도 PoC 슬라이스(이번 범위 밖) |
| AI-D13 | 작업 폴더 | 프로필의 PC 등록 폴더 목록(≤16) 중 휴대폰이 선택. 2026-12-10: 목록은 선택(0개 가능), 단체방은 쓰지 않음(§3 `cwdChoices`) |
| AI-D14 | 모바일 기록 캐시 | 메모리만(앱 잠금·종료 시 비움), 재시작 시 replay |
| AI-D15 | Markdown 렌더러 | 자체 subset(새 pub 패키지 없음) |

## 1. 현황 검증 (2026-12-07 소스)

| 주장 | 결과 | 근거 |
|---|---|---|
| AI 프로필은 NotImplemented | 맞음 | `crates/bridge-rooms/src/profile.rs:287` |
| `message.send`·Lease는 not_implemented | 맞음 | `crates/bridge-daemon/src/service.rs:594-604`(`MessageSend`, `LeaseAcquire/Release`, `InteractionInput`, `Control*`) |
| `approval.response`는 소비만 하고 전달 안 함 | 맞음 | `service.rs:574-593` `delivered:false`. 엔진 `crates/bridge-security/src/approval.rs`(상태 `Delivered`·`DeliveryUnknown`·`Stale` 정의됨, 메모리 전용) |
| 라우터 AI 거부 | 맞음 | `crates/bridge-rooms/src/route.rs:166-168`, `:189` |
| bridge-pty를 데몬이 안 부름 | 맞음 | 데몬 의존성 없음 |
| bridge-pty 기능 | 맞음 | `session.rs`: 절대경로 강제, argv 분리, 전용 읽기 스레드 + bounded channel, 종료 시 입력 잠금, ConPTY 시작 DSR 1회만 응답, Unix `session/unix.rs`. `converter.rs`: vt100 0.18.1, OSC52/OSC8/제목 차단, 한글 분할, CR·erase, alternate screen 추적, bidi 제거 |
| 관리 ProfileKind는 Ssh·Db | 맞음 | `crates/bridge-admin/src/proto.rs:2651` |
| 모바일 AI 화면 없음 | 맞음 + **정정** | `RoomKind` enum 자체에 `ai` 값이 없다(`apps/mobile/lib/protocol/rooms.dart:108-110`) |
| sequence 증가 0건 | 맞음 | `crates/bridge-daemon/src/state.rs:81-82,106` |
| 메시지 테이블 없음 | 맞음 | `crates/bridge-storage/src/db.rs` SCHEMA = V1..V4 |
| 데몬 관리자·root 실행 거부 | 이미 있음 | Windows `process_token.rs`, Unix `bridge-os/src/ids.rs`. 자식은 이 권한을 물려받는다 |
| gap-audit A(macOS·Linux 시작 안 함) | **낡음** | unix-bridge 병합(a9cd313) 뒤 |

**새로 발견한 위험 (portable-pty 0.9.0 `cmdbuilder.rs`)**

| # | 내용 | 대응(§3.5) |
|---|---|---|
| N1 | cwd가 디렉터리가 아니면 **조용히 HOME/USERPROFILE로 실행** | 실행 전 확인 + Linux·macOS 실행 후 cwd 확인. 폴더 핸들을 열어 둔 채 실행 |
| N2 | Windows `search_path`: 경로가 없으면 **PATHEXT로 확장자를 바꿔** 찾음 → `claude.exe`가 지워지면 `claude.cmd`·`.bat`이 실행될 수 있음 | 해시~실행 동안 파일 핸들을 삭제·이름 변경 금지 공유로 유지. 실행 후 이미지 경로·파일 ID 대조. `.exe` 외 확장자 거부 |
| N3 | `CommandBuilder::new`가 **Bridge 환경 전체**(Windows는 레지스트리 환경 변수까지)를 물려줌 | `env_clear()` 뒤 최소 기본값 + 프로필 선언분만 |

## 2. 선택지와 권장

### 2.1 실행 프로필 등록 (AI-D1)
- **채택: PC 전용 등록.** SSH·DB 결정("접속 대상은 PC에만")과 같다. 휴대폰 메시지에 경로·인자 필드가 없어 구조적으로 막힌다. 등록이 곧 "PC 최초 승인"이다.
- 기각: 휴대폰 초안 → PC 승인. TLS 키만 가진 공격자가 악성 경로를 제안할 통로가 된다.

### 2.2 바이너리 교체 (AI-D2)
- **채택: 해시·canonical 경로·링크 대상이 바뀌면 `needs_reapproval`.** PC에서 이전/새 해시·경로를 보고 승인한다. 요청서 E(74) 문면 그대로다. 업데이트마다 PC 작업이 필요하다.
- 후속 선택: Windows Authenticode, macOS Team ID가 같으면 자동 재승인. Linux는 불가. 이번에는 만들지 않는다.

### 2.3 대화 기록 저장소 (AI-D5)
- 기존 store schema에 메시지 테이블을 넣는 안은 **부적합**하다. 커밋마다 전체 행의 root를 다시 계산하고 anchor 파일과 HKCU 기록을 갱신하며 상태를 통째로 메모리에 올린다.
- **채택: 별도 `history.db`.** 같은 데이터 폴더, SQLCipher, 키 = HKDF(store 봉인 키, `"agettalk-history-v1"`). 전용 worker 스레드, 그룹 커밋(≤ 50 ms). 권한·설정 데이터와 분리돼 되돌림 방어(anchor) 대상이 아니고 epoch·checkpoint로 감지한다(§5.3). 대화 기록은 권한 판단에 쓰지 않으므로 수용 가능하다.

### 2.4 CLI 승인 응답 서명 (AI-D4)
- **채택: 허용 선택지는 approve-v1 서명(새 kind `ai.approve`), 거절·취소는 optionId만.** SSH·DB "중요 명령에만 생체"와 일관되고 거절은 안전한 방향이다.

### 2.5 명령 경로
- `room.create`는 기존 RoomFrame(`{profileId, name, strict?}`)을 쓰고 `profileId`를 두 레지스트리(연결 프로필, 실행 프로필)에서 찾는다. ID는 두 레지스트리를 합쳐 중복을 금지한다. AI 방에서 `strict`는 거부하고 `cwdIndex?`를 추가한다.
- 이미 타입이 있는 `message.send`·`lease.*`·`approval.response`·`interaction.input`(`crates/bridge-protocol/src/messages.rs`)은 그대로 쓰고 `service.rs::dispatch`에서 AI 모듈로 보낸다.
- AI 전용 새 RoomFrame 타입(§6.4): `room.start`, `room.stop`, `room.ready`, `message.key`, `room.resize`, `history.page`.

## 3. 실행 프로필

### 3.1 필드 (`bridge-rooms/src/exec_profile.rs` 신규, 순수 로직)

| 필드 | 규칙 |
|---|---|
| `profileId` | 랜덤, 연결 프로필과 공용 ID 공간 |
| `name` | 이름 규칙(PROTOCOL §9) |
| `class` | `cli` 또는 `shell`(고위험, §3.4) |
| `requestedPath` / `canonicalPath` | 입력 경로와 canonical 경로(링크 해석 뒤) 둘 다 저장. 절대경로만. Windows는 `.exe`로 끝나야 함. `.cmd/.bat/.ps1/.vbs/.lnk`와 확장자 없는 경로는 거부(N2) |
| `fileSha256`, `fileSize`, `fileId` | 승인 시점 값. `fileId` = Windows(볼륨 일련번호 + 128비트 파일 ID), Unix(dev, ino). 해시는 열린 핸들에서 계산 |
| `entryFiles[]` | 인터프리터 프로필만(AI-D3). 각 절대경로와 SHA-256, 최대 8개 |
| `args[]` | argv 원소 그대로. 최대 64개, 원소당 4 KiB, NUL 금지. 사용자 메시지는 절대 인자가 되지 않음 |
| `resumeArgs?[]` | "이어서 시작" 때 쓰는 argv. PC가 함께 승인 |
| `cwdChoices[]` | 0..16개(선택), canonical 절대 디렉터리. 1:1 방만 쓰며 휴대폰은 index만 보냄. 단체방(AI 채팅) lane은 쓰지 않고 AI 루트 폴더나 그 바로 아래 프로젝트 폴더에서 돈다(`cwdPolicy=root`). 2026-12-10 소유자 결정으로 PC 등록 화면에서 입력란을 없앴고 새 프로필은 빈 목록으로 등록된다. 예전에 저장된 폴더는 그대로 두며(항목마다 기존 규칙 적용, digest 인코딩 불변: 빈 목록은 개수 0만 들어감), 빈 목록 프로필로 1:1 방을 만들면 `exec.cwd`로 거부 |
| `env.set[]` | 비밀이 아닌 `(이름, 값)`. 이름은 `[A-Za-z_][A-Za-z0-9_]*`, 값 ≤ 4 KiB |
| `env.pass[]` | **참조**: Bridge 환경에서 이름만 지정해 값을 넘김(API 키 등). 값은 저장·digest하지 않음 |
| `access` | AI-D10. 단일 값 `workdir`(표시: "작업 폴더 지정: 격리 아님, 사용자 계정 권한") |
| `converter` | `universal`(v1 유일) |
| `approval` | `signAllow: bool`(AI-D4), `detectors: off/basic`, `interactionTtlSec`(기본 300) |
| `readiness` | `user_confirm`(기본) / `first_output` |
| `ptyDefault` | rows, cols |
| `state` | `approved` / `needs_reapproval{reasons}` / `disabled` |

관리 명령 한 번의 요청은 합계 4 KiB를 넘을 수 없다(프레임 한도). 그래서 위 필드별 상한을 모두 채울 수는 없고, 합계가 먼저 걸린다. 확인 화면(`ExecProfileReview`)은 저장될 값(인자·이어서 인자·환경 값·환경 이름·승인 요약·준비 신호·PTY)을 모두 보여 준다.

기본 환경(N3): `env_clear()` 뒤 Windows는 `SystemRoot, SystemDrive, windir, ComSpec, PATHEXT, PATH, TEMP, TMP, USERPROFILE, HOMEDRIVE, HOMEPATH, APPDATA, LOCALAPPDATA, USERNAME, PROCESSOR_ARCHITECTURE, NUMBER_OF_PROCESSORS`, Unix는 `PATH, HOME, USER, LOGNAME, LANG, LC_ALL(있으면), TMPDIR, SHELL`만 넣는다. 공통으로 `TERM=xterm-256color`, `COLORTERM` 없음. 공통으로 고정값 `CLAUDE_CODE_DISABLE_ALTERNATE_SCREEN=1`도 넣는다(2026-12-11): Claude Code가 설정(`"tui": "fullscreen"`)과 무관하게 주 화면에 그리게 해서, 대체 화면이면 응답 블록이 하나도 만들어지지 않는(§6.1 screen 모드) 문제를 막는다. Bridge 정보를 담지 않는 고정값이고, 다른 프로그램은 무시하며, 프로필이 같은 이름을 선언하면 그 값이 이긴다. `AGETTALK_*` 같은 Bridge 내부 변수는 절대 넘기지 않는다.

**CLI 자체 업데이트 끔 (SEC-PROC-11, 2026-12-11).** Bridge가 띄우는 모든 1:1 AI 방과 단체방 lane은 CLI의 자체 업데이트 확인을 끈 채 시작한다. Codex 단체방 lane이 시작 화면에 업데이트 메뉴(`› 1. Update now (runs \`powershell -ExecutionPolicy Bypass -c '…; irm https://chatgpt.com/codex/install.ps1 | iex'\`)`, 기본값 1번)를 띄웠고, 그 위에 쓴 채팅 메시지의 Enter가 기본값을 골라 원격 설치 스크립트가 실행되었다. 업데이트는 소유자가 PC에서 직접 한다.
- **Codex** (`adapterKind: codex`): `-c check_for_update_on_startup=false`(codex.exe 0.175에 있는 키). Bridge 인자 순서는 그대로: 하위 명령(`resume <id>`)이 먼저, 그다음 이 인자, 그다음 MCP `-c` 인자, 그다음 프로필 인자(`rooms/ai/mod.rs` `with_bridge_args`·`no_update_args`).
- **Claude Code**: 기본 환경에 고정값 `DISABLE_AUTOUPDATER=1`(`bridge_pty::env::NO_AUTOUPDATE`, 모든 자식). `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`은 다른 기능도 끄므로 쓰지 않는다.
- **Gemini**: 넣지 않음. 자동 업데이트·알림을 끄는 설정 키를 이 PC에서 확인하지 못했고(CLI·소스 없음), 모르는 키는 CLI 시작 때 설정 오류가 될 수 있다(**장치 검증 필요**).
- 소유자의 프로필이 같은 키(인자에 `check_for_update_on_startup`, 환경에 `DISABLE_AUTOUPDATER`)를 이미 정하면 그 값이 이기고 Bridge는 덧붙이지 않는다. `adapterKind`가 `generic`인 프로필은 Codex 인자를 받지 않는다(환경 값은 받음).

### 3.2 digest
`LP("agettalk-exec-profile-v1") ‖ LP(profileId) ‖ LP(class) ‖ LP(canonicalPath) ‖ LP(fileSha256) ‖ entryFiles(정렬, 경로+해시) ‖ args(개수+각 LP) ‖ resumeArgs ‖ cwdChoices ‖ env.set(정렬) ‖ env.pass 이름(정렬) ‖ access ‖ converter ‖ approval ‖ readiness`. `LP`는 PROTOCOL §2.1과 같다. 구현은 `profile.rs::profile_digest_with`와 같은 방식이다. 휴대폰은 digest를 불투명 바이트로 서명만 한다.

### 3.3 재승인 조건
- 변화 목록은 `profile.rs::loosenings`처럼 하나의 규칙으로 계산한다. **좁히기만 하는 변화**(cwd 항목 삭제, `env.pass` 삭제, `signAllow` 켜기, 감지기 끄기, 비활성화)만 재승인 없이 적용한다. 그 밖의 모든 변화는 PC에서 항목별로 보여 주고 확인 단어를 입력받는다.
- 실행 시점에 자동으로 `needs_reapproval`이 되는 경우: 해시 불일치, canonical 경로 변경(링크 대상 변경), setuid·setgid 비트 발생(Unix), `entryFiles` 해시 불일치.
- `needs_reapproval` 상태면 새 시작·재시작을 거부(`profile.reapproval_required`)한다. 실행 중인 프로세스는 그대로 두되 방 상단에 경고를 띄운다. 그 프로필의 대기 중 승인·challenge는 무효로 한다.

### 3.4 셸 프로필 (고위험, CC E(75), G(98), §11.1(633))
- 분류: canonical 파일 이름(대소문자 무시, `.exe` 제거)이 `cmd, powershell, pwsh, bash, sh, dash, zsh, fish, ksh, csh, tcsh, nu, wsl, busybox`이면 `shell`이다. `python, node, deno, bun, ruby, perl, php`이면서 `entryFiles`가 없으면(REPL) 역시 `shell`이다.
- `shell`은 PC에서만 켤 수 있고, 위험 문구를 보여 주고 확인 단어를 입력받는다. 모바일 방 상단에 "셸: 보낸 글이 명령으로 실행됨" 배지를 고정한다.
- `sudo, doas, su, runas, pkexec, gsudo`는 등록을 거부한다.
- 이름 표는 `.bin/.real/.static` 꼬리와 `.name-wrapped`를 벗기고, 버전·하이픈 꼬리(`pwsh-preview`, `python3.12`, `node18`)를 처리해 비교한다. 셸 표에는 `rbash, ash, mksh, oksh, yash, elvish, xonsh, wt, mshta, wscript, cscript`와 WSL 배포판 런처 이름(`ubuntu, debian, kali, opensuse, sles, oracle`)이 들어가고, 다른 명령을 실행하는 래퍼(`env, xargs, ssh, nsenter, script, expect, nohup, timeout, setsid, runuser`)도 셸로 취급한다. 인터프리터 표에는 `pythonw, py, pypy, nodejs, ipython, lua, tclsh, osascript`가 더해지고 `python*`, `node*`는 버전 꼬리까지 접두사로 본다.
- 인터프리터에 `entryFiles`가 있어도 `args[0]`(과 `resumeArgs[0]`)이 정확히 entry 파일 경로일 때만 `cli`다. 그 앞에 `-i -c -e -m -r --eval --interactive --require --import -` 같은 인터프리터 옵션이 하나라도 있으면(entry가 첫 인자가 아니면) `shell`로 본다.
- **잔여 위험:** 셸을 다른 이름으로 복사하거나 이름을 바꿔 등록하면 이름 분류를 피한다. 등록 자체가 PC 소유자 행위이므로 수용하고 THREAT_MODEL에 적는다(T55 수용). 이름 표는 실수 방지이지 막는 장치가 아니다.

### 3.5 실행 직전 정체 확인 (T23, N1·N2)
1. canonical 경로를 다시 계산해 `canonicalPath`와 비교한다.
2. 파일을 연다. Windows는 `FILE_SHARE_READ`만 허용해 삭제·이름 변경·쓰기를 막고, Unix는 `O_RDONLY|O_NOFOLLOW|O_CLOEXEC`로 연다. 같은 핸들로 크기·`fileId`·해시를 확인하고, Unix는 setuid·setgid가 없는지, 소유자가 현재 사용자 또는 root인지, 그룹·기타 쓰기 권한이 없는지 본다(파일과 부모 디렉터리). `entryFiles`도 같은 방식으로 확인한다.
3. cwd 디렉터리를 연다. Windows는 `FILE_FLAG_BACKUP_SEMANTICS`로 열고 공유에서 delete를 뺀다. Unix는 `O_DIRECTORY|O_NOFOLLOW`로 연다. canonical 경로가 등록 값과 같은지 확인한다.
4. spawn한다.
5. 실행 후 확인을 **입력을 한 바이트라도 쓰기 전에** 한다. Windows: `QueryFullProcessImageNameW`와 그 경로의 `fileId`. Linux: `/proc/<pid>/exe`의 stat(dev, ino), `/proc/<pid>/cwd`. macOS: `proc_pidpath`와 `proc_pidinfo(PROC_PIDVNODEPATHINFO)`의 cwd. 다르면 즉시 kill하고 `room.create.failed{stage:"identity"}`를 보내고 감사에 남긴다.
6. 열어 둔 핸들은 확인이 끝나면 닫는다.

**S3 구현 항목(리뷰 지적 4):** Unix의 cwd는 spawn 때 3단계에서 열어 둔 디렉터리 핸들을 `fchdir`로 써서 자식의 작업 폴더로 삼는다(경로 문자열로 다시 `chdir`하지 않는다).
**Windows 열기 전 검사:** `measure`·`open_*`는 열기 전에 `\\.\` 접두사와 장치 이름 구성요소(`CON`, `NUL`, `COM1` 등)를 거부한다.

**잔여:** Windows는 실행 후 cwd를 확인하지 못한다(핸들 유지로 대신한다). 실행 직후 자식이 스스로 바뀌는 것은 막지 못한다. 이것은 격리가 아니라 바꿔치기 방지다.

## 4. 방 생성 상태 기계와 실행 중 동작

### 4.1 생성
```
draft ──검증──▶ validating ──▶ starting ──▶ awaiting_ready ──확인──▶ active
  │                 │              │               │
  └──── 어느 단계든 실패·취소·시간 초과 ──▶ failed(방 미생성, 이유 코드)
```
| 단계 | 검사 (CC §11.1 7항목) | 실패 코드 |
|---|---|---|
| draft | 기기 권한 `room.create`, 방 수 상한(Bridge 256 / 기기 16), 긴급 차단 아님 | `perm.denied`, `room.limit`, `emergency.locked` |
| validating | 프로필 `approved`·활성, `cwdIndex` 범위 안, 현재 digest = 승인 digest, §3.5의 1~3, 실행 중 AI 프로세스 상한(Bridge 8, 기기 4), 시작 속도(기기당 분당 4) | `profile.*`, `exec.identity`, `exec.cwd`, `rate.limited` |
| starting | spawn 성공, §3.5의 5 | `exec.spawn_failed{osCode}`, `exec.identity` |
| awaiting_ready | 프로세스가 살아 있음. 첫 출력과 화면 snapshot을 요청 기기에 보여 줌. `--version` 같은 자동 실행은 하지 않음. `user_confirm`이면 `room.ready{roomId, generation}`을 기다림(60초). 출력이 없어도 "준비됨"으로 추정하지 않음 | `exec.exited_early{exitCode}`, `room.ready_timeout`(프로세스 종료) |
| active | **이 시점에만** `RoomRecord{kind:"ai", profileId, cwdIndex}`를 store에 커밋하고 감사 `aiRoomCreated`를 남김. 커밋이 실패하면 프로세스를 종료하고 `failed` | `store.*` |

draft에서 awaiting_ready까지는 메모리에만 있다. Bridge가 이 사이에 멈추면 자식은 ConPTY 종료나 SIGHUP으로 끝나고 아무것도 남지 않는다. 첫 시작 뒤 같은 방에서 하는 재시작은 validating부터 다시 거치며 generation이 +1 된다.

### 4.2 방별 실행 구조
- **방 액터 스레드 하나**(std 스레드, Tokio 밖)가 `PtySession`과 그 receiver, `TerminalConverter`, 조립기(§6.1), 입력 큐 receiver를 가진다.
- 결과 이벤트는 bounded `tokio::mpsc`(64)로 데몬 비동기 쪽에 넘긴다. 느린 소비자가 있으면 delta·snapshot을 합치고 버린다. 영속 이벤트는 sequencer로 간다(§5.2).
- PTY 읽기 채널은 64 × 8 KiB다. 액터는 모바일과 관계없이 항상 빨리 비운다. 느린 모바일은 `stream.gap`과 snapshot으로 따라잡는다.
- **쓰기 작업자**(방당 std 스레드 하나): `write_input`은 자식이 읽지 않으면 막힐 수 있으므로 액터와 분리한다. 쓰기 하나당 시간 제한은 5초다. 넘으면 그 항목은 `delivery_unknown`이 되고 큐를 닫는다(입력 잠금, "입력 막힘"). 자동 재전송은 하지 않는다.
- **입력 큐**: 방당 16개, 전체 256 KiB. 넘으면 `room.busy`. 항목 종류는 `UserText{messageId, bytes}`, `Key{name}`, `InteractionReply{requestId, bytes}`다. 순서는 도착 순이다.
- **사용자 텍스트를 바이트로 바꾸는 규칙**: 제어문자는 `\n`, `\t`만 남기고 모두 제거한다(ESC가 없으므로 bracketed paste 종료열 주입이 불가능하다).
  - 자식이 bracketed paste를 켰으면(`vt100::Screen::bracketed_paste()`): `ESC[200~ + 텍스트 + ESC[201~ + \r`
  - 그렇지 않으면 `\n`을 그대로 보내고 마지막에 `\r`을 붙인다. 셸 프로필은 여러 줄을 거부한다.
  - 최대 16 KiB다.
- **키 버튼**(`message.key`): 서버 고정 표만 쓴다. `enter=\r, esc=\x1b, tab=\t, up=\x1b[A, down=\x1b[B, left, right, ctrl_c=\x03, ctrl_d=\x04, y, n`. 커서 키는 자식이 켠 application cursor mode에 따라 `\x1bO?`를 쓴다.

### 4.3 제어 lease (E3, AI-D8)
- 상태는 방당 `{holderDeviceId, expiresAt}` 하나다. 120초이며 `message.send`·`message.key`·`interaction.input`·`room.resize`가 있을 때 갱신한다. 출력이나 ping으로는 갱신하지 않는다.
- `message.send`를 받았을 때 lease가 비었거나 만료됐으면 자동으로 얻는다. 다른 기기가 갖고 있으면 `lease.not_held{holder:"다른 기기 이름"}`을 돌려준다. `lease.acquire{takeover:true}`는 room ACL `exec`가 필요하고, 이전 보유 기기에 `lease.lost` 이벤트와 감사를 남긴다.
- 보유 기기의 WS가 모두 끊기면 30초 뒤 해제한다. 폐기·긴급 차단·방 삭제·프로세스 종료 때는 즉시 해제한다.
- 큐 항목은 넣은 기기를 기억한다. lease가 그 기기를 떠나면(takeover, `lease.release`, 폐기, 120초 만료, 오프라인 30초) 그 기기의 대기 항목은 `message.delivery{failed, reason:"lease_lost"}`가 되고 새 보유 기기를 위해 쓰이지 않는다. 이미 쓰기 작업자에 넘어간 항목은 그대로 `sent` 또는 `delivery_unknown`이다. 항목은 방 잠금 안에서 큐에서 꺼내고, 쓰기 작업자에 넘기기 직전 방 잠금을 다시 잡아 긴급 차단·입력 잠금·그 기기의 lease를 다시 확인한다(그 사이 긴급 차단이면 `failed{emergency}`). 폐기된 기기는 Bridge가 도는 동안 기억해, 연결 검사를 막 통과한 명령이라도 lease·입력·시작을 거부한다(`perm.denied`).
- 읽기(`view`)에는 lease가 필요 없다.

### 4.4 종료와 입력 잠금 (E6, SEC-PROC-02)
- 자식이 끝나면 `PtySession`이 즉시 입력을 잠근다. 액터는 `Exited`를 받으면 큐를 비우고 남은 항목을 `failed{reason:"exited"}`로 바꾼다. 대기 중 승인과 상호작용은 `stale`, `session.ended{exitCode}`를 보내고 상태를 `ended`로 바꾼다.
- 일반 CLI는 직접 실행하므로 "부모 셸이 남는" 경우가 구조적으로 없다. 셸 프로필은 셸 자체가 대상이고, 셸이 끝나면 위와 같다.
- 재시작(`room.start{resume:false}`)이나 이어서 시작(`resume:true`, `resumeArgs`가 있을 때만)은 사용자가 명시적으로 할 때만 한다. 필요한 권한은 room ACL `connect`다.
- Bridge가 재시작되면 저장된 AI 방은 모두 `interrupted`로 불러오고 자동 실행하지 않는다.
- 긴급 차단: 새 입력을 거부하고, 큐를 무효로 하고, 승인을 stale로, lease를 해제한다. **CLI는 계속 실행된다.** 이 사실을 PC와 모바일에 표시한다. CLI 종료는 PC의 별도 선택이다.
- 기기 폐기: 그 기기의 lease와 대기 응답권을 무효로 한다. 프로세스는 유지한다.
- **알려진 한계**: Windows에서 ConPTY를 닫으면 콘솔에 붙은 프로세스만 끝난다. 분리된 GUI·서비스 하위 프로세스는 남을 수 있다. Unix는 프로세스 그룹에 SIGKILL을 보낸다. 데몬화한 손자 프로세스는 남을 수 있다.

## 5. 메시지 저장, server sequence, replay

### 5.1 store 변경 (schema 5)
- `bridge-storage/src/db.rs`에 `V5`로 `exec_profile(id TEXT PRIMARY KEY NOT NULL, body BLOB NOT NULL)`을 추가하고 `SCHEMA = [V1..V5]`로 바꾼다. 기존 방식대로 한 트랜잭션에서 모든 레코드를 다시 봉인하고 anchor를 갱신한다.
- `V5` 직접 수정(AI 단체방, [ai-talk-group.md](ai-talk-group.md), 2026-12-08, 마이그레이션 없음): `ai_participant(id TEXT PRIMARY KEY NOT NULL, body BLOB NOT NULL)` — 참가자, 행 id `<groupId>:<profileId>`.
- `V5` 직접 수정: `agent_icon(id TEXT PRIMARY KEY NOT NULL, body BLOB NOT NULL)` — 사용자 아이콘 PNG, 행 id = sha256 hex.
- `V5` 직접 수정: 선택 state 행 `ai_settings` — root 폴더 `{rootCanonical, rootFileId, revision}`.
- `V5` 직접 수정(AI 대화 오케스트레이션, [ai-talk-orchestration.md](ai-talk-orchestration.md) §2.1, 마이그레이션 없음, `orchestration.rs`): `schedule`(행 id = scheduleId, 발화 커서 CAS 포함), `standing_approval`(행 id = id, 사용 횟수 CAS), `mcp_registration`(행 id = agentProfileId, 대상 파일은 라벨만), `cli_verified_version`(행 id `<adapter>@<version>`) — 모두 `(id TEXT PRIMARY KEY NOT NULL, body BLOB NOT NULL)`, 봉인·root 포함. 선택 state 행 `ai_features`(`{ownerToggles, revision}`, 켜진 이름만)와 `mcp_settings`(`{port, revision}`). store 테이블은 모두 16개.
- `RoomRecord.kind`에 `"ai"`를 허용하고 `cwd_index: Option<u8>`을 추가한다(`deny_unknown_fields`라서 V5 재봉인 때 모든 방 레코드에 `null`을 쓴다).
- **영향**: schema 4 빌드는 schema 5 store를 `Newer`로 거부한다(되돌림 불가 → 출시 노트). 마이그레이션은 한 번만 돈다. macOS·Linux store도 같은 경로이므로 세 OS에서 마이그레이션 시험이 필요하다.
- 감사 종류 추가: `execProfileCreated/Updated/Approved/Disabled`, `execIdentityMismatch`, `aiRoomCreated/Started/Ended`, `leaseTakeover`, `aiApproval{requestId, option, result}`. 원문 메시지와 출력은 감사에 남기지 않는다. store가 문법을 강제한다: `aiApproval`의 detail은 정확히 `request=<id> option=<id> result=<id>`, 그 밖의 AI 이벤트는 `key=value` 쌍 목록(키 `[a-z][a-zA-Z0-9]{0,31}`, 값 `[A-Za-z0-9._:-]{1,128}`, 공백 하나로 구분, 같은 키 반복 가능)만 허용하며 공백·따옴표·경로 구분자가 든 값은 거부한다.

### 5.2 `history.db` (AI-D5)
- 위치: 데이터 폴더의 `history.db`. 같은 ACL, SQLCipher, `secure_delete=ON`, WAL.
- 테이블: `event(seq INTEGER PRIMARY KEY, room_id TEXT, kind TEXT, body BLOB)`(body는 행 키(roomId, seq)에 묶인 AES-GCM 봉인, `seal.rs` 재사용), `meta(k, v)`(`historyEpoch` 생성 시 랜덤 128비트, `oldestSeq`), `room_trim(room_id, first_seq)`. VERSION 1 직접 수정(오케스트레이션 §2.2, `history/tasks.rs`): `task(task_id, root_task_id, origin_ref, idem_key, state, finished, updated_at, body, UNIQUE(origin_ref, idem_key))`·`task_dep(task_id, depends_on, body)`·`run(run_id, task_id, ended, body)`·`occurrence(schedule_id, occurrence_key, claimed_at, body, PK(schedule_id, occurrence_key))`·`outbox(id, acked, body)` — body는 테이블·행 id에 묶인 봉인 JSON, 평문 열은 색인용이며 읽을 때 body와 대조한다. 이 테이블이 없는 파일은 손상으로 보고 새로 만든다.
- **sequencer**(데몬, 하나): 영속 이벤트를 받아 seq를 매기고 worker에 보낸다. worker는 ≤ 50 ms 또는 64개 단위로 커밋하고, **커밋이 끝난 뒤에** 연결들에 보낸다. 커밋이 실패하면 방 입력을 잠그고 `history.unavailable`을 보낸다(기록 없이 대화를 계속하지 않는다. fail closed).
- 시작할 때 `next = max(seq)+1`. `state.sequence`는 이 값으로 초기화하고 sequencer만 올린다.
- 영속 대상: `room.state`(단계 변화), `message.user`, `message.delivery`, `message.output`, `interaction.detected`, `approval.request`, `*.resolved`, `session.ended`, `room.deleted`. AI Talk 단체방은 작업·스케줄 이벤트 `task.state`, `message.agent`, `schedule.card`, `schedule.card.update`, `schedule.state`, `schedule.occurrence`, `schedule.clock`(`needsCheck`가 바뀔 때만)도 단체방 id 아래 영속한다(2026-12-08 소유자 결정, PROTOCOL §13.1 "영속"; 출력 종류가 아니므로 출력 홍수에 먼저 밀리지 않음). **비영속**(seq=null): `message.delta`, `screen.snapshot`, `room.activity`, 오류, 생성 진행, `schedule.list.result`.
- 원시 PTY 바이트는 저장하지 않는다(CC G(100)).
- 보존(AI-D7): 방당 20,000 이벤트/32 MiB, 전체 512 MiB. 넘으면 오래된 것부터 지우고 `room_trim`을 갱신한다. 방 기록 삭제(H3)는 room ACL `connect` 또는 PC가 하고 `room.history_cleared`를 영속 이벤트로 남긴다.

### 5.3 되돌림 감지
- store의 state 레코드에 `historyCheckpoint{epoch, seq}`를 정상 종료할 때와 4,096개마다 갱신한다.
- 시작할 때 `history.max(seq) < checkpoint.seq`이거나 epoch가 다르면 되돌려진 것으로 보고 `historyEpoch`를 새로 만들며 감사를 남긴다. 클라이언트는 epoch가 다르면 전체 snapshot으로 다시 맞춘다.
- `history.db`가 없거나 손상되면 새로 만들고(새 epoch) PC에 알린다. 권한·설정 데이터(store)는 영향받지 않는다. 손상된 파일은 지우지 않고 `history.db.damaged`(`-wal`이 있으면 `history.db.damaged-wal`)로 이름을 바꿔 한 세대만 보관한다(이미 있으면 덮어씀). 이름 변경이 실패하면 파일은 그대로 두고 시작을 실패시킨다(fail closed).
- 새 epoch를 만들었거나 저장된 체크포인트가 없거나 epoch가 다르면 `OpenReport.needs_checkpoint`가 켜지므로 시작 직후 체크포인트를 저장한다. 그 뒤 `History::checkpoint_due()`를 주기적으로 불러 마지막 저장값과 4,096 이상 벌어졌을 때 저장하고 `checkpoint_saved`로 알린다. `save_history_checkpoint`의 "must not go backwards" 거부는 "store에 이미 더 새로운 값이 있음"으로 취급한다.
- 방을 삭제할 때 history는 따라 지워지지 않는다: 호출자가 `History::clear_room`을 따로 불러야 한다.

### 5.4 replay 프로토콜 (CC G(101-102), PROTOCOL §6)
- `hello`에 `{sequence, historyEpoch}`를 추가한다.
- `sync.request{afterSequence, historyEpoch}`:
  1. 서버가 그 연결의 live 구독을 먼저 등록하고 watermark W(현재 seq)를 고정한다.
  2. epoch가 다르거나 `afterSequence + 1 < oldestSeq`(즉 `A+1 >= S`가 아니면)면 `sync.snapshot{rooms:[{room.state, 최근 메시지 N=50개}], sequence:W, historyEpoch}`를 보낸다. **방별 `first_seq`(`room_trim`)를 반드시 함께 본다**: 전역 `oldestSeq`와 요청 대상 각 방의 floor 모두 `A+1 >= floor`여야 replay가 완전하다(`History::replay_complete`). 방 하나만 크게 잘려도 전역 값은 낮을 수 있기 때문이다.
  3. 그 밖에는 `afterSequence+1..W`를 **현재 ACL `view`가 있는 방만** 순서대로, 프레임당 ≤ 200 KiB씩 보낸다.
  4. `sync.complete{sequence:W}`를 보낸다.
  5. 그 뒤 seq가 W보다 큰 live 이벤트를 보낸다.
- `afterSequence`가 현재 seq보다 크면 `sync.snapshot`으로 처리한다. `History::range`는 이 경우 빈 `done`이 아니라 `RangeFrame.ahead = true`를 돌려주며, 호출자가 snapshot으로 처리해야 한다.
- 클라이언트 규칙: seq가 hwm 이하인 이벤트는 버리고, 빈 구간을 감지하면 `sync.request`를 보낸다.
- `history.page{roomId, beforeSeq, limit≤100}`는 오래된 기록 페이지를 가져온다(`view` 필요).
- 클라이언트 명령은 지금처럼 `(deviceId, clientRequestId)`로 중복을 제거한다. `message.send`가 중복이면 이미 만든 `messageId`의 상태를 돌려준다.
- **S7 메모 (S4b 리뷰, 이번에 고치지 않음)**:
  - L3: `range`/`page`/`recent`는 변조된 행 하나(봉인 검증 실패, `Corrupt`)만 있어도 그 호출 전체가 실패한다. S7은 이를 방 단위 오류로 처리하고 해당 방은 snapshot으로 대체한다.
  - L4: 읽기(`page`/`range`/`recent`)가 쓰기와 같은 worker 스레드를 쓰므로 긴 읽기가 `append`를 막는다. S7은 읽기 부하(페이지 크기, 동시 replay 수)를 보며 필요하면 읽기 전용 연결을 따로 둔다.
  - L5: 시작 비용(`read_facts`의 전체 `GROUP BY`, 큰 파일에서의 열기 시간)을 측정해야 한다. 512 MiB 상한 근처에서 측정하고, 느리면 방별 통계를 `meta`에 캐시한다.
  - L8: 개발 빌드가 만든 `history.db`를 더 낮은 스키마(`user_version`) 빌드가 열 수 없고(`Newer`), 되돌리는 방법이 없다. 개발 중 다운그레이드는 지원하지 않는다(파일을 지우고 새로 만든다).
- **S7 메모 (S6a 리뷰: 방 이벤트 채널과 sequencer backpressure)**: 지금(S6a) 방 액터는 영속 이벤트(`room.state`, `message.delivery`, `session.ended` 등)를 bounded 채널(64)에 `try_send`로 넣고, 자리가 없으면 `POLL`(20 ms)마다 다시 시도한다. 자리가 나지 않은 채 `CONSUMER_STALL`(방 시계 30초)이 지나면 소비자가 멈춘 것으로 보고 그 방의 프로세스를 끝낸다(`session.ended{reason:"consumer_stalled"}`는 최선 노력, phase `ended`, 슬롯 반납). Bridge 종료 중에는 기다리지 않고 버린다. 버릴 수 있는 이벤트는 이와 별개로: 놓친 snapshot은 다음 snapshot을 전체 행으로 보내고(`rev`와 diff 기준은 전달된 것만 따라감), 놓친 `RawOutput`은 `OutputGap`으로 알린다. S7이 sequencer를 넣으면: (1) 영속 이벤트의 기다림은 "S6b 펌프가 채널을 비우는가"가 아니라 "sequencer가 받았는가"가 기준이 되므로, sequencer 입력 큐도 bounded로 두고 방별 기다림 한도(지금의 30초)를 그 큐에 대해 적용한다. (2) history 커밋 실패(`history.unavailable`)는 consumer_stalled와 달리 입력만 잠그고 프로세스는 두며(§5.2 fail closed), 두 경로의 이유 코드를 섞지 않는다. (3) WebSocket이 느린 기기 하나 때문에 sequencer가 막히지 않도록, 커밋 뒤 전송은 연결별 outbox(`try_send`)와 `sync.request` 재동기화로 처리하고 방 액터까지 backpressure를 전파하지 않는다. (4) 펌프(`ai_rooms.rs::pump`)의 `outbox.send(..).await`가 한 연결 때문에 오래 걸리면 지금은 그 방 전체의 소비가 느려진다. S7에서 영속 이벤트를 sequencer로 옮길 때 이 await도 함께 없앤다.

## 6. 출력 변환, 표준 이벤트, 승인 왕복

### 6.1 변환 단계 (CC §13.1)
| 단계 | 위치 | 내용 |
|---|---|---|
| PTY Stream | `bridge-pty/session.rs`(있음) | 8 KiB 청크, bounded |
| ANSI/VT Parser + Virtual Terminal | `converter.rs`(있음) | vt100. 추가: `bracketed_paste()`, `application_cursor()`, 커서 위치, 행별 텍스트, scrollback 증분 노출 |
| Output Classification | `bridge-pty/src/assemble.rs`(신규) | 방 모드: **line** / **screen**(alternate screen 또는 같은 행을 1초에 N번 넘게 다시 그림). 히스테리시스 |
| Message Assembly | 같은 파일 | line 모드: scrollback으로 밀려난 줄과, 커서 위에 있으면서 700 ms 동안 바뀌지 않은 줄을 "확정"해 현재 출력 메시지에 덧붙임(`message.delta`). 사용자 입력이 있거나 1.5초 조용하거나 32 KiB에 이르면 `message.output`으로 마감. screen 모드: 메시지를 만들지 않고 `screen.snapshot`만(≤ 4 Hz, 바뀐 행만), 빠져나갈 때 마지막 화면을 접힌 카드 하나로 영속 |
| Standard Event | 데몬 AI 모듈 | §6.2 |
| 감지기 | `bridge-pty/src/detect.rs`(신규, AI-D9) | 마지막 화면 하단 6줄에만 적용: (1) `[y/N]`·`(y/n)`·`[Y/n]` 줄 끝, (2) `Press Enter`류 고정 문구, (3) 번호 목록과 선택 커서(`❯`·`>`)가 있는 메뉴. 그 밖에는 카드를 만들지 않음. 언제나 `verificationLevel=detected` |

- CLI 출력은 언제나 데이터다. JSON처럼 보여도 이벤트로 승격하지 않는다(SEC-APPR-05).
- 조용함은 완료가 아니다. `room.activity{state:"quiet", sinceMs}`만 보내고 모바일은 "출력 멈춤 (완료 여부 확인 불가)"로 표시한다.
- 출력 형식은 universal에서 언제나 `plain`이다. Markdown 렌더링은 어댑터가 `format:"markdown"`을 줄 때와, 사용자가 메시지별로 "Markdown으로 보기"를 켤 때만 한다.
- 파일·이미지: 출력에 경로가 보여도 자동으로 읽거나 전송하지 않는다(CC G(100)).
- **S8 메모 (S6a 리뷰, 비밀 입력 가림은 최소 구현만)**: 지금(S6a)은 `message.send{secret}` 항목이 쓰기 작업자에 넘어간 뒤 다음 Enter(`enter` 키나 비밀 아닌 메시지)까지, 아니면 `SECRET_MASK_FOR`(10초) 동안 바뀐 행의 텍스트를 기억해 두고, 같은 텍스트를 보이는 행을 `RawOutput`·`screen.snapshot`(전체 snapshot 포함)에서 빈 문자열과 `masked`로 보낸다. 큐 항목의 `Debug`는 본문을 숨긴다. 한계: 가림이 끝난 뒤 같은 행에 글자가 덧붙으면(텍스트가 달라지면) 원문이 다시 보이고, 행 단위라 한 행의 일부만 가리지 못하며, 쓰기 전 큐와 vt100 화면·scrollback 메모리에는 원문이 남고, S6b의 `screen.snapshot` JSON에는 아직 `masked` 필드가 없다. S8은 조립기 단계에서 비밀 입력 뒤의 echo 구간을 셀 단위로 추적해 `message.delta`·`message.output`·snapshot·영속 기록 모두에서 가리고, scrollback으로 밀려난 줄도 같은 규칙을 적용하며, 클라이언트 표시(`masked`)를 프로토콜에 넣는다.

### 6.1a 응답 출처: CLI 세션 로그 (2026-12-11)

화면 모드의 "마지막 화면 카드"는 Claude Code·Codex처럼 화면 전체가 UI인 CLI에서 입력 상자·footer·spinner·팁·프롬프트 echo·테두리까지 담는다. 그래서 `adapterKind`(프로필의 에이전트 정보, digest 밖, 표시·경로 선택용)가 `claude`·`codex`인 방은 그 CLI가 스스로 쓰는 JSONL 세션 로그에서 assistant 텍스트만 읽어 `message.output`으로 만든다(`crates/bridge-daemon/src/rooms/ai/reply/`). 어댑터마다 `LogFormat`(폴더·파일 이름·한 줄 해석) 하나, 공통 `ReplySource`(찾기·묶기·tail·상한) 하나다.

| 어댑터 | 로그 | 한 줄 | 응답 |
|---|---|---|---|
| claude | `<CLAUDE_CONFIG_DIR 또는 ~/.claude>/projects/<slug>/<session>.jsonl`. slug: 작업 폴더의 ASCII 영문·숫자 외 문자를 UTF-16 단위마다 `-`로(`E:\AI_CHAT\chat-x` → `E--AI-CHAT-chat-x`, 실제 폴더로 확인). 200자 넘는 slug는 CLI가 해시로 줄이므로 출처 없음. 파일은 첫 프롬프트 때 생긴다 | `type`·`cwd`·`isSidechain`·`message{role,content}`. assistant 블록(thinking·text·tool_use)은 줄마다 따로 | main 대화(`isSidechain:false`) assistant 줄의 `text` 블록 |
| codex | `<CODEX_HOME 또는 ~/.codex>/sessions/YYYY/MM/DD/rollout-*.jsonl`(UTC 어제·오늘·내일 폴더). 끝난 세션은 나중에 `.jsonl.zst`로 압축되며 읽지 않는다 | `{type, payload}`. `session_meta`·`turn_context`의 `payload.cwd` | `response_item` `message` `role:assistant`의 `output_text`(`event_msg.agent_message`는 같은 글이라 무시) |
| gemini, generic | 없음(이 PC에 Gemini CLI가 없어 확인 불가) | — | 지금처럼 화면 조립기 |

묶는 규칙(모두 만족해야 그 방의 로그): (1) 폴더는 시작 때 승인된 프로필의 자식 환경과 방 자신의 작업 폴더(`cli_path` 형태)로만 정한다. CLI 출력이나 로그 내용의 경로는 쓰지 않는다. (2) CLI 고유 파일 이름, 링크 아닌 일반 파일, 프로세스 시작(spawn 직전 벽시계) 뒤 생성(파일 시각 정밀도 때문에 2초 여유). (3) 작업 폴더를 적은 모든 줄이 방 폴더와 같다(`\\?\` 접두사·끝 구분자 무시, Windows는 대소문자 무시). 다른 폴더가 한 줄이라도 나오면 그 파일을 버린다. (4) Bridge의 어떤 출처도 그 파일을 묶은 적이 없다(한 번 묶인 파일은 Bridge가 끝날 때까지 다시 묶이지 않음: 끝난 lane의 대화를 다른 lane이 다시 올리지 않게). (5) 이 세션의 파일이다(2026-12-11 리뷰 수정: 단체방의 모든 lane은 방의 한 폴더에서 돌고 같은 글을 받으므로 폴더·글만으로는 구분이 안 됨). **Claude Code**: Bridge가 시작마다 새 UUID를 만들어 `--session-id=<uuid>`로 넘기고(`reply::session_args`, MCP 인자와 같은 자리: 맨 앞, `node cli.js` 프로필은 진입 파일 바로 뒤; MCP 사용 여부와 무관; `adapterKind`로 고름 — digest 밖, MCP 인자와 같은 이유: 다른 종류면 그 CLI가 모르는 옵션을 거부할 뿐 실행 내용은 바뀌지 않음) `<slug>/<uuid>.jsonl` 하나만 본다. 글로 추측하지 않으며 그 파일 전체가 이 세션 것이다. 프로필 인자에 `--resume`·`-r`·`--continue`·`-c`·`--session-id`·`--fork-session`·`--from-pr`·`--teleport`(또는 `-cp` 같은 짧은 옵션 묶음)가 있으면 ID를 넣지 않고 출처도 없다(화면). **Codex**(`codex --help`·`codex exec --help`에 세션 ID·rollout 경로를 정하는 옵션이 없음): 파일 생성이 이 방의 첫 쓰기보다 2초 넘게 이르지 않고, 이 방이 쓴 텍스트(공백 접어 앞 64자)를 담은 user 메시지가 있으며, 그 텍스트를 **같은 폴더의 아직 묶이지 않은 다른 출처가 쓰지 않았다**(그런 줄은 아무것도 묶지 않음). 한 폴에서 두 파일이 함께 묶일 수 있으면 둘 다 묶지 않고 그 출처는 포기한다(화면; 추측보다 안전). 묶은 줄부터만 읽는다. 단체방에서 Codex lane 둘이 같은 글만 받는 동안은 둘 다 화면이고, 한 lane에만 간 글이 나오면 그 lane이 먼저 묶이고 다른 lane은 다음 글로 묶인다. **CLI 안의 `/clear`·`/new`·`/resume`**: CLI가 새 세션 파일을 스스로 만든다. 묶인 출처는 묶은 뒤 쓴 글 가운데 묶인 로그에 user 메시지로 아직 안 나온 것을 기억하고, 가장 오래된 것이 3초(`SWITCH_AFTER`) 지나면 같은 폴더에서 새 파일을 글로 찾는다(그 쓰기 2초 전 이후 생성, 아무도 묶지 않음, 그 글을 user 줄로 담음, 같은 폴더·같은 종류의 다른 미결·전환 중 출처가 같은 글을 쓰지 않음). 하나가 맞으면 그 파일로 옮기고 옛 파일은 은퇴(계속 taken), 둘이 함께 맞으면 그 lane은 화면으로 돌아간다.

상한: 매 폴마다 읽기 전용으로 다시 연다(줄어들거나 바뀐 파일은 버림). 줄 1 MiB 넘으면 건너뜀, 폴 1회 파일당 1 MiB, 파일 64 MiB, 묶기 전 4 MiB, 파일 8개, 폴더당 이름 4096개. 바쁠 때(쓰기·응답 뒤 2분) 250 ms, 그 밖에는 2초마다 읽고, 아무것도 쓰기 전에는 읽지 않는다. 텍스트는 `sanitize_text`(제어·bidi·보이지 않는 문자 제거) 뒤 데이터로만 쓴다. 자식 입력·경로·이벤트로 쓰지 않는다. secret 메시지를 쓴 뒤 읽은 응답은 그다음 일반 텍스트가 묶인 로그에 user 메시지로 나타날 때까지 빈 `masked` 블록이다(비밀에 대한 응답이 다음 텍스트를 넘긴 뒤에 로그에 쓰일 수 있음; 비밀을 기억해 찾지 않으므로 fail closed).

화면과의 관계: 로그가 묶인 동안 그 세대의 조립기 블록(delta·output·screen 카드)은 보내지 않는다. 화면 블록은 버리지 않는다(소유자 결정 2026-12-11; `ReplySource::screen`): 첫 텍스트 전(시작 화면)은 바로 보낸다. 쓴 글이 로그에 나오기를 기다리는 동안(묶기 전, 또는 묶인 로그에 아직 안 나온 글이 있을 때)은 붙잡아 두고, 20초 안에 나오면 버리고(로그가 대신함) 아니면 그 뒤로 보낸다(큐에 쌓인 글이 늦게 기록되면 잠시 화면과 로그가 겹칠 수 있음). 묶인 로그가 쓴 글을 모두 보인 동안만 블록을 보내지 않는다. 프로세스가 끝나면 붙잡은 것을 보낸다. 붙잡은 블록이 32개 또는 256 KiB에 이르면 그때까지 붙잡은 블록을 그대로(오래된 것부터) 보내고 다시 붙잡기 시작한다: 화면 출력은 버리지 않는다(소유자 결정 2026-12-11). `screen.snapshot`, 승인 카드 감지(`interaction.detected`), `room.activity`는 계속 화면에서 만든다.

**이어가기(소유자 요청 2026-12-11)**: AI 대화방 lane(같은 방·같은 에이전트)을 멈췄다 다시 시작하거나 Bridge를 다시 시작·재설치해도 그 lane의 CLI 대화가 이어진다.
- **기록**: lane마다 store의 선택 상태 행 `ai_lane_sessions`(sealed, root가 덮음, 감사 기록 없음, 키는 lane room id; `bridge_storage::ai_group::LaneSessionRecord{adapterKind, session, log}`)에 둔다. lane이 처음 `active`가 되면 "시작한 적 있음"(세션 없음)을 적는다. 출처가 파일을 묶을 때마다(첫 파일, `/clear`·`/new`·`/resume` 뒤 옮겨 간 파일; `LogFormat::remember`) 그 파일의 세션을 적는다. Claude는 `<uuid>.jsonl`의 UUID만, Codex는 rollout 이름 끝의 UUID와 `sessions` 아래 상대 경로(`YYYY/MM/DD/rollout-…-<uuid>.jsonl`). lane이 지워지면(참여자 제거·방 삭제) 같은 커밋에서 기록도 지워진다(`ai_group::settle`). 기록은 Bridge 자신이 묶은 파일에서만 나온다. 휴대폰이 보낸 값, CLI 출력·로그 내용의 경로는 쓰지 않는다. 데몬은 기록을 메모리에 두고(`StoreLaneSessions`) 그룹 연결 때 store에서 읽으며, 바뀔 때마다 한 작업이 차례대로 store에 쓴다. 연결 전에 적은 것은 연결 때 쓴다. store가 거절한 쓰기는 그 lane의 다음 기록 때(같은 값이어도) 다시 쓴다. 지워진 lane의 메모리 기록도 지운다(`reconcile`). 파일 생성 시각이 없는 파일 시스템(statx 없는 Linux)에서도 이어가며, 그때는 길이로만 파일이 바뀌었는지 본다.
- **다음 시작**(`reply::plan_session`): **Claude Code**는 기록된 UUID의 `<config>/projects/<slug>/<uuid>.jsonl`이 링크 아닌 일반 파일로 있으면 새 `--session-id` 대신 `--resume=<uuid>`(`claude --help` 2.1.345: `-r, --resume [value]`, `--fork-session` 없으면 같은 ID·같은 파일)를 같은 자리에 넣는다. **Codex**는 기록된 rollout(`.jsonl` 그대로; 그사이 `.zst`로 압축됐으면 없는 것으로 보고 새로 시작하며 알림 한 번. 끝부터 묶을 수 없어 옛 응답이 다시 올라올 수 있으므로)이 있으면 `resume <uuid>`(`codex resume --help` 0.175: `codex resume [OPTIONS] [SESSION_ID] [PROMPT]`, `codex`와 같은 옵션)를 맨 앞(MCP 인자보다 앞, 하위 명령이 먼저)에 넣는다. 프로필 인자에 Codex 하위 명령(`exec`·`resume`·`fork` 등)이 있으면 이어가지 않는다. `--last`는 쓰지 않는다(폴더가 방마다 달라도 같은 방의 다른 lane과 섞일 수 있음). UUID는 확인한 뒤에만 argv에 들어가고, 경로는 CLI 자신의 폴더 아래에서 확인한 이름으로만 만든다. **Gemini CLI**·generic은 이어가지 않는다(이 PC에 Gemini CLI가 없어 `--resume`·`--checkpoint`를 확인할 수 없고, 응답 출처도 없음). 다른 `adapterKind`로 바뀐 lane의 기록도 쓰지 않는다.
- **출처**: 이어가는 시작은 그 로그를 곧바로 묶고 **현재 끝부터** 읽는다(규칙 (2)의 "시작 뒤 생성"과 (5)는 Bridge 자신의 기록이 이름을 정했으므로 적용하지 않음. (3)은 그대로. (4)는 같은 lane의 이전 시작이 묶었던 파일만 다시 묶을 수 있고, 다른 방이 묶은 파일은 묶지 않음). 첫 쓰기 전에 CLI가 로그에 덧붙인 줄은 옛 대화로 보고 건너뛴다. 그래서 옛 응답이 새 메시지로 다시 올라오지 않는다. 첫 쓰기 전에는 화면이 평소처럼 지나간다(실패한 재개가 보이도록). 그 뒤 `/clear` 등으로 옮겨 가면 위 규칙대로 새 파일을 따라가고 그 세션을 다시 적는다.
- **실패**: 기록된 로그가 없으면 새 세션(`--session-id`)으로 시작하고 방에 알림 한 번(`NOTICE_LOST`)을 남기며, 기록은 "세션 없음"이 된다. 이어가기로 시작한 프로세스가 아무것도 쓰기 전 30초(`RESUME_GRACE`) 안에 스스로 끝나면 그 대화를 잊고 알림 한 번(`NOTICE_RESUME_FAILED`)을 남긴다. 다시 시작하는 것은 사람이 한다(자동 재시작 없음, SEC-TALK-03). 사람이 멈춘 경우는 실패로 보지 않는다.
- **새 대화**: 따로 UI를 두지 않는다. 채팅에서 `/clear`(또는 `/new`)를 보내면 CLI가 새 세션을 만들고, 출처가 그 파일로 옮겨 가며 기록도 바뀐다. 다음 시작은 그 새 세션을 이어간다.
- **시작 배너**(소유자 요청 2026-12-11): 기록이 이미 있는 lane(두 번째 시작부터)은 첫 입력(텍스트·비밀·키·카드 응답 모두)을 쓰기 전까지 화면의 닫힌 블록을 붙잡고 delta를 보내지 않는다. 첫 입력 때, 또는 입력 없이 `active` 뒤 20초(`START_HOLD`, 방 시계)가 지나면 붙잡은 블록 가운데 배너만 버리고 나머지는 그대로(게이트 없이, 오래된 것부터) 보낸다(검토 M2: 프로세스가 끝나지 않고 띄운 "Invalid API key · run /login", 없는 모델, 이어가기 대체 같은 오류·경고가 사라지지 않도록). 배너 판단은 보수적이다(`start_banner`): 모든 줄이 빈 줄·가로줄·상자 테두리·로고(글자·숫자 없음)·버전(`2.1.345`, `v0.46`, 모델의 `5.5`)·`model:`/`directory:`/`cwd:` 줄·폴더 경로·시작 안내(`Welcome`·`Tips`·`To get started`로 시작하는 줄과 그 뒤 줄, `/명령` 안내)일 때만 배너다. 오류·경고 말(`error`·`fail`·`invalid`·`warn`·`not found`·`/login`·`unable`·`⚠` 등, `problem_text`)이 있으면 배너처럼 보여도 보낸다. 20초 뒤 새 블록은 붙잡지 않는다. 프로세스가 스스로 먼저 끝나면 붙잡은 것을 모두 보낸다(실패가 보이도록). 32개·256 KiB에 이르면 그대로 보낸다. 승인 카드(`interaction.detected`: 폴더 신뢰·로그인·커서 메뉴)는 블록이 아니어서 그대로 간다. 첫 시작이라도 첫 입력 전 블록에서는 가로줄만 있는 줄(`─`·`━`·`═`·`-`·`_`·`=` 등 세 글자 이상)을 뺀다(휴대폰에서 긴 밑줄로 보임). 가로줄만 있는 블록은 빼되, 그 블록의 delta가 이미 나갔으면(응답 출처 없는 방의 첫 시작) 그대로 보낸다(검토 M1: 휴대폰 말풍선이 열린 채 남지 않도록).

**턴 끝 표시(2026-12-11, 단체방 이어 답하기 §6.1).** 묶인 로그의 한 줄이 "이 턴이 끝났다"를 알린다. Claude Code: main 대화 assistant 줄의 `message.stop_reason`이 `end_turn`·`stop_sequence`·`max_tokens`·`refusal`(도구를 부르는 `tool_use`는 끝이 아님), 또는 내용이 `[Request interrupted by user`로 시작하는 user 줄(Esc 중단). sub-agent(`isSidechain:true`)·system 줄은 아님. Codex: `event_msg`의 `payload.type`이 `task_complete`·`turn_aborted`. 이어가기의 첫 쓰기 전 줄(옛 대화)은 세지 않는다. 출처는 셈만 내고(`ReplySource::take_turn_ends`), actor가 내부 이벤트 `AiEvent::ReplyMark{Bound|Unbound|TurnEnd}`로 알린다. 이 이벤트는 저장·전송되지 않으며 `message.output`을 바꾸지 않는다(단체방의 차례 판단에만 씀). 이 항목 이름들은 CLI 소스·로컬 로그로 정했으나 모든 버전에서 확인되지는 않았다: 표시가 오지 않으면 단체방 §6의 10분·30분 시계가 차례를 넘긴다.

남은 위험: (a) Codex lane 둘이 같은 글을 받은 뒤 한쪽 출처가 묶기 전에 끝나면 그 파일은 다른 lane이 같은 글로 묶을 수 있다(끝난 출처의 글은 대기 목록에서 빠짐). (b) 로그가 화면 대신 보내는 것: assistant 텍스트(API 오류·한도 메시지는 CLI가 `isApiErrorMessage` assistant 기록으로 남김), 소유자 명령의 출력(Claude `<bash-stdout>`/`<bash-stderr>`·`<local-command-stdout>`/`<local-command-stderr>`, Codex `exec_command_end` `source:"user_shell"`)은 코드 블록 말풍선, CLI 알림(Claude `system` `informational`·`api_error`·`away_summary`·level warning/error, Codex `event_msg` `error`·`stream_error`·`warning`)은 일반 말풍선. 이 밖에 화면에만 보이는 것은 묶인 동안 보이지 않을 수 있다. Codex 항목 이름은 실제 rollout으로 확인하지 못했다(장치 검증 필요). (c) 휴대폰: 1:1 AI 방은 `room.activity`가 출력 중(quiet 아님)인 동안 대화 끝에 점 세 개(`ai-working`), 단체방은 기존 typing 점(전달 뒤 첫 출력 전). `room.activity`는 화면 출력에서 게이트 앞에서 나가므로 로그가 묶여도 계속 흐른다.

### 6.2 서버 → 클라이언트 이벤트 (모두 `"v":1`)
| 이벤트 | 영속 | payload 요지 |
|---|---|---|
| `room.state` | 단계 변화만 | `{roomId, kind:"ai", phase: validating/starting/awaiting_ready/active/ended/interrupted/failed, generation, sessionId, inputLocked, lease{mine, holderName?, expiresAt?}, pty{rows,cols}, access:"workdir", shell:bool, profileName}` |
| `room.create.failed` | 아니오(요청 기기) | `{stage, code, osCode?}` |
| `message.user` | 예 | `{messageId, deviceId, text 또는 redacted:true, clientRequestId}` |
| `message.delivery` | 예 | `{messageId, state: queued/sent/failed/delivery_unknown}` |
| `message.delta` | 아니오 | `{messageId, text, replaceFrom?}` |
| `message.output` | 예 | `{messageId, origin:"cli", format:"plain", text ≤ 32 KiB, confidence:"normal"/"low", truncated}` |
| `screen.snapshot` | 아니오 | `{generation, rev, rows:[{i, text}], cursor, alt}` |
| `room.activity` | 아니오 | `{state:"output"/"quiet", sinceMs}` |
| `interaction.detected` / `approval.request` | 예 | PROTOCOL §4 형식 + `screenDigest`(감지 영역) |
| `interaction.resolved` / `approval.resolved` | 예 | `{requestId, state, deviceId}` |
| `lease.lost` | 아니오 | `{roomId, byDeviceName}` |
| `session.ended` | 예 | `{generation, exitCode?, reason: exited/killed/bridge_restart/identity}` |
| `stream.gap` | 아니오 | 기존 재사용 |

### 6.3 승인 왕복 (CC F(83-92), §14)
```
CLI 화면 → 감지기/어댑터 → ApprovalEngine.create (source=pty_detected|cli_adapter|bridge)
  → interaction.detected / approval.request (영속, 해당 방 view 기기 모두에게)
  → 모바일 선택: approval.response{requestId, selectedOptionId, actionDigest}  (허용 + signAllow면 approval.sign 선행)
  → 서버 검사: principal, room ACL exec + 기기 room.approve, lease, 현재 generation/sessionId,
               미만료, 선택지 ∈ 실제 선택지, 감지 영역 screenDigest가 지금 화면과 같음(아니면 stale), CAS pending→consumed
  → 입력 큐에 서버 매핑 바이트(optionId→bytes) 넣음
  → 쓰기 작업자 write_input 성공: sent ("응답 전송됨") / 5초 초과·오류: delivery_unknown (재전송 없음)
  → 액터가 5초 안에 감지 영역이 바뀐 것을 보면 handled ("CLI가 처리함"), 아니면 unconfirmed ("전송됨, 처리 확인 안 됨")
```
- 상태: `pending → consumed → sent → handled|unconfirmed`, 실패하면 `delivery_unknown`, 그 밖에 `stale`(프로세스 종료, generation 변경, 화면 변경), `expired`(기본 300초). `approval.rs`의 `ApprovalState`에 `Handled`와 `Unconfirmed`를 추가한다.
- crash 경계: `message.user`와 `message.delivery{queued}`를 먼저 영속하고 그다음 쓴다. 재시작 때 끝 상태가 없는 항목은 모두 `delivery_unknown`으로 영속한다.
- 재접속: 대기 중 요청은 메모리에 있고 replay로 카드가 다시 보이며 상태는 `room.state`와 대조한다. Bridge가 재시작되면 모두 stale이다.
- CLI가 "이미 사용자가 승인했다"고 출력해도 출력일 뿐이다. 승인 상태를 바꾸는 것은 Bridge 엔진뿐이다.
- 서명(AI-D4): `ChallengeKind::AiApprove = "ai.approve"`를 추가한다. approve-v1 서명 입력 형식은 그대로 두고 필드만 채운다: `target`=프로필 이름, `profileId/profileDigest`=실행 프로필, `cwd`=선택한 작업 폴더, `text`=`rawExcerpt`, `requestId`=승인 requestId, `keyId·hostKey`="". Kotlin·Swift는 새 kind를 표시하도록 고치고 시험 벡터를 추가한다.
- 기본 자동 승인은 없다. Bridge는 CLI가 승인 없이 하는 일을 막지 못한다. 이 사실을 프로필 등록 화면과 THREAT_MODEL에 적는다.
- **열린 질문에는 채팅 텍스트를 쓰지 않는다 (SEC-PROC-12, 2026-12-11).** CLI 화면에 서버가 답 바이트를 만들 수 있는 질문(번호 메뉴·커서 메뉴·`Press Enter`·커서 줄의 y/n, 곧 카드에 선택지가 있는 것)이 떠 있으면, 차례가 온 텍스트 입력(1:1 `message.send`, 단체방 lane 전달, 작업 실행의 입력)은 쓰지 않고 `message.delivery{failed, reason:"interaction_pending"}`가 된다(대기열에 다시 넣지 않음, 소유자가 카드로 답한 뒤 다시 보냄). 판단은 쓰기 직전(`hand_over`, 방 잠금 안)에 한다: 감지되어 떠 있는 질문, 또는 아직 카드가 되기 전(§6.1 `DETECT_SETTLE`)이라도 지금 화면에서 찾은 같은 종류의 질문. 키(`message.key`)와 카드 답은 그대로 간다. 감지를 끈 프로필(`detectors: off`)과 셸 방은 질문을 찾지 않으므로 이 보호도 없다. 선택지가 없는 카드(서버가 답을 못 만드는 y/n)에는 예전처럼 텍스트로 답할 수 있다. 번호 메뉴는 항목 줄이 CLI 폭을 넘어 다음 줄로 접혀도(라벨 열까지 들여 쓴 줄) 메뉴로 보고, 메뉴 아래에 키 안내 줄(`enter continue · esc skip` 등)이 있으면 커서 위치와 상관없이 메뉴로 본다(전체 화면 CLI는 커서를 숨긴 채 아무 데나 둔다). 번호 메뉴의 답은 숫자 하나뿐이다(Enter 없음).

### 6.4 클라이언트 → 서버 (AI 방)
| type | payload | 권한(기기 / 방 ACL) |
|---|---|---|
| `room.create` | `{profileId, name, cwdIndex?}` | `room.create` / — |
| `room.ready` | `{roomId, generation}` | `room.write` / `connect` |
| `room.start` | `{roomId, resume:bool}` | `room.write` / `connect` |
| `room.stop` | `{roomId}` | `room.write` / `connect` |
| `message.send` | `{text ≤ 16 KiB, secret?:bool}` + envelope `roomId` | `room.write` / `exec` + lease |
| `message.key` | `{roomId, key}` | `room.write` / `exec` + lease |
| `room.resize` | `{roomId, rows, cols}` | `room.write` / `exec` + lease |
| `lease.acquire` / `lease.release` | `{takeover?:bool}` | `room.write` / `exec` |
| `approval.response`, `approval.sign` | 기존 | `room.approve` / `exec` |
| `interaction.input` | `{interactionId, optionId}` 또는 `{interactionId, text}` | `room.write` / `exec` + lease |
| `history.page` | `{roomId, beforeSeq, limit}` | `room.read` / `view` |
| `room.delete` | 기존 | 기존 |

모든 명령은 envelope `roomId`와 payload `roomId`가 같아야 한다(다르면 `proto.invalid`).

## 7. 모바일 AI 방 화면 범위 (E9)

| 파일(예정) | 내용 |
|---|---|
| `lib/protocol/rooms.dart` | `RoomKind.ai('ai')` 추가, 모르는 kind는 목록에서 숨김 |
| `lib/protocol/ai_events.dart` | §6.2 파서(`StrictJsonReader`, 상한) |
| `lib/session/sync_client.dart` | hwm, `historyEpoch`, replay와 snapshot, 빈 구간 감지. 메모리 캐시만 |
| `lib/session/ai_room_model.dart` | 단계, lease, 큐 상태, 메시지 목록(delta 합치기), 초안 |
| `lib/ui/screens/ai_room_screen.dart` | 채팅 형식: CLI 메시지는 왼쪽, 내 메시지는 오른쪽. 진행 중 메시지는 커서 표시. 상단에 프로필 이름, 단계, "작업 폴더 지정 · 격리 아님" 배지, 셸 배지, lease 표시 |
| `lib/ui/widgets/terminal_screen_view.dart` | `screen.snapshot` 고정폭 보기. screen 모드에서는 자동으로 펼침 |
| `lib/ui/widgets/key_bar.dart` | Enter, Esc, ↑, ↓, Tab, Ctrl+C, y, n |
| `lib/ui/widgets/interaction_card.dart` | Detected: "감지된 입력 요청 (검증 안 됨)", 원문, 실제 선택지, "직접 입력". Verified: 기존 `approval_sheet.dart` 재사용과 서명 |
| `lib/ui/widgets/delivery_chip.dart` | 대기 / 응답 전송됨 / CLI가 처리함 / 처리 확인 안 됨 / 전달 불확실(다시 보내지 않음) / 만료 / 무효 |
| `lib/ui/widgets/safe_markdown.dart` | 자체 subset: 문단, 제목, 목록, 굵게·기울임, 인라인 코드, 코드 블록. HTML·이미지 없음. 링크는 글자로만 보이고 누르면 전체 URL과 복사만 제공 |
| `lib/ui/screens/ai_room_create_screen.dart` | 프로필 선택, 작업 폴더 선택, 이름. awaiting_ready 화면에서 첫 출력을 보고 "시작 확인" |
| 초안(H6) | 연결이 끊겼거나 입력이 잠겼으면 보내지 않고 초안으로 둔다. 자동 전송하지 않는다 |
| 비밀 입력 | 기존 `secret_input.dart` 규칙 그대로, `message.send{secret:true}`, 기록하지 않음 |

빼는 것(v1): 파일·이미지 첨부, 알림 푸시, 오프라인 기록 캐시, 여러 방 동시 화면.

## 8. 격리 표시 원칙 (F1~F6, ADR-0003)

- 실제 OS·컨테이너·VM 경계와 탈출 시험(SEC-ISO-*)이 생기기 전에는 GUI, CLI, 모바일, 문서, 홈페이지 어디에도 "Restricted", "Workspace", "제한 모드", "격리됨", "샌드박스"를 쓰지 않는다. 표시는 **"작업 폴더 지정: 격리 아님, 이 PC 사용자 계정 권한으로 실행"** 하나다.
- Full Access와 작업 폴더 지정은 지금 실제 동작이 같으므로 합친다(ADR-0003 갱신).
- 격리할 수 없다고 다른 모드로 몰래 바꾸지 않는다. 관리자·root 실행은 데몬 단계에서 이미 거부한다.
- 시험으로 고정한다(SEC-ISO-LABEL): `admin-view/src/text.rs`와 모바일 문구 파일에 금지어 0건.
- F1~F6 구현(AppContainer, Restricted Token, bubblewrap·Landlock, macOS 별도 사용자, Docker·VM)은 별도 설계다.

## 9. 슬라이스

공통 규칙: 개발 중에는 바뀐 crate만 시험한다. 전체 시험은 마지막에 1회. `Cargo.toml`·`Cargo.lock`은 한 번에 한 슬라이스만 고친다. 임시 파일과 빌드는 D 드라이브에만 둔다. Linux 확인은 D 드라이브의 Docker 컨테이너에서, macOS 확인은 소유자 Mac에서 한다.

| # | 내용 | 크레이트·파일 | 위험 | 담당 |
|---|---|---|---|---|
| S0 | 문서·프로토콜 확정: PROTOCOL(AI 방), THREAT_MODEL T43~T55, SECURITY_REQUIREMENTS ID, ADR-0003 갱신 | `docs/*` | 낮음 | implementer |
| S1 | 실행 프로필 순수 로직: spec·검증·셸 분류·digest·느슨해짐 규칙·상태 | `bridge-rooms/src/exec_profile.rs` 등 | 중 | senior-coder |
| S2 | 실행 파일 정체 확인: canonical·열린 핸들 해시·fileId·모드 검사·실행 후 이미지·cwd 확인 | `bridge-os/src/exe_identity.rs` | **높음** | senior-coder |
| S3 | bridge-pty 보강: `env_clear` + 기본 환경, cwd 사전 확인, 정체 확인 콜백, converter 노출 API, 키 표, 사용자 텍스트 정제 | `bridge-pty/src/*` | 중 | implementer (단독 리뷰) |
| S4a | store schema 5: `exec_profile`, `RoomRecord.kind="ai"`·`cwd_index`, 마이그레이션, 감사 종류 | `bridge-storage` | **높음** | senior-coder |
| S4b | `history.db`: 키 파생, worker, 그룹 커밋, epoch·checkpoint, 보존·삭제, 페이지 조회 | `bridge-storage/src/history.rs` | **높음** | senior-coder |
| S5 | PC 관리: 실행 프로필 admin 명령, 재승인 차이 화면, 셸·위험 확인 단어, CLI 명령 | `bridge-admin`, `bridge-daemon/src/admin`, `admin-view`, `apps/desktop`, `bridge-admin-cli` | 중~높음 | senior-coder(프로토콜·데몬) / implementer(화면) |
| S6 | 데몬 AI 방 코어: 생성 상태 기계, 방 액터·쓰기 작업자, 입력 큐, lease, 종료 잠금, 재시작, 긴급 차단·폐기 훅, 상한, dispatch 연결 | `bridge-daemon/src/rooms/ai/*` | **높음** | senior-coder (단독 리뷰) |
| S7 | sequencer와 replay: 영속 이벤트, 커밋 뒤 전송, `hello`·`sync.*` epoch, snapshot, ACL 필터, `history.page` | `bridge-daemon`, `bridge-protocol` | **높음** | senior-coder |
| S8 | 출력 조립과 감지기: line·screen 분류, 확정 규칙, delta·output·snapshot, activity, 감지기 3종 | `bridge-pty/src/{assemble,detect}.rs` | 중~높음 | senior-coder |
| S9 | 승인 왕복: ApprovalEngine 연결, 화면 digest stale, sent·handled·unconfirmed·delivery_unknown, `ai.approve` | `bridge-security`, `bridge-rooms`, `rooms/ai/*` | **높음** | senior-coder (단독 리뷰) |
| S10 | 모바일 프로토콜·세션: `RoomKind.ai`, 파서, sync 클라이언트, AI 방 모델, 초안, Kotlin·Swift approve kind | Dart/Kotlin/Swift | 중~높음 | senior-coder |
| S11 | 모바일 화면: AI 방, 키 줄, 터미널 보기, 상호작용 카드, 전달 상태, 생성 화면, safe Markdown | Dart UI | 중 | implementer |
| S12 | 보안 시험 마무리, SECURITY_TEST_RESULTS 기록, **전체 시험 1회** | 전체 | — | reviewer + implementer |

**S6 필수:** (a) `exec_apply`가 disable/update/reapprove/mark 때 실행 중 AI 세션을 끝낼 것, (b) 복원된 Approved 프로필도 시작 직전 `open_and_hash`·`open_entry_file`·`snapshot_of`(크기·fileId) 재확인 필수, `startable` 통과만으로 실행 금지.

순서: S0 → S1∥S2 → S3 → S4a → S4b → S5 → S6 → S7 → S8(S6과 병렬 가능) → S9 → S10 → S11 → S12. bridge-storage는 한 번에 한 슬라이스만 고친다.

## 10. 보안 위협과 테스트

### 10.1 위협 (THREAT_MODEL 추가분)
| # | 시나리오 | 방어 | 잔여 |
|---|---|---|---|
| T43 | 승인 뒤 실행 파일·링크·진입 스크립트 바꿔치기 | digest, 열린 핸들 해시, 공유 금지, 실행 후 이미지 대조, 실패 시 입력 전 kill | 핸들과 실행 사이 아주 짧은 창(Unix), Windows cwd 실행 후 확인 불가 |
| T44 | PATHEXT 대체로 `.cmd` 실행(N2) | `.exe`만, 핸들로 삭제 금지, 실행 후 대조 | — |
| T45 | cwd가 HOME으로 대체(N1) | 사전 확인과 핸들, Unix 실행 후 확인 | Windows는 핸들에만 의존 |
| T46 | Bridge 환경 변수 유출(N3) | `env_clear` + 선언분만 | 선언한 `env.pass` 값은 CLI와 하위 프로세스가 봄 |
| T47 | 휴대폰이 경로·인자·환경 지정 | `room.create`에 해당 필드 없음, 알 수 없는 필드 거부 | — |
| T48 | 사용자 메시지로 붙여넣기 종료열·제어열 주입 | 제어문자 제거, 키는 서버 표만 | CLI가 텍스트를 명령으로 해석하는 것 |
| T49 | 다른 기기가 동시에 입력해 승인 화면을 엉뚱하게 진행 | lease, 큐 직렬화, 화면 digest stale | 같은 소유자의 takeover |
| T50 | 출력 속 가짜 승인·"이미 승인됨" | 출력은 데이터, 감지는 Detected만, 화면 영역 digest | 사용자가 Detected 카드를 믿고 허용 |
| T51 | 출력 홍수·escape 폭탄 | bounded 채널, vt100 상태 기계, 메시지 32 KiB, snapshot ≤ 4 Hz | CPU 사용 |
| T52 | 프로세스 생성 폭주 | Bridge 8 / 기기 4, 기기당 분당 시작 4 | — |
| T53 | history.db 되돌림·삭제 | epoch·checkpoint, 권한 판단에 기록을 쓰지 않음 | 되돌린 기간의 기록 손실 |
| T54 | 긴급 차단 뒤 CLI가 계속 행동 | 표시, 별도 종료 | CLI 자체 행동 |
| T55 | 이름을 바꾼 셸로 셸 분류 회피 | PC 전용 등록 | 소유자 행위 |

### 10.2 테스트 (SECURITY_REQUIREMENTS에 추가)
**SEC-PROF**: 01 내용 필드(경로·해시·인자·환경·폴더·접근·변환·승인·준비 정책)가 digest에 들어감(필드 하나만 바꾼 변형 전부 다른 digest, 고정 벡터). 이름·requestedPath·크기·fileId·PTY 기본 크기는 digest 밖이지만 재승인 목록에 나온다. 02 승인 뒤 바이너리 변경 → 시작 거부. 03 심볼릭 링크 대상 변경 → 거부. 04 해시와 spawn 사이 교체 시도(Windows 삭제·이름 변경 실패, Unix 실행 후 불일치 → kill, 입력 0바이트; Unix의 ctime은 거친 시계라 같은 틱 안의 변경은 못 보며, 쓰기 가능한 주체는 소유자·root뿐이고 크기·해시는 별도로 확인한다). 05 Windows `.cmd/.bat/.ps1`·확장자 없는 경로 등록 거부. 06 Unix setuid·setgid, 그룹·기타 쓰기 가능한 파일·부모 폴더 → 거부. 07 셸 분류 표, `sudo` 등 거부, 확인 단어 없이 셸 활성 불가. 08 `room.create`에 `executable`·`args`·`env`·`cwd` 필드 → `proto.invalid`, `cwdIndex` 범위 밖 거부. 09 자식 환경 = 기본 목록 + 선언분. 10 없는 cwd → 실패(HOME에서 실행 안 됨).

**SEC-PROC**: 03 제어문자 제거, `ESC[201~` 주입 불가. 04 큐 상한 → `room.busy`. 05 프로세스 상한·시작 속도. 06 긴급 차단 → 입력 거부, 큐 무효, CLI 유지(표시). 07 Bridge 재시작 → `interrupted`, 자동 실행 없음. 08 쓰기 막힘 → 5초 뒤 `delivery_unknown`, Tokio 스레드 막힘 없음. 09 자식 토큰이 관리자 아님/euid ≠ 0. 10 100 MB 출력 + 느린 모바일 → 메모리 상한, `stream.gap`과 snapshot.

**SEC-AUTHZ**: 02 모든 AI 명령의 방 ACL 표 시험. 03 휴대폰이 ACL을 부여하지 못함. 04 lease(비보유자 거부, takeover 감사, 폐기 기기 해제). 05 replay·`history.page`가 `view` 없는 방 제외, 도중 회수 반영. 06 `room.approve` 또는 `exec` 없는 기기의 응답 거부. 07 envelope와 payload `roomId` 불일치 거부.

**SEC-APPR**: 09 화면 digest 변경·generation 변경·프로세스 종료 → stale. 10 `delivery_unknown`은 다시 보내지 않음, 재시작 뒤 미완료 → unknown. 11 출력의 승인 문구·JSON이 상태를 바꾸지 않음. 12 `ai.approve` 서명이 profileDigest·generation·text digest에 묶임, 서명 없는 허용 거부.

**SEC-SYNC**: 01 재시작을 거쳐도 seq 단조, 커밋 뒤 전송. 02 중복·역순·빈 구간 → 클라이언트 재동기화. 03 history 되돌림 → 새 epoch → snapshot.

**SEC-CONV**: 03 자식이 보낸 DSR·질의에 응답하지 않음. 04 모바일 Markdown — HTML·이미지 미해석, 링크 자동 열기 없음.

**SEC-ISO-LABEL**: 금지어 0건(PC GUI·CLI·모바일 문구).

## 11. 위험과 완화
| 위험 | 완화 |
|---|---|
| TUI CLI(예: Claude Code)는 line 조립이 잘 안 됨 | screen 모드와 키 줄로 기본 사용 보장. 어댑터 PoC(AI-D12)로 개선 |
| 자동 업데이트마다 재승인 부담 | 재승인 화면을 짧게(이전/새 해시·경로). 서명자 고정은 후속 |
| store schema 5는 되돌릴 수 없음 | 출시 노트, 마이그레이션 fault 시험, 세 OS 시험 |
| `rooms/live.rs`(5,324줄)와 충돌 | AI는 `rooms/ai/` 별도 모듈. 공유는 `RoomsState` 필드와 dispatch 한 곳뿐 |
| 데몬 비동기 런타임 막힘 | PTY 읽기·쓰기·변환은 std 스레드, SQLite는 worker, 채널은 모두 bounded |
| 모호한 감지로 잘못된 입력 | 감지기 3종만, Detected 표시, 화면 digest stale, 기본 자동 승인 없음 |
| macOS 검증 공백 | 소유자 Mac 시험 전에는 "미검증" 표시, 출시 금지 |
