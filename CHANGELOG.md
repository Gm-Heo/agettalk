# 변경 이력

형식은 [Keep a Changelog](https://keepachangelog.com/ko/1.1.0/)를 따르고, 버전은 [SemVer](https://semver.org/lang/ko/)를
따릅니다. English: unreleased work is summarized below; nothing has been published yet.

## [Unreleased]

출시 전(0.1.0 준비 중). 공개 릴리스 없음, 독립 보안 검토 없음. 검증 범위는
[SECURITY_TEST_RESULTS](docs/security/SECURITY_TEST_RESULTS.md)를 보세요.

### Changed

- 점 입자 물결의 부하를 줄임: 손을 대지 않을 때 PC는 초당 약 60번에서 20번으로, 휴대폰은 매 프레임 Ticker 대신 초당 20번 타이머로 칠하고 백그라운드에서는 멈춤.
- 에이전트끼리 대화(`say_to`) 상한을 사용자 메시지당 10번에서 100번으로 늘림. 휴대폰의 단계 수 상한도 64에서 256으로 올렸으므로 휴대폰 앱도 함께 업데이트해야 함.
- 긴 작업이 중간에 끊기지 않도록 시간 제한을 늘림: AI 방의 한 턴은 30분→4시간(출력이 없을 때는 10분→30분), 위임 작업은 기본 30분→4시간, 작업 트리 전체는 60분→8시간.

### Added

- Bridge 데몬(`agettalk-bridge`): Rust, TLS 1.3 + 기기별 mTLS, QR 페어링과 확인 코드(SAS), 기기 등록·폐기, 긴급 차단
- PTY 기반 AI 에이전트·범용 CLI 방(방마다 독립 세션, 입력 큐, 승인 요청 처리), 이벤트 순서 커서와 replay
- 파일 전송(청크, SHA-256, 덮어쓰기 승인)
- SSH 터미널방과 DB 접속방(MySQL, PostgreSQL, Oracle), 직접 연결 또는 SSH 터널, `@c` 직접 명령, 실행 시 기기 인증
- SQLCipher 암호화 저장소와 키 보호(Windows), 백업 복원 롤백 감지, 복구 명령, 데이터 폴더 권한 검사
- 관리 CLI(`agettalk-admin`)와 egui 관리 GUI(`agettalk-desktop`), 관리 IPC
- Flutter 모바일 앱(Android, iOS), Keystore / Secure Enclave 키 연동, 승인 서명 채널, 앱 잠금과 화면 보호
- 관리 GUI: Futuristic Minimalism 디자인(카드·왼쪽 메뉴·다크/라이트 테마), [Bridge 시작]으로 옆의 `agettalk-bridge.exe`를 분리 실행
- 페어링 QR 카메라 스캔(Android: CameraX 1.5.3 + ZXing core 3.5.4, iOS: AVFoundation). 붙여넣기는 대체 경로로 유지. 실기기 미검증, iOS 미검증 (Mac 빌드 필요)
- 공식 홈페이지는 별도 저장소에서 관리(다운로드는 이 저장소의 GitHub Releases로 연결)
- 설계 문서, 프로토콜 명세, 위협 모델, ADR, 보안 요구사항과 시험 결과
- 패치한 외부 crate: libsqlite3-sys, mysql_async, tokio-postgres, postgres-protocol, oracledb
- 저장소 공개 준비: MIT OR Apache-2.0 라이선스, README, CONTRIBUTING, SECURITY, 이슈/PR 템플릿, CI 초안
- 모바일 앱: 브릿지를 이 휴대폰에서 삭제(확인 후 `credential.delete`), 방 목록에 승인 키 상태 표시
- 모바일 앱: 브릿지 표시 이름을 저장해 다시 시작해도 유지(기록 v2, v1 기록도 읽음. iOS 미검증 (Mac 빌드 필요))
- 모바일 앱: SSH 로그 줄마다 받은 시각, 자동 스크롤 켜기/끄기와 "맨 아래로" 버튼
- 모바일 앱: DB 결과 표에서 받은 행 안에서만 검색·정렬(서버 재조회 없음)
- 같은 네트워크(집 공유기) 접속(2026-12-03 소유자 결정, G4 전): 기본 꺼짐, PC에서만 켬(관리 GUI [네트워크] 화면, admin `networkGet`·`networkSet`). 서버 이름·켬/끔·이 PC의 사설 주소·포트를 저장소(스키마 4)에 저장하고 다음 시작부터 적용. 고른 사설 주소 하나에만 바인드(`0.0.0.0`·`[::]`·공인 주소 거부), 주소가 사라지면 127.0.0.1로 시작하고 알림. 저장된 포트·주소를 열지 못하면(다른 프로그램이 쓰는 포트, Windows 예약 범위, 준비되지 않은 주소) 시작을 끝내지 않고 127.0.0.1의 기본 포트로 열어 로그·admin(`running: bindFailed`)·GUI에 알리므로 GUI에서 고칠 수 있음(실행 옵션의 주소는 예전처럼 실패). "다시 시작해야 적용"은 시작할 때 읽은 값과 서버 이름까지 비교. 끄기도 다음 시작부터라는 것과 긴급 차단은 즉시 끊는다는 것을 끄는 대화상자와 화면에 적음. 공인 바인드와 포트 포워딩은 여전히 거부. 방화벽·공유기 설정은 바꾸지 않음([NETWORK.md](docs/NETWORK.md))
- 두 listener의 출발지 거르기(루프백·사설·링크 로컬만, TLS 전)와 출발지별 동시 연결·handshake 자리·연결 빈도 한도, 거부 로그 10초에 한 번. 페어링 token은 출발지마다 2번 실패하면 `429 rate.limited`(다른 기기가 소유자의 페어링을 끝내기 어렵게 함, 완화). 요청은 세션에 닿기 전에 자리를 잡아, 한 출발지가 동시에 보낸 요청도 2번보다 많이 세지 않음(취소되면 자리를 돌려줌)
- 기기별 `room.create` 권한 주기/빼기: admin `devicePermissionSet`, 관리 GUI 기기 화면(확인 대화상자, 기본 없음, 감사 기록, 연결 중인 휴대폰에도 다음 요청부터 적용, 긴급 차단 중 주기 거부). 권한 변경이나 네트워크 저장의 결과를 알 수 없으면(`configSaveUnknown`) GUI가 그 사실을 보이고 조이는 쪽(권한 빼기, 접속 끄기)만 다시 보낼 수 있게 함(넓히는 쪽은 쉬워지지 않음)

### Changed

- 모바일 앱: Futuristic Minimalism 디자인 시스템(`lib/ui/theme.dart`, 다크/라이트, 강조색 하나, 1px 테두리, 그림자 없음)을 모든 화면에 적용. 채팅형 방 화면(오른쪽 명령 말풍선, 왼쪽 결과 카드, 가운데 알림), 하단 승인 시트. 보안 문구·확인 단계·승인 지연·화면 보호는 그대로
- 모바일 앱: 오래된 문구 정리(페어링 성공 "목록 저장 안 됨", "Android만 지원", "Android가 보고한 값", iOS 미구현 주석)
- iOS `credential.delete`가 승인 키도 지운다(Android와 같음. 미검증 (Mac 빌드 필요))
- 관리 GUI: 테마 선택과 닫기·로그오프 안내를 창 아래 줄로 옮김(1000×700에서 메뉴 아래가 잘리던 문제). 배너 글은 높이를 제한해 스크롤(720×480에서도 대화상자 버튼이 창 안에 남음). 대화상자 경고는 스크롤 밖. 페어링 QR은 모듈당 3픽셀 이상이 되도록 최대 340pt까지 키움
- 관리 GUI [Bridge 시작]: 시작 결과는 Bridge가 연결되면 지우고(3·5·7·내부 오류·모르는 코드는 [시작 결과 닫기]까지 남김), 7의 뜻은 그 자식이 연 실행의 상태로만 판단, 도움말·종료 화면은 이 창이 시작한 실행이면 실제 종료 코드를 보임, 관리자 권한 등으로 시작할 수 없을 때 그 이유를 보임. 101·0xC0000409는 번호를 보이고, 없는 [콘솔에서 시작] 안내를 고침
- AI Talk 오케스트레이션(2026-12-10 소유자 결정, 실제 CLI로 시험하기 위해): `bridge-rooms/src/features.rs`의 빌드 게이트 11개(MCP 서버·읽기·글 올리기, 위임 읽기·쓰기, 스케줄 초안·스케줄러·모니터, 확인 요청, 상시 승인, CLI 설정 자동 쓰기)를 모두 켬. 소유자 스위치는 그대로 기본 꺼짐이고, 켜려면 PC 앱 [MCP] 화면에서 검토 후 "기능 켜기"를 입력해야 하며 의존 기능도 켜져 있어야 함. SEC-OPEN-01~05는 여전히 결정 필요
- 휴대폰이 `delegation.approve`·`schedule.approve`·`agent.confirm` 승인에 서명함(Dart `ApproveV1Gates.enabled`, Kotlin·Swift 서명 종류 추가, 필드 규칙 cwd `project:<이름>`·키 없음). 공유 벡터(`gatedVectors`)와 바이트 단위로 같음을 Rust·Dart·Kotlin 시험으로 확인. Swift 미검증 (Mac 빌드 필요). `agent.confirm`은 확인 카드(`confirm.answer`)의 답으로 발급됨(아래 확인 요청 카드)
- 실행 중에 소유자가 `delegation_read`·`scheduler` 스위치를 켜면 Bridge를 다시 시작하지 않아도 오케스트레이터·스케줄러가 만들어짐(예전에는 시작할 때만). MCP 포트를 저장하지 않았으면 화면에 보이는 기본 포트 47123으로 열림(예전에는 저장 전까지 열리지 않음)
- 관리 GUI [MCP] 기능 켜기 확인 대화상자: 입력할 문구("기능 켜기")와 이름 붙은 입력 칸을 분명히 보임
- 읽기 전용(`ro`) 모드 제거(2026-12-10 소유자 결정, SEC-OPEN-01 닫음): `ro`는 sandbox로 강제되지 않았으므로 에이전트의 MCP 접근·MCP 토큰·lane·위임 작업·상시 승인을 모두 쓰기로 다룸. 보호는 CLI 자체 승인 요청 + agettalk 승인 전달. 프로젝트 폴더 쓰기 잠금·쓰기 순서·handoff fence는 충돌 방지용으로 유지(모든 작업이 잠금을 잡음). 위임 스위치는 하나(`delegation_read` 이름 유지, `delegation_write` 없앰; 저장된 예전 행은 무시). 대상 에이전트는 MCP 켜짐이어야 위임을 받음. 위임 지시문 2048바이트 한도는 모든 위임(`ask_agent`·`request_review` 포함)에 적용. 상시 승인은 범위·만료·횟수 안의 위임 작업에만 쓰이고 CLI/PTY 권한 프롬프트에는 답하지 않음. wire·저장은 `ro`/`rw`를 받아 쓰기로 읽고 늘 `rw`를 씀(서명 문구 `mode rw`; 예전 `ro` 작업의 승인은 `approval.stale`, 예전 `ro` 스케줄은 다시 승인할 때까지 발화하지 않음). PC [모델·실행 위치 변경…]은 `MCP 사용` 확인란 하나, CLI `--mcp off|on`(`ro`·`rw`도 켜짐으로 받음), 예약 실행 표에서 읽기 전용/읽기·쓰기 표시 제거, 휴대폰 작업 카드에서 모드 표시 제거. 공유 벡터의 `ro` 항목을 `rw`로 바꿈
- 위임 잠금·상시 승인 보완(2026-12-10): 프로젝트 잠금을 가진 작업이 같은 프로젝트로 `ask_agent`·`request_review`·`delegate_task`를 부르면 따로 묻지 않아도 잠금을 넘김(handoff: 부모는 `waiting_child`, 자식이 끝나면 부모가 새 fence로 돌려받음). A → B → C처럼 한 프로젝트에서 이어지는 위임도 됨. 잠금을 넘겨받지 않은 위쪽 작업이 쥔 프로젝트는 여전히 즉시 `lock.ancestor_holds`(교착 방지). 상시 승인은 `delegate.write`로만 찾고, 예전 `delegate.read` 승인은 쓰기를 허락하지 않음(만료될 때까지 쓰이지 않음). Bridge 종료가 시작된 뒤에는 늦게 켠 스위치로 오케스트레이터·스케줄러를 만들지 않으며, 스위치 변경 시 MCP listener를 작업 복구보다 먼저 맞춤
- 에이전트 확인 요청 카드(2026-12-10, PROTOCOL §13.7, SEC-CONFIRM-01..05): MCP `request_approval`은 기다리지 않고 바로 `cardId`를 돌려주고, 새 도구 `get_approval_result`로 답(`pending`·`answered`·`expired`·`cancelled`)을 읽음. 묻는 실행의 토큰만 읽을 수 있고 조회용(정적) 토큰에는 없음. 선택지는 1..4개(기본 "예"/"아니요", 32바이트 이하, `|`·`[`·`]`·제어 문자 없음). 휴대폰은 카드(제목·설명·답 버튼·"Bridge는 실행을 통제하지 않습니다")에서 답을 고르고 기존 서명 시트로 `agent.confirm`에 서명. 답은 아무 권한도 주지 않음. 카드는 30분 뒤 만료, 실행·lane이 끝나거나 긴급 차단이면 취소, 단체방 기록에 남음(`confirm.card`·`confirm.card.update`). 카드는 메모리에만 있어 Bridge를 다시 시작하면 답할 수 없음. 실제 CLI·휴대폰·Swift 미검증
- 관리 GUI: MCP 정적 토큰 이름 "읽기 전용 토큰" → "조회용 토큰"(표시 글만, 저장 이름 `static_ro`는 그대로)
- AI CLI 프로필 등록에서 "작업 폴더" 제거(2026-12-10 소유자 결정): 실제로는 1:1 AI 방을 쓰지 않고 모든 AI 사용은 단체방이며, 단체방 lane은 AI 루트 폴더나 그 바로 아래 프로젝트 폴더에서 돌므로(`cwdPolicy=root`) 프로필의 작업 폴더 목록은 쓰이지 않음. PC 등록 화면은 이름·실행 파일(+ 자동으로 찾기, 고급 설정)만 보이고 AI 루트 폴더 자동 채우기와 안내 문구를 없앰. `cwdChoices`는 0..16개(빈 목록 허용)로 바뀌어 Bridge 검사·저장소·관리 프로토콜·휴대폰 목록 파서가 빈 목록을 받음, CLI `exec-profile create`의 `--cwd`는 선택. 예전에 저장된 폴더는 그대로 두고 항목마다 기존 규칙을 적용하며 digest 인코딩은 바뀌지 않음(빈 목록은 개수 0). 폴더가 없는 프로필로 1:1 방을 만들면 `exec.cwd`로 거부. 폴더가 있는 예전 프로필에만 [폴더 이름…] 버튼과 목록의 "작업 폴더" 줄을 보임. 1:1 방 코드는 그대로 둠(별도 결정)

### Known limitations

- Windows에서만 Bridge가 시작됩니다. macOS, Linux는 미검증
- iOS는 한 번도 빌드하지 않았고, Android 실기기와 실제 SSH/DB 서버 시험이 없습니다
- 모든 빌드는 미서명 개발 빌드이며 자동 업데이트는 없습니다
- 같은 네트워크 접속: 출발지별 한도는 IP 주소 하나 단위라, 주소를 여러 개 가진 기기 하나(IPv6 ULA 임시 주소 등)가 서비스 포트의 자리를 채울 수 있습니다. "같은 집 네트워크"는 저장된 사설 주소가 이 PC에 있는지로만 판단하므로, 다른 네트워크에서 같은 주소를 받으면 그곳에서도 받습니다(네트워크 식별에 묶는 기능은 소유자 결정 대기, [NETWORK.md](docs/NETWORK.md))
