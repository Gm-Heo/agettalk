# 변경 이력

형식은 [Keep a Changelog](https://keepachangelog.com/ko/1.1.0/)를 따르고, 버전은 [SemVer](https://semver.org/lang/ko/)를
따릅니다. English: unreleased work is summarized below; nothing has been published yet.

## [Unreleased]

출시 전(0.1.0 준비 중). 공개 릴리스 없음, 독립 보안 검토 없음. 검증 범위는
[SECURITY_TEST_RESULTS](docs/security/SECURITY_TEST_RESULTS.md)를 보세요.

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

### Known limitations

- Windows에서만 Bridge가 시작됩니다. macOS, Linux는 미검증
- iOS는 한 번도 빌드하지 않았고, Android 실기기와 실제 SSH/DB 서버 시험이 없습니다
- 모든 빌드는 미서명 개발 빌드이며 자동 업데이트는 없습니다
- 같은 네트워크 접속: 출발지별 한도는 IP 주소 하나 단위라, 주소를 여러 개 가진 기기 하나(IPv6 ULA 임시 주소 등)가 서비스 포트의 자리를 채울 수 있습니다. "같은 집 네트워크"는 저장된 사설 주소가 이 PC에 있는지로만 판단하므로, 다른 네트워크에서 같은 주소를 받으면 그곳에서도 받습니다(네트워크 식별에 묶는 기능은 소유자 결정 대기, [NETWORK.md](docs/NETWORK.md))
