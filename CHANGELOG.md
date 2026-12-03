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
- 공식 홈페이지는 별도 저장소에서 관리(다운로드는 이 저장소의 GitHub Releases로 연결)
- 설계 문서, 프로토콜 명세, 위협 모델, ADR, 보안 요구사항과 시험 결과
- 패치한 외부 crate: libsqlite3-sys, mysql_async, tokio-postgres, postgres-protocol, oracledb
- 저장소 공개 준비: MIT OR Apache-2.0 라이선스, README, CONTRIBUTING, SECURITY, 이슈/PR 템플릿, CI 초안

### Known limitations

- Windows에서만 Bridge가 시작됩니다. macOS, Linux는 미검증
- iOS는 한 번도 빌드하지 않았고, Android 실기기와 실제 SSH/DB 서버 시험이 없습니다
- 모든 빌드는 미서명 개발 빌드이며 자동 업데이트는 없습니다
