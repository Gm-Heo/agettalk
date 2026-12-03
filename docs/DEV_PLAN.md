# AGETTALK 개발 계획

기준: `AGETTALK_CLAUDE_CODE_REQUEST.md` v2.0. 보안 게이트(G0–G5)가 Phase보다 우선한다. 게이트를 통과하지 못한 기능은 외부 노출하지 않는다.

| Phase | 작업 | 의존성 | 완료 기준 (게이트) |
|---|---|---|---|
| 0 기술 검증 | Windows ConPTY / macOS·Linux PTY 유지, vt100 변환, 한글/UTF-8 분할, Rust TLS 1.3 mTLS 서버, Flutter mTLS + 하드웨어 키 PoC, 외부망 직접 연결 | — | **G0**: loopback 전용. PoC별 성공/실패와 제약을 ADR에 기록 |
| 1 보안 연결 | Daemon, 서버/CA 키 분리, QR 페어링(별도 listener), 기기 등록·폐기, mTLS, 활성 연결 차단, WS 프로토콜, Admin IPC, egui GUI(페어링 승인·기기 관리·긴급 차단) | Phase 0 TLS | **G1**: SEC-AUTH-*, SEC-PAIR-*, SEC-REVOKE-* 통과 |
| 2 CLI 메신저 | 실행 프로필 + PC 승인 digest, 방 생성 상태 기계, PTY 세션, Universal Parser, 스트리밍, 저장(SQLCipher), 재접속 sync | G1 | **G2**: SEC-AUTHZ-*, SEC-PROF-*, SEC-PROC-* 통과 |
| 3 승인 | Approval/Interaction engine, verified/detected 구분, 1회 소비, 기기 키 challenge 서명 | Phase 2 | **G3**: SEC-APPR-*, SEC-REPLAY-*, SEC-CONV-* 통과 |
| 4 권한·PC 제어 | 실제 격리 평가(AppContainer/sandbox/컨테이너), 파일 전송, PC 상태, 감사 로그, 긴급 차단 | G3 | **G4**: SEC-DOS-*, SEC-FILE-*, SEC-EMERG-*, 실제 외부 네트워크 테스트 통과 후에만 외부 바인드 활성 허용 |
| 5 상용화 | MSI/EXE·DMG/PKG·deb/rpm+systemd, 코드 서명, 서명 업데이트, 홈페이지 배포, cargo-audit/deny, 독립 보안 검토 | G4 | **G5**: `RELEASE_CHECKLIST.md` 전 항목 |

## 현재 진행 상태

진행 현황은 `docs/security/SECURITY_TEST_RESULTS.md`와 단계별 보고(구현 완료 / 실제 검증 완료 / 미검증 / 차단됨 / 알려진 한계)에 기록한다.

## 외부 영향 작업 (소유자 명시 승인 필요)

공인 포트 개방, 공개 배포, 코드 서명 인증서·스토어 계정, 업데이트 서명키 생성, 패키지 식별자 `io.initl.agettalk` 소유권 확인 — 이 계획서는 이 작업들의 승인이 아니다.
