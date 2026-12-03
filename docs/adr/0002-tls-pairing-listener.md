# ADR-0002: TLS 정책과 분리된 페어링 listener

- 상태: 채택 · 2026-12-01
- 결정:
  1. 서비스 listener는 rustls `WebPkiClientVerifier`(Device CA 루트)로 **클라이언트 인증서 필수** — 없으면 handshake 실패. 이후 애플리케이션 계층에서 deviceId 등록·폐기·serial·만료를 매 요청 재확인.
  2. 페어링은 PC 조작으로만 열리는 **별도 포트·별도 ServerConfig·별도 Router**(`/pair/v1/*`만). 120초 또는 성공/5회 실패 시 종료. 서비스 handler 코드를 공유하지 않는다.
  3. 서버 TLS 신원 키와 Device CA 키는 별도 키.
  4. TLS 1.3 only, session resumption(stateful cache·ticket) 비활성, 0-RTT 금지 — 폐기된 기기가 재개로 복귀하는 경로 제거.
  5. pin = `sha256(SPKI DER)` — 인증서 재발급(같은 키) 시 pin 유지, 키 교체 시 기존 키 서명 교체 또는 재페어링.
- 대안 검토: 같은 포트에서 `allow_unauthenticated` 후 라우팅 분기 — 실수로 서비스 handler에 무인증 진입할 위험이 커서 기각.
- 검증: SEC-AUTH-01, SEC-PAIR-*, SEC-REVOKE-03 (`SECURITY_TEST_RESULTS.md`).
