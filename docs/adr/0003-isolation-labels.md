# ADR-0003: 격리 라벨 정책

- 상태: 채택 · 2026-12-01
- 결정: 실제 OS/컨테이너/VM 경계가 적용되고 탈출 테스트(SEC-ISO-*)를 통과하기 전까지 "Restricted"/"Workspace" 라벨을 UI·문서·홈페이지에 쓰지 않는다. 현재 제공 등급:
  - **작업 폴더 지정**: cwd만 설정. 격리 아님을 UI에 명시.
  - **Full Access (사용자 권한)**: PC에서 직접 활성화, 경고 표시.
  - **셸 프로필 (고위험)**: PowerShell/bash/zsh 자체 실행, PC 직접 활성화.
- 관리자/root 실행 금지. 격리 불가 시 Full Access로 자동 fallback 금지.
- 후보(Phase 4 평가): Windows AppContainer + Restricted Token + Job Object, macOS sandbox-exec(비권장 API)/별도 사용자, Linux bubblewrap/Landlock, Docker/VM.
