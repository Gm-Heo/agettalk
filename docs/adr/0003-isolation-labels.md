# ADR-0003: 격리 라벨 정책

- 상태: 채택 · 2026-12-01 · **갱신 2026-12-07 (AI-D10, 아래 "갱신")**
- 결정: 실제 OS/컨테이너/VM 경계가 적용되고 탈출 테스트(SEC-ISO-*)를 통과하기 전까지 "Restricted"/"Workspace" 라벨을 UI·문서·홈페이지에 쓰지 않는다. 현재 제공 등급:
  - **작업 폴더 지정**: cwd만 설정. 격리 아님을 UI에 명시.
  - **Full Access (사용자 권한)**: PC에서 직접 활성화, 경고 표시.
  - **셸 프로필 (고위험)**: PowerShell/bash/zsh 자체 실행, PC 직접 활성화.
- 관리자/root 실행 금지. 격리 불가 시 Full Access로 자동 fallback 금지.
- 후보(Phase 4 평가): Windows AppContainer + Restricted Token + Job Object, macOS sandbox-exec(비권장 API)/별도 사용자, Linux bubblewrap/Landlock, Docker/VM.

## 갱신 (2026-12-07, AI-D10) — 상태: 채택

출처: `docs/design/ai-cli-rooms.md` §0 AI-D10, §8. 소유자 결정(2026-12-07): AI-D1~D15는 권장안으로 진행.

- **결정:** 실제 격리 구현(OS·컨테이너·VM 경계)과 탈출 시험(SEC-ISO-*)이 생기기 전에는 Restricted·Workspace·Full 구분을 쓰지 않는다. 표시는 **"작업 폴더 지정(격리 아님, 사용자 계정 권한)"** 하나로 통합한다. 작업 폴더 지정과 Full Access는 지금 실제 동작이 같으므로(둘 다 이 PC 사용자 계정 권한으로 실행, cwd만 다름) 한 등급으로 합친다. 위 "현재 제공 등급" 중 "Full Access (사용자 권한)"은 별도 등급이 아니라 이 하나의 표시로 대체된다. 프로필의 `access` 값은 `workdir` 하나다.
- **표시 범위:** PC GUI, CLI, 모바일, 문서, 홈페이지 어디에도 "Restricted", "Workspace", "제한 모드", "격리됨", "샌드박스"를 쓰지 않는다. 시험으로 고정한다(SEC-ISO-LABEL: `admin-view/src/text.rs`와 모바일 문구 파일에 금지어 0건).
- **유지:** 셸 프로필은 고위험으로 따로 표시하고 PC에서만 켠다. 관리자/root 실행 금지. 격리할 수 없다고 다른 모드로 몰래 바꾸지 않는다.
- **후속:** F1~F6(AppContainer, Restricted Token, bubblewrap·Landlock, macOS 별도 사용자, Docker·VM) 구현은 별도 설계이며, 그것이 시험을 통과하면 이 ADR을 다시 갱신해 등급 이름을 도입한다.
