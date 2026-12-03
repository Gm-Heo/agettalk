# ADR-0001: Rust Native Bridge (Node.js/Electron 폐기)

- 상태: 채택 · 2026-12-01
- 결정: Bridge는 Rust(Tokio, Axum, rustls, portable-pty, vt100) Cargo workspace. Desktop GUI는 egui, Daemon과 분리(Admin IPC). Node.js는 홈페이지 빌드 도구로만 사용하며 Bridge 설치물에 포함하지 않는다.
- 근거: 단일 네이티브 바이너리 배포, 런타임 공급망 축소, rustls로 TLS 1.3/mTLS 세부 제어(resumption 비활성 등).
- 한계: Rust 사용은 보안 보장이 아니다. CLI 자체 동작은 통제하지 못한다.
- 대안: Tauri — GUI 전용으로만 허용, Daemon은 Tauri 비의존.
