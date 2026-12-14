# ADR-0001: Rust Native Bridge (Node.js/Electron discarded)

- Status: Accepted · 2026-12-01
- Decision: The Bridge is a Rust Cargo workspace (Tokio, Axum, rustls, portable-pty, vt100). The desktop GUI uses egui and is separate from the Daemon (Admin IPC). Node.js is used only as the homepage build tool and is not included in the Bridge installation.
- Rationale: single native binary distribution, reduced runtime supply chain, fine-grained TLS 1.3/mTLS control with rustls (e.g. resumption disabled).
- Limitation: Using Rust is not a security guarantee. It does not control the CLI's own behavior.
- Alternative: Tauri — allowed only for the GUI; the Daemon does not depend on Tauri.
