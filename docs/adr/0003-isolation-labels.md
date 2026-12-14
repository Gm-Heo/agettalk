# ADR-0003: Isolation label policy

- Status: Accepted · 2026-12-01 · **Updated 2026-12-07 (AI-D10, see "Update" below)**
- Decision: Until real OS/container/VM boundaries are applied and the escape tests (SEC-ISO-*) pass, do not use the "Restricted" / "Workspace" labels in the UI, documents, or homepage. Currently provided levels:
  - **Working folder designation**: only sets cwd. The UI states that this is not isolation.
  - **Full Access (user permissions)**: enabled directly on the PC, with a warning shown.
  - **Shell profile (high-risk)**: runs PowerShell/bash/zsh directly; enabled directly on the PC.
- Running as administrator/root is prohibited. Do not silently fall back to Full Access when isolation is not possible.
- Candidates (Phase 4 evaluation): Windows AppContainer + Restricted Token + Job Object, macOS sandbox-exec (non-recommended API) / separate user, Linux bubblewrap/Landlock, Docker/VM.

## Update (2026-12-07, AI-D10) — Status: Accepted

Source: `docs/design/ai-cli-rooms.md` §0 AI-D10, §8. Owner decision (2026-12-07): AI-D1~D15 proceed with the recommended options.

- **Decision:** Until actual isolation implementation (OS, container, or VM boundary) and escape tests (SEC-ISO-*) exist, do not use the Restricted, Workspace, or Full distinctions. The display is consolidated into one label: "Working folder designation (not isolation, user account permissions)". Working folder designation and Full Access currently behave identically (both run under this PC's user account permissions, differing only in cwd), so they are merged into one level. The "Full Access (user permissions)" item under "Currently provided levels" above is replaced by this single label rather than being a separate level. The profile's `access` value is just one: `workdir`.
- **Display scope:** Do not use "Restricted", "Workspace", "restricted mode", "isolated", or "sandbox" anywhere: PC GUI, CLI, mobile, documents, or homepage. Fixed by a test (SEC-ISO-LABEL: zero banned words in `admin-view/src/text.rs` and the mobile text files).
- **Retained:** Shell profiles are separately marked as high-risk and enabled only on the PC. Running as administrator/root is prohibited. Do not quietly switch to another mode on the grounds that isolation is impossible.
- **Follow-up:** Implementation of F1~F6 (AppContainer, Restricted Token, bubblewrap·Landlock, macOS separate user, Docker·VM) is separate design work; once it passes the tests, this ADR will be updated again to introduce the level names.
