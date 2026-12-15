# Agent browser design (summary of the final decisions)

2026-12-15 · Owner-approved design; this file records the final decisions and what is built so far. Rounds 1–3 (this
change) built only the core: crate `crates/bridge-browser` (origin rule, CDP pipe transport, Edge launch,
redaction), a Job Object / parent-death helper in `bridge-os`, and four build gates in
`bridge-rooms/src/features.rs`, all **off**. The daemon's browser manager, the MCP tools, the credential store,
the navigation lock, the phone approval and the live view come in later rounds. `THREAT_MODEL.md` is not updated
yet.

## 1. What it is

AI agents in a room get browser tools over the Bridge's local MCP server. The browser is the **system Microsoft
Edge**, started by the Bridge as a headless child process and driven by the Chrome DevTools Protocol (CDP) over a
pipe (no debugging port, no WebSocket). Each lane gets its own **in-memory browser context** (no shared cookies,
nothing written to a profile on disk beyond the throwaway `--user-data-dir`). Site passwords are typed by the
Bridge, never shown to the agent.

## 2. Final decisions

| # | Decision |
|---|---|
| B1 | System Edge only, at its install location (`Program Files\Microsoft\Edge\Application\msedge.exe`; macOS `/Applications/Microsoft Edge.app`; Linux `/opt/microsoft/msedge/msedge`). Held open and hashed by `bridge_os::exe_identity` from the check until the start, and the running image is compared by file ID. Version floor: Chromium major ≥ 120 (`Browser.getVersion`). |
| B2 | Transport: `--remote-debugging-pipe`. Windows: `--remote-debugging-io-pipes=<read>,<write>` with two anonymous pipes, `CreateProcessW` with `EXTENDED_STARTUPINFO_PRESENT` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (only the two child ends inherited), `CREATE_SUSPENDED \| CREATE_NO_WINDOW`; the child is assigned to a `KILL_ON_JOB_CLOSE` Job Object **before** `ResumeThread`; child ends closed in the parent. Unix: fd 3/4 via `dup2` in `pre_exec`, own process group, Linux `PR_SET_PDEATHSIG`. Messages are JSON ended by `\0`; every call has a timeout, the first reply 20 s. |
| B3 | Flags: `--headless=new --no-first-run --no-default-browser-check --disable-extensions --disable-background-networking --disable-sync --disable-component-update --disable-component-extensions-with-background-pages --window-size=1280,720`, `--edge-skip-compat-layer-relaunch` (Windows), a temporary `--user-data-dir` in the Bridge data folder. **The Chromium sandbox is never disabled** (a test asserts no `sandbox` switch). |
| B4 | User agent: `Emulation.setUserAgentOverride` without `HeadlessEdg`/`HeadlessChrome`, with Edge client-hint brands. |
| B5 | No RAM caps (owner, 2026-12-15): no lane/tab/job memory limit and no refusal on low free RAM. **Idle shutdown stays**: a context closes 5 min after its last use, the browser 1 min after its last context. The browser dies with the Bridge (Job Object / parent death / pipe close). |
| B6 | `fill_credential`: the agent focuses the field; the Bridge checks and types the sealed value (`Input.insertText`, built in a wiped buffer, never logged) and returns only "done". Checks: page origin matches the entry exactly (`origin.rs`), https with a valid certificate, main frame only, a visible `password`/text input under a hit test at its centre, field type. |
| B7 | Origin rule: exact `(scheme, ASCII host, port)` after WHATWG parsing (IDNA → punycode, lower case, one trailing dot removed); user info refused; https only for entries. **Wildcard per entry allowed**: `https://*.example.com` matches strict subdomains only (never `example.com` itself), same port. A wildcard over a public suffix (`*.com`, `*.co.kr`, `*.github.io`) is refused. Punycode hosts show a warning with the Unicode form; mixed scripts a stronger one. |
| B8 | After a credential fill the tab gets a **navigation lock** (Fetch interception of `Document` requests): main-frame navigations to other origins fail until the owner allows them. |
| B9 | **JS evaluation and copy/paste are allowed** (owner, 2026-12-15). So every text returned to an agent (tool results, evaluation results, clipboard, page text, accessibility tree) passes the value scan of `redact.rs`. |
| B10 | Phone approval of a fill, remembered **up to 30 days** per (site entry, agent profile). |
| B11 | Live view needs only the room's `view` permission (gate `browser_live_view`); remote input is a separate gate (`browser_remote_control`). |
| B12 | Gates (`features.rs`): `mcp_browser` (needs `mcp_server`), `browser_credentials` (needs `mcp_browser`), `browser_live_view` (needs `mcp_browser`), `browser_remote_control` (needs `browser_live_view`). Build gate `false`, owner switch default off. |

## 3. Public suffix check (wildcards)

No live Public Suffix List is downloaded or bundled. `origin::is_public_suffix` refuses a wildcard base that is
(a) a single label, (b) in a small embedded list of common multi-label suffixes (Korean second levels and regional
names, some other ccTLD second levels, and common private hosting suffixes such as `github.io`, `herokuapp.com`,
`azurewebsites.net`, `cloudfront.net`, `vercel.app`), or (c) a generic second level under a two-letter country
code (`co.`, `com.`, `or.`, `ne.`, `ac.`, `go.`, `gov.`, `edu.`, `org.`, `net.`, ...). The list is incomplete
by nature: a suffix missing from it only means a too-wide wildcard can be saved, and the PC shows the pattern
before saving. Refusing a legitimate `*.example.co` style name is fail-safe (the owner adds exact entries).

## 4. Residual risks (open)

1. **JS + clipboard allowed → the value scan has limits.** `redact.rs` masks the value, its ASCII case changes,
   reversal, JSON escaping, URL/percent encoding, hex, and Base64 (both alphabets, all three alignments inside
   longer text). It does **not** catch any other transform (XOR, char codes, splitting, compression,
   encryption, one character per call), a case change of non-ASCII letters, or the value rendered as text in a
   **screenshot or the live view**. Worse, page JavaScript run by the agent can read `input.value` and send it to
   any server with `fetch`/`sendBeacon`/WebSocket: the navigation lock covers only main-frame documents. A later
   round should consider blocking cross-origin subresource requests in a tab after a fill; until then, a filled
   credential must be treated as readable by the agent that asked for the fill.
2. **Wildcard subdomain takeover.** `*.example.com` trusts every present and future subdomain: a dangling DNS
   record (an expired cloud app, a deleted bucket) or a user-content subdomain lets a third party receive the
   password. The public suffix check stops only the obvious cases. The PC should warn on every wildcard save.
3. **Headless detection.** Removing `HeadlessEdg` from the UA and hints does not hide headless mode from
   fingerprinting (`navigator.webdriver`, missing plugins, GPU and window metrics). Sites may refuse or
   challenge the login; this is accepted, no stealth patches are applied.
4. **Handle inheritance window (Windows).** The two child-side pipe ends are inheritable for the duration of one
   `CreateProcessW` call. Another Bridge thread calling `CreateProcessW` with `bInheritHandles` and no handle list
   in that window (e.g. `std::process::Command`) would inherit them and could read CDP traffic, including a fill.
   A process-wide spawn lock shared with the other spawners would close it (later round).
5. **No Authenticode check yet.** `msedge.exe` is trusted by location (`Program Files`, admin-writable), the hold
   without write sharing, and the file ID of the running image. A `WinVerifyTrust` check of the Microsoft signer
   is a TODO in `launch.rs`.
6. **Linux `PR_SET_PDEATHSIG` follows the spawning thread.** `launch` must be called from a long-lived thread
   (a Tokio worker, not `spawn_blocking`), or the browser dies early (fails closed). macOS relies on the pipe
   closing and the process-group kill on drop.
7. **Unix code not compiled here.** `launch/unix.rs` and `bridge_os::parent_death` were written without a Unix
   target on the development machine; they must be checked on a Mac/Linux host before the gate opens.

## 5. Verification so far

- Unit tests: `cargo test -p bridge-browser --lib` (origin, redaction, CDP framing and a fake browser on in-memory
  pipes, launch flags, quoting), `cargo test -p bridge-os --lib` (Job Object kills its child on drop and on
  terminate), `cargo test -p bridge-rooms --lib features`.
- Manual, opt-in: `cargo test -p bridge-browser --test edge_live -- --ignored` starts the real system Edge,
  navigates to a `data:` page, takes a JPEG and a PNG screenshot, checks the page UA has no `Headless`, and checks
  that dropping the handle kills the process.
