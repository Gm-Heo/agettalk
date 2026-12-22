# Agent browser design (summary of the final decisions)

2026-12-15 · Owner-approved design; this file records the final decisions and what is built so far. Steps 1–3
built the core: crate `crates/bridge-browser` (origin rule, CDP pipe transport, Edge launch, redaction), a Job
Object / parent-death helper in `bridge-os`, and four build gates in `bridge-rooms/src/features.rs`, three of them **on** in this build (owner decision 2026-12-16; remote control stays off, not built). Owner switches default off.
Step 4 added the request policy (`policy.rs`), a start with no inheritable handle, the profile flag `mcp.browser`, the
daemon's browser manager (`crates/bridge-daemon/src/browser/`) and the MCP `browser_*` tools (§5). Step 5 added
saved logins: the sealed store, the PC screen and CLI, the approve-v1 kind `browser.credential`, and
`browser_fill_credential` (§7). The live view and the phone's approval card came in later steps.
**Owner decisions 2026-12-17 (§7.1) override parts of this file**: browser on in one step, no phone approval of a
fill, no per-site agent list, the CLI's own browser plugin off in browser lanes, **one browser context per chat
room, shared by its agents** (§4).

## 1. What it is

AI agents in a room get browser tools over the Bridge's local MCP server. The browser is the **system Microsoft
Edge**, started by the Bridge as a headless child process (a second, visible one for the sites marked "창을 띄워 열기", §11) and driven by the Chrome DevTools Protocol (CDP) over a
pipe (no debugging port, no WebSocket). Each chat room gets one **in-memory browser context**, shared by all its
agents (owner decision 2026-12-17: one agent signs in, another goes on from the same page; rooms never share
cookies), nothing written to a profile on disk beyond the throwaway `--user-data-dir`. Site passwords are typed by the
Bridge, never shown to the agent.

## 2. Final decisions

| # | Decision |
|---|---|
| B1 | System Edge only, at its install location (`Program Files\Microsoft\Edge\Application\msedge.exe`; macOS `/Applications/Microsoft Edge.app`; Linux `/opt/microsoft/msedge/msedge`). Held open and hashed by `bridge_os::exe_identity` from the check until the start, and the running image is compared by file ID. Version floor: Chromium major ≥ 120 (`Browser.getVersion`). |
| B2 | Transport: `--remote-debugging-pipe`. Windows: `--remote-debugging-io-pipes=<read>,<write>` with two anonymous pipes, `CreateProcessW` with `EXTENDED_STARTUPINFO_PRESENT` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (only the two child ends inherited), `CREATE_SUSPENDED \| CREATE_NO_WINDOW`; the child is assigned to a `KILL_ON_JOB_CLOSE` Job Object **before** `ResumeThread`; child ends closed in the parent. Unix: fd 3/4 via `dup2` in `pre_exec`, own process group, Linux `PR_SET_PDEATHSIG`. Messages are JSON ended by `\0`; every call has a timeout, the first reply 20 s. |
| B3 | Flags: `--headless=new --no-first-run --no-default-browser-check --disable-extensions --disable-background-networking --disable-sync --disable-component-update --disable-component-extensions-with-background-pages --window-size=1280,720`, `--edge-skip-compat-layer-relaunch` (Windows), a temporary `--user-data-dir` in the Bridge data folder. **The Chromium sandbox is never disabled** (a test asserts no `sandbox` switch). |
| B4 | User agent: `Emulation.setUserAgentOverride` without `HeadlessEdg`/`HeadlessChrome`, with Edge client-hint brands. |
| B5 | No RAM caps (owner, 2026-12-15): no lane/tab/job memory limit and no refusal on low free RAM. **Idle shutdown stays**: a context closes 10 min after its last use (owner 2026-12-17), the browser 1 min after its last context. The browser dies with the Bridge (Job Object / parent death / pipe close). |
| B6 | `fill_credential`: the agent focuses the field; the Bridge checks and types the sealed value (`Input.insertText`, built in a wiped buffer, never logged) and returns only "done". Checks: page origin matches the entry exactly (`origin.rs`), https with a valid certificate, main frame only, a visible `password`/text input under a hit test at its centre, field type. |
| B7 | Origin rule: exact `(scheme, ASCII host, port)` after WHATWG parsing (IDNA → punycode, lower case, one trailing dot removed); user info refused; https only for entries. **Wildcard per entry allowed**: `https://*.example.com` matches strict subdomains only (never `example.com` itself), same port. A wildcard over a public suffix (`*.com`, `*.co.kr`, `*.github.io`) is refused. Punycode hosts show a warning with the Unicode form; mixed scripts a stronger one. |
| B8 | After a credential fill the **context** is locked (owner, 2026-12-15): every http(s) request of every type (page, frame, script, image, `fetch`, XHR, form post, beacon) must go to an origin of the filled site entry or of its `alsoAllowOrigins` list, or it fails (`policy::decide_request`, applied to each `Fetch.requestPaused` on all resource types). `data:`/`blob:` subresources stay allowed. |
| B9 | **JS evaluation and copy/paste are allowed** (owner, 2026-12-15). So every text returned to an agent (tool results, evaluation results, page text, accessibility tree) passes the value scan of `redact.rs`. Step 4: JavaScript is the tool `browser_script` (no tool name may hold `eval`, SEC-MCP-07). There is no clipboard tool, and `browser_press_key` refuses Ctrl/Meta+C/X/V (`browser.clipboard_refused`): headless Edge uses the PC's own clipboard, so a paste would hand the owner's clipboard to the page. Ctrl+A is allowed. |
| B10 | ~~Phone approval of a fill, remembered up to 30 days per (site entry, agent profile).~~ **Removed (owner, 2026-12-17, §7.1)**: no phone approval; any agent whose profile has the browser may fill any saved site. |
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
   a server. After a fill, every http(s) request of the context is held to the filled site (B8), so that path
   needs the site itself (or an `alsoAllowOrigins` entry) to receive it. WebSocket and WebRTC traffic is not
   seen by CDP `Fetch`; it goes through the egress proxy (item 7). **Step 5: each context has its own proxy**
   (`Target.createBrowserContext{proxyServer}`) with a `ContextLock`: after a fill it refuses every new
   connection (WebSocket, EventSource, preconnect included) to an origin outside the filled site and its
   `alsoAllowOrigins`, and cuts the open ones that are outside. A filled credential must still be treated as
   readable by the agent that asked for the fill (it can read `input.value` and send it to the site itself).
2. **Wildcard subdomain takeover.** `*.example.com` trusts every present and future subdomain: a dangling DNS
   record (an expired cloud app, a deleted bucket) or a user-content subdomain lets a third party receive the
   password. The public suffix check stops only the obvious cases. The PC should warn on every wildcard save.
3. **Headless detection.** Removing `HeadlessEdg` from the UA and hints does not hide headless mode from
   fingerprinting (`navigator.webdriver`, missing plugins, GPU and window metrics). Sites may refuse or
   challenge the login; this is accepted, no stealth patches are applied.
4. **Handle inheritance: closed (Windows).** No handle is ever inheritable: the child is created suspended with
   `bInheritHandles = FALSE`, the two pipe ends are duplicated into it, and their values are written over a
   fixed-width placeholder in its command line before it runs (`launch/windows.rs`). Its environment is an
   explicit minimal block (system folders, `PATH`, `TEMP`/`TMP` in the profile folder). The earlier spawn lock
   is gone.
5. **No Authenticode check yet.** `msedge.exe` is trusted by location (`Program Files`, admin-writable), the hold
   without write sharing, and the file ID of the running image. A `WinVerifyTrust` check of the Microsoft signer
   is a TODO in `launch.rs`.
6. **Linux `PR_SET_PDEATHSIG` follows the spawning thread.** `launch` must be called from a long-lived thread
   (a Tokio worker, not `spawn_blocking`), or the browser dies early (fails closed). macOS relies on the pipe
   closing and the process-group kill on drop.
7. **Egress proxy (closed: names resolving to private addresses, WebSocket, WebRTC, preconnects).** Every
   connection of the browser goes through `bridge_browser::proxy` (`--proxy-server=http://127.0.0.1:<random
   port>`, `--proxy-bypass-list=<-loopback>`, `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`). It
   resolves each name itself, refuses the connection if any address is not public (`policy::is_private_ip`:
   loopback, RFC 1918, link-local, CGNAT, 192.0.0.0/24, 198.18/15, multicast, 240/4, IPv6 ULA, site-local,
   multicast, documentation, and the IPv4 inside mapped, NAT64 and 6to4 addresses) or the name is local,
   unless the owner listed that host and port; connects to the address it checked (no second lookup), never
   to itself, and answers every proxied http request with `Connection: close` (no reuse for another host).
   Residual: no per-launch credential (any local process can use the proxy port while it runs; it only lets
   through what the browser may reach anyway); UDP WebRTC is disabled rather than checked. The after-fill lock
   applies to proxied connections since step 5 (item 1); `proxyServer` per context must keep working in new
   Edge versions (the live test checks it).
8. **Screenshots are not scanned.** A filled user name (or any value the page shows as text) can be read from a
   `browser_screenshot`. Step 5: once a context has a fill (or the page has a password input), the screenshot is
   a PNG with every main-frame `input[type=password]` box painted over (`bridge_browser::mask`). Password inputs
   inside frames are not masked; a user name shown as page text is not.
9. **Popups, frames and workers are policed, not refused.** Every new target is paused at start
   (`waitForDebuggerOnStart`, browser level with an explicit filter, and again inside every page, frame and
   worker session, so nested workers are paused too) until its `Fetch` interception is on; only `page`,
   `iframe`, `worker`, `shared_worker` and `service_worker` run, any other kind stays paused; one whose set-up
   fails is closed (pages) or left paused. Checked against the real Edge (`tests/browser_live.rs`): popups to an
   unlisted origin never connect, a nested dedicated worker runs and its fetch obeys the after-fill lock, a
   redirect hop is refused. A dedicated worker has no `Fetch` domain in Edge 159 (`Fetch.enable` is not found); its requests are
   paused by its owner frame's interception, which the live test checks (nested worker fetch after a fill). A
   same-origin popup opened by a click is reported about 5 s late by Edge (the click returns after it); it is still
   paused and policed.
11. **Clipboard.** Ctrl/Meta+C/X/V, Shift+Delete and Ctrl/Shift+Insert are refused as keys; `clipboard-read` and
   `clipboard-write` are denied per context (`Browser.setPermission`). Page script can still call
   `document.execCommand('copy')` after a user-like gesture from `browser_click`.
12. **Huge page values.** A CDP frame over 64 MiB is skipped, not buffered: its call fails
   (`the page produced too much data`) and the connection stays up. A closed connection marks the browser dead;
   the manager kills it at once and the next call starts a fresh one. Page text is masked first and then cut to
   48 KiB for the agent.
10. **Unix code not compiled here.** `launch/unix.rs` and `bridge_os::parent_death` were written without a Unix
   target on the development machine; they must be checked on a Mac/Linux host before the gate opens.

## 5. Step 4: daemon manager and MCP tools

- **Profile flag** `mcp.browser` (`McpAccess::browser`, stored as `"browser": true` only when set, wire
  `AiMcpAccess.browser` optional, CLI `--mcp browser`): **inside the digest**, turning it on needs `재승인`
  (`mcp_level` 2 > 1), turning it off is a tightening. A run token gets the `browser_*` tools only for such a
  profile and only while `mcp_server` + `mcp_browser` are in effect (`mcp_cred::allowed_tools`). Every browser
  tool is `run_only`: a static token never gets one.
- **Tools** (closed schemas, no identity or path field): `browser_navigate`, `browser_history`,
  `browser_snapshot` (`a11y` with element refs `n<backendNodeId>`, or `text`), `browser_screenshot` (MCP image
  content, JPEG 1280x720), `browser_click` (ref or x/y), `browser_focus`, `browser_type`, `browser_press_key`,
  `browser_scroll`, `browser_select`, `browser_wait`, `browser_tabs` (at most 8), `browser_close`,
  `browser_list_sites` (empty until the credential store exists), `browser_script`. Read-only (not refused by
  the emergency lock's mutating check, though every tool is refused while locked): snapshot, screenshot, wait,
  list_sites. The audit stays the one `tool_called` entry.
- **URL rules** (`policy.rs`): https pages; http and loopback/private/link-local/local names only for origins the
  owner listed (none yet); `file:`, `data:`, `javascript:`, `blob:`, `chrome:`, `edge:`, `devtools:`,
  `view-source:` refused as pages; user info refused. Checked before a navigation and for every request the
  browser makes (redirects, links, subresources). Downloads denied; no permission granted; dialogs dismissed.
- **Lifetime** (`browser/manager.rs`): one browser started by the first call that needs it (as its own task, so a
  slow start only times out that call), a fresh `profile-<random>` folder under `<data>/browser` (older ones are
  removed first); **one in-memory context per chat room** (owner decision 2026-12-17, replacing one per
  `(lane room, session)`): every agent of the room uses the same tabs, cookies and logins; rooms never share; a
  lane the rooms map to no chat room keeps its session's own. Calls run one at a time in arrival order whichever
  agent made them, `driver` None/Agent/Human is the context's (Human: the owner controls it from the phone, §8 "Remote control"; an agent call then answers `browser.human_driving`). Every call
  needs the caller's own live lane token, looked at before the call, again when its turn in the queue comes, and
  before the result is handed out (and before a fill types): a session that lost its token never acts on the room's
  context, a call queued before included. A room's context closes when **no live lane session of the room whose
  token has the browser tools** remains while `mcp_server` and `mcp_browser` are on: checked on each
  `LaneSessionsEnded` (called by `McpCred` after its lock is released; the check runs on a task) and on every
  15 s tick, so one session ending, a restart, a profile or agent revocation leave it to the others, while room
  deletion, the last lane ending, MCP off and the `mcp_browser` switch going off close it. A **device revocation
  closes every context** (fail closed: that device may have driven any agent of the rooms it could write to, so
  the logins made meanwhile go too). Also after 10 min without a call, and on `browser_close` by any agent of the
  room; the browser exits 1 min after its last context. Emergency lock and Bridge exit: killed at once, profile
  folder removed. Every call ends within 8 s (`browser.timeout`). Page text (snapshot, title, URL, script result,
  tab list) is scanned for values the Bridge typed into that context (the after-fill lock and the value scan are
  the context's, so they hold for every agent of the room) and framed between random nonce markers.
- Built only while the `mcp_browser` build gate is on (on in this build).

## 6. Verification so far

- Unit tests: `cargo test -p bridge-browser --lib` (origin, redaction, CDP framing and a fake browser on in-memory
  pipes, launch flags, quoting), `cargo test -p bridge-os --lib` (Job Object kills its child on drop and on
  terminate), `cargo test -p bridge-rooms --lib features`.
- Manual, opt-in: `cargo test -p bridge-browser --test edge_live -- --ignored` starts the real system Edge,
  navigates to a `data:` page, takes a JPEG and a PNG screenshot, checks the page UA has no `Headless`, and checks
  that dropping the handle kills the process.
- Step 4 unit tests: `bridge-browser` `policy` (scheme, host, after-fill decisions), `bridge-browser` `launch::windows` (pipe argument width, environment block),
  `bridge-browser` `proxy` (targets, a real proxied round trip, `Connection: close`), `cdp` (an oversized frame is
  skipped), `bridge-rooms` `exec_profile` (the flag is inside the digest only when set), `bridge-storage`
  `exec_profiles`, `bridge-admin` (`AiMcpAccess` optional key), `bridge-daemon` `browser::tests` (fake engine:
  lazy start, URL refusals before any start, clipboard keys, idle eviction and browser exit, busy contexts kept,
  emergency kill and profile wipe, lane-end cleanup, human driver, timeout, stop, nonce framing and masking of
  snapshot/script/title, no start after an emergency lock during a start, no immediate retry of a failed start,
  a dead browser killed at once), `mcp::` (tools/list with the switch, naming test, closed schemas, image content),
  `mcp_cred` (browser tools only for browser profiles; every revocation path tells the manager), `rooms::exec`
  (turning the browser on needs the word).
- Live, opt-in: `cargo test -p bridge-daemon --test browser_live -- --ignored --nocapture` drives the real system
  Edge through the MCP tool entry point against local test servers (owner-listed loopback origins): every tool,
  nonce framing and masking, popups, downloads denied, WebSocket/preconnect to an unlisted origin never
  connecting, nested worker and redirect hops, the after-fill lock, human driver, idle exit, kill on drop, no
  leftover `msedge` or profile folder.

## 7. Step 5: saved logins (credentials)

(Phone approval, the device permission and per-site agents were removed on 2026-12-17: see §7.1.)
Built behind the `browser_credentials` build gate (on) and the device permission `browser.credential` (not
granted by default; the owner gives it on the PC device list or `agettalk-admin device permission <id>
browser.credential on`).

- **Store** (`bridge-storage/src/browser.rs`, schema 6): table `browser_site` (id `site-<32 hex>`, label, up to 8
  origin entries, user name and password, allowed agents ≤ 32, flags `headed`, `httpAllowed` (always false from
  the PC), `alsoAllowOrigins` ≤ 8, `tosChecked`, revision, creation time) and `browser_approval` (remembered phone
  approvals, bound to the site id **and revision**, a digest of its origins, the agent id, its profile digest and
  the device; at most 30 days). Rows are sealed like every row (AES-GCM, AAD = store, schema, table, row id);
  `Debug` hides the values; neither table goes into a backup. An edit is compare-and-set on the revision; **any**
  edit (label, origins, `alsoAllowOrigins`, flags, values, agents) drops the site's approvals in the same commit
  (session approvals too: they also bind the revision); the emergency lock drops every approval, and while it is
  on the store itself refuses a new approval or site write (decided under the same lock, so an approval signed
  before the lock and written after it does not get in). Revoking the approving device, or taking
  `browser.credential` from it, drops its approvals in the same commit; a fill also checks that the approving
  device is still active and holds the permission (stored and session approvals).
- **PC only** (admin commands `browserSiteList/Add/Edit/Remove`, `browserApprovalRevoke`; GUI screen
  "저장된 로그인"; CLI `agettalk-admin browser-site list|add|edit|remove|revoke`): the values are typed masked in
  the dialog (`Expect::SiteSecret`, wiped buffers, a new widget id per dialog) and sent once; never shown again.
  A user name or password has **3 characters at least** (`SITE_SECRET_MIN_CHARS`, checked at entry and by the
  daemon's decoder): a shorter value would be masked wherever its characters appear in what the agent reads.
  Origins are checked with `bridge_browser::origin` on both sides (https only, `*.domain` subdomains only, no
  wildcard over a public suffix); punycode hosts are shown in both forms, mixed scripts get a look-alike warning,
  every wildcard a subdomain warning. Saving needs `로그인 저장` typed and the terms checkbox; removing
  `로그인 삭제`. Adding and editing are refused during the emergency lock; removing and revoking are not. Audit:
  `configChanged browserSite=<id> change=added|edited|removed` and `browserCredentialApproval ... by=pc`, never a
  value, a label or an origin.
- **Phone approval**: approve-v1 kind `browser.credential` (PROTOCOL §13.9): `cwd` = `site:<siteId>`, `text` =
  the closed format of `bridge_rooms::browser_cred` (site id, revision, label, each origin ASCII and Unicode, agent
  id, remember scope `session|1d|7d|30d`). Vectors: `browserVectors` in `docs/security/approve-v1-vectors.json`
  (Rust and Dart checked; Kotlin/Swift know the kind but keep it **off**, so they refuse it).
- **Fill** (`browser_fill_credential{site, field}`, `browser/manager.rs`, `cdp_engine.rs`): the page is checked
  **first** against the site's origins (`CredBackend::page_plan`: gate, lock, agent allowed, no approval looked
  at), so the phone is never asked for a fill the page would refuse; then the backend checks that an approval
  holds (else it asks the phone and answers `browser.cred_approval_pending`; one open request per site and agent
  across its runs, and after a rejection the run is not asked again for 60 s), and the page is checked again with
  the approved plan. The page checks run in an isolated world: focused element in the main frame, page origin
  matches an entry, https (or an owner-listed http origin for a site with `httpAllowed`), document loaded
  (`location.href` without its `#fragment` equals the frame tree's URL, so `#/login` routes work) and secure
  context, and for https the tab's `Security.visibleSecurityStateChanged` state is known and `secure`/`neutral`/
  `info` without a certificate error; a visible enabled editable input of the right type (password field for
  the password, text/email/tel for the user name) under a hit test at its centre. Then the context is **locked
  first** (requests and proxied connections), both values are added to the redactor, the field is registered for
  masking (it stays masked even if the insert fails), emptied by a property set (no `select()`, no page handler),
  checked to still be the focused node, and the value is typed with `Input.insertText` and verified by its length.
  **Certificate warnings**: click, focus, type, key, select and script are refused on a tab with a certificate
  error and on the browser's error pages, so the agent can not press through (`thisisunsafe`, "Proceed", the
  page's own controller). **Masking fails closed**: a screenshot is not given when any box can not be computed
  (box model, frame tree, world, script, more than 64 password fields); a filled field gone from the document or
  not rendered needs no box. A live-view frame is dropped likewise (also when its scan ran out of budget). Result: `done`, or one error code (`browser.cred_origin`,
  `browser.cred_insecure`, `browser.cred_loading`, `browser.cred_no_field`, `browser.cred_frame`,
  `browser.cred_hidden`, `browser.cred_field_type`, `browser.cred_readonly`, `browser.cred_changed`,
  `browser.cred_verify`, `browser.cred_failed`, and the backend's `browser.cred_*`). Audit
  `browserCredentialFill site= field= agent= scheme= host= port= ok=` (no value).
- **Not built / residual**: the signed card text does not list `alsoAllowOrigins` (the approval binds the
  revision, so a later change of them ends it, but the phone does not show them at signing); a pending navigation
  is seen only through `readyState` and the URL; between the last focus check and the insert the page's own
  timers could still move the focus (mitigated by lock-first and masking before the insert); session-only
  approvals are not listed on the PC (they end with the run, a lock, a site edit or the device; the phone can
  revoke them); a certificate state of `neutral` (mixed passive content) is accepted.
- **Tests**: `bridge-storage` (no plaintext on disk, AAD binding, compare-and-set, migration 5→6),
  `bridge-rooms` (vectors, closed format, gate), `bridge-daemon` fake-engine fill tests, `bridge-admin` protocol,
  `admin-view` form and dialog, and the ignored live tests `credential_fill_on_the_real_edge` /
  `credential_fill_refuses_a_wrong_origin_on_the_real_edge` / `credential_fill_hash_routes_and_certificate_errors_on_the_real_edge`
  (a self-signed https server: the warning can not be pressed through and nothing is filled on it) in
  `tests/browser_live.rs`; `bridge-browser` proxy test of a body after `100 Continue`.

### 7.1 Owner decisions 2026-12-17 (override the text above where they differ)

Goal: the owner turns the browser on for an agent on the PC, saves a site login, and then only says in an AI room
"log in to site X and look up Y".

1. **Browser on in one step.** The PC agent form has a "브라우저 사용" box (and a "브라우저 켜기…" button on the agent
   card); the CLI is `ai agent model set --profile <id> --mcp browser`. Both send the profile change with
   `mcp.browser = true` through the existing review (`재승인`). Whenever the requested content has the browser
   on and any of the owner switches `mcp_server`, `mcp_browser`, `browser_credentials`, `browser_live_view`
   (never `browser_remote_control`) is built and off, the change is always reviewed (also when the profile had
   the browser already, e.g. a retry, or a profile from before this change) and the daemon turns those switches
   on in the **same confirmed action**: the review lists them (`execModelReview.featuresOn`, "함께 켜지는 기능
   스위치: …", with a line that the switches are global, for every agent), and its digest binds the switches'
   revision and the list (`rooms/exec.rs` `with_review_extra`, `admin/mcp_reg/logic.rs`
   `browser_switches_digest`), so a switch changed between the review and the confirmation gives a new digest
   and nothing is written. After the profile is saved the switches are written by compare-and-set (one retry;
   only the switches the review listed that are still off), audited as `mcpFeatureChanged feature=… on=1
   profile=<id>`, and applied live like a switch change on the MCP screen (the MCP listener opens). The save and
   the switch write run as one detached task (`admin/ai.rs` `browser_task`), so the session's change limit can
   not drop the switch write. If the switches could not be turned on (store error, conflict twice, the
   emergency lock came on) the answer is `execProfileModelSavedSwitchesOff{profileId, featuresOff}`: the GUI and
   the CLI say "프로필은 저장됨, 기능 스위치는 켜지지 않음" and what to do (the MCP screen, or "브라우저 켜기…"
   again). The PC agent card shows "브라우저 켜기…" while the browser is off **or** a switch it needs is off
   (the agent screen reads the MCP status for that). Turning the browser off never turns a switch off.
2. **No phone approval of a fill.** `browser_fill_credential` no longer asks the phone and no longer needs the
   device permission `browser.credential`. The PC no longer offers that permission or the remembered-approval
   list/revoke (GUI and CLI; `device permission <id> browser.credential on|off` is now a usage error). The daemon
   no longer announces the phone capability `browser.credential.v1`, so the phone app hides its card and key
   button; phone `browser.credential.*` commands are answered `not_implemented`.
3. **No per-site agent list.** Any agent whose profile has the browser (and with `browser_credentials` on) may
   use any saved site; `browser_list_sites` lists all of them. Adding or editing a site no longer asks for agents
   (GUI and CLI; the CLI accepts `--agent <id>` and ignores it). The daemon accepts `allowedAgents` on
   `browserSiteAdd/Edit` and ignores it (stores an empty list). Unchanged: fills only on the site's registered
   https origins, masking, the terms checkbox and `로그인 저장` typed when saving, the fill audit, the emergency
   lock.
4. **The CLI's own browser plugin off in browser lanes.** When a lane's MCP token actually carries the browser
   tools, the Claude lane is started with `--no-chrome` ("Turn off Claude in Chrome", `claude --help`), placed
   before `--mcp-config=…` and the session arguments. Codex and Gemini get nothing (no equivalent switch
   verified). The MCP `initialize` `instructions` now also tell a lane that sees the browser tools to use the
   agettalk `browser_*` tools and, for a sign-in, `browser_list_sites` then `browser_fill_credential`; they are
   sent whenever the browser tools are visible, not only with `send_message`.
6. **The desktop VM uses the same saved logins (owner, 2026-12-21).** `desktop_list_sites` and
   `desktop_fill_credential` read the same sites under the same `browser_credentials` switch, lock and audit event
   (`via=vm`), for profiles with `mcp.desktop` (not `mcp.browser`); the guest program inside the VM checks the
   browser, the page's https origin (the site's own entries, not `alsoAllowOrigins`) and the field, then types.
   No after-fill navigation lock exists there. Design `agent-desktop-vm.md` D4 and §7.

**Left in place for compatibility (dead now):** the admin command `browserApprovalRevoke` and the `approvals` list
of `browserSiteList` (always empty for new fills), the `allowedAgents` fields, `GrantablePermission::BrowserCredential`
on the wire, the storage table `browser_approval`, the approve-v1 kind `browser.credential` and its vectors, the
`browser.credential.*` phone messages and the Flutter code behind the capability.
## 8. Step 6: live view (daemon)

Built behind the `browser_live_view` build gate (on; needs `mcp_browser`). Wire format: PROTOCOL §13.10.

- **Hub** (`bridge-daemon/src/browser/live.rs`, `LiveHub`): per context (the room's shared one), its chat room,
  the agents that used it, its driver (`agent` while a tool call runs, 2 s linger), the current tab's state and the
  last frame (memory only). Views are per device (one each) and name (room, agent); the room's context is shown
  for any agent that used it (each such agent has a `browser.state`, all with the same page and driver). The
  screencast of a context runs exactly while a view of it is open and the feature is in effect. Pacing per device:
  one frame in flight (next after the ack or 2 s), ≤ 4 fps (2–5), the newest wins, a frame the outbox refuses is
  tried again later (never queued); a view with a frame unacked for 30 s is closed. Rights (`room.read`, the
  room's `view`) and the switch are read again for every state and frame sent.
- **Rooms side** (`orch_wire/browser_view.rs`): the port (ACL, switch, emergency lock, volatile outbox send with no
  sequence), the commands `browser.view.open|close|ack`, the capabilities `browser.view.v1` and
  `browser.credential.v1`, and `activity.watch{browser:true}` (an old phone never asks, so never gets either
  event).
- **Engine** (`cdp_engine.rs`, `ViewCore`): `Page.startScreencast` JPEG q50 ≤ 800 wide, acked at once,
  single latest-wins slot, one worker. Each frame: a scan in the isolated world `agettalk-view` (password inputs
  with a value, the boxes of filled fields, text nodes whose text the redactor changes); nothing to mask and no
  secrets in the run → the browser's JPEG as it is (≤ 180 KiB, else the quality and then the width step down);
  otherwise `Page.captureScreenshot` PNG between two scans, dropped if the scroll changed, both scans' boxes
  painted, scaled and encoded by `bridge_browser::mask::masked_jpeg` (own baseline JPEG encoder
  `bridge_browser::jpeg`, no new dependency) with quality 50/35/20 then width × 3/4 down to 320 to stay under
  180 KiB. Navigation and loading events feed `browser.state` (origin only, title cleaned and redacted). The
  action overlay: click point, typed text (`••••` when the text was redacted, the target is a password field or a
  filled field, or that could not be checked), named keys only, `fill` without text.
- **Remote control** (2026-12-17): see the next part; the `human` state is the context under the owner's control.
- **Residual risks**: text inside iframes, shadow DOM, canvas or images is not scanned (a password field's dots
  are covered because the field is); a secret split across text nodes or transformed by script is not matched;
  the page can change between the two scans and the capture (scroll is checked, other layout changes are not; the
  fast path relies on the 300 ms window and the change events, so a page that reveals text by its own script
  without any of them is only covered when the run has secrets or a password field has a value);
  frames are not encrypted beyond the WebSocket's TLS; the screencast follows the current tab only.
- **Tests**: `browser::live_tests` (state only to viewers that asked, one frame in flight and retry after a full
  queue, size and JPEG checks, rights and switch read per frame, one view per device, screencast stop with the
  last view and after 30 s without ack, overlay scaling and cleaning), `ai_tests::group::browser_view` (the real
  `Live`: capability, old phone gets nothing, `perm.denied`/`proto.invalid`/`agent.not_invited`, unsequenced
  events, ack without answer, loss of `view` ends the view, close stops the screencast), `bridge-browser` mask
  and jpeg tests (a fully masked frame equals the fill colour, shrink to fit or drop, decoder-checked sample).
  Live: `tests/browser_live.rs::live_view_on_the_real_edge` (ignored; the real Edge on loopback: masked frames
  of a page with a filled password input, sizes match the JPEG, a last `off` and no more frames after the right
  goes).
- **Review fixes (2026-12-16)**:
  - A view the Bridge ends (rights, switch, emergency lock, 30 s without ack) gets a last `browser.state` `off`
    with no origin or title; the tick reads every open view's rights (a static page sends no frames); an open
    view gets its state again every 5 s, and the phone shows "연결 끊김" after 15 s of silence.
  - Fast path only for a fresh frame: < 300 ms in the slot, no navigation, load, tab switch, agent action or fill
    from 300 ms before it came until after its scan, and its `scrollOffset` equal to the scan's; anything else
    takes the PNG path. A fill that starts while a frame is looked at drops that frame.
  - The scan never cuts a text short: a text that does not fit the budget, > 4000 texts or > 64 password inputs
    set `over` and drop the frame. A filled field that is gone (`No node`) or not rendered (`Could not compute
    box model`) adds no box, the same as `mask_rects` for screenshots; any other `DOM.getBoxModel` error drops
    the frame.
  - Approvals: `browser.credential.list` lists, and `.revoke` accepts, only approvals of the room's agents.
  - `device_gone` keeps a view whose device is back on a new WebSocket; `last_state` is cleared with the switch
    off and on `all_closed`; an action from before the open is not drawn on the first frame; `one-time-code`,
    `current-password`, `new-password` and `cc-*` fields count as secret for the typed overlay.
  - Phone: frames are decoded through a held image provider that is evicted from the image cache when replaced,
    on close and on lock; the ack goes after the new frame is decoded and the next frame is drawn; the room's
    disposal and leaving the chat screen send `browser.view.close`; the JPEG's SOF must match `w`/`h`.

### Remote control (2026-12-17, `browser.control.v1`)

Owner decision: whoever may view may control (no permission, switch or confirmation of its own; the view's
rights, the `browser_live_view` switch and the emergency lock apply). Wire: PROTOCOL §13.10.

- **Phone**: the view opens view only; "조작하기" sends `browser.control.start`. While controlling: tap = click,
  vertical/horizontal drag = wheel scroll (batched every 120 ms), a text field (iPhone keyboard; the composed
  text, Korean included, goes as one `insertText`, no suggestions or autocorrect), Enter / 지우기 / 탭 keys,
  "끝내기". Points are fractions of the shown picture. Closing the sheet (leaving, app in background, lock,
  disconnect) ends control with the view.
- **Hub** (`live.rs`): one controlling device per context, only on the context its open view shows; the state
  is `human` for every viewer. Ends on `end`, the view ending for any reason (close, another `open`, last
  WebSocket, rights, switch, no ack), the context closing (idle, `browser_close`, revocation, emergency lock),
  or 3 minutes without input; the device gets `browser.control{active:false, reason}`. Inputs ≤ 20 a second,
  ≤ 32 waiting, through a channel to the manager's worker. The controller's frames come at 5 fps.
- **Manager**: the worker runs each input in the context's FIFO queue and refreshes the context's idle time.
  An input that comes while an agent call that began before control still runs is refused `browser.agent_busy`
  (at once by the hub; the worker refuses one that slipped past, with the inputs waiting behind it), never run
  later on a page that changed; the phone shows a note and puts refused text back in its field. Every agent call checks
  `controlled` once its turn comes, so calls queued before control began are refused `browser.human_driving`;
  `browser_close` is refused too.
- **Engine** (`CdpPage::control`): the same input checks as an agent's (certificate and error pages refused);
  CSS point = fraction × `Page.getLayoutMetrics` visual viewport; text through the wiped `insertText` path;
  a tap or Enter that opens a tab or popup makes it the current tab (300 ms). Text typed into a password,
  one-time-code, card or filled field (focus checked in an isolated world; unknown counts as secret) joins the
  context's value scan (the text and the field's whole value, ≥ 4 characters), so agents never read it back.
  A known secret field is also marked filled (page and live view) before the text goes in, so screenshots and
  frames cover its box (also after a "show password" toggle; code and card fields too).
  No action overlay for owner input. Requests keep the context's rules (after-fill lock, owner list); no
  clipboard key exists.
- **Not logged**: inputs are not remembered for duplicates and never logged (`BrowserControlInput`'s `Debug`
  has no text); the audit `browserRemoteControl room= agent= change=started|ended reason=` has ids only.
- **Residual**: a secret typed into a plain text field that is not marked as one is not added to the value
  scan; a password shorter than 4 characters is not either; frames still mask password inputs by type.
  A field whose focus could not be checked is scanned for but not marked filled. Owner-typed values get **no
  after-fill egress lock** (owner decision: it would break sign-in across origins and 2FA), so a page script
  could still send them anywhere the context may go. Text typed directly into the headed window on the PC
  gets no redaction at all (the Bridge never sees it).
- **Tests**: `browser::live_tests` (needs the open view, one device, busy, rate, every end reason, audit pairs,
  5 fps), `browser::tests::control` (fake engine: waits for the running call, refuses queued and new calls and
  `browser_close`, owner secret masked for agents, input keeps the context, emergency lock ends it),
  `ai_tests::group::browser_view::remote_control_commands_follow_the_view` (capability, rights, closed payloads),
  Flutter `ai_talk_browser_test` and `talk_browser_ui_test`. Not run against the real Edge yet.

## 9. Step 7: phone (Flutter)

- **Wire** (`apps/mobile/lib/protocol/ai_browser.dart`): strict decoding of `browser.state`, `browser.frame`,
  `browser.credential.request|update|approvals` (closed fields, `v: 1`, no nulls). `browser.state`: origin
  `scheme://host[:port]` only, cleaned title ≤ 80, `off` carries no origin or title. `browser.frame`: base64 JPEG
  ≤ 180 KiB starting `FF D8 FF` and ending `FF D9`, sides 1–4096, action click (x/y inside the frame) or
  type/key (text ≤ 80, no hiding characters) or fill (no text). A credential request is accepted only if its
  signing text can be rebuilt for every scope offered.
- **Gates**: `activity.watch{browser:true}` and the view only with `browser.view.v1` (on `ai.activity.v1`);
  the `browser.credential` kind is signable only while `browser.credential.v1` is announced
  (`ApproveV1Gates.signableWith`); otherwise a challenge for it is refused like any gated kind.
- **Work row** (`ui/widgets/talk_browser_widgets.dart`, `TalkBrowserStrip` above the status strip):
  "● <agent> 브라우저 조작 중 · <origin>" (or 페이지 여는 중 / 브라우저 열림); tap opens the view sheet.
- **View sheet** (view only): sends `browser.view.open` after its first frame is drawn and `browser.view.ack`
  after each frame is painted; `Image.memory` with `gaplessPlayback` and `cacheWidth`; click ring and typed text
  overlay, "일부 가림" when the Bridge masked the frame, "브라우저 닫힘" on `off`. It closes the view (and sends
  `browser.view.close`) on dismiss, the app leaving the foreground, the app lock and link loss. Frames live only
  in the controller's single view slot (memory); the lock also forgets every origin.
- **Saved-login card**: above the composer (not in the timeline, nothing stored): label, each origin in
  Unicode and punycode (a warning when they differ), the agent, scope chips 이번 실행만 / 1일 / 7일 / 30일
  (only those the Bridge offers). Approve → `browser.credential.approve{scope}` → `approval.challenge` is
  matched against the request (request id, `site:<siteId>`, agent, full text rebuilt for the chosen scope) →
  the existing sign sheet. The key button in the app bar lists and revokes remembered approvals.
- **Not verified here**: iPhone runtime (privacy overlay over the sheet, lifecycle on a real lock); Kotlin and
  Swift still refuse `browser.credential` (no change, Swift not compiled here).
- **Tests**: `test/protocol/ai_browser_test.dart`, `test/session/ai_talk_browser_test.dart`,
  `test/ui/talk_browser_ui_test.dart`.

## 10. Linux and macOS install notes (not verified, owner decision open)

The agent browser needs the **system Microsoft Edge**; the Bridge never downloads or bundles a browser. All four gates
are off, and the Unix launch code (`launch/unix.rs`, `bridge_os::parent_death`) has never been compiled or run (§4
item 10).

- **Browser path.** The candidates are fixed in `launch.rs`: Linux `/opt/microsoft/msedge/msedge` (the binary, not
  the `microsoft-edge` wrapper script, which `.deb`/`.rpm` installs of Edge put next to it), macOS
  `/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge`. A browser anywhere else is not used.
- **Open owner decision: other Chromium builds.** On Linux the only candidate is
  `/opt/microsoft/msedge/msedge`. Google Chrome, Chromium, Brave or a distribution package are **not**
  candidates. Adding one means a new path in `candidates()`, the same hold-and-hash identity check, and the version
  floor (Chromium major ≥ 120); it also changes the user-agent brands (B4) and the live-test baseline (Edge 159).
  Until the owner decides, a Linux host without Edge from Microsoft's package has no agent browser.
- **Sandbox and AppArmor.** The Chromium sandbox is never disabled (B3, a test asserts it). On Ubuntu 23.10 and later
  the kernel setting `kernel.apparmor_restrict_unprivileged_userns=1` can make Edge's sandbox fail to start
  for an unprivileged user; the usual fix is an AppArmor profile for
  `/opt/microsoft/msedge/msedge` that the owner adds (check what the package ships). Do not "fix" it with `--no-sandbox` or by turning the restriction
  off for the whole machine: the Bridge refuses to add that switch, and a failed start only makes the browser tools
  answer with an error. Containers without user namespaces fail the same way. This note is from the design, not
  from a run on Linux.
- **Headless Linux.** Only the headless mode runs (`--headless=new`). The `headed` site flag has no meaning on a
  host without a display and is not honored there (`CdpEngine::launch_headed` starts a headless browser on
  Linux, §11); there is no virtual display. The live view works through screencast and needs no display.
- **Process lifetime.** Linux: own process group, `PR_SET_PDEATHSIG` (follows the spawning thread, §4 item 6),
  killed with the group on drop. macOS: relies on pipe closing and the process-group kill (no parent-death signal).
  A hard kill of the Bridge on macOS may leave the browser until its pipe read fails.
- **Resources.** Edge needs shared memory (`/dev/shm`) and about the RAM of a normal browser; there is no cap
  (B5). On a small VPS or a container with a small `/dev/shm`, pages may crash; the manager kills a dead browser and
  starts a fresh one at the next call.
- **Before any gate opens on Unix:** compile and run `launch/unix.rs`, run `tests/browser_live.rs` and
  `edge_live.rs` on a Linux host and a Mac, and record the results in SECURITY_TEST_RESULTS.

## 11. "창을 띄워 열기" (headed sites, 2026-12-17)

Owner request: a saved login with the `headed` flag ("창을 띄워 열기", PC screen and CLI `--headed`) opens in a
**visible Edge window on the PC**, so the owner sees it and can type a 2-step code himself.

- **Design: a second, visible browser process.** Headless is per process, so the manager runs up to two
  browsers: the headless one (`profile-<random>`) and a visible one (`profile-headed-<random>`, each start removes
  only its own kind's old folders). The visible one starts with `--no-startup-window` and no start page (no window
  of its own; Edge keeps running for the debugging pipe when every window is closed, checked live), without
  `--headless`, with `--disable-backgrounding-occluded-windows --disable-renderer-backgrounding` (screenshots and
  the live view keep coming while the window is covered or minimised) and a window large enough for the fixed
  1280x720 page. Everything else is the same start: system Edge check, pipe, Job Object, sandbox, egress proxy
  and per-context proxy, auto-attach policing of every target, downloads denied, clipboard permissions denied,
  dialogs dismissed, the same 1280x720 device metrics (so the masking boxes stay exact). Nothing is added to hide
  the automation.
- **When a room moves.** The daemon asks `CredBackend::headed_sites()` (the origin entries of every site with the
  flag; the product backend in `rooms/.../orch_wire/browser_cred.rs`). A room's context moves to the visible
  browser when an agent **navigates** (`browser_navigate`) to one of those origins, or calls
  **`browser_fill_credential`** for such a site on a headless page: then nothing is read or typed, the page is
  reopened in the window and the call answers `browser.reopened_visible` (audited as a refused fill with that
  code); the agent focuses the field again and repeats the call. Arriving by a link click alone does not move
  the room until one of those two calls.
- **What moves.** The context's cookies (`Storage.getCookies` → `Storage.setCookies`, in memory only; `Debug`
  shows a count) and the current tab's URL. Its rules (after-fill lock, owner list), value scan (`Redactor`),
  driver, queue and live-view id are the context's own and stay. The headless page closes only after the
  visible page exists; a failed visible start leaves the room headless with its page as it was
  (`browser.unavailable`). `localStorage`/`sessionStorage` and the other open tabs do not move; the navigation
  result tells the agent so once. The move is one way while the context lives (10 min idle, `browser_close`,
  and every other close rule are unchanged). Other rooms are not moved.
- **Lifetimes.** Each browser has its own epoch (a dead or idle-exited visible browser does not invalidate the
  headless rooms' pages) and exits 1 minute after its own last context. The emergency lock and the Bridge's
  exit kill both and wipe both folders; a device revocation closes every context in both. Folders a crashed run
  left (both kinds) are removed once when the manager is made, before any start of the new run. A move keeps
  the headless page in place until the visible page exists and swaps them with no wait in between, so a move cut
  by the call's 8 s limit (a slow window start) leaves the room headless with its page and cookies; the start
  goes on, and the next call moves it.
- **Owner in the window.** The owner may type, click, open tabs (`Ctrl+T`: a new target of the same context,
  paused and policed like a popup) and close windows. A call whose tab is gone goes on in another tab of the
  context or a new one (`CdpPage::ensure_tab`); the context and its cookies live until the manager disposes of
  it. The phone live view keeps working (screencast of the current tab, same masking). Remote control from the
  phone (§8) works on a visible window the same way; owner input typed in the window itself does not set the
  `human` state (an agent call can act at the same time).
- **Residual.** The owner's own keyboard in the window can paste the PC clipboard into the page (his choice;
  the agent's clipboard keys and page clipboard permissions are still refused). Edge may offer to save a typed
  password; it could only go into the throwaway profile, removed when that browser exits. An `edge://` page the
  owner opens in a context's window is a tab of the context the agents can read. Linux: not honored (no window: the room never moves or reloads, a fill types in place).
  The product backend's `headed_sites()` is a small addition in `rooms/.../orch_wire/browser_cred.rs`; until it
  is in, the trait's default (no headed sites) keeps every room headless.
- **Tests.** `browser::tests::fill::*headed*`/`*visible*` and the emergency-lock test (fake engine: move with
  cookies and note, value scan and after-fill lock kept, no move back, other rooms untouched, separate profile
  folders and idle exits, fill reopen, failed start keeps the page, both killed and wiped),
  `cdp_engine::carry_tests`, `bridge-browser` `launch::tests::headed_args_*`, and the ignored live check
  `edge_live::system_edge_headed_survives_its_last_window` (real Edge, `about:blank` only, throwaway profile under
  the target folder: no window at start, alive after its last window closed, the context opens a new one).
