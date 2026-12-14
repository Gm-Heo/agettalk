# AI conversation orchestration design (MCP · delegation · automatic CLI registration · scheduler)

2026-12-08 · Design proposal (before implementation). While this document was written, no code was built or tested (owner rule: documents only). Reference documents: [ai-talk-group.md](ai-talk-group.md) (§9·§10), [ai-cli-rooms.md](ai-cli-rooms.md), `docs/PROTOCOL.md` §12·§13, `docs/security/THREAT_MODEL.md` T74~T86, `docs/security/SECURITY_REQUIREMENTS.md` SEC-MCP·SEC-DLG·SEC-SCHED·SEC-REG. Every item in this document is **not implemented** and is disabled by default.

## 0. Reporting rules (implemented / disabled by default / unverified in real environment)

All progress reports and `SECURITY_TEST_RESULTS.md` record the three categories below **separately**.

| Category | Meaning |
|---|---|
| Implemented | Code exists and mock or synthetic fixture tests pass. Do not describe this alone as "works" |
| Disabled by default | Both the build constant and the owner toggle are off. Not turned on before gate tests pass |
| Unverified in real environment | Not checked with real CLIs (claude, codex, gemini), real OS time zones, or real devices |

- **Mock results and real CLI results are always recorded separately.** Every cell of the capability table (§9) is per the document and has `verified=false`.
- Only what the owner has checked on the PC with the real-CLI checklist and recorded in `cli_verified_version` is called "verified."

## 1. Principles

1. **General chat and text output never runs another agent.** Agent output, `@x` in `send_message`, and pasted text are not used for routing or execution (T66·T72, SEC-DLG-07).
2. **An authenticated MCP request is a separate control path.** It is put in the queue only **after** the orchestrator has checked permissions and policy. **A tool call does not grant execution rights.** Execution rights come only from owner permissions (ACL, profile, approval).
3. Off by default. Both feature switches (§14) must be on, and a feature with no gate tests is not turned on.
4. Owner intent and permissions are kept in the store; quickly changing task state is kept in history.db; secrets and locks are kept in memory only.
5. Bridge never **runs** any CLI binary as a trial (including version checks, §9).
6. There is no isolation. Locks only determine the order of input Bridge writes (§7 limits).
7. Everything a system principal (such as the scheduler) does is recorded in the audit, and nothing is done outside an approved record.

> **There is no read-only (`ro`) mode (owner decision 2026-12-10, SEC-OPEN-01 closed, THREAT_MODEL T80/T84).** The former `ro` tasks, tokens, and lanes were not enforced by a sandbox (2026-12-09 security review), so they were removed. Agents' MCP access, MCP tokens, lanes, delegated tasks, and standing approvals are all treated as write. Protection comes from the CLI's own approval requests and agettalk's approval relay (no warning is attached to the flag that skips permissions). Project write locks, ordering, and the handoff fence remain **to prevent conflicts**. The delegation switch is a single `delegation_read` (the name is kept for storage compatibility; `delegation_write` has been removed). Wire and storage accept `ro`/`rw` and read them as write, always writing `rw`. The ro-related sentences in the body below are superseded by this decision.

### 1.1 Repository instruction check (2026-12-08)

**No instruction prohibits** tool-based delegation. The only related wording is the following, and this design complies with all of it.

| Location | Content | Handling in this design |
|---|---|---|
| `ai-cli-rooms.md:172` + SEC-PROC-07 | Bridge restart → `interrupted`, no automatic execution | On restart, delegated tasks are not re-run (§6). The scheduler does not continue writing into an interrupted session (SEC-SCHED-07) |
| `AGETTALK_CLAUDE_CODE_REQUEST.md:97` | Do not automatically run `--version` on arbitrary CLIs | detect is static and read-only (§9) |
| `AGETTALK_CLAUDE_CODE_REQUEST.md:90` | Stale handling on process or prompt end; do not automatically execute responses after expiry | Approval expiry → `approval.stale`·`approval_expired` |
| `AGETTALK_CLAUDE_CODE_REQUEST.md:838` | Do not enable automatic approval by default | Standing approval is not default; PTY-detected prompts cannot be pre-approved |
| `AGETTALK_CLAUDE_CODE_REQUEST.md:92` | No automatic approval by default; output detection alone cannot stop CLI actions | Same. Do not claim "Bridge controls execution" (`agent.confirm` card text) |

## 2. Data model

### 2.1 store (schema 5 edited directly, no migration — nothing installed yet)

| Table | Content |
|---|---|
| `schedule` | Approved schedule record: normalized definition, owner signature and PC confirmation record, digest, `nextDueUtc`, cursor, state (`active`·`paused`·`needs_reapproval`·`ended`) |
| `standing_approval` | Scope (delegating agent, target, project), expiry (≤ 30 days), remaining count. Used only for delegated tasks and does not answer CLI/PTY permission prompts |
| `mcp_registration` | Registration state per CLI: hash of the last written file, ownership fingerprint, backup generation |
| `cli_verified_version` | (adapter, version range) that the owner marked after the actual checklist |
| `ai_features` state row | Owner runtime toggles (§14) |

The storage crate is changed **only one slice at a time**.

### 2.2 history.db (quickly changing task state)

| Table | Content |
|---|---|
| `task` | Task body (instruction is stored as hash plus a prefix if long), state, reason, depth, root·parent, mode, profile digest, project fileId, limits |
| `task_dep` | Parent-child and `waiting_child` relations |
| `run` | Execution attempts (multiple per task possible), lane·generation, whether input was written (`inputWritten`) |
| `occurrence` | Record of schedule firings. `UNIQUE(scheduleId, occurrenceKey)` |
| `outbox` | Events to send. Committed in the **same history transaction** as the state transition or group event, and sent **after** the commit |

- The task family has its own retention rule: finished tasks kept 90 days and 10,000 rows. The full delegation instruction is not kept long.
- **Final form (P3b adapter, 2026-12-08, before compile and test):** The orchestrator's `orch::store::TaskStore` is implemented by `StorageTaskStore` in `orch/store_impl.rs` (`bridge.rs` passes it as `OrchStartup.task_store` when history is open). The storage is the reference for invariants.
  - The `task` body adds storage-specific `result`, `requestedBy`, `occurrenceKey` (idempotency key of a schedule firing), and `revision` to every field of the orchestrator record (`origin`, `fromAgent`·`fromProject`·`fromLabel`, `toAgent`·`toHandle`·`toName`·`toProfileDigest`, `project`·`projectId`·`projectFileId`·`rootRevision`, `instructionSha256`, `maxRuntimeMs`·`maxResultBytes`, `handoff`, `actionDigest`, `treeStartedMs`). `stateSinceMs` is `updatedAtMs`. Checks: `origin=schedule` ⇔ `scheduleId`; `delegation`·`review` ⇔ `fromAgent`·`fromProject`; root depth 0 (only a root delegated from a lane with no task is 1); child = parent + 1, ≤ 2; `instructionSha256 = sha256(instruction)`; `project` is a name, not a path. `originRef`·`idemKey` are 1–256 byte text without control characters.
  - The instruction of a finished task is erased, so the adapter returns an empty string (the hash remains). `depth` is `u8` in storage and is rejected when it overflows (not wrapped).
  - `submit_task_with_outbox` and `transition_task_with_outbox` write the task, `task_dep`, and outbox in one transaction. For an outbox row, `roomId` (empty = no group room, not sent, acknowledged). `find_task(originRef, idemKey)`, `open_tasks()` (**all** unfinished tasks; more than 1,024 is rejected, not partially returned).
  - `run`: the adapter's run id is a random 64-bit value (`run-<16 hex>`), and `deliveryUnknown` is set only together with `inputWritten` (not written again).
  - Standing approval: `StandingScope` adds the delegating agent (`from_agent`), and the store's `consume_matching_standing_approval` writes, in one commit, the one that matches the scope, is before expiry, has remaining count, and expires earliest (no separate audit item; the task that entered the queue is recorded). An approved schedule is read from the store record as `{scheduleId, agentId=agentProfileId, project, mode, active=state==active}`. On this Bridge, the agent id is the same as the execution profile id.
- Secrets (execution credential tokens, locks, fence) are kept **in memory only**. The execution credential is a map `sha256(token) → binding`, and the fence is `(bootNonce, n)`.

## 3. Task state machine

States: `draft`, `pending_approval`, `queued`, `waiting_lock`, `dispatching`, `running`, `awaiting_approval`, `waiting_child`, `held`, `needs_confirmation`, `succeeded`, `output_ready` (quiet, completion not confirmed), `failed`, `timed_out`, `cancelled`, `rejected`.

### 3.1 Who changes the state

| Transition | Actor |
|---|---|
| `draft` → `queued` / `pending_approval` | **Only the orchestrator** (after policy check). Agents and the phone cannot do it directly |
| `pending_approval` → `queued` | Approval by a signing owner device or the PC. Only when the digest recomputation matches |
| `pending_approval` → `rejected` | Owner rejection, or the emergency block (`emergency_locked`, system; 2026-12-14). No time limit since 2026-12-14 (previously a 30-minute TTL, `approval_expired`) |
| `queued` → `waiting_lock` → `dispatching` | Orchestrator (lock acquisition is atomic) |
| `dispatching` → `running` | Orchestrator (fence re-checked just before writing input) |
| `running` → `succeeded` | `send_message{final:true, completionCode}` sent by **that run's own token** together with **that dispatch's completion code**, or the owner marks it directly. Nothing else works. The completion code is a 128-bit value generated fresh for each dispatch (`done-<32 hex>`) and appears only in the notice at the end of the task input text (not in environment variables, events, or logs). It disappears when the run ends (it can be used only once). If wrong, `task.completion_code` |
| `running` → `output_ready` | The lane's session log showing the turn end, or a long quiet (orchestrator, 2026-12-14: 10 minutes with no output at all when there is no turn end). Not marked as completed |
| `running` → `awaiting_approval` | PTY-detected prompt on the lane (unverified). Cannot be pre-approved |
| `running` → `waiting_child` | Handoff delegation (§7) |
| `running` → `timed_out` / `failed` | Orchestrator (maxRuntime, start failure, `lock_deadlock`, etc.; `lock_timeout` only in records before 2026-12-14) |
| `waiting_child` → `timed_out{wait_timeout}` | System, at the parent's own `maxRuntime`. Stops the lane and returns the lock. `awaiting_approval` has no time limit since 2026-12-14 (previously the earlier of 30 minutes and `maxRuntime`): its wait does not count against `maxRuntime` (the deadline moves on by the wait; the lane's system lease is renewed every minute meanwhile), and the owner's answer (`prompt_answered`) or a prompt that leaves the screen unanswered (`awaiting_approval → running{prompt_cleared}`, orchestrator) makes it run again |
| `awaiting_approval` / `waiting_child` → `failed{process_exit}` | Orchestrator (process ended while waiting) |
| Any in-progress state → `cancelled` | Owner (`room.write` + management ACL) or cancellation propagated from parent; `queued` and `waiting_lock` also by the emergency lock (system, `emergency_locked`, 2026-12-14) |
| Restart | §6 |

### 3.2 Limits

| Item | Value |
|---|---|
| Delegation depth | ≤ 2 |
| Children per task | ≤ 4 |
| Tasks across the whole tree | ≤ 10 |
| Tree wall-clock budget | None (2026-12-14; was 8 hours) |
| Task `maxRuntime` | None by default (2026-12-14; was default and maximum 4 hours). The field stays in the action digest with the value `4294967295000` (`u32::MAX` seconds = unlimited); a schedule may still set one |
| Concurrent delegated runs (whole Bridge) | ≤ 2 |
| Waiting per agent | ≤ 4 |
| Delegation calls | 6 per minute per run |
| Token budget | **None** (cannot be measured on ordinary PTY) |

When exceeded: `delegation.limit`. (Since 2026-12-14 the tree budget and `maxRuntime` are unlimited by default, so the rest of this paragraph applies only to a set limit.) When the tree budget is used up, new delegations in that tree are `delegation.limit`, and children not yet started are **not dispatched** and remain `queued` (the owner cancels them). The originally intended `cancelled{tree_budget}` cannot be made in P3d, because the `tasks::transition` rule table has no cancel edge for orchestrator/system (the system only has `schedule_deleted`); if needed, an edge must be added to the `bridge-rooms` rule table. A running child becomes `timed_out` at its own `maxRuntime` (cut to the tree's remaining budget).

**P3d implementation values (`crates/bridge-daemon/src/orch/`):** input delivery watch `DELIVERY_WATCH_MS` = 7 seconds (lane write limit of 5 seconds + queue handover of 2 seconds; after that, `needs_confirmation{write_unknown}`, not written again), quiet `TASK_IDLE_MS` = 10 minutes since 2026-12-14 (was 2 minutes; no output at all after input was written and no turn end → `output_ready`; with the lane's session log, its turn end after output plus `TURN_END_QUIET_MS` = 10 seconds), dispatcher tick 250 ms. The concurrent-delegation count of 2 does not count a `waiting_child` parent (prevents deadlock where a child waits for the parent's slot). A parent run can cancel **only its own children** (the rule table's `ParentRun` is direct children only), and the system ends that child's open descendants together, deepest first, with `cancelled{parent_ended}` (2026-12-09 review; see below). Owner and PC cancellation cancel everything, deepest first. Rejection before writing input (re-check failure, `approval.stale`, lane failure) is recorded as `waiting_lock → dispatching → failed{<reason>}` (the rule table has no `queued`/`waiting_lock → rejected` edge).

**2026-12-09 security review fixes (code written, before compile and test):** Task creation happens one at a time (`Orchestrator::submitting` mutex, from the idempotency lookup through registration in `open`), so concurrent `delegate_task` calls cannot jointly exceed child, tree, rate, or wait limits. Owner and PC cancellation also take the same mutex, re-read the tree, and cancel until there are no open descendants (at most `max_tree`+2 times). The re-check just before dispatch rejects a child with `failed{task_parent_ended}` if its parent has ended. Input whose delivery is unknown (`needs_confirmation{write_unknown}`, including the watch timer) and cancellation during `dispatching` or `needs_confirmation` **stop the lane first** and only then return the lock (a CLI that may be running does not write without a lock). That task is not written again. The delegation instruction must fit in one input including the notice (`MAX_TEXT_BYTES` 16 KiB − `COMPLETION_NOTE_MAX_BYTES` 512); rw delegation must be 2048 bytes or less (shown in full on the card) and must not contain `\r`, line separator characters, or bidi control characters. A child beyond the waiting cap still runs until its own `maxRuntime` (there is no system cancel edge for it).

**2026-12-09 addition (system cancel edge):** The rule table adds `Reason::ParentEnded` (`parent_ended`), so a system principal can send open tasks to `cancelled` (`CANCEL`: the system has only `schedule_deleted` and `parent_ended`). When a `waiting_child` parent ends by waiting cap (`timed_out{wait_timeout}`) or process exit (`failed{process_exit}`), **after** the parent's `finish` (lock return: a lock it holds releases the project or passes it to the grandparent), `Orchestrator::cancel_orphans` takes the `submitting` mutex and ends all open descendants deepest-first with `cancelled{parent_ended}`, and stops those lanes. The ro children of a `running` parent ending by `maxRuntime`, `output_ready`, or success still run until their own `maxRuntime` (outside this scope). Cancellation by `tree_budget` still does not exist. On the same day, the `PromptDetected` reason was added to `running → failed` (see §11.5 `onPrompt:fail` below; orchestrator only).

**2026-12-09 re-review fixes (independent orchestrator re-review):**
- **Locks of stopped lanes:** On every path that ends a run and stops its lane (cancel, `maxRuntime`, `wait_timeout`, `write_unknown`, `on_prompt_fail`, `parent_ended`), the project lock, the lane slot (`lane_runs`), and the system lease are held until the lane's process is confirmed to have ended (`session.ended` or the room phase leaves the running state, `LaneDriver::running`). The maximum is `STOP_WAIT_MS` = 10 seconds (covers the room's 5-second kill wait). If it exceeds that, the lane is recorded once as **stuck**, and the lock and slot are **still** held (fail closed; released when the process ends, otherwise until Bridge restarts). During that time nothing is dispatched to the same `(agent, project)`. The task itself is already in its end state (`cancelled`, `timed_out`, etc.; `write_unknown` is `needs_confirmation`), and the owner's later decision (`resume_held` or cancel) also does not release the lock first. If a handoff parent has ended, the child's return goes back to the parent's claim, which is kept until the parent lane ends.
- **Delivery watch race:** Marking `sent` and the watch timer and the lane's `delivery_unknown` are checked and marked under the same state lock. A run that became `written` is not changed to `unknown`. If the `needs_confirmation` commit fails (history unavailable or race), the run remains `unknown` (guard ends) and the watch commits again on the next tick (`dispatching && delivery != written`). If the `running` commit fails after `written`, the watch also commits again.
- **Cancellation errors:** If open descendants remain, the result is not `Ok`. Owner and PC cancellation cancel the task itself but return that error (`history.unavailable` or `task.conflict`). The system's `cancel_orphans` retries on every tick if it fails (`OrchState::orphans`).
- **`final` pre-check:** MCP `send_message{final|conditionMet}` first checks the lane, generation, completion code, and task state read-only (`Orchestrator::check_run_report`), and if any is wrong, **uploads nothing** (so a final-marked message never points to an unfinished task). Only changes that intervene between check and completion (such as a cancel) leave the message, and the task stays as it is.
- **Detached MCP calls:** Tool work run detached holds its share of the transport's concurrent execution permits (overall and per token) (`backend::CALL_HOLD`), and returns them when the work actually finishes. A `504` timeout or dropped connection does not free the slot, so orphan work does not exceed the concurrency limit.
- **Standing approval:** If submit fails to save (history unavailable, same idempotency key), the used count is returned (`TaskStore::restore_standing_approval`, store `restore_standing_approval`).
- **System lease:** Held until `maxRuntime` + `SYSTEM_LEASE_SLACK` (30 seconds; with no `maxRuntime` since 2026-12-14, for as long as the run lasts: it is released when the run ends, by result, stop, cancel, emergency lock, revocation or process exit), so that after the dispatcher ends the run (next tick) and until the lane ends (up to 10 seconds), the device cannot take the lane. The orchestrator releases it directly afterward.
- **Completion notice:** The task input notice for a schedule firing also tells the condition report (§8 `task_text` below).

## 4. Cycle detection

- If the target agent is in the **set of ancestor agents** (including the caller itself), `delegation.cycle`. Both self-delegation (A→A) and A→B→A are blocked here.
- If the same (agent, project) lane is **running an ancestor task**, it is refused (writing input into the same lane would make the ancestor speak to itself).
- The check happens inside `delegate_task` processing, **before** the state is recorded.

## 5. Write lock · fence · handoff

- The project write lock is **one per task**, and is acquired **atomically** at dispatch. Each acquisition gives a new fence. Bridge re-checks the fence **just before** writing to the lane. A write with an old fence is refused.
- If a parent holding the lock delegates a write to the **same project**, `handoff:true` is required. The parent becomes `waiting_child`, the parent's fence becomes invalid, and the child receives a new fence. When the child ends, the parent receives a new fence. Without `handoff`, `lock.ancestor_holds` is returned immediately (no waiting, to prevent deadlock).
- A holder that is not an ancestor: waits in the queue, without a time limit since 2026-12-14 (was 10 minutes → `failed{lock_timeout}`; a writer behind a holder that works for hours keeps waiting). Deadlock is refused by the actual cycle instead of by time. Only a blocked owner waits: a parent that handed its lock down (`waiting_child`) waits for its descendants; a parent that delegates into another project keeps running and waits for nothing. A wait that would close a cycle through such blocked owners is `failed{lock_deadlock}` at once (`lock.deadlock`), unwritten; a handoff that closes a cycle of waits already queued drops that wait (it is refused when it asks again). A task waiting for a lock (not granted) does not keep the holder's own handoff child off its lane, and that child takes its parent's run and delegated slot. Waits that do not close a cycle stay queued. A schedule retries it like the old timeout (before input).
- **Limitation (stated explicitly):** The lock is for preventing conflicts and is not a security boundary. The lock only determines the order of input that Bridge writes. It cannot prevent a CLI that is already running from writing files on its own (no isolation, TG-D9). Do not write "prevents conflicts" in documents or UI.
- Every task acquires the lock (there are no read-only tasks, 2026-12-10). Only one task per project is dispatched at a time.
- git worktree is **out of scope** (P4 optional item, not done now).

## 6. Restart recovery

| State at restart | Result |
|---|---|
| `dispatching`, `running`, `awaiting_approval`, `waiting_child` | `needs_confirmation{bridge_restart}` — **not re-run**; the owner reviews the result and decides |
| `queued`, `waiting_lock`, `pending_approval` that came from delegation | `held{bridge_restart}` — the owner must release them; dispatch 0 |
| Lane session | `interrupted` as before (SEC-PROC-07) |
| Tokens, locks, fences in memory | Lost. The new `bootNonce` invalidates all previous fences |

Recovery does not automatically start any task. (Implementation: owner tasks' `queued` and `waiting_lock` also become `held` — as is in `tasks::recover`. If recovery fails to record even one item, it ends with an error and the orchestrator remains closed (no submit or dispatch).)

**Approval challenge binding (implementation):** A task does not yet have a lane session, so the `sessionId` of `delegation.approve` is the tree's `rootTaskId`, and `generation` is 0. `roomId` is the group room.

## 7. MCP server

- A minimal Streamable HTTP JSON-RPC written directly, on top of the existing axum. **No new dependency** (`rmcp` was not adopted because its dependency tree is large).
- `127.0.0.1:<fixed port>` (stored in the store). **No alternate port**: if it cannot be opened, MCP is turned off and the PC is notified.
- For each request, check **in this order**.
  1. The connecting peer is loopback
  2. `Host` is exactly `127.0.0.1:<port>` or `localhost:<port>`
  3. If `Origin` or `Sec-Fetch-*` headers are present, 403
  4. `Content-Type` is JSON
  5. `MCP-Protocol-Version` is in the allowed list
  6. Body ≤ 64 KiB, strict parsing (duplicate keys and unknown fields rejected, depth ≤ 32), batches rejected
  7. `Authorization: Bearer` → looked up by sha256 and compared in constant time
  8. Authentication failure returns the **same 401** regardless of the reason
- Limits: per token 4 concurrent and 60 per minute; 16 concurrent overall; 10 seconds per call.
- `GET` returns 405. Methods: `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call` (details in PROTOCOL §13).
- **Execution token**: created by `launch.rs` at lane session start (32 bytes). Bound to: `{laneRoomId, sessionId, generation, agentId, projectId, allowed tool set, current taskId, rootTaskId, depth}` (no mode, 2026-12-10). Discarded when the session ends or the profile or root changes. **An emergency block discards every token in the registry (lane and static), and during the block every tool is refused, including reads** (T74). Static tokens disappear with the listener restart or emergency block and are not bound to a project (see THREAT_MODEL). Tool arguments have **no identity fields** (if present, rejected).
- The `launch.rs` environment variable rule has **one exception**: `AGETTALK_MCP_URL` and `AGETTALK_MCP_TOKEN` created by Bridge. The profile flag `mcp:on` (and the compatibility field `rw`, which has no effect) is inside the digest: only when set, `LP("agettalk-exec-mcp-v1") ‖ LP(on) ‖ LP(rw)` is appended at the end of the extended digest, so the digest and fixed vectors of profiles without `mcp` remain unchanged (`bridge_rooms::exec_profile::exec_profile_digest_ext`).
- That another process of the same user permission could steal the token remains a limitation (T74): tokens are limited by session lifetime and read/change scope.
- **MCP setting per lane (2026-12-11).** The place where the CLI finds the `agettalk` server is not the CLI's user settings but **the command line of that lane process** (`rooms/ai/mcp_cred.rs::lane_mcp_args`). If there is an entry in the user settings (`~/.claude.json`, `~/.codex/config.toml`), then all other sessions of that CLI without the token variable (including sessions the owner uses directly) connect to the endpoint and receive 401 (Bridge log `mcp request refused: not authenticated reason=malformed`).
  - Claude Code: one element `--mcp-config=<JSON>` (`{"mcpServers":{"agettalk":{"type":"http","url":"http://127.0.0.1:<port>/mcp","headers":{"Authorization":"Bearer ${AGETTALK_MCP_TOKEN}"}}}}`). Since it is in `=` form, a variadic option does not consume the arguments after it. `--strict-mcp-config` is not added (the owner's other servers remain as they are).
  - Codex: `-c mcp_servers.agettalk.url="<url>"`, `-c mcp_servers.agettalk.bearer_token_env_var="AGETTALK_MCP_TOKEN"` (`codex --help`: TOML value, dotted path; marked "deprecated" but accepted).
  - Both were confirmed with `claude --help` and `codex --help` (2026-12-11; only `--help` was run).
  - Gemini CLI: there is no run option that adds an MCP server (`--allowed-mcp-server-names` only filters). So for a Gemini lane that has a token issued, just before running it receives the **project settings** `.gemini/settings.json` in the **lane room folder** (`{"mcpServers":{"agettalk":{"httpUrl":"<url>","headers":{"Authorization":"Bearer ${AGETTALK_MCP_TOKEN}"}}}}`, no token), and it is deleted when the session ends (`rooms/ai/mcp_cred/gemini.rs`, PROTOCOL §13.4). Other people's files and links are not touched. The system settings path variable (`GEMINI_CLI_SYSTEM_SETTINGS_PATH`) is not used: Gemini skips system settings files not owned by root/Administrators. Project settings are read only in trusted folders, so the owner chooses "Trust parent folder" once on the first lane. Confirmed only from Gemini CLI source and documentation (2026-12-11 `main`); it is not on this PC: **device verification needed**.
  - **The token is not in argv** (other processes can see it): the arguments contain only the URL (`127.0.0.1`, not secret) and the variable **name**; the token goes only through the `AGETTALK_MCP_TOKEN` environment variable. No temporary file is written either (the JSON string is passed as an argument).
  - Position: **before** the profile arguments (so it is not attached after `--`). For a profile that runs an entry file with an interpreter (`node cli.js …`), it goes **right after** the entry file (the `exec_profile::classify` rule that the entry file must be the first argument; options before it belong to the interpreter).
  - Digest: these arguments are fixed values set by Bridge, not part of the profile, and are added only when a token has been issued (= the profile's `mcp:on`, inside the digest). Which form is used is chosen by the agent's `adapterKind` (outside the digest, deliberately). Even if the kind is wrong, the CLI merely rejects these fixed, secret-free arguments or reads them as text and fails to find the server.

## 8. Tool contract

There are **no raw shell tools.** `tools/list` shows only the tools that are enabled by feature switches and allowed for this token.

| Tool | Input | Action |
|---|---|---|
| `list_agents` | — | Participants (handle, name, state) |
| `list_projects` | — | Project names (not paths) |
| `send_message` | `text ≤ 16K`, `taskId?`, `final?`, `conditionMet?`, `completionCode?` | Posts to the group **as that agent**. Data, and **no routing**. `final:true` + that dispatch's `completionCode` is the task completion signal for that run. Text containing a live token or completion code is refused (`message.contains_secret`) |
| `get_messages` | `afterSeq?`, `limit ≤ 50` | Read group messages |
| `delegate_task` | `target`, `project`, `instruction ≤ 16K` (delegation ≤ 2048 bytes), `mode?` (ignored, `rw` or old `ro`), `handoff?`, `idempotencyKey` | Check order below. The same (run, key) returns the same `taskId` |
| `ask_agent` | Question form of `delegate_task` | Delegation (write task, lock) |
| `request_review` | `target`, `project`, `subject`, `ref?` | Delegation (write task, lock), kind `review` |
| `get_task_status` / `get_task_result` | `taskId` | Own task or the same root tree |
| `schedule_task` | Structured fields such as repeat and instruction (project and agent are token-bound, not arguments) | Creates **draft only** and posts a confirmation card (§11.1). Cannot be activated. Up to 3 open drafts per run. No expiry since 2026-12-14 (was 30 minutes): a draft waits for its owner until approved, rejected, or removed by the emergency lock; it is sent again after `sync.complete`. Ambiguous values are returned as errors asking again |
| `request_approval` | `title`, `detail`, `options?` (1..4, default "Yes"/"No" ("예"/"아니요")) | Creates the card "Agent's confirmation request — Bridge does not control execution" (「에이전트의 확인 요청 — Bridge는 실행을 통제하지 않습니다」) and immediately returns `cardId` (non-blocking, §8.2). **Grants no permissions** |
| `get_approval_result` | `cardId` | The card state of its own run: `pending`, `answered` (+`answer`), `expired`, `cancelled` (§8.2) |

Check order for `delegate_task` (if a step fails, refuse immediately; the record holds only the refusal reason):

1. Feature switch → 2. Caller's delegation permission → 3. Target is active and delegation is allowed → 4. Permissions for both projects → 5. Target profile has MCP on and passes the lock policy → 6. Cycle, limits, budget → 7. Approval policy (§12).

### 8.1 What was decided in P3e2 (code written, before compile and test)

- **Backend** (`bridge-daemon/src/mcp/backend.rs`): For each tool, it checks again in this order: switch → (for write tools) emergency block → per-run rate limit. Only after passing does it call the orchestrator (`Caller::Run(RunIdentity::from_binding)`) or the group room port. Per-run limits, output limits, and response format are in PROTOCOL §13.4. If there is no orchestrator (switch off or no task store), delegation and task lookup return `feature.disabled`.
- **`final`**: Without `completionCode`, nothing is uploaded and `task.completion_code` is returned. With it, a read-only check is done first (`check_run_report`: its own task, the lane currently running that task, generation, constant-time comparison of the code, task state). If any is wrong, the request is refused with **nothing uploaded**. If correct, the message is posted (as data), and then `complete_by_run`. If the orchestrator refuses because of a change that intervened after the check, the message remains and the task stays as it is. `conditionMet` is the same.
- **Task input text** (`orch/dispatch.rs::task_text`): `지시문` (the instruction) + (a blank line if the instruction has several lines, a space if it has one) + `[agettalk: when task <taskId> is finished, call send_message with final:true and completionCode "<code>". Keep this code to yourself: do not post it.]`. For a schedule firing, ` If the task asks you to check for a condition and it is met, add conditionMet:true to that same call.` is appended after the code sentence (on the same line, the whole notice must fit within `COMPLETION_NOTE_MAX_BYTES`). A one-line instruction stays on one line, so shell lanes receive it too.
- **Call safe for cancellation (2026-12-09)**: The backend creates a detached task (`tokio::spawn`) for each tool call, and the request waits only on that `JoinHandle`. Even if the 10-second per-call timeout or a dropped connection abandons the request future, the commit and its follow-up (cache, `finish`, `open` registration) still run to completion.
- **Secrets (2026-12-09)**: `send_message` text or delegation instructions containing a live token (as judged by the registry) or a live completion code are refused; `get_messages` masks them as `[redacted]`. The lane's own token is masked with the same length of `*` when reading output in `bridge-pty` (including across read chunk boundaries; a prefix shorter than 8 bytes may be visible).
- **`get_task_result`**: Bridge does not keep the result text. The result is the final state and reason; the agent's answer is `message.agent` in the group room.
- **`request_review`**: It has no idempotency key of its own, so it uses `review-` + the first 16 bytes of sha256 over (length-prefixed target, project, subject, ref) (only the same target, project, and review within the same run make one task).
- **Daemon wiring** (`rooms/live/ai_rooms/group/orch_wire.rs`): One token registry is shared by `McpState` and `McpCred`. The listener opens only when `mcp_server` is actually on and a port exists (`mcp/runtime.rs`). The orchestrator is created only when `delegation_read` or `scheduler` is on and a task store exists. **The task store adapter does not exist yet** (`orch/store_impl.rs` always returns `Unavailable`; `bridge-storage`'s task records cannot hold the fields needed — see the list in that file). So in this build, no orchestrator is created.
- **Lane**: Tasks are accepted only by lanes that are already `active` (messages, delegation, and schedules do not start a lane, SEC-TALK-03). Starting a new schedule generation is P4b. Just before input is written, the lane token is bound to that task, and it is released when the run ends. The root lane (no project) has no token.
- **Delegation permission**: The profile's `mcp` flag (`McpProfileFlags`). `mcp{on, rw}` is stored in the agent content of the execution profile (inside the digest; off by default, and the stored form has no field), and the daemon reads the registry through `ExecMcpProfiles` in `rooms/ai/mcp_profiles.rs` (`bridge.rs` passes it as `OrchStartup.profiles`). **Only profiles that are approved (`approved`)** have effect; re-approval needed, off, or nonexistent profiles are false (fail closed). Turning it on goes through the `re-approval` (`재승인`) review in `execProfileModelSet`, creates a new digest, and ends that profile's sessions and tokens. Turning it off is a narrowing and applies immediately. From 2026-12-10, `rw` has no effect (if on, it can receive and send delegations). There is no per-project ACL yet, so active participants can delegate to every project under the root. **Code written, before compile and test.**
- **Project identity**: `TalkStore` does not provide a file ID, so `projectFileId` is replaced by sha256 of the canonical path (a folder swapped into the same path is not distinguished by this; lane start rechecks the folder).

### 8.2 Confirmation request card (`request_approval`, decided and implemented 2026-12-10)

- **Non-blocking.** `request_approval{title, detail, options?}` creates a card and immediately returns `{cardId, state:"pending", expiresAtMs, note:"the answer grants no permission"}`. The agent reads `{state: pending|answered|expired|cancelled, answer?}` with `get_approval_result{cardId}`. Only the token of the run that created the card (same agent, lane, session, and generation) can read it; static (lookup) tokens do not have the two tools. Both tools appear in the list only when `mcp.approval_request` is on.
- **Options.** If none, `["예","아니요"]` (Yes, No). The limit is the same as `valid_confirm_answers` (≤ 32 B, no `|`, `[`, `]`, or control characters; 1..4 items; no duplicates).
- **Question being signed** = title + `\n` + description (keeps the 4096 B truncation of `confirm_text`; the wording format and vectors are unchanged).
- **Card lifetime.** No time limit since 2026-12-14 (previously 30 minutes; `expiresAtMs` is now 9999-12-31T23:59:59Z). Pending cards are sent again without a sequence after a device's `sync.complete`. The card (`confirm.card`) and answer state (`confirm.card.update`) are persistent kinds in the group room record. If the run or lane ends, or on emergency lock, a card not yet answered becomes `cancelled`. The registry is in memory (64 total, 4 unanswered per run, finished cards forgotten after 30 minutes); after a Bridge restart it becomes `confirm.unknown`. Call limit 3 per minute.
- **Phone flow.** Card: title, description, answer buttons, and "Bridge does not control execution · This answer grants no permission" (「Bridge는 실행을 통제하지 않습니다 · 이 답은 아무 권한도 주지 않습니다」). When an answer is pressed, `confirm.answer{roomId, cardId, answer}` is sent → Bridge issues the `agent.confirm` challenge for that answer → the phone rebuilds the full wording from the card and the chosen answer, checks it, and signs with the existing signing sheet → Bridge rebuilds the binding from the live card and profile, runs `verify_and_consume`, changes the card to `answered`, and keeps the answer for `get_approval_result`. The permission is the same as delegation approval (`ROOM_APPROVE` + room management). No system line is created in the group room (optional).
- Wire details are in PROTOCOL §13.7; tests are SEC-CONFIRM-01..05.

## 9. Automatic CLI registration

> **2026-12-11: Claude Code and Codex are not registered.** Because the lane receives the server through its command line at start (§7 "MCP setting per lane"), a user-settings entry is not needed and is harmful (401 for other sessions). `mcpApply`, `mcpPreview`, and `mcpDetect` return for this CLI `reason:"laneConfig"` (no plan, `autoApply:false`) and **manual guidance to remove the old entry** (`claude mcp remove agettalk --scope user`, `codex mcp remove agettalk`). With `laneConfig:true` in `mcpStatus`, the PC screen shows "Connected automatically in the AI room", and the old entry written by Bridge (`connection:auto`) is removed by the existing reviewed `mcpRemove` (backup → atomic write → re-read → record). The only action that actually deletes the file is the owner's operation on the PC screen. Gemini is as described below.

### 9.1 Structure

- Pure logic: `mcp_reg/{mod,claude,codex,gemini}` in `bridge-rooms`. File operations: daemon management channel. Traits: `detect → capabilities → preview → backup → apply → verify → remove(owned) → restore`.
- **detect is static and read-only** and runs only when the owner presses "Turn on connection". It reads only files of approved execution profiles (those whose hash matches): `package.json` beside the entry file, Windows VERSIONINFO, known version folder names. **It never runs any binary.**
- The capability table (per version range) is **values filled in from the documentation and `verified=false`**; nothing has been confirmed with the real CLIs: claude (header `${VAR}` expansion), codex (`bearer_token_env_var` in `[mcp_servers.x]`), gemini (`headers` `$VAR` in `settings.json`).

### 9.2 Conditions and writing

Apply requires that **all** of the following are met: the version is in `cli_verified_version` (shown on the owner's PC after the actual checklist), the agent's lane is not running, the file hash at preview time equals the current hash (CAS), backup succeeded, and the PC confirmation word is entered.

- Write a temporary file in the same folder and rename it. Reject links; reject anything over 4 MiB. Keep BOM and CRLF.
- JSON: a scanner that tracks positions changes **only** the `mcpServers.agettalk` section, then re-parses and proves that **only our one key changed** (do not enable `serde_json`'s `preserve_order`).
- The config file contains **no token values**, only environment variable references. A CLI that cannot use references is `static_ro`: a static token bound to the agent, read tools only, revocable, only its hash stored, and the value is shown once on the PC.
- Removal: only entries named `agettalk` that carry our fingerprint. Otherwise, manual guidance.
- Restore: only when the current hash equals the hash last written. If different, show the diff and ask.
- Backup: data folder `mcp-backups/` (ACL), 5 generations.
- The **manual path** always shows the exact fragments/commands and says "Bridge does not execute this."

### 9.3 What can be tested with mocks

Parsing, splice, and semantic diff of synthetic fixtures; idempotence; CAS conflicts; backup/restore round trip; removal of only owned items; rejection of corrupted, linked, or oversized files; rejection of unverified versions; detect runs nothing (a fake binary that writes a marker); fake HOME (`AGETTALK_TEST_ROOT`, D drive). **The real CLI config format is not tested.**

## 10. Approval connections

- New challenge kinds (the approve-v1 wire format **does not change**): `delegation.approve` (target name, profileId/digest, `cwd=project:<name>` (not a path), text v2 (below), `requestId=taskId`), `schedule.approve` (normalized schedule JSON; long instructions as sha256 + leading part), `agent.confirm`.
- **`delegation.approve` text v2 (2026-12-09, requires phone mirror — see PROTOCOL §13):** lines are joined with `\n`, and there is no line break after the final line. ① `[from @<from> · depth <n> · mode <ro|rw>]` ② `[instruction <total instruction bytes> bytes]` ③ up to 2048 bytes of the instruction or less from its start (cut at a UTF-8 boundary), split into lines (split at `\n`, `\r`, VT, FF, U+0085, U+2028, U+2029; `\r\n` counts once; empty lines, including an empty line after a trailing line break, also count as one line), each line prefixed with `> ` ④ if truncated, `[… <total instruction bytes> bytes · sha256:<full instruction sha256 hex>]` ⑤ `[action sha256:<actionDigest hex>]`. The instruction only appears inside lines that start with `> `, so it cannot imitate `[from …]` or `[action …]` lines. If the delegation instruction contains `\r` (alone), VT, FF, U+0085, U+2028, U+2029, control characters other than `\n` and `\t`, or bidirectional control characters (U+200E/200F/061C, U+202A..202E, U+2066..2069), submission fails with `proto.invalid`. Test vector: `delegation_approval_fields` in `bridge-rooms/src/tasks.rs` (`"[from @claude · depth 1 · mode rw]\n[instruction 20 bytes]\n> Fix the failing test\n[action sha256:0a…]"`).
- The `current` passed to `verify_and_consume(current)` in `approval.sign` is **rebuilt from live data at signing time**, not the binding saved at issuance (`Orchestrator::live_delegation_binding`: task still `pending_approval`, target, profile digest, project, root revision, text, digest). `schedule.approve` passes the saved binding (reconstructed asynchronously), and the scheduler's `approve` re-compares the text digest against live data. Issued challenge memory expires at `CHALLENGE_TTL` + 30 seconds, and when full, the entry that expires soonest is dropped first.
- `actionDigest = sha256(canonical JSON{taskId, rootTaskId, parentTaskId, from, to, toProfileDigest, projectId, projectFileId, rootRevision, mode, instructionSha256, limits})`. **Recomputed immediately before dispatch**; if it differs, `approval.stale` (0 executions).
- Default policy: delegation is **signed**, but it is skipped when a `standing_approval` exists that is within scope, expiry (≤ 30 days), and count limits (owner switch `standing_approvals`, default off; since 2026-12-10 every delegation is a write task, so a standing approval only pre-authorizes sending the task, and file writes etc. inside the task are blocked by the CLI's own approval request). Schedule firing = the approved schedule itself. **A CLI prompt detected by the PTY can never be pre-approved.**
- If no device is connected, wait. Since 2026-12-14 a delegation approval has no time limit (previously 30 minutes → `rejected{approval_expired}`): the owner may sign hours later, and the live action must still match its digest (`approval.stale` otherwise). The emergency block rejects every pending one (`rejected{emergency_locked}`). After `sync.complete` the latest `task.state` of each task waiting on the owner is sent again without a sequence.

## 11. Scheduler

### 11.1 Creating

Owner decision (2026-12-08): **schedules are created in the group room chat.** The chat's **confirmation card is the default creation and approval UI**. The dedicated list screens (PC and phone) remain for pause, resume, delete, and records. No chat slash commands are created.

**Flow**

1. The user writes something like `@Codex #왔다감 매일 새벽 3시에 테스트 돌려줘`.
2. Agettalk's **fixed rule parser** (`talk.rs`) finds **only** `@agent` and `#project` tokens and passes the rest of the sentence to that agent unchanged. Agettalk does **not understand** natural language (it does not read schedule words, SEC-SCHED-11). If the lane has MCP execution rights, Bridge prepends a short header to the delivered turn (the resolved project name, and the fact that a `schedule_task` tool exists). This is **only data guidance, not permission.** Without MCP there is no header and this flow cannot be used (alternatives: the PC management screen or the phone schedule form, both signed).
3. The agent interprets the sentence and calls the MCP `schedule_task` with structured fields (daily at 03:00, instruction text, etc.). The project is set by **the token binding, not by an argument**, and the target agent is the caller itself (except when the owner separately approved otherwise). Bridge creates only a **draft (DRAFT)** and binds it to the original `groupMessageId` and the execution identity. At most 3 open drafts per execution; without approval they expire after 30 minutes.
4. Bridge posts a **confirmation card** in the group room: agent icon and name, project name, the interpreted rule (in plain words, owner's timezone, next 3 runs as local time + tz), **the full instruction text sent on each run**, values for overlap, miss, retry, maxRuntime, and end (defaults marked), and the **user's original sentence** beside it so interpretation errors are visible, plus the text "Runs only while the PC and Bridge are on." Read-write (rw) schedules show their write mode prominently. Buttons: **Register** (「등록」) (approve-v1 `schedule.approve` signature — normalized schedule JSON + digest; also possible from PC management), **Edit** (「수정」) (opens a pre-filled form), **Cancel** (「취소」). Ambiguous or missing values (no time, ambiguous date, unknown tz) are **not guessed**: they are shown as a "confirmation needed" field on the card, or a tool error makes the agent ask the user. **An agent cannot approve its own draft.**
5. After registration, the scheduler (ordinary program code, not AI) watches the time and fires. No AI stays running while waiting. At firing, a **new session and generation** for that agent starts and delivers the saved instruction (only then does the AI run). The result appears in the chat as an agent message labeled with "schedule name + occurrence time", and the owner sees it when opening the app.

**Constraint:** this flow works only when the CLI is **connected to the Bridge MCP** (a manual connection is also accepted). The actual CLI connection is **not verified** in this environment. The gate `mcp.schedule_draft` for `schedule_task` also requires `mcp.server` and the agent's verified-or-manual MCP connection.

Creating directly on the PC, with approval by the confirmation word, is also possible. The card's content must match the digest that is signed ("what you see is what is saved", SEC-SCHED-14). Text such as "registered" in the agent's output, or forged card text, activates nothing (SEC-SCHED-15). An unsigned, expired, or other-device approval does not activate (SEC-SCHED-13).
- Edits that widen scope require re-approval. Pause, delete, and narrowing require only `room.write` + the group room management ACL. If the digest is unchanged, resume without a signature.
- Firing happens only from the approved schedule record, always as a **new generation** (`resume:false`); an interrupted session is never continued. If the digest or the project fileId changes, the schedule becomes `needs_reapproval` (paused). One path: `Orchestrator::submit(TaskSpec{origin:Schedule})`, with no separate executor.

### 11.2 Time calculation

- Pure functions in `bridge-rooms/schedule.rs`, using `jiff` (a new direct dependency — **approved by the owner**: `jiff` 1.1.0 and `jiff-tzdb` 1.0.0, pinned exactly; the config-file `toml_edit` 0.25.21 and `toml_writer` 1.2.0 are pinned the same way. The actual versions are in `Cargo.toml` and `THIRD_PARTY.md`).
- interval = a UTC duration. daily/weekly = the wall clock in the timezone. A local time that does not exist moves forward by the gap (02:30 → 03:30). A repeated time fires **once, at the earlier occurrence**.
- Storage: UTC `nextDueUtc` + original intent + IANA tz + tzdb version. `occurrenceKey`: interval uses `n`; daily/weekly uses `YYYY-MM-DDTHH:MM@tz`.

### 11.3 Firing fence

(1) Store cursor CAS in a store transaction → (2) history `occurrence` row (UNIQUE) → (3) enqueue. If it dies after 1 and before 2, mark the record `needs_confirmation` and **do not fire again.** Even if history.db is rolled back, the store cursor prevents duplicate firing (T81).

### 11.4 Policy

| Item | Value |
|---|---|
| Overlap | `skip` (default) \| `queue` (max 1) |
| Retry | Only failures **before** input is written (start failure, identity check failure, lane in use, lock timeout or refused deadlock), max 3 times, at 1, 5, and 15 minutes. If it was written or the state is unknown, no retry |
| maxRuntime | None by default (2026-12-14; was 30 minutes, `maxRuntimeSec` = `4294967295` means unlimited). A set value: stop + `timed_out` |
| End | `until`/`count` |
| Missed runs | `skip` (default) \| `once_on_return` (latest one only) |
| Clock | 30-second tick; if the wall clock and monotonic clock differ by more than 2 minutes, recalculate and record |
| Prompt | `onPrompt`: `wait` (default, until maxRuntime, then `timed_out`) \| `fail`. When the owner answers on the card, the handover of the system-principal lease is audited |
| monitor | Minimum interval 5 minutes, max 7 days and 200 runs; condition = the run's `conditionMet`, or a fixed string set by the owner matches; no shell conditions |
| Limits | 32 active schedules; interval ≥ 15 minutes |

The UI shows "Runs only while the PC and Bridge are on" (「PC와 Bridge가 켜져 있을 때만 실행」), the next run (local time + tz), history, failure reasons, and pending approvals. The owner sees results by opening the app (task results · `output_ready`). Notifications are a follow-up: only an outbox hook exists; there is no consumer.

### 11.5 P4b·P4c implementation notes (2026-12-08, code written, before compile and test)

Code: `crates/bridge-daemon/src/sched/` (`mod.rs` loop and errors, `engine.rs` tick, `drafts.rs` drafts, `lifecycle.rs` owner commands, `model.rs` pure helpers, `ports.rs` ports, `mcp_impl.rs` MCP backend); message formats are in PROTOCOL §13.6. **The build gate was turned on by the owner's decision on 2026-12-10** (the owner's `scheduler` switch is off by default; when it is off, the tick reads nothing). Daemon wiring (P4d) and PC management commands (P4e) were compiled and unit-tested on 2026-12-10 (fake environment). Real CLI and phone verification is still pending (see "Wiring" below).

- **Loop**: a Tokio timer runs until the next run time (minimum 250 ms, maximum 30 seconds). One tick and all owner commands are serialized through a single async mutex.
- **Fence order** (§11.3): store cursor CAS (`Conflict` or an unknown result ⇒ do not fire) → history `occurrence` claim (`Duplicate` or an error ⇒ do not fire) → `Orchestrator::submit(origin Schedule, Caller::Scheduler, idempotency key = occurrence key)`. The first tick after start tries to claim the recent cursor key without a task: if it is newly claimed (died between 1 and 2, or history was rolled back), it notifies `needs_confirmation{fence_interrupted}` and **does not fire**. The key-order check (`model::key_after`) blocks keys before the cursor and the same key.
- **Policy**: occurrences within 2 minutes are on time; older ones are missed runs (`skip` by default, or `once_on_return` for the latest one). Overlap `skip`/`queue` (queue of 1). Retry only on submit rejection (`history.unavailable`, queue_full, lock timeout) or pre-write failure reasons (`lane_busy`, `lane_start_failed`, etc.), using the backoff in the record and key `<key>/r<n>`. Follow-up firing state (attempt count, next retry time, task id) is saved immediately in the schedule record's `retries` (max 4 entries, 2026-12-09) and re-read at the first tick after start: a restart does not reset the count or lose a waiting retry. (If saving fails, memory holds it until then; after a restart only the last saved state is known; no audit entry.) maxRuntime is enforced by the orchestrator. If the wall clock differs from the monotonic clock by more than 2 minutes, that tick fires nothing and notifies `schedule.clock`; if the clock jumped forward, past occurrences are skipped with `missed{clock_jump}`. If the profile digest, folder file id, or tzdb marker changes, the schedule goes to `needs_reapproval`. (The tzdb marker is the first 16 hex of the sha256 of the tzdb marker string. From 2026-12-09 the marker string is not a constant but `jiff-tzdb-<VERSION>+sha256:<first 16 bytes of the hash of all bundled zone names and data>`, so it changes when tz data changes even if the release name stays the same. See `schedule::tzdb_version`.) Monitor requires `scheduler_monitor` to be on and ends at `maxCount` or `maxDuration`.
- **Drafts**: the target is the calling run itself (binding); the project is bound; rw only with an rw token and an rw profile. A wall-clock rule with no timezone gives `schedule.needs_confirmation`; an unknown tz, a nonexistent date, a past time, or an interval out of range gives `schedule.invalid`. Defaults: overlap skip, missed skip, 3 retries at 1, 5, and 15 minutes, maxRuntime none (2026-12-14; was 30 minutes), onPrompt wait. No draft expiry (2026-12-14; `draftExpiresAtMs` = 9999-12-31T23:59:59Z, the same field, no schema change; the emergency lock removes every draft as `schedule.card.update{expired}`). Draft id = schedule id.
- **Approval digest**: the sha256 of the definition JSON (including all policies, the instruction sha256, tz, tzdb, and the reference time) is put in as `def=` at the end of the `rule` line of `schedule_text` and bound to the signature (same as the card `digest`).
- **Wiring (P4d·P4e, compiled and unit-tested 2026-12-10)**: `enable_orchestration` in `orch_wire.rs` creates and runs the scheduler only when an orchestrator exists, `scheduler` is actually on (at startup, or when the owner turns the switch on while running via `start_orchestration`; no restart needed since 2026-12-10), and a schedule store (which requires history) exists. `SchedSink` = group room sequencer; `DraftOrigin` = the owner message the lane last received. MCP `schedule_task` uses `SchedSlotBackend` (without a scheduler: `feature.disabled`). When the owner switch changes, it wakes up; it stops when Bridge shuts down. Group room `schedule.*` commands, `approval.sign` routing, and `ai.orch.v1`/`ai.sched.v1` notifications are in PROTOCOL §13.6 "Daemon wiring". PC management commands `scheduleList`, `schedulePause`, `scheduleResume`, `scheduleDelete` (`admin/schedule.rs`, rules in `sched/pc.rs`, audit `schedule_changed`) are in the PROTOCOL §13.6 appendix. `TaskStore::approved_schedule` uses `sched::model::approved_view` (deduplicated).
- **Differences from the design**: (1) occurrence is claimed without a task (since submit creates the task row directly); the link is `originRef=schedule:<id>` + idempotency key. (2) The scheduler does not store result text (lane message bubble only; only the final state and reason go in `schedule.occurrence`). (3) `schedule.*` events go to the sink after the store commit, not to the history outbox. The sink hands them to the group room sequencer for **persistent** storage (owner decision 2026-12-08: group room seq, sent only after commit, returned via replay, snapshot, and `history.page`; `task.state` and `message.agent` are the same). `schedule.clock` is saved only when `needsCheck` changes. A card that exceeds the history body limit is saved without `originalText`; if it still exceeds the limit, it is not sent. The store commit and event saving are not one transaction (the store is the truth; `schedule.list` re-reads it). Format and rules are in PROTOCOL §13.1 "Persistence". (4) Standing approval is not used for schedule firing: the firing authority is the schedule approval itself, and the orchestrator re-checks it with `approved_schedule`. (5) `title` is not stored. (6) Enforced from 2026-12-09: with `onPrompt:fail`, when a prompt appears during a scheduled run, the run ends immediately as `failed{on_prompt_fail}`, the lane stops, and nothing is answered (no retry). The monitor `conditionMet` is shown only when that run's own token sends `send_message{conditionMet:true}` together with that dispatch's `completionCode` (scheduled tasks only, in memory only; a restart between the report and the scheduler's check loses it). After the task ends, the scheduler reads it once and ends the schedule as `ended{condition_met}`. The owner's fixed-string condition (`textEquals`) is **not yet evaluated** (it conflicts with the rule of not reading lane output, so a decision is needed). The `wait` upper bound is not "until maxRuntime" as the design says but the existing wait cap (min(30 minutes, maxRuntime)). (7) Only `schedule.reject` is provided, instead of `schedule.edit` and `schedule.cancel`.

### 11.6 What the phone confirmation card checks and what it cannot check (2026-12-09, phone security review #2·#5·#12)

The phone (`apps/mobile/lib/session/ai_talk_orch.dart` `_matchesCard`), on receiving a `schedule.approve` challenge, goes to the signing step **only if it rebuilds the full signed text from the card values and the bytes match** (SEC-SCHED-14). Right before signing, it repeats the same check with the current card and participant values (if they changed in between, it discards with `changed`).

- **Intent part of `rule`**: the phone rewrites the card `intent` to the same bytes as `ScheduleIntent::to_json` (`approve_v1.dart` `scheduleIntentJson`: serde derive format — `kind` tag first, then fields in **declaration order**, no whitespace. It does not sort, so it is not `canonicalOrchJson`. Example: `{"kind":"interval","everySec":900}`). It does not unpack the received `rule` to compare, so duplicate keys, `1` vs `1.0`, and differences in key order or whitespace are all mismatches. Intents outside the four shapes (`once`, `interval`, `daily`, `weekly`) cannot be checked, so it does not sign them. (If a new shape is added, the phone must be changed too.)
- **Target**: the challenge `target` and `profileId` must match the participant line (name and handle) for the card's `agentId`. If the participant or name is unknown, reject (fail closed). The profile ID of a group room agent = agentId (`orch_wire.rs`).
- **The `def=` definition digest cannot be recomputed.** `definition_json` also contains values that are not on the card (profile digest, project file id, tzdb marker, `anchorUtcMs`). So the phone checks by putting the card's `digest` as-is at the end of `rule`: it only confirms that the card digest and the signed digest are the same. **Policy values shown on the card (`overlap`, `missed`, `retry`, `end`, `onPrompt`, `monitor`) are display only**; they are bound to the signature only through this digest. (If Bridge builds the digest from a definition that differs from the card's policy values, the phone will not notice.) Only `maxRuntimeSec` is bound directly by the signed text (`maxRuntimeMs`). The phone card shows the full digest (`def=…`), so it can be compared by eye with the values on the PC management screen. For the phone to verify the definition digest, the card must carry those inputs (or the definition JSON itself). This is a decision to make before turning the gate on.
- **Hidden characters**: if the card's instruction, rule text, or original text contains hidden characters (bidi controls, tag characters U+E0000–E007F, zero-width characters, etc.), it shows a warning "Hidden characters: N" (「숨은 문자 N개」) and disables the Register button until the owner expands them (⟨U+XXXX⟩) to view. The signing sheet is always shown expanded and also reports the count.
- These kinds (`schedule.approve`, `delegation.approve`, `agent.confirm`) had their gate turned on by owner decision on 2026-12-10 (`ApproveV1Gates.enabled`, native `ORCH_KINDS`/`orchKinds`): the phone signs after the check. `agent.confirm` is issued only as the answer to the confirmation card (§8.2).

## 12. System principal

Change the string `device_id` in `rooms/ai/queue.rs:18` and `lease.rs:25` into a **principal enum** (device, PC, system, run). Delegation and schedule firing are system/run principals, and every lease handover and approval response is left in the audit.

Implementation (P3d): `orch::principal::Principal { Device(id), System(SystemReason) }`, `SystemReason = owner_task | delegation | review | schedule`. PC and run are not separate variants: the PC uses the management channel without a lease as before, and work created by a run is written to the lane as `System(delegation|review)` (who requested it is in the task record's `originRef`). The system lease key is `@system:<reason>`, so it cannot collide with a device ID (the `check_id` character set has no `@`). The phone cannot take a system lease (no takeover), and task input is not written to a lane whose lease a device holds (fails before writing with `lane.lease_held`).

## 13. Feature switches

Two layers: (1) **build constants** in `bridge-rooms/src/features.rs` — only slices that have tests are flipped; (2) the owner's **runtime toggle** in store `ai_features` — PC only, off by default, confirmation word required, audited. Both must be on for it to work.

## 14. Gate tests (required before turning on)

| Switch | Tests required |
|---|---|
| `mcp.server`+`mcp.read` | SEC-MCP-01 reject non-loopback, 02 Host mismatch and rebinding → 403, 03 Origin → 403, 04 missing, wrong, revoked, or expired token → 401, 05 size, batch, duplicate keys, unknown fields, 06 identity fields rejected and token A cannot act as B, 07 `tools/list` follows the switch, 08 emergency block refuses changes |
| `mcp.post` | The above + SEC-DLG-07 (`@x` in agent text or in `send_message` does not create a task; T66 regression) |
| `delegation.read` | SEC-DLG-01 self-delegation, 02 A→B→A, 03 depth, children, tree, budget, rate, 04 project permissions, 06 digest mismatch, no signature, or expiry → 0 executions, 08 restart (running→needs_confirmation, queued→held, 0 dispatch), 09 idempotency |
| `delegation.write` | + SEC-DLG-05: two rw tasks on the same project are not dispatched together, stale fence writes rejected, handoff round trip, ancestor lock rejected immediately, no deadlock within the time limit |
| `mcp.schedule_draft` / `scheduler` / `scheduler.monitor` | SEC-SCHED-01 firing idempotency (restart, history rollback), 02 DST vectors (New_York, Berlin, Lord_Howe 30 min), 03 missed runs, 04 overlap, 05 retry (pre-write only) and backoff, 06 maxRuntime, 07 resuming an interrupted session **0** (SEC-PROC-07 concurrent pass), 08 digest change → paused, 09 phone creation without signature and agent drafts are inactive, 10 monitor limits, 11 token parser reads only `@` and `#`, 12 draft is bound to the credential's identity and project (cannot be overwritten by arguments), 13 no signature, expiry, or other-device approval activates, 14 card content = signed digest, 15 cannot activate via the agent's "registered" text or a forged card, 16 draft flood limits and expiry, 17 visibility of misinterpretation (original text + interpreted fields). `mcp.schedule_draft` also requires `mcp.server` and the agent's MCP connection (verified or manual) |
| `mcp.approval_request` / `standing_approvals` | Approval tests + PTY prompts cannot be pre-approved |
| `cli_reg.auto_apply` (per adapter, per owner-verified version) | SEC-REG-01 zero writes to unverified versions, 02 CAS, 03 backup and restore, 04 idempotency, 05 removal of only owned items, 06 detect runs nothing, 07 rejection of links and size, 08 semantic diff |

## 15. Slices (order)

| # | Content | Notes |
|---|---|---|
| P3a | Docs (this document, PROTOCOL §13, T74~T86, SEC-MCP/DLG/SCHED/REG) | In progress |
| P3b1 | store tables (schema 5 edited directly) | Storage crate one slice at a time |
| P3b2 | history tables (task·task_dep·run·occurrence·outbox) | |
| P3c | Pure task logic (`bridge-rooms`: state machine, limits, cycles) | |
| P4a | Recurrence and DST pure functions | `jiff` owner-approved (1.1.0, pinned) |
| P3g1 | Registration pure logic (`mcp_reg`) | |
| P3d | Orchestrator: principal enum (`queue.rs:18`·`lease.rs:25`), queue, fence·handoff, restart recovery, approval connections, outbox commit | High risk |
| P3f | `launch.rs` run credentials | |
| P3e | MCP server (transport and auth first; tools after P3d) | |
| P3g2 | Registration file work + management commands | |
| P3h | PC screen | |
| P3i | Phone card | |
| P4b | Scheduler daemon | Code written (`bridge-daemon/src/sched/`), **before compile and test**. §11.5 |
| P4c | Schedule approval (chat confirmation card + `schedule.approve`) | Code written (`sched/drafts.rs`·`lifecycle.rs`, `bridge-protocol/src/schedule_frames.rs`), **before compile and test**. Wiring (connecting the MCP backend, routing group room commands, event sink, starting and stopping the scheduler) was written in P4d (§11.5 "Wiring") |
| P4d/P4e | Phone·PC confirmation card and schedule list (pause, resume, delete, records) screens | Daemon wiring, PC management commands, and screen connections are code written, **before compile and test** (§11.5 "Wiring", PROTOCOL §13.6). The `lastRun` and `reason` on the PC list are still always null |
| Gate | Flip build constants after gate tests pass | |
| Final | Full test run **once** | |

## 16. Risks and mitigations

| Risk | Mitigation |
|---|---|
| The same user process steals the MCP token | Session-lifetime token; change tools go through approval and policy; stated as a limit (T74) |
| Delegation floods and cycles | §3.2 limits, §4 cycle detection (T77) |
| Misunderstanding that a lock actually blocks real writes | §5 limits shown as-is in the UI and docs (T78) |
| CLI config corruption | No writes to unverified versions, CAS, backup, semantic diff (T79) |
| Malicious schedule from the agent's misinterpretation or an injected instruction | Confirmation card (checked against the original text) + signature + digest, rw marked, project and agent fixed by credential (T86) |
| Duplicate schedules and time zone errors | store cursor + occurrence UNIQUE, pure function vector tests (T81·T82) |
| Capability table differs from the real CLI | All `verified=false`; no automatic apply before the owner's checklist |
| `jiff` approval | Approved by the owner (exact version pinned). The new dependency has no findings in `cargo audit` |
