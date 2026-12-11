# AI 대화 오케스트레이션 설계 (MCP · 위임 · CLI 자동 등록 · 스케줄러)

2026-12-08 · 설계안(구현 전). 이 문서를 쓰는 동안 코드는 빌드·시험하지 않았다(소유자 규칙: 문서만). 기준 문서: [ai-talk-group.md](ai-talk-group.md)(§9·§10), [ai-cli-rooms.md](ai-cli-rooms.md), `docs/PROTOCOL.md` §12·§13, `docs/security/THREAT_MODEL.md` T74~T86, `docs/security/SECURITY_REQUIREMENTS.md` SEC-MCP·SEC-DLG·SEC-SCHED·SEC-REG. 이 문서의 모든 항목은 **미구현**이며 기본 비활성이다.

## 0. 보고 규칙 (구현 / 기본 비활성 / 실환경 미검증)

모든 진행 보고와 `SECURITY_TEST_RESULTS.md`는 아래 세 가지를 **따로** 적는다.

| 구분 | 뜻 |
|---|---|
| 구현됨 | 코드가 있고 mock·합성 fixture 시험이 통과함. 이것만으로 "동작한다"고 쓰지 않는다 |
| 기본 비활성 | 빌드 상수와 소유자 토글이 모두 꺼져 있음. 게이트 시험 통과 전에는 켜지 않음 |
| 실환경 미검증 | 실제 CLI(claude·codex·gemini)·실제 OS 시간대·실제 기기에서 확인하지 않음 |

- **mock 결과와 실제 CLI 결과는 항상 분리해서 적는다.** 능력 표(§9)의 모든 칸은 문서 기준이며 `verified=false`다.
- 실제 CLI 확인은 소유자가 PC에서 체크리스트로 한 뒤 `cli_verified_version`에 기록한 것만 "검증"으로 부른다.

## 1. 원칙

1. **일반 채팅·텍스트 출력은 절대 다른 에이전트를 실행하지 않는다.** 에이전트 출력, `send_message`의 `@x`, 붙여넣은 텍스트는 라우팅·실행에 쓰이지 않는다(T66·T72, SEC-DLG-07).
2. **인증된 MCP 요청은 별도의 제어 경로다.** 오케스트레이터가 권한·정책을 확인한 **뒤에만** 큐에 넣는다. **도구 호출은 실행 권리를 주지 않는다.** 실행 권리는 소유자 권한(ACL·프로필·승인)에서만 나온다.
3. 기본은 꺼짐이다. 두 겹의 기능 스위치(§14)가 모두 켜져야 하고, 게이트 시험이 없는 기능은 켜지 않는다.
4. 소유자 의도와 권한은 store에, 빠르게 바뀌는 작업 상태는 history.db에, 비밀과 잠금은 메모리에만 둔다.
5. Bridge는 어떤 CLI 바이너리도 **실행해 보지 않는다**(버전 확인 포함, §9).
6. 격리는 없다. 잠금은 Bridge가 쓰는 입력의 순서만 정한다(§7 한계).
7. 시스템 주체(스케줄러 등)가 한 일은 모두 감사에 남고, 승인된 레코드 밖의 일은 하지 않는다.

> **읽기 전용(`ro`) 모드는 없다 (소유자 결정 2026-12-10, SEC-OPEN-01 closed, THREAT_MODEL T80/T84).** 예전 `ro` 작업·토큰·lane은 sandbox로 강제되지 않았으므로(2026-12-09 보안 리뷰) 제거했다. 에이전트의 MCP 접근·MCP 토큰·lane·위임 작업·상시 승인은 모두 쓰기로 다룬다. 보호는 CLI 자체의 승인 요청과 agettalk의 승인 전달이다(권한 생략 플래그에 경고를 붙이지 않음). 프로젝트 쓰기 잠금·순서·handoff fence는 **충돌 방지용**으로 남는다. 위임 스위치는 `delegation_read` 하나(이름은 저장 호환을 위해 유지, `delegation_write`는 없앰). wire·저장은 `ro`/`rw`를 받아 쓰기로 읽고 늘 `rw`를 쓴다. 아래 본문의 ro 관련 문장은 이 결정으로 대체된다.

### 1.1 저장소 지침 확인 (2026-12-08)

도구 기반 위임을 **금지한 지침은 없다.** 관련 문구는 다음뿐이며 모두 이 설계가 지킨다.

| 위치 | 내용 | 이 설계의 처리 |
|---|---|---|
| `ai-cli-rooms.md:172` + SEC-PROC-07 | Bridge 재시작 → `interrupted`, 자동 실행 없음 | 재시작 시 위임 작업은 재실행하지 않는다(§6). 스케줄러는 중단된 세션을 이어 쓰지 않는다(SEC-SCHED-07) |
| `AGETTALK_CLAUDE_CODE_REQUEST.md:97` | 임의 CLI에 `--version`을 자동 실행하지 않음 | detect는 정적·읽기 전용(§9) |
| `AGETTALK_CLAUDE_CODE_REQUEST.md:90` | 프로세스·프롬프트 종료 시 stale 처리, 만료 후 응답 자동 실행 금지 | 승인 만료 → `approval.stale`·`approval_expired` |
| `AGETTALK_CLAUDE_CODE_REQUEST.md:838` | 자동 승인을 기본 활성화하지 않음 | 상시 승인은 기본 없음, PTY 감지 프롬프트는 사전 승인 불가 |
| `AGETTALK_CLAUDE_CODE_REQUEST.md:92` | 기본 자동 승인 금지, 출력 감지만으로 CLI 동작을 막을 수 없음 | 같음. "Bridge가 실행을 통제한다"고 주장하지 않음(`agent.confirm` 카드 문구) |

## 2. 데이터 모델

### 2.1 store (schema 5 직접 수정, 마이그레이션 없음 — 설치된 곳 없음)

| 테이블 | 내용 |
|---|---|
| `schedule` | 승인된 스케줄 레코드: 정규화된 정의, 소유자 서명·PC 확인 기록, digest, `nextDueUtc`, 커서, 상태(`active`·`paused`·`needs_reapproval`·`ended`) |
| `standing_approval` | 범위(위임 에이전트·대상·프로젝트), 만료(≤ 30일), 남은 횟수. 위임 작업에만 쓰이고 CLI/PTY 권한 프롬프트에는 답하지 않음 |
| `mcp_registration` | CLI별 등록 상태: 마지막으로 쓴 파일 hash, 소유 지문, 백업 세대 |
| `cli_verified_version` | 소유자가 실제 체크리스트 뒤 표시한 (adapter, 버전 범위) |
| `ai_features` 상태 행 | 소유자 런타임 토글(§14) |

저장소 crate는 **한 번에 한 슬라이스만** 고친다.

### 2.2 history.db (빠르게 바뀌는 작업 상태)

| 테이블 | 내용 |
|---|---|
| `task` | 작업 본문(instruction은 길면 해시+앞부분), 상태, 이유, 깊이, root·parent, 모드, 프로필 digest, 프로젝트 fileId, 한도 |
| `task_dep` | 부모-자식·`waiting_child` 관계 |
| `run` | 실행 시도(작업당 여러 번 가능), lane·generation, 입력을 썼는지 여부(`inputWritten`) |
| `occurrence` | 스케줄 발화 기록. `UNIQUE(scheduleId, occurrenceKey)` |
| `outbox` | 보낼 이벤트. 상태 전이·그룹 이벤트와 **같은 history 트랜잭션**에서 커밋하고 커밋 **뒤에** 보낸다 |

- task 계열은 자체 보관 규칙: 끝난 작업 90일·10,000행. 위임 지시문 전체는 오래 보관하지 않는다.
- **최종 형태(P3b 어댑터, 2026-12-08, 컴파일·시험 전):** 오케스트레이터의 `orch::store::TaskStore`는 `orch/store_impl.rs`의 `StorageTaskStore`가 구현한다(`bridge.rs`가 history가 열렸을 때 `OrchStartup.task_store`로 넘김). 저장소가 불변식의 기준이다.
  - `task` 본문은 오케스트레이터 레코드의 모든 필드(`origin`, `fromAgent`·`fromProject`·`fromLabel`, `toAgent`·`toHandle`·`toName`·`toProfileDigest`, `project`·`projectId`·`projectFileId`·`rootRevision`, `instructionSha256`, `maxRuntimeMs`·`maxResultBytes`, `handoff`, `actionDigest`, `treeStartedMs`)에 저장소 고유 `result`·`requestedBy`·`occurrenceKey`(스케줄 발화의 idempotency key)·`revision`을 더한다. `stateSinceMs`는 `updatedAtMs`다. 검사: `origin=schedule` ⇔ `scheduleId`, `delegation`·`review` ⇔ `fromAgent`·`fromProject`, 루트 depth 0(작업 없는 lane에서 위임한 루트만 1), 자식 = 부모 + 1, ≤ 2, `instructionSha256 = sha256(instruction)`, `project`는 경로가 아닌 이름. `originRef`·`idemKey`는 제어 문자 없는 1–256바이트 텍스트.
  - 끝난 작업의 지시문은 지우므로 어댑터는 빈 문자열로 돌려준다(해시는 남음). `depth`는 저장소에서 `u8`이며 넘치면 거부(감싸지 않음).
  - `submit_task_with_outbox`·`transition_task_with_outbox`가 작업·`task_dep`·outbox를 한 트랜잭션으로 쓴다. outbox 행에 `roomId`(빈 값 = 단체방 없음, 보내지 않고 확인 처리). `find_task(originRef, idemKey)`, `open_tasks()`(끝나지 않은 작업 **전부**, 1,024개 초과는 일부만 돌려주지 않고 거부).
  - `run`: 어댑터의 run id는 무작위 64비트(`run-<16 hex>`), `deliveryUnknown`은 `inputWritten`과 함께만 켜진다(다시 쓰지 않음).
  - 상시 승인: `StandingScope`에 위임 에이전트(`from_agent`)를 더했고, store의 `consume_matching_standing_approval`이 범위에 맞고 만료 전·횟수 남은 것 중 가장 먼저 만료되는 하나를 한 커밋에 쓴다(별도 감사 항목 없음, 큐에 들어간 작업이 기록). 승인된 스케줄은 store 레코드에서 `{scheduleId, agentId=agentProfileId, project, mode, active=state==active}`로 읽는다. 이 Bridge에서 에이전트 id는 실행 프로필 id와 같다.
- 비밀(실행 자격 토큰, 잠금, fence)은 **메모리에만** 둔다. 실행 자격은 `sha256(token) → binding` 맵이며 fence는 `(bootNonce, n)`이다.

## 3. 작업 상태 기계

상태: `draft`, `pending_approval`, `queued`, `waiting_lock`, `dispatching`, `running`, `awaiting_approval`, `waiting_child`, `held`, `needs_confirmation`, `succeeded`, `output_ready`(조용함·완료 미확인), `failed`, `timed_out`, `cancelled`, `rejected`.

### 3.1 누가 상태를 바꾸나

| 전이 | 행위자 |
|---|---|
| `draft` → `queued` / `pending_approval` | **오케스트레이터만**(정책 확인 뒤). 에이전트·휴대폰은 직접 못 함 |
| `pending_approval` → `queued` | 서명한 소유자 기기 또는 PC 승인. digest 재계산 일치 시에만 |
| `pending_approval` → `rejected` | 소유자 거부, 또는 TTL 30분 만료(`approval_expired`) |
| `queued` → `waiting_lock` → `dispatching` | 오케스트레이터(잠금 획득이 원자적) |
| `dispatching` → `running` | 오케스트레이터(입력 쓰기 직전 fence 재확인) |
| `running` → `succeeded` | **그 실행 자신의 토큰**이 **그 dispatch의 완료 코드**와 함께 보낸 `send_message{final:true, completionCode}`, 또는 소유자가 직접 표시. 그 외에는 안 됨. 완료 코드는 dispatch마다 새로 만든 128비트 값(`done-<32 hex>`)이고 작업 입력 텍스트 끝의 안내문 안에만 있다(환경 변수·이벤트·로그에 없음). 실행이 끝나면 사라진다(한 번만 쓸 수 있음). 틀리면 `task.completion_code` |
| `running` → `output_ready` | 조용함 감지(오케스트레이터). 완료로 표시하지 않음 |
| `running` → `awaiting_approval` | lane의 PTY 감지 프롬프트(미확인). 사전 승인 불가 |
| `running` → `waiting_child` | handoff 위임(§7) |
| `running` → `timed_out` / `failed` | 오케스트레이터(maxRuntime·시작 실패·`lock_timeout` 등) |
| `awaiting_approval` / `waiting_child` → `timed_out{wait_timeout}` | 시스템. `awaiting_approval`은 30분(`PROMPT_WAIT_MS`)과 `maxRuntime` 중 이른 쪽, `waiting_child`는 부모 자신의 `maxRuntime`. lane을 멈추고 잠금을 돌려준다 |
| `awaiting_approval` / `waiting_child` → `failed{process_exit}` | 오케스트레이터(기다리는 중 프로세스 종료) |
| any 진행 중 → `cancelled` | 소유자(`room.write` + 관리 ACL) 또는 부모 취소 전파 |
| 재시작 | §6 |

### 3.2 한도

| 항목 | 값 |
|---|---|
| 위임 깊이 | ≤ 2 |
| 작업당 자식 | ≤ 4 |
| 트리 전체 작업 | ≤ 10 |
| 트리 벽시계 예산 | 60분 |
| 작업 `maxRuntime` | 기본 30분, 최대 4시간 |
| 위임 실행 동시(Bridge 전체) | ≤ 2 |
| 에이전트별 대기 | ≤ 4 |
| 위임 호출 | 분당 6회/실행 |
| 토큰 예산 | **없음**(일반 PTY에서 측정 불가) |

넘으면 `delegation.limit`. 트리 예산이 끝나면 그 트리의 새 위임은 `delegation.limit`이고, 아직 시작하지 않은 자식은 **dispatch되지 않고** `queued`로 남는다(소유자가 취소). 원래 적은 `cancelled{tree_budget}`은 `tasks::transition` 규칙표에 오케스트레이터/시스템의 취소 간선이 없어(시스템은 `schedule_deleted`만) P3d에서 만들 수 없다 — 필요하면 `bridge-rooms` 규칙표에 간선을 추가해야 한다. 실행 중인 자식은 자기 `maxRuntime`(트리 남은 예산으로 잘림)에서 `timed_out`이 된다.

**P3d 구현 값(`crates/bridge-daemon/src/orch/`):** 입력 전달 감시 `DELIVERY_WATCH_MS` = 7초(lane 쓰기 한도 5초 + 큐 인계 2초; 지나면 `needs_confirmation{write_unknown}`, 다시 쓰지 않음), 조용함 `TASK_IDLE_MS` = 2분(입력이 쓰인 뒤 출력 없음 → `output_ready`), dispatcher tick 250ms. 위임 실행 동시 2는 `waiting_child` 부모를 세지 않는다(자식이 부모 자리를 기다리는 교착 방지). 부모 실행은 **자기 자식만** 지목해 취소할 수 있고(규칙표의 `ParentRun`은 직계만), 그 자식의 열린 자손은 시스템이 `cancelled{parent_ended}`로 가장 깊은 것부터 함께 끝낸다(2026-12-09 재검토; 아래); 소유자·PC 취소는 가장 깊은 것부터 전부 취소한다. 입력을 쓰기 전 거부(재확인 실패, `approval.stale`, lane 실패)는 `waiting_lock → dispatching → failed{<사유>}`로 기록한다(규칙표에 `queued`/`waiting_lock → rejected` 간선이 없음).

**2026-12-09 보안 리뷰 수정(코드 작성, 컴파일·시험 전):** 작업 생성은 한 번에 하나다(`Orchestrator::submitting` 뮤텍스, 멱등 조회부터 `open` 등록까지) — 동시 `delegate_task`가 자식·트리·속도·대기 한도를 함께 넘지 못한다. 소유자·PC 취소도 같은 뮤텍스를 잡고, 트리를 다시 읽어 열린 자손이 없을 때까지(최대 `max_tree`+2회) 취소한다. dispatch 직전 재확인은 부모가 끝났으면 자식을 `failed{task_parent_ended}`로 거부한다. 전달 여부를 모르는 입력(`needs_confirmation{write_unknown}`, 감시 타이머 포함)과 `dispatching`·`needs_confirmation` 중 취소는 **lane을 먼저 멈춘 뒤** 잠금을 돌려준다(실행 중일 수 있는 CLI가 잠금 없이 쓰지 않음). 그 작업은 다시 쓰지 않는다. 위임 지시문은 입력 하나에 안내문까지 들어가야 하고(`MAX_TEXT_BYTES` 16 KiB − `COMPLETION_NOTE_MAX_BYTES` 512), rw 위임은 2048바이트 이하(카드에 전부 보임)이며 `\r`·줄 구분 문자·양방향 제어 문자가 없어야 한다. 대기 상한 이후의 자식은 그대로 자기 `maxRuntime`까지 돈다(시스템 취소 간선이 없음).

**2026-12-09 추가(시스템 취소 간선):** 규칙표에 `Reason::ParentEnded`(`parent_ended`)를 더해 시스템 주체가 열린 작업을 `cancelled`로 보낼 수 있다(`CANCEL`: 시스템은 `schedule_deleted`·`parent_ended`만). `waiting_child` 부모가 대기 상한(`timed_out{wait_timeout}`)이나 프로세스 종료(`failed{process_exit}`)로 끝나면, 부모의 `finish`(잠금 반환: 맡긴 잠금이 프로젝트를 풀거나 조부모에게 감) **뒤에** `Orchestrator::cancel_orphans`가 `submitting` 뮤텍스를 잡고 열린 자손 전부를 가장 깊은 것부터 `cancelled{parent_ended}`로 끝내고 그 lane을 멈춘다. `running` 부모가 `maxRuntime`·`output_ready`·성공으로 끝날 때의 ro 자식은 여전히 자기 `maxRuntime`까지 돈다(이번 범위 밖). `tree_budget` 취소는 여전히 없다. 같은 날 `running → failed`에 `PromptDetected` 사유를 추가했다(아래 §11.5 `onPrompt:fail`, 오케스트레이터만).

**2026-12-09 재검토 수정(오케스트레이터 독립 재검토):**
- **멈춘 lane의 잠금:** 실행을 끝내며 lane을 멈추는 모든 경로(취소, `maxRuntime`, `wait_timeout`, `write_unknown`, `on_prompt_fail`, `parent_ended`)에서 프로젝트 잠금·lane 자리(`lane_runs`)·시스템 lease는 그 lane의 프로세스가 끝난 것이 확인될 때까지(`session.ended` 또는 방 phase가 실행 상태를 벗어남, `LaneDriver::running`) 붙잡는다. 최대 `STOP_WAIT_MS` = 10초(방의 kill 대기 5초를 덮음). 넘으면 lane을 **stuck**으로 한 번 기록하고 잠금·자리를 **계속** 쥔다(fail closed; 프로세스가 끝나면 그때 풀림, 아니면 Bridge 재시작까지). 그동안 같은 `(에이전트, 프로젝트)`에는 아무것도 dispatch하지 않는다. 작업 자체는 이미 끝난 상태(`cancelled`·`timed_out` 등, `write_unknown`은 `needs_confirmation`)이고, 그 뒤 소유자의 결정(`resume_held`·취소)도 잠금을 먼저 풀지 않는다. handoff 부모가 끝난 경우 자식의 반환이 끝난 부모의 claim으로 돌아가 부모 lane이 끝날 때까지 잠금이 유지된다.
- **전달 감시 경쟁:** `sent` 표시와 감시 타이머·lane의 `delivery_unknown`은 같은 상태 잠금 아래에서 확인하고 표시한다. `written`이 된 실행은 `unknown`으로 바뀌지 않는다. `needs_confirmation` 커밋이 실패하면(history 불가·경쟁) 실행은 `unknown`(가드 종료)으로 남고 감시가 다음 tick에 다시 커밋한다(`dispatching && delivery != written`). `written`인데 `running` 커밋이 실패한 경우도 감시가 다시 커밋한다.
- **취소 오류:** 열린 자손이 남으면 `Ok`가 아니다. 소유자·PC 취소는 작업 자체는 취소하되 그 오류(`history.unavailable`·`task.conflict`)를 돌려준다. 시스템의 `cancel_orphans`는 실패하면 매 tick 다시 시도한다(`OrchState::orphans`).
- **`final` 사전 확인:** MCP `send_message{final|conditionMet}`은 레인·세대·완료 코드와 작업 상태를 읽기 전용으로 먼저 확인하고(`Orchestrator::check_run_report`), 틀리면 **아무것도 올리지 않는다**(final 표시 메시지가 끝나지 않은 작업을 가리키는 일 없음). 확인과 완료 사이에 끼어든 변화(취소 등)만 글이 남고 작업은 그대로다.
- **떨어진 MCP 호출:** 분리 실행된 도구 작업은 전송 계층의 동시 실행 허가(전체·토큰별)를 나눠 가지고(`backend::CALL_HOLD`), 작업이 실제로 끝날 때 돌려준다. `504` 시간 초과나 끊긴 연결이 자리를 비우지 않으므로 고아 작업은 동시 실행 한도를 넘지 않는다.
- **상시 승인:** submit이 저장에 실패하면(history 불가, 같은 멱등 키) 쓴 사용 횟수를 돌려준다(`TaskStore::restore_standing_approval`, store `restore_standing_approval`).
- **시스템 lease:** `maxRuntime` + `SYSTEM_LEASE_SLACK`(30초)까지 유지되어, dispatcher가 실행을 끝내고(다음 tick) lane이 끝날 때까지(최대 10초) 기기가 lane을 가져가지 못한다. 오케스트레이터는 그 뒤 직접 놓는다.
- **완료 안내문:** 스케줄 발화의 작업 입력 안내문은 조건 보고도 알려준다(아래 §8 `task_text`).

## 4. 순환 검출

- 대상 에이전트가 **조상 에이전트 집합**(호출자 자신 포함)에 있으면 `delegation.cycle`. 자기 위임(A→A)과 A→B→A가 모두 여기서 막힌다.
- 같은 (에이전트, 프로젝트) lane이 **조상 작업을 실행 중**이면 거부한다(같은 lane에 입력을 쓰면 조상이 자기 자신에게 말하게 됨).
- 검사는 `delegate_task` 처리 안에서 상태 기록 **전에** 한다.

## 5. 쓰기 잠금 · fence · handoff

- 프로젝트 쓰기 잠금은 **작업당 하나**이며 dispatch 때 **원자적으로** 잡는다. 잡을 때마다 새 fence를 준다. Bridge가 lane에 쓰기 **직전**에 fence를 다시 확인한다. 오래된 fence의 쓰기는 거부한다.
- 부모가 잠금을 가진 채 **같은 프로젝트**에 쓰기를 위임하면 `handoff:true`가 필요하다. 부모 → `waiting_child`가 되고 부모 fence는 무효, 자식이 새 fence를 받는다. 자식이 끝나면 부모가 새 fence를 받는다. `handoff`가 없으면 즉시 `lock.ancestor_holds`(대기하지 않음, 교착 방지).
- 조상이 아닌 보유자: 큐에서 대기, 10분 뒤 `failed{lock_timeout}`.
- **한계(명시):** 잠금은 충돌 방지용이며 보안 경계가 아니다. 잠금은 Bridge가 쓰는 입력의 순서만 정한다. 이미 실행 중인 CLI가 스스로 파일을 쓰는 것은 막지 못한다(격리 없음, TG-D9). 문서·UI에서 "충돌을 막는다"고 쓰지 않는다.
- 모든 작업이 잠금을 잡는다(읽기 전용 작업은 없다, 2026-12-10). 한 프로젝트에는 한 번에 한 작업만 dispatch된다.
- git worktree는 **범위 밖**(P4 선택 항목, 지금은 하지 않음).

## 6. 재시작 복구

| 재시작 시 상태 | 결과 |
|---|---|
| `dispatching`, `running`, `awaiting_approval`, `waiting_child` | `needs_confirmation{bridge_restart}` — **다시 실행하지 않음**, 소유자가 결과를 보고 결정 |
| 위임에서 온 `queued`, `waiting_lock`, `pending_approval` | `held{bridge_restart}` — 소유자가 풀어야 함, dispatch 0 |
| lane 세션 | 기존대로 `interrupted`(SEC-PROC-07) |
| 메모리의 토큰·잠금·fence | 사라짐. 새 `bootNonce`로 이전 fence는 모두 무효 |

복구는 어떤 작업도 자동 시작하지 않는다. (구현: owner 작업의 `queued`·`waiting_lock`도 `held`가 된다 — `tasks::recover` 그대로. 복구가 한 건이라도 기록하지 못하면 오류로 끝나고 오케스트레이터는 닫힌 채(submit·dispatch 없음) 남는다.)

**승인 챌린지 바인딩(구현):** 작업에는 아직 lane 세션이 없으므로 `delegation.approve`의 `sessionId`는 트리의 `rootTaskId`, `generation`은 0이다. `roomId`는 단체방.

## 7. MCP 서버

- 직접 쓰는 최소 Streamable HTTP JSON-RPC, 기존 axum 위에 구현한다. **새 의존성 없음**(`rmcp`는 의존성 트리가 커서 채택하지 않음).
- `127.0.0.1:<고정 포트>`(store에 저장). **대체 포트 없음**: 못 열면 MCP를 끄고 PC에 알린다.
- 요청마다 **이 순서로** 검사한다.
  1. 접속 상대가 loopback
  2. `Host`가 정확히 `127.0.0.1:<port>` 또는 `localhost:<port>`
  3. `Origin`·`Sec-Fetch-*` 헤더가 있으면 403
  4. `Content-Type`이 JSON
  5. `MCP-Protocol-Version`이 허용 목록
  6. 본문 ≤ 64 KiB, 엄격 파싱(중복 키·모르는 필드 거부, 깊이 ≤ 32), 배치 거부
  7. `Authorization: Bearer` → sha256으로 찾고 상수 시간 비교
  8. 인증 실패는 사유와 관계없이 **같은 401**
- 한도: 토큰당 동시 4·분당 60, 전체 동시 16, 호출당 10초.
- `GET`은 405. 메서드: `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`(자세한 내용은 PROTOCOL §13).
- **실행 토큰**: lane 세션 시작 때 `launch.rs`가 만든다(32바이트). 묶임: `{laneRoomId, sessionId, generation, agentId, projectId, 허용 도구 집합, 현재 taskId, rootTaskId, depth}`(모드 없음, 2026-12-10). 세션 종료·프로필·root 변경 시 폐기. **긴급 차단은 레지스트리의 모든 토큰(lane, 정적)을 폐기하고, 차단 중에는 읽기를 포함한 모든 도구를 거부한다**(T74). 정적 토큰은 리스너 재시작·긴급 차단과 함께 사라지고 프로젝트에 묶이지 않는다(THREAT_MODEL 참고). 도구 인자에는 **신원 필드가 없다**(있으면 거부).
- `launch.rs` 환경 변수 규칙은 **예외 하나**: Bridge가 만든 `AGETTALK_MCP_URL`, `AGETTALK_MCP_TOKEN`. 프로필 플래그 `mcp:on`(과 효과 없는 호환 필드 `rw`)은 digest 안에 있다: 확장 digest 끝에 설정됐을 때만 `LP("agettalk-exec-mcp-v1") ‖ LP(on) ‖ LP(rw)`를 붙이므로 `mcp`가 없는 프로필의 digest·고정 벡터는 그대로다(`bridge_rooms::exec_profile::exec_profile_digest_ext`).
- 같은 사용자 권한의 다른 프로세스가 토큰을 훔칠 수 있다는 점은 한계로 남는다(T74): 토큰은 세션 수명·읽기/변경 범위로 제한한다.
- **lane별 MCP 설정 (2026-12-11).** CLI가 `agettalk` 서버를 찾는 곳은 CLI의 사용자 설정이 아니라 **그 lane 프로세스의 명령줄**이다(`rooms/ai/mcp_cred.rs::lane_mcp_args`). 사용자 설정(`~/.claude.json`, `~/.codex/config.toml`)에 항목이 있으면 토큰 변수가 없는 그 CLI의 다른 세션(소유자가 직접 쓰는 세션 포함)이 모두 끝점에 접속해 401을 받는다(Bridge 로그 `mcp request refused: not authenticated reason=malformed`).
  - Claude Code: `--mcp-config=<JSON>` 한 요소(`{"mcpServers":{"agettalk":{"type":"http","url":"http://127.0.0.1:<port>/mcp","headers":{"Authorization":"Bearer ${AGETTALK_MCP_TOKEN}"}}}}`). `=` 형태라 가변 인자 옵션이 뒤의 인자를 먹지 않는다. `--strict-mcp-config`는 붙이지 않는다(소유자의 다른 서버는 그대로).
  - Codex: `-c mcp_servers.agettalk.url="<url>"`, `-c mcp_servers.agettalk.bearer_token_env_var="AGETTALK_MCP_TOKEN"`(`codex --help`: TOML 값, 점 경로; "deprecated"로 표시되지만 받음).
  - 둘 다 `claude --help`·`codex --help`로 확인했다(2026-12-11, 실행은 `--help`만).
  - Gemini CLI: MCP 서버를 더하는 실행 옵션이 없다(`--allowed-mcp-server-names`는 거르기만 함). 그래서 토큰이 발급된 Gemini lane은 실행 직전 **lane 방 폴더의 프로젝트 설정** `.gemini/settings.json`(`{"mcpServers":{"agettalk":{"httpUrl":"<url>","headers":{"Authorization":"Bearer ${AGETTALK_MCP_TOKEN}"}}}}`, 토큰 없음)을 받고, 세션이 끝나면 지워진다(`rooms/ai/mcp_cred/gemini.rs`, PROTOCOL §13.4). 남의 파일·링크는 건드리지 않는다. 시스템 설정 경로 변수(`GEMINI_CLI_SYSTEM_SETTINGS_PATH`)는 쓰지 않는다: Gemini가 root/Administrators 소유가 아닌 시스템 설정 파일을 건너뛰기 때문이다. 프로젝트 설정은 신뢰한 폴더에서만 읽히므로 소유자가 첫 lane에서 "Trust parent folder"를 한 번 고른다. Gemini CLI 소스·문서(2026-12-11 `main`)로만 확인했고 이 PC에는 없다: **장치 검증 필요**.
  - **토큰은 argv에 없다**(다른 프로세스가 볼 수 있음): 인자에는 URL(`127.0.0.1`, 비밀 아님)과 변수 **이름**만 있고 토큰은 `AGETTALK_MCP_TOKEN` 환경 변수로만 간다. 임시 파일도 쓰지 않는다(JSON 문자열을 인자로 넘김).
  - 위치: 프로필 인자 **앞**(`--` 뒤에 붙지 않도록). 인터프리터로 진입 파일을 실행하는 프로필(`node cli.js …`)은 진입 파일 **바로 뒤**(진입 파일이 첫 인자여야 한다는 `exec_profile::classify` 규칙, 그 앞의 옵션은 인터프리터의 것).
  - digest: 이 인자는 프로필이 아니라 Bridge가 정하는 고정값이며 토큰이 발급됐을 때만(= 프로필의 `mcp:on`, digest 안) 붙는다. 어느 형태인지는 에이전트의 `adapterKind`(digest 밖, 의도적)로 고른다. 종류가 틀려도 CLI가 이 고정·비밀 없는 인자를 거부하거나 글로 읽어 서버를 못 찾을 뿐이다.

## 8. 도구 계약

원시 shell 도구는 **없다.** `tools/list`는 기능 스위치가 켜졌고 이 토큰에 허용된 도구만 보여 준다.

| 도구 | 입력 | 동작 |
|---|---|---|
| `list_agents` | — | 참가자(handle·이름·상태) |
| `list_projects` | — | 프로젝트 이름(경로 아님) |
| `send_message` | `text ≤ 16K`, `taskId?`, `final?`, `conditionMet?`, `completionCode?` | 그룹에 **그 에이전트로** 게시. 데이터이며 **라우팅 없음**. `final:true` + 그 dispatch의 `completionCode`가 그 실행의 작업 완료 신호. 살아 있는 토큰·완료 코드가 든 텍스트는 거부(`message.contains_secret`) |
| `get_messages` | `afterSeq?`, `limit ≤ 50` | 그룹 메시지 읽기 |
| `delegate_task` | `target`, `project`, `instruction ≤ 16K`(위임은 ≤ 2048바이트), `mode?`(무시, `rw`/예전 `ro`), `handoff?`, `idempotencyKey` | 아래 검사 순서. 같은 (실행, key)는 같은 `taskId` |
| `ask_agent` | `delegate_task`의 질문 형태 | 위임(쓰기 작업, 잠금) |
| `request_review` | `target`, `project`, `subject`, `ref?` | 위임(쓰기 작업, 잠금), kind `review` |
| `get_task_status` / `get_task_result` | `taskId` | 자기 작업 또는 같은 root 트리 |
| `schedule_task` | 반복·지시문 등 구조화 필드(프로젝트·에이전트는 인자가 아니라 토큰 바인딩) | **초안(draft)만** 만들고 확인 카드를 게시한다(§11.1). 활성화 불가. 실행당 열린 초안 3, 30분 만료. 모호한 값은 오류로 되묻게 함 |
| `request_approval` | `title`, `detail`, `options?`(1..4, 기본 "예"/"아니요") | 카드 "에이전트의 확인 요청 — Bridge는 실행을 통제하지 않습니다"를 만들고 바로 `cardId`를 돌려줌(블로킹 없음, §8.2). **아무 권한도 주지 않음** |
| `get_approval_result` | `cardId` | 자기 실행의 카드 상태 `pending`·`answered`(+`answer`)·`expired`·`cancelled`(§8.2) |

`delegate_task` 검사 순서(앞에서 실패하면 즉시 거부, 기록은 거부 사유만):

1. 기능 스위치 → 2. 호출자의 위임 권한 → 3. 대상이 활성이고 위임 허용 → 4. 양쪽 프로젝트 권한 → 5. 대상 프로필이 MCP 켜짐이고 잠금 정책 통과 → 6. 순환·한도·예산 → 7. 승인 정책(§12).

### 8.1 P3e2에서 정한 것 (코드 작성, 컴파일·시험 전)

- **백엔드**(`bridge-daemon/src/mcp/backend.rs`): 도구마다 스위치 → (변경 도구) 긴급 차단 → 실행별 분당 한도 순으로 다시 검사하고, 통과한 뒤에만 오케스트레이터(`Caller::Run(RunIdentity::from_binding)`)나 단체방 포트를 부른다. 실행별 한도와 출력 한도, 응답 형식은 PROTOCOL §13.4. 오케스트레이터가 없으면(스위치 꺼짐·작업 저장소 없음) 위임·작업 조회는 `feature.disabled`.
- **`final`**: `completionCode`가 없으면 아무것도 올리지 않고 `task.completion_code`. 있으면 먼저 읽기 전용으로 확인(`check_run_report`: 자기 작업·지금 그 작업을 실행하는 레인·세대·코드 상수 시간 비교·작업 상태)하고, 틀리면 **아무것도 올리지 않고** 거부한다. 맞으면 글을 올리고(데이터) 그 다음 `complete_by_run`. 확인 뒤 끼어든 변화로 오케스트레이터가 거부하면 글은 남고 작업은 그대로다. `conditionMet`도 같다.
- **작업 입력 텍스트**(`orch/dispatch.rs::task_text`): `지시문` + (지시문이 여러 줄이면 빈 줄, 한 줄이면 공백) + `[agettalk: when task <taskId> is finished, call send_message with final:true and completionCode "<code>". Keep this code to yourself: do not post it.]`. 스케줄 발화에는 코드 문장 뒤에 ` If the task asks you to check for a condition and it is met, add conditionMet:true to that same call.`가 더 붙는다(같은 줄, 안내문 전체는 `COMPLETION_NOTE_MAX_BYTES` 안). 한 줄 지시문은 한 줄로 남아 shell lane도 받는다.
- **취소에 안전한 호출(2026-12-09)**: 백엔드는 도구 호출마다 분리된 작업(`tokio::spawn`)을 만들고 요청은 그 `JoinHandle`만 기다린다. 호출당 10초 타임아웃이나 끊긴 연결이 요청 future를 버려도 커밋과 그 뒤처리(캐시·`finish`·`open` 등록)는 끝까지 간다.
- **비밀(2026-12-09)**: 살아 있는 토큰(레지스트리가 판단)이나 살아 있는 완료 코드가 든 `send_message` 텍스트·위임 지시문은 거부, `get_messages`는 `[redacted]`로 가린다. lane 자기 토큰은 `bridge-pty`의 출력 읽기에서 같은 길이 `*`로 가린다(읽기 조각 경계 포함; 8바이트 미만의 앞부분은 보일 수 있음).
- **`get_task_result`**: Bridge는 결과 텍스트를 보관하지 않는다. 결과는 최종 상태·사유이고 에이전트의 답은 단체방의 `message.agent`다.
- **`request_review`**: 자체 멱등 키가 없으므로 `review-` + sha256(길이 접두 target, project, subject, ref) 앞 16바이트를 쓴다(같은 실행의 같은 대상·프로젝트·검토만 한 작업).
- **데몬 배선**(`rooms/live/ai_rooms/group/orch_wire.rs`): 토큰 레지스트리 하나를 `McpState`·`McpCred`가 공유하고, 리스너는 `mcp_server`가 실제로 켜졌고 포트가 있을 때만 연다(`mcp/runtime.rs`). 오케스트레이터는 `delegation_read` 또는 `scheduler`가 켜졌고 작업 저장소가 있을 때만 만든다. **작업 저장소 어댑터는 아직 없다**(`orch/store_impl.rs`는 늘 `Unavailable`; `bridge-storage`의 작업 기록이 필요한 필드를 담지 못함 — 그 파일의 목록). 따라서 이 빌드에서는 오케스트레이터가 만들어지지 않는다.
- **lane**: 작업은 이미 `active`인 lane만 받는다(메시지·위임·스케줄은 lane을 시작하지 않음, SEC-TALK-03). 스케줄의 새 세대 시작은 P4b. 입력을 넣기 직전 lane 토큰을 그 작업에 묶고 실행이 끝나면 푼다. 루트 lane(프로젝트 없음)은 토큰이 없다.
- **위임 권한**: 프로필의 `mcp` 플래그(`McpProfileFlags`). 실행 프로필의 에이전트 내용에 `mcp{on, rw}`가 저장되고(digest 안, 꺼짐이 기본이며 저장 형태는 필드 없음), 데몬은 `rooms/ai/mcp_profiles.rs`의 `ExecMcpProfiles`로 레지스트리를 읽는다(`bridge.rs`가 `OrchStartup.profiles`로 넘김). **승인(`approved`)된 프로필만** 효력이 있고, 재승인 필요·꺼짐·없는 프로필은 false(fail closed). 켜기는 `execProfileModelSet`의 `재승인` 검토를 거치고 새 digest가 되어 그 프로필의 세션·토큰이 끝난다. 끄기는 좁히기로 바로 적용된다. `rw`는 2026-12-10부터 효과가 없다(켜짐이면 위임을 받고 보낼 수 있음). 프로젝트별 ACL은 아직 없어 활성 참가자는 루트 아래 모든 프로젝트에 위임할 수 있다. **코드 작성, 컴파일·시험 전.**
- **프로젝트 정체**: `TalkStore`가 파일 ID를 주지 않으므로 `projectFileId`는 정규 경로의 sha256으로 대신한다(같은 경로에 바꿔 넣은 폴더는 이것으로 구별되지 않음; lane 시작이 폴더를 다시 확인함).

### 8.2 확인 요청 카드 (`request_approval`, 2026-12-10 결정·구현)

- **블로킹하지 않음.** `request_approval{title, detail, options?}`은 카드를 만들고 바로 `{cardId, state:"pending", expiresAtMs, note:"the answer grants no permission"}`을 돌려준다. 에이전트는 `get_approval_result{cardId}`로 `{state: pending|answered|expired|cancelled, answer?}`를 읽는다. 읽을 수 있는 것은 그 카드를 만든 실행(같은 에이전트·lane·세션·세대)의 토큰뿐이고, 정적(조회용) 토큰에는 두 도구가 없다. 두 도구 모두 `mcp.approval_request`가 켜졌을 때만 목록에 있다.
- **선택지.** 없으면 `["예","아니요"]`. 한도는 `valid_confirm_answers`와 같다(≤ 32 B, `|`·`[`·`]`·제어 문자 없음, 1..4개, 중복 없음).
- **서명하는 질문** = 제목 + `\n` + 설명(`confirm_text`의 4096 B 자름 유지; 문구 형식·벡터는 그대로).
- **카드 수명.** 30분. 카드(`confirm.card`)와 답 상태(`confirm.card.update`)는 단체방 기록의 영속 kind. 실행·lane이 끝나거나 긴급 잠금이면 답 전 카드는 `cancelled`. 레지스트리는 메모리(전체 64, 실행당 답 전 4, 끝난 카드는 30분 뒤 잊음)이며 Bridge 재시작 뒤에는 `confirm.unknown`. 호출 한도 분당 3.
- **휴대폰 흐름.** 카드: 제목·설명·답 버튼·"Bridge는 실행을 통제하지 않습니다 · 이 답은 아무 권한도 주지 않습니다". 답을 누르면 `confirm.answer{roomId, cardId, answer}` → Bridge가 그 답의 `agent.confirm` challenge를 발급 → 휴대폰은 문구 전체를 카드와 고른 답으로 다시 만들어 대조하고 기존 서명 시트로 서명 → Bridge는 살아 있는 카드·프로필로 바인딩을 다시 만들어 `verify_and_consume`, 카드를 `answered`로 바꾸고 `get_approval_result`용으로 답을 둔다. 권한은 위임 승인과 같다(`ROOM_APPROVE` + 방 관리). 단체방의 시스템 줄은 만들지 않았다(선택 사항).
- 와이어 세부는 PROTOCOL §13.7, 시험은 SEC-CONFIRM-01..05.

## 9. CLI 자동 등록

> **2026-12-11: Claude Code·Codex는 등록하지 않는다.** lane이 시작될 때 명령줄로 서버를 받으므로(§7 "lane별 MCP 설정") 사용자 설정 항목은 필요 없고 해롭다(다른 세션의 401). `mcpApply`·`mcpPreview`·`mcpDetect`는 이 CLI에 `reason:"laneConfig"`(계획 없음, `autoApply:false`)와 **예전 항목을 지우는 수동 안내**(`claude mcp remove agettalk --scope user`, `codex mcp remove agettalk`)를 돌려준다. `mcpStatus`의 `laneConfig:true`로 PC 화면은 "AI 방에서 자동 연결"을 보이고, Bridge가 쓴 예전 항목(`connection:auto`)은 기존의 검토된 `mcpRemove`(백업 → 원자적 쓰기 → 다시 읽기 → 기록)로 지운다. 실제 파일을 지우는 것은 소유자의 PC 화면 동작뿐이다. Gemini는 아래 그대로다.

### 9.1 구조

- 순수 로직: `bridge-rooms`의 `mcp_reg/{mod,claude,codex,gemini}`. 파일 작업: daemon 관리 채널. 특성(trait): `detect → capabilities → preview → backup → apply → verify → remove(owned) → restore`.
- **detect는 정적·읽기 전용**이며 소유자가 "연결 켜기"를 누를 때만 한다. 승인된 실행 프로필의 파일(해시가 맞는 것)만 읽는다: 진입 파일 옆 `package.json`, Windows VERSIONINFO, 알려진 버전 폴더 이름. **어떤 바이너리도 실행하지 않는다.**
- 능력 표(버전 범위별)는 **문서에서 채운 값이며 `verified=false`**이고 실제 CLI로 확인한 것이 없다: claude(헤더 `${VAR}` 확장), codex(`[mcp_servers.x]`의 `bearer_token_env_var`), gemini(`settings.json` headers `$VAR`).

### 9.2 적용 조건과 쓰기

적용(apply)은 **모두** 충족해야 한다: 버전이 `cli_verified_version`에 있음(소유자가 실제 체크리스트 뒤 PC에서 표시), 그 에이전트의 lane이 실행 중이 아님, 미리보기 때의 파일 hash와 현재가 같음(CAS), 백업 성공, PC 확인 단어.

- 같은 폴더에 임시 파일을 쓰고 rename. 링크 거부, 4 MiB 초과 거부. BOM·CRLF 유지.
- JSON: 위치를 추적하는 스캐너가 `mcpServers.agettalk` 구간**만** 바꾸고, 다시 파싱해 **우리 키 하나만 바뀌었음**을 증명한다(`serde_json`의 `preserve_order`는 켜지 않음).
- 설정 파일에 **토큰 값은 없다**, 환경 변수 참조만 쓴다. 참조를 못 쓰는 CLI는 `static_ro`: 에이전트에 묶인 정적 토큰, 읽기 도구만, 폐기 가능, hash만 저장, 값은 PC에서 한 번만 보여 줌.
- 제거: 이름이 `agettalk`이고 우리 지문이 있는 항목만. 아니면 수동 안내.
- 복원: 현재 hash가 마지막으로 쓴 hash와 같을 때만. 다르면 diff를 보이고 묻는다.
- 백업: 데이터 폴더 `mcp-backups/`(ACL), 5세대.
- **수동 경로**는 항상 정확한 조각·명령을 보여 주고 "Bridge는 이것을 실행하지 않습니다"라고 쓴다.

### 9.3 mock으로 시험 가능한 것

합성 fixture의 파싱·splice·의미 diff, 멱등, CAS 충돌, 백업·복원 왕복, 소유한 것만 제거, 손상·링크·크기 거부, 미검증 버전 거부, detect가 아무것도 실행하지 않음(마커를 쓰는 가짜 바이너리), 가짜 HOME(`AGETTALK_TEST_ROOT`, D 드라이브). **실제 CLI 설정 형식은 시험하지 않는다.**

## 10. 승인 연결

- 새 챌린지 종류(approve-v1 와이어 형식은 **바뀌지 않음**): `delegation.approve`(대상 이름, profileId/digest, `cwd=project:<이름>`(경로 아님), 문구 v2(아래), `requestId=taskId`), `schedule.approve`(정규화한 스케줄 JSON, 긴 지시문은 sha256 + 앞부분), `agent.confirm`.
- **`delegation.approve` 문구 v2 (2026-12-09, 휴대폰 미러 필요 — PROTOCOL §13 참고):** 줄은 `\n`으로 잇고 끝 줄 뒤에는 줄바꿈이 없다. ① `[from @<from> · depth <n> · mode <ro|rw>]` ② `[instruction <지시문 전체 바이트 수> bytes]` ③ 지시문의 앞 2048바이트 이하(UTF-8 경계에서 자름)를 줄로 나눠(`\n`, `\r`, VT, FF, U+0085, U+2028, U+2029에서 나누고 `\r\n`은 한 번, 빈 줄·끝 줄바꿈 뒤의 빈 줄도 한 줄) 각 줄을 `> ` + 줄로 ④ 잘렸으면 `[… <지시문 전체 바이트 수> bytes · sha256:<지시문 전체 sha256 hex>]` ⑤ `[action sha256:<actionDigest hex>]`. 지시문은 늘 `> `로 시작하는 줄 안에만 있으므로 `[from …]`·`[action …]` 줄을 흉내 낼 수 없다. 위임 지시문에 `\r`(단독), VT, FF, U+0085, U+2028, U+2029, `\n`·`\t` 외 제어 문자, 양방향 제어 문자(U+200E/200F/061C, U+202A..202E, U+2066..2069)가 있으면 제출이 `proto.invalid`. 시험 벡터: `bridge-rooms/src/tasks.rs`의 `delegation_approval_fields`(`"[from @claude · depth 1 · mode rw]\n[instruction 20 bytes]\n> Fix the failing test\n[action sha256:0a…]"`).
- `approval.sign`의 `verify_and_consume(current)`에 넘기는 `current`는 발급 때 저장한 바인딩이 아니라 **서명 시점의 라이브 데이터로 다시 만든 것**이다(`Orchestrator::live_delegation_binding`: 작업이 아직 `pending_approval`, 대상·프로필 digest·프로젝트·root 개정·문구·digest). `schedule.approve`는 저장한 바인딩을 넘기고(비동기 재구성) 스케줄러의 `approve`가 라이브 데이터로 문구 digest를 다시 비교한다. 발급한 챌린지 기억은 `CHALLENGE_TTL`+30초로 만료하고, 가득 차면 가장 먼저 만료되는 것부터 버린다.
- `actionDigest = sha256(정규 JSON{taskId, rootTaskId, parentTaskId, from, to, toProfileDigest, projectId, projectFileId, rootRevision, mode, instructionSha256, limits})`. **dispatch 직전에 다시 계산**하고 다르면 `approval.stale`(실행 0).
- 기본 정책: 위임은 **서명**, 단 범위·만료(≤ 30일)·횟수 안의 `standing_approval`이 있으면 생략(소유자 스위치 `standing_approvals`, 기본 꺼짐; 2026-12-10부터 모든 위임이 쓰기 작업이므로 상시 승인은 작업을 보내는 것만 미리 허락하며 작업 안의 파일 쓰기 등은 CLI 자체 승인 요청이 막는다). 스케줄 발화 = 승인된 스케줄 자체. **PTY가 감지한 CLI 프롬프트는 절대 사전 승인 불가.**
- 접속한 기기가 없으면 대기. 위임 승인 TTL 30분 뒤 `rejected{approval_expired}`.

## 11. 스케줄러

### 11.1 만들기

소유자 결정(2026-12-08): **스케줄은 단체방 채팅에서 만든다.** 채팅의 **확인 카드가 기본 생성·승인 UI**이고, 전용 목록 화면(PC·휴대폰)은 일시정지·재개·삭제·기록용으로 남는다. 채팅 슬래시 명령은 만들지 않는다.

**흐름**

1. 사용자가 `@Codex #왔다감 매일 새벽 3시에 테스트 돌려줘`처럼 쓴다.
2. Agettalk의 **고정 규칙 파서**(`talk.rs`)는 `@에이전트`·`#프로젝트` **토큰만** 찾고 나머지 문장을 그 에이전트에게 그대로 전달한다. Agettalk은 자연어를 **이해하지 않는다**(스케줄 단어를 읽지 않음, SEC-SCHED-11). lane에 MCP 실행 자격이 있으면 전달되는 턴 앞에 Bridge가 만든 짧은 머리말(해석된 프로젝트 이름, `schedule_task` 도구가 있다는 사실)이 붙는다. 이는 **데이터 안내일 뿐 권한이 아니다.** MCP가 없으면 머리말이 없고 이 흐름은 쓸 수 없다(대안: PC 관리 화면 또는 휴대폰 스케줄 양식, 둘 다 서명).
3. 에이전트가 문장을 해석해 MCP `schedule_task`를 구조화된 필드(반복 daily 03:00, 지시문 텍스트 등)로 호출한다. 프로젝트는 **인자가 아니라 토큰 바인딩**에서 정해지고, 대상 에이전트는 호출자 자신이다(소유자가 따로 승인한 경우만 예외). Bridge는 **초안(DRAFT)만** 만들며 최초 `groupMessageId`와 실행 신원에 묶는다. 실행당 열린 초안 최대 3개, 승인 없이 30분이면 만료.
4. Bridge가 단체방에 **확인 카드**를 게시한다: 에이전트 아이콘·이름, 프로젝트 이름, 해석한 규칙(쉬운 말, 소유자 시간대, 다음 3회 실행 현지 시각+tz), **매 실행 때 보낼 지시문 원문**, 겹침·놓침·재시도·maxRuntime·종료 값(기본값 표시), 해석 오류가 보이도록 **사용자 원문 문장을 옆에** 표시, "PC와 Bridge가 켜져 있을 때만 실행" 문구. rw 스케줄은 쓰기 모드를 눈에 띄게 표시한다. 버튼: **등록**(approve-v1 `schedule.approve` 서명 — 정규화한 스케줄 JSON + digest. PC 관리에서도 가능), **수정**(미리 채운 양식), **취소**. 애매하거나 빠진 값(시각 없음, 모호한 날짜, 모르는 tz)은 **추측하지 않는다**: 카드에 "확인 필요" 칸으로 표시하거나 도구 오류로 에이전트가 사용자에게 되묻게 한다. **에이전트는 자기 초안을 승인할 수 없다.**
5. 등록 뒤에는 스케줄러(일반 프로그램 코드, AI 아님)가 시간을 보고 발화한다. AI가 기다리며 떠 있지 않다. 발화 때 그 에이전트의 **새 세션·generation**을 시작해 저장된 지시문을 전달한다(그때만 AI가 실행). 결과는 채팅에 "스케줄 이름 + 발생 시각" 라벨이 붙은 에이전트 말풍선으로 나오고 소유자가 앱을 열면 본다.

**제약:** 이 흐름은 그 CLI가 Bridge MCP에 **연결되어 있을 때만** 동작한다(수동 연결도 인정). 실제 CLI 연결은 이 환경에서 **검증되지 않았다.** `schedule_task`의 게이트 `mcp.schedule_draft`는 `mcp.server`와 그 에이전트의 검증됨-또는-수동 MCP 연결도 요구한다.

PC에서 직접 만들기 = 승인(확인 단어)도 가능하다. 카드의 내용은 서명되는 digest와 같아야 한다("보이는 것이 저장되는 것", SEC-SCHED-14). 에이전트 텍스트의 "등록됐습니다"나 위조 카드 문구는 아무것도 활성화하지 않는다(SEC-SCHED-15). 서명 없음·만료·다른 기기의 승인은 활성화하지 않는다(SEC-SCHED-13).
- 넓히는 수정은 재승인. 일시정지·삭제·낮추기는 `room.write` + 단체방 관리 ACL만. digest가 같으면 서명 없이 재개.
- 발화는 승인된 스케줄 레코드에서만, **항상 새 generation**(`resume:false`), 중단된 세션을 이어 쓰지 않는다. digest나 프로젝트 fileId가 바뀌면 `needs_reapproval`(일시정지). 경로는 하나: `Orchestrator::submit(TaskSpec{origin:Schedule})`, 별도 실행기 없음.

### 11.2 시간 계산

- `bridge-rooms/schedule.rs`의 **순수 함수**, `jiff` 사용(새 직접 의존성 — **소유자 승인됨**: `jiff` 1.1.0·`jiff-tzdb` 1.0.0, 정확히 고정, 설정 파일용 `toml_edit` 0.25.21·`toml_writer` 1.2.0도 같음. 실제 버전은 `Cargo.toml`·`THIRD_PARTY.md`).
- interval = UTC 기간. daily/weekly = 시간대의 벽시계. 존재하지 않는 지역 시간은 간격만큼 앞으로(02:30 → 03:30), 반복되는 시간은 **이른 쪽에서 한 번**.
- 저장: UTC `nextDueUtc` + 원래 의도 + IANA tz + tzdb 버전. `occurrenceKey`: interval은 `n`, daily/weekly는 `YYYY-MM-DDTHH:MM@tz`.

### 11.3 발화 fence

(1) store 트랜잭션에서 커서 CAS → (2) history `occurrence` 행(UNIQUE) → (3) 큐에 넣기. 1 뒤 2 전에 죽으면 레코드를 `needs_confirmation`으로 두고 **다시 발화하지 않는다.** history.db가 롤백돼도 store 커서가 중복 발화를 막는다(T81).

### 11.4 정책

| 항목 | 값 |
|---|---|
| 겹침 | `skip`(기본) \| `queue`(최대 1) |
| 재시도 | 입력을 쓰기 **전** 실패만(시작 실패·신원 확인 실패·lane 사용 중·잠금 시간 초과), 최대 3회, 1·5·15분. 썼거나 모르면 재시도 안 함 |
| maxRuntime | 정지 + `timed_out` |
| 종료 | `until`/`count` |
| 놓친 실행 | `skip`(기본) \| `once_on_return`(최신 하나만) |
| 시계 | 30초 tick, 벽시계-단조시계 차이 > 2분이면 재계산·기록 |
| 프롬프트 | `onPrompt`: `wait`(기본, maxRuntime까지, 뒤에 `timed_out`) \| `fail`. 소유자가 카드에 답하면 시스템 주체의 lease 인계를 감사 |
| monitor | 최소 간격 5분, 최대 7일·200회, 조건 = 실행의 `conditionMet` 또는 소유자가 정한 고정 문자열 일치, shell 조건 없음 |
| 한도 | 활성 스케줄 32, interval ≥ 15분 |

UI는 "PC와 Bridge가 켜져 있을 때만 실행", 다음 실행(현지 시각 + tz), 기록, 실패 이유, 승인 대기를 보여 준다. 결과는 소유자가 앱을 열어 본다(작업 결과·`output_ready`). 알림은 후속: outbox 훅만 두고 소비자는 없다.

### 11.5 P4b·P4c 구현 메모 (2026-12-08, 코드 작성, 컴파일·시험 전)

코드: `crates/bridge-daemon/src/sched/`(`mod.rs` 루프·오류, `engine.rs` 틱, `drafts.rs` 초안, `lifecycle.rs` 소유자 명령, `model.rs` 순수 도우미, `ports.rs` 포트, `mcp_impl.rs` MCP 백엔드), 메시지 형식은 PROTOCOL §13.6. **빌드 게이트는 2026-12-10 소유자 결정으로 켬**(소유자 `scheduler` 스위치는 기본 꺼짐, 꺼져 있으면 틱이 아무것도 읽지 않음). 데몬 배선(P4d)과 PC 관리 명령(P4e)은 2026-12-10 컴파일·단위 시험(가짜 환경)했고 실제 CLI·휴대폰 검증은 아직이다(아래 "배선").

- **루프**: 다음 실행 시각까지 Tokio 타이머(최소 250ms), 최대 30초. 틱 하나와 모든 소유자 명령은 비동기 mutex 하나로 직렬화한다.
- **fence 순서**(§11.3): store 커서 CAS(`Conflict`·결과 모름 ⇒ 발화 안 함) → history `occurrence` 선점(`Duplicate`·오류 ⇒ 발화 안 함) → `Orchestrator::submit(origin Schedule, Caller::Scheduler, 멱등 키 = occurrence key)`. 시작 후 첫 틱은 최근 커서 키를 작업 없이 선점해 본다: 새로 선점되면(1과 2 사이에 죽음 또는 history 롤백) `needs_confirmation{fence_interrupted}`로 알리고 **발화하지 않는다**. 키 순서 검사(`model::key_after`)가 커서 이전·같은 키를 막는다.
- **정책**: 2분 안의 발생은 제시간, 그보다 오래되면 놓친 실행(`skip` 기본 / `once_on_return` 최신 하나). 겹침 `skip`/`queue`(대기 1). 재시도는 submit 거부(`history.unavailable`·queue_full·lock timeout) 또는 쓰기 전 실패 사유(`lane_busy`·`lane_start_failed` 등)만, 레코드의 backoff, 키 `<key>/r<n>`. 따라가는 발화(시도 횟수·다음 재시도 시각·작업 id)는 스케줄 레코드의 `retries`(최대 4개, 2026-12-09)에 바로 저장되고 시작 뒤 첫 틱에 다시 읽힌다: 재시작이 횟수를 되돌리거나 기다리는 재시도를 잃지 않는다(저장 실패면 그때까지 메모리가 맡고, 재시작 뒤에는 마지막 저장 상태만 안다; 감사 항목 없음). maxRuntime은 오케스트레이터가 집행. 벽시계가 단조시계와 2분 넘게 어긋나면 그 틱은 발화 없이 `schedule.clock`을 알리고 앞으로 뛴 경우 지나간 발생을 `missed{clock_jump}`로 건너뛴다. 프로필 digest·폴더 file id·tzdb 표지(tzdb 표지 문자열의 sha256 앞 16hex; 2026-12-09부터 표지 문자열은 상수가 아니라 `jiff-tzdb-<VERSION>+sha256:<번들된 모든 zone 이름·데이터의 해시 앞 16바이트>`라 tz 데이터가 바뀌면 같은 릴리스 이름이어도 바뀐다, `schedule::tzdb_version`)가 바뀌면 `needs_reapproval`. monitor는 `scheduler_monitor`가 켜져야 하고 `maxCount`·`maxDuration`에서 끝난다.
- **초안**: 대상은 호출 실행 자신(바인딩), 프로젝트는 바인딩, rw는 rw 토큰·rw 프로필만. 시간대 없는 벽시계 규칙은 `schedule.needs_confirmation`, 모르는 tz·없는 날짜·과거·간격 범위 밖은 `schedule.invalid`. 기본값: 겹침 skip, 놓침 skip, 재시도 3회 1·5·15분, maxRuntime 30분, onPrompt wait. 초안 id = 스케줄 id.
- **승인 digest**: 정의 JSON(모든 정책·지시문 sha256·tz·tzdb·기준 시각 포함)의 sha256을 `schedule_text`의 `rule` 줄 끝 `def=`로 넣어 서명에 묶는다(카드 `digest`와 같음).
- **배선(P4d·P4e, 2026-12-10 컴파일·단위 시험)**: `orch_wire.rs`의 `enable_orchestration`이 오케스트레이터가 있고 `scheduler`가 실제로 켜져 있으며(시작할 때, 또는 실행 중 소유자가 스위치를 켠 때: `start_orchestration`, 2026-12-10부터 재시작 불필요) 스케줄 저장소(history 필요)가 있을 때만 스케줄러를 만들고 돌린다(`SchedSink`=단체방 sequencer, `DraftOrigin`=레인이 마지막으로 받은 소유자 메시지). MCP `schedule_task`는 `SchedSlotBackend`(스케줄러가 없으면 `feature.disabled`). 소유자 스위치가 바뀌면 깨우고, Bridge 종료 때 멈춘다. 단체방 `schedule.*` 명령·`approval.sign` 라우팅·`ai.orch.v1`/`ai.sched.v1` 알림은 PROTOCOL §13.6 "데몬 배선". PC 관리 명령 `scheduleList`·`schedulePause`·`scheduleResume`·`scheduleDelete`(`admin/schedule.rs`, 규칙은 `sched/pc.rs`, 감사 `schedule_changed`)는 PROTOCOL §13.6 부록. `TaskStore::approved_schedule`는 `sched::model::approved_view`를 쓴다(중복 제거).
- **설계와 다른 점**: (1) occurrence는 작업 없이 선점한다(submit이 작업 행을 직접 만들므로); 연결은 `originRef=schedule:<id>` + 멱등 키. (2) 스케줄러는 결과 텍스트를 저장하지 않는다(lane 말풍선만, 최종 상태·사유만 `schedule.occurrence`). (3) `schedule.*` 이벤트는 history outbox가 아니라 store 커밋 뒤 sink로 보낸다. sink는 단체방 sequencer로 넘겨 **영속**으로 저장한다(2026-12-08 소유자 결정: 단체방 seq, 커밋 뒤에만 전송, replay·snapshot·`history.page`로 다시 옴; `task.state`·`message.agent`도 같다). `schedule.clock`은 `needsCheck`가 바뀔 때만 저장하고, history 한 본문 한도를 넘는 카드는 `originalText`를 빼고 저장하며 그래도 넘으면 보내지 않는다. store 커밋과 이벤트 저장은 한 트랜잭션이 아니다(store가 진실, `schedule.list`가 다시 읽음). 형식·규칙은 PROTOCOL §13.1 "영속". (4) 상시 승인(standing approval)은 스케줄 발화에 쓰지 않는다: 발화 권한은 스케줄 승인 자체이며 오케스트레이터는 `approved_schedule`로 다시 확인한다. (5) `title`은 저장하지 않는다. (6) 2026-12-09부터 집행한다: `onPrompt:fail`이면 스케줄 실행 중 프롬프트가 보이는 즉시 `failed{on_prompt_fail}`로 끝나고 lane을 멈추며 아무것도 답하지 않는다(재시도 없음). monitor `conditionMet`은 그 실행 자신의 토큰이 `send_message{conditionMet:true}`를 그 dispatch의 `completionCode`와 함께 보낼 때만 표시되고(스케줄 작업만, 메모리에만 — 보고와 스케줄러 확인 사이 재시작이면 잃음), 작업이 끝난 뒤 스케줄러가 한 번 읽어 스케줄을 `ended{condition_met}`로 끝낸다. 소유자의 고정 문자열 조건(`textEquals`)은 **아직 평가하지 않는다**(lane 출력을 읽지 않는 규칙과 어긋나 결정 필요). `wait`의 상한은 설계의 "maxRuntime까지"가 아니라 기존 대기 상한(min(30분, maxRuntime))이다. (7) `schedule.edit`·`schedule.cancel` 대신 `schedule.reject`만 둔다.

### 11.6 휴대폰 확인 카드가 대조하는 것과 못 하는 것 (2026-12-09, 휴대폰 보안 리뷰 #2·#5·#12)

휴대폰(`apps/mobile/lib/session/ai_talk_orch.dart` `_matchesCard`)은 `schedule.approve` challenge를 받으면 **서명 문구 전체를 카드 값으로 다시 만들어 바이트가 같을 때만** 서명 단계로 간다(SEC-SCHED-14). 서명 직전에도 지금의 카드·참가자 값으로 같은 대조를 다시 한다(그 사이 바뀌면 `changed`로 버림).

- **`rule`의 intent 부분**: 휴대폰이 카드 `intent`를 `ScheduleIntent::to_json`과 같은 바이트로 다시 쓴다(`approve_v1.dart` `scheduleIntentJson`: serde derive 형식 — `kind` 태그 먼저, 그다음 필드 **선언 순서**, 공백 없음. 정렬하지 않으므로 `canonicalOrchJson`이 아니다. 예 `{"kind":"interval","everySec":900}`). 받은 `rule`을 풀어서 비교하지 않으므로 키 중복, `1`과 `1.0`, 키 순서·공백 차이는 모두 불일치다. 네 모양(`once`·`interval`·`daily`·`weekly`) 밖의 intent는 대조하지 못해 서명하지 않는다(새 모양을 추가하면 휴대폰도 함께 바꿔야 한다).
- **대상**: challenge `target`·`profileId`는 카드 `agentId`의 참가자 줄(이름·handle)과 같아야 한다. 참가자나 이름을 모르면 거부(fail closed). 단체방 에이전트의 프로필 ID = agentId(`orch_wire.rs`).
- **`def=` 정의 digest는 다시 계산할 수 없다.** `definition_json`은 카드에 없는 값(프로필 digest, 프로젝트 file id, tzdb 표지, `anchorUtcMs`)도 담는다. 그래서 휴대폰은 카드의 `digest`를 그대로 `rule` 끝에 넣어 대조한다: 카드 digest와 서명 digest가 같다는 것만 확인된다. **카드에 보이는 정책 값(`overlap`·`missed`·`retry`·`end`·`onPrompt`·`monitor`)은 표시일 뿐**이며 서명과는 이 digest로만 묶인다(Bridge가 카드의 정책 값과 다른 정의로 digest를 만들면 휴대폰은 알아채지 못한다). `maxRuntimeSec`만 서명 문구(`maxRuntimeMs`)로 직접 묶인다. 휴대폰 카드는 digest 전체(`def=…`)를 보여 주므로 PC 관리 화면의 값과 눈으로 대조할 수 있다. 정의 digest를 휴대폰이 확인하려면 카드에 그 입력(또는 정의 JSON 자체)을 실어야 한다(게이트를 켜기 전 결정할 항목).
- **숨은 문자**: 카드의 지시문·규칙 문구·원문에 숨은 문자(bidi 제어, tag 문자 U+E0000–E007F, zero-width 등)가 있으면 "숨은 문자 N개" 경고를 띄우고, 소유자가 펼쳐(⟨U+XXXX⟩) 보기 전에는 등록 버튼을 끈다. 서명 시트는 늘 펼쳐 보이며 수를 함께 알린다.
- 이 종류(`schedule.approve`·`delegation.approve`·`agent.confirm`)는 2026-12-10 소유자 결정으로 게이트를 켰다(`ApproveV1Gates.enabled`, 네이티브 `ORCH_KINDS`/`orchKinds`): 휴대폰은 대조한 뒤 서명한다. `agent.confirm`은 확인 카드(§8.2)의 답으로만 발급된다.

## 12. 시스템 주체

`rooms/ai/queue.rs:18`·`lease.rs:25`의 문자열 `device_id`를 **주체 enum**(기기·PC·시스템·실행)으로 바꾼다. 위임·스케줄 발화는 시스템/실행 주체이며 모든 lease 인계·승인 응답은 감사에 남는다.

구현(P3d): `orch::principal::Principal { Device(id), System(SystemReason) }`, `SystemReason = owner_task | delegation | review | schedule`. PC와 실행(run)은 별도 변형이 아니다: PC는 기존처럼 lease 없이 관리 채널로, 실행이 만든 작업은 `System(delegation|review)`로 lane에 쓴다(누가 요청했는지는 작업 레코드의 `originRef`). 시스템 lease 키는 `@system:<reason>`이라 기기 ID(`check_id` 문자 집합에 `@` 없음)와 겹칠 수 없다. 시스템 lease는 휴대폰이 가져갈 수 없고(takeover 없음), 기기가 lease를 가진 lane에는 작업 입력을 쓰지 않는다(`lane.lease_held`로 쓰기 전 실패).

## 13. 기능 스위치

두 겹: (1) `bridge-rooms/src/features.rs`의 **빌드 상수** — 시험이 있는 슬라이스만 뒤집음, (2) store `ai_features`의 **소유자 런타임 토글** — PC 전용, 기본 꺼짐, 확인 단어, 감사. 둘 다 켜져야 동작한다.

## 14. 게이트 시험(켜기 전 필수)

| 스위치 | 필요한 시험 |
|---|---|
| `mcp.server`+`mcp.read` | SEC-MCP-01 비 loopback 거부, 02 Host 불일치·rebinding 403, 03 Origin 403, 04 토큰 없음·틀림·폐기·만료 401, 05 크기·배치·중복 키·모르는 필드, 06 신원 필드 거부·토큰 A가 B로 행동 불가, 07 `tools/list`가 스위치를 따름, 08 긴급 차단이 변경 거부 |
| `mcp.post` | 위 + SEC-DLG-07(에이전트 텍스트·`send_message`의 `@x`는 작업을 만들지 않음, T66 회귀) |
| `delegation.read` | SEC-DLG-01 자기 위임, 02 A→B→A, 03 깊이·자식·트리·예산·속도, 04 프로젝트 권한, 06 digest 불일치·서명 없음·만료 → 실행 0, 08 재시작(running→needs_confirmation, queued→held, dispatch 0), 09 멱등 |
| `delegation.write` | + SEC-DLG-05: 같은 프로젝트 rw 둘이 함께 dispatch되지 않음, 오래된 fence 쓰기 거부, handoff 왕복, 조상 잠금 즉시 거부, 시간 한도 안에 교착 없음 |
| `mcp.schedule_draft` / `scheduler` / `scheduler.monitor` | SEC-SCHED-01 발화 멱등(재시작·history 롤백), 02 DST 벡터(New_York, Berlin, Lord_Howe 30분), 03 놓친 실행, 04 겹침, 05 재시도(쓰기 전만)·backoff, 06 maxRuntime, 07 중단 세션 재개 **0**(SEC-PROC-07 동시 통과), 08 digest 변경 → 일시정지, 09 서명 없는 휴대폰 생성·에이전트 초안은 비활성, 10 monitor 한도, 11 토큰 파서는 `@`·`#`만 읽음, 12 초안은 자격의 신원·프로젝트에 묶임(인자로 덮어쓰기 불가), 13 서명 없음·만료·다른 기기 승인은 활성화 안 됨, 14 카드 내용 = 서명 digest, 15 에이전트의 "등록됨" 텍스트·위조 카드로 활성화 불가, 16 초안 폭주 한도·만료, 17 오해석 가시성(원문+해석 필드). `mcp.schedule_draft`는 `mcp.server`·그 에이전트의 MCP 연결(검증됨 또는 수동)도 필요 |
| `mcp.approval_request` / `standing_approvals` | 승인 시험 + PTY 프롬프트는 사전 승인 불가 |
| `cli_reg.auto_apply`(어댑터별·소유자 검증 버전별) | SEC-REG-01 미검증 버전 쓰기 0, 02 CAS, 03 백업·복원, 04 멱등, 05 소유한 것만 제거, 06 detect가 아무것도 실행하지 않음, 07 링크·크기 거부, 08 의미 diff |

## 15. 슬라이스 (순서)

| # | 내용 | 비고 |
|---|---|---|
| P3a | 문서(이 문서, PROTOCOL §13, T74~T86, SEC-MCP/DLG/SCHED/REG) | 진행 |
| P3b1 | store 테이블(schema 5 직접 수정) | 저장소 crate는 한 슬라이스씩 |
| P3b2 | history 테이블(task·task_dep·run·occurrence·outbox) | |
| P3c | 순수 작업 로직(`bridge-rooms`: 상태 기계, 한도, 순환) | |
| P4a | 반복·DST 순수 함수 | `jiff` 소유자 승인됨(1.1.0, 고정) |
| P3g1 | 등록 순수 로직(`mcp_reg`) | |
| P3d | 오케스트레이터: 주체 enum(`queue.rs:18`·`lease.rs:25`), 큐, fence·handoff, 재시작 복구, 승인 연결, outbox 커밋 | 높은 위험 |
| P3f | `launch.rs` 실행 자격 | |
| P3e | MCP 서버(전송·인증 먼저, 도구는 P3d 뒤) | |
| P3g2 | 등록 파일 작업 + 관리 명령 | |
| P3h | PC 화면 | |
| P3i | 휴대폰 카드 | |
| P4b | 스케줄러 daemon | 코드 작성(`bridge-daemon/src/sched/`), **컴파일·시험 전**. §11.5 |
| P4c | 스케줄 승인(채팅 확인 카드 + `schedule.approve`) | 코드 작성(`sched/drafts.rs`·`lifecycle.rs`, `bridge-protocol/src/schedule_frames.rs`), **컴파일·시험 전**. 배선(MCP 백엔드 연결, 단체방 명령 라우팅, 이벤트 sink, 스케줄러 시작·종료)은 P4d에서 코드 작성(§11.5 "배선") |
| P4d/P4e | 휴대폰·PC 확인 카드·스케줄 목록(일시정지·재개·삭제·기록) 화면 | 데몬 배선과 PC 관리 명령·화면 연결은 코드 작성, **컴파일·시험 전**(§11.5 "배선", PROTOCOL §13.6). PC 목록의 `lastRun`·`reason`은 아직 늘 null |
| 게이트 | 게이트 시험 통과 후 빌드 상수 뒤집기 | |
| 최종 | 전체 시험 **한 번** | |

## 16. 위험과 완화

| 위험 | 완화 |
|---|---|
| 같은 사용자 프로세스가 MCP 토큰을 훔침 | 세션 수명 토큰, 변경 도구는 승인·정책을 거침, 한계로 명시(T74) |
| 위임 폭주·순환 | §3.2 한도, §4 순환 검출(T77) |
| 잠금이 실제 쓰기를 막는다고 오해 | §5 한계를 UI·문서에 그대로 표시(T78) |
| CLI 설정 손상 | 미검증 버전 쓰기 금지, CAS, 백업, 의미 diff(T79) |
| 에이전트의 오해석·주입된 지시로 악성 스케줄 | 확인 카드(원문 대조)+서명+digest, rw 표시, 프로젝트·에이전트는 자격으로 고정(T86) |
| 스케줄 중복·시간대 오류 | store 커서 + occurrence UNIQUE, 순수 함수 벡터 시험(T81·T82) |
| 능력 표가 실제 CLI와 다름 | 모두 `verified=false`, 소유자 체크리스트 전 자동 적용 금지 |
| `jiff` 승인 | 소유자가 승인함(정확한 버전 고정). 새 의존성은 `cargo audit`에서 지적 없음 |
