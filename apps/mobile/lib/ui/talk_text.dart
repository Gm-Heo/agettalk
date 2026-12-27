/// AI Talk 단체방 화면의 고정 문구 (설계 ai-talk-group, PROTOCOL.md §12).
///
/// 서버가 보낸 값은 코드·열거값으로만 받아 여기서 한국어로 바꾼다. 원격 텍스트(이름·excerpt·출력)는
/// 이 파일에서 해석하지 않는다. 모르는 코드는 [serverToken] 을 거친다.
///
/// - 추정 상태(`?`)에는 언제나 [talkEstimatedMark] 를 붙인다(설계 §5.3: 패턴은 실제 CLI 로 검증되지
///   않았다).
/// - typing 점은 "응답 대기"이며 "생각 중"이라고 말하지 않는다(설계 §5.4).
/// - 격리 표시는 [talkAccessBadge] 하나뿐이다(TG-D9, SEC-ISO-LABEL).
library;

import '../protocol/ai_talk.dart';
import 'ai_text.dart' show aiErrorLabel;
import 'widgets/attach_strip.dart' show talkAttachErrorLabel;
import 'widgets/safe_cli_text.dart' show serverToken;
import 'widgets/ui_kit.dart' show Tone;

const String talkTitle = 'AI Talk';

/// 단체방 배지(필수 문구).
const String talkAccessBadge = '작업 폴더 지정 (격리 아님)';

/// 추정 상태 표시.
const String talkEstimatedMark = '추정';

/// typing 말풍선의 읽기 이름.
const String talkTypingSemantics = '응답 대기';

/// 답 기다림이 답 없이 끝났을 때 그 자리의 한 줄.
const String pendingReplyLinkLost = '연결이 끊겼습니다';
const String pendingReplyStopped = '에이전트가 멈췄습니다';
const String pendingReplyNone = '응답이 없습니다';

/// 감지 카드 머리의 표시(§7).
const String talkDetectedUnconfirmed = '감지됨(미확인)';

/// 화면 모드 보기 버튼.
const String talkScreenView = '화면 모드 · 보기';

String talkStateLabel(TalkAgentState s) => switch (s) {
  TalkAgentState.installed => '참가 (꺼짐)',
  TalkAgentState.needsReapproval => 'PC 재승인 필요',
  TalkAgentState.offline => '꺼짐 (시작 필요)',
  TalkAgentState.starting => '시작 중',
  TalkAgentState.idle => '조용함',
  TalkAgentState.running => '실행 중',
  TalkAgentState.loginNeeded => '로그인 필요?',
  TalkAgentState.limited => '한도?',
  TalkAgentState.limitedManual => '한도 표시 (수동)',
  TalkAgentState.error => '오류',
  TalkAgentState.unknown => '알 수 없는 상태',
};

// ---- 작업 상태 줄 (입력창 바로 위)

const String talkWorking = '작업 중';
const String talkStoppedIdle = '멈춤 · 대기 중';
const String talkNoReplyIdle = '응답 없음 · 대기 중';
const String talkAwaitingApproval = '승인 대기';
const String talkAwaitingTurn = '차례 대기';
const String talkStoppedOff = '멈춤 · 꺼짐';
const String talkTurnEnded = '작업 끝';

/// "12초", "3분 12초", "1시간 2분".
String talkElapsedLabel(Duration d) {
  final s = d.inSeconds;
  if (s < 60) return '$s초';
  if (s < 3600) return '${s ~/ 60}분 ${s % 60}초';
  return '${s ~/ 3600}시간 ${s ~/ 60 % 60}분';
}

/// 진행 중인 작업 목록(`participant.activity`).
const String talkToolRunning = '실행 중';
const String talkToolDone = '완료';
const String talkToolFailed = '실패';
const String talkToolsExpand = '작업 목록 펼치기';
const String talkToolsCollapse = '작업 목록 접기';
String talkToolsEarlier(int n) => '앞의 $n개';

/// 도구 하나의 걸린 시간: 1초 아래는 "0.4초", 그 위는 [talkElapsedLabel].
String talkToolDuration(Duration d) {
  if (d.inMilliseconds < 1000) return '${(d.inMilliseconds / 1000).toStringAsFixed(1)}초';
  return talkElapsedLabel(d);
}

/// 상태의 색·모양(채움/고리). 색만이 아니라 점 모양과 글자로도 구분된다.
(Tone, bool) talkStateTone(TalkAgentState s) => switch (s) {
  TalkAgentState.running => (Tone.accent, true),
  TalkAgentState.idle => (Tone.accent, false),
  TalkAgentState.starting => (Tone.warn, false),
  TalkAgentState.loginNeeded || TalkAgentState.limited => (Tone.warn, true),
  TalkAgentState.limitedManual => (Tone.neutral, true),
  TalkAgentState.installed => (Tone.neutral, false),
  TalkAgentState.needsReapproval => (Tone.warn, false),
  TalkAgentState.offline || TalkAgentState.error => (Tone.danger, true),
  TalkAgentState.unknown => (Tone.neutral, false),
};

/// `participant.state.reason`.
String talkReasonLabel(String reason) => switch (reason) {
  'no_reply' => '입력 뒤 120초 동안 출력 없음 (원인 모름)',
  'waiting_for' => '같은 폴더의 앞 에이전트를 기다리는 중',
  _ => serverToken(reason),
};

/// `message.route_error.kind`.
String talkRouteErrorLabel(TalkRouteErrorKind k) => switch (k) {
  TalkRouteErrorKind.unknown => '모르는 이름입니다',
  TalkRouteErrorKind.notInvited => '초대되지 않은 에이전트입니다',
  TalkRouteErrorKind.noTargets => '받을 에이전트가 없습니다 (모두 꺼짐 또는 한도 표시)',
  TalkRouteErrorKind.tooMany => '대상이 너무 많습니다 (최대 8)',
  TalkRouteErrorKind.projectNotAllowed => '모르는 프로젝트이거나 쓸 수 없는 프로젝트입니다',
  TalkRouteErrorKind.multipleProjects => '프로젝트(#)는 한 메시지에 하나만 쓸 수 있습니다',
  TalkRouteErrorKind.emptyBody => '이름만 있고 보낼 내용이 없습니다',
  TalkRouteErrorKind.other => '받을 에이전트를 정하지 못해 보내지 않았습니다',
};

/// 같은 폴더 순서 대기 문구: 누구의 작업이 끝나면 [name] 에게 전달되는지. [ahead] 는 앞 에이전트의
/// 표시 이름(모르면 null). 두 이름은 이미 다듬은 글자다.
String talkWaitingLabel(String? ahead, String name) => '${ahead ?? '앞 에이전트'} 작업이 끝나면 $name에게 전달해요';

/// 그 대기를 끝내고 바로 보내는 버튼.
const String talkSendNow = '지금 전달';

/// 내 메시지 아래: 앞 작업이 끝나기를 기다리는 그 메시지를 작업 중인 에이전트에게 바로 넣는 버튼
/// (`participant.next{groupMessageId}`). [name] 은 다듬은 이름이며 대상이 여럿일 때만 붙인다.
String talkDeliverNow([String? name]) => name == null ? '바로 전달' : '바로 전달 · $name';

/// 단체방 기록이 잠겨 보내기를 멈춤(`history.unavailable`).
const String talkHistoryLocked = '기록이 잠겨 보내기를 멈췄습니다 (PC에서 기록이 다시 되면 풀림)';

/// 입력창 미리보기: 그 폴더의 lane 이 실행 중이 아님(자동 시작 없음).
const String talkLaneOff = '(꺼짐)';

/// lane 이 시작 확인(`awaiting_ready`)을 기다린다.
const String talkAwaitingReady = '시작 확인 대기: 화면을 보고 준비되면 눌러 주세요';

/// 단체방 `message.delivery{failed}.reason`.
String talkDeliveryReasonLabel(String reason) => switch (reason) {
  'not_running' => '실행 중이 아님',
  'busy' => '입력 대기열이 가득 참',
  'lease' => '다른 기기가 입력 권한을 가짐',
  'input_locked' || 'input_blocked' => '입력 막힘',
  'emergency_locked' || 'emergency' => '긴급 차단 중',
  'revoked' => '권한 취소됨',
  'too_large' => '너무 김',
  'root_changed' => '작업 폴더(root)가 바뀜',
  'invalid' => '보낼 수 없는 입력',
  'perm' => '권한 없음',
  'exited' => 'CLI가 끝남',
  'lease_lost' => '입력 권한을 잃음',
  'history_unavailable' => '기록 저장 실패',
  'stale' => '화면이 바뀜',
  'interaction_pending' => '선택 대기 중: 카드에서 먼저 답하세요',
  'superseded' => '새 메시지로 취소됨',
  _ => '전달 안 됨',
};

// ---- 이어 답하기 (설계 §6.1, PROTOCOL §12.3 `relay.step`)

/// 넘겨진 단계의 이유(`relay.step.reason`)와 새 메시지로 취소된 단계(`superseded`). 모르는 이유는
/// 일반 "건너뜀".
String talkRelayReasonLabel(String? reason) => switch (reason) {
  'no_reply' => '응답 없음',
  'stalled' => '진행 없음',
  'timeout' => '시간 초과',
  'next' => '건너뜀',
  'ended' => '멈춤',
  'failed' => '전달 실패',
  'superseded' => '취소됨',
  _ => '건너뜀',
};

/// 이름 뒤의 "(으)로": 받침 있는 한글(ㄹ 빼고)이면 "으로", 아니면 "로".
String talkParticleRo(String name) {
  final r = name.runes;
  if (r.isEmpty) return '로';
  final c = r.last;
  if (c < 0xAC00 || c > 0xD7A3) return '로';
  final jong = (c - 0xAC00) % 28;
  return jong == 0 || jong == 8 ? '로' : '으로';
}

/// 건너뜀 안내 한 줄: "Claude 응답 없음 · Codex로 넘어감" (다음이 없으면 앞부분만). 이름은 이미 다듬은
/// 글자.
String talkRelaySkipNote(String name, String? reason, String? nextName) =>
    '$name ${talkRelayReasonLabel(reason)}'
    '${nextName == null ? '' : ' · $nextName${talkParticleRo(nextName)} 넘어감'}';

/// 이름 뒤 주격 조사(받침 있으면 "이", 없거나 한글이 아니면 "가"; Bridge `relay::subject` 와 같음).
String talkParticleSubject(String name) {
  final r = name.runes;
  if (r.isEmpty) return '가';
  final c = r.last;
  if (c < 0xAC00 || c > 0xD7A3) return '가';
  return (c - 0xAC00) % 28 == 0 ? '가' : '이';
}

/// 에이전트끼리 대화(설계 §6.2)의 지금 단계 한 줄: "Codex가 Claude에게 물음", 되돌림이면
/// "Claude의 답을 Codex에게 전함". 이름은 이미 다듬은 글자.
String talkAgentStepNote(String by, String agent, {required bool answer}) =>
    answer ? '$by의 답을 $agent에게 전함' : '$by${talkParticleSubject(by)} $agent에게 물음';

/// 이어 답하기에서 차례를 기다리는 줄.
String talkRelayWaitLabel(int step) => '$step번째 대기';

/// 차례에 함께 받은 것: "Claude 답 포함해 전달(일부) · 지난 대화 2개 포함". 함께 받은 것이 없으면 null.
String? talkRelayChipLabel(List<String> replyNames, {required int earlier, required bool cut}) {
  final parts = [
    if (replyNames.isNotEmpty) '${replyNames.join(', ')} 답 포함해 전달${cut ? ' (일부)' : ''}',
    if (earlier > 0) '지난 대화 $earlier개 포함${replyNames.isEmpty && cut ? ' (일부)' : ''}',
  ];
  return parts.isEmpty ? null : parts.join(' · ');
}

/// 이어 답하기 중 순서 대기를 푸는 버튼(지금 차례를 건너뛴다).
const String talkRelaySkip = '건너뛰기';

/// 입력창 미리보기의 오류(서버가 다시 정한다).
String talkPreviewErrorLabel(String code) => switch (code) {
  'unknown_agent' => '모르는 이름',
  'unknown_project' => '모르는 프로젝트',
  'multiple_projects' => '프로젝트는 하나만',
  'not_active' => '꺼진 에이전트',
  'no_targets' => '받을 에이전트 없음',
  'too_many_targets' => '대상이 너무 많음',
  'too_many_tokens' => '이름이 너무 많음 (최대 8)',
  _ => '',
};

/// 단체방 오류 코드(§12.4). 모르는 코드는 AI 방 문구.
String talkErrorLabel(String code) => switch (code) {
  'group.exists' => '이미 AI Talk 방이 있습니다',
  'group.limit' => '참가자는 6명까지입니다',
  'agent.unknown' => '모르는 에이전트입니다',
  'agent.not_invited' => '초대되지 않은 에이전트입니다',
  'agent.handle_invalid' => 'PC에서 이 에이전트의 @이름을 정하세요',
  'agent.icon_unknown' => '아이콘이 바뀌었습니다',
  'ai.root_not_set' => 'PC에서 AI 루트 폴더를 먼저 정해 주세요.',
  'ai.root_changed' => 'PC의 AI 루트 폴더가 바뀌었습니다. PC에서 확인하세요.',
  'ai.folder_missing' => '이 방의 폴더를 찾을 수 없습니다. PC의 AI 루트 폴더를 확인하세요.',
  'ai.folder_unavailable' ||
  'ai.folder_create_failed' => 'PC에서 이 채팅방의 폴더를 만들지 못했습니다. PC의 AI 루트 폴더를 확인하세요.',
  'room.limit' => '채팅방이 너무 많습니다. 쓰지 않는 방을 지운 뒤 다시 해 주세요.',
  'emergency.locked' => 'PC에서 긴급 차단 중이라 만들 수 없습니다.',
  'internal' => '결과를 알 수 없습니다. 목록을 새로고침해 확인해 주세요.',
  'ai.project_unknown' => '모르는 프로젝트입니다',
  'ai.route_error' => '받을 에이전트를 정하지 못해 보내지 않았습니다',
  'ai.cwd_policy' => '이 프로필은 작업 폴더를 root로 쓰도록 설정되지 않아 AI Talk에 넣을 수 없습니다. PC에서 바꾸세요',
  'profile.reapproval_required' => 'PC에서 이 프로필을 다시 승인해야 합니다',
  'participant.disabled' => '이 에이전트는 꺼져 있어 시작할 수 없습니다. PC에서 프로필을 켜세요',
  'store.unavailable' => 'PC의 저장소를 쓸 수 없어 처리하지 못했습니다',
  'ai.too_large' => '글이 너무 깁니다 (첨부가 있으면 12 KB, 없으면 16 KB까지)',
  'ai.not_waiting' => '이 메시지는 이미 전달됐거나 더 이상 기다리지 않습니다',
  'ai.interaction_pending' => 'CLI가 질문에 답을 기다리는 중이라 지금은 전달하지 않았습니다 (메시지는 그대로 대기)',
  'ai.agent_answering' => '다른 에이전트의 질문에 답하는 중이라 지금은 전달하지 않았습니다 (메시지는 그대로 대기)',
  _ when code.startsWith('attach.') => talkAttachErrorLabel(code),
  _ => talkOrchErrorLabel(code) ?? aiErrorLabel(code),
};

// ---------------------------------------------------------------- 작업·스케줄 (§13)

/// 스케줄 실행 출력의 작은 배지.
const String talkScheduledBadge = '스케줄';

/// MCP `send_message` 로 올린 글의 배지.
const String talkMcpBadge = '보고';

/// 스케줄 카드의 필수 안내(서버 `note` 가 비었을 때).
const String talkScheduleOnlyWhileOn = 'PC와 Bridge가 켜져 있을 때만 실행';

/// 서로의 폴더 잠금을 기다리는 순환이라 시작 전에 거절했다(`lock.deadlock`·`lock_deadlock`).
const String talkLockDeadlock = '작업끼리 서로의 폴더 잠금을 기다리게 되어 시작하지 않았습니다';

/// `task.state.reason`. 모르는 이유는 서버 글자 그대로(다듬어서).
String talkTaskReasonLabel(String reason) => switch (reason) {
  'lock_deadlock' => talkLockDeadlock,
  _ => serverToken(reason, maxChars: 40),
};

/// 작업·스케줄 오류(§13.1·§13.3·§13.6). 모르면 null.
String? talkOrchErrorLabel(String code) => switch (code) {
  'feature.disabled' => 'PC에서 이 기능이 꺼져 있습니다',
  'delegation.denied' => '위임이 허용되지 않았습니다',
  'delegation.cycle' => '위임이 되돌아가는 순환이라 막았습니다',
  'delegation.limit' => '위임 한도(깊이·개수)를 넘었습니다',
  'lock.ancestor_holds' => '상위 작업이 같은 폴더를 쓰고 있어 기다립니다',
  'lock.timeout' => '폴더 잠금을 기다리다 시간이 지났습니다',
  'lock.deadlock' => talkLockDeadlock,
  'task.unknown' => '모르는 작업입니다',
  'task.already_terminal' => '이미 끝난 작업입니다',
  'task.conflict' => '다른 요청과 겹쳐 처리하지 못했습니다',
  'task.not_own' => '이 작업에 할 수 없는 동작입니다',
  'confirm.unknown' => '이 확인 요청은 더 이상 답할 수 없습니다 (Bridge가 다시 시작되었을 수 있습니다)',
  'confirm.cancelled' => '에이전트 실행이 끝나 확인 요청이 취소되었습니다',
  'confirm.expired' => '확인 요청이 만료되었습니다',
  'confirm.answered' => '이미 답한 확인 요청입니다',
  'task.illegal_transition' => '지금 상태에서는 할 수 없습니다',
  'schedule.limit' => '스케줄 개수 한도를 넘었습니다',
  'schedule.invalid' => '스케줄 규칙을 쓸 수 없습니다',
  'schedule.needs_confirmation' => '스케줄 내용을 먼저 확인해야 합니다',
  'schedule.draft_expired' => '확인 카드가 만료되었습니다 (30분). 다시 요청하세요',
  'schedule.needs_reapproval' => '이 스케줄은 다시 승인해야 합니다',
  'schedule.unsigned' => '서명 없이 등록할 수 없습니다',
  'schedule.unknown' => '모르는 스케줄입니다',
  'schedule.conflict' => '다른 요청과 겹쳐 처리하지 못했습니다',
  'lane.not_running' => '에이전트가 실행 중이 아닙니다',
  'lane.lease_held' => '다른 기기가 입력 권한을 가지고 있습니다',
  'lane.busy' => '에이전트가 바쁩니다',
  'lane.input_locked' => '입력이 막혀 있습니다',
  'lane.start_failed' => '에이전트를 시작하지 못했습니다',
  // 휴대폰이 정한 서명 흐름 코드(서버 코드가 아님). approval.mismatch·expired·cancelled·
  // link.lost·app.locked 는 기존 문구(aiErrorLabel)를 그대로 쓴다.
  'approval.kind_gated' => '이 앱 버전은 아직 이 승인에 서명하지 않습니다 (PC에서 처리하세요)',
  'approval.unsolicited' => '요청하지 않은 승인이 와서 무시했습니다',
  'approval.no_key' => '이 기기에 승인 키가 없습니다',
  // 에이전트 브라우저(§13.9·§13.10).
  'browser.view_rate' => '잠시 뒤에 다시 여세요',
  'agent.not_invited' => '이 채팅방의 에이전트가 아닙니다',
  'browser.cred_unknown_approval' => '이미 지워진 승인입니다',
  'browser.cred_unavailable' => 'Bridge의 저장된 로그인을 지금 읽지 못했습니다',
  'approval.stale' => '이 요청은 더 이상 승인할 수 없습니다',
  // 직접 조작(§13.10 `browser.control.*`).
  'browser.not_viewing' => '화면을 다시 연 뒤 조작하세요',
  'browser.no_page' => '아직 열린 페이지가 없습니다',
  'browser.control_busy' => '다른 기기가 조작하고 있습니다',
  'browser.agent_busy' => '에이전트가 작업 중이라 입력하지 못했습니다. 잠시 후 다시 보내세요',
  'rate.limited' => '입력이 너무 빨라 일부를 보내지 못했습니다',
  'browser.not_controlling' => '조작이 끝났습니다',
  'browser.input_refused' => '이 페이지에서는 그 입력을 할 수 없습니다',
  'browser.gone' => '브라우저가 닫혔습니다',
  'browser.timeout' => '페이지가 늦게 답했습니다',
  'browser.no_tab' => '탭이 닫혔습니다',
  // 에이전트 데스크톱 VM 조작(`desktop-vm`).
  'desktop.text_not_ascii' => 'VM에는 아직 영문·숫자·기호만 입력할 수 있습니다',
  'desktop.vm_off' => 'VM이 꺼져 있습니다',
  'desktop.helper_off' => 'PC의 VM 도우미가 꺼져 있습니다',
  'desktop.no_frame' => 'VM 화면을 받은 뒤 다시 조작하세요',
  'desktop.bad_argument' => 'VM 화면 밖을 눌렀습니다',
  'desktop.failed' => 'VM이 입력을 받지 못했습니다',
  _ => null,
};

/// 작업 상태(§13.1). 모르는 상태는 `알 수 없음`.
String talkTaskStateLabel(TalkTaskStateKind s) => switch (s) {
  TalkTaskStateKind.draft => '준비 중',
  TalkTaskStateKind.pendingApproval => '승인 대기',
  TalkTaskStateKind.queued => '대기열',
  TalkTaskStateKind.waitingLock => '폴더 잠금 대기',
  TalkTaskStateKind.dispatching => '보내는 중',
  TalkTaskStateKind.running => '실행 중',
  TalkTaskStateKind.awaitingApproval => '에이전트 승인 대기',
  TalkTaskStateKind.waitingChild => '하위 작업 대기',
  TalkTaskStateKind.held => '멈춤 (결정 필요)',
  TalkTaskStateKind.needsConfirmation => '확인 필요',
  TalkTaskStateKind.succeeded => '완료',
  TalkTaskStateKind.outputReady => '결과 준비됨',
  TalkTaskStateKind.failed => '실패',
  TalkTaskStateKind.timedOut => '시간 초과',
  TalkTaskStateKind.cancelled => '취소됨',
  TalkTaskStateKind.rejected => '거부됨',
  TalkTaskStateKind.unknown => '알 수 없음',
};

Tone talkTaskStateTone(TalkTaskStateKind s) => switch (s) {
  TalkTaskStateKind.succeeded || TalkTaskStateKind.outputReady => Tone.accent,
  TalkTaskStateKind.running || TalkTaskStateKind.dispatching => Tone.accent,
  TalkTaskStateKind.failed || TalkTaskStateKind.timedOut => Tone.danger,
  TalkTaskStateKind.pendingApproval ||
  TalkTaskStateKind.held ||
  TalkTaskStateKind.needsConfirmation ||
  TalkTaskStateKind.awaitingApproval => Tone.warn,
  _ => Tone.neutral,
};

String talkHeldDecisionLabel(TalkHeldDecision d) => switch (d) {
  TalkHeldDecision.markSucceeded => '완료로 표시',
  TalkHeldDecision.markFailed => '실패로 표시',
  TalkHeldDecision.rerun => '다시 실행',
  TalkHeldDecision.cancel => '취소',
};

/// 작업을 만든 쪽(`from`): 에이전트 이름, 소유자, 스케줄.
String talkTaskFromLabel(String from, String? agentName) => switch (from) {
  'owner' => '나',
  'schedule' => '스케줄',
  'system' => '시스템',
  'bridge' => 'Bridge',
  _ => agentName ?? '@$from',
};

String talkScheduleStateLabel(TalkScheduleStateKind s) => switch (s) {
  TalkScheduleStateKind.draft => '확인 대기',
  TalkScheduleStateKind.active => '켜짐',
  TalkScheduleStateKind.paused => '일시정지',
  TalkScheduleStateKind.needsReapproval => '다시 승인 필요',
  TalkScheduleStateKind.ended => '끝남',
  TalkScheduleStateKind.unknown => '알 수 없음',
};

Tone talkScheduleStateTone(TalkScheduleStateKind s) => switch (s) {
  TalkScheduleStateKind.active => Tone.accent,
  TalkScheduleStateKind.needsReapproval => Tone.warn,
  _ => Tone.neutral,
};

String talkOverlapLabel(String v) => switch (v) {
  'skip' => '앞 실행이 안 끝났으면 건너뜀',
  'queue' => '앞 실행이 끝나면 이어서',
  _ => serverToken(v),
};

String talkMissedLabel(String v) => switch (v) {
  'skip' => '꺼져 있던 동안 놓친 실행은 건너뜀',
  'once_on_return' => '켜지면 놓친 실행을 한 번만',
  _ => serverToken(v),
};

String talkOnPromptLabel(String v) => switch (v) {
  'wait' => '에이전트가 물으면 기다림',
  'fail' => '에이전트가 물으면 실패로',
  _ => serverToken(v),
};

/// 초를 짧게(`90초`, `15분`, `2시간`).
String talkDurationLabel(int sec) {
  // `u32::MAX` 초 = 제한 없음(2026-12-14).
  if (sec >= 0xFFFFFFFF) return '제한 없음';
  if (sec % 3600 == 0 && sec >= 3600) return '${sec ~/ 3600}시간';
  if (sec % 60 == 0 && sec >= 60) return '${sec ~/ 60}분';
  return '$sec초';
}

/// 작업·스케줄 시스템 줄(`schedule.reason.*`, `schedule.occurrence.*`, `schedule.clock`).
String talkScheduleNoticeLabel(String code) {
  const reason = 'schedule.reason.';
  const occ = 'schedule.occurrence.';
  if (code.startsWith(reason)) {
    return switch (code.substring(reason.length)) {
      'deleted' => '스케줄을 지웠습니다',
      'needs_reapproval' => '스케줄을 다시 승인해야 합니다',
      'profile_changed' => 'PC에서 프로필이 바뀌어 스케줄을 멈췄습니다 (다시 승인 필요)',
      'project_changed' => '프로젝트가 바뀌어 스케줄을 멈췄습니다 (다시 승인 필요)',
      'tzdb_changed' => '시간대 정보가 바뀌어 스케줄을 멈췄습니다 (다시 승인 필요)',
      'schedule_invalid' => '스케줄 규칙을 더 쓸 수 없어 멈췄습니다',
      'monitor_limits' || 'monitor_limit' => '감시 한도에 닿아 스케줄을 끝냈습니다',
      'condition_met' => '조건을 만족해 스케줄을 끝냈습니다',
      'no_more_runs' => '남은 실행이 없어 스케줄을 끝냈습니다',
      'ended' => '스케줄이 끝났습니다',
      'clock_jump' => 'PC 시계가 크게 바뀌어 스케줄을 확인해야 합니다',
      final r => '스케줄: ${serverToken(r)}',
    };
  }
  if (code.startsWith(occ)) {
    return switch (code.substring(occ.length)) {
      'skipped' => '스케줄 실행을 건너뛰었습니다',
      'missed' => 'PC가 꺼져 있어 스케줄 실행을 놓쳤습니다',
      'failed' => '스케줄 실행이 실패했습니다',
      'needs_confirmation' => '스케줄 실행이 확인을 기다립니다',
      final r => '스케줄 실행: ${serverToken(r)}',
    };
  }
  if (code == 'schedule.clock') return 'PC 시계가 크게 바뀌었습니다. 스케줄을 확인하세요';
  return serverToken(code);
}

/// 시스템 안내 코드.
String talkNoticeLabel(String code) {
  if (code.startsWith('session.ended.')) {
    return switch (code.substring('session.ended.'.length)) {
      'exited' => 'CLI가 끝났습니다',
      'killed' => 'CLI를 종료했습니다',
      'bridge_restart' => 'Bridge가 다시 시작되어 CLI가 끝났습니다',
      'consumer_stalled' => '이벤트 전달이 멈춰 CLI를 끝냈습니다',
      'identity' => 'PC에서 프로필이 바뀌어 CLI를 끝냈습니다',
      'root_changed' => 'PC에서 작업 폴더(root)가 바뀌어 CLI를 끝냈습니다. 다시 시작하세요',
      _ => 'CLI가 끝났습니다',
    };
  }
  return switch (code) {
    'history.unavailable' => '기록을 저장하지 못해 입력이 잠깁니다 (CLI는 계속 실행됨)',
    'history.cleared' => '대화 기록을 지웠습니다',
    'lane.history_cleared' => 'PC에서 이 에이전트의 지난 출력 기록을 지웠습니다',
    'talk.capped' => 'AI끼리 대화가 100번에 도달해 멈췄습니다',
    'talk.stopped' => 'AI끼리 대화를 멈췄습니다',
    _ => serverToken(code),
  };
}
