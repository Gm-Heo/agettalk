// AI Talk 시험용 payload 빌더 (PROTOCOL.md §12 + 휴대폰 쪽 와이어 가정, lib/protocol/ai_talk.dart).
import 'dart:convert';

import 'package:agettalk/dev/dev_fake_ai.dart' show aiStatePayload;

const talkGroup = 'room-talk-1';
const laneClaude = 'lane-claude';
const laneCodex = 'lane-codex';
const agentClaude = 'agent-claude';
const agentCodex = 'agent-codex';

/// Claude 의 두 번째 lane(프로젝트 `app` 폴더).
const laneClaudeApp = 'lane-claude-app';

Map<String, Object?> groupState({String name = 'AI Talk', bool emergency = false}) => {
  'v': 1,
  'roomId': talkGroup,
  'kind': 'ai_group',
  'name': name,
  'emergency': emergency,
};

Map<String, Object?> participant({
  String agentId = agentClaude,
  String handle = 'claude',
  String name = 'Claude',
  String adapterKind = 'claude',
  String state = 'idle',
  String? laneId = laneClaude,
  String? iconId,
  int? iconRev,
  String? project,
  String? reason,
  String? waitingFor,
  String? excerpt,
}) => {
  'v': 1,
  'roomId': talkGroup,
  'agentId': agentId,
  'handle': handle,
  'name': name,
  'adapterKind': adapterKind,
  'state': state,
  'since': '2026-12-07T00:00:00Z',
  'laneId': ?laneId,
  'iconId': ?iconId,
  'iconRev': ?iconRev,
  'project': ?project,
  'reason': ?reason,
  'waitingFor': ?waitingFor,
  'excerpt': ?excerpt,
};

Map<String, Object?> groupUser({
  String messageId = 'gm-1',
  String deviceId = 'dev-1',
  String clientRequestId = 'crid-1',
  String? text = '@claude hi',
  List<String> targets = const [agentClaude],
  List<String> tokens = const ['@claude'],
  bool relay = false,
}) => {
  'v': 1,
  'roomId': talkGroup,
  'messageId': messageId,
  'deviceId': deviceId,
  'clientRequestId': clientRequestId,
  if (text != null) 'text': text else 'redacted': true,
  'routing': {'targets': targets, 'tokens': tokens, if (relay) 'relay': true},
};

/// 이어 답하기 단계 (PROTOCOL §12.3 `relay.step`).
Map<String, Object?> relayStep({
  String groupMessageId = 'gm-1',
  String agentId = agentClaude,
  int step = 1,
  int of = 2,
  String state = 'turn',
  String? reason,
  Map<String, Object?>? relayed,
  String? by,
  int? depth,
}) => {
  'v': 1,
  'roomId': talkGroup,
  'groupMessageId': groupMessageId,
  'agentId': agentId,
  'step': step,
  'of': of,
  'state': state,
  'reason': ?reason,
  'relayed': ?relayed,
  'by': ?by,
  'depth': ?depth,
};

/// 에이전트끼리 대화 상태 (PROTOCOL §12.3 `talk.exchange`, 설계 §6.2).
Map<String, Object?> talkExchange({
  String groupMessageId = 'gm-1',
  String state = 'running',
  int used = 1,
  int max = 10,
}) => {
  'v': 1,
  'roomId': talkGroup,
  'groupMessageId': groupMessageId,
  'state': state,
  'used': used,
  'max': max,
};

Map<String, Object?> groupDelivery({
  String groupMessageId = 'gm-1',
  String agentId = agentClaude,
  String state = 'sent',
  String? reason,
  String? by,
}) => {
  'v': 1,
  'roomId': talkGroup,
  'groupMessageId': groupMessageId,
  'agentId': agentId,
  'state': state,
  'reason': ?reason,
  'by': ?by,
};

Map<String, Object?> _wrap(
  String agentId,
  String laneId,
  Map<String, Object?> inner, {
  String? turn,
  String? project,
}) => {
  ...inner,
  'groupId': talkGroup,
  'agentId': agentId,
  'project': ?project,
  if (turn != null) 'turn': {'groupMessageId': turn, 'laneId': laneId},
};

Map<String, Object?> laneOutput(
  String messageId,
  String text, {
  String agentId = agentClaude,
  String laneId = laneClaude,
  String? turn,
  bool screen = false,
  String? project,
}) => _wrap(agentId, laneId, project: project, {
  'v': 1,
  'roomId': laneId,
  'generation': 1,
  'messageId': messageId,
  'origin': 'cli',
  'format': 'plain',
  'text': text,
  'confidence': 'normal',
  'truncated': false,
  'masked': false,
  'screen': screen,
}, turn: turn);

Map<String, Object?> laneDelta(
  String messageId,
  String text,
  int from, {
  String agentId = agentClaude,
  String laneId = laneClaude,
  String? project,
}) => _wrap(agentId, laneId, project: project, {
  'v': 1,
  'roomId': laneId,
  'generation': 1,
  'messageId': messageId,
  'text': text,
  'replaceFrom': from,
});

Map<String, Object?> laneState({
  String agentId = agentClaude,
  String laneId = laneClaude,
  String phase = 'active',
  String? project,
}) =>
    _wrap(
      agentId,
      laneId,
      project: project,
      aiStatePayload(
        roomId: laneId,
        name: 'Claude',
        phase: phase,
        generation: 1,
        sessionId: 'sess-1',
      ),
    );

/// lane 의 영속 `session.ended` (§11 형식 + groupId·agentId).
Map<String, Object?> laneSessionEnded({
  String agentId = agentClaude,
  String laneId = laneClaude,
  String reason = 'exited',
  String? project,
}) => _wrap(agentId, laneId, project: project, {
  'v': 1,
  'roomId': laneId,
  'generation': 1,
  'sessionId': 'sess-1',
  'reason': reason,
  'exitCode': 0,
});

Map<String, Object?> laneDetected({
  String agentId = agentClaude,
  String laneId = laneClaude,
  String requestId = 'ir-1',
}) => _wrap(agentId, laneId, {
  'v': 1,
  'roomId': laneId,
  'requestId': requestId,
  'sessionId': 'sess-1',
  'generation': 1,
  'source': 'pty_detected',
  'verificationLevel': 'detected',
  'kind': 'yes_no',
  'title': 'Overwrite?',
  'rawExcerpt': 'Overwrite? [y/N]',
  'options': [
    {'id': 'yes', 'label': 'y'},
    {'id': 'no', 'label': 'N'},
  ],
  'screenDigest':
      'sha256:576dd8416de5619ea001d9662291d62444d1292a38e96956bc4651c01f14bca1',
  'actionDigest':
      'sha256:576dd8416de5619ea001d9662291d62444d1292a38e96956bc4651c01f14bca1',
  'expiresAt': '2026-12-07T00:05:00Z',
  'signOptions': ['yes'],
});

// ---------------------------------------------------------------- 작업·스케줄 (§13)

/// daemon `orch/outbox.rs` `task_state_payload` 형식.
Map<String, Object?> taskState({
  String taskId = 'task-1',
  String rootTaskId = 'task-1',
  String? parentTaskId,
  String from = 'owner',
  String to = 'claude',
  String project = 'app',
  String mode = 'rw',
  String state = 'running',
  String? reason,
  int depth = 0,
}) => {
  'v': 1,
  'roomId': talkGroup,
  'taskId': taskId,
  'rootTaskId': rootTaskId,
  'parentTaskId': ?parentTaskId,
  'from': from,
  'to': to,
  'project': project,
  'mode': mode,
  'state': state,
  'reason': ?reason,
  'depth': depth,
  'since': '2026-12-08T00:00:00.000Z',
};

Map<String, Object?> agentMessage({
  String messageId = 'amsg-1',
  String agentId = agentCodex,
  String laneId = laneCodex,
  String text = 'done',
  String? taskId,
  bool? isFinal,
  String? to,
  String? groupMessageId,
}) => {
  'v': 1,
  'roomId': talkGroup,
  'messageId': messageId,
  'agentId': agentId,
  'laneId': laneId,
  'text': text,
  'taskId': ?taskId,
  'final': ?isFinal,
  'to': ?to,
  'groupMessageId': ?groupMessageId,
};

/// `message.image` (§12.3): 바이트 없음.
Map<String, Object?> agentImage({
  String imageId = 'img-1',
  String agentId = agentClaude,
  String laneId = laneClaude,
  String mime = 'image/png',
  int width = 640,
  int height = 480,
  int bytes = 1000,
  String? caption = 'chart',
  String groupMessageId = 'gmsg-1',
}) => {
  'v': 1,
  'roomId': talkGroup,
  'agentId': agentId,
  'laneId': laneId,
  'imageId': imageId,
  'mime': mime,
  'width': width,
  'height': height,
  'bytes': bytes,
  'caption': ?caption,
  'groupMessageId': groupMessageId,
};

/// `image.get.result` (§12.2) 한 조각.
Map<String, Object?> imagePart(
  List<int> data, {
  String imageId = 'img-1',
  String mime = 'image/png',
  required int bytes,
  int part = 0,
  required int parts,
}) => {
  'v': 1,
  'roomId': talkGroup,
  'imageId': imageId,
  'mime': mime,
  'bytes': bytes,
  'part': part,
  'parts': parts,
  'data': base64.encode(data),
};

const String schedDigest = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const String schedDraft = 'sch-0123456789abcdef0123456789abcdef';
/// daemon `ScheduleIntent::Daily` 모양(`kind` 먼저, 그다음 `localTime`).
const Map<String, Object?> schedIntent = {'kind': 'daily', 'localTime': '09:00'};

Map<String, Object?> schedPolicies({Object? monitor}) => {
  'overlap': 'skip',
  'missed': 'skip',
  'retry': {
    'max': 1,
    'backoffSec': [60],
  },
  'maxRuntimeSec': 900,
  'end': {'until': null, 'count': null},
  'onPrompt': 'fail',
  'monitor': monitor,
};

/// daemon `sched/model.rs` 의 `schedule.card` 형식(null 값 포함).
Map<String, Object?> scheduleCard({
  String draftId = schedDraft,
  String state = 'draft',
  String instruction = '어제 이슈를 요약해 줘',
  String? originalText = '@claude 매일 9시에 어제 이슈 요약해 줘',
  String? expiresAt = '2026-12-08T00:30:00.000Z',
  Map<String, Object?> intent = schedIntent,
  String ruleText = '매일 오전 9시',
}) => {
  'v': 1,
  'roomId': talkGroup,
  'draftId': draftId,
  'agentId': agentClaude,
  'handle': 'claude',
  'project': 'app',
  'mode': 'rw',
  'ruleText': ruleText,
  'intent': intent,
  'tz': 'Asia/Seoul',
  'nextRuns': [
    '2026-12-09 09:00 (Asia/Seoul)',
    '2026-12-10 09:00 (Asia/Seoul)',
    '2026-12-11 09:00 (Asia/Seoul)',
  ],
  'instruction': instruction,
  'originalText': originalText,
  'defaults': schedPolicies(),
  'expiresAt': expiresAt,
  'state': state,
  'digest': schedDigest,
  'note': 'PC와 Bridge가 켜져 있을 때만 실행',
};

Map<String, Object?> scheduleCardUpdate({
  String draftId = schedDraft,
  String state = 'approved',
  String? scheduleId = schedDraft,
  String? by = 'dev-1',
}) => {
  'v': 1,
  'roomId': talkGroup,
  'draftId': draftId,
  'state': state,
  'scheduleId': scheduleId,
  'by': by,
};

Map<String, Object?> scheduleState({
  String scheduleId = schedDraft,
  String state = 'active',
  String? reason = 'approved',
  String? by,
  int firedCount = 0,
}) => {
  'v': 1,
  'roomId': talkGroup,
  'scheduleId': scheduleId,
  'agentId': agentClaude,
  'handle': 'claude',
  'project': 'app',
  'mode': 'rw',
  'state': state,
  'ruleText': '매일 오전 9시',
  'tz': 'Asia/Seoul',
  'nextRuns': ['2026-12-09 09:00 (Asia/Seoul)'],
  'nextDueAt': '2026-12-09T00:00:00.000Z',
  'firedCount': firedCount,
  'lastOccurrenceKey': null,
  'policies': schedPolicies(),
  'reason': reason,
  'note': 'PC와 Bridge가 켜져 있을 때만 실행',
  'by': ?by,
};

Map<String, Object?> scheduleOccurrence({
  String state = 'fired',
  String? taskId = 'task-s1',
  String occurrenceKey = '2026-12-09T09:00@Asia/Seoul',
}) => {
  'v': 1,
  'roomId': talkGroup,
  'scheduleId': schedDraft,
  'occurrenceKey': occurrenceKey,
  'nominalLocal': '2026-12-09T09:00',
  'dueAt': '2026-12-09T00:00:00.000Z',
  'state': state,
  'taskId': taskId,
  'reason': null,
  'attempt': 1,
  'count': 1,
};

Map<String, Object?> routeError({
  String clientRequestId = 'crid-1',
  String token = '@claud',
  String kind = 'unknown',
  List<String> choices = const ['claude', 'codex'],
}) => {
  'v': 1,
  'roomId': talkGroup,
  'clientRequestId': clientRequestId,
  'token': token,
  'kind': kind,
  'choices': choices,
};

// ---------------------------------------------------------------- confirm cards (§13.7)

const String confirmCardId = 'cfm-0123456789abcdef0123456789abcdef';

/// `confirm.card` (daemon `orch_wire/confirm.rs` `Card::payload`).
Map<String, Object?> confirmCard({
  String cardId = confirmCardId,
  String agentId = agentClaude,
  String handle = 'claude',
  String laneId = laneClaudeApp,
  String project = 'app',
  String title = 'Deploy?',
  String detail = 'v2 to staging',
  List<String> options = const ['예', '아니요'],
  int expiresAtMs = 4102444800000,
  String? taskId,
}) => {
  'v': 1,
  'roomId': talkGroup,
  'cardId': cardId,
  'agentId': agentId,
  'handle': handle,
  'laneId': laneId,
  'project': project,
  'title': title,
  'detail': detail,
  'options': options,
  'state': 'pending',
  'createdAtMs': 1765000000000,
  'expiresAtMs': expiresAtMs,
  'taskId': ?taskId,
};

/// `confirm.card.update` (daemon `CardChange::payload`).
Map<String, Object?> confirmCardUpdate({
  String cardId = confirmCardId,
  String state = 'answered',
  String? answer = '예',
}) => {
  'v': 1,
  'roomId': talkGroup,
  'cardId': cardId,
  'state': state,
  'answer': ?answer,
  'atMs': 1765000001000,
};
