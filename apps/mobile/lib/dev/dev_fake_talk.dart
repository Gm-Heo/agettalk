/// 개발용 가짜 Bridge 의 AI Talk 단체방 시나리오 (`ai.group.v1`). 실제 CLI 를 실행하지 않는다.
///
/// - 처음부터 단체방 하나와 가짜 에이전트 셋: `@claude`(실행 중), `@codex`(조용함),
///   `@gemini`(`limited?` 추정, excerpt 있음).
/// - 메시지: 휴대폰의 라우팅 포트([parseTalkRouting]/[resolveTalkRouting])로 대상을 정한다. 실패하면
///   `message.route_error`(예: `@claud` → 후보). 성공하면 대상마다 `message.delivery{sent}`(typing 시작)
///   → 잠시 뒤 lane delta → 최종본. `@gemini` 는 출력 없이 다시 `limited?` 로 돌아간다.
/// - 기록(seq·log)은 AI 방 시나리오([DevFakeAiStore])와 같은 공간을 쓴다(재접속 replay 확인).
/// - 이어 답하기(설계 §6.1): 대상이 둘 이상이면(`#프로젝트` 빼고) `routing.relay:true` 와 함께 한 번에
///   하나씩 보내고 `relay.step` 을 남긴다. 무지목은 순서를 섞는다. `@gemini` 는 `no_reply` 로 넘겨진다.
///   새 메시지는 앞 메시지의 남은 단계를 `superseded` 로 취소한다.
/// - 에이전트끼리 대화(설계 §6.2): 이어 답하기 메시지에 "물어"가 있으면 첫 답이 끝난 에이전트가 다음
///   에이전트에게 묻고(`message.agent{to}`, `relay.step{by, depth}`, `talk.exchange`), 답이 되돌아간 뒤
///   사슬이 이어진다. `talk.stop_exchange` 는 되돌림 전에 멈춘다.
/// - 이미지 결과(설계 §6.3): 메시지에 "이미지"가 있으면 첫 대상이 작은 PNG 를 `message.image` 로 올리고,
///   바이트는 `image.get` 으로만 준다.
/// - 초대: 가짜 실행 프로필 `@helper` 하나. 사용자 PNG 는 없고, `@codex` 만 `iconPreset:"preset:7"`.
/// - 기록: 첫 연결의 `sync.snapshot` 에 단체방 항목(최근 50), `history.page`(단체방 ID)는 새것부터.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:crypto/crypto.dart' show sha256;

import '../protocol/ai_talk_routing.dart';
import '../protocol/approve_v1.dart';
import '../protocol/ids.dart';
import '../protocol/rooms.dart' show ChallengeKind, hexDigestOf;
import 'dev_fake_ai.dart';
import 'server_frames.dart' show challengePayload;

part 'dev_fake_talk_orch.dart';
part 'dev_fake_talk_attach.dart';

const String devTalkGroupId = 'room-dev-talk';
const String devTalkProfileHandle = 'helper';

class DevTalkAgent {
  DevTalkAgent(
    this.id,
    this.handle,
    this.name,
    this.adapterKind,
    this.state, {
    this.excerpt,
    this.iconPreset,
  });
  final String id;
  final String handle;
  final String name;
  final String adapterKind;

  /// 프로필 아이콘이 preset 이면 그 ID(`preset:<id>`).
  final String? iconPreset;
  String state;
  String? excerpt;
  String? reason;

  /// 같은 폴더 순서 대기 중이면 앞 에이전트의 agentId(`reason:"waiting_for"`).
  String? waitingFor;

  /// 순서 대기가 풀리면 보낼 것(`participant.next` 또는 앞 에이전트가 끝남).
  void Function()? release;
  int generation = 1;
  bool manualLimited = false;

  /// root 폴더 lane 이 한 번이라도 있었다(끝나도 `offline` 줄로 남는다, daemon 과 같음).
  bool hadLane = false;

  /// root 아래 프로젝트 폴더의 lane(프로젝트 이름 → 상태). 같은 에이전트의 두 번째 lane.
  final Map<String, String> projectLanes = {};
  String get laneId => 'lane-$id';
  String projectLaneId(String project) => 'lane-$id-p${project.hashCode.toUnsigned(20)}';
}

/// 연결이 바뀌어도 남는 단체방 상태(저장소마다 하나).
class DevTalkGroup {
  String name = 'AI Talk';
  bool emergency = false;
  final Map<String, DevTalkAgent> agents = {
    // Claude 는 lane 두 개: root(실행 중)와 #agettalk(조용함).
    'agent-claude': DevTalkAgent('agent-claude', 'claude', 'Claude', 'claude', 'running')
      ..projectLanes['agettalk'] = 'idle',
    'agent-codex': DevTalkAgent(
      'agent-codex',
      'codex',
      'Codex',
      'codex',
      'idle',
      iconPreset: 'preset:7',
    ),
    'agent-gemini': DevTalkAgent(
      'agent-gemini',
      'gemini',
      'Gemini',
      'gemini',
      'limited?',
      excerpt: 'You have reached your usage limit. Try again later.',
    ),
  };
  int messages = 0;

  /// 작업·스케줄 시나리오(dev_fake_talk_orch.dart).
  final DevOrchState orch = DevOrchState();

  /// 휴대폰 첨부(dev_fake_talk_attach.dart).
  final DevAttachState attach = DevAttachState();
}

final Expando<DevTalkGroup> _groups = Expando('dev-talk-group');

class DevFakeTalk {
  DevFakeTalk(
    this._emit, {
    required this.deviceId,
    this.bridgeId = '',
    DevFakeAiStore? store,
    this.step = const Duration(milliseconds: 700),
  }) : _s = store ?? DevFakeAiStore.instance;

  final DevAiEmit _emit;
  final String deviceId;

  /// 작업·스케줄 challenge 의 bridgeId(가짜 Bridge 의 hello 와 같아야 한다).
  final String bridgeId;
  final DevFakeAiStore _s;

  /// 가짜 출력 사이 간격. [Duration.zero] 면 바로 보낸다(시험용).
  final Duration step;
  final List<Timer> _timers = [];
  bool _closed = false;

  DevTalkGroup get _g => _groups[_s] ??= DevTalkGroup();

  void close() {
    _closed = true;
    for (final t in _timers) {
      t.cancel();
    }
    _timers.clear();
  }

  Map<String, Object?> groupState() => {
    'v': 1,
    'roomId': devTalkGroupId,
    'kind': 'ai_group',
    'name': _g.name,
    'emergency': _g.emergency,
  };

  /// `room.list.result` 에 넣을 단체방.
  List<Map<String, Object?>> listPayloads() => [groupState()];

  // ---- 기록 (휴대폰 쪽 가정 형식, lib/protocol/ai_talk_history.dart)

  bool _isGroupEvent(DevAiLogged e) =>
      e.payload['roomId'] == devTalkGroupId || e.payload['groupId'] == devTalkGroupId;

  Map<String, Object?> _wire(DevAiLogged e) => {
    'seq': e.seq,
    'type': e.type,
    'timestamp': formatRfc3339(e.at),
    'payload': e.payload,
  };

  /// `sync.snapshot.rooms[]` 의 단체방 항목: 최근 50개(단체방+lane), 오래된 것부터.
  Map<String, Object?> snapshotRoom() {
    final events = _s.log.where(_isGroupEvent).toList();
    final recent = events.length > 50 ? events.sublist(events.length - 50) : events;
    return {
      'roomId': devTalkGroupId,
      'state': groupState(),
      'events': [for (final e in recent) _wire(e)],
      'more': events.length > recent.length,
      'history': 'ok',
    };
  }

  /// `history.page{roomId:<group>, beforeSeq?, limit}` → 새것부터 `limit` 개와 `hasMore`.
  void _page(Map<String, Object?> p, String? crid) {
    final before = p['beforeSeq'] as int?;
    final limit = (p['limit'] as int?) ?? 50;
    final older = _s.log
        .where((e) => _isGroupEvent(e) && (before == null || e.seq < before))
        .toList();
    final page = older.length > limit ? older.sublist(older.length - limit) : older;
    _live('history.page.result', {
      'v': 1,
      'roomId': devTalkGroupId,
      'events': [for (final e in page.reversed) _wire(e)],
      'hasMore': older.length > page.length,
    }, crid: crid);
  }

  /// 목록을 보낸 뒤: 참가자 상태와 실행 중 lane 의 `room.state` 를 다시 알린다(비영속).
  void afterList() {
    for (final a in _g.agents.values) {
      // daemon 처럼 lane room.state 를 먼저(그 lane 의 이벤트보다 앞에).
      if (_laneRunning(a)) _live('room.state', _laneState(a));
      for (final e in a.projectLanes.entries) {
        if (_running(e.value)) _live('room.state', _laneState(a, project: e.key));
      }
      for (final p in _participants(a)) {
        _live('participant.state', p);
      }
    }
  }

  static bool _running(String state) =>
      const {'running', 'idle', 'limited?', 'limited_manual'}.contains(state);

  bool _laneRunning(DevTalkAgent a) => _running(a.state);

  /// daemon 처럼: lane 이 하나라도 있었으면 lane 마다 한 줄(끝난 lane 은 `offline`), 없으면 lane 없는
  /// 한 줄. root lane 다음에 프로젝트 lane 들.
  List<Map<String, Object?>> _participants(DevTalkAgent a) => [
    _participant(a),
    for (final pr in a.projectLanes.keys) _projectParticipant(a, pr),
  ];

  Map<String, Object?> _participant(DevTalkAgent a) {
    final lane = a.hadLane || _laneRunning(a) || a.projectLanes.isNotEmpty;
    final state = a.manualLimited ? 'limited_manual' : a.state;
    return {
      'v': 1,
      'roomId': devTalkGroupId,
      'agentId': a.id,
      'handle': a.handle,
      'name': a.name,
      'adapterKind': a.adapterKind,
      'state': lane && state == 'installed' ? 'offline' : state,
      'since': formatRfc3339(DateTime.now().toUtc()),
      'iconPreset': ?a.iconPreset,
      if (lane) 'laneId': a.laneId,
      if (a.waitingFor != null) ...{'reason': 'waiting_for', 'waitingFor': a.waitingFor}
      else 'reason': ?a.reason,
      if (a.excerpt != null && (a.state == 'limited?' || a.state == 'login_needed?') && !a.manualLimited)
        'excerpt': a.excerpt,
    };
  }

  Map<String, Object?> _projectParticipant(DevTalkAgent a, String project) {
    final s = a.projectLanes[project]!;
    return {
      'v': 1,
      'roomId': devTalkGroupId,
      'agentId': a.id,
      'handle': a.handle,
      'name': a.name,
      'adapterKind': a.adapterKind,
      'state': a.manualLimited && _running(s) ? 'limited_manual' : s,
      'since': formatRfc3339(DateTime.now().toUtc()),
      'iconPreset': ?a.iconPreset,
      'laneId': a.projectLaneId(project),
      'project': project,
    };
  }

  Map<String, Object?> _wrap(
    DevTalkAgent a,
    Map<String, Object?> inner, {
    String? turn,
    String? project,
  }) => {
    ...inner,
    'groupId': devTalkGroupId,
    'agentId': a.id,
    'project': ?project,
    if (turn != null)
      'turn': {
        'groupMessageId': turn,
        'laneId': project == null ? a.laneId : a.projectLaneId(project),
      },
  };

  Map<String, Object?> _laneState(DevTalkAgent a, {String? project}) => _wrap(
    a,
    aiStatePayload(
      roomId: project == null ? a.laneId : a.projectLaneId(project),
      name: a.name,
      phase: 'active',
      generation: a.generation,
      sessionId: 'sess-${a.id}-${project ?? 'root'}-${a.generation}',
      profileId: 'exec-dev-${a.handle}',
      profileName: a.name,
    ),
    project: project,
  );

  void _persist(String type, Map<String, Object?> p, {String? crid}) {
    if (_closed) return;
    final seq = ++_s.seq;
    _s.log.add(DevAiLogged(seq, type, DateTime.now().toUtc(), p));
    _emit(type, p, room: p['roomId'] as String?, crid: crid, sequence: seq);
  }

  void _live(String type, Map<String, Object?> p, {String? crid}) {
    if (_closed) return;
    _emit(type, p, room: p['roomId'] as String?, crid: crid);
  }

  void _error(String code, String? crid) =>
      _live('error', {'code': code, 'message': code}, crid: crid);

  void _later(int steps, void Function() f) {
    if (step == Duration.zero) {
      f();
      return;
    }
    _timers.add(Timer(step * steps, () {
      if (!_closed) f();
    }));
  }

  /// 단체방 명령이면 처리하고 true.
  bool handle(String type, Map<String, Object?> p, String? crid) {
    final forGroup = p['roomId'] == devTalkGroupId;
    switch (type) {
      case 'group.create':
        _error('group.exists', crid);
      case 'message.send' when forGroup:
        _send(p, crid);
      case 'message.key' when forGroup:
        _live('room.state', groupState(), crid: crid);
      case 'participant.start' || 'participant.stop' when forGroup:
        final a = _g.agents[p['agentId']];
        if (a == null) return _unknown(crid);
        final project = p['project'] as String?;
        if (project != null) {
          // 프로젝트 폴더의 lane(같은 에이전트의 다른 lane).
          if (type == 'participant.start') {
            a.projectLanes[project] = 'idle';
            _persist('room.state', _laneState(a, project: project));
          } else if (a.projectLanes.containsKey(project)) {
            a.projectLanes[project] = 'offline';
          }
          if (a.projectLanes.containsKey(project)) {
            _live('participant.state', _projectParticipant(a, project));
          }
          _live('room.state', groupState(), crid: crid);
          return true;
        }
        if (type == 'participant.start') {
          a
            ..hadLane = true
            ..generation += 1
            ..state = 'idle'
            ..reason = null
            ..waitingFor = null
            ..release = null;
          _persist('room.state', _laneState(a));
        } else {
          a
            ..state = 'installed'
            ..reason = null
            ..waitingFor = null
            ..release = null;
        }
        _live('participant.state', _participant(a));
        // 이어 답하기의 지금 차례가 멈췄다: `skipped{ended}` 로 넘긴다.
        final r = _active;
        if (r != null && !r.over && r.targets[r.cur] == a.id) {
          _relaySkipCurrent('ended');
        }
        // 앞 에이전트가 끝나면 기다리던 다음 에이전트는 바로 받는다.
        for (final w in [..._g.agents.values.where((w) => w.waitingFor == a.id)]) {
          _release(w);
        }
        _live('room.state', groupState(), crid: crid);
      case 'talk.stop_exchange' when forGroup:
        _stopExchange();
        _live('room.state', groupState(), crid: crid);
      case 'participant.next' when forGroup:
        final a = _g.agents[p['agentId']];
        if (a == null) return _unknown(crid);
        _release(a);
        _live('room.state', groupState(), crid: crid);
      case 'participant.limited' when forGroup:
        final a = _g.agents[p['agentId']];
        if (a == null) return _unknown(crid);
        a.manualLimited = p['on'] == true;
        for (final s in _participants(a)) {
          _live('participant.state', s);
        }
        _live('room.state', groupState(), crid: crid);
      case 'group.invite' when forGroup:
        if (p['profileId'] != devAiProfileId) {
          _error('agent.handle_invalid', crid);
          return true;
        }
        if (_g.agents.length >= 6) {
          _error('group.limit', crid);
          return true;
        }
        final a = DevTalkAgent('agent-helper', devTalkProfileHandle, 'Helper', 'claude', 'installed');
        _g.agents[a.id] = a;
        _live('participant.state', _participant(a));
        _live('room.state', groupState(), crid: crid);
      case 'group.remove' when forGroup:
        if (_g.agents.remove(p['agentId']) == null) return _unknown(crid);
        _live('room.state', groupState(), crid: crid);
      case 'ai.projects.list' when forGroup:
        _live('ai.projects.list.result', {
          'v': 1,
          'roomId': devTalkGroupId,
          'projects': ['agettalk', 'web-shop'],
          'truncated': false,
        }, crid: crid);
      case 'history.page' when forGroup:
        _page(p, crid);
      case 'agent.icon' when forGroup:
        _error('agent.icon_unknown', crid);
      case 'attach.begin' when forGroup:
        _attachBegin(p, crid);
      case 'attach.part' when forGroup:
        _attachPart(p, crid);
      case 'attach.cancel' when forGroup:
        _attachCancel(p, crid);
      case 'attach.thumb' when forGroup:
        _attachThumb(p, crid);
      case 'attach.get' when forGroup:
        _attachGet(p, crid);
      case 'image.get' when forGroup:
        _imageGet(p, crid);
      case 'task.get' ||
              'task.cancel' ||
              'task.resume_held' ||
              'task.approve' ||
              'task.reject'
          when forGroup:
        _taskCommand(type, p, crid);
      case 'schedule.approve' ||
              'schedule.reject' ||
              'schedule.pause' ||
              'schedule.resume' ||
              'schedule.delete' ||
              'schedule.list'
          when forGroup:
        _scheduleCommand(type, p, crid);
      default:
        return false;
    }
    return true;
  }

  bool _unknown(String? crid) {
    _error('agent.unknown', crid);
    return true;
  }

  void _send(Map<String, Object?> p, String? crid) {
    if (p['secret'] == true) {
      // 비밀 값은 읽지 않는다. 이 시나리오는 비밀 입력을 다루지 않는다.
      _error('command.invalid', crid);
      return;
    }
    final text = p['text']! as String;
    // 휴대폰 첨부: 모두 다 올린 것이어야 한다(아니면 오류를 보내고 끝).
    final attachments = _attachForSend(p['attachments'], crid);
    if (attachments == null) return;
    final participants = [
      for (final a in _g.agents.values)
        TalkRouteParticipant(
          agentId: a.id,
          handle: a.handle,
          enabled: _laneRunning(a),
          manualLimited: a.manualLimited,
        ),
    ];
    const projects = ['agettalk', 'web-shop'];
    final TalkParsedMessage parsed;
    final TalkRouting routing;
    try {
      // 글 없이 첨부만 보내면 켜진 에이전트 모두(daemon 과 같음, 무지목).
      parsed = parseTalkRouting(text.trim().isEmpty && attachments.isNotEmpty ? '(첨부)' : text);
      routing = resolveTalkRouting(parsed.tokens, participants, projects);
    } on TalkRouteError catch (e) {
      // daemon `rooms/talk/mod.rs` `route_kind` 와 같은 대응. 토큰이 없는 오류는 `token:""`,
      // 후보는 모르는 이름·프로젝트일 때만.
      final (kind, withToken) = switch (e.code) {
        'unknown_agent' => ('unknown', true),
        'unknown_project' => ('project_not_allowed', true),
        'multiple_projects' => ('multiple_projects', false),
        'not_active' => ('not_invited', true),
        'no_targets' => ('no_targets', false),
        'empty_body' => ('empty_body', false),
        _ => ('too_many', false),
      };
      _live('message.route_error', {
        'v': 1,
        'roomId': devTalkGroupId,
        'clientRequestId': crid ?? 'none',
        'token': withToken ? (e.token ?? '') : '',
        'kind': kind,
        'choices': withToken ? e.choices : const <String>[],
      }, crid: crid);
      return;
    }
    final id = 'gmsg-${_s.seq + 1}-${generateUuidV4().substring(0, 8)}';
    // 전달 순서(설계 §4.9): 무지목·`@all` 은 메시지마다 섞고, `@a @b` 는 쓴 순서. 대상이 둘 이상이고
    // `#프로젝트`·`/`·`!` 명령이 아니면 이어 답하기(설계 §6.1).
    final named = parsed.tokens.any((t) => t.kind == TalkRouteTokenKind.agent) &&
        !parsed.tokens.any((t) => t.kind == TalkRouteTokenKind.all);
    final targets = [...routing.targets];
    if (!named) targets.shuffle(_random);
    final command = parsed.body.startsWith('/') || parsed.body.startsWith('!');
    final relay = targets.length > 1 && routing.project == null && !command;
    _live('message.accepted', {
      'v': 1,
      'roomId': devTalkGroupId,
      'messageId': id,
      'state': 'accepted',
      'duplicate': false,
    }, crid: crid);
    _persist('message.user', {
      'v': 1,
      'roomId': devTalkGroupId,
      'messageId': id,
      'deviceId': deviceId,
      'clientRequestId': crid,
      'text': text,
      'routing': {
        'targets': targets,
        'tokens': [for (final t in parsed.tokens) t.display],
        if (relay) 'relay': true,
      },
      if (attachments.isNotEmpty) 'attachments': attachments,
    });
    _g.messages++;
    void delivery(DevTalkAgent a, String state) => _persist('message.delivery', {
      'v': 1,
      'roomId': devTalkGroupId,
      'groupMessageId': id,
      'agentId': a.id,
      'state': state,
    });
    // 작업·스케줄 시나리오: "매일 …" → 스케줄 확인 카드, "위임 …" → 위임 승인 대기 작업,
    // "멈춤 …" → 결정이 필요한 멈춘 작업. 에이전트 답 대신 이것만 보낸다.
    final first = routing.targets.isEmpty ? null : _g.agents[routing.targets.first];
    if (first != null) {
      if (parsed.body.contains('매일')) {
        _later(1, () => _scheduleDraft(first, text, parsed.body));
        return;
      }
      if (parsed.body.contains('위임')) {
        _later(1, () => _delegation(first, parsed.body));
        return;
      }
      if (parsed.body.contains('멈춤')) {
        _later(1, () => _heldTask(first));
        return;
      }
      // 이미지 결과(설계 §6.3): 첫 대상이 작은 PNG 를 올린다(`message.image`, 바이트는 `image.get`).
      if (parsed.body.contains('이미지')) {
        _later(1, () => _devImage(first, id));
        return;
      }
    }
    final project = routing.project;
    if (project != null) {
      // `#프로젝트`: 대상마다 그 프로젝트 폴더의 lane 만 받는다. 없거나 꺼져 있으면 그 에이전트만
      // `failed(not_running)`(daemon 과 같음, 자동 시작 없음).
      for (final (i, agentId) in targets.indexed) {
        final a = _g.agents[agentId]!;
        final s = a.projectLanes[project];
        if (s == null || !_running(s)) {
          _persist('message.delivery', {
            'v': 1,
            'roomId': devTalkGroupId,
            'groupMessageId': id,
            'agentId': a.id,
            'state': 'failed',
            'reason': 'not_running',
          });
          continue;
        }
        delivery(a, 'sent');
        a.projectLanes[project] = 'running';
        _live('participant.state', _projectParticipant(a, project));
        _later(1 + i, () => _reply(a, id, parsed.body, project: project));
      }
      return;
    }
    if (relay) {
      _startRelay(_DevRelay(id, parsed.body, targets));
      return;
    }
    // 같은 폴더 순서(SEC-TALK-09): 가짜에서는 claude 와 codex 가 같은 폴더다. 앞 에이전트가 아직
    // 실행 중이면 뒤 에이전트는 `queued` + `waiting_for` 로 기다린다.
    String? head;
    for (final (i, agentId) in targets.indexed) {
      final a = _g.agents[agentId]!;
      final ahead = head == null ? null : _g.agents[head];
      if (_sameFolder.contains(a.id) &&
          ahead != null &&
          ahead.state == 'running' &&
          a.state != 'limited?') {
        delivery(a, 'queued');
        a
          ..waitingFor = ahead.id
          ..release = () {
            delivery(a, 'sent');
            _start(a, id, parsed.body, i);
          };
        _live('participant.state', _participant(a));
        continue;
      }
      delivery(a, 'sent');
      if (a.state == 'limited?') {
        // 출력 없이 추정 상태로 남는다(typing 끝).
        _later(2 + i, () => _live('participant.state', _participant(a)));
        continue;
      }
      if (_sameFolder.contains(a.id)) head ??= a.id;
      _start(a, id, parsed.body, i);
    }
  }

  static const Set<String> _sameFolder = {'agent-claude', 'agent-codex'};

  static final math.Random _random = math.Random();

  // ---- 이어 답하기 (설계 §6.1): 한 번에 하나씩, 앞 답을 받은 것으로 알린다(`relay.step`).

  /// 가장 새 이어 답하기 메시지.
  _DevRelay? _relay;

  /// 지금 차례가 답하는 이어 답하기(새 메시지로 취소됐어도 그 차례는 끝까지 간다).
  _DevRelay? _active;

  void _relayDelivery(_DevRelay r, DevTalkAgent a, String state, {String? reason, String? by}) =>
      _persist('message.delivery', {
        'v': 1,
        'roomId': devTalkGroupId,
        'groupMessageId': r.id,
        'agentId': a.id,
        'state': state,
        'reason': ?reason,
        'by': ?by,
      });

  void _relayStep(_DevRelay r, DevTalkAgent a, String state, {String? reason}) =>
      _persist('relay.step', {
        'v': 1,
        'roomId': devTalkGroupId,
        'groupMessageId': r.id,
        'agentId': a.id,
        'step': r.cur + 1,
        'of': r.targets.length + r.extra,
        'state': state,
        'reason': ?reason,
        if (state == 'turn')
          'relayed': {'replies': [...r.replied], 'earlier': r.cur == 0 ? 0 : 1, 'cut': false},
      });

  void _startRelay(_DevRelay r) {
    final waiting = _relay;
    _relay = r;
    for (final t in r.targets.skip(1)) {
      _relayDelivery(r, _g.agents[t]!, 'queued');
    }
    // 새 메시지: 앞 메시지들의 아직 쓰지 않은 단계는 취소(`superseded`). 지금 답하는 것은 끝까지 가고,
    // 그 뒤에 이 메시지가 시작한다.
    if (waiting != null && !waiting.over && !waiting.started) {
      for (final t in waiting.targets) {
        _relayDelivery(waiting, _g.agents[t]!, 'failed', reason: 'superseded');
      }
      waiting.over = true;
    }
    final old = _active;
    if (old != null && !old.over) {
      if (!old.cancelled) {
        for (final t in old.targets.skip(old.cur + 1)) {
          _relayDelivery(old, _g.agents[t]!, 'failed', reason: 'superseded');
        }
      }
      old
        ..cancelled = true
        ..then = () => _relayTurn(r);
      _relayHold(r, from: 0, holder: old.targets[old.cur]);
      return;
    }
    _relayTurn(r);
  }

  /// [from] 부터의 단계는 [holder] 를 기다린다(`waiting_for`). "건너뛰기"(`participant.next`)는 지금
  /// 차례를 `skipped{next}` 로 끝낸다.
  void _relayHold(_DevRelay r, {required int from, required String holder}) {
    for (final t in r.targets.skip(from)) {
      final a = _g.agents[t]!;
      a
        ..waitingFor = holder
        ..release = () => _relaySkipCurrent('next');
      _live('participant.state', _participant(a));
    }
  }

  /// 지금 차례를 끝내고 넘긴다(`participant.next` → `next`, 멈춤 → `ended`).
  void _relaySkipCurrent(String reason) {
    final r = _active;
    if (r == null || r.over) return;
    final a = _g.agents[r.targets[r.cur]]!;
    if (a.state == 'running') {
      a.state = 'idle';
      _live('participant.state', _participant(a));
    }
    _relayEnd(r, a, 'skipped', reason: reason);
  }

  void _relayTurn(_DevRelay r) {
    if (r.over) return;
    if (r.cur >= r.targets.length) {
      r.over = true;
      return;
    }
    r.started = true;
    _active = r;
    final a = _g.agents[r.targets[r.cur]]!;
    a
      ..waitingFor = null
      ..release = null;
    _relayHold(r, from: r.cur + 1, holder: a.id);
    _relayDelivery(r, a, 'sent');
    _relayStep(r, a, 'turn');
    final token = ++r.token;
    if (a.state == 'limited?') {
      // 출력 없이 120초(가짜에서는 잠시 뒤) → 응답 없음으로 넘긴다.
      _live('participant.state', _participant(a));
      _later(2, () {
        if (token == r.token) _relayEnd(r, a, 'skipped', reason: 'no_reply');
      });
      return;
    }
    a.state = 'running';
    _live('participant.state', _participant(a));
    _later(1, () {
      if (token != r.token) return;
      _reply(a, r.id, r.body, screen: a.handle == 'codex', then: () {
        if (token == r.token) _relayEnd(r, a, 'done');
      });
    });
  }

  void _relayEnd(_DevRelay r, DevTalkAgent a, String state, {String? reason}) {
    if (r.over || r.targets[r.cur] != a.id) return;
    _relayStep(r, a, state, reason: reason);
    if (state == 'done') r.replied.add(a.id);
    // "물어": 첫 답이 끝난 에이전트가 다음(없으면 다른) 에이전트에게 묻는다(설계 §6.2).
    if (state == 'done' && !r.asked && !r.cancelled && r.body.contains('물어')) {
      final others = [
        ...r.targets.skip(r.cur + 1),
        ..._g.agents.keys.where((k) => k != a.id && !r.targets.contains(k)),
      ].map((k) => _g.agents[k]!).where((b) => b.id != a.id && b.state != 'limited?');
      if (others.isNotEmpty) {
        r
          ..asked = true
          ..token += 1;
        final token = r.token;
        _devAsk(r, a, others.first, () {
          if (token == r.token) _relayAdvance(r);
        });
        return;
      }
    }
    _relayAdvance(r);
  }

  void _relayAdvance(_DevRelay r) {
    r
      ..token += 1
      ..cur += 1;
    if (r.cancelled) {
      r.over = true;
      final go = r.then;
      r.then = null;
      go?.call();
      return;
    }
    _relayTurn(r);
  }


  // ---- 이미지 결과(설계 §6.3): 작은 PNG 한 장. 바이트는 `image.get` 으로만 준다.

  final Set<String> _devImages = {};

  void _devImage(DevTalkAgent a, String gmid) {
    final imageId = 'img-dev-${_s.seq + 1}';
    _devImages.add(imageId);
    _persist('message.image', {
      'v': 1,
      'roomId': devTalkGroupId,
      'agentId': a.id,
      'laneId': a.laneId,
      'imageId': imageId,
      'mime': 'image/png',
      'width': 1,
      'height': 1,
      'bytes': devSamplePng.length,
      'caption': '샘플 차트',
      'groupMessageId': gmid,
    });
  }

  void _imageGet(Map<String, Object?> p, String? crid) {
    final id = p['imageId'];
    final part = p['part'] ?? 0;
    if (id is! String || !_devImages.contains(id) || part != 0) {
      _error('image.unknown', crid);
      return;
    }
    _live('image.get.result', {
      'v': 1,
      'roomId': devTalkGroupId,
      'imageId': id,
      'mime': 'image/png',
      'bytes': devSamplePng.length,
      'part': 0,
      'parts': 1,
      'data': base64.encode(devSamplePng),
    }, crid: crid);
  }

  // ---- 에이전트끼리 대화(설계 §6.2): 메시지에 "물어"가 있으면 첫 답이 끝난 에이전트가 다른 에이전트에게
  // `say_to` 로 묻고(물음 말풍선 `message.agent{to}`), 그 답이 되돌아온 뒤 사슬이 이어진다.

  void _exchange(_DevRelay r, String state) => _persist('talk.exchange', {
    'v': 1,
    'roomId': devTalkGroupId,
    'groupMessageId': r.id,
    'state': state,
    'used': r.asks,
    'max': 10,
  });

  void _agentStep(
    _DevRelay r,
    DevTalkAgent a,
    DevTalkAgent by,
    String state, {
    required int step,
    required int depth,
  }) => _persist('relay.step', {
    'v': 1,
    'roomId': devTalkGroupId,
    'groupMessageId': r.id,
    'agentId': a.id,
    'step': step,
    'of': r.targets.length + r.extra,
    'state': state,
    'by': by.id,
    'depth': depth,
  });

  /// [asker] 가 [target] 에게 묻고, 답이 [asker] 에게 되돌아간 뒤 [then].
  void _devAsk(_DevRelay r, DevTalkAgent asker, DevTalkAgent target, void Function() then) {
    final question = '${target.name}의 생각은 어떤가요?';
    r
      ..asks += 1
      ..exchanging = true;
    _persist('message.agent', {
      'v': 1,
      'roomId': devTalkGroupId,
      'messageId': 'amsg-${_s.seq + 1}',
      'agentId': asker.id,
      'laneId': asker.laneId,
      'text': question,
      'to': target.id,
      'groupMessageId': r.id,
    });
    _exchange(r, 'running');
    r.extra += 1;
    final ask = r.targets.length + r.extra;
    _agentStep(r, target, asker, 'turn', step: ask, depth: 1);
    _relayDelivery(r, target, 'sent', by: asker.id);
    target.state = 'running';
    _live('participant.state', _participant(target));
    _later(1, () {
      _reply(target, r.id, question, then: () {
        _agentStep(r, target, asker, 'done', step: ask, depth: 1);
        if (r.exchangeStopped) {
          r.exchanging = false;
          then();
          return;
        }
        r.extra += 1;
        final back = r.targets.length + r.extra;
        _agentStep(r, asker, target, 'turn', step: back, depth: 2);
        _relayDelivery(r, asker, 'sent', by: target.id);
        asker.state = 'running';
        _live('participant.state', _participant(asker));
        _later(1, () {
          _reply(asker, r.id, '${target.name}의 답', then: () {
            _agentStep(r, asker, target, 'done', step: back, depth: 2);
            if (r.exchanging) {
              r.exchanging = false;
              _exchange(r, 'ended');
            }
            then();
          });
        });
      });
    });
  }

  /// `talk.stop_exchange`: 진행 중이면 `talk.exchange{stopped}`, 되돌림은 하지 않는다.
  void _stopExchange() {
    final r = _active;
    if (r == null || !r.exchanging) return;
    r
      ..exchanging = false
      ..exchangeStopped = true;
    _exchange(r, 'stopped');
  }
  void _start(DevTalkAgent a, String turn, String body, int i) {
    a.state = 'running';
    _live('participant.state', _participant(a));
    _later(1 + i, () => _reply(a, turn, body, screen: a.handle == 'codex'));
  }

  /// 순서 대기를 푼다(`participant.next` 또는 앞 에이전트가 조용해짐).
  void _release(DevTalkAgent a) {
    final go = a.release;
    a
      ..waitingFor = null
      ..release = null;
    if (go != null) {
      go();
    } else {
      _live('participant.state', _participant(a));
    }
  }

  /// [then] 이 있으면(이어 답하기) 답이 끝난 뒤 기다리던 줄을 풀지 않고 그것을 부른다.
  void _reply(
    DevTalkAgent a,
    String turn,
    String body, {
    bool screen = false,
    String? project,
    void Function()? then,
  }) {
    final lane = project == null ? a.laneId : a.projectLaneId(project);
    final out = 'out-${a.id}-${_s.seq + 1}';
    final head = '(개발용 가짜 ${a.name}${project == null ? '' : ' #$project'}) ';
    _live(
      'message.delta',
      _wrap(a, {
        'v': 1,
        'roomId': lane,
        'generation': a.generation,
        'messageId': out,
        'text': head,
        'replaceFrom': 0,
      }, turn: turn, project: project),
    );
    _later(1, () {
      final text = '$head받았습니다: ${body.length > 40 ? '${body.substring(0, 40)}…' : body}';
      _persist(
        'message.output',
        _wrap(a, {
          'v': 1,
          'roomId': lane,
          'generation': a.generation,
          'messageId': out,
          'origin': 'cli',
          'format': 'plain',
          'text': text,
          'confidence': 'normal',
          'truncated': false,
          'masked': false,
          'screen': screen,
        }, turn: turn, project: project),
      );
      if (project != null) {
        a.projectLanes[project] = 'idle';
        _live('participant.state', _projectParticipant(a, project));
        return;
      }
      a.state = 'idle';
      _live('participant.state', _participant(a));
      if (then != null) {
        then();
        return;
      }
      for (final w in [..._g.agents.values.where((w) => w.waitingFor == a.id)]) {
        _release(w);
      }
    });
  }
}

/// 가짜 이어 답하기 한 메시지(설계 §6.1).
class _DevRelay {
  _DevRelay(this.id, this.body, this.targets);
  final String id;
  final String body;

  /// 전달 순서(agentId).
  final List<String> targets;

  /// 지금 차례의 위치(0부터).
  int cur = 0;

  /// 답을 마친 에이전트(다음 차례가 함께 받는 것).
  final List<String> replied = [];

  /// 지금 차례가 바뀌면 늘린다(넘겨진 차례의 늦은 답이 다시 넘기지 않게).
  int token = 0;
  bool started = false;
  bool over = false;

  /// 새 메시지가 남은 단계를 취소했다: 지금 차례가 끝나면 [then](새 메시지 시작).
  bool cancelled = false;
  void Function()? then;

  // 에이전트끼리 대화(설계 §6.2).
  bool asked = false;
  bool exchanging = false;
  bool exchangeStopped = false;
  int asks = 0;

  /// 끼워 넣은 단계 수(`relay.step.of` 가 그만큼 는다).
  int extra = 0;
}

/// 개발용 샘플 이미지: 1×1 PNG(유효한 덩어리·CRC).
final List<int> devSamplePng = base64.decode(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
);
