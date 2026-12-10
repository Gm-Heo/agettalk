// 개발용 가짜 Bridge 의 작업·위임·스케줄 시나리오 (PROTOCOL.md §13, `ai.orch.v1`·`ai.sched.v1`).
//
// - "매일 …" 을 보내면 첫 대상 에이전트의 스케줄 확인 카드(`schedule.card`, 30분 만료). 등록하면
//   `approval.challenge{schedule.approve}`(서명 문구는 [scheduleApproveText] 로 만든다) → 서명 →
//   `schedule.card.update{approved}` + `schedule.state{active}` → 잠시 뒤 스케줄 실행 한 번
//   (`schedule.occurrence{fired}` → `task.state{from:"schedule"}` → lane 출력(배지) → 완료).
// - "위임 …" 을 보내면 소유자 → 첫 대상 → 다른 에이전트의 위임 작업이 `pending_approval` 로 온다.
//   승인하면 `approval.challenge{delegation.approve}` → 서명 → `approval.resolved{consumed}` →
//   실행 → `message.agent`(MCP 보고) → 완료. 거부·취소도 된다.
// - "멈춤 …" 을 보내면 `held` 작업. 결정(`task.resume_held`) 중 위임된 작업의 다시 실행은
//   `delegation.denied`.
//
// daemon 처럼(PROTOCOL §13 "영속") 단체방의 `task.state`·`message.agent`·`schedule.*` 는 기록에 남긴다
// (seq, clientRequestId 없음). 요청한 기기의 답은 따로 간다: 작업 명령은 seq 없는 `task.state`,
// 스케줄 거부·일시정지·재개·삭제는 `schedule.list.result`, 서명은 `approval.resolved{consumed}`.
part of 'dev_fake_talk.dart';

class DevOrchTask {
  DevOrchTask({
    required this.id,
    required this.root,
    required this.from,
    required this.to,
    required this.project,
    required this.depth,
    this.parent,
    this.instruction = '',
  });
  final String id;
  final String root;
  final String? parent;
  final String from;
  final DevTalkAgent to;
  final String project;
  final int depth;
  final String instruction;
  String state = 'draft';
}

class DevOrchDraft {
  DevOrchDraft(this.id, this.agent, this.instruction, this.original, this.expiresAt);
  final String id;
  final DevTalkAgent agent;
  final String instruction;
  final String original;
  final DateTime expiresAt;

  /// 등록된 뒤의 상태(`active`·`paused`·`ended`). null 이면 아직 초안.
  String? state;
  int fired = 0;
}

class DevOrchState {
  final Map<String, DevOrchTask> tasks = {};
  final Map<String, DevOrchDraft> drafts = {};

  /// challengeId → (종류, requestId).
  final Map<String, (ChallengeKind, String)> challenges = {};
  int seq = 0;
}

const String _devProject = 'agettalk';
const String _devTz = 'Asia/Seoul';
/// daemon `ScheduleIntent::Daily` 모양(서명 `rule` 은 [scheduleIntentJson] 으로 같은 바이트를 쓴다).
const Map<String, Object?> _devIntent = {'kind': 'daily', 'localTime': '09:00'};
const String _devOnlyWhileOn = 'PC와 Bridge가 켜져 있을 때만 실행';

Map<String, Object?> _devPolicies() => {
  'overlap': 'skip',
  'missed': 'skip',
  'retry': {'max': 1, 'backoffSec': [60]},
  'maxRuntimeSec': 900,
  'end': {'until': null, 'count': null},
  'onPrompt': 'fail',
  'monitor': null,
};

String _hex64(String seed) => hexDigestOf(utf8.encode(seed)).substring('sha256:'.length);

extension DevFakeTalkOrch on DevFakeTalk {
  DevOrchState get _o => _g.orch;

  String _id(String prefix) => '$prefix-${++_o.seq}-${generateUuidV4().substring(0, 8)}';

  DevTalkAgent _other(DevTalkAgent a) =>
      _g.agents.values.firstWhere((x) => x.id != a.id, orElse: () => a);

  // ------------------------------------------------------------ tasks

  Map<String, Object?> _taskState(DevOrchTask t, {String? reason}) => {
    'v': 1,
    'roomId': devTalkGroupId,
    'taskId': t.id,
    'rootTaskId': t.root,
    'parentTaskId': ?t.parent,
    'from': t.from,
    'to': t.to.handle,
    'project': t.project,
    'mode': 'rw',
    'state': t.state,
    'reason': ?reason,
    'depth': t.depth,
    'since': formatRfc3339(DateTime.now().toUtc()),
  };

  /// 단체방 기록에 남기고(모두에게), 요청이 있었으면 그 기기에 seq 없는 답을 따로 보낸다.
  void _setTask(DevOrchTask t, String state, {String? reason, String? crid}) {
    t.state = state;
    final p = _taskState(t, reason: reason);
    _persist('task.state', p);
    if (crid != null) _live('task.state', p, crid: crid);
  }

  /// 소유자 → [a] 작업 하나와, 그 안에서 [a] → 다른 에이전트의 위임(승인 대기).
  void _delegation(DevTalkAgent a, String body) {
    final rootId = _id('task');
    final rootTask = DevOrchTask(
      id: rootId,
      root: rootId,
      from: 'owner',
      to: a,
      project: _devProject,
      depth: 0,
    );
    _o.tasks[rootTask.id] = rootTask;
    _setTask(rootTask, 'running');
    final child = DevOrchTask(
      id: _id('task'),
      root: rootTask.id,
      parent: rootTask.id,
      from: a.handle,
      to: _other(a),
      project: _devProject,
      depth: 1,
      instruction: '(개발용 가짜 위임) $body',
    );
    _o.tasks[child.id] = child;
    _setTask(rootTask, 'waiting_child');
    _setTask(child, 'pending_approval');
  }

  void _heldTask(DevTalkAgent a) {
    final id = _id('task');
    final task = DevOrchTask(
      id: id,
      root: id,
      from: 'owner',
      to: a,
      project: _devProject,
      depth: 0,
    );
    _o.tasks[task.id] = task;
    _setTask(task, 'running');
    _later(1, () => _setTask(task, 'held', reason: 'bridge_restart'));
  }

  void _taskCommand(String type, Map<String, Object?> p, String? crid) {
    final t = _o.tasks[p['taskId']];
    if (t == null) {
      _error('task.unknown', crid);
      return;
    }
    const terminal = {'succeeded', 'output_ready', 'failed', 'timed_out', 'cancelled', 'rejected'};
    switch (type) {
      case 'task.get':
        _live('task.state', _taskState(t), crid: crid);
      case 'task.cancel':
        if (terminal.contains(t.state)) {
          _error('task.already_terminal', crid);
          return;
        }
        _setTask(t, 'cancelled', reason: 'owner', crid: crid);
        _finishParent(t, 'failed');
      case 'task.reject':
        if (t.state != 'pending_approval') {
          _error('task.illegal_transition', crid);
          return;
        }
        _setTask(t, 'rejected', reason: 'owner', crid: crid);
        _finishParent(t, 'failed');
      case 'task.resume_held':
        if (t.state != 'held' && t.state != 'needs_confirmation') {
          _error('task.illegal_transition', crid);
          return;
        }
        switch (p['decision']) {
          case 'mark_succeeded':
            _setTask(t, 'succeeded', reason: 'owner', crid: crid);
          case 'mark_failed':
            _setTask(t, 'failed', reason: 'owner', crid: crid);
          case 'cancel':
            _setTask(t, 'cancelled', reason: 'owner', crid: crid);
          case 'rerun' when t.depth > 0:
            // 위임된 작업의 다시 실행은 아직 제공하지 않는다(daemon 과 같음).
            _error('delegation.denied', crid);
          default:
            _setTask(t, 'queued', crid: crid);
            _later(1, () => _run(t));
        }
      case 'task.approve':
        if (t.state != 'pending_approval') {
          _error('task.illegal_transition', crid);
          return;
        }
        final id = 'ch-${generateUuidV4()}';
        _o.challenges[id] = (ChallengeKind.delegationApprove, t.id);
        _live(
          'approval.challenge',
          challengePayload(
            challengeId: id,
            kind: ChallengeKind.delegationApprove,
            bridgeId: bridgeId,
            deviceId: deviceId,
            requestId: t.id,
            roomId: devTalkGroupId,
            // daemon 과 같다: 작업 트리의 root 가 세션, 세대 0, 프로필 ID = agentId.
            sessionId: t.root,
            generation: 0,
            target: t.to.name,
            profileId: t.to.id,
            profileDigest: hexDigestOf(utf8.encode('dev-ai-profile')),
            cwd: 'project:${t.project}',
            text: delegationApproveText(
              fromHandle: t.from,
              depth: t.depth,
              mode: 'rw',
              instruction: t.instruction,
              actionDigest: utf8.encode(_hex64(t.id)).sublist(0, 32),
            ),
            expiresAt: formatRfc3339(DateTime.now().add(const Duration(seconds: 30))),
          ),
          crid: crid,
        );
    }
  }

  void _finishParent(DevOrchTask t, String state) {
    final parent = t.parent == null ? null : _o.tasks[t.parent];
    if (parent != null && parent.state == 'waiting_child') _setTask(parent, state);
  }

  /// 작업 실행: running → (위임이면 MCP 보고) → 결과.
  void _run(DevOrchTask t, {bool scheduled = false, void Function()? done}) {
    _setTask(t, 'running');
    final a = t.to;
    a.projectLanes.putIfAbsent(t.project, () => 'idle');
    a.projectLanes[t.project] = 'running';
    _live('participant.state', _projectParticipant(a, t.project));
    _later(1, () {
      final lane = a.projectLaneId(t.project);
      if (scheduled) {
        _persist(
          'message.output',
          _wrap(a, {
            'v': 1,
            'roomId': lane,
            'generation': a.generation,
            'messageId': 'out-${a.id}-${_s.seq + 1}',
            'origin': 'cli',
            'format': 'plain',
            'text': '(개발용 가짜 ${a.name} #${t.project}) 오늘 아침 요약: 새 이슈 2건',
            'confidence': 'normal',
            'truncated': false,
            'masked': false,
            'screen': false,
          }, project: t.project),
        );
      } else {
        _persist('message.agent', {
          'v': 1,
          'roomId': devTalkGroupId,
          'messageId': 'amsg-${generateUuidV4().substring(0, 12)}',
          'agentId': a.id,
          'laneId': lane,
          'text': '(개발용 가짜 ${a.name}) 위임받은 일을 끝냈습니다.',
          'taskId': t.id,
          'final': true,
        });
      }
      a.projectLanes[t.project] = 'idle';
      _live('participant.state', _projectParticipant(a, t.project));
      _setTask(t, scheduled ? 'succeeded' : 'output_ready');
      _finishParent(t, 'succeeded');
      done?.call();
    });
  }

  // ------------------------------------------------------------ schedules

  String _rule() =>
      '${scheduleIntentJson(_devIntent)} tz=$_devTz def=${_hex64('dev-schedule-def')}';

  List<String> _nextRuns() {
    final now = DateTime.now();
    String two(int v) => v.toString().padLeft(2, '0');
    return [
      for (var i = 1; i <= 3; i++)
        if (DateTime(now.year, now.month, now.day + i) case final d)
          '${d.year}-${two(d.month)}-${two(d.day)} 09:00 ($_devTz)',
    ];
  }

  Map<String, Object?> _card(DevOrchDraft d, {String state = 'draft'}) => {
    'v': 1,
    'roomId': devTalkGroupId,
    'draftId': d.id,
    'agentId': d.agent.id,
    'handle': d.agent.handle,
    'project': _devProject,
    'mode': 'rw',
    'ruleText': '매일 오전 9시',
    'intent': _devIntent,
    'tz': _devTz,
    'nextRuns': _nextRuns(),
    'instruction': d.instruction,
    'originalText': d.original,
    'defaults': _devPolicies(),
    'expiresAt': formatRfc3339(d.expiresAt),
    'state': state,
    'digest': _hex64('dev-schedule-def'),
    'note': _devOnlyWhileOn,
  };

  Map<String, Object?> _schedState(DevOrchDraft d, {String? reason, String? by}) => {
    'v': 1,
    'roomId': devTalkGroupId,
    'scheduleId': d.id,
    'agentId': d.agent.id,
    'handle': d.agent.handle,
    'project': _devProject,
    'mode': 'rw',
    'state': d.state ?? 'draft',
    'ruleText': '매일 오전 9시',
    'tz': _devTz,
    'nextRuns': d.state == 'active' ? _nextRuns() : const <String>[],
    'nextDueAt': null,
    'firedCount': d.fired,
    'lastOccurrenceKey': null,
    'policies': _devPolicies(),
    'reason': reason,
    'note': _devOnlyWhileOn,
    'by': ?by,
  };

  void _scheduleDraft(DevTalkAgent a, String original, String body) {
    final d = DevOrchDraft(
      'sch-${_hex64(generateUuidV4()).substring(0, 32)}',
      a,
      '(개발용 가짜 스케줄) $body',
      original,
      DateTime.now().toUtc().add(const Duration(minutes: 30)),
    );
    _o.drafts[d.id] = d;
    _persist('schedule.card', _card(d));
  }

  /// `schedule.list.result` (요청한 기기에만, 영속 아님): 목록의 답이고 바꾸기 명령의 답이다.
  void _listResult(String? crid) {
    _live('schedule.list.result', {
      'v': 1,
      'roomId': devTalkGroupId,
      'schedules': [
        for (final d in _o.drafts.values)
          if (d.state != null) _schedState(d),
      ],
      'schedulerOn': true,
    }, crid: crid);
  }

  void _scheduleCommand(String type, Map<String, Object?> p, String? crid) {
    if (type == 'schedule.list') {
      _listResult(crid);
      return;
    }
    final id = (p['draftId'] ?? p['scheduleId']) as String?;
    final d = id == null ? null : _o.drafts[id];
    if (d == null) {
      _error('schedule.unknown', crid);
      return;
    }
    switch (type) {
      case 'schedule.approve':
        if (d.state != null) {
          _error('schedule.conflict', crid);
          return;
        }
        if (DateTime.now().toUtc().isAfter(d.expiresAt)) {
          _error('schedule.draft_expired', crid);
          return;
        }
        final cid = 'ch-${generateUuidV4()}';
        _o.challenges[cid] = (ChallengeKind.scheduleApprove, d.id);
        _live(
          'approval.challenge',
          challengePayload(
            challengeId: cid,
            kind: ChallengeKind.scheduleApprove,
            bridgeId: bridgeId,
            deviceId: deviceId,
            requestId: d.id,
            roomId: devTalkGroupId,
            sessionId: d.id,
            generation: 0,
            target: d.agent.name,
            profileId: d.agent.id,
            profileDigest: hexDigestOf(utf8.encode('dev-ai-profile')),
            cwd: 'project:$_devProject',
            text: scheduleApproveText(
              ScheduleSigningSpec(
                scheduleId: d.id,
                agent: d.agent.handle,
                project: _devProject,
                mode: 'rw',
                rule: _rule(),
                maxRuntimeMs: 900 * 1000,
                instruction: d.instruction,
              ),
            )!,
            expiresAt: formatRfc3339(DateTime.now().add(const Duration(seconds: 30))),
          ),
          crid: crid,
        );
      case 'schedule.reject':
        if (d.state != null) {
          _error('schedule.conflict', crid);
          return;
        }
        _o.drafts.remove(d.id);
        _persist('schedule.card.update', {
          'v': 1,
          'roomId': devTalkGroupId,
          'draftId': d.id,
          'state': 'rejected',
          'scheduleId': null,
          'by': deviceId,
        });
        _listResult(crid);
      case 'schedule.pause' || 'schedule.resume' || 'schedule.delete':
        if (d.state == null || d.state == 'ended') {
          _error('schedule.conflict', crid);
          return;
        }
        final (next, reason) = switch (type) {
          'schedule.pause' => ('paused', 'paused'),
          'schedule.resume' => ('active', 'resumed'),
          _ => ('ended', 'deleted'),
        };
        d.state = next;
        _persist('schedule.state', _schedState(d, reason: reason, by: deviceId));
        if (next == 'ended') _o.drafts.remove(d.id);
        _listResult(crid);
    }
  }

  /// `approval.sign` 이 작업·스케줄 challenge 의 것이면 처리하고 true.
  bool signed(String challengeId, String? crid) {
    final c = _o.challenges.remove(challengeId);
    if (c == null) return false;
    final (kind, requestId) = c;
    if (kind == ChallengeKind.delegationApprove) {
      final t = _o.tasks[requestId];
      if (t == null || t.state != 'pending_approval') {
        _error('approval.stale', crid);
        return true;
      }
      _live('approval.resolved', {
        'v': 1,
        'roomId': devTalkGroupId,
        'requestId': t.id,
        'state': 'consumed',
      }, crid: crid);
      _setTask(t, 'queued');
      _later(1, () => _run(t));
      return true;
    }
    final d = _o.drafts[requestId];
    if (d == null || d.state != null) {
      _error('approval.stale', crid);
      return true;
    }
    d.state = 'active';
    // daemon 과 같은 순서: 서명한 기기에 `approval.resolved{requestId=draftId, consumed}`, 그다음
    // 단체방에 기록된 결정과 상태.
    _live('approval.resolved', {
      'v': 1,
      'roomId': devTalkGroupId,
      'requestId': d.id,
      'state': 'consumed',
    }, crid: crid);
    _persist('schedule.card.update', {
      'v': 1,
      'roomId': devTalkGroupId,
      'draftId': d.id,
      'state': 'approved',
      'scheduleId': d.id,
      'by': deviceId,
    });
    _persist('schedule.state', _schedState(d, reason: 'approved', by: deviceId));
    // 데모: 곧 한 번 실행한다(실제로는 규칙의 다음 시각).
    _later(3, () => _fire(d));
    return true;
  }

  void _fire(DevOrchDraft d) {
    if (d.state != 'active') return;
    d.fired++;
    final key = '${formatRfc3339(DateTime.now()).substring(0, 16)}@$_devTz';
    final id = _id('task');
    final task = DevOrchTask(
      id: id,
      root: id,
      from: 'schedule',
      to: d.agent,
      project: _devProject,
      depth: 0,
    );
    _o.tasks[task.id] = task;
    Map<String, Object?> occ(String state) => {
      'v': 1,
      'roomId': devTalkGroupId,
      'scheduleId': d.id,
      'occurrenceKey': key,
      'nominalLocal': '오늘 09:00',
      'dueAt': formatRfc3339(DateTime.now()),
      'state': state,
      'taskId': task.id,
      'reason': null,
      'attempt': 1,
      'count': d.fired,
    };
    _persist('schedule.occurrence', occ('fired'));
    _setTask(task, 'queued');
    _run(
      task,
      scheduled: true,
      done: () {
        _persist('schedule.occurrence', occ('done'));
        _persist('schedule.state', _schedState(d));
      },
    );
  }
}
