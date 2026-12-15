// AI Talk 작업·위임·스케줄 (PROTOCOL.md §13.1·§13.6, `ai.orch.v1`·`ai.sched.v1`).
//
// 규칙:
// - 작업(`task.state`)은 타임라인에 작업마다 카드 하나로 보이고 상태가 바뀌면 그 자리에서 바뀐다.
//   지시문은 이벤트가 싣지 않으므로 보이지 않는다.
// - 스케줄 확인 카드(`schedule.card`)는 초안마다 하나. `schedule.card.update`·`schedule.state` 가
//   그 카드를 바꾼다. 기록 페이지는 새것부터 오므로 결정·상태를 [_cardOutcomes] 에 기억해 두었다가
//   더 오래된 카드가 나중에 오면 붙인다(가장 새 결정만 기억한다).
// - 영속: `task.state`·`message.agent`·`schedule.card`·`.card.update`·`.state`·`.occurrence`·`.clock`
//   은 단체방 기록에 seq 와 함께 저장된다(PROTOCOL §13 "영속"). replay 는 live 처럼, snapshot·
//   페이지는 `historical` 로 적용한다. 이미 더 새 상태를 알면 지난 기록은 상태를 바꾸지 않는다
//   (작업 카드는 처음 보인 자리로만 옮기고, 지난 `running` 은 실행 중 배지를 켜지 않는다).
// - 바꾸기 명령(거부·일시정지·재개·삭제)의 답은 `schedule.list.result`(같은 clientRequestId)다.
// - 서명(`delegation.approve`·`schedule.approve`)은 이 기기가 보낸 `task.approve`·`schedule.approve`
//   의 답(같은 clientRequestId)인 challenge 만 받는다. challenge 는 카드와 대조한다(SEC-SCHED-14:
//   서명 문구를 카드 값으로 다시 만들어 바이트가 같아야 한다). 이 종류들은 **게이트**
//   ([ApproveV1Gates], 2026-12-10부터 켬): 게이트가 꺼진 종류는 개발용 가짜 Bridge 가 아니면 대조까지만
//   하고 서명하지 않는다.
// - 기능이 없거나(hello) `feature.disabled` 를 받으면 그 부분을 숨긴다. 이벤트의 seq 는 소비한다.
// - 스케줄 실행의 출력에는 작은 배지를 붙인다(실행 중인 스케줄 작업의 lane 출력, 그 작업의
//   `message.agent`). 휴대폰이 붙인 표시다.
// - 에이전트 확인 카드(`confirm.card`·`.update`, §13.7, 영속): 카드마다 하나. 답을 고르면
//   `confirm.answer` → 그 답의 `agent.confirm` challenge(문구 전체를 카드 값과 고른 답으로 다시 만들어
//   대조) → 서명. 답은 아무 권한도 주지 않는다. 작업·스케줄 capability 와 따로 보인다(카드가 오면).
part of 'ai_talk_controller.dart';

/// 작업·스케줄 오류 중 서명 흐름에 쓰는 고정 코드(서버 코드가 아님).
abstract final class TalkOrchCodes {
  static const String kindGated = 'approval.kind_gated';
  static const String mismatch = 'approval.mismatch';
  static const String unsolicited = 'approval.unsolicited';
  static const String noKey = 'approval.no_key';
  static const String linkLost = 'link.lost';
  static const String locked = 'app.locked';
  static const String featureDisabled = 'feature.disabled';
}

const Set<String> _taskCommandTypes = {
  MessageTypes.taskGet,
  MessageTypes.taskCancel,
  MessageTypes.taskResumeHeld,
  MessageTypes.taskReject,
};

const Set<String> _scheduleCommandTypes = {
  MessageTypes.scheduleReject,
  MessageTypes.schedulePause,
  MessageTypes.scheduleResume,
  MessageTypes.scheduleDelete,
};

/// `schedule.list.result` 가 답하는 요청: 목록, 그리고 바꾸기 명령(PROTOCOL §13.6).
const Set<String> _scheduleListAnswers = {
  MessageTypes.scheduleList,
  MessageTypes.scheduleReject,
  MessageTypes.schedulePause,
  MessageTypes.scheduleResume,
  MessageTypes.scheduleDelete,
};

/// 타임라인에 한 줄을 남길 스케줄 상태 이유(카드에 보이는 approved·paused·resumed 는 빼고).
const Set<String> _noteworthyScheduleReasons = {
  'deleted',
  'needs_reapproval',
  'profile_changed',
  'project_changed',
  'tzdb_changed',
  'schedule_invalid',
  'monitor_limits',
  'monitor_limit',
  'condition_met',
  'no_more_runs',
  'ended',
  'clock_jump',
};

/// 타임라인에 한 줄을 남길 발생 결과.
const Set<TalkOccurrenceKind> _noteworthyOccurrences = {
  TalkOccurrenceKind.skipped,
  TalkOccurrenceKind.missed,
  TalkOccurrenceKind.failed,
  TalkOccurrenceKind.needsConfirmation,
};

/// 작은 기억 맵(lane → 에이전트, 실행 중 스케줄 작업 등)의 상한. 넘으면 오래된 것부터 버린다.
const int _maxRemembered = 256;

extension AiTalkOrch on AiTalkController {
  // ------------------------------------------------------------ 보이기

  /// 작업 카드·버튼을 보인다(`ai.orch.v1`, `feature.disabled` 를 받지 않음).
  bool get orchVisible => supported && supportsOrch && !orchDisabled;

  /// 스케줄 카드·목록을 보인다(`ai.sched.v1`, `feature.disabled` 를 받지 않음).
  bool get schedVisible => supported && supportsSched && !schedDisabled;

  /// 알게 된 스케줄 상태(목록을 받기 전에는 이벤트로 알게 된 것만).
  List<TalkScheduleState> get knownSchedules =>
      List.unmodifiable(scheduleList ?? _schedules.values.toList());

  TalkScheduleState? scheduleState(String scheduleId) => _schedules[scheduleId];

  /// handle 로 참가자(대표 줄)를 찾는다. 모르면 null.
  TalkParticipant? participantByHandle(String handle) {
    for (final a in _agentOrder) {
      final p = participant(a);
      if (p != null && p.hasHandle && p.handle == handle) return p;
    }
    return null;
  }

  // ------------------------------------------------------------ 받기

  /// `handle` 이 부른다(seq 는 이미 받아들였다).
  void _onOrch(TalkOrchPayload p, String? crid, int? seq, DateTime at) {
    switch (p) {
      case TalkScheduleList():
        _onScheduleList(p, crid);
        return;
      case TalkOrchApprovalConsumed():
        _onApprovalConsumed(p, crid);
        return;
      default:
        break;
    }
    if (!_ours(p.roomId)) return;
    _applyOrch(p, crid, seq, at, historical: false);
  }

  /// 기록(snapshot·페이지)의 작업·스케줄 이벤트. 요청의 답이 아니며 타임라인 앞쪽에 넣는다.
  void _applyOrchHistory(TalkOrchPayload p, int seq, DateTime at) {
    if (!_ours(p.roomId)) return;
    _applyOrch(p, null, seq, at, historical: true);
  }

  void _applyOrch(
    TalkOrchPayload p,
    String? crid,
    int? seq,
    DateTime at, {
    required bool historical,
  }) {
    switch (p) {
      case TalkTaskState():
        if (!supportsOrch) return;
        _onTaskState(p, crid, seq, at, historical);
      case TalkAgentMessage():
        if (!supportsOrch) return;
        _onAgentMessage(p, seq, at, historical);
      // 이미지 결과(설계 §6.3): MCP 스위치로 켜지며 작업 capability 와 따로다.
      case TalkAgentImage():
        _onAgentImage(p, seq, at, historical);
      case TalkScheduleCard():
        if (!supportsSched) return;
        _onScheduleCard(p, crid, seq, at, historical);
      case TalkScheduleCardUpdate():
        if (!supportsSched) return;
        _onCardUpdate(p, crid, seq, historical);
      case TalkScheduleState():
        if (!supportsSched) return;
        _onScheduleState(p, crid, seq, at, historical);
      case TalkScheduleOccurrence():
        if (!supportsSched) return;
        _onOccurrence(p, seq, at, historical);
      case TalkScheduleClock():
        if (!supportsSched) return;
        // daemon 은 needsCheck 가 바뀔 때만 저장한다. 기록(새것부터 올 수 있음)은 아는 것보다 새로운
        // 것만 표시를 바꾼다. live 는 언제나 바꾼다.
        final lastClock = _clockSeq;
        if (!historical || (seq != null && (lastClock == null || seq > lastClock))) {
          clockNeedsCheck = p.needsCheck;
          if (seq != null && (lastClock == null || seq > lastClock)) _clockSeq = seq;
        }
        if (_locked) return;
        _insert(
          TalkMessage.system('schedule.clock')
            ..seq = seq
            ..at = at,
          older: historical,
        );
      case TalkConfirmCard():
        _onConfirmCard(p, seq, at, historical);
      case TalkConfirmCardUpdate():
        _onConfirmUpdate(p, crid, seq, historical);
      case TalkScheduleList() || TalkOrchApprovalConsumed():
        break;
    }
  }

  /// 순번 없이 받아 둔 [item] 을 기록이 알려 준 자리([seq])로 옮긴다.
  void _placeByHistory(TalkItem item, int seq, DateTime at) {
    _items.remove(item);
    _insert(
      item
        ..seq = seq
        ..at = at,
      older: true,
    );
  }

  // ---- confirm cards (§13.7)

  TalkConfirmCardItem? confirmCardItem(String cardId) {
    for (final i in _items) {
      if (i is TalkConfirmCardItem && i.cardId == cardId) return i;
    }
    return null;
  }

  void _onConfirmCard(TalkConfirmCard c, int? seq, DateTime at, bool historical) {
    if (_locked) {
      // 잠긴 동안 온 카드(답 전): 잠금 해제 뒤 이 seq 까지 기록을 받아 되살린다.
      if (seq != null) _noteRestore(seq);
      return;
    }
    final shown = confirmCardItem(c.cardId);
    if (shown != null) {
      // 순서 번호 없이 다시 온 카드를 기록이 따라잡았다: 기록의 자리로 옮긴다.
      if (historical && shown.seq == null && seq != null) {
        shown.lastSeq ??= seq;
        _placeByHistory(shown, seq, at);
      }
      return;
    }
    final item = TalkConfirmCardItem(c)
      ..lastSeq = seq
      ..seq = seq
      ..at = at;
    // 기록 페이지는 새것부터 온다: 이 카드의 끝이 먼저 와 있을 수 있다.
    final known = _confirmOutcomes[c.cardId];
    if (known != null && (seq == null || known.$2 == null || known.$2! > seq)) {
      item
        ..state = known.$1.state
        ..answer = known.$1.answer
        ..lastSeq = known.$2 ?? seq;
    }
    _insert(item, older: historical);
  }

  void _onConfirmUpdate(TalkConfirmCardUpdate u, String? crid, int? seq, bool historical) {
    _confirmOutcomes
      ..remove(u.cardId)
      ..[u.cardId] = (u, seq);
    while (_confirmOutcomes.length > _maxRemembered) {
      _confirmOutcomes.remove(_confirmOutcomes.keys.first);
    }
    final item = _locked ? null : confirmCardItem(u.cardId);
    if (item == null) return;
    final last = item.lastSeq;
    if (seq != null && last != null && seq < last) return;
    item
      ..state = u.state
      ..answer = u.answer
      ..lastSeq = seq ?? item.lastSeq;
    if (!historical) {
      item
        ..pendingAction = null
        ..actionError = null;
    }
    final f = item.flow;
    if (f != null && f.stage.inProgress) {
      if (u.state == TalkConfirmState.answered && f.stage == TalkSignStage.signSent) {
        f.stage = TalkSignStage.done;
      } else {
        f
          ..stage = TalkSignStage.voided
          ..error = 'confirm.${u.state.wire}';
      }
      _dropFlowPending(item);
    }
  }

  // ---- tasks

  TalkTaskItem? taskItem(String taskId) {
    for (final i in _items) {
      if (i is TalkTaskItem && i.taskId == taskId) return i;
    }
    return null;
  }

  void _onTaskState(TalkTaskState s, String? crid, int? seq, DateTime at, bool historical) {
    if (!historical) _take(crid, _taskCommandTypes);
    final item = _locked ? null : taskItem(s.taskId);
    final last = item?.lastSeq;
    // 기록 페이지는 새것부터 온다: 이미 더 새 상태를 알면 이것은 지난 상태다.
    final stale = seq != null && last != null && seq <= last;
    // `sync.complete` 뒤 순번 없이 다시 보낸 상태(요청의 답이 아님): 기록·live 로 순번 있는 상태를
    // 이미 받았다면 그것이 이것보다 새것이거나 같다(다시 보냄은 live 와 다른 길로 온다).
    final resendBehind = !historical && crid == null && seq == null && last != null;
    // 순번 없이 받은 지금 상태 뒤에 온 기록은 지난 상태다.
    final behindResend = historical && item != null && last == null && seq != null;
    // 지난 `running` 이 실행 중 표시(배지)를 되살리지 않게, 지난 상태는 기억만 한다.
    _trackScheduled(s, current: !stale && !resendBehind && !behindResend);
    if (_locked) {
      // 잠긴 동안 온 결정 대기 작업: 잠금 해제 뒤 이 seq 까지 기록을 받아 되살린다(내용은 두지 않는다).
      if (seq != null &&
          (s.state == TalkTaskStateKind.pendingApproval || s.state.needsOwnerDecision)) {
        _noteRestore(seq);
      }
      return;
    }
    if (item != null) {
      if (resendBehind) return;
      // 순번 없이 받은 상태(`sync.complete` 뒤 다시 보냄·요청의 답)가 지금 상태다: 뒤늦게 받는
      // 기록은 상태를 되돌리지 않고 자리만 정한다.
      if (behindResend) {
        if (s.rawState == item.last.rawState) item.lastSeq = seq;
        final shown = item.seq;
        if (shown == null || seq < shown) _placeByHistory(item, seq, at);
        return;
      }
      if (stale) {
        // 상태는 그대로 두고, 카드는 그 작업이 처음 보인 자리(live 와 같은 자리)로 옮긴다.
        final first = item.seq;
        if (historical && first != null && seq < first) {
          _items.remove(item);
          _insert(item..seq = seq, older: true);
        }
        return;
      }
      item
        ..apply(s)
        ..lastSeq = seq ?? item.lastSeq
        ..scheduled ??= _scheduledTasks[s.taskId];
      if (!historical) {
        item
          ..pendingAction = null
          ..actionError = null;
        final f = item.flow;
        // 승인 대기가 끝났다(다른 기기가 승인·거부, 시간 초과 등): 남은 서명 흐름을 끝낸다.
        if (f != null && f.stage.inProgress && s.state != TalkTaskStateKind.pendingApproval) {
          if (f.stage == TalkSignStage.signSent && s.state != TalkTaskStateKind.rejected) {
            f.stage = TalkSignStage.done;
          } else {
            f
              ..stage = TalkSignStage.voided
              ..error = 'task.${s.rawState}';
          }
          _dropFlowPending(item);
        }
      }
      return;
    }
    _insert(
      TalkTaskItem(s)
        ..scheduled = _scheduledTasks[s.taskId]
        ..lastSeq = seq
        ..seq = seq
        ..at = at,
      older: historical,
    );
  }

  /// 스케줄 실행 작업을 기억하고, 실행 중이면 그 lane 의 출력에 배지를 붙일 수 있게 한다.
  /// [current] 가 false 면(이미 더 새 상태를 아는 지난 기록) 기억만 하고 실행 중 표시는 바꾸지 않는다.
  void _trackScheduled(TalkTaskState s, {bool current = true}) {
    if (s.fromSchedule) {
      _scheduledTasks.putIfAbsent(s.taskId, () => const TalkScheduleTag());
      while (_scheduledTasks.length > 256) {
        _scheduledTasks.remove(_scheduledTasks.keys.first);
      }
    }
    if (!current || !_scheduledTasks.containsKey(s.taskId)) return;
    final key = (s.to, s.project);
    if (s.state == TalkTaskStateKind.running || s.state == TalkTaskStateKind.dispatching) {
      _runningScheduled
        ..remove(key)
        ..[key] = s.taskId;
      while (_runningScheduled.length > _maxRemembered) {
        _runningScheduled.remove(_runningScheduled.keys.first);
      }
    } else if (s.state.isTerminal || s.state.needsOwnerDecision) {
      if (_runningScheduled[key] == s.taskId) _runningScheduled.remove(key);
    }
  }

  /// lane 출력(delta·최종본)에 배지를 붙인다. `_onDelta`·`_onOutput` 가 부른다.
  void _tagScheduledOutput(TalkMessage m, String agentId, String? project) {
    if (m.scheduled != null || _runningScheduled.isEmpty) return;
    final p = participant(agentId);
    if (p == null || !p.hasHandle) return;
    // 작업은 언제나 프로젝트 lane 에서 돈다(root lane 의 출력은 스케줄 실행이 아니다).
    final taskId = project == null ? null : _runningScheduled[(p.handle, project)];
    if (taskId == null) return;
    m
      ..scheduled = _scheduledTasks[taskId] ?? const TalkScheduleTag()
      ..taskId ??= taskId;
  }

  /// `message.image`: 에이전트 말풍선 하나(썸네일 + 캡션). 바이트는 화면이 볼 때 받는다.
  void _onAgentImage(TalkAgentImage m, int? seq, DateTime at, bool historical) {
    if (_locked) return;
    for (final i in _items) {
      if (i is TalkMessage && i.image?.imageId == m.imageId) return;
    }
    _noteLane(m.laneId, m.agentId);
    _insert(
      TalkMessage.agent(
          agentId: m.agentId,
          laneId: m.laneId,
          output: AiOutputItem(
            messageId: m.imageId,
            generation: 0,
            text: m.caption ?? '',
            isFinal: true,
          ),
        )
        ..viaMcp = true
        ..image = m
        ..seq = seq
        ..at = at,
      older: historical,
    );
  }

  void _onAgentMessage(TalkAgentMessage m, int? seq, DateTime at, bool historical) {
    if (_locked) return;
    for (final i in _items) {
      if (i is TalkMessage &&
          i.sender == TalkSender.agent &&
          i.viaMcp &&
          i.output!.messageId == m.messageId) {
        return;
      }
    }
    _noteLane(m.laneId, m.agentId);
    // `say_to` 의 물음(설계 §6.2): 그 메시지의 열린 물음으로 기억한다(되돌림 단계를 알아보게).
    final to = m.to;
    final gmid = m.groupMessageId;
    if (to != null && gmid != null && !historical) {
      final u = _userByMessage(gmid);
      if (u != null && u.openAsks.length < TalkLimits.maxKnownAgents) u.openAsks[m.agentId] = to;
    }
    final tid = m.taskId;
    _insert(
      TalkMessage.agent(
          agentId: m.agentId,
          laneId: m.laneId,
          output: AiOutputItem(
            messageId: m.messageId,
            generation: 0,
            text: m.text,
            isFinal: true,
          ),
          project: tid == null ? null : taskItem(tid)?.last.project,
        )
        ..viaMcp = true
        ..askTo = to
        ..taskId = tid
        ..scheduled = tid == null ? null : _scheduledTasks[tid]
        ..seq = seq
        ..at = at,
      older: historical,
    );
  }

  // ---- schedules

  TalkScheduleCardItem? scheduleCardItem(String draftId) {
    for (final i in _items) {
      if (i is TalkScheduleCardItem && i.draftId == draftId) return i;
    }
    return null;
  }

  TalkScheduleCardItem? _cardOfSchedule(String scheduleId) {
    TalkScheduleCardItem? hit;
    for (final i in _items) {
      if (i is TalkScheduleCardItem && i.effectiveScheduleId == scheduleId) hit = i;
    }
    return hit;
  }

  void _onScheduleCard(TalkScheduleCard c, String? crid, int? seq, DateTime at, bool historical) {
    if (_locked) {
      // 잠긴 동안 온 확인 카드(결정 전): 잠금 해제 뒤 이 seq 까지 기록을 받아 되살린다.
      if (seq != null) _noteRestore(seq);
      return;
    }
    final existing = scheduleCardItem(c.draftId);
    if (existing != null) {
      final last = existing.lastSeq;
      if (seq != null && last != null && seq <= last) return;
      final old = existing.card;
      final sameDefinition = old.digest == c.digest;
      // 순번 없이 다시 온 카드(`sync.complete` 뒤, 원문 null), 또는 그 카드를 뒤따라 온 기록: 같은
      // 초안이면 새 카드로 바꾸지 않는다(서명 흐름·결정 상태·아는 원문을 둔다).
      final behindResend = historical && last == null && seq != null;
      final sameDraft =
          sameDefinition && old.state == c.state && existing.awaitingDecision;
      if (behindResend || (seq == null && sameDraft)) {
        if (sameDefinition) {
          final text = old.originalText ?? c.originalText;
          // 다시 보낸 카드의 다음 실행 시각이 더 새것이다.
          final newer = seq == null && c.nextRuns.join('\n') != old.nextRuns.join('\n');
          if (newer || text != old.originalText) {
            existing.card = (newer ? c : old).withOriginalText(text);
          }
        }
        if (behindResend) {
          if (sameDraft) existing.lastSeq = seq;
          if (existing.seq == null) _placeByHistory(existing, seq, at);
        }
        return;
      }
      // 다시 승인 카드(같은 scheduleId)가 새로 왔다: 결정 전 상태로 돌린다.
      existing
        ..card = c.originalText == null && sameDefinition
            ? c.withOriginalText(old.originalText)
            : c
        ..outcome = null
        ..decidedBy = null
        ..lastSeq = seq ?? existing.lastSeq
        ..pendingAction = null
        ..actionError = null;
      final f = existing.flow;
      if (f != null && f.stage.inProgress) {
        f
          ..stage = TalkSignStage.voided
          ..error = 'card.replaced';
        _dropFlowPending(existing);
      }
      existing.flow = null;
      // 기록 페이지가 새것부터 왔다면 이 카드 뒤의 결정이 먼저 와 있다(다시 승인 카드가 앞 카드를
      // 바꾼 경우에도 그 결정을 잃지 않는다).
      final known = _cardOutcomes[c.draftId];
      final useq = known?.$2;
      if (known != null && seq != null && useq != null && useq > seq) {
        existing
          ..outcome = known.$1.state
          ..scheduleId = known.$1.scheduleId ?? existing.scheduleId
          ..decidedBy = known.$1.by
          ..lastSeq = useq;
      }
      return;
    }
    final item = TalkScheduleCardItem(c)
      ..lastSeq = seq
      ..seq = seq
      ..at = at;
    // 기록 페이지가 새것부터 왔다면 결정·상태가 먼저 와 있다.
    final known = _cardOutcomes[c.draftId];
    if (known != null && (seq == null || known.$2 == null || known.$2! > seq)) {
      item
        ..outcome = known.$1.state
        ..scheduleId = known.$1.scheduleId
        ..decidedBy = known.$1.by;
    }
    final sid = item.effectiveScheduleId;
    if (sid != null) item.schedule = _schedules[sid];
    _insert(item, older: historical);
  }

  void _onCardUpdate(TalkScheduleCardUpdate u, String? crid, int? seq, bool historical) {
    // 가장 새 결정만 기억한다: 기록 페이지는 새것부터 오므로 나중에 온 더 오래된 결정(같은 draftId 의
    // 다시 승인 이전 결정)이 덮지 않게 한다. seq 없는 live 는 기록보다 새것으로 본다.
    final known = _cardOutcomes[u.draftId];
    final knownSeq = known?.$2;
    final older =
        known != null && (knownSeq == null ? historical : (seq != null && seq < knownSeq));
    if (!older) {
      _cardOutcomes
        ..remove(u.draftId)
        ..[u.draftId] = (u, seq);
      while (_cardOutcomes.length > 256) {
        _cardOutcomes.remove(_cardOutcomes.keys.first);
      }
    }
    final item = _locked ? null : scheduleCardItem(u.draftId);
    if (!historical && crid != null) {
      final pend = _pending[crid];
      if (pend != null &&
          (pend.type == MessageTypes.approvalSign || pend.type == MessageTypes.scheduleReject) &&
          identical(pend.ref, item)) {
        _pending.remove(crid);
      }
    }
    if (item == null) return;
    final last = item.lastSeq;
    if (seq != null && last != null && seq < last) return;
    item
      ..outcome = u.state
      ..scheduleId = u.scheduleId ?? item.scheduleId
      ..decidedBy = u.by
      ..lastSeq = seq ?? item.lastSeq;
    if (!historical) {
      item
        ..pendingAction = null
        ..actionError = null;
    }
    final f = item.flow;
    if (f != null && f.stage.inProgress) {
      if (u.state == 'approved' && f.stage == TalkSignStage.signSent) {
        f.stage = TalkSignStage.done;
      } else {
        f
          ..stage = TalkSignStage.voided
          ..error = 'schedule.${u.state}';
      }
      _dropFlowPending(item);
    }
    final sid = item.effectiveScheduleId;
    if (sid != null) item.schedule ??= _schedules[sid];
  }

  void _onScheduleState(
    TalkScheduleState s,
    String? crid,
    int? seq,
    DateTime at,
    bool historical,
  ) {
    final prev = _schedules[s.scheduleId];
    // 기록은 새것부터 온다: 이미 더 새 상태가 있으면 덮지 않는다(seq 를 모르면 live 가 이긴다).
    final prevSeq = _scheduleSeq[s.scheduleId];
    final newer = !historical || prevSeq == null || (seq != null && seq > prevSeq);
    // 잠긴 동안에는 규칙 문구가 든 상태를 기억하지 않는다(잠금 해제 뒤 기록·목록으로 다시 받는다).
    if (newer && !_locked) {
      _schedules.remove(s.scheduleId);
      _schedules[s.scheduleId] = s;
      if (seq != null) _scheduleSeq[s.scheduleId] = seq;
      while (_schedules.length > OrchLimits.maxSchedules) {
        final k = _schedules.keys.first;
        _schedules.remove(k);
        _scheduleSeq.remove(k);
      }
      final list = scheduleList;
      if (list != null) {
        final i = list.indexWhere((x) => x.scheduleId == s.scheduleId);
        scheduleList = [
          for (final x in list) x.scheduleId == s.scheduleId ? s : x,
          if (i < 0) s,
        ];
      }
    }
    if (!historical) {
      final pend = crid == null ? null : _pending[crid];
      if (pend != null &&
          (_scheduleCommandTypes.contains(pend.type) ||
              pend.type == MessageTypes.approvalSign)) {
        // approval.sign 의 답은 card.update 가 맡는다(여기서는 schedule.* 명령만 끝낸다).
        if (pend.type != MessageTypes.approvalSign) _pending.remove(crid);
      }
    }
    if (_locked) return;
    final card = _cardOfSchedule(s.scheduleId);
    if (card != null && newer) {
      card.schedule = s;
      if (!historical) {
        card
          ..pendingAction = null
          ..actionError = null;
      }
    }
    final reason = s.reason;
    if (reason != null &&
        _noteworthyScheduleReasons.contains(reason) &&
        (prev == null || prev.rawState != s.rawState || prev.reason != s.reason || historical)) {
      _insert(
        TalkMessage.system('schedule.reason.$reason', detail: s.ruleText)
          ..seq = seq
          ..at = at,
        older: historical,
      );
    }
  }

  void _onOccurrence(TalkScheduleOccurrence o, int? seq, DateTime at, bool historical) {
    final label = o.nominalLocal ?? o.occurrenceKey;
    final tid = o.taskId;
    if (tid != null) {
      final tag = TalkScheduleTag(scheduleId: o.scheduleId, occurrence: label);
      _scheduledTasks
        ..remove(tid)
        ..[tid] = tag;
      while (_scheduledTasks.length > 256) {
        _scheduledTasks.remove(_scheduledTasks.keys.first);
      }
      if (!_locked) {
        final t = taskItem(tid);
        if (t != null) t.scheduled = tag;
      }
    }
    if (_locked || !_noteworthyOccurrences.contains(o.state)) return;
    _insert(
      TalkMessage.system('schedule.occurrence.${o.state.wire}', detail: label)
        ..seq = seq
        ..at = at,
      older: historical,
    );
  }

  /// `schedule.list.result`: `schedule.list` 의 답이고, 이 기기가 보낸 `schedule.reject`·`pause`·
  /// `resume`·`delete` 의 답이기도 하다(같은 clientRequestId, PROTOCOL §13.6). 바꾸기 명령의 답이면
  /// 그 요청을 끝내고(카드의 진행 표시를 끈다) 목록도 새로 받은 것으로 바꾼다. 바뀐 내용 자체는
  /// 단체방의 영속 `schedule.card.update`·`schedule.state` 가 알린다(이 답보다 먼저 저장된다).
  void _onScheduleList(TalkScheduleList l, String? crid) {
    final pend = _take(crid, _scheduleListAnswers);
    if (pend == null) return;
    if (_locked) {
      // 잠긴 동안의 답: 요청만 끝내고 목록(규칙 문구)은 기억하지 않는다.
      scheduleListLoading = false;
      return;
    }
    if (pend.type == MessageTypes.scheduleList) {
      scheduleListLoading = false;
    } else {
      scheduleActionError = null;
      final ref = pend.ref;
      final card = ref is TalkScheduleCardItem
          ? ref
          : (ref is String ? _cardOfSchedule(ref) : null);
      if (card != null && card.pendingAction == pend.type) {
        card
          ..pendingAction = null
          ..actionError = null;
      }
    }
    if (!_ours(l.roomId)) return;
    scheduleListError = null;
    scheduleList = l.schedules;
    schedulerOn = l.schedulerOn;
    for (final s in l.schedules) {
      _schedules
        ..remove(s.scheduleId)
        ..[s.scheduleId] = s;
    }
    while (_schedules.length > OrchLimits.maxSchedules) {
      final k = _schedules.keys.first;
      _schedules.remove(k);
      _scheduleSeq.remove(k);
    }
  }

  /// `approval.resolved{consumed}`: 이 단체방의 것이고 그 작업(requestId)에 이 기기가 보낸 서명이
  /// 기다릴 때만 흐름을 끝낸다. 방·요청이 맞지 않으면 아무 흐름도 건드리지 않는다.
  void _onApprovalConsumed(TalkOrchApprovalConsumed r, String? crid) {
    final g = group?.roomId;
    if (g == null || r.roomId != g || _locked) return;
    final pend = crid == null ? null : _pending[crid];
    final ref = pend?.ref;
    // 저장된 로그인 승인(`browser.credential`, requestId = 요청 ID). 끝은 `browser.credential.update`.
    if (pend?.type == MessageTypes.approvalSign && ref is TalkBrowserCredItem) {
      if (ref.requestId != r.requestId) return;
      _pending.remove(crid);
      final f = ref.flow;
      if (f != null && f.stage == TalkSignStage.signSent && f.challenge?.requestId == r.requestId) {
        f.stage = TalkSignStage.done;
      }
      return;
    }
    // 확인 카드의 답(`agent.confirm`, requestId = cardId). 카드의 끝은 `confirm.card.update` 가 알린다.
    if (pend?.type == MessageTypes.approvalSign && ref is TalkConfirmCardItem) {
      if (ref.cardId != r.requestId) return;
      _pending.remove(crid);
      final f = ref.flow;
      if (f != null && f.stage == TalkSignStage.signSent && f.challenge?.requestId == r.requestId) {
        f.stage = TalkSignStage.done;
      }
      return;
    }
    final TalkTaskItem? item;
    if (pend?.type == MessageTypes.approvalSign && ref is TalkTaskItem) {
      if (ref.taskId != r.requestId) return;
      _pending.remove(crid);
      item = ref;
    } else {
      // 이 기기의 요청 답이 아니다(다른 연결의 답, 재전송): 같은 작업의 보낸 서명만 끝낸다.
      item = taskItem(r.requestId);
    }
    if (item == null || item.taskId != r.requestId) return;
    final f = item.flow;
    if (f != null && f.stage == TalkSignStage.signSent && f.challenge?.requestId == r.requestId) {
      f.stage = TalkSignStage.done;
    }
  }

  // ------------------------------------------------------------ 오류

  /// `handleError` 가 부른다. 작업·스케줄 요청이면 true.
  bool _orchError(_TalkPending p, String code) {
    final disabled = code == TalkOrchCodes.featureDisabled;
    final ref = p.ref;
    switch (p.type) {
      case MessageTypes.taskGet ||
          MessageTypes.taskCancel ||
          MessageTypes.taskResumeHeld ||
          MessageTypes.taskReject:
        if (disabled) orchDisabled = true;
        if (ref is TalkTaskItem) {
          ref
            ..pendingAction = null
            ..actionError = code;
        }
        return true;
      case MessageTypes.taskApprove ||
          MessageTypes.scheduleApprove ||
          MessageTypes.approvalSign ||
          MessageTypes.confirmAnswer:
        if (ref is TalkConfirmCardItem) {
          // 확인 카드: 작업·스케줄 화면은 그대로 둔다(그 기능과 따로 켜고 끈다).
        } else if (disabled) {
          if (p.type == MessageTypes.scheduleApprove || ref is TalkScheduleCardItem) {
            schedDisabled = true;
          } else {
            orchDisabled = true;
          }
        }
        if (ref is TalkSignable) {
          final f = ref.flow;
          if (f != null && f.stage.inProgress) {
            f
              ..stage = TalkSignStage.refused
              ..error = code;
          }
          ref.actionError = code;
        }
        if (ref is TalkConfirmCardItem) _closeConfirmLocally(ref, p.type, code);
        return true;
      case MessageTypes.scheduleReject ||
          MessageTypes.schedulePause ||
          MessageTypes.scheduleResume ||
          MessageTypes.scheduleDelete:
        if (disabled) schedDisabled = true;
        final card = ref is TalkScheduleCardItem
            ? ref
            : (ref is String ? _cardOfSchedule(ref) : null);
        card
          ?..pendingAction = null
          ..actionError = code;
        scheduleActionError = code;
        return true;
      case MessageTypes.scheduleList:
        if (disabled) schedDisabled = true;
        scheduleListLoading = false;
        scheduleListError = code;
        return true;
      default:
        return false;
    }
  }

  /// 확인 카드의 답이 거절됐다: Bridge 가 그 카드를 더 이상 받지 않는다는 오류면 카드를 이 기기에서
  /// 닫는다(버튼을 끈다). Bridge 가 다시 켜지면 저장된 `pending` 카드는 `confirm.unknown` 이 되고
  /// `confirm.card.update` 는 오지 않을 수 있다. 나중에 온 서버의 `confirm.card.update` 가 이긴다
  /// (lastSeq 는 그대로 둔다). 이미 끝난 카드는 바꾸지 않는다.
  /// - `confirm.unknown`: 이 실행의 카드가 아니다 → 취소됨.
  /// - `approval.expired`: `confirm.answer` 의 답이면 카드가 만료됐다. `approval.sign` 의 답은
  ///   challenge(30초) 만료일 수도 있으므로 휴대폰 시계로도 카드가 지났을 때만 만료로 본다.
  void _closeConfirmLocally(TalkConfirmCardItem item, String type, String code) {
    if (!item.awaitingAnswer) return;
    if (code == 'confirm.unknown') {
      item.state = TalkConfirmState.cancelled;
    } else if (code == SecurityErrorCodes.approvalExpired &&
        (type == MessageTypes.confirmAnswer || item.expiredAt(_now()))) {
      item.state = TalkConfirmState.expired;
    }
  }

  // ------------------------------------------------------------ 연결·잠금

  /// 연결이 끊겼다: 진행 중인 서명 흐름과 명령 대기를 버린다(다시 보내지 않는다).
  void _orchDisconnected() {
    scheduleListLoading = false;
    for (final s in _items.whereType<TalkSignable>()) {
      final f = s.flow;
      if (f != null && f.stage.inProgress) {
        f
          ..stage = TalkSignStage.voided
          ..error = TalkOrchCodes.linkLost;
      }
      s.pendingAction = null;
    }
    _runningScheduled.clear();
  }

  /// 앱 잠금(·이 기기 대화 지우기): 카드 본문은 `_items` 와 함께 지워진다. 서명 흐름을 끝내고 그
  /// 대기를 버린다. 스케줄 상태·목록(규칙 문구)·실행 배지·시계 표시와 메시지에서 알게 된 lane 도
  /// 지운다. 잠금 해제 뒤 [AiTalkController.unlock] 이 기록·목록을 다시 받는다(결정 대기 카드 포함).
  void _orchLock() {
    for (final s in _items.whereType<TalkSignable>()) {
      final f = s.flow;
      if (f != null && f.stage.inProgress) {
        f
          ..stage = TalkSignStage.voided
          ..error = TalkOrchCodes.locked;
      }
    }
    _pending.removeWhere((_, p) => p.ref is TalkSignable);
    _cardOutcomes.clear();
    _confirmOutcomes.clear();
    _schedules.clear();
    _scheduleSeq.clear();
    scheduleList = null;
    scheduleListLoading = false;
    scheduleListError = null;
    scheduleActionError = null;
    _scheduledTasks.clear();
    _runningScheduled.clear();
    clockNeedsCheck = false;
    _clockSeq = null;
    // 참가자 줄은 남으므로 그 lane 만 다시 둔다(메시지에서만 알게 된 lane 은 버린다).
    _laneAgent
      ..clear()
      ..addEntries([
        for (final p in _participants.values)
          if (p.laneId != null) MapEntry(p.laneId!, p.agentId),
      ]);
  }

  /// lane → 에이전트를 기억한다(최근 것을 끝으로, [_maxRemembered] 를 넘으면 오래된 것부터 버림).
  void _noteLane(String laneId, String agentId) {
    _laneAgent
      ..remove(laneId)
      ..[laneId] = agentId;
    while (_laneAgent.length > _maxRemembered) {
      _laneAgent.remove(_laneAgent.keys.first);
    }
  }

  /// 잠금 해제 뒤: 스케줄 목록을 다시 받는다(보이는 기능이고 연결돼 있을 때). 실패는 조용히 둔다.
  void _orchUnlocked() {
    if (!schedVisible || !online || group == null) return;
    try {
      requestScheduleList();
    } on Object {
      // 보내지 못했다: 목록 시트를 열면 다시 요청한다.
    }
  }

  /// 결정을 기다리는 항목(타임라인 상한이 버리지 않는다): 결정 전 확인 카드, 승인·결정 대기 작업,
  /// 진행 중인 서명 흐름.
  bool _awaitsDecision(TalkItem i) => switch (i) {
    final TalkScheduleCardItem c => c.awaitingDecision || (c.flow?.stage.inProgress ?? false),
    final TalkConfirmCardItem c =>
      c.answerableAt(_now()) || (c.flow?.stage.inProgress ?? false),
    final TalkTaskItem t =>
      t.last.state == TalkTaskStateKind.pendingApproval ||
          t.last.state.needsOwnerDecision ||
          (t.flow?.stage.inProgress ?? false),
    _ => false,
  };

  /// 방을 닫는다(목록에서 빠짐·저장소 종료).
  void _orchReset() {
    _schedules.clear();
    _scheduleSeq.clear();
    _scheduledTasks.clear();
    _runningScheduled.clear();
    _cardOutcomes.clear();
    _confirmOutcomes.clear();
    scheduleList = null;
    schedulerOn = null;
    scheduleListLoading = false;
    scheduleListError = null;
    clockNeedsCheck = false;
    _clockSeq = null;
  }

  void _dropFlowPending(TalkSignable item) {
    _pending.removeWhere(
      (_, p) =>
          identical(p.ref, item) &&
          (p.type == MessageTypes.taskApprove ||
              p.type == MessageTypes.scheduleApprove ||
              p.type == MessageTypes.confirmAnswer ||
              p.type == MessageTypes.approvalSign),
    );
  }

  // ------------------------------------------------------------ 명령

  void _requireOrch() {
    _requireUnlocked();
    if (!orchVisible) throw StateError('tasks are not available');
  }

  void _requireSched() {
    _requireUnlocked();
    if (!schedVisible) throw StateError('schedules are not available');
  }

  void _taskCommand(TalkTaskItem item, Envelope env) {
    _requireOrch();
    if (item.pendingAction != null) throw StateError('a task command is in flight');
    _send(env, _TalkPending(env.type, item));
    item
      ..pendingAction = env.type
      ..actionError = null;
  }

  /// 작업을 취소한다(`task.cancel`). 끝난 작업은 서버가 `task.already_terminal` 로 거절한다.
  void cancelTask(TalkTaskItem item) =>
      _taskCommand(item, OrchCommands.taskCancel(_requireGroup(), item.taskId));

  /// 멈춘 작업(`held`·`needs_confirmation`)의 결정.
  void resumeHeld(TalkTaskItem item, TalkHeldDecision d) {
    if (!item.last.state.needsOwnerDecision) throw StateError('task is not waiting for a decision');
    _taskCommand(item, OrchCommands.taskResumeHeld(_requireGroup(), item.taskId, d));
  }

  /// 승인 대기 작업을 거부한다(서명 없음).
  void rejectTask(TalkTaskItem item) {
    if (item.last.state != TalkTaskStateKind.pendingApproval) {
      throw StateError('task is not waiting for approval');
    }
    _taskCommand(item, OrchCommands.taskReject(_requireGroup(), item.taskId));
  }

  /// 승인 대기 작업의 `delegation.approve` challenge 를 요청한다. 화면은 [TalkSignFlow] 를 본다.
  void approveTask(TalkTaskItem item) {
    _requireOrch();
    if (item.last.state != TalkTaskStateKind.pendingApproval) {
      throw StateError('task is not waiting for approval');
    }
    if (item.flow?.stage.inProgress ?? false) throw StateError('approval in progress');
    final env = OrchCommands.taskApprove(_requireGroup(), item.taskId);
    _send(env, _TalkPending(MessageTypes.taskApprove, item));
    item
      ..flow = TalkSignFlow(requestCrid: env.clientRequestId!, clock: _clock)
      ..actionError = null;
    _changed?.call();
  }

  /// 확인 카드의 등록(`schedule.approve` → challenge). 다시 승인 카드도 같다(draftId=scheduleId).
  void approveSchedule(TalkScheduleCardItem item) {
    _requireSched();
    if (!item.awaitingDecision) throw StateError('card is already decided');
    if (item.flow?.stage.inProgress ?? false) throw StateError('approval in progress');
    final env = OrchCommands.scheduleApprove(_requireGroup(), item.draftId);
    _send(env, _TalkPending(MessageTypes.scheduleApprove, item));
    item
      ..flow = TalkSignFlow(requestCrid: env.clientRequestId!, clock: _clock)
      ..actionError = null;
    _changed?.call();
  }

  /// 확인 카드의 거부(서명 없음).
  void rejectSchedule(TalkScheduleCardItem item) {
    _requireSched();
    if (!item.awaitingDecision) throw StateError('card is already decided');
    if (item.pendingAction != null) throw StateError('a schedule command is in flight');
    final env = OrchCommands.scheduleReject(_requireGroup(), item.draftId);
    _send(env, _TalkPending(MessageTypes.scheduleReject, item));
    item
      ..pendingAction = MessageTypes.scheduleReject
      ..actionError = null;
  }

  void _scheduleCommand(String scheduleId, Envelope env) {
    _requireSched();
    _send(env, _TalkPending(env.type, scheduleId));
    scheduleActionError = null;
    _cardOfSchedule(scheduleId)
      ?..pendingAction = env.type
      ..actionError = null;
  }

  void pauseSchedule(String scheduleId) =>
      _scheduleCommand(scheduleId, OrchCommands.schedulePause(_requireGroup(), scheduleId));
  void resumeSchedule(String scheduleId) =>
      _scheduleCommand(scheduleId, OrchCommands.scheduleResume(_requireGroup(), scheduleId));
  void deleteSchedule(String scheduleId) =>
      _scheduleCommand(scheduleId, OrchCommands.scheduleDelete(_requireGroup(), scheduleId));

  /// 확인 카드에 [answer] 로 답한다(`confirm.answer` → `agent.confirm` challenge). 화면은
  /// [TalkSignFlow] 를 본다. 서명해야 답이 되고, 답은 아무 권한도 주지 않는다.
  void answerConfirm(TalkConfirmCardItem item, String answer) {
    _requireUnlocked();
    if (!supported) throw StateError('the group is not available');
    if (!item.awaitingAnswer) throw StateError('card is already closed');
    if (item.expiredAt(_now())) throw StateError('card has expired');
    if (!item.card.options.contains(answer)) throw ArgumentError.value(answer, 'answer');
    if (item.flow?.stage.inProgress ?? false) throw StateError('approval in progress');
    final env = OrchCommands.confirmAnswer(_requireGroup(), item.cardId, answer);
    _send(env, _TalkPending(MessageTypes.confirmAnswer, item));
    item
      ..chosen = answer
      ..flow = TalkSignFlow(requestCrid: env.clientRequestId!, clock: _clock)
      ..actionError = null;
    _changed?.call();
  }

  /// 스케줄 목록(`schedule.list`)을 요청한다. 이미 기다리면 아무것도 안 한다.
  void requestScheduleList() {
    _requireSched();
    if (scheduleListLoading) return;
    _send(
      OrchCommands.scheduleList(_requireGroup()),
      const _TalkPending(MessageTypes.scheduleList),
    );
    scheduleListLoading = true;
    scheduleListError = null;
  }

  // ------------------------------------------------------------ 서명

  /// `approval.challenge{kind: delegation.approve | schedule.approve | agent.confirm}`. 이 기기가 보낸
  /// `task.approve`·`schedule.approve`·`confirm.answer` 의 답이고 카드와 맞을 때만 받는다. 그 밖은
  /// 서명하지 않는다.
  void handleOrchChallenge(ApprovalChallenge c, String? crid) {
    final p = crid == null ? null : _pending[crid];
    final ref = p?.ref;
    if (p == null ||
        ref is! TalkSignable ||
        (p.type != MessageTypes.taskApprove &&
            p.type != MessageTypes.scheduleApprove &&
            p.type != MessageTypes.confirmAnswer &&
            p.type != MessageTypes.browserCredentialApprove)) {
      lastError = TalkOrchCodes.unsolicited;
      _changed?.call();
      return;
    }
    _pending.remove(crid);
    final TalkSignable item = ref;
    final f = item.flow;
    if (f == null || f.requestCrid != crid || f.stage != TalkSignStage.requesting) {
      _changed?.call();
      return;
    }
    if (_locked) {
      f
        ..stage = TalkSignStage.voided
        ..error = TalkOrchCodes.locked;
      return;
    }
    if (!_challengeMatches(c, item)) {
      f
        ..stage = TalkSignStage.refused
        ..error = TalkOrchCodes.mismatch;
      _changed?.call();
      return;
    }
    f
      ..challenge = c
      ..challengeReceivedAt = _clock();
    if (!_signable(c.kind) && !_allowGated) {
      // 대조까지는 했다(화면은 묶인 값을 보여 줄 수 있다). 게이트가 꺼진 종류라 서명하지 않는다.
      f
        ..stage = TalkSignStage.refused
        ..error = TalkOrchCodes.kindGated;
    } else {
      f.stage = TalkSignStage.challenged;
    }
    _changed?.call();
  }

  /// challenge ↔ 지금의 카드·작업 값. 받을 때와 서명하기 직전에 **둘 다** 부른다(그 사이 카드·작업·
  /// 참가자 이름이 바뀌었으면 서명하지 않는다).
  bool _challengeMatches(ApprovalChallenge c, TalkSignable item) {
    final b = _bridgeId, d = _deviceId, g = group?.roomId;
    if (b == null ||
        d == null ||
        g == null ||
        c.keyId != null ||
        c.keyFingerprint != null ||
        c.hostKey != null ||
        c.bridgeId.toLowerCase() != b.toLowerCase() ||
        c.deviceId.toLowerCase() != d.toLowerCase() ||
        c.roomId != g) {
      return false;
    }
    return switch (item) {
      final TalkTaskItem t => _matchesTask(c, t),
      final TalkScheduleCardItem k => _matchesCard(c, k),
      final TalkConfirmCardItem k => _matchesConfirm(c, k),
      final TalkBrowserCredItem k => _matchesBrowserCred(c, k),
      _ => false,
    };
  }

  /// 확인 답 challenge ↔ 확인 카드: 서명 문구 **전체**를 카드 값(handle, 제목+줄바꿈+설명, 답 목록)과
  /// 이 기기가 고른 답으로 다시 만들어 바이트가 같아야 한다(다른 답의 challenge 는 받지 않는다).
  /// 세션·세대(묻는 실행의 것)는 카드에 없어 대조하지 못한다(시트가 그대로 보여 준다).
  bool _matchesConfirm(ApprovalChallenge c, TalkConfirmCardItem item) {
    final card = item.card;
    final chosen = item.chosen;
    if (c.kind != ChallengeKind.agentConfirm ||
        !item.answerableAt(_now()) ||
        chosen == null ||
        c.requestId != card.cardId ||
        c.cwd != '${OrchChallengeLimits.cwdPrefix}${card.project}') {
      return false;
    }
    final text = agentConfirmText(
      askerHandle: card.handle,
      question: card.question,
      allowed: card.options,
      chosen: chosen,
    );
    if (text == null || text != c.text) return false;
    return _matchesAgent(c, participant(card.agentId), card.handle);
  }

  /// 대상 에이전트(참가자 줄)가 challenge 의 대상·프로필과 같다. 참가자·이름을 모르면 **거부**한다
  /// (fail closed). 단체방 에이전트의 프로필 ID 는 agentId 와 같다(daemon `orch_wire.rs`).
  /// `profileDigest` 는 카드·작업 이벤트에 없어 대조하지 못한다(시트가 그대로 보여 준다).
  bool _matchesAgent(ApprovalChallenge c, TalkParticipant? p, String handle) {
    final name = p?.last.name;
    return p != null &&
        name != null &&
        p.hasHandle &&
        p.handle == handle &&
        c.target == name &&
        c.profileId == p.agentId;
  }

  /// 위임 승인 challenge ↔ 작업 카드. 휴대폰은 지시문을 모르므로 첫 줄(보낸 쪽·깊이·모드)과 ID·대상을
  /// 대조한다(세션 = 작업 트리의 root, 세대 0: daemon `orch/approvals.rs`). 지시문 앞부분과 action
  /// digest 는 서명 시트가 그대로 보여 준다.
  bool _matchesTask(ApprovalChallenge c, TalkTaskItem t) {
    final s = t.last;
    if (c.kind != ChallengeKind.delegationApprove ||
        c.requestId != s.taskId ||
        c.sessionId != s.rootTaskId ||
        c.generation != 0 ||
        s.state != TalkTaskStateKind.pendingApproval ||
        c.cwd != '${OrchChallengeLimits.cwdPrefix}${s.project}' ||
        !c.text.startsWith(
          delegationApproveHeader(fromHandle: s.from, depth: s.depth, mode: s.mode),
        )) {
      return false;
    }
    return _matchesAgent(c, participantByHandle(s.to), s.to);
  }

  /// 스케줄 승인 challenge ↔ 확인 카드(SEC-SCHED-14): 서명 문구 **전체**를 카드 값으로 다시 만들어
  /// 바이트가 같아야 한다. `rule` 도 카드 `intent` 를 daemon 과 같은 형식으로 다시 써서([scheduleIntentJson])
  /// 만든다: 받은 `rule` 을 풀어 비교하지 않으므로 키 중복·`1` 과 `1.0`·키 순서가 다른 글은 맞지 않는다.
  ///
  /// `def=` digest 는 카드의 값을 그대로 쓴다. 정의 digest 는 카드에 없는 값(프로필 digest, 프로젝트
  /// 파일 ID, tzdb, anchor)도 묶으므로 **휴대폰이 다시 계산할 수 없다**: 카드의 정책 값(겹침·놓침·재시도·
  /// 끝·질문·감시)은 보여 줄 뿐이고, 서명과는 이 digest 로만 묶인다(설계 ai-talk-orchestration §11.6).
  bool _matchesCard(ApprovalChallenge c, TalkScheduleCardItem item) {
    final card = item.card;
    if (c.kind != ChallengeKind.scheduleApprove ||
        !item.awaitingDecision ||
        c.requestId != card.draftId ||
        c.sessionId != card.draftId ||
        c.generation != 0 ||
        c.cwd != '${OrchChallengeLimits.cwdPrefix}${card.project}') {
      return false;
    }
    final intent = scheduleIntentJson(card.intent);
    if (intent == null) return false;
    final rebuilt = scheduleApproveText(
      ScheduleSigningSpec(
        scheduleId: card.draftId,
        agent: card.handle,
        project: card.project,
        mode: card.mode,
        rule: '$intent${scheduleRuleSuffix(tz: card.tz, digestHex: card.digest)}',
        maxRuntimeMs: card.defaults.maxRuntimeSec * 1000,
        instruction: card.instruction,
      ),
    );
    if (rebuilt == null || rebuilt != c.text) return false;
    return _matchesAgent(c, participant(card.agentId), card.handle);
  }

  /// 받은 challenge 를 사용자가 거절했다(또는 시트가 만료로 닫혔다). 서버로는 아무것도 보내지
  /// 않는다(30초 뒤 만료).
  void cancelOrchSignature(TalkSignable item) {
    final f = item.flow;
    if (f == null || f.stage != TalkSignStage.challenged) return;
    final at = f.challengeReceivedAt;
    final expired = at == null || _clock() - at >= AiRoomLimits.challengeTtl;
    f
      ..stage = TalkSignStage.signFailed
      ..error = expired ? SecurityErrorCodes.approvalExpired : SecurityErrorCodes.approvalCancelled;
    _changed?.call();
  }

  /// 화면이 보여 준 challenge 에 서명해 보낸다(생체·기기 인증은 키 저장소가 띄운다). 보여 준 뒤
  /// [AiRoomLimits.approvalDwell] 이 지나기 전·게이트된 종류(개발용 가짜 Bridge 제외)는 거부한다.
  Future<void> confirmOrchSignature(TalkSignable item) async {
    _requireUnlocked();
    final f = item.flow;
    final c = f?.challenge;
    if (f == null || c == null || f.stage != TalkSignStage.challenged) {
      throw StateError('no challenge is waiting');
    }
    if (!_signable(c.kind) && !_allowGated) {
      throw StateError('this approval kind is not enabled');
    }
    if (!f.shown) throw StateError('challenge was not shown');
    final shownAt = f.shownAt;
    if (shownAt == null || _clock() - shownAt < AiRoomLimits.approvalDwell) {
      throw StateError('challenge was shown too briefly');
    }
    final keys = _keys;
    if (keys == null) {
      f
        ..stage = TalkSignStage.signFailed
        ..error = TalkOrchCodes.noKey;
      _changed?.call();
      return;
    }
    if (!_orchStillValid(item, f)) {
      _changed?.call();
      return;
    }
    f.stage = TalkSignStage.signing;
    _changed?.call();
    final Uint8List sig;
    try {
      sig = await keys.sign(ApprovalSigningFields.fromChallenge(c));
    } on BridgeSecurityException catch (e) {
      if (f.stage == TalkSignStage.signing) {
        f
          ..stage = TalkSignStage.signFailed
          ..error = e.code;
      }
      _changed?.call();
      return;
    }
    if (!identical(item.flow, f) || f.stage != TalkSignStage.signing || _locked) {
      if (f.stage == TalkSignStage.signing) {
        f
          ..stage = TalkSignStage.voided
          ..error = _locked ? TalkOrchCodes.locked : 'changed';
      }
      _changed?.call();
      return;
    }
    if (!_orchStillValid(item, f)) {
      _changed?.call();
      return;
    }
    try {
      final env = RoomCommands.approvalSign(c.challengeId, sig);
      f
        ..signRequestId = env.clientRequestId
        ..stage = TalkSignStage.signSent;
      _send(env, _TalkPending(MessageTypes.approvalSign, item));
    } on Object {
      f
        ..stage = TalkSignStage.refused
        ..error = 'send';
    }
    _changed?.call();
  }

  bool _orchStillValid(TalkSignable item, TalkSignFlow f) {
    final at = f.challengeReceivedAt;
    if (at == null || _clock() - at >= AiRoomLimits.challengeTtl) {
      f
        ..stage = TalkSignStage.signFailed
        ..error = SecurityErrorCodes.approvalExpired;
      return false;
    }
    // 결정 대기 여부만이 아니라 대조 전체를 지금의 카드·작업·참가자 값으로 다시 한다(보낸 쪽·깊이·
    // 모드·지시문·규칙·대상 이름 중 하나라도 바뀌었으면 서명하지 않는다).
    final c = f.challenge;
    if (!online ||
        c == null ||
        !(_items.any((e) => identical(e, item)) ||
            (item is TalkBrowserCredItem && identical(_browserCreds[item.requestId], item))) ||
        !_challengeMatches(c, item)) {
      f
        ..stage = TalkSignStage.voided
        ..error = 'changed';
      return false;
    }
    return true;
  }
}
