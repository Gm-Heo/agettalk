/// AI CLI 방 상태 기계 (설계 ai-cli-rooms §6.2·§6.4·§7, PROTOCOL.md §11). [RoomRepository] 가
/// 연결·이벤트·잠금을 넘겨 준다. 화면(S11)은 이 클래스의 [rooms]·[room] 과 동작 메서드만 쓴다.
///
/// 규칙 요약:
/// - **동기화**: hwm 은 `sync.complete` 에서만 바뀐다([SyncCursor]). 연결할 때마다
///   `sync.request(historyEpoch, hwm)` 를 보낸다. `sync.snapshot` 을 받은 방은 로컬 항목을 서버
///   스냅샷으로 바꾼다. epoch 가 바뀌었는데 스냅샷이 오지 않은 방은 옛 항목을 지우고 끊김을 표시한다.
/// - **delta**: 방마다 열린 블록 하나만 임시로 그린다(다시 보내지 않는다). 같은 messageId 의
///   `message.output` 이 최종본으로 바꾼다. 다른 messageId 의 delta·최종본, 그 id 를 담은
///   `stream.gap`, `session.ended`, 연결 끊김은 열린 블록을 버린다.
/// - **보내기**: `message.send` 는 한 번만 보낸다. 연결이 끊겨 답을 못 받으면 `delivery_unknown` 으로
///   보이고 **자동으로 다시 보내지 않는다**. 사용자가 [retrySame] 을 누르면 같은 clientRequestId 로
///   다시 물으며, 서버가 이미 받았으면 쓰지 않고 기존 상태를 돌려준다(`message.accepted{duplicate}`).
/// - **승인**: `signOptions` 의 답만 `approval.response → approval.challenge(ai.approve) →
///   approval.sign` 을 거친다. 그 밖의 답(`no`)은 `approval.response` 로 바로 처리된다. challenge 는
///   이 기기가 보낸 `approval.response` 의 답(같은 clientRequestId)이고 카드·방·hello 와 맞을 때만
///   받는다. 화면이 [AiAnswerFlow.markShown] 을 부른 challenge 에만, 30초 안에, 한 번 서명한다.
/// - **잠금**: 본문을 지우고 진행 중인 답 흐름을 버린다. 잠긴 동안 오는 본문 이벤트는 버리고(seq 는
///   소비), 풀리면 방마다 최근 기록 한 페이지를 다시 받는다(한 번에 [maxPagesInFlight] 개씩).
/// - **해석 못 한 기록 한 줄**(S10 리뷰): snapshot·page 안의 이벤트 하나, 또는 sync 진행 중(replay)에
///   온 seq 있는 영속 이벤트 하나를 해석하지 못하면 그것만 건너뛰고 그 방에 끊김([AiGapItem],
///   history)을 남긴다. sync 밖(live)에서 그러면 [handleMalformed] 가 false 를 돌려 연결을 닫게 한다.
/// - **`room.state` 순서**: 방마다 [AiRoom.stateSeq] 보다 낮거나 같은 seq 의 영속 `room.state` 는
///   적용하지 않는다(replay 가 더 새로운 상태를 덮지 않게). seq 없는 `room.state` 는 언제나 적용한다.
/// - **모르는 방의 영속 이벤트**: seq 는 소비되고(hwm 이 그 위로 가므로 다시 오지 않는다) 그 방을
///   기억했다가, 방을 처음 알게 되면 최근 기록 한 페이지를 한 번 받아 채운다.
/// - 로그를 남기지 않는다. 원격 텍스트로 명령·화면 동작을 만들지 않는다.
library;

import 'dart:async';
import 'dart:collection';
import 'dart:typed_data';

import '../protocol/ai_rooms.dart';
import '../protocol/approve_v1.dart';
import '../protocol/envelope.dart';
import '../protocol/incoming_event.dart';
import '../protocol/message_types.dart';
import '../protocol/rooms.dart' show ApprovalChallenge, RoomCommands;
import '../security/approval_key.dart';
import '../security/security_exception.dart';
import 'ai_room_model.dart';
import 'pending_reply.dart';
import 'secret_input.dart';
import 'sync_client.dart';

/// 컨트롤러가 프레임을 보내는 통로. [RoomRepository] 의 WS 세션.
abstract interface class AiLink {
  bool get online;
  void send(Envelope e);
  void sendFrame(String frame);
}

class _AiPending {
  const _AiPending(this.type, [this.roomId, this.ref]);
  final String type;
  final String? roomId;
  final Object? ref;
}

/// 타이머를 만든다(시험은 가짜를 넣는다).
typedef AiTimerFactory = Timer Function(Duration after, void Function() fire);

class AiRoomsController {
  AiRoomsController({
    required ApprovalKeyStore approvalKeys,
    required Duration Function() clock,
    required DateTime Function() now,
    required void Function() onChanged,
    AiTimerFactory? timer,
    void Function()? onSyncComplete,
  }) : _keys = approvalKeys,
       _monotonic = clock,
       _wallClock = now,
       _changed = onChanged,
       _timer = timer ?? Timer.new,
       _onSyncCompleted = onSyncComplete;

  /// 잠금 해제·처음 알게 된 방을 채우는 `history.page` 를 동시에 몇 개까지 보내는가.
  static const int maxPagesInFlight = 2;

  final ApprovalKeyStore _keys;
  final Duration Function() _monotonic;
  final DateTime Function() _wallClock;
  final void Function() _changed;
  final AiTimerFactory _timer;
  final void Function()? _onSyncCompleted;

  AiLink? _link;
  String? _bridgeId;
  String? _deviceId;

  /// 이 연결의 `hello.sequence` (epoch 가 있을 때만). `room.list` 의 상태가 반영하는 seq 하한.
  int? _helloFloor;

  Timer? _syncRetry;
  Timer? _syncTimeout;

  /// 모르는 방이라 버린 영속 이벤트가 있던 방(처음 알게 되면 한 페이지를 받는다).
  final Set<String> _unknownRoomDrops = {};

  /// 최근 기록 한 페이지를 받을 방(차례대로, [maxPagesInFlight] 개씩).
  final List<String> _pageQueue = [];

  /// 연결된 Bridge 가 `ai.v1` 을 지원한다.
  bool supported = false;
  bool _locked = false;

  final SyncCursor sync = SyncCursor();
  final LinkedHashMap<String, AiRoom> _rooms = LinkedHashMap();
  final Map<String, _AiPending> _pending = {};

  /// 진행 중인 sync 에서 `sync.snapshot` 을 받은 방. null 이면 진행 중인 sync 가 없다.
  Set<String>? _snapshotRooms;

  /// 마지막 `room.create` 결과.
  String? createdRoomId;
  String? createError;
  AiCreateFailed? lastCreateFailure;

  /// 잠긴 동안 버린 본문 이벤트 수.
  int droppedWhileLocked = 0;

  /// AI 단체방(§12)의 숨은 lane. 목록·`history.page`·`room.list` 정리에서 빠진다(lane ID 는
  /// 휴대폰이 명령에 넣지 않는다). 승인 카드·화면·세션 상태만 이 컨트롤러가 맡는다([handleLane]).
  final Set<String> _lanes = {};

  /// 화면 목록의 AI 방(lane 제외).
  List<AiRoom> get rooms => List.unmodifiable(
    _rooms.values.where((r) => !_lanes.contains(r.roomId)),
  );
  AiRoom? room(String roomId) => _rooms[roomId];

  bool isLane(String roomId) => _lanes.contains(roomId);
  bool get online => _link?.online ?? false;

  /// 이 clientRequestId 의 답(오류 포함)을 이 컨트롤러가 기다린다.
  bool owns(String? crid) => crid != null && _pending.containsKey(crid);

  // ------------------------------------------------------------ link

  void onConnected({
    required AiLink link,
    required String bridgeId,
    required String deviceId,
    required String? historyEpoch,
    required bool supportsAi,
    int? helloSequence,
  }) {
    _link = link;
    _bridgeId = bridgeId;
    _deviceId = deviceId;
    supported = supportsAi;
    _cancelSyncTimers();
    // 기록이 새로 만들어졌으면(epoch 가 다름) 예전 seq 하한은 뜻이 없다.
    final known = sync.epoch;
    if (known != null && historyEpoch != known) {
      for (final r in _rooms.values) {
        r.stateSeq = null;
      }
    }
    _helloFloor = historyEpoch == null ? null : helloSequence;
    sync.onConnected(historyEpoch);
    _snapshotRooms = null;
    if (supportsAi) requestSync();
  }

  /// 연결이 끊겼다. 답을 못 받은 메시지는 `delivery_unknown` 으로 보이며 다시 보내지 않는다.
  void onDisconnected() {
    _link = null;
    _cancelSyncTimers();
    sync.onDisconnected();
    _snapshotRooms = null;
    _pending.clear();
    for (final r in _rooms.values) {
      _dropDelta(r);
      r.pendingReply?.end ??= PendingReplyEnd.linkLost;
      r
        ..pageRequestId = null
        ..clearRequestId = null;
      for (final i in r.items) {
        if (i is AiUserItem && i.mine && !i.state.isTerminal) i.linkLost = true;
        if (i is AiApprovalCard) {
          _voidFlow(i, 'link.lost');
          i.textRequestId = null;
        }
      }
    }
  }

  /// `sync.request(historyEpoch, hwm)` 를 지금 보낸다. 연결 직후와 사용자의 수동 재시도(오류 뒤)에
  /// 쓴다. 자동 재요청(gap·resync·실패 뒤)은 간격을 지키는 [_scheduleSync] 를 거친다.
  void requestSync() {
    final l = _link;
    if (l == null || !l.online || !supported) return;
    if (sync.phase == SyncPhase.requested) return;
    _syncRetry?.cancel();
    _syncRetry = null;
    final r = sync.nextRequest();
    final env = AiCommands.syncRequest(
      afterSequence: r.afterSequence,
      historyEpoch: r.historyEpoch,
    );
    final crid = env.clientRequestId!;
    sync.begin(crid, at: _monotonic());
    _snapshotRooms = {};
    _pending[crid] = const _AiPending(MessageTypes.syncRequest);
    try {
      l.send(env);
    } on Object {
      _pending.remove(crid);
      sync.failed('send');
      _snapshotRooms = null;
      rethrow;
    }
    _syncTimeout?.cancel();
    _syncTimeout = _timer(
      SyncCursor.requestTimeout,
      () => _onSyncTimeout(crid),
    );
  }

  /// 자동 재요청. 진행 중이면 아무것도 하지 않고(진행 중 gap 은 [SyncCursor] 가 기억한다), 앞 요청과
  /// 간격이 모자라면 한 번만 타이머를 건다.
  void _scheduleSync() {
    final l = _link;
    if (l == null || !l.online || !supported) return;
    if (sync.phase == SyncPhase.requested || _syncRetry != null) return;
    final wait = sync.delayBeforeNext(_monotonic());
    if (wait <= Duration.zero) {
      requestSync();
      return;
    }
    _syncRetry = _timer(wait, () {
      _syncRetry = null;
      _scheduleSync();
      _changed();
    });
  }

  void _onSyncTimeout(String crid) {
    _syncTimeout = null;
    if (sync.phase != SyncPhase.requested || sync.inFlight != crid) return;
    // 늦게 온 snapshot·complete 는 inFlight 와 맞지 않아 무시된다.
    _pending.remove(crid);
    sync.failed('timeout');
    _snapshotRooms = null;
    _scheduleSync();
    _changed();
  }

  void _cancelSyncTimers() {
    _syncRetry?.cancel();
    _syncRetry = null;
    _syncTimeout?.cancel();
    _syncTimeout = null;
  }

  /// 저장소가 버려질 때.
  void dispose() {
    _cancelSyncTimers();
    _link = null;
  }

  // ------------------------------------------------------------ lock

  void lock() {
    _locked = true;
    _pageQueue.clear();
    for (final r in _rooms.values) {
      for (final c in r.cards) {
        _voidFlow(c, 'app.locked');
      }
      r
        ..clearSensitive()
        ..pageRequestId = null;
    }
  }

  /// 잠금 해제: 방마다 최근 기록 한 페이지를 다시 받는다. 한꺼번에 보내지 않고
  /// [maxPagesInFlight] 개씩 차례로 보낸다(오프라인이면 다음 연결의 `sync.complete` 뒤에).
  void unlock() {
    if (!_locked) return;
    _locked = false;
    for (final r in _rooms.values) {
      _enqueuePage(r.roomId);
    }
    _pumpPages();
    // 결정을 기다리는 것(lane·1:1 방의 승인 카드, 작업 상태, 확인 카드, 스케줄 초안)은 서버가
    // `sync.complete` 뒤 다시 보낸다(PROTOCOL §11.3, §12.1). 기록 페이지보다 오래돼도 잠금이 지운
    // 것을 되찾도록 sync 를 한 번 요청한다(이미 진행 중이면 그 완료가 다시 보낸다). 오프라인이면
    // 다음 연결의 sync 가 맡는다.
    _scheduleSync();
  }

  void _enqueuePage(String roomId) {
    // lane 의 기록은 lane ID 로 묻지 않는다(§12.1).
    if (_lanes.contains(roomId)) return;
    if (!_pageQueue.contains(roomId)) _pageQueue.add(roomId);
  }

  /// 기다리는 "최근 한 페이지" 요청을 동시에 [maxPagesInFlight] 개까지 보낸다.
  void _pumpPages() {
    if (_locked || !online || !supported) return;
    var inFlight = _rooms.values.where((r) => r.pageRequestId != null).length;
    while (inFlight < maxPagesInFlight && _pageQueue.isNotEmpty) {
      final id = _pageQueue.removeAt(0);
      final r = _rooms[id];
      if (r == null || r.pageRequestId != null) continue;
      try {
        _requestPage(r, null);
      } on Object {
        _pageQueue.insert(0, id);
        return;
      }
      inFlight++;
    }
  }

  /// 기다리는 페이지 요청이 있는 방(시험·표시용).
  List<String> get queuedPages => List.unmodifiable(_pageQueue);

  // ------------------------------------------------------------ incoming

  void onRoomList(List<AiRoomState> list) {
    final ids = {for (final s in list) s.roomId};
    // lane 은 목록에 나오지 않는다(§12.1): 지우지 않는다.
    _rooms.removeWhere((id, _) => !ids.contains(id) && !_lanes.contains(id));
    final floor = _helloFloor;
    for (final s in list) {
      final r = _ensure(s);
      _applyState(r, s);
      // 목록의 상태는 hello.sequence 까지의 기록보다 새롭다(그 뒤에 답했다).
      if (floor != null && (r.stateSeq ?? 0) < floor) r.stateSeq = floor;
    }
  }

  void onRoomDeleted(String roomId) {
    _rooms.remove(roomId);
    _pending.removeWhere((_, p) => p.roomId == roomId);
    _unknownRoomDrops.remove(roomId);
    _pageQueue.remove(roomId);
  }

  /// 오류 답. 이 컨트롤러의 요청이 아니면 false.
  bool handleError(String? crid, String code) {
    final p = crid == null ? null : _pending.remove(crid);
    if (p == null) return false;
    final r = p.roomId == null ? null : _rooms[p.roomId];
    switch (p.type) {
      case MessageTypes.syncRequest:
        if (crid == sync.inFlight) {
          _syncTimeout?.cancel();
          _syncTimeout = null;
          sync.failed(code);
          _snapshotRooms = null;
          // 권한이 없으면 다시 물어도 같다. 그 밖(`history.unavailable`·`rate.limited` 등)은
          // 간격을 늘려 가며 다시 요청한다.
          if (code != 'perm.denied') _scheduleSync();
        }
      case MessageTypes.roomCreate:
        createError = code;
      case MessageTypes.messageSend:
        final i = p.ref;
        if (i is AiUserItem && !i.state.isTerminal) {
          i
            ..state = AiDelivery.failed
            ..reason = code;
        }
        if (r != null && crid != null) _dropRequest(r, crid);
      case MessageTypes.approvalResponse || MessageTypes.approvalSign:
        final c = p.ref;
        if (c is AiApprovalCard) {
          final f = c.flow;
          if (f != null && f.stage.inProgress) {
            f
              ..stage = AiAnswerStage.refused
              ..error = code;
          }
        }
      case MessageTypes.historyPage:
        if (r != null && r.pageRequestId == crid) r.pageRequestId = null;
        r?.lastError = code;
        _pumpPages();
      case MessageTypes.historyClear:
        if (r != null && r.clearRequestId == crid) r.clearRequestId = null;
        r?.lastError = code;
      case MessageTypes.interactionInput:
        final c = p.ref;
        if (c is AiApprovalCard && c.textRequestId == crid) {
          c.textRequestId = null;
        }
        r?.lastError = code;
      default:
        r?.lastError = code;
    }
    return true;
  }

  void handle(AiServerEvent ev) {
    final p = ev.payload;
    final crid = ev.envelope.clientRequestId;
    final seq = ev.sequence;
    switch (p) {
      case AiSyncSnapshot():
        _onSnapshot(p, crid);
        return;
      case AiSyncComplete():
        _onSyncComplete(p, crid);
        return;
      case AiSyncGap():
        if (sync.onGap(p)) _scheduleSync();
        return;
      case AiHistoryPageResult():
        _onPage(p, crid);
        return;
      default:
        break;
    }
    if (!sync.accept(seq)) return;
    _dispatch(p, crid, seq, ev.envelope.timestamp);
  }

  /// AI 단체방의 lane 이벤트(§12.3). seq 는 단체방 컨트롤러가 이미 받아들였다(같은 [sync]).
  /// lane 의 `room.state`·감지 카드·승인·화면·세션 이벤트를 이 컨트롤러의 검증된 흐름으로 처리한다.
  void handleLane(AiPayload p, {String? crid, int? seq}) {
    final id = p.roomId;
    if (id == null) return;
    _lanes.add(id);
    _dispatch(p, crid, seq);
  }

  void _dispatch(AiPayload p, String? crid, int? seq, [DateTime? at]) {
    final when = at ?? _wallClock();
    final roomId = p.roomId!;
    if (p is AiRoomState) {
      _onRoomState(p, crid, seq);
      return;
    }
    if (p is AiCreateFailed) {
      _onCreateFailed(p, crid);
      return;
    }
    final r = _rooms[roomId];
    if (r == null) {
      // 모르는 방(목록 갱신 전). seq 는 이미 소비됐고 hwm 이 그 위로 가므로 다시 오지 않는다:
      // 방을 처음 알게 되면 최근 기록 한 페이지로 채운다.
      if (seq != null) _noteUnknownRoomDrop(roomId);
      return;
    }
    if (seq != null && r.knowsSeq(seq)) return;
    if (p is AiHistoryClearResult) {
      // 항목은 뒤따르는 영속 `room.history_cleared` 가 지운다.
      if (_take(crid, const {MessageTypes.historyClear}) != null &&
          r.clearRequestId == crid) {
        r.clearRequestId = null;
      }
      return;
    }
    if (_locked) {
      droppedWhileLocked++;
      if (p is AiMessageAccepted) _take(crid, const {MessageTypes.messageSend});
      return;
    }
    switch (p) {
      case AiMessageAccepted():
        _onAccepted(r, p, crid);
      case AiMessageDelta():
        _onDelta(r, p, when);
      case AiScreenSnapshot():
        _onScreen(r, p);
      case AiRoomActivity():
        r
          ..activitySeen = true
          ..quiet = p.quiet
          ..quietSinceMs = p.sinceMs;
      case AiLeaseLost():
        r.add(AiNoticeItem('lease.lost', deviceName: p.byDeviceName)..at = when);
      case AiHistoryUnavailable():
        r.historyBlocked = true;
        r.add(AiNoticeItem('history.unavailable')..at = when);
      case AiStreamGap():
        _onStreamGap(r, p);
      case AiApprovalResolved():
        _onApprovalResolved(r, p, crid);
      default:
        _applyPersisted(r, p, seq, live: true, at: when);
    }
  }

  /// seq 가 붙은 AI 영속 이벤트인데 payload 를 해석하지 못했다. sync 가 진행 중이면(서버는 replay 가
  /// 끝날 때까지 live 를 큐에 둔다) replay 의 한 줄로 보고 그것만 건너뛴다: seq 를 소비하고 그 방에
  /// 끊김을 남긴 뒤 true. 그 밖(live)이면 false — 호출자가 연결을 닫는다(fail closed).
  bool handleMalformed(MalformedAiPersistedEvent ev) {
    if (sync.phase != SyncPhase.requested) return false;
    if (!sync.accept(ev.sequence)) return true;
    final id = ev.roomIdHint;
    final r = id == null ? null : _rooms[id];
    if (r == null) {
      if (id != null) _noteUnknownRoomDrop(id);
    } else if (!_locked) {
      _markHistoryGap(r);
    }
    return true;
  }

  void _noteUnknownRoomDrop(String roomId) {
    if (_unknownRoomDrops.length < AiLimits.maxRooms) {
      _unknownRoomDrops.add(roomId);
    }
  }

  /// 기록 일부를 받지 못한 자리. 바로 앞이 같은 표시면 하나로 둔다.
  void _markHistoryGap(AiRoom r) {
    final last = r.items.isEmpty ? null : r.items.last;
    if (last is AiGapItem && last.kind == AiGapKind.history) return;
    r.add(AiGapItem(AiGapKind.history));
  }

  /// `approval.challenge{kind: ai.approve}`. 이 기기가 보낸 `approval.response` 의 답이고 카드·방·
  /// 연결과 모두 맞을 때만 받는다. 그 밖은 보여 주지도 서명하지도 않는다.
  void handleChallenge(ApprovalChallenge c, String? crid) {
    final p = crid == null ? null : _pending[crid];
    final card = p?.type == MessageTypes.approvalResponse ? p!.ref : null;
    final r = _rooms[c.roomId];
    if (card is! AiApprovalCard) {
      if (r != null && !_locked) r.add(AiNoticeItem('approval.unsolicited'));
      return;
    }
    final f = card.flow;
    if (f == null ||
        f.responseRequestId != crid ||
        f.stage != AiAnswerStage.responding ||
        !f.needsSignature) {
      // 버려진 흐름(세션 변경·잠금 등)의 늦은 challenge: 기다림을 끝내고 서명하지 않는다.
      if (f == null || !f.stage.inProgress) _pending.remove(crid);
      if (r != null && !_locked) r.add(AiNoticeItem('approval.unsolicited'));
      return;
    }
    _pending.remove(crid);
    if (_locked) {
      _voidFlow(card, 'app.locked');
      return;
    }
    final s = r?.state;
    final b = _bridgeId;
    final d = _deviceId;
    final ok =
        s != null &&
        b != null &&
        d != null &&
        // §11.5: AI 서명 입력의 keyId·hostKey 는 빈 값이다(파서도 막지만 여기서 다시 본다).
        c.kind.isAi &&
        c.keyId == null &&
        c.keyFingerprint == null &&
        c.hostKey == null &&
        c.bridgeId.toLowerCase() == b.toLowerCase() &&
        c.deviceId.toLowerCase() == d.toLowerCase() &&
        c.roomId == card.roomId &&
        c.requestId == card.requestId &&
        s.sessionId != null &&
        c.sessionId == s.sessionId &&
        c.sessionId == card.detected.sessionId &&
        c.generation == s.generation &&
        c.generation == card.detected.generation &&
        c.profileId == s.profileId &&
        (s.profileName == null || c.target == s.profileName) &&
        c.text == card.rawExcerpt;
    if (!ok) {
      f
        ..stage = AiAnswerStage.refused
        ..error = 'approval.mismatch';
      r?.add(AiNoticeItem('approval.mismatch'));
      return;
    }
    f
      ..challenge = c
      ..challengeReceivedAt = _monotonic()
      ..stage = AiAnswerStage.challenged;
  }

  // ------------------------------------------------------------ user actions

  AiLink _requireOnline() {
    final l = _link;
    if (l == null || !l.online) throw StateError('not connected');
    if (!supported) throw StateError('ai rooms are not supported');
    return l;
  }

  void _requireUnlocked() {
    if (_locked) throw StateError('app is locked');
  }

  AiRoom _requireRoom(String roomId) {
    final r = _rooms[roomId];
    if (r == null) throw StateError('unknown room');
    return r;
  }

  /// [crid] 가 기다리는 요청이고 그 종류가 [types] 중 하나면 꺼낸다. 다른 요청의 답에 같은
  /// clientRequestId 가 붙어 와도(예: replay) 그 요청을 끝내지 않는다.
  _AiPending? _take(String? crid, Set<String> types) {
    if (crid == null) return null;
    final p = _pending[crid];
    if (p == null || !types.contains(p.type)) return null;
    return _pending.remove(crid);
  }

  String _send(Envelope e, _AiPending p) {
    final l = _requireOnline();
    final crid = e.clientRequestId!;
    _pending[crid] = p;
    try {
      l.send(e);
    } on Object {
      _pending.remove(crid);
      rethrow;
    }
    return crid;
  }

  /// 등록·승인된 실행 프로필로 방을 만든다(경로·인자·환경은 보낼 수 없다).
  void createRoom({
    required String profileId,
    required String name,
    int? cwdIndex,
  }) {
    _requireUnlocked();
    createError = null;
    createdRoomId = null;
    lastCreateFailure = null;
    _send(
      AiCommands.create(profileId: profileId, name: name, cwdIndex: cwdIndex),
      const _AiPending(MessageTypes.roomCreate),
    );
  }

  /// `user_confirm` 프로필의 시작 확인. 지금 기다리는 시작(generation·sessionId)에만.
  void confirmReady(String roomId) {
    _requireUnlocked();
    final s = _requireRoom(roomId).state;
    final sid = s.sessionId;
    if (s.phase != AiPhase.awaitingReady || sid == null) {
      throw StateError('room is not awaiting ready');
    }
    _send(
      AiCommands.ready(roomId, s.generation, sid),
      _AiPending(MessageTypes.roomReady, roomId),
    );
  }

  void start(String roomId, {bool resume = false}) {
    _requireUnlocked();
    _requireRoom(roomId);
    _send(
      AiCommands.start(roomId, resume: resume),
      _AiPending(MessageTypes.roomStart, roomId),
    );
  }

  /// 멈춤은 잠긴 동안에도 보낸다(줄이는 동작).
  void stop(String roomId) {
    _requireRoom(roomId);
    _send(AiCommands.stop(roomId), _AiPending(MessageTypes.roomStop, roomId));
  }

  void sendKey(String roomId, AiKey key) {
    _requireUnlocked();
    _requireRoom(roomId);
    _send(
      AiCommands.key(roomId, key),
      _AiPending(MessageTypes.messageKey, roomId),
    );
  }

  void resize(String roomId, {required int rows, required int cols}) {
    _requireRoom(roomId);
    _send(
      AiCommands.resize(roomId, rows: rows, cols: cols),
      _AiPending(MessageTypes.roomResize, roomId),
    );
  }

  void acquireLease(String roomId, {bool takeover = false}) {
    _requireUnlocked();
    _requireRoom(roomId);
    _send(
      AiCommands.leaseAcquire(roomId, takeover: takeover),
      _AiPending(MessageTypes.leaseAcquire, roomId),
    );
  }

  void releaseLease(String roomId) {
    _requireRoom(roomId);
    _send(
      AiCommands.leaseRelease(roomId),
      _AiPending(MessageTypes.leaseRelease, roomId),
    );
  }

  /// 일반 메시지를 한 번 보낸다.
  AiUserItem sendMessage(String roomId, String text) {
    _requireUnlocked();
    final r = _requireRoom(roomId);
    final env = AiCommands.send(roomId, text);
    final item = AiUserItem(
      clientRequestId: env.clientRequestId!,
      mine: true,
      text: text,
      secret: false,
    )..at = _wallClock();
    _send(env, _AiPending(MessageTypes.messageSend, roomId, item));
    r.add(item);
    _awaitReply(r, item.clientRequestId);
    return item;
  }

  /// 사용자가 누른 "재시도": 실패·전달 불명인 내 메시지의 글을 **새 보내기**(새 clientRequestId)로
  /// 한 번 보낸다. 옛 항목은 [AiUserItem.retried] 로 표시한다. 비밀 메시지는 값이 없어 할 수 없다.
  /// `delivery_unknown` 은 이미 CLI 에 들어갔을 수 있으므로 화면이 먼저 확인을 받는다.
  AiUserItem resend(AiUserItem item) {
    final text = item.text;
    if (!item.mine || item.secret || text == null || item.retried) {
      throw StateError('cannot resend this message');
    }
    final s = item.shownState;
    if (s != AiDelivery.failed && s != AiDelivery.deliveryUnknown) {
      throw StateError('message was not lost');
    }
    final r = _rooms.values.where((x) => x.items.contains(item)).firstOrNull;
    if (r == null) throw StateError('unknown message');
    final next = sendMessage(r.roomId, text);
    item.retried = true;
    return next;
  }

  /// 보냈다: 답을 기다리는 점 세 개를 켠다(방마다 하나, 대기열의 메시지가 여럿이어도). 끝난 기다림은
  /// 새로 시작한다.
  void _awaitReply(AiRoom r, String crid) {
    final now = _monotonic();
    var w = r.pendingReply;
    if (w == null || w.endAt(now) != null) w = r.pendingReply = PendingReply(now);
    w
      ..requests.add(crid)
      ..since = now;
  }

  /// 전달 상태: 이 기기의 보내기면 기준 seq 를 두고, 실패면 끝낸다. 기다리지 않던 메시지(다른 기기가
  /// 보냄)의 live 전달이면 그때부터 기다린다(replay 로 되살리지 않는다).
  void _onDeliveryWait(AiRoom r, AiUserItem? i, AiDelivery state, int? seq) {
    final crid = i?.clientRequestId;
    switch (state) {
      case AiDelivery.failed || AiDelivery.deliveryUnknown:
        if (crid != null) _dropRequest(r, crid);
      case AiDelivery.queued || AiDelivery.sent:
        var w = r.pendingReply;
        final now = _monotonic();
        if (w == null || w.endAt(now) != null) {
          if (sync.phase == SyncPhase.requested || r.state.phase != AiPhase.active) return;
          w = r.pendingReply = PendingReply(now);
        }
        if (w.requests.isEmpty || (crid != null && w.requests.contains(crid))) w.noteSeq(seq);
      case AiDelivery.sending || AiDelivery.accepted:
        break;
    }
  }

  /// 이 보내기는 보내지 못했다(실패·전달 불명). 기다리는 보내기가 더 없으면 "연결이 끊겼습니다".
  void _dropRequest(AiRoom r, String crid) {
    final w = r.pendingReply;
    if (w == null || !w.requests.remove(crid)) return;
    if (w.requests.isEmpty) w.end ??= PendingReplyEnd.linkLost;
  }

  /// 사용자가 누른 "같은 요청으로 다시 확인". 같은 clientRequestId 이므로 서버가 이미 받았으면
  /// 쓰지 않고 상태만 돌려준다. 비밀 메시지는 값이 없으므로 할 수 없다.
  void retrySame(AiUserItem item) {
    _requireUnlocked();
    final text = item.text;
    if (!item.mine || item.secret || text == null) {
      throw StateError('cannot resend this message');
    }
    // 서버가 이미 받았다(messageId 또는 기록의 seq 가 있다): 다시 물을 것이 없다.
    if (item.messageId != null || item.seq != null) {
      throw StateError('message is already known to the server');
    }
    if (!item.linkLost && item.state != AiDelivery.sending) {
      throw StateError('message state is known');
    }
    final r = _rooms.values.where((x) => x.items.contains(item)).firstOrNull;
    if (r == null) throw StateError('unknown message');
    _send(
      AiCommands.send(r.roomId, text, clientRequestId: item.clientRequestId),
      _AiPending(MessageTypes.messageSend, r.roomId, item),
    );
    item
      ..linkLost = false
      ..state = AiDelivery.sending;
    _awaitReply(r, item.clientRequestId);
  }

  /// 비밀 입력(`message.send{secret:true}`). [input] 은 성공·실패와 상관없이 비운다. 값은 모델·
  /// 로그에 남지 않는다.
  AiUserItem sendSecret(String roomId, SecretInput input) {
    if (_locked) {
      input.clear();
      throw StateError('app is locked');
    }
    final AiLink l;
    try {
      _requireRoom(roomId);
      l = _requireOnline();
    } on Object {
      input.clear();
      rethrow;
    }
    final value = input.take();
    if (value.isEmpty) throw StateError('empty secret');
    final enc = AiSecretSendFrame.encode(roomId: roomId, value: value);
    final item = AiUserItem(
      clientRequestId: enc.clientRequestId,
      mine: true,
      text: null,
      secret: true,
    )..at = _wallClock();
    _pending[enc.clientRequestId] = _AiPending(
      MessageTypes.messageSend,
      roomId,
      item,
    );
    try {
      l.sendFrame(enc.frame);
    } on Object {
      _pending.remove(enc.clientRequestId);
      rethrow;
    }
    _rooms[roomId]!.add(item);
    _awaitReply(_rooms[roomId]!, item.clientRequestId);
    return item;
  }

  /// 카드에 답할 수 있는가(§11.5): 대기 중, 서버 선택지 있음, 방의 세션·세대가 카드와 같음,
  /// 활성, 만료 전, 진행 중인 답 없음, 연결됨, 잠기지 않음.
  bool answerable(AiApprovalCard c) {
    final r = _rooms[c.roomId];
    final d = c.detected;
    final exp = d.expiresAt;
    return !_locked &&
        online &&
        r != null &&
        c.isPending &&
        d.answerable &&
        d.actionDigest != null &&
        r.state.phase == AiPhase.active &&
        r.state.sessionId != null &&
        r.state.sessionId == d.sessionId &&
        r.state.generation == d.generation &&
        (exp == null || _wallClock().isBefore(exp)) &&
        !(c.flow?.stage.inProgress ?? false) &&
        c.flow?.stage != AiAnswerStage.consumed;
  }

  /// 카드에 보일 상태 (G5). 서버가 아직 `expired` 를 알리지 않았어도(연결 끊김 등) `expiresAt` 이
  /// 지난 대기 카드는 `expired` 로 보인다(답할 수 없음, [answerable] 과 같은 판단). 실제 상태는
  /// 다시 연결한 뒤 기록(replay)으로 온다. 그 밖에는 서버가 알린 상태 그대로다.
  AiInteractionState shownCardState(AiApprovalCard c) {
    final exp = c.detected.expiresAt;
    if (c.isPending && exp != null && !_wallClock().isBefore(exp)) {
      return AiInteractionState.expired;
    }
    return c.state;
  }

  /// 서버가 준 선택지로 답한다. `signOptions` 의 답이면 challenge 를 기다린다.
  void answer(AiApprovalCard card, String optionId) {
    _requireUnlocked();
    if (!answerable(card)) throw StateError('card is not answerable');
    final d = card.detected;
    if (!d.options.any((o) => o.id == optionId)) {
      throw StateError('not an offered option');
    }
    final env = AiCommands.approvalResponse(
      requestId: d.requestId,
      selectedOptionId: optionId,
      actionDigest: d.actionDigest!,
    );
    card.flow = AiAnswerFlow(
      optionId: optionId,
      needsSignature: d.signOptions.contains(optionId),
      responseRequestId: env.clientRequestId!,
      clock: _monotonic,
    );
    try {
      _send(env, _AiPending(MessageTypes.approvalResponse, card.roomId, card));
    } on Object {
      card.flow = null;
      rethrow;
    }
  }

  /// 선택지가 없는(또는 직접 입력하려는) 질문에 글로 답한다.
  void answerText(AiApprovalCard card, String text) {
    _requireUnlocked();
    if (!card.isPending || card.textRequestId != null) {
      throw StateError('card is not waiting');
    }
    final crid = _send(
      AiCommands.interactionText(card.roomId, card.requestId, text),
      _AiPending(MessageTypes.interactionInput, card.roomId, card),
    );
    card.textRequestId = crid;
  }

  /// 받은 challenge 를 사용자가 거절했다(또는 서명 화면이 만료로 닫혔다). 서버로는 아무것도 보내지
  /// 않는다(30초 뒤 만료, 카드는 그대로 대기). 이미 30초가 지났으면 취소가 아니라 만료로 남긴다.
  void cancelSignature(AiApprovalCard card) {
    final f = card.flow;
    if (f == null || f.stage != AiAnswerStage.challenged) return;
    final at = f.challengeReceivedAt;
    final expired = at == null || _monotonic() - at >= AiRoomLimits.challengeTtl;
    f
      ..stage = AiAnswerStage.signFailed
      ..error = expired
          ? SecurityErrorCodes.approvalExpired
          : SecurityErrorCodes.approvalCancelled;
  }

  /// 화면이 보여 준 challenge 에 서명해 보낸다. 서명기는 challenge 의 필드만 받는다(형식 그대로).
  /// 보여 준 뒤([AiAnswerFlow.markShown]) [AiRoomLimits.approvalDwell] 이 지나기 전에는 거부한다
  /// (화면의 버튼 지연과 별개로 모델에서 강제, 단조 시계). 거부해도 challenge 는 그대로 남는다.
  Future<void> confirmSignature(AiApprovalCard card) async {
    _requireUnlocked();
    final f = card.flow;
    final c = f?.challenge;
    if (f == null || c == null || f.stage != AiAnswerStage.challenged) {
      throw StateError('no challenge is waiting');
    }
    if (!f.shown) throw StateError('challenge was not shown');
    final shownAt = f.shownAt;
    if (shownAt == null ||
        _monotonic() - shownAt < AiRoomLimits.approvalDwell) {
      throw StateError('challenge was shown too briefly');
    }
    if (!_stillValid(card, f)) {
      _changed();
      return;
    }
    f.stage = AiAnswerStage.signing;
    _changed();
    final Uint8List sig;
    try {
      sig = await _keys.sign(ApprovalSigningFields.fromChallenge(c));
    } on BridgeSecurityException catch (e) {
      if (f.stage == AiAnswerStage.signing) {
        f
          ..stage = AiAnswerStage.signFailed
          ..error = e.code;
      }
      _changed();
      return;
    }
    if (!identical(card.flow, f) ||
        f.stage != AiAnswerStage.signing ||
        _locked) {
      if (f.stage == AiAnswerStage.signing) {
        f
          ..stage = AiAnswerStage.voided
          ..error = _locked ? 'app.locked' : 'changed';
      }
      _changed();
      return;
    }
    if (!_stillValid(card, f)) {
      _changed();
      return;
    }
    try {
      final env = RoomCommands.approvalSign(c.challengeId, sig);
      f
        ..signRequestId = env.clientRequestId
        ..stage = AiAnswerStage.signSent;
      _send(env, _AiPending(MessageTypes.approvalSign, card.roomId, card));
    } on Object {
      f
        ..stage = AiAnswerStage.refused
        ..error = 'send';
    }
    _changed();
  }

  bool _stillValid(AiApprovalCard card, AiAnswerFlow f) {
    final at = f.challengeReceivedAt;
    if (at == null || _monotonic() - at >= AiRoomLimits.challengeTtl) {
      f
        ..stage = AiAnswerStage.signFailed
        ..error = SecurityErrorCodes.approvalExpired;
      return false;
    }
    final r = _rooms[card.roomId];
    final c = f.challenge!;
    final ok =
        online &&
        r != null &&
        card.isPending &&
        r.state.phase == AiPhase.active &&
        r.state.sessionId == c.sessionId &&
        r.state.generation == c.generation;
    if (!ok) {
      f
        ..stage = AiAnswerStage.voided
        ..error = 'changed';
    }
    return ok;
  }

  /// Bridge 에 저장된 이 방의 기록을 지운다(`history.clear`, H3). 화면이 사용자 확인을 받은 뒤에만
  /// 부른다. 실행 중인 방은 서버가 거절한다(`command.illegal_state`). 지워지면 모든 기기에
  /// `room.history_cleared` 가 와서 항목이 비워진다. 다시 보내거나 다시 실행하는 것은 없다.
  void clearHistory(String roomId) {
    _requireUnlocked();
    final r = _requireRoom(roomId);
    if (r.clearRequestId != null) throw StateError('clear is in progress');
    r.lastError = null;
    r.clearRequestId = _send(
      AiCommands.historyClear(roomId),
      _AiPending(MessageTypes.historyClear, roomId),
    );
  }

  /// 이 기기 메모리에 있는 대화 내용을 지운다(H5, AI-D14: 캐시는 메모리에만). [roomId] 가 없으면
  /// 모든 방. 서버 기록은 남으며 "이전 기록 불러오기"로 다시 받을 수 있다. 진행 중인 답 흐름은
  /// 카드와 함께 버린다(서명하지 않는다). 잠긴 동안에도 할 수 있다(줄이는 동작).
  void clearLocal({String? roomId}) {
    for (final r in _rooms.values) {
      if (roomId != null && r.roomId != roomId) continue;
      for (final c in r.cards) {
        _voidFlow(c, 'cleared');
      }
      _pageQueue.remove(r.roomId);
      r
        ..clearLocal()
        ..pageRequestId = null;
    }
  }

  /// 오래된 기록 한 페이지(`beforeSeq` = 가장 오래된 항목). 메모리 상한에 닿으면 부르지 않는다.
  bool loadOlder(String roomId) {
    _requireUnlocked();
    final r = _requireRoom(roomId);
    if (!r.canLoadOlder) return false;
    _requestPage(r, r.oldestSeq);
    return true;
  }

  void _requestPage(AiRoom r, int? beforeSeq) {
    if (!online || !supported) return;
    r.pageRequestId = _send(
      AiCommands.historyPage(r.roomId, beforeSeq: beforeSeq),
      _AiPending(MessageTypes.historyPage, r.roomId),
    );
  }

  // ------------------------------------------------------------ apply

  AiRoom _ensure(AiRoomState s) {
    final existing = _rooms[s.roomId];
    if (existing != null) return existing;
    final r = AiRoom(s);
    _rooms[s.roomId] = r;
    if (_unknownRoomDrops.remove(s.roomId)) {
      _enqueuePage(s.roomId);
      _pumpPages();
    }
    return r;
  }

  /// 방 항목을 모두 지운다. 진행 중이던 답 흐름은 카드와 함께 사라지므로 먼저 버린다(고아 방지).
  void _clearRoom(AiRoom r, String why) {
    for (final c in r.cards) {
      _voidFlow(c, why);
    }
    r.clearItems();
  }

  void _applyState(AiRoom r, AiRoomState s) {
    final old = r.state;
    r.state = s;
    // 멈췄거나 중단됐다: 답 없이 기다림이 끝난다.
    if (!s.phase.isCreating && s.phase != AiPhase.active) {
      r.pendingReply?.end ??= PendingReplyEnd.stopped;
    }
    final h = s.historyUnavailable;
    if (h != null) r.historyBlocked = h;
    if (old.generation != s.generation || old.sessionId != s.sessionId) {
      _dropDelta(r);
      r.screen.clear();
      for (final c in r.cards) {
        _voidFlow(c, 'changed');
      }
    }
  }

  void _onRoomState(AiRoomState s, String? crid, int? seq) {
    final p = _take(crid, const {
      MessageTypes.roomCreate,
      MessageTypes.roomReady,
      MessageTypes.roomStart,
      MessageTypes.roomStop,
      MessageTypes.messageKey,
      MessageTypes.roomResize,
      MessageTypes.leaseAcquire,
      MessageTypes.leaseRelease,
      MessageTypes.interactionInput,
    });
    if (p?.type == MessageTypes.roomCreate) createdRoomId = s.roomId;
    final known = _rooms[s.roomId];
    final last = known?.stateSeq;
    // 이미 더 새로운 상태를 반영했다(replay 가 뒤늦게 옛 상태를 보냄): 덮지 않는다.
    if (seq != null && last != null && seq <= last) return;
    final r = _ensure(s);
    _applyState(r, s);
    if (seq != null) r.stateSeq = seq;
  }

  void _onCreateFailed(AiCreateFailed f, String? crid) {
    final p = _take(crid, const {
      MessageTypes.roomCreate,
      MessageTypes.roomReady,
      MessageTypes.roomStart,
    });
    if (p?.type == MessageTypes.roomCreate) {
      createError = f.code;
      lastCreateFailure = f;
    }
    final r = _rooms[f.roomId];
    if (r == null) return;
    if (r.state.phase.isCreating && p?.type == MessageTypes.roomCreate) {
      // 만들다 실패한 방은 남지 않는다.
      _rooms.remove(f.roomId);
      return;
    }
    if (!_locked) {
      r.add(
        AiNoticeItem('room.create.failed', detail: f.code, number: f.exitCode),
      );
    }
  }

  void _onAccepted(AiRoom r, AiMessageAccepted a, String? crid) {
    final p = _take(crid, const {MessageTypes.messageSend});
    final ref = p?.ref;
    final item = ref is AiUserItem
        ? ref
        : (crid == null ? null : r.userByRequest(crid));
    if (item == null) return;
    item
      ..messageId = a.messageId
      ..state = AiDelivery.of(a.state)
      ..reason = a.reason
      ..duplicate = a.duplicate
      ..linkLost = false;
    final w = r.pendingReply;
    if (w != null && w.requests.contains(item.clientRequestId)) {
      if (item.state == AiDelivery.failed || item.state == AiDelivery.deliveryUnknown) {
        _dropRequest(r, item.clientRequestId);
      } else {
        w.acknowledged = true;
      }
    }
  }

  void _dropDelta(AiRoom r) {
    final d = r.openDelta;
    if (d != null) r.remove(d);
    r.openDelta = null;
  }

  void _onDelta(AiRoom r, AiMessageDelta d, DateTime at) {
    if (d.generation != r.state.generation) return;
    var open = r.openDelta;
    if (open != null && open.messageId != d.messageId) {
      _dropDelta(r);
      open = null;
    }
    if (open == null) {
      // 최종본이 이미 왔다(늦게 온 delta).
      if (r.outputByMessage(d.messageId) != null) return;
      open = AiOutputItem(
        messageId: d.messageId,
        generation: d.generation,
        text: '',
      )..at = at;
      r
        ..add(open)
        ..openDelta = open;
    }
    open.applyDelta(d);
    r.recount();
  }

  void _onScreen(AiRoom r, AiScreenSnapshot s) {
    final v = r.screen;
    if (s.generation != v.generation) {
      v
        ..clear()
        ..generation = s.generation;
    } else if (s.rev <= v.rev) {
      return;
    }
    v
      ..rev = s.rev
      ..cursorRow = s.cursorRow
      ..cursorCol = s.cursorCol
      ..alt = s.alt;
    for (final row in s.rows) {
      v.rows[row.index] = row;
    }
  }

  void _onStreamGap(AiRoom r, AiStreamGap g) {
    if (g.outputLimit) {
      final open = r.openDelta;
      if (open != null && g.messageIds.contains(open.messageId)) _dropDelta(r);
      r.add(AiGapItem(AiGapKind.output, count: g.droppedBytes));
    } else {
      r.add(AiGapItem(AiGapKind.interaction, count: g.droppedCount));
    }
  }

  void _onApprovalResolved(AiRoom r, AiApprovalResolved a, String? crid) {
    _take(crid, const {
      MessageTypes.approvalResponse,
      MessageTypes.approvalSign,
    });
    final c = r.card(a.requestId);
    if (c == null) return;
    final f = c.flow;
    if (f != null &&
        f.optionId == a.optionId &&
        (f.responseRequestId == crid || f.signRequestId == crid)) {
      f.stage = AiAnswerStage.consumed;
    }
    c.consumedOptionId = a.optionId;
  }

  void _voidFlow(AiApprovalCard c, String why) {
    final f = c.flow;
    if (f != null && f.stage.inProgress) {
      f
        ..stage = AiAnswerStage.voided
        ..error = why;
    }
  }

  /// 영속 이벤트(live·replay·snapshot·page). [live] 가 false 면 기록 재생이다.
  void _applyPersisted(
    AiRoom r,
    AiPayload p,
    int? seq, {
    required bool live,
    DateTime? at,
  }) {
    switch (p) {
      case AiRoomState():
        if (live) _applyState(r, p);
      case AiMessageUser():
        final local = p.deviceId == _deviceId
            ? r.userByRequest(p.clientRequestId)
            : null;
        if (local != null && local.seq == null) {
          r.remove(local);
          local
            ..messageId = p.messageId
            ..seq = seq
            ..at = at ?? local.at;
          if (local.state == AiDelivery.sending) {
            local.state = AiDelivery.accepted;
          }
          r.add(local);
          final w = r.pendingReply;
          if (live && w != null && w.requests.contains(local.clientRequestId)) w.noteSeq(seq);
        } else if (local == null) {
          r.add(
            AiUserItem(
              clientRequestId: p.clientRequestId,
              mine: p.deviceId == _deviceId,
              text: p.text,
              secret: p.redacted,
              messageId: p.messageId,
              state: AiDelivery.accepted,
            )
              ..seq = seq
              ..at = at,
          );
        }
      case AiMessageDelivery():
        final i = r.userByMessage(p.messageId);
        if (i != null) {
          i
            ..state = AiDelivery.of(p.state)
            ..reason = p.reason
            ..linkLost = false;
        }
        if (live) _onDeliveryWait(r, i, AiDelivery.of(p.state), seq);
      case AiMessageOutput():
        // 보낸 뒤의 다음 출력(화면 카드 포함)이 답이다: 기다림 말풍선을 이것이 대신한다.
        if (live && (r.pendingReply?.answeredBy(seq) ?? false)) r.pendingReply = null;
        final open = r.openDelta;
        if (open != null && open.messageId == p.messageId) {
          r.remove(open);
          r.add(
            open
              ..seq = seq
              ..at = at ?? open.at
              ..applyFinal(p),
          );
        } else {
          if (open != null) _dropDelta(r);
          final existing = r.outputByMessage(p.messageId);
          if (existing != null) {
            existing.applyFinal(p);
            r.recount();
          } else {
            r.add(
              AiOutputItem(
                  messageId: p.messageId,
                  generation: p.generation,
                  text: '',
                )
                ..seq = seq
                ..at = at
                ..applyFinal(p),
            );
          }
        }
      case AiInteractionDetected():
        if (r.card(p.requestId) == null) {
          r.add(
            AiApprovalCard(p)
              ..seq = seq
              ..at = at,
          );
        }
        // CLI 가 답 대신 확인을 묻는다: 기다림 대신 입력창 위 카드가 보인다.
        if (live) r.pendingReply = null;
      case AiInteractionResolved():
        final c = r.card(p.requestId);
        if (c == null) return;
        c
          ..state = p.state
          ..reason = p.reason;
        if (c.textRequestId != null && p.state.isFinal) c.textRequestId = null;
        if (p.state == AiInteractionState.consumed) {
          c
            ..consumedOptionId = p.optionId
            ..consumedByDeviceId = p.deviceId;
          final f = c.flow;
          if (f != null && f.stage.inProgress) {
            final mineAnswer =
                p.deviceId == _deviceId && p.optionId == f.optionId;
            if (mineAnswer) {
              f.stage = AiAnswerStage.consumed;
            } else {
              _voidFlow(c, 'answered');
            }
          }
        } else if (p.state != AiInteractionState.pending) {
          _voidFlow(c, p.reason ?? p.state.wire);
        }
      case AiSessionEnded():
        _dropDelta(r);
        if (live) r.pendingReply?.end ??= PendingReplyEnd.stopped;
        for (final c in r.cards) {
          _voidFlow(c, 'session.ended');
        }
        r.add(
          AiNoticeItem('session.ended.${p.reason.wire}', number: p.exitCode)
            ..seq = seq
            ..at = at,
        );
      case AiHistoryCleared():
        _clearRoom(r, 'history.cleared');
        r.hasOlder = false;
        r.add(
          AiNoticeItem('history.cleared')
            ..seq = seq
            ..at = at,
        );
      default:
        break;
    }
  }

  // ------------------------------------------------------------ sync

  void _onSnapshot(AiSyncSnapshot s, String? crid) {
    if (crid == null || crid != sync.inFlight) return;
    if (s.groups.isNotEmpty) {
      // AI 단체방 lane 의 승인 카드는 기록에서 복원하지 않는다: 서버가 `sync.complete` 뒤 아직
      // 열린 카드를 다시 보낸다(PROTOCOL §12.1). 그 사이 답이 난 카드가 남지 않게, 진행 중인 답이
      // 없는 대기 카드는 여기서 버린다(다시 오면 `requestId` 로 한 장만 다시 생긴다).
      for (final id in _lanes) {
        final r = _rooms[id];
        if (r == null) continue;
        for (final c in [...r.cards]) {
          if (c.isPending && c.flow == null) r.remove(c);
        }
      }
    }
    for (final room in s.rooms) {
      // snapshot 이 최근 기록을 담으므로 따로 페이지를 받을 필요가 없다.
      _unknownRoomDrops.remove(room.roomId);
      _pageQueue.remove(room.roomId);
      final r = _ensure(room.state);
      _applyState(r, room.state);
      // 이 state 는 W 시점의 것이다.
      if ((r.stateSeq ?? 0) < s.sequence) r.stateSeq = s.sequence;
      _snapshotRooms?.add(room.roomId);
      if (_locked) {
        r.clearSensitive();
        continue;
      }
      // 아직 서버 기록에 없는 이 기기의 보내는 중 메시지만 남긴다.
      final keep = [
        for (final i in r.items)
          if (i is AiUserItem && i.mine && i.seq == null && !i.state.isTerminal)
            i,
      ];
      _clearRoom(r, 'resync');
      _applyHistory(r, room.events, room.skippedAt);
      for (final i in keep) {
        if (r.userByRequest(i.clientRequestId) == null) r.add(i);
      }
      r
        ..hasOlder = room.more
        ..history = room.history;
      if (room.history != 'ok') {
        r.items.insert(0, AiGapItem(AiGapKind.history));
        r.recount();
      }
    }
  }

  void _onSyncComplete(AiSyncComplete c, String? crid) {
    _take(crid, const {MessageTypes.syncRequest});
    final res = sync.complete(c, crid);
    if (res == null) return;
    _syncTimeout?.cancel();
    _syncTimeout = null;
    final snap = _snapshotRooms;
    _snapshotRooms = null;
    if (res.epochChanged) {
      // 기록이 새로 만들어졌다: 스냅샷을 받지 못한 방의 옛 항목은 버린다.
      for (final r in _rooms.values) {
        if (snap != null && snap.contains(r.roomId)) continue;
        _clearRoom(r, 'resync');
        r
          ..stateSeq = null
          ..hasOlder = false
          ..add(AiGapItem(AiGapKind.history));
      }
    }
    if (c.hasEpochField) {
      for (final r in _rooms.values) {
        r.historyBlocked = c.historyUnavailable.contains(r.roomId);
      }
    }
    _onSyncCompleted?.call();
    if (res.resync) _scheduleSync();
    _pumpPages();
  }

  void _onPage(AiHistoryPageResult p, String? crid) {
    _take(crid, const {MessageTypes.historyPage});
    final r = _rooms[p.roomId];
    if (r == null || crid == null || r.pageRequestId != crid) return;
    r.pageRequestId = null;
    if (_locked) return;
    final tmp = AiRoom(r.state);
    _applyHistory(tmp, p.events, p.skippedAt, skip: r.knowsSeq);
    // prepend 가 상한 때문에 버리면 hasOlder 를 다시 true 로 둔다.
    r
      ..hasOlder = p.more
      ..prepend(tmp.items);
    _pumpPages();
  }

  /// 기록 이벤트를 순서대로 적용하고, 해석하지 못해 건너뛴 자리([skippedAt])에 끊김을 둔다.
  void _applyHistory(
    AiRoom r,
    List<AiHistoryEvent> events,
    List<int> skippedAt, {
    bool Function(int seq)? skip,
  }) {
    var k = 0;
    for (var i = 0; i <= events.length; i++) {
      var gap = false;
      while (k < skippedAt.length && skippedAt[k] <= i) {
        gap = true;
        k++;
      }
      if (gap) _markHistoryGap(r);
      if (i == events.length) break;
      final e = events[i];
      if (skip != null && skip(e.seq)) continue;
      _applyPersisted(r, e.payload, e.seq, live: false, at: e.timestamp);
    }
  }
}
