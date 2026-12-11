// AI Talk 단체방 기록 (PROTOCOL.md §12 의 기록 절, daemon G7). **형식은 이 파일 한 곳에만 있다**:
// 와이어 이름이 바뀌면 [TalkHistoryWire] 와 아래 두 파서만 고친다.
//
// 지금 가정한 형식(daemon 의 §12 본문이 나오면 맞춘다):
// - 요청: `history.page{roomId:<group>, beforeSeq?(>=1), limit(1..50)}`.
// - 답: `history.page.result{v?:1, roomId:<group>, events:[…새것부터…], hasMore}`.
//   §11 의 답은 `more` 를 쓰므로 `hasMore` 가 있으면 단체방 페이지로 본다([TalkHistoryWire.isGroupPage]).
// - snapshot: `sync.snapshot.rooms[]` 의 항목 중 `state.kind == "ai_group"` 인 것 =
//   `{roomId, state:<단체방 room.state>, events:[…오래된 것부터, ≤ 50…], more, history}`.
// - 기록 이벤트 하나: §11 과 같은 `{seq, type, timestamp, payload}`. payload 는 실시간과 같은 단체방
//   형식(단체방 `message.user`(routing)·`message.delivery`(groupMessageId)·lane 이벤트(groupId·
//   agentId·turn)). 해석하지 못한 이벤트·다른 방의 이벤트는 건너뛰고 [TalkHistoryPage.skipped] 로 센다.
part of 'ai_talk.dart';

abstract final class TalkHistoryWire {
  /// 한 페이지 최대(요청 limit 과 답의 events 수).
  static const int maxLimit = 50;

  /// snapshot 의 단체방 이벤트 최대.
  static const int maxSnapshotEvents = 50;

  static const String hasMoreKey = 'hasMore';

  /// `history.page.result` 가 단체방 형식인가(§11 은 `more`).
  static bool isGroupPage(Map<String, Object?> p) => p.containsKey(hasMoreKey);

  static Envelope request(String roomId, {int? beforeSeq, int limit = maxLimit}) {
    if (!isProtocolId(roomId)) {
      throw const ProtocolException.invalid('roomId must be a protocol identifier');
    }
    if (limit < 1 || limit > maxLimit) {
      throw const ProtocolException.invalid('limit must be 1..50');
    }
    if (beforeSeq != null && beforeSeq < 1) {
      throw const ProtocolException.invalid('beforeSeq must be >= 1');
    }
    return Envelope.command(
      type: MessageTypes.historyPage,
      payload: {'roomId': roomId, 'beforeSeq': ?beforeSeq, 'limit': limit},
    );
  }
}

/// 기록 속 단체방 이벤트 하나.
class TalkHistoryEvent {
  const TalkHistoryEvent(this.seq, this.type, this.timestamp, this.payload);
  final int seq;
  final String type;
  final DateTime timestamp;

  /// [TalkUserMessage], [TalkDelivery], [TalkLaneEvent] 또는 [TalkGroupState].
  final TalkPayload payload;
}

/// 단체방 기록에 올 수 있는 type: §11 영속 type + 작업·스케줄(§13).
final Set<String> _talkHistoryTypes = {
  ...aiPersistedTypes,
  ...talkOrchPersistedTypes,
  ...talkGroupPersistedTypes,
};

bool _belongsTo(TalkPayload p, String groupId) => switch (p) {
  TalkUserMessage() ||
  TalkDelivery() ||
  TalkGroupState() ||
  TalkRelayStep() ||
  TalkExchange() =>
    p.roomId == groupId,
  // 작업·스케줄 이벤트(§13). 요청 기기에만 오는 답(`schedule.list.result`, 작업 서명 확인)은 기록에
  // 없다.
  TalkScheduleList() || TalkOrchApprovalConsumed() => false,
  TalkOrchPayload() => p.roomId == groupId,
  TalkLaneEvent() => p.groupId == groupId,
  _ => false,
};

({List<TalkHistoryEvent> events, int skipped}) _talkHistoryEvents(
  StrictJsonReader r,
  String ctx,
  String groupId,
  int maxLength, {
  required bool newestFirst,
}) {
  final raw = r.list('events', maxLength: maxLength);
  final out = <TalkHistoryEvent>[];
  var skipped = 0;
  int? last;
  for (var i = 0; i < raw.length; i++) {
    try {
      final m = raw[i];
      if (m is! Map<String, Object?>) {
        throw ProtocolException.invalid('$ctx.events[$i] must be an object');
      }
      final e = _reader(m, '$ctx.events', const {
        'seq',
        'type',
        'timestamp',
        'payload',
      }, versioned: false);
      final seq = e.integer('seq', min: 1);
      if (last != null && (newestFirst ? seq >= last : seq <= last)) {
        throw ProtocolException.invalid('$ctx.events: seq order');
      }
      last = seq;
      final type = e.oneOf('type', _talkHistoryTypes);
      final payload = decodeTalkFrame(type, e.object('payload'));
      if (payload == null || !_belongsTo(payload, groupId)) {
        throw ProtocolException.invalid('$ctx.events[$i]: not this group');
      }
      out.add(TalkHistoryEvent(seq, type, e.timestamp('timestamp'), payload));
    } on ProtocolException {
      skipped++;
    }
  }
  return (events: List.unmodifiable(out), skipped: skipped);
}

/// 단체방 `history.page.result` (요청 기기에만). [events] 는 받은 순서(새것부터).
class TalkHistoryPage extends TalkPayload {
  const TalkHistoryPage({
    required this.roomId,
    required this.events,
    required this.hasMore,
    this.skipped = 0,
  });

  @override
  final String roomId;
  final List<TalkHistoryEvent> events;

  /// 이보다 오래된 기록이 더 있다.
  final bool hasMore;

  /// 해석하지 못해 건너뛴 이벤트 수(화면은 끊김 표시).
  final int skipped;

  static TalkHistoryPage fromPayload(Map<String, Object?> p) {
    final r = StrictJsonReader(p, 'history.page.result(group)', const {
      'v',
      'roomId',
      'events',
      TalkHistoryWire.hasMoreKey,
    }, allowNull: false);
    if (r.has('v')) r.exactInteger('v', TalkLimits.eventVersion);
    final roomId = r.protocolId('roomId');
    final h = _talkHistoryEvents(
      r,
      'history.page.result',
      roomId,
      TalkHistoryWire.maxLimit,
      newestFirst: true,
    );
    return TalkHistoryPage(
      roomId: roomId,
      events: h.events,
      hasMore: r.boolean(TalkHistoryWire.hasMoreKey),
      skipped: h.skipped,
    );
  }

  @override
  String toString() => 'TalkHistoryPage(${events.length}, more: $hasMore)';
}

/// `sync.snapshot` 의 단체방 항목. [events] 는 오래된 것부터.
class TalkSnapshotRoom {
  const TalkSnapshotRoom({
    required this.roomId,
    required this.state,
    required this.events,
    required this.more,
    required this.history,
    this.skipped = 0,
  });

  final String roomId;
  final TalkGroupState state;
  final List<TalkHistoryEvent> events;

  /// 이보다 오래된 기록이 있다([TalkHistoryPage] 로 받는다).
  final bool more;

  /// `ok` / `damaged` / `unavailable`.
  final String history;
  final int skipped;

  static TalkSnapshotRoom fromEntry(Map<String, Object?> m) {
    final x = _reader(m, 'sync.snapshot.rooms(ai_group)', const {
      'roomId',
      'state',
      'events',
      'more',
      'history',
    }, versioned: false);
    final roomId = x.protocolId('roomId');
    final state = TalkGroupState.fromPayload(x.object('state'));
    if (state.roomId != roomId) {
      throw const ProtocolException.invalid('sync.snapshot.rooms: bad roomId');
    }
    final h = _talkHistoryEvents(
      x,
      'sync.snapshot(ai_group)',
      roomId,
      TalkHistoryWire.maxSnapshotEvents,
      newestFirst: false,
    );
    return TalkSnapshotRoom(
      roomId: roomId,
      state: state,
      events: h.events,
      more: x.boolean('more'),
      history: aiSnapshotHistory(x),
      skipped: h.skipped,
    );
  }
}
