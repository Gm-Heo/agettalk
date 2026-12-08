/// AI 방 기록의 재개 지점(hwm)과 `historyEpoch` (PROTOCOL.md §11.4, S7 리뷰 "클라이언트 규칙").
/// 메모리에만 있다(설계 §7: 오프라인 기록 캐시 없음).
///
/// 규칙:
/// - **hwm 은 `sync.complete.sequence` 로만 바꾼다.** live 이벤트의 seq 는 연결마다 연속이 아니므로
///   (다른 방·`view` 없는 방의 seq 가 빠진다) live seq 로 hwm 을 올리거나 빈 구간을 추정하지 않는다.
///   `hello.sequence`·`sync.snapshot.sequence` 도 hwm 이 아니다.
/// - 재접속하면 `(historyEpoch, hwm)` 으로 `sync.request` 를 보낸다. epoch 를 모르거나 다르면 서버는
///   snapshot 으로 답한다.
/// - `sync.gap{from, to}` 를 받으면 `min(hwm, from-1)` 부터 다시 요청한다. 이미 진행 중인 요청이
///   있으면 그 `sync.complete` 뒤에 [to] 가 그 W 보다 클 때만 다시 요청한다(W 이하는 그 replay 에
///   들어 있었다).
/// - seq 가 hwm 이하인 이벤트는 버린다. 단 hwm 이 지금 연결의 epoch 와 다른 epoch 의 것이면
///   (기록이 새로 만들어져 seq 가 다시 작아질 수 있다) 버리지 않는다.
/// - hwm 위에서 이미 적용한 seq 는 기억해 두고 같은 seq 를 다시 적용하지 않는다(재접속 replay 가
///   live 로 받은 이벤트를 다시 보낼 수 있다). 기억은 [maxSeen] 개까지.
/// - **다시 요청하는 속도(S10 리뷰):** 자동 요청(gap·resync·실패 뒤)은 앞 요청을 보낸 때부터
///   [minInterval] 뒤에만, 실패가 이어지면 `minInterval × 2^실패수`(최대 [maxBackoff]) 뒤에만
///   보낸다([delayBeforeNext]). 요청이 [requestTimeout] 안에 끝나지 않으면 실패로 본다.
///   실패 상태에서 오는 gap 은 바로 요청하지 않고 이 간격을 따른다. 성공(`sync.complete`)하면
///   실패 수를 0으로 되돌린다.
library;

import 'dart:collection';
import 'dart:math' as math;

import '../protocol/ai_rooms.dart';

enum SyncPhase {
  /// 요청할 것이 없다(또는 아직 연결 전).
  idle,

  /// `sync.request` 를 보냈고 `sync.complete` 를 기다린다.
  requested,

  /// 서버가 오류로 끝냈다(`history.unavailable`·`rate.limited` 등). 나중에 다시 요청한다.
  failed,
}

/// `sync.complete` 를 적용한 결과.
class SyncCompletion {
  const SyncCompletion({required this.epochChanged, required this.resync});

  /// epoch 가 바뀌었다: 이번 sync 에서 snapshot 을 받지 못한 방의 로컬 항목은 옛 기록이다.
  final bool epochChanged;

  /// 진행 중에 받은 `sync.gap` 이 이번 replay 범위 밖이라 다시 요청해야 한다.
  final bool resync;
}

class SyncCursor {
  static const int maxSeen = 8192;

  /// 자동 요청 사이의 최소 간격.
  static const Duration minInterval = Duration(seconds: 1);

  /// 실패가 이어질 때 간격의 상한.
  static const Duration maxBackoff = Duration(seconds: 60);

  /// `sync.complete`(또는 오류)를 기다리는 시간. 넘으면 실패(`timeout`)로 본다.
  static const Duration requestTimeout = Duration(seconds: 20);

  /// 연속 실패 수(`sync.complete` 를 받으면 0).
  int failures = 0;

  /// 마지막 요청을 보낸 단조 시각.
  Duration? lastRequestAt;

  /// 자동 요청을 보내기 전에 기다려야 하는 시간(0이면 지금 보내도 된다).
  Duration delayBeforeNext(Duration now) {
    final last = lastRequestAt;
    if (last == null) return Duration.zero;
    var gap = minInterval;
    for (var i = 0; i < failures && gap < maxBackoff; i++) {
      gap *= 2;
    }
    if (gap > maxBackoff) gap = maxBackoff;
    final wait = last + gap - now;
    return wait.isNegative ? Duration.zero : wait;
  }

  String? _epoch;
  int _hwm = 0;

  /// 이 연결의 `hello.historyEpoch`. hwm 으로 버릴지 판단할 때 쓴다.
  String? _connectionEpoch;
  bool _connected = false;

  SyncPhase phase = SyncPhase.idle;
  String? inFlight;
  int? _gapFrom;
  int? _gapTo;

  /// 마지막 요청의 오류 코드(표시용).
  String? lastError;

  final SplayTreeSet<int> _seen = SplayTreeSet();

  /// 재개 지점. `sync.complete` 에서만 바뀐다.
  int get hwm => _hwm;
  String? get epoch => _epoch;

  /// 한 번이라도 `sync.complete` 를 받았다.
  bool get hasCompleted => _completed;
  bool _completed = false;

  /// 새 연결: 진행 중이던 요청과 기다리던 gap 은 그 연결과 함께 끝난다(새 요청이 hwm 뒤를 모두 덮는다).
  void onConnected(String? helloEpoch) {
    _connected = true;
    _connectionEpoch = helloEpoch;
    phase = SyncPhase.idle;
    inFlight = null;
    _gapFrom = null;
    _gapTo = null;
    lastError = null;
  }

  void onDisconnected() {
    _connected = false;
    phase = SyncPhase.idle;
    inFlight = null;
    _gapFrom = null;
    _gapTo = null;
  }

  /// 보낼 `sync.request` 의 값. 진행 중에 받은 gap 이 있으면 그 앞부터.
  ({int afterSequence, String? historyEpoch}) nextRequest() {
    var after = _hwm;
    final from = _gapFrom;
    if (from != null) after = math.min(after, math.max(0, from - 1));
    return (afterSequence: after, historyEpoch: _epoch);
  }

  void begin(String clientRequestId, {Duration? at}) {
    phase = SyncPhase.requested;
    inFlight = clientRequestId;
    _gapFrom = null;
    _gapTo = null;
    lastError = null;
    if (at != null) lastRequestAt = at;
  }

  void failed(String code) {
    phase = SyncPhase.failed;
    inFlight = null;
    lastError = code;
    failures++;
  }

  /// seq 있는 이벤트를 적용해도 되는가. 되면 기억한다. seq 가 없는(비영속) 이벤트는 언제나 된다.
  bool accept(int? seq) {
    if (seq == null) return true;
    final sameEpoch = _epoch != null && _epoch == _connectionEpoch;
    if (sameEpoch && seq <= _hwm) return false;
    if (!_seen.add(seq)) return false;
    while (_seen.length > maxSeen) {
      _seen.remove(_seen.first);
    }
    return true;
  }

  /// `sync.gap`. 지금 요청을 보내야 하면 true(진행 중인 요청이 없을 때).
  bool onGap(AiSyncGap g) {
    _gapFrom = _gapFrom == null
        ? g.fromSequence
        : math.min(_gapFrom!, g.fromSequence);
    _gapTo = _gapTo == null ? g.toSequence : math.max(_gapTo!, g.toSequence);
    return _connected && phase != SyncPhase.requested;
  }

  /// `sync.complete`. [clientRequestId] 가 진행 중인 요청의 답이 아니면 null(무시).
  SyncCompletion? complete(AiSyncComplete c, String? clientRequestId) {
    if (phase != SyncPhase.requested || clientRequestId != inFlight) {
      return null;
    }
    final newEpoch = c.historyEpoch;
    final changed = _completed && newEpoch != _epoch;
    _hwm = c.sequence;
    _epoch = newEpoch;
    _connectionEpoch = newEpoch;
    _completed = true;
    phase = SyncPhase.idle;
    inFlight = null;
    failures = 0;
    if (changed) {
      _seen.clear();
    } else {
      _seen.removeWhere((s) => s <= _hwm);
    }
    final to = _gapTo;
    final resync = to != null && to > c.sequence;
    if (!resync) {
      _gapFrom = null;
      _gapTo = null;
    }
    return SyncCompletion(epochChanged: changed, resync: resync);
  }

  @override
  String toString() => 'SyncCursor(hwm $_hwm, ${phase.name})';
}
