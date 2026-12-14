/// AI CLI 방 하나의 화면 모델 (설계 ai-cli-rooms §7, PROTOCOL.md §11). 메모리에만 있다.
///
/// 대화 항목([AiItem]): 사용자 메시지(전달 상태) · CLI 출력 블록 · 승인 카드 · 시스템 안내 ·
/// 끊김 표시. 원격 텍스트는 모두 **일반 문자열 데이터**로만 담는다: 이 모델은 그 내용으로 명령이나
/// 화면 동작을 만들지 않으며 어떤 `toString` 도 본문을 보여 주지 않는다.
library;

import '../protocol/ai_rooms.dart';
import '../protocol/json_guard.dart';
import '../protocol/rooms.dart' show ApprovalChallenge;
import 'pending_reply.dart';

/// `verificationLevel: "detected"` 카드에 언제나 함께 보여 주는 문구(§11.5, SEC-APPR-06).
const String aiDetectedNotice =
    '화면에서 감지한 질문이며 Bridge는 CLI가 승인 없이 하는 일을 막을 수 없음';

/// 방마다의 메모리 상한.
abstract final class AiRoomLimits {
  /// 화면에 두는 항목 수. 넘으면 오래된 것부터 버린다(다시 `history.page` 로 볼 수 있다).
  static const int maxItems = 500;

  /// 항목 본문의 UTF-8 바이트 합 상한.
  static const int maxBytes = 4 * 1024 * 1024;

  /// 이전 기록 불러오기로 늘릴 수 있는 항목 수의 상한(= [maxItems]). 넘으면 더 부르지 않는다.
  static const int maxPagedItems = maxItems;

  /// 열린 delta 블록 하나의 상한. 넘으면 블록을 `broken` 으로 두고 최종본을 기다린다.
  static const int maxDeltaBytes = 64 * 1024;

  /// `approval.challenge` 를 받은 뒤 서명할 수 있는 시간 (§10.3 TTL 30초).
  static const Duration challengeTtl = Duration(seconds: 30);

  /// 서명 대상을 보여 준 뒤([AiAnswerFlow.markShown]) 서명을 받기까지의 최소 시간. 화면의
  /// `kApprovalDwell`(lib/ui/widgets/approval_sheet.dart)과 같은 값이며, 컨트롤러가 모델 수준에서
  /// 다시 강제한다([AiRoomsController.confirmSignature]).
  static const Duration approvalDwell = Duration(seconds: 1);
}

sealed class AiItem {
  AiItem();

  /// 기록의 seq (영속 이벤트에서 온 항목). 로컬 항목·비영속 이벤트는 null.
  int? seq;

  /// 보낸(이 기기) 또는 받은(서버 이벤트·기록의 timestamp) 시각. 표시용, 모르면 null.
  DateTime? at;

  /// 메모리 상한 계산용 대략적인 바이트.
  int get approxBytes;
}

/// 사용자 메시지의 전달 상태. [sending] 은 로컬 상태(`message.accepted` 전).
enum AiDelivery {
  sending,
  accepted,
  queued,
  sent,
  failed,
  deliveryUnknown;

  static AiDelivery of(AiMessageState s) => switch (s) {
    AiMessageState.accepted => accepted,
    AiMessageState.queued => queued,
    AiMessageState.sent => sent,
    AiMessageState.failed => failed,
    AiMessageState.deliveryUnknown => deliveryUnknown,
  };

  bool get isTerminal =>
      this == sent || this == failed || this == deliveryUnknown;
}

class AiUserItem extends AiItem {
  AiUserItem({
    required this.clientRequestId,
    required this.mine,
    required String? text,
    required this.secret,
    this.messageId,
    this.state = AiDelivery.sending,
  }) : _content = text;

  /// 이 기기가 보낸 메시지의 요청 ID (다른 기기의 메시지도 서버가 알려 준다).
  final String clientRequestId;
  final bool mine;

  /// 비밀이면 언제나 null(값을 모델에 두지 않는다, `secret_input.dart` 규칙).
  final bool secret;
  String? _content;
  String? get text => _content;
  String? messageId;
  AiDelivery state;
  String? reason;

  /// 응답을 받기 전에 연결이 끊겼다(실제 전달 여부는 다시 연결한 뒤 서버 기록으로 안다).
  /// **자동으로 다시 보내지 않는다.**
  bool linkLost = false;

  /// 서버가 같은 `clientRequestId` 의 기존 상태를 돌려줬다.
  bool duplicate = false;

  /// 사용자가 "재시도"로 같은 글을 새 보내기로 다시 보냈다(새 항목이 따로 생긴다).
  bool retried = false;

  /// 표시할 상태. 연결이 끊겨 답을 못 받은 것은 `delivery_unknown` 으로 보인다.
  AiDelivery get shownState =>
      linkLost && !state.isTerminal ? AiDelivery.deliveryUnknown : state;

  void redact() => _content = null;

  @override
  int get approxBytes =>
      64 + (_content == null ? 0 : utf8ByteLength(_content!));

  @override
  String toString() => 'AiUserItem($clientRequestId, ${state.name})';
}

/// CLI 출력 블록. [isFinal] 이 false 면 delta 로 그리는 임시 블록이며 같은 messageId 의
/// `message.output` 이 오면 그것으로 바뀐다(delta 는 다시 보내지 않는다).
class AiOutputItem extends AiItem {
  AiOutputItem({
    required this.messageId,
    required this.generation,
    required String text,
    this.isFinal = false,
  }) : _content = text;

  final String messageId;
  final int generation;
  String _content;
  String get text => _content;
  bool isFinal;
  String format = 'plain';
  bool lowConfidence = false;
  bool truncated = false;
  bool masked = false;
  bool screen = false;

  /// delta 를 이어 붙일 수 없었다(앞부분을 놓침·상한). 최종본을 기다린다.
  bool broken = false;

  void applyFinal(AiMessageOutput o) {
    _content = o.text;
    isFinal = true;
    broken = false;
    format = o.format;
    lowConfidence = o.lowConfidence;
    truncated = o.truncated;
    masked = o.masked;
    screen = o.screen;
  }

  /// `replaceFrom` 번째 Unicode scalar 부터 바꾼다. 할 수 없으면 [broken].
  void applyDelta(AiMessageDelta d) {
    if (isFinal || broken) return;
    final runes = _content.runes.toList();
    if (d.replaceFrom > runes.length) {
      broken = true;
      return;
    }
    final next = String.fromCharCodes(runes.take(d.replaceFrom)) + d.text;
    if (utf8ByteLength(next) > AiRoomLimits.maxDeltaBytes) {
      broken = true;
      return;
    }
    _content = next;
  }

  void redact() => _content = '';

  @override
  int get approxBytes => 64 + utf8ByteLength(_content);

  @override
  String toString() =>
      'AiOutputItem($messageId, ${isFinal ? 'final' : 'delta'}${broken ? ', broken' : ''})';
}

/// 승인 카드의 답 흐름 (§11.5, AI-D4).
enum AiAnswerStage {
  /// 답하지 않았다(또는 이전 시도가 끝나 다시 답할 수 있다).
  none,

  /// `approval.response` 를 보냈다. 서명이 필요한 답이면 challenge, 아니면 `approval.resolved`.
  responding,

  /// `ai.approve` challenge 를 받았다. 화면이 대상을 보여 주고([AiAnswerFlow.markShown])
  /// 사용자가 확인하면 서명한다.
  challenged,

  /// 키 저장소가 서명 중이다(생체 인증·화면 보호).
  signing,

  /// `approval.sign` 을 보냈다.
  signSent,

  /// 서버가 받아들였다(`approval.resolved{consumed}`). 이후 상태는 `interaction.resolved` 로 온다.
  consumed,

  /// 서버가 거절했다(오류 코드). 카드가 아직 `pending` 이면 다시 답할 수 있다.
  refused,

  /// 이 기기에서 서명하지 못했다(취소·실패·만료).
  signFailed,

  /// 연결이 끊김·잠금·세션 변경으로 흐름을 버렸다.
  voided;

  bool get inProgress =>
      this == responding ||
      this == challenged ||
      this == signing ||
      this == signSent;
}

/// 카드 하나에 대한 이 기기의 답 시도.
class AiAnswerFlow {
  AiAnswerFlow({
    required this.optionId,
    required this.needsSignature,
    required this.responseRequestId,
    this._clock,
  });

  /// 단조 시계(컨트롤러가 넣는다). [markShown] 의 시각을 잰다.
  final Duration Function()? _clock;

  final String optionId;

  /// `signOptions` 에 있는 답(허용). 없으면(`no`) challenge 없이 바로 처리된다.
  final bool needsSignature;

  /// `approval.response` 의 clientRequestId (challenge 가 이것을 돌려준다).
  final String responseRequestId;
  AiAnswerStage stage = AiAnswerStage.responding;
  ApprovalChallenge? challenge;
  Duration? challengeReceivedAt;
  String? signRequestId;
  String? error;
  bool _shown = false;
  Duration? _shownAt;

  bool get shown => _shown;

  /// 처음 [markShown] 을 부른 단조 시각(시계가 없으면 null).
  Duration? get shownAt => _shownAt;

  /// 화면이 challenge 의 대상(프로필)·작업 폴더·프로필 digest·감지 원문을 보여 준 뒤 부른다.
  /// 처음 부른 시각만 남는다(다시 그려도 최소 표시 시간이 늘어나지 않는다).
  void markShown() {
    if (challenge == null || _shown) return;
    _shown = true;
    _shownAt = _clock?.call();
  }

  @override
  String toString() => 'AiAnswerFlow($optionId, ${stage.name})';
}

/// 감지된 질문 카드 (`interaction.detected`). [title]·[rawExcerpt]·선택지 라벨은 화면에서 읽은
/// 원격 텍스트이며 표시만 한다. 카드는 언제나 [aiDetectedNotice] 와 함께 그린다.
class AiApprovalCard extends AiItem {
  AiApprovalCard(this.detected);

  final AiInteractionDetected detected;
  AiInteractionState state = AiInteractionState.pending;
  String? reason;

  /// 다른 기기(또는 이 기기)가 고른 답 (`consumed`).
  String? consumedOptionId;
  String? consumedByDeviceId;
  AiAnswerFlow? flow;

  /// 직접 입력 답의 요청 ID (`interaction.input{text}`).
  String? textRequestId;

  String get requestId => detected.requestId;
  String get roomId => detected.roomId;
  String get verificationNotice => aiDetectedNotice;
  bool get isPending => state == AiInteractionState.pending;

  /// 서명 확인 화면의 값. challenge 를 받기 전에는 null(그 값은 서버가 정해 보낸다).
  String? get target => flow?.challenge?.target;
  String? get workingFolder => flow?.challenge?.cwd;
  String? get profileDigest => flow?.challenge?.profileDigest;

  /// 감지 원문 그대로 (서명 입력의 `text`).
  String get rawExcerpt => detected.rawExcerpt;

  @override
  int get approxBytes =>
      256 +
      utf8ByteLength(detected.rawExcerpt) +
      utf8ByteLength(detected.title) +
      detected.options.fold(0, (n, o) => n + utf8ByteLength(o.label));

  @override
  String toString() => 'AiApprovalCard($requestId, ${state.wire})';
}

/// 시스템 안내. [code] 는 고정 문자열이고 화면이 문구로 바꾼다. [deviceName] 같은 원격 텍스트는
/// 표시용 데이터다.
class AiNoticeItem extends AiItem {
  AiNoticeItem(this.code, {this.detail, this.number, this.deviceName});

  /// 예: `session.ended.exited`, `lease.lost`, `history.cleared`, `room.create.failed`,
  /// `history.unavailable`, `approval.unsolicited`.
  final String code;

  /// 보조 코드(오류 코드·단계).
  final String? detail;
  final int? number;
  final String? deviceName;

  @override
  int get approxBytes => 96;

  @override
  String toString() => 'AiNoticeItem($code)';
}

enum AiGapKind {
  /// `stream.gap{output_limit}`: 출력 일부가 버려졌다.
  output,

  /// `stream.gap{interaction_limit}`: 감지 후보 일부를 알리지 않았다.
  interaction,

  /// 기록 일부를 받지 못했다(`sync.gap`·기록 손상·잠금으로 지움).
  history,
}

class AiGapItem extends AiItem {
  AiGapItem(this.kind, {this.count = 0});

  final AiGapKind kind;

  /// 버려진 바이트(output) 또는 후보 수(interaction).
  final int count;

  @override
  int get approxBytes => 48;

  @override
  String toString() => 'AiGapItem(${kind.name})';
}

/// 화면 모드의 행(비영속 `screen.snapshot`).
class AiScreenView {
  int rev = -1;
  int generation = -1;
  final Map<int, AiScreenRow> rows = {};
  int cursorRow = 0;
  int cursorCol = 0;
  bool alt = false;

  void clear() {
    rows.clear();
    rev = -1;
  }
}

/// AI 방 하나. [state] 는 마지막 `room.state`.
class AiRoom {
  AiRoom(this.state);

  AiRoomState state;
  String get roomId => state.roomId;

  /// [state] 가 적어도 이 seq 까지의 기록을 반영한다(마지막으로 적용한 영속 `room.state` 의 seq,
  /// 또는 snapshot W·hello.sequence 같은 하한). 이보다 낮은 seq 의 replay `room.state` 는 더 새로운
  /// 상태(lease·emergency·inputLocked·sessionId·generation)를 덮지 않는다. seq 없는(비영속)
  /// `room.state` 는 언제나 최신으로 적용한다. 기록 epoch 가 바뀌면 null 로 돌아간다.
  int? stateSeq;

  final List<AiItem> items = [];

  /// 열린 delta 블록(방마다 하나).
  AiOutputItem? openDelta;

  /// 서버에 이보다 오래된 기록이 있다.
  bool hasOlder = false;

  /// `ok` / `damaged` / `unavailable` (snapshot 기준).
  String history = 'ok';

  /// 기록 저장 실패로 입력이 잠겼다(`history.unavailable`·`sync.complete.historyUnavailable`).
  bool historyBlocked = false;

  /// `room.activity`: 출력이 멈췄다(완료 여부는 알 수 없다).
  bool quiet = false;
  int quietSinceMs = 0;

  /// `room.activity` 를 한 번이라도 받았다(그 전에는 출력 중인지 모른다).
  bool activitySeen = false;

  /// CLI 가 출력 중이다(`room.activity` output 뒤 아직 quiet 아님). 세션 로그에서 답을 읽는 방
  /// (claude·codex)은 답이 오기 전 화면 블록을 보내지 않으므로, 이것으로 "작업 중"을 보인다.
  bool get working => activitySeen && !quiet;

  /// 보낸 뒤 답을 기다리는 표시(클라이언트 전용, [PendingReply]). 없으면 null.
  PendingReply? pendingReply;

  final AiScreenView screen = AiScreenView();

  /// 진행 중인 `history.page` 요청.
  String? pageRequestId;

  /// 마지막 사용자 동작 오류 코드(표시용).
  String? lastError;

  /// 입력창의 초안(H6). 연결이 끊겼거나 입력이 잠겨 보내지 않은 글, 화면을 닫았다 다시 연 글이
  /// 여기 남는다. **어떤 경우에도 저절로 보내지 않는다**: 사용자가 보내기를 눌러야만 보낸다.
  /// 메모리에만 있고 앱 잠금([clearSensitive])에 지운다(글에 비밀이 들어갈 수 있다).
  String draft = '';

  /// 진행 중인 `history.clear` 요청.
  String? clearRequestId;

  final Set<int> _seqs = {};
  int _bytes = 0;

  int get approxBytes => _bytes;

  /// 가장 오래된 항목의 seq (`history.page.beforeSeq`).
  int? get oldestSeq {
    for (final i in items) {
      if (i.seq != null) return i.seq;
    }
    return null;
  }

  /// 더 불러올 수 있는가 (서버에 더 있고, 메모리 상한 안).
  bool get canLoadOlder =>
      hasOlder &&
      pageRequestId == null &&
      items.length < AiRoomLimits.maxPagedItems;

  bool knowsSeq(int seq) => _seqs.contains(seq);

  void add(AiItem i) {
    items.add(i);
    _track(i);
    _trim();
  }

  /// 오래된 기록(`history.page`)을 앞에 붙인다. 이미 있는 seq 와 이미 있는 승인 카드(`sync.complete`
  /// 뒤 순번 없이 다시 받은 것)는 건너뛴다.
  void prepend(List<AiItem> older) {
    final fresh = [
      for (final i in older)
        if ((i.seq == null || !_seqs.contains(i.seq)) &&
            !(i is AiApprovalCard && card(i.requestId) != null))
          i,
    ];
    items.insertAll(0, fresh);
    for (final i in fresh) {
      _track(i);
    }
    // 앞에 붙인 것이 상한을 넘기면 붙인 쪽(가장 오래된 것)부터 버린다.
    while (items.length > AiRoomLimits.maxItems ||
        _bytes > AiRoomLimits.maxBytes) {
      if (items.isEmpty) break;
      _untrack(items.removeAt(0));
      hasOlder = true;
    }
  }

  void remove(AiItem i) {
    if (items.remove(i)) _untrack(i);
    if (identical(openDelta, i)) openDelta = null;
  }

  void clearItems() {
    pendingReply = null;
    items.clear();
    _seqs.clear();
    _bytes = 0;
    openDelta = null;
  }

  /// 항목 내용이 바뀌었을 때 바이트를 다시 센다.
  void recount() {
    _bytes = items.fold(0, (n, i) => n + i.approxBytes);
    _trim();
  }

  void _track(AiItem i) {
    _bytes += i.approxBytes;
    final s = i.seq;
    if (s != null) _seqs.add(s);
  }

  void _untrack(AiItem i) {
    _bytes -= i.approxBytes;
    final s = i.seq;
    if (s != null) _seqs.remove(s);
  }

  void _trim() {
    while (items.length > AiRoomLimits.maxItems ||
        _bytes > AiRoomLimits.maxBytes) {
      if (items.length <= 1) break;
      final i = items.removeAt(0);
      _untrack(i);
      if (identical(openDelta, i)) openDelta = null;
      hasOlder = true;
    }
  }

  // ---------------------------------------------------------------- lookups

  AiUserItem? userByRequest(String clientRequestId) {
    for (final i in items.reversed) {
      if (i is AiUserItem && i.clientRequestId == clientRequestId) return i;
    }
    return null;
  }

  AiUserItem? userByMessage(String messageId) {
    for (final i in items.reversed) {
      if (i is AiUserItem && i.messageId == messageId) return i;
    }
    return null;
  }

  AiOutputItem? outputByMessage(String messageId) {
    for (final i in items.reversed) {
      if (i is AiOutputItem && i.messageId == messageId) return i;
    }
    return null;
  }

  AiApprovalCard? card(String requestId) {
    for (final i in items.reversed) {
      if (i is AiApprovalCard && i.requestId == requestId) return i;
    }
    return null;
  }

  Iterable<AiApprovalCard> get cards => items.whereType<AiApprovalCard>();

  /// 잠금: 본문(입력·출력·발췌)을 지운다. 항목은 다시 연결/해제 뒤 `history.page` 로 다시 받는다.
  void clearSensitive() {
    clearLocal();
    draft = '';
  }

  /// 이 기기 메모리의 대화 내용(항목·화면)만 지운다(H5, AI-D14). 초안과 Bridge 기록은 그대로이며
  /// 필요하면 `history.page` 로 다시 받는다.
  void clearLocal() {
    clearItems();
    screen.clear();
    hasOlder = true;
  }

  @override
  String toString() => 'AiRoom($roomId, ${items.length} items)';
}
