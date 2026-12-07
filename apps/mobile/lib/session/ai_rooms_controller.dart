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
///   소비), 풀리면 방마다 최근 기록 한 페이지를 다시 받는다.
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

class AiRoomsController {
  AiRoomsController({
    required ApprovalKeyStore approvalKeys,
    required Duration Function() clock,
    required DateTime Function() now,
    required void Function() onChanged,
  }) : _keys = approvalKeys,
       _monotonic = clock,
       _wallClock = now,
       _changed = onChanged;

  final ApprovalKeyStore _keys;
  final Duration Function() _monotonic;
  final DateTime Function() _wallClock;
  final void Function() _changed;

  AiLink? _link;
  String? _bridgeId;
  String? _deviceId;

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

  List<AiRoom> get rooms => List.unmodifiable(_rooms.values);
  AiRoom? room(String roomId) => _rooms[roomId];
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
  }) {
    _link = link;
    _bridgeId = bridgeId;
    _deviceId = deviceId;
    supported = supportsAi;
    sync.onConnected(historyEpoch);
    _snapshotRooms = null;
    if (supportsAi) requestSync();
  }

  /// 연결이 끊겼다. 답을 못 받은 메시지는 `delivery_unknown` 으로 보이며 다시 보내지 않는다.
  void onDisconnected() {
    _link = null;
    sync.onDisconnected();
    _snapshotRooms = null;
    _pending.clear();
    for (final r in _rooms.values) {
      _dropDelta(r);
      r.pageRequestId = null;
      for (final i in r.items) {
        if (i is AiUserItem && i.mine && !i.state.isTerminal) i.linkLost = true;
        if (i is AiApprovalCard) {
          _voidFlow(i, 'link.lost');
          i.textRequestId = null;
        }
      }
    }
  }

  /// `sync.request(historyEpoch, hwm)`. 수동 재시도(오류 뒤)에도 쓴다.
  void requestSync() {
    final l = _link;
    if (l == null || !l.online || !supported) return;
    if (sync.phase == SyncPhase.requested) return;
    final r = sync.nextRequest();
    final env = AiCommands.syncRequest(
      afterSequence: r.afterSequence,
      historyEpoch: r.historyEpoch,
    );
    final crid = env.clientRequestId!;
    sync.begin(crid);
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
  }

  // ------------------------------------------------------------ lock

  void lock() {
    _locked = true;
    for (final r in _rooms.values) {
      for (final c in r.cards) {
        _voidFlow(c, 'app.locked');
      }
      r
        ..clearSensitive()
        ..pageRequestId = null;
    }
  }

  /// 잠금 해제: 방마다 최근 기록 한 페이지를 다시 받는다.
  void unlock() {
    if (!_locked) return;
    _locked = false;
    if (!online) return;
    for (final r in _rooms.values) {
      _requestPage(r, null);
    }
  }

  // ------------------------------------------------------------ incoming

  void onRoomList(List<AiRoomState> list) {
    final ids = {for (final s in list) s.roomId};
    _rooms.removeWhere((id, _) => !ids.contains(id));
    for (final s in list) {
      _applyState(_ensure(s), s);
    }
  }

  void onRoomDeleted(String roomId) {
    _rooms.remove(roomId);
    _pending.removeWhere((_, p) => p.roomId == roomId);
  }

  /// 오류 답. 이 컨트롤러의 요청이 아니면 false.
  bool handleError(String? crid, String code) {
    final p = crid == null ? null : _pending.remove(crid);
    if (p == null) return false;
    final r = p.roomId == null ? null : _rooms[p.roomId];
    switch (p.type) {
      case MessageTypes.syncRequest:
        if (crid == sync.inFlight) {
          sync.failed(code);
          _snapshotRooms = null;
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
        if (sync.onGap(p)) requestSync();
        return;
      case AiHistoryPageResult():
        _onPage(p, crid);
        return;
      default:
        break;
    }
    if (!sync.accept(seq)) return;
    final roomId = p.roomId!;
    if (p is AiRoomState) {
      _onRoomState(p, crid);
      return;
    }
    if (p is AiCreateFailed) {
      _onCreateFailed(p, crid);
      return;
    }
    final r = _rooms[roomId];
    if (r == null) return; // 모르는 방(목록 갱신 전): 다음 sync·목록이 채운다.
    if (seq != null && r.knowsSeq(seq)) return;
    if (_locked) {
      droppedWhileLocked++;
      if (p is AiMessageAccepted) _take(crid, const {MessageTypes.messageSend});
      return;
    }
    switch (p) {
      case AiMessageAccepted():
        _onAccepted(r, p, crid);
      case AiMessageDelta():
        _onDelta(r, p);
      case AiScreenSnapshot():
        _onScreen(r, p);
      case AiRoomActivity():
        r
          ..quiet = p.quiet
          ..quietSinceMs = p.sinceMs;
      case AiLeaseLost():
        r.add(AiNoticeItem('lease.lost', deviceName: p.byDeviceName));
      case AiHistoryUnavailable():
        r.historyBlocked = true;
        r.add(AiNoticeItem('history.unavailable'));
      case AiStreamGap():
        _onStreamGap(r, p);
      case AiApprovalResolved():
        _onApprovalResolved(r, p, crid);
      default:
        _applyPersisted(r, p, seq, live: true);
    }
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
    );
    _send(env, _AiPending(MessageTypes.messageSend, roomId, item));
    r.add(item);
    return item;
  }

  /// 사용자가 누른 "같은 요청으로 다시 확인". 같은 clientRequestId 이므로 서버가 이미 받았으면
  /// 쓰지 않고 상태만 돌려준다. 비밀 메시지는 값이 없으므로 할 수 없다.
  void retrySame(AiUserItem item) {
    _requireUnlocked();
    final text = item.text;
    if (!item.mine || item.secret || text == null) {
      throw StateError('cannot resend this message');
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
    );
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

  /// 받은 challenge 를 사용자가 거절했다. 서버로는 아무것도 보내지 않는다(30초 뒤 만료, 카드는
  /// 그대로 대기).
  void cancelSignature(AiApprovalCard card) {
    final f = card.flow;
    if (f == null || f.stage != AiAnswerStage.challenged) return;
    f
      ..stage = AiAnswerStage.signFailed
      ..error = SecurityErrorCodes.approvalCancelled;
  }

  /// 화면이 보여 준 challenge 에 서명해 보낸다. 서명기는 challenge 의 필드만 받는다(형식 그대로).
  Future<void> confirmSignature(AiApprovalCard card) async {
    _requireUnlocked();
    final f = card.flow;
    final c = f?.challenge;
    if (f == null || c == null || f.stage != AiAnswerStage.challenged) {
      throw StateError('no challenge is waiting');
    }
    if (!f.shown) throw StateError('challenge was not shown');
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

  AiRoom _ensure(AiRoomState s) =>
      _rooms.putIfAbsent(s.roomId, () => AiRoom(s));

  void _applyState(AiRoom r, AiRoomState s) {
    final old = r.state;
    r.state = s;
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

  void _onRoomState(AiRoomState s, String? crid) {
    final p = _take(crid, const {
      MessageTypes.roomCreate,
      MessageTypes.roomReady,
      MessageTypes.roomStart,
      MessageTypes.roomStop,
      MessageTypes.messageKey,
      MessageTypes.roomResize,
      MessageTypes.leaseAcquire,
      MessageTypes.leaseRelease,
    });
    if (p?.type == MessageTypes.roomCreate) createdRoomId = s.roomId;
    _applyState(_ensure(s), s);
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
  }

  void _dropDelta(AiRoom r) {
    final d = r.openDelta;
    if (d != null) r.remove(d);
    r.openDelta = null;
  }

  void _onDelta(AiRoom r, AiMessageDelta d) {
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
      );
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
  void _applyPersisted(AiRoom r, AiPayload p, int? seq, {required bool live}) {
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
            ..seq = seq;
          if (local.state == AiDelivery.sending) {
            local.state = AiDelivery.accepted;
          }
          r.add(local);
        } else if (local == null) {
          r.add(
            AiUserItem(
              clientRequestId: p.clientRequestId,
              mine: p.deviceId == _deviceId,
              text: p.text,
              secret: p.redacted,
              messageId: p.messageId,
              state: AiDelivery.accepted,
            )..seq = seq,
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
      case AiMessageOutput():
        final open = r.openDelta;
        if (open != null && open.messageId == p.messageId) {
          r.remove(open);
          r.add(
            open
              ..seq = seq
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
                ..applyFinal(p),
            );
          }
        }
      case AiInteractionDetected():
        if (r.card(p.requestId) == null) r.add(AiApprovalCard(p)..seq = seq);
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
        for (final c in r.cards) {
          _voidFlow(c, 'session.ended');
        }
        r.add(
          AiNoticeItem('session.ended.${p.reason.wire}', number: p.exitCode)
            ..seq = seq,
        );
      case AiHistoryCleared():
        r.clearItems();
        r.hasOlder = false;
        r.add(AiNoticeItem('history.cleared')..seq = seq);
      default:
        break;
    }
  }

  // ------------------------------------------------------------ sync

  void _onSnapshot(AiSyncSnapshot s, String? crid) {
    if (crid == null || crid != sync.inFlight) return;
    for (final room in s.rooms) {
      final r = _ensure(room.state);
      _applyState(r, room.state);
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
      r.clearItems();
      for (final e in room.events) {
        _applyPersisted(r, e.payload, e.seq, live: false);
      }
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
    final snap = _snapshotRooms;
    _snapshotRooms = null;
    if (res.epochChanged) {
      // 기록이 새로 만들어졌다: 스냅샷을 받지 못한 방의 옛 항목은 버린다.
      for (final r in _rooms.values) {
        if (snap != null && snap.contains(r.roomId)) continue;
        r
          ..clearItems()
          ..hasOlder = false
          ..add(AiGapItem(AiGapKind.history));
      }
    }
    if (c.hasEpochField) {
      for (final r in _rooms.values) {
        r.historyBlocked = c.historyUnavailable.contains(r.roomId);
      }
    }
    if (res.resync) requestSync();
  }

  void _onPage(AiHistoryPageResult p, String? crid) {
    _take(crid, const {MessageTypes.historyPage});
    final r = _rooms[p.roomId];
    if (r == null || crid == null || r.pageRequestId != crid) return;
    r.pageRequestId = null;
    if (_locked) return;
    final tmp = AiRoom(r.state);
    for (final e in p.events) {
      if (r.knowsSeq(e.seq)) continue;
      _applyPersisted(tmp, e.payload, e.seq, live: false);
    }
    // prepend 가 상한 때문에 버리면 hasOlder 를 다시 true 로 둔다.
    r
      ..hasOlder = p.more
      ..prepend(tmp.items);
  }
}
