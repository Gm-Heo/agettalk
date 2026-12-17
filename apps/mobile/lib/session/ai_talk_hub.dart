/// AI 채팅방 여러 개 (owner decision 2026-12-10, `kind:"ai_group"`). 방마다 [AiTalkController] 하나.
///
/// 규칙 요약:
/// - **방 목록**: `room.list.result` 의 `ai_group` 항목이 기준이다. 목록에 없는 방의 컨트롤러는 버린다.
///   `room.state{kind:"ai_group"}`(새로 만든 방 등)와 `sync.snapshot` 의 방 항목도 방을 더한다.
///   `room.deleted` 는 그 방을 뺀다.
/// - **길잡이**: 이벤트 하나는 **한** 컨트롤러에만 간다(seq 수락 [SyncCursor.accept] 는 이벤트마다
///   한 번). 요청의 답은 그 요청을 보낸 컨트롤러로(clientRequestId), 나머지는 `roomId`(lane 이벤트는
///   `groupId`)로. AI 형식 이벤트는 방 id 나 그 방이 아는 lane id 로 찾는다.
/// - 이 연결에서 목록을 받기 전에 온 모르는 방의 이벤트는 그 방 컨트롤러를 미리 만들어 받아 둔다(목록과
///   replay 의 도착 순서는 정해져 있지 않다). 목록에 없으면 그때 버린다. 목록을 받은 뒤의 모르는 방
///   이벤트는 seq 만 받아들이고 버린다.
/// - **새 채팅**: [createChat] 이 `group.create` 를 보내고, 그 답(`room.state`)으로 방이 생기면 고른
///   에이전트를 차례로 초대한다([AiTalkController.inviteAll]). 초대 실패는 그 방에 보이고 방은 남는다.
/// - 1:1 AI 방([AiRoomsController])은 여기서 열거나 만들지 않는다.
library;

import 'dart:collection';

import '../protocol/ai_rooms.dart';
import '../protocol/ai_talk.dart';
import '../protocol/incoming_event.dart';
import '../protocol/rooms.dart' show ApprovalChallenge;
import '../security/approval_key.dart';
import 'ai_rooms_controller.dart' show AiLink, AiTimerFactory;
import 'ai_talk_controller.dart';
import 'sync_client.dart';
import 'talk_auto_start.dart';

class AiTalkHub {
  AiTalkHub({
    required this._sync,
    required this._now,
    TalkLaneForward? forwardLane,
    ApprovalKeyStore? approvalKeys,
    this._clock,
    void Function()? onChanged,
    bool allowGatedSigning = false,
    this._autoStart,
    this._timer,
  }) : _forward = forwardLane,
       _keys = approvalKeys,
       _changed = onChanged,
       _allowGated = allowGatedSigning;

  final SyncCursor _sync;
  final DateTime Function() _now;
  final TalkLaneForward? _forward;
  final ApprovalKeyStore? _keys;
  final Duration Function()? _clock;
  final void Function()? _changed;
  final bool _allowGated;
  final TalkAutoStartPrefs? _autoStart;
  final AiTimerFactory? _timer;

  /// 방 id → 컨트롤러(알게 된 순서).
  final LinkedHashMap<String, AiTalkController> _rooms = LinkedHashMap();

  AiLink? _link;
  String? _deviceId;
  String? _bridgeId;
  bool _locked = false;

  /// 이 연결에서 `room.list.result` 를 받았다.
  bool _listed = false;

  /// 연결된 Bridge 가 `ai.group.v1`(과 `ai.v1`)을 알린다.
  bool supported = false;
  bool supportsOrch = false;
  bool supportsSched = false;

  /// 연결된 Bridge 가 `ai.activity.v1`(lane 의 도구 목록)을 알린다.
  bool supportsActivity = false;

  /// 연결된 Bridge 가 `ai.sendnow.v1`(기다리는 메시지 바로 전달)을 알린다.
  bool supportsSendNow = false;

  /// 연결된 Bridge 가 `browser.view.v1`·`browser.credential.v1` 을 알린다(§13.9·§13.10).
  bool supportsBrowserView = false;
  bool supportsBrowserCredential = false;
  bool supportsBrowserControl = false;

  /// 연결된 Bridge 가 `desktop.view.v1`(에이전트 데스크톱 VM 보기·조작)을 알린다.
  bool supportsDesktopView = false;

  /// 기다리는 `group.create` 의 요청 id 와 방이 생기면 보낼 초대(profileId).
  String? _createCrid;
  List<String> _createInvites = const [];

  /// `group.create` 를 기다린다.
  bool get creating => _createCrid != null;

  /// 마지막 `group.create` 의 오류 코드.
  String? createError;

  /// 마지막으로 만든 방(요청 id, 방 id). 새 채팅 화면이 이 값으로 방을 연다.
  (String, String)? created;

  bool get online => _link?.online ?? false;

  /// 화면에 보일 채팅방(목록·상태를 받은 것), 알게 된 순서.
  List<AiTalkController> get rooms => List.unmodifiable([
    for (final c in _rooms.values)
      if (c.group != null) c,
  ]);

  /// 그 방의 컨트롤러. 목록에 없으면 null.
  AiTalkController? room(String roomId) {
    final c = _rooms[roomId];
    return c != null && c.group != null ? c : null;
  }

  /// 목록을 받기 전에 미리 만든 것까지 포함한 컨트롤러(진단·시험용, 화면은 [room] 을 쓴다).
  AiTalkController? known(String roomId) => _rooms[roomId];

  AiTalkController _add(String roomId) {
    final c = AiTalkController(
      roomId: roomId,
      sync: _sync,
      now: _now,
      forwardLane: _forward,
      approvalKeys: _keys,
      clock: _clock,
      onChanged: _changed,
      allowGatedSigning: _allowGated,
      autoStart: _autoStart,
      timer: _timer,
    );
    final l = _link, d = _deviceId;
    if (l != null && d != null) {
      c.onConnected(
        link: l,
        deviceId: d,
        supportsGroup: supported,
        supportsOrch: supportsOrch,
        supportsSched: supportsSched,
        supportsActivity: supportsActivity,
        supportsSendNow: supportsSendNow,
        supportsBrowserView: supportsBrowserView,
        supportsBrowserCredential: supportsBrowserCredential,
        supportsBrowserControl: supportsBrowserControl,
        supportsDesktopView: supportsDesktopView,
        bridgeId: _bridgeId,
      );
    }
    if (_locked) c.lock();
    _rooms[roomId] = c;
    return c;
  }

  void _drop(String roomId) => _rooms.remove(roomId)?.dispose();

  AiTalkController? _owner(String? crid) {
    if (crid == null) return null;
    for (final c in _rooms.values) {
      if (c.owns(crid)) return c;
    }
    return null;
  }

  // ------------------------------------------------------------ link

  void onConnected({
    required AiLink link,
    required String deviceId,
    required bool supportsGroup,
    bool supportsOrch = false,
    bool supportsSched = false,
    bool supportsActivity = false,
    bool supportsSendNow = false,
    bool supportsBrowserView = false,
    bool supportsBrowserCredential = false,
    bool supportsBrowserControl = false,
    bool supportsDesktopView = false,
    String? bridgeId,
  }) {
    _link = link;
    _deviceId = deviceId;
    _bridgeId = bridgeId;
    _listed = false;
    supported = supportsGroup;
    this.supportsOrch = supportsGroup && supportsOrch;
    this.supportsSched = supportsGroup && supportsSched;
    this.supportsActivity = supportsGroup && supportsActivity;
    this.supportsSendNow = supportsGroup && supportsSendNow;
    this.supportsBrowserView = this.supportsActivity && supportsBrowserView;
    this.supportsBrowserCredential = supportsGroup && supportsBrowserCredential;
    this.supportsBrowserControl = this.supportsBrowserView && supportsBrowserControl;
    this.supportsDesktopView = this.supportsBrowserControl && supportsDesktopView;
    for (final c in _rooms.values) {
      c.onConnected(
        link: link,
        deviceId: deviceId,
        supportsGroup: supportsGroup,
        supportsOrch: supportsOrch,
        supportsSched: supportsSched,
        supportsActivity: supportsActivity,
        supportsSendNow: supportsSendNow,
        supportsBrowserView: supportsBrowserView,
        supportsBrowserCredential: supportsBrowserCredential,
        supportsBrowserControl: supportsBrowserControl,
        supportsDesktopView: supportsDesktopView,
        bridgeId: bridgeId,
      );
    }
  }

  void onDisconnected() {
    _link = null;
    _createCrid = null;
    _createInvites = const [];
    for (final c in _rooms.values) {
      c.onDisconnected();
    }
  }

  void lock() {
    _locked = true;
    for (final c in _rooms.values) {
      c.lock();
    }
  }

  void unlock() {
    _locked = false;
    for (final c in _rooms.values) {
      c.unlock();
    }
  }

  void dispose() {
    _link = null;
    for (final c in _rooms.values) {
      c.dispose();
    }
    _rooms.clear();
  }

  // ------------------------------------------------------------ rooms

  /// `room.list.result` 의 채팅방들. 목록에 없는 방은 뺀다.
  void onRoomList(List<TalkGroupState> groups) {
    _listed = true;
    final keep = <String>{};
    for (final g in groups) {
      keep.add(g.roomId);
      (_rooms[g.roomId] ?? _add(g.roomId)).onListed(g);
    }
    for (final id in _rooms.keys.where((k) => !keep.contains(k)).toList()) {
      _drop(id);
    }
  }

  void onRoomDeleted(String roomId) => _drop(roomId);

  // ------------------------------------------------------------ create

  /// 새 채팅방을 만든다(`group.create{name}`). 방이 생기면 [profileIds] 를 차례로 초대한다.
  /// 요청 id 를 돌려준다. 결과는 [created] 또는 [createError].
  String createChat(String name, {List<String> profileIds = const []}) {
    if (_locked) throw StateError('app is locked');
    final l = _link;
    if (l == null || !l.online) throw StateError('not connected');
    if (!supported) throw StateError('ai talk is not supported');
    if (_createCrid != null) throw StateError('already creating');
    final env = TalkCommands.groupCreate(name);
    final crid = env.clientRequestId!;
    createError = null;
    l.send(env);
    _createCrid = crid;
    _createInvites = List.unmodifiable(profileIds);
    return crid;
  }

  // ------------------------------------------------------------ incoming

  /// AI 형식 이벤트 중 채팅방의 것을 맡는다. 맡았으면 true(AI 방 컨트롤러로 보내지 않는다).
  bool handleAi(AiServerEvent ev) {
    final p = ev.payload;
    switch (p) {
      case AiSyncSnapshot():
        // snapshot 의 채팅방 항목도 방이다(목록보다 먼저 올 수 있다).
        final crid = ev.envelope.clientRequestId;
        if (crid != null && crid == _sync.inFlight) {
          for (final s in p.groups) {
            if (!_rooms.containsKey(s.roomId)) _add(s.roomId);
          }
        }
        for (final c in _rooms.values.toList()) {
          c.handleAi(ev);
        }
        return false;
      case AiSyncComplete() || AiSyncGap() || AiHistoryPageResult():
        for (final c in _rooms.values.toList()) {
          c.handleAi(ev);
        }
        return false;
      default:
        break;
    }
    final rid = p.roomId;
    for (final c in _rooms.values) {
      if (c.claimsAi(rid)) return c.handleAi(ev);
    }
    return false;
  }

  /// 오류 답. 채팅방의 요청이 아니면 false.
  bool handleError(String? crid, String code) {
    if (crid != null && crid == _createCrid) {
      _createCrid = null;
      _createInvites = const [];
      createError = code;
      return true;
    }
    for (final c in _rooms.values) {
      if (c.handleError(crid, code)) return true;
    }
    return false;
  }

  void handle(TalkServerEvent ev) {
    final p = ev.payload;
    final crid = ev.envelope.clientRequestId;
    final rid = p is TalkLaneEvent ? p.groupId : p.roomId;
    var c = _owner(crid) ?? (rid == null ? null : _rooms[rid]);
    // 첨부 답(`attach.ack`·`done` 등)은 방 id 가 없다: clientRequestId 로 못 찾으면 그 uploadId 를 아는 방.
    if (c == null && p is TalkAttachEvent) {
      for (final r in _rooms.values) {
        if (r.uploads.ownsUpload(p.uploadId)) {
          c = r;
          break;
        }
      }
    }
    final made = p is TalkGroupState && crid != null && crid == _createCrid;
    if (c == null && rid != null && (p is TalkGroupState || !_listed)) {
      c = _add(rid);
    }
    if (c == null) {
      // 모르는 방(목록 뒤): seq 만 받아들이고 버린다.
      _sync.accept(ev.sequence);
      return;
    }
    c.handle(ev);
    if (made) {
      final invites = _createInvites;
      _createCrid = null;
      _createInvites = const [];
      createError = null;
      created = (crid, c.roomId);
      if (invites.isNotEmpty) c.inviteAll(invites);
    }
  }

  /// `approval.challenge`(작업·스케줄·확인 카드): 그 요청을 보낸 방, 모르면 challenge 의 방으로.
  void handleOrchChallenge(ApprovalChallenge ch, String? crid) {
    final c = _owner(crid) ?? _rooms[ch.roomId];
    c?.handleOrchChallenge(ch, crid);
  }

  /// 해석하지 못한 영속 이벤트(replay 의 한 줄)가 어느 채팅방의 것이면 그 방에 끊김을 남긴다.
  void noteMalformed(String? roomId) {
    for (final c in _rooms.values) {
      c.noteMalformed(roomId);
    }
  }
}
