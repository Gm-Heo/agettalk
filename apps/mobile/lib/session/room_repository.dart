/// Bridge 하나의 SSH·DB 방 저장소 (PROTOCOL.md §10). `DemoStore` 를 대신한다.
///
/// 상태 기계 요약:
/// - 연결: `connect()` → hello 확인 → `room.list` → 이 폰이 연결해 둔 세션이 `detached` 면
///   `room.attach`(재부착).
/// - 방 연결: `room.connect` → `connection.state{hostkey_check}` → (모르는 키면 `hostkey.pending`
///   후 실패, PC 승인 필요) → `approval.challenge`(연결) → 화면 표시 → [approve] → `approval.sign`
///   → `secret.request` → [submitSecret] 필드마다 한 번 → `authenticating` → `connected`.
/// - 명령: `input.submit` → `command.prepared` → (승인 필요면 challenge) → `command.state`.
///
/// 안전 규칙:
/// - **명령을 다시 보내는 경로가 없다.** WS 가 끊기면 끝나지 않은 명령은 폰에서 `unknown`
///   (실행 여부 불확실)으로 바꾸고, 다시 연결해도 보내지 않는다. Bridge 가 나중에 상태를
///   알려 주면 표시만 바꾼다.
/// - 서명은 화면이 [ApprovalPrompt.markShown] 을 부른 challenge 만, 한 번만, 받은 뒤 30초 안에,
///   challenge 의 필드 그대로 한다. 우리가 시작하지 않은 연결·명령의 challenge 는 버린다.
/// - `secret.submit` 은 `(attemptId, field)` 마다 한 번만 보낸다. 값은 저장하지 않는다.
/// - 결과·출력은 메모리에만 두며 [clearSensitive] 로 비운다. 로그를 남기지 않는다.
/// - **앱 잠금([lock])** 동안: 입력·승인(서명)·비밀 제출·방 생성/삭제·연결·연장·승인 키 등록을
///   거부한다(`StateError`). 결과·출력·로그·원문·안내 세부·등록 코드를 지우고, 그동안 오는 결과는
///   버리고 개수만 센다. Bridge 세션은 끊지 않는다(Bridge 의 idle 10분·재부착 2분 규칙이 적용).
///   취소·연결 해제·거절처럼 줄이는 동작은 잠긴 동안에도 보낸다.
library;

import 'dart:async';
import 'dart:collection';

import 'package:flutter/foundation.dart';

import '../protocol/ai_exec_profiles.dart';
import '../protocol/approve_v1.dart';
import '../protocol/envelope.dart';
import '../protocol/incoming_event.dart';
import '../protocol/json_guard.dart';
import '../protocol/message_types.dart';
import '../protocol/protocol_exception.dart';
import '../protocol/rooms.dart';
import '../protocol/server_key.dart';
import '../security/approval_key.dart';
import '../security/security_exception.dart';
import 'ai_rooms_controller.dart';
import 'ai_talk_hub.dart';
import 'bridge_session.dart';
import 'cert_renewal.dart';
import 'query_favorites.dart';
import 'room_models.dart';
import 'secret_input.dart';
import 'talk_auto_start.dart';

class _Pending {
  const _Pending(this.type, [this.roomId, this.ref]);

  final String type;
  final String? roomId;
  final Object? ref;
}

/// `profile.list` 가 끝내 목록을 주지 못했다. [code] 는 서버 오류 코드 또는 `link.lost`.
class ProfileListException implements Exception {
  const ProfileListException(this.code);
  final String code;

  @override
  String toString() => 'ProfileListException($code)';
}

class RoomRepository extends ChangeNotifier {
  RoomRepository({
    required this.bridgeId,
    required this.deviceId,
    required this.displayName,
    required this.connector,
    required ApprovalKeyStore approvalKeys,
    Duration Function()? monotonic,
    DateTime Function()? wallClock,
    this.autoReconnect = false,
    this.isDevFake = false,
    this.profileListTimeout = const Duration(seconds: 10),
    this._aiTimer,
    CertRenewer? certRenewer,
    this.talkAutoStart,
  }) : _keys = approvalKeys,
       _monotonic = monotonic ?? _defaultMonotonic(),
       _wallClock = wallClock ?? DateTime.now,
       certRenewal = certRenewer == null
           ? null
           : CertRenewalCoordinator(certRenewer);

  /// 기기 인증서 갱신 (PROTOCOL.md §1.3). 실제 등록에만 있다(가짜 Bridge·시험에는 없음).
  final CertRenewalCoordinator? certRenewal;

  /// 이만큼 열려 있던 연결이 끊기면 재접속 간격을 처음(1초)부터 다시 센다. 그보다 짧으면
  /// `sync.complete` 를 받았을 때만 되돌린다(hello 직후 끊기는 연결로 1초 재접속이 이어지지 않게).
  static const Duration stableConnection = Duration(seconds: 30);

  static Duration Function() _defaultMonotonic() {
    final sw = Stopwatch()..start();
    return () => sw.elapsed;
  }

  /// 방마다 화면에 남기는 항목 수.
  static const int maxTimeline = 200;
  static const int maxLogLines = 5000;

  /// 이 저장소(브릿지 하나)의 모든 방 로그 줄의 UTF-8 바이트 합 상한.
  static const int maxLogBytesTotal = 4 * 1024 * 1024;

  /// 방 하나의 기록(원문·출력·행·목록)의 대략적인 바이트 상한. 넘으면 오래된 항목부터 버린다.
  static const int maxTimelineBytes = 8 * 1024 * 1024;

  /// 연결 시도 하나에서 받아 주는 `secret.request` 의 최대 수 (SSH 경유 DB 는 둘).
  static const int maxSecretRequestsPerAttempt = 4;

  /// `profile.list` 의 답을 기다리는 시간.
  final Duration profileListTimeout;

  /// 앱이 백그라운드(잠금)에 있는 동안 원격 SSH·DB 연결을 남겨 두는 최대 시간 (요청서 §5 "연결
  /// 최대 2분 유예", L12). 넘으면 이 폰이 연 세션마다 `room.disconnect` 를 보낸다. 복귀하면
  /// 다시 연결해야 한다(비밀번호를 다시 넣는다).
  static const Duration backgroundGrace = Duration(minutes: 2);

  final String bridgeId;
  final String deviceId;
  final String displayName;

  /// 개발용 가짜 Bridge 에 연결된 저장소다(실데이터가 아님). 화면은 이것을 항상 표시해야 한다.
  final bool isDevFake;
  final bool autoReconnect;

  final BridgeConnector connector;
  final ApprovalKeyStore _keys;
  final Duration Function() _monotonic;

  /// 로그 줄을 받은 시각 표시용(화면 표시만, 순서·만료 판단에는 [_monotonic]).
  final DateTime Function() _wallClock;

  BridgeSession? _session;
  LinkState link = LinkState.offline;
  String? linkError;
  HelloPayloadView? hello;

  final LinkedHashMap<String, RoomView> _rooms = LinkedHashMap();
  final Map<String, ApprovalPrompt> _prompts = {};
  final Map<String, SecretPrompt> _secrets = {};
  final Map<String, _Pending> _pending = {};
  final EnrollmentView enrollment = EnrollmentView();

  /// 질의·명령 템플릿 즐겨찾기 (L13). 메모리에만 있고 사용자가 저장할 때만 넣는다.
  final QueryFavorites favorites = QueryFavorites();

  /// AI CLI 방 (PROTOCOL.md §11). 연결·이벤트·잠금은 이 저장소가 넘겨 준다.
  late final AiRoomsController ai = AiRoomsController(
    approvalKeys: _keys,
    clock: _monotonic,
    now: _wallClock,
    onChanged: _notify,
    timer: _aiTimer,
    // 기록 동기화까지 끝난 연결은 건강하다: 재접속 간격을 처음부터 센다.
    onSyncComplete: () => _reconnectAttempt = 0,
  );
  final AiTimerFactory? _aiTimer;

  /// 채팅방을 열 때 꺼진 에이전트 자동 시작(설정·이 폰에서 멈춘 기록). 없으면 하지 않는다(시험 기본).
  final TalkAutoStartPrefs? talkAutoStart;

  /// AI 채팅방들 (PROTOCOL.md §12, `ai.group.v1`, 방마다 컨트롤러 하나). seq·재개 지점은 [ai] 의 것을 함께 쓰고, lane 의
  /// 승인·화면·세션 이벤트는 [ai] 로 넘긴다.
  late final AiTalkHub talks = AiTalkHub(
    sync: ai.sync,
    now: _wallClock,
    forwardLane: (p, {crid, seq}) => ai.handleLane(p, crid: crid, seq: seq),
    // 작업·스케줄 서명(§13.2). 게이트된 종류는 개발용 가짜 Bridge 에서만 끝까지 서명한다.
    approvalKeys: _keys,
    clock: _monotonic,
    onChanged: _notify,
    allowGatedSigning: isDevFake,
    autoStart: talkAutoStart,
    timer: _aiTimer,
  );

  /// 마지막 `room.create` 결과.
  String? createdRoomId;
  String? createError;

  Timer? _reconnectTimer;
  int _reconnectAttempt = 0;

  /// 잠금(백그라운드) 시각: 단조 시계와 벽시계 둘 다. OS 가 앱을 멈춰 타이머가 늦어도 복귀 때
  /// 둘 중 하나라도 [backgroundGrace] 를 넘었으면 정리한다(벽시계가 틀려도 일찍 끊을 뿐이다).
  (Duration, DateTime)? _lockedAt;
  Timer? _graceTimer;

  /// 지금 연결이 열린(hello 를 받은) 단조 시각.
  Duration? _connectedAt;

  /// 다음 재접속 간격을 정하는 연속 실패 수(시험용).
  @visibleForTesting
  int get reconnectAttempt => _reconnectAttempt;
  bool _disposed = false;
  bool _locked = false;

  /// 방마다, 지금 연결 시도에서 받은 `secret.request` 수와 이미 보낸 필드.
  final Map<String, int> _secretRequestsByRoom = {};
  final Map<String, Set<String>> _sentFieldsByRoom = {};

  /// 앱이 잠겼다([lock]). 동작을 거부하고 받은 결과를 버린다.
  bool get locked => _locked;

  /// 이 저장소의 단조 시계(남은 시간·승인 만료 표시용, S6b 화면).
  Duration monotonicNow() => _monotonic();

  List<RoomView> get rooms => List.unmodifiable(_rooms.values);
  RoomView? room(String roomId) => _rooms[roomId];

  /// 화면에 보여 줄 승인 (아직 응답하지 않은 것).
  List<ApprovalPrompt> approvalsFor(String roomId) => [
    for (final p in _prompts.values)
      if (p.challenge.roomId == roomId &&
          (p.state == ApprovalPromptState.waiting ||
              p.state == ApprovalPromptState.signing))
        p,
  ];

  SecretPrompt? secretPromptFor(String roomId) {
    for (final p in _secrets.values) {
      if (p.roomId == roomId && p.state == SecretPromptState.waiting) return p;
    }
    return null;
  }

  // ------------------------------------------------------------ link

  Future<void> connect() async {
    if (_disposed || link == LinkState.connecting || link == LinkState.online) {
      return;
    }
    _reconnectTimer?.cancel();
    link = LinkState.connecting;
    linkError = null;
    _notify();
    final BridgeSession s;
    try {
      s = await BridgeSession.open(
        connector,
        expectedBridgeId: bridgeId,
        expectedDeviceId: deviceId,
      );
    } on BridgeSecurityException catch (e) {
      _linkFailed(e.code);
      return;
    } on ProtocolException {
      _linkFailed('protocol');
      return;
    }
    if (_disposed) {
      await s.close();
      return;
    }
    _session = s;
    // 재접속 간격은 hello 가 아니라 sync.complete 또는 [stableConnection] 뒤에 되돌린다.
    _connectedAt = _monotonic();
    hello = HelloPayloadView(
      s.hello.bridgeId,
      s.hello.deviceId,
      s.hello.supportsRooms,
    );
    link = LinkState.online;
    s.events.listen((ev) {
      // 닫기로 한 세션에 이미 쌓여 있던 이벤트는 적용하지 않는다(fail closed).
      if (identical(s, _session) && s.isOpen) _onEvent(ev);
    });
    unawaited(s.done.then((r) => _onClosed(s, r)));
    _sendTracked(
      Envelope.command(type: MessageTypes.roomList, payload: const {}),
      const _Pending(MessageTypes.roomList),
    );
    // AI 방: 재개 지점부터 sync.request (hwm 은 sync.complete 에서만 바뀐다).
    ai.onConnected(
      link: _RepoAiLink(this),
      bridgeId: s.hello.bridgeId,
      deviceId: s.hello.deviceId,
      historyEpoch: s.hello.historyEpoch,
      supportsAi: s.hello.supportsAi,
      helloSequence: s.hello.sequence,
    );
    talks.onConnected(
      link: _RepoAiLink(this),
      deviceId: s.hello.deviceId,
      supportsGroup: s.hello.supportsAiGroup,
      supportsOrch: s.hello.supportsAiOrch,
      supportsSched: s.hello.supportsAiSched,
      supportsActivity: s.hello.supportsAiActivity,
      supportsSendNow: s.hello.supportsAiSendNow,
      supportsBrowserView: s.hello.supportsBrowserView,
      supportsBrowserCredential: s.hello.supportsBrowserCredential,
      supportsBrowserControl: s.hello.supportsBrowserControl,
      supportsDesktopView: s.hello.supportsDesktopView,
      bridgeId: s.hello.bridgeId,
    );
    // 이 휴대폰의 승인 키를 PC 가 승인했는지 묻는다(§10.3). 키가 없으면 보내지 않는다.
    unawaited(checkApprovalKey());
    // 서버 키 인계(PROTOCOL.md §1.4): 알린 다음 키를 네이티브가 확인해 보관하면 확인을 보낸다.
    // 실패해도 연결은 그대로다.
    if (connector case final ServerKeyHandover handover) {
      unawaited(
        handover.onHello(s.hello).then((fingerprint) {
          if (fingerprint == null || !identical(s, _session) || !s.isOpen) return;
          s.send(serverKeyAckCommand(fingerprint));
        }),
      );
    }
    // 기기 인증서가 갱신 창 안이면 이 연결에서 한 번 갱신한다(§1.3). 실패해도 연결은 그대로다.
    final renewal = certRenewal;
    if (renewal != null && s.hello.certRenewDue) {
      unawaited(
        renewal
            .start((e) {
              if (!identical(s, _session) || !s.isOpen) {
                throw StateError('not connected');
              }
              s.send(e);
            })
            .then((_) => _notify()),
      );
    }
    _notify();
  }

  Future<void> disconnect() async {
    _reconnectTimer?.cancel();
    await _session?.close();
  }

  void _linkFailed(String code) {
    link = LinkState.failed;
    linkError = code;
    _notify();
    _scheduleReconnect(false);
  }

  void _onClosed(BridgeSession s, SessionClosed reason) {
    if (!identical(s, _session)) return;
    _session = null;
    final at = _connectedAt;
    _connectedAt = null;
    if (at != null && _monotonic() - at >= stableConnection) {
      _reconnectAttempt = 0;
    }
    link = reason.code == 'local' ? LinkState.offline : LinkState.failed;
    linkError = reason.code == 'local' ? null : reason.code;
    _markLinkLost();
    ai.onDisconnected();
    talks.onDisconnected();
    certRenewal?.onDisconnected();
    _notify();
    if (reason.code == 'local') return;
    // 방금 갱신했다: 끊긴 연결은 이전 인증서였다(유예가 끝나 `4401` 일 수 있다). 새 인증서로 한 번
    // 다시 연결한다(§1.3). 그래도 거부되면 그때부터는 평소 규칙을 따른다.
    if (certRenewal?.takeReconnect() ?? false) {
      _reconnectAttempt = 0;
      _scheduleReconnect(false);
      return;
    }
    _scheduleReconnect(reason.isAuthFailure);
  }

  void _scheduleReconnect(bool authFailure) {
    if (!autoReconnect || authFailure || _disposed) return;
    // 1, 2, 4, 8, 16, 30초. 세션 재부착 유예는 2분이다(§10.4).
    final secs = [1, 2, 4, 8, 16, 30][_reconnectAttempt.clamp(0, 5)];
    _reconnectAttempt++;
    _reconnectTimer?.cancel();
    _reconnectTimer = Timer(Duration(seconds: secs), connect);
  }

  /// 연결이 끊겼다. 끝나지 않은 명령은 `unknown` 이며 **다시 보내지 않는다**.
  void _markLinkLost() {
    for (final p in _pending.values) {
      _failList(p.ref, 'link.lost');
    }
    _pending.clear();
    _execResume = null;
    for (final r in _rooms.values) {
      final f = r.follow;
      if (f != null && f.active) f.linkLost = true;
      for (final e in r.timeline) {
        if (e is CommandEntry && !e.isFinished) {
          e.state = CommandState.unknown;
          e.lostLocally = true;
        }
      }
      switch (r.stage) {
        case ConnectStage.connected:
          r.stage = r.ownsSession ? ConnectStage.detached : ConnectStage.idle;
        case ConnectStage.requested ||
            ConnectStage.hostkeyCheck ||
            ConnectStage.awaitingApproval ||
            ConnectStage.awaitingSecret ||
            ConnectStage.authenticating:
          r.stage = ConnectStage.failed;
          r.lastError = 'link.lost';
        default:
          break;
      }
    }
    for (final p in _prompts.values) {
      if (p.state == ApprovalPromptState.waiting ||
          p.state == ApprovalPromptState.signing) {
        p.state = ApprovalPromptState.voided;
      }
    }
    for (final p in _secrets.values) {
      if (p.state == SecretPromptState.waiting) {
        p.state = SecretPromptState.voided;
      }
    }
    if (enrollment.stage == EnrollmentStage.sent ||
        enrollment.stage == EnrollmentStage.creating) {
      enrollment
        ..stage = EnrollmentStage.failed
        ..error = 'link.lost';
    }
  }

  /// 답이 먼저 와도 찾을 수 있게 보내기 전에 등록한다.
  String _sendTracked(Envelope e, _Pending p) {
    final s = _session;
    if (s == null || link != LinkState.online) {
      throw StateError('not connected');
    }
    final crid = e.clientRequestId!;
    _pending[crid] = p;
    try {
      s.send(e);
    } catch (_) {
      _pending.remove(crid);
      rethrow;
    }
    return crid;
  }

  // ------------------------------------------------------------ user actions

  /// 잠긴 동안에는 동작을 보내지 않는다.
  void _requireUnlocked() {
    if (_locked) throw StateError('app is locked');
  }

  void refreshRooms() => _sendTracked(
    Envelope.command(type: MessageTypes.roomList, payload: const {}),
    const _Pending(MessageTypes.roomList),
  );

  /// PC 에 등록된 프로필로 방을 만든다. 폰은 대상·계정을 보내지 않는다(§10.7).
  void createRoom({
    required String profileId,
    required String name,
    bool strict = false,
  }) {
    _requireUnlocked();
    createError = null;
    createdRoomId = null;
    _sendTracked(
      RoomCommands.create(profileId: profileId, name: name, strict: strict),
      const _Pending(MessageTypes.roomCreate),
    );
    _notify();
  }

  void deleteRoom(String roomId) {
    _requireUnlocked();
    _sendTracked(
      RoomCommands.delete(roomId),
      _Pending(MessageTypes.roomDelete, roomId),
    );
  }

  /// PC 에 등록된 사용 중인 접속 프로필 목록(`profile.list`, §10.2). `room.create` 권한이
  /// 없으면 [ProfileListException] (`perm.denied`), 연결이 끊기면 `link.lost`,
  /// [profileListTimeout] 안에 답이 없으면 `timeout`.
  Future<List<ProfileSummary>> listProfiles() {
    final done = Completer<List<ProfileSummary>>();
    final String crid;
    try {
      crid = _sendTracked(
        RoomCommands.profileList(),
        _Pending(MessageTypes.profileList, null, done),
      );
    } on StateError catch (e) {
      done.completeError(e);
      return done.future;
    }
    late final Timer timer;
    timer = Timer(profileListTimeout, () {
      _timers.remove(timer);
      if (done.isCompleted) return;
      if (identical(_pending[crid]?.ref, done)) _pending.remove(crid);
      done.completeError(const ProfileListException('timeout'));
    });
    _timers.add(timer);
    void stop([Object? _, Object? _]) {
      timer.cancel();
      _timers.remove(timer);
    }

    unawaited(done.future.then<void>(stop, onError: stop));
    return done.future;
  }

  final Set<Timer> _timers = {};

  /// 마지막으로 받은 `exec.profile.list` 의 프로필별 "이어서 시작" 가능 여부(`resume` 이고 사용
  /// 가능). 아직 받지 못했으면 null. 연결이 끊기면 비운다.
  Map<String, bool>? _execResume;

  /// [profileId] 프로필이 "이어서 시작"을 지원하는지. 목록을 받지 못했거나 목록에 없으면 null.
  bool? execProfileResume(String profileId) => _execResume?[profileId];

  /// 목록 요청(`profile.list`·`exec.profile.list`)의 대기를 [code] 로 끝낸다.
  void _failList(Object? ref, String code) {
    if (ref is Completer<List<ProfileSummary>> && !ref.isCompleted) {
      ref.completeError(ProfileListException(code));
    } else if (ref is Completer<AiExecProfileList?> && !ref.isCompleted) {
      ref.completeError(ProfileListException(code));
    }
  }

  /// 아직 답이 없는 목록 요청을 모두 [code] 로 끝낸다.
  void _failProfileLists(String code) {
    _pending.removeWhere((_, p) {
      if (p.type != MessageTypes.profileList &&
          p.type != MessageTypes.execProfileList) {
        return false;
      }
      _failList(p.ref, code);
      return true;
    });
  }

  /// PC 에 등록된 AI 실행 프로필 목록(`exec.profile.list`, §11.3). `hello` 에 `ai.v1` 이 없거나
  /// 답이 `proto.not_implemented` 이면 `null`(이 Bridge 는 목록을 주지 않는다). 권한 오류 등은
  /// [ProfileListException], 연결이 끊기면 `link.lost`, [profileListTimeout] 안에 답이 없으면
  /// `timeout`.
  Future<AiExecProfileList?> listExecProfiles() {
    final s = _session;
    if (s != null && link == LinkState.online && !s.hello.supportsAi) {
      return Future.value(null);
    }
    final done = Completer<AiExecProfileList?>();
    final String crid;
    try {
      crid = _sendTracked(
        Envelope.command(
          type: MessageTypes.execProfileList,
          payload: AiExecProfileList.requestPayload,
        ),
        _Pending(MessageTypes.execProfileList, null, done),
      );
    } on StateError catch (e) {
      done.completeError(e);
      return done.future;
    }
    late final Timer timer;
    timer = Timer(profileListTimeout, () {
      _timers.remove(timer);
      if (done.isCompleted) return;
      if (identical(_pending[crid]?.ref, done)) _pending.remove(crid);
      done.completeError(const ProfileListException('timeout'));
    });
    _timers.add(timer);
    void stop([Object? _, Object? _]) {
      timer.cancel();
      _timers.remove(timer);
    }

    unawaited(done.future.then<void>(stop, onError: stop));
    return done.future;
  }

  /// 원격 세션 연결을 시작한다.
  void connectRoom(String roomId) {
    _requireUnlocked();
    final r = _requireRoom(roomId);
    if (r.stage != ConnectStage.idle &&
        r.stage != ConnectStage.failed &&
        r.stage != ConnectStage.hostkeyUnknown) {
      throw StateError('connect already in progress');
    }
    final before = r.stage;
    // 이전 시도의 승인·비밀 요청은 새 시도에 쓰지 않는다.
    _prompts.removeWhere((_, x) => x.challenge.roomId == roomId);
    _secrets.removeWhere((_, x) => x.roomId == roomId);
    _secretRequestsByRoom.remove(roomId);
    _sentFieldsByRoom.remove(roomId);
    r
      ..stage = ConnectStage.requested
      ..lastError = null
      ..pendingHostKey = null
      ..endReason = null
      ..sessionId = null
      ..generation = null;
    try {
      _sendTracked(
        RoomCommands.connect(roomId),
        _Pending(MessageTypes.roomConnect, roomId),
      );
    } catch (_) {
      r.stage = before;
      rethrow;
    }
    _notify();
  }

  void disconnectRoom(String roomId) {
    _requireRoom(roomId);
    _sendTracked(
      RoomCommands.disconnect(roomId),
      _Pending(MessageTypes.roomDisconnect, roomId),
    );
  }

  /// 사용자가 "계속 사용"을 눌렀을 때만 보낸다. 자동으로 보내지 않는다(서버 idle 타이머는 사용자
  /// 조작만 센다).
  void keepAlive(String roomId) {
    _requireUnlocked();
    _requireRoom(roomId);
    _sendTracked(
      RoomCommands.keepalive(roomId),
      _Pending(MessageTypes.sessionKeepalive, roomId),
    );
  }

  /// 실시간 로그 구독을 끝낸다(`log.stop`, 세션 소유 기기만). 서버가 읽기를 멈추고
  /// `log.state{stopped}` 를 보낸다. 로그 패널의 "표시 일시정지"(화면만 멈춤)와 다르다. 줄이는
  /// 동작이라 잠긴 동안에도 보낸다. 구독이 없어도 서버는 같은 답을 준다(멱등).
  void stopLog(String roomId) {
    final r = _requireRoom(roomId);
    _sendTracked(
      RoomCommands.logStop(roomId, requestId: r.follow?.subscriptionId),
      _Pending(MessageTypes.logStop, roomId),
    );
  }

  /// 입력 하나를 보낸다. 매번 새 `clientRequestId` 다. 결과를 모르는 명령을 다시 보내는 함수는
  /// 없다(사용자가 새로 입력해야 한다).
  CommandEntry submitInput(String roomId, String text) {
    _requireUnlocked();
    final r = _requireRoom(roomId);
    if (r.stage != ConnectStage.connected) {
      throw StateError('room is not connected');
    }
    final env = RoomCommands.input(roomId, text);
    final entry = CommandEntry(
      roomId: roomId,
      clientRequestId: env.clientRequestId!,
      mode: inputModeOf(text),
      text: text,
    );
    _addEntry(r, entry);
    try {
      _sendTracked(env, _Pending(MessageTypes.inputSubmit, roomId, entry));
    } catch (_) {
      r.timeline.remove(entry);
      rethrow;
    }
    _notify();
    return entry;
  }

  void cancelCommand(CommandEntry entry) {
    final rid = entry.requestId;
    if (rid == null || entry.isFinished) return;
    _sendTracked(
      RoomCommands.cancel(entry.roomId, requestId: rid),
      _Pending(MessageTypes.commandCancel, entry.roomId),
    );
  }

  /// 화면이 보여 준 challenge 에 서명해 보낸다. 다음이면 서명하지 않는다: 보여 주지 않음, 이미
  /// 응답함, 30초 지남, 연결·세션이 바뀜, 명령이 이미 끝남. 서명기는 challenge 의 필드만 받는다.
  Future<void> approve(ApprovalPrompt prompt) async {
    _requireUnlocked();
    if (!identical(_prompts[prompt.challenge.challengeId], prompt) ||
        prompt.state != ApprovalPromptState.waiting) {
      throw StateError('approval is not waiting');
    }
    if (!prompt.shown) throw StateError('approval was not shown');
    if (!_stillValid(prompt)) {
      _notify();
      return;
    }
    prompt.state = ApprovalPromptState.signing;
    _notify();
    final Uint8List sig;
    try {
      sig = await _keys.sign(
        ApprovalSigningFields.fromChallenge(prompt.challenge),
      );
    } on BridgeSecurityException catch (e) {
      if (prompt.state == ApprovalPromptState.signing) {
        prompt
          ..state = switch (e.code) {
            SecurityErrorCodes.approvalCancelled => ApprovalPromptState.declined,
            SecurityErrorCodes.approvalExpired => ApprovalPromptState.expired,
            _ => ApprovalPromptState.failed,
          }
          ..error = e.code;
      }
      _notify();
      return;
    }
    // 연결이 끊겼거나 서명 중에 앱이 잠겼다: 서명을 버린다.
    if (prompt.state != ApprovalPromptState.signing || _locked) {
      if (prompt.state == ApprovalPromptState.signing) {
        prompt.state = ApprovalPromptState.voided;
      }
      _notify();
      return;
    }
    prompt.state = ApprovalPromptState.waiting;
    if (!_stillValid(prompt)) {
      _notify();
      return;
    }
    prompt.state = ApprovalPromptState.sent;
    try {
      _sendTracked(
        RoomCommands.approvalSign(prompt.challenge.challengeId, sig),
        _Pending(MessageTypes.approvalSign, prompt.challenge.roomId, prompt),
      );
    } on Object catch (_) {
      prompt
        ..state = ApprovalPromptState.failed
        ..error = 'send';
    }
    _notify();
  }

  /// 승인하지 않는다. 명령이면 취소를, 연결이면 연결 해제를 보낸다.
  void decline(ApprovalPrompt prompt) {
    if (prompt.state != ApprovalPromptState.waiting) return;
    prompt.state = ApprovalPromptState.declined;
    final c = prompt.challenge;
    if (link == LinkState.online) {
      if (c.kind.isConnect) {
        disconnectRoom(c.roomId);
      } else {
        _sendTracked(
          RoomCommands.cancel(c.roomId, requestId: c.requestId),
          _Pending(MessageTypes.commandCancel, c.roomId),
        );
      }
    }
    _notify();
  }

  bool _stillValid(ApprovalPrompt p) {
    final c = p.challenge;
    if (_monotonic() - p.receivedAt >= RoomLimits.challengeTtl) {
      p.state = ApprovalPromptState.expired;
      return false;
    }
    final r = _rooms[c.roomId];
    final ok =
        link == LinkState.online &&
        r != null &&
        r.sessionId == c.sessionId &&
        r.generation == c.generation &&
        (c.kind.isConnect
            ? r.stage == ConnectStage.awaitingApproval
            : _commandFor(r, c)?.isFinished == false);
    if (!ok) p.state = ApprovalPromptState.voided;
    return ok;
  }

  /// 필드마다 한 번 보낸다. [input] 은 성공·실패와 상관없이 비운다.
  void submitSecret(SecretPrompt prompt, String field, SecretInput input) {
    if (_locked) {
      input.clear();
      throw StateError('app is locked');
    }
    final known = prompt.request.fields.any((f) => f.field == field);
    if (!identical(_secrets[prompt.attemptId], prompt) ||
        prompt.state != SecretPromptState.waiting ||
        !known ||
        prompt.sentFields.contains(field)) {
      input.clear();
      throw StateError('secret field is not awaiting input');
    }
    final s = _session;
    if (s == null || link != LinkState.online) {
      input.clear();
      throw StateError('not connected');
    }
    final value = input.take();
    if (value.isEmpty) throw StateError('empty secret');
    final enc = SecretSubmitFrame.encode(
      attemptId: prompt.attemptId,
      field: field,
      value: value,
    );
    // 보내기 전에 표시한다: 전송이 실패해도 같은 필드를 다시 보내지 않는다.
    prompt.sentFields.add(field);
    (_sentFieldsByRoom[prompt.roomId] ??= {}).add(field);
    _pending[enc.clientRequestId] = _Pending(
      MessageTypes.secretSubmit,
      prompt.roomId,
    );
    final r = _rooms[prompt.roomId];
    if (prompt.sentFields.length == prompt.request.fields.length) {
      prompt.state = SecretPromptState.sent;
      if (r != null) r.stage = ConnectStage.authenticating;
    }
    if (r != null) _addEntry(r, NoticeEntry('secret.sent', field));
    s.sendFrame(enc.frame);
    _notify();
  }

  /// 비밀 입력을 취소한다. 입력창을 비우고 연결 시도를 끝낸다.
  void cancelSecret(SecretPrompt prompt, SecretInputGroup inputs) {
    inputs.clearAll();
    if (prompt.state != SecretPromptState.waiting) return;
    prompt.state = SecretPromptState.cancelled;
    if (link == LinkState.online) disconnectRoom(prompt.roomId);
    _notify();
  }

  /// 이 휴대폰에 있는 이 브릿지의 승인 키 상태 (`approvalKey.status`, OS 프롬프트 없음).
  /// PC 가 등록을 승인했는지는 알려 주지 않는다. 읽지 못하면 오류를 던진다.
  Future<ApprovalKeyStatus> approvalKeyStatus() => _keys.status(bridgeId: bridgeId);

  /// PC 가 이 휴대폰의 **지금** 승인 키를 어떻게 갖고 있는지(`approvalKey.status`, §10.3). 모르면
  /// null(키 없음, 아직 묻지 않음, 오래된 Bridge). [localKeyFingerprint] 의 키에 대한 값이다.
  ServerKeyStatus? serverKeyStatus;

  /// [serverKeyStatus] 가 가리키는 이 휴대폰의 키 지문.
  String? localKeyFingerprint;

  /// 이 휴대폰의 승인 키 지문을 읽어 `approvalKey.check` 를 보낸다. 연결될 때, PC 가 키를 바꿨다는
  /// 알림이 다른 키에 대한 것일 때, 서명이 거부되었을 때(`approval.signature_invalid`) 부른다.
  /// 실패해도 조용히 끝난다(화면은 모름으로 남는다).
  Future<void> checkApprovalKey() async {
    final s = _session;
    if (s == null || link != LinkState.online) return;
    final ApprovalKeyStatus local;
    try {
      local = await _keys.status(bridgeId: bridgeId);
    } on Object {
      return;
    }
    if (!identical(s, _session) || link != LinkState.online) return;
    final spki = local.spkiDer;
    if (local.state != ApprovalKeyState.ready || spki == null) {
      if (serverKeyStatus != null || localKeyFingerprint != null) {
        serverKeyStatus = null;
        localKeyFingerprint = null;
        _notify();
      }
      return;
    }
    final fp = approvalKeyFingerprint(spki);
    if (fp != localKeyFingerprint) {
      localKeyFingerprint = fp;
      serverKeyStatus = null;
      _notify();
    }
    try {
      _sendTracked(
        RoomCommands.approvalKeyCheck(fp),
        const _Pending(MessageTypes.approvalKeyCheck),
      );
    } on Object {
      // 연결이 막 끊겼다: 다음 연결에서 다시 묻는다.
    }
  }

  void _onApprovalKeyStatus(ApprovalKeyStatusPayload p, String? crid) {
    if (crid != null) _pending.remove(crid);
    if (p.fingerprint != localKeyFingerprint) {
      // 다른 키에 대한 알림(예: PC 가 다른 키를 승인): 이 휴대폰의 키를 다시 묻는다. 답에는
      // 다시 묻지 않는다(오래된 답이 되풀이되지 않게).
      if (crid == null) unawaited(checkApprovalKey());
      return;
    }
    serverKeyStatus = p.status;
    final e = enrollment;
    if (e.fingerprint == p.fingerprint &&
        (e.stage == EnrollmentStage.pending || e.stage == EnrollmentStage.approved)) {
      switch (p.status) {
        case ServerKeyStatus.approved:
          e
            ..stage = EnrollmentStage.approved
            ..code = null;
        case ServerKeyStatus.revoked || ServerKeyStatus.none:
          e
            ..stage = EnrollmentStage.failed
            ..code = null
            ..error = 'approval.key_not_enrolled';
        case ServerKeyStatus.pending:
          break;
      }
    }
  }

  /// 승인 키를 만들고 `approvalKey.enroll` 을 보낸다. 6자리 코드는 [enrollment] 에 나온다.
  Future<void> enrollApprovalKey() async {
    _requireUnlocked();
    final h = hello;
    if (h == null || link != LinkState.online) {
      throw StateError('not connected');
    }
    if (enrollment.stage == EnrollmentStage.creating ||
        enrollment.stage == EnrollmentStage.sent) {
      throw StateError('enrollment in progress');
    }
    enrollment
      ..stage = EnrollmentStage.creating
      ..error = null
      ..code = null
      ..fingerprint = null
      ..enrollmentId = null;
    _notify();
    final ApprovalKeyCreated created;
    try {
      created = await _keys.create(bridgeId: h.bridgeId, deviceId: h.deviceId);
    } on BridgeSecurityException catch (e) {
      enrollment
        ..stage = EnrollmentStage.failed
        ..error = e.code;
      _notify();
      return;
    }
    if (link != LinkState.online ||
        enrollment.stage != EnrollmentStage.creating) {
      enrollment
        ..stage = EnrollmentStage.failed
        ..error ??= 'link.lost';
      _notify();
      return;
    }
    // 네이티브가 이전 키를 지우고 새 키를 만들었다: PC 가 새 키를 승인하기 전까지 서명은
    // 거부된다(PC 는 이전에 승인한 키로 검증한다).
    localKeyFingerprint = approvalKeyFingerprint(created.spkiDer);
    serverKeyStatus = null;
    enrollment
      ..spkiDer = created.spkiDer
      ..stage = EnrollmentStage.sent
      ..clientRequestId = _sendTracked(
        RoomCommands.approvalKeyEnroll(
          created.spkiDer,
          created.popSignatureDer,
        ),
        const _Pending(MessageTypes.approvalKeyEnroll),
      );
    _notify();
  }

  /// 앱 잠금(백그라운드). 민감한 상태를 지우고([clearSensitive]), 풀릴 때까지([unlock]) 동작을
  /// 거부하며 받은 결과를 버린다. 세션은 끊지 않는다.
  ///
  /// 승인: 아직 응답하지 않은 승인은 거절한다(명령이면 취소, 연결이면 연결 해제를 보낸다 — 줄이는
  /// 동작). 서명 중인 승인은 무효로 만들어 서명이 끝나도 보내지 않는다.
  void lock() {
    if (_locked) return;
    _locked = true;
    for (final p in _prompts.values.toList()) {
      if (p.state == ApprovalPromptState.signing) {
        p.state = ApprovalPromptState.voided;
      } else if (p.state == ApprovalPromptState.waiting) {
        try {
          decline(p);
        } on Object catch (_) {
          p.state = ApprovalPromptState.declined;
        }
      }
    }
    ai.lock();
    talks.lock();
    clearSensitive();
    _lockedAt = (_monotonic(), _wallClock());
    _graceTimer?.cancel();
    _graceTimer = Timer(backgroundGrace, _endRemoteSessionsAfterGrace);
  }

  /// [backgroundGrace] 가 지났다: 이 폰이 연(또는 여는 중인) SSH·DB 세션을 끝낸다. 줄이는 동작이라
  /// 잠긴 동안에도 보낸다. Bridge 에 닿지 않으면 재부착하지 않도록 표시만 한다(Bridge 쪽은 끊긴
  /// 세션을 2분 뒤 스스로 끝낸다). 한 번만 한다.
  void _endRemoteSessionsAfterGrace() {
    _graceTimer?.cancel();
    _graceTimer = null;
    if (_lockedAt == null || _disposed) return;
    _lockedAt = null;
    for (final r in _rooms.values) {
      if (!r.ownsSession || !_liveStages.contains(r.stage)) continue;
      try {
        disconnectRoom(r.info.roomId);
      } on Object catch (_) {
        r
          ..ownsSession = false
          ..stage = ConnectStage.idle;
      }
      _addEntry(r, const NoticeEntry('background.disconnected'));
    }
    _notify();
  }

  static const Set<ConnectStage> _liveStages = {
    ConnectStage.requested,
    ConnectStage.hostkeyCheck,
    ConnectStage.awaitingApproval,
    ConnectStage.awaitingSecret,
    ConnectStage.authenticating,
    ConnectStage.connected,
    ConnectStage.detached,
  };

  /// OS 기기 인증을 통과한 뒤에만 부른다([AppLock] 참고).
  void unlock() {
    if (!_locked) return;
    final at = _lockedAt;
    if (at != null &&
        (_monotonic() - at.$1 >= backgroundGrace ||
            _wallClock().difference(at.$2) >= backgroundGrace)) {
      // 앱이 멈춰 있어 타이머가 아직 돌지 않았다.
      _endRemoteSessionsAfterGrace();
    }
    _graceTimer?.cancel();
    _graceTimer = null;
    _lockedAt = null;
    _locked = false;
    ai.unlock();
    talks.unlock();
    _notify();
  }

  /// 앱 잠금·종료: 결과·출력·로그와 함께 다음을 지운다. 끝난 명령은 기록에서 뺀다. 끝나지 않은
  /// 명령은 상태만 남기고 원문·결과를 지운다. 안내의 세부(지문·필드·순번 등), 승인 키 등록 코드,
  /// 응답이 끝난 명령 승인(원문)도 지운다. 연결 승인(원문 없음)은 비밀 요청 확인에 필요해 남긴다.
  void clearSensitive() {
    for (final r in _rooms.values) {
      // 결과를 지우면 `isFinished` 가 바뀌므로 끝난 것을 먼저 고른다. 빼는 항목도 화면 쪽이
      // 참조를 쥐고 있을 수 있어 내용을 지운다.
      final finished = [
        for (final e in r.timeline)
          if (e is CommandEntry && e.isFinished) e,
      ];
      for (final e in finished) {
        e
          ..clearResults()
          ..redact();
      }
      r.timeline.removeWhere((e) => finished.contains(e));
      for (var i = 0; i < r.timeline.length; i++) {
        final e = r.timeline[i];
        if (e is CommandEntry) {
          e
            ..clearResults()
            ..redact();
        } else if (e is NoticeEntry && e.detail != null) {
          r.timeline[i] = NoticeEntry(e.code);
        }
      }
      r.logLines.clear();
      r.logTimes.clear();
      r.logBytes = 0;
      r.logCutBytes = 0;
      r.logGaps.clear();
      r.logGapsDropped = 0;
    }
    _prompts.removeWhere(
      (_, p) =>
          !(p.challenge.kind.isConnect && p.state == ApprovalPromptState.sent),
    );
    enrollment.clearForLock();
    _notify();
  }

  // ------------------------------------------------------------ events

  void _onEvent(IncomingEvent ev) {
    final crid = ev.envelope.clientRequestId;
    switch (ev) {
      case ErrorEvent(:final error):
        // 서명이 맞지 않으면 대개 이 휴대폰의 키가 PC 에서 승인한 키가 아니다: 상태를 다시 묻는다.
        if (error.code == 'approval.signature_invalid') unawaited(checkApprovalKey());
        final renewal = certRenewal?.handleError(crid, error.code) ?? false;
        if (!renewal &&
            !ai.handleError(crid, error.code) &&
            !talks.handleError(crid, error.code)) {
          _onError(crid, error.code, detail: error.detail);
        }
      case CertRenewedEvent(:final renewed):
        certRenewal?.handleRenewed(crid, renewed);
      case RoomListResultEvent(:final result):
        _pending.remove(crid);
        _onRoomList(result.rooms);
        ai.onRoomList(result.aiRooms);
        talks.onRoomList(result.aiGroups);
      case RoomServerEvent(payload: final ApprovalChallenge c)
          when c.kind.isAi:
        ai.handleChallenge(c, crid);
      case RoomServerEvent(payload: final ApprovalChallenge c)
          when c.kind.isBrowser:
        // 저장된 로그인 승인(§13.9): 이 기기가 보낸 `browser.credential.approve` 의 답만 그 채팅방이
        // 받는다(요청 카드와 대조). SSH·DB 승인 시트로 보내지 않는다.
        talks.handleOrchChallenge(c, crid);
      case RoomServerEvent(payload: final ApprovalChallenge c)
          when c.kind.isOrch:
        // 작업·스케줄 서명(§13.2): SSH·DB 승인 시트로 보내지 않는다.
        talks.handleOrchChallenge(c, crid);
      case RoomServerEvent(:final payload):
        if (payload is RoomDeletedPayload) {
          ai.onRoomDeleted(payload.roomId);
          talks.onRoomDeleted(payload.roomId);
        }
        _onRoomPayload(payload, crid);
      case AiServerEvent():
        // 단체방의 AI 형식 이벤트(`message.accepted` 등)는 단체방 컨트롤러가 맡는다. sync 이벤트는
        // 단체방 컨트롤러가 먼저 살펴본 뒤(적용 전 상태가 필요) AI 컨트롤러가 적용한다.
        if (!talks.handleAi(ev)) ai.handle(ev);
      case TalkServerEvent():
        talks.handle(ev);
      case ExecProfileListEvent(:final list):
        final pending = crid == null ? null : _pending[crid];
        final pc = pending?.ref;
        if (pending?.type == MessageTypes.execProfileList &&
            pc is Completer<AiExecProfileList?>) {
          _pending.remove(crid);
          if (!pc.isCompleted) {
            _execResume = {
              for (final x in list.items) x.profileId: x.resume && x.usable,
            };
            pc.complete(list);
          }
        }
      case MalformedExecProfileListEvent():
        // 그 요청의 대기만 `invalid` 로 끝낸다(연결은 그대로). 모르는 요청이면 무시한다.
        final pending = crid == null ? null : _pending[crid];
        if (pending?.type == MessageTypes.execProfileList) {
          _pending.remove(crid);
          _failList(pending!.ref, 'invalid');
        }
      case MalformedAiPersistedEvent():
        // replay 의 한 줄이면 건너뛴다. live 면 해석할 수 없는 프레임이므로 연결을 닫는다.
        if (!ai.handleMalformed(ev)) {
          final s = _session;
          if (s != null) unawaited(s.closeProtocol());
        } else {
          talks.noteMalformed(ev.roomIdHint);
        }
      case HelloEvent() || ApprovalRequestEvent() || UnmodeledServerEvent():
        break;
    }
    _notify();
  }

  void _onError(String? crid, String code, {String? detail}) {
    final p = crid == null ? null : _pending.remove(crid);
    if (p == null) {
      linkError = code;
      // 요청 ID 없는 오류(예: 디코드 전 `rate.limited`)는 어느 요청의 답인지 모른다. 기다리는
      // `profile.list` 가 영영 끝나지 않는 일이 없도록 그것들을 이 코드로 끝낸다.
      if (crid == null) _failProfileLists(code);
      return;
    }
    final r = p.roomId == null ? null : _rooms[p.roomId];
    switch (p.type) {
      case MessageTypes.profileList:
        _failList(p.ref, code);
      case MessageTypes.execProfileList:
        final pc = p.ref;
        if (code == 'proto.not_implemented' &&
            pc is Completer<AiExecProfileList?> &&
            !pc.isCompleted) {
          pc.complete(null);
        } else {
          _failList(pc, code);
        }
      case MessageTypes.roomCreate:
        createError = code;
      case MessageTypes.roomConnect:
        if (r != null) {
          r
            ..stage = code == 'hostkey.unknown'
                ? ConnectStage.hostkeyUnknown
                : ConnectStage.failed
            ..lastError = code;
        }
      case MessageTypes.inputSubmit:
        // 디코드·ACL·정책 단계의 거부: 아무것도 실행되지 않았다. 예외: 일반 DB 질의가
        // 서버에서 실패했다(`db.error`·`db.timeout`, L10) — 실행은 되었고 실패했다.
        final e = p.ref! as CommandEntry;
        if (!e.isFinished) {
          final ran = code == 'db.error' || code == 'db.timeout';
          e
            ..state = ran ? CommandState.failed : CommandState.rejected
            ..error = code
            ..errorDetail = detail;
        }
      case MessageTypes.approvalSign:
        (p.ref! as ApprovalPrompt)
          ..state = ApprovalPromptState.failed
          ..error = code;
        if (r != null && r.stage == ConnectStage.awaitingApproval) {
          r
            ..stage = ConnectStage.failed
            ..lastError = code;
        }
      case MessageTypes.secretSubmit:
        if (r != null) {
          r.lastError = code;
          _addEntry(r, NoticeEntry('secret.error', code));
        }
      case MessageTypes.approvalKeyEnroll:
        enrollment
          ..stage = EnrollmentStage.failed
          ..error = code;
        // 새 키는 이미 이 휴대폰에 있다(이전 키는 지워졌다): PC 가 무엇을 갖고 있는지 다시 본다.
        unawaited(checkApprovalKey());
      case MessageTypes.approvalKeyCheck:
        // 묻지 못했다(오래된 Bridge 의 `proto.unknown_type`, `rate.limited` 등): 모름으로 남기고
        // 연결 오류로 보이지 않는다.
        break;
      case MessageTypes.roomAttach:
        if (r != null) {
          r
            ..stage = ConnectStage.idle
            ..ownsSession = false
            ..lastError = code;
        }
      default:
        if (r != null) {
          r.lastError = code;
        } else {
          linkError = code;
        }
    }
  }

  void _onRoomList(List<RoomStateInfo> list) {
    final ids = {for (final i in list) i.roomId};
    _rooms.removeWhere((id, _) => !ids.contains(id));
    for (final info in list) {
      final r = _upsert(info);
      if (r.ownsSession && r.stage == ConnectStage.detached) {
        if (info.state == SessionState.detached ||
            info.state == SessionState.connected) {
          // 재부착. 결과를 모르는 명령은 다시 보내지 않는다.
          _sendTracked(
            RoomCommands.attach(r.roomId),
            _Pending(MessageTypes.roomAttach, r.roomId),
          );
        } else {
          r
            ..ownsSession = false
            ..stage = ConnectStage.idle;
          _addEntry(r, const NoticeEntry('session.lost'));
        }
      }
    }
  }

  RoomView _upsert(RoomStateInfo info) {
    final r = _rooms[info.roomId];
    if (r == null) {
      final n = RoomView(info)..session = info.state;
      _applyInfo(n, info);
      _rooms[info.roomId] = n;
      return n;
    }
    r.info = info;
    _applyInfo(r, info);
    return r;
  }

  void _applyInfo(RoomView r, RoomStateInfo info) {
    r.session = info.state;
    if (info.remainingMs != null) {
      r.remaining = RemainingTime(info.remainingMs!, _monotonic());
    }
    if (info.cwd != null) {
      r
        ..cwd = info.cwd
        ..cwdVerified = true;
    }
    _applyFollow(r, info);
  }

  /// `room.state.follow` (§10.10): 놓친 `log.state` 를 되찾는다. 구독은 다시 시작하지 않는다.
  /// - 같은 구독이면 서버 상태를 그대로 쓴다(`stopped` 는 끝 상태라 늦게 와도 맞다).
  /// - 다른 구독이 진행 중이면, 우리 것이 없거나 끝났거나 상태를 모를 때만 그것으로 바꾼다
  ///   (답과 이벤트의 도착 순서가 바뀌어 옛 상태가 새 구독을 덮지 않게).
  /// - 정보가 없거나 다른 구독이 끝났으면, 상태를 모르던 구독(연결 끊김)이나 세션이 없는 방의
  ///   구독만 끝난 것(이유 모름)으로 바꾼다.
  void _applyFollow(RoomView r, RoomStateInfo info) {
    final f = r.follow;
    final s = info.follow;
    if (s != null && f != null && s.subscriptionId == f.subscriptionId) {
      f
        ..linkLost = false
        ..active = s.state == LogFollowState.following;
      if (s.state == LogFollowState.stopped) f.stopReason = s.reason;
      return;
    }
    final unsure = f == null || !f.active || f.linkLost;
    if (s != null && s.state == LogFollowState.following) {
      if (unsure) r.follow = LogFollowView(s.subscriptionId, s.requestId);
      return;
    }
    final noSession = switch (info.state) {
      SessionState.none || SessionState.closed || SessionState.idle => true,
      _ => false,
    };
    if (f != null && f.active && (f.linkLost || noSession)) {
      f
        ..active = false
        ..linkLost = false;
    }
  }

  void _onRoomPayload(RoomPayload p, String? crid) {
    final pending = crid == null ? null : _pending[crid];
    switch (p) {
      case RoomStateInfo():
        final r = _upsert(p);
        if (pending?.type == MessageTypes.roomCreate) {
          _pending.remove(crid);
          createdRoomId = p.roomId;
        } else if (pending?.type == MessageTypes.roomAttach) {
          _pending.remove(crid);
          if (p.state == SessionState.connected) {
            r.stage = ConnectStage.connected;
            _addEntry(r, const NoticeEntry('session.reattached'));
          }
        } else if (pending?.type == MessageTypes.roomDisconnect ||
            pending?.type == MessageTypes.sessionKeepalive ||
            pending?.type == MessageTypes.logStop) {
          _pending.remove(crid);
        }
      case ConnectionStatePayload():
        final r = _rooms[p.roomId];
        if (r == null) return;
        if (pending?.type == MessageTypes.roomConnect) _pending.remove(crid);
        r
          ..sessionId = p.sessionId
          ..generation = p.generation
          ..session = p.state;
        final mine =
            r.stage != ConnectStage.idle && r.stage != ConnectStage.failed;
        if (!mine) return;
        switch (p.state) {
          case SessionState.hostkeyCheck:
            r.stage = ConnectStage.hostkeyCheck;
          case SessionState.awaitingApproval:
            r.stage = ConnectStage.awaitingApproval;
          case SessionState.awaitingSecret:
            if (r.stage != ConnectStage.authenticating) {
              r.stage = ConnectStage.awaitingSecret;
            }
          case SessionState.authenticating:
            r.stage = ConnectStage.authenticating;
          case SessionState.connected:
            r
              ..stage = ConnectStage.connected
              ..ownsSession = true;
          case SessionState.closed || SessionState.idle:
            r.stage = ConnectStage.idle;
          case SessionState.detached || SessionState.none:
            break;
        }
      case HostkeyPendingPayload():
        final r = _rooms[p.roomId];
        if (r == null) return;
        r
          ..pendingHostKey = p
          ..stage = ConnectStage.hostkeyUnknown;
        _addEntry(
          r,
          _locked
              ? const NoticeEntry('hostkey.pending')
              : NoticeEntry('hostkey.pending', p.fingerprint),
        );
      case SecretRequestPayload():
        _onSecretRequest(p);
      case SessionExpiringPayload():
        final r = _rooms[p.roomId];
        if (r == null || r.sessionId != p.sessionId) return;
        r
          ..remaining = RemainingTime(p.remainingMs, _monotonic())
          ..expiringSoon = true;
        _addEntry(r, const NoticeEntry('session.expiring'));
      case SessionEndedPayload():
        _onSessionEnded(p);
      case CwdUpdatedPayload():
        final r = _rooms[p.roomId];
        if (r == null) return;
        r
          ..cwd = p.path
          ..cwdVerified = p.verified;
      case CommandPreparedPayload():
        final e = _entryForCrid(crid);
        if (e == null || e.roomId != p.roomId) return;
        e
          ..requestId = p.requestId
          ..policy = p.policy
          ..state ??= p.policy == ExecPolicy.approvalRequired
              ? CommandState.awaitingAuth
              : CommandState.authorized;
      case ApprovalChallenge():
        _onChallenge(p);
      case CommandStatePayload():
        final e = _entryFor(p.roomId, p.requestId, crid);
        if (e == null) return;
        e
          ..state = p.state
          ..exitCode = p.exitCode ?? e.exitCode
          ..error = p.error ?? e.error
          ..errorDetail = p.errorDetail ?? e.errorDetail;
        if (p.state.isTerminal) _pending.remove(e.clientRequestId);
      case OutputChunkPayload():
        final e = _entryFor(p.roomId, p.requestId, crid);
        if (e == null) return;
        if (_locked) {
          e.droppedWhileLocked++;
          return;
        }
        e.appendOutput(
          p.text,
          utf8ByteLength(p.text),
          RoomLimits.maxOutputPerCommandBytes,
        );
        _trimTimeline(_rooms[p.roomId]);
      case LogBatchPayload():
        final r = _rooms[p.roomId];
        if (r == null) return;
        // 줄은 방의 로그 패널에 쌓이고, 요청한 카드는 답을 받은 것으로 바뀐다("대기" 아님).
        final e = _entryFor(p.roomId, p.requestId, crid);
        if (e != null) {
          e
            ..answered = true
            ..logLines = (e.logLines ?? 0) + p.lines.length;
          _pending.remove(e.clientRequestId);
        }
        final f = r.follow;
        if (f != null && f.subscriptionId == p.subscriptionId) {
          f.linkLost = false;
        }
        if (_locked) {
          r.logLinesDroppedWhileLocked += p.lines.length;
          return;
        }
        r.logCutBytes += p.cutBytes;
        _addLogLines(r, [
          for (var i = 0; i < p.lines.length; i++)
            '${p.cont.contains(i) ? logContMark : ''}${p.lines[i]}'
                '${p.cut.contains(i) ? logCutMark : ''}',
        ]);
      case LogStatePayload():
        _onLogState(p, crid);
      case StreamGapPayload() when p.subscriptionId != null:
        final r = _rooms[p.roomId];
        if (r == null) return;
        if (_locked) {
          r.logGapsDropped++;
        } else {
          r.addLogGap(p);
        }
      case StreamGapPayload():
        final e = p.requestId == null
            ? null
            : _entryFor(p.roomId, p.requestId!, crid);
        if (e != null) {
          if (_locked) {
            e.droppedWhileLocked++;
          } else {
            e.addGap(p);
          }
        } else if (_rooms[p.roomId] case final r?) {
          _addEntry(
            r,
            _locked
                ? const NoticeEntry('stream.gap')
                : NoticeEntry('stream.gap', '${p.fromSeq}-${p.toSeq}'),
          );
        }
      case ResultTruncatedPayload():
        _entryFor(p.roomId, p.requestId, crid)?.truncated = p.reason;
      case SftpListPayload():
        final e = _entryForCrid(crid);
        if (e != null && e.roomId == p.roomId) {
          e.answered = true;
          if (_locked) {
            e.droppedWhileLocked++;
          } else {
            e
              ..listing = p
              ..resultBytes += _listingBytes(p);
          }
          _pending.remove(crid);
          _trimTimeline(_rooms[p.roomId]);
        }
      case DbResultSchemaPayload():
        final e = _entryFor(p.roomId, p.requestId, crid);
        if (e == null) return;
        if (_locked) {
          e.droppedWhileLocked++;
        } else {
          e
            ..columns = p.columns
            ..resultBytes += p.columns.fold<int>(
              0,
              (a, c) => a + c.name.length + c.type.length,
            );
        }
      case DbResultRowsPayload():
        final e = _entryFor(p.roomId, p.requestId, crid);
        if (e == null) return;
        if (_locked) {
          e.droppedWhileLocked++;
          return;
        }
        final room = RoomLimits.dbMaxRows - e.rows.length;
        if (room > 0) {
          for (final row in p.rows.take(room)) {
            e.rows.add(row);
            e.resultBytes += _rowBytes(row);
          }
        }
        _trimTimeline(_rooms[p.roomId]);
      case DbResultDonePayload():
        final e = _entryFor(p.roomId, p.requestId, crid);
        if (e == null) return;
        if (e.mode == InputMode.query) e.answered = true;
        if (_locked) {
          e.droppedWhileLocked++;
        } else {
          e.dbDone = p;
        }
        if (e.mode == InputMode.query) _pending.remove(crid);
      case QueryUnsupportedPayload():
        final e = _entryForCrid(crid);
        if (e != null && e.roomId == p.roomId) {
          e.answered = true;
          if (_locked) {
            e.droppedWhileLocked++;
          } else {
            e
              ..unsupportedSuggestions = p.suggestions
              ..resultBytes += p.suggestions.fold<int>(
                0,
                (a, s) => a + s.length,
              );
          }
          _pending.remove(crid);
        }
      case ApprovalKeyPendingPayload():
        _onEnrollmentPending(p, crid);
      case ApprovalKeyStatusPayload():
        _onApprovalKeyStatus(p, crid);
      case ProfileListResultPayload():
        final pc = pending?.ref;
        if (pending?.type == MessageTypes.profileList &&
            pc is Completer<List<ProfileSummary>>) {
          _pending.remove(crid);
          if (!pc.isCompleted) pc.complete(p.items);
        }
      case RoomDeletedPayload():
        _pending.remove(crid);
        _rooms.remove(p.roomId);
        _prompts.removeWhere((_, x) => x.challenge.roomId == p.roomId);
        _secrets.removeWhere((_, x) => x.roomId == p.roomId);
        _secretRequestsByRoom.remove(p.roomId);
        _sentFieldsByRoom.remove(p.roomId);
    }
  }

  /// `log.state`: 답하는 카드(시작·`로그 중지`)를 끝난 것으로 표시하고, 방의 구독 상태를 바꾼다.
  /// 같은 `stopped` 가 두 번 와도(중지 카드의 답과 구독 자신의 끝) 결과는 같다.
  void _onLogState(LogStatePayload p, String? crid) {
    final r = _rooms[p.roomId];
    if (r == null) return;
    final e = _entryFor(p.roomId, p.requestId, crid);
    if (e != null) {
      e
        ..answered = true
        ..logState = p.state;
      _pending.remove(e.clientRequestId);
    }
    final sub = p.subscriptionId;
    if (sub == null) return;
    var f = r.follow;
    if (p.state == LogFollowState.following &&
        (f == null || f.subscriptionId != sub)) {
      f = r.follow = LogFollowView(sub, p.requestId);
    }
    if (f == null || f.subscriptionId != sub) return;
    f.linkLost = false;
    switch (p.state) {
      case LogFollowState.following:
        f.active = true;
      case LogFollowState.rotated:
        f.rotations++;
      case LogFollowState.truncated:
        f.truncations++;
      case LogFollowState.stopped:
        f
          ..active = false
          ..stopReason = p.reason;
    }
  }

  CommandEntry? _entryForCrid(String? crid) {
    if (crid == null) return null;
    final p = _pending[crid];
    return p?.ref is CommandEntry ? p!.ref! as CommandEntry : null;
  }

  /// requestId 로 찾고, 없으면 crid 로 찾아 requestId 를 묶는다(조회 결과는 `q-…` requestId).
  CommandEntry? _entryFor(String roomId, String requestId, String? crid) {
    final r = _rooms[roomId];
    if (r == null) return null;
    for (final e in r.timeline.reversed) {
      if (e is CommandEntry && e.requestId == requestId) return e;
    }
    final e = _entryForCrid(crid);
    if (e != null && e.roomId == roomId && e.requestId == null) {
      e.requestId = requestId;
      return e;
    }
    return null;
  }

  /// challenge 가 가리키는 우리 명령. `command.prepared` 보다 challenge 가 먼저 올 수 있으므로
  /// requestId 가 아직 없으면 보낸 원문(`@c` 뒤)이 challenge 원문과 같은 명령을 고른다.
  CommandEntry? _commandFor(RoomView r, ApprovalChallenge c) {
    for (final e in r.timeline.reversed) {
      if (e is! CommandEntry || e.mode != InputMode.direct) continue;
      if (e.requestId == c.requestId) {
        return directCommand(e.text) == c.text ? e : null;
      }
    }
    for (final e in r.timeline.reversed) {
      if (e is CommandEntry &&
          e.mode == InputMode.direct &&
          e.requestId == null &&
          e.state == null &&
          directCommand(e.text) == c.text) {
        return e;
      }
    }
    return null;
  }

  void _onChallenge(ApprovalChallenge c) {
    final h = hello;
    final r = _rooms[c.roomId];
    if (r != null && _locked) {
      // 잠긴 동안에는 보여 주지도 서명하지도 않는다. 우리 연결 흐름이면 연결을 접는다(줄이는
      // 동작). 명령 승인은 Bridge 에서 30초 뒤 만료된다.
      if (c.kind.isConnect &&
          r.sessionId == c.sessionId &&
          const {
            ConnectStage.requested,
            ConnectStage.hostkeyCheck,
            ConnectStage.awaitingApproval,
          }.contains(r.stage) &&
          link == LinkState.online) {
        r
          ..stage = ConnectStage.failed
          ..lastError = 'app.locked';
        disconnectRoom(r.roomId);
      }
      _addEntry(r, const NoticeEntry('approval.locked'));
      return;
    }
    // 세션·세대·대상·프로필·종류가 지금 방 상태와 같아야 한다. 세션 ID 와 세대는 이 폰이 시작한
    // 연결의 `connection.state` 로 먼저 알고 있어야 한다(모르면 받지 않는다).
    var ok =
        h != null &&
        r != null &&
        c.bridgeId.toLowerCase() == h.bridgeId.toLowerCase() &&
        c.deviceId.toLowerCase() == h.deviceId.toLowerCase() &&
        !_prompts.containsKey(c.challengeId) &&
        r.sessionId != null &&
        r.sessionId == c.sessionId &&
        r.generation == c.generation &&
        r.info.target == c.target &&
        (r.info.kind == RoomKind.ssh) == !c.kind.isDb &&
        r.info.profileId == c.profileId;
    if (ok && c.kind.isConnect) {
      ok = const {
        ConnectStage.requested,
        ConnectStage.hostkeyCheck,
        ConnectStage.awaitingApproval,
      }.contains(r.stage);
      if (ok) r.stage = ConnectStage.awaitingApproval;
    } else if (ok) {
      final e = _commandFor(r, c);
      ok = e != null && !e.isFinished;
      if (ok) {
        e
          ..requestId ??= c.requestId
          ..state = CommandState.awaitingAuth;
      }
    }
    if (!ok) {
      // 우리가 시작하지 않은 승인 요청은 보여 주지도, 서명하지도 않는다.
      if (r != null) _addEntry(r, const NoticeEntry('approval.unsolicited'));
      return;
    }
    _prompts[c.challengeId] = ApprovalPrompt(c, _monotonic());
  }

  /// `secret.request`. 이 폰이 시작하고 승인(서명)한 연결 시도에만 입력창을 띄운다.
  ///
  /// SSH 를 거치는 DB 는 SSH 비밀과 DB 비밀을 따로 받는다(§10.8). 그래서 같은 시도에서 첫 요청의
  /// 필드를 모두 보낸 뒤(`authenticating`) 오는 요청도 받는다. 단 이미 보낸 필드를 다시 묻거나,
  /// 아직 답하지 않은 요청이 있거나, 시도당 [maxSecretRequestsPerAttempt] 를 넘으면 버린다.
  void _onSecretRequest(SecretRequestPayload p) {
    final r = _rooms[p.roomId];
    final approved = r != null &&
        r.sessionId != null &&
        _prompts.values.any(
          (x) =>
              x.challenge.roomId == p.roomId &&
              x.challenge.kind.isConnect &&
              x.challenge.sessionId == r.sessionId &&
              x.challenge.generation == r.generation &&
              x.state == ApprovalPromptState.sent,
        );
    final count = _secretRequestsByRoom[p.roomId] ?? 0;
    final sent = _sentFieldsByRoom[p.roomId] ?? const <String>{};
    final previous = _secrets[p.attemptId];
    final ok =
        r != null &&
        approved &&
        const {
          ConnectStage.awaitingApproval,
          ConnectStage.awaitingSecret,
          ConnectStage.authenticating,
        }.contains(r.stage) &&
        // 첫 요청 전에는 `authenticating` 일 수 없다. keyboard-interactive(L2)만 예외: 승인
        // 뒤 미리 물을 것이 없어 `authenticating` 에서 서버 질문이 처음 온다.
        (r.stage != ConnectStage.authenticating ||
            count > 0 ||
            p.fields.every((f) => SecretFieldNames.isKbd(f.field))) &&
        count < maxSecretRequestsPerAttempt &&
        !_secrets.values.any(
          (x) => x.roomId == p.roomId && x.state == SecretPromptState.waiting,
        ) &&
        (previous == null || previous.roomId == p.roomId) &&
        !p.fields.any((f) => sent.contains(f.field));
    if (!ok) {
      // 승인하지 않은 연결의 비밀 요청은 버린다 (비밀번호를 묻는 가짜 화면 방지).
      if (r != null) _addEntry(r, const NoticeEntry('secret.unsolicited'));
      return;
    }
    _secretRequestsByRoom[p.roomId] = count + 1;
    r.stage = ConnectStage.awaitingSecret;
    _secrets[p.attemptId] = SecretPrompt(p);
  }

  void _onSessionEnded(SessionEndedPayload p) {
    final r = _rooms[p.roomId];
    if (r == null) return;
    if (r.sessionId != null && r.sessionId != p.sessionId) return;
    // 세션이 끝나면 Bridge 가 구독도 끝낸다(`log.state` 가 먼저 오지 않았어도).
    final f = r.follow;
    if (f != null && f.active) {
      f
        ..active = false
        ..stopReason ??= p.reason.wire;
    }
    for (final e in r.timeline) {
      if (e is CommandEntry && !e.isFinished) {
        e
          ..state = CommandState.unknown
          ..lostLocally = true;
      }
    }
    for (final x in _prompts.values) {
      if (x.challenge.roomId == p.roomId &&
          (x.state == ApprovalPromptState.waiting ||
              x.state == ApprovalPromptState.signing)) {
        x.state = ApprovalPromptState.voided;
      }
    }
    for (final x in _secrets.values) {
      if (x.roomId == p.roomId && x.state == SecretPromptState.waiting) {
        x.state = SecretPromptState.voided;
      }
    }
    final failedSetup =
        r.stage != ConnectStage.connected &&
        r.stage != ConnectStage.detached &&
        r.stage != ConnectStage.idle;
    r
      ..endReason = p.reason
      ..ownsSession = false
      ..sessionId = null
      ..generation = null
      ..remaining = null
      ..expiringSoon = false
      ..session = SessionState.closed
      ..cwdVerified = false
      ..stage = r.stage == ConnectStage.hostkeyUnknown
          ? ConnectStage.hostkeyUnknown
          : (failedSetup ? ConnectStage.failed : ConnectStage.idle);
    _addEntry(r, NoticeEntry('session.ended', p.reason.wire));
  }

  void _onEnrollmentPending(ApprovalKeyPendingPayload p, String? crid) {
    final h = hello;
    final spki = enrollment.spkiDer;
    if (enrollment.stage != EnrollmentStage.sent ||
        h == null ||
        spki == null ||
        (crid != null && crid != enrollment.clientRequestId)) {
      return;
    }
    _pending.remove(crid);
    if (approvalKeyFingerprint(spki) != p.fingerprint) {
      enrollment
        ..stage = EnrollmentStage.failed
        ..error = 'fingerprint_mismatch';
      return;
    }
    enrollment
      ..stage = EnrollmentStage.pending
      ..enrollmentId = p.enrollmentId
      ..fingerprint = p.fingerprint
      ..code = enrollmentCode(
        bridgeId: h.bridgeId,
        deviceId: h.deviceId,
        spkiDer: spki,
        serverNonce: p.serverNonce,
      );
    // 이 휴대폰의 키는 이제 이것이다(PC 에는 이전에 승인한 키가 남아 있을 수 있다).
    localKeyFingerprint = p.fingerprint;
    serverKeyStatus = ServerKeyStatus.pending;
  }

  // ------------------------------------------------------------ helpers

  RoomView _requireRoom(String roomId) {
    final r = _rooms[roomId];
    if (r == null) throw StateError('unknown room');
    return r;
  }

  void _addEntry(RoomView r, RoomEntry e) {
    r.timeline.add(e);
    if (r.timeline.length > maxTimeline) {
      r.timeline.removeRange(0, r.timeline.length - maxTimeline);
    }
    _trimTimeline(r);
  }

  /// 방 기록의 바이트 합을 [maxTimelineBytes] 아래로: 오래된 것부터, 끝난 명령·안내는 빼고 끝나지
  /// 않은 명령은 결과만 지운다(상태는 남긴다).
  void _trimTimeline(RoomView? r) {
    if (r == null) return;
    var total = 0;
    for (final e in r.timeline) {
      if (e is CommandEntry) total += e.approxBytes;
    }
    if (total <= maxTimelineBytes) return;
    var i = 0;
    while (total > maxTimelineBytes && i < r.timeline.length) {
      final e = r.timeline[i];
      if (e is! CommandEntry) {
        i++;
        continue;
      }
      final before = e.approxBytes;
      if (e.isFinished) {
        r.timeline.removeAt(i);
        total -= before;
        continue;
      }
      e.clearResults();
      total -= before - e.approxBytes;
      i++;
    }
  }

  /// 로그 줄을 더한다. 방마다 [maxLogLines] 줄, 이 저장소 전체 [maxLogBytesTotal] 바이트.
  /// 넘으면 이 방의 오래된 줄부터, 그래도 넘으면 다른 방의 오래된 줄부터 버린다.
  void _addLogLines(RoomView r, List<String> lines) {
    r.logLinesReceived += lines.length;
    final at = _wallClock();
    for (final l in lines) {
      r.logLines.add(l);
      r.logTimes.add(at);
      r.logBytes += utf8ByteLength(l);
    }
    if (r.logLines.length > maxLogLines) {
      final drop = r.logLines.length - maxLogLines;
      for (var i = 0; i < drop; i++) {
        r.logBytes -= utf8ByteLength(r.logLines[i]);
      }
      r.dropLogFront(drop);
    }
    var total = _rooms.values.fold<int>(0, (a, x) => a + x.logBytes);
    for (final victim in [r, ..._rooms.values.where((x) => !identical(x, r))]) {
      var n = 0;
      while (total > maxLogBytesTotal && n < victim.logLines.length) {
        final b = utf8ByteLength(victim.logLines[n]);
        victim.logBytes -= b;
        total -= b;
        n++;
      }
      if (n > 0) victim.dropLogFront(n);
      if (total <= maxLogBytesTotal) break;
    }
  }

  static int _listingBytes(SftpListPayload p) =>
      p.path.length +
      p.entries.fold<int>(0, (a, e) => a + e.name.length + 16);

  static int _rowBytes(List<DbCell> row) =>
      row.fold<int>(0, (a, c) => a + (c.v?.length ?? 0) + 8);

  void _notify() {
    if (!_disposed) notifyListeners();
  }

  @override
  void dispose() {
    _disposed = true;
    _reconnectTimer?.cancel();
    _graceTimer?.cancel();
    favorites.dispose();
    ai.dispose();
    talks.dispose();
    for (final t in _timers) {
      t.cancel();
    }
    _timers.clear();
    unawaited(_session?.close());
    super.dispose();
  }

  @override
  String toString() => 'RoomRepository($bridgeId, ${link.name})';
}

class _RepoAiLink implements AiLink {
  _RepoAiLink(this._r);
  final RoomRepository _r;

  @override
  bool get online => _r.link == LinkState.online && _r._session != null;

  @override
  void send(Envelope e) {
    final s = _r._session;
    if (s == null || !online) throw StateError('not connected');
    s.send(e);
  }

  @override
  void sendFrame(String frame) {
    final s = _r._session;
    if (s == null || !online) throw StateError('not connected');
    s.sendFrame(frame);
  }
}

/// hello 에서 이 저장소가 쓰는 값.
class HelloPayloadView {
  const HelloPayloadView(this.bridgeId, this.deviceId, this.supportsRooms);

  final String bridgeId;
  final String deviceId;
  final bool supportsRooms;
}
