import 'dart:async';
import 'dart:convert';

import 'package:agettalk/dev/server_frames.dart';
import 'package:agettalk/security/pinned_tls_connector.dart';
import 'package:agettalk/security/security_exception.dart';
import 'package:agettalk/session/bridge_session.dart';

const fbBridgeId = '00000000-0000-4000-8000-000000000001';
const fbDeviceId = '6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b';

/// 시험이 직접 조종하는 Bridge 연결. 보낸 프레임을 기록하고, 서버 이벤트는 [event] 로 넣는다.
class FakeConnection implements PinnedConnection {
  final StreamController<String> _in = StreamController<String>();
  final List<String> rawSent = [];
  final List<Map<String, Object?>> sent = [];
  bool closed = false;

  @override
  String get verifiedServerKeyFingerprint =>
      'sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';

  @override
  Stream<String> get incomingFrames => _in.stream;

  void push(String frame) => _in.add(frame);

  void event(
    String type,
    Map<String, Object?> payload, {
    String? roomId,
    String? crid,
    int? sequence,
  }) => push(
    serverFrame(
      type,
      payload,
      roomId: roomId,
      clientRequestId: crid,
      sequence: sequence,
    ),
  );

  @override
  void sendFrame(String frame) {
    if (closed) throw StateError('closed');
    rawSent.add(frame);
    sent.add(jsonDecode(frame) as Map<String, Object?>);
  }

  List<Map<String, Object?>> ofType(String type) =>
      sent.where((m) => m['type'] == type).toList();

  Map<String, Object?> last(String type) => ofType(type).last;

  String crid(Map<String, Object?> m) => m['clientRequestId']! as String;

  Map<String, Object?> payload(Map<String, Object?> m) =>
      m['payload']! as Map<String, Object?>;

  List<String> get types => [for (final m in sent) m['type']! as String];

  /// 네트워크가 끊긴 것처럼 끝낸다.
  void drop() {
    if (closed) return;
    closed = true;
    _in.addError(const BridgeSecurityException(SecurityErrorCodes.netFailure));
    unawaited(_in.close());
  }

  @override
  Future<void> close([int? closeCode]) async {
    if (closed) return;
    closed = true;
    await _in.close();
  }
}

class FakeConnector implements BridgeConnector {
  FakeConnector({
    this.bridgeId = fbBridgeId,
    this.deviceId = fbDeviceId,
    this.historyEpoch,
    this.aiGroup = false,
    this.aiOrch = false,
    this.aiSched = false,
    this.aiActivity = false,
    this.extraCaps = const [],
  });

  final String bridgeId;
  final String deviceId;

  /// hello 가 `ai.group.v1`(AI Talk 단체방)도 알린다([historyEpoch] 가 있을 때만 의미가 있다).
  bool aiGroup;

  /// hello 가 `ai.orch.v1`(작업·위임)·`ai.sched.v1`(스케줄)도 알린다([aiGroup] 일 때만 의미가 있다).
  bool aiOrch;
  bool aiSched;

  /// hello 가 `ai.activity.v1`(lane 의 도구 목록)도 알린다([aiGroup] 일 때만 의미가 있다).
  bool aiActivity;

  /// hello 가 더 알리는 capability(예: `browser.view.v1`).
  List<String> extraCaps;

  /// 값이 있으면 hello 가 `ai.v1` 과 이 epoch 를 알린다. 시험이 바꿀 수 있다(기록 재생성).
  String? historyEpoch;

  /// hello 의 `sequence`(그 순간의 마지막 커밋 seq).
  int helloSequence = 0;
  final List<FakeConnection> opened = [];

  FakeConnection get current => opened.last;

  @override
  Future<PinnedConnection> open() async {
    final c = FakeConnection()
      ..push(
        helloFrame(
          bridgeId: bridgeId,
          deviceId: deviceId,
          historyEpoch: historyEpoch,
          sequence: helloSequence,
          aiGroup: aiGroup,
          aiOrch: aiOrch,
          aiSched: aiSched,
          aiActivity: aiActivity,
          extraCaps: extraCaps,
        ),
      );
    opened.add(c);
    return c;
  }
}

Map<String, Object?> roomStatePayload({
  String roomId = 'room-1',
  String kind = 'ssh',
  String state = 'none',
  String profileId = 'prof-1',
  Map<String, Object?>? follow,
}) => {
  'v': 1,
  'roomId': roomId,
  'kind': kind,
  'name': 'app-server',
  'envLabel': 'prod',
  'profileId': profileId,
  'target': 'support@host.example:22',
  'state': state,
  'follow': ?follow,
};
