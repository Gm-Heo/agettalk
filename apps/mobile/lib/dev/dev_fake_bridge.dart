/// 개발용 가짜 Bridge ([kDevFakeBridge] 일 때만). 화면을 기기 없이 돌려 보기 위한 것이며 실제
/// 원격 서버에 연결하지 않는다. 받은 `secret.submit` 값은 해석 즉시 버리고 어디에도 두지 않는다.
///
/// 응답은 모두 실제 엄격 파서([IncomingEvent.parse])를 통과해야 하므로 프레임 형식 점검도 된다.
library;

import 'dart:async';
import 'dart:convert';

import '../protocol/approve_v1.dart';
import '../protocol/ids.dart';
import '../protocol/rooms.dart';
import '../security/pinned_tls_connector.dart';
import '../session/bridge_session.dart';
import 'dev_fake_ai.dart';
import 'dev_fake_talk.dart';
import 'server_frames.dart';

const String devFakeBridgeId = '0f0f0f0f-0000-4000-8000-00000000d0d0';
const String devFakeDeviceId = '0f0f0f0f-0000-4000-8000-00000000d1d1';

class DevFakeConnector implements BridgeConnector {
  /// [latency] 가 0이면 프레임을 microtask 로 보낸다(시험이 시간에 기대지 않고 이벤트 큐만 비우면
  /// 된다). [aiStore] 를 주면 AI 기록을 그 저장소에 둔다(시험마다 새 상태).
  DevFakeConnector({
    this.latency = const Duration(milliseconds: 30),
    this.aiStore,
    this.talkStep = const Duration(milliseconds: 700),
  });

  final Duration latency;
  final DevFakeAiStore? aiStore;

  /// AI Talk 가짜 출력 간격([Duration.zero] 면 바로).
  final Duration talkStep;

  @override
  Future<PinnedConnection> open() async =>
      DevFakeBridge(latency: latency, aiStore: aiStore, talkStep: talkStep);
}

class _FakeRoom {
  _FakeRoom(this.id, this.kind, this.name, this.target);

  final String id;
  final RoomKind kind;
  final String name;
  final String target;
  String state = 'none';
  String? sessionId;
  int generation = 0;
  String? attemptId;
  final Set<String> secretsGot = {};
  final Map<String, ({String requestId, String text})> challenges = {};
  String cwd = '/home/dev';

  Map<String, Object?> statePayload() => {
    'v': 1,
    'roomId': id,
    'kind': kind.wire,
    'name': name,
    'envLabel': 'dev',
    'profileId': 'prof-dev-${kind.wire}',
    'target': target,
    'state': state,
    if (state == 'connected') 'remainingMs': 600000,
    if (state == 'connected' && kind == RoomKind.ssh) 'cwd': cwd,
  };
}

class DevFakeBridge implements PinnedConnection {
  DevFakeBridge({
    this.latency = const Duration(milliseconds: 30),
    DevFakeAiStore? aiStore,
    Duration talkStep = const Duration(milliseconds: 700),
  }) {
    _ai = DevFakeAi(
      store: aiStore,
      (type, payload, {room, crid, sequence}) => _emit(
        serverFrame(
          type,
          payload,
          roomId: room,
          clientRequestId: crid,
          sequence: sequence,
        ),
      ),
      bridgeId: devFakeBridgeId,
      deviceId: devFakeDeviceId,
    );
    _talk = DevFakeTalk(
      store: aiStore,
      (type, payload, {room, crid, sequence}) => _emit(
        serverFrame(
          type,
          payload,
          roomId: room,
          clientRequestId: crid,
          sequence: sequence,
        ),
      ),
      deviceId: devFakeDeviceId,
      bridgeId: devFakeBridgeId,
      step: talkStep,
    );
    _ai.extraSnapshotRooms = () => [_talk.snapshotRoom()];
    _emit(
      helloFrame(
        bridgeId: devFakeBridgeId,
        deviceId: devFakeDeviceId,
        historyEpoch: _ai.epoch,
        aiGroup: true,
        aiOrch: true,
        aiSched: true,
      ),
    );
  }

  /// AI Talk 단체방 시나리오. seq·기록은 [_ai] 와 같은 저장소를 쓴다.
  late final DevFakeTalk _talk;

  /// AI CLI 방 시나리오(S10). 기록은 연결이 바뀌어도 남아 재접속 replay 를 보여 준다.
  late final DevFakeAi _ai;

  final StreamController<String> _out = StreamController<String>();
  bool _closed = false;
  int _seq = 0;
  final Map<String, _FakeRoom> _rooms = {
    'room-dev-ssh': _FakeRoom(
      'room-dev-ssh',
      RoomKind.ssh,
      '개발 서버',
      'support@dev-host.example:22',
    ),
    'room-dev-db': _FakeRoom(
      'room-dev-db',
      RoomKind.db,
      '개발 DB',
      'app@db.dev.example:3306/shop',
    ),
  };

  @override
  String get verifiedServerKeyFingerprint =>
      'sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';

  @override
  Stream<String> get incomingFrames => _out.stream;

  /// 프레임이 도착하기까지의 지연.
  final Duration latency;

  void _emit(String frame) {
    if (_closed) return;
    void deliver() {
      if (!_closed) _out.add(frame);
    }

    // 실제 네트워크처럼 다음 이벤트 루프에서 도착한다(0이면 보낸 순서대로 microtask 로).
    if (latency == Duration.zero) {
      scheduleMicrotask(deliver);
    } else {
      Timer(latency, deliver);
    }
  }

  void _event(
    String type,
    Map<String, Object?> payload, {
    String? room,
    String? crid,
  }) => _emit(serverFrame(type, payload, roomId: room, clientRequestId: crid));

  @override
  void sendFrame(String frame) {
    if (_closed) throw StateError('closed');
    final m = jsonDecode(frame) as Map<String, Object?>;
    final type = m['type']! as String;
    final crid = m['clientRequestId'] as String?;
    final p = m['payload']! as Map<String, Object?>;
    // 단체방 명령을 먼저 본다(`message.send` 등은 roomId 로 단체방·AI 방을 나눈다).
    if (_talk.handle(type, p, crid)) return;
    if (_ai.handle(type, p, crid)) return;
    switch (type) {
      case 'room.list':
        _event('room.list.result', {
          'rooms': [
            for (final r in _rooms.values) r.statePayload(),
            ..._ai.listPayloads(),
            ..._talk.listPayloads(),
          ],
        }, crid: crid);
        _talk.afterList();
      case 'room.connect':
        _connect(_rooms[p['roomId']]!, crid);
      case 'approval.sign':
        if (_ai.signed(p['challengeId']! as String, crid)) return;
        if (_talk.signed(p['challengeId']! as String, crid)) return;
        _signed(p['challengeId']! as String, crid);
      case 'secret.submit':
        // 값은 읽지 않고 버린다.
        _secret(p['attemptId']! as String, p['field']! as String, crid);
      case 'input.submit':
        _input(_rooms[p['roomId']]!, p['text']! as String, crid);
      case 'room.disconnect':
        _end(_rooms[p['roomId']]!, 'cancelled', crid);
      case 'session.keepalive' || 'room.attach':
        final r = _rooms[p['roomId']]!;
        _event('room.state', r.statePayload(), room: r.id, crid: crid);
      case 'command.cancel':
        final r = _rooms[p['roomId']]!;
        _event('command.state', {
          'v': 1,
          'roomId': r.id,
          'requestId': p['requestId'],
          'state': 'cancelled',
        }, room: r.id, crid: crid);
      case 'approvalKey.enroll':
        final spki = base64.decode(p['spkiDer']! as String);
        _event('approvalKey.pending', {
          'v': 1,
          'enrollmentId': 'enr-${_seq++}',
          'serverNonce': randomB64Url32(),
          'fingerprint': approvalKeyFingerprint(spki),
        }, crid: crid);
      default:
        _event('error', {
          'code': 'proto.not_implemented',
          'message': 'proto.not_implemented',
        }, crid: crid);
    }
  }

  void _connect(_FakeRoom r, String? crid) {
    r
      ..sessionId = 'sess-${_seq++}'
      ..generation += 1
      ..state = 'hostkey_check'
      ..secretsGot.clear();
    _event('connection.state', _conn(r), room: r.id, crid: crid);
    r.state = 'awaiting_approval';
    final id = 'ch-${generateUuidV4()}';
    r.challenges[id] = (requestId: 'conn-${_seq++}', text: '');
    _challenge(r, id, r.kind == RoomKind.ssh ? ChallengeKind.sshConnect : ChallengeKind.dbConnect);
  }

  void _challenge(_FakeRoom r, String id, ChallengeKind kind) {
    final c = r.challenges[id]!;
    _event('approval.challenge', challengePayload(
      challengeId: id,
      kind: kind,
      bridgeId: devFakeBridgeId,
      deviceId: devFakeDeviceId,
      requestId: c.requestId,
      roomId: r.id,
      sessionId: r.sessionId!,
      generation: r.generation,
      target: r.target,
      profileId: 'prof-dev-${r.kind.wire}',
      profileDigest: hexDigestOf(utf8.encode('dev-profile-${r.kind.wire}')),
      cwd: r.kind == RoomKind.ssh && !kind.isConnect ? r.cwd : '',
      hostKey: r.kind == RoomKind.ssh
          ? 'SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE'
          : null,
      text: c.text,
      expiresAt: formatRfc3339(DateTime.now().add(const Duration(seconds: 30))),
    ), room: r.id);
  }

  Map<String, Object?> _conn(_FakeRoom r) => {
    'v': 1,
    'roomId': r.id,
    'sessionId': r.sessionId,
    'generation': r.generation,
    'state': r.state,
  };

  void _signed(String challengeId, String? crid) {
    final r = _rooms.values.firstWhere((x) => x.challenges.containsKey(challengeId));
    final c = r.challenges.remove(challengeId)!;
    if (c.text.isEmpty) {
      r
        ..attemptId = 'att-${_seq++}'
        ..state = 'awaiting_secret';
      _event('secret.request', {
        'v': 1,
        'roomId': r.id,
        'attemptId': r.attemptId,
        'fields': [
          {
            'field': r.kind == RoomKind.ssh ? 'sshPassword' : 'dbPassword',
            'prompt': r.kind == RoomKind.ssh ? 'sshPassword' : 'dbPassword',
            'echo': false,
          },
        ],
      }, room: r.id, crid: crid);
    } else {
      _run(r, c.requestId, c.text, crid);
    }
  }

  void _secret(String attemptId, String field, String? crid) {
    final r = _rooms.values.firstWhere((x) => x.attemptId == attemptId);
    r.secretsGot.add(field);
    r.state = 'authenticating';
    _event('connection.state', _conn(r), room: r.id, crid: crid);
    r.state = 'connected';
    _event('connection.state', _conn(r), room: r.id, crid: crid);
    if (r.kind == RoomKind.ssh) {
      _event('cwd.updated', {'v': 1, 'roomId': r.id, 'path': r.cwd, 'verified': true}, room: r.id);
    }
  }

  void _input(_FakeRoom r, String text, String? crid) {
    final command = directCommand(text);
    if (command == null) {
      _query(r, crid);
      return;
    }
    final rid = 'req-${_seq++}';
    final readOnly = RegExp(r'^(ls|pwd|SELECT)\b').hasMatch(command);
    _event('command.prepared', {
      'v': 1,
      'roomId': r.id,
      'requestId': rid,
      'policy': readOnly ? 'auto_readonly' : 'approval_required',
    }, room: r.id, crid: crid);
    if (readOnly) {
      _run(r, rid, command, crid);
    } else {
      final id = 'ch-${generateUuidV4()}';
      r.challenges[id] = (requestId: rid, text: command);
      _challenge(r, id, r.kind == RoomKind.ssh ? ChallengeKind.sshExec : ChallengeKind.dbQuery);
    }
  }

  void _run(_FakeRoom r, String rid, String command, String? crid) {
    void state(String s, [int? exit]) => _event('command.state', {
      'v': 1,
      'roomId': r.id,
      'requestId': rid,
      'state': s,
      'exitCode': ?exit,
    }, room: r.id, crid: crid);
    state('executing');
    if (r.kind == RoomKind.ssh) {
      _event('output.chunk', {
        'v': 1,
        'roomId': r.id,
        'requestId': rid,
        'stream': 'stdout',
        'text': '(개발용 가짜 출력) \$ $command\nok\n',
        'seq': 0,
      }, room: r.id, crid: crid);
    } else {
      _dbResult(r, rid, crid);
    }
    state('completed', 0);
  }

  void _dbResult(_FakeRoom r, String rid, String? crid) {
    _event('db.result.schema', {
      'v': 1,
      'roomId': r.id,
      'requestId': rid,
      'columns': [
        {'name': 'id', 'type': 'BIGINT'},
        {'name': 'status', 'type': 'VARCHAR'},
      ],
    }, room: r.id, crid: crid);
    _event('db.result.rows', {
      'v': 1,
      'roomId': r.id,
      'requestId': rid,
      'rows': [
        [
          {'t': 'int', 'v': '1'},
          {'t': 'str', 'v': 'paid', 'len': 4, 'trunc': false},
        ],
        [
          {'t': 'int', 'v': '2'},
          {'t': 'null'},
        ],
      ],
      'seq': 0,
    }, room: r.id, crid: crid);
    _event('db.result.done', {
      'v': 1,
      'roomId': r.id,
      'requestId': rid,
      'rowCount': 2,
      'elapsedMs': 3,
    }, room: r.id, crid: crid);
  }

  void _query(_FakeRoom r, String? crid) {
    if (r.kind == RoomKind.ssh) {
      _event('sftp.list', {
        'v': 1,
        'roomId': r.id,
        'path': r.cwd,
        'entries': [
          {'name': 'app.log', 'kind': 'file', 'size': 1200, 'mtime': 1796169600},
          {'name': 'releases', 'kind': 'dir'},
        ],
        'truncated': false,
      }, room: r.id, crid: crid);
    } else {
      _dbResult(r, 'q-${_seq++}', crid);
    }
  }

  void _end(_FakeRoom r, String reason, String? crid) {
    final sid = r.sessionId;
    r
      ..state = 'none'
      ..sessionId = null;
    if (sid != null) {
      _event('session.ended', {'v': 1, 'roomId': r.id, 'sessionId': sid, 'reason': reason}, room: r.id);
    }
    _event('room.state', r.statePayload(), room: r.id, crid: crid);
  }

  @override
  Future<void> close([int? closeCode]) async {
    if (_closed) return;
    _closed = true;
    _talk.close();
    await _out.close();
  }
}
