/// 개발용 가짜 Bridge 의 AI CLI 방 시나리오 (S10). 실제 CLI 를 실행하지 않는다.
///
/// 흐름: 만들기(`room.create{profileId}`) → `awaiting_ready` → [ready] → 출력(delta → 최종본) →
/// 두 번째 메시지에 감지된 질문(yes/no, `yes` 는 서명 필요) → 답·서명 → 재접속하면 같은 epoch 이면
/// replay(+ 덮이는 `sync.gap`), 처음이면 snapshot. 기록은 앱이 살아 있는 동안 메모리에만 있다.
library;

import 'dart:convert';

import '../protocol/ids.dart';
import '../protocol/rooms.dart';
import 'server_frames.dart';

typedef DevAiEmit = void Function(
  String type,
  Map<String, Object?> payload, {
  String? room,
  String? crid,
  int? sequence,
});

class DevAiRoom {
  DevAiRoom(this.id, this.name);
  final String id;
  final String name;
  String phase = 'awaiting_ready';
  int generation = 1;
  String? sessionId = 'sess-ai-1';
  int messages = 0;
}

class DevAiLogged {
  const DevAiLogged(this.seq, this.type, this.at, this.payload);
  final int seq;
  final String type;
  final DateTime at;
  final Map<String, Object?> payload;
}

/// 연결이 바뀌어도 남는 가짜 기록(앱 실행 동안). 앱은 [instance] 하나를 쓰고, 시험은 상태가 다른
/// 시험으로 새지 않게 새 저장소를 만들어 [DevFakeConnector] 에 넘긴다.
class DevFakeAiStore {
  DevFakeAiStore();
  static final DevFakeAiStore instance = DevFakeAiStore();

  final String epoch = List.generate(
    32,
    (i) => '0123456789abcdef'[(i * 7 + 3) % 16],
  ).join();
  int seq = 0;
  final List<DevAiLogged> log = [];
  final Map<String, DevAiRoom> rooms = {
    'room-dev-ai': DevAiRoom('room-dev-ai', 'AI 작업')..phase = 'active',
  };
  final Map<String, ({String roomId, String requestId, String optionId})>
  challenges = {};
  final Map<String, Map<String, Object?>> pendingPrompts = {};
}

const String devAiProfileId = 'exec-dev-claude';
const String devAiProfileName = 'Claude Code (dev)';
const String devAiCwd = r'D:\work\dev';

/// AI 방 `room.state` payload (§11.2).
Map<String, Object?> aiStatePayload({
  required String roomId,
  required String name,
  required String phase,
  required int generation,
  required String? sessionId,
  String profileId = devAiProfileId,
  String? profileName = devAiProfileName,
  bool leaseMine = true,
  bool? historyUnavailable,
}) => {
  'v': 1,
  'roomId': roomId,
  'kind': 'ai',
  'name': name,
  'profileId': profileId,
  'profileName': profileName,
  'phase': phase,
  'generation': generation,
  'sessionId': sessionId,
  'inputLocked': false,
  'emergency': false,
  'lease': {'mine': leaseMine},
  'pty': {'rows': 40, 'cols': 120},
  'access': 'workdir',
  'shell': false,
  'historyUnavailable': ?historyUnavailable,
};

class DevFakeAi {
  DevFakeAi(
    this._emit, {
    required this.bridgeId,
    required this.deviceId,
    DevFakeAiStore? store,
  }) : _s = store ?? DevFakeAiStore.instance;

  final DevAiEmit _emit;
  final String bridgeId;
  final String deviceId;
  final DevFakeAiStore _s;
  int _n = 0;

  /// snapshot 에 더할 방 항목(AI Talk 단체방, dev_fake_talk.dart). 따로 한 프레임으로 보낸다.
  List<Map<String, Object?>> Function()? extraSnapshotRooms;

  String get epoch => _s.epoch;

  List<Map<String, Object?>> listPayloads() => [
    for (final r in _s.rooms.values) _state(r, live: true),
  ];

  Map<String, Object?> _state(DevAiRoom r, {bool live = false}) =>
      aiStatePayload(
        roomId: r.id,
        name: r.name,
        phase: r.phase,
        generation: r.generation,
        sessionId: r.sessionId,
        historyUnavailable: live ? false : null,
      );

  /// 영속 이벤트: 기록에 남기고 seq 를 붙여 보낸다.
  void _persist(String type, Map<String, Object?> p, {String? crid}) {
    final seq = ++_s.seq;
    _s.log.add(DevAiLogged(seq, type, DateTime.now().toUtc(), p));
    _emit(type, p, room: p['roomId'] as String?, crid: crid, sequence: seq);
  }

  void _live(String type, Map<String, Object?> p, {String? crid}) =>
      _emit(type, p, room: p['roomId'] as String?, crid: crid);

  /// AI 방 명령이면 처리하고 true.
  bool handle(String type, Map<String, Object?> p, String? crid) {
    switch (type) {
      case 'exec.profile.list':
        // 요청 기기에만, seq 없음(§11.2). 경로·실행 파일은 보내지 않는다.
        _live('exec.profile.list.result', {
          'v': 1,
          'items': [
            {
              'profileId': devAiProfileId,
              'name': devAiProfileName,
              // AI Talk 초대용(@helper, dev_fake_talk.dart).
              'handle': 'helper',
              'adapterKind': 'claude',
              'state': 'approved',
              'shell': false,
              'access': 'workdir',
              'partialCheck': false,
              'signAllow': false,
              'detectors': 'basic',
              'readiness': 'user_confirm',
              'resume': true,
              'cwdSlots': [
                {'index': 0, 'label': 'dev'},
              ],
            },
          ],
          'truncated': false,
        }, crid: crid);
      case 'sync.request':
        _sync(p['afterSequence']! as int, p['historyEpoch'] as String?, crid);
      // 실행 프로필(`exec-…`)이면 AI 방. 서버도 프로필 종류로 나눈다.
      case 'room.create'
          when (p['profileId'] as String?)?.startsWith('exec-') ?? false:
        final r = DevAiRoom(
          'room-ai-${generateUuidV4()}',
          p['name']! as String,
        );
        _s.rooms[r.id] = r;
        _persist('room.state', _state(r), crid: crid);
      case 'room.ready':
        final r = _room(p);
        if (r == null) return true;
        r.phase = 'active';
        _persist('room.state', _state(r), crid: crid);
        _output(r, '(개발용 가짜 CLI) 준비됐습니다.');
      case 'room.start':
        final r = _room(p);
        if (r == null) return true;
        r
          ..generation += 1
          ..sessionId = 'sess-ai-${r.generation}'
          ..phase = 'active';
        _persist('room.state', _state(r), crid: crid);
      case 'room.stop':
        final r = _room(p);
        if (r == null) return true;
        _persist('session.ended', {
          'v': 1,
          'roomId': r.id,
          'generation': r.generation,
          'sessionId': r.sessionId,
          'reason': 'killed',
        });
        r.phase = 'ended';
        _persist('room.state', _state(r), crid: crid);
      case 'message.key' || 'room.resize' || 'lease.acquire' || 'lease.release':
        final r = _room(p);
        if (r == null) return true;
        _live('room.state', _state(r, live: true), crid: crid);
      case 'message.send':
        _send(p, crid);
      case 'approval.response':
        _approvalResponse(p, crid);
      case 'interaction.input':
        // 직접 입력 답은 이 시나리오에 없다.
        _live('error', {
          'code': 'approval.not_found',
          'message': 'approval.not_found',
        }, crid: crid);
      case 'history.page':
        _page(p, crid);
      // H3: 실행 중이 아닌 방만. 기록을 지우고 영속 `room.history_cleared` 를 남긴다.
      case 'history.clear':
        final r = _room(p);
        if (r == null) return true;
        if (r.phase == 'active') {
          _live('error', {
            'code': 'command.illegal_state',
            'message': 'command.illegal_state',
          }, crid: crid);
          return true;
        }
        _s.log.removeWhere((e) => e.payload['roomId'] == r.id);
        _live('history.clear.result', {'v': 1, 'roomId': r.id}, crid: crid);
        _persist('room.history_cleared', {'v': 1, 'roomId': r.id});
      default:
        return false;
    }
    return true;
  }

  /// `approval.sign` 이 AI challenge 의 것이면 처리하고 true.
  bool signed(String challengeId, String? crid) {
    final c = _s.challenges.remove(challengeId);
    if (c == null) return false;
    _consume(c.roomId, c.requestId, c.optionId, crid);
    return true;
  }

  DevAiRoom? _room(Map<String, Object?> p) => _s.rooms[p['roomId']];

  void _sync(int after, String? epoch, String? crid) {
    final rooms = _s.rooms.values.toList();
    if (epoch != _s.epoch || after == 0) {
      for (final r in rooms) {
        final events = _s.log
            .where((e) => e.payload['roomId'] == r.id)
            .toList();
        final recent = events.length > 50
            ? events.sublist(events.length - 50)
            : events;
        _emit('sync.snapshot', {
          'v': 1,
          'sequence': _s.seq,
          'historyEpoch': _s.epoch,
          'gap': true,
          'rooms': [
            {
              'roomId': r.id,
              'state': _state(r, live: true),
              'events': [for (final e in recent) _wire(e)],
              'more': events.length > recent.length,
              'history': 'ok',
            },
          ],
        }, crid: crid);
      }
      final extra = extraSnapshotRooms?.call() ?? const [];
      if (extra.isNotEmpty) {
        _emit('sync.snapshot', {
          'v': 1,
          'sequence': _s.seq,
          'historyEpoch': _s.epoch,
          'gap': true,
          'rooms': extra,
        }, crid: crid);
      }
    } else {
      final replay = _s.log.where((e) => e.seq > after).toList();
      if (replay.isNotEmpty) {
        // 시나리오: 이 replay 가 덮는 구간의 sync.gap (W 이하이므로 다시 요청하지 않아야 한다).
        _emit('sync.gap', {
          'v': 1,
          'fromSequence': replay.first.seq,
          'toSequence': replay.last.seq,
        });
      }
      for (final e in replay) {
        _emit(
          e.type,
          e.payload,
          room: e.payload['roomId'] as String?,
          sequence: e.seq,
        );
      }
    }
    _emit('sync.complete', {
      'sequence': _s.seq,
      'historyEpoch': _s.epoch,
      'historyUnavailable': <String>[],
    }, crid: crid);
  }

  Map<String, Object?> _wire(DevAiLogged e) => {
    'seq': e.seq,
    'type': e.type,
    'timestamp': formatRfc3339(e.at),
    'payload': e.payload,
  };

  void _page(Map<String, Object?> p, String? crid) {
    final roomId = p['roomId']! as String;
    final before = p['beforeSeq'] as int?;
    final limit = p['limit']! as int;
    final events = _s.log
        .where(
          (e) =>
              e.payload['roomId'] == roomId &&
              (before == null || e.seq < before),
        )
        .toList();
    final page = events.length > limit
        ? events.sublist(events.length - limit)
        : events;
    _emit(
      'history.page.result',
      {
        'v': 1,
        'roomId': roomId,
        'events': [for (final e in page) _wire(e)],
        'more': events.length > page.length,
      },
      room: roomId,
      crid: crid,
    );
  }

  void _send(Map<String, Object?> p, String? crid) {
    final r = _room(p);
    if (r == null) return;
    final id = 'msg-${_s.seq + 1}-${_n++}';
    _live('message.accepted', {
      'v': 1,
      'roomId': r.id,
      'messageId': id,
      'state': 'queued',
      'duplicate': false,
    }, crid: crid);
    final secret = p['secret'] == true;
    // 비밀 값은 읽지 않는다.
    _persist('message.user', {
      'v': 1,
      'roomId': r.id,
      'messageId': id,
      'deviceId': deviceId,
      'clientRequestId': crid,
      if (secret) 'redacted': true else 'text': p['text'],
    });
    _persist('message.delivery', {
      'v': 1,
      'roomId': r.id,
      'messageId': id,
      'state': 'sent',
    });
    r.messages++;
    final out = 'out-${_s.seq}';
    _live('message.delta', {
      'v': 1,
      'roomId': r.id,
      'generation': r.generation,
      'messageId': out,
      'text': '생각하는 중',
      'replaceFrom': 0,
    });
    _live('message.delta', {
      'v': 1,
      'roomId': r.id,
      'generation': r.generation,
      'messageId': out,
      'text': '…',
      'replaceFrom': 6,
    });
    if (r.messages.isOdd) {
      _output(r, '(개발용 가짜 CLI) 메시지를 받았습니다.', messageId: out);
    } else {
      _output(r, 'Overwrite notes.txt? [y/N]', messageId: out);
      _detect(r);
    }
  }

  void _output(DevAiRoom r, String text, {String? messageId}) {
    _persist('message.output', {
      'v': 1,
      'roomId': r.id,
      'generation': r.generation,
      'messageId': messageId ?? 'out-${_s.seq + 1}',
      'origin': 'cli',
      'format': 'plain',
      'text': text,
      'confidence': 'normal',
      'truncated': false,
      'masked': false,
      'screen': false,
    });
  }

  void _detect(DevAiRoom r) {
    final rid = 'ir-${generateUuidV4()}';
    final excerpt = 'Overwrite notes.txt? [y/N]';
    final p = <String, Object?>{
      'v': 1,
      'roomId': r.id,
      'requestId': rid,
      'sessionId': r.sessionId,
      'generation': r.generation,
      'source': 'pty_detected',
      'verificationLevel': 'detected',
      'kind': 'yes_no',
      'title': excerpt,
      'rawExcerpt': excerpt,
      'options': [
        {'id': 'yes', 'label': 'y'},
        {'id': 'no', 'label': 'N'},
      ],
      'screenDigest': hexDigestOf(utf8.encode('screen-$rid')),
      'actionDigest': hexDigestOf(utf8.encode('action-$rid')),
      'expiresAt': formatRfc3339(
        DateTime.now().toUtc().add(const Duration(minutes: 5)),
      ),
      'signOptions': ['yes'],
    };
    _s.pendingPrompts[rid] = p;
    _persist('interaction.detected', p);
  }

  void _approvalResponse(Map<String, Object?> p, String? crid) {
    final rid = p['requestId']! as String;
    final d = _s.pendingPrompts[rid];
    if (d == null) {
      _live('error', {
        'code': 'approval.not_found',
        'message': 'approval.not_found',
      }, crid: crid);
      return;
    }
    final roomId = d['roomId']! as String;
    final option = p['selectedOptionId']! as String;
    if (option == 'no') {
      _consume(roomId, rid, option, crid);
      return;
    }
    final r = _s.rooms[roomId]!;
    final id = 'ch-${generateUuidV4()}';
    _s.challenges[id] = (roomId: roomId, requestId: rid, optionId: option);
    _emit(
      'approval.challenge',
      challengePayload(
        challengeId: id,
        kind: ChallengeKind.aiApprove,
        bridgeId: bridgeId,
        deviceId: deviceId,
        requestId: rid,
        roomId: roomId,
        sessionId: r.sessionId!,
        generation: r.generation,
        target: devAiProfileName,
        profileId: devAiProfileId,
        profileDigest: hexDigestOf(utf8.encode('dev-ai-profile')),
        cwd: devAiCwd,
        text: d['rawExcerpt']! as String,
        expiresAt: formatRfc3339(
          DateTime.now().add(const Duration(seconds: 30)),
        ),
      ),
      room: roomId,
      crid: crid,
    );
  }

  void _consume(String roomId, String rid, String option, String? crid) {
    _s.pendingPrompts.remove(rid);
    _live('approval.resolved', {
      'v': 1,
      'roomId': roomId,
      'requestId': rid,
      'optionId': option,
      'state': 'consumed',
    }, crid: crid);
    _persist('interaction.resolved', {
      'v': 1,
      'roomId': roomId,
      'requestId': rid,
      'state': 'consumed',
      'deviceId': deviceId,
      'optionId': option,
    });
    _persist('interaction.resolved', {
      'v': 1,
      'roomId': roomId,
      'requestId': rid,
      'state': 'handled',
    });
  }
}
