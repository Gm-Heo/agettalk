// PROTOCOL.md §11 예시와 맞춘 고정 프레임(test/fixtures/ai_v1_frames.json)을 실제 엄격 파서로 읽는다.
// 출처: 그 파일의 "_source" — 문서에서 손으로 옮긴 것이며 Rust 가 만든 프레임이 아니다(S10 리뷰에서
// Rust 는 건드리지 않음). Rust 가 만든 고정 파일이 생기면 그것으로 바꾼다.
import 'dart:convert';
import 'dart:io';

import 'package:agettalk/dev/server_frames.dart';
import 'package:agettalk/protocol/protocol.dart';
import 'package:flutter_test/flutter_test.dart';

Map<String, Object?> _load() =>
    jsonDecode(File('test/fixtures/ai_v1_frames.json').readAsStringSync())
        as Map<String, Object?>;

String _frame(Map<String, Object?> f) => serverFrame(
  f['type']! as String,
  f['payload']! as Map<String, Object?>,
  sequence: f['sequence'] as int?,
);

void main() {
  final doc = _load();
  final frames = (doc['frames']! as List).cast<Map<String, Object?>>();
  final malformed = (doc['malformedPersisted']! as List)
      .cast<Map<String, Object?>>();

  test('the fixture states its source', () {
    expect(doc['_source'], contains('PROTOCOL.md §11'));
    expect(doc['_source'], contains('NOT captured from the Rust bridge'));
  });

  test('every §11 example frame parses as an AI event', () {
    final types = <String>{};
    for (final f in frames) {
      final ev = IncomingEvent.parse(_frame(f));
      expect(ev, isA<AiServerEvent>(), reason: '${f['type']}');
      types.add(f['type']! as String);
      // 세션 해석도 같은 결과다(정상 프레임은 영향 없음).
      expect(IncomingEvent.parseForSession(_frame(f)), isA<AiServerEvent>());
    }
    // §11.2 표의 서버 이벤트(approval.challenge 는 §10.3 형식이라 rooms 시험에서 본다).
    expect(types, {
      'room.state',
      'message.accepted',
      'room.create.failed',
      'message.user',
      'message.delivery',
      'message.delta',
      'message.output',
      'screen.snapshot',
      'room.activity',
      'interaction.detected',
      'approval.resolved',
      'interaction.resolved',
      'lease.lost',
      'session.ended',
      'room.history_cleared',
      'history.unavailable',
      'stream.gap',
      'sync.gap',
      'sync.snapshot',
      'sync.complete',
      'history.page.result',
    });
  });

  test('selected values from the examples', () {
    AiPayload p(int i) =>
        (IncomingEvent.parse(_frame(frames[i])) as AiServerEvent).payload;
    final s = p(1) as AiRoomState;
    expect(s.sessionId, isNull);
    expect(s.profileName, isNull);
    expect(s.historyUnavailable, isTrue);
    expect(s.lease.holderName, 'iPad');
    final u = p(6) as AiMessageUser;
    expect(u.redacted, isTrue);
    final menu = p(14) as AiInteractionDetected;
    expect(menu.answerable, isFalse);
    expect(menu.actionDigest, isNull);
    final snap = frames.firstWhere((f) => f['type'] == 'sync.snapshot');
    final ss =
        (IncomingEvent.parse(_frame(snap)) as AiServerEvent).payload
            as AiSyncSnapshot;
    expect(ss.rooms.single.history, 'damaged');
    expect(ss.rooms.single.events.single.seq, 16);
    expect(ss.rooms.single.skippedAt, isEmpty);
  });

  test('malformed persisted examples: refused by parse, surfaced by the session parser', () {
    for (final f in malformed) {
      final frame = _frame(f);
      expect(
        () => IncomingEvent.parse(frame),
        throwsA(anything),
        reason: '${f['type']}',
      );
      final ev = IncomingEvent.parseForSession(frame);
      expect(ev, isA<MalformedAiPersistedEvent>(), reason: '${f['type']}');
      expect((ev as MalformedAiPersistedEvent).sequence, f['sequence']);
      expect(ev.roomIdHint, 'room-ai-1');
    }
  });

  test(
    'the same malformed events inside a page are skipped, the rest kept',
    () {
      final page = frames.firstWhere((f) => f['type'] == 'history.page.result');
      final payload = Map.of(page['payload']! as Map<String, Object?>);
      payload['events'] = [
        ...(payload['events']! as List),
        for (final f in malformed)
          {
            'seq': f['sequence'],
            'type': f['type'],
            'timestamp': '2026-12-07T00:00:00Z',
            'payload': f['payload'],
          },
      ];
      final r =
          (IncomingEvent.parse(
                serverFrame('history.page.result', payload),
              ) as AiServerEvent).payload
              as AiHistoryPageResult;
      expect(r.events.map((e) => e.seq), [12]);
      expect(r.skippedAt, [1, 1, 1]);
    },
  );
}
