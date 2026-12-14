// AI 방 세션 모델 (S10): 동기화(hwm·snapshot·gap), delta, 전달 상태, 기록 페이지, 메모리 상한,
// 승인 상태 기계(성공·거절·서명 실패·stale·만료), 잠금.
import 'dart:convert';

import 'package:agettalk/dev/dev_fake_ai.dart';
import 'package:agettalk/dev/dev_fake_bridge.dart';
import 'package:agettalk/dev/fake_approval_key_store.dart';
import 'package:agettalk/dev/server_frames.dart';
import 'package:agettalk/protocol/protocol.dart';
import 'package:agettalk/session/ai_room_model.dart';
import 'package:agettalk/session/ai_rooms_controller.dart';
import 'package:agettalk/session/room_models.dart' show LinkState;
import 'package:agettalk/session/room_repository.dart';
import 'package:agettalk/session/secret_input.dart';
import 'package:agettalk/session/sync_client.dart';
import 'package:agettalk/ui/widgets/approval_sheet.dart' show kApprovalDwell;
import 'package:flutter_test/flutter_test.dart';

import '../support/fake_bridge.dart';
import '../support/fake_timers.dart';

const room = 'room-ai-1';
const epochA = '0123456789abcdef0123456789abcdef';
const epochB = 'fedcba9876543210fedcba9876543210';
const digest =
    'sha256:576dd8416de5619ea001d9662291d62444d1292a38e96956bc4651c01f14bca1';
const excerpt = 'Working...\nOverwrite 한글.txt? [y/N]';

Map<String, Object?> aiState({
  String phase = 'active',
  int generation = 2,
  String? sessionId = 'sess-2',
}) => aiStatePayload(
  roomId: room,
  name: 'AI 작업',
  phase: phase,
  generation: generation,
  sessionId: sessionId,
);

Map<String, Object?> out(String id, String text, {int generation = 2}) => {
  'v': 1,
  'roomId': room,
  'generation': generation,
  'messageId': id,
  'origin': 'cli',
  'format': 'plain',
  'text': text,
  'confidence': 'normal',
  'truncated': false,
  'masked': false,
  'screen': false,
};

Map<String, Object?> delta(String id, String text, int from) => {
  'v': 1,
  'roomId': room,
  'generation': 2,
  'messageId': id,
  'text': text,
  'replaceFrom': from,
};

Map<String, Object?> detected({
  String requestId = 'ir-1',
  String? expiresAt = '2026-12-07T00:05:00Z',
}) => {
  'v': 1,
  'roomId': room,
  'requestId': requestId,
  'sessionId': 'sess-2',
  'generation': 2,
  'source': 'pty_detected',
  'verificationLevel': 'detected',
  'kind': 'yes_no',
  'title': 'Overwrite?',
  'rawExcerpt': excerpt,
  'options': [
    {'id': 'yes', 'label': 'y'},
    {'id': 'no', 'label': 'N'},
  ],
  'screenDigest': digest,
  'actionDigest': digest,
  'expiresAt': expiresAt,
  'signOptions': ['yes'],
};

class H {
  H({bool autoReconnect = false}) {
    repo = RoomRepository(
      bridgeId: fbBridgeId,
      deviceId: fbDeviceId,
      displayName: 'PC',
      connector: connector,
      approvalKeys: keys,
      monotonic: () => clock,
      wallClock: () => now,
      aiTimer: timers.create,
      autoReconnect: autoReconnect,
    );
  }

  final connector = FakeConnector(historyEpoch: epochA);
  final keys = FakeApprovalKeyStore();
  final timers = FakeTimers();

  /// 단조 시계. 바꾸기만 하면 타이머는 울리지 않는다(울리려면 [advance]).
  Duration get clock => timers.now;
  set clock(Duration v) => timers.now = v;
  DateTime now = DateTime.utc(2026, 12, 7);

  Future<void> advance(Duration d) async {
    timers.advance(d);
    await pumpEventQueue();
  }

  int get syncRequests => bridge.ofType('sync.request').length;

  /// 서명 확인: 보여 주고, 최소 표시 시간을 기다린 뒤 서명한다.
  Future<void> showAndConfirm(AiApprovalCard c) async {
    c.flow!.markShown();
    clock += AiRoomLimits.approvalDwell;
    await ai.confirmSignature(c);
  }

  late final RoomRepository repo;

  AiRoomsController get ai => repo.ai;
  FakeConnection get bridge => connector.current;
  AiRoom get r => ai.room(room)!;

  Map<String, Object?> lastSync() =>
      bridge.payload(bridge.last('sync.request'));

  Future<void> connect() async {
    await repo.connect();
    await pumpEventQueue();
    bridge.event('room.list.result', {
      'rooms': [aiState()],
    }, crid: bridge.crid(bridge.last('room.list')));
    await pumpEventQueue();
  }

  Future<void> complete(
    int sequence, {
    String epoch = epochA,
    List<String> blocked = const [],
  }) async {
    bridge.event('sync.complete', {
      'sequence': sequence,
      'historyEpoch': epoch,
      'historyUnavailable': blocked,
    }, crid: bridge.crid(bridge.last('sync.request')));
    await pumpEventQueue();
  }

  Future<void> online([int sequence = 0]) async {
    await connect();
    await complete(sequence);
  }

  Future<void> live(
    String type,
    Map<String, Object?> p, {
    int? seq,
    String? crid,
  }) async {
    bridge.event(type, p, roomId: room, crid: crid, sequence: seq);
    await pumpEventQueue();
  }

  Future<void> reconnect() async {
    bridge.drop();
    await pumpEventQueue();
    await connect();
  }

  Future<void> snapshot(
    List<Map<String, Object?>> events, {
    int w = 10,
    bool more = false,
    String epoch = epochA,
  }) async {
    bridge.event('sync.snapshot', {
      'v': 1,
      'sequence': w,
      'historyEpoch': epoch,
      'gap': true,
      'rooms': [
        {
          'roomId': room,
          'state': aiState(),
          'events': events,
          'more': more,
          'history': 'ok',
        },
      ],
    }, crid: bridge.crid(bridge.last('sync.request')));
    await pumpEventQueue();
  }

  Map<String, Object?> challenge({
    String id = 'ch-1',
    String text = excerpt,
    String sessionId = 'sess-2',
    String target = devAiProfileName,
  }) => challengePayload(
    challengeId: id,
    kind: ChallengeKind.aiApprove,
    bridgeId: fbBridgeId,
    deviceId: fbDeviceId,
    requestId: 'ir-1',
    roomId: room,
    sessionId: sessionId,
    generation: 2,
    target: target,
    profileId: devAiProfileId,
    profileDigest: digest,
    cwd: r'D:\work\프로젝트',
    text: text,
    expiresAt: '2026-12-07T00:00:30.000Z',
  );
}

Map<String, Object?> hist(int seq, String type, Map<String, Object?> p) => {
  'seq': seq,
  'type': type,
  'timestamp': '2026-12-07T00:00:00Z',
  'payload': p,
};

void main() {
  group('sync', () {
    test(
      'first sync asks from 0 without epoch; hwm only from sync.complete',
      () async {
        final h = H();
        await h.connect();
        expect(h.lastSync(), {'afterSequence': 0});
        await h.live('message.output', out('m-1', 'a'), seq: 50);
        expect(h.ai.sync.hwm, 0, reason: 'live seq is not the hwm');
        await h.snapshot([hist(3, 'message.output', out('m-0', 'old'))], w: 12);
        expect(h.ai.sync.hwm, 0, reason: 'snapshot.sequence is not the hwm');
        await h.complete(12);
        expect(h.ai.sync.hwm, 12);
        expect(h.ai.sync.epoch, epochA);
      },
    );

    test(
      'snapshot replaces the room items (keeps only unsent local messages)',
      () async {
        final h = H();
        await h.online();
        await h.live('message.output', out('m-9', 'stale'), seq: 20);
        final pending = h.ai.sendMessage(room, 'still sending');
        h.ai.requestSync();
        await h.snapshot([
          hist(3, 'message.output', out('m-1', 'one')),
          hist(4, 'interaction.detected', detected()),
        ]);
        final items = h.r.items;
        expect(items.whereType<AiOutputItem>().map((i) => i.messageId), [
          'm-1',
        ]);
        expect(items.whereType<AiApprovalCard>().single.requestId, 'ir-1');
        expect(items.last, same(pending));
      },
    );

    test('reconnect sends (epoch, hwm); replay at or below hwm and duplicates are dropped', () async {
      final h = H();
      await h.online(10);
      await h.live('message.output', out('m-11', 'live'), seq: 11);
      await h.reconnect();
      expect(h.lastSync(), {'afterSequence': 10, 'historyEpoch': epochA});
      // replay 이벤트는 live 와 같은 형식(원래 seq·timestamp)이며 clientRequestId 가 없다(§11.4).
      await h.live('message.output', out('m-9', 'old'), seq: 9);
      await h.live('message.output', out('m-11', 'live'), seq: 11);
      await h.live('message.output', out('m-12', 'new'), seq: 12);
      await h.complete(12);
      expect(h.r.items.whereType<AiOutputItem>().map((i) => i.messageId), [
        'm-11',
        'm-12',
      ]);
      expect(h.ai.sync.hwm, 12);
    });

    test(
      'epoch change: rooms without a snapshot lose their old items',
      () async {
        final h = H();
        await h.online(10);
        await h.live('message.output', out('m-1', 'old'), seq: 15);
        expect(h.r.items, hasLength(1));
        h.connector.historyEpoch = epochB;
        await h.reconnect();
        await h.complete(3, epoch: epochB);
        expect(h.r.items.whereType<AiOutputItem>(), isEmpty);
        expect(h.r.items.single, isA<AiGapItem>());
        expect(h.ai.sync.epoch, epochB);
        expect(h.ai.sync.hwm, 3);
      },
    );

    test(
      'sync.gap: asks from min(hwm, from-1); during a sync only if not covered',
      () async {
        final h = H();
        await h.online(10);
        h.clock += const Duration(seconds: 5);
        await h.live('sync.gap', {'v': 1, 'fromSequence': 7, 'toSequence': 9});
        expect(h.lastSync(), {'afterSequence': 6, 'historyEpoch': epochA});
        final n = h.syncRequests;
        // 진행 중: 바로 보내지 않는다. W(12) 이하이면 덮였다.
        await h.live('sync.gap', {
          'v': 1,
          'fromSequence': 11,
          'toSequence': 12,
        });
        expect(h.syncRequests, n);
        await h.complete(12);
        expect(h.syncRequests, n);
        // W 밖이면 끝난 뒤 다시(앞 요청에서 최소 간격 뒤).
        await h.live('sync.gap', {
          'v': 1,
          'fromSequence': 13,
          'toSequence': 13,
        });
        expect(
          h.syncRequests,
          n,
          reason: 'min interval since the last request',
        );
        await h.advance(SyncCursor.minInterval);
        expect(h.syncRequests, n + 1);
        await h.live('sync.gap', {
          'v': 1,
          'fromSequence': 20,
          'toSequence': 30,
        });
        await h.complete(25);
        await h.advance(SyncCursor.minInterval);
        expect(h.syncRequests, n + 2);
        expect(h.lastSync()['afterSequence'], 19);
      },
    );

    test('sync error: no complete; manual retry is allowed', () async {
      final h = H();
      await h.connect();
      h.bridge.event('error', {
        'code': 'history.unavailable',
        'message': 'x',
      }, crid: h.bridge.crid(h.bridge.last('sync.request')));
      await pumpEventQueue();
      expect(h.ai.sync.phase, SyncPhase.failed);
      expect(h.ai.sync.lastError, 'history.unavailable');
      expect(h.repo.linkError, isNull);
      h.ai.requestSync();
      expect(h.bridge.ofType('sync.request'), hasLength(2));
    });

    test('historyUnavailable rooms are marked from sync.complete', () async {
      final h = H();
      await h.connect();
      await h.complete(1, blocked: [room]);
      expect(h.r.historyBlocked, isTrue);
    });
  });

  group('delta', () {
    test(
      'deltas are temporary; the final output replaces them in place',
      () async {
        final h = H();
        await h.online();
        await h.live('message.delta', delta('m-1', '생각하는 중', 0));
        await h.live('message.delta', delta('m-1', '…!', 6));
        final open = h.r.openDelta!;
        expect(open.text, '생각하는 중…!');
        expect(open.isFinal, isFalse);
        await h.live('message.output', out('m-1', 'done'), seq: 3);
        expect(h.r.openDelta, isNull);
        final items = h.r.items.whereType<AiOutputItem>().toList();
        expect(items, hasLength(1));
        expect(items.single, same(open));
        expect(open.isFinal, isTrue);
        expect(open.text, 'done');
        // 늦게 온 delta 는 무시한다.
        await h.live('message.delta', delta('m-1', 'late', 0));
        expect(h.r.items.whereType<AiOutputItem>().single.text, 'done');
      },
    );

    test(
      'another messageId, stream.gap, session.ended drop the open block',
      () async {
        final h = H();
        await h.online();
        await h.live('message.delta', delta('m-1', 'a', 0));
        await h.live('message.delta', delta('m-2', 'b', 0));
        expect(h.r.items.whereType<AiOutputItem>().map((i) => i.messageId), [
          'm-2',
        ]);
        await h.live('stream.gap', {
          'v': 1,
          'roomId': room,
          'generation': 2,
          'reason': 'output_limit',
          'droppedBytes': 10,
          'messageIds': ['m-2'],
        });
        expect(h.r.openDelta, isNull);
        expect(h.r.items.whereType<AiOutputItem>(), isEmpty);
        expect(h.r.items.last, isA<AiGapItem>());
        await h.live('message.delta', delta('m-3', 'c', 0));
        await h.live('session.ended', {
          'v': 1,
          'roomId': room,
          'generation': 2,
          'sessionId': 'sess-2',
          'reason': 'exited',
          'exitCode': 0,
        }, seq: 4);
        expect(h.r.openDelta, isNull);
        expect((h.r.items.last as AiNoticeItem).code, 'session.ended.exited');
      },
    );

    test(
      'a missed head marks the block broken; another generation is ignored',
      () async {
        final h = H();
        await h.online();
        await h.live('message.delta', delta('m-1', 'xyz', 5));
        expect(h.r.openDelta!.broken, isTrue);
        await h.live('message.delta', {
          ...delta('m-9', 'q', 0),
          'generation': 1,
        });
        expect(h.r.openDelta!.messageId, 'm-1');
      },
    );
  });

  group('messages', () {
    test('delivery states; message.user merges with the local item', () async {
      final h = H();
      await h.online();
      final item = h.ai.sendMessage(room, 'hello');
      final sent = h.bridge.last('message.send');
      expect(h.bridge.payload(sent), {'roomId': room, 'text': 'hello'});
      expect(sent['roomId'], isNull);
      expect(item.state, AiDelivery.sending);
      final crid = h.bridge.crid(sent);
      await h.live('message.accepted', {
        'v': 1,
        'roomId': room,
        'messageId': 'm-1',
        'state': 'queued',
        'duplicate': false,
      }, crid: crid);
      expect(item.state, AiDelivery.queued);
      await h.live('message.user', {
        'v': 1,
        'roomId': room,
        'messageId': 'm-1',
        'deviceId': fbDeviceId,
        'clientRequestId': crid,
        'text': 'hello',
      }, seq: 5);
      await h.live('message.delivery', {
        'v': 1,
        'roomId': room,
        'messageId': 'm-1',
        'state': 'sent',
      }, seq: 6);
      expect(h.r.items.whereType<AiUserItem>(), [item]);
      expect(item.state, AiDelivery.sent);
      expect(item.seq, 5);
    });

    test(
      'link lost: delivery_unknown, never resent; retrySame reuses the crid',
      () async {
        final h = H();
        await h.online();
        final item = h.ai.sendMessage(room, 'rm notes');
        final crid = h.bridge.crid(h.bridge.last('message.send'));
        await h.reconnect();
        await h.complete(0);
        expect(item.shownState, AiDelivery.deliveryUnknown);
        expect(
          h.bridge.ofType('message.send'),
          isEmpty,
          reason: 'no automatic resend',
        );
        h.ai.retrySame(item);
        expect(h.bridge.crid(h.bridge.last('message.send')), crid);
        await h.live('message.accepted', {
          'v': 1,
          'roomId': room,
          'messageId': 'm-1',
          'state': 'sent',
          'duplicate': true,
        }, crid: crid);
        expect(item.duplicate, isTrue);
        expect(item.state, AiDelivery.sent);
        expect(() => h.ai.retrySame(item), throwsStateError);
      },
    );

    test(
      'other devices\' messages appear; failed send shows the error code',
      () async {
        final h = H();
        await h.online();
        await h.live('message.user', {
          'v': 1,
          'roomId': room,
          'messageId': 'm-7',
          'deviceId': 'other-device',
          'clientRequestId': 'x-1',
          'redacted': true,
        }, seq: 2);
        final u = h.r.items.whereType<AiUserItem>().single;
        expect(u.mine, isFalse);
        expect(u.text, isNull);
        final item = h.ai.sendMessage(room, 'x');
        await h.live('error', {
          'code': 'lease.not_held',
          'message': 'x',
          'holder': 'iPad',
        }, crid: h.bridge.crid(h.bridge.last('message.send')));
        expect(item.state, AiDelivery.failed);
        expect(item.reason, 'lease.not_held');
        expect(h.repo.linkError, isNull);
      },
    );

    test(
      'secret: frame has secret:true, model keeps no value, input cleared',
      () async {
        final h = H();
        await h.online();
        final input = SecretInput();
        input.controllerForTest.text = 'hunter2-Sup3r-Secret';
        final item = h.ai.sendSecret(room, input);
        expect(input.isEmpty, isTrue);
        expect(item.text, isNull);
        expect(item.secret, isTrue);
        expect(
          h.bridge.payload(h.bridge.last('message.send'))['secret'],
          isTrue,
        );
        expect(item.toString(), isNot(contains('hunter2')));
        expect(() => h.ai.retrySame(item), throwsStateError);
        input.dispose();
      },
    );
  });

  group('history and memory', () {
    test(
      'history.page: beforeSeq = oldest seq, prepended, hasOlder from more',
      () async {
        final h = H();
        await h.connect();
        await h.snapshot([
          hist(20, 'message.output', out('m-20', 'x')),
        ], more: true);
        await h.complete(20);
        expect(h.r.canLoadOlder, isTrue);
        expect(h.ai.loadOlder(room), isTrue);
        final req = h.bridge.last('history.page');
        expect(h.bridge.payload(req), {
          'roomId': room,
          'beforeSeq': 20,
          'limit': 50,
        });
        expect(h.ai.loadOlder(room), isFalse, reason: 'one page at a time');
        await h.live('history.page.result', {
          'v': 1,
          'roomId': room,
          'events': [
            hist(18, 'message.output', out('m-18', 'a')),
            hist(19, 'message.output', out('m-19', 'b')),
            hist(20, 'message.output', out('m-20', 'dup')),
          ],
          'more': false,
        }, crid: h.bridge.crid(req));
        expect(h.r.items.whereType<AiOutputItem>().map((i) => i.messageId), [
          'm-18',
          'm-19',
          'm-20',
        ]);
        expect(h.r.hasOlder, isFalse);
        expect(h.r.canLoadOlder, isFalse);
      },
    );

    test('items per room are capped; the oldest go first', () async {
      final h = H();
      await h.online();
      for (var i = 1; i <= AiRoomLimits.maxItems + 10; i++) {
        h.bridge.event(
          'message.output',
          out('m-$i', 'x'),
          roomId: room,
          sequence: i,
        );
      }
      await pumpEventQueue();
      expect(h.r.items, hasLength(AiRoomLimits.maxItems));
      expect((h.r.items.first as AiOutputItem).messageId, 'm-11');
      expect(h.r.hasOlder, isTrue);
      expect(h.r.canLoadOlder, isFalse, reason: 'paging stops at the cap');
    });
  });

  group('H3·H5·H6·G5', () {
    test(
      'history.clear: one command, items cleared only by room.history_cleared, errors shown',
      () async {
        final h = H();
        await h.online();
        await h.live('message.output', out('m-1', 'old'), seq: 1);
        await h.live('room.state', aiState(phase: 'ended'));
        h.ai.clearHistory(room);
        final req = h.bridge.last('history.clear');
        expect(h.bridge.payload(req), {'roomId': room});
        expect(
          () => h.ai.clearHistory(room),
          throwsStateError,
          reason: 'one at a time',
        );
        await h.live('history.clear.result', {
          'v': 1,
          'roomId': room,
        }, crid: h.bridge.crid(req));
        expect(h.r.clearRequestId, isNull);
        expect(h.r.items.whereType<AiOutputItem>(), hasLength(1));
        await h.live('room.history_cleared', {'v': 1, 'roomId': room}, seq: 2);
        expect(h.r.items.whereType<AiOutputItem>(), isEmpty);
        expect(
          h.r.items.whereType<AiNoticeItem>().single.code,
          'history.cleared',
        );
        // A refusal (the CLI runs) is shown; nothing is sent again.
        h.ai.clearHistory(room);
        final again = h.bridge.last('history.clear');
        await h.live('error', {
          'code': 'command.illegal_state',
          'message': 'x',
        }, crid: h.bridge.crid(again));
        expect(h.r.lastError, 'command.illegal_state');
        expect(h.r.clearRequestId, isNull);
        expect(h.bridge.ofType('history.clear'), hasLength(2));
        // Locked: refused.
        h.repo.lock();
        expect(() => h.ai.clearHistory(room), throwsStateError);
      },
    );

    test('clearLocal empties memory only; lock also drops the draft', () async {
      final h = H();
      await h.online();
      await h.live('message.output', out('m-1', 'secret-ish'), seq: 1);
      h.r.draft = 'half typed';
      final sent = h.bridge.sent.length;
      h.ai.clearLocal(roomId: room);
      expect(h.r.items, isEmpty);
      expect(h.r.hasOlder, isTrue, reason: 'can be loaded again');
      expect(h.r.draft, 'half typed');
      expect(h.bridge.sent.length, sent, reason: 'nothing is sent');
      h.repo.lock();
      expect(h.r.draft, isEmpty);
    });

    test(
      'a history.page answer that arrives after clearLocal is dropped; only the live one counts',
      () async {
        final h = H();
        await h.connect();
        await h.snapshot([
          hist(20, 'message.output', out('m-20', 'x')),
        ], more: true);
        await h.complete(20);
        expect(h.ai.loadOlder(room), isTrue);
        final stale = h.bridge.last('history.page');
        h.ai.clearLocal(roomId: room);
        expect(h.r.items, isEmpty);
        // The answer to the request from before the clear: nothing comes back.
        await h.live('history.page.result', {
          'v': 1,
          'roomId': room,
          'events': [hist(19, 'message.output', out('m-19', 'old'))],
          'more': false,
        }, crid: h.bridge.crid(stale));
        expect(h.r.items, isEmpty);
        expect(h.r.hasOlder, isTrue, reason: 'still loadable');
        // A new request after the clear is the live one, and its answer is applied.
        expect(h.ai.loadOlder(room), isTrue);
        final live = h.bridge.last('history.page');
        expect(h.bridge.crid(live), isNot(h.bridge.crid(stale)));
        await h.live('history.page.result', {
          'v': 1,
          'roomId': room,
          'events': [hist(20, 'message.output', out('m-20', 'again'))],
          'more': false,
        }, crid: h.bridge.crid(live));
        expect(
          h.r.items.whereType<AiOutputItem>().map((i) => i.messageId),
          ['m-20'],
        );
      },
    );

    test('a draft is never sent on reconnect', () async {
      final h = H();
      await h.online();
      h.r.draft = 'later';
      await h.reconnect();
      await h.complete(0);
      expect(h.bridge.ofType('message.send'), isEmpty);
      expect(h.r.draft, 'later');
    });

    test('a pending card past expiresAt shows expired while offline', () async {
      final h = H();
      await h.online();
      await h.live('interaction.detected', detected(), seq: 3);
      final c = h.r.items.whereType<AiApprovalCard>().single;
      expect(h.ai.shownCardState(c), AiInteractionState.pending);
      h.bridge.drop();
      await pumpEventQueue();
      h.now = DateTime.utc(2026, 12, 7, 0, 5);
      expect(h.ai.shownCardState(c), AiInteractionState.expired);
      expect(h.ai.answerable(c), isFalse);
      expect(c.state, AiInteractionState.pending, reason: 'server state unchanged');
    });

    test('a never-expiring card stays answerable; unlock asks for a sync and the card re-sent '
        'without a sequence is not doubled by the history page (2026-12-14)', () async {
      final h = H();
      await h.online();
      final card = detected(expiresAt: '9999-12-31T23:59:59Z');
      await h.live('interaction.detected', card, seq: 3);
      h.now = DateTime.utc(2200);
      final first = h.r.cards.single;
      expect(h.ai.shownCardState(first), AiInteractionState.pending);
      expect(h.ai.answerable(first), isTrue);

      final before = h.syncRequests;
      h.repo.lock();
      expect(h.bridge.ofType('approval.response'), isEmpty);
      await h.advance(const Duration(seconds: 5));
      h.repo.unlock();
      await pumpEventQueue();
      expect(h.syncRequests, before + 1);
      final page = h.bridge.last('history.page');
      await h.live('interaction.detected', card);
      await h.live('interaction.detected', card);
      await h.live('history.page.result', {
        'v': 1,
        'roomId': room,
        'events': [
          {
            'seq': 3,
            'type': 'interaction.detected',
            'timestamp': '2026-12-07T00:00:00.000Z',
            'payload': card,
          },
        ],
        'more': false,
      }, crid: h.bridge.crid(page));
      expect(h.r.cards, hasLength(1));
      expect(h.ai.answerable(h.r.cards.single), isTrue);
    });
  });

  group('approval', () {
    Future<(H, AiApprovalCard)> card() async {
      final h = H();
      await h.online();
      await h.live('interaction.detected', detected(), seq: 3);
      final c = h.r.items.whereType<AiApprovalCard>().single;
      expect(c.verificationNotice, aiDetectedNotice);
      expect(
        aiDetectedNotice,
        '화면에서 감지한 질문이며 Bridge는 CLI가 승인 없이 하는 일을 막을 수 없음',
      );
      expect(h.ai.answerable(c), isTrue);
      return (h, c);
    }

    test('allow: response -> challenge -> shown -> sign -> resolved', () async {
      final (h, c) = await card();
      h.ai.answer(c, 'yes');
      final resp = h.bridge.last('approval.response');
      expect(h.bridge.payload(resp), {
        'requestId': 'ir-1',
        'selectedOptionId': 'yes',
        'actionDigest': digest,
      });
      expect(c.flow!.stage, AiAnswerStage.responding);
      expect(h.ai.answerable(c), isFalse);
      await h.live(
        'approval.challenge',
        h.challenge(),
        crid: h.bridge.crid(resp),
      );
      expect(c.flow!.stage, AiAnswerStage.challenged);
      expect(c.target, devAiProfileName);
      expect(c.workingFolder, r'D:\work\프로젝트');
      expect(c.profileDigest, digest);
      expect(c.rawExcerpt, excerpt);
      await expectLater(
        h.ai.confirmSignature(c),
        throwsStateError,
        reason: 'not shown',
      );
      await h.showAndConfirm(c);
      final f = h.keys.signCalls.single;
      expect(f.kind, 'ai.approve');
      expect(f.keyId, '');
      expect(f.hostKey, '');
      expect(f.text, excerpt);
      expect(f.target, devAiProfileName);
      expect(f.cwd, r'D:\work\프로젝트');
      final sign = h.bridge.last('approval.sign');
      expect(h.bridge.payload(sign)['challengeId'], 'ch-1');
      expect(c.flow!.stage, AiAnswerStage.signSent);
      await h.live('approval.resolved', {
        'v': 1,
        'roomId': room,
        'requestId': 'ir-1',
        'optionId': 'yes',
        'state': 'consumed',
      }, crid: h.bridge.crid(sign));
      expect(c.flow!.stage, AiAnswerStage.consumed);
      await h.live('interaction.resolved', {
        'v': 1,
        'roomId': room,
        'requestId': 'ir-1',
        'state': 'consumed',
        'deviceId': fbDeviceId,
        'optionId': 'yes',
      }, seq: 4);
      await h.live('interaction.resolved', {
        'v': 1,
        'roomId': room,
        'requestId': 'ir-1',
        'state': 'handled',
      }, seq: 5);
      expect(c.state, AiInteractionState.handled);
      expect(c.flow!.stage, AiAnswerStage.consumed);
    });

    test(
      'deny (not in signOptions) goes straight through, no challenge',
      () async {
        final (h, c) = await card();
        h.ai.answer(c, 'no');
        expect(c.flow!.needsSignature, isFalse);
        final resp = h.bridge.last('approval.response');
        // 서명이 필요 없는 답의 challenge 는 받지 않는다.
        await h.live(
          'approval.challenge',
          h.challenge(),
          crid: h.bridge.crid(resp),
        );
        expect(c.flow!.stage, AiAnswerStage.responding);
        await h.live('approval.resolved', {
          'v': 1,
          'roomId': room,
          'requestId': 'ir-1',
          'optionId': 'no',
          'state': 'consumed',
        }, crid: h.bridge.crid(resp));
        expect(c.flow!.stage, AiAnswerStage.consumed);
        expect(h.keys.signCalls, isEmpty);
      },
    );

    test(
      'local signing failure: nothing sent; card can be answered again',
      () async {
        final (h, c) = await card();
        h.ai.answer(c, 'yes');
        await h.live(
          'approval.challenge',
          h.challenge(),
          crid: h.bridge.crid(h.bridge.last('approval.response')),
        );
        h.keys.failSignWith = 'approval.cancelled';
        await h.showAndConfirm(c);
        expect(c.flow!.stage, AiAnswerStage.signFailed);
        expect(c.flow!.error, 'approval.cancelled');
        expect(h.bridge.ofType('approval.sign'), isEmpty);
        expect(h.ai.answerable(c), isTrue);
      },
    );

    test('after 5 refused signatures the allow answer gets rate.limited; '
        'the card stays open and "no" still works', () async {
      final (h, c) = await card();
      for (var i = 1; i <= 5; i++) {
        h.ai.answer(c, 'yes');
        await h.live(
          'approval.challenge',
          h.challenge(id: 'ch-$i'),
          crid: h.bridge.crid(h.bridge.last('approval.response')),
        );
        await h.showAndConfirm(c);
        await h.live('error', {
          'code': 'approval.signature_invalid',
          'message': 'x',
        }, crid: h.bridge.crid(h.bridge.last('approval.sign')));
        expect(c.flow!.stage, AiAnswerStage.refused);
        expect(c.flow!.error, 'approval.signature_invalid');
        expect(h.ai.answerable(c), isTrue);
      }
      // 서버(S9 리뷰): 이 기기는 이 요청에 새 challenge 를 받지 못한다. 요청은 닫히지 않는다.
      h.ai.answer(c, 'yes');
      final resp = h.bridge.last('approval.response');
      await h.live('error', {
        'code': 'rate.limited',
        'message': 'x',
      }, crid: h.bridge.crid(resp));
      expect(c.flow!.stage, AiAnswerStage.refused);
      expect(c.flow!.error, 'rate.limited');
      expect(c.state, AiInteractionState.pending);
      expect(h.repo.linkError, isNull);
      expect(h.ai.owns(h.bridge.crid(resp)), isFalse);
      expect(h.ai.answerable(c), isTrue);
      h.ai.answer(c, 'no');
      await h.live('approval.resolved', {
        'v': 1,
        'roomId': room,
        'requestId': 'ir-1',
        'optionId': 'no',
        'state': 'consumed',
      }, crid: h.bridge.crid(h.bridge.last('approval.response')));
      expect(c.flow!.stage, AiAnswerStage.consumed);
      expect(h.keys.signCalls, hasLength(5));
    });

    test('approval is confirmed only after the minimum display time', () async {
      final (h, c) = await card();
      expect(AiRoomLimits.approvalDwell, kApprovalDwell);
      h.ai.answer(c, 'yes');
      await h.live(
        'approval.challenge',
        h.challenge(),
        crid: h.bridge.crid(h.bridge.last('approval.response')),
      );
      h.clock += const Duration(seconds: 5);
      c.flow!.markShown();
      expect(c.flow!.shownAt, const Duration(seconds: 5));
      await expectLater(h.ai.confirmSignature(c), throwsStateError);
      h.clock += AiRoomLimits.approvalDwell - const Duration(milliseconds: 1);
      // 다시 그려 markShown 을 또 불러도 처음 시각이 남는다.
      c.flow!.markShown();
      await expectLater(h.ai.confirmSignature(c), throwsStateError);
      expect(c.flow!.stage, AiAnswerStage.challenged);
      expect(h.keys.signCalls, isEmpty);
      h.clock += const Duration(milliseconds: 1);
      await h.ai.confirmSignature(c);
      expect(c.flow!.stage, AiAnswerStage.signSent);
      expect(h.keys.signCalls, hasLength(1));
    });

    test(
      'two challenges, a late challenge, a challenge after a new session',
      () async {
        final (h, c) = await card();
        h.ai.answer(c, 'yes');
        final crid = h.bridge.crid(h.bridge.last('approval.response'));
        await h.live('approval.challenge', h.challenge(id: 'ch-a'), crid: crid);
        expect(c.flow!.challenge!.challengeId, 'ch-a');
        // 같은 답에 두 번째 challenge: 받지 않는다(첫 것이 그대로).
        await h.live('approval.challenge', h.challenge(id: 'ch-b'), crid: crid);
        expect(c.flow!.challenge!.challengeId, 'ch-a');
        expect((h.r.items.last as AiNoticeItem).code, 'approval.unsolicited');

        // 세션이 바뀌면 받아 둔 challenge 는 서명하지 않는다.
        await h.live('room.state', aiState(generation: 3, sessionId: 'sess-3'));
        expect(c.flow!.stage, AiAnswerStage.voided);
        c.flow!.markShown();
        h.clock += AiRoomLimits.approvalDwell;
        await expectLater(h.ai.confirmSignature(c), throwsStateError);
        expect(h.keys.signCalls, isEmpty);
      },
    );

    test(
      'a late challenge for a voided answer is dropped and not awaited',
      () async {
        final (h, c) = await card();
        h.ai.answer(c, 'yes');
        final crid = h.bridge.crid(h.bridge.last('approval.response'));
        await h.live('room.state', aiState(generation: 3, sessionId: 'sess-3'));
        expect(c.flow!.stage, AiAnswerStage.voided);
        expect(h.ai.owns(crid), isTrue);
        await h.live('approval.challenge', h.challenge(), crid: crid);
        expect(c.flow!.challenge, isNull);
        expect(h.ai.owns(crid), isFalse);
        expect((h.r.items.last as AiNoticeItem).code, 'approval.unsolicited');
      },
    );

    test(
      'a resync snapshot voids the answer in progress (no orphan flow)',
      () async {
        final (h, c) = await card();
        h.ai.answer(c, 'yes');
        final f = c.flow!;
        h.ai.requestSync();
        await h.snapshot([hist(3, 'interaction.detected', detected())]);
        expect(f.stage, AiAnswerStage.voided);
        expect(f.error, 'resync');
        final fresh = h.r.items.whereType<AiApprovalCard>().single;
        expect(fresh, isNot(same(c)));
        expect(fresh.flow, isNull);
      },
    );

    test(
      'challenge older than 30 s is not signed; expired card not answerable',
      () async {
        final (h, c) = await card();
        h.ai.answer(c, 'yes');
        await h.live(
          'approval.challenge',
          h.challenge(),
          crid: h.bridge.crid(h.bridge.last('approval.response')),
        );
        c.flow!.markShown();
        h.clock += const Duration(seconds: 30);
        await h.ai.confirmSignature(c);
        expect(c.flow!.stage, AiAnswerStage.signFailed);
        expect(c.flow!.error, 'approval.expired');
        expect(h.keys.signCalls, isEmpty);
        h.now = DateTime.utc(2026, 12, 7, 0, 5, 1);
        expect(h.ai.answerable(c), isFalse);
        await h.live('interaction.resolved', {
          'v': 1,
          'roomId': room,
          'requestId': 'ir-1',
          'state': 'expired',
        }, seq: 8);
        expect(c.state, AiInteractionState.expired);
      },
    );

    test('cancelling after the 30 s TTL is recorded as expired, not cancelled', () async {
      final (h, c) = await card();
      h.ai.answer(c, 'yes');
      await h.live(
        'approval.challenge',
        h.challenge(),
        crid: h.bridge.crid(h.bridge.last('approval.response')),
      );
      h.clock += const Duration(seconds: 10);
      h.ai.cancelSignature(c);
      expect(c.flow!.error, 'approval.cancelled');

      h.ai.answer(c, 'yes');
      await h.live(
        'approval.challenge',
        h.challenge(id: 'ch-2'),
        crid: h.bridge.crid(h.bridge.last('approval.response')),
      );
      h.clock += AiRoomLimits.challengeTtl;
      h.ai.cancelSignature(c);
      expect(c.flow!.stage, AiAnswerStage.signFailed);
      expect(c.flow!.error, 'approval.expired');
      expect(h.keys.signCalls, isEmpty);
    });

    test('an ai.approve challenge carrying keyId or hostKey is refused (defence in depth)', () async {
      for (final (keyId, hostKey) in [
        ('key-1', null),
        (null, 'SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE'),
      ]) {
        final (h, c) = await card();
        h.ai.answer(c, 'yes');
        final crid = h.bridge.crid(h.bridge.last('approval.response'));
        // 파서는 이런 프레임을 막으므로 객체를 직접 만들어 넣는다.
        final ok = ApprovalChallenge.fromPayload(h.challenge());
        final bad = ApprovalChallenge(
          challengeId: ok.challengeId,
          kind: ok.kind,
          bridgeId: ok.bridgeId,
          deviceId: ok.deviceId,
          requestId: ok.requestId,
          roomId: ok.roomId,
          sessionId: ok.sessionId,
          generation: ok.generation,
          target: ok.target,
          profileId: ok.profileId,
          profileDigest: ok.profileDigest,
          cwd: ok.cwd,
          keyId: keyId,
          hostKey: hostKey,
          text: ok.text,
          textDigest: ok.textDigest,
          nonce: ok.nonce,
          expiresAt: ok.expiresAt,
        );
        h.ai.handleChallenge(bad, crid);
        expect(c.flow!.stage, AiAnswerStage.refused);
        expect(c.flow!.error, 'approval.mismatch');
        expect(c.flow!.challenge, isNull);
      }
    });

    test('unsolicited or mismatched challenges are never signed', () async {
      final (h, c) = await card();
      await h.live('approval.challenge', h.challenge());
      expect((h.r.items.last as AiNoticeItem).code, 'approval.unsolicited');
      h.ai.answer(c, 'yes');
      await h.live(
        'approval.challenge',
        h.challenge(text: 'Delete everything? [y/N]'),
        crid: h.bridge.crid(h.bridge.last('approval.response')),
      );
      expect(c.flow!.stage, AiAnswerStage.refused);
      expect(c.flow!.error, 'approval.mismatch');
      expect(c.flow!.challenge, isNull);
    });

    test(
      'a new session voids the flow; another device answering voids it too',
      () async {
        final (h, c) = await card();
        h.ai.answer(c, 'yes');
        await h.live(
          'approval.challenge',
          h.challenge(),
          crid: h.bridge.crid(h.bridge.last('approval.response')),
        );
        await h.live('interaction.resolved', {
          'v': 1,
          'roomId': room,
          'requestId': 'ir-1',
          'state': 'consumed',
          'deviceId': 'other-device',
          'optionId': 'no',
        }, seq: 4);
        expect(c.flow!.stage, AiAnswerStage.voided);
        expect(c.consumedByDeviceId, 'other-device');
      },
    );

    test(
      'lock clears content and voids flows; unlock reloads a page',
      () async {
        final (h, c) = await card();
        h.ai.answer(c, 'yes');
        h.repo.lock();
        expect(c.flow!.stage, AiAnswerStage.voided);
        expect(h.r.items, isEmpty);
        await h.live('message.output', out('m-5', 'secret-ish'), seq: 5);
        expect(h.r.items, isEmpty);
        expect(() => h.ai.sendMessage(room, 'x'), throwsStateError);
        h.repo.unlock();
        expect(h.bridge.payload(h.bridge.last('history.page')), {
          'roomId': room,
          'limit': 50,
        });
      },
    );
  });

  test('dev fake bridge: create -> ready -> output -> approval -> reconnect replay', () async {
    // 시간에 기대지 않는다: 가짜 Bridge 는 프레임을 microtask 로 보내고(지연 0), 시험은 이벤트
    // 큐만 비운다. AI 기록은 이 시험만의 저장소에 둔다(싱글턴 상태가 다른 시험으로 새지 않게).
    var clock = Duration.zero;
    final repo = RoomRepository(
      bridgeId: devFakeBridgeId,
      deviceId: devFakeDeviceId,
      displayName: 'dev',
      connector: DevFakeConnector(
        latency: Duration.zero,
        aiStore: DevFakeAiStore(),
      ),
      approvalKeys: FakeApprovalKeyStore(),
      monotonic: () => clock,
    );
    addTearDown(repo.dispose);
    Future<void> settle() => pumpEventQueue();
    await repo.connect();
    await settle();
    final ai = repo.ai;
    expect(ai.supported, isTrue);
    expect(ai.sync.hasCompleted, isTrue);
    ai.createRoom(profileId: devAiProfileId, name: '새 AI');
    await settle();
    final id = ai.createdRoomId!;
    expect(ai.room(id)!.state.phase, AiPhase.awaitingReady);
    ai.confirmReady(id);
    await settle();
    expect(ai.room(id)!.state.phase, AiPhase.active);
    expect(ai.room(id)!.items.whereType<AiOutputItem>().single.isFinal, isTrue);
    ai.sendMessage(id, 'first');
    await settle();
    ai.sendMessage(id, 'second');
    await settle();
    final c = ai.room(id)!.items.whereType<AiApprovalCard>().single;
    ai.answer(c, 'yes');
    await settle();
    c.flow!.markShown();
    clock += AiRoomLimits.approvalDwell;
    await ai.confirmSignature(c);
    await settle();
    expect(c.state, AiInteractionState.handled);
    final hwm = ai.sync.hwm;
    final before = ai.room(id)!.items.length;
    await repo.disconnect();
    await settle();
    await repo.connect();
    await settle();
    expect(ai.sync.hasCompleted, isTrue);
    expect(ai.sync.phase, SyncPhase.idle);
    expect(ai.sync.hwm, greaterThanOrEqualTo(hwm));
    expect(
      ai.room(id)!.items.length,
      before,
      reason: 'replay adds nothing twice',
    );
  });

  test('dev fake stores are separate per test (no singleton leak)', () {
    final a = DevFakeAiStore();
    a.seq = 5;
    expect(DevFakeAiStore().seq, 0);
    expect(identical(DevFakeAiStore.instance, a), isFalse);
  });

  group('S10 review', () {
    Map<String, Object?> badOut(String id) => {
      ...out(id, 'x'),
      'confidence': 'certain', // 목록 밖의 값
    };

    List<String> outputs(H h) => [
      for (final i in h.r.items)
        if (i is AiOutputItem)
          i.messageId
        else if (i is AiGapItem)
          'gap:${i.kind.name}',
    ];

    test('a malformed persisted event in a replay is skipped with a gap; the room opens', () async {
      final h = H();
      await h.online(10);
      await h.reconnect();
      await h.live('message.output', out('m-11', 'a'), seq: 11);
      await h.live('message.output', badOut('m-12'), seq: 12);
      await h.live('message.output', out('m-13', 'c'), seq: 13);
      await h.complete(13);
      expect(h.repo.link, LinkState.online);
      expect(h.bridge.closed, isFalse);
      expect(outputs(h), ['m-11', 'gap:history', 'm-13']);
      expect(h.ai.sync.hwm, 13);
    });

    test('a malformed live persisted event closes the connection; later frames are not applied', () async {
      final h = H();
      await h.online(10);
      h.bridge.event(
        'message.output',
        badOut('m-11'),
        roomId: room,
        sequence: 11,
      );
      h.bridge.event(
        'message.output',
        out('m-12', 'after'),
        roomId: room,
        sequence: 12,
      );
      await pumpEventQueue();
      expect(h.repo.link, LinkState.failed);
      expect(h.repo.linkError, 'protocol');
      expect(h.r.items.whereType<AiOutputItem>(), isEmpty);
    });

    test(
      'malformed events inside a snapshot and a page are skipped in place',
      () async {
        final h = H();
        await h.connect();
        await h.snapshot([
          hist(3, 'message.output', out('m-3', 'a')),
          hist(4, 'message.output', badOut('m-4')),
          hist(5, 'message.bogus', out('m-5', 'x')),
          hist(6, 'message.output', out('m-6', 'b')),
        ], more: true);
        await h.complete(6);
        expect(outputs(h), ['m-3', 'gap:history', 'm-6']);
        expect(h.ai.loadOlder(room), isTrue);
        await h.live('history.page.result', {
          'v': 1,
          'roomId': room,
          'events': [
            'not an object',
            hist(1, 'message.output', out('m-1', 'old')),
            hist(2, 'message.output', {
              ...out('m-2', 'x'),
              'roomId': 'room-other',
            }),
          ],
          'more': false,
        }, crid: h.bridge.crid(h.bridge.last('history.page')));
        expect(outputs(h), [
          'gap:history',
          'm-1',
          'gap:history',
          'm-3',
          'gap:history',
          'm-6',
        ]);
        expect(h.repo.link, LinkState.online);
      },
    );

    test(
      'an older replayed room.state does not overwrite a newer one',
      () async {
        final h = H();
        await h.online(10);
        await h.live('room.state', {...aiState(), 'emergency': true}, seq: 20);
        expect(h.r.state.emergency, isTrue);
        expect(h.r.stateSeq, 20);
        // gap 으로 다시 받은 replay 에 더 오래된 room.state(seq 15)가 있다.
        h.clock += const Duration(seconds: 5);
        await h.live('sync.gap', {
          'v': 1,
          'fromSequence': 15,
          'toSequence': 15,
        });
        await h.live('room.state', {
          ...aiState(generation: 1, sessionId: 'sess-1'),
          'emergency': false,
        }, seq: 15);
        await h.complete(20);
        expect(h.r.state.emergency, isTrue);
        expect(h.r.state.generation, 2);
        expect(h.r.state.sessionId, 'sess-2');
        // seq 없는 room.state 는 언제나 최신.
        await h.live('room.state', {...aiState(), 'inputLocked': true});
        expect(h.r.state.inputLocked, isTrue);
        expect(h.r.stateSeq, 20);
        // 더 새로운 영속 상태는 적용한다.
        await h.live('room.state', aiState(phase: 'ended'), seq: 21);
        expect(h.r.state.phase, AiPhase.ended);
        expect(h.r.stateSeq, 21);
      },
    );

    test(
      'room.list state is newer than replayed room.state up to hello.sequence',
      () async {
        final h = H();
        await h.online(10);
        h.connector.helloSequence = 30;
        await h.reconnect(); // room.list: active, emergency false
        expect(h.r.stateSeq, 30);
        await h.live('room.state', {
          ...aiState(phase: 'ended'),
          'emergency': true,
        }, seq: 25);
        expect(
          h.r.state.phase,
          AiPhase.active,
          reason: 'seq 25 <= hello.sequence 30',
        );
        await h.live('room.state', aiState(phase: 'ended'), seq: 31);
        expect(h.r.state.phase, AiPhase.ended);
        expect(h.r.stateSeq, 31);
        // snapshot 의 state 는 W 시점이다: 그 이하의 replay state 는 덮지 못한다.
        h.clock += const Duration(seconds: 5);
        h.connector.historyEpoch = epochB; // 기록이 새로 만들어졌다: 예전 하한은 버린다.
        h.connector.helloSequence = 0;
        await h.reconnect();
        expect(h.r.stateSeq, isNull);
        await h.snapshot([], w: 40, epoch: epochB);
        expect(h.r.stateSeq, 40);
        await h.live('room.state', aiState(phase: 'ended'), seq: 39);
        expect(h.r.state.phase, AiPhase.active);
      },
    );

    test(
      'sync request times out after 20 s and retries with backoff',
      () async {
        final h = H();
        await h.connect();
        expect(h.syncRequests, 1);
        await h.advance(SyncCursor.requestTimeout - const Duration(seconds: 1));
        expect(h.ai.sync.phase, SyncPhase.requested);
        // 늦게 온 snapshot·complete 는 timeout 뒤에는 쓰지 않는다.
        final firstCrid = h.bridge.crid(h.bridge.last('sync.request'));
        await h.advance(const Duration(seconds: 1));
        expect(h.ai.sync.failures, 1);
        // 실패 뒤 자동 재요청(앞 요청에서 20초가 지나 간격 2초는 이미 지났다).
        expect(h.syncRequests, 2);
        h.bridge.event('sync.complete', {
          'sequence': 5,
          'historyEpoch': epochA,
        }, crid: firstCrid);
        await pumpEventQueue();
        expect(h.ai.sync.hasCompleted, isFalse);
        await h.complete(5);
        expect(h.ai.sync.failures, 0);
        expect(h.ai.sync.hwm, 5);
        expect(h.timers.pending, 0);
      },
    );

    test(
      'in the failed state gaps do not re-request at once; backoff grows',
      () async {
        final h = H();
        await h.connect();
        Future<void> fail() async {
          h.bridge.event('error', {
            'code': 'history.unavailable',
            'message': 'x',
          }, crid: h.bridge.crid(h.bridge.last('sync.request')));
          await pumpEventQueue();
        }

        await fail();
        expect(h.ai.sync.phase, SyncPhase.failed);
        for (var i = 0; i < 5; i++) {
          await h.live('sync.gap', {
            'v': 1,
            'fromSequence': 3,
            'toSequence': 4,
          });
        }
        expect(h.syncRequests, 1, reason: 'no request per gap while failed');
        await h.advance(const Duration(milliseconds: 1999));
        expect(h.syncRequests, 1);
        await h.advance(const Duration(milliseconds: 1));
        expect(h.syncRequests, 2, reason: '1 s x 2^1 after the failed request');
        await fail();
        await h.advance(const Duration(milliseconds: 3999));
        expect(h.syncRequests, 2);
        await h.advance(const Duration(milliseconds: 1));
        expect(h.syncRequests, 3, reason: '1 s x 2^2');
        expect(h.lastSync()['afterSequence'], 0);
        // 권한 오류는 자동으로 다시 묻지 않는다.
        h.bridge.event('error', {
          'code': 'perm.denied',
          'message': 'x',
        }, crid: h.bridge.crid(h.bridge.last('sync.request')));
        await pumpEventQueue();
        await h.advance(const Duration(minutes: 5));
        expect(h.syncRequests, 3);
      },
    );

    test('SyncCursor backoff is capped', () {
      final c = SyncCursor()
        ..lastRequestAt = Duration.zero
        ..failures = 20;
      expect(c.delayBeforeNext(Duration.zero), SyncCursor.maxBackoff);
      c.failures = 0;
      expect(c.delayBeforeNext(Duration.zero), SyncCursor.minInterval);
      expect(c.delayBeforeNext(const Duration(seconds: 2)), Duration.zero);
    });

    test('duplicate and out-of-order seqs; _seen beyond 8192', () async {
      final h = H();
      await h.online(10);
      await h.live('message.output', out('m-12', 'b'), seq: 12);
      await h.live('message.output', out('m-11', 'a'), seq: 11);
      await h.live('message.output', out('m-12', 'b'), seq: 12);
      await h.live('message.output', out('m-9', 'old'), seq: 9);
      expect(outputs(h), ['m-12', 'm-11']);

      final c = SyncCursor();
      for (var s = 1; s <= SyncCursor.maxSeen + 1; s++) {
        expect(c.accept(s), isTrue);
      }
      expect(c.accept(SyncCursor.maxSeen + 1), isFalse);
      expect(c.accept(2), isFalse, reason: 'still remembered');
      // 가장 오래된 기억은 버려졌다: 커서는 다시 받지만 방은 seq 로 한 번 더 거른다.
      expect(c.accept(1), isTrue);
      expect(c.accept(null), isTrue);
    });

    test('events of an unknown room: the room is filled with one page once it is known', () async {
      final h = H();
      await h.online(10);
      const other = 'room-ai-2';
      h.bridge.event(
        'message.output',
        {...out('m-30', 'x'), 'roomId': other},
        roomId: other,
        sequence: 30,
      );
      await pumpEventQueue();
      expect(h.ai.room(other), isNull);
      expect(h.bridge.ofType('history.page'), isEmpty);
      h.bridge.event('room.list.result', {
        'rooms': [
          aiState(),
          aiStatePayload(
            roomId: other,
            name: '둘째',
            phase: 'active',
            generation: 1,
            sessionId: 's-1',
          ),
        ],
      }, crid: h.bridge.crid(h.bridge.last('room.list')));
      // 목록을 다시 받는다(재접속 없이 같은 연결의 두 번째 목록이 오는 경우와 같다).
      await pumpEventQueue();
      final page = h.bridge.last('history.page');
      expect(h.bridge.payload(page), {'roomId': other, 'limit': 50});
      h.bridge.event(
        'history.page.result',
        {
          'v': 1,
          'roomId': other,
          'events': [
            hist(30, 'message.output', {...out('m-30', 'x'), 'roomId': other}),
          ],
          'more': false,
        },
        roomId: other,
        crid: h.bridge.crid(page),
      );
      await pumpEventQueue();
      expect(
        h.ai.room(other)!.items.whereType<AiOutputItem>().single.messageId,
        'm-30',
      );
      // 한 번만.
      h.bridge.event('room.list.result', {
        'rooms': [aiState()],
      });
      await pumpEventQueue();
      expect(h.bridge.ofType('history.page'), hasLength(1));
    });

    test('retrySame refuses a message the server already knows', () async {
      final h = H();
      await h.online();
      final item = h.ai.sendMessage(room, 'x');
      await h.reconnect();
      await h.complete(0);
      item.messageId = 'm-1';
      expect(() => h.ai.retrySame(item), throwsStateError);
      item
        ..messageId = null
        ..seq = 4;
      expect(() => h.ai.retrySame(item), throwsStateError);
      expect(h.bridge.ofType('message.send'), isEmpty);
    });

    test('interaction.input is answered by room.state; unknown room kinds are hidden live', () async {
      final h = H();
      await h.online();
      await h.live(
        'interaction.detected',
        {...detected(), 'options': <Object?>[]}..removeWhere(
          (k, _) =>
              k == 'actionDigest' || k == 'expiresAt' || k == 'signOptions',
        ),
        seq: 3,
      );
      final c = h.r.items.whereType<AiApprovalCard>().single;
      h.ai.answerText(c, 'skip');
      final crid = h.bridge.crid(h.bridge.last('interaction.input'));
      expect(h.ai.owns(crid), isTrue);
      await h.live('room.state', aiState(), crid: crid);
      expect(h.ai.owns(crid), isFalse);

      h.bridge.event('room.state', {
        'v': 1,
        'roomId': 'room-k8s',
        'kind': 'k8s',
        'name': 'future',
      }, roomId: 'room-k8s');
      await pumpEventQueue();
      expect(h.repo.link, LinkState.online);
      expect(h.ai.room('room-k8s'), isNull);
      expect(h.repo.room('room-k8s'), isNull);
    });

    test('unlock asks for pages a few at a time', () async {
      final h = H();
      await h.connect();
      h.bridge.event('room.list.result', {
        'rooms': [
          for (var i = 1; i <= 4; i++)
            aiStatePayload(
              roomId: 'room-ai-$i',
              name: 'r$i',
              phase: 'active',
              generation: 1,
              sessionId: 's',
            ),
        ],
      }, crid: h.bridge.crid(h.bridge.last('room.list')));
      await pumpEventQueue();
      await h.complete(1);
      h.repo.lock();
      h.repo.unlock();
      final pages = h.bridge.ofType('history.page');
      expect(pages, hasLength(AiRoomsController.maxPagesInFlight));
      expect(
        h.ai.queuedPages,
        hasLength(4 - AiRoomsController.maxPagesInFlight),
      );
      final first = pages.first;
      final firstRoom = h.bridge.payload(first)['roomId']! as String;
      h.bridge.event(
        'history.page.result',
        {'v': 1, 'roomId': firstRoom, 'events': <Object?>[], 'more': false},
        roomId: firstRoom,
        crid: h.bridge.crid(first),
      );
      await pumpEventQueue();
      expect(
        h.bridge.ofType('history.page'),
        hasLength(AiRoomsController.maxPagesInFlight + 1),
      );
      h.bridge.event('error', {
        'code': 'rate.limited',
        'message': 'x',
      }, crid: h.bridge.crid(pages[1]));
      await pumpEventQueue();
      expect(h.bridge.ofType('history.page'), hasLength(4));
      expect(h.ai.queuedPages, isEmpty);
    });

    test(
      'reconnect backoff resets on sync.complete or after 30 s, not on hello',
      () async {
        final h = H(autoReconnect: true);
        addTearDown(h.repo.dispose);
        await h.connect();
        h.bridge.drop();
        await pumpEventQueue();
        expect(h.repo.reconnectAttempt, 1);
        // hello 직후 끊기는 연결: 간격이 계속 늘어난다.
        await h.connect();
        h.bridge.drop();
        await pumpEventQueue();
        expect(h.repo.reconnectAttempt, 2);
        // sync.complete 까지 받은 연결은 건강하다.
        await h.connect();
        await h.complete(0);
        expect(h.repo.reconnectAttempt, 0);
        h.bridge.drop();
        await pumpEventQueue();
        expect(h.repo.reconnectAttempt, 1);
        // AI 동기화 없이도 30초 넘게 열려 있었으면 처음부터.
        await h.connect();
        h.bridge.drop();
        await pumpEventQueue();
        expect(h.repo.reconnectAttempt, 2);
        await h.connect();
        h.clock += RoomRepository.stableConnection;
        h.bridge.drop();
        await pumpEventQueue();
        expect(h.repo.reconnectAttempt, 1);
      },
    );
  });

  test('approval card and items never print remote text', () {
    final c = AiApprovalCard(AiInteractionDetected.fromPayload(detected()));
    expect(c.toString(), isNot(contains('Overwrite')));
    final o = AiOutputItem(messageId: 'm', generation: 1, text: 'TOPSECRET');
    expect(o.toString(), isNot(contains('TOPSECRET')));
    expect(jsonEncode({'x': aiDetectedNotice}), contains('Bridge'));
  });
}
