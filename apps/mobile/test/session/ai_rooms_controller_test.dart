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
import 'package:agettalk/session/room_repository.dart';
import 'package:agettalk/session/secret_input.dart';
import 'package:agettalk/session/sync_client.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/fake_bridge.dart';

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
  H() {
    repo = RoomRepository(
      bridgeId: fbBridgeId,
      deviceId: fbDeviceId,
      displayName: 'PC',
      connector: connector,
      approvalKeys: keys,
      monotonic: () => clock,
      wallClock: () => now,
    );
  }

  final connector = FakeConnector(historyEpoch: epochA);
  final keys = FakeApprovalKeyStore();
  Duration clock = Duration.zero;
  DateTime now = DateTime.utc(2026, 12, 7);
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
      final crid = h.bridge.crid(h.bridge.last('sync.request'));
      await h.live('message.output', out('m-9', 'old'), seq: 9, crid: crid);
      await h.live('message.output', out('m-11', 'live'), seq: 11, crid: crid);
      await h.live('message.output', out('m-12', 'new'), seq: 12, crid: crid);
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
        await h.live('sync.gap', {'v': 1, 'fromSequence': 7, 'toSequence': 9});
        expect(h.lastSync(), {'afterSequence': 6, 'historyEpoch': epochA});
        final n = h.bridge.ofType('sync.request').length;
        // 진행 중: 바로 보내지 않는다. W(12) 이하이면 덮였다.
        await h.live('sync.gap', {
          'v': 1,
          'fromSequence': 11,
          'toSequence': 12,
        });
        expect(h.bridge.ofType('sync.request').length, n);
        await h.complete(12);
        expect(h.bridge.ofType('sync.request').length, n);
        // W 밖이면 끝난 뒤 다시.
        await h.live('sync.gap', {
          'v': 1,
          'fromSequence': 13,
          'toSequence': 13,
        });
        expect(h.bridge.ofType('sync.request').length, n + 1);
        await h.live('sync.gap', {
          'v': 1,
          'fromSequence': 20,
          'toSequence': 30,
        });
        await h.complete(25);
        expect(h.bridge.ofType('sync.request').length, n + 2);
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
      c.flow!.markShown();
      await h.ai.confirmSignature(c);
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
        c.flow!.markShown();
        await h.ai.confirmSignature(c);
        expect(c.flow!.stage, AiAnswerStage.signFailed);
        expect(c.flow!.error, 'approval.cancelled');
        expect(h.bridge.ofType('approval.sign'), isEmpty);
        expect(h.ai.answerable(c), isTrue);
      },
    );

    test('server refuses the signature; after 5 the card is stale', () async {
      final (h, c) = await card();
      h.ai.answer(c, 'yes');
      await h.live(
        'approval.challenge',
        h.challenge(),
        crid: h.bridge.crid(h.bridge.last('approval.response')),
      );
      c.flow!.markShown();
      await h.ai.confirmSignature(c);
      await h.live('error', {
        'code': 'approval.signature_invalid',
        'message': 'x',
      }, crid: h.bridge.crid(h.bridge.last('approval.sign')));
      expect(c.flow!.stage, AiAnswerStage.refused);
      expect(c.flow!.error, 'approval.signature_invalid');
      expect(h.ai.answerable(c), isTrue);
      await h.live('interaction.resolved', {
        'v': 1,
        'roomId': room,
        'requestId': 'ir-1',
        'state': 'stale',
        'reason': 'signature_refused',
      }, seq: 9);
      expect(c.state, AiInteractionState.stale);
      expect(c.reason, 'signature_refused');
      expect(h.ai.answerable(c), isFalse);
    });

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
    final repo = RoomRepository(
      bridgeId: devFakeBridgeId,
      deviceId: devFakeDeviceId,
      displayName: 'dev',
      connector: DevFakeConnector(),
      approvalKeys: FakeApprovalKeyStore(),
    );
    Future<void> settle() =>
        Future<void>.delayed(const Duration(milliseconds: 120));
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
    await ai.confirmSignature(c);
    await settle();
    expect(c.state, AiInteractionState.handled);
    final hwm = ai.sync.hwm;
    final before = ai.room(id)!.items.length;
    await repo.disconnect();
    await settle();
    await repo.connect();
    await Future<void>.delayed(const Duration(milliseconds: 400));
    expect(ai.sync.hwm, greaterThanOrEqualTo(hwm));
    expect(
      ai.room(id)!.items.length,
      before,
      reason: 'replay adds nothing twice',
    );
    repo.dispose();
  });

  test('approval card and items never print remote text', () {
    final c = AiApprovalCard(AiInteractionDetected.fromPayload(detected()));
    expect(c.toString(), isNot(contains('Overwrite')));
    final o = AiOutputItem(messageId: 'm', generation: 1, text: 'TOPSECRET');
    expect(o.toString(), isNot(contains('TOPSECRET')));
    expect(jsonEncode({'x': aiDetectedNotice}), contains('Bridge'));
  });
}
