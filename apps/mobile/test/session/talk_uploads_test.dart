// 첨부 올리기 줄(docs/design/attachments.md §3.2·§3.3): 창 4개, 받은 곳부터 재개, 취소, 명령이 조각보다
// 먼저, 보내기·재시도가 첨부 id 를 싣는다.
import 'dart:typed_data';

import 'package:agettalk/dev/fake_approval_key_store.dart';
import 'package:agettalk/protocol/protocol.dart';
import 'package:agettalk/session/ai_talk_controller.dart';
import 'package:agettalk/session/ai_talk_model.dart';
import 'package:agettalk/session/room_repository.dart';
import 'package:agettalk/session/talk_uploads.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/fake_bridge.dart';
import '../support/fake_timers.dart';
import '../support/talk_frames.dart';

const int kib = 1024;

/// 크기만 있는 가짜 파일(큰 영상의 합계 검사용, 메모리를 쓰지 않는다).
class SizedSource implements TalkAttachSource {
  SizedSource(this.length);

  @override
  final int length;

  @override
  Future<Uint8List> read(int offset, int length) async => Uint8List(length);

  @override
  Future<String> sha256() async => 'sha256:${'1' * 64}';

  @override
  Future<void> discard() async {}
}

/// [TalkUploads] 를 직접 몬다. 보낸 명령을 기록하고 Bridge 답을 넣는다.
class Q {
  Q() {
    q = TalkUploads(
      roomId: talkGroup,
      send: (e) {
        if (fail) throw StateError('busy');
        sent.add(e);
      },
      online: () => _online,
      onChanged: () => changes++,
      onCode: codes.add,
      timer: timers.create,
    );
  }

  late final TalkUploads q;
  final timers = FakeTimers();
  final List<Envelope> sent = [];
  final List<String> codes = [];
  int changes = 0;
  bool fail = false;
  bool _online = true;

  set online(bool v) => _online = v;

  List<Envelope> of(String type) => [for (final e in sent) if (e.type == type) e];
  Envelope last(String type) => of(type).last;
  List<int> offsets() => [for (final e in of('attach.part')) e.payload['offset']! as int];

  /// [n] 바이트 메모리 파일 하나를 칩으로 넣고 준비(해시)가 끝날 때까지 기다린다.
  Future<(TalkUpload, MemoryAttachSource)> add(int n, {TalkAttachKind kind = TalkAttachKind.pdf}) async {
    final src = MemoryAttachSource(Uint8List(n));
    final u = q.add('f.pdf', kind, () async => TalkAttachDraft(kind: kind, name: 'f.pdf', source: src));
    await pumpEventQueue();
    return (u, src);
  }

  Future<void> ready(String uploadId, {int received = 0, Envelope? begin}) async {
    final b = begin ?? last('attach.begin');
    q.onReady(
      TalkAttachReady.fromPayload({
        'v': 1,
        'roomId': talkGroup,
        'uploadId': uploadId,
        'partBytes': 131072,
        'received': received,
      }),
      b.clientRequestId,
    );
    await pumpEventQueue();
  }

  Future<void> ack(String uploadId, int received, {Envelope? part}) async {
    q.onAck(
      TalkAttachAck.fromPayload({'v': 1, 'uploadId': uploadId, 'received': received}),
      part?.clientRequestId,
    );
    await pumpEventQueue();
  }

  Future<void> done(String uploadId, int bytes) async {
    q.onDone(
      TalkAttachDone.fromPayload({
        'v': 1,
        'uploadId': uploadId,
        'kind': 'pdf',
        'mime': 'application/pdf',
        'bytes': bytes,
        'sha256': 'sha256:${'0' * 64}',
      }),
      null,
    );
    await pumpEventQueue();
  }
}

class H {
  H() {
    repo = RoomRepository(
      bridgeId: fbBridgeId,
      deviceId: fbDeviceId,
      displayName: 'PC',
      connector: connector,
      approvalKeys: FakeApprovalKeyStore(),
      monotonic: () => timers.now,
      wallClock: () => DateTime.utc(2026, 12, 14),
      aiTimer: timers.create,
    );
  }

  final connector = FakeConnector(historyEpoch: '0123456789abcdef0123456789abcdef', aiGroup: true);
  final timers = FakeTimers();
  late final RoomRepository repo;

  AiTalkController get talk => repo.talks.room(talkGroup)!;
  FakeConnection get bridge => connector.current;

  Future<void> connect() async {
    await repo.connect();
    await pumpEventQueue();
    bridge.event('room.list.result', {
      'rooms': [groupState()],
    }, crid: bridge.crid(bridge.last('room.list')));
    await pumpEventQueue();
    bridge.event('sync.complete', {
      'sequence': 0,
      'historyEpoch': '0123456789abcdef0123456789abcdef',
      'historyUnavailable': <String>[],
    }, crid: bridge.crid(bridge.last('sync.request')));
    await pumpEventQueue();
    await ev('participant.state', participant(state: 'running'));
  }

  Future<void> ev(String type, Map<String, Object?> p, {String? crid}) async {
    bridge.event(type, p, roomId: p['roomId'] as String?, crid: crid);
    await pumpEventQueue();
  }

  /// 칩 하나를 끝까지 올린다(Bridge 가 uploadId 를 돌려줌).
  Future<TalkUpload> upload(String uploadId, {int n = 10}) async {
    final u = talk.uploads.add(
      'notes.pdf',
      TalkAttachKind.pdf,
      () async => TalkAttachDraft(
        kind: TalkAttachKind.pdf,
        name: 'notes.pdf',
        source: MemoryAttachSource(Uint8List(n)),
      ),
    );
    await pumpEventQueue();
    await ev('attach.ready', {
      'v': 1,
      'roomId': talkGroup,
      'uploadId': uploadId,
      'partBytes': 131072,
      'received': 0,
    }, crid: bridge.crid(bridge.last('attach.begin')));
    final part = bridge.last('attach.part');
    await ev('attach.ack', {'v': 1, 'uploadId': uploadId, 'received': n}, crid: bridge.crid(part));
    await ev('attach.done', {
      'v': 1,
      'uploadId': uploadId,
      'kind': 'pdf',
      'mime': 'application/pdf',
      'bytes': n,
      'sha256': 'sha256:${'0' * 64}',
    });
    return u;
  }
}

void main() {
  group('upload queue', () {
    test('attach_window_never_exceeds_four', () async {
      final h = Q();
      final (u, _) = await h.add(1024 * kib); // 8 조각
      expect(h.of('attach.begin'), hasLength(1));
      expect(h.of('attach.part'), isEmpty, reason: 'parts wait for attach.ready');
      await h.ready('up-1');
      expect(h.offsets(), [0, 128 * kib, 256 * kib, 384 * kib]);
      expect(h.q.inFlightParts, 4);
      await h.ack('up-1', 128 * kib, part: h.of('attach.part')[0]);
      expect(h.offsets(), hasLength(5));
      expect(h.q.inFlightParts, 4);
      // ack 가 한꺼번에 여럿을 풀어도 창은 4개를 넘지 않는다.
      await h.ack('up-1', 512 * kib);
      expect(h.offsets(), hasLength(8));
      expect(h.q.inFlightParts, lessThanOrEqualTo(4));
      await h.ack('up-1', 1024 * kib);
      expect(h.offsets(), hasLength(8), reason: 'no part beyond the file');
      expect(u.state, TalkUploadState.uploading);
      await h.done('up-1', 1024 * kib);
      expect(u.state, TalkUploadState.done);
      expect(h.q.allDone, isTrue);
    });

    test('one upload at a time; the next starts after done', () async {
      final h = Q();
      final (a, _) = await h.add(10);
      final (b, _) = await h.add(10);
      expect(h.of('attach.begin'), hasLength(1));
      expect(b.state, TalkUploadState.waiting);
      await h.ready('up-a');
      await h.ack('up-a', 10);
      await h.done('up-a', 10);
      expect(a.state, TalkUploadState.done);
      expect(h.of('attach.begin'), hasLength(2));
      expect(b.state, TalkUploadState.uploading);
    });

    test('attach_resumes_from_received with the same clientUploadId', () async {
      final h = Q();
      final (u, _) = await h.add(512 * kib);
      await h.ready('up-1');
      final first = h.last('attach.begin');
      await h.ack('up-1', 128 * kib);
      h.q.linkDown();
      h.sent.clear();
      h.q.linkUp();
      await pumpEventQueue();
      final again = h.last('attach.begin');
      expect(again.payload['clientUploadId'], first.payload['clientUploadId']);
      expect(again.clientRequestId, isNot(first.clientRequestId));
      expect(h.of('attach.part'), isEmpty);
      await h.ready('up-1', received: 256 * kib);
      expect(h.offsets(), [256 * kib, 384 * kib]);
      expect(u.received, 256 * kib);
      // 한 번만 자동으로 잇는다: 또 끊겼다 붙어도 같은 연결 안에서 다시 묻지 않는다.
      h.sent.clear();
      h.q.linkUp();
      await pumpEventQueue();
      expect(h.of('attach.begin'), isEmpty);
    });

    test('a resume that finds everything received waits for attach.done (final values)', () async {
      final h = Q();
      final (u, _) = await h.add(100);
      await h.ready('up-1');
      h.q.linkDown();
      h.q.linkUp();
      await pumpEventQueue();
      final parts = h.of('attach.part').length;
      await h.ready('up-1', received: 100);
      // Bridge 는 검사 중일 수 있다: 아직 끝이 아니고 조각도 더 보내지 않는다.
      expect(u.state, TalkUploadState.uploading);
      expect(h.q.allDone, isFalse);
      expect(h.of('attach.part'), hasLength(parts));
      // 검사가 끝난 올리기는 ready 뒤 done 을 다시 보낸다(설계 §13의 5): 최종 값을 받는다.
      await h.done('up-1', 90);
      expect(u.state, TalkUploadState.done);
      expect(u.mime, 'application/pdf');
      expect(u.finalBytes, 90);
    });

    test('everything received but still checking, then attach.failed fails the chip', () async {
      final h = Q();
      final (u, _) = await h.add(100);
      await h.ready('up-1');
      h.q.linkDown();
      h.q.linkUp();
      await pumpEventQueue();
      await h.ready('up-1', received: 100);
      expect(u.state, TalkUploadState.uploading);
      h.q.onFailed(
        TalkAttachFailed.fromPayload({'v': 1, 'uploadId': 'up-1', 'code': 'attach.type'}),
        null,
      );
      expect(u.state, TalkUploadState.failed);
      expect(u.error, 'attach.type');
    });

    test('a failed resume (attach.unknown) turns the chip into retry with a new id', () async {
      final h = Q();
      final (u, _) = await h.add(100);
      await h.ready('up-1');
      final cu = u.clientUploadId;
      h.q.linkDown();
      h.q.linkUp();
      await pumpEventQueue();
      expect(h.q.onError(h.last('attach.begin').clientRequestId, 'attach.unknown'), isTrue);
      expect(u.state, TalkUploadState.failed);
      expect(u.error, 'attach.unknown');
      h.q.retry(u);
      await pumpEventQueue();
      expect(u.state, TalkUploadState.uploading);
      expect(h.last('attach.begin').payload['clientUploadId'], isNot(cu));
    });

    test('attach_cancel_releases the staging and the copy', () async {
      final h = Q();
      final (u, src) = await h.add(512 * kib);
      final (next, _) = await h.add(10);
      await h.ready('up-1');
      h.q.cancel(u);
      await pumpEventQueue();
      final cancel = h.last('attach.cancel');
      expect(cancel.payload, {'roomId': talkGroup, 'uploadId': 'up-1'});
      // 답이 올 때까지 칩은 "빼는 중"으로 남는다. 보내기는 막힌다.
      expect(u.cancelling, isTrue);
      expect(h.q.items, [u, next]);
      expect(h.q.inFlightParts, 0);
      // 다음 칩이 시작한다. 취소한 것의 늦은 ack 는 무시된다.
      expect(next.state, TalkUploadState.uploading);
      final parts = h.of('attach.part').length;
      await h.ack('up-1', 128 * kib);
      expect(h.of('attach.part'), hasLength(parts));
      h.q.onCancelled(
        TalkAttachCancelled.fromPayload({'v': 1, 'uploadId': 'up-1'}),
        cancel.clientRequestId,
      );
      await pumpEventQueue();
      expect(h.q.items, [next]);
      expect(src.discarded, isTrue);
    });

    test('cancel answered attach.busy (sending) keeps the chip and tries again', () async {
      final h = Q();
      final (u, src) = await h.add(10);
      await h.ready('up-1');
      await h.ack('up-1', 10);
      await h.done('up-1', 10);
      h.q.cancel(u);
      expect(h.q.onError(h.last('attach.cancel').clientRequestId, 'attach.busy'), isTrue);
      expect(h.q.items, [u], reason: 'not dropped silently');
      expect(u.cancelling, isTrue);
      expect(h.q.allDone, isFalse);
      h.timers.advance(TalkUploads.cancelBusyRetry);
      expect(h.of('attach.cancel'), hasLength(2));
      // 계속 busy 면 몇 번 뒤 칩에 알린다(× 로 다시).
      for (var i = 0; i < TalkUploads.maxCancelBusyTries; i++) {
        h.q.onError(h.last('attach.cancel').clientRequestId, 'attach.busy');
        h.timers.advance(TalkUploads.cancelBusyRetry);
      }
      expect(u.cancelStuck, isTrue);
      expect(u.cancelling, isFalse);
      expect(h.q.items, [u]);
      expect(src.discarded, isFalse);
      h.q.cancel(u);
      expect(u.cancelling, isTrue);
      h.q.onError(h.last('attach.cancel').clientRequestId, 'attach.unknown');
      expect(h.q.items, isEmpty);
      expect(src.discarded, isTrue);
    });

    test('a begin that cannot be sent while online is tried again (no stall)', () async {
      final h = Q();
      h.fail = true;
      final (u, _) = await h.add(10);
      expect(h.of('attach.begin'), isEmpty);
      expect(u.state, TalkUploadState.uploading);
      h.fail = false;
      h.timers.advance(TalkUploads.busyRetry);
      await pumpEventQueue();
      expect(h.of('attach.begin'), hasLength(1));
      await h.ready('up-1');
      expect(h.of('attach.part'), hasLength(1));
    });

    test('three 49 MB videos: the third is refused (100 MiB total), also while preparing', () async {
      const mb49 = 49 * 1000 * 1000;
      final h = Q();
      Future<TalkAttachDraft> video() async =>
          TalkAttachDraft(kind: TalkAttachKind.video, name: 'v.mp4', source: SizedSource(mb49));
      // 고를 때 크기를 알면: 준비가 끝나기 전에도 막는다.
      for (var i = 0; i < 2; i++) {
        expect(h.q.check(TalkAttachKind.video, mb49), isNull);
        h.q.add('v$i.mp4', TalkAttachKind.video, video, declared: mb49);
      }
      expect(h.q.check(TalkAttachKind.video, mb49), TalkUploadRefusal.total);
      // 크기를 몰랐으면(declared 0): 준비가 끝난 뒤 다시 보고 칩을 실패로 둔다.
      final third = h.q.add('v2.mp4', TalkAttachKind.video, video);
      await pumpEventQueue();
      expect(third.state, TalkUploadState.failed);
      expect(third.error, TalkUploadRefusal.total);
      expect(h.q.items.where((u) => u.state != TalkUploadState.failed), hasLength(2));
    });

    test('a known prep failure shows its own code', () async {
      final h = Q();
      final u = h.q.add(
        'big.png',
        TalkAttachKind.image,
        () async => throw const TalkAttachPrepError('attach.dimensions'),
      );
      await pumpEventQueue();
      expect(u.state, TalkUploadState.failed);
      expect(u.error, 'attach.dimensions');
    });

    test('cancel before attach.ready cancels the upload id that arrives later', () async {
      final h = Q();
      final (u, _) = await h.add(10);
      final begin = h.last('attach.begin');
      h.q.cancel(u);
      expect(h.of('attach.cancel'), isEmpty, reason: 'no uploadId yet');
      await h.ready('up-1', begin: begin);
      expect(h.last('attach.cancel').payload['uploadId'], 'up-1');
      expect(h.of('attach.part'), isEmpty);
    });

    test('control_frames_go_before_parts: a command sent mid-upload precedes queued parts', () async {
      final h = Q();
      await h.add(1024 * kib);
      await h.ready('up-1');
      // 창이 비면 다음 조각은 파일을 읽은 뒤에(비동기) 나간다. 그 사이의 명령은 먼저 나간다.
      h.q.onAck(TalkAttachAck.fromPayload({'v': 1, 'uploadId': 'up-1', 'received': 512 * kib}), null);
      h.sent.add(TalkCommands.send(talkGroup, 'hi'));
      await pumpEventQueue();
      final types = [for (final e in h.sent) e.type];
      final cmd = types.indexOf('message.send');
      expect(cmd, greaterThan(types.indexOf('attach.part')), reason: 'earlier parts were already out');
      expect(types.sublist(cmd + 1), everyElement('attach.part'));
      expect(types.sublist(cmd + 1), hasLength(4));
    });

    test('a full send buffer waits for the next ack instead of dropping parts', () async {
      final h = Q();
      await h.add(1024 * kib);
      await h.ready('up-1');
      expect(h.offsets(), hasLength(4));
      h.fail = true;
      await h.ack('up-1', 512 * kib);
      expect(h.offsets(), hasLength(4));
      h.fail = false;
      // 날아가는 조각이 없으면 잠시 뒤 스스로 다시 해 본다.
      h.timers.advance(TalkUploads.busyRetry);
      await pumpEventQueue();
      expect(h.offsets().sublist(4), [512 * kib, 640 * kib, 768 * kib, 896 * kib]);
    });

    test('limits are checked before anything is sent', () async {
      final h = Q();
      expect(h.q.check(TalkAttachKind.video, 50000001), TalkUploadRefusal.tooLarge);
      expect(h.q.check(TalkAttachKind.video, 50000000), isNull);
      // 사진은 다시 인코딩하면 줄어든다: 고를 때는 종류 한도로 막지 않고 준비 뒤에 본다.
      expect(h.q.check(TalkAttachKind.image, 20 * 1024 * 1024 + 1), isNull);
      for (var i = 0; i < 10; i++) {
        await h.add(10);
      }
      expect(h.q.check(TalkAttachKind.pdf, 10), TalkUploadRefusal.tooMany);
      expect(() => h.q.add('x', TalkAttachKind.pdf, () async => throw StateError('x')), throwsStateError);
    });

    test('attach.disabled is reported to the room', () async {
      final h = Q();
      await h.add(10);
      h.q.onError(h.last('attach.begin').clientRequestId, 'attach.disabled');
      expect(h.codes, ['attach.disabled']);
      expect(h.q.items.single.state, TalkUploadState.failed);
    });
  });

  group('controller', () {
    test('send_carries_attachments and waits for uploads', () async {
      final h = H();
      await h.connect();
      final talk = h.talk;
      final u = talk.uploads.add(
        'a.pdf',
        TalkAttachKind.pdf,
        () async => TalkAttachDraft(
          kind: TalkAttachKind.pdf,
          name: 'a.pdf',
          source: MemoryAttachSource(Uint8List(10)),
        ),
      );
      await pumpEventQueue();
      expect(() => talk.sendMessage('look'), throwsStateError, reason: 'chip still uploading');
      // attach.ack/done 은 roomId 가 없다: 허브가 uploadId 로 이 방을 찾는다.
      await h.ev('attach.ready', {
        'v': 1,
        'roomId': talkGroup,
        'uploadId': 'att-1',
        'partBytes': 131072,
        'received': 0,
      }, crid: h.bridge.crid(h.bridge.last('attach.begin')));
      await h.ev('attach.ack', {'v': 1, 'uploadId': 'att-1', 'received': 10});
      await h.ev('attach.done', {
        'v': 1,
        'uploadId': 'att-1',
        'kind': 'pdf',
        'mime': 'application/pdf',
        'bytes': 10,
        'sha256': 'sha256:${'0' * 64}',
      });
      expect(u.state, TalkUploadState.done);
      final m = talk.sendMessage('');
      final send = h.bridge.payload(h.bridge.last('message.send'));
      expect(send['attachments'], ['att-1']);
      expect(send['text'], '');
      expect(m.attachments.single.id, 'att-1');
      expect(talk.uploads.isEmpty, isTrue);
    });

    test('retry_carries_ids', () async {
      final h = H();
      await h.connect();
      await h.upload('att-1');
      await h.upload('att-2');
      final m = h.talk.sendMessage('both');
      final crid = h.bridge.crid(h.bridge.last('message.send'));
      h.bridge.event('error', {'code': 'history.unavailable', 'message': 'x'}, crid: crid);
      await pumpEventQueue();
      h.talk.retryMessage(m);
      final again = h.bridge.payload(h.bridge.last('message.send'));
      expect(again['attachments'], ['att-1', 'att-2']);
      expect(again['text'], 'both');
    });

    test('message.user.attachments become views on the echoed message', () async {
      final h = H();
      await h.connect();
      await h.upload('att-1');
      h.talk.sendMessage('x');
      final crid = h.bridge.crid(h.bridge.last('message.send'));
      await h.ev('message.user', {
        ...groupUser(clientRequestId: crid, deviceId: fbDeviceId, text: 'x'),
        'attachments': [
          {
            'id': 'att-1',
            'kind': 'pdf',
            'mime': 'application/pdf',
            'name': 'notes.pdf',
            'path': 'uploads/20261214-000001-notes.pdf',
            'bytes': 10,
            'thumb': false,
          },
        ],
      });
      final mine = h.talk.items.whereType<TalkMessage>().where((m) => m.attachments.isNotEmpty).single;
      expect(mine.attachments.single.path, 'uploads/20261214-000001-notes.pdf');
    });

    test('attach.disabled greys out the + button until reconnect', () async {
      final h = H();
      await h.connect();
      h.talk.uploads.add(
        'a.pdf',
        TalkAttachKind.pdf,
        () async => TalkAttachDraft(
          kind: TalkAttachKind.pdf,
          name: 'a.pdf',
          source: MemoryAttachSource(Uint8List(10)),
        ),
      );
      await pumpEventQueue();
      h.bridge.event(
        'error',
        {'code': 'attach.disabled', 'message': 'off'},
        crid: h.bridge.crid(h.bridge.last('attach.begin')),
      );
      await pumpEventQueue();
      expect(h.talk.attachDisabled, isTrue);
    });

    test('lock clears the chips and discards copies', () async {
      final h = H();
      await h.connect();
      final src = MemoryAttachSource(Uint8List(10));
      h.talk.uploads.add(
        'a.pdf',
        TalkAttachKind.pdf,
        () async => TalkAttachDraft(kind: TalkAttachKind.pdf, name: 'a.pdf', source: src),
      );
      await pumpEventQueue();
      h.talk.lock();
      await pumpEventQueue();
      expect(h.talk.uploads.isEmpty, isTrue);
      expect(src.discarded, isTrue);
    });
  });
}
