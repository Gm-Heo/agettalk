// 앱 잠금(백그라운드) 동안의 저장소 규칙 (보안 리뷰 M2).
import 'package:agettalk/dev/fake_approval_key_store.dart';
import 'package:agettalk/protocol/approve_v1.dart';
import 'package:agettalk/protocol/rooms.dart';
import 'package:agettalk/session/room_models.dart';
import 'package:agettalk/session/secret_input.dart';
import 'package:flutter_test/flutter_test.dart';

import 'room_repository_test.dart' show Harness, secret;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('input and every acting send are refused while locked', () async {
    final h = Harness();
    await h.online();
    await h.connectRoom();
    final before = h.bridge.sent.length;
    h.repo.lock();
    expect(h.repo.locked, isTrue);
    expect(() => h.repo.submitInput('room-1', '@c ls'), throwsStateError);
    expect(() => h.repo.connectRoom('room-1'), throwsStateError);
    expect(() => h.repo.createRoom(profileId: 'prof-1', name: 'x'), throwsStateError);
    expect(() => h.repo.deleteRoom('room-1'), throwsStateError);
    expect(() => h.repo.keepAlive('room-1'), throwsStateError);
    await expectLater(h.repo.enrollApprovalKey(), throwsStateError);
    expect(h.bridge.sent.length, before, reason: 'nothing sent while locked');
    expect(h.bridge.closed, isFalse, reason: 'the Bridge session is not disconnected');

    h.repo.unlock();
    h.repo.submitInput('room-1', '@c ls');
    expect(h.bridge.ofType('input.submit'), hasLength(1));
  });

  test('a secret is never submitted while locked', () async {
    final h = Harness();
    await h.online();
    h.startConnect();
    h.bridge.event('approval.challenge', h.challenge(), roomId: 'room-1');
    await pumpEventQueue();
    await h.repo.approve(h.repo.approvalsFor('room-1').single..markShown());
    h.bridge.event('secret.request', {
      'v': 1, 'roomId': 'room-1', 'attemptId': 'att-1',
      'fields': [
        {'field': 'sshPassword', 'prompt': 'p', 'echo': false},
      ],
    }, roomId: 'room-1', crid: h.bridge.crid(h.bridge.last('approval.sign')));
    await pumpEventQueue();
    final prompt = h.repo.secretPromptFor('room-1')!;
    h.repo.lock();
    final input = SecretInput()..controllerForTest.text = secret;
    expect(() => h.repo.submitSecret(prompt, 'sshPassword', input), throwsStateError);
    expect(input.isEmpty, isTrue);
    expect(h.bridge.ofType('secret.submit'), isEmpty);
    input.dispose();
  });

  test('lock never signs: not before, and not a signature that finishes after it', () async {
    final h = Harness();
    await h.online();
    await h.connectRoom();
    h.keys.signCalls.clear();
    final signsBefore = h.bridge.ofType('approval.sign').length;

    // 1. 잠긴 뒤에는 서명을 시작하지 않는다.
    final e = h.repo.submitInput('room-1', '@c rm -rf /tmp/x');
    h.bridge.event('approval.challenge',
        h.challenge(id: 'ch-2', kind: 'ssh.exec', text: 'rm -rf /tmp/x', requestId: 'req-2', cwd: '/home/test'),
        roomId: 'room-1');
    await pumpEventQueue();
    final p = h.repo.approvalsFor('room-1').single..markShown();
    h.repo.lock();
    await expectLater(h.repo.approve(p), throwsStateError);
    expect(h.keys.signCalls, isEmpty);
    expect(p.state, ApprovalPromptState.declined, reason: 'lock declines what was waiting');
    expect(h.bridge.ofType('command.cancel'), hasLength(1), reason: 'declining sends a cancel');
    expect(e.text, isEmpty);

    // 2. 서명 중에 잠기면 그 서명은 보내지 않는다.
    h.repo.unlock();
    final e3 = h.repo.submitInput('room-1', '@c rm -rf /tmp/y');
    h.bridge.event('approval.challenge',
        h.challenge(id: 'ch-3', kind: 'ssh.exec', text: 'rm -rf /tmp/y', requestId: 'req-3', cwd: '/home/test'),
        roomId: 'room-1');
    await pumpEventQueue();
    final p3 = h.repo.approvalsFor('room-1').single..markShown();
    h.keys.onSign = (_) => h.repo.lock();
    await h.repo.approve(p3);
    expect(h.keys.signCalls, hasLength(1));
    expect(p3.state, ApprovalPromptState.voided);
    expect(h.bridge.ofType('approval.sign'), hasLength(signsBefore),
        reason: 'no approval.sign after the lock');
    expect(e3.redacted, isTrue);
  });

  test('lock clears everything sensitive and drops output that arrives while locked', () async {
    final h = Harness();
    await h.online();
    await h.connectRoom();
    final r = h.repo.room('room-1')!;

    // 끝나지 않은 직접 명령: 출력·누락 구간.
    final running = h.repo.submitInput('room-1', '@c cat secret.txt');
    h.bridge.event('command.prepared', {
      'v': 1, 'roomId': 'room-1', 'requestId': 'req-1', 'policy': 'auto_readonly',
    }, roomId: 'room-1', crid: running.clientRequestId);
    h.bridge.event('output.chunk', {
      'v': 1, 'roomId': 'room-1', 'requestId': 'req-1', 'stream': 'stdout', 'text': 'OUT-1', 'seq': 0,
    }, roomId: 'room-1');
    h.bridge.event('stream.gap', {
      'v': 1, 'roomId': 'room-1', 'requestId': 'req-1', 'fromSeq': 1, 'toSeq': 2, 'droppedBytes': 1,
    }, roomId: 'room-1');
    // 끝나지 않은 DB 직접 명령의 dbDone 은 명령을 끝내지 않는다.
    running.dbDone = const DbResultDonePayload(roomId: 'room-1', requestId: 'req-1', rowCount: 1, elapsedMs: 1);
    // 지원하지 않는 조회.
    final query = h.repo.submitInput('room-1', '무엇이든 보여줘');
    h.bridge.event('query.unsupported', {
      'v': 1, 'roomId': 'room-1', 'suggestions': ['/home 파일목록 보여줘'],
    }, roomId: 'room-1', crid: query.clientRequestId);
    h.bridge.event('log.batch', {
      'v': 1, 'roomId': 'room-1', 'subscriptionId': 's', 'requestId': 's', 'lines': ['LOG-1'], 'seq': 0,
    }, roomId: 'room-1');
    h.bridge.event('hostkey.pending', {
      'v': 1, 'roomId': 'room-1', 'algorithm': 'ssh-ed25519',
      'fingerprint': 'SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE',
    }, roomId: 'room-1');
    await pumpEventQueue();
    // 승인 키 등록 코드.
    await h.repo.enrollApprovalKey();
    h.bridge.event('approvalKey.pending', {
      'v': 1,
      'enrollmentId': 'enr-1',
      'serverNonce': 'AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE',
      'fingerprint': approvalKeyFingerprint(FakeApprovalKeyStore.fakeSpki()),
    }, crid: h.repo.enrollment.clientRequestId);
    await pumpEventQueue();
    expect(h.repo.enrollment.code, isNotNull);
    expect(running.output, 'OUT-1');
    expect(running.gaps, isNotEmpty);
    expect(query.unsupportedSuggestions, isNotNull);
    expect(r.logLines, isNotEmpty);
    expect(r.timeline.whereType<NoticeEntry>().any((n) => n.detail != null), isTrue);

    h.repo.lock();

    expect(running.text, isEmpty, reason: 'unfinished CommandEntry.text');
    expect(running.redacted, isTrue);
    expect(running.output, isEmpty);
    expect(running.gaps, isEmpty);
    expect(running.dbDone, isNull);
    expect(query.unsupportedSuggestions, isNull);
    expect(query.text, isEmpty);
    expect(r.timeline.contains(query), isFalse, reason: 'finished entries leave the timeline');
    expect(r.timeline.whereType<NoticeEntry>().where((n) => n.detail != null), isEmpty,
        reason: 'NoticeEntry details');
    expect(h.repo.enrollment.code, isNull, reason: 'enrollment code');
    expect(r.logLines, isEmpty);

    // 잠긴 동안 온 결과는 버리고 개수만 남긴다.
    h.bridge.event('output.chunk', {
      'v': 1, 'roomId': 'room-1', 'requestId': 'req-1', 'stream': 'stdout', 'text': 'OUT-2', 'seq': 3,
    }, roomId: 'room-1');
    h.bridge.event('stream.gap', {
      'v': 1, 'roomId': 'room-1', 'requestId': 'req-1', 'fromSeq': 4, 'toSeq': 5, 'droppedBytes': 1,
    }, roomId: 'room-1');
    h.bridge.event('log.batch', {
      'v': 1, 'roomId': 'room-1', 'subscriptionId': 's', 'requestId': 's', 'lines': ['LOG-2', 'LOG-3'], 'seq': 1,
    }, roomId: 'room-1');
    await pumpEventQueue();
    expect(running.output, isEmpty);
    expect(running.gaps, isEmpty);
    expect(running.droppedWhileLocked, 2);
    expect(r.logLines, isEmpty);
    expect(r.logLinesDroppedWhileLocked, 2);
    for (final o in [running, r, ...r.timeline, h.repo.enrollment]) {
      expect(o.toString(), isNot(contains('OUT-')));
    }
  });
}
