import 'dart:async';
import 'dart:convert';

import 'package:agettalk/dev/fake_approval_key_store.dart';
import 'package:agettalk/dev/server_frames.dart';
import 'package:agettalk/protocol/protocol.dart';
import 'package:agettalk/security/approval_key.dart';
import 'package:agettalk/security/native_security_channel.dart';
import 'package:agettalk/session/room_models.dart';
import 'package:agettalk/session/room_repository.dart';
import 'package:agettalk/session/secret_input.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/fake_bridge.dart';

const secret = 'hunter2-Sup3r-Secret';
const hostKey = 'SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE';

class Harness {
  Harness() {
    repo = RoomRepository(
      bridgeId: fbBridgeId,
      deviceId: fbDeviceId,
      displayName: 'PC',
      connector: connector,
      approvalKeys: keys,
      monotonic: () => clock,
    );
  }

  final connector = FakeConnector();
  final keys = FakeApprovalKeyStore();
  Duration clock = Duration.zero;
  late final RoomRepository repo;

  FakeConnection get bridge => connector.current;

  Future<void> online({
    String roomState = 'none',
    Map<String, Object?>? follow,
  }) async {
    await repo.connect();
    await pumpEventQueue();
    final list = bridge.last('room.list');
    bridge.event('room.list.result', {
      'rooms': [roomStatePayload(state: roomState, follow: follow)],
    }, crid: bridge.crid(list));
    await pumpEventQueue();
  }

  Map<String, Object?> challenge({
    String kind = 'ssh.connect',
    String text = '',
    String requestId = 'conn-1',
    String sessionId = 'sess-1',
    String cwd = '',
    String deviceId = fbDeviceId,
    String id = 'ch-1',
    int generation = 1,
    String target = 'support@host.example:22',
    String profileId = 'prof-1',
    String? hostKeyValue = hostKey,
  }) => challengePayload(
    challengeId: id,
    kind: ChallengeKind.byWire[kind]!,
    bridgeId: fbBridgeId,
    deviceId: deviceId,
    requestId: requestId,
    roomId: 'room-1',
    sessionId: sessionId,
    generation: generation,
    target: target,
    profileId: profileId,
    profileDigest: 'sha256:${'ab' * 32}',
    cwd: cwd,
    hostKey: hostKeyValue,
    text: text,
    nonce: base64Url.encode(List.filled(32, 5)).replaceAll('=', ''),
    expiresAt: '2026-12-03T00:00:30.000Z',
  );

  /// room.connect → 답 connection.state{hostkey_check} (세션 sess-1, 세대 1).
  void startConnect() {
    repo.connectRoom('room-1');
    final c = bridge.last('room.connect');
    bridge.event('connection.state', {
      'v': 1, 'roomId': 'room-1', 'sessionId': 'sess-1', 'generation': 1,
      'state': 'hostkey_check',
    }, roomId: 'room-1', crid: bridge.crid(c));
  }

  /// room.connect → 승인 → 비밀 → connected 까지.
  Future<void> connectRoom() async {
    startConnect();
    bridge.event('approval.challenge', challenge(), roomId: 'room-1');
    await pumpEventQueue();
    final prompt = repo.approvalsFor('room-1').single..markShown();
    await repo.approve(prompt);
    final sign = bridge.last('approval.sign');
    bridge.event('secret.request', {
      'v': 1, 'roomId': 'room-1', 'attemptId': 'att-1',
      'fields': [
        {'field': 'sshPassword', 'prompt': 'sshPassword', 'echo': false},
      ],
    }, roomId: 'room-1', crid: bridge.crid(sign));
    await pumpEventQueue();
    final input = SecretInput();
    input.controllerForTest.text = secret;
    repo.submitSecret(repo.secretPromptFor('room-1')!, 'sshPassword', input);
    input.dispose();
    for (final s in ['authenticating', 'connected']) {
      bridge.event('connection.state', {
        'v': 1, 'roomId': 'room-1', 'sessionId': 'sess-1', 'generation': 1,
        'state': s,
      }, roomId: 'room-1');
    }
    bridge.event('cwd.updated', {
      'v': 1, 'roomId': 'room-1', 'path': '/home/test', 'verified': true,
    }, roomId: 'room-1');
    await pumpEventQueue();
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('connect flow against a fake Bridge', () async {
    final h = Harness();
    await h.online();
    final r = h.repo.room('room-1')!;
    expect(h.repo.link, LinkState.online);
    expect(r.stage, ConnectStage.idle);

    h.repo.connectRoom('room-1');
    final connect = h.bridge.last('room.connect');
    expect(connect['roomId'], isNull, reason: 'roomId only in the payload');
    expect(h.bridge.payload(connect), {'roomId': 'room-1'});

    h.bridge.event('connection.state', {
      'v': 1, 'roomId': 'room-1', 'sessionId': 'sess-1', 'generation': 1,
      'state': 'hostkey_check',
    }, roomId: 'room-1', crid: h.bridge.crid(connect));
    await pumpEventQueue();
    expect(r.stage, ConnectStage.hostkeyCheck);

    h.bridge.event('approval.challenge', h.challenge(), roomId: 'room-1');
    await pumpEventQueue();
    expect(r.stage, ConnectStage.awaitingApproval);
    final prompt = h.repo.approvalsFor('room-1').single;
    prompt.markShown();
    await h.repo.approve(prompt);
    final sign = h.bridge.last('approval.sign');
    expect(h.bridge.payload(sign), {
      'challengeId': 'ch-1',
      'signature': base64.encode(FakeApprovalKeyStore.fakeSignature),
    });

    h.bridge.event('secret.request', {
      'v': 1, 'roomId': 'room-1', 'attemptId': 'att-1',
      'fields': [
        {'field': 'sshPassword', 'prompt': 'sshPassword', 'echo': false},
      ],
    }, roomId: 'room-1', crid: h.bridge.crid(sign));
    await pumpEventQueue();
    expect(r.stage, ConnectStage.awaitingSecret);
    final sp = h.repo.secretPromptFor('room-1')!;

    final input = SecretInput();
    input.controllerForTest.text = secret;
    h.repo.submitSecret(sp, 'sshPassword', input);
    expect(input.isEmpty, isTrue, reason: 'cleared on submit');
    expect(h.bridge.ofType('secret.submit'), hasLength(1));
    expect(h.bridge.payload(h.bridge.last('secret.submit')), {
      'attemptId': 'att-1', 'field': 'sshPassword', 'value': secret,
    });
    // 같은 필드는 다시 보내지 않는다.
    input.controllerForTest.text = secret;
    expect(() => h.repo.submitSecret(sp, 'sshPassword', input), throwsStateError);
    expect(input.isEmpty, isTrue);
    expect(h.bridge.ofType('secret.submit'), hasLength(1));
    expect(r.stage, ConnectStage.authenticating);

    for (final s in ['authenticating', 'connected']) {
      h.bridge.event('connection.state', {
        'v': 1, 'roomId': 'room-1', 'sessionId': 'sess-1', 'generation': 1,
        'state': s,
      }, roomId: 'room-1');
    }
    h.bridge.event('cwd.updated', {
      'v': 1, 'roomId': 'room-1', 'path': '/home/test', 'verified': true,
    }, roomId: 'room-1');
    await pumpEventQueue();
    expect(r.stage, ConnectStage.connected);
    expect(r.ownsSession, isTrue);
    expect(r.cwd, '/home/test');
    input.dispose();
  });

  test('unknown host key stops before any approval or secret', () async {
    final h = Harness();
    await h.online();
    h.repo.connectRoom('room-1');
    final crid = h.bridge.crid(h.bridge.last('room.connect'));
    h.bridge.event('hostkey.pending', {
      'v': 1, 'roomId': 'room-1', 'algorithm': 'ssh-ed25519', 'fingerprint': hostKey,
    }, roomId: 'room-1');
    h.bridge.event('error', {'code': 'hostkey.unknown', 'message': 'hostkey.unknown'}, crid: crid);
    h.bridge.event('session.ended', {
      'v': 1, 'roomId': 'room-1', 'sessionId': 'sess-1', 'reason': 'failed',
    }, roomId: 'room-1');
    await pumpEventQueue();
    final r = h.repo.room('room-1')!;
    expect(r.stage, ConnectStage.hostkeyUnknown);
    expect(r.pendingHostKey!.fingerprint, hostKey);
    expect(h.keys.signCalls, isEmpty);
  });

  test('unsolicited challenges and secret requests are dropped', () async {
    final h = Harness();
    await h.online();
    // 연결을 시작하지 않은 방의 연결 승인, 다른 기기의 challenge.
    h.bridge.event('approval.challenge', h.challenge(), roomId: 'room-1');
    await pumpEventQueue();
    h.repo.connectRoom('room-1');
    h.bridge.event('approval.challenge', h.challenge(id: 'ch-2', deviceId: 'other'), roomId: 'room-1');
    h.bridge.event('secret.request', {
      'v': 1, 'roomId': 'room-1', 'attemptId': 'att-x',
      'fields': [
        {'field': 'sshPassword', 'prompt': 'p', 'echo': false},
      ],
    }, roomId: 'room-1');
    await pumpEventQueue();
    expect(h.repo.approvalsFor('room-1'), isEmpty);
    expect(h.repo.secretPromptFor('room-1'), isNull);
  });

  test('approval sign happens only after the challenge is shown, with its exact fields', () async {
    final h = Harness();
    await h.online();
    await h.connectRoom();
    h.keys.signCalls.clear();
    h.keys.signedInputs.clear();
    final entry = h.repo.submitInput('room-1', '@c rm -rf /tmp/x');
    final crid = entry.clientRequestId;
    // challenge 가 command.prepared 보다 먼저 와도 묶인다.
    final wire = h.challenge(
      id: 'ch-9',
      kind: 'ssh.exec',
      text: 'rm -rf /tmp/x',
      requestId: 'req-7',
      cwd: '/home/test',
    );
    h.bridge.event('approval.challenge', wire, roomId: 'room-1');
    h.bridge.event('command.prepared', {
      'v': 1, 'roomId': 'room-1', 'requestId': 'req-7', 'policy': 'approval_required',
    }, roomId: 'room-1', crid: crid);
    await pumpEventQueue();

    final prompt = h.repo.approvalsFor('room-1').single;
    expect(h.keys.signCalls, isEmpty, reason: 'nothing signed on arrival');
    await expectLater(h.repo.approve(prompt), throwsStateError);
    expect(h.keys.signCalls, isEmpty, reason: 'not shown yet');

    var shownAtSign = false;
    h.keys.onSign = (_) => shownAtSign = prompt.shown;
    prompt.markShown();
    await h.repo.approve(prompt);
    expect(shownAtSign, isTrue);
    expect(h.keys.signCalls, hasLength(1));

    // 네이티브 채널 인자 = wire challenge 의 필드 그대로 (디코드한 바이트 필드 포함).
    final args = NativeApprovalKeyStore.signArguments(h.keys.signCalls.single);
    expect(args, {
      'bridgeId': wire['bridgeId'],
      'deviceId': wire['deviceId'],
      'challengeId': wire['challengeId'],
      'requestId': wire['requestId'],
      'kind': wire['kind'],
      'roomId': wire['roomId'],
      'sessionId': wire['sessionId'],
      'generation': wire['generation'],
      'target': wire['target'],
      'profileId': wire['profileId'],
      'profileDigest': List.filled(32, 0xab),
      'cwd': wire['cwd'],
      'keyId': '',
      'keyFingerprint': '',
      'hostKey': wire['hostKey'],
      'text': wire['text'],
      'textDigest': decodeHexDigest(wire['textDigest']! as String),
      'nonce': List.filled(32, 5),
      'expiresAt': wire['expiresAt'],
    });
    final expected = approvalSigningInput(
      ApprovalSigningFields.fromChallenge(ApprovalChallenge.fromPayload(wire)),
    );
    expect(h.keys.signedInputs.single, expected);
    expect(entry.requestId, 'req-7');
    expect(h.bridge.ofType('approval.sign'), hasLength(2));

    // 두 번째 승인은 없다.
    await expectLater(h.repo.approve(prompt), throwsStateError);
    expect(h.keys.signCalls, hasLength(1));
  });

  test('an expired challenge is never signed', () async {
    final h = Harness();
    await h.online();
    h.startConnect();
    h.bridge.event('approval.challenge', h.challenge(), roomId: 'room-1');
    await pumpEventQueue();
    final prompt = h.repo.approvalsFor('room-1').single..markShown();
    h.clock += const Duration(seconds: 30);
    await h.repo.approve(prompt);
    expect(prompt.state, ApprovalPromptState.expired);
    expect(h.keys.signCalls, isEmpty);
    expect(h.bridge.ofType('approval.sign'), isEmpty);
  });

  test('a command whose state is unknown is never retried', () async {
    final h = Harness();
    await h.online();
    await h.connectRoom();
    final first = h.bridge;
    final entry = h.repo.submitInput('room-1', '@c ls -al');
    first.event('command.prepared', {
      'v': 1, 'roomId': 'room-1', 'requestId': 'req-1', 'policy': 'auto_readonly',
    }, roomId: 'room-1', crid: entry.clientRequestId);
    first.event('command.state', {
      'v': 1, 'roomId': 'room-1', 'requestId': 'req-1', 'state': 'executing',
    }, roomId: 'room-1', crid: entry.clientRequestId);
    await pumpEventQueue();
    expect(entry.state, CommandState.executing);

    // 실행 중 연결이 끊긴다.
    first.drop();
    await pumpEventQueue();
    expect(h.repo.link, LinkState.failed);
    expect(entry.state, CommandState.unknown);
    expect(entry.lostLocally, isTrue);
    expect(h.repo.room('room-1')!.stage, ConnectStage.detached);

    // 다시 연결: room.list → 재부착만 하고 명령은 보내지 않는다.
    await h.online(roomState: 'detached');
    final second = h.bridge;
    expect(identical(first, second), isFalse);
    expect(second.types, ['room.list', 'room.attach']);
    second.event('room.state', roomStatePayload(state: 'connected'),
        roomId: 'room-1', crid: second.crid(second.last('room.attach')));
    // Bridge 가 unknown 을 알려 와도 다시 보내지 않는다.
    second.event('command.state', {
      'v': 1, 'roomId': 'room-1', 'requestId': 'req-1', 'state': 'unknown',
    }, roomId: 'room-1');
    await pumpEventQueue();
    expect(h.repo.room('room-1')!.stage, ConnectStage.connected);
    expect(entry.state, CommandState.unknown);
    expect(
      [...first.types, ...second.types].where((t) => t == 'input.submit'),
      hasLength(1),
    );
  });

  test('secrets never reach logs or any toString', () async {
    final lines = <String>[];
    final oldDebugPrint = debugPrint;
    debugPrint = (String? m, {int? wrapWidth}) => lines.add(m ?? '');
    addTearDown(() => debugPrint = oldDebugPrint);
    final h = Harness();
    await runZoned(
      () async {
        await h.online();
        await h.connectRoom();
      },
      zoneSpecification: ZoneSpecification(
        print: (_, _, _, line) => lines.add(line),
      ),
    );
    final r = h.repo.room('room-1')!;
    final input = SecretInput();
    input.controllerForTest.text = secret;
    final group = SecretInputGroup(['sshPassword']);
    group.inputs['sshPassword']!.controllerForTest.text = secret;
    final shown = <Object?>[
      h.repo,
      r,
      ...r.timeline,
      ...h.repo.approvalsFor('room-1'),
      h.keys,
      input,
      group,
      h.repo.enrollment,
      RoomCommands.input('room-1', '@c echo $secret'),
      ...h.keys.signCalls,
    ];
    for (final o in shown) {
      expect(o.toString(), isNot(contains(secret)), reason: o.runtimeType.toString());
    }
    expect(lines.join('\n'), isNot(contains(secret)));
    // 비밀은 secret.submit 프레임 하나에만 있다.
    expect(h.bridge.rawSent.where((f) => f.contains(secret)), hasLength(1));
    // 백그라운드로 가면 입력창을 비운다.
    group.didChangeAppLifecycleState(AppLifecycleState.paused);
    expect(group.inputs['sshPassword']!.isEmpty, isTrue);
    group.dispose();
    input.dispose();
  });

  test('native approvalKey channel: method names and strict replies', () async {
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    final calls = <MethodCall>[];
    debugDefaultTargetPlatformOverride = TargetPlatform.android;
    addTearDown(() {
      debugDefaultTargetPlatformOverride = null;
      messenger.setMockMethodCallHandler(NativeSecurityChannel.methods, null);
    });
    Object? reply;
    messenger.setMockMethodCallHandler(NativeSecurityChannel.methods, (c) async {
      calls.add(c);
      return reply;
    });
    const store = NativeApprovalKeyStore();
    reply = {
      'spkiDer': FakeApprovalKeyStore.fakeSpki(),
      'popSignature': FakeApprovalKeyStore.fakeSignature,
    };
    final created = await store.create(bridgeId: fbBridgeId, deviceId: fbDeviceId);
    expect(created.spkiDer, FakeApprovalKeyStore.fakeSpki());
    expect(calls.last.method, 'approvalKey.create');

    reply = {'signature': FakeApprovalKeyStore.fakeSignature, 'extra': 1};
    final f = ApprovalSigningFields.fromChallenge(
      ApprovalChallenge.fromPayload(Harness().challenge()),
    );
    await expectLater(store.sign(f), throwsA(anything));
    reply = {'signature': FakeApprovalKeyStore.fakeSignature};
    expect(await store.sign(f), FakeApprovalKeyStore.fakeSignature);
    expect(calls.last.method, 'approvalKey.sign');
    expect((calls.last.arguments as Map).keys.toSet(), NativeApprovalKeyStore.signArguments(f).keys.toSet());

    reply = {'state': 'none'};
    expect((await store.status(bridgeId: fbBridgeId)).state, ApprovalKeyState.none);
    reply = {'state': 'ready'};
    await expectLater(store.status(bridgeId: fbBridgeId), throwsA(anything));
  });

  test('listProfiles sends profile.list {} and returns the summaries', () async {
    final h = Harness();
    await h.online();
    final future = h.repo.listProfiles();
    await pumpEventQueue();
    final sent = h.bridge.last('profile.list');
    expect(h.bridge.payload(sent), isEmpty);
    h.bridge.event('profile.list.result', {
      'v': 1,
      'items': [
        {
          'profileId': 'prof-1',
          'name': 'host.example',
          'kind': 'ssh',
          'envLabel': 'prod',
          'display': 'support@host.example:22',
        },
        {
          'profileId': 'prof-2',
          'name': 'shop',
          'kind': 'db',
          'dialect': 'postgres',
          'envLabel': 'dev',
          'display': 'ro@db:5432/shop via jump@10.0.0.1:22',
        },
      ],
    }, crid: h.bridge.crid(sent));
    final items = await future;
    expect(items.map((i) => i.profileId), ['prof-1', 'prof-2']);
    expect(items[0].kind, RoomKind.ssh);
    expect(items[0].dialect, isNull);
    expect(items[1].dialect, 'postgres');
    expect(items[1].envLabel, EnvLabel.dev);
    expect(items[1].display, contains('via jump@'));
  });

  test('listProfiles fails with the server code, and when the link is lost', () async {
    final h = Harness();
    await h.online();
    final denied = h.repo.listProfiles();
    final expectation = expectLater(
      denied,
      throwsA(isA<ProfileListException>().having((e) => e.code, 'code', 'perm.denied')),
    );
    await pumpEventQueue();
    h.bridge.event(
      'error',
      {'code': 'perm.denied', 'message': 'perm.denied'},
      crid: h.bridge.crid(h.bridge.last('profile.list')),
    );
    await expectation;
    final lost = h.repo.listProfiles();
    final lostExpectation = expectLater(lost, throwsA(isA<ProfileListException>()));
    await pumpEventQueue();
    h.bridge.drop();
    await lostExpectation;
  });

  test('profile.list times out, and an error without clientRequestId fails it', () async {
    final h = Harness();
    // 짧은 시간 제한으로 다시 만든다.
    final repo = RoomRepository(
      bridgeId: fbBridgeId,
      deviceId: fbDeviceId,
      displayName: 'PC',
      connector: h.connector,
      approvalKeys: h.keys,
      monotonic: () => h.clock,
      profileListTimeout: const Duration(milliseconds: 50),
    );
    await repo.connect();
    await pumpEventQueue();
    await expectLater(
      repo.listProfiles(),
      throwsA(isA<ProfileListException>().having((e) => e.code, 'code', 'timeout')),
    );
    final pending = repo.listProfiles();
    final expectation = expectLater(
      pending,
      throwsA(isA<ProfileListException>().having((e) => e.code, 'code', 'rate.limited')),
    );
    await pumpEventQueue();
    h.bridge.event('error', {'code': 'rate.limited', 'message': 'rate.limited'});
    await expectation;
    repo.dispose();
  });

  group('approval.challenge must match the room state', () {
    Future<Harness> awaiting() async {
      final h = Harness();
      await h.online();
      h.startConnect();
      await pumpEventQueue();
      return h;
    }

    for (final (name, wire) in <(String, Map<String, Object?> Function(Harness))>[
      ('wrong session', (h) => h.challenge(sessionId: 'sess-other')),
      ('wrong generation', (h) => h.challenge(generation: 2)),
      ('wrong profile', (h) => h.challenge(profileId: 'prof-2')),
      ('wrong kind (db.connect in an SSH room)', (h) => h.challenge(kind: 'db.connect', hostKeyValue: null)),
      ('wrong target', (h) => h.challenge(target: 'root@host.example:22')),
    ]) {
      test('$name is dropped', () async {
        final h = await awaiting();
        h.bridge.event('approval.challenge', wire(h), roomId: 'room-1');
        await pumpEventQueue();
        expect(h.repo.approvalsFor('room-1'), isEmpty);
        expect(
          h.repo.room('room-1')!.timeline.whereType<NoticeEntry>().map((n) => n.code),
          contains('approval.unsolicited'),
        );
        expect(h.keys.signCalls, isEmpty);
      });
    }

    test('a challenge before connection.state (unknown session) is dropped', () async {
      final h = Harness();
      await h.online();
      h.repo.connectRoom('room-1');
      h.bridge.event('approval.challenge', h.challenge(), roomId: 'room-1');
      await pumpEventQueue();
      expect(h.repo.approvalsFor('room-1'), isEmpty);
    });

    test('the matching challenge is accepted', () async {
      final h = await awaiting();
      h.bridge.event('approval.challenge', h.challenge(), roomId: 'room-1');
      await pumpEventQueue();
      expect(h.repo.approvalsFor('room-1'), hasLength(1));
    });

    test('an envelope sessionId that differs from the payload closes the link', () async {
      final h = await awaiting();
      h.bridge.push(
        serverFrame(
          'approval.challenge',
          h.challenge(),
          roomId: 'room-1',
          sessionId: 'sess-other',
        ),
      );
      await pumpEventQueue();
      expect(h.repo.approvalsFor('room-1'), isEmpty);
      expect(h.repo.link, isNot(LinkState.online));
    });
  });

  test('SSH-tunneled DB: a second secret.request in the same attempt is accepted', () async {
    final h = Harness();
    await h.online();
    h.startConnect();
    h.bridge.event('approval.challenge', h.challenge(), roomId: 'room-1');
    await pumpEventQueue();
    await h.repo.approve(h.repo.approvalsFor('room-1').single..markShown());
    final sign = h.bridge.last('approval.sign');
    Map<String, Object?> request(String attempt, String field) => {
      'v': 1, 'roomId': 'room-1', 'attemptId': attempt,
      'fields': [
        {'field': field, 'prompt': field, 'echo': false},
      ],
    };
    h.bridge.event('secret.request', request('att-1', 'sshPassword'),
        roomId: 'room-1', crid: h.bridge.crid(sign));
    await pumpEventQueue();
    final r = h.repo.room('room-1')!;
    final input = SecretInput()..controllerForTest.text = secret;
    h.repo.submitSecret(h.repo.secretPromptFor('room-1')!, 'sshPassword', input);
    expect(r.stage, ConnectStage.authenticating);

    // 두 번째 요청(DB 비밀): 같은 시도.
    h.bridge.event('secret.request', request('att-1', 'dbPassword'), roomId: 'room-1');
    await pumpEventQueue();
    final second = h.repo.secretPromptFor('room-1');
    expect(second, isNotNull, reason: 'second request of our attempt is shown');
    expect(second!.request.fields.single.field, 'dbPassword');
    expect(r.stage, ConnectStage.awaitingSecret);
    input.controllerForTest.text = 'db-$secret';
    h.repo.submitSecret(second, 'dbPassword', input);
    expect(h.bridge.ofType('secret.submit').map((m) => h.bridge.payload(m)['field']),
        ['sshPassword', 'dbPassword']);

    // 이미 보낸 필드를 다시 묻는 요청은 버린다.
    h.bridge.event('secret.request', request('att-1', 'sshPassword'), roomId: 'room-1');
    await pumpEventQueue();
    expect(h.repo.secretPromptFor('room-1'), isNull);
    input.dispose();
  });

  test('a secret.request for an attempt this phone did not start is dropped', () async {
    final h = Harness();
    await h.online();
    h.startConnect();
    // 승인(서명)하지 않았다.
    h.bridge.event('secret.request', {
      'v': 1, 'roomId': 'room-1', 'attemptId': 'att-x',
      'fields': [
        {'field': 'sshPassword', 'prompt': 'p', 'echo': false},
      ],
    }, roomId: 'room-1');
    await pumpEventQueue();
    expect(h.repo.secretPromptFor('room-1'), isNull);
  });

  test('log lines are capped by bytes across rooms', () async {
    final h = Harness();
    await h.online();
    await h.connectRoom();
    final line = 'x' * (60 * 1024);
    for (var i = 0; i < 100; i++) {
      h.bridge.event('log.batch', {
        'v': 1, 'roomId': 'room-1', 'subscriptionId': 's', 'requestId': 's', 'lines': [line], 'seq': i,
      }, roomId: 'room-1');
    }
    await pumpEventQueue();
    final r = h.repo.room('room-1')!;
    expect(r.logBytes, lessThanOrEqualTo(RoomRepository.maxLogBytesTotal));
    expect(r.logLines.length, RoomRepository.maxLogBytesTotal ~/ line.length);
  });

  test('a tail answers its card through log.batch requestId', () async {
    final h = Harness();
    await h.online();
    await h.connectRoom();
    final e = h.repo.submitInput('room-1', 'app.log 마지막 2줄 보여줘');
    h.bridge.event('log.batch', {
      'v': 1, 'roomId': 'room-1', 'subscriptionId': 'q-1', 'requestId': 'q-1',
      'lines': ['a', 'b'], 'seq': 0,
    }, roomId: 'room-1', crid: e.clientRequestId);
    await pumpEventQueue();
    expect(e.requestId, 'q-1');
    expect(e.isFinished, isTrue);
    expect(e.logLines, 2);
    expect(h.repo.room('room-1')!.logLines, ['a', 'b']);
  });

  test('live follow: state, gaps, markers and stopLog', () async {
    final h = Harness();
    await h.online();
    await h.connectRoom();
    final e = h.repo.submitInput('room-1', 'app.log 실시간 로그 보여줘');
    final crid = e.clientRequestId;
    h.bridge.event('log.state', {
      'v': 1, 'roomId': 'room-1', 'requestId': 'q-1', 'subscriptionId': 'logf-1',
      'state': 'following',
    }, roomId: 'room-1', crid: crid);
    h.bridge.event('log.batch', {
      'v': 1, 'roomId': 'room-1', 'subscriptionId': 'logf-1', 'requestId': 'q-1',
      'lines': ['x'], 'seq': 0,
    }, roomId: 'room-1', crid: crid);
    h.bridge.event('stream.gap', {
      'v': 1, 'roomId': 'room-1', 'subscriptionId': 'logf-1', 'fromSeq': 1, 'toSeq': 4,
      'droppedBytes': 900,
    }, roomId: 'room-1');
    h.bridge.event('log.state', {
      'v': 1, 'roomId': 'room-1', 'requestId': 'q-1', 'subscriptionId': 'logf-1',
      'state': 'rotated',
    }, roomId: 'room-1', crid: crid);
    await pumpEventQueue();
    final r = h.repo.room('room-1')!;
    expect(e.isFinished, isTrue, reason: 'the card is answered, not waiting');
    expect(r.follow!.active, isTrue);
    expect(r.follow!.rotations, 1);
    expect(r.logLines, ['x']);
    expect(r.logGaps.single.droppedBytes, 900);

    h.repo.stopLog('room-1');
    final stop = h.bridge.last('log.stop');
    expect(h.bridge.payload(stop), {'roomId': 'room-1', 'requestId': 'logf-1'});
    h.bridge.event('log.state', {
      'v': 1, 'roomId': 'room-1', 'requestId': 'q-1', 'subscriptionId': 'logf-1',
      'state': 'stopped', 'reason': 'stopped',
    }, roomId: 'room-1');
    await pumpEventQueue();
    expect(r.follow!.active, isFalse);
    expect(r.follow!.stopReason, 'stopped');
  });

  test('log.batch marks cut lines and continuations, and counts cut bytes', () async {
    final h = Harness();
    await h.online();
    await h.connectRoom();
    h.bridge.event('log.batch', {
      'v': 1, 'roomId': 'room-1', 'subscriptionId': 'logf-1', 'requestId': 'q-1',
      'lines': ['head', 'tail', 'tailcut', 'plain'], 'seq': 0,
      'cut': [0, 2], 'cont': [1], 'cutBytes': 2048,
    }, roomId: 'room-1');
    await pumpEventQueue();
    final r = h.repo.room('room-1')!;
    expect(r.logLines, [
      'head$logCutMark',
      '${logContMark}tail',
      'tailcut$logCutMark',
      'plain',
    ]);
    expect(r.logCutBytes, 2048);

    Map<String, Object?> batch(Map<String, Object?> extra) => {
      'v': 1, 'roomId': 'r', 'subscriptionId': 's', 'requestId': 's',
      'lines': ['a', 'b'], 'seq': 0, ...extra,
    };
    for (final bad in [
      {'cut': [2]},
      {'cut': [1, 0]},
      {'cont': [0, 0]},
      {'cut': <int>[]},
      {'cont': ['0']},
    ]) {
      expect(
        () => IncomingEvent.parse(serverFrame('log.batch', batch(bad))),
        throwsA(isA<ProtocolException>()),
        reason: '$bad',
      );
    }
  });

  test('a reconnect refreshes the follow from room.state; commands stay unknown', () async {
    final h = Harness();
    await h.online();
    await h.connectRoom();
    final first = h.bridge;
    final cmd = h.repo.submitInput('room-1', '@c ls');
    first.event('command.prepared', {
      'v': 1, 'roomId': 'room-1', 'requestId': 'req-1', 'policy': 'auto_readonly',
    }, roomId: 'room-1', crid: cmd.clientRequestId);
    first.event('log.state', {
      'v': 1, 'roomId': 'room-1', 'requestId': 'q-1', 'subscriptionId': 'logf-1',
      'state': 'following',
    }, roomId: 'room-1');
    await pumpEventQueue();
    first.drop();
    await pumpEventQueue();
    final r = h.repo.room('room-1')!;
    expect(r.follow!.linkLost, isTrue);

    // Its `log.state{stopped}` was lost; room.list tells how it ended.
    await h.online(
      roomState: 'detached',
      follow: {
        'subscriptionId': 'logf-1', 'requestId': 'q-1', 'state': 'stopped',
        'reason': 'max_duration',
      },
    );
    expect(r.follow!.linkLost, isFalse);
    expect(r.follow!.active, isFalse);
    expect(r.follow!.stopReason, 'max_duration');
    // The command's `command.state` was lost too: unknown, never completed, never resent.
    expect(cmd.state, CommandState.unknown);
    expect(h.bridge.types, ['room.list', 'room.attach']);

    // A follow still running is shown running again (and never restarted by the phone).
    final h2 = Harness();
    await h2.online();
    await h2.connectRoom();
    h2.bridge.event('log.state', {
      'v': 1, 'roomId': 'room-1', 'requestId': 'q-1', 'subscriptionId': 'logf-2',
      'state': 'following',
    }, roomId: 'room-1');
    await pumpEventQueue();
    h2.bridge.drop();
    await pumpEventQueue();
    await h2.online(
      roomState: 'detached',
      follow: {'subscriptionId': 'logf-2', 'requestId': 'q-1', 'state': 'following'},
    );
    final f = h2.repo.room('room-1')!.follow!;
    expect((f.active, f.linkLost), (true, false));
    expect(h2.bridge.types, isNot(contains('input.submit')));

    expect(
      () => RoomStateInfo.fromPayload(roomStatePayload(follow: {
        'subscriptionId': 'logf-2', 'requestId': 'q-1', 'state': 'following',
        'reason': 'stopped',
      })),
      throwsA(isA<ProtocolException>()),
    );
  });

  test('log.state is strict', () {
    Map<String, Object?> base(String state) => {
      'v': 1, 'roomId': 'r', 'requestId': 'q', 'subscriptionId': 'logf-1', 'state': state,
    };
    expect(
      () => IncomingEvent.parse(serverFrame('log.state', {...base('following'), 'reason': 'stopped'})),
      throwsA(isA<ProtocolException>()),
      reason: 'reason only with stopped',
    );
    expect(
      () => IncomingEvent.parse(serverFrame('log.state', base('stopped'))),
      throwsA(isA<ProtocolException>()),
      reason: 'stopped needs a reason',
    );
    expect(
      () => IncomingEvent.parse(
        serverFrame('log.state', {...base('stopped'), 'reason': 'whatever'}),
      ),
      throwsA(isA<ProtocolException>()),
    );
    expect(
      () => IncomingEvent.parse(serverFrame('stream.gap', {
        'v': 1, 'roomId': 'r', 'requestId': 'q', 'subscriptionId': 's',
        'fromSeq': 1, 'toSeq': 1, 'droppedBytes': 0,
      })),
      throwsA(isA<ProtocolException>()),
      reason: 'one stream only',
    );
  });
}
