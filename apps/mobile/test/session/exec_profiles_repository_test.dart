// `RoomRepository.listExecProfiles` (`exec.profile.list`, PROTOCOL.md §11.3) 와 메시지 type 허용.
import 'package:agettalk/dev/dev_fake_ai.dart';
import 'package:agettalk/dev/dev_fake_bridge.dart';
import 'package:agettalk/dev/fake_approval_key_store.dart';
import 'package:agettalk/protocol/protocol.dart';
import 'package:agettalk/session/room_models.dart';
import 'package:agettalk/session/room_repository.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/fake_bridge.dart';

const epoch = '0123456789abcdef0123456789abcdef';

Map<String, Object?> listResult({bool resume = true, String state = 'approved'}) => {
  'v': 1,
  'items': [
    {
      'profileId': 'exec-1',
      'name': 'Claude',
      'state': state,
      'shell': false,
      'access': 'workdir',
      'partialCheck': false,
      'signAllow': false,
      'detectors': 'basic',
      'readiness': 'user_confirm',
      'resume': resume,
      'cwdSlots': [
        {'index': 0, 'label': 'api'},
        {'index': 1},
      ],
    },
  ],
  'truncated': false,
};

class H {
  H({this.ai = true, Duration timeout = const Duration(seconds: 10)}) {
    connector = FakeConnector(historyEpoch: ai ? epoch : null);
    repo = RoomRepository(
      bridgeId: fbBridgeId,
      deviceId: fbDeviceId,
      displayName: 'PC',
      connector: connector,
      approvalKeys: FakeApprovalKeyStore(),
      monotonic: () => Duration.zero,
      profileListTimeout: timeout,
    );
  }

  final bool ai;
  late final FakeConnector connector;
  late final RoomRepository repo;
  FakeConnection get bridge => connector.current;

  Future<void> online() async {
    await repo.connect();
    await pumpEventQueue();
    final list = bridge.last('room.list');
    bridge.event('room.list.result', {'rooms': <Object?>[]}, crid: bridge.crid(list));
    await pumpEventQueue();
  }

  /// 보낸 `exec.profile.list` 의 clientRequestId.
  String sentCrid() {
    final sent = bridge.last('exec.profile.list');
    expect(bridge.payload(sent), isEmpty);
    return bridge.crid(sent);
  }
}

void main() {
  test('exec.profile.list is a client command, its result a server event', () {
    expect(MessageTypes.clientToServer, contains('exec.profile.list'));
    expect(MessageTypes.serverToClient, contains('exec.profile.list.result'));
    expect(MessageTypes.clientToServer, isNot(contains('exec.profile.list.result')));
    final e = Envelope.command(type: 'exec.profile.list', payload: const {});
    expect(e.type, 'exec.profile.list');
    expect(
      () => Envelope.command(type: 'exec.profile.list.result', payload: const {}),
      throwsA(isA<ProtocolException>()),
    );
  });

  test('success: sends exec.profile.list {} and returns the parsed list', () async {
    final h = H();
    await h.online();
    expect(h.repo.execProfileResume('exec-1'), isNull);
    final future = h.repo.listExecProfiles();
    await pumpEventQueue();
    h.bridge.event('exec.profile.list.result', listResult(), crid: h.sentCrid());
    final list = (await future)!;
    expect(list.items.single.profileId, 'exec-1');
    expect(list.items.single.cwdLabels, ['api', null]);
    expect(h.repo.execProfileResume('exec-1'), isTrue);
    expect(h.repo.execProfileResume('exec-9'), isNull);
    h.repo.dispose();
  });

  test('resume info is false when the profile has no resume or needs re-approval', () async {
    final h = H();
    await h.online();
    final a = h.repo.listExecProfiles();
    await pumpEventQueue();
    h.bridge.event('exec.profile.list.result', listResult(resume: false), crid: h.sentCrid());
    await a;
    expect(h.repo.execProfileResume('exec-1'), isFalse);
    h.repo.dispose();
  });

  test('an answer for another request is ignored', () async {
    final h = H(timeout: const Duration(milliseconds: 50));
    await h.online();
    final future = h.repo.listExecProfiles();
    await pumpEventQueue();
    h.bridge.event('exec.profile.list.result', listResult(), crid: '11111111-2222-4333-8444-555555555555');
    await expectLater(
      future,
      throwsA(isA<ProfileListException>().having((e) => e.code, 'code', 'timeout')),
    );
    h.repo.dispose();
  });

  test('a result that does not parse ends only that request (invalid), the link stays', () async {
    final h = H();
    await h.online();
    final future = h.repo.listExecProfiles();
    final expectation = expectLater(
      future,
      throwsA(isA<ProfileListException>().having((e) => e.code, 'code', 'invalid')),
    );
    await pumpEventQueue();
    final bad = listResult()..['items'] = 'not a list';
    h.bridge.event('exec.profile.list.result', bad, crid: h.sentCrid());
    await expectation;
    await pumpEventQueue();
    expect(h.repo.link, LinkState.online);
    expect(h.repo.execProfileResume('exec-1'), isNull);
    // A malformed answer to nobody's request changes nothing.
    h.bridge.event('exec.profile.list.result', bad, crid: '11111111-2222-4333-8444-555555555555');
    await pumpEventQueue();
    expect(h.repo.link, LinkState.online);
    // The next request works.
    final next = h.repo.listExecProfiles();
    await pumpEventQueue();
    h.bridge.event('exec.profile.list.result', listResult(), crid: h.sentCrid());
    expect((await next)!.items.single.profileId, 'exec-1');
    h.repo.dispose();
  });

  test('timeout', () async {
    final h = H(timeout: const Duration(milliseconds: 50));
    await h.online();
    await expectLater(
      h.repo.listExecProfiles(),
      throwsA(isA<ProfileListException>().having((e) => e.code, 'code', 'timeout')),
    );
    h.repo.dispose();
  });

  test('proto.not_implemented -> null', () async {
    final h = H();
    await h.online();
    final future = h.repo.listExecProfiles();
    await pumpEventQueue();
    h.bridge.event(
      'error',
      {'code': 'proto.not_implemented', 'message': 'proto.not_implemented'},
      crid: h.sentCrid(),
    );
    expect(await future, isNull);
    h.repo.dispose();
  });

  test('a hello without ai.v1 -> null without sending anything', () async {
    final h = H(ai: false);
    await h.online();
    expect(await h.repo.listExecProfiles(), isNull);
    expect(h.bridge.sent.where((m) => m['type'] == 'exec.profile.list'), isEmpty);
    h.repo.dispose();
  });

  test('perm.denied and other server errors are exceptions', () async {
    final h = H();
    await h.online();
    final future = h.repo.listExecProfiles();
    final expectation = expectLater(
      future,
      throwsA(isA<ProfileListException>().having((e) => e.code, 'code', 'perm.denied')),
    );
    await pumpEventQueue();
    h.bridge.event(
      'error',
      {'code': 'perm.denied', 'message': 'perm.denied'},
      crid: h.sentCrid(),
    );
    await expectation;
    h.repo.dispose();
  });

  test('an error without clientRequestId fails the waiting request', () async {
    final h = H();
    await h.online();
    final future = h.repo.listExecProfiles();
    final expectation = expectLater(
      future,
      throwsA(isA<ProfileListException>().having((e) => e.code, 'code', 'rate.limited')),
    );
    await pumpEventQueue();
    h.bridge.event('error', {'code': 'rate.limited', 'message': 'rate.limited'});
    await expectation;
    h.repo.dispose();
  });

  test('a lost link fails the request and forgets the resume info', () async {
    final h = H();
    await h.online();
    final a = h.repo.listExecProfiles();
    await pumpEventQueue();
    h.bridge.event('exec.profile.list.result', listResult(), crid: h.sentCrid());
    await a;
    expect(h.repo.execProfileResume('exec-1'), isTrue);
    final b = h.repo.listExecProfiles();
    final expectation = expectLater(
      b,
      throwsA(isA<ProfileListException>().having((e) => e.code, 'code', 'link.lost')),
    );
    await pumpEventQueue();
    h.bridge.drop();
    await expectation;
    expect(h.repo.execProfileResume('exec-1'), isNull);
    h.repo.dispose();
  });

  test('offline: StateError, nothing is sent', () async {
    final h = H();
    await expectLater(h.repo.listExecProfiles(), throwsA(isA<StateError>()));
    h.repo.dispose();
  });

  test('the dev fake Bridge answers exec.profile.list', () async {
    final repo = RoomRepository(
      bridgeId: devFakeBridgeId,
      deviceId: devFakeDeviceId,
      displayName: 'dev',
      connector: DevFakeConnector(latency: Duration.zero, aiStore: DevFakeAiStore()),
      approvalKeys: FakeApprovalKeyStore(),
      monotonic: () => Duration.zero,
    );
    addTearDown(repo.dispose);
    await repo.connect();
    await pumpEventQueue();
    final list = (await repo.listExecProfiles())!;
    expect(list.items.single.profileId, devAiProfileId);
    expect(list.items.single.usable, isTrue);
    expect(list.items.single.resume, isTrue);
    expect(list.items.single.cwdLabels, ['dev']);
    expect(repo.execProfileResume(devAiProfileId), isTrue);
  });
}
