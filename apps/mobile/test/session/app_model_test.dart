// L9: 저장된 브릿지를 시작할 때 되살린다(`credential.list` → `credential.get`).
import 'package:agettalk/security/bridge_credential_store.dart';
import 'package:agettalk/security/native_security_channel.dart';
import 'package:agettalk/security/security_exception.dart';
import 'package:agettalk/session/app_model.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

const _b1 = '00000000-0000-4000-8000-000000000001';
const _b2 = '00000000-0000-4000-8000-000000000002';
const _d1 = '6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b';

BridgeCredential _cred(String bridgeId, {String? name}) => BridgeCredential(
  bridgeId: bridgeId,
  displayName: name,
  serverKeyFingerprint: 'sha256:${'A' * 43}',
  keyAlias: 'agettalk.device.$bridgeId.${'0' * 32}',
  deviceId: _d1,
  serviceEndpoint: Uri.parse('wss://192.168.0.2:8443/ws'),
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('restore adds every listed bridge that reads back, and skips broken ones', () async {
    final model = AppModel();
    addTearDown(model.dispose);
    await model.restore(
      list: () async => const [
        StoredBridgeRef(_b1, _d1),
        StoredBridgeRef(_b2, _d1),
      ],
      get: (id) async => id == _b1
          ? _cred(_b1)
          : throw const BridgeSecurityException(SecurityErrorCodes.credentialCorrupt),
    );
    expect(model.bridges.map((b) => b.bridgeId), [_b1]);
    expect(model.bridges.single.displayName, '브릿지 00000000');
  });

  test('restore keeps the stored display name; records without one use the id', () async {
    final model = AppModel();
    addTearDown(model.dispose);
    await model.restore(
      list: () async => const [StoredBridgeRef(_b1, _d1), StoredBridgeRef(_b2, _d1)],
      get: (id) async => id == _b1 ? _cred(_b1, name: '집 PC') : _cred(_b2),
    );
    expect(model.bridges.map((b) => b.displayName), ['집 PC', '브릿지 00000000']);
  });

  test('removeBridge deletes natively first, then drops and disposes the repository', () async {
    final deleted = <String>[];
    Object? failWith;
    final model = AppModel(const [], (id) async {
      deleted.add(id);
      if (failWith case final Object e) throw e;
    });
    addTearDown(model.dispose);
    model.addPaired(_cred(_b1), 'A');
    model.addPaired(_cred(_b2), 'B');
    final repo = model.bridges.first;

    // A failed native delete keeps the bridge and reports the error.
    failWith = const BridgeSecurityException(SecurityErrorCodes.credentialStorage);
    await expectLater(model.removeBridge(_b1), throwsA(isA<BridgeSecurityException>()));
    expect(model.bridges.map((b) => b.bridgeId), [_b1, _b2]);
    expect(model.isRemoving(_b1), isFalse);

    failWith = null;
    var notified = 0;
    model.addListener(() => notified++);
    await model.removeBridge(_b1);
    expect(deleted, [_b1, _b1]);
    expect(model.bridges.map((b) => b.bridgeId), [_b2]);
    expect(notified, greaterThan(0));
    expect(repo.locked, isTrue, reason: 'sensitive state cleared before disposal');
    // Disposed: adding a listener asserts in debug mode.
    expect(() => repo.addListener(() {}), throwsFlutterError);

    // Unknown ids do nothing.
    await model.removeBridge(_b1);
    expect(deleted, [_b1, _b1]);
  });

  test('the dev fake Bridge is removed without a native call', () async {
    final model = AppModel.devFake();
    addTearDown(model.dispose);
    // devFake uses the native deleter by default; it must not be called (no channel in tests).
    await model.removeBridge(model.bridges.single.bridgeId);
    expect(model.bridges, isEmpty);
  });

  test('credential.get: displayName is optional, must be a string, bad names are ignored', () async {
    final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    Map<String, Object?> reply = {};
    final calls = <MethodCall>[];
    messenger.setMockMethodCallHandler(NativeSecurityChannel.methods, (c) async {
      calls.add(c);
      return c.method == 'credential.get' ? reply : null;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(NativeSecurityChannel.methods, null));
    const store = NativeBridgeCredentialStore();
    final base = <String, Object?>{
      'bridgeId': _b1,
      'pin': 'sha256:${'A' * 43}',
      'alias': 'agettalk.device.$_b1.${'0' * 32}',
      'deviceId': _d1,
      'serviceEndpoint': 'wss://192.168.0.2:8443/ws',
    };

    reply = base;
    expect((await store.get(_b1))!.displayName, isNull, reason: 'v1 record');
    reply = {...base, 'displayName': '집 PC'};
    expect((await store.get(_b1))!.displayName, '집 PC');
    reply = {...base, 'displayName': 'bad\u202Ename'};
    final ignored = await store.get(_b1);
    expect(ignored!.displayName, isNull);
    expect(ignored.bridgeId, _b1, reason: 'the credential itself still loads');
    reply = {...base, 'displayName': 7};
    await expectLater(store.get(_b1), throwsA(isA<BridgeSecurityException>()));
    reply = {...base, 'other': 'x'};
    await expectLater(store.get(_b1), throwsA(isA<BridgeSecurityException>()));

    calls.clear();
    for (final name in ['집 PC', null, 'bad\nname']) {
      await store.commit(
        credential: _cred(_b1, name: name),
        certificateDer: Uint8List(1),
        caCertDer: Uint8List(1),
      );
    }
    final sent = [for (final c in calls) (c.arguments as Map)['displayName']];
    expect(sent, ['집 PC', null, null]);
    expect((calls[1].arguments as Map).containsKey('displayName'), isFalse);
  });

  test('credential.list is parsed strictly; not-implemented (Android before S7) is empty', () async {
    final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    Object? reply;
    final methods = <String>[];
    messenger.setMockMethodCallHandler(NativeSecurityChannel.methods, (c) async {
      methods.add(c.method);
      return reply;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(NativeSecurityChannel.methods, null));
    const store = NativeBridgeCredentialStore();

    reply = [
      {'bridgeId': _b1, 'deviceId': _d1},
    ];
    final refs = await store.list();
    expect(methods.single, 'credential.list');
    expect(refs.single.bridgeId, _b1);

    for (final bad in [
      [
        {'bridgeId': _b1, 'deviceId': _d1, 'pin': 'x'},
      ],
      [
        {'bridgeId': 'not-a-uuid', 'deviceId': _d1},
      ],
      [
        {'bridgeId': _b1, 'deviceId': _d1},
        {'bridgeId': _b1, 'deviceId': _d1},
      ],
      {'bridgeId': _b1},
    ]) {
      reply = bad;
      await expectLater(store.list(), throwsA(isA<BridgeSecurityException>()), reason: '$bad');
    }

    messenger.setMockMethodCallHandler(NativeSecurityChannel.methods, null);
    expect(await store.list(), isEmpty);
  });
}
