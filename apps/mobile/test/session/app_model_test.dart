// L9: 저장된 브릿지를 시작할 때 되살린다(`credential.list` → `credential.get`).
import 'package:agettalk/security/bridge_credential_store.dart';
import 'package:agettalk/security/native_security_channel.dart';
import 'package:agettalk/security/security_exception.dart';
import 'package:agettalk/session/app_model.dart';
import 'package:flutter_test/flutter_test.dart';

const _b1 = '00000000-0000-4000-8000-000000000001';
const _b2 = '00000000-0000-4000-8000-000000000002';
const _d1 = '6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b';

BridgeCredential _cred(String bridgeId) => BridgeCredential(
  bridgeId: bridgeId,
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
