import 'dart:convert';
import 'dart:typed_data';

import 'package:agettalk/security/security_exception.dart';
import 'package:agettalk/security/spki_pin.dart';
import 'package:flutter_test/flutter_test.dart';

const testBridgeId = '7c9e6679-7425-40de-944b-e07fc1f90ae7';
const testDeviceId = '6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b';
const testPairingId = '5b4a3c2d-1e0f-4a9b-8c7d-6e5f4a3b2c1d';
const testAlias =
    'agettalk.device.$testBridgeId.00112233445566778899aabbccddeeff';

/// base64url(nopad) 32바이트 정규형 (0x00 × 32).
final String testToken = 'A' * 43;

/// P-256 SPKI 모양의 바이트. 실제 곡선 위의 점은 아니다 (Dart 는 형식만 검사한다).
Uint8List fakeSpki(int fill) => Uint8List.fromList([
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, //
  0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
  0x42, 0x00, 0x04,
  ...List.filled(64, fill),
]);

final Uint8List serverSpki = fakeSpki(1);
final Uint8List deviceSpki = fakeSpki(2);
final String serverPin = SpkiPin.fingerprintOfSpki(serverSpki);

String qrJson({String? pin, DateTime? expiresAt}) => jsonEncode({
  'v': 1,
  'bridgeId': testBridgeId,
  'serverName': 'Home PC',
  'endpoint': 'wss://192.168.0.10:18443/v1/ws',
  'pairingEndpoint': 'https://192.168.0.10:18444',
  'serverKeyFingerprint': pin ?? serverPin,
  'pairingToken': testToken,
  'expiresAt': (expiresAt ?? DateTime.now().add(const Duration(minutes: 2)))
      .toUtc()
      .toIso8601String(),
});

Matcher hasCode(String code) =>
    isA<BridgeSecurityException>().having((e) => e.code, 'code', code);

Matcher throwsCode(String code) => throwsA(hasCode(code));
