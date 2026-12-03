import 'dart:convert';

import 'package:agettalk/protocol/protocol.dart';
import 'package:flutter_test/flutter_test.dart';

import 'fixtures.dart' show throwsProto;
import 'name_rules_test.dart' show nameAccepted, nameRejected;

// 테스트 전용 고정값 (비밀 아님).
const _token = 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8';

Map<String, Object?> qrMap([Map<String, Object?> o = const {}]) => {
  'v': 1,
  'bridgeId': '6f1c2a5e-3b7d-4c1a-9e2f-8a6b5c4d3e21',
  'serverName': 'Home Mac',
  'endpoint': 'wss://192.168.0.10:18443',
  'pairingEndpoint': 'https://192.168.0.10:18444',
  'serverKeyFingerprint': 'sha256:puk5C9KCG70BBb03U6xuE3NVbIdGjzA3rasHUv5zF0Q',
  'pairingToken': _token,
  'expiresAt': '2026-12-01T06:02:00Z',
  ...o,
};

QrPairingPayload parse([Map<String, Object?> o = const {}]) =>
    QrPairingPayload.parse(jsonEncode(qrMap(o)));

void main() {
  test('parses a valid payload', () {
    final p = parse();
    expect(p.serverName, 'Home Mac');
    expect(p.endpoint.scheme, 'wss');
    expect(p.endpoint.port, 18443);
    expect(p.pairingEndpoint.scheme, 'https');
    expect(p.pairingToken, _token);
    expect(p.isExpired(DateTime.utc(2026, 12, 1, 6, 1)), isFalse);
    expect(p.isExpired(DateTime.utc(2026, 12, 1, 6, 3)), isTrue);
  });

  test('toString never reveals the pairing token', () {
    expect(parse().toString(), isNot(contains(_token)));
    expect(parse().toString(), contains('<redacted>'));
  });

  test('rejects "version" key from request §9.2 (contract uses "v")', () {
    final m = qrMap()..remove('v');
    m['version'] = 1;
    expect(
      () => QrPairingPayload.parse(jsonEncode(m)),
      throwsProto(ProtocolErrorCodes.invalid),
    );
  });

  test('rejects unknown fields and wrong version', () {
    expect(
      () => parse({'privateKey': 'x'}),
      throwsProto(ProtocolErrorCodes.invalid),
    );
    expect(() => parse({'v': 2}), throwsProto(ProtocolErrorCodes.invalid));
  });

  test('rejects plaintext or malformed endpoints', () {
    for (final o in <Map<String, Object?>>[
      {'endpoint': 'ws://192.168.0.10:18443'},
      {'endpoint': 'wss://192.168.0.10'},
      {'endpoint': 'wss://user:pw@192.168.0.10:18443'},
      {'endpoint': 'wss://192.168.0.10:18443/?x=1'},
      {'endpoint': 'wss://192.168.0.10:18443/v1/ws#f'},
      {'endpoint': 'wss://192.168.0.10:18443/v1//ws'},
      {'endpoint': 'wss://192.168.0.10:18443/v1/w%20s'},
      {'pairingEndpoint': 'http://192.168.0.10:18444'},
      {'pairingEndpoint': 'https://192.168.0.10:18444/pair'},
    ]) {
      expect(() => parse(o), throwsProto(ProtocolErrorCodes.invalid));
    }
  });

  test('accepts the WS path the Rust bridge puts in endpoint', () {
    final p = parse({'endpoint': 'wss://192.168.0.10:18443/v1/ws'});
    expect(p.endpoint.path, '/v1/ws');
    expect(p.endpoint.port, 18443);
  });

  test('accepts port 443 but still requires it to be written', () {
    for (final host in ['192.168.0.10', '[2001:db8::1]', 'bridge.example']) {
      final p = parse({
        'endpoint': 'wss://$host:443/v1/ws',
        'pairingEndpoint': 'https://$host:443',
      });
      expect(endpointText(p.endpoint), 'wss://$host:443/v1/ws');
      expect(endpointText(p.pairingEndpoint), 'https://$host:443');
      for (final o in [
        {'endpoint': 'wss://$host/v1/ws'},
        {'pairingEndpoint': 'https://$host'},
      ]) {
        expect(() => parse(o), throwsProto(ProtocolErrorCodes.invalid));
      }
    }
  });

  test('rejects any uppercase letter in bridgeId', () {
    final id = qrMap()['bridgeId']! as String;
    for (final bad in [id.toUpperCase(), id.replaceFirst('a', 'A')]) {
      expect(bad, isNot(id));
      expect(
        () => parse({'bridgeId': bad}),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    }
  });

  test('serverName follows the shared name rules', () {
    for (final name in nameRejected) {
      expect(
        () => parse({'serverName': name}),
        throwsProto(ProtocolErrorCodes.invalid),
        reason: name.runes.toString(),
      );
    }
    // 'AGETTALK Bridge' 는 Rust 기본값이다.
    for (final name in [...nameAccepted, 'AGETTALK Bridge']) {
      expect(parse({'serverName': name}).serverName, name);
    }
  });

  test('rejects malformed fingerprint', () {
    for (final f in [
      'sha256:abc',
      'puk5C9KCG70BBb03U6xuE3NVbIdGjzA3rasHUv5zF0Q',
      'sha256:puk5C9KCG70BBb03U6xuE3NVbIdGjzA3rasHUv5zF0Q=',
      'sha256:puk5C9KCG70BBb03U6xuE3NVbIdGjzA3rasHUv5zF0+',
    ]) {
      expect(
        () => parse({'serverKeyFingerprint': f}),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    }
  });

  test('rejects tokens that are not exactly 32 canonical bytes', () {
    for (final t in [
      'short',
      '${_token}A',
      // 43자이지만 마지막 문자의 남는 비트가 0 이 아님 (비정규).
      'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9',
    ]) {
      expect(
        () => parse({'pairingToken': t}),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    }
  });

  test('rejects oversized QR payloads', () {
    expect(
      () => parse({'serverName': 'x' * 5000}),
      throwsProto(ProtocolErrorCodes.tooLarge),
    );
  });

  test('rejects non-UUID bridgeId and bad expiresAt', () {
    expect(
      () => parse({'bridgeId': 'bridge-uuid'}),
      throwsProto(ProtocolErrorCodes.invalid),
    );
    expect(
      () => parse({'expiresAt': 'ISO-8601 timestamp'}),
      throwsProto(ProtocolErrorCodes.invalid),
    );
  });
}
