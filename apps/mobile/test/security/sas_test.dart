import 'dart:convert';

import 'package:agettalk/security/sas.dart';
import 'package:flutter_test/flutter_test.dart';

// 교차 언어 벡터 (PROTOCOL.md §9). Rust 와 같은 값이어야 한다.
const _bridgeId = '00000000-0000-4000-8000-000000000001';

List<int> _commitment({
  String bridgeId = _bridgeId,
  String server = 'server-spki',
  String device = 'device-spki',
  List<int>? clientNonce,
}) => PairingCommitment.compute(
  bridgeId: bridgeId,
  serverSpkiDer: utf8.encode(server),
  deviceSpkiDer: utf8.encode(device),
  clientNonce: clientNonce ?? List.filled(32, 1),
);

String _sas({
  String bridgeId = _bridgeId,
  String server = 'server-spki',
  String device = 'device-spki',
  List<int>? clientNonce,
  List<int>? serverNonce,
}) => Sas.compute(
  bridgeId: bridgeId,
  serverSpkiDer: utf8.encode(server),
  deviceSpkiDer: utf8.encode(device),
  clientNonce: clientNonce ?? List.filled(32, 1),
  serverNonce: serverNonce ?? List.filled(32, 2),
);

String _hex(List<int> b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

void main() {
  test('match the cross-language vectors in PROTOCOL.md §9', () {
    final commitment = _commitment();
    expect(
      _hex(commitment),
      'b326e07968f8c6a215f060efcd5cfc54349bf1c1b8aaf68da7443222710de91d',
    );
    expect(
      base64Url.encode(commitment),
      'sybgeWj4xqIV8GDvzVz8VDSb8cG4qvaNp0QyInEN6R0=',
    );
    expect(_sas(), '510148');
  });

  test('changing any single input changes the result', () {
    final other = List.filled(32, 3);
    final bridge = _bridgeId.replaceFirst('1', '2');
    expect({
      for (final c in [
        _commitment(),
        _commitment(bridgeId: bridge),
        _commitment(server: 'server-spkj'),
        _commitment(device: 'device-spkj'),
        _commitment(clientNonce: other),
      ])
        _hex(c),
    }, hasLength(5));
    expect({
      _sas(),
      _sas(bridgeId: bridge),
      _sas(server: 'server-spkj'),
      _sas(device: 'device-spkj'),
      _sas(clientNonce: other),
      _sas(serverNonce: other),
    }, hasLength(6));
  });

  test('moving bytes between adjacent fields changes the result', () {
    expect(
      _commitment(bridgeId: 'ab', server: 'c'),
      isNot(_commitment(bridgeId: 'a', server: 'bc')),
    );
    expect(
      _commitment(server: 'ab', device: 'c'),
      isNot(_commitment(server: 'a', device: 'bc')),
    );
    expect(
      _sas(bridgeId: 'ab', server: 'c'),
      isNot(_sas(bridgeId: 'a', server: 'bc')),
    );
    expect(
      _sas(server: 'ab', device: 'c'),
      isNot(_sas(server: 'a', device: 'bc')),
    );

    // 도메인은 상수이고 nonce 는 32바이트라 위 함수로는 그 경계에서 바이트를 옮길 수 없다.
    // 두 함수가 함께 쓰는 해시에서 모든 경계를 확인한다.
    final fields = [
      for (final s in ['domain', 'bridge', 'server', 'device', 'cn', 'sn'])
        utf8.encode(s),
    ];
    final base = hashFields(fields);
    for (var i = 0; i + 1 < fields.length; i++) {
      final moved = [...fields];
      moved[i] = fields[i].sublist(0, fields[i].length - 1);
      moved[i + 1] = utf8.encode(
        utf8.decode([fields[i].last, ...fields[i + 1]]),
      );
      expect(
        moved.expand((f) => f),
        fields.expand((f) => f),
        reason: 'the concatenated bytes must stay the same',
      );
      expect(hashFields(moved), isNot(base), reason: 'boundary $i');
    }
  });

  test('the commitment and the code use separate domains', () {
    expect(PairingCommitment.domain, isNot(Sas.domain));
  });

  test('the code is always 6 zero-padded decimal digits', () {
    final codes = [for (var i = 0; i < 200; i++) _sas(device: 'device-$i')];
    expect(codes, everyElement(matches(RegExp(r'^[0-9]{6}$'))));
    expect(codes, contains(startsWith('0')));
  });

  test('nonces must be 32 bytes', () {
    for (final n in [0, 31, 33]) {
      final bad = List.filled(n, 0);
      expect(() => _commitment(clientNonce: bad), throwsArgumentError);
      expect(() => _sas(clientNonce: bad), throwsArgumentError);
      expect(() => _sas(serverNonce: bad), throwsArgumentError);
    }
  });
}
