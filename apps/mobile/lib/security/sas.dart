import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter/foundation.dart' show visibleForTesting;

const int _nonceLength = 32;

void _checkNonce(String name, List<int> nonce) {
  if (nonce.length != _nonceLength) {
    throw ArgumentError.value(
      nonce.length,
      name,
      'must be $_nonceLength bytes',
    );
  }
}

/// SHA-256(LP(f1) || LP(f2) || …), `LP(x)` = u32 big-endian 바이트 길이 || x.
@visibleForTesting
List<int> hashFields(List<List<int>> fields) {
  final input = BytesBuilder();
  for (final field in fields) {
    input
      ..add((ByteData(4)..setUint32(0, field.length)).buffer.asUint8List())
      ..add(field);
  }
  return sha256.convert(input.takeBytes()).bytes;
}

/// 폰이 CSR 과 함께 먼저 보내는 값 (PROTOCOL.md §2.1). 아직 공개하지 않은 `clientNonce` 를
/// 고정한다.
///
/// 모든 입력에 길이를 붙인다. `bridgeId` 는 소문자 UUID 의 UTF-8, SPKI 는 DER, nonce 는 원시
/// 32바이트다.
abstract final class PairingCommitment {
  static const String domain = 'agettalk-commit-v1';

  static List<int> compute({
    required String bridgeId,
    required List<int> serverSpkiDer,
    required List<int> deviceSpkiDer,
    required List<int> clientNonce,
  }) {
    _checkNonce('clientNonce', clientNonce);
    return hashFields([
      ascii.encode(domain),
      utf8.encode(bridgeId),
      serverSpkiDer,
      deviceSpkiDer,
      clientNonce,
    ]);
  }
}

/// 페어링 확인 코드 SAS v2 (PROTOCOL.md §2.1). 입력 형식은 [PairingCommitment] 와 같다.
///
/// `decimal6(h) = format("{:06}", u64_be(h[0..8]) mod 1_000_000)`.
/// 교차 언어 테스트 벡터는 PROTOCOL.md §9 에 있다 (`test/security/sas_test.dart`).
abstract final class Sas {
  static const String domain = 'agettalk-sas-v2';

  static String compute({
    required String bridgeId,
    required List<int> serverSpkiDer,
    required List<int> deviceSpkiDer,
    required List<int> clientNonce,
    required List<int> serverNonce,
  }) {
    _checkNonce('clientNonce', clientNonce);
    _checkNonce('serverNonce', serverNonce);
    final h = hashFields([
      ascii.encode(domain),
      utf8.encode(bridgeId),
      serverSpkiDer,
      deviceSpkiDer,
      clientNonce,
      serverNonce,
    ]);
    // u64 big-endian(h[0..8]) mod 1_000_000. 바이트 단위 모듈러 누적으로 계산해
    // 부호 있는 64비트 오버플로(및 웹의 53비트 정밀도)를 피한다.
    var r = 0;
    for (var i = 0; i < 8; i++) {
      r = (r * 256 + h[i]) % 1000000;
    }
    return r.toString().padLeft(6, '0');
  }
}
