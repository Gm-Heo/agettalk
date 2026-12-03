import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import 'x509_spki.dart';

/// 서버 신원 SPKI pin (PROTOCOL.md §1.1).
///
/// `serverKeyFingerprint = "sha256:" + base64url_nopad(SHA-256(SubjectPublicKeyInfo DER))`
/// — 인증서 전체 해시가 아니다.
abstract final class SpkiPin {
  static const String prefix = 'sha256:';

  /// SPKI DER 바이트로부터 fingerprint 문자열을 계산한다.
  static String fingerprintOfSpki(List<int> spkiDer) {
    final digest = sha256.convert(spkiDer).bytes;
    return prefix + base64Url.encode(digest).replaceAll('=', '');
  }

  /// X.509 인증서 DER 에서 SPKI 를 추출해 fingerprint 를 계산한다.
  static String fingerprintOfCertificate(Uint8List certificateDer) =>
      fingerprintOfSpki(extractSpkiFromCertificate(certificateDer));

  /// `sha256:<43자 base64url>` 형식을 32바이트 digest 로 디코드. 형식 오류면 null.
  static Uint8List? decodeFingerprint(String fingerprint) {
    if (!fingerprint.startsWith(prefix)) return null;
    final b64 = fingerprint.substring(prefix.length);
    if (!RegExp(r'^[A-Za-z0-9_-]{43}$').hasMatch(b64)) return null;
    try {
      final bytes = base64Url.decode('$b64=');
      if (bytes.length != 32) return null;
      // 정규형만 허용 (남는 비트가 0).
      if (base64Url.encode(bytes) != '$b64=') return null;
      return bytes;
    } on FormatException {
      return null;
    }
  }

  /// 서버 leaf 인증서의 SPKI 가 [expectedFingerprint] 와 일치하는지 상수 시간으로 비교한다.
  ///
  /// 실패 시(형식 오류·파싱 오류 포함) false — fail closed. 시스템 CA 신뢰나 hostname
  /// 검증 결과로 이 결과를 대체해서는 안 된다.
  static bool verifyCertificate({
    required Uint8List certificateDer,
    required String expectedFingerprint,
  }) {
    final List<int> spki;
    try {
      spki = extractSpkiFromCertificate(certificateDer);
    } on FormatException {
      return false;
    }
    return verifySpki(spkiDer: spki, expectedFingerprint: expectedFingerprint);
  }

  /// SPKI DER 바이트가 [expectedFingerprint] 와 일치하는지 상수 시간으로 비교한다.
  static bool verifySpki({
    required List<int> spkiDer,
    required String expectedFingerprint,
  }) {
    final expected = decodeFingerprint(expectedFingerprint);
    final actual = sha256.convert(spkiDer).bytes;
    if (expected == null) {
      // 형식 오류여도 동일 경로의 비교를 수행해 분기 시간 차이를 줄인다.
      constantTimeEquals(actual, Uint8List(32));
      return false;
    }
    return constantTimeEquals(actual, expected);
  }
}

/// 길이가 같으면 내용과 무관하게 동일한 연산 수로 비교한다.
/// 길이가 다르면 false (길이는 비밀이 아님 — digest 는 항상 32바이트).
bool constantTimeEquals(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= (a[i] ^ b[i]) & 0xff;
  }
  return diff == 0;
}
