import 'dart:convert';
import 'dart:typed_data';

import 'package:agettalk/security/spki_pin.dart';
import 'package:agettalk/security/x509_spki.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';

// 테스트 전용 자체 서명 P-256 인증서 (공개 인증서만 포함, 개인키는 생성 직후 폐기).
// 기대값은 OpenSSL 로 독립 계산:
//   openssl x509 -pubkey -noout | openssl pkey -pubin -outform DER |
//   openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '='
const _certB64 =
    'MIIBkzCCATmgAwIBAgIUT1RsgZm+MFyCpz14ukVx/OW+d7AwCgYIKoZIzj0EAwIwHzEdMBsGA1UE'
    'AwwUYWdldHRhbGstdGVzdC1icmlkZ2UwHhcNMjYxMjAxMDY0MTQwWhcNMzYxMTI4MDY0MTQwWjAf'
    'MR0wGwYDVQQDDBRhZ2V0dGFsay10ZXN0LWJyaWRnZTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA'
    'BPIgXvoV14371bINwDNnMaZqOJodHh5S75V+PsodbNXDnfSlDy/eN13Djplm7CKGA+FXGqsUsNdM'
    '0gUT37WF//mjUzBRMB0GA1UdDgQWBBRNqJjyxVuCGV0sD5sQzC30y42zgjAfBgNVHSMEGDAWgBRN'
    'qJjyxVuCGV0sD5sQzC30y42zgjAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIQD3'
    'ZRZxPGdyJzZX61qZXAzhpWDRzvNSvVRs0JNsZ3i8PwIgLU5w7O5NZMvqRO0nEsFbWebau7EnjiTQ'
    '7stT4ndgWRc=';
const _spkiB64 =
    'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE8iBe+hXXjfvVsg3AM2cxpmo4mh0eHlLvlX4+yh1s'
    '1cOd9KUPL943XcOOmWbsIoYD4VcaqxSw10zSBRPftYX/+Q==';
const _expectedPin = 'sha256:puk5C9KCG70BBb03U6xuE3NVbIdGjzA3rasHUv5zF0Q';

void main() {
  final cert = Uint8List.fromList(base64.decode(_certB64));
  final spki = Uint8List.fromList(base64.decode(_spkiB64));

  group('SPKI extraction', () {
    test('extracts SubjectPublicKeyInfo DER from certificate', () {
      expect(extractSpkiFromCertificate(cert), spki);
    });

    test('rejects truncated or garbage DER', () {
      expect(
        () => extractSpkiFromCertificate(Uint8List.sublistView(cert, 0, 50)),
        throwsFormatException,
      );
      expect(
        () => extractSpkiFromCertificate(Uint8List.fromList([0x30, 0x80])),
        throwsFormatException,
      );
      expect(
        () => extractSpkiFromCertificate(Uint8List(0)),
        throwsFormatException,
      );
    });
  });

  group('SpkiPin', () {
    test('fingerprint matches OpenSSL-computed value', () {
      expect(SpkiPin.fingerprintOfSpki(spki), _expectedPin);
      expect(SpkiPin.fingerprintOfCertificate(cert), _expectedPin);
    });

    test('fingerprint is NOT the whole-certificate hash', () {
      final certHash =
          'sha256:${base64Url.encode(sha256.convert(cert).bytes).replaceAll('=', '')}';
      expect(certHash, isNot(_expectedPin));
      expect(
        SpkiPin.verifyCertificate(
          certificateDer: cert,
          expectedFingerprint: certHash,
        ),
        isFalse,
      );
    });

    test('verifies matching pin', () {
      expect(
        SpkiPin.verifyCertificate(
          certificateDer: cert,
          expectedFingerprint: _expectedPin,
        ),
        isTrue,
      );
      expect(
        SpkiPin.verifySpki(spkiDer: spki, expectedFingerprint: _expectedPin),
        isTrue,
      );
    });

    test('rejects a different key', () {
      final other = Uint8List.fromList(spki)..[spki.length - 1] ^= 0x01;
      expect(
        SpkiPin.verifySpki(spkiDer: other, expectedFingerprint: _expectedPin),
        isFalse,
      );
    });

    test('fails closed on malformed pins and certificates', () {
      for (final pin in [
        '',
        'sha256:',
        _expectedPin.substring(7), // prefix 없음
        '$_expectedPin=', // padding
        _expectedPin.toUpperCase(),
        'sha1:puk5C9KCG70BBb03U6xuE3NVbIdGjzA3rasHUv5zF0Q',
      ]) {
        expect(
          SpkiPin.verifySpki(spkiDer: spki, expectedFingerprint: pin),
          isFalse,
          reason: pin,
        );
      }
      expect(
        SpkiPin.verifyCertificate(
          certificateDer: Uint8List.fromList([1, 2, 3]),
          expectedFingerprint: _expectedPin,
        ),
        isFalse,
      );
    });

    test('decodeFingerprint rejects non-canonical base64url', () {
      // 마지막 문자 Q(16) → R(17): 남는 하위 비트가 0 이 아님.
      final nonCanonical =
          '${_expectedPin.substring(0, _expectedPin.length - 1)}R';
      expect(SpkiPin.decodeFingerprint(nonCanonical), isNull);
      expect(SpkiPin.decodeFingerprint(_expectedPin), hasLength(32));
    });
  });

  group('constantTimeEquals', () {
    test('basic semantics', () {
      expect(constantTimeEquals([1, 2, 3], [1, 2, 3]), isTrue);
      expect(constantTimeEquals([1, 2, 3], [1, 2, 4]), isFalse);
      expect(constantTimeEquals([1, 2, 3], [1, 2]), isFalse);
      expect(constantTimeEquals(<int>[], <int>[]), isTrue);
    });
  });
}
