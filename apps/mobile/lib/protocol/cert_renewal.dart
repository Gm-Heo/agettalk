/// 기기 인증서 갱신 (PROTOCOL.md §1.3).
///
/// - `cert.renew {csrDer}`: 지금 연결의 인증서와 **같은 하드웨어 키**의 CSR(표준 base64).
/// - `cert.renewed {certificateDer, caCertDer, notAfter}`: 새 인증서. 폰은 네이티브 검증·원자적
///   저장(`credential.renew`) 뒤에만 쓴다. 실패하면 지금 인증서를 그대로 쓴다.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'envelope.dart';
import 'json_guard.dart';
import 'message_types.dart';
import 'protocol_exception.dart';

/// 인증서·CA DER 하나의 상한 (Kotlin 쪽 `credential.renew` 와 같은 값).
const int maxRenewedCertBytes = 8 * 1024;

/// CSR 의 상한 (Rust `MAX_RENEW_CSR_BYTES`).
const int maxRenewCsrBytes = 4 * 1024;

Envelope certRenewCommand(Uint8List csrDer, {DateTime? now}) {
  if (csrDer.isEmpty || csrDer.length > maxRenewCsrBytes) {
    throw ArgumentError.value(csrDer.length, 'csrDer', 'bad length');
  }
  return Envelope.command(
    type: MessageTypes.certRenew,
    payload: {'csrDer': base64.encode(csrDer)},
    now: now,
  );
}

class CertRenewedPayload {
  const CertRenewedPayload({
    required this.certificateDer,
    required this.caCertDer,
    required this.notAfter,
  });

  final Uint8List certificateDer;
  final Uint8List caCertDer;
  final DateTime notAfter;

  static Uint8List _der(StrictJsonReader r, String key) {
    final text = r.string(key, maxBytes: maxRenewedCertBytes * 4 ~/ 3 + 4);
    final Uint8List bytes;
    try {
      bytes = base64.decode(text);
    } on FormatException {
      throw ProtocolException.invalid('cert.renewed.$key: invalid base64');
    }
    if (bytes.isEmpty || bytes.length > maxRenewedCertBytes) {
      throw ProtocolException.invalid('cert.renewed.$key: bad length');
    }
    return bytes;
  }

  static CertRenewedPayload fromPayload(Map<String, Object?> payload) {
    final r = StrictJsonReader(payload, 'cert.renewed', const {
      'certificateDer',
      'caCertDer',
      'notAfter',
    }, allowNull: false);
    return CertRenewedPayload(
      certificateDer: _der(r, 'certificateDer'),
      caCertDer: _der(r, 'caCertDer'),
      notAfter: r.timestamp('notAfter'),
    );
  }

  static CertRenewedPayload fromEnvelope(Envelope e) {
    if (e.type != MessageTypes.certRenewed) {
      throw ProtocolException.invalid('expected cert.renewed, got ${e.type}');
    }
    return fromPayload(e.payload);
  }
}
