import 'dart:typed_data';

/// X.509 인증서 DER 에서 SubjectPublicKeyInfo TLV 바이트를 추출한다.
///
/// ```
/// Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signature }
/// TBSCertificate ::= SEQUENCE {
///   [0] version OPTIONAL, serialNumber, signature, issuer, validity, subject,
///   subjectPublicKeyInfo, ... }
/// ```
///
/// 최소 DER 파서이며 형식 오류(부정 길이, 경계 초과, 잘못된 태그)는 [FormatException].
Uint8List extractSpkiFromCertificate(Uint8List der) {
  final cert = _readTlv(der, 0, der.length);
  if (cert.tag != 0x30 || cert.end != der.length) {
    throw const FormatException('certificate: expected outer SEQUENCE');
  }
  final tbs = _readTlv(der, cert.valueStart, cert.end);
  if (tbs.tag != 0x30) {
    throw const FormatException('certificate: expected tbsCertificate');
  }
  var pos = tbs.valueStart;
  var field = _readTlv(der, pos, tbs.end);
  if (field.tag == 0xA0) {
    pos = field.end; // version
    field = _readTlv(der, pos, tbs.end);
  }
  // serialNumber, signature, issuer, validity, subject 를 건너뛴다.
  const expectedTags = [0x02, 0x30, 0x30, 0x30, 0x30];
  for (final tag in expectedTags) {
    if (field.tag != tag) {
      throw const FormatException('certificate: unexpected TBS field');
    }
    pos = field.end;
    field = _readTlv(der, pos, tbs.end);
  }
  if (field.tag != 0x30) {
    throw const FormatException('certificate: expected SPKI SEQUENCE');
  }
  return Uint8List.fromList(der.sublist(field.start, field.end));
}

class _Tlv {
  const _Tlv(this.tag, this.start, this.valueStart, this.end);
  final int tag;
  final int start;
  final int valueStart;
  final int end;
}

_Tlv _readTlv(Uint8List d, int start, int limit) {
  if (start + 2 > limit) throw const FormatException('DER: truncated');
  final tag = d[start];
  if ((tag & 0x1f) == 0x1f) {
    throw const FormatException('DER: multi-byte tags unsupported');
  }
  var p = start + 1;
  final first = d[p++];
  int length;
  if (first < 0x80) {
    length = first;
  } else {
    final n = first & 0x7f;
    if (n == 0) throw const FormatException('DER: indefinite length');
    if (n > 4) throw const FormatException('DER: length too large');
    if (p + n > limit) throw const FormatException('DER: truncated length');
    length = 0;
    for (var i = 0; i < n; i++) {
      length = (length << 8) | d[p++];
    }
    if (length < 0x80) {
      throw const FormatException('DER: non-minimal length');
    }
  }
  final end = p + length;
  if (end > limit) throw const FormatException('DER: value exceeds bounds');
  return _Tlv(tag, start, p, end);
}
