/// 서버 키 인계 (PROTOCOL.md §1.4, SEC-KEY-04).
///
/// - `hello.serverKeyNext {spkiDer, currentSpkiDer, until, signature}`: Bridge 가 다음 서버 키를
///   **지금 키로 서명해** 알린다. 폰은 네이티브(`credential.pinNext`)에서 `currentSpkiDer` 가 저장된
///   pin 인지, 서명이 맞는지 확인한 뒤에만 다음 pin 을 보관한다. Dart 는 형식만 본다.
/// - `server.keyAck {fingerprint}`: 보관했다는 확인(PC 화면의 "확인한 기기" 수). 답은
///   `server.keyAcked {fingerprint}`.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'envelope.dart';
import 'json_guard.dart';
import 'message_types.dart';
import 'protocol_exception.dart';

/// SPKI DER 하나의 상한 (Kotlin `ServerKeyHandover` 와 같다).
const int maxServerSpkiBytes = 1024;

/// ECDSA P-256 DER 서명의 상한.
const int maxHandoverSignatureBytes = 128;

class ServerKeyNext {
  const ServerKeyNext({
    required this.spkiDer,
    required this.currentSpkiDer,
    required this.until,
    required this.signature,
  });

  final Uint8List spkiDer;
  final Uint8List currentSpkiDer;

  /// 서명된 RFC 3339 문자열 그대로(네이티브가 같은 바이트를 검증한다).
  final String until;
  final Uint8List signature;

  static Uint8List _bytes(StrictJsonReader r, String key, int max) {
    final text = r.string(key, maxBytes: max * 4 ~/ 3 + 4);
    final Uint8List bytes;
    try {
      bytes = base64.decode(text);
    } on FormatException {
      throw ProtocolException.invalid('hello.serverKeyNext.$key: invalid base64');
    }
    if (bytes.isEmpty || bytes.length > max) {
      throw ProtocolException.invalid('hello.serverKeyNext.$key: bad length');
    }
    return bytes;
  }

  static ServerKeyNext fromPayload(Map<String, Object?> payload) {
    final r = StrictJsonReader(payload, 'hello.serverKeyNext', const {
      'spkiDer',
      'currentSpkiDer',
      'until',
      'signature',
    }, allowNull: false);
    final until = r.string('until', maxBytes: 64);
    // 형식만 확인한다(값의 범위는 네이티브가 본다).
    r.timestamp('until');
    return ServerKeyNext(
      spkiDer: _bytes(r, 'spkiDer', maxServerSpkiBytes),
      currentSpkiDer: _bytes(r, 'currentSpkiDer', maxServerSpkiBytes),
      until: until,
      signature: _bytes(r, 'signature', maxHandoverSignatureBytes),
    );
  }
}

/// `server.keyAck {fingerprint}`.
Envelope serverKeyAckCommand(String fingerprint, {DateTime? now}) => Envelope.command(
  type: MessageTypes.serverKeyAck,
  payload: {'fingerprint': fingerprint},
  now: now,
);
