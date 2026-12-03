import 'dart:convert';
import 'dart:typed_data';

import '../protocol/endpoint.dart';
import '../protocol/pairing_http.dart';
import '../protocol/protocol_exception.dart';
import 'native_security_channel.dart';
import 'security_exception.dart';
import 'spki_pin.dart';
import 'channel_methods.dart';

/// 페어링 HTTP 응답. [serverSpkiDer] 는 pin 과 일치함이 확인된 서버 공개키다.
class PairingReply {
  const PairingReply({
    required this.status,
    required this.body,
    required this.serverSpkiDer,
  });

  final int status;
  final String body;
  final Uint8List serverSpkiDer;
}

/// Pairing listener 호출 (PROTOCOL.md §2).
///
/// 구현은 TLS 1.3 handshake 안에서 SPKI pin 검증이 성공한 뒤에만 HTTP 바이트(토큰 포함)를
/// 보내야 하며, 리디렉션을 따라가거나 CSR·reveal 을 자동으로 재전송하지 않아야 한다.
abstract interface class PairingTransport {
  /// pin 과 일치하는 서버의 SPKI. handshake 만 하고 HTTP 는 보내지 않는다.
  ///
  /// commitment 에는 SPKI 원문이 들어가는데 QR 에는 해시만 있어서, CSR 보다 먼저 호출한다.
  Future<Uint8List> serverSpki({
    required Uri pairingEndpoint,
    required String serverKeyFingerprint,
  });

  Future<PairingReply> submitCsr({
    required Uri pairingEndpoint,
    required String serverKeyFingerprint,
    required PairingCsrRequest request,
  });

  Future<PairingReply> status({
    required Uri pairingEndpoint,
    required String serverKeyFingerprint,
    required String pairingId,
    required String pairingToken,
  });

  /// token 은 헤더로만 보낸다.
  Future<PairingReply> reveal({
    required Uri pairingEndpoint,
    required String serverKeyFingerprint,
    required String pairingToken,
    required PairingRevealRequest request,
  });
}

/// Android 구현 (`PairingClient.kt`).
class NativePairingTransport implements PairingTransport {
  const NativePairingTransport();

  @override
  Future<Uint8List> serverSpki({
    required Uri pairingEndpoint,
    required String serverKeyFingerprint,
  }) async => _verifiedSpki(
    NativeReply(
      await NativeSecurityChannel.invoke(ChannelMethods.pairingServerKey, {
        'endpoint': endpointText(pairingEndpoint),
        'pin': serverKeyFingerprint,
      }),
      const {'serverSpki'},
    ),
    serverKeyFingerprint,
  );

  @override
  Future<PairingReply> submitCsr({
    required Uri pairingEndpoint,
    required String serverKeyFingerprint,
    required PairingCsrRequest request,
  }) => _call(ChannelMethods.pairingCsr, serverKeyFingerprint, {
    'endpoint': endpointText(pairingEndpoint),
    'body': utf8.encode(request.encode()),
  });

  @override
  Future<PairingReply> status({
    required Uri pairingEndpoint,
    required String serverKeyFingerprint,
    required String pairingId,
    required String pairingToken,
  }) => _call(ChannelMethods.pairingStatus, serverKeyFingerprint, {
    'endpoint': endpointText(pairingEndpoint),
    'pairingId': pairingId,
    'token': pairingToken,
  });

  @override
  Future<PairingReply> reveal({
    required Uri pairingEndpoint,
    required String serverKeyFingerprint,
    required String pairingToken,
    required PairingRevealRequest request,
  }) => _call(ChannelMethods.pairingReveal, serverKeyFingerprint, {
    'endpoint': endpointText(pairingEndpoint),
    'token': pairingToken,
    'body': utf8.encode(request.encode()),
  });

  /// 네이티브가 이미 검증했지만, commitment 와 SAS 에 쓰는 값이므로 한 번 더 확인한다.
  static Uint8List _verifiedSpki(NativeReply reply, String fingerprint) {
    final spki = reply.bytes('serverSpki', maxLength: 1024);
    if (!SpkiPin.verifySpki(spkiDer: spki, expectedFingerprint: fingerprint)) {
      throw const BridgeSecurityException(SecurityErrorCodes.pinMismatch);
    }
    return spki;
  }

  Future<PairingReply> _call(
    String method,
    String fingerprint,
    Map<String, Object?> arguments,
  ) async {
    final r = NativeReply(
      await NativeSecurityChannel.invoke(method, {
        ...arguments,
        'pin': fingerprint,
      }),
      const {'status', 'body', 'serverSpki'},
    );
    final spki = _verifiedSpki(r, fingerprint);
    final status = r.integer('status', min: 100, max: 599);
    final body = r.bytes(
      'body',
      maxLength: PairingHttp.maxBodyBytes,
      allowEmpty: true,
    );
    try {
      return PairingReply(
        status: status,
        body: utf8.decode(body),
        serverSpkiDer: spki,
      );
    } on FormatException {
      throw const ProtocolException.invalid('pairing: body is not UTF-8');
    }
  }
}
