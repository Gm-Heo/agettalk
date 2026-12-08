/// 기기 인증서 갱신 (PROTOCOL.md §1.3, SEC-RENEW-*). 연결 하나에서 한 번까지.
///
/// 순서: `hello.certRenewDue` → 네이티브 `key.csr`(지금 쓰는 하드웨어 키 그대로) → `cert.renew` →
/// `cert.renewed` → 네이티브 `credential.renew`(같은 키·기기 ID·같은 Device CA 인지 확인 뒤 기록을
/// 원자적으로 바꿈). 어느 단계든 실패하면 **아무것도 바꾸지 않고** 지금 인증서를 계속 쓴다. 지금
/// 인증서는 PC 에서 새 인증서로 연결할 때까지(또는 그 만료까지) 유효하다.
///
/// 저장에 성공하면 [reconnectPending] 이 켜진다. 저장소는 그 뒤 연결이 끊기면(지금 인증서가 만료된
/// `4401` 포함) 새 인증서로 한 번 바로 다시 연결한다. 개인키는 Dart 로 오지 않는다.
library;

import 'dart:async';
import 'dart:typed_data';

import '../protocol/cert_renewal.dart';
import '../protocol/envelope.dart';
import '../security/bridge_credential_store.dart';
import '../security/channel_methods.dart';
import '../security/device_key_store.dart';
import '../security/native_security_channel.dart';
import '../security/security_exception.dart';

/// 네이티브 키·인증서 저장소에 대한 갱신 동작.
abstract interface class CertRenewer {
  /// 지금 등록된 하드웨어 키의 CSR. 새 키를 만들지 않는다.
  Future<Uint8List> createCsr();

  /// 검증 뒤 원자적으로 저장. 실패하면 이전 인증서가 그대로 남는다([BridgeSecurityException]).
  Future<void> store(CertRenewedPayload renewed);
}

/// Android `CredentialManager.renew`, iOS `CredentialManager.renew`(미검증 (Mac 빌드 필요)).
class NativeCertRenewer implements CertRenewer {
  NativeCertRenewer(this.credential, {DeviceKeyStore? keys})
    : _keys = keys ?? const NativeDeviceKeyStore();

  final BridgeCredential credential;
  final DeviceKeyStore _keys;

  @override
  Future<Uint8List> createCsr() => _keys.createCsr(credential.keyAlias);

  @override
  Future<void> store(CertRenewedPayload renewed) =>
      NativeSecurityChannel.invokeVoid(ChannelMethods.credentialRenew, {
        'bridgeId': credential.bridgeId.toLowerCase(),
        'alias': credential.keyAlias,
        'deviceId': credential.deviceId,
        'certificateDer': renewed.certificateDer,
        'caCertDer': renewed.caCertDer,
      });
}

/// 마지막 갱신 시도의 결과 (화면·시험용). [code] 는 고정 문자열이다.
class CertRenewalOutcome {
  const CertRenewalOutcome.renewed(DateTime this.notAfter) : code = null;
  const CertRenewalOutcome.failed(String this.code) : notAfter = null;

  final DateTime? notAfter;
  final String? code;
  bool get renewed => notAfter != null;
}

class CertRenewalCoordinator {
  CertRenewalCoordinator(
    this._renewer, {
    this.answerTimeout = const Duration(seconds: 30),
  });

  final CertRenewer _renewer;
  final Duration answerTimeout;

  bool _running = false;
  String? _crid;
  Completer<Object>? _answer;
  bool _reconnectPending = false;

  CertRenewalOutcome? lastOutcome;

  bool get isRunning => _running;

  /// 새 인증서를 저장했고 아직 그것으로 다시 연결하지 않았다.
  bool get reconnectPending => _reconnectPending;

  /// 연결이 끊겼을 때 부른다. 새 인증서로 다시 연결해야 하면 true 를 한 번 돌려준다.
  bool takeReconnect() {
    final r = _reconnectPending;
    _reconnectPending = false;
    return r;
  }

  /// 갱신을 한 번 시도한다. [send] 는 명령을 보내고 실패하면 던진다(연결 없음 등). 이미 진행 중이거나
  /// 저장한 새 인증서로 아직 다시 연결하지 않았으면 아무것도 하지 않는다.
  Future<CertRenewalOutcome?> start(void Function(Envelope) send) async {
    if (_running || _reconnectPending) return null;
    _running = true;
    try {
      final csr = await _renewer.createCsr();
      final command = certRenewCommand(csr);
      final answer = Completer<Object>();
      _answer = answer;
      _crid = command.clientRequestId;
      send(command);
      final Object result;
      try {
        result = await answer.future.timeout(answerTimeout);
      } on TimeoutException {
        return lastOutcome = const CertRenewalOutcome.failed('net.timeout');
      }
      if (result is! CertRenewedPayload) {
        return lastOutcome = CertRenewalOutcome.failed(result as String);
      }
      await _renewer.store(result);
      _reconnectPending = true;
      return lastOutcome = CertRenewalOutcome.renewed(result.notAfter);
    } on BridgeSecurityException catch (e) {
      return lastOutcome = CertRenewalOutcome.failed(e.code);
    } on StateError {
      return lastOutcome = const CertRenewalOutcome.failed('link.lost');
    } on ArgumentError {
      return lastOutcome = const CertRenewalOutcome.failed(
        SecurityErrorCodes.malformedReply,
      );
    } finally {
      _running = false;
      _crid = null;
      _answer = null;
    }
  }

  bool _complete(String? crid, Object value) {
    final a = _answer;
    if (crid == null || crid != _crid || a == null || a.isCompleted) {
      return false;
    }
    a.complete(value);
    return true;
  }

  /// `cert.renewed` 가 이 시도의 답이면 true.
  bool handleRenewed(String? crid, CertRenewedPayload renewed) =>
      _complete(crid, renewed);

  /// `error` 가 이 시도의 답이면 true. 지금 인증서는 그대로 쓴다.
  bool handleError(String? crid, String code) => _complete(crid, code);

  /// 연결이 끊겼다: 답을 기다리던 시도는 실패로 끝난다(지금 인증서 유지).
  void onDisconnected() {
    final a = _answer;
    if (a != null && !a.isCompleted) a.complete('link.lost');
  }
}
