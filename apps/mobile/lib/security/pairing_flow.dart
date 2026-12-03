import 'dart:async';
import 'dart:io' show Platform;
import 'dart:typed_data';

import '../protocol/name_rules.dart';
import '../protocol/pairing_http.dart';
import '../protocol/protocol_exception.dart';
import '../protocol/qr_pairing.dart';
import 'bridge_credential_store.dart';
import 'device_key_store.dart';
import 'pairing_handshake.dart';
import 'pairing_token_registry.dart';
import 'pairing_transport.dart';
import 'security_exception.dart';
import 'spki_pin.dart';

/// [confirming] 동안 코드 입력과 승인을 함께 기다린다 (순서는 상관없다).
enum PairingStep { preparingKey, connecting, confirming, storing }

enum CodeCheck {
  matched,

  /// 틀렸지만 다시 입력할 수 있다.
  wrong,

  /// 지금은 코드를 받지 않는다 (아직 준비되지 않았거나, 이미 일치했거나, 시도가 끝남).
  notAccepted,
}

class PairingResult {
  const PairingResult({required this.credential, required this.securityLevel});

  final BridgeCredential credential;
  final KeySecurityLevel securityLevel;
}

/// 페어링 시도 한 번 (PROTOCOL.md §2, ADR-0006). 재사용하지 않는다.
///
/// 키 생성 → 서버 SPKI 확인 → commitment 와 CSR 제출 → serverNonce 고정 → nonce 공개 →
/// (PC 코드 입력 + 승인 폴링) → 네이티브 검증 후 저장.
///
/// 인증서는 **코드가 일치하고 PC 승인도 받은 뒤에만** 저장한다. 이 조건은 화면이 아니라
/// [_commit] 이 강제한다. 먼저 온 승인은 메모리에만 둔다. [run] 은 저장까지 끝났을 때만 정상
/// 반환한다. 그 전에 끝나면 예외를 던지고 후보 키를 지우며, 기존 등록은 건드리지 않는다.
///
/// 토큰 하나로는 한 번만 시도한다. [run] 은 첫 await 전에 [registry] 에서 토큰을 동기로 받고
/// (네이티브·네트워크 호출 전), 이미 받은 토큰이면 아무것도 보내지 않고 거절한다. CSR 을 보내기
/// 전에 실패하면(이름 오류, 키 오류, 서버 키 확인 실패 등) 토큰을 돌려주어 같은 QR 로 다시
/// 시도할 수 있다. CSR 제출을 시작한 뒤에는 결과와 상관없이 토큰을 돌려주지 않는다.
class PairingFlow {
  PairingFlow({
    this.keys = const NativeDeviceKeyStore(),
    this.transport = const NativePairingTransport(),
    this.credentials = const NativeBridgeCredentialStore(),
    this.pollInterval = const Duration(seconds: 2),
    this.now = DateTime.now,
    PairingTokenRegistry? registry,
  }) : registry = registry ?? PairingTokenRegistry.shared;

  final DeviceKeyStore keys;
  final PairingTransport transport;
  final BridgeCredentialStore credentials;
  final Duration pollInterval;
  final DateTime Function() now;

  /// 기본값은 앱 프로세스 전체가 공유하는 목록이다. 테스트에서만 바꾼다.
  final PairingTokenRegistry registry;

  /// PAIRING_TTL(120초)보다 조금 길다. 기기 시계가 틀려도 시도가 끝나게 하는 상한이다.
  static const Duration _maxWait = Duration(seconds: 130);

  static const int maxCodeAttempts = 3;

  /// 폴링 중 재시도할 일시적인 연결 오류. 시도할 때마다 pin 을 다시 검증한다.
  static const Set<String> _retryable = {
    SecurityErrorCodes.netFailure,
    SecurityErrorCodes.netTimeout,
    SecurityErrorCodes.tlsFailure,
  };

  bool _started = false;

  /// 시도를 끝낸 첫 번째 이유 (취소, 만료, 코드 3회 오류). 정해지면 저장하지 않는다.
  String? _stopCode;
  final Completer<void> _stopped = Completer<void>();

  /// 코드를 받는 동안에만 값이 있다.
  PairingHandshake? _codeEntry;
  int _wrongCodes = 0;
  String? _confirmedCode;
  final Completer<void> _matched = Completer<void>();
  bool _committing = false;
  bool _tokenUsed = false;
  bool _claimed = false;
  int _statusTimeouts = 0;
  bool _mayBeRegisteredOnPc = false;

  /// status 요청의 `408 pairing.timeout` 을 연달아 이만큼까지 넘기고 계속 폴링한다.
  /// status 는 읽기 전용 GET 이라 다시 물어도 서버 상태가 바뀌지 않는다. 끝나는 시점은 기존
  /// 만료 타이머와 [_maxWait] 가 정한다.
  static const int _maxStatusTimeouts = 1;

  /// CSR 제출을 시작했다. 토큰이 이미 소비됐을 수 있으므로 같은 QR 로 재시도하지 않는다.
  bool get tokenUsed => _tokenUsed;

  /// 이 앱은 실패했지만 PC 에는 기기가 등록됐을 수 있다 (예: 승인 응답을 받지 못함).
  bool get mayBeRegisteredOnPc => _mayBeRegisteredOnPc;

  int get codeAttemptsLeft => maxCodeAttempts - _wrongCodes;

  /// 사용자가 맞게 입력한 코드. 일치하기 전에는 null 이며, 계산한 코드는 밖으로 나가지 않는다.
  String? get confirmedCode => _confirmedCode;

  /// 저장을 시작하기 전까지 언제든 취소할 수 있다. 그 뒤에는 효과가 없다.
  void cancel() => _stop(SecurityErrorCodes.pairingCancelled);

  /// PC 에 표시된 코드를 사용자가 입력했다. 정확히 같아야 하며 세 번 틀리면 시도를 끝낸다.
  CodeCheck submitCode(String input) {
    final entry = _codeEntry;
    if (entry == null) return CodeCheck.notAccepted;
    if (_isExpired()) {
      // 만료 타이머는 앱이 백그라운드에 있으면 늦게 실행될 수 있다.
      _stop(SecurityErrorCodes.pairingExpired);
      return CodeCheck.notAccepted;
    }
    if (entry.matches(input)) {
      _codeEntry = null;
      _confirmedCode = input;
      _matched.complete();
      return CodeCheck.matched;
    }
    _wrongCodes++;
    if (_wrongCodes >= maxCodeAttempts) {
      _stop(SecurityErrorCodes.pairingCodeMismatch);
    }
    return CodeCheck.wrong;
  }

  late final QrPairingPayload _payload;

  Future<PairingResult> run(
    QrPairingPayload payload, {
    required String deviceName,
    required void Function(PairingStep step) onStep,
  }) async {
    if (_started) throw StateError('PairingFlow is single-use');
    _started = true;
    _payload = payload;
    if (!isValidName(deviceName)) {
      throw const BridgeSecurityException(SecurityErrorCodes.invalidArgument);
    }
    _checkActive();

    // 첫 await 전에 동기로 받는다. 네이티브나 네트워크를 부르기 전이고, 동시에 시작한 시도도
    // 하나만 통과한다.
    switch (registry.claim(payload.pairingToken, payload.expiresAt, now())) {
      case TokenClaim.claimed:
        _claimed = true;
      case TokenClaim.alreadyClaimed:
        throw const BridgeSecurityException(
          SecurityErrorCodes.pairingTokenReused,
        );
      case TokenClaim.full:
        throw const BridgeSecurityException(
          SecurityErrorCodes.pairingRegistryFull,
        );
    }

    final remaining = payload.expiresAt.difference(now());
    final expiry = Timer(
      remaining < _maxWait ? remaining : _maxWait,
      () => _stop(SecurityErrorCodes.pairingExpired),
    );
    try {
      return await _pair(deviceName, onStep);
    } finally {
      expiry.cancel();
      // CSR 을 보내기 전에 끝났으면 서버는 아무것도 받지 못했다.
      if (_claimed && !_tokenUsed) registry.release(payload.pairingToken);
    }
  }

  Future<PairingResult> _pair(
    String deviceName,
    void Function(PairingStep step) onStep,
  ) async {
    final bridgeId = _payload.bridgeId;
    final pin = _payload.serverKeyFingerprint;
    // 네이티브도 저장할 때 다시 검사한다. 여기서는 토큰을 쓰기 전에 미리 막는다.
    final existing = await credentials.get(bridgeId);
    if (existing != null && existing.serverKeyFingerprint != pin) {
      throw const BridgeSecurityException(
        SecurityErrorCodes.credentialPinConflict,
      );
    }
    _checkActive();

    final alias = DeviceKeyAlias.newCandidate(bridgeId);
    var committed = false;
    try {
      onStep(PairingStep.preparingKey);
      final key = await keys.ensureKey(alias);
      _checkActive();
      final csr = await keys.createCsr(alias);
      _checkActive();

      onStep(PairingStep.connecting);
      final serverSpki = await _orStop(
        transport.serverSpki(
          pairingEndpoint: _payload.pairingEndpoint,
          serverKeyFingerprint: pin,
        ),
      );
      _checkActive();
      final handshake = PairingHandshake(
        bridgeId: bridgeId,
        serverSpkiDer: serverSpki,
        deviceSpkiDer: key.spkiDer,
      );
      final PairingCsrRequest request;
      try {
        request = PairingCsrRequest(
          pairingToken: _payload.pairingToken,
          csrDer: csr,
          deviceName: deviceName,
          platform: Platform.isIOS ? 'ios' : 'android',
          clientCommitment: handshake.commitment,
        );
      } on ArgumentError {
        throw const BridgeSecurityException(SecurityErrorCodes.invalidArgument);
      }
      final reply = await _submit(request);
      _checkSameServer(reply, serverSpki);
      final response = PairingCsrResponse.parse(reply.body);
      _checkActive();

      // 서버 값을 고정한 뒤에만 nonce 를 공개한다.
      handshake.fixServerNonce(response);
      await _reveal(handshake, serverSpki);

      _codeEntry = handshake;
      onStep(PairingStep.confirming);
      // 입력하는 동안에도 폴링한다. 먼저 온 승인은 이 변수(메모리)에만 있다.
      final approved = await _orStop(_waitForApproval(response.pairingId));
      await _orStop(_matched.future);

      final credential = BridgeCredential(
        bridgeId: bridgeId,
        serverKeyFingerprint: pin,
        keyAlias: alias,
        deviceId: approved.deviceId!,
        serviceEndpoint: approved.serviceEndpoint!,
        // 다시 시작해도 목록에 같은 이름으로 보이도록 함께 저장한다.
        displayName: _payload.serverName,
      );
      await _commit(credential, approved, onStep);
      committed = true;
      return PairingResult(
        credential: credential,
        securityLevel: key.securityLevel,
      );
    } finally {
      _codeEntry = null;
      if (!committed) {
        try {
          await keys.discardCandidate(alias);
        } on BridgeSecurityException {
          // 원래 오류를 유지한다. 남은 후보 키는 다음 페어링을 시작할 때 네이티브가 지운다.
        }
      }
    }
  }

  /// 저장으로 가는 유일한 경로. 검사와 저장 시작 사이에 await 가 없어서 그 사이에 취소나
  /// 만료가 끼어들 수 없다.
  Future<void> _commit(
    BridgeCredential credential,
    PairingStatusResponse approved,
    void Function(PairingStep step) onStep,
  ) {
    _checkActive();
    if (_confirmedCode == null || approved.status != PairingStatus.approved) {
      throw const BridgeSecurityException(SecurityErrorCodes.internal);
    }
    _committing = true;
    onStep(PairingStep.storing);
    return credentials.commit(
      credential: credential,
      certificateDer: Uint8List.fromList(approved.certificateDer!),
      caCertDer: Uint8List.fromList(approved.caCertDer!),
    );
  }

  Future<PairingReply> _submit(PairingCsrRequest request) async {
    _tokenUsed = true;
    _mayBeRegisteredOnPc = true;
    final PairingReply reply;
    try {
      reply = await _orStop(
        transport.submitCsr(
          pairingEndpoint: _payload.pairingEndpoint,
          serverKeyFingerprint: _payload.serverKeyFingerprint,
          request: request,
        ),
      );
    } on BridgeSecurityException catch (e) {
      // pin 불일치는 HTTP 바이트를 보내기 전에 드러나므로 토큰이 나가지 않았다.
      if (e.code == SecurityErrorCodes.pinMismatch) {
        _mayBeRegisteredOnPc = false;
      }
      rethrow;
    }
    if (reply.status != 200) {
      // 408 은 서버가 요청을 처리했는지 알 수 없다. 나머지 오류 응답은 CSR 을 받지 않았다는 뜻이다.
      if (reply.status != _timeoutStatus) _mayBeRegisteredOnPc = false;
      _throwServerError(reply);
    }
    return reply;
  }

  /// 재시도하지 않는다. 응답을 받지 못했거나 `pending_approval` 이 아니면 시도를 끝낸다.
  Future<void> _reveal(PairingHandshake handshake, Uint8List serverSpki) async {
    final reply = await _orStop(
      transport.reveal(
        pairingEndpoint: _payload.pairingEndpoint,
        serverKeyFingerprint: _payload.serverKeyFingerprint,
        pairingToken: _payload.pairingToken,
        request: handshake.takeReveal(),
      ),
    );
    _checkActive();
    if (reply.status != 200) _throwServerError(reply);
    _checkSameServer(reply, serverSpki);
    PairingRevealResponse.check(reply.body);
  }

  Future<PairingStatusResponse> _waitForApproval(String pairingId) async {
    while (true) {
      await Future<void>.delayed(pollInterval);
      _checkActive();
      final PairingReply reply;
      try {
        reply = await transport.status(
          pairingEndpoint: _payload.pairingEndpoint,
          serverKeyFingerprint: _payload.serverKeyFingerprint,
          pairingId: pairingId,
          pairingToken: _payload.pairingToken,
        );
      } on BridgeSecurityException catch (e) {
        // pin 불일치를 포함한 나머지 오류는 즉시 중단한다.
        if (_retryable.contains(e.code)) continue;
        rethrow;
      }
      // 이미 끝난 시도에 늦게 온 응답은 쓰지 않는다.
      _checkActive();
      if (reply.status != 200) {
        // 읽기 전용 요청이 한 번 시간 초과된 것은 넘긴다. 연달아 오면 끝낸다. CSR 과 reveal 은
        // 다시 보내지 않으며, PC 에 기기가 등록됐을 수 있다는 표시도 그대로 둔다.
        if (_isStatusTimeout(reply) && _statusTimeouts++ < _maxStatusTimeouts) {
          continue;
        }
        _throwServerError(reply);
      }
      _statusTimeouts = 0;
      final response = PairingStatusResponse.parse(reply.body);
      switch (response.status) {
        case PairingStatus.awaitingReveal:
          // 서버가 공개를 이미 받았다고 응답했으므로 순서가 맞지 않는다.
          throw const ProtocolException.invalid(
            'pairing.status: awaiting_reveal after the reveal',
          );
        case PairingStatus.pendingApproval:
          break;
        case PairingStatus.rejected:
          _mayBeRegisteredOnPc = false;
          throw const BridgeSecurityException(
            SecurityErrorCodes.pairingRejected,
          );
        case PairingStatus.approved:
          return response;
      }
    }
  }

  static const int _timeoutStatus = 408;

  static bool _isStatusTimeout(PairingReply reply) {
    if (reply.status != _timeoutStatus) return false;
    try {
      return PairingErrorBody.parse(reply.body).error ==
          PairingErrorCodes.timeout;
    } on ProtocolException {
      return false;
    }
  }

  /// commitment 에 넣은 키와 응답한 서버의 키가 같아야 한다.
  static void _checkSameServer(PairingReply reply, Uint8List serverSpki) {
    if (!constantTimeEquals(reply.serverSpkiDer, serverSpki)) {
      throw const BridgeSecurityException(SecurityErrorCodes.pinMismatch);
    }
  }

  void _stop(String code) {
    if (_stopCode != null || _committing) return;
    _stopCode = code;
    _codeEntry = null;
    _stopped.complete();
  }

  bool _isExpired() => _payload.isExpired(now());

  void _checkActive() {
    if (_isExpired()) _stop(SecurityErrorCodes.pairingExpired);
    if (_stopCode case final String code) throw BridgeSecurityException(code);
  }

  /// [future] 를 기다리되 시도가 끝나면 바로 예외를 던진다. 나중에 온 결과는 버린다.
  Future<T> _orStop<T>(Future<T> future) => Future.any([
    future,
    _stopped.future.then<T>((_) => throw BridgeSecurityException(_stopCode!)),
  ]);

  static Never _throwServerError(PairingReply reply) {
    final String code;
    try {
      code = PairingErrorBody.parse(reply.body).error;
    } on ProtocolException {
      throw const BridgeSecurityException(
        SecurityErrorCodes.pairingServerError,
      );
    }
    throw BridgeSecurityException(
      // 서버의 `internal` 을 같은 이름의 앱 내부 오류와 구분한다.
      code == PairingErrorCodes.internal
          ? SecurityErrorCodes.pairingServerError
          : code,
    );
  }
}
