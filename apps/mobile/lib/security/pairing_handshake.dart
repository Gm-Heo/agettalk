import 'dart:convert';
import 'dart:math';

import '../protocol/pairing_http.dart';
import 'sas.dart';
import 'spki_pin.dart';

/// 페어링 시도 한 번의 nonce 와 확인 코드 (ADR-0006). 재사용하지 않는다.
///
/// 순서를 코드로 강제한다: [commitment] → [fixServerNonce] (한 번) → [takeReveal] (한 번) →
/// [matches]. `clientNonce` 는 [takeReveal] 의 결과로만 나간다. 서버 값은 그 전에 고정되고
/// 바뀌지 않는다. 그래서 같은 nonce 를 다른 `serverNonce` 나 `pairingId` 에 공개할 수 없고,
/// 서버가 공개된 nonce 를 본 뒤 다른 `serverNonce` 를 골라도 코드는 바뀌지 않는다.
class PairingHandshake {
  PairingHandshake({
    required this._bridgeId,
    required List<int> serverSpkiDer,
    required List<int> deviceSpkiDer,
  }) : _serverSpki = List.unmodifiable(serverSpkiDer),
       _deviceSpki = List.unmodifiable(deviceSpkiDer);

  static List<int> _newNonce() {
    final random = Random.secure();
    return List.unmodifiable([
      for (var i = 0; i < PairingHttp.nonceLength; i++) random.nextInt(256),
    ]);
  }

  final String _bridgeId;
  final List<int> _serverSpki;
  final List<int> _deviceSpki;
  final List<int> _clientNonce = _newNonce();

  PairingRevealRequest? _reveal;
  String? _sas;
  bool _revealTaken = false;

  late final List<int> commitment = List.unmodifiable(
    PairingCommitment.compute(
      bridgeId: _bridgeId,
      serverSpkiDer: _serverSpki,
      deviceSpkiDer: _deviceSpki,
      clientNonce: _clientNonce,
    ),
  );

  /// 서버가 보낸 값을 고정하고 코드를 계산해 둔다. 두 번째 호출은 [StateError].
  void fixServerNonce(PairingCsrResponse response) {
    if (_reveal != null) throw StateError('serverNonce is already fixed');
    _sas = Sas.compute(
      bridgeId: _bridgeId,
      serverSpkiDer: _serverSpki,
      deviceSpkiDer: _deviceSpki,
      clientNonce: _clientNonce,
      serverNonce: response.serverNonce,
    );
    _reveal = PairingRevealRequest(
      pairingId: response.pairingId,
      clientNonce: _clientNonce,
    );
  }

  /// nonce 를 공개하는 요청. [fixServerNonce] 전이거나 두 번째 호출이면 [StateError].
  PairingRevealRequest takeReveal() {
    final reveal = _reveal;
    if (reveal == null || _revealTaken) {
      throw StateError('reveal is not available');
    }
    _revealTaken = true;
    return reveal;
  }

  /// 입력이 계산한 코드와 정확히 같은지 확인한다. 공백 제거 같은 보정은 하지 않는다.
  bool matches(String input) {
    final sas = _sas;
    if (sas == null || !_revealTaken) throw StateError('code is not ready');
    return constantTimeEquals(utf8.encode(input), utf8.encode(sas));
  }
}
