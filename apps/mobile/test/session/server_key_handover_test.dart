// 서버 키 인계 (PROTOCOL.md §1.4, SEC-KEY-04·05): hello.serverKeyNext 형식, 다음 pin 보관·해제,
// 지금 pin 이 맞지 않을 때 다음 pin 으로 한 번 더 연결하고 그 pin 으로 바꾸기. 네이티브(서명 확인·
// 저장)는 가짜로 바꾼다. 알리지 않은 키로는 어떤 경우에도 연결하지 않는다.

import 'dart:convert';
import 'dart:typed_data';

import 'package:agettalk/protocol/message_types.dart';
import 'package:agettalk/protocol/protocol_exception.dart';
import 'package:agettalk/protocol/server_events.dart';
import 'package:agettalk/protocol/server_key.dart';
import 'package:agettalk/security/bridge_credential_store.dart';
import 'package:agettalk/security/channel_methods.dart';
import 'package:agettalk/security/pinned_tls_connector.dart';
import 'package:agettalk/security/security_exception.dart';
import 'package:agettalk/security/server_key_pins.dart';
import 'package:agettalk/session/bridge_session.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/fake_bridge.dart';

const _old = 'sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
const _next = 'sha256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB';

Map<String, Object?> _nextField({Map<String, Object?> extra = const {}}) => {
  'spkiDer': base64.encode(List.filled(91, 1)),
  'currentSpkiDer': base64.encode(List.filled(91, 2)),
  'until': '2027-03-08T00:00:00Z',
  'signature': base64.encode(List.filled(70, 3)),
  ...extra,
};

Map<String, Object?> _hello({Map<String, Object?>? next}) => {
  'deviceId': fbDeviceId,
  'bridgeId': fbBridgeId,
  'protocolVersion': 1,
  'sequence': 0,
  'permissions': <String>[],
  'serverKeyNext': ?next,
};

class _Tls implements PinnedTlsConnector {
  _Tls(this.accepts);

  /// The pin the "Bridge" has now.
  String accepts;
  final List<String> tried = [];

  @override
  Future<PinnedConnection> connectService({
    required Uri endpoint,
    required String serverKeyFingerprint,
    required String deviceKeyAlias,
  }) async {
    tried.add(serverKeyFingerprint);
    if (serverKeyFingerprint != accepts) {
      throw const BridgeSecurityException(SecurityErrorCodes.pinMismatch);
    }
    return FakeConnection();
  }
}

class _Pins implements ServerKeyPins {
  final List<String> calls = [];
  bool refuse = false;

  @override
  Future<PinnedNext> pinNext(String bridgeId, ServerKeyNext next) async {
    calls.add('pinNext');
    if (refuse) throw const BridgeSecurityException(SecurityErrorCodes.pinMismatch);
    return PinnedNext(_next, DateTime.utc(2027, 3, 8));
  }

  @override
  Future<void> clearNext(String bridgeId) async => calls.add('clear');

  @override
  Future<void> promote(String bridgeId, String pin) async => calls.add('promote $pin');
}

BridgeCredential _credential({String? next, DateTime? until}) => BridgeCredential(
  bridgeId: fbBridgeId,
  serverKeyFingerprint: _old,
  keyAlias: 'agettalk.device.$fbBridgeId.00000000000000000000000000000000',
  deviceId: fbDeviceId,
  serviceEndpoint: Uri.parse('wss://192.168.0.2:8443/ws'),
  nextPin: next,
  nextPinUntil: until,
);

void main() {
  final now = DateTime.utc(2027, 1, 1);

  group('hello.serverKeyNext', () {
    test('is optional and strict', () {
      expect(HelloPayload.fromPayload(_hello()).serverKeyNext, isNull);
      final h = HelloPayload.fromPayload(_hello(next: _nextField()));
      expect(h.serverKeyNext!.until, '2027-03-08T00:00:00Z');
      expect(h.serverKeyNext!.spkiDer, Uint8List.fromList(List.filled(91, 1)));
      for (final bad in [
        _nextField(extra: {'pin': 'x'}),
        _nextField(extra: {'until': 'tomorrow'}),
        _nextField(extra: {'signature': '***'}),
        _nextField(extra: {'spkiDer': ''}),
        {..._nextField()}..remove('currentSpkiDer'),
      ]) {
        expect(
          () => HelloPayload.fromPayload(_hello(next: bad)),
          throwsA(isA<ProtocolException>()),
          reason: '$bad',
        );
      }
    });

    test('server.keyAck is a client command, server.keyAcked a server event', () {
      final ack = serverKeyAckCommand(_next);
      expect(ack.type, MessageTypes.serverKeyAck);
      expect(ack.payload, {'fingerprint': _next});
      expect(MessageTypes.serverToClient, contains(MessageTypes.serverKeyAcked));
      expect(ChannelMethods.all, containsAll([
        ChannelMethods.credentialPinNext,
        ChannelMethods.credentialPinNextClear,
        ChannelMethods.credentialPinPromote,
      ]));
    });
  });

  group('CredentialConnector', () {
    test('uses the pin; the next pin only after a pin mismatch, then keeps it', () async {
      final tls = _Tls(_next);
      final pins = _Pins();
      final c = CredentialConnector(
        _credential(next: _next, until: DateTime.utc(2027, 3, 8)),
        tls: tls,
        pins: pins,
        clock: () => now,
      );
      await c.open();
      expect(tls.tried, [_old, _next]);
      expect(pins.calls, ['promote $_next']);
      expect(c.pin, _next);
      expect(c.nextPin, isNull);
      await c.open();
      expect(tls.tried.last, _next);
    });

    test('never another key: no next pin, an expired one, or another failure', () async {
      for (final (cred, accepts) in [
        (_credential(), _next),
        (_credential(next: _next, until: DateTime.utc(2026, 12, 31)), _next),
        // The Bridge has a key that nobody announced.
        (
          _credential(next: _next, until: DateTime.utc(2027, 3, 8)),
          'sha256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC',
        ),
      ]) {
        final pins = _Pins();
        final c = CredentialConnector(
          cred,
          tls: _Tls(accepts),
          pins: pins,
          clock: () => now,
        );
        await expectLater(
          c.open(),
          throwsA(
            isA<BridgeSecurityException>().having(
              (e) => e.code,
              'code',
              SecurityErrorCodes.pinMismatch,
            ),
          ),
        );
        expect(pins.calls, isEmpty);
        expect(c.pin, _old);
      }
    });

    test('keeps an announced key, acks it, and forgets it once it is withdrawn', () async {
      final pins = _Pins();
      final c = CredentialConnector(
        _credential(),
        tls: _Tls(_old),
        pins: pins,
        clock: () => now,
      );
      final h = HelloPayload.fromPayload(_hello(next: _nextField()));
      expect(await c.onHello(h), _next);
      expect(c.nextPin, _next);
      // The same announcement again: checked again, acked again (the Bridge counts once).
      expect(await c.onHello(h), _next);
      expect(await c.onHello(HelloPayload.fromPayload(_hello())), isNull);
      expect(c.nextPin, isNull);
      expect(pins.calls, ['pinNext', 'pinNext', 'clear']);
      // Nothing to forget: no native call.
      expect(await c.onHello(HelloPayload.fromPayload(_hello())), isNull);
      expect(pins.calls.length, 3);
    });

    test('an announcement the native side refuses is not kept nor acked', () async {
      final pins = _Pins()..refuse = true;
      final c = CredentialConnector(
        _credential(),
        tls: _Tls(_old),
        pins: pins,
        clock: () => now,
      );
      expect(await c.onHello(HelloPayload.fromPayload(_hello(next: _nextField()))), isNull);
      expect(c.nextPin, isNull);
    });
  });
}
