// 기기 인증서 갱신 (PROTOCOL.md §1.3, SEC-RENEW-08): hello 의 갱신 표시, cert.renew/cert.renewed
// 형식, 갱신 조정기와 저장소 연결. 네이티브 저장(credential.renew)은 가짜로 바꾼다.
import 'dart:convert';
import 'dart:typed_data';

import 'package:agettalk/dev/fake_approval_key_store.dart';
import 'package:agettalk/dev/server_frames.dart';
import 'package:agettalk/protocol/cert_renewal.dart';
import 'package:agettalk/protocol/envelope.dart';
import 'package:agettalk/protocol/protocol_exception.dart';
import 'package:agettalk/protocol/server_events.dart';
import 'package:agettalk/security/channel_methods.dart';
import 'package:agettalk/security/pinned_tls_connector.dart';
import 'package:agettalk/security/security_exception.dart';
import 'package:agettalk/session/bridge_session.dart';
import 'package:agettalk/session/cert_renewal.dart';
import 'package:agettalk/session/room_repository.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/fake_bridge.dart';

final Uint8List _csr = Uint8List.fromList([0x30, 0x81, 0x01, 0x02, 0x03]);
final Uint8List _cert = Uint8List.fromList([0x30, 0x82, 0x09, 0x09]);
final Uint8List _ca = Uint8List.fromList([0x30, 0x82, 0x07, 0x07]);

class _FakeRenewer implements CertRenewer {
  int csrCalls = 0;
  final List<CertRenewedPayload> stored = [];
  BridgeSecurityException? storeError;
  BridgeSecurityException? csrError;

  @override
  Future<Uint8List> createCsr() async {
    csrCalls++;
    final e = csrError;
    if (e != null) throw e;
    return _csr;
  }

  @override
  Future<void> store(CertRenewedPayload renewed) async {
    final e = storeError;
    if (e != null) throw e;
    stored.add(renewed);
  }
}

Map<String, Object?> _renewedPayload() => {
  'certificateDer': base64.encode(_cert),
  'caCertDer': base64.encode(_ca),
  'notAfter': '2027-03-08T00:00:00Z',
};

Map<String, Object?> _hello({bool? due}) => {
  'deviceId': fbDeviceId,
  'bridgeId': fbBridgeId,
  'protocolVersion': 1,
  'sequence': 0,
  'permissions': ['room.read'],
  'capabilities': ['rooms.v1', 'approve.v1'],
  'certRenewDue': ?due,
};

/// hello 에 `certRenewDue` 를 넣는 연결.
class _DueConnector implements BridgeConnector {
  _DueConnector({required this.due});
  bool due;
  final List<FakeConnection> opened = [];
  FakeConnection get current => opened.last;

  @override
  Future<PinnedConnection> open() async {
    final c = FakeConnection()
      ..push(serverFrame('hello', _hello(due: due ? true : null)));
    opened.add(c);
    return c;
  }
}

void main() {
  group('protocol', () {
    test('hello.certRenewDue is optional and must be a boolean', () {
      expect(HelloPayload.fromPayload(_hello()).certRenewDue, isFalse);
      expect(HelloPayload.fromPayload(_hello(due: true)).certRenewDue, isTrue);
      expect(
        () => HelloPayload.fromPayload({..._hello(), 'certRenewDue': 'yes'}),
        throwsA(isA<ProtocolException>()),
      );
    });

    test('cert.renew carries only the CSR in standard base64', () {
      final e = certRenewCommand(_csr);
      expect(e.type, 'cert.renew');
      expect(e.payload, {'csrDer': base64.encode(_csr)});
      expect(e.clientRequestId, isNotNull);
      expect(() => certRenewCommand(Uint8List(0)), throwsArgumentError);
      expect(
        () => certRenewCommand(Uint8List(maxRenewCsrBytes + 1)),
        throwsArgumentError,
      );
    });

    test('cert.renewed is read strictly', () {
      final p = CertRenewedPayload.fromPayload(_renewedPayload());
      expect(p.certificateDer, _cert);
      expect(p.caCertDer, _ca);
      expect(p.notAfter, DateTime.utc(2027, 3, 8));
      for (final bad in [
        {..._renewedPayload(), 'extra': 1},
        {..._renewedPayload(), 'certificateDer': '***'},
        {..._renewedPayload(), 'caCertDer': ''},
        {..._renewedPayload(), 'notAfter': 'soon'},
        {..._renewedPayload(), 'notAfter': null},
        Map.of(_renewedPayload())..remove('caCertDer'),
      ]) {
        expect(
          () => CertRenewedPayload.fromPayload(bad),
          throwsA(isA<ProtocolException>()),
          reason: '$bad',
        );
      }
      // Arrives as an event of its own.
      final env = Envelope.parseIncoming(
        serverFrame(
          'cert.renewed',
          _renewedPayload(),
          clientRequestId: '5b0c3c1e-2f7a-4d8e-9a6b-1c2d3e4f5a6b',
        ),
      );
      expect(CertRenewedPayload.fromEnvelope(env).certificateDer, _cert);
    });

    test('credential.renew is a native method on both platforms', () {
      expect(ChannelMethods.all, contains(ChannelMethods.credentialRenew));
      expect(ChannelMethods.ios, contains(ChannelMethods.credentialRenew));
    });
  });

  group('coordinator', () {
    late _FakeRenewer renewer;
    late CertRenewalCoordinator c;
    late List<Envelope> sent;

    setUp(() {
      renewer = _FakeRenewer();
      c = CertRenewalCoordinator(renewer);
      sent = [];
    });

    test('stores the new certificate, then asks for one reconnect', () async {
      final run = c.start(sent.add);
      await pumpEventQueue();
      expect(sent.single.type, 'cert.renew');
      expect(
        c.handleRenewed(
          'other',
          CertRenewedPayload.fromPayload(_renewedPayload()),
        ),
        isFalse,
      );
      expect(
        c.handleRenewed(
          sent.single.clientRequestId,
          CertRenewedPayload.fromPayload(_renewedPayload()),
        ),
        isTrue,
      );
      final out = (await run)!;
      expect(out.renewed, isTrue);
      expect(renewer.stored.single.certificateDer, _cert);
      expect(c.reconnectPending, isTrue);
      // No second renewal before the new certificate was used.
      expect(await c.start(sent.add), isNull);
      expect(c.takeReconnect(), isTrue);
      expect(c.takeReconnect(), isFalse);
    });

    test('an error answer keeps the current certificate', () async {
      final run = c.start(sent.add);
      await pumpEventQueue();
      expect(
        c.handleError(sent.single.clientRequestId, 'cert.not_due'),
        isTrue,
      );
      final out = (await run)!;
      expect(out.renewed, isFalse);
      expect(out.code, 'cert.not_due');
      expect(renewer.stored, isEmpty);
      expect(c.reconnectPending, isFalse);
      // Another error with that id is not ours any more.
      expect(c.handleError(sent.single.clientRequestId, 'x'), isFalse);
    });

    test('a failed native store keeps the current certificate', () async {
      renewer.storeError = const BridgeSecurityException(
        SecurityErrorCodes.internal,
      );
      final run = c.start(sent.add);
      await pumpEventQueue();
      c.handleRenewed(
        sent.single.clientRequestId,
        CertRenewedPayload.fromPayload(_renewedPayload()),
      );
      final out = (await run)!;
      expect(out.code, SecurityErrorCodes.internal);
      expect(c.reconnectPending, isFalse);
    });

    test('a lost link or no connection ends the attempt', () async {
      final run = c.start(sent.add);
      await pumpEventQueue();
      c.onDisconnected();
      expect((await run)!.code, 'link.lost');
      final out = await c.start((_) => throw StateError('not connected'));
      expect(out!.code, 'link.lost');
      renewer.csrError = const BridgeSecurityException(
        SecurityErrorCodes.keyNotHardwareBacked,
      );
      expect(
        (await c.start(sent.add))!.code,
        SecurityErrorCodes.keyNotHardwareBacked,
      );
    });

    test('no answer in time: failed, current certificate kept', () async {
      c = CertRenewalCoordinator(
        renewer,
        answerTimeout: const Duration(milliseconds: 10),
      );
      final out = (await c.start(sent.add))!;
      expect(out.code, 'net.timeout');
      expect(renewer.stored, isEmpty);
    });
  });

  group('repository', () {
    RoomRepository repo(BridgeConnector connector, _FakeRenewer renewer) =>
        RoomRepository(
          bridgeId: fbBridgeId,
          deviceId: fbDeviceId,
          displayName: 'PC',
          connector: connector,
          approvalKeys: FakeApprovalKeyStore(),
          certRenewer: renewer,
        );

    test(
      'renews once when hello says it is due, and stores the answer',
      () async {
        final connector = _DueConnector(due: true);
        final renewer = _FakeRenewer();
        final r = repo(connector, renewer);
        await r.connect();
        await pumpEventQueue();
        final bridge = connector.current;
        final req = bridge.last('cert.renew');
        expect(bridge.payload(req), {'csrDer': base64.encode(_csr)});
        bridge.event('cert.renewed', _renewedPayload(), crid: bridge.crid(req));
        await pumpEventQueue();
        expect(renewer.stored, hasLength(1));
        expect(r.certRenewal!.lastOutcome!.renewed, isTrue);
        expect(r.certRenewal!.reconnectPending, isTrue);
        // The old connection ending is the moment to use the new certificate.
        bridge.drop();
        await pumpEventQueue();
        expect(r.certRenewal!.reconnectPending, isFalse);
        r.dispose();
      },
    );

    test('an error answer is not shown as a link error', () async {
      final connector = _DueConnector(due: true);
      final renewer = _FakeRenewer();
      final r = repo(connector, renewer);
      await r.connect();
      await pumpEventQueue();
      final bridge = connector.current;
      bridge.event('error', {
        'code': 'rate.limited',
        'message': 'x',
      }, crid: bridge.crid(bridge.last('cert.renew')));
      await pumpEventQueue();
      expect(r.certRenewal!.lastOutcome!.code, 'rate.limited');
      expect(r.linkError, isNull);
      expect(renewer.stored, isEmpty);
      r.dispose();
    });

    test('not due: nothing is sent and no CSR is made', () async {
      final connector = _DueConnector(due: false);
      final renewer = _FakeRenewer();
      final r = repo(connector, renewer);
      await r.connect();
      await pumpEventQueue();
      expect(connector.current.ofType('cert.renew'), isEmpty);
      expect(renewer.csrCalls, 0);
      r.dispose();
    });
  });
}
