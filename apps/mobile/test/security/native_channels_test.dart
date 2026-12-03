import 'dart:async';
import 'dart:convert';

import 'package:agettalk/protocol/endpoint.dart';
import 'package:agettalk/protocol/pairing_http.dart';
import 'package:agettalk/protocol/protocol_exception.dart';
import 'package:agettalk/security/bridge_credential_store.dart';
import 'package:agettalk/security/device_key_store.dart';
import 'package:agettalk/security/native_security_channel.dart';
import 'package:agettalk/security/pairing_transport.dart';
import 'package:agettalk/security/pinned_tls_connector.dart';
import 'package:agettalk/security/security_exception.dart';
import 'package:agettalk/security/spki_pin.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'native_fixtures.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  final calls = <MethodCall>[];

  void onCall(FutureOr<Object?> Function(MethodCall call) handler) {
    messenger.setMockMethodCallHandler(NativeSecurityChannel.methods, (
      call,
    ) async {
      calls.add(call);
      return handler(call);
    });
  }

  setUp(() {
    calls.clear();
    debugDefaultTargetPlatformOverride = TargetPlatform.android;
  });

  tearDown(() {
    debugDefaultTargetPlatformOverride = null;
    messenger.setMockMethodCallHandler(NativeSecurityChannel.methods, null);
    messenger.setMockStreamHandler(NativeSecurityChannel.events, null);
  });

  group('platform support', () {
    test('every other platform fails without calling native code', () async {
      onCall((_) => null);
      for (final platform in TargetPlatform.values) {
        if (platform == TargetPlatform.android ||
            platform == TargetPlatform.iOS) {
          continue;
        }
        debugDefaultTargetPlatformOverride = platform;
        final unsupported = throwsCode(SecurityErrorCodes.unsupportedPlatform);
        await expectLater(
          const NativeDeviceKeyStore().ensureKey(testAlias),
          unsupported,
        );
        await expectLater(
          const NativeBridgeCredentialStore().get(testBridgeId),
          unsupported,
        );
        await expectLater(
          HardwareKeyMtlsConnector.forTest().connectService(
            endpoint: Uri.parse('wss://h:1/v1/ws'),
            serverKeyFingerprint: serverPin,
            deviceKeyAlias: testAlias,
          ),
          unsupported,
        );
      }
      expect(calls, isEmpty);
    });

    test('a missing plugin counts as unsupported', () {
      expect(
        const NativeDeviceKeyStore().createCsr(testAlias),
        throwsCode(SecurityErrorCodes.unsupportedPlatform),
      );
    });

    test('unknown native errors become internal, without their text', () async {
      onCall((_) => throw PlatformException(code: 'x', message: 'secret'));
      try {
        await const NativeDeviceKeyStore().createCsr(testAlias);
        fail('must throw');
      } on BridgeSecurityException catch (e) {
        expect(e.code, SecurityErrorCodes.internal);
        expect(e.toString(), isNot(contains('secret')));
      }
    });
  });

  group('NativeDeviceKeyStore', () {
    const store = NativeDeviceKeyStore();

    test('returns the key and its reported level', () async {
      for (final level in KeySecurityLevel.values) {
        onCall((_) => {'spki': deviceSpki, 'securityLevel': level.wire});
        final key = await store.ensureKey(testAlias);
        expect(key.spkiDer, deviceSpki);
        expect(key.securityLevel, level);
      }
      expect(calls.first.arguments, {'alias': testAlias});
    });

    test('never accepts a software or unknown level', () async {
      for (final level in ['software', 'unknown', 'STRONGBOX', 'hardware']) {
        onCall((_) => {'spki': deviceSpki, 'securityLevel': level});
        await expectLater(
          store.ensureKey(testAlias),
          throwsCode(SecurityErrorCodes.keyNotHardwareBacked),
        );
      }
    });

    test('rejects malformed replies', () async {
      final replies = <Object?>[
        null,
        'ok',
        <Object?>[],
        {'spki': deviceSpki},
        {'spki': deviceSpki, 'securityLevel': 'strongbox', 'extra': 1},
        {'spki': deviceSpki, 'securityLevel': 1},
        {'spki': 'text', 'securityLevel': 'strongbox'},
        {'spki': Uint8List(0), 'securityLevel': 'strongbox'},
        {'spki': Uint8List(91), 'securityLevel': 'strongbox'},
        {
          'spki': Uint8List.sublistView(deviceSpki, 0, 90),
          'securityLevel': 'strongbox',
        },
      ];
      for (final reply in replies) {
        onCall((_) => reply);
        await expectLater(
          store.ensureKey(testAlias),
          throwsCode(SecurityErrorCodes.malformedReply),
          reason: '$reply',
        );
      }
      for (final reply in <Object?>[null, 'x', Uint8List(0), Uint8List(5000)]) {
        onCall((_) => reply);
        await expectLater(
          store.createCsr(testAlias),
          throwsCode(SecurityErrorCodes.malformedReply),
        );
      }
      onCall((_) => true);
      await expectLater(
        store.discardCandidate(testAlias),
        throwsCode(SecurityErrorCodes.malformedReply),
      );
    });
  });

  group('NativeBridgeCredentialStore', () {
    const store = NativeBridgeCredentialStore();
    final good = <String, Object?>{
      'bridgeId': testBridgeId,
      'pin': serverPin,
      'alias': testAlias,
      'deviceId': testDeviceId,
      'serviceEndpoint': 'wss://192.168.0.10:18443/v1/ws',
    };

    test('parses a record; null means not registered', () async {
      onCall((_) => good);
      final c = await store.get(testBridgeId.toUpperCase());
      expect(c!.keyAlias, testAlias);
      expect(calls.single.arguments, {'bridgeId': testBridgeId});
      onCall((_) => null);
      expect(await store.get(testBridgeId), isNull);
    });

    test('rejects records that are malformed or for another bridge', () async {
      const other = '00000000-0000-4000-8000-000000000000';
      final bad = <Object?>[
        false,
        <String, Object?>{},
        {...good, 'bridgeId': other},
        {...good, 'alias': testAlias.replaceAll(testBridgeId, other)},
        {...good, 'pin': 'sha256:short'},
        {...good, 'deviceId': 'x'},
        {...good, 'serviceEndpoint': 'ws://192.168.0.10:18443/v1/ws'},
        {...good, 'serviceEndpoint': 'wss://192.168.0.10/v1/ws'},
        {...good, 'extra': 'x'},
      ];
      for (final reply in bad) {
        onCall((_) => reply);
        await expectLater(
          store.get(testBridgeId),
          throwsCode(SecurityErrorCodes.malformedReply),
          reason: '$reply',
        );
      }
    });
  });

  test('native code always gets the port, even 443', () async {
    for (final host in ['192.168.0.10', '[2001:db8::1]', 'bridge.example']) {
      calls.clear();
      onCall(
        (call) => switch (call.method) {
          'credential.commit' => null,
          'pairing.server_key' || 'ws.connect' => {'serverSpki': serverSpki},
          'ws.close' => null,
          _ => {
            'status': 200,
            'body': utf8.encode('{}'),
            'serverSpki': serverSpki,
          },
        },
      );
      messenger.setMockStreamHandler(
        NativeSecurityChannel.events,
        MockStreamHandler.inline(onListen: (_, _) {}),
      );
      final https = parseEndpoint('t', 'https://$host:443', 'https');
      final wss = parseEndpoint(
        't',
        'wss://$host:443/v1/ws',
        'wss',
        allowPath: true,
      );
      const transport = NativePairingTransport();
      await transport.serverSpki(
        pairingEndpoint: https,
        serverKeyFingerprint: serverPin,
      );
      await transport.submitCsr(
        pairingEndpoint: https,
        serverKeyFingerprint: serverPin,
        request: PairingCsrRequest(
          pairingToken: testToken,
          csrDer: const [0x30],
          deviceName: 'Phone',
          platform: 'android',
          clientCommitment: List.filled(32, 1),
        ),
      );
      await transport.reveal(
        pairingEndpoint: https,
        serverKeyFingerprint: serverPin,
        pairingToken: testToken,
        request: PairingRevealRequest(
          pairingId: testPairingId,
          clientNonce: List.filled(32, 1),
        ),
      );
      await transport.status(
        pairingEndpoint: https,
        serverKeyFingerprint: serverPin,
        pairingId: testPairingId,
        pairingToken: testToken,
      );
      await const NativeBridgeCredentialStore().commit(
        credential: BridgeCredential(
          bridgeId: testBridgeId,
          serverKeyFingerprint: serverPin,
          keyAlias: testAlias,
          deviceId: testDeviceId,
          serviceEndpoint: wss,
        ),
        certificateDer: Uint8List(1),
        caCertDer: Uint8List(1),
      );
      final connection = await HardwareKeyMtlsConnector.forTest()
          .connectService(
            endpoint: wss,
            serverKeyFingerprint: serverPin,
            deviceKeyAlias: testAlias,
          );
      await connection.close();
      final sent = {
        for (final call in calls)
          if (call.arguments case final Map<Object?, Object?> args)
            if (args['endpoint'] ?? args['serviceEndpoint'] case final Object e)
              call.method: e,
      };
      expect(sent, {
        'pairing.server_key': 'https://$host:443',
        'pairing.csr': 'https://$host:443',
        'pairing.reveal': 'https://$host:443',
        'pairing.status': 'https://$host:443',
        'credential.commit': 'wss://$host:443/v1/ws',
        'ws.connect': 'wss://$host:443/v1/ws',
      });
    }
  });

  group('NativePairingTransport', () {
    const transport = NativePairingTransport();
    final endpoint = Uri.parse('https://192.168.0.10:18444');

    Map<String, Object?> reply({
      Object? status = 200,
      Object? body,
      Object? spki,
    }) => {
      'status': status,
      'body': body ?? utf8.encode('{}'),
      'serverSpki': spki ?? serverSpki,
    };

    Future<PairingReply> getStatus() => transport.status(
      pairingEndpoint: endpoint,
      serverKeyFingerprint: serverPin,
      pairingId: testPairingId,
      pairingToken: testToken,
    );

    test('the token is never part of the endpoint', () async {
      onCall((_) => reply());
      await getStatus();
      await transport.submitCsr(
        pairingEndpoint: endpoint,
        serverKeyFingerprint: serverPin,
        request: PairingCsrRequest(
          pairingToken: testToken,
          csrDer: const [0x30],
          deviceName: 'Phone',
          platform: 'android',
          clientCommitment: List.filled(32, 1),
        ),
      );
      await transport.reveal(
        pairingEndpoint: endpoint,
        serverKeyFingerprint: serverPin,
        pairingToken: testToken,
        request: PairingRevealRequest(
          pairingId: testPairingId,
          clientNonce: List.filled(32, 1),
        ),
      );
      final reveal = calls.last.arguments as Map<Object?, Object?>;
      expect(reveal['token'], testToken);
      final revealBody = utf8.decode(reveal['body']! as Uint8List);
      expect(revealBody, isNot(contains(testToken)));
      expect(calls.map((c) => c.method), [
        'pairing.status',
        'pairing.csr',
        'pairing.reveal',
      ]);
      for (final call in calls) {
        final args = call.arguments as Map<Object?, Object?>;
        expect(args['endpoint'], 'https://192.168.0.10:18444');
        expect(args['pin'], serverPin);
      }
    });

    test('the server key reply is checked against the pin', () async {
      Future<Uint8List> getKey() => transport.serverSpki(
        pairingEndpoint: endpoint,
        serverKeyFingerprint: serverPin,
      );
      onCall((_) => {'serverSpki': serverSpki});
      expect(await getKey(), serverSpki);
      expect(calls.single.arguments, {
        'endpoint': 'https://192.168.0.10:18444',
        'pin': serverPin,
      });
      onCall((_) => {'serverSpki': deviceSpki});
      await expectLater(getKey(), throwsCode(SecurityErrorCodes.pinMismatch));
      onCall((_) => {'serverSpki': serverSpki, 'extra': 1});
      await expectLater(
        getKey(),
        throwsCode(SecurityErrorCodes.malformedReply),
      );
    });

    test('a server key that does not match the pin is rejected', () async {
      onCall((_) => reply(spki: deviceSpki));
      await expectLater(
        getStatus(),
        throwsCode(SecurityErrorCodes.pinMismatch),
      );
      onCall((_) => throw PlatformException(code: 'pin.mismatch'));
      await expectLater(
        getStatus(),
        throwsCode(SecurityErrorCodes.pinMismatch),
      );
    });

    test('rejects malformed replies', () async {
      final bad = <Object?>[
        null,
        reply(status: '200'),
        reply(status: 99),
        reply(status: 600),
        reply(body: 'text'),
        reply(body: Uint8List(PairingHttp.maxBodyBytes + 1)),
        reply(spki: Uint8List(0)),
        reply()..['extra'] = 1,
        reply()..remove('serverSpki'),
      ];
      for (final r in bad) {
        onCall((_) => r);
        await expectLater(
          getStatus(),
          throwsCode(SecurityErrorCodes.malformedReply),
        );
      }
      onCall((_) => reply(body: Uint8List.fromList([0xff, 0xfe])));
      await expectLater(getStatus(), throwsA(isA<ProtocolException>()));
    });
  });

  group('HardwareKeyMtlsConnector', () {
    late MockStreamHandlerEventSink sink;
    late HardwareKeyMtlsConnector connector;

    setUp(() {
      connector = HardwareKeyMtlsConnector.forTest();
      messenger.setMockStreamHandler(
        NativeSecurityChannel.events,
        MockStreamHandler.inline(onListen: (_, events) => sink = events),
      );
    });

    Future<PinnedConnection> connect() => connector.connectService(
      endpoint: Uri.parse('wss://192.168.0.10:18443/v1/ws'),
      serverKeyFingerprint: serverPin,
      deviceKeyAlias: testAlias,
    );

    String idOf(MethodCall call) =>
        (call.arguments as Map<Object?, Object?>)['connectionId']! as String;

    Iterable<String> methods() => calls.map((c) => c.method);

    /// 정상 응답. [onConnect] 는 connect 응답 전에 실행된다.
    void acceptConnections({void Function(String id)? onConnect}) {
      onCall((call) {
        if (call.method != 'ws.connect') return null;
        onConnect?.call(idOf(call));
        return {'serverSpki': serverSpki};
      });
    }

    test('delivers early frames and acks only consumed ones', () async {
      acceptConnections(
        onConnect: (id) => sink.success({
          'connectionId': id,
          'type': 'frame',
          'text': 'hello',
        }),
      );
      final connection = await connect();
      expect(connection.verifiedServerKeyFingerprint, serverPin);
      await pumpEventQueue();
      expect(methods(), isNot(contains('ws.ack')));

      final frames = <String>[];
      final sub = connection.incomingFrames.listen(frames.add);
      await pumpEventQueue();
      expect(frames, ['hello']);
      expect(methods().where((m) => m == 'ws.ack'), hasLength(1));

      sub.pause();
      sink.success({
        'connectionId': idOf(calls.first),
        'type': 'frame',
        'text': 'second',
      });
      await pumpEventQueue();
      expect(methods().where((m) => m == 'ws.ack'), hasLength(1));
      sub.resume();
      await pumpEventQueue();
      expect(frames, ['hello', 'second']);
      expect(methods().where((m) => m == 'ws.ack'), hasLength(2));
    });

    test('fails and closes when the reply has the wrong server key', () async {
      for (final reply in <Object?>[
        {'serverSpki': deviceSpki},
        {'serverSpki': 'x'},
        null,
      ]) {
        calls.clear();
        onCall((call) => call.method == 'ws.connect' ? reply : null);
        await expectLater(connect(), throwsA(isA<BridgeSecurityException>()));
        expect(methods(), ['ws.connect', 'ws.close']);
      }
    });

    test('reports connection errors by code', () async {
      onCall(
        (call) => call.method == 'ws.connect'
            ? throw PlatformException(code: 'pin.mismatch')
            : null,
      );
      await expectLater(connect(), throwsCode(SecurityErrorCodes.pinMismatch));
    });

    test('rejects cleartext endpoints and bad pins before native', () async {
      acceptConnections();
      for (final (endpoint, pin) in [
        ('ws://h:1/v1/ws', serverPin),
        ('https://h:1/v1/ws', serverPin),
        ('wss://h:1/v1/ws', 'sha256:short'),
      ]) {
        await expectLater(
          connector.connectService(
            endpoint: Uri.parse(endpoint),
            serverKeyFingerprint: pin,
            deviceKeyAlias: testAlias,
          ),
          throwsCode(SecurityErrorCodes.invalidArgument),
        );
      }
      expect(calls, isEmpty);
    });

    test('abnormal ends are errors; 1000 and local close are not', () async {
      acceptConnections();
      final cases = <(Map<String, Object?>, Matcher?)>[
        ({'type': 'closed', 'code': 1000}, null),
        (
          {'type': 'closed', 'code': 4401},
          isA<PinnedConnectionClosed>().having(
            (e) => e.closeCode,
            'code',
            4401,
          ),
        ),
        (
          {'type': 'failed', 'error': 'ws.backpressure'},
          hasCode(SecurityErrorCodes.wsBackpressure),
        ),
        (
          {'type': 'failed', 'error': 'made-up'},
          hasCode(SecurityErrorCodes.internal),
        ),
      ];
      for (final (event, error) in cases) {
        calls.clear();
        final connection = await connect();
        sink.success({'connectionId': idOf(calls.first), ...event});
        await expectLater(
          connection.incomingFrames,
          emitsInOrder([if (error != null) emitsError(error), emitsDone]),
        );
        expect(() => connection.sendFrame('x'), throwsStateError);
      }
      calls.clear();
      final connection = await connect();
      await connection.close(4000);
      expect((calls.last.arguments as Map<Object?, Object?>)['code'], 4000);
      await expectLater(connection.incomingFrames, emitsDone);
    });

    test('a malformed event fails its connection and closes it', () async {
      acceptConnections();
      final events = <Map<String, Object?>>[
        {'type': 'frame'},
        {'type': 'frame', 'text': 1},
        {'type': 'frame', 'text': 'x', 'extra': 1},
        {'type': 'frame', 'text': '가' * (90 * 1024)}, // 3바이트 × 90Ki > 256 KiB
        {'type': 'closed', 'code': '1000'},
        {'type': 'closed', 'code': 99},
        {'type': 'failed', 'error': null},
        {'type': 'open'},
        {},
      ];
      for (final event in events) {
        calls.clear();
        final connection = await connect();
        sink.success({'connectionId': idOf(calls.first), ...event});
        await expectLater(
          connection.incomingFrames,
          emitsInOrder([
            emitsError(hasCode(SecurityErrorCodes.malformedReply)),
            emitsDone,
          ]),
        );
        await pumpEventQueue();
        expect(methods(), contains('ws.close'));
      }
    });

    test('an event without a connection id fails every connection', () async {
      acceptConnections();
      final a = await connect();
      final b = await connect();
      sink.success('garbage');
      for (final c in [a, b]) {
        await expectLater(
          c.incomingFrames,
          emitsThrough(emitsError(hasCode(SecurityErrorCodes.malformedReply))),
        );
      }
    });

    test('outgoing frames are bounded; a send failure ends it', () async {
      final sends = <Completer<void>>[];
      onCall((call) {
        switch (call.method) {
          case 'ws.connect':
            return {'serverSpki': serverSpki};
          case 'ws.send':
            sends.add(Completer<void>());
            return sends.last.future;
        }
        return null;
      });
      final connection = await connect();
      final big = 'x' * (256 * 1024);
      expect(
        () => connection.sendFrame('${big}x'),
        throwsA(isA<ProtocolException>()),
      );
      for (var i = 0; i < 4; i++) {
        connection.sendFrame(big);
      }
      expect(
        () => connection.sendFrame('x'),
        throwsA(hasCode(SecurityErrorCodes.busy)),
      );
      await pumpEventQueue();
      sends.first.completeError(PlatformException(code: 'ws.closed'));
      await expectLater(
        connection.incomingFrames,
        emitsInOrder([
          emitsError(hasCode(SecurityErrorCodes.wsClosed)),
          emitsDone,
        ]),
      );
      for (final s in sends.skip(1)) {
        s.complete();
      }
    });
  });

  test('fixtures are consistent', () {
    expect(SpkiPin.fingerprintOfSpki(serverSpki), serverPin);
  });
}
