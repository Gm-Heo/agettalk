import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:agettalk/protocol/pairing_http.dart';
import 'package:agettalk/protocol/protocol_exception.dart';
import 'package:agettalk/protocol/qr_pairing.dart';
import 'package:agettalk/security/bridge_credential_store.dart';
import 'package:agettalk/security/device_key_store.dart';
import 'package:agettalk/security/pairing_flow.dart';
import 'package:agettalk/security/pairing_handshake.dart';
import 'package:agettalk/security/pairing_token_registry.dart';
import 'package:agettalk/security/pairing_transport.dart';
import 'package:agettalk/security/sas.dart';
import 'package:agettalk/security/security_exception.dart';
import 'package:flutter_test/flutter_test.dart';

import 'native_fixtures.dart';

class _Keys implements DeviceKeyStore {
  final created = <String>[];
  final discarded = <String>[];
  Object? ensureError;

  @override
  Future<DeviceKey> ensureKey(String alias) async {
    created.add(alias);
    if (ensureError case final Object e) throw e;
    return DeviceKey(
      spkiDer: deviceSpki,
      securityLevel: KeySecurityLevel.trustedEnvironment,
    );
  }

  @override
  Future<Uint8List> createCsr(String alias) async =>
      Uint8List.fromList([0x30, 0]);

  @override
  Future<void> discardCandidate(String alias) async => discarded.add(alias);
}

class _Credentials implements BridgeCredentialStore {
  BridgeCredential? existing;
  Object? commitError;
  final committed = <BridgeCredential>[];
  int gets = 0;

  /// 네이티브 조회가 시작되는 순간 실행한다.
  void Function()? onGet;

  @override
  Future<BridgeCredential?> get(String bridgeId) async {
    gets++;
    onGet?.call();
    return existing;
  }

  @override
  Future<void> commit({
    required BridgeCredential credential,
    required Uint8List certificateDer,
    required Uint8List caCertDer,
  }) async {
    if (commitError case final Object e) throw e;
    committed.add(credential);
  }

  @override
  Future<void> delete(String bridgeId) => throw UnimplementedError();
}

/// 응답을 바꾸거나 붙잡아 둘 수 있는 서버. 응답이 [PairingReply] 가 아니면 던진다.
class _Transport implements PairingTransport {
  Object csr = _csrReply();
  Object revealReply = _pending();

  /// 서버 키 확인 연결의 결과. [PairingReply] 가 아니면 던진다.
  Object keyReply = _pending();

  /// 있으면 CSR 응답을 요청을 보고 만든다.
  PairingReply Function(PairingCsrRequest request)? csrFn;

  /// 순서대로 쓰고 마지막 값은 반복한다.
  List<Object> statuses = [_approved()];

  /// 이름이 있는 호출은 이 future 가 끝날 때까지 응답하지 않는다.
  final held = <String, Completer<void>>{};
  final calls = <String>[];
  PairingCsrRequest? request;
  PairingRevealRequest? revealed;

  int count(String call) => calls.where((c) => c == call).length;

  Future<PairingReply> _answer(String call, Object Function() reply) async {
    calls.add(call);
    await held[call]?.future;
    final r = reply();
    if (r is PairingReply) return r;
    throw r;
  }

  @override
  Future<Uint8List> serverSpki({
    required Uri pairingEndpoint,
    required String serverKeyFingerprint,
  }) async => (await _answer('key', () => keyReply)).serverSpkiDer;

  @override
  Future<PairingReply> submitCsr({
    required Uri pairingEndpoint,
    required String serverKeyFingerprint,
    required PairingCsrRequest request,
  }) {
    this.request = request;
    return _answer('csr', () => csrFn?.call(request) ?? csr);
  }

  @override
  Future<PairingReply> reveal({
    required Uri pairingEndpoint,
    required String serverKeyFingerprint,
    required String pairingToken,
    required PairingRevealRequest request,
  }) {
    expect(pairingToken, testToken);
    expect(request.pairingId, testPairingId);
    revealed = request;
    return _answer('reveal', () => revealReply);
  }

  @override
  Future<PairingReply> status({
    required Uri pairingEndpoint,
    required String serverKeyFingerprint,
    required String pairingId,
    required String pairingToken,
  }) {
    expect(pairingId, testPairingId);
    return _answer(
      'status',
      () => statuses.length > 1 ? statuses.removeAt(0) : statuses.single,
    );
  }
}

String _b64(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

PairingReply _reply(int status, Object body, {Uint8List? spki}) => PairingReply(
  status: status,
  body: jsonEncode(body),
  serverSpkiDer: spki ?? serverSpki,
);

final _serverNonce = List.filled(32, 2);

PairingReply _csrReply({
  Map<String, Object?> extra = const {},
  Uint8List? spki,
}) => _reply(200, {
  'pairingId': testPairingId,
  'serverNonce': _b64(_serverNonce),
  ...extra,
}, spki: spki);

PairingReply _pending() => _reply(200, {'status': 'pending_approval'});

PairingReply _rejected() => _reply(200, {'status': 'rejected'});

PairingReply _approved() => _reply(200, {
  'status': 'approved',
  'deviceId': testDeviceId,
  'certificateDer': base64.encode([1]),
  'caCertDer': base64.encode([2]),
  'serviceEndpoint': 'wss://192.168.0.10:18443/v1/ws',
  'permissions': ['room.read'],
});

const _netFailure = BridgeSecurityException(SecurityErrorCodes.netFailure);
const _cancelled = SecurityErrorCodes.pairingCancelled;

/// 같은 토큰 목록을 쓰는 다른 흐름 한 벌.
typedef _Rig = ({
  PairingFlow flow,
  _Transport transport,
  _Keys keys,
  _Credentials credentials,
});

/// PC 가 계산하는 코드.
String _codeFor(List<int> clientNonce, [List<int>? serverNonce]) => Sas.compute(
  bridgeId: testBridgeId,
  serverSpkiDer: serverSpki,
  deviceSpkiDer: deviceSpki,
  clientNonce: clientNonce,
  serverNonce: serverNonce ?? _serverNonce,
);

String _wrong(String code) => code == '000000' ? '000001' : '000000';

void main() {
  late _Keys keys;
  late _Credentials credentials;
  late _Transport transport;
  late PairingFlow flow;
  late PairingTokenRegistry registry;
  late List<PairingStep> steps;
  late DateTime Function() clock;

  void reset() {
    keys = _Keys();
    credentials = _Credentials();
    transport = _Transport();
    steps = [];
    clock = DateTime.now;
    // 시도마다 새 목록을 쓴다. 같은 QR 을 여러 번 쓰는 테스트가 서로 막지 않게 한다.
    registry = PairingTokenRegistry();
    flow = PairingFlow(
      keys: keys,
      transport: transport,
      credentials: credentials,
      pollInterval: Duration.zero,
      now: () => clock(),
      registry: registry,
    );
  }

  setUp(() {
    PairingTokenRegistry.shared.clear();
    reset();
  });
  tearDown(PairingTokenRegistry.shared.clear);

  String pcCode() => _codeFor(transport.revealed!.clientNonce);

  /// 기본값은 코드 입력 단계에서 바로 맞는 코드를 입력한다.
  Future<PairingResult> run({
    String? qr,
    String name = 'Phone',
    bool match = true,
    void Function(PairingStep step)? onStep,
  }) => flow.run(
    QrPairingPayload.parse(qr ?? qrJson()),
    deviceName: name,
    onStep: (step) {
      steps.add(step);
      onStep?.call(step);
      if (match && step == PairingStep.confirming) {
        flow.submitCode(pcCode());
      }
    },
  );

  /// 실행하고 실패 예외를 돌려준다. 미처리 오류가 되지 않도록 바로 구독한다.
  Future<Object?> start({
    String? qr,
    bool match = false,
    void Function(PairingStep step)? onStep,
  }) => run(
    qr: qr,
    match: match,
    onStep: onStep,
  ).then<Object?>((_) => null, onError: (Object e) => e);

  void expectNothingStored({bool keyCreated = true}) {
    expect(credentials.committed, isEmpty);
    expect(keys.created, hasLength(keyCreated ? 1 : 0));
    expect(keys.discarded, keys.created);
    expect(steps, isNot(contains(PairingStep.storing)));
  }

  /// 끝난 시도는 붙잡아 둔 응답(늦은 승인 포함)이 와도, 맞는 코드를 넣어도 저장하지 않는다.
  Future<void> expectStaysEnded() async {
    transport.statuses = [_approved()];
    final polls = transport.count('status');
    for (final c in transport.held.values) {
      if (!c.isCompleted) c.complete();
    }
    await pumpEventQueue();
    if (transport.revealed != null) {
      expect(flow.submitCode(pcCode()), CodeCheck.notAccepted);
    }
    await pumpEventQueue();
    expect(transport.count('status'), polls);
    expectNothingStored();
  }

  group('handshake', () {
    test('a full run stores after a match and an approval', () async {
      transport.statuses = [_pending(), _netFailure, _pending(), _approved()];
      final result = await run();
      expect(steps, PairingStep.values);
      expect(transport.calls, [
        'key',
        'csr',
        'reveal',
        ...List.filled(4, 'status'),
      ]);
      expect(flow.confirmedCode, pcCode());
      final stored = credentials.committed.single;
      expect(stored, same(result.credential));
      expect(stored.bridgeId, testBridgeId);
      expect(stored.serverKeyFingerprint, serverPin);
      expect(stored.displayName, 'Home PC', reason: 'the QR serverName is kept');
      expect(stored.keyAlias, keys.created.single);
      expect(stored.deviceId, testDeviceId);
      expect(stored.keyAlias, startsWith('agettalk.device.$testBridgeId.'));
      expect(keys.discarded, isEmpty);
      expect(result.securityLevel, KeySecurityLevel.trustedEnvironment);
    });

    test('the CSR carries the commitment but not the nonce', () async {
      await run();
      final nonce = transport.revealed!.clientNonce;
      final request = transport.request!;
      expect(
        request.clientCommitment,
        PairingCommitment.compute(
          bridgeId: testBridgeId,
          serverSpkiDer: serverSpki,
          deviceSpkiDer: deviceSpki,
          clientNonce: nonce,
        ),
      );
      expect(request.toJson(), isNot(contains('clientNonce')));
      expect(request.encode(), isNot(contains(_b64(nonce))));
      expect(request.toString(), isNot(contains(_b64(nonce))));
    });

    test('the nonce is revealed only after serverNonce arrives', () async {
      transport.held['csr'] = Completer();
      final done = start(match: true);
      await pumpEventQueue();
      expect(transport.calls, ['key', 'csr']);
      expect(transport.revealed, isNull);
      transport.held['csr']!.complete();
      expect(await done, isNull);
      expect(transport.calls.take(3), ['key', 'csr', 'reveal']);
    });

    test('an invalid CSR response never triggers a reveal', () async {
      final replies = [
        _csrReply(extra: {'serverNonce': _b64(List.filled(31, 2))}),
        _csrReply(extra: {'serverNonce': '${'A' * 42}B'}), // 비정규형
        _csrReply(extra: {'serverNonce': null}),
        _csrReply(extra: {'pairingId': 'x'}),
        _csrReply(extra: {'status': 'approved'}),
        _csrReply(extra: {'status': 'pending_approval'}),
        _approved(),
        _pending(),
      ];
      for (final reply in replies) {
        reset();
        transport.csr = reply;
        expect(await start(), isA<ProtocolException>(), reason: reply.body);
        expect(transport.calls, ['key', 'csr']);
        expectNothingStored();
      }
    });

    test('replies from a different server key stop the attempt', () async {
      transport.csr = _csrReply(spki: fakeSpki(9));
      expect(await start(), hasCode(SecurityErrorCodes.pinMismatch));
      expect(transport.revealed, isNull);
      expectNothingStored();

      reset();
      transport.revealReply = _reply(200, {
        'status': 'pending_approval',
      }, spki: fakeSpki(9));
      expect(await start(), hasCode(SecurityErrorCodes.pinMismatch));
      expect(transport.count('status'), 0);
      expectNothingStored();
    });

    test('only pending_approval is accepted as a reveal response', () async {
      final replies = [
        _approved(),
        _rejected(),
        _reply(200, {'status': 'awaiting_reveal'}),
        _reply(200, {'status': 'pending_approval', 'extra': 1}),
        _reply(200, <String, Object?>{}),
      ];
      for (final reply in replies) {
        reset();
        transport.revealReply = reply;
        expect(await start(), isA<ProtocolException>(), reason: reply.body);
        expect(transport.calls, ['key', 'csr', 'reveal']);
        expect(steps, isNot(contains(PairingStep.confirming)));
        expectNothingStored();
      }
    });

    test('awaiting_reveal after our reveal is a failure', () async {
      transport.statuses = [
        _reply(200, {'status': 'awaiting_reveal'}),
        _approved(),
      ];
      expect(await start(match: true), isA<ProtocolException>());
      expect(transport.count('status'), 1);
      expectNothingStored();
    });

    test('a reveal that fails is not retried', () async {
      transport.revealReply = _netFailure;
      expect(await start(), hasCode(SecurityErrorCodes.netFailure));
      expect(transport.calls, ['key', 'csr', 'reveal']);
      expect(flow.mayBeRegisteredOnPc, isTrue);
      expectNothingStored();
    });

    test('three attempts use distinct aliases and nonces; a flow is single-use', () async {
      final aliases = <String>{};
      final nonces = <String>{};
      for (var i = 0; i < 3; i++) {
        reset();
        await run();
        aliases.addAll(keys.created);
        nonces.add(_b64(transport.revealed!.clientNonce));
      }
      expect(aliases, hasLength(3));
      expect(nonces, hasLength(3));
      await expectLater(run(), throwsStateError);
    });

    test('PairingHandshake enforces its order and single use', () {
      PairingHandshake make() => PairingHandshake(
        bridgeId: testBridgeId,
        serverSpkiDer: serverSpki,
        deviceSpkiDer: deviceSpki,
      );
      final response = PairingCsrResponse(
        pairingId: testPairingId,
        serverNonce: _serverNonce,
      );
      final h = make();
      expect(h.takeReveal, throwsStateError);
      expect(() => h.matches('000000'), throwsStateError);
      h.fixServerNonce(response);
      expect(() => h.matches('000000'), throwsStateError);
      for (final other in [
        response,
        PairingCsrResponse(
          pairingId: testPairingId,
          serverNonce: List.filled(32, 3),
        ),
        PairingCsrResponse(pairingId: testDeviceId, serverNonce: _serverNonce),
      ]) {
        expect(() => h.fixServerNonce(other), throwsStateError);
      }
      final reveal = h.takeReveal();
      expect(reveal.pairingId, testPairingId);
      expect(h.takeReveal, throwsStateError);
      expect(h.matches(_codeFor(reveal.clientNonce)), isTrue);
    });
  });

  group('serverNonce grinding (ADR-0006)', () {
    test('the serverNonce is fixed before the reveal, and the code uses it', () async {
      // 가짜 서버는 commitment 만 보고 serverNonce 를 고른다 (여기서는 commitment 를 뒤집은 값).
      // 그 시점에 폰은 clientNonce 를 아직 보내지 않았다.
      Object? revealedWhenChosen = 'not checked';
      List<int>? chosen;
      transport.csrFn = (request) {
        revealedWhenChosen = transport.revealed;
        chosen = request.clientCommitment.reversed.toList();
        return _reply(200, {
          'pairingId': testPairingId,
          'serverNonce': _b64(chosen!),
        });
      };
      final done = start();
      await pumpEventQueue();
      expect(revealedWhenChosen, isNull);
      final fixed = chosen!;

      // 폰은 그 값을 고정한 채 공개했다: 공개된 nonce 는 commitment 와 맞는다.
      final nonce = transport.revealed!.clientNonce;
      expect(
        transport.request!.clientCommitment,
        PairingCommitment.compute(
          bridgeId: testBridgeId,
          serverSpkiDer: serverSpki,
          deviceSpkiDer: deviceSpki,
          clientNonce: nonce,
        ),
      );
      // 코드는 정확히 그 serverNonce 로 계산한 값이다. 다른 serverNonce 로 계산한 값은 받지 않는다.
      var other = List.filled(32, 9);
      for (var i = 10; _codeFor(nonce, other) == _codeFor(nonce, fixed); i++) {
        other = List.filled(32, i);
      }
      expect(flow.submitCode(_codeFor(nonce, other)), CodeCheck.wrong);
      expect(flow.confirmedCode, isNull);
      expect(flow.submitCode(_codeFor(nonce, fixed)), CodeCheck.matched);
      expect(await done, isNull);
      expect(flow.confirmedCode, _codeFor(nonce, fixed));
      expect(transport.calls.take(3), ['key', 'csr', 'reveal']);
    });

    test('only the code for the CSR response serverNonce is accepted', () async {
      // 서버가 공개 뒤에 다른 serverNonce 로 계산한 코드를 보여 줘도 폰은 받지 않는다.
      final done = start();
      await pumpEventQueue();
      final nonce = transport.revealed!.clientNonce;
      final fixedCode = _codeFor(nonce);
      var later = List.filled(32, 7);
      if (_codeFor(nonce, later) == fixedCode) later = List.filled(32, 8);
      expect(flow.submitCode(_codeFor(nonce, later)), CodeCheck.wrong);
      expect(flow.submitCode(fixedCode), CodeCheck.matched);
      expect(await done, isNull);
    });

    test('a new serverNonce after the reveal is rejected', () async {
      final late = {'serverNonce': _b64(List.filled(32, 7))};
      transport.revealReply = _reply(200, {
        'status': 'pending_approval',
        ...late,
      });
      expect(await start(), isA<ProtocolException>());
      expectNothingStored();

      reset();
      transport.statuses = [
        _reply(200, {'status': 'pending_approval', ...late}),
      ];
      expect(await start(match: true), isA<ProtocolException>());
      expectNothingStored();
    });
  });

  group('match and approval', () {
    test('an approval without a match is never stored', () async {
      final done = start();
      await pumpEventQueue();
      // 승인은 이미 받았고 폴링도 끝났다.
      expect(transport.count('status'), 1);
      expect(credentials.committed, isEmpty);
      expect(flow.confirmedCode, isNull);
      flow.cancel();
      expect(await done, hasCode(_cancelled));
      expect(flow.mayBeRegisteredOnPc, isTrue);
      await expectStaysEnded();
    });

    test('a match without an approval is never stored', () async {
      transport.statuses = [_pending()];
      final done = start(match: true);
      await pumpEventQueue();
      expect(flow.confirmedCode, pcCode());
      expect(transport.count('status'), greaterThan(1));
      expect(credentials.committed, isEmpty);
      flow.cancel();
      expect(await done, hasCode(_cancelled));
      await expectStaysEnded();
    });

    test('an approval before the match is stored once it matches', () async {
      final done = start();
      await pumpEventQueue();
      expect(transport.count('status'), 1);
      expect(flow.submitCode(_wrong(pcCode())), CodeCheck.wrong);
      await pumpEventQueue();
      expect(credentials.committed, isEmpty);
      expect(flow.submitCode(pcCode()), CodeCheck.matched);
      expect(flow.submitCode(pcCode()), CodeCheck.notAccepted);
      expect(await done, isNull);
      expect(credentials.committed, hasLength(1));
      expect(keys.discarded, isEmpty);
    });

    test('codes must be exact, and three wrong ones end the attempt', () async {
      for (final approvedFirst in [true, false]) {
        reset();
        transport.statuses = [approvedFirst ? _approved() : _pending()];
        final done = start();
        await pumpEventQueue();
        final code = pcCode();
        final fullWidth = String.fromCharCodes(
          code.codeUnits.map((c) => c - 0x30 + 0xff10),
        );
        final wrong = approvedFirst
            ? ['', ' $code', fullWidth]
            : [code.substring(1), '$code\n', _wrong(code)];
        for (final (i, input) in wrong.indexed) {
          expect(flow.submitCode(input), CodeCheck.wrong);
          expect(flow.codeAttemptsLeft, 2 - i);
        }
        expect(flow.confirmedCode, isNull);
        expect(await done, hasCode(SecurityErrorCodes.pairingCodeMismatch));
        expect(flow.mayBeRegisteredOnPc, isTrue);
        await expectStaysEnded();
      }
    });

    test('codes are not accepted before the reveal is confirmed', () async {
      expect(flow.submitCode('000000'), CodeCheck.notAccepted);
      transport.held['reveal'] = Completer();
      final done = start();
      await pumpEventQueue();
      expect(flow.submitCode(pcCode()), CodeCheck.notAccepted);
      expect(flow.codeAttemptsLeft, 3);
      flow.cancel();
      expect(await done, hasCode(_cancelled));
      await expectStaysEnded();
    });

    test('a rejection ends the attempt while the code is typed', () async {
      transport.statuses = [_pending(), _rejected()];
      expect(await start(), hasCode(SecurityErrorCodes.pairingRejected));
      expect(flow.mayBeRegisteredOnPc, isFalse);
      await expectStaysEnded();
    });
  });

  group('cancel and expiry', () {
    test('cancelling before the run creates nothing', () async {
      flow.cancel();
      expect(await start(), hasCode(_cancelled));
      expect(transport.calls, isEmpty);
      expectNothingStored(keyCreated: false);
    });

    test('cancelling works at every step before storing', () async {
      final expected = {
        PairingStep.preparingKey: <String>[],
        PairingStep.connecting: ['key'],
        PairingStep.confirming: ['key', 'csr', 'reveal'],
      };
      for (final MapEntry(key: at, value: calls) in expected.entries) {
        reset();
        final error = await start(
          onStep: (step) {
            if (step == at) flow.cancel();
          },
        );
        expect(error, hasCode(_cancelled), reason: '$at');
        expect(transport.calls, calls);
        expect(flow.mayBeRegisteredOnPc, calls.contains('csr'));
        await expectStaysEnded();
      }
    });

    test('cancelling does not wait for a pending request', () async {
      for (final call in ['key', 'csr', 'reveal', 'status']) {
        for (final match in [false, true]) {
          reset();
          transport.held[call] = Completer();
          final done = start(match: match);
          await pumpEventQueue();
          expect(transport.calls.last, call);
          flow.cancel();
          expect(await done, hasCode(_cancelled), reason: call);
          // 늦은 응답(승인 포함)이 와도 다음 단계로 가지 않는다.
          final made = [...transport.calls];
          await expectStaysEnded();
          expect(transport.calls, made);
        }
      }
    });

    test('cancelling has no effect once storing has started', () async {
      final error = await start(
        match: true,
        onStep: (step) {
          if (step == PairingStep.storing) flow.cancel();
        },
      );
      expect(error, isNull);
      expect(credentials.committed, hasLength(1));
      expect(keys.discarded, isEmpty);
    });

    test('expiry ends the attempt without any user action', () async {
      for (final match in [false, true]) {
        reset();
        // 일치했으면 승인이, 일치하지 않았으면 코드가 오지 않는다.
        transport.statuses = [match ? _pending() : _approved()];
        final error = await start(
          match: match,
          qr: qrJson(
            expiresAt: DateTime.now().add(const Duration(milliseconds: 400)),
          ),
        );
        expect(error, hasCode(SecurityErrorCodes.pairingExpired));
        expect(steps.last, PairingStep.confirming);
        await expectStaysEnded();
      }
    });

    test(
      'a code or approval after expiry is refused if the timer is late',
      () async {
        DateTime later() => DateTime.now().add(const Duration(minutes: 5));

        final waitingForCode = start();
        await pumpEventQueue();
        clock = later;
        expect(flow.submitCode(pcCode()), CodeCheck.notAccepted);
        expect(
          await waitingForCode,
          hasCode(SecurityErrorCodes.pairingExpired),
        );
        await expectStaysEnded();

        reset();
        transport.held['status'] = Completer();
        final waitingForApproval = start(match: true);
        await pumpEventQueue();
        clock = later;
        transport.held['status']!.complete();
        expect(
          await waitingForApproval,
          hasCode(SecurityErrorCodes.pairingExpired),
        );
        expect(flow.mayBeRegisteredOnPc, isTrue);
        await expectStaysEnded();
      },
    );
  });

  group('failures', () {
    test('a pin mismatch stops before the token or nonce is sent', () async {
      transport.csr = const BridgeSecurityException(
        SecurityErrorCodes.pinMismatch,
      );
      expect(await start(), hasCode(SecurityErrorCodes.pinMismatch));
      expect(transport.revealed, isNull);
      expect(flow.tokenUsed, isTrue);
      expect(flow.mayBeRegisteredOnPc, isFalse);
      expectNothingStored();
    });

    test('a pin mismatch while polling stops at once', () async {
      transport.statuses = [
        _pending(),
        const BridgeSecurityException(SecurityErrorCodes.pinMismatch),
        _approved(),
      ];
      expect(await start(match: true), hasCode(SecurityErrorCodes.pinMismatch));
      expect(transport.count('status'), 2);
      expect(flow.mayBeRegisteredOnPc, isTrue);
      expectNothingStored();
    });

    test('a known bridge with another pin is refused up front', () async {
      credentials.existing = BridgeCredential(
        bridgeId: testBridgeId,
        serverKeyFingerprint: 'sha256:${'A' * 43}',
        keyAlias: testAlias,
        deviceId: testDeviceId,
        serviceEndpoint: Uri.parse('wss://h:1/v1/ws'),
      );
      expect(await start(), hasCode(SecurityErrorCodes.credentialPinConflict));
      expect(transport.calls, isEmpty);
      expect(flow.tokenUsed, isFalse);
      expectNothingStored(keyCreated: false);
    });

    test('a software-backed key stops before any connection', () async {
      keys.ensureError = const BridgeSecurityException(
        SecurityErrorCodes.keyNotHardwareBacked,
      );
      expect(await start(), hasCode(SecurityErrorCodes.keyNotHardwareBacked));
      expect(transport.calls, isEmpty);
      expect(flow.tokenUsed, isFalse);
      expectNothingStored();
    });

    test('expired codes and bad names stop before any key is made', () async {
      final past = DateTime.now().subtract(const Duration(seconds: 1));
      await expectLater(
        run(qr: qrJson(expiresAt: past)),
        throwsCode(SecurityErrorCodes.pairingExpired),
      );
      for (final name in ['', '  ', 'a\u0000b', 'Phone \u{1F600}']) {
        reset();
        await expectLater(
          run(name: name),
          throwsCode(SecurityErrorCodes.invalidArgument),
        );
      }
      expectNothingStored(keyCreated: false);
    });

    test('server errors keep their code at every request', () async {
      final cases = {
        (401, 'pairing.already_used'): PairingErrorCodes.alreadyUsed,
        (401, 'pairing.commitment_mismatch'):
            PairingErrorCodes.commitmentMismatch,
        (410, 'pairing.locked_out'): PairingErrorCodes.lockedOut,
        (500, 'internal'): SecurityErrorCodes.pairingServerError,
        (503, 'emergency.locked'): PairingErrorCodes.emergencyLocked,
        // 긴급 차단이 아닌 503 을 긴급 차단으로 표시하지 않는다.
        (503, 'other'): SecurityErrorCodes.pairingServerError,
        (307, 'unknown'): SecurityErrorCodes.pairingServerError,
      };
      for (final MapEntry(key: (status, body), value: code) in cases.entries) {
        final reply = _reply(status, {'error': body});
        for (final call in ['csr', 'reveal', 'status']) {
          reset();
          switch (call) {
            case 'csr':
              transport.csr = reply;
            case 'reveal':
              transport.revealReply = reply;
            default:
              transport.statuses = [reply];
          }
          expect(await start(match: true), hasCode(code));
          expect(transport.calls.last, call);
          expect(flow.mayBeRegisteredOnPc, call != 'csr');
          expectNothingStored();
        }
      }
    });

    test(
      'an unclear CSR result is not retried and warns about the PC',
      () async {
        transport.csr = _netFailure;
        expect(await start(), hasCode(SecurityErrorCodes.netFailure));
        expect(transport.calls, ['key', 'csr']);
        expect(flow.tokenUsed, isTrue);
        expect(flow.mayBeRegisteredOnPc, isTrue);
        expectNothingStored();
      },
    );

    test('an incomplete approval is a failure', () async {
      transport.statuses = [
        _reply(200, {'status': 'approved', 'deviceId': testDeviceId}),
      ];
      expect(await start(match: true), isA<ProtocolException>());
      expect(flow.mayBeRegisteredOnPc, isTrue);
      expectNothingStored();
    });

    test('a certificate refused by native code is a failure', () async {
      credentials.commitError = const BridgeSecurityException(
        SecurityErrorCodes.certKeyMismatch,
      );
      expect(
        await start(match: true),
        hasCode(SecurityErrorCodes.certKeyMismatch),
      );
      expect(credentials.committed, isEmpty);
      expect(keys.discarded, keys.created);
      expect(flow.mayBeRegisteredOnPc, isTrue);
    });
  });

  group('timeouts (pairing.timeout)', () {
    final timeout = _reply(408, {'error': PairingErrorCodes.timeout});

    test('a reveal timeout ends the attempt, is not resent, and warns', () async {
      transport.revealReply = timeout;
      expect(await start(), hasCode(PairingErrorCodes.timeout));
      expect(transport.calls, ['key', 'csr', 'reveal']);
      expect(flow.mayBeRegisteredOnPc, isTrue);
      expectNothingStored();
    });

    test('a CSR timeout ends the attempt and still warns about the PC', () async {
      transport.csr = timeout;
      expect(await start(), hasCode(PairingErrorCodes.timeout));
      expect(transport.calls, ['key', 'csr']);
      expect(flow.tokenUsed, isTrue);
      expect(flow.mayBeRegisteredOnPc, isTrue);
      expectNothingStored();
    });

    test('one status timeout is skipped; nothing is resent', () async {
      transport.statuses = [timeout, _approved()];
      expect(await start(match: true), isNull);
      expect(transport.calls, [
        'key',
        'csr',
        'reveal',
        'status',
        'status',
      ]);
      expect(credentials.committed, hasLength(1));
    });

    test('status timeouts that are not in a row are skipped', () async {
      transport.statuses = [timeout, _pending(), timeout, _approved()];
      expect(await start(match: true), isNull);
      expect(transport.count('status'), 4);
      expect(transport.count('csr'), 1);
      expect(transport.count('reveal'), 1);
    });

    test('two status timeouts in a row end the attempt', () async {
      transport.statuses = [timeout, timeout, _approved()];
      expect(await start(match: true), hasCode(PairingErrorCodes.timeout));
      expect(transport.calls.where((c) => c != 'status'), [
        'key',
        'csr',
        'reveal',
      ]);
      expect(transport.count('status'), 2);
      expect(flow.mayBeRegisteredOnPc, isTrue);
      expectNothingStored();
    });

    test('a 408 that is not pairing.timeout is not skipped', () async {
      transport.statuses = [_reply(408, {'error': 'pairing.closed'})];
      expect(await start(match: true), hasCode(PairingErrorCodes.closed));
      expect(transport.count('status'), 1);
      reset();
      transport.statuses = [
        PairingReply(status: 408, body: 'not json', serverSpkiDer: serverSpki),
      ];
      expect(
        await start(match: true),
        hasCode(SecurityErrorCodes.pairingServerError),
      );
      expect(transport.count('status'), 1);
    });

    test('skipped status timeouts still end at the expiry', () async {
      // 408 이 번갈아 오면 끝나지 않지만 만료 타이머가 시도를 끝낸다.
      transport.statuses = [timeout, _pending()];
      final error = await start(
        match: true,
        qr: qrJson(
          expiresAt: DateTime.now().add(const Duration(milliseconds: 300)),
        ),
      );
      expect(error, hasCode(SecurityErrorCodes.pairingExpired));
      expectNothingStored();
    });
  });

  group('one attempt per token', () {
    /// 다른 기기에서 같은 QR 을 시도하는 흐름. 목록만 공유한다.
    _Rig another(PairingTokenRegistry shared) {
      final t = _Transport();
      final k = _Keys();
      final c = _Credentials();
      return (
        flow: PairingFlow(
          keys: k,
          transport: t,
          credentials: c,
          pollInterval: Duration.zero,
          registry: shared,
        ),
        transport: t,
        keys: k,
        credentials: c,
      );
    }

    Future<Object?> attempt(
      _Rig f, {
      bool match = true,
    }) => f.flow
        .run(
          QrPairingPayload.parse(qrJson()),
          deviceName: 'Phone',
          onStep: (step) {
            if (match && step == PairingStep.confirming) {
              f.flow.submitCode(
                _codeFor(f.transport.revealed!.clientNonce),
              );
            }
          },
        )
        .then<Object?>((_) => null, onError: (Object e) => e);

    void expectNoCalls(_Rig f) {
      expect(f.transport.calls, isEmpty);
      expect(f.keys.created, isEmpty);
      expect(f.credentials.gets, 0);
      expect(f.credentials.committed, isEmpty);
      expect(f.flow.tokenUsed, isFalse);
      expect(f.flow.mayBeRegisteredOnPc, isFalse);
    }

    test('the token is claimed before the first native call', () async {
      var seen = -1;
      credentials.onGet = () => seen = registry.length;
      await run();
      expect(credentials.gets, 1);
      expect(seen, 1);
    });

    test('a second flow with the same QR is refused before any call', () async {
      await run();
      final second = another(registry);
      expect(
        await attempt(second),
        hasCode(SecurityErrorCodes.pairingTokenReused),
      );
      expectNoCalls(second);
    });

    test('the QR stays used however the first attempt ended', () async {
      final endings = <String, void Function()>{
        'reveal fails': () => transport.revealReply = _netFailure,
        'CSR fails': () => transport.csr = _netFailure,
        'pin mismatch at CSR': () => transport.csr =
            const BridgeSecurityException(SecurityErrorCodes.pinMismatch),
        'CSR rejected': () =>
            transport.csr = _reply(401, {'error': 'pairing.unauthorized'}),
        'rejected on the PC': () => transport.statuses = [_rejected()],
      };
      for (final MapEntry(key: name, value: arrange) in endings.entries) {
        reset();
        arrange();
        expect(await start(match: true), isNotNull, reason: name);
        expect(transport.count('csr'), 1, reason: name);
        final second = another(registry);
        expect(
          await attempt(second),
          hasCode(SecurityErrorCodes.pairingTokenReused),
          reason: name,
        );
        expectNoCalls(second);
      }
    });

    test('cancelling after the CSR does not give the token back', () async {
      final error = await start(
        onStep: (step) {
          if (step == PairingStep.confirming) flow.cancel();
        },
      );
      expect(error, hasCode(_cancelled));
      final second = another(registry);
      expect(
        await attempt(second),
        hasCode(SecurityErrorCodes.pairingTokenReused),
      );
      expectNoCalls(second);
    });

    test('two attempts started at once: only the first reaches native', () async {
      final second = another(registry);
      final first = start(); // 같은 동기 구간에서 둘 다 시작한다.
      final refused = attempt(second);
      expect(await refused, hasCode(SecurityErrorCodes.pairingTokenReused));
      expectNoCalls(second);
      expect(registry.length, 1);
      await pumpEventQueue();
      expect(credentials.gets, 1);
      flow.cancel();
      expect(await first, hasCode(_cancelled));
    });

    test('a failure before the CSR gives the token back', () async {
      final endings = <String, void Function()>{
        'software key': () => keys.ensureError =
            const BridgeSecurityException(SecurityErrorCodes.keyNotHardwareBacked),
        'another pin is stored': () => credentials.existing = BridgeCredential(
          bridgeId: testBridgeId,
          serverKeyFingerprint: 'sha256:${'A' * 43}',
          keyAlias: testAlias,
          deviceId: testDeviceId,
          serviceEndpoint: Uri.parse('wss://h:1/v1/ws'),
        ),
        'pin mismatch on the key check': () => transport.keyReply =
            const BridgeSecurityException(SecurityErrorCodes.pinMismatch),
        'key check unreachable': () => transport.keyReply = _netFailure,
      };
      for (final MapEntry(key: name, value: arrange) in endings.entries) {
        reset();
        arrange();
        expect(await start(), isNotNull, reason: name);
        expect(transport.count('csr'), 0, reason: name);
        expect(flow.tokenUsed, isFalse, reason: name);
        expect(registry.length, 0, reason: name);
        // 같은 QR 로 다시 시도할 수 있다.
        final second = another(registry);
        expect(await attempt(second), isNull, reason: name);
        expect(second.credentials.committed, hasLength(1), reason: name);
      }
    });

    test('an expired QR or a bad name never claims a token', () async {
      final past = DateTime.now().subtract(const Duration(seconds: 1));
      await expectLater(
        run(qr: qrJson(expiresAt: past)),
        throwsCode(SecurityErrorCodes.pairingExpired),
      );
      expect(registry.length, 0);
      reset();
      await expectLater(
        run(name: ''),
        throwsCode(SecurityErrorCodes.invalidArgument),
      );
      expect(registry.length, 0);
    });

    test('a full list refuses new tokens and keeps the old ones', () async {
      final small = PairingTokenRegistry(maxEntries: 1);
      final soon = DateTime.now().add(const Duration(minutes: 1));
      expect(small.claim('other-token', soon, DateTime.now()), TokenClaim.claimed);
      final f = another(small);
      expect(
        await attempt(f),
        hasCode(SecurityErrorCodes.pairingRegistryFull),
      );
      expectNoCalls(f);
      expect(small.claim('other-token', soon, DateTime.now()), TokenClaim.alreadyClaimed);
      expect(small.length, 1);
    });

    test('flows that are not given a list share one for the whole app', () async {
      PairingFlow make(_Transport t) => PairingFlow(
        keys: _Keys(),
        transport: t,
        credentials: _Credentials(),
        pollInterval: Duration.zero,
      );
      expect(PairingFlow().registry, same(PairingTokenRegistry.shared));
      final t1 = _Transport();
      final t2 = _Transport();
      final first = make(t1);
      expect(
        await first
            .run(
              QrPairingPayload.parse(qrJson()),
              deviceName: 'Phone',
              onStep: (step) {
                if (step == PairingStep.confirming) {
                  first.submitCode(_codeFor(t1.revealed!.clientNonce));
                }
              },
            )
            .then<Object?>((_) => null, onError: (Object e) => e),
        isNull,
      );
      final second = make(t2);
      await expectLater(
        second.run(
          QrPairingPayload.parse(qrJson()),
          deviceName: 'Phone',
          onStep: (_) {},
        ),
        throwsCode(SecurityErrorCodes.pairingTokenReused),
      );
      expect(t2.calls, isEmpty);
    });
  });
}
