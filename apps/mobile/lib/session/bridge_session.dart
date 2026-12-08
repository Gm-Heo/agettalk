/// 검증된 mTLS WSS 연결([PinnedConnection]) 위의 세션 한 번. 연결마다 새로 만든다.
///
/// - 첫 프레임은 `hello` 여야 하고, 그 `bridgeId`·`deviceId` 가 저장된 등록과 같아야 한다.
/// - 그 뒤 프레임은 [IncomingEvent.parseForSession] 으로 엄격하게 해석한다. 해석할 수 없는
///   프레임이 하나라도 오면 연결을 닫는다(fail closed: 모르는 상태로 계속 가지 않는다).
///   예외 하나: envelope 은 정상이고 seq 가 붙은 AI 방 영속 이벤트의 payload 만 틀리면
///   [MalformedAiPersistedEvent] 로 넘긴다. 받는 쪽이 replay 의 한 줄이면 건너뛰고, 아니면
///   [closeProtocol] 로 닫는다(PROTOCOL.md §11.4, S10 리뷰).
/// - 프레임 내용은 어디에도 로그로 남기지 않는다.
library;

import 'dart:async';

import '../protocol/envelope.dart';
import '../protocol/incoming_event.dart';
import '../protocol/protocol_exception.dart';
import '../protocol/server_events.dart';
import '../security/bridge_credential_store.dart';
import '../security/pinned_tls_connector.dart';
import '../security/security_exception.dart';
import '../security/server_key_pins.dart';

/// 연결 하나를 연다. 실기기에서는 [CredentialConnector], 시험·개발 모드에서는 가짜.
abstract interface class BridgeConnector {
  Future<PinnedConnection> open();
}

/// 연결이 서버 키 인계(PROTOCOL.md §1.4)를 다룰 수 있으면 구현한다.
abstract interface class ServerKeyHandover {
  /// hello 를 받은 뒤 한 번. 알린 다음 키를 보관했으면 그 fingerprint(→ `server.keyAck`),
  /// 아니면 null. 실패해도 연결은 그대로다(다음 pin 만 보관하지 않는다).
  Future<String?> onHello(HelloPayload hello);
}

/// 저장된 등록으로 하드웨어 키 mTLS 연결을 연다 (Android, ADR-0005).
///
/// 서버 키 인계(PROTOCOL.md §1.4): 지금 pin 이 맞지 않고(`pin.mismatch`) Bridge 가 전에 알린 다음
/// pin 이 기한 전이면, 그 pin 으로 한 번 더 연결한다. 그 연결이 되면 다음 pin 이 기록의 pin 이
/// 된다. 알리지 않은 키는 어떤 경우에도 받지 않는다(fail closed).
class CredentialConnector implements BridgeConnector, ServerKeyHandover {
  CredentialConnector(
    this.credential, {
    PinnedTlsConnector? tls,
    ServerKeyPins? pins,
    DateTime Function()? clock,
  }) : _tls = tls ?? HardwareKeyMtlsConnector.instance,
       _pins = pins ?? const NativeServerKeyPins(),
       _clock = clock ?? DateTime.now,
       _pin = credential.serverKeyFingerprint,
       _next = credential.nextPin,
       _nextUntil = credential.nextPinUntil;

  final BridgeCredential credential;
  final PinnedTlsConnector _tls;
  final ServerKeyPins _pins;
  final DateTime Function() _clock;
  String _pin;
  String? _next;
  DateTime? _nextUntil;

  /// 지금 쓰는 pin (인계 뒤에는 새 pin).
  String get pin => _pin;

  /// 보관한 다음 pin (없으면 null).
  String? get nextPin => _next;

  Future<PinnedConnection> _connect(String pin) => _tls.connectService(
    endpoint: credential.serviceEndpoint,
    serverKeyFingerprint: pin,
    deviceKeyAlias: credential.keyAlias,
  );

  @override
  Future<PinnedConnection> open() async {
    try {
      return await _connect(_pin);
    } on BridgeSecurityException catch (e) {
      final next = _next;
      final until = _nextUntil;
      if (e.code != SecurityErrorCodes.pinMismatch ||
          next == null ||
          until == null ||
          !_clock().toUtc().isBefore(until)) {
        rethrow;
      }
      final conn = await _connect(next);
      try {
        await _pins.promote(credential.bridgeId, next);
      } on BridgeSecurityException {
        // 연결은 새 키로 됐다. 다음 시작에서도 기한 전이면 같은 길로 다시 된다.
      }
      _pin = next;
      _next = null;
      _nextUntil = null;
      return conn;
    }
  }

  @override
  Future<String?> onHello(HelloPayload hello) async {
    final announced = hello.serverKeyNext;
    if (announced == null) {
      // 알림이 없어졌다(취소 또는 기한 지남): 보관한 다음 pin 을 버린다.
      if (_next != null) {
        _next = null;
        _nextUntil = null;
        try {
          await _pins.clearNext(credential.bridgeId);
        } on BridgeSecurityException {
          // 다음 시작의 hello 에서 다시 지운다.
        }
      }
      return null;
    }
    try {
      final pinned = await _pins.pinNext(credential.bridgeId, announced);
      _next = pinned.pin;
      _nextUntil = pinned.until;
      return pinned.pin;
    } on BridgeSecurityException {
      return null;
    }
  }
}

/// 세션이 끝난 이유. [code] 는 고정 문자열이다.
class SessionClosed {
  const SessionClosed(this.code, {this.closeCode});

  /// `local`(우리가 닫음), `remote`(정상 종료), `protocol`(해석 실패), `hello`(hello 불일치),
  /// 또는 [BridgeSecurityException.code].
  final String code;
  final int? closeCode;

  /// 인증·폐기·긴급 차단이면 자동으로 다시 연결하지 않는다.
  bool get isAuthFailure =>
      closeCode == 4401 || closeCode == 4403 || closeCode == 4408;

  @override
  String toString() => 'SessionClosed($code${closeCode == null ? '' : ', $closeCode'})';
}

class BridgeSession {
  BridgeSession._(this._conn);

  static const Duration helloTimeout = Duration(seconds: 15);

  final PinnedConnection _conn;
  /// 구독 하나만 받으며, hello 직후 구독 전에 온 이벤트도 버리지 않고 쌓아 둔다.
  final StreamController<IncomingEvent> _events = StreamController();
  final Completer<SessionClosed> _done = Completer();
  late final HelloPayload hello;
  StreamSubscription<String>? _sub;

  /// hello 뒤의 이벤트. 해석된 것만 온다. 한 번만 구독할 수 있다.
  Stream<IncomingEvent> get events => _events.stream;

  /// 끝나면 한 번 완료된다.
  Future<SessionClosed> get done => _done.future;
  bool get isOpen => !_done.isCompleted;

  /// 연결하고 hello 를 확인한다. 실패하면 연결을 닫고 [BridgeSecurityException] 또는
  /// [ProtocolException] 을 던진다.
  static Future<BridgeSession> open(
    BridgeConnector connector, {
    required String expectedBridgeId,
    required String expectedDeviceId,
  }) async {
    final conn = await connector.open();
    final s = BridgeSession._(conn);
    final hello = Completer<HelloPayload>();
    s._sub = conn.incomingFrames.listen(
      (frame) {
        if (!hello.isCompleted) {
          try {
            final ev = IncomingEvent.parse(frame);
            if (ev is! HelloEvent) {
              throw const ProtocolException.invalid('first frame must be hello');
            }
            if (ev.hello.bridgeId.toLowerCase() !=
                    expectedBridgeId.toLowerCase() ||
                ev.hello.deviceId.toLowerCase() !=
                    expectedDeviceId.toLowerCase()) {
              throw const ProtocolException.invalid('hello does not match');
            }
            hello.complete(ev.hello);
          } on ProtocolException catch (e) {
            hello.completeError(e);
          }
          return;
        }
        s._onFrame(frame);
      },
      onError: (Object e) {
        final closed = switch (e) {
          PinnedConnectionClosed(:final closeCode) => SessionClosed(
            'remote',
            closeCode: closeCode,
          ),
          BridgeSecurityException(:final code) => SessionClosed(code),
          _ => const SessionClosed(SecurityErrorCodes.internal),
        };
        if (!hello.isCompleted) {
          hello.completeError(
            e is BridgeSecurityException
                ? e
                : BridgeSecurityException(closed.code),
          );
        }
        s._finish(closed);
      },
      onDone: () {
        if (!hello.isCompleted) {
          hello.completeError(
            const BridgeSecurityException(SecurityErrorCodes.wsClosed),
          );
        }
        s._finish(const SessionClosed('remote'));
      },
      cancelOnError: true,
    );
    try {
      s.hello = await hello.future.timeout(helloTimeout);
      return s;
    } on TimeoutException {
      await s.close();
      throw const BridgeSecurityException(SecurityErrorCodes.netTimeout);
    } catch (_) {
      await s.close();
      rethrow;
    }
  }

  void _onFrame(String frame) {
    if (_done.isCompleted) return;
    final IncomingEvent ev;
    try {
      ev = IncomingEvent.parseForSession(frame);
    } on ProtocolException {
      // 내용은 남기지 않는다. 연결을 닫는다.
      unawaited(_closeWith(const SessionClosed('protocol')));
      return;
    }
    if (ev is HelloEvent) {
      unawaited(_closeWith(const SessionClosed('protocol')));
      return;
    }
    _events.add(ev);
  }

  /// 명령을 보내고 `clientRequestId` 를 돌려준다. 연결이 끝났으면 [StateError].
  String send(Envelope command) {
    final frame = command.encode();
    sendFrame(frame);
    return command.clientRequestId!;
  }

  /// 이미 만든 프레임(`secret.submit`)을 보낸다. 내용은 남기지 않는다.
  void sendFrame(String frame) {
    if (_done.isCompleted) throw StateError('session is closed');
    _conn.sendFrame(frame);
  }

  Future<void> _closeWith(SessionClosed reason) async {
    if (_done.isCompleted) return;
    _finish(reason);
    await _conn.close();
  }

  Future<void> close() => _closeWith(const SessionClosed('local'));

  /// 받은 이벤트를 해석·적용할 수 없어 닫는다(`protocol`, 자동 재접속 대상).
  Future<void> closeProtocol() => _closeWith(const SessionClosed('protocol'));

  void _finish(SessionClosed reason) {
    if (_done.isCompleted) return;
    _done.complete(reason);
    unawaited(_sub?.cancel());
    unawaited(_events.close());
  }
}
