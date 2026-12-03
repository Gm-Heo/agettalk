/// SPKI pin 검증 + 하드웨어 키 mTLS WSS 연결.
///
/// # 상태
///
/// - **Android: 구현됨, 실기기 미검증** (ADR-0005). TLS 는 네이티브(`MtlsWebSocket.kt`,
///   OkHttp + 플랫폼 Conscrypt)가 처리한다. 커스텀 `X509KeyManager` 가 Keystore 키 핸들을
///   쓰므로 개인키는 네이티브 프로세스 메모리로도, Dart 로도 나오지 않는다.
/// - **iOS: 구현됨, 미검증 (Mac 빌드 필요).** `MtlsWebSocket.swift`: Secure Enclave `SecKey` →
///   `SecIdentity` → `URLSessionWebSocketTask` (서버 trust 챌린지에서 SPKI pin 검증).
/// - **기타 플랫폼: 없음.** `platform.unsupported` 로 실패한다.
///
/// Dart `SecurityContext.usePrivateKeyBytes` 는 개인키 바이트가 필요해 하드웨어 키와 함께
/// 쓸 수 없다. 소프트웨어 키나 검증 생략으로 대체하는 경로는 없다.
///
/// **금지:** `badCertificateCallback`/`onBadCertificate` 등에서 pin 검증 없이 연결을
/// 허용하는 구현. 시스템 CA 신뢰나 hostname 검증 결과로 pin 실패를 대체하지 않는다.
library;

import 'dart:async';

import 'package:flutter/foundation.dart';

import '../protocol/endpoint.dart';
import '../protocol/ids.dart';
import '../protocol/json_guard.dart';
import '../protocol/limits.dart';
import '../protocol/protocol_exception.dart';
import 'native_security_channel.dart';
import 'security_exception.dart';
import 'spki_pin.dart';
import 'channel_methods.dart';

/// 서버가 정상 종료(1000)가 아닌 close code 로 연결을 닫았다 (예: 4401, 4408).
class PinnedConnectionClosed implements Exception {
  const PinnedConnectionClosed(this.closeCode);

  final int closeCode;

  @override
  String toString() => 'PinnedConnectionClosed($closeCode)';
}

/// 검증이 끝난 연결 (WSS 텍스트 프레임 채널).
abstract interface class PinnedConnection {
  /// handshake 시 검증에 성공한 서버 SPKI fingerprint.
  String get verifiedServerKeyFingerprint;

  /// 단일 구독 스트림. 구독자가 받아 간 프레임만 네이티브에 확인(ack)하므로, 소비가 느리면
  /// 네이티브가 소켓 읽기를 멈추고, 계속 밀리면 연결을 끊는다 (`ws.backpressure`).
  ///
  /// 비정상 종료는 오류([BridgeSecurityException] 또는 [PinnedConnectionClosed])를 먼저
  /// 전달한 뒤 끝난다. 오류 없이 끝나는 경우는 정상 종료(1000)와 로컬 [close] 뿐이다.
  Stream<String> get incomingFrames;

  /// 연결이 끝났으면 [StateError], 프레임이 너무 크면 [ProtocolException], 보낼 데이터가 너무
  /// 많이 쌓였으면 [BridgeSecurityException]. 이후의 전송 실패는 연결을 끊고 [incomingFrames]
  /// 로 전달된다.
  void sendFrame(String frame);

  Future<void> close([int? closeCode]);
}

abstract interface class PinnedTlsConnector {
  /// 서비스 listener 에 mTLS 로 연결한다.
  ///
  /// - 서버 leaf SPKI 가 [serverKeyFingerprint] 와 일치하지 않으면 handshake 를 중단하고
  ///   예외를 던져야 한다.
  /// - 클라이언트 인증은 [deviceKeyAlias] 로 식별되는 하드웨어 보호 키와 발급된 기기
  ///   인증서를 사용한다 (키 바이트는 Dart 로 넘어오지 않는다).
  Future<PinnedConnection> connectService({
    required Uri endpoint,
    required String serverKeyFingerprint,
    required String deviceKeyAlias,
  });
}

/// Android 하드웨어 키 mTLS 커넥터.
///
/// 이벤트 채널을 새로 구독하면 네이티브가 기존 연결을 모두 끊으므로 앱에서는 [instance]
/// 하나만 쓴다.
class HardwareKeyMtlsConnector implements PinnedTlsConnector {
  HardwareKeyMtlsConnector._();

  @visibleForTesting
  HardwareKeyMtlsConnector.forTest();

  static final HardwareKeyMtlsConnector instance = HardwareKeyMtlsConnector._();

  final Map<String, _NativeConnection> _connections = {};
  StreamSubscription<Object?>? _events;

  @override
  Future<PinnedConnection> connectService({
    required Uri endpoint,
    required String serverKeyFingerprint,
    required String deviceKeyAlias,
  }) async {
    if (!NativeSecurityChannel.isSupported) {
      throw const BridgeSecurityException(
        SecurityErrorCodes.unsupportedPlatform,
      );
    }
    if (endpoint.scheme != 'wss' ||
        SpkiPin.decodeFingerprint(serverKeyFingerprint) == null) {
      throw const BridgeSecurityException(SecurityErrorCodes.invalidArgument);
    }
    _events ??= NativeSecurityChannel.events.receiveBroadcastStream().listen(
      _onEvent,
      onError: (_) => _failAll(),
      onDone: () {
        _events = null;
        _failAll();
      },
    );

    // 연결 직후의 첫 프레임(hello)을 놓치지 않도록 호출 전에 등록한다.
    final id = generateUuidV4();
    final connection = _NativeConnection(this, id, serverKeyFingerprint);
    _connections[id] = connection;
    try {
      final reply = NativeReply(
        await NativeSecurityChannel.invoke(ChannelMethods.wsConnect, {
          'connectionId': id,
          'endpoint': endpointText(endpoint),
          'pin': serverKeyFingerprint,
          'alias': deviceKeyAlias,
        }),
        const {'serverSpki'},
      );
      if (!SpkiPin.verifySpki(
        spkiDer: reply.bytes('serverSpki', maxLength: 1024),
        expectedFingerprint: serverKeyFingerprint,
      )) {
        throw const BridgeSecurityException(SecurityErrorCodes.pinMismatch);
      }
      return connection;
    } catch (_) {
      connection._end(null);
      await connection._closeNative(1000);
      rethrow;
    }
  }

  void _onEvent(Object? raw) {
    final id = raw is Map ? raw['connectionId'] : null;
    if (id is! String) {
      // 어느 연결의 이벤트인지 알 수 없으므로 모두 끊는다 (fail closed).
      _failAll();
      return;
    }
    final connection = _connections[id];
    if (connection == null) return; // 이미 끝난 연결의 늦은 이벤트
    try {
      switch ((raw as Map)['type']) {
        case 'frame':
          // 빈 텍스트 프레임도 유효한 프로토콜 메시지가 아니므로 거부된다.
          final text = NativeReply(raw, const {
            'connectionId',
            'type',
            'text',
          }).string('text');
          if (utf8ByteLength(text) > ProtocolLimits.maxFrameBytes) {
            NativeSecurityChannel.malformed();
          }
          connection._frames.add(text);
        case 'closed':
          final code = NativeReply(raw, const {
            'connectionId',
            'type',
            'code',
          }).integer('code', min: 1000, max: 4999);
          connection._end(code == 1000 ? null : PinnedConnectionClosed(code));
        case 'failed':
          final code = NativeReply(raw, const {
            'connectionId',
            'type',
            'error',
          }).string('error');
          connection._end(
            BridgeSecurityException(
              SecurityErrorCodes.native.contains(code)
                  ? code
                  : SecurityErrorCodes.internal,
            ),
          );
        default:
          NativeSecurityChannel.malformed();
      }
    } on BridgeSecurityException catch (e) {
      connection._fail(e);
    }
  }

  void _failAll() {
    for (final c in _connections.values.toList()) {
      c._fail(const BridgeSecurityException(SecurityErrorCodes.malformedReply));
    }
  }
}

class _NativeConnection implements PinnedConnection {
  _NativeConnection(this._owner, this._id, this.verifiedServerKeyFingerprint);

  /// 네이티브로 넘겼지만 아직 응답을 받지 못한 전송량의 상한.
  static const int _maxPendingSendBytes = 1024 * 1024;

  final HardwareKeyMtlsConnector _owner;
  final String _id;
  final StreamController<String> _frames = StreamController<String>();
  int _pendingSendBytes = 0;
  bool _ended = false;

  @override
  final String verifiedServerKeyFingerprint;

  // 구독이 일시 정지되면 map 도 실행되지 않으므로, 실제로 전달된 프레임만 ack 한다.
  @override
  late final Stream<String> incomingFrames = _frames.stream.map((frame) {
    if (!_ended) unawaited(_ack());
    return frame;
  });

  Future<void> _ack() async {
    try {
      await NativeSecurityChannel.invokeVoid(ChannelMethods.wsAck, {'connectionId': _id});
    } on BridgeSecurityException catch (e) {
      _fail(e);
    }
  }

  @override
  void sendFrame(String frame) {
    if (_ended) throw StateError('connection is closed');
    final size = utf8ByteLength(frame);
    if (size > ProtocolLimits.maxFrameBytes) {
      throw const ProtocolException.tooLarge('outgoing frame is too large');
    }
    if (_pendingSendBytes + size > _maxPendingSendBytes) {
      throw const BridgeSecurityException(SecurityErrorCodes.busy);
    }
    _pendingSendBytes += size;
    unawaited(_send(frame, size));
  }

  Future<void> _send(String frame, int size) async {
    try {
      await NativeSecurityChannel.invokeVoid(ChannelMethods.wsSend, {
        'connectionId': _id,
        'text': frame,
      });
    } on BridgeSecurityException catch (e) {
      _fail(e);
    } finally {
      _pendingSendBytes -= size;
    }
  }

  @override
  Future<void> close([int? closeCode]) async {
    if (_ended) return;
    _end(null);
    await _closeNative(closeCode ?? 1000);
  }

  /// 오류로 끝내고 네이티브 연결도 닫는다.
  void _fail(BridgeSecurityException error) {
    if (_ended) return;
    _end(error);
    unawaited(_closeNative(1000));
  }

  void _end(Object? error) {
    if (_ended) return;
    _ended = true;
    _owner._connections.remove(_id);
    if (error != null) _frames.addError(error);
    unawaited(_frames.close());
  }

  Future<void> _closeNative(int code) async {
    try {
      await NativeSecurityChannel.invokeVoid(ChannelMethods.wsClose, {
        'connectionId': _id,
        'code': code,
      });
    } on BridgeSecurityException {
      // Dart 쪽은 이미 끝났고, 네이티브 연결은 엔진이 종료될 때도 정리된다.
    }
  }
}
