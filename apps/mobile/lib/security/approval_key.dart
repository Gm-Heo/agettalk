/// 승인 키 (PROTOCOL.md §10.3). 사용자 인증(생체 또는 OS 기기 PIN)이 있어야만 쓸 수 있는 하드웨어
/// P-256 키이며, 기기 TLS 키(무인 재연결용)와 다른 키다.
///
/// 계약: `docs/design/mobile-approval-key-channel.md`. 채널은 [NativeSecurityChannel]
/// (`io.initl.agettalk/security`)을 쓴다. Android 는 S7(`ApprovalKeys.kt`), iOS 는 S8(Swift, 미검증)
/// 에서 구현했다.
///
/// **Dart 는 서명할 바이트를 넘기지 않는다.** `approvalKey.sign` 은 challenge 의 필드만 넘기고,
/// 네이티브가 `SHA-256(text) == textDigest` 확인, OS 프롬프트(종류·대상·원문 앞부분·호스트 키),
/// LP 조립, 서명을 직접 한다.
library;

import 'dart:typed_data';

import '../protocol/approve_v1.dart';
import '../protocol/rooms.dart';
import 'native_security_channel.dart';
import 'security_exception.dart';
import 'channel_methods.dart';

/// `approvalKey.create` 의 결과. [popSignatureDer] 는 네이티브가 같은 호출 안에서
/// `LP("agettalk-approve-enroll-v1") ‖ LP(bridgeId) ‖ LP(deviceId) ‖ LP(spkiDer)` 에 대해 만든
/// 소유 증명 서명이다(§10.3 승인 키 등록).
class ApprovalKeyCreated {
  const ApprovalKeyCreated({required this.spkiDer, required this.popSignatureDer});

  final Uint8List spkiDer;
  final Uint8List popSignatureDer;
}

enum ApprovalKeyState {
  /// 이 브릿지의 승인 키가 없다.
  none,

  /// 키가 있고 쓸 수 있다.
  ready,

  /// 키가 있지만 OS 가 무효로 만들었다(생체 정보 변경 등). 지우고 새로 등록해야 한다.
  invalidated,
}

class ApprovalKeyStatus {
  const ApprovalKeyStatus(this.state, [this.spkiDer]);

  final ApprovalKeyState state;

  /// [ApprovalKeyState.ready] 일 때만 있다.
  final Uint8List? spkiDer;
}

abstract interface class ApprovalKeyStore {
  /// 새 키를 만들고(이전 키는 지운다) SPKI 와 소유 증명 서명을 돌려준다. 키 사용에 사용자 인증이
  /// 필요하므로 이 호출도 OS 프롬프트를 띄운다.
  Future<ApprovalKeyCreated> create({
    required String bridgeId,
    required String deviceId,
  });

  /// OS 프롬프트 뒤 [fields] 로 조립한 서명 입력에 대한 DER 서명. 사용자가 취소하면
  /// `approval.cancelled`.
  Future<Uint8List> sign(ApprovalSigningFields fields);

  Future<void> delete({required String bridgeId});

  Future<ApprovalKeyStatus> status({required String bridgeId});
}

/// MethodChannel 구현. 응답은 키 집합과 타입이 정확히 맞아야 하며 아니면
/// `platform.malformed_reply` 다.
class NativeApprovalKeyStore implements ApprovalKeyStore {
  const NativeApprovalKeyStore();

  static const String mCreate = ChannelMethods.approvalKeyCreate;
  static const String mSign = ChannelMethods.approvalKeySign;
  static const String mDelete = ChannelMethods.approvalKeyDelete;
  static const String mStatus = ChannelMethods.approvalKeyStatus;

  /// `approvalKey.sign` 의 인자. 키 이름·타입은 계약 문서 §3 과 같다.
  static Map<String, Object?> signArguments(ApprovalSigningFields f) => {
    'bridgeId': f.bridgeId,
    'deviceId': f.deviceId,
    'challengeId': f.challengeId,
    'requestId': f.requestId,
    'kind': f.kind,
    'roomId': f.roomId,
    'sessionId': f.sessionId,
    'generation': f.generation,
    'target': f.target,
    'profileId': f.profileId,
    'profileDigest': f.profileDigest,
    'cwd': f.cwd,
    'keyId': f.keyId,
    'keyFingerprint': f.keyFingerprint,
    'hostKey': f.hostKey,
    'text': f.text,
    'textDigest': f.textDigest,
    'nonce': f.nonce,
    'expiresAt': f.expiresAt,
  };

  @override
  Future<ApprovalKeyCreated> create({
    required String bridgeId,
    required String deviceId,
  }) async {
    final r = NativeReply(
      await NativeSecurityChannel.invoke(mCreate, {
        'bridgeId': bridgeId.toLowerCase(),
        'deviceId': deviceId,
      }),
      const {'spkiDer', 'popSignature'},
    );
    final spki = r.bytes('spkiDer', maxLength: RoomLimits.approvalSpkiBytes);
    final pop = r.bytes(
      'popSignature',
      maxLength: RoomLimits.maxSignatureDerBytes,
    );
    if (!isApprovalSpki(spki) || pop[0] != 0x30) {
      NativeSecurityChannel.malformed();
    }
    return ApprovalKeyCreated(spkiDer: spki, popSignatureDer: pop);
  }

  @override
  Future<Uint8List> sign(ApprovalSigningFields fields) async {
    final r = NativeReply(
      await NativeSecurityChannel.invoke(mSign, signArguments(fields)),
      const {'signature'},
    );
    final sig = r.bytes('signature', maxLength: RoomLimits.maxSignatureDerBytes);
    if (sig[0] != 0x30) NativeSecurityChannel.malformed();
    return sig;
  }

  @override
  Future<void> delete({required String bridgeId}) =>
      NativeSecurityChannel.invokeVoid(mDelete, {
        'bridgeId': bridgeId.toLowerCase(),
      });

  @override
  Future<ApprovalKeyStatus> status({required String bridgeId}) async {
    final raw = await NativeSecurityChannel.invoke(mStatus, {
      'bridgeId': bridgeId.toLowerCase(),
    });
    final state = raw is Map ? raw['state'] : null;
    switch (state) {
      case 'none':
        NativeReply(raw, const {'state'});
        return const ApprovalKeyStatus(ApprovalKeyState.none);
      case 'invalidated':
        NativeReply(raw, const {'state'});
        return const ApprovalKeyStatus(ApprovalKeyState.invalidated);
      case 'ready':
        final spki = NativeReply(raw, const {
          'state',
          'spkiDer',
        }).bytes('spkiDer', maxLength: RoomLimits.approvalSpkiBytes);
        if (!isApprovalSpki(spki)) NativeSecurityChannel.malformed();
        return ApprovalKeyStatus(ApprovalKeyState.ready, spki);
      default:
        NativeSecurityChannel.malformed();
    }
  }
}

/// 승인 키 오류 코드 (네이티브가 보내는 값). [SecurityErrorCodes.native] 에도 들어 있다.
abstract final class ApprovalKeyErrors {
  static const String cancelled = SecurityErrorCodes.approvalCancelled;
  static const String noCredential = SecurityErrorCodes.approvalNoCredential;
  static const String invalidated = SecurityErrorCodes.approvalKeyInvalidated;
  static const String digestMismatch = SecurityErrorCodes.approvalDigestMismatch;
  static const String lockedOut = SecurityErrorCodes.approvalLockedOut;
}
