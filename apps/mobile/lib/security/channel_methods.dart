/// `io.initl.agettalk/security` 의 메서드 이름 (계약: docs/design/mobile-approval-key-channel.md
/// §2·§7). Dart 는 이 파일의 상수로만 네이티브 메서드를 부른다. 시험
/// `test/security/channel_methods_test.dart` 가 lib 의 호출과 iOS `SecurityChannels.swift`·
/// Android `SecurityChannels.kt` 의 `case` 를 이 목록과 대조한다.
library;

abstract final class ChannelMethods {
  // 기기 TLS 키 (S2~S4).
  static const String keyEnsure = 'key.ensure';
  static const String keyCsr = 'key.csr';
  static const String keyDiscard = 'key.discard';

  // 페어링.
  static const String pairingServerKey = 'pairing.server_key';
  static const String pairingCsr = 'pairing.csr';
  static const String pairingStatus = 'pairing.status';
  static const String pairingReveal = 'pairing.reveal';

  // 저장된 브릿지.
  static const String credentialCommit = 'credential.commit';
  static const String credentialGet = 'credential.get';
  static const String credentialDelete = 'credential.delete';

  /// `{bridgeId, alias, deviceId, certificateDer, caCertDer}` → null. 기기 인증서 갱신
  /// (PROTOCOL.md §1.3): 같은 키·같은 기기 ID·같은 Device CA 일 때만 기록의 인증서를 원자적으로 바꾼다.
  static const String credentialRenew = 'credential.renew';

  /// `{bridgeId, spkiDer, currentSpkiDer, until, signature}` → `{pin, untilMillis}`. 서버 키
  /// 인계(PROTOCOL.md §1.4): `currentSpkiDer` 가 저장된 pin 이고 그 키의 서명이 맞을 때만 다음 pin 을
  /// 기록 옆에 저장한다.
  static const String credentialPinNext = 'credential.pinNext';

  /// `{bridgeId}` → null. 저장된 다음 pin 을 지운다(Bridge 가 더는 알리지 않음).
  static const String credentialPinNextClear = 'credential.pinNextClear';

  /// `{bridgeId, pin}` → null. 다음 pin 으로 연결이 됐을 때 그 pin 을 기록의 pin 으로 바꾼다.
  /// 저장된·만료 전의 다음 pin 과 같을 때만.
  static const String credentialPinPromote = 'credential.pinPromote';

  /// `[{bridgeId, deviceId}]` 만 돌려준다.
  static const String credentialList = 'credential.list';

  // mTLS WebSocket.
  static const String wsConnect = 'ws.connect';
  static const String wsSend = 'ws.send';
  static const String wsAck = 'ws.ack';
  static const String wsClose = 'ws.close';

  // 승인 키.
  static const String approvalKeyCreate = 'approvalKey.create';
  static const String approvalKeySign = 'approvalKey.sign';
  static const String approvalKeyDelete = 'approvalKey.delete';
  static const String approvalKeyStatus = 'approvalKey.status';

  /// `{enabled: bool}` → null. Android `FLAG_SECURE`(앱 시작부터 늘 켜짐), iOS 화면 녹화·미러링 중 가림.
  static const String privacySetSecure = 'privacy.setSecure';

  /// `{enabled: bool}` → null. iOS 앱 전환 화면 가림(기본 켜짐). Android 는 없음.
  static const String privacySetSnapshotBlur = 'privacy.setSnapshotBlur';

  /// `{reason: String}` → `{ok: bool}`. OS 기기 소유자 인증(생체 또는 기기 암호).
  static const String appLockAuthenticate = 'appLock.authenticate';

  /// `{text: String, expirySeconds: int}` → null. iOS: 이 기기 전용(`.localOnly`)·만료.
  /// Android: `ClipDescription.EXTRA_IS_SENSITIVE`·만료.
  static const String clipboardCopySensitive = 'clipboard.copySensitive';

  /// `{}` → null. 이 앱이 넣은 항목이 아직 클립보드에 있을 때만 비운다.
  static const String clipboardClearOwn = 'clipboard.clearOwn';

  /// `{}` → `{text: String}` 또는 null(취소). 페어링 QR 카메라 스캔. 네이티브 화면이 같은 창 위에
  /// 열리므로 앱 생명 주기가 바뀌지 않는다. 동시에 하나만(`busy`). 결과(1회용 토큰 포함)는
  /// 로그·저장·복사하지 않는다 (계약 §9).
  static const String qrScan = 'qr.scan';

  /// `{}` → null. 진행 중인 스캔을 끝낸다(그 스캔의 응답은 null).
  static const String qrCancel = 'qr.cancel';

  /// 모든 이름.
  static const Set<String> all = {
    keyEnsure,
    keyCsr,
    keyDiscard,
    pairingServerKey,
    pairingCsr,
    pairingStatus,
    pairingReveal,
    credentialCommit,
    credentialGet,
    credentialDelete,
    credentialRenew,
    credentialPinNext,
    credentialPinNextClear,
    credentialPinPromote,
    credentialList,
    wsConnect,
    wsSend,
    wsAck,
    wsClose,
    approvalKeyCreate,
    approvalKeySign,
    approvalKeyDelete,
    approvalKeyStatus,
    privacySetSecure,
    privacySetSnapshotBlur,
    appLockAuthenticate,
    clipboardCopySensitive,
    clipboardClearOwn,
    qrScan,
    qrCancel,
  };

  /// iOS(`SecurityChannels.swift`)가 처리해야 하는 이름.
  static const Set<String> ios = {...all};

  /// Android(`SecurityChannels.kt`)가 아직 처리하지 않는 이름. S7(2026-12-03)에서 모두 넣어
  /// 비었다. 시험은 Kotlin `case` 가 [all] 에서 이것과 [iosOnly] 를 뺀 것과 같은지 본다.
  static const Set<String> androidPendingS7 = {};

  /// iOS 전용(Android 에는 만들지 않는다).
  static const Set<String> iosOnly = {privacySetSnapshotBlur};
}
