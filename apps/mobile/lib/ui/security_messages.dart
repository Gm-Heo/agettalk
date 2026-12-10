import '../protocol/pairing_http.dart';
import '../protocol/protocol_exception.dart';
import '../security/device_key_store.dart';
import '../security/security_exception.dart';

/// 보안 오류를 사용자에게 보여 줄 한국어 문장으로 바꾼다.
/// 모르는 오류도 실패로 표시하며, 예외 원문(토큰·URL 포함 가능)은 화면에 내보내지 않는다.
String securityErrorMessage(Object error) {
  if (error is ProtocolException) {
    return '서버 응답 형식이 올바르지 않아 중단했습니다. (${error.code})';
  }
  if (error is! BridgeSecurityException) return '알 수 없는 오류로 중단했습니다.';
  return switch (error.code) {
    SecurityErrorCodes.unsupportedPlatform =>
      '이 플랫폼에서는 하드웨어 키 페어링을 지원하지 않습니다. Android와 iOS에서만 지원합니다.',
    SecurityErrorCodes.keyNotHardwareBacked =>
      '이 기기의 키가 보안 하드웨어로 보호되지 않아 사용하지 않습니다. 소프트웨어 키로 대신하지 않습니다.',
    SecurityErrorCodes.keyMissing =>
      '이 브릿지의 기기 키를 찾을 수 없습니다. 기존 등록을 삭제하고 다시 페어링하세요.',
    SecurityErrorCodes.keyFailure => '보안 하드웨어에서 키를 만들거나 사용하지 못했습니다.',
    SecurityErrorCodes.pinMismatch =>
      '서버 키가 QR 코드의 지문과 다릅니다. 다른 서버이거나 누군가 통신을 가로채고 있을 수 있어 '
          '연결을 중단했습니다.',
    SecurityErrorCodes.tlsFailure =>
      '안전한 연결(TLS 1.3)을 맺지 못했습니다. 서버가 자기 신원을 증명하지 못했을 수도 있습니다.',
    SecurityErrorCodes.netFailure =>
      'PC에 연결하지 못했습니다. 휴대폰의 네트워크 연결과 PC 주소를 확인하세요. 같은 네트워크에 '
          '있거나, 외부에서는 공유기 포트 전달이 되어 있어야 합니다.',
    SecurityErrorCodes.netDenied =>
      '이 앱의 네트워크 사용이 꺼져 있습니다. 휴대폰 설정 > AGETTALK에서 셀룰러 데이터(또는 '
          'Wi-Fi·로컬 네트워크)를 허용한 뒤 다시 시도하세요.',
    SecurityErrorCodes.netTimeout => 'PC가 제시간에 응답하지 않았습니다.',
    SecurityErrorCodes.httpInvalid => '서버 응답이 올바르지 않거나 너무 큽니다.',
    SecurityErrorCodes.certKeyMismatch => '발급된 인증서가 이 기기의 키와 맞지 않아 저장하지 않았습니다.',
    SecurityErrorCodes.certInvalid => '발급된 인증서가 올바르지 않아 저장하지 않았습니다.',
    SecurityErrorCodes.certExpired => '기기 인증서가 만료되었습니다. 기기의 날짜와 시간도 확인하세요.',
    SecurityErrorCodes.credentialPinConflict =>
      '이미 등록된 브릿지인데 서버 키가 다릅니다. 가짜 QR 코드일 수 있습니다. PC에서 서버 키를 직접 '
          '바꾼 경우에만 기존 등록을 삭제하고 다시 페어링하세요.',
    SecurityErrorCodes.credentialCorrupt =>
      '저장된 등록 정보가 손상되었습니다. 기존 등록을 삭제해야 다시 페어링할 수 있습니다.',
    SecurityErrorCodes.credentialMissing => '이 브릿지에 등록된 기기 인증서가 없습니다.',
    SecurityErrorCodes.credentialStorage => '등록 정보를 읽거나 저장하지 못했습니다.',
    SecurityErrorCodes.qrNoCamera =>
      '이 기기에서 쓸 수 있는 카메라를 찾지 못했습니다. QR 내용을 붙여넣으세요.',
    SecurityErrorCodes.qrPermissionDenied =>
      '카메라 권한을 허용하지 않아 스캔할 수 없습니다. 다시 시도하거나 QR 내용을 붙여넣으세요.',
    SecurityErrorCodes.qrPermissionPermanentlyDenied =>
      '카메라 권한이 꺼져 있어 스캔할 수 없습니다. 휴대폰 설정에서 AGETTALK의 카메라 권한을 '
          '허용하거나, QR 내용을 붙여넣으세요.',
    SecurityErrorCodes.qrCameraFailed =>
      '카메라를 열지 못했습니다. 다른 앱이 카메라를 쓰고 있는지 확인하고 다시 시도하세요.',
    SecurityErrorCodes.qrTooLarge =>
      'QR 코드의 내용이 너무 깁니다. 내 PC의 AGETTALK 화면에 표시된 페어링 QR 코드인지 확인하세요.',
    SecurityErrorCodes.invalidArgument =>
      '입력값이 올바르지 않습니다. 기기 이름과 QR 내용을 확인하세요.',
    SecurityErrorCodes.pairingExpired =>
      '페어링 시간이 끝났습니다. PC에서 다시 시작하세요. 기기의 날짜와 시간도 확인하세요.',
    // 거절, 만료, 취소를 서버가 구분해 알려 주지 않는다. 한 가지 원인으로 단정하지 않는다.
    PairingErrorCodes.closed =>
      'PC에서 이 페어링이 끝났습니다. PC에서 거절했거나, 시간이 지났거나, 취소되었을 수 있습니다. '
          '필요하면 PC에서 새 QR 코드를 만들어 다시 시작하세요.',
    PairingErrorCodes.timeout =>
      'PC가 요청을 제시간에 처리하지 못했습니다. PC가 요청을 이미 처리했는지 알 수 없습니다. '
          'PC에 남은 요청은 승인하지 말고 거절하고, 기기 목록에 모르는 기기가 있으면 해제한 뒤 '
          '새 QR 코드로 다시 시작하세요.',
    SecurityErrorCodes.pairingTokenReused =>
      '이 QR 코드로는 이미 페어링을 시도했습니다. 같은 QR 코드로 다시 시도하지 않습니다. '
          '내 PC의 AGETTALK에서 새 QR 코드를 만드세요.',
    SecurityErrorCodes.pairingRegistryFull =>
      '짧은 시간에 페어링 시도가 너무 많아 잠시 새 시도를 받지 않습니다. 잠시 뒤 다시 시도하세요.',
    SecurityErrorCodes.pairingRejected => 'PC에서 이 기기의 등록을 거절했습니다.',
    SecurityErrorCodes.pairingCancelled => '페어링을 취소했습니다.',
    SecurityErrorCodes.pairingCodeMismatch =>
      '확인 코드를 3번 틀려 중단했습니다. PC에 남은 요청을 승인하지 말고 거절하세요. '
          '내 PC의 AGETTALK에서 새 QR 코드를 만들어 다시 시작하세요.',
    PairingErrorCodes.emergencyLocked =>
      'PC가 긴급 차단 중이라 페어링할 수 없습니다. PC에서 차단 상태를 확인하세요.',
    PairingErrorCodes.commitmentMismatch =>
      'PC가 확인값이 맞지 않는다고 판단해 페어링을 중단했습니다. 누군가 통신을 바꾸고 있을 수 '
          '있습니다. 내 PC의 AGETTALK에서 새 QR 코드를 만드세요.',
    PairingErrorCodes.unauthorized => '페어링 토큰이 거부되었습니다. PC에서 새 QR 코드를 만드세요.',
    PairingErrorCodes.alreadyUsed =>
      '이미 사용된 QR 코드입니다. 다른 기기가 이 QR 코드를 사용했을 수 있습니다. PC에 대기 중인 '
          '요청이 있으면 거절하고 새 QR 코드를 만드세요. 이미 승인했다면 PC의 기기 목록에서 '
          '모르는 기기를 해제하세요.',
    PairingErrorCodes.lockedOut => '실패가 반복되어 페어링이 종료되었습니다. PC에서 다시 시작하세요.',
    _ => '오류로 중단했습니다. (${error.code})',
  };
}

/// 코드를 틀렸을 때 입력 칸 아래에 보이는 문장. 사용자가 PC 코드를 맞게 입력했는데도 다르면
/// 가짜 Bridge 일 수 있으므로 첫 번째 오류부터 알린다. 폰이 계산한 코드는 담지 않는다.
String wrongCodeMessage(int attemptsLeft) =>
    '코드가 다릅니다. 남은 횟수: $attemptsLeft번\n'
    'PC에 표시된 코드를 맞게 입력했는데도 다르면 멈추세요. PC에서 이 요청을 거절하고 새 QR 코드로 '
    '다시 시작하세요.';

String keySecurityLevelLabel(KeySecurityLevel level) => switch (level) {
  KeySecurityLevel.strongBox => 'StrongBox 보안 칩',
  KeySecurityLevel.trustedEnvironment => '신뢰 실행 환경(TEE)',
  KeySecurityLevel.unknownSecure => '보안 하드웨어(종류 확인 불가)',
};
