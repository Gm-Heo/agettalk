import 'dart:io';

import 'package:agettalk/protocol/pairing_http.dart';
import 'package:agettalk/security/security_exception.dart';
import 'package:agettalk/ui/security_messages.dart';
import 'package:flutter_test/flutter_test.dart';

String _msg(String code) => securityErrorMessage(BridgeSecurityException(code));

void main() {
  test('pairing.timeout has its own message that keeps the PC warning', () {
    final m = _msg(PairingErrorCodes.timeout);
    expect(m, isNot(contains(PairingErrorCodes.timeout)));
    expect(m, contains('제시간에 처리하지 못했습니다'));
    expect(m, contains('이미 처리했는지 알 수 없습니다'));
    expect(m, contains('거절'));
    expect(m, contains('새 QR 코드'));
  });

  test('already_used tells the user to reject, revoke and start over', () {
    final m = _msg(PairingErrorCodes.alreadyUsed);
    expect(m, contains('다른 기기가 이 QR 코드를 사용했을 수 있습니다'));
    expect(m, contains('대기 중인 요청이 있으면 거절'));
    expect(m, contains('새 QR 코드'));
    expect(m, contains('이미 승인했다면'));
    expect(m, contains('기기 목록'));
    expect(m, contains('모르는 기기를 해제'));
  });

  test('pairing.closed does not claim a single cause', () {
    final m = _msg(PairingErrorCodes.closed);
    expect(m, contains('거절했거나'));
    expect(m, contains('시간이 지났거나'));
    expect(m, contains('취소'));
    expect(m, isNot(equals(_msg(SecurityErrorCodes.pairingExpired))));
    expect(m, isNot(contains('시간이 끝났습니다')));
    // 만료는 폰이 스스로 알 때만 시간이 끝났다고 말한다.
    expect(_msg(SecurityErrorCodes.pairingExpired), contains('시간이 끝났습니다'));
  });

  test('net.denied points to the per-app network setting', () {
    expect(SecurityErrorCodes.native, contains(SecurityErrorCodes.netDenied));
    final m = _msg(SecurityErrorCodes.netDenied);
    expect(m, contains('셀룰러 데이터'));
    expect(m, isNot(equals(_msg(SecurityErrorCodes.netFailure))));
    expect(
      File('ios/Runner/Security/SecurityError.swift').readAsStringSync(),
      contains('"${SecurityErrorCodes.netDenied}"'),
    );
    expect(
      File(
        'android/app/src/main/kotlin/io/initl/agettalk/security/BridgeSecurityException.kt',
      ).readAsStringSync(),
      contains('"${SecurityErrorCodes.netDenied}"'),
    );
  });

  test('a reused token and a full list have clear messages', () {
    expect(_msg(SecurityErrorCodes.pairingTokenReused), contains('새 QR 코드'));
    expect(_msg(SecurityErrorCodes.pairingRegistryFull), contains('잠시'));
  });

  test('a wrong code tells the user to stop from the first mistake', () {
    for (final left in [2, 1]) {
      final m = wrongCodeMessage(left);
      expect(m, contains('남은 횟수: $left번'));
      expect(m, contains('맞게 입력했는데도 다르면 멈추세요'));
      expect(m, contains('이 요청을 거절'));
      expect(m, contains('새 QR 코드'));
    }
  });
}
