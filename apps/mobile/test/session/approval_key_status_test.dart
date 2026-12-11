// 승인 키 상태 동기화 (PROTOCOL.md §10.3 `approvalKey.check` / `approvalKey.status`).
// 2026-12-11 기기 보고: PC 는 승인됨, 휴대폰은 "PC 승인 대기"에 머물렀고, 다시 등록한 휴대폰의 새
// 키는 PC 가 승인한 키가 아니어서 서명이 `approval.signature_invalid` 로 거부되었다.
import 'package:agettalk/dev/fake_approval_key_store.dart';
import 'package:agettalk/protocol/approve_v1.dart';
import 'package:agettalk/protocol/rooms.dart';
import 'package:agettalk/session/room_models.dart';
import 'package:flutter_test/flutter_test.dart';

import 'room_repository_test.dart' show Harness;

final String _fp = approvalKeyFingerprint(FakeApprovalKeyStore.fakeSpki());
final String _otherFp = approvalKeyFingerprint(FakeApprovalKeyStore.fakeSpki(9));

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('no key on this phone: nothing is asked', () async {
    final h = Harness();
    await h.online();
    expect(h.bridge.ofType('approvalKey.check'), isEmpty);
    expect(h.repo.serverKeyStatus, isNull);
  });

  test('enrolled then approved on the PC: the phone shows it at once', () async {
    final h = Harness();
    await h.online();
    await h.repo.enrollApprovalKey();
    h.bridge.event('approvalKey.pending', {
      'v': 1,
      'enrollmentId': 'enr-1',
      'serverNonce': 'AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE',
      'fingerprint': _fp,
    }, crid: h.repo.enrollment.clientRequestId);
    await pumpEventQueue();
    expect(h.repo.enrollment.stage, EnrollmentStage.pending);
    expect(h.repo.serverKeyStatus, ServerKeyStatus.pending);
    expect(h.repo.localKeyFingerprint, _fp);

    // The PC owner approves: a push without clientRequestId.
    h.bridge.event('approvalKey.status', {'v': 1, 'fingerprint': _fp, 'status': 'approved'});
    await pumpEventQueue();
    expect(h.repo.enrollment.stage, EnrollmentStage.approved);
    expect(h.repo.enrollment.code, isNull);
    expect(h.repo.serverKeyStatus, ServerKeyStatus.approved);

    // Then removes it.
    h.bridge.event('approvalKey.status', {'v': 1, 'fingerprint': _fp, 'status': 'revoked'});
    await pumpEventQueue();
    expect(h.repo.serverKeyStatus, ServerKeyStatus.revoked);
    expect(h.repo.enrollment.stage, EnrollmentStage.failed);
  });

  test('on connect the phone asks about its own key and shows what the PC holds', () async {
    final h = Harness();
    await h.keys.create(bridgeId: fbBridgeIdForTest, deviceId: 'd');
    await h.online();
    final check = h.bridge.last('approvalKey.check');
    expect(h.bridge.payload(check), {'fingerprint': _fp});
    // The PC still verifies with an older approved key: this one is unknown to it.
    h.bridge.event(
      'approvalKey.status',
      {'v': 1, 'fingerprint': _fp, 'status': 'none'},
      crid: h.bridge.crid(check),
    );
    await pumpEventQueue();
    expect(h.repo.serverKeyStatus, ServerKeyStatus.none);

    // A push about another key (the PC approved a different one): asked again.
    h.bridge.event('approvalKey.status', {'v': 1, 'fingerprint': _otherFp, 'status': 'approved'});
    await pumpEventQueue();
    expect(h.bridge.ofType('approvalKey.check'), hasLength(2));
    expect(h.repo.serverKeyStatus, ServerKeyStatus.none, reason: 'not about this key');

    // A refused signature: asked again.
    h.bridge.event('error', {
      'code': 'approval.signature_invalid',
      'message': 'approval.signature_invalid',
    });
    await pumpEventQueue();
    expect(h.bridge.ofType('approvalKey.check'), hasLength(3));
  });

  test('approvalKey.status and approvalKey.check are strict', () {
    expect(
      () => RoomCommands.approvalKeyCheck('sha256:short'),
      throwsA(anything),
    );
    expect(
      RoomCommands.approvalKeyCheck(_fp).payload,
      {'fingerprint': _fp},
    );
    final ok = ApprovalKeyStatusPayload.fromPayload({
      'v': 1,
      'fingerprint': _fp,
      'status': 'pending',
    });
    expect(ok.status, ServerKeyStatus.pending);
    expect(ok.roomId, isNull);
    for (final bad in [
      {'v': 1, 'fingerprint': _fp, 'status': 'maybe'},
      {'v': 1, 'fingerprint': 'SHA256:x', 'status': 'approved'},
      {'v': 1, 'fingerprint': _fp},
      {'v': 1, 'fingerprint': _fp, 'status': 'approved', 'deviceId': 'x'},
    ]) {
      expect(() => ApprovalKeyStatusPayload.fromPayload(bad), throwsA(anything), reason: '$bad');
    }
  });
}

const fbBridgeIdForTest = '00000000-0000-4000-8000-000000000001';
