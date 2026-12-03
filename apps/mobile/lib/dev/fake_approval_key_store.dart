/// 시험·개발용 승인 키 (하드웨어 키·OS 프롬프트 없음). 실제 서명을 만들지 않으므로 실제 Bridge 는
/// 이 서명을 `approval.signature_invalid` 로 거부한다. release 빌드 경로에서 쓰지 않는다.
library;

import 'dart:typed_data';

import '../protocol/approve_v1.dart';
import '../protocol/rooms.dart';
import '../security/approval_key.dart';
import '../security/security_exception.dart';

class FakeApprovalKeyStore implements ApprovalKeyStore {
  /// DER `ECDSA-Sig-Value` 모양의 고정 바이트 (r = s = 1).
  static final Uint8List fakeSignature = Uint8List.fromList(const [
    0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, //
  ]);

  /// `approvalKey.sign` 이 받은 필드 (순서대로).
  final List<ApprovalSigningFields> signCalls = [];

  /// 같은 필드로 Dart 가 조립한 서명 입력. 네이티브가 조립할 바이트와 같아야 한다.
  final List<Uint8List> signedInputs = [];

  /// 서명 직전에 불린다 (시험에서 호출 시점의 상태를 확인).
  void Function(ApprovalSigningFields fields)? onSign;

  /// 값이 있으면 sign 이 이 코드로 실패한다 (예: `approval.cancelled`).
  String? failSignWith;

  Uint8List? _spki;
  int createCalls = 0;

  static Uint8List fakeSpki([int fill = 7]) =>
      Uint8List.fromList([...approvalSpkiPrefix, 0x04, ...List.filled(64, fill)]);

  @override
  Future<ApprovalKeyCreated> create({
    required String bridgeId,
    required String deviceId,
  }) async {
    createCalls++;
    _spki = fakeSpki();
    return ApprovalKeyCreated(spkiDer: _spki!, popSignatureDer: fakeSignature);
  }

  @override
  Future<Uint8List> sign(ApprovalSigningFields fields) async {
    signCalls.add(fields);
    signedInputs.add(approvalSigningInput(fields));
    onSign?.call(fields);
    final fail = failSignWith;
    if (fail != null) throw BridgeSecurityException(fail);
    return fakeSignature;
  }

  @override
  Future<void> delete({required String bridgeId}) async => _spki = null;

  @override
  Future<ApprovalKeyStatus> status({required String bridgeId}) async =>
      _spki == null
      ? const ApprovalKeyStatus(ApprovalKeyState.none)
      : ApprovalKeyStatus(ApprovalKeyState.ready, _spki);

  @override
  String toString() => 'FakeApprovalKeyStore(${signCalls.length} signs)';
}
