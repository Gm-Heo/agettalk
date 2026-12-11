/// 앱이 아는 브릿지 목록 (브릿지마다 [RoomRepository] 하나).
///
/// 실제 모드는 시작할 때 [restore] 로 네이티브 저장소의 브릿지(`credential.list` →
/// `credential.get`)를 되살린다. 표시 이름은 페어링할 때 접속 정보와 함께 저장되며
/// (`displayName`), 이름 없이 저장된 이전 기록은 "브릿지 `ID 앞 8자`"로 보인다.
///
/// [removeBridge] 는 이 휴대폰에서 브릿지를 지운다(`credential.delete`: 기기 키·인증서·승인 키).
/// PC 의 등록은 PC 에서 따로 해제해야 한다.
library;

import 'package:flutter/widgets.dart';

import '../dev/dev_fake_bridge.dart';
import '../dev/fake_approval_key_store.dart';
import '../security/approval_key.dart';
import '../security/bridge_credential_store.dart';
import 'bridge_session.dart';
import 'cert_renewal.dart';
import 'room_repository.dart';
import 'talk_auto_start.dart';

/// 이 휴대폰에서 브릿지의 키·인증서·기록을 지운다. 기본은 네이티브 `credential.delete`.
typedef CredentialDeleter = Future<void> Function(String bridgeId);

Future<void> _nativeDelete(String bridgeId) =>
    const NativeBridgeCredentialStore().delete(bridgeId);

class AppModel extends ChangeNotifier {
  AppModel([
    Iterable<RoomRepository> initial = const [],
    this._deleteCredential = _nativeDelete,
  ]) {
    initial.forEach(_add);
  }

  /// 개발용 가짜 Bridge 하나. [kDevFakeBridge] 일 때만 쓴다.
  factory AppModel.devFake() => AppModel([
    RoomRepository(
      bridgeId: devFakeBridgeId,
      deviceId: devFakeDeviceId,
      displayName: '개발용 가짜 Bridge',
      connector: DevFakeConnector(),
      approvalKeys: FakeApprovalKeyStore(),
      isDevFake: true,
      talkAutoStart: TalkAutoStartPrefs.shared,
    ),
  ]);

  final CredentialDeleter _deleteCredential;
  final List<RoomRepository> _bridges = [];

  /// 지우는 중인 브릿지. 같은 브릿지를 두 번 지우지 않는다.
  final Set<String> _removing = {};

  List<RoomRepository> get bridges => List.unmodifiable(_bridges);

  bool isRemoving(String bridgeId) => _removing.contains(bridgeId);

  void _add(RoomRepository r) {
    _bridges.add(r);
    r.addListener(notifyListeners);
  }

  /// 저장된 브릿지를 되살린다. [list] 는 `[{bridgeId, deviceId}]`, [get] 은 전체 접속 정보.
  /// 하나가 손상되었거나 읽지 못하면 그것만 건너뛴다(값은 남기지 않는다). 목록을 읽지 못하면
  /// 아무것도 추가하지 않는다.
  Future<void> restore({
    required Future<List<StoredBridgeRef>> Function() list,
    required Future<BridgeCredential?> Function(String bridgeId) get,
  }) async {
    final List<StoredBridgeRef> refs;
    try {
      refs = await list();
    } on Object catch (_) {
      return;
    }
    for (final ref in refs) {
      final BridgeCredential? c;
      try {
        c = await get(ref.bridgeId);
      } on Object catch (_) {
        continue;
      }
      if (c == null || c.deviceId != ref.deviceId) continue;
      addPaired(c, c.displayName ?? fallbackName(c.bridgeId));
    }
  }

  /// 이름 없이 저장된 기록의 표시 이름.
  static String fallbackName(String bridgeId) =>
      '브릿지 ${bridgeId.substring(0, bridgeId.length < 8 ? bridgeId.length : 8)}';

  /// 실제 앱 시작: 네이티브 저장소에서 되살린다.
  Future<void> restoreFromNative() {
    const store = NativeBridgeCredentialStore();
    return restore(list: store.list, get: store.get);
  }

  /// 페어링이 끝난 브릿지를 추가한다. 이미 있으면 바꾸지 않는다.
  void addPaired(BridgeCredential c, String serverName) {
    if (_bridges.any((b) => b.bridgeId == c.bridgeId)) return;
    _add(
      RoomRepository(
        bridgeId: c.bridgeId,
        deviceId: c.deviceId,
        displayName: serverName,
        connector: CredentialConnector(c),
        approvalKeys: const NativeApprovalKeyStore(),
        autoReconnect: true,
        certRenewer: NativeCertRenewer(c),
        talkAutoStart: TalkAutoStartPrefs.shared,
      ),
    );
    notifyListeners();
  }

  /// 이 휴대폰에서 브릿지를 지운다. 네이티브 삭제(키·인증서·승인 키·기록)가 끝난 뒤에만 목록에서
  /// 빼고 저장소를 정리한다(연결을 끊고 받은 결과를 버린다). 삭제에 실패하면 목록에 남기고 오류를
  /// 그대로 던진다. 개발용 가짜 Bridge 는 네이티브 저장소에 없으므로 목록에서만 뺀다.
  Future<void> removeBridge(String bridgeId) async {
    final i = _bridges.indexWhere((b) => b.bridgeId == bridgeId);
    if (i < 0 || !_removing.add(bridgeId)) return;
    notifyListeners();
    final repo = _bridges[i];
    try {
      if (!repo.isDevFake) await _deleteCredential(bridgeId);
    } on Object {
      _removing.remove(bridgeId);
      notifyListeners();
      rethrow;
    }
    _removing.remove(bridgeId);
    _bridges.remove(repo);
    repo
      ..removeListener(notifyListeners)
      // 화면에 남은 결과·입력·승인 요청을 먼저 지운 뒤 연결을 닫는다.
      ..lock()
      ..dispose();
    notifyListeners();
  }

  @override
  void dispose() {
    for (final b in _bridges) {
      b.dispose();
    }
    super.dispose();
  }
}

class AppScope extends InheritedNotifier<AppModel> {
  const AppScope({super.key, required AppModel model, required super.child})
    : super(notifier: model);

  static AppModel of(BuildContext context) {
    final scope = context.dependOnInheritedWidgetOfExactType<AppScope>();
    assert(scope != null, 'AppScope not found');
    return scope!.notifier!;
  }

  /// 구독하지 않고 읽는다(이벤트 처리용). [AppScope] 밖이면 null.
  static AppModel? maybeRead(BuildContext context) =>
      context.getInheritedWidgetOfExactType<AppScope>()?.notifier;
}
