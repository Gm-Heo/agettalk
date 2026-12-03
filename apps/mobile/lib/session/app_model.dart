/// 앱이 아는 브릿지 목록 (브릿지마다 [RoomRepository] 하나).
///
/// 실제 모드는 시작할 때 [restore] 로 네이티브 저장소의 브릿지(`credential.list` →
/// `credential.get`)를 되살린다. 네이티브가 `credential.list` 를 구현하지 않았으면 빈
/// 목록이며 이번 실행에서 페어링한 브릿지만 보인다. 브릿지 표시 이름은 저장하지 않으므로
/// 되살린 브릿지는 "브릿지 `ID 앞 8자`"로 보인다.
library;

import 'package:flutter/widgets.dart';

import '../dev/dev_fake_bridge.dart';
import '../dev/fake_approval_key_store.dart';
import '../security/approval_key.dart';
import '../security/bridge_credential_store.dart';
import 'bridge_session.dart';
import 'room_repository.dart';

class AppModel extends ChangeNotifier {
  AppModel([Iterable<RoomRepository> initial = const []]) {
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
    ),
  ]);

  final List<RoomRepository> _bridges = [];

  List<RoomRepository> get bridges => List.unmodifiable(_bridges);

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
      addPaired(c, '브릿지 ${c.bridgeId.substring(0, 8)}');
    }
  }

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
      ),
    );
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
}
