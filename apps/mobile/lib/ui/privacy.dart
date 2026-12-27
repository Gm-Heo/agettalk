/// 앱 잠금과 화면 보호 (요청서 §5 "앱 백그라운드: UI 즉시 잠금·복귀 시 기기 인증", §7 결과 비저장,
/// 설계 §5.2, 소유자 결정 2026-12-03 "백그라운드 잠금").
///
/// - 앱이 백그라운드(`hidden`·`paused`·`detached`)로 가면 모든 저장소의 [RoomRepository.lock] 을
///   부르고(민감한 상태를 지우고 동작을 거부) 화면을 잠근다. 이 앱이 넣은 클립보드도 비운다.
///   비밀번호 입력창은 [SecretInputGroup] 이 스스로 비우고, 승인 시트는 [AppLock] 을 보고 닫힌다
///   (=거절). **Bridge 세션은 끊지 않는다**(Bridge 의 idle 10분·재부착 2분 규칙이 적용된다).
/// - `inactive`(앱 전환기, OS 프롬프트)에서는 지우지 않고 화면만 가린다. 생체 인증 프롬프트가
///   `inactive` 를 일으키므로 여기서 잠그면 서명 중인 승인이 깨진다.
/// - 잠금 해제는 OS 기기 소유자 인증(생체 또는 기기 암호)을 통과해야 한다
///   (`appLock.authenticate`, [DeviceAuthenticator]). 인증 없이 여는 대체 경로는 없다: 구현
///   없음·오류·거절·취소는 모두 잠금을 유지한다.
/// - 네이티브 화면 보호: `privacy.setSecure{enabled}`(Android `FLAG_SECURE`, 앱 시작부터 켜짐, iOS 화면
///   녹화·미러링 중 가림), `privacy.setSnapshotBlur{enabled}`(iOS 앱 전환 화면 가림). 구현이 없으면
///   [PrivacyChannel.missing] 에 남기고 방 화면이 경고를 보인다(조용히 넘기지 않는다).
library;

import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../security/channel_methods.dart';
import '../security/native_security_channel.dart';
import '../security/security_exception.dart';
import '../session/room_repository.dart';
import 'sensitive_clipboard.dart';
import 'theme.dart';
import 'widgets/ui_kit.dart';

/// 화면 보호 채널. 기존 보안 채널(`io.initl.agettalk/security`)의 메서드다
/// (계약: docs/design/mobile-approval-key-channel.md §7).
abstract final class PrivacyChannel {
  static int _secureHolders = 0;

  /// 네이티브가 구현하지 않았거나 실패한 화면 보호 메서드(이름만, 비밀 없음). 화면이 경고로 보인다.
  static final ValueNotifier<Set<String>> missing = ValueNotifier(const {});

  /// 시험용: 마지막으로 요청한 보호 상태.
  @visibleForTesting
  static bool get secureRequested => _secureHolders > 0;

  @visibleForTesting
  static void resetForTest() {
    _secureHolders = 0;
    missing.value = const {};
  }

  /// 민감한 화면(방, 결과, 비밀 입력)이 열릴 때. 화면마다 [releaseSecure] 와 짝을 맞춘다.
  static void retainSecure() {
    _secureHolders++;
    if (_secureHolders == 1) _call(ChannelMethods.privacySetSecure, true);
  }

  static void releaseSecure() {
    if (_secureHolders == 0) return;
    _secureHolders--;
    if (_secureHolders == 0) _call(ChannelMethods.privacySetSecure, false);
  }

  /// iOS 앱 전환 화면 가림. 네이티브 기본값도 켜짐이며 앱 시작 때 한 번 켠다.
  static void setSnapshotBlur(bool enabled) {
    if (defaultTargetPlatform != TargetPlatform.iOS) return;
    _call(ChannelMethods.privacySetSnapshotBlur, enabled);
  }

  static void _call(String method, bool enabled) {
    if (!NativeSecurityChannel.isSupported) return;
    unawaited(() async {
      try {
        await NativeSecurityChannel.methods.invokeMethod<void>(method, {
          'enabled': enabled,
        });
        if (missing.value.contains(method)) {
          missing.value = {...missing.value}..remove(method);
        }
      } on MissingPluginException {
        _missing(method);
      } on PlatformException {
        _missing(method);
      }
    }());
  }

  static void _missing(String method) {
    if (missing.value.contains(method)) return;
    missing.value = {...missing.value, method};
  }
}

/// OS 기기 소유자 인증 결과.
enum DeviceAuthOutcome {
  /// 통과.
  ok,

  /// 사용자가 취소했거나 실패했다.
  denied,

  /// 플랫폼에 메서드가 없다(`notImplemented`).
  notImplemented,

  /// 그 밖의 오류([DeviceAuthResult.code]).
  error,
}

class DeviceAuthResult {
  const DeviceAuthResult(this.outcome, [this.code]);

  final DeviceAuthOutcome outcome;

  /// [DeviceAuthOutcome.error] 일 때 고정 오류 코드.
  final String? code;
}

/// 잠금 해제용 OS 기기 소유자 인증 (생체 또는 기기 암호).
abstract interface class DeviceAuthenticator {
  Future<DeviceAuthResult> authenticate(String reason);
}

/// `appLock.authenticate {reason}` → `{ok: bool}` (iOS: `LAContext` `.deviceOwnerAuthentication`,
/// 매번 새 context. Android: BiometricPrompt `BIOMETRIC_STRONG | DEVICE_CREDENTIAL`, 매번 새 프롬프트).
class NativeDeviceAuthenticator implements DeviceAuthenticator {
  const NativeDeviceAuthenticator();

  @override
  Future<DeviceAuthResult> authenticate(String reason) async {
    if (!NativeSecurityChannel.isSupported) {
      return const DeviceAuthResult(
        DeviceAuthOutcome.error,
        SecurityErrorCodes.unsupportedPlatform,
      );
    }
    final Object? raw;
    try {
      raw = await NativeSecurityChannel.methods.invokeMethod<Object?>(
        ChannelMethods.appLockAuthenticate,
        {'reason': reason},
      );
    } on MissingPluginException {
      return const DeviceAuthResult(DeviceAuthOutcome.notImplemented);
    } on PlatformException catch (e) {
      return DeviceAuthResult(
        DeviceAuthOutcome.error,
        SecurityErrorCodes.native.contains(e.code)
            ? e.code
            : SecurityErrorCodes.internal,
      );
    }
    if (raw is! Map || raw.length != 1 || raw['ok'] is! bool) {
      return const DeviceAuthResult(
        DeviceAuthOutcome.error,
        SecurityErrorCodes.malformedReply,
      );
    }
    return DeviceAuthResult(
      raw['ok'] == true ? DeviceAuthOutcome.ok : DeviceAuthOutcome.denied,
    );
  }
}

/// 앱 잠금 상태. [locked] 는 백그라운드에 [AppLock.grace] 넘게 다녀온 뒤 기기 인증으로 풀 때까지, [obscured] 는
/// 앱이 앞에 있지 않은 동안.
class AppLock extends ChangeNotifier {
  AppLock({
    DeviceAuthenticator authenticator = const NativeDeviceAuthenticator(),
    this.grace = const Duration(minutes: 30),
    this._now = DateTime.now,
  }) : _auth = authenticator;

  static const String unlockReason = 'AGETTALK 화면 잠금 해제';

  final DeviceAuthenticator _auth;

  /// 백그라운드에 이보다 짧게 다녀오면 인증을 다시 묻지 않는다(2026-12-27 소유자 결정).
  final Duration grace;
  final DateTime Function() _now;
  DateTime? _awayAt;
  bool _locked = false;
  bool _obscured = false;
  bool _authenticating = false;
  String? _message;

  /// 백그라운드에 갈 때마다 늘어난다. 인증 중에 다시 백그라운드에 가면 그 결과를 버린다.
  int _epoch = 0;

  /// 잠금이 풀릴 때 부른다(저장소 잠금 해제). [PrivacyGuard] 가 넣는다.
  VoidCallback? onUnlocked;

  bool get locked => _locked;
  bool get obscured => _obscured;
  bool get authenticating => _authenticating;

  /// 마지막 해제 시도의 안내(거절·오류). 비밀은 없다.
  String? get message => _message;

  void _setObscured(bool v) {
    if (_obscured == v) return;
    _obscured = v;
    notifyListeners();
  }

  /// 백그라운드로 갔다. [grace] 가 0 이거나 이미 잠겨 있으면 바로 잠근다.
  void _leave() {
    _awayAt ??= _now();
    if (_locked || grace == Duration.zero) lock();
  }

  /// 돌아왔다. [grace] 를 넘겼으면(시계가 뒤로 갔어도) 잠그고, 잠기지 않았으면 true.
  bool _comeBack() {
    final at = _awayAt;
    if (at == null) return false;
    _awayAt = null;
    final away = _now().difference(at);
    if (away.isNegative || away >= grace) lock();
    return !_locked;
  }

  void lock() {
    _epoch++;
    if (_locked) return;
    _locked = true;
    _message = null;
    notifyListeners();
  }

  /// 기기 인증을 거쳐 잠금을 푼다. 실패·취소·오류면 잠금을 유지한다.
  Future<void> requestUnlock() async {
    if (!_locked || _authenticating) return;
    _authenticating = true;
    _message = null;
    notifyListeners();
    final epoch = _epoch;
    DeviceAuthResult r;
    try {
      r = await _auth.authenticate(unlockReason);
    } on Object catch (_) {
      r = const DeviceAuthResult(
        DeviceAuthOutcome.error,
        SecurityErrorCodes.internal,
      );
    }
    _authenticating = false;
    if (!_locked) return;
    if (epoch != _epoch) {
      // 인증 중에 다시 백그라운드로 갔다. 그 결과로는 풀지 않는다.
      notifyListeners();
      return;
    }
    switch (r.outcome) {
      case DeviceAuthOutcome.ok:
        _unlock();
        return;
      case DeviceAuthOutcome.denied:
        _message = '기기 인증을 통과하지 못했습니다. 잠금을 유지합니다.';
      case DeviceAuthOutcome.notImplemented:
        _message = '이 기기에서 기기 인증을 쓸 수 없어 잠금을 풀지 않습니다.';
      case DeviceAuthOutcome.error:
        _message = switch (r.code) {
          SecurityErrorCodes.approvalNoCredential =>
            '기기 암호(잠금 화면)를 설정해야 잠금을 풀 수 있습니다.',
          SecurityErrorCodes.approvalLockedOut =>
            '인증 시도가 너무 많아 잠겼습니다. 기기 잠금을 먼저 푸세요.',
          SecurityErrorCodes.busy => '다른 인증이 진행 중입니다. 잠시 뒤 다시 시도하세요.',
          _ => '기기 인증을 할 수 없어 잠금을 유지합니다 (${r.code}).',
        };
    }
    notifyListeners();
  }

  void _unlock() {
    onUnlocked?.call();
    _locked = false;
    _message = null;
    notifyListeners();
  }
}

class AppLockScope extends InheritedNotifier<AppLock> {
  const AppLockScope({super.key, required AppLock lock, required super.child})
    : super(notifier: lock);

  static AppLock? maybeOf(BuildContext context) =>
      context.dependOnInheritedWidgetOfExactType<AppLockScope>()?.notifier;
}

/// `MaterialApp.builder` 에 둔다. 앱 생명 주기를 보고 저장소를 잠그고 화면을 잠근다.
class PrivacyGuard extends StatefulWidget {
  const PrivacyGuard({
    super.key,
    required this.repositories,
    required this.child,
    this.lock,
  });

  /// 잠글 때 [RoomRepository.lock], 풀 때 [RoomRepository.unlock] 을 부를 저장소들.
  final Iterable<RoomRepository> Function() repositories;
  final Widget child;
  final AppLock? lock;

  @override
  State<PrivacyGuard> createState() => _PrivacyGuardState();
}

class _PrivacyGuardState extends State<PrivacyGuard> with WidgetsBindingObserver {
  late final AppLock _lock = widget.lock ?? AppLock();

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _lock.onUnlocked = () {
      for (final r in widget.repositories()) {
        r.unlock();
      }
    };
    PrivacyChannel.setSnapshotBlur(true);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _lock.onUnlocked = null;
    if (widget.lock == null) _lock.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    switch (state) {
      case AppLifecycleState.resumed:
        if (_lock._comeBack()) {
          for (final r in widget.repositories()) {
            r.unlock();
          }
        }
        _lock._setObscured(false);
      case AppLifecycleState.inactive:
        _lock._setObscured(true);
      case AppLifecycleState.hidden ||
          AppLifecycleState.paused ||
          AppLifecycleState.detached:
        _lock._setObscured(true);
        for (final r in widget.repositories()) {
          r.lock();
        }
        unawaited(SensitiveClipboard.clearIfOwned());
        _lock._leave();
    }
  }

  @override
  Widget build(BuildContext context) {
    return AppLockScope(
      lock: _lock,
      child: ListenableBuilder(
        listenable: _lock,
        builder: (context, child) => Stack(
          fit: StackFit.expand,
          children: [
            // 잠긴 동안 아래 화면은 화면 읽기 프로그램에도 노출하지 않는다.
            ExcludeSemantics(
              excluding: _lock.locked || _lock.obscured,
              child: child!,
            ),
            if (_lock.locked)
              _LockedView(lock: _lock)
            else if (_lock.obscured)
              const _ObscureView(),
          ],
        ),
        child: widget.child,
      ),
    );
  }
}

class _ObscureView extends StatelessWidget {
  const _ObscureView();

  /// 불투명한 바탕만(내용 없음). 가운데 앱 표시는 무엇도 드러내지 않는다.
  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    return ColoredBox(
      key: const ValueKey('privacy-obscure'),
      color: p.bg,
      child: Center(
        child: Container(
          width: 14,
          height: 14,
          decoration: BoxDecoration(
            color: p.accent,
            borderRadius: BorderRadius.circular(4),
          ),
        ),
      ),
    );
  }
}

class _LockedView extends StatelessWidget {
  const _LockedView({required this.lock});

  final AppLock lock;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final p = AppPalette.of(context);
    final message = lock.message;
    return Material(
      key: const ValueKey('app-locked'),
      color: p.bg,
      child: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.symmetric(horizontal: Space.x8, vertical: Space.x6),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 440),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  const AppAvatar(icon: Icons.lock_outline, size: 64),
                  const SizedBox(height: Space.x5),
                  Text(
                    '화면이 잠겼습니다',
                    style: theme.textTheme.titleLarge,
                    textAlign: TextAlign.center,
                  ),
                  const SizedBox(height: Space.x3),
                  Text(
                    '앱이 백그라운드로 가서 받은 결과·출력·로그, 입력 중이던 명령·비밀번호, '
                    '답하지 않은 승인 요청, 승인 키 등록 코드를 지웠습니다. 잠긴 동안 온 결과는 '
                    '표시하지 않습니다.\n'
                    '원격 세션은 끊지 않았습니다. 사용하지 않은 지 10분, 연결이 끊긴 지 2분이 '
                    '지나면 Bridge가 세션을 끝냅니다.',
                    textAlign: TextAlign.center,
                    style: theme.textTheme.bodyMedium?.copyWith(color: p.textMuted),
                  ),
                  if (message != null) ...[
                    const SizedBox(height: Space.x4),
                    Text(
                      message,
                      key: const ValueKey('app-lock-message'),
                      textAlign: TextAlign.center,
                      style: theme.textTheme.bodyMedium?.copyWith(color: p.danger),
                    ),
                  ],
                  const SizedBox(height: Space.x6),
                  SizedBox(
                    width: double.infinity,
                    child: FilledButton.icon(
                      key: const ValueKey('app-unlock'),
                      onPressed: lock.authenticating
                          ? null
                          : () => unawaited(lock.requestUnlock()),
                      icon: const Icon(Icons.fingerprint),
                      label: Text(
                        lock.authenticating ? '기기 인증 중…' : '기기 인증으로 열기',
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
