/// 움직임 토큰과 설정 (docs/design/ui-style.md "인터랙티브 애니메이션").
///
/// 모든 효과(점 입자 반응, 눌림, 등장, 상태 점, 화면 전환, 제목 밝아짐)는 지속시간·곡선을 여기서
/// 가져오고, 켜도 되는지는 [MotionPrefs.allowed] 로 묻는다:
/// - 앱 설정 "움직임"([MotionPrefs.enabled])을 주인이 골랐으면 그 값이 시스템보다 앞선다.
/// - 고르지 않았으면(null) 시스템의 "동작 줄이기"(`MediaQuery.disableAnimations`)를 따른다.
/// 주인의 선택은 앱을 다시 켜도 남는다([MotionStore]).
///
/// Flutter 자체 효과(머티리얼 잉크 등)는 여전히 시스템 설정을 따른다. 여기의 값은 이 앱의 효과
/// (점 입자, 눌림·등장·전환 등 [MotionPrefs.allowed] 를 묻는 것)에만 쓰인다.
///
/// 끄면 입자는 정적이고 이동·크기 효과는 없고 상태는 즉시 바뀐다. 승인 시트의 버튼 지연·확인 문구는
/// 이 파일과 무관하게 따로 돈다(타이머는 애니메이션에 기대지 않는다).
library;

import 'dart:io' show Directory, File;

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

/// 지속시간·곡선·크기 토큰.
abstract final class Motion {
  // --- 지속시간 ---
  /// 눌림(0.97 로 줄었다 돌아옴).
  static const Duration press = Duration(milliseconds: 150);
  static const Duration fast = Duration(milliseconds: 150);
  static const Duration normal = Duration(milliseconds: 200);

  /// 말풍선·타일 등장(8dp 위로 + 페이드).
  static const Duration appear = Duration(milliseconds: 200);

  /// 상태 점 전환.
  static const Duration status = Duration(milliseconds: 200);

  /// 화면 전환(가로 슬라이드 + 페이드).
  static const Duration page = Duration(milliseconds: 250);

  /// 큰 제목이 흐린 단어에서 밝은 단어로 한 번 밝아짐.
  static const Duration headline = Duration(milliseconds: 600);

  /// 점 입자가 제자리로 돌아오는 시간 상수(지수 감쇠의 τ; 약 5τ 뒤 거의 제자리).
  static const Duration grainReturn = Duration(milliseconds: 520);

  /// 점 입자가 손가락에 밀려나는 반응 시간 상수.
  static const Duration grainPush = Duration(milliseconds: 70);

  // --- 곡선 ---
  static const Curve standard = Curves.easeOutCubic;
  static const Curve pressCurve = Curves.easeOut;
  static const Curve appearCurve = Curves.easeOutCubic;
  static const Curve pageCurve = Curves.easeOutCubic;
  static const Curve pageReverseCurve = Curves.easeInCubic;
  static const Curve headlineCurve = Curves.easeInOut;

  // --- 크기·개수 ---
  /// 눌림 배율.
  static const double pressScale = 0.97;

  /// 등장 때 아래에서 올라오는 거리(dp).
  static const double appearOffset = 8;

  /// 목록에서 처음 보일 때 등장 효과를 쓰는 항목 수(그 뒤는 바로 나타난다).
  static const int appearMaxItems = 6;

  /// 화면 전환의 가로 이동 폭(화면 폭 비율).
  static const double pageSlide = 0.08;

  /// 점 입자 수 상한(모바일).
  static const int grainMaxPoints = 1800;

  /// 손가락이 점을 미는 반경(dp)과 최대 밀림(dp).
  static const double grainRadius = 64;
  static const double grainPushDistance = 20;

  /// 한 프레임이 이보다 오래 걸리는 상태가 이어지면(평균, ms) 점 수를 줄인다(60fps = 16.7ms).
  static const double grainSlowFrameMs = 20;

  /// 동작 줄이기(시스템)만 본다. 앱 설정까지 합친 값은 [MotionPrefs.allowed].
  static bool reduced(BuildContext context) =>
      MediaQuery.maybeDisableAnimationsOf(context) ?? false;

  /// 움직임이 꺼져 있으면 0, 아니면 [d].
  static Duration of(BuildContext context, [Duration d = normal]) =>
      MotionPrefs.allowed(context) ? d : Duration.zero;
}

/// 앱 설정의 "움직임". [enabled] 가 null 이면 시스템을 따르고(기본), true/false 면 주인이 고른
/// 값이 시스템 설정과 관계없이 쓰인다. [store] 가 있으면 주인의 선택을 저장하고 [restore] 로
/// 되살린다.
class MotionPrefs extends ChangeNotifier {
  MotionPrefs({bool? enabled, this.store}) : _enabled = enabled; // ignore: prefer_initializing_formals

  /// 앱이 쓰는 기본 인스턴스([AgettalkApp] 이 [MotionScope] 로 내려 준다). 선택은 앱 전용
  /// 폴더의 작은 파일에 남는다([FileMotionStore]).
  static final MotionPrefs shared = MotionPrefs(store: FileMotionStore.platform());

  final MotionStore? store;

  bool? _enabled;

  /// 주인의 선택. null 이면 아직 고르지 않음(시스템을 따름).
  bool? get enabled => _enabled;

  /// 주인의 선택. 저장소가 있으면 저장한다(실패해도 이번 실행 동안은 그대로 쓴다).
  set enabled(bool? v) {
    if (_enabled == v) return;
    _enabled = v;
    notifyListeners();
    final s = store;
    // 하나씩 차례로 쓴다: 빠르게 여러 번 눌러도 마지막 선택이 남는다.
    if (s != null) _saving = _saving.then((_) => s.save(v)).catchError((Object _) {});
  }

  Future<void> _saving = Future<void>.value();

  /// 저장된 선택을 되살린다. 그사이 주인이 이미 골랐으면 그 값을 둔다.
  Future<void> restore() async {
    final s = store;
    if (s == null) return;
    bool? saved;
    try {
      saved = await s.load();
    } catch (_) {
      return;
    }
    if (_enabled != null || saved == null) return;
    _enabled = saved;
    notifyListeners();
  }

  /// 시스템이 [systemReduced] 일 때 실제로 움직이는가.
  bool effective({required bool systemReduced}) => _enabled ?? !systemReduced;

  /// 주인이 고르지 않았고 시스템이 동작 줄이기를 켜서 꺼져 있는가(설정 화면의 안내용).
  bool systemOff({required bool systemReduced}) => _enabled == null && systemReduced;

  /// 이 위치에서 움직임 효과를 써도 되는가. 주인의 선택이 시스템보다 앞서고, 고르지 않았거나
  /// [MotionScope] 가 없으면 시스템 동작 줄이기를 따른다. 설정이 바뀌면 이 값을 읽은 위젯이 다시
  /// 만들어진다.
  static bool allowed(BuildContext context) {
    final scope = context.dependOnInheritedWidgetOfExactType<MotionScope>();
    final choice = scope?.notifier?.enabled;
    return choice ?? !Motion.reduced(context);
  }

  /// 앱 설정 값(시스템 설정은 보지 않는다). 설정 화면의 스위치용.
  static MotionPrefs? maybeOf(BuildContext context) =>
      context.dependOnInheritedWidgetOfExactType<MotionScope>()?.notifier;
}

/// 주인의 "움직임" 선택을 저장하는 곳. null 은 "시스템을 따름"(저장된 선택 없음).
abstract interface class MotionStore {
  Future<bool?> load();
  Future<void> save(bool? enabled);
}

/// 파일 하나(`motion=on`/`motion=off`)에 저장한다. 새 의존성 없이, 앱 전용 폴더에 둔다.
class FileMotionStore implements MotionStore {
  const FileMotionStore(this.file);

  /// 앱 전용 폴더: Android·iOS 에서 Flutter 의 임시 폴더(`Directory.systemTemp`, Android 는 앱
  /// 캐시, iOS 는 앱 컨테이너의 tmp)의 상위가 앱 자신의 폴더다. 캐시는 지워질 수 있어 그 옆에
  /// 둔다(Android `files/`, iOS `Library/Application Support/`). 다른 플랫폼(테스트 포함)에는
  /// 저장하지 않는다(null): 그때 선택은 이번 실행 동안만 남는다.
  ///
  /// **실기기 미검증**: 폴더를 만들거나 쓰지 못하면 조용히 이번 실행 동안만 쓴다.
  static FileMotionStore? platform() {
    if (kIsWeb) return null;
    final String rel;
    switch (defaultTargetPlatform) {
      case TargetPlatform.android:
        rel = 'files';
      case TargetPlatform.iOS:
        rel = 'Library/Application Support';
      default:
        return null;
    }
    try {
      final root = Directory.systemTemp.parent.path;
      return FileMotionStore(File('$root/$rel/agettalk_prefs.txt'));
    } catch (_) {
      return null;
    }
  }

  final File file;

  static const _key = 'motion=';

  /// `motion=on` → true, `motion=off` → false, 그 밖(또는 파일 없음) → null.
  static bool? parse(String text) {
    bool? out;
    for (final line in text.split('\n')) {
      final l = line.trim();
      if (!l.startsWith(_key)) continue;
      out = switch (l.substring(_key.length).trim()) {
        'on' => true,
        'off' => false,
        _ => null,
      };
    }
    return out;
  }

  @override
  Future<bool?> load() async {
    if (!await file.exists()) return null;
    return parse(await file.readAsString());
  }

  @override
  Future<void> save(bool? enabled) async {
    if (enabled == null) {
      if (await file.exists()) await file.delete();
      return;
    }
    await file.parent.create(recursive: true);
    await file.writeAsString('$_key${enabled ? 'on' : 'off'}\n', flush: true);
  }
}

class MotionScope extends InheritedNotifier<MotionPrefs> {
  const MotionScope({super.key, required MotionPrefs prefs, required super.child})
    : super(notifier: prefs);
}

/// 화면 전환: 가로 슬라이드 + 페이드 250ms. 움직임이 꺼져 있으면 바로 바뀐다.
class MotionPageTransitionsBuilder extends PageTransitionsBuilder {
  const MotionPageTransitionsBuilder();

  @override
  Duration get transitionDuration => Motion.page;

  @override
  Widget buildTransitions<T>(
    PageRoute<T> route,
    BuildContext context,
    Animation<double> animation,
    Animation<double> secondaryAnimation,
    Widget child,
  ) {
    if (!MotionPrefs.allowed(context)) return child;
    final curve = _DirectionalCurve(Motion.pageCurve, Motion.pageReverseCurve, animation);
    final inFade = animation.drive(CurveTween(curve: curve));
    final inSlide = animation.drive(
      Tween(begin: const Offset(Motion.pageSlide, 0), end: Offset.zero).chain(CurveTween(curve: curve)),
    );
    // 위에 새 화면이 덮일 때 아래 화면이 살짝 왼쪽으로 물러난다.
    final outSlide = secondaryAnimation.drive(
      Tween(begin: Offset.zero, end: const Offset(-Motion.pageSlide / 2, 0))
          .chain(CurveTween(curve: Motion.pageCurve)),
    );
    return SlideTransition(
      position: outSlide,
      child: FadeTransition(
        opacity: inFade,
        child: SlideTransition(position: inSlide, child: child),
      ),
    );
  }
}

/// 앞으로(나타날 때)와 뒤로(사라질 때)에 다른 곡선. [CurveTween] 은 방향을 모르므로 애니메이션의
/// 상태를 보고 고른다.
class _DirectionalCurve extends Curve {
  const _DirectionalCurve(this.forward, this.reverse, this.animation);

  final Curve forward;
  final Curve reverse;
  final Animation<double> animation;

  @override
  double transformInternal(double t) =>
      animation.status == AnimationStatus.reverse ? reverse.transform(t) : forward.transform(t);
}
