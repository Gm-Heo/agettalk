/// 앱 루트 레이아웃: iPhone Duo·폴더블·컷아웃을 한 곳에서 처리한다 (화면마다 따로 처리하지 않는다).
///
/// 외부 패키지는 이 파일에서만 쓴다(교체·제거가 쉽게):
/// - `duo_rail_kit` 0.2.1 (MIT): 사이드바를 iOS 가 정한 가장자리에 두고([RailLayout]), 상태 표시줄
///   영역을 피하는 안전영역([SideStatusBarInsets]). iOS 외 플랫폼에서는 네이티브 호출 없이 폭 규칙만
///   쓴다.
/// - `duo_kit` 0.2.0 (Apache-2.0): iOS 에서 접힘(힌지)을 MediaQuery 로 알려 주고([FoldBridge]),
///   접힘 양쪽에 두 영역을 놓는다([FoldSplitView]). Android 폴더블은 Flutter 가 이미 알려 준다.
///
/// 구성(바깥→안):
/// 1. 컷아웃 inset(iOS 외): 가장자리에 붙은 컷아웃·시스템 padding 만큼 좌우를 들인다. iOS 는
///    duo_rail_kit 이 상태 영역을 처리하므로 여기서 또 들이지 않는다(이중 inset 방지).
/// 2. 사이드바 + 본문: 사이드바가 필요하면(iOS 시스템 가장자리, 또는 두 영역일 때) 한쪽에 사이드바,
///    나머지가 본문. 본문에서는 그 가장자리 padding 을 뺀다.
/// 3. 본문: 두 영역([useTwoPanes])이면 첫 영역(Navigator: 방 목록)과 둘째 영역(고른 방), 아니면
///    첫 영역에 목록, 방을 고르면 그 위에 전체 화면으로 방. 고른 방은 [PaneController] 하나가 정한다.
library;

import 'dart:math' as math;
import 'dart:ui' show DisplayFeature, DisplayFeatureType;

import 'package:duo_kit/duo_kit.dart';
import 'package:duo_rail_kit/duo_rail_kit.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import '../../session/room_repository.dart';
import '../screens/ai_room_screen.dart';
import '../screens/ai_talk_screen.dart';
import '../screens/room_screen.dart';
import '../theme.dart';
import '../widgets/app_rail.dart';
import '../widgets/ui_kit.dart';

/// 두 영역 각각에 필요한 최소 폭(dp). 이보다 좁아지면 한 영역(휴대폰처럼)으로 쓴다.
const double kMinPaneWidth = 360;

/// 사이드바 폭(시스템 가장자리가 아닐 때).
const double kRailWidth = 76;

/// 두 영역(목록 + 고른 방)으로 쓸지 정한다. 사이드바도 이때만 둔다(iOS 시스템 가장자리 제외).
///
/// - 틈이 있는 힌지(폭 > 0)는 내용이 걸칠 수 없으므로 항상 나눈다.
/// - 세로로 긴 창(펼친 폴더블을 세로로 든 경우 등)은 영역이 좁고 길어지므로 한 영역.
/// - 가로 창: 반쯤 접힌 접힘이 있으면 그 접힘을 따라 나눈다(좌우일 때는 양쪽이 [kMinPaneWidth]
///   이상일 때만). 접힘이 없으면 사이드바를 뺀 폭의 절반이 [kMinPaneWidth] 이상일 때만.
bool useTwoPanes(Size size, FoldDivision? division) {
  if (division != null && division.bounds.shortestSide > 0) return true;
  if (size.width <= size.height) return false;
  if (division != null) {
    if (division.axis == Axis.horizontal) return true;
    final b = division.bounds;
    return math.min(b.left - kRailWidth, size.width - b.right) >= kMinPaneWidth;
  }
  return (size.width - kRailWidth) / 2 >= kMinPaneWidth;
}

/// 앱 전체를 감싼다(MaterialApp 바깥). iOS 에서만 접힘 정보를 MediaQuery 로 올린다.
class DuoBridgeHost extends StatelessWidget {
  const DuoBridgeHost({super.key, required this.child});

  final Widget child;

  @override
  Widget build(BuildContext context) =>
      defaultTargetPlatform == TargetPlatform.iOS ? FoldBridge(child: child) : child;
}

/// 가장자리에 붙은 컷아웃이 차지하는 inset (위 우선, 아래, 왼쪽, 오른쪽 순으로 한 변만 정한다).
EdgeInsets cutoutInsets(Size size, List<DisplayFeature> features) {
  var l = 0.0, t = 0.0, r = 0.0, b = 0.0;
  const eps = 0.5;
  for (final f in features) {
    if (f.type != DisplayFeatureType.cutout) continue;
    final rect = f.bounds;
    if (rect.top <= eps) {
      t = math.max(t, rect.bottom);
    } else if (rect.bottom >= size.height - eps) {
      b = math.max(b, size.height - rect.top);
    } else if (rect.left <= eps) {
      l = math.max(l, rect.right);
    } else if (rect.right >= size.width - eps) {
      r = math.max(r, size.width - rect.left);
    }
  }
  return EdgeInsets.fromLTRB(l, t, r, b);
}

/// 사이드바에 놓일 동작들. 지금 맨 위 화면이 [RailRegistration] 으로 채운다.
class RailController extends ChangeNotifier {
  bool _disposed = false;
  List<RailAction> _actions = const [];

  @override
  void dispose() {
    _disposed = true;
    super.dispose();
  }
  List<RailAction> get actions => _actions;

  /// 같은 동작이면(식별자·활성 여부) 다시 그리지 않는다.
  void set(List<RailAction> next) {
    if (_disposed) return;
    bool same() {
      if (next.length != _actions.length) return false;
      for (var i = 0; i < next.length; i++) {
        final a = next[i], b = _actions[i];
        if (a.id != b.id || (a.onPressed == null) != (b.onPressed == null) || a.label != b.label) {
          return false;
        }
      }
      return true;
    }

    if (same()) {
      _actions = next; // 콜백만 최신으로.
      return;
    }
    _actions = next;
    notifyListeners();
  }

  void clear(List<RailAction> mine) {
    if (_disposed) return;
    // 다른 화면이 이미 덮어썼으면 건드리지 않는다.
    if (!identical(_actions, mine)) return;
    _actions = const [];
    notifyListeners();
  }
}

/// 둘째 영역에 여는 방의 종류.
enum PaneKind {
  /// SSH·DB 방([RoomScreen]).
  room,

  /// 1:1 AI CLI 방([AiRoomScreen]).
  aiRoom,

  /// AI 채팅방(여러 에이전트, [AiTalkScreen]).
  talk,
}

/// 둘째 영역에 열린 방.
class PaneSelection {
  const PaneSelection(this.repo, this.roomId, {this.kind = PaneKind.room});
  final RoomRepository repo;
  final String roomId;
  final PaneKind kind;

  /// 이 저장소의 이 종류·방이 열려 있다(목록 강조용).
  bool isOf(RoomRepository r, String id, PaneKind k) =>
      identical(repo, r) && roomId == id && kind == k;

  /// 방 화면 페이지의 키(같은 방이면 배치가 바뀌어도 같은 화면 상태를 쓴다).
  ValueKey<String> get pageKey => ValueKey('detail-${kind.name}-${repo.bridgeId}-$roomId');
}

/// 고른 방(하나뿐인 상태). 배치와 무관하다: 두 영역이면 둘째 영역에, 한 영역이면 목록 위
/// 전체 화면으로 이 상태에서 그린다. 방을 열 때 Navigator 에 직접 push 하지 않는다(배치가
/// 바뀌면 같은 방이 두 번 보이거나 엉뚱한 쪽에 남는다).
class PaneController extends ChangeNotifier {
  bool _disposed = false;
  PaneSelection? _selected;

  /// 고른 방을 그리는 Navigator. 배치가 바뀌어도 같은 Navigator(같은 방 화면 상태)를 옮긴다.
  final detailNavigatorKey = GlobalKey<NavigatorState>(debugLabel: 'detail-navigator');

  @override
  void dispose() {
    _disposed = true;
    super.dispose();
  }

  PaneSelection? get selected => _selected;

  /// 뒤로 가기: 방 안에서 연 화면·대화상자부터 닫고(방 화면이 막으면 그대로 둔다), 남은 게
  /// 없으면 방을 닫는다(목록으로).
  Future<void> back() async {
    if (_disposed || _selected == null) return;
    final nav = detailNavigatorKey.currentState;
    if (nav != null && await nav.maybePop()) return;
    clear();
  }

  void select(RoomRepository repo, String roomId, {PaneKind kind = PaneKind.room}) {
    if (_disposed) return;
    final cur = _selected;
    if (cur != null && cur.isOf(repo, roomId, kind)) return;
    _selected = PaneSelection(repo, roomId, kind: kind);
    notifyListeners();
  }

  void clear() {
    if (_disposed || _selected == null) return;
    _selected = null;
    notifyListeners();
  }
}

/// 화면이 알아야 할 배치 정보.
class AppLayoutScope extends InheritedWidget {
  const AppLayoutScope({
    super.key,
    required this.hasRail,
    required this.twoPane,
    required this.panes,
    required this.rail,
    required super.child,
  });

  /// 사이드바 자리가 있다(주 동작은 사이드바에 둔다, 플로팅 버튼 없음).
  final bool hasRail;

  /// 둘째 영역이 있다(방을 둘째 영역에 연다).
  final bool twoPane;
  final PaneController panes;
  final RailController rail;

  static AppLayoutScope? maybeOf(BuildContext context) =>
      context.dependOnInheritedWidgetOfExactType<AppLayoutScope>();

  @override
  bool updateShouldNotify(AppLayoutScope old) =>
      hasRail != old.hasRail || twoPane != old.twoPane || panes != old.panes || rail != old.rail;
}

/// MaterialApp.builder 안에서 쓴다: `PrivacyGuard(child: DuoLayout(child: child))`.
class DuoLayout extends StatelessWidget {
  const DuoLayout({super.key, required this.child});

  final Widget child;

  @override
  Widget build(BuildContext context) {
    // duo_rail_kit 문서대로: VerticalBarEdge 바깥, SideStatusBarInsets 안쪽. 항상 마운트해 둔다.
    return VerticalBarEdge(
      child: SideStatusBarInsets(child: _CutoutInset(child: _Shell(child: child))),
    );
  }
}

/// iOS 외: 컷아웃·시스템 padding 을 좌우 Padding 으로 한 번만 반영하고 MediaQuery 에서는 뺀다.
class _CutoutInset extends StatelessWidget {
  const _CutoutInset({required this.child});

  final Widget child;

  @override
  Widget build(BuildContext context) {
    final mq = MediaQuery.of(context);
    // iOS 는 duo_rail_kit 이 처리한다(이중 inset 방지).
    final cut = defaultTargetPlatform == TargetPlatform.iOS
        ? EdgeInsets.zero
        : cutoutInsets(mq.size, mq.displayFeatures);
    final left = math.max(mq.padding.left, cut.left);
    final right = math.max(mq.padding.right, cut.right);
    final top = math.max(mq.padding.top, cut.top);
    final bottom = math.max(mq.padding.bottom, cut.bottom);
    final iOS = defaultTargetPlatform == TargetPlatform.iOS;
    // 구조를 바꾸지 않는다(상태 보존): 항상 Padding + MediaQuery.
    final data = iOS
        ? mq
        : mq.copyWith(
            size: Size(math.max(0, mq.size.width - left - right), mq.size.height),
            padding: EdgeInsets.fromLTRB(0, top, 0, bottom),
            viewPadding: EdgeInsets.fromLTRB(
              0,
              math.max(mq.viewPadding.top, top),
              0,
              math.max(mq.viewPadding.bottom, bottom),
            ),
          );
    return Padding(
      key: const ValueKey('cutout-inset'),
      padding: iOS ? EdgeInsets.zero : EdgeInsets.fromLTRB(left, 0, right, 0),
      child: MediaQuery(data: data, child: child),
    );
  }
}

class _Shell extends StatefulWidget {
  const _Shell({required this.child});

  final Widget child;

  @override
  State<_Shell> createState() => _ShellState();
}

class _ShellState extends State<_Shell> {
  final _panes = PaneController();
  final _rail = RailController();
  // 사이드바·두 영역이 생기고 사라져도 Navigator 상태를 보존한다.
  final _navKey = GlobalKey(debugLabel: 'app-navigator');

  @override
  void dispose() {
    _panes.dispose();
    _rail.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final data = MediaQuery.of(context);
    final division = FoldGeometry.of(context).division;
    final twoPane = useTwoPanes(data.size, division);
    final layout = RailLayout.of(
      context,
      showsRailByWidth: (_) => twoPane,
      railWidth: kRailWidth,
    );
    final hasRail = layout.placement != null;

    final nav = KeyedSubtree(key: _navKey, child: widget.child);
    // 고른 방은 한 곳에만 그린다: 두 영역이면 둘째 영역, 아니면 목록 위 전체 화면.
    final body = FoldSplitView(
      first: _PaneSize(
        child: ListenableBuilder(
          listenable: _panes,
          builder: (context, _) {
            final covered = !twoPane && _panes.selected != null;
            return Stack(
              fit: StackFit.expand,
              children: [
                // 전체 화면 방 아래의 목록은 화면 낭독기에서 뺀다(뒤로 밀 때는 보인다).
                ExcludeSemantics(excluding: covered, child: nav),
                if (!twoPane) _DetailPane(panes: _panes, overlay: true, vertical: false),
              ],
            );
          },
        ),
      ),
      second: twoPane
          ? _PaneSize(
              child: _DetailPane(
                panes: _panes,
                overlay: false,
                vertical: division?.axis == Axis.horizontal,
              ),
            )
          : const SizedBox.shrink(),
      unfoldedBuilder: (context, first, second) {
        if (!twoPane) return first;
        final w = math.max(0.0, MediaQuery.sizeOf(context).width);
        final left = w >= 840 ? (w * 0.38).clamp(340.0, 440.0) : (w * 0.5);
        return Row(
          children: [
            SizedBox(width: left, child: first),
            VerticalDivider(width: 1, thickness: 1, color: AppPalette.of(context).border),
            Expanded(child: second),
          ],
        );
      },
    );

    // 사이드바 칸은 동작이 있거나 시스템이 가장자리를 정했을 때만 차지한다(구조는 그대로).
    final inner = AppLayoutScope(
      hasRail: hasRail,
      twoPane: twoPane,
      panes: _panes,
      rail: _rail,
      child: ListenableBuilder(
        listenable: Listenable.merge([_rail, _panes]),
        builder: (context, _) {
          // 한 영역에서 방이 전체 화면이면 목록의 사이드바 동작은 감춘다.
          final covered = !twoPane && _panes.selected != null;
          final actions = covered ? const <RailAction>[] : _rail.actions;
          final showRail = hasRail && (layout.followsSystemBar || actions.isNotEmpty);
          final edge = showRail ? layout.edge : null;
          // 한 영역으로 정했으면(세로로 든 폴더블 등) 틈 없는 접힘으로 나누지 않는다.
          final bodyData = twoPane
              ? data
              : data.copyWith(
                  displayFeatures: [
                    for (final f in data.displayFeatures)
                      if (f.type == DisplayFeatureType.cutout) f,
                  ],
                );
          final content = MediaQuery(
            data: edge == null ? bodyData : layout.removeRailEdge(bodyData),
            child: body,
          );
          return RailSideRow(
            railEdge: edge,
            rail: SizedBox(
              width: showRail ? layout.occupiedWidth : 0,
              child: MediaQuery(
                data: data.copyWith(padding: layout.centredSafeArea),
                child: showRail
                    ? AppRail(
                        actions: actions,
                        borderOnRight: layout.edge == HorizontalEdge.left,
                        alignBottom: layout.followsSystemBar,
                      )
                    : const SizedBox.shrink(),
              ),
            ),
            // Navigator 옆의 왼쪽 레일이 접근성 트리에서 빠지지 않게 한다(duo_rail_kit 안내).
            content: Semantics(container: true, child: content),
          );
        },
      ),
    );
    return inner;
  }
}

/// README(duo_kit): 영역은 창 크기를 MediaQuery 에 그대로 가지므로 제약 크기로 맞춘다.
class _PaneSize extends StatelessWidget {
  const _PaneSize({required this.child});

  final Widget child;

  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, c) => MediaQuery(
      data: MediaQuery.of(context).copyWith(size: c.biggest),
      child: child,
    ),
  );
}

/// 고른 방(자체 Navigator: 시트·대화상자가 이 영역 안에 뜬다) 또는 빈 상태.
///
/// - 두 영역([overlay] false): 둘째 영역에 방 하나, 고른 방이 없으면 빈 상태.
/// - 한 영역([overlay] true): 목록 위에 겹친다. 맨 아래에 아무것도 그리지 않는 페이지를 두고 그
///   위에 방 페이지를 올린다: 방을 고르면 밀려 들어오고, 뒤로 가기·iOS 밀어서 뒤로 가기로 방
///   페이지가 닫히면 아래 목록이 보이며 선택이 풀린다. 방이 없으면 터치는 아래 목록으로 간다.
///
/// Navigator 는 [PaneController.detailNavigatorKey] 로 배치가 바뀌어도 옮겨지므로 방 화면 상태가
/// 남는다.
class _DetailPane extends StatelessWidget {
  const _DetailPane({required this.panes, required this.overlay, required this.vertical});

  final PaneController panes;
  final bool overlay;
  final bool vertical;

  void _onDidRemovePage(Page<Object?> page) {
    // 사용자가 방 페이지를 닫았다(뒤로 가기·밀어서 뒤로 가기·앱 바 뒤로 버튼).
    final sel = panes.selected;
    if (sel != null && page.key == sel.pageKey) panes.clear();
  }

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: panes,
      builder: (context, _) {
        final sel = panes.selected;
        if (sel == null && !overlay) {
          // Material: 위에 Scaffold·DefaultTextStyle 이 없어 Flutter 기본(노란 이중 밑줄) 글꼴이 쓰였다.
          return Material(
            key: const ValueKey('detail-empty'),
            color: AppPalette.of(context).bg,
            child: EmptyState(
              title: '방을 선택하세요',
              highlight: const ['방'],
              message: vertical
                  ? '위쪽 목록에서 방을 고르면 대화가 여기에 열립니다.'
                  : '왼쪽 목록에서 방을 고르면 대화가 여기에 열립니다.',
            ),
          );
        }
        // Hero 컨트롤러는 Navigator 하나만 쓸 수 있다(앱의 Navigator 가 이미 쓴다).
        return HeroControllerScope.none(
          // 이 Navigator 의 "뒤로 갈 수 있음" 알림은 앱 Navigator 의 알림을 덮지 않게 막는다
          // (Android 뒤로 가기는 앱 Navigator → 목록의 PopScope → [PaneController.back] 으로 온다).
          child: NotificationListener<NavigationNotification>(
            onNotification: (_) => true,
            child: Navigator(
              key: panes.detailNavigatorKey,
              pages: [
                if (overlay) const _BasePage(),
                if (sel != null)
                  MaterialPage<void>(
                    key: sel.pageKey,
                    child: switch (sel.kind) {
                      PaneKind.room => RoomScreen(repo: sel.repo, roomId: sel.roomId),
                      PaneKind.aiRoom => AiRoomScreen(repo: sel.repo, roomId: sel.roomId),
                      PaneKind.talk => AiTalkScreen(repo: sel.repo, roomId: sel.roomId),
                    },
                  ),
              ],
              onDidRemovePage: _onDidRemovePage,
            ),
          ),
        );
      },
    );
  }
}

/// 한 영역에서 방 페이지 아래에 두는 빈 페이지: 아무것도 그리지 않고 터치도 막지 않는다.
class _BasePage extends Page<void> {
  const _BasePage() : super(key: const ValueKey('detail-base'));

  @override
  Route<void> createRoute(BuildContext context) => _BaseRoute(this);
}

class _BaseRoute extends OverlayRoute<void> {
  _BaseRoute(_BasePage page) : super(settings: page);

  // Navigator 는 경로마다 항목이 하나 이상 있어야 한다. 빈 상자는 그리지도, 터치를 받지도 않는다.
  @override
  Iterable<OverlayEntry> createOverlayEntries() => [
    OverlayEntry(builder: (_) => const SizedBox.shrink()),
  ];
}

/// 화면이 사이드바에 놓을 동작을 등록한다. 이 화면이 맨 위일 때만 보인다.
class RailRegistration extends StatefulWidget {
  const RailRegistration({super.key, required this.actions, required this.child});

  final List<RailAction> actions;
  final Widget child;

  @override
  State<RailRegistration> createState() => _RailRegistrationState();
}

class _RailRegistrationState extends State<RailRegistration> {
  RailController? _ctl;
  List<RailAction>? _mine;
  bool _current = true;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _ctl = AppLayoutScope.maybeOf(context)?.rail;
    _current = ModalRoute.of(context)?.isCurrent ?? true;
    _sync();
  }

  @override
  void didUpdateWidget(RailRegistration old) {
    super.didUpdateWidget(old);
    _sync();
  }

  void _sync() {
    final ctl = _ctl;
    if (ctl == null) return;
    final mine = _current ? widget.actions : const <RailAction>[];
    _mine = mine;
    // 빌드 중 알림을 피한다.
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || !identical(_mine, mine)) return;
      ctl.set(mine);
    });
  }

  @override
  void dispose() {
    final ctl = _ctl;
    final mine = _mine;
    if (ctl != null && mine != null) {
      WidgetsBinding.instance.addPostFrameCallback((_) => ctl.clear(mine));
    }
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => widget.child;
}
