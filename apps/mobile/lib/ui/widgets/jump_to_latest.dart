/// 최신 메시지로 내려가기 (단체방·1:1 AI 방·일반 방이 함께 쓴다).
///
/// 타임라인은 `reverse: true` 목록이라 offset 0 이 가장 새로운 메시지다. 위로 [TimelineJump.threshold]
/// 넘게 올라가 있으면 입력창 바로 위에 작은 둥근 "↓" 버튼이 보이고, 그동안 새 메시지가 오면 개수를
/// 작게 붙인다. 누르면 맨 아래로 움직이고 버튼이 사라진다. 새 메시지가 와도 보던 자리를 억지로
/// 옮기지 않는다(내가 보내거나 입력창을 누를 때만 [TimelineJump.toLatest] 로 내려간다).
library;

import 'package:flutter/material.dart';
import 'package:flutter/scheduler.dart';

import '../theme.dart';

class TimelineJump extends ChangeNotifier {
  TimelineJump({this.threshold = 200}) {
    scroll.addListener(_onScroll);
  }

  /// 맨 아래에서 이만큼(px) 넘게 올라가 있으면 버튼을 보인다.
  final double threshold;

  /// 타임라인 목록에 붙인다.
  final ScrollController scroll = ScrollController();

  bool _away = false;
  int _unread = 0;
  Object? _newest;
  bool _disposed = false;

  /// 버튼으로 내려가는 중(그동안 버튼을 다시 보이지 않는다).
  bool _jumping = false;

  /// 맨 아래에서 떨어져 있다(버튼을 보인다).
  bool get away => _away;

  /// 떨어져 있는 동안 온 새 메시지 수(대략).
  int get unread => _unread;

  void _onScroll() {
    if (!scroll.hasClients || _jumping) return;
    final a = scroll.positions.first.pixels > threshold;
    if (a == _away && (a || _unread == 0)) return;
    _away = a;
    if (!a) _unread = 0;
    notifyListeners();
  }

  /// 화면을 그릴 때 가장 새로운 항목을 알려 준다. 떨어져 있는 동안 바뀌면 새 메시지로 센다.
  void observeNewest(Object? newest) {
    if (newest == null || identical(newest, _newest)) return;
    final counted = _newest != null && _away;
    _newest = newest;
    if (!counted) return;
    _unread++;
    // 그리는 중에 듣는 쪽을 다시 그리게 하지 않는다.
    SchedulerBinding.instance.addPostFrameCallback((_) {
      if (!_disposed) notifyListeners();
    });
  }

  /// 맨 아래(가장 새로운 메시지)로. [animate] 면 짧게 움직인다(애니메이션을 끈 기기는 바로).
  void toLatest({bool animate = false}) {
    if (_unread != 0 || _away) {
      _unread = 0;
      _away = false;
      notifyListeners();
    }
    if (!scroll.hasClients) return;
    final pos = scroll.positions.first;
    if (pos.pixels == pos.minScrollExtent) return;
    if (animate) {
      _jumping = true;
      pos
          .animateTo(
            pos.minScrollExtent,
            duration: const Duration(milliseconds: 280),
            curve: Curves.easeOutCubic,
          )
          .whenComplete(() {
            _jumping = false;
            if (!_disposed) _onScroll();
          });
    } else {
      pos.jumpTo(pos.minScrollExtent);
    }
  }

  @override
  void dispose() {
    _disposed = true;
    scroll
      ..removeListener(_onScroll)
      ..dispose();
    super.dispose();
  }
}

/// 타임라인 위에 겹쳐 놓는 작은 둥근 "↓" 버튼(오른쪽 아래, 입력창 바로 위).
class JumpToLatestButton extends StatelessWidget {
  const JumpToLatestButton({super.key, required this.jump});
  final TimelineJump jump;

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: jump,
    builder: (context, _) {
      if (!jump.away) return const SizedBox.shrink();
      final p = AppPalette.of(context);
      final still = MediaQuery.of(context).disableAnimations;
      final n = jump.unread;
      return Semantics(
        button: true,
        label: n > 0 ? '최신 메시지로 이동, 새 메시지 $n개' : '최신 메시지로 이동',
        excludeSemantics: true,
        child: Material(
          key: const ValueKey('jump-latest'),
          color: p.surface,
          shape: CircleBorder(side: BorderSide(color: p.border)),
          elevation: 2,
          shadowColor: p.bg,
          child: InkWell(
            customBorder: const CircleBorder(),
            onTap: () => jump.toLatest(animate: !still),
            child: SizedBox(
              width: 40,
              height: 40,
              child: Stack(
                clipBehavior: Clip.none,
                alignment: Alignment.center,
                children: [
                  Icon(Icons.arrow_downward_rounded, size: 20, color: p.text),
                  if (n > 0)
                    Positioned(
                      top: -4,
                      right: -4,
                      child: Container(
                        key: const ValueKey('jump-latest-unread'),
                        constraints: const BoxConstraints(minWidth: 18, minHeight: 18),
                        padding: const EdgeInsets.symmetric(horizontal: 5),
                        alignment: Alignment.center,
                        decoration: BoxDecoration(
                          color: p.accent,
                          borderRadius: BorderRadius.circular(9),
                        ),
                        child: Text(
                          n > 99 ? '99+' : '$n',
                          style: TextStyle(
                            color: p.onAccent,
                            fontSize: 10,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                      ),
                    ),
                ],
              ),
            ),
          ),
        ),
      );
    },
  );
}

/// [child](타임라인) 위 오른쪽 아래에 [JumpToLatestButton] 을 겹친다.
class JumpToLatestOverlay extends StatelessWidget {
  const JumpToLatestOverlay({super.key, required this.jump, required this.child});
  final TimelineJump jump;
  final Widget child;

  @override
  Widget build(BuildContext context) => Stack(
    children: [
      Positioned.fill(child: child),
      Positioned(
        right: Space.x3,
        bottom: Space.x3,
        child: JumpToLatestButton(jump: jump),
      ),
    ],
  );
}

/// 입력창(과 그 안의 버튼)에 포커스가 들어오면 [onFocus] 를 부른다(맨 아래로 내려가기).
class FocusJump extends StatelessWidget {
  const FocusJump({super.key, required this.onFocus, required this.child});
  final VoidCallback onFocus;
  final Widget child;

  @override
  Widget build(BuildContext context) => Focus(
    canRequestFocus: false,
    skipTraversal: true,
    onFocusChange: (f) {
      if (f) onFocus();
    },
    child: child,
  );
}
