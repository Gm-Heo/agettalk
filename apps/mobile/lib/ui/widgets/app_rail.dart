/// 사이드바(레일): 얇고 Mono Dusk 규칙 — 아이콘 + 작은 대문자 라벨(고정폭), 1px 경계선만.
///
/// 어디에 놓일지는 `lib/ui/layout/duo_layout.dart` 가 정한다(iPhone Duo 에서는 iOS 가 정한 가장자리).
/// 이 위젯은 그리기만 한다.
library;

import 'package:flutter/material.dart';

import '../theme.dart';
import 'motion_kit.dart';

/// 사이드바에 놓이는 주 동작 하나. [onPressed] 가 null 이면 비활성.
class RailAction {
  const RailAction({
    required this.id,
    required this.icon,
    required this.label,
    required this.onPressed,
    this.key,
  });

  final String id;
  final IconData icon;
  final String label;
  final VoidCallback? onPressed;
  final Key? key;
}

class AppRail extends StatelessWidget {
  const AppRail({
    super.key,
    required this.actions,
    required this.borderOnRight,
    this.alignBottom = false,
  });

  final List<RailAction> actions;

  /// 본문과 맞닿는 쪽에 경계선(왼쪽 레일이면 오른쪽).
  final bool borderOnRight;

  /// 시스템 레일은 엄지가 닿는 아래쪽에 모은다.
  final bool alignBottom;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final side = BorderSide(color: p.border);
    return DecoratedBox(
      key: const ValueKey('app-rail'),
      decoration: BoxDecoration(
        color: p.bg,
        border: Border(right: borderOnRight ? side : BorderSide.none, left: borderOnRight ? BorderSide.none : side),
      ),
      // 레일은 Navigator·Scaffold 바깥에 있어 잉크 효과용 Material 이 따로 필요하다.
      child: Material(
        type: MaterialType.transparency,
        child: SafeArea(
          left: false,
          right: false,
          child: Column(
            mainAxisAlignment: alignBottom ? MainAxisAlignment.end : MainAxisAlignment.start,
            children: [
              for (final a in actions) _RailButton(action: a),
              const SizedBox(height: Space.x2),
            ],
          ),
        ),
      ),
    );
  }
}

class _RailButton extends StatelessWidget {
  const _RailButton({required this.action});

  final RailAction action;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final enabled = action.onPressed != null;
    final color = enabled ? p.text : p.textDim;
    return Semantics(
      button: true,
      enabled: enabled,
      label: action.label,
      excludeSemantics: true,
      child: PressScale(
        enabled: enabled,
        child: InkWell(
          key: action.key,
          onTap: action.onPressed,
          borderRadius: BorderRadius.circular(Radii.control),
          child: ConstrainedBox(
            constraints: const BoxConstraints(minHeight: 64, minWidth: 64),
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 4, vertical: Space.x2),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Icon(action.icon, size: 22, color: color),
                  const SizedBox(height: 4),
                  Text(
                    action.label.toUpperCase(),
                    textAlign: TextAlign.center,
                    maxLines: 2,
                    style: AppFonts.monoStyle(fontSize: 9.5, color: color, height: 1.25)
                        .copyWith(letterSpacing: 0.8),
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
