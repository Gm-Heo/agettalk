/// 앱 설정 시트(설정 > 화면). 지금은 "움직임" 스위치 하나.
///
/// 주인이 고르기 전에는 시스템의 "동작 줄이기"를 따르고, 스위치를 누르면 그 선택이 시스템보다
/// 앞서며 앱을 다시 켜도 남는다([MotionPrefs]). 시스템 때문에 꺼져 있어도 스위치는 늘 누를 수 있다.
library;

import 'package:flutter/material.dart';

import '../motion.dart';
import '../theme.dart';
import 'ui_kit.dart';

Future<void> showSettingsSheet(BuildContext context) {
  return showModalBottomSheet<void>(
    context: context,
    showDragHandle: true,
    useSafeArea: true,
    builder: (_) => const SettingsSheet(),
  );
}

class SettingsSheet extends StatelessWidget {
  const SettingsSheet({super.key});

  @override
  Widget build(BuildContext context) {
    final prefs = MotionPrefs.maybeOf(context) ?? MotionPrefs.shared;
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    return SafeArea(
      top: false,
      child: Column(
        key: const ValueKey('settings-sheet'),
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const SectionLabel('화면', padding: EdgeInsets.fromLTRB(Space.x5, Space.x2, Space.x5, Space.x2)),
          ListenableBuilder(
            listenable: prefs,
            builder: (context, _) {
              final system = Motion.reduced(context);
              final systemOff = prefs.systemOff(systemReduced: system);
              return SwitchListTile(
                key: const ValueKey('motion-switch'),
                contentPadding: const EdgeInsets.symmetric(horizontal: Space.x5),
                title: const Text('움직임'),
                subtitle: Text(
                  systemOff
                      ? '움직임 끔(시스템 설정) · 누르면 이 앱에서만 켭니다'
                      : '점 입자 반응, 눌림·등장·전환 효과. 끄면 정적으로 보이고 배터리를 덜 씁니다.',
                  key: const ValueKey('motion-switch-subtitle'),
                  style: theme.textTheme.bodySmall?.copyWith(color: p.textMuted),
                ),
                value: prefs.effective(systemReduced: system),
                // 주인의 선택: 시스템 설정과 관계없이 이 앱에서 쓴다.
                onChanged: (v) => prefs.enabled = v,
              );
            },
          ),
          const SizedBox(height: Space.x4),
        ],
      ),
    );
  }
}
