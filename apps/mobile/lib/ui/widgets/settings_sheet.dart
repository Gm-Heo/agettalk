/// 앱 설정 시트(설정 > 화면). 지금은 "움직임" 스위치 하나.
///
/// 값은 메모리에만 있다([MotionPrefs]): 이 앱에는 아직 설정을 저장하는 곳이 없어서, 앱을 다시 켜면
/// 켜진 상태로 돌아간다. 시스템의 "동작 줄이기"가 켜져 있으면 이 스위치와 관계없이 움직임은 꺼진다.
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
              return SwitchListTile(
                key: const ValueKey('motion-switch'),
                contentPadding: const EdgeInsets.symmetric(horizontal: Space.x5),
                title: const Text('움직임'),
                subtitle: Text(
                  system
                      ? '휴대폰의 "동작 줄이기"가 켜져 있어 지금은 움직임이 꺼져 있습니다.'
                      : '점 입자 반응, 눌림·등장·전환 효과. 끄면 정적으로 보이고 배터리를 덜 씁니다.',
                  style: theme.textTheme.bodySmall?.copyWith(color: p.textMuted),
                ),
                value: prefs.enabled,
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
