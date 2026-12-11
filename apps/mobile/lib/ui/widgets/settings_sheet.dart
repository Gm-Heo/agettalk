/// 앱 설정 시트. "화면 > 움직임", "AI 채팅방 > 꺼진 에이전트 자동 시작"([TalkAutoStartPrefs]).
///
/// 기본은 켜짐이고 시스템의 "동작 줄이기"는 보지 않는다(소유자 결정 2026-12-10). 주인이 스위치로
/// 끈 선택만 움직임을 끄며, 앱을 다시 켜도 남는다([MotionPrefs]).
library;

import 'package:flutter/material.dart';

import '../../session/talk_auto_start.dart';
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
  const SettingsSheet({super.key, this.autoStart});

  /// "채팅방에 들어가면 꺼진 에이전트 자동 시작". 없으면 앱 공용 값([TalkAutoStartPrefs.shared]).
  final TalkAutoStartPrefs? autoStart;

  @override
  Widget build(BuildContext context) {
    final prefs = MotionPrefs.maybeOf(context) ?? MotionPrefs.shared;
    final auto = autoStart ?? TalkAutoStartPrefs.shared;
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
              return SwitchListTile(
                key: const ValueKey('motion-switch'),
                contentPadding: const EdgeInsets.symmetric(horizontal: Space.x5),
                title: const Text('움직임'),
                subtitle: Text(
                  '점 입자 반응, 눌림·등장·전환 효과. 끄면 정적으로 보이고 배터리를 덜 씁니다.',
                  key: const ValueKey('motion-switch-subtitle'),
                  style: theme.textTheme.bodySmall?.copyWith(color: p.textMuted),
                ),
                value: prefs.effective(systemReduced: Motion.reduced(context)),
                // 주인의 선택: 시스템 설정과 관계없이 이 앱에서 쓴다.
                onChanged: (v) => prefs.enabled = v,
              );
            },
          ),
          const SectionLabel('AI 채팅방', padding: EdgeInsets.fromLTRB(Space.x5, Space.x4, Space.x5, Space.x2)),
          ListenableBuilder(
            listenable: auto,
            builder: (context, _) {
              return SwitchListTile(
                key: const ValueKey('talk-autostart-switch'),
                contentPadding: const EdgeInsets.symmetric(horizontal: Space.x5),
                title: const Text('채팅방에 들어가면 꺼진 에이전트 자동 시작'),
                subtitle: Text(
                  'PC Bridge가 다시 켜진 뒤 꺼진 에이전트를 방을 열 때 한 번 시작합니다. 이 폰에서 멈춘 에이전트는 시작하지 않습니다.',
                  style: theme.textTheme.bodySmall?.copyWith(color: p.textMuted),
                ),
                value: auto.enabled,
                onChanged: (v) => auto.enabled = v,
              );
            },
          ),
          const SizedBox(height: Space.x4),
        ],
      ),
    );
  }
}
