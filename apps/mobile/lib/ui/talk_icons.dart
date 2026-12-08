/// AI Talk 에이전트 아이콘 (설계 ai-talk-group §1.5).
///
/// - 내장 preset 24종: 글리프 + 색, 파일 없음. ID 는 PC 의 `PRESET_ICON_IDS` 그대로(`preset:claude`
///   … `preset:20`). `participant.state.iconPreset` 이 있으면 그것, 없으면 `adapterKind` 기본값.
/// - 사용자 PNG: 컨트롤러가 받은(크기·시그니처·sha256 만 확인한) 바이트를 플랫폼 디코더로 그린다.
///   디코딩 크기를 표시 크기로 묶고(`cacheWidth`), **디코드 오류는 언제나 preset 으로** 바꾸며 다시
///   시도하지 않는다([AiTalkController.markIconBroken]).
library;

import 'package:flutter/material.dart';

import '../protocol/ai_talk.dart';
import '../session/ai_talk_controller.dart';
import '../session/ai_talk_model.dart';

class TalkIconPreset {
  const TalkIconPreset(this.id, this.glyph, this.color);
  final String id;
  final IconData glyph;
  final Color color;
}

/// 고정 목록. ID 는 PC 관리 목록 `PRESET_ICON_IDS`([talkPresetIconIds])와 정확히 같고 순서도 같다.
const List<TalkIconPreset> presetIcons = [
  TalkIconPreset('preset:claude', Icons.auto_awesome, Color(0xFFD9825B)),
  TalkIconPreset('preset:codex', Icons.terminal, Color(0xFF7FA7C9)),
  TalkIconPreset('preset:gemini', Icons.diamond_outlined, Color(0xFF8E8CD8)),
  TalkIconPreset('preset:generic', Icons.smart_toy_outlined, Color(0xFF9A9AA0)),
  TalkIconPreset('preset:1', Icons.memory, Color(0xFF6FB3A8)),
  TalkIconPreset('preset:2', Icons.bolt, Color(0xFFE0B354)),
  TalkIconPreset('preset:3', Icons.eco_outlined, Color(0xFF7DB87A)),
  TalkIconPreset('preset:4', Icons.star_outline, Color(0xFFD6C26A)),
  TalkIconPreset('preset:5', Icons.dark_mode_outlined, Color(0xFF9DA8D6)),
  TalkIconPreset('preset:6', Icons.light_mode_outlined, Color(0xFFE3A35F)),
  TalkIconPreset('preset:7', Icons.waves, Color(0xFF5FA8D3)),
  TalkIconPreset('preset:8', Icons.view_in_ar_outlined, Color(0xFFB08ACF)),
  TalkIconPreset('preset:9', Icons.hexagon_outlined, Color(0xFF8FB8B0)),
  TalkIconPreset('preset:10', Icons.local_fire_department_outlined, Color(0xFFE07A6A)),
  TalkIconPreset('preset:11', Icons.water_drop_outlined, Color(0xFF6AB0E0)),
  TalkIconPreset('preset:12', Icons.flutter_dash, Color(0xFF64A6E8)),
  TalkIconPreset('preset:13', Icons.pets, Color(0xFFC59A74)),
  TalkIconPreset('preset:14', Icons.psychology_outlined, Color(0xFFCF8AA8)),
  TalkIconPreset('preset:15', Icons.settings_outlined, Color(0xFFA0A8B0)),
  TalkIconPreset('preset:16', Icons.rocket_launch_outlined, Color(0xFFD98C8C)),
  TalkIconPreset('preset:17', Icons.blur_on, Color(0xFF9FC2E0)),
  TalkIconPreset('preset:18', Icons.explore_outlined, Color(0xFF8CC0A0)),
  TalkIconPreset('preset:19', Icons.code, Color(0xFFB4B87A)),
  TalkIconPreset('preset:20', Icons.science_outlined, Color(0xFF90C8C8)),
];

/// 모르는 ID 면 `preset:generic`.
TalkIconPreset presetById(String id) =>
    presetIcons.firstWhere((p) => p.id == id, orElse: () => presetIcons[3]);

/// `adapterKind` 의 기본 preset.
TalkIconPreset presetFor(TalkAdapterKind k) => presetById(talkDefaultPresetId(k));

/// 참가자의 preset: 서버의 `iconPreset`(알려진 ID) > `adapterKind` 기본값.
TalkIconPreset presetOf(TalkParticipant p) => presetById(p.presetId);

/// preset 글리프를 둥근 사각에 그린다.
class TalkPresetAvatar extends StatelessWidget {
  const TalkPresetAvatar({super.key, required this.preset, this.size = 28});

  final TalkIconPreset preset;
  final double size;

  @override
  Widget build(BuildContext context) => ExcludeSemantics(
    child: Container(
      key: ValueKey('talk-avatar-preset-${preset.id}'),
      width: size,
      height: size,
      decoration: BoxDecoration(
        color: preset.color.withValues(alpha: 0.16),
        borderRadius: BorderRadius.circular(size * 0.3),
        border: Border.all(color: preset.color.withValues(alpha: 0.45)),
      ),
      child: Icon(preset.glyph, size: size * 0.56, color: preset.color),
    ),
  );
}

/// 참가자 아이콘: 사용자 PNG 가 있으면 그것, 없거나 디코드에 실패하면 preset.
class TalkAvatar extends StatelessWidget {
  const TalkAvatar({
    super.key,
    required this.participant,
    required this.talk,
    this.size = 28,
  });

  final TalkParticipant? participant;
  final AiTalkController talk;
  final double size;

  @override
  Widget build(BuildContext context) {
    final p = participant;
    // 우선순위: 사용자 PNG(디코드되면) > 서버 preset > adapterKind 기본값.
    final preset = p == null ? presetIcons[3] : presetOf(p);
    final fallback = TalkPresetAvatar(preset: preset, size: size);
    final bytes = p == null ? null : talk.iconBytes(p);
    final id = p?.iconId;
    if (bytes == null || id == null) return fallback;
    final px = (size * MediaQuery.devicePixelRatioOf(context)).round();
    return ExcludeSemantics(
      child: ClipRRect(
        borderRadius: BorderRadius.circular(size * 0.3),
        child: Image.memory(
          bytes,
          key: const ValueKey('talk-avatar-png'),
          width: size,
          height: size,
          cacheWidth: px,
          cacheHeight: px,
          fit: BoxFit.cover,
          gaplessPlayback: true,
          errorBuilder: (context, error, stack) {
            // 어떤 디코드 오류도 preset 으로(앱이 죽지 않음). 다음부터는 시도하지 않는다.
            talk.markIconBroken(id);
            return fallback;
          },
        ),
      ),
    );
  }
}
