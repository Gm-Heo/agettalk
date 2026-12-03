/// 디자인 시스템의 작은 부품 (docs/design/ui-style.md). 색은 [AppPalette] 에서만 온다.
///
/// 상태는 색만으로 알리지 않는다: [StatusDot] 은 모양(채움·고리)이 다르고, 화면은 항상 글자를
/// 같이 보인다. 초록색은 쓰지 않는다.
library;

import 'package:flutter/material.dart';

import '../theme.dart';

/// 상태의 색 계열.
enum Tone { neutral, accent, warn, danger }

Color toneColor(AppPalette p, Tone t) => switch (t) {
  Tone.neutral => p.textMuted,
  Tone.accent => p.accent,
  Tone.warn => p.warn,
  Tone.danger => p.danger,
};

Color toneSoft(AppPalette p, Tone t) =>
    t == Tone.neutral ? p.surfaceAlt : p.soft(toneColor(p, t));

Color toneSoftBorder(AppPalette p, Tone t) =>
    t == Tone.neutral ? p.border : p.softBorder(toneColor(p, t));

/// 상태 점. [filled] 가 false 면 고리(연결 안 됨 등)로 그려 색을 못 봐도 구분된다.
class StatusDot extends StatelessWidget {
  const StatusDot({super.key, required this.tone, this.filled = true, this.size = 8});

  final Tone tone;
  final bool filled;
  final double size;

  @override
  Widget build(BuildContext context) {
    final c = toneColor(AppPalette.of(context), tone);
    return ExcludeSemantics(
      child: Container(
        width: size,
        height: size,
        decoration: BoxDecoration(
          shape: BoxShape.circle,
          color: filled ? c : null,
          border: filled ? null : Border.all(color: c, width: 1.5),
        ),
      ),
    );
  }
}

/// 점 + 글자.
class StatusLabel extends StatelessWidget {
  const StatusLabel({
    super.key,
    required this.text,
    required this.tone,
    this.filled = true,
    this.style,
    this.textKey,
    this.maxLines,
  });

  final String text;
  final Tone tone;
  final bool filled;
  final TextStyle? style;
  final Key? textKey;
  final int? maxLines;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final s = style ?? Theme.of(context).textTheme.bodySmall;
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        StatusDot(tone: tone, filled: filled),
        const SizedBox(width: 6),
        Flexible(
          child: Text(
            text,
            key: textKey,
            maxLines: maxLines,
            overflow: maxLines == null ? null : TextOverflow.ellipsis,
            style: s?.copyWith(
              color: tone == Tone.neutral ? p.textMuted : toneColor(p, tone),
            ),
          ),
        ),
      ],
    );
  }
}

/// 작은 표시 칩 (환경, 모드, 정책). [solid] 면 색을 채운다(운영 표시처럼 꼭 봐야 하는 것).
class Tag extends StatelessWidget {
  const Tag(this.text, {super.key, this.tone = Tone.neutral, this.solid = false, this.icon});

  final String text;
  final Tone tone;
  final bool solid;
  final IconData? icon;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final c = toneColor(p, tone);
    final fg = solid
        ? (tone == Tone.neutral ? p.text : (p.isDark ? p.bg : Colors.white))
        : (tone == Tone.neutral ? p.textMuted : c);
    final style = Theme.of(context).textTheme.labelSmall?.copyWith(
      color: fg,
      fontWeight: FontWeight.w700,
      letterSpacing: 0.2,
    );
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
      decoration: BoxDecoration(
        color: solid ? (tone == Tone.neutral ? p.surfaceAlt : c) : toneSoft(p, tone),
        borderRadius: BorderRadius.circular(6),
        border: solid ? null : Border.all(color: toneSoftBorder(p, tone)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          if (icon != null) ...[
            Icon(icon, size: 12, color: fg),
            const SizedBox(width: 3),
          ],
          Flexible(child: Text(text, style: style, overflow: TextOverflow.ellipsis)),
        ],
      ),
    );
  }
}

/// 둥근 사각 아바타 (방·브릿지 목록).
class AppAvatar extends StatelessWidget {
  const AppAvatar({super.key, required this.icon, this.tone = Tone.accent, this.size = 44, this.badge});

  final IconData icon;
  final Tone tone;
  final double size;

  /// 오른쪽 아래 상태 점.
  final Widget? badge;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final box = Container(
      width: size,
      height: size,
      decoration: BoxDecoration(
        color: toneSoft(p, tone),
        borderRadius: BorderRadius.circular(size * 0.3),
        border: Border.all(color: toneSoftBorder(p, tone)),
      ),
      child: Icon(icon, size: size * 0.48, color: toneColor(p, tone)),
    );
    if (badge == null) return box;
    return SizedBox(
      width: size + 4,
      height: size + 4,
      child: Stack(
        children: [
          box,
          Positioned(
            right: 0,
            bottom: 0,
            child: Container(
              padding: const EdgeInsets.all(3),
              decoration: BoxDecoration(color: p.bg, shape: BoxShape.circle),
              child: badge,
            ),
          ),
        ],
      ),
    );
  }
}

/// 둥근 안내 띠. 경고·위험 문구는 바꾸지 않고 이 틀에 담기만 한다.
class NoticeBanner extends StatelessWidget {
  const NoticeBanner({
    super.key,
    required this.tone,
    this.icon,
    this.text,
    this.child,
    this.action,
    this.margin = const EdgeInsets.fromLTRB(Space.x3, Space.x2, Space.x3, 0),
  }) : assert(text != null || child != null);

  final Tone tone;
  final IconData? icon;
  final String? text;
  final Widget? child;
  final Widget? action;
  final EdgeInsetsGeometry margin;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final c = toneColor(p, tone);
    final theme = Theme.of(context);
    final textColor = tone == Tone.neutral ? p.text : (p.isDark ? c : Color.alphaBlend(p.text.withValues(alpha: 0.35), c));
    return Container(
      width: double.infinity,
      margin: margin,
      padding: EdgeInsets.fromLTRB(Space.x3, Space.x2, action == null ? Space.x3 : Space.x1, Space.x2),
      decoration: BoxDecoration(
        color: toneSoft(p, tone),
        borderRadius: BorderRadius.circular(Radii.control),
        border: Border.all(color: toneSoftBorder(p, tone)),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.center,
        children: [
          if (icon != null) ...[
            Icon(icon, size: 18, color: c),
            const SizedBox(width: Space.x2 + 2),
          ],
          Expanded(
            child: DefaultTextStyle.merge(
              style: theme.textTheme.bodySmall?.copyWith(color: textColor, height: 1.35),
              child: child ?? Text(text!),
            ),
          ),
          if (action != null) ...[const SizedBox(width: Space.x1), action!],
        ],
      ),
    );
  }
}

/// 목록 위의 작은 구역 이름.
class SectionLabel extends StatelessWidget {
  const SectionLabel(this.text, {super.key, this.trailing, this.padding});

  final String text;
  final Widget? trailing;
  final EdgeInsetsGeometry? padding;

  @override
  Widget build(BuildContext context) {
    final style = Theme.of(context).textTheme.labelMedium;
    return Padding(
      padding: padding ?? const EdgeInsets.fromLTRB(Space.x5, Space.x5, Space.x5, Space.x2),
      child: Row(
        children: [
          Expanded(child: Text(text, style: style)),
          ?trailing,
        ],
      ),
    );
  }
}

/// 1px 경계선 카드 (그림자 없음).
class SurfaceCard extends StatelessWidget {
  const SurfaceCard({
    super.key,
    required this.child,
    this.padding = const EdgeInsets.all(Space.x4),
    this.color,
    this.borderColor,
    this.radius = Radii.card,
    this.margin,
  });

  final Widget child;
  final EdgeInsetsGeometry padding;
  final Color? color;
  final Color? borderColor;
  final double radius;
  final EdgeInsetsGeometry? margin;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    return Container(
      margin: margin,
      padding: padding,
      decoration: BoxDecoration(
        color: color ?? p.surface,
        borderRadius: BorderRadius.circular(radius),
        border: Border.all(color: borderColor ?? p.border),
      ),
      child: child,
    );
  }
}

/// 왼쪽 이름, 오른쪽 값 한 줄 (좁으면 값이 줄바꿈).
class KeyValueRow extends StatelessWidget {
  const KeyValueRow({super.key, required this.label, required this.value, this.labelWidth = 88});

  final String label;
  final Widget value;
  final double labelWidth;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 3),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: labelWidth,
            child: Text(label, style: theme.textTheme.labelMedium),
          ),
          Expanded(
            child: DefaultTextStyle.merge(style: theme.textTheme.bodySmall?.copyWith(color: AppPalette.of(context).text), child: value),
          ),
        ],
      ),
    );
  }
}

/// 앱 이름 표시.
class Wordmark extends StatelessWidget {
  const Wordmark({super.key});

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Container(
          width: 10,
          height: 10,
          decoration: BoxDecoration(
            color: p.accent,
            borderRadius: BorderRadius.circular(3),
          ),
        ),
        const SizedBox(width: 10),
        Text(
          'AGETTALK',
          style: Theme.of(context).textTheme.titleMedium?.copyWith(
            fontSize: 16,
            fontWeight: FontWeight.w700,
            letterSpacing: 2.4,
          ),
        ),
      ],
    );
  }
}

/// 가운데 빈 상태 (아이콘 타일, 제목, 설명, 동작).
class EmptyState extends StatelessWidget {
  const EmptyState({
    super.key,
    required this.icon,
    required this.title,
    this.message,
    this.action,
  });

  final IconData icon;
  final String title;
  final String? message;
  final Widget? action;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Center(
      child: SingleChildScrollView(
        padding: const EdgeInsets.symmetric(horizontal: Space.x8, vertical: Space.x6),
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 420),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              AppAvatar(icon: icon, size: 64),
              const SizedBox(height: Space.x5),
              Text(title, style: theme.textTheme.titleMedium, textAlign: TextAlign.center),
              if (message != null) ...[
                const SizedBox(height: Space.x2),
                Text(
                  message!,
                  textAlign: TextAlign.center,
                  style: theme.textTheme.bodyMedium?.copyWith(
                    color: AppPalette.of(context).textMuted,
                  ),
                ),
              ],
              if (action != null) ...[const SizedBox(height: Space.x6), action!],
            ],
          ),
        ),
      ),
    );
  }
}
