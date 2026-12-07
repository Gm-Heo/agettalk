/// 디자인 시스템 (docs/design/ui-style.md "Futuristic Minimalism" + "Mono Dusk", 소유자 지정 2026-12-07).
///
/// - 색: [AppPalette] (다크가 기본, 라이트도 같은 역할). 흑백 위주, 강조는 흰색(라이트는 검정),
///   경고·위험만 색, 초록색 없음, 그라데이션·글로우·유리 효과 없음.
/// - 형태: 그림자 없이 1px 경계선. 모서리 카드 16, 말풍선 18, 입력창·버튼 12 ([Radii]).
/// - 간격: 4의 배수 ([Space]). 화면 좌우 여백 16–20.
/// - 글꼴: 제목·상태·숫자·라벨은 고정폭(JetBrains Mono 번들, [AppFonts]), 본문 문장은 시스템 산세리프.
/// - 움직임: 150–200ms 페이드·이동만, 시스템의 동작 줄이기 설정을 따른다 ([Motion]).
///
/// 화면 코드는 [AppPalette.of] 와 이 파일의 상수만 쓴다(색 값을 직접 쓰지 않는다).
library;

import 'package:flutter/cupertino.dart' show CupertinoPageTransitionsBuilder;
import 'package:flutter/material.dart';

/// 색 역할 (ui-style.md "색" 표). [ThemeData.extensions] 로 들어간다.
@immutable
class AppPalette extends ThemeExtension<AppPalette> {
  const AppPalette({
    required this.bg,
    required this.surface,
    required this.surfaceAlt,
    required this.border,
    required this.text,
    required this.textMuted,
    required this.textDim,
    required this.headlineDim,
    required this.accent,
    required this.onAccent,
    required this.warn,
    required this.danger,
    required this.code,
  });

  /// 다크(기본). Mono Dusk.
  static const AppPalette dark = AppPalette(
    bg: Color(0xFF0B0B0C),
    surface: Color(0xFF121213),
    surfaceAlt: Color(0xFF1A1A1C),
    border: Color(0xFF242426),
    text: Color(0xFFEDEDED),
    textMuted: Color(0xFF8C8C90),
    textDim: Color(0xFF5A5A5E),
    headlineDim: Color(0xFF6E6E73),
    accent: Color(0xFFFFFFFF),
    onAccent: Color(0xFF0B0B0C),
    warn: Color(0xFFFFB86B),
    danger: Color(0xFFFF6B7A),
    code: Color(0xFF0E0E0F),
  );

  /// 라이트: 다크의 흑백을 뒤집은 값. 강조는 검정.
  static const AppPalette light = AppPalette(
    bg: Color(0xFFF6F6F6),
    surface: Color(0xFFFFFFFF),
    surfaceAlt: Color(0xFFEFEFEF),
    border: Color(0xFFE0E0E0),
    text: Color(0xFF121213),
    textMuted: Color(0xFF5F5F63),
    textDim: Color(0xFFA0A0A4),
    headlineDim: Color(0xFF86868B),
    accent: Color(0xFF0B0B0C),
    onAccent: Color(0xFFFFFFFF),
    warn: Color(0xFF9A4800),
    danger: Color(0xFFC02B3C),
    code: Color(0xFFF0F0F0),
  );

  /// 바탕.
  final Color bg;

  /// 카드·입력창.
  final Color surface;

  /// 카드 안의 한 단계 위 표면(요약 칸, 행 카드).
  final Color surfaceAlt;

  /// 1px 경계선.
  final Color border;
  final Color text;
  final Color textMuted;

  /// 더 흐린 글자(비활성·장식). 본문 글자에는 쓰지 않는다(대비 AA 미만).
  final Color textDim;

  /// 큰 제목([DimHeadline])에서 강조하지 않는 단어. 큰 글자 AA(3:1) 이상.
  final Color headlineDim;

  /// 유일한 강조색(다크는 흰색, 라이트는 검정).
  final Color accent;
  final Color onAccent;
  final Color warn;
  final Color danger;

  /// 터미널·코드 블록 바탕.
  final Color code;

  bool get isDark => bg.computeLuminance() < 0.2;

  /// 강조·경고·위험 색을 표면 위에 옅게 깐 배경(유리·그라데이션 아님, 단색).
  Color soft(Color tone) => Color.alphaBlend(tone.withValues(alpha: isDark ? 0.13 : 0.08), surface);

  /// [soft] 위의 경계선.
  Color softBorder(Color tone) => Color.alphaBlend(tone.withValues(alpha: isDark ? 0.38 : 0.30), surface);

  Color get accentSoft => soft(accent);
  Color get warnSoft => soft(warn);
  Color get dangerSoft => soft(danger);

  /// 테마에 확장이 없으면(시험의 기본 MaterialApp 등) 밝기에 맞는 기본값.
  static AppPalette of(BuildContext context) {
    final theme = Theme.of(context);
    return theme.extension<AppPalette>() ??
        (theme.brightness == Brightness.dark ? dark : light);
  }

  @override
  AppPalette copyWith({
    Color? bg,
    Color? surface,
    Color? surfaceAlt,
    Color? border,
    Color? text,
    Color? textMuted,
    Color? textDim,
    Color? headlineDim,
    Color? accent,
    Color? onAccent,
    Color? warn,
    Color? danger,
    Color? code,
  }) => AppPalette(
    bg: bg ?? this.bg,
    surface: surface ?? this.surface,
    surfaceAlt: surfaceAlt ?? this.surfaceAlt,
    border: border ?? this.border,
    text: text ?? this.text,
    textMuted: textMuted ?? this.textMuted,
    textDim: textDim ?? this.textDim,
    headlineDim: headlineDim ?? this.headlineDim,
    accent: accent ?? this.accent,
    onAccent: onAccent ?? this.onAccent,
    warn: warn ?? this.warn,
    danger: danger ?? this.danger,
    code: code ?? this.code,
  );

  @override
  AppPalette lerp(AppPalette? other, double t) {
    if (other == null) return this;
    Color l(Color a, Color b) => Color.lerp(a, b, t)!;
    return AppPalette(
      bg: l(bg, other.bg),
      surface: l(surface, other.surface),
      surfaceAlt: l(surfaceAlt, other.surfaceAlt),
      border: l(border, other.border),
      text: l(text, other.text),
      textMuted: l(textMuted, other.textMuted),
      textDim: l(textDim, other.textDim),
      headlineDim: l(headlineDim, other.headlineDim),
      accent: l(accent, other.accent),
      onAccent: l(onAccent, other.onAccent),
      warn: l(warn, other.warn),
      danger: l(danger, other.danger),
      code: l(code, other.code),
    );
  }
}

/// 간격 (4의 배수).
abstract final class Space {
  static const double x1 = 4;
  static const double x2 = 8;
  static const double x3 = 12;
  static const double x4 = 16;
  static const double x5 = 20;
  static const double x6 = 24;
  static const double x8 = 32;

  /// 화면 좌우 여백.
  static const double page = 16;
}

/// 모서리.
abstract final class Radii {
  static const double card = 16;
  static const double bubble = 18;
  static const double control = 12;

  /// 하단 둥근 입력창.
  static const double input = 24;
  static const double chip = 8;

  /// 말풍선의 꼬리 쪽 모서리.
  static const double bubbleTail = 6;
}

/// 움직임: 150–200ms, 페이드·이동만. 동작 줄이기가 켜져 있으면 0.
abstract final class Motion {
  static const Duration fast = Duration(milliseconds: 150);
  static const Duration normal = Duration(milliseconds: 200);

  static bool reduced(BuildContext context) =>
      MediaQuery.maybeDisableAnimationsOf(context) ?? false;

  static Duration of(BuildContext context, [Duration d = normal]) =>
      reduced(context) ? Duration.zero : d;
}

/// 글꼴. 고정폭은 번들한 JetBrains Mono(OFL, Regular·Medium), 본문 문장은 시스템 산세리프.
/// JetBrains Mono 에 한글이 없어 한글은 [monoFallback] 뒤 시스템 글꼴로 그려진다.
abstract final class AppFonts {
  static const String mono = 'JetBrainsMono';
  static const List<String> monoFallback = ['monospace', 'Menlo', 'Courier New', 'Courier'];

  /// 제목·상태·숫자·라벨·터미널·코드·지문용 고정폭.
  static TextStyle monoStyle({double? fontSize, Color? color, FontWeight? fontWeight, double? height}) =>
      TextStyle(
        fontFamily: mono,
        fontFamilyFallback: monoFallback,
        fontSize: fontSize,
        color: color,
        fontWeight: fontWeight,
        height: height,
      );
}

/// 페이지 전환: 200ms 페이드 + 짧은 위쪽 이동. 동작 줄이기가 켜져 있으면 바로 바뀐다.
class _FadeSlidePageTransitionsBuilder extends PageTransitionsBuilder {
  const _FadeSlidePageTransitionsBuilder();

  @override
  Duration get transitionDuration => Motion.normal;

  @override
  Widget buildTransitions<T>(
    PageRoute<T> route,
    BuildContext context,
    Animation<double> animation,
    Animation<double> secondaryAnimation,
    Widget child,
  ) {
    if (Motion.reduced(context)) return child;
    final curved = CurvedAnimation(parent: animation, curve: Curves.easeOutCubic);
    return FadeTransition(
      opacity: curved,
      child: SlideTransition(
        position: Tween(begin: const Offset(0, 0.02), end: Offset.zero).animate(curved),
        child: child,
      ),
    );
  }
}

ThemeData buildTheme(Brightness brightness) {
  final p = brightness == Brightness.dark ? AppPalette.dark : AppPalette.light;
  final dark = brightness == Brightness.dark;
  final scheme = ColorScheme(
    brightness: brightness,
    primary: p.accent,
    onPrimary: p.onAccent,
    primaryContainer: p.accentSoft,
    onPrimaryContainer: p.text,
    secondary: p.accent,
    onSecondary: p.onAccent,
    secondaryContainer: p.accentSoft,
    onSecondaryContainer: p.text,
    tertiary: p.warn,
    onTertiary: dark ? p.bg : Colors.white,
    tertiaryContainer: p.warnSoft,
    onTertiaryContainer: dark ? p.warn : const Color(0xFF6B3200),
    error: p.danger,
    onError: dark ? p.bg : Colors.white,
    errorContainer: p.dangerSoft,
    onErrorContainer: dark ? const Color(0xFFFFA3AD) : const Color(0xFF8E1B2A),
    surface: p.bg,
    onSurface: p.text,
    onSurfaceVariant: p.textMuted,
    surfaceDim: p.bg,
    surfaceBright: p.surfaceAlt,
    surfaceContainerLowest: p.bg,
    surfaceContainerLow: p.surface,
    surfaceContainer: p.surface,
    surfaceContainerHigh: p.surfaceAlt,
    surfaceContainerHighest: dark ? const Color(0xFF1F1F21) : const Color(0xFFE8E8E8),
    outline: dark ? const Color(0xFF3A3A3D) : const Color(0xFFC4C4C6),
    outlineVariant: p.border,
    shadow: Colors.black,
    scrim: Colors.black,
    inverseSurface: p.text,
    onInverseSurface: p.bg,
    inversePrimary: dark ? AppPalette.light.accent : AppPalette.dark.accent,
    surfaceTint: Colors.transparent,
  );

  final base = ThemeData(
    useMaterial3: true,
    brightness: brightness,
    colorScheme: scheme,
  );
  final t = base.textTheme.apply(bodyColor: p.text, displayColor: p.text);
  // 제목·라벨은 고정폭(번들 JetBrains Mono는 Regular·Medium만: 굵기는 w500 까지만 쓴다).
  const mono = AppFonts.mono;
  const monoFb = AppFonts.monoFallback;
  final textTheme = t.copyWith(
    headlineSmall: t.headlineSmall?.copyWith(
      fontFamily: mono,
      fontFamilyFallback: monoFb,
      fontWeight: FontWeight.w500,
      letterSpacing: -0.4,
    ),
    titleLarge: t.titleLarge?.copyWith(
      fontFamily: mono,
      fontFamilyFallback: monoFb,
      fontSize: 20,
      fontWeight: FontWeight.w500,
      letterSpacing: -0.3,
    ),
    titleMedium: t.titleMedium?.copyWith(
      fontFamily: mono,
      fontFamilyFallback: monoFb,
      fontSize: 15,
      fontWeight: FontWeight.w500,
      letterSpacing: -0.2,
    ),
    titleSmall: t.titleSmall?.copyWith(
      fontFamily: mono,
      fontFamilyFallback: monoFb,
      fontSize: 13.5,
      fontWeight: FontWeight.w500,
    ),
    bodyLarge: t.bodyLarge?.copyWith(fontSize: 16, height: 1.45),
    bodyMedium: t.bodyMedium?.copyWith(fontSize: 14, height: 1.45),
    bodySmall: t.bodySmall?.copyWith(fontSize: 12.5, height: 1.4, color: p.textMuted),
    labelLarge: t.labelLarge?.copyWith(fontSize: 14, fontWeight: FontWeight.w600),
    labelMedium: t.labelMedium?.copyWith(
      fontFamily: mono,
      fontFamilyFallback: monoFb,
      fontSize: 11.5,
      fontWeight: FontWeight.w500,
      letterSpacing: 0.2,
      color: p.textMuted,
    ),
    labelSmall: t.labelSmall?.copyWith(
      fontFamily: mono,
      fontFamilyFallback: monoFb,
      fontSize: 10.5,
      fontWeight: FontWeight.w500,
      letterSpacing: 0.3,
      color: p.textMuted,
    ),
  );

  const controlShape = RoundedRectangleBorder(
    borderRadius: BorderRadius.all(Radius.circular(Radii.control)),
  );
  final cardShape = RoundedRectangleBorder(
    borderRadius: const BorderRadius.all(Radius.circular(Radii.card)),
    side: BorderSide(color: p.border),
  );
  OutlineInputBorder inputBorder(Color c, [double w = 1]) => OutlineInputBorder(
    borderRadius: const BorderRadius.all(Radius.circular(Radii.control)),
    borderSide: BorderSide(color: c, width: w),
  );
  final buttonText = textTheme.labelLarge;
  final disabledBg = dark ? const Color(0xFF1A1A1C) : const Color(0xFFE8E8E8);
  final disabledFg = p.textMuted.withValues(alpha: 0.7);

  return base.copyWith(
    scaffoldBackgroundColor: p.bg,
    canvasColor: p.bg,
    dividerColor: p.border,
    splashFactory: InkRipple.splashFactory,
    splashColor: p.accent.withValues(alpha: 0.10),
    highlightColor: p.accent.withValues(alpha: 0.06),
    hoverColor: p.accent.withValues(alpha: 0.04),
    focusColor: p.accent.withValues(alpha: 0.12),
    textTheme: textTheme,
    extensions: [p],
    visualDensity: VisualDensity.standard,
    materialTapTargetSize: MaterialTapTargetSize.padded,
    pageTransitionsTheme: const PageTransitionsTheme(
      builders: {
        TargetPlatform.android: _FadeSlidePageTransitionsBuilder(),
        TargetPlatform.fuchsia: _FadeSlidePageTransitionsBuilder(),
        TargetPlatform.windows: _FadeSlidePageTransitionsBuilder(),
        TargetPlatform.linux: _FadeSlidePageTransitionsBuilder(),
        // iOS 는 가장자리 밀어 뒤로 가기 동작을 유지한다(이동 전환).
        TargetPlatform.iOS: CupertinoPageTransitionsBuilder(),
        TargetPlatform.macOS: CupertinoPageTransitionsBuilder(),
      },
    ),
    appBarTheme: AppBarTheme(
      backgroundColor: p.bg,
      foregroundColor: p.text,
      surfaceTintColor: Colors.transparent,
      elevation: 0,
      scrolledUnderElevation: 0,
      centerTitle: false,
      titleSpacing: Space.x4,
      toolbarHeight: 52,
      iconTheme: IconThemeData(color: p.text, size: 22),
      actionsIconTheme: IconThemeData(color: p.textMuted, size: 22),
      titleTextStyle: textTheme.titleMedium?.copyWith(fontSize: 16),
      // 얇은 상단 바: 높이 52, 경계선은 거의 보이지 않게.
      shape: Border(bottom: BorderSide(color: p.border.withValues(alpha: 0.7))),
    ),
    cardTheme: CardThemeData(
      color: p.surface,
      surfaceTintColor: Colors.transparent,
      elevation: 0,
      margin: EdgeInsets.zero,
      shape: cardShape,
      clipBehavior: Clip.antiAlias,
    ),
    dividerTheme: DividerThemeData(color: p.border, thickness: 1, space: 1),
    filledButtonTheme: FilledButtonThemeData(
      style: ButtonStyle(
        minimumSize: const WidgetStatePropertyAll(Size(64, 48)),
        padding: const WidgetStatePropertyAll(EdgeInsets.symmetric(horizontal: Space.x5)),
        shape: const WidgetStatePropertyAll(controlShape),
        elevation: const WidgetStatePropertyAll(0),
        textStyle: WidgetStatePropertyAll(buttonText),
        backgroundColor: WidgetStateProperty.resolveWith(
          (s) => s.contains(WidgetState.disabled) ? disabledBg : p.accent,
        ),
        foregroundColor: WidgetStateProperty.resolveWith(
          (s) => s.contains(WidgetState.disabled) ? disabledFg : p.onAccent,
        ),
        overlayColor: WidgetStatePropertyAll(p.onAccent.withValues(alpha: 0.10)),
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: ButtonStyle(
        minimumSize: const WidgetStatePropertyAll(Size(64, 48)),
        padding: const WidgetStatePropertyAll(EdgeInsets.symmetric(horizontal: Space.x4)),
        shape: const WidgetStatePropertyAll(controlShape),
        textStyle: WidgetStatePropertyAll(buttonText),
        foregroundColor: WidgetStateProperty.resolveWith(
          (s) => s.contains(WidgetState.disabled) ? disabledFg : p.text,
        ),
        backgroundColor: WidgetStatePropertyAll(p.surface),
        side: WidgetStateProperty.resolveWith(
          (s) => BorderSide(
            color: s.contains(WidgetState.focused) ? p.accent : p.border,
          ),
        ),
        overlayColor: WidgetStatePropertyAll(p.accent.withValues(alpha: 0.08)),
      ),
    ),
    textButtonTheme: TextButtonThemeData(
      style: ButtonStyle(
        minimumSize: const WidgetStatePropertyAll(Size(48, 44)),
        padding: const WidgetStatePropertyAll(EdgeInsets.symmetric(horizontal: Space.x3)),
        shape: const WidgetStatePropertyAll(controlShape),
        textStyle: WidgetStatePropertyAll(buttonText),
        foregroundColor: WidgetStateProperty.resolveWith(
          (s) => s.contains(WidgetState.disabled) ? disabledFg : p.accent,
        ),
        overlayColor: WidgetStatePropertyAll(p.accent.withValues(alpha: 0.08)),
      ),
    ),
    iconButtonTheme: IconButtonThemeData(
      style: ButtonStyle(
        shape: const WidgetStatePropertyAll(controlShape),
        overlayColor: WidgetStatePropertyAll(p.accent.withValues(alpha: 0.08)),
      ),
    ),
    floatingActionButtonTheme: FloatingActionButtonThemeData(
      backgroundColor: p.accent,
      foregroundColor: p.onAccent,
      elevation: 0,
      focusElevation: 0,
      hoverElevation: 0,
      highlightElevation: 0,
      disabledElevation: 0,
      extendedTextStyle: buttonText,
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.all(Radius.circular(Radii.card)),
      ),
    ),
    inputDecorationTheme: InputDecorationThemeData(
      filled: true,
      fillColor: p.surface,
      isDense: false,
      contentPadding: const EdgeInsets.symmetric(horizontal: 14, vertical: 14),
      border: inputBorder(p.border),
      enabledBorder: inputBorder(p.border),
      disabledBorder: inputBorder(p.border.withValues(alpha: 0.6)),
      focusedBorder: inputBorder(p.accent, 1.5),
      errorBorder: inputBorder(p.danger),
      focusedErrorBorder: inputBorder(p.danger, 1.5),
      hintStyle: textTheme.bodyMedium?.copyWith(color: p.textMuted),
      labelStyle: textTheme.bodyMedium?.copyWith(color: p.textMuted),
      floatingLabelStyle: textTheme.bodyMedium?.copyWith(color: p.accent),
      helperStyle: textTheme.bodySmall,
      errorStyle: textTheme.bodySmall?.copyWith(color: p.danger),
      prefixIconColor: p.textMuted,
      suffixIconColor: p.textMuted,
    ),
    chipTheme: ChipThemeData(
      backgroundColor: p.surface,
      selectedColor: p.accentSoft,
      disabledColor: p.surfaceAlt,
      side: BorderSide(color: p.border),
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.all(Radius.circular(Radii.chip)),
      ),
      labelStyle: textTheme.labelMedium?.copyWith(color: p.text),
      secondaryLabelStyle: textTheme.labelMedium?.copyWith(color: p.text),
      checkmarkColor: p.accent,
      iconTheme: IconThemeData(color: p.textMuted, size: 16),
      padding: const EdgeInsets.symmetric(horizontal: Space.x1, vertical: 0),
      showCheckmark: true,
    ),
    bottomSheetTheme: BottomSheetThemeData(
      backgroundColor: p.surface,
      modalBackgroundColor: p.surface,
      surfaceTintColor: Colors.transparent,
      elevation: 0,
      modalElevation: 0,
      dragHandleColor: p.border,
      dragHandleSize: const Size(36, 4),
      showDragHandle: false,
      modalBarrierColor: Colors.black.withValues(alpha: dark ? 0.6 : 0.35),
      shape: RoundedRectangleBorder(
        borderRadius: const BorderRadius.vertical(top: Radius.circular(Radii.card)),
        side: BorderSide(color: p.border),
      ),
      clipBehavior: Clip.antiAlias,
    ),
    dialogTheme: DialogThemeData(
      backgroundColor: p.surface,
      surfaceTintColor: Colors.transparent,
      elevation: 0,
      shape: cardShape,
      titleTextStyle: textTheme.titleMedium?.copyWith(fontSize: 18),
      contentTextStyle: textTheme.bodyMedium,
      barrierColor: Colors.black.withValues(alpha: dark ? 0.6 : 0.35),
    ),
    snackBarTheme: SnackBarThemeData(
      behavior: SnackBarBehavior.floating,
      backgroundColor: p.text,
      contentTextStyle: textTheme.bodyMedium?.copyWith(color: p.bg),
      actionTextColor: dark ? AppPalette.light.accent : AppPalette.dark.accent,
      elevation: 0,
      shape: controlShape,
      insetPadding: const EdgeInsets.fromLTRB(Space.page, 0, Space.page, Space.x3),
    ),
    popupMenuTheme: PopupMenuThemeData(
      color: p.surface,
      surfaceTintColor: Colors.transparent,
      elevation: 0,
      shape: RoundedRectangleBorder(
        borderRadius: const BorderRadius.all(Radius.circular(Radii.control)),
        side: BorderSide(color: p.border),
      ),
      textStyle: textTheme.bodyMedium,
      labelTextStyle: WidgetStateProperty.resolveWith(
        (s) => textTheme.bodyMedium?.copyWith(
          color: s.contains(WidgetState.disabled) ? disabledFg : p.text,
        ),
      ),
      menuPadding: const EdgeInsets.symmetric(vertical: Space.x1),
    ),
    listTileTheme: ListTileThemeData(
      iconColor: p.textMuted,
      textColor: p.text,
      titleTextStyle: textTheme.bodyLarge?.copyWith(fontWeight: FontWeight.w500),
      subtitleTextStyle: textTheme.bodySmall,
      contentPadding: const EdgeInsets.symmetric(horizontal: Space.x4),
      shape: controlShape,
      minVerticalPadding: Space.x2,
    ),
    switchTheme: SwitchThemeData(
      thumbColor: WidgetStateProperty.resolveWith(
        (s) => s.contains(WidgetState.selected) ? p.onAccent : p.textMuted,
      ),
      trackColor: WidgetStateProperty.resolveWith(
        (s) => s.contains(WidgetState.selected) ? p.accent : p.surfaceAlt,
      ),
      trackOutlineColor: WidgetStateProperty.resolveWith(
        (s) => s.contains(WidgetState.selected) ? p.accent : p.border,
      ),
    ),
    checkboxTheme: CheckboxThemeData(
      fillColor: WidgetStateProperty.resolveWith(
        (s) => s.contains(WidgetState.selected) ? p.accent : Colors.transparent,
      ),
      checkColor: WidgetStatePropertyAll(p.onAccent),
      side: BorderSide(color: p.textMuted, width: 1.5),
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.all(Radius.circular(4)),
      ),
    ),
    radioTheme: RadioThemeData(
      fillColor: WidgetStateProperty.resolveWith(
        (s) => s.contains(WidgetState.selected) ? p.accent : p.textMuted,
      ),
    ),
    progressIndicatorTheme: ProgressIndicatorThemeData(
      color: p.accent,
      linearTrackColor: p.border,
      circularTrackColor: Colors.transparent,
    ),
    tooltipTheme: TooltipThemeData(
      decoration: BoxDecoration(
        color: p.text,
        borderRadius: const BorderRadius.all(Radius.circular(Radii.chip)),
      ),
      textStyle: textTheme.bodySmall?.copyWith(color: p.bg),
      waitDuration: const Duration(milliseconds: 400),
    ),
    badgeTheme: BadgeThemeData(
      backgroundColor: p.accent,
      textColor: p.onAccent,
      textStyle: textTheme.labelSmall?.copyWith(fontWeight: FontWeight.w700),
    ),
    textSelectionTheme: TextSelectionThemeData(
      cursorColor: p.accent,
      selectionColor: p.accent.withValues(alpha: 0.30),
      selectionHandleColor: p.accent,
    ),
    scrollbarTheme: ScrollbarThemeData(
      thumbColor: WidgetStatePropertyAll(p.textMuted.withValues(alpha: 0.4)),
      radius: const Radius.circular(4),
      thickness: const WidgetStatePropertyAll(4),
    ),
    iconTheme: IconThemeData(color: p.textMuted, size: 22),
  );
}
