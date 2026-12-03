import 'package:flutter/material.dart';

/// 앱 아이콘에서 추출한 색상.
abstract final class BrandColors {
  /// 아이콘 배경 네이비 (평균값).
  static const Color navy = Color(0xFF34416C);

  /// 아이콘 별(스파클) 하이라이트.
  static const Color sparkle = Color(0xFFC2D6FB);

  /// 아이콘 말풍선 흰색.
  static const Color bubble = Color(0xFFE8EDF8);
}

ThemeData buildTheme(Brightness brightness) {
  final scheme =
      ColorScheme.fromSeed(
        seedColor: BrandColors.navy,
        brightness: brightness,
      ).copyWith(
        tertiary: brightness == Brightness.dark ? BrandColors.sparkle : null,
      );
  return ThemeData(
    useMaterial3: true,
    colorScheme: scheme,
    appBarTheme: AppBarTheme(
      backgroundColor: brightness == Brightness.light
          ? BrandColors.navy
          : scheme.surface,
      foregroundColor: brightness == Brightness.light
          ? Colors.white
          : scheme.onSurface,
    ),
  );
}

/// 검증 수준 표시 색상. detected 는 경고(주황) 계열로 verified 와 명확히 구분한다.
abstract final class VerificationColors {
  static const Color detectedContainerLight = Color(0xFFFFE0B2);
  static const Color detectedOnContainerLight = Color(0xFF5D3200);
  static const Color detectedContainerDark = Color(0xFF5D3A00);
  static const Color detectedOnContainerDark = Color(0xFFFFDDB3);
}
