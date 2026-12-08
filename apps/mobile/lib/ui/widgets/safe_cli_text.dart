import 'package:flutter/material.dart';

import '../../protocol/name_rules.dart' show isForbiddenDisplayRune, isInvisibleFormatRune;
import '../theme.dart';

/// Bridge 가 폰에 보내기 전에 원격 텍스트에서 빼는 문자인지 (PROTOCOL §10.9, Rust
/// `bridge-daemon/src/rooms/live.rs` 의 `keep` 와 같은 목록). `\n`·`\t` 는 여기 들지 않는다.
///
/// C0/C1 제어 문자와 DEL, 모든 `Cf`(양방향 표시·embedding·override·isolate, zero-width
/// space·joiner, word joiner, 보이지 않는 연산자, BOM, soft hyphen, interlinear annotation,
/// tag 문자 등), U+034F(combining grapheme joiner), U+2028/2029. 짝 없는 surrogate 도 뺀다.
///
/// 이름 규칙의 금지 문자([isForbiddenDisplayRune])와 그 밖의 보이지 않는 서식 문자
/// ([isInvisibleFormatRune])를 합친 것이다(목록은 `name_rules.dart` 한 곳).
bool isHiddenRemoteChar(int r) {
  if (r == 0x0A || r == 0x09) return false;
  return isForbiddenDisplayRune(r) || isInvisibleFormatRune(r);
}

/// [text] 안의 숨은 문자([isHiddenRemoteChar]) 수. 카드가 "숨은 문자 N개" 경고에 쓴다.
int countHiddenChars(String text) {
  var n = 0;
  for (final r in text.runes) {
    if (isHiddenRemoteChar(r)) n++;
  }
  return n;
}

/// 원격 표시 이름(에이전트 이름 등)을 한 줄로 그릴 글. 숨은 문자·줄바꿈·탭을 **지우지 않고**
/// `⟨U+XXXX⟩` 로 보인다: 보이지 않는 글자 하나만 다른 두 이름이 화면에서 같게 보이지 않는다.
/// 숨은 문자가 없으면 그대로다.
String displayRemoteName(String name) {
  if (!name.runes.any((r) => r == 0x0A || r == 0x09 || isHiddenRemoteChar(r))) return name;
  final out = StringBuffer();
  for (final r in name.runes) {
    if (r == 0x0A || r == 0x09 || isHiddenRemoteChar(r)) {
      out.write('⟨U+${r.toRadixString(16).toUpperCase().padLeft(4, '0')}⟩');
    } else {
      out.writeCharCode(r);
    }
  }
  return out.toString();
}

/// CLI·원격 텍스트를 화면용으로 정리한다 (서버 정제에 대한 심층 방어). Bridge 와 같은 규칙으로
/// [isHiddenRemoteChar] 문자를 **뺀다**(§10.9). 승인 화면은 이 함수가 아니라 [revealHidden] 을
/// 쓴다(서명할 원문과 1:1 이어야 하므로 지우지 않고 보이게 한다).
String sanitizeCliText(String input) {
  final out = StringBuffer();
  for (final r in input.runes) {
    if (!isHiddenRemoteChar(r)) out.writeCharCode(r);
  }
  return out.toString();
}

/// 한 줄 값(경로 등)을 복사·표시용으로: [sanitizeCliText] 에 더해 줄바꿈·탭도 뺀다. 붙여 넣은
/// 경로가 셸에서 Enter 로 실행되지 않게 한다.
String sanitizeSingleLine(String input) =>
    sanitizeCliText(input).replaceAll(RegExp('[\n\t]'), '');

/// 승인 화면·OS 프롬프트 공통의 "보이게 하기" 규칙 (iOS `ApprovalPrompt.reveal` 과 같다).
///
/// - `\n` → `↵` 다음 실제 줄바꿈.
/// - [isHiddenRemoteChar] 문자와 `\t` → `⟨U+XXXX⟩` (대문자 hex, 최소 4자리).
/// - 그 밖의 문자는 그대로.
///
/// 아무것도 지우지 않으므로 화면의 글자는 서명할 바이트와 1:1 로 대응한다.
String revealHidden(String input) {
  final out = StringBuffer();
  for (final r in input.runes) {
    if (r == 0x0A) {
      out.write('↵\n');
    } else if (r == 0x09 || isHiddenRemoteChar(r)) {
      out.write('⟨U+${r.toRadixString(16).toUpperCase().padLeft(4, '0')}⟩');
    } else {
      out.writeCharCode(r);
    }
  }
  return out.toString();
}

/// 오른쪽에서 왼쪽으로 쓰는 강한(strong RTL) 문자인지: 히브리·아랍·시리아·타나·NKo·사마리아·
/// 만다·아랍 확장·표현형과 SMP 의 RTL 블록. 서명 화면에서 이런 글자는 둘레 글자의 표시 순서를
/// 바꿔 보이게 할 수 있으므로 ⟨U+XXXX⟩ 로 푼다([revealForSigning]).
bool isStrongRtlChar(int r) =>
    (r >= 0x0590 && r <= 0x08FF) ||
    (r >= 0xFB1D && r <= 0xFDFF) ||
    (r >= 0xFE70 && r <= 0xFEFF) ||
    (r >= 0x10800 && r <= 0x10FFF) ||
    (r >= 0x1E800 && r <= 0x1EFFF);

/// 서명 확인 화면 규칙: [revealHidden] 에 더해 강한 RTL 문자([isStrongRtlChar])도 `⟨U+XXXX⟩` 로
/// 보인다. 지우지 않으므로 화면 글자는 서명 바이트와 여전히 1:1 로 대응한다(표시 전용).
String revealForSigning(String input) {
  final out = StringBuffer();
  for (final r in input.runes) {
    if (r == 0x0A) {
      out.write('↵\n');
    } else if (r == 0x09 || isHiddenRemoteChar(r) || isStrongRtlChar(r)) {
      out.write('⟨U+${r.toRadixString(16).toUpperCase().padLeft(4, '0')}⟩');
    } else {
      out.writeCharCode(r);
    }
  }
  return out.toString();
}

/// 서버가 보낸 코드·짧은 원문을 문구에 끼울 때: 숨은 문자·줄바꿈을 빼고 [maxChars] 로 자른다.
String serverToken(String raw, {int maxChars = 80}) =>
    capDisplayLine(sanitizeSingleLine(raw), maxChars: maxChars);

/// 화면에 그리는 한 줄의 최대 글자 수(UTF-16 단위). 넘으면 자르고 [lineCutMarker] 를 붙인다.
const int maxDisplayLineChars = 4096;
const String lineCutMarker = ' … [줄 잘림]';

/// 각 줄을 [maxChars] 로 자른다(표시 전용, 원본은 바꾸지 않는다).
String capDisplayLines(String text, {int maxChars = maxDisplayLineChars}) {
  if (text.length <= maxChars) return text;
  final lines = text.split('\n');
  var changed = false;
  for (var i = 0; i < lines.length; i++) {
    if (lines[i].length > maxChars) {
      lines[i] = capDisplayLine(lines[i], maxChars: maxChars);
      changed = true;
    }
  }
  return changed ? lines.join('\n') : text;
}

/// 한 줄을 [maxChars] 로 자른다. surrogate 쌍을 가르지 않는다.
String capDisplayLine(String line, {int maxChars = maxDisplayLineChars}) {
  if (line.length <= maxChars) return line;
  var end = maxChars;
  final u = line.codeUnitAt(end - 1);
  if (u >= 0xD800 && u <= 0xDBFF) end--;
  return '${line.substring(0, end)}$lineCutMarker';
}

/// 텍스트 조각: 일반 텍스트 또는 ``` 코드 블록.
class CliSegment {
  const CliSegment(this.text, {required this.isCode});
  final String text;
  final bool isCode;
}

/// 최소한의 안전 Markdown: ``` 펜스 코드 블록만 구분한다.
/// 그 외 Markdown/HTML 은 해석하지 않고 문자 그대로 보여준다.
List<CliSegment> splitCliSegments(String text) {
  final segments = <CliSegment>[];
  final lines = text.split('\n');
  final buf = <String>[];
  var inCode = false;
  void flush() {
    if (buf.isEmpty) return;
    segments.add(CliSegment(buf.join('\n'), isCode: inCode));
    buf.clear();
  }

  for (final line in lines) {
    if (line.trimLeft().startsWith('```')) {
      flush();
      inCode = !inCode;
      continue;
    }
    buf.add(line);
  }
  flush();
  return segments;
}

/// CLI 출력 렌더러.
///
/// raw HTML 렌더링 없음, 링크 감지/자동 열기 없음 (URL 은 일반 문자열로 표시).
/// 텍스트는 선택·복사만 가능하다.
class SafeCliText extends StatelessWidget {
  const SafeCliText(this.text, {super.key, this.style});

  final String text;
  final TextStyle? style;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final segments = splitCliSegments(sanitizeCliText(text));
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        for (final s in segments)
          if (s.isCode)
            Container(
              width: double.infinity,
              margin: const EdgeInsets.symmetric(vertical: 4),
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: p.code,
                borderRadius: BorderRadius.circular(Radii.control),
                border: Border.all(color: p.border),
              ),
              child: SelectableText(
                s.text,
                style: (style ?? const TextStyle()).copyWith(
                  fontFamily: AppFonts.mono,
                  fontFamilyFallback: AppFonts.monoFallback,
                  fontSize: 13,
                ),
              ),
            )
          else
            SelectableText(s.text, style: style),
      ],
    );
  }
}

/// 원격 텍스트를 글자 그대로 그린다 (S6b). [SafeCliText] 와 달리 ``` 펜스를 해석하지 않으므로
/// 원문의 어떤 줄도 사라지지 않는다. 선택·복사 메뉴와 링크 감지가 없다(복사는 화면의 명시적
/// 버튼으로만).
class PlainRemoteText extends StatelessWidget {
  const PlainRemoteText(
    this.text, {
    super.key,
    this.style,
    this.softWrap = true,
    this.maxLines,
  });

  final String text;
  final TextStyle? style;
  final bool softWrap;
  final int? maxLines;

  @override
  Widget build(BuildContext context) => Text(
    sanitizeCliText(text),
    style: style,
    softWrap: softWrap,
    maxLines: maxLines,
    overflow: maxLines == null ? null : TextOverflow.ellipsis,
  );
}

/// 승인 화면용: [revealHidden] 규칙으로 숨은 문자를 `⟨U+XXXX⟩` 로 보여 준다. 지우거나 자르지
/// 않으며 항상 줄바꿈한다. [revealRtl] 이면 강한 RTL 문자도 풀어 보인다([revealForSigning]).
class RevealedText extends StatelessWidget {
  const RevealedText(this.text, {super.key, this.style, this.revealRtl = false});

  final String text;
  final TextStyle? style;
  final bool revealRtl;

  @override
  Widget build(BuildContext context) => Text(
    revealRtl ? revealForSigning(text) : revealHidden(text),
    style: style,
    softWrap: true,
    // 풀어 쓴 글자는 모두 왼쪽에서 오른쪽으로 읽는다.
    textDirection: revealRtl ? TextDirection.ltr : null,
  );
}
