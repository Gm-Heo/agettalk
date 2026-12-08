// AI Talk 라우팅 포트 (crates/bridge-rooms/src/talk.rs 의 parse_routing·resolve_routing).
// 공유 벡터 docs/security/ai-talk-routing-vectors.json 의 모든 사례가 Rust 와 같은 결과여야 한다.
import 'dart:convert';
import 'dart:io';

import 'package:agettalk/protocol/ai_talk_routing.dart';
import 'package:flutter_test/flutter_test.dart';

List<Map<String, Object?>> _vectors() {
  // 작업 폴더는 apps/mobile.
  final raw = File('../../docs/security/ai-talk-routing-vectors.json').readAsStringSync();
  return [for (final v in jsonDecode(raw) as List<Object?>) v! as Map<String, Object?>];
}

List<TalkRouteParticipant> _participants(Object? raw) {
  final out = <TalkRouteParticipant>[];
  for (final entry in raw! as List<Object?>) {
    final p = entry! as Map<String, Object?>;
    out.add(
      TalkRouteParticipant(
        agentId: p['agentId']! as String,
        handle: p['handle']! as String,
        enabled: p['enabled']! as bool,
        manualLimited: p['manualLimited']! as bool,
        invited: p['invited']! as bool,
      ),
    );
  }
  return out;
}

void main() {
  final vectors = _vectors();

  test('the shared vector file has at least 30 cases with unique names', () {
    expect(vectors.length, greaterThanOrEqualTo(30));
    final names = {for (final v in vectors) v['name']};
    expect(names.length, vectors.length);
  });

  for (final v in vectors) {
    test('vector ${v['name']}', () {
      final text = v['text']! as String;
      final participants = _participants(v['participants']);
      final projects = [for (final p in v['projects']! as List<Object?>) p! as String];
      final expectMap = v['expect']! as Map<String, Object?>;
      final error = expectMap['error'] as String?;

      TalkParsedMessage? parsed;
      TalkRouteError? parseError;
      try {
        parsed = parseTalkRouting(text);
      } on TalkRouteError catch (e) {
        parseError = e;
      }

      if (parseError != null) {
        // 파싱 단계 오류(empty_body·too_many_tokens, 멘션처럼 보이는 단어의 unknown_agent·
        // unknown_project)는 토큰 목록을 내지 않는다. 오류 토큰이 있으면 같아야 한다.
        expect(parseError.code, error, reason: 'parse error');
        expect(expectMap.containsKey('tokens'), isFalse);
        if (expectMap.containsKey('token')) {
          expect(parseError.token, expectMap['token'], reason: 'error token');
        }
        return;
      }
      final p = parsed!;
      if (expectMap.containsKey('tokens')) {
        expect([for (final t in p.tokens) t.display], expectMap['tokens'], reason: 'tokens');
      }
      if (expectMap.containsKey('body')) {
        expect(p.body, expectMap['body'], reason: 'body');
      }

      if (error != null) {
        expect(
          () => resolveTalkRouting(p.tokens, participants, projects),
          throwsA(
            isA<TalkRouteError>()
                .having((e) => e.code, 'code', error)
                .having((e) => e.token, 'token', expectMap['token']),
          ),
        );
        return;
      }
      final r = resolveTalkRouting(p.tokens, participants, projects);
      expect(r.targets, expectMap['targets'], reason: 'targets');
      expect(r.project, expectMap['project'], reason: 'project');
    });
  }

  group('helpers', () {
    test('U+FEFF is not whitespace (Rust char::is_whitespace)', () {
      expect(isRustWhitespace(0xFEFF), isFalse);
      expect(isRustWhitespace(0x3000), isTrue);
      expect(isRustWhitespace(0x85), isTrue);
    });

    test('one trailing comma or colon is stripped from a token', () {
      final p = parseTalkRouting('@claude, @codex: hi');
      expect([for (final t in p.tokens) t.display], ['@claude', '@codex']);
      expect(p.body, 'hi');
    });

    test('project names (2026-12-08 rule): Unicode letters/digits first, then also . _ -', () {
      for (final ok in const [
        '왔다감',
        '내폴더',
        'app',
        'web-shop',
        'v1.2',
        'a_b',
        '9lives',
        'Ünïcødé',
        'con2', // 장치 이름이 아님
      ]) {
        expect(isValidProjectName(ok), isTrue, reason: ok);
      }
      for (final bad in const [
        '',
        '.hidden',
        '-x',
        '_x',
        'trail.',
        'two words',
        'a/b',
        'a,b',
        'a+b',
        'a@b',
        'a#b',
        'con',
        'NUL.txt',
        'com1.tar.gz',
        '🙂',
        'a​b',
      ]) {
        expect(isValidProjectName(bad), isFalse, reason: bad);
      }
      expect(isValidProjectName('가' * 42), isTrue, reason: '42 chars, 126 bytes');
      expect(isValidProjectName('가' * 43), isFalse, reason: '129 bytes');
      expect(isValidProjectName('a' * 64), isTrue);
      expect(isValidProjectName('a' * 65), isFalse, reason: 'over 64 characters');
      final p = parseTalkRouting('#왔다감 빌드');
      expect([for (final t in p.tokens) t.display], ['#왔다감']);
      expect(p.body, '빌드');
    });

    test('reserved handles (all, owner, schedule, system, bridge) are never handles or tokens', () {
      for (final w in const ['all', 'owner', 'schedule', 'system', 'bridge']) {
        expect(isValidHandle(w), isFalse, reason: w);
        expect(reservedHandles, contains(w));
      }
      for (final ok in const ['owners', 'schedule2', 'system-a', 'bridge_x', 'my-owner']) {
        expect(isValidHandle(ok), isTrue, reason: ok);
      }
      // `@owner` 는 토큰이 아니다(`@all` 만 전원 토큰). 접두에서 멘션처럼 보이므로 모두에게 보내지 않고
      // 거부한다(fail closed, Rust `mistyped_mention`).
      expect(talkTokenOf('@owner'), isNull);
      expect(talkTokenOf('@OWNER,'), isNull);
      expect(talkTokenOf('@all'), const TalkRouteToken.all());
      for (final (text, token) in const [
        ('@owner hi', '@owner'),
        ('@claude @System: hi', '@System:'),
        ('@BRIDGE, hi', '@BRIDGE,'),
        ('@schedule 매일', '@schedule'),
      ]) {
        expect(
          () => parseTalkRouting(text),
          throwsA(
            isA<TalkRouteError>()
                .having((e) => e.code, 'code', 'unknown_agent')
                .having((e) => e.token, 'token', token),
          ),
          reason: text,
        );
      }
      // 본문 가운데의 `@owner` 는 그대로 본문이다.
      expect(parseTalkRouting('@claude ask @owner').body, 'ask @owner');
    });

    test('preview never throws and reports the first error', () {
      final pv = previewTalkRouting(
        '@nobody hi',
        const [TalkRouteParticipant(agentId: 'a1', handle: 'claude')],
        const [],
      );
      expect(pv.error?.code, 'unknown_agent');
      expect(pv.routing, isNull);
    });
  });
}
