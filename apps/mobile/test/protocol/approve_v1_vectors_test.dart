// 교차 언어 approve-v1 벡터 (docs/security/approve-v1-vectors.json, S10). Kotlin·Swift 시험도
// 같은 파일을 읽는다. 서명 입력을 한 비트도 바꾸지 않았는지 확인한다.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:agettalk/protocol/approve_v1.dart';
import 'package:agettalk/protocol/protocol_exception.dart';
import 'package:agettalk/protocol/rooms.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';

String _hex(List<int> b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

Uint8List _unhex(String s) => Uint8List.fromList([
  for (var i = 0; i < s.length; i += 2)
    int.parse(s.substring(i, i + 2), radix: 16),
]);

Map<String, Object?> _doc() {
  // `flutter test` 의 작업 폴더는 apps/mobile 이다.
  final f = File('../../docs/security/approve-v1-vectors.json');
  final doc = jsonDecode(f.readAsStringSync()) as Map<String, Object?>;
  if (doc['format'] != 'approve-v1') throw StateError('not approve-v1');
  return doc;
}

List<Map<String, Object?>> _vectors() =>
    (_doc()['vectors']! as List).cast<Map<String, Object?>>();

/// 게이트된 종류의 벡터(`gatedVectors`). 문구 빌더 입력(`build`)과 그 정확한 출력(`text`)이 있다.
List<Map<String, Object?>> _gatedVectors() =>
    (_doc()['gatedVectors']! as List).cast<Map<String, Object?>>();

/// `browser.credential`(§13.9)의 벡터(`browserVectors`). Rust 가 만든 값이다.
List<Map<String, Object?>> _browserVectors() =>
    (_doc()['browserVectors']! as List).cast<Map<String, Object?>>();

String? _buildBrowserText(Map<String, Object?> v) {
  final b = v['build']! as Map<String, Object?>;
  return browserCredentialText(
    handle: b['handle']! as String,
    siteId: b['siteId']! as String,
    revision: b['revision']! as int,
    label: b['label']! as String,
    origins: (b['origins']! as List)
        .cast<Map<String, Object?>>()
        .map((o) => BrowserShownOrigin(o['ascii']! as String, o['unicode'] as String?))
        .toList(),
    agentId: v['profileId']! as String,
    scope: BrowserRememberScope.values.firstWhere((s) => s.wire == b['remember']),
  );
}

/// [v] 의 `build` 로 Dart 문구 빌더를 부른다(Rust `tasks::*_text` 와 같은 바이트여야 한다).
String? _buildGatedText(Map<String, Object?> v) {
  final b = v['build']! as Map<String, Object?>;
  String s(String k) => b[k]! as String;
  switch (v['kind']) {
    case 'delegation.approve':
      return delegationApproveText(
        fromHandle: s('from'),
        depth: b['depth']! as int,
        mode: s('mode'),
        instruction: s('instruction'),
        actionDigest: _unhex(s('actionDigestHex')),
      );
    case 'schedule.approve':
      return scheduleApproveText(
        ScheduleSigningSpec(
          scheduleId: s('scheduleId'),
          agent: s('agent'),
          project: s('project'),
          mode: s('mode'),
          rule: s('rule'),
          maxRuntimeMs: b['maxRuntimeMs']! as int,
          instruction: s('instruction'),
        ),
      );
    case 'agent.confirm':
      return agentConfirmText(
        askerHandle: s('asker'),
        question: s('question'),
        allowed: (b['allowed']! as List).cast<String>(),
        chosen: s('chosen'),
      );
    default:
      throw StateError('not a gated kind: ${v['kind']}');
  }
}

/// 벡터 필드 → 서명 입력 필드 (빈 keyId·keyFingerprint·hostKey 는 빈 문자열).
ApprovalSigningFields _fields(Map<String, Object?> v) {
  final e = v['expect']! as Map<String, Object?>;
  return ApprovalSigningFields(
    bridgeId: v['bridgeId']! as String,
    deviceId: v['deviceId']! as String,
    challengeId: v['challengeId']! as String,
    requestId: v['requestId']! as String,
    kind: v['kind']! as String,
    roomId: v['roomId']! as String,
    sessionId: v['sessionId']! as String,
    generation: v['generation']! as int,
    target: v['target']! as String,
    profileId: v['profileId']! as String,
    profileDigest: _unhex(v['profileDigestHex']! as String),
    cwd: v['cwd']! as String,
    keyId: v['keyId']! as String,
    keyFingerprint: v['keyFingerprint']! as String,
    hostKey: v['hostKey']! as String,
    text: v['text']! as String,
    textDigest: _unhex((e['textDigest']! as String).substring(7)),
    nonce: _unhex(v['nonceHex']! as String),
    expiresAt: v['expiresAt']! as String,
  );
}

/// 벡터를 서버가 보내는 `approval.challenge` payload 로. 빈 keyId·hostKey 는 와이어에 없다.
Map<String, Object?> _wire(Map<String, Object?> v) {
  final e = v['expect']! as Map<String, Object?>;
  return {
    'v': 1,
    'challengeId': v['challengeId'],
    'kind': v['kind'],
    'bridgeId': v['bridgeId'],
    'deviceId': v['deviceId'],
    'requestId': v['requestId'],
    'roomId': v['roomId'],
    'sessionId': v['sessionId'],
    'generation': v['generation'],
    'target': v['target'],
    'profileId': v['profileId'],
    'profileDigest': 'sha256:${v['profileDigestHex']}',
    'cwd': v['cwd'],
    if ((v['keyId']! as String).isNotEmpty) 'keyId': v['keyId'],
    if ((v['keyFingerprint']! as String).isNotEmpty)
      'keyFingerprint': v['keyFingerprint'],
    if ((v['hostKey']! as String).isNotEmpty) 'hostKey': v['hostKey'],
    'text': v['text'],
    'textDigest': e['textDigest'],
    'nonce': base64Url
        .encode(_unhex(v['nonceHex']! as String))
        .replaceAll('=', ''),
    'expiresAt': v['expiresAt'],
  };
}

void main() {
  final vectors = _vectors();

  test('the file has every kind (S10, db.export of L7)', () {
    expect(vectors.map((v) => v['kind']).toList(), [
      'ssh.exec',
      'ssh.connect',
      'db.connect',
      'db.query',
      'db.export',
      'ai.approve',
    ]);
    // 게이트된 종류(§13.2)의 벡터는 `gatedVectors` 에만 있다(게이트를 켠 뒤에도 파일 구조는
    // 그대로; Rust·Kotlin·Swift 시험이 같은 키를 읽는다).
    expect(
      vectors.map((v) => v['kind']).toSet(),
      ChallengeKind.values
          .where((k) => !ApproveV1Gates.gated.contains(k))
          .map((k) => k.wire)
          .toSet(),
    );
  });

  // 2026-12-10 소유자 결정: 게이트된 세 종류 모두 켰다(Rust 빌드 게이트·Kotlin·Swift KINDS 와 함께).
  // browser.credential(2026-12-15)은 게이트에 있지만 꺼져 있다(벡터는 browserVectors).
  test('gated kinds are signable (enabled); their vectors are only in gatedVectors', () {
    for (final k in ApproveV1Gates.gated) {
      expect(vectors.where((v) => v['kind'] == k.wire), isEmpty, reason: k.wire);
    }
    final on = ApproveV1Gates.gated.difference({ChallengeKind.browserCredential});
    for (final k in on) {
      expect(ApproveV1Gates.signable(k), isTrue, reason: k.wire);
    }
    expect(ApproveV1Gates.enabled, on);
    expect(ApproveV1Gates.signable(ChallengeKind.browserCredential), isFalse);
    expect(
      _gatedVectors().map((v) => v['kind']).toSet(),
      on.map((k) => k.wire).toSet(),
    );
    expect(
      _browserVectors().map((v) => v['kind']).toSet(),
      {ChallengeKind.browserCredential.wire},
    );
  });

  for (final v in _browserVectors()) {
    final e = v['expect']! as Map<String, Object?>;
    group('browser ${v['name']}', () {
      test('Dart builder -> exactly the Rust text', () {
        expect(_buildBrowserText(v), v['text']);
      });

      test('fields -> signing input matches byte for byte', () {
        final input = approvalSigningInput(_fields(v));
        expect(input.length, e['length']);
        expect(_hex(sha256.convert(input).bytes), e['sha256']);
        expect(_hex(input), e['hex']);
        expect(hexDigestOf(utf8.encode(v['text']! as String)), e['textDigest']);
      });

      test('wire challenge -> fromChallenge gives the same bytes; gate is off', () {
        final c = ApprovalChallenge.fromPayload(_wire(v));
        expect(c.kind, ChallengeKind.browserCredential);
        expect(ApproveV1Gates.signable(c.kind), isFalse);
        expect(_hex(approvalSigningInput(ApprovalSigningFields.fromChallenge(c))), e['hex']);
      });

      test('a cwd that is not site:<siteId> or a hostKey is refused', () {
        for (final bad in [
          {..._wire(v), 'cwd': 'project:x'},
          {..._wire(v), 'cwd': 'site:site-1'},
          {..._wire(v), 'hostKey': 'SHA256:${'A' * 43}'},
        ]) {
          expect(() => ApprovalChallenge.fromPayload(bad), throwsA(isA<ProtocolException>()));
        }
      });
    });
  }

  test('browser text refuses hiding characters and a bad scope input', () {
    String? t(String label, List<BrowserShownOrigin> o) => browserCredentialText(
          handle: 'claude',
          siteId: 'site-00112233445566778899aabbccddeeff',
          revision: 1,
          label: label,
          origins: o,
          agentId: 'xp-1',
          scope: BrowserRememberScope.session,
        );
    const ok = [BrowserShownOrigin('https://a.example')];
    expect(t('Bank', ok), isNotNull);
    expect(t('Ba\u202enk', ok), isNull);
    expect(t('Bank', const [BrowserShownOrigin('https://a.example x')]), isNull);
    expect(t('Bank', const [BrowserShownOrigin('https://a.example', 'https://a.example')]), isNull);
    expect(t('Bank', const []), isNull);
  });

  // 게이트된 종류(§13.2)의 벡터: Rust 가 만든 값이다(손으로 고치지 않는다). 여기서는 Dart 문구
  // 빌더와 서명 입력 조립을 확인한다. 게이트는 켜져 있어(2026-12-10) 휴대폰이 이 바이트에
  // 서명한다(네이티브 KINDS 의 같은 벡터 시험도 켰다).
  for (final v in _gatedVectors()) {
    final e = v['expect']! as Map<String, Object?>;
    group('gated ${v['name']}', () {
      test('Dart builder -> exactly the Rust text', () {
        expect(_buildGatedText(v), v['text']);
      });

      test('fields -> signing input matches byte for byte', () {
        final input = approvalSigningInput(_fields(v));
        expect(input.length, e['length']);
        expect(_hex(sha256.convert(input).bytes), e['sha256']);
        expect(_hex(input), e['hex']);
        expect(hexDigestOf(utf8.encode(v['text']! as String)), e['textDigest']);
      });

      test('wire challenge -> fromChallenge gives the same bytes', () {
        final c = ApprovalChallenge.fromPayload(_wire(v));
        expect(c.kind.wire, v['kind']);
        expect(ApproveV1Gates.signable(c.kind), isTrue);
        expect(_hex(approvalSigningInput(ApprovalSigningFields.fromChallenge(c))), e['hex']);
      });
    });
  }

  for (final v in vectors) {
    final e = v['expect']! as Map<String, Object?>;
    group(v['name']! as String, () {
      test('fields -> signing input matches byte for byte', () {
        final input = approvalSigningInput(_fields(v));
        expect(input.length, e['length']);
        expect(_hex(sha256.convert(input).bytes), e['sha256']);
        expect(_hex(input), e['hex']);
        expect(hexDigestOf(utf8.encode(v['text']! as String)), e['textDigest']);
      });

      test('wire challenge -> fromChallenge gives the same bytes', () {
        final c = ApprovalChallenge.fromPayload(_wire(v));
        expect(c.kind.wire, v['kind']);
        final input = approvalSigningInput(
          ApprovalSigningFields.fromChallenge(c),
        );
        expect(_hex(input), e['hex']);
      });
    });
  }

  test('keyFingerprint comes exactly with keyId (L3)', () {
    final c = vectors.firstWhere((v) => v['kind'] == 'ssh.connect');
    final ok = ApprovalChallenge.fromPayload(_wire(c));
    expect(ok.keyFingerprint, c['keyFingerprint']);
    expect(
      () => ApprovalChallenge.fromPayload(
        {..._wire(c)}..remove('keyFingerprint'),
      ),
      throwsA(anything),
    );
    expect(
      () => ApprovalChallenge.fromPayload(
        {..._wire(c), 'keyFingerprint': 'sha256:not-openssh'},
      ),
      throwsA(anything),
    );
    final exec = vectors.firstWhere((v) => v['kind'] == 'ssh.exec');
    expect(
      () => ApprovalChallenge.fromPayload({
        ..._wire(exec),
        'keyFingerprint': c['keyFingerprint'],
      }),
      throwsA(anything),
    );
  });

  test('ai.approve with a keyId or hostKey on the wire is rejected', () {
    final ai = vectors.firstWhere((v) => v['kind'] == 'ai.approve');
    for (final extra in [
      {'keyId': 'key-1'},
      {'keyFingerprint': 'SHA256:AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM'},
      {'hostKey': 'SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE'},
    ]) {
      expect(
        () => ApprovalChallenge.fromPayload({..._wire(ai), ...extra}),
        throwsA(anything),
      );
    }
  });
}
