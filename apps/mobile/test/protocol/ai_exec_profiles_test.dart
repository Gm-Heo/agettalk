// `exec.profile.list.result` 엄격 파서 (PROTOCOL.md §11.2) 와 화면 선택지 변환.
import 'dart:convert';

import 'package:agettalk/dev/server_frames.dart';
import 'package:agettalk/protocol/ai_exec_profiles.dart';
import 'package:agettalk/protocol/ai_talk.dart' show TalkAdapterKind;
import 'package:agettalk/protocol/incoming_event.dart';
import 'package:agettalk/protocol/json_guard.dart';
import 'package:agettalk/protocol/protocol_exception.dart';
import 'package:agettalk/session/ai_talk_model.dart' show talkDefaultPresetId;
import 'package:agettalk/ui/screens/ai_exec_profile_loader.dart';
import 'package:flutter_test/flutter_test.dart';

Matcher throwsProto(String code) =>
    throwsA(isA<ProtocolException>().having((e) => e.code, 'code', code));

const digest =
    'sha256:576dd8416de5619ea001d9662291d62444d1292a38e96956bc4651c01f14bca1';

Map<String, Object?> item({
  String id = 'exec-1',
  String state = 'approved',
  int slots = 2,
  bool withDigest = true,
}) => {
  'profileId': id,
  'name': 'Claude',
  'state': state,
  'shell': false,
  'access': 'workdir',
  'partialCheck': false,
  'signAllow': true,
  'detectors': 'basic',
  'readiness': 'user_confirm',
  'resume': true,
  'cwdSlots': [
    for (var i = 0; i < slots; i++) {'index': i},
  ],
  if (withDigest) 'profileDigest': digest,
};

Map<String, Object?> result(
  List<Map<String, Object?>> items, {
  bool truncated = false,
}) => {'v': 1, 'items': items, 'truncated': truncated};

/// JSON 왕복(서버가 보내는 모양 그대로).
AiExecProfileList parse(Map<String, Object?> p) =>
    AiExecProfileList.fromPayload(decodeStrictJsonObject(jsonEncode(p)));

Map<String, Object?> withField(Map<String, Object?> m, String k, Object? v) => {
  ...m,
  k: v,
};
Map<String, Object?> without(Map<String, Object?> m, String k) =>
    {...m}..remove(k);

void main() {
  test('the documented shape decodes', () {
    final l = parse(
      result([
        item(),
        item(
          id: 'exec-2',
          state: 'needs_reapproval',
          slots: 1,
          withDigest: false,
        ),
      ]),
    );
    expect(l.truncated, isFalse);
    expect(l.items, hasLength(2));
    final a = l.items[0];
    expect(a.profileId, 'exec-1');
    expect(a.name, 'Claude');
    expect(a.usable, isTrue);
    expect(a.signAllow, isTrue);
    expect(a.detectors, isTrue);
    expect(a.readiness, AiExecReadiness.userConfirm);
    expect(a.resume, isTrue);
    expect(a.cwdCount, 2);
    expect(a.profileDigest, digest);
    expect(l.items[1].state, AiExecProfileState.needsReapproval);
    expect(l.items[1].profileDigest, isNull);
    expect(a.toString(), isNot(contains('Claude')));
    expect(parse(result([], truncated: true)).truncated, isTrue);
    expect(AiExecProfileTypes.list, 'exec.profile.list');
    expect(AiExecProfileTypes.result, 'exec.profile.list.result');
    expect(AiExecProfileList.requestPayload, isEmpty);
  });

  test('a folder is an index only: a path or name field is refused', () {
    for (final slot in [
      {'index': 0, 'path': r'C:\Users\alice\proj'},
      {'index': 0, 'label': 'x', 'path': 'y'},
      {'index': 0, 'label': null},
      {'index': 0, 'label': ''},
      {'index': 0, 'label': 5},
      {'index': 0, 'name': 'alice'},
      {'path': r'C:\Users\alice'},
    ]) {
      expect(
        () => parse(
          result([
            withField(item(), 'cwdSlots', [slot]),
          ]),
        ),
        throwsProto(ProtocolErrorCodes.invalid),
        reason: '$slot',
      );
    }
    for (final k in [
      'canonicalPath',
      'requestedPath',
      'args',
      'resumeArgs',
      'env',
      'cwd',
      'cwdChoices',
    ]) {
      expect(
        () => parse(result([withField(item(), k, 'x')])),
        throwsProto(ProtocolErrorCodes.invalid),
        reason: k,
      );
    }
  });

  test('indexes are 0..n-1 in order, 0..16 of them', () {
    // 0개: 단체방용 프로필(작업 폴더 없음).
    expect(parse(result([item(slots: 0)])).items.single.cwdCount, 0);
    for (final slots in <Object?>[
      [
        {'index': 1},
      ],
      [
        {'index': 0},
        {'index': 0},
      ],
      [
        {'index': -1},
      ],
      [
        {'index': '0'},
      ],
      [0],
    ]) {
      expect(
        () => parse(result([withField(item(), 'cwdSlots', slots)])),
        throwsProto(ProtocolErrorCodes.invalid),
        reason: '$slots',
      );
    }
    expect(parse(result([item(slots: 16)])).items.single.cwdCount, 16);
    expect(
      () => parse(result([item(slots: 17)])),
      throwsProto(ProtocolErrorCodes.tooLarge),
    );
  });

  test('every field is checked', () {
    final base = item();
    for (final k in base.keys.where((k) => k != 'profileDigest')) {
      expect(
        () => parse(result([without(base, k)])),
        throwsProto(ProtocolErrorCodes.invalid),
        reason: 'missing $k',
      );
      expect(
        () => parse(result([withField(base, k, null)])),
        throwsProto(ProtocolErrorCodes.invalid),
        reason: 'null $k',
      );
    }
    for (final (k, v) in <(String, Object?)>[
      ('profileId', 'a b'),
      ('name', ''),
      ('name', 'bad\u202ename'),
      ('state', 'disabled'),
      ('shell', 'false'),
      ('access', 'full'),
      ('detectors', 'all'),
      ('readiness', 'auto'),
      ('resume', 1),
      ('profileDigest', 'sha256:AB'),
      ('profileDigest', null),
    ]) {
      expect(
        () => parse(result([withField(base, k, v)])),
        throwsProto(ProtocolErrorCodes.invalid),
        reason: '$k=$v',
      );
    }
    expect(
      () => parse(result([withField(base, 'name', 'x' * 257)])),
      throwsProto(ProtocolErrorCodes.tooLarge),
    );
    expect(
      () => parse(result([item(state: 'needs_reapproval')])),
      throwsProto(ProtocolErrorCodes.invalid),
      reason: 'a digest only with approved',
    );
    expect(
      () => parse(result([item(), item()])),
      throwsProto(ProtocolErrorCodes.invalid),
      reason: 'duplicate profileId',
    );
    expect(
      () => parse(result([withField(base, 'extra', 1)])),
      throwsProto(ProtocolErrorCodes.invalid),
    );
  });

  test('the envelope payload is strict and capped', () {
    expect(
      () => parse({'items': [], 'truncated': false}),
      throwsProto(ProtocolErrorCodes.invalid),
    );
    expect(
      () => parse({...result([]), 'v': 2}),
      throwsProto(ProtocolErrorCodes.invalid),
    );
    expect(
      () => parse(without(result([]), 'truncated')),
      throwsProto(ProtocolErrorCodes.invalid),
    );
    expect(
      () => parse({...result([]), 'extra': true}),
      throwsProto(ProtocolErrorCodes.invalid),
    );
    expect(
      () => parse(result([])..['items'] = [1]),
      throwsProto(ProtocolErrorCodes.invalid),
    );
    final many = [for (var i = 0; i < 129; i++) item(id: 'exec-$i')];
    expect(() => parse(result(many)), throwsProto(ProtocolErrorCodes.tooLarge));
    expect(parse(result(many.sublist(0, 128))).items, hasLength(128));
  });

  test('choices: approved only, one caption per folder number, no path', () {
    final l = parse(
      result([
        withField(item(slots: 3), 'shell', true),
        item(id: 'exec-2', state: 'needs_reapproval', withDigest: false),
      ]),
    );
    final c = aiProfileChoicesFrom(l);
    expect(c, hasLength(1));
    expect(c.single.profileId, 'exec-1');
    expect(c.single.shell, isTrue);
    expect(c.single.cwdLabels, List.filled(3, aiCwdSlotCaption));
  });

  test('a folder label is optional text up to 64 bytes', () {
    final l = parse(
      result([
        withField(item(slots: 3), 'cwdSlots', [
          {'index': 0, 'label': 'api'},
          {'index': 1},
          {'index': 2, 'label': '한' * 21},
        ]),
      ]),
    );
    expect(l.items.single.cwdLabels, ['api', null, '한' * 21]);
    expect(l.items.single.cwdCount, 3);
    expect(parse(result([item()])).items.single.cwdLabels, [null, null]);
    expect(
      () => parse(
        result([
          withField(item(), 'cwdSlots', [
            {'index': 0, 'label': 'x' * 65},
          ]),
        ]),
      ),
      throwsProto(ProtocolErrorCodes.tooLarge),
    );
    expect(
      parse(
        result([
          withField(item(), 'cwdSlots', [
            {'index': 0, 'label': 'x' * 64},
            {'index': 1},
          ]),
        ]),
      ).items.single.cwdLabels.first,
      hasLength(64),
    );
  });

  test('group metadata: unknown adapterKind is "unknown", a reserved handle is shown but not invitable', () {
    final l = parse(
      result([
        {...item(), 'handle': 'claude', 'adapterKind': 'claude'},
        {...item(id: 'exec-2'), 'handle': 'llama', 'adapterKind': 'llama_cli'},
        {...item(id: 'exec-3'), 'handle': 'owner', 'adapterKind': 'codex'},
        item(id: 'exec-4'),
      ]),
    );
    final [a, b, c, d] = l.items;
    expect(a.adapterKind, TalkAdapterKind.claude);
    expect(a.handle, 'claude');
    expect(a.invitable, isTrue);
    expect(b.adapterKind, TalkAdapterKind.unknown, reason: 'well-formed but new: generic icon');
    expect(talkDefaultPresetId(b.adapterKind), 'preset:generic');
    expect(b.invitable, isTrue);
    expect(c.handle, isNull, reason: 'reserved: not routable');
    expect(c.reservedHandle, 'owner');
    expect(c.invitable, isFalse);
    expect(c.name, 'Claude', reason: 'still listed');
    expect(d.adapterKind, TalkAdapterKind.generic, reason: 'absent → generic');
    expect(d.handle, isNull);
    expect(d.reservedHandle, isNull);
    for (final h in ['all', 'schedule', 'system', 'bridge']) {
      expect(parse(result([{...item(), 'handle': h}])).items.single.reservedHandle, h);
    }
    // 형식이 틀린 값은 여전히 거부한다.
    for (final (k, v) in const [
      ('adapterKind', 'Claude!'),
      ('adapterKind', ''),
      ('handle', 'Claude'),
      ('handle', 'a b'),
    ]) {
      expect(
        () => parse(result([withField(item(), k, v)])),
        throwsProto(ProtocolErrorCodes.invalid),
        reason: '$k=$v',
      );
    }
  });

  test('the session decodes such a list as a list (no close, no malformed-list failure)', () {
    final ev = IncomingEvent.parseForSession(
      serverFrame(
        AiExecProfileTypes.result,
        result([
          {...item(), 'handle': 'system', 'adapterKind': 'grok'},
        ]),
        clientRequestId: '6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b',
      ),
    );
    expect(ev, isA<ExecProfileListEvent>());
    final p = (ev as ExecProfileListEvent).list.items.single;
    expect(p.adapterKind, TalkAdapterKind.unknown);
    expect(p.reservedHandle, 'system');
  });

  test('choices carry cwdCount and sanitized folder titles', () {
    final c = aiProfileChoicesFrom(
      parse(
        result([
          withField(item(slots: 3), 'cwdSlots', [
            {'index': 0, 'label': 'a\u202eb\nc'},
            {'index': 1},
            {'index': 2, 'label': '​'},
          ]),
        ]),
      ),
    ).single;
    expect(c.cwdCount, 3);
    expect(c.cwdChoices, 3);
    expect(c.cwdTitle(0), 'abc');
    expect(c.cwdTitle(1), '폴더 2');
    expect(c.cwdTitle(2), '폴더 3');
  });
}
