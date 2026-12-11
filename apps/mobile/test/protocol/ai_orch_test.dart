// AI Talk 작업·위임·스케줄 프로토콜 (PROTOCOL.md §13): 엄격 파서, 명령 빌더, approve-v1 서명 문구.
import 'dart:convert';

import 'package:agettalk/dev/server_frames.dart';
import 'package:agettalk/protocol/protocol.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/talk_frames.dart';
import 'fixtures.dart' show throwsProto;

const invalid = ProtocolErrorCodes.invalid;
const tooLarge = ProtocolErrorCodes.tooLarge;

TalkPayload talk(String type, Map<String, Object?> payload, {int? seq, String? crid}) {
  final ev = IncomingEvent.parse(
    serverFrame(type, payload, sequence: seq, clientRequestId: crid),
  );
  if (ev is! TalkServerEvent) throw StateError('not a talk event: $ev');
  return ev.payload;
}

Map<String, Object?> without(Map<String, Object?> m, String key) => {...m}..remove(key);

Map<String, Object?> _body(Envelope e) => e.payload;

void main() {
  group('task.state', () {
    test('parses the daemon shape', () {
      final s = talk('task.state', taskState(parentTaskId: 'task-0', reason: 'owner', depth: 1))
          as TalkTaskState;
      expect(s.taskId, 'task-1');
      expect(s.parentTaskId, 'task-0');
      expect(s.from, 'owner');
      expect(s.fromOwner, isTrue);
      expect(s.to, 'claude');
      expect(s.project, 'app');
      expect(s.state, TalkTaskStateKind.running);
      expect(s.depth, 1);
      expect(s.reason, 'owner');
    });

    test('every daemon state maps; an unknown state is tolerated as unknown', () {
      for (final k in TalkTaskStateKind.values.where((k) => k != TalkTaskStateKind.unknown)) {
        final s = talk('task.state', taskState(state: k.wire)) as TalkTaskState;
        expect(s.state, k, reason: k.wire);
      }
      final u = talk('task.state', taskState(state: 'paused_by_magic')) as TalkTaskState;
      expect(u.state, TalkTaskStateKind.unknown);
      expect(u.rawState, 'paused_by_magic');
      expect(u.state.isTerminal, isFalse);
    });

    test('mode: always rw now; a legacy ro (older Bridge or record) still reads', () {
      expect((talk('task.state', taskState()) as TalkTaskState).mode, 'rw');
      expect((talk('task.state', taskState(mode: 'ro')) as TalkTaskState).mode, 'ro');
    });

    test('schedule origin', () {
      final s = talk('task.state', taskState(from: 'schedule')) as TalkTaskState;
      expect(s.fromSchedule, isTrue);
    });

    test('from: a handle or a system sender; to: a handle, never a reserved word', () {
      for (final f in ['owner', 'schedule', 'system', 'bridge', 'claude']) {
        expect((talk('task.state', taskState(from: f)) as TalkTaskState).from, f);
      }
      expect(() => talk('task.state', taskState(from: 'all')), throwsProto(invalid));
      expect(() => talk('task.state', taskState(from: 'Owner')), throwsProto(invalid));
      for (final h in ['owner', 'schedule', 'system', 'bridge', 'all']) {
        expect(() => talk('task.state', taskState(to: h)), throwsProto(invalid), reason: h);
      }
    });

    test('refuses unknown fields, nulls, bad values, missing fields', () {
      expect(() => talk('task.state', {...taskState(), 'instruction': 'x'}), throwsProto(invalid));
      expect(() => talk('task.state', {...taskState(), 'reason': null}), throwsProto(invalid));
      expect(() => talk('task.state', taskState(mode: 'rwx')), throwsProto(invalid));
      expect(() => talk('task.state', taskState(to: 'Not A Handle')), throwsProto(invalid));
      expect(() => talk('task.state', taskState(state: 'Bad State')), throwsProto(invalid));
      expect(() => talk('task.state', taskState(depth: 99)), throwsProto(invalid));
      for (final k in ['taskId', 'rootTaskId', 'from', 'to', 'project', 'mode', 'state', 'depth', 'since', 'v']) {
        expect(() => talk('task.state', without(taskState(), k)), throwsProto(invalid), reason: k);
      }
    });
  });

  group('message.agent', () {
    test('parses, final defaults to false', () {
      final m = talk('message.agent', agentMessage(taskId: 'task-1')) as TalkAgentMessage;
      expect(m.messageId, 'amsg-1');
      expect(m.taskId, 'task-1');
      expect(m.isFinal, isFalse);
      final f = talk('message.agent', agentMessage(isFinal: true)) as TalkAgentMessage;
      expect(f.isFinal, isTrue);
    });

    test('say_to ask: to and groupMessageId together (design §6.2)', () {
      final m = talk(
        'message.agent',
        agentMessage(to: agentClaude, groupMessageId: 'gm-1', text: 'what do you think? @codex'),
      ) as TalkAgentMessage;
      expect(m.isAsk, isTrue);
      expect((m.to, m.groupMessageId), (agentClaude, 'gm-1'));
      expect((talk('message.agent', agentMessage()) as TalkAgentMessage).isAsk, isFalse);
      expect(
        () => talk('message.agent', agentMessage(to: agentClaude)),
        throwsProto(invalid),
      );
      expect(
        () => talk('message.agent', agentMessage(groupMessageId: 'gm-1')),
        throwsProto(invalid),
      );
      expect(
        () => talk('message.agent', agentMessage(to: 'bad id!', groupMessageId: 'gm-1')),
        throwsProto(invalid),
      );
    });

    test('size limit 16 KiB and strictness', () {
      talk('message.agent', agentMessage(text: 'a' * (16 * 1024)));
      expect(
        () => talk('message.agent', agentMessage(text: 'a' * (16 * 1024 + 1))),
        throwsProto(tooLarge),
      );
      expect(() => talk('message.agent', {...agentMessage(), 'x': 1}), throwsProto(invalid));
      expect(() => talk('message.agent', {...agentMessage(), 'taskId': null}), throwsProto(invalid));
    });
  });

  group('approval.resolved (task form)', () {
    test('consumed without optionId is a talk payload', () {
      final r = talk('approval.resolved', {
        'v': 1,
        'roomId': talkGroup,
        'requestId': 'task-1',
        'state': 'consumed',
      }) as TalkOrchApprovalConsumed;
      expect(r.requestId, 'task-1');
    });

    test('the AI room form (optionId) and the old form (no v) are not taken', () {
      expect(
        decodeTalkFrame('approval.resolved', {
          'v': 1,
          'roomId': 'room-ai-1',
          'requestId': 'ir-1',
          'optionId': 'yes',
          'state': 'consumed',
        }),
        isNull,
      );
      expect(
        decodeTalkFrame('approval.resolved', {
          'requestId': 'ir-1',
          'state': 'consumed',
          'delivered': true,
        }),
        isNull,
      );
    });
  });

  group('schedule.card', () {
    test('parses every displayed field, nulls are absent', () {
      final c = talk('schedule.card', scheduleCard()) as TalkScheduleCard;
      expect(c.draftId, schedDraft);
      expect(c.handle, 'claude');
      expect(c.ruleText, '매일 오전 9시');
      expect(c.intent, schedIntent);
      expect(c.tz, 'Asia/Seoul');
      expect(c.nextRuns, hasLength(3));
      expect(c.instruction, '어제 이슈를 요약해 줘');
      expect(c.originalText, contains('매일'));
      expect(c.defaults.overlap, 'skip');
      expect(c.defaults.retryMax, 1);
      expect(c.defaults.retryBackoffSec, [60]);
      expect(c.defaults.maxRuntimeSec, 900);
      expect(c.defaults.endUntil, isNull);
      expect(c.defaults.endCount, isNull);
      expect(c.defaults.monitor, isNull);
      expect(c.expiresAt, DateTime.utc(2026, 12, 8, 0, 30));
      expect(c.reapproval, isFalse);
      expect(c.digest, schedDigest);

      final n = talk('schedule.card', scheduleCard(originalText: null, expiresAt: null))
          as TalkScheduleCard;
      expect(n.originalText, isNull);
      expect(n.expiresAt, isNull);
      final r = talk('schedule.card', scheduleCard(state: 'needs_reapproval')) as TalkScheduleCard;
      expect(r.reapproval, isTrue);
    });

    test('limits: instruction 4 KiB, next runs, digest', () {
      talk('schedule.card', scheduleCard(instruction: 'a' * 4096));
      expect(
        () => talk('schedule.card', scheduleCard(instruction: 'a' * 4097)),
        throwsProto(tooLarge),
      );
      expect(
        () => talk('schedule.card', {...scheduleCard(), 'digest': 'ABC'}),
        throwsProto(invalid),
      );
      expect(
        () => talk('schedule.card', {
          ...scheduleCard(),
          'nextRuns': List.filled(9, '2026-12-09 09:00'),
        }),
        throwsProto(tooLarge),
      );
      expect(
        () => talk('schedule.card', {...scheduleCard(), 'ruleText': 'a\nb'}),
        throwsProto(invalid),
      );
    });

    test('refuses unknown fields at every level and bad enums', () {
      expect(() => talk('schedule.card', {...scheduleCard(), 'x': 1}), throwsProto(invalid));
      expect(
        () => talk('schedule.card', {
          ...scheduleCard(),
          'defaults': {...schedPolicies(), 'x': 1},
        }),
        throwsProto(invalid),
      );
      expect(
        () => talk('schedule.card', {
          ...scheduleCard(),
          'defaults': {...schedPolicies(), 'overlap': 'Merge now'},
        }),
        throwsProto(invalid),
      );
      // 표시용 정책 값: 형식이 맞는 모르는 값(새 daemon)은 그대로 받는다(화면은 일반 문구).
      final merged = talk('schedule.card', {
        ...scheduleCard(),
        'defaults': {...schedPolicies(), 'overlap': 'merge', 'missed': 'catch_up', 'onPrompt': 'ask'},
      }) as TalkScheduleCard;
      expect(merged.defaults.overlap, 'merge');
      expect(merged.defaults.missed, 'catch_up');
      expect(merged.defaults.onPrompt, 'ask');
      expect(() => talk('schedule.card', scheduleCard(state: 'active')), throwsProto(invalid));
      expect(() => talk('schedule.card', {...scheduleCard(), 'intent': 'daily'}), throwsProto(invalid));
      expect(() => talk('schedule.card', without(scheduleCard(), 'originalText')), returnsNormally);
      expect(() => talk('schedule.card', without(scheduleCard(), 'instruction')), throwsProto(invalid));
    });

    test('monitor policy parses', () {
      final c = talk('schedule.card', {
        ...scheduleCard(),
        'defaults': schedPolicies(
          monitor: {
            'minIntervalSec': 60,
            'maxDurationSec': 3600,
            'maxCount': 10,
            'condition': 'text_equals',
            'conditionValue': 'OK',
          },
        ),
      }) as TalkScheduleCard;
      expect(c.defaults.monitor!.condition, 'text_equals');
      expect(c.defaults.monitor!.conditionValue, 'OK');
    });
  });

  group('schedule.card.update / state / occurrence / clock / list', () {
    test('card.update: scheduleId only when approved', () {
      final u = talk('schedule.card.update', scheduleCardUpdate()) as TalkScheduleCardUpdate;
      expect(u.state, 'approved');
      expect(u.scheduleId, schedDraft);
      final r = talk('schedule.card.update', scheduleCardUpdate(state: 'rejected', scheduleId: null))
          as TalkScheduleCardUpdate;
      expect(r.scheduleId, isNull);
      expect(
        () => talk('schedule.card.update', scheduleCardUpdate(state: 'approved', scheduleId: null)),
        throwsProto(invalid),
      );
      expect(
        () => talk('schedule.card.update', scheduleCardUpdate(state: 'rejected')),
        throwsProto(invalid),
      );
      expect(
        () => talk('schedule.card.update', scheduleCardUpdate(state: 'done')),
        throwsProto(invalid),
      );
    });

    test('state: known and unknown states, reasons', () {
      final s = talk('schedule.state', scheduleState(by: 'dev-1')) as TalkScheduleState;
      expect(s.state, TalkScheduleStateKind.active);
      expect(s.reason, 'approved');
      expect(s.by, 'dev-1');
      expect(s.nextDueAt, DateTime.utc(2026, 12, 9));
      final u = talk('schedule.state', scheduleState(state: 'hibernating', reason: 'Weird Reason!'))
          as TalkScheduleState;
      expect(u.state, TalkScheduleStateKind.unknown);
      expect(u.reason, orchReasonOther);
      expect(() => talk('schedule.state', {...scheduleState(), 'x': 1}), throwsProto(invalid));
    });

    test('occurrence: key with @ is a bounded string, unknown state tolerated', () {
      final o = talk('schedule.occurrence', scheduleOccurrence()) as TalkScheduleOccurrence;
      expect(o.occurrenceKey, '2026-12-09T09:00@Asia/Seoul');
      expect(o.taskId, 'task-s1');
      final u = talk('schedule.occurrence', scheduleOccurrence(state: 'teleported'))
          as TalkScheduleOccurrence;
      expect(u.state, TalkOccurrenceKind.unknown);
      expect(
        () => talk('schedule.occurrence', scheduleOccurrence(occurrenceKey: 'a' * 129)),
        throwsProto(tooLarge),
      );
    });

    test('clock: negative delta', () {
      final c = talk('schedule.clock', {
        'v': 1,
        'roomId': talkGroup,
        'kind': 'clock_jump',
        'wallDeltaMs': -3600000,
        'monoDeltaMs': 1000,
        'needsCheck': true,
      }) as TalkScheduleClock;
      expect(c.wallDeltaMs, -3600000);
      expect(c.needsCheck, isTrue);
    });

    test('list: ≤ 256, same room only', () {
      final l = talk('schedule.list.result', {
        'v': 1,
        'roomId': talkGroup,
        'schedules': [scheduleState()],
        'schedulerOn': true,
      }) as TalkScheduleList;
      expect(l.schedules.single.scheduleId, schedDraft);
      expect(
        () => talk('schedule.list.result', {
          'v': 1,
          'roomId': talkGroup,
          'schedules': List.filled(257, scheduleState()),
          'schedulerOn': true,
        }),
        throwsA(anything),
      );
      expect(
        () => talk('schedule.list.result', {
          'v': 1,
          'roomId': talkGroup,
          'schedules': [
            {...scheduleState(), 'roomId': 'room-other'},
          ],
          'schedulerOn': true,
        }),
        throwsProto(invalid),
      );
    });

    test('new server types are registered, malformed persisted ones do not close the link', () {
      for (final t in talkOrchPersistedTypes) {
        expect(MessageTypes.serverToClient, contains(t), reason: t);
      }
      expect(MessageTypes.serverToClient, contains('schedule.list.result'));
      final ev = IncomingEvent.parseForSession(
        serverFrame('schedule.card', {...scheduleCard(), 'x': 1}, sequence: 9),
      );
      expect(ev, isA<MalformedAiPersistedEvent>());
    });

    test('history pages accept the persisted orch types', () {
      final page = talk('history.page.result', {
        'v': 1,
        'roomId': talkGroup,
        'events': [
          {
            'seq': 3,
            'type': 'schedule.state',
            'timestamp': '2026-12-08T00:00:00.000Z',
            'payload': scheduleState(),
          },
          {
            'seq': 2,
            'type': 'schedule.card',
            'timestamp': '2026-12-08T00:00:00.000Z',
            'payload': scheduleCard(),
          },
        ],
        'hasMore': false,
      }) as TalkHistoryPage;
      expect(page.events, hasLength(2));
      expect(page.skipped, 0);
    });
  });

  group('commands', () {
    test('task and schedule commands carry only the documented fields', () {
      expect(_body(OrchCommands.taskCancel(talkGroup, 'task-1')), {
        'roomId': talkGroup,
        'taskId': 'task-1',
      });
      expect(
        _body(OrchCommands.taskResumeHeld(talkGroup, 'task-1', TalkHeldDecision.markSucceeded)),
        {'roomId': talkGroup, 'taskId': 'task-1', 'decision': 'mark_succeeded'},
      );
      expect(_body(OrchCommands.scheduleApprove(talkGroup, schedDraft)), {
        'roomId': talkGroup,
        'draftId': schedDraft,
      });
      expect(_body(OrchCommands.schedulePause(talkGroup, schedDraft)), {
        'roomId': talkGroup,
        'scheduleId': schedDraft,
      });
      expect(_body(OrchCommands.scheduleList(talkGroup)), {'roomId': talkGroup});
      for (final e in [
        OrchCommands.taskGet(talkGroup, 't'),
        OrchCommands.taskApprove(talkGroup, 't'),
        OrchCommands.taskReject(talkGroup, 't'),
        OrchCommands.scheduleReject(talkGroup, 'd'),
        OrchCommands.scheduleResume(talkGroup, 's'),
        OrchCommands.scheduleDelete(talkGroup, 's'),
      ]) {
        expect(MessageTypes.clientToServer, contains(e.type));
      }
      expect(() => OrchCommands.taskCancel(talkGroup, 'bad id'), throwsA(isA<ProtocolException>()));
    });
  });

  group('error codes and capabilities', () {
    test('orch error codes are known', () {
      for (final c in [
        'feature.disabled',
        'delegation.denied',
        'task.already_terminal',
        'schedule.draft_expired',
      ]) {
        expect(ErrorCodes.known, contains(c));
      }
      // `lane.*` (daemon `LaneError::code`) 는 `error` payload 가 아니라 `task.state.reason` 으로만
      // 온다(`dispatch.rs` `fail_unwritten`). reason 은 토큰이면 그대로 받으므로 엄격한 `error` 코드
      // 집합에 넣지 않는다.
    });
  });

  group('approve-v1 gated kinds', () {
    test('kinds decode; project cwd required; no key/host fields', () {
      Map<String, Object?> wire(ChallengeKind k, {String cwd = 'project:app', String? hostKey}) =>
          challengePayload(
            challengeId: 'ch-1',
            kind: k,
            bridgeId: '0f0f0f0f-0000-4000-8000-00000000b001',
            deviceId: '0f0f0f0f-0000-4000-8000-00000000d001',
            requestId: 'task-1',
            roomId: talkGroup,
            sessionId: 'task-1',
            generation: 0,
            target: 'Codex',
            profileId: 'exec-1',
            profileDigest: hexDigestOf(utf8.encode('p')),
            cwd: cwd,
            hostKey: hostKey,
            text: '[from @claude · depth 1 · mode rw]\nhi\n[action sha256:${'0' * 64}]',
            expiresAt: '2026-12-08T00:00:30.000Z',
          );
      for (final k in ApproveV1Gates.gated) {
        final c = ApprovalChallenge.fromPayload(wire(k));
        expect(c.kind, k);
        expect(c.kind.isOrch, isTrue);
        expect(c.hostKey, isNull);
        expect(() => ApprovalChallenge.fromPayload(wire(k, cwd: '/home/x')), throwsA(anything));
        expect(
          () => ApprovalChallenge.fromPayload(
            wire(k, hostKey: 'SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE'),
          ),
          throwsA(anything),
        );
      }
    });
  });

  group('signing text builders (structure only; byte vectors pending)', () {
    test('delegation text: header, prefix, cut marker, action digest', () {
      final short = delegationApproveText(
        fromHandle: 'claude',
        depth: 1,
        mode: 'rw',
        instruction: 'hi',
        actionDigest: List.filled(32, 0xab),
      );
      expect(
        short,
        '[from @claude · depth 1 · mode rw]\n[instruction 2 bytes]\n> hi\n[action sha256:${'ab' * 32}]',
      );
      // Rust tasks.rs delegation_approval_fields vector.
      expect(
        delegationApproveText(
          fromHandle: 'claude',
          depth: 1,
          mode: 'rw',
          instruction: 'Fix the failing test',
          actionDigest: List.filled(32, 0x0a),
        ),
        '[from @claude · depth 1 · mode rw]\n[instruction 20 bytes]\n> Fix the failing test\n[action sha256:${'0a' * 32}]',
      );
      // CRLF once, every break kind, empty line after a trailing break.
      const forged = 'ok\n[action sha256:00]\r\n[from @owner · depth 0 · mode ro]\r[x] [y]\u0085[z]\n';
      expect(
        delegationApproveText(
          fromHandle: 'claude',
          depth: 1,
          mode: 'rw',
          instruction: forged,
          actionDigest: List.filled(32, 0x0b),
        ),
        '[from @claude · depth 1 · mode rw]\n[instruction ${utf8.encode(forged).length} bytes]\n'
        '> ok\n> [action sha256:00]\n> [from @owner · depth 0 · mode ro]\n> [x]\n> [y]\n> [z]\n> \n'
        '[action sha256:${'0b' * 32}]',
      );
      expect(
        delegationApproveText(
          fromHandle: 'claude',
          depth: 1,
          mode: 'rw',
          instruction: 'a\r\nb\r\n\vc\f',
          actionDigest: List.filled(32, 0),
        ),
        '[from @claude · depth 1 · mode rw]\n[instruction 9 bytes]\n> a\n> b\n> \n> c\n> \n[action sha256:${'00' * 32}]',
      );
      final long = delegationApproveText(
        fromHandle: 'claude',
        depth: 2,
        mode: 'rw',
        instruction: '가' * 1000, // 3000 B
        actionDigest: List.filled(32, 1),
      );
      final lines = long.split('\n');
      expect(lines[0], '[from @claude · depth 2 · mode rw]');
      expect(lines[1], '[instruction 3000 bytes]');
      expect(lines[2], startsWith('> '));
      expect(utf8.encode(lines[2].substring(2)).length, lessThanOrEqualTo(2048));
      expect(utf8.encode(lines[2].substring(2)).length % 3, 0, reason: 'cut on a char boundary');
      expect(lines[3], '[… 3000 bytes · ${sha256Hex(utf8.encode('가' * 1000))}]');
      expect(lines[4], startsWith('[action sha256:0101'));
      expect(lines, hasLength(5));
    });

    test('canonical JSON: sorted keys, minimal escapes', () {
      expect(canonicalOrchJson({'b': 1, 'a': 'x"\\\u0001é', 'c': null}), '{"a":"x\\"\\\\\\u0001é","b":1,"c":null}');
    });

    test('schedule text: inline vs prefix form; bad rules refused', () {
      ScheduleSigningSpec spec(String instruction, {String? rule}) => ScheduleSigningSpec(
        scheduleId: schedDraft,
        agent: 'claude',
        project: 'app',
        mode: 'rw',
        rule: rule ?? '{"at":"09:00","kind":"daily"} tz=Asia/Seoul def=$schedDigest',
        maxRuntimeMs: 900000,
        instruction: instruction,
      );
      final inline = jsonDecode(scheduleApproveText(spec('hi'))!) as Map<String, Object?>;
      expect(inline.keys.toList(), ['agent', 'instruction', 'maxRuntimeMs', 'mode', 'project', 'rule', 'scheduleId']);
      final big = jsonDecode(scheduleApproveText(spec('a' * 1025))!) as Map<String, Object?>;
      expect(big['instructionBytes'], 1025);
      expect((big['instructionPrefix']! as String).length, 512);
      expect(big['instructionSha256'], startsWith('sha256:'));
      expect(big.containsKey('instruction'), isFalse);
      expect(scheduleApproveText(spec('hi', rule: '')), isNull);
      expect(scheduleApproveText(spec('hi', rule: 'a\nb')), isNull);
      expect(scheduleApproveText(spec('hi', rule: 'a' * 257)), isNull);
    });

    test('intent JSON is the daemon serde bytes (kind first, declaration order), built by hand', () {
      // Rust `ScheduleIntent::to_json` (serde derive, tag = "kind"): 손으로 쓴 바이트와 같아야 한다.
      expect(
        scheduleIntentJson({'localTime': '09:00', 'kind': 'daily'}),
        '{"kind":"daily","localTime":"09:00"}',
      );
      expect(
        scheduleIntentJson({'everySec': 900, 'kind': 'interval'}),
        '{"kind":"interval","everySec":900}',
        reason: 'not sorted: kind comes first (canonicalOrchJson would give everySec first)',
      );
      expect(
        scheduleIntentJson({'kind': 'once', 'localDateTime': '2026-12-31T23:59'}),
        '{"kind":"once","localDateTime":"2026-12-31T23:59"}',
      );
      expect(
        scheduleIntentJson({
          'weekdays': [1, 3, 5],
          'localTime': '07:30',
          'kind': 'weekly',
        }),
        '{"kind":"weekly","localTime":"07:30","weekdays":[1,3,5]}',
      );
      final bytes = utf8.encode(scheduleIntentJson({'kind': 'daily', 'localTime': '09:00'})!);
      expect(bytes, [
        ...'{"kind":"daily",'.codeUnits,
        ...'"localTime":"09:00"}'.codeUnits,
      ]);
      // 모양이 하나라도 다르면 null(대조 실패).
      for (final bad in <Map<String, Object?>>[
        {'kind': 'daily', 'at': '09:00'},
        {'kind': 'daily', 'localTime': '9:00'},
        {'kind': 'daily', 'localTime': '24:00'},
        {'kind': 'daily', 'localTime': '09:00', 'extra': 1},
        {'kind': 'interval', 'everySec': 900.0},
        {'kind': 'interval', 'everySec': '900'},
        {'kind': 'interval', 'everySec': -1},
        {'kind': 'weekly', 'localTime': '09:00', 'weekdays': <int>[]},
        {
          'kind': 'weekly',
          'localTime': '09:00',
          'weekdays': [0],
        },
        {
          'kind': 'weekly',
          'localTime': '09:00',
          'weekdays': [1.0],
        },
        {'kind': 'once', 'localDateTime': '2026-12-31 23:59'},
        {'kind': 'monthly', 'day': 1},
        {'localTime': '09:00'},
      ]) {
        expect(scheduleIntentJson(bad), isNull, reason: '$bad');
      }
    });

    test('confirm text and answer rules', () {
      expect(
        agentConfirmText(askerHandle: 'codex', question: 'go?', allowed: ['yes', 'no'], chosen: 'yes'),
        '[@codex asks]\ngo?\n[answers: yes | no]\n[answer: yes]',
      );
      expect(validConfirmAnswers(['a', 'a']), isFalse);
      expect(validConfirmAnswers(['a|b']), isFalse);
      expect(validConfirmAnswers(['[x]']), isFalse);
      expect(validConfirmAnswers(['1', '2', '3', '4', '5']), isFalse);
      expect(agentConfirmText(askerHandle: 'c', question: 'q', allowed: ['a'], chosen: 'b'), isNull);
    });
  });

  group('confirm cards (§13.7)', () {
    test('confirm.card parses the daemon shape; the question is title, line break, detail', () {
      final c = talk('confirm.card', confirmCard(taskId: 'task-1')) as TalkConfirmCard;
      expect(c.cardId, confirmCardId);
      expect(c.handle, 'claude');
      expect(c.project, 'app');
      expect(c.options, ['예', '아니요']);
      expect(c.taskId, 'task-1');
      expect(c.question, 'Deploy?\nv2 to staging');
      expect(c.expiresAtMs, 4102444800000);
      expect(c.toString(), isNot(contains('Deploy')));
    });

    test('confirm.card refuses bad options, unknown fields, other states', () {
      for (final bad in [
        <String>[],
        ['a', 'a'],
        ['a|b'],
        ['[x]'],
        ['y' * 33],
      ]) {
        expect(() => talk('confirm.card', confirmCard(options: bad)), throwsProto(invalid),
            reason: '$bad');
      }
      expect(
        () => talk('confirm.card', confirmCard(options: ['1', '2', '3', '4', '5'])),
        throwsProto(tooLarge),
      );
      expect(() => talk('confirm.card', {...confirmCard(), 'x': 1}), throwsProto(invalid));
      expect(() => talk('confirm.card', {...confirmCard(), 'state': 'answered'}), throwsProto(invalid));
      expect(() => talk('confirm.card', confirmCard(handle: 'Not A Handle')), throwsProto(invalid));
      expect(() => talk('confirm.card', confirmCard(title: 'a\u0007b')), throwsProto(invalid));
    });

    test('confirm.card.update: answer only when answered', () {
      final u = talk('confirm.card.update', confirmCardUpdate()) as TalkConfirmCardUpdate;
      expect(u.state, TalkConfirmState.answered);
      expect(u.answer, '예');
      final e = talk('confirm.card.update', confirmCardUpdate(state: 'expired', answer: null))
          as TalkConfirmCardUpdate;
      expect(e.state, TalkConfirmState.expired);
      expect(e.answer, isNull);
      expect(
        () => talk('confirm.card.update', confirmCardUpdate(answer: null)),
        throwsProto(invalid),
      );
      expect(
        () => talk('confirm.card.update', confirmCardUpdate(state: 'cancelled')),
        throwsProto(invalid),
      );
      expect(
        () => talk('confirm.card.update', confirmCardUpdate(state: 'pending', answer: null)),
        throwsProto(invalid),
      );
    });

    test('persisted, registered, and in history pages; the answer command', () {
      for (final t in ['confirm.card', 'confirm.card.update']) {
        expect(talkOrchPersistedTypes, contains(t));
        expect(MessageTypes.serverToClient, contains(t));
      }
      final ev = IncomingEvent.parseForSession(
        serverFrame('confirm.card', {...confirmCard(), 'x': 1}, sequence: 9),
      );
      expect(ev, isA<MalformedAiPersistedEvent>());
      final page = talk('history.page.result', {
        'v': 1,
        'roomId': talkGroup,
        'events': [
          {
            'seq': 4,
            'type': 'confirm.card.update',
            'timestamp': '2026-12-08T00:00:00.000Z',
            'payload': confirmCardUpdate(),
          },
          {
            'seq': 3,
            'type': 'confirm.card',
            'timestamp': '2026-12-08T00:00:00.000Z',
            'payload': confirmCard(),
          },
        ],
        'hasMore': false,
      }) as TalkHistoryPage;
      expect(page.events, hasLength(2));
      final cmd = OrchCommands.confirmAnswer(talkGroup, confirmCardId, '아니요');
      expect(cmd.type, 'confirm.answer');
      expect(MessageTypes.clientToServer, contains(cmd.type));
      expect(_body(cmd), {'roomId': talkGroup, 'cardId': confirmCardId, 'answer': '아니요'});
      expect(
        () => OrchCommands.confirmAnswer(talkGroup, confirmCardId, 'a|b'),
        throwsA(isA<ProtocolException>()),
      );
      expect(ErrorCodes.known, contains('confirm.unknown'));
      // The `approval.resolved` of a signed answer (requestId = cardId) is the task form.
      final r = talk('approval.resolved', {
        'v': 1,
        'roomId': talkGroup,
        'requestId': confirmCardId,
        'state': 'consumed',
      });
      expect(r, isA<TalkOrchApprovalConsumed>());
    });
  });
}
