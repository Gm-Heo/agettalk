// 에이전트 브라우저 세션 모델 (PROTOCOL.md §13.9·§13.10): capability 로만 켜짐, 보기 열기·ack·닫기(잠금·
// 끊김), 프레임은 메모리에 마지막 한 장, 저장된 로그인 요청 → 기간 선택 → challenge 대조 → 서명.
import 'dart:convert';
import 'dart:typed_data';

import 'package:agettalk/dev/fake_approval_key_store.dart';
import 'package:agettalk/dev/server_frames.dart' show challengePayload;
import 'package:agettalk/protocol/protocol.dart';
import 'package:agettalk/session/ai_room_model.dart';
import 'package:agettalk/session/ai_talk_controller.dart';
import 'package:agettalk/session/ai_talk_model.dart';
import 'package:agettalk/session/room_repository.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/browser_jpeg.dart';
import '../support/fake_bridge.dart';
import '../support/fake_timers.dart';
import '../support/talk_frames.dart';

const epochA = '0123456789abcdef0123456789abcdef';
const requestId = 'bcr-0123456789abcdef0123456789abcdef';
const siteId = 'site-0123456789abcdef0123456789abcdef';

Uint8List jpeg() => browserJpeg(320, 200);

Map<String, Object?> browserState({
  String state = 'agent',
  String? origin = 'https://example.com',
}) => {
  'v': 1,
  'roomId': talkGroup,
  'agentId': agentClaude,
  'state': state,
  'origin': ?(state == 'off' ? null : origin),
  'tabs': state == 'off' ? 0 : 1,
};

Map<String, Object?> browserFrame(int id, {Object? action}) => {
  'v': 1,
  'roomId': talkGroup,
  'agentId': agentClaude,
  'frameId': id,
  'w': 320,
  'h': 200,
  'jpeg': base64.encode(jpeg()),
  'masked': false,
  'action': ?action,
};

Map<String, Object?> credRequest({int revision = 2}) => {
  'v': 1,
  'roomId': talkGroup,
  'requestId': requestId,
  'agentId': agentClaude,
  'handle': 'claude',
  'laneId': laneClaude,
  'siteId': siteId,
  'revision': revision,
  'label': '회사 메일',
  'origins': [
    {'ascii': 'https://mail.example.com'},
  ],
  'scopes': ['session', '1d', '7d', '30d'],
  'createdAtMs': 1797000000000,
};

String credText(BrowserRememberScope s, {int revision = 2}) => browserCredentialText(
  handle: 'claude',
  siteId: siteId,
  revision: revision,
  label: '회사 메일',
  origins: const [BrowserShownOrigin('https://mail.example.com')],
  agentId: agentClaude,
  scope: s,
)!;

class H {
  H({bool view = true, bool cred = true, bool activity = true, bool control = true}) {
    connector = FakeConnector(
      historyEpoch: epochA,
      aiGroup: true,
      aiActivity: activity,
      extraCaps: [
        if (view) 'browser.view.v1',
        if (cred) 'browser.credential.v1',
        if (control) 'browser.control.v1',
      ],
    );
    repo = RoomRepository(
      bridgeId: fbBridgeId,
      deviceId: fbDeviceId,
      displayName: 'PC',
      connector: connector,
      approvalKeys: keys,
      monotonic: () => timers.now,
      wallClock: () => DateTime.utc(2026, 12, 16),
      aiTimer: timers.create,
    );
  }

  late final FakeConnector connector;
  final timers = FakeTimers();
  final keys = FakeApprovalKeyStore();
  late final RoomRepository repo;

  AiTalkController get talk => repo.talks.room(talkGroup)!;
  FakeConnection get bridge => connector.current;

  Future<void> connect() async {
    await repo.connect();
    await pumpEventQueue();
    bridge.event('room.list.result', {
      'rooms': [groupState()],
    }, crid: bridge.crid(bridge.last('room.list')));
    await pumpEventQueue();
    bridge.event('sync.complete', {
      'sequence': 0,
      'historyEpoch': epochA,
      'historyUnavailable': <String>[],
    }, crid: bridge.crid(bridge.last('sync.request')));
    await pumpEventQueue();
    await ev('participant.state', participant(state: 'running'));
  }

  Future<void> ev(String type, Map<String, Object?> p, {String? crid}) async {
    bridge.event(type, p, roomId: p['roomId'] as String?, crid: crid);
    await pumpEventQueue();
  }

  Map<String, Object?> challenge(
    String text, {
    String cwd = 'site:$siteId',
    String id = requestId,
  }) => challengePayload(
    challengeId: 'ch-1',
    kind: ChallengeKind.browserCredential,
    bridgeId: fbBridgeId,
    deviceId: fbDeviceId,
    requestId: id,
    roomId: talkGroup,
    sessionId: 'ses-1',
    generation: 1,
    target: 'Claude',
    profileId: agentClaude,
    profileDigest: hexDigestOf(utf8.encode('profile')),
    cwd: cwd,
    text: text,
    expiresAt: '2026-12-16T00:00:30.000Z',
  );
}

void main() {
  remoteControlTests();
  group('live view (§13.10)', () {
    test(
      'activity.watch asks for browser.state only when the Bridge announces browser.view.v1',
      () async {
        final old = H(view: false);
        addTearDown(old.repo.dispose);
        await old.connect();
        expect(old.bridge.payload(old.bridge.last('activity.watch')), {'roomId': talkGroup});
        expect(old.talk.browserViewVisible, isFalse);
        expect(() => old.talk.openBrowserView(agentClaude), throwsStateError);
        expect(old.bridge.ofType('browser.view.open'), isEmpty);

        final h = H();
        addTearDown(h.repo.dispose);
        await h.connect();
        expect(h.bridge.payload(h.bridge.last('activity.watch')), {
          'roomId': talkGroup,
          'browser': true,
        });
        await h.ev('browser.state', browserState());
        expect(h.talk.browserState(agentClaude)!.mode, TalkBrowserMode.agent);
        expect(h.talk.browserStates.single.origin, 'https://example.com');
        await h.ev('browser.state', browserState(state: 'off'));
        expect(h.talk.browserState(agentClaude), isNull);
      },
    );

    test('open → frames kept in memory, one ack per shown frame → close', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      h.talk.openBrowserView(agentClaude);
      final open = h.bridge.last('browser.view.open');
      expect(h.bridge.payload(open), {'roomId': talkGroup, 'agentId': agentClaude});
      // The cached frame can come before the answer.
      await h.ev('browser.frame', browserFrame(4));
      await h.ev('browser.state', browserState(), crid: h.bridge.crid(open));
      final v = h.talk.browserView!;
      expect(v.opened, isTrue);
      expect(v.frame!.frameId, 4);
      h.talk.browserFrameShown(4);
      h.talk.browserFrameShown(4);
      expect(h.bridge.ofType('browser.view.ack').length, 1, reason: 'acked once');
      expect(h.bridge.payload(h.bridge.last('browser.view.ack')), {
        'roomId': talkGroup,
        'agentId': agentClaude,
        'frameId': 4,
      });
      // An older or another agent's frame is dropped.
      await h.ev('browser.frame', browserFrame(3));
      expect(h.talk.browserView!.frame!.frameId, 4);
      await h.ev('browser.frame', {...browserFrame(9), 'agentId': agentCodex});
      expect(h.talk.browserView!.frame!.frameId, 4);
      await h.ev(
        'browser.frame',
        browserFrame(5, action: {'kind': 'type', 'text': '••••', 'at': '2026-12-16T00:00:00Z'}),
      );
      expect(h.talk.browserView!.action!.text, '••••');
      // Off: the last picture goes.
      await h.ev('browser.state', browserState(state: 'off'));
      expect(h.talk.browserView!.frame, isNull);
      h.talk.closeBrowserView();
      expect(h.talk.browserView, isNull);
      expect(h.bridge.payload(h.bridge.last('browser.view.close')), {
        'roomId': talkGroup,
        'agentId': agentClaude,
      });
      // A frame after the close is not kept.
      await h.ev('browser.frame', browserFrame(6));
      expect(h.talk.browserView, isNull);
    });

    test('the app lock closes the view (and tells the Bridge); link loss drops it', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      h.talk.openBrowserView(agentClaude);
      await h.ev('browser.state', browserState());
      await h.ev('browser.frame', browserFrame(1));
      h.repo.lock();
      expect(h.talk.browserView, isNull);
      expect(h.bridge.ofType('browser.view.close').length, 1);
      expect(h.talk.browserState(agentClaude), isNull, reason: 'origins are cleared on lock');
      await h.ev('browser.frame', browserFrame(2));
      expect(h.talk.browserView, isNull);
      expect(() => h.talk.openBrowserView(agentClaude), throwsStateError);
      h.repo.unlock();
      h.talk.openBrowserView(agentClaude);
      h.bridge.drop();
      await pumpEventQueue();
      expect(h.talk.browserView, isNull);
      expect(h.talk.browserStates, isEmpty);
    });

    test(
      'silence for 15 s marks the view stale and drops the last frame; the next state heals it',
      () async {
        final h = H();
        addTearDown(h.repo.dispose);
        await h.connect();
        h.talk.openBrowserView(agentClaude);
        await h.ev(
          'browser.state',
          browserState(),
          crid: h.bridge.crid(h.bridge.last('browser.view.open')),
        );
        await h.ev('browser.frame', browserFrame(1));
        h.timers.advance(const Duration(seconds: 10));
        // The Bridge's keepalive resets the watch.
        await h.ev('browser.state', browserState());
        h.timers.advance(const Duration(seconds: 14));
        expect(h.talk.browserView!.stale, isFalse);
        expect(h.talk.browserView!.frame, isNotNull);
        h.timers.advance(const Duration(seconds: 2));
        expect(h.talk.browserView!.stale, isTrue);
        expect(h.talk.browserView!.frame, isNull, reason: 'a frozen picture is not shown as live');
        await h.ev('browser.state', browserState());
        expect(h.talk.browserView!.stale, isFalse);
        await h.ev('browser.frame', browserFrame(2));
        expect(h.talk.browserView!.frame!.frameId, 2);
      },
    );

    test(
      'a frame whose JPEG header disagrees with w/h is never shown (strict: the link ends)',
      () async {
        final h = H();
        addTearDown(h.repo.dispose);
        await h.connect();
        h.talk.openBrowserView(agentClaude);
        await h.ev('browser.frame', {...browserFrame(1), 'w': 321});
        expect(h.talk.browserView?.frame, isNull);
      },
    );

    test('closing the room closes the view on the Bridge too', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      h.talk.openBrowserView(agentClaude);
      final talk = h.talk;
      talk.dispose();
      expect(h.bridge.payload(h.bridge.last('browser.view.close')), {
        'roomId': talkGroup,
        'agentId': agentClaude,
      });
      expect(talk.browserView, isNull);
    });

    test('a refused open leaves an error on the view', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      h.talk.openBrowserView(agentClaude);
      await h.ev('error', {
        'code': 'feature.disabled',
        'message': 'off',
      }, crid: h.bridge.crid(h.bridge.last('browser.view.open')));
      expect(h.talk.browserView!.error, 'feature.disabled');
      expect(h.talk.lastError, isNull, reason: 'not a chat error');
    });
  });

  group('saved-login approval (§13.9)', () {
    Future<(H, TalkBrowserCredItem)> request({bool cred = true}) async {
      final h = H(cred: cred);
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev('browser.credential.request', credRequest());
      return (h, h.talk.browserCredItem(requestId)!);
    }

    test('scope → challenge matched with the scope → signed → approved', () async {
      final (h, c) = await request();
      expect(c.awaiting, isTrue);
      h.talk.approveBrowserCred(c, BrowserRememberScope.day7);
      final req = h.bridge.last('browser.credential.approve');
      expect(h.bridge.payload(req), {'roomId': talkGroup, 'requestId': requestId, 'scope': '7d'});
      await h.ev(
        'approval.challenge',
        h.challenge(credText(BrowserRememberScope.day7)),
        crid: h.bridge.crid(req),
      );
      expect(c.flow!.stage, TalkSignStage.challenged);
      c.flow!.markShown();
      h.timers.advance(AiRoomLimits.approvalDwell);
      await h.talk.confirmOrchSignature(c);
      expect(h.keys.signCalls.single.kind, 'browser.credential');
      final sign = h.bridge.last('approval.sign');
      await h.ev('approval.resolved', {
        'v': 1,
        'roomId': talkGroup,
        'requestId': requestId,
        'state': 'consumed',
      }, crid: h.bridge.crid(sign));
      expect(c.flow!.stage, TalkSignStage.done);
      await h.ev('browser.credential.update', {
        'v': 1,
        'roomId': talkGroup,
        'requestId': requestId,
        'state': 'approved',
        'atMs': 1,
      });
      expect(c.state, TalkBrowserCredState.approved);
      expect(c.awaiting, isFalse);
      h.talk.dismissBrowserCred(c);
      expect(h.talk.browserCredRequests, isEmpty);
    });

    test('a challenge for another scope, site, request or text is refused, never signed', () async {
      for (final bad in <Map<String, Object?> Function(H)>[
        (h) => h.challenge(credText(BrowserRememberScope.day30)),
        (h) => h.challenge(
          credText(BrowserRememberScope.day7),
          cwd: 'site:site-ffffffffffffffffffffffffffffffff',
        ),
        (h) => h.challenge(credText(BrowserRememberScope.day7, revision: 3)),
        (h) => h.challenge(
          credText(BrowserRememberScope.day7),
          id: 'bcr-ffffffffffffffffffffffffffffffff',
        ),
        (h) => {...h.challenge(credText(BrowserRememberScope.day7)), 'target': 'Codex'},
      ]) {
        final (h, c) = await request();
        h.talk.approveBrowserCred(c, BrowserRememberScope.day7);
        await h.ev(
          'approval.challenge',
          bad(h),
          crid: h.bridge.crid(h.bridge.last('browser.credential.approve')),
        );
        expect(c.flow!.stage, TalkSignStage.refused);
        expect(h.keys.signCalls, isEmpty);
      }
    });

    test('without browser.credential.v1 the kind stays gated (matched, not signed)', () async {
      final (h, c) = await request(cred: false);
      h.talk.approveBrowserCred(c, BrowserRememberScope.session);
      await h.ev(
        'approval.challenge',
        h.challenge(credText(BrowserRememberScope.session)),
        crid: h.bridge.crid(h.bridge.last('browser.credential.approve')),
      );
      expect(c.flow!.stage, TalkSignStage.refused);
      expect(c.flow!.error, 'approval.kind_gated');
      expect(h.keys.signCalls, isEmpty);
    });

    test('reject, another device answering, and approvals list/revoke', () async {
      final (h, c) = await request();
      h.talk.rejectBrowserCred(c);
      final rej = h.bridge.last('browser.credential.reject');
      expect(h.bridge.payload(rej), {'roomId': talkGroup, 'requestId': requestId});
      await h.ev('browser.credential.update', {
        'v': 1,
        'roomId': talkGroup,
        'requestId': requestId,
        'state': 'rejected',
        'atMs': 1,
      }, crid: h.bridge.crid(rej));
      expect(c.state, TalkBrowserCredState.rejected);

      final (h2, c2) = await request();
      h2.talk.approveBrowserCred(c2, BrowserRememberScope.day1);
      await h2.ev('browser.credential.update', {
        'v': 1,
        'roomId': talkGroup,
        'requestId': requestId,
        'state': 'cancelled',
        'atMs': 1,
      });
      expect(c2.flow!.stage, TalkSignStage.voided);

      h2.talk.requestBrowserApprovals();
      final list = h2.bridge.last('browser.credential.list');
      final approvals = {
        'v': 1,
        'roomId': talkGroup,
        'approvals': [
          {
            'approvalId': 'bap-1',
            'siteId': siteId,
            'label': '회사 메일',
            'agentId': agentClaude,
            'expiresAtMs': 1797600000000,
            'session': false,
          },
        ],
      };
      await h2.ev('browser.credential.approvals', approvals, crid: h2.bridge.crid(list));
      expect(h2.talk.browserApprovals!.single.approvalId, 'bap-1');
      h2.talk.revokeBrowserApproval('bap-1');
      expect(h2.bridge.payload(h2.bridge.last('browser.credential.revoke')), {
        'roomId': talkGroup,
        'approvalId': 'bap-1',
      });
      await h2.ev('browser.credential.approvals', {
        ...approvals,
        'approvals': <Object?>[],
      }, crid: h2.bridge.crid(h2.bridge.last('browser.credential.revoke')));
      expect(h2.talk.browserApprovals, isEmpty);
      // An unasked list is ignored.
      await h2.ev('browser.credential.approvals', approvals);
      expect(h2.talk.browserApprovals, isEmpty);
    });
  });
}

Map<String, Object?> control({bool active = true, String? reason, String? error}) => {
  'v': 1,
  'roomId': talkGroup,
  'agentId': agentClaude,
  'active': active,
  'reason': ?reason,
  'error': ?error,
};

Future<H> openedView({bool control = true}) async {
  final h = H(control: control);
  addTearDown(h.repo.dispose);
  await h.connect();
  h.talk.openBrowserView(agentClaude);
  await h.ev(
    'browser.state',
    browserState(),
    crid: h.bridge.crid(h.bridge.last('browser.view.open')),
  );
  await h.ev('browser.frame', browserFrame(1));
  return h;
}

void remoteControlTests() {
  group('remote control (§13.10 browser.control)', () {
    test('only with browser.control.v1, only on an open view; view only until asked', () async {
      final old = await openedView(control: false);
      expect(old.talk.browserControlVisible, isFalse);
      expect(old.talk.startBrowserControl, throwsStateError);
      expect(old.bridge.ofType('browser.control.start'), isEmpty);

      final h = await openedView();
      expect(h.talk.browserControlVisible, isTrue);
      // Opening the view never starts control; inputs before it send nothing.
      expect(h.talk.browserView!.controlling, isFalse);
      h.talk.browserTap(0.5, 0.5);
      expect(h.bridge.ofType('browser.control.input'), isEmpty);
      h.talk.startBrowserControl();
      final start = h.bridge.last('browser.control.start');
      expect(h.bridge.payload(start), {'roomId': talkGroup, 'agentId': agentClaude});
      expect(h.talk.browserView!.controlStarting, isTrue);
      await h.ev('browser.control', control(), crid: h.bridge.crid(start));
      final v = h.talk.browserView!;
      expect(v.controlling, isTrue);
      expect(v.controlStarting, isFalse);

      h.talk
        ..browserTap(0.25, 0.75)
        ..browserScroll(0.5, 0.5, 0, 0.4)
        ..browserTypeText('안녕하세요 비밀번호')
        ..browserPressKey(BrowserControlKey.enter);
      final inputs = h.bridge.ofType('browser.control.input').map(h.bridge.payload).toList();
      expect(inputs, [
        {'roomId': talkGroup, 'agentId': agentClaude, 'kind': 'tap', 'x': 0.25, 'y': 0.75},
        {
          'roomId': talkGroup,
          'agentId': agentClaude,
          'kind': 'scroll',
          'x': 0.5,
          'y': 0.5,
          'dx': 0,
          'dy': 0.4,
        },
        {'roomId': talkGroup, 'agentId': agentClaude, 'kind': 'text', 'text': '안녕하세요 비밀번호'},
        {'roomId': talkGroup, 'agentId': agentClaude, 'kind': 'key', 'key': 'Enter'},
      ]);
      // Out of range or with a line break: refused before anything is sent.
      expect(() => h.talk.browserTap(1.5, 0.5), throwsArgumentError);
      expect(() => h.talk.browserTypeText('a\nb'), throwsArgumentError);
      expect(h.bridge.ofType('browser.control.input').length, 4);

      // Text refused (an agent's call was running, or too fast): shown, and given back once.
      await h.ev('error', {
        'code': 'browser.agent_busy',
        'message': 'x',
      }, crid: h.bridge.crid(h.bridge.ofType('browser.control.input')[2]));
      expect(v.controlError, 'browser.agent_busy');
      expect(h.talk.takeUnsentBrowserText(), '안녕하세요 비밀번호');
      expect(h.talk.takeUnsentBrowserText(), isNull);
      // A tap refused as too fast is dropped quietly; a key is shown.
      await h.ev('error', {
        'code': 'rate.limited',
        'message': 'x',
      }, crid: h.bridge.crid(h.bridge.ofType('browser.control.input')[0]));
      expect(v.controlError, 'browser.agent_busy');
      await h.ev('error', {
        'code': 'rate.limited',
        'message': 'x',
      }, crid: h.bridge.crid(h.bridge.ofType('browser.control.input')[3]));
      expect(v.controlError, 'rate.limited');
      expect(v.controlling, isTrue);

      // An input the page refused: shown, control goes on.
      await h.ev('browser.control', control(error: 'browser.input_refused'));
      expect(v.controlError, 'browser.input_refused');
      expect(v.controlling, isTrue);

      // 끝내기: at once here, and the Bridge is told.
      h.talk.endBrowserControl();
      expect(v.controlling, isFalse);
      expect(h.bridge.payload(h.bridge.last('browser.control.end')), {
        'roomId': talkGroup,
        'agentId': agentClaude,
      });
      h.talk.browserPressKey(BrowserControlKey.tab);
      expect(h.bridge.ofType('browser.control.input').length, 4);
    });

    test('the Bridge ends control (idle, lock, closed); a refused start shows why', () async {
      final h = await openedView();
      h.talk.startBrowserControl();
      final start = h.bridge.last('browser.control.start');
      await h.ev('error', {
        'code': 'browser.control_busy',
        'message': 'x',
      }, crid: h.bridge.crid(start));
      final v = h.talk.browserView!;
      expect(v.controlling, isFalse);
      expect(v.controlStarting, isFalse);
      expect(v.controlError, 'browser.control_busy');

      h.talk.startBrowserControl();
      await h.ev(
        'browser.control',
        control(),
        crid: h.bridge.crid(h.bridge.last('browser.control.start')),
      );
      expect(v.controlling, isTrue);
      await h.ev('browser.control', control(active: false, reason: 'idle'));
      expect(v.controlling, isFalse);
      expect(v.controlEnded, 'idle');

      // An input refused as not controlling (a missed notice) ends it here too.
      h.talk.startBrowserControl();
      await h.ev(
        'browser.control',
        control(),
        crid: h.bridge.crid(h.bridge.last('browser.control.start')),
      );
      h.talk.browserTap(0.1, 0.1);
      await h.ev('error', {
        'code': 'browser.not_controlling',
        'message': 'x',
      }, crid: h.bridge.crid(h.bridge.last('browser.control.input')));
      expect(v.controlling, isFalse);

      // Closing the view (leaving the screen, app in background, lock) ends control with it.
      h.talk.startBrowserControl();
      await h.ev(
        'browser.control',
        control(),
        crid: h.bridge.crid(h.bridge.last('browser.control.start')),
      );
      h.repo.lock();
      expect(h.talk.browserView, isNull);
      expect(h.bridge.ofType('browser.view.close').length, 1);
    });

    test('a browser.control event is a closed payload', () {
      expect(
        () => TalkBrowserControl.fromPayload({...control(), 'text': 'x'}),
        throwsA(isA<ProtocolException>()),
      );
      expect(
        () => TalkBrowserControl.fromPayload({...control(active: false), 'reason': 'Not A Word'}),
        throwsA(isA<ProtocolException>()),
      );
      final c = TalkBrowserControl.fromPayload(control(active: false, reason: 'closed'));
      expect((c.active, c.reason), (false, 'closed'));
    });
  });
}
