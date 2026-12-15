// 에이전트 브라우저 와이어 형식(PROTOCOL.md §13.9·§13.10): 닫힌 필드, JPEG 확인, 상한, 명령 모양.
import 'dart:convert';
import 'dart:typed_data';

import 'package:agettalk/protocol/protocol.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/browser_jpeg.dart';

const _room = 'room-talk-1';
const _agent = 'agent-claude';

Uint8List jpegBytes([int n = 64]) => browserJpeg(400, 300, length: n);

Map<String, Object?> stateP({
  String state = 'agent',
  String? origin = 'https://example.com',
  String? title = 'Example',
  int tabs = 1,
}) => {
  'v': 1,
  'roomId': _room,
  'agentId': _agent,
  'state': state,
  'origin': ?origin,
  'title': ?title,
  'tabs': tabs,
};

Map<String, Object?> frameP({Uint8List? jpeg, Object? action, int w = 400, int h = 300}) => {
  'v': 1,
  'roomId': _room,
  'agentId': _agent,
  'frameId': 3,
  'w': w,
  'h': h,
  'jpeg': base64.encode(jpeg ?? jpegBytes()),
  'masked': true,
  'action': ?action,
};

Map<String, Object?> requestP({Object? origins, Object? scopes, String label = '회사 메일'}) => {
  'v': 1,
  'roomId': _room,
  'requestId': 'bcr-0123456789abcdef0123456789abcdef',
  'agentId': _agent,
  'handle': 'claude',
  'laneId': 'lane-claude',
  'siteId': 'site-0123456789abcdef0123456789abcdef',
  'revision': 2,
  'label': label,
  'origins':
      origins ??
      [
        {'ascii': 'https://mail.example.com'},
        {'ascii': 'https://xn--9n2bp8q.example', 'unicode': 'https://한국.example'},
      ],
  'scopes': scopes ?? ['session', '1d', '7d', '30d'],
  'createdAtMs': 1797000000000,
};

void main() {
  group('browser.state', () {
    test('decodes the closed payload (origin only, cleaned title)', () {
      final s = decodeTalkFrame('browser.state', stateP())! as TalkBrowserState;
      expect(s.mode, TalkBrowserMode.agent);
      expect(s.busy, isTrue);
      expect(s.origin, 'https://example.com');
      expect(s.title, 'Example');
      expect(s.tabs, 1);
      final off =
          decodeTalkFrame('browser.state', stateP(state: 'off', origin: null, title: null))!
              as TalkBrowserState;
      expect(off.mode, TalkBrowserMode.off);
      expect(off.busy, isFalse);
    });

    test('refuses unknown fields, states, paths, lane ids and dirty titles', () {
      for (final bad in [
        {...stateP(), 'laneId': 'lane-1'},
        {...stateP(), 'url': 'https://example.com/a'},
        stateP(state: 'driving'),
        stateP(origin: 'https://example.com/path?q=1'),
        stateP(origin: 'javascript:alert(1)'),
        stateP(title: 'a\nb'),
        stateP(title: 'a\u202eb'),
        stateP(title: 'x' * 81),
        stateP(state: 'off'),
        {...stateP(), 'v': 2},
        {...stateP(), 'title': null},
      ]) {
        expect(() => decodeTalkFrame('browser.state', bad), throwsA(isA<ProtocolException>()));
      }
    });
  });

  group('browser.frame', () {
    test('decodes a JPEG frame with its action', () {
      final f =
          decodeTalkFrame(
                'browser.frame',
                frameP(
                  action: {'kind': 'click', 'x': 200, 'y': 150, 'at': '2026-12-16T00:00:00.000Z'},
                ),
              )!
              as TalkBrowserFrame;
      expect(f.frameId, 3);
      expect(f.width, 400);
      expect(f.masked, isTrue);
      expect(f.jpeg, jpegBytes());
      expect(f.action!.kind, TalkBrowserActionKind.click);
      expect((f.action!.x, f.action!.y), (200, 150));
      final t =
          decodeTalkFrame(
                'browser.frame',
                frameP(action: {'kind': 'type', 'text': '••••', 'at': '2026-12-16T00:00:00Z'}),
              )!
              as TalkBrowserFrame;
      expect(t.action!.text, '••••');
    });

    test('refuses non-JPEG bytes, oversize, bad sides and bad actions', () {
      final png = Uint8List.fromList([0x89, 0x50, 0x4e, 0x47, ...List.filled(60, 0)]);
      final noEnd = jpegBytes()..[63] = 0;
      for (final bad in [
        frameP(jpeg: png),
        frameP(jpeg: noEnd),
        // The header says another size, or has no SOF before the image data.
        frameP(jpeg: browserJpeg(200, 300)),
        frameP(
          jpeg: Uint8List.fromList([
            0xff,
            0xd8,
            0xff,
            0xda,
            0,
            2,
            ...List.filled(40, 0),
            0xff,
            0xd9,
          ]),
        ),
        frameP(jpeg: jpegBytes(BrowserLimits.maxJpegBytes + 1)),
        {...frameP(), 'jpeg': '***'},
        frameP(w: 0),
        frameP(h: BrowserLimits.maxSide + 1),
        {...frameP(), 'laneId': 'lane-1'},
        frameP(action: {'kind': 'click', 'x': 401, 'y': 1, 'at': '2026-12-16T00:00:00Z'}),
        frameP(action: {'kind': 'click', 'x': 1, 'at': '2026-12-16T00:00:00Z'}),
        frameP(action: {'kind': 'type', 'x': 1, 'y': 1, 'at': '2026-12-16T00:00:00Z'}),
        frameP(action: {'kind': 'fill', 'text': 'hunter2', 'at': '2026-12-16T00:00:00Z'}),
        frameP(action: {'kind': 'drag', 'at': '2026-12-16T00:00:00Z'}),
        frameP(action: {'kind': 'type', 'text': 'x' * 81, 'at': '2026-12-16T00:00:00Z'}),
        frameP(action: {'kind': 'scroll'}),
      ]) {
        expect(() => decodeTalkFrame('browser.frame', bad), throwsA(isA<ProtocolException>()));
      }
    });
  });

  group('browser.credential', () {
    test('a request decodes and rebuilds the signing text for each scope', () {
      final r =
          decodeTalkFrame('browser.credential.request', requestP())! as TalkBrowserCredRequest;
      expect(r.scopes, BrowserRememberScope.values);
      expect(r.origins[1].unicode, 'https://한국.example');
      expect(
        r.signingText(BrowserRememberScope.day7),
        '[browser sign-in · @claude]\n'
        '[site site-0123456789abcdef0123456789abcdef rev 2] 회사 메일\n'
        '[origin https://mail.example.com]\n'
        '[origin https://xn--9n2bp8q.example (https://한국.example)]\n'
        '[agent agent-claude]\n'
        '[remember 7d]',
      );
    });

    test(
      'a request with unknown scopes, no origins, extra fields or an unsignable label is refused',
      () {
        for (final bad in [
          requestP(scopes: ['forever']),
          requestP(scopes: ['1d', '1d']),
          requestP(scopes: <String>[]),
          requestP(origins: <Object?>[]),
          requestP(label: 'a\u202eb'),
          {...requestP(), 'password': 'x'},
          {...requestP(), 'requestId': 'other'},
        ]) {
          expect(
            () => decodeTalkFrame('browser.credential.request', bad),
            throwsA(isA<ProtocolException>()),
          );
        }
      },
    );

    test('update and approvals decode', () {
      final u =
          decodeTalkFrame('browser.credential.update', {
                'v': 1,
                'roomId': _room,
                'requestId': 'bcr-0123456789abcdef0123456789abcdef',
                'state': 'approved',
                'atMs': 1,
              })!
              as TalkBrowserCredUpdate;
      expect(u.state, TalkBrowserCredState.approved);
      final a =
          decodeTalkFrame('browser.credential.approvals', {
                'v': 1,
                'roomId': _room,
                'approvals': [
                  {
                    'approvalId': 'bap-1',
                    'siteId': 'site-0123456789abcdef0123456789abcdef',
                    'label': '',
                    'agentId': _agent,
                    'expiresAtMs': 5,
                    'session': false,
                  },
                ],
              })!
              as TalkBrowserApprovals;
      expect(a.approvals.single.label, '');
    });
  });

  group('commands', () {
    test('view commands name the agent, never a lane', () {
      final open = BrowserCommands.viewOpen(_room, _agent);
      expect(open.type, 'browser.view.open');
      expect(open.payload, {'roomId': _room, 'agentId': _agent});
      final ack = BrowserCommands.viewAck(_room, _agent, 9);
      expect(ack.payload, {'roomId': _room, 'agentId': _agent, 'frameId': 9});
      expect(() => BrowserCommands.viewAck(_room, _agent, 0), throwsArgumentError);
      expect(
        BrowserCommands.credentialApprove(_room, 'bcr-1', BrowserRememberScope.day30).payload,
        {'roomId': _room, 'requestId': 'bcr-1', 'scope': '30d'},
      );
    });

    test('activity.watch asks for browser.state only when told', () {
      expect(TalkCommands.activityWatch(_room).payload, {'roomId': _room});
      expect(TalkCommands.activityWatch(_room, browser: true).payload, {
        'roomId': _room,
        'browser': true,
      });
    });

    test('the browser.credential kind is signable only with the capability', () {
      expect(ApproveV1Gates.signable(ChallengeKind.browserCredential), isFalse);
      expect(
        ApproveV1Gates.signableWith(ChallengeKind.browserCredential, browserCredential: false),
        isFalse,
      );
      expect(
        ApproveV1Gates.signableWith(ChallengeKind.browserCredential, browserCredential: true),
        isTrue,
      );
      expect(
        ApproveV1Gates.signableWith(ChallengeKind.agentConfirm, browserCredential: false),
        isTrue,
      );
    });
  });
}
