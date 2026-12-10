// 새 채팅 화면: 에이전트를 고르면 이름이 채워지고, 만들기 → group.create → room.state 로 방이 생기면
// 고른 에이전트를 차례로 초대하고 그 방을 연다. 만들기 오류는 쉬운 한국어로 보인다.
import 'package:agettalk/dev/fake_approval_key_store.dart';
import 'package:agettalk/protocol/ai_exec_profiles.dart';
import 'package:agettalk/protocol/ai_talk.dart' show TalkAdapterKind;
import 'package:agettalk/session/room_repository.dart';
import 'package:agettalk/ui/screens/ai_talk_screen.dart';
import 'package:agettalk/ui/screens/new_chat_screen.dart';
import 'package:agettalk/ui/theme.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/fake_bridge.dart';
import '../support/talk_frames.dart';

const epochA = '0123456789abcdef0123456789abcdef';
const room2 = 'room-talk-2';

Future<void> flush(WidgetTester t, [int n = 4]) async {
  for (var i = 0; i < n; i++) {
    await t.pump(const Duration(milliseconds: 10));
  }
}

AiExecProfile profile(String id, String name, String handle, TalkAdapterKind kind) => AiExecProfile(
  profileId: id,
  name: name,
  state: AiExecProfileState.approved,
  shell: false,
  partialCheck: false,
  signAllow: false,
  detectors: false,
  readiness: AiExecReadiness.firstOutput,
  resume: false,
  cwdCount: 1,
  handle: handle,
  adapterKind: kind,
);

Future<AiExecProfileList?> twoAgents(RoomRepository _) async => AiExecProfileList(
  items: [
    profile('prof-claude', 'Claude', 'claude', TalkAdapterKind.claude),
    profile('prof-codex', 'Codex', 'codex', TalkAdapterKind.codex),
  ],
  truncated: false,
);

class Ui {
  Ui() {
    repo = RoomRepository(
      bridgeId: fbBridgeId,
      deviceId: fbDeviceId,
      displayName: 'PC',
      connector: connector,
      approvalKeys: FakeApprovalKeyStore(),
      monotonic: () => Duration.zero,
      wallClock: () => DateTime.utc(2026, 12, 10),
    );
  }

  final connector = FakeConnector(historyEpoch: epochA, aiGroup: true);
  late final RoomRepository repo;
  FakeConnection get bridge => connector.current;

  Future<void> online(WidgetTester t) async {
    await repo.connect();
    await flush(t);
    bridge.event('room.list.result', {
      'rooms': [groupState()],
    }, crid: bridge.crid(bridge.last('room.list')));
    await flush(t);
    bridge.event('sync.complete', {
      'sequence': 0,
      'historyEpoch': epochA,
      'historyUnavailable': <String>[],
    }, crid: bridge.crid(bridge.last('sync.request')));
    await flush(t);
  }

  Widget app() => MaterialApp(
    theme: buildTheme(Brightness.dark),
    home: NewChatScreen(repo: repo, loadProfiles: twoAgents),
  );
}

void phone(WidgetTester t) {
  t.view.physicalSize = const Size(1080, 2340);
  t.view.devicePixelRatio = 2.75;
  addTearDown(t.view.reset);
}

void main() {
  testWidgets('pick two agents → name filled → create → room.state → invites in turn → room opens', (t) async {
    phone(t);
    final h = Ui();
    await h.online(t);
    await t.pumpWidget(h.app());
    await flush(t);

    final create = find.byKey(const ValueKey('new-chat-create'));
    expect(t.widget<FilledButton>(create).onPressed, isNull, reason: 'pick an agent first');
    await t.tap(find.byKey(const ValueKey('new-chat-agent-0')));
    await t.tap(find.byKey(const ValueKey('new-chat-agent-1')));
    await flush(t);
    final name = t.widget<TextField>(find.byKey(const ValueKey('new-chat-name')));
    expect(name.controller!.text, 'Claude, Codex');

    await t.tap(create);
    await flush(t);
    final req = h.bridge.last('group.create');
    expect(h.bridge.payload(req), {'name': 'Claude, Codex'});
    expect(h.bridge.ofType('group.invite'), isEmpty, reason: 'invites wait for the room');

    h.bridge.event('room.state', {
      ...groupState(name: 'Claude, Codex'),
      'roomId': room2,
      'folder': 'chat-k3v9qmw2xa',
    }, roomId: room2, crid: h.bridge.crid(req));
    await flush(t);
    await t.pump(const Duration(milliseconds: 400));

    expect(find.byType(NewChatScreen), findsNothing);
    expect(find.byType(AiTalkScreen), findsOneWidget);
    expect(h.bridge.ofType('group.invite').length, 1);
    final first = h.bridge.last('group.invite');
    expect(h.bridge.payload(first), {'roomId': room2, 'profileId': 'prof-claude'});

    h.bridge.event('room.state', {
      ...groupState(name: 'Claude, Codex'),
      'roomId': room2,
      'folder': 'chat-k3v9qmw2xa',
    }, roomId: room2, crid: h.bridge.crid(first));
    await flush(t);
    expect(h.bridge.ofType('group.invite').length, 2);
    expect(h.bridge.payload(h.bridge.last('group.invite')), {'roomId': room2, 'profileId': 'prof-codex'});
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('an edited name is kept; ai.root_not_set shows plain Korean and no room', (t) async {
    phone(t);
    final h = Ui();
    await h.online(t);
    await t.pumpWidget(h.app());
    await flush(t);
    await t.tap(find.byKey(const ValueKey('new-chat-agent-0')));
    await flush(t);
    await t.enterText(find.byKey(const ValueKey('new-chat-name')), '내 방');
    await t.tap(find.byKey(const ValueKey('new-chat-agent-1')));
    await flush(t);
    expect(t.widget<TextField>(find.byKey(const ValueKey('new-chat-name'))).controller!.text, '내 방');

    await t.tap(find.byKey(const ValueKey('new-chat-create')));
    await flush(t);
    final req = h.bridge.last('group.create');
    expect(h.bridge.payload(req), {'name': '내 방'});
    h.bridge.event('error', {'code': 'ai.root_not_set', 'message': 'x'}, crid: h.bridge.crid(req));
    await flush(t);
    expect(find.byType(NewChatScreen), findsOneWidget);
    expect(find.text('PC에서 AI 루트 폴더를 먼저 정해 주세요.'), findsOneWidget);
    expect(h.repo.talks.room(room2), isNull);
    expect(h.bridge.ofType('group.invite'), isEmpty);
    await t.pumpWidget(const SizedBox());
  });
}
