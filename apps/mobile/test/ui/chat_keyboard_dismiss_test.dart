// 채팅 방: 입력창 바깥(메시지 목록)을 누르면 키보드(포커스)가 내려가고, 보내기 버튼은
// 포커스를 떨어뜨리지 않고 그대로 보낸다(입력 묶음은 TextFieldTapRegion 안).
import 'package:agettalk/protocol/rooms.dart';
import 'package:agettalk/ui/screens/ai_room_screen.dart';
import 'package:agettalk/ui/screens/ai_talk_screen.dart';
import 'package:agettalk/ui/theme.dart';
import 'package:agettalk/ui/widgets/command_input.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/talk_frames.dart';
import 'ai_room_ui_test.dart' as air;
import 'ai_talk_ui_test.dart' as talk;

bool focused(WidgetTester t, String key) {
  final editable = find.descendant(
    of: find.byKey(ValueKey(key)),
    matching: find.byType(EditableText),
  );
  return t.widget<EditableText>(editable).focusNode.hasFocus;
}

void main() {
  testWidgets('command input (SSH/DB room): tap on the list unfocuses; send keeps focus and sends', (t) async {
    final c = TextEditingController();
    addTearDown(c.dispose);
    final sent = <String>[];
    await t.pumpWidget(
      MaterialApp(
        theme: buildTheme(Brightness.dark),
        home: Scaffold(
          body: Column(
            children: [
              Expanded(
                child: ListView(
                  key: const ValueKey('list'),
                  children: const [SizedBox(height: 40, child: Text('a message'))],
                ),
              ),
              CommandInput(controller: c, kind: RoomKind.ssh, enabled: true, onRun: sent.add),
            ],
          ),
        ),
      ),
    );
    await t.tap(find.byKey(const ValueKey('chat-input')));
    await t.pump();
    expect(focused(t, 'chat-input'), isTrue);

    await t.tap(find.byKey(const ValueKey('list')));
    await t.pump();
    expect(focused(t, 'chat-input'), isFalse);

    await t.tap(find.byKey(const ValueKey('chat-input')));
    await t.enterText(find.byKey(const ValueKey('chat-input')), 'ls');
    await t.pump();
    await t.tap(find.byKey(const ValueKey('chat-send')));
    await t.pump();
    expect(sent, ['ls']);
    expect(focused(t, 'chat-input'), isTrue, reason: 'send button is inside the input tap region');
  });

  testWidgets('AI Talk: tap on the timeline unfocuses; send keeps focus and sends', (t) async {
    talk.phone(t);
    final h = talk.TalkUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await talk.flush(t);

    await t.tap(find.byKey(const ValueKey('talk-input')));
    await t.pump();
    expect(focused(t, 'talk-input'), isTrue);
    await t.tapAt(t.getCenter(find.byKey(const ValueKey('talk-timeline'))));
    await t.pump();
    expect(focused(t, 'talk-input'), isFalse);

    await t.tap(find.byKey(const ValueKey('talk-input')));
    await t.enterText(find.byKey(const ValueKey('talk-input')), '@claude hi');
    await t.pump();
    final before = h.bridge.ofType('message.send').length;
    await t.tap(find.byKey(const ValueKey('talk-send')));
    await talk.flush(t);
    expect(h.bridge.ofType('message.send').length, before + 1);
    expect(focused(t, 'talk-input'), isTrue);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('AI room: tap on the chat area unfocuses; send keeps focus and sends', (t) async {
    air.phone(t);
    final h = air.AiUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiRoomScreen(repo: h.repo, roomId: air.room)));
    await air.flush(t);

    await t.tap(find.byKey(const ValueKey('ai-input')));
    await t.pump();
    expect(focused(t, 'ai-input'), isTrue);
    // 입력창 위쪽 대화 영역(목록 또는 빈 안내)을 누른다.
    await t.tapAt(t.getTopLeft(find.byKey(const ValueKey('ai-input'))) - const Offset(-20, 120));
    await t.pump();
    expect(focused(t, 'ai-input'), isFalse);

    await t.tap(find.byKey(const ValueKey('ai-input')));
    await t.enterText(find.byKey(const ValueKey('ai-input')), 'hello cli');
    await t.pump();
    await t.tap(find.byKey(const ValueKey('ai-send')));
    await air.flush(t);
    expect(h.bridge.payload(h.bridge.last('message.send'))['text'], 'hello cli');
    expect(focused(t, 'ai-input'), isTrue);
    await t.pumpWidget(const SizedBox());
  });
}
