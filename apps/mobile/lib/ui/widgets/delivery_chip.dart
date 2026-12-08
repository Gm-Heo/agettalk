/// 전달 상태 칩 (설계 ai-cli-rooms §7 `delivery_chip`, PROTOCOL.md §11.5 상태 표).
///
/// 대기 / 응답 전송됨 / CLI가 처리함 / 처리 확인 안 됨 / 전달 불확실(다시 보내지 않음) / 만료 /
/// 무효. 색만으로 구분하지 않는다: 상태마다 **아이콘 모양**, **채움/테두리만**, **글자**가 다르다.
/// 초록색은 쓰지 않는다.
///
/// "전달 불확실"은 어떤 경우에도 자동으로 다시 보내지 않는다. 같은 요청 재확인은 사용자가 화면의
/// 버튼을 눌렀을 때만 한다([AiRoomsController.retrySame]).
library;

import 'package:flutter/material.dart';

import '../../protocol/ai_rooms.dart';
import '../../session/ai_room_model.dart';
import 'ui_kit.dart';

enum DeliveryLook {
  /// 로컬: 보내는 중(서버 답 전).
  sending,

  /// 서버가 받아 대기열에 있다 / 질문이 답을 기다린다.
  waiting,

  /// 답이 받아들여져 대기열에 들어감(`consumed`).
  accepted,

  /// 일반 메시지가 CLI 에 쓰였다.
  sent,

  /// 질문의 답이 CLI 에 쓰였다(`sent`).
  answerSent,

  /// 답을 쓴 뒤 화면이 바뀌었다(`handled`, 표시용).
  handled,

  /// 답을 썼으나 화면 변화가 없었다(`unconfirmed`).
  unconfirmed,

  /// 쓰기 결과를 모른다(`delivery_unknown`·연결 끊김). 다시 보내지 않는다.
  unknown,

  expired,

  /// 무효(`stale`).
  invalid,

  failed;

  static DeliveryLook ofMessage(AiUserItem i) => switch (i.shownState) {
    AiDelivery.sending => sending,
    AiDelivery.accepted || AiDelivery.queued => waiting,
    AiDelivery.sent => sent,
    AiDelivery.failed => failed,
    AiDelivery.deliveryUnknown => unknown,
  };

  static DeliveryLook ofInteraction(AiInteractionState s) => switch (s) {
    AiInteractionState.pending || AiInteractionState.queued => waiting,
    AiInteractionState.consumed => accepted,
    AiInteractionState.sent => answerSent,
    AiInteractionState.handled => handled,
    AiInteractionState.unconfirmed => unconfirmed,
    AiInteractionState.deliveryUnknown => unknown,
    AiInteractionState.stale => invalid,
    AiInteractionState.expired => expired,
    AiInteractionState.failed => failed,
  };

  String get label => switch (this) {
    sending => '보내는 중',
    waiting => '대기',
    accepted => '응답 접수됨',
    sent => 'CLI에 전달됨',
    answerSent => '응답 전송됨',
    handled => 'CLI가 처리함',
    unconfirmed => '처리 확인 안 됨',
    unknown => '전달 불확실 (다시 보내지 않음)',
    expired => '만료',
    invalid => '무효',
    failed => '실패',
  };

  IconData get icon => switch (this) {
    sending => Icons.arrow_upward_rounded,
    waiting => Icons.hourglass_empty_rounded,
    accepted => Icons.inbox_outlined,
    sent => Icons.check_rounded,
    answerSent => Icons.check_rounded,
    handled => Icons.done_all_rounded,
    unconfirmed => Icons.remove_done_outlined,
    unknown => Icons.help_outline_rounded,
    expired => Icons.timer_off_outlined,
    invalid => Icons.block_rounded,
    failed => Icons.close_rounded,
  };

  Tone get tone => switch (this) {
    sending || waiting || accepted => Tone.neutral,
    sent || answerSent || handled => Tone.accent,
    unconfirmed || unknown => Tone.warn,
    expired || invalid => Tone.neutral,
    failed => Tone.danger,
  };

  /// 끝난 상태는 채운 모양, 진행 중은 테두리만.
  bool get solid => switch (this) {
    handled || unknown || failed => true,
    _ => false,
  };
}

class DeliveryChip extends StatelessWidget {
  const DeliveryChip({super.key, required this.look, this.reason});

  final DeliveryLook look;

  /// 이미 사람 말로 바꾼 짧은 이유(선택).
  final String? reason;

  @override
  Widget build(BuildContext context) {
    final text = reason == null ? look.label : '${look.label} · $reason';
    return Semantics(
      label: '전달 상태: $text',
      child: ExcludeSemantics(
        child: Tag(
          text,
          key: ValueKey('delivery-${look.name}'),
          tone: look.tone,
          solid: look.solid,
          icon: look.icon,
        ),
      ),
    );
  }
}
