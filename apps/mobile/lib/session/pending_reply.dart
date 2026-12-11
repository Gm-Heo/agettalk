/// 보낸 뒤 에이전트 답을 기다리는 말풍선(요즘 채팅앱의 "입력 중" 점 세 개). 순수 클라이언트 상태이며
/// 영속하지 않고 replay 로 되살리지 않는다.
///
/// - 보내는 즉시 에이전트(lane)마다 하나 생긴다(대기열에 메시지가 여럿이어도 하나).
/// - 보낸 것보다 seq 가 큰 다음 `message.output`(화면 카드 포함)이 오면 없어진다(그 답이 대신한다).
/// - 답 없이 끝나면 그 자리에서 짧은 한 줄([PendingReplyEnd])로 바뀐다. 감지 카드가 뜨면 없어진다
///   (입력창 위 카드가 대신한다).
library;

/// 답 없이 끝난 까닭.
enum PendingReplyEnd {
  /// 연결이 끊겼거나 보내지 못했다.
  linkLost,

  /// lane·방이 멈췄거나 중단됐다.
  stopped,

  /// [PendingReply.timeout] 동안 답이 없었다(저절로 다시 보내지 않는다).
  noReply,

  /// 이어 답하기의 그 단계가 넘겨졌거나 취소됐다([PendingReply.endReason]: `relay.step.reason` 또는
  /// `superseded`).
  skipped,
}

class PendingReply {
  PendingReply(this.since);

  /// 이만큼 지나도 답이 없으면 "응답이 없습니다".
  static const Duration timeout = Duration(minutes: 10);

  /// 이 기다림의 가장 이른 보내기의 seq(`message.user`·`message.delivery`). 이보다 큰 seq 의 출력이
  /// 답이다. 아직 모르면 null.
  int? afterSeq;

  /// 서버가 받았다. [afterSeq] 를 모를 때의 기준.
  bool acknowledged = false;

  /// 마지막으로 보낸(또는 전달된) 시각(단조 시계).
  Duration since;

  /// 이 기기가 보낸, 아직 답을 기다리는 요청(clientRequestId).
  final Set<String> requests = {};

  /// 답 없이 끝났다(그 까닭). null 이면 기다리는 중(시간 초과는 [endAt]).
  PendingReplyEnd? end;

  /// [PendingReplyEnd.skipped] 의 이유(`no_reply`·`next`·…·`superseded`). 표시용.
  String? endReason;

  /// 이어 답하기에서 아직 차례가 오지 않았다: 시간 초과를 세지 않는다(차례가 오면 [since] 부터 다시).
  bool held = false;

  /// 보내기의 seq 를 알았다(가장 이른 것만 기준으로 둔다).
  void noteSeq(int? seq) {
    acknowledged = true;
    if (seq != null && (afterSeq == null || seq < afterSeq!)) afterSeq = seq;
  }

  /// seq [seq] 의 출력이 이 기다림의 답이다.
  bool answeredBy(int? seq) {
    final a = afterSeq;
    if (a == null) return acknowledged;
    return seq == null || seq > a;
  }

  /// 지금 보일 끝(없으면 점 세 개).
  PendingReplyEnd? endAt(Duration now) =>
      end ?? (!held && now - since >= timeout ? PendingReplyEnd.noReply : null);

  /// 시간 초과까지 남은 시간(이미 끝났거나 차례를 기다리면 null).
  Duration? remaining(Duration now) {
    if (held || endAt(now) != null) return null;
    return timeout - (now - since);
  }
}
