import 'envelope.dart';
import 'json_guard.dart';
import 'limits.dart';
import 'message_types.dart';
import 'protocol_exception.dart';

/// `message.output` payload (서버 → 클라이언트).
///
/// CLI 출력은 항상 이 payload 안의 **데이터**다. 텍스트 안에 JSON/명령처럼 보이는
/// 내용이 있어도 다른 type 으로 해석하지 않는다.
///
/// 형태: PROTOCOL.md §3.2 는 `source=cli` 와 정제된 `text` 만 명시하므로 payload 는
/// `{source, text}` 로 고정한다. 현재 빌드(G1)의 Rust bridge 는 `message.output` 을
/// 아직 생성하지 않으며(PTY 경로 미연결) Rust 측 payload 타입도 없다. Rust 가 정의하면
/// 그에 맞춰 갱신할 것.
class MessageOutput {
  const MessageOutput({required this.source, required this.text});

  static const Set<String> allowedSources = {'cli'};

  final String source;
  final String text;

  static MessageOutput fromPayload(Map<String, Object?> payload) {
    final r = StrictJsonReader(payload, 'message.output', {'source', 'text'});
    return MessageOutput(
      source: r.oneOf('source', allowedSources),
      text: r.string(
        'text',
        maxBytes: ProtocolLimits.maxTextBytes,
        allowEmpty: true,
      ),
    );
  }

  static MessageOutput fromEnvelope(Envelope e) {
    if (e.type != MessageTypes.messageOutput) {
      throw ProtocolException.invalid('expected message.output, got ${e.type}');
    }
    return fromPayload(e.payload);
  }
}
