import 'envelope.dart';
import 'json_guard.dart';
import 'limits.dart';
import 'message_types.dart';
import 'protocol_exception.dart';

/// 승인 요청 출처 (PROTOCOL.md §4).
enum ApprovalSource {
  bridge('bridge'),
  cliAdapter('cli_adapter'),
  ptyDetected('pty_detected');

  const ApprovalSource(this.wire);
  final String wire;

  static ApprovalSource fromWire(String v) =>
      values.firstWhere((e) => e.wire == v);
}

/// 검증 수준. `verified` 는 요청 출처·연결 검증일 뿐 작업 안전성 보증이 아니다.
enum VerificationLevel {
  verified('verified'),
  detected('detected');

  const VerificationLevel(this.wire);
  final String wire;

  static VerificationLevel fromWire(String v) =>
      values.firstWhere((e) => e.wire == v);
}

class ApprovalOption {
  const ApprovalOption({required this.id, required this.label});

  final String id;
  final String label;

  static ApprovalOption fromJson(Object? json, int index) {
    if (json is! Map<String, Object?>) {
      throw ProtocolException.invalid(
        'approval.request.options[$index] must be an object',
      );
    }
    final r = StrictJsonReader(json, 'approval.request.options[$index]', {
      'id',
      'label',
    });
    return ApprovalOption(
      id: r.string('id'),
      label: r.string('label', maxBytes: 1024),
    );
  }
}

/// `approval.request` payload (서버 → 클라이언트).
class ApprovalRequest {
  const ApprovalRequest({
    required this.requestId,
    required this.roomId,
    required this.sessionId,
    required this.generation,
    required this.source,
    required this.verificationLevel,
    required this.title,
    required this.rawExcerpt,
    required this.actionDigest,
    required this.options,
    required this.expiresAt,
  });

  static const Set<String> _fields = {
    'requestId',
    'roomId',
    'sessionId',
    'generation',
    'source',
    'verificationLevel',
    'title',
    'rawExcerpt',
    'actionDigest',
    'options',
    'expiresAt',
  };

  static const int maxOptions = 16;

  final String requestId;
  final String roomId;
  final String sessionId;
  final int generation;
  final ApprovalSource source;
  final VerificationLevel verificationLevel;
  final String title;
  final String rawExcerpt;
  final String actionDigest;
  final List<ApprovalOption> options;
  final DateTime expiresAt;

  bool get isVerified => verificationLevel == VerificationLevel.verified;

  bool isExpired(DateTime now) => !now.toUtc().isBefore(expiresAt);

  bool hasOption(String optionId) => options.any((o) => o.id == optionId);

  static ApprovalRequest fromPayload(Map<String, Object?> payload) {
    final r = StrictJsonReader(payload, 'approval.request', _fields);
    final source = ApprovalSource.fromWire(
      r.oneOf('source', {for (final s in ApprovalSource.values) s.wire}),
    );
    final level = VerificationLevel.fromWire(
      r.oneOf('verificationLevel', {
        for (final v in VerificationLevel.values) v.wire,
      }),
    );
    // PTY 출력 기반 요청은 항상 detected (PROTOCOL.md §4). 위반 시 거부.
    if (source == ApprovalSource.ptyDetected &&
        level != VerificationLevel.detected) {
      throw const ProtocolException.invalid(
        'approval.request: pty_detected source must be detected',
      );
    }
    final rawOptions = r.list('options', maxLength: maxOptions);
    if (rawOptions.isEmpty) {
      throw const ProtocolException.invalid(
        'approval.request.options must not be empty',
      );
    }
    final options = <ApprovalOption>[
      for (var i = 0; i < rawOptions.length; i++)
        ApprovalOption.fromJson(rawOptions[i], i),
    ];
    final ids = <String>{};
    for (final o in options) {
      if (!ids.add(o.id)) {
        throw ProtocolException.invalid(
          'approval.request.options: duplicate id "${o.id}"',
        );
      }
    }
    return ApprovalRequest(
      requestId: r.uuid('requestId'),
      roomId: r.uuid('roomId'),
      sessionId: r.uuid('sessionId'),
      generation: r.integer('generation'),
      source: source,
      verificationLevel: level,
      title: r.string('title', maxBytes: ProtocolLimits.maxTextBytes),
      rawExcerpt: r.string(
        'rawExcerpt',
        maxBytes: ProtocolLimits.maxTextBytes,
        allowEmpty: true,
      ),
      actionDigest: r.matching(
        'actionDigest',
        actionDigestPattern,
        'sha256:<digest>',
      ),
      options: List.unmodifiable(options),
      expiresAt: r.timestamp('expiresAt'),
    );
  }

  /// Envelope 에서 꺼내며 envelope 의 roomId/sessionId 와 payload 값의 일치를 확인한다.
  static ApprovalRequest fromEnvelope(Envelope e) {
    if (e.type != MessageTypes.approvalRequest) {
      throw ProtocolException.invalid(
        'expected approval.request, got ${e.type}',
      );
    }
    final req = fromPayload(e.payload);
    if ((e.roomId != null && e.roomId != req.roomId) ||
        (e.sessionId != null && e.sessionId != req.sessionId)) {
      throw const ProtocolException.invalid(
        'approval.request: envelope/payload room or session mismatch',
      );
    }
    return req;
  }
}

/// `approval.response` payload (클라이언트 → 서버).
///
/// 모바일은 선택지 ID 만 보낸다. 실제 입력 바이트(y/n/Enter 등)는 서버가
/// `optionId → bytes` 매핑으로 결정한다. deviceId 는 보내지 않는다.
class ApprovalResponse {
  const ApprovalResponse._({
    required this.requestId,
    required this.selectedOptionId,
    required this.actionDigest,
  });

  /// [request] 의 실제 선택지 중 하나만 고를 수 있다.
  factory ApprovalResponse.forRequest(
    ApprovalRequest request,
    String selectedOptionId,
  ) {
    if (!request.hasOption(selectedOptionId)) {
      throw ArgumentError.value(
        selectedOptionId,
        'selectedOptionId',
        'not one of the request options',
      );
    }
    return ApprovalResponse._(
      requestId: request.requestId,
      selectedOptionId: selectedOptionId,
      actionDigest: request.actionDigest,
    );
  }

  final String requestId;
  final String selectedOptionId;
  final String actionDigest;

  Map<String, Object?> toPayload() => {
    'requestId': requestId,
    'selectedOptionId': selectedOptionId,
    'actionDigest': actionDigest,
  };

  Envelope toEnvelope({required String roomId, required String sessionId}) =>
      Envelope.command(
        type: MessageTypes.approvalResponse,
        roomId: roomId,
        sessionId: sessionId,
        payload: toPayload(),
      );
}
