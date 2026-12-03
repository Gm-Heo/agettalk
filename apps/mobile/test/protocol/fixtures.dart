import 'dart:convert';

import 'package:agettalk/protocol/protocol_exception.dart';
import 'package:flutter_test/flutter_test.dart';

const roomId = '2b8e4f61-7a3c-4d95-b0e1-5c9f8a7d6e43';
const sessionId = '9c4d2e7f-1a6b-4e83-a5f0-3d2c1b0a9f87';
const eventId = '0f1e2d3c-4b5a-4968-8776-655443322110';
const requestId = '4d3c2b1a-9e8f-4a7b-8c6d-5e4f3a2b1c0d';
const digest =
    'sha256:576dd8416de5619ea001d9662291d62444d1292a38e96956bc4651c01f14bca1';

Map<String, Object?> envelopeMap({
  String type = 'message.output',
  Object? payload,
  Map<String, Object?> extra = const {},
}) => {
  'protocolVersion': 1,
  'eventId': eventId,
  'type': type,
  'roomId': roomId,
  'sessionId': sessionId,
  'clientRequestId': null,
  'sequence': 42,
  'timestamp': '2026-12-01T06:00:00.123Z',
  'payload': payload ?? {'source': 'cli', 'text': 'hello'},
  ...extra,
};

String envelopeJson({
  String type = 'message.output',
  Object? payload,
  Map<String, Object?> extra = const {},
}) => jsonEncode(envelopeMap(type: type, payload: payload, extra: extra));

Map<String, Object?> approvalPayload({
  String source = 'cli_adapter',
  String level = 'verified',
  Map<String, Object?> overrides = const {},
}) => {
  'requestId': requestId,
  'roomId': roomId,
  'sessionId': sessionId,
  'generation': 3,
  'source': source,
  'verificationLevel': level,
  'title': 'Command execution',
  'rawExcerpt': 'npm test',
  'actionDigest': digest,
  'options': [
    {'id': 'once', 'label': '이번만 허용'},
    {'id': 'deny', 'label': '거절'},
  ],
  'expiresAt': '2026-12-01T06:02:00Z',
  ...overrides,
};

Matcher throwsProto(String code) =>
    throwsA(isA<ProtocolException>().having((e) => e.code, 'code', code));
