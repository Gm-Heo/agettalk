// 휴대폰 첨부 프로토콜(docs/design/attachments.md §3): attach.* 답의 엄격한 해석, 명령 모양,
// message.user.attachments, message.send{attachments}, 오류 attach.offset{received}.
import 'dart:convert';
import 'dart:typed_data';

import 'package:agettalk/dev/server_frames.dart';
import 'package:agettalk/protocol/protocol.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/talk_frames.dart';
import 'fixtures.dart' show throwsProto;

const invalid = ProtocolErrorCodes.invalid;
final String sha = 'sha256:${'a' * 64}';
final Uint8List jpeg = Uint8List.fromList([0xff, 0xd8, 0xff, 0xe0, 1, 2, 3]);

TalkPayload talk(String type, Map<String, Object?> payload, {String? roomId}) {
  final ev = IncomingEvent.parse(serverFrame(type, payload, roomId: roomId));
  if (ev is! TalkServerEvent) throw StateError('not a talk event: $ev');
  return ev.payload;
}

Map<String, Object?> info({
  String id = 'att-1',
  String kind = 'image',
  String mime = 'image/jpeg',
  String path = 'uploads/20261214-000001-photo.jpg',
  Object? extra,
}) => {
  'id': id,
  'kind': kind,
  'mime': mime,
  'name': 'photo.jpg',
  'path': path,
  'bytes': 1234,
  'width': 2048,
  'height': 1536,
  'thumb': true,
  if (extra is Map<String, Object?>) ...extra,
};

void main() {
  group('attach replies', () {
    test('attach.ready', () {
      final r =
          talk('attach.ready', {
                'v': 1,
                'roomId': talkGroup,
                'uploadId': 'up-1',
                'partBytes': 131072,
                'received': 262144,
              })
              as TalkAttachReady;
      expect(r.uploadId, 'up-1');
      expect(r.partBytes, 131072);
      expect(r.received, 262144);
    });

    test('attach.ready: partBytes above 128 KiB or an unknown field is rejected', () {
      Map<String, Object?> ready(Map<String, Object?> x) => {
        'v': 1,
        'roomId': talkGroup,
        'uploadId': 'up-1',
        'partBytes': 131072,
        'received': 0,
        ...x,
      };
      expect(() => talk('attach.ready', ready({'partBytes': 131073})), throwsProto(invalid));
      expect(() => talk('attach.ready', ready({'extra': 1})), throwsProto(invalid));
      expect(() => talk('attach.ready', ready({'received': -1})), throwsProto(invalid));
    });

    test('attach.ack / done / failed / cancelled carry no roomId', () {
      final a = talk('attach.ack', {'v': 1, 'uploadId': 'up-1', 'received': 131072}) as TalkAttachAck;
      expect(a.received, 131072);
      final d =
          talk('attach.done', {
                'v': 1,
                'uploadId': 'up-1',
                'kind': 'image',
                'mime': 'image/jpeg',
                'bytes': 1000,
                'sha256': sha,
                'width': 2048,
                'height': 1536,
              })
              as TalkAttachDone;
      expect(d.kind, TalkAttachKind.image);
      expect(d.width, 2048);
      final f =
          talk('attach.failed', {'v': 1, 'uploadId': 'up-1', 'code': 'attach.hash'}) as TalkAttachFailed;
      expect(f.code, 'attach.hash');
      expect(talk('attach.cancelled', {'v': 1, 'uploadId': 'up-1'}), isA<TalkAttachCancelled>());
    });

    test('unknown fields, a bad sha or kind, and a missing v are rejected', () {
      expect(
        () => talk('attach.ack', {'v': 1, 'uploadId': 'up-1', 'received': 1, 'more': true}),
        throwsProto(invalid),
      );
      expect(() => talk('attach.ack', {'uploadId': 'up-1', 'received': 1}), throwsA(isA<ProtocolException>()));
      final done = {
        'v': 1,
        'uploadId': 'up-1',
        'kind': 'image',
        'mime': 'image/jpeg',
        'bytes': 1000,
        'sha256': sha,
      };
      expect(() => talk('attach.done', {...done, 'sha256': 'abc'}), throwsProto(invalid));
      expect(() => talk('attach.done', {...done, 'kind': 'audio'}), throwsProto(invalid));
      expect(() => talk('attach.done', {...done, 'mime': 'Image/JPEG'}), throwsProto(invalid));
      expect(() => talk('attach.cancelled', {'v': 1, 'uploadId': 'up-1', 'x': 1}), throwsProto(invalid));
    });

    test('attach.thumb.result must be a JPEG of at most 64 KiB', () {
      final t =
          talk('attach.thumb.result', {
                'v': 1,
                'roomId': talkGroup,
                'attachmentId': 'att-1',
                'data': base64.encode(jpeg),
              })
              as TalkAttachThumbResult;
      expect(t.data, jpeg);
      expect(
        () => talk('attach.thumb.result', {
          'v': 1,
          'roomId': talkGroup,
          'attachmentId': 'att-1',
          'data': base64.encode([1, 2, 3, 4]),
        }),
        throwsProto(invalid),
      );
    });

    test('attach.get.result: image/text only and consistent parts', () {
      final g =
          talk('attach.get.result', {
                'v': 1,
                'roomId': talkGroup,
                'attachmentId': 'att-1',
                'mime': 'text/markdown',
                'bytes': 3,
                'part': 0,
                'parts': 1,
                'data': base64.encode(utf8.encode('# a')),
              })
              as TalkAttachGetResult;
      expect(utf8.decode(g.data), '# a');
      Map<String, Object?> res(Map<String, Object?> x) => {
        'v': 1,
        'roomId': talkGroup,
        'attachmentId': 'att-1',
        'mime': 'image/png',
        'bytes': 3,
        'part': 0,
        'parts': 1,
        'data': base64.encode([1, 2, 3]),
        ...x,
      };
      expect(() => talk('attach.get.result', res({'mime': 'application/pdf'})), throwsProto(invalid));
      expect(() => talk('attach.get.result', res({'part': 1})), throwsProto(invalid));
      expect(() => talk('attach.get.result', res({'parts': 2})), throwsProto(invalid));
    });
  });

  group('message.user.attachments', () {
    test('parsed and kept in order', () {
      final u =
          talk('message.user', {
                ...groupUser(text: ''),
                'attachments': [
                  info(),
                  info(
                    id: 'att-2',
                    kind: 'video',
                    mime: 'video/mp4',
                    path: 'uploads/clip.mp4',
                    extra: {'durationMs': 4200},
                  ),
                ],
              })
              as TalkUserMessage;
      expect(u.attachments.map((a) => a.id), ['att-1', 'att-2']);
      expect(u.attachments.first.thumb, isTrue);
      expect(u.attachments.last.durationMs, 4200);
      expect(u.attachments.first.path, 'uploads/20261214-000001-photo.jpg');
    });

    test('unknown fields, paths outside uploads/ and bad shapes are rejected', () {
      Object? parse(List<Object?> a) => talk('message.user', {...groupUser(), 'attachments': a});
      expect(() => parse([info(extra: {'sha256': sha})]), throwsProto(invalid));
      expect(() => parse([info(path: '../secret.txt')]), throwsProto(invalid));
      expect(() => parse([info(path: 'uploads/a/b.jpg')]), throwsProto(invalid));
      expect(() => parse([info(path: r'uploads/a\b.jpg')]), throwsProto(invalid));
      expect(() => parse([info(path: 'uploads/C:x.jpg')]), throwsProto(invalid));
      expect(() => parse(const []), throwsProto(invalid));
      expect(() => parse([info(), info()]), throwsProto(invalid));
      expect(() => parse([for (var i = 0; i < 11; i++) info(id: 'att-$i')]), throwsA(isA<ProtocolException>()));
      expect(() => parse([info(extra: {'durationMs': 10})]), throwsProto(invalid));
    });

    test('a redacted message cannot carry attachments', () {
      expect(
        () => talk('message.user', {
          ...groupUser(text: null),
          'attachments': [info()],
        }),
        throwsProto(invalid),
      );
    });
  });

  group('commands', () {
    test('attach.begin carries the declared file and the thumb as {data}', () {
      final e = TalkAttachCommands.begin(
        roomId: talkGroup,
        clientUploadId: 'cu-1',
        kind: TalkAttachKind.text,
        name: 'notes.md',
        bytes: 10,
        sha256: sha,
        textType: TalkTextType.md,
      );
      expect(e.type, 'attach.begin');
      expect(e.clientRequestId, isNotNull);
      expect(e.payload, {
        'roomId': talkGroup,
        'clientUploadId': 'cu-1',
        'kind': 'text',
        'name': 'notes.md',
        'bytes': 10,
        'sha256': sha,
        'textType': 'md',
      });
      final v = TalkAttachCommands.begin(
        roomId: talkGroup,
        clientUploadId: 'cu-2',
        kind: TalkAttachKind.video,
        name: 'clip.mp4',
        bytes: 100,
        sha256: sha,
        thumb: jpeg,
        durationMs: 4200,
      );
      expect(v.payload['thumb'], {'data': base64.encode(jpeg)});
      expect(v.payload['durationMs'], 4200);
    });

    test('attach.begin refuses sizes over the kind limit (video 50 MB)', () {
      Envelope begin(TalkAttachKind k, int n) => TalkAttachCommands.begin(
        roomId: talkGroup,
        clientUploadId: 'cu-1',
        kind: k,
        name: 'x',
        bytes: n,
        sha256: sha,
      );
      expect(begin(TalkAttachKind.video, 50000000).payload['bytes'], 50000000);
      expect(() => begin(TalkAttachKind.video, 50000001), throwsA(isA<ProtocolException>()));
      expect(() => begin(TalkAttachKind.image, 20 * 1024 * 1024 + 1), throwsA(isA<ProtocolException>()));
      expect(() => begin(TalkAttachKind.pdf, 0), throwsA(isA<ProtocolException>()));
    });

    test('attach.part / cancel / thumb / get', () {
      final p = TalkAttachCommands.part(
        roomId: talkGroup,
        uploadId: 'up-1',
        offset: 131072,
        data: Uint8List.fromList([1, 2, 3]),
      );
      expect(p.payload, {'roomId': talkGroup, 'uploadId': 'up-1', 'offset': 131072, 'data': 'AQID'});
      expect(
        () => TalkAttachCommands.part(
          roomId: talkGroup,
          uploadId: 'up-1',
          offset: 0,
          data: Uint8List(131073),
        ),
        throwsA(isA<ProtocolException>()),
      );
      expect(TalkAttachCommands.cancel(roomId: talkGroup, uploadId: 'up-1').payload, {
        'roomId': talkGroup,
        'uploadId': 'up-1',
      });
      expect(TalkAttachCommands.thumb(roomId: talkGroup, attachmentId: 'att-1').type, 'attach.thumb');
      expect(TalkAttachCommands.get(roomId: talkGroup, attachmentId: 'att-1').payload['part'], 0);
    });

    test('message.send: attachments only, or text and attachments', () {
      final a = TalkCommands.send(talkGroup, '', attachments: const ['att-1', 'att-2']);
      expect(a.payload, {
        'roomId': talkGroup,
        'text': '',
        'attachments': ['att-1', 'att-2'],
      });
      expect(TalkCommands.send(talkGroup, 'hi').payload.containsKey('attachments'), isFalse);
      // 첨부가 있으면 글은 12 KiB 까지(설계 §13의 6). 첨부가 없으면 16 KiB 그대로.
      final at = 'a' * TalkAttachLimits.maxTextWithAttachmentsBytes;
      expect(TalkCommands.send(talkGroup, at, attachments: const ['att-1']).payload['text'], at);
      expect(
        () => TalkCommands.send(talkGroup, '${at}a', attachments: const ['att-1']),
        throwsProto(ProtocolErrorCodes.tooLarge),
      );
      expect(TalkCommands.send(talkGroup, '${at}a').payload['text'], '${at}a');
      // 한글은 3 B: 4097자 = 12291 B 라 넘는다.
      expect(
        () => TalkCommands.send(talkGroup, '가' * 4097, attachments: const ['att-1']),
        throwsA(isA<ProtocolException>()),
      );
      expect(() => TalkCommands.send(talkGroup, ''), throwsA(isA<ProtocolException>()));
      expect(
        () => TalkCommands.send(talkGroup, 'x', attachments: const ['a', 'a']),
        throwsA(isA<ProtocolException>()),
      );
      expect(
        () => TalkCommands.send(talkGroup, 'x', attachments: [for (var i = 0; i < 11; i++) 'a$i']),
        throwsA(isA<ProtocolException>()),
      );
    });
  });

  group('error payload', () {
    test('attach.offset may carry received; other codes may not', () {
      final e = ErrorPayload.fromPayload({
        'code': 'attach.offset',
        'message': 'offset',
        'received': 131072,
      });
      expect(e.received, 131072);
      expect(
        () => ErrorPayload.fromPayload({'code': 'attach.busy', 'message': 'x', 'received': 1}),
        throwsA(isA<ProtocolException>()),
      );
      expect(ErrorCodes.known, containsAll(['attach.disabled', 'attach.changed', 'attach.with_command']));
    });
  });
}
