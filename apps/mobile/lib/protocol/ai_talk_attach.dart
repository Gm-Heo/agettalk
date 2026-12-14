// 휴대폰 첨부(docs/design/attachments.md §3, §7, §12 소유자 결정). 사진·문서·영상을 AI 채팅방으로 올린다.
//
// 규칙은 이 라이브러리의 다른 형식과 같다: 모든 payload 에 `"v": 1`, 알 수 없는 필드·빠진 필수 필드·
// 잘못된 타입·목록 밖의 값은 `proto.invalid`, 상한을 넘으면 `proto.too_large`, JSON `null` 은 받지 않는다.
//
// 와이어(설계 §3.1 그대로):
// - 휴대폰 → Bridge: `attach.begin{roomId, clientUploadId, kind, name, bytes, sha256, textType?, thumb?{data},
//   durationMs?}`, `attach.part{roomId, uploadId, offset, data}`, `attach.cancel{roomId, uploadId}`,
//   `attach.thumb{roomId, attachmentId}`, `attach.get{roomId, attachmentId, part}`,
//   `message.send{…, attachments?:[uploadId]}`.
// - Bridge → 휴대폰(요청 기기에만, 비영속): `attach.ready{v, roomId, uploadId, partBytes, received}`,
//   `attach.ack{v, uploadId, received}`, `attach.done{v, uploadId, kind, mime, bytes, sha256, width?,
//   height?}`, `attach.failed{v, uploadId, code}`, `attach.cancelled{v, uploadId}`,
//   `attach.thumb.result{v, roomId, attachmentId, data}`, `attach.get.result{v, roomId, attachmentId, mime,
//   bytes, part, parts, data}`.
// - `message.user` 의 `attachments:[{id, kind, mime, name, path, bytes, width?, height?, durationMs?,
//   thumb}]`(바이트 없음).
//
// 파일 이름·경로는 원격 텍스트(데이터)다. 화면은 표시 규칙으로만 그리고 명령·경로로 쓰지 않는다.
part of 'ai_talk.dart';

/// 첨부 한도(설계 §1.3·§3·§4, §12 소유자 결정이 본문보다 우선).
abstract final class TalkAttachLimits {
  /// `attach.part.data` 한 조각의 원본 크기(128 KiB). base64 는 4/3 배.
  static const int partBytes = 128 * 1024;
  static const int maxPartBase64 = ((partBytes + 2) ~/ 3) * 4;

  /// 휴대폰이 동시에 띄워 두는(ack 받지 않은) 조각 수(설계 §3.2 a).
  static const int window = 4;

  /// 한 메시지의 첨부 수와 합(§12.3: 1 GiB → 100 MiB).
  static const int maxPerMessage = 10;
  static const int maxMessageBytes = 100 * 1024 * 1024;

  /// 첨부가 있는 메시지의 글 상한(16 KiB 에서 첨부 블록 자리 4 KiB 를 뺌, 설계 §13의 6). 넘으면 `ai.too_large`.
  static const int maxTextWithAttachmentsBytes = 12 * 1024;

  /// 종류별 크기(설계 §4). 영상은 소유자 결정 §12.3 의 "50 MB": 휴대폰은 십진 50 MB 로 더 엄격하게
  /// 막는다(Bridge 가 50 MiB 로 재도 휴대폰이 보낸 것은 늘 통과한다).
  static const int maxImageBytes = 20 * 1024 * 1024;
  static const int maxTextBytes = 5 * 1024 * 1024;
  static const int maxPdfBytes = 32 * 1024 * 1024;
  static const int maxVideoBytes = 50 * 1000 * 1000;

  /// 서버가 알리는 크기·받은 양의 상한(가장 큰 종류보다 넉넉히, 해석 방어용).
  static const int maxWireBytes = 64 * 1024 * 1024;

  /// 휴대폰이 만든 썸네일(JPEG ≤ 64 KiB).
  static const int maxThumbBytes = 64 * 1024;
  static const int maxThumbBase64 = ((maxThumbBytes + 2) ~/ 3) * 4;

  /// 원래 이름(데이터, 줄기 재료일 뿐) ≤ 255 B.
  static const int maxNameBytes = 255;

  /// `message.user.attachments[].path`(`uploads/<이름>`) 상한.
  static const int maxPathBytes = 512;

  /// `attach.get.result` 한 조각 144 KiB(`image.get` 과 같은 모양). 원본 이미지 20 MiB 까지.
  static const int getPartBytes = 144 * 1024;
  static const int maxGetBytes = maxImageBytes;
  static const int maxGetParts = (maxGetBytes + getPartBytes - 1) ~/ getPartBytes;
  static const int maxGetPartBase64 = ((getPartBytes + 2) ~/ 3) * 4;

  /// 텍스트 미리보기는 1 MiB 까지만 받는다(설계 §6.2).
  static const int maxTextPreviewBytes = 1024 * 1024;

  /// 영상 길이 상한(해석 방어용, 24시간).
  static const int maxDurationMs = 24 * 60 * 60 * 1000;

  /// 이미지 한 변(Rust `image::MAX_SIDE`).
  static const int maxSide = 8192;
}

/// 첨부 종류(설계 §4). 판정은 Bridge 가 바이트로 한다: 이 값은 "어느 검사기를 쓸지"만 고른다.
enum TalkAttachKind {
  image('image', TalkAttachLimits.maxImageBytes),
  text('text', TalkAttachLimits.maxTextBytes),
  pdf('pdf', TalkAttachLimits.maxPdfBytes),
  video('video', TalkAttachLimits.maxVideoBytes);

  const TalkAttachKind(this.wire, this.maxBytes);
  final String wire;

  /// 휴대폰이 올리기 전에 막는 크기.
  final int maxBytes;

  static final Map<String, TalkAttachKind> byWire = {for (final v in values) v.wire: v};

  /// 썸네일·포스터가 있는 종류(말풍선 격자에 그린다).
  bool get visual => this == image || this == video;
}

/// `attach.begin.textType`(설계 §3.1). 저장 확장자를 고른다.
enum TalkTextType {
  md('md'),
  txt('txt'),
  json('json'),
  csv('csv');

  const TalkTextType(this.wire);
  final String wire;
  static final Map<String, TalkTextType> byWire = {for (final v in values) v.wire: v};
}

/// `sha256:` + 소문자 hex 64자.
final RegExp talkSha256Pattern = RegExp(r'^sha256:[0-9a-f]{64}$');

/// MIME 형식(소문자 `type/subtype`). 목록이 아니라 형식만 본다(새 Bridge 의 값으로 끊기지 않게).
final RegExp _mimePattern = RegExp(r'^[a-z]+/[a-z0-9][a-z0-9.+-]{0,62}$');

/// 오류 코드 형식(`attach.failed.code`).
final RegExp _attachCodePattern = RegExp(r'^[a-z][a-z0-9_]{0,31}(\.[a-z0-9_]{1,31}){0,3}$');

/// `attach.get.result` 로 받을 수 있는 형식: 이미지와 텍스트만(설계 §3.1).
const Set<String> talkAttachGetMimes = {
  ...talkImageMimes,
  'text/markdown',
  'text/plain',
  'application/json',
  'text/csv',
};

/// `uploads/<이름>`: 하위 폴더·`..`·역슬래시·콜론·제어 문자 없음. 데이터일 뿐이다(표시·복사용).
bool isTalkUploadPath(String p) {
  if (!p.startsWith('uploads/') || utf8ByteLength(p) > TalkAttachLimits.maxPathBytes) return false;
  final rest = p.substring('uploads/'.length);
  if (rest.isEmpty || rest == '.' || rest == '..') return false;
  for (final c in rest.runes) {
    if (c < 0x20 || c == 0x7f || c == 0x2f || c == 0x5c || c == 0x3a) return false;
  }
  return true;
}

String _sha(StrictJsonReader r, String key) => r.matching(key, talkSha256Pattern, 'sha256:<hex>');

TalkAttachKind _kind(StrictJsonReader r) =>
    TalkAttachKind.byWire[r.oneOf('kind', TalkAttachKind.byWire.keys.toSet())]!;

Uint8List _base64(StrictJsonReader r, String key, int maxBase64, String ctx) {
  try {
    return base64.decode(r.string(key, maxBytes: maxBase64));
  } on FormatException {
    throw ProtocolException.invalid('$ctx.$key: not base64');
  }
}

bool _isJpeg(Uint8List b) => b.length >= 3 && b[0] == 0xff && b[1] == 0xd8 && b[2] == 0xff;

/// 첨부 하나의 색인 정보(`message.user.attachments[]`, 설계 §7). 바이트는 없다.
class TalkAttachmentInfo {
  const TalkAttachmentInfo({
    required this.id,
    required this.kind,
    required this.mime,
    required this.name,
    required this.path,
    required this.bytes,
    required this.thumb,
    this.width,
    this.height,
    this.durationMs,
  });

  /// Bridge 의 attachmentId(= 올릴 때의 uploadId).
  final String id;
  final TalkAttachKind kind;
  final String mime;

  /// 원래 이름(원격 텍스트, 표시용).
  final String name;

  /// 방 폴더 기준 상대 경로(`uploads/…`, 표시·복사용).
  final String path;
  final int bytes;
  final int? width;
  final int? height;
  final int? durationMs;

  /// `attach.thumb` 로 받을 썸네일이 있다.
  final bool thumb;

  static TalkAttachmentInfo _from(Object? raw) {
    if (raw is! Map<String, Object?>) {
      throw const ProtocolException.invalid('message.user.attachments[]: must be an object');
    }
    final r = _reader(raw, 'message.user.attachments[]', const {
      'id',
      'kind',
      'mime',
      'name',
      'path',
      'bytes',
      'width',
      'height',
      'durationMs',
      'thumb',
    }, versioned: false);
    final path = r.string('path', maxBytes: TalkAttachLimits.maxPathBytes);
    if (!isTalkUploadPath(path)) {
      throw const ProtocolException.invalid('message.user.attachments[].path');
    }
    final kind = _kind(r);
    final duration = r.optionalInteger('durationMs', max: TalkAttachLimits.maxDurationMs);
    if (duration != null && kind != TalkAttachKind.video) {
      throw const ProtocolException.invalid('message.user.attachments[].durationMs: video only');
    }
    return TalkAttachmentInfo(
      id: r.protocolId('id'),
      kind: kind,
      mime: r.matching('mime', _mimePattern, 'a MIME type'),
      name: r.string('name', maxBytes: TalkAttachLimits.maxNameBytes),
      path: path,
      bytes: r.integer('bytes', min: 1, max: TalkAttachLimits.maxWireBytes),
      width: r.optionalInteger('width', min: 1, max: TalkAttachLimits.maxSide),
      height: r.optionalInteger('height', min: 1, max: TalkAttachLimits.maxSide),
      durationMs: duration,
      thumb: r.boolean('thumb'),
    );
  }

  /// `attachments` 목록(1..10, id 중복 없음).
  static List<TalkAttachmentInfo> listFrom(StrictJsonReader r) {
    final raw = r.list('attachments', maxLength: TalkAttachLimits.maxPerMessage);
    if (raw.isEmpty) {
      throw const ProtocolException.invalid('message.user.attachments: empty');
    }
    final out = <TalkAttachmentInfo>[];
    for (final v in raw) {
      final a = _from(v);
      if (out.any((x) => x.id == a.id)) {
        throw const ProtocolException.invalid('message.user.attachments: duplicate id');
      }
      out.add(a);
    }
    return List.unmodifiable(out);
  }

  @override
  String toString() => 'TalkAttachmentInfo($id, ${kind.wire})';
}

/// 첨부 답의 공통 부모. [uploadId] 로 그 올리기를 찾는다.
sealed class TalkAttachEvent extends TalkPayload {
  const TalkAttachEvent();
  String get uploadId;
}

/// `attach.ready` (`attach.begin` 의 답): 받은 곳([received])부터 조각을 보낸다.
class TalkAttachReady extends TalkAttachEvent {
  const TalkAttachReady({
    required this.roomId,
    required this.uploadId,
    required this.partBytes,
    required this.received,
  });

  @override
  final String roomId;
  @override
  final String uploadId;

  /// 조각 크기(설계는 131072). 휴대폰은 이 값과 [TalkAttachLimits.partBytes] 중 작은 것으로 자른다.
  final int partBytes;
  final int received;

  static TalkAttachReady fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'attach.ready', const {'roomId', 'uploadId', 'partBytes', 'received'});
    return TalkAttachReady(
      roomId: r.protocolId('roomId'),
      uploadId: r.protocolId('uploadId'),
      partBytes: r.integer('partBytes', min: 1, max: TalkAttachLimits.partBytes),
      received: r.integer('received', max: TalkAttachLimits.maxWireBytes),
    );
  }

  @override
  String toString() => 'TalkAttachReady($uploadId, $received)';
}

/// `attach.ack`: 그 조각까지 받았다.
class TalkAttachAck extends TalkAttachEvent {
  const TalkAttachAck({required this.uploadId, required this.received});

  @override
  String? get roomId => null;
  @override
  final String uploadId;
  final int received;

  static TalkAttachAck fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'attach.ack', const {'uploadId', 'received'});
    return TalkAttachAck(
      uploadId: r.protocolId('uploadId'),
      received: r.integer('received', max: TalkAttachLimits.maxWireBytes),
    );
  }

  @override
  String toString() => 'TalkAttachAck($uploadId, $received)';
}

/// `attach.done`: 해시·형식 검사를 통과해 staging 에 있다. 값은 **최종**(이미지는 메타데이터 제거 뒤).
class TalkAttachDone extends TalkAttachEvent {
  const TalkAttachDone({
    required this.uploadId,
    required this.kind,
    required this.mime,
    required this.bytes,
    required this.sha256,
    this.width,
    this.height,
  });

  @override
  String? get roomId => null;
  @override
  final String uploadId;
  final TalkAttachKind kind;
  final String mime;
  final int bytes;
  final String sha256;
  final int? width;
  final int? height;

  static TalkAttachDone fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'attach.done', const {
      'uploadId',
      'kind',
      'mime',
      'bytes',
      'sha256',
      'width',
      'height',
    });
    return TalkAttachDone(
      uploadId: r.protocolId('uploadId'),
      kind: _kind(r),
      mime: r.matching('mime', _mimePattern, 'a MIME type'),
      bytes: r.integer('bytes', min: 1, max: TalkAttachLimits.maxWireBytes),
      sha256: _sha(r, 'sha256'),
      width: r.optionalInteger('width', min: 1, max: TalkAttachLimits.maxSide),
      height: r.optionalInteger('height', min: 1, max: TalkAttachLimits.maxSide),
    );
  }

  @override
  String toString() => 'TalkAttachDone($uploadId, ${kind.wire})';
}

/// `attach.failed`: 마지막 조각 뒤 검사 실패(staging 은 지워졌다).
class TalkAttachFailed extends TalkAttachEvent {
  const TalkAttachFailed({required this.uploadId, required this.code});

  @override
  String? get roomId => null;
  @override
  final String uploadId;
  final String code;

  static TalkAttachFailed fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'attach.failed', const {'uploadId', 'code'});
    return TalkAttachFailed(
      uploadId: r.protocolId('uploadId'),
      code: r.matching('code', _attachCodePattern, 'an error code'),
    );
  }

  @override
  String toString() => 'TalkAttachFailed($uploadId, $code)';
}

/// `attach.cancelled`: staging 을 지웠다.
class TalkAttachCancelled extends TalkAttachEvent {
  const TalkAttachCancelled({required this.uploadId});

  @override
  String? get roomId => null;
  @override
  final String uploadId;

  static TalkAttachCancelled fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'attach.cancelled', const {'uploadId'});
    return TalkAttachCancelled(uploadId: r.protocolId('uploadId'));
  }

  @override
  String toString() => 'TalkAttachCancelled($uploadId)';
}

/// `attach.thumb.result`: 휴대폰이 만들었던 썸네일(JPEG ≤ 64 KiB). **디코딩은 하지 않는다.**
class TalkAttachThumbResult extends TalkPayload {
  const TalkAttachThumbResult({
    required this.roomId,
    required this.attachmentId,
    required this.data,
  });

  @override
  final String roomId;
  final String attachmentId;
  final Uint8List data;

  static TalkAttachThumbResult fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'attach.thumb.result', const {'roomId', 'attachmentId', 'data'});
    final data = _base64(r, 'data', TalkAttachLimits.maxThumbBase64, 'attach.thumb.result');
    if (data.isEmpty || data.length > TalkAttachLimits.maxThumbBytes) {
      throw const ProtocolException.tooLarge('attach.thumb.result.data: size');
    }
    if (!_isJpeg(data)) {
      throw const ProtocolException.invalid('attach.thumb.result.data: not a JPEG');
    }
    return TalkAttachThumbResult(
      roomId: r.protocolId('roomId'),
      attachmentId: r.protocolId('attachmentId'),
      data: data,
    );
  }

  @override
  String toString() => 'TalkAttachThumbResult($attachmentId, ${data.length} B)';
}

/// `attach.get.result`: 원본 이미지·텍스트의 한 조각(`image.get.result` 와 같은 모양, 144 KiB).
class TalkAttachGetResult extends TalkPayload {
  const TalkAttachGetResult({
    required this.roomId,
    required this.attachmentId,
    required this.mime,
    required this.bytes,
    required this.part,
    required this.parts,
    required this.data,
  });

  @override
  final String roomId;
  final String attachmentId;
  final String mime;
  final int bytes;
  final int part;
  final int parts;
  final Uint8List data;

  static TalkAttachGetResult fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'attach.get.result', const {
      'roomId',
      'attachmentId',
      'mime',
      'bytes',
      'part',
      'parts',
      'data',
    });
    const size = TalkAttachLimits.getPartBytes;
    final bytes = r.integer('bytes', min: 1, max: TalkAttachLimits.maxGetBytes);
    final parts = r.integer('parts', min: 1, max: TalkAttachLimits.maxGetParts);
    final part = r.integer('part', max: TalkAttachLimits.maxGetParts - 1);
    if (part >= parts || parts != (bytes + size - 1) ~/ size) {
      throw const ProtocolException.invalid('attach.get.result: part');
    }
    final data = _base64(r, 'data', TalkAttachLimits.maxGetPartBase64, 'attach.get.result');
    final want = part + 1 == parts ? bytes - (parts - 1) * size : size;
    if (data.length != want) {
      throw const ProtocolException.invalid('attach.get.result.data: size');
    }
    return TalkAttachGetResult(
      roomId: r.protocolId('roomId'),
      attachmentId: r.protocolId('attachmentId'),
      mime: r.oneOf('mime', talkAttachGetMimes),
      bytes: bytes,
      part: part,
      parts: parts,
      data: data,
    );
  }

  @override
  String toString() => 'TalkAttachGetResult($attachmentId, $part/$parts)';
}

/// 첨부 명령(설계 §3.1). 모두 채팅방 id 만 받는다(lane id 를 넣을 방법이 없다).
abstract final class TalkAttachCommands {
  static Envelope _cmd(String type, Map<String, Object?> payload) =>
      Envelope.command(type: type, payload: payload);

  static void _id(String what, String v) {
    if (!isProtocolId(v)) throw ProtocolException.invalid('$what must be a protocol identifier');
  }

  /// 올리기를 시작한다(같은 [clientUploadId] 면 Bridge 는 받은 곳을 알려 준다: 재개).
  static Envelope begin({
    required String roomId,
    required String clientUploadId,
    required TalkAttachKind kind,
    required String name,
    required int bytes,
    required String sha256,
    TalkTextType? textType,
    Uint8List? thumb,
    int? durationMs,
  }) {
    _id('roomId', roomId);
    _id('clientUploadId', clientUploadId);
    final n = utf8ByteLength(name);
    if (n == 0 || n > TalkAttachLimits.maxNameBytes) {
      throw const ProtocolException.invalid('name must be 1..255 B');
    }
    if (bytes < 1 || bytes > kind.maxBytes) {
      throw const ProtocolException.invalid('bytes out of range for this kind');
    }
    if (!talkSha256Pattern.hasMatch(sha256)) {
      throw const ProtocolException.invalid('sha256 must be sha256:<hex>');
    }
    if (textType != null && kind != TalkAttachKind.text) {
      throw const ProtocolException.invalid('textType only for text');
    }
    if (thumb != null && (thumb.isEmpty || thumb.length > TalkAttachLimits.maxThumbBytes)) {
      throw const ProtocolException.invalid('thumb must be 1 B..64 KiB');
    }
    if (durationMs != null &&
        (kind != TalkAttachKind.video ||
            durationMs < 0 ||
            durationMs > TalkAttachLimits.maxDurationMs)) {
      throw const ProtocolException.invalid('durationMs only for video');
    }
    return _cmd(MessageTypes.attachBegin, {
      'roomId': roomId,
      'clientUploadId': clientUploadId,
      'kind': kind.wire,
      'name': name,
      'bytes': bytes,
      'sha256': sha256,
      'textType': ?textType?.wire,
      if (thumb != null) 'thumb': {'data': base64.encode(thumb)},
      'durationMs': ?durationMs,
    });
  }

  /// 한 조각(≤ 128 KiB 원본, base64).
  static Envelope part({
    required String roomId,
    required String uploadId,
    required int offset,
    required Uint8List data,
  }) {
    _id('roomId', roomId);
    _id('uploadId', uploadId);
    if (offset < 0 || data.isEmpty || data.length > TalkAttachLimits.partBytes) {
      throw const ProtocolException.invalid('part out of range');
    }
    return _cmd(MessageTypes.attachPart, {
      'roomId': roomId,
      'uploadId': uploadId,
      'offset': offset,
      'data': base64.encode(data),
    });
  }

  static Envelope cancel({required String roomId, required String uploadId}) {
    _id('roomId', roomId);
    _id('uploadId', uploadId);
    return _cmd(MessageTypes.attachCancel, {'roomId': roomId, 'uploadId': uploadId});
  }

  static Envelope thumb({required String roomId, required String attachmentId}) {
    _id('roomId', roomId);
    _id('attachmentId', attachmentId);
    return _cmd(MessageTypes.attachThumb, {'roomId': roomId, 'attachmentId': attachmentId});
  }

  static Envelope get({required String roomId, required String attachmentId, int part = 0}) {
    _id('roomId', roomId);
    _id('attachmentId', attachmentId);
    if (part < 0 || part >= TalkAttachLimits.maxGetParts) {
      throw const ProtocolException.invalid('attach part out of range');
    }
    return _cmd(MessageTypes.attachGet, {
      'roomId': roomId,
      'attachmentId': attachmentId,
      'part': part,
    });
  }
}

/// 첨부 답 디코더. 첨부 type 이 아니면 null.
TalkPayload? _decodeAttachFrame(String type, Map<String, Object?> p) => switch (type) {
  MessageTypes.attachReady => TalkAttachReady.fromPayload(p),
  MessageTypes.attachAck => TalkAttachAck.fromPayload(p),
  MessageTypes.attachDone => TalkAttachDone.fromPayload(p),
  MessageTypes.attachFailed => TalkAttachFailed.fromPayload(p),
  MessageTypes.attachCancelled => TalkAttachCancelled.fromPayload(p),
  MessageTypes.attachThumbResult => TalkAttachThumbResult.fromPayload(p),
  MessageTypes.attachGetResult => TalkAttachGetResult.fromPayload(p),
  _ => null,
};
