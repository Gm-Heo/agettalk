// 개발용 가짜 Bridge 의 휴대폰 첨부(docs/design/attachments.md §3). 화면을 시험할 만큼만 단순하게:
// - `attach.begin` → `attach.ready{received}`(같은 clientUploadId 면 받은 곳부터), `attach.part` → `attach.ack`,
//   마지막 조각 뒤 SHA-256 을 맞춰 보고 `attach.done`(아니면 `attach.failed{attach.hash}`).
// - `attach.cancel` → `attach.cancelled`. `message.send{attachments}` 는 `message.user.attachments` 를 붙인다.
// - `attach.thumb` 은 올릴 때 받은 썸네일, `attach.get` 은 이미지·텍스트 원본을 144 KiB 조각으로.
// 바이트는 메모리에만 둔다(디스크에 쓰지 않는다). 형식 검사는 하지 않는다(Bridge 의 일).
part of 'dev_fake_talk.dart';

class _DevUpload {
  _DevUpload(this.id, this.kind, this.name, this.bytes, this.sha256, this.textType);
  final String id;
  final String kind;
  final String name;
  final int bytes;
  final String sha256;
  final String? textType;
  final BytesBuilder data = BytesBuilder(copy: false);
  Uint8List? done;
  String? thumb;
  int? durationMs;
  int received = 0;
  String? path;

  String get mime => switch (kind) {
    'image' => _imageMime(done ?? Uint8List(0)),
    'text' => switch (textType) {
      'md' => 'text/markdown',
      'json' => 'application/json',
      'csv' => 'text/csv',
      _ => 'text/plain',
    },
    'pdf' => 'application/pdf',
    _ => name.toLowerCase().endsWith('.mov') ? 'video/quicktime' : 'video/mp4',
  };

  static String _imageMime(Uint8List b) {
    if (b.length > 3 && b[0] == 0x89 && b[1] == 0x50) return 'image/png';
    if (b.length > 3 && b[0] == 0x47 && b[1] == 0x49) return 'image/gif';
    if (b.length > 12 && b[8] == 0x57 && b[9] == 0x45) return 'image/webp';
    return 'image/jpeg';
  }

  String get ext => switch (mime) {
    'image/png' => 'png',
    'image/gif' => 'gif',
    'image/webp' => 'webp',
    'image/jpeg' => 'jpg',
    'text/markdown' => 'md',
    'application/json' => 'json',
    'text/csv' => 'csv',
    'text/plain' => 'txt',
    'application/pdf' => 'pdf',
    'video/quicktime' => 'mov',
    _ => 'mp4',
  };
}

/// 연결이 바뀌어도 남는 첨부(저장소마다 하나). 재개를 시험할 수 있게.
class DevAttachState {
  // ignore: library_private_types_in_public_api
  final Map<String, _DevUpload> byClient = {};
  // ignore: library_private_types_in_public_api
  final Map<String, _DevUpload> byId = {};
  int placed = 0;
}

extension _DevAttach on DevFakeTalk {
  DevAttachState get _a => _g.attach;

  void _attachBegin(Map<String, Object?> p, String? crid) {
    final cu = p['clientUploadId'];
    final kind = p['kind'];
    final bytes = p['bytes'];
    final sha = p['sha256'];
    if (cu is! String || kind is! String || bytes is! int || sha is! String) {
      _error('proto.invalid', crid);
      return;
    }
    var u = _a.byClient[cu];
    if (u != null && (u.bytes != bytes || u.sha256 != sha || u.kind != kind)) {
      _error('proto.invalid', crid);
      return;
    }
    if (u == null) {
      u = _DevUpload(
        'att-${generateUuidV4().substring(0, 12)}',
        kind,
        (p['name'] as String?) ?? 'file',
        bytes,
        sha,
        p['textType'] as String?,
      );
      final thumb = p['thumb'];
      if (thumb is Map && thumb['data'] is String) u.thumb = thumb['data'] as String;
      u.durationMs = p['durationMs'] as int?;
      _a.byClient[cu] = u;
      _a.byId[u.id] = u;
    }
    _live('attach.ready', {
      'v': 1,
      'roomId': devTalkGroupId,
      'uploadId': u.id,
      'partBytes': 131072,
      'received': u.received,
    }, crid: crid);
  }

  void _attachPart(Map<String, Object?> p, String? crid) {
    final u = _a.byId[p['uploadId']];
    final off = p['offset'];
    final data = p['data'];
    if (u == null || u.done != null) {
      _error('attach.unknown', crid);
      return;
    }
    if (off is! int || data is! String) {
      _error('proto.invalid', crid);
      return;
    }
    final b = base64.decode(data);
    if (off < u.received) {
      // 이미 받은 조각(재전송): 쓰지 않고 ack 만.
      _live('attach.ack', {'v': 1, 'uploadId': u.id, 'received': u.received}, crid: crid);
      return;
    }
    if (off != u.received || u.received + b.length > u.bytes) {
      _error('attach.offset', crid);
      return;
    }
    u
      ..data.add(b)
      ..received += b.length;
    _live('attach.ack', {'v': 1, 'uploadId': u.id, 'received': u.received}, crid: crid);
    if (u.received < u.bytes) return;
    final all = u.data.takeBytes();
    if ('sha256:${sha256.convert(all)}' != u.sha256) {
      _forget(u);
      _live('attach.failed', {'v': 1, 'uploadId': u.id, 'code': 'attach.hash'}, crid: crid);
      return;
    }
    u.done = all;
    _live('attach.done', {
      'v': 1,
      'uploadId': u.id,
      'kind': u.kind,
      'mime': u.mime,
      'bytes': u.bytes,
      'sha256': u.sha256,
    }, crid: crid);
  }

  void _forget(_DevUpload u) {
    _a.byId.remove(u.id);
    _a.byClient.removeWhere((_, v) => identical(v, u));
  }

  void _attachCancel(Map<String, Object?> p, String? crid) {
    final u = _a.byId[p['uploadId']];
    if (u == null || u.path != null) {
      _error('attach.unknown', crid);
      return;
    }
    _forget(u);
    _live('attach.cancelled', {'v': 1, 'uploadId': u.id}, crid: crid);
  }

  /// `message.send{attachments}`: 모두 다 올린 것이어야 한다. 방 폴더 경로를 정하고 색인을 돌려준다.
  /// 문제가 있으면 오류를 보내고 null.
  List<Map<String, Object?>>? _attachForSend(Object? ids, String? crid) {
    if (ids == null) return const [];
    if (ids is! List || ids.isEmpty || ids.length > 10) {
      _error('attach.too_many', crid);
      return null;
    }
    final out = <Map<String, Object?>>[];
    for (final id in ids) {
      final u = _a.byId[id];
      if (u == null) {
        _error('attach.unknown', crid);
        return null;
      }
      if (u.done == null) {
        _error('attach.not_ready', crid);
        return null;
      }
      final stem = u.name.contains('.') ? u.name.substring(0, u.name.lastIndexOf('.')) : u.name;
      final clean = stem.replaceAll(RegExp(r'[^\p{L}\p{N}_-]', unicode: true), '_');
      u.path ??= 'uploads/20261214-${(++_a.placed).toString().padLeft(6, '0')}-'
          '${clean.isEmpty ? 'file' : clean}.${u.ext}';
      out.add({
        'id': u.id,
        'kind': u.kind,
        'mime': u.mime,
        'name': u.name,
        'path': u.path,
        'bytes': u.bytes,
        if (u.kind == 'video' && u.durationMs != null) 'durationMs': u.durationMs,
        'thumb': u.thumb != null,
      });
    }
    return out;
  }

  void _attachThumb(Map<String, Object?> p, String? crid) {
    final u = _a.byId[p['attachmentId']];
    final t = u?.thumb;
    if (u == null || t == null || u.path == null) {
      _error('attach.unknown', crid);
      return;
    }
    _live('attach.thumb.result', {
      'v': 1,
      'roomId': devTalkGroupId,
      'attachmentId': u.id,
      'data': t,
    }, crid: crid);
  }

  void _attachGet(Map<String, Object?> p, String? crid) {
    final u = _a.byId[p['attachmentId']];
    final part = p['part'];
    final b = u?.done;
    if (u == null || b == null || u.path == null || part is! int) {
      _error('attach.unknown', crid);
      return;
    }
    if (u.kind != 'image' && u.kind != 'text') {
      _error('attach.type', crid);
      return;
    }
    const size = 144 * 1024;
    final parts = (b.length + size - 1) ~/ size;
    if (part < 0 || part >= parts) {
      _error('proto.invalid', crid);
      return;
    }
    final end = math.min(b.length, (part + 1) * size);
    _live('attach.get.result', {
      'v': 1,
      'roomId': devTalkGroupId,
      'attachmentId': u.id,
      'mime': u.mime,
      'bytes': b.length,
      'part': part,
      'parts': parts,
      'data': base64.encode(Uint8List.sublistView(b, part * size, end)),
    }, crid: crid);
  }
}
