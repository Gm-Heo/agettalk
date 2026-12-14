// 휴대폰 첨부의 받는 쪽 (docs/design/attachments.md §6.2·§7). 올리기 줄은 talk_uploads.dart.
//
// - 썸네일: 보낸 직후에는 이 기기가 만든 것(메모리), 기록·재설치 뒤에는 `attach.thumb` 로 받는다(작은
//   메모리 LRU). 받은 바이트는 JPEG 시그니처·크기만 확인한다(디코드는 화면이 `cacheWidth` 로).
// - 원본(이미지·텍스트): `attach.get` 으로 144 KiB 조각을 차례로 받는다. 알린 형식·크기가 조각마다
//   같고 상한 안일 때만 받는다. PC 의 파일이 바뀌었거나 없으면 Bridge 가 `attach.changed` 를 준다.
// - PDF·영상은 휴대폰에서 다시 받지 않는다(정보 시트만).
part of 'ai_talk_controller.dart';

/// 원본을 받지 못했다. [code] 는 서버 오류 코드 또는 `link.lost`·`attach.mismatch`·`attach.too_large`.
class TalkAttachFetchError implements Exception {
  const TalkAttachFetchError(this.code);
  final String code;

  @override
  String toString() => 'TalkAttachFetchError($code)';
}

/// 받는 중인 원본 하나.
class _AttachFetch {
  _AttachFetch(this.id, this.maxBytes);
  final String id;
  final int maxBytes;
  final Completer<Uint8List> done = Completer();
  final BytesBuilder data = BytesBuilder(copy: false);
  int next = 0;
  String? mime;
  int? bytes;
}

/// 썸네일 캐시·동시 요청 상한.
const int _maxAttachThumbs = 64;
const int _maxAttachThumbInFlight = 8;

extension AiTalkAttach on AiTalkController {
  void _noteAttachCode(String code) {
    if (code == 'attach.disabled') attachDisabled = true;
  }

  /// 칩(다 올린 것)을 말풍선의 첨부로.
  TalkAttachmentView _viewOfUpload(TalkUpload u) => TalkAttachmentView(
    id: u.uploadId!,
    kind: u.kind,
    name: u.name,
    bytes: u.finalBytes ?? u.total,
    mime: u.mime,
    width: u.width ?? u.draft?.width,
    height: u.height ?? u.draft?.height,
    durationMs: u.durationMs,
    hasThumb: u.thumb != null,
    localThumb: u.thumb,
  );

  /// 이 기기 메시지에 서버의 색인을 붙인다(서버 순서, 로컬 썸네일은 남긴다).
  void _mergeAttachments(TalkMessage m, List<TalkAttachmentInfo> infos) {
    if (infos.isEmpty) return;
    final mine = {for (final a in m.attachments) a.id: a};
    m.attachments = [
      for (final i in infos)
        if (mine[i.id] case final v?) (v..merge(i)) else TalkAttachmentView.fromInfo(i),
    ];
  }

  // ------------------------------------------------------------ thumbs

  /// 말풍선에 그릴 썸네일. 로컬 것이 먼저, 없으면 받은 것. 없으면 null([requestAttachThumb]).
  Uint8List? attachThumb(TalkAttachmentView a) {
    final local = a.localThumb;
    if (local != null) return local;
    final b = _attachThumbs.remove(a.id);
    if (b != null) _attachThumbs[a.id] = b;
    return b;
  }

  /// 썸네일을 받지 못했다(그 뒤로는 아이콘으로 그린다).
  bool attachThumbFailed(String id) => _attachThumbFailed.contains(id);

  /// 화면이 썸네일을 그리려 한다: 없으면 `attach.thumb` 로 받는다. 할 수 없으면 아무것도 안 한다.
  void requestAttachThumb(TalkAttachmentView a) {
    final id = a.id;
    if (!a.hasThumb ||
        a.localThumb != null ||
        _locked ||
        !online ||
        !supported ||
        group == null ||
        _attachThumbs.containsKey(id) ||
        _attachThumbFailed.contains(id) ||
        _attachThumbInFlight.contains(id) ||
        _attachThumbInFlight.length >= _maxAttachThumbInFlight) {
      return;
    }
    try {
      _send(
        TalkAttachCommands.thumb(roomId: roomId, attachmentId: id),
        _TalkPending(MessageTypes.attachThumb, id),
      );
      _attachThumbInFlight.add(id);
    } on Object {
      // 보내지 못했다: 다음에 그릴 때 다시 묻는다.
    }
  }

  /// 화면의 디코더가 실패했다: 그 썸네일은 아이콘으로 그린다.
  void markAttachThumbBroken(String id) {
    _attachThumbs.remove(id);
    _attachThumbFailed.add(id);
    while (_attachThumbFailed.length > _maxRemembered) {
      _attachThumbFailed.remove(_attachThumbFailed.first);
    }
  }

  void _onAttachThumb(TalkAttachThumbResult r, String? crid) {
    final pend = _take(crid, const {MessageTypes.attachThumb});
    if (pend == null || pend.ref != r.attachmentId) return;
    _attachThumbInFlight.remove(r.attachmentId);
    if (r.roomId != roomId || _locked) return;
    _attachThumbs.remove(r.attachmentId);
    _attachThumbs[r.attachmentId] = r.data;
    while (_attachThumbs.length > _maxAttachThumbs) {
      _attachThumbs.remove(_attachThumbs.keys.first);
    }
  }

  // ------------------------------------------------------------ originals

  /// 원본(이미지·텍스트)을 받는다. 같은 첨부를 받는 중이면 그 결과를 함께 기다린다. [maxBytes] 를
  /// 넘으면 [TalkAttachFetchError]`('attach.too_large')`.
  Future<Uint8List> fetchAttachment(
    TalkAttachmentView a, {
    int maxBytes = TalkAttachLimits.maxGetBytes,
  }) {
    final running = _attachFetch[a.id];
    if (running != null) return running.done.future;
    if (_locked || !online || !supported || group == null) {
      return Future.error(const TalkAttachFetchError('link.lost'));
    }
    if (a.bytes > maxBytes) {
      return Future.error(const TalkAttachFetchError('attach.too_large'));
    }
    final f = _AttachFetch(a.id, maxBytes);
    _attachFetch[a.id] = f;
    if (!_askAttachPart(f)) {
      _attachFetch.remove(a.id);
      return Future.error(const TalkAttachFetchError('link.lost'));
    }
    return f.done.future;
  }

  bool _askAttachPart(_AttachFetch f) {
    try {
      _send(
        TalkAttachCommands.get(roomId: roomId, attachmentId: f.id, part: f.next),
        _TalkPending(MessageTypes.attachGet, (f.id, f.next)),
      );
      return true;
    } on Object {
      return false;
    }
  }

  void _attachFetchFail(String id, String code) {
    final f = _attachFetch.remove(id);
    if (f != null && !f.done.isCompleted) f.done.completeError(TalkAttachFetchError(code));
  }

  void _onAttachPart(TalkAttachGetResult p, String? crid) {
    final pend = _take(crid, const {MessageTypes.attachGet});
    if (pend == null) return;
    final ref = pend.ref;
    if (ref is! (String, int)) return;
    final f = _attachFetch[ref.$1];
    if (f == null) return;
    if (p.roomId != roomId ||
        p.attachmentId != ref.$1 ||
        p.part != ref.$2 ||
        p.part != f.next ||
        (f.mime != null && (f.mime != p.mime || f.bytes != p.bytes))) {
      _attachFetchFail(ref.$1, 'attach.mismatch');
      return;
    }
    if (p.bytes > f.maxBytes) {
      _attachFetchFail(ref.$1, 'attach.too_large');
      return;
    }
    f
      ..mime = p.mime
      ..bytes = p.bytes
      ..next += 1;
    f.data.add(p.data);
    if (f.next < p.parts) {
      if (!_askAttachPart(f)) _attachFetchFail(f.id, 'link.lost');
      return;
    }
    _attachFetch.remove(f.id);
    final bytes = f.data.takeBytes();
    if (bytes.length != p.bytes ||
        (talkImageMimes.contains(p.mime) && !talkImageMagicMatches(p.mime, bytes))) {
      f.done.completeError(const TalkAttachFetchError('attach.mismatch'));
      return;
    }
    if (_locked) {
      f.done.completeError(const TalkAttachFetchError('app.locked'));
      return;
    }
    f.done.complete(bytes);
  }

  void _onAttachError(_TalkPending p, String code) {
    switch (p.ref) {
      case final String id when p.type == MessageTypes.attachThumb:
        _attachThumbInFlight.remove(id);
        // `attach.changed`·모름: 그 첨부는 아이콘으로 그린다. 연결·속도 문제는 다음에 다시 묻는다.
        if (code != 'rate.limited') markAttachThumbBroken(id);
      case (final String id, _) when p.type == MessageTypes.attachGet:
        _attachFetchFail(id, code);
      default:
        break;
    }
  }

  /// 연결이 끊겼다: 받는 중인 것을 끝낸다(화면은 다시 누르면 처음부터 받는다).
  void _attachStop() {
    _attachThumbInFlight.clear();
    for (final id in _attachFetch.keys.toList()) {
      _attachFetchFail(id, 'link.lost');
    }
  }

  /// 잠금·방 없어짐: 받은 썸네일도 지운다.
  void _attachForget() {
    _attachStop();
    _attachThumbs.clear();
    _attachThumbFailed.clear();
  }
}
