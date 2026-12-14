/// 휴대폰 첨부의 올리기 줄 (docs/design/attachments.md §3.1~§3.3, §6.1).
///
/// - **하나씩**: Bridge 는 기기당 진행 중 올리기 1개만 받는다(§1.3). 고른 항목은 줄을 서서 차례로
///   `attach.begin` → `attach.ready` → 조각 → `attach.done` 을 거친다.
/// - **창 4**: ack 받지 않은 조각은 최대 [TalkAttachLimits.window] 개(§3.2 a).
/// - **명령 먼저**: 조각은 파일에서 읽은 뒤(비동기) 보낸다. 사용자 명령(`message.send`·승인 답 등)은
///   부르는 즉시 동기적으로 나가므로 언제나 기다리는 조각보다 앞선다(§3.2 b). 연결 계층이 "너무 많이
///   쌓임"으로 거절하면(`send` 예외) 조각을 넣지 않고 다음 ack 를 기다린다(§3.2 c).
/// - **재개**: 끊기면 날아가던 조각은 버린다. 다시 연결되면 올리던 항목에 같은 `clientUploadId` 로
///   `attach.begin` 을 **한 번** 자동으로 보내 `received` 부터 잇는다. 실패하면 칩은 "실패 · 다시"(§3.3).
///   "다시"는 새 `clientUploadId` 로 처음부터 올린다.
/// - **취소**: 진행 중이든 다 올렸든 `attach.cancel` 을 보내고 칩을 바로 뺀다(창도 바로 비운다).
/// - 보내기([takeForSend])는 모든 칩이 끝났을 때만. 자동으로 보내지 않는다(초안 원칙).
///
/// 파일 이름은 데이터다. 로그를 남기지 않는다.
library;

import 'dart:async';
import 'dart:io';
import 'dart:isolate';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;

import '../protocol/ai_talk.dart';
import '../protocol/envelope.dart';
import '../protocol/ids.dart';
import '../protocol/json_guard.dart' show utf8ByteLength;
import '../protocol/protocol_exception.dart';
import 'attach_sweep.dart' show removeEmptyPickerDir;

/// 올릴 바이트. 피커가 준 앱 캐시 사본(파일) 또는 메모리(시험).
abstract interface class TalkAttachSource {
  int get length;

  /// [offset] 부터 [length] 바이트. 차례로 부른다(동시에 부르지 않는다).
  Future<Uint8List> read(int offset, int length);

  /// `sha256:<hex>`. 파일은 흘려 읽어 계산한다(메모리에 다 올리지 않는다).
  Future<String> sha256();

  /// 사본을 지운다(보냈거나 뺐음). 여러 번 불러도 된다.
  Future<void> discard();
}

/// 메모리의 바이트(시험·작은 썸네일).
class MemoryAttachSource implements TalkAttachSource {
  MemoryAttachSource(this.bytes);
  final Uint8List bytes;
  bool discarded = false;

  @override
  int get length => bytes.length;

  @override
  Future<Uint8List> read(int offset, int length) async =>
      Uint8List.sublistView(bytes, offset, offset + length);

  @override
  Future<String> sha256() async => 'sha256:${crypto.sha256.convert(bytes)}';

  @override
  Future<void> discard() async => discarded = true;
}

/// 앱 캐시의 파일 사본. 조각은 [RandomAccessFile] 로 그때그때 읽는다.
class FileAttachSource implements TalkAttachSource {
  FileAttachSource(this.path, this.length, {this.owned = true});

  final String path;
  @override
  final int length;

  /// 이 앱이 만든 사본이면 [discard] 가 지운다(피커가 준 캐시 사본 포함).
  final bool owned;
  RandomAccessFile? _raf;
  bool _gone = false;

  @override
  Future<Uint8List> read(int offset, int length) async {
    if (_gone) throw StateError('discarded');
    final f = _raf ??= await File(path).open();
    await f.setPosition(offset);
    final b = await f.read(length);
    if (b.length != length) throw const FileSystemException('short read');
    return b;
  }

  @override
  Future<String> sha256() {
    // 경로만 넘긴다(this 를 잡으면 열린 RandomAccessFile 때문에 isolate 로 보낼 수 없다).
    final p = path;
    return Isolate.run(() => hashFile(p));
  }

  /// 파일을 흘려 읽어 `sha256:<hex>` (다른 isolate 에서 부른다).
  static Future<String> hashFile(String path) async {
    final d = await crypto.sha256.bind(File(path).openRead()).first;
    return 'sha256:$d';
  }

  @override
  Future<void> discard() async {
    if (_gone) return;
    _gone = true;
    final f = _raf;
    _raf = null;
    try {
      await f?.close();
    } on Object {
      // 이미 닫혔다.
    }
    if (!owned) return;
    try {
      await File(path).delete();
    } on Object {
      // 이미 없다. 남은 것은 다음 실행의 정리(attach_sweep.dart)가 지운다.
    }
    // 고르기 폴더({cacheDir}/{UUID})가 비었으면 그것도.
    await removeEmptyPickerDir(path);
  }
}

/// 올리기 전에 휴대폰이 준비한 첨부(이미지는 이미 다시 인코딩됨, 설계 §6.3·§12.4).
class TalkAttachDraft {
  TalkAttachDraft({
    required this.kind,
    required this.name,
    required this.source,
    this.textType,
    this.thumb,
    this.width,
    this.height,
    this.durationMs,
  });

  final TalkAttachKind kind;

  /// 원래 이름(Bridge 는 줄기 재료로만 쓴다).
  final String name;
  final TalkAttachSource source;
  final TalkTextType? textType;

  /// 휴대폰이 만든 썸네일(JPEG ≤ 64 KiB). 이미지·영상만.
  final Uint8List? thumb;
  final int? width;
  final int? height;
  final int? durationMs;
}

/// 칩 하나의 상태.
enum TalkUploadState {
  /// 휴대폰이 준비 중(다시 인코딩·썸네일·해시).
  preparing,

  /// 차례를 기다린다(앞 항목이 올라가는 중이거나 연결이 없음).
  waiting,

  /// 올리는 중(`attach.begin` 을 보냈거나 조각을 보내는 중).
  uploading,

  /// Bridge 가 받았다(`attach.done`). 보낼 수 있다.
  done,

  /// 실패. "다시"로 처음부터.
  failed,
}

/// 입력창 위 칩 하나.
class TalkUpload {
  TalkUpload._(this.key, this.name, this.kind, this._prepare);

  /// 화면 key 용 번호(이 앱 안에서만).
  final int key;

  /// 원래 이름(표시용, 데이터).
  final String name;
  final TalkAttachKind kind;
  final Future<TalkAttachDraft> Function() _prepare;

  TalkUploadState state = TalkUploadState.preparing;

  /// 실패 이유(오류 코드). [state] 가 failed 일 때.
  String? error;
  TalkAttachDraft? draft;

  /// Bridge 의 uploadId(= 보낸 뒤의 attachmentId). `attach.ready` 뒤에 생긴다.
  String? uploadId;
  String? clientUploadId;

  /// Bridge 가 받은 바이트(ack 기준).
  int received = 0;

  /// `attach.done` 이 알린 최종 값(이미지는 메타데이터 제거 뒤).
  String? mime;
  int? finalBytes;
  int? width;
  int? height;

  // ---- 내부
  String? _sha;
  int _partBytes = TalkAttachLimits.partBytes;
  int _next = 0;

  /// 보냈고 ack 를 기다리는 조각: offset → 끝(offset + 길이).
  final Map<int, int> _inflight = {};

  /// 읽는 중(아직 보내지 않음)인 조각 수.
  int _reading = 0;

  /// 끊김·취소·재개마다 바뀐다: 그 전에 시작한 읽기·보내기를 버린다.
  int _gen = 0;
  bool _cancelled = false;

  /// `attach.begin` 을 보냈고 `attach.ready` 를 기다린다.
  bool _beginning = false;

  /// 연결이 끊겨 다시 이어야 한다.
  bool _paused = false;

  /// 이번 재연결에서 자동 재개를 이미 시도했다.
  bool _resumeTried = false;

  /// `attach.busy` 로 `attach.begin` 을 다시 보낸 횟수.
  int _busyTries = 0;

  /// 고를 때 알린 크기(준비 전 합계 검사용). 사진은 다시 인코딩 전이라 상한으로 자른 값.
  int declared = 0;

  /// 빼기(`attach.cancel`)를 보냈고 Bridge 의 답을 기다린다. 그 사이 칩은 남는다(설계 §13의 8).
  bool _cancelling = false;

  /// `attach.cancel` 이 `attach.busy` 로 돌아와 다시 보낸 횟수.
  int _cancelTries = 0;

  /// 빼기를 Bridge 가 아직 받지 않았다(보내는 중). × 로 다시 뺄 수 있다.
  bool cancelStuck = false;

  /// 빼는 중(표시용).
  bool get cancelling => _cancelling;

  /// 합계 검사에 쓰는 크기: 준비했으면 실제 크기, 아니면 고를 때의 크기.
  int get counted => draft?.source.length ?? declared;

  int get total => draft?.source.length ?? 0;

  /// 0..1. 준비 중이면 0.
  double get progress => total == 0 ? 0 : (received / total).clamp(0, 1);

  /// 끊겨서 다시 잇기를 기다린다(표시용).
  bool get paused => _paused;

  /// 보낼 때 말풍선에 쓸 썸네일(로컬).
  Uint8List? get thumb => draft?.thumb;
  int? get durationMs => draft?.durationMs;

  @override
  String toString() => 'TalkUpload($key, ${kind.wire}, ${state.name})';
}

/// 준비(다시 인코딩 등)가 이유를 알고 실패했다. [code] 는 칩에 보일 `attach.*` 코드.
class TalkAttachPrepError implements Exception {
  const TalkAttachPrepError(this.code);
  final String code;

  @override
  String toString() => 'TalkAttachPrepError($code)';
}

/// 휴대폰이 먼저 막는 한도의 이유(화면 문구 코드).
abstract final class TalkUploadRefusal {
  /// 10개를 넘음.
  static const String tooMany = 'attach.too_many';

  /// 이 종류의 크기를 넘음(영상 50 MB 등).
  static const String tooLarge = 'attach.too_large';

  /// 한 메시지 합 100 MiB 를 넘음.
  static const String total = 'attach.total';
}

/// 보내는 통로. 보내지 못하면 예외(연결 끊김·송신 버퍼 가득).
typedef TalkAttachSend = void Function(Envelope e);

/// 올리기 줄. 채팅방 하나에 하나([AiTalkController.uploads]).
class TalkUploads {
  TalkUploads({
    required this.roomId,
    required TalkAttachSend send,
    required bool Function() online,
    void Function()? onChanged,
    void Function(String code)? onCode,
    Timer Function(Duration after, void Function() fire)? timer,
  }) : _sendFn = send,
       _online = online, // ignore: prefer_initializing_formals
       _onCode = onCode, // ignore: prefer_initializing_formals
       _changed = onChanged,
       _timer = timer ?? Timer.new;

  final String roomId;
  final TalkAttachSend _sendFn;
  final bool Function() _online;
  final void Function()? _changed;

  /// 칩과 상관없이 화면이 알아야 할 코드(예: `attach.disabled`).
  final void Function(String code)? _onCode;
  final Timer Function(Duration after, void Function() fire) _timer;

  final List<TalkUpload> _items = [];
  int _keys = 0;

  /// 지금 올리는 항목(하나뿐).
  TalkUpload? _active;

  /// 내가 보낸 첨부 명령: clientRequestId → (항목, 종류, 조각 offset).
  final Map<String, (TalkUpload, String, int?)> _crids = {};
  bool _pumping = false;
  Timer? _retryTimer;

  /// 연결 계층이 "너무 많이 쌓임"으로 조각을 거절했을 때 다시 보는 간격.
  static const Duration busyRetry = Duration(milliseconds: 300);

  /// `attach.busy`(Bridge 전체 2개)로 `attach.begin` 을 다시 보내는 간격과 횟수.
  static const Duration beginBusyRetry = Duration(seconds: 2);
  static const int maxBeginBusyTries = 3;

  /// `attach.cancel` 이 `attach.busy`(보내는 중)일 때 다시 빼 보는 간격과 횟수.
  static const Duration cancelBusyRetry = Duration(seconds: 1);
  static const int maxCancelBusyTries = 5;

  List<TalkUpload> get items => List.unmodifiable(_items);
  bool get isEmpty => _items.isEmpty;
  bool get isNotEmpty => _items.isNotEmpty;

  /// 모든 칩이 끝났다(보낼 수 있다). 칩이 없거나, 빼는 중·빼지 못한 칩이 있으면 false.
  bool get allDone =>
      _items.isNotEmpty &&
      _items.every((u) => u.state == TalkUploadState.done && !u._cancelling && !u.cancelStuck);
  int get doneCount =>
      _items.where((u) => u.state == TalkUploadState.done && !u._cancelling).length;

  /// 지금 ack 를 기다리는 조각 수(시험·진단용).
  int get inFlightParts => _active?._inflight.length ?? 0;

  /// 이 clientRequestId 의 답을 이 줄이 기다린다.
  bool ownsCrid(String? crid) => crid != null && _crids.containsKey(crid);

  /// 이 uploadId 를 이 줄이 안다(답에 clientRequestId 가 없을 때 방을 찾는 데).
  bool ownsUpload(String uploadId) => _byUpload(uploadId) != null;

  TalkUpload? _byUpload(String id) {
    for (final u in _items) {
      if (u.uploadId == id) return u;
    }
    return null;
  }

  /// 더 넣을 수 있으면 null, 아니면 [TalkUploadRefusal] 의 코드. [adding] 개를 [bytes] 크기로 넣으려 한다.
  ///
  /// 합계는 준비 중인 칩도 고를 때의 크기([TalkUpload.declared])로 센다(준비가 끝나기 전에 여러 개를
  /// 골라도 100 MiB 를 넘기지 않게). 사진은 다시 인코딩하면 줄어드므로 [bytes] 를 종류 상한으로 잘라 센다.
  String? check(TalkAttachKind kind, int bytes, {int adding = 1}) {
    final live = [for (final u in _items) if (!u._cancelling) u];
    if (live.length + adding > TalkAttachLimits.maxPerMessage) return TalkUploadRefusal.tooMany;
    if (kind != TalkAttachKind.image && bytes > kind.maxBytes) return TalkUploadRefusal.tooLarge;
    var sum = _declaredOf(kind, bytes);
    for (final u in live) {
      sum += u.counted;
    }
    if (sum > TalkAttachLimits.maxMessageBytes) return TalkUploadRefusal.total;
    return null;
  }

  static int _declaredOf(TalkAttachKind kind, int bytes) =>
      kind == TalkAttachKind.image ? math.min(bytes, kind.maxBytes) : bytes;

  /// 칩을 하나 넣는다. [prepare] 가 끝나면(다시 인코딩·썸네일) 해시를 구하고 차례를 기다린다.
  /// [declared] 는 고를 때의 크기(모르면 0)로, 준비가 끝날 때까지 합계 검사에 쓴다.
  TalkUpload add(
    String name,
    TalkAttachKind kind,
    Future<TalkAttachDraft> Function() prepare, {
    int declared = 0,
  }) {
    if (_items.where((u) => !u._cancelling).length >= TalkAttachLimits.maxPerMessage) {
      throw StateError(TalkUploadRefusal.tooMany);
    }
    final u = TalkUpload._(++_keys, name, kind, prepare)..declared = _declaredOf(kind, declared);
    _items.add(u);
    unawaited(_prepare(u));
    return u;
  }

  Future<void> _prepare(TalkUpload u) async {
    final gen = u._gen;
    u
      ..state = TalkUploadState.preparing
      ..error = null;
    TalkAttachDraft? d;
    String? sha;
    String? fail;
    try {
      d = await u._prepare();
      if (d.kind != u.kind) throw StateError('kind changed');
      final n = d.source.length;
      if (n <= 0) {
        fail = 'attach.empty';
      } else if (n > u.kind.maxBytes) {
        fail = TalkUploadRefusal.tooLarge;
      } else if (_othersBytes(u) + n > TalkAttachLimits.maxMessageBytes) {
        // 고를 때 크기를 몰랐거나 준비 뒤 커졌다: 합계를 다시 본다(먼저 넣은 칩이 우선).
        fail = TalkUploadRefusal.total;
      } else {
        sha = await d.source.sha256();
      }
    } on TalkAttachPrepError catch (e) {
      fail = e.code;
    } on Object {
      fail = 'attach.prep';
    }
    if (u._cancelled || u._gen != gen || !_items.contains(u)) {
      unawaited(d?.source.discard());
      return;
    }
    u.draft = d;
    if (fail != null || sha == null) {
      _fail(u, fail ?? 'attach.prep');
      return;
    }
    u
      .._sha = sha
      ..state = TalkUploadState.waiting;
    _advance();
  }

  /// [u] 를 뺀 나머지 칩의 합(빼는 중인 것은 세지 않음).
  int _othersBytes(TalkUpload u) {
    var sum = 0;
    for (final x in _items) {
      if (!identical(x, u) && !x._cancelling) sum += x.counted;
    }
    return sum;
  }

  /// 실패한 칩을 처음부터(새 `clientUploadId`). 준비가 실패했으면 준비부터.
  void retry(TalkUpload u) {
    if (!_items.contains(u) || u.state != TalkUploadState.failed || u._cancelling || u.cancelStuck) {
      return;
    }
    u._gen++;
    _reset(u);
    u._busyTries = 0;
    if (u.draft == null || u._sha == null) {
      unawaited(_prepare(u));
      _changed?.call();
      return;
    }
    u
      ..state = TalkUploadState.waiting
      ..error = null;
    _advance();
    _changed?.call();
  }

  /// 칩을 뺀다(진행 중이면 취소). Bridge 에 올라간 것은 `attach.cancel` 로 staging 을 지운다.
  ///
  /// Bridge 에 올라간 것(uploadId 가 있음)은 답(`attach.cancelled`·오류)이 올 때까지 칩을 "빼는 중"으로
  /// 남긴다. 보내는 중(`sending`)이라 `attach.busy` 가 오면 잠시 뒤 다시 빼 보고, 그래도 안 되면 칩에
  /// 알린다([TalkUpload.cancelStuck], × 로 다시). 조용히 사라지지 않는다(설계 §13의 8).
  void cancel(TalkUpload u) {
    if (!_items.contains(u) || u._cancelling) return;
    u
      .._cancelled = true
      .._gen += 1
      .._inflight.clear()
      .._reading = 0
      .._beginning = false
      ..cancelStuck = false;
    // 아직 uploadId 를 모르면 `attach.begin` 의 crid 는 남긴다: 늦게 온 `attach.ready` 로 staging 을 지운다.
    _crids.removeWhere(
      (_, v) => identical(v.$1, u) && (u.uploadId != null || v.$2 != _AttachCmd.begin),
    );
    if (identical(_active, u)) _active = null;
    if (u.uploadId != null && _sendCancel(u)) {
      u
        .._cancelling = true
        .._cancelTries = 0;
    } else {
      _drop(u);
    }
    _advance();
    _changed?.call();
  }

  /// 칩을 줄에서 지우고 사본을 지운다.
  void _drop(TalkUpload u) {
    _items.remove(u);
    // crid 는 부르는 쪽이 정한다(뺄 때는 늦게 올 `attach.ready` 를 위해 begin 의 것을 남김).
    u._cancelling = false;
    unawaited(u.draft?.source.discard());
  }

  /// `attach.cancel` 을 보낸다. 보내지 못하면 false(연결 없음: Bridge 는 1시간 뒤 staging 을 지운다).
  bool _sendCancel(TalkUpload u) {
    final id = u.uploadId;
    if (id == null) return false;
    try {
      final e = TalkAttachCommands.cancel(roomId: roomId, uploadId: id);
      _sendFn(e);
      _crids[e.clientRequestId!] = (u, _AttachCmd.cancel, null);
      return true;
    } on Object {
      return false;
    }
  }

  /// 빼기 답이 왔다(받아들임·모름·그 밖의 오류): 칩을 지운다.
  void _cancelSettled(TalkUpload u) {
    if (!_items.contains(u)) return;
    _dropCrids(u);
    _drop(u);
    _changed?.call();
  }

  /// `attach.cancel` → `attach.busy`(보내는 중): 잠시 뒤 다시, 몇 번만.
  void _cancelBusy(TalkUpload u) {
    if (!_items.contains(u) || !u._cancelling) return;
    if (u._cancelTries >= maxCancelBusyTries) {
      u
        .._cancelling = false
        ..cancelStuck = true
        ..state = TalkUploadState.failed
        ..error = 'attach.busy';
      _changed?.call();
      return;
    }
    u._cancelTries += 1;
    _timer(cancelBusyRetry, () {
      if (!_items.contains(u) || !u._cancelling) return;
      if (!_sendCancel(u)) _cancelSettled(u);
    });
  }

  /// 보내기: 모든 칩이 끝났으면 칩을 꺼내 돌려준다(줄은 빈다). 아니면 [StateError].
  List<TalkUpload> takeForSend() {
    if (!allDone) throw StateError('uploads are not done');
    final out = List<TalkUpload>.of(_items);
    _items.clear();
    _active = null;
    for (final u in out) {
      _dropCrids(u);
    }
    return out;
  }

  /// 보낸 칩의 사본을 지운다(설계 §3.3 "보냈으면 사본을 지운다").
  static void discardSent(List<TalkUpload> sent) {
    for (final u in sent) {
      unawaited(u.draft?.source.discard());
    }
  }

  /// 잠금·방 닫힘: 모든 칩을 취소하고 사본을 지운다(초안을 지우는 것과 같다).
  /// 화면에서는 바로 사라진다(답을 기다리지 않음).
  void clear() {
    for (final u in List<TalkUpload>.of(_items)) {
      cancel(u);
    }
    for (final u in List<TalkUpload>.of(_items)) {
      _drop(u);
    }
    _retryTimer?.cancel();
    _retryTimer = null;
    _crids.clear();
    _active = null;
  }

  // ------------------------------------------------------------ link

  /// 연결이 끊겼다: 날아가던 조각은 버린다. 올리던 항목은 다시 연결되면 한 번 자동으로 잇는다.
  /// 빼는 중이던 칩은 답을 받을 수 없으니 지운다(Bridge 는 멈춘 staging 을 1시간 뒤 지운다).
  void linkDown() {
    _crids.clear();
    _retryTimer?.cancel();
    _retryTimer = null;
    final gone = [for (final u in _items) if (u._cancelling) u];
    for (final u in gone) {
      _drop(u);
    }
    if (gone.isNotEmpty) _changed?.call();
    final a = _active;
    if (a != null) {
      a
        .._gen += 1
        .._inflight.clear()
        .._reading = 0
        .._beginning = false
        .._paused = true
        .._resumeTried = false;
    }
  }

  /// 연결됐다: 끊겼던 항목을 같은 `clientUploadId` 로 한 번 잇고, 기다리던 항목을 시작한다.
  void linkUp() {
    final a = _active;
    if (a != null && a._paused && !a._resumeTried) {
      a._resumeTried = true;
      _begin(a);
      _changed?.call();
      return;
    }
    _advance();
  }

  // ------------------------------------------------------------ flow

  /// 지금 올리는 것이 없으면 다음 칩을 시작한다.
  void _advance() {
    if (_active != null || !_online()) return;
    for (final u in _items) {
      if (u.state == TalkUploadState.waiting) {
        u
          .._resumeTried = false
          ..clientUploadId ??= generateUuidV4();
        _active = u;
        _begin(u);
        return;
      }
    }
  }

  void _begin(TalkUpload u) {
    final d = u.draft;
    final sha = u._sha;
    if (d == null || sha == null) return;
    u.state = TalkUploadState.uploading;
    final Envelope e;
    try {
      e = TalkAttachCommands.begin(
        roomId: roomId,
        clientUploadId: u.clientUploadId!,
        kind: d.kind,
        name: _wireName(d.name),
        bytes: d.source.length,
        sha256: sha,
        textType: d.textType,
        thumb: d.thumb,
        durationMs: d.durationMs,
      );
    } on ProtocolException {
      // 모양이 틀렸다(이름·크기 등): 다시 해도 같다.
      _fail(u, 'attach.prep');
      return;
    }
    try {
      _sendFn(e);
      _crids[e.clientRequestId!] = (u, _AttachCmd.begin, null);
      u
        .._beginning = true
        .._paused = false;
    } on Object {
      // 보내지 못했다. 연결이 없으면 다시 연결될 때([linkUp]) 잇는다. 연결은 있는데 송신 버퍼가 가득했으면
      // 잠시 뒤 스스로 다시 보낸다(칩이 멈춰 있지 않게).
      u._paused = true;
      if (_online()) {
        final gen = u._gen;
        _retryTimer?.cancel();
        _retryTimer = _timer(busyRetry, () {
          _retryTimer = null;
          if (u._gen == gen && identical(_active, u) && u._paused && !u._beginning && _online()) {
            _begin(u);
          }
        });
      }
    }
  }

  /// 이름 255 B 상한(UTF-8 경계에서 자름). 비면 `file`.
  static String _wireName(String name) {
    final n = name.trim();
    if (n.isEmpty) return 'file';
    if (utf8ByteLength(n) <= TalkAttachLimits.maxNameBytes) return n;
    final out = StringBuffer();
    var used = 0;
    for (final r in n.runes) {
      final c = String.fromCharCode(r);
      final b = utf8ByteLength(c);
      if (used + b > TalkAttachLimits.maxNameBytes) break;
      out.write(c);
      used += b;
    }
    return out.toString();
  }

  void _reset(TalkUpload u) {
    _dropCrids(u);
    u
      ..clientUploadId = generateUuidV4()
      ..uploadId = null
      ..received = 0
      .._next = 0
      .._inflight.clear()
      .._reading = 0
      .._beginning = false
      .._paused = false
      .._resumeTried = false;
  }

  void _dropCrids(TalkUpload u) => _crids.removeWhere((_, v) => identical(v.$1, u));

  void _fail(TalkUpload u, String code) {
    _dropCrids(u);
    u
      ..state = TalkUploadState.failed
      ..error = code
      .._gen += 1
      .._inflight.clear()
      .._reading = 0
      .._beginning = false
      .._paused = false;
    if (identical(_active, u)) {
      _active = null;
      _advance();
    }
    _changed?.call();
  }

  void _done(TalkUpload u) {
    _dropCrids(u);
    u
      ..state = TalkUploadState.done
      ..received = u.total
      .._inflight.clear()
      .._paused = false;
    if (identical(_active, u)) {
      _active = null;
      _advance();
    }
    _changed?.call();
  }

  /// 창이 빌 때까지 조각을 보낸다. 한 번에 하나만 돈다. 파일 읽기(비동기) 뒤에 보내므로 그 사이에
  /// 부른 사용자 명령이 먼저 나간다.
  Future<void> _pump() async {
    if (_pumping) return;
    _pumping = true;
    try {
      while (true) {
        final u = _active;
        if (u == null ||
            u.state != TalkUploadState.uploading ||
            u._beginning ||
            u._paused ||
            u.uploadId == null) {
          return;
        }
        final total = u.total;
        if (u._inflight.length + u._reading >= TalkAttachLimits.window || u._next >= total) return;
        final gen = u._gen;
        final off = u._next;
        final len = math.min(u._partBytes, total - off);
        u
          .._next = off + len
          .._reading += 1;
        Uint8List data;
        try {
          data = await u.draft!.source.read(off, len);
        } on Object {
          if (u._gen == gen) _fail(u, 'attach.read');
          continue;
        }
        // 그 사이 재개·실패로 세대가 바뀌었다: 이 조각은 버리고 새 상태로 다시 본다(새 pump 는 이 루프가 돌고
        // 있어 바로 돌아갔으므로 여기서 이어야 한다).
        if (u._gen != gen || !identical(_active, u)) continue;
        u._reading--;
        try {
          final e = TalkAttachCommands.part(
            roomId: roomId,
            uploadId: u.uploadId!,
            offset: off,
            data: data,
          );
          _sendFn(e);
          _crids[e.clientRequestId!] = (u, _AttachCmd.part, off);
          u._inflight[off] = off + len;
        } on Object {
          // 송신 버퍼가 가득했거나 연결이 없다: 이 조각은 나중에. 날아가는 조각이 없으면 잠시 뒤 다시.
          u._next = off;
          if (u._inflight.isEmpty && _online()) {
            _retryTimer?.cancel();
            _retryTimer = _timer(busyRetry, () {
              _retryTimer = null;
              unawaited(_pump());
            });
          }
          return;
        }
      }
    } finally {
      _pumping = false;
    }
  }

  // ------------------------------------------------------------ events

  /// `attach.ready`. [crid] 는 그 `attach.begin` 의 것이다. 이 줄의 답이 아니면 false.
  bool onReady(TalkAttachReady r, String? crid) {
    final ref = crid == null ? null : _crids.remove(crid);
    if (ref == null || ref.$2 != _AttachCmd.begin) return false;
    final u = ref.$1;
    if (u._cancelled || !_items.contains(u)) {
      // 기다리는 동안 뺐다: 지금 알게 된 uploadId 로 staging 을 지운다.
      u.uploadId = r.uploadId;
      _sendCancel(u);
      return true;
    }
    if (!identical(_active, u) || !u._beginning) return true;
    u
      ..uploadId = r.uploadId
      .._beginning = false
      .._partBytes = r.partBytes
      .._inflight.clear()
      .._reading = 0
      .._gen += 1;
    if (r.received > u.total) {
      _fail(u, 'attach.offset');
      return true;
    }
    u
      ..received = r.received
      .._next = r.received;
    // 다 받았다(재개, 또는 끊기기 전에 마지막 ack 를 잃음). Bridge 는 아직 검사 중일 수 있어 여기서 끝내지
    // 않는다: `attach.done`(최종 mime·크기·폭) 또는 `attach.failed` 를 기다린다(설계 §13의 5).
    _changed?.call();
    if (r.received < u.total) unawaited(_pump());
    return true;
  }

  bool onAck(TalkAttachAck a, String? crid) {
    if (crid != null) _crids.remove(crid);
    final u = _byUpload(a.uploadId);
    if (u == null) return false;
    if (!identical(_active, u) || u._beginning) return true;
    if (a.received > u.total) {
      _fail(u, 'attach.offset');
      return true;
    }
    if (a.received > u.received) u.received = a.received;
    u._inflight.removeWhere((_, end) => end <= a.received);
    _crids.removeWhere((_, v) => identical(v.$1, u) && v.$3 != null && v.$3! < a.received);
    _changed?.call();
    unawaited(_pump());
    return true;
  }

  bool onDone(TalkAttachDone d, String? crid) {
    if (crid != null) _crids.remove(crid);
    final u = _byUpload(d.uploadId);
    if (u == null) return false;
    // 올리는 중(조각을 보내는 중이든 다 받고 검사를 기다리든)일 때만. 빼는 중이면 무시.
    if (u.state != TalkUploadState.uploading || u._cancelling || u._beginning) return true;
    u
      ..mime = d.mime
      ..finalBytes = d.bytes
      ..width = d.width ?? u.draft?.width
      ..height = d.height ?? u.draft?.height;
    _done(u);
    return true;
  }

  bool onFailed(TalkAttachFailed f, String? crid) {
    if (crid != null) _crids.remove(crid);
    final u = _byUpload(f.uploadId);
    if (u == null) return false;
    if (u.state == TalkUploadState.uploading && !u._cancelling && !u._beginning) _fail(u, f.code);
    return true;
  }

  bool onCancelled(TalkAttachCancelled c, String? crid) {
    final ref = crid == null ? null : _crids.remove(crid);
    final u = ref?.$1 ?? _byUpload(c.uploadId);
    if (u != null && u._cancelling) _cancelSettled(u);
    return ref != null || u != null;
  }

  /// 오류 답. 이 줄의 요청이 아니면 false.
  bool onError(String? crid, String code) {
    final ref = crid == null ? null : _crids.remove(crid);
    if (ref == null) return false;
    final (u, type, _) = ref;
    if (code == 'attach.disabled') _onCode?.call(code);
    if (type == _AttachCmd.cancel) {
      // 보내는 중(`sending`)이라 지금은 뺄 수 없다: 잠시 뒤 다시. 그 밖(모름 등)은 이미 없다.
      if (code == 'attach.busy') {
        _cancelBusy(u);
      } else {
        _cancelSettled(u);
      }
      return true;
    }
    if (u._cancelled || !_items.contains(u) || u.state != TalkUploadState.uploading) return true;
    if (type == _AttachCmd.begin) {
      // Bridge 전체 진행 중 2개: 잠시 뒤 같은 clientUploadId 로 다시(몇 번만).
      if (code == 'attach.busy' && u._busyTries < maxBeginBusyTries) {
        u
          .._busyTries += 1
          .._beginning = false;
        final gen = u._gen;
        _timer(beginBusyRetry, () {
          if (u._gen == gen && identical(_active, u) && !u._beginning && _online()) _begin(u);
        });
        return true;
      }
      _fail(u, code);
      return true;
    }
    // 조각: 순서가 어긋났거나(`attach.offset`) 창을 넘었다(`attach.busy`) → 같은 clientUploadId 로 한 번
    // 다시 물어 받은 곳부터 잇는다. 그 밖(형식·크기·모름)은 실패.
    if ((code == 'attach.offset' || code == 'attach.busy') && !u._resumeTried) {
      u
        .._resumeTried = true
        .._gen += 1
        .._inflight.clear()
        .._reading = 0;
      _dropCrids(u);
      _begin(u);
      return true;
    }
    _fail(u, code);
    return true;
  }
}

/// 이 줄이 기억하는 명령 종류(내부용 짧은 이름).
abstract final class _AttachCmd {
  static const String begin = 'begin';
  static const String part = 'part';
  static const String cancel = 'cancel';
}

