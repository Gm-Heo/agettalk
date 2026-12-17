// 에이전트 브라우저 (설계 agent-browser.md §7·§8, PROTOCOL.md §13.9·§13.10).
//
// 규칙은 이 라이브러리의 다른 형식과 같다: 모든 payload 에 `"v": 1`, 알 수 없는 필드·빠진 필수 필드·
// 잘못된 타입·목록 밖의 값은 `proto.invalid`, 상한을 넘으면 `proto.too_large`, JSON `null` 은 받지 않는다.
//
// 와이어:
// - 실시간 보기(`browser.view.v1`, 보기만): 휴대폰 → Bridge `browser.view.open|close{roomId, agentId}`,
//   `browser.view.ack{roomId, agentId, frameId}`(답 없음). Bridge → 휴대폰(비영속, seq 없음)
//   `browser.state{v, roomId, agentId, state, origin?, title?, tabs}`(`activity.watch{browser:true}` 를 보낸
//   기기와 보기를 연 기기), `browser.frame{v, roomId, agentId, frameId, w, h, jpeg, masked, action?}`(보기를
//   연 기기에만). lane ID 는 오가지 않는다.
// - 직접 조작(`browser.control.v1`): 보기를 연 기기가 "조작하기"를 누르면 `browser.control.start{roomId,
//   agentId}` → `browser.control{active:true}`. 입력 `browser.control.input{…, kind: tap|scroll|text|key}`
//   (답 없음, 좌표는 보이는 화면의 비율), 끝은 `browser.control.end` 또는 Bridge 의
//   `browser.control{active:false, reason}`.
// - 저장된 로그인(`browser.credential.v1`): Bridge → 휴대폰 `browser.credential.request`·`.update`·
//   `.approvals`(비영속), 휴대폰 → Bridge `browser.credential.approve|reject|list|revoke`. 사용자 이름·
//   비밀번호는 휴대폰에 오지 않는다.
//
// 원격 텍스트(제목·주소·라벨·입력 글)는 데이터다. 화면은 표시 규칙으로만 그리고 링크·명령으로 쓰지 않는다.
part of 'ai_talk.dart';

/// 에이전트 브라우저 상한(Rust `browser::live`·`browser_cred`).
abstract final class BrowserLimits {
  /// `browser.frame.jpeg` 원본 상한(Rust `MAX_JPEG_BYTES`). base64 는 4/3 배.
  static const int maxJpegBytes = 180 * 1024;
  static const int maxJpegBase64 = ((maxJpegBytes + 2) ~/ 3) * 4;

  /// 프레임 한 변(Rust `MAX_SIDE`).
  static const int maxSide = 4096;

  /// 제목·입력 글 80자(Rust `MAX_TITLE_CHARS`·`MAX_ACTION_TEXT_CHARS`). UTF-8 은 넉넉히 4배.
  static const int maxLineChars = 80;
  static const int maxLineBytes = maxLineChars * 4;

  /// 키 이름(Rust 24자).
  static const int maxKeyChars = 24;

  /// `scheme://host[:port]`.
  static const int maxOriginBytes = 300;
  static const int maxTabs = 1000;

  /// 저장된 로그인 요청(Rust `REQUESTS_MAX`)·주소(8)·기억한 승인 목록.
  static const int maxRequests = 32;
  static const int maxOrigins = 8;
  static const int maxApprovals = 256;
  static const int maxLabelBytes = 128;

  /// `browser.view.open|close` 분당 상한(Rust `VIEW_COMMANDS_PER_MINUTE`).
  static const int viewCommandsPerMinute = 60;

  /// 열린 보기에 이만큼 아무것도 오지 않으면 "연결 끊김"(Bridge 는 5초마다 상태를 다시 보낸다).
  static const Duration viewSilence = Duration(seconds: 15);

  /// 직접 조작의 글 한 번(Rust `MAX_CONTROL_TEXT_CHARS`).
  static const int maxControlTextChars = 1000;

  /// 직접 조작 입력 초당 상한(Rust `INPUTS_PER_SEC`). 휴대폰은 이보다 적게 보낸다.
  static const int controlInputsPerSecond = 20;
}

/// `browser.state.state`.
enum TalkBrowserMode {
  /// 브라우저 없음(닫힘).
  off('off'),

  /// 열려 있고 아무도 조작하지 않는다.
  idle('idle'),

  /// 에이전트가 조작 중(도구 호출 중, 끝난 뒤 2초).
  agent('agent'),

  /// 소유자가 직접 조작(다음 단계, 지금은 오지 않는다).
  human('human'),

  /// 페이지를 불러오는 중.
  loading('loading');

  const TalkBrowserMode(this.wire);
  final String wire;

  static final Set<String> _wires = {for (final v in values) v.wire};
  static TalkBrowserMode of(String w) => values.firstWhere((v) => v.wire == w);
}

final RegExp _browserOrigin = RegExp(r'^https?://[A-Za-z0-9.\-\[\]:]{1,280}$');

/// 한 줄 원격 글: 제어 문자·숨김 문자 없음, [maxChars] 자 이하.
String? _browserLine(StrictJsonReader r, String key, int maxChars, String ctx) {
  final v = r.optionalString(key, maxBytes: maxChars * 4);
  if (v == null) return null;
  if (v.runes.length > maxChars ||
      v.runes.any((c) => c < 0x20 || (c >= 0x7f && c <= 0x9f) || isBrowserHidingChar(c))) {
    throw ProtocolException.invalid('$ctx.$key: not one clean line');
  }
  return v;
}

/// 단체방 에이전트 브라우저 이벤트(§13.9·§13.10). [roomId] 는 언제나 단체방.
sealed class TalkBrowserPayload extends TalkPayload {
  const TalkBrowserPayload();
  @override
  String get roomId;
}

/// `browser.state` (§13.10, 비영속): 에이전트 하나의 브라우저 상태. [origin] 은 주소의 origin 만(경로·
/// 검색어 없음), [title] 은 다듬은 한 줄.
class TalkBrowserState extends TalkBrowserPayload {
  const TalkBrowserState({
    required this.roomId,
    required this.agentId,
    required this.mode,
    required this.tabs,
    this.origin,
    this.title,
  });

  @override
  final String roomId;
  final String agentId;
  final TalkBrowserMode mode;
  final String? origin;
  final String? title;
  final int tabs;

  /// 무언가 하고 있다(작업 줄에 보인다).
  bool get busy =>
      mode == TalkBrowserMode.agent ||
      mode == TalkBrowserMode.loading ||
      mode == TalkBrowserMode.human;

  static TalkBrowserState fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'browser.state', const {
      'roomId',
      'agentId',
      'state',
      'origin',
      'title',
      'tabs',
    });
    final mode = TalkBrowserMode.of(r.oneOf('state', TalkBrowserMode._wires));
    final origin = r.has('origin')
        ? r.matching('origin', _browserOrigin, 'an origin (scheme://host[:port])')
        : null;
    final title = _browserLine(r, 'title', BrowserLimits.maxLineChars, 'browser.state');
    if (mode == TalkBrowserMode.off && (origin != null || title != null)) {
      throw const ProtocolException.invalid('browser.state: off has no page');
    }
    return TalkBrowserState(
      roomId: r.protocolId('roomId'),
      agentId: r.protocolId('agentId'),
      mode: mode,
      origin: origin,
      title: (title == null || title.isEmpty) ? null : title,
      tabs: r.integer('tabs', max: BrowserLimits.maxTabs),
    );
  }

  @override
  String toString() => 'TalkBrowserState($agentId, ${mode.wire})';
}

/// `browser.frame.action.kind`.
enum TalkBrowserActionKind {
  click('click'),
  type('type'),
  key('key'),
  scroll('scroll'),
  navigate('navigate'),
  fill('fill');

  const TalkBrowserActionKind(this.wire);
  final String wire;

  static final Set<String> _wires = {for (final v in values) v.wire};
  static TalkBrowserActionKind of(String w) => values.firstWhere((v) => v.wire == w);
}

/// 프레임과 함께 오는 에이전트의 마지막 동작(한 번). [x]·[y] 는 프레임 픽셀(누르기만), [text] 는
/// 입력한 글(비밀번호·저장된 로그인 칸은 `••••`, 로그인 채우기는 글 없음) 또는 키 이름.
class TalkBrowserAction {
  const TalkBrowserAction({required this.kind, required this.at, this.x, this.y, this.text});
  final TalkBrowserActionKind kind;
  final int? x;
  final int? y;
  final String? text;
  final DateTime at;

  static TalkBrowserAction fromJson(Object? raw, int w, int h) {
    if (raw is! Map<String, Object?>) {
      throw const ProtocolException.invalid('browser.frame.action: must be an object');
    }
    final r = _reader(raw, 'browser.frame.action', const {
      'kind',
      'x',
      'y',
      'text',
      'at',
    }, versioned: false);
    final kind = TalkBrowserActionKind.of(r.oneOf('kind', TalkBrowserActionKind._wires));
    final x = r.optionalInteger('x', max: w);
    final y = r.optionalInteger('y', max: h);
    if ((x == null) != (y == null) || (x != null && kind != TalkBrowserActionKind.click)) {
      throw const ProtocolException.invalid('browser.frame.action: x/y only with click');
    }
    final max = kind == TalkBrowserActionKind.key
        ? BrowserLimits.maxKeyChars
        : BrowserLimits.maxLineChars;
    final text = _browserLine(r, 'text', max, 'browser.frame.action');
    if (text != null && kind != TalkBrowserActionKind.type && kind != TalkBrowserActionKind.key) {
      throw const ProtocolException.invalid('browser.frame.action.text: only for type/key');
    }
    return TalkBrowserAction(
      kind: kind,
      x: x,
      y: y,
      text: (text == null || text.isEmpty) ? null : text,
      at: r.timestamp('at'),
    );
  }
}

/// `browser.frame` (§13.10, 비영속, 보기를 연 기기에만): 현재 탭의 한 장(Bridge 가 가린 뒤의 JPEG).
/// 메모리에만 둔다(저장·기록 없음).
class TalkBrowserFrame extends TalkBrowserPayload {
  const TalkBrowserFrame({
    required this.roomId,
    required this.agentId,
    required this.frameId,
    required this.width,
    required this.height,
    required this.jpeg,
    required this.masked,
    this.action,
  });

  @override
  final String roomId;
  final String agentId;
  final int frameId;
  final int width;
  final int height;
  final Uint8List jpeg;

  /// Bridge 가 무언가를 가렸다(비밀번호 칸 등).
  final bool masked;
  final TalkBrowserAction? action;

  static TalkBrowserFrame fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'browser.frame', const {
      'roomId',
      'agentId',
      'frameId',
      'w',
      'h',
      'jpeg',
      'masked',
      'action',
    });
    final w = r.integer('w', min: 1, max: BrowserLimits.maxSide);
    final h = r.integer('h', min: 1, max: BrowserLimits.maxSide);
    final Uint8List jpeg;
    try {
      jpeg = base64.decode(r.string('jpeg', maxBytes: BrowserLimits.maxJpegBase64));
    } on FormatException {
      throw const ProtocolException.invalid('browser.frame.jpeg: not base64');
    }
    if (jpeg.length > BrowserLimits.maxJpegBytes || !isBrowserJpeg(jpeg)) {
      throw const ProtocolException.invalid('browser.frame.jpeg: not a JPEG');
    }
    // 머리(SOF)가 말하는 크기가 w·h 와 같아야 한다(동작 좌표가 그 크기를 기준으로 한다).
    if (browserJpegSize(jpeg) != (w, h)) {
      throw const ProtocolException.invalid('browser.frame.jpeg: size differs from w/h');
    }
    return TalkBrowserFrame(
      roomId: r.protocolId('roomId'),
      agentId: r.protocolId('agentId'),
      frameId: r.integer('frameId', min: 1),
      width: w,
      height: h,
      jpeg: jpeg,
      masked: r.boolean('masked'),
      action: r.has('action') ? TalkBrowserAction.fromJson(r.object('action'), w, h) : null,
    );
  }

  @override
  String toString() => 'TalkBrowserFrame($agentId, $frameId, ${width}x$height)';
}

/// `browser.control.reason`·`.error`: 고정된 낱말·오류 코드.
final RegExp _browserControlWord = RegExp(r'^[a-z][a-z0-9_.]{0,63}$');

/// `browser.control` (§13.10, 비영속, 조작하는 기기에만): 직접 조작의 시작(`browser.control.start` 의 답,
/// [active] true)·끝([active] false, [reason]: `ended`·`idle`·`view`·`off`·`closed`)·입력 하나를 하지
/// 못함([active] true, [error] 코드).
class TalkBrowserControl extends TalkBrowserPayload {
  const TalkBrowserControl({
    required this.roomId,
    required this.agentId,
    required this.active,
    this.reason,
    this.error,
  });

  @override
  final String roomId;
  final String agentId;
  final bool active;
  final String? reason;
  final String? error;

  static TalkBrowserControl fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'browser.control', const {
      'roomId',
      'agentId',
      'active',
      'reason',
      'error',
    });
    String? word(String k) => r.has(k) ? r.matching(k, _browserControlWord, 'a fixed word') : null;
    return TalkBrowserControl(
      roomId: r.protocolId('roomId'),
      agentId: r.protocolId('agentId'),
      active: r.boolean('active'),
      reason: word('reason'),
      error: word('error'),
    );
  }

  @override
  String toString() => 'TalkBrowserControl($agentId, $active)';
}

/// 직접 조작에서 누를 수 있는 키(글자 키·복사·붙여넣기 없음).
enum BrowserControlKey {
  enter('Enter'),
  backspace('Backspace'),
  tab('Tab');

  const BrowserControlKey(this.wire);
  final String wire;
}

/// JPEG 의 시작(SOI + 마커)과 끝(EOI). 디코드 전에 본다.
bool isBrowserJpeg(Uint8List b) =>
    b.length >= 4 &&
    b[0] == 0xff &&
    b[1] == 0xd8 &&
    b[2] == 0xff &&
    b[b.length - 2] == 0xff &&
    b[b.length - 1] == 0xd9;

/// 첫 SOF 마커가 말하는 (너비, 높이). 그 앞에서 형식이 틀리거나 SOF 가 없으면 null.
(int, int)? browserJpegSize(Uint8List b) {
  var i = 2;
  while (i + 4 <= b.length) {
    if (b[i] != 0xff) return null;
    final m = b[i + 1];
    if (m == 0xff) {
      i++;
      continue;
    }
    if (m == 0x01 || (m >= 0xd0 && m <= 0xd8)) {
      i += 2;
      continue;
    }
    // 영상 자료(SOS)나 끝(EOI)이 SOF 보다 먼저 왔다.
    if (m == 0xd9 || m == 0xda) return null;
    final len = (b[i + 2] << 8) | b[i + 3];
    if (len < 2 || i + 2 + len > b.length) return null;
    final sof = m >= 0xc0 && m <= 0xcf && m != 0xc4 && m != 0xc8 && m != 0xcc;
    if (sof) {
      if (len < 8) return null;
      final h = (b[i + 5] << 8) | b[i + 6];
      final w = (b[i + 7] << 8) | b[i + 8];
      return (w, h);
    }
    i += 2 + len;
  }
  return null;
}

// ---------------------------------------------------------------- saved logins (§13.9)

final RegExp _browserRequestId = RegExp(r'^bcr-[A-Za-z0-9_-]{1,64}$');

List<BrowserShownOrigin> _browserOrigins(StrictJsonReader r, String ctx) {
  final out = <BrowserShownOrigin>[];
  for (final v in r.list('origins', maxLength: BrowserLimits.maxOrigins)) {
    if (v is! Map<String, Object?>) throw ProtocolException.invalid('$ctx.origins');
    final o = _reader(v, '$ctx.origins[]', const {'ascii', 'unicode'}, versioned: false);
    out.add(
      BrowserShownOrigin(
        o.string('ascii', maxBytes: BrowserLimits.maxOriginBytes),
        o.optionalString('unicode', maxBytes: BrowserLimits.maxOriginBytes),
      ),
    );
  }
  if (out.isEmpty) throw ProtocolException.invalid('$ctx.origins: empty');
  return List.unmodifiable(out);
}

/// `browser.credential.request` (§13.9, 비영속, `sync.complete` 뒤 다시 온다): 에이전트가 저장된 로그인을
/// 쓰려 한다. 서명 문구는 이 값과 고른 기억 기간으로 다시 만든다([browserCredentialText]).
class TalkBrowserCredRequest extends TalkBrowserPayload {
  const TalkBrowserCredRequest({
    required this.roomId,
    required this.requestId,
    required this.agentId,
    required this.handle,
    required this.laneId,
    required this.siteId,
    required this.revision,
    required this.label,
    required this.origins,
    required this.scopes,
    required this.createdAtMs,
  });

  @override
  final String roomId;
  final String requestId;
  final String agentId;
  final String handle;

  /// 내부용(보이지 않음).
  final String laneId;
  final String siteId;
  final int revision;
  final String label;
  final List<BrowserShownOrigin> origins;

  /// 고를 수 있는 기억 기간(Bridge 가 알린 것만).
  final List<BrowserRememberScope> scopes;
  final int createdAtMs;

  static TalkBrowserCredRequest fromPayload(Map<String, Object?> p) {
    const ctx = 'browser.credential.request';
    final r = _reader(p, ctx, const {
      'roomId',
      'requestId',
      'agentId',
      'handle',
      'laneId',
      'siteId',
      'revision',
      'label',
      'origins',
      'scopes',
      'createdAtMs',
    });
    final scopes = <BrowserRememberScope>[];
    for (final v in r.list('scopes', maxLength: BrowserRememberScope.values.length)) {
      final s = BrowserRememberScope.values.where((x) => x.wire == v).firstOrNull;
      if (s == null || scopes.contains(s)) throw const ProtocolException.invalid('$ctx.scopes');
      scopes.add(s);
    }
    if (scopes.isEmpty) throw const ProtocolException.invalid('$ctx.scopes: empty');
    final req = TalkBrowserCredRequest(
      roomId: r.protocolId('roomId'),
      requestId: r.matching('requestId', _browserRequestId, 'a request id'),
      agentId: r.protocolId('agentId'),
      handle: _handle(r, 'handle'),
      laneId: r.protocolId('laneId'),
      siteId: r.string('siteId', maxBytes: 64),
      revision: r.integer('revision', min: 1),
      label: r.string('label', maxBytes: BrowserLimits.maxLabelBytes),
      origins: _browserOrigins(r, ctx),
      scopes: List.unmodifiable(scopes),
      createdAtMs: r.integer('createdAtMs'),
    );
    // 서명할 수 있는 형식인지 지금 본다(사이트 ID·라벨·주소·에이전트 ID 규칙이 한 곳에 있다).
    if (req.signingText(BrowserRememberScope.session) == null) {
      throw const ProtocolException.invalid('$ctx: not signable');
    }
    return req;
  }

  /// 이 요청과 [scope] 의 서명 문구(Rust `browser_credential_text`). 형식에 맞지 않으면 null.
  String? signingText(BrowserRememberScope scope) => browserCredentialText(
    handle: handle,
    siteId: siteId,
    revision: revision,
    label: label,
    origins: origins,
    agentId: agentId,
    scope: scope,
  );

  @override
  String toString() => 'TalkBrowserCredRequest($requestId)';
}

/// `browser.credential.update.state`.
enum TalkBrowserCredState {
  pending('pending'),
  approved('approved'),
  rejected('rejected'),
  cancelled('cancelled');

  const TalkBrowserCredState(this.wire);
  final String wire;
  static final Set<String> _wires = {for (final v in values) v.wire};
  static TalkBrowserCredState of(String w) => values.firstWhere((v) => v.wire == w);
}

/// `browser.credential.update` (§13.9, 비영속): 요청의 끝(승인·거절·취소).
class TalkBrowserCredUpdate extends TalkBrowserPayload {
  const TalkBrowserCredUpdate({
    required this.roomId,
    required this.requestId,
    required this.state,
    required this.atMs,
  });

  @override
  final String roomId;
  final String requestId;
  final TalkBrowserCredState state;
  final int atMs;

  static TalkBrowserCredUpdate fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'browser.credential.update', const {
      'roomId',
      'requestId',
      'state',
      'atMs',
    });
    return TalkBrowserCredUpdate(
      roomId: r.protocolId('roomId'),
      requestId: r.matching('requestId', _browserRequestId, 'a request id'),
      state: TalkBrowserCredState.of(r.oneOf('state', TalkBrowserCredState._wires)),
      atMs: r.integer('atMs'),
    );
  }

  @override
  String toString() => 'TalkBrowserCredUpdate($requestId, ${state.wire})';
}

/// 기억한 승인 하나(`browser.credential.approvals`). [label] 은 사이트가 지워졌으면 빈 글.
class TalkBrowserApproval {
  const TalkBrowserApproval({
    required this.approvalId,
    required this.siteId,
    required this.label,
    required this.agentId,
    required this.expiresAtMs,
    required this.session,
  });
  final String approvalId;
  final String siteId;
  final String label;
  final String agentId;
  final int expiresAtMs;

  /// 이 실행 동안만(메모리).
  final bool session;

  static TalkBrowserApproval fromJson(Object? raw) {
    if (raw is! Map<String, Object?>) {
      throw const ProtocolException.invalid('browser.credential.approvals.approvals');
    }
    final r = _reader(raw, 'browser.credential.approvals[]', const {
      'approvalId',
      'siteId',
      'label',
      'agentId',
      'expiresAtMs',
      'session',
    }, versioned: false);
    return TalkBrowserApproval(
      approvalId: r.protocolId('approvalId'),
      siteId: r.string('siteId', maxBytes: 64),
      label: r.string('label', maxBytes: BrowserLimits.maxLabelBytes, allowEmpty: true),
      agentId: r.protocolId('agentId'),
      expiresAtMs: r.integer('expiresAtMs'),
      session: r.boolean('session'),
    );
  }
}

/// `browser.credential.approvals` (`.list`·`.revoke` 의 답): 기억한 승인 전체.
class TalkBrowserApprovals extends TalkBrowserPayload {
  const TalkBrowserApprovals({required this.roomId, required this.approvals});

  @override
  final String roomId;
  final List<TalkBrowserApproval> approvals;

  static TalkBrowserApprovals fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'browser.credential.approvals', const {'roomId', 'approvals'});
    return TalkBrowserApprovals(
      roomId: r.protocolId('roomId'),
      approvals: List.unmodifiable(
        r
            .list('approvals', maxLength: BrowserLimits.maxApprovals)
            .map(TalkBrowserApproval.fromJson),
      ),
    );
  }
}

TalkBrowserPayload? _decodeBrowserFrame(String type, Map<String, Object?> p) => switch (type) {
  MessageTypes.browserState => TalkBrowserState.fromPayload(p),
  MessageTypes.browserFrame => TalkBrowserFrame.fromPayload(p),
  MessageTypes.browserControl => TalkBrowserControl.fromPayload(p),
  MessageTypes.browserCredentialRequest => TalkBrowserCredRequest.fromPayload(p),
  MessageTypes.browserCredentialUpdate => TalkBrowserCredUpdate.fromPayload(p),
  MessageTypes.browserCredentialApprovals => TalkBrowserApprovals.fromPayload(p),
  _ => null,
};

// ---------------------------------------------------------------- client -> server

/// 에이전트 브라우저 명령. envelope `roomId` 는 비우고 payload 에만 단체방 ID 를 넣는다. 에이전트는
/// `agentId` 로만 가리킨다(lane ID 를 넣을 방법이 없다).
abstract final class BrowserCommands {
  static void _id(String what, String v) {
    if (!isProtocolId(v)) {
      throw ProtocolException.invalid('$what must be a protocol identifier');
    }
  }

  static Envelope _ref(String type, String roomId, String agentId) {
    _id('roomId', roomId);
    _id('agentId', agentId);
    return Envelope.command(type: type, payload: {'roomId': roomId, 'agentId': agentId});
  }

  /// 이 기기의 보기를 연다(하나만; 앞의 보기는 끝난다). 답은 `browser.state`.
  static Envelope viewOpen(String roomId, String agentId) =>
      _ref(MessageTypes.browserViewOpen, roomId, agentId);

  /// 보기를 닫는다. 답은 `browser.state`.
  static Envelope viewClose(String roomId, String agentId) =>
      _ref(MessageTypes.browserViewClose, roomId, agentId);

  /// 이 프레임을 보였다(다음 프레임이 온다). 답 없음.
  static Envelope viewAck(String roomId, String agentId, int frameId) {
    _id('roomId', roomId);
    _id('agentId', agentId);
    if (frameId < 1) throw ArgumentError.value(frameId, 'frameId');
    return Envelope.command(
      type: MessageTypes.browserViewAck,
      payload: {'roomId': roomId, 'agentId': agentId, 'frameId': frameId},
    );
  }

  /// 보고 있는 브라우저를 직접 조작하기 시작한다(이 기기의 열린 보기여야 한다). 답은 `browser.control`.
  static Envelope controlStart(String roomId, String agentId) =>
      _ref(MessageTypes.browserControlStart, roomId, agentId);

  /// 직접 조작을 끝낸다. 답은 `browser.control{active:false}`.
  static Envelope controlEnd(String roomId, String agentId) =>
      _ref(MessageTypes.browserControlEnd, roomId, agentId);

  static Envelope _input(String roomId, String agentId, Map<String, Object> fields) {
    _id('roomId', roomId);
    _id('agentId', agentId);
    return Envelope.command(
      type: MessageTypes.browserControlInput,
      payload: {'roomId': roomId, 'agentId': agentId, ...fields},
    );
  }

  static double _frac(double v, String what) {
    if (!v.isFinite || v < 0 || v > 1) throw ArgumentError.value(v, what);
    return v;
  }

  static double _delta(double v, String what) {
    if (!v.isFinite || v < -5 || v > 5) throw ArgumentError.value(v, what);
    return v;
  }

  /// 누르기: 보이는 화면에서의 비율(0..1). 답 없음.
  static Envelope controlTap(String roomId, String agentId, double x, double y) =>
      _input(roomId, agentId, {'kind': 'tap', 'x': _frac(x, 'x'), 'y': _frac(y, 'y')});

  /// 스크롤: (x, y) 에서 화면 비율만큼(양수: 아래·오른쪽으로). 답 없음.
  static Envelope controlScroll(
    String roomId,
    String agentId,
    double x,
    double y,
    double dx,
    double dy,
  ) => _input(roomId, agentId, {
    'kind': 'scroll',
    'x': _frac(x, 'x'),
    'y': _frac(y, 'y'),
    'dx': _delta(dx, 'dx'),
    'dy': _delta(dy, 'dy'),
  });

  /// 글 넣기(1~[BrowserLimits.maxControlTextChars]자, 제어 문자 없음). 비밀번호일 수 있다: 기록하지 않는다.
  static Envelope controlText(String roomId, String agentId, String text) {
    final n = text.runes.length;
    if (n == 0 || n > BrowserLimits.maxControlTextChars || text.runes.any(_isControl)) {
      throw ArgumentError('text must be 1..${BrowserLimits.maxControlTextChars} clean characters');
    }
    return _input(roomId, agentId, {'kind': 'text', 'text': text});
  }

  static bool _isControl(int c) => c < 0x20 || (c >= 0x7f && c <= 0x9f);

  static Envelope controlKey(String roomId, String agentId, BrowserControlKey key) =>
      _input(roomId, agentId, {'kind': 'key', 'key': key.wire});

  /// 저장된 로그인 요청을 [scope] 로 승인한다. 답은 `browser.credential` challenge.
  static Envelope credentialApprove(String roomId, String requestId, BrowserRememberScope scope) {
    _id('roomId', roomId);
    _id('requestId', requestId);
    return Envelope.command(
      type: MessageTypes.browserCredentialApprove,
      payload: {'roomId': roomId, 'requestId': requestId, 'scope': scope.wire},
    );
  }

  static Envelope credentialReject(String roomId, String requestId) {
    _id('roomId', roomId);
    _id('requestId', requestId);
    return Envelope.command(
      type: MessageTypes.browserCredentialReject,
      payload: {'roomId': roomId, 'requestId': requestId},
    );
  }

  static Envelope credentialList(String roomId) {
    _id('roomId', roomId);
    return Envelope.command(type: MessageTypes.browserCredentialList, payload: {'roomId': roomId});
  }

  static Envelope credentialRevoke(String roomId, String approvalId) {
    _id('roomId', roomId);
    _id('approvalId', approvalId);
    return Envelope.command(
      type: MessageTypes.browserCredentialRevoke,
      payload: {'roomId': roomId, 'approvalId': approvalId},
    );
  }
}
