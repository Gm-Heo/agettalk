// AI Talk 에이전트 브라우저 (설계 agent-browser.md §7·§8, PROTOCOL.md §13.9·§13.10).
//
// 규칙:
// - 상태(`browser.state`)는 Bridge 가 `browser.view.v1` 을 알릴 때만 `activity.watch{browser:true}` 로 받는다.
//   에이전트마다 마지막 하나를 메모리에만 두고, 연결이 끊기거나 잠그면 지운다(다시 `activity.watch` 로 온다).
// - 보기: 이 기기에 **하나**. 열면 보기만 한다. "조작하기"(`browser.control.v1`)를 누르면 `browser.control.start`,
//   그 뒤 누르기·끌기·글·키를 `browser.control.input` 으로 보낸다(답 없음). 끝내기·보기를 닫음(화면을 떠남·앱이 뒤로
//   감·잠금·연결 끊김)·Bridge 의 `browser.control{active:false}` 로 끝난다. 입력한 글은 기록하지 않는다.
//   화면이 열 때 `browser.view.open`, 닫기·앱이 뒤로 감·잠금·연결
//   끊김에 닫는다. 프레임은 마지막 한 장만 메모리에 두고, 화면이 그린 뒤 그 프레임을 ack 한다(다음 프레임은
//   ack 뒤에 온다). 프레임·제목·주소는 저장하지 않는다.
// - 저장된 로그인 요청(`browser.credential.request`)은 타임라인에 넣지 않고 입력창 위 카드로 보인다. 기억
//   기간을 고르면 `browser.credential.approve` → `browser.credential` challenge(문구 전체를 요청 값과 고른
//   기간으로 다시 만들어 대조) → 서명. 서명은 [ApproveV1Gates.signableWith]: Bridge 가
//   `browser.credential.v1` 을 알릴 때만 켜진다. 사용자 이름·비밀번호는 휴대폰에 오지 않는다.
part of 'ai_talk_controller.dart';

/// 휴대폰이 정한 에이전트 브라우저 오류 코드(서버 코드가 아님).
abstract final class TalkBrowserCodes {
  /// `browser.view.open` 을 분당 상한보다 많이 눌렀다.
  static const String viewRate = 'browser.view_rate';
}

/// 에이전트 데스크톱 VM 의 가짜 에이전트 id: VM 화면은 `browser.*` 에서 이 id 로 열고 조작한다(`desktop.view.v1`).
const String talkDesktopAgentId = 'desktop-vm';

/// 기다리는 `browser.view.ack` 요청 수(답이 없으므로 오류 답만 맡으려 적게 기억한다).
const int _maxAckCrids = 4;

/// 기다리는 `browser.control.input` 요청 수(답이 없으므로 오류 답만 맡으려 몇 개만 기억한다).
const int _maxInputCrids = 8;

/// `browser.control.input` 의 요청 정보: 거절되면 알릴지, 돌려줄 글.
class _BrowserInputRef {
  const _BrowserInputRef(this.agentId, this.text, this.told);
  final String agentId;
  final String? text;
  final bool told;
}

extension AiTalkBrowser on AiTalkController {
  // ------------------------------------------------------------ 보이기

  /// 실시간 보기를 쓸 수 있다(`browser.view.v1`).
  bool get browserViewVisible => supported && supportsBrowserView;

  /// 에이전트 데스크톱 VM 화면 보기·조작을 쓸 수 있다(`desktop.view.v1`).
  bool get desktopViewVisible => browserViewVisible && supportsDesktopView;

  /// 에이전트의 마지막 브라우저 상태. 없으면 null(닫힘이거나 모름).
  TalkBrowserState? browserState(String agentId) => _browserStates[agentId];

  /// 브라우저가 열려 있는 에이전트들의 상태(참가자 순서).
  List<TalkBrowserState> get browserStates => [
    for (final a in _agentOrder) ?_browserStates[a],
    for (final s in _browserStates.values)
      if (!_agentOrder.contains(s.agentId)) s,
  ];

  /// 이 기기의 보기(하나). 없으면 null.
  TalkBrowserView? get browserView => _browserView;

  /// 저장된 로그인 요청(받은 순서). 끝난 것은 닫을 때까지 결과와 함께 남는다.
  List<TalkBrowserCredItem> get browserCredRequests => List.unmodifiable(_browserCreds.values);

  TalkBrowserCredItem? browserCredItem(String requestId) => _browserCreds[requestId];

  /// 이 연결에서 이 종류에 서명할 수 있다(저장된 로그인은 Bridge 가 알릴 때만).
  bool _signable(ChallengeKind k) =>
      ApproveV1Gates.signableWith(k, browserCredential: supportsBrowserCredential);

  // ------------------------------------------------------------ 보기

  /// [agentId] 의 브라우저 보기를 연다(앞의 보기는 Bridge 가 끝낸다). 이미 그 에이전트를 보고 있으면
  /// 아무것도 하지 않는다.
  void openBrowserView(String agentId) {
    _requireUnlocked();
    if (!browserViewVisible) throw StateError('live view is not available');
    final g = _requireGroup();
    final cur = _browserView;
    if (cur != null && cur.agentId == agentId) return;
    final now = _clock();
    _browserViewSends.removeWhere((t) => now - t >= const Duration(minutes: 1));
    if (_browserViewSends.length >= BrowserLimits.viewCommandsPerMinute ~/ 2) {
      throw StateError(TalkBrowserCodes.viewRate);
    }
    _send(
      BrowserCommands.viewOpen(g, agentId),
      _TalkPending(MessageTypes.browserViewOpen, agentId),
    );
    _browserViewSends.add(now);
    _browserView = TalkBrowserView(agentId)..heardAt = now;
    _armBrowserWatch(BrowserLimits.viewSilence);
    _changed?.call();
  }

  /// 열린 보기에 무엇이 왔다(상태·프레임): 감시를 다시 건다.
  void _browserHeard(TalkBrowserView v) {
    v
      ..heardAt = _clock()
      ..stale = false;
    _armBrowserWatch(BrowserLimits.viewSilence);
  }

  void _armBrowserWatch(Duration after) {
    _browserWatch?.cancel();
    _browserWatch = _timer(after, _browserWatchFired);
  }

  /// [BrowserLimits.viewSilence] 동안 아무것도 오지 않았다: "연결 끊김"으로 두고 지난 화면을 버린다(멈춘
  /// 화면을 지금 화면처럼 보이지 않는다). 다시 오면 풀린다.
  void _browserWatchFired() {
    _browserWatch = null;
    final v = _browserView;
    if (v == null || v.stale) return;
    final quiet = _clock() - v.heardAt;
    if (quiet < BrowserLimits.viewSilence) {
      _armBrowserWatch(BrowserLimits.viewSilence - quiet);
      return;
    }
    v
      ..stale = true
      ..frame = null
      ..action = null
      ..actionAt = null;
    _changed?.call();
  }

  void _stopBrowserWatch() {
    _browserWatch?.cancel();
    _browserWatch = null;
  }

  /// 보기를 닫는다(시트를 닫음·앱이 뒤로 감·잠금). 연결돼 있으면 Bridge 에도 알린다. 잠겨 있어도 보낸다
  /// (보이는 것을 줄이는 쪽이다).
  void closeBrowserView() {
    if (_dropBrowserView()) _changed?.call();
  }

  /// [closeBrowserView] 없이 알림. 보기가 있었으면 true.
  bool _dropBrowserView() {
    final v = _browserView;
    if (v == null) return false;
    _browserView = null;
    // VM 의 줄은 보기를 연 동안만 맞다(보기가 없으면 상태가 오지 않는다).
    if (v.agentId == talkDesktopAgentId) _browserStates.remove(talkDesktopAgentId);
    _stopBrowserWatch();
    _forgetAcks();
    if (online && supported && group != null) {
      try {
        _send(
          BrowserCommands.viewClose(roomId, v.agentId),
          _TalkPending(MessageTypes.browserViewClose, v.agentId),
        );
      } on Object {
        // 보내지 못했다: Bridge 는 ack 없는 보기를 30초 뒤 닫는다.
      }
    }
    return true;
  }

  /// 화면이 [frameId] 프레임을 그렸다: ack 를 보낸다(다음 프레임은 그 뒤에 온다). 답은 없다.
  void browserFrameShown(int frameId) {
    final v = _browserView;
    if (v == null || _locked || !online || v.frame?.frameId != frameId || v.acked >= frameId) {
      return;
    }
    v.acked = frameId;
    try {
      final env = BrowserCommands.viewAck(roomId, v.agentId, frameId);
      _send(env, _TalkPending(MessageTypes.browserViewAck, v.agentId));
      _browserAckCrids.add(env.clientRequestId!);
      while (_browserAckCrids.length > _maxAckCrids) {
        _pending.remove(_browserAckCrids.removeAt(0));
      }
    } on Object {
      // 연결이 막 끊겼다: 다음 연결에서 다시 연다.
    }
  }

  void _forgetAcks() {
    for (final c in _browserAckCrids) {
      _pending.remove(c);
    }
    _browserAckCrids.clear();
    _forgetInputs();
  }

  void _forgetInputs() {
    _browserView?.unsentText = null;
    for (final c in _browserInputCrids) {
      _pending.remove(c);
    }
    _browserInputCrids.clear();
  }

  // ------------------------------------------------------------ 직접 조작

  /// "조작하기" 버튼을 보인다(`browser.control.v1`).
  bool get browserControlVisible => browserViewVisible && supportsBrowserControl;

  /// 열린 보기의 브라우저를 직접 조작하기 시작한다(`browser.control.start`). 답이 오면 [TalkBrowserView.controlling].
  void startBrowserControl() {
    _requireUnlocked();
    if (!browserControlVisible) throw StateError('remote control is not available');
    final v = _browserView;
    if (v == null || !v.opened) throw StateError('no open view');
    if (v.controlling || v.controlStarting) return;
    _send(
      BrowserCommands.controlStart(_requireGroup(), v.agentId),
      _TalkPending(MessageTypes.browserControlStart, v.agentId),
    );
    v
      ..controlStarting = true
      ..controlError = null
      ..controlEnded = null;
    _changed?.call();
  }

  /// 직접 조작을 끝낸다(끝내기). 이 기기에서는 바로 끝나고, 연결돼 있으면 Bridge 에도 알린다.
  void endBrowserControl() {
    final v = _browserView;
    if (v == null || (!v.controlling && !v.controlStarting)) return;
    v
      ..controlling = false
      ..controlStarting = false
      ..controlError = null;
    _forgetInputs();
    if (online && supported && group != null) {
      try {
        _send(
          BrowserCommands.controlEnd(roomId, v.agentId),
          _TalkPending(MessageTypes.browserControlEnd, v.agentId),
        );
      } on Object {
        // 보내지 못했다: Bridge 는 입력 없는 조작을 몇 분 뒤 끝낸다(보기를 닫으면 바로).
      }
    }
    _changed?.call();
  }

  /// Bridge 가 거절한 글을 한 번 꺼낸다(화면이 입력 칸에 돌려놓는다).
  String? takeUnsentBrowserText() {
    final v = _browserView;
    final t = v?.unsentText;
    v?.unsentText = null;
    return t;
  }

  /// 화면을 눌렀다: 보이는 화면에서의 비율(0..1).
  void browserTap(double x, double y) =>
      _browserInput((g, a) => BrowserCommands.controlTap(g, a, x, y));

  /// 끌어서 스크롤: (x, y) 에서 화면 비율만큼(양수: 아래·오른쪽 내용이 보이게).
  void browserScroll(double x, double y, double dx, double dy) =>
      _browserInput((g, a) => BrowserCommands.controlScroll(g, a, x, y, dx, dy));

  /// 글을 넣는다(포커스된 칸에). 한국어도 그대로 간다.
  /// 못 보냈으면(에이전트가 작업 중·너무 빠름) [TalkBrowserView.unsentText] 로 돌려준다.
  void browserTypeText(String text) =>
      _browserInput((g, a) => BrowserCommands.controlText(g, a, text), text: text, told: true);

  void browserPressKey(BrowserControlKey key) =>
      _browserInput((g, a) => BrowserCommands.controlKey(g, a, key), told: true);

  /// 조작 중일 때만 보낸다(아니면 아무것도 하지 않는다). 답은 없고 오류만 온다. [told]: 거절되면
  /// 알린다(글·키; 누르기·끌기는 다음 화면이 보여 준다).
  void _browserInput(
    Envelope Function(String roomId, String agentId) make, {
    String? text,
    bool told = false,
  }) {
    final v = _browserView;
    if (v == null || !v.controlling || _locked || !online) return;
    final env = make(roomId, v.agentId);
    try {
      _send(
        env,
        _TalkPending(MessageTypes.browserControlInput, _BrowserInputRef(v.agentId, text, told)),
      );
    } on Object {
      return;
    }
    _browserInputCrids.add(env.clientRequestId!);
    while (_browserInputCrids.length > _maxInputCrids) {
      _pending.remove(_browserInputCrids.removeAt(0));
    }
    if (v.controlError != null) {
      v.controlError = null;
      _changed?.call();
    }
  }

  void _onBrowserControl(TalkBrowserControl c, String? crid) {
    final pend = _take(crid, const {
      MessageTypes.browserControlStart,
      MessageTypes.browserControlEnd,
    });
    final v = _browserView;
    if (v == null || _locked || v.agentId != c.agentId) return;
    if (pend?.type == MessageTypes.browserControlEnd) return;
    if (pend?.type == MessageTypes.browserControlStart) {
      // 끝내기를 먼저 눌렀으면 시작 답은 버린다.
      if (!v.controlStarting) return;
      v
        ..controlStarting = false
        ..controlling = c.active;
      return;
    }
    // Bridge 의 알림.
    if (!c.active) {
      if (v.controlling || v.controlStarting) {
        v
          ..controlling = false
          ..controlStarting = false
          ..controlEnded = c.reason ?? 'ended';
        _forgetInputs();
      }
    } else if (c.error != null && v.controlling) {
      v.controlError = c.error;
    }
  }

  // ------------------------------------------------------------ 저장된 로그인

  /// 요청을 [scope] 기간으로 승인한다(`browser.credential.approve` → challenge → 서명 시트). 화면은
  /// [TalkSignFlow] 를 본다.
  void approveBrowserCred(TalkBrowserCredItem item, BrowserRememberScope scope) {
    _requireUnlocked();
    if (!supported) throw StateError('the group is not available');
    if (!identical(_browserCreds[item.requestId], item)) throw StateError('unknown request');
    if (!item.awaiting) throw StateError('request is already closed');
    if (!item.request.scopes.contains(scope)) throw ArgumentError.value(scope, 'scope');
    if (item.flow?.stage.inProgress ?? false) throw StateError('approval in progress');
    final env = BrowserCommands.credentialApprove(_requireGroup(), item.requestId, scope);
    _send(env, _TalkPending(MessageTypes.browserCredentialApprove, item));
    item
      ..chosen = scope
      ..flow = TalkSignFlow(requestCrid: env.clientRequestId!, clock: _clock)
      ..actionError = null;
    _changed?.call();
  }

  /// 요청을 거절한다(`browser.credential.reject`). 답은 `browser.credential.update{rejected}`.
  void rejectBrowserCred(TalkBrowserCredItem item) {
    _requireUnlocked();
    if (!identical(_browserCreds[item.requestId], item)) throw StateError('unknown request');
    if (!item.awaiting) throw StateError('request is already closed');
    if (item.flow?.stage.inProgress ?? false) throw StateError('approval in progress');
    _send(
      BrowserCommands.credentialReject(_requireGroup(), item.requestId),
      _TalkPending(MessageTypes.browserCredentialReject, item),
    );
    item
      ..pendingAction = MessageTypes.browserCredentialReject
      ..actionError = null;
    _changed?.call();
  }

  /// 끝난 요청 카드를 닫는다(기다리는 요청은 닫지 않는다).
  void dismissBrowserCred(TalkBrowserCredItem item) {
    if (item.awaiting || (item.flow?.stage.inProgress ?? false)) return;
    if (identical(_browserCreds[item.requestId], item)) _browserCreds.remove(item.requestId);
    _changed?.call();
  }

  /// 기억한 승인 목록을 요청한다(`browser.credential.list`). 기다리는 중이면 아무것도 안 한다.
  void requestBrowserApprovals() {
    _requireUnlocked();
    if (browserApprovalsLoading) return;
    _send(
      BrowserCommands.credentialList(_requireGroup()),
      const _TalkPending(MessageTypes.browserCredentialList),
    );
    browserApprovalsLoading = true;
    browserApprovalsError = null;
  }

  /// 기억한 승인 하나를 지운다(`browser.credential.revoke`). 답은 남은 목록이다.
  void revokeBrowserApproval(String approvalId) {
    _requireUnlocked();
    _send(
      BrowserCommands.credentialRevoke(_requireGroup(), approvalId),
      _TalkPending(MessageTypes.browserCredentialRevoke, approvalId),
    );
    browserApprovalsLoading = true;
    browserApprovalsError = null;
  }

  // ------------------------------------------------------------ 들어온 것

  void _onBrowser(TalkBrowserPayload p, String? crid) {
    if (!_ours(p.roomId)) return;
    switch (p) {
      case TalkBrowserState():
        _onBrowserState(p, crid);
      case TalkBrowserFrame():
        _onBrowserFrame(p);
      case TalkBrowserControl():
        _onBrowserControl(p, crid);
      case TalkBrowserCredRequest():
        _onCredRequest(p);
      case TalkBrowserCredUpdate():
        _onCredUpdate(p, crid);
      case TalkBrowserApprovals():
        _onApprovals(p, crid);
    }
  }

  void _onBrowserState(TalkBrowserState s, String? crid) {
    final pend = _take(crid, const {MessageTypes.browserViewOpen, MessageTypes.browserViewClose});
    if (_locked) return;
    // VM 의 상태는 보기를 연 기기에만 온다: 보기가 닫힌 뒤의 것(닫기의 답)은 남기지 않는다(다시 오지
    // 않으니 지난 줄이 그대로 남는다).
    final desktopUnwatched =
        s.agentId == talkDesktopAgentId && _browserView?.agentId != talkDesktopAgentId;
    if (s.mode == TalkBrowserMode.off || desktopUnwatched) {
      _browserStates.remove(s.agentId);
    } else if (_browserStates.containsKey(s.agentId) ||
        _browserStates.length < TalkLimits.maxKnownAgents) {
      _browserStates[s.agentId] = s;
    }
    final v = _browserView;
    if (v == null || v.agentId != s.agentId) return;
    _browserHeard(v);
    if (pend?.type == MessageTypes.browserViewOpen && pend?.ref == s.agentId) {
      v
        ..opened = true
        ..error = null;
    }
    // 닫혔다: 지난 화면을 남기지 않는다(다시 열리면 새 프레임이 온다).
    if (s.mode == TalkBrowserMode.off) {
      v
        ..frame = null
        ..action = null
        ..actionAt = null;
    }
  }

  void _onBrowserFrame(TalkBrowserFrame f) {
    final v = _browserView;
    // 보기를 연 기기에만 온다. 이 보기의 에이전트가 아니거나 잠겼으면 버린다(ack 하지 않는다).
    if (v == null || _locked || v.agentId != f.agentId) return;
    _browserHeard(v);
    final prev = v.frame;
    if (prev != null && f.frameId <= prev.frameId) return;
    v.frame = f;
    final a = f.action;
    if (a != null) {
      v
        ..action = a
        ..actionAt = _clock();
    }
  }

  void _onCredRequest(TalkBrowserCredRequest r) {
    final old = _browserCreds[r.requestId];
    if (old != null) {
      final o = old.request;
      final same =
          o.agentId == r.agentId &&
          o.handle == r.handle &&
          o.siteId == r.siteId &&
          o.revision == r.revision &&
          o.label == r.label &&
          o.origins.length == r.origins.length &&
          [
            for (var i = 0; i < r.origins.length; i++)
              o.origins[i].ascii == r.origins[i].ascii &&
                  o.origins[i].unicode == r.origins[i].unicode,
          ].every((x) => x);
      if (!same) {
        // 같은 요청 ID 로 다른 값: 진행 중인 서명을 버린다(서명 직전 대조도 다시 한다).
        old.request = r;
        old.chosen = null;
        final f = old.flow;
        if (f != null && f.stage.inProgress) {
          f
            ..stage = TalkSignStage.voided
            ..error = 'changed';
        }
      }
      // Bridge 는 기다리는 요청만 다시 보낸다.
      old.state = TalkBrowserCredState.pending;
      return;
    }
    while (_browserCreds.length >= BrowserLimits.maxRequests) {
      final done = _browserCreds.values.where((i) => !i.awaiting).firstOrNull;
      _browserCreds.remove((done ?? _browserCreds.values.first).requestId);
    }
    _browserCreds[r.requestId] = TalkBrowserCredItem(r);
  }

  void _onCredUpdate(TalkBrowserCredUpdate u, String? crid) {
    _take(crid, const {MessageTypes.browserCredentialReject});
    final item = _browserCreds[u.requestId];
    if (item == null) return;
    item
      ..state = u.state
      ..pendingAction = null;
    final f = item.flow;
    if (f == null || !f.stage.inProgress) return;
    if (u.state == TalkBrowserCredState.approved) {
      if (f.stage == TalkSignStage.signSent) f.stage = TalkSignStage.done;
    } else if (u.state != TalkBrowserCredState.pending) {
      // 다른 기기가 답했거나 실행이 끝났다: 이 기기의 서명은 보내지 않는다.
      f
        ..stage = TalkSignStage.voided
        ..error = 'changed';
    }
  }

  void _onApprovals(TalkBrowserApprovals a, String? crid) {
    final pend = _take(crid, const {
      MessageTypes.browserCredentialList,
      MessageTypes.browserCredentialRevoke,
    });
    if (pend == null) return;
    browserApprovalsLoading = false;
    browserApprovalsError = null;
    if (_locked) return;
    browserApprovals = a.approvals;
  }

  /// 저장된 로그인 challenge ↔ 요청 카드: 서명 문구 **전체**를 요청 값과 이 기기가 고른 기억 기간으로
  /// 다시 만들어 바이트가 같아야 한다. 대상·프로필은 참가자 줄과 같아야 한다.
  bool _matchesBrowserCred(ApprovalChallenge c, TalkBrowserCredItem item) {
    final r = item.request;
    final scope = item.chosen;
    if (c.kind != ChallengeKind.browserCredential ||
        !item.awaiting ||
        scope == null ||
        c.requestId != r.requestId ||
        c.cwd != '${BrowserChallengeLimits.cwdPrefix}${r.siteId}') {
      return false;
    }
    final text = r.signingText(scope);
    if (text == null || text != c.text) return false;
    return _matchesAgent(c, participant(r.agentId), r.handle);
  }

  // ------------------------------------------------------------ 오류

  /// `handleError` 가 부른다. 에이전트 브라우저 요청이면 true.
  bool _browserError(_TalkPending p, String code) {
    final ref = p.ref;
    switch (p.type) {
      case MessageTypes.browserViewOpen || MessageTypes.browserViewAck:
        _browserAckCrids.removeWhere((c) => !_pending.containsKey(c));
        final v = _browserView;
        if (v != null && v.agentId == ref) {
          // 열지 못했다(권한·기능 꺼짐·긴급 잠금 등): 보기를 이 기기에서 닫는다.
          if (p.type == MessageTypes.browserViewOpen || code != 'rate.limited') {
            v
              ..error = code
              ..frame = null;
          }
        }
        return true;
      case MessageTypes.browserViewClose || MessageTypes.browserControlEnd:
        return true;
      case MessageTypes.browserControlStart:
        final v = _browserView;
        if (v != null && v.agentId == ref && v.controlStarting) {
          v
            ..controlStarting = false
            ..controlError = code;
        }
        return true;
      case MessageTypes.browserControlInput:
        final v = _browserView;
        if (ref is _BrowserInputRef && v != null && v.agentId == ref.agentId && v.controlling) {
          if (code == 'browser.not_controlling') {
            // Bridge 에서는 이미 끝났다(알림을 놓쳤다).
            v
              ..controlling = false
              ..controlEnded = 'ended';
            _forgetInputs();
          } else if (code != 'rate.limited' || ref.told) {
            // 거절된 글은 돌려준다(입력 칸에 다시 넣는다). 누르기·끌기의 rate.limited 는 조용히 버린다.
            v.controlError = code;
            if (ref.text != null) v.unsentText = ref.text;
          }
        }
        return true;
      case MessageTypes.browserCredentialApprove || MessageTypes.browserCredentialReject:
        if (ref is TalkBrowserCredItem) {
          final f = ref.flow;
          if (p.type == MessageTypes.browserCredentialApprove && f != null && f.stage.inProgress) {
            f
              ..stage = TalkSignStage.refused
              ..error = code;
          }
          ref
            ..pendingAction = null
            ..actionError = code;
          // Bridge 가 더는 그 요청을 받지 않는다.
          if (code == 'approval.stale') ref.state = TalkBrowserCredState.cancelled;
        }
        return true;
      case MessageTypes.approvalSign when ref is TalkBrowserCredItem:
        final f = ref.flow;
        if (f != null && f.stage.inProgress) {
          f
            ..stage = TalkSignStage.refused
            ..error = code;
        }
        ref.actionError = code;
        return true;
      case MessageTypes.browserCredentialList || MessageTypes.browserCredentialRevoke:
        browserApprovalsLoading = false;
        browserApprovalsError = code;
        return true;
      default:
        return false;
    }
  }

  // ------------------------------------------------------------ 연결·잠금

  /// 연결이 끊겼다: 보기를 닫는다(다음 연결에서 화면이 다시 연다). 상태는 다음 `activity.watch` 로 다시
  /// 온다. 진행 중인 서명은 버리고, 요청 카드는 `sync.complete` 뒤 Bridge 가 다시 보낸다.
  void _browserLinkDown() {
    _browserView = null;
    _stopBrowserWatch();
    _browserAckCrids.clear();
    _browserInputCrids.clear();
    _browserViewSends.clear();
    _browserStates.clear();
    browserApprovalsLoading = false;
    for (final i in _browserCreds.values) {
      final f = i.flow;
      if (f != null && f.stage.inProgress) {
        f
          ..stage = TalkSignStage.voided
          ..error = TalkOrchCodes.linkLost;
      }
      i.pendingAction = null;
    }
    _browserCreds.removeWhere((_, i) => i.awaiting);
  }

  /// 앱 잠금: 보기를 닫고(Bridge 에도 알린다) 프레임·제목·주소·승인 목록을 지운다. 기다리는 요청 카드는
  /// 남기되(잠금 화면이 가린다) 진행 중인 서명은 버린다.
  void _browserLock() {
    closeBrowserView();
    _browserStates.clear();
    browserApprovals = null;
    browserApprovalsLoading = false;
    browserApprovalsError = null;
    for (final i in _browserCreds.values) {
      final f = i.flow;
      if (f != null && f.stage.inProgress) {
        f
          ..stage = TalkSignStage.voided
          ..error = TalkOrchCodes.locked;
      }
      i.pendingAction = null;
    }
  }

  /// 방을 닫는다(목록에서 빠짐·저장소 종료). 열린 보기는 연결돼 있으면 Bridge 에도 닫는다.
  void _browserForget() {
    _dropBrowserView();
    _stopBrowserWatch();
    _browserAckCrids.clear();
    _browserInputCrids.clear();
    _browserStates.clear();
    _browserCreds.clear();
    browserApprovals = null;
  }
}
