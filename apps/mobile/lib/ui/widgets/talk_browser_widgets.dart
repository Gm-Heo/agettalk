/// AI Talk 에이전트 브라우저 화면 조각 (설계 agent-browser.md §7·§8, PROTOCOL.md §13.9·§13.10).
///
/// - [TalkBrowserStrip]: 입력창 위 작업 줄의 "● Claude 브라우저 조작 중 · https://example.com". 누르면 보기
///   시트가 열린다(`browser.view.v1` 일 때만 보인다).
/// - [showTalkBrowserViewSheet]: 실시간 보기(보기만). 열 때 `browser.view.open`, 닫기·앱이 뒤로 감·잠금·
///   연결 끊김에 닫는다. 프레임은 메모리에만, 그린 뒤 ack 한다. 누른 자리 고리·입력한 글을 잠깐 겹쳐 보인다.
///   `browser.control.v1` 이면 "조작하기" 버튼: 누르면 화면을 눌러 클릭, 끌어 스크롤, 글 칸·엔터·지우기·탭,
///   "끝내기". 시트를 닫으면(앱이 뒤로 감·잠금·연결 끊김 포함) 조작도 끝난다.
/// - [TalkBrowserCredCard]: 저장된 로그인 사용 요청 카드(사이트 이름, 주소 Unicode·punycode, 에이전트,
///   기억 기간 이번 실행만·1일·7일·30일). 승인하면 그 기간의 `browser.credential` 서명 시트가 열린다.
/// - [showTalkBrowserApprovalsSheet]: 기억한 승인 목록과 지우기.
///
/// 원격 텍스트(제목·주소·라벨·입력 글)는 [PlainRemoteText]/[serverToken] 으로만 그리며 링크로 만들지 않는다.
library;

import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/material.dart';

import '../../protocol/ai_talk.dart';
import '../../protocol/approve_v1.dart' show BrowserRememberScope, BrowserShownOrigin;
import '../../session/ai_talk_controller.dart';
import '../../session/ai_talk_model.dart';
import '../privacy.dart';
import '../talk_icons.dart';
import '../talk_text.dart';
import '../theme.dart';
import 'approval_sheet.dart' show closeSheetRoute;
import 'safe_cli_text.dart';
import 'talk_orch_widgets.dart' show talkSignFlowLabel;
import 'ui_kit.dart';

// ---------------------------------------------------------------- 글

/// 브라우저 상태를 사람 말로.
String talkBrowserModeLabel(TalkBrowserMode m) => switch (m) {
  TalkBrowserMode.agent => '브라우저 조작 중',
  TalkBrowserMode.loading => '페이지 여는 중',
  TalkBrowserMode.human => '브라우저 직접 조작 중',
  TalkBrowserMode.idle => '브라우저 열림',
  TalkBrowserMode.off => '브라우저 닫힘',
};

/// Bridge 가 직접 조작을 끝낸 까닭(`browser.control.reason`)을 사람 말로.
String talkBrowserControlEndLabel(String reason) => switch (reason) {
  'idle' => '한동안 입력이 없어 조작을 끝냈습니다',
  'off' => '기능이 꺼져 조작을 끝냈습니다',
  'closed' => '브라우저가 닫혀 조작을 끝냈습니다',
  'view' => '화면이 닫혀 조작을 끝냈습니다',
  _ => '조작이 끝났습니다',
};

/// 기억 기간을 사람 말로.
String talkBrowserScopeLabel(BrowserRememberScope s) => switch (s) {
  BrowserRememberScope.session => '이번 실행만',
  BrowserRememberScope.day1 => '1일',
  BrowserRememberScope.day7 => '7일',
  BrowserRememberScope.day30 => '30일',
};

String _agentName(AiTalkController talk, String agentId, [String? handle]) {
  if (agentId == talkDesktopAgentId) return '데스크톱 VM';
  final p = talk.participant(agentId);
  if (p != null) return displayRemoteName(p.name);
  return handle == null ? '에이전트' : '@${serverToken(handle, maxChars: 40)}';
}

// ---------------------------------------------------------------- 작업 줄

/// 입력창 위 작업 줄: 브라우저가 열린 에이전트마다 한 줄. 조작 중이면 숨 쉬는 점. 누르면 [onOpen].
class TalkBrowserStrip extends StatelessWidget {
  const TalkBrowserStrip({super.key, required this.talk, required this.onOpen});

  final AiTalkController talk;
  final void Function(String agentId) onOpen;

  @override
  Widget build(BuildContext context) {
    if (!talk.browserViewVisible) return const SizedBox.shrink();
    final rows = talk.browserStates;
    if (rows.isEmpty) return const SizedBox.shrink();
    final p = AppPalette.of(context);
    final style = Theme.of(context).textTheme.labelMedium;
    return Padding(
      key: const ValueKey('talk-browser-strip'),
      padding: const EdgeInsets.fromLTRB(Space.x3, Space.x1, Space.x3, 0),
      child: Wrap(
        spacing: Space.x3,
        runSpacing: Space.x1,
        children: [
          for (final s in rows)
            InkWell(
              key: ValueKey('talk-browser-row-${s.agentId}'),
              borderRadius: BorderRadius.circular(6),
              onTap: () => onOpen(s.agentId),
              child: Padding(
                padding: const EdgeInsets.symmetric(vertical: 2),
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    if (s.busy)
                      const _BreathingDot()
                    else
                      const StatusDot(tone: Tone.neutral, filled: false, size: 10),
                    const SizedBox(width: Space.x2),
                    Flexible(
                      child: Text(
                        '${_agentName(talk, s.agentId)} ${talkBrowserModeLabel(s.mode)}'
                        '${s.origin == null ? '' : ' · ${serverToken(s.origin!, maxChars: 48)}'}',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: style?.copyWith(color: s.busy ? p.accent : p.textMuted),
                      ),
                    ),
                    const SizedBox(width: Space.x1),
                    Icon(Icons.open_in_full, size: 14, color: p.textMuted, semanticLabel: '화면 보기'),
                  ],
                ),
              ),
            ),
        ],
      ),
    );
  }
}

class _BreathingDot extends StatefulWidget {
  const _BreathingDot();

  @override
  State<_BreathingDot> createState() => _BreathingDotState();
}

class _BreathingDotState extends State<_BreathingDot> with SingleTickerProviderStateMixin {
  late final AnimationController _c = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 900),
  );

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (MediaQuery.of(context).disableAnimations) {
      _c
        ..stop()
        ..value = 0;
    } else if (!_c.isAnimating) {
      _c.repeat(reverse: true);
    }
  }

  @override
  void dispose() {
    _c.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => FadeTransition(
    opacity: Tween<double>(begin: 1, end: 0.3).animate(_c),
    child: const StatusDot(tone: Tone.accent, size: 10),
  );
}

// ---------------------------------------------------------------- 보기 시트

/// 동작 겹침을 보이는 시간.
const Duration kBrowserActionShown = Duration(milliseconds: 1500);

/// 보기 시트를 띄운다. 닫히면(어떤 이유든) 보기를 닫는다.
Future<void> showTalkBrowserViewSheet(
  BuildContext context, {
  required AiTalkController talk,
  required String agentId,
  required Listenable changes,
  Duration Function()? clock,
}) => showModalBottomSheet<void>(
  context: context,
  isScrollControlled: true,
  useSafeArea: true,
  showDragHandle: true,
  builder: (_) => TalkBrowserViewSheet(
    talk: talk,
    agentId: agentId,
    changes: changes,
    clock: clock ?? () => talk.monotonicNow,
  ),
);

class TalkBrowserViewSheet extends StatefulWidget {
  const TalkBrowserViewSheet({
    super.key,
    required this.talk,
    required this.agentId,
    required this.changes,
    required this.clock,
  });

  final AiTalkController talk;
  final String agentId;
  final Listenable changes;

  /// 컨트롤러와 같은 단조 시계(동작 겹침의 시간).
  final Duration Function() clock;

  @override
  State<TalkBrowserViewSheet> createState() => _TalkBrowserViewSheetState();
}

class _TalkBrowserViewSheetState extends State<TalkBrowserViewSheet> with WidgetsBindingObserver {
  AppLock? _lock;
  ModalRoute<Object?>? _route;
  bool _closing = false;
  String? _openError;
  Timer? _overlay;

  /// 직접 조작의 글 칸(비밀번호일 수 있다: 닫을 때 비운다, 추천·자동 고침 없음).
  final TextEditingController _text = TextEditingController();
  final FocusNode _textFocus = FocusNode();

  /// 끌기를 모아 [_scrollEvery] 마다 한 번 보낸다(화면 비율).
  double _scrollX = 0.5, _scrollY = 0.5, _scrollDx = 0, _scrollDy = 0;
  Timer? _scrollTimer;
  static const Duration _scrollEvery = Duration(milliseconds: 120);

  AiTalkController get talk => widget.talk;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    PrivacyChannel.retainSecure();
    widget.changes.addListener(_onChanged);
    // 그리는 중에는 알리지 않는다: 첫 화면 뒤에 연다.
    WidgetsBinding.instance.addPostFrameCallback((_) => _open());
  }

  /// 이 시트가 연 보기(닫을 때 이것일 때만 닫는다).
  TalkBrowserView? _mine;

  void _open() {
    if (!mounted || _closing) return;
    try {
      talk.openBrowserView(widget.agentId);
      _mine = talk.browserView;
    } on StateError catch (e) {
      _openError = e.message == TalkBrowserCodes.viewRate ? e.message : 'open';
    } on Object {
      _openError = 'open';
    }
    if (mounted) setState(() {});
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _route ??= ModalRoute.of(context);
    final lock = AppLockScope.maybeOf(context);
    if (!identical(lock, _lock)) {
      _lock?.removeListener(_onLock);
      _lock = lock?..addListener(_onLock);
    }
  }

  /// 앱이 뒤로 가거나 가려지면 닫는다(다시 열 때 새로 연다).
  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state != AppLifecycleState.resumed) _close();
  }

  void _onLock() {
    if (_lock?.locked ?? false) _close();
  }

  void _onChanged() {
    if (!mounted || _closing) return;
    // 연결이 끊겼다: 컨트롤러가 이미 보기를 버렸다.
    if (!talk.online || talk.locked) {
      _close();
      return;
    }
    // 조작이 끝났다(Bridge 가 끝냄 포함): 키보드를 내리고 쓰던 글을 버린다.
    if (!_controlling) {
      _dropTyping();
    } else {
      // 거절된 글은 입력 칸에 돌려놓는다(그 사이 새로 쓴 글이 있으면 앞에 붙인다).
      final back = talk.takeUnsentBrowserText();
      if (back != null) {
        final now = _text.text;
        final t = now.isEmpty ? back : '$back$now';
        _text.value = TextEditingValue(
          text: t.length > BrowserLimits.maxControlTextChars ? back : t,
          selection: TextSelection.collapsed(
            offset: (t.length > BrowserLimits.maxControlTextChars ? back : t).length,
          ),
        );
      }
    }
    setState(() {});
  }

  /// 이 시트의 보기에서 지금 조작 중이다.
  bool get _controlling {
    final v = talk.browserView;
    return v != null && identical(v, _mine) && v.controlling;
  }

  void _dropTyping() {
    if (_textFocus.hasFocus) _textFocus.unfocus();
    if (_text.text.isNotEmpty) _text.clear();
    _scrollTimer?.cancel();
    _scrollTimer = null;
    _scrollDx = 0;
    _scrollDy = 0;
  }

  void _close() {
    if (_closing || !mounted) return;
    _closing = true;
    _closeView();
    closeSheetRoute(context, _route, false);
  }

  /// 이 시트가 연 보기를 닫는다(조작 중이면 먼저 끝낸다). 그리는 중·트리가 잠긴 때 알리지 않도록 지금 작업
  /// 뒤에 한다.
  void _closeView() {
    final mine = _mine;
    _mine = null;
    if (mine == null) return;
    scheduleMicrotask(() {
      if (!identical(talk.browserView, mine)) return;
      talk
        ..endBrowserControl()
        ..closeBrowserView();
    });
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    widget.changes.removeListener(_onChanged);
    _lock?.removeListener(_onLock);
    _overlay?.cancel();
    _scrollTimer?.cancel();
    _text
      ..clear()
      ..dispose();
    _textFocus.dispose();
    _dropImage();
    _closeView();
    PrivacyChannel.releaseSecure();
    super.dispose();
  }

  /// 디코드된 프레임을 ack 한다(그것이 그려진 다음 화면 갱신 뒤).
  void _shown(int frameId) {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted && !_closing) talk.browserFrameShown(frameId);
    });
    WidgetsBinding.instance.ensureVisualUpdate();
  }

  /// 보이는 프레임의 그림. 쥐고 있다가 바뀌거나 닫을 때 그림 캐시에서 뺀다(프레임이 쌓이지 않게).
  /// [_img]: 마지막으로 그리라고 한 것, [_shownImg]: 마지막으로 디코드된 것(gapless 로 보이는 것).
  ImageProvider<Object>? _img;
  ImageProvider<Object>? _shownImg;
  int _imgId = 0;
  int _imgW = 0;
  ImageStream? _imgStream;
  ImageStreamListener? _imgListener;

  /// [f] 를 [cw] 너비로 디코드할 그림. 디코드되면 그 프레임을 ack 하고 앞 그림을 캐시에서 뺀다.
  ImageProvider<Object> _imageFor(BuildContext context, TalkBrowserFrame f, int cw) {
    final cur = _img;
    if (cur != null && _imgId == f.frameId && _imgW == cw) return cur;
    // 아직 디코드되지 않은 앞 그림은 보인 적이 없다: 바로 뺀다.
    if (cur != null && !identical(cur, _shownImg)) unawaited(cur.evict());
    final next = ResizeImage.resizeIfNeeded(cw, null, MemoryImage(f.jpeg));
    final id = f.frameId;
    _unlisten();
    final stream = next.resolve(createLocalImageConfiguration(context));
    void settle({required bool ok}) {
      if (!identical(_imgStream, stream)) return;
      _unlisten();
      if (ok) {
        final old = _shownImg;
        _shownImg = next;
        if (old != null) unawaited(old.evict());
        _shown(id);
      } else {
        unawaited(next.evict());
      }
    }

    final l = ImageStreamListener((_, _) => settle(ok: true), onError: (_, _) => settle(ok: false));
    _imgStream = stream;
    _imgListener = l;
    _img = next;
    _imgId = id;
    _imgW = cw;
    stream.addListener(l);
    return next;
  }

  void _unlisten() {
    final s = _imgStream;
    final l = _imgListener;
    _imgStream = null;
    _imgListener = null;
    if (s != null && l != null) s.removeListener(l);
  }

  void _dropImage() {
    _unlisten();
    for (final i in {?_img, ?_shownImg}) {
      unawaited(i.evict());
    }
    _img = null;
    _shownImg = null;
    _imgId = 0;
    _imgW = 0;
  }

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    final view = talk.browserView;
    final mine = view != null && view.agentId == widget.agentId ? view : null;
    final state = talk.browserState(widget.agentId);
    final mode = state?.mode ?? TalkBrowserMode.off;
    final frame = mine?.frame;
    final error = _openError ?? mine?.error;
    final now = widget.clock();
    final actAt = mine?.actionAt;
    final action = actAt != null && now - actAt < kBrowserActionShown ? mine?.action : null;
    if (action != null && _overlay == null) {
      _overlay = Timer(kBrowserActionShown - (now - actAt!), () {
        _overlay = null;
        if (mounted) setState(() {});
      });
    }
    final h = MediaQuery.sizeOf(context).height;
    final keyboard = MediaQuery.viewInsetsOf(context).bottom;
    final controlling = mine != null && identical(mine, _mine) && mine.controlling;
    final canControl =
        talk.browserControlVisible &&
        mine != null &&
        identical(mine, _mine) &&
        mine.opened &&
        error == null &&
        !(mine.stale) &&
        mode != TalkBrowserMode.off &&
        frame != null;
    return ConstrainedBox(
      key: const ValueKey('talk-browser-sheet'),
      constraints: BoxConstraints(maxHeight: math.max(240, h * 0.85 - keyboard)),
      child: Padding(
        padding: EdgeInsets.fromLTRB(Space.x4, 0, Space.x4, Space.x4 + keyboard),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                TalkAvatar(participant: talk.participant(widget.agentId), talk: talk, size: 28),
                const SizedBox(width: Space.x2),
                Expanded(
                  child: Text(
                    '${_agentName(talk, widget.agentId)} · ${talkBrowserModeLabel(mode)}',
                    key: const ValueKey('talk-browser-title'),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: theme.textTheme.titleSmall,
                  ),
                ),
                if (frame?.masked ?? false)
                  const Padding(
                    padding: EdgeInsets.only(left: Space.x2),
                    child: Tag('일부 가림', key: ValueKey('talk-browser-masked'), tone: Tone.warn),
                  ),
                Padding(
                  padding: const EdgeInsets.only(left: Space.x2),
                  child: controlling
                      ? const Tag(
                          '조작 중',
                          key: ValueKey('talk-browser-controlling'),
                          tone: Tone.accent,
                        )
                      : const Tag('보기만'),
                ),
              ],
            ),
            if (state?.origin != null || state?.title != null) ...[
              const SizedBox(height: Space.x1),
              Text(
                [
                  if (state?.origin case final o?) serverToken(o, maxChars: 60),
                  if (state?.title case final t?) serverToken(t, maxChars: 80),
                ].join(' · '),
                key: const ValueKey('talk-browser-origin'),
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: theme.textTheme.bodySmall?.copyWith(color: p.textMuted),
              ),
            ],
            const SizedBox(height: Space.x3),
            Flexible(
              child: _frameArea(
                context,
                p,
                theme,
                mode,
                frame,
                action,
                error,
                mine?.stale ?? false,
                controlling,
              ),
            ),
            if (talk.browserControlVisible && mine != null && identical(mine, _mine))
              _controlBar(context, p, theme, mine, canControl: canControl),
          ],
        ),
      ),
    );
  }

  /// "조작하기" 버튼, 또는 조작 중의 글 칸·키·끝내기.
  Widget _controlBar(
    BuildContext context,
    AppPalette p,
    ThemeData theme,
    TalkBrowserView v, {
    required bool canControl,
  }) {
    final note = v.controlError != null
        ? talkErrorLabel(v.controlError!)
        : v.controlEnded != null && !v.controlling
        ? talkBrowserControlEndLabel(v.controlEnded!)
        : null;
    final noteText = note == null
        ? null
        : Padding(
            padding: const EdgeInsets.only(top: Space.x2),
            child: Text(
              note,
              key: const ValueKey('talk-browser-control-note'),
              style: theme.textTheme.bodySmall?.copyWith(
                color: v.controlError != null ? p.danger : p.textMuted,
              ),
            ),
          );
    if (!v.controlling) {
      return Padding(
        padding: const EdgeInsets.only(top: Space.x3),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          mainAxisSize: MainAxisSize.min,
          children: [
            OutlinedButton.icon(
              key: const ValueKey('talk-browser-control-start'),
              onPressed: canControl && !v.controlStarting ? _startControl : null,
              icon: v.controlStarting
                  ? const SizedBox(
                      width: 16,
                      height: 16,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Icon(Icons.touch_app_outlined, size: 18),
              label: Text(v.controlStarting ? '여는 중…' : '조작하기'),
            ),
            ?noteText,
          ],
        ),
      );
    }
    Widget key(BrowserControlKey k, IconData icon, String label) => ActionChip(
      key: ValueKey('talk-browser-key-${k.wire}'),
      avatar: Icon(icon, size: 16),
      label: Text(label),
      visualDensity: VisualDensity.compact,
      onPressed: () => talk.browserPressKey(k),
    );
    return Padding(
      padding: const EdgeInsets.only(top: Space.x3),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        mainAxisSize: MainAxisSize.min,
        children: [
          Row(
            children: [
              Expanded(
                child: TextField(
                  key: const ValueKey('talk-browser-text'),
                  controller: _text,
                  focusNode: _textFocus,
                  autocorrect: false,
                  enableSuggestions: false,
                  smartDashesType: SmartDashesType.disabled,
                  smartQuotesType: SmartQuotesType.disabled,
                  textInputAction: TextInputAction.send,
                  maxLength: BrowserLimits.maxControlTextChars,
                  decoration: const InputDecoration(
                    hintText: '누른 칸에 넣을 글',
                    isDense: true,
                    counterText: '',
                  ),
                  onSubmitted: (_) => _sendText(keepFocus: true),
                ),
              ),
              const SizedBox(width: Space.x2),
              IconButton.filledTonal(
                key: const ValueKey('talk-browser-text-send'),
                tooltip: '보내기',
                icon: const Icon(Icons.arrow_upward, size: 20),
                onPressed: _sendText,
              ),
            ],
          ),
          const SizedBox(height: Space.x2),
          Row(
            children: [
              Expanded(
                child: Wrap(
                  spacing: Space.x2,
                  runSpacing: Space.x1,
                  children: [
                    key(BrowserControlKey.enter, Icons.keyboard_return, '엔터'),
                    key(BrowserControlKey.backspace, Icons.backspace_outlined, '지우기'),
                    key(BrowserControlKey.tab, Icons.keyboard_tab, '탭'),
                  ],
                ),
              ),
              FilledButton.tonal(
                key: const ValueKey('talk-browser-control-end'),
                onPressed: _endControl,
                child: const Text('끝내기'),
              ),
            ],
          ),
          ?noteText,
        ],
      ),
    );
  }

  void _startControl() {
    try {
      talk.startBrowserControl();
    } on Object {
      ScaffoldMessenger.maybeOf(context)
          ?.showSnackBar(const SnackBar(content: Text('지금은 조작할 수 없습니다')));
    }
  }

  void _endControl() {
    _dropTyping();
    talk.endBrowserControl();
  }

  void _sendText({bool keepFocus = false}) {
    final t = _text.text;
    if (t.isEmpty) return;
    try {
      talk.browserTypeText(t);
    } on ArgumentError {
      ScaffoldMessenger.maybeOf(context)
          ?.showSnackBar(const SnackBar(content: Text('줄바꿈 없이 1000자까지 보낼 수 있습니다')));
      return;
    }
    _text.clear();
    if (keepFocus) _textFocus.requestFocus();
  }

  /// [pos] 를 그림 크기 [size] 의 비율(0..1)로.
  static (double, double) _frac(Offset pos, Size size) =>
      ((pos.dx / size.width).clamp(0.0, 1.0), (pos.dy / size.height).clamp(0.0, 1.0));

  void _dragStart(Offset pos, Size size) {
    _flushScroll();
    final (x, y) = _frac(pos, size);
    _scrollX = x;
    _scrollY = y;
  }

  /// 손가락이 움직인 만큼 반대로 스크롤(내용이 손가락을 따라온다).
  void _dragUpdate(Offset delta, Size size) {
    _scrollDx -= delta.dx / size.width;
    _scrollDy -= delta.dy / size.height;
    _scrollTimer ??= Timer(_scrollEvery, _flushScroll);
  }

  void _flushScroll() {
    _scrollTimer?.cancel();
    _scrollTimer = null;
    final dx = _scrollDx.clamp(-5.0, 5.0), dy = _scrollDy.clamp(-5.0, 5.0);
    _scrollDx = 0;
    _scrollDy = 0;
    if (!mounted || (dx.abs() < 0.002 && dy.abs() < 0.002)) return;
    talk.browserScroll(_scrollX, _scrollY, dx, dy);
  }

  Widget _frameArea(
    BuildContext context,
    AppPalette p,
    ThemeData theme,
    TalkBrowserMode mode,
    TalkBrowserFrame? frame,
    TalkBrowserAction? action,
    String? error,
    bool stale,
    bool controlling,
  ) {
    Widget placeholder(String text, {bool spin = false, Key? key}) => Container(
      key: key,
      height: 220,
      decoration: BoxDecoration(
        color: p.surfaceAlt,
        borderRadius: BorderRadius.circular(Radii.control),
        border: Border.all(color: p.border),
      ),
      alignment: Alignment.center,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          if (spin)
            SizedBox(
              width: 18,
              height: 18,
              child: CircularProgressIndicator(strokeWidth: 2, color: p.textMuted),
            ),
          if (spin) const SizedBox(height: Space.x2),
          Text(text, style: theme.textTheme.bodyMedium?.copyWith(color: p.textMuted)),
        ],
      ),
    );
    // 보이지 않는 그림은 쥐고 있지 않는다.
    if (frame == null || error != null || stale || mode == TalkBrowserMode.off) _dropImage();
    if (error != null) {
      return placeholder(
        error == 'open' ? '지금은 볼 수 없습니다' : talkErrorLabel(error),
        key: const ValueKey('talk-browser-error'),
      );
    }
    if (stale) {
      return placeholder('연결 끊김', key: const ValueKey('talk-browser-stale'));
    }
    if (mode == TalkBrowserMode.off) {
      return placeholder('브라우저 닫힘', key: const ValueKey('talk-browser-off'));
    }
    if (frame == null) {
      return placeholder(
        mode == TalkBrowserMode.loading ? '페이지 여는 중…' : '화면 기다리는 중…',
        spin: true,
        key: const ValueKey('talk-browser-waiting'),
      );
    }
    return LayoutBuilder(
      builder: (context, box) {
        final ratio = frame.width / frame.height;
        final maxW = box.maxWidth;
        final maxH = box.maxHeight.isFinite ? box.maxHeight : maxW / ratio;
        final w = math.min(maxW, maxH * ratio);
        final dpr = MediaQuery.devicePixelRatioOf(context);
        final size = Size(w, w / ratio);
        Widget picture = Stack(
          fit: StackFit.expand,
          children: [
            Image(
              key: const ValueKey('talk-browser-frame'),
              image: _imageFor(
                context,
                frame,
                math.max(1, math.min(frame.width, (w * dpr).round())),
              ),
              gaplessPlayback: true,
              fit: BoxFit.fill,
              filterQuality: FilterQuality.medium,
              excludeFromSemantics: true,
              errorBuilder: (context, _, _) => ColoredBox(color: p.surfaceAlt),
            ),
            if (action != null)
              _ActionOverlay(
                key: const ValueKey('talk-browser-action'),
                action: action,
                frameW: frame.width,
                frameH: frame.height,
              ),
            if (mode == TalkBrowserMode.loading)
              const Align(
                alignment: Alignment.topCenter,
                child: LinearProgressIndicator(minHeight: 2),
              ),
          ],
        );
        if (controlling) {
          // 누르기 = 클릭, 끌기 = 스크롤. 시트를 끌어 닫는 몸짓보다 먼저 받는다.
          picture = GestureDetector(
            key: const ValueKey('talk-browser-touch'),
            behavior: HitTestBehavior.opaque,
            onTapUp: (d) {
              final (x, y) = _frac(d.localPosition, size);
              talk.browserTap(x, y);
            },
            onVerticalDragStart: (d) => _dragStart(d.localPosition, size),
            onVerticalDragUpdate: (d) => _dragUpdate(d.delta, size),
            onVerticalDragEnd: (_) => _flushScroll(),
            onHorizontalDragStart: (d) => _dragStart(d.localPosition, size),
            onHorizontalDragUpdate: (d) => _dragUpdate(d.delta, size),
            onHorizontalDragEnd: (_) => _flushScroll(),
            child: picture,
          );
        }
        return Center(
          child: DecoratedBox(
            position: DecorationPosition.foreground,
            decoration: BoxDecoration(
              borderRadius: BorderRadius.circular(Radii.control),
              border: controlling ? Border.all(color: p.accent, width: 2) : null,
            ),
            child: ClipRRect(
              borderRadius: BorderRadius.circular(Radii.control),
              child: SizedBox(width: size.width, height: size.height, child: picture),
            ),
          ),
        );
      },
    );
  }
}

/// 에이전트의 마지막 동작: 누른 자리 고리, 입력한 글(아래쪽 작은 칸).
class _ActionOverlay extends StatelessWidget {
  const _ActionOverlay({
    super.key,
    required this.action,
    required this.frameW,
    required this.frameH,
  });

  final TalkBrowserAction action;
  final int frameW;
  final int frameH;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    final x = action.x, y = action.y;
    final label = switch (action.kind) {
      TalkBrowserActionKind.type => action.text == null ? '입력' : '입력: ${serverToken(action.text!)}',
      TalkBrowserActionKind.key => action.text == null ? '키' : '키: ${serverToken(action.text!)}',
      TalkBrowserActionKind.fill => '저장된 로그인 입력',
      TalkBrowserActionKind.scroll => '스크롤',
      TalkBrowserActionKind.navigate => '페이지 이동',
      TalkBrowserActionKind.click => null,
    };
    return IgnorePointer(
      child: LayoutBuilder(
        builder: (context, box) => Stack(
          children: [
            if (x != null && y != null)
              Positioned(
                left: x / frameW * box.maxWidth - 14,
                top: y / frameH * box.maxHeight - 14,
                child: Container(
                  key: const ValueKey('talk-browser-click'),
                  width: 28,
                  height: 28,
                  decoration: BoxDecoration(
                    shape: BoxShape.circle,
                    border: Border.all(color: p.accent, width: 2),
                    color: p.soft(p.accent),
                  ),
                ),
              ),
            if (label != null)
              Positioned(
                left: Space.x2,
                right: Space.x2,
                bottom: Space.x2,
                child: Align(
                  alignment: Alignment.bottomLeft,
                  child: Container(
                    padding: const EdgeInsets.symmetric(horizontal: Space.x2, vertical: 4),
                    decoration: BoxDecoration(
                      color: p.surface.withValues(alpha: 0.92),
                      borderRadius: BorderRadius.circular(6),
                      border: Border.all(color: p.border),
                    ),
                    child: Text(
                      label,
                      key: const ValueKey('talk-browser-action-text'),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: theme.textTheme.labelSmall?.copyWith(color: p.text),
                    ),
                  ),
                ),
              ),
          ],
        ),
      ),
    );
  }
}

// ---------------------------------------------------------------- 저장된 로그인 요청 카드

/// 늘 보이는 안내.
const String talkBrowserCredNote = '아이디·비밀번호는 이 휴대폰에 오지 않습니다 · 승인하면 Bridge가 이 사이트에만 입력합니다';

/// 주소 하나: Unicode 형식(다를 때)과 실제 주소(punycode). 다르면 경고 색.
class _OriginLine extends StatelessWidget {
  const _OriginLine(this.origin, {super.key});
  final BrowserShownOrigin origin;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    final mono = AppFonts.monoStyle(fontSize: 13, color: p.text, height: 1.4);
    final u = origin.unicode;
    return Padding(
      padding: const EdgeInsets.only(top: 2),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (u != null) PlainRemoteText(u, style: mono),
          PlainRemoteText(
            origin.ascii,
            style: u == null ? mono : mono.copyWith(color: p.textMuted, fontSize: 12),
          ),
          if (u != null)
            Text(
              '국제 도메인: 실제 주소는 아래 영문 주소입니다',
              style: theme.textTheme.bodySmall?.copyWith(color: p.warn),
            ),
        ],
      ),
    );
  }
}

/// 저장된 로그인 사용 요청 카드. 기간을 고르고 승인하면 [onApprove], 거절하면 [onReject].
class TalkBrowserCredCard extends StatefulWidget {
  const TalkBrowserCredCard({
    super.key,
    required this.item,
    required this.talk,
    required this.enabled,
    required this.onApprove,
    required this.onReject,
    required this.onOpenSign,
    required this.onDismiss,
  });

  final TalkBrowserCredItem item;
  final AiTalkController talk;
  final bool enabled;
  final void Function(BrowserRememberScope scope) onApprove;
  final VoidCallback onReject;
  final VoidCallback onOpenSign;
  final VoidCallback onDismiss;

  @override
  State<TalkBrowserCredCard> createState() => _TalkBrowserCredCardState();
}

class _TalkBrowserCredCardState extends State<TalkBrowserCredCard> {
  /// 고른 기간(처음은 가장 짧은 것).
  BrowserRememberScope? _scope;

  @override
  Widget build(BuildContext context) {
    final item = widget.item;
    final r = item.request;
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    final flow = item.flow;
    final flowLabel = talkSignFlowLabel(flow);
    final busy = (flow?.stage.inProgress ?? false) || item.pendingAction != null;
    final scope = _scope != null && r.scopes.contains(_scope) ? _scope! : r.scopes.first;
    final tag = switch (item.state) {
      TalkBrowserCredState.pending => const Tag('승인 대기', tone: Tone.warn),
      TalkBrowserCredState.approved => const Tag('승인함', tone: Tone.accent),
      TalkBrowserCredState.rejected => const Tag('거절함'),
      TalkBrowserCredState.cancelled => const Tag('취소됨'),
    };
    return SurfaceCard(
      key: ValueKey('talk-browser-cred-${r.requestId}'),
      padding: const EdgeInsets.all(Space.x3),
      borderColor: item.awaiting ? p.softBorder(p.accent) : null,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              Icon(Icons.key_outlined, size: 18, color: p.accent),
              const SizedBox(width: Space.x2),
              Expanded(child: Text('저장된 로그인 사용 요청', style: theme.textTheme.titleSmall)),
              tag,
              if (!item.awaiting && !busy)
                IconButton(
                  key: ValueKey('talk-browser-cred-dismiss-${r.requestId}'),
                  visualDensity: VisualDensity.compact,
                  tooltip: '닫기',
                  icon: const Icon(Icons.close, size: 18),
                  onPressed: widget.onDismiss,
                ),
            ],
          ),
          const SizedBox(height: Space.x2),
          Row(
            children: [
              TalkAvatar(
                participant: widget.talk.participant(r.agentId),
                talk: widget.talk,
                size: 24,
              ),
              const SizedBox(width: Space.x2),
              Flexible(
                child: Text(
                  '${_agentName(widget.talk, r.agentId, r.handle)} · @${serverToken(r.handle, maxChars: 40)}',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: theme.textTheme.labelMedium?.copyWith(color: p.text),
                ),
              ),
            ],
          ),
          const SizedBox(height: Space.x2),
          PlainRemoteText(
            r.label,
            key: const ValueKey('talk-browser-cred-label'),
            style: theme.textTheme.bodyLarge?.copyWith(fontWeight: FontWeight.w600),
          ),
          for (final (i, o) in r.origins.indexed)
            _OriginLine(o, key: ValueKey('talk-browser-cred-origin-$i')),
          const SizedBox(height: Space.x2),
          Text(
            talkBrowserCredNote,
            key: const ValueKey('talk-browser-cred-note'),
            style: theme.textTheme.bodySmall?.copyWith(color: p.textMuted),
          ),
          if (flowLabel != null)
            Padding(
              padding: const EdgeInsets.only(top: Space.x1),
              child: Text(
                flowLabel,
                key: const ValueKey('talk-browser-cred-flow'),
                style: theme.textTheme.bodySmall?.copyWith(
                  color:
                      flow?.stage == TalkSignStage.refused ||
                          flow?.stage == TalkSignStage.signFailed
                      ? p.danger
                      : p.textMuted,
                ),
              ),
            ),
          if (item.actionError != null && flow?.error != item.actionError)
            Padding(
              padding: const EdgeInsets.only(top: Space.x1),
              child: Text(
                talkErrorLabel(item.actionError!),
                style: theme.textTheme.bodySmall?.copyWith(color: p.danger),
              ),
            ),
          if (item.awaiting) ...[
            const SizedBox(height: Space.x2),
            Text('기억할 기간', style: theme.textTheme.labelMedium),
            const SizedBox(height: Space.x1),
            Wrap(
              spacing: Space.x2,
              runSpacing: Space.x1,
              children: [
                for (final s in r.scopes)
                  ChoiceChip(
                    key: ValueKey('talk-browser-cred-scope-${s.wire}'),
                    label: Text(talkBrowserScopeLabel(s)),
                    selected: s == scope,
                    onSelected: busy ? null : (_) => setState(() => _scope = s),
                  ),
              ],
            ),
            const SizedBox(height: Space.x2),
            if (flow?.stage == TalkSignStage.challenged)
              FilledButton.icon(
                key: const ValueKey('talk-browser-cred-open-sign'),
                onPressed: widget.enabled ? widget.onOpenSign : null,
                icon: const Icon(Icons.fingerprint),
                label: const Text('서명 확인'),
              )
            else
              Row(
                children: [
                  Expanded(
                    child: OutlinedButton(
                      key: const ValueKey('talk-browser-cred-reject'),
                      onPressed: widget.enabled && !busy ? widget.onReject : null,
                      child: const Text('거절'),
                    ),
                  ),
                  const SizedBox(width: Space.x2),
                  Expanded(
                    child: FilledButton(
                      key: const ValueKey('talk-browser-cred-approve'),
                      onPressed: widget.enabled && !busy ? () => widget.onApprove(scope) : null,
                      child: Text('승인 (${talkBrowserScopeLabel(scope)})'),
                    ),
                  ),
                ],
              ),
          ],
        ],
      ),
    );
  }
}

// ---------------------------------------------------------------- 기억한 승인

/// 기억한 승인 목록 시트. 열 때 목록을 요청한다.
Future<void> showTalkBrowserApprovalsSheet(
  BuildContext context, {
  required AiTalkController talk,
  required Listenable changes,
  required bool Function() enabled,
}) {
  try {
    talk.requestBrowserApprovals();
  } on Object {
    // 연결 끊김 등: 시트가 안내한다.
  }
  return showModalBottomSheet<void>(
    context: context,
    isScrollControlled: true,
    useSafeArea: true,
    showDragHandle: true,
    builder: (_) => ListenableBuilder(
      listenable: changes,
      builder: (context, _) => TalkBrowserApprovalsSheet(talk: talk, enabled: enabled()),
    ),
  );
}

class TalkBrowserApprovalsSheet extends StatelessWidget {
  const TalkBrowserApprovalsSheet({super.key, required this.talk, required this.enabled});

  final AiTalkController talk;
  final bool enabled;

  Future<void> _revoke(BuildContext context, TalkBrowserApproval a) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (c) => AlertDialog(
        title: const Text('승인을 지울까요?'),
        content: const Text('다음에 이 사이트에 로그인할 때 다시 승인을 묻습니다.'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('취소')),
          FilledButton(
            key: const ValueKey('talk-browser-revoke-confirm'),
            onPressed: () => Navigator.pop(c, true),
            child: const Text('지우기'),
          ),
        ],
      ),
    );
    if (ok != true) return;
    try {
      talk.revokeBrowserApproval(a.approvalId);
    } on Object {
      if (context.mounted) {
        ScaffoldMessenger.maybeOf(context)
            ?.showSnackBar(const SnackBar(content: Text('지금은 할 수 없습니다')));
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    final list = talk.browserApprovals;
    final err = talk.browserApprovalsError;
    String expiry(TalkBrowserApproval a) {
      if (a.session) return '이번 실행만';
      final d = DateTime.fromMillisecondsSinceEpoch(a.expiresAtMs).toLocal();
      String two(int n) => n.toString().padLeft(2, '0');
      return '${d.year}.${two(d.month)}.${two(d.day)} ${two(d.hour)}:${two(d.minute)}까지';
    }

    return Padding(
      key: const ValueKey('talk-browser-approvals'),
      padding: const EdgeInsets.fromLTRB(Space.x4, 0, Space.x4, Space.x4),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text('저장된 로그인 승인', style: theme.textTheme.titleMedium),
          const SizedBox(height: Space.x1),
          Text(
            '에이전트가 저장된 로그인을 쓰도록 기억한 승인입니다. 지우면 다음에 다시 묻습니다.',
            style: theme.textTheme.bodySmall?.copyWith(color: p.textMuted),
          ),
          const SizedBox(height: Space.x3),
          if (err != null)
            Text(talkErrorLabel(err), style: theme.textTheme.bodyMedium?.copyWith(color: p.danger))
          else if (list == null)
            const Center(
              child: Padding(
                padding: EdgeInsets.all(Space.x4),
                child: SizedBox(
                  width: 18,
                  height: 18,
                  child: CircularProgressIndicator(strokeWidth: 2),
                ),
              ),
            )
          else if (list.isEmpty)
            Text(
              '기억한 승인이 없습니다',
              key: const ValueKey('talk-browser-approvals-empty'),
              style: theme.textTheme.bodyMedium?.copyWith(color: p.textMuted),
            )
          else
            Flexible(
              child: ListView(
                shrinkWrap: true,
                children: [
                  for (final a in list)
                    ListTile(
                      key: ValueKey('talk-browser-approval-${a.approvalId}'),
                      contentPadding: EdgeInsets.zero,
                      leading: Icon(Icons.key_outlined, color: p.accent),
                      title: PlainRemoteText(a.label.isEmpty ? '(지워진 사이트)' : a.label),
                      subtitle: Text(
                        '${_agentName(talk, a.agentId)} · ${expiry(a)}',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                      trailing: TextButton(
                        key: ValueKey('talk-browser-revoke-${a.approvalId}'),
                        onPressed: enabled && !talk.browserApprovalsLoading
                            ? () => unawaited(_revoke(context, a))
                            : null,
                        child: const Text('지우기'),
                      ),
                    ),
                ],
              ),
            ),
        ],
      ),
    );
  }
}
