/// 로그 패널 (요청서 §6 "실시간 로그", 설계 §5.1 `log_panel`).
///
/// - 받은 줄만 보여 준다(저장소가 방마다 5,000줄로 제한, 화면은 그중 [maxShown]줄). tail 과
///   실시간 로그(`<파일> 실시간 로그 보여줘`)의 줄이 함께 쌓인다.
/// - 검색·필터는 **받은 줄에만** 적용한다(서버 재조회 없음).
/// - "표시 일시정지"는 화면만 멈춘다(받기는 계속). "구독 중지"(`log.stop`)는 Bridge 가 읽기를
///   멈춘다. 둘은 다르다.
/// - 구독 상태(받는 중·중지됨과 이유·연결 끊김), 파일 회전·잘림, 누락 구간(`stream.gap`)을
///   보여 준다.
/// - 줄마다 화면 읽기 알림을 내지 않는다(liveRegion 없음).
/// - 줄마다 이 휴대폰이 **받은** 시각을 보인다(서버 시각이 아니다, 끌 수 있다).
/// - 자동 스크롤: 새 줄이 오면 맨 아래로 따라간다. 위로 끌면 꺼지고, 끝까지 내리거나 켜면 다시
///   따라간다. 표시 일시정지 중에는 움직이지 않는다.
library;

import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart' show ScrollDirection;

import '../../protocol/rooms.dart';
import '../../session/room_models.dart';
import '../privacy.dart';
import '../room_text.dart';
import '../theme.dart';
import 'safe_cli_text.dart';
import 'ui_kit.dart';

/// `log.state.reason` 문구.
String logStopReasonLabel(String? reason) => switch (reason) {
  'stopped' => '구독을 중지했습니다',
  'max_duration' => '최대 30분이 지나 끝났습니다',
  'failed' => '로그를 읽지 못해 끝났습니다',
  'rotation_limit' => '파일 교체가 너무 잦아 끝났습니다',
  null => '끝났습니다',
  final r => switch (EndReason.byWire[r]) {
    final e? => endReasonLabel(e),
    null => '끝났습니다',
  },
};

/// 받은 시각 표시(이 휴대폰의 현지 시각, `HH:mm:ss`).
String formatLogTime(DateTime t) {
  String two(int v) => v.toString().padLeft(2, '0');
  final l = t.toLocal();
  return '${two(l.hour)}:${two(l.minute)}:${two(l.second)}';
}

class LogPanel extends StatefulWidget {
  const LogPanel({
    super.key,
    required this.room,
    this.onStop,
    this.maxShown = 1000,
  });

  final RoomView room;

  /// "구독 중지" (`log.stop`). null 이면 버튼이 비활성이다.
  final VoidCallback? onStop;
  final int maxShown;

  @override
  State<LogPanel> createState() => _LogPanelState();
}

class _LogPanelState extends State<LogPanel> {
  final _filter = TextEditingController();
  final _scroll = ScrollController();

  /// 표시 일시정지 때 찍어 둔 줄과 받은 시각.
  List<(String, DateTime?)>? _paused;

  /// 일시정지한 때의 [RoomView.logLinesReceived]. 줄 목록이 상한에 차서 길이가 그대로여도 새
  /// 줄을 센다.
  int _receivedAtPause = 0;

  /// 새 줄이 오면 맨 아래로 따라간다. 사용자가 위로 스크롤하면 꺼진다.
  bool _autoScroll = true;
  bool _showTime = true;

  AppLock? _lock;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final lock = AppLockScope.maybeOf(context);
    if (!identical(lock, _lock)) {
      _lock?.removeListener(_onLock);
      _lock = lock?..addListener(_onLock);
    }
  }

  /// 잠기면 일시정지 때 찍어 둔 줄과 받은 시각을 버린다(저장소가 지운 로그가 화면에 남지 않게).
  void _onLock() {
    if ((_lock?.locked ?? false) && _paused != null) setState(() => _paused = null);
  }

  @override
  void dispose() {
    _lock?.removeListener(_onLock);
    _filter.dispose();
    _scroll.dispose();
    super.dispose();
  }

  List<(String, DateTime?)> _entries() {
    final r = widget.room;
    return [for (var i = 0; i < r.logLines.length; i++) (r.logLines[i], r.logTimeAt(i))];
  }

  /// 지연 목록의 `maxScrollExtent` 는 추정값이라(줄 높이가 제각각이다) 한 번의 이동으로는 끝에
  /// 닿지 않을 수 있다. 다음 프레임에 다시 확인해, 끝에 닿을 때까지 따라간다.
  void _toBottom() {
    if (!mounted || !_scroll.hasClients) return;
    final position = _scroll.position;
    if ((position.maxScrollExtent - position.pixels).abs() < 0.5) return;
    _scroll.jumpTo(position.maxScrollExtent);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (_autoScroll) _toBottom();
    });
  }

  void _setAutoScroll(bool on) {
    setState(() => _autoScroll = on);
    if (on) WidgetsBinding.instance.addPostFrameCallback((_) => _toBottom());
  }

  bool _onUserScroll(UserScrollNotification n) {
    // 위로 끌면(앞쪽으로) 따라가기를 멈춘다. 끝까지 내리면 다시 따라간다.
    if (n.direction == ScrollDirection.forward && _autoScroll) {
      setState(() => _autoScroll = false);
    } else if (n.direction == ScrollDirection.idle &&
        !_autoScroll &&
        n.metrics.extentAfter < 1) {
      setState(() => _autoScroll = true);
    }
    return false;
  }

  List<String> _gaps() => [
    for (final g in widget.room.logGaps)
      '순번 ${g.fromSeq}–${g.toSeq}'
          '${g.droppedBytes > 0 ? ' (${formatBytes(g.droppedBytes)})' : ''}',
    for (final e in widget.room.timeline)
      if (e is NoticeEntry && e.code == 'stream.gap' && e.detail != null)
        '순번 ${e.detail!}',
  ];

  String _followText(LogFollowView? f) {
    if (f == null) {
      return '실시간 로그를 받고 있지 않습니다. "<파일> 실시간 로그 보여줘"로 시작합니다.';
    }
    final marks = [
      if (f.rotations > 0) '파일 교체 ${f.rotations}회',
      if (f.truncations > 0) '파일 잘림 ${f.truncations}회',
    ].join(' · ');
    final tail = marks.isEmpty ? '' : ' · $marks';
    if (!f.active) return '실시간 로그 중지됨: ${logStopReasonLabel(f.stopReason)}$tail';
    if (f.linkLost) {
      return '연결이 끊겨 받기 상태를 모릅니다. 다시 연결하면 이어서 받습니다$tail';
    }
    return '실시간 로그 받는 중 (1초마다, 최대 30분)$tail';
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final p = AppPalette.of(context);
    final paused = _paused;
    final source = paused ?? _entries();
    final q = _filter.text.toLowerCase();
    final matched = q.isEmpty
        ? source
        : [for (final l in source) if (l.$1.toLowerCase().contains(q)) l];
    final shown = matched.length > widget.maxShown
        ? matched.sublist(matched.length - widget.maxShown)
        : matched;
    final newSincePause = paused == null
        ? 0
        : (widget.room.logLinesReceived - _receivedAtPause).clamp(0, 1 << 30);
    final gaps = _gaps();
    final follow = widget.room.follow;
    final canStop = follow != null && follow.active && widget.onStop != null;
    final receiving = follow != null && follow.active && !follow.linkLost;
    if (_autoScroll && paused == null) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted && _autoScroll) _toBottom();
      });
    }
    final mono = AppFonts.monoStyle(fontSize: 12, color: p.text, height: 1.45);
    final timeStyle = AppFonts.monoStyle(fontSize: 11, color: p.textMuted, height: 1.6);

    Widget strip(Key? key, String text, Tone tone) => NoticeBanner(
      key: key,
      tone: tone,
      text: text,
      margin: const EdgeInsets.fromLTRB(Space.x3, Space.x2, Space.x3, 0),
    );

    return Column(
      key: const ValueKey('log-panel'),
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        NoticeBanner(
          key: const ValueKey('log-follow-state'),
          tone: receiving ? Tone.accent : (follow?.linkLost ?? false ? Tone.warn : Tone.neutral),
          icon: receiving ? Icons.sensors : Icons.sensors_off_outlined,
          text: _followText(follow),
        ),
        Padding(
          padding: const EdgeInsets.fromLTRB(Space.x3, Space.x3, Space.x3, 0),
          child: TextField(
            key: const ValueKey('log-filter'),
            controller: _filter,
            onChanged: (_) => setState(() {}),
            autocorrect: false,
            enableSuggestions: false,
            decoration: const InputDecoration(
              isDense: true,
              prefixIcon: Icon(Icons.filter_list, size: 20),
              hintText: '받은 줄에서 검색·필터',
            ),
          ),
        ),
        Padding(
          padding: const EdgeInsets.fromLTRB(Space.x3, Space.x2, Space.x3, 0),
          child: Wrap(
            spacing: Space.x2,
            runSpacing: Space.x2,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              OutlinedButton.icon(
                key: const ValueKey('log-pause'),
                style: OutlinedButton.styleFrom(minimumSize: const Size(0, 40)),
                icon: Icon(paused == null ? Icons.pause : Icons.play_arrow, size: 18),
                label: Text(paused == null ? '표시 일시정지' : '표시 재개'),
                onPressed: () => setState(() {
                  _paused = _paused == null ? _entries() : null;
                  _receivedAtPause = widget.room.logLinesReceived;
                }),
              ),
              Tooltip(
                message: '서버에서 받기를 멈춥니다 (표시 일시정지와 다름)',
                child: OutlinedButton(
                  key: const ValueKey('log-stop'),
                  style: OutlinedButton.styleFrom(
                    minimumSize: const Size(0, 40),
                    foregroundColor: p.danger,
                  ),
                  onPressed: canStop ? widget.onStop : null,
                  child: const Text('구독 중지'),
                ),
              ),
              FilterChip(
                key: const ValueKey('log-autoscroll'),
                label: const Text('자동 스크롤'),
                tooltip: '새 줄이 오면 맨 아래로 따라갑니다',
                selected: _autoScroll,
                onSelected: _setAutoScroll,
              ),
              FilterChip(
                key: const ValueKey('log-show-time'),
                label: const Text('받은 시각'),
                tooltip: '줄마다 이 휴대폰이 받은 시각을 보입니다 (서버 시각 아님)',
                selected: _showTime,
                onSelected: (v) => setState(() => _showTime = v),
              ),
              Text(
                '${shown.length}/${source.length}줄'
                '${paused == null ? '' : ' · 일시정지 중 새 줄 $newSincePause개 (받기는 계속됨)'}',
                style: theme.textTheme.bodySmall,
              ),
            ],
          ),
        ),
        if (widget.room.logLinesDroppedWhileLocked > 0)
          strip(
            const ValueKey('log-dropped-locked'),
            '화면이 잠긴 동안 받은 ${widget.room.logLinesDroppedWhileLocked}줄은 표시하지 않습니다',
            Tone.neutral,
          ),
        if (widget.room.logCutBytes > 0)
          strip(
            const ValueKey('log-cut-bytes'),
            '한 줄 상한(16 KiB)을 넘어 잘린 부분 ${formatBytes(widget.room.logCutBytes)}은 받지 못했습니다',
            Tone.warn,
          ),
        for (final g in gaps) strip(null, '누락 구간: $g', Tone.danger),
        if (widget.room.logGapsDropped > 0)
          strip(
            const ValueKey('log-gaps-more'),
            '누락 구간 ${widget.room.logGapsDropped}개 더',
            Tone.danger,
          ),
        Expanded(
          child: Container(
            margin: const EdgeInsets.all(Space.x3),
            clipBehavior: Clip.antiAlias,
            decoration: BoxDecoration(
              color: p.code,
              borderRadius: BorderRadius.circular(Radii.control),
              border: Border.all(color: p.border),
            ),
            child: shown.isEmpty
                ? Center(
                    child: Text('받은 로그가 없습니다', style: theme.textTheme.bodySmall),
                  )
                : Stack(
                    children: [
                      NotificationListener<UserScrollNotification>(
                        onNotification: _onUserScroll,
                        child: ListView.builder(
                          key: const ValueKey('log-lines'),
                          controller: _scroll,
                          padding: const EdgeInsets.fromLTRB(Space.x3, Space.x2, Space.x3, Space.x2),
                          itemCount: shown.length,
                          itemBuilder: (context, i) {
                            final (line, at) = shown[i];
                            final text = PlainRemoteText(capDisplayLine(line), style: mono);
                            if (!_showTime) return text;
                            return Row(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                SizedBox(
                                  width: 64,
                                  child: Text(
                                    at == null ? '--:--:--' : formatLogTime(at),
                                    style: timeStyle,
                                  ),
                                ),
                                Expanded(child: text),
                              ],
                            );
                          },
                        ),
                      ),
                      if (!_autoScroll && paused == null)
                        Positioned(
                          right: Space.x2,
                          bottom: Space.x2,
                          child: IconButton.filled(
                            key: const ValueKey('log-jump-bottom'),
                            tooltip: '맨 아래로 (자동 스크롤 켜기)',
                            style: IconButton.styleFrom(
                              backgroundColor: p.accent,
                              foregroundColor: p.onAccent,
                            ),
                            icon: const Icon(Icons.arrow_downward_rounded),
                            onPressed: () => _setAutoScroll(true),
                          ),
                        ),
                    ],
                  ),
          ),
        ),
      ],
    );
  }
}

/// 로그 패널 전체 화면.
class LogScreen extends StatelessWidget {
  const LogScreen({
    super.key,
    required this.listenable,
    required this.room,
    this.onStop,
  });

  final Listenable listenable;
  final RoomView? Function() room;

  /// "구독 중지" (`log.stop`).
  final VoidCallback? onStop;

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: const Text('로그')),
    body: SafeArea(
      top: false,
      child: ListenableBuilder(
        listenable: listenable,
        builder: (context, _) {
          final r = room();
          return r == null
              ? const Center(child: Text('방이 없습니다'))
              : LogPanel(room: r, onStop: onStop);
        },
      ),
    ),
  );
}
