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
library;

import 'package:flutter/material.dart';

import '../../protocol/rooms.dart';
import '../../session/room_models.dart';
import '../room_text.dart';
import 'safe_cli_text.dart';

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
  List<String>? _paused;

  /// 일시정지한 때의 [RoomView.logLinesReceived]. 줄 목록이 상한에 차서 길이가 그대로여도 새
  /// 줄을 센다.
  int _receivedAtPause = 0;

  @override
  void dispose() {
    _filter.dispose();
    super.dispose();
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
    final live = widget.room.logLines;
    final source = _paused ?? live;
    final q = _filter.text;
    final matched = q.isEmpty
        ? source
        : [for (final l in source) if (l.toLowerCase().contains(q.toLowerCase())) l];
    final shown = matched.length > widget.maxShown
        ? matched.sublist(matched.length - widget.maxShown)
        : matched;
    final newSincePause = _paused == null
        ? 0
        : (widget.room.logLinesReceived - _receivedAtPause).clamp(0, 1 << 30);
    final gaps = _gaps();
    final follow = widget.room.follow;
    final canStop = follow != null && follow.active && widget.onStop != null;

    return Column(
      key: const ValueKey('log-panel'),
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Container(
          key: const ValueKey('log-follow-state'),
          color: follow != null && follow.active && !follow.linkLost
              ? theme.colorScheme.primaryContainer
              : theme.colorScheme.secondaryContainer,
          padding: const EdgeInsets.all(8),
          child: Text(_followText(follow)),
        ),
        Padding(
          padding: const EdgeInsets.fromLTRB(8, 8, 8, 0),
          child: TextField(
            key: const ValueKey('log-filter'),
            controller: _filter,
            onChanged: (_) => setState(() {}),
            autocorrect: false,
            enableSuggestions: false,
            decoration: const InputDecoration(
              isDense: true,
              prefixIcon: Icon(Icons.filter_list),
              labelText: '받은 줄에서 검색·필터',
              border: OutlineInputBorder(),
            ),
          ),
        ),
        Padding(
          padding: const EdgeInsets.symmetric(horizontal: 8),
          child: Wrap(
            spacing: 8,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              OutlinedButton.icon(
                key: const ValueKey('log-pause'),
                icon: Icon(_paused == null ? Icons.pause : Icons.play_arrow),
                label: Text(_paused == null ? '표시 일시정지' : '표시 재개'),
                onPressed: () => setState(() {
                  _paused = _paused == null ? List.of(live) : null;
                  _receivedAtPause = widget.room.logLinesReceived;
                }),
              ),
              Tooltip(
                message: '서버에서 받기를 멈춥니다 (표시 일시정지와 다름)',
                child: OutlinedButton(
                  key: const ValueKey('log-stop'),
                  onPressed: canStop ? widget.onStop : null,
                  child: const Text('구독 중지'),
                ),
              ),
              Text(
                '${shown.length}/${source.length}줄'
                '${_paused == null ? '' : ' · 일시정지 중 새 줄 $newSincePause개 (받기는 계속됨)'}',
                style: theme.textTheme.bodySmall,
              ),
            ],
          ),
        ),
        if (widget.room.logLinesDroppedWhileLocked > 0)
          Container(
            key: const ValueKey('log-dropped-locked'),
            color: theme.colorScheme.secondaryContainer,
            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
            child: Text(
              '화면이 잠긴 동안 받은 ${widget.room.logLinesDroppedWhileLocked}줄은 표시하지 않습니다',
            ),
          ),
        if (widget.room.logCutBytes > 0)
          Container(
            key: const ValueKey('log-cut-bytes'),
            color: theme.colorScheme.secondaryContainer,
            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
            child: Text(
              '한 줄 상한(16 KiB)을 넘어 잘린 부분 ${formatBytes(widget.room.logCutBytes)}은 받지 못했습니다',
            ),
          ),
        for (final g in gaps)
          Container(
            color: theme.colorScheme.errorContainer,
            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
            child: Text('누락 구간: $g'),
          ),
        if (widget.room.logGapsDropped > 0)
          Container(
            key: const ValueKey('log-gaps-more'),
            color: theme.colorScheme.errorContainer,
            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
            child: Text('누락 구간 ${widget.room.logGapsDropped}개 더'),
          ),
        Expanded(
          child: shown.isEmpty
              ? const Center(child: Text('받은 로그가 없습니다'))
              : ListView.builder(
                  key: const ValueKey('log-lines'),
                  padding: const EdgeInsets.all(8),
                  itemCount: shown.length,
                  itemBuilder: (context, i) => PlainRemoteText(
                    capDisplayLine(shown[i]),
                    style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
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
    body: ListenableBuilder(
      listenable: listenable,
      builder: (context, _) {
        final r = room();
        return r == null
            ? const Center(child: Text('방이 없습니다'))
            : LogPanel(room: r, onStop: onStop);
      },
    ),
  );
}
