/// 말풍선의 첨부(docs/design/attachments.md §6.2).
///
/// - 이미지 1장은 크게, 2~4장은 격자, 5장 이상은 4칸째에 `+N`. 영상은 포스터에 ▶와 길이. 파일은
///   칩(아이콘·이름·크기). 글은 그 아래(말풍선이 그린다).
/// - 썸네일은 보낸 직후에는 이 기기의 것, 기록·재설치 뒤에는 `attach.thumb` 로 받는다. 디코드는
///   `cacheWidth` 로 줄여서 하고, 실패하면 아이콘으로 바꾼다.
/// - 누르면: 이미지는 원본(`attach.get`)을 [TalkImageViewer] 로, 텍스트는 1 MiB 까지 받아 md 는
///   [SafeMarkdown], 나머지는 고정폭으로. PDF·영상은 정보 시트(이름·크기·길이·PC 경로 복사)만.
/// - 이름·경로는 원격 텍스트다: 표시 규칙([serverToken]·[PlainRemoteText])으로만 그린다.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:flutter/material.dart';

import '../../protocol/ai_talk.dart';
import '../../session/ai_talk_controller.dart';
import '../../session/ai_talk_model.dart';
import '../theme.dart';
import 'attach_strip.dart';
import 'chat_meta.dart';
import 'safe_cli_text.dart';
import 'safe_markdown.dart';
import 'talk_image.dart';

const String talkAttachChanged = 'PC의 파일이 바뀌었거나 지워졌습니다';
const String talkAttachTextTooLarge = '1 MB가 넘는 텍스트는 휴대폰에서 미리 보지 않습니다';
const String talkAttachCopyPath = 'PC 경로 복사';

/// 말풍선 위 첨부 묶음.
class TalkAttachmentGrid extends StatelessWidget {
  const TalkAttachmentGrid({
    super.key,
    required this.items,
    required this.talk,
    this.width = 240,
  });

  final List<TalkAttachmentView> items;
  final AiTalkController talk;

  /// 묶음의 폭(논리 픽셀).
  final double width;

  @override
  Widget build(BuildContext context) {
    final visual = [for (final a in items) if (a.kind.visual) a];
    final files = [for (final a in items) if (!a.kind.visual) a];
    return Column(
      key: const ValueKey('talk-attach-grid'),
      crossAxisAlignment: CrossAxisAlignment.end,
      mainAxisSize: MainAxisSize.min,
      children: [
        if (visual.isNotEmpty) _visual(context, visual),
        for (final f in files)
          Padding(
            padding: const EdgeInsets.only(top: Space.x1),
            child: TalkAttachFileRow(item: f, talk: talk, width: width),
          ),
      ],
    );
  }

  Widget _visual(BuildContext context, List<TalkAttachmentView> v) {
    if (v.length == 1) {
      final a = v.single;
      final w = a.width, h = a.height;
      final height = w != null && h != null && w > 0
          ? (width * h / w).clamp(120.0, 320.0)
          : width * 0.75;
      return TalkAttachTile(item: a, talk: talk, width: width, height: height, all: v);
    }
    const gap = 4.0;
    final cell = (width - gap) / 2;
    final shown = v.take(4).toList();
    final more = v.length - shown.length;
    return SizedBox(
      width: width,
      child: Wrap(
        spacing: gap,
        runSpacing: gap,
        children: [
          for (final (i, a) in shown.indexed)
            TalkAttachTile(
              item: a,
              talk: talk,
              width: cell,
              height: cell,
              more: i == shown.length - 1 && more > 0 ? more : 0,
              all: v,
            ),
        ],
      ),
    );
  }
}

/// 사진·영상 한 칸. 썸네일이 없으면 받는다(그린 뒤에).
class TalkAttachTile extends StatefulWidget {
  const TalkAttachTile({
    super.key,
    required this.item,
    required this.talk,
    required this.width,
    required this.height,
    required this.all,
    this.more = 0,
  });

  final TalkAttachmentView item;
  final AiTalkController talk;
  final double width;
  final double height;

  /// 이 칸 위에 그릴 `+N`(0 이면 없음). 누르면 모든 사진·영상을 보인다.
  final int more;
  final List<TalkAttachmentView> all;

  @override
  State<TalkAttachTile> createState() => _TalkAttachTileState();
}

class _TalkAttachTileState extends State<TalkAttachTile> {
  @override
  void initState() {
    super.initState();
    _ask();
  }

  @override
  void didUpdateWidget(TalkAttachTile old) {
    super.didUpdateWidget(old);
    _ask();
  }

  void _ask() {
    final a = widget.item;
    if (widget.talk.attachThumb(a) != null || !a.hasThumb) return;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      widget.talk.requestAttachThumb(a);
    });
  }

  void _broken() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      widget.talk.markAttachThumbBroken(widget.item.id);
      setState(() {});
    });
  }

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final a = widget.item;
    final thumb = widget.talk.attachThumbFailed(a.id) ? a.localThumb : widget.talk.attachThumb(a);
    final dpr = MediaQuery.maybeDevicePixelRatioOf(context) ?? 2;
    final Widget image = thumb == null
        ? Container(
            color: p.surfaceAlt,
            alignment: Alignment.center,
            child: Icon(talkAttachIcon(a.kind), color: p.textDim),
          )
        : Image.memory(
            thumb,
            width: widget.width,
            height: widget.height,
            fit: BoxFit.cover,
            cacheWidth: math.max(1, (widget.width * dpr).round()),
            gaplessPlayback: true,
            semanticLabel: a.kind == TalkAttachKind.video ? '첨부 영상' : '첨부 사진',
            errorBuilder: (_, _, _) {
              _broken();
              return Container(
                color: p.surfaceAlt,
                alignment: Alignment.center,
                child: Icon(Icons.broken_image_outlined, color: p.textDim),
              );
            },
          );
    return GestureDetector(
      key: ValueKey('talk-attach-tile-${a.id}'),
      onTap: () => widget.more > 0
          ? unawaited(_showAll(context))
          : unawaited(openTalkAttachment(context, widget.talk, a)),
      child: ClipRRect(
        borderRadius: BorderRadius.circular(Radii.control),
        child: SizedBox(
          width: widget.width,
          height: widget.height,
          child: Stack(
            fit: StackFit.expand,
            children: [
              image,
              if (a.kind == TalkAttachKind.video)
                Center(
                  child: Container(
                    padding: const EdgeInsets.all(Space.x2),
                    decoration: const BoxDecoration(color: Colors.black54, shape: BoxShape.circle),
                    child: const Icon(Icons.play_arrow, color: Colors.white, size: 22),
                  ),
                ),
              if (a.kind == TalkAttachKind.video && a.durationMs != null)
                Positioned(
                  right: 6,
                  bottom: 6,
                  child: Text(
                    talkAttachDuration(a.durationMs!),
                    style: const TextStyle(
                      color: Colors.white,
                      fontSize: 11,
                      shadows: [Shadow(blurRadius: 3)],
                    ),
                  ),
                ),
              if (widget.more > 0)
                Container(
                  key: ValueKey('talk-attach-more-${a.id}'),
                  color: Colors.black54,
                  alignment: Alignment.center,
                  child: Text(
                    '+${widget.more}',
                    style: const TextStyle(color: Colors.white, fontSize: 20),
                  ),
                ),
            ],
          ),
        ),
      ),
    );
  }

  /// `+N`: 모든 사진·영상을 격자 시트로.
  Future<void> _showAll(BuildContext context) => showModalBottomSheet<void>(
    context: context,
    showDragHandle: true,
    useSafeArea: true,
    isScrollControlled: true,
    builder: (context) => SafeArea(
      top: false,
      child: Padding(
        padding: const EdgeInsets.fromLTRB(Space.x4, 0, Space.x4, Space.x4),
        child: LayoutBuilder(
          builder: (context, box) {
            const gap = 4.0;
            final cell = (box.maxWidth - gap * 2) / 3;
            return SingleChildScrollView(
              child: Wrap(
                key: const ValueKey('talk-attach-all'),
                spacing: gap,
                runSpacing: gap,
                children: [
                  for (final x in widget.all)
                    TalkAttachTile(item: x, talk: widget.talk, width: cell, height: cell, all: const []),
                ],
              ),
            );
          },
        ),
      ),
    ),
  );
}

/// 파일 칩(텍스트·PDF): 아이콘·이름·크기.
class TalkAttachFileRow extends StatelessWidget {
  const TalkAttachFileRow({super.key, required this.item, required this.talk, this.width = 240});

  final TalkAttachmentView item;
  final AiTalkController talk;
  final double width;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    return Material(
      color: p.surfaceAlt,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(Radii.control),
        side: BorderSide(color: p.border),
      ),
      child: InkWell(
        key: ValueKey('talk-attach-file-${item.id}'),
        borderRadius: BorderRadius.circular(Radii.control),
        onTap: () => unawaited(openTalkAttachment(context, talk, item)),
        child: SizedBox(
          width: width,
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: Space.x3, vertical: Space.x2),
            child: Row(
              children: [
                Icon(talkAttachIcon(item.kind), color: p.textMuted, size: 22),
                const SizedBox(width: Space.x2),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        serverToken(item.name, maxChars: 48),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: theme.textTheme.labelMedium?.copyWith(color: p.text),
                      ),
                      Text(
                        talkAttachSize(item.bytes),
                        style: theme.textTheme.labelSmall?.copyWith(color: p.textMuted),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

/// 첨부를 연다: 이미지·텍스트는 원본을 받아 보이고, PDF·영상은 정보 시트.
Future<void> openTalkAttachment(BuildContext context, AiTalkController talk, TalkAttachmentView a) {
  switch (a.kind) {
    case TalkAttachKind.image:
      return Navigator.of(context).push(
        MaterialPageRoute<void>(builder: (_) => TalkAttachImagePage(item: a, talk: talk)),
      );
    case TalkAttachKind.text:
      return Navigator.of(context).push(
        MaterialPageRoute<void>(builder: (_) => TalkAttachTextPage(item: a, talk: talk)),
      );
    case TalkAttachKind.pdf || TalkAttachKind.video:
      return showTalkAttachInfoSheet(context, a);
  }
}

/// 이미지 원본(`attach.get`). 받는 동안은 썸네일과 진행 표시, 파일이 바뀌었으면 썸네일을 크게.
class TalkAttachImagePage extends StatefulWidget {
  const TalkAttachImagePage({super.key, required this.item, required this.talk});
  final TalkAttachmentView item;
  final AiTalkController talk;

  @override
  State<TalkAttachImagePage> createState() => _TalkAttachImagePageState();
}

class _TalkAttachImagePageState extends State<TalkAttachImagePage> {
  late final Future<Uint8List> _bytes = widget.talk.fetchAttachment(widget.item);

  @override
  Widget build(BuildContext context) {
    final title = serverToken(widget.item.name, maxChars: 40);
    return FutureBuilder<Uint8List>(
      future: _bytes,
      builder: (context, snap) {
        final thumb = widget.talk.attachThumb(widget.item);
        if (snap.hasData) {
          return TalkImageViewer(
            bytes: snap.data!,
            title: title,
            width: widget.item.width,
          );
        }
        if (snap.hasError) {
          final e = snap.error;
          final code = e is TalkAttachFetchError ? e.code : '';
          final notice = code == 'attach.changed' ? talkAttachChanged : talkAttachErrorLabel(code);
          if (thumb != null) {
            return TalkImageViewer(bytes: thumb, title: title, notice: notice);
          }
          return _plain(context, title, Text(notice, key: const ValueKey('talk-attach-error')));
        }
        return _plain(
          context,
          title,
          const SizedBox.square(dimension: 28, child: CircularProgressIndicator(strokeWidth: 2)),
        );
      },
    );
  }

  Widget _plain(BuildContext context, String title, Widget child) => Scaffold(
    backgroundColor: Colors.black,
    appBar: AppBar(
      backgroundColor: Colors.black,
      foregroundColor: Colors.white,
      title: Text(title, maxLines: 1, overflow: TextOverflow.ellipsis),
    ),
    body: Center(
      child: DefaultTextStyle.merge(style: const TextStyle(color: Colors.white70), child: child),
    ),
  );
}

/// 텍스트 미리보기(≤ 1 MiB). md 는 [SafeMarkdown], 나머지는 고정폭. 내용은 원격 텍스트다.
class TalkAttachTextPage extends StatefulWidget {
  const TalkAttachTextPage({super.key, required this.item, required this.talk});
  final TalkAttachmentView item;
  final AiTalkController talk;

  @override
  State<TalkAttachTextPage> createState() => _TalkAttachTextPageState();
}

class _TalkAttachTextPageState extends State<TalkAttachTextPage> {
  late final Future<String> _text = widget.talk
      .fetchAttachment(widget.item, maxBytes: TalkAttachLimits.maxTextPreviewBytes)
      .then((b) => utf8.decode(b, allowMalformed: true));

  bool get _markdown =>
      widget.item.mime == 'text/markdown' ||
      widget.item.path?.toLowerCase().endsWith('.md') == true ||
      widget.item.name.toLowerCase().endsWith('.md');

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    final a = widget.item;
    return Scaffold(
      key: const ValueKey('talk-attach-text'),
      appBar: AppBar(
        title: Text(serverToken(a.name, maxChars: 40), maxLines: 1, overflow: TextOverflow.ellipsis),
        actions: [
          if (a.path != null)
            IconButton(
              tooltip: talkAttachCopyPath,
              icon: const Icon(Icons.copy_outlined),
              onPressed: () => unawaited(copyChatText(context, a.path!)),
            ),
        ],
      ),
      body: FutureBuilder<String>(
        future: _text,
        builder: (context, snap) {
          if (snap.hasError) {
            final e = snap.error;
            final code = e is TalkAttachFetchError ? e.code : '';
            final text = switch (code) {
              'attach.changed' => talkAttachChanged,
              'attach.too_large' => talkAttachTextTooLarge,
              _ => talkAttachErrorLabel(code),
            };
            return Center(
              child: Padding(
                padding: const EdgeInsets.all(Space.x6),
                child: Text(
                  text,
                  key: const ValueKey('talk-attach-error'),
                  textAlign: TextAlign.center,
                  style: theme.textTheme.bodyMedium?.copyWith(color: p.textMuted),
                ),
              ),
            );
          }
          final t = snap.data;
          if (t == null) return const Center(child: CircularProgressIndicator(strokeWidth: 2));
          return SingleChildScrollView(
            padding: const EdgeInsets.all(Space.x4),
            child: _markdown
                ? SafeMarkdown(t)
                : PlainRemoteText(
                    capDisplayLines(sanitizeCliText(t)),
                    style: theme.textTheme.bodySmall?.copyWith(
                      fontFamily: AppFonts.mono,
                      color: p.text,
                      height: 1.4,
                    ),
                  ),
          );
        },
      ),
    );
  }
}

/// PDF·영상 정보 시트: 이름, 크기, 길이, PC 경로(복사). 휴대폰에서 다시 받지 않는다.
Future<void> showTalkAttachInfoSheet(BuildContext context, TalkAttachmentView a) =>
    showModalBottomSheet<void>(
      context: context,
      showDragHandle: true,
      useSafeArea: true,
      builder: (context) {
        final p = AppPalette.of(context);
        final theme = Theme.of(context);
        final path = a.path;
        Widget line(String k, String v) => Padding(
          padding: const EdgeInsets.symmetric(vertical: Space.x1),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              SizedBox(
                width: 56,
                child: Text(k, style: theme.textTheme.labelSmall?.copyWith(color: p.textMuted)),
              ),
              Expanded(child: PlainRemoteText(v, style: theme.textTheme.bodyMedium)),
            ],
          ),
        );
        return SafeArea(
          top: false,
          child: Padding(
            key: const ValueKey('talk-attach-info'),
            padding: const EdgeInsets.fromLTRB(Space.x5, 0, Space.x5, Space.x4),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                line('이름', serverToken(a.name, maxChars: 80)),
                line('크기', talkAttachSize(a.bytes)),
                if (a.durationMs != null) line('길이', talkAttachDuration(a.durationMs!)),
                if (path != null) line('PC', serverToken(path, maxChars: 120)),
                const SizedBox(height: Space.x2),
                Text(
                  'PC의 방 폴더에 있습니다. 휴대폰에서는 다시 받지 않습니다.',
                  style: theme.textTheme.labelSmall?.copyWith(color: p.textMuted),
                ),
                if (path != null)
                  Align(
                    alignment: Alignment.centerLeft,
                    child: TextButton.icon(
                      key: const ValueKey('talk-attach-copy-path'),
                      onPressed: () => unawaited(copyChatText(context, path)),
                      icon: const Icon(Icons.copy_outlined, size: 16),
                      label: const Text(talkAttachCopyPath),
                    ),
                  ),
              ],
            ),
          ),
        );
      },
    );
