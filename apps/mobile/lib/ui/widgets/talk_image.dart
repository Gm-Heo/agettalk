/// 에이전트 이미지 결과(설계 ai-talk-group §6.3, PROTOCOL §12.3 `message.image`).
///
/// - 썸네일은 필요할 때 받는다(`image.get`, [AiTalkController.requestImage]). 받기 전에도 크기는
///   `message.image` 의 `width`·`height` 로 정해 두어 타임라인이 흔들리지 않는다.
/// - 디코드는 컨트롤러가 형식·크기·시그니처를 확인한 바이트만, `cacheWidth` 로 줄여서 한다. 디코더가
///   실패하면 오류 표시로 바꾼다(앱이 죽지 않음). 원격 URL 은 그리지 않는다(바이트만 있음).
/// - 누르면 전체 화면(핀치 확대). 저장·공유 패키지가 없어 동작은 "캡션 복사"뿐이다.
library;

import 'dart:async';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:flutter/material.dart';

import '../../protocol/ai_talk.dart';
import '../../session/ai_talk_controller.dart';
import '../sensitive_clipboard.dart';
import '../theme.dart';
import 'safe_cli_text.dart';

const String talkImageFailedLabel = '이미지를 받지 못했습니다';
const String talkImageRetryLabel = '다시';
const String talkImageCopyCaption = '캡션 복사';
const String talkImageCaptionCopied = '캡션을 복사했습니다';

/// 말풍선 안 썸네일의 가장 넓은 폭(논리 픽셀).
const double talkImageThumbWidth = 240;

/// 썸네일 하나. [image] 의 크기로 자리를 잡고, 바이트가 오면 그린다.
class TalkImageThumb extends StatefulWidget {
  const TalkImageThumb({super.key, required this.image, required this.talk, required this.title});

  final TalkAgentImage image;
  final AiTalkController talk;

  /// 전체 화면의 제목(에이전트 이름, 표시용으로 정리된 것).
  final String title;

  @override
  State<TalkImageThumb> createState() => _TalkImageThumbState();
}

class _TalkImageThumbState extends State<TalkImageThumb> {
  @override
  void initState() {
    super.initState();
    _ask();
  }

  @override
  void didUpdateWidget(TalkImageThumb old) {
    super.didUpdateWidget(old);
    _ask();
  }

  /// 그린 뒤에 받는다(빌드 중에 보내지 않음).
  void _ask() {
    if (widget.talk.imageState(widget.image.imageId) != TalkImageLoad.idle) return;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      widget.talk.requestImage(widget.image);
      setState(() {});
    });
  }

  void _broken() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      widget.talk.markImageBroken(widget.image.imageId);
      setState(() {});
    });
  }

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final img = widget.image;
    final id = img.imageId;
    final width = math.min(talkImageThumbWidth, img.width.toDouble());
    final height = (width * img.height / img.width).clamp(48.0, 320.0);
    final state = widget.talk.imageState(id);
    final bytes = state == TalkImageLoad.ready ? widget.talk.imageOf(id) : null;
    final dpr = MediaQuery.maybeDevicePixelRatioOf(context) ?? 2;
    final Widget child;
    if (bytes != null) {
      child = GestureDetector(
        key: ValueKey('talk-image-$id'),
        onTap: () => unawaited(
          Navigator.of(context).push(
            MaterialPageRoute<void>(
              builder: (_) => TalkImageViewer(image: img, bytes: bytes, title: widget.title),
            ),
          ),
        ),
        child: Image.memory(
          bytes,
          width: width,
          height: height,
          fit: BoxFit.cover,
          cacheWidth: math.min(img.width, (width * dpr).round()),
          gaplessPlayback: true,
          semanticLabel: img.caption ?? '에이전트 이미지',
          errorBuilder: (context, error, stack) {
            _broken();
            return _placeholder(p, Icons.broken_image_outlined);
          },
        ),
      );
    } else if (state == TalkImageLoad.failed) {
      child = Container(
        key: ValueKey('talk-image-failed-$id'),
        color: p.surfaceAlt,
        alignment: Alignment.center,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(Icons.broken_image_outlined, color: p.textDim),
            const SizedBox(height: Space.x1),
            Text(
              talkImageFailedLabel,
              style: Theme.of(context).textTheme.labelSmall?.copyWith(color: p.textMuted),
            ),
            TextButton(
              key: ValueKey('talk-image-retry-$id'),
              onPressed: widget.talk.online
                  ? () => setState(() => widget.talk.retryImage(img))
                  : null,
              child: const Text(talkImageRetryLabel),
            ),
          ],
        ),
      );
    } else {
      child = Container(
        key: ValueKey('talk-image-loading-$id'),
        color: p.surfaceAlt,
        alignment: Alignment.center,
        child: state == TalkImageLoad.loading
            ? const SizedBox.square(
                dimension: 20,
                child: CircularProgressIndicator(strokeWidth: 2),
              )
            : Icon(Icons.image_outlined, color: p.textDim),
      );
    }
    return ClipRRect(
      borderRadius: BorderRadius.circular(Radii.control),
      child: SizedBox(width: width, height: height, child: child),
    );
  }

  Widget _placeholder(AppPalette p, IconData icon) => Container(
    color: p.surfaceAlt,
    alignment: Alignment.center,
    child: Icon(icon, color: p.textDim),
  );
}

/// 전체 화면 보기: 핀치 확대, 아래 캡션, "캡션 복사".
class TalkImageViewer extends StatelessWidget {
  const TalkImageViewer({super.key, required this.image, required this.bytes, required this.title});

  final TalkAgentImage image;
  final Uint8List bytes;
  final String title;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final caption = image.caption;
    final size = MediaQuery.sizeOf(context);
    final dpr = MediaQuery.devicePixelRatioOf(context);
    // 확대해도 흐리지 않게 화면 폭의 2배까지만 풀어 둔다(원본보다 크게는 풀지 않음).
    final decodeWidth = math.min(image.width, (size.width * dpr * 2).round());
    return Scaffold(
      key: const ValueKey('talk-image-viewer'),
      backgroundColor: Colors.black,
      appBar: AppBar(
        backgroundColor: Colors.black,
        foregroundColor: Colors.white,
        title: Text(title, maxLines: 1, overflow: TextOverflow.ellipsis),
        actions: [
          if (caption != null && caption.isNotEmpty)
            IconButton(
              key: const ValueKey('talk-image-copy-caption'),
              tooltip: talkImageCopyCaption,
              icon: const Icon(Icons.copy_outlined),
              onPressed: () async {
                await SensitiveClipboard.copy(sanitizeCliText(caption));
                if (!context.mounted) return;
                ScaffoldMessenger.maybeOf(
                  context,
                )?.showSnackBar(const SnackBar(content: Text(talkImageCaptionCopied)));
              },
            ),
        ],
      ),
      body: Column(
        children: [
          Expanded(
            child: InteractiveViewer(
              key: const ValueKey('talk-image-zoom'),
              minScale: 1,
              maxScale: 6,
              child: Center(
                child: Image.memory(
                  bytes,
                  cacheWidth: decodeWidth,
                  fit: BoxFit.contain,
                  semanticLabel: caption ?? '에이전트 이미지',
                  errorBuilder: (context, error, stack) => Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Icon(Icons.broken_image_outlined, color: p.textDim),
                      const SizedBox(height: Space.x1),
                      const Text(talkImageFailedLabel, style: TextStyle(color: Colors.white70)),
                    ],
                  ),
                ),
              ),
            ),
          ),
          if (caption != null && caption.isNotEmpty)
            SafeArea(
              top: false,
              child: Padding(
                padding: const EdgeInsets.all(Space.x4),
                child: PlainRemoteText(
                  caption,
                  style: const TextStyle(color: Colors.white, fontSize: 14, height: 1.4),
                ),
              ),
            ),
        ],
      ),
    );
  }
}
