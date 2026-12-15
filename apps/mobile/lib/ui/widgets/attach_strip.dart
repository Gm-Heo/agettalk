/// 입력창의 첨부(docs/design/attachments.md §6.1): + 버튼, 첨부 시트, 입력칸 위 칩 줄.
///
/// - 칩: 이미지는 썸네일, 영상은 포스터와 ▶·길이, 파일은 형식 아이콘·이름·크기. 원형 진행률.
///   올리는 중에는 ×(취소), 실패하면 "다시", 다 올리면 ✓ 와 ×(빼기).
/// - 이름은 데이터다: [serverToken] 으로 한 줄로 줄여 그리고 key 에 넣지 않는다(key 는 칩 번호).
library;

import 'dart:async';

import 'package:flutter/foundation.dart' show defaultTargetPlatform;
import 'package:flutter/material.dart';

import '../../protocol/ai_talk.dart';
import '../../protocol/json_guard.dart' show utf8ByteLength;
import '../../session/talk_uploads.dart';
import '../attach_picker.dart';
import '../theme.dart';
import 'safe_cli_text.dart';

const String talkAttachSheetCamera = '사진 찍기';
const String talkAttachSheetLibrary = '사진·영상';
const String talkAttachSheetFiles = '파일';
const String talkAttachSheetPaste = '클립보드에서 붙여넣기';
const String talkAttachNoClipboardImage = '클립보드에 이미지가 없습니다';
const String talkAttachPrivacyNote =
    '사진의 위치 정보는 지우고 보냅니다. 영상은 원본 그대로 갑니다(촬영 위치가 들어 있을 수 있음).';
const String talkAttachDisabledReason = 'PC에서 휴대폰 첨부가 꺼져 있습니다';
const String talkAttachRetry = '다시';

/// 첨부와 함께 보내는 글의 상한(설계 §13의 6, Bridge 는 넘으면 `ai.too_large`).
const String talkAttachTextTooLong = '첨부와 함께 보내는 글은 12 KB(12,288바이트)까지입니다';

/// 첨부와 함께 보내기에 글이 너무 길다.
bool talkAttachTextTooLongFor(String text) =>
    utf8ByteLength(text) > TalkAttachLimits.maxTextWithAttachmentsBytes;

/// 크기 표시(1000 단위가 아니라 1024 단위, 짧게).
String talkAttachSize(int bytes) {
  if (bytes < 1024) return '$bytes B';
  if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(bytes < 10 * 1024 ? 1 : 0)} KB';
  return '${(bytes / (1024 * 1024)).toStringAsFixed(1)} MB';
}

/// 영상 길이 `m:ss` (한 시간 넘으면 `h:mm:ss`).
String talkAttachDuration(int ms) {
  final s = ms ~/ 1000;
  final h = s ~/ 3600;
  final m = (s % 3600) ~/ 60;
  final ss = (s % 60).toString().padLeft(2, '0');
  return h > 0 ? '$h:${m.toString().padLeft(2, '0')}:$ss' : '$m:$ss';
}

/// 휴대폰이 먼저 막은 이유·올리기 오류의 짧은 문구.
String talkAttachErrorLabel(String code, {TalkAttachKind? kind}) => switch (code) {
  TalkUploadRefusal.tooMany || 'attach.too_many' => '첨부는 한 번에 10개까지입니다',
  TalkUploadRefusal.total => '한 번에 보낼 수 있는 첨부는 모두 100 MB까지입니다',
  TalkUploadRefusal.tooLarge || 'attach.too_large' => switch (kind) {
    TalkAttachKind.video => '50 MB가 넘는 영상은 보낼 수 없습니다. 잘라서 보내 주세요',
    TalkAttachKind.image => '20 MB가 넘는 사진은 보낼 수 없습니다',
    TalkAttachKind.text => '5 MB가 넘는 텍스트 파일은 보낼 수 없습니다',
    TalkAttachKind.pdf => '32 MB가 넘는 PDF는 보낼 수 없습니다',
    null => '파일이 너무 큽니다',
  },
  'attach.kind' => '보낼 수 없는 형식입니다 (사진·영상·md·txt·json·csv·pdf)',
  'attach.empty' => '빈 파일입니다',
  'attach.prep' => '파일을 준비하지 못했습니다',
  'attach.read' => '파일을 읽지 못했습니다',
  'attach.disabled' => talkAttachDisabledReason,
  'attach.denied' => '이 방에는 첨부할 수 없습니다',
  'attach.type' => 'PC가 받지 않는 형식입니다',
  'attach.dimensions' => '사진이 너무 큽니다(한 변 8192 px, 2,400만 화소까지)',
  'attach.hash' => '전송 중 손상되었습니다. 다시 올려 주세요',
  'attach.offset' || 'attach.unknown' => '올리기가 끊겼습니다. 다시 올려 주세요',
  'attach.not_ready' => '아직 올리는 중인 첨부가 있습니다',
  'attach.quota' => '이 방의 uploads 폴더가 가득 찼습니다(4 GB)',
  'attach.disk' => 'PC의 디스크 공간이 부족합니다',
  'attach.busy' => 'PC가 다른 올리기를 처리 중입니다. 잠시 뒤 다시 해 주세요',
  'attach.folder' => '방 폴더의 uploads를 확인하세요',
  'attach.write' => 'PC에 파일을 쓰지 못했습니다',
  'attach.with_secret' => '비밀 입력에는 첨부를 붙일 수 없습니다',
  'attach.with_command' => '명령(/·!)에는 첨부를 붙일 수 없습니다',
  'attach.changed' => 'PC의 파일이 바뀌었거나 지워졌습니다',
  'emergency.locked' => 'PC에서 긴급 차단 중입니다',
  'history.unavailable' => 'PC의 기록 저장소가 잠겨 있습니다',
  'perm.denied' => '이 기기에 권한이 없습니다',
  'rate.limited' => '너무 자주 보냈습니다. 잠시 뒤 다시 해 주세요',
  _ => '올리지 못했습니다',
};

/// 종류별 아이콘(파일 칩·말풍선).
IconData talkAttachIcon(TalkAttachKind k) => switch (k) {
  TalkAttachKind.image => Icons.image_outlined,
  TalkAttachKind.video => Icons.movie_outlined,
  TalkAttachKind.text => Icons.description_outlined,
  TalkAttachKind.pdf => Icons.picture_as_pdf_outlined,
};

/// 입력칸 왼쪽 + 버튼. [disabledReason] 이 있으면 흐리게 하고 누르면 이유를 보인다.
class TalkAttachButton extends StatelessWidget {
  const TalkAttachButton({super.key, required this.onPressed, this.disabledReason});

  final VoidCallback onPressed;
  final String? disabledReason;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final reason = disabledReason;
    return IconButton(
      key: const ValueKey('talk-attach'),
      tooltip: reason ?? '첨부',
      onPressed: reason == null
          ? onPressed
          : () => ScaffoldMessenger.maybeOf(context)?.showSnackBar(SnackBar(content: Text(reason))),
      icon: Icon(Icons.add, color: reason == null ? p.text : p.textDim),
    );
  }
}

/// 이 앱 실행에서 첨부 시트의 위치 정보 안내를 보였다(처음 한 번만).
bool _privacyNoteShown = false;

/// 시험용: 안내를 다시 보이게 한다.
@visibleForTesting
void resetTalkAttachPrivacyNote() => _privacyNoteShown = false;

/// 첨부 시트(아래에서 올라옴). 고른 곳을 돌려준다. 닫으면 null.
Future<TalkPickFrom?> showTalkAttachSheet(BuildContext context) {
  final note = !_privacyNoteShown;
  _privacyNoteShown = true;
  return showModalBottomSheet<TalkPickFrom>(
    context: context,
    showDragHandle: true,
    useSafeArea: true,
    builder: (context) {
      final p = AppPalette.of(context);
      final theme = Theme.of(context);
      Widget row(TalkPickFrom from, IconData icon, String label) => ListTile(
        key: ValueKey('talk-attach-${from.name}'),
        contentPadding: const EdgeInsets.symmetric(horizontal: Space.x5),
        leading: Icon(icon, color: p.text),
        title: Text(label),
        onTap: () => Navigator.of(context).pop(from),
      );
      return SafeArea(
        top: false,
        child: Column(
          key: const ValueKey('talk-attach-sheet'),
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            row(TalkPickFrom.camera, Icons.photo_camera_outlined, talkAttachSheetCamera),
            row(TalkPickFrom.library, Icons.photo_library_outlined, talkAttachSheetLibrary),
            row(TalkPickFrom.files, Icons.folder_outlined, talkAttachSheetFiles),
            if (defaultTargetPlatform == TargetPlatform.iOS)
              row(TalkPickFrom.clipboard, Icons.content_paste, talkAttachSheetPaste),
            if (note)
              Padding(
                padding: const EdgeInsets.fromLTRB(Space.x5, Space.x2, Space.x5, 0),
                child: Text(
                  talkAttachPrivacyNote,
                  key: const ValueKey('talk-attach-privacy'),
                  style: theme.textTheme.labelSmall?.copyWith(color: p.textMuted),
                ),
              ),
            const SizedBox(height: Space.x3),
          ],
        ),
      );
    },
  );
}

/// 입력칸 위 가로 칩 줄.
class TalkAttachStrip extends StatelessWidget {
  const TalkAttachStrip({
    super.key,
    required this.uploads,
    required this.onCancel,
    required this.onRetry,
    this.enabled = true,
  });

  final List<TalkUpload> uploads;
  final void Function(TalkUpload u) onCancel;
  final void Function(TalkUpload u) onRetry;

  /// "다시"를 누를 수 있다(연결됨).
  final bool enabled;

  @override
  Widget build(BuildContext context) => SizedBox(
    height: 72,
    child: ListView.separated(
      key: const ValueKey('talk-attach-strip'),
      scrollDirection: Axis.horizontal,
      padding: const EdgeInsets.only(bottom: Space.x2),
      itemCount: uploads.length,
      separatorBuilder: (_, _) => const SizedBox(width: Space.x2),
      itemBuilder: (context, i) => TalkAttachChip(
        upload: uploads[i],
        onCancel: () => onCancel(uploads[i]),
        onRetry: enabled ? () => onRetry(uploads[i]) : null,
      ),
    ),
  );
}

/// 칩 하나.
class TalkAttachChip extends StatelessWidget {
  const TalkAttachChip({super.key, required this.upload, required this.onCancel, this.onRetry});

  final TalkUpload upload;
  final VoidCallback onCancel;
  final VoidCallback? onRetry;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    final u = upload;
    final thumb = u.thumb;
    final visual = u.kind.visual;
    final Widget body;
    if (visual && thumb != null) {
      body = Image.memory(
        thumb,
        width: 64,
        height: 64,
        fit: BoxFit.cover,
        cacheWidth: 192,
        gaplessPlayback: true,
        errorBuilder: (_, _, _) => Icon(talkAttachIcon(u.kind), color: p.textDim),
      );
    } else if (visual) {
      body = Center(child: Icon(talkAttachIcon(u.kind), color: p.textDim));
    } else {
      body = Padding(
        padding: const EdgeInsets.fromLTRB(Space.x2, Space.x2, Space.x6, Space.x2),
        child: Row(
          children: [
            Icon(talkAttachIcon(u.kind), color: p.textMuted, size: 22),
            const SizedBox(width: Space.x2),
            Expanded(
              child: Column(
                mainAxisAlignment: MainAxisAlignment.center,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    serverToken(u.name, maxChars: 40),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: theme.textTheme.labelMedium?.copyWith(color: p.text),
                  ),
                  if (u.total > 0)
                    Text(
                      talkAttachSize(u.total),
                      style: theme.textTheme.labelSmall?.copyWith(color: p.textMuted),
                    ),
                ],
              ),
            ),
          ],
        ),
      );
    }
    return SizedBox(
      key: ValueKey('talk-attach-chip-${u.key}'),
      width: visual ? 64 : 168,
      height: 64,
      child: Stack(
        fit: StackFit.expand,
        children: [
          ClipRRect(
            borderRadius: BorderRadius.circular(Radii.control),
            child: DecoratedBox(
              decoration: BoxDecoration(
                color: p.surfaceAlt,
                border: Border.all(color: p.border),
                borderRadius: BorderRadius.circular(Radii.control),
              ),
              child: body,
            ),
          ),
          if (u.kind == TalkAttachKind.video)
            Positioned(
              left: 4,
              bottom: 4,
              child: _Badge(
                icon: Icons.play_arrow,
                text: u.durationMs == null ? null : talkAttachDuration(u.durationMs!),
              ),
            ),
          _status(context, p),
          if (!u.cancelling)
          Positioned(
            top: 0,
            right: 0,
            child: _CornerButton(
              key: ValueKey('talk-attach-cancel-${u.key}'),
              icon: Icons.close,
              tooltip: u.state == TalkUploadState.done ? '빼기' : '취소',
              onTap: onCancel,
            ),
          ),
        ],
      ),
    );
  }

  Widget _status(BuildContext context, AppPalette p) {
    final u = upload;
    if (u.cancelling || u.cancelStuck) {
      // 빼는 중(Bridge 의 답을 기다림) 또는 지금은 뺄 수 없음(보내는 중): × 로 다시 뺀다.
      return Positioned.fill(
        child: Container(
          key: ValueKey('talk-attach-cancelling-${u.key}'),
          decoration: BoxDecoration(
            color: Colors.black54,
            borderRadius: BorderRadius.circular(Radii.control),
          ),
          alignment: Alignment.center,
          child: u.cancelling
              ? const SizedBox.square(
                  dimension: 16,
                  child: CircularProgressIndicator(strokeWidth: 2, color: Colors.white),
                )
              : Tooltip(
                  message: '지금은 뺄 수 없습니다. 잠시 뒤 ×를 다시 눌러 주세요',
                  child: Icon(Icons.hourglass_empty, size: 18, color: p.warn),
                ),
        ),
      );
    }
    switch (u.state) {
      case TalkUploadState.done:
        return Positioned(
          right: 4,
          bottom: 4,
          child: _Badge(key: ValueKey('talk-attach-done-${u.key}'), icon: Icons.check),
        );
      case TalkUploadState.failed:
        return Positioned.fill(
          child: Container(
            decoration: BoxDecoration(
              color: Colors.black54,
              borderRadius: BorderRadius.circular(Radii.control),
            ),
            alignment: Alignment.center,
            child: Tooltip(
              message: talkAttachErrorLabel(u.error ?? '', kind: u.kind),
              child: TextButton(
                key: ValueKey('talk-attach-retry-${u.key}'),
                style: TextButton.styleFrom(foregroundColor: p.warn, visualDensity: VisualDensity.compact),
                onPressed: onRetry,
                child: const Text(talkAttachRetry),
              ),
            ),
          ),
        );
      case TalkUploadState.preparing || TalkUploadState.waiting || TalkUploadState.uploading:
        final v = u.state == TalkUploadState.uploading && u.total > 0 ? u.progress : null;
        return Positioned(
          right: 6,
          bottom: 6,
          child: SizedBox.square(
            key: ValueKey('talk-attach-progress-${u.key}'),
            dimension: 18,
            child: CircularProgressIndicator(
              value: u.state == TalkUploadState.waiting ? 0 : v,
              strokeWidth: 2.5,
              color: p.text,
              backgroundColor: p.border,
            ),
          ),
        );
    }
  }
}

class _Badge extends StatelessWidget {
  const _Badge({super.key, required this.icon, this.text});
  final IconData icon;
  final String? text;

  @override
  Widget build(BuildContext context) => Container(
    padding: const EdgeInsets.symmetric(horizontal: 4, vertical: 1),
    decoration: BoxDecoration(color: Colors.black54, borderRadius: BorderRadius.circular(Radii.chip)),
    child: Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Icon(icon, size: 12, color: Colors.white),
        if (text != null) ...[
          const SizedBox(width: 2),
          Text(text!, style: const TextStyle(color: Colors.white, fontSize: 10)),
        ],
      ],
    ),
  );
}

class _CornerButton extends StatelessWidget {
  const _CornerButton({super.key, required this.icon, required this.tooltip, required this.onTap});
  final IconData icon;
  final String tooltip;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) => Semantics(
    button: true,
    label: tooltip,
    child: InkResponse(
      onTap: onTap,
      radius: 16,
      child: Container(
        margin: const EdgeInsets.all(3),
        padding: const EdgeInsets.all(2),
        decoration: const BoxDecoration(color: Colors.black54, shape: BoxShape.circle),
        child: Icon(icon, size: 12, color: Colors.white),
      ),
    ),
  );
}
