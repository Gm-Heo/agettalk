/// 첨부 고르기와 휴대폰 쪽 준비 (docs/design/attachments.md §6.3·§6.4, §12.4 소유자 결정).
///
/// - 고르기: 카메라·앨범은 `image_picker`(iOS PHPicker, Android 시스템 Photo Picker: 앨범 권한 없음),
///   파일은 `file_selector`(Android SAF, iOS 문서 선택기). 둘 다 앱 캐시에 둔 사본의 경로를 준다.
/// - 사진: 카메라·앨범의 JPEG·HEIC·HEIF 는 네이티브 `MediaPrep.prepareImage` 가 방향을 반영해 긴 변
///   2048 px 이하로 줄이고 JPEG(품질 0.85, 메타데이터 없음)로 다시 만든다. PNG·GIF·WebP 는 원본(머리
///   크기만 확인). 썸네일은 긴 변 512, JPEG ≤ 64 KiB.
/// - 영상: 원본 그대로(50 MB 까지, 고르기 전에 막음). 포스터·길이는 `MediaPrep.posterFrame`.
/// - SHA-256 은 Dart 가 파일을 흘려 읽어 구한다([FileAttachSource.sha256]).
///
/// Swift 쪽(`ios/Runner/MediaPrep.swift`)은 미검증(Mac 빌드 필요).
library;

import 'dart:async';
import 'dart:io';

import 'package:file_selector/file_selector.dart' as fs;
import 'package:flutter/services.dart';
import 'package:image_picker/image_picker.dart';

import '../protocol/ai_talk.dart';
import '../session/talk_uploads.dart';

/// 어디서 골랐나.
enum TalkPickFrom { camera, library, files, clipboard }

/// 고른 파일 하나(앱 캐시의 사본).
class TalkPicked {
  const TalkPicked({
    required this.path,
    required this.name,
    required this.length,
    required this.from,
  });

  final String path;

  /// 원래 이름(데이터).
  final String name;
  final int length;
  final TalkPickFrom from;

  @override
  String toString() => 'TalkPicked(${from.name}, $length B)';
}

/// 고르기 창. 시험은 가짜를 넣는다.
abstract interface class TalkAttachPicker {
  /// 사진 한 장을 찍는다. 취소하면 빈 목록.
  Future<List<TalkPicked>> camera();

  /// 앨범에서 사진·영상을 [limit] 개까지 고른다.
  Future<List<TalkPicked>> library({required int limit});

  /// 문서(md·txt·json·csv·pdf)를 고른다.
  Future<List<TalkPicked>> files();

  /// 클립보드에 사진이 있나(내용을 읽지 않아 iOS 가 묻지 않는다).
  Future<bool> hasClipboardImage();

  /// 클립보드의 사진 한 장(앱 임시 폴더의 사본). 사진이 없으면 빈 목록.
  Future<List<TalkPicked>> paste();

  /// 고른 것을 올릴 수 있게 준비한다(다시 인코딩·썸네일). [kind] 는 [talkAttachKindOf] 의 값.
  Future<TalkAttachDraft> prepare(TalkPicked p, TalkAttachKind kind);
}

/// 확장자(소문자, 점 없음). 없으면 ''.
String talkExtensionOf(String name) {
  final i = name.lastIndexOf('.');
  if (i < 0 || i == name.length - 1) return '';
  return name.substring(i + 1).toLowerCase();
}

/// 이름의 확장자로 고른 종류(Bridge 가 바이트로 다시 판정한다). 보낼 수 없는 형식이면 null.
TalkAttachKind? talkAttachKindOf(String name) => switch (talkExtensionOf(name)) {
  'jpg' || 'jpeg' || 'heic' || 'heif' || 'png' || 'gif' || 'webp' => TalkAttachKind.image,
  'mp4' || 'mov' || 'm4v' => TalkAttachKind.video,
  'md' || 'markdown' || 'txt' || 'json' || 'csv' => TalkAttachKind.text,
  'pdf' => TalkAttachKind.pdf,
  _ => null,
};

/// 텍스트의 `textType`(저장 확장자).
TalkTextType talkTextTypeOf(String name) => switch (talkExtensionOf(name)) {
  'md' || 'markdown' => TalkTextType.md,
  'json' => TalkTextType.json,
  'csv' => TalkTextType.csv,
  _ => TalkTextType.txt,
};

/// 네이티브 `MediaPrep` 채널(Kotlin `MediaPrep.kt`, Swift `MediaPrep.swift` — Swift 미검증).
abstract final class MediaPrepChannel {
  static const MethodChannel _ch = MethodChannel('io.initl.agettalk/media_prep');

  /// 긴 변·품질(소유자 결정 §12.4).
  static const int maxSide = 2048;
  static const int quality = 85;

  /// `{path, width, height, bytes, thumb?}`. 다시 인코딩했으면 [path] 는 새 파일이다.
  static Future<({String path, int width, int height, int bytes, Uint8List? thumb})> prepareImage(
    String path,
  ) async {
    final Map<String, Object?>? r;
    try {
      r = await _ch.invokeMapMethod<String, Object?>('prepareImage', {
        'path': path,
        'maxSide': maxSide,
        'quality': quality,
      });
    } on PlatformException catch (e) {
      // 원본(PNG·GIF·WebP)이 한 변 8192 px 또는 2,400만 화소를 넘는다: Bridge 도 거부하니 올리지 않는다.
      if (e.code == 'media.dimensions') throw const TalkAttachPrepError('attach.dimensions');
      rethrow;
    }
    final out = r?['path'];
    final w = r?['width'];
    final h = r?['height'];
    final n = r?['bytes'];
    if (out is! String || w is! int || h is! int || n is! int || w < 1 || h < 1 || n < 1) {
      throw const FormatException('prepareImage');
    }
    return (path: out, width: w, height: h, bytes: n, thumb: _thumb(r?['thumb']));
  }

  /// 클립보드에 사진이 있나. 알 수 없으면 false(글 붙여넣기로 간다).
  static Future<bool> hasImage() async {
    try {
      return await _ch.invokeMethod<bool>('hasImage') ?? false;
    } on Object {
      return false;
    }
  }

  /// 클립보드의 사진을 임시 파일로 쓴다(iOS 만). 사진이 없거나 붙여넣기를 허락하지 않으면 null.
  static Future<({String path, String name, int bytes})?> pasteImage() async {
    final r = await _ch.invokeMapMethod<String, Object?>('pasteImage');
    if (r == null) return null;
    final path = r['path'];
    final name = r['name'];
    final n = r['bytes'];
    if (path is! String || name is! String || n is! int || n < 1) {
      throw const FormatException('pasteImage');
    }
    return (path: path, name: name, bytes: n);
  }

  /// `{thumb?, durationMs?, width?, height?}`. 실패하면 모두 null(영상은 그래도 보낸다).
  static Future<({Uint8List? thumb, int? durationMs})> posterFrame(String path) async {
    try {
      final r = await _ch.invokeMapMethod<String, Object?>('posterFrame', {'path': path});
      final d = r?['durationMs'];
      return (
        thumb: _thumb(r?['thumb']),
        durationMs: d is int && d >= 0 && d <= TalkAttachLimits.maxDurationMs ? d : null,
      );
    } on Object {
      return (thumb: null, durationMs: null);
    }
  }

  /// 썸네일은 JPEG 이고 64 KiB 이하일 때만 쓴다.
  static Uint8List? _thumb(Object? v) {
    if (v is! Uint8List || v.isEmpty || v.length > TalkAttachLimits.maxThumbBytes) return null;
    if (v.length < 3 || v[0] != 0xff || v[1] != 0xd8 || v[2] != 0xff) return null;
    return v;
  }
}

/// 실제 기기의 고르기(플러그인). 위젯 시험에서는 쓰지 않는다.
class PlatformAttachPicker implements TalkAttachPicker {
  const PlatformAttachPicker();

  static final ImagePicker _images = ImagePicker();

  /// 문서 선택기에 보일 형식. iOS 는 UTI, Android 는 MIME·확장자로 거른다.
  static const fs.XTypeGroup _docs = fs.XTypeGroup(
    label: '문서',
    extensions: ['md', 'markdown', 'txt', 'json', 'csv', 'pdf'],
    mimeTypes: [
      'text/markdown',
      'text/x-markdown',
      'text/plain',
      'application/json',
      'text/csv',
      'text/comma-separated-values',
      'application/pdf',
    ],
    uniformTypeIdentifiers: [
      'net.daringfireball.markdown',
      'public.plain-text',
      'public.json',
      'public.comma-separated-values-text',
      'com.adobe.pdf',
    ],
  );

  Future<TalkPicked> _of(XFile f, TalkPickFrom from) async => TalkPicked(
    path: f.path,
    name: f.name,
    length: await f.length(),
    from: from,
  );

  @override
  Future<List<TalkPicked>> camera() async {
    // 원본을 받고 다시 인코딩은 MediaPrep 이 한다(앨범 권한이 필요 없게 전체 메타데이터는 묻지 않음).
    final f = await _images.pickImage(source: ImageSource.camera, requestFullMetadata: false);
    return f == null ? const [] : [await _of(f, TalkPickFrom.camera)];
  }

  @override
  Future<List<TalkPicked>> library({required int limit}) async {
    if (limit < 1) return const [];
    final List<XFile> picked;
    if (limit == 1) {
      final one = await _images.pickMedia(requestFullMetadata: false);
      picked = one == null ? const [] : [one];
    } else {
      picked = await _images.pickMultipleMedia(limit: limit, requestFullMetadata: false);
    }
    return [for (final f in picked.take(limit)) await _of(f, TalkPickFrom.library)];
  }

  @override
  Future<List<TalkPicked>> files() async {
    final picked = await fs.openFiles(acceptedTypeGroups: const [_docs]);
    return [for (final f in picked) await _of(f, TalkPickFrom.files)];
  }

  @override
  Future<bool> hasClipboardImage() => MediaPrepChannel.hasImage();

  @override
  Future<List<TalkPicked>> paste() async {
    final r = await MediaPrepChannel.pasteImage();
    if (r == null) return const [];
    return [TalkPicked(path: r.path, name: r.name, length: r.bytes, from: TalkPickFrom.clipboard)];
  }

  /// 두 경로가 같은 파일인가(iOS 는 `/var` 와 `/private/var` 처럼 다른 글로 줄 수 있다). 모르면 true:
  /// 올릴 원본을 지우는 것보다 사본이 남는 편이 낫다(남은 것은 attach_sweep.dart 가 지운다).
  static Future<bool> _sameFile(String a, String b) async {
    if (a == b) return true;
    try {
      return await FileSystemEntity.identical(a, b);
    } on Object {
      return true;
    }
  }

  @override
  Future<TalkAttachDraft> prepare(TalkPicked p, TalkAttachKind kind) async {
    switch (kind) {
      case TalkAttachKind.image:
        final r = await MediaPrepChannel.prepareImage(p.path);
        // 다시 인코딩했으면 피커의 원본 사본은 더 쓰지 않는다.
        if (!await _sameFile(r.path, p.path)) unawaited(FileAttachSource(p.path, p.length).discard());
        return TalkAttachDraft(
          kind: kind,
          name: p.name,
          source: FileAttachSource(r.path, r.bytes),
          thumb: r.thumb,
          width: r.width,
          height: r.height,
        );
      case TalkAttachKind.video:
        final r = await MediaPrepChannel.posterFrame(p.path);
        return TalkAttachDraft(
          kind: kind,
          name: p.name,
          source: FileAttachSource(p.path, p.length),
          thumb: r.thumb,
          durationMs: r.durationMs,
        );
      case TalkAttachKind.text:
        return TalkAttachDraft(
          kind: kind,
          name: p.name,
          source: FileAttachSource(p.path, p.length),
          textType: talkTextTypeOf(p.name),
        );
      case TalkAttachKind.pdf:
        return TalkAttachDraft(
          kind: kind,
          name: p.name,
          source: FileAttachSource(p.path, p.length),
        );
    }
  }
}
