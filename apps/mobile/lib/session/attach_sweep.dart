/// 첨부 사본 정리(docs/design/attachments.md §3.3 "보냈거나 24시간이 지나면 사본을 지운다").
///
/// 앱을 켤 때 한 번, 앞선 실행이 남긴 고르기 사본과 `MediaPrep` 결과를 지운다(올리기 줄은 메모리에만
/// 있어 앞선 실행의 사본은 쓸 일이 없다). **이 앱의 코드나 고른 플러그인이 만든다고 알려진 모양만**
/// 지운다. 그 밖의 파일·폴더, 링크, 하위 폴더 안은 건드리지 않는다. 기준 시각([before]) 뒤에 바뀐 것은
/// 지금 실행의 것이라 남긴다.
///
/// 플러그인 소스에서 확인한 위치(pub cache, 2026-12-14):
/// - Android `file_selector_android` 0.5.2+11 `FileUtils.getPathFromCopyOfFileFromUri`:
///   `{cacheDir}/{UUID}/{이름}`.
/// - Android `image_picker_android` 0.8.13+25 `FileUtils`(앨범): `{cacheDir}/{UUID}/{이름}`,
///   `ImagePickerDelegate.createTemporaryWritableFile`(카메라): `{cacheDir}/{UUID}{숫자}.jpg|.mp4`.
/// - iOS `image_picker_ios` 0.8.13+16 `ImagePickerPhotoAssetUtil.temporaryFilePath`:
///   `NSTemporaryDirectory()/image_picker_{GUID}…`.
/// - iOS `file_selector_ios` 0.5.3+7 `UIDocumentPicker(asCopy: true)`: 시스템이 `tmp/{번들}-Inbox/` 에
///   복사한다(시스템 규칙, 기기에서 미확인).
/// - 이 앱: `{cacheDir 또는 tmp}/attach-prep/`(`MediaPrep` 의 다시 인코딩 결과).
library;

import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';

/// `MediaPrep` 이 쓰는 폴더 이름(Kotlin·Swift 와 같음).
const String attachPrepDir = 'attach-prep';

final RegExp _uuid = RegExp(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$');
final RegExp _androidCamera = RegExp(
  r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}[0-9]+\.(jpg|mp4)$',
);
final RegExp _iosPicker = RegExp(
  r'^image_picker_[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}',
);
final RegExp _iosInbox = RegExp(r'^[A-Za-z0-9.\-]+-Inbox$');

/// 어느 플랫폼의 규칙으로 지우나.
enum AttachSweepPlatform { android, ios }

/// 이 폴더 이름이 고르기 사본 폴더(`{cacheDir}/{UUID}`)의 모양이다(Android).
bool isPickerCopyDirName(String name) => _uuid.hasMatch(name);

String _name(String path) {
  final s = path.replaceAll(r'\', '/');
  final i = s.lastIndexOf('/');
  return i < 0 ? s : s.substring(i + 1);
}

/// [root](Android `cacheDir`, iOS `NSTemporaryDirectory()`) 의 남은 사본을 지운다. 지운 파일 수.
/// 실패는 삼킨다(다음 실행에서 다시).
Future<int> sweepAttachCopies(
  Directory root, {
  required DateTime before,
  required AttachSweepPlatform platform,
}) async {
  var n = 0;
  final List<FileSystemEntity> top;
  try {
    top = await root.list(followLinks: false).toList();
  } on Object {
    return 0;
  }
  for (final e in top) {
    final name = _name(e.path);
    try {
      if (e is Directory) {
        final owned =
            name == attachPrepDir ||
            (platform == AttachSweepPlatform.android && isPickerCopyDirName(name)) ||
            (platform == AttachSweepPlatform.ios && _iosInbox.hasMatch(name));
        if (!owned) continue;
        n += await _sweepFlatDir(e, before, removeIfEmpty: name != attachPrepDir);
      } else if (e is File) {
        final owned = switch (platform) {
          AttachSweepPlatform.android => _androidCamera.hasMatch(name),
          AttachSweepPlatform.ios => _iosPicker.hasMatch(name),
        };
        if (owned && await _old(e, before)) {
          await e.delete();
          n++;
        }
      }
      // 링크(Link)는 따라가지도 지우지도 않는다.
    } on Object {
      // 지우는 중 사라졌거나 권한이 없다: 넘어간다.
    }
  }
  return n;
}

/// 폴더 바로 아래의 일반 파일만 지운다. 하위 폴더·링크가 있으면 그 폴더는 우리 모양이 아니라 건드리지
/// 않는다. [removeIfEmpty] 면 비었을 때 폴더도 지운다(재귀 삭제 없음).
Future<int> _sweepFlatDir(Directory d, DateTime before, {required bool removeIfEmpty}) async {
  final items = await d.list(followLinks: false).toList();
  if (items.any((x) => x is! File)) return 0;
  var n = 0;
  for (final f in items.cast<File>()) {
    if (await _old(f, before)) {
      await f.delete();
      n++;
    }
  }
  if (removeIfEmpty && n == items.length) {
    try {
      await d.delete(); // 비었을 때만 된다(recursive 아님).
    } on Object {
      // 그 사이 새 파일이 생겼다.
    }
  }
  return n;
}

Future<bool> _old(File f, DateTime before) async {
  final t = (await f.stat()).modified;
  return t.isBefore(before);
}

/// 보낸·뺀 사본을 지운 뒤, 그 사본이 들어 있던 고르기 폴더(`{cacheDir}/{UUID}`)가 비었으면 지운다.
Future<void> removeEmptyPickerDir(String filePath) async {
  final dir = File(filePath).parent;
  if (!isPickerCopyDirName(_name(dir.path))) return;
  try {
    await dir.delete(); // 비었을 때만.
  } on Object {
    // 다른 파일이 남았거나 이미 없다.
  }
}

/// 앱을 켤 때 한 번. 네이티브가 알려 준 캐시 폴더에서 지운다. 시험·다른 플랫폼에서는 아무것도 안 한다.
Future<void> sweepAttachCopiesAtStartup() async {
  final platform = Platform.isAndroid
      ? AttachSweepPlatform.android
      : Platform.isIOS
      ? AttachSweepPlatform.ios
      : null;
  if (platform == null) return;
  final before = DateTime.now();
  try {
    final root = await const MethodChannel(
      'io.initl.agettalk/media_prep',
    ).invokeMethod<String>('cacheRoot');
    if (root == null || root.isEmpty) return;
    await sweepAttachCopies(Directory(root), before: before, platform: platform);
  } on Object {
    // 채널이 없거나 실패: 다음 실행에서 다시.
  }
}
