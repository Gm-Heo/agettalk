// 첨부 사본 파일: FileAttachSource(조각 읽기·해시·지우기)와 앱을 켤 때의 사본 정리(attach_sweep.dart).
// 임시 파일은 D: 의 프로젝트 .dart_tool 아래에 만들고 끝나면 지운다.
import 'dart:io';
import 'dart:typed_data';

import 'package:agettalk/session/attach_sweep.dart';
import 'package:agettalk/session/talk_uploads.dart';
import 'package:crypto/crypto.dart' show sha256;
import 'package:flutter_test/flutter_test.dart';

const String uuidA = '0f8fad5b-d9cb-469f-a165-70867728950e';
const String uuidB = '7c9e6679-7425-40de-944b-e07fc1f90ae7';

void main() {
  late Directory tmp;

  setUp(() {
    // 시험은 apps/mobile 에서 돈다: D: 의 .dart_tool 아래(무시되는 폴더).
    final base = Directory('.dart_tool/attach_test')..createSync(recursive: true);
    tmp = base.createTempSync('run_');
  });

  tearDown(() {
    if (tmp.existsSync()) tmp.deleteSync(recursive: true);
  });

  final old = DateTime(2026, 12, 1);
  final before = DateTime(2026, 12, 14);

  File file(String rel, {int n = 4, DateTime? modified}) {
    final f = File('${tmp.path}/$rel')..parent.createSync(recursive: true);
    f.writeAsBytesSync(List<int>.filled(n, 7));
    f.setLastModifiedSync(modified ?? old);
    return f;
  }

  group('FileAttachSource', () {
    test('reads parts at offsets, hashes the whole file, and discard deletes it', () async {
      final bytes = Uint8List.fromList([for (var i = 0; i < 300 * 1024; i++) i % 251]);
      final f = File('${tmp.path}/$uuidA/clip.mp4')..parent.createSync();
      f.writeAsBytesSync(bytes);
      final s = FileAttachSource(f.path, bytes.length);
      expect(await s.read(0, 128 * 1024), bytes.sublist(0, 128 * 1024));
      expect(await s.read(256 * 1024, bytes.length - 256 * 1024), bytes.sublist(256 * 1024));
      expect(await s.read(128 * 1024, 10), bytes.sublist(128 * 1024, 128 * 1024 + 10));
      await expectLater(s.read(bytes.length - 5, 10), throwsA(isA<FileSystemException>()));
      expect(await s.sha256(), 'sha256:${sha256.convert(bytes)}');
      await s.discard();
      expect(f.existsSync(), isFalse);
      // 비게 된 고르기 폴더({cacheDir}/{UUID})도 지운다.
      expect(Directory('${tmp.path}/$uuidA').existsSync(), isFalse);
      await expectLater(s.read(0, 1), throwsStateError);
    });

    test('a source that is not owned is never deleted', () async {
      final f = file('keep.pdf');
      final s = FileAttachSource(f.path, 4, owned: false);
      expect(await s.read(0, 4), [7, 7, 7, 7]);
      await s.discard();
      expect(f.existsSync(), isTrue);
    });

    test('a picker folder that still has other files is kept', () async {
      final a = file('$uuidB/a.jpg');
      final b = file('$uuidB/b.jpg');
      await FileAttachSource(a.path, 4).discard();
      expect(a.existsSync(), isFalse);
      expect(b.existsSync(), isTrue);
      expect(Directory('${tmp.path}/$uuidB').existsSync(), isTrue);
    });
  });

  group('sweep of picker copies', () {
    test('android: picker folders, camera files and attach-prep go; anything else stays', () async {
      final pick = file('$uuidA/IMG_1.jpg');
      final camera = file('${uuidB}1234567890.jpg');
      final prep = file('attach-prep/x.jpg');
      final fresh = file('$uuidB/new.pdf', modified: before.add(const Duration(minutes: 1)));
      // 건드리면 안 되는 것들.
      final other = file('flutter_engine/cache.bin');
      final plain = file('notes.txt');
      // 대문자 UUID 폴더(Windows 는 대소문자를 가리지 않아 uuidA 와 다른 값을 쓴다).
      final upper = file('9B2D5F3A-1C4E-4F6A-8B7C-0D1E2F3A4B5C/x.jpg');
      final nested = file('7c9e6679-7425-40de-944b-e07fc1f90aaa/sub/x.jpg');
      final iosShape = file('image_picker_${uuidA.toUpperCase()}.jpg');
      final n = await sweepAttachCopies(tmp, before: before, platform: AttachSweepPlatform.android);
      expect(n, 3);
      expect(pick.existsSync(), isFalse);
      expect(Directory('${tmp.path}/$uuidA').existsSync(), isFalse);
      expect(camera.existsSync(), isFalse);
      expect(prep.existsSync(), isFalse);
      expect(Directory('${tmp.path}/attach-prep').existsSync(), isTrue, reason: 'MediaPrep reuses it');
      expect(fresh.existsSync(), isTrue, reason: 'this run');
      for (final f in [other, plain, upper, nested, iosShape]) {
        expect(f.existsSync(), isTrue, reason: f.path);
      }
    });

    test('ios: image_picker_ files, *-Inbox and attach-prep go; uuid folders stay', () async {
      final picked = file('image_picker_${uuidA.toUpperCase()}-1234-0000ABCD.jpg');
      final inbox = file('io.initl.agettalk-Inbox/spec.pdf');
      final prep = file('attach-prep/y.jpg');
      final uuidDir = file('$uuidA/IMG_1.jpg');
      final other = file('image_picker.txt');
      final n = await sweepAttachCopies(tmp, before: before, platform: AttachSweepPlatform.ios);
      expect(n, 3);
      expect(picked.existsSync(), isFalse);
      expect(inbox.existsSync(), isFalse);
      expect(prep.existsSync(), isFalse);
      expect(uuidDir.existsSync(), isTrue);
      expect(other.existsSync(), isTrue);
    });

    test('a missing root is not an error', () async {
      final n = await sweepAttachCopies(
        Directory('${tmp.path}/missing'),
        before: before,
        platform: AttachSweepPlatform.android,
      );
      expect(n, 0);
    });
  });
}
