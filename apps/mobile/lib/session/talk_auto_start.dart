/// 채팅방을 열 때 꺼진 에이전트 자동 시작(owner request 2026-12-11, 설계 ai-talk-group §5.1).
///
/// - [enabled]: 앱 설정 "채팅방에 들어가면 꺼진 에이전트 자동 시작". 기본 켬.
/// - **이 폰에서 주인이 멈춘 에이전트**(방마다): `participant.state` 는 "주인이 멈춤"과 "Bridge 재시작·
///   크래시로 끝남"을 구분하지 않는다(둘 다 `offline`). 그래서 이 폰의 멈춤만 기억해 자동 시작에서
///   빼고, 주인이 다시 시작하면 지운다. 다른 기기에서 멈춘 것은 모른다.
/// - 저장: 앱 전용 폴더의 작은 파일 하나([FileTalkAutoStartStore], "움직임" 설정과 같은 방식).
///   방·에이전트 id 만 담는다(이름·본문 없음).
library;

import 'dart:io';

import 'package:flutter/foundation.dart';

class TalkAutoStartPrefs extends ChangeNotifier {
  TalkAutoStartPrefs({bool enabled = true, this.store}) : _enabled = enabled; // ignore: prefer_initializing_formals

  /// 앱이 쓰는 기본 인스턴스. 선택과 멈춤 기록은 앱 전용 폴더의 파일에 남는다.
  static final TalkAutoStartPrefs shared = TalkAutoStartPrefs(
    store: FileTalkAutoStartStore.platform(),
  );

  /// 기억하는 (방, 에이전트) 상한. 넘치면 오래된 것부터 버린다.
  static const int maxStopped = 512;

  final TalkAutoStartStore? store;

  bool _enabled;
  bool _touched = false;

  /// 기억 순서를 지키는 (roomId, agentId).
  final Set<(String, String)> _stopped = <(String, String)>{};

  bool get enabled => _enabled;

  set enabled(bool v) {
    _touched = true;
    if (_enabled == v) return;
    _enabled = v;
    notifyListeners();
    _save();
  }

  /// 이 폰에서 주인이 멈춘 에이전트인가.
  bool ownerStopped(String roomId, String agentId) => _stopped.contains((roomId, agentId));

  /// 주인이 이 폰에서 멈췄다.
  void markStopped(String roomId, String agentId) {
    _touched = true;
    final k = (roomId, agentId);
    _stopped.remove(k);
    _stopped.add(k);
    while (_stopped.length > maxStopped) {
      _stopped.remove(_stopped.first);
    }
    _save();
  }

  /// 주인이 다시 시작했다(또는 방·에이전트가 빠졌다).
  void clearStopped(String roomId, String agentId) {
    _touched = true;
    if (_stopped.remove((roomId, agentId))) _save();
  }

  Future<void> _saving = Future<void>.value();

  void _save() {
    final s = store;
    if (s == null) return;
    final text = encode(_enabled, _stopped);
    // 차례로 쓴다: 마지막 상태가 남는다.
    _saving = _saving.then((_) => s.save(text)).catchError((Object _) {});
  }

  /// 저장된 값을 되살린다. 그사이 주인이 이미 바꿨으면 그 값을 둔다.
  Future<void> restore() async {
    final s = store;
    if (s == null) return;
    String? text;
    try {
      text = await s.load();
    } catch (_) {
      return;
    }
    if (_touched || text == null) return;
    final (on, stopped) = decode(text);
    _enabled = on;
    _stopped
      ..clear()
      ..addAll(stopped);
    notifyListeners();
  }

  /// 프로토콜 id 형식(`json_guard` 의 `isProtocolId` 와 같음): 공백·줄바꿈이 없다.
  static final RegExp _id = RegExp(r'^[A-Za-z0-9\-_.:+/=]{1,256}$');

  /// `autostart=on|off` 한 줄 + `stopped=<roomId> <agentId>` 줄들.
  static String encode(bool enabled, Iterable<(String, String)> stopped) {
    final b = StringBuffer('autostart=${enabled ? 'on' : 'off'}\n');
    for (final (r, a) in stopped) {
      b.write('stopped=$r $a\n');
    }
    return b.toString();
  }

  /// 형식이 맞지 않는 줄은 버린다. `autostart` 가 없으면 켬.
  static (bool, List<(String, String)>) decode(String text) {
    var on = true;
    final out = <(String, String)>[];
    for (final line in text.split('\n')) {
      final l = line.trim();
      if (l.startsWith('autostart=')) {
        on = l.substring('autostart='.length).trim() != 'off';
      } else if (l.startsWith('stopped=')) {
        final parts = l.substring('stopped='.length).split(' ');
        if (parts.length == 2 && _id.hasMatch(parts[0]) && _id.hasMatch(parts[1])) {
          out.add((parts[0], parts[1]));
        }
      }
    }
    if (out.length > maxStopped) out.removeRange(0, out.length - maxStopped);
    return (on, out);
  }
}

/// 자동 시작 설정을 저장하는 곳.
abstract interface class TalkAutoStartStore {
  Future<String?> load();
  Future<void> save(String text);
}

/// 파일 하나에 저장한다(새 의존성 없이 앱 전용 폴더, "움직임" 설정의 [FileMotionStore] 와 같은 자리).
/// Android·iOS 밖(테스트 포함)에서는 저장하지 않는다(null): 이번 실행 동안만 남는다.
///
/// **실기기 미검증**: 폴더를 만들거나 쓰지 못하면 조용히 이번 실행 동안만 쓴다.
class FileTalkAutoStartStore implements TalkAutoStartStore {
  const FileTalkAutoStartStore(this.file);

  static FileTalkAutoStartStore? platform() {
    if (kIsWeb) return null;
    final String rel;
    switch (defaultTargetPlatform) {
      case TargetPlatform.android:
        rel = 'files';
      case TargetPlatform.iOS:
        rel = 'Library/Application Support';
      default:
        return null;
    }
    try {
      final root = Directory.systemTemp.parent.path;
      return FileTalkAutoStartStore(File('$root/$rel/agettalk_talk_autostart.txt'));
    } catch (_) {
      return null;
    }
  }

  final File file;

  @override
  Future<String?> load() async {
    if (!await file.exists()) return null;
    return file.readAsString();
  }

  @override
  Future<void> save(String text) async {
    await file.parent.create(recursive: true);
    await file.writeAsString(text, flush: true);
  }
}
