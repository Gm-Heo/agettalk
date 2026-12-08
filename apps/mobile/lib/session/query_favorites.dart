/// 즐겨찾기: 질의·명령 **템플릿만** (요청서 §7 "즐겨찾기에는 쿼리 템플릿만 보관한다", L13).
///
/// - 사용자가 "즐겨찾기에 저장"을 누를 때만 넣는다. 보낸 명령·결과·비밀을 자동으로 넣지 않는다.
/// - 이 앱 프로세스의 메모리에만 있다(디스크·Bridge 로 가지 않는다). 앱을 끝내면 사라진다.
/// - 방 종류(SSH·DB)별로 따로, 각각 [maxItems] 개, 항목마다 [maxBytes] 바이트까지.
library;

import 'dart:convert';

import 'package:flutter/foundation.dart';

import '../protocol/rooms.dart';

class QueryFavorites extends ChangeNotifier {
  static const int maxItems = 20;
  static const int maxBytes = 4096;

  final Map<RoomKind, List<String>> _items = {};

  List<String> of(RoomKind kind) => List.unmodifiable(_items[kind] ?? const []);

  /// 템플릿을 맨 앞에 넣는다(이미 있으면 앞으로 옮긴다). 빈 것·너무 긴 것은 넣지 않고 false.
  /// 가득 차면 가장 오래된 것을 뺀다.
  bool add(RoomKind kind, String template) {
    final t = template.trimRight();
    if (t.trim().isEmpty || utf8.encode(t).length > maxBytes) return false;
    final list = _items.putIfAbsent(kind, () => [])
      ..remove(t)
      ..insert(0, t);
    if (list.length > maxItems) list.removeRange(maxItems, list.length);
    notifyListeners();
    return true;
  }

  void remove(RoomKind kind, String template) {
    if (_items[kind]?.remove(template) ?? false) notifyListeners();
  }
}
