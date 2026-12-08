// L13 즐겨찾기(템플릿만), L14 SQL 편집기 들여쓰기·미리보기 20행.
import 'package:agettalk/protocol/rooms.dart';
import 'package:agettalk/session/query_favorites.dart';
import 'package:agettalk/ui/widgets/command_input.dart';
import 'package:agettalk/ui/widgets/db_result.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

TextEditingValue at(String text, [int? offset]) => TextEditingValue(
  text: text,
  selection: TextSelection.collapsed(offset: offset ?? text.length),
);

void main() {
  test('a new line keeps the indentation of the line above', () {
    const before = '@c SELECT a\n    FROM t';
    final typed = at('$before\n');
    final v = sqlAutoIndent(at(before), typed);
    expect(v.text, '$before\n    ');
    expect(v.selection.baseOffset, v.text.length);
    // After `(`: two more.
    final open = sqlAutoIndent(at('@c SELECT ('), at('@c SELECT (\n'));
    expect(open.text, '@c SELECT (\n  ');
    // Anything but one typed new line is left alone (paste, delete).
    final paste = at('@c x\n  y\n');
    expect(sqlAutoIndent(at('@c x'), paste), paste);
    expect(sqlAutoIndent(at('\n'), at('\n\n', 1)).text, '\n\n');
  });

  test('indent and outdent move the selected lines but never the first', () {
    const text = '@c SELECT a\nFROM t\nWHERE x = 1';
    final all = TextEditingValue(
      text: text,
      selection: const TextSelection(baseOffset: 0, extentOffset: text.length),
    );
    final indented = indentLines(all, outdent: false);
    expect(indented.text, '@c SELECT a\n  FROM t\n  WHERE x = 1');
    expect(indented.selection.extentOffset, indented.text.length);
    final back = indentLines(indented, outdent: true);
    expect(back.text, text);
    // A cursor on one line moves that line only.
    final one = indentLines(at(text, text.indexOf('FROM') + 2), outdent: false);
    expect(one.text, '@c SELECT a\n  FROM t\nWHERE x = 1');
    expect(one.selection.baseOffset, one.text.indexOf('FROM') + 2);
    // The first line alone: nothing.
    expect(indentLines(at('@c SELECT 1', 3), outdent: false).text, '@c SELECT 1');
  });

  test('favorites keep templates only when saved, per kind, bounded', () {
    final f = QueryFavorites();
    expect(f.add(RoomKind.db, 'SELECT * FROM t WHERE id = :id  '), isTrue);
    expect(f.of(RoomKind.db), ['SELECT * FROM t WHERE id = :id']);
    expect(f.of(RoomKind.ssh), isEmpty);
    expect(f.add(RoomKind.db, '   '), isFalse);
    expect(f.add(RoomKind.db, 'x' * (QueryFavorites.maxBytes + 1)), isFalse);
    for (var i = 0; i < QueryFavorites.maxItems + 5; i++) {
      f.add(RoomKind.db, 'q$i');
    }
    expect(f.of(RoomKind.db), hasLength(QueryFavorites.maxItems));
    expect(f.of(RoomKind.db).first, 'q${QueryFavorites.maxItems + 4}');
    f.remove(RoomKind.db, 'q${QueryFavorites.maxItems + 4}');
    expect(f.of(RoomKind.db), hasLength(QueryFavorites.maxItems - 1));
  });

  test('the DB card previews 20 rows', () {
    expect(dbPreviewRows, 20);
  });
}
