// DB 결과 표: 받은 행 안에서만 검색·정렬한다(서버에 다시 묻지 않는다).
import 'package:agettalk/protocol/rooms.dart';
import 'package:agettalk/ui/screens/db_table_screen.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

DbCell i(String v) => DbCell(tag: DbCellTag.int_, v: v);
DbCell s(String v) => DbCell(tag: DbCellTag.str, v: v);
const nul = DbCell(tag: DbCellTag.nullValue);

void main() {
  test('compareDbCells: numbers by value, NULL always last, text by code unit', () {
    int asc(DbCell? a, DbCell? b) => compareDbCells(a, b, ascending: true);
    int desc(DbCell? a, DbCell? b) => compareDbCells(a, b, ascending: false);
    expect(asc(i('9'), i('10')), lessThan(0), reason: 'not string order');
    expect(asc(i('99999999999999999999'), i('100000000000000000000')), lessThan(0));
    expect(asc(DbCell(tag: DbCellTag.dec, v: '1.5'), i('2')), lessThan(0));
    expect(desc(i('9'), i('10')), greaterThan(0));
    expect(asc(nul, i('1')), greaterThan(0));
    expect(desc(nul, i('1')), greaterThan(0), reason: 'NULL last in both directions');
    expect(asc(null, nul), 0);
    expect(asc(s('B'), s('a')), lessThan(0));
    expect(
      asc(
        const DbCell(tag: DbCellTag.bytes, len: 2),
        const DbCell(tag: DbCellTag.bytes, len: 10),
      ),
      lessThan(0),
    );
  });

  test('dbRowMatches: case-insensitive, only the given columns, NULL by "null"', () {
    final row = [s('Alice'), nul, const DbCell(tag: DbCellTag.bytes, len: 4), i('42')];
    expect(dbRowMatches(row, [0, 1, 2, 3], 'ali'), isTrue);
    expect(dbRowMatches(row, [1, 2, 3], 'ali'), isFalse, reason: 'hidden column');
    expect(dbRowMatches(row, [0, 1, 2, 3], ' NULL '), isTrue);
    expect(dbRowMatches(row, [0, 1, 2, 3], 'nul'), isFalse);
    expect(dbRowMatches(row, [0, 1, 2, 3], '4'), isTrue);
    expect(dbRowMatches(row, [0, 1, 2, 3], ''), isTrue);
    expect(dbRowMatches(row, [9], 'x'), isFalse, reason: 'short rows are safe');
  });

  testWidgets('search filters and sorting cycles asc, desc, received order', (t) async {
    final rows = [
      [i('3'), s('carol')],
      [i('10'), s('alice')],
      [nul, s('bob')],
      [i('1'), s('Alan')],
    ];
    await t.pumpWidget(
      MaterialApp(
        home: DbTableScreen(
          columns: const [
            DbColumn(name: 'id', type: 'INT'),
            DbColumn(name: 'name', type: 'TEXT'),
          ],
          rows: rows,
        ),
      ),
    );

    List<int> order() {
      final keys = t
          .widgetList(find.byWidgetPredicate(
            (w) => w.key is ValueKey<String> &&
                (w.key! as ValueKey<String>).value.startsWith('db-table-row-'),
          ))
          .map((w) => int.parse((w.key! as ValueKey<String>).value.substring(13)))
          .toList();
      return keys;
    }

    expect(order(), [0, 1, 2, 3]);

    await t.tap(find.byKey(const ValueKey('db-sort-0')));
    await t.pump();
    expect(order(), [3, 0, 1, 2], reason: 'ascending by number, NULL last');
    expect(find.byKey(const ValueKey('db-sort-indicator')), findsOneWidget);

    await t.tap(find.byKey(const ValueKey('db-sort-0')));
    await t.pump();
    expect(order(), [1, 0, 3, 2], reason: 'descending, NULL still last');

    await t.tap(find.byKey(const ValueKey('db-sort-0')));
    await t.pump();
    expect(order(), [0, 1, 2, 3], reason: 'back to the received order');
    expect(find.byKey(const ValueKey('db-sort-indicator')), findsNothing);

    await t.enterText(find.byKey(const ValueKey('db-search')), 'al');
    await t.pump();
    expect(order(), [1, 3]);

    await t.enterText(find.byKey(const ValueKey('db-search')), 'zzz');
    await t.pump();
    expect(order(), isEmpty);
    expect(find.byKey(const ValueKey('db-search-empty')), findsOneWidget);
  });
}
