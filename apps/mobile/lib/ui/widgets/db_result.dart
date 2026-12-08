/// DB 결과 (요청서 §7 "결과 카드 구조").
///
/// 요약(상태·받은 행 수·실행 시간·대상 DB·잘림) → 첫 행 카드(주요 필드 2~4개, "전체 필드")
/// → 전체 화면 표([DbTableScreen]). 값은 태그대로 그린다: NULL·빈 문자열·0·false 를 서로 다르게,
/// `bool`·`other` 는 태그 표시, BLOB/bytea 는 크기만, 긴 문자열·JSON 은 펼쳐 보기.
/// 결과 복사·내보내기는 막혀 있다(선택 가능한 텍스트도 쓰지 않는다).
library;

import 'package:flutter/material.dart';

import '../../protocol/rooms.dart';
import '../../session/room_models.dart';
import '../room_text.dart';
import '../screens/db_table_screen.dart';
import '../theme.dart';
import 'safe_cli_text.dart';

/// 카드에 미리 보여 줄 행 수와 행마다 필드 수.
const int dbPreviewRows = 20;
const int dbKeyFields = 4;

/// 접지 않고 보여 줄 셀 글자 수.
const int dbCellFoldChars = 80;

class DbResultView extends StatelessWidget {
  const DbResultView({super.key, required this.entry, required this.target});

  final CommandEntry entry;
  final String target;

  @override
  Widget build(BuildContext context) {
    final e = entry;
    final cols = e.columns ?? const <DbColumn>[];
    final done = e.dbDone;
    final theme = Theme.of(context);
    final p = AppPalette.of(context);
    final db = TargetParts.parse(target).database;
    final failed =
        e.state == CommandState.failed || e.state == CommandState.rejected;
    final zero =
        done != null && done.rowCount == 0 && done.affected == null && !failed;
    final stat = theme.textTheme.bodySmall?.copyWith(color: p.text);

    return Column(
      key: const ValueKey('db-result'),
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Container(
          key: const ValueKey('db-summary'),
          margin: const EdgeInsets.only(top: Space.x2),
          padding: const EdgeInsets.symmetric(
            horizontal: Space.x3,
            vertical: Space.x2 + 2,
          ),
          decoration: BoxDecoration(
            color: p.surfaceAlt,
            borderRadius: BorderRadius.circular(Radii.control),
            border: Border.all(color: p.border),
          ),
          child: Wrap(
            spacing: Space.x3,
            runSpacing: Space.x1,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              Text('상태 ${commandStateLabel(e)}', style: stat),
              if (done != null) Text('받은 행 ${done.rowCount}개', style: stat),
              if (done?.affected != null)
                Text(
                  '영향받은 행 ${done!.affected} (드라이버 보고)',
                  key: const ValueKey('db-affected'),
                  style: stat,
                ),
              if (done != null)
                Text(
                  '실행 ${formatElapsed(Duration(milliseconds: done.elapsedMs))}',
                  style: stat,
                ),
              if (db != null)
                PlainRemoteText('DB $db', style: theme.textTheme.bodySmall),
              Text(
                e.truncated == null
                    ? (done == null ? '받는 중' : '잘림 없음')
                    : '잘림: ${e.truncated == TruncReason.rows ? '200행' : '2 MiB'} 상한, 더 있을 수 있음',
                key: const ValueKey('db-truncated'),
                style: e.truncated == null
                    ? theme.textTheme.bodySmall
                    : theme.textTheme.bodySmall?.copyWith(
                        color: p.danger,
                        fontWeight: FontWeight.w700,
                      ),
              ),
            ],
          ),
        ),
        if (zero)
          Padding(
            padding: const EdgeInsets.all(Space.x2),
            child: Text(
              '조건에 맞는 데이터 없음',
              key: const ValueKey('db-empty'),
              style: theme.textTheme.bodySmall,
            ),
          ),
        for (var i = 0; i < e.rows.length && i < dbPreviewRows; i++)
          _RowCard(columns: cols, row: e.rows[i], index: i),
        if (e.rows.isNotEmpty)
          Padding(
            padding: const EdgeInsets.only(top: Space.x1),
            child: Row(
              children: [
                Expanded(
                  child: Align(
                    alignment: AlignmentDirectional.centerStart,
                    child: TextButton.icon(
                      key: const ValueKey('db-open-table'),
                      icon: const Icon(Icons.table_chart_outlined, size: 18),
                      label: Text('표로 보기 (${e.rows.length}행)'),
                      onPressed: () => Navigator.of(context).push(
                        MaterialPageRoute<void>(
                          builder: (_) =>
                              DbTableScreen(columns: cols, rows: e.rows),
                        ),
                      ),
                    ),
                  ),
                ),
                const Tooltip(
                  message: '결과 복사·내보내기는 허용되지 않습니다',
                  child: IconButton(
                    key: ValueKey('db-copy-disabled'),
                    onPressed: null,
                    iconSize: 18,
                    icon: Icon(Icons.copy_rounded),
                  ),
                ),
                const Tooltip(
                  message: '결과 복사·내보내기는 허용되지 않습니다',
                  child: IconButton(
                    key: ValueKey('db-export-disabled'),
                    onPressed: null,
                    iconSize: 18,
                    icon: Icon(Icons.ios_share),
                  ),
                ),
              ],
            ),
          ),
        if (e.rows.length > dbPreviewRows)
          Text(
            '${e.rows.length}행 중 $dbPreviewRows행만 카드로 표시',
            style: theme.textTheme.bodySmall,
          ),
      ],
    );
  }
}

class _RowCard extends StatelessWidget {
  const _RowCard({
    required this.columns,
    required this.row,
    required this.index,
  });

  final List<DbColumn> columns;
  final List<DbCell> row;
  final int index;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final n = row.length < dbKeyFields ? row.length : dbKeyFields;
    return Container(
      key: ValueKey('db-row-$index'),
      margin: const EdgeInsets.only(top: Space.x2),
      padding: const EdgeInsets.fromLTRB(
        Space.x3,
        Space.x2,
        Space.x1,
        Space.x1,
      ),
      decoration: BoxDecoration(
        color: p.surfaceAlt,
        borderRadius: BorderRadius.circular(Radii.control),
        border: Border.all(color: p.border),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          for (var i = 0; i < n; i++)
            DbFieldLine(name: _colName(columns, i), cell: row[i]),
          if (row.isNotEmpty)
            Align(
              alignment: Alignment.centerRight,
              child: TextButton(
                key: ValueKey('db-row-all-$index'),
                onPressed: () => showDbRowDetail(context, columns, row, index),
                child: Text('전체 필드 (${row.length})'),
              ),
            ),
        ],
      ),
    );
  }
}

String _colName(List<DbColumn> cols, int i) =>
    i < cols.length ? cols[i].name : '#${i + 1}';

/// 행 하나의 전체 필드.
Future<void> showDbRowDetail(
  BuildContext context,
  List<DbColumn> columns,
  List<DbCell> row,
  int index,
) => showModalBottomSheet<void>(
  context: context,
  isScrollControlled: true,
  useSafeArea: true,
  showDragHandle: true,
  builder: (_) => DraggableScrollableSheet(
    expand: false,
    initialChildSize: 0.8,
    // 열은 최대 4,096개: 보이는 필드만 만든다.
    builder: (context, scroll) => ListView.builder(
      key: const ValueKey('db-row-detail'),
      controller: scroll,
      padding: const EdgeInsets.fromLTRB(Space.x5, 0, Space.x5, Space.x6),
      itemCount: row.length + 1,
      itemBuilder: (context, i) => i == 0
          ? Padding(
              padding: const EdgeInsets.only(bottom: 8),
              child: Text(
                '${index + 1}번째 행 · 전체 필드',
                style: Theme.of(context).textTheme.titleMedium,
              ),
            )
          : DbFieldLine(
              name: _colName(columns, i - 1),
              type: i - 1 < columns.length ? columns[i - 1].type : null,
              cell: row[i - 1],
            ),
    ),
  ),
);

class DbFieldLine extends StatelessWidget {
  const DbFieldLine({
    super.key,
    required this.name,
    required this.cell,
    this.type,
  });

  final String name;
  final String? type;
  final DbCell cell;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 2),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          PlainRemoteText(
            type == null ? name : '$name ($type)',
            style: theme.textTheme.labelSmall,
          ),
          DbCellView(cell: cell),
        ],
      ),
    );
  }
}

/// 셀 하나. 태그에 따라 다르게 그린다. 값은 바꾸지 않는다(숫자·시간 원문 그대로).
class DbCellView extends StatefulWidget {
  const DbCellView({super.key, required this.cell, this.compact = false});

  final DbCell cell;

  /// 표 칸: 한 줄로 접는다(펼치기는 행 상세에서).
  final bool compact;

  @override
  State<DbCellView> createState() => _DbCellViewState();
}

class _DbCellViewState extends State<DbCellView> {
  bool _expanded = false;

  @override
  Widget build(BuildContext context) {
    final c = widget.cell;
    final p = AppPalette.of(context);
    final mono = AppFonts.monoStyle(fontSize: 13, color: p.text);
    final marker = TextStyle(fontStyle: FontStyle.italic, color: p.textMuted);

    Widget tagged(String tag, Widget value) => Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        _Tag(tag),
        const SizedBox(width: 4),
        Flexible(child: value),
      ],
    );

    switch (c.tag) {
      case DbCellTag.nullValue:
        return Semantics(
          label: 'NULL 값',
          child: Container(
            key: const ValueKey('cell-null'),
            padding: const EdgeInsets.symmetric(horizontal: 6),
            decoration: BoxDecoration(
              color: p.surface,
              borderRadius: BorderRadius.circular(4),
              border: Border.all(color: p.border),
            ),
            child: Text(
              'NULL',
              style: marker.copyWith(fontWeight: FontWeight.bold),
            ),
          ),
        );
      case DbCellTag.masked:
        // L8: Bridge 가 가린 값. 값·길이·NULL 여부가 오지 않으므로 보여 줄 것도 없다.
        return Semantics(
          label: '가려진 값',
          child: Text(
            '••••  (가려짐)',
            key: const ValueKey('cell-masked'),
            style: marker,
          ),
        );
      case DbCellTag.bytes:
        return tagged(
          'bytes',
          Text(
            '${formatBytes(c.len ?? 0)} (내용 표시 안 함)',
            key: const ValueKey('cell-bytes'),
            style: marker,
          ),
        );
      case DbCellTag.other:
        return tagged(
          'other',
          PlainRemoteText(
            '${c.v ?? '?'}${c.len == null ? '' : ' · ${formatBytes(c.len!)}'} (해석하지 않음)',
            style: marker,
          ),
        );
      case DbCellTag.bool_:
        return tagged(
          'bool',
          Text(c.v ?? '', key: const ValueKey('cell-bool'), style: mono),
        );
      case DbCellTag.int_ || DbCellTag.dec:
        return Text(c.v ?? '', key: const ValueKey('cell-number'), style: mono);
      case DbCellTag.str || DbCellTag.json || DbCellTag.dt:
        final v = c.v ?? '';
        if (c.tag == DbCellTag.str && v.isEmpty) {
          return Semantics(
            label: '빈 문자열',
            child: Text(
              '""  (빈 문자열)',
              key: const ValueKey('cell-empty-string'),
              style: marker,
            ),
          );
        }
        final long = v.length > dbCellFoldChars || v.contains('\n');
        final show = widget.compact || (long && !_expanded);
        final trunc = c.trunc == true
            ? ' … (잘림${c.len == null ? '' : ', 원본 ${formatBytes(c.len!)}'})'
            : '';
        final text = PlainRemoteText(
          show && long
              ? '${v.substring(0, v.length.clamp(0, dbCellFoldChars)).split('\n').first}…'
              : capDisplayLines(v),
          style: mono,
          maxLines: widget.compact ? 1 : null,
        );
        final body = Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          mainAxisSize: MainAxisSize.min,
          children: [
            c.tag == DbCellTag.str ? text : tagged(c.tag.wire, text),
            if (trunc.isNotEmpty)
              Text(trunc, style: TextStyle(color: p.danger, fontSize: 12)),
            if (long && !widget.compact)
              TextButton(
                onPressed: () => setState(() => _expanded = !_expanded),
                child: Text(_expanded ? '접기' : '펼쳐 보기'),
              ),
          ],
        );
        return body;
    }
  }
}

class _Tag extends StatelessWidget {
  const _Tag(this.text);

  final String text;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 5),
      decoration: BoxDecoration(
        border: Border.all(color: p.border),
        borderRadius: BorderRadius.circular(4),
      ),
      child: Text(text, style: TextStyle(fontSize: 11, color: p.textMuted)),
    );
  }
}
