/// DB 결과 전체 화면 표 (요청서 §7 "표 보기"). 가로 스크롤, 열 선택, 열 너비 조정, 행 상세.
///
/// 검색·정렬은 **이미 받은 행에만** 적용한다(서버 재조회 없음, 최대 200행·2 MiB 상한 그대로).
/// 값은 바꾸지 않고 보여 주는 순서와 고르는 행만 바뀐다. 행 번호(#)는 받은 순서의 번호를 그대로
/// 보인다. 복사·내보내기 없음.
library;

import 'package:flutter/material.dart';

import '../../protocol/rooms.dart';
import '../privacy.dart';
import '../theme.dart';
import '../widgets/db_result.dart';
import '../widgets/safe_cli_text.dart';

class DbTableScreen extends StatefulWidget {
  const DbTableScreen({super.key, required this.columns, required this.rows});

  final List<DbColumn> columns;
  final List<List<DbCell>> rows;

  @override
  State<DbTableScreen> createState() => _DbTableScreenState();
}

/// 표에 한 번에 보이는 최대 열 수. 행은 보이는 것만 만들지만 한 행의 칸은 모두 만들므로 열
/// 수를 묶는다(열은 최대 4,096개). 다른 열은 "열 선택"으로 바꿔 본다.
const int kMaxVisibleColumns = 40;

/// 셀 두 개의 순서. NULL·없는 칸은 [ascending] 과 관계없이 마지막이다. 숫자는 값으로, 나머지는
/// 원문 문자열로 비교한다(로캘·형식 해석 없음).
int compareDbCells(DbCell? a, DbCell? b, {required bool ascending}) {
  final aNull = a == null || a.tag == DbCellTag.nullValue;
  final bNull = b == null || b.tag == DbCellTag.nullValue;
  if (aNull || bNull) return aNull == bNull ? 0 : (aNull ? 1 : -1);
  final c = _compareValues(a, b);
  return ascending ? c : -c;
}

int _compareValues(DbCell a, DbCell b) {
  bool numeric(DbCell c) => c.tag == DbCellTag.int_ || c.tag == DbCellTag.dec;
  if (numeric(a) && numeric(b)) {
    final x = a.v ?? '', y = b.v ?? '';
    final bx = BigInt.tryParse(x), by = BigInt.tryParse(y);
    if (bx != null && by != null) return bx.compareTo(by);
    final dx = double.tryParse(x), dy = double.tryParse(y);
    if (dx != null && dy != null && dx != dy) return dx.compareTo(dy);
    return x.compareTo(y);
  }
  if (a.tag == DbCellTag.bytes && b.tag == DbCellTag.bytes) {
    return (a.len ?? 0).compareTo(b.len ?? 0);
  }
  if (a.tag != b.tag) return a.tag.index.compareTo(b.tag.index);
  return (a.v ?? '').compareTo(b.v ?? '');
}

/// [query] (대소문자 무시)가 행의 [columns] 칸 값에 들어 있는지. NULL 칸은 정확히 "null" 로 찾는다.
/// 바이트 칸은 내용이 없으므로 찾지 않는다.
bool dbRowMatches(List<DbCell> row, Iterable<int> columns, String query) {
  final q = query.trim().toLowerCase();
  if (q.isEmpty) return true;
  for (final i in columns) {
    if (i >= row.length) continue;
    final c = row[i];
    if (c.tag == DbCellTag.nullValue) {
      if (q == 'null') return true;
      continue;
    }
    if (c.tag == DbCellTag.bytes) continue;
    final v = c.v;
    if (v != null && v.toLowerCase().contains(q)) return true;
  }
  return false;
}

class _DbTableScreenState extends State<DbTableScreen> {
  late final List<bool> _visible = [
    for (var i = 0; i < _colCount; i++) i < kMaxVisibleColumns,
  ];

  int get _visibleCount => _visible.where((v) => v).length;
  late final List<double> _width = List.filled(_colCount, 160);

  final _search = TextEditingController();
  int? _sortColumn;
  bool _ascending = true;

  int get _colCount {
    var n = widget.columns.length;
    for (final r in widget.rows) {
      if (r.length > n) n = r.length;
    }
    return n;
  }

  String _name(int i) => i < widget.columns.length ? widget.columns[i].name : '#${i + 1}';

  @override
  void initState() {
    super.initState();
    PrivacyChannel.retainSecure();
  }

  @override
  void dispose() {
    _search.dispose();
    PrivacyChannel.releaseSecure();
    super.dispose();
  }

  /// 오름차순 → 내림차순 → 정렬 없음(받은 순서).
  void _toggleSort(int column) => setState(() {
    if (_sortColumn != column) {
      _sortColumn = column;
      _ascending = true;
    } else if (_ascending) {
      _ascending = false;
    } else {
      _sortColumn = null;
    }
  });

  /// 보여 줄 행의 원래 번호.
  List<int> _shownRows(List<int> cols) {
    final rows = widget.rows;
    final out = [
      for (var r = 0; r < rows.length; r++)
        if (dbRowMatches(rows[r], cols, _search.text)) r,
    ];
    final s = _sortColumn;
    if (s != null) {
      DbCell? cell(int r) => s < rows[r].length ? rows[r][s] : null;
      // 같은 값은 받은 순서를 지킨다.
      out.sort((a, b) {
        final c = compareDbCells(cell(a), cell(b), ascending: _ascending);
        return c != 0 ? c : a.compareTo(b);
      });
    }
    return out;
  }

  Future<void> _pickColumns() async {
    await showModalBottomSheet<void>(
      context: context,
      showDragHandle: true,
      builder: (context) => StatefulBuilder(
        builder: (context, set) => Column(
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(Space.x5, 0, Space.x5, Space.x2),
              child: Text(
                '한 번에 $kMaxVisibleColumns열까지 볼 수 있습니다 (선택 $_visibleCount/${_visible.length})',
                key: const ValueKey('db-column-cap'),
                style: Theme.of(context).textTheme.bodySmall,
              ),
            ),
            Expanded(
              child: ListView.builder(
                key: const ValueKey('db-column-picker'),
                itemCount: _visible.length,
                itemBuilder: (context, i) => CheckboxListTile(
                  key: ValueKey('db-col-$i'),
                  value: _visible[i],
                  title: PlainRemoteText(_name(i), maxLines: 1),
                  onChanged: (v) {
                    final on = v ?? false;
                    if (on && !_visible[i] && _visibleCount >= kMaxVisibleColumns) {
                      return;
                    }
                    set(() => _visible[i] = on);
                    setState(() {});
                  },
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final cols = [for (var i = 0; i < _visible.length; i++) if (_visible[i]) i];
    final theme = Theme.of(context);
    final p = AppPalette.of(context);
    final total = cols.fold<double>(56, (s, i) => s + _width[i]);
    final shown = _shownRows(cols);
    final filtering = _search.text.trim().isNotEmpty;
    final sortCol = _sortColumn;
    final mono = AppFonts.monoStyle(fontSize: 12, color: p.textMuted);
    return Scaffold(
      appBar: AppBar(
        titleSpacing: 0,
        title: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          mainAxisSize: MainAxisSize.min,
          children: [
            const Text('결과 표'),
            Text(
              '${filtering ? '${shown.length}/' : ''}${widget.rows.length}행 · '
              '${cols.length}/${_visible.length}열',
              key: const ValueKey('db-table-count'),
              style: theme.textTheme.bodySmall,
            ),
          ],
        ),
        actions: [
          IconButton(
            key: const ValueKey('db-pick-columns'),
            tooltip: '열 선택',
            icon: const Icon(Icons.view_column_outlined),
            onPressed: _pickColumns,
          ),
          const SizedBox(width: Space.x1),
        ],
      ),
      body: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(Space.x3, Space.x3, Space.x3, 0),
            child: TextField(
              key: const ValueKey('db-search'),
              controller: _search,
              onChanged: (_) => setState(() {}),
              autocorrect: false,
              enableSuggestions: false,
              enableIMEPersonalizedLearning: false,
              decoration: InputDecoration(
                isDense: true,
                prefixIcon: const Icon(Icons.search, size: 20),
                hintText: '받은 행에서 검색 (보이는 열)',
                suffixIcon: filtering
                    ? IconButton(
                        tooltip: '검색 지우기',
                        icon: const Icon(Icons.close, size: 18),
                        onPressed: () => setState(_search.clear),
                      )
                    : null,
              ),
            ),
          ),
          Padding(
            padding: const EdgeInsets.fromLTRB(Space.x4, Space.x2, Space.x4, Space.x2),
            child: Text(
              '받은 결과 안에서만 검색·정렬합니다(서버 재조회 없음). 열 이름을 누르면 정렬합니다. '
              '복사·내보내기는 허용되지 않습니다. 행을 누르면 전체 필드.',
              key: const ValueKey('db-table-note'),
              style: theme.textTheme.bodySmall,
            ),
          ),
          Expanded(
            child: Container(
              margin: const EdgeInsets.fromLTRB(Space.x3, 0, Space.x3, Space.x3),
              clipBehavior: Clip.antiAlias,
              decoration: BoxDecoration(
                color: p.surface,
                borderRadius: BorderRadius.circular(Radii.control),
                border: Border.all(color: p.border),
              ),
              child: SingleChildScrollView(
                key: const ValueKey('db-table-hscroll'),
                scrollDirection: Axis.horizontal,
                child: SizedBox(
                  width: total,
                  child: Column(
                    children: [
                      Container(
                        decoration: BoxDecoration(
                          color: p.surfaceAlt,
                          border: Border(bottom: BorderSide(color: p.border)),
                        ),
                        child: Row(
                          children: [
                            SizedBox(
                              width: 56,
                              child: Center(child: Text('#', style: theme.textTheme.labelMedium)),
                            ),
                            for (final i in cols)
                              SizedBox(
                                width: _width[i],
                                child: Row(
                                  children: [
                                    Expanded(
                                      child: Semantics(
                                        button: true,
                                        label: '${_name(i)} 열 정렬',
                                        child: InkWell(
                                          key: ValueKey('db-sort-$i'),
                                          onTap: () => _toggleSort(i),
                                          child: Padding(
                                            padding: const EdgeInsets.symmetric(vertical: Space.x3),
                                            child: Row(
                                              children: [
                                                Flexible(
                                                  child: PlainRemoteText(
                                                    _name(i),
                                                    maxLines: 1,
                                                    style: theme.textTheme.labelLarge?.copyWith(
                                                      color: sortCol == i ? p.accent : p.text,
                                                    ),
                                                  ),
                                                ),
                                                if (sortCol == i)
                                                  Icon(
                                                    _ascending
                                                        ? Icons.arrow_upward_rounded
                                                        : Icons.arrow_downward_rounded,
                                                    key: const ValueKey('db-sort-indicator'),
                                                    size: 14,
                                                    color: p.accent,
                                                    semanticLabel: _ascending ? '오름차순' : '내림차순',
                                                  ),
                                              ],
                                            ),
                                          ),
                                        ),
                                      ),
                                    ),
                                    // 열 너비 조정: 끌어서.
                                    Semantics(
                                      label: '${_name(i)} 열 너비 조정',
                                      child: GestureDetector(
                                        behavior: HitTestBehavior.opaque,
                                        onHorizontalDragUpdate: (d) => setState(
                                          () => _width[i] = (_width[i] + d.delta.dx).clamp(64, 600),
                                        ),
                                        child: SizedBox(
                                          width: 16,
                                          height: 40,
                                          // 얇은 세로선(끌 수 있는 자리 표시).
                                          child: Center(
                                            child: Container(width: 2, height: 16, color: p.border),
                                          ),
                                        ),
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                          ],
                        ),
                      ),
                      Expanded(
                        child: shown.isEmpty
                            ? Center(
                                child: Text(
                                  '검색과 맞는 행이 없습니다',
                                  key: const ValueKey('db-search-empty'),
                                  style: theme.textTheme.bodySmall,
                                ),
                              )
                            : ListView.builder(
                                itemCount: shown.length,
                                itemBuilder: (context, k) {
                                  final r = shown[k];
                                  final row = widget.rows[r];
                                  return InkWell(
                                    key: ValueKey('db-table-row-$r'),
                                    onTap: () => showDbRowDetail(context, widget.columns, row, r),
                                    child: Container(
                                      decoration: BoxDecoration(
                                        border: Border(bottom: BorderSide(color: p.border)),
                                      ),
                                      padding: const EdgeInsets.symmetric(vertical: Space.x2),
                                      child: Row(
                                        children: [
                                          SizedBox(
                                            width: 56,
                                            child: Center(child: Text('${r + 1}', style: mono)),
                                          ),
                                          for (final i in cols)
                                            SizedBox(
                                              width: _width[i],
                                              child: Padding(
                                                padding: const EdgeInsets.only(right: Space.x2),
                                                child: i < row.length
                                                    ? DbCellView(cell: row[i], compact: true)
                                                    : const SizedBox.shrink(),
                                              ),
                                            ),
                                        ],
                                      ),
                                    ),
                                  );
                                },
                              ),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}
