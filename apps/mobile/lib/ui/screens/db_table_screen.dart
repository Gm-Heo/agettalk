/// DB 결과 전체 화면 표 (요청서 §7 "표 보기"). 가로 스크롤, 열 선택, 열 너비 조정, 행 상세.
/// 정렬·검색은 하지 않는다(서버 재조회 없음). 복사·내보내기 없음.
library;

import 'package:flutter/material.dart';

import '../../protocol/rooms.dart';
import '../privacy.dart';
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

class _DbTableScreenState extends State<DbTableScreen> {
  late final List<bool> _visible = [
    for (var i = 0; i < _colCount; i++) i < kMaxVisibleColumns,
  ];

  int get _visibleCount => _visible.where((v) => v).length;
  late final List<double> _width = List.filled(_colCount, 160);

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
    PrivacyChannel.releaseSecure();
    super.dispose();
  }

  Future<void> _pickColumns() async {
    await showModalBottomSheet<void>(
      context: context,
      showDragHandle: true,
      builder: (context) => StatefulBuilder(
        builder: (context, set) => Column(
          children: [
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 16),
              child: Text(
                '한 번에 $kMaxVisibleColumns열까지 볼 수 있습니다 (선택 $_visibleCount/${_visible.length})',
                key: const ValueKey('db-column-cap'),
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
    final total = cols.fold<double>(48, (s, i) => s + _width[i]);
    return Scaffold(
      appBar: AppBar(
        title: Text(
          '결과 표 · ${widget.rows.length}행 · ${cols.length}/${_visible.length}열',
        ),
        actions: [
          IconButton(
            key: const ValueKey('db-pick-columns'),
            tooltip: '열 선택',
            icon: const Icon(Icons.view_column),
            onPressed: _pickColumns,
          ),
        ],
      ),
      body: Column(
        children: [
          Padding(
            padding: const EdgeInsets.all(8),
            child: Text(
              '받은 결과만 표시합니다(정렬·검색 없음). 복사·내보내기는 허용되지 않습니다. 행을 누르면 전체 필드.',
              style: theme.textTheme.bodySmall,
            ),
          ),
          Expanded(
            child: SingleChildScrollView(
              key: const ValueKey('db-table-hscroll'),
              scrollDirection: Axis.horizontal,
              child: SizedBox(
                width: total,
                child: Column(
                  children: [
                    Material(
                      color: theme.colorScheme.surfaceContainerHigh,
                      child: Row(
                        children: [
                          const SizedBox(width: 48, child: Center(child: Text('#'))),
                          for (final i in cols)
                            SizedBox(
                              width: _width[i],
                              child: Row(
                                children: [
                                  Expanded(
                                    child: PlainRemoteText(
                                      _name(i),
                                      maxLines: 1,
                                      style: const TextStyle(fontWeight: FontWeight.bold),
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
                                      child: const SizedBox(
                                        width: 16,
                                        height: 40,
                                        child: Icon(Icons.drag_indicator, size: 14),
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
                      child: ListView.builder(
                        itemCount: widget.rows.length,
                        itemBuilder: (context, r) {
                          final row = widget.rows[r];
                          return InkWell(
                            key: ValueKey('db-table-row-$r'),
                            onTap: () => showDbRowDetail(context, widget.columns, row, r),
                            child: Container(
                              decoration: BoxDecoration(
                                border: Border(
                                  bottom: BorderSide(color: theme.colorScheme.outlineVariant),
                                ),
                              ),
                              padding: const EdgeInsets.symmetric(vertical: 6),
                              child: Row(
                                children: [
                                  SizedBox(width: 48, child: Center(child: Text('${r + 1}'))),
                                  for (final i in cols)
                                    SizedBox(
                                      width: _width[i],
                                      child: Padding(
                                        padding: const EdgeInsets.only(right: 8),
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
        ],
      ),
    );
  }
}
