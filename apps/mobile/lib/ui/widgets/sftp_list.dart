/// SFTP 목록 카드 (요청서 §6 "SFTP 파일 목록").
///
/// 이름·종류·크기·수정일, 숨김 파일 토글. 폴더를 누르면 그 폴더의 목록을 조회(`<경로> 파일목록
/// 보여줘`)한다. **파일을 눌러도 아무것도 하지 않는다**(실행·열기·다운로드 없음). 이 목록의 경로는
/// SFTP 조회 경로이며 셸의 관리 cwd 와 별개다.
library;

import 'package:flutter/material.dart';

import '../../protocol/rooms.dart';
import '../room_text.dart';
import 'safe_cli_text.dart';

/// 폴더 [name] 의 절대 경로. 공백이 있으면 조회 문형에 넣을 수 없으므로 null.
String? childPath(String base, String name) {
  if (name.isEmpty || name == '.' || name.contains(RegExp(r'\s'))) return null;
  if (name == '..') {
    final b = base.endsWith('/') && base.length > 1
        ? base.substring(0, base.length - 1)
        : base;
    final i = b.lastIndexOf('/');
    return i <= 0 ? '/' : b.substring(0, i);
  }
  if (base.contains(RegExp(r'\s'))) return null;
  return base.endsWith('/') ? '$base$name' : '$base/$name';
}

class SftpListView extends StatefulWidget {
  const SftpListView({super.key, required this.listing, required this.onOpenDir});

  final SftpListPayload listing;

  /// 폴더 목록 조회. 인자는 절대 경로.
  final ValueChanged<String>? onOpenDir;

  @override
  State<SftpListView> createState() => _SftpListViewState();
}

class _SftpListViewState extends State<SftpListView> {
  static const double _rowExtent = 64;
  bool _showHidden = false;

  @override
  Widget build(BuildContext context) {
    final l = widget.listing;
    final theme = Theme.of(context);
    final hiddenCount = l.entries.where((e) => e.name.startsWith('.')).length;
    final entries = [
      for (final e in l.entries)
        if (_showHidden || !e.name.startsWith('.')) e,
    ]..sort((a, b) {
        final ad = a.kind == SftpEntryKind.dir ? 0 : 1;
        final bd = b.kind == SftpEntryKind.dir ? 0 : 1;
        return ad != bd ? ad - bd : a.name.compareTo(b.name);
      });
    return Container(
      key: const ValueKey('sftp-list'),
      margin: const EdgeInsets.only(top: 6),
      decoration: BoxDecoration(
        border: Border.all(color: theme.colorScheme.outlineVariant),
        borderRadius: BorderRadius.circular(6),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(8, 4, 4, 0),
            child: Row(
              children: [
                Expanded(
                  child: PlainRemoteText(
                    'SFTP 경로 ${l.path} · ${l.entries.length}개',
                    style: theme.textTheme.labelMedium,
                  ),
                ),
                FilterChip(
                  key: const ValueKey('sftp-hidden-toggle'),
                  label: Text('숨김 파일 $hiddenCount'),
                  selected: _showHidden,
                  onSelected: (v) => setState(() => _showHidden = v),
                ),
              ],
            ),
          ),
          // 최대 2,000개: 보이는 줄만 만든다(높이 고정, 목록 안에서 스크롤).
          if (entries.isNotEmpty)
            SizedBox(
              height: _rowExtent * (entries.length < 8 ? entries.length : 8),
              child: ListView.builder(
                key: const ValueKey('sftp-entries'),
                itemExtent: _rowExtent,
                itemCount: entries.length,
                itemBuilder: (context, i) => _row(context, entries[i]),
              ),
            ),
          if (entries.isEmpty)
            const Padding(
              padding: EdgeInsets.all(8),
              child: Text('표시할 항목이 없습니다'),
            ),
          if (l.truncated)
            Container(
              key: const ValueKey('sftp-truncated'),
              color: theme.colorScheme.errorContainer,
              padding: const EdgeInsets.all(6),
              child: const Text('목록이 2,000개에서 잘렸습니다. 나머지는 표시하지 않습니다.'),
            ),
        ],
      ),
    );
  }

  Widget _row(BuildContext context, SftpEntry e) {
    final isDir = e.kind == SftpEntryKind.dir;
    final path = isDir ? childPath(widget.listing.path, e.name) : null;
    final open = widget.onOpenDir;
    final details = [
      _kindText(e.kind),
      if (e.size != null && !isDir) formatBytes(e.size!),
      if (e.mtime != null) formatMtime(e.mtime!),
    ].join(' · ');
    return ListTile(
      key: ValueKey('sftp-entry-${e.name}'),
      dense: true,
      leading: Icon(switch (e.kind) {
        SftpEntryKind.dir => Icons.folder,
        SftpEntryKind.file => Icons.description_outlined,
        SftpEntryKind.symlink => Icons.link,
        SftpEntryKind.other => Icons.help_outline,
      }),
      title: PlainRemoteText(
        e.name,
        style: const TextStyle(fontFamily: 'monospace'),
        maxLines: 1,
      ),
      subtitle: Text(
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
        isDir && path == null ? '$details · 이름에 공백이 있어 열 수 없음' : details,
      ),
      trailing: isDir && path != null ? const Icon(Icons.chevron_right) : null,
      // 폴더만 조회. 파일·링크·기타는 누를 수 없다(실행·열기 없음).
      onTap: isDir && path != null && open != null ? () => open(path) : null,
    );
  }
}

String _kindText(SftpEntryKind k) => switch (k) {
  SftpEntryKind.dir => '폴더',
  SftpEntryKind.file => '파일',
  SftpEntryKind.symlink => '링크',
  SftpEntryKind.other => '기타',
};
