import 'package:flutter/material.dart';

import '../../session/app_model.dart';
import '../../session/room_models.dart';
import '../../session/room_repository.dart';
import '../room_text.dart';
import '../security_messages.dart';
import '../theme.dart';
import '../widgets/dev_fake_banner.dart';
import '../widgets/safe_cli_text.dart';
import '../widgets/settings_sheet.dart';
import '../widgets/ui_kit.dart';
import 'pairing_screen.dart';
import 'room_list_screen.dart';

/// 브릿지 목록 (홈). 브릿지를 누르면 방 목록, 메뉴로 이 휴대폰에서 지운다.
class BridgeListScreen extends StatelessWidget {
  const BridgeListScreen({super.key});

  void _openPairing(BuildContext context, AppModel model) {
    Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder: (_) => PairingScreen(
          onPaired: (r, name) => model.addPaired(r.credential, name),
        ),
      ),
    );
  }

  void _open(BuildContext context, RoomRepository repo) {
    if (repo.link == LinkState.offline || repo.link == LinkState.failed) {
      repo.connect();
    }
    Navigator.of(context).push(
      MaterialPageRoute<void>(builder: (_) => RoomListScreen(repo: repo)),
    );
  }

  Future<void> _remove(BuildContext context, AppModel model, RoomRepository repo) async {
    final messenger = ScaffoldMessenger.of(context);
    final ok = await confirmRemoveBridge(context, repo);
    if (ok != true) return;
    try {
      await model.removeBridge(repo.bridgeId);
      messenger.showSnackBar(const SnackBar(content: Text('이 휴대폰에서 브릿지를 지웠습니다')));
    } on Object catch (e) {
      messenger.showSnackBar(
        SnackBar(content: Text('브릿지를 지우지 못했습니다. ${securityErrorMessage(e)}')),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final model = AppScope.of(context);
    final bridges = model.bridges;
    return Scaffold(
      appBar: AppBar(
        title: const Wordmark(),
        actions: [
          if (bridges.isNotEmpty)
            IconButton(
              key: const ValueKey('bridge-add'),
              tooltip: '브릿지 추가',
              icon: const Icon(Icons.qr_code_scanner),
              onPressed: () => _openPairing(context, model),
            ),
          IconButton(
            key: const ValueKey('settings-open'),
            tooltip: '설정',
            icon: const Icon(Icons.tune),
            onPressed: () => showSettingsSheet(context),
          ),
          const SizedBox(width: Space.x1),
        ],
      ),
      body: Column(
        children: [
          if (bridges.any((b) => b.isDevFake)) const DevFakeNotice(),
          Expanded(
            child: bridges.isEmpty
                ? EmptyState(
                    title: '등록된 브릿지가 없습니다',
                    highlight: const ['브릿지'],
                    message: 'PC의 AGETTALK Bridge에서 페어링을 시작한 뒤\n화면의 QR 코드를 스캔하세요.',
                    action: PressScale(
                      child: FilledButton.icon(
                        onPressed: () => _openPairing(context, model),
                        icon: const Icon(Icons.qr_code_scanner),
                        label: const Text('QR 페어링'),
                      ),
                    ),
                  )
                : ListView(
                    padding: const EdgeInsets.only(bottom: Space.x8),
                    children: [
                      const GrainHeader(title: '내 PC에 연결하세요', highlight: ['내 PC']),
                      SectionLabel(
                        'BRIDGES',
                        trailing: Text(
                          '${bridges.length}',
                          style: AppFonts.monoStyle(
                            fontSize: 11,
                            color: AppPalette.of(context).textMuted,
                          ),
                        ),
                      ),
                      for (final (i, b) in bridges.indexed)
                        Appear(
                          key: ValueKey('bridge-appear-${b.bridgeId}'),
                          animate: i < Motion.appearMaxItems,
                          child: _BridgeTile(
                            repo: b,
                            removing: model.isRemoving(b.bridgeId),
                            onOpen: () => _open(context, b),
                            onRemove: () => _remove(context, model, b),
                          ),
                        ),
                    ],
                  ),
          ),
        ],
      ),
    );
  }
}

/// 이 휴대폰에서 브릿지를 지울지 묻는다. 무엇이 지워지고 무엇이 남는지 알린다.
Future<bool?> confirmRemoveBridge(BuildContext context, RoomRepository repo) {
  final p = AppPalette.of(context);
  return showDialog<bool>(
    context: context,
    builder: (ctx) => AlertDialog(
      title: const Text('이 휴대폰에서 브릿지 삭제'),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            PlainRemoteText(
              repo.displayName,
              style: Theme.of(ctx).textTheme.titleSmall,
            ),
            const SizedBox(height: Space.x2),
            Text(
              repo.isDevFake
                  ? '개발용 가짜 Bridge를 목록에서 뺍니다. 저장된 것이 없어 지울 키는 없습니다.'
                  : '이 휴대폰의 기기 키·인증서·승인 키와 등록 정보를 영구히 지웁니다. 되돌릴 수 '
                        '없으며, 다시 쓰려면 새로 페어링해야 합니다. 연결된 세션은 바로 끝납니다.\n\n'
                        'PC에 남은 이 기기의 등록은 지워지지 않습니다. PC 관리 화면의 기기 목록에서 '
                        '따로 해제하세요.',
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(ctx, false),
          child: const Text('취소'),
        ),
        FilledButton(
          key: const ValueKey('bridge-remove-confirm'),
          style: FilledButton.styleFrom(
            backgroundColor: p.danger,
            foregroundColor: p.isDark ? p.bg : Colors.white,
          ),
          onPressed: () => Navigator.pop(ctx, true),
          child: const Text('삭제'),
        ),
      ],
    ),
  );
}

String linkLabel(LinkState s) => switch (s) {
  LinkState.offline => '연결 안 됨',
  LinkState.connecting => '연결 중',
  LinkState.online => '연결됨',
  LinkState.failed => '연결 실패',
};

/// 연결 상태의 색과 모양 (초록 없음, 연결 안 됨은 고리).
(Tone, bool) linkTone(LinkState s) => switch (s) {
  LinkState.offline => (Tone.neutral, false),
  LinkState.connecting => (Tone.warn, false),
  LinkState.online => (Tone.accent, true),
  LinkState.failed => (Tone.danger, true),
};

class _BridgeTile extends StatelessWidget {
  const _BridgeTile({
    required this.repo,
    required this.removing,
    required this.onOpen,
    required this.onRemove,
  });

  final RoomRepository repo;
  final bool removing;
  final VoidCallback onOpen;
  final VoidCallback onRemove;

  @override
  Widget build(BuildContext context) {
    final b = repo;
    final theme = Theme.of(context);
    final p = AppPalette.of(context);
    final (tone, filled) = linkTone(b.link);
    final status = removing
        ? '지우는 중…'
        : '${linkLabel(b.link)} · 방 ${b.rooms.length + (b.talks.supported ? b.talks.rooms.length : 0)}개'
              '${b.linkError == null ? '' : ' · ${errorLabel(b.linkError!)}'}';
    return PressScale(
      enabled: !removing,
      child: Padding(
      padding: const EdgeInsets.symmetric(horizontal: Space.x2, vertical: 2),
      child: Material(
        type: MaterialType.transparency,
        child: InkWell(
          key: ValueKey('bridge-tile-${b.bridgeId}'),
          borderRadius: BorderRadius.circular(Radii.card),
          onTap: removing ? null : onOpen,
          child: Padding(
            padding: const EdgeInsets.fromLTRB(Space.x3, Space.x3, 0, Space.x3),
            child: Row(
              children: [
                AppAvatar(
                  icon: Icons.computer_outlined,
                  tone: b.isDevFake ? Tone.warn : Tone.accent,
                  size: 48,
                  badge: StatusDot(tone: tone, filled: filled, size: 10),
                ),
                const SizedBox(width: Space.x3),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          Flexible(
                            child: PlainRemoteText(
                              b.displayName,
                              maxLines: 1,
                              style: theme.textTheme.titleMedium,
                            ),
                          ),
                          if (b.isDevFake) ...[
                            const SizedBox(width: Space.x2),
                            const DevFakeChip(),
                          ],
                        ],
                      ),
                      const SizedBox(height: 2),
                      Text(
                        status,
                        maxLines: 2,
                        overflow: TextOverflow.ellipsis,
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: b.link == LinkState.failed ? p.danger : p.textMuted,
                        ),
                      ),
                    ],
                  ),
                ),
                PopupMenuButton<String>(
                  key: ValueKey('bridge-menu-${b.bridgeId}'),
                  tooltip: '브릿지 메뉴',
                  enabled: !removing,
                  icon: Icon(Icons.more_vert, color: p.textMuted),
                  onSelected: (v) {
                    if (v == 'remove') onRemove();
                  },
                  itemBuilder: (_) => [
                    PopupMenuItem(
                      key: const ValueKey('bridge-remove'),
                      value: 'remove',
                      child: Row(
                        children: [
                          Icon(Icons.delete_outline, size: 20, color: p.danger),
                          const SizedBox(width: Space.x3),
                          Text('이 휴대폰에서 삭제', style: TextStyle(color: p.danger)),
                        ],
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
      ),
      ),
    );
  }
}
