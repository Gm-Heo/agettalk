import 'package:flutter/material.dart';

import '../../session/app_model.dart';
import '../../session/room_models.dart';
import '../../session/room_repository.dart';
import '../widgets/dev_fake_banner.dart';
import 'pairing_screen.dart';
import 'room_list_screen.dart';

/// 브릿지 목록 (홈). 상세 화면은 S6b.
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

  @override
  Widget build(BuildContext context) {
    final model = AppScope.of(context);
    final bridges = model.bridges;
    return Scaffold(
      appBar: AppBar(title: const Text('AGETTALK')),
      floatingActionButton: bridges.isEmpty
          ? null
          : FloatingActionButton.extended(
              onPressed: () => _openPairing(context, model),
              icon: const Icon(Icons.qr_code_scanner),
              label: const Text('브릿지 추가'),
            ),
      body: Column(
        children: [
          if (bridges.any((b) => b.isDevFake)) const DevFakeNotice(),
          Expanded(
            child: bridges.isEmpty
                ? _EmptyState(onPair: () => _openPairing(context, model))
                : ListView.separated(
                    itemCount: bridges.length,
                    separatorBuilder: (_, _) => const Divider(height: 1),
                    itemBuilder: (context, i) {
                      final b = bridges[i];
                      return ListTile(
                        leading: const CircleAvatar(child: Icon(Icons.computer)),
                        title: Row(
                          children: [
                            Flexible(child: Text(b.displayName)),
                            if (b.isDevFake) ...[
                              const SizedBox(width: 8),
                              const DevFakeChip(),
                            ],
                          ],
                        ),
                        subtitle: Text(
                          '${linkLabel(b.link)} · 방 ${b.rooms.length}개'
                          '${b.linkError == null ? '' : ' · ${b.linkError}'}',
                        ),
                        trailing: const Icon(Icons.chevron_right),
                        onTap: () => _open(context, b),
                      );
                    },
                  ),
          ),
        ],
      ),
    );
  }
}

String linkLabel(LinkState s) => switch (s) {
  LinkState.offline => '연결 안 됨',
  LinkState.connecting => '연결 중',
  LinkState.online => '연결됨',
  LinkState.failed => '연결 실패',
};

class _EmptyState extends StatelessWidget {
  const _EmptyState({required this.onPair});

  final VoidCallback onPair;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Center(
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(32),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(Icons.devices_other, size: 72, color: theme.colorScheme.primary),
            const SizedBox(height: 16),
            Text('등록된 브릿지가 없습니다', style: theme.textTheme.titleLarge),
            const SizedBox(height: 8),
            Text(
              'PC의 AGETTALK Bridge에서 페어링을 시작한 뒤\n화면의 QR 코드를 스캔하세요.',
              textAlign: TextAlign.center,
              style: theme.textTheme.bodyMedium,
            ),
            const SizedBox(height: 24),
            FilledButton.icon(
              onPressed: onPair,
              icon: const Icon(Icons.qr_code_scanner),
              label: const Text('QR 페어링'),
            ),
          ],
        ),
      ),
    );
  }
}
