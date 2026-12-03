import 'package:flutter/material.dart';

/// 개발용 가짜 Bridge 의 데이터임을 알리는 띠. 가짜 저장소의 모든 화면에 표시한다.
class DevFakeNotice extends StatelessWidget {
  const DevFakeNotice({super.key});

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Material(
      key: const ValueKey('dev-fake-notice'),
      color: scheme.tertiaryContainer,
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
        child: Row(
          children: [
            const DevFakeChip(),
            const SizedBox(width: 8),
            Expanded(
              child: Text(
                '개발용 가짜 Bridge입니다. 실제 서버에 연결되지 않으며 표시되는 데이터는 실제가 아닙니다.',
                style: TextStyle(color: scheme.onTertiaryContainer, fontSize: 12),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class DevFakeChip extends StatelessWidget {
  const DevFakeChip({super.key});

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
      decoration: BoxDecoration(
        color: scheme.tertiary,
        borderRadius: BorderRadius.circular(8),
      ),
      child: Text(
        '개발용 가짜',
        style: TextStyle(
          color: scheme.onTertiary,
          fontSize: 12,
          fontWeight: FontWeight.bold,
        ),
      ),
    );
  }
}
