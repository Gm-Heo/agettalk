import 'package:flutter/material.dart';

import 'ui_kit.dart';

/// 개발용 가짜 Bridge 의 데이터임을 알리는 띠. 가짜 저장소의 모든 화면에 표시한다.
class DevFakeNotice extends StatelessWidget {
  const DevFakeNotice({super.key});

  @override
  Widget build(BuildContext context) {
    return const NoticeBanner(
      key: ValueKey('dev-fake-notice'),
      tone: Tone.warn,
      icon: Icons.science_outlined,
      text: '개발용 가짜 Bridge입니다. 실제 서버에 연결되지 않으며 표시되는 데이터는 실제가 아닙니다.',
    );
  }
}

class DevFakeChip extends StatelessWidget {
  const DevFakeChip({super.key});

  @override
  Widget build(BuildContext context) => const Tag('개발용 가짜', tone: Tone.warn, solid: true);
}
