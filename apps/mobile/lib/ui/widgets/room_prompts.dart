import 'package:flutter/material.dart';

import '../../protocol/rooms.dart';
import '../../session/room_models.dart';
import '../../session/room_repository.dart';
import '../../session/secret_input.dart';
import '../theme.dart';
import 'ui_kit.dart';

/// 비밀번호 입력 카드. 입력창은 [SecretInput.buildField] 고정 설정, 제출·취소·백그라운드 때 비운다.
class SecretPromptCard extends StatefulWidget {
  const SecretPromptCard({super.key, required this.repo, required this.prompt});

  final RoomRepository repo;
  final SecretPrompt prompt;

  @override
  State<SecretPromptCard> createState() => _SecretPromptCardState();
}

class _SecretPromptCardState extends State<SecretPromptCard> {
  late SecretInputGroup _inputs = _group();

  SecretInputGroup _group() =>
      SecretInputGroup(widget.prompt.request.fields.map((f) => f.field));

  @override
  void didUpdateWidget(SecretPromptCard old) {
    super.didUpdateWidget(old);
    if (!identical(old.prompt, widget.prompt)) {
      _inputs.dispose();
      _inputs = _group();
    }
  }

  @override
  void dispose() {
    _inputs.dispose();
    super.dispose();
  }

  void _submit() {
    final p = widget.prompt;
    try {
      for (final f in p.request.fields) {
        if (!p.sentFields.contains(f.field)) {
          widget.repo.submitSecret(p, f.field, _inputs.inputs[f.field]!);
        }
      }
    } on Object catch (_) {
      _inputs.clearAll();
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('보낼 수 없습니다. 다시 연결해 주세요.')),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = widget.prompt;
    final pal = AppPalette.of(context);
    final theme = Theme.of(context);
    return SurfaceCard(
      key: ValueKey('secret-${p.attemptId}'),
      padding: const EdgeInsets.all(Space.x4),
      borderColor: pal.softBorder(pal.accent),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              Icon(Icons.lock_outline, size: 18, color: pal.accent),
              const SizedBox(width: Space.x2),
              Expanded(
                child: Text(
                  '원격 서버 인증 정보를 입력하세요. 저장하지 않습니다.',
                  style: theme.textTheme.titleSmall,
                ),
              ),
            ],
          ),
          const SizedBox(height: Space.x3),
          for (final f in p.request.fields)
            Padding(
              padding: const EdgeInsets.only(bottom: Space.x2),
              child: _inputs.inputs[f.field]!.buildField(
                key: ValueKey('secret-field-${f.field}'),
                label: secretFieldLabel(f.field, prompt: f.prompt),
              ),
            ),
          const SizedBox(height: Space.x1),
          Row(
            mainAxisAlignment: MainAxisAlignment.end,
            children: [
              TextButton(
                onPressed: () => widget.repo.cancelSecret(p, _inputs),
                child: const Text('취소'),
              ),
              const SizedBox(width: Space.x2),
              FilledButton(
                key: const ValueKey('secret-submit'),
                onPressed: _submit,
                child: const Text('보내기'),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

/// 입력 칸 이름. keyboard-interactive(L2) 칸은 서버의 질문 글을 "서버 질문:" 뒤에 붙여 보여 준다
/// (원격 텍스트이므로 앱 문구와 구분한다).
String secretFieldLabel(String field, {String? prompt}) => switch (field) {
  SecretFieldNames.sshPassword => 'SSH 비밀번호',
  SecretFieldNames.sshPassphrase => 'SSH 키 암호',
  SecretFieldNames.dbPassword => 'DB 비밀번호',
  _ when SecretFieldNames.isKbd(field) =>
    prompt == null || prompt.isEmpty || prompt == field
        ? 'SSH 추가 인증'
        : 'SSH 추가 인증 · 서버 질문: $prompt',
  _ => field,
};
