import 'package:flutter/material.dart';

import '../../protocol/rooms.dart';
import '../../session/room_models.dart';
import '../../session/room_repository.dart';
import '../../session/secret_input.dart';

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
    return Card(
      key: ValueKey('secret-${p.attemptId}'),
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text('원격 서버 인증 정보를 입력하세요. 저장하지 않습니다.'),
            const SizedBox(height: 8),
            for (final f in p.request.fields)
              Padding(
                padding: const EdgeInsets.only(bottom: 8),
                child: _inputs.inputs[f.field]!.buildField(
                  key: ValueKey('secret-field-${f.field}'),
                  label: secretFieldLabel(f.field),
                ),
              ),
            Row(
              children: [
                FilledButton(
                  key: const ValueKey('secret-submit'),
                  onPressed: _submit,
                  child: const Text('보내기'),
                ),
                const SizedBox(width: 8),
                TextButton(
                  onPressed: () => widget.repo.cancelSecret(p, _inputs),
                  child: const Text('취소'),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

String secretFieldLabel(String field) => switch (field) {
  SecretFieldNames.sshPassword => 'SSH 비밀번호',
  SecretFieldNames.sshPassphrase => 'SSH 키 암호',
  SecretFieldNames.dbPassword => 'DB 비밀번호',
  _ => field,
};
