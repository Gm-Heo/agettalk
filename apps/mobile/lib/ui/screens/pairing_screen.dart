import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../protocol/endpoint.dart';
import '../../protocol/name_rules.dart';
import '../../protocol/protocol_exception.dart';
import '../../protocol/qr_pairing.dart';
import '../../security/bridge_credential_store.dart';
import '../../security/native_security_channel.dart';
import '../../security/pairing_flow.dart';
import '../../security/pairing_token_registry.dart';
import '../../security/qr_scanner.dart';
import '../../security/security_exception.dart';
import '../../session/app_model.dart';
import '../privacy.dart';
import '../security_messages.dart';
import '../theme.dart';
import '../widgets/ui_kit.dart';

/// QR 페어링 화면 (실제 페어링 흐름, 데모 값 없음).
///
/// - QR 읽기: "QR 스캔"([QrScanner], 네이티브 카메라 화면). 카메라를 쓸 수 없으면(권한 거부,
///   카메라 없음) QR 내용을 붙여넣는다. 어느 쪽이든 [QrPairingPayload.parse] 로 엄격 파싱한다.
///   스캔한 내용(1회용 토큰 포함)은 입력창·로그·클립보드에 두지 않는다. 스캔하는 동안
///   [PrivacyChannel.retainSecure] 로 화면 보호를 유지한다(iOS 화면 녹화 중 가림).
/// - 페어링: [PairingFlow]. PC 에 표시된 코드를 사용자가 입력한다. 화면은 계산된 코드를 받지
///   않으며, 일치한 뒤에만 그 코드를 표시한다. 성공은 네이티브가 인증서를 검증하고 저장한
///   뒤에만 표시한다.
/// - Android·iOS 외 플랫폼에서는 시작할 수 없다.
class PairingScreen extends StatefulWidget {
  /// [registry]·[scanner] 는 테스트용이다. 기본값은 앱 프로세스 전체가 공유하는 토큰 목록과
  /// 네이티브 스캐너다.
  const PairingScreen({super.key, this.registry, this.onPaired, this.scanner});

  final PairingTokenRegistry? registry;
  final QrScanner? scanner;

  /// 인증서를 저장한 뒤 불린다 (브릿지 목록에 추가).
  final void Function(PairingResult result, String serverName)? onPaired;

  @override
  State<PairingScreen> createState() => _PairingScreenState();
}

class _PairingScreenState extends State<PairingScreen> {
  final _controller = TextEditingController();
  final _nameController = TextEditingController(
    text: defaultTargetPlatform == TargetPlatform.iOS ? 'iPhone' : 'Android 기기',
  );
  final _codeController = TextEditingController();

  QrPairingPayload? _payload;
  String? _error;

  /// 실행 중인 시도. null 이면 실행 중이 아니다.
  PairingFlow? _flow;
  PairingStep? _step;
  String? _codeError;
  PairingResult? _result;

  /// 값이 있으면 이 브릿지의 기존 등록을 삭제하는 버튼을 표시한다.
  String? _deletableBridgeId;

  /// 카메라 스캔 중. 그동안 다른 동작(붙여넣기, 페어링 시작)을 막는다.
  bool _scanning = false;

  QrScanner get _scanner => widget.scanner ?? const NativeQrScanner();

  @override
  void dispose() {
    _flow?.cancel();
    // 네이티브 스캐너를 닫는다. 그 스캔의 응답(null)은 [_scan] 이 받아 화면 보호를 놓는다.
    if (_scanning) _scanner.cancel();
    _controller.dispose();
    _nameController.dispose();
    _codeController.dispose();
    super.dispose();
  }

  void _parse() {
    setState(() {
      try {
        _accept(_controller.text.trim());
        // 토큰이 들어 있으므로 입력창에 남겨 두지 않는다.
        _controller.clear();
      } on ProtocolException catch (e) {
        _error = '잘못된 QR 페이로드 — ${e.code}: ${e.message}';
      }
    });
  }

  /// [setState] 안에서 부른다. 실패하면 이전 QR 을 지우고 [ProtocolException] 을 던진다.
  void _accept(String text) {
    _result = null;
    _deletableBridgeId = null;
    _payload = null;
    _payload = QrPairingPayload.parse(text);
    _error = null;
  }

  Future<void> _scan() async {
    if (_scanning || _flow != null) return;
    FocusScope.of(context).unfocus();
    final scanner = _scanner;
    setState(() {
      _scanning = true;
      _error = null;
    });
    String? text;
    Object? failure;
    PrivacyChannel.retainSecure();
    try {
      text = await scanner.scan();
    } catch (e) {
      failure = e;
    } finally {
      PrivacyChannel.releaseSecure();
    }
    if (!mounted) return;
    setState(() {
      _scanning = false;
      if (failure != null) {
        _error = securityErrorMessage(failure);
        return;
      }
      // null: 사용자가 취소했다. 화면은 그대로 둔다.
      if (text == null) return;
      try {
        _accept(text);
      } on ProtocolException catch (e) {
        // 다른 QR 의 내용(키 이름 등)은 화면에 옮기지 않는다.
        _error =
            '페어링 QR 코드가 아니거나 내용이 올바르지 않습니다. 내 PC의 AGETTALK 화면에 표시된 '
            'QR 코드를 스캔하세요. (${e.code})';
      }
    });
  }

  Future<void> _start() async {
    final payload = _payload;
    if (payload == null || _flow != null) return;
    final name = _nameController.text.trim();
    if (!isValidName(name)) {
      setState(() => _error = '기기 이름이 비어 있거나 사용할 수 없는 문자(이모지 등)가 있습니다.');
      return;
    }
    final flow = PairingFlow(registry: widget.registry);
    void update(VoidCallback change) {
      if (mounted && identical(_flow, flow)) setState(change);
    }

    setState(() {
      _flow = flow;
      _step = null;
      _codeError = null;
      _codeController.clear();
      _error = null;
      _result = null;
      _deletableBridgeId = null;
    });
    try {
      final result = await flow.run(
        payload,
        deviceName: name,
        onStep: (step) => update(() => _step = step),
      );
      final serverName = payload.serverName;
      update(() {
        _result = result;
        _payload = null;
      });
      widget.onPaired?.call(result, serverName);
    } catch (e) {
      update(() {
        final hint = flow.mayBeRegisteredOnPc
            ? '\n\nPC에서 이 기기를 승인했다면 등록이 남아 있을 수 있습니다. '
                  'PC의 기기 목록에서 해제한 뒤 다시 페어링하세요.'
            : '';
        _error = securityErrorMessage(e) + hint;
        if (e is BridgeSecurityException &&
            (e.code == SecurityErrorCodes.credentialPinConflict ||
                e.code == SecurityErrorCodes.credentialCorrupt)) {
          _deletableBridgeId = payload.bridgeId;
        }
        // 이미 쓰였을 수 있는 토큰으로는 다시 시도하지 않는다.
        if (flow.tokenUsed ||
            (e is BridgeSecurityException &&
                e.code == SecurityErrorCodes.pairingTokenReused)) {
          _payload = null;
        }
      });
    } finally {
      update(() {
        _flow = null;
        _step = null;
        _codeError = null;
        _codeController.clear();
      });
    }
  }

  void _submitCode() {
    final flow = _flow;
    if (flow == null) return;
    final check = flow.submitCode(_codeController.text);
    setState(() {
      _codeController.clear();
      _codeError = check == CodeCheck.wrong
          ? wrongCodeMessage(flow.codeAttemptsLeft)
          : null;
    });
  }

  Future<void> _deleteExisting(String bridgeId) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('기존 등록을 삭제할까요?'),
        content: Text(
          '브릿지 $bridgeId 의 기기 키와 인증서를 이 휴대폰에서 영구히 삭제합니다. '
          '되돌릴 수 없습니다.\n\nPC에서 서버 키를 직접 바꾸지 않았다면 삭제하지 마세요. '
          'PC에 남은 등록은 PC에서 따로 해제해야 합니다.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(context).pop(false),
            child: const Text('취소'),
          ),
          TextButton(
            key: const ValueKey('confirm-delete'),
            onPressed: () => Navigator.of(context).pop(true),
            child: const Text('삭제'),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted || _flow != null) return;
    // 목록에 있는 브릿지는 [AppModel] 로 지운다. 저장소도 함께 정리해야 다시 페어링한 접속
    // 정보가 새 저장소에 담긴다.
    final model = AppScope.maybeRead(context);
    final listed = model?.bridges.any((b) => b.bridgeId == bridgeId) ?? false;
    // 이미 지우는 중이면 그 삭제에 맡긴다.
    if (listed && model!.isRemoving(bridgeId)) return;
    String? error;
    try {
      if (listed) {
        await model!.removeBridge(bridgeId);
      } else {
        await const NativeBridgeCredentialStore().delete(bridgeId);
      }
    } catch (e) {
      error = '기존 등록을 삭제하지 못했습니다. ${securityErrorMessage(e)}';
    }
    if (!mounted) return;
    setState(() {
      _error = error;
      if (error == null) _deletableBridgeId = null;
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final supported = NativeSecurityChannel.isSupported;
    final flow = _flow;
    final running = flow != null;
    final scanning = _scanning;
    final busy = running || scanning;
    // docs/design/ui-style.md: 모양은 앱 테마(lib/ui/theme.dart)를 따르고, 장식 없이 여백으로 나눈다.
    final sectionStyle = theme.textTheme.titleSmall;
    final muted = theme.textTheme.bodySmall;
    final payload = _payload;
    final error = _error;
    final result = _result;
    final deletable = _deletableBridgeId;
    return Scaffold(
      appBar: AppBar(title: const Text('QR 페어링')),
      body: ListView(
        key: const ValueKey('pairing-list'),
        padding: const EdgeInsets.fromLTRB(Space.x5, Space.x4, Space.x5, Space.x8),
        children: [
          if (!supported) ...[
            _ErrorCard(
              key: const ValueKey('pairing-unsupported'),
              message: securityErrorMessage(
                const BridgeSecurityException(
                  SecurityErrorCodes.unsupportedPlatform,
                ),
              ),
            ),
            const SizedBox(height: 16),
          ],
          // 안내 단계(QR 읽기 전)에만 옅은 점 입자를 위에 깐다. 보안 문구·확인 코드 화면에는 쓰지 않는다.
          if (payload == null && flow == null && result == null) ...[
            const SizedBox(height: 96, child: GrainBackdrop(shape: GrainShape.wave)),
            const SizedBox(height: Space.x4),
          ],
          // 보안 절차 화면: 제목 밝아짐 효과도 쓰지 않는다.
          const DimHeadline('PC의 QR 코드 스캔', highlight: ['QR 코드'], fontSize: 26, animate: false),
          const SizedBox(height: Space.x2),
          Text(
            '내 PC의 AGETTALK 페어링 화면에 표시된 QR 코드를 카메라로 읽습니다.',
            style: muted,
          ),
          const SizedBox(height: 12),
          PressScale(
            enabled: supported && !busy,
            child: FilledButton.icon(
              key: const ValueKey('qr-scan'),
              onPressed: supported && !busy ? _scan : null,
              icon: const Icon(Icons.qr_code_scanner),
              label: Text(scanning ? '스캔 중…' : 'QR 스캔'),
              style: FilledButton.styleFrom(minimumSize: const Size.fromHeight(52)),
            ),
          ),
          const SizedBox(height: 32),
          Text('카메라를 쓸 수 없을 때', style: sectionStyle),
          const SizedBox(height: 4),
          Text(
            'PC에 표시된 QR 코드의 내용(JSON)을 아래에 붙여넣으세요.',
            style: muted,
          ),
          const SizedBox(height: 12),
          TextField(
            key: const ValueKey('qr-input'),
            controller: _controller,
            enabled: !busy,
            minLines: 4,
            maxLines: 10,
            autocorrect: false,
            enableSuggestions: false,
            style: AppFonts.monoStyle(fontSize: 12),
            decoration: const InputDecoration(labelText: 'QR 페이로드 (JSON)'),
          ),
          const SizedBox(height: 8),
          OutlinedButton(
            key: const ValueKey('qr-parse'),
            onPressed: busy ? null : _parse,
            child: const Text('붙여넣은 내용 확인'),
          ),
          if (error != null) ...[
            const SizedBox(height: 16),
            _ErrorCard(key: const ValueKey('pairing-error'), message: error),
          ],
          if (deletable != null && !busy) ...[
            const SizedBox(height: 8),
            OutlinedButton(
              key: const ValueKey('delete-existing'),
              onPressed: () => _deleteExisting(deletable),
              child: const Text('기존 등록 삭제'),
            ),
          ],
          if (result != null) ...[
            const SizedBox(height: 16),
            _SuccessCard(result: result),
          ],
          if (payload != null) ...[
            const SizedBox(height: 16),
            _PayloadSummary(payload: payload),
          ],
          if (flow != null) ...[
            const SizedBox(height: 16),
            _ProgressPanel(
              step: _step,
              confirmedCode: flow.confirmedCode,
              codeController: _codeController,
              codeError: _codeError,
              onSubmitCode: _submitCode,
              // 저장이 시작되면 취소할 수 없다.
              onCancel: _step == PairingStep.storing ? null : flow.cancel,
            ),
          ],
          if (payload != null) ...[
            const SizedBox(height: 16),
            TextField(
              key: const ValueKey('device-name'),
              controller: _nameController,
              enabled: !busy,
              maxLength: 64,
              decoration: const InputDecoration(labelText: '기기 이름 (PC에 표시됨)'),
            ),
            FilledButton(
              key: const ValueKey('pairing-start'),
              onPressed:
                  supported && !busy && !payload.isExpired(DateTime.now())
                  ? _start
                  : null,
              child: const Text('페어링 시작'),
            ),
          ],
        ],
      ),
    );
  }
}

class _ErrorCard extends StatelessWidget {
  const _ErrorCard({super.key, required this.message});

  final String message;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final scheme = Theme.of(context).colorScheme;
    return SurfaceCard(
      color: p.dangerSoft,
      borderColor: p.softBorder(p.danger),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(Icons.error_outline, color: p.danger),
          const SizedBox(width: Space.x3),
          Expanded(
            child: Text(
              message,
              style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                color: scheme.onErrorContainer,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _SuccessCard extends StatelessWidget {
  const _SuccessCard({required this.result});

  final PairingResult result;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    return SurfaceCard(
      key: const ValueKey('pairing-success'),
      borderColor: p.softBorder(p.accent),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(Icons.verified_user_outlined, color: p.accent),
              const SizedBox(width: Space.x3),
              Expanded(
                child: Text('기기 인증서를 저장했습니다', style: theme.textTheme.titleMedium),
              ),
            ],
          ),
          const SizedBox(height: Space.x3),
          Text('브릿지 ID: ${result.credential.bridgeId}', style: theme.textTheme.bodySmall),
          Text('기기 ID: ${result.credential.deviceId}', style: theme.textTheme.bodySmall),
          Text(
            '키 보호: ${keySecurityLevelLabel(result.securityLevel)} '
            '(휴대폰 OS가 보고한 값)',
            style: theme.textTheme.bodySmall,
          ),
          const SizedBox(height: Space.x3),
          const Text(
            '브릿지 목록에 추가했습니다. 이 휴대폰에 저장되어 앱을 다시 시작해도 목록에 남습니다.',
          ),
        ],
      ),
    );
  }
}

class _ProgressPanel extends StatelessWidget {
  const _ProgressPanel({
    required this.step,
    required this.confirmedCode,
    required this.codeController,
    required this.codeError,
    required this.onSubmitCode,
    required this.onCancel,
  });

  final PairingStep? step;

  /// 일치하기 전에는 null 이다.
  final String? confirmedCode;
  final TextEditingController codeController;
  final String? codeError;
  final VoidCallback onSubmitCode;
  final VoidCallback? onCancel;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final p = AppPalette.of(context);
    final code = confirmedCode;
    return SurfaceCard(
      child: Padding(
        padding: EdgeInsets.zero,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            if (code != null) ...[
              Text(
                '확인 코드가 일치합니다',
                textAlign: TextAlign.center,
                style: theme.textTheme.titleMedium,
              ),
              const SizedBox(height: 12),
              Text(
                '${code.substring(0, 3)} ${code.substring(3)}',
                key: const ValueKey('sas-code'),
                // 화면 읽기 프로그램이 숫자를 하나씩 읽게 한다.
                semanticsLabel: code.split('').join(' '),
                textAlign: TextAlign.center,
                style: AppFonts.monoStyle(
                  fontSize: 36,
                  fontWeight: FontWeight.w700,
                  color: p.accent,
                ).copyWith(letterSpacing: 4),
              ),
              const SizedBox(height: 12),
              const Text(
                '이 코드가 PC 화면의 코드와 같은지 확인한 뒤 PC에서 승인하세요.\n'
                '코드가 다르면 PC에서 승인하지 말고 바로 취소하세요.',
                textAlign: TextAlign.center,
              ),
              const SizedBox(height: 12),
            ] else if (step == PairingStep.confirming) ...[
              _CodeEntry(
                controller: codeController,
                error: codeError,
                onSubmit: onSubmitCode,
              ),
              const SizedBox(height: 12),
            ],
            Text(switch (step) {
              null => '기존 등록을 확인하는 중…',
              PairingStep.preparingKey => '보안 하드웨어에서 키를 만드는 중…',
              PairingStep.connecting => '서버 키를 확인하고 요청을 보내는 중…',
              PairingStep.confirming =>
                code == null ? '코드 입력을 기다리는 중…' : 'PC의 승인을 기다리는 중…',
              PairingStep.storing => '인증서를 검증하고 저장하는 중…',
            }, textAlign: TextAlign.center),
            const SizedBox(height: 12),
            OutlinedButton(
              key: const ValueKey('pairing-cancel'),
              onPressed: onCancel,
              child: const Text('취소'),
            ),
          ],
        ),
      ),
    );
  }
}

/// PC 에 표시된 코드를 입력하는 칸. 계산된 코드는 이 위젯에 전달되지 않는다.
class _CodeEntry extends StatelessWidget {
  const _CodeEntry({
    required this.controller,
    required this.error,
    required this.onSubmit,
  });

  static const int _length = 6;

  final TextEditingController controller;
  final String? error;
  final VoidCallback onSubmit;

  @override
  Widget build(BuildContext context) {
    return ValueListenableBuilder(
      valueListenable: controller,
      builder: (context, value, _) {
        final submit = value.text.length == _length ? onSubmit : null;
        return Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            TextField(
              key: const ValueKey('code-input'),
              controller: controller,
              keyboardType: TextInputType.number,
              textInputAction: TextInputAction.done,
              inputFormatters: [
                FilteringTextInputFormatter.allow(RegExp('[0-9]')),
                LengthLimitingTextInputFormatter(_length),
              ],
              autocorrect: false,
              enableSuggestions: false,
              enableIMEPersonalizedLearning: false,
              // 빈 목록(기본값)이 아니라 null 이어야 Android 자동 완성이 꺼진다.
              autofillHints: null,
              onSubmitted: (_) => submit?.call(),
              decoration: InputDecoration(
                labelText: 'PC에 표시된 6자리 코드',
                helperText: '내 PC의 AGETTALK 화면을 보고 직접 입력하세요.',
                helperMaxLines: 2,
                errorText: error,
                errorMaxLines: 6,
              ),
            ),
            const SizedBox(height: 8),
            FilledButton(
              key: const ValueKey('code-submit'),
              onPressed: submit,
              child: const Text('코드 확인'),
            ),
          ],
        );
      },
    );
  }
}

class _PayloadSummary extends StatelessWidget {
  const _PayloadSummary({required this.payload});

  final QrPairingPayload payload;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final expired = payload.isExpired(DateTime.now());
    Widget row(String k, String v, {bool mono = false}) => Padding(
      padding: const EdgeInsets.symmetric(vertical: 3),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 96,
            child: Text(k, style: theme.textTheme.labelMedium),
          ),
          Expanded(
            child: SelectableText(
              v,
              style: mono
                  ? AppFonts.monoStyle(fontSize: 12, color: theme.colorScheme.onSurface)
                  : theme.textTheme.bodySmall?.copyWith(color: theme.colorScheme.onSurface),
            ),
          ),
        ],
      ),
    );
    return SurfaceCard(
      child: Padding(
        padding: EdgeInsets.zero,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(payload.serverName, style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            row('Bridge ID', payload.bridgeId),
            row('서비스', endpointText(payload.endpoint)),
            row('페어링', endpointText(payload.pairingEndpoint)),
            row('서버 키', payload.serverKeyFingerprint, mono: true),
            row('토큰', '(비공개 — 화면·로그에 표시하지 않음)'),
            row('만료', payload.expiresAt.toLocal().toString()),
            const SizedBox(height: 8),
            Text(
              '내 PC의 AGETTALK 화면에 표시된 QR과 코드만 사용하세요. 다른 사람이 보냈거나 '
              '다른 화면에 있는 QR과 코드는 사용하지 마세요.',
              key: const ValueKey('own-pc-warning'),
              style: theme.textTheme.bodyMedium?.copyWith(
                color: theme.colorScheme.error,
                fontWeight: FontWeight.bold,
              ),
            ),
            if (expired)
              Padding(
                padding: const EdgeInsets.only(top: 8),
                child: Text(
                  '만료된 QR 코드입니다. PC에서 페어링을 다시 시작하세요.',
                  style: TextStyle(color: theme.colorScheme.error),
                ),
              ),
          ],
        ),
      ),
    );
  }
}
