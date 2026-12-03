/// 원격 서버 비밀번호·키 암호 입력 (PROTOCOL.md §10.2 `secret.submit`).
///
/// 규칙:
/// - 값은 [SecretInput] 의 controller 안에만 있다. 채팅 기록·로그·클립보드·저장소에 넣지 않으며
///   이 파일의 어떤 `toString` 도 값을 보여 주지 않는다(`TextEditingController.toString` 은
///   값을 보여 주므로 controller 를 밖에 노출하는 [SecretInput.toString] 을 가린다).
/// - 제출([SecretInput.take]), 취소, 앱이 백그라운드로 갈 때([SecretInputGroup]) controller 를
///   비운다. 화면을 닫을 때는 [SecretInputGroup.dispose].
/// - 입력창 설정은 [SecretInput.buildField] 하나로 고정한다: 가림, 제안·자동 수정·개인화 학습
///   끔, 자동 완성 없음, 선택·복사 메뉴 없음.
///
/// **Dart 의 한계 (zeroization 보장 없음):** Dart `String` 은 불변이고 GC 가 옮기거나 해제 전까지
/// 남길 수 있다. controller 를 비워도 이전 `TextEditingValue`, IME·엔진(플랫폼 텍스트 입력)
/// 버퍼, `jsonEncode` 로 만든 프레임 문자열, MethodChannel 로 네이티브(`ws.send`)에 넘긴 사본,
/// OkHttp·TLS 버퍼에 값이 남을 수 있으며 Dart 에서 0으로 덮을 방법이 없다. 그래서 값을 오래
/// 붙잡지 않고(받자마자 프레임으로 만들어 한 번 보내고 버린다), 사본을 늘리지 않는 것만 보장한다.
/// 자세한 내용: `docs/design/mobile-approval-key-channel.md` §5.
library;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

class SecretInput {
  SecretInput() {
    _controller.addListener(_onChanged);
  }

  TextEditingController _controller = TextEditingController();

  /// 비운 뒤 화면에서 떼어 낸 controller (값은 이미 비었다). [dispose] 때 정리한다.
  final List<TextEditingController> _retired = [];

  /// controller 를 바꿀 때마다 늘어난다. 입력창이 새 controller 로 다시 그려진다.
  final ValueNotifier<int> _generation = ValueNotifier(0);
  bool _hadText = false;
  bool _disposed = false;

  bool get isEmpty => _controller.text.isEmpty;

  /// 시험에서 입력을 흉내 낼 때만 쓴다.
  @visibleForTesting
  TextEditingController get controllerForTest => _controller;

  void _onChanged() {
    if (_controller.text.isNotEmpty) _hadText = true;
  }

  /// 값을 꺼내고 즉시 비운다. 한 번만 쓰는 값이다.
  String take() {
    final v = _controller.text;
    clear();
    return v;
  }

  /// 값을 비운다. 값이 있었으면 controller 도 새것으로 바꾼다: Flutter 의 입력창은 되돌리기
  /// 기록(`UndoHistory`)에 이전 값들을 들고 있고 끄는 설정이 없는데, controller 가 바뀌면 그
  /// 기록을 버린다. (그래서 비운 뒤 "되돌리기"로 비밀이 돌아오지 않는다.)
  void clear() {
    if (_disposed) return;
    _controller.value = TextEditingValue.empty;
    if (!_hadText) return;
    _hadText = false;
    final old = _controller..removeListener(_onChanged);
    _retired.add(old);
    _controller = TextEditingController()..addListener(_onChanged);
    _generation.value++;
  }

  void dispose() {
    if (_disposed) return;
    clear();
    _disposed = true;
    _controller.dispose();
    for (final c in _retired) {
      c.dispose();
    }
    _retired.clear();
    _generation.dispose();
  }

  /// 비밀 입력창. 설정을 바꾸지 말 것(S6b 화면도 이 함수를 쓴다).
  Widget buildField({Key? key, String? label, VoidCallback? onSubmitted}) =>
      ValueListenableBuilder<int>(
        valueListenable: _generation,
        builder: (context, _, _) => _field(key, label, onSubmitted),
      );

  Widget _field(Key? key, String? label, VoidCallback? onSubmitted) =>
      TextField(
        key: key,
        controller: _controller,
        obscureText: true,
        obscuringCharacter: '•',
        enableSuggestions: false,
        autocorrect: false,
        enableIMEPersonalizedLearning: false,
        enableInteractiveSelection: false,
        autofillHints: null,
        keyboardType: TextInputType.visiblePassword,
        smartDashesType: SmartDashesType.disabled,
        smartQuotesType: SmartQuotesType.disabled,
        contextMenuBuilder: null,
        maxLines: 1,
        inputFormatters: [LengthLimitingTextInputFormatter(1024)],
        onSubmitted: onSubmitted == null ? null : (_) => onSubmitted(),
        decoration: InputDecoration(
          labelText: label,
          border: const OutlineInputBorder(),
        ),
      );

  @override
  String toString() => 'SecretInput(<redacted>)';
}

/// 한 `secret.request` 의 입력창 묶음. 앱이 `resumed` 가 아닌 상태가 되면 모두 비운다.
class SecretInputGroup with WidgetsBindingObserver {
  SecretInputGroup(Iterable<String> fields)
    : inputs = {for (final f in fields) f: SecretInput()} {
    WidgetsBinding.instance.addObserver(this);
  }

  final Map<String, SecretInput> inputs;
  bool _disposed = false;

  void clearAll() {
    for (final i in inputs.values) {
      i.clear();
    }
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state != AppLifecycleState.resumed) clearAll();
  }

  void dispose() {
    if (_disposed) return;
    _disposed = true;
    WidgetsBinding.instance.removeObserver(this);
    for (final i in inputs.values) {
      i.dispose();
    }
  }

  @override
  String toString() => 'SecretInputGroup(${inputs.keys.join(',')})';
}
