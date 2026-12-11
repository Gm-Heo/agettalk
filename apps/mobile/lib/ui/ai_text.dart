/// AI CLI 방 화면의 고정 문구 (S11, 설계 ai-cli-rooms §7·§8, PROTOCOL.md §11).
///
/// 서버가 보낸 값은 코드·열거값으로만 받아 여기서 한국어로 바꾼다. 원격 텍스트는 이 파일에서
/// 해석하지 않는다. 모르는 코드를 문구에 그대로 끼울 때는 [serverToken](숨은 문자·줄바꿈 제거,
/// 길이 상한)을 거친다.
///
/// **격리 표시 원칙(§8, SEC-ISO-LABEL):** 이 파일과 AI 방 화면에는 실제 격리가 생기기 전까지
/// 격리·제한을 뜻하는 금지어를 쓰지 않는다. 표시는 [aiAccessBadge]·[aiAccessStatement] 뿐이다.
library;

import '../protocol/ai_rooms.dart';
import 'room_text.dart' show errorLabel;
import 'widgets/safe_cli_text.dart' show serverToken;
import 'widgets/ui_kit.dart' show Tone;

/// 방 상단 배지(필수 문구, 항상 보인다).
const String aiAccessBadge = '작업 폴더 지정 · 격리 아님';

/// 배지의 전체 뜻(툴팁·접근성).
const String aiAccessStatement = '작업 폴더 지정: 격리 아님, 이 PC 사용자 계정 권한으로 실행';

/// 셸 프로필 배지(설계 §3.4).
const String aiShellBadge = '셸: 보낸 글이 명령으로 실행됨';

/// `room.activity{quiet}` 표시(설계 §6.1: 조용함은 완료가 아니다).
const String aiQuietLabel = '출력 멈춤 (완료 여부 확인 불가)';

/// CLI 가 출력 중일 때 대화 끝에 그리는 점 세 개의 읽기 이름(답이 오기 전에도 일하는 중임을 보인다).
const String aiWorkingSemantics = 'CLI 작업 중';

String aiPhaseLabel(AiPhase p) => switch (p) {
  AiPhase.validating => '확인 중',
  AiPhase.starting => '시작 중',
  AiPhase.awaitingReady => '시작 확인 대기',
  AiPhase.active => '실행 중',
  AiPhase.ended => '종료됨',
  AiPhase.interrupted => '중단됨',
  AiPhase.failed => '실패',
};

/// 단계의 색·모양(채움/고리). 색만이 아니라 점 모양과 글자로도 구분된다.
(Tone, bool) aiPhaseTone(AiPhase p) => switch (p) {
  AiPhase.active => (Tone.accent, true),
  AiPhase.awaitingReady => (Tone.warn, true),
  AiPhase.validating || AiPhase.starting => (Tone.warn, false),
  AiPhase.ended || AiPhase.interrupted => (Tone.neutral, false),
  AiPhase.failed => (Tone.danger, true),
};

/// AI 방 오류 코드(§11.6)를 사람 말로. 모르는 코드는 기존 [errorLabel].
String aiErrorLabel(String code) => switch (code) {
  'exec.identity' => '실행 파일이 PC에서 승인한 것과 다릅니다. PC에서 프로필을 확인하세요',
  'exec.cwd' => '작업 폴더를 확인하지 못했습니다 (없어졌거나 바뀜)',
  'exec.spawn_failed' => 'CLI를 실행하지 못했습니다',
  'exec.exited_early' => 'CLI가 시작 직후 끝났습니다',
  'room.ready_timeout' => '시작 확인 시간(60초)이 지나 CLI를 끝냈습니다',
  'room.limit' => '방 개수 또는 실행 중 CLI 수 상한에 닿았습니다',
  'room.busy' => '입력 대기열이 가득 찼습니다. 잠시 뒤 다시 보내세요',
  'room.input_locked' => '지금은 입력이 잠겨 있습니다',
  'rate.limited' => '요청이 너무 많습니다. 잠시 뒤 다시 시도하세요',
  'emergency.locked' => 'PC에서 긴급 차단 중입니다',
  'profile.reapproval_required' => 'PC에서 이 실행 프로필을 다시 승인해야 합니다',
  'profile.not_found' => 'PC에 등록된 실행 프로필이 없거나 비활성입니다',
  'profile.disabled' => 'PC에서 이 실행 프로필을 꺼 두었습니다',
  'lease.not_held' => '다른 기기가 입력 권한을 갖고 있습니다',
  'history.unavailable' => '기록 저장 문제로 입력이 잠겼습니다',
  'history.damaged' => '기록 일부가 손상되어 불러오지 못했습니다',
  'command.illegal_state' => '지금 상태에서는 할 수 없습니다 (CLI가 실행 중이면 먼저 종료)',
  'perm.denied' => '권한이 없습니다',
  'proto.invalid' => 'Bridge가 요청을 받아들이지 않았습니다',
  'approval.not_found' => '이 질문은 더 이상 답할 수 없습니다',
  'approval.already_consumed' => '이미 답한 질문입니다',
  'approval.invalid_option' => 'Bridge가 낸 선택지가 아닙니다',
  'approval.digest_mismatch' => '질문 내용이 바뀌어 거부되었습니다',
  'approval.mismatch' => '서명 요청이 카드와 맞지 않아 서명하지 않았습니다',
  'changed' => '세션이 바뀌어 중단했습니다',
  'answered' => '다른 답이 먼저 처리되었습니다',
  'session.ended' => 'CLI가 끝나 중단했습니다',
  'send' => '보내지 못했습니다',
  _ when code.startsWith('store.') => 'PC 저장소 오류로 방을 만들지 못했습니다',
  _ when code.startsWith('profile.') => 'PC의 실행 프로필에 문제가 있습니다 (${serverToken(code)})',
  _ => errorLabel(code),
};

/// `room.create.failed.stage`.
String aiCreateStageLabel(String stage) => switch (stage) {
  'draft' => '요청 확인',
  'validating' => '프로필·실행 파일 확인',
  'starting' => '실행',
  'identity' => '실행 후 정체 확인',
  'awaiting_ready' => '시작 확인 대기',
  'active' => '방 저장',
  _ => serverToken(stage),
};

/// 전달 실패·무효 이유(`reason`).
String aiReasonLabel(String reason) => switch (reason) {
  'exited' => 'CLI 종료',
  'emergency' => '긴급 차단',
  'input_blocked' => '입력 막힘',
  'lease_lost' => '입력 권한 잃음',
  'history_unavailable' => '기록 저장 실패',
  'stale' => '화면이 바뀜',
  'interaction_pending' => '선택 대기 중: 카드에서 먼저 답하세요',
  'bridge_restart' => 'Bridge 재시작',
  'signature_refused' => '서명 거부',
  _ => aiErrorLabel(reason),
};

String aiEndLabel(String reason, int? exitCode) => switch (reason) {
  'exited' => exitCode == null ? 'CLI가 끝났습니다' : 'CLI가 끝났습니다 (종료 코드 $exitCode)',
  'killed' => 'CLI를 종료했습니다',
  'bridge_restart' => 'Bridge가 다시 시작되어 CLI가 끝났습니다',
  'consumer_stalled' => '이벤트 전달이 멈춰 CLI를 끝냈습니다',
  'identity' => 'PC에서 프로필이 바뀌어 CLI를 끝냈습니다',
  _ => 'CLI가 끝났습니다',
};

/// 키 막대의 글자와 읽기 이름.
(String, String) aiKeyLabel(AiKey k) => switch (k) {
  AiKey.enter => ('Enter', 'Enter 키'),
  AiKey.esc => ('Esc', 'Esc 키'),
  AiKey.tab => ('Tab', 'Tab 키'),
  AiKey.up => ('↑', '위 화살표 키'),
  AiKey.down => ('↓', '아래 화살표 키'),
  AiKey.left => ('←', '왼쪽 화살표 키'),
  AiKey.right => ('→', '오른쪽 화살표 키'),
  AiKey.ctrlC => ('Ctrl+C', 'Ctrl C 키 (중단)'),
  AiKey.ctrlD => ('Ctrl+D', 'Ctrl D 키'),
  AiKey.y => ('y', 'y 키'),
  AiKey.n => ('n', 'n 키'),
};

/// 선택지 ID(서버가 정한 값, 파서가 종류별로 검사)의 뜻.
String aiOptionMeaning(String id) => switch (id) {
  'yes' => '예',
  'no' => '아니오',
  'enter' => 'Enter',
  _ => '${serverToken(id, maxChars: 16)}번',
};
