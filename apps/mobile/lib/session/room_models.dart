/// [RoomRepository] 가 화면에 보여 주는 상태. 결과·출력은 메모리에만 있으며 앱 잠금·종료 시
/// [RoomRepository.clearSensitive] 로 비운다. 비밀번호는 어떤 모델에도 들어오지 않는다.
library;

import 'dart:typed_data';

import '../protocol/rooms.dart';

/// Bridge 와의 WSS 연결.
enum LinkState { offline, connecting, online, failed }

/// 폰이 시작한 연결 흐름의 단계 (§10.8 연결 순서).
enum ConnectStage {
  idle,

  /// `room.connect` 를 보냈다.
  requested,
  hostkeyCheck,

  /// PC 가 모르는 호스트 키. PC 에서 지문 전체로 승인한 뒤 다시 연결해야 한다.
  hostkeyUnknown,
  awaitingApproval,
  awaitingSecret,
  authenticating,
  connected,

  /// WS 가 끊겨 세션이 Bridge 쪽에서 `detached` 다. 다시 연결되면 `room.attach`.
  detached,
  failed,
}

/// 로그 줄 표시 (폰이 `log.batch` 의 `cut`/`cont` 를 보고 붙인다): 뒤가 잘린 줄의 끝, 앞 줄에
/// 이어지는 조각의 앞.
const String logCutMark = ' …[잘림]';
const String logContMark = '[이어짐]… ';

/// 단조 시계 기준의 남은 시간. Bridge 타이머가 기준이며 폰은 표시만 한다.
class RemainingTime {
  const RemainingTime(this.ms, this.at);

  final int ms;

  /// 받은 시각(단조 시계).
  final Duration at;

  Duration remainingAt(Duration now) {
    final left = Duration(milliseconds: ms) - (now - at);
    return left.isNegative ? Duration.zero : left;
  }
}

class RoomView {
  RoomView(this.info);

  RoomStateInfo info;
  String get roomId => info.roomId;

  String? sessionId;
  int? generation;
  SessionState session = SessionState.none;
  ConnectStage stage = ConnectStage.idle;

  /// 마지막 오류 코드 (예: `hostkey.unknown`, `auth.remote_failed`).
  String? lastError;
  HostkeyPendingPayload? pendingHostKey;
  EndReason? endReason;

  String? cwd;
  bool cwdVerified = false;
  RemainingTime? remaining;
  bool expiringSoon = false;

  /// 이 폰이 연결한 세션. 재연결 때 이 세션만 `room.attach` 한다.
  bool ownsSession = false;

  final List<RoomEntry> timeline = [];
  final List<String> logLines = [];

  /// [logLines] 의 각 줄을 이 휴대폰이 받은 시각(서버 시각이 아니다). 줄은 뒤에 붙고 앞에서
  /// 버려지므로 끝을 맞춰 대응시킨다([logTimeAt]). 둘의 길이가 달라도(오래된 줄) 안전하다.
  final List<DateTime> logTimes = [];

  /// [logLines] 의 [i] 번째 줄을 받은 시각. 모르면 null.
  DateTime? logTimeAt(int i) {
    final j = i - (logLines.length - logTimes.length);
    return j >= 0 && j < logTimes.length ? logTimes[j] : null;
  }

  /// 앞의 [n] 줄을 버린다(시각도 같이).
  void dropLogFront(int n) {
    if (n <= 0) return;
    final keep = logLines.length - n;
    logLines.removeRange(0, n);
    if (logTimes.length > keep) logTimes.removeRange(0, logTimes.length - keep);
  }

  /// [logLines] 의 UTF-8 바이트 합 (저장소의 바이트 상한용).
  int logBytes = 0;

  /// 지금까지 [logLines] 에 더한 줄 수. 상한으로 오래된 줄을 버려도 줄지 않는다(새 줄 세기용).
  int logLinesReceived = 0;

  /// 한 줄 상한으로 잘려 받지 못한 바이트 수 (`log.batch.cutBytes` 합).
  int logCutBytes = 0;

  /// 잠긴 동안 받고 버린 로그 줄 수 (내용은 남기지 않는다).
  int logLinesDroppedWhileLocked = 0;

  /// 로그(tail·실시간)의 누락 구간 (`stream.gap` 의 subscriptionId). 최대 [maxLogGaps] 개, 넘은 것과
  /// 잠긴 동안 온 것은 [logGapsDropped] 로만 센다.
  final List<StreamGapPayload> logGaps = [];
  int logGapsDropped = 0;
  static const int maxLogGaps = 32;

  /// 이 방의 실시간 로그 구독 (마지막 하나). 없으면 시작한 적 없음.
  LogFollowView? follow;

  void addLogGap(StreamGapPayload g) {
    if (logGaps.length >= maxLogGaps) {
      logGapsDropped++;
    } else {
      logGaps.add(g);
    }
  }

  @override
  String toString() => 'RoomView($roomId, ${stage.name})';
}

sealed class RoomEntry {
  const RoomEntry();
}

/// 시스템 안내 (호스트 키 대기, 세션 종료 등). 비밀 값은 들어오지 않는다.
class NoticeEntry extends RoomEntry {
  const NoticeEntry(this.code, [this.detail]);

  /// 고정 코드 (예: `session.ended`, `secret.sent`).
  final String code;
  final String? detail;

  @override
  String toString() => 'NoticeEntry($code)';
}

/// 입력 하나와 그 결과. 직접 명령(`@c`)과 일반 조회 모두.
class CommandEntry extends RoomEntry {
  CommandEntry({
    required this.roomId,
    required this.clientRequestId,
    required this.mode,
    required String text,
    // 이름 있는 매개변수는 비공개 필드를 바로 받을 수 없다.
    // ignore: prefer_initializing_formals
  }) : _text = text;

  /// 명령 하나가 [gaps] 에 남기는 최대 개수. 넘은 것은 [gapsDropped] 로만 센다.
  static const int maxGaps = 32;

  final String roomId;
  final String clientRequestId;
  final InputMode mode;

  String _text;
  bool _redacted = false;

  /// 사용자가 입력한 원문 (비밀번호 입력창의 값은 여기에 오지 않는다). 앱이 잠기면 빈 문자열.
  String get text => _text;

  /// 앱 잠금으로 원문을 지웠다.
  bool get redacted => _redacted;

  String? requestId;
  ExecPolicy? policy;

  /// null = 보냈지만 아직 답이 없음.
  CommandState? state;

  /// 결과를 받기 전에 연결이 끊겨 폰이 `unknown` 으로 바꿨다. 다시 보내지 않는다.
  bool lostLocally = false;
  int? exitCode;
  String? error;

  /// DB 오류의 거친 코드 (`mysql:1146` 등, L10). 메시지·값은 없다.
  String? errorDetail;

  final StringBuffer _output = StringBuffer();
  int outputBytes = 0;
  bool outputCapped = false;
  TruncReason? truncated;
  final List<StreamGapPayload> gaps = [];
  int gapsDropped = 0;

  SftpListPayload? listing;
  List<String>? unsupportedSuggestions;
  List<DbColumn>? columns;
  final List<List<DbCell>> rows = [];
  DbResultDonePayload? dbDone;

  /// 일반 조회의 답(목록·지원 안 함·DB 완료)을 받았다. 결과를 지워도 끝난 것으로 남는다.
  bool answered = false;

  /// 이 조회가 받은 로그 줄 수 (tail·실시간 로그). 줄은 방의 로그 패널에 있다.
  int? logLines;

  /// 실시간 로그의 시작·중지 조회면 마지막 `log.state`.
  LogFollowState? logState;

  /// 행·목록·제안의 대략적인 UTF-8 바이트 합 (출력은 [outputBytes]). 저장소의 바이트 상한용.
  int resultBytes = 0;

  /// 앱이 잠긴 동안 받고 버린 결과 프레임 수 (출력·행·목록 등). 내용은 남기지 않는다.
  int droppedWhileLocked = 0;

  /// 결과를 지웠다(앱 잠금 또는 메모리 상한).
  bool resultsCleared = false;

  String get output => _output.toString();

  /// 원문·출력·결과의 대략적인 바이트 수.
  int get approxBytes => _text.length + outputBytes + resultBytes;

  bool get isFinished =>
      (state?.isTerminal ?? false) ||
      answered ||
      listing != null ||
      unsupportedSuggestions != null ||
      (mode == InputMode.query && dbDone != null);

  void appendOutput(String text, int bytes, int cap) {
    if (outputCapped) return;
    if (outputBytes + bytes > cap) {
      outputCapped = true;
      return;
    }
    _output.write(text);
    outputBytes += bytes;
  }

  void addGap(StreamGapPayload g) {
    if (gaps.length >= maxGaps) {
      gapsDropped++;
    } else {
      gaps.add(g);
    }
  }

  void clearResults() {
    _output.clear();
    outputBytes = 0;
    listing = null;
    columns = null;
    rows.clear();
    unsupportedSuggestions = null;
    dbDone = null;
    gaps.clear();
    gapsDropped = 0;
    resultBytes = 0;
    resultsCleared = true;
  }

  /// 앱 잠금: 원문도 지운다. 상태·요청 ID 는 남는다.
  void redact() {
    _text = '';
    _redacted = true;
  }

  /// 원문·결과를 보여 주지 않는다.
  @override
  String toString() =>
      'CommandEntry($clientRequestId, ${mode.wire}, ${state?.wire ?? 'sent'})';
}

enum ApprovalPromptState {
  /// 화면에 보여 줄 차례.
  waiting,

  /// OS 프롬프트·서명 중.
  signing,

  /// `approval.sign` 을 보냈다.
  sent,
  declined,
  expired,
  failed,

  /// 세션·연결이 끝나 쓸 수 없다.
  voided,
}

/// 받은 challenge 하나. 화면이 [markShown] 을 부른 뒤에만 서명할 수 있다.
class ApprovalPrompt {
  ApprovalPrompt(this.challenge, this.receivedAt);

  final ApprovalChallenge challenge;

  /// 받은 시각(단조 시계).
  final Duration receivedAt;
  ApprovalPromptState state = ApprovalPromptState.waiting;
  String? error;
  bool _shown = false;

  bool get shown => _shown;

  /// 사용자에게 challenge 의 대상·원문·호스트 키를 보여 준 화면이 부른다.
  void markShown() => _shown = true;

  @override
  String toString() => 'ApprovalPrompt($challenge, ${state.name})';
}

enum SecretPromptState { waiting, sent, cancelled, voided }

/// 받은 `secret.request`. 값은 갖지 않는다 (어느 필드를 보냈는지만 안다).
class SecretPrompt {
  SecretPrompt(this.request);

  final SecretRequestPayload request;
  final Set<String> sentFields = {};
  SecretPromptState state = SecretPromptState.waiting;

  String get roomId => request.roomId;
  String get attemptId => request.attemptId;

  @override
  String toString() =>
      'SecretPrompt($attemptId, sent: ${sentFields.join(',')}, ${state.name})';
}

/// `approved`: PC 가 이 등록의 키를 승인했다(`approvalKey.status`, §10.3).
enum EnrollmentStage { idle, creating, sent, pending, approved, failed }

/// 승인 키 등록 (§10.3). [code] 는 PC 화면의 6자리와 대조한다.
class EnrollmentView {
  EnrollmentStage stage = EnrollmentStage.idle;
  Uint8List? spkiDer;
  String? clientRequestId;
  String? enrollmentId;
  String? fingerprint;
  String? code;
  String? error;

  /// 앱 잠금: 6자리 코드와 진행 중인 등록을 버린다. 다시 등록해야 한다.
  void clearForLock() {
    if (stage == EnrollmentStage.creating ||
        stage == EnrollmentStage.sent ||
        stage == EnrollmentStage.pending) {
      stage = EnrollmentStage.failed;
      error = 'app.locked';
    }
    code = null;
    fingerprint = null;
    enrollmentId = null;
    clientRequestId = null;
  }

  @override
  String toString() => 'EnrollmentView(${stage.name})';
}

/// 방의 실시간 로그 구독 하나 (`log.state`). 서버가 보내는 상태만 담는다.
///
/// "구독 중지"(`log.stop`, 서버가 읽기를 멈춤)와 로그 패널의 "표시 일시정지"(화면만 멈춤, 받기는
/// 계속)는 다르다.
class LogFollowView {
  LogFollowView(this.subscriptionId, this.requestId);

  final String subscriptionId;

  /// 시작한 조회(`q-…`).
  final String requestId;

  /// 서버가 아직 읽고 있다(`following`). `stopped` 를 받으면 false.
  bool active = true;

  /// 끝난 이유 (`log.state.reason` 또는 세션이 끝난 이유).
  String? stopReason;

  /// 파일 회전·잘림을 본 횟수.
  int rotations = 0;
  int truncations = 0;

  /// 연결이 끊겨 지금 상태를 모른다. 재부착하면 서버가 이어서 보낸다(빠진 것은 누락 구간).
  bool linkLost = false;

  @override
  String toString() => 'LogFollowView($subscriptionId, active: $active)';
}
