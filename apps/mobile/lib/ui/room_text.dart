/// SSH·DB 방 화면의 고정 문구와 표시 형식 (S6b). 서버가 보낸 값은 코드·숫자로만 받아 여기서
/// 한국어로 바꾼다. 원격 텍스트는 이 파일에서 해석하지 않는다.
library;

import '../protocol/rooms.dart';
import '../session/room_models.dart';
import 'widgets/safe_cli_text.dart' show serverToken;

String envLabel(EnvLabel e) => switch (e) {
  EnvLabel.prod => '운영',
  EnvLabel.dev => '개발',
};

String kindLabel(RoomKind k) => switch (k) {
  RoomKind.ssh => 'SSH',
  RoomKind.db => 'DB',
};

/// PC 에 등록된 프로필의 `target` (`user@host:port` 또는 `user@host:port/db`) 을 나눈다.
/// 형식이 다르면 [host] 에 원문 전체를 둔다(추정하지 않는다).
class TargetParts {
  const TargetParts({this.account, required this.host, this.port, this.database});

  final String? account;
  final String host;
  final String? port;
  final String? database;

  static TargetParts parse(String target) {
    final at = target.lastIndexOf('@');
    if (at <= 0) return TargetParts(host: target);
    final account = target.substring(0, at);
    var rest = target.substring(at + 1);
    String? db;
    final slash = rest.indexOf('/');
    if (slash >= 0) {
      db = rest.substring(slash + 1);
      rest = rest.substring(0, slash);
    }
    String? port;
    final colon = rest.lastIndexOf(':');
    if (colon > 0 && !rest.endsWith(']')) {
      port = rest.substring(colon + 1);
      rest = rest.substring(0, colon);
    }
    return TargetParts(
      account: account,
      host: rest,
      port: port,
      database: (db == null || db.isEmpty) ? null : db,
    );
  }

  String get hostPort => port == null ? host : '$host:$port';
}

String connectStageLabel(ConnectStage s) => switch (s) {
  ConnectStage.idle => '연결 안 됨',
  ConnectStage.requested => '연결 요청 중',
  ConnectStage.hostkeyCheck => '호스트 키 확인 중',
  ConnectStage.hostkeyUnknown => '호스트 키 PC 승인 필요',
  ConnectStage.awaitingApproval => '연결 승인 대기',
  ConnectStage.awaitingSecret => '비밀번호 입력 대기',
  ConnectStage.authenticating => '인증 중',
  ConnectStage.connected => '연결됨',
  ConnectStage.detached => '재연결 대기',
  ConnectStage.failed => '연결 실패',
};

/// Bridge 가 본 세션 상태 (다른 기기가 연결한 세션 포함).
String sessionStateLabel(SessionState s) => switch (s) {
  SessionState.none || SessionState.idle || SessionState.closed => '세션 없음',
  SessionState.hostkeyCheck => '호스트 키 확인 중',
  SessionState.awaitingApproval => '연결 승인 대기',
  SessionState.awaitingSecret => '비밀번호 입력 대기',
  SessionState.authenticating => '인증 중',
  SessionState.connected => '연결됨',
  SessionState.detached => '분리됨(재부착 대기)',
};

String endReasonLabel(EndReason r) => switch (r) {
  EndReason.idleTimeout => '사용하지 않아 세션이 끝났습니다 (10분)',
  EndReason.absoluteTimeout => '최대 사용 시간이 지나 세션이 끝났습니다 (60분)',
  EndReason.reattachTimeout => '재연결 유예 시간이 지나 세션이 끝났습니다',
  EndReason.setupTimeout => '연결 준비 시간이 지나 끝났습니다',
  EndReason.cancelled => '연결을 해제했습니다',
  EndReason.failed => '연결에 실패했습니다',
  EndReason.disconnected => '원격 연결이 끊겼습니다',
  EndReason.revoked => '권한 변경으로 세션이 끝났습니다',
  EndReason.shutdown => 'Bridge가 종료되어 세션이 끝났습니다',
  EndReason.suspended => 'PC 절전 감지로 세션이 끝났습니다',
};

/// 명령 카드의 상태 문구 (§6: 대기/실행/완료/실패/불확실/취소).
String commandStateLabel(CommandEntry e) {
  if (e.lostLocally || e.state == CommandState.unknown) return '실행 여부 불확실';
  final s = e.state;
  if (s == null) {
    if (e.listing != null || e.dbDone != null) return '완료';
    if (e.unsupportedSuggestions != null) return '지원하지 않음';
    if (e.logState != null) {
      return e.logState == LogFollowState.stopped ? '완료' : '실시간 로그 받는 중';
    }
    if (e.logLines != null) return '완료';
    return '대기';
  }
  return switch (s) {
    CommandState.prepared ||
    CommandState.awaitingAuth ||
    CommandState.authorized => '대기',
    CommandState.executing => '실행',
    CommandState.completed => '완료',
    CommandState.failed => '실패',
    CommandState.cancelled => '취소',
    CommandState.unknown => '실행 여부 불확실',
    CommandState.rejected => '실패 (거부됨, 실행 안 됨)',
    CommandState.expired => '취소 (승인 만료, 실행 안 됨)',
  };
}

String errorLabel(String code) => switch (code) {
  'perm.denied' => '권한이 없습니다',
  'room.busy' => '다른 명령이 실행 중입니다',
  'room.closed' => '세션이 닫혔습니다',
  'room.expired' => '세션이 만료되었습니다',
  'hostkey.unknown' => 'PC에서 호스트 키를 승인해야 합니다',
  'hostkey.mismatch' => '호스트 키가 등록된 값과 다릅니다. 연결을 막았습니다',
  'auth.remote_failed' => '원격 인증에 실패했습니다',
  'approval.signature_invalid' => '승인 서명이 거부되었습니다',
  'approval.key_not_enrolled' => '승인 키가 PC에서 승인되지 않았습니다',
  'approval.expired' => '승인 시간이 지났습니다',
  'approval.stale' => '승인 이후 대상이 바뀌었습니다',
  'approval.cancelled' => '승인을 취소했습니다',
  'profile.not_found' => 'PC에 등록된 프로필이 없거나 비활성입니다',
  'rate.limited' => '요청이 너무 많습니다. 잠시 뒤 다시 시도하세요',
  'proto.not_implemented' => 'Bridge가 아직 지원하지 않습니다',
  'link.lost' => 'Bridge 연결이 끊겼습니다',
  'app.locked' => '화면이 잠겨 중단했습니다',
  'timeout' => '응답이 없습니다',
  'command.text_mismatch' => '실행 원문이 승인 원문과 달라 거부했습니다',
  'db.error' => 'DB 오류',
  'db.timeout' => 'DB 질의 시간이 초과되었습니다',
  'remote.failed' => '원격 실행에 실패했습니다',
  // 모르는 코드: 숨은 문자·줄바꿈을 빼고 길이를 자른다.
  _ => serverToken(code),
};

String formatClock(Duration d) {
  final s = d.inSeconds < 0 ? 0 : d.inSeconds;
  final m = s ~/ 60;
  final r = s % 60;
  return '$m:${r.toString().padLeft(2, '0')}';
}

String formatElapsed(Duration d) {
  final ms = d.inMilliseconds;
  if (ms < 1000) return '${ms}ms';
  if (ms < 60000) return '${(ms / 1000).toStringAsFixed(1)}초';
  return formatClock(d);
}

String formatBytes(int n) {
  if (n < 1024) return '$n B';
  if (n < 1024 * 1024) return '${(n / 1024).toStringAsFixed(1)} KiB';
  if (n < 1024 * 1024 * 1024) return '${(n / (1024 * 1024)).toStringAsFixed(1)} MiB';
  return '${(n / (1024 * 1024 * 1024)).toStringAsFixed(1)} GiB';
}

/// SFTP `mtime`(epoch 초)을 기기 시간대의 `YYYY-MM-DD HH:MM` 로.
String formatMtime(int epochSeconds) {
  final t = DateTime.fromMillisecondsSinceEpoch(epochSeconds * 1000);
  String two(int v) => v.toString().padLeft(2, '0');
  return '${t.year}-${two(t.month)}-${two(t.day)} ${two(t.hour)}:${two(t.minute)}';
}
