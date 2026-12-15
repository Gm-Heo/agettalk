/// SSH·DB 방 프로토콜 (PROTOCOL.md §10, rooms.v1). Rust `bridge_rooms::wire` 와 같은 계약.
///
/// - 모든 서버 이벤트 payload 는 `"v": 1` 을 가져야 하고, 알 수 없는 필드·빠진 필수 필드·
///   잘못된 타입·목록 밖의 enum 값은 `proto.invalid` 다 ([StrictJsonReader]).
/// - 클라이언트 명령은 [RoomCommands] 로만 만든다. 방이 정해지는 명령은 payload 에 `roomId` 를
///   넣고 envelope `roomId` 는 비워 둔다(§10.8: 둘이 다르거나 payload 에 없는 type 에 envelope
///   `roomId` 가 있으면 `proto.invalid`).
/// - 비밀(`secret.submit` 값)은 [SecretSubmitFrame] 으로만 프레임 문자열이 되며, 이 파일의
///   어떤 `toString` 도 비밀·명령 원문을 보여 주지 않는다.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import 'envelope.dart';
import 'json_guard.dart';
import 'limits.dart';
import 'message_types.dart';
import 'name_rules.dart';
import 'protocol_exception.dart';

/// §10.5 상한과 §10.2 크기 제한. Rust `bridge_rooms::wire::limits`, `challenge` 와 같다.
abstract final class RoomLimits {
  static const int eventVersion = 1;
  static const int maxSecretValueBytes = 1024;
  static const int maxInputTextBytes = 16 * 1024;
  static const int maxSignatureDerBytes = 72;
  static const int maxSignatureB64Bytes = 96;
  static const int approvalSpkiBytes = 91;
  static const int maxOutputChunkBytes = 32 * 1024;
  static const int maxOutputPerCommandBytes = 1024 * 1024;
  static const int maxLogBatchLines = 200;
  static const int maxLogBatchBytes = 64 * 1024;
  static const int dbRowsPerBatch = 50;
  static const int dbMaxRows = 200;
  static const int sftpMaxEntries = 2000;
  static const int maxTargetBytes = 512;
  static const int maxCwdBytes = 1024;
  static const int maxSecretFields = 4;
  static const int maxColumns = 4096;
  static const int maxSuggestions = 32;
  static const Duration challengeTtl = Duration(seconds: 30);
}

/// DER SPKI 헤더 (P-256, 비압축 점). §10.3.
final Uint8List approvalSpkiPrefix = Uint8List.fromList(const [
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, //
  0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
  0x42, 0x00,
]);

/// 91 B, 헤더 일치, 그 뒤 `0x04`(비압축 점)인지 확인한다.
bool isApprovalSpki(List<int> der) {
  if (der.length != RoomLimits.approvalSpkiBytes) return false;
  for (var i = 0; i < approvalSpkiPrefix.length; i++) {
    if (der[i] != approvalSpkiPrefix[i]) return false;
  }
  return der[approvalSpkiPrefix.length] == 0x04;
}

/// OpenSSH 지문: `SHA256:` + 표준 base64(패딩 없음) 43자.
final RegExp openSshFingerprintPattern = RegExp(r'^SHA256:[A-Za-z0-9+/]{43}$');

/// `approval.challenge.expiresAt`: 항상 `YYYY-MM-DDTHH:MM:SS.mmmZ` (§10.3).
final RegExp challengeExpiresPattern = RegExp(
  r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$',
);

/// `sha256:` + 소문자 hex 64자 (textDigest, profileDigest).
final RegExp hexDigestPattern = RegExp(r'^sha256:[0-9a-f]{64}$');

/// 32 B 의 정규형 base64url(패딩 없음, 43자). 아니면 null.
Uint8List? decodeB64Url32(String s) {
  if (s.length != 43 || !RegExp(r'^[A-Za-z0-9_-]{43}$').hasMatch(s)) {
    return null;
  }
  final Uint8List bytes;
  try {
    bytes = base64Url.decode('$s=');
  } on FormatException {
    return null;
  }
  if (bytes.length != 32) return null;
  if (base64Url.encode(bytes).replaceAll('=', '') != s) return null;
  return bytes;
}

/// `sha256:` + 소문자 hex 를 32 B 로. 형식이 다르면 null.
Uint8List? decodeHexDigest(String s) {
  if (!hexDigestPattern.hasMatch(s)) return null;
  final out = Uint8List(32);
  for (var i = 0; i < 32; i++) {
    out[i] = int.parse(s.substring(7 + i * 2, 9 + i * 2), radix: 16);
  }
  return out;
}

String hexDigestOf(List<int> bytes) =>
    'sha256:${sha256.convert(bytes).bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join()}';

// ---------------------------------------------------------------- enums

T _wireEnum<T>(StrictJsonReader r, String key, Map<String, T> values) =>
    values[r.oneOf(key, values.keys.toSet())] as T;

enum RoomKind {
  ssh('ssh'),
  db('db');

  const RoomKind(this.wire);
  final String wire;
  static final Map<String, RoomKind> byWire = {
    for (final v in values) v.wire: v,
  };
}

enum EnvLabel {
  prod('prod'),
  dev('dev');

  const EnvLabel(this.wire);
  final String wire;
  static final Map<String, EnvLabel> byWire = {
    for (final v in values) v.wire: v,
  };
}

/// `lifecycle::SessionState` (§10.4). [none] 은 `room.state` 에서만 온다(세션 없음).
enum SessionState {
  none('none'),
  idle('idle'),
  hostkeyCheck('hostkey_check'),
  awaitingApproval('awaiting_approval'),
  awaitingSecret('awaiting_secret'),
  authenticating('authenticating'),
  connected('connected'),
  detached('detached'),
  closed('closed');

  const SessionState(this.wire);
  final String wire;
  static final Map<String, SessionState> byWire = {
    for (final v in values) v.wire: v,
  };

  /// `connection.state` 에는 `none` 이 없다.
  static final Map<String, SessionState> connectionWire = {
    for (final v in values)
      if (v != none) v.wire: v,
  };

  bool get isLive => this == connected || this == detached;
}

/// `session.ended.reason` (§10.5).
enum EndReason {
  idleTimeout('idle_timeout'),
  absoluteTimeout('absolute_timeout'),
  reattachTimeout('reattach_timeout'),
  setupTimeout('setup_timeout'),
  cancelled('cancelled'),
  failed('failed'),
  disconnected('disconnected'),
  revoked('revoked'),
  shutdown('shutdown'),
  suspended('suspended');

  const EndReason(this.wire);
  final String wire;
  static final Map<String, EndReason> byWire = {
    for (final v in values) v.wire: v,
  };
}

/// `command::CommandState` (§10.4).
enum CommandState {
  prepared('prepared'),
  awaitingAuth('awaiting_auth'),
  authorized('authorized'),
  executing('executing'),
  completed('completed'),
  failed('failed'),
  cancelled('cancelled'),
  unknown('unknown'),
  rejected('rejected'),
  expired('expired');

  const CommandState(this.wire);
  final String wire;
  static final Map<String, CommandState> byWire = {
    for (final v in values) v.wire: v,
  };

  bool get isTerminal => switch (this) {
    completed || failed || cancelled || unknown || rejected || expired => true,
    _ => false,
  };
}

enum ExecPolicy {
  autoReadonly('auto_readonly'),
  approvalRequired('approval_required');

  const ExecPolicy(this.wire);
  final String wire;
  static final Map<String, ExecPolicy> byWire = {
    for (final v in values) v.wire: v,
  };
}

enum ChallengeKind {
  sshConnect('ssh.connect'),
  sshExec('ssh.exec'),
  dbConnect('db.connect'),
  dbQuery('db.query'),

  /// 가리지 않은 DB 결과(내보내기, L7). 필드는 `db.query`와 같고 kind 만 다르다. 폰 내보내기는
  /// 아직 꺼져 있다(요청하는 화면이 없다): 이 값은 서명 입력·검증이 모든 kind 를 알게 할 뿐이다.
  dbExport('db.export'),

  /// AI 방 CLI 질문에 대한 허용 답 (PROTOCOL §11.5). 서명 입력 형식은 같고 필드만 채운다:
  /// `target`=실행 프로필 이름, `cwd`=방의 작업 폴더, `text`=`rawExcerpt`, `keyId`·`hostKey`=없음.
  aiApprove('ai.approve'),

  /// 위임 작업 승인 (PROTOCOL §13.2, Rust `ChallengeKind::DelegationApprove`). 서명 입력 형식은
  /// 같고: `target`=대상 에이전트 이름, `cwd`=`project:<이름>`, `text`=`delegation_text`,
  /// `requestId`=taskId, keyId·hostKey 없음. **게이트**([ApproveV1Gates], 2026-12-10부터 켬;
  /// 벡터는 `gatedVectors`).
  delegationApprove('delegation.approve'),

  /// 스케줄 승인 (PROTOCOL §13.6). `text`=`schedule_text`(정규 JSON). **게이트**.
  scheduleApprove('schedule.approve'),

  /// 에이전트 확인 요청의 답 (PROTOCOL §13.2). `text`=`confirm_text`. **게이트**. 휴대폰에는
  /// 아직 이 요청을 만드는 화면이 없다(디코드·서명 입력만 안다).
  agentConfirm('agent.confirm'),

  /// 에이전트 브라우저의 저장된 로그인 입력 승인 (PROTOCOL §13.9, Rust
  /// `ChallengeKind::BrowserCredential`). `target`=에이전트 이름, `profileId`=에이전트 id,
  /// `cwd`=`site:<siteId>`, `text`=[browserCredentialText], keyId·hostKey 없음. **게이트**(꺼짐;
  /// 벡터는 `browserVectors`). 값(사용자 이름·비밀번호)은 휴대폰에 오지 않는다.
  browserCredential('browser.credential');

  const ChallengeKind(this.wire);
  final String wire;
  static final Map<String, ChallengeKind> byWire = {
    for (final v in values) v.wire: v,
  };

  bool get isConnect => this == sshConnect || this == dbConnect;
  bool get isDb => this == dbConnect || this == dbQuery || this == dbExport;
  bool get isAi => this == aiApprove;

  /// AI 단체방 오케스트레이션의 종류(§13.2). `cwd` 는 `project:<이름>`, keyId·hostKey 없음.
  bool get isOrch =>
      this == delegationApprove || this == scheduleApprove || this == agentConfirm;

  /// 저장된 로그인 승인(§13.9). `cwd` 는 `site:<siteId>`, keyId·hostKey 없음.
  bool get isBrowser => this == browserCredential;
}

/// `browser.credential` challenge 의 상한(Rust `browser_cred`).
abstract final class BrowserChallengeLimits {
  static const String cwdPrefix = 'site:';
  static final RegExp siteId = RegExp(r'^site-[0-9a-f]{32}$');
  static const int maxTargetBytes = 256;
}

/// 오케스트레이션 challenge 의 상한(Rust `challenge::MAX_COMMAND_TEXT_BYTES`, 프로젝트 이름 128 B).
abstract final class OrchChallengeLimits {
  static const int maxTextBytes = 16 * 1024;
  static const int maxCwdBytes = 8 + 128;
  static const int maxTargetBytes = 256;
  static const String cwdPrefix = 'project:';
}

/// `ai.approve` challenge 의 상한: `text`(=`rawExcerpt`, ≤ 1 KiB, Rust `detect::MAX_EXCERPT`),
/// `cwd`(실행 프로필의 작업 폴더, ≤ 4 KiB, Rust `MAX_EXEC_PATH_BYTES`), `target`(프로필 이름,
/// 방 이름 규칙 ≤ 256 B).
abstract final class AiChallengeLimits {
  static const int maxTextBytes = 1024;
  static const int maxCwdBytes = 4096;
  static const int maxTargetBytes = 256;
}

enum OutputStream {
  stdout('stdout'),
  stderr('stderr');

  const OutputStream(this.wire);
  final String wire;
  static final Map<String, OutputStream> byWire = {
    for (final v in values) v.wire: v,
  };
}

enum TruncReason {
  bytes('bytes'),
  rows('rows'),
  lines('lines'),
  entries('entries');

  const TruncReason(this.wire);
  final String wire;
  static final Map<String, TruncReason> byWire = {
    for (final v in values) v.wire: v,
  };
}

enum SftpEntryKind {
  file('file'),
  dir('dir'),
  symlink('symlink'),
  other('other');

  const SftpEntryKind(this.wire);
  final String wire;
  static final Map<String, SftpEntryKind> byWire = {
    for (final v in values) v.wire: v,
  };
}

/// DB 셀 태그 (§10.5, §10.8: `bool`·`other` 추가; §10.13: `masked`).
enum DbCellTag {
  nullValue('null'),
  int_('int'),
  dec('dec'),
  str('str'),
  bytes('bytes'),
  dt('dt'),
  json('json'),
  bool_('bool'),
  other('other'),

  /// Bridge 가 민감 열 정책으로 가린 값 (L8). 값·길이·NULL 여부가 모두 없다. 폰에서 풀 수 없다.
  masked('masked');

  const DbCellTag(this.wire);
  final String wire;
  static final Map<String, DbCellTag> byWire = {
    for (final v in values) v.wire: v,
  };
}

/// `secret.request` 의 필드 이름 (§10.8).
abstract final class SecretFieldNames {
  static const String sshPassword = 'sshPassword';
  static const String sshPassphrase = 'sshPassphrase';
  static const String dbPassword = 'dbPassword';
  static const Set<String> all = {sshPassword, sshPassphrase, dbPassword};

  /// SSH keyboard-interactive(OTP 등)의 서버 질문 한 칸 (L2): `kbd-<요청 순번>-<칸>`, 둘 다 1..4.
  /// 질문 글(`prompt`)은 서버가 보낸 원격 텍스트다.
  static final RegExp _kbd = RegExp(r'^kbd-[1-4]-[1-4]$');
  static bool isKbd(String field) => _kbd.hasMatch(field);

  /// 받을 수 있는 필드 이름.
  static bool isKnown(String field) => all.contains(field) || isKbd(field);
}

// ---------------------------------------------------------------- server -> client payloads

/// 모든 §10.5 이벤트 payload. [roomId] 가 없는 것은 `approvalKey.pending`·
/// `approvalKey.status` 뿐이다.
sealed class RoomPayload {
  const RoomPayload();
  String? get roomId;
}

/// §10 payload 의 객체 리더. 선택 필드는 생략만 허용하고 JSON `null` 은 거부한다(§10.5 "선택
/// 필드는 값이 없으면 생략한다", Rust 쪽은 모두 `skip_serializing_if = "Option::is_none"`).
StrictJsonReader _strict(
  Map<String, Object?> m,
  String context,
  Set<String> fields,
) => StrictJsonReader(m, context, fields, allowNull: false);

StrictJsonReader _reader(
  Map<String, Object?> p,
  String context,
  Set<String> fields,
) {
  final r = _strict(p, context, {'v', ...fields});
  r.exactInteger('v', RoomLimits.eventVersion);
  return r;
}

String _text(StrictJsonReader r, String key, int maxBytes) =>
    r.string(key, maxBytes: maxBytes, allowEmpty: true);

List<Map<String, Object?>> _objects(
  StrictJsonReader r,
  String key,
  String context,
  int maxLength,
) {
  final raw = r.list(key, maxLength: maxLength);
  return [
    for (var i = 0; i < raw.length; i++)
      if (raw[i] case final Map<String, Object?> m)
        m
      else
        throw ProtocolException.invalid('$context.$key[$i] must be an object'),
  ];
}

List<String> _strings(
  StrictJsonReader r,
  String key,
  String context,
  int maxLength,
  int maxBytes,
) {
  final raw = r.list(key, maxLength: maxLength);
  return [
    for (var i = 0; i < raw.length; i++)
      if (raw[i] case final String s when utf8ByteLength(s) <= maxBytes)
        s
      else
        throw ProtocolException.invalid('$context.$key[$i] must be a string'),
  ];
}

/// `room.state` (§10.5, §10.8: 선택 `cwd`). `room.list.result` 의 항목도 같은 형태다.
class RoomStateInfo extends RoomPayload {
  const RoomStateInfo({
    required this.roomId,
    required this.kind,
    required this.name,
    required this.envLabel,
    required this.profileId,
    required this.target,
    required this.state,
    this.remainingMs,
    this.cwd,
    this.follow,
    this.readOnly,
  });

  @override
  final String roomId;
  final RoomKind kind;
  final String name;
  final EnvLabel envLabel;
  final String profileId;
  final String target;
  final SessionState state;
  final int? remainingMs;

  /// Bridge 자체 probe 로 **검증된** 관리 cwd 만 온다.
  final String? cwd;

  /// 세션의 실시간 로그: 진행 중인 것, 없으면 이 세션에서 마지막으로 끝난 것 (§10.10).
  final RoomFollowInfo? follow;

  /// DB 방에만: 프로필이 읽기 전용인가 (L9). SSH 방에는 오지 않는다.
  final bool? readOnly;

  static RoomStateInfo fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'room.state', const {
      'roomId',
      'kind',
      'name',
      'envLabel',
      'profileId',
      'target',
      'state',
      'remainingMs',
      'cwd',
      'follow',
      'readOnly',
    });
    final name = r.string('name', maxBytes: 256);
    if (!isValidName(name)) {
      throw const ProtocolException.invalid('room.state.name: invalid name');
    }
    return RoomStateInfo(
      roomId: r.protocolId('roomId'),
      kind: _wireEnum(r, 'kind', RoomKind.byWire),
      name: name,
      envLabel: _wireEnum(r, 'envLabel', EnvLabel.byWire),
      profileId: r.protocolId('profileId'),
      target: r.string('target', maxBytes: RoomLimits.maxTargetBytes),
      state: _wireEnum(r, 'state', SessionState.byWire),
      remainingMs: r.optionalInteger('remainingMs'),
      cwd: r.optionalString('cwd', maxBytes: RoomLimits.maxCwdBytes),
      follow: r.has('follow')
          ? RoomFollowInfo.fromPayload(r.object('follow'))
          : null,
      readOnly: r.optionalBoolean('readOnly'),
    );
  }
}

/// `room.state.follow` (§10.10): `log.state` 를 놓쳐도 재연결·재부착 때 상태를 되찾는다.
/// [state] 는 [LogFollowState.following] 또는 [LogFollowState.stopped] 뿐이다.
class RoomFollowInfo {
  const RoomFollowInfo({
    required this.subscriptionId,
    required this.requestId,
    required this.state,
    this.reason,
  });

  final String subscriptionId;
  final String requestId;
  final LogFollowState state;

  /// [state] 가 [LogFollowState.stopped] 일 때만 있다.
  final String? reason;

  static RoomFollowInfo fromPayload(Map<String, Object?> m) {
    final r = _strict(m, 'room.state.follow', const {
      'subscriptionId',
      'requestId',
      'state',
      'reason',
    });
    final state = _wireEnum(r, 'state', LogFollowState.byWire);
    final String? reason;
    switch (state) {
      case LogFollowState.following:
        if (r.has('reason')) {
          throw const ProtocolException.invalid(
            'room.state.follow.reason: only when stopped',
          );
        }
        reason = null;
      case LogFollowState.stopped:
        reason = r.oneOf('reason', logStopReasons);
      case LogFollowState.truncated || LogFollowState.rotated:
        throw const ProtocolException.invalid('room.state.follow.state');
    }
    return RoomFollowInfo(
      subscriptionId: r.protocolId('subscriptionId'),
      requestId: r.protocolId('requestId'),
      state: state,
      reason: reason,
    );
  }
}

class ConnectionStatePayload extends RoomPayload {
  const ConnectionStatePayload({
    required this.roomId,
    required this.sessionId,
    required this.generation,
    required this.state,
  });

  @override
  final String roomId;
  final String sessionId;
  final int generation;
  final SessionState state;

  static ConnectionStatePayload fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'connection.state', const {
      'roomId',
      'sessionId',
      'generation',
      'state',
    });
    return ConnectionStatePayload(
      roomId: r.protocolId('roomId'),
      sessionId: r.protocolId('sessionId'),
      generation: r.integer('generation'),
      state: _wireEnum(r, 'state', SessionState.connectionWire),
    );
  }
}

class HostkeyPendingPayload extends RoomPayload {
  const HostkeyPendingPayload({
    required this.roomId,
    required this.algorithm,
    required this.fingerprint,
  });

  @override
  final String roomId;
  final String algorithm;
  final String fingerprint;

  static HostkeyPendingPayload fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'hostkey.pending', const {
      'roomId',
      'algorithm',
      'fingerprint',
    });
    return HostkeyPendingPayload(
      roomId: r.protocolId('roomId'),
      algorithm: r.protocolId('algorithm'),
      fingerprint: r.matching(
        'fingerprint',
        openSshFingerprintPattern,
        'an OpenSSH SHA256 fingerprint',
      ),
    );
  }
}

class SecretFieldSpec {
  const SecretFieldSpec({
    required this.field,
    required this.prompt,
    required this.echo,
  });

  final String field;
  final String prompt;

  /// Bridge 는 항상 false 를 보낸다. true 여도 앱은 입력을 가린다.
  final bool echo;

  @override
  String toString() => 'SecretFieldSpec($field)';
}

String _secretFieldName(StrictJsonReader f) {
  final name = f.string('field', maxBytes: 32);
  if (!SecretFieldNames.isKnown(name)) {
    throw const ProtocolException.invalid('secret.request.fields.field: unknown');
  }
  return name;
}

class SecretRequestPayload extends RoomPayload {
  const SecretRequestPayload({
    required this.roomId,
    required this.attemptId,
    required this.fields,
  });

  @override
  final String roomId;
  final String attemptId;
  final List<SecretFieldSpec> fields;

  static SecretRequestPayload fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'secret.request', const {
      'roomId',
      'attemptId',
      'fields',
    });
    final raw = _objects(
      r,
      'fields',
      'secret.request',
      RoomLimits.maxSecretFields,
    );
    if (raw.isEmpty) {
      throw const ProtocolException.invalid('secret.request.fields: empty');
    }
    final fields = <SecretFieldSpec>[];
    for (final m in raw) {
      final f = _strict(m, 'secret.request.fields', const {
        'field',
        'prompt',
        'echo',
      });
      final spec = SecretFieldSpec(
        field: _secretFieldName(f),
        prompt: f.string('prompt', maxBytes: 256),
        echo: f.boolean('echo'),
      );
      if (fields.any((x) => x.field == spec.field)) {
        throw const ProtocolException.invalid(
          'secret.request.fields: duplicate field',
        );
      }
      fields.add(spec);
    }
    return SecretRequestPayload(
      roomId: r.protocolId('roomId'),
      attemptId: r.protocolId('attemptId'),
      fields: List.unmodifiable(fields),
    );
  }
}

class SessionExpiringPayload extends RoomPayload {
  const SessionExpiringPayload({
    required this.roomId,
    required this.sessionId,
    required this.remainingMs,
  });

  @override
  final String roomId;
  final String sessionId;
  final int remainingMs;

  static SessionExpiringPayload fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'session.expiring', const {
      'roomId',
      'sessionId',
      'remainingMs',
    });
    return SessionExpiringPayload(
      roomId: r.protocolId('roomId'),
      sessionId: r.protocolId('sessionId'),
      remainingMs: r.integer('remainingMs'),
    );
  }
}

class SessionEndedPayload extends RoomPayload {
  const SessionEndedPayload({
    required this.roomId,
    required this.sessionId,
    required this.reason,
  });

  @override
  final String roomId;
  final String sessionId;
  final EndReason reason;

  static SessionEndedPayload fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'session.ended', const {
      'roomId',
      'sessionId',
      'reason',
    });
    return SessionEndedPayload(
      roomId: r.protocolId('roomId'),
      sessionId: r.protocolId('sessionId'),
      reason: _wireEnum(r, 'reason', EndReason.byWire),
    );
  }
}

class CwdUpdatedPayload extends RoomPayload {
  const CwdUpdatedPayload({
    required this.roomId,
    required this.path,
    required this.verified,
  });

  @override
  final String roomId;
  final String path;
  final bool verified;

  static CwdUpdatedPayload fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'cwd.updated', const {'roomId', 'path', 'verified'});
    return CwdUpdatedPayload(
      roomId: r.protocolId('roomId'),
      path: r.string('path', maxBytes: RoomLimits.maxCwdBytes),
      verified: r.boolean('verified'),
    );
  }
}

class CommandPreparedPayload extends RoomPayload {
  const CommandPreparedPayload({
    required this.roomId,
    required this.requestId,
    required this.policy,
  });

  @override
  final String roomId;
  final String requestId;
  final ExecPolicy policy;

  static CommandPreparedPayload fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'command.prepared', const {
      'roomId',
      'requestId',
      'policy',
    });
    return CommandPreparedPayload(
      roomId: r.protocolId('roomId'),
      requestId: r.protocolId('requestId'),
      policy: _wireEnum(r, 'policy', ExecPolicy.byWire),
    );
  }
}

/// `approval.challenge` (§10.3, §10.5). 디코드할 때 다음을 확인한다:
/// 형식(ID·digest·nonce·expiresAt), `SHA-256(text) == textDigest`, 연결 승인의 `text` 는 빈
/// 문자열, DB 의 `cwd` 는 빈 문자열. 기기·Bridge·세션과의 대조는 저장소가 한다.
class ApprovalChallenge extends RoomPayload {
  const ApprovalChallenge({
    required this.challengeId,
    required this.kind,
    required this.bridgeId,
    required this.deviceId,
    required this.requestId,
    required this.roomId,
    required this.sessionId,
    required this.generation,
    required this.target,
    required this.profileId,
    required this.profileDigest,
    required this.cwd,
    required this.keyId,
    this.keyFingerprint,
    required this.hostKey,
    required this.text,
    required this.textDigest,
    required this.nonce,
    required this.expiresAt,
  });

  final String challengeId;
  final ChallengeKind kind;
  final String bridgeId;
  final String deviceId;
  final String requestId;
  @override
  final String roomId;
  final String sessionId;
  final int generation;
  final String target;
  final String profileId;

  /// wire 문자열 (`sha256:` + 소문자 hex).
  final String profileDigest;
  final String cwd;
  final String? keyId;

  /// [keyId] 가 가리키는 SSH 키의 공개키 지문(OpenSSH `SHA256:...`, L3). [keyId] 와 함께만
  /// 있다. 승인 화면에 보여 주고 서명에 묶는다.
  final String? keyFingerprint;

  /// OpenSSH 지문. 터널 없는 DB 방이면 null.
  final String? hostKey;

  /// 실행할 원문. 연결 승인이면 빈 문자열.
  final String text;

  /// wire 문자열 (`sha256:` + 소문자 hex).
  final String textDigest;

  /// wire 문자열 (base64url, 패딩 없음, 32 B).
  final String nonce;

  /// wire 문자열 그대로. 서명 입력에 이 바이트를 쓴다.
  final String expiresAt;

  Uint8List get profileDigestBytes => decodeHexDigest(profileDigest)!;
  Uint8List get textDigestBytes => decodeHexDigest(textDigest)!;
  Uint8List get nonceBytes => decodeB64Url32(nonce)!;
  DateTime get expiresAtTime => parseRfc3339(expiresAt)!;

  static ApprovalChallenge fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'approval.challenge', const {
      'challengeId',
      'kind',
      'bridgeId',
      'deviceId',
      'requestId',
      'roomId',
      'sessionId',
      'generation',
      'target',
      'profileId',
      'profileDigest',
      'cwd',
      'keyId',
      'keyFingerprint',
      'hostKey',
      'text',
      'textDigest',
      'nonce',
      'expiresAt',
    });
    final kind = _wireEnum(r, 'kind', ChallengeKind.byWire);
    final text = _text(r, 'text', RoomLimits.maxInputTextBytes);
    final textDigest = r.matching('textDigest', hexDigestPattern, 'sha256 hex');
    if (hexDigestOf(utf8.encode(text)) != textDigest) {
      throw const ProtocolException.invalid(
        'approval.challenge.textDigest: does not match text',
      );
    }
    if (kind.isConnect && text.isNotEmpty) {
      throw const ProtocolException.invalid(
        'approval.challenge.text: must be empty for a connect approval',
      );
    }
    if (!kind.isConnect && text.isEmpty) {
      throw const ProtocolException.invalid(
        'approval.challenge.text: empty command',
      );
    }
    if (kind.isAi &&
        utf8ByteLength(text) > AiChallengeLimits.maxTextBytes) {
      throw const ProtocolException.tooLarge(
        'approval.challenge.text: rawExcerpt over 1 KiB',
      );
    }
    final cwd = _text(
      r,
      'cwd',
      kind.isAi ? AiChallengeLimits.maxCwdBytes : RoomLimits.maxCwdBytes,
    );
    if (kind.isOrch) {
      // §13.2: 경로가 아니라 `project:<이름>`. keyId·hostKey 는 와이어에 없다.
      if (!cwd.startsWith(OrchChallengeLimits.cwdPrefix) ||
          utf8ByteLength(cwd) > OrchChallengeLimits.maxCwdBytes) {
        throw ProtocolException.invalid(
          'approval.challenge.cwd: must be project:<name> for ${kind.wire}',
        );
      }
      if (r.has('keyId') || r.has('keyFingerprint') || r.has('hostKey')) {
        throw ProtocolException.invalid(
          'approval.challenge: keyId/hostKey must be absent for ${kind.wire}',
        );
      }
      if (utf8ByteLength(r.string('target', maxBytes: RoomLimits.maxTargetBytes)) >
          OrchChallengeLimits.maxTargetBytes) {
        throw const ProtocolException.tooLarge(
          'approval.challenge.target: agent name over 256 B',
        );
      }
    }
    if (kind.isBrowser) {
      // §13.9: `site:<siteId>`. keyId·hostKey 는 와이어에 없다.
      if (!cwd.startsWith(BrowserChallengeLimits.cwdPrefix) ||
          !BrowserChallengeLimits.siteId
              .hasMatch(cwd.substring(BrowserChallengeLimits.cwdPrefix.length))) {
        throw const ProtocolException.invalid(
          'approval.challenge.cwd: must be site:<siteId> for browser.credential',
        );
      }
      if (r.has('keyId') || r.has('keyFingerprint') || r.has('hostKey')) {
        throw const ProtocolException.invalid(
          'approval.challenge: keyId/hostKey must be absent for browser.credential',
        );
      }
      if (utf8ByteLength(r.string('target', maxBytes: RoomLimits.maxTargetBytes)) >
          BrowserChallengeLimits.maxTargetBytes) {
        throw const ProtocolException.tooLarge(
          'approval.challenge.target: agent name over 256 B',
        );
      }
    }
    if (kind.isDb && cwd.isNotEmpty) {
      throw const ProtocolException.invalid(
        'approval.challenge.cwd: must be empty for a DB room',
      );
    }
    if (kind.isAi &&
        (r.has('keyId') || r.has('keyFingerprint') || r.has('hostKey'))) {
      // §11.5: AI 방의 keyId·hostKey 는 와이어에 없다(서명 입력에서는 빈 값).
      throw const ProtocolException.invalid(
        'approval.challenge: keyId/hostKey must be absent for ai.approve',
      );
    }
    if (kind.isAi &&
        utf8ByteLength(r.string('target', maxBytes: RoomLimits.maxTargetBytes)) >
            AiChallengeLimits.maxTargetBytes) {
      throw const ProtocolException.tooLarge(
        'approval.challenge.target: profile name over 256 B',
      );
    }
    final nonce = r.string('nonce', maxBytes: 64);
    if (decodeB64Url32(nonce) == null) {
      throw const ProtocolException.invalid(
        'approval.challenge.nonce: must be 32 bytes base64url',
      );
    }
    final expiresAt = r.matching(
      'expiresAt',
      challengeExpiresPattern,
      'YYYY-MM-DDTHH:MM:SS.mmmZ',
    );
    if (parseRfc3339(expiresAt) == null) {
      throw const ProtocolException.invalid(
        'approval.challenge.expiresAt: invalid time',
      );
    }
    final hostKey = r.optionalString('hostKey', maxBytes: 64);
    if (hostKey != null && !openSshFingerprintPattern.hasMatch(hostKey)) {
      throw const ProtocolException.invalid(
        'approval.challenge.hostKey: must be an OpenSSH SHA256 fingerprint',
      );
    }
    final keyFingerprint = r.optionalString('keyFingerprint', maxBytes: 64);
    if (keyFingerprint != null &&
        !openSshFingerprintPattern.hasMatch(keyFingerprint)) {
      throw const ProtocolException.invalid(
        'approval.challenge.keyFingerprint: must be an OpenSSH SHA256 fingerprint',
      );
    }
    final keyId = r.optionalProtocolId('keyId');
    if ((keyId == null) != (keyFingerprint == null)) {
      // L3: 키 연결이면 둘 다 있고, 아니면 둘 다 없다.
      throw const ProtocolException.invalid(
        'approval.challenge.keyFingerprint: must come exactly with keyId',
      );
    }
    if (hostKey == null && !kind.isDb && !kind.isAi && !kind.isOrch && !kind.isBrowser) {
      // SSH 방은 항상 확인된 호스트 키가 있다 (§10.3).
      throw const ProtocolException.invalid(
        'approval.challenge.hostKey: missing for an SSH room',
      );
    }
    return ApprovalChallenge(
      challengeId: r.protocolId('challengeId'),
      kind: kind,
      bridgeId: r.protocolId('bridgeId'),
      deviceId: r.protocolId('deviceId'),
      requestId: r.protocolId('requestId'),
      roomId: r.protocolId('roomId'),
      sessionId: r.protocolId('sessionId'),
      generation: r.integer('generation'),
      target: r.string('target', maxBytes: RoomLimits.maxTargetBytes),
      profileId: r.protocolId('profileId'),
      profileDigest: r.matching(
        'profileDigest',
        hexDigestPattern,
        'sha256 hex',
      ),
      cwd: cwd,
      keyId: keyId,
      keyFingerprint: keyFingerprint,
      hostKey: hostKey,
      text: text,
      textDigest: textDigest,
      nonce: nonce,
      expiresAt: expiresAt,
    );
  }

  /// 원문(`text`)은 보여 주지 않는다. 명령에 사용자가 넣은 비밀이 있을 수 있다.
  @override
  String toString() =>
      'ApprovalChallenge($challengeId, ${kind.wire}, room: $roomId, '
      'text: ${utf8ByteLength(text)} B)';
}

class CommandStatePayload extends RoomPayload {
  const CommandStatePayload({
    required this.roomId,
    required this.requestId,
    required this.state,
    this.exitCode,
    this.error,
    this.errorDetail,
  });

  @override
  final String roomId;
  final String requestId;
  final CommandState state;
  final int? exitCode;
  final String? error;

  /// DB 오류의 거친 코드 (L10, [dbErrorDetailPattern]). `error` 가 있을 때만.
  final String? errorDetail;

  static CommandStatePayload fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'command.state', const {
      'roomId',
      'requestId',
      'state',
      'exitCode',
      'error',
      'errorDetail',
    });
    final error = r.optionalProtocolId('error');
    final detail = r.optionalString('errorDetail', maxBytes: 32);
    if (detail != null &&
        (error == null || !dbErrorDetailPattern.hasMatch(detail))) {
      throw const ProtocolException.invalid('command.state.errorDetail');
    }
    return CommandStatePayload(
      roomId: r.protocolId('roomId'),
      requestId: r.protocolId('requestId'),
      state: _wireEnum(r, 'state', CommandState.byWire),
      exitCode: r.optionalInteger(
        'exitCode',
        min: -0x80000000,
        max: 0x7fffffff,
      ),
      error: error,
      errorDetail: detail,
    );
  }
}

class OutputChunkPayload extends RoomPayload {
  const OutputChunkPayload({
    required this.roomId,
    required this.requestId,
    required this.stream,
    required this.text,
    required this.seq,
  });

  @override
  final String roomId;
  final String requestId;
  final OutputStream stream;
  final String text;
  final int seq;

  static OutputChunkPayload fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'output.chunk', const {
      'roomId',
      'requestId',
      'stream',
      'text',
      'seq',
    });
    return OutputChunkPayload(
      roomId: r.protocolId('roomId'),
      requestId: r.protocolId('requestId'),
      stream: _wireEnum(r, 'stream', OutputStream.byWire),
      text: _text(r, 'text', RoomLimits.maxOutputChunkBytes),
      seq: r.integer('seq'),
    );
  }

  @override
  String toString() => 'OutputChunk($requestId, ${stream.wire}, seq $seq)';
}

class LogBatchPayload extends RoomPayload {
  const LogBatchPayload({
    required this.roomId,
    required this.subscriptionId,
    required this.requestId,
    required this.lines,
    required this.seq,
    this.cut = const {},
    this.cont = const {},
    this.cutBytes = 0,
  });

  @override
  final String roomId;

  /// tail 이면 [requestId] 와 같고, 실시간 로그면 `logf-…` 구독 ID 다.
  final String subscriptionId;

  /// 이 줄을 요청한 일반 조회(`q-…`). 명령 카드와 이어 준다.
  final String requestId;
  final List<String> lines;
  final int seq;

  /// [lines] 의 번호: 줄이 이 텍스트 뒤로 더 이어진다(다음 줄이 [cont], 아니면 [cutBytes] 만큼
  /// 보내지 않음).
  final Set<int> cut;

  /// [lines] 의 번호: 앞 줄(0 이면 이전 묶음의 마지막 줄)에 이어지는 조각이다.
  final Set<int> cont;

  /// 한 줄 상한(16 KiB)으로 잘려 보내지 않은 바이트 수.
  final int cutBytes;

  /// `cut`/`cont`: 오름차순, 중복 없음, [n] 미만의 번호.
  static Set<int> _indexes(StrictJsonReader r, String key, int n) {
    if (!r.has(key)) return const {};
    final raw = r.list(key, maxLength: n);
    var last = -1;
    for (var i = 0; i < raw.length; i++) {
      final v = raw[i];
      if (v is! int || v <= last || v >= n) {
        throw ProtocolException.invalid('log.batch.$key[$i]: bad index');
      }
      last = v;
    }
    if (raw.isEmpty) {
      throw ProtocolException.invalid('log.batch.$key: must be omitted when empty');
    }
    return Set.unmodifiable(raw.cast<int>());
  }

  static LogBatchPayload fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'log.batch', const {
      'roomId',
      'subscriptionId',
      'requestId',
      'lines',
      'seq',
      'cut',
      'cont',
      'cutBytes',
    });
    final lines = _strings(
      r,
      'lines',
      'log.batch',
      RoomLimits.maxLogBatchLines,
      RoomLimits.maxLogBatchBytes,
    );
    if (lines.fold<int>(0, (a, l) => a + utf8ByteLength(l)) >
        RoomLimits.maxLogBatchBytes) {
      throw const ProtocolException.tooLarge('log.batch.lines: over 64 KiB');
    }
    return LogBatchPayload(
      roomId: r.protocolId('roomId'),
      subscriptionId: r.protocolId('subscriptionId'),
      requestId: r.protocolId('requestId'),
      lines: List.unmodifiable(lines),
      seq: r.integer('seq'),
      cut: _indexes(r, 'cut', lines.length),
      cont: _indexes(r, 'cont', lines.length),
      cutBytes: r.optionalInteger('cutBytes') ?? 0,
    );
  }
}

/// 전달되지 못한 구간 (§10.5). 출력·DB 행은 [requestId], 로그(tail·실시간)는 [subscriptionId]
/// 로 이어진다. 둘 다 없으면 방 전체의 누락이다.
class StreamGapPayload extends RoomPayload {
  const StreamGapPayload({
    required this.roomId,
    required this.requestId,
    this.subscriptionId,
    required this.fromSeq,
    required this.toSeq,
    this.droppedBytes = 0,
  });

  @override
  final String roomId;
  final String? requestId;
  final String? subscriptionId;
  final int fromSeq;
  final int toSeq;

  /// 전달하지 못한 바이트 수 (대략).
  final int droppedBytes;

  static StreamGapPayload fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'stream.gap', const {
      'roomId',
      'requestId',
      'subscriptionId',
      'fromSeq',
      'toSeq',
      'droppedBytes',
    });
    final from = r.integer('fromSeq');
    final to = r.integer('toSeq', min: from);
    final requestId = r.optionalProtocolId('requestId');
    final subscriptionId = r.optionalProtocolId('subscriptionId');
    if (requestId != null && subscriptionId != null) {
      throw const ProtocolException.invalid(
        'stream.gap: requestId and subscriptionId together',
      );
    }
    return StreamGapPayload(
      roomId: r.protocolId('roomId'),
      requestId: requestId,
      subscriptionId: subscriptionId,
      fromSeq: from,
      toSeq: to,
      droppedBytes: r.integer('droppedBytes'),
    );
  }
}

/// 실시간 로그 상태 (`log.state.state`).
enum LogFollowState {
  following('following'),

  /// 따라가던 파일이 읽은 위치보다 작아졌다(잘림). 처음부터 다시 읽는다.
  truncated('truncated'),

  /// 경로가 다른 파일을 가리킨다(회전). 새 파일을 처음부터 읽는다.
  rotated('rotated'),
  stopped('stopped');

  const LogFollowState(this.wire);
  final String wire;
  static final Map<String, LogFollowState> byWire = {
    for (final v in values) v.wire: v,
  };
}

/// `log.state.reason` (`stopped` 일 때만): 사용자 중지·30분 상한·읽기 실패, 또는 세션이 끝난 이유.
const Set<String> logStopReasons = {
  'stopped',
  'max_duration',
  'failed',
  'rotation_limit',
  'idle_timeout',
  'absolute_timeout',
  'reattach_timeout',
  'setup_timeout',
  'cancelled',
  'disconnected',
  'revoked',
  'shutdown',
  'suspended',
};

/// `log.state` (§10.5): 실시간 로그의 시작·잘림·회전·중지. [requestId] 는 이 이벤트가 답하는
/// 일반 조회(`실시간 로그 보여줘` 또는 `로그 중지`)다.
class LogStatePayload extends RoomPayload {
  const LogStatePayload({
    required this.roomId,
    required this.requestId,
    required this.subscriptionId,
    required this.state,
    required this.reason,
  });

  @override
  final String roomId;
  final String requestId;
  final String? subscriptionId;
  final LogFollowState state;

  /// [state] 가 [LogFollowState.stopped] 일 때만 있다.
  final String? reason;

  static LogStatePayload fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'log.state', const {
      'roomId',
      'requestId',
      'subscriptionId',
      'state',
      'reason',
    });
    final state = _wireEnum(r, 'state', LogFollowState.byWire);
    final subscriptionId = r.optionalProtocolId('subscriptionId');
    final String? reason;
    if (state == LogFollowState.stopped) {
      reason = r.oneOf('reason', logStopReasons);
    } else {
      if (r.has('reason')) {
        throw const ProtocolException.invalid('log.state.reason: only when stopped');
      }
      if (subscriptionId == null) {
        throw const ProtocolException.invalid('log.state.subscriptionId: missing');
      }
      reason = null;
    }
    return LogStatePayload(
      roomId: r.protocolId('roomId'),
      requestId: r.protocolId('requestId'),
      subscriptionId: subscriptionId,
      state: state,
      reason: reason,
    );
  }

  @override
  String toString() => 'LogState($requestId, ${state.wire})';
}

class ResultTruncatedPayload extends RoomPayload {
  const ResultTruncatedPayload({
    required this.roomId,
    required this.requestId,
    required this.reason,
  });

  @override
  final String roomId;
  final String requestId;
  final TruncReason reason;

  static ResultTruncatedPayload fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'result.truncated', const {
      'roomId',
      'requestId',
      'reason',
    });
    return ResultTruncatedPayload(
      roomId: r.protocolId('roomId'),
      requestId: r.protocolId('requestId'),
      reason: _wireEnum(r, 'reason', TruncReason.byWire),
    );
  }
}

class SftpEntry {
  const SftpEntry({
    required this.name,
    required this.kind,
    this.size,
    this.mtime,
  });

  final String name;
  final SftpEntryKind kind;
  final int? size;
  final int? mtime;
}

class SftpListPayload extends RoomPayload {
  const SftpListPayload({
    required this.roomId,
    required this.path,
    required this.entries,
    required this.truncated,
  });

  @override
  final String roomId;
  final String path;
  final List<SftpEntry> entries;
  final bool truncated;

  static SftpListPayload fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'sftp.list', const {
      'roomId',
      'path',
      'entries',
      'truncated',
    });
    final entries = [
      for (final m in _objects(
        r,
        'entries',
        'sftp.list',
        RoomLimits.sftpMaxEntries,
      ))
        () {
          final e = _strict(m, 'sftp.list.entries', const {
            'name',
            'kind',
            'size',
            'mtime',
          });
          return SftpEntry(
            name: e.string('name', maxBytes: 1024),
            kind: _wireEnum(e, 'kind', SftpEntryKind.byWire),
            size: e.optionalInteger('size'),
            mtime: e.optionalInteger('mtime'),
          );
        }(),
    ];
    return SftpListPayload(
      roomId: r.protocolId('roomId'),
      path: r.string('path', maxBytes: RoomLimits.maxCwdBytes),
      entries: List.unmodifiable(entries),
      truncated: r.boolean('truncated'),
    );
  }
}

class DbColumn {
  const DbColumn({required this.name, required this.type, this.masked = false});

  final String name;
  final String type;

  /// Bridge 가 이 열의 값을 모두 가렸다 (L8, §10.13). 칸은 모두 [DbCellTag.masked] 다.
  final bool masked;
}

class DbResultSchemaPayload extends RoomPayload {
  const DbResultSchemaPayload({
    required this.roomId,
    required this.requestId,
    required this.columns,
    this.export = false,
  });

  @override
  final String roomId;
  final String requestId;
  final List<DbColumn> columns;

  /// 승인된 `db.export` 결과 (L7, §10.13): 가린 것이 없다. 폰 내보내기는 아직 꺼져 있다.
  final bool export;

  static DbResultSchemaPayload fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'db.result.schema', const {
      'roomId',
      'requestId',
      'columns',
      'export',
    });
    final columns = [
      for (final m in _objects(
        r,
        'columns',
        'db.result.schema',
        RoomLimits.maxColumns,
      ))
        () {
          final c = _strict(m, 'db.result.schema.columns', const {
            'name',
            'type',
            'masked',
          });
          return DbColumn(
            name: _text(c, 'name', 1024),
            type: c.string('type', maxBytes: 256),
            masked: c.optionalBoolean('masked') ?? false,
          );
        }(),
    ];
    return DbResultSchemaPayload(
      roomId: r.protocolId('roomId'),
      requestId: r.protocolId('requestId'),
      columns: List.unmodifiable(columns),
      export: r.optionalBoolean('export') ?? false,
    );
  }
}

/// `int`/`dec` 셀 원문의 최대 길이. Bridge 는 MySQL 128자, PostgreSQL `numeric` 1,024자까지만
/// 숫자로 보낸다(Rust `MAX_NUMBER_TEXT`, `MAX_NUMERIC_TEXT`).
const int dbMaxNumberChars = 1024;

/// 정수: 선택 `-` 와 ASCII 숫자(앞의 0 허용: MySQL ZEROFILL·YEAR).
final RegExp dbIntPattern = RegExp(r'^-?[0-9]+$');

/// 십진·부동소수: `[+-]` 숫자 `[.숫자]` `[e[+-]숫자]`, 또는 PostgreSQL 의 `NaN`·`Infinity`·
/// `-Infinity`. (Rust 가 만드는 형식: MySQL 원문, `f64::to_string`, PostgreSQL `numeric`.)
final RegExp dbDecPattern = RegExp(
  r'^(?:[-+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][-+]?[0-9]+)?|NaN|-?Infinity)$',
);

bool _isDbInt(String? v) =>
    v != null && v.length <= dbMaxNumberChars && dbIntPattern.hasMatch(v);

bool _isDbDec(String? v) =>
    v != null && v.length <= dbMaxNumberChars && dbDecPattern.hasMatch(v);

/// 태그 붙은 DB 셀. NULL·빈 문자열·0·false 를 태그로 구분한다(값을 바꾸지 않는다).
class DbCell {
  const DbCell({required this.tag, this.v, this.len, this.trunc});

  final DbCellTag tag;
  final String? v;
  final int? len;
  final bool? trunc;

  static DbCell fromJson(Map<String, Object?> m) {
    final c = _strict(m, 'db.result.rows.cell', const {
      't',
      'v',
      'len',
      'trunc',
    });
    final tag = _wireEnum(c, 't', DbCellTag.byWire);
    final cell = DbCell(
      tag: tag,
      v: c.optionalString(
        'v',
        maxBytes: ProtocolLimits.maxTextBytes,
        allowEmpty: true,
      ),
      len: c.optionalInteger('len'),
      trunc: c.optionalBoolean('trunc'),
    );
    final ok = switch (tag) {
      DbCellTag.nullValue =>
        cell.v == null && cell.len == null && cell.trunc == null,
      DbCellTag.bytes =>
        cell.v == null && cell.len != null && cell.trunc == null,
      DbCellTag.str || DbCellTag.json =>
        cell.v != null && cell.len != null && cell.trunc != null,
      DbCellTag.other =>
        cell.v != null && cell.len != null && cell.trunc == null,
      DbCellTag.bool_ =>
        (cell.v == 'true' || cell.v == 'false') &&
            cell.len == null &&
            cell.trunc == null,
      DbCellTag.int_ =>
        _isDbInt(cell.v) && cell.len == null && cell.trunc == null,
      DbCellTag.dec =>
        _isDbDec(cell.v) && cell.len == null && cell.trunc == null,
      DbCellTag.dt => cell.v != null && cell.len == null && cell.trunc == null,
      DbCellTag.masked =>
        cell.v == null && cell.len == null && cell.trunc == null,
    };
    if (!ok) {
      throw ProtocolException.invalid(
        'db.result.rows.cell: fields do not match tag "${tag.wire}"',
      );
    }
    return cell;
  }
}

class DbResultRowsPayload extends RoomPayload {
  const DbResultRowsPayload({
    required this.roomId,
    required this.requestId,
    required this.rows,
    required this.seq,
  });

  @override
  final String roomId;
  final String requestId;
  final List<List<DbCell>> rows;
  final int seq;

  static DbResultRowsPayload fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'db.result.rows', const {
      'roomId',
      'requestId',
      'rows',
      'seq',
    });
    final raw = r.list('rows', maxLength: RoomLimits.dbRowsPerBatch);
    final rows = <List<DbCell>>[];
    for (var i = 0; i < raw.length; i++) {
      final row = raw[i];
      if (row is! List<Object?> || row.length > RoomLimits.maxColumns) {
        throw ProtocolException.invalid(
          'db.result.rows.rows[$i] must be an array',
        );
      }
      rows.add(
        List.unmodifiable([
          for (final cell in row)
            if (cell case final Map<String, Object?> m)
              DbCell.fromJson(m)
            else
              throw const ProtocolException.invalid(
                'db.result.rows: cell must be an object',
              ),
        ]),
      );
    }
    return DbResultRowsPayload(
      roomId: r.protocolId('roomId'),
      requestId: r.protocolId('requestId'),
      rows: List.unmodifiable(rows),
      seq: r.integer('seq'),
    );
  }
}

class DbResultDonePayload extends RoomPayload {
  const DbResultDonePayload({
    required this.roomId,
    required this.requestId,
    required this.rowCount,
    required this.elapsedMs,
    this.affected,
  });

  @override
  final String roomId;
  final String requestId;
  final int rowCount;
  final int? affected;
  final int elapsedMs;

  static DbResultDonePayload fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'db.result.done', const {
      'roomId',
      'requestId',
      'rowCount',
      'affected',
      'elapsedMs',
    });
    return DbResultDonePayload(
      roomId: r.protocolId('roomId'),
      requestId: r.protocolId('requestId'),
      rowCount: r.integer('rowCount'),
      affected: r.optionalInteger('affected'),
      elapsedMs: r.integer('elapsedMs'),
    );
  }
}

class QueryUnsupportedPayload extends RoomPayload {
  const QueryUnsupportedPayload({
    required this.roomId,
    required this.suggestions,
  });

  @override
  final String roomId;
  final List<String> suggestions;

  static QueryUnsupportedPayload fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'query.unsupported', const {'roomId', 'suggestions'});
    return QueryUnsupportedPayload(
      roomId: r.protocolId('roomId'),
      suggestions: List.unmodifiable(
        _strings(
          r,
          'suggestions',
          'query.unsupported',
          RoomLimits.maxSuggestions,
          1024,
        ),
      ),
    );
  }
}

class ApprovalKeyPendingPayload extends RoomPayload {
  const ApprovalKeyPendingPayload({
    required this.enrollmentId,
    required this.serverNonce,
    required this.fingerprint,
  });

  final String enrollmentId;

  /// 32 B (디코드한 값).
  final Uint8List serverNonce;

  /// `sha256:` + base64url(SHA-256(SPKI)).
  final String fingerprint;

  @override
  String? get roomId => null;

  static ApprovalKeyPendingPayload fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'approvalKey.pending', const {
      'enrollmentId',
      'serverNonce',
      'fingerprint',
    });
    final nonce = decodeB64Url32(r.string('serverNonce', maxBytes: 64));
    if (nonce == null) {
      throw const ProtocolException.invalid(
        'approvalKey.pending.serverNonce: must be 32 bytes base64url',
      );
    }
    return ApprovalKeyPendingPayload(
      enrollmentId: r.protocolId('enrollmentId'),
      serverNonce: nonce,
      fingerprint: r.matching(
        'fingerprint',
        sha256Base64UrlPattern,
        'sha256:<base64url>',
      ),
    );
  }
}

/// PC 가 이 기기의 승인 키 하나를 어떻게 갖고 있는지 (`approvalKey.status`, §10.3).
enum ServerKeyStatus {
  /// PC 에서 승인됨: 서명이 이 키로 검증된다.
  approved('approved'),

  /// 등록됨, PC 에서 코드 대조를 기다린다.
  pending('pending'),

  /// PC 에서 지웠다(그때 알림으로 온다).
  revoked('revoked'),

  /// PC 에 이 지문의 키가 없다(등록 안 함, 다른 키로 바뀜, 등록 만료, 이미 지움).
  none('none');

  const ServerKeyStatus(this.wire);
  final String wire;

  static final Map<String, ServerKeyStatus> byWire = {
    for (final s in values) s.wire: s,
  };
}

/// `approvalKey.status{fingerprint, status}`: `approvalKey.check` 의 답이거나, PC 가 이 기기의 키를
/// 승인·삭제했을 때의 알림. 이 기기 자신의 키에 대한 것뿐이다.
class ApprovalKeyStatusPayload extends RoomPayload {
  const ApprovalKeyStatusPayload({
    required this.fingerprint,
    required this.status,
  });

  /// `sha256:` + base64url(SHA-256(SPKI)).
  final String fingerprint;
  final ServerKeyStatus status;

  @override
  String? get roomId => null;

  static ApprovalKeyStatusPayload fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'approvalKey.status', const {'fingerprint', 'status'});
    return ApprovalKeyStatusPayload(
      fingerprint: r.matching(
        'fingerprint',
        sha256Base64UrlPattern,
        'sha256:<base64url>',
      ),
      status: _wireEnum(r, 'status', ServerKeyStatus.byWire),
    );
  }
}

class RoomDeletedPayload extends RoomPayload {
  const RoomDeletedPayload({required this.roomId});

  @override
  final String roomId;

  static RoomDeletedPayload fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'room.deleted', const {'roomId'});
    return RoomDeletedPayload(roomId: r.protocolId('roomId'));
  }
}

/// PC 에 등록된 접속 프로필 하나 (`profile.list.result` 항목, §10.5). 비밀·키·TLS·로그 경로는 없다.
class ProfileSummary {
  const ProfileSummary({
    required this.profileId,
    required this.name,
    required this.kind,
    required this.display,
    this.dialect,
    this.envLabel,
  });

  final String profileId;
  final String name;
  final RoomKind kind;

  /// DB 프로필의 방언(`mysql`/`mariadb`/`postgres`/`oracle`), SSH 는 null.
  final String? dialect;
  final EnvLabel? envLabel;

  /// `user@host:port`, DB 는 `/database`, 터널이 있으면 ` via <hop>`.
  final String display;

  static const Set<String> dialects = {
    'mysql',
    'mariadb',
    'postgres',
    'oracle',
  };

  static ProfileSummary fromJson(Map<String, Object?> m, String context) {
    final r = _strict(m, context, const {
      'profileId',
      'name',
      'kind',
      'dialect',
      'envLabel',
      'display',
    });
    final dialect = r.optionalString('dialect', maxBytes: 16);
    if (dialect != null && !dialects.contains(dialect)) {
      throw ProtocolException.invalid('$context.dialect: unsupported value');
    }
    final env = r.optionalString('envLabel', maxBytes: 16);
    final envLabel = env == null ? null : EnvLabel.byWire[env];
    if (env != null && envLabel == null) {
      throw ProtocolException.invalid('$context.envLabel: unsupported value');
    }
    return ProfileSummary(
      profileId: r.protocolId('profileId'),
      name: r.string('name', maxBytes: 256),
      kind: _wireEnum(r, 'kind', RoomKind.byWire),
      dialect: dialect,
      envLabel: envLabel,
      display: r.string('display', maxBytes: 1024),
    );
  }
}

/// `profile.list.result` (§10.5): 사용 중인 프로필만. [roomId] 는 없다.
class ProfileListResultPayload extends RoomPayload {
  const ProfileListResultPayload({required this.items});

  @override
  String? get roomId => null;
  final List<ProfileSummary> items;

  static const int maxItems = 256;

  static ProfileListResultPayload fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'profile.list.result', const {'items'});
    final raw = _objects(r, 'items', 'profile.list.result', maxItems);
    final items = <ProfileSummary>[
      for (var i = 0; i < raw.length; i++)
        ProfileSummary.fromJson(raw[i], 'profile.list.result.items[$i]'),
    ];
    if (items.map((i) => i.profileId).toSet().length != items.length) {
      throw const ProtocolException.invalid(
        'profile.list.result.items: duplicate profileId',
      );
    }
    return ProfileListResultPayload(items: List.unmodifiable(items));
  }
}

/// AI 방(§11)의 같은 이름 이벤트인가. `room.state` 는 `kind:"ai"`, `session.ended`·`stream.gap`
/// 은 `generation` 이 있을 때 AI 방 형식이다(SSH·DB 형식에는 그 필드가 없다). 형식 검사는 각
/// 디코더가 엄격하게 한다.
bool isAiRoomFrame(Envelope e) => switch (e.type) {
  MessageTypes.roomState => e.payload['kind'] == 'ai',
  MessageTypes.sessionEnded ||
  MessageTypes.streamGap => e.payload.containsKey('generation'),
  _ => false,
};

/// §10.5 type → payload 디코더. 목록에 없는 type 이거나 AI 방 형식([isAiRoomFrame])이면 null.
RoomPayload? decodeRoomPayload(Envelope e) {
  final p = e.payload;
  if (isAiRoomFrame(e)) return null;
  final RoomPayload? decoded = switch (e.type) {
    MessageTypes.roomState => RoomStateInfo.fromPayload(p),
    MessageTypes.connectionState => ConnectionStatePayload.fromPayload(p),
    MessageTypes.hostkeyPending => HostkeyPendingPayload.fromPayload(p),
    MessageTypes.secretRequest => SecretRequestPayload.fromPayload(p),
    MessageTypes.sessionExpiring => SessionExpiringPayload.fromPayload(p),
    MessageTypes.sessionEnded => SessionEndedPayload.fromPayload(p),
    MessageTypes.cwdUpdated => CwdUpdatedPayload.fromPayload(p),
    MessageTypes.commandPrepared => CommandPreparedPayload.fromPayload(p),
    MessageTypes.approvalChallenge => ApprovalChallenge.fromPayload(p),
    MessageTypes.commandState => CommandStatePayload.fromPayload(p),
    MessageTypes.outputChunk => OutputChunkPayload.fromPayload(p),
    MessageTypes.logBatch => LogBatchPayload.fromPayload(p),
    MessageTypes.streamGap => StreamGapPayload.fromPayload(p),
    MessageTypes.logState => LogStatePayload.fromPayload(p),
    MessageTypes.resultTruncated => ResultTruncatedPayload.fromPayload(p),
    MessageTypes.sftpList => SftpListPayload.fromPayload(p),
    MessageTypes.dbResultSchema => DbResultSchemaPayload.fromPayload(p),
    MessageTypes.dbResultRows => DbResultRowsPayload.fromPayload(p),
    MessageTypes.dbResultDone => DbResultDonePayload.fromPayload(p),
    MessageTypes.queryUnsupported => QueryUnsupportedPayload.fromPayload(p),
    MessageTypes.approvalKeyPending => ApprovalKeyPendingPayload.fromPayload(p),
    MessageTypes.approvalKeyStatus => ApprovalKeyStatusPayload.fromPayload(p),
    MessageTypes.roomDeleted => RoomDeletedPayload.fromPayload(p),
    MessageTypes.profileListResult => ProfileListResultPayload.fromPayload(p),
    _ => null,
  };
  // envelope 의 roomId 가 있으면 payload 와 같아야 한다 (§10.1).
  if (decoded != null &&
      e.roomId != null &&
      decoded.roomId != null &&
      e.roomId != decoded.roomId) {
    throw const ProtocolException.invalid(
      'envelope roomId differs from payload',
    );
  }
  // envelope 의 sessionId 도 payload 에 sessionId 가 있으면 같아야 한다.
  final payloadSession = switch (decoded) {
    ConnectionStatePayload(:final sessionId) ||
    SessionExpiringPayload(:final sessionId) ||
    SessionEndedPayload(:final sessionId) ||
    ApprovalChallenge(:final sessionId) => sessionId,
    _ => null,
  };
  if (e.sessionId != null &&
      payloadSession != null &&
      e.sessionId != payloadSession) {
    throw const ProtocolException.invalid(
      'envelope sessionId differs from payload',
    );
  }
  return decoded;
}

// ---------------------------------------------------------------- client -> server

enum InputMode {
  query('query'),
  direct('direct');

  const InputMode(this.wire);
  final String wire;
}

/// `@c` 판별 (Rust `route::direct_command` 와 같다). 첫 세 바이트가 정확히 `@`, `c`, 그리고
/// 공백(U+0020) 또는 줄바꿈(U+000A)일 때만 직접 명령이며 명령은 그 뒤 원문 그대로다.
String? directCommand(String text) {
  if (text.length < 3) return null;
  final a = text.codeUnitAt(0);
  final b = text.codeUnitAt(1);
  final c = text.codeUnitAt(2);
  if (a == 0x40 && b == 0x63 && (c == 0x20 || c == 0x0a)) {
    return text.substring(3);
  }
  return null;
}

InputMode inputModeOf(String text) =>
    directCommand(text) == null ? InputMode.query : InputMode.direct;

/// §10.2 명령 envelope. envelope `roomId` 는 항상 비운다 (payload 에만 넣는다).
abstract final class RoomCommands {
  static Envelope _cmd(String type, Map<String, Object?> payload) =>
      Envelope.command(type: type, payload: payload);

  static void _id(String what, String v) {
    if (!isProtocolId(v)) {
      throw ProtocolException.invalid('$what must be a protocol identifier');
    }
  }

  /// 폰은 PC 에 등록된 [profileId] 만 고른다. 대상·계정·포트 필드는 없다(§10.7).
  static Envelope create({
    required String profileId,
    required String name,
    bool strict = false,
  }) {
    _id('profileId', profileId);
    if (!isValidName(name) || utf8ByteLength(name) > 256) {
      throw const ProtocolException.invalid('room name is not allowed');
    }
    return _cmd(MessageTypes.roomCreate, {
      'profileId': profileId,
      'name': name,
      if (strict) 'strict': true,
    });
  }

  static Envelope _roomRef(String type, String roomId) {
    _id('roomId', roomId);
    return _cmd(type, {'roomId': roomId});
  }

  /// `profile.list {}` (§10.2): `room.create` 권한이 있는 기기만.
  static Envelope profileList() => _cmd(MessageTypes.profileList, const {});

  static Envelope delete(String roomId) =>
      _roomRef(MessageTypes.roomDelete, roomId);
  static Envelope attach(String roomId) =>
      _roomRef(MessageTypes.roomAttach, roomId);
  static Envelope disconnect(String roomId) =>
      _roomRef(MessageTypes.roomDisconnect, roomId);
  static Envelope connect(String roomId) =>
      _roomRef(MessageTypes.roomConnect, roomId);

  static Envelope _roomRequestRef(
    String type,
    String roomId,
    String? requestId,
  ) {
    _id('roomId', roomId);
    if (requestId != null) _id('requestId', requestId);
    return _cmd(type, {'roomId': roomId, 'requestId': ?requestId});
  }

  static Envelope cancel(String roomId, {String? requestId}) =>
      _roomRequestRef(MessageTypes.commandCancel, roomId, requestId);
  static Envelope logStop(String roomId, {String? requestId}) =>
      _roomRequestRef(MessageTypes.logStop, roomId, requestId);
  static Envelope keepalive(String roomId) =>
      _roomRequestRef(MessageTypes.sessionKeepalive, roomId, null);

  /// `mode` 는 [text] 에서 [directCommand] 로 정한다(Bridge 가 다시 판별해 다르면 거부한다).
  static Envelope input(String roomId, String text) {
    _id('roomId', roomId);
    final size = utf8ByteLength(text);
    if (size == 0 || size > RoomLimits.maxInputTextBytes) {
      throw const ProtocolException.invalid('input text must be 1 B..16 KiB');
    }
    final direct = directCommand(text);
    if (direct != null && direct.trim().isEmpty) {
      throw const ProtocolException.invalid('empty direct command');
    }
    return _cmd(MessageTypes.inputSubmit, {
      'roomId': roomId,
      'mode': inputModeOf(text).wire,
      'text': text,
    });
  }

  static Envelope approvalSign(String challengeId, List<int> signatureDer) {
    _id('challengeId', challengeId);
    if (signatureDer.isEmpty ||
        signatureDer.length > RoomLimits.maxSignatureDerBytes ||
        signatureDer[0] != 0x30) {
      throw const ProtocolException.invalid(
        'signature must be a DER ECDSA-Sig-Value',
      );
    }
    return _cmd(MessageTypes.approvalSign, {
      'challengeId': challengeId,
      'signature': base64.encode(signatureDer),
    });
  }

  static Envelope approvalKeyEnroll(
    List<int> spkiDer,
    List<int> popSignatureDer,
  ) {
    if (!isApprovalSpki(spkiDer)) {
      throw const ProtocolException.invalid(
        'approval key must be a 91-byte P-256 SPKI',
      );
    }
    if (popSignatureDer.isEmpty ||
        popSignatureDer.length > RoomLimits.maxSignatureDerBytes ||
        popSignatureDer[0] != 0x30) {
      throw const ProtocolException.invalid(
        'popSignature must be a DER ECDSA-Sig-Value',
      );
    }
    return _cmd(MessageTypes.approvalKeyEnroll, {
      'spkiDer': base64.encode(spkiDer),
      'popSignature': base64.encode(popSignatureDer),
    });
  }

  /// `approvalKey.check{fingerprint}`: PC 가 이 기기의 이 키를 승인했는지 묻는다(§10.3). 답은
  /// `approvalKey.status`.
  static Envelope approvalKeyCheck(String fingerprint) {
    if (!sha256Base64UrlPattern.hasMatch(fingerprint)) {
      throw const ProtocolException.invalid('fingerprint must be sha256:<base64url>');
    }
    return _cmd(MessageTypes.approvalKeyCheck, {'fingerprint': fingerprint});
  }
}

/// `secret.submit` 프레임 하나. 값은 이 함수 안에서만 프레임 문자열이 되고 어떤 객체에도
/// 남기지 않는다. 오류 메시지에 값을 넣지 않는다.
///
/// 한계: Dart `String` 은 불변이며 GC 가 옮기거나 남길 수 있어 0으로 지울 수 없다. 반환된
/// 프레임 문자열과 중간 map 도 같다 (`docs/design/mobile-approval-key-channel.md` §5).
abstract final class SecretSubmitFrame {
  static ({String frame, String clientRequestId}) encode({
    required String attemptId,
    required String field,
    required String value,
  }) {
    if (!isProtocolId(attemptId) || !SecretFieldNames.isKnown(field)) {
      throw const ProtocolException.invalid(
        'secret.submit: bad attempt or field',
      );
    }
    final size = utf8ByteLength(value);
    if (size == 0 || size > RoomLimits.maxSecretValueBytes) {
      throw const ProtocolException.invalid(
        'secret.submit: value must be 1 B..1 KiB',
      );
    }
    final e = Envelope.command(
      type: MessageTypes.secretSubmit,
      payload: {'attemptId': attemptId, 'field': field, 'value': value},
    );
    return (frame: e.encode(), clientRequestId: e.clientRequestId!);
  }
}
