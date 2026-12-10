/// AI CLI 방 실행 프로필 목록 (PROTOCOL.md §11.2·§11.3 `exec.profile.list`, `ai.v1`). Rust
/// `bridge-rooms::wire::ExecProfileListResult` 와 같은 계약.
///
/// - 요청은 `exec.profile.list {}` (필드 없음, envelope `roomId` 없음). 기기 권한 `room.create`.
/// - 답에는 **경로가 없다**: 작업 폴더는 번호(`cwdSlots[].index`)만 오고, 실행 파일·인자·환경·
///   해시도 오지 않는다. 휴대폰은 그 번호를 `room.create{cwdIndex}` 로 돌려보낼 뿐이다.
/// - 알 수 없는 필드·빠진 필드·`null`·목록 밖의 값은 `proto.invalid`, 상한을 넘으면
///   `proto.too_large` 다([StrictJsonReader]). 예외(표시용 단체방 메타데이터, 새 daemon 과의 차이):
///   형식이 맞지만 모르는 `adapterKind` 는 `unknown`(generic 아이콘), 예약어 `handle` 은
///   [AiExecProfile.reservedHandle](초대 불가로 보임)로 받는다.
/// - `name` 은 원격 텍스트(PC 소유자가 정한 이름)이며 해석하지 않는다.
///
/// 연결: `MessageTypes` 에 두 type 이 있고, `IncomingEvent` 가 [AiExecProfileTypes.result] 를
/// [AiExecProfileList.fromPayload] 로 풀고, `RoomRepository.listExecProfiles` 가 `profile.list` 처럼
/// clientRequestId 로 답을 기다린다.
library;

import 'ai_talk.dart' show TalkAdapterKind;
import 'ai_talk_routing.dart' show isValidHandle, reservedHandles;
import 'json_guard.dart';
import 'name_rules.dart';
import 'protocol_exception.dart';

abstract final class AiExecProfileTypes {
  /// 클라이언트 → 서버. payload 는 [AiExecProfileList.requestPayload].
  static const String list = 'exec.profile.list';

  /// 서버 → 클라이언트 (요청 기기에만, `sequence: null`).
  static const String result = 'exec.profile.list.result';
}

/// Rust 값과 같은 상한.
abstract final class AiExecProfileLimits {
  /// `MAX_EXEC_PROFILE_LIST_ITEMS`.
  static const int maxItems = 128;

  /// `MAX_CWD_CHOICES` (작업 폴더 번호 0..15).
  static const int maxCwdSlots = 16;

  /// 이름 규칙(PROTOCOL §9) 256 B.
  static const int maxNameBytes = 256;

  /// 작업 폴더 항목의 선택 필드 `label` 최대 바이트.
  static const int maxCwdLabelBytes = 64;
}

/// `state`: 사용할 수 있음 / PC 재승인 필요(`room.create` 는 `profile.reapproval_required`).
enum AiExecProfileState {
  approved('approved'),
  needsReapproval('needs_reapproval');

  const AiExecProfileState(this.wire);
  final String wire;
  static final Map<String, AiExecProfileState> byWire = {
    for (final v in values) v.wire: v,
  };
}

/// `readiness`: 사용자가 "시작 확인"을 눌러야 하는가, 첫 출력으로 준비되는가.
enum AiExecReadiness {
  userConfirm('user_confirm'),
  firstOutput('first_output');

  const AiExecReadiness(this.wire);
  final String wire;
  static final Map<String, AiExecReadiness> byWire = {
    for (final v in values) v.wire: v,
  };
}

/// 실행 프로필 하나.
class AiExecProfile {
  const AiExecProfile({
    required this.profileId,
    required this.name,
    required this.state,
    required this.shell,
    required this.partialCheck,
    required this.signAllow,
    required this.detectors,
    required this.readiness,
    required this.resume,
    required this.cwdCount,
    this.cwdLabels = const [],
    this.profileDigest,
    this.handle,
    this.reservedHandle,
    this.adapterKind = TalkAdapterKind.generic,
  });

  /// AI 단체방(§12)의 `@handle` (설계 §1.2). PC 에서만 정한다. 없으면 단체방에 초대할 수 없다.
  final String? handle;

  /// PC 가 정한 handle 이 이 앱의 예약어(`all`·`owner`·`schedule`·`system`·`bridge`)다. 형식은 맞지만
  /// 쓸 수 없으므로 [handle] 은 null 이고(초대 불가), 목록에는 "쓸 수 없는 @이름"으로 보인다. 예약어
  /// 목록은 daemon 보다 새로울 수 있어 연결을 닫지 않는다.
  final String? reservedHandle;

  /// 표시(아이콘)에만 쓴다. 없으면 `generic`, 형식은 맞지만 모르는 값(새 daemon)은
  /// [TalkAdapterKind.unknown](generic 아이콘).
  final TalkAdapterKind adapterKind;

  /// 단체방에 초대할 수 있다: 승인됐고 쓸 수 있는 handle 이 있다.
  bool get invitable => usable && handle != null;

  final String profileId;

  /// PC 소유자가 정한 표시 이름(원격 텍스트).
  final String name;
  final AiExecProfileState state;

  /// 셸 프로필(고위험): 보낸 글이 명령으로 실행된다.
  final bool shell;

  /// "부분 확인": 인터프리터의 진입 파일만 확인한다.
  final bool partialCheck;

  /// 허용 답에 `ai.approve` 서명이 필요하다.
  final bool signAllow;

  /// 입력 요청 감지기가 켜져 있다(`basic`).
  final bool detectors;
  final AiExecReadiness readiness;

  /// `room.start{resume:true}` ("이어서 시작") 가 가능하다.
  final bool resume;

  /// 작업 폴더 개수. 번호는 `0 ..< cwdCount` 이다(경로·이름은 오지 않는다).
  final int cwdCount;

  /// 작업 폴더 번호마다의 표시 이름(원격 텍스트, 선택 필드 `label`). 길이는 [cwdCount], 없으면 null.
  final List<String?> cwdLabels;

  /// `sha256:` + hex. `approved` 이고 이 기기에 `room.approve` 가 있을 때만 온다.
  /// `ai.approve` challenge 의 `profileDigest` 와 같다.
  final String? profileDigest;

  bool get usable => state == AiExecProfileState.approved;

  static const Set<String> _fields = {
    'profileId',
    'name',
    'state',
    'shell',
    'access',
    'partialCheck',
    'signAllow',
    'detectors',
    'readiness',
    'resume',
    'cwdSlots',
    'profileDigest',
    'handle',
    'adapterKind',
  };

  static AiExecProfile fromJson(Map<String, Object?> m, String ctx) {
    final r = StrictJsonReader(m, ctx, _fields, allowNull: false);
    final name = r.string('name', maxBytes: AiExecProfileLimits.maxNameBytes);
    if (!isValidName(name)) {
      throw ProtocolException.invalid('$ctx.name: invalid name');
    }
    // ADR-0003: 표시는 "작업 폴더 지정: 격리 아님" 하나뿐이다.
    r.oneOf('access', const {'workdir'});
    final state = AiExecProfileState
        .byWire[r.oneOf('state', AiExecProfileState.byWire.keys.toSet())]!;
    final slots = r.list(
      'cwdSlots',
      maxLength: AiExecProfileLimits.maxCwdSlots,
    );
    // 0개도 된다: 단체방 에이전트는 AI 루트 폴더(또는 그 아래 프로젝트)에서 돌므로 새 프로필에는
    // 작업 폴더가 없다(2026-12-10). 그런 프로필로는 1:1 방을 만들 수 없을 뿐이다.
    final labels = <String?>[];
    for (var i = 0; i < slots.length; i++) {
      final s = slots[i];
      final sctx = '$ctx.cwdSlots[$i]';
      if (s is! Map<String, Object?>) {
        throw ProtocolException.invalid('$sctx: must be an object');
      }
      // 번호와 선택적 `label` 만. 경로 필드는 알 수 없는 필드로 거부된다.
      final sr = StrictJsonReader(s, sctx, const {
        'index',
        'label',
      }, allowNull: false);
      sr.integer('index', min: i, max: i);
      labels.add(
        sr.has('label')
            ? sr.string('label', maxBytes: AiExecProfileLimits.maxCwdLabelBytes)
            : null,
      );
    }
    final digest = r.has('profileDigest')
        ? r.matching('profileDigest', actionDigestPattern, 'sha256:<64 hex>')
        : null;
    if (digest != null && state != AiExecProfileState.approved) {
      throw ProtocolException.invalid('$ctx.profileDigest: only when approved');
    }
    // 단체방 메타데이터(§12, 선택 필드). 규칙은 Rust `talk::AgentHandle`·`AdapterKind` 와 같다.
    // 예약어 handle 은 형식이 맞으므로 "쓸 수 없는 handle" 로 받는다(연결·목록을 버리지 않는다). 형식이
    // 틀린 handle 은 그대로 `proto.invalid`.
    var handle = r.has('handle') ? r.string('handle', maxBytes: 32) : null;
    String? reserved;
    if (handle != null && reservedHandles.contains(handle)) {
      reserved = handle;
      handle = null;
    } else if (handle != null && !isValidHandle(handle)) {
      throw ProtocolException.invalid('$ctx.handle: bad handle');
    }
    final adapter = r.has('adapterKind')
        ? (TalkAdapterKind.byWire[r.matching(
                'adapterKind',
                _adapterToken,
                'an adapter token',
              )] ??
              TalkAdapterKind.unknown)
        : TalkAdapterKind.generic;
    return AiExecProfile(
      profileId: r.protocolId('profileId'),
      name: name,
      state: state,
      shell: r.boolean('shell'),
      partialCheck: r.boolean('partialCheck'),
      signAllow: r.boolean('signAllow'),
      detectors: r.oneOf('detectors', const {'off', 'basic'}) == 'basic',
      readiness: AiExecReadiness
          .byWire[r.oneOf('readiness', AiExecReadiness.byWire.keys.toSet())]!,
      resume: r.boolean('resume'),
      cwdCount: slots.length,
      cwdLabels: List.unmodifiable(labels),
      profileDigest: digest,
      handle: handle,
      reservedHandle: reserved,
      adapterKind: adapter,
    );
  }

  /// `adapterKind` 의 형식(소문자 낱말). 목록 밖이어도 형식이 맞으면 [TalkAdapterKind.unknown].
  static final RegExp _adapterToken = RegExp(r'^[a-z][a-z0-9_.-]{0,31}$');

  /// 이름(원격 텍스트)을 보여 주지 않는다.
  @override
  String toString() => 'AiExecProfile($profileId, ${state.wire})';
}

/// `exec.profile.list.result`.
class AiExecProfileList {
  const AiExecProfileList({required this.items, required this.truncated});

  final List<AiExecProfile> items;

  /// Bridge 의 상한으로 일부 프로필이 빠졌다.
  final bool truncated;

  /// `exec.profile.list` 의 payload: 필드가 없다.
  static const Map<String, Object?> requestPayload = {};

  static AiExecProfileList fromPayload(Map<String, Object?> p) {
    const ctx = 'exec.profile.list.result';
    final r = StrictJsonReader(p, ctx, const {
      'v',
      'items',
      'truncated',
    }, allowNull: false);
    r.exactInteger('v', 1);
    final raw = r.list('items', maxLength: AiExecProfileLimits.maxItems);
    final items = <AiExecProfile>[];
    for (var i = 0; i < raw.length; i++) {
      final m = raw[i];
      if (m is! Map<String, Object?>) {
        throw ProtocolException.invalid('$ctx.items[$i]: must be an object');
      }
      items.add(AiExecProfile.fromJson(m, '$ctx.items[$i]'));
    }
    if (items.map((x) => x.profileId).toSet().length != items.length) {
      throw const ProtocolException.invalid('$ctx.items: duplicate profileId');
    }
    return AiExecProfileList(
      items: List.unmodifiable(items),
      truncated: r.boolean('truncated'),
    );
  }

  @override
  String toString() =>
      'AiExecProfileList(${items.length}${truncated ? ', truncated' : ''})';
}
