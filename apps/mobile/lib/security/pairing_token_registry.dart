import 'dart:convert';

import 'package:crypto/crypto.dart';
import 'package:flutter/foundation.dart' show visibleForTesting;

enum TokenClaim {
  /// 이 토큰으로 시도할 수 있다. 시도가 끝나도 보류 시간 동안은 다시 받지 않는다.
  claimed,

  /// 이미 시도했거나 지금 시도 중인 토큰이다.
  alreadyClaimed,

  /// 목록이 가득 차서 새 토큰을 받지 않는다. 오래된 항목이 끝나면 다시 받는다.
  full,
}

final Stopwatch _processClock = Stopwatch()..start();

Duration _processElapsed() => _processClock.elapsed;

/// 페어링 토큰 하나당 시도를 한 번만 허용하는 목록 (PROTOCOL.md §2, ADR-0006).
///
/// 진짜 PC 의 세션과 코드는 최대 120초 동안 같다. 가짜 Bridge 가 바꿔치기한 QR 하나로 폰이 여러 번
/// 시도하면 시도마다 코드가 우연히 맞을 확률(약 10^-6)이 다시 생긴다. 그래서 토큰마다 한 번만 받는다.
///
/// - 메모리에는 SHA-256(token) 만 둔다. 토큰 원문은 두지 않는다. 디스크에도 아무것도 쓰지 않으므로
///   **앱을 다시 시작하면 목록이 지워진다**. 같은 QR 로는 다시 시도할 수 있게 된다.
/// - 항목은 `max(minHold, QR 만료까지 남은 시간 + margin)` 동안 유지한다. `expiresAt` 는 공격자가
///   정하므로 과거 값으로 보류 시간을 줄일 수 없게 [minHold] 가 바닥이다. 시간은 단조 시계로
///   잰다. 기기의 벽시계를 바꿔도 줄지 않는다.
/// - 항목 수는 [maxEntries] 로 막는다. 가득 차면 새 토큰을 거절하며, 아직 막고 있는 항목은 지우지
///   않는다. 한 QR 이 차지하는 칸은 하나뿐이어서 QR 하나로 정상 페어링을 오래 막을 수는 없다.
///
/// 한계: 공격자가 QR 마다 토큰을 바꾸면 이 목록은 시도 횟수를 제한하지 못한다. 같은 QR 의 재사용만
/// 막는다. 그 경우는 사용자가 QR 과 PC 화면을 직접 대조하는 것에 의존한다.
class PairingTokenRegistry {
  PairingTokenRegistry({
    Duration Function()? monotonic,
    this.minHold = defaultMinHold,
    this.margin = defaultMargin,
    this.maxEntries = defaultMaxEntries,
  }) : _monotonic = monotonic ?? _processElapsed;

  /// 앱 프로세스 전체가 공유한다. 화면을 나가거나 [PairingFlow] 를 새로 만들어도 유지된다.
  static final PairingTokenRegistry shared = PairingTokenRegistry();

  /// PAIRING_TTL(120초)의 5배 남짓. 기기 시계 오차와 늦은 응답을 충분히 덮는다.
  static const Duration defaultMinHold = Duration(minutes: 10);

  /// QR 만료 뒤에 더 막는 시간.
  static const Duration defaultMargin = Duration(minutes: 2);

  /// 항목 하나는 64자 문자열과 시각 하나다. 64개는 수 KiB 이며, 정상 사용에서 10분 안에
  /// 64번 페어링을 시작할 일은 없다.
  static const int defaultMaxEntries = 64;

  /// 시간 계산이 넘치지 않게 하는 상한 (100년). 현실의 만료 시각은 이보다 훨씬 가깝다.
  static const Duration _overflowGuard = Duration(days: 36500);

  final Duration minHold;
  final Duration margin;
  final int maxEntries;
  final Duration Function() _monotonic;

  /// SHA-256(token) 의 16진수 → 이 시각(단조 시계)까지 막는다.
  final Map<String, Duration> _blockedUntil = {};

  static String _key(String token) =>
      sha256.convert(utf8.encode(token)).toString();

  /// 동기로 실행된다. 호출한 뒤에 await 가 끼어들 수 없으므로 동시에 시작한 두 시도 중 하나만 받는다.
  TokenClaim claim(String token, DateTime expiresAt, DateTime now) {
    final at = _monotonic();
    _blockedUntil.removeWhere((_, until) => until <= at);
    final key = _key(token);
    if (_blockedUntil.containsKey(key)) return TokenClaim.alreadyClaimed;
    if (_blockedUntil.length >= maxEntries) return TokenClaim.full;
    var hold = expiresAt.difference(now) + margin;
    if (hold < minHold) hold = minHold;
    if (hold > _overflowGuard) hold = _overflowGuard;
    _blockedUntil[key] = at + hold;
    return TokenClaim.claimed;
  }

  /// 토큰을 서버로 보내기 전에 시도가 실패했을 때만 쓴다. 서버가 아무것도 받지 못했으므로 코드를
  /// 맞출 기회가 생기지 않았다.
  void release(String token) => _blockedUntil.remove(_key(token));

  @visibleForTesting
  int get length => _blockedUntil.length;

  @visibleForTesting
  void clear() => _blockedUntil.clear();
}
