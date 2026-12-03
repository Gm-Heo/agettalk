import 'package:agettalk/security/pairing_token_registry.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  late Duration elapsed;
  late PairingTokenRegistry registry;
  final wall = DateTime.utc(2030, 1, 1);

  PairingTokenRegistry make({int maxEntries = 4}) => PairingTokenRegistry(
    monotonic: () => elapsed,
    minHold: const Duration(minutes: 10),
    margin: const Duration(minutes: 2),
    maxEntries: maxEntries,
  );

  setUp(() {
    elapsed = Duration.zero;
    registry = make();
  });

  test('defaults: 10 minute floor, 2 minute margin, 64 entries', () {
    expect(PairingTokenRegistry.defaultMinHold, const Duration(minutes: 10));
    expect(PairingTokenRegistry.defaultMargin, const Duration(minutes: 2));
    expect(PairingTokenRegistry.defaultMaxEntries, 64);
  });

  test('a token is accepted once', () {
    final expires = wall.add(const Duration(minutes: 2));
    expect(registry.claim('a', expires, wall), TokenClaim.claimed);
    expect(registry.claim('a', expires, wall), TokenClaim.alreadyClaimed);
    expect(registry.claim('b', expires, wall), TokenClaim.claimed);
    expect(registry.length, 2);
  });

  test('an expiry in the past or very near still blocks for the floor', () {
    registry.claim('past', wall.subtract(const Duration(days: 1)), wall);
    registry.claim('near', wall.add(const Duration(seconds: 1)), wall);
    elapsed = const Duration(minutes: 10) - const Duration(seconds: 1);
    expect(
      registry.claim('past', wall, wall),
      TokenClaim.alreadyClaimed,
    );
    expect(
      registry.claim('near', wall, wall),
      TokenClaim.alreadyClaimed,
    );
    elapsed = const Duration(minutes: 10);
    expect(registry.claim('past', wall, wall), TokenClaim.claimed);
    expect(registry.claim('near', wall, wall), TokenClaim.claimed);
  });

  test('a later expiry blocks until the expiry plus the margin', () {
    final expires = wall.add(const Duration(hours: 1));
    registry.claim('late', expires, wall);
    elapsed = const Duration(hours: 1, minutes: 2) - const Duration(seconds: 1);
    expect(registry.claim('late', expires, wall), TokenClaim.alreadyClaimed);
    elapsed = const Duration(hours: 1, minutes: 2);
    expect(registry.claim('late', expires, wall), TokenClaim.claimed);
  });

  test('the wall clock after the claim does not change the block', () {
    // 시간은 단조 시계로만 잰다. claim 에 넘기는 벽시계는 남은 시간을 계산할 때만 쓴다.
    final expires = wall.add(const Duration(minutes: 1));
    registry.claim('a', expires, wall);
    elapsed = const Duration(minutes: 5);
    expect(
      registry.claim('a', expires, wall.add(const Duration(days: 365))),
      TokenClaim.alreadyClaimed,
    );
  });

  test('a full list refuses new tokens and never drops a blocked one', () {
    final expires = wall.add(const Duration(minutes: 2));
    for (final t in ['a', 'b', 'c', 'd']) {
      expect(registry.claim(t, expires, wall), TokenClaim.claimed);
    }
    for (var i = 0; i < 3; i++) {
      expect(registry.claim('e$i', expires, wall), TokenClaim.full);
    }
    expect(registry.length, 4);
    for (final t in ['a', 'b', 'c', 'd']) {
      expect(registry.claim(t, expires, wall), TokenClaim.alreadyClaimed);
    }
    // 오래된 항목이 끝나면 다시 받는다.
    elapsed = const Duration(minutes: 12);
    expect(registry.claim('e0', expires, wall), TokenClaim.claimed);
    expect(registry.length, 1);
  });

  test('a far-away expiry cannot overflow the time arithmetic', () {
    final far = DateTime.utc(9999, 12, 31);
    expect(registry.claim('a', far, wall), TokenClaim.claimed);
    elapsed = const Duration(days: 36000);
    expect(registry.claim('a', far, wall), TokenClaim.alreadyClaimed);
  });

  test('release gives a token back', () {
    final expires = wall.add(const Duration(minutes: 2));
    registry.claim('a', expires, wall);
    registry.release('a');
    expect(registry.length, 0);
    expect(registry.claim('a', expires, wall), TokenClaim.claimed);
  });

  test('the process-wide list is one object', () {
    expect(PairingTokenRegistry.shared, same(PairingTokenRegistry.shared));
  });
}
