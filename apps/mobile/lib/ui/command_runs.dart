/// 명령 카드에 쓰는 "보낸 시각·실행 당시 cwd·끝난 시각" (S6b 화면 전용, 메모리에만).
///
/// 입력은 화면만 보내므로([submitTracked]) 보낸 시점의 cwd·대상을 정확히 남길 수 있다. 끝난
/// 시각은 저장소가 이벤트마다 동기로 부르는 listener 가 처음 끝난 것으로 보인 순간에 찍는다.
/// 저장소 모델([CommandEntry])은 바꾸지 않는다.
library;

import '../session/room_models.dart';
import '../session/room_repository.dart';

class CommandRun {
  CommandRun({
    required this.sentAt,
    required this.target,
    required this.cwd,
    required this.cwdVerified,
  });

  /// 저장소 단조 시계 기준.
  final Duration sentAt;
  Duration? finishedAt;
  final String target;

  /// 보낸 순간의 관리 cwd (SSH). 검증되지 않았으면 [cwdVerified] 가 false.
  final String? cwd;
  final bool cwdVerified;

  Duration elapsed(Duration now) => (finishedAt ?? now) - sentAt;
}

final Expando<CommandRun> _runs = Expando('commandRun');
final Expando<_Stamper> _stampers = Expando('commandRunStamper');

CommandRun? commandRunOf(CommandEntry e) => _runs[e];

/// [RoomRepository.submitInput] 을 부르고 실행 정보를 남긴다. 예외는 그대로 던진다.
CommandEntry submitTracked(RoomRepository repo, String roomId, String text) {
  final r = repo.room(roomId);
  final now = repo.monotonicNow();
  final e = repo.submitInput(roomId, text);
  _runs[e] = CommandRun(
    sentAt: now,
    target: r?.info.target ?? '',
    cwd: r?.cwd,
    cwdVerified: r?.cwdVerified ?? false,
  );
  _stampers[repo] ??= _Stamper(repo);
  return e;
}

class _Stamper {
  _Stamper(this.repo) {
    repo.addListener(_stamp);
  }

  final RoomRepository repo;

  void _stamp() {
    Duration? now;
    for (final r in repo.rooms) {
      for (final e in r.timeline) {
        if (e is! CommandEntry || !e.isFinished) continue;
        final run = _runs[e];
        if (run != null && run.finishedAt == null) {
          run.finishedAt = now ??= repo.monotonicNow();
        }
      }
    }
  }
}
