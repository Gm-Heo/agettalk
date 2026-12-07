/// `exec.profile.list.result` → AI 방 만들기 화면의 프로필 선택지 ([AiProfileLoader]).
///
/// 아직 [RoomRepository] 에 `exec.profile.list` 를 보내고 답을 기다리는 메서드가 없다(`lib/session`
/// 수정 중). 그 메서드가 생기면 화면에 이렇게 넘긴다:
///
/// ```dart
/// AiRoomCreateScreen(
///   repo: repo,
///   loadProfiles: execProfileLoader((r) => r.listExecProfiles()),
/// )
/// ```
///
/// `listExecProfiles` 는 `hello` 에 `ai.v1` 이 없거나 답이 `proto.not_implemented` 이면 `null`
/// (목록을 받을 수 없음), 그 밖의 오류는 예외로 끝내면 된다(화면이 "받지 못했습니다"로 보인다).
library;

import '../../protocol/ai_exec_profiles.dart';
import '../../session/room_repository.dart';
import 'ai_room_create_screen.dart';

/// 작업 폴더 표시 이름: Bridge 는 폴더 경로·이름을 보내지 않으므로(번호만) 모든 번호에 같은
/// 설명을 붙인다. 화면의 제목이 "폴더 N" 이다.
const String aiCwdSlotCaption = 'PC에 등록된 작업 폴더';

/// 고를 수 있는(`approved`) 프로필만, 받은 순서대로. 재승인이 필요한 프로필은 PC 에서 승인할
/// 때까지 고를 수 없으므로 뺀다.
List<AiProfileChoice> aiProfileChoicesFrom(AiExecProfileList list) => [
  for (final p in list.items)
    if (p.usable)
      AiProfileChoice(
        profileId: p.profileId,
        name: p.name,
        cwdLabels: List.filled(p.cwdCount, aiCwdSlotCaption),
        shell: p.shell,
      ),
];

/// 개발용 가짜 Bridge 는 [defaultAiProfiles], 실제 Bridge 는 [fetch] 의 목록. [fetch] 가 `null`
/// 이면 이 Bridge 에서 목록을 받을 수 없다는 뜻이다.
AiProfileLoader execProfileLoader(
  Future<AiExecProfileList?> Function(RoomRepository repo) fetch,
) => (repo) async {
  if (repo.isDevFake) return defaultAiProfiles(repo);
  final list = await fetch(repo);
  return list == null ? null : aiProfileChoicesFrom(list);
};
