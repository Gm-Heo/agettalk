/// `exec.profile.list.result` → AI 방 만들기 화면의 프로필 선택지 ([AiProfileLoader]).
///
/// 방 목록 화면(`RoomListScreen`)이 AI 만들기 화면에 이렇게 넘긴다:
///
/// ```dart
/// AiRoomCreateScreen(
///   repo: repo,
///   loadProfiles: execProfileLoader((r) => r.listExecProfiles()),
/// )
/// ```
///
/// `listExecProfiles` 는 `hello` 에 `ai.v1` 이 없거나 답이 `proto.not_implemented` 이면 `null`
/// (목록을 받을 수 없음), 그 밖의 오류는 예외로 끝난다(화면이 "받지 못했습니다"로 보인다).
library;

import '../../protocol/ai_exec_profiles.dart';
import '../../session/room_repository.dart';
import '../widgets/safe_cli_text.dart';
import 'ai_room_create_screen.dart';

/// 작업 폴더 보조 설명: Bridge 는 폴더 경로를 보내지 않으므로(번호와 선택적 이름뿐) 모든 번호에
/// 같은 설명을 붙인다. 제목은 서버가 준 `label`, 없으면 "폴더 N" 이다.
const String aiCwdSlotCaption = 'PC에 등록된 작업 폴더';

/// 서버가 준 폴더 이름을 한 줄 표시용으로 정제한다. 숨은 문자·줄바꿈을 빼고 64자로 자르며, 비면 null.
String? aiCwdTitleFrom(String? label) {
  if (label == null) return null;
  final t = serverToken(label, maxChars: AiExecProfileLimits.maxCwdLabelBytes).trim();
  return t.isEmpty ? null : t;
}

/// 고를 수 있는(`approved`) 프로필만, 받은 순서대로. 재승인이 필요한 프로필은 PC 에서 승인할
/// 때까지 고를 수 없으므로 뺀다. 서버가 목록을 잘랐으면(`truncated`) 그 표시를 함께 넘긴다.
AiProfileChoices aiProfileChoicesFrom(AiExecProfileList list) => AiProfileChoices([
  for (final p in list.items)
    if (p.usable)
      AiProfileChoice(
        profileId: p.profileId,
        name: p.name,
        cwdLabels: List.filled(p.cwdCount, aiCwdSlotCaption),
        cwdCount: p.cwdCount,
        cwdTitles: [for (final l in p.cwdLabels) aiCwdTitleFrom(l)],
        shell: p.shell,
      ),
], truncated: list.truncated);

/// 개발용 가짜 Bridge 는 [defaultAiProfiles], 실제 Bridge 는 [fetch] 의 목록. [fetch] 가 `null`
/// 이면 이 Bridge 에서 목록을 받을 수 없다는 뜻이다.
AiProfileLoader execProfileLoader(
  Future<AiExecProfileList?> Function(RoomRepository repo) fetch,
) => (repo) async {
  if (repo.isDevFake) return defaultAiProfiles(repo);
  final list = await fetch(repo);
  return list == null ? null : aiProfileChoicesFrom(list);
};
