## 변경 내용 / Summary

<!-- 무엇을 왜 바꿨는지. 요청하지 않은 리팩터링은 섞지 않습니다. -->

## 관련 이슈

## 검증 / Verification

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test` (변경한 부분)
- [ ] `flutter analyze` / `flutter test` / Gradle 단위 시험 (모바일을 바꾼 경우)
- [ ] `npm run typecheck` / `npm run build` (홈페이지를 바꾼 경우)
- 실행하지 못한 항목과 이유:

## 보안 체크리스트 / Security checklist

- [ ] 비밀 값(비밀번호, 토큰, 키, SQL/명령, 터미널 출력)을 로그, 오류, `Debug`, 패닉 메시지에 남기지 않는다
- [ ] 입력을 엄격하게 디코딩한다(알 수 없는 필드, 길이, 범위, UTF-8 거부)
- [ ] 실패하면 닫는다(fail-closed). 약한 방식이나 평문으로 조용히 되돌리지 않는다
- [ ] 새 의존성이 없다 (있다면 사전에 논의한 이슈 링크: )
- [ ] `third_party/`를 바꿨다면 `AGETTALK_PATCHES.md`에 기록했다
- [ ] 보안 관련 변경은 보호 코드를 일부러 깼을 때 시험이 실패하는 것을 확인했다(deliberate-break). 결과:
- [ ] 프로토콜을 바꿨다면 `docs/PROTOCOL.md`, Rust, Dart를 함께 고쳤다
- [ ] 키, 인증서, 서명 파일, 개인 정보(이름, 이메일, 로컬 경로)를 포함하지 않는다
- [ ] 검증하지 않은 것을 검증했다고 쓰지 않았다

## 문서 / Docs

- [ ] 관련 문서(`docs/`, ADR, 위협 모델, `CHANGELOG.md`)를 갱신했다 (해당 없으면 비워 둠)
