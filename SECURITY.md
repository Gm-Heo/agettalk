# 보안 정책

**English summary.** Please report vulnerabilities privately through GitHub's private vulnerability reporting
(Security tab, "Report a vulnerability" / Security Advisories) at https://github.com/Gm-Heo/agettalk/security/advisories/new.
Do not open public issues or pull requests for security problems, and never post secrets. No version has been released yet,
so there is no supported release; only the default branch is considered. The project is pre-release and has not had an
independent security review.

## 취약점 제보 방법

**공개 이슈, PR, 토론에 올리지 마세요.** 아래 비공개 경로를 사용합니다.

1. <https://github.com/Gm-Heo/agettalk/security/advisories/new> 로 이동합니다(저장소의 Security 탭, "Report a
   vulnerability").
2. 영향, 재현 절차, 영향받는 버전/커밋, 가능하면 완화 방법을 적습니다.
3. 실제 비밀번호, 개인키, 토큰, 개인 정보는 첨부하지 마세요. 필요하면 시험용 값을 쓰고 가린 로그를 첨부합니다.

이 경로를 쓸 수 없으면 이슈로 "비공개 연락 방법을 알려 주세요"라고만 남기세요(취약점 내용은 쓰지 않습니다).
이 프로젝트는 자원봉사로 유지되며 응답 시간을 보장하지 못합니다. 확인되면 수정 후 공개 시점을 함께 조율합니다.

## 지원 버전

아직 출시된 버전이 없습니다(`0.1.0` 준비 중). 지원 대상은 기본 브랜치의 최신 커밋뿐입니다. 릴리스가 생기면 이 표를
갱신합니다.

| 버전 | 지원 |
|---|---|
| 기본 브랜치 | 예(출시 전) |
| 릴리스 | 없음 |

## 범위

**범위에 포함**

- 인증 우회, 무권한 원격 실행, 기기 폐기 우회, 페어링 우회(SAS, 토큰, pin)
- TLS/mTLS 설정 오류, 인증서 검증 우회, 재전송 공격
- 파일 경로 탈출, 위조된 업데이트 실행
- 저장소 암호화·키 보관 우회, 비밀 값의 로그·디스크 유출
- SSH/DB 방의 인가 우회, 확인 없는 직접 명령 실행, 자격증명 노출
- 모바일 앱의 키 보관·생체 인증 우회, 화면 노출
- `third_party/` 패치의 결함

**범위에서 제외**

- 이미 PC나 폰을 완전히 장악한 공격자(루트/관리자, 악성 기기)가 필요한 공격([위협 모델](docs/security/THREAT_MODEL.md)의 비범위 참고)
- 사용자가 실행한 AI 에이전트 CLI 자체의 취약점, 외부 AI 서비스의 자격증명 문제
- 서비스 거부 중 단순한 자원 소모(상한이 없다는 구체적 결함은 포함)
- 지원하지 않는 플랫폼에서의 동작(현재 Bridge는 Windows만 시작)
- 공식 홈페이지(별도 저장소에서 관리)의 정적 문구 오탈자(일반 이슈로 등록)

## 알려진 한계

이 프로젝트는 **출시 전이며 독립적인 보안 검토를 받지 않았습니다.** 실제 데이터와 운영 환경에 쓰지 마세요. 검증 범위와
미검증 항목은 [SECURITY_TEST_RESULTS](docs/security/SECURITY_TEST_RESULTS.md)와
[README](README.md#platform-status)에 있습니다.

## 관련 문서

- [위협 모델](docs/security/THREAT_MODEL.md)
- [보안 요구사항과 시험 매핑](docs/security/SECURITY_REQUIREMENTS.md)
- [복구와 기기 관리](docs/RECOVERY.md)
