# 출시 체크리스트 (G5)

모든 항목에 증거(테스트 로그·서명 확인 출력) 링크가 있어야 체크한다. 실행하지 않은 플랫폼은 통과로 적지 않는다.

## 차단 조건 (하나라도 해당 시 공개 릴리스 금지)
- [ ] 인증 우회, 무권한 원격 실행, 기기 폐기 우회, 경로 탈출, 위조 업데이트 실행 — 알려진 미해결 없음
- [ ] SECURITY_REQUIREMENTS의 모든 MUST 항목 테스트 통과
- [ ] 위협 모델 + 인증/인가/업데이트 경로 **독립 보안 검토** 완료
- [ ] DB 암호화(ADR-0004) 구현·검증
- [ ] `cargo audit`, `cargo deny`, `npm audit`(홈페이지), `flutter pub outdated` 검토 — 미해결 중대 취약점 없음
- [ ] 비밀정보 스캔(gitleaks 등) 통과, 배포 개인키 저장소 부재 확인

## 빌드 산출물
- [ ] 배포 파일은 전용 출시 빌드로 새로 만든다. `cargo test` 이후 `target`에 남은 파일은 `test-hooks`가 포함되었을 수 있으므로 **배포하지 않는다.**
- [ ] `cargo tree -p bridge-daemon -e normal,build,features` 출력에 `test-hooks`가 없음을 확인하고, 만든 파일을 바로 복사해 SHA-256을 기록
- [ ] 같은 해시의 파일로 Kotlin 연동 테스트를 실행하고 9개 모두 실행·통과했는지 확인 (건너뛴 테스트는 통과가 아님)
- [ ] G4 외부 접속 시험은 다른 로컬 사용자가 수정할 수 없는 폴더의 실행 파일로 수행

## 플랫폼 (각각 실제 실행 검증)
| 플랫폼 | 빌드 | 설치 | 서명 | 보안 테스트 |
|---|---|---|---|---|
| Windows x64 | [ ] | [ ] MSI/EXE | [ ] Authenticode | [ ] |
| macOS arm64 | [ ] | [ ] DMG/PKG | [ ] Developer ID + Notarization | [ ] |
| macOS x64 | [ ] | [ ] | [ ] | [ ] |
| Linux x64 (헤드리스, systemd user) | [ ] | [ ] deb/rpm/tar | [ ] 서명 | [ ] |
| Android | [ ] | [ ] | [ ] Play 서명 | [ ] 하드웨어 키 mTLS |
| iOS | [ ] | [ ] | [ ] | [ ] Secure Enclave mTLS |

## 업데이트
- [ ] Ed25519 manifest 서명키는 오프라인 보관, 앱에는 공개키만
- [ ] downgrade/replay/만료/변조 테스트 통과
- [ ] 활성 작업 중 자동 종료 없음

## 홈페이지
- [ ] releases 설정에 실제 URL/크기/SHA-256/서명 상태만 기재
- [ ] 검증되지 않은 보안 보장 문구 없음
