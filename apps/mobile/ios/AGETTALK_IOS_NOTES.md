# AGETTALK iOS 네이티브 보안 코드 (S8)

상태: **미검증 (Mac 빌드 필요).** 2026-12-03, Windows PC에서 컴파일러 없이 작성했다. 한 번도 빌드·실행하지 않았다. Mac에서 아래 항목을 확인하기 전에는 iOS 배포를 하지 않는다(설계 문서 §7 "iOS 코드를 검증 없이 출시" 위험).

근거 문서: `docs/design/ssh-db-rooms-and-mobile.md`(S8, 소유자 결정), `docs/design/mobile-approval-key-channel.md`(채널 계약), `docs/adr/0005-mobile-hardware-key-mtls.md`, `docs/PROTOCOL.md` §1, §2, §10.3. Android 구현(`android/app/src/main/kotlin/io/initl/agettalk/security/`)과 같은 동작을 목표로 했다.

## 1. 바뀐 파일

| 파일 | 내용 |
|---|---|
| `Runner/Security/SecurityChannels.swift` | `io.initl.agettalk/security`(메서드), `io.initl.agettalk/ws_events`(이벤트). Kotlin `SecurityChannels`와 같은 메서드·인자·응답·오류 코드 + `approvalKey.*` + `privacy.setSecure`·`privacy.setSnapshotBlur`·`appLock.authenticate`·`clipboard.copySensitive`·`clipboard.clearOwn`·`credential.list`(2026-12-03 보안 리뷰). 이름 목록은 Dart `lib/security/channel_methods.dart` 와 시험으로 대조한다 |
| `Runner/Security/SecureEnclaveKeys.swift` | Secure Enclave P-256 키 생성·조회·삭제·서명·검증 (공통) |
| `Runner/Security/DeviceKeys.swift` | TLS 기기 키(`agettalk.device.<bridgeId>.<32 hex>`), 별칭 규칙, PKCS#10 CSR (Android와 같은 바이트: `CN=agettalk-device`, 빈 attributes, `ecdsa-with-SHA256`) |
| `Runner/Security/CredentialManager.swift`, `CredentialStore.swift` | 후보/사용 중 키 수명주기(Kotlin과 같은 규칙), Keychain 기록·인증서·`SecIdentity`. 기록 v2(2026-12-03): 7번째 줄에 브릿지 표시 이름(base64 UTF-8, 비어 있을 수 있음). v1 기록(이름 없음)도 읽는다. `credential.delete`는 승인 키도 지운다(Android와 같음) |
| `Runner/Security/DeviceCertificate.swift` | 발급 인증서 검사(CN, SAN URI, EKU=clientAuth, KU, CA 아님, Device CA 서명, 유효기간, notBefore 24시간 허용). iOS에 SAN/EKU 공개 API가 없어 DER을 직접 읽는다 |
| `Runner/Security/PinnedTls.swift` | Network.framework TLS 옵션: TLS 1.3만, 재개·티켓 끔, verify block에서 SPKI pin, 연결 후 2차 확인 |
| `Runner/Security/PairingClient.swift` | `pairing.server_key/csr/reveal/status`. pin 확인된 TLS 1.3 연결 위의 최소 HTTP/1.1 |
| `Runner/Security/MtlsWebSocket.swift` | `NWProtocolWebSocket` + 클라이언트 신원. 프레임 256 KiB, 미확인 32개/1 MiB, 10초 backpressure, 송신 1 MiB, 20초 ping, 엄격한 UTF-8 |
| `Runner/Security/ApprovalSigningInput.swift` | §10.3 LP 서명 입력, 등록 PoP 입력, OS 프롬프트 문구 |
| `Runner/Security/ApprovalKeys.swift` | 승인 키 `create/sign/delete/status` |
| `Runner/Security/PrivacyShield.swift` | 앱 전환 화면 가림(`privacy.setSnapshotBlur`, 기본 켜짐), 녹화·미러링 중 가림(`privacy.setSecure`), `SensitivePasteboard`(`.localOnly` + 만료 복사, 자기 항목만 지우기) |
| `Runner/Security/SpkiPin.swift`, `Endpoints.swift`, `Der.swift`, `SecurityError.swift` | pin, 주소, DER, 오류 코드 |
| `Runner/AppDelegate.swift` | 채널 등록(`didInitializeImplicitFlutterEngine`), `PrivacyShield.install()` |
| `Runner/Security/QrScanner.swift` | 페어링 QR 카메라 스캔 `qr.scan`·`qr.cancel`(2026-12-03). AVFoundation 메타데이터 출력(`.qr`만), 창 위에 얹는 뷰(presented view controller 아님), `PrivacyShield` 덮개 아래에 넣음, 백그라운드로 가면 취소. 계약: `docs/design/mobile-approval-key-channel.md` §9 |
| `Runner/Info.plist` | `NSFaceIDUsageDescription`(잠금 해제·승인), `NSLocalNetworkUsageDescription`(2026-12-03 추가), `NSCameraUsageDescription`(QR 스캔, 2026-12-03 추가) |
| `Runner.xcodeproj/project.pbxproj` | `Security` 그룹과 위 16개 파일을 Runner 타깃에, 시험 파일을 RunnerTests 타깃에 등록(ID 접두사 `A65EC0`). **손으로 고쳤다**: Xcode가 열지 못하면 이 파일부터 본다 |
| `RunnerTests/ApprovalSigningInputTests.swift` | 순수 시험(Secure Enclave·네트워크 없음) |
| `lib/security/native_security_channel.dart` | `isSupported`에 iOS 추가 |
| `test/security/native_channels_test.dart`, `test/ui/pairing_screen_test.dart` | "iOS는 미지원" 가정만 고침(iOS 대신 linux) |

## 2. Mac에서 할 일

### 2.1 빌드와 시뮬레이터 시험

```sh
cd apps/mobile
flutter pub get
flutter build ios --debug --no-codesign          # 컴파일 오류 확인
cd ios
xcodebuild test -workspace Runner.xcworkspace -scheme Runner \
  -destination 'platform=iOS Simulator,name=iPhone 15' -only-testing:RunnerTests
```

Runner 스킴에 Test 동작이 없으면 Xcode에서 Product → Scheme → Edit Scheme → Test에 RunnerTests를 넣는다.

**기대 결과:** 16개 통과. `ApprovalSigningInputTests` 11개(2026-12-03: 보이게 하기 규칙 벡터·지우지 않음·프롬프트 잘림 표시·만료 확인 추가, 옛 `testPromptMakesControlCharactersVisible` 은 대체), `SecurityParsingTests` 4개, 템플릿 `RunnerTests.testExample` 1개.
- `testVectorMatchesProtocol`: 서명 입력 **413 B**, SHA-256 `5e66dd522a463b408459cb1ca647c5d25c94bc22a61eb6d09120d099f68f12d5` (L3, 2026-12-08: `LP(keyId)` 뒤에 `LP(keyFingerprint)` 추가. 이전 값 409 B `b007008d…`). 이 PC에서 같은 필드 배치를 Node.js로 따로 조립해 같은 해시를 확인했다(Swift 코드 자체는 실행하지 않음, **미검증 (Mac 빌드 필요)**).
- 실패하면 먼저 `LpWriter`, `ApprovalSigningInput.build`의 필드 순서를 Dart `lib/protocol/approve_v1.dart`와 비교한다.

시뮬레이터에는 Secure Enclave가 없으므로 앱에서 키를 만들면 `key.not_hardware_backed`가 정상이다.

### 2.2 실기기(아이폰, 기기 암호 설정됨)

Face ID 기기와 Touch ID 기기에서 각각 하는 것이 좋다.

**출시 차단(release blocker):** 아래 3, 4, 5, 7 이 실기기에서 통과하기 전에는 iOS 를 출시하지 않는다. 이 코드는 TLS 스택이 하는 확인(특히 CertificateVerify 로 하는 키 소유 증명)을 스스로 볼 수 없다(`PinnedTls.swift` 주석). 4 는 **진짜 Bridge 인증서를 다른 키로 서명해 내미는 시험 서버**로 한다: 연결이 TLS 단계에서 실패하고 Bridge 쪽에 CSR·토큰·프레임이 하나도 가지 않아야 한다.

1. **페어링**: QR → `pairing.server_key` → CSR → reveal → 코드 확인 → PC 승인 → `credential.commit`. 화면의 키 보호 표시는 `보안 하드웨어(종류 확인 불가)`다(아래 3.6).
2. **mTLS WSS**: 저장된 신원으로 `ws.connect` → `hello`, `room.list.result`를 받는다.
3. **[출시 차단] pin 불일치**: 다른 Bridge(다른 서버 키)의 QR로 바꾸면 `pin.mismatch`이고 Bridge 로그에 CSR·토큰이 도착하지 않는다.
4. **[출시 차단] 키 소유 증명**: 진짜 Bridge 인증서(같은 SPKI, pin 일치)를 내밀지만 다른 키로 CertificateVerify 를 서명하는 시험 서버(예: 인증서 파일과 다른 키를 짝지은 OpenSSL `s_server`, 또는 서명만 바꾸는 패치한 TLS 서버)에 연결한다. pin 이 맞아도 `tls.failure` 로 거부되어야 한다. 이 확인은 TLS 스택만 하며 우리 코드에는 대체 확인이 없다.
5. **[출시 차단] 재개 없음**: 같은 Bridge에 두 번 연결할 때 둘 다 Bridge가 클라이언트 인증서를 검사하는지 Bridge 로그로 확인한다.
6. **폐기·긴급 차단**: 열린 WSS가 `4401`/`4408`로 닫히고 다시 연결되지 않는다.
7. **[출시 차단] 승인 키**:
   - `approvalKey.create` → OS 프롬프트("AGETTALK 승인 키 등록") → `spkiDer` 91 B, `popSignature` DER. Bridge가 PoP를 받아 `approvalKey.pending`을 보낸다.
   - `approvalKey.sign` → 프롬프트 → Bridge가 서명을 검증하고 명령을 실행한다.
   - 프롬프트에서 취소 → `approval.cancelled`, 아무것도 보내지 않는다.
   - Face ID를 일부러 실패시키면 기기 암호 입력으로 넘어가고, 암호로 승인된다(소유자 결정: PIN 대체 허용).
   - `textDigest`를 일부러 틀리게 보내면 프롬프트 없이 `approval.digest_mismatch`.
   - 기기 암호를 끄면(설정) → 키가 지워지고 `approvalKey.status`가 `invalidated`, `sign`은 `approval.key_invalidated`. 다시 켠 뒤 `create`가 된다.
   - 기기 암호가 없을 때 `create` → `approval.no_credential`.
   - 휴대폰 시계를 1분 앞으로 돌린 뒤 승인 → 프롬프트 없이 `approval.expired`.
   - 200자를 넘는 명령 → Touch ID·암호 화면 프롬프트 끝에 `(전체 내용은 앱 화면에서 확인)`, 숨은 문자는 `⟨U+XXXX⟩`.
8. **화면 보호**: 앱 전환기에서 앱 화면이 흐리게 가려진다(`privacy.setSnapshotBlur`). 방 화면이 열린 상태(`privacy.setSecure{enabled:true}`)로 화면 녹화를 켜면 앱이 가려진다. 방 화면에 "화면 보호 미구현" 경고가 보이면 Dart·Swift 메서드 이름이 어긋난 것이다.
9. **앱 잠금**: 앱을 백그라운드로 보냈다 돌아오면 잠금 화면, "기기 인증으로 열기" → Face ID/암호(`appLock.authenticate`). 취소하면 잠금 유지. 인증 중 다시 홈으로 가면 그 결과로는 열리지 않는다.
10. **클립보드**: 터미널 출력·경로 복사 뒤 같은 Apple ID 의 Mac 에서 붙여 넣으면 안 된다(`.localOnly`). 60초 뒤, 또는 앱을 백그라운드로 보낸 뒤 앱 안에서 붙여 넣으면 비어 있다. 그 사이 다른 앱에서 복사한 것은 지워지지 않아야 한다.
11. **로컬 네트워크**: LAN 주소 Bridge 에 처음 연결할 때 "로컬 네트워크" 권한 문구가 한국어로 나온다.
12. **저장된 브릿지 되살리기**: 페어링 뒤 앱을 완전히 종료했다 다시 열면 브릿지 목록에 QR의 서버 이름으로 다시 보인다(`credential.list`, `credential.get.displayName`). 이 변경 전에 저장된 기록은 "브릿지 xxxxxxxx"로 보인다. 목록의 ⋮ → "이 휴대폰에서 삭제" → 확인하면 목록에서 사라지고 다시 열어도 없다(Keychain 기록·기기 키·승인 키 삭제).
13. **로그**: Xcode 콘솔과 Console.app에 프레임·토큰·명령 원문이 나오지 않는다(이 코드에는 `print`/`NSLog`/`os_log`가 없다).
14. **QR 카메라 스캔** (`QrScanner.swift`, 2026-12-03): 페어링 화면 "QR 스캔" → 처음에 카메라 권한 문구가 한국어로 나온다. 허용하면 미리보기(세로·가로 모두 똑바로)가 뜨고 PC의 QR을 읽으면 바로 닫히며 서버 이름이 보인다. 거부하면 "설정에서 허용" 안내가 나오고 붙여넣기로 페어링할 수 있다. "취소"·VoiceOver 두 손가락 Z 는 화면 변화 없이 닫는다. 스캔 중 홈으로 가면 스캐너가 닫히고, 돌아오면 잠금 화면이 보인다(스캐너가 잠금 화면을 덮지 않음). 권한 대화 상자만으로는 잠기지 않는다. 스캔 중 화면 녹화를 켜면 미리보기도 가려진다. 다른 바코드는 반응하지 않고, 페어링이 아닌 QR은 그 내용을 보이지 않고 오류만 보인다.

결과는 `docs/security/SECURITY_TEST_RESULTS.md`에 기종·iOS 버전과 함께 적는다. 실행한 기종만 검증된 것으로 적는다.

## 3. 결정과 알려진 위험

### 3.1 승인 키 접근 제어: `.privateKeyUsage` + `.userPresence`

- 보호 등급은 `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`.
- **이유:** 소유자 결정(2026-12-02)이 "생체 인증이 안 되면 OS 기기 PIN으로 대신"을 허용한다. `.userPresence`가 정확히 "생체 또는 기기 암호"다. 설계 문서 §5.2도 이 조합을 지정한다.
- `.biometryCurrentSet`은 기기 암호를 허용하지 않아 결정과 맞지 않는다. 또 암호가 허용되는 이상 "등록된 생체 집합에 묶기"는 보안을 더하지 않는다. 암호를 아는 사람은 새 얼굴·지문을 등록할 수 있다.
- **Android와 다른 점:** iOS에서는 생체 정보를 추가·삭제해도 키가 무효화되지 않는다. 기기 암호를 끄면 iOS가 키를 지우고, 그때 `status`는 `invalidated`다. 메타데이터 항목이 남아서 구분할 수 있다.
- 키를 쓸 때마다 새 `LAContext`(재사용 시간 0)로 `evaluateAccessControl(.useKeySign)` 프롬프트를 띄운 뒤, 그 context로 키를 찾아 서명한다.
- **오류 대응:**
  - 취소, 실패, 백그라운드 전환 → `approval.cancelled`
  - 암호 없음 → `approval.no_credential`
  - 생체 잠금 → `approval.locked_out`. `.userPresence`는 보통 암호로 넘어가므로 드물다.
  - 키가 사라짐 → `approval.key_invalidated`
  - 기록 없음 → `key.missing`
  - 동시에 두 번째 승인 요청 → `busy`

### 3.2 Key attestation 없음

iOS에는 Android key attestation에 해당하는 공개 API가 없다(App Attest는 키 정책을 증명하지 않는다). 그래서 **Bridge는 승인 키가 Secure Enclave 안에 있고 사용자 인증에 묶였는지 확인할 수 없다.** "생체/암호에 묶인 키"는 앱의 주장이다(설계 §5.2, §6 T32). TLS 기기 키도 같다. 변조된 앱이나 탈옥 기기는 소프트웨어 키로 같은 프로토콜을 말할 수 있다.

### 3.3 Face ID는 프롬프트 문구를 보여 주지 않는다

`localizedReason`(종류·대상·호스트 키·명령 앞부분 200자, 숨은 문자는 Dart 승인 시트와 같은 "보이게 하기" 규칙으로 줄바꿈은 `↵`, 제어·서식·bidi·tag 문자는 `⟨U+XXXX⟩`, 잘리면 마지막 줄에 `(전체 내용은 앱 화면에서 확인)` — 계약 문서 §3)은 Touch ID 대화상자와 암호 입력 화면에는 나온다. **Face ID 스캔 중에는 나오지 않는다.** 그래서 무엇을 승인하는지는 Dart 화면이 보여 줘야 한다. 계약상 Dart는 challenge를 모두 배치하고 1초가 지난 뒤에만 승인 버튼을 켜고 `sign`을 부른다. Mac에서 실제 표시를 확인한다.

### 3.4 그 밖의 위험과 차이

- **Local Network 권한:** iOS 14+에서 LAN 주소로 연결하면 "로컬 네트워크" 권한 프롬프트가 뜬다. 2026-12-03 `NSLocalNetworkUsageDescription`(한국어)을 추가했다. 사용자가 거부하면 LAN 연결이 `.waiting` 으로 막히고 `net.failure` 로 보인다.
- **Dart가 플랫폼을 `android`로 보냄:** `lib/security/pairing_flow.dart:225`에 CSR 요청의 `platform: 'android'`가 고정되어 있다. iOS에서도 `android`로 등록된다. 범위 밖이라 고치지 않았다. Dart 담당이 `ios`로 바꿔야 한다.
- **보안 수준 표시:** Dart `KeySecurityLevel`은 Android 값(`strongbox`, `trusted_environment`, `unknown_secure`)만 받는다. iOS는 `unknown_secure`를 보낸다. Secure Enclave임을 알지만 맞는 값이 없다. `secure_enclave` 값을 Dart에 추가할지 정해야 한다.
- **스크린샷:** iOS는 스크린샷을 막을 수 없다. `screen.setSecure`는 앱 전환 화면(항상)과 화면 녹화·미러링(secure일 때) 중에만 가린다.
- **화면 보호 메서드 이름 (2026-12-03 보안 리뷰 M1):** 옛 `screen.setSecure {secure}` 는 Dart 가 부르는 이름(`privacy.setSecure`·`privacy.setSnapshotBlur`, 인자 `{enabled}`)과 달라 한 번도 불리지 않았다. 이름을 Dart 에 맞췄다. 알 수 없는 메서드는 `notImplemented` 이고 Dart 는 경고를 보인다.
- **`credential.list` (2026-12-03 추가):** `[{bridgeId, deviceId}]` 만 돌려준다(pin·별칭·주소·인증서 없음). Dart 가 시작 때 불러 브릿지 목록을 되살린다. Android 는 S7.
- **Keychain 항목은 앱을 지워도 남는다:** iOS 는 앱 삭제 때 Keychain 의 generic-password·인증서 항목을 지우지 않는다(Secure Enclave 키 항목도 남을 수 있다). 그래서 다시 설치하면 `credential.list` 가 옛 브릿지를 되살리고, PC 에서 폐기하지 않았다면 그 기기 인증서로 다시 연결된다. 승인 키 기록(`io.initl.agettalk.approve`)도 남는다. **남은 틈(고치지 않음):** 첫 실행 표시(UserDefaults, 앱 삭제 때 지워짐)가 없으면 Keychain 을 지우는 방식이 흔하지만, 실수로 지우면 PC 에서 다시 페어링해야 하므로 소유자가 정한다. 휴대폰을 넘기거나 버릴 때는 PC 에서 그 기기를 폐기한다.
- **클립보드 (`clipboard.copySensitive`/`clearOwn`):** `.localOnly`(Universal Clipboard 로 다른 기기에 가지 않음)와 `.expirationDate`(60초). `clearOwn` 은 `changeCount` 가 우리가 넣은 때와 같을 때만 지운다. 클립보드를 읽지 않으므로 붙여넣기 알림이 뜨지 않는다. iOS 는 다른 앱이 붙여 넣는 것을 막지 못한다(그 앱이 앞에 있을 때 붙여넣기 알림만).
- **앱 잠금 (`appLock.authenticate`):** 매번 새 `LAContext`, `.deviceOwnerAuthentication`(생체 또는 기기 암호). 취소·실패는 `{ok:false}`, 기기 암호 없음은 `approval.no_credential`(잠금을 풀 수 없다 — 승인 키도 기기 암호가 필요하므로 같은 전제), 잠김은 `approval.locked_out`.
- **WebSocket 확장:** `NWProtocolWebSocket`은 `permessage-deflate`를 제안하지 않는 것으로 알고 있다. Android는 이를 명시적으로 제거·거부한다. Bridge 로그로 확장 협상이 없는지 확인한다.
- **101 거절 구분:** Network.framework는 업그레이드 거절(HTTP 4xx)을 별도 오류로 주지 않는다. pin 확인 후 `.ready` 전에 실패하면 `ws.rejected`로 보고한다(TLS 오류면 `tls.failure`).
- **`.waiting`을 실패로 처리:** NWConnection은 연결이 거부되면 `.waiting`에서 재시도한다. Android처럼 재시도 없이 바로 실패(`net.failure`)한다.
- **Keychain 원자성:** Android의 디렉터리 fsync 단계가 없다(항목 교체가 원자적). 커밋 중 강제 종료되면 후보 인증서 항목이 남을 수 있다. 다음 페어링(`ensureKey`) 때 지운다.
- **여러 엔진:** 프로세스 전체 잠금(`CredentialManager`)과 인스턴스 목록(`SecurityChannels.instances`)으로 Android와 같게 처리했다. 엔진 해제 훅은 없다(implicit engine).
- **HTTP 응답:** pairing 응답은 `Content-Length`, `chunked`, EOF까지 읽기만 지원하고 압축은 거부한다. 응답은 헤더 8 KiB, 본문 16 KiB까지만 받는다.

## 4. 확신이 없는 API (컴파일·동작 확인 필요)

| API | 걱정 | 증상 |
|---|---|---|
| `SecKeyCopyAttributes(key)[kSecAttrTokenID] == kSecAttrTokenIDSecureEnclave` | SE 키 속성에 `tkid`가 들어 있다고 가정 | 모든 키가 `key.not_hardware_backed` |
| `kSecClassIdentity` 조회로 SE 키 + 인증서 → `SecIdentity` | Keychain이 SE 키의 `kSecAttrApplicationLabel`과 인증서 공개키 해시를 짝지어 준다고 가정 | `credential.commit`이 `key.failure`, 또는 연결 시 `key.missing` |
| `sec_identity_create` + `sec_protocol_options_set_local_identity`로 SE 키를 TLS 1.3 클라이언트 인증에 쓰기 | SE 키(`ecdsaSignatureDigestX962SHA256`)를 TLS 스택이 쓸 수 있다고 가정 | Bridge가 클라이언트 인증서 없음/서명 오류로 거부(`tls.failure`) |
| `sec_protocol_options_set_verify_block`에서 `SecTrustEvaluate` 없이 pin만으로 수락 | CertificateVerify 검증은 verify block과 별개로 수행된다고 가정 | 2.2 항목 4가 실패하면 **중대한 문제** |
| `sec_protocol_options_set_tls_resumption_enabled(false)`, `…_tickets_enabled(false)` | 이름과 효과 | 2.2 항목 5 |
| `sec_protocol_metadata_access_peer_certificate_chain`, `sec_certificate_copy_ref(...).takeRetainedValue()`, `sec_trust_copy_ref(...).takeRetainedValue()` | Swift에서 `Unmanaged`로 들어오는지 | 컴파일 오류(값을 바로 쓰도록 고치면 됨) |
| `NWProtocolWebSocket.Options.maximumMessageSize`, `Metadata.closeCode`, `setPongHandler`, `CloseCode.Defined.rawValue` | 이름·타입 | 컴파일 오류 |
| 피어 close 프레임이 `receiveMessage`에 `.close` opcode로 오는지 | 아니면 연결 실패로만 보일 수 있음 | 4401/4408이 `closed` 대신 `failed`로 보고됨 |
| `String(data:encoding: .utf8)`이 잘못된 UTF-8에 nil을 돌려줌 | 대체 문자로 바꾸면 검사가 약해짐 | 잘못된 바이트 프레임이 끊기지 않음 |
| `LAContext.evaluateAccessControl(_:operation: .useKeySign, localizedReason:)` 후 `kSecUseAuthenticationContext`로 찾은 키가 다시 묻지 않고 서명 | 두 번 프롬프트가 뜨거나 실패할 수 있음 | 프롬프트 2번 또는 `approval.cancelled` |
| `interactionNotAllowed` context로 `.userPresence` 키 참조(ref)를 UI 없이 찾기 | 참조만 찾는 데 인증이 필요하면 실패 | `status`가 `key.failure` |
| `UIScene.willDeactivateNotification`에서 덮은 뷰가 스냅샷에 들어감 | 타이밍 | 앱 전환기에 내용이 보임 |
| `URLComponents.percentEncodedHost`의 IPv6 대괄호 처리 | 대괄호 포함 여부 | IPv6 주소가 `invalid_argument` |
| `FlutterImplicitEngineBridge.applicationRegistrar.messenger()` | Swift 이름 | 컴파일 오류 |
| `sec_protocol_metadata_get_negotiated_tls_ciphersuite(_:).rawValue` (2026-12-03) | `tls_ciphersuite_t` 가 `UInt16` raw 값을 가진 enum 으로 들어오는지 | 컴파일 오류 → `UInt16(truncatingIfNeeded:)` 등으로 고침. 모든 연결이 `tls.failure` 면 비교 값을 확인 |
| `UIPasteboard.setItems(_:options:)` + `.localOnly`·`.expirationDate`, 키 `"public.utf8-plain-text"` (2026-12-03) | 문자열 UTI 키로 텍스트가 붙여 넣어지는지 | 붙여 넣으면 빈 값 → `UTType.utf8PlainText.identifier`(iOS 14+) |
| `LAContext.evaluatePolicy(.deviceOwnerAuthentication, …)` 완료 블록 스레드 (2026-12-03) | 임의 스레드에서 불린다고 보고 main 으로 옮겼다 | — |
| `ISO8601DateFormatter` `[.withInternetDateTime, .withFractionalSeconds]` 로 `…T00:00:30.000Z` 파싱 (2026-12-03) | 밀리초 3자리 형식을 받는지 | 모든 승인이 `invalid_argument` |
| `switch` 에서 `UInt32` 값과 정수 범위 패턴(`0x0600...0x0605`) (2026-12-03) | 리터럴 타입 추론 | 컴파일 오류 → `UInt32(0x0600)...UInt32(0x0605)` |
| `SecurityChannels.run(_:_:onSuccess:_:)`의 기본값 있는 `onSuccess` + 후행 클로저(SE-0286 forward scan) | 후행 클로저가 `block`에 붙는지 | 컴파일 오류 → `onSuccess:`를 명시 |
| `QrScanner`: 창(`UIWindow`)에 직접 `addSubview` 한 뷰가 Flutter 뷰 위에 보이고 터치를 가로채는지, `FlutterViewController` 생명 주기를 건드리지 않는지 (2026-12-03) | Flutter 가 창 계층을 다시 짜면 뒤로 숨을 수 있음 | 스캐너가 안 보이거나, 스캔 중 앱이 잠김 |
| `AVCaptureConnection.videoRotationAngle`(iOS 17+)·`videoOrientation`(15–16) 값과 `UIInterfaceOrientation` 대응 (2026-12-03) | 가로 방향 각도(0/180) | 가로에서 미리보기가 거꾸로 또는 옆으로 보임(인식에는 영향 없음) |
| `AVCaptureSession.startRunning()` 을 전용 큐에서, 구성은 메인에서 (2026-12-03) | 스레드 경고 | Xcode 런타임 경고, 미리보기 지연 |
| `NSNotification.Name.AVCaptureSessionRuntimeError`(`QrScanner`), `UIButton.Configuration`·`UIButton(configuration:)` (2026-12-03) | 최신 SDK 의 이름(`AVCaptureSession.runtimeErrorNotification`) | 컴파일 오류 → 새 이름으로 바꿈 |

## iPhone Duo 지원 (2026-12-07, 미검증: Mac·Xcode 27.1 필요)

- 의존성: `duo_rail_kit` 0.2.1(MIT, 사이드바 가장자리·상태 영역 안전영역), `duo_kit` 0.2.0(Apache-2.0, 접힘 정보·두 영역). 둘 다 Swift Package Manager 플러그인이며 Dart 쪽은 `lib/ui/layout/duo_layout.dart` 한 파일에서만 쓴다.
- 네이티브 설정은 이미 맞다: UIScene 방식(`Info.plist` UIApplicationSceneManifest, `AppDelegate`의 FlutterImplicitEngineDelegate), 배포 대상 iOS 15.0, 세로 고정·`UIRequiresFullScreen` 없음(두 패키지가 요구).
- Duo 영역·접힘 정보는 iOS 27.1 SDK(Xcode 27.1)로 빌드해야 나온다. 더 낮은 SDK로 빌드하면 두 패키지가 아무것도 보내지 않고, 앱은 좁은/넓은 폭 규칙으로만 동작한다.
- 실행해 본 적 없음: 시뮬레이터·실기기에서 사이드바 위치(시스템 가장자리), 상태 영역과 겹침, 접힘 양쪽 두 영역을 확인해야 한다.

## 서버 키 인계 (2026-12-08, SEC-KEY-04·05, 미검증: Mac 빌드 필요)

- 새 파일 `Runner/Security/ServerKeyHandover.swift`(서명 입력·확인, `NextPinStore`: Keychain 서비스 `io.initl.agettalk.next-pin`, 계정 = bridgeId, `AfterFirstUnlockThisDeviceOnly`). `project.pbxproj`에 Runner 타깃으로 등록(ID `…117`/`…217`).
- `CredentialManager.swift`: `pinNext`·`clearNext`·`nextPin`·`promote`, `identityFor`가 기한 전 다음 pin도 받음, `remove`가 다음 pin도 지움. `SecurityChannels.swift`: `credential.pinNext`·`credential.pinNextClear`·`credential.pinPromote`, `credential.get`에 `nextPin`·`nextPinUntil`.
- Kotlin `ServerKeyHandover`·`CredentialManager`와 같은 규칙(같은 LP 서명 입력, 기한 100일 이내, 다른 P-256 키, 현재 SPKI = 저장된 pin). Android는 JVM 시험이 있고 iOS 시험은 없다.
- 확신이 없는 API: `SecKeyCreateWithData`에 65바이트 비압축 점을 넣는 P-256 공개 키 만들기, `SecKeyVerifySignature(.ecdsaSignatureMessageX962SHA256)`가 DER 서명을 받는지, `ISO8601DateFormatter`가 `Z`·오프셋을 모두 읽는지. Mac에서 Rust `bridge_security::identity::sign_handover`로 만든 값을 넣어 확인한다.
