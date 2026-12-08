# 모바일 승인 키 MethodChannel 계약 (S6a → S7 Android, S8 iOS)

2026-12-03 · S6a(Dart)에서 정함. 네이티브 구현은 S7(Kotlin)·S8(Swift). 프로토콜 근거: `docs/PROTOCOL.md` §10.3. Dart 쪽: `apps/mobile/lib/security/approval_key.dart`, 서명 입력 조립 `apps/mobile/lib/protocol/approve_v1.dart`, 시험용 가짜 `apps/mobile/lib/dev/fake_approval_key_store.dart`.

## 1. 원칙

- 승인 키는 기기 TLS 키와 **다른** ECDSA P-256 하드웨어 키다. 쓸 때마다 사용자 인증(생체 또는 OS 기기 PIN·암호)이 있어야 한다. 앱이 만든 PIN은 쓰지 않는다.
- **Dart는 서명할 바이트를 넘기지 않는다.** `approvalKey.sign`은 challenge의 *필드*를 받고, 네이티브가 §10.3 서명 입력을 직접 조립한다. 임의 바이트 서명 메서드는 만들지 않는다.
- 서명은 ASN.1 DER `ECDSA-Sig-Value`, 서명 입력에 SHA-256을 **한 번** 적용한다(Android `SHA256withECDSA`, iOS `.ecdsaSignatureMessageX962SHA256`). 미리 해시해서 넘기지 않는다.
- 오류는 고정 코드만 넘긴다(예외 메시지·필드 값을 담지 않는다). 로그에 필드 값(특히 `text`)을 남기지 않는다.

## 2. 채널

- 채널: 기존 `MethodChannel('io.initl.agettalk/security')` (`NativeSecurityChannel`). 
- **메서드 이름의 단일 목록:** `apps/mobile/lib/security/channel_methods.dart`(`ChannelMethods`). Dart 는 이 상수로만 부른다. 시험 `test/security/channel_methods_test.dart` 가 (1) lib 에 문자열로 쓴 메서드 이름이 없는지, (2) iOS `SecurityChannels.swift` 의 `case` 가 `ChannelMethods.ios` 와 정확히 같은지, (3) Android `SecurityChannels.kt` 가 `ChannelMethods.all` 에서 iOS 전용(`privacy.setSnapshotBlur`)을 뺀 이름과 같은지(S7 뒤 `androidPendingS7` 는 비었다) 확인한다(2026-12-03 보안 리뷰 M1: Dart `privacy.setSnapshotBlur` ↔ Swift `screen.setSecure` 불일치).
- 지금 Dart의 `NativeSecurityChannel.isSupported`는 Android만 true다. **S8은 iOS 구현을 넣을 때 이 조건을 iOS까지 넓혀야 한다**(그 전에는 iOS에서 `platform.unsupported`).
- 키 별칭(Android 제안): `agettalk.approve.<bridgeId 소문자>.<128비트 난수 hex>`. 브릿지마다 키 하나. iOS는 같은 의미의 Keychain 태그.
- 타입: StandardMessageCodec 기준. `bytes` = Dart `Uint8List` ↔ Kotlin `ByteArray` ↔ Swift `FlutterStandardTypedData`. `int`는 값에 따라 Kotlin `Int`/`Long`, Swift `NSNumber`로 오므로 `Number`로 받아 64비트로 바꾸고 음수는 거부한다.
- 응답 map은 **정확히** 아래 키만 가져야 한다. 키가 더 있거나 빠지거나 타입이 다르면 Dart는 `platform.malformed_reply`로 실패한다.

## 3. 메서드

### `approvalKey.create`

| 인자 | 타입 | 뜻 |
|---|---|---|
| `bridgeId` | String | 소문자 UUID |
| `deviceId` | String | hello의 deviceId |

동작: 이 브릿지의 이전 승인 키를 지우고 새 키를 만든다. 그 키로 `LP("agettalk-approve-enroll-v1") ‖ LP(bridgeId) ‖ LP(deviceId) ‖ LP(spkiDer)`(§10.3 승인 키 등록의 소유 증명)를 서명한다. 키 사용에 사용자 인증이 필요하므로 이 호출도 OS 프롬프트를 띄운다(문구 예: "AGETTALK 승인 키 등록").

응답: `{spkiDer: bytes(91), popSignature: bytes(≤72, DER)}`. `spkiDer`는 `3059301306072a8648ce3d020106082a8648ce3d030107034200` + `04‖X‖Y`. Dart가 형식을 다시 확인한다.

(지시는 "SPKI를 돌려준다"였지만, 등록 메시지 `approvalKey.enroll`에 소유 증명 서명이 필수이고 Dart가 고른 바이트를 서명하는 메서드는 두지 않으므로 같은 호출에서 PoP 서명을 함께 만든다.)

### `approvalKey.sign`

| 인자 | 타입 | 서명 입력에서 |
|---|---|---|
| `bridgeId` | String | `LP(bridgeId)` |
| `deviceId` | String | `LP(deviceId)` |
| `challengeId` | String | `LP(challengeId)` |
| `requestId` | String | `LP(requestId)` |
| `kind` | String | `LP(kind)`: `ssh.connect`·`ssh.exec`·`db.connect`·`db.query`만 허용 |
| `roomId` | String | `LP(roomId)` |
| `sessionId` | String | `LP(sessionId)` |
| `generation` | int (≥0) | `LP(u64be(generation))` (8 B) |
| `target` | String | `LP(target)` |
| `profileId` | String | `LP(profileId)` |
| `profileDigest` | bytes(32) | `LP(profileDigest)` (wire의 `sha256:` hex를 Dart가 디코드) |
| `cwd` | String (빈 값 가능) | `LP(cwd)` |
| `keyId` | String (없으면 `""`) | `LP(keyId)` |
| `keyFingerprint` | String (없으면 `""`) | `LP(keyFingerprint)` (L3, 2026-12-08): `keyId`가 가리키는 SSH 키의 공개키 OpenSSH 지문(`SHA256:` + base64 43자). `keyId`와 함께만 있고 형식이 다르면 `invalid_argument` |
| `hostKey` | String (없으면 `""`) | `LP(hostKey)` |
| `text` | String (연결 승인은 `""`) | 서명에는 `LP(SHA-256(text))` |
| `textDigest` | bytes(32) | 네이티브가 `SHA-256(UTF-8(text))`와 상수 시간으로 비교. 다르면 `approval.digest_mismatch`, 프롬프트도 띄우지 않음 |
| `nonce` | bytes(32) | `LP(nonce)` |
| `expiresAt` | String | `LP(expiresAt)` (wire 문자열 그대로, `YYYY-MM-DDTHH:MM:SS.mmmZ`) |

순서(정확히): `LP("agettalk-approve-v1") ‖ bridgeId ‖ deviceId ‖ challengeId ‖ requestId ‖ kind ‖ roomId ‖ sessionId ‖ u64be(generation) ‖ target ‖ profileId ‖ profileDigest ‖ cwd ‖ keyId ‖ keyFingerprint ‖ hostKey ‖ SHA-256(text) ‖ nonce ‖ expiresAt`. 모든 문자열은 UTF-8, `LP(x)` = u32 big-endian 길이 ‖ x.

네이티브가 할 일:
1. 인자 타입·길이 확인(바이트 필드 32 B, `kind` 목록, `generation` ≥ 0). 아니면 `invalid_argument`.
2. `SHA-256(text) == textDigest` 확인.
3. (2026-12-03 추가) `expiresAt` 확인: 형식이 틀리면 `invalid_argument`, 지금이 `expiresAt` + 30초(폰·PC 시계 차 허용)보다 늦으면 `approval.expired`이며 프롬프트를 띄우지 않는다. 프롬프트에서 돌아온 뒤 서명 직전에 한 번 더 확인한다. 기준 시계는 Bridge(단조 30초)이며 이 확인은 오래된 challenge 를 막는 심층 방어다.
4. OS 프롬프트에 종류, `target`, (SSH면) `hostKey`, (키 연결이면) `keyFingerprint`(`SSH 키 지문: …`), (명령이면) `text` 앞부분(약 200자)을 보여 준다. 보이지 않는 문자는 아래 **"보이게 하기" 규칙**으로 바꾼다. 어느 값이든 잘렸으면 마지막 줄에 `(전체 내용은 앱 화면에서 확인)`을 붙인다. Android `BiometricPrompt` + `CryptoObject(Signature)`, iOS `LAContext`(재사용 시간 0)를 키 연산에 넘김.
5. 필드로 입력을 조립해 서명. 조립한 바이트는 서명 뒤 버린다.

**"보이게 하기" 규칙 (Dart 승인 시트 `revealHidden` = iOS `ApprovalPrompt.reveal` = S7 Kotlin):** LF 는 `↵` 다음 실제 줄바꿈, TAB 과 다음 문자는 `⟨U+XXXX⟩`(대문자 hex, 최소 4자리), 나머지는 그대로. 아무것도 지우지 않으므로 보이는 글자가 서명 바이트와 1:1 이다. 대상 문자는 Bridge 가 원격 텍스트에서 빼는 목록(PROTOCOL §10.9, Rust `keep`)과 같다: C0/C1 제어 문자와 DEL, U+00AD, U+034F, U+0600–0605, U+061C, U+06DD, U+070F, U+0890–0891, U+08E2, U+180E, U+200B–200F, U+2028–202E, U+2060–2064, U+2066–206F, U+FEFF, U+FFF9–FFFB, U+110BD, U+110CD, U+13430–1343F, U+1BCA0–1BCA3, U+1D173–1D17A, U+E0000–E007F(tag). 일반 카테고리 표가 아니라 이 목록을 쓴다(언어마다 Unicode 버전이 달라 어긋나지 않게). 시험 벡터: `ls` LF `rm` U+202E `x` TAB U+200B U+E0041 CR U+2028 `é` → `ls↵`(줄바꿈)`rm⟨U+202E⟩x⟨U+0009⟩⟨U+200B⟩⟨U+E0041⟩⟨U+000D⟩⟨U+2028⟩é` (Dart `test/ui/security_review_ui_test.dart`, Swift `testRevealRuleMatchesDart`).

응답: `{signature: bytes(≤72, DER, 0x30으로 시작)}`.

Dart가 지키는 것(네이티브가 믿지 말 것, 심층 방어): 화면이 challenge를 그린 뒤에만 부른다, challenge 하나에 한 번, 받은 지 30초 안, 이 폰이 시작한 연결·명령의 challenge만, `bridgeId`·`deviceId`가 hello와 같을 때만.

### `approvalKey.delete`

인자 `{bridgeId}`. 응답 `null`. 키가 없어도 성공.

### `approvalKey.status`

인자 `{bridgeId}`. 응답은 다음 중 하나:
- `{state: "none"}`
- `{state: "invalidated"}`: 키는 있지만 OS가 무효로 만듦(생체 정보 추가·삭제, 기기 잠금 해제). 지우고 다시 등록해야 한다.
- `{state: "ready", spkiDer: bytes(91)}`

## 4. 오류 코드 (PlatformException.code)

기존 코드(`invalid_argument`, `internal`, `busy`, `key.*`)에 더해 다음을 쓴다. Dart `SecurityErrorCodes.native`에 들어 있다.

| 코드 | 뜻 |
|---|---|
| `approval.cancelled` | 사용자가 프롬프트를 취소. Dart는 "거절"로 표시하고 아무것도 보내지 않는다 |
| `approval.no_credential` | 기기 잠금(PIN·생체)이 설정되지 않음 |
| `approval.key_invalidated` | 키가 OS에 의해 무효화됨 |
| `approval.digest_mismatch` | `textDigest`가 `text`와 다름 |
| `approval.locked_out` | 생체 잠금(시도 초과). OS 기기 인증으로 대신할 수 없으면 이 코드 |
| `approval.expired` | (2026-12-03) `expiresAt` + 30초가 지났다. 프롬프트·서명 없음. Dart 는 "승인 시간 만료"로 표시 |
| `key.missing` | 이 브릿지의 승인 키가 없음 |
| `key.not_hardware_backed` | 하드웨어 보호 키를 만들 수 없음(소프트웨어 키로 대신하지 않는다) |

## 5. 비밀번호(`secret.submit`)의 Dart 한계

- 입력: `SecretInput`(`lib/session/secret_input.dart`)의 controller에만 있다. 입력창은 가림, 제안·자동 수정·IME 개인화 학습 끔, 자동 완성 없음, 선택·복사 메뉴 없음. 제출·취소 때 비우고, 앱이 `resumed`가 아니면(`SecretInputGroup`) 모두 비운다.
- 전송: 값을 꺼내 바로 `secret.submit` 프레임으로 만들어 `(attemptId, field)`마다 한 번 보낸다. 실패해도 다시 보내지 않는다(새 연결 시도가 필요). 채팅 기록에는 "보냄" 표시(필드 이름)만 남는다. 어떤 모델의 `toString`에도 값이 없다(시험 `secrets never reach logs or any toString`).
- **보장하지 못하는 것:** Dart `String`은 불변이고 GC가 옮기거나 해제 전까지 메모리에 남길 수 있어 0으로 지울 수 없다. 다음 사본이 남을 수 있다: 이전 `TextEditingValue`, 엔진·플랫폼 IME 버퍼, `jsonEncode`가 만든 프레임 문자열, `ws.send`로 네이티브에 넘긴 Kotlin `String`, OkHttp·TLS 버퍼. 그래서 값을 오래 쥐지 않고 사본을 늘리지 않는 것만 보장한다.
- **S7·S8에 요청:** `ws.send`에서 `secret.submit` 프레임을 로그에 남기지 않을 것(OkHttp 로깅 인터셉터 금지), 비밀 입력·결과 화면에 `FLAG_SECURE`(Android)·앱 전환 화면 가림(iOS).

## 7. 그 밖의 메서드 (2026-12-03 보안 리뷰)

| 메서드 | 인자 → 응답 | iOS (S8) | Android |
|---|---|---|---|
| `privacy.setSecure` | `{enabled: bool}` → `null` | 화면 녹화·미러링 중 가림 | S7: `FLAG_SECURE`. 앱 시작(`MainActivity.onCreate`)부터 늘 켜 두며 `false` 는 끄지 않는다(§8) |
| `privacy.setSnapshotBlur` | `{enabled: bool}` → `null` | 앱 전환 화면 가림(기본 켜짐, Dart 가 시작 때 켬) | 없음(만들지 않음) |
| `appLock.authenticate` | `{reason: String ≤256 B}` → `{ok: bool}` | `LAContext`(매번 새것, 재사용 0) `.deviceOwnerAuthentication`. 취소·실패 = `{ok:false}`, 기기 암호 없음 = `approval.no_credential`, 잠김 = `approval.locked_out`, 동시 호출 = `busy` | S7: 플랫폼 BiometricPrompt, 매번 새것, CryptoObject 없음. API 30+ `BIOMETRIC_STRONG or DEVICE_CREDENTIAL`, API 29 `setDeviceCredentialAllowed(true)`. 코드 대응은 iOS 와 같다 |
| `clipboard.copySensitive` | `{text: String, expirySeconds: int 1..600}` → `null` | `UIPasteboard` `.localOnly` + `.expirationDate`, 넣은 `changeCount` 를 기억 | S7: `ClipDescription.EXTRA_IS_SENSITIVE` + 설명 extras 의 무작위 표식, 만료는 앱 타이머 |
| `clipboard.clearOwn` | `{}` → `null` | `changeCount` 가 같을 때만(그 사이 다른 복사가 없을 때만) 비움. 읽지 않음(붙여넣기 알림 없음) | S7: 설명(`ClipDescription`)의 표식이 같을 때만 비움. 내용은 읽지 않음. 백그라운드라 볼 수 없으면 비우지 않고 다시 포커스를 얻을 때 확인(§8) |
| `credential.list` | `{}` → `[{bridgeId, deviceId}]` (최대 64, 정확히 두 키) | 읽을 수 있는 기록만, bridgeId 순서. pin·별칭·주소·인증서는 넣지 않는다 | S7: 같은 규칙(손상된 기록은 건너뜀) |
| `credential.delete` | `{bridgeId}` → `null` | 기기 키·인증서·승인 키·기록을 지운다(2026-12-03부터 승인 키 포함, Android 와 같음). 미검증 (Mac 빌드 필요) | 기기 키·승인 키·기록(기존) |
| `credential.commit` 의 `displayName` | 선택 인자 `displayName: String`(1..256 B UTF-8, Dart 가 이름 규칙 확인) | 기록 v2 의 8번째 줄에 base64 로 저장 | 같음. 기록 v2(`agettalk-credential-v2`, 9줄) |
| `credential.get` 의 `displayName` | 이름을 저장한 기록이면 응답에 `displayName: String` 이 더 있다. v1 기록(이름 없음)은 키가 없다 | v1·v2 둘 다 읽는다 | 같음 |

- **알 수 없는 메서드:** 네이티브는 `notImplemented`(Dart `MissingPluginException`)로 답한다. Dart 는 조용히 넘기지 않는다: 화면 보호는 `PrivacyChannel.missing` 에 이름을 남기고 방 화면이 "화면 보호 미구현" 경고를 보인다. `credential.list` 는 빈 목록으로 본다. `appLock.authenticate` 는 아래 규칙.
- **`appLock.authenticate` (S7 뒤):** 인증 없이 여는 대체 경로("기기 인증 미구현 (S7)" 경고와 "인증 없이 열기" 버튼)는 지웠다. 어느 플랫폼에서든 `notImplemented`·오류·`{ok:false}`·형식 오류는 잠금을 유지한다.
- **클립보드 대체:** 네이티브가 `notImplemented` 일 때만 Dart 가 Flutter `Clipboard` 로 넣고 잠금 때·60초 뒤 빈 문자열로 덮는다(민감 표시·만료 없음). 네이티브 `clipboard.clearOwn` 이 오류를 내면 덮지 않는다(다른 앱의 복사를 지우지 않는다).

## 6. 시험 벡터

§10.3 벡터(413 B, SHA-256 `5e66dd52…12d5`, L3 2026-12-08 이전에는 409 B `b007008d…b315`)를 Kotlin JVM 시험(S7)과 Swift 시험(S8)에서도 같은 필드로 재현한다. Dart: `apps/mobile/test/protocol/approve_v1_test.dart`.

게이트된 kind(`delegation.approve`·`schedule.approve`·`agent.confirm`, PROTOCOL §13.2)의 벡터는 `docs/security/approve-v1-vectors.json`의 `gatedVectors`에 있다(2026-12-09). 네이티브는 이 kind를 `KINDS`에 넣지 않았으므로 Kotlin `ApprovalVectorsTest`·Swift `ApprovalSigningInputTests`는 이 벡터를 **거부하는지**만 확인하고, 바이트 비교 시험은 꺼 둔 채(@Ignore / XCTSkip, TODO) 있다. 네이티브에는 이 kind의 문구 빌더가 없다(필요도 없다: 네이티브는 `text`를 받아 digest만 확인한다).

## 8. Android 구현 (S7, 2026-12-03, 보안 리뷰 반영)

파일: `android/app/src/main/kotlin/io/initl/agettalk/security/` 의 `ApprovalSigningInput.kt`(서명 입력·보이게 하기·만료, 순수 Kotlin), `ApprovalKeys.kt`(흐름), `ApprovalKeyPolicy.kt`(`KeyInfo` 판단·커밋 색인, 순수), `KeystoreApprovalKeys.kt`(Keystore), `BiometricPrompts.kt`(플랫폼 BiometricPrompt, `PromptAnswer`·`PromptCodes` 순수), `PromptGate.kt`(채널 응답 한 번·`busy`, 순수), `SensitiveClipboard.kt`(`OwnClip` 순수 판단 + 저장 + 클립보드), `SecurityChannels.kt`, `MainActivity.kt`. 새 다운로드 없음(AndroidX biometric 도 쓰지 않음).

- **키:** 별칭 `agettalk.approve.<bridgeId>.<32 hex>`, P-256, `PURPOSE_SIGN`, `DIGEST_SHA256` 만, StrongBox→TEE 한 번(`StrongBoxFallback` 재사용, 소프트웨어·알 수 없는 수준은 `key.not_hardware_backed`). `setUserAuthenticationRequired(true)`, `setInvalidatedByBiometricEnrollment(true)`.
  - API 30+: `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG or AUTH_DEVICE_CREDENTIAL)` — 쓸 때마다 인증, 기기 PIN 대체 허용(소유자 결정).
  - API 29(minSdk): 플랫폼이 기기 PIN 인증을 키 연산에 묶지 못하므로 **Class 3 생체만**, 사용마다. 강한 생체가 없으면 `approval.no_credential`.
  - **만든 뒤 `KeyInfo` 확인(S7 리뷰 #1, `ApprovalKeyPolicy`):** 보안 하드웨어 수준이고, `isUserAuthenticationRequired` 와 `isUserAuthenticationRequirementEnforcedBySecureHardware` 가 둘 다 참이고, `userAuthenticationValidityDurationSeconds` 가 0(API 29–30 은 "매번"을 -1 로 알려 주므로 0 이하)이고, API 30+ 는 `userAuthenticationType` 이 요청한 `BIOMETRIC_STRONG|DEVICE_CREDENTIAL`(3)과 정확히 같아야 한다. 아니면 키를 지우고 `key.not_hardware_backed`. `sign`·`status` 도 같은 판단을 쓴다. 기기 TLS 키(`AndroidDeviceKeys`)는 사용자 인증이 없는 키라(재연결이 사람 없이 일어남, ADR-0005) 지금처럼 수준만 본다.
  - 생성 때의 자체 시험은 키 형식과 `initSign` 을 확인하고, 그 연산을 바로 `sign()` 으로 끝낸다. 인증 없이는 실패해야 하며 실패하면서 연산도 끝난다(Keystore 에 걸린 연산을 남기지 않음, #8). 인증 없이 서명이 되면 하드웨어가 인증을 강제하지 않는 것이므로 `key.not_hardware_backed`.
  - 생체 정보를 더하거나 지우면(또는 화면 잠금을 끄면) 키가 영구 무효가 된다. `sign` 은 `approval.key_invalidated` 를 돌려준다. `status` 는 `KeyInfo`·인증서만 읽고 Keystore 연산을 시작하지 않으므로(#8), OS 가 `KeyInfo` 까지 거부할 때만 `invalidated` 이고 그 밖에는 첫 `sign` 에서 알게 된다. 다시 등록하고 PC 에서 다시 승인해야 한다(iOS `.userPresence` 와 다름).
  - key attestation 은 보내지 않는다: `create` 응답은 정확히 `{spkiDer, popSignature}` 여야 하고 Bridge 도 검증하지 않는다. 넣으려면 계약·Dart·Bridge 를 함께 바꿔야 한다(후속).
- **`create` (#4, #5):** 화면 잠금(`KeyguardManager.isDeviceSecure`)과 `BiometricManager.canAuthenticate` 확인(API 30+ 는 키와 같은 `BIOMETRIC_STRONG|DEVICE_CREDENTIAL`, API 29 는 `canAuthenticate(int)` 가 없어 `canAuthenticate()`; 실패는 모두 `approval.no_credential`)을 **어떤 키도 만들거나 지우기 전에** 한다 → 지난번에 끊긴 등록의 남은 키만 지움 → 새 별칭으로 생성·`KeyInfo` 확인 → BiometricPrompt(`CryptoObject`, "AGETTALK 승인 키 등록") → PoP 서명 → 공개 키로 검증 → 성공일 때만 커밋 색인(`noBackupFilesDir/approval-keys/<bridgeId>.active`, 별칭만 담음)을 새 별칭으로 바꾸고 이전 키를 지운다. 취소·실패면 새 키만 지우고 이전 키는 그대로 커밋된 채 남는다. Keystore 는 항목 이름을 바꿀 수 없어서 "임시 별칭 → 교체"를 색인으로 한다. 따라서 §3 의 "이전 키를 지우고 새 키를 만든다"는 Android 에서 "새 키가 등록된 뒤에 이전 키를 지운다"이다. 색인이 없거나 손상되었거나 없는 키를 가리키면 `none` 이다(S7 이전 개발 빌드의 키는 다시 등록).
  - **Bridge 쪽 흐름:** 이전 키를 남겨도 문제가 없다. 새 SPKI 는 Dart 가 `approvalKey.enroll` 로 보내야 Bridge 에 `pending` 으로 들어가고, PC 소유자가 6자리 코드를 확인해 승인해야 `approved` 가 된다(PROTOCOL §10.3). 그 전까지 Bridge 는 이전 키로 서명을 검증하므로 폰에 이전 키가 남아 있는 편이 맞다. 폰에서 새 키가 커밋된 뒤 Dart 가 보내지 못하면 Bridge 의 이전 키와 폰의 새 키가 달라 서명이 거부되며, 다시 등록하면 된다(이전과 같음).
- **`sign`:** 메인 스레드에서 인자 확인 → `SHA-256(text)==textDigest`(상수 시간, `MessageDigest.isEqual`) → `expiresAt`+30초. 여기서 실패하면 키를 열지도 프롬프트를 띄우지도 않는다. 그 뒤 커밋된 키의 `KeyInfo` 확인 → BiometricPrompt(제목 "AGETTALK <종류> 승인", 설명: 대상 120자·호스트 키 80자·명령 200자를 보이게 하기 규칙으로. 보이게 하기는 한 글자를 최대 10자로 늘리므로 보이는 길이도 대상 240·호스트 키 160·명령 400 UTF-16 단위로 자르고(바꾼 글자는 쪼개지 않음), 설명 전체는 1,000자 미만이다(#6). 어느 값이든 잘리면 마지막 줄은 늘 `(전체 내용은 앱 화면에서 확인)`), 돌아온 뒤 만료를 다시 확인, 서명, DER(0x30)·72 B 이하·공개 키 검증 뒤 반환. 승인 프롬프트는 한 번에 하나(`busy`).
- **채널 응답(`PromptGate`):** 프롬프트를 띄우는 호출(`approvalKey.create`/`sign`, `appLock.authenticate`)은 종류마다 한 번에 하나이고 정확히 한 번 답한다. 시작하다 예외가 나면 진행 표시를 풀고 그 오류가 답이 된다. 엔진 종료(`dispose`)는 진행 중인 호출을 답 없이 끝내고(Dart 가 없음) 프롬프트를 취소한다.
- **오류:** BiometricPrompt 취소·사용자 취소·음성 버튼·시간 초과 → `approval.cancelled`, 잠김 → `approval.locked_out`, 생체·기기 자격 없음 → `approval.no_credential`, `KeyPermanentlyInvalidatedException` → `approval.key_invalidated`, 키 없음 → `key.missing`, `KeyInfo` 정책 위반 → `key.not_hardware_backed`. 생체가 맞지 않음(`onAuthenticationFailed`)은 답이 아니며 프롬프트가 남아 다시 시도할 수 있다.
- **API 30+ 기기 PIN 대체(#3, 소유자 결정으로 유지):** 승인 키는 기기 PIN·패턴·암호로도 쓸 수 있다. **남은 위험:** 옆에서 PIN 을 훔쳐본 사람이 잠금이 풀린(또는 훔친) 폰으로 승인할 수 있다. 생체만 쓰는 키보다 약하며, 생체 무효화(`setInvalidatedByBiometricEnrollment`)는 PIN 경로를 막지 않는다. 줄이는 것: 매번 인증(재사용 0), 프롬프트에 대상·명령 표시, Bridge 의 30초·1회 challenge, PC 쪽 승인 키 폐기. 생체만으로 바꾸려면 `AUTH_DEVICE_CREDENTIAL` 을 빼고 정책의 요청 형식을 같이 바꾼다.
- **`credential.delete` (#7):** `CredentialManager.remove` 가 기기 키 다음에 그 브릿지의 승인 키(커밋된 것과 끊긴 등록의 남은 키 모두)와 색인을 지우고, 그 뒤에 기록을 지운다. 승인 키 삭제가 실패하면 기록이 남아 다시 지울 수 있다.
- **`privacy.setSecure`:** `FLAG_SECURE` 를 `MainActivity.onCreate`(첫 프레임 전)에서 켜고 앱 내내 둔다. Android 에는 iOS `setSnapshotBlur` 같은 앱 전환 화면 가림이 따로 없고, 최근 앱 썸네일은 Flutter 가 가림 화면을 그리기 전에 찍히기 때문이다. `{enabled:false}` 는 기준값(켜짐)을 유지한다(`SECURE_BASELINE` 상수 하나로 바꿀 수 있음). 그래서 사용자는 이 앱의 어느 화면도 캡처할 수 없다.
- **클립보드:** 넣을 때 `ClipDescription` extras 에 `EXTRA_IS_SENSITIVE` 와 128비트 무작위 표식을 넣는다. 만료(앱 타이머)·잠금·엔진 종료 때 현재 클립의 **설명만**(표식·라벨) 읽어(내용을 읽지 않으므로 붙여넣기 알림 없음) 우리 것일 때만 `clearPrimaryClip()`. Android 10+ 는 포커스 없는 앱에 클립보드를 보여 주지 않으므로, 백그라운드에서는 비우지 않고 기다렸다가 창이 포커스를 다시 얻을 때 확인한다.
  - **엔진 종료·프로세스 종료(#2):** 복사할 때 `{표식, 만료 시각}`(클립 내용 없음)을 `noBackupFilesDir/clipboard-pending` 에 저장하고, 정리되면(비웠거나 다른 클립으로 바뀜) 지운다. 엔진 종료 때 포커스가 있고 우리 것이면 바로 비운다. 아니면 기록이 남아 다음 시작에서 "비울 차례"로 읽히고 첫 포커스 때 정리된다(만료 전이어도 비운다).
  - **표식 유실(#9):** 설명 extras 가 사라졌어도 라벨이 우리 것(`AGETTALK`)이고 저장된 만료 시각이 지나지 않았으면 우리 것으로 본다. 클립 내용은 읽지 않는다. **남은 위험:** 그 사이 다른 출처가 정확히 같은 라벨로 extras 없이 복사한 클립도 지워질 수 있고, 만료 뒤에 돌아오면 표식을 잃은 우리 클립은 남는다.
  - **남은 틈:** 사용자가 복사한 뒤 다른 앱으로 가서 돌아오지 않으면 우리 항목은 만료가 지나도 남는다(민감 표시로 미리보기·키보드 기록에서는 가려진다. Android 13+ 는 1시간 뒤 OS 가 지운다). 다음에 앱을 열어 포커스를 얻으면 정리된다.
- **로그:** Kotlin 보안 코드에 `Log`·`println`·`printStackTrace` 가 없고 OkHttp 로깅 인터셉터도 없다(`ws.send` 프레임·`secret.submit` 포함).
- **시험(JVM, 실기기 아님):** `ApprovalSigningInputTest`(§10.3 벡터 413 B·`5e66dd52…12d5`, 필드 변경, 보이게 하기 벡터, 잘림 표시, 숨은 글자 확장 뒤 길이 상한과 잘림 줄, 만료), `ApprovalKeysTest`(소프트웨어 키·가짜 프롬프트: PoP·서명 검증, 재등록은 성공 뒤에만 이전 키 삭제, 취소·검증 실패·정책 실패면 새 키 없음·이전 키 유지, 72 B 초과·DER 아님 거부, digest 불일치·만료는 키 사용·프롬프트 전에 거부, 프롬프트 뒤 만료, `status` 는 signer 를 쓰지 않음, 취소·무효·없음 코드), `ApprovalKeyPolicyTest`(`KeyInfo` 판단, 색인 파일), `PromptGateTest`(`busy`·한 번만 답·시작 예외 뒤 해제·`dispose`, BiometricPrompt 코드 대응, `onAuthenticationFailed` 뒤 재시도), `OwnClipTest`(저장된 비우기 정리·표식 유실·파일), `CredentialManagerTest`(`listReturnsReadableRecordsInBridgeOrder`, `removeAlsoDeletesTheBridgesApprovalKeys`). Keystore·`KeyInfo` 실제 값·BiometricPrompt·클립보드·`FLAG_SECURE` 는 실기기에서 확인해야 한다.

## 9. QR 카메라 스캔 (`qr.*`, 2026-12-03)

상태: Android 구현·빌드 확인(**실기기 미검증**), iOS **미검증 (Mac 빌드 필요)**. 붙여넣기는 대체 경로로 남는다(권한 거부, 카메라 없음).

| 메서드 | 인자 → 응답 |
|---|---|
| `qr.scan` | `{}` → `{text: String}`(정확히 한 키, 비어 있지 않음) 또는 `null`(취소) |
| `qr.cancel` | `{}` → `null`. 진행 중인 스캔을 끝내며 그 스캔의 응답은 `null`. 없으면 아무것도 하지 않는다 |

- **오류 코드:** `qr.no_camera`, `qr.permission_denied`(Android: 다음에 다시 물을 수 있음), `qr.permission_permanently_denied`(Android: "다시 묻지 않음"·두 번 거절·설정에서 끔. 첫 대화 상자를 답 없이 닫은 Android 11+ 도 여기로 올 수 있어 문구가 "설정에서 허용"과 "붙여넣기"를 함께 안내한다. iOS: 거절·제한은 모두 이것. iOS 는 한 번만 묻는다), `qr.camera_failed`, `qr.too_large`(UTF-8 4096 B 초과, `ProtocolLimits.maxQrPayloadBytes`; 내용은 버린다), 동시 호출 `busy`. Dart 는 응답 길이를 다시 확인한다.
- **비밀:** `text` 에는 1회용 페어링 토큰이 있다. 네이티브는 응답에만 넣고 로그·저장·복사하지 않는다(Kotlin `QrDecoder.Outcome.Text` 는 data class 가 아니어서 `toString` 에도 없다). Dart 는 곧바로 `QrPairingPayload.parse` 에 넘기고 입력창에 넣지 않는다. 페어링 QR 이 아니면 그 내용(키 이름 등)을 화면에 옮기지 않고 오류 코드만 보인다.
- **QR 만:** Android 는 ZXing `QRCodeReader` 만 쓰고(다른 바코드는 읽지 않음), QR 이 없는 프레임은 무시한다. iOS 는 `AVCaptureMetadataOutput.metadataObjectTypes = [.qr]`.
- **생명 주기·잠금(`lib/ui/privacy.dart`):** 스캐너는 새 Activity·대화 상자 창·presented view controller 가 아니라 **같은 창에 얹은 뷰**다. 그래서 Flutter 생명 주기가 바뀌지 않아 앱이 잠기거나 페어링 화면 상태가 지워지지 않는다. 권한 대화 상자는 Android 에서 `onPause`(→ `inactive`, 가림만), iOS 에서 resign active(→ `inactive`)만 일으킨다. 사용자가 실제로 앱을 떠나면(Android `onStop`, iOS `didEnterBackground`) 스캔을 취소(`null`)하고 카메라를 놓는다. 이때 Flutter 는 평소처럼 `paused` 로 잠그며, 돌아왔을 때 스캐너가 잠금 화면을 덮지 않는다.
- **화면 보호:** Dart 는 스캔하는 동안 `privacy.setSecure{enabled:true}` 를 잡는다(`PrivacyChannel.retainSecure`). Android 는 스캐너를 열 때 `FLAG_SECURE` 를 다시 켜고, 미리보기를 `TextureView`(`PreviewView` COMPATIBLE)로 그려 같은 창 표면에 들어가게 한다(별도 표면인 `SurfaceView` 를 쓰지 않음). iOS 는 스캐너 뷰를 `PrivacyShield` 덮개 아래에 넣고, 나중 덮개는 그 위에 얹힌다(녹화·미러링·앱 전환 화면에서 미리보기도 가림. 스크린샷은 iOS 에서 막을 수 없음, 기존 한계).
- **취소 경로:** 화면의 "취소" 버튼, 뒤로(Android 13+ `OnBackInvokedCallback` `PRIORITY_OVERLAY`, 그 이전은 `onBackPressed`), VoiceOver 두 손가락 Z(iOS), `qr.cancel`(페어링 화면이 닫힐 때), 백그라운드. 엔진 종료(Android `cleanUpFlutterEngine`)는 응답 없이 닫는다.
- **파일:** Android `QrScanner.kt`(권한·CameraX·화면), `QrDecoder.kt`(순수 ZXing 해석, JVM 시험 `QrDecoderTest`), `MainActivity.kt`(권한 결과·`onStop`·뒤로 전달). iOS `Runner/Security/QrScanner.swift`, `Info.plist` `NSCameraUsageDescription`. Dart `lib/security/qr_scanner.dart`, `lib/ui/screens/pairing_screen.dart`, 시험 `test/ui/pairing_scan_test.dart`.
- **의존성(Android):** CameraX 1.5.3(`camera-core`·`camera-camera2`·`camera-lifecycle`·`camera-view`), ZXing `core` 3.5.4. ML Kit·Play 서비스·pub.dev 스캐너 플러그인은 쓰지 않는다. 이유와 전이 의존성은 `THIRD_PARTY.md`.
