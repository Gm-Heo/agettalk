# Mobile approval key MethodChannel contract (S6a → S7 Android, S8 iOS)

2026-12-03 · Decided in S6a (Dart). Native implementation is S7 (Kotlin) and S8 (Swift). Protocol basis: `docs/PROTOCOL.md` §10.3. Dart side: `apps/mobile/lib/security/approval_key.dart`, signing input assembly `apps/mobile/lib/protocol/approve_v1.dart`, test fake `apps/mobile/lib/dev/fake_approval_key_store.dart`.

## 1. Principles

- The approval key is an ECDSA P-256 hardware key **separate** from the device TLS key. Every use requires user authentication (biometrics or the OS device PIN/password). The app-made PIN is not used.
- **Dart does not pass the bytes to be signed.** `approvalKey.sign` receives the *fields* of the challenge, and the native side assembles the §10.3 signing input itself. No method that signs arbitrary bytes is created.
- The signature is ASN.1 DER `ECDSA-Sig-Value`, with SHA-256 applied **once** to the signing input (Android `SHA256withECDSA`, iOS `.ecdsaSignatureMessageX962SHA256`). It is not pre-hashed and passed in.
- Errors pass only fixed codes (no exception messages or field values). Field values (especially `text`) are not written to logs.

## 2. Channel

- Channel: the existing `MethodChannel('io.initl.agettalk/security')` (`NativeSecurityChannel`).
- **Single list of method names:** `apps/mobile/lib/security/channel_methods.dart` (`ChannelMethods`). Dart calls only through these constants. The test `test/security/channel_methods_test.dart` checks (1) that no method name is written as a string in lib, (2) that the `case`s in iOS `SecurityChannels.swift` exactly match `ChannelMethods.ios`, and (3) that Android `SecurityChannels.kt` matches `ChannelMethods.all` minus the iOS-only name (`privacy.setSnapshotBlur`) (after S7, `androidPendingS7` is empty). (2026-12-03 security review M1: mismatch between Dart `privacy.setSnapshotBlur` and Swift `screen.setSecure`.)
- Right now, Dart's `NativeSecurityChannel.isSupported` is true only for Android. **When S8 adds the iOS implementation, this condition must be widened to include iOS** (until then, iOS returns `platform.unsupported`).
- Key alias (Android proposal): `agettalk.approve.<bridgeId lowercase>.<128-bit random hex>`. One key per bridge. iOS uses a Keychain tag with the same meaning.
- Types: based on StandardMessageCodec. `bytes` = Dart `Uint8List` ↔ Kotlin `ByteArray` ↔ Swift `FlutterStandardTypedData`. An `int` arrives as Kotlin `Int`/`Long` or Swift `NSNumber` depending on the value, so it is received as `Number`, converted to 64-bit, and negative values are rejected.
- The response map must have **exactly** the keys below. If it has extra keys, is missing keys, or has different types, Dart fails with `platform.malformed_reply`.

## 3. Methods

### `approvalKey.create`

| Argument | Type | Meaning |
|---|---|---|
| `bridgeId` | String | lowercase UUID |
| `deviceId` | String | deviceId from hello |

Action: deletes this bridge's previous approval key and creates a new one. With that key it signs `LP("agettalk-approve-enroll-v1") ‖ LP(bridgeId) ‖ LP(deviceId) ‖ LP(spkiDer)` (proof of ownership for approval key enrollment in §10.3). Since key use requires user authentication, this call also shows the OS prompt (example text: "AGETTALK approval key enrollment").

Response: `{spkiDer: bytes(91), popSignature: bytes(≤72, DER)}`. `spkiDer` is `3059301306072a8648ce3d020106082a8648ce3d030107034200` + `04‖X‖Y`. Dart checks the format again.

(The instruction said "return the SPKI", but the enrollment message `approvalKey.enroll` requires an ownership proof signature, and there is no method that signs bytes chosen by Dart, so the PoP signature is created in the same call.)

### `approvalKey.sign`

| Argument | Type | In the signing input |
|---|---|---|
| `bridgeId` | String | `LP(bridgeId)` |
| `deviceId` | String | `LP(deviceId)` |
| `challengeId` | String | `LP(challengeId)` |
| `requestId` | String | `LP(requestId)` |
| `kind` | String | `LP(kind)`: only `ssh.connect`·`ssh.exec`·`db.connect`·`db.query` are allowed |
| `roomId` | String | `LP(roomId)` |
| `sessionId` | String | `LP(sessionId)` |
| `generation` | int (≥0) | `LP(u64be(generation))` (8 B) |
| `target` | String | `LP(target)` |
| `profileId` | String | `LP(profileId)` |
| `profileDigest` | bytes(32) | `LP(profileDigest)` (Dart decodes the `sha256:` hex from the wire) |
| `cwd` | String (may be empty) | `LP(cwd)` |
| `keyId` | String (`""` if absent) | `LP(keyId)` |
| `keyFingerprint` | String (`""` if absent) | `LP(keyFingerprint)` (L3, 2026-12-08): the OpenSSH public key fingerprint of the SSH key that `keyId` refers to (`SHA256:` + 43 base64 characters). If it is present only together with `keyId`, or its format differs, `invalid_argument` |
| `hostKey` | String (`""` if absent) | `LP(hostKey)` |
| `text` | String (`""` for connection approval) | In the signature: `LP(SHA-256(text))` |
| `textDigest` | bytes(32) | The native side compares it with `SHA-256(UTF-8(text))` in constant time. If different, `approval.digest_mismatch`, and no prompt is shown |
| `nonce` | bytes(32) | `LP(nonce)` |
| `expiresAt` | String | `LP(expiresAt)` (wire string as-is, `YYYY-MM-DDTHH:MM:SS.mmmZ`) |

Order (exactly): `LP("agettalk-approve-v1") ‖ bridgeId ‖ deviceId ‖ challengeId ‖ requestId ‖ kind ‖ roomId ‖ sessionId ‖ u64be(generation) ‖ target ‖ profileId ‖ profileDigest ‖ cwd ‖ keyId ‖ keyFingerprint ‖ hostKey ‖ SHA-256(text) ‖ nonce ‖ expiresAt`. All strings are UTF-8, `LP(x)` = u32 big-endian length ‖ x.

What the native side does:
1. Check argument types and lengths (byte fields 32 B, `kind` list, `generation` ≥ 0). Otherwise `invalid_argument`.
2. Check `SHA-256(text) == textDigest`.
3. (Added 2026-12-03) Check `expiresAt`: if the format is wrong, `invalid_argument`; if now is later than `expiresAt` + 30 seconds (allowing for clock difference between phone and PC), `approval.expired`, and no prompt is shown. Check once more right before signing, after returning from the prompt. The reference clock is Bridge (monotonic, 30 seconds); this check is defense in depth against stale challenges.
4. The OS prompt shows the kind, `target`, (for SSH) `hostKey`, (for a key connection) `keyFingerprint` (`SSH 키 지문: …`), and (for a command) the beginning of `text` (about 200 characters). Invisible characters are converted by the **"make visible" rule** below. If any value was truncated, the last line gets (see the full content in the app screen) (「전체 내용은 앱 화면에서 확인」). Passes Android `BiometricPrompt` + `CryptoObject(Signature)` and iOS `LAContext` (reuse time 0) to the key operation.
5. Assemble the input from the fields and sign. The assembled bytes are discarded after signing.

**"Make visible" rule** (「보이게 하기」 rule) (Dart approval sheet `revealHidden` = iOS `ApprovalPrompt.reveal` = S7 Kotlin): LF becomes `↵` followed by an actual line break; TAB and the next character become `⟨U+XXXX⟩` (uppercase hex, at least 4 digits); everything else stays as is. Nothing is deleted, so the visible characters map 1:1 to the signed bytes. The characters in question are the same list that Bridge removes from remote text (PROTOCOL §10.9, Rust `keep`): C0/C1 control characters and DEL, U+00AD, U+034F, U+0600–0605, U+061C, U+06DD, U+070F, U+0890–0891, U+08E2, U+180E, U+200B–200F, U+2028–202E, U+2060–2064, U+2066–206F, U+FEFF, U+FFF9–FFFB, U+110BD, U+110CD, U+13430–1343F, U+1BCA0–1BCA3, U+1D173–1D17A, U+E0000–E007F (tag). This list is used rather than a general category table, so that the Unicode versions of each language do not cause mismatches. Test vector: `ls` LF `rm` U+202E `x` TAB U+200B U+E0041 CR U+2028 `é` → `ls↵` (line break) `rm⟨U+202E⟩x⟨U+0009⟩⟨U+200B⟩⟨U+E0041⟩⟨U+000D⟩⟨U+2028⟩é` (Dart `test/ui/security_review_ui_test.dart`, Swift `testRevealRuleMatchesDart`).

Response: `{signature: bytes(≤72, DER, starting with 0x30)}`.

What Dart guarantees (do not trust it on the native side; defense in depth): it is called only after the screen has drawn the challenge; once per challenge; within 30 seconds of receipt; only for challenges of connections and commands this phone started; and only when `bridgeId` and `deviceId` match hello.

### `approvalKey.delete`

Argument `{bridgeId}`. Response `null`. Succeeds even if the key does not exist.

### `approvalKey.status`

Argument `{bridgeId}`. The response is one of the following:
- `{state: "none"}`
- `{state: "invalidated"}`: the key exists but the OS has invalidated it (biometric information added or removed, device lock reset). It must be deleted and registered again.
- `{state: "ready", spkiDer: bytes(91)}`

## 4. Error codes (PlatformException.code)

In addition to the existing codes (`invalid_argument`, `internal`, `busy`, `key.*`), the following are used. They are included in Dart `SecurityErrorCodes.native`.

| Code | Meaning |
|---|---|
| `approval.cancelled` | The user cancelled the prompt. Dart shows "Declined" (「거절」) and sends nothing |
| `approval.no_credential` | Device lock (PIN or biometrics) is not set up |
| `approval.key_invalidated` | The key was invalidated by the OS |
| `approval.digest_mismatch` | `textDigest` differs from `text` |
| `approval.locked_out` | Biometric lockout (too many attempts). This code is used when OS device authentication cannot be used instead |
| `approval.expired` | (2026-12-03) `expiresAt` + 30 seconds has passed. No prompt or signature. Dart shows "Approval time expired" (「승인 시간 만료」) |
| `key.missing` | This bridge has no approval key |
| `key.not_hardware_backed` | A hardware-protected key cannot be created (no fallback to a software key) |

## 5. Dart limits for passwords (`secret.submit`)

- Input: exists only in the controller of `SecretInput` (`lib/session/secret_input.dart`). The input field is obscured, with suggestions, auto-correct, and IME personalization learning turned off, no autocomplete, and no select/copy menu. It is cleared on submit and cancel, and when the app is not `resumed` (`SecretInputGroup`), everything is cleared.
- Sending: the value is taken out and immediately turned into a `secret.submit` frame, sent once per `(attemptId, field)`. Even if it fails, it is not sent again (a new connection attempt is needed). Only a "Sent" (「보냄」) marker (field name) is left in the chat record. No `toString` of any model contains the value (test `secrets never reach logs or any toString`).
- **What cannot be guaranteed:** a Dart `String` is immutable, and until the GC moves it or frees it, it can remain in memory and cannot be zeroed. Copies may remain in: the previous `TextEditingValue`, engine and platform IME buffers, the frame string made by `jsonEncode`, the Kotlin `String` passed to native through `ws.send`, and OkHttp·TLS buffers. So the only guarantee is not to hold the value for long and not to increase the number of copies.
- **Requests to S7·S8:** do not log the `secret.submit` frame in `ws.send` (no OkHttp logging interceptor); `FLAG_SECURE` (Android) on the secret input and result screens, and app-switcher screen obscuring (iOS).

## 7. Other methods (2026-12-03 security review)

| Method | Args → response | iOS (S8) | Android |
|---|---|---|---|
| `privacy.setSecure` | `{enabled: bool}` → `null` | Obscure during screen recording and mirroring | S7: `FLAG_SECURE`. Always on from app start (`MainActivity.onCreate`); `false` does not turn it off (§8) |
| `privacy.setSnapshotBlur` | `{enabled: bool}` → `null` | Obscure the app-switcher screen (on by default; Dart turns it on at start) | None (not created) |
| `appLock.authenticate` | `{reason: String ≤256 B}` → `{ok: bool}` | `LAContext` (new each time, reuse 0) `.deviceOwnerAuthentication`. Cancel or failure = `{ok:false}`; no device passcode = `approval.no_credential`; locked = `approval.locked_out`; concurrent call = `busy` | S7: platform BiometricPrompt, new each time, no CryptoObject. API 30+ `BIOMETRIC_STRONG or DEVICE_CREDENTIAL`; API 29 `setDeviceCredentialAllowed(true)`. Code mapping is the same as iOS |
| `clipboard.copySensitive` | `{text: String, expirySeconds: int 1..600}` → `null` | `UIPasteboard` `.localOnly` + `.expirationDate`; remembers the `changeCount` after insertion | S7: `ClipDescription.EXTRA_IS_SENSITIVE` + a random marker in the description extras; expiry by an app timer |
| `clipboard.clearOwn` | `{}` → `null` | Clears only if `changeCount` is the same (only if no other copy happened in between). Does not read (no paste notification) | S7: clears only if the marker in the description (`ClipDescription`) is the same. Does not read content. Since it is in the background and cannot be seen, it is not cleared; it is checked when focus is regained (§8) |
| `credential.list` | `{}` → `[{bridgeId, deviceId}]` (max 64, exactly two keys) | Only readable records, in bridgeId order. pin, alias, address, and certificate are not included | S7: same rule (damaged records are skipped) |
| `credential.delete` | `{bridgeId}` → `null` | Deletes the device key, certificate, approval key, and record (since 2026-12-03 includes the approval key, same as Android). Unverified (Mac build required) | Device key, approval key, and record (existing) |
| `credential.commit`'s `displayName` | Optional argument `displayName: String` (1..256 B UTF-8; Dart checks the name rules) | Saved as base64 on line 8 of the v2 record | Same. v2 record (`agettalk-credential-v2`, 9 lines) |
| `credential.get`'s `displayName` | If the record stores a name, the response has an extra `displayName: String`. v1 records (no name) have no such key | Reads both v1 and v2 | Same |

- **Unknown methods:** the native side answers `notImplemented` (Dart `MissingPluginException`). Dart does not pass it silently: screen protection records the name in `PrivacyChannel.missing`, and the room screen shows a warning "Screen protection not implemented" (「화면 보호 미구현」). `credential.list` is treated as an empty list. `appLock.authenticate` follows the rule below.
- **`appLock.authenticate` (after S7):** the fallback that opened without authentication (a warning "Device authentication not implemented (S7)" (「기기 인증 미구현 (S7)」) and an "Open without authentication" (「인증 없이 열기」) button) has been removed. On any platform, `notImplemented`, an error, `{ok:false}`, or a format error keeps the lock in place.
- **Clipboard fallback:** Dart puts the text in via Flutter `Clipboard` only when the native side is `notImplemented`, and overwrites it with an empty string when locked and 60 seconds later (no sensitive marking or expiry). If the native `clipboard.clearOwn` returns an error, it does not overwrite (so it does not erase another app's copy).

## 6. Test vectors

The §10.3 vector (413 B, SHA-256 `5e66dd52…12d5`; before L3 on 2026-12-08, 409 B `b007008d…b315`) is reproduced with the same fields in the Kotlin JVM test (S7) and the Swift test (S8). Dart: `apps/mobile/test/protocol/approve_v1_test.dart`.

The vectors for gated kinds (`delegation.approve`·`schedule.approve`·`agent.confirm`, PROTOCOL §13.2) are in `gatedVectors` in `docs/security/approve-v1-vectors.json` (2026-12-09). From 2026-12-10, native also accepts these kinds (`ORCH_KINDS`/`orchKinds`), so Kotlin `ApprovalVectorsTest` and Swift `ApprovalSigningInputTests` compare these vectors byte by byte (Swift runs only on a Mac). Native has no text builder for these kinds (none is needed: native receives `text` and only checks the digest).

## 8. Android implementation (S7, 2026-12-03, reflecting security review)

Files: under `android/app/src/main/kotlin/io/initl/agettalk/security/`: `ApprovalSigningInput.kt` (signing input, make-visible, expiry; pure Kotlin), `ApprovalKeys.kt` (flow), `ApprovalKeyPolicy.kt` (`KeyInfo` judgement and commit index; pure), `KeystoreApprovalKeys.kt` (Keystore), `BiometricPrompts.kt` (platform BiometricPrompt, `PromptAnswer`·`PromptCodes` pure), `PromptGate.kt` (one channel reply · `busy`; pure), `SensitiveClipboard.kt` (`OwnClip` pure judgement + storage + clipboard), `SecurityChannels.kt`, `MainActivity.kt`. No new downloads (AndroidX biometric is also not used).

- **Keys:** alias `agettalk.approve.<bridgeId>.<32 hex>`, P-256, `PURPOSE_SIGN`, `DIGEST_SHA256` only; StrongBox → TEE, once (`StrongBoxFallback` reused; software or unknown level gives `key.not_hardware_backed`). `setUserAuthenticationRequired(true)`, `setInvalidatedByBiometricEnrollment(true)`.
  - API 30+: `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG or AUTH_DEVICE_CREDENTIAL)` — authentication every time; device PIN fallback allowed (owner decision).
  - API 29 (minSdk): the platform cannot bind device PIN authentication to key operations, so **Class 3 biometrics only**, every time. If there is no strong biometric, `approval.no_credential`.
  - **Checking `KeyInfo` after creation (S7 review #1, `ApprovalKeyPolicy`):** the level must be secure hardware; both `isUserAuthenticationRequired` and `isUserAuthenticationRequirementEnforcedBySecureHardware` must be true; `userAuthenticationValidityDurationSeconds` must be 0 (API 29–30 report "every time" as -1, so 0 or less); and on API 30+ `userAuthenticationType` must match exactly the requested `BIOMETRIC_STRONG|DEVICE_CREDENTIAL` (3). Otherwise the key is deleted and `key.not_hardware_backed` is returned. `sign` and `status` use the same judgement. The device TLS key (`AndroidDeviceKeys`) has no user authentication (reconnection happens without a person; ADR-0005), so, as now, only its level is checked.
  - The self-test at creation checks the key format and `initSign`, and finishes that operation right away with `sign()`. Without authentication it must fail, and when it fails the operation also ends (no operation left stuck in Keystore, #8). If signing succeeds without authentication, the hardware is not enforcing authentication, so `key.not_hardware_backed`.
  - Adding or removing biometric information (or turning off the screen lock) permanently invalidates the key. `sign` returns `approval.key_invalidated`. `status` reads only `KeyInfo` and the certificate and does not start a Keystore operation (#8), so it reports `invalidated` only when the OS rejects even `KeyInfo`; otherwise the first `sign` reveals it. The user must register again and approve again on the PC (unlike iOS `.userPresence`).
  - Key attestation is not sent: the `create` response must be exactly `{spkiDer, popSignature}`, and Bridge does not verify it either. To include it, the contract, Dart, and Bridge must be changed together (follow-up).
- **`create` (#4, #5):** checks the screen lock (`KeyguardManager.isDeviceSecure`) and `BiometricManager.canAuthenticate` (API 30+ uses the same `BIOMETRIC_STRONG|DEVICE_CREDENTIAL` as the key; API 29 has no `canAuthenticate(int)`, so `canAuthenticate()` is used; any failure is `approval.no_credential`) **before creating or deleting any key** → deletes only leftover keys of an enrollment that was interrupted last time → creates a key with a new alias and checks `KeyInfo` → BiometricPrompt (`CryptoObject`, "AGETTALK approval key enrollment") → PoP signature → verifies with the public key → only on success, changes the commit index (`noBackupFilesDir/approval-keys/<bridgeId>.active`, which holds only the alias) to the new alias and deletes the old key. On cancel or failure, only the new key is deleted, and the old key remains as committed. Keystore cannot rename entries, so "temporary alias → replace" is done through the index. Therefore, "delete the old key and create a new one" in §3 means on Android "delete the old key after the new key has been registered". If the index is missing, damaged, or points to a key that does not exist, the state is `none` (keys from development builds before S7 must be registered again).
  - **Bridge side flow:** leaving the old key in place causes no problem. The new SPKI reaches Bridge as `pending` only when Dart sends it with `approvalKey.enroll`; the PC owner must check the 6-digit code and approve it before it becomes `approved` (PROTOCOL §10.3). Until then Bridge verifies signatures with the old key, so it is correct for the old key to remain on the phone. If Dart fails to send after the new key is committed on the phone, Bridge's old key and the phone's new key differ and signatures are rejected; registering again fixes it (same as before).
- **`sign`:** on the main thread, check arguments → `SHA-256(text)==textDigest` (constant time, `MessageDigest.isEqual`) → `expiresAt` + 30 seconds. If any of this fails, the key is not even opened and no prompt is shown. Then check `KeyInfo` of the committed key → BiometricPrompt (title "AGETTALK <kind> approval" (「AGETTALK <종류> 승인」); description: target up to 120 characters, host key 80, command 200, all through the make-visible rule. Since make-visible can expand one character to up to 10 characters, the visible lengths are also cut to target 240, host key 160, and command 400 UTF-16 units (changed characters are not split), and the whole description is under 1,000 characters (#6). If any value is truncated, the last line is always (see the full content in the app screen) (「전체 내용은 앱 화면에서 확인」)) → after returning, check expiry again, sign, and after verifying DER (0x30), ≤72 B, and the public key, return. Only one approval prompt at a time (`busy`).
- **Channel replies (`PromptGate`):** calls that show a prompt (`approvalKey.create`/`sign`, `appLock.authenticate`) run one at a time per kind and answer exactly once. If an exception occurs while starting, the progress display is cleared and that error becomes the answer. Engine shutdown (`dispose`) ends an in-progress call without an answer (Dart is gone) and cancels the prompt.
- **Errors:** BiometricPrompt cancel, user cancel, the negative button, timeout → `approval.cancelled`; locked out → `approval.locked_out`; no biometric or device credential → `approval.no_credential`; `KeyPermanentlyInvalidatedException` → `approval.key_invalidated`; no key → `key.missing`; `KeyInfo` policy violation → `key.not_hardware_backed`. A biometric mismatch (`onAuthenticationFailed`) is not an answer; the prompt stays and can be retried.
- **API 30+ device PIN fallback (#3, kept by owner decision):** the approval key can also be used with the device PIN, pattern, or password. **Remaining risk:** someone who sees the PIN over the shoulder can approve with an unlocked (or stolen) phone. It is weaker than a biometric-only key, and biometric invalidation (`setInvalidatedByBiometricEnrollment`) does not block the PIN path. Mitigations: authentication every time (reuse 0), target and command shown in the prompt, Bridge's 30-second single-use challenge, and revocation of the approval key on the PC side. To switch to biometrics only, remove `AUTH_DEVICE_CREDENTIAL` and change the requested format in the policy at the same time.
- **`credential.delete` (#7):** `CredentialManager.remove` deletes, after the device key, that bridge's approval key (both the committed one and leftover keys from interrupted enrollments) and the index, and only then deletes the record. If deleting the approval key fails, the record remains so that it can be deleted again.
- **`privacy.setSecure`:** turns `FLAG_SECURE` on in `MainActivity.onCreate` (before the first frame) and keeps it on for the whole app run. Android has no separate app-switcher screen obscuring like iOS `setSnapshotBlur`, because the recent-apps thumbnail is taken before Flutter can draw the obscuring screen. `{enabled:false}` keeps the baseline (on); it can be changed with the single constant `SECURE_BASELINE`. Therefore the user cannot capture any screen of this app.
- **Clipboard:** when inserting, puts `EXTRA_IS_SENSITIVE` and a 128-bit random marker in the `ClipDescription` extras. At expiry (app timer), lock, or engine shutdown, it reads **only the description** (marker and label) of the current clip (it does not read the content, so there is no paste notification), and calls `clearPrimaryClip()` only if the clip is ours. From Android 10+, the clipboard is not shown to apps without focus, so in the background it does not clear and waits, checking again when the window regains focus.
  - **Engine shutdown and process termination (#2):** when copying, saves `{marker, expiry time}` (no clip content) to `noBackupFilesDir/clipboard-pending`, and deletes it once cleanup is done (cleared or changed to another clip). On engine shutdown, if the app has focus and the clip is ours, it clears immediately. Otherwise the record remains and is read at the next start as "due to be cleared", and is cleaned up at the first focus (cleared even if not yet expired).
  - **Marker lost (#9):** Even if the explanatory extras are gone, if the label is ours (`AGETTALK`) and the stored expiry time has not passed, the clip is treated as ours. The clip content is not read. **Remaining risk:** a clip that another source copied with exactly the same label and without extras in the meantime may also be deleted, and our clip that lost its marker stays in place if it comes back after expiry.
  - **Remaining gap:** If the user copies something and then goes to another app without coming back, our item stays even after expiry (it is hidden from previews and keyboard history by the sensitive flag; on Android 13+ the OS deletes it after 1 hour). It is cleaned up the next time the app is opened and gains focus.
- **Logs:** The Kotlin security code has no `Log`, `println` or `printStackTrace`, and there is no OkHttp logging interceptor (including `ws.send` frames and `secret.submit`).
- **Tests (JVM, not on a real device):** `ApprovalSigningInputTest` (§10.3 vector 413 B, `5e66dd52…12d5`, field changes, the reveal vector, truncation marker, length limit and truncated line after hidden-character expansion, expiry), `ApprovalKeysTest` (software key, fake prompt: PoP and signature verification, re-registration deletes the previous key only after success, on cancel, verification failure or policy failure no new key is created and the previous key is kept, over 72 B and non-DER rejected, digest mismatch and expiry rejected before the key is used or the prompt, expiry after the prompt, `status` does not write the signer, cancelled/invalid/none codes), `ApprovalKeyPolicyTest` (`KeyInfo` decisions, index file), `PromptGateTest` (`busy`, answer only once, release after a start exception, `dispose`, BiometricPrompt code mapping, retry after `onAuthenticationFailed`), `OwnClipTest` (cleanup on stored clear, lost marker, file), `CredentialManagerTest` (`listReturnsReadableRecordsInBridgeOrder`, `removeAlsoDeletesTheBridgesApprovalKeys`). Keystore, actual `KeyInfo` values, BiometricPrompt, clipboard and `FLAG_SECURE` must be verified on a real device.

## 9. QR camera scan (`qr.*`, 2026-12-03)

Status: Android implementation and build confirmed (**not verified on a real device**); iOS **not verified (Mac build required)**. Pasting (붙여넣기) remains as the fallback path (permission denied, no camera).

| Method | Args → response |
|---|---|
| `qr.scan` | `{}` → `{text: String}` (exactly one key, not empty) or `null` (cancelled) |
| `qr.cancel` | `{}` → `null`. Ends the scan in progress; that scan's response is `null`. If there is no scan, does nothing |

- **Error codes:** `qr.no_camera`, `qr.permission_denied` (Android: can ask again next time), `qr.permission_permanently_denied` (Android: "Don't ask again" (다시 묻지 않음), denied twice, or turned off in settings. Android 11+ may also return here when the first permission dialog is closed without an answer, so the message guides the user to both "Allow in Settings" (설정에서 허용) and paste. iOS: refusal and restriction both map here. iOS asks only once), `qr.camera_failed`, `qr.too_large` (over 4096 B in UTF-8, `ProtocolLimits.maxQrPayloadBytes`; the content is discarded), and concurrent calls return `busy`. Dart checks the response length again.
- **Secret:** `text` contains a one-time pairing token. The native side puts it only in the response and does not log, store or copy it (the Kotlin `QrDecoder.Outcome.Text` is not a data class, so it has no `toString` either). Dart passes it straight to `QrPairingPayload.parse` and does not put it in the input field. If the QR is not a pairing QR, its content (such as a key name) is not shown on screen; only the error code is shown.
- **QR only:** Android uses only ZXing `QRCodeReader` (other barcodes are not read) and ignores frames without a QR code. iOS uses `AVCaptureMetadataOutput.metadataObjectTypes = [.qr]`.
- **Lifecycle and lock (`lib/ui/privacy.dart`):** The scanner is a **view overlaid in the same window**, not a new Activity, dialog window or presented view controller. So the Flutter lifecycle does not change, and the app does not lock or lose the state of the pairing screen. The permission dialog causes only `inactive` on Android (`onPause`, occlusion only) and on iOS only resign active (→ `inactive`). When the user actually leaves the app (Android `onStop`, iOS `didEnterBackground`), the scan is cancelled (`null`) and the camera is released. At that point Flutter locks with `paused` as usual, and when the user returns the scanner does not cover the lock screen.
- **Screen protection:** While scanning, Dart holds `privacy.setSecure{enabled:true}` (`PrivacyChannel.retainSecure`). Android turns `FLAG_SECURE` back on when the scanner opens, and draws the preview with `TextureView` (`PreviewView` COMPATIBLE) so it stays on the same window surface (it does not use `SurfaceView`, which is a separate surface). On iOS the scanner view is placed under the `PrivacyShield` cover, and later covers are layered on top (the preview is also hidden in recording, mirroring and app-switcher screens. Screenshots cannot be blocked on iOS; existing limitation).
- **Cancel paths:** the "Cancel" (취소) button on screen, back (Android 13+ `OnBackInvokedCallback` `PRIORITY_OVERLAY`, earlier versions `onBackPressed`), VoiceOver two-finger Z (iOS), `qr.cancel` (when the pairing screen closes), and going to the background. Engine shutdown (Android `cleanUpFlutterEngine`) closes without a response.
- **Files:** Android `QrScanner.kt` (permission, CameraX, screen), `QrDecoder.kt` (pure ZXing decoding, JVM test `QrDecoderTest`), `MainActivity.kt` (permission result, `onStop`, back forwarding). iOS `Runner/Security/QrScanner.swift`, `Info.plist` `NSCameraUsageDescription`. Dart `lib/security/qr_scanner.dart`, `lib/ui/screens/pairing_screen.dart`, test `test/ui/pairing_scan_test.dart`.
- **Dependencies (Android):** CameraX 1.5.3 (`camera-core`, `camera-camera2`, `camera-lifecycle`, `camera-view`), ZXing `core` 3.5.4. ML Kit, Play services and pub.dev scanner plugins are not used. The reasons and transitive dependencies are in `THIRD_PARTY.md`.
