# ADR-0005: Mobile hardware key and mTLS

- Status: **Android implemented, not verified on a real device / blocked** · **iOS not implemented** · 2026-12-01
- Problem: Dart `SecurityContext.useCertificateChain/usePrivateKey` requires the private key bytes → incompatible with non-exportable keys in Secure Enclave/Keystore.
- Decision: Handle TLS natively and communicate with Dart over a platform channel. The private key does not cross the channel.
- On failure: do not claim hardware protection. Do not work around it with software keys, plaintext export, or skipped verification.

## Verification status

| Item | Status |
|---|---|
| pin, CSR, certificate checks, URL, frame limits and UTF-8, key lifecycle, StrongBox fallback decision | JVM unit tests pass (software keys and a fake slot) |
| TLS 1.3 + mTLS: 0 bytes of application data on pin mismatch, client authentication, no resumption | JVM loopback tests pass. **It is JDK TLS (SunJSSE), not Android Conscrypt** |
| Dart channel parsing, pairing flow (ADR-0006), screens | Pass with tests that mock the channel and server. Commitment and SAS match the PROTOCOL §9 vectors |
| `HardwareKeyTlsTest` (androidTest) | Only the APK build is confirmed, **not run** |
| Actual Keystore key generation, StrongBox/TEE level, Keystore signing, Conscrypt mTLS | **Not verified / blocked** (no real device or emulator image) |
| Directory fsync, really disconnecting connections of other engines, blocking app autofill | **Not verified** (not run on Android) |
| Native Kotlin code ↔ actual Rust Bridge: pairing, CSR verification in Rust, WSS, revocation, emergency block, restart | JVM integration tests pass (see "Real Bridge integration test" below). **JDK TLS and software keys; the Dart code and the phone are not included** |
| Whole app (including Dart) and phone ↔ actual Rust Bridge | **Not verified** |
| iOS | **Not implemented** |

## Android design

Code: `apps/mobile/android/app/src/main/kotlin/io/initl/agettalk/security/`

### Keys

- `AndroidKeyStore` EC P-256, purpose is `PURPOSE_SIGN` only.
- Digest is allowed only as `NONE` and `SHA256`.
  - `NONE`: Conscrypt hashes the TLS 1.3 transcript itself and then requests a signature with `NONEwithECDSA` (confirmed in SDK source android-37.0, `CryptoUpcalls.ecSignDigestWithPrivateKey`).
  - `SHA256`: used in the CSR.
- **There is no function to sign bytes chosen by Dart** (`key.sign` removed). This key is the TLS identity. A TLS 1.3 CertificateVerify is also an `ecdsa_secp256r1_sha256` signature over bytes in a fixed format, so if such a function existed, Dart could forge it. Native code builds and signs only the CSR itself. For signing in §5, see "Remaining work."
- Immediately after creating a key, it is signed with `NONEwithECDSA` and verified. If the key cannot be used for TLS, it fails before a one-time token is used.
- **StrongBox fallback:** StrongBox is tried first. If key generation or the signing test above fails with a Keystore error (`GeneralSecurityException`, `ProviderException`, `key.failure`), **the key is deleted and TEE is tried exactly once more** (`StrongBoxFallback`).
  - Reason: some devices may report StrongBox support yet fail to create this key or fail to handle `NONEwithECDSA`, and the exception types cannot reliably tell the cause apart. Handling only `StrongBoxUnavailableException` would leave such devices with no way to pair. A TEE key is also a level that is already allowed.
  - Risk of masking other errors: if the problem is in the Keystore as a whole, it usually fails on TEE as well, and that exception has the StrongBox error attached. If only StrongBox fails temporarily, it becomes a TEE key. The actual security level is shown on screen. Program errors and other error codes are not substituted.
  - Both attempts go through the same signing test and hardware-level check. If the level is `software` or `unknown`, there is no fallback and it is refused. If the failed key cannot be deleted, it is not retried.
- The security level is read from `KeyInfo` (API 31+ `securityLevel`, API 29–30 `isInsideSecureHardware`).
  - API 29–30 cannot distinguish TEE from StrongBox, so it is shown as `unknown_secure`.
  - `software` and `unknown` are refused, and a key just created is deleted. It is checked again for every CSR, signing, and connection.
  - This value is reported by the OS and is **not remote attestation (key attestation).** The Bridge cannot confirm that the key is a hardware key.
- User authentication (biometrics, unlock) is not required, because reconnecting must happen without user action. Whether to require it will be decided separately.

### Server authentication

- The Bridge certificate is self-signed, and its IP or DDNS address may change. Identity is the SPKI pin, not a CA or hostname.
- Verification happens twice. Both compare SHA-256(SPKI) in constant time, and block the connection on failure.
  1. `X509ExtendedTrustManager`: during the handshake. If it fails, the client Finished and HTTP data are not sent.
  2. `HostnameVerifier`: after the handshake, before the request is written. Instead of the hostname, it checks that TLS 1.3 is in use and checks the pin. It is needed because check 1 may not be called when the session is resumed.
- Proof of key possession is handled by the TLS 1.3 CertificateVerify. In JVM tests, a server that copied only the certificate and signed with a different key was rejected even though the pin matched.
- These objects are created anew for each connection attempt and are not registered globally.
- The validity period of the server certificate is not checked. The pin is the identity, and the behavior is the same as Rust `SpkiPinVerifier`.

### Pairing (ADR-0006)

- The commitment contains the raw server SPKI, but the QR contains only its hash. So first, a **connection that only performs the handshake** (`pairing.server_key`) is used to obtain the SPKI whose pin has been verified. No HTTP is sent over this connection, and the message format does not change. On the JVM, it was confirmed that the handshake completes and application data is 0 bytes. The SPKI of the server that answered the CSR and reveal responses must also equal this value.
- `PairingHandshake` enforces the order. A nonce is created anew for each attempt and can be taken out only once, after `serverNonce` and `pairingId` are fixed. reveal follows the same transmission rules as CSR and is not retried.
- `PairingFlow._commit` saves only after both the code match and the approval are confirmed. There is no `await` between the check and the start of the save. If cancellation, expiry, or three errors occur before the save starts, it ends without waiting for a network response, discards a late approval, and deletes the candidate key. If a key was being created, it stops after that call completes.
- Native `credential.commit` does not know whether the code matches. This condition is enforced only in Dart.
- The endpoint must include the port in the original text, and native always passes the port. This is because Dart `Uri` removes `:443` for `https`.

### Connection

- Only TLS 1.3 and HTTP/1.1 are used. Proxies, redirects, cookies, cache, automatic authentication, and connection reuse are all turned off. The CSR and reveal POST bodies are one-shot, so OkHttp does not resend them.
- **Blocking session resumption:** A new `SSLContext` is created for each connection attempt. A cache size of 0 means "unlimited," and because OkHttp enables session tickets per socket on Android 10+, settings alone cannot prevent it. When the context was deliberately shared, on the JVM the client certificate check ran only once in 3 connections. The server also blocks resumption (ADR-0002). `SSLSocket` has no API for sending 0-RTT data.
- **WebSocket limits:** OkHttp does not limit the size of incoming messages and always offers `permessage-deflate`. So an interceptor removes that offer, the server is refused if it uses the extension, and `Response.socket` is wrapped so frame headers are checked first (messages up to 256 KiB, fragments up to 1024).
- **UTF-8:** OkHttp 5.4.0's `WebSocketReader` interprets text messages with Okio `Buffer.readUtf8()` (confirmed in bytecode), and this function replaces invalid bytes with U+FFFD. So the frame checker above checks for strict UTF-8 before interpretation. Characters split at fragment boundaries are also handled, and if invalid, the connection is cut with `ws.protocol`. This check was confirmed by comparing against the JDK's strict decoder.
- **Buffer limits:** Messages that Dart has not yet processed are queued only up to 32 messages or 1 MiB. On reaching the limit, socket reads stop, and if no space is freed within 10 seconds, the connection is dropped (`ws.backpressure`). Outgoing data is also limited to 1 MiB.
- On TLS 1.3, the client's handshake completes before the server verifies the client certificate. So connection success is recorded only after HTTP 101 is received.
- The client sends only the leaf certificate, because the Bridge rejects intermediate certificates.
- The token is placed only in the CSR body or in the `X-Agettalk-Pairing-Token` header of reveal and status. Errors passed over the channel carry only fixed codes; exception messages are neither passed on nor logged.

### Key and certificate lifecycle

The alias is `agettalk.device.<bridgeId>.<random 128-bit hex>`. Each bridge has its own key, and a new candidate key is created for each pairing.

| Situation | Behavior |
|---|---|
| Pairing succeeds | Verify the certificate, atomically replace the record, fsync the directory, and **only then** delete the previous key. Connections that use the previous identity are dropped in all Flutter engines |
| Directory fsync fails | Write the new record but keep the previous key until the next pairing, because the previous record may come back after power is lost |
| Termination between record replacement and deletion of the previous key | Keep the new record. The previous key is deleted at the next pairing |
| Failure or cancellation before replacement | Delete only the candidate key. The existing key and record are unchanged |
| App is forcibly terminated | Leftover candidate keys are deleted when pairing with that bridge next time. A key in use is not deleted |
| Different pin for the same bridgeId | Refuse both before the token is used and when saving. The user must delete the existing registration first (this prevents an existing registration from being replaced by a swapped QR) |
| Record is damaged | Handle as an error, not as "unregistered," and do not clean up keys. It is recovered when the user deletes it |
| Key in use disappears | Fail without recreating it. Pairing must be redone |
| Delete registration | Disconnect that bridge's connections, delete all keys, then delete the record |

- Each Flutter engine creates its own `CredentialManager`, so **one lock is shared across the whole process** (the app has one process). If two engines pair with the same bridge simultaneously, one side's candidate key may be deleted and fail, but a key in use is not deleted.
- `android.system.Os` is used for the directory fsync. On real devices it is **not verified**.
- **Leftover candidate keys (known limitation):** If the app is forcibly terminated and the bridge is not paired again, the candidate key remains in the Keystore. Since there is no record, the app does not connect with this key; it is deleted when the registration is deleted or the app is removed. A feature to clean up all bridges at once was deliberately not added, because if the record folder is different or the record cannot be read, a key in use would also look like a leftover key. In fact, the real-device test below shares the Keystore with the app but uses a separate record folder.
- Even if you pair again or delete the registration on the phone, **the previous device registration on the PC remains.** It must be released separately on the PC.
- Checks before saving: the public key matches the Keystore key; CN and the only SAN URI match the deviceId; EKU is clientAuth only; it is not a CA certificate; digitalSignature is set; it has not expired; the Device CA received with it signed it. `notBefore` is allowed up to 24 hours in the future to account for phone clock error.
- What is saved is bridgeId, pin, alias, deviceId, service address, and certificate; there are no secrets. The location is `noBackupFilesDir`.
- All app data is excluded from backup and device-to-device transfer (`allowBackup=false`, `fullBackupContent`, `dataExtractionRules`).

### Release signing

- Do not use the debug key for release builds. No signing configuration exists yet and no key has been created.
- Flutter also copies unsigned APKs to `flutter-apk/app-release.apk`. So if release signing is missing or is debug signing, `requireReleaseSigning` stops APK and App Bundle packaging. `flutter run --release` also fails. Debug and profile builds do not go through this check.

### Version selection

- **minSdk 29 (Android 10):** This is the first version whose platform TLS supports TLS 1.3 and enables it by default. Supporting lower versions would require bundling a separate TLS library in the app, and it would need separate verification that Keystore keys can be used with that library.
- **OkHttp 5.4.0 (pinned):** A maintained HTTP/WebSocket client. You can specify `SSLSocketFactory` directly, so TLS can be handled by the platform Conscrypt and Keystore keys can be used. 5.4.0 is the latest version that supports compileSdk 36 (from 5.5.0, 37 is required, and AGP 9.1.0 recommends up to 36). The size limit depends on `Response.socket`, so `PinnedTlsTest` must be run again whenever the version is raised.
- BouncyCastle 1.87 is used only in tests and is not included in the app.
- **QR camera (2026-12-03, owner request):** CameraX 1.5.3 (`camera-core`, `camera-camera2`, `camera-lifecycle`, `camera-view`) and ZXing `core` 3.5.4 (pure Java QR decoder) are included at pinned versions. ML Kit, Play services, and pub.dev scanner plugins are not used. 1.5.3 is the latest CameraX that needs only compileSdk 35; from 1.6.0 onward `camera-camera2-pipe`, Dagger, and atomicfu come along. iOS uses only AVFoundation. The channel contract, locking, and screen protection are in `docs/design/mobile-approval-key-channel.md` §9; reasons and licenses are in `THIRD_PARTY.md`.

## Real Bridge integration test

`BridgeInteropTest` (JVM) runs the actual `agettalk-bridge` and operates it through its console, as the PC owner would. If no executable path is specified it is **skipped**, and if it is specified incorrectly it **fails**. Ordinary unit tests do not need Rust. When specified, Gradle does not reuse previous results.

Run these in order in PowerShell. Build without `test-hooks`, then immediately copy it and use the **copy**. `cargo test` can replace `target\debug\agettalk-bridge.exe` with a build that has `test-hooks` enabled, and a running file blocks other builds.

```powershell
cd D:\Project\prj_agettalk
$env:CARGO_BUILD_JOBS = "3"
$env:TEMP = $env:TMP = "D:\Project\prj_agettalk\.work\tmp"   # Do not create work files on C
New-Item -ItemType Directory -Force $env:TEMP | Out-Null
cargo build -p bridge-daemon --locked
$dir = Join-Path $env:TEMP "agettalk-bridge-copy-$(New-Guid)"
New-Item -ItemType Directory $dir | Out-Null
$exe = Join-Path $dir "agettalk-bridge.exe"
Copy-Item target\debug\agettalk-bridge.exe $exe
Get-FileHash $exe
cd apps\mobile\android
.\gradlew.bat --no-daemon :app:testDebugUnitTest --tests "*BridgeInteropTest" -x :app:compileFlutterBuildDebug "-Pagettalk.bridgeExe=$exe"
```

- `-x :app:compileFlutterBuildDebug` skips the Flutter build, which this test does not need. It was not confirmed in an environment where Flutter has never been built.
- `BUILD SUCCESSFUL` alone is not evidence that the tests ran. Check in `apps\mobile\build\app\test-results\testDebugUnitTest\TEST-io.initl.agettalk.security.BridgeInteropTest.xml` that `tests="12" skipped="0" failures="0" errors="0"`, and record the executable's hash as well. The result applies only to that executable.
  - Last file checked: `agettalk-bridge.exe` built without `test-hooks`, SHA-256 `830fb1bc0d553d4d7730ac681bef3140d84940d7e0b2d2d7931dba6dc58a8ff2`. It was run three times in a row with this hash, each time with `tests="12" skipped="0" failures="0" errors="0"`, and the hash was the same before and after the runs. **This result applies only to the file with this hash.** If the Bridge is rebuilt, run again and record the new hash.
  - In a plain JVM test (no configuration), all 12 tests in this class are skipped and the rest pass.
- Each test uses a new temporary data folder, and the port is chosen by the OS (port 0). Only the restart test reuses the service port it received first. The real `%LOCALAPPDATA%\AGETTALK` is not used. All waits have time limits, and at the end only processes it started itself are terminated and the folder is deleted.
- Bridge output contains tokens, so it is not printed, and in failure messages it is masked.

Items checked:

| Situation | Result |
|---|---|
| Full pairing | The 6 connections used to check the SPKI do not occupy a slot or count as failures. Rust accepts the CSR. Before reveal there is no code on the PC; after that, both sides' codes match. After approval, `CredentialManager` verifies the certificate and saves it. The approval result can be received exactly 2 more times after the first response (same device ID and certificate bytes); after that it is `410 pairing.closed` or the connection is closed. `hello` and `room.list.result` are received over mTLS WSS |
| After approval response | CSR and reveal return `410 pairing.closed`. Status with a wrong token returns `401 pairing.unauthorized`; sending it 6 times is not counted as failure, and it does not remove the remaining 2 repetitions or the device. After that, the certificate received through 2 more repetitions is saved and connected over mTLS WSS |
| Wrong pin | All pairing requests fail with `pin.mismatch`. Even a valid CSR and reveal are not reflected in the Bridge, and the same token can still be used afterward |
| Approval before reveal | The Bridge refuses, and pairing can still be completed in the same session |
| Reveal that differs from the commitment | `401 pairing.commitment_mismatch`. The session is closed and cannot be approved |
| Token reuse | `401 pairing.already_used`. The first pairing continues. In the next pairing, `401 pairing.unauthorized` |
| Rejection (before and after reveal) | The phone receives `rejected` and there is no certificate |
| Revocation | Wait until the line saying it was saved (`<id>: saved`), not the immediate line (`Saving...`). The open WSS is closed with `4401` and cannot reconnect. Other devices stay connected |
| Emergency block | Wait until `emergency lock #N: saved` and `saved` in `status`, not `LOCKED NOW ... Saving...`. WSS is closed with `4408`. New connections and pairing are refused until unlocked from the console. `unlock` applies to the block number the console last displayed |
| Saved emergency block + restart | After seeing the saved line, terminate and restart with the same folder; `kept from before the restart` appears, `status` shows `saved`, and connections and pairing are refused until `unlock`. After unlocking, connections resume. Block numbers start over after a restart (this time `#0`), so the test uses the number the console showed at that time |
| Approved but not picked up device + `cancel` | Cancelling the session shows `withdrawing unused device <id>` and the saved line; in `devices`, that device has `revoked=true`, and the phone does not receive a certificate (`410 pairing.closed` or connection closed) |
| Restart with the same data folder | bridgeId and pin are the same. Connects with the saved certificate, and the revoked device is still refused |

When a connection is refused, the client receives `tls.failure` or `net.failure` depending on timing. So whether revocation or emergency blocking is the cause is also checked in the Bridge log.

**What is not verified:**

- **Conscrypt and Keystore on Android.** JDK TLS (SunJSSE) and software keys are used. Test keys must be reported as hardware keys (`CredentialManager` rejects other keys), so this is not evidence of hardware protection. Directory fsync is not performed either.
- **Dart code and the platform channel.** In the app, Dart handles the QR and JSON, enforces the order, computes the code, and saves only after confirming both the entered code and the approval. In the test, a small Kotlin code takes over this order and the computation. The computation is checked by `PairingHashTest`, which always runs, against the PROTOCOL §9 vectors, but this does not verify the Dart flow.
- Phone, real network (loopback only), expiry (120 seconds and 30 seconds), and lockout after 5 failures.
- The results above apply only to the file with the hash listed above. Dart, Conscrypt and Keystore on Android, and real phones are not verified by this test.

## How to test on a real device

A **real phone** running Android 10 or later is required. Emulator results are not evidence of hardware protection. If the key is at software level, the test deliberately fails.

> Do not use `gradlew connectedAndroidTest`. It removes the app when finished, which also deletes the phone's actual pairing keys. The method below keeps the app data. Even if installation fails due to a signature mismatch (`INSTALL_FAILED_UPDATE_INCOMPATIBLE`), do not remove an app that has real pairings.

1. Turn on USB debugging in the phone's developer options, connect it to the PC, and allow this PC on the phone.
2. Build the APK in PowerShell. Run the two commands in order.

   ```powershell
   cd D:\Project\prj_agettalk\apps\mobile
   flutter build apk --debug --no-android-gradle-daemon
   cd android
   .\gradlew.bat --no-daemon :app:assembleDebugAndroidTest
   ```

3. Confirm that only one phone is connected and its state is `device`, then install.

   ```powershell
   cd D:\Project\prj_agettalk\apps\mobile\build\app\outputs
   $adb = "D:\Android\Sdk\platform-tools\adb.exe"
   & $adb devices -l
   & $adb install -r -t flutter-apk\app-debug.apk
   & $adb install -r -t apk\androidTest\debug\app-debug-androidTest.apk
   ```

4. Run the test and check the security level.

   ```powershell
   & $adb logcat -c
   & $adb shell am instrument -w -r -e class io.initl.agettalk.security.HardwareKeyTlsTest io.initl.agettalk.test/androidx.test.runner.AndroidJUnitRunner
   & $adb logcat -d -s AgettalkHwTest:I
   ```

   If successful, `OK (6 tests)` appears. The `securityLevel` in the log must be one of `strongbox`, `trusted_environment`, or `unknown_secure`. `am instrument` may return exit code 0 even when a test fails, so judge from the output.

5. Remove only the test APK. Do not remove `io.initl.agettalk`.

   ```powershell
   & $adb uninstall io.initl.agettalk.test
   ```

   The build commands above do not leave a Gradle daemon behind, so `gradlew --stop` is not needed. **Caution:** `gradlew --stop` also stops **daemons of other projects that use the same Gradle version**, and may interrupt a running build. If it is really necessary, first check that no other build is running.

6. Record the device model, Android version, security patch level (`& $adb shell getprop ro.build.version.security_patch`), `securityLevel`, and the full output in `docs/security/SECURITY_TEST_RESULTS.md`. Only the models actually run are recorded as verified. It is good to run on both a model with StrongBox and one without.

This test connects to a test server inside the phone. Pairing, approval, WSS connection, and revocation (`4401`) between **the phone** and the actual Rust Bridge must be verified separately. The JVM integration test above cannot replace them.

## Remaining work

- Signing of important PROTOCOL §5 operations: a dedicated feature is needed in which Dart passes only structured fields rather than bytes, and the native side verifies the `agettalk-ctl-v1` domain and all fields and builds the signing input itself. Arbitrary bytes or hashes must not be accepted. Also, it must first be decided whether `sign_p256(SHA-256(...))` in §5 hashes once or twice, and whether fields are length-prefixed.
- The real-device test above, and a test that integrates the whole app including Dart with the actual Bridge from a phone
- iOS: Secure Enclave `SecKey` + `SecIdentity` → `URLSessionWebSocketTask` + `URLAuthenticationChallenge` client cert, server trust verified directly with the SPKI pin
- Certificate renewal (14 days before expiry), key attestation, user-authentication policy for key use, chat connection
- QR camera scanning: implemented (2026-12-03). Android has only been built and tested with JVM tests (`QrDecoderTest`) and **not verified on real devices**; iOS is **not verified (requires a Mac build)**. On the phone, behavior must be checked when permission is denied, on back, in the background, and during screen recording.
