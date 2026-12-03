# ADR-0005: 모바일 하드웨어 키와 mTLS

- 상태: **Android 구현됨, 실기기 미검증/차단됨** · **iOS 미구현** · 2026-12-01
- 문제: Dart `SecurityContext.useCertificateChain/usePrivateKey`는 개인키 바이트를 요구 → Secure Enclave/Keystore의 비내보내기 키와 호환되지 않음.
- 결정: TLS를 네이티브에서 처리하고 Dart와는 플랫폼 채널로 통신한다. 개인키는 채널을 건너지 않는다.
- 실패 시: 하드웨어 보호를 주장하지 않는다. 소프트웨어 키, 평문 export, 검증 생략으로 우회하지 않는다.

## 검증 상태

| 항목 | 상태 |
|---|---|
| pin, CSR, 인증서 검사, URL, 프레임 제한과 UTF-8, 키 수명주기, StrongBox 대체 판단 | JVM 단위 테스트 통과 (소프트웨어 키와 가짜 슬롯) |
| TLS 1.3 + mTLS: pin 불일치 시 애플리케이션 데이터 0바이트, 클라이언트 인증, 재개 없음 | JVM loopback 테스트 통과. **JDK TLS(SunJSSE)이며 Android Conscrypt가 아니다** |
| Dart 채널 파싱, 페어링 흐름(ADR-0006), 화면 | 채널과 서버를 모의한 테스트 통과. commitment와 SAS는 PROTOCOL §9 벡터와 일치 |
| `HardwareKeyTlsTest` (androidTest) | APK 빌드만 확인, **실행하지 않음** |
| 실제 Keystore 키 생성, StrongBox/TEE 수준, Keystore 서명, Conscrypt mTLS | **미검증/차단됨** (실기기·에뮬레이터 이미지 없음) |
| 디렉터리 fsync, 다른 엔진의 연결까지 실제로 끊기, 앱의 자동 완성 차단 | **미검증** (Android에서 실행하지 않음) |
| 네이티브 Kotlin 코드 ↔ 실제 Rust Bridge: 페어링, Rust의 CSR 검증, WSS, 폐기, 긴급 차단, 재시작 | JVM 연동 테스트 통과 (아래 "실제 Bridge 연동 테스트"). **JDK TLS와 소프트웨어 키이며, Dart 코드와 휴대폰은 포함하지 않는다** |
| 앱 전체(Dart 포함)와 휴대폰 ↔ 실제 Rust Bridge | **미검증** |
| iOS | **미구현** |

## Android 설계

코드: `apps/mobile/android/app/src/main/kotlin/io/initl/agettalk/security/`

### 키

- `AndroidKeyStore` EC P-256, 용도는 `PURPOSE_SIGN`뿐.
- digest는 `NONE`과 `SHA256`만 허용한다.
  - `NONE`: Conscrypt는 TLS 1.3 transcript를 직접 해시한 뒤 `NONEwithECDSA`로 서명을 요청한다(SDK 소스 android-37.0, `CryptoUpcalls.ecSignDigestWithPrivateKey`에서 확인).
  - `SHA256`: CSR에 쓴다.
- **Dart가 고른 바이트에 서명하는 기능은 없다** (`key.sign` 제거). 이 키는 TLS 신원이다. TLS 1.3 CertificateVerify도 정해진 형식의 바이트에 하는 `ecdsa_secp256r1_sha256` 서명이므로, 그런 기능이 있으면 Dart에서 이를 위조할 수 있다. 네이티브는 CSR만 직접 만들어 서명한다. §5 서명은 "남은 일"을 참고한다.
- 키를 만들면 바로 `NONEwithECDSA`로 서명하고 검증한다. TLS에 쓸 수 없는 키라면 일회용 토큰을 쓰기 전에 실패한다.
- **StrongBox 대체:** StrongBox를 먼저 시도한다. 키 생성이나 위 서명 시험이 Keystore 오류(`GeneralSecurityException`, `ProviderException`, `key.failure`)로 실패하면 **그 키를 지운 뒤 TEE로 한 번만** 다시 시도한다(`StrongBoxFallback`).
  - 이유: StrongBox를 지원한다고 표시해도 이 키를 만들지 못하거나 `NONEwithECDSA`를 처리하지 못하는 기기가 있을 수 있고, 예외 종류로는 원인을 확실히 구분할 수 없다. `StrongBoxUnavailableException`에만 대응하면 그런 기기는 페어링할 방법이 없다. TEE 키도 원래 허용하는 수준이다.
  - 다른 오류를 가릴 위험: Keystore 전체의 문제라면 보통 TEE에서도 실패하며, 그 예외에 StrongBox 오류를 첨부한다. StrongBox만 일시적으로 실패해도 TEE 키가 된다. 실제 보안 수준은 화면에 표시한다. 프로그램 오류와 그 밖의 오류 코드는 대체하지 않는다.
  - 두 시도 모두 같은 서명 시험과 하드웨어 수준 검사를 거친다. `software`나 `unknown`이면 대체하지 않고 거부한다. 실패한 키를 지우지 못하면 다시 시도하지 않는다.
- 보안 수준은 `KeyInfo`에서 읽는다(API 31+ `securityLevel`, API 29–30 `isInsideSecureHardware`).
  - API 29–30은 TEE와 StrongBox를 구분하지 못하므로 `unknown_secure`로 표시한다.
  - `software`와 `unknown`은 거부하고, 방금 만든 키는 지운다. CSR·서명·연결 때마다 다시 확인한다.
  - 이 값은 OS가 보고한 것이며 **원격 증명(key attestation)이 아니다.** Bridge는 하드웨어 키인지 확인하지 못한다.
- 사용자 인증(생체·잠금 해제)은 요구하지 않는다. 사용자 조작 없이 다시 연결해야 하기 때문이다. 요구할지는 별도로 결정한다.

### 서버 인증

- Bridge 인증서는 자체 서명이고 IP나 DDNS 주소가 바뀔 수 있다. 신원은 CA나 hostname이 아니라 SPKI pin이다.
- 확인은 두 번 하며, 둘 다 SHA-256(SPKI)을 상수 시간으로 비교하고 실패하면 연결을 막는다.
  1. `X509ExtendedTrustManager`: handshake 도중. 실패하면 클라이언트 Finished와 HTTP 데이터를 보내지 않는다.
  2. `HostnameVerifier`: handshake 후, 요청을 쓰기 전. hostname 대신 TLS 1.3인지와 pin을 확인한다. 세션이 재개되면 1번이 호출되지 않을 수 있으므로 필요하다.
- 키 소유 증명은 TLS 1.3의 CertificateVerify가 담당한다. JVM 테스트에서 인증서만 복사하고 다른 키로 서명한 서버는 pin이 맞아도 거부되었다.
- 이 객체들은 연결 시도마다 새로 만들고 전역으로 등록하지 않는다.
- 서버 인증서의 유효기간은 검사하지 않는다. pin이 신원이며 Rust `SpkiPinVerifier`와 같은 동작이다.

### 페어링 (ADR-0006)

- commitment에는 서버 SPKI 원문이 들어가지만 QR에는 그 해시만 있다. 그래서 먼저 **handshake만 하는 연결**(`pairing.server_key`)로 pin이 확인된 SPKI를 얻는다. 이 연결로는 HTTP를 보내지 않으며 메시지 형식도 바뀌지 않는다. JVM에서 handshake가 끝나고 애플리케이션 데이터가 0바이트임을 확인했다. CSR과 reveal 응답을 보낸 서버의 SPKI도 이 값과 같아야 한다.
- `PairingHandshake`가 순서를 강제한다. nonce는 시도마다 새로 만들며 `serverNonce`와 `pairingId`를 고정한 뒤 한 번만 꺼낼 수 있다. reveal은 CSR과 같은 전송 규칙을 따르고 재시도하지 않는다.
- `PairingFlow._commit`은 코드 일치와 승인을 모두 확인한 뒤에만 저장한다. 확인과 저장 시작 사이에는 `await`이 없다. 저장이 시작되기 전에 취소, 만료, 3회 오류가 생기면 네트워크 응답을 기다리지 않고 끝내며, 늦게 온 승인은 버리고 후보 키를 지운다. 키를 만드는 중이었다면 그 호출이 끝난 뒤에 멈춘다.
- 네이티브 `credential.commit`은 코드 일치 여부를 모른다. 이 조건은 Dart에서만 강제한다.
- 엔드포인트는 원문에 포트가 있어야 하며 네이티브에는 항상 포트를 포함해 넘긴다. Dart `Uri`가 `https`의 `:443`을 지우기 때문이다.

### 연결

- TLS 1.3과 HTTP/1.1만 사용한다. 프록시, 리디렉션, 쿠키, 캐시, 자동 인증, 연결 재사용은 모두 끈다. CSR과 reveal POST는 one-shot 본문이라 OkHttp가 다시 보내지 않는다.
- **세션 재개 차단:** 연결 시도마다 `SSLContext`를 새로 만든다. 캐시 크기 0은 "무제한"이라는 뜻이고, OkHttp는 Android 10+에서 소켓마다 세션 티켓을 켜기 때문에 설정만으로는 막을 수 없다. 일부러 컨텍스트를 공유해 보니 JVM에서 연결 3번 중 클라이언트 인증서 검사가 1번만 실행되었다. 서버도 재개를 막는다(ADR-0002). `SSLSocket`에는 0-RTT 데이터를 보내는 API가 없다.
- **WebSocket 제한:** OkHttp는 받는 메시지의 크기를 제한하지 않고 항상 `permessage-deflate`를 제안한다. 그래서 interceptor가 이 제안을 제거하고, 서버가 확장을 쓰면 거부하며, `Response.socket`을 감싸 프레임 헤더를 먼저 검사한다(메시지 256 KiB, 조각 1024개까지).
- **UTF-8:** OkHttp 5.4.0의 `WebSocketReader`는 텍스트 메시지를 Okio `Buffer.readUtf8()`로 해석하며(바이트코드에서 확인), 이 함수는 잘못된 바이트를 U+FFFD로 바꾼다. 그래서 위 프레임 검사기가 해석 전에 엄격한 UTF-8인지 확인한다. 조각 경계에서 나뉜 문자도 처리하며, 잘못되면 `ws.protocol`로 끊는다. 이 검사는 JDK의 엄격한 디코더와 대조해 확인했다.
- **버퍼 제한:** Dart가 아직 처리하지 않은 메시지는 32개 또는 1 MiB까지만 쌓는다. 한도에 닿으면 소켓 읽기를 멈추고, 10초 안에 자리가 나지 않으면 연결을 끊는다(`ws.backpressure`). 보내는 데이터도 1 MiB로 제한한다.
- TLS 1.3에서는 클라이언트의 handshake가 서버의 클라이언트 인증서 검증보다 먼저 끝난다. 그래서 HTTP 101을 받은 뒤에만 연결 성공으로 처리한다.
- 클라이언트는 leaf 인증서만 보낸다. Bridge가 중간 인증서를 거부하기 때문이다.
- 토큰은 CSR 본문 또는 reveal·status의 `X-Agettalk-Pairing-Token` 헤더에만 넣는다. 채널로 전달하는 오류에는 고정 코드만 있고, 예외 메시지는 전달하거나 기록하지 않는다.

### 키와 인증서의 수명주기

별칭은 `agettalk.device.<bridgeId>.<임의의 128비트 hex>`다. 브릿지마다 키가 다르고, 페어링할 때마다 새 후보 키를 만든다.

| 상황 | 동작 |
|---|---|
| 페어링 성공 | 인증서를 검사하고 기록을 원자적으로 교체한 뒤 디렉터리를 fsync하고, **그 뒤에** 이전 키를 지운다. 이전 신원을 쓰는 연결은 모든 Flutter 엔진에서 끊는다 |
| 디렉터리 fsync 실패 | 새 기록을 쓰되 이전 키는 다음 페어링 때까지 남긴다. 전원이 꺼진 뒤 이전 기록이 되살아날 수 있기 때문이다 |
| 기록 교체와 이전 키 삭제 사이에 종료 | 새 기록을 쓴다. 이전 키는 다음 페어링 때 지운다 |
| 교체 전에 실패하거나 취소 | 후보 키만 지운다. 기존 키와 기록은 그대로다 |
| 앱이 강제 종료됨 | 남은 후보 키는 그 브릿지와 다음에 페어링할 때 지운다. 사용 중인 키는 지우지 않는다 |
| 같은 bridgeId에 다른 pin | 토큰을 쓰기 전과 저장할 때 모두 거부한다. 사용자가 기존 등록을 먼저 삭제해야 한다(QR 바꿔치기로 기존 등록이 교체되는 것을 막는다) |
| 기록이 손상됨 | "미등록"이 아니라 오류로 처리하고 키를 정리하지 않는다. 사용자가 삭제하면 복구된다 |
| 사용 중인 키가 사라짐 | 다시 만들지 않고 실패한다. 다시 페어링해야 한다 |
| 등록 삭제 | 그 브릿지의 연결을 끊고 모든 키를 지운 뒤 기록을 지운다 |

- Flutter 엔진마다 `CredentialManager`가 따로 생기므로 **프로세스 전체에서 잠금 하나**를 공유한다(앱 프로세스는 하나다). 두 엔진이 같은 브릿지를 동시에 페어링하면 한쪽의 후보 키가 지워져 실패할 수 있지만, 사용 중인 키는 지워지지 않는다.
- 디렉터리 fsync에는 `android.system.Os`를 쓴다. 실기기에서는 **미검증**이다.
- **남은 후보 키(알려진 한계):** 앱이 강제 종료된 뒤 그 브릿지와 다시 페어링하지 않으면 후보 키가 Keystore에 남는다. 기록이 없어서 앱은 이 키로 연결하지 않으며, 등록을 삭제하거나 앱을 제거하면 지워진다. 모든 브릿지를 한 번에 정리하는 기능은 일부러 넣지 않았다. 기록 폴더가 다르거나 기록을 읽지 못하면 사용 중인 키도 남은 키로 보이기 때문이다. 실제로 아래 실기기 테스트는 앱과 Keystore를 공유하지만 기록 폴더는 따로 쓴다.
- 다시 페어링하거나 휴대폰에서 등록을 삭제해도 **PC에 있는 이전 기기 등록은 남는다.** PC에서 따로 해제해야 한다.
- 저장 전에 확인하는 것: 공개키가 Keystore 키와 같음, CN과 유일한 SAN URI가 deviceId와 일치, EKU는 clientAuth만, CA 인증서가 아님, digitalSignature, 만료되지 않음, 함께 받은 Device CA가 서명함. `notBefore`는 휴대폰 시계 오차를 고려해 최대 24시간 뒤까지 허용한다.
- 저장하는 것은 bridgeId, pin, 별칭, deviceId, 서비스 주소, 인증서이며 비밀은 없다. 위치는 `noBackupFilesDir`이다.
- 백업과 기기 간 이전에서 앱 데이터를 모두 제외한다(`allowBackup=false`, `fullBackupContent`, `dataExtractionRules`).

### 릴리스 서명

- 릴리스 빌드에 debug 키를 쓰지 않는다. 서명 설정은 아직 없고 키도 만들지 않았다.
- Flutter는 서명되지 않은 APK도 `flutter-apk/app-release.apk`로 복사한다. 그래서 릴리스 서명이 없거나 debug 서명이면 `requireReleaseSigning`이 APK와 App Bundle 패키징을 중단한다. `flutter run --release`도 실패한다. debug와 profile 빌드는 이 검사를 거치지 않는다.

### 버전 선택

- **minSdk 29 (Android 10):** 플랫폼 TLS에서 TLS 1.3을 지원하고 기본으로 켜는 첫 버전이다. 더 낮은 버전을 지원하려면 별도의 TLS 라이브러리를 앱에 넣어야 하는데, 그 라이브러리로 Keystore 키를 쓸 수 있는지 따로 검증해야 한다.
- **OkHttp 5.4.0 (고정):** 유지보수되는 HTTP/WebSocket 클라이언트다. `SSLSocketFactory`를 직접 지정할 수 있어 TLS를 플랫폼 Conscrypt에 맡기고 Keystore 키를 쓸 수 있다. 5.4.0은 compileSdk 36을 지원하는 최신 버전이다(5.5.0부터는 37이 필요하고, AGP 9.1.0은 36까지 권장한다). 크기 제한이 `Response.socket`에 의존하므로 버전을 올릴 때마다 `PinnedTlsTest`를 다시 실행한다.
- BouncyCastle 1.87은 테스트에서만 쓰며 앱에는 들어가지 않는다.
- **QR 카메라 (2026-12-03, 소유자 요청):** CameraX 1.5.3(`camera-core`·`camera-camera2`·`camera-lifecycle`·`camera-view`)과 ZXing `core` 3.5.4(순수 Java QR 해석기)를 고정 버전으로 넣었다. ML Kit·Play 서비스·pub.dev 스캐너 플러그인은 쓰지 않는다. 1.5.3은 compileSdk 35면 되는 최신 CameraX이고, 1.6.0부터는 `camera-camera2-pipe`·Dagger·atomicfu가 함께 들어온다. iOS는 AVFoundation만 쓴다. 채널 계약·잠금·화면 보호는 `docs/design/mobile-approval-key-channel.md` §9, 이유와 라이선스는 `THIRD_PARTY.md`.

## 실제 Bridge 연동 테스트

`BridgeInteropTest`(JVM)는 실제 `agettalk-bridge`를 실행하고, PC 소유자처럼 콘솔로 조작한다. 실행 파일 경로를 지정하지 않으면 **건너뛰고**, 잘못 지정하면 **실패한다**. 일반 단위 테스트에는 Rust가 필요 없다. 지정하면 Gradle은 이전 결과를 재사용하지 않는다.

PowerShell에서 차례로 실행한다. `test-hooks` 없이 빌드한 뒤 바로 복사해 **복사본**을 쓴다. `cargo test`는 `target\debug\agettalk-bridge.exe`를 `test-hooks`가 켜진 빌드로 바꿀 수 있고, 실행 중인 파일은 다른 빌드를 막는다.

```powershell
cd D:\Project\prj_agettalk
$env:CARGO_BUILD_JOBS = "3"
$env:TEMP = $env:TMP = "D:\Project\prj_agettalk\.work\tmp"   # 작업 파일은 C에 만들지 않는다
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

- `-x :app:compileFlutterBuildDebug`는 이 테스트에 필요 없는 Flutter 빌드를 건너뛴다. Flutter를 한 번도 빌드하지 않은 환경에서는 확인하지 않았다.
- `BUILD SUCCESSFUL`만으로는 실행했다는 증거가 되지 않는다. `apps\mobile\build\app\test-results\testDebugUnitTest\TEST-io.initl.agettalk.security.BridgeInteropTest.xml`에서 `tests="12" skipped="0" failures="0" errors="0"`인지 확인하고, 실행 파일의 해시를 함께 기록한다. 결과는 그 실행 파일에만 해당한다.
  - 마지막으로 확인한 파일: `test-hooks` 없이 빌드한 `agettalk-bridge.exe`, SHA-256 `830fb1bc0d553d4d7730ac681bef3140d84940d7e0b2d2d7931dba6dc58a8ff2`. 이 해시로 3번 연속 실행해 매번 `tests="12" skipped="0" failures="0" errors="0"`였고, 해시는 실행 전후로 같았다. **이 결과는 이 해시의 파일에만 해당한다.** Bridge를 다시 빌드하면 다시 실행하고 해시를 새로 기록한다.
  - 일반 JVM 테스트(설정 없음)에서는 이 클래스의 12개가 모두 건너뛰어지고 나머지는 통과한다.
- 테스트마다 새 임시 데이터 폴더를 쓰고, 포트는 OS가 고른다(포트 0). 재시작 테스트만 처음 받은 서비스 포트를 다시 쓴다. 실제 `%LOCALAPPDATA%\AGETTALK`는 쓰지 않는다. 모든 대기에 시간 제한이 있으며, 끝나면 직접 시작한 프로세스만 종료하고 폴더를 지운다.
- Bridge 출력에는 토큰이 있으므로 인쇄하지 않고, 실패 메시지에서는 가린다.

확인하는 것:

| 상황 | 결과 |
|---|---|
| 전체 페어링 | SPKI 확인용 연결 6번이 자리를 차지하거나 실패로 세어지지 않는다. Rust가 CSR을 받아들인다. reveal 전에는 PC에 코드가 없고, 그 뒤 양쪽 코드가 같다. 승인 후 `CredentialManager`가 인증서를 검사하고 저장한다. 승인 결과는 첫 응답 뒤에 정확히 2번 더(같은 기기 ID와 인증서 바이트) 받을 수 있고, 그 뒤에는 `410 pairing.closed`이거나 연결이 닫힌다. mTLS WSS로 `hello`와 `room.list.result`를 받는다 |
| 승인 응답 후 | CSR과 reveal은 `410 pairing.closed`. 잘못된 token의 status는 `401 pairing.unauthorized`이고, 6번을 보내도 실패로 세지 않으며 남은 2번의 반복과 기기를 없애지 않는다. 그 뒤 두 번의 반복으로 받은 인증서를 저장하고 mTLS WSS로 연결한다 |
| 틀린 pin | 모든 페어링 요청이 `pin.mismatch`로 실패한다. 유효한 CSR과 reveal도 Bridge에 반영되지 않고, 같은 토큰을 그 뒤에 쓸 수 있다 |
| reveal 전 승인 | Bridge가 거부하고, 같은 세션에서 페어링을 마칠 수 있다 |
| commitment와 다른 reveal | `401 pairing.commitment_mismatch`. 세션이 닫히고 승인할 수 없다 |
| 토큰 재사용 | `401 pairing.already_used`. 첫 페어링은 계속된다. 다음 페어링에서는 `401 pairing.unauthorized` |
| 거절 (reveal 전과 후) | 폰이 `rejected`를 받고 인증서는 없다 |
| 폐기 | 즉시 나오는 줄(`Saving...`)이 아니라 저장됐다는 줄(`<id>: saved`)까지 기다린다. 열린 WSS가 `4401`로 닫히고 다시 연결할 수 없다. 다른 기기는 계속 연결된다 |
| 긴급 차단 | `LOCKED NOW ... Saving...`이 아니라 `emergency lock #N: saved`와 `status`의 `saved`까지 기다린다. WSS가 `4408`로 닫힌다. 콘솔에서 해제할 때까지 새 연결과 페어링을 거부한다. `unlock`은 콘솔이 마지막으로 보여 준 차단 번호에 적용된다 |
| 저장된 긴급 차단 + 재시작 | 저장됐다는 줄을 본 뒤 종료하고 같은 폴더로 다시 시작하면 `kept from before the restart`가 나오고, `status`는 `saved`로 보이며, 연결과 페어링은 `unlock`까지 거부된다. 해제하면 다시 연결된다. 차단 번호는 재시작 뒤 새로 시작하므로(이번에는 `#0`) 테스트는 그때 콘솔이 보여 준 번호를 쓴다 |
| 승인됐지만 가져가지 않은 기기 + `cancel` | 세션을 취소하면 `withdrawing unused device <id>`와 저장됐다는 줄이 나오고, `devices`에서 그 기기가 `revoked=true`이며, 폰은 인증서를 받지 못한다(`410 pairing.closed` 또는 연결 닫힘) |
| 같은 데이터 폴더로 재시작 | bridgeId와 pin이 같다. 저장된 인증서로 연결되고, 폐기된 기기는 계속 거부된다 |

연결이 거부될 때 클라이언트는 시점에 따라 `tls.failure`나 `net.failure`를 받는다. 그래서 폐기와 긴급 차단이 원인인지는 Bridge 로그로도 확인한다.

**확인하지 않는 것:**

- **Android의 Conscrypt와 Keystore.** JDK TLS(SunJSSE)와 소프트웨어 키를 쓴다. 테스트 키는 하드웨어 키라고 보고해야 하므로(`CredentialManager`가 다른 키를 거부한다) 하드웨어 보호의 증거가 아니다. 디렉터리 fsync도 하지 않는다.
- **Dart 코드와 플랫폼 채널.** 앱에서는 Dart가 QR과 JSON을 처리하고, 순서를 강제하고, 코드를 계산하고, 입력한 코드와 승인을 모두 확인한 뒤에만 저장한다. 테스트에서는 작은 Kotlin 코드가 이 순서와 계산을 대신한다. 계산은 항상 실행되는 `PairingHashTest`가 PROTOCOL §9 벡터로 확인하지만, 이것으로 Dart 흐름이 검증되지는 않는다.
- 휴대폰, 실제 네트워크(loopback만 사용), 만료(120초와 30초), 실패 5회 잠금.
- 위 결과는 위에 적은 해시의 파일에만 해당한다. Dart, Android의 Conscrypt와 Keystore, 실제 휴대폰은 이 테스트로 확인되지 않는다.

## 실기기에서 테스트하는 방법

Android 10 이상의 **실제 휴대폰**이 필요하다. 에뮬레이터 결과는 하드웨어 보호의 증거가 아니다. 키가 소프트웨어 수준이면 테스트는 일부러 실패한다.

> `gradlew connectedAndroidTest`는 쓰지 않는다. 끝나면 앱을 제거하므로 휴대폰의 실제 페어링 키도 지워진다. 아래 방법은 앱 데이터를 유지한다. 서명이 달라 설치가 실패해도(`INSTALL_FAILED_UPDATE_INCOMPATIBLE`) 실제 페어링이 있는 앱은 제거하지 않는다.

1. 휴대폰의 개발자 옵션에서 USB 디버깅을 켜고 PC에 연결한 뒤, 휴대폰에서 이 PC를 허용한다.
2. PowerShell에서 APK를 빌드한다. 두 명령은 차례로 실행한다.

   ```powershell
   cd D:\Project\prj_agettalk\apps\mobile
   flutter build apk --debug --no-android-gradle-daemon
   cd android
   .\gradlew.bat --no-daemon :app:assembleDebugAndroidTest
   ```

3. 연결된 휴대폰이 한 대뿐이고 상태가 `device`인지 확인한 뒤 설치한다.

   ```powershell
   cd D:\Project\prj_agettalk\apps\mobile\build\app\outputs
   $adb = "D:\Android\Sdk\platform-tools\adb.exe"
   & $adb devices -l
   & $adb install -r -t flutter-apk\app-debug.apk
   & $adb install -r -t apk\androidTest\debug\app-debug-androidTest.apk
   ```

4. 테스트를 실행하고 보안 수준을 확인한다.

   ```powershell
   & $adb logcat -c
   & $adb shell am instrument -w -r -e class io.initl.agettalk.security.HardwareKeyTlsTest io.initl.agettalk.test/androidx.test.runner.AndroidJUnitRunner
   & $adb logcat -d -s AgettalkHwTest:I
   ```

   성공하면 `OK (6 tests)`가 나온다. 로그의 `securityLevel`은 `strongbox`, `trusted_environment`, `unknown_secure` 중 하나여야 한다. `am instrument`는 테스트가 실패해도 종료 코드가 0일 수 있으므로 출력으로 판단한다.

5. 테스트 APK만 제거한다. `io.initl.agettalk`는 제거하지 않는다.

   ```powershell
   & $adb uninstall io.initl.agettalk.test
   ```

   위 빌드 명령은 Gradle 데몬을 남기지 않으므로 `gradlew --stop`은 필요 없다. **주의:** `gradlew --stop`은 같은 Gradle 버전을 쓰는 **다른 프로젝트의 데몬도 멈추며** 실행 중인 빌드를 중단시킬 수 있다. 꼭 필요하다면 다른 빌드가 없는지 먼저 확인한다.

6. 기종, Android 버전, 보안 패치 수준(`& $adb shell getprop ro.build.version.security_patch`), `securityLevel`, 전체 출력을 `docs/security/SECURITY_TEST_RESULTS.md`에 기록한다. 실행한 기종만 검증된 것으로 적는다. StrongBox가 있는 기종과 없는 기종에서 각각 실행하는 것이 좋다.

이 테스트는 휴대폰 안의 테스트 서버에 연결한다. **휴대폰과** 실제 Rust Bridge 사이의 페어링, 승인, WSS 연결, 폐기(`4401`)는 따로 검증해야 한다. 위의 JVM 연동 테스트로 대신할 수 없다.

## 남은 일

- PROTOCOL §5 중요 작업 서명: Dart는 바이트가 아니라 구조화된 필드만 넘기고, 네이티브가 `agettalk-ctl-v1` 도메인과 모든 필드를 검증해 서명할 입력을 직접 만드는 전용 기능이 필요하다. 임의의 바이트나 해시를 받으면 안 된다. 또 §5의 `sign_p256(SHA-256(...))`에서 해시를 한 번 하는지 두 번 하는지와 필드에 길이를 붙이는지를 먼저 정해야 한다.
- 위 실기기 테스트와, Dart를 포함한 앱 전체를 휴대폰에서 실제 Bridge와 연동하는 테스트
- iOS: Secure Enclave `SecKey` + `SecIdentity` → `URLSessionWebSocketTask` + `URLAuthenticationChallenge` client cert, 서버 trust는 SPKI pin으로 직접 검증
- 인증서 갱신(만료 14일 전), key attestation, 키 사용 시 사용자 인증 정책, 채팅 연결
- QR 카메라 스캔: 구현함(2026-12-03). Android는 빌드와 JVM 시험(`QrDecoderTest`)만 했고 **실기기 미검증**, iOS는 **미검증 (Mac 빌드 필요)**. 휴대폰에서 권한 거부·뒤로·백그라운드·화면 녹화 중 동작을 확인해야 한다
