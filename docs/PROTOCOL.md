# AGETTALK Protocol v1 (draft)

Status: **초안 — G0/G1 구현 기준.** 이 문서가 Bridge(Rust)와 Mobile(Flutter)의 단일 계약이다. Rust 정의는 `crates/bridge-protocol`, Dart 정의는 `apps/mobile/lib/protocol/`에 있으며 둘은 이 문서를 따른다.

## 1. 전송 계층

| 경로 | 용도 | TLS | 클라이언트 인증 |
|---|---|---|---|
| Service listener (기본 `0.0.0.0`이 아니라 `127.0.0.1:18443`) | WSS 메시지, HTTPS 파일 | TLS 1.3 only | **mTLS 필수** — 클라이언트 인증서 없으면 handshake 거부 |
| Pairing listener (임시 포트, PC에서 시작 시에만, 최대 120초) | `POST /pair/v1/csr`, `POST /pair/v1/reveal`, `GET /pair/v1/status/{pairingId}` 만 | TLS 1.3 only, 동일 서버 신원 키 | 없음 (token 기반) — 서비스 라우터와 **별도 Router·별도 rustls ServerConfig** |
| Admin IPC | GUI/CLI ↔ Daemon | 네트워크 미노출 | OS ACL (Windows Named Pipe DACL = 현재 사용자 SID, Unix socket 0600 + peer UID 확인) |

- TLS 1.2 이하, 평문 HTTP/WS 비활성. TLS session resumption(티켓·stateful) 비활성, 0-RTT 금지 (ADR-0002).
- 외부 바인드(`0.0.0.0`/`::`, 공인 주소)와 공인 출발지는 소유자가 PC에서 Admin IPC로 인터넷 접속(`externalAccess`)을 켜 저장했을 때만 허용(2026-12-08 소유자 결정, 기본 꺼짐; 예전의 빌드 고정 G4 게이트는 없앰). 실제 외부망 시험과 공유기 포트 포워딩은 소유자가 한다. §10.11.

### 1.1 서버 신원

- `serverKeyFingerprint = "sha256:" + base64url_nopad(SHA-256(SubjectPublicKeyInfo DER))` — 인증서 전체 해시가 아니다.
- 모바일은 TLS handshake 시 서버 leaf 인증서의 SPKI를 해시해 QR/저장된 pin과 상수 시간 비교한다. 시스템 CA 신뢰나 hostname 검증 결과로 pin 실패를 대체하지 않는다. "모두 허용" 콜백 금지.

### 1.2 기기 인증서

- 발급자: Bridge 로컬 **Device CA** (서버 TLS 키와 분리된 키).
- Subject CN = `deviceId`(서버 생성 UUIDv4). SAN URI = `urn:agettalk:device:{deviceId}`. EKU = clientAuth only. 유효기간 정책 상수 `DEVICE_CERT_LIFETIME = 90d`, 갱신 창 `14d`.
- 서버는 CA 체인 검증 후 **추가로** DB에서 deviceId의 등록·폐기·만료·인증서 serial 일치를 확인한다. 같은 CA 발급만으로 허용하지 않는다.
- 장시간 연결: 서버는 주기적(≤30s) 및 매 명령 처리 시 인증서 `notAfter`와 폐기 상태를 재확인하고, 위반 시 연결을 close code `4401`로 종료한다.
- (구현 상태) 검사 지점: ① TLS handshake — WebPKI 체인(Device CA, 유효기간, clientAuth EKU) 후 같은 verifier 안에서 principal 형식 + 레지스트리 검사(폐기→`CertificateRevoked`, 미등록/serial 불일치→`AccessDenied` alert). 중간 인증서는 거부. ② 매 HTTP 요청(미들웨어). ③ 매 WS 명령. ④ WS 주기 검사. 폐기·긴급 차단 시 해당 기기의 활성 연결을 클라이언트를 기다리지 않고 끊는다. 보내지 않은 데이터가 없을 때만 close frame(`4401`/`4408`, 종료 시 `1001`)을 최대 500ms 동안 시도하며 도착은 보장하지 않으므로, 클라이언트는 close code 없는 종료도 처리해야 한다. 이미 OS 소켓에 넘어간 데이터는 이후에도 도착할 수 있고, 끊는 순간 실행 중이던 명령 하나의 처리 또는 메시지 하나의 전송 시도 중 하나는 끝날 수 있다. 차단과 관계없이 메시지 하나를 보내는 데 10초가 넘으면 WebSocket을 끊는다. 레지스트리는 Windows에서 암호화된 저장소에 보관하며 재시작 후에도 유지된다(ADR-0004). 검사에는 메모리에 불러온 사본을 쓴다. 저장이 끝나기 전에 중단되면 폐기·차단이 저장되지 않았을 수 있고, 오래된 백업 전체를 복원한 것은 아직 탐지하지 못한다. macOS·Linux 저장소는 미지원이다.

### 1.3 기기 인증서 갱신 (2026-12-08, SEC-RENEW-*)

- **경로:** 인증된 서비스 WebSocket(§3)의 명령 `cert.renew {csrDer}`뿐이다. 무인증 경로·페어링 listener 경로는 없다. 매 명령과 같은 검사(긴급 차단·등록·폐기·serial·만료, §1.2)를 통과한 연결만 보낼 수 있고, Bridge는 갱신 직전과 저장 뒤에 이 검사를 다시 한다. 그래서 **폐기·만료·긴급 차단된 기기는 갱신할 수 없다.** 만료된 기기는 PC에서 새로 페어링해야 한다.
- **같은 키(고정 결정):** `csrDer`(표준 base64, DER 4 KiB 이하)는 §2.1과 같은 형식의 PKCS#10 CSR이며, Bridge는 ① CSR 서명(키 소유 증명), ② CSR의 SubjectPublicKeyInfo가 **이 연결의 TLS 클라이언트 인증서 SPKI와 바이트 단위로 같음**, ③ 등록 때 승인한 키 지문(`device_spki_fingerprint`, 있으면)과 같음을 확인한다. 키를 바꾸려면 PC에서 새 페어링을 한다(잠깐 폰의 키를 쓸 수 있는 공격자가 신원을 복사 가능한 키로 옮기지 못하게). CSR의 subject·확장은 무시하고 서버가 CN=SAN URI=deviceId, EKU=clientAuth, 수명 `DEVICE_CERT_LIFETIME`, 새 128bit serial을 부여한다(§2.1과 같음).
- **창:** 연결 인증서의 notAfter 14일 전(`DEVICE_CERT_RENEW_WINDOW`)부터만. 그 전이면 `cert.not_due`. Bridge는 창 안의 연결에만 `hello`에 `"certRenewDue": true`를 넣고, 그 밖에는 필드를 뺀다(모르는 앱도 `hello`를 그대로 읽게).
- **한도:** 기기당 24시간에 4번 시도(실패 포함, CA가 서명하기 전에 셈) → `rate.limited`. Bridge 전체에서 한 번에 하나씩 처리한다.
- **응답:** `cert.renewed {certificateDer, caCertDer, notAfter}`(DER은 표준 base64, `notAfter`는 RFC 3339), 요청의 `clientRequestId`를 echo. 거부·실패는 `error`: `cert.not_due`, `cert.key_mismatch`, `proto.invalid`(CSR 형식·서명), `rate.limited`, `cert.renew_failed`(저장 실패·도중에 기기가 바뀜·Bridge 바쁨), `auth.revoked`·`emergency.locked`(도중에 접근을 잃음). **어떤 실패에도 지금 인증서는 그대로 유효하다.**
- **두 인증서 (유예):** 저장 순서는 디스크 먼저(새 기록 + 감사 `device_cert_renewed` 한 commit) → 메모리. 새 인증서가 기기의 현재 인증서가 되고, 요청에 쓴 인증서는 **유예 인증서**로 남아 그 notAfter까지 함께 유효하다. 기기가 **새 인증서로 WebSocket을 열면** 확인으로 보고 유예 인증서를 바로(메모리 먼저, 그다음 디스크) 무효로 한다. 그 뒤 이전 인증서의 연결은 다음 검사에서 `4401`로 끝난다. 응답을 잃은 폰이 이전(유예) 인증서로 다시 갱신하면 잃은 인증서는 영구히 무효가 되고 유예 인증서는 그대로다. 따라서 한 기기의 유효 serial은 언제나 최대 2개이고 그중 하나는 폰이 가진 것이다. 유예 인증서는 기기 기록 안에 저장되어 재시작 후에도 유지된다(이 필드가 있는 기록은 이전 빌드가 읽지 못한다 — 되돌리기 제약). 폐기하면 유예 인증서도 함께 끝난다.
- **폰:** `hello.certRenewDue`가 오면 그 연결에서 한 번 시도한다. 네이티브 `key.csr`로 **지금 등록된 하드웨어 키**의 CSR을 만들고(새 키를 만들지 않음), `cert.renewed`를 받으면 네이티브 `credential.renew`가 같은 키·같은 기기 ID·**저장된 인증서를 서명한 같은 Device CA**·더 늦은 notAfter를 확인한 뒤에만 기록을 원자적으로 바꾼다. 어느 단계든 실패하면 이전 인증서를 계속 쓴다. 저장 뒤 지금 연결이 끊기면(유예가 끝난 `4401` 포함) 새 인증서로 한 번 바로 다시 연결한다. iOS 구현은 미검증(Mac 빌드 필요).

### 1.4 서버 인증서 갱신·서버 키 교체·Device CA 분실 (2026-12-08, SEC-KEY-*)

모든 동작은 PC 소유자가 admin 프로토콜(§10.15)·GUI·CLI로만 시작한다. 폰 쪽 명령으로는 시작할 수 없다.

- **서버 인증서 갱신(같은 키):** 서버 인증서는 저장하지 않고 시작할 때마다 저장된 서버 키로 새로 만든다(수명 825일, `SERVER_CERT_LIFETIME_DAYS`). 오래 켜 둔 Bridge를 위해 `serverCertRenew`로 같은 키의 새 인증서를 만들 수 있다. **pin(SPKI)은 그대로**라 폰은 알아채지 못한다(폰은 인증서 유효기간이 아니라 SPKI pin만 본다, §1.1). 감사 기록 `server_cert_renewed`(`notAfter=<unix> by=pc|auto`)를 **먼저** 쓰고, 다음 TLS handshake부터 새 인증서를 쓴다(재시작 없음, TLS 재개는 꺼져 있음). 관리 상태(`snapshot.serverCert`)는 남은 일수를 보여 주고 60일 미만이면 `renewDue`로 경고한다. daemon은 30일 미만이 되면 스스로 갱신한다(`by=auto`, 실패하면 1시간 뒤 다시).
- **서버 키 교체 (2단계, 인계):** 폰은 서버 SPKI를 pin으로 고정하므로 키를 그냥 바꾸면 모든 폰이 끊긴다. 그래서:
  1. **준비** `serverKeyPrepare`: daemon이 새 P-256 키를 만들고, 키 파일과 같은 방식(DPAPI 보호 wrap)으로 감싸 저장소 선택 행 `key_change`(schema 5)에 둔다(감사 `server_key_prepared`, `next=<fp> until=<unix>`). 이미 준비된 키가 있으면 `alreadyExists`.
  2. **알림:** 그 뒤 인증된 서비스 WebSocket의 `hello`에 `serverKeyNext {spkiDer, currentSpkiDer, until, signature}`(DER·서명은 표준 base64, `until`은 RFC 3339)가 들어간다. `signature`는 **지금 서버 키**의 ECDSA P-256/SHA-256(DER) 서명이고 서명 대상은 `LP("agettalk-server-key-next-v1") ‖ LP(bridgeId) ‖ LP(currentSpkiDer) ‖ LP(spkiDer) ‖ LP(until 문자열 그대로)`(LP = 4바이트 big-endian 길이 + 바이트)다. 준비 뒤 60일(`SERVER_KEY_ACTIVATE_WITHIN_DAYS`)이 지나면 더는 알리지 않는다. 준비된 키가 없으면 필드가 없다.
  3. **폰:** 네이티브가 `sha256(currentSpkiDer)`가 **저장된 pin**인지, 그 키로 서명이 맞는지, `until`이 미래이고 100일 이내인지, 다음 키가 다른 P-256 키인지 확인한 뒤에만 다음 pin과 기한(`until`, 준비 뒤 90일 `SERVER_KEY_NEXT_VALID_DAYS`)을 기록 옆에 보관하고 `server.keyAck {fingerprint}`를 보낸다(답 `server.keyAcked {fingerprint}`, 알린 키가 아니면 `proto.invalid`). Bridge는 확인한 기기를 저장소에 적어 PC 화면에 "확인한 기기 N/M"으로 보여 준다(감사 기록 없음). `hello`에 `serverKeyNext`가 **없으면** 폰은 보관한 다음 pin을 지운다(취소·기한 지남).
  4. **교체** `serverKeyActivate{fingerprint}`(GUI·CLI는 `서버 키 교체` 입력): 보여 준 키(fingerprint)와 준비된 키가 같고 준비 뒤 60일 안일 때만. 순서: 페어링 시작을 막고 진행 중인 페어링을 끝냄 → **디스크 먼저**(identity 행의 서버 지문 + 키 파일 바이트를 같은 commit의 `key_change.staged`에, 감사 `server_key_replaced` `previous=<fp> new=<fp> acked=<N>`) → 키 파일 교체(실패해도 다음 시작이 staged 키로 마저 씀) → 메모리(다음 handshake부터 새 키) → 모든 연결을 `1001`("server key changed")로 끊음(폐기가 아니므로 `4401`이 아니다).
  5. **폰의 재접속:** 지금 pin이 맞지 않으면(`pin.mismatch`) 기한 전의 다음 pin으로 **한 번만** 다시 연결하고, 되면 그 pin이 기록의 pin이 된다(`credential.pinPromote`). 네이티브 mTLS 신원도 저장된 pin 또는 기한 전의 다음 pin에만 묶인다.
  - **놓친 폰:** 준비~교체 사이에 한 번도 연결하지 않은 폰(또는 교체 뒤 90일 안에 연결하지 않은 폰)은 다음 pin이 없으므로 연결하지 못한다(fail closed). PC에서 그 기기를 지우고(폰에서도 브릿지를 지운 뒤) 다시 페어링해야 한다. 자동 폐기는 하지 않는다.
  - **알리지 않은 키는 절대 받지 않는다:** Bridge는 준비된(디스크의) 키와 fingerprint가 같을 때만 바꾸고, 다음 시작에서 키 파일이 identity 행과 다르면 staged 키 외에는 거부한다. 폰은 서명이 맞는 알림으로 보관한 pin 외에는 연결하지 않는다.
  - `serverKeyCancel`은 준비된 키를 지운다(감사 `server_key_cancelled`). 그 뒤 `hello`에 알림이 없으므로 폰도 지운다.
  - **호환:** `hello`는 엄격하게 해석되므로 이 필드를 모르는 **이전 앱은 키가 준비된 동안 `hello`를 거부**한다. 키를 준비하기 전에 모든 폰의 앱을 먼저 업데이트한다. `key_change` 행은 이전 빌드가 읽지 못한다(되돌리기 제약, 다른 schema 5 선택 행과 같음).
- **Device CA 분실·유출** `deviceCaReset{}`(GUI·CLI는 `모든 기기 다시 페어링` 입력): 순서: 페어링 시작을 막고 진행 중인 페어링을 끝냄 → **모든 활성 기기를 먼저 폐기**(메모리 즉시·연결 끊음·디스크 저장, 기존 폐기 경로) → 새 Device CA(같은 subject)와 **새 서버 키**를 같은 bridgeId로 만들어 한 commit에 저장(남은 활성 기기 폐기, 유예 인증서·승인 키·준비된 다음 키 삭제, 감사 기기마다 `device_revoked` + `device_ca_replaced` `revoked=<그 commit에서 폐기한 수> server=<새 fp>`) → 메모리 교체 → 모든 연결을 끊음. 서버 키도 바꾸는 이유: 같은 저장소 유출로 둘 다 새었을 가능성이 크고 어차피 모든 폰이 다시 페어링하기 때문이다. 저장에 실패하면 기기는 폐기된 채로, 이전 키·CA가 남는다(다시 실행할 수 있음). 긴급 차단 중에도 된다. 모든 폰은 브릿지를 지우고 새 QR로 다시 페어링한다.

## 2. 페어링

QR payload (JSON, UTF-8):

```json
{"v":1,"bridgeId":"uuid","serverName":"Home Mac","endpoint":"wss://192.168.0.10:18443/v1/ws",
 "pairingEndpoint":"https://192.168.0.10:18444","serverKeyFingerprint":"sha256:...",
 "pairingToken":"base64url(32 bytes CSPRNG)","expiresAt":"RFC3339"}
```

1. 모바일: QR 파싱 → pairing listener에 TLS 연결 → SPKI pin 검증 **성공 후에만** token 전송.
   - commitment에는 서버 SPKI 전체가 필요하지만 QR에는 해시만 있다. 그래서 폰은 CSR을 보내기 전에 **HTTP를 보내지 않는 pin 검증 TLS 1.3 연결**을 한 번 맺어 검증된 SPKI를 얻는다. 이후 CSR·reveal 연결의 SPKI도 이 값과 같아야 한다. 서버는 이 연결을 실패로 세지 않고, 연결이 닫히면 자리를 바로 반환해야 한다.
2. 폰이 새 `clientNonce`(32B CSPRNG)를 만들고 `POST /pair/v1/csr`를 보낸다. body: `{pairingToken, csrDer, deviceName, platform, clientCommitment}`. **`clientNonce`는 보내지 않는다.**
   - 서버: token 상수시간 비교 + 만료 + 미사용 확인 → **원자적으로 소비해 `awaiting_reveal` 상태로 전환**(재사용 불가). CSR 서명(키 소유 증명) 검증, 키 알고리즘 P-256 강제. CSR subject/extension은 무시(서버가 부여).
   - 서버는 commitment를 받은 **뒤에** 새 `serverNonce`를 만든다. 응답: `{pairingId, serverNonce}`.
3. 폰은 `serverNonce`를 받아 고정한 뒤에만 `POST /pair/v1/reveal`을 보낸다. token은 헤더, body: `{pairingId, clientNonce}`. 응답: `{"status":"pending_approval"}`.
   - 서버는 commitment를 다시 계산해 상수시간으로 비교한다. 다르면 세션을 즉시 닫는다(`401 pairing.commitment_mismatch`). 같은 값의 재전송과 승인·거절 이후의 요청은 §2.1의 표를 따른다.
   - reveal이 성공하기 전에는 PC에 SAS를 표시하지 않고 PC 승인을 거부한다.
4. PC에 SAS(§2.1)를 표시한다. 사용자가 이를 **폰에 입력**하고 폰이 자신이 계산한 값과 비교한다. 일치하기 전에는 폰에 코드를 표시하지 않으며 3회 틀리면 중단한다. 일치하면 폰에도 코드를 표시하고, PC 소유자가 이를 확인한 뒤 승인/거절한다(모바일 생체 인증으로 대체 불가).
5. 모바일 폴링 `GET /pair/v1/status/{pairingId}` (token 헤더) → `awaiting_reveal | pending_approval | approved | rejected`. 승인 시 `{deviceId, certificateDer, caCertDer, serviceEndpoint, permissions}`. 폰은 **코드 일치와 승인이 모두 끝난 뒤에만** 인증서를 저장하고, 승인이 먼저 오면 메모리에만 둔다.
6. 실패 시도 제한: listener당 5회 실패 시 페어링 세션 종료. 토큰 원문 로그 금지(hash 앞 8자만). 출발지마다(루프백 제외) 2회 실패하면 그 출발지는 그 listener가 끝날 때까지 `429 rate.limited`를 받는다(세션까지 가지 않음, §10.11).

### 2.1 구현 확정 사항 (bridge-security / bridge-daemon, 2026-12-01)

- 인코딩: `pairingToken`, `clientNonce`, `clientCommitment`, `serverNonce` = base64url(no pad) of 32 bytes. `csrDer`, `certificateDer`, `caCertDer` = 표준 base64(패딩 포함). `platform` ∈ `ios|android`.
- status와 reveal 요청의 token은 HTTP 헤더 `X-Agettalk-Pairing-Token`으로 보낸다(URL/쿼리에 넣지 않음 — 로그 유출 방지).
- CSR: 서명 알고리즘 `ecdsa-with-SHA256`, 키 `id-ecPublicKey`+`prime256v1`만 허용. CSR의 subject/SAN/EKU/KeyUsage는 모두 무시하고 서버가 CN=SAN URI=deviceId, EKU=clientAuth, KU=digitalSignature, serial=128bit 난수를 부여.
- 실패 카운트: 승인이 완료되기 전에는(승인 저장 중 포함) 잘못된/형식 오류 token, **이미 소비된 token 재사용**, status·reveal의 token 불일치를 모두 1회 실패로 센다. 5회째에 세션을 종료한다(`410 pairing.locked_out`, 예외는 아래 token 재사용 항목). **승인이 완료된 뒤에는 거부만 하고 세지 않는다.** 이때의 응답은 `401 pairing.unauthorized` 또는 `401 pairing.already_used`이다. 첫 승인 응답 후의 CSR·reveal에는 token을 확인하기 전에 `410 pairing.closed`로 답한다. 승인 후에도 세면 listener에 접근할 수 있는 공격자가 승인된 기기를 철회시킬 수 있기 때문이다.
- 원자성: token 확인·소비(`Open → AwaitingReveal`)는 한 mutex 안에서 수행. CSR이 무효하면 token은 소비되지 않는다(실패 카운트도 증가하지 않음).
- 세션/listener 수명: 시작 후 최대 120초(PAIRING_TTL)이며, 벽시계와 단조 시계 중 먼저 끝나는 쪽을 따른다. 제출·PC 승인·결과 응답이 모두 이 안에 끝나야 한다. 거절 결과는 한 번 응답하면 세션을 닫는다. 승인 결과는 첫 응답 후 같은 token과 pairingId로 **최대 2회, 첫 응답부터 30초 안에** 다시 받을 수 있으며 120초 한도는 늘어나지 않는다. 그동안 CSR과 reveal은 `410 pairing.closed`이다. 허용 횟수를 다 쓰거나 시간이 지나면 닫힌다. 긴급 차단, 그 기기의 폐기, 취소, Bridge 종료, 새 페어링 시작 시에도 끝난다. 활성 세션은 새 시작으로 바뀌지 않는다.
- 정상 종료(만료, 실패 5회, 취소 포함) 시 새 연결을 받지 않고, 진행 중인 요청에만 최대 2초를 준다. 유휴 연결과 진행 중인 TLS handshake는 바로 닫는다. 긴급 차단, 그 기기의 폐기, Bridge 종료 시에는 모든 페어링 연결을 즉시 끊는다. 폰에는 연결 오류나 `410`이 보일 수 있다.
- 승인할 때 서명이 끝나면 세션이 열려 있고 만료되지 않았으며 같은 승인이 진행 중인지 다시 확인한다. 아니면 등록하거나 승인 감사 기록을 남기지 않는다. 확인한 뒤 세션이 끝나면 등록을 철회한다.
- 연결을 끊은 뒤에는 새 ping·pong·hello·응답을 시작하지 않는다(보내지 않은 데이터가 없을 때의 close frame 1개는 예외). 끊는 순간 실행 중이던 명령 하나의 처리 또는 메시지 하나의 전송 시도 중 **하나만** 끝날 수 있다.
- 승인됐지만 인증서를 담은 응답을 한 번도 만들지 않고 세션이 끝나면 Bridge는 그 등록을 폐기한다. **응답을 만들었다는 것은 폰이 받았다는 뜻이 아니다.** 응답이 유실되고 다시 받지 못하면 등록이 활성 상태로 남으므로, PC에서 확인하고 폐기해야 한다.
- `LP(x)` = u32 big-endian 바이트 길이 || x. `bridgeId`는 소문자 UUID의 UTF-8 바이트(대문자가 있는 QR은 거부), SPKI는 DER, nonce는 원시 32바이트.
- `clientCommitment = SHA-256(LP("agettalk-commit-v1") || LP(bridgeId) || LP(serverSPKI) || LP(deviceSPKI) || LP(clientNonce))`
- `SAS = decimal6(SHA-256(LP("agettalk-sas-v2") || LP(bridgeId) || LP(serverSPKI) || LP(deviceSPKI) || LP(clientNonce) || LP(serverNonce)))`, `decimal6(h) = format("{:06}", u64_be(h[0..8]) mod 1_000_000)`. v1은 ADR-0006의 공격 때문에 폐기했으며 fallback은 없다.
- reveal 응답(token·pairingId·본문이 올바를 때). ACK = `200 {"status":"pending_approval"}`이며 **reveal을 받았다는 뜻일 뿐**이다. 진행 상태는 status로만 알린다.

  | 세션 상태 | commitment와 맞는 값 | 다른 값 (모두 `401 pairing.commitment_mismatch`) |
  |---|---|---|
  | awaiting_reveal | ACK, 승인 대기로 전환 | 세션 닫음 |
  | 승인 대기 | ACK, 변화 없음 | 세션 닫음 |
  | 승인 저장 중 | ACK, 변화 없음 | 세션 닫음. 이미 저장된 등록은 철회하고 소유자에게 오류를 알림 |
  | 승인됨(첫 승인 응답 전) | ACK, 변화 없음 | **세션 유지**. 닫으면 승인된 기기가 철회되기 때문이다. 실패로 세지 않음 |
  | 승인 응답 후 | `410 pairing.closed` | 왼쪽과 같음 |
  | reveal 후 거절됨 | ACK, 변화 없음 | 세션 닫음 |
  | reveal 전 거절됨 | `410 pairing.closed`. status는 계속 `rejected` | 세션 닫음 |
  | 닫힘 / 실패 5회 | `410 pairing.closed` / `410 pairing.locked_out` | 왼쪽과 같음 |

- reveal의 잘못된 token은 `401 pairing.unauthorized`(실패로 셈), 잘못된 pairingId는 `404 pairing.not_found`(세지 않음), 잘못된 본문은 `400 proto.invalid`(상태 변화 없음)다. 요청 시간 초과는 `408 pairing.timeout`이다. 413, 405, 없는 경로의 404는 표준 오류 본문을 보장하지 않는다.
- 5번째 실패로 세션이 닫힌다. 그 요청이 소비된 token 재사용이면 응답은 `401 pairing.already_used`이고, 다음 요청부터 `410 pairing.locked_out`이다.
- QR host: IP 주소, 또는 밑줄이 없고 마지막 label이 영문자로 시작하는 호스트 이름. zone ID, 끝의 점, 미지정 주소는 허용하지 않는다.
- QR의 `serverName`은 §9의 이름 규칙을 지키고 UTF-8로 256바이트 이하여야 한다.
- reveal 응답을 받지 못해도 폰은 다시 보내지 않고 페어링을 중단하며, PC에 기기가 등록되었을 수 있다고 안내한다. 서버의 같은 값 재전송 처리는 방어용이다.
- QR의 URL에는 항상 명시적 포트를 쓰고, IPv6 주소는 대괄호로 감싼다.
- HTTP 오류 본문 `{"error": code}`: `401 pairing.unauthorized`, `401 pairing.already_used`, `401 pairing.commitment_mismatch`, `503 emergency.locked`, `410 pairing.locked_out`, `410 pairing.closed`, `400 proto.invalid`, `404 pairing.not_found`. 본문 최대 16 KiB, JSON 깊이 ≤ 4.
- Pairing listener의 Router에는 `/pair/v1/csr`, `/pair/v1/reveal`, `/pair/v1/status/{pairingId}` 외 라우트가 없다(나머지 404, WS 업그레이드 불가).

## 3. Envelope (WSS 텍스트 프레임, JSON)

```json
{"protocolVersion":1,"eventId":"uuid","type":"message.send","roomId":"uuid","sessionId":"uuid",
 "clientRequestId":"uuid","sequence":null,"timestamp":"RFC3339","payload":{}}
```

- 서버→클라이언트 이벤트: `sequence` = **브릿지 단위 단조 증가 u64 커서**(서버만 할당).
- 클라이언트→서버 명령: `sequence` 무시(신뢰하지 않음), `clientRequestId` 로 (deviceId, clientRequestId) 중복 제거(24h 보존).
- `deviceId`는 envelope/payload에 존재해도 **TLS principal과 다르면 거부** (`auth.principal_mismatch`).
- 제한(상수, `bridge-protocol::limits`): 프레임 ≤ 256 KiB, JSON 깊이 ≤ 16, 문자열 필드 ≤ 64 KiB(메시지 본문) / 256 B(ID·type), 알 수 없는 필드 거부(`deny_unknown_fields`), 알 수 없는 type 거부.
- (구현 확정) envelope에 선택 필드 `deviceId`를 허용한다 — `deny_unknown_fields` 때문에 이 필드가 없으면 principal 불일치가 `proto.invalid`로만 처리되어 `auth.principal_mismatch`를 구분할 수 없기 때문. 값은 주장일 뿐이며 TLS principal과 다르면 거부한다. `approval.response` payload의 선택 `deviceId`(요청서 §14.2 예시)도 동일 규칙.
- (구현 확정) 모든 클라이언트 명령에 `clientRequestId`가 **필수**다(없으면 `proto.invalid`). 기기별 보존 상한 10,000개, 상한 초과 시 오래된 ID를 잊지 않고 `rate.limited`로 거부(fail closed).
- (구현 확정) ID류 필드(eventId, roomId, sessionId, clientRequestId, deviceId, requestId, optionId, actionDigest, op, target) 문자 집합: `[A-Za-z0-9-_.:+/=]`, 1..256 바이트. 텍스트 프레임만 허용, binary 프레임은 `proto.invalid`. 프레임이 256 KiB를 넘으면 WebSocket 계층에서 연결이 종료된다.
- 서버는 매 명령마다 레지스트리(등록·폐기·serial)와 인증서 `notAfter`를 재확인하고, 실패 시 `4401`로 닫는다.

### 3.1 메시지 타입 (클라이언트 → 서버)

| type | payload | 권한 |
|---|---|---|
| `sync.request` | `{afterSequence, historyEpoch?}` (AI 방: §11.4) | 연결된 기기 |
| `room.list` | `{}` | 기기가 접근 가능한 방만 반환 |
| `room.create` | §10.2 `{profileId, name, strict?}` (S5-2부터. 예전 `{name, profileId, cwd?}`는 없어짐) | `room.create` |
| `message.send` | `{text}` → 해당 방 PTY 입력 (control lease 보유 시) | `room.write` |
| `lease.acquire` / `lease.release` | `{}` | `room.write` |
| `approval.response` | `{requestId, selectedOptionId, actionDigest}` | `room.approve` |
| `interaction.input` | `{interactionId, optionId}` 또는 `{interactionId, text}` (Detected — 수동 입력) | `room.write` |
| `control.challenge.request` / `control.signed` | §5 | 작업별 |
| `cert.renew` | `{csrDer}` → `cert.renewed {certificateDer, caCertDer, notAfter}` (§1.3) | 연결된 기기, 자기 인증서만 |
| `server.keyAck` | `{fingerprint}` → `server.keyAcked {fingerprint}` (§1.4, 알린 다음 서버 키를 보관했다는 확인) | 연결된 기기 |

### 3.2 서버 → 클라이언트

`message.output`(source=`cli`, 정제된 텍스트/스냅샷), `room.state`, `approval.request`, `approval.resolved`, `interaction.detected`, `session.ended`, `error`, `sync.snapshot`, `sync.complete`.

(구현 추가) `hello` — WS 연결 직후 1회: `{deviceId, bridgeId, protocolVersion, sequence, permissions}`. `room.list.result` — `room.list` 응답 `{rooms: [...]}`. `error` payload = `{code, message}`이며 요청의 `clientRequestId`를 echo한다. `approval.resolved` payload = `{requestId, state, delivered}`.

**현재 빌드의 명령 활성 상태:** `sync.request`, `room.list`, `approval.response`와 §10의 SSH·DB 방 명령(S5-2, §10.8)을 처리한다. `message.send`, `lease.*`, `interaction.input`, `control.*`는 G2/G3 게이트 전이므로 `proto.not_implemented`로 거부한다(원격 CLI 실행 경로 없음). `approval.response`는 승인 상태 기계까지만 연결되어 있고 PTY 전달은 연결되지 않았다(`delivered:false`).

- CLI 출력은 **항상 `message.output` payload 안의 데이터**다. CLI가 출력한 JSON/텍스트는 다른 type으로 승격되지 않는다.
- `message.output.text`는 ANSI 제거·제어문자 제거된 문자열. OSC 52, OSC 8 자동 열기, HTML 미전송. 모바일 Markdown 렌더러는 raw HTML·자동 링크 실행 비활성.

## 4. 승인

`approval.request`:

```json
{"requestId":"uuid","roomId":"uuid","sessionId":"uuid","generation":3,"source":"bridge|cli_adapter|pty_detected",
 "verificationLevel":"verified|detected","title":"...","rawExcerpt":"...","actionDigest":"sha256:...",
 "options":[{"id":"once","label":"이번만 허용"},{"id":"deny","label":"거절"}],"expiresAt":"RFC3339"}
```

- `actionDigest = sha256(canonical JSON of {roomId, sessionId, generation, source, title, rawExcerpt, options})`.
  - (구현 확정) 표기: `"sha256:" + lowercase hex(64자)`. canonical JSON = 모든 객체 키를 사전순 정렬, 공백 없음, serde_json 문자열 escape, `generation`은 정수, `source`는 `bridge|cli_adapter|pty_detected`, `options`는 `[{id,label}]` 배열(순서 유지). 모바일은 이 값을 계산하지 않고 받은 값을 그대로 echo한다.
  - `source=pty_detected`이면서 `verificationLevel=verified`인 요청은 서버가 생성 자체를 거부한다.
- `verified`는 Bridge 자체 통제 계층(프로필 승인, 파일 전송, 시스템 제어) 또는 PTY 밖 신뢰 채널을 통한 구조화 어댑터 이벤트에만 부여. PTY 출력 기반은 항상 `detected`.
- 서버 검사(모두 통과해야 1회 소비): requestId 존재, 상태 `pending`, roomId/sessionId/generation 현재값 일치, `actionDigest` 일치, 미만료, 기기 권한 `room.approve`, `selectedOptionId ∈ options`, 원자적 CAS `pending → consumed`.
- 입력 바이트 매핑은 서버가 보유(`optionId → bytes`); 클라이언트 문자열 미사용.
- 결과 상태: `consumed → delivered`(PTY write 성공) / `delivery_unknown`(crash 경계) — 자동 재전송 없음. `stale`(프로세스 종료/generation 변경), `expired`.

## 5. 중요 작업 서명 (기기 키)

`control.challenge.request {op, target}` → 서버 `{challengeId, nonce, expiresAt, digest}`; 클라이언트는 `sign_p256(SHA-256("agettalk-ctl-v1"||bridgeId||op||target||digest||nonce||expiresAt))` 로 `control.signed {challengeId, signature}`. 서버는 해당 기기 인증서 공개키로 검증하고 nonce 1회 소비.
PC 직접 승인이 필요한 작업(새 기기·새 프로필·Full Access 활성)은 이 경로로 대체 불가.

## 6. 동기화

- 재접속: `sync.request {afterSequence: hwm}` → 서버는 접근 권한 있는 방의 이벤트를 `hwm+1..current` 순서대로 replay 후 `sync.complete {sequence}` → live. 보존 범위 밖이면 `sync.snapshot` 후 진행.
- 방 접근권한이 박탈된 방의 이벤트는 replay에서 제외.
- AI 방의 `hello.historyEpoch`, `sync.snapshot`/`sync.complete`, `history.page` 세부는 §11.4. AI 방이 켜진 Bridge에서 `hello.sequence`와 `sync.complete.sequence`는 `history.db`의 마지막 커밋 seq다.

## 7. 오류 코드

`auth.*`(principal_mismatch, revoked, expired, required — HTTP 401 서비스 미들웨어), `perm.denied`, `proto.invalid`, `proto.too_large`, `proto.unknown_type`, `proto.duplicate`(구현 추가: clientRequestId 중복), `proto.not_implemented`(구현 추가: 게이트 미통과로 비활성화된 명령), `rate.limited`, `approval.{not_found,expired,stale,digest_mismatch,already_consumed,invalid_option}`, `room.{not_found,input_locked}`, `lease.not_held`, `emergency.locked`, `cert.{not_due,key_mismatch,renew_failed}`(§1.3).

Bridge 종료 시 WebSocket은 `1001`로 닫는다.

WS close codes: `4401` 인증 실패/폐기/만료, `4403` 권한, `4408` 긴급 차단, `4413` 너무 큼, `4429` rate limit.

## 8. 파일 전송 (HTTPS, mTLS)

`POST /files/v1/uploads` → `{uploadId}`; `PUT /files/v1/uploads/{id}/chunks/{n}`; `POST .../commit {sha256, size, overwrite:false}`. Staging 디렉터리 → 해시 검증 → 기본 덮어쓰기 거부 → atomic rename. 다운로드는 방 허용 루트 내부 경로만, OS별 no-follow open 후 handle 기반 경계 재검증.

## 9. 구현 확정 사항 (2026-12-01, Rust ↔ Dart 정렬)

- QR `endpoint`는 WSS 경로를 포함한다(`wss://host:port/v1/ws`). `pairingEndpoint`는 경로 없음.
- 페어링 HTTP 500 응답 본문: `{"error":"internal"}` (상세 정보 미노출).
- 교차 언어 테스트 벡터(ADR-0006): bridgeId `00000000-0000-4000-8000-000000000001`, serverSPKI `b"server-spki"`, deviceSPKI `b"device-spki"`, clientNonce `[0x01;32]`, serverNonce `[0x02;32]` → commitment `sybgeWj4xqIV8GDvzVz8VDSb8cG4qvaNp0QyInEN6R0` (hex `b326e07968f8c6a215f060efcd5cfc54349bf1c1b8aaf68da7443222710de91d`), SAS `510148`.
- 미정: `message.output` 정식 타입(Rust 미정의, Dart는 `{source:"cli", text}` 가정), `room.list.result`의 room 항목 형태, `approval.resolved`·`sync.complete` Dart 모델 — Phase 2에서 확정.
- 이름 규칙: 사용자가 정하는 이름(기기 이름 `deviceName`, 방 이름 `room.create.name`)은 trim(Unicode White_Space) 후 비어 있지 않아야 하고, 제어 문자·보이지 않는/방향 전환 서식 문자(`is_forbidden_display_char`)와 이모지를 포함할 수 없다(ZWJ 시퀀스만이 아니라 이모지 전체 금지). 이모지 범위: U+20E3, U+2300–23FF, U+25FD–25FE, U+2600–27BF, U+2B00–2BFF, U+FE00–FE0F, U+1F000–1FAFF, U+1FC00–1FFFD, U+E0000–E007F. 길이 제한(256바이트)은 별도. **파일 이름은 이 규칙에서 제외**되며 `sanitize_filename` 동작은 그대로다. 구현: Rust `bridge-protocol::text::is_valid_name`, Dart `lib/protocol/name_rules.dart` `isValidName` (동일 테스트 벡터).

## 10. SSH·DB 방 (초안, rooms.v1 — S1)

Status: **초안 — S5-2부터 daemon에 연결됨(§10.8).** Rust 정의: `crates/bridge-rooms` (`wire.rs` 메시지, `profile.rs` 접속 프로필, `challenge.rs` 서명, `lifecycle.rs` 타이머, `command.rs` 상태 기계, `room.rs`·`acl.rs` 모델). 설계: `docs/design/ssh-db-rooms-and-mobile.md`. 소유자 결정: 승인은 허용 목록 밖의 명령에만 필요하고(D1), 생체 인증이 안 되면 OS 기기 PIN으로 대신할 수 있다. **접속 대상은 PC에서만 등록한다(2026-12-02, §10.7).**

### 10.1 공통

- envelope은 §3 그대로(`protocolVersion` 1). `hello.capabilities`에 `rooms.v1`, `ssh.v1`, `db.v1`, `approve.v1`을 추가한다(S5). 모든 새 이벤트 payload에는 `"v":1`이 들어간다.
- 모든 payload는 `deny_unknown_fields`이며, ID 필드는 §3의 ID 규칙을 따른다. 방이 정해지는 명령은 payload에 `roomId`를 넣는다. envelope에도 `roomId`가 있으면 둘이 같아야 한다(S5에서 확인).
- **중복 키 거부:** 프레임 안의 어떤 객체(envelope, payload, 중첩 객체)든 같은 키가 두 번 나오면(escape를 풀어서 비교, `"a"`와 `"a"`은 같은 키) `proto.invalid`다. `bridge_rooms::wire::parse_room_command`가 원본 프레임 바이트로 먼저 검사한다. (`bridge-protocol`의 `parse_client_frame`은 아직 이 검사를 하지 않는다. serde_json은 마지막 값을 쓴다.)
- **`clientRequestId`:** 방 명령의 중복 제거 키 `(deviceId, clientRequestId)`에서 `clientRequestId`는 **envelope의 `clientRequestId` 필드** 값이다(§3, 필수). payload에는 이 필드가 없다. `deviceId`는 TLS principal이다.
- 원격 출력과 결과는 sync replay 대상이 아니고 저장하지 않는다. 재부착하면 빠진 구간을 `stream.gap`으로 알린다.
- §3.1의 기존 `room.create {name, profileId, cwd?}`는 S5에서 아래 `{profileId, name, strict?}`로 바뀐다(`cwd` 없음).

### 10.2 클라이언트 → 서버

| type | payload | 권한 |
|---|---|---|
| `room.create` | `{profileId, name, strict?}`. `profileId`는 PC에 등록되고 사용 중인 접속 프로필(§10.7)이어야 하며, 없거나 비활성이면 `profile.not_found`다. **host, port, user, database, tunnel, authMethod, keyId, readOnly, kind, envLabel 필드는 없고, 보내면 알 수 없는 필드로 `proto.invalid`다.** 방 종류·대상·인증 방식·읽기 전용 여부는 모두 프로필에서 온다. `strict`(기본 false)는 승인을 더 요구하는 쪽으로만 작동한다. `name`은 §9 이름 규칙. 비밀 필드는 없다 | 기기 `room.create`. 만든 기기만 방의 모든 권한을 갖는다 |
| `room.delete` · `room.attach` · `room.disconnect` · `room.connect` | `{roomId}` | 방 ACL(`connect`는 `connect`). `room.delete`는 **방을 만든 기기만**(다른 기기·모르는 방은 똑같이 `perm.denied`) |
| `secret.submit` | `{attemptId, field, value}`. `value`는 1 KiB 이하다. 디코드된 `value` 문자열 버퍼 하나를 다른 필드 검사 전에 zeroize 저장소로 **옮기고**(복사 아님) 모든 경로에서 drop할 때 지운다. envelope을 읽은 직후 payload는 프레임 객체로 옮겨지고, 그 객체는 `secret.submit`이면 drop할 때 payload의 모든 문자열을 0으로 덮는다. 그래서 envelope 검사, principal 확인, `clientRequestId` 중복 제거, 프레임 속도 제한, 중복 키 검사 등 **어느 단계에서 거부되어도** 값 버퍼는 지워진다. **지우지 않는 것:** envelope 파싱이 실패할 때 serde_json이 만든 부분 값, 원본 WebSocket 프레임 바이트, TLS·WS 스택 내부 버퍼, JSON 문자열에 escape가 있을 때 serde_json이 쓰는 임시 버퍼. S5는 자기가 가진 프레임 버퍼를 디코드 후 지우고, 이 type의 프레임은 로그에 남기지 않는다 | **그 연결 시도(`attemptId`)를 시작한 기기만**(다르면 `perm.denied`, 값 폐기). 시도마다 **한 번만** 쓴다: `(attemptId, field)`의 첫 값만 인증 1회에 쓰고 버리며, 반복은 거부한다. 인증 실패 후에는 새 시도가 필요하다(S5) |
| `input.submit` | `{roomId, mode:"query"/"direct", text}`. `text`는 1 B 이상 16 KiB 이하다. `mode`는 주장일 뿐이며, Bridge가 다시 판별해 다르면 `proto.invalid`(S2). 로그·`Debug` 출력에는 `text` 대신 길이만 남긴다 | `query` / `exec` |
| `approval.sign` | `{challengeId, signature}`. `signature`는 표준 base64(패딩 필수, 정규형)로 96자 이하이고, DER로 72 B 이하다 | 그 challenge의 기기 |
| `command.cancel` · `log.stop` · `session.keepalive` | `{roomId, requestId?}` | 방 ACL. `log.stop`은 `query` 권한이 있는 **세션 소유 기기**만(§10.10) |
| `approvalKey.enroll` | `{spkiDer, popSignature}`. 둘 다 표준 base64이고 SPKI는 정확히 91 B(아래 형식)다 → `approvalKey.pending` | 연결된 기기 |
| `approvalKey.check` | `{fingerprint}`. 이 휴대폰이 가진 승인 키의 지문(`sha256:` + base64url 43자, 정확히 이 형식) → `approvalKey.status`(§10.3 "승인 키 상태") | 연결된 기기(항상 TLS principal 자신의 키만) |
| `profile.list` | `{}`. 필드가 없고, 보내면 `proto.invalid`다. 답은 `profile.list.result`(§10.5). 같은 기기 재확인과 방 프레임 속도 제한(§10.5)을 다른 방 메시지와 똑같이 거친다 | 기기 `room.create`. 없으면 `perm.denied` |

### 10.3 승인 키와 challenge 서명 (approve-v1)

- **키:** ECDSA P-256. Android는 Keystore(StrongBox→TEE), iOS는 Secure Enclave를 쓰며 사용자 인증(생체 또는 OS 기기 PIN)이 있어야 쓸 수 있다. 등록 형식은 DER SubjectPublicKeyInfo 91 B이며, `3059301306072a8648ce3d020106082a8648ce3d030107034200` 뒤에 비압축 점 `04‖X‖Y`(65 B)가 온다. 압축 점, 다른 곡선, 다른 길이는 거부한다.
- **서명:** ASN.1 DER `ECDSA-Sig-Value`이며, 아래 서명 입력에 SHA-256을 **한 번만** 적용한다(Android `SHA256withECDSA`, iOS `.ecdsaSignatureMessageX962SHA256`). Bridge는 ring `ECDSA_P256_SHA256_ASN1`으로 검증한다. 미리 해시해서 넘기지 않는다.
- **서명 입력:** `LP(x)`는 §2.1과 같다. 문자열은 `approval.challenge`에 온 값 그대로의 UTF-8이다.
  `LP("agettalk-approve-v1") ‖ LP(bridgeId) ‖ LP(deviceId) ‖ LP(challengeId) ‖ LP(requestId) ‖ LP(kind) ‖ LP(roomId) ‖ LP(sessionId) ‖ LP(u64be(generation)) ‖ LP(target) ‖ LP(profileId) ‖ LP(profileDigest 32 B) ‖ LP(cwd) ‖ LP(keyId 또는 빈 값) ‖ LP(keyFingerprint 또는 빈 값) ‖ LP(hostKey 또는 빈 값) ‖ LP(SHA-256(text) 32 B) ‖ LP(nonce 32 B) ‖ LP(expiresAt)`
  - `kind`는 `ssh.connect` / `ssh.exec` / `db.connect` / `db.query`다. 연결 승인에서 `text`는 빈 문자열이다. DB의 `cwd`도 빈 문자열이다. `nonce`는 wire의 base64url(패딩 없음)을 디코드한 원시 32 B다. `expiresAt`은 wire 문자열 그대로이며 형식은 항상 `YYYY-MM-DDTHH:MM:SS.mmmZ`다.
  - `hostKey`(2026-12-03, S5-2 리뷰)는 그 세션이 PC의 신뢰 목록으로 확인한 SSH 호스트 키의 OpenSSH 지문(`SHA256:` + base64 43자) 그대로다. SSH 방은 그 서버, 터널을 쓰는 DB 방은 터널 경유지의 키이며, 터널 없는 DB 방은 빈 값이다(`approval.challenge`에 `hostKey`가 없다). 연결 승인과 명령 승인 모두 같은 세션의 값을 묶는다. 폰은 승인 화면에 지문을 보여 준다.
  - `keyFingerprint`(2026-12-08, L3)는 `keyId`가 가리키는 SSH 개인키의 **공개키** OpenSSH 지문(`SHA256:` + base64, 최대 128 B 인쇄 가능 ASCII)이다. `keyId`가 있을 때만, 그리고 항상 함께 온다(하나만 있으면 Bridge는 발급하지 않고 폰·네이티브는 거부한다). SSH 키 인증 프로필(또는 키 인증 터널)의 연결·명령 승인에 들어가며, PC에서 키를 같은 `keyId`로 교체하면 지문이 바뀌어 이전 challenge는 `approval.stale`이 되고 서명은 맞지 않는다. 폰은 승인 화면에 `keyId`와 지문을 보여 준다. `ai.approve`에는 없다.
  - `profileDigest`는 wire의 `sha256:` + 소문자 hex를 디코드한 원시 32 B다. 폰에게는 불투명한 값이며, Bridge가 프로필 전체 내용(대상, DB, **터널 경유지**, **authMethod**, keyId, **readOnly**, 등록 로그, envLabel)으로 계산한다(§10.7).
  - 네이티브는 `SHA-256(text) == textDigest`를 확인하고, OS 프롬프트에 kind·target·원문 앞부분을 보여 준 뒤 필드로 직접 입력을 조립한다. 임의 바이트는 서명하지 않는다.
- **Bridge 검사:** 모두 통과해야 하고, 실패하면 실행하지 않는다. 순서가 중요하다.
  1. challenge가 있고 **그 challenge의 `deviceId`가 TLS principal과 같다.** 다른 기기가 보낸 것은 `approval.not_found`이며 challenge를 **소비하지 않는다**(다른 기기가 태우거나 존재를 알 수 없다).
  2. 아직 쓰지 않았다(`approval.already_consumed`). **여기부터는 첫 `approval.sign`이 성공하든 실패하든 그 challenge를 소비한다.**
  3. 30초 안이다. 시간은 단조 시계로 잰다(아래 suspend 규칙도 적용).
  4. 그 기기의 승인 키가 **PC 승인 상태**다(`pending`·`disabled`면 `approval.key_not_enrolled`).
  5. 서명이 맞는다.
  6. 바인딩한 모든 필드(bridgeId, deviceId, requestId, kind, roomId, sessionId, generation, target, profileId, profileDigest, cwd, keyId, keyFingerprint, textDigest)가 지금 값과 같다.
  7. 프로필이 지금도 사용 중이고 digest가 같다. 발급 뒤 프로필이 수정되거나 비활성화되면 `approval.stale`이다.
  8. 방 ACL에 `exec`(실행)이나 `connect`(연결) 권한이 있다.
- **상한:** 기기당 4개, Bridge 전체 64개. 기기당 개수에는 대기 중인 것과 **실패한 서명으로 소비된 것**을 그 만료 시각까지 함께 센다. 성공한 것은 바로 빠지고, 재사용을 `already_consumed`로 답하기 위한 기록만 만료 시각까지 남는다. 그래서 한 기기는 전체 64개 중 4개보다 많이 차지할 수 없다. 또 10분 안에 서명 실패(만료 제외)가 8번이면 그 기기에는 새 challenge를 발급하지 않는다(`rate.limited`).
- 방이나 세션이 끝나거나, 기기가 폐기되거나, 키가 바뀌거나, 프로필이 수정·비활성화되면 그 challenge는 무효가 된다.
- **Suspend:** 두 검사 사이에 벽시계가 단조 시계보다 15초 넘게 더 가면(PC 절전 등) 모든 challenge를 만료시키고 원격 세션을 닫는다(`session.ended` reason `suspended`). 벽시계가 앞으로 튀는 경우(NTP 보정)도 같게 다루며, 이 규칙은 무엇도 늘리지 않는다.
- **승인 키 등록:** `popSignature`는 `LP("agettalk-approve-enroll-v1") ‖ LP(bridgeId) ‖ LP(deviceId) ‖ LP(spkiDer)`에 대한 서명이다. 검증되면 `pending`으로 저장하고 `approvalKey.pending{enrollmentId, serverNonce, fingerprint}`를 보낸다. `serverNonce`는 키를 받은 **뒤에** 만든 32 B다. PC와 폰이 함께 보여 주는 6자리 코드는 `decimal6(SHA-256(LP("agettalk-approve-code-v1") ‖ LP(bridgeId) ‖ LP(deviceId) ‖ LP(spkiDer) ‖ LP(serverNonce)))`이고, `decimal6`은 §2.1과 같다. 소유자가 PC에서 대조해 승인해야 키가 `approved`가 된다. `fingerprint`는 `sha256:` 뒤에 base64url(SHA-256(SPKI))을 붙인 값이다.
- **승인 키 상태 (2026-12-11):** 휴대폰은 PC가 자기 키를 승인했는지 `approvalKey.check{fingerprint}`로 묻고, Bridge는 `approvalKey.status{fingerprint, status}`로 답한다. `status`는 `approved`(PC 승인, 서명을 이 키로 검증), `pending`(등록됨, PC 대조 대기, 만료 전), `none`(이 기기에 그 지문의 키가 없음: 등록 안 함, 다른 키로 바뀜, 대기 만료, 이미 지움) 중 하나다. 조회는 **TLS principal 기기의 기록만** 보며 다른 기기의 키·지문·개수는 어떤 답에도 드러나지 않는다(다른 기기의 지문을 물어도 `none`). PC 소유자가 기기의 키를 승인하거나 지우면 Bridge는 그 기기의 열린 연결마다 `approvalKey.status`(`approved` / `revoked`, `clientRequestId` 없음)를 보낸다(최선 노력: 연결이 없으면 보내지 않고, 휴대폰은 연결할 때마다 다시 묻는다). 휴대폰은 자기 키의 지문과 같을 때만 반영하고, 다른 지문의 알림이면 다시 묻는다. 휴대폰은 `approval.signature_invalid`를 받거나 등록이 거부되면 다시 묻는다.
  - **다시 등록할 때:** 휴대폰의 네이티브 `approvalKey.create`는 이전 키를 **먼저 지우고** 새 키를 만든다. PC는 새 키를 승인할 때까지 이전에 승인한 키로 검증하므로, 그 사이(또는 등록이 `rate.limited` 등으로 거부되어 새 키가 PC에 없을 때) 모든 서명은 `approval.signature_invalid`다. 휴대폰은 이 상태를 `none`/`pending`으로 알아 "다시 등록 필요" / "PC 승인 대기"로 보이고, PC가 승인한 키가 있으면 다시 등록 전에 확인을 받는다. Bridge 로그에는 서명이 맞지 않을 때 승인된 키의 지문이 남는다(`approved_key=sha256:...`).
- **교차 언어 벡터:** 아래 입력을 쓴다.
  - bridgeId `00000000-0000-4000-8000-000000000001`, deviceId `dev-a`, challengeId `ch-00112233445566778899aabbccddeeff`, requestId `req-1`
  - kind `ssh.exec`, roomId `room-1`, sessionId `sess-1`, generation 3
  - target `support@host.example:22`, profileId `prof-1`, profileDigest `[0x02;32]`, cwd `/home/test`, keyId 없음(keyFingerprint 빈 값), hostKey `SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE`(`[0x01;32]`의 base64, 패딩 없음), text `rm -rf /tmp/x`
  - nonce `[0x01;32]`, expiresAt `2026-12-02T00:00:30.000Z`

  결과는 다음과 같다.
  - textDigest: `sha256:56e9568a063f756214288981d1d1a7eaa6bf8feb375c6e4c64a6843deadabc6e`
  - 서명 입력: 413 B (keyFingerprint 앞에는 409 B, hostKey 앞에는 355 B)
  - SHA-256(서명 입력): `5e66dd522a463b408459cb1ca647c5d25c94bc22a61eb6d09120d099f68f12d5`
  - keyId·keyFingerprint가 있는 `ssh.connect` 벡터와 나머지 kind는 [security/approve-v1-vectors.json](security/approve-v1-vectors.json)에 있다(Rust·Dart·Kotlin·Swift 시험이 같은 파일을 읽는다). 게이트된 kind(§13.2)의 벡터는 같은 파일의 `gatedVectors`에 따로 있다.

### 10.4 세션 수명과 명령 상태

- 원격 세션은 `idle → hostkey_check → awaiting_approval → awaiting_secret → authenticating → connected ⇄ detached → closed`로 진행한다.
  - 연결 전 각 단계는 2분 안에 끝나야 한다.
  - 인증에 실패하면 `idle`로 돌아가며 비밀을 다시 쓰지 않는다.
  - 마지막 사용자 조작에서 10분이 지나거나, 연결 성공에서 60분이 지나면(갱신 불가) 닫힌다. 만료 1분 전에 `session.expiring`을 보낸다.
  - `detached`에서 2분 안에 소유 기기가 `room.attach`하지 않으면 닫힌다. 재부착은 idle을 되돌리지 않는다.
  - 사용자 조작으로 세는 것은 **세션 소유 기기**가 보낸 `input.submit`(디코드와 ACL 검사를 통과한 것), `session.keepalive`, 그리고 **검증에 성공한** `approval.sign`(같은 방·세션·generation의 승인)뿐이다. 다른 기기(PC가 방 권한을 준 기기 포함)가 보낸 것, 거부되거나 디코드되지 않은 프레임, 실패한 서명, 출력, 로그 증가, heartbeat, polling, sync는 세지 않는다.
  - 기기는 값을 보낼 수 없고, PC 정책은 값을 낮추기만 할 수 있다. 0인 값은 설정 오류로 거부한다.
  - suspend가 감지되면 닫힌다(§10.3).
- 명령은 `prepared → authorized`(자동 허용) 또는 `prepared → awaiting_auth → authorized`를 거쳐 `executing → completed / failed / cancelled / unknown`으로 끝난다. `rejected`(정책·권한·감사 실패, 실행 원문 불일치)와 `expired`도 있다.
  - 원격 세션마다 진행 중인 명령은 1개뿐이고 큐는 없다(`room.busy`).
  - `prepared`는 30초 안에 분류(자동 허용 또는 승인 요청)되어야 하며, 아니면 `expired`다.
  - `(deviceId, clientRequestId)`가 중복되고 원문이 같으면 기존 requestId와 상태를 돌려주고 새로 실행하지 않는다. **원문이 다르면 `command.duplicate_mismatch`**이며 아무것도 만들거나 실행하지 않는다.
  - 끝난 명령은 끝난 뒤 10분 동안 중복 제거용으로 남고, 그 뒤 잊는다(세션당 1,024개 상한이 영구히 차지 않도록). 그 뒤의 늦은 재전송은 §3의 envelope 단위 중복 제거(24시간)가 막는다.
  - `authorized → executing`은 CAS로 한 번만 일어난다. 이때 **실제로 보낼 원문의 SHA-256이 prepare 때 저장한 값(승인에 묶인 값)과 같아야** 하며, 다르면 `rejected`(`command.text_mismatch`)다. 감사 기록을 쓰지 못하면 `rejected`가 된다.
  - 자동 허용된 명령도 30초 안에 시작해야 한다.
  - `unknown`은 끝 상태이며 자동 재실행은 없다.
  - 표에 없는 전이는 모두 거부한다.

### 10.5 서버 → 클라이언트 이벤트와 상한

모든 이벤트 payload에는 `"v":1`이 들어간다. 필드 이름은 camelCase이고, 선택 필드는 값이 없으면 생략한다.

| type | payload |
|---|---|
| `room.state` | `{roomId, kind, name, envLabel, profileId, target, state, remainingMs?, cwd?, follow?, readOnly?}`. `readOnly`(2026-12-08, L9)는 DB 방에만 있고 프로필의 읽기 전용 여부다(폰은 방 상단에 `읽기 전용`/`쓰기 가능`으로 보인다). `follow`는 `{subscriptionId, requestId, state:"following"/"stopped", reason?}`(§10.10): 세션의 진행 중인 실시간 로그, 없으면 그 세션에서 마지막으로 끝난 것 |
| `connection.state` | `{roomId, sessionId, generation, state}` |
| `hostkey.pending` | `{roomId, algorithm, fingerprint}` |
| `secret.request` | `{roomId, attemptId, fields:[{field, prompt, echo}]}` |
| `session.expiring` / `session.ended` | `{roomId, sessionId, remainingMs}` / `{roomId, sessionId, reason}`. `reason`은 `idle_timeout`, `absolute_timeout`, `reattach_timeout`, `setup_timeout`, `cancelled`, `failed`, `disconnected`, `revoked`, `shutdown`, `suspended` 중 하나 |
| `cwd.updated` | `{roomId, path, verified}` |
| `command.prepared` | `{roomId, requestId, policy:"auto_readonly"/"approval_required"}` |
| `approval.challenge` | `{challengeId, kind, bridgeId, deviceId, requestId, roomId, sessionId, generation, target, profileId, profileDigest, cwd, keyId?, keyFingerprint?, hostKey?, text, textDigest, nonce, expiresAt}`. `keyFingerprint`는 `keyId`와 함께만 온다(§10.3). `profileDigest`는 `sha256:` + 소문자 hex. `hostKey`는 그 세션이 확인한 SSH 호스트 키의 OpenSSH 지문(`SHA256:...`)이며 서명에 묶인다(§10.3). 휴대폰은 승인 화면에 보여 준다 |
| `command.state` | `{roomId, requestId, state, exitCode?, error?, errorDetail?}`. `errorDetail`(2026-12-08, L10)은 `error`가 `db.error`일 때만: `mysql:<번호>`, `sqlstate:<5자>`, `ora:<번호>` 중 하나(서버의 문구·값·SQL은 없다) |
| `output.chunk` | `{roomId, requestId, stream:"stdout"/"stderr", text, seq}` |
| `log.batch` / `stream.gap` / `result.truncated` | `{roomId, subscriptionId, requestId, lines, seq, cut?, cont?, cutBytes?}` (§10.10) / `{roomId, requestId?, subscriptionId?, fromSeq, toSeq, droppedBytes}` / `{roomId, requestId, reason}`. `log.batch.requestId`는 줄을 요청한 일반 조회(`q-…`)이고, tail이면 `subscriptionId`도 같은 값이다. `stream.gap`은 `requestId`(출력·DB 행)와 `subscriptionId`(로그) 중 하나만 있거나 둘 다 없다(방 전체). §10.10 |
| `log.state` | `{roomId, requestId, subscriptionId?, state, reason?}`. `state`는 `following`/`truncated`/`rotated`/`stopped`. `reason`은 `stopped`일 때만 있고 `stopped`(사용자 중지)/`max_duration`/`failed`/`rotation_limit` 또는 `session.ended`의 reason이다. `stopped`가 아니면 `subscriptionId`가 반드시 있다. §10.10 |
| `sftp.list` | `{roomId, path, entries:[{name, kind, size?, mtime?}], truncated}` |
| `db.result.schema` / `db.result.rows` / `db.result.done` | `{roomId, requestId, columns:[{name,type}]}` / `{roomId, requestId, rows:[[{t, v?, len?, trunc?}]], seq}` / `{roomId, requestId, rowCount, affected?, elapsedMs}` |
| `query.unsupported` | `{roomId, suggestions}` |
| `approvalKey.pending` | `{enrollmentId, serverNonce, fingerprint}` |
| `approvalKey.status` | `{fingerprint, status}`. `status`는 `approved` / `pending` / `revoked` / `none`(§10.3 "승인 키 상태"). `approvalKey.check`의 답(그 `clientRequestId`)이거나, PC가 이 기기의 키를 승인(`approved`)·삭제(`revoked`)했을 때의 알림(`clientRequestId` 없음). 이 기기 자신의 키에 대한 것뿐이다 |
| `room.deleted` | `{roomId}`. `room.delete`가 저장된 뒤 그 기기에 보내는 답 |
| `profile.list.result` | `{items:[{profileId, name, kind, dialect?, envLabel?, display}]}`. 사용 중인(비활성이 아닌) 프로필만, `profileId` 순서. `kind`는 `ssh`/`db`, `dialect`는 DB만(`mysql`/`mariadb`/`postgres`/`oracle`), `envLabel`은 `prod`/`dev`. `display`는 `user@host:port`, DB는 뒤에 `/database`, 터널이 있으면 ` via user@hop:port`. 프로필에는 별도 이름이 없어 `name`은 SSH는 호스트, DB는 데이터베이스 이름이다. **비밀, keyId, authMethod, readOnly, TLS 앵커·서버 이름, 등록 로그 경로, digest는 절대 넣지 않는다(§10.7)** |

| 상한 | 값 |
|---|---|
| `output.chunk` | 32 KiB. 명령당 1 MiB를 넘으면 잘리고 `result.truncated`를 보낸다 |
| `log.batch` | 200줄·64 KiB. 서버 버퍼는 5,000줄 |
| 실시간 로그 | 세션당 1개, 1초마다 SFTP 크기 확인, 최대 30분. 한 번에 64 KiB·200줄(= 초당 상한), 한 줄 16 KiB. 밀린 양이 256 KiB를 넘으면 건너뛰고 `stream.gap`으로 알림 |
| DB | 한 번에 50행, 최대 200행·2 MiB, 셀 미리보기 4 KiB |
| SFTP 목록 / tail | 2,000개 / 1,000줄·1 MiB |
| 활성 원격 세션 | Bridge당 8개, 기기당 4개 |
| 방 | Bridge당 256개, 기기당 16개(만든 기기 기준). `room.create`는 기기당 10분에 8번 |
| 방 프레임 | 기기당 10초에 100개(§10.2 type 전체). 넘으면 디코드 전에 `rate.limited`, 감사 기록 없음 |

### 10.6 오류 코드 (추가)

`room.busy`, `room.closed`, `room.expired`, `command.illegal_state`, `command.duplicate_mismatch`, `command.text_mismatch`, `approval.signature_invalid`, `approval.key_not_enrolled`, `profile.not_found`, `profile.forbidden_target`(PC 등록 화면·CLI 전용). 다음 코드는 이후 slice에서 쓴다: `hostkey.unknown`, `hostkey.mismatch`, `auth.remote_failed`, `query.unsupported`, `db.tls_required`, `tunnel.denied`. 기존 `approval.{not_found, expired, stale, already_consumed}`, `rate.limited`, `perm.denied`도 그대로 쓴다.

DB 연결 오류 코드(S4·S5, 연결 단계에서 `error`로 보내고 세션은 `failed`로 끝난다. 서버의 오류 문구·SQL·값은 담지 않는다):

| 코드 | 뜻 |
|---|---|
| `db.tls_required` | 프로필에 DB TLS 신뢰(인증서)가 등록되지 않았거나, 서버가 TLS를 거부했다(시작 메시지 전에 끊음). 평문으로 내려가지 않는다. |
| `db.tls_untrusted` | 서버 인증서가 프로필의 anchor로 검증되지 않거나 이름이 맞지 않는다. |
| `db.tls_version` | 서버가 TLS 1.3을 하지 못한다(TLS 1.2만 하는 서버). 인증서 문제와 구분한다. |
| `db.channel_binding_required` | PostgreSQL: 서버가 `SCRAM-SHA-256-PLUS`(channel binding `tls-server-end-point`)를 제공하지 않는데 프로필이 `required`(기본)이다. 또는 서버가 제공했지만 인증서로 binding 값을 계산할 수 없다(RSASSA-PSS·EdDSA 인증서, 프로필 설정과 무관하게 거부). PgBouncer·RDS Proxy·Cloud SQL Auth Proxy처럼 TLS를 끝내는 중계 뒤의 서버는 PC에서 프로필을 `ifOffered`로 완화해야 한다(§10.7). |
| `db.auth_unsupported` | SCRAM-SHA-256(-PLUS) 말고 다른 인증(`trust`, `password`, `md5`, Kerberos, GSS, SSPI, 모르는 요청, SCRAM 없는 SASL, MySQL의 `client_ed25519`·`parsec`·`sha256_password`)을 요구했다. 비밀번호는 보내기 전에 거부한다. SCRAM 매개변수가 정책 밖일 때도 같다: 반복 횟수 4096..=100000 밖, 서버 nonce가 우리 nonce로 시작하지 않음, salt 이상, 서버 서명 검증 실패. |
| `db.session_policy` | 세션 규칙 위반으로 세션을 닫았다. 크기: 서버 메시지가 16 MiB를 넘음(오류·notice·알림·인증 메시지 64 KiB, `ParameterStatus` 8 KiB), 시작 중 `ParameterStatus` 128개·notice 32개 초과. 설정: 연결 뒤·매 문장 뒤 확인에서 읽기 전용·`statement_timeout`·`search_path`·`current_user`·`session_user`가 바뀜, 읽기 전용 블록을 끝내지 못함. |
| `db.error` | 문장 수준 오류(SQLSTATE만, 결과의 `failed`). Oracle은 ORA 번호만(연결 단계의 listener 거부는 TNS 번호, 예: 12514 서비스 이름 없음). 2026-12-08(L10): 번호는 거친 코드로 폰에 간다. `@c` 결과는 `command.state.errorDetail`, 일반 조회 실패는 `error{code:"db.error", message, detail}`(`detail`은 같은 형식, `db.*` 코드에만, 최대 32 B). |
| `db.timeout` | (2026-12-08, L10) 문장이 실행 시간 제한(30초)에 걸려 중단됐다. `@c` 결과는 `command.state{failed, error:"db.timeout"}`, 일반 조회는 `error db.timeout`. |
| `db.redirect_refused` | Oracle: listener가 다른 주소로 redirect했다(RAC/SCAN·shared server). 따라가면 SSH 터널이나 검사한 주소를 벗어나므로 인증 전에 거부한다. 서비스에 직접 붙는 주소·포트(예: 노드 VIP의 dedicated 서비스)로 프로필을 등록해야 한다. |

Oracle(2026-12-03): `db.tls_required`는 `tcps`가 아닌 연결(평문 `tcp`)도 뜻한다(스트림에 아무것도 쓰기 전에 거부). `db.tls_version`·`db.tls_untrusted`는 다른 DB와 같다(Oracle listener에 TLS 1.3 필요). `db.auth_unsupported`는 Oracle의 12C(PBKDF2-SHA512)가 아닌 password verifier(11G SHA-1 `0xb152`·`0x1b25` 등)와 Native Network Encryption 요구를 뜻한다(비밀번호에서 나온 값을 보내기 전에 거부, 계정의 verifier를 12C로 바꿔야 한다). `db.session_policy`는 Oracle에서 패킷이 SDU(8 KiB)를 넘거나 한 응답이 16 MiB를 넘을 때, 읽기 전용 프로필의 `SET TRANSACTION READ ONLY`가 실패할 때(이미 열린 트랜잭션), 문장 뒤 트랜잭션을 끝내지 못할 때, 연결 뒤 고정한 `CURRENT_SCHEMA`·`SESSION_USER`가 바뀔 때다. 읽기 전용 프로필은 **질의만** 보낸다(첫 단어가 `SELECT`·`WITH`이고 주석을 뺀 첫 글자가 영문자, 인라인 `WITH FUNCTION`·`WITH PROCEDURE`·`EXECUTE IMMEDIATE`·`AUTONOMOUS_TRANSACTION` 없음). 그 밖의 모든 문장(PL/SQL 블록·라벨 `<<l>>`이 붙은 블록·`CALL`·DDL(`ALTER SESSION` 포함)·`ADMINISTER KEY MANAGEMENT`·`ASSOCIATE STATISTICS` 같은 "기타" 문장)과, 모든 프로필에서 트랜잭션 제어(`COMMIT`·`ROLLBACK`·`SAVEPOINT`·`SET TRANSACTION`·`LOCK TABLE`)·`EXEC[UTE]`는 보내기 전에 `proto.not_implemented`로 거부한다. 끝의 종결자는 하나만 뗀다(`/` 줄 하나, 또는 PL/SQL이 아니면 `;` 하나). 떼고도 `;`나 `/` 줄이 남으면(`;;` 등) 모든 프로필에서 거부한다. 드라이버 parser와 우리 판단의 문장 종류가 다를 때도 같다. 시간 초과나 취소로 중단된 문장은 질의·DML이면 `cancelled`(취소) 또는 `failed`(시간 초과, 뒤의 `ROLLBACK`으로 되돌림), PL/SQL·DDL·기타 문장이면 일부가 commit됐을 수 있어 `unknown`이다. 문장 뒤의 `COMMIT`/`ROLLBACK`·고정 값 확인·로그오프는 각각 고정된 마감(최소 5초, 데이터가 와도 늘지 않음)이 있고, 그 문장의 `command.cancel`은 아직 아무것도 중단하지 않았다면 이 호출도 중단한다(그러면 결과는 `unknown`이거나 세션이 닫힌다).

### 10.7 접속 프로필 (PC 전용)

- 소유자 결정(2026-12-02): SSH·DB 접속 대상은 **PC(Bridge)의 관리 화면이나 CLI에서만** 등록·수정·비활성화한다. 폰 메시지로 프로필을 만들거나 바꾸는 type은 없다. Rust: `bridge_rooms::profile::ProfileRegistry`의 `create`·`update`·`disable`·`restore`는 PC 쪽 경로에서만 부른다.
- 프로필 내용: kind(`ssh`/`db`), envLabel(`prod`/`dev`), 대상 `user@host:port`, DB 이름(DB만), SSH 터널 경유지 `{user, host, port, authMethod, keyId?}`(DB만, 선택), authMethod, keyId(`key`일 때만), readOnly(DB만), 등록 로그 경로 목록(SSH만, 절대·정규화 경로, 최대 64개). 비밀번호·키 암호는 저장하지 않고 연결할 때마다 `secret.submit`으로 받는다.
- `profileId`는 `prof-` + 128비트 난수 hex이며 바뀌지 않는다. 수정해도 id는 같고 digest가 바뀐다. kind는 바꿀 수 없다. 비활성화는 되돌리지 않는다(새로 등록).
- `profileDigest = SHA-256(LP("agettalk-profile-v1") ‖ LP(profileId) ‖ LP(kind) ‖ LP(envLabel) ‖ LP(user) ‖ LP(host) ‖ LP(u16be(port)) ‖ LP(database 또는 빈 값) ‖ LP(터널 있음 0x01/없음 0x00) ‖ LP(터널 user) ‖ LP(터널 host) ‖ LP(u16be(터널 port)) ‖ LP(터널 authMethod) ‖ LP(터널 keyId) ‖ LP(authMethod) ‖ LP(keyId) ‖ LP(readOnly 0x00/0x01) ‖ LP(u32be(로그 수)) ‖ LP(로그)…)`. 터널이 없으면 터널 필드 5개는 빈 값이다. Bridge만 계산한다.
- **DB 방언 (2026-12-03):** DB 프로필에는 방언(`mysql`/`mariadb`/`postgres`/`oracle`)이 있다(`DbDialect`, PC에서 `create_with_dialect`·`update_with_dialect`·`restore_with_dialect`로 등록. 이름 없는 `create`·`restore`는 `mysql`). 방언이 `mysql`이 아니면 digest 입력의 DB TLS 항목 뒤에 `‖ LP("dialect") ‖ LP(방언 이름)`이 붙는다. `mysql`과 SSH 프로필은 아무것도 붙지 않으므로 기존 digest와 §10.3 벡터는 그대로다. 방언은 `@c` SQL 허용 목록(분류기 버전 2)과 일반 조회의 고정 metadata 쿼리·식별자 quoting을 고른다. 폰 메시지의 형식은 바뀌지 않는다.
- **PostgreSQL channel binding (2026-12-03, PC 전용):** PostgreSQL DB 프로필에는 `channelBinding`(`required` 기본, `ifOffered`)이 있다(`ProfileSpec::db_channel_binding`). `required`는 `-PLUS`를 제공하지 않는 서버를 `db.channel_binding_required`로 거부하고, `ifOffered`는 서버가 제공하면 반드시 쓰되 제공하지 않으면 검증된 TLS 위의 일반 SCRAM-SHA-256으로 인증한다(인증서 검사는 같다). 다른 방언과 SSH 프로필은 `required`만 허용한다(`profile` 규칙 위반). 기본값이 아니면 digest 입력 맨 끝(방언 항목 뒤)에 `‖ LP("channelBinding") ‖ LP("ifOffered")`가 붙고, 기본값이면 아무것도 붙지 않아 기존 digest는 그대로다. 저장 기록(`ProfileRecord.db_channel_binding`)에도 기본값이면 쓰지 않는다. admin 프로토콜: `ProfileSpec.channelBinding`(`null` = `required`)과 `ProfileView.channelBinding`(PostgreSQL 프로필만, 나머지는 `null`). CLI: `--channel-binding required|if-offered`. 완화할 때는 TLS를 끝내는 중계에 대한 경고를 보여 주고 `if-offered`를 직접 입력한 뒤 `yes`를 입력해야 한다. 폰 메시지는 바뀌지 않는다.
- **긴급 차단 중의 설정 변경 (2026-12-03, admin 프로토콜 `configLocked`):** 긴급 차단이 켜져 있으면 daemon은 설정을 넓히는 변경을 아무것도 쓰기 전에 거부한다. 접수 전 검사와 쓰기 직전(`Rooms::changes` 안)에서 두 번 본다. 거부: `profileCreate`, 좁히기만 하지 않는 `profileUpdate`, `hostKeyApprove`, `approvalKeyApprove`, `sshKeyImport`(그리고 폰의 `room.create`·`approvalKey.enroll`, 폰에는 `perm.denied`). 허용: `profileDisable`, `sshKeyRemove`, `hostKeyForget`, `approvalKeyRevoke`, `roomRemove`, 좁히기만 하는 `profileUpdate`. 새 오류 코드 `configLocked`는 앞의 다섯 명령에서 **시작 안 함**(`error_rule`의 `NotRun`)이고 나머지에는 오지 않는다(`NotAllowed`). 쓰기 도중에 걸린 차단은 그 변경 뒤의 차단으로 본다. "좁히기만 하는 수정"의 규칙은 하나다: `bridge_rooms::profile::loosenings(old, new)`가 비어 있을 때(읽기 전용으로 바꾸기, 로그 빼기, 채널 바인딩을 `required`로 되돌리기만 있을 때). daemon의 `narrows`, GUI·CLI의 완화 목록과 `완화` 입력 단계가 모두 이 함수를 쓴다.
- 등록 거부(`profile.forbidden_target`): link-local `169.254.0.0/16`, `fe80::/10`, 그 IPv4-mapped 형태, 클라우드 메타데이터(`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`, 이름 `metadata`, `metadata.google.internal`, `metadata.goog`, `instance-data`, `instance-data.ec2.internal`), multicast, broadcast. 터널 경유지도 같다. loopback과 사설 LAN 주소는 소유자가 일부러 등록하는 것이므로 허용한다.
- 호스트 이름은 등록할 때 해석하지 않는다. 연결 어댑터(S3/S4/S5)는 **해석된 모든 주소**를 `is_forbidden_ip`로 다시 검사한 뒤 연결한다(DNS로 우회 방지).
- 프로필이 수정·비활성화되면 daemon은 그 프로필을 쓰는 방의 challenge를 무효화하고(`invalidate_profile`) 열린 세션을 닫는다. 검증 단계도 digest를 다시 확인하므로 무효화를 놓쳐도 서명은 `approval.stale`이다.

### 10.8 S5-2 구현 확정 사항 (2026-12-03, daemon 연결)

- **프레임:** `bridge_protocol::parse_client_frame`은 §10.2의 13개 type(`ROOM_COMMAND_TYPES`, `room.create` 포함)의 payload를 해석하지 않고 `ClientCommand::Room{kind, payload}`로 넘긴다. daemon이 **원본 프레임 바이트**와 함께 `bridge_rooms::wire::parse_room_command`로 해석한다(중복 키, `secret.submit` zeroize). envelope에 `roomId`가 있으면 payload의 `roomId`와 같아야 한다(다르면 `proto.invalid`, payload에 roomId가 없는 type에 envelope `roomId`가 있어도 `proto.invalid`). `hello.capabilities` = `["rooms.v1","ssh.v1","db.v1","approve.v1"]`.
- **검사 순서:** 매 명령마다 기기 재확인(폐기·만료·긴급 차단, §3) → `clientRequestId` 중복 제거 → 디코드 → **방 ACL**(방을 모르는 것과 권한이 없는 것은 똑같이 `perm.denied`) → 그 다음 세션·명령 처리. 권한: `room.connect`·`room.attach`·`room.disconnect` = `connect`, `input.submit` = `query`/`exec`, `command.cancel` = `exec`, `log.stop` = `query`, `session.keepalive` = `view`. 세션의 명령·조회·취소·연결 해제는 **세션 소유 기기**만 한다(`perm.denied`).
- **`room.create`:** 기기 권한 `room.create`(기본 부여 아님) + 사용 중인 프로필. PC 설정 저장 경로로 방 기록과 감사 기록(`roomCreated`)을 한 커밋에 쓴 뒤 `room.state`로 답한다. 만든 기기만 권한을 갖는다.
- **`room.state` / `room.list.result`:** `room.list.result` = `{rooms: [room.state payload…]}`(`view` 권한이 있는 방만). `room.state`에 선택 필드 `cwd`(Bridge 자체 probe로 **검증된** 관리 cwd만)가 추가되었다. 서버·계정은 PC에 등록된 프로필의 `target`에서만 온다.
- **연결 순서:** `room.connect` → 답 `connection.state{hostkey_check}` → (SSH 또는 터널) 호스트 키 확인. 모르는 키 = `hostkey.pending{algorithm, fingerprint}` 후 `error hostkey.unknown`·`session.ended{failed}`(PC가 지문 전체로 승인한 뒤 다시 연결). 다른 키 = `hostkey.mismatch`(대기 목록에도 넣지 않음). 키가 계속 바뀌는 끝점은 60초에 한 번만 대기 키를 바꾸고 그 사이는 `rate.limited`. → `approval.challenge{kind: ssh.connect|db.connect, text: ""}`(소유 기기에만) → `approval.sign` 성공의 답 `secret.request{attemptId, fields}` → 필드마다 `secret.submit` → 답 `connection.state`(`awaiting_secret`/`authenticating`) → `connection.state{connected}`, SSH면 `cwd.updated`.
  - 필드 이름: `sshPassword`, `sshPassphrase`(키 인증), `dbPassword`. SSH 경유 DB는 SSH와 DB 비밀을 따로 받는다.
  - `secret.submit`: 시도를 시작한 기기만(다른 기기·모르는 시도 = `perm.denied`, 값 폐기, 시도 영향 없음). `(attemptId, field)`마다 한 번(반복 = `proto.duplicate`). 인증 실패 = `auth.remote_failed` + 세션 종료, 새 연결은 새 승인과 새 비밀.
  - keyboard-interactive(OTP 등, 2026-12-08 L2): 연결 승인 뒤 미리 묻는 비밀이 없으면 `secret.request` 없이 바로 `authenticating`이 되고, 서버가 묻는 라운드마다 `secret.request{fields:[{field:"kbd-<라운드>-<번호>", prompt:<서버 질문>, echo}]}`가 온다. 라운드는 최대 4번, 라운드당 질문 4개까지(`kbd-1-1`…`kbd-4-4`). 질문 문구는 제어문자를 지우고 한 줄로 만들어 256 B로 자른다(비면 필드 이름). 답은 다른 비밀과 같다(`secret.submit`, 저장·로그 없음, 보낸 뒤 지움). 질문이 4개를 넘으면 `proto.not_implemented`, 라운드가 4번을 넘거나 서버가 거부하면 `auth.remote_failed`이고 세션이 끝난다. 질문 없는 안내 라운드는 빈 답으로 넘긴다. 휴대폰은 `authenticating` 상태에서도 첫 `secret.request`를 받는다(필드가 모두 `kbd-`일 때만). Oracle 프로필(2026-12-03)은 연결한다: 프로필의 DB 이름이 Oracle **서비스 이름**이다(Oracle 프로필만 영문·숫자·`_`·`.`·`$`·`#`·`-`, 예: `pdb1.example.com`. 다른 DB는 영문·숫자·`_` 그대로). TLS(`tcps`)만, SSH 터널 또는 검사한 주소로만 연결하고, 결과 셀 모양은 PostgreSQL과 같다(LOB은 형식과 크기만).
- **시도 제한:** (기기, 방)마다 인증 실패 후 1·2·4·8초 지연, 5번 실패면 15분 잠금, Bridge 전체 시간당 인증 30번, **기기마다 시간당 10번**, 한 기기가 1시간 안에 두 방에서 잠기면 그 기기의 모든 방(`rate.limited`, §10.9). `approvalKey.enroll`은 기기당 10분에 3번(거부된 시도도 센다. PC 소유자가 그 기기의 승인 키를 지우면 그 기기의 횟수는 다시 0부터, 2026-12-11). 활성 세션 Bridge당 8개, 기기당 4개.
- **명령:** 일반 조회는 SFTP 목록(`sftp.list`), 등록된 로그의 마지막 N줄(`log.batch`, 200줄·64 KiB 묶음), 관리 cwd 이동·확인(`cwd.updated`), DB 고정 metadata 조회. `실시간 로그 보여줘`·`로그 중지`·`log.stop`은 §10.10(`room.delete`는 §10.9). `@c` 직접 명령: `command.prepared{policy}` → `auto_readonly`면 감사 기록 → `start_direct`(현재 규칙·cwd로 재분류) → 실행. `approval_required`면 `approval.challenge`(소유 기기에만) → `approval.sign` → 감사 기록 → `CommandBook::start` → 실행. **감사 기록을 쓰지 못하면 `command.state{rejected}`이고 실행하지 않는다.** 서명이 거부되면(다른 기기의 서명 시도 제외) 그 명령은 `rejected`, 연결 승인이면 세션 종료.
  - 진행: `command.state{executing}` → `output.chunk`(32 KiB, ANSI·OSC·제어문자 제거, 스트림별) / `db.result.schema` → `db.result.rows`(50행씩) → `result.truncated{rows|bytes}` → `db.result.done` → `command.state{completed|failed|cancelled|unknown, exitCode?}`. 단순 `cd <경로>`는 관리 cwd 이동으로 처리한다.
  - DB 셀 태그에 PostgreSQL의 `bool`(v `"true"`/`"false"`)과 `other`(v = 형식 이름, `len` = 크기)가 추가되었다.
  - `command.cancel`: 시작 전이면 `cancelled`(challenge도 취소), 실행 중이면 exec signal 또는 DB 취소. 연결이 끊기면 실행 중 명령은 `unknown`이고 다시 실행하지 않는다.
- **폐기·긴급 차단·프로필 변경·종료:** 그 기기(폐기)·모든 세션(긴급 차단·종료)·그 프로필의 세션(수정·비활성화)을 즉시 닫는다. challenge 무효, 실행 중 명령 취소 요청, 대기 중 비밀 폐기, 연결 종료. 원격 프로세스 종료는 보장하지 않는다. `session.ended.reason`: 폐기·긴급 차단·프로필 변경 `revoked`, 종료 `shutdown`.
- **승인 키 등록:** `approvalKey.enroll`은 항상 TLS principal의 키로 등록되고, 답은 `approvalKey.pending{enrollmentId, serverNonce, fingerprint}`. PC의 6자리 코드 오입력은 대기 키마다 5번까지(그 뒤 폰에서 다시 등록).
- **추가 오류 코드(어댑터):** `remote.unreachable`, `remote.failed`, `db.error`, `db.tls_untrusted`, `db.tls_version`, `db.channel_binding_required`, `db.session_policy`, `db.auth_unsupported`, `proto.duplicate`(비밀 필드 반복).

### 10.9 S5-2 리뷰 수정 (2026-12-03)

- **`room.delete`:** 방을 만든 기기만 지울 수 있다(다른 기기·모르는 방은 `perm.denied`). 그 방의 세션은 요청을 받자마자 끝나고(`session.ended{revoked}`), 방 기록은 PC 설정 저장 경로로 지운다. 같은 커밋에 감사 기록 `roomDeleted`(`room=<id>`)를 쓰고, 저장된 뒤 `room.deleted{roomId}`로 답한다. 저장이 실패하면 오류로 답하고, 결과를 모르는 쓰기여도 지우기는 적용된다(조이는 변경).
- **PC에서 방 지우기:** admin 프로토콜 v1에 `roomsList`(읽기, `rooms{items:[{roomId, name, kind, profileId, creatorDeviceId, session}], omitted}`)와 `roomRemove{roomId}`(변경, `Action`으로만, 답은 `configSaved{change:{roomRemoved:{roomId}}}`)를 더했다. 방 ID는 `room-` + 소문자 hex 32자. PC는 만든 기기와 상관없이 지울 수 있고, 감사 기록은 `room=<id> by=pc`. CLI: `agettalk-admin room list`, `room remove <방 ID>`(방 ID 전체를 입력해야 함). 오류 규칙은 `hostKeyForget`과 같다(`itemNotFound`·`configNotSaved`는 시작 안 함, `configSaveUnknown`은 불명).
- **방 상한:** 기기당 16개(만든 기기 기준, Bridge 전체 256개와 함께), 넘으면 `rate.limited`. `room.create`는 기기당 10분에 8번.
- **인증 횟수:** Bridge 전체 시간당 30번에 더해 **기기마다 시간당 10번**. (기기, 방) 잠금(5번 실패)이 한 기기에서 1시간 안에 2번 생기면, 그 기기는 가장 오래된 잠금이 1시간 지날 때까지 어느 방에도 인증을 시작할 수 없다. 한 기기가 다 써도 다른 기기는 막히지 않는다(전체 30번에 닿기 전까지).
- **프레임 속도:** 기기마다 10초에 방 프레임(§10.2 type) 100개. 넘는 프레임은 디코드 전에 `rate.limited`로 답하고 감사 기록을 남기지 않는다.
- **거부 감사 기록:** `remoteDenied`는 (기기, 종류)마다 10초에 한 번만 쓴다. 그 사이에 빠진 개수는 다음 기록의 `more=N`에 들어간다. 이런 비필수 기록(`remoteConnect`, `remoteDenied`)은 동시에 16개까지만 쓰고, 넘으면 버리고 로그에 남긴다. 명령 감사 기록(`remoteCommand`)과 연결 기록(`remoteConnect`)은 방 생성·승인 키 등록·거부 기록과 다른 저장 slot(4개)을 쓴다. 명령 감사 기록을 쓰지 못하면 여전히 실행하지 않는다.
- **폐기·긴급 차단·종료와 `room.connect`:** `room.connect`는 세션을 넣는 같은 임계 구역 안에서 기기 활성·긴급 차단·종료 여부를 다시 확인한다(각각 `perm.denied`, `perm.denied`, `room.closed`). 1초 ticker도 소유 기기가 더는 활성이 아닌 세션을 닫는다(`revoked`).
- **스스로 끝난 세션:** idle·절대·준비 시간이 지나 스스로 닫힌 세션이 ticker가 치우기 전에 새 `room.connect`를 만나면, 그 자리에서 정식으로 끝낸다(연결을 닫고 원래 이유로 `session.ended`). 그 사이에도 세션 상한에 계속 센다.
- **DB 취소:** 문장이 시작되기 전에 온 취소(`command.cancel`, 세션 종료)는 사라지지 않는다. 그 문장은 아무것도 보내지 않고 `cancelled`로 끝난다. 실행 중 상태지만 취소 handle이 아직 없을 때 온 `command.cancel`도 handle이 생기는 순간 적용된다.
- **출력 정리:** 휴대폰에 보내는 원격 텍스트(출력, 이름, 셀, 로그 줄)에서 C0/C1 제어 문자와 함께 모든 `Cf` 문자(양방향 제어, zero-width space/joiner, word joiner, BOM, soft hyphen, tag 문자 등), U+034F, U+2028/2029를 뺀다.
- **`secret.submit` 프레임:** §10.2. 남는 사본은 serde_json의 escape용 임시 버퍼와 envelope 파싱 실패 때의 부분 값, tungstenite 읽기 버퍼와 공유된 프레임 버퍼, TLS 내부 버퍼다.
- **type 목록:** §10.2의 13개 type 목록은 `bridge_protocol::ROOM_COMMAND_TYPES` 하나뿐이고 `bridge_rooms::wire`는 그것을 다시 내보낸다.

### 10.10 실시간 로그, `log.stop`, `stream.gap` (2026-12-03)

- **실시간 로그 (`<파일> 실시간 로그 보여줘`):** SSH 세션 소유 기기의 일반 조회. 파일은 관리 cwd 기준으로 정규화한 뒤 **PC에 등록된 로그 경로**와 같아야 하며, 아니면 아무것도 열지 않고 `perm.denied`다. 세션마다 하나이며, 이미 있으면 채널을 열기 전에 `room.busy`다. 셸·`tail -f`는 쓰지 않고, SFTP로 파일을 한 번 열어 **그때 크기부터** 읽는다(이전 내용은 tail로 본다).
  - 1초마다 경로를 `stat`한 뒤 열린 파일을 `fstat`한다. 한 번에 64 KiB와 완성된 200줄까지만 읽는다(초당 상한). 줄 끝이 없는 마지막 조각은 다음 번을 기다린다. 16 KiB를 넘는 줄은 16 KiB 이하 조각으로 나눠 보내며(가능하면 UTF-8 문자 경계) 버리는 바이트는 없다: 마지막이 아닌 조각은 `log.batch.cut`, 첫 조각이 아닌 것은 `log.batch.cont`에 그 번호가 들어간다(줄 수 상한에서는 한 줄로 센다). 읽지 않은 양이 256 KiB를 넘으면 마지막 64 KiB만 남기고 건너뛰며 그만큼을 `stream.gap{subscriptionId, fromSeq = toSeq = 그 순번, droppedBytes}`로 알린다(순번 하나를 쓴다). 이 gap은 아래 gap 경로로 기록되어(WebSocket이 없으면 기기의 다음 WebSocket에) 큐가 차도 버려지지 않는다.
  - **잘림:** 열린 파일이 읽은 위치보다 작아지면 `log.state{truncated}` 후 0부터 읽는다. **회전:** 경로가 다른 파일을 가리키면(경로 크기가 열린 파일보다 크거나, 이전 확인 때 열린 파일 크기보다 작거나, mtime이 더 늦거나, 소유자·권한이 다름) 옛 파일의 남은 부분을 상한 안에서 읽고(넘으면 `stream.gap`), 마지막 조각을 보낸 뒤 `log.state{rotated}`, 경로를 다시 열어 0부터 읽는다. 경로가 잠시 없으면(이름만 바뀜) 옛 파일을 계속 읽는다. SFTP v3에는 inode가 없어 크기·mtime·소유자가 모두 같은 새 파일은 커질 때까지 알아채지 못한다(최선 노력).
  - 줄은 터미널 출력과 같게 정리한다(ESC/CSI/OSC/DCS, C0/C1, 모든 `Cf`, U+034F, U+2028/2029 제거). `log.batch{subscriptionId: logf-…, requestId: 시작한 조회, lines, seq}`.
  - **`log.batch`의 `cut`·`cont`·`cutBytes`:** `cut`은 텍스트가 거기서 끝나지 않은 줄의 번호(오름차순, 없으면 생략), `cont`는 앞 줄(번호 0이면 이전 묶음의 마지막 줄)에 이어지는 조각의 번호, `cutBytes`는 daemon의 한 줄 상한(16 KiB, 정리 뒤 길이 기준. tail이나 잘못된 UTF-8이 늘어난 경우)으로 잘려 보내지 않은 바이트 수(0이면 생략). 잘린 줄은 `cut`에도 들어간다. 폰은 잘린 줄 끝에 `…[잘림]`, 이어지는 조각 앞에 `[이어짐]…`을 붙여 보여 주고 `cutBytes` 합을 알린다.
  - **회전 상한:** 1분 안에 회전이 5번을 넘으면(서버가 매번 회전처럼 보이게 할 때) 다시 열지 않고 `log.state{stopped, reason:"rotation_limit"}`로 끝난다. 회전 뒤 다시 열기에 실패하면 `failed`. 어느 쪽이든 그 확인에서 읽은 줄은 먼저 보낸다.
  - 순서: `log.state{following}`(시작한 조회의 `clientRequestId`) → `log.batch`·`log.state{truncated|rotated}`·`stream.gap` → `log.state{stopped, reason}`.
  - **끝남:** `log.stop`·`로그 중지`(`stopped`), 30분(`max_duration`), 읽기 실패·30초 넘는 확인(`failed`), 회전 상한(`rotation_limit`), 세션이 끝남(폐기·긴급 차단·종료·idle·절대 시간·연결 해제·방 삭제 등, 그 `session.ended` reason). 세션의 취소 token의 자식 token이라 세션이 끝나는 즉시(다음 확인을 기다리지 않고) SFTP 채널을 닫는다. 멈춘 뒤에는(확인 도중에 멈춰도) 그 확인에서 읽은 것을 포함해 `log.batch`·`stream.gap`·`log.state{truncated|rotated}`를 더 보내지 않는다(보내는 중이던 것도 멈추고 바로 채널을 닫는다). 마지막은 `log.state{stopped}`다. 소유 기기가 분리(detached)된 동안에는 읽지 않고, 재부착 뒤 밀린 양은 위 규칙대로 건너뛰고 알린다.
  - **사용자 조작이 아니다:** 로그 증가·확인은 idle 시간을 늘리지 않는다(§10.4). 시작(`input.submit`)과 `session.keepalive`만 센다. `log.stop`도 세지 않는다.
- **`log.stop {roomId, requestId?}`:** 방 ACL `query` 다음 **세션 소유 기기**만(다른 기기는 `perm.denied`). `requestId`가 있으면 구독 ID(`logf-…`)나 시작한 조회 ID와 같을 때만 멈춘다. 구독·세션이 없거나 ID가 다르면 아무것도 하지 않는다(멱등). 답은 항상 `room.state`이고, 구독은 `log.state{stopped, reason:"stopped"}`로 끝난다. `로그 중지` 조회는 같은 일을 하고 `log.state{requestId: 그 조회, subscriptionId?: 멈춘 구독, stopped, reason:"stopped"}`로 답한다.
- **tail 답:** `log.batch`는 줄이 없어도 한 번은 보내며 `requestId`로 그 조회의 카드에 이어진다(폰 카드가 "대기"로 남지 않음). 한 줄은 16 KiB까지이고, 넘는 부분은 보내지 않고 `cut`·`cutBytes`로 알린다.
- **`stream.gap`(출력 유실 없음):** `output.chunk`·`db.result.rows`·`log.batch`는 WebSocket마다 큐가 5초 안에 받지 못하면 그 이벤트를 그 스트림의 gap으로 기록하고, 그 WebSocket이 아직 보내지 못한 gap을 갖고 있는 동안에는 기다리지 않고 바로 합친다(막힌 WebSocket은 한 번만 기다림). gap은 그 WebSocket에 다음 이벤트보다 **먼저**(또는 1초 ticker가) `stream.gap{fromSeq, toSeq, droppedBytes}`로 보낸다. 닫힌 WebSocket이 알리지 못한 gap은 그 기기에 아직 열린 WebSocket이 있으면(겹친 재연결) 가장 새 WebSocket이 넘겨받아 다음 이벤트 전이나 1초 ticker로 보낸다. 기기에 WebSocket이 하나도 없을 때(분리) 잃은 것은 기기에 남겨 그 기기의 다음 WebSocket에 먼저 보낸다(기기에 WebSocket이 있는 동안에는 기기에 남기지 않는다). 보내던 gap은 보내기가 취소되어도 다시 남는다. `droppedBytes`는 텍스트·줄·셀 JSON 크기의 대략값이다. WebSocket·기기마다 gap 64개까지 스트림별로 합치고, 넘으면 같은 방의 gap에 방 전체 gap(ID 없음)으로 합친다. 스트림이 아닌 이벤트(`command.state`, `log.state`, `session.expiring` 등)는 지금처럼 큐가 차면(5초 대기 또는 즉시) 버리고 로그에 남기며, WebSocket이 없으면 보내지 않는다. 대신 다시 읽을 수 있다: 세션 상태와 실시간 로그 상태는 `room.list`·`room.attach`의 `room.state`(`follow`)로 되찾는다. 폰은 재연결·재부착 때 이것으로 구독 상태를 고치고("연결이 끊겨 모름"에서 벗어남), 같은 구독의 `stopped`(이유 포함)나 `following`을 그대로 쓴다. 정보가 없으면 상태를 모르던 구독과 세션이 없는 방의 구독만 끝난 것(이유 모름)으로 본다. 구독은 절대 자동으로 다시 시작하지 않는다. 명령은 연결이 끊기면 폰에서 `unknown`이 되고, 재연결 뒤에도 Bridge가 그 명령의 `command.state`를 다시 보내 줄 때만 바뀌며, 완료로 보이거나 다시 보내지는 일은 없다.

### 10.11 같은 네트워크·인터넷 접속과 기기 권한 (2026-12-03, 2026-12-08, admin 프로토콜)

소유자 결정(2026-12-03)에 따라 같은 집 네트워크의 휴대폰을 받을 수 있고, 2026-12-08 소유자 결정에 따라 인터넷 접속도 소유자 설정으로 켤 수 있다(기본 꺼짐; 외부망 시험은 소유자가 하며, 포트 포워딩은 소유자의 작업). 설명과 한계는 [NETWORK.md](NETWORK.md)의 "인터넷 접속"과 "같은 네트워크(집 공유기) 접속"에 있다. admin 프로토콜 v1에 세 명령을 더했다(휴대폰 프로토콜은 바뀌지 않음; QR의 주소만 외부 주소가 될 수 있다).

- **`networkGet`** (읽기, `{}`): 답은 `network{saved, candidates, running, servicePort, pairingPort, restartNeeded}`.
  - `saved` = `{serverName: 이름|null, lanAccess, lanAddress: 주소|null, servicePort, pairingPort, externalAccess, externalHost: 호스트|null}`(모든 키 필수, 모르는 키 거부). `externalAccess`: 인터넷 접속(켜면 모든 주소에 바인드하고 공인 출발지도 받음; 출발지별 한도·페어링 실패 한도·mTLS·PC의 페어링 승인은 그대로). `externalHost`: 휴대폰이 인터넷에서 쓰는 호스트 이름이나 공인 IP(켜져 있으면 QR에 들어감, `externalAccess`면 필수, 꺼도 유지).
  - `candidates`: 지금 이 PC의 사설 주소(최대 16개, 정규형 IP 문자열; 사설 VPN 100.64.0.0/10 포함).
  - `running`: `notUsed{}`(실행 옵션의 주소 사용) | `loopbackOnly{}` | `lan:"주소"` | `addressMissing:"주소"`(저장된 주소가 없어 127.0.0.1로 시작) | `external:"외부 주소"`(인터넷 접속 켬, 모든 주소에서 받음) | `refused{}`(저장값이 규칙에 맞지 않아 기본값으로 시작) | `bindFailed{}`(저장값으로 서비스 포트를 열지 못해 127.0.0.1의 기본 포트로 시작. 저장된 이름은 유지. 실행 옵션으로 준 주소는 이렇게 되지 않고 시작이 끝난다).
  - `servicePort`·`pairingPort`: 실행 중인 값. `restartNeeded`: 저장값이 이번 실행이 시작할 때 읽은 값과 하나라도(서버 이름 포함) 다르거나, `refused`·`bindFailed`로 기본값에서 실행 중이라 다시 시작해야 적용됨. `notUsed`에서는 늘 `false`.
- **`networkSet`** (변경, `Action`으로만): body는 `saved`와 같은 모양. 답은 `configSaved{change:{networkSaved:{…}}, save}`.
  - 다음 시작부터 적용된다.
  - 규칙에 맞지 않으면(이름 규칙, 포트 1024 미만 또는 같음, `lanAccess`인데 주소 없음, 바인드할 수 없는 주소, `externalAccess`인데 `externalHost` 없음, 휴대폰이 받지 않는 외부 주소·루프백·`0.0.0.0`) 새 오류 코드 `invalidSetting`(시작 안 함)이다.
  - 같은 네트워크나 인터넷 접속을 켠 채 저장하는 것은 긴급 차단 중 `configLocked`(시작 안 함)다. 꺼는 저장은 차단 중에도 된다.
  - 감사 기록: `configChanged`, `network lanAccess=… lanAddress=… servicePort=… pairingPort=… serverName=custom|default externalAccess=on|off externalHost=…`.
  - 저장 기록: `externalAccess`·`externalHost`는 켜져 있거나 값이 있을 때만 저장 기록에 쓴다(꺼진 기록은 예전과 같은 바이트). 이 필드를 모르는 빌드는 켜진 기록을 손상으로 보고 시작하지 않는다(닫힌 쪽으로 실패).
  - 방화벽(Windows): 저장이 확인된 뒤 GUI/CLI가 Windows의 `netsh.exe`에만 관리자 권한을 한 번 물어(명령 줄은 권한 없는 GUI/CLI가 만듦) 규칙 `AGETTALK-Bridge`를 맞춘다. admin 프로토콜에는 들어가지 않는다([NETWORK.md](NETWORK.md) "Windows 방화벽").
  - `itemNotFound`는 오지 않는다. `configNotSaved`는 시작 안 함, `configSaveUnknown`은 불명이다.
- **`devicePermissionSet`** (변경, `Action`으로만): `{deviceId, permission:"room.create", granted}`. 답은 `configSaved{change:{devicePermissionSet:{…}}, save}`.
  - 활성 기기만 대상이고, 없거나 폐기된 기기는 `itemNotFound`(시작 안 함)다.
  - 주기는 긴급 차단 중 `configLocked`(시작 안 함)다. 빼기는 차단 중에도 된다.
  - 주기는 디스크에 먼저 쓰고 메모리에 반영한다. 빼기는 메모리에서 먼저 빼고 쓴다. 빼기를 저장하지 못하면 `configSaveUnknown`(불명)으로 답한다: 그 실행 동안은 빠진 채지만 다시 시작하면 돌아온다.
  - 권한은 명령마다 다시 읽으므로 연결 중인 휴대폰에도 다음 요청부터 적용된다.
  - 감사 기록: `configChanged`, `permission room.create=granted|removed`, 기기 ID.
- **출발지 거르기:** 두 listener 모두 TLS 전에 출발지를 거르고 출발지별 한도를 둔다(NETWORK.md). 페어링 HTTP는 출발지마다 2번 실패(401) 뒤 `429 rate.limited`로 답한다. 요청마다 세션에 닿기 전에 자리를 잡아(실패 + 처리 중 < 2), 동시에 보낸 요청도 그 이상 세지 않는다.
- CLI: `agettalk-admin network`, `network set …`, `device permission <기기 ID> room.create on|off`(GUI와 같은 대화상자·확인 입력).

### 10.12 SSH·DB 남은 항목 (2026-12-08, gap audit L2–L4·L9–L14)

- **L2 keyboard-interactive:** §10.8. **L3 키 지문 서명:** §10.3 `keyFingerprint`.
- **L4 SSH 키 교체·제거(daemon):** `ChangeRequest::SshKeyReplace{keyId, path}`는 같은 `keyId`로 새 암호화 키 파일을 넣는다(가져오기와 같은 검사, 다른 키 id가 이미 가진 공개키면 `AlreadyExists`, 긴급 차단 중 거부). 그 키를 쓰는 모든 프로필(비활성 포함)의 세션과 challenge가 끝난다. `SshKeyRemove`는 **사용 중인(활성) 프로필**이 그 키를 쓸 때만 거부하고(`KeyInUse`), 비활성 프로필만 남았으면 지운다(그 프로필은 키 없이도 읽히지만 다시 쓸 수 없다). 지울 때도 그 키를 쓰는 프로필의 세션을 끝낸다. 키 목록(`SshKeyMeta`)에 영향 범위 `profiles`(활성 프로필 id)와 `activeSessions`(열린·여는 중인 세션 수)가 있다. admin 프로토콜·GUI·CLI는 §10.13.
- **L9:** `room.state.readOnly`. **L10:** `command.state.errorDetail`, `error.detail`, `db.timeout`.
- **L11 결과 감사:** 명령이 끝날 때 `remoteCommand` 감사 기록을 하나 더 쓴다: `room= session= request= kind= phase=result outcome=<completed|failed|cancelled|unknown|not_run> exit=<n> rows=<n> affected=<n> error=<코드> detail=<거친 코드>`(값이 없는 항목은 뺀다). 명령 원문·출력·행·비밀은 넣지 않는다. 결과 기록은 최선 노력이며 실패해도 결과를 바꾸지 않는다(시작 전 기록은 지금처럼 필수).
- **L12 (폰):** 앱이 백그라운드(잠금)에 2분 넘게 있으면 이 폰이 연 SSH·DB 세션마다 `room.disconnect`를 보낸다(복귀 때 타이머가 아직 안 돌았으면 그때). 닿지 않으면 재부착하지 않는다(Bridge가 끊긴 세션을 2분 뒤 닫는다).
- **L13 (폰):** 즐겨찾기는 사용자가 저장한 템플릿 문자열만, 방 종류별 20개·4 KiB, 앱 메모리에만 둔다(디스크·Bridge에 저장하지 않는다).
- **L14 (폰):** DB 결과 카드 미리보기 20행. 직접 SQL 입력에서 줄바꿈 때 들여쓰기 유지(`(` 뒤 두 칸 더)와 들여쓰기·내어쓰기 버튼(첫 줄 `@c` 줄은 옮기지 않음). 주요 필드 사용자 설정은 아직 없다.

### 10.13 PC 관리 화면 추가 (2026-12-08, J1–J4·B5·B6·L4·H4·B1)

admin 프로토콜 v1(`PROTOCOL_VERSION`은 1 그대로)에 아래를 더했다. 관리 프로토콜은 모르는·빠진 필드를 거부하므로 GUI·CLI·daemon은 **같은 빌드끼리** 써야 한다(기존 명령과 같은 짝 맞추기 위험). 휴대폰 프로토콜은 바뀌지 않는다.

- **J1 마지막 접속 시각:** `Device.lastSeen`은 `{"notRecorded":{}}` 또는 `{"at":{"at":<unix 초|null>}}`. 연결 중인 기기는 지금 시각이다. daemon은 30초마다 연결된 기기를 메모리에 적고, 바뀐 것이 있을 때만 **최대 5분에 한 번** 저장소의 선택 행(`last_seen`, schema 5)에 모아 쓴다. 등록된 기기만 남는다. 비밀 없음(기기 id와 시각만).
- **J2 연결 실패 기록:** 서비스 포트에서 기기가 되기 전에 거부된 연결(TLS 실패·시간 초과, 폐기·만료·미등록 인증서)을 이유·출발지 주소·시각으로 메모리에 최근 64개(같은 이유·주소가 1분 안에 이어지면 횟수로 합침)와 이유별 누계로 둔다. 감사 기록 `connection_refused`(`reason=<revoked|expired|unknownDevice> source=<IP> more=<N>`)는 Device CA가 발급한 인증서를 보인 경우만(2026-12-08: `tls`·`tlsTimeout`은 누구나 만들 수 있어 메모리 목록·누계에만 둠; 예전 기록의 `tls|tlsTimeout`은 그대로 읽힌다) 이유·출발지마다 **10분에 한 번**, 전체 **1시간에 12개**까지(사이의 개수는 `more`), 대기 16개까지. 출발지는 `netpolicy::source_key`(공인 IPv6는 /64 주소). 인증서·이름·토큰·상대가 보낸 값은 기록하지 않는다. 긴급 차단으로 거부된 연결은 세지 않는다. 감사 보관은 기존 행 한도(그리고 H4 기간)를 따른다.
- **J3·B5 `pcActivity`** (읽기, 메모리만): `pcActivity{failures:[{at, reason, source, count}], failureTotals:{tls, tlsTimeout, revoked, expired, unknownDevice}, aiEnabled, aiRooms:[{roomId, name, profileId, profileName|null, creatorDeviceId, phase, since|null, pendingApprovals, leaseHolder|null}], aiOmitted}`. `phase`는 `validating|starting|awaitingReady|active|ended|interrupted|failed`, `since`는 그 단계에 들어간 시각(표시용). 프로세스 번호·메시지·출력·프롬프트 문구는 없다. AI 방 256개, 실패 64개까지.
- **J4 `cliSessionsEndAll{}`** (변경, `Action`으로만): 실행 중인 모든 AI CLI 프로세스를 끝낸다. 긴급 차단이 **아니다**(기기 접속·설정은 그대로, 방은 다시 시작할 수 있음). 감사 기록 `cli_sessions_ended`(`count=<N> by=pc`)를 **먼저** 쓴다: 쓰지 못한 것이 확실하면 아무것도 끝내지 않고 `configNotSaved`, 쓰였는지 모르면 그래도 끝내고 `configSaveUnknown`. 답은 `configSaved{change:{cliSessionsEnded:{count}}}`. 긴급 차단 중에도 된다. GUI·CLI는 `모두 종료`를 입력해야 보낸다.
- **B6 승인 정책:** 실행 프로필 목록(`execProfiles`)의 `approval{signAllow, detectors, interactionTtlSec}`를 GUI·CLI가 읽기 전용으로 보여 준다(이미 있던 표시, 새 명령 없음).
- **L4 `sshKeyReplace{keyId, path}`** (변경): §10.12의 교체. 오류 규칙은 `sshKeyImport`와 같고(`fileUnreadable`·`keyNotEncrypted`·`keyUnsupported`·`alreadyExists`·`configLocked`는 시작 안 함) 없는 키는 `itemNotFound`. 답은 `configSaved{change:{sshKeyReplaced:<SshKeyView>}}`. `SshKeyView`에 영향 범위 `profiles`(활성 프로필 id, 16개까지), `profilesOmitted`, `activeSessions`를 더했다. GUI·CLI는 교체·지우기 전에 이 범위를 보여 주고 키 ID 전체를 입력받는다.
- **H4 보관 기간:** `retentionGet{}`(읽기) → `retention{historyDays, auditDays}`, `retentionSet{historyDays, auditDays}`(변경, 같은 커밋에 `configChanged` `retention historyDays=<N|-> auditDays=<N|->`). 값은 1–3650일 또는 `null`(기본: 기간으로 지우지 않고 기존 크기·행 한도만). 범위 밖은 디코드에서 거부되고 daemon도 `invalidSetting`. 저장소 선택 행 `retention`(schema 5, 기본값이면 쓰지 않음)에 두며, daemon이 **1시간마다**(시작 직후 한 번) 감사 기록은 해시 체인 앞쪽부터(한 번에 1024개까지), AI 방 기록(`history.db`)은 가장 오래된 이벤트부터(한 번에 4096개까지) 기간보다 오래된 것을 지운다. 감사 기록은 기간과 상관없이 **가장 최근 200개를 남기고**, 그 하한 때문에 막힐 때는 50개 이상 지울 수 있을 때만 지운다; 지운 패스마다 같은 커밋에 감사 기록 `retention_pruned`(`count=<N> cutoff=<unix 초>`, 관리 라벨 `retentionPruned`)를 하나 쓴다(리뷰 B5). AI 방 기록은 시각을 읽을 수 없는 이벤트에서 멈추고(그 뒤는 기간과 상관없이 남음), daemon은 그것을 실행마다 한 번 경고로 남긴다. 쓰지 못한 연결 거부 감사 기록(J2)은 버리지 않고 다음 틱에 다시 쓴다(최대 64개, 넘치면 오래된 것부터 버리고 경고); 정상 종료 때는 저장소를 닫기 전에 남은 것과 바뀐 `lastSeen`을 쓴다(리뷰 B6). 기간을 줄이거나 새로 두면 GUI·CLI가 `yes`를 받는다.
- **H4 `historyClear{roomId}`** (변경): PC에서 AI 방 하나의 대화 기록을 지운다(휴대폰 `history.clear`와 같은 동작, `room.history_cleared`가 뒤따름). CLI가 실행 중이면 새 오류 코드 **`roomRunning`**(시작 안 함), 없는 AI 방은 `itemNotFound`. 감사 기록 `history_cleared`(`room=<id> by=pc`)를 **먼저** 쓴다(리뷰 B4): 쓰지 못한 것이 확실하면 아무것도 지우지 않고 `configNotSaved`, 쓰였는지 모르면 그래도 지우고 `configSaveUnknown`. 요청이 중간에 버려져도 감사 없이 지우는 일은 없다(감사와 삭제는 한 작업으로 끝까지 간다). 삭제는 휴대폰과 같은 sequencer 단계(한 트랜잭션, 실행 여부 재확인: 그 사이 시작됐으면 `roomRunning`)이며, 삭제가 실패하면 `configNotSaved`(감사 기록은 이미 있음), 결과를 모르면 `configSaveUnknown`. 답은 `configSaved{change:{historyCleared:{roomId}}}`. GUI·CLI는 `기록 삭제`를 입력해야 보낸다. 긴급 차단 중에도 된다.
- **B1 Windows 로그인 때 시작:** admin 프로토콜에 들어가지 않는다. PC GUI의 확인란이 현재 사용자의 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` 값 `AGETTALK Bridge`(GUI 옆 `agettalk-bridge.exe`의 따옴표 경로)를 쓰거나 지운다. 서비스·작업 스케줄러·암호 저장 없음. 제거 프로그램이 같은 값을 지운다([INSTALL.md](INSTALL.md)).
- CLI: `activity`, `cli end-all`, `room history-clear <방 ID>`, `retention [show]`, `retention set --history <일>|default --audit <일>|default`, `key replace <키 ID> <PC의 새 키 파일>`.

### 10.15 민감 컬럼과 암호화 백업의 admin 명령 (2026-12-08, gap audit L8·L5)

§10.14의 daemon 기능을 admin 프로토콜 v1에 연결했다(`PROTOCOL_VERSION`은 1 그대로, 같은 빌드끼리 쓴다). 네 명령 모두 **변경**(`Action`으로만), `ConfigSaved{change, save}`로 답한다. 새 오류 코드는 **`wrongPassphrase`** 하나(시작 안 함).

- **L8 `profileSensitiveSet{profileId, patterns:[<패턴>]}`:** 사용 중인 DB 프로필의 민감 컬럼 패턴 목록을 통째로 바꾼다(빈 목록 = 모두 해제). 패턴은 소문자 ASCII 글자·숫자·`_ $ #`·`*`, 64바이트·64개까지, `*`만이거나 `**`는 안 됨. daemon이 소문자·정렬·중복 제거로 정규형을 만들고 다시 검사한다. **더하기만 하면 긴급 차단 중에도 되고, 하나라도 빼면 `configLocked`(시작 안 함).** 프로필이 없거나 사용 중이 아니면 `itemNotFound`, 규칙을 어기면 `invalidProfile`. 바뀌면 프로필 digest가 바뀌어 그 프로필의 세션·승인 대기가 끝난다. 답 `configSaved{change:{profileSensitiveSaved:{profileId}}}`. 감사 `configChanged` `profileSensitiveSet <id> n=<개수>`(패턴 문자열은 감사에 넣지 않음).
- **L5 `backupCreate{path, passphrase}`:** `path`는 이 PC의 **없는** 절대 경로(있으면 `alreadyExists`, 읽을 수 없거나 쓸 수 없으면 `fileUnreadable`). 감사 `backupCreate`를 먼저 커밋한 뒤 파일을 쓴다(파일을 못 쓰면 감사는 남는다). 긴급 차단 중 `configLocked`. 답 `backupCreated:<BackupSummary>`.
- **L5 `backupInspect{path, passphrase}`:** 파일을 열어 내용만 보여 주고 **아무것도 바꾸지 않는다**(감사도 없음). 암호가 다르거나 파일이 바뀌었거나 깨졌으면 `wrongPassphrase`(둘은 구별되지 않음), 백업 파일이 아니거나 크거나 사용자 전용이 아니면 `fileUnreadable`, 모르는 형식·KDF는 `keyUnsupported`. 답 `backupInspected:<BackupSummary>`(`save`는 의미 없음: GUI·CLI는 "저장됨"을 붙이지 않는다).
- **L5 `backupRestore{path, passphrase, sha256Confirm}`:** `sha256Confirm`은 `backupInspect`가 보여 준 **파일 SHA-256**(`sha256:<hex>`)이다. 파일이 그 해시와 다르면 `fingerprintMismatch`로 아무것도 복원하지 않는다. 복원은 §10.14의 일반 설정 변경 한 번이다(없는 것만 더함: 같은 ID의 다른 내용은 `alreadyExists`, 키가 없으면 `itemNotFound`, 개수 한도 `tooMany`, 규칙 위반 `invalidProfile`, 긴급 차단 중 `configLocked`). 답 `backupRestored:{profiles, sshKeys, skipped}`.
- `BackupSummary` = `{createdAt, profiles:[{profileId, kind, envLabel}], sshKeys:[{keyId, name, fingerprint}], sha256}`. 비밀은 없다(키는 암호화된 채로).
- **암호(`passphrase`)**: 12자 이상(문자 수), 1024바이트까지, 제어 문자 없음. 형식 검사에서 어기면 요청 자체가 `invalidRequest`다. 메모리에서 지워지는 버퍼에만 두고 `Debug`에 나오지 않으며, daemon은 저장·로그·감사·답에 넣지 않는다. 같은 요청인지 가리는 태그(`ArgsTag`)에서도 뺀다(경로와 해시만 들어감). 관리 채널은 이 사용자 전용 로컬 파이프·소켓이다.
- **백업에 들어가는 것:** 사용 중인 접속 프로필(TLS 앵커·민감 컬럼 포함)과 암호화된 SSH 키 파일. **안 들어가는 것:** 비밀번호, 등록된 기기, 승인 키, 감사 기록(그리고 신뢰한 호스트 키·방·네트워크 설정·실행 프로필·AI 기록). **복원한 프로필의 SSH 호스트 키는 처음 접속할 때 PC에서 다시 승인해야 한다.** 복원 뒤 휴대폰은 다시 페어링하고 승인 키는 다시 승인한다.
- **GUI·CLI:** `admin_view::config::ConfigTarget::{profile_sensitive_set, backup_create, backup_inspect, backup_restore}`와 대화상자(`Expect::Passphrase`: 가려서 입력, 12자 이상). 복원은 `백업 복원`을 입력해야 한다. CLI는 `profile sensitive set <프로필 ID> <패턴>...|--none`(`yes`), `backup create|verify|restore --file <절대 경로>`(암호는 화면에 보이지 않게 입력, 만들 때 두 번; 복원은 `verify`와 같은 확인 뒤 `백업 복원`을 입력하면 그 확인에서 본 SHA-256으로만 복원). **PC 앱에 "백업" 화면이 있다**(경로 칸과 [백업 만들기…][파일 검사…][복원…]; 암호는 버튼이 여는 대화상자에서 가려서 입력, 복원은 방금 검사한 파일에만). 민감한 열 이름을 바꾸는 GUI 화면은 없다(소유자 결정, CLI만).

### 10.14 민감 컬럼·내보내기·백업·메모리 (2026-12-08, gap audit L5–L8)

- **L8 민감 컬럼 (서버에서 가림):** DB 프로필에 민감 컬럼 패턴 목록을 둔다(`ChangeRequest::ProfileSensitiveSet{profileId, patterns}`, PC 전용). 패턴은 소문자 ASCII 글자·숫자·`_ $ #`와 `*`(아무 글자 0개 이상), 64바이트·64개까지, 정렬·중복 없음. 비교는 대소문자 무시, 전체 일치. 저장소 `ProfileRecord.sensitiveColumns`(없으면 키 자체가 없음)이고 프로필 digest에 들어간다(비어 있지 않을 때만 `LP("sensitive")‖LP(u32be n)‖LP(p)…`를 덧붙여 이전 digest는 그대로). 프로필 수정은 패턴을 유지한다. 패턴을 **더하기만** 하면 조이는 변경(긴급 차단 중에도 됨), 빼면 아니다. 바꾸면 그 프로필의 세션·challenge가 끝난다.
  - 결과를 폰에 보내기 **전에** Bridge가 가린다: 열 이름(label)이 패턴과 맞으면 그 열을, `@c` 문장에 패턴과 맞는 식별자가 하나라도 있으면(별칭·함수·조건 안에서도) **모든 열**을 가린다. 쉬운 조회 `첫 N행`은 열 이름만 본다. 테이블 목록·열 설명은 값이 없어 가리지 않는다.
  - 가린 셀은 `{"t":"masked"}`(값·길이·NULL 여부 없음). 가린 열은 `db.result.schema.columns[i].masked: true`(아니면 키 없음). 감사 기록에는 원래 값이 들어가지 않는다(SEC-REMOTE-02).
  - 이름으로 가리는 것은 실수를 막는 장치이지 경계가 아니다: 계산식·뷰·`SELECT *`의 이름이 다른 열은 못 막는다. 경계는 DB 계정 권한이다.
- **L7 내보내기 게이트:** `input.submit`에 선택 `export: true`(direct 모드만, 아니면 형식 오류). 조건: 기기 권한 **`db.export`**(기본으로 주지 않음, 지금은 PC에서 줄 방법도 없음), DB 방, 방 `exec` 권한, 그리고 **매번** 서명된 `db.export` challenge(허용 목록의 SELECT여도). 권한은 제출 때와 승인 때 다시 본다. 승인되면 가리지 않은 결과에 `db.result.schema.export: true`가 붙고, 감사는 `kind=db.export`. **폰 내보내기는 계속 꺼져 있다**: 폰에는 `export: true`를 보내는 화면이 없고 결과 화면의 내보내기 버튼은 비활성 그대로다. 다만 kind 목록은 모든 언어가 맞춘다(리뷰 B1, 2026-12-08): Dart `ChallengeKind.dbExport`, Kotlin `KINDS`·Swift `kinds`에 `db.export`가 있고 승인 화면 제목은 "DB 내보내기(가리지 않은 결과)"이며, `docs/security/approve-v1-vectors.json`에 `db.export` 벡터가 있다(Rust 완전성 검사가 모든 kind의 벡터를 요구한다). SSH의 민감 로그 조회는 이 게이트에 들어가지 않았다(등록 로그만 읽는 기존 규칙).
- **L5 백업 (daemon, admin 연결 전):** `rooms::backup::{create, inspect, restore}`. 파일은 `"AGTBKP01"‖형식 1‖KDF 1(PBKDF2-HMAC-SHA256)‖u32be 반복 600,000‖salt 16‖nonce 12‖AES-256-GCM(aad=앞 42바이트, JSON)`. 들어가는 것: 활성 프로필(TLS 앵커·민감 컬럼 포함), 가져온 SSH 키(**암호화된 OpenSSH 파일 그대로**). 안 들어가는 것: 암호·passphrase·복호화된 키, 기기·인증서, 승인 키, 방, 신뢰한 호스트 키, 네트워크 설정, 실행 프로필, AI 기록, 감사 기록, 저장소 키. 파일은 새로 만들고(있으면 거부, 링크 안 따라감) 이 사용자만 접근(Windows 소유자=사용자·보호 DACL 한 줄, 쓴 뒤 다시 확인; Unix 0600). 암호는 12자 이상. 만들기는 감사 `backupCreate`를 먼저 커밋하고, 긴급 차단 중 거부. 복원은 owner가 본 파일 SHA-256과 같을 때만, **일반 설정 변경 한 번**(새 세대, 앵커·롤백 기록도 평소처럼, 감사 `backupRestore profiles=<n> keys=<n>`)으로 **없는 것만 더한다**: 같은 내용은 건너뛰고, 같은 ID의 다른 내용이나 다른 ID의 같은 공개키는 전체 거부(`AlreadyExists`). 각 기록은 시작 때처럼 다시 검사(키 형식·지문, 프로필 digest, 대상 규칙, TLS 앵커, 키 참조). 데이터베이스·앵커·롤백 기록을 직접 쓰거나 예전 세대를 되돌리지 않으므로 롤백 감지 규칙은 그대로다. 복원된 프로필의 호스트 키는 첫 접속 때 PC에서 다시 승인한다. admin 프로토콜·CLI(`backup create|verify|restore`)는 §10.15, GUI 화면은 아직 없다.
- **L6 메모리:** 시작 때(테스트 빌드 제외) Windows는 `WerSetFlags(NOHEAP)`와 이 사용자만의 `WerAddExcludedApplication(<exe 이름>)`(HKCU 값 하나), Linux·macOS는 core dump 끄기(`RLIMIT_CORE` 0, Linux `PR_SET_DUMPABLE` 0). 실패는 로그만 남긴다. `secret.submit` 값은 `Zeroizing`에 더해 그 메모리 페이지를 잠근다(VirtualLock·mlock, 최선 노력). 복호화된 SSH 키는 접속 인증 동안만(최대 30초) russh 안에 있다.

### 10.15 서버 키·인증서·Device CA (2026-12-08, SEC-KEY-*)

admin 프로토콜 v1에 아래를 더했다(같은 빌드끼리만, §10.13과 같은 짝 맞추기). 동작과 폰 쪽은 §1.4.

- `snapshot`의 `serverCert`: `{notAfter, daysLeft, renewDue, keyChangePending}` 또는 `null`(네트워크 시작 전). `renewDue`는 60일 미만(`SERVER_CERT_WARN_DAYS`).
- `serverKeysGet{}` (읽기, 메모리) → `serverKeys{fingerprint, cert, next}`. `next`는 `null` 또는 `{fingerprint, preparedAt, until, activateBy, ackedDevices, activeDevices}`.
- `serverCertRenew{}` → `configSaved{change:{serverCertRenewed:{notAfter}}}`. 감사 기록을 쓰지 못한 것이 확실하면 갱신하지 않고 `configNotSaved`.
- `serverKeyPrepare{}` → `serverKeyPrepared:<next>`. 이미 준비됨 `alreadyExists`(시작 안 함). GUI·CLI는 `yes`.
- `serverKeyCancel{}` → `serverKeyCancelled{fingerprint}`. 없음 `notPending`(시작 안 함).
- `serverKeyActivate{fingerprint}` → `serverKeyActivated{fingerprint}`(새 pin). 없음·60일 지남 `notPending`, 다른 키 `fingerprintMismatch`(둘 다 시작 안 함). GUI·CLI는 `서버 키 교체`.
- `deviceCaReset{}` → `deviceCaReplaced{revoked, fingerprint}`(새 pin). GUI·CLI는 `모든 기기 다시 페어링`. 디스크 저장 전에 기기 폐기가 먼저 일어나므로 `configNotSaved`여도 기기는 폐기되어 있을 수 있다(오류 규칙은 `configNotSaved` = 키·CA는 그대로).
- 넷 모두 긴급 차단 중에도 된다(접근을 넓히지 않음). 저장 결과는 다른 변경과 같다(`configNotSaved`·`configSaveUnknown`).
- 감사 기록 이름: `server_cert_renewed`, `server_key_prepared`, `server_key_cancelled`, `server_key_replaced`, `device_ca_replaced`.
- CLI: `server-key [show]`, `server-key cert-renew`, `server-key prepare`, `server-key cancel`, `server-key activate`, `ca-reset`. GUI: 네트워크 화면의 "서버 키와 인증서" 구역, 홈의 서버 인증서 남은 일수.

## 11. AI CLI 방 (설계 확정, 일부 구현 — S9)

Status: **설계 확정(2026-12-07), S9까지 구현.** 기준 문서는 [design/ai-cli-rooms.md](design/ai-cli-rooms.md)이며 아래 번호 §5.4·§6.1~§6.4는 그 문서의 절을 뜻한다. 구조(PC 전용 프로필, profile digest, 방 ACL, approve-v1 challenge, 감사 선기록, `unknown` 결과, 자동 재실행 금지)는 §10(SSH·DB 방)을 그대로 재사용한다.

S6b 현재(`crates/bridge-daemon/src/rooms/live/ai_rooms.rs`): §11.3의 `room.create`(실행 프로필)·`room.ready`·`room.start`·`room.stop`·`message.send`·`message.key`·`room.resize`·`lease.acquire`·`lease.release`·`interaction.input`(S9부터 `optionId`도, §11.5)를 받는다. 이벤트는 `seq` 없이 지금 연결된 `view` 기기에만 간다(seq·replay·`history.*`는 S7). `message.output`·`message.delta`는 S8, `interaction.detected`·`approval.*`·`ai.approve`는 S9다. 그때까지의 차이: `message.send` 중복은 §10.1처럼 `proto.duplicate`이고, `room.state`에 `sessionId`가 없으며(대신 `emergency`), `room.create.failed`에는 `roomId`와 `exitCode?`가 더 있고, Bridge 재시작 뒤 복원된 방의 `generation`은 0부터 다시 센다.

S6b 리뷰 수정 뒤의 동작과 알려진 한계:
- **전달:** 기기마다 전달 태스크와 작은 bounded 큐(256)가 따로 있다. 읽지 않는 소켓 하나는 그 기기의 이벤트만 막고(큐가 차면 그 기기의 이벤트만 버리고 로그), 같은 방의 다른 viewer나 방 actor를 지연시키지 않는다. 같은 기기의 이벤트는 방이 달라도 한 큐를 지나므로 순서가 유지된다. `screen.snapshot`·`room.activity`는 큐가 절반 넘게 찼으면 버린다.
- **접근 판단:** 저장된 방(`room.list`의 기준)은 방 ACL만 본다. PC에서 지워져 저장 목록에는 있으나 메모리에서 사라진 방은 reconcile 전에도 모두 `perm.denied`(fail-closed)다. 만드는 중인 방(저장 전, `validating`~`awaiting_ready`)만 만든 기기가 쓴다. `view`를 회수당한 기기는 그 뒤 이벤트를 받지 않고, `lease.lost`도 `view`가 있는 이전 보유자에게만 간다. `exec` 없이 `connect`만 있는 기기는 입력·lease 명령이 `perm.denied`다.
- **`session.ended.reason`:** `exited`, `killed`(`room.stop`·방 삭제), `bridge_restart`, `consumer_stalled`(이벤트를 받는 쪽이 멈춤), `identity`(프로필 비활성화·수정·재승인·`needs_reapproval` 표시로 세션이 끝남). `room.state.lease.expiresAt`은 `room.list`·답에도 들어간다.
- **긴급 차단:** Bridge의 잠금 상태와 AI 방의 `emergency`는 잠금·해제 경쟁 뒤에도 같아지도록 훅이 상태를 다시 읽어 맞추고, 1초 ticker도 주기적으로 맞춘다.
- ~~알려진 한계(S7)~~: S7에서 해소(아래 S7 항목).

S7 현재(`rooms/live/ai_rooms/seq.rs`, `rooms/live/ai_log.rs`, 2026-12-07):
- **sequencer:** 방마다의 펌프가 생명주기 이벤트를 sequencer 하나(bounded 256)에 넘긴다. 펌프가 그 큐를 기다리고 방 actor는 그 뒤에서 `CONSUMER_STALL`(30초)까지만 기다린다(넘으면 `consumer_stalled`). sequencer는 한 번에 64개까지 모아 영속 이벤트만 `history.db`에 커밋하고(20초 한도), **커밋이 끝난 이벤트만** `sequence`를 붙여 보낸다. 비영속 이벤트(`lease.lost`, 단계가 그대로인 `room.state`, 만드는 중인 방의 이벤트, `history.unavailable`)는 `sequence:null`이다. `screen.snapshot`·`room.activity`는 sequencer를 거치지 않는다(저장하지 않음).
- **커밋 실패:** 그 이벤트는 보내지 않는다. 방 입력을 잠그고(대기 항목은 `failed{reason:"history_unavailable"}`), 프로세스는 그대로 두며, 그 방 viewer에게 `history.unavailable{roomId, code}`를 한 번 보낸다. 잠금은 다음 `room.start`까지다. `history.db`를 열 수 없으면 Bridge는 기록 없이 뜨고 모든 AI 방 입력이 같은 방식으로 잠긴다.
- **입력과 기록:** `message.send`의 답은 `message.accepted{roomId, messageId, state:"accepted", duplicate:false}`다. 이어서 `message.user`와 `message.delivery{queued}`가 sequencer를 거쳐 이 순서로(연속 seq) 모든 viewer에게 간다. **텍스트는 두 이벤트가 커밋된 뒤에만** CLI에 쓴다.
- **전송:** 커밋 뒤에는 연결별 outbox에 기다리지 않고(`try_send`) 넣는다. 큐가 차서 넣지 못한 seq 이벤트는 그 연결의 빈 구간으로 기록되고, 다음 AI 이벤트 전(또는 1초 ticker)에 `sync.gap{fromSequence, toSequence}`(비영속)로 알린다. 클라이언트는 `sync.request`로 메운다. 느린 기기 하나가 sequencer·다른 기기·방 actor를 막지 않는다.
- **재시작:** 방은 `interrupted`로 돌아오며 `generation`은 history의 마지막 `room.state`/`session.ended` 값에서 이어간다(다음 시작은 +1). 끝 상태가 없는 입력(`message.user` 또는 `queued`가 마지막)은 `message.delivery{delivery_unknown}`으로, 단계가 바뀌었으면 `room.state{interrupted}`도 영속한다. 지워진 방의 기록은 `clear_room`으로 지운다(재시작 뒤 발견한 고아 기록은 S8 규칙: 24시간 유예와 감사 뒤).
- **`sessionId`:** 시작마다 새 랜덤 값(`ses-…`)이며 `room.state`·`session.ended`에 실린다(재시작 뒤 첫 시작 전에는 `null`). `room.ready`는 `{roomId, generation, sessionId}`이고 둘 다 지금 기다리는 시작과 같아야 한다(다르면 `proto.invalid`). 그래서 재시작 전의 `ready`는 generation 번호가 같아도 새 세션을 확정하지 못한다.
- **중복 `message.send`:** 같은 `(deviceId, clientRequestId)`이면 다시 쓰지 않고 `message.accepted{messageId, state, reason?, duplicate:true}`로 그 메시지의 지금 상태(`accepted`/`queued`/`sent`/`failed`/`delivery_unknown`)를 돌려준다. 최근 4096건을 메모리에 기억하며, 그 밖이거나 방을 볼 수 없으면 예전처럼 `proto.duplicate`다(재시작을 넘지 않는다).
- **secret:** `message.user`는 `redacted:true`이고 보낸 텍스트는 `message.user`·history·replay에 들어가지 않는다(`NewEvent::redacted`). CLI 화면에 다시 보이는 echo는 S8의 위치 기반 가림(아래 "secret 가림")으로만 막으며, 그 보장 범위는 거기 적힌 대로다.

### 11.1 공통

- envelope은 §3 그대로, 모든 새 이벤트 payload에 `"v":1`, payload는 `deny_unknown_fields`, 중복 키 거부는 §10.1과 같다. `hello.capabilities`에 `ai.v1`을 추가한다(S6).
- **휴대폰은 경로·인자·환경·작업 폴더 경로를 보내지 않는다.** `room.create`는 `{profileId, name, cwdIndex?}`뿐이며(`strict`는 AI 방에서 거부), `profileId`는 PC에 등록·승인된 실행 프로필이다. `executable`·`args`·`env`·`cwd` 필드가 있으면 `proto.invalid`, `cwdIndex`가 프로필의 `cwdChoices` 범위 밖이면 `exec.cwd`다. `cwdChoices`는 선택(0..16개, 2026-12-10)이며 단체방 lane은 쓰지 않는다(AI 루트 폴더나 그 아래 프로젝트, `cwdPolicy=root`); 폴더가 없는 프로필로 1:1 방을 만들면 언제나 `exec.cwd`다. 연결 프로필과 실행 프로필은 ID 공간을 함께 쓰며 중복을 금지한다.
- 모든 AI 방 명령에서 envelope `roomId`와 payload `roomId`가 같아야 한다(다르면 `proto.invalid`).
- `(deviceId, clientRequestId)` 중복 제거는 §10.1과 같다. `message.send`가 중복이면 이미 만든 `messageId`의 상태를 돌려주며 다시 쓰지 않는다.
- 방 종류는 `RoomRecord.kind = "ai"`(store schema 5)다. 방은 `active`가 될 때만 store에 커밋된다. 그 전(`draft`~`awaiting_ready`)은 메모리에만 있고 실패하면 방이 남지 않는다.
- AI 방 표시 문구는 "작업 폴더 지정: 격리 아님, 이 PC 사용자 계정 권한" 하나뿐이다. `access`는 `"workdir"` 한 값이다(ADR-0003, SEC-ISO-LABEL).

### 11.2 서버 → 클라이언트 이벤트 (설계 §6.2)

모두 `"v":1`. "영속"은 `history.db`에 seq와 함께 저장되어 replay 대상이라는 뜻이다. 비영속 이벤트는 `seq`가 `null`이다.

| 이벤트 | 영속 | payload 요지 |
|---|---|---|
| `room.state` | 단계 변화만 | `{roomId, kind:"ai", phase: validating/starting/awaiting_ready/active/ended/interrupted/failed, generation, sessionId, inputLocked, emergency, lease{mine, holderName?, expiresAt?}, pty{rows,cols}, access:"workdir", shell:bool, profileId, profileName}`. 영속 판단은 저장된 방에서 (phase, generation)이 바뀔 때. lease는 연결마다 다시 만든다(replay 포함) |
| `message.accepted` | 아니오(요청 기기) | `{roomId, messageId, state, reason?, duplicate}` — `message.send`의 답(S7) |
| `sync.gap` | 아니오 | `{fromSequence, toSequence}` — 그 연결이 받지 못한 seq 구간. `sync.request`로 메운다(S7) |
| `room.create.failed` | 아니오(요청 기기) | `{stage, code, osCode?}` |
| `message.user` | 예 | `{messageId, deviceId, text 또는 redacted:true, clientRequestId}` |
| `message.delivery` | 예 | `{messageId, state: queued/sent/failed/delivery_unknown, reason?}`. `reason`은 `failed`일 때만: `exited`·`emergency`·`input_blocked`·`lease_lost`·`history_unavailable`·`stale`·`interaction_pending`(CLI가 카드로 답할 질문을 띄우고 있어 텍스트를 쓰지 않음, SEC-PROC-12, 2026-12-11) |
| `message.delta` | 아니오 | `{generation, messageId, text, replaceFrom}` (S8: `replaceFrom`은 문자 수, 항상 있음) |
| `message.output` | 예 | `{generation, messageId, origin:"cli", format:"plain", text(≤ 32 KiB), confidence:"normal"/"low", truncated, masked, screen}` |
| `screen.snapshot` | 아니오 | `{generation, rev, rows:[{i, text, masked?}], cursor, alt}` (≤ 4 Hz, 바뀐 행만) |
| `room.activity` | 아니오 | `{state:"output"/"quiet", sinceMs}`. `quiet`는 완료가 아니다 |
| `interaction.detected` | 예 | §11.5 형식(S9). `verificationLevel`은 언제나 `"detected"` |
| `interaction.resolved` | 예 | `{requestId, state, reason?, deviceId?, optionId?}`. `state`는 §11.5 표. `deviceId`·`optionId`는 `consumed`에만 있다 |
| `approval.resolved` | 아니오(답한 기기) | `{roomId, requestId, optionId, state:"consumed"}` — 답(또는 서명)이 받아들여져 큐에 들어갔다는 응답(S9) |
| `approval.challenge` | 아니오(답한 기기) | §10.3 형식, `kind:"ai.approve"`(S9) |
| `lease.lost` | 아니오 | `{roomId, byDeviceName}` |
| `session.ended` | 예 | `{generation, sessionId, exitCode?, reason: exited/killed/bridge_restart/consumer_stalled/identity}` |
| `room.history_cleared` | 예 | `{roomId}` (기록 삭제 뒤, 아래 "기록 삭제") |
| `history.clear.result` | 아니오(요청 기기) | `{roomId}` — `history.clear`의 답(H3). 화면 항목은 이것이 아니라 영속 `room.history_cleared`로 지운다 |
| `history.unavailable` | 아니오 | `{roomId, code:"history.unavailable"}` — 기록 저장 실패. 방 입력을 다음 시작까지 잠근다(fail closed, 프로세스는 유지) |
| `stream.gap` | 아니오 | §10.10 재사용. AI 방(S8): `{roomId, generation, reason:"output_limit", droppedBytes, messageIds}` 또는 `{roomId, generation, reason:"interaction_limit", droppedCount}` |
| `exec.profile.list.result` | 아니오(요청 기기) | `{items:[{profileId, name, state, shell, access:"workdir", partialCheck, signAllow, detectors, readiness, resume, cwdSlots:[{index, label?}], profileDigest?, handle?, adapterKind?}], truncated}` — `exec.profile.list`의 답. `handle`·`adapterKind`는 에이전트 정보(§12, digest 밖)이며 휴대폰은 `handle`이 있는 프로필만 새 채팅에 보인다. 아래 "실행 프로필 목록" |

- 영속 대상은 `room.state`(단계 변화), `message.user`, `message.delivery`, `message.output`, `interaction.detected`, `approval.request`, `*.resolved`, `session.ended`, `room.deleted`, `room.history_cleared`다. AI Talk 단체방(§12·§13)은 여기에 `task.state`, `message.agent`, `schedule.card`, `schedule.card.update`, `schedule.state`, `schedule.occurrence`, `schedule.clock`(바뀔 때만), `relay.step`·`talk.exchange`를 더한다(§13 "영속", `bridge_storage::history::PERSISTENT_KINDS`). 원시 PTY 바이트는 저장하지 않는다.
- CLI 출력은 언제나 데이터이며 JSON처럼 보여도 이벤트로 승격하지 않는다(SEC-APPR-05). universal 변환기의 `format`은 `plain`이다.
- **응답 출처 (2026-12-11, 설계 §6.1a):** 실행 프로필의 `adapterKind`가 `claude`·`codex`인 방(1:1 방과 단체방 lane 모두)은 `message.output`을 화면이 아니라 CLI가 쓰는 세션 로그(Claude Code `~/.claude/projects/<slug>/<session>.jsonl`, Codex `~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl`)의 assistant 텍스트에서 만든다. assistant 메시지(텍스트 블록) 하나가 `message.output` 하나다(`origin:"cli"`, `format:"plain"`, `confidence:"normal"`, `screen:false`, 32 KiB를 넘으면 여러 개). `message.delta`는 없다(로그는 메시지 단위로 쓰인다). 사용자 메시지·도구 호출·도구 결과·thinking·하위 에이전트 기록은 보내지 않는다. 로그가 이 방 세션에 묶이면 그 세대에서 화면 조립기의 블록(`message.delta`·`message.output`, screen 카드 포함)은 보내지 않는다. 첫 텍스트 전 블록은 바로 보내고, 첫 텍스트 뒤 묶이기 전 블록은 붙잡아 두었다가, 첫 텍스트를 쓰고 20초 안에 묶이지 않으면(또는 프로세스가 끝나면) 예전처럼 보낸다. 붙잡은 블록이 32개·256 KiB에 이르면 그대로(오래된 것부터) 보낸다(화면 출력은 버리지 않음). Claude Code는 Bridge가 시작마다 만든 UUID를 `--session-id=<uuid>`로 받고(프로필 인자 맨 앞, `node cli.js` 프로필은 진입 파일 바로 뒤; MCP 인자와 같은 자리, `adapterKind`로 고름 — digest 밖) 그 `<uuid>.jsonl`만 읽는다. 프로필 인자가 `--resume`·`--continue` 등으로 세션을 고르면 ID를 넣지 않고 화면 조립기를 쓴다. Codex는 세션을 정하는 옵션이 없어 글로 묶되, 같은 폴더의 다른 미결 출처가 쓴 글은 묶지 않고 두 파일이 함께 맞으면 포기한다(화면). 한 번 묶인 파일은 Bridge가 끝날 때까지 다른 방이 묶지 않는다. CLI 안의 `/clear`·`/new`·`/resume`으로 새 세션 파일이 생기면, 묶인 로그에 3초 넘게 안 나온 쓴 글을 user 줄로 담은 새 파일(같은 규칙, 모호하면 화면)로 옮긴다. 로그에서 assistant 텍스트 말고도 소유자 명령 출력(코드 블록)·CLI 알림·API 오류를 각각 `message.output` 하나로 보낸다. 화면 블록은 버리지 않는다: 쓴 글이 로그에 나오기를 기다리는 동안 붙잡고(최대 20초), 로그가 쓴 글을 모두 보인 동안만 보내지 않는다. `screen.snapshot`·`interaction.detected`(승인 카드)·`room.activity`는 그대로 화면에서 만든다. secret 메시지 뒤에 읽은 응답은 다음 일반 텍스트가 로그에 user 메시지로 나타날 때까지 `text:""`, `masked:true`다. 묶는 규칙과 상한은 SEC-CONV-05. `generic`·`gemini`는 지금처럼 화면 조립기다. 메시지 ID는 `out-<uuid>-r<n>` 꼴이다(조립기는 `out-<uuid>-<n>`). 휴대폰은 이 `-r<n>` 꼴(로그의 답)과 에이전트의 MCP 말(`message.agent`)만 Markdown으로 그리고, 조립기 블록은 `screen:false`여도 글자 그대로 보인다(2026-12-11). 이어가는 lane(`--resume`·`codex resume`)이 첫 글 전에(키·카드 답이 먼저 와도) 화면에 다시 그리는 지난 대화는 보내지 않는다(이미 로그에서 보냄). 그 블록에서 오류·경고로 읽히는 줄만(최대 3줄·512바이트) 보내고, 버린 블록의 끝 몇 개(최대 4개·16 KiB)는 첫 글 전에 프로세스가 스스로 끝나면 보낸다(이어가기 실패가 보이게). 에이전트 CLI 방(셸 방 제외)의 조립기는 글을 쓴 뒤 답의 첫 줄이 나오기 전까지(최대 10초) 최근 보낸 글 2개의 한 줄과 같거나 화면 폭으로 접힌 조각(공백 경계)인 줄(8자 이상, 앞의 `>`·`❯`·`›`·`│` 등 제외, 공백 접음)을 빼 Bridge가 친 relay 틀이 답에 섞이지 않게 한다.
- 파일·이미지 경로가 출력에 보여도 자동으로 읽거나 전송하지 않는다.
- **실행 프로필 목록(`exec.profile.list.result`, 2026-12-07):** 기기가 AI 방을 만들 때 고를 프로필이다. 프로필별 기기 허용 목록은 없으므로(방 ACL은 방마다) 기준은 기기 권한 `room.create`이고, **비활성(`disabled`) 프로필은 빠진다.** `state`는 `approved` 또는 `needs_reapproval`(이 상태로 `room.create`하면 `profile.reapproval_required`). 순서는 `profileId` 순.
  - 보내는 것: `name`(PC 소유자가 정한 이름, §9 이름 규칙을 다시 확인하고 어긋나면 그 항목을 뺀다), `shell`(셸 프로필, 고위험), `access`(언제나 `workdir`), `partialCheck`(인터프리터의 진입 파일만 확인하는 "부분 확인"), `signAllow`(허용 답에 `ai.approve` 서명 필요), `detectors`(`off`/`basic`), `readiness`(`user_confirm`/`first_output`), `resume`(`resumeArgs`가 있어 `room.start{resume:true}`가 가능), `cwdSlots`(작업 폴더 **번호와, 있으면 소유자가 정한 이름**: `[{index:0, label:"회사 일"}, {index:1}, …]`, 0~16개(빈 배열 가능: 단체방용 프로필은 작업 폴더가 없다, 2026-12-10), `room.create{cwdIndex}`에는 번호를 보낸다). `label`(2026-12-07)은 PC 소유자가 PC 화면·CLI(`execProfileCwdLabelsSet`, `exec-profile labels`)에서 폴더마다 적은 표시 이름이다: UTF-8 64바이트까지, §9 이름 규칙(제어·bidi·보이지 않는 문자·줄바꿈 금지), `/` `\` `:` 금지. 이름이 없으면 키를 **빼고**(빈 문자열을 보내지 않음), 휴대폰은 "폴더 N"(N = `index`+1)으로 보인다. 서버는 보낼 때 규칙을 다시 확인하고 어긋나면 그 `label`만 뺀다. 이름은 표시용 메타데이터라 **`profileDigest`에 들어가지 않고**, 바꿔도 재승인·`ai.approve` challenge 무효화·실행 중인 방 종료가 없다(PC 감사에는 `exec_profile_updated`로 개수만 남고 이름 문자열은 남지 않는다). 휴대폰은 `label`을 화면 표시에만 쓰고 방을 만들 때는 언제나 `index`를 보낸다; 모르는 키처럼 무시해도 된다. 한 프로필 안에서 비어 있지 않은 같은 이름을 두 폴더에 붙일 수 없다(문자열이 같으면 같은 이름, 정규화하지 않음). 전각 `／` `＼` `：`, `..`, 콜론 없는 드라이브 문자처럼 경로처럼 **보이기만** 하는 이름은 받는다(규칙을 넓히지 않기로 결정, 시험으로 고정). PC 관리 채널의 저장 명령 `execProfileCwdLabelsSet{profileId, cwdLabels, expectedDigest}`는 PC 화면·CLI가 목록(`execProfiles`)에서 읽은 그 프로필의 `digest`를 `expectedDigest`(필수)로 함께 보낸다. 이름은 폴더 **순서**로 붙고 digest는 폴더와 그 순서를 덮으므로, 읽은 뒤 프로필이 바뀌었으면 Daemon은 `changes` 잠금 아래에서 현재 digest와 비교해 `itemNotFound`(실행하지 않음)로 거절하고 아무것도 쓰지 않는다(목록을 다시 읽고 다시 적는다). 재승인이 필요한 프로필도 digest는 내용의 것이라 그대로 쓰인다. 관리 프로토콜은 모르는 필드·빠진 필드를 거부하므로 PC 화면·CLI와 Daemon은 같은 빌드끼리 써야 한다(기존 관리 명령과 같은 짝 맞추기 위험). 예: `{"execProfileCwdLabelsSet":{"profileId":"exec-…","cwdLabels":["회사 일","","개인"],"expectedDigest":"sha256:<64자리 소문자 hex>"}}`.
  - `profileDigest`: `sha256:` + 소문자 hex, `ai.approve` challenge의 `profileDigest`와 같은 값. **`approved` 프로필이고 요청 기기에 `room.approve`가 있을 때만** 넣는다(승인 카드와 맞춰 보는 용도뿐이다).
  - **절대 보내지 않는 것:** 실행 파일 경로(`requestedPath`·`canonicalPath`), 진입 파일 경로, 작업 폴더 경로(사용자 이름·홈 폴더가 들어 있다), 작업 폴더 경로에서 나온 이름·마지막 경로 조각, `args`·`resumeArgs`의 내용, `env.set`·`env.pass`, 파일 해시·크기·fileId, 재승인 이유, PTY 기본값. 작업 폴더의 표시 이름(`label`)은 경로에서 만들지 않고 소유자가 직접 적은 것만 보낸다; 경로 구분자·드라이브 문자(`/` `\` `:`)는 받지 않지만, 소유자가 적은 글자는 그대로 휴대폰에 보인다.
  - 상한: 항목 128개, 항목 JSON 합계 128 KiB. 넘는 항목은 빼고 `truncated:true`다. 비영속(`sequence:null`)이며 요청 기기에만 간다. 프레임 속도 제한과 중복 키 거부는 다른 AI 명령과 같다.
  - `room.state`에 "이어서 시작 가능"(`canResume`)은 넣지 않는다: 설계에 "저장된 세션" 개념이 없어 그 값은 프로필의 `resume`과 방의 `phase`(`ended`/`interrupted`)로 정해지고, `room.state`는 `history.db`에 저장·replay되므로 프로필 값을 실으면 PC가 프로필을 바꾼 뒤에도 옛 값이 남는다. 휴대폰은 `room.state.profileId`로 이 목록의 `resume`을 찾아 쓴다(서버는 `room.start{resume:true}`를 매번 다시 검사한다).

### 11.3 클라이언트 → 서버 (설계 §6.4)

권한은 `기기 권한 / 방 ACL`이다.

| type | payload | 권한 |
|---|---|---|
| `room.create` | `{profileId, name, cwdIndex?}` | `room.create` / — |
| `room.ready` | `{roomId, generation, sessionId}` (S7: 둘 다 지금 기다리는 시작의 값) | `room.write` / `connect` |
| `room.start` | `{roomId, resume:bool}`. `resume:true`는 프로필에 `resumeArgs`가 있을 때만 | `room.write` / `connect` |
| `room.stop` | `{roomId}` | `room.write` / `connect` |
| `message.send` | `{roomId, text(≤ 16 KiB), secret?:bool}` | `room.write` / `exec` + lease |
| `message.key` | `{roomId, key}`. 서버 고정 표(`enter, esc, tab, up, down, left, right, ctrl_c, ctrl_d, y, n`)만 | `room.write` / `exec` + lease |
| `room.resize` | `{roomId, rows, cols}` (40..200 × 10..60) | `room.write` / `exec` + lease |
| `lease.acquire` / `lease.release` | `{roomId, takeover?:bool}`. `takeover`는 `lease.lost` 이벤트와 감사를 남긴다 | `room.write` / `exec` |
| `approval.response` | `{requestId, selectedOptionId, actionDigest, deviceId?}` (S9). 허용·거절 모두 | `room.write`+`room.approve` / `exec` + lease |
| `approval.sign` | `{challengeId, signature}` — `signature`는 DER 서명의 표준 base64(패딩 포함, §10.2와 같음) | `room.write`+`room.approve` / `exec` + lease |
| `interaction.input` | `{interactionId, optionId}` 또는 `{interactionId, text}` (정확히 하나, 아니면 `proto.invalid`) | text: `room.write` / `exec` + lease. optionId: `room.write`+`room.approve` / `exec` + lease |
| `history.page` | `{roomId, beforeSeq?, limit 1..100}` | `room.read` / `view` |
| `history.clear` | `{roomId}` (H3, 2026-12-08). CLI가 실행 중(`validating`~`active`)이면 `command.illegal_state` | `room.write` / `connect` |
| `exec.profile.list` | `{}`. 필드가 없고 envelope `roomId`도 없다(있으면 `proto.invalid`). 답은 `exec.profile.list.result`(§11.2). `ai.v1`이 없는 Bridge는 `proto.not_implemented`다 | `room.create` / — (없으면 `perm.denied`) |
| `room.delete` | 기존 | 기존 |

- **lease:** 방당 `{holderDeviceId, expiresAt}` 하나, 120초. 쓰기 명령이 있을 때만 갱신하고 출력·ping으로는 갱신하지 않는다. `message.send`는 lease가 비었거나 만료됐으면 자동으로 얻고, 다른 기기가 갖고 있으면 `lease.not_held{holder}`다. 보유 기기의 WS가 모두 끊기면 30초 뒤, 폐기·긴급 차단·방 삭제·프로세스 종료 때는 즉시 해제한다. 읽기(`view`)에는 필요 없다.
- **사용자 텍스트:** 제어문자는 `\n`·`\t`만 남기고 제거한다(ESC가 없으므로 bracketed paste 종료열 주입 불가). 입력 큐는 방당 16개·256 KiB이며 넘으면 `room.busy`다. 쓰기 하나당 5초를 넘으면 `delivery_unknown`이고 큐를 닫으며 **자동 재전송하지 않는다.**
- 기기당 시작 속도 분당 4, 실행 중 AI 프로세스 Bridge 8·기기 4, 방 수 Bridge 256·기기 16 상한을 넘으면 `rate.limited`/`room.limit`다.
- **기록 삭제(`history.clear`, H3, 2026-12-08):** 사용자가 명시적으로 보낼 때만 한다(휴대폰은 확인 단어 "지우기"를 입력받은 뒤). 저장된 방이고 프로세스가 실행 중이 아닐 때만(`ended`·`interrupted`·`failed`: 대기 중인 승인·입력이 없으므로 카드가 사라져 답할 수 없게 되는 일이 없다) 받는다. 검사 순서: 프레임 한도, 중복 키·envelope/payload `roomId`(`proto.invalid`), 기기 `room.write`, 방이 있고 저장됐으며 ACL `connect`(아니면 모두 `perm.denied`), 실행 중이면 `command.illegal_state`. 삭제는 AI 방 sequencer의 한 단계로, 큐 순서대로 처리된다(리뷰 B2·B3, 2026-12-08): sequencer가 그 순간 방이 아직 저장돼 있고 실행 중이 아닌지 **다시** 본다(요청 검사 뒤 시작된 방은 `command.illegal_state`, 그보다 늦게 시작된 방의 이벤트는 삭제 뒤에 커밋되므로 남는다). 그 방의 모든 이벤트 삭제(`clear_room_with`: 방별 floor가 다음 seq로 올라가므로 그보다 오래된 hwm의 기기는 그 방을 snapshot으로 받는다)와 영속 `room.history_cleared{roomId}`·**그때의** `room.state`(재시작 뒤 generation이 이어지도록) 저장은 `history.db`의 **한 트랜잭션**이다: 둘 다 되거나 아무것도 안 된다(중간에 죽거나 실패해도 이벤트 0개에 generation이 처음부터 다시 세어지는 방은 생기지 않는다). 커밋되면 모든 viewer에게 보낸다. 요청 기기에는 `history.clear.result{roomId}`. 실패하면 `history.unavailable`이고 아무것도 지워지지 않으며, 다른 쓰기 실패처럼 방 입력이 잠긴다(다음 쓰기가 되면 풀린다). 15초 안에 끝나지 않아도 답은 `history.unavailable`이지만 삭제는 계속되며, 나중에 성공하면 그때 `room.history_cleared`가 온다(휴대폰은 그것으로만 항목을 지운다). 아무것도 다시 보내거나 다시 실행하지 않는다. 휴대폰의 삭제는 감사 기록을 남기지 않는다(기록은 권한 판단에 쓰지 않는다). PC에서의 삭제는 H4 `historyClear`. SSD에서 완전 삭제는 보장하지 않는다(`secure_delete`).
- **휴대폰 초안·재시도(H6·H3):** 연결이 끊겼거나 입력이 잠겼으면 보내지 않고 입력창 글을 방별 초안으로 둔다(메모리, 화면을 닫았다 열어도 유지, 앱 잠금 때 지움). 초안은 어떤 경우에도 저절로 보내지 않는다. `failed` 메시지는 사용자가 누를 때만 그 글을 초안으로 되돌리고, `delivery_unknown`은 "이미 CLI에 들어가 실행됐을 수 있음" 확인 뒤에만 되돌린다(보내기는 다시 사용자가 누른다). 연결 끊김으로 답을 못 받은 메시지의 "같은 요청으로 상태 확인"은 같은 `clientRequestId`로 묻는 것이라 서버가 이미 받았으면 다시 쓰지 않는다.
- **휴대폰 캐시(H5, AI-D14):** 대화는 메모리에만 두고 디스크에 쓰지 않는다. 앱 잠금 때 본문·초안을 지우고 풀리면 최근 한 페이지를 다시 받는다. 방 메뉴 "이 기기에서 대화 지우기"는 그 방의 메모리 항목만 지운다(Bridge 기록은 남고 `history.page`로 다시 받는다).
- **재접속과 대기 카드(G5):** 대기 중인 `interaction.detected`는 replay·snapshot으로 다시 보인다. 연결이 끊긴 동안 `expiresAt`이 지난 카드는 휴대폰이 `만료`로 보이며(기기 시계 기준 추정) 답할 수 없다. 서버의 실제 끝 상태(`expired`·`stale`·`delivery_unknown`·`unconfirmed`)는 다시 연결한 뒤 기록으로 온다. `delivery_unknown`은 서버·휴대폰 어느 쪽도 다시 보내지 않는다.

### 11.4 동기화·replay (설계 §5.4, §6의 구체화)

- `hello`에 `{sequence, historyEpoch}`를 추가한다. `historyEpoch`는 `history.db` 생성 때의 랜덤 128비트이고, 되돌림이 감지되면 바뀐다.
- `sync.request{afterSequence, historyEpoch}`:
  1. 서버가 그 연결의 live 구독을 먼저 등록하고 watermark W(현재 seq)를 고정한다.
  2. epoch가 다르거나, `afterSequence`가 보존 범위(`oldestSeq`, 방별 `first_seq`) 밖이거나 현재 seq보다 크면 `sync.snapshot{rooms:[{room.state, 최근 메시지 50개}], sequence:W, historyEpoch}`를 보낸다.
  3. 그 밖에는 `afterSequence+1..W`를 **그 시점의 ACL `view`가 있는 방만** 순서대로, 프레임당 ≤ 200 KiB씩 보낸다.
  4. `sync.complete{sequence:W}`를 보낸다.
  5. 그 뒤 seq가 W보다 큰 live 이벤트를 보낸다.
- 클라이언트는 seq가 hwm 이하인 이벤트를 버리고, 빈 구간을 감지하면 `sync.request`를 다시 보낸다.
- `history.page{roomId, beforeSeq, limit ≤ 100}`는 오래된 기록 페이지를 돌려준다(`view` 필요). 답에도 `view` 없는 방은 포함되지 않는다.
- seq는 `history.db` 쓰기 worker의 **커밋이 끝난 뒤에** 연결에 보낸다. 커밋 실패 시 방 입력을 잠그고 `history.unavailable`을 보낸다. 서버 재시작을 거쳐도 seq는 단조 증가한다(`next = max(seq)+1`).
- 원격 출력(SSH·DB)은 여전히 replay 대상이 아니다(§10.1).

S7 구현 확정 사항(2026-12-07):
- `hello.sequence`는 그 연결의 live 큐를 등록한 **뒤에** 읽은 마지막 커밋 seq다. `historyEpoch`는 소문자 hex 32자이며 `history.db`를 열 수 없으면 `null`이다.
- W는 `sync.request`를 처리하는 순간의 마지막 커밋 seq다. `historyEpoch`가 없거나 다르면, `afterSequence > W`이면, 전역 floor(`afterSequence+1 < oldestSeq`) 밖이면 `view`가 있는 모든 저장된 방이 snapshot이다. 그 밖에는 방별 floor 밖인 방만 snapshot이고 나머지는 replay다. replay는 프레임(≤ 200 KiB, 4096행)마다 `view`를 다시 보고, 회수된 방은 즉시 뺀다. 봉인 검증에 실패한 행이 있는 방은 replay에서 빼고 끝에 snapshot(`history:"damaged"`)으로 대신한다(다른 방은 계속).
- `sync.snapshot`은 방마다 한 프레임이다: `{v, sequence:W, historyEpoch, gap:true, rooms:[{roomId, state(지금의 room.state), events:[{seq, type, timestamp, payload}](W 이하 최근 50개, ≤ 160 KiB, 넘치면 오래된 것부터 뺌), more, history:"ok"|"damaged"|"unavailable"}]}`. replay 이벤트는 live와 같은 형식에 원래 `sequence`·`timestamp`를 단다.
- `sync.complete{sequence:W, historyEpoch}`를 받은 연결은 그 뒤 live 이벤트 중 seq ≤ W(그리고 `toSequence` ≤ W인 `sync.gap`)를 보내지 않는다. replay·page가 끝날 때까지 그 연결의 live 이벤트는 큐에서 기다린다(넘치면 `sync.gap`).
- `history.page.result{v, roomId, events:[{seq, type, timestamp, payload}], more}`: 오래된 것부터, ≤ 200 KiB(넘치면 오래된 것부터 빼고 `more:true`). 읽은 뒤 `view`를 다시 본다. 오류: `perm.denied`(권한·없는 방), `proto.invalid`(envelope `roomId` 불일치·limit 범위 밖), `history.damaged`, `history.unavailable`, `rate.limited`.
- **읽기 부하(S4b L4):** 읽기 전용 연결은 두지 않는다(history는 exclusive locking이라 두 번째 연결을 열 수 없다). 대신 replay와 `history.page`가 Bridge 전체 4개 슬롯을 나눠 쓰고, 2초 안에 슬롯을 못 얻으면 `rate.limited`다. 한 페이지 100개·200 KiB, replay 프레임 200 KiB·4096행이 한 번의 읽기 상한이다.

S7 리뷰 반영(2026-12-07):
- **권한:** `sync.request`는 기기 권한 `room.read`가 필요하다(없으면 `perm.denied`). 기기별 프레임 한도(`rate.limited`)와 중복 키 검사(`proto.invalid`)를 거친다. AI 방 live 이벤트도 ACL `view`와 기기 `room.read`가 모두 있는 기기에만 보낸다(`room.list`와 같은 기준).
- **읽기 시간 상한:** replay·page의 읽기 한 번은 15초, replay 전체는 60초다. 넘으면 `error{code:"history.unavailable"}`로 끝나고 슬롯을 돌려준다(`sync.complete`는 오지 않으며 클라이언트는 나중에 다시 요청한다).
- **커밋 지연:** 커밋이 20초 안에 끝나지 않으면 결과를 모르는 것으로 보고 그 배치의 방 입력을 잠그며(대기 입력은 `failed{history_unavailable}`, CLI에는 쓰지 않음) 커밋은 계속 기다린다. 그동안 다음 배치는 시작하지 않는다(seq 순서). 늦게 성공하면 커밋된 이벤트를 순서대로 보내고, 늦게 실패하면 아무것도 보내지 않는다. 120초가 지나도 끝나지 않으면 sequencer는 **unavailable**: 모든 AI 방 입력이 잠기고 그 뒤 영속 이벤트는 기록·전송되지 않는다(늦은 커밋이 끝나면 다시 기록한다).
- **잠금 해제:** sequencer가 잠근 방(쓰기 실패·지연·unavailable)은 그 뒤 쓰기가 성공하면(일반 커밋, 또는 잠긴 방이 있을 때 10초마다 하는 저장 없는 probe 커밋) 재시작 없이 풀리고, 그 방 viewer는 `room.state`(`sequence:null`)를 받는다. 재시작 때 방 기록을 읽지 못한 방은 그 방을 다시 시작할 때까지 잠긴다.
- **`historyUnavailable`:** `room.state`·`room.list`·snapshot의 `state`에 `historyUnavailable: bool`(지금 기록 문제로 입력이 잠겼는가)을 단다. `sync.complete`에는 `historyUnavailable: [roomId]`가 붙는다. seq 없는 `history.unavailable`을 큐가 가득 차 못 받은 연결에는 `sync.gap` 뒤에 그것을 다시 보낸다.
- **재시작 때 기록을 못 읽은 방:** `interrupted`로 복원하되 generation은 기록에 있을 수 없는 값(마지막 seq + 1)으로 정하고, 그 방 snapshot은 `history:"damaged"`다(그 방의 끝나지 않은 입력을 알 수 없음).
- **클라이언트 규칙:** hwm(재개 지점, 중복 판단)은 `sync.complete.sequence`로만 갱신한다. live 이벤트의 seq는 연결마다 연속이 아니다(다른 방·`view` 없는 방의 seq가 빠진다). 그래서 빈 구간은 seq 차이로 추정하지 말고 `sync.gap`으로만 판단하며, `sync.gap`을 받으면 `min(hwm, fromSequence-1)`부터 `sync.request`를 보낸다. `hello.sequence`는 그 순간의 마지막 커밋 seq일 뿐 그 연결이 그것까지 받았다는 뜻이 아니다.
- **삭제된 방:** `room.deleted`는 영속 이벤트가 아니다(S7 범위 밖). 오프라인이던 기기는 `room.list`에서 방이 사라진 것으로 삭제를 안다. 실행 중에 지워진 방의 기록 삭제가 실패하면 30초마다 다시 지운다. 다음 시작 때의 처리는 아래 S8 "고아 기록"을 따른다(바로 지우지 않는다).

S8 현재(`bridge-pty/src/{assemble,detect}.rs`, `rooms/ai/output.rs`, 2026-12-07):
- **출력 조립:** 가상 화면에서 응답 블록을 만든다. line 모드에서 scrollback으로 밀려난 줄과, 커서 위에서 700 ms 동안 바뀌지 않은 줄을 "확정"해 열린 블록에 붙이고 그때마다 `message.delta`를 보낸다. 블록은 프롬프트가 돌아올 때(커서 행이 `>`·`$`·`#`·`❯`·`›`·`»`로 끝남), 1.5초 조용할 때, 사용자 입력이 CLI에 넘어갈 때(`message.user` 직전), 크기 변경 직전, 프로세스 종료 때 `message.output`으로 닫힌다. 32 KiB를 넘으면 줄 끝에서 다음 블록으로 넘긴다(버리지 않음). 감싸진(wrap) 행은 한 줄로 잇고, 스피너 행(점자·`✻` 등으로 시작)과 진행 막대 행(막대 문자 10개 이상 + `%`나 `n/m`), 프롬프트만 있는 행은 넣지 않으며, 빈 줄은 연속 하나까지다. 보낸 텍스트의 echo는 입력을 쓸 때의 커서 행에서 시작하는 줄(10초·4줄 안)일 때만 뺀다: 입력이 3자 이하면 그 줄이 프롬프트 문자·공백 뒤에 입력만 있을 때만, 더 길면 입력 앞부분이 32자 이하이고 공백·프롬프트 문자로 끝날 때만이다(`Choose option 1`처럼 입력으로 끝나는 보통 줄은 남는다). secret의 echo는 아래처럼 가린다. line 모드에서 alternate screen으로 넘어가면 그때 화면의 줄을 먼저 확정해 블록에 넣는다(잃지 않음).
- **screen 모드:** alternate screen이거나 커서 행이 아닌 행이 1초에 4번 넘게 다시 그려지면 메시지를 만들지 않고 `screen.snapshot`만 보낸다. 빠져나갈 때(alternate screen 해제, 또는 3초 동안 다시 그림 없음) 마지막 화면을 `message.output{screen:true, confidence:"low"}` 하나로 남긴다.
- **안전한 텍스트만:** 모든 제어열·OSC(8·52·제목)·bidi 제어는 변환기에서 사라진다. CLI 출력은 데이터이며 다른 이벤트로 승격하지 않는다.
- **secret 가림(위치 기반, 최선 노력):** secret을 쓰면 "가림 기간"이 시작된다. 기간은 secret 쓰기가 끝나고 2초가 지났고 그 뒤 **Enter가 든 입력**(다른 메시지·`enter` 키·`\r`이 든 응답)이 있었을 때, 또는 Enter 없이 쓰기 끝에서 10초가 지났을 때 끝난다(방의 시계). 큐에서 바로 이어 쓰인 다음 메시지는 2초 전에는 기간을 끝내지 않는다. 기간 중에 새로 나타나거나 바뀐 행(화면에서 밀려난 행 포함)에는 위치(화면 행·scrollback 위치)로 표시가 붙고, 기간이 끝난 뒤에도 그 행은 내용이 바뀌거나(다른 텍스트로 덮이거나 지워짐) 화면을 떠나거나 60초가 지날 때까지 가린다(`────`·`> `·`Done.` 같은 보통 행이 영원히 빈 줄로 남지 않게). 같은 내용이 위아래로 움직이면 표시도 따라간다. 크기 변경, alternate screen에서 돌아올 때 밀려난 행, 표시가 256개를 넘을 때는 그 시점의 비어 있지 않은 모든 행을 가린다(fail-closed). 가린 행은 블록·delta·마지막 화면 카드·감지 excerpt에서 빈 줄이 되고 블록은 `masked:true`, snapshot 행은 텍스트 없이 `masked:true`다. 기간 중에는 프롬프트를 감지하지 않고, 기간 뒤에도 감지 영역에 가린 행이 있으면 감지하지 않는다. **한계:** 기간 전부터 바뀌지 않고 화면에 있던 행, 바뀌지 않고 60초 넘게 남은 echo, 기간 밖에서 CLI가 다시 그린 secret은 가리지 않는다. `history.db`에는 위 이벤트만 저장되므로 같은 범위를 따른다.
- **방별 출력 상한:** 방마다 `message.output`을 초당 64 KiB(한 번에 512 KiB)·초당 8개(한 번에 32개)까지 저장한다. 넘는 블록은 저장·전송하지 않고 `stream.gap{roomId, generation, reason:"output_limit", droppedBytes}`(비영속)로 알리며, 다음에 저장되는 블록은 `truncated:true`다. `messageIds`(최대 64개)는 버려진 블록의 ID다(그 블록의 delta를 받았을 수 있음). 클라이언트는 그 ID의 delta 텍스트를 버린다. 방 채널이 가득 차 보내지 못한 gap은 250 ms 뒤 다시 보낸다. 한 번에 scrollback보다 많이 밀려 읽지 못한 행이 있을 때도 그 블록은 `truncated:true`다.
- **`message.delta`:** 비영속(`sequence:null`), 버려질 수 있다. `{v, roomId, generation, messageId, text, replaceFrom}`: 클라이언트는 그 `messageId`의 텍스트를 `replaceFrom`(문자 수, UTF-16이 아닌 Unicode scalar 개수) 위치부터 `text`로 바꾼다. 방 채널이 가득 차 버려진 delta는 다음 delta가 그 위치부터 다시 보낸다. 같은 `messageId`의 `message.output`이 최종본이다. 클라이언트는 방마다 열린 delta 블록을 하나만 두고, 다른 `messageId`의 delta나 `message.output`, 그 ID가 든 `stream.gap`, `session.ended`를 받으면 최종본이 없는 delta 텍스트를 버린다. delta는 replay되지 않으므로 다시 연결하면 `message.output`만 보인다.
- **`message.output`:** 영속. `{v, roomId, generation, messageId, origin:"cli", format:"plain", text(≤ 32 KiB), confidence:"normal"|"low", truncated, masked, screen}`.
- **프롬프트 후보(감지만):** 프로필 `detectors:"basic"`이고 방이 `active`일 때 출력이 500 ms 조용하면 화면의 마지막 12줄(마지막 비어 있지 않은 행까지)을 본다. `[y/N]`·`(y/n)`류가 커서 행이나 그 위 2행 안의 줄 끝에 있으면 `yes_no`, `Press Enter`류 고정 문구가 커서 행이나 바로 위 행의 60자 이하 줄에 있으면 `press_enter`, 1부터 연속 번호 2~8개 목록에 선택 커서(`❯`·`>`·`›`·`▸`·`→`)가 정확히 하나면 `menu`다. 번호 없는 커서 메뉴(예: Claude Code의 폴더 신뢰 질문 `❯ No, exit` / `  Yes, I trust this folder`)도 `menu`다: 연속 2~8행, 선택 행은 `[공백]선택커서 공백 라벨`, 나머지 행은 그 라벨 열까지 정확히 들여 쓴 라벨이며, 선택지 ID는 위에서부터 `1`~`8`이다. 같은 "화면의 끝" 규칙에 더해 커서는 선택 행 아래(마지막 비어 있지 않은 행 바로 아래까지)이거나 선택 행의 라벨 왼쪽이어야 한다(입력 줄의 커서는 글자 안이나 뒤에 있으므로 입력 줄 + 안내 줄은 메뉴가 아니다). 가려진 행이 있으면 감지하지 않는다. `rawExcerpt`는 질문 행(메뉴면 제목 행과 항목)을 항상 담고, 1 KiB를 넘으면 위쪽의 다른 행부터 빼고 그래도 넘으면 행마다 같은 몫으로 앞을 줄여 끝(`…`로 시작)을 남긴다. `title`은 질문 행에서 160자 이하로 만든다. 출력 텍스트·excerpt·title·라벨에서는 보이지 않는 형식 문자(zero-width·bidi·BOM·tag 문자 등, 방 이름 규칙과 같은 집합)를 지운다. 방마다 1분에 12개까지 알리고, 넘는 후보는 알리지 않고(stale도 없음) `stream.gap{reason:"interaction_limit", droppedCount}`(비영속)로 센다. `interaction.detected`(영속) `{v, roomId, requestId, sessionId(모르면 null), generation, source:"pty_detected", verificationLevel:"detected", kind:"yes_no"|"press_enter"|"menu", title, rawExcerpt(≤ 1 KiB), options:[{id,label}], screenDigest:"sha256:<hex>"}`. `screenDigest`는 영역의 행과 그때까지 쓴 입력 수로 만든다. 같은 영역(같은 digest)은 다시 알리지 않는다. 영역이 화면에서 사라지거나 바뀌면 조용해지기를 기다리지 않고 바로(스피너가 계속 돌아도), 그 방에 입력이 쓰이면 그 입력으로, 프로세스가 끝나면 `interaction.resolved{v, roomId, requestId, state:"stale"}`(영속, `deviceId` 없음)다. 입력 뒤 같은 질문이 다시 보이면 새 `requestId`다. 감지 자체는 아무 입력도 만들지 않는다. 답은 §11.5(S9).
- **크기 변경:** `room.resize`는 열린 블록을 닫고 PTY 크기를 바꾼 뒤, 성공하면 변환기도 같은 크기로 바꾼다(bracketed paste·application cursor 모드와 화면 내용 유지). 다음 snapshot은 전체 행이다.
- **고아 기록(안전 우선):** 시작할 때 store의 방 목록을 **모두** 읽었고(읽지 못한 레코드가 하나도 없음) 어떤 레코드(종류 무관, 읽지 못한 것 포함)도 그 방을 가리키지 않으며 지금 쓰이지 않는 방의 기록만 "의심"으로 표시한다. 24시간이 지난 뒤에도 같은 조건이면 감사 `historyOrphanCleared room=<id>`(경로·내용 없음)를 먼저 쓰고, 그것이 저장된 경우에만 기록을 지운다. 표시는 메모리에만 있으므로 재시작하면 다시 24시간을 기다린다. 레코드 하나라도 읽지 못했으면 그 실행에서는 아무 기록도 고아로 보지 않는다.

### 11.5 승인 왕복과 `ai.approve` (설계 §6.3, S9 구현)

구현: `bridge-security/src/approval.rs`(엔진), `rooms/ai/{actor,output}.rs`(바이트 매핑·쓰기 직전 확인·결과 관찰), `rooms/live/ai_rooms/{approve,seq}.rs`(검사·서명·영속).

**`verificationLevel:"detected"`의 뜻:** Bridge가 PTY 화면에서 질문처럼 보이는 것을 찾았다는 뜻일 뿐이다. **CLI 안에서 실제로 그 질문을 하고 있는지, 답이 무엇을 승인하는지는 확인되지 않았다.** 클라이언트는 이 문구를 화면에 보여야 한다.

- **`interaction.detected`(S9 형식):** `{v, roomId, requestId, sessionId, generation, source:"pty_detected", verificationLevel:"detected", kind, title, rawExcerpt, options:[{id,label}], screenDigest, actionDigest?, expiresAt?, signOptions?}`. `options`는 **서버가 바이트를 정할 수 있는 선택지만** 담는다. 비어 있으면(아래 매핑에서 확신이 없을 때) 답할 수 없는 후보이고 `actionDigest`·`expiresAt`·`signOptions`가 없으며 클라이언트는 텍스트 입력(`interaction.input{text}`)만 제공한다. `actionDigest`는 §4와 같은 정규 JSON(`roomId, sessionId, generation, source, title, rawExcerpt, options`)의 `sha256:`, `expiresAt`은 RFC 3339(프로필 `interactionTtlSec`, 기본 300초), `signOptions`는 서명이 필요한 선택지 ID 목록이다.
- **선택지 → 바이트(서버만 정한다, 보수적):** `yes_no`: 커서가 질문 행에서 질문 바로 뒤에 있을 때만(셀 너비로 비교, 한글·전각은 2칸) `yes`=`y`+Enter, `no`=`n`+Enter(그 밖에는 선택지 없음, 쓰는 방법은 아래 "2단계 쓰기"). `press_enter`: `enter`=`\r`. `menu`: 항목 번호 한 자(`1`~`8`)만, Enter 없음(번호를 받지 않는 메뉴는 `unconfirmed`로 끝나며, 남는 Enter가 다음 질문에 들어가지 않는다). 번호 없는 커서 메뉴: 지금 선택된 항목은 Enter(`\r`)만, 다른 항목은 그쪽 화살표(`ESC [ A`/`ESC [ B`, 애플리케이션 커서 모드면 `ESC O A`/`ESC O B`)를 사이 칸 수만큼 + Enter이며 2단계로 쓴다: ① 화살표만 쓰고 ② `yes_no`와 같은 시점에 화면을 봐서 같은 영역에 같은 항목들이 같은 자리에 있고 선택 커서가 고른 항목에 있을 때만 ③ Enter를 쓴다(아니면 Enter 없이 `sent`, 결과는 `handled`/`unconfirmed`). 답 하나의 바이트는 32바이트 이하다. 클라이언트는 바이트를 보내지 않는다.
- **메뉴 조건(S9 리뷰):** 메뉴는 화면의 끝일 때만 후보다. 마지막 항목 뒤에는 최대 3행(빈 행 또는 `Enter`·`Esc`·`↑`/`↓`·`Tab`·`Ctrl`·`select`·`confirm`·`cancel`·`navigate`·`선택`·`취소`·`확인`이 든 80자 이하 키 안내 행)만 올 수 있고, 커서는 선택 항목(`❯` 등) 행부터 마지막 비어 있지 않은 행의 바로 아래 행까지 안에 있어야 한다. 그렇지 않으면(지난 출력에 남은 목록, 그 뒤에 다른 출력·셸 프롬프트) 메뉴가 아니며, 그 아래의 `yes_no`·`press_enter` 규칙만 본다.
- **2단계 쓰기(`yes_no`, S9 리뷰):** 같은 응답 항목 하나를 두 번에 쓴다. ① 글자(`y`/`n`)만 쓴다. ② 쓰기가 끝난 뒤 방 시계로 250 ms 이상, 그리고 그 사이 마지막 출력에서 100 ms 이상 지나면(출력이 전혀 없으면 1초에) 화면을 본다. 질문 영역이 그때와 같고(다른 행 그대로) 커서 행만 커서가 있던 자리에 그 글자가 더해졌으며(입력 에코) 커서가 바로 그 뒤에 있을 때만(줄을 Enter까지 읽는 CLI) ③ Enter(`\r`)를 쓴다. 그 밖에는(질문이 사라짐·새 질문이 뜸·커서가 다른 행·에코 없음: 키 하나로 받는 raw CLI) Enter를 쓰지 않고 끝낸다. ②~③ 사이에 다른 항목은 쓰지 않으며, Enter를 쓰기 직전 방 잠금 안에서 입력 잠금(긴급 차단·기록 불가·막힌 쓰기·종료)이 없고 답한 기기가 폐기되지 않았으며 lease를 아직 갖고 있을 때만 쓴다(아니면 Enter 없이 끝). 결과: `consumed`는 한 번, `sent`는 ③의 쓰기가 끝났을 때 또는 Enter 없이 끝낼 때(글자는 쓰였음) 한 번이다. ①이나 ③의 쓰기가 5초를 넘거나 실패하면 `delivery_unknown`이며 어느 쪽도 다시 쓰지 않는다. 관찰 중 프로세스가 끝나면 `sent`(Enter 없음) 뒤 `handled`/`unconfirmed`다. `handled`/`unconfirmed`는 글자를 쓰기 전 영역과 비교한다(에코도 변화로 친다, 표시용).
- **shell 방(S9 리뷰):** 프로필 `class:"shell"`인 방은 프롬프트 후보를 아예 찾지 않는다(`detectors` 값과 무관). 셸에서는 명령이 출력한 `(y/n)`·번호 목록이 무엇이든 될 수 있고, 서명 없는 `no`가 셸에 `n`+Enter를 쓰게 되기 때문이다. 그래서 shell 방에는 `interaction.detected`가 없고, 어떤 `optionId` 답도 `approval.not_found`다. 사용자는 `message.send`/`message.key`로 직접 입력한다. (서버 쪽에서도 shell 방의 감지 결과로는 요청을 만들지 않는다.)
- **허용/거절:** `no`만 거절이고 나머지(메뉴의 "No, …" 항목 포함)는 허용으로 본다. 허용은 프로필 `signAllow:true`(기본)이면 `ai.approve` 서명이 필요하다. 거절은 서명 없이 받는다. `signAllow:false`는 PC에서만 바꿀 수 있는 예외로, 허용도 `room.approve`·ACL `exec`·lease와 아래 모든 검사만으로 받는다. SSH·DB 방에도 같은 이름의 설정은 없고, 서명 없이 실행되는 것은 PC에서 정한 `auto_readonly` 명령뿐이다. 같은 종류(PC 소유자가 정한 서명 면제)이며 그 밖의 서버 검사는 그대로다.
- **답:** `approval.response{requestId, selectedOptionId, actionDigest, deviceId?}` 또는 `interaction.input{roomId, interactionId, optionId}`(`actionDigest` 없이, 저장된 정의로 검사; 다른 방의 요청이면 `approval.not_found`). 
- **검사 순서(앞에서 실패하면 뒤는 보지 않는다):**

| # | 검사 | 실패 | 위치 |
|---|---|---|---|
| 0 | 기기 프레임 한도, 중복 키, `deviceId` 주장 = TLS principal | `rate.limited` / `proto.invalid` | `approve.rs` (`interaction.input`은 `ai_rooms.rs` 공통 + `room.write`·ACL `exec`) |
| 1 | 요청이 있다 | `approval.not_found` | `approve.rs` |
| 2 | 기기 권한 `room.approve`와 `room.write`(허용·거절 모두, `approval.response`·`interaction.input{optionId}`·`approval.sign` 모두 같다. 답은 CLI에 쓰기 때문) | `perm.denied` | `approve.rs` (`interaction.input`은 `room.write`를 0에서 먼저 봄; `room.approve`는 엔진에서 다시) |
| 3 | 방 ACL `exec` | `perm.denied` | `approve.rs` |
| 4 | 긴급 차단 / 입력 잠금(active 아님·막힘·기록 불가) / 폐기된 기기 | `emergency.locked` / `room.input_locked` / `perm.denied` | `AiRoomHandle::answer`(방 잠금 안) |
| 5 | lease: 다른 기기가 가지면 거부, 비었으면 얻는다 | `lease.not_held` | 같음 |
| 6 | 큐에 자리 | `room.busy` | 같음 |
| 7 | 상태가 `pending` | `approval.already_consumed` / `approval.stale` / `approval.expired` | `ApprovalEngine::answer` |
| 8 | 지금 `sessionId`·`generation`이 요청의 것 | `approval.stale` | 같음 |
| 9 | 만료 전 | `approval.expired` | 같음 |
| 10 | 선택지가 서버가 낸 것 | `approval.invalid_option` | 같음 |
| 11 | `actionDigest` 일치 | `approval.digest_mismatch` | 같음 |
| 12 | 지금 보이는 프롬프트가 이 요청이고 영역 digest가 같다 | `approval.stale` | 같음 |
| 13 | (허용+`signAllow`) 그 기기가 이 요청에 서명 무효 5회로 막히지 않았다 → 승인 키 등록 → `approval.challenge{kind:"ai.approve"}` 응답. `approval.sign`에서 자기 기기의 challenge, 권한(2), 서명·키·binding(지금의 방 상태)·1회 사용 확인 뒤 1~12를 다시 | `rate.limited`(막힌 기기), `approval.key_not_enrolled`, `approval.signature_invalid`, `approval.expired`, `approval.not_found`(남의 challenge·이미 쓴 challenge), `approval.stale` | `approve.rs` + `ChallengeBook` |
| 14 | CAS `pending→consumed`, 서버 바이트를 큐에 | `approval.already_consumed` | 엔진 + 방 잠금 안 |
| 15 | `interaction.resolved{consumed}`가 커밋된 뒤, 쓰기 직전 그 프롬프트가 아직 보이는 것인지(그 사이 다른 입력·화면 변화 없음) | 쓰지 않고 `stale` | actor `dispatch` |
| 16 | (`yes_no`) 글자를 쓴 뒤 Enter 직전: 위 "2단계 쓰기"의 화면 조건과 입력 잠금·폐기·lease | Enter를 쓰지 않고 `sent`(글자만) | actor `confirm_step` |

- 거절된 답은 요청 상태를 바꾸지 않는다. `stale`·`expired`는 actor의 프롬프트 종료와 만료 ticker만 정하며 한 번만 알린다. 같은 요청에 두 번째 답(같은 기기·다른 기기·다른 선택지, 쓰기가 진행 중이거나 Enter를 기다리는 동안 포함)은 `approval.already_consumed`이고 두 번 쓰이지 않는다.
- **서명 실패 횟수(S9 리뷰):** 서명 자체가 검증되지 않은 경우(`approval.signature_invalid`)만 센다. 만료(`approval.expired`), 키 미등록, 권한 오류, binding 변화(`approval.stale`)는 세지 않는다. **기기별·요청별**로 세며, 한 기기가 한 요청에 5번 무효 서명을 내면 그 기기의 그 요청 challenge가 모두 버려지고 그 기기는 그 요청에 새 challenge를 받지 못한다(허용 답이 `rate.limited`; 거절 `no`는 그대로 받는다). 요청은 닫히지 않고 다른 기기에는 그대로 열려 있다(한 기기가 남의 요청을 닫지 못한다). 남의 기기 challenge에 대한 시도는 세지 않고(`approval.not_found`, challenge는 남음) 상대 challenge를 태우지 않는다. (S9의 `stale{reason:"signature_refused"}`로 요청을 닫는 동작은 없어졌다.)
- **이미 쓴 challenge:** 성공한(또는 한 번 시도한) `ai.approve` challenge를 다시 보내면 `approval.not_found`다(AI 방은 challenge→선택지 표에서 그 항목을 지우므로 tombstone 없이도 그렇다; SSH·DB 방의 `approval.already_consumed`와 다름).
- **상태(`interaction.resolved.state`):**

| 상태 | 언제 | 다음 |
|---|---|---|
| (`interaction.detected`) `pending` | 감지·알림 | consumed / stale / expired |
| `consumed` (`deviceId`, `optionId`) | 검사 통과, 바이트가 큐에 | sent / delivery_unknown / stale |
| `sent` | 쓰기 완료(`yes_no`는 2단계 쓰기가 끝났을 때: Enter까지 썼거나 Enter 없이 끝냄) | handled / unconfirmed |
| `handled` | 쓴 뒤 5초 안에 감지 영역이 바뀜(표시용, 보안 판단에 쓰지 않음) | 끝 |
| `unconfirmed` | 5초 안에 바뀌지 않음, 관찰 중 프로세스 종료·재시작, 또는 관찰 중 다음 답이 쓰여 관찰이 끝남(S9 리뷰) | 끝 |
| `delivery_unknown` | 쓰기(2단계면 어느 쪽이든) 5초 초과·실패, 재시작 때 `consumed`가 마지막. 다시 보내지 않는다 | 끝 |
| `stale` (`reason?`) | 영역 변화·사라짐, 다른 입력, 프로세스 종료·generation 변경, 긴급 차단, 재시작(`bridge_restart`), 소비 뒤 쓰기 전에 무효(`reason`: `stale`·`exited`·`emergency`·`lease_lost`·`input_blocked`·`history_unavailable`) | 끝 |
| `expired` | `expiresAt` 지남 | 끝 |

- 엔진은 `pending`이 아닌 요청(끝 상태뿐 아니라 다음 상태가 오지 않은 `consumed`·`sent`도)을 `expiresAt` + 10분 뒤 메모리에서 잊는다. 그 뒤 그 ID의 답은 `approval.not_found`이고 늦게 온 상태는 아무것도 바꾸지 않는다.

- **challenge kind `ai.approve`** (§10.3 approve-v1에 추가, 형식 변경 없음): `target`=실행 프로필 이름, `profileId`·`profileDigest`=실행 프로필, `cwd`=방의 작업 폴더(정규화 경로), `text`=`rawExcerpt`, `requestId`=요청 ID, `keyId`·`hostKey`=`""`(와이어에서는 필드 없음), `roomId`·`sessionId`·`generation`=지금 방. 필요한 방 권한은 `exec`. 언어 간 벡터: [security/approve-v1-vectors.json](security/approve-v1-vectors.json)(기존 kind 4개는 비트 단위로 그대로).
- **서명의 범위(한계, 유지):** 서명은 **요청 전체(`target`·`cwd`·`profileDigest`·`rawExcerpt`·`requestId`·세션)**에 대한 것이고 **선택한 옵션은 서명 입력에 없다.** 같은 기기가 두 선택지의 challenge를 받아 하나씩 서명해도 첫 서명은 그 challenge의 선택지만 소비하고 둘째는 `approval.already_consumed`다(시험으로 확인). 옵션은 서버 상태(challengeId → 선택지)로 묶는다: `approval.sign`은 그 challenge를 받을 때 고른 선택지만 소비하며, 다른 선택지의 challenge는 앞의 것이 소비된 뒤 `approval.already_consumed`다. 서버가 장악되면 같은 요청의 다른 허용 선택지로 바꿀 수 있다는 뜻이며, 이는 서버를 믿는 범위 안이다.
- **재시작:** 엔진은 메모리에만 있다. 재시작 때 끝 상태가 없는 프롬프트는 `detected`만 있으면 `stale`, `consumed`가 마지막이면 `delivery_unknown`, `sent`가 마지막이면 `unconfirmed`(모두 `reason:"bridge_restart"`)로 영속한다.
- 자동 승인은 없다. CLI가 "이미 승인했다"고 출력해도 출력일 뿐이며 상태를 바꾸는 것은 Bridge 엔진뿐이다. 후보 감지는 입력을 만들지 않고, 검사를 통과한 답만 바이트를 큐에 넣는다. secret 가림 기간 중에는 후보를 감지하지 않는다.
- **Bridge는 CLI가 승인 없이 하는 일을 막을 수 없다.** 감지·답은 CLI가 묻는 경우의 편의일 뿐 격리가 아니다(THREAT_MODEL T15b).

### 11.6 오류 코드 (추가)

S9: `approval.not_found`, `approval.expired`, `approval.stale`, `approval.already_consumed`, `approval.invalid_option`, `approval.digest_mismatch`, `approval.signature_invalid`, `approval.key_not_enrolled`(§11.5 검사 순서 표). `command.illegal_state`(`history.clear`를 실행 중인 방에, 단계와 맞지 않는 명령), `profile.reapproval_required`(프로필이 `needs_reapproval`), `profile.*`(`not_found`, `disabled` 등 §10.6과 같은 계열), `exec.identity`(실행 파일·이미지 불일치), `exec.cwd`(작업 폴더 확인 실패), `exec.spawn_failed{osCode}`, `exec.exited_early{exitCode}`, `room.ready_timeout`(60초), `room.limit`, `room.busy`(입력 큐 가득), `lease.not_held{holder}`, `history.unavailable`, `history.damaged`(`history.page`가 봉인 검증에 실패한 행을 만남), `rate.limited`, `emergency.locked`, `perm.denied`, `proto.invalid`, `store.*`. `room.create.failed`의 `stage`는 `draft`·`validating`·`starting`·`identity`·`awaiting_ready`·`active` 중 하나다.

## 12. AI 단체방 (G7 daemon 구현, 2026-12-08)

Status: **daemon 구현(G7, 2026-12-08), 컴파일·테스트 전.** 휴대폰(G9)은 이 절의 형식으로 구현했다. 기준 문서는 [design/ai-talk-group.md](design/ai-talk-group.md)이며 아래 §번호는 그 문서의 절을 뜻한다. 옛 데이터·옛 앱은 무시한다(마이그레이션·호환 없음, store schema 5 직접 수정). 구조는 §11(AI CLI 방)을 그대로 재사용하며 이 절은 차이만 적는다. 이 절의 모든 payload는 `"v":1`, `deny_unknown_fields`, 중복 키 거부, `(deviceId, clientRequestId)` 중복 제거가 §11과 같다.

### 12.1 공통

- `hello.capabilities`에 `ai.group.v1`을 추가한다(`ai.v1` 필요). 없는 Bridge에는 아래 명령이 `proto.not_implemented`다.
- 방 종류 `ai_group`(Bridge당 최대 1개, 두 번째는 `group.exists`)과 숨은 lane(`kind="ai"`, `groupId`). lane은 `room.list`·`sync.snapshot`의 방 목록에 나오지 않는다. 휴대폰 명령은 단체방 `roomId`와 `agentId`·`project`(이름)만 쓰며 경로·`laneId`를 보내지 않는다.
- **권한:** 단체방 ACL은 단체방 기록에서 매번 읽는다. lane 이벤트·replay·`history.page`의 접근도 단체방 ACL로 판단하고 lane에 ACL을 복사하지 않는다(T70).
- root 폴더 경로·프로젝트 경로·실행 파일 경로는 휴대폰에 **절대 보내지 않는다**(§11.2의 "절대 보내지 않는 것"과 같음). 프로젝트는 이름만.
- 단체방 `room.state`·`room.list` 항목: `{v, roomId, kind:"ai_group", name, emergency?, historyUnavailable?}`. 참가자는 `participant.state`로만 알린다.
- **순번:** 단체방·lane 이벤트는 §11과 같은 순번 공간·`historyEpoch`를 쓴다.
- **lane:** 이벤트 봉투와 payload의 `roomId`는 lane id다. lane은 휴대폰 방 수에 세지 않고 휴대폰이 지울 수 없다(단체방을 지우면 lane도 지워짐). 휴대폰이 lane id로 `message.send`·`room.start`·`room.stop`을 보내면 `perm.denied`. lane id로 보내는 `interaction.input`·`message.key`·`room.ready`·`ai.approve`·`approval.response`는 §11 검사 그대로이며 ACL은 단체방 것이다.
- **snapshot (`sync.snapshot`, §11과 같은 gap 규칙):** lane은 따로 항목이 없고 단체방 항목 하나가 대신한다. 항목 = `{roomId, state:<단체방 room.state>, events:[…], more, history:"ok"|"damaged"|"unavailable"}`. `events`는 단체방+lane 기록의 최신 50개를 합친 것(**오름차순**, 최대 50, `w` 이하, 200 KiB 프레임 안에서 오래된 것부터 버림), `more`는 50개가 찼거나 잘렸을 때 true. 단체방 항목 바로 앞에 각 lane의 현재 `room.state`(`groupId`·`agentId`·`project?` 포함, 순번 없음)를 보내, lane의 `room.state`가 그 lane의 `interaction.detected`보다 먼저 온다. `sync.complete` 뒤에는 `participant.state` 전원과, 아직 답하지 않은 lane 승인 카드(`interaction.detected`, lane `roomId`, 순번 없음 — 휴대폰은 lane 카드를 기록에서 복원하지 않음, `requestId`로 한 장만 유지)를 다시 보낸다.
- **`history.page` (단체방 id):** 요청 `{roomId:<group>, beforeSeq?:≥1, limit:1..50}`(50 초과는 50으로). 답 `history.page.result{v, roomId:<group>, events:[…], hasMore}` — `events`는 단체방+lane 기록을 합쳐 **내림차순**(새것부터, `beforeSeq` 미만, 최대 50). 프레임 한도(200 KiB)로 잘리면 그 페이지의 가장 오래된 것부터 빠지고 `hasMore:true`. 다른 최상위 필드는 없다(§11 답은 `more`, 단체방 답은 `hasMore`로 구분). 권한·속도 제한은 §11 `history.page`와 같고 ACL은 단체방 것, 읽은 뒤 `view`를 다시 확인한다.
- **기록 이벤트 하나:** `{seq, type, timestamp, payload}`(§11). payload는 실시간과 같은 단체방 형식이다.

### 12.2 클라이언트 → 서버

권한은 `기기 권한 / 단체방 ACL`.

| type | payload | 권한 |
|---|---|---|
| `group.create` | `{name}`. 답 `room.state(ai_group)`(요청 id 반향). 이미 있으면 `group.exists` | `room.create` / — |
| `group.invite` | `{roomId, profileId}`. 프로필은 `approved`·`handle`·`cwdPolicy=root`, 참가자 최대 6. 답 `room.state(ai_group)` | `room.write` / `manage` |
| `group.remove` | `{roomId, agentId}`. 그 에이전트의 lane을 먼저 끝냄. 답 `room.state(ai_group)`, 그 뒤 그 에이전트의 `participant.state`는 없음 | `room.write` / `manage` |
| `participant.start` | `{roomId, agentId, project?}`. root 재검증·정체 확인 포함. **자동 시작 없음**(이 명령만 lane을 띄움; Bridge는 재시작·크래시 뒤에도 스스로 lane을 띄우지 않는다). 폰은 주인이 채팅방을 **열 때** 꺼진(`offline`) 에이전트에 이 명령을 보낼 수 있다(앱 설정, 기본 켬; 이 폰에서 주인이 멈춘 에이전트는 빼고 열 때마다 한 번, 다시 시도하지 않음). 답 `room.state(ai_group)`, lane은 §11처럼 `awaiting_ready`→(`room.ready`, lane id)→`active` | `room.write` / `connect` |
| `participant.stop` | `{roomId, agentId, project?}`. 답 `room.state(ai_group)` | `room.write` / `connect` |
| `participant.next` | `{roomId, agentId, project?}`. 같은 폴더 순서 대기를 풀고 그 에이전트에게 지금 보냄. 답 `room.state(ai_group)` | `room.write` / `exec` |
| `participant.limited` | `{roomId, agentId, on:bool, until?}`(`until`은 RFC 3339, 현재 이후 30일 이내). 감사. 답 `room.state(ai_group)` | `room.write` / `exec` |
| `message.send` | `{roomId:<group>, text(≤ 16 KiB), secret?:bool, attachments?:[uploadId](1..10)}`. **서버가 접두 토큰을 해석**(§4). `attachments`(휴대폰 첨부, 설계 `attachments.md` §3.1): 이 기기·이 방의 `attach.done`이 끝난(또는 이미 보낸) 올리기만, 합 ≤ 100 MiB. 받아들이기 전에 방 폴더 `uploads/`에 새 파일로 쓰고 색인한다. 첨부가 있으면 글은 ≤ 12 KiB이고 비어도 된다. 비밀·`/`·`!` 명령과 같이 보낼 수 없다(`attach.with_secret`·`attach.with_command`). 메시지가 거부되면 이번에 쓴 파일과 색인을 지우고 올리기는 남는다. lane id·옛 1:1 방이면 `attach.denied`. 답 `message.accepted{roomId:<group>, messageId}`(요청 id 반향) 또는 `message.route_error` | `room.write` / `exec` |
| `message.key` | `{roomId:<group>, agentId, project?, key}`. 그 에이전트의 lane 하나에만. 답 `room.state(ai_group)` | `room.write` / `exec` |
| `ai.projects.list` | `{roomId}`. 답 `ai.projects.list.result{v, roomId, projects:[name…], truncated?}`(최대 64, 이름만, 비영속, 요청 기기에만) | `room.read` / `view` |
| `agent.icon` | `{roomId, agentId, iconId}`. 답 `agent.icon.result{v, roomId, agentId, iconId, mime:"image/png", data(base64)}`, 실패는 `agent.icon_unknown`. 사용자 PNG의 `iconId`만 해당(preset은 요청하지 않음) | `room.read` / `view` |
| `image.get` | `{roomId, imageId, part?}`(`part` 0부터, 없으면 0). 에이전트가 MCP `send_image`로 올린 이미지(`message.image`, 설계 §6.3)의 **한 조각**. 답 `image.get.result{v, roomId, imageId, mime, bytes, part, parts, data(base64)}`(요청 기기에만, 비영속). 조각은 원본 144 KiB(마지막은 나머지)라 base64를 담은 프레임이 256 KiB 안에 든다. 휴대폰은 `part` 0..`parts`-1을 차례로 받아 잇는다. 이 방의 이미지가 아니거나 지워졌거나 없는 조각이면 `image.unknown`, 긴급 차단 `emergency.locked`, 단체방 기록 잠금 `history.unavailable` | `room.read` / `view` |
| `talk.stop_exchange` | `{roomId}`. 그 방의 현재 사용자 메시지에서 **에이전트끼리 대화**(MCP `say_to`, 설계 §6.2)를 멈춘다: 열린 물음은 닫히고, 에이전트가 일으켜 아직 차례가 오지 않은 단계는 `message.delivery{failed, reason:"superseded"}`, 지금 답하는 에이전트는 끝까지 가되 그 답은 되돌려지지 않는다. 다음 사용자 메시지까지 `say_to`는 `talk.stopped`. 단체방 기록이 잠긴 동안은 `history.unavailable`(다른 명령처럼). 대화가 진행 중이었으면 `talk.exchange{state:"stopped"}`. 답 `room.state(ai_group)`. 사용자가 보낸 단계(`by` 없음)는 그대로 | `room.write` / `exec` |
| `attach.begin` | `{roomId, clientUploadId(1..128, A-Z a-z 0-9 - _ .), kind:"image"\|"text"\|"pdf"\|"video", name(≤ 255 B, 데이터), bytes(≥ 1), sha256("sha256:"+소문자 hex 64), textType?:"md"\|"txt"\|"json"\|"csv"(text만), thumb?:{data(base64 JPEG ≤ 64 KiB)}, durationMs?(video만)}`. 휴대폰 첨부(설계 `attachments.md` §3) 올리기 시작. 답 `attach.ready{v, roomId, uploadId, partBytes:131072, received}`(요청 기기에만, 비영속). 같은 `(기기, clientUploadId)`는 새로 만들지 않고 지금 `received`로 답한다(이어 올리기; `kind`·`bytes`·`sha256`이 다르면 `proto.invalid`, 이미 검사가 끝났으면 `attach.ready` 뒤 `attach.done`을 다시 보냄). 종류별 크기 image ≤ 20 MiB, text ≤ 5 MiB, pdf ≤ 32 MiB, video ≤ 50,000,000 B(넘으면 `attach.too_large`) | `room.write` / `exec` |
| `attach.part` | `{roomId, uploadId, offset, data(base64, 원본 1..131072 B)}`. `offset`은 받은 곳과 같아야 한다(아니면 `error{code:"attach.offset", received}`). 이미 받은 범위의 같은 조각은 쓰지 않고 `attach.ack`만. 답은 비동기 `attach.ack{v, uploadId, received}`, 마지막 조각 뒤 `attach.done{v, uploadId, kind, mime, bytes, sha256, width?, height?}`(최종 값: 이미지는 메타데이터를 뗀 뒤) 또는 `attach.failed{v, uploadId, code}`(`attach.hash`·`attach.type`·`attach.dimensions`·`attach.too_large`·`attach.write`, staging 삭제). 진행 중인 조각은 4개까지(넘으면 `attach.busy`). 선언한 `bytes`를 넘는 조각은 `attach.too_large`, 그 올리기의 작업이 없어졌으면 `attach.write`이고, 둘 다 그 올리기를 바로 끝낸다(뒤의 조각은 `attach.unknown`) | `room.write` / `exec` |
| `attach.cancel` | `{roomId, uploadId}`. 보내기 전 올리기를 지운다. 답 `attach.cancelled{v, uploadId}`. 이미 보낸 것은 `attach.unknown`, 보내는 중이면 `attach.busy` | `room.write` / `exec` |
| `attach.thumb` | `{roomId, attachmentId}`. 보낸 첨부의 썸네일(휴대폰이 보낸 JPEG). 답 `attach.thumb.result{v, roomId, attachmentId, data}`. 없으면 `attach.unknown` | `room.read` / `view` |
| `attach.get` | `{roomId, attachmentId, part?}`. 보낸 **이미지·텍스트**의 한 조각(144 KiB, 텍스트는 1 MiB까지)을 방 폴더의 색인된 경로에서 읽는다. 답 `attach.get.result{v, roomId, attachmentId, mime, bytes, part, parts, data}`(`image.get`과 같은 모양). 파일의 크기나 file ID가 색인과 다르거나 없으면 `attach.changed`, PDF·영상은 `attach.type` | `room.read` / `view` |

- `manage` = 단체방을 만든 기기이면서 단체방 ACL `exec`.
- 명령 payload에는 `v`가 없다(`deny_unknown_fields`). 봉투 `roomId`가 있으면 payload `roomId`와 같아야 한다.

- 접두 토큰 해석 규칙은 설계 §4 그대로다(접두만, 코드 펜스·인라인 코드·인용·영숫자 뒤 무시, 토큰 제거 후 전송, 무토큰·`@all` = 활성 에이전트 전원, 대상 최대 8). 에이전트 출력은 라우팅에 쓰지 않는다.
- **잘못 친 멘션은 닫힌 쪽으로 실패한다:** 접두 구간의 단어가 유효한 토큰이 아닌데, 앞의 폭 없는 문자(U+FEFF·U+200B·U+200C·U+200D·U+2060)를 뺀 첫 글자가 `@`·`＠`(U+FF20)·`#`·`＃`(U+FF03)이면 전원에게 보내지 않고 `message.route_error`로 거부한다(`@`·`＠` → `kind:"unknown"`, `#`·`＃` → `kind:"project_not_allowed"`, `token`은 그 단어에서 폭 없는 앞 문자를 뺀 것, 최대 64자(유니코드 스칼라 값), `choices:[]`). 폭 없는 문자 뒤의 유효한 토큰도 같은 방식으로 거부한다. 단독 `@`·`#`(마크다운 제목 `# 제목` 포함)도 거부된다. 접두가 끝난 뒤의 본문은 해석하지 않는다. 공유 벡터: `docs/security/ai-talk-routing-vectors.json`.
- **순서(설계 §2):** `message.user`를 단체방에 먼저 커밋한 뒤에만 lane별 `message.delivery{state:"queued", groupMessageId}`를 보낸다. 커밋 실패 시 아무것도 보내지 않고 보낸 기기에 `history.unavailable`.
- **에이전트별 실패 격리:** 대상마다 따로 전달한다. 실행 중인 lane이 없는 대상(자동 시작 없음)·큐가 찬 대상은 그 에이전트의 `message.delivery{state:"failed", reason}`(`not_running` 등)이며 다른 대상은 그대로 받는다. 토큰 오류(`message.route_error`)는 대상이 정해지기 전이므로 아무것도 저장·전달하지 않는다.
- **같은 폴더 순서(SEC-TALK-09):** 같은 작업 폴더의 lane 여러 개가 한 메시지를 받으면 대상 순서대로 한 번에 하나씩 보낸다. 앞 lane이 `idle`이 되거나(세션 로그가 묶인 lane은 그 로그의 턴 끝), `no_reply`, 진척 없이 10분, 쓰기 뒤 30분(열린 승인 카드가 있으면 두 시계가 멈춤; 로그·추정 어느 쪽의 시계도 없는 경우는 10분), `participant.next`에서 다음으로 넘어간다.
- **이어 답하기(설계 §6.1):** `routing.relay:true`이면 다음 대상의 입력은 그 차례에 만들어지며 사용자 메시지와 앞 대상들의 답(그리고 그 에이전트가 아직 못 본 방의 대화)을 nonce 표지 틀에 담는다. 대상이 하나면 못 본 대화만 담는다(없으면 원문 그대로). 비밀·`/`·`!` 명령은 언제나 원문 그대로. 새 메시지가 그 방에 오면 앞 메시지의 아직 쓰지 않은 전달은 `failed{reason:"superseded"}`(지금 답하는 lane은 그대로). 기다리는 동안 `participant.state.reason="waiting_for"`. 앞 lane이 끝나면 그 lane에 보낼 것은 `failed(not_running)`, 다음 lane은 바로 받는다.
- `message.send`의 `secret:true`는 §11과 같이 내용을 저장·replay하지 않는다. 라우팅 토큰은 해석하되 `routing.tokens`에는 토큰 문자열만 기록한다.
- `agent.icon`: 응답 바이트 <= 32 KiB. `iconId`가 그 에이전트의 현재 아이콘이 아니면 `agent.icon_unknown`. 요청 속도는 기기당 분당 30. 비영속. `ai.v1`·`room.read` 없이는 `perm.denied`. 아이콘 바이트는 로그·감사에 남기지 않는다.
- `attach.*`(휴대폰 첨부, 설계 `attachments.md`): 단체방 프레임 예산(10초 100)에 들지 않고 따로 센다. 기기당 분당 `attach.part` 1200·`attach.begin` 30·`attach.cancel` 60·`attach.thumb` 120·`attach.get` 240. `attach.part`는 중복 요청 id 기억에 넣지 않는다(같은 조각은 `offset`으로 걸러짐). `uploadId`는 올린 기기와 방에 묶인다(다른 기기·방에서는 `attach.unknown`). 진행 중 올리기 기기당 1·전체 2, staging 예약 합 ≤ 2 GiB, 기기당 기억하는 올리기 64(닿으면 그 기기의 가장 오래된 보낸 올리기를 잊고, 보내지 않은 것만 64면 `attach.busy`), 여유 공간은 다른 올리기가 아직 쓰지 않은 예약을 빼고 5 GiB 이상(아니면 `attach.disk`). 멈춘 올리기 1시간, 보내지 않은 것과 보낸 것의 기억 24시간 뒤 지움. Bridge 재시작 시 staging은 비워진다(`attach.unknown`). PC 소유자 스위치 "휴대폰 첨부"(기본 켜짐)가 꺼지면 `attach.begin/part/cancel`·첨부 있는 `message.send`는 `attach.disabled`이고 보내지 않은 올리기는 지워진다. `attach.thumb`·`attach.get`은 계속된다. 긴급 차단은 모든 `attach.*`를 `emergency.locked`로 거부하고 보내지 않은 올리기를 지운다. 단체방 기록 잠금 중 `attach.thumb`·`attach.get`·첨부 있는 `message.send`는 `history.unavailable`(올리기는 계속). 바이트·원래 이름은 로그·감사에 남기지 않는다(감사 `attachPlaced room kind bytes sha256`만).
- `image.get`: 요청 속도는 기기당 분당 240조각(5 MiB 이미지는 36조각). 비영속. `ai.v1`·`room.read`·그 단체방 `view` 없이는 `perm.denied`. 이미지 바이트는 로그·감사에 남기지 않는다. 바이트는 일반 이벤트·replay·`history.page`에 **절대 들어가지 않는다**(`message.image`에는 id·크기만).
- 한도: 참가자 6, 단체방 실행 lane 8(시작 전에 확인), 저장 lane 63(단체방 포함 기록 방 묶음 64), 기기 동시 AI 프로세스는 §11 한도(4)를 그대로 따름, 시작 분당 4, 메시지 대상 8, lane 큐 16개·256 KiB, history lane당 20k 이벤트·32 MiB·전체 512 MiB. 넘으면 `room.limit`/`rate.limited`/`room.busy`. 메시지는 lane을 시작하지 않으므로 "일부만 시작" 경우가 없고, 실패는 위의 에이전트별 `failed`다.
- root가 바뀌면(PC `aiSettingsSet`) 실행 중인 lane은 모두 `session.ended{reason:"root_changed"}`로 끝나고 다시 시작하지 않는다. Bridge 재시작 뒤 lane은 §11처럼 `interrupted`로 불러오며 ACL은 단체방 것이다.

### 12.3 서버 → 클라이언트

| type | payload | 영속 |
|---|---|---|
| `participant.state` | `{v, roomId:<group>, agentId, handle, name, adapterKind, state, since, laneId?, iconId?, iconRev?, iconPreset?, project?, reason?, waitingFor?, excerpt?}` | 아니오(`sequence:null`). 연결·`room.list`·`sync.complete` 뒤 전원 다시 보냄, 그 외에는 바뀔 때만. `group.remove` 성공 뒤 그 에이전트 것은 없음 |
| `message.route_error` | `{v, roomId, clientRequestId, token, kind, choices[]}`. `kind`: `unknown`·`not_invited`·`no_targets`·`too_many`·`project_not_allowed`·`multiple_projects`·`empty_body`. 토큰이 없는 오류는 `token:""`. **아무것도 전달·저장되지 않음** | 아니오, 요청 기기에만 |
| `message.user` | §11 `message.user` 형식 + `routing{targets:[agentId…](1..8), tokens:[…](≤8, "@x"/"#y"), relay?:true}`. `targets`는 **전달 순서**다(무지목·`@all`은 Bridge가 메시지마다 무작위로 섞은 순서, `@a @b`는 쓴 순서). `relay:true`는 대상이 둘 이상이고 비밀도 `/`·`!` CLI 명령도 아닐 때만 있다(이어 답하기, 설계 §6.1; 없으면 false). `text`와 `redacted:true` 중 정확히 하나(`secret`). `text`는 사용자가 쓴 그대로이며 lane이 실제로 받은 틀 글이 아니다. 휴대폰 첨부가 있으면 `attachments:[{id, kind, mime, name, path, bytes, width?, height?, durationMs?, thumb:bool}]`(1..10, 바이트 없음, `path`는 방 폴더 기준 `uploads/…`, `name`은 표시용 원래 이름, `durationMs`는 video만). 첨부만 있는 메시지는 `text:""`일 수 있다. lane은 «N 첨부» 경로 블록을 받는다(설계 `attachments.md` §2.1) | 예(단체방) |
| `message.delivery` | `{v, roomId:<group>, groupMessageId, agentId, state, reason?, by?}`. `state`는 §11 전달 상태(`queued`·`sent`·`failed`…, `accepted` 없음), `reason`은 `failed`일 때만. `by:agentId`(2026-12-11): 에이전트가 일으킨 단계(설계 §6.2, `relay.step{by}`와 같은 뜻)의 전달; 없으면 사용자 메시지의 그 에이전트 단계. 휴대폰은 `by`가 있는 전달로 그 메시지의 에이전트별 상태·실패 이유·답 기다림을 바꾸지 않는다(typing만) | 예(단체방) |
| `relay.step` | `{v, roomId:<group>, groupMessageId, agentId, step, of, state, reason?, relayed?, by?, depth?}`. 이어 답하기(설계 §6.1)의 한 단계, `routing.relay:true`인 메시지에만. `step` 1..`of`(그 에이전트의 `routing.targets` 안 위치), `of` = 대상 수. `state`: `turn`(지금 그 에이전트에게 썼음), `done`(그 턴이 끝남: 로그의 턴 끝 또는 조용함 추정), `skipped`(끝을 기다리지 않고 넘김, 또는 쓰지 못함). `reason`은 `skipped`일 때만: `no_reply`(120초 무출력), `stalled`(10분 진척 없음), `timeout`(쓰기 뒤 30분), `next`(`participant.next`), `ended`(lane이 끝남), `failed`(쓰지 못함, 그 에이전트의 `message.delivery{failed}`가 함께 옴). `relayed`는 `turn`일 때만: `{replies:[agentId…](앞 에이전트 답 가운데 함께 받은 것, 순서대로), earlier:0..12(함께 받은 지난 대화 항목 수; MCP 포인터를 받은 lane은 ≤3), cut:bool(길어서 자른 것이 있음)}`. **텍스트는 없다.** `superseded`로 취소된 단계는 `relay.step`을 내지 않는다(`message.delivery`만). 보통 한 단계에 `turn` 하나 뒤 `done`/`skipped` 하나, 쓰기 전 실패는 `skipped{failed}`만. 휴대폰은 모르는 `reason`을 일반 "넘김"으로 보인다. **에이전트가 일으킨 단계(2026-12-11, 설계 §6.2):** `by:agentId`는 그 단계를 일으킨 에이전트(물은 에이전트 = 질문 단계, 답한 에이전트 = 되돌려 주는 단계; 없으면 사용자 메시지), `depth:1..21`은 사용자 메시지에서 몇 단계 떨어졌는지(없으면 0; 물음·되돌림마다 앞 턴 + 1). 이런 단계는 지금 답하는 턴 바로 뒤에 끼워 넣으며 `step`·`of`는 그때까지 아는 단계 수라 **`of`는 메시지 안에서 늘어난다**(새 단계마다 `step = of`). 사용자 메시지가 이미 넣은 단계(예: 3번째 에이전트)는 끼워 넣은 단계 뒤에 그대로 간다. `superseded`·`talk.stop_exchange`로 취소된 단계는 `relay.step`을 내지 않는다 | 예(단체방) |
| `talk.exchange` | `{v, roomId:<group>, groupMessageId, state, used, max}`. 그 사용자 메시지의 **에이전트끼리 대화**(설계 §6.2) 상태. `state`: `running`(첫 `say_to`를 받음), `ended`(열린 물음도 에이전트가 일으킨 턴도 남지 않음), `capped`(`used`가 `max`(10)에 닿아 한도 뒤 첫 `say_to`가 거부되었거나 대화가 한도에서 끝남; 메시지마다 한 번, 휴대폰은 "AI끼리 대화가 10번에 도달해 멈췄습니다"), `stopped`(`talk.stop_exchange`). `used`는 받은 `say_to` 수(되돌림은 세지 않음). **텍스트 없음.** 새 사용자 메시지(비밀·명령 포함), 긴급 차단·기록 잠금, 기록 지우기는 진행 중이던 앞 대화를 `ended`로 끝낸다(기록 잠금 중엔 기록되지 못할 수 있음; 휴대폰은 새 `message.user`·기록 잠금에서도 "AI 대화 멈춤" 버튼을 숨김). 휴대폰은 모르는 `state`를 무시한다 | 예(단체방) |
| `message.image` | `{v, roomId:<group>, agentId, laneId, imageId, mime, width, height, bytes, caption?, groupMessageId}`. 에이전트가 MCP `send_image`(§13.4, 설계 §6.3)로 **스스로 올린** 이미지 한 장. `mime`은 `image/png`·`image/jpeg`·`image/gif`·`image/webp`(바이트로 판정), `width`·`height` 1..8192(합 ≤ 24 MP), `bytes` ≤ 5 MiB(원본 크기), `caption` ≤ 500 B(데이터, 라우팅 안 함), `groupMessageId`는 그때 답하던 사용자 메시지. **이미지 바이트는 없다:** 휴대폰은 `image.get`으로 따로 받는다. 원격 URL은 없다. 다른 에이전트의 transcript 줄과 MCP `get_messages` 항목에는 그 파일의 방 폴더 기준 경로(`path`)가 함께 간다(설계 `attachments.md` §12의 6, 휴대폰 payload에는 없음) | 예(단체방). 바이트는 같은 `history.db`의 이미지 표에 같은 암호로 봉인 |
| lane 이벤트 | §11 payload + 필수 `groupId`·`agentId`, 선택 `project`·`turn{groupMessageId, laneId}`. 봉투·payload `roomId` = lane id. **lane에 관한 프레임은 예외 없이** 이 둘을 가진다: 저장되는 것(`room.state`·`message.output`·`interaction.*`·`session.ended`·`room.history_cleared` 등), 저장되지 않는 것(`message.delta`·`stream.gap`·`room.activity`·`screen.snapshot`·`history.unavailable`·기록 복구 뒤 `room.state`), lane id로 보낸 명령의 답(`room.ready`·`message.key`·`room.resize`·lease 등의 `room.state`) | §11과 같음 |
| 작업·스케줄 이벤트(§13) | `task.state`, `message.agent`(에이전트의 물음이면 `to`·`groupMessageId`도, §13.1), `schedule.card`, `schedule.card.update`, `schedule.state`, `schedule.occurrence`, `schedule.clock`. 형식은 §13.1·§13.6 | 예(단체방 id 아래, `schedule.clock`은 `needsCheck`가 바뀔 때만). §13 "영속" 표. `schedule.list.result`는 아니오(요청 기기) |
| `history.unavailable` (단체방 id) | `{v, roomId:<group>, code:"history.unavailable"}`. 단체방 이벤트(`message.user`·`message.delivery`)가 기록되지 않음: 모든 lane의 입력도 잠기고(각 lane에 `history.unavailable`), 기록이 다시 되면 단체방 `room.state{historyUnavailable:false}`. 잠긴 동안 단체방 `message.send`·`message.key`는 `history.unavailable` 오류이고, 순서 대기 중이던 전달은 `failed{reason:"history_unavailable"}` | 아니오 |

- `state` 값: `installed`, `needs_reapproval`, `offline`, `starting`, `idle`, `running`, `login_needed?`, `limited?`, `limited_manual`, `error`. `?`는 **추정**이다. `idle`은 프롬프트 복귀 + 1.5초 조용함의 추정이고 "완료"가 아니다. 입력 뒤 120초 무출력이면 `reason:"no_reply"`(원인 불명). 순서 대기는 `reason:"waiting_for"`(+`waitingFor:agentId`).
- `excerpt`: 한도·로그인 추정의 근거 한 줄(≤ 200 B, 제어문자·ANSI 시퀀스(CSI·OSC·2문자 escape·C1)·보이지 않는 서식 문자(bidi U+202A–202E·U+2066–2069, U+200B–200F, U+FEFF, U+2028/2029, U+00AD, U+2060–206F 등) 제거). **데이터이며** 링크로 열거나 명령으로 해석하지 않는다(T68). 자동 감지는 라우팅에서 에이전트를 빼지 않는다. `limited_manual`만 무멘션·`@all`에서 뺀다(`@agent` 직접 지목은 전달).
- `participant.state.reason`은 `no_reply` 또는 `waiting_for`만, `waitingFor`(agentId)는 `waiting_for`일 때만, `excerpt`는 `?` 상태(`limited?`·`login_needed?`)일 때만. `laneId`·`project`는 실행 중 lane이 있을 때.
- `iconId`는 사용자 PNG일 때만(sha256 hex). preset이면 `iconPreset:"preset:<id>"`(`preset:claude`·`preset:codex`·`preset:gemini`·`preset:generic`·`preset:1`..`preset:20`, `bridge_admin::proto::PRESET_ICON_IDS`와 같은 목록, 목록 밖이면 보내지 않음). 둘 다 없으면 휴대폰이 `adapterKind`로 정한 preset을 쓴다. 휴대폰은 `participant.state`의 `iconId`·`iconRev`가 바뀔 때만 `agent.icon`을 요청하며 sha256으로 캐시한다. 디코드 오류는 preset으로 대체한다.
- typing 표시(설계 §5.4)는 **클라이언트 렌더링**이다. 새 이벤트·저장이 없고 `participant.state(running)`과 `message.delivery`로만 그리며, 첫 출력 또는 `idle`/`no_reply`/`limited*`/`error`/`offline`에서 사라진다. "생각 중"을 주장하지 않으며 reduce-motion이면 정적 점이다.
- 승인: lane의 `interaction.detected`·`approval.*`·`ai.approve`는 §11.5 그대로이며(`ai.approve` 챌린지의 `roomId`는 lane id) 카드에 `groupId`·`agentId`·`project?`가 더해진다("감지됨(미확인)"). 휴대폰은 lane 카드를 기록에서 복원하지 않고, 서버가 `sync.complete` 뒤 열린 카드를 다시 보낸다(§12.1).
- lane 이벤트에는 `turn{groupMessageId, laneId}`가 붙을 수 있다(그 lane에 마지막으로 전달한 단체방 메시지). 이는 순서 표시이며 "이 출력이 저 질문의 답"이라는 주장이 아니다.
- 에이전트 출력의 `@이름`은 텍스트일 뿐 라우팅하지 않는다(T66).
- **`message.delivery{state:"failed"}`의 `reason` (전체 목록, daemon `talk::DELIVERY_REASONS`와 같음, 휴대폰 `talkDeliveryReasons`가 그대로 따름):** 단체방이 내는 것 `not_running`(실행 중인 lane 없음), `busy`(lane 큐 가득), `lease`(lease를 얻지 못함), `input_locked`, `emergency_locked`, `revoked`(보낸 기기가 그 사이 폐기됨), `too_large`, `invalid`(lane이 입력을 거부), `root_changed`(root가 바뀌어 대기분 취소), `perm`(보낸 기기가 그 사이 `room.write`나 단체방 `exec`를 잃었거나 그 에이전트가 더 이상 켜진 참가자가 아님), `history_unavailable`, `superseded`(그 방에 새 메시지가 와서 아직 차례가 오지 않은 전달을 취소함, 설계 §6.1; 그 에이전트는 다음 차례에 그 내용을 지난 대화로 받음); lane(§11)이 내는 것 `exited`, `emergency`, `input_blocked`, `lease_lost`, `stale`, `interaction_pending`(CLI가 카드로 답할 질문을 띄우고 있어 텍스트를 쓰지 않음, SEC-PROC-12). 이 목록 밖의 값은 오지 않는다.
- **전달 직전 재확인:** 순서 대기가 끝나 lane에 쓰기 직전마다 보낸 기기의 활성·`room.write`·단체방 `exec`, 참가자의 초대·켜짐, 단체방 기록 잠금, 긴급 차단을 다시 확인한다. 하나라도 아니면 그 에이전트는 위 `failed`이고 아무것도 쓰지 않는다.
- **`room.history_cleared`:** 단체방 id에 대해서는 **나오지 않는다**(이 버전에는 단체방 기록 지우기가 없다). 휴대폰은 lane id로 `history.clear`를 보낼 수 없다(`perm.denied`). PC가 lane 기록을 지우면 그 lane의 `room.history_cleared{v, roomId:<lane>, groupId, agentId}`가 나오며, 휴대폰은 그 lane(`agentId`)의 지난 출력을 단체방 시간줄에서 지운다.
- **root 변경 뒤 정리:** 새 root에도 그 프로젝트에도 속하지 않게 된 lane은 끝난 뒤 기록과 함께 지워진다(저장 lane 한도를 차지하지 않게). 에이전트는 참가자로 남고 `participant.state`는 `installed`가 된다. 같은 폴더의 lane은 남아 `offline`이다. 시작 도중 root가 바뀌면(폴더 확인과 실행 사이) 그 시작은 `ai.root_changed`이고 아무것도 실행하지 않는다.
- **`secret` 사본:** daemon은 비밀 메시지의 텍스트를 담은 자기 사본(요청 텍스트, 토큰을 뺀 본문, 대기 중인 전달 사본)을 놓는 즉시 0으로 덮어쓴다. 남는 사본: 받은 WebSocket 프레임 버퍼와 JSON 파싱 중간값(서비스 계층), lane 입력 큐(§11 `secret`과 같음), PTY 쓰기 버퍼, 그리고 `String` 재할당 때 이미 놓인 메모리. 비밀 텍스트는 기록·로그·감사에 남기지 않는다.

### 12.4 오류 코드 (추가)

`group.exists`, `group.limit`(참가자 6), `agent.unknown`, `agent.not_invited`, `agent.handle_invalid`, `agent.icon_unknown`, `participant.disabled`(PC에서 꺼진 참가자는 시작하지 않음), `history.unavailable`(단체방 기록이 잠긴 동안 `message.send`·`message.key`), `ai.cwd_policy`(그 프로필이 `cwdPolicy=root`가 아니라 lane으로 띄울 수 없음), `profile.reapproval_required`, `store.unavailable`, `ai.root_not_set`(root 미설정), `ai.root_changed`(fileId 불일치·root 변경, 또는 root가 이제 금지 위치(`root_forbidden`: 데이터·설치·홈·시스템 폴더 등)라 PC에서 다시 정해야 함 — 휴대폰에는 새 코드 없이 이 코드로 온다; 금지 위치인 프로젝트는 `ai.project_unknown`이고 `ai.projects.list`에서 빠진다), `ai.project_unknown`, `ai.route_error`(`message.route_error`와 같은 사유를 명령 오류로 보낼 때), `room.limit`, `rate.limited`, `perm.denied`, `proto.invalid`. MCP `say_to`(§13.4)만의 오류: `talk.denied`, `talk.limited`, `talk.no_conversation`, `talk.stopped`, `talk.limit`, `talk.busy`, `talk.unknown_agent`, `talk.self`, `talk.unavailable`(휴대폰에는 오지 않음). `image.get`의 오류: `image.unknown`. MCP `send_image`(§13.4)만의 오류: `image.denied`, `image.limited`, `image.no_conversation`, `image.stopped`, `image.limit`, `image.path`, `image.type`, `image.too_large`, `image.dimensions`, `image.unreadable`(휴대폰에는 오지 않음). 휴대폰 첨부(`attach.*`·첨부 있는 `message.send`, 설계 `attachments.md` §3.4)의 오류: `attach.disabled`(PC 스위치 꺼짐), `attach.denied`(lane id·옛 1:1 방), `attach.type`, `attach.too_large`, `attach.dimensions`, `attach.hash`, `attach.offset`(`received` 포함), `attach.unknown`, `attach.not_ready`, `attach.too_many`(10개 또는 합 100 MiB 초과), `attach.quota`(방 `uploads/` 4 GiB), `attach.disk`(여유 5 GiB 미만), `attach.busy`, `attach.folder`(방 폴더 없음·`uploads`가 링크·정션 등), `attach.write`, `attach.with_secret`, `attach.with_command`, `attach.changed`.

lane은 항상 현재 참가자이면서 꺼지지 않은 실행 프로필을 가리킨다(저장소 `ai_group::settle`). 참가자를 빼거나 그 프로필을 끄면, 그 lane은 같은 커밋에서 함께 지워진다. Bridge 메모리도 이를 따라 그 lane의 세션을 끝내고 lane을 지운다. 프로필을 끈 경우는 바로 반영되고, PC에서 참가자를 뺀 경우는 최대 5초 안에 반영된다. 새 lane은 현재 참가자에게만 만든다.

### 12.5 PC 관리 명령

`aiSettingsGet`/`aiSettingsSet{rootPath, expectedRevision, confirm}`: root 검증은 설계 §1.4. 긴급 차단 중 거부, 감사 선기록, root 변경은 실행 중 lane을 `session.ended.reason="root_changed"`로 끝낸다. 에이전트 등록·수정 명령에 `handle`·`adapterKind`·`cwdPolicy`·`icon`(`preset:<id>` 또는 절대 경로 하나)과 MCP 권한 `mcp{on, rw}`(digest 안, 아래 `execProfileModelSet`)가 더해진다. 사용자 PNG는 Bridge가 PNG 매직·32 KiB·32..256 정사각형·IHDR만 확인하고 **디코딩하지 않으며** 경로는 저장하지 않는다.

구현된 관리 채널 필드 이름(G5, `crates/bridge-admin/src/proto.rs`가 기준):

- `aiSettingsGet{}` → `aiSettings{rootPath|null, revision}`.
- `aiSettingsSet{rootPath, expectedRevision, confirm: null|{word, review}}`. 첫 전송은 저장하지 않고 `aiRootReview{rootPath(정규 경로), warnings[], runningLanes, lanesEnd, word:"루트 변경", review}` 또는 `aiRootRefused{reason, forbidden|null}`로 답한다(`reason`은 `RootError::code()`, `forbidden`은 `ForbiddenReason::as_str()` 그대로). `warnings`: `owner_not_current_user`, `canonical_differs`, `sensitive_folder`(홈 아래 `.ssh`·`.aws`·`.gnupg`·`.config`·`.kube`·`.docker`·`.npmrc`·`AppData\Roaming`·`AppData\Local`·`Library` 안). 설치 폴더를 **포함하는** 폴더도 `install_dir`로 거부된다. 홈 아래 AI CLI 설정 폴더(`.claude`·`.codex`·`.gemini`)와 그 안은 `forbidden:"ai_cli_config"`로 거부된다(경로와 파일 ID 두 층; lane이 자기 CLI의 설정·MCP 서버·인증 정보를 바꿀 수 있기 때문). 거부(`aiRootRefused`)와 긴급 차단 중 거부도 감사에 남는다(`aiSettingsChanged`, `change=aiRoot refused=<code> [forbidden=<reason>] expectedRevision=<n>` 또는 `change=aiRoot refused=locked …`, 저장은 `change=aiRoot expectedRevision=<n>`; 경로 없음). 저장되면 `configSaved{aiSettingsSaved{revision, rootChanged, lanesEnded}}`. 다른 revision은 `itemNotFound`.
- `execProfileAgentSet{profileId, handle|null, adapterKind, icon|null, expectedDigest}` → `execProfileAgentSaved{profileId}`. digest 밖(재승인 없음). 다른 프로필의 handle은 `alreadyExists`. 감사: `profile=<id> change=agent handle=set|none kind=<종류> icon=<…>`(handle 값은 남기지 않음).
  - 기본값(2026-12-10): 새 `cli` 프로필은 등록할 때, handle·종류·아이콘을 아무도 정하지 않은(`null`·`generic`·`null`) `cli` 프로필은 Bridge 시작 때 기본 handle과 종류를 받는다(같은 `execProfileAgentSet` 경로·감사, 실패는 경고 로그 후 다음 시작에 다시). 종류는 실행 파일·진입 파일 이름(그리고 진입 파일의 폴더 이름)이 `claude`·`codex`·`gemini` 단어로 시작하면 그것, 아니면 `generic`. handle은 종류 단어, `generic`이면 프로필 이름의 slug(없으면 실행 파일 이름의 slug), 이미 쓰이면 `claude2`처럼 숫자를 붙인다. 셸 프로필은 받지 않는다. 정한 handle·종류·아이콘은 건드리지 않는다. 다만 `generic`·아이콘 없음에서 handle을 비우면(`--no-handle`) 저장 형태가 "정한 적 없음"과 같아 다음 시작 때 기본 handle을 다시 받는다(handle을 비워 두려면 종류나 아이콘을 정한다).
- `execProfileModelSet{profileId, cwdPolicy, model|null, modelArgs|null, mcp:{on, rw}, expectedDigest, confirm}`. digest 안: `execModelReview{profileId, name, oldCwdPolicy, oldModel, oldModelArgs, cwdPolicy, model, modelArgs, oldMcp:{on, rw}, mcp:{on, rw}, sessionsEnd, word:"재승인", review}` 뒤 `execProfileModelSaved{profileId}`. `modelArgs: null`은 종류의 기본 틀, `generic`은 직접 줘야 한다(`invalidProfile`).
  - `mcp`(필수, 키는 정확히 `on`·`rw`): 에이전트의 MCP 권한(오케스트레이션 설계 §7). `{on:false, rw:false}` 꺼짐(기본: MCP 토큰 없음·위임 없음), `on:true`면 켜짐(위임을 받고 보낼 수 있음). 읽기 전용 모드는 없다(2026-12-10 소유자 결정): `rw`는 digest 호환을 위해 wire에 남지만 효과가 없고, Bridge는 새로 켤 때 `{on:true, rw:true}`를 쓴다(예전 `{on:true, rw:false}`도 같은 켜짐). `{on:false, rw:true}`는 디코딩 오류. 모델만 바꾸는 화면도 목록의 `mcp`를 그대로 보내야 한다(빠뜨리면 디코딩 오류, 다른 값이면 그 값으로 바뀜).
  - 검토(`재승인`) 없이 바로 저장되는 것은 좁히기뿐이다: 같은 모델·틀, 작업 폴더 방식은 그대로이거나 `choices`로, MCP는 그대로이거나 끔(`rw` 값만 바뀌는 것도 검토 없이 저장). MCP 켜기는 모델 변경처럼 검토를 거친다. 저장되면 새 digest가 되어 그 프로필의 승인 대기·AI 세션·MCP 토큰이 끝난다. 감사에는 `mcp=off|on`만 남는다.
  - 효력: 승인(`approved`)된 프로필에서만. 재승인이 필요하거나 꺼진 프로필은 저장된 `mcp`와 관계없이 꺼짐으로 다룬다.
  - 기본값(2026-12-10 소유자 결정): 새로 등록하는 `cli` 프로필은 `mcp:{on:true, rw:true}`로 만들어진다. 등록 때 정해지므로 첫 digest에 들어 있고 따로 승인할 것이 없다. 셸 프로필은 꺼짐. 그 전에 등록한 프로필은 저절로 바꾸지 않는다(digest가 바뀌므로). PC 화면의 에이전트 카드에 "MCP 켜기…"가 있으며 이것도 같은 `execProfileModelSet` 검토(`재승인`)를 거친다.
- **실행 프로필 자동 재승인(SEC-PROF-11, 2026-12-10 소유자 결정):** CLI가 스스로 업데이트해 실행 파일이 바뀐 경우, 아래가 **모두** 맞으면 Bridge가 소유자 문구 없이 다시 승인한다. 저장한 경로를 다시 재서(`execProfileReapprove`와 같은 측정) `Rooms::changes` 아래에서 규칙을 한 번 더 확인하고, 저장과 같은 커밋에 감사 `execProfileApproved`(`profile=<id> change=auto_reapprove reason=vendor_update`)를 쓰며 INFO 로그를 남긴다. 긴급 차단 중에는 하지 않는다. 재승인처럼 새 digest가 되어 그 프로필의 승인 대기·AI 세션이 끝난다.
  - `cli` 프로필(셸은 절대 아님), `approved`이거나 `needs_reapproval`의 이유가 `file_hash`·`canonical_path`·`entry_file_hash`·`file_id`뿐.
  - 요청 경로(`requestedPath`)·인자·작업 폴더·환경·정책·진입 파일 수가 그대로이고, 바뀐 것은 측정값(정규 경로·크기·fileId·해시)뿐.
  - 실행 파일과 각 진입 파일의 정규 경로가 전과 후 모두 소유자 홈 폴더 아래에 있고, 같은 깊이에서 한 구성 요소만 다름: 같은 폴더 안의 다른 파일(같은 확장자, 제자리 업데이트) 또는 홈 아래 공급사 폴더 안의 버전 폴더 하나(`…\.codex\packages\standalone\releases\<버전>\bin\codex.exe`, 이름이 숫자 또는 `v`+숫자로 시작). 링크가 다른 곳을 가리키면 정규 경로가 이 규칙에서 벗어난다.
  - 그 밖(다른 루트, 홈 밖, 다른 파일 이름, 요청 경로 변경, `setid_bit`·`stored_digest`, 셸)은 지금처럼 `needs_reapproval`로 남는다.
  - 언제: Bridge 시작 때, PC가 실행 프로필·에이전트 목록이나 `mcpStatus`를 읽을 때(요청 경로가 다른 곳으로 풀리거나 크기가 바뀐 경우만 측정), `mcpDetect`·`mcpPreview` 직전(그 프로필), 신원 확인이 `needs_reapproval`을 표시한 직후.
  - `model`: 1~64바이트, 첫 바이트는 ASCII 영문·숫자, 나머지 `[A-Za-z0-9._:/@-]`, `..` 금지.
  - `modelArgs`: 1~4개, 각 1~64바이트·제어 문자 없음, `{model}`은 전체에서 정확히 한 번. 첫 요소는 `{model}` 없는 `-`로 시작하는 글자 그대로의 옵션. `--` 요소 금지. `{model}`은 (a) `-`로 시작하고 `{model}` 앞에 `=`가 있는 요소의 끝(`--model={model}`, 첫 요소가 아니므로 앞에 옵션 하나가 필요), 또는 (b) 바로 앞 요소가 `-`로 시작하고 `=`가 없는 글자 그대로의 옵션인 단독 요소(`--model`, `{model}`). 어기면 디코딩 오류(관리 채널) 또는 `invalidProfile`.
  - 실행 argv는 `args`(또는 `resumeArgs`) 뒤에 틀을 붙인다. 모델이 있는데 `args`에 `--`가 있으면 시작을 거부한다(모델 없이 실행하지 않음).
- `aiModelCatalogGet{adapterKind}` → `aiModelCatalog{adapterKind, suggestedModels, defaultModelArgs|null, catalogRefresh, verified:false}`.
- `aiAgentIconSet{profileId, source:{preset:{id}}|{file:{absolutePath}}, expectedDigest}` → `aiAgentIconSaved{profileId, icon}`(`preset:<id>` 또는 `custom:<sha256>`; 경로는 돌려주지 않음). 읽기 실패·링크·장치·32 KiB 초과는 `fileUnreadable`, PNG 규칙 위반은 `invalidProfile`, 아이콘 수 초과는 `tooMany`. 기본 아이콘 24개: `preset:claude|codex|gemini|generic`, `preset:1`..`preset:20`. 파일 경로는 절대 경로여야 하고 root와 같은 문자열 규칙(UNC·장치 namespace·장치 이름·드라이브 뒤 `:` 거부)을 먼저 적용한다(`fileUnreadable`). 열 때 링크를 따라가지 않으며(Unix `O_NOFOLLOW|O_NONBLOCK`), 열기 전후의 파일 ID가 같아야 한다. 아이콘만 바꾸며(같은 때 들어온 `execProfileAgentSet`의 handle·종류를 되돌리지 않음), 감사에는 `icon=custom:<sha256 앞 12자리>` 또는 preset ID만 남는다. 긴급 차단 중에는 새 아이콘을 저장하지 않는다.
- `aiAgentIconClear{profileId, expectedDigest}` → `aiAgentIconCleared{profileId}`.
- `aiParticipantsList{}` → `aiParticipants{items[{profileId, name, handle, adapterKind, icon, cwdPolicy, model, modelArgs, mcp:{on, rw}, digest, participant, state:"unknown"}], omitted}`. `digest`는 확장 digest(`mcp`가 켜져 있으면 그것도 포함). `mcp`는 저장된 값이다.
- `aiProjectsList{}` → `aiProjects{rootSet, refused|null, names[], truncated}`(이름만, 경로 없음). 이름은 설계 §1.4의 프로젝트 이름 규칙(첫 글자 Unicode 문자·숫자, 나머지 문자·숫자·`._-`, 1~64자·128바이트, 끝 `.`·장치 이름 금지)을 따른다. 목록과 프로젝트 해석은 root와 각 프로젝트를 금지 장소 검사(경로·fileId)에 다시 넣는다.

## 13. 작업·스케줄·승인 메시지와 MCP 끝점 (설계, 일부 코드 작성 — P3/P4)

Status: **설계(2026-12-08). 오케스트레이터(P3d)·MCP 전송(P3e1)·도구와 데몬 배선(P3e2)은 구현·단위 시험(가짜 환경). 빌드 게이트는 2026-12-10 소유자 결정으로 모두 켬, 소유자 스위치는 기본 꺼짐**(PC 앱에서 켬; 실제 CLI·휴대폰 검증 전, SEC-OPEN-01~05 결정 필요). 기준 문서는 [design/ai-talk-orchestration.md](design/ai-talk-orchestration.md)이다. 모든 payload는 `"v":1`이다. `hello.capabilities`에 `ai.orch.v1`(작업·승인)과 `ai.sched.v1`(스케줄)을 추가한다(`ai.group.v1` 필요). 없는 Bridge에서는 `proto.not_implemented`다. approve-v1 와이어 형식은 **바뀌지 않는다**(새 챌린지 종류만 추가).

### 13.1 작업 (휴대폰 ↔ Bridge)

| 방향 | type | payload |
|---|---|---|
| 서버 → 클라이언트 | `task.state` | `{taskId, rootTaskId, parentTaskId?, from, to, project, mode, state, reason?, depth, since}`. `mode`는 늘 `"rw"`(읽기 전용 모드 없음, 2026-12-10; 폰은 예전 `"ro"`도 읽지만 뜻은 같고 화면에 모드를 보이지 않음). `state`: `draft`·`pending_approval`·`queued`·`waiting_lock`·`dispatching`·`running`·`awaiting_approval`·`waiting_child`·`held`·`needs_confirmation`·`succeeded`·`output_ready`·`failed`·`timed_out`·`cancelled`·`rejected`. 영속(단체방 이벤트). 경로·토큰·긴 지시문 없음(`project`는 이름, 지시문은 앞부분) |
| 클라이언트 → 서버 | `task.cancel` | `{roomId, taskId}` — `room.write` + 단체방 관리 ACL |
| 클라이언트 → 서버 | `task.resume_held` | `{roomId, taskId, decision}` — `held`·`needs_confirmation`의 소유자 결정. `decision`: `mark_succeeded`·`mark_failed`·`rerun`·`cancel`. 서명 필요 여부는 승인 정책을 따름(P3e2: 위임 작업의 `rerun`은 새 서명이 필요하며 아직 제공하지 않으므로 `delegation.denied`) |
| 클라이언트 → 서버 | `task.get` | `{roomId, taskId}` → `task.state`(결과 텍스트는 없음: 에이전트의 답은 단체방 메시지) — `room.read` + 단체방 `view` |
| 클라이언트 → 서버 | `task.approve` | `{roomId, taskId}` — `pending_approval` 작업의 `delegation.approve` 챌린지를 요청(§13.2). `room.write`·`room.approve` + 관리 ACL, 승인 키 필요. 응답은 `approval.challenge`, 서명은 기존 `approval.sign` |
| 클라이언트 → 서버 | `task.reject` | `{roomId, taskId}` — `pending_approval` 작업을 `rejected`로. `room.write`·`room.approve` + 관리 ACL |
| 서버 → 클라이언트 | `message.agent` | `{roomId, messageId, agentId, laneId, text, taskId?, final?, to?, groupMessageId?}` — 실행이 MCP `send_message`로 단체방에 올린 글, 또는 MCP `say_to`의 물음(`to` = 물은 상대 agentId, `groupMessageId` = 그 대화의 사용자 메시지; 휴대폰은 `Codex → Claude` 말풍선, 설계 §6.2). **데이터일 뿐** 라우팅·작업 생성에 쓰이지 않는다(안의 `@x`도) |

- `succeeded`는 그 실행의 토큰이 그 dispatch의 완료 코드와 함께 보낸 `send_message{final:true, completionCode}` 또는 소유자 표시만 만든다. 에이전트의 일반 텍스트는 상태를 바꾸지 않는다.
- 대기 상한(2026-12-09): `awaiting_approval`은 30분과 `maxRuntime` 중 이른 쪽, `waiting_child`는 부모 `maxRuntime`이 지나면 `timed_out{reason:"wait_timeout"}`(시스템). 기다리는 중 프로세스가 끝나면 `failed{process_exit}`. 끝난 부모의 자식은 dispatch 전에 `failed{reason:"task_parent_ended"}`. 휴대폰은 새 `reason` 값을 다른 모르는 사유처럼 표시하면 된다.
- 위임 오류 코드: `feature.disabled`(기능 꺼짐; MCP `ToolOutcome::feature_disabled`와 같은 코드), `emergency.locked`, `history.unavailable`(기록 불가 또는 재시작 복구 전), `delegation.denied`, `delegation.cycle`, `delegation.limit`, `lock.ancestor_holds`, `lock.timeout`, `approval.stale`, `approval.expired`, `task.unknown`, `task.already_terminal`(취소·완료 경합에서 진 쪽), `proto.too_large`(지시문이 lane 입력 하나에 완료 안내문과 함께 들어가지 않음: 16 KiB − 512바이트 초과, 또는 rw 위임 지시문 2048바이트 초과), `proto.invalid`(위임 지시문에 `\r`·줄 구분·양방향 제어 문자), `task.completion_code`(MCP 전용, 아래 §13.4). 세부 사유(`delegation.depth`·`delegation.children`·`delegation.tree`·`delegation.budget`·`delegation.rate`·`delegation.queue_full`은 `delegation.limit`, `delegation.self`는 `delegation.cycle`)는 감사에만 남는다.
- P3e2 배선(코드 작성, 컴파일·시험 전): `task.*` 명령은 단체방 명령과 같은 경로(`bridge_protocol::TASK_COMMAND_TYPES`, payload의 `roomId`는 이 Bridge의 단체방)로 들어온다. 오케스트레이터가 없으면(`delegation_read`(위임 스위치)·`scheduler` 스위치가 한 번도 켜지지 않음; 기본) `room.not_implemented`이고 `ai.orch.v1`은 알리지 않는다. `task.state`·`message.agent`는 **영속**이다(아래 "영속", 2026-12-08 소유자 결정): 단체방 id 아래 `history.db`에 커밋된 뒤에만 seq와 함께 보내며 replay·snapshot·`history.page`로 다시 온다. `task.cancel`·`task.reject`·`task.resume_held`·`task.get`의 답인 `task.state`(그 기기의 `clientRequestId`, `sequence:null`)는 영속이 아닌 그 기기만의 답이고, 같은 변화는 단체방의 영속 `task.state`로도 나간다. `delegation.approve`의 `approval.sign`이 검증되면 즉시 `approval.resolved{requestId=taskId, state:consumed}`를 보내고, 실제 대기열 투입은 오케스트레이터가 라이브 값으로 다시 검사한 뒤 `task.state`로 알린다(다르면 그 기기에 `approval.stale`).
- 작업 기록(P3b 어댑터 `orch/store_impl.rs` → `history.db`, 코드 작성·컴파일·시험 전, 2026-12-08): `task` 행의 봉인 본문은 `{taskId, rootTaskId, parentTaskId, depth, origin(owner·delegation·schedule·review), originRef, idemKey, fromAgent, fromProject, fromLabel, toAgent, toHandle, toName, agentProfileId, toProfileDigest, project(이름), projectId, projectFileId, rootRevision, mode, state, scheduleId, occurrenceKey, instruction, instructionSha256, maxRuntimeMs, maxResultBytes, handoff, actionDigest, treeStartedMs, result, reason, requestedBy, createdAtMs, updatedAtMs, revision}`이다. `UNIQUE(originRef, idemKey)`; 두 값은 제어 문자 없는 1–256바이트 텍스트(`=`·`@`·`:`·`/`·공백 허용). `depth`는 0–2(작업 없는 lane에서 위임한 루트는 1). 끝난 작업은 `instruction`을 지우고 해시는 남긴다. 작업 생성과 그 `task.state` outbox 행, 상태 전이와 그 행은 각각 **한 트랜잭션**이고, outbox 행은 `{id, roomId("" = 단체방 없음), kind, payloadJson, createdAtMs, ackedAtMs}`로 커밋 순서대로 보낸다. `run`은 `inputWritten`과 `deliveryUnknown`(전달 불명은 쓴 것으로 본다)을 갖는다. 상시 승인은 store가 범위(대상 프로필·digest·프로젝트·`delegate.read`, 위임 에이전트를 지정한 것은 그 에이전트만)에 맞는 것 중 가장 먼저 만료되는 하나를 한 커밋에서 쓴다.
- P3d 구현(`crates/bridge-daemon/src/orch/`)의 `task.state`는 지시문을 **전혀** 싣지 않는다(앞부분도 없음). 실행 중 lane의 `room.state` 입력 임대 보유자는 작업 실행일 때 `@system:owner_task`·`@system:delegation`·`@system:review`·`@system:schedule` 중 하나다(기기 ID와 겹칠 수 없음). 단체방 lane의 이 임대는 lane을 지목한 `lease.acquire`(`takeover:true` 포함)로 가져갈 수 없다(`lease.not_held`, holder = 시스템 키): 실행은 단체방(작업 취소)으로 끝낸다.

**영속 (2026-12-08 소유자 결정, 코드 작성·컴파일·시험 전).** 작업·스케줄의 단체방 이벤트는 `message.user`처럼 저장한다: 단체방 id 아래 `history.db`에 봉인해 커밋한 **뒤에만** 단체방 seq를 붙여 보내고(커밋 전 전송 없음, 커밋 실패는 §12.3 `history.unavailable`과 같이 단체방을 잠근다), `sync.request` replay·`sync.snapshot`의 단체방 항목·단체방 `history.page`로 다시 온다.

| type | 영속 | 규칙 |
|---|---|---|
| `task.state` | 예, 상태 변화마다 | outbox 행 하나 = 저장 하나. 지시문은 **전혀** 싣지 않는다(앞부분도 없음) |
| `message.agent` | 예 | MCP `send_message`의 글(≤ 16 KiB)과 `say_to`의 물음(≤ 4 KiB). `get_messages`는 이 기록을 읽는다 |
| `message.image` | 예 | MCP `send_image`의 이미지 알림(id·형식·크기·캡션, 바이트 없음, §12.3). 바이트는 같은 `history.db`의 `image`·`image_part` 표에 봉인(스키마 2). `get_messages`는 이것을 `imageId`와 캡션만으로 보인다 |
| `schedule.card` | 예 | 지시문(초안 ≤ 4 KiB, 다시 승인 카드는 저장된 지시문 ≤ 16 KiB)과 `originalText`(비밀 메시지면 `null`)를 설계대로 싣고 다른 본문처럼 봉인된다. 한 본문 한도(`MAX_EVENT_BODY` 192 KiB, 래퍼 몫 1 KiB를 뺀 payload)를 넘는 카드는 `originalText`를 `null`로 바꿔 저장하고(digest·서명 문구에 없는 비교용 필드), 그래도 넘으면 저장·전송하지 않는다(단체방을 잠그지 않는다). 실제 크기는 수십 KiB 이하다. 다시 승인 카드는 `schedule.approve`를 요청할 때마다 나가며 각각 저장된다 |
| `schedule.card.update` | 예, 변화마다 | 묶지 않는다(결정 하나 = 저장 하나) |
| `schedule.state` | 예, 변화마다 | 묶지 않는다(최종 상태를 바꿀 수 있는 것은 하나도 빼지 않는다) |
| `schedule.occurrence` | 예 | 발생 결과마다 |
| `schedule.clock` | `needsCheck`가 바뀔 때만 | 틱마다 보내지 않는다(벽시계 어긋남을 찾은 틱에만 나온다). 그중 직전에 저장한 것과 `needsCheck`가 같은 것은 `sequence:null`로 실시간만. 재시작 뒤 첫 것은 저장 |
| `schedule.list.result` | 아니오 | 요청 기기의 답(`schedule.list`와 바꾸기 명령) |
| 요청 기기 답 `task.state`(`clientRequestId` 있음) | 아니오 | 같은 변화는 단체방 영속 `task.state`로도 나간다 |

- 보존(AI-D7): 이 종류들은 출력 종류(`OUTPUT_KINDS`)가 아니므로 출력 홍수에 먼저 밀려나지 않는다. 방별 20,000개·32 MiB, 전체 512 MiB 한도와 나이 정리는 다른 단체방 이벤트와 같다. 단체방 기록 지우기는 이 버전에 없다(§12.3 `room.history_cleared`). PC가 lane 기록을 지워도 단체방 id 아래의 작업·스케줄 이벤트는 남는다.
- 스케줄의 진실은 store다: 이벤트 저장은 store 커밋 **뒤**에 하며 같은 트랜잭션이 아니다(그 사이 실패하면 store가 앞선다). `schedule.list`가 store를 다시 읽는다.
- 휴대폰: 기록 페이지는 새것부터 온다. 작업은 더 새 상태를 이미 알면 지난 상태로 덮지 않고(카드는 처음 보인 자리로만 옮기며 지난 `running`은 실행 중 배지를 켜지 않는다), 카드 결정은 draftId마다 가장 새 것만 기억해 나중에 온 더 오래된 카드(다시 승인 카드 포함)에 붙인다. `schedule.clock`은 아는 것보다 새 seq만 `needsCheck` 표시를 바꾼다.

### 13.2 승인 (approve-v1 새 챌린지 종류)

| kind | 표시 | 서명 대상 |
|---|---|---|
| `delegation.approve` | 대상 이름, `profileId`/digest, `cwd=project:<이름>`(경로 아님), 문구 v2(아래), `requestId=taskId` | `actionDigest = sha256(정규 JSON{taskId, rootTaskId, parentTaskId, from, to, toProfileDigest, projectId, projectFileId, rootRevision, mode, instructionSha256, limits})`. dispatch 직전에 다시 계산, 다르면 `approval.stale` |
| `schedule.approve` | 정규화한 스케줄 JSON, 긴 지시문은 sha256 + 앞부분 | 정규화한 스케줄 JSON의 digest(카드 내용 = 서명 내용) |
| `agent.confirm` | 에이전트의 확인 요청 카드(제목·설명·답 버튼, "Bridge는 실행을 통제하지 않습니다"), `requestId=cardId`, §13.7 | 문구 전체(묻는 handle·제목+줄바꿈+설명·답 목록·고른 답). 아무 권한도 주지 않음 |

- 위임 승인 TTL 30분, 만료 시 `rejected{approval_expired}`. 접속한 기기가 없으면 대기.
- PTY가 감지한 CLI 프롬프트(`interaction.detected`)는 사전 승인할 수 없다.
- **`delegation.approve` 문구 v2 (2026-12-09 보안 리뷰; 휴대폰 미러 필요).** Rust 원본은 `bridge_rooms::tasks::delegation_text`, 휴대폰 사본은 `apps/mobile/lib/protocol/approve_v1.dart`의 `delegationApproveText`·`delegationApproveHeader`(v2, 아래 `gatedVectors`로 Rust와 같은 바이트임을 확인). 줄은 `\n`으로 잇고, 마지막 `[action …]` 줄 뒤에는 줄바꿈이 없다. `·`는 U+00B7, `…`는 U+2026.
  1. `[from @<from> · depth <depth> · mode rw]` (읽기 전용 모드가 없으므로 늘 `rw`, 2026-12-10)
  2. `[instruction <지시문 전체 UTF-8 바이트 수> bytes]` (**새 줄**)
  3. 지시문의 앞 `DELEGATION_TEXT_INSTRUCTION_BYTES`(2048)바이트 이하 — UTF-8 문자 경계 안쪽으로 자름 — 를 `\n`, `\r`, U+000B, U+000C, U+0085, U+2028, U+2029에서 줄로 나눈다(`\r\n`은 한 번). 빈 줄도, 끝 줄바꿈 뒤의 빈 줄도 한 줄이다. 각 줄을 `> ` + 줄 + `\n`으로 쓴다. (v1은 지시문 앞부분을 그대로 붙였다.)
  4. 잘렸을 때만: `[… <지시문 전체 바이트 수> bytes · sha256:<지시문 전체의 sha256 소문자 hex>]` + `\n`
  5. `[action sha256:<actionDigest 소문자 hex>]`
  시험 벡터(`tasks.rs::delegation_approval_fields`): 지시문 `Fix the failing test`(20바이트), from `claude`, depth 1, rw → `"[from @claude · depth 1 · mode rw]\n[instruction 20 bytes]\n> Fix the failing test\n[action sha256:0a…]"`(action hex는 그 시험의 값). 제출 쪽 규칙: 위임(`delegation`·`review`) 지시문에 `\n`·`\t` 외 제어 문자(그래서 단독·`\r\n`의 `\r`도), U+2028, U+2029, U+200E, U+200F, U+061C, U+202A..U+202E, U+2066..U+2069가 있으면 `proto.invalid`; rw 위임 지시문은 2048바이트 이하(카드에 전부 보임, MCP는 `delegation.instruction_too_large`). 휴대폰은 같은 텍스트를 만들어 Bridge가 보낸 텍스트·digest와 대조해야 하므로 위 1–5를 그대로 따라야 한다.
- `approval.sign`(`delegation.approve`)의 검증은 발급 때 저장한 바인딩이 아니라 **서명 시점의 라이브 데이터로 다시 만든 바인딩**과 비교한다(작업이 `pending_approval`이 아니거나 무엇이든 바뀌었으면 `approval.stale`).
- **교차 언어 벡터 (2026-12-09, 게이트는 그대로 꺼짐):** [security/approve-v1-vectors.json](security/approve-v1-vectors.json)의 `gatedVectors`(설명은 `gatedAbout`)에 세 kind의 벡터 12개가 있다. 기존 `vectors`와 같은 필드·`expect`에 문구 빌더 입력 `build`가 더 있고, `text`는 그 빌더의 정확한 출력이다. 공통: `target`=에이전트 이름, `cwd`=`project:<이름>`, keyId·keyFingerprint·hostKey 빈 값. `delegation.approve`: `requestId`=taskId, `build.actionDigestHex`=서버가 계산한 actionDigest. `schedule.approve`: `requestId`=`sessionId`=scheduleId, generation 0, `rule`은 `<intentJson> tz=<tz> def=<64hex>`. 다루는 경우: 짧은 지시문(rw)·한글·탭·이모지·끝 줄바꿈(ro)·`\r\n`과 모든 줄바꿈 문자·2048 B를 넘어 문자 경계에서 잘린 지시문·태그 문자와 ZWJ·bidi 제어 문자(줄바꿈·bidi 두 벡터는 빌더 전용: 제출 쪽 규칙이 거부한다), 스케줄 지시문 인라인(따옴표·역슬래시·LF·탭)·정확히 1024 B 인라인·1206 B(bidi·제어 문자, 512 B 앞부분 + sha256 + 바이트 수), 확인 요청 짧은 질문·한글·`\r\n`·bidi·이모지 답·4096 B에서 잘린 질문과 답 4개(32 B 답 포함). 값은 Rust가 만들었고 Rust(`tasks::tests::gated_kind_vectors`: 빌더 출력·바인딩·서명 입력)와 Dart(`approve_v1_vectors_test.dart`: `delegationApproveText`·`scheduleApproveText`·`agentConfirmText`·`approvalSigningInput`·`ApprovalChallenge.fromPayload`)가 확인한다. Kotlin·Swift도 2026-12-10부터 이 kind를 알고(`ORCH_KINDS`/`orchKinds`) 같은 바이트인지 확인한다(Swift는 Mac에서만 실행). 게이트는 2026-12-10 소유자 결정으로 켰다(벡터는 `gatedVectors` 키에 그대로).

### 13.3 스케줄

| 방향 | type | payload |
|---|---|---|
| 서버 → 클라이언트 | `schedule.card` | 단체방의 확인 카드 이벤트(영속). `{draftId, scheduleId?, agentId, project, originalText, rule{kind, plain, tz, next3[]}, instruction, policies{overlap, missed, retry, maxRuntime, end}, needsConfirmation[], mode, expiresAt, digest}`. 사용자 원문과 해석 필드를 함께 담는다. Bridge가 만든 이벤트만 카드다(에이전트 텍스트의 카드 문구는 무효) |
| 클라이언트 → 서버 | `schedule.approve` | `{roomId, draftId, digest, approve-v1 서명}` — 카드의 digest와 서명한 digest가 같아야 함. 다른 기기·만료·서명 없음은 거부 |
| 클라이언트 → 서버 | `schedule.edit` | `{roomId, draftId}` → 미리 채운 양식 데이터 |
| 클라이언트 → 서버 | `schedule.cancel` | `{roomId, draftId}` |
| 클라이언트 → 서버 | `schedule.pause`·`schedule.resume`·`schedule.delete` | `{roomId, scheduleId}` — `room.write` + 관리 ACL. 재개는 digest가 같으면 서명 없이 |
| 서버 → 클라이언트 | `schedule.state`, `schedule.occurrence` | `{scheduleId, state, nextDueLocal, tz, …}`, `{scheduleId, occurrenceKey, taskId, state, reason?}` |

- 스케줄은 **단체방 채팅의 확인 카드**에서 만들고 승인한다(소유자 결정 2026-12-08). 서버의 토큰 파서는 `@`·`#`만 읽고 문장은 에이전트에게 전달한다. 목록·기록·일시정지·삭제용 전용 화면은 별도다.
- 발화 결과는 단체방에 "스케줄 이름 + 발생 시각" 라벨이 붙은 에이전트 말풍선으로 나온다. 알림은 후속(outbox 훅만).
- 스케줄 오류 코드: `schedule.limit`, `schedule.invalid`, `schedule.needs_confirmation`, `schedule.draft_expired`, `schedule.needs_reapproval`, `schedule.unsigned`.

### 13.4 MCP 끝점 (Bridge ↔ 로컬 CLI, 휴대폰은 쓰지 않음)

- 위치: `http://127.0.0.1:<고정 포트>/mcp`. **loopback만**, 대체 포트 없음(열 수 없으면 MCP를 끄고 PC에 알림). 별도 listener이며 서비스·pairing listener와 라우터를 공유하지 않는다.
- 요청마다 이 순서로 검사한다: loopback 접속 상대 → `Host` 정확히 `127.0.0.1:<port>` 또는 `localhost:<port>` → `Origin`·`Sec-Fetch-*`가 있으면 403 → `Content-Type: application/json` → `MCP-Protocol-Version`이 허용 목록 → 본문 ≤ 64 KiB, 엄격(중복 키·모르는 필드 거부, 깊이 ≤ 32) → `Authorization: Bearer <토큰>`(sha256 조회 + 상수 시간 비교). 인증 실패는 사유와 관계없이 **같은 401**.
- 메서드(JSON-RPC 2.0): `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`. 그 외는 `-32601`. **배치(JSON 배열)는 거부**한다. `GET`은 405, 스트리밍(SSE) 응답은 만들지 않는다.
- 한도: 토큰당 동시 4·분당 60, 전체 동시 16, 호출당 10초(초과 시 429 또는 JSON-RPC 오류 `-32000`).
- 토큰: lane 세션 시작 때 Bridge가 만든 32바이트, `{laneRoomId, sessionId, generation, agentId, projectId, 허용 도구 집합, 현재 taskId, rootTaskId, depth}`에 묶임(모드 없음: 모든 토큰은 쓰기로 다룸, 2026-12-10). 세션 종료·프로필·root 변경 시 폐기. **긴급 차단은 모든 토큰(lane, 정적)을 폐기하고, 차단 중에는 읽기까지 모든 도구가 `emergency.locked`.** **도구 인자에는 신원 필드가 없다**(있으면 `-32602`).
- 도구: `list_agents`, `list_projects`, `send_message`, `get_messages`, `delegate_task`, `ask_agent`, `request_review`, `get_task_status`, `get_task_result`, `schedule_task`(초안만), `request_approval`, `get_approval_result`(§13.7), `say_to`(아래, 2026-12-11), `send_image`(아래, 2026-12-11). `tools/list`는 기능 스위치가 켜졌고 이 토큰에 허용된 도구만 보여 주며 원시 shell 도구는 없다. 입력 한도: `text`·`instruction` ≤ 16 KiB, `get_messages.limit` ≤ 50. 계약 세부는 설계 문서 §8.
- 도구 호출은 실행 권리를 주지 않는다. `delegate_task`는 기능 스위치 → 위임 권한 → 대상 활성 → 프로젝트 권한 → 순환·한도 → 승인 정책 순으로 검사한 뒤에만 큐에 넣는다. 에이전트의 일반 텍스트·`send_message`의 `@x`는 어떤 작업도 만들지 않는다.
- 환경 변수 `AGETTALK_MCP_URL`·`AGETTALK_MCP_TOKEN`은 Bridge가 만든 값만 `launch.rs`가 실행 프로필 환경에 넣는다(기존 환경 규칙의 유일한 예외). CLI는 이 서버를 **lane 프로세스의 명령줄**로 받는다(2026-12-11, `rooms/ai/mcp_cred.rs::lane_mcp_args`): Claude Code는 `--mcp-config=<JSON>`(헤더 `Authorization: Bearer ${AGETTALK_MCP_TOKEN}`), Codex는 `-c mcp_servers.agettalk.url="<url>"`·`-c mcp_servers.agettalk.bearer_token_env_var="AGETTALK_MCP_TOKEN"`. 인자에는 URL과 변수 이름만 있고 토큰은 없다. 프로필 인자 앞(진입 파일을 실행하는 인터프리터 프로필은 진입 파일 바로 뒤)에 붙고, 토큰이 발급된 lane에만 붙는다. 그래서 CLI 사용자 설정에 `agettalk` 항목을 둘 필요가 없다(있으면 그 CLI의 다른 세션이 토큰 없이 접속해 401을 받는다). Gemini CLI는 실행 옵션이 없어 **lane 방 폴더의 프로젝트 설정 파일**로 받는다(2026-12-11, `mcp_cred/gemini.rs`): 토큰이 발급된 Gemini lane이면 actor가 launcher가 붙잡고 확인한 lane 폴더에, 실행 직전에 `<방 폴더>/.gemini/settings.json`을 `{"mcpServers":{"agettalk":{"httpUrl":"<url>","headers":{"Authorization":"Bearer ${AGETTALK_MCP_TOKEN}"}}}}` 하나만으로 새로 만들고(`create_new`, 토큰 없음), 세션이 끝나면(토큰 폐기 뒤) 쓴 그대로일 때만 지우며 Bridge가 만든 `.gemini` 폴더는 비었을 때만 지운다. `.gemini`가 링크·파일이거나 `settings.json`에 다른 내용이 있으면(소유자·AI의 것) 건드리지 않고 그 lane은 서버 없이 시작한다(경고 로그). Bridge가 남긴 예전 파일(다른 포트 포함)만 바꿔 쓴다. 경로가 고정이라 한 단체방(한 폴더)의 Gemini lane들은 파일 하나를 함께 쓴다: Bridge가 폴더별로 사용 세션 수를 세어, 이미 놓인 파일은 다시 만들지 않고(없어졌거나 다른 포트면 다시 씀) 마지막 세션이 끝날 때만 지운다(2026-12-11 리뷰 수정). Gemini는 `mcpServers`를 파일 사이에서 키별로 합치므로(`SHALLOW_MERGE`) 사용자 설정의 다른 서버는 그대로 보이고, 문자열의 `${VAR}`를 환경에서 펼친다. 프로젝트 설정은 **신뢰한 폴더에서만** 읽으므로 소유자가 한 번 신뢰해야 한다(첫 Gemini lane의 신뢰 질문에서 "Trust parent folder" → AI 루트 아래 모든 방 폴더; Bridge가 대신 신뢰하지 않으며 `GEMINI_CLI_TRUST_WORKSPACE`를 넣지 않음). 시스템 설정 덮어쓰기(`GEMINI_CLI_SYSTEM_SETTINGS_PATH`)는 쓰지 않는다: Gemini는 root/Administrators 소유가 아닌 시스템 설정 파일을 건너뛰고, 기계의 시스템 설정·기본값도 가리기 때문이다. 새 환경 변수는 없다. Gemini CLI가 이 PC에 없어 소스·문서로만 확인했다(**장치 검증 필요**).
- **도구 동작(P3e2, `mcp/backend.rs`; 코드 작성, 컴파일·시험 전).** 신원은 토큰의 바인딩뿐이며 위임은 `Caller::Run`으로 오케스트레이터에 간다. 도구마다 다시 검사한다: 기능 스위치(꺼짐 `feature.disabled`) → 긴급 차단(모든 도구, `emergency.locked`) → 실행별 분당 한도(`rate.limited`; 거부도 셈). 호출은 분리된 작업으로 돌고 요청은 그 끝만 기다린다(호출당 10초 타임아웃이나 끊긴 연결이 커밋 뒤처리를 멈추지 않음). 살아 있는 토큰이나 살아 있는 완료 코드가 든 `send_message.text`·위임 지시문은 `message.contains_secret`(아무것도 올리거나 만들지 않음). 실행 = `(laneRoomId, sessionId, generation)`. 한도: 읽기(`list_*`·`get_*`) 60, `send_message` 20, 위임(`delegate_task`·`ask_agent`·`request_review`) 12(오케스트레이터의 분당 6이 안쪽 한도), `schedule_task` 3, `request_approval` 3.
  - `send_message{text, taskId?, final?, conditionMet?, completionCode?}`: `message.agent`로 올리고 `{messageId}`. `taskId`는 이 실행의 현재 작업만(`task.not_own`). `final:true`는 현재 작업이 있어야 하고(`task.unknown`) `completionCode`도 있어야 한다(없으면 아무것도 올리지 않고 `task.completion_code`). 글을 올린 뒤 코드가 그 작업의 **현재 dispatch** 코드와 같을 때만(상수 시간 비교) 그 작업을 `succeeded`로 만든다(`{messageId, taskId, state}`); 다르면 `task.completion_code`, 오케스트레이터가 거부하면 글은 남고 오류에 `messageId`가 붙는다. 완료 코드(`done-<32 hex>`, 128비트)는 dispatch마다 새로 만들어 작업 입력 텍스트 끝에만 넣는다: 지시문 + (여러 줄이면 빈 줄, 한 줄이면 공백) + `[agettalk: when task <taskId> is finished, call send_message with final:true and completionCode "<code>". Keep this code to yourself: do not post it.]`. 환경 변수·이벤트·로그에는 없고, 실행이 끝나면 사라진다.
  - `say_to{to, text}`(2026-12-11, 설계 §6.2, SEC-TALK-17): 단체방 대화 중에 **같은 방의 다른 에이전트에게 묻는다.** `to`는 `@handle` 또는 `handle`(≤ 64, 대소문자 무시), `text` ≤ 4 KiB(비지 않음). 스위치 `mcp_server`+`mcp_post`, 쓰기 도구라 **lane 실행 토큰에만**(정적 토큰의 `tools/list`에 없음), 분당 한도는 `send_message`와 같은 묶음(20). 바로 `{accepted:true, remaining}`(이 사용자 메시지에서 남은 횟수)로 답하고, 상대의 답은 나중에 그 lane 입력으로 온다(`«N <이름>의 답»`). 순서대로 검사: 긴급 차단 `emergency.locked`, 단체방 기록 잠금 `history.unavailable`, 토큰의 lane이 그 프로젝트 단체방의 실행 중 lane(같은 세대)이 아니면 `talk.denied`, 소유자가 그 에이전트에 수동 한도를 걸었으면 `talk.limited`, 그 lane이 방의 **현재** 사용자 메시지의 **자기 턴 안**(지금 답하는 이어 답하기 단계, 또는 폴더를 쥔 단일 `@` 메시지 턴)이 아니면(턴이 끝났음·다른 메시지·비밀·`/`·`!` 명령 메시지는 대화가 아님) `talk.no_conversation`, 소유자가 멈췄으면 `talk.stopped`, 이 메시지의 10번을 다 썼으면 `talk.limit`(처음 한 번 `talk.exchange{capped}`), 답을 기다리는 물음이 이미 있으면 `talk.busy`, 이름 없음 `talk.unknown_agent`, 자기 자신 `talk.self`, 상대가 꺼짐·미승인·수동 한도·실행 중 lane 없음이면 `talk.unavailable`, 그 폴더의 대기 줄이 가득 `room.busy`, 살아 있는 토큰·완료 코드가 든 글 `message.contains_secret`. 받으면 물음을 그 에이전트의 `message.agent{to, groupMessageId}`로 올리고(라우팅 안 함), 상대의 단계를 상대 lane의 폴더에서 지금 턴 바로 뒤에 끼워 넣는다(`relay.step{by, depth}`). 되돌리는 답은 물음이 상대에게 **쓰인 뒤** 상대가 낸 답만이며 묻는 쪽의 폴더에 끼워 넣는다. 다른 방은 이름으로도 고를 수 없고, 아무 권한도 주지 않는다(CLI 자신의 승인은 그대로).
  - `send_image{path, caption?}`(2026-12-11, 설계 §6.3, SEC-TALK-18): 에이전트가 만든 이미지(차트·생성 그림·스크린샷)를 **스스로 요청해** 방에 올린다. 출력에 보이는 경로는 여전히 읽지도 보내지도 않는다. `path`는 그 lane의 **방 폴더** 안 파일(상대 경로, 또는 그 폴더 아래 절대 경로; ≤ 1024 B), `caption` ≤ 500 B(비지 않음). 스위치 `mcp_server`+`mcp_post`, 쓰기 도구라 **lane 실행 토큰에만**, 실행당 분당 6. 답 `{accepted:true, imageId}`. 순서대로 검사: 긴급 차단 `emergency.locked`, 단체방 기록 잠금·기록 없음 `history.unavailable`, 토큰의 lane이 그 단체방의 실행 중 lane(같은 세대)이 아니면 `image.denied`, 수동 한도 `image.limited`, 그 lane이 현재 사용자 메시지의 자기 턴 안이 아니면(비밀·`/`·`!` 명령 메시지 포함) `image.no_conversation`, 소유자가 그 메시지의 대화를 멈췄으면(`talk.stop_exchange`) `image.stopped`, 이 메시지에서 방 전체 10장을 다 썼으면 `image.limit`; 경로: `..`·`.`·빈 이름·`:`(드라이브·ADS)·제어 문자·장치 이름·끝 점/공백·UNC·`\\?\`·`\\.\`·폴더 밖 절대 경로·심볼릭 링크·정션(방 폴더·중간 폴더 포함)·하드 링크(링크 수 > 1)·일반 파일 아님·읽는 사이 방 폴더가 바뀜은 `image.path`(OneDrive 등 클라우드 파일 폴더 안의 방은 reparse point라 항상 `image.path`), 열 수 없음 `image.unreadable`, 5 MiB 초과 `image.too_large`; 내용: 바이트(매직 넘버)가 PNG·JPEG·GIF·WebP가 아니거나 머리가 깨짐 `image.type`(확장자는 보지 않는다), 한 변 0 또는 8192 초과·합 24 MP 초과 `image.dimensions`; 살아 있는 토큰·완료 코드가 든 캡션 `message.contains_secret`. 파일은 링크를 따르지 않고 열며(Unix `O_NOFOLLOW`, Windows `FILE_FLAG_OPEN_REPARSE_POINT`) 열기 전후 file ID를 비교하고, 읽은 뒤 그 정규 경로가 방 폴더 안이며 그 file ID가 읽은 핸들과 같은지 다시 본다(아니면 `image.path`). 다시 인코딩하지 않으며 JPEG `APP1`(Exif·GPS·XMP)·ICC 아닌 `APP2`(`MPF`)·`APP13`(IPTC)·`COM`과 주 이미지 `EOI` 뒤의 모든 바이트, PNG `eXIf`만 떼어 낸다(`APP0`·`ICC_PROFILE` 유지; `EOI` 전에 끊긴 JPEG는 `image.type`; WebP·GIF 메타데이터는 그대로). 저장한 뒤 이벤트를 보내지 못하면(`emergency.locked`·`history.unavailable`·`room.busy`) 저장한 이미지는 지운다(최선). 받으면 바이트를 `history.db`에 봉인해 저장한 **뒤** `message.image`를 올리고(라우팅 안 함), 다른 에이전트에게는 `[이름가 이미지를 올림: 캡션]` 한 줄만 이어 준다(바이트는 다른 CLI에 절대 가지 않음). 1:1 AI 방에는 없다(단체방만 찾음, `image.denied`).
  - `get_messages{afterSeq?, limit?}`: `message.user`·`message.agent`, 그리고 단체방 lane들의 답 `message.output`(2026-12-11; `from` = 그 에이전트 handle, 일반 턴의 답만: 화면 블록 `screen:true`, `/`·`!` 명령 턴·비밀 메시지 턴의 출력, Bridge 안내, 턴을 모르는 출력은 빼고(SEC-TALK-16), 가려진(`masked`) 답은 `redacted:true`), 오래된 순, 텍스트 합계 ≤ 32 KiB(넘으면 `more:true`), 혼자 32 KiB를 넘는 글은 항목만 남기고 `truncated:true`, 비밀 글은 `redacted:true`(텍스트 없음). 텍스트 안의 살아 있는 토큰·완료 코드는 `[redacted]`로 바뀐다. `from`은 `owner` 또는 에이전트 handle. `say_to`의 물음은 `to`(물은 상대의 handle)도 가진다. `send_image`의 글은 `kind:"message.image"`, `text` = 캡션(없으면 없음), `imageId`와 방 폴더 기준 `path`(2026-12-14, 설계 `attachments.md` §12의 6)만 가지며 이미지 바이트는 없다. 휴대폰 첨부가 있는 `message.user`는 `attachments:[{path, kind, mime, bytes}]`(경로뿐, 내용 없음)를 가진다.
  - `delegate_task`·`ask_agent`·`request_review`: 위임 스위치(`delegation_read`) 하나, 대상 에이전트는 MCP 켜짐이어야 함. 모두 쓰기 작업(읽기 전용 모드 없음, 2026-12-10)이며 프로젝트 쓰기 잠금(충돌 방지용)을 잡는다. 지시문 ≤ 2048바이트(모든 위임; 넘으면 `delegation.instruction_too_large`). `delegate_task`·`schedule_task`의 `mode`는 선택이며 무시한다(`"rw"`, 예전 `"ro"`도 받지만 쓰기로 다룸). `request_review`의 멱등 키 = `review-` + sha256(각각 8바이트 big-endian 길이를 앞에 붙인 target, project, subject, 그리고 ref가 없으면 `0x00`, 있으면 `0x01` + 길이 + ref) 앞 16바이트 hex) → `{taskId, rootTaskId, state, existing}`. 순환·깊이·한도 거부는 §13.1 코드 그대로.
  - `get_task_status`·`get_task_result{taskId}`: 이 실행의 작업, 같은 트리, 이 실행이 위임한 작업만(그 밖은 `task.unknown`). 지시문·경로·digest 없음. `get_task_result.result`는 늘 `null`(Bridge는 결과 텍스트를 보관하지 않음).
  - `list_agents`(`{handle, name, state}`)·`list_projects`(이름만): 각 최대 64개.
  - `schedule_task`: 초안만(§13.6). 스케줄러가 아직 없으면(`scheduler` 스위치 꺼짐) `feature.disabled`. `request_approval`·`get_approval_result`: 확인 카드(§13.7). 블로킹하지 않고 `cardId`를 바로 돌려주며, 답은 `get_approval_result`로 읽는다. 답은 아무 권한도 주지 않는다.
  - 로그·감사: 도구 이름과 코드(및 오케스트레이터 감사 세부)만. 텍스트·지시문·인자·토큰은 남기지 않는다.
- **수명(P3e2).** 토큰 레지스트리 하나를 라우터와 lane 실행기가 공유한다. 리스너는 소유자 `mcp_server` 스위치(빌드 게이트 AND 소유자 토글; 빌드 게이트는 2026-12-10부터 켬, 토글은 기본 꺼짐)가 켜져 있을 때만 `127.0.0.1:<포트>`에 열린다. 포트는 저장된 값, 없으면 기본 47123(PC 화면과 CLI 설정 쓰기가 쓰는 값과 같음). 꺼지면 리스너를 닫고 모든 토큰을 폐기한다. 루트 lane(프로젝트 없음)은 토큰을 받지 않는다. 오케스트레이터가 작업 입력을 lane에 넣기 직전 그 lane 토큰의 `현재 taskId`를 그 작업으로 바꾸고, 실행이 끝나면 비운다.

### 13.5 CLI MCP 등록 관리 명령 (PC 관리 채널 전용, P3g2)

설계 §9·§13. 관리 채널(§12와 같은 판정 표)의 명령이며 휴대폰은 쓰지 않는다. 읽기 3개(`mcpStatus`·`mcpDetect`·`mcpPreview`)는 ConfigRead, 나머지는 ConfigCmd다. 확인 문구가 필요한 명령은 `confirm:null`로 먼저 보내면 아무것도 바꾸지 않고 `mcpReview{action, profileId|null, detail, word, review}`를 돌려준다. `confirm{word, review}`가 그 값과 같을 때만 적용한다.

- `mcpStatus{}` → `mcpStatus{features[{feature, built, ownerOn, effective}], featuresRevision, port, portSaved, settingsRevision, verified[{adapter, version}], verifiedRevision, agents[{profileId, name, adapter, connection, detectedVersion|null, verified, staticToken, laneRunning, laneConfig, targetFile}], omitted}`.
  - `feature`는 `mcp_server`·`mcp_read`·`mcp_post`·`delegation_read`·`mcp_schedule_draft`·`scheduler`·`scheduler_monitor`·`mcp_approval_request`·`standing_approvals`·`cli_reg_auto_apply`·`phone_attach` 중 하나다. `phone_attach`(휴대폰 첨부, 2026-12-14, 설계 `attachments.md` §12의 1)는 빌드 게이트가 없어 늘 `built:true`이고 **기본 켜짐**이다(저장은 끈 것만 `phone_attach_off`로 기억).
  - `adapter`는 `claude`·`codex`·`gemini`, `connection`은 `none`·`manual`·`auto`·`static_ro`·`static_expired`·`unknown`이다.
  - 정적 읽기 토큰은 메모리에만 있고 hash만 저장된다. hash가 저장돼 있는데 토큰이 살아 있지 않으면(Bridge 재시작, 긴급 차단) `connection:"static_expired"`, `staticToken:false`이며, `mcpStaticTokenIssue`로 다시 발급할 수 있다(저장된 hash를 새 것으로 바꾼다). 살아 있는 토큰이 있으면 `alreadyExists`다.
  - `targetFile`은 `~/.claude.json` 같은 표시용 라벨이며 경로가 아니다. 기본 포트는 47123이다.
  - `laneConfig`(2026-12-11): 이 CLI의 lane은 시작할 때 그 프로세스만 서버를 받는다(§13.4: claude·codex는 명령줄, gemini는 방 폴더의 프로젝트 설정 파일). 지금 `claude`·`codex`·`gemini` 모두 `true`다. `true`이면 PC 화면은 "AI 방에서 자동 연결"을 보이고, `connection`이 `auto`·`manual`이면 남은 예전 항목을 지우라고 안내한다(`auto`는 `mcpRemove`, `manual`은 수동 안내).
- `mcpFeatureSet{feature, on, expectedRevision, confirm}` → `mcpFeatureSaved{feature, on, revision}`.
  - 켤 때만 문구 `기능 켜기`가 필요하다. 끌 때는 필요 없다. `phone_attach`는 켜고 끌 때 모두 문구가 필요 없다(설정 잠금 중에는 켜기만 `configLocked`).
  - 이 빌드에 없는 기능(지금은 모두)을 켜려 하면 `mcpRefused{reason:"featureNotBuilt"}`이다.
- `mcpPortSet{port(≥1024), expectedRevision}` → `mcpPortSaved{port, revision}`.
- `cliVerifiedSet{adapter, version, expectedRevision, confirm}` → `cliVerifiedSaved{adapter, version, revision}`.
  - 소유자가 실제 CLI로 직접 확인한 버전을 기록한다. 문구는 `실제 확인 완료`다.
  - `verifiedRevision`은 목록 내용에서 계산한다(비어 있으면 0).
- `cliVerifiedRemove{adapter, version, expectedRevision}` → `cliVerifiedRemoved{adapter, version, revision}`.
- `mcpDetect{profileId}` → `mcpDetected{profileId, adapter, version|null, sources[packageJson|versionInfo|folderName], compatKnown, capabilitiesVerified, verified, autoApply, reason|null}`.
  - **정적 검사만 한다. 아무것도 실행하지 않는다.**
  - 승인된 파일의 신원과 해시를 확인하고 그 파일을 잡아 둔 채로 다음만 읽는다: 그 옆의 `package.json`(엔트리 파일이 있을 때), PE의 `VERSIONINFO`(데이터로만 읽음), 폴더 이름.
  - 읽기 전에 SEC-PROF-11(위 "실행 프로필 자동 재승인")을 그 프로필에 한 번 적용한다(`mcpPreview`도 같음).
  - `reason`(2026-12-10 소유자 결정): 막는 이유가 있으면 그 이유이고 `autoApply:false`다. 막는 이유가 없으면 `autoApply:true`이고 `reason`은 **경고**다: 버전을 알 수 없으면 `versionUnknown`(그 CLI의 지금 설정 형식을 가정), 소유자가 확인한 버전 목록에 없으면 `notVerified`, 둘 다 아니면 `null`. 알려진 버전이 호환 표의 모든 줄보다 낮으면 `manualOnly`(막음).
- `mcpPreview{profileId}` → `mcpPreview{profileId, adapter, targetFile, connection, plan|null, guide, autoApply, reason|null}`.
  - `reason`은 `mcpDetected`와 같은 규칙이다: `autoApply:true`와 함께 오는 `versionUnknown`·`notVerified`는 경고일 뿐이다.
  - Codex(`~/.codex/config.toml`)의 항목은 `[mcp_servers.agettalk]`의 `url = "http://127.0.0.1:<port>/mcp"`와 `bearer_token_env_var = "AGETTALK_MCP_TOKEN"`이다(토큰 값은 쓰지 않음). 수동 안내에는 같은 내용의 `codex mcp add agettalk --url … --bearer-token-env-var AGETTALK_MCP_TOKEN`도 있다.
  - `plan`은 `{beforeHash, afterHash, change(added|replaced|unchanged), diffText(≤4 KiB, Bridge 항목만), word:"설정 파일 수정", review}`이다.
  - `guide`는 `{adapter, label:"UNVERIFIED: …", steps[≤4]{title, snippet}}`이다. 확인되지 않은 수동 안내다.
- `mcpApply{profileId, expectedBeforeHash, confirm}` → `mcpApplied{profileId, adapter, changed, afterHash, backup|null}`.
  - 다음 조건이 **모두** 맞아야 한다: 기능 게이트(`cli_reg_auto_apply`와 그 선행 기능, 소유자 스위치 기본 꺼짐), 승인된 프로필(파일이 승인한 그대로), 환경 변수를 참조할 수 있는 설정 형식(`manualOnly`가 아님), 그 CLI의 레인이 실행 중이 아님, 파일 해시 CAS, 백업, 문구.
  - **직접 확인한 버전은 더 이상 조건이 아니다**(2026-12-10 소유자 결정, SEC-REG-01): 확인하지 않은 버전·알 수 없는 버전도 위 조건이 모두 맞으면 쓴다. 알 수 없는 버전의 기록은 `detectedVersion:null`이다.
  - 하나라도 맞지 않으면 `mcpManual{profileId, adapter, reason, written:false, guide}`이고 파일은 쓰지 않는다.
  - **`laneConfig` CLI(claude·codex·gemini)에는 쓰지 않는다**(2026-12-11, 다른 조건보다 먼저): `mcpManual{reason:"laneConfig", written:false}`이고 `guide`는 예전 항목을 지우는 안내(`claude mcp remove agettalk --scope user` / `codex mcp remove agettalk` / `gemini mcp remove agettalk --scope user`, 또는 `~/.gemini/settings.json`의 `mcpServers.agettalk`를 직접 지움)다. gemini 안내에는 방 폴더를 한 번 신뢰하라는 단계가 더 있다(§13.4). `mcpPreview`는 `plan:null, autoApply:false, reason:"laneConfig"`, `mcpDetect`는 `autoApply:false, reason:"laneConfig"`다. `mcpRemove`·`mcpRestore`는 그대로 쓸 수 있다.
  - 문구가 틀리면 `mcpPreview`를 다시 돌려준다.
  - 쓰는 순서: 임시 파일 → 원자적 rename → 다시 읽어 확인 → 기록. 기록이 확실히 실패하면 파일을 되돌린다.
- `mcpRemove{profileId}` → `mcpRemoved{…McpWritten}`.
  - Bridge가 기록한(`auto`) 항목만 지운다.
  - 기록이 없으면 `mcpManual{reason:"nothingRecorded"}`이다. 항목이 Bridge 것이 아니면 `mcpManual{reason:"notOwned"}`이다.
- `mcpRestore{profileId, confirm}` → `mcpRestored{…McpWritten}`.
  - 지금 파일의 해시가 Bridge가 마지막으로 쓴 해시와 같으면 문구 없이 되돌린다.
  - 다르면 `mcpReview{action:"restore"}`를 돌려준다. `detail`에는 해시, 크기, 바뀐 JSON 키 경로만 있고 값은 없다. 문구는 `설정 복원`이다.
  - 되돌리기 전에 지금 파일도 백업한다.
- `mcpStaticTokenIssue{profileId, confirm}` → `mcpStaticTokenIssued{profileId, token}`.
  - 에이전트에 묶인 정적 토큰(읽기 도구만; 작업 모드의 `ro`와는 다른 도구 범위)을 발급한다. 문구는 `읽기 토큰 발급`이다.
  - 값은 이 응답에서 **한 번만** 보인다. 저장소에는 sha256만 남는다. Debug·로그·감사에는 나오지 않는다.
  - `mcp_server`가 꺼져 있으면 `mcpRefused`이다. 이미 있거나 `auto` 기록이 있으면 `alreadyExists`이다.
- `mcpStaticTokenRevoke{profileId}` → `mcpStaticTokenRevoked{profileId}`. 메모리에서 먼저 폐기한 다음 기록을 지운다.
- 거부 응답 `mcpRefused{reason}`의 `reason` 값: `featureNotBuilt`·`featureOff`·`profileNotApproved`·`profileChanged`·`versionUnknown`·`notVerified`·`laneRunning`·`changedSinceReview`·`backupFailed`·`fileRefused`·`fileCorrupt`·`unsupported`·`collision`·`manualOnly`·`notOwned`·`nothingRecorded`·`verifyFailed`·`laneConfig`.
- 대상 파일 규칙:
  - 링크·reparse point·4 MiB 초과는 거부한다.
  - 읽기는 연 핸들로 한다.
  - 백업은 `<data>/mcp-backups`에 둔다. 소유자만 접근할 수 있고, 어댑터별로 5세대를 보관한다. 이름은 `<adapter>-<ms>-<12hex>`이며 비밀이나 경로를 담지 않는다.
  - 설정 파일에 토큰 값은 쓰지 않는다. `${AGETTALK_MCP_TOKEN}` 참조만 쓴다.
- 긴급 잠금 중에는 넓히는 명령(기능 켜기, 포트, 버전 추가, apply, 토큰 발급)이 `configLocked`이다. 좁히는 명령(remove, restore, revoke, 버전 삭제)은 허용한다.
- 감사 이벤트: `mcp_feature_changed`·`mcp_settings_changed`·`cli_verified_changed`·`mcp_registration_changed`·`mcp_static_token_changed`. detail은 `key=value`만 쓰며 경로·토큰은 없다.

### 13.6 스케줄 메시지 확정 형식 (P4b·P4c, 코드 작성, 컴파일·시험 전)

코드: `crates/bridge-daemon/src/sched/`(스케줄러·수명), `crates/bridge-protocol/src/schedule_frames.rs`(명령 payload). **빌드 게이트는 2026-12-10 소유자 결정으로 켬.** 소유자의 `scheduler` 스위치(기본 꺼짐)가 꺼져 있으면 틱은 아무것도 읽거나 쓰지 않는다. 스위치를 켜면 Bridge를 다시 시작하지 않아도 오케스트레이터·스케줄러가 만들어지고 `schedule.approve` 챌린지가 발급된다. §13.3의 형식 중 아래와 다른 것은 아래가 우선한다(`schedule.edit`·`schedule.cancel`은 만들지 않았다: 고치려면 거절 후 에이전트에게 다시 요청한다). 모든 이벤트는 `"v":1`, 시각은 RFC 3339 UTC 밀리초 문자열이다.

**데몬 배선 (P4d, 코드 작성, 컴파일·시험 전)**:
- 스케줄러는 오케스트레이터가 있고 **시작할 때** `scheduler`가 실제로 켜져 있을 때만 만든다(`orch_wire.rs`의 `enable_orchestration`). 나중에 켜려면 재시작해야 한다(오케스트레이터와 같다). 소유자 스위치(`mcpFeatureSet`)가 바뀌면 스케줄러를 곧바로 깨운다. Bridge 종료 단계(드레인 뒤)와 `BridgeHandle` drop에서 멈추고, 멈춘 뒤의 틱은 아무것도 하지 않는다.
- `schedule.*` 명령은 단체방 명령과 같은 경로로 들어온다(`bridge_protocol::schedule_frames::SCHEDULE_COMMAND_TYPES`, `TASK_COMMAND_TYPES`와 같은 방식, `GROUP_COMMAND_TYPES`는 그대로). payload의 `roomId`가 이 Bridge의 단체방이 아니면 `perm.denied`. 스케줄러가 없으면 `room.not_implemented`.
- `schedule.list`는 `room.read`+`view`, 그 밖은 `room.write`+`manage`(approve는 `room.approve`+`exec`까지).
- 성공한 reject·pause·resume·delete는 묻는 기기에 `schedule.list.result`(그 명령의 `clientRequestId`, 비영속, 전체 목록)로 답한다. 바뀐 내용 자체는 단체방의 영속 `schedule.card.update`·`schedule.state`(`clientRequestId` 없음)로 모든 기기에 나가며, 이것은 답을 만들기 **전에** 커밋된다. 휴대폰은 그 답으로 요청을 끝내고(카드의 진행 표시를 끈다) 목록을 바꾸며, 카드·상태는 단체방 이벤트로 바꾼다(최종 결정, 2026-12-08: 데몬이 단체방에 `schedule.state`만 보내는 방식으로 바꾸지 않는다 — 단체방 이벤트는 이미 나가고, 답이 없으면 그 기기의 요청이 끝나지 않는다).
- `schedule.approve`의 `approval.sign`이 검증되면 `approval.resolved{requestId=draftId, state:consumed}`를 보내고, 활성화는 스케줄러가 라이브 값으로 다시 검사한 뒤 `schedule.state`·`schedule.card.update`로 알린다(실패하면 그 기기에 오류 코드). 서명 문구에는 bridge ID가 없다(챌린지 바인딩에만 있다).
- 단체방 `schedule.*` 이벤트는 **영속**이다(§13.1 "영속" 표). `schedule.clock`은 `needsCheck`가 바뀔 때만 저장한다. `schedule.list.result`는 저장하지 않는다.
- `ai.orch.v1`은 오케스트레이터가 있고 `delegation_read`(위임 스위치) 또는 `scheduler`가 실제로 켜져 있을 때, `ai.sched.v1`은 스케줄러가 있고 켜져 있을 때만 `hello.capabilities`에 넣는다.
- 카드의 `originalText`는 그 실행 레인이 마지막으로 받은 소유자 메시지(같은 세대일 때만, `secret` 메시지는 null)다.

**명령 (클라이언트 → 서버, 단체방 명령 경로)** — 모르는 필드는 `proto.invalid`. 권한은 `room.write` + 단체방 `manage` ACL(승인은 `room.approve` + `exec`도).

| type | payload | 결과 |
|---|---|---|
| `schedule.approve` | `{roomId, draftId}` | `approval.challenge`(kind `schedule.approve`) → 기존 `approval.sign` → `schedule.card.update{approved}` + `schedule.state` |
| `schedule.reject` | `{roomId, draftId}` | 초안 삭제, `schedule.card.update{rejected}` |
| `schedule.pause` | `{roomId, scheduleId}` | `active`→`paused`, `schedule.state{reason:"paused"}` |
| `schedule.resume` | `{roomId, scheduleId}` | 승인된 digest가 같으면 서명 없이 `active`(첫 실행은 지금 이후, 멈춘 동안 놓친 것은 실행하지 않음). 프로필·폴더·tzdb가 바뀌었으면 `needs_reapproval` + 오류 `schedule.needs_reapproval` |
| `schedule.delete` | `{roomId, scheduleId}` | 종료 후 삭제, `schedule.state{state:"ended", reason:"deleted"}` |
| `schedule.list` | `{roomId}` | 요청한 기기에만 `schedule.list.result`(영속 아님) |

- 넓히는 명령(approve·resume)은 `scheduler` 기능이 켜져 있고 긴급 잠금이 아닐 때만. 좁히는 명령(reject·pause·delete·list)은 기능이 꺼져 있어도 허용한다.
- 승인 서명: approve-v1, `kind="schedule.approve"`, `requestId`=`sessionId`=draftId, `generation`=0, `target`=에이전트 이름, `profileId`/`profileDigest`, `cwd="project:<이름>"`. 서명 문구는 `bridge_rooms::tasks::schedule_text`의 정규 JSON `{scheduleId, agent, project, mode, rule, maxRuntimeMs, instruction | instructionPrefix+instructionSha256+instructionBytes}`이며 `rule`=`<intentJson> tz=<tz> def=<64hex>`. `def`는 정의 digest(아래)라서 카드의 모든 정책이 서명에 묶인다.
- 정의 digest = sha256(정렬 키 JSON `{v:1, scheduleId, agent(=profileId), profileDigest(hex), project, projectFileId, mode, instructionSha256, instructionBytes, intent(문자열), tz, tzdb, anchorUtcMs, policies}`). 카드의 `digest`와 같다. 서명 검증 시 라이브 프로필 digest·폴더 file id로 다시 만든 문구의 sha256이 서명한 것과 다르면 `approval.stale`.
- `needs_reapproval` 스케줄도 `schedule.approve{draftId=scheduleId}`로 다시 승인한다(라이브 값으로 새 카드가 먼저 나간다). tzdb가 바뀐 경우 정의를 바꿀 수 없으므로 승인이 새 레코드 `<id>-t<8hex>`를 만들고 옛 것은 `ended`가 된다.

**이벤트 (서버 → 클라이언트, 단체방)**

```json
{"type":"schedule.card","payload":{"v":1,"roomId":"grp-1","draftId":"sch-<32hex>","agentId":"codex","handle":"codex","project":"app","mode":"rw",
 "ruleText":"매일 03:00 (Asia/Seoul)","intent":{"kind":"daily","localTime":"03:00"},"tz":"Asia/Seoul",
 "nextRuns":["2025-01-02(목) 03:00 Asia/Seoul","2025-01-03(금) 03:00 Asia/Seoul","2025-01-04(토) 03:00 Asia/Seoul"],
 "instruction":"<지시문 전체, 최대 4 KiB>","originalText":"<소유자 원문 또는 null>",
 "defaults":{"overlap":"skip","missed":"skip","retry":{"max":3,"backoffSec":[60,300,900]},"maxRuntimeSec":1800,
   "end":{"until":null,"count":null},"onPrompt":"wait","monitor":null},
 "expiresAt":"2025-01-01T18:20:00.000Z","state":"draft","digest":"<64hex>","note":"PC와 Bridge가 켜져 있을 때만 실행"}}
{"type":"schedule.card.update","payload":{"v":1,"roomId":"grp-1","draftId":"sch-…","state":"approved|rejected|expired","scheduleId":"sch-…|null","by":"<deviceId>|null"}}
{"type":"schedule.state","payload":{"v":1,"roomId":"grp-1","scheduleId":"sch-…","agentId":"codex","handle":"codex|null","project":"app","mode":"rw",
 "state":"draft|active|paused|needs_reapproval|ended","ruleText":"…","tz":"Asia/Seoul","nextRuns":["…"],"nextDueAt":"…|null",
 "firedCount":0,"lastOccurrenceKey":"…|null","policies":{…defaults와 같은 모양},"reason":"…|null","note":"PC와 Bridge가 켜져 있을 때만 실행","by":"<deviceId>(명령일 때만)"}}
{"type":"schedule.occurrence","payload":{"v":1,"roomId":"grp-1","scheduleId":"sch-…","occurrenceKey":"2025-01-02T03:00@Asia/Seoul","nominalLocal":"2025-01-02T03:00|null",
 "dueAt":"…","state":"fired|skipped|missed|retry|failed|done|needs_confirmation","taskId":"…|null","reason":"…|null","attempt":0,"count":1}}
{"type":"schedule.clock","payload":{"v":1,"roomId":"grp-1","kind":"clock_jump","wallDeltaMs":10800000,"monoDeltaMs":30000,"needsCheck":true}}
{"type":"schedule.list.result","payload":{"v":1,"roomId":"grp-1","schedules":[<schedule.state payload>…],"schedulerOn":false}}
```

- `occurrenceKey`: 매일·매주 `YYYY-MM-DDTHH:MM@<tz>`(명목 지역 시각; DST 틈의 시각도 그 이름 그대로), 간격 `<n>`(기준 시각부터 n번째), 한 번 `once`. 재시도의 작업 멱등 키는 `<key>/r<n>`.
- `schedule.state.reason`: `approved`·`paused`·`resumed`·`deleted`·`needs_reapproval`·`profile_changed`·`project_changed`·`tzdb_changed`·`schedule_invalid`·`monitor_limits`·`monitor_limit`·`condition_met`·`no_more_runs`·`ended`·`clock_jump`.
- `schedule.occurrence.reason`: `missed`는 `bridge_off`·`clock_jump`(`count`=건너뛴 수, 키는 마지막 것), `skipped`는 `overlap`·`queue_full`, `needs_confirmation`은 `fence_interrupted`·`store_unknown`·`history_unavailable`·`already_claimed`(어느 것도 실행하지 않음), `retry`·`failed`는 오케스트레이터 오류 코드 또는 작업 실패 사유, `done`은 `<task state>[:<reason>]`.
- 발화 결과 본문은 lane의 에이전트 말풍선으로만 나온다(스케줄러는 결과 텍스트를 저장하지 않는다).
- 오류 코드(추가): `schedule.unknown`(없는 초안·스케줄), `schedule.conflict`(그 상태에서 할 수 없는 명령, 다른 변경이 먼저 이김). 그 밖은 §13.3과 `approval.stale`·`feature.disabled`·`emergency.locked`·`store.unavailable`.
- MCP `schedule_task`(§13.4): `mcp_schedule_draft`와 `scheduler`가 모두 켜져야 한다. 성공 시 `{draftId, expiresAt}`, 실패 코드는 `feature.disabled`·`emergency.locked`·`agent.not_invited`·`ai.project_unknown`·`perm.denied`(에이전트의 MCP가 꺼졌거나 프로젝트 권한 없음; `mode`는 무시하며 예전 `ro`도 쓰기로 저장, 2026-12-10)·`proto.too_large`(지시문 4 KiB 초과)·`schedule.invalid`·`schedule.needs_confirmation`(벽시계 규칙에 시간대 없음)·`schedule.limit`(실행당 열린 초안 3개)·`store.unavailable`. 초안은 30분 뒤 사라진다(`schedule.card.update{expired}`).

#### 13.6 부록: 관리 채널(PC) 쪽 스케줄 명령 (P4e, 코드 작성, 컴파일·시험 전)

PC 관리 화면 "AI 예약"용이다. 형식은 `crates/bridge-admin/src/proto.rs` 맨 끝의 "PC schedule management (P4e)" 구획과 `Command`·`OkResult`·`ConfigDone` 변형에 있고 시험은 `crates/bridge-admin/tests/protocol.rs`(`schedule_admin_*`, `*schedule_command*`, `*schedule_result*`)에 있다. 데몬 처리는 `crates/bridge-daemon/src/admin/schedule.rs`(와이어)와 `crates/bridge-daemon/src/sched/pc.rs`(규칙·감사)다. 모든 구조체는 strict다(모르는 필드·빠진 필드는 거부). **PC는 승인하지 않는다**: `schedule.approve`(approve-v1 서명)는 휴대폰에서만 하며, 이 부록에는 승인 명령이 없다.

- 읽기(ConfigRead) `scheduleList{}` → `scheduleList{schedules[≤64], schedulerOn, omitted}`.
  - 항목 `ScheduleAdminView`: `scheduleId`(`sch-` + `[0-9a-z-]`, 전체 64바이트 이하), `profileId`(`exec-<32hex>`), `agentName`, `handle|null`, `project`, `ruleText`, `tz`, `nextRun|null`, `state`(`draft`·`active`·`paused`·`needs_reapproval`·`ended`), `reason|null`, `firedCount`(u32), `lastRun|null`.
  - `lastRun`: `{state(fired·skipped·missed·retry·failed·done·needs_confirmation), dueAt(유닉스 초|null), reason|null}`.
  - `ruleText`·`tz`·`nextRun`·`reason`은 표시용 한 줄(1~256바이트, 제어 문자 없음)이다. PC는 해석하지 않는다.
  - 지시문 본문, 경로, digest는 담지 않는다. 초안(`draft`)과 끝난 것(`ended`)은 목록에 넣지 않는다(데몬 구현: `active`·`paused`·`needs_reapproval`만, 만든 시각의 역순).
  - 이 빌드의 데몬은 `reason`과 `lastRun`을 늘 `null`로 보낸다(마지막 `schedule.state` 사유와 발생 기록을 이 읽기에서 보지 않는다). 지금 에이전트가 레지스트리에 없으면 `agentName`은 `(없는 에이전트)`다. 보낼 수 없는 값이 있는 항목은 `omitted`에 센다.
  - `schedulerOn`은 스케줄러가 만들어졌고(시작할 때 `scheduler`가 켜져 있었음) 지금 기능이 켜져 있을 때만 `true`다.
  - 65개 이상이면 앞의 64개와 `omitted`=나머지 수.
- 변경(ConfigCmd) `schedulePause{scheduleId}` → `configSaved{change: schedulePaused{scheduleId, state}}`. `active`에서만. 문구 없음.
- 변경(ConfigCmd) `scheduleResume{scheduleId}` → `configSaved{change: scheduleResumed{scheduleId, state}}`. `paused`에서만, 승인된 digest가 같을 때만(서명 없음). 문구 없음.
- 변경(ConfigCmd) `scheduleDelete{scheduleId}` → `configSaved{change: scheduleDeleted{scheduleId, state:"ended"}}`. 되돌릴 수 없다. 와이어에는 문구 필드가 없다(좁히는 명령). 대신 PC GUI·CLI가 보내기 전에 `예약 삭제`(`SCHEDULE_DELETE_WORD`)를 그대로 입력받는다.
  - 세 변경 모두 요청 payload는 `ScheduleRef{scheduleId}`이다. 결과는 `ScheduleChanged{scheduleId, state}`이다.
- 거부: `scheduleRefused{scheduleId, reason}`. `reason`은 `featureOff`(resume 때 `scheduler` 꺼짐)·`needsReapproval`(resume인데 프로필·폴더·tzdb가 바뀜 → 휴대폰에서 다시 승인)·`wrongState`(그 상태에서 할 수 없음, 다른 변경이 먼저 이김)·`storeUnavailable`이다. 없는 ID는 `itemNotFound`이다.
- 긴급 잠금: 넓히는 `scheduleResume`은 `configLocked`이다. 좁히는 `schedulePause`·`scheduleDelete`·`scheduleList`는 잠금 중에도, `scheduler`가 꺼져 있어도 허용한다(§13.6 단체방 명령과 같은 판정).
- 단체방 쪽 결과와 맞춘다: 스케줄러가 있으면 PC 변경도 그 수명 경로로 가서(틱과 직렬화) `schedule.state`(`reason`: `paused`·`resumed`·`deleted`, `by:"pc"`)를 단체방에 보낸다. **계획과 다른 점**: `by`는 null이 아니라 `"pc"`다(기기 ID와 겹치지 않는 고정 단어).
- 스케줄러가 없으면(시작할 때 `scheduler`가 꺼져 있었음: 이 빌드) 좁히는 pause·delete는 저장소에 바로 쓰고(그때는 아무것도 발화하지 않는다) 단체방 이벤트는 없다. resume은 `scheduleRefused{featureOff}`다.
- 결과 판정: 기록을 먼저 읽는다. 그 읽기가 실패하면 `scheduleRefused{storeUnavailable}`(아무것도 쓰지 않음), 없는 ID는 `itemNotFound`. 읽은 뒤 쓰기 중 저장소가 실패하면 `configSaveUnknown`이다(스케줄러 수명 경로가 "저장 안 됨"과 "알 수 없음"을 구분하지 않으므로 보수적으로 "알 수 없음"). 그 밖의 거부(`schedule.conflict`·초안 만료·잘못된 규칙)는 `wrongState`, `approval.stale`은 `needsReapproval`이다.
- 감사: `schedule_changed`(저장 이름 `schedule_changed`, 관리 채널 이름 `scheduleChanged`, PC 표시 "예약 작업 변경(일시정지·재개·삭제)"). detail은 `schedule=<id> change=paused|resumed|deleted by=pc`이고 변경과 같은 커밋에 쓴다(삭제는 처음 바뀌는 쓰기: 끝내기 또는 초안·끝난 것의 제거). **계획과 다른 점**: 계획의 `scheduleId=…,action=…,via=admin`은 `check_event_detail`의 `key=value` 공백 구분 문법(쉼표 불가)에 맞지 않아 바꿨다. 지시문·경로는 넣지 않는다. resume이 `needs_reapproval`로 바뀐 경우는 감사하지 않는다.
- 속도 제한·처리 경로: 네 명령 모두 관리 채널 속도 제한 대상이고 `CHANGE_LIMIT` 안에서 기다린다(시간 초과: 읽기는 `internal`, 변경은 `configSaveUnknown`).
- PC 쪽: `crates/admin-view/src/schedule.rs`(`ADMIN_COMMANDS_WIRED=true`), `ConfigScreen::Schedules`·`ConfigList::Schedules`·`ConfigChange::Schedule*`·`ConfigTarget::schedule`(대화 상자는 `schedule::dialog`, 보낼 값은 `schedule::request`), 화면 `apps/desktop/src/ui/schedule.rs`(버튼은 대화 상자만 연다). CLI(`bridge-admin-cli`) 하위 명령은 아직 없다.

### 13.7 에이전트 확인 요청 카드 (`request_approval` → `agent.confirm`, 2026-12-10)

에이전트가 MCP `request_approval`로 소유자에게 묻고, 소유자가 휴대폰에서 답을 고르고 서명하면 그 답이 묻는 실행에 **데이터로만** 돌아간다. 답은 아무 권한도 주지 않고 Bridge는 에이전트의 실행을 통제하지 않는다(카드·도구 답·휴대폰 화면에 늘 보인다). 기능 스위치는 `mcp.approval_request`(빌드 게이트 + 소유자 토글)와 `mcp.server`. 코드: `crates/bridge-daemon/src/rooms/live/ai_rooms/group/orch_wire/confirm.rs`, `mcp/tools.rs`·`mcp/backend.rs`, 휴대폰 `lib/protocol/ai_orch.dart`·`lib/session/ai_talk_orch.dart`·`lib/ui/widgets/talk_orch_widgets.dart`(`TalkConfirmCardView`).

- **MCP 도구 (블로킹하지 않음).** 둘 다 `mcp.approval_request`가 켜졌을 때만 `tools/list`에 있고, 실행 토큰(lane)에만 있다(정적 조회용 토큰에는 없음).
  - `request_approval{title, detail, options?}` → 바로 `{cardId, state:"pending", expiresAtMs, note:"the answer grants no permission"}`. `options`가 없으면 `["예","아니요"]`. 선택지 규칙은 `valid_confirm_answers`와 같다: 1..4개, 각 1..32바이트, `|`·`[`·`]`·제어 문자 없음, 중복 없음(어기면 `-32602`). 제목·설명·선택지에 살아 있는 토큰·완료 코드가 있으면 `message.contains_secret`. 분당 3회.
  - `get_approval_result{cardId}` → `{cardId, state: pending|answered|expired|cancelled, expiresAtMs, note, answer?}`(`answer`는 `answered`일 때만). 그 카드를 만든 실행(같은 에이전트·lane·세션·세대)만 읽는다. 다른 실행의 카드·모르는 카드·재시작 전 카드는 `confirm.unknown`. 읽기 한도(분당 60).
  - 그 밖의 실패 코드: `feature.disabled`, `emergency.locked`, `delegation.denied`(단체방 밖·초대되지 않은 실행), `history.unavailable`, `confirm.limit`(카드 전체 64개·실행당 답 전 4개를 넘음), `rate.limited`.
  - 필드 이름은 `expiresAtMs`(Unix ms)다(설계 메모의 `expiresAt`과 다름).
- **서명하는 질문.** `agent.confirm` 문구의 질문 = 제목 + `\n` + 설명(`confirm_text`의 4096바이트 자름을 그대로 씀). 문구 형식과 `gatedVectors`는 바뀌지 않았다: `[@<handle> asks]\n<질문>\n[answers: <a> | <b> …]\n[answer: <고른 답>]`.
- **카드 수명.** 30분(만료 `expired`). 묻는 실행(세션)·lane이 끝나거나 긴급 잠금이면 답 전 카드는 `cancelled`. 카드는 Bridge 메모리에만 있어(전체 ≤ 64) Bridge가 다시 시작되면 기록에 `pending`으로 남은 카드도 답할 수 없다(`confirm.unknown`).
- **이벤트 (단체방, 영속 kind; 기록·replay·페이지로 다시 온다).**
  - `confirm.card`: `{v, roomId, cardId, agentId, handle, laneId, project, title, detail, options[1..4], state:"pending", createdAtMs, expiresAtMs, taskId?}`. 휴대폰은 모르는 필드·`pending`이 아닌 상태·규칙에 어긋난 선택지를 거부한다.
  - `confirm.card.update`: `{v, roomId, cardId, state: answered|expired|cancelled, atMs, answer?}` — `answer`는 `answered`일 때만, 그때는 꼭 있다. 기록 페이지는 새것부터 오므로 휴대폰은 카드보다 먼저 온 update를 기억해 두었다가 붙인다.
- **답 (휴대폰 → Bridge).** `confirm.answer{roomId, cardId, answer}`(단체방 명령). 권한은 위임 승인과 같다: `ROOM_APPROVE` + 방 관리. 검사 순서: 형식(`proto.invalid`) → 방(`perm.denied`) → 기능(`feature.disabled`) → 권한(`perm.denied`) → 만료·취소 정리 → 긴급 잠금(`emergency.locked`) → 모르는 카드(`confirm.unknown`) → 만료(`approval.expired`) → 이미 끝남(`approval.stale`) → 선택지 밖(`proto.invalid`) → 승인 키 없음(`approval.key_not_enrolled`). 통과하면 그 답의 `approval.challenge{kind:"agent.confirm", requestId: cardId, sessionId·generation: 묻는 실행의 것, target: 에이전트 이름, profileId: agentId, cwd: "project:<이름>"}`로 답한다.
- **서명.** 휴대폰은 문구 **전체**를 카드 값(handle, 제목·줄바꿈·설명, 선택지)과 이 기기가 고른 답으로 다시 만들어 바이트가 같을 때만 기존 서명 시트를 연다(다른 답·다른 카드의 challenge는 `refused`). `approval.sign`이 오면 Bridge는 살아 있는 카드와 프로필로 바인딩을 다시 만들어 `verify_and_consume`하고, 카드를 `answered`로 바꾸고 `confirm.card.update`를 보낸 뒤 `approval.resolved{requestId: cardId, state:"consumed"}`로 답한다. 카드가 그 사이 끝났으면 `approval.stale`·`approval.expired`.
- 시험: SEC-CONFIRM-01..05(`docs/security/SECURITY_REQUIREMENTS.md`).
