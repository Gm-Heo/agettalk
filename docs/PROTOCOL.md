# AGETTALK Protocol v1 (draft)

Status: **초안 — G0/G1 구현 기준.** 이 문서가 Bridge(Rust)와 Mobile(Flutter)의 단일 계약이다. Rust 정의는 `crates/bridge-protocol`, Dart 정의는 `apps/mobile/lib/protocol/`에 있으며 둘은 이 문서를 따른다.

## 1. 전송 계층

| 경로 | 용도 | TLS | 클라이언트 인증 |
|---|---|---|---|
| Service listener (기본 `0.0.0.0`이 아니라 `127.0.0.1:18443`) | WSS 메시지, HTTPS 파일 | TLS 1.3 only | **mTLS 필수** — 클라이언트 인증서 없으면 handshake 거부 |
| Pairing listener (임시 포트, PC에서 시작 시에만, 최대 120초) | `POST /pair/v1/csr`, `POST /pair/v1/reveal`, `GET /pair/v1/status/{pairingId}` 만 | TLS 1.3 only, 동일 서버 신원 키 | 없음 (token 기반) — 서비스 라우터와 **별도 Router·별도 rustls ServerConfig** |
| Admin IPC | GUI/CLI ↔ Daemon | 네트워크 미노출 | OS ACL (Windows Named Pipe DACL = 현재 사용자 SID, Unix socket 0600 + peer UID 확인) |

- TLS 1.2 이하, 평문 HTTP/WS 비활성. TLS session resumption(티켓·stateful) 비활성, 0-RTT 금지 (ADR-0002).
- 외부 바인드(`0.0.0.0`/`::`)는 Admin IPC를 통한 명시적 사용자 활성화 + G4 게이트 통과 전까지 코드에서 거부.

### 1.1 서버 신원

- `serverKeyFingerprint = "sha256:" + base64url_nopad(SHA-256(SubjectPublicKeyInfo DER))` — 인증서 전체 해시가 아니다.
- 모바일은 TLS handshake 시 서버 leaf 인증서의 SPKI를 해시해 QR/저장된 pin과 상수 시간 비교한다. 시스템 CA 신뢰나 hostname 검증 결과로 pin 실패를 대체하지 않는다. "모두 허용" 콜백 금지.

### 1.2 기기 인증서

- 발급자: Bridge 로컬 **Device CA** (서버 TLS 키와 분리된 키).
- Subject CN = `deviceId`(서버 생성 UUIDv4). SAN URI = `urn:agettalk:device:{deviceId}`. EKU = clientAuth only. 유효기간 정책 상수 `DEVICE_CERT_LIFETIME = 90d`, 갱신 창 `14d`.
- 서버는 CA 체인 검증 후 **추가로** DB에서 deviceId의 등록·폐기·만료·인증서 serial 일치를 확인한다. 같은 CA 발급만으로 허용하지 않는다.
- 장시간 연결: 서버는 주기적(≤30s) 및 매 명령 처리 시 인증서 `notAfter`와 폐기 상태를 재확인하고, 위반 시 연결을 close code `4401`로 종료한다.
- (구현 상태) 검사 지점: ① TLS handshake — WebPKI 체인(Device CA, 유효기간, clientAuth EKU) 후 같은 verifier 안에서 principal 형식 + 레지스트리 검사(폐기→`CertificateRevoked`, 미등록/serial 불일치→`AccessDenied` alert). 중간 인증서는 거부. ② 매 HTTP 요청(미들웨어). ③ 매 WS 명령. ④ WS 주기 검사. 폐기·긴급 차단 시 해당 기기의 활성 연결을 클라이언트를 기다리지 않고 끊는다. 보내지 않은 데이터가 없을 때만 close frame(`4401`/`4408`, 종료 시 `1001`)을 최대 500ms 동안 시도하며 도착은 보장하지 않으므로, 클라이언트는 close code 없는 종료도 처리해야 한다. 이미 OS 소켓에 넘어간 데이터는 이후에도 도착할 수 있고, 끊는 순간 실행 중이던 명령 하나의 처리 또는 메시지 하나의 전송 시도 중 하나는 끝날 수 있다. 차단과 관계없이 메시지 하나를 보내는 데 10초가 넘으면 WebSocket을 끊는다. 레지스트리는 Windows에서 암호화된 저장소에 보관하며 재시작 후에도 유지된다(ADR-0004). 검사에는 메모리에 불러온 사본을 쓴다. 저장이 끝나기 전에 중단되면 폐기·차단이 저장되지 않았을 수 있고, 오래된 백업 전체를 복원한 것은 아직 탐지하지 못한다. macOS·Linux 저장소는 미지원이다.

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

`auth.*`(principal_mismatch, revoked, expired, required — HTTP 401 서비스 미들웨어), `perm.denied`, `proto.invalid`, `proto.too_large`, `proto.unknown_type`, `proto.duplicate`(구현 추가: clientRequestId 중복), `proto.not_implemented`(구현 추가: 게이트 미통과로 비활성화된 명령), `rate.limited`, `approval.{not_found,expired,stale,digest_mismatch,already_consumed,invalid_option}`, `room.{not_found,input_locked}`, `lease.not_held`, `emergency.locked`.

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
| `profile.list` | `{}`. 필드가 없고, 보내면 `proto.invalid`다. 답은 `profile.list.result`(§10.5). 같은 기기 재확인과 방 프레임 속도 제한(§10.5)을 다른 방 메시지와 똑같이 거친다 | 기기 `room.create`. 없으면 `perm.denied` |

### 10.3 승인 키와 challenge 서명 (approve-v1)

- **키:** ECDSA P-256. Android는 Keystore(StrongBox→TEE), iOS는 Secure Enclave를 쓰며 사용자 인증(생체 또는 OS 기기 PIN)이 있어야 쓸 수 있다. 등록 형식은 DER SubjectPublicKeyInfo 91 B이며, `3059301306072a8648ce3d020106082a8648ce3d030107034200` 뒤에 비압축 점 `04‖X‖Y`(65 B)가 온다. 압축 점, 다른 곡선, 다른 길이는 거부한다.
- **서명:** ASN.1 DER `ECDSA-Sig-Value`이며, 아래 서명 입력에 SHA-256을 **한 번만** 적용한다(Android `SHA256withECDSA`, iOS `.ecdsaSignatureMessageX962SHA256`). Bridge는 ring `ECDSA_P256_SHA256_ASN1`으로 검증한다. 미리 해시해서 넘기지 않는다.
- **서명 입력:** `LP(x)`는 §2.1과 같다. 문자열은 `approval.challenge`에 온 값 그대로의 UTF-8이다.
  `LP("agettalk-approve-v1") ‖ LP(bridgeId) ‖ LP(deviceId) ‖ LP(challengeId) ‖ LP(requestId) ‖ LP(kind) ‖ LP(roomId) ‖ LP(sessionId) ‖ LP(u64be(generation)) ‖ LP(target) ‖ LP(profileId) ‖ LP(profileDigest 32 B) ‖ LP(cwd) ‖ LP(keyId 또는 빈 값) ‖ LP(hostKey 또는 빈 값) ‖ LP(SHA-256(text) 32 B) ‖ LP(nonce 32 B) ‖ LP(expiresAt)`
  - `kind`는 `ssh.connect` / `ssh.exec` / `db.connect` / `db.query`다. 연결 승인에서 `text`는 빈 문자열이다. DB의 `cwd`도 빈 문자열이다. `nonce`는 wire의 base64url(패딩 없음)을 디코드한 원시 32 B다. `expiresAt`은 wire 문자열 그대로이며 형식은 항상 `YYYY-MM-DDTHH:MM:SS.mmmZ`다.
  - `hostKey`(2026-12-03, S5-2 리뷰)는 그 세션이 PC의 신뢰 목록으로 확인한 SSH 호스트 키의 OpenSSH 지문(`SHA256:` + base64 43자) 그대로다. SSH 방은 그 서버, 터널을 쓰는 DB 방은 터널 경유지의 키이며, 터널 없는 DB 방은 빈 값이다(`approval.challenge`에 `hostKey`가 없다). 연결 승인과 명령 승인 모두 같은 세션의 값을 묶는다. 폰은 승인 화면에 지문을 보여 준다.
  - `profileDigest`는 wire의 `sha256:` + 소문자 hex를 디코드한 원시 32 B다. 폰에게는 불투명한 값이며, Bridge가 프로필 전체 내용(대상, DB, **터널 경유지**, **authMethod**, keyId, **readOnly**, 등록 로그, envLabel)으로 계산한다(§10.7).
  - 네이티브는 `SHA-256(text) == textDigest`를 확인하고, OS 프롬프트에 kind·target·원문 앞부분을 보여 준 뒤 필드로 직접 입력을 조립한다. 임의 바이트는 서명하지 않는다.
- **Bridge 검사:** 모두 통과해야 하고, 실패하면 실행하지 않는다. 순서가 중요하다.
  1. challenge가 있고 **그 challenge의 `deviceId`가 TLS principal과 같다.** 다른 기기가 보낸 것은 `approval.not_found`이며 challenge를 **소비하지 않는다**(다른 기기가 태우거나 존재를 알 수 없다).
  2. 아직 쓰지 않았다(`approval.already_consumed`). **여기부터는 첫 `approval.sign`이 성공하든 실패하든 그 challenge를 소비한다.**
  3. 30초 안이다. 시간은 단조 시계로 잰다(아래 suspend 규칙도 적용).
  4. 그 기기의 승인 키가 **PC 승인 상태**다(`pending`·`disabled`면 `approval.key_not_enrolled`).
  5. 서명이 맞는다.
  6. 바인딩한 모든 필드(bridgeId, deviceId, requestId, kind, roomId, sessionId, generation, target, profileId, profileDigest, cwd, keyId, textDigest)가 지금 값과 같다.
  7. 프로필이 지금도 사용 중이고 digest가 같다. 발급 뒤 프로필이 수정되거나 비활성화되면 `approval.stale`이다.
  8. 방 ACL에 `exec`(실행)이나 `connect`(연결) 권한이 있다.
- **상한:** 기기당 4개, Bridge 전체 64개. 기기당 개수에는 대기 중인 것과 **실패한 서명으로 소비된 것**을 그 만료 시각까지 함께 센다. 성공한 것은 바로 빠지고, 재사용을 `already_consumed`로 답하기 위한 기록만 만료 시각까지 남는다. 그래서 한 기기는 전체 64개 중 4개보다 많이 차지할 수 없다. 또 10분 안에 서명 실패(만료 제외)가 8번이면 그 기기에는 새 challenge를 발급하지 않는다(`rate.limited`).
- 방이나 세션이 끝나거나, 기기가 폐기되거나, 키가 바뀌거나, 프로필이 수정·비활성화되면 그 challenge는 무효가 된다.
- **Suspend:** 두 검사 사이에 벽시계가 단조 시계보다 15초 넘게 더 가면(PC 절전 등) 모든 challenge를 만료시키고 원격 세션을 닫는다(`session.ended` reason `suspended`). 벽시계가 앞으로 튀는 경우(NTP 보정)도 같게 다루며, 이 규칙은 무엇도 늘리지 않는다.
- **승인 키 등록:** `popSignature`는 `LP("agettalk-approve-enroll-v1") ‖ LP(bridgeId) ‖ LP(deviceId) ‖ LP(spkiDer)`에 대한 서명이다. 검증되면 `pending`으로 저장하고 `approvalKey.pending{enrollmentId, serverNonce, fingerprint}`를 보낸다. `serverNonce`는 키를 받은 **뒤에** 만든 32 B다. PC와 폰이 함께 보여 주는 6자리 코드는 `decimal6(SHA-256(LP("agettalk-approve-code-v1") ‖ LP(bridgeId) ‖ LP(deviceId) ‖ LP(spkiDer) ‖ LP(serverNonce)))`이고, `decimal6`은 §2.1과 같다. 소유자가 PC에서 대조해 승인해야 키가 `approved`가 된다. `fingerprint`는 `sha256:` 뒤에 base64url(SHA-256(SPKI))을 붙인 값이다.
- **교차 언어 벡터:** 아래 입력을 쓴다.
  - bridgeId `00000000-0000-4000-8000-000000000001`, deviceId `dev-a`, challengeId `ch-00112233445566778899aabbccddeeff`, requestId `req-1`
  - kind `ssh.exec`, roomId `room-1`, sessionId `sess-1`, generation 3
  - target `support@host.example:22`, profileId `prof-1`, profileDigest `[0x02;32]`, cwd `/home/test`, keyId 없음, hostKey `SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE`(`[0x01;32]`의 base64, 패딩 없음), text `rm -rf /tmp/x`
  - nonce `[0x01;32]`, expiresAt `2026-12-02T00:00:30.000Z`

  결과는 다음과 같다.
  - textDigest: `sha256:56e9568a063f756214288981d1d1a7eaa6bf8feb375c6e4c64a6843deadabc6e`
  - 서명 입력: 409 B (hostKey를 묶기 전에는 355 B)
  - SHA-256(서명 입력): `b007008d769d5a7b7fdb504e42fa8127452917d4a11563c75ef44c3cf440b315`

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
| `room.state` | `{roomId, kind, name, envLabel, profileId, target, state, remainingMs?, cwd?, follow?}`. `follow`는 `{subscriptionId, requestId, state:"following"/"stopped", reason?}`(§10.10): 세션의 진행 중인 실시간 로그, 없으면 그 세션에서 마지막으로 끝난 것 |
| `connection.state` | `{roomId, sessionId, generation, state}` |
| `hostkey.pending` | `{roomId, algorithm, fingerprint}` |
| `secret.request` | `{roomId, attemptId, fields:[{field, prompt, echo}]}` |
| `session.expiring` / `session.ended` | `{roomId, sessionId, remainingMs}` / `{roomId, sessionId, reason}`. `reason`은 `idle_timeout`, `absolute_timeout`, `reattach_timeout`, `setup_timeout`, `cancelled`, `failed`, `disconnected`, `revoked`, `shutdown`, `suspended` 중 하나 |
| `cwd.updated` | `{roomId, path, verified}` |
| `command.prepared` | `{roomId, requestId, policy:"auto_readonly"/"approval_required"}` |
| `approval.challenge` | `{challengeId, kind, bridgeId, deviceId, requestId, roomId, sessionId, generation, target, profileId, profileDigest, cwd, keyId?, hostKey?, text, textDigest, nonce, expiresAt}`. `profileDigest`는 `sha256:` + 소문자 hex. `hostKey`는 그 세션이 확인한 SSH 호스트 키의 OpenSSH 지문(`SHA256:...`)이며 서명에 묶인다(§10.3). 휴대폰은 승인 화면에 보여 준다 |
| `command.state` | `{roomId, requestId, state, exitCode?, error?}` |
| `output.chunk` | `{roomId, requestId, stream:"stdout"/"stderr", text, seq}` |
| `log.batch` / `stream.gap` / `result.truncated` | `{roomId, subscriptionId, requestId, lines, seq, cut?, cont?, cutBytes?}` (§10.10) / `{roomId, requestId?, subscriptionId?, fromSeq, toSeq, droppedBytes}` / `{roomId, requestId, reason}`. `log.batch.requestId`는 줄을 요청한 일반 조회(`q-…`)이고, tail이면 `subscriptionId`도 같은 값이다. `stream.gap`은 `requestId`(출력·DB 행)와 `subscriptionId`(로그) 중 하나만 있거나 둘 다 없다(방 전체). §10.10 |
| `log.state` | `{roomId, requestId, subscriptionId?, state, reason?}`. `state`는 `following`/`truncated`/`rotated`/`stopped`. `reason`은 `stopped`일 때만 있고 `stopped`(사용자 중지)/`max_duration`/`failed`/`rotation_limit` 또는 `session.ended`의 reason이다. `stopped`가 아니면 `subscriptionId`가 반드시 있다. §10.10 |
| `sftp.list` | `{roomId, path, entries:[{name, kind, size?, mtime?}], truncated}` |
| `db.result.schema` / `db.result.rows` / `db.result.done` | `{roomId, requestId, columns:[{name,type}]}` / `{roomId, requestId, rows:[[{t, v?, len?, trunc?}]], seq}` / `{roomId, requestId, rowCount, affected?, elapsedMs}` |
| `query.unsupported` | `{roomId, suggestions}` |
| `approvalKey.pending` | `{enrollmentId, serverNonce, fingerprint}` |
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
| `db.error` | 문장 수준 오류(SQLSTATE만, 결과의 `failed`). Oracle은 ORA 번호만(연결 단계의 listener 거부는 TNS 번호, 예: 12514 서비스 이름 없음). |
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
  - keyboard-interactive 프로필은 아직 연결하지 않는다(`proto.not_implemented`, 연결 시작 전). Oracle 프로필(2026-12-03)은 연결한다: 프로필의 DB 이름이 Oracle **서비스 이름**이다(Oracle 프로필만 영문·숫자·`_`·`.`·`$`·`#`·`-`, 예: `pdb1.example.com`. 다른 DB는 영문·숫자·`_` 그대로). TLS(`tcps`)만, SSH 터널 또는 검사한 주소로만 연결하고, 결과 셀 모양은 PostgreSQL과 같다(LOB은 형식과 크기만).
- **시도 제한:** (기기, 방)마다 인증 실패 후 1·2·4·8초 지연, 5번 실패면 15분 잠금, Bridge 전체 시간당 인증 30번, **기기마다 시간당 10번**, 한 기기가 1시간 안에 두 방에서 잠기면 그 기기의 모든 방(`rate.limited`, §10.9). `approvalKey.enroll`은 기기당 10분에 3번. 활성 세션 Bridge당 8개, 기기당 4개.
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

### 10.11 같은 네트워크 접속과 기기 권한 (2026-12-03, admin 프로토콜)

소유자 결정(2026-12-03)에 따라 G4 전에도 같은 집 네트워크의 휴대폰을 받을 수 있다. 설명과 한계는 [NETWORK.md](NETWORK.md)의 "같은 네트워크(집 공유기) 접속"에 있다. admin 프로토콜 v1에 세 명령을 더했다(휴대폰 프로토콜은 바뀌지 않음).

- **`networkGet`** (읽기, `{}`): 답은 `network{saved, candidates, running, servicePort, pairingPort, restartNeeded}`.
  - `saved` = `{serverName: 이름|null, lanAccess, lanAddress: 주소|null, servicePort, pairingPort}`(모든 키 필수, 모르는 키 거부).
  - `candidates`: 지금 이 PC의 사설 주소(최대 16개, 정규형 IP 문자열).
  - `running`: `notUsed{}`(실행 옵션의 주소 사용) | `loopbackOnly{}` | `lan:"주소"` | `addressMissing:"주소"`(저장된 주소가 없어 127.0.0.1로 시작) | `refused{}`(저장값이 규칙에 맞지 않아 기본값으로 시작) | `bindFailed{}`(저장값으로 서비스 포트를 열지 못해 127.0.0.1의 기본 포트로 시작. 저장된 이름은 유지. 실행 옵션으로 준 주소는 이렇게 되지 않고 시작이 끝난다).
  - `servicePort`·`pairingPort`: 실행 중인 값. `restartNeeded`: 저장값이 이번 실행이 시작할 때 읽은 값과 하나라도(서버 이름 포함) 다르거나, `refused`·`bindFailed`로 기본값에서 실행 중이라 다시 시작해야 적용됨. `notUsed`에서는 늘 `false`.
- **`networkSet`** (변경, `Action`으로만): body는 `saved`와 같은 모양. 답은 `configSaved{change:{networkSaved:{…}}, save}`.
  - 다음 시작부터 적용된다.
  - 규칙에 맞지 않으면(이름 규칙, 포트 1024 미만 또는 같음, `lanAccess`인데 주소 없음, 바인드할 수 없는 주소) 새 오류 코드 `invalidSetting`(시작 안 함)이다.
  - 같은 네트워크 접속을 켠 채 저장하는 것은 긴급 차단 중 `configLocked`(시작 안 함)다. 꺼는 저장은 차단 중에도 된다.
  - `itemNotFound`는 오지 않는다. `configNotSaved`는 시작 안 함, `configSaveUnknown`은 불명이다.
- **`devicePermissionSet`** (변경, `Action`으로만): `{deviceId, permission:"room.create", granted}`. 답은 `configSaved{change:{devicePermissionSet:{…}}, save}`.
  - 활성 기기만 대상이고, 없거나 폐기된 기기는 `itemNotFound`(시작 안 함)다.
  - 주기는 긴급 차단 중 `configLocked`(시작 안 함)다. 빼기는 차단 중에도 된다.
  - 주기는 디스크에 먼저 쓰고 메모리에 반영한다. 빼기는 메모리에서 먼저 빼고 쓴다. 빼기를 저장하지 못하면 `configSaveUnknown`(불명)으로 답한다: 그 실행 동안은 빠진 채지만 다시 시작하면 돌아온다.
  - 권한은 명령마다 다시 읽으므로 연결 중인 휴대폰에도 다음 요청부터 적용된다.
  - 감사 기록: `configChanged`, `permission room.create=granted|removed`, 기기 ID.
- **출발지 거르기:** 두 listener 모두 TLS 전에 출발지를 거르고 출발지별 한도를 둔다(NETWORK.md). 페어링 HTTP는 출발지마다 2번 실패(401) 뒤 `429 rate.limited`로 답한다. 요청마다 세션에 닿기 전에 자리를 잡아(실패 + 처리 중 < 2), 동시에 보낸 요청도 그 이상 세지 않는다.
- CLI 대응 명령은 아직 없다. GUI와 admin 프로토콜만 쓴다.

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
- **휴대폰은 경로·인자·환경·작업 폴더 경로를 보내지 않는다.** `room.create`는 `{profileId, name, cwdIndex?}`뿐이며(`strict`는 AI 방에서 거부), `profileId`는 PC에 등록·승인된 실행 프로필이다. `executable`·`args`·`env`·`cwd` 필드가 있으면 `proto.invalid`, `cwdIndex`가 프로필의 `cwdChoices` 범위 밖이면 `exec.cwd`다. 연결 프로필과 실행 프로필은 ID 공간을 함께 쓰며 중복을 금지한다.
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
| `message.delivery` | 예 | `{messageId, state: queued/sent/failed/delivery_unknown}` |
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
| `room.history_cleared` | 예 | `{roomId}` (기록 삭제 뒤) |
| `history.unavailable` | 아니오 | `{roomId, code:"history.unavailable"}` — 기록 저장 실패. 방 입력을 다음 시작까지 잠근다(fail closed, 프로세스는 유지) |
| `stream.gap` | 아니오 | §10.10 재사용. AI 방(S8): `{roomId, generation, reason:"output_limit", droppedBytes, messageIds}` 또는 `{roomId, generation, reason:"interaction_limit", droppedCount}` |
| `exec.profile.list.result` | 아니오(요청 기기) | `{items:[{profileId, name, state, shell, access:"workdir", partialCheck, signAllow, detectors, readiness, resume, cwdSlots:[{index, label?}], profileDigest?}], truncated}` — `exec.profile.list`의 답. 아래 "실행 프로필 목록" |

- 영속 대상은 `room.state`(단계 변화), `message.user`, `message.delivery`, `message.output`, `interaction.detected`, `approval.request`, `*.resolved`, `session.ended`, `room.deleted`, `room.history_cleared`다. 원시 PTY 바이트는 저장하지 않는다.
- CLI 출력은 언제나 데이터이며 JSON처럼 보여도 이벤트로 승격하지 않는다(SEC-APPR-05). universal 변환기의 `format`은 `plain`이다.
- 파일·이미지 경로가 출력에 보여도 자동으로 읽거나 전송하지 않는다.
- **실행 프로필 목록(`exec.profile.list.result`, 2026-12-07):** 기기가 AI 방을 만들 때 고를 프로필이다. 프로필별 기기 허용 목록은 없으므로(방 ACL은 방마다) 기준은 기기 권한 `room.create`이고, **비활성(`disabled`) 프로필은 빠진다.** `state`는 `approved` 또는 `needs_reapproval`(이 상태로 `room.create`하면 `profile.reapproval_required`). 순서는 `profileId` 순.
  - 보내는 것: `name`(PC 소유자가 정한 이름, §9 이름 규칙을 다시 확인하고 어긋나면 그 항목을 뺀다), `shell`(셸 프로필, 고위험), `access`(언제나 `workdir`), `partialCheck`(인터프리터의 진입 파일만 확인하는 "부분 확인"), `signAllow`(허용 답에 `ai.approve` 서명 필요), `detectors`(`off`/`basic`), `readiness`(`user_confirm`/`first_output`), `resume`(`resumeArgs`가 있어 `room.start{resume:true}`가 가능), `cwdSlots`(작업 폴더 **번호와, 있으면 소유자가 정한 이름**: `[{index:0, label:"회사 일"}, {index:1}, …]`, 최대 16개, `room.create{cwdIndex}`에는 번호를 보낸다). `label`(2026-12-07)은 PC 소유자가 PC 화면·CLI(`execProfileCwdLabelsSet`, `exec-profile labels`)에서 폴더마다 적은 표시 이름이다: UTF-8 64바이트까지, §9 이름 규칙(제어·bidi·보이지 않는 문자·줄바꿈 금지), `/` `\` `:` 금지. 이름이 없으면 키를 **빼고**(빈 문자열을 보내지 않음), 휴대폰은 "폴더 N"(N = `index`+1)으로 보인다. 서버는 보낼 때 규칙을 다시 확인하고 어긋나면 그 `label`만 뺀다. 이름은 표시용 메타데이터라 **`profileDigest`에 들어가지 않고**, 바꿔도 재승인·`ai.approve` challenge 무효화·실행 중인 방 종료가 없다(PC 감사에는 `exec_profile_updated`로 개수만 남고 이름 문자열은 남지 않는다). 휴대폰은 `label`을 화면 표시에만 쓰고 방을 만들 때는 언제나 `index`를 보낸다; 모르는 키처럼 무시해도 된다. 한 프로필 안에서 비어 있지 않은 같은 이름을 두 폴더에 붙일 수 없다(문자열이 같으면 같은 이름, 정규화하지 않음). 전각 `／` `＼` `：`, `..`, 콜론 없는 드라이브 문자처럼 경로처럼 **보이기만** 하는 이름은 받는다(규칙을 넓히지 않기로 결정, 시험으로 고정). PC 관리 채널의 저장 명령 `execProfileCwdLabelsSet{profileId, cwdLabels, expectedDigest}`는 PC 화면·CLI가 목록(`execProfiles`)에서 읽은 그 프로필의 `digest`를 `expectedDigest`(필수)로 함께 보낸다. 이름은 폴더 **순서**로 붙고 digest는 폴더와 그 순서를 덮으므로, 읽은 뒤 프로필이 바뀌었으면 Daemon은 `changes` 잠금 아래에서 현재 digest와 비교해 `itemNotFound`(실행하지 않음)로 거절하고 아무것도 쓰지 않는다(목록을 다시 읽고 다시 적는다). 재승인이 필요한 프로필도 digest는 내용의 것이라 그대로 쓰인다. 관리 프로토콜은 모르는 필드·빠진 필드를 거부하므로 PC 화면·CLI와 Daemon은 같은 빌드끼리 써야 한다(기존 관리 명령과 같은 짝 맞추기 위험). 예: `{"execProfileCwdLabelsSet":{"profileId":"exec-…","cwdLabels":["회사 일","","개인"],"expectedDigest":"sha256:<64자리 소문자 hex>"}}`.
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
| `exec.profile.list` | `{}`. 필드가 없고 envelope `roomId`도 없다(있으면 `proto.invalid`). 답은 `exec.profile.list.result`(§11.2). `ai.v1`이 없는 Bridge는 `proto.not_implemented`다 | `room.create` / — (없으면 `perm.denied`) |
| `room.delete` | 기존 | 기존 |

- **lease:** 방당 `{holderDeviceId, expiresAt}` 하나, 120초. 쓰기 명령이 있을 때만 갱신하고 출력·ping으로는 갱신하지 않는다. `message.send`는 lease가 비었거나 만료됐으면 자동으로 얻고, 다른 기기가 갖고 있으면 `lease.not_held{holder}`다. 보유 기기의 WS가 모두 끊기면 30초 뒤, 폐기·긴급 차단·방 삭제·프로세스 종료 때는 즉시 해제한다. 읽기(`view`)에는 필요 없다.
- **사용자 텍스트:** 제어문자는 `\n`·`\t`만 남기고 제거한다(ESC가 없으므로 bracketed paste 종료열 주입 불가). 입력 큐는 방당 16개·256 KiB이며 넘으면 `room.busy`다. 쓰기 하나당 5초를 넘으면 `delivery_unknown`이고 큐를 닫으며 **자동 재전송하지 않는다.**
- 기기당 시작 속도 분당 4, 실행 중 AI 프로세스 Bridge 8·기기 4, 방 수 Bridge 256·기기 16 상한을 넘으면 `rate.limited`/`room.limit`다.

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
- **프롬프트 후보(감지만):** 프로필 `detectors:"basic"`이고 방이 `active`일 때 출력이 500 ms 조용하면 화면의 마지막 12줄(마지막 비어 있지 않은 행까지)을 본다. `[y/N]`·`(y/n)`류가 커서 행이나 그 위 2행 안의 줄 끝에 있으면 `yes_no`, `Press Enter`류 고정 문구가 커서 행이나 바로 위 행의 60자 이하 줄에 있으면 `press_enter`, 1부터 연속 번호 2~8개 목록에 선택 커서(`❯`·`>`·`›`·`▸`·`→`)가 정확히 하나면 `menu`다. 가려진 행이 있으면 감지하지 않는다. `rawExcerpt`는 질문 행(메뉴면 제목 행과 항목)을 항상 담고, 1 KiB를 넘으면 위쪽의 다른 행부터 빼고 그래도 넘으면 행마다 같은 몫으로 앞을 줄여 끝(`…`로 시작)을 남긴다. `title`은 질문 행에서 160자 이하로 만든다. 출력 텍스트·excerpt·title·라벨에서는 보이지 않는 형식 문자(zero-width·bidi·BOM·tag 문자 등, 방 이름 규칙과 같은 집합)를 지운다. 방마다 1분에 12개까지 알리고, 넘는 후보는 알리지 않고(stale도 없음) `stream.gap{reason:"interaction_limit", droppedCount}`(비영속)로 센다. `interaction.detected`(영속) `{v, roomId, requestId, sessionId(모르면 null), generation, source:"pty_detected", verificationLevel:"detected", kind:"yes_no"|"press_enter"|"menu", title, rawExcerpt(≤ 1 KiB), options:[{id,label}], screenDigest:"sha256:<hex>"}`. `screenDigest`는 영역의 행과 그때까지 쓴 입력 수로 만든다. 같은 영역(같은 digest)은 다시 알리지 않는다. 영역이 화면에서 사라지거나 바뀌면 조용해지기를 기다리지 않고 바로(스피너가 계속 돌아도), 그 방에 입력이 쓰이면 그 입력으로, 프로세스가 끝나면 `interaction.resolved{v, roomId, requestId, state:"stale"}`(영속, `deviceId` 없음)다. 입력 뒤 같은 질문이 다시 보이면 새 `requestId`다. 감지 자체는 아무 입력도 만들지 않는다. 답은 §11.5(S9).
- **크기 변경:** `room.resize`는 열린 블록을 닫고 PTY 크기를 바꾼 뒤, 성공하면 변환기도 같은 크기로 바꾼다(bracketed paste·application cursor 모드와 화면 내용 유지). 다음 snapshot은 전체 행이다.
- **고아 기록(안전 우선):** 시작할 때 store의 방 목록을 **모두** 읽었고(읽지 못한 레코드가 하나도 없음) 어떤 레코드(종류 무관, 읽지 못한 것 포함)도 그 방을 가리키지 않으며 지금 쓰이지 않는 방의 기록만 "의심"으로 표시한다. 24시간이 지난 뒤에도 같은 조건이면 감사 `historyOrphanCleared room=<id>`(경로·내용 없음)를 먼저 쓰고, 그것이 저장된 경우에만 기록을 지운다. 표시는 메모리에만 있으므로 재시작하면 다시 24시간을 기다린다. 레코드 하나라도 읽지 못했으면 그 실행에서는 아무 기록도 고아로 보지 않는다.

### 11.5 승인 왕복과 `ai.approve` (설계 §6.3, S9 구현)

구현: `bridge-security/src/approval.rs`(엔진), `rooms/ai/{actor,output}.rs`(바이트 매핑·쓰기 직전 확인·결과 관찰), `rooms/live/ai_rooms/{approve,seq}.rs`(검사·서명·영속).

**`verificationLevel:"detected"`의 뜻:** Bridge가 PTY 화면에서 질문처럼 보이는 것을 찾았다는 뜻일 뿐이다. **CLI 안에서 실제로 그 질문을 하고 있는지, 답이 무엇을 승인하는지는 확인되지 않았다.** 클라이언트는 이 문구를 화면에 보여야 한다.

- **`interaction.detected`(S9 형식):** `{v, roomId, requestId, sessionId, generation, source:"pty_detected", verificationLevel:"detected", kind, title, rawExcerpt, options:[{id,label}], screenDigest, actionDigest?, expiresAt?, signOptions?}`. `options`는 **서버가 바이트를 정할 수 있는 선택지만** 담는다. 비어 있으면(아래 매핑에서 확신이 없을 때) 답할 수 없는 후보이고 `actionDigest`·`expiresAt`·`signOptions`가 없으며 클라이언트는 텍스트 입력(`interaction.input{text}`)만 제공한다. `actionDigest`는 §4와 같은 정규 JSON(`roomId, sessionId, generation, source, title, rawExcerpt, options`)의 `sha256:`, `expiresAt`은 RFC 3339(프로필 `interactionTtlSec`, 기본 300초), `signOptions`는 서명이 필요한 선택지 ID 목록이다.
- **선택지 → 바이트(서버만 정한다, 보수적):** `yes_no`: 커서가 질문 행에서 질문 바로 뒤에 있을 때만(셀 너비로 비교, 한글·전각은 2칸) `yes`=`y`+Enter, `no`=`n`+Enter(그 밖에는 선택지 없음, 쓰는 방법은 아래 "2단계 쓰기"). `press_enter`: `enter`=`\r`. `menu`: 항목 번호 한 자(`1`~`8`)만, Enter 없음(번호를 받지 않는 메뉴는 `unconfirmed`로 끝나며, 남는 Enter가 다음 질문에 들어가지 않는다). 클라이언트는 바이트를 보내지 않는다.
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

S9: `approval.not_found`, `approval.expired`, `approval.stale`, `approval.already_consumed`, `approval.invalid_option`, `approval.digest_mismatch`, `approval.signature_invalid`, `approval.key_not_enrolled`(§11.5 검사 순서 표). `profile.reapproval_required`(프로필이 `needs_reapproval`), `profile.*`(`not_found`, `disabled` 등 §10.6과 같은 계열), `exec.identity`(실행 파일·이미지 불일치), `exec.cwd`(작업 폴더 확인 실패), `exec.spawn_failed{osCode}`, `exec.exited_early{exitCode}`, `room.ready_timeout`(60초), `room.limit`, `room.busy`(입력 큐 가득), `lease.not_held{holder}`, `history.unavailable`, `history.damaged`(`history.page`가 봉인 검증에 실패한 행을 만남), `rate.limited`, `emergency.locked`, `perm.denied`, `proto.invalid`, `store.*`. `room.create.failed`의 `stage`는 `draft`·`validating`·`starting`·`identity`·`awaiting_ready`·`active` 중 하나다.
