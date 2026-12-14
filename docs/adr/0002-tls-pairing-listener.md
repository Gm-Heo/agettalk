# ADR-0002: Pairing listener separated from the TLS policy

- Status: Accepted · 2026-12-01
- Decision:
  1. The service listener requires a **client certificate** via rustls `WebPkiClientVerifier` (Device CA root) — without one, the handshake fails. Afterwards, at the application layer, deviceId registration, revocation, serial, and expiry are re-checked on every request.
  2. Pairing is opened only by an operation on the PC, on a **separate port, separate ServerConfig, and separate Router** (`/pair/v1/*` only). It terminates after 120 seconds or on success / 5 failures. It does not share service handler code.
  3. The server TLS identity key and the Device CA key are separate keys.
  4. TLS 1.3 only; session resumption (stateful cache and tickets) disabled; 0-RTT prohibited — this removes the path by which a revoked device could return through resumption.
  5. pin = `sha256(SPKI DER)` — the pin is kept when the certificate is reissued with the same key; on key replacement, either replace it with a signature from the existing key or re-pair.
- Alternative considered: `allow_unauthenticated` on the same port followed by a routing branch — rejected because it greatly increases the risk of accidentally reaching the service handler without authentication.
- Verification: SEC-AUTH-01, SEC-PAIR-*, SEC-REVOKE-03 (`SECURITY_TEST_RESULTS.md`).
