# ADR-0006: Nonce commitment and manual entry for the pairing confirmation code (SAS)

- Status: **Adopted, Rust (Bridge) implementation complete** · 2026-12-01 · replaces the existing SAS v1 of PROTOCOL §2

## Problem

In SAS v1, the phone sent `clientNonce` first and the server chose `serverNonce` afterward. Since the code is only 6 digits, a fake Bridge can keep changing `serverNonce` until it gets the code it wants.

Attack: the attacker swaps the QR and obtains the original token → sends a CSR with its own key to the real PC and computes the code that will be displayed on the real PC → sends the phone a `serverNonce` that yields the same code → since the codes on both screens match, the PC owner approves the attacker's device.

Evidence: On single-threaded Node.js, three runs each matched (402,880 / 636,222 / 438,763 attempts, 2.7 / 4.4 / 3.1 seconds). Merely binding the hash input into the transcript does not prevent this.

Also, the phone stored the certificate without user confirmation. A fake Bridge seen for the first time could approve itself and be registered on the phone.

## Decision

1. The phone first sends a commitment to `clientNonce`. The server then creates `serverNonce`, and the phone reveals `clientNonce` only after receiving it. Neither side can know the other's value and then choose its own. The attacker's success probability is about 10^-6 per attempt, and the token is single-use.
2. The PC does not display a code and also refuses approval until the revealed values are verified.
3. The phone requires the **user to type in the code displayed on the PC**, and does not show the computed code until it matches. It stops after 3 wrong entries. When it matches, the code is also displayed on the phone (both-side display per request spec §9.1), and the owner checks that and then approves on the PC.
4. The certificate is saved **only after both code match and PC approval are complete**. If approval arrives first, it is kept in memory only.
5. A length prefix is added to every field of the hash input (resolves first-review L6).

## Alternatives

- "Matches" (「일치함」) button: rejected because it is easy to press without checking.
- Only lengthening the code: the ordering problem remains and input becomes inconvenient, so rejected.
- PAKE: requires a new cryptographic dependency and enlarges both implementations, so rejected.

## Compatibility and limitations

- No public version has been released, so no compatibility with v1 or fallback is provided. Requests in v1 format are refused.
- If an attacker shows its own Bridge's QR together with a code and the user trusts it as their own PC's screen, this cannot be prevented. The phone must instruct the user to verify the QR and code **only on the AGETTALK screen of their own PC**.
- If the owner approves on the PC without confirming the match on the phone, a device that stole the token can be registered. The PC approval screen must warn about this.
