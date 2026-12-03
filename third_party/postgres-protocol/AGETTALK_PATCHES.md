# AGETTALK patches of postgres-protocol 0.6.12

Patched together with tokio-postgres 0.7.18. The full record (why, every change, what is not
covered, how to update) is `third_party/tokio-postgres/AGETTALK_PATCHES.md`, patches **P4**
(SCRAM secrets zeroized, `src/authentication/sasl.rs`, `src/password/mod.rs`), **P5** (backend
message length limits, `src/message/backend.rs`) and **P6** (SCRAM minimum iteration count,
stricter nonce check, `tls-server-end-point` hash, `src/authentication/sasl.rs`).
`AGETTALK_PATCHES.diff` here is the complete diff of this crate against the published package.
