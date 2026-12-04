//! [`WrappedKek`]: a [`KeyProtector`] that wraps secrets with AES-256-GCM under a key-encryption
//! key (KEK) held in memory (design unix-bridge.md 2.1 "공통 핵심"). The KEK comes from the
//! macOS Keychain or from the Linux key file ([`super::keyfile`]); this type does not care which.
//!
//! Blob: `AGTWRP01 | nonce (12) | AES-256-GCM(KEK, aad, secret) | tag (16)`, with
//! `aad = "AGETTALK/bridge-storage/v1/<purpose label>"`, the same purpose text as the DPAPI
//! entropy. A blob opened for another purpose, a changed blob and a blob of another KEK all fail
//! authentication ([`ProtectError::Rejected`]). The nonce is random (96 bits) per call; the
//! number of wraps per KEK (a few keys per store, the rollback record per commit) is far below the
//! 2^32 limit for random nonces.
//!
//! Platform independent: tested on every OS. Zeroize: the KEK and the unwrapped buffer are wiped;
//! the AES key schedule that `ring` expands for each call is not (ADR-0004 "Zeroize").

use std::fmt;

use bridge_security::rng::random_bytes;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use zeroize::Zeroizing;

use super::{KeyProtector, KeyPurpose, ProtectError};

/// Length of the KEK in bytes.
pub const KEK_LEN: usize = 32;
const MAGIC: &[u8; 8] = b"AGTWRP01";
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = MAGIC.len() + NONCE_LEN;

/// The associated data of a blob for `purpose`.
fn aad(purpose: KeyPurpose) -> Vec<u8> {
    format!("AGETTALK/bridge-storage/v1/{}", purpose.label()).into_bytes()
}

/// Wraps secrets under a KEK kept in memory for the life of the value (wiped on drop). `Debug`
/// never shows the key.
pub struct WrappedKek {
    kek: Zeroizing<[u8; KEK_LEN]>,
}

impl fmt::Debug for WrappedKek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WrappedKek(..)")
    }
}

impl WrappedKek {
    pub fn new(kek: Zeroizing<[u8; KEK_LEN]>) -> WrappedKek {
        WrappedKek { kek }
    }

    /// Fails only if `ring` refused a 32-byte AES-256 key, which it does not.
    fn key(&self) -> Result<LessSafeKey, ProtectError> {
        UnboundKey::new(&AES_256_GCM, &self.kek[..])
            .map(LessSafeKey::new)
            .map_err(|_| ProtectError::Size)
    }
}

impl KeyProtector for WrappedKek {
    fn protect(&self, purpose: KeyPurpose, secret: &[u8]) -> Result<Vec<u8>, ProtectError> {
        // An empty secret would unwrap to nothing; no caller has one.
        if secret.is_empty() {
            return Err(ProtectError::Size);
        }
        let nonce = random_bytes::<NONCE_LEN>().map_err(|_| ProtectError::Random)?;
        let key = self.key()?;
        // The secret is copied in before it is encrypted in place: wiped on drop if anything
        // fails. The capacity covers the tag, so the buffer is never moved (which would leave an
        // unwiped copy behind).
        let mut out = Zeroizing::new(Vec::with_capacity(HEADER_LEN + secret.len() + TAG_LEN));
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(secret);
        let tag = key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad(purpose)),
                &mut out[HEADER_LEN..],
            )
            .map_err(|_| ProtectError::Size)?;
        out.extend_from_slice(tag.as_ref());
        // Only ciphertext now; taken out, leaving an empty vector to the wipe.
        Ok(std::mem::take(&mut *out))
    }

    fn unprotect(
        &self,
        purpose: KeyPurpose,
        blob: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ProtectError> {
        if blob.len() < HEADER_LEN + TAG_LEN || &blob[..MAGIC.len()] != MAGIC {
            return Err(ProtectError::Rejected);
        }
        let nonce = Nonce::try_assume_unique_for_key(&blob[MAGIC.len()..HEADER_LEN])
            .map_err(|_| ProtectError::Rejected)?;
        // Decrypted in a buffer that is wiped on drop, on success and on failure.
        let mut buf = Zeroizing::new(blob[HEADER_LEN..].to_vec());
        let len = self
            .key()?
            .open_in_place(nonce, Aad::from(aad(purpose)), &mut buf[..])
            .map_err(|_| ProtectError::Rejected)?
            .len();
        buf.truncate(len);
        if buf.is_empty() {
            return Err(ProtectError::Empty);
        }
        Ok(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [KeyPurpose; 4] = [
        KeyPurpose::Database,
        KeyPurpose::ServerTls,
        KeyPurpose::DeviceCa,
        KeyPurpose::RollbackRecord,
    ];
    const SECRET: &[u8] = b"MARKER-SECRET-0123456789abcdef";

    fn kek(b: u8) -> WrappedKek {
        WrappedKek::new(Zeroizing::new([b; KEK_LEN]))
    }

    #[test]
    fn round_trip_without_the_secret_in_the_blob() {
        let w = kek(1);
        for p in ALL {
            let blob = w.protect(p, SECRET).unwrap();
            assert_eq!(blob.len(), HEADER_LEN + SECRET.len() + TAG_LEN);
            assert_eq!(&blob[..8], b"AGTWRP01");
            assert!(!blob.windows(SECRET.len()).any(|x| x == SECRET));
            assert_eq!(w.unprotect(p, &blob).unwrap().as_slice(), SECRET);
        }
    }

    #[test]
    fn each_wrap_has_its_own_nonce() {
        let w = kek(1);
        let a = w.protect(KeyPurpose::Database, SECRET).unwrap();
        let b = w.protect(KeyPurpose::Database, SECRET).unwrap();
        assert_ne!(a[8..HEADER_LEN], b[8..HEADER_LEN]);
        assert_ne!(a, b);
    }

    /// The DPAPI test's properties (protect.rs), here for the KEK.
    #[test]
    fn purposes_are_separate() {
        let w = kek(1);
        for p in ALL {
            let blob = w.protect(p, SECRET).unwrap();
            for q in ALL.into_iter().filter(|q| *q != p) {
                assert_eq!(
                    w.unprotect(q, &blob).unwrap_err(),
                    ProtectError::Rejected,
                    "{p:?} opened as {q:?}"
                );
            }
        }
    }

    #[test]
    fn every_changed_byte_is_rejected() {
        let w = kek(1);
        let blob = w.protect(KeyPurpose::DeviceCa, SECRET).unwrap();
        for i in 0..blob.len() {
            for bit in [0x01, 0x80] {
                let mut bad = blob.clone();
                bad[i] ^= bit;
                assert_eq!(
                    w.unprotect(KeyPurpose::DeviceCa, &bad).unwrap_err(),
                    ProtectError::Rejected,
                    "byte {i} bit {bit:#x}"
                );
            }
        }
    }

    #[test]
    fn another_kek_is_rejected() {
        let blob = kek(1).protect(KeyPurpose::Database, SECRET).unwrap();
        let mut other = [1u8; KEK_LEN];
        other[31] = 2;
        assert_eq!(
            WrappedKek::new(Zeroizing::new(other))
                .unprotect(KeyPurpose::Database, &blob)
                .unwrap_err(),
            ProtectError::Rejected
        );
    }

    #[test]
    fn short_extended_or_foreign_blobs_are_rejected() {
        let w = kek(1);
        let blob = w.protect(KeyPurpose::Database, SECRET).unwrap();
        for len in 0..blob.len() {
            assert_eq!(
                w.unprotect(KeyPurpose::Database, &blob[..len]).unwrap_err(),
                ProtectError::Rejected,
                "{len}"
            );
        }
        let mut longer = blob.clone();
        longer.push(0);
        assert_eq!(
            w.unprotect(KeyPurpose::Database, &longer).unwrap_err(),
            ProtectError::Rejected
        );
        // Plain secret, no magic
        assert_eq!(
            w.unprotect(KeyPurpose::Database, SECRET).unwrap_err(),
            ProtectError::Rejected
        );
    }

    #[test]
    fn empty_secrets_are_refused() {
        assert_eq!(
            kek(1).protect(KeyPurpose::Database, b"").unwrap_err(),
            ProtectError::Size
        );
    }

    /// Pins the format: a blob built here by hand, with the documented layout and associated data,
    /// opens; so a change to either breaks this test, not the owner's stored keys.
    #[test]
    fn format_is_the_documented_one() {
        let w = kek(5);
        let nonce = [9u8; NONCE_LEN];
        let mut body = SECRET.to_vec();
        let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &[5u8; KEK_LEN]).unwrap());
        let tag = key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(b"AGETTALK/bridge-storage/v1/server-tls"),
                &mut body,
            )
            .unwrap();
        let blob = [b"AGTWRP01".as_slice(), &nonce, &body, tag.as_ref()].concat();
        assert_eq!(
            w.unprotect(KeyPurpose::ServerTls, &blob)
                .unwrap()
                .as_slice(),
            SECRET
        );
    }

    #[test]
    fn debug_hides_the_key() {
        assert_eq!(format!("{:?}", kek(0x41)), "WrappedKek(..)");
    }
}
