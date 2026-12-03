//! Record sealing, inside and independent of SQLCipher: AES-256-GCM with a random 96-bit nonce, bound by associated data to the store,
//! schema version, table and row key. Layout: `nonce(12) || ciphertext || tag(16)`.
//!
//! Random nonces are safe here: the write rate (local admin actions) is many orders of magnitude
//! below the 2^32 messages-per-key limit.
//!
//! Sealing alone does not detect deletion of a row or replay of an older body of the *same* row;
//! the root hash in `store.rs` does.

use bridge_security::rng::random_bytes;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use zeroize::Zeroizing;

/// Key length of the sealer, and of the separate SQLCipher key.
pub(crate) const KEY_LEN: usize = 32;
pub(crate) const STORE_ID_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("sealing failed")]
pub(crate) struct SealError;

/// ring does not wipe its expanded key on drop; that copy lives until process exit.
#[derive(Clone)]
pub(crate) struct Sealer {
    key: LessSafeKey,
    store_id: [u8; STORE_ID_LEN],
}

impl Sealer {
    pub fn new(key: &[u8], store_id: [u8; STORE_ID_LEN]) -> Result<Self, SealError> {
        let key = UnboundKey::new(&AES_256_GCM, key).map_err(|_| SealError)?;
        Ok(Self {
            key: LessSafeKey::new(key),
            store_id,
        })
    }

    /// Every variable-length field is length-prefixed, so no two contexts share an encoding.
    fn aad(&self, schema: u32, table: &str, row: &str) -> Vec<u8> {
        let mut a = b"agettalk-record-v1\0".to_vec();
        a.extend_from_slice(&self.store_id);
        a.extend_from_slice(&schema.to_be_bytes());
        for part in [table, row] {
            a.extend_from_slice(&(part.len() as u64).to_be_bytes());
            a.extend_from_slice(part.as_bytes());
        }
        a
    }

    pub fn seal(
        &self,
        schema: u32,
        table: &str,
        row: &str,
        plain: &[u8],
    ) -> Result<Vec<u8>, SealError> {
        let nonce = random_bytes::<NONCE_LEN>().map_err(|_| SealError)?;
        // Reserved up front so encrypting in place cannot reallocate and strand a plaintext copy.
        let mut body = Vec::with_capacity(plain.len() + AES_256_GCM.tag_len());
        body.extend_from_slice(plain);
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(self.aad(schema, table, row)),
                &mut body,
            )
            .map_err(|_| SealError)?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub fn open(
        &self,
        schema: u32,
        table: &str,
        row: &str,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, SealError> {
        let (nonce, body) = sealed.split_at_checked(NONCE_LEN).ok_or(SealError)?;
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| SealError)?;
        let mut buf = Zeroizing::new(body.to_vec());
        let len = self
            .key
            .open_in_place(
                nonce,
                Aad::from(self.aad(schema, table, row)),
                buf.as_mut_slice(),
            )
            .map_err(|_| SealError)?
            .len();
        buf.truncate(len);
        Ok(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Any change of context (store, schema, table, row), key or ciphertext must fail to open.
    #[test]
    fn sealed_records_are_bound_to_their_context() {
        let s = Sealer::new(&[7; KEY_LEN], [1; STORE_ID_LEN]).unwrap();
        let c = s.seal(1, "device", "a", b"MARKER").unwrap();
        assert!(!c.windows(6).any(|w| w == b"MARKER"));
        assert_eq!(s.open(1, "device", "a", &c).unwrap().as_slice(), b"MARKER");
        assert!(s.open(2, "device", "a", &c).is_err(), "schema");
        assert!(s.open(1, "state", "a", &c).is_err(), "table");
        assert!(s.open(1, "device", "b", &c).is_err(), "row");
        assert!(s.open(1, "devic", "ea", &c).is_err(), "field boundary");
        let other_store = Sealer::new(&[7; KEY_LEN], [2; STORE_ID_LEN]).unwrap();
        assert!(other_store.open(1, "device", "a", &c).is_err(), "store");
        let other_key = Sealer::new(&[8; KEY_LEN], [1; STORE_ID_LEN]).unwrap();
        assert!(other_key.open(1, "device", "a", &c).is_err(), "key");
        for i in 0..c.len() {
            let mut bad = c.clone();
            bad[i] ^= 1;
            assert!(s.open(1, "device", "a", &bad).is_err(), "byte {i}");
        }
        assert!(s.open(1, "device", "a", b"short").is_err());
        assert_ne!(c, s.seal(1, "device", "a", b"MARKER").unwrap(), "nonce");
    }
}
