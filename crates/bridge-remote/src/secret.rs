//! Secrets and encrypted SSH keys (request §2, §2A; design §3.3 "키").
//!
//! Secrets enter as [`Zeroizing<String>`] buffers borrowed mutably. Every authentication
//! function **wipes the caller's buffer** (zeroes the bytes, length 0) as soon as the value
//! has been handed to russh or used for decryption, before waiting for the server, on success
//! and on every error path. Copies we do not control are listed in the crate docs ("What
//! russh does with secrets").
//!
//! Keys: only encrypted OpenSSH private keys (`aes256-ctr` or `aes256-gcm@openssh.com` with
//! `bcrypt-pbkdf`), algorithms ed25519, ecdsa-sha2-nistp256 and -nistp384. Unencrypted keys are
//! refused at registration ([`EncryptedKey::from_openssh`]); there is no plaintext fallback. The
//! file must be one PEM block and nothing else, and use at most [`MAX_BCRYPT_ROUNDS`] rounds.

use std::sync::Arc;

use russh::keys::ssh_key::{Cipher, EcdsaCurve, Kdf};
use russh::keys::{Algorithm, HashAlg, PrivateKey};
use zeroize::{Zeroize, Zeroizing};

use crate::error::RemoteError;

/// Largest accepted OpenSSH private key file. ed25519/ecdsa keys are far smaller.
pub const MAX_KEY_FILE_BYTES: usize = 16 * 1024;
/// Largest accepted password or passphrase (matches `secret.submit` value limit).
pub const MAX_SECRET_BYTES: usize = 1024;

/// Most `bcrypt-pbkdf` rounds accepted in a key file. `ssh-keygen` writes 16 by default (`-a`),
/// and `-a 100` is a common hardening advice, so 200 leaves room above it. Each round costs the
/// same again at every connection, on the Bridge's runtime (see the design note for the time
/// measured). A key saved with more is refused at import as unsupported; re-encrypt it with
/// `ssh-keygen -p -a 200 -f <file>` or fewer.
pub const MAX_BCRYPT_ROUNDS: u32 = 200;

const PEM_BEGIN: &[u8] = b"-----BEGIN OPENSSH PRIVATE KEY-----";
const PEM_END: &[u8] = b"-----END OPENSSH PRIVATE KEY-----";

/// The file is exactly one OpenSSH PEM block: nothing but line breaks and spaces before its
/// `BEGIN` line or after its `END` line, and one of each. Data appended after the block (which
/// the parser would ignore) is refused, so what is stored is only the key.
fn single_pem_block(pem: &[u8]) -> bool {
    let blank = |b: &u8| matches!(b, b'\r' | b'\n' | b' ' | b'\t');
    let Some(start) = pem.iter().position(|b| !blank(b)) else {
        return false;
    };
    let end = pem.iter().rposition(|b| !blank(b)).map_or(0, |i| i + 1);
    let body = &pem[start..end];
    let count = |needle: &[u8]| body.windows(needle.len()).filter(|w| *w == needle).count();
    body.starts_with(PEM_BEGIN)
        && body.ends_with(PEM_END)
        && count(PEM_BEGIN) == 1
        && count(PEM_END) == 1
}

/// Wipe a secret buffer: zero every byte of its capacity and set its length to 0.
pub fn wipe(secret: &mut Zeroizing<String>) {
    secret.zeroize();
}

pub(crate) fn check_secret(secret: &Zeroizing<String>) -> Result<(), RemoteError> {
    if secret.is_empty() || secret.len() > MAX_SECRET_BYTES || secret.contains('\0') {
        return Err(RemoteError::Invalid);
    }
    Ok(())
}

/// Public metadata of a registered key. No secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyMetadata {
    pub key_id: String,
    pub algorithm: String,
    /// `SHA256:...` of the public key (readable without the passphrase).
    pub fingerprint: String,
    pub cipher: String,
}

/// An encrypted OpenSSH private key, checked at registration. Holding it in memory is not a
/// secret: the private part stays encrypted until [`EncryptedKey::decrypt`].
#[derive(Clone)]
pub struct EncryptedKey {
    meta: KeyMetadata,
    key: PrivateKey,
}

impl std::fmt::Debug for EncryptedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedKey")
            .field("meta", &self.meta)
            .finish_non_exhaustive()
    }
}

impl EncryptedKey {
    /// PC-side registration check (`sshkey import`). Refuses unencrypted keys
    /// ([`RemoteError::KeyNotEncrypted`]), other ciphers/KDFs, RSA/DSA/sk keys
    /// ([`RemoteError::KeyUnsupported`]) and anything unparsable ([`RemoteError::KeyInvalid`]).
    /// The same check runs again when the stored file is loaded for a connection.
    pub fn from_openssh(key_id: &str, pem: &[u8]) -> Result<Self, RemoteError> {
        if key_id.is_empty() || pem.len() > MAX_KEY_FILE_BYTES {
            return Err(RemoteError::Invalid);
        }
        if !single_pem_block(pem) {
            return Err(RemoteError::KeyInvalid);
        }
        let key = PrivateKey::from_openssh(pem).map_err(|_| RemoteError::KeyInvalid)?;
        if !key.is_encrypted() {
            // `key` holds the plaintext private key here; it is zeroized on drop by ssh-key.
            return Err(RemoteError::KeyNotEncrypted);
        }
        let cipher = key.cipher();
        if !matches!(cipher, Cipher::Aes256Ctr | Cipher::Aes256Gcm) {
            return Err(RemoteError::KeyUnsupported);
        }
        // The round count is the file's own: unbounded, it would make every connection spend
        // as long as the file says deriving the key.
        match key.kdf() {
            Kdf::Bcrypt { rounds, .. } if (1..=MAX_BCRYPT_ROUNDS).contains(rounds) => {}
            _ => return Err(RemoteError::KeyUnsupported),
        }
        match key.algorithm() {
            Algorithm::Ed25519
            | Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256 | EcdsaCurve::NistP384,
            } => {}
            _ => return Err(RemoteError::KeyUnsupported),
        }
        let meta = KeyMetadata {
            key_id: key_id.to_owned(),
            algorithm: key.algorithm().as_str().to_owned(),
            fingerprint: key.public_key().fingerprint(HashAlg::Sha256).to_string(),
            cipher: cipher.as_str().to_owned(),
        };
        Ok(Self { meta, key })
    }

    pub fn metadata(&self) -> &KeyMetadata {
        &self.meta
    }

    /// [`EncryptedKey::decrypt`] on tokio's blocking pool: the bcrypt-pbkdf derivation (up to
    /// [`MAX_BCRYPT_ROUNDS`] rounds, about 1.4 s) must not stall an async worker. The passphrase
    /// is moved (not copied) out of the caller's buffer into a `Zeroizing` owned by the closure,
    /// so it is wiped on every path, a panic included (unwinding drops it), and even if this
    /// future is dropped while the job runs. No lock is held across the await. A panicked or
    /// cancelled job is [`RemoteError::Internal`].
    pub(crate) async fn decrypt_blocking(
        &self,
        passphrase: &mut Zeroizing<String>,
    ) -> Result<Arc<PrivateKey>, RemoteError> {
        let mut owned = Zeroizing::new(std::mem::take(&mut **passphrase));
        wipe(passphrase);
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.decrypt(&mut owned))
            .await
            .map_err(|_| RemoteError::Internal)?
    }

    /// Decrypt in memory. The passphrase buffer is wiped before this returns, whatever the
    /// outcome. A wrong passphrase is [`RemoteError::AuthFailed`].
    pub(crate) fn decrypt(
        &self,
        passphrase: &mut Zeroizing<String>,
    ) -> Result<Arc<PrivateKey>, RemoteError> {
        let checked = check_secret(passphrase);
        let result = match checked {
            Ok(()) => self.key.decrypt(passphrase.as_bytes()),
            Err(e) => {
                wipe(passphrase);
                return Err(e);
            }
        };
        wipe(passphrase);
        let key = result.map_err(|_| RemoteError::AuthFailed)?;
        if key.public_key().key_data() != self.key.public_key().key_data() {
            return Err(RemoteError::KeyInvalid);
        }
        Ok(Arc::new(key))
    }
}
