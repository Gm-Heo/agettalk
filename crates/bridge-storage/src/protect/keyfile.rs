//! The Linux key file (design unix-bridge.md 2.1 "Linux(헤드리스)"): the KEK of [`WrappedKek`]
//! locked with the owner's passphrase. There is no unlocked form and no plaintext fallback.
//!
//! Layout ([`FILE_LEN`] = 97 bytes, integers little-endian):
//!
//! | offset | length | field |
//! |---|---|---|
//! | 0  | 8  | `AGTKEK01` |
//! | 8  | 1  | KDF: `1` = Argon2id, version 0x13 |
//! | 9  | 4  | `m`: memory in KiB |
//! | 13 | 4  | `t`: passes |
//! | 17 | 4  | `p`: lanes |
//! | 21 | 16 | salt |
//! | 37 | 12 | nonce |
//! | 49 | 48 | AES-256-GCM of the 32-byte KEK with its 16-byte tag; key = Argon2id(passphrase, salt, m, t, p) (32 bytes); associated data = bytes 0..49 (the whole header) |
//!
//! Every new file uses [`KdfParams::DEFAULT`] (64 MiB, 3 passes, 1 lane). The parameters are in
//! the header, so a later version can raise them. A file is read only if its parameters are within
//! [`KdfParams::check`]'s bounds, **before** Argon2 runs, so a file cannot make the Bridge allocate
//! an absurd amount of memory or spend hours. A wrong passphrase, a changed byte anywhere in the
//! file and another file's header all end as [`FormatError::Rejected`]: they cannot be told apart.
//!
//! Format and cryptography are platform independent and tested on every OS; the file itself
//! (location, permissions, writing) is Linux only (`file`).
//!
//! Limits (design 2.1 A10): the file can be guessed at offline, so its strength is the passphrase's
//! and Argon2's cost. Changing the passphrase rewraps the same KEK: an old copy of the file still
//! opens with the old passphrase.

use std::fmt;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use bridge_security::rng::random_bytes;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use zeroize::Zeroizing;

use super::wrapped::KEK_LEN;

#[cfg(target_os = "linux")]
mod file;
#[cfg(target_os = "linux")]
pub use file::{KeyFile, KeyFileError, check_absent, create};

/// Length of a key file in bytes.
pub const FILE_LEN: usize = HEADER_LEN + KEK_LEN + TAG_LEN;
const MAGIC: &[u8; 8] = b"AGTKEK01";
const KDF_ARGON2ID: u8 = 1;
const SALT_LEN: usize = 16;
const TAG_LEN: usize = 16;
const PARAMS_AT: usize = 9;
const SALT_AT: usize = 21;
const NONCE_AT: usize = SALT_AT + SALT_LEN;
const HEADER_LEN: usize = NONCE_AT + NONCE_LEN;

/// Argon2id cost parameters, as stored in the header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m_kib: u32,
    /// Passes over the memory.
    pub t: u32,
    /// Lanes.
    pub p: u32,
}

impl KdfParams {
    /// What every new file uses (design 2.1): 64 MiB, 3 passes, 1 lane.
    pub const DEFAULT: KdfParams = KdfParams {
        m_kib: 64 * 1024,
        t: 3,
        p: 1,
    };
    /// 19 MiB: OWASP's lowest recommended Argon2id memory.
    pub const MIN_M_KIB: u32 = 19 * 1024;
    /// 1 GiB, 16 times the default. Any more is refused before allocating.
    pub const MAX_M_KIB: u32 = 1024 * 1024;
    pub const MIN_T: u32 = 1;
    pub const MAX_T: u32 = 16;
    pub const MIN_P: u32 = 1;
    pub const MAX_P: u32 = 8;

    /// Whether a file with these parameters may be read (or written).
    pub fn check(&self) -> Result<(), FormatError> {
        let ok = (Self::MIN_M_KIB..=Self::MAX_M_KIB).contains(&self.m_kib)
            && (Self::MIN_T..=Self::MAX_T).contains(&self.t)
            && (Self::MIN_P..=Self::MAX_P).contains(&self.p);
        if ok {
            Ok(())
        } else {
            Err(FormatError::Params(*self))
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FormatError {
    #[error("the key file has the wrong size ({0} bytes, expected {FILE_LEN})")]
    Length(u64),
    #[error("this is not an AGETTALK key file (or a newer, unknown format)")]
    Magic,
    #[error("the key file uses an unknown key derivation ({0})")]
    Kdf(u8),
    #[error(
        "the key file's key derivation parameters are out of bounds (memory {} KiB, {} passes, \
         {} lanes); it was not used",
        .0.m_kib, .0.t, .0.p
    )]
    Params(KdfParams),
    /// Authentication failed: the passphrase is wrong, or the file was changed.
    #[error("wrong passphrase, or the key file was changed")]
    Rejected,
    #[error("the system random generator failed")]
    Random,
    #[error("not enough memory for the key derivation")]
    OutOfMemory,
    #[error("the key derivation or encryption failed")]
    Internal,
}

/// A passphrase, wiped from memory on drop. `Debug` shows only the length.
pub struct Passphrase(Zeroizing<Vec<u8>>);

impl fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Passphrase({} bytes)", self.0.len())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PassphraseError {
    #[error("the passphrase is empty")]
    Empty,
    #[error(
        "the passphrase must have at least {} characters",
        Passphrase::MIN_CHARS
    )]
    TooShort,
    #[error("the passphrase must be at most {} bytes", Passphrase::MAX_BYTES)]
    TooLong,
    #[error("the passphrase is not valid UTF-8 text")]
    NotText,
}

impl Passphrase {
    /// Minimum length of a new passphrase, in characters (Unicode scalar values), design 2.1.
    pub const MIN_CHARS: usize = 12;
    /// Maximum length in bytes (also the unlock protocol's limit, design 2.1).
    pub const MAX_BYTES: usize = 1024;

    /// A passphrase to set (`init-key`, the new one of `change-passphrase`): UTF-8 text of at
    /// least [`Self::MIN_CHARS`] characters and at most [`Self::MAX_BYTES`] bytes. Used exactly
    /// as typed: no trimming, no Unicode normalisation.
    pub fn new(bytes: &[u8]) -> Result<Passphrase, PassphraseError> {
        let p = Self::existing(bytes)?;
        let text = std::str::from_utf8(bytes).map_err(|_| PassphraseError::NotText)?;
        if text.chars().count() < Self::MIN_CHARS {
            return Err(PassphraseError::TooShort);
        }
        Ok(p)
    }

    /// A passphrase to unlock with: 1 to [`Self::MAX_BYTES`] bytes. Not held to the rules of
    /// [`Self::new`], so that a passphrase set under older rules still unlocks.
    pub fn existing(bytes: &[u8]) -> Result<Passphrase, PassphraseError> {
        if bytes.is_empty() {
            return Err(PassphraseError::Empty);
        }
        if bytes.len() > Self::MAX_BYTES {
            return Err(PassphraseError::TooLong);
        }
        Ok(Passphrase(Zeroizing::new(bytes.to_vec())))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Lock `kek` with `pass` under [`KdfParams::DEFAULT`], a new random salt and nonce.
pub fn seal(kek: &[u8; KEK_LEN], pass: &Passphrase) -> Result<[u8; FILE_LEN], FormatError> {
    let salt = random_bytes::<SALT_LEN>().map_err(|_| FormatError::Random)?;
    let nonce = random_bytes::<NONCE_LEN>().map_err(|_| FormatError::Random)?;
    seal_with(kek, pass, KdfParams::DEFAULT, salt, nonce)
}

/// [`seal`] with given parameters, salt and nonce.
pub(crate) fn seal_with(
    kek: &[u8; KEK_LEN],
    pass: &Passphrase,
    params: KdfParams,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
) -> Result<[u8; FILE_LEN], FormatError> {
    params.check()?;
    // Holds the plain KEK until it is encrypted in place: wiped on drop, also if anything fails.
    let mut out = Zeroizing::new([0u8; FILE_LEN]);
    out[..MAGIC.len()].copy_from_slice(MAGIC);
    out[MAGIC.len()] = KDF_ARGON2ID;
    for (i, v) in [params.m_kib, params.t, params.p].into_iter().enumerate() {
        out[PARAMS_AT + 4 * i..PARAMS_AT + 4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
    out[SALT_AT..NONCE_AT].copy_from_slice(&salt);
    out[NONCE_AT..HEADER_LEN].copy_from_slice(&nonce);
    let key = derive(params, &salt, pass)?;
    let (header, body) = out.split_at_mut(HEADER_LEN);
    body[..KEK_LEN].copy_from_slice(kek);
    let tag = aead_key(&key)?
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&*header),
            &mut body[..KEK_LEN],
        )
        .map_err(|_| FormatError::Internal)?;
    body[KEK_LEN..].copy_from_slice(tag.as_ref());
    // Only ciphertext now: this copy needs no wiping, the buffer is wiped anyway.
    Ok(*out)
}

/// The header's parameters, if `file` is a key file of this format whose parameters are within
/// bounds. Runs no key derivation.
pub fn check_header(file: &[u8]) -> Result<KdfParams, FormatError> {
    if file.len() != FILE_LEN {
        return Err(FormatError::Length(file.len() as u64));
    }
    if &file[..MAGIC.len()] != MAGIC {
        return Err(FormatError::Magic);
    }
    if file[MAGIC.len()] != KDF_ARGON2ID {
        return Err(FormatError::Kdf(file[MAGIC.len()]));
    }
    let word = |i: usize| {
        let at = PARAMS_AT + 4 * i;
        u32::from_le_bytes([file[at], file[at + 1], file[at + 2], file[at + 3]])
    };
    let params = KdfParams {
        m_kib: word(0),
        t: word(1),
        p: word(2),
    };
    params.check()?;
    Ok(params)
}

/// The KEK in `file`, unlocked with `pass`. The header is checked first ([`check_header`]).
pub fn open(file: &[u8], pass: &Passphrase) -> Result<Zeroizing<[u8; KEK_LEN]>, FormatError> {
    let params = check_header(file)?;
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&file[SALT_AT..NONCE_AT]);
    let key = derive(params, &salt, pass)?;
    unseal(file, &key)
}

/// The AEAD part of [`open`], with an already derived key.
fn unseal(file: &[u8], key: &[u8; KEK_LEN]) -> Result<Zeroizing<[u8; KEK_LEN]>, FormatError> {
    let nonce = Nonce::try_assume_unique_for_key(&file[NONCE_AT..HEADER_LEN])
        .map_err(|_| FormatError::Rejected)?;
    let mut body = Zeroizing::new([0u8; KEK_LEN + TAG_LEN]);
    body.copy_from_slice(&file[HEADER_LEN..]);
    let plain = aead_key(key)?
        .open_in_place(nonce, Aad::from(&file[..HEADER_LEN]), &mut body[..])
        .map_err(|_| FormatError::Rejected)?;
    let mut kek = Zeroizing::new([0u8; KEK_LEN]);
    if plain.len() != KEK_LEN {
        return Err(FormatError::Rejected);
    }
    kek.copy_from_slice(plain);
    Ok(kek)
}

fn aead_key(key: &[u8; KEK_LEN]) -> Result<LessSafeKey, FormatError> {
    UnboundKey::new(&AES_256_GCM, key)
        .map(LessSafeKey::new)
        .map_err(|_| FormatError::Internal)
}

/// Argon2id(pass, salt) with `params`, 32 bytes. The working memory is allocated without aborting
/// on failure and wiped afterwards.
fn derive(
    params: KdfParams,
    salt: &[u8; SALT_LEN],
    pass: &Passphrase,
) -> Result<Zeroizing<[u8; KEK_LEN]>, FormatError> {
    params.check()?;
    let p = Params::new(params.m_kib, params.t, params.p, Some(KEK_LEN))
        .map_err(|_| FormatError::Params(params))?;
    let blocks = p.block_count();
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut memory: Zeroizing<Vec<Block>> = Zeroizing::new(Vec::new());
    memory
        .try_reserve_exact(blocks)
        .map_err(|_| FormatError::OutOfMemory)?;
    memory.resize(blocks, Block::default());
    let mut out = Zeroizing::new([0u8; KEK_LEN]);
    argon
        .hash_password_into_with_memory(pass.as_bytes(), salt, &mut out[..], &mut memory[..])
        .map_err(|_| FormatError::Internal)?;
    Ok(out)
}

#[cfg(test)]
mod tests;
