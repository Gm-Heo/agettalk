//! OS key protection.
//!
//! Every secret (DB key, server TLS key, Device CA key) is protected on its own, under its own
//! [`KeyPurpose`]. There is no plaintext fallback: a platform without an implementation returns
//! [`ProtectError::Unsupported`].
//!
//! - Windows: DPAPI CurrentUser (below).
//! - macOS: [`WrappedKek`] with the KEK from the login keychain (`bridge_os::keychain`): read, or
//!   made only if the item does not exist; any other Keychain failure is
//!   [`ProtectError::KeyLocked`]. Not run on a Mac yet (design unix-bridge.md S2 "[Mac 필요]").
//!   **Not used yet:** [`platform_protector`] refuses on macOS until the start can open a store
//!   (design S5), because a refused start must not leave a new Keychain item behind. In S5 the
//!   item may be made only for an empty data directory (a first run); for an existing store a
//!   missing item is an error.
//! - Linux: [`WrappedKek`] with the KEK from the passphrase-locked key file ([`keyfile`], made by
//!   `agettalk-bridge init-key`). Unlocking it at start needs the passphrase from the terminal
//!   or the unlock socket, which is design slice S7: until then [`platform_protector`] refuses,
//!   and S7 passes the protector from [`keyfile::KeyFile::unlock`] to the store instead.
//!
//! Limit: Windows DPAPI (CurrentUser) protects against other users and offline disk access. Any
//! process already running as the same user can call DPAPI too. The entropy below is public and
//! only separates uses from each other; it is not a secret. The same holds for the Keychain
//! (a process the user allowed) and for an unlocked key file (the KEK is in the Bridge's memory).

use std::sync::Arc;

use zeroize::Zeroizing;

#[cfg(any(target_os = "linux", test))]
pub mod keyfile;
mod wrapped;

pub use wrapped::{KEK_LEN, WrappedKek};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPurpose {
    /// Seals database records and the rollback anchor.
    Database,
    /// Server TLS identity (the key mobiles pin).
    ServerTls,
    /// Signs device certificates.
    DeviceCa,
    /// The rollback record outside the data directory. Not a key: it is never in a key file.
    RollbackRecord,
}

impl KeyPurpose {
    pub fn label(self) -> &'static str {
        match self {
            Self::Database => "database",
            Self::ServerTls => "server-tls",
            Self::DeviceCa => "device-ca",
            Self::RollbackRecord => "rollback-record",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProtectError {
    #[error(
        "no OS key protection is implemented for this platform ({0}); refusing to store keys \
         unprotected"
    )]
    Unsupported(&'static str),
    #[error("the OS key store refused the operation (code {0:#x})")]
    Os(u32),
    #[error("key data has an invalid size")]
    Size,
    /// It reported success, but the result was empty. Such a value could never be decrypted.
    #[error("the OS key store returned no data")]
    Empty,
    /// [`WrappedKek`]: the blob did not authenticate. It was made for another purpose, was
    /// changed, or was wrapped with another key.
    #[error("the protected key was rejected (another purpose, changed data, or another key)")]
    Rejected,
    /// macOS: the Keychain did not give the Bridge's key (status code): access denied, keychain
    /// locked, no prompt possible (SSH), or any other failure except "not found". No new key was
    /// made.
    #[error(
        "the macOS Keychain did not give the Bridge's key (status {0}). Unlock the login \
         keychain and allow access when asked (on the Mac itself, not over SSH), then start again"
    )]
    KeyLocked(i32),
    /// macOS: the Keychain item of the Bridge's key does not hold a valid key. It was not
    /// replaced.
    #[error("the Keychain item of the Bridge's key does not hold a valid key; it was not replaced")]
    BadKeyItem,
    /// A new key or nonce was needed and the system random generator failed.
    #[error("the system random generator failed")]
    Random,
}

/// Wraps and unwraps a secret with a key held by the OS. Implementations must bind the purpose,
/// so a blob made for one purpose cannot be unwrapped for another.
pub trait KeyProtector: Send + Sync {
    fn protect(&self, purpose: KeyPurpose, secret: &[u8]) -> Result<Vec<u8>, ProtectError>;
    fn unprotect(
        &self,
        purpose: KeyPurpose,
        blob: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ProtectError>;
}

/// The protector for this OS.
pub fn platform_protector() -> Result<Arc<dyn KeyProtector>, ProtectError> {
    #[cfg(windows)]
    {
        Ok(Arc::new(dpapi::Dpapi))
    }
    // Asking the Keychain could make a new item (the KEK) for a start that is then refused: the
    // store cannot open on macOS before design S5. So nothing touches the Keychain until then, and
    // S5 must make the item only for an empty data directory.
    #[cfg(target_os = "macos")]
    {
        Err(ProtectError::Unsupported(
            "macos: the Keychain key is used only once the store can open on macOS (design S5)",
        ))
    }
    // The key file needs the passphrase, which only the start flow can ask for (design S7).
    #[cfg(target_os = "linux")]
    {
        Err(ProtectError::Unsupported(
            "linux: unlocking the passphrase-locked key file at start is not implemented yet",
        ))
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        Err(ProtectError::Unsupported(std::env::consts::OS))
    }
}

/// macOS: the KEK from the Keychain, read once per process and kept for its life (design 2.1), so
/// the Keychain is asked (and may prompt) only once. Kept ready for design S5; nothing calls it
/// yet (see [`platform_protector`]).
#[cfg(target_os = "macos")]
#[allow(
    dead_code,
    reason = "used from design S5 on, for an empty data directory only"
)]
mod keychain {
    use std::sync::{Arc, OnceLock};

    use bridge_security::rng::random_bytes;
    use zeroize::Zeroizing;

    use super::{KeyProtector, ProtectError, WrappedKek, from_keychain};

    pub(super) fn protector() -> Result<Arc<dyn KeyProtector>, ProtectError> {
        static KEK: OnceLock<Arc<WrappedKek>> = OnceLock::new();
        if let Some(k) = KEK.get() {
            return Ok(k.clone());
        }
        let kek = bridge_os::keychain::bridge_kek(|| random_bytes().ok().map(Zeroizing::new))
            .map_err(from_keychain)?;
        // Two callers can get here at once (threads of this process, or another process). Each
        // then read the item, or found none and tried to add its own key: only one add succeeds,
        // the other fails as a duplicate and returns an error above (never a second key). A key
        // that got here was read back from the item, so whichever one is kept equals the item.
        Ok(KEK.get_or_init(|| Arc::new(WrappedKek::new(kek))).clone())
    }
}

/// How a Keychain failure is reported. Compiled on Linux for its test.
#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
#[cfg_attr(
    target_os = "macos",
    allow(dead_code, reason = "used from design S5 on, see `keychain`")
)]
fn from_keychain(e: bridge_os::keychain::KeychainError) -> ProtectError {
    use bridge_os::keychain::KeychainError;
    match e {
        KeychainError::Locked(code) => ProtectError::KeyLocked(code),
        KeychainError::BadItem => ProtectError::BadKeyItem,
        KeychainError::Random => ProtectError::Random,
    }
}

#[cfg(all(test, target_os = "linux"))]
mod keychain_tests {
    use bridge_os::keychain::KeychainError;

    use super::{ProtectError, from_keychain};

    /// Every Keychain failure stops the start; none of them reads as "try a new key".
    #[test]
    fn keychain_failures_are_reported_as_they_are() {
        assert_eq!(
            from_keychain(KeychainError::Locked(-25308)),
            ProtectError::KeyLocked(-25308)
        );
        assert_eq!(
            from_keychain(KeychainError::BadItem),
            ProtectError::BadKeyItem
        );
        assert_eq!(from_keychain(KeychainError::Random), ProtectError::Random);
        assert!(
            ProtectError::KeyLocked(-128)
                .to_string()
                .contains("not over SSH")
        );
    }

    /// Until the start flow can ask for the passphrase (S7), Linux refuses; it never makes or
    /// uses a key on its own.
    #[test]
    fn linux_start_refuses_without_the_unlock_flow() {
        assert!(matches!(
            super::platform_protector(),
            Err(ProtectError::Unsupported(_))
        ));
    }
}

#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    use super::ProtectError;

    /// Until the store can open on macOS (design S5), a start never asks the Keychain, so it
    /// cannot leave a new item behind.
    #[test]
    fn macos_start_refuses_before_the_keychain_is_asked() {
        assert!(matches!(
            super::platform_protector(),
            Err(ProtectError::Unsupported(_))
        ));
    }
}

#[cfg(windows)]
mod dpapi {
    use super::{KeyProtector, KeyPurpose, ProtectError};
    use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };
    use zeroize::{Zeroize, Zeroizing};

    /// DPAPI, CurrentUser scope (no `CRYPTPROTECT_LOCAL_MACHINE`), never shows UI.
    pub struct Dpapi;

    fn entropy(purpose: KeyPurpose) -> Vec<u8> {
        format!("AGETTALK/bridge-storage/v1/{}", purpose.label()).into_bytes()
    }

    fn blob(data: &[u8]) -> Result<CRYPT_INTEGER_BLOB, ProtectError> {
        Ok(CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(data.len()).map_err(|_| ProtectError::Size)?,
            // DPAPI takes a mutable pointer type but only reads input blobs.
            pbData: data.as_ptr().cast_mut(),
        })
    }

    #[allow(unsafe_code)]
    fn crypt(
        purpose: KeyPurpose,
        data: &[u8],
        protect: bool,
    ) -> Result<Zeroizing<Vec<u8>>, ProtectError> {
        let entropy = entropy(purpose);
        let input = blob(data)?;
        let entropy_blob = blob(&entropy)?;
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        // SAFETY: `input` and `entropy_blob` point to live slices of the stated length for the
        // whole call; optional pointers are null; `out` is a valid, writable blob struct.
        let ok = unsafe {
            if protect {
                CryptProtectData(
                    &input,
                    std::ptr::null(),
                    &entropy_blob,
                    std::ptr::null(),
                    std::ptr::null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut out,
                )
            } else {
                CryptUnprotectData(
                    &input,
                    std::ptr::null_mut(),
                    &entropy_blob,
                    std::ptr::null(),
                    std::ptr::null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut out,
                )
            }
        };
        if ok == 0 || out.pbData.is_null() {
            // SAFETY: no preconditions.
            return Err(ProtectError::Os(unsafe { GetLastError() }));
        }
        // SAFETY: on success DPAPI returned a LocalAlloc'd buffer of `cbData` bytes that we own.
        // It is copied, wiped and freed exactly once, and not used afterwards.
        let result = unsafe {
            let os_buf = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
            let copy = Zeroizing::new(os_buf.to_vec());
            os_buf.zeroize();
            LocalFree(out.pbData.cast());
            copy
        };
        Ok(result)
    }

    impl KeyProtector for Dpapi {
        fn protect(&self, purpose: KeyPurpose, secret: &[u8]) -> Result<Vec<u8>, ProtectError> {
            Ok(crypt(purpose, secret, true)?.to_vec())
        }

        fn unprotect(
            &self,
            purpose: KeyPurpose,
            blob: &[u8],
        ) -> Result<Zeroizing<Vec<u8>>, ProtectError> {
            crypt(purpose, blob, false)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Real DPAPI: round trip, purpose separation, tamper detection.
        #[test]
        fn dpapi_round_trip_purpose_and_tamper() {
            let secret = b"MARKER-SECRET-0123456789abcdef";
            let blob = Dpapi.protect(KeyPurpose::Database, secret).unwrap();
            assert!(!blob.windows(secret.len()).any(|w| w == secret));
            assert_eq!(
                Dpapi
                    .unprotect(KeyPurpose::Database, &blob)
                    .unwrap()
                    .as_slice(),
                secret
            );
            assert!(Dpapi.unprotect(KeyPurpose::DeviceCa, &blob).is_err());
            let mut bad = blob.clone();
            let last = bad.len() - 1;
            bad[last] ^= 1;
            assert!(Dpapi.unprotect(KeyPurpose::Database, &bad).is_err());
            assert!(Dpapi.unprotect(KeyPurpose::Database, secret).is_err());
        }
    }
}
