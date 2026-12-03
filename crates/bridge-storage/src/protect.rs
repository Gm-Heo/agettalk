//! OS key protection.
//!
//! Every secret (DB key, server TLS key, Device CA key) is protected on its own, under its own
//! [`KeyPurpose`]. There is no plaintext fallback: a platform without an implementation returns
//! [`ProtectError::Unsupported`].
//!
//! Limit: Windows DPAPI (CurrentUser) protects against other users and offline disk access. Any
//! process already running as the same user can call DPAPI too. The entropy below is public and
//! only separates uses from each other; it is not a secret.

use std::sync::Arc;

use zeroize::Zeroizing;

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
    #[cfg(not(windows))]
    {
        Err(ProtectError::Unsupported(std::env::consts::OS))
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
