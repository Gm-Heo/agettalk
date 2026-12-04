//! Which processes may run the daemon or talk to it. Design: section 2.5.
//!
//! [`check_current_process`] collects [`TokenFacts`] about this process and passes them to the
//! pure policy [`evaluate`]. If any fact can't be read, the answer is "refuse". There is no
//! bypass. The result, [`AllowedProcess`], can't be built any other way, and the pipe
//! transport needs one, so the transport can't be used before this check.
//!
//! # Elevation
//! A normal administrator account running unelevated has a split token. Windows reports
//! [`ElevationType::Limited`] and "not elevated" for it, and it is allowed. `Limited` means
//! "there is a linked, more powerful token", not "this token is elevated". A standard user
//! reports `Default` and "not elevated". With UAC off, an administrator also reports
//! `Default` but *is* elevated, so `Default` alone says nothing about safety.
//!
//! The built-in Administrator (RID 500) is refused even when its token isn't elevated (Admin
//! Approval Mode): that account isn't supported at all (product decision 3).
//!
//! # Restricted tokens
//! A token with a list of restricting SIDs is refused, even if the list contains the user's
//! own SID. This reads `TokenRestrictedSids`, which Microsoft documents as that list. Other
//! ways to ask don't fit:
//! - `TokenHasRestrictions` means "has ever been filtered". On Windows 11 26200, that was true
//!   for an ordinary split-token administrator, who would have been refused.
//! - `TokenIsRestricted` is documented as reserved.
//! - `IsTokenRestricted` checks the same list, but returns 0 both for "no" and for an error.
//!
//! A token that only has deny-only SIDs or removed privileges has no such list. Write-restricted
//! tokens do have one, so they are refused too (both measured).
//!
//! # Linux and macOS
//! There are no tokens. The rule is design `docs/design/unix-bridge.md` W14: root (real or
//! effective uid 0) and setuid or setgid execution (real and effective ids differ) are refused
//! ([`IdRefusal`]). The user is the real uid ([`UserId`]). Nothing like an AppContainer or an
//! integrity level exists there, so a same-uid sandbox is not told apart (design R11).

use std::fmt;

/// A security identifier, checked to be well formed.
#[derive(Clone, PartialEq, Eq)]
pub struct Sid(Box<[u8]>);

impl Sid {
    const MAX_SUB_AUTHORITIES: usize = 15;

    /// Parses the SID at the start of `bytes`. Later bytes are ignored.
    pub(crate) fn parse_prefix(bytes: &[u8]) -> Option<Self> {
        let (&revision, &count) = (bytes.first()?, bytes.get(1)?);
        let count = usize::from(count);
        if revision != 1 || count == 0 || count > Self::MAX_SUB_AUTHORITIES {
            return None;
        }
        Some(Sid(bytes.get(..8 + 4 * count)?.into()))
    }

    /// Builds a SID. `None` if there are no sub-authorities, or too many.
    pub fn new(authority: u8, sub_authorities: &[u32]) -> Option<Self> {
        let mut b = vec![1, u8::try_from(sub_authorities.len()).ok()?];
        b.extend([0, 0, 0, 0, 0, authority]);
        for s in sub_authorities {
            b.extend(s.to_le_bytes());
        }
        Self::parse_prefix(&b)
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn authority(&self) -> u64 {
        self.0[2..8].iter().fold(0, |v, &b| (v << 8) | u64::from(b))
    }

    fn sub_authorities(&self) -> Vec<u32> {
        self.0[8..]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes(*c))
            .collect()
    }

    /// The level of an integrity SID (`S-1-16-<level>`).
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn integrity_level(&self) -> Option<u32> {
        match (self.authority(), self.sub_authorities().as_slice()) {
            (16, &[level]) => Some(level),
            _ => None,
        }
    }
}

/// The usual string form, such as `S-1-5-18`.
impl fmt::Display for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let authority = self.authority();
        // Windows writes authorities that need more than 32 bits in hexadecimal.
        if authority > u64::from(u32::MAX) {
            write!(f, "S-1-0x{authority:012X}")?;
        } else {
            write!(f, "S-1-{authority}")?;
        }
        for s in self.sub_authorities() {
            write!(f, "-{s}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sid({self})")
    }
}

/// `TokenElevationType`. See the module docs: `Limited` is the normal, unelevated case for
/// administrators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElevationType {
    Default,
    Full,
    Limited,
}

/// Lowest accepted integrity level: medium.
pub const INTEGRITY_MEDIUM: u32 = 0x2000;
/// First refused integrity level for our own process: high.
pub const INTEGRITY_HIGH: u32 = 0x3000;

/// What is known about a process token. All fields are required: there is no "unknown".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenFacts {
    /// `TokenElevation`.
    pub elevated: bool,
    /// `TokenElevationType`.
    pub elevation_type: ElevationType,
    /// `TokenIntegrityLevel`, the last part of the integrity SID.
    pub integrity: u32,
    /// `TokenIsAppContainer`.
    pub app_container: bool,
    /// The SERVICE group (`S-1-5-6`) is enabled: the process was started as a service. This
    /// also catches services that run under an ordinary or managed (gMSA) account.
    pub service_logon: bool,
    /// The token has a list of restricting SIDs (`TokenRestrictedSids`), as sandboxes use. See
    /// the module docs.
    pub restricting_sids: bool,
    /// `TokenUser`.
    pub user: Sid,
}

/// Why the policy refused a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TokenRefusal {
    #[error("the process is elevated (running as administrator)")]
    Elevated,
    #[error("the integrity level is high or above")]
    IntegrityTooHigh,
    #[error("the integrity level is below medium")]
    IntegrityTooLow,
    #[error("the process runs in an AppContainer")]
    AppContainer,
    #[error("the process token has restricting SIDs")]
    RestrictedToken,
    #[error("the process runs as a service")]
    Service,
    #[error("the built-in Administrator account is not supported")]
    BuiltInAdministrator,
    #[error("not an ordinary user account")]
    NotAUserAccount,
}

/// The policy. Pure: the answer depends only on `facts`.
pub fn evaluate(facts: &TokenFacts) -> Result<(), TokenRefusal> {
    // Either fact is enough to refuse, also if they contradict each other.
    if facts.elevated || facts.elevation_type == ElevationType::Full {
        return Err(TokenRefusal::Elevated);
    }
    if facts.integrity >= INTEGRITY_HIGH {
        return Err(TokenRefusal::IntegrityTooHigh);
    }
    if facts.integrity < INTEGRITY_MEDIUM {
        return Err(TokenRefusal::IntegrityTooLow);
    }
    if facts.app_container {
        return Err(TokenRefusal::AppContainer);
    }
    if facts.restricting_sids {
        return Err(TokenRefusal::RestrictedToken);
    }
    if facts.service_logon {
        return Err(TokenRefusal::Service);
    }
    // An allow-list. It refuses SYSTEM, LOCAL SERVICE, NETWORK SERVICE, virtual service
    // accounts (S-1-5-80-...), app pool accounts and everything else that isn't a person.
    match (
        facts.user.authority(),
        facts.user.sub_authorities().as_slice(),
    ) {
        // Local or domain account: S-1-5-21-<machine or domain, 3 parts>-<RID>.
        (5, &[21, _, _, _, 500]) => Err(TokenRefusal::BuiltInAdministrator),
        (5, &[21, _, _, _, _]) => Ok(()),
        // Microsoft Entra ID account.
        (12, &[1, _, _, _, _]) => Ok(()),
        _ => Err(TokenRefusal::NotAUserAccount),
    }
}

/// A fact about a token couldn't be read. Never treated as a safe value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("could not read {what} (Windows error {code})")]
pub struct FactError {
    pub what: &'static str,
    /// Windows error code. 0 if the call worked but its data was malformed.
    pub code: u32,
}

/// Why Linux or macOS refused this process (design W14). Never returned on Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IdRefusal {
    /// Real or effective uid 0.
    #[error("the process runs as root")]
    Root,
    /// Real and effective uid differ: setuid execution, or a partial change of user.
    #[error("the process runs setuid (real and effective user differ)")]
    SetUid,
    /// Real and effective gid differ: setgid execution.
    #[error("the process runs setgid (real and effective group differ)")]
    SetGid,
}

/// Why this process may not be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProcessRefused {
    #[error(transparent)]
    Policy(#[from] TokenRefusal),
    #[error(transparent)]
    Unreadable(#[from] FactError),
    /// Called on a thread that is impersonating someone, so "this process" is ambiguous.
    #[error("the calling thread is impersonating another user")]
    Impersonating,
    /// Linux and macOS: the process ids break the rule (see [`IdRefusal`]).
    #[error(transparent)]
    Ids(#[from] IdRefusal),
    #[error("not supported on this platform")]
    Unsupported,
}

/// The user a process runs as. On Windows it is the user SID.
#[cfg(windows)]
pub type UserId = Sid;

/// The user a process runs as. On Linux and macOS it is the real uid; the policy makes sure that
/// it equals the effective uid. It can only come from [`check_current_process`].
#[cfg(not(windows))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserId(u32);

#[cfg(not(windows))]
impl UserId {
    /// The uid.
    pub fn uid(&self) -> u32 {
        self.0
    }
}

#[cfg(not(windows))]
impl fmt::Display for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "uid {}", self.0)
    }
}

/// Proof that [`check_current_process`] allowed this process. Holds its user ([`UserId`]).
///
/// It can't be built by hand, so the check can't be skipped. The control comes first:
/// ```
/// use bridge_admin::process_token::{AllowedProcess, UserId};
/// let same = |a: &AllowedProcess, b: &AllowedProcess| a.user() == b.user();
/// let copy = |process: &AllowedProcess| -> UserId { process.user().clone() };
/// # let _ = (same, copy);
/// ```
/// ```compile_fail,E0451
/// use bridge_admin::process_token::{AllowedProcess, UserId};
/// let forge = |process: &AllowedProcess| AllowedProcess { user: process.user().clone() };
/// # let _ = forge;
/// ```
/// (Stable rustdoc doesn't check the error code, only that it doesn't compile.)
#[derive(Debug, Clone)]
pub struct AllowedProcess {
    user: UserId,
}

impl AllowedProcess {
    /// The user this process runs as.
    pub fn user(&self) -> &UserId {
        &self.user
    }
}

/// Checks the process token (Windows) or the process ids (Linux, macOS). Call this before
/// opening the store or the admin channel.
pub fn check_current_process() -> Result<AllowedProcess, ProcessRefused> {
    #[cfg(windows)]
    {
        let facts = win::current_process_facts()?;
        evaluate(&facts)?;
        Ok(AllowedProcess { user: facts.user })
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let ids = bridge_os::ids::ProcessIds::current();
        unix_policy(&ids)?;
        Ok(AllowedProcess {
            user: UserId(ids.uid),
        })
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    Err(ProcessRefused::Unsupported)
}

/// The Unix rule, from bridge-os (which has its own table test), as this crate's error.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn unix_policy(ids: &bridge_os::ids::ProcessIds) -> Result<(), IdRefusal> {
    use bridge_os::ids::IdViolation;
    ids.check_unprivileged().map_err(|v| match v {
        IdViolation::Root => IdRefusal::Root,
        IdViolation::SetUid => IdRefusal::SetUid,
        IdViolation::SetGid => IdRefusal::SetGid,
    })
}

/// Token queries. The only FFI in this file. `transport::windows` uses them for peer tokens.
#[cfg(windows)]
pub(crate) mod win {
    #![allow(unsafe_code)]

    use std::mem::{offset_of, size_of};
    use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{
        ERROR_CANT_OPEN_ANONYMOUS, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_TOKEN, GetLastError, HANDLE,
    };
    use windows_sys::Win32::Security::{
        CheckTokenMembership, GetTokenInformation, SID_AND_ATTRIBUTES, TOKEN_INFORMATION_CLASS,
        TOKEN_QUERY, TokenElevation, TokenElevationType, TokenElevationTypeDefault,
        TokenElevationTypeFull, TokenElevationTypeLimited, TokenIntegrityLevel,
        TokenIsAppContainer, TokenRestrictedSids, TokenUser,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
    };

    use super::{ElevationType, FactError, ProcessRefused, Sid, TokenFacts};

    /// Far above any token information read here. Also limits how much is allocated.
    const MAX_INFO_BYTES: u32 = 64 * 1024;
    /// The size may change between the size probe and the read. Give up after this many tries.
    const MAX_ATTEMPTS: u32 = 4;

    /// Token information, exactly as long as Windows said, and the address it was written to,
    /// which the pointers inside it are relative to.
    struct Info {
        bytes: Vec<u8>,
        base: usize,
    }

    fn last_error() -> u32 {
        // SAFETY: no preconditions; reads the calling thread's last error.
        unsafe { GetLastError() }
    }

    /// Reads variable-size token information.
    fn read_info(
        token: BorrowedHandle<'_>,
        class: TOKEN_INFORMATION_CLASS,
        what: &'static str,
    ) -> Result<Info, FactError> {
        // `u64` keeps the buffer aligned for every structure used here.
        let mut buf: Vec<u64> = Vec::new();
        for _ in 0..MAX_ATTEMPTS {
            let capacity = (buf.len() * size_of::<u64>()) as u32;
            let out = if buf.is_empty() {
                null_mut()
            } else {
                buf.as_mut_ptr().cast()
            };
            let mut len = 0u32;
            // SAFETY: `token` is open for the call. `out` is null with a capacity of 0 (the
            // size probe) or points to `capacity` writable, 8-byte aligned bytes. `len` is
            // writable.
            let ok = unsafe {
                GetTokenInformation(token.as_raw_handle(), class, out, capacity, &mut len)
            };
            if ok != 0 {
                let bytes: Vec<u8> = buf.iter().flat_map(|w| w.to_ne_bytes()).collect();
                let bytes = bytes
                    .get(..len as usize)
                    .ok_or(FactError { what, code: 0 })?
                    .to_vec();
                return Ok(Info {
                    bytes,
                    base: buf.as_ptr() as usize,
                });
            }
            let code = last_error();
            if code != ERROR_INSUFFICIENT_BUFFER || len <= capacity || len > MAX_INFO_BYTES {
                return Err(FactError { what, code });
            }
            buf = vec![0; (len as usize).div_ceil(size_of::<u64>())];
        }
        Err(FactError {
            what,
            code: ERROR_INSUFFICIENT_BUFFER,
        })
    }

    /// Reads token information that is a single 32-bit value.
    pub(crate) fn read_u32(
        token: BorrowedHandle<'_>,
        class: TOKEN_INFORMATION_CLASS,
        what: &'static str,
    ) -> Result<u32, FactError> {
        let mut value = 0u32;
        let mut len = 0u32;
        const SIZE: u32 = size_of::<u32>() as u32;
        // SAFETY: `token` is open for the call, `value` is `SIZE` writable, aligned bytes and
        // `len` is writable.
        let ok = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                class,
                (&raw mut value).cast(),
                SIZE,
                &mut len,
            )
        };
        if ok == 0 {
            return Err(FactError {
                what,
                code: last_error(),
            });
        }
        if len != SIZE {
            return Err(FactError { what, code: 0 });
        }
        Ok(value)
    }

    /// Reads information that starts with a `SID_AND_ATTRIBUTES` (`TOKEN_USER` and
    /// `TOKEN_MANDATORY_LABEL`). No pointer from Windows is followed: the SID pointer is only
    /// turned into an offset, which is then checked against the buffer.
    fn read_sid(
        token: BorrowedHandle<'_>,
        class: TOKEN_INFORMATION_CLASS,
        what: &'static str,
    ) -> Result<(Sid, u32), FactError> {
        let info = read_info(token, class, what)?;
        let parse = || {
            const PTR: usize = size_of::<usize>();
            const SID: usize = offset_of!(SID_AND_ATTRIBUTES, Sid);
            const ATTRIBUTES: usize = offset_of!(SID_AND_ATTRIBUTES, Attributes);
            let address = info.bytes.get(SID..SID + PTR)?.try_into().ok()?;
            let attributes = info
                .bytes
                .get(ATTRIBUTES..ATTRIBUTES + 4)?
                .try_into()
                .ok()?;
            let offset = usize::from_ne_bytes(address).checked_sub(info.base)?;
            let sid = Sid::parse_prefix(info.bytes.get(offset..)?)?;
            Some((sid, u32::from_ne_bytes(attributes)))
        };
        parse().ok_or(FactError { what, code: 0 })
    }

    /// `TokenUser` and its group attributes.
    pub(crate) fn user(token: BorrowedHandle<'_>) -> Result<(Sid, u32), FactError> {
        read_sid(token, TokenUser, "the token user")
    }

    pub(crate) fn integrity(token: BorrowedHandle<'_>) -> Result<u32, FactError> {
        const WHAT: &str = "the integrity level";
        read_sid(token, TokenIntegrityLevel, WHAT)?
            .0
            .integrity_level()
            .ok_or(FactError {
                what: WHAT,
                code: 0,
            })
    }

    pub(crate) fn is_app_container(token: BorrowedHandle<'_>) -> Result<bool, FactError> {
        Ok(read_u32(token, TokenIsAppContainer, "AppContainer status")? != 0)
    }

    /// Whether the token has a list of restricting SIDs.
    pub(crate) fn has_restricting_sids(token: BorrowedHandle<'_>) -> Result<bool, FactError> {
        const WHAT: &str = "the restricting SIDs";
        // A `TOKEN_GROUPS`, which starts with the number of entries.
        let info = read_info(token, TokenRestrictedSids, WHAT)?;
        let count = info.bytes.first_chunk().ok_or(FactError {
            what: WHAT,
            code: 0,
        })?;
        Ok(u32::from_ne_bytes(*count) != 0)
    }

    /// Whether this thread is impersonating anyone, at any level.
    pub(crate) fn thread_is_impersonating() -> Result<bool, FactError> {
        let mut raw: HANDLE = null_mut();
        // SAFETY: the pseudo-handle of this thread is always valid and `raw` is writable.
        if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut raw) } != 0 {
            // SAFETY: the call succeeded, so `raw` is an open handle that only we own.
            drop(unsafe { OwnedHandle::from_raw_handle(raw) });
            return Ok(true);
        }
        match last_error() {
            ERROR_NO_TOKEN => Ok(false),
            // Anonymous tokens can't be opened, but there is one.
            ERROR_CANT_OPEN_ANONYMOUS => Ok(true),
            code => Err(FactError {
                what: "the thread token",
                code,
            }),
        }
    }

    fn process_token() -> Result<OwnedHandle, FactError> {
        let mut raw: HANDLE = null_mut();
        // SAFETY: the pseudo-handle of this process is always valid and `raw` is writable. The
        // new handle isn't inheritable.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 {
            return Err(FactError {
                what: "the process token",
                code: last_error(),
            });
        }
        // SAFETY: the call succeeded, so `raw` is an open handle that only we own.
        Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
    }

    /// Whether SERVICE (`S-1-5-6`) is an enabled group. The thread must not be impersonating.
    fn is_service_logon() -> Result<bool, FactError> {
        // S-1-5-6 as bytes. `u32` gives it the alignment that a SID needs.
        let sid: [u32; 3] = [
            u32::from_ne_bytes([1, 1, 0, 0]),
            u32::from_ne_bytes([0, 0, 0, 5]),
            6u32.to_le(),
        ];
        let mut member = 0;
        // SAFETY: a null token means this thread's token: the process token, as the thread
        // isn't impersonating. `sid` is a valid, aligned SID with one sub-authority, which
        // the call only reads. `member` is writable.
        let ok = unsafe { CheckTokenMembership(null_mut(), sid.as_ptr() as *mut _, &mut member) };
        if ok == 0 {
            return Err(FactError {
                what: "the service group",
                code: last_error(),
            });
        }
        Ok(member != 0)
    }

    pub(super) fn current_process_facts() -> Result<TokenFacts, ProcessRefused> {
        if thread_is_impersonating()? {
            return Err(ProcessRefused::Impersonating);
        }
        let token = process_token()?;
        let token = std::os::windows::io::AsHandle::as_handle(&token);
        const TYPE: &str = "the elevation type";
        #[allow(non_upper_case_globals)] // Windows names
        let elevation_type = match read_u32(token, TokenElevationType, TYPE)? as i32 {
            TokenElevationTypeDefault => ElevationType::Default,
            TokenElevationTypeFull => ElevationType::Full,
            TokenElevationTypeLimited => ElevationType::Limited,
            _ => {
                return Err(FactError {
                    what: TYPE,
                    code: 0,
                }
                .into());
            }
        };
        Ok(TokenFacts {
            elevated: read_u32(token, TokenElevation, "elevation")? != 0,
            elevation_type,
            integrity: integrity(token)?,
            app_container: is_app_container(token)?,
            service_logon: is_service_logon()?,
            restricting_sids: has_restricting_sids(token)?,
            user: user(token)?.0,
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::windows::io::AsHandle;

        #[test]
        fn facts_of_this_process_are_read_and_consistent() {
            let facts = current_process_facts().unwrap();
            assert!(facts.user.to_string().starts_with("S-1-"));
            // `Full` and "elevated" always come together, and so do `Limited` and "not".
            match facts.elevation_type {
                ElevationType::Full => assert!(facts.elevated),
                ElevationType::Limited => assert!(!facts.elevated),
                ElevationType::Default => {}
            }
            assert!(!facts.app_container && !facts.service_logon);
            assert!(!facts.restricting_sids);
        }

        #[test]
        fn unreadable_information_is_an_error() {
            let token = process_token().unwrap();
            // A class that doesn't exist.
            assert!(read_info(token.as_handle(), 0x7fff, "x").is_err());
            assert!(read_u32(token.as_handle(), 0x7fff, "x").is_err());
            // Real information of the wrong size, and real information without a SID.
            assert!(read_u32(token.as_handle(), TokenUser, "x").is_err());
            assert!(read_sid(token.as_handle(), TokenElevation, "x").is_err());
            // A handle that isn't a token.
            let file = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
            assert!(user(file.as_handle()).is_err());
            assert!(integrity(file.as_handle()).is_err());
            assert!(is_app_container(file.as_handle()).is_err());
            assert!(has_restricting_sids(file.as_handle()).is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(authority: u8, subs: &[u32]) -> Sid {
        Sid::new(authority, subs).unwrap()
    }

    /// A standard user's normal process.
    fn normal() -> TokenFacts {
        TokenFacts {
            elevated: false,
            elevation_type: ElevationType::Default,
            integrity: INTEGRITY_MEDIUM,
            app_container: false,
            service_logon: false,
            restricting_sids: false,
            user: user(5, &[21, 1, 2, 3, 1001]),
        }
    }

    #[test]
    fn policy_table() {
        use ElevationType::{Default, Full, Limited};
        use TokenRefusal as R;
        type Change = fn(&mut TokenFacts);
        let table: &[(&str, Change, Result<(), R>)] = &[
            ("standard user", |_| {}, Ok(())),
            // The important case: an unelevated administrator with a split token.
            (
                "split-token administrator, unelevated",
                |f| f.elevation_type = Limited,
                Ok(()),
            ),
            ("medium plus", |f| f.integrity = 0x2100, Ok(())),
            ("just below high", |f| f.integrity = 0x2fff, Ok(())),
            (
                "Entra ID user",
                |f| f.user = user(12, &[1, 7, 8, 9, 10]),
                Ok(()),
            ),
            (
                "elevated administrator",
                |f| {
                    f.elevated = true;
                    f.elevation_type = Full;
                    f.integrity = 0x3000;
                },
                Err(R::Elevated),
            ),
            (
                "administrator with UAC off",
                |f| {
                    f.elevated = true;
                    f.elevation_type = Default;
                    f.integrity = 0x3000;
                },
                Err(R::Elevated),
            ),
            // Contradictory facts are refused.
            (
                "elevated but limited",
                |f| {
                    f.elevated = true;
                    f.elevation_type = Limited;
                },
                Err(R::Elevated),
            ),
            (
                "full but not elevated",
                |f| f.elevation_type = Full,
                Err(R::Elevated),
            ),
            ("high", |f| f.integrity = 0x3000, Err(R::IntegrityTooHigh)),
            ("system", |f| f.integrity = 0x4000, Err(R::IntegrityTooHigh)),
            (
                "just below medium",
                |f| f.integrity = 0x1fff,
                Err(R::IntegrityTooLow),
            ),
            ("low", |f| f.integrity = 0x1000, Err(R::IntegrityTooLow)),
            ("untrusted", |f| f.integrity = 0, Err(R::IntegrityTooLow)),
            (
                "AppContainer",
                |f| f.app_container = true,
                Err(R::AppContainer),
            ),
            (
                "restricting SIDs",
                |f| f.restricting_sids = true,
                Err(R::RestrictedToken),
            ),
            (
                "service under a user account",
                |f| f.service_logon = true,
                Err(R::Service),
            ),
            (
                "built-in Administrator, unelevated",
                |f| f.user = user(5, &[21, 1, 2, 3, 500]),
                Err(R::BuiltInAdministrator),
            ),
            (
                "SYSTEM",
                |f| f.user = user(5, &[18]),
                Err(R::NotAUserAccount),
            ),
            (
                "LOCAL SERVICE",
                |f| f.user = user(5, &[19]),
                Err(R::NotAUserAccount),
            ),
            (
                "NETWORK SERVICE",
                |f| f.user = user(5, &[20]),
                Err(R::NotAUserAccount),
            ),
            (
                "virtual service account",
                |f| f.user = user(5, &[80, 1, 2, 3, 4, 5]),
                Err(R::NotAUserAccount),
            ),
            (
                "domain SID without a RID",
                |f| f.user = user(5, &[21, 1, 2, 3]),
                Err(R::NotAUserAccount),
            ),
        ];
        for (name, change, expected) in table {
            let mut facts = normal();
            change(&mut facts);
            assert_eq!(evaluate(&facts), *expected, "{name}");
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn unix_policy_refuses_root_and_setuid() {
        use bridge_os::ids::ProcessIds;
        let ids = |uid, euid, gid, egid| ProcessIds {
            uid,
            euid,
            gid,
            egid,
        };
        let table = [
            (ids(1000, 1000, 1000, 1000), Ok(())),
            (ids(1000, 1000, 0, 0), Ok(())),
            (ids(0, 0, 0, 0), Err(IdRefusal::Root)),
            (ids(1000, 0, 1000, 1000), Err(IdRefusal::Root)),
            (ids(0, 1000, 1000, 1000), Err(IdRefusal::Root)),
            (ids(1000, 1001, 1000, 1000), Err(IdRefusal::SetUid)),
            (ids(1000, 1000, 1000, 1001), Err(IdRefusal::SetGid)),
        ];
        for (facts, expected) in table {
            assert_eq!(unix_policy(&facts), expected, "{facts:?}");
        }
    }

    /// The tests run as an ordinary account (the Linux check uses uid 1000), never as root.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn this_unix_process_is_allowed_as_its_real_uid() {
        let process = check_current_process().unwrap();
        assert_eq!(process.user().uid(), bridge_os::ids::current_uid());
        assert_ne!(process.user().uid(), 0);
        assert_eq!(
            process.user().to_string(),
            format!("uid {}", process.user().uid())
        );
    }

    #[test]
    fn sids_are_checked_and_formatted() {
        let sid = user(5, &[21, 1, 4_294_967_295]);
        assert_eq!(sid.to_string(), "S-1-5-21-1-4294967295");
        assert_eq!(Sid::parse_prefix(sid.as_bytes()), Some(sid.clone()));
        // Longer input is fine; shorter input isn't.
        let mut longer = sid.as_bytes().to_vec();
        longer.push(9);
        assert_eq!(Sid::parse_prefix(&longer), Some(sid.clone()));
        for end in 0..sid.as_bytes().len() {
            assert_eq!(Sid::parse_prefix(&sid.as_bytes()[..end]), None, "{end}");
        }
        assert_eq!(
            Sid::parse_prefix(&[2, 1, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0]),
            None
        );
        assert_eq!(Sid::new(5, &[]), None);
        assert_eq!(Sid::new(5, &[0; 16]), None);
        assert!(Sid::new(5, &[0; 15]).is_some());
        assert_eq!(user(16, &[0x2000]).integrity_level(), Some(0x2000));
        assert_eq!(user(5, &[0x2000]).integrity_level(), None);
        assert_eq!(user(16, &[1, 2]).integrity_level(), None);
        let wide = Sid::parse_prefix(&[1, 1, 1, 0, 0, 0, 0, 5, 1, 0, 0, 0]).unwrap();
        assert_eq!(wide.to_string(), "S-1-0x010000000005-1");
    }
}
