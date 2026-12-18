//! Data directory permissions (F2 in docs/design/storage-rollback-and-acl.md, section 8).
//!
//! `Store::open` uses this at every start, before anything in the directory is opened.
//!
//! Other local users must not be able to replace, read or block anything in the store:
//!
//! * [`parse_sd`] and [`check_sd`] are pure. They judge a security descriptor without any OS call.
//!   They read it only through bounds-checked slices, so a malformed one is refused, never
//!   followed.
//! * [`check_volume`] is pure as well: it decides from facts about the opened volume root.
//! * [`CheckedDir::prepare`] walks from the volume root down. It opens every part without
//!   following links and checks the *opened handle*. Once a parent passes, only trusted accounts
//!   can replace the next name, so the order matters. Missing directories get their protected
//!   DACL in the same call that creates them.
//! * [`CheckedDir::lock`] locks the directory through that verified path. The lock file is opened
//!   without following a link.
//! * [`LockedDir::check_contents`] checks every entry of the data directory, known or not, and the
//!   lock file through the handle that holds the lock.
//!
//! Each step consumes the one before, so this order is the only possible one. The result, a
//! [`VerifiedDir`], owns the lock: the lock cannot be released while it exists. Only a
//! `VerifiedDir` can open the rollback record, and the record then owns it.
//!
//! An existing ACL is never changed, not even to make it stricter.
//!
//! Out of scope: the same user, administrators, SYSTEM, and handles that another account opened
//! while an ACL was loose.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;

use bridge_security::safe_path::sanitize_filename;
use ring::digest;
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, GENERIC_ALL,
    GENERIC_EXECUTE, GENERIC_READ, GENERIC_WRITE, HANDLE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetSecurityDescriptorControl, GetSecurityDescriptorLength,
    GetTokenInformation, INHERIT_ONLY_ACE, OWNER_SECURITY_INFORMATION, SE_DACL_PRESENT,
    SE_SELF_RELATIVE, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, GetDriveTypeW, GetFileInformationByHandle, GetFinalPathNameByHandleW,
    GetVolumeInformationByHandleW, READ_CONTROL, VOLUME_NAME_GUID, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::Registry::{KEY_ALL_ACCESS, KEY_EXECUTE, KEY_READ, KEY_WRITE};
use windows_sys::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, ACCESS_DENIED_CALLBACK_ACE_TYPE,
    ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE, ACCESS_DENIED_OBJECT_ACE_TYPE, FILE_PERSISTENT_ACLS,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;

use crate::fsutil::{DirLock, LockError};
pub(crate) use crate::layout::Layout;
use crate::layout::{BROWSER_DIR, Names, SUBDIRS};
use crate::store::LOCK_FILE;
#[cfg(test)]
use crate::store::{STAGING_DIR, STORE_DIR};

// ---------------------------------------------------------------------------- SIDs (pure)

/// A revision 1 security identifier. SIDs are compared by value, never by account name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Sid {
    authority: u64,
    subs: Vec<u32>,
}

impl Sid {
    fn new(authority: u64, subs: &[u32]) -> Self {
        Self {
            authority,
            subs: subs.to_vec(),
        }
    }

    fn system() -> Self {
        Self::new(5, &[18])
    }

    fn administrators() -> Self {
        Self::new(5, &[32, 544])
    }

    /// `NT SERVICE\TrustedInstaller`. Windows has no well-known SID type for it, but service SIDs
    /// are derived from the name and the same on every PC; a test compares this one with the OS.
    fn trusted_installer() -> Self {
        Self::new(
            5,
            &[
                80, 956008885, 3418522649, 1831038044, 1853292631, 2271478464,
            ],
        )
    }

    fn creator_owner() -> Self {
        Self::new(3, &[0])
    }

    fn owner_rights() -> Self {
        Self::new(3, &[4])
    }

    /// Reads the SID at the start of `b`, which may be longer. `None` if it does not fit.
    fn parse(b: &[u8]) -> Option<Self> {
        let (head, rest) = b.split_first_chunk::<8>()?;
        let [revision, count, authority @ ..] = *head;
        // 15 is SID_MAX_SUB_AUTHORITIES.
        if revision != 1 || count > 15 {
            return None;
        }
        let (subs, _) = rest.get(..usize::from(count) * 4)?.as_chunks::<4>();
        let subs = subs.iter().map(|b| u32::from_le_bytes(*b)).collect();
        let authority = authority
            .iter()
            .fold(0, |acc, b| (acc << 8) | u64::from(*b));
        Some(Self { authority, subs })
    }
}

impl fmt::Display for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.authority <= u64::from(u32::MAX) {
            write!(f, "S-1-{}", self.authority)?;
        } else {
            write!(f, "S-1-0x{:012X}", self.authority)?;
        }
        self.subs.iter().try_for_each(|s| write!(f, "-{s}"))
    }
}

// ---------------------------------------------------------------------------- parser (pure)

#[derive(Debug, PartialEq, Eq)]
enum Ace {
    Allow {
        flags: u8,
        mask: u32,
        sid: Sid,
    },
    /// Ignored. Counting it could only make an ACL look safer.
    Deny,
    /// Object, callback (conditional) and compound allow ACEs, and every unknown type.
    Unsupported(u8),
}

#[derive(Debug, PartialEq, Eq)]
enum Dacl {
    Missing,
    Null,
    Aces(Vec<Ace>),
}

#[derive(Debug, PartialEq, Eq)]
struct Descriptor {
    owner: Option<Sid>,
    dacl: Dacl,
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    let bytes = b.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes(bytes.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    let bytes = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

/// Size of a self-relative `SECURITY_DESCRIPTOR` header.
const SD_HEADER: usize = 20;
const ACL_HEADER: usize = 8;
const ACE_HEADER: usize = 4;

/// Parse a self-relative security descriptor. Every offset and length is checked, including its
/// DWORD alignment, before anything behind it is read.
fn parse_sd(sd: &[u8]) -> Result<Descriptor, Rule> {
    let bad = Rule::Malformed;
    let field = |at| u32_at(sd, at).ok_or(bad("header is too short"));
    if sd.len() < SD_HEADER || sd[0] != 1 {
        return Err(bad("header is too short or has an unknown revision"));
    }
    let control = u16_at(sd, 2).ok_or(bad("header is too short"))?;
    if control & SE_SELF_RELATIVE == 0 {
        return Err(bad("not self-relative"));
    }
    let part = |offset: u32| -> Result<&[u8], Rule> {
        let at = usize::try_from(offset).map_err(|_| bad("offset out of bounds"))?;
        if at < SD_HEADER || at % 4 != 0 {
            return Err(bad("offset is misaligned or inside the header"));
        }
        sd.get(at..).ok_or(bad("offset out of bounds"))
    };
    let owner = match field(4)? {
        0 => None,
        at => Some(Sid::parse(part(at)?).ok_or(bad("owner SID out of bounds"))?),
    };
    let dacl = match field(16)? {
        _ if control & SE_DACL_PRESENT == 0 => Dacl::Missing,
        0 => Dacl::Null,
        at => Dacl::Aces(parse_acl(part(at)?)?),
    };
    Ok(Descriptor { owner, dacl })
}

fn parse_acl(b: &[u8]) -> Result<Vec<Ace>, Rule> {
    let bad = Rule::Malformed;
    let (Some(&revision), Some(size), Some(count)) = (b.first(), u16_at(b, 2), u16_at(b, 4)) else {
        return Err(bad("ACL header out of bounds"));
    };
    // ACL_REVISION (2) up to ACL_REVISION_DS (4).
    if !(2..=4).contains(&revision) {
        return Err(bad("unknown ACL revision"));
    }
    let mut rest = b
        .get(ACL_HEADER..usize::from(size))
        .ok_or(bad("ACL size out of bounds"))?;
    let mut aces = Vec::new();
    for _ in 0..count {
        let (Some(&[kind, flags]), Some(size)) = (rest.first_chunk::<2>(), u16_at(rest, 2)) else {
            return Err(bad("ACE header out of bounds"));
        };
        let size = usize::from(size);
        if size < ACE_HEADER || size % 4 != 0 {
            return Err(bad("invalid ACE size"));
        }
        let (ace, next) = rest
            .split_at_checked(size)
            .ok_or(bad("ACE size out of bounds"))?;
        rest = next;
        aces.push(match u32::from(kind) {
            ACCESS_ALLOWED_ACE_TYPE => Ace::Allow {
                flags,
                mask: u32_at(ace, ACE_HEADER).ok_or(bad("ACE mask out of bounds"))?,
                sid: ace
                    .get(ACE_HEADER + 4..)
                    .and_then(Sid::parse)
                    .ok_or(bad("ACE SID out of bounds"))?,
            },
            ACCESS_DENIED_ACE_TYPE
            | ACCESS_DENIED_OBJECT_ACE_TYPE
            | ACCESS_DENIED_CALLBACK_ACE_TYPE
            | ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE => Ace::Deny,
            _ => Ace::Unsupported(kind),
        });
    }
    Ok(aces)
}

// ---------------------------------------------------------------------------- policy (pure)

/// What is being checked. Each kind has its own owners and its own access limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Object {
    VolumeRoot,
    /// Any other directory above the data directory.
    Parent,
    /// The data directory and everything inside it.
    Data,
    /// A registry key that holds the rollback record, or one of its parents.
    RegistryKey,
}

/// Read, traverse and add subdirectories.
const PARENT_ALLOWED: u32 = 0x0012_00ad;

impl Object {
    fn is_ancestor(self) -> bool {
        matches!(self, Self::VolumeRoot | Self::Parent)
    }

    /// The specific rights that no untrusted SID may have.
    fn forbidden(self) -> u32 {
        match self {
            Self::VolumeRoot => FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER,
            Self::Parent => !PARENT_ALLOWED,
            Self::Data => !0,
            // Written as an allow-list, so bits that are not defined today are refused too.
            Self::RegistryKey => !KEY_READ,
        }
    }

    /// Replace generic rights with the specific rights Windows would grant for them.
    fn map_generic(self, mask: u32) -> u32 {
        let [read, write, execute, all] = match self {
            Self::RegistryKey => [KEY_READ, KEY_WRITE, KEY_EXECUTE, KEY_ALL_ACCESS],
            _ => [
                FILE_GENERIC_READ,
                FILE_GENERIC_WRITE,
                FILE_GENERIC_EXECUTE,
                FILE_ALL_ACCESS,
            ],
        };
        let generic = [
            (GENERIC_READ, read),
            (GENERIC_WRITE, write),
            (GENERIC_EXECUTE, execute),
            (GENERIC_ALL, all),
        ];
        generic.iter().fold(
            mask,
            |m, &(bit, rights)| {
                if m & bit == 0 { m } else { (m & !bit) | rights }
            },
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Rule {
    #[error("the security descriptor is malformed ({0})")]
    Malformed(&'static str),
    #[error("it has no owner")]
    NoOwner,
    #[error("this account must not own it")]
    Owner,
    #[error("it has no DACL, so everyone has full access")]
    MissingDacl,
    #[error("its DACL is NULL, so everyone has full access")]
    NullDacl,
    #[error("its DACL contains an unsupported entry (ACE type {0:#x})")]
    UnsupportedAce(u8),
    /// The rights that are too much, after generic rights were mapped.
    #[error("this account must not have access {0:#x}")]
    Access(u32),
}

/// Why a descriptor was refused, and the SID responsible if there is a single one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Violation {
    pub rule: Rule,
    pub sid: Option<Sid>,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(sid) = &self.sid {
            write!(f, "{sid}: ")?;
        }
        write!(f, "{}", self.rule)
    }
}

impl From<Rule> for Violation {
    fn from(rule: Rule) -> Self {
        Self { rule, sid: None }
    }
}

/// Judge a self-relative security descriptor. `user` is the user of the process token.
pub(crate) fn check_sd(object: Object, sd: &[u8], user: &Sid) -> Result<(), Violation> {
    let sd = parse_sd(sd)?;
    let trusted = |sid: &Sid| {
        sid == user
            || *sid == Sid::system()
            || *sid == Sid::administrators()
            || (object.is_ancestor() && *sid == Sid::trusted_installer())
    };
    let blame = |rule, sid: Sid| Violation {
        rule,
        sid: Some(sid),
    };
    let owner = sd.owner.ok_or(Rule::NoOwner)?;
    if !trusted(&owner) {
        return Err(blame(Rule::Owner, owner));
    }
    let aces = match sd.dacl {
        Dacl::Missing => return Err(Rule::MissingDacl.into()),
        Dacl::Null => return Err(Rule::NullDacl.into()),
        Dacl::Aces(aces) => aces,
    };
    for ace in aces {
        let (flags, mask, sid) = match ace {
            Ace::Deny => continue,
            // Even if inherit-only: "any unsupported allow ACE" wins over "ignore inherit-only".
            Ace::Unsupported(kind) => return Err(Rule::UnsupportedAce(kind).into()),
            Ace::Allow { flags, mask, sid } => (flags, mask, sid),
        };
        // Inherit-only entries of an ancestor affect only its children, and the child on our path
        // is checked itself. Elsewhere they decide who can access new files, so they count,
        // except CREATOR OWNER: only trusted accounts can create anything there. OWNER RIGHTS
        // means the owner, who is trusted at this point.
        let inherit_only = u32::from(flags) & INHERIT_ONLY_ACE != 0;
        if trusted(&sid)
            || sid == Sid::owner_rights()
            || (inherit_only && (object.is_ancestor() || sid == Sid::creator_owner()))
        {
            continue;
        }
        let excess = object.map_generic(mask) & object.forbidden();
        if excess != 0 {
            return Err(blame(Rule::Access(excess), sid));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------- volume (pure)

/// Facts about the opened volume root. `None` means that Windows did not provide the value.
#[derive(Debug, Clone, PartialEq, Eq)]
struct VolumeFacts {
    drive_type: u32,
    /// Final path of the opened root, with a volume GUID instead of the drive letter.
    guid_path: Option<String>,
    /// Filesystem name and flags.
    filesystem: Option<(String, u32)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum VolumeProblem {
    #[error("it is not a fixed local drive")]
    NotFixed,
    #[error("Windows reports no volume GUID path for it")]
    NoGuidPath,
    #[error(
        "the drive letter stands for a folder, not a whole volume (for example `subst`). Use the \
         folder's path on its real drive"
    )]
    NotVolumeRoot,
    #[error("Windows reports no volume information for it")]
    NoInformation,
    #[error(
        "its filesystem is not supported. Only NTFS is; ReFS (which Dev Drives use), FAT and \
         exFAT are not. Choose a folder on a local NTFS drive"
    )]
    NotNtfs,
    #[error("the volume does not enforce permissions")]
    NoAcls,
}

/// Exactly `\\?\Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}\`, with nothing after it.
fn is_volume_root(path: &str) -> bool {
    path.strip_prefix(r"\\?\Volume{")
        .and_then(|p| p.strip_suffix(r"}\"))
        .is_some_and(|guid| {
            let groups: Vec<&str> = guid.split('-').collect();
            groups.iter().map(|g| g.len()).eq([8, 4, 4, 4, 12])
                && groups
                    .iter()
                    .all(|g| g.bytes().all(|b| b.is_ascii_hexdigit()))
        })
}

fn check_volume(facts: &VolumeFacts) -> Result<(), VolumeProblem> {
    if facts.drive_type != DRIVE_FIXED {
        return Err(VolumeProblem::NotFixed);
    }
    let path = facts.guid_path.as_ref().ok_or(VolumeProblem::NoGuidPath)?;
    if !is_volume_root(path) {
        return Err(VolumeProblem::NotVolumeRoot);
    }
    let (name, flags) = facts
        .filesystem
        .as_ref()
        .ok_or(VolumeProblem::NoInformation)?;
    if name != "NTFS" {
        return Err(VolumeProblem::NotNtfs);
    }
    if flags & FILE_PERSISTENT_ACLS == 0 {
        return Err(VolumeProblem::NoAcls);
    }
    Ok(())
}

// ---------------------------------------------------------------------------- path (pure)

/// A strictly parsed `X:\dir\...` path with at least one component.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DrivePath {
    drive: char,
    parts: Vec<String>,
}

impl DrivePath {
    /// Refuses everything that Windows could rewrite into a different path: relative and
    /// drive-relative paths, UNC, `\\?\` and device paths, `/`, `.`, `..`, streams, reserved
    /// names, and trailing dots or spaces. One trailing `\` is fine.
    fn parse(path: &Path) -> Result<Self, &'static str> {
        let text = path.to_str().ok_or("it is not valid Unicode")?;
        let mut chars = text.chars();
        let drive = chars.next().filter(char::is_ascii_alphabetic);
        let (Some(drive), Some(rest)) = (drive, chars.as_str().strip_prefix(r":\")) else {
            return Err("it must look like X:\\folder");
        };
        let rest = rest.strip_suffix('\\').unwrap_or(rest);
        if rest.is_empty() {
            return Err("it must not be the root of a drive");
        }
        let parts = rest
            .split('\\')
            .map(|p| sanitize_filename(p).map(str::to_owned))
            .collect::<Result<_, _>>()
            .map_err(|_| "it contains an empty, reserved, ambiguous or invalid name")?;
        Ok(Self {
            drive: drive.to_ascii_uppercase(),
            parts,
        })
    }

    /// The path of the first `n` parts; 0 is the volume root. The `\\?\` form is used only for our
    /// own calls: it turns off all further rewriting by Windows, including the length limit.
    fn verbatim(&self, n: usize) -> PathBuf {
        let mut path = PathBuf::from(format!(r"\\?\{}:\", self.drive));
        path.extend(&self.parts[..n]);
        path
    }
}

/// A path for an error message. Planted names must not be able to inject control or
/// direction-changing characters into the owner's terminal.
fn show(path: &Path) -> String {
    let text = path.to_string_lossy();
    let mut out = String::new();
    for c in text.strip_prefix(r"\\?\").unwrap_or(&text).chars() {
        match c {
            '\\' | '\'' | '"' => out.push(c),
            c => out.extend(c.escape_debug()),
        }
    }
    out
}

/// The name of `child` directly below `parent`. Both are final paths from Windows, so they are
/// compared exactly, with no case folding.
fn child_name<'a>(child: &'a [u16], parent: &[u16]) -> Option<&'a [u16]> {
    const SEP: u16 = b'\\' as u16;
    let rest = child.strip_prefix(parent)?;
    // Only a volume root already ends with the separator.
    let name = if parent.last() == Some(&SEP) {
        rest
    } else {
        rest.strip_prefix(&[SEP])?
    };
    (!name.is_empty() && !name.contains(&SEP)).then_some(name)
}

/// Identifies a data directory by its canonical path, independent of the drive letter. It is the
/// name of the rollback record's registry key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PathId(pub [u8; 32]);

impl PathId {
    fn of(final_path: &[u16]) -> Self {
        let mut ctx = digest::Context::new(&digest::SHA256);
        ctx.update(b"agettalk-data-dir-v1\0");
        for unit in final_path {
            ctx.update(&unit.to_le_bytes());
        }
        let mut id = [0; 32];
        id.copy_from_slice(ctx.finish().as_ref());
        Self(id)
    }
}

impl fmt::Display for PathId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

// ---------------------------------------------------------------------------- errors

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum KindProblem {
    #[error(
        "it is a link, junction or other reparse point. These are never followed, even if a \
         Windows profile or AppData folder was moved with one. Choose a data directory whose \
         whole path has no links"
    )]
    ReparsePoint,
    #[error("it is not a directory")]
    NotADirectory,
    #[error("it is not a regular file")]
    NotAFile,
    #[error("directories are not allowed here")]
    UnexpectedDirectory,
    #[error("it has {0} hard links instead of one")]
    HardLinks(u32),
    #[error("what was opened is not at this path")]
    Elsewhere,
    #[error("the open lock file is not the one in this directory")]
    LockNotListed,
}

/// Why a data directory was refused. Nothing that already existed was changed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum DirError {
    #[error("the data directory path '{path}' is not supported: {reason}")]
    Path { path: String, reason: &'static str },
    #[error("'{path}' cannot hold the data directory: {problem}")]
    Volume {
        path: String,
        problem: VolumeProblem,
    },
    #[error("'{path}' is not safe: {problem}")]
    Kind { path: String, problem: KindProblem },
    #[error("the permissions of '{path}' are not safe: {violation}")]
    Permissions { path: String, violation: Violation },
    #[error("another AGETTALK Bridge is already using '{path}'")]
    InUse { path: String },
    #[error("cannot {what} '{path}': {source}")]
    Io {
        what: &'static str,
        path: String,
        source: io::Error,
    },
    #[error("cannot determine the current Windows user: {0}")]
    User(io::Error),
}

fn kind_err(path: &Path, problem: KindProblem) -> DirError {
    DirError::Kind {
        path: show(path),
        problem,
    }
}

fn io_err(what: &'static str, path: &Path) -> impl FnOnce(io::Error) -> DirError {
    let path = show(path);
    move |source| DirError::Io { what, path, source }
}

// ---------------------------------------------------------------------------- Windows calls

/// Memory that Windows allocated with `LocalAlloc` for a self-relative security descriptor.
pub(crate) struct LocalSd(*mut core::ffi::c_void);

impl Drop for LocalSd {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: the pointer came from a Windows function that tells the caller to free it with
        // `LocalFree`. We own it, and it is freed only here.
        unsafe { LocalFree(self.0) };
    }
}

impl LocalSd {
    pub(crate) fn as_ptr(&self) -> *mut core::ffi::c_void {
        self.0
    }

    /// A copy of the descriptor. Only the OS's own description of its buffer is trusted here;
    /// everything inside is checked by [`parse_sd`].
    #[allow(unsafe_code)]
    pub(crate) fn bytes(&self) -> io::Result<Vec<u8>> {
        let (mut control, mut revision) = (0, 0);
        // SAFETY: `self.0` is a live security descriptor from Windows (see `Drop`), and both
        // outputs are writable.
        if unsafe { GetSecurityDescriptorControl(self.0, &mut control, &mut revision) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if control & SE_SELF_RELATIVE == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // SAFETY: as above. A self-relative descriptor is one contiguous block of this length,
        // and `self` keeps it alive while it is copied.
        Ok(unsafe {
            let len = GetSecurityDescriptorLength(self.0) as usize;
            std::slice::from_raw_parts(self.0.cast::<u8>(), len).to_vec()
        })
    }

    #[allow(unsafe_code)]
    pub(crate) fn from_sddl(sddl: &str) -> io::Result<Self> {
        let sddl: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut sd = null_mut();
        // SAFETY: `sddl` is NUL-terminated and outlives the call, `sd` is writable, and the
        // optional size output is null.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(sd))
    }
}

/// Owner and DACL of an open file or directory. The handle needs `READ_CONTROL`.
#[allow(unsafe_code)]
fn file_security(file: &File) -> io::Result<Vec<u8>> {
    let mut sd = null_mut();
    // SAFETY: `file` keeps the handle open during the call, the optional outputs are null, and
    // `sd` is writable.
    let code = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        )
    };
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code.cast_signed()));
    }
    if sd.is_null() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    LocalSd(sd).bytes()
}

/// The user of the process token.
#[allow(unsafe_code)]
pub(crate) fn current_user() -> io::Result<Sid> {
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    let mut token: HANDLE = null_mut();
    // SAFETY: the process pseudo-handle is always valid, and `token` is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so `token` is a new handle that nothing else owns.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };

    // `u64` keeps the buffer aligned for `TOKEN_USER`. It only grows, up to a fixed limit, so a
    // size that changes between two calls cannot overflow it or loop forever.
    let mut buf = vec![0u64; 16];
    while buf.len() <= 4096 {
        let size = buf.len() * 8;
        let mut needed = 0;
        // SAFETY: the token is open, `buf` is writable for `size` bytes, and `needed` is writable.
        let ok = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                buf.as_mut_ptr().cast(),
                size as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER.cast_signed()) {
                return Err(error);
            }
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        // SAFETY: on success the buffer starts with a `TOKEN_USER`. The buffer is larger than that
        // and suitably aligned.
        let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        // The SID is stored in the same buffer. Use only its offset, and read it as checked bytes.
        let at = (sid as usize).checked_sub(buf.as_ptr() as usize);
        let bytes: Vec<u8> = buf.iter().flat_map(|w| w.to_ne_bytes()).collect();
        return at
            .and_then(|at| bytes.get(at..))
            .and_then(Sid::parse)
            .ok_or_else(|| io::ErrorKind::InvalidData.into());
    }
    Err(io::ErrorKind::InvalidData.into())
}

/// Attributes and hard-link count of an open file or directory.
#[allow(unsafe_code)]
fn file_facts(file: &File) -> io::Result<(u32, u32)> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `file` keeps the handle open during the call, and `info` is writable.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((info.dwFileAttributes, info.nNumberOfLinks))
}

/// Canonical path of an open handle, starting with the volume GUID. Kept as UTF-16, so nothing is
/// lost.
#[allow(unsafe_code)]
fn final_path(file: &File) -> io::Result<Vec<u16>> {
    let mut buf = vec![0u16; 512];
    while buf.len() <= 64 * 1024 {
        // SAFETY: `file` keeps the handle open during the call, and `buf` is writable for the
        // given number of UTF-16 units.
        let len = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                FILE_NAME_NORMALIZED | VOLUME_NAME_GUID,
            )
        } as usize;
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        if len < buf.len() {
            buf.truncate(len);
            return Ok(buf);
        }
        // Too small: `len` is the size that was needed just now. It may change again.
        buf.resize(len.max(buf.len() * 2), 0);
    }
    Err(io::ErrorKind::InvalidData.into())
}

#[allow(unsafe_code)]
fn volume_facts(root: &File, drive: char) -> VolumeFacts {
    let letter: Vec<u16> = format!("{drive}:\\\0").encode_utf16().collect();
    let (mut name, mut flags) = ([0u16; 261], 0);
    // SAFETY: `letter` is NUL-terminated and outlives the call.
    let drive_type = unsafe { GetDriveTypeW(letter.as_ptr()) };
    // SAFETY: `root` keeps the handle open during the call. `flags` is writable, and `name` is
    // writable for the given number of UTF-16 units (MAX_PATH + 1). Unused outputs are null.
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            root.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &mut flags,
            name.as_mut_ptr(),
            name.len() as u32,
        )
    };
    let name = name.iter().position(|c| *c == 0).map(|end| &name[..end]);
    VolumeFacts {
        drive_type,
        guid_path: final_path(root)
            .ok()
            .and_then(|p| String::from_utf16(&p).ok()),
        filesystem: name
            .filter(|_| ok != 0)
            .and_then(|n| String::from_utf16(n).ok())
            .map(|n| (n, flags)),
    }
}

/// The final path of a drive's root, which starts with its volume GUID. For a letter that `subst`
/// maps to a folder, the path of that folder comes after it. Only for the check of the test root.
#[cfg(feature = "test-hooks")]
pub(crate) fn real_drive_root(drive: char) -> io::Result<Vec<u16>> {
    final_path(&open_nofollow(Path::new(&format!(r"\\?\{drive}:\")))?)
}

/// Open anything for inspection only. Links are opened themselves, never followed. Sharing
/// everything means that this never gets in the way of another handle.
fn open_nofollow(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

/// Access for the user, SYSTEM and Administrators only, inherited by everything inside, and
/// protected from what the parent would pass on. Without an owner (`O:`), Windows uses the
/// token's default owner.
fn private_sddl(user: &Sid) -> String {
    format!("D:P(A;OICI;FA;;;{user})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
}

/// One file of the user only (encrypted backups, gap L5): owner the user, a protected DACL with
/// one ACE, full access for the user. Not SYSTEM, not Administrators (backup programs that run
/// with the backup privilege read past any DACL anyway).
fn owner_only_file_sddl(user: &Sid) -> String {
    format!("O:{user}D:P(A;;FA;;;{user})")
}

/// Create the new file `path` with [`owner_only_file_sddl`] from the start, for writing. Fails
/// if the name exists in any form (a link included: `CREATE_NEW` with
/// `FILE_FLAG_OPEN_REPARSE_POINT`). No sharing while it is open.
#[allow(unsafe_code)]
pub(crate) fn create_owner_only_file(path: &Path) -> io::Result<File> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL};
    let user = current_user()?;
    let sd = LocalSd::from_sddl(&owner_only_file_sddl(&user))?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.as_ptr(),
        bInheritHandle: 0,
    };
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: `wide` is NUL-terminated; `attributes` and its descriptor outlive the call, which
    // only reads them; no template handle.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE | READ_CONTROL,
            0,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new handle that nothing else owns.
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// Whether an open file (opened with `READ_CONTROL`) is owned by the current user and has a
/// DACL with only allow entries for that user, at least one.
pub(crate) fn is_owner_only(file: &File) -> io::Result<bool> {
    let user = current_user()?;
    let sd = file_security(file)?;
    let Ok(d) = parse_sd(&sd) else {
        return Ok(false);
    };
    let Dacl::Aces(aces) = d.dacl else {
        return Ok(false);
    };
    Ok(d.owner.as_ref() == Some(&user)
        && !aces.is_empty()
        && aces
            .iter()
            .all(|a| matches!(a, Ace::Allow { sid, .. } if *sid == user)))
}

/// Why an existing folder is not private to this user, by the rule of the data directory
/// ([`Object::Data`]: owned by this user, SYSTEM or Administrators, and no other account has any
/// access, inherit-only entries included). `Ok(None)`: it is private. The folder is opened
/// without following a link. For the daemon's log folder (review B7), which may exist already.
pub fn private_dir_problem(path: &Path) -> io::Result<Option<String>> {
    let user = current_user()?;
    let dir = open_nofollow(path)?;
    let sd = file_security(&dir)?;
    Ok(check_sd(Object::Data, &sd, &user)
        .err()
        .map(|v| v.to_string()))
}

/// Create a directory that has the private DACL from the start. Returns false if the name is
/// already taken; whatever is there stays untouched.
#[allow(unsafe_code)]
fn create_private_dir(path: &Path, user: &Sid) -> io::Result<bool> {
    let sd = LocalSd::from_sddl(&private_sddl(user))?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.as_ptr(),
        bInheritHandle: 0,
    };
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: `wide` is NUL-terminated. `attributes` and the descriptor it points to outlive the
    // call, which only reads them.
    if unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) } != 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_ALREADY_EXISTS.cast_signed()) {
        return Ok(false);
    }
    Err(error)
}

// ---------------------------------------------------------------------------- checks

/// Check an open handle: type, links, owner and DACL, and that it is directly inside `parent`.
/// Returns its final path.
fn check_handle(
    path: &Path,
    file: &File,
    want_dir: bool,
    object: Object,
    user: &Sid,
    parent: Option<&[u16]>,
) -> Result<Vec<u16>, DirError> {
    let (attributes, links) = file_facts(file).map_err(io_err("inspect", path))?;
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(kind_err(path, KindProblem::ReparsePoint));
    }
    let is_dir = attributes & FILE_ATTRIBUTE_DIRECTORY != 0;
    match (want_dir, is_dir) {
        (true, false) => return Err(kind_err(path, KindProblem::NotADirectory)),
        (false, true) => return Err(kind_err(path, KindProblem::NotAFile)),
        (false, false) if links != 1 => {
            return Err(kind_err(path, KindProblem::HardLinks(links)));
        }
        _ => {}
    }
    let sd = file_security(file).map_err(io_err("read the permissions of", path))?;
    check_sd(object, &sd, user).map_err(|violation| DirError::Permissions {
        path: show(path),
        violation,
    })?;
    let real = final_path(file).map_err(io_err("find the real path of", path))?;
    if parent.is_some_and(|p| child_name(&real, p).is_none()) {
        return Err(kind_err(path, KindProblem::Elsewhere));
    }
    Ok(real)
}

/// Open a directory, creating it privately if it is missing. The caller must check the result in
/// either case: someone else may have created the name first.
fn open_or_create(path: &Path, user: &Sid) -> Result<File, DirError> {
    match open_nofollow(path) {
        Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND.cast_signed()) => {}
        result => return result.map_err(io_err("open", path)),
    }
    #[cfg(test)]
    tests::before_create(path);
    create_private_dir(path, user).map_err(io_err("create", path))?;
    open_nofollow(path).map_err(io_err("open", path))
}

/// A data directory whose volume, parents, owner and DACL were checked. Nothing inside it was
/// opened, not even the lock file.
#[derive(Debug)]
pub(crate) struct CheckedDir {
    path: PathBuf,
    real: Vec<u16>,
    user: Sid,
}

impl CheckedDir {
    /// Check the path from the volume root down and create what is missing. Call this before
    /// opening or creating anything in the directory, including the lock file.
    pub(crate) fn prepare(path: &Path) -> Result<Self, DirError> {
        let parsed = DrivePath::parse(path).map_err(|reason| DirError::Path {
            path: show(path),
            reason,
        })?;
        let user = current_user().map_err(DirError::User)?;

        let root_path = parsed.verbatim(0);
        let root = open_nofollow(&root_path).map_err(io_err("open", &root_path))?;
        check_volume(&volume_facts(&root, parsed.drive)).map_err(|problem| DirError::Volume {
            path: show(&root_path),
            problem,
        })?;
        let mut real = check_handle(&root_path, &root, true, Object::VolumeRoot, &user, None)?;

        let last = parsed.parts.len();
        for n in 1..=last {
            let path = parsed.verbatim(n);
            let dir = open_or_create(&path, &user)?;
            let object = if n == last {
                Object::Data
            } else {
                Object::Parent
            };
            real = check_handle(&path, &dir, true, object, &user, Some(&real))?;
        }
        Ok(Self {
            path: parsed.verbatim(last),
            real,
            user,
        })
    }

    /// Lock the directory, through its verified path.
    pub(crate) fn lock(self) -> Result<LockedDir, DirError> {
        let path = self.path.join(LOCK_FILE);
        match DirLock::acquire_nofollow(&path) {
            Ok(lock) => Ok(LockedDir { dir: self, lock }),
            Err(LockError::InUse) => Err(DirError::InUse {
                path: show(&self.path),
            }),
            Err(LockError::Io(e)) => Err(io_err("lock", &path)(e)),
        }
    }

    /// Computed from the final path of the checked directory handle.
    pub(crate) fn path_id(&self) -> PathId {
        PathId::of(&self.real)
    }

    /// Check the directory again, and everything in it. Nothing is deleted or changed.
    fn check_contents(&self, lock: &DirLock) -> Result<Layout, DirError> {
        let dir = open_nofollow(&self.path).map_err(io_err("open", &self.path))?;
        let real = check_handle(&self.path, &dir, true, Object::Data, &self.user, None)?;
        if real != self.real {
            return Err(kind_err(&self.path, KindProblem::Elsewhere));
        }
        let mut lock_seen = false;
        let mut names = Names::default();
        for (path, name) in entries(&self.path)? {
            names.note(&name);
            if name == LOCK_FILE {
                // Through the handle that holds the lock. This also proves that the lock was taken
                // on this file, not on something else through a link.
                self.check_entry(&path, lock.file(), false, &self.real)?;
                lock_seen = true;
                continue;
            }
            let file = open_nofollow(&path).map_err(io_err("open", &path))?;
            let is_subdir = SUBDIRS.iter().any(|d| name == *d);
            let opaque = name == BROWSER_DIR;
            if !is_subdir && !opaque {
                self.refuse_directory(&path, &file)?;
            }
            let real = self.check_entry(&path, &file, is_subdir || opaque, &self.real)?;
            if is_subdir {
                for (path, _) in entries(&path)? {
                    let file = open_nofollow(&path).map_err(io_err("open", &path))?;
                    self.refuse_directory(&path, &file)?;
                    self.check_entry(&path, &file, false, &real)?;
                }
            }
        }
        if !lock_seen {
            return Err(kind_err(
                &self.path.join(LOCK_FILE),
                KindProblem::LockNotListed,
            ));
        }
        Ok(names.layout())
    }

    /// Like [`check_handle`], and the opened name must be exactly the listed one.
    fn check_entry(
        &self,
        path: &Path,
        file: &File,
        want_dir: bool,
        parent: &[u16],
    ) -> Result<Vec<u16>, DirError> {
        let real = check_handle(path, file, want_dir, Object::Data, &self.user, Some(parent))?;
        let listed = path.file_name().map(std::ffi::OsString::from);
        let opened = child_name(&real, parent).map(std::ffi::OsString::from_wide);
        if opened != listed {
            return Err(kind_err(path, KindProblem::Elsewhere));
        }
        Ok(real)
    }

    /// A clearer error than "not a regular file". Links are left to [`check_handle`].
    fn refuse_directory(&self, path: &Path, file: &File) -> Result<(), DirError> {
        let (attributes, _) = file_facts(file).map_err(io_err("inspect", path))?;
        let kind = attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT);
        if kind == FILE_ATTRIBUTE_DIRECTORY {
            return Err(kind_err(path, KindProblem::UnexpectedDirectory));
        }
        Ok(())
    }
}

/// A checked directory that is locked by this process. Only its lock file was opened. The one
/// thing to do with it is [`Self::check_contents`].
#[derive(Debug)]
pub(crate) struct LockedDir {
    dir: CheckedDir,
    lock: DirLock,
}

impl LockedDir {
    /// Check everything inside, before any of it is read. On failure, this releases the lock.
    pub(crate) fn check_contents(self) -> Result<VerifiedDir, DirError> {
        let layout = self.check()?;
        Ok(VerifiedDir {
            locked: self,
            layout,
        })
    }

    fn check(&self) -> Result<Layout, DirError> {
        self.dir.check_contents(&self.lock)
    }
}

/// Proof that the path, the lock file and the contents were checked, in that order, and that the
/// lock is still held: this owns it, cannot be cloned, and never gives it away.
#[derive(Debug)]
pub(crate) struct VerifiedDir {
    locked: LockedDir,
    layout: Layout,
}

impl VerifiedDir {
    pub(crate) fn path_id(&self) -> PathId {
        self.locked.dir.path_id()
    }

    /// From the latest check.
    pub(crate) fn layout(&self) -> Layout {
        self.layout
    }

    /// Check everything again, for example after a store was created. If this fails, the layout is
    /// [`Layout::Unexpected`] until it succeeds.
    pub(crate) fn recheck(&mut self) -> Result<Layout, DirError> {
        self.layout = Layout::Unexpected;
        self.layout = self.locked.check()?;
        Ok(self.layout)
    }
}

/// The complete listing. An entry that cannot be read is an error, never skipped.
fn entries(dir: &Path) -> Result<Vec<(PathBuf, std::ffi::OsString)>, DirError> {
    fs::read_dir(dir)
        .and_then(|list| list.map(|e| e.map(|e| (e.path(), e.file_name()))).collect())
        .map_err(io_err("list", dir))
}

#[cfg(test)]
pub(crate) mod tests;
