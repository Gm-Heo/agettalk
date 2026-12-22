//! Windows side of [`super`]: path string rules, reparse points, the owner SID of the root.

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    GetLengthSid, GetTokenInformation, IsValidSid, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::{ForbiddenReason, OwnerFileError, PlaceError, RootError, RootWarning, UserId};
use crate::exe_identity::windows::{check_not_device_path, file_id};
use crate::exe_identity::{FileId, HeldDir};

/// The binary SID.
pub(super) type RawUser = Vec<u8>;

/// Longest token information accepted, in `u64` words.
const MAX_TOKEN_WORDS: usize = 4096;

pub(super) fn current_user() -> io::Result<RawUser> {
    current_user_sid()
}

pub(super) fn default_system_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = [
        r"C:\Windows",
        r"C:\Program Files",
        r"C:\Program Files (x86)",
        r"C:\ProgramData",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect();
    for var in [
        "SystemRoot",
        "windir",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "ProgramData",
    ] {
        if let Some(v) = std::env::var_os(var).filter(|v| !v.is_empty()) {
            let p = PathBuf::from(v);
            if p.is_absolute() && !dirs.contains(&p) {
                dirs.push(p);
            }
        }
    }
    dirs
}

/// Before anything is opened: a UNC path is a network folder; `\\.\`, `\\?\` other than
/// `\\?\X:\`, a device name as a component (the `exe_identity` rule) or a `:` after the drive (an
/// alternate data stream) is a device path.
pub(super) fn check_path_string(p: &Path) -> Result<(), RootError> {
    let device = RootError::Forbidden(ForbiddenReason::Device);
    let network = RootError::Forbidden(ForbiddenReason::Network);
    let s = p.as_os_str().to_string_lossy();
    let b = s.as_bytes();
    let sep = |c: u8| c == b'\\' || c == b'/';
    let mut after_prefix = &s[..];
    match p.components().next() {
        Some(Component::Prefix(pre)) => {
            match pre.kind() {
                Prefix::Disk(_) | Prefix::VerbatimDisk(_) => {}
                Prefix::UNC(..) | Prefix::VerbatimUNC(..) => return Err(network),
                Prefix::DeviceNS(_) | Prefix::Verbatim(_) => return Err(device),
            }
            after_prefix = s.get(pre.as_os_str().len()..).unwrap_or("");
        }
        _ if b.len() >= 2 && sep(b[0]) && sep(b[1]) => {
            // `//./x`, `//?/x` (device) or `//server/share` (network), if the prefix parser
            // did not take them.
            return Err(if check_not_device_path(p).is_err() {
                device
            } else {
                network
            });
        }
        _ => {}
    }
    if after_prefix.contains(':') {
        return Err(device);
    }
    check_not_device_path(p).map_err(|_| device)
}

/// The path's own last name is a link or any reparse point (junction, mount point, cloud
/// placeholder, …), not followed.
pub(super) fn is_link(p: &Path) -> io::Result<bool> {
    let m = std::fs::symlink_metadata(p)?;
    Ok(m.file_type().is_symlink() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

/// The canonical path must be on a local drive: `\\?\UNC\…` (also what a mapped network drive
/// resolves to) is a network folder, anything else but `\\?\X:\` a device.
pub(super) fn check_location(held: &HeldDir) -> Result<(), RootError> {
    match held.canonical_path().components().next() {
        Some(Component::Prefix(pre)) => match pre.kind() {
            Prefix::VerbatimDisk(_) | Prefix::Disk(_) => Ok(()),
            Prefix::UNC(..) | Prefix::VerbatimUNC(..) => {
                Err(RootError::Forbidden(ForbiddenReason::Network))
            }
            _ => Err(RootError::Forbidden(ForbiddenReason::Device)),
        },
        _ => Err(RootError::Forbidden(ForbiddenReason::Device)),
    }
}

/// Owner SID against `user`: a warning, never a refusal (design §1.4 step 3). An owner that
/// cannot be read is warned about too. The owner is read on a second handle (the held one has no
/// `READ_CONTROL`), which must be the same folder.
pub(super) fn check_owner(held: &HeldDir, user: &UserId) -> Result<Vec<RootWarning>, RootError> {
    let Ok(file) = OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(held.canonical_path())
    else {
        return Ok(vec![RootWarning::OwnerNotCurrentUser]);
    };
    let id = file_id(&file).map_err(super::identity_io)?;
    if id != held.file_id() {
        return Err(RootError::Changed);
    }
    Ok(match owner_sid(&file) {
        Ok(owner) if owner == user.sid_bytes() => Vec::new(),
        _ => vec![RootWarning::OwnerNotCurrentUser],
    })
}

/// Nothing to check again at a lane start: the owner is a warning, shown when the root was set.
pub(super) fn recheck_owner(_held: &HeldDir) -> Result<(), RootError> {
    Ok(())
}

/// Folder names among the first `max` entries below the root, links and reparse points left
/// out, and whether it has more entries (not read). `DirEntry::metadata` comes from the directory
/// listing and does not follow links. Names that are not Unicode are left out.
pub(super) fn subdir_names(root: &HeldDir, max: usize) -> Result<(Vec<String>, bool), RootError> {
    let mut names = Vec::new();
    let mut more = false;
    for (seen, entry) in std::fs::read_dir(root.canonical_path())
        .map_err(RootError::Io)?
        .enumerate()
    {
        if seen == max {
            more = true;
            break;
        }
        let entry = entry.map_err(RootError::Io)?;
        let Ok(m) = entry.metadata() else { continue };
        if !m.is_dir()
            || m.file_type().is_symlink()
            || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            continue;
        }
        if let Ok(name) = entry.file_name().into_string() {
            names.push(name);
        }
    }
    Ok((names, more))
}

/// `name` is among the first `max` entries below the root, as listed.
pub(super) fn has_exact_entry(root: &HeldDir, name: &str, max: usize) -> Result<bool, RootError> {
    for entry in std::fs::read_dir(root.canonical_path())
        .map_err(RootError::Io)?
        .take(max)
    {
        if entry.map_err(RootError::Io)?.file_name() == OsStr::new(name) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// No handle-relative open in `std` on Windows: the entry is looked at without following it, and
/// the open by path after this must find exactly `root\name` (a link swapped in meanwhile
/// resolves elsewhere and is refused there).
pub(super) fn project_by_handle(root: &HeldDir, name: &str) -> Result<Option<FileId>, RootError> {
    let p = root.canonical_path().join(name);
    match std::fs::symlink_metadata(&p) {
        Ok(m)
            if m.file_type().is_symlink()
                || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 =>
        {
            Err(RootError::ProjectEscapes)
        }
        Ok(m) if m.is_dir() => Ok(None),
        Ok(_) => Err(RootError::UnknownProject),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Err(RootError::UnknownProject),
        Err(e) => Err(RootError::Io(e)),
    }
}

/// `CreateDirectory` of `root\name` (the held root can't be renamed meanwhile); `AlreadyExists`
/// when the name is taken in any form.
pub(super) fn create_dir_below(root: &HeldDir, name: &str) -> io::Result<()> {
    std::fs::create_dir(root.canonical_path().join(name))
}

/// Remove `root\name` when it is a folder (not a link or reparse point) with the ID `expected`
/// (any when `None`) and empty. `Ok(false)` otherwise, nothing removed.
pub(super) fn remove_empty_dir_below(
    root: &HeldDir,
    name: &str,
    expected: Option<FileId>,
) -> io::Result<bool> {
    let p = root.canonical_path().join(name);
    let m = match std::fs::symlink_metadata(&p) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if !m.is_dir()
        || m.file_type().is_symlink()
        || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Ok(false);
    }
    if let Some(want) = expected
        && dir_id(&p)? != want
    {
        return Ok(false);
    }
    match std::fs::remove_dir(&p) {
        Ok(()) => Ok(true),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::DirectoryNotEmpty | io::ErrorKind::NotFound
            ) =>
        {
            Ok(false)
        }
        // ERROR_DIR_NOT_EMPTY (145) on older mappings.
        Err(e) if e.raw_os_error() == Some(145) => Ok(false),
        Err(e) => Err(e),
    }
}

/// [`super::read_owner_file`]: the path's own entry is looked at without following it (a link
/// or any reparse point is refused) and its file ID read on an attributes-only handle that
/// opens the reparse point itself; then the file is opened for reading (read sharing only, so
/// it can't be written meanwhile, `FILE_FLAG_OPEN_REPARSE_POINT`) and must have the same file
/// ID, no reparse attribute, be a regular file and within `max`.
pub(super) fn open_owner_file(p: &Path, max: u64) -> Result<File, OwnerFileError> {
    let is_reparse = |m: &std::fs::Metadata| {
        m.file_type().is_symlink() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    };
    let id_of = |f: &File| file_id(f).map_err(|_| OwnerFileError::Unreadable);
    let before = std::fs::symlink_metadata(p).map_err(|_| OwnerFileError::Unreadable)?;
    if is_reparse(&before) {
        return Err(OwnerFileError::Link);
    }
    if !before.file_type().is_file() {
        return Err(OwnerFileError::NotFile);
    }
    if before.len() > max {
        return Err(OwnerFileError::TooLarge);
    }
    let look = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(p)
        .map_err(|_| OwnerFileError::Unreadable)?;
    let id_before = id_of(&look)?;
    drop(look);
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(p)
        .map_err(|_| OwnerFileError::Unreadable)?;
    let after = file.metadata().map_err(|_| OwnerFileError::Unreadable)?;
    if is_reparse(&after) {
        return Err(OwnerFileError::Link);
    }
    if !after.file_type().is_file() {
        return Err(OwnerFileError::NotFile);
    }
    if id_of(&file)? != id_before {
        return Err(OwnerFileError::Changed);
    }
    if after.len() > max {
        return Err(OwnerFileError::TooLarge);
    }
    Ok(file)
}

/// The file ID of an open file.
pub(super) fn handle_id(f: &File) -> io::Result<FileId> {
    file_id(f).map_err(|e| match e {
        crate::exe_identity::IdentityError::Io(e) => e,
        other => io::Error::other(other.to_string()),
    })
}

/// The file ID of the folder (or drive root) at `p`, links followed. Opened for attributes only
/// with every share mode, so nothing else is disturbed.
pub(super) fn dir_id(p: &Path) -> io::Result<FileId> {
    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(p)?;
    file_id(&file).map_err(|e| match e {
        crate::exe_identity::IdentityError::Io(e) => e,
        other => io::Error::other(other.to_string()),
    })
}

/// The file ID of the folder at `p` itself, never followed: opened for attributes only with
/// `FILE_FLAG_OPEN_REPARSE_POINT` (the reparse point itself, not its target), then the handle must
/// be a folder without the reparse attribute. `Link` for a link or any reparse point, `NotFile`
/// for something else than a folder.
pub(super) fn folder_id_nofollow(p: &Path) -> Result<FileId, super::RoomFileError> {
    use super::RoomFileError;
    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(p)
        .map_err(|_| RoomFileError::Unreadable)?;
    let m = file.metadata().map_err(|_| RoomFileError::Unreadable)?;
    if m.file_type().is_symlink() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(RoomFileError::Link);
    }
    if !m.is_dir() {
        return Err(RoomFileError::NotFile);
    }
    handle_id(&file).map_err(|_| RoomFileError::Unreadable)
}

/// How many names (hard links) the open file has: `GetFileInformationByHandle`'s
/// `nNumberOfLinks`.
#[allow(unsafe_code)]
pub(super) fn link_count(f: &File) -> io::Result<u64> {
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    // SAFETY: an all-zero `BY_HANDLE_FILE_INFORMATION` (plain integers) is valid.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `f` is open for the call and `info` is a writable, aligned
    // `BY_HANDLE_FILE_INFORMATION`, which is what the call fills.
    let ok = unsafe { GetFileInformationByHandle(f.as_raw_handle(), &raw mut info) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(u64::from(info.nNumberOfLinks))
}

pub(super) fn name_is_not_device(name: &str) -> bool {
    check_not_device_path(Path::new(name)).is_ok()
}

fn is_reparse(m: &std::fs::Metadata) -> bool {
    m.file_type().is_symlink() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// `room\sub` looked at without following it: a link, junction, reparse point or file is
/// [`PlaceError::Folder`]; missing, it is made (`CreateDirectory`; the held room can't be renamed
/// meanwhile). Then its own file ID, opened with `FILE_FLAG_OPEN_REPARSE_POINT`.
pub(super) fn open_or_make_subdir(room: &HeldDir, sub: &str) -> Result<FileId, PlaceError> {
    let p = room.canonical_path().join(sub);
    match std::fs::symlink_metadata(&p) {
        Ok(m) if is_reparse(&m) || !m.is_dir() => return Err(PlaceError::Folder),
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => match std::fs::create_dir(&p) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(PlaceError::Write),
        },
        Err(_) => return Err(PlaceError::Folder),
    }
    folder_id_nofollow(&p).map_err(|_| PlaceError::Folder)
}

/// A file [`create_new_file`] made, held open (with `DELETE` access, no sharing).
pub(super) struct NewFile {
    pub(super) file: File,
    /// Where it was made (the fall-back removal, only while that name is still this file).
    path: PathBuf,
}

impl NewFile {
    /// Remove exactly this file: delete disposition on the held handle (it goes when the
    /// handle closes); when that is refused, the path it was made at is removed only while it
    /// is still this file (its file ID). `false`: it may still be there.
    #[allow(unsafe_code)]
    pub(super) fn discard(self) -> bool {
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
        };
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: the handle is open with `DELETE` access for the call; `info` is a valid
        // `FILE_DISPOSITION_INFO` of the size passed.
        let set = unsafe {
            SetFileInformationByHandle(
                self.file.as_raw_handle(),
                FileDispositionInfo,
                (&raw const info).cast(),
                std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        };
        if set != 0 {
            drop(self.file);
            return true;
        }
        let id = handle_id(&self.file).ok();
        drop(self.file);
        match id {
            Some(id) => remove_file_if(&self.path, Some(id)).unwrap_or(false),
            None => false,
        }
    }
}

/// `CREATE_NEW` of `room\sub\name` for writing (and `DELETE`, for a roll-back),
/// `FILE_FLAG_OPEN_REPARSE_POINT`, no sharing. A taken name (a link included) is
/// [`PlaceError::Exists`]. The sub-folder's ID is checked by the caller after the write (no
/// handle-relative create in `std`).
pub(super) fn create_new_file(
    room: &HeldDir,
    sub: &str,
    name: &str,
    _sub_id: FileId,
) -> Result<NewFile, PlaceError> {
    use windows_sys::Win32::Foundation::GENERIC_WRITE;
    use windows_sys::Win32::Storage::FileSystem::DELETE;
    let p = room.canonical_path().join(sub).join(name);
    OpenOptions::new()
        .write(true)
        .access_mode(GENERIC_WRITE | DELETE)
        .create_new(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&p)
        .map(|file| NewFile { file, path: p })
        .map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                PlaceError::Exists
            } else {
                PlaceError::Write
            }
        })
}

/// The `Zone.Identifier` text of a file from the Internet zone.
const INTERNET_ZONE: &[u8] = b"[ZoneTransfer]\r\nZoneId=3\r\n";

/// [`super::mark_room_file_from_internet`]: `file:Zone.Identifier` made with `CREATE_NEW` and
/// `FILE_FLAG_OPEN_REPARSE_POINT`, no sharing; its handle's file ID must be `expected` before
/// anything is written, else the new stream is removed again (delete disposition on its own
/// handle: only that stream goes).
pub(super) fn mark_internet_zone(file: &Path, expected: FileId) -> bool {
    use std::io::Write as _;
    use windows_sys::Win32::Foundation::GENERIC_WRITE;
    use windows_sys::Win32::Storage::FileSystem::DELETE;
    let mut s = file.as_os_str().to_owned();
    s.push(":Zone.Identifier");
    let stream = PathBuf::from(s);
    let Ok(f) = OpenOptions::new()
        .write(true)
        .access_mode(GENERIC_WRITE | DELETE)
        .create_new(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&stream)
    else {
        return false;
    };
    let mut new = NewFile { file: f, path: stream };
    let own = handle_id(&new.file).is_ok_and(|id| id == expected);
    if !own
        || new
            .file
            .write_all(INTERNET_ZONE)
            .and_then(|()| new.file.sync_all())
            .is_err()
    {
        new.discard();
        return false;
    }
    true
}

/// Remove the file at `p` when it is a regular file (not a link or reparse point) and, when
/// given, has the file ID `expected`. `Ok(false)`: nothing removed.
pub(super) fn remove_file_if(p: &Path, expected: Option<FileId>) -> io::Result<bool> {
    let m = match std::fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if is_reparse(&m) || !m.is_file() {
        return Ok(false);
    }
    if let Some(want) = expected
        && dir_id(p)? != want
    {
        return Ok(false);
    }
    std::fs::remove_file(p).map(|()| true)
}

/// `GetDiskFreeSpaceExW`: the bytes free to this user on the volume of `p`.
#[allow(unsafe_code)]
pub(super) fn free_space(p: &Path) -> io::Result<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let wide: Vec<u16> = p.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut avail: u64 = 0;
    // SAFETY: `wide` is NUL-terminated and outlives the call; `avail` is a writable u64; the
    // other two outputs may be null.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &raw mut avail,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(avail)
}

/// Memory that Windows allocated with `LocalAlloc`.
struct LocalMem(PSECURITY_DESCRIPTOR);

impl Drop for LocalMem {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: the pointer came from `GetSecurityInfo`, which tells the caller to free it with
        // `LocalFree`; it is freed only here.
        unsafe { LocalFree(self.0) };
    }
}

/// The owner SID of an open file or folder (the handle needs `READ_CONTROL`).
#[allow(unsafe_code)]
fn owner_sid(file: &File) -> io::Result<Vec<u8>> {
    let mut owner: PSID = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `file` keeps the handle open during the call; `owner` and `sd` are writable, the
    // other optional outputs are null.
    let code = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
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
    let sd = LocalMem(sd);
    if owner.is_null() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: `owner` points into the descriptor `sd`, which lives until the end of this function.
    let bytes = unsafe { sid_bytes(owner) };
    drop(sd);
    bytes
}

/// The user of the process token.
#[allow(unsafe_code)]
fn current_user_sid() -> io::Result<Vec<u8>> {
    let mut token: HANDLE = null_mut();
    // SAFETY: the process pseudo-handle is always valid, and `token` is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so `token` is a new handle that nothing else owns.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    // `u64` keeps the buffer aligned for `TOKEN_USER`; it only grows, up to a limit.
    let mut buf = vec![0u64; 16];
    loop {
        let mut needed = 0u32;
        // SAFETY: the token is open, `buf` is writable for the given number of bytes, and
        // `needed` is writable.
        let ok = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                buf.as_mut_ptr().cast(),
                (buf.len() * 8) as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER.cast_signed())
                || buf.len() >= MAX_TOKEN_WORDS
            {
                return Err(e);
            }
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        // SAFETY: on success the buffer starts with a `TOKEN_USER` whose SID points into the same
        // buffer, which is alive and unchanged while the SID is copied.
        return unsafe { sid_bytes((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid) };
    }
}

/// A copy of the SID at `sid`.
///
/// # Safety
/// `sid` must be null or point to memory that stays valid during the call.
#[allow(unsafe_code)]
unsafe fn sid_bytes(sid: PSID) -> io::Result<Vec<u8>> {
    // SAFETY: by the caller; `IsValidSid` reads the header and checks the sub-authority count.
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: a valid SID is `GetLengthSid` bytes long, all readable.
    let len = unsafe { GetLengthSid(sid) } as usize;
    // SAFETY: as above; the bytes are copied before the caller frees the memory.
    Ok(unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), len) }.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_strings_refused_before_opening() {
        let dev = Some(ForbiddenReason::Device);
        let net = Some(ForbiddenReason::Network);
        for (p, want) in [
            (r"\\.\C:\x", dev),
            (r"\\.\PIPE\x", dev),
            (r"\\?\GLOBALROOT\Device\HarddiskVolume1\x", dev),
            (r"\\?\Volume{12345678-0000-0000-0000-000000000000}\x", dev),
            (r"//./C:/x", dev),
            (r"D:\work\CON", dev),
            (r"D:\work\nul.txt\x", dev),
            (r"D:\work:stream", dev),
            (r"D:\work\x::$INDEX_ALLOCATION", dev),
            (r"\\server\share\x", net),
            (r"\\?\UNC\server\share\x", net),
            (r"//server/share/x", net),
            (r"D:\work\ai", None),
            (r"\\?\D:\work\ai", None),
            (r"D:\", None),
        ] {
            let got = match check_path_string(Path::new(p)) {
                Ok(()) => None,
                Err(RootError::Forbidden(r)) => Some(r),
                Err(e) => panic!("{p}: {e:?}"),
            };
            assert_eq!(got, want, "{p}");
        }
    }

    #[test]
    fn the_current_user_has_a_valid_sid() {
        let sid = current_user_sid().unwrap();
        // Revision 1, at least the 8-byte header.
        assert!(sid.len() >= 8 && sid[0] == 1, "{sid:?}");
    }
}
