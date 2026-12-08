//! Windows side of [`super`]: handles without write or delete sharing, `FILE_ID_INFO`, the
//! normalized final path of a handle, and the image of a started process.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_ID_INFO, FILE_LIST_DIRECTORY, FILE_NAME_NORMALIZED,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileIdInfo,
    GetFileInformationByHandleEx, GetFinalPathNameByHandleW, VOLUME_NAME_DOS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

use super::{FileId, IdentityError, Opened};

/// Nothing to recheck on Windows: no one can write to a file held with `FILE_SHARE_READ` only.
#[derive(Clone, Copy, Debug)]
pub(super) struct Stamp;

/// The folder handle: listing access and no `FILE_SHARE_DELETE`.
#[derive(Debug)]
pub(super) struct DirHandle {
    _dir: File,
}

/// Longest path accepted from the system (UTF-16 units).
const MAX_PATH_UNITS: usize = 32 * 1024;

/// Device names refused as a path component, with or without an extension.
const DEVICE_NAMES: [&str; 24] = [
    "con", "prn", "aux", "nul", "conin$", "conout$", "com1", "com2", "com3", "com4", "com5",
    "com6", "com7", "com8", "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8",
    "lpt9",
];

/// Refuse a device path before anything is opened: a `\\.\` prefix, a `\\?\` prefix that is not
/// `\\?\X:\`, and a device name (`CON`, `NUL`, `COM1`, ...) as any component. Opening `CON` or a
/// pipe would block or read from a device instead of a file. The same rule exists in bridge-rooms
/// `exec_profile` (S1) for registered strings; it is repeated here in a small form because this
/// crate must not depend on bridge-rooms and `measure` also gets paths that never went through
/// S1 (a `cwdChoices` candidate, an entry file). `\\?\X:\` itself stays valid: it is what
/// [`final_path`] reports.
pub(crate) fn check_not_device_path(path: &Path) -> Result<(), IdentityError> {
    let s = path.to_string_lossy();
    let local = if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest
    } else if s.starts_with(r"\\.\") || s.starts_with("//./") || s.starts_with("//?/") {
        return Err(device_error());
    } else {
        &s
    };
    let b = local.as_bytes();
    let drive = b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':';
    if local.len() != s.len() && !drive {
        // `\\?\GLOBALROOT\...`, `\\?\UNC\...`, `\\?\Volume{...}\...`, `\\?\PIPE\...`.
        return Err(device_error());
    }
    let rest = if drive { &local[2..] } else { local };
    for c in rest.split(['\\', '/']) {
        let stem = c
            .split('.')
            .next()
            .unwrap_or("")
            .trim_end()
            .to_ascii_lowercase();
        if DEVICE_NAMES.contains(&stem.as_str()) {
            return Err(device_error());
        }
    }
    Ok(())
}

fn device_error() -> IdentityError {
    IdentityError::Io(io::Error::new(
        io::ErrorKind::InvalidInput,
        "device path refused",
    ))
}

pub(super) fn open_file(path: &Path, expected: Option<&Path>) -> Result<Opened, IdentityError> {
    check_not_device_path(path)?;
    // GENERIC_READ; FILE_SHARE_READ only: while this handle is open, every open for writing or
    // deleting fails (ERROR_SHARING_VIOLATION), and so do rename and delete. An open that some
    // other process already holds for writing or deleting makes this one fail instead. Links are
    // followed: the final path of the handle is the canonical path. Not inheritable (std).
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(IdentityError::NotAFile);
    }
    let canonical = final_path(&file)?;
    if let Some(expected) = expected
        && canonical.as_os_str() != expected.as_os_str()
    {
        return Err(IdentityError::PathMismatch { found: canonical });
    }
    let file_id = file_id(&file)?;
    Ok(Opened {
        // The size from the same handle; it cannot change while the handle is held.
        size: meta.len(),
        file,
        canonical,
        file_id,
        stamp: Stamp,
    })
}

pub(super) fn check_unchanged(_file: &File, _stamp: &Stamp) -> Result<(), IdentityError> {
    Ok(())
}

pub(super) fn open_dir(
    path: &Path,
    expected: Option<&Path>,
) -> Result<(DirHandle, PathBuf, FileId), IdentityError> {
    check_not_device_path(path)?;
    // FILE_FLAG_BACKUP_SEMANTICS opens a folder (and refuses nothing a file open would). Windows
    // ignores the share mode of a handle that can only read attributes, so the handle asks to
    // list the folder: then the missing FILE_SHARE_DELETE counts and the folder can be neither
    // deleted nor renamed while it is held (same as bridge-admin's pinned pipe folder).
    let dir = OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    if !dir.metadata()?.is_dir() {
        return Err(IdentityError::NotADirectory);
    }
    let canonical = final_path(&dir)?;
    if let Some(expected) = expected
        && canonical.as_os_str() != expected.as_os_str()
    {
        return Err(IdentityError::CwdMismatch { found: canonical });
    }
    let id = file_id(&dir)?;
    Ok((DirHandle { _dir: dir }, canonical, id))
}

/// The file ID of the image that process `pid` runs. Windows maps the image when the process is
/// created, so it is there as soon as the start function returns.
pub(super) fn running_image(pid: u32) -> Result<Option<FileId>, IdentityError> {
    let process = open_process(pid)?;
    let image = image_path(&process)?;
    // Attributes only: no share check applies to such an open, so the handle we hold (read
    // sharing only) does not get in the way, and nothing else does either.
    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .open(&image)?;
    Ok(Some(file_id(&file)?))
}

/// Windows cannot read another process's working folder; the held folder handle stands in for
/// this check (design §3.5 residual, T45).
pub(super) fn check_running_cwd(_pid: u32, _dir: FileId) -> Result<(), IdentityError> {
    Ok(())
}

#[allow(unsafe_code)]
fn open_process(pid: u32) -> io::Result<OwnedHandle> {
    // SAFETY: plain call; the returned handle is checked before use.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `OpenProcess` succeeded, so `h` is a new process handle that nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(h) })
}

/// `QueryFullProcessImageNameW(PROCESS_NAME_WIN32)`: `X:\…` form of the image path.
#[allow(unsafe_code)]
fn image_path(process: &OwnedHandle) -> io::Result<PathBuf> {
    let mut buf: Vec<u16> = vec![0; 1024];
    loop {
        let mut len = buf.len() as u32;
        // SAFETY: `process` is open for the call; `buf` is writable for `len` UTF-16 units, and
        // the call sets `len` to the units written, without the terminating NUL.
        let ok = unsafe {
            QueryFullProcessImageNameW(
                process.as_raw_handle(),
                PROCESS_NAME_WIN32,
                buf.as_mut_ptr(),
                &mut len,
            )
        };
        if ok != 0 {
            buf.truncate(len as usize);
            return Ok(PathBuf::from(OsString::from_wide(&buf)));
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) || buf.len() >= MAX_PATH_UNITS
        {
            return Err(e);
        }
        buf.resize(buf.len() * 2, 0);
    }
}

/// Normalized final path of an open handle (links resolved, on-disk spelling), `\\?\X:\…` form.
/// Kept as UTF-16 through `OsString`, so nothing is lost or converted.
#[allow(unsafe_code)]
fn final_path(file: &File) -> io::Result<PathBuf> {
    let mut buf: Vec<u16> = vec![0; 512];
    loop {
        // SAFETY: `file` keeps the handle open during the call; `buf` is writable for
        // `buf.len()` UTF-16 units.
        let n = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
            )
        } as usize;
        if n == 0 {
            return Err(io::Error::last_os_error());
        }
        if n < buf.len() {
            buf.truncate(n);
            return Ok(PathBuf::from(OsString::from_wide(&buf)));
        }
        // Too small: `n` is the size needed, terminating NUL included.
        if n > MAX_PATH_UNITS {
            return Err(io::Error::other("final path too long"));
        }
        buf.resize(n + 1, 0);
    }
}

/// Volume serial number and 128-bit file ID of an open handle.
#[allow(unsafe_code)]
pub(crate) fn file_id(file: &File) -> Result<FileId, IdentityError> {
    let mut info = FILE_ID_INFO::default();
    // SAFETY: `file` is open for the call. `info` is a writable, aligned `FILE_ID_INFO` of the
    // given size, which is what `FileIdInfo` fills.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            (&raw mut info).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error().into());
    }
    let id = info.FileId.Identifier;
    // Placeholders that some file systems return instead of an ID.
    if id == [0; 16] || id == [0xff; 16] {
        return Err(IdentityError::FileIdUnavailable);
    }
    Ok(FileId::Windows {
        volume_serial: info.VolumeSerialNumber,
        file_id: id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_paths_are_refused_before_opening() {
        for p in [
            r"\\.\C:\x.exe",
            r"\\.\PIPE\x",
            r"\\.\GLOBALROOT\Device\x",
            r"\\?\GLOBALROOT\Device\x",
            r"\\?\UNC\server\share\x.exe",
            r"\\?\Volume{1234}\x.exe",
            r"C:\a\CON",
            r"C:\a\nul.txt\x.exe",
            r"C:\a\COM1",
            r"C:\a\lpt9.exe",
            r"C:\a\NUL .exe",
            r"\\?\C:\a\aux\x.exe",
            r"C:\a\CONIN$",
        ] {
            assert!(
                matches!(
                    check_not_device_path(Path::new(p)),
                    Err(IdentityError::Io(_))
                ),
                "{p}"
            );
            assert!(open_file(Path::new(p), None).is_err(), "{p}");
            assert!(open_dir(Path::new(p), None).is_err(), "{p}");
        }
        for p in [
            r"C:\a\claude.exe",
            r"\\?\C:\a\claude.exe",
            r"D:\Program Files\x.y\tool.exe",
            r"C:\a\console.exe",
            r"C:\a\com10.exe",
            r"C:\",
        ] {
            assert!(check_not_device_path(Path::new(p)).is_ok(), "{p}");
        }
    }
}
