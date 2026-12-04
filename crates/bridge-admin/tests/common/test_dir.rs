//! The one place where this crate's tests get directories. The unit tests include this file too.
//!
//! On Linux and macOS, see [`check_root`] there: the root is `AGETTALK_TEST_ROOT`, a private
//! folder of this account. Everything below is about Windows.
//!
//! They are below `AGETTALK_ADMIN_TEST_ROOT`. **There is no default.** Without it, or if it
//! isn't allowed, the test fails. Nothing falls back to the temp directory or to drive C. It
//! must be
//! - a full path on drive D (`D:\...`), but not `D:\` itself,
//! - an existing directory. It is never created,
//! - without `.` or `..`, a symbolic link or a junction anywhere in it,
//! - and drive D must be a local volume of its own. A `subst` drive, a mapped network drive, or a
//!   letter that points to drive C's volume is refused (see [`judge_drive`]). This uses only
//!   read-only Windows calls. It can't see a volume whose disk is a file on drive C, such as a
//!   VHD.
//!
//! This isn't `AGETTALK_TEST_ROOT`. That is for real stores, so it only allows folders that no
//! other user can change, and it can't be inside `D:\Project`. The directories here hold no
//! store and no secrets.
//!
//! Each test creates a directory with a unique name and deletes exactly that one. What a killed
//! test leaves behind is never guessed or cleaned up by another one.

use std::ffi::OsStr;
#[cfg(windows)]
use std::path::{Component, Prefix};
use std::path::{Path, PathBuf};

#[cfg(windows)]
pub const ROOT_VARIABLE: &str = "AGETTALK_ADMIN_TEST_ROOT";
/// Linux and macOS: the same root as the other crates' tests (the Linux check sets it).
#[cfg(not(windows))]
pub const ROOT_VARIABLE: &str = "AGETTALK_TEST_ROOT";

/// Linux and macOS: checks the value of [`ROOT_VARIABLE`]. **There is no default.** It must be
/// an absolute path with no link anywhere in it, every folder on the way must belong to root or
/// to this account and be writable by nobody else (bridge-os `Dir::open_checked`), and the root
/// itself must belong to this account with no access for group or other. Nothing is created or
/// repaired.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn check_root(value: Option<&OsStr>) -> Result<PathBuf, String> {
    let fail = |why: String| {
        let value = value.unwrap_or_default().to_string_lossy();
        Err(format!(
            "{ROOT_VARIABLE} {why} (it is {value:?}). Set it to an existing private folder of this \
             account. There is no default on purpose"
        ))
    };
    let Some(root) = value.filter(|v| !v.is_empty()).map(Path::new) else {
        return fail("is not set".to_owned());
    };
    let uid = bridge_os::ids::current_uid();
    let dir = match bridge_os::Dir::open_checked(root, uid) {
        Ok(dir) => dir,
        Err(e) => return fail(format!("can't be used: {e}")),
    };
    let checked = dir
        .meta()
        .map_err(|e| e.to_string())
        .and_then(|m| bridge_os::meta::check_private_dir(&m, uid).map_err(|e| e.to_string()));
    if let Err(why) = checked {
        return fail(format!("is not private to this account: {why}"));
    }
    Ok(root.to_owned())
}

/// Checks the value of [`ROOT_VARIABLE`].
#[cfg(windows)]
pub fn check_root(value: Option<&OsStr>) -> Result<PathBuf, String> {
    let fail = |why: &str| {
        let value = value.unwrap_or_default().to_string_lossy();
        Err(format!(
            "{ROOT_VARIABLE} {why} (it is {value:?}). Set it to an existing directory on drive D. \
             There is no default on purpose, and drive C is never used"
        ))
    };
    let Some(root) = value.filter(|v| !v.is_empty()).map(Path::new) else {
        return fail("is not set");
    };
    let mut parts = root.components();
    let on_d = matches!(
        parts.next(),
        Some(Component::Prefix(p)) if p.kind() == Prefix::Disk(b'D')
    ) && parts.next() == Some(Component::RootDir);
    if !on_d {
        return fail("is not a full path on drive D");
    }
    let plain = |part: Component| matches!(part, Component::Normal(_));
    // `components` removes most `.` parts itself.
    let text = root.to_string_lossy();
    let dots = text
        .split(['\\', '/'])
        .any(|part| part == "." || part == "..");
    if dots || parts.clone().next().is_none() || !parts.all(plain) {
        return fail("must name a directory below D:\\, without . or ..");
    }
    for part in root.ancestors() {
        let Ok(info) = std::fs::symlink_metadata(part) else {
            return fail("does not exist or can't be read");
        };
        // Junctions too. Any other reparse point isn't a plain directory either.
        if !info.is_dir() || is_reparse_point(&info) {
            return fail("is not a plain directory, or goes through a link");
        }
    }
    if let Err(why) = judge_drive(&DriveFacts::read(root)) {
        return fail(&format!("is not on a drive D of its own: {why}"));
    }
    Ok(root.to_owned())
}

/// What Windows says about drive D and the root. `None` where a call failed.
#[cfg(windows)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DriveFacts {
    /// What `D:` stands for (`QueryDosDeviceW`). A local volume is `\Device\HarddiskVolumeN`;
    /// `subst` gives `\??\<path>`; a mapped drive gives a redirector's device.
    pub device: Option<String>,
    /// `GetDriveTypeW` of `D:\`. 3 is a fixed drive, 4 a network drive.
    pub drive_type: u32,
    /// `D:\` with every link and drive letter resolved (`GetFinalPathNameByHandleW`, through
    /// `std::fs::canonicalize`). A `subst` drive shows its target here.
    pub final_root: Option<String>,
    /// The mount point of the volume that holds the root (`GetVolumePathNameW`).
    pub root_volume: Option<String>,
    /// The volume GUID paths of `D:\` and `C:\` (`GetVolumeNameForVolumeMountPointW`).
    pub volume_d: Option<String>,
    pub volume_c: Option<String>,
}

#[cfg(windows)]
const DRIVE_FIXED: u32 = 3;

/// Pure: whether these facts show a drive D that is its own local volume. Anything missing or
/// unexpected is refused. There is no fallback.
#[cfg(windows)]
pub fn judge_drive(facts: &DriveFacts) -> Result<(), &'static str> {
    let same =
        |a: &Option<String>, b: &str| a.as_deref().is_some_and(|a| a.eq_ignore_ascii_case(b));
    let device = facts.device.as_deref().unwrap_or_default();
    if !device
        .to_ascii_lowercase()
        .starts_with(r"\device\harddiskvolume")
    {
        return Err("D: isn't a local volume (subst, mapped or unknown)");
    }
    if facts.drive_type != DRIVE_FIXED {
        return Err("D: isn't a fixed drive");
    }
    if !same(&facts.final_root, r"\\?\D:\") {
        return Err(r"D:\ resolves to another path");
    }
    if !same(&facts.root_volume, r"D:\") {
        return Err("the root is on another volume");
    }
    match (&facts.volume_d, &facts.volume_c) {
        (Some(d), Some(c)) if !d.is_empty() && !d.eq_ignore_ascii_case(c) => Ok(()),
        _ => Err("D: is drive C's volume, or a volume can't be read"),
    }
}

#[cfg(windows)]
impl DriveFacts {
    /// Only read-only calls. Changes nothing.
    #[allow(unsafe_code)]
    pub fn read(root: &Path) -> Self {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        use windows_sys::Win32::Storage::FileSystem::{
            GetDriveTypeW, GetVolumeNameForVolumeMountPointW, GetVolumePathNameW, QueryDosDeviceW,
        };
        let wide = |s: &OsStr| s.encode_wide().chain([0]).collect::<Vec<u16>>();
        let text = |buf: &[u16]| {
            let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
            std::ffi::OsString::from_wide(&buf[..end])
                .to_string_lossy()
                .into_owned()
        };
        let mut buf = vec![0u16; 1024];
        let len = buf.len() as u32;
        // SAFETY: the name is NUL-terminated, and `buf` has `len` writable characters.
        let n = unsafe { QueryDosDeviceW(wide(OsStr::new("D:")).as_ptr(), buf.as_mut_ptr(), len) };
        let device = (n != 0).then(|| text(&buf));
        // SAFETY: the path is NUL-terminated.
        let drive_type = unsafe { GetDriveTypeW(wide(OsStr::new(r"D:\")).as_ptr()) };
        let final_root = std::fs::canonicalize(r"D:\")
            .ok()
            .map(|p| p.to_string_lossy().into_owned());
        // SAFETY: the path is NUL-terminated, and `buf` has `len` writable characters.
        let ok =
            unsafe { GetVolumePathNameW(wide(root.as_os_str()).as_ptr(), buf.as_mut_ptr(), len) };
        let root_volume = (ok != 0).then(|| text(&buf));
        let volume = |mount: &str| {
            let mut buf = vec![0u16; 64];
            let len = buf.len() as u32;
            let mount = wide(OsStr::new(mount));
            // SAFETY: the mount point is NUL-terminated and ends with a backslash, and `buf` has
            // `len` writable characters, more than a volume GUID path needs (49 with the NUL).
            let ok =
                unsafe { GetVolumeNameForVolumeMountPointW(mount.as_ptr(), buf.as_mut_ptr(), len) };
            (ok != 0).then(|| text(&buf))
        };
        DriveFacts {
            device,
            drive_type,
            final_root,
            root_volume,
            volume_d: volume(r"D:\"),
            volume_c: volume(r"C:\"),
        }
    }
}

#[cfg(windows)]
fn is_reparse_point(info: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// Creates a new directory with this name, which must be unique. Fails the test if the variable
/// isn't set or isn't allowed. On Linux and macOS it is made 0700.
pub fn create(name: &str) -> PathBuf {
    let root = check_root(std::env::var_os(ROOT_VARIABLE).as_deref());
    let dir = root.unwrap_or_else(|e| panic!("{e}")).join(name);
    #[cfg(unix)]
    let builder = {
        let mut builder = std::fs::DirBuilder::new();
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
    };
    #[cfg(not(unix))]
    let builder = std::fs::DirBuilder::new();
    builder
        .create(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    dir
}
