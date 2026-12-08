//! Static detection of an agent's CLI version (design §9.1, SEC-REG-06).
//!
//! Only the approved profile's own files are opened, and only after their identity and SHA-256
//! are the approved ones (`bridge_os::exe_identity`, the same check as before a start); they are
//! held open (on Windows: shared for reading only) while their neighbours are read:
//!
//! * a profile with an entry file (an interpreter runs a script): the `package.json` next to the
//!   first entry file, and that folder's name. The interpreter itself is not looked at (its
//!   version is not the CLI's).
//! * an executable on its own: its `VERSIONINFO` resource, read as data
//!   ([`super::pe_version`]), and the name of its folder.
//!
//! A folder name is used only if it is a version on its own (a name like `bin` or
//! `claude-code` says nothing, and would make the sources disagree), and never alone: without
//! the `package.json` or the version resource the version is unknown. **Nothing is ever run**:
//! there is no process, shell or loader call anywhere in this module.

use std::fs;
use std::io::Read;
use std::path::Path;

use bridge_rooms::exec_profile::ExecProfileSpec;
use bridge_rooms::mcp_reg::{
    AdapterId, DetectInputs, DetectSource, DetectedVersion, MAX_PACKAGE_JSON_BYTES, adapter,
};

/// An approved file no longer is what was approved (moved, changed, replaced): nothing of it
/// or next to it was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProfileChanged;

/// A small text file next to an approved file: not a link, a file, at most `max` bytes, UTF-8.
fn read_small_text(path: &Path, max: usize) -> Option<String> {
    let m = fs::symlink_metadata(path).ok()?;
    if m.file_type().is_symlink() || !m.is_file() || m.len() > max as u64 {
        return None;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes() & 0x400 != 0 {
            return None;
        }
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > max {
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// The folder's name, if the adapter reads a version from it alone.
fn version_folder(id: AdapterId, dir: &Path) -> Option<String> {
    let name = dir.file_name()?.to_str()?.to_owned();
    let alone = DetectInputs {
        folder_name: Some(name.clone()),
        ..DetectInputs::default()
    };
    matches!(
        adapter(id).detect_version(&alone),
        DetectedVersion::Known { .. }
    )
    .then_some(name)
}

/// What detection reads (for the tests: the exact inputs, nothing else).
pub(crate) fn inputs(
    id: AdapterId,
    spec: &ExecProfileSpec,
) -> Result<DetectInputs, ProfileChanged> {
    let mut inputs = DetectInputs::default();
    if let Some(entry) = spec.entry_files.first() {
        let path = Path::new(&entry.path);
        let held = bridge_os::exe_identity::open_entry_file(path, &entry.sha256)
            .map_err(|_| ProfileChanged)?;
        if let Some(dir) = held.canonical_path().parent() {
            inputs.package_json =
                read_small_text(&dir.join("package.json"), MAX_PACKAGE_JSON_BYTES);
            inputs.folder_name = version_folder(id, dir);
        }
        drop(held);
    } else {
        let expected = crate::rooms::ai::approved_snapshot(spec);
        let held =
            bridge_os::exe_identity::open_and_hash(Path::new(&spec.requested_path), &expected)
                .map_err(|_| ProfileChanged)?;
        // Read while the approved file is held: it can't be swapped in between.
        inputs.version_info = super::pe_version::read(held.canonical_path());
        if let Some(dir) = held.canonical_path().parent() {
            inputs.folder_name = version_folder(id, dir);
        }
        drop(held);
    }
    Ok(inputs)
}

/// The detected version of the agent's CLI. Static; runs nothing.
///
/// A version counts as known only with a source that is the CLI's own data: its `package.json`
/// or its executable's version resource (the adapter already refuses sources that disagree). A
/// folder name alone is anyone's to choose (`claude-9.9.9`), so on its own it is
/// [`DetectedVersion::Unknown`]; it still counts as a second, agreeing source.
pub(crate) fn detect(
    id: AdapterId,
    spec: &ExecProfileSpec,
) -> Result<DetectedVersion, ProfileChanged> {
    Ok(strong_only(adapter(id).detect_version(&inputs(id, spec)?)))
}

/// [`DetectedVersion::Unknown`] unless a source other than the folder name gave the version.
fn strong_only(d: DetectedVersion) -> DetectedVersion {
    match &d {
        DetectedVersion::Known { sources, .. }
            if sources.iter().any(|s| *s != DetectSource::FolderName) =>
        {
            d
        }
        _ => DetectedVersion::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bridge_rooms::mcp_reg::Version;

    fn known(sources: &[DetectSource]) -> DetectedVersion {
        DetectedVersion::Known {
            version: Version::parse("1.0.50").unwrap(),
            sources: sources.to_vec(),
        }
    }

    #[test]
    fn a_folder_name_alone_is_not_a_version() {
        assert_eq!(
            strong_only(known(&[DetectSource::FolderName])),
            DetectedVersion::Unknown
        );
        assert_eq!(
            strong_only(DetectedVersion::Unknown),
            DetectedVersion::Unknown
        );
        for sources in [
            &[DetectSource::PackageJson][..],
            &[DetectSource::VersionInfo],
            &[DetectSource::PackageJson, DetectSource::FolderName],
            &[DetectSource::VersionInfo, DetectSource::FolderName],
        ] {
            assert_eq!(strong_only(known(sources)), known(sources), "{sources:?}");
        }
    }
}
