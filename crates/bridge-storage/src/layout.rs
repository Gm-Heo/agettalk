//! What a checked data directory holds, judged by the names in it only. Platform independent:
//! the Windows (`acl`) and the Unix (`acl_unix`) directory checks list the entries their own way,
//! after checking each one, and both judge the listing here.

use std::ffi::OsStr;

use crate::store::{LOCK_FILE, MARKER_FILE, STAGING_DIR, STORE_DIR};

/// The only directories allowed inside the data directory. They hold files only.
/// `mcp-backups`: the copies of CLI config files the Bridge keeps before it writes them
/// (`bridge-daemon` `admin::mcp_reg::files`). Before it was listed here, a Bridge that had applied
/// an MCP registration refused to start again (2026-12-10).
/// `attach-staging`: phone uploads not sent yet. The same omission stopped a Bridge that had
/// started once with attachments from starting again (2026-12-14).
pub(crate) const SUBDIRS: [&str; 4] = [STORE_DIR, STAGING_DIR, MCP_BACKUP_DIR, ATTACH_STAGING_DIR];

/// See [`SUBDIRS`]. The daemon writes its backups here.
pub const MCP_BACKUP_DIR: &str = "mcp-backups";

/// See [`SUBDIRS`]. The daemon keeps unsent phone uploads here.
pub const ATTACH_STAGING_DIR: &str = "attach-staging";

/// The agent browser's throwaway profiles (`bridge-daemon` `browser`). A browser profile is a
/// tree of its own that the store never reads, so only the folder itself is checked, never what
/// is in it. The same omission as above stopped a Bridge that had used the browser (2026-12-17).
pub const BROWSER_DIR: &str = "browser";

/// What the checked directory holds, judged by its names only. A name in another letter case is
/// "something else", so it can never make a directory look emptier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Layout {
    /// Only the lock file.
    Empty,
    /// A `store`, whose parts still have to be checked.
    Store,
    /// The `initialized` marker, but no store.
    StoreMissing,
    /// `store.init`, but neither a store nor a marker.
    StagingOnly,
    /// `store` next to `store.init`, or something else and no store.
    Unexpected,
}

/// The names of one listing of the data directory, collected with [`Names::note`].
#[derive(Debug, Default)]
pub(crate) struct Names {
    store: bool,
    staging: bool,
    marker: bool,
    other: bool,
}

impl Names {
    /// One name of the listing. The lock file counts as nothing. A name that is not valid Unicode
    /// is "something else".
    pub(crate) fn note(&mut self, name: &OsStr) {
        match name.to_str() {
            Some(LOCK_FILE) => {}
            Some(STORE_DIR) => self.store = true,
            Some(STAGING_DIR) => self.staging = true,
            Some(MARKER_FILE) => self.marker = true,
            _ => self.other = true,
        }
    }

    /// The same rows, in the same order, as `Store::open`.
    pub(crate) fn layout(&self) -> Layout {
        match (self.store, self.marker, self.staging) {
            (true, _, false) => Layout::Store,
            (true, _, true) => Layout::Unexpected,
            (false, true, _) => Layout::StoreMissing,
            (false, false, true) => Layout::StagingOnly,
            (false, false, false) if self.other => Layout::Unexpected,
            (false, false, false) => Layout::Empty,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same table as the Windows directory test `the_layout_comes_from_the_checked_listing`,
    /// without a file system, so it runs on every platform.
    #[test]
    fn the_layout_table() {
        use Layout::{Empty, StagingOnly, Store, StoreMissing, Unexpected};
        for (names, want) in [
            (&[][..], Empty),
            (&["bridge.lock"], Empty),
            (&["store"], Store),
            (&["store", "initialized"], Store),
            (&["store", "initialized", "other"], Store),
            (&["store", "store.init"], Unexpected),
            (&["store", "initialized", "store.init"], Unexpected),
            (&["initialized"], StoreMissing),
            (&["initialized", "other"], StoreMissing),
            (&["initialized", "store.init"], StoreMissing),
            (&["store.init"], StagingOnly),
            (&["store.init", "other"], StagingOnly),
            (&["other"], Unexpected),
            (&["initialized.tmp"], Unexpected),
            (&["Initialized"], Unexpected),
            (&["STORE"], Unexpected),
            (&["bridge.lock", "Bridge.lock"], Unexpected),
        ] {
            let mut seen = Names::default();
            for n in names {
                seen.note(OsStr::new(n));
            }
            assert_eq!(seen.layout(), want, "{names:?}");
        }
    }

    /// A name that is not valid Unicode is never one of ours, so it is "something else".
    #[cfg(unix)]
    #[test]
    fn a_name_that_is_not_unicode_is_something_else() {
        use std::os::unix::ffi::OsStrExt;
        let mut seen = Names::default();
        seen.note(OsStr::from_bytes(b"store\xff"));
        assert_eq!(seen.layout(), Layout::Unexpected);
    }
}
