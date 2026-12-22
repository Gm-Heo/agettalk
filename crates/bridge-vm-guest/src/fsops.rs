//! `fs.*` and `xfer.*`: plain file work with the program's rights. The VM is the sandbox: no
//! path rules here (the requests' sizes are checked by `GuestRequest::check`).

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::UNIX_EPOCH;

use base64::Engine as _;
use bridge_vm::guest_proto::{
    Chunk, DirEntry, FileText, FsOpKind, GuestErrorCode, MAX_LABEL_BYTES, MAX_LIST_ENTRIES,
};

use crate::sys::{Fault, cut};

/// `fs.edit`: the largest file it rewrites.
pub const MAX_EDIT_FILE: u64 = 8 * 1024 * 1024;

/// `FILE_ATTRIBUTE_DIRECTORY`.
const ATTR_DIRECTORY: u32 = 0x10;

fn b64() -> &'static base64::engine::GeneralPurpose {
    &base64::engine::general_purpose::STANDARD
}

/// Reads up to `limit` bytes at `offset`; returns them and the file's size.
fn read_at(path: &str, offset: u64, limit: u32) -> Result<(Vec<u8>, u64), Fault> {
    let mut f = File::open(path).map_err(|e| Fault::io("open", &e))?;
    let meta = f.metadata().map_err(|e| Fault::io("open", &e))?;
    if meta.is_dir() {
        return Err(Fault::bad("the path is a folder"));
    }
    let size = meta.len();
    if offset >= size {
        return Ok((Vec::new(), size));
    }
    f.seek(SeekFrom::Start(offset))
        .map_err(|e| Fault::io("read", &e))?;
    let want = usize::try_from((size - offset).min(u64::from(limit))).unwrap_or(0);
    let mut buf = Vec::with_capacity(want);
    f.take(want as u64)
        .read_to_end(&mut buf)
        .map_err(|e| Fault::io("read", &e))?;
    Ok((buf, size))
}

/// Where to cut `buf` so that it does not end inside a UTF-8 character (`buf.len()` if it does
/// not, or if the cut would leave nothing).
pub fn utf8_cut(buf: &[u8]) -> usize {
    let n = buf.len();
    for back in 1..=n.min(4) {
        let b = buf[n - back];
        if b & 0xC0 == 0x80 {
            continue; // a continuation byte: look further back
        }
        let need = match b {
            0xC0..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF7 => 4,
            _ => 1,
        };
        return if need > back && n - back > 0 {
            n - back
        } else {
            n
        };
    }
    n
}

/// `fs.read`.
pub fn read(path: &str, offset: u64, limit: u32) -> Result<FileText, Fault> {
    let (mut buf, size) = read_at(path, offset, limit)?;
    let end = offset + buf.len() as u64;
    if end < size {
        buf.truncate(utf8_cut(&buf));
    }
    let next = offset.min(size) + buf.len() as u64;
    Ok(FileText {
        content: String::from_utf8_lossy(&buf).into_owned(),
        size,
        next,
        eof: next >= size,
    })
}

fn make_parent(path: &Path) -> Result<(), Fault> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| Fault::io("make the folder", &e))?;
    }
    Ok(())
}

/// `fs.write`: the file's size after.
pub fn write(path: &str, content: &str, append: bool) -> Result<u64, Fault> {
    let p = Path::new(path);
    make_parent(p)?;
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .append(append)
        .truncate(!append)
        .open(p)
        .map_err(|e| Fault::io("open", &e))?;
    f.write_all(content.as_bytes())
        .map_err(|e| Fault::io("write", &e))?;
    f.flush().map_err(|e| Fault::io("write", &e))?;
    let size = f.metadata().map_err(|e| Fault::io("write", &e))?.len();
    Ok(size)
}

/// `fs.edit`: replaces `old` (exact text) by `new`; once and only if it occurs once, or every
/// time with `replace_all`. Returns the replacements made.
pub fn edit(path: &str, old: &str, new: &str, replace_all: bool) -> Result<u32, Fault> {
    let meta = fs::metadata(path).map_err(|e| Fault::io("open", &e))?;
    if meta.is_dir() {
        return Err(Fault::bad("the path is a folder"));
    }
    if meta.len() > MAX_EDIT_FILE {
        return Err(Fault::new(
            GuestErrorCode::TooLarge,
            "the file is too large to edit (8 MiB at most)",
        ));
    }
    let bytes = fs::read(path).map_err(|e| Fault::io("read", &e))?;
    let Ok(text) = String::from_utf8(bytes) else {
        return Err(Fault::bad("the file is not UTF-8 text"));
    };
    let count = text.matches(old).count();
    let crlf = if text.contains("\r\n") && old.contains('\n') && !old.contains("\r\n") {
        " (the file has CRLF line ends)"
    } else {
        ""
    };
    if count == 0 {
        return Err(Fault::new(
            GuestErrorCode::Conflict,
            format!("the text to replace was not found{crlf}"),
        ));
    }
    if count > 1 && !replace_all {
        return Err(Fault::new(
            GuestErrorCode::Conflict,
            format!(
                "the text to replace occurs {count} times; give more surrounding text or set replaceAll"
            ),
        ));
    }
    let out = if replace_all {
        text.replace(old, new)
    } else {
        text.replacen(old, new, 1)
    };
    fs::write(path, out).map_err(|e| Fault::io("write", &e))?;
    Ok(u32::try_from(count).unwrap_or(u32::MAX))
}

/// `*` and `?` wildcards, case-insensitive.
pub fn wildcard(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let n: Vec<char> = name.to_lowercase().chars().collect();
    let (mut pi, mut ni) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ni));
            pi += 1;
        } else if let Some((sp, sn)) = star {
            pi = sp + 1;
            ni = sn + 1;
            star = Some((sp, sn + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

/// `fs.list`: the entries sorted by name (case-insensitive), and whether some were left out.
pub fn list(path: &str, pattern: Option<&str>) -> Result<(Vec<DirEntry>, bool), Fault> {
    if pattern.is_some_and(|p| p.contains(['\\', '/'])) {
        return Err(Fault::bad(
            "pattern is a name pattern (`*.txt`), not a path",
        ));
    }
    let rd = fs::read_dir(path).map_err(|e| Fault::io("list", &e))?;
    let mut entries = Vec::new();
    for e in rd {
        let Ok(e) = e else { continue };
        let name = e.file_name().to_string_lossy().into_owned();
        if pattern.is_some_and(|p| !wildcard(p, &name)) {
            continue;
        }
        let meta = e.metadata().ok();
        let dir = meta.as_ref().is_some_and(|m| {
            use std::os::windows::fs::MetadataExt as _;
            m.file_attributes() & ATTR_DIRECTORY != 0
        });
        entries.push(DirEntry {
            name: cut(name, MAX_LABEL_BYTES),
            dir,
            size: if dir {
                0
            } else {
                meta.as_ref().map_or(0, std::fs::Metadata::len)
            },
            modified_unix: meta
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs()),
        });
    }
    entries.sort_by_cached_key(|e| e.name.to_lowercase());
    let truncated = entries.len() > MAX_LIST_ENTRIES;
    entries.truncate(MAX_LIST_ENTRIES);
    Ok((entries, truncated))
}

/// `p` without trailing separators (`C:\a\link\` → `C:\a\link`), so that a link is looked at
/// itself rather than through. A root (`C:\`, `\\server\share\`) is kept as it is.
pub(crate) fn trim_separators(p: &str) -> &str {
    let t = p.trim_end_matches(['\\', '/']);
    let root = t.is_empty() || (t.len() == 2 && t.as_bytes()[1] == b':') || {
        // `\\server\share` (or `\\?\C:`): nothing after the share.
        let rest = t.strip_prefix(r"\\").or_else(|| t.strip_prefix("//"));
        rest.is_some_and(|r| r.split(['\\', '/']).filter(|s| !s.is_empty()).count() <= 2)
    };
    if root { p } else { t }
}

/// `(is a link, is a folder)` without following a link.
fn kind_of(p: &Path) -> std::io::Result<(bool, bool)> {
    use std::os::windows::fs::MetadataExt as _;
    let m = fs::symlink_metadata(p)?;
    Ok((
        m.file_type().is_symlink(),
        m.file_attributes() & ATTR_DIRECTORY != 0,
    ))
}

fn delete(p: &Path) -> std::io::Result<()> {
    match kind_of(p)? {
        // A link (or junction) to a folder: remove the link, never what it points to.
        (true, true) => fs::remove_dir(p),
        (false, true) => fs::remove_dir_all(p),
        (_, false) => fs::remove_file(p),
    }
}

/// A folder tree has a link to a folder (a junction or a folder symbolic link) somewhere inside.
pub(crate) fn has_dir_link(p: &Path) -> std::io::Result<bool> {
    match kind_of(p)? {
        (true, true) => Ok(true),
        (_, false) => Ok(false),
        (false, true) => {
            for e in fs::read_dir(p)? {
                if has_dir_link(&e?.path())? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
    }
}

/// Copies a file or a folder tree. Links to folders inside the tree are not followed (left out;
/// `fs.op` refuses a link to a folder as the tree itself, and a move to another drive of a tree
/// that holds one).
fn copy_tree(from: &Path, to: &Path) -> std::io::Result<()> {
    match kind_of(from)? {
        (_, false) => fs::copy(from, to).map(|_| ()),
        (true, true) => Ok(()),
        (false, true) => {
            fs::create_dir(to)?;
            for e in fs::read_dir(from)? {
                let e = e?;
                copy_tree(&e.path(), &to.join(e.file_name()))?;
            }
            Ok(())
        }
    }
}

/// `to` is `from` or lies inside it (compared as full paths, case-insensitively; `to` need not
/// exist yet: its nearest existing parent is resolved).
fn inside(from: &Path, to: &Path) -> bool {
    let Ok(from) = fs::canonicalize(from) else {
        return false;
    };
    // The part of `to` that exists, resolved, plus the rest as given.
    let mut base = to;
    let mut rest = Vec::new();
    let resolved = loop {
        if let Ok(c) = fs::canonicalize(base) {
            break c;
        }
        match (base.parent(), base.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_owned());
                base = parent;
            }
            _ => return false,
        }
    };
    let to = rest.iter().rev().fold(resolved, |p, n| p.join(n));
    let lower = |p: &Path| {
        let mut s = p.to_string_lossy().to_lowercase();
        while s.ends_with('\\') {
            s.pop();
        }
        s
    };
    let (f, t) = (lower(&from), lower(&to));
    t == f || t.starts_with(&format!("{f}\\"))
}

/// `ERROR_NOT_SAME_DEVICE`: a move to another drive.
const NOT_SAME_DEVICE: i32 = 17;

/// `fs.op`.
pub fn op(kind: FsOpKind, path: &str, to: Option<&str>) -> Result<(), Fault> {
    let p = Path::new(trim_separators(path));
    match (kind, to) {
        (FsOpKind::Delete, _) => delete(p).map_err(|e| Fault::io("delete", &e)),
        (FsOpKind::Mkdir, _) => fs::create_dir_all(p).map_err(|e| Fault::io("make the folder", &e)),
        (FsOpKind::Move | FsOpKind::Copy, Some(to)) => {
            let t = Path::new(trim_separators(to));
            let (link, dir) = kind_of(p).map_err(|e| Fault::io("open", &e))?;
            if fs::symlink_metadata(t).is_ok() {
                return Err(Fault::new(GuestErrorCode::Exists, "the target exists"));
            }
            if dir && !link && inside(p, t) {
                return Err(Fault::bad("the target is inside the folder"));
            }
            if kind == FsOpKind::Copy && link && dir {
                return Err(Fault::bad(
                    "the path is a link to a folder; copy the folder it points to",
                ));
            }
            make_parent(t)?;
            if kind == FsOpKind::Copy {
                return copy_tree(p, t).map_err(|e| Fault::io("copy", &e));
            }
            match fs::rename(p, t) {
                Ok(()) => Ok(()),
                Err(e) if e.raw_os_error() == Some(NOT_SAME_DEVICE) => {
                    // A copy leaves links out: moving such a tree would lose them.
                    if has_dir_link(p).map_err(|e| Fault::io("move", &e))? {
                        return Err(Fault::bad(
                            "the folder holds a link to a folder (or is one): it cannot be moved to another drive",
                        ));
                    }
                    copy_tree(p, t).map_err(|e| Fault::io("copy", &e))?;
                    delete(p).map_err(|e| Fault::io("delete after the copy", &e))
                }
                Err(e) => Err(Fault::io("move", &e)),
            }
        }
        (FsOpKind::Move | FsOpKind::Copy, None) => Err(Fault::bad("to is needed")),
    }
}

/// `xfer.put`: offset 0 makes the file new; any other must be the file's size. Returns the size.
pub fn put(path: &str, offset: u64, data: &str) -> Result<u64, Fault> {
    let bytes = b64()
        .decode(data)
        .map_err(|_| Fault::bad("data is not Base64"))?;
    let p = Path::new(path);
    let mut f = if offset == 0 {
        make_parent(p)?;
        File::create(p).map_err(|e| Fault::io("open", &e))?
    } else {
        let f = OpenOptions::new()
            .append(true)
            .open(p)
            .map_err(|e| Fault::io("open", &e))?;
        let size = f.metadata().map_err(|e| Fault::io("open", &e))?.len();
        if size != offset {
            return Err(Fault::new(
                GuestErrorCode::Conflict,
                format!("the file has {size} bytes, not {offset}"),
            ));
        }
        f
    };
    f.write_all(&bytes).map_err(|e| Fault::io("write", &e))?;
    f.flush().map_err(|e| Fault::io("write", &e))?;
    Ok(f.metadata().map_err(|e| Fault::io("write", &e))?.len())
}

/// `xfer.get`.
pub fn get(path: &str, offset: u64, limit: u32) -> Result<Chunk, Fault> {
    let (buf, size) = read_at(path, offset, limit)?;
    let end = offset.min(size) + buf.len() as u64;
    Ok(Chunk {
        data: b64().encode(&buf),
        size,
        eof: end >= size,
    })
}
