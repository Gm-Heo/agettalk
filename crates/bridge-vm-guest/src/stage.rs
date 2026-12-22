//! Self-update: `stage.write` collects the next version next to the program
//! (`<exe>.stage`), `stage.apply` checks its SHA-256 and swaps it in (the running exe is renamed
//! to `<exe>.old`, which the new version deletes once it serves; [`Stage::roll_back`] undoes the
//! swap when the new version cannot be started). The restart itself is `crate::win::restart`.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use bridge_vm::guest_proto::GuestErrorCode;
use sha2::{Digest, Sha256};

use crate::sys::Fault;

/// The largest staged program.
pub const MAX_STAGE: u64 = 64 * 1024 * 1024;

pub struct Stage {
    exe: PathBuf,
}

fn with_suffix(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

fn sha256_file(p: &Path) -> std::io::Result<String> {
    use std::io::Read as _;
    let mut f = File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

impl Stage {
    /// For the program at `exe`.
    pub fn for_exe(exe: &Path) -> Self {
        Stage {
            exe: exe.to_path_buf(),
        }
    }

    pub fn staged(&self) -> PathBuf {
        with_suffix(&self.exe, ".stage")
    }

    pub fn old(&self) -> PathBuf {
        with_suffix(&self.exe, ".old")
    }

    /// Where a new version that could not be started is put aside (`<exe>.bad`).
    pub fn bad(&self) -> PathBuf {
        with_suffix(&self.exe, ".bad")
    }

    /// Deletes the previous version left by an update, and a version put aside by
    /// [`Stage::roll_back`] (best effort).
    pub fn remove_old(&self) {
        let _ = fs::remove_file(self.old());
        let _ = fs::remove_file(self.bad());
    }

    /// Undoes [`Stage::apply`] when the new version could not be started: the new program goes
    /// to `<exe>.bad` and the previous one (`<exe>.old`) back to `<exe>`.
    pub fn roll_back(&self) -> Result<(), Fault> {
        let old = self.old();
        if !old.exists() {
            return Err(Fault::failed("no previous version to go back to"));
        }
        let bad = self.bad();
        // A `.bad` from an earlier rollback may be a running image: then it stays.
        let _ = fs::remove_file(&bad);
        fs::rename(&self.exe, &bad).map_err(|e| Fault::io("move the new program aside", &e))?;
        if let Err(e) = fs::rename(&old, &self.exe) {
            let _ = fs::rename(&bad, &self.exe);
            return Err(Fault::io("put the previous program back", &e));
        }
        Ok(())
    }

    /// The program's own SHA-256 (lowercase hex).
    pub fn exe_sha256(&self) -> Result<String, Fault> {
        sha256_file(&self.exe).map_err(|e| Fault::io("read the program", &e))
    }

    /// `stage.write`: offset 0 starts the staged file again; any other must be its size.
    pub fn write(&self, offset: u64, data: &str) -> Result<u64, Fault> {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(data)
            .map_err(|_| Fault::bad("data is not Base64"))?;
        let path = self.staged();
        let mut f = if offset == 0 {
            File::create(&path).map_err(|e| Fault::io("stage", &e))?
        } else {
            let f = OpenOptions::new()
                .append(true)
                .open(&path)
                .map_err(|e| Fault::io("stage", &e))?;
            let size = f.metadata().map_err(|e| Fault::io("stage", &e))?.len();
            if size != offset {
                return Err(Fault::new(
                    GuestErrorCode::Conflict,
                    format!("the staged file has {size} bytes, not {offset}"),
                ));
            }
            f
        };
        if offset + bytes.len() as u64 > MAX_STAGE {
            return Err(Fault::new(
                GuestErrorCode::TooLarge,
                "the staged program is too large",
            ));
        }
        f.write_all(&bytes).map_err(|e| Fault::io("stage", &e))?;
        f.flush().map_err(|e| Fault::io("stage", &e))?;
        Ok(f.metadata().map_err(|e| Fault::io("stage", &e))?.len())
    }

    /// `stage.apply`: the staged file must be a program (`MZ`) whose SHA-256 is `sha256`; it then
    /// takes the program's place. On a failure the program is left as it was.
    pub fn apply(&self, sha256: &str) -> Result<(), Fault> {
        let staged = self.staged();
        let mut head = [0u8; 2];
        File::open(&staged)
            .and_then(|mut f| {
                use std::io::Read as _;
                f.read(&mut head)
            })
            .map_err(|e| Fault::io("read the staged program", &e))?;
        if &head != b"MZ" {
            return Err(Fault::new(
                GuestErrorCode::Conflict,
                "the staged file is not a program",
            ));
        }
        let got = sha256_file(&staged).map_err(|e| Fault::io("read the staged program", &e))?;
        if got != sha256 {
            return Err(Fault::new(
                GuestErrorCode::Conflict,
                "the staged file's SHA-256 differs",
            ));
        }
        // On disk before it replaces the program (a crash or power loss must not leave a
        // half-written program in its place).
        OpenOptions::new()
            .write(true)
            .open(&staged)
            .and_then(|f| f.sync_all())
            .map_err(|e| Fault::io("flush the staged program", &e))?;
        let old = self.old();
        match fs::remove_file(&old) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Fault::io("remove the previous version", &e)),
        }
        // A running program may be renamed (not overwritten).
        fs::rename(&self.exe, &old).map_err(|e| Fault::io("move the program aside", &e))?;
        if let Err(e) = fs::rename(&staged, &self.exe) {
            let _ = fs::rename(&old, &self.exe);
            return Err(Fault::io("put the new program in place", &e));
        }
        Ok(())
    }
}
