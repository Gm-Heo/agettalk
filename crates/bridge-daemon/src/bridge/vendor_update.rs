//! SEC-PROF-11 (owner decision 2026-12-10): an approved CLI profile whose executable was moved or
//! replaced **only by its vendor's own updater** (Codex's standalone install switching to a new
//! `releases\<version>` folder, an in-place update) is approved again by itself, so the owner does
//! not have to re-approve after every self-update.
//!
//! The rule is `bridge_rooms::exec_profile::vendor_update_check`: a CLI profile (never a shell),
//! `approved` or needing the PC only for a changed file, the requested path and everything else
//! unchanged, and the new canonical paths in the same install below the owner's home folder.
//! Anything else stays `needs_reapproval` exactly as before.
//!
//! How it runs, without racing the owner's commands: the stored paths are measured again on a
//! blocking thread (the same `measure` as an owner's reapproval, on the checks' own single slot
//! so the owner's measurement slots stay free), then the change goes through
//! [`Ops::exec_change`] like any owner change: admission, the emergency lock (refused while it
//! is on), `Rooms::changes`, a second plan that checks the rule again against the profile as it
//! is then, one store commit with its audit entry (`execProfileApproved`,
//! `change=auto_reapprove reason=vendor_update`), then memory. One check per profile at a time
//! ([`Ops::vendor_checks`]). Approved and measured the same: nothing is written.
//!
//! Running sessions of the profile go on (owner decision 2026-12-27): they were started from
//! the old file while it was approved, and the approval changes nothing they hold (their MCP
//! tokens are bound to the lane session, not to the digest). Only a start still in progress
//! fails at its next check of the digest (`profile.changed`; started again, it runs the new
//! file). Every other change of a profile still ends its sessions.
//!
//! A check that changed nothing (refused, the same file) remembers what it looked at
//! ([`Seen`]); while that stays the same the profile is not measured again ([`Look::Cheap`]).
//!
//! When: at the Bridge's start and when the PC lists the profiles or reads an agent's MCP state
//! (on its own task, never awaited by the answer; [`Look::Cheap`]: measured only if the
//! requested path now resolves elsewhere or the size changed); right before a phone starts an
//! agent's lane (on its own task, waited for at most 10 seconds, [`Look::Cheap`], so the start
//! runs the new file at once); when a start's identity check found a difference, **before** the
//! profile is marked ([`Look::Full`]: approved, nothing is marked and no session ends; a file
//! that can't be read now is looked at again a few times; otherwise marked as before); and right
//! after an identity check marked a profile ([`Look::Full`]).

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bridge_os::exe_identity::HeldDir;
use bridge_rooms::exec_profile::{
    ExecClass, ExecProfileSpec, ExecProfileState, VENDOR_UPDATE_REASONS, vendor_update_check,
};

use super::Ops;
use crate::rooms::ChangeError;
use crate::rooms::exec::{ExecChange, ExecDone, ExecRequest, MEASURE_LIMIT, measure};

/// How much a check reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Look {
    /// An `approved` profile is measured only when its requested path resolves to another path
    /// or its file has another size now (metadata only, nothing hashed otherwise).
    Cheap,
    /// Measured, whatever an earlier check remembered ([`Seen`]): an identity check just found
    /// a difference.
    Full,
}

/// What a check found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Vendor {
    /// Approved again now (a vendor update).
    Approved,
    /// Approved, and its files measure as approved now ([`Look::Full`] only): nothing to do.
    Current,
    /// Another check of the profile runs now.
    Busy,
    /// A file could not be read or measured in time now (an updater still writing it, a lock):
    /// nothing changed, nothing remembered; looking again later may approve it.
    Unreadable,
    /// Anything else: not a vendor update, nothing to approve, or not now (the lock, no slot,
    /// a store error); nothing changed.
    No,
}

/// Takes the profile out of [`Ops::vendor_checks`] when its check ends, however it ends.
struct InFlight<'a> {
    ops: &'a Ops,
    id: String,
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        let mut set = match self.ops.vendor_checks.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        set.remove(&self.id);
    }
}

/// What a check that changed nothing looked at (refused, the same file, nothing to measure): the
/// stored digest and state, and per file (the requested path, each entry file) where it resolves
/// now, its size and modification time. The same again: not measured again
/// ([`Ops::vendor_seen`]).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Seen {
    digest: [u8; 32],
    state: ExecProfileState,
    files: Vec<Option<(std::path::PathBuf, u64, Option<std::time::SystemTime>)>>,
}

impl Seen {
    /// Metadata only (blocking).
    fn now(digest: [u8; 32], spec: &ExecProfileSpec, state: &ExecProfileState) -> Self {
        let file = |p: &str| {
            let at = std::fs::canonicalize(p).ok()?;
            let m = std::fs::metadata(&at).ok()?;
            Some((at, m.len(), m.modified().ok()))
        };
        let files = std::iter::once(spec.requested_path.as_str())
            .chain(spec.entry_files.iter().map(|e| e.path.as_str()))
            .map(file)
            .collect();
        Self {
            digest,
            state: state.clone(),
            files,
        }
    }
}

/// What the blocking part of a check found.
enum Checked {
    /// Measured: the change, the canonical home folder, what was looked at.
    Measured(ExecChange, String, Seen),
    /// Nothing to approve; what was looked at, to remember (`None`: already remembered).
    Unchanged(Option<Seen>),
    /// A file could not be read now (`FileUnreadable`): nothing remembered.
    Unreadable,
}

/// The same path, as the platform spells canonical paths (Windows: without `\\?\`, any case).
fn same_path(a: &str, b: &str) -> bool {
    if cfg!(windows) {
        let strip = |s: &str| s.strip_prefix(r"\\?\").unwrap_or(s).to_owned();
        strip(a).eq_ignore_ascii_case(&strip(b))
    } else {
        a == b
    }
}

/// Whether the requested path now resolves to another file than the approved one: another path
/// or size. Metadata only; a path that can't be resolved says no (a start fails closed on it).
fn looks_changed(spec: &ExecProfileSpec) -> bool {
    let Ok(now) = std::fs::canonicalize(&spec.requested_path) else {
        return false;
    };
    let moved = now
        .to_str()
        .is_none_or(|n| !same_path(n, &spec.canonical_path));
    moved || std::fs::metadata(&now).is_ok_and(|m| m.len() != spec.file_size)
}

/// Whether a profile in `state` can be one a vendor update explains at all (before anything is
/// read).
fn eligible(spec: &ExecProfileSpec, state: &ExecProfileState) -> bool {
    spec.class == ExecClass::Cli
        && match state {
            ExecProfileState::Approved => true,
            ExecProfileState::NeedsReapproval(r) => {
                r.iter().all(|x| VENDOR_UPDATE_REASONS.contains(x))
            }
            ExecProfileState::Disabled => false,
        }
}

impl Ops {
    /// Every CLI profile, [`Look::Cheap`], on its own task (start, the PC's lists).
    pub(super) fn vendor_sweep(self: &Arc<Self>) {
        let ops = self.clone();
        self.runtime.spawn(async move {
            for id in ops.rooms.exec_cli_ids() {
                ops.vendor_update(&id, Look::Cheap).await;
            }
        });
    }

    /// [`Self::vendor_update`] on its own task.
    pub(super) fn vendor_update_later(self: &Arc<Self>, id: String, look: Look) {
        let ops = self.clone();
        self.runtime.spawn(async move {
            ops.vendor_update(&id, look).await;
        });
    }

    /// The check of one profile (see the module docs), on the triggers that do not wait.
    /// Returns whether it was approved again.
    pub(super) async fn vendor_update(self: &Arc<Self>, id: &str, look: Look) -> bool {
        self.vendor_check(id, look, false).await == Vendor::Approved
    }

    /// The check of one profile for a trigger that waits for its outcome (a phone's start, a
    /// start's identity mismatch): waits for the checks' slot, and for another check of the
    /// same profile to end before it looks itself (each at most [`MEASURE_LIMIT`]). Never
    /// [`Vendor::Busy`] unless that wait ran out.
    pub(super) async fn vendor_update_settled(self: &Arc<Self>, id: &str, look: Look) -> Vendor {
        let until = tokio::time::Instant::now() + MEASURE_LIMIT;
        loop {
            match self.vendor_check(id, look, true).await {
                Vendor::Busy if tokio::time::Instant::now() < until => {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
                v => return v,
            }
        }
    }

    /// The check itself. `wait`: the checks' slot is waited for (else taken only if free).
    async fn vendor_check(self: &Arc<Self>, id: &str, look: Look, wait: bool) -> Vendor {
        let Some((spec, state)) = self.rooms.exec_spec_state(id) else {
            return Vendor::No;
        };
        if !eligible(&spec, &state) {
            return Vendor::No;
        }
        // A session of the profile may run: the approval leaves it running (module docs).
        let Some(home) = self.vendor_home() else {
            return Vendor::No;
        };
        let Some(digest) = self.rooms.exec_digest(id) else {
            return Vendor::No;
        };
        {
            let mut set = match self.vendor_checks.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            if !set.insert(id.to_owned()) {
                return Vendor::Busy;
            }
        }
        let _in_flight = InFlight {
            ops: self,
            id: id.to_owned(),
        };
        // The checks' own slot (the owner's measurements keep theirs); taken: next time, or
        // waited for.
        let slots = self.vendor_measure_slots.clone();
        let slot = if wait {
            match tokio::time::timeout(MEASURE_LIMIT, slots.acquire_owned()).await {
                Ok(Ok(slot)) => slot,
                _ => return Vendor::No,
            }
        } else {
            match slots.try_acquire_owned() {
                Ok(slot) => slot,
                Err(_) => return Vendor::No,
            }
        };
        let approved = state == ExecProfileState::Approved;
        let cheap = look == Look::Cheap && approved;
        let full = look == Look::Full;
        let cancel = Arc::new(AtomicBool::new(false));
        let (stored, request_id, give_up) = (spec.clone(), id.to_owned(), cancel.clone());
        let before = state.clone();
        let ops = self.clone();
        let task = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let seen = Seen::now(digest, &stored, &before);
            if !full && ops.vendor_seen_get(&request_id).as_ref() == Some(&seen) {
                return Checked::Unchanged(None);
            }
            if cheap && !looks_changed(&stored) {
                return Checked::Unchanged(Some(seen));
            }
            // The home folder in the canonical form of the measured paths.
            let Some(home) = HeldDir::open(Path::new(&home))
                .ok()
                .and_then(|h| h.canonical_path().to_str().map(str::to_owned))
            else {
                return Checked::Unchanged(Some(seen));
            };
            // Approved outside the home folder (or anything else the rule refuses for the
            // profile as it is): never a vendor update, so nothing is hashed.
            if vendor_update_check(&stored, &before, &stored, &home).is_err() {
                return Checked::Unchanged(Some(seen));
            }
            let request = ExecRequest::Reapprove {
                id: request_id,
                confirm: None,
            };
            match measure(request, Some(stored), &give_up) {
                Ok(change) => Checked::Measured(change, home, seen),
                // Being written (an updater mid-way) or locked: not remembered, looked at again.
                Err(ChangeError::FileUnreadable) => Checked::Unreadable,
                Err(_) => Checked::Unchanged(Some(seen)),
            }
        });
        let (change, home, seen) = match tokio::time::timeout(MEASURE_LIMIT, task).await {
            Ok(Ok(Checked::Measured(change, home, seen))) => (change, home, seen),
            Ok(Ok(Checked::Unchanged(seen))) => {
                if let Some(seen) = seen {
                    self.vendor_seen_set(id, seen);
                }
                return Vendor::No;
            }
            Ok(Ok(Checked::Unreadable)) => return Vendor::Unreadable,
            Ok(Err(_)) => return Vendor::No,
            Err(_) => {
                cancel.store(true, Ordering::Relaxed);
                return Vendor::Unreadable;
            }
        };
        // Nothing changed: nothing to approve.
        if approved && change.measured() == Some(&spec) {
            self.vendor_seen_set(id, seen);
            return if full { Vendor::Current } else { Vendor::No };
        }
        let Some(change) = change.into_vendor_update(home) else {
            return Vendor::No;
        };
        match self.exec_change(change).await {
            Ok(ExecDone::Changed { .. }) => {
                tracing::info!(profile = %id, change = "auto_reapprove", reason = "vendor_update", "an execution profile was approved again after its vendor's own update");
                Vendor::Approved
            }
            Ok(ExecDone::Review(_)) => Vendor::No,
            // The rule refused it, or nothing to approve: the same again is not measured again.
            Err(e @ (ChangeError::InvalidProfile | ChangeError::AlreadyExists)) => {
                let current = matches!(e, ChangeError::AlreadyExists);
                if !current {
                    tracing::info!(profile = %id, "an execution profile's files changed, but not only by its vendor's update; it needs the PC's approval");
                }
                self.vendor_seen_set(id, seen);
                // Approved meanwhile as it measures now (another change in between).
                if current && full {
                    Vendor::Current
                } else {
                    Vendor::No
                }
            }
            // The lock, a shutdown, a store error: next time.
            Err(e) => {
                tracing::debug!(profile = %id, error = %e, "the approval after a vendor's update waits");
                Vendor::No
            }
        }
    }

    /// The owner's home folder (`USERPROFILE`/`HOME`; a test's own one when it set one).
    fn vendor_home(&self) -> Option<std::path::PathBuf> {
        #[cfg(test)]
        if let Some(h) = self
            .vendor_home
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
        {
            return Some(h);
        }
        crate::admin::mcp_reg::default_home()
    }

    fn vendor_seen_get(&self, id: &str) -> Option<Seen> {
        let map = match self.vendor_seen.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        map.get(id).cloned()
    }

    fn vendor_seen_set(&self, id: &str, seen: Seen) {
        let mut map = match self.vendor_seen.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        map.insert(id.to_owned(), seen);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bridge_rooms::exec_profile::{
        ApprovalPolicy, Converter, ExecAccess, FileId, PtySize, Readiness, ReapprovalReason,
    };

    fn spec() -> ExecProfileSpec {
        ExecProfileSpec {
            name: "Codex".into(),
            class: ExecClass::Cli,
            requested_path: r"D:\t\codex.exe".into(),
            canonical_path: r"D:\t\codex.exe".into(),
            file_sha256: [1; 32],
            file_size: 10,
            file_id: FileId::Windows {
                volume_serial: 1,
                file_id: [2; 16],
            },
            entry_files: vec![],
            args: vec![],
            resume_args: None,
            cwd_choices: vec![],
            env_set: vec![],
            env_pass: vec![],
            access: ExecAccess::Workdir,
            converter: Converter::Universal,
            approval: ApprovalPolicy::default(),
            readiness: Readiness::FirstOutput,
            pty_default: PtySize::default(),
        }
    }

    #[test]
    fn only_cli_profiles_with_a_file_reason_are_looked_at() {
        let mut spec = spec();
        let needs = |r: ReapprovalReason| ExecProfileState::NeedsReapproval(vec![r]);
        assert!(eligible(&spec, &ExecProfileState::Approved));
        assert!(eligible(&spec, &needs(ReapprovalReason::CanonicalPathChanged)));
        assert!(!eligible(&spec, &needs(ReapprovalReason::SetIdBit)));
        assert!(!eligible(&spec, &needs(ReapprovalReason::StoredDigestMismatch)));
        assert!(!eligible(&spec, &ExecProfileState::Disabled));
        spec.class = ExecClass::Shell;
        assert!(!eligible(&spec, &ExecProfileState::Approved));
    }

    #[test]
    fn paths_compare_in_the_platform_spelling() {
        if cfg!(windows) {
            assert!(same_path(r"\\?\C:\Users\me\a.exe", r"C:\users\ME\a.exe"));
            assert!(!same_path(r"\\?\C:\Users\me\a.exe", r"\\?\C:\Users\me\b.exe"));
        } else {
            assert!(same_path("/a/b", "/a/b"));
            assert!(!same_path("/a/b", "/a/B"));
        }
        // A path that does not resolve is not "changed" (nothing to approve).
        let mut spec = spec();
        spec.requested_path = r"Z:\no\such\file.exe".into();
        assert!(!looks_changed(&spec));
    }

    /// A check that changed nothing is not repeated while the digest, the state and the file
    /// (where it resolves, its size, its time) stay; any of them changing checks again.
    #[test]
    fn vendor_seen_changes_with_the_file_the_digest_and_the_state() {
        let root = bridge_storage::test_support::TestRoot::new();
        let file = root.join("codex.exe");
        std::fs::write(&file, b"one").unwrap();
        let mut spec = spec();
        spec.requested_path = file.to_str().unwrap().to_owned();
        let approved = ExecProfileState::Approved;
        let first = Seen::now([1; 32], &spec, &approved);
        assert!(first.files[0].is_some());
        assert_eq!(Seen::now([1; 32], &spec, &approved), first);
        assert_ne!(Seen::now([2; 32], &spec, &approved), first);
        let needs = ExecProfileState::NeedsReapproval(vec![ReapprovalReason::FileHashMismatch]);
        assert_ne!(Seen::now([1; 32], &spec, &needs), first);
        std::fs::write(&file, b"longer").unwrap();
        assert_ne!(Seen::now([1; 32], &spec, &approved), first);
        // Gone: seen as gone, which differs too.
        std::fs::remove_file(&file).unwrap();
        let gone = Seen::now([1; 32], &spec, &approved);
        assert_eq!(gone.files, vec![None]);
    }
}
