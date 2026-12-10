//! The AI talk group's PC settings (G5, docs/design/ai-talk-group.md §1.2-§1.5): the root
//! folder, the agents' custom icons, and the notification that the root changed.
//!
//! # For the lanes (G7)
//! - [`AiRootChanged`] is sent on [`BridgeHandle::ai_root_events`] once a **new** root (another
//!   folder, or the same one with another identity) is on disk. Every running lane must end.
//! - [`AiRootHook`], registered once with [`BridgeHandle::set_ai_root_hook`], is asked how many
//!   lanes run (shown in the owner's review) and is called with the new revision right after the
//!   save, before the answer; what it returns is the `lanesEnded` of the answer. Without a hook
//!   both are 0 (nothing runs lanes yet).
//!
//! **Never logged, audited or sent back:** the path of an icon file. The root's path is only
//! answered to the PC owner (`aiSettingsGet`, the review); its audit entry has the revision only.

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use bridge_os::chat_root::{self, RootContext, RootError, RootWarning, SavedRoot};
use bridge_os::exe_identity::FileId;
use bridge_security::rng::sha256;
use bridge_storage::StoreError;
use bridge_storage::ai_group::{AiSettings, IconError, MAX_ICON_BYTES};
use bridge_storage::exec_profiles::FileIdRecord;
use time::OffsetDateTime;

use super::pc_admin::admitted;
use super::{BridgeHandle, Ops};
use crate::rooms::ChangeError;
use crate::saves::Work;

/// The root changed: its new revision. Every running lane must end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AiRootChanged {
    pub revision: u64,
}

/// What the AI lanes (G7) do for the root folder's settings. Called with no mutex of the
/// Bridge held; must not block for long.
pub trait AiRootHook: Send + Sync {
    /// How many lanes run now.
    fn running_lanes(&self) -> usize;
    /// The root changed (on disk now): end every running lane. Returns how many it ended.
    fn root_changed(&self, change: AiRootChanged) -> usize;
}

/// The AI group's part of `Ops`.
pub(super) struct AiAdmin {
    events: tokio::sync::broadcast::Sender<AiRootChanged>,
    hook: OnceLock<Arc<dyn AiRootHook>>,
    /// One root change at a time (held across its write).
    root_writes: tokio::sync::Mutex<()>,
    /// Every change that stores, references or collects a custom icon holds this across all of
    /// its steps (`admin::ai`), so the clean-up never removes an icon that was just stored and
    /// is about to be referenced.
    icons: Arc<tokio::sync::Mutex<()>>,
}

impl AiAdmin {
    pub(super) fn new() -> Self {
        Self {
            events: tokio::sync::broadcast::channel(16).0,
            hook: OnceLock::new(),
            root_writes: tokio::sync::Mutex::new(()),
            icons: Arc::new(tokio::sync::Mutex::new(())),
        }
    }
}

impl std::fmt::Debug for AiAdmin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AiAdmin")
            .field("hook", &self.hook.get().is_some())
            .finish_non_exhaustive()
    }
}

/// The word for a new root (shown and compared).
pub(crate) const AI_ROOT_WORD: &str = bridge_admin::proto::AI_ROOT_WORD;

/// What `aiSettingsSet` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AiRootOutcome {
    /// The folder can't be the root. Nothing saved.
    Refused(&'static str, Option<&'static str>),
    /// Nothing saved: the owner must confirm this.
    Review {
        canonical: String,
        warnings: Vec<RootWarning>,
        running_lanes: usize,
        word: &'static str,
        review: [u8; 32],
    },
    Saved {
        revision: u64,
        root_changed: bool,
        lanes_ended: usize,
        behind: bool,
    },
}

/// Why an icon file is refused. The path is never in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IconFileError {
    /// Not an absolute path.
    NotAbsolute,
    /// The path string is refused before anything is opened: UNC or network, a device
    /// namespace or device name, a `:` after the drive (`chat_root` string rules).
    Refused,
    /// Can't be opened or read.
    Unreadable,
    /// A symbolic link or reparse point.
    Link,
    /// Not a regular file (a device, a folder, a pipe).
    NotFile,
    /// Over [`MAX_ICON_BYTES`].
    TooLarge,
}

impl IconFileError {
    pub(crate) fn change_error(self) -> ChangeError {
        ChangeError::FileUnreadable
    }
}

/// A PNG check refusal as a change error: too large is the file's problem (`fileUnreadable`),
/// the rest is the image's (`invalidProfile`).
pub(crate) fn icon_error(e: IconError) -> ChangeError {
    match e {
        IconError::TooLarge => ChangeError::FileUnreadable,
        IconError::NotPng | IconError::NoHeader | IconError::NotSquare | IconError::BadSize => {
            ChangeError::InvalidProfile
        }
    }
}

/// Read an icon file once (`chat_root::read_owner_file`): an absolute path that passes the
/// root's string rules (no UNC, device namespace or name, no `:` after the drive), not a link
/// or reparse point, a regular file of at most [`MAX_ICON_BYTES`] (one byte more is read to
/// tell). Unix: `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`. The handle that is read must have the
/// file ID that was looked at (both platforms), not only the path.
pub(crate) fn read_icon_file(path: &Path) -> Result<Vec<u8>, IconFileError> {
    use chat_root::OwnerFileError as E;
    let Some(s) = path.to_str() else {
        return Err(IconFileError::Unreadable);
    };
    chat_root::read_owner_file(s, MAX_ICON_BYTES).map_err(|e| match e {
        E::NotAbsolute => IconFileError::NotAbsolute,
        E::Refused(_) => IconFileError::Refused,
        E::Unreadable => IconFileError::Unreadable,
        // Replaced between the look and the open: treated as a link.
        E::Link | E::Changed => IconFileError::Link,
        E::NotFile => IconFileError::NotFile,
        E::TooLarge => IconFileError::TooLarge,
    })
}

/// The places a root must keep away from: this Bridge's data folder, its install folder, the
/// user's home folder, and the system folders (`RootContext::of_process`). **For G7:** the
/// lanes pass the same context to `chat_root::list_projects` / `resolve_project`.
pub(crate) fn root_context(data_dir: Option<PathBuf>) -> Result<RootContext, ChangeError> {
    let data_dir = data_dir.ok_or(ChangeError::Internal)?;
    RootContext::of_process(data_dir).map_err(|_| ChangeError::Internal)
}

pub(crate) fn file_id_record(id: FileId) -> FileIdRecord {
    match id {
        FileId::Windows {
            volume_serial,
            file_id,
        } => FileIdRecord::Windows {
            volume_serial,
            file_id,
        },
        FileId::Unix { dev, ino } => FileIdRecord::Unix { dev, ino },
    }
}

fn file_id_of(r: &FileIdRecord) -> FileId {
    match *r {
        FileIdRecord::Windows {
            volume_serial,
            file_id,
        } => FileId::Windows {
            volume_serial,
            file_id,
        },
        FileIdRecord::Unix { dev, ino } => FileId::Unix { dev, ino },
    }
}

fn push_lp(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&u32::try_from(b.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(b);
}

/// What the owner confirms for a new root: the canonical folder and its identity, the revision
/// it replaces, the warnings and the word. Made again for the confirmed request.
pub(crate) fn root_review_digest(
    canonical: &str,
    file_id: &FileIdRecord,
    expected_revision: u64,
    warnings: &[RootWarning],
    word: &str,
) -> [u8; 32] {
    let mut out = Vec::with_capacity(256);
    push_lp(&mut out, b"agettalk-ai-root-review-v1");
    push_lp(&mut out, canonical.as_bytes());
    match file_id {
        FileIdRecord::Windows {
            volume_serial,
            file_id,
        } => {
            push_lp(&mut out, b"windows");
            push_lp(&mut out, &volume_serial.to_be_bytes());
            push_lp(&mut out, file_id);
        }
        FileIdRecord::Unix { dev, ino } => {
            push_lp(&mut out, b"unix");
            push_lp(&mut out, &dev.to_be_bytes());
            push_lp(&mut out, &ino.to_be_bytes());
        }
    }
    push_lp(&mut out, &expected_revision.to_be_bytes());
    for w in warnings {
        push_lp(&mut out, w.as_str().as_bytes());
    }
    push_lp(&mut out, word.as_bytes());
    sha256(&out)
}

/// The audit detail of a refused root: its stable code, the forbidden reason, the revision.
/// Never the path.
pub(crate) fn refused_detail(
    code: &str,
    forbidden: Option<&str>,
    expected_revision: u64,
) -> String {
    match forbidden {
        Some(f) => {
            format!("change=aiRoot refused={code} forbidden={f} expectedRevision={expected_revision}")
        }
        None => format!("change=aiRoot refused={code} expectedRevision={expected_revision}"),
    }
}

/// `RootError` as the wire's refusal: its stable code, and the reason of a forbidden folder.
pub(crate) fn root_refusal(e: &RootError) -> (&'static str, Option<&'static str>) {
    let forbidden = match e {
        RootError::Forbidden(r) => Some(r.as_str()),
        _ => None,
    };
    (e.code(), forbidden)
}

fn read_err<T>(r: Result<T, super::ReadError>) -> Result<T, ChangeError> {
    r.map_err(|e| match e {
        super::ReadError::ShuttingDown => ChangeError::ShuttingDown,
        super::ReadError::Busy => ChangeError::Busy,
        super::ReadError::Store(_) => ChangeError::Internal,
    })
}

impl Ops {
    fn running_lanes(&self) -> usize {
        self.ai.hook.get().map_or(0, |h| h.running_lanes())
    }

    async fn ai_settings_now(self: &Arc<Self>) -> Result<Option<AiSettings>, ChangeError> {
        let store = self.store.clone();
        read_err(self.read(async move { store.ai_settings().await }).await)
    }

    /// `aiSettingsSet`: check the folder, then review or save. See the module docs.
    async fn ai_root_set(
        self: Arc<Self>,
        path: String,
        expected_revision: u64,
        confirm: Option<crate::rooms::exec::ExecConfirm>,
    ) -> Result<AiRootOutcome, ChangeError> {
        let ctx = root_context(self.state.config.data_dir.clone())?;
        // The file system is looked at on a blocking thread; the path is never logged.
        let checked = tokio::task::spawn_blocking(move || chat_root::validate_root(&path, &ctx))
            .await
            .map_err(|_| ChangeError::Internal)?;
        let root = match checked {
            Ok(root) => root,
            Err(e) => {
                let (code, forbidden) = root_refusal(&e);
                self.audit_root_attempt(refused_detail(code, forbidden, expected_revision))
                    .await;
                return Ok(AiRootOutcome::Refused(code, forbidden));
            }
        };
        let canonical = root
            .canonical
            .to_str()
            .ok_or(ChangeError::InvalidSetting)?
            .to_owned();
        let file_id = file_id_record(root.file_id);
        let current = self.ai_settings_now().await?;
        if current.as_ref().map_or(0, |s| s.revision) != expected_revision {
            return Err(ChangeError::NotFound);
        }
        let word = AI_ROOT_WORD;
        let review = root_review_digest(
            &canonical,
            &file_id,
            expected_revision,
            &root.warnings,
            word,
        );
        if !confirm
            .as_ref()
            .is_some_and(|c| c.word == word && c.review == review)
        {
            return Ok(AiRootOutcome::Review {
                canonical,
                warnings: root.warnings,
                running_lanes: self.running_lanes(),
                word,
                review,
            });
        }
        // A new root is new access for the lanes: refused during the emergency lock.
        if self.state.is_emergency_locked() {
            self.audit_root_attempt(format!(
                "change=aiRoot refused=locked expectedRevision={expected_revision}"
            ))
            .await;
            return Err(ChangeError::Locked);
        }
        let permit = admitted(&self, Work::Config)?;
        let ops = self.clone();
        super::detached(&self.runtime, async move {
            let _permit = permit;
            let _order = ops.ai.root_writes.lock().await;
            // The revision only: the path holds the user name.
            let note = bridge_storage::AuditNote {
                at: OffsetDateTime::now_utc(),
                event: bridge_storage::AuditEvent::AiSettingsChanged,
                device_id: None,
                detail: Some(format!("change=aiRoot expectedRevision={expected_revision}")),
            };
            let call = ops
                .store
                .set_ai_settings(expected_revision, canonical, file_id, note);
            let (revision, root_changed, behind) = match ops.write(call).await {
                Ok(change) => (change.current.revision, change.root_changed, false),
                Err(StoreError::AnchorBehind(_)) => {
                    // Saved; what changed is read back. Lanes end in any case (fail closed).
                    let now = ops.ai_settings_now().await.ok().flatten();
                    (now.map_or(expected_revision + 1, |s| s.revision), true, true)
                }
                Err(StoreError::Refused("the AI settings have changed")) => {
                    return Err(ChangeError::NotFound);
                }
                Err(StoreError::Refused(_)) => return Err(ChangeError::InvalidSetting),
                Err(e) if e.nothing_written() => return Err(ChangeError::NotSaved(e.to_string())),
                Err(e) => {
                    tracing::error!(error = %e, "it is unknown whether the AI root was saved; every lane ends");
                    let change = AiRootChanged {
                        revision: expected_revision + 1,
                    };
                    let _ = ops.ai.events.send(change);
                    if let Some(h) = ops.ai.hook.get() {
                        h.root_changed(change);
                    }
                    return Err(ChangeError::SaveUnknown(e.to_string()));
                }
            };
            let mut lanes_ended = 0;
            if root_changed {
                let change = AiRootChanged { revision };
                // Nobody listening is not an error.
                let _ = ops.ai.events.send(change);
                if let Some(h) = ops.ai.hook.get() {
                    lanes_ended = h.root_changed(change);
                }
            }
            Ok(AiRootOutcome::Saved {
                revision,
                root_changed,
                lanes_ended,
                behind,
            })
        })
        .await
    }

    /// A refused attempt to set the root, in the audit log: the stable detail only (codes and
    /// the revision, never the path, which holds the user name). Best effort: a refusal is
    /// answered whether or not its entry could be written.
    async fn audit_root_attempt(self: &Arc<Self>, detail: String) {
        let Ok(permit) = admitted(self, Work::Config) else {
            return;
        };
        let ops = self.clone();
        super::detached(&self.runtime, async move {
            let _permit = permit;
            let note = bridge_storage::AuditNote {
                at: OffsetDateTime::now_utc(),
                event: bridge_storage::AuditEvent::AiSettingsChanged,
                device_id: None,
                detail: Some(detail),
            };
            if let Err(e) = ops.write(ops.store.record_audit(note)).await {
                tracing::warn!(error = %e, "a refused AI root attempt was not audited");
            }
        })
        .await;
    }

    /// Store a custom icon's bytes (checked again by the store) and return its `custom:` ref.
    /// Refused during the emergency lock (a new icon is a configuration change).
    async fn ai_icon_put(self: Arc<Self>, png: Vec<u8>) -> Result<String, ChangeError> {
        if self.state.is_emergency_locked() {
            return Err(ChangeError::Locked);
        }
        bridge_storage::ai_group::check_icon_png(&png).map_err(icon_error)?;
        let permit = admitted(&self, Work::Config)?;
        let ops = self.clone();
        super::detached(&self.runtime, async move {
            let _permit = permit;
            match ops.write(ops.store.put_agent_icon(png)).await {
                Ok(id) => Ok(format!("{}{id}", bridge_storage::ai_group::ICON_CUSTOM)),
                Err(StoreError::Refused("too many agent icons")) => Err(ChangeError::TooMany),
                Err(StoreError::Refused(_)) => Err(ChangeError::InvalidProfile),
                Err(e) if e.nothing_written() => Err(ChangeError::NotSaved(e.to_string())),
                // An icon nobody uses yet: the next clean-up removes it.
                Err(e) => Err(ChangeError::SaveUnknown(e.to_string())),
            }
        })
        .await
    }

    /// Remove stored icons that no profile uses (after a failed or replaced icon). Best effort.
    /// Skipped during the emergency lock (nothing is removed then; the next clean-up after the
    /// unlock does it). The caller holds the icon lock (`admin::ai`).
    async fn ai_icons_gc(self: Arc<Self>) {
        if self.state.is_emergency_locked() {
            return;
        }
        let Ok(permit) = admitted(&self, Work::Config) else {
            return;
        };
        let ops = self.clone();
        super::detached(&self.runtime, async move {
            let _permit = permit;
            if let Err(e) = ops.write(ops.store.gc_agent_icons()).await {
                tracing::warn!(error = %e, "unused agent icons were not removed");
            }
        })
        .await;
    }
}

impl BridgeHandle {
    /// The AI root folder as saved (`None`: none set).
    pub async fn ai_settings(&self) -> Result<Option<AiSettings>, ChangeError> {
        self.ops.ai_settings_now().await
    }

    /// `aiSettingsSet`: see [`AiRootOutcome`]. Runs to its end once admitted.
    pub(crate) async fn ai_root_set(
        &self,
        path: String,
        expected_revision: u64,
        confirm: Option<crate::rooms::exec::ExecConfirm>,
    ) -> Result<AiRootOutcome, ChangeError> {
        self.ops
            .clone()
            .ai_root_set(path, expected_revision, confirm)
            .await
    }

    /// The participants of the AI group, by profile ID.
    pub async fn ai_participant_ids(
        &self,
    ) -> Result<std::collections::BTreeSet<String>, ChangeError> {
        let store = self.ops.store.clone();
        let all = read_err(
            self.ops
                .read(async move { store.ai_participants().await })
                .await,
        )?;
        Ok(all.into_values().map(|p| p.profile_id).collect())
    }

    /// The project folders under the saved root, by name (`Ok(None)`: no root set).
    pub async fn ai_projects(
        &self,
    ) -> Result<Option<Result<chat_root::ProjectList, RootError>>, ChangeError> {
        let Some(s) = self.ops.ai_settings_now().await? else {
            return Ok(None);
        };
        let saved = SavedRoot {
            canonical: PathBuf::from(&s.root_canonical),
            file_id: file_id_of(&s.root_file_id),
        };
        let ctx = root_context(self.ops.state.config.data_dir.clone())?;
        tokio::task::spawn_blocking(move || {
            let root = chat_root::open_root_checked(&saved)?;
            chat_root::list_projects(&root, &ctx, |n| {
                bridge_rooms::talk::ProjectName::new(n).is_some()
            })
        })
        .await
        .map(Some)
        .map_err(|_| ChangeError::Internal)
    }

    /// Read an icon file (see [`read_icon_file`]) and store its bytes: the `custom:` ref.
    pub(crate) async fn ai_icon_from_file(&self, path: PathBuf) -> Result<String, ChangeError> {
        let png = tokio::task::spawn_blocking(move || read_icon_file(&path))
            .await
            .map_err(|_| ChangeError::Internal)?
            .map_err(IconFileError::change_error)?;
        self.ops.clone().ai_icon_put(png).await
    }

    /// Best-effort removal of unused custom icons. Call with [`Self::ai_icons_lock`] held.
    pub(crate) async fn ai_icons_gc(&self) {
        self.ops.clone().ai_icons_gc().await;
    }

    /// The icon lock: held by every change that stores, references or collects a custom icon,
    /// across all of its steps, so the clean-up never removes an icon that was just stored for
    /// a change still to be written.
    pub(crate) async fn ai_icons_lock(&self) -> tokio::sync::OwnedMutexGuard<()> {
        self.ops.ai.icons.clone().lock_owned().await
    }

    /// **For G7:** the [`RootContext`] of this Bridge (data, install and home folders), to pass
    /// to `chat_root::list_projects` and `chat_root::resolve_project`.
    #[allow(dead_code)] // used when the G7 gate is on
    pub(crate) fn ai_root_context(&self) -> Result<RootContext, ChangeError> {
        root_context(self.ops.state.config.data_dir.clone())
    }

    /// **For G7:** every [`AiRootChanged`] from now on.
    pub fn ai_root_events(&self) -> tokio::sync::broadcast::Receiver<AiRootChanged> {
        self.ops.ai.events.subscribe()
    }

    /// **For G7:** register the lanes' hook, once. `false`: one is already registered.
    pub fn set_ai_root_hook(&self, hook: Arc<dyn AiRootHook>) -> bool {
        self.ops.ai.hook.set(hook).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> PathBuf {
        // Test files go under the build folder (the D: drive in this project), never the
        // system temp folder.
        let d = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/g5-icon-tests")
            .join(format!("{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// The PNG CRC-32 (bitwise; tests only). The storage crate's table version is private.
    fn crc32(kind: &[u8], data: &[u8]) -> u32 {
        let mut c = 0xffff_ffff_u32;
        for &b in kind.iter().chain(data) {
            c ^= u32::from(b);
            for _ in 0..8 {
                c = if c & 1 == 1 {
                    0xedb8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
        }
        c ^ 0xffff_ffff
    }

    /// One whole chunk: length, type, data, CRC over type and data.
    fn chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut c = u32::try_from(data.len()).unwrap().to_be_bytes().to_vec();
        c.extend_from_slice(kind);
        c.extend_from_slice(data);
        c.extend_from_slice(&crc32(kind, data).to_be_bytes());
        c
    }

    /// Signature 8, IHDR 25, IDAT 12 (empty), IEND 12.
    const MIN_PNG: usize = 8 + 25 + 12 + 12;

    /// A valid minimal PNG of `w` x `h` (8-bit RGBA) that is exactly `len` bytes: IHDR, one
    /// IDAT padded with zeros (never decompressed by the check), IEND; every CRC correct and
    /// only allowed chunk types (`check_icon_png` walks them all).
    fn png(w: u32, h: u32, len: usize) -> Vec<u8> {
        assert!(len >= MIN_PNG);
        let mut ihdr = w.to_be_bytes().to_vec();
        ihdr.extend_from_slice(&h.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        let mut v = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        v.extend_from_slice(&chunk(b"IHDR", &ihdr));
        v.extend_from_slice(&chunk(b"IDAT", &vec![0; len - MIN_PNG]));
        v.extend_from_slice(&chunk(b"IEND", &[]));
        assert_eq!(v.len(), len);
        v
    }

    #[test]
    fn test_png_helper_is_a_real_png() {
        // The well-known check value and the IEND CRC every PNG file ends with.
        assert_eq!(crc32(b"", b"123456789"), 0xcbf4_3926);
        assert_eq!(chunk(b"IEND", &[])[8..], [0xae, 0x42, 0x60, 0x82]);
        assert_eq!(
            bridge_storage::ai_group::check_icon_png(&png(32, 32, MIN_PNG)),
            Ok(32)
        );
    }

    /// The file rules: a regular file of at most 32 KiB is read; one byte more, a folder, or a
    /// missing file is refused; the PNG rules then say not PNG or not square.
    #[test]
    fn icon_files_are_read_once_and_checked() {
        let d = dir();
        let ok = d.join("ok.png");
        std::fs::write(&ok, png(64, 64, 100)).unwrap();
        let bytes = read_icon_file(&ok).unwrap();
        assert_eq!(bridge_storage::ai_group::check_icon_png(&bytes), Ok(64));

        let big = d.join("big.png");
        std::fs::write(&big, png(64, 64, MAX_ICON_BYTES + 1)).unwrap();
        assert_eq!(read_icon_file(&big), Err(IconFileError::TooLarge));
        let exact = d.join("exact.png");
        std::fs::write(&exact, png(64, 64, MAX_ICON_BYTES)).unwrap();
        assert_eq!(read_icon_file(&exact).unwrap().len(), MAX_ICON_BYTES);

        assert_eq!(read_icon_file(&d), Err(IconFileError::NotFile));
        assert_eq!(
            read_icon_file(&d.join("missing.png")),
            Err(IconFileError::Unreadable)
        );

        let text = d.join("text.png");
        std::fs::write(&text, b"not a png at all, just text").unwrap();
        let bytes = read_icon_file(&text).unwrap();
        assert_eq!(
            bridge_storage::ai_group::check_icon_png(&bytes).map_err(icon_error),
            Err(ChangeError::InvalidProfile)
        );
        let wide = d.join("wide.png");
        std::fs::write(&wide, png(64, 32, 100)).unwrap();
        let bytes = read_icon_file(&wide).unwrap();
        assert_eq!(
            bridge_storage::ai_group::check_icon_png(&bytes),
            Err(IconError::NotSquare)
        );
        assert_eq!(
            icon_error(IconError::NotSquare),
            ChangeError::InvalidProfile
        );
        assert_eq!(icon_error(IconError::TooLarge), ChangeError::FileUnreadable);
        assert_eq!(
            IconFileError::Link.change_error(),
            ChangeError::FileUnreadable
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// B6: the path string is checked before anything is opened: relative, UNC, device
    /// namespace, device name and stream paths are refused.
    #[test]
    fn icon_paths_are_refused_by_their_string() {
        assert_eq!(
            read_icon_file(Path::new("icon.png")),
            Err(IconFileError::NotAbsolute)
        );
        assert_eq!(
            read_icon_file(Path::new("sub/icon.png")),
            Err(IconFileError::NotAbsolute)
        );
        #[cfg(windows)]
        for p in [
            r"\\agettalk-no-such-host.invalid\share\icon.png",
            r"\\?\UNC\agettalk-no-such-host.invalid\share\icon.png",
            r"\\.\PIPE\icon",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\icon.png",
            r"D:\icons\CON",
            r"D:\icons\nul.png",
            r"D:\icons\icon.png:hidden",
        ] {
            assert_eq!(
                read_icon_file(Path::new(p)),
                Err(IconFileError::Refused),
                "{p}"
            );
        }
        assert_eq!(
            IconFileError::Refused.change_error(),
            ChangeError::FileUnreadable
        );
    }

    /// B6 (Unix): a FIFO is not a regular file and never blocks the read.
    #[cfg(unix)]
    #[test]
    fn an_icon_fifo_is_refused_without_blocking() {
        let d = dir().join("fifo");
        std::fs::create_dir_all(&d).unwrap();
        let fifo = d.join("f.png");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .is_ok_and(|s| s.success());
        if made {
            assert_eq!(read_icon_file(&fifo), Err(IconFileError::NotFile));
        } else {
            eprintln!("SKIP: mkfifo is not available");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The audit entry of a refused root has codes and the revision, never a path.
    #[test]
    fn a_refused_root_is_audited_without_its_path() {
        assert_eq!(
            refused_detail("root_forbidden", Some("home"), 3),
            "change=aiRoot refused=root_forbidden forbidden=home expectedRevision=3"
        );
        assert_eq!(
            refused_detail("root_not_directory", None, 0),
            "change=aiRoot refused=root_not_directory expectedRevision=0"
        );
        // The store refuses an AI event detail that is not `key=value` pairs; the save and
        // every refusal were lost that way (2026-12-10).
        use bridge_storage::{AuditEvent, check_event_detail};
        for d in [
            refused_detail("root_forbidden", Some("home"), 3),
            refused_detail("root_not_directory", None, 0),
            "change=aiRoot refused=locked expectedRevision=1".to_owned(),
            "change=aiRoot expectedRevision=0".to_owned(),
        ] {
            assert!(check_event_detail(AuditEvent::AiSettingsChanged, Some(&d)), "{d}");
        }
    }

    /// A link to a good icon is refused as a link, never followed.
    #[cfg(unix)]
    #[test]
    fn an_icon_link_is_refused() {
        let d = dir().join("link");
        std::fs::create_dir_all(&d).unwrap();
        let target = d.join("t.png");
        std::fs::write(&target, png(64, 64, 100)).unwrap();
        let link = d.join("l.png");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(read_icon_file(&link), Err(IconFileError::Link));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Windows: a symbolic link (needs the privilege; skipped without it) is refused.
    #[cfg(windows)]
    #[test]
    fn an_icon_link_is_refused() {
        let d = dir().join("link");
        std::fs::create_dir_all(&d).unwrap();
        let target = d.join("t.png");
        std::fs::write(&target, png(64, 64, 100)).unwrap();
        let link = d.join("l.png");
        if std::os::windows::fs::symlink_file(&target, &link).is_ok() {
            assert_eq!(read_icon_file(&link), Err(IconFileError::Link));
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Every `RootError` maps to its stable code, and a forbidden folder carries its reason.
    #[test]
    fn root_errors_map_to_stable_codes() {
        use bridge_os::chat_root::ForbiddenReason;
        let cases: Vec<(RootError, &str)> = vec![
            (RootError::NotAbsolute, "root_not_absolute"),
            (RootError::NotDirectory, "root_not_directory"),
            (RootError::UnsafeOwner { uid: 1 }, "root_unsafe_owner"),
            (RootError::UnsafeMode { mode: 0o777 }, "root_unsafe_mode"),
            (RootError::Changed, "root_changed"),
            (
                RootError::Io(std::io::Error::other("x")),
                "root_unavailable",
            ),
        ];
        for (e, code) in cases {
            assert_eq!(root_refusal(&e), (code, None));
        }
        assert_eq!(
            root_refusal(&RootError::Forbidden(ForbiddenReason::Home)),
            ("root_forbidden", Some("home"))
        );
        assert_eq!(
            root_refusal(&RootError::Forbidden(ForbiddenReason::Link)),
            ("root_forbidden", Some("link"))
        );
    }

    /// The review binds the folder, its identity, the revision, the warnings and the word.
    #[test]
    fn the_root_review_binds_what_was_shown() {
        let id = FileIdRecord::Unix { dev: 1, ino: 2 };
        let base = root_review_digest("/srv/ai", &id, 0, &[], AI_ROOT_WORD);
        assert_eq!(
            base,
            root_review_digest("/srv/ai", &id, 0, &[], AI_ROOT_WORD)
        );
        assert_ne!(
            base,
            root_review_digest("/srv/ai2", &id, 0, &[], AI_ROOT_WORD)
        );
        assert_ne!(
            base,
            root_review_digest(
                "/srv/ai",
                &FileIdRecord::Unix { dev: 1, ino: 3 },
                0,
                &[],
                AI_ROOT_WORD
            )
        );
        assert_ne!(
            base,
            root_review_digest("/srv/ai", &id, 1, &[], AI_ROOT_WORD)
        );
        assert_ne!(
            base,
            root_review_digest(
                "/srv/ai",
                &id,
                0,
                &[RootWarning::CanonicalDiffers],
                AI_ROOT_WORD
            )
        );
        assert_ne!(base, root_review_digest("/srv/ai", &id, 0, &[], "재승인"));
    }
}
