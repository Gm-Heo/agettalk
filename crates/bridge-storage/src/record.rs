//! Rollback record outside the data directory (F1 in docs/design/storage-rollback-and-acl.md,
//! sections 4 to 6).
//!
//! `Store::open` uses this at every start, and the store at every commit. `agettalk-bridge recover`
//! uses the same decision, and can only forget a record ([`RecordStore::delete`]). **Nothing
//! accepts a store that needs a review** (appendix 7-나 of the design): only putting the newest
//! copy back, or starting over, helps.
//!
//! The record describes the last commit: store id, generation and root. It is protected with
//! DPAPI and stored in `HKCU\<root>\<path id>` as two values, `A` and `B`:
//!
//! * A write goes to the slot that does not hold the last *confirmed* record. Only a successful
//!   `RegFlushKey` confirms a write. After a failure the target is therefore still the same slot,
//!   and the last confirmed record is never overwritten.
//! * [`RecordStore::open`] flushes before it reads: a slot may have been set but not flushed
//!   before a crash.
//! * A damaged slot may have been the newer one. [`decide`] takes that into account.
//! * An access error or any DPAPI error is a [`RecordError`], never an absent or damaged slot.
//! * Whatever a newer version might have written is never changed or deleted.
//! * A value is `AGTREC01 || SHA-256(domain || blob) || blob`. The checksum is the only thing that
//!   can show **accidental** damage (a write cut short, for example). It is not authentication.
//!   See [`decode`] for exactly what each stored value means.
//!
//! [`decide`] is pure. It turns what was found at start into exactly one [`Decision`].
//!
//! # Order
//!
//! A [`RecordStore`] can only be opened with a [`VerifiedDir`] and owns it, so the directory lock
//! is held for as long as the record exists. [`StoreFacts`] and all permits work only with the
//! `RecordStore` that made them. The store should own the `RecordStore` as its **last** field, so
//! that the database closes before the lock is released.
//!
//! Start-up, where `g` is the generation that was found:
//!
//! 1. [`acl::CheckedDir::prepare`], `lock`, `check_contents`, then [`RecordStore::open`].
//! 2. If the layout is [`Layout::Empty`], `decide(None)`. Only on [`Decision::FirstRun`], create
//!    the store and call [`RecordStore::recheck_contents`]. Continue with step 3.
//! 3. If the layout is [`Layout::Store`], run **every** store check without writing: keys,
//!    database, anchor, and that the identity belongs to the keys. Then call
//!    `decide(Some(check))`. For any other layout, call `decide(None)`. Continue only with
//!    `Serve`, `CreateRecord` or `UpdateRecord`.
//! 4. Bring the anchor to `g`, then call [`RecordStore::create_first`] or
//!    [`RecordStore::update`], if that was the decision. **All three are now at `g`.** This must
//!    come before the first migration step. Otherwise, a stop after that step could leave
//!    generation 2 without a record, or a gap of two.
//! 5. For each migration step: [`RecordStore::catch_up`] with the current facts, commit, anchor,
//!    [`RecordStore::advance`] with the new facts. If anything fails, stop the start.
//! 6. Write the `initialized` marker. `raise_installed_version` is then an ordinary commit.
//!
//! An ordinary commit: settle an unknown database outcome, repair a lagging anchor, **always**
//! call `catch_up` (it also refuses if the record can never be updated again), commit, update the
//! anchor, call `advance`, and only then report success. A stop anywhere leaves the database at
//! the generation of the record, or exactly one linked commit ahead.
//!
//! `recover`, after steps 1 and 2 without creating anything: only [`Decision::StoreRemoved`] lets
//! the owner confirm `FORGET`, which deletes the two values of this directory's record and nothing
//! else ([`RecordStore::delete`]). No build writes [`State::ReviewPending`] any more (an older
//! development build could). One that is found is still decoded, and needs a review for good.
//!
//! Limits: the same user, administrators, and anything that rolls back HKCU together with the
//! store. Tests that kill a process show nothing about power loss. The checksum does not stop
//! tampering by the same user, which is out of scope. If a power loss changes **only the two version
//! bytes**, the value looks like a newer version and every start is refused (see [`decode`]).

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use windows_sys::Win32::Foundation::ERROR_KEY_DELETED;
use windows_sys::Win32::System::Registry::{
    KEY_CREATE_SUB_KEY, KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE, REG_BINARY,
};

use crate::acl::{self, DirError, Layout, Object, PathId, Sid, VerifiedDir, Violation};
use crate::db::{Hash, Index};
use crate::protect::{KeyProtector, KeyPurpose, ProtectError};
use crate::seal::STORE_ID_LEN;
use crate::store::{OpenError, StoreCause, StoreError, protect_payload, unprotect_payload};
use ring::digest;

type StoreId = [u8; STORE_ID_LEN];

// ---------------------------------------------------------------------------- format

const FORMAT: u8 = 1;
const ACTIVE: u8 = 1;
const REVIEW_PENDING: u8 = 2;
/// `format | state | path id[32] | seq u64 | generation u64 | root[32]`, integers big-endian.
const BODY_LEN: usize = 82;
/// **Permanent rule for every future format.** A rollback record is always a REG_BINARY value of at
/// least 8 bytes that starts with this. The next two bytes are the version, and every new format
/// must change them. Older builds rely on this to tell a newer value, which they must keep, from
/// damage: if a new format broke the rule, an old build could take a new record for damage and
/// replace or delete it. The AGTKEY magic of the key files plays no part here.
///
/// **This is not enough if a future version changes where the record is**: its registry location,
/// the number or names of its slots, how the path id is calculated, or the DPAPI purpose. An old
/// build would then only see the old record, and could start with it. So such a version must
/// first store a value with a new version, which old builds refuse, in **both** existing slots
/// `A` and `B`, and flush it. Only then may it use the new place. This move must be safe if it
/// stops at any point, and that must be tested. Version 1 has no such move; add none without its
/// own design.
const MAGIC_PREFIX: &[u8] = b"AGTREC";
/// The only version this build knows: [`MAGIC_PREFIX`] and the version bytes.
const MAGIC: &[u8] = b"AGTREC01";
/// Hashed in front of the DPAPI blob. Fixed by the design; changing it changes the format.
const CHECKSUM_DOMAIN: &[u8] = b"agettalk-rollback-record-checksum-v1\0";
const CHECKSUM_LEN: usize = 32;
/// Upper bound for the whole stored value, enforced on write and on read; real ones are a few
/// hundred bytes. A larger one is not read, because it may come from a newer version.
const MAX_VALUE: usize = 4096;

/// `SHA-256(CHECKSUM_DOMAIN || blob)`. It only detects accidental damage. It is not a MAC, and
/// anyone can compute it.
fn checksum(blob: &[u8]) -> [u8; CHECKSUM_LEN] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(CHECKSUM_DOMAIN);
    ctx.update(blob);
    let mut sum = [0; CHECKSUM_LEN];
    sum.copy_from_slice(ctx.finish().as_ref());
    sum
}

/// `AGTREC01 || checksum(blob) || blob`, where `blob` is the raw protector output over the label,
/// the store id and `body`. An empty blob is refused here: it would only be read back as damage.
/// The size is **not** checked here; [`RecordStore::prepare`] does that before anything is stored.
fn encode(
    protector: &dyn KeyProtector,
    store_id: &StoreId,
    body: &[u8],
) -> Result<Vec<u8>, ProtectError> {
    let blob = protect_payload(protector, KeyPurpose::RollbackRecord, store_id, body)?;
    if blob.is_empty() {
        return Err(ProtectError::Empty);
    }
    let mut value = Vec::with_capacity(MAGIC.len() + CHECKSUM_LEN + blob.len());
    value.extend_from_slice(MAGIC);
    value.extend_from_slice(&checksum(&blob));
    value.extend_from_slice(&blob);
    Ok(value)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    Active {
        generation: u64,
        root: Hash,
    },
    /// A recovery that an older development build began and did not finish. No build writes it
    /// any more. It is still read, so that it is never taken for damage, and it always needs a
    /// review ([`ReviewReason::RecoveryUnfinished`]).
    ReviewPending,
}

/// One authenticated record for this data directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Record {
    pub store_id: StoreId,
    pub seq: u64,
    pub state: State,
}

impl Record {
    fn body(&self, path_id: &PathId) -> Vec<u8> {
        let (state, generation, root) = match self.state {
            State::Active { generation, root } => (ACTIVE, generation, root),
            State::ReviewPending => (REVIEW_PENDING, 0, [0; 32]),
        };
        let mut b = Vec::with_capacity(BODY_LEN);
        b.extend_from_slice(&[FORMAT, state]);
        b.extend_from_slice(&path_id.0);
        b.extend_from_slice(&self.seq.to_be_bytes());
        b.extend_from_slice(&generation.to_be_bytes());
        b.extend_from_slice(&root);
        b
    }

    /// Newest first by sequence number. The rest only makes the order total for equal sequence
    /// numbers, which [`decide`] never accepts.
    fn order(&self) -> (u64, u64) {
        match self.state {
            State::Active { generation, .. } => (self.seq, generation),
            State::ReviewPending => (self.seq, u64::MAX),
        }
    }

    /// Whether `self` can be the write right after `old`. Every commit writes one record, so two
    /// Active records in a row are exactly one generation apart.
    fn follows(&self, old: &Self) -> bool {
        let one_generation = match (old.state, self.state) {
            (
                State::Active { generation: g, .. },
                State::Active {
                    generation: next, ..
                },
            ) => g.checked_add(1) == Some(next),
            _ => true,
        };
        old.seq.checked_add(1) == Some(self.seq) && one_generation
    }
}

/// What one slot holds. "Could not be accessed" is not a slot state: then there are no slots at
/// all, only a [`RecordError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Slot {
    /// The registry confirmed that the value or its key does not exist.
    Absent,
    Valid(Record),
    /// Something is there, but nothing usable, and it may have been the newest record. It may be
    /// replaced, and at generation 1 deleted, so this is limited to what **neither a newer
    /// version nor a temporary failure** can cause. There are only these cases:
    /// * The value does not start with [`MAGIC_PREFIX`], or is shorter than 8 bytes. Every version
    ///   writes both, and the registry reported that it read the whole value.
    /// * It is `AGTREC01`, but the checksum is incomplete or does not match the rest, or the blob
    ///   is empty. Only damage or tampering does that; no version and no DPAPI state can.
    /// * The checksum matches and DPAPI and the inner contents are valid, but the record is for
    ///   another path. It was copied here.
    Damaged(&'static str),
    /// Starts with [`MAGIC_PREFIX`] but has other version bytes: a newer version, or damage to
    /// exactly those two bytes, which cannot be told apart. Never change it.
    NewerVersion([u8; 2]),
    /// Authenticated, but written by a newer version. Never change it.
    NewerFormat(u8),
    /// Not a format 1 record, so it may be from a newer version. Never change it. No interrupted
    /// write is known to cause this. Same-user tampering, a program error or registry damage
    /// could, but a safe start matters more than telling those apart.
    Unknown(&'static str),
}

impl Slot {
    fn is_damaged(&self) -> bool {
        matches!(self, Self::Damaged(_))
    }

    /// Why this must never be changed or deleted.
    fn protected(&self) -> Option<RefuseReason> {
        match self {
            Self::NewerVersion(v) => Some(RefuseReason::NewerRecordVersion(*v)),
            Self::NewerFormat(v) => Some(RefuseReason::NewerRecordFormat(*v)),
            Self::Unknown(why) => Some(RefuseReason::UnknownRecord(why)),
            Self::Absent | Self::Valid(_) | Self::Damaged(_) => None,
        }
    }
}

/// Decode an authenticated body. Everything except the path is checked first, so "another path" is
/// only reported for a complete format 1 record.
fn decode_body(store_id: StoreId, path_id: &PathId, body: &[u8]) -> Slot {
    match body.first() {
        Some(&FORMAT) => {}
        Some(&newer) if newer > FORMAT => return Slot::NewerFormat(newer),
        _ => return Slot::Unknown("unknown format"),
    }
    let Ok(body) = <&[u8; BODY_LEN]>::try_from(body) else {
        return Slot::Unknown("wrong length");
    };
    let (head, rest) = body.split_at(2);
    let (path, rest) = rest.split_at(32);
    let (seq, rest) = rest.split_at(8);
    let (generation, root) = rest.split_at(8);
    let number = |b: &[u8]| b.iter().fold(0, |n, b| (n << 8) | u64::from(*b));
    let (seq, generation) = (number(seq), number(generation));
    if seq == 0 {
        return Slot::Unknown("invalid sequence number");
    }
    let mut hash = Hash::default();
    hash.copy_from_slice(root);
    let state = match head[1] {
        ACTIVE if generation > 0 => State::Active {
            generation,
            root: hash,
        },
        REVIEW_PENDING if generation == 0 && hash == Hash::default() => State::ReviewPending,
        // Never `Damaged`: this could be a newer kind of pending review.
        _ => return Slot::Unknown("invalid state"),
    };
    if path != path_id.0 {
        return Slot::Damaged("belongs to another path");
    }
    Slot::Valid(Record {
        store_id,
        seq,
        state,
    })
}

/// What one stored value means, decided in exactly this order. Each row is its own result.
///
/// | # | The value (or its read)                                             | Result                              |
/// |---|---------------------------------------------------------------------|-------------------------------------|
/// | a | read error, wrong registry type, or too large (known before reading the content) | refuse; not seen here: [`RecordError::Access`], `Slot::Unknown` |
/// | b | shorter than 8 bytes, or does not start with `AGTREC`               | [`Slot::Damaged`]                   |
/// | c | starts with `AGTREC`, the next two bytes are not `01`               | [`Slot::NewerVersion`]: refuse      |
/// | d | `AGTREC01`, checksum incomplete or wrong, or an empty blob          | [`Slot::Damaged`]                   |
/// | e | the checksum matches, but DPAPI fails (**any** error, known or not) | `Err(ProtectError)`, which becomes [`RecordError::Protector`]: refuse |
/// | f | DPAPI works, but the inner contents are unknown or malformed        | `Slot::NewerFormat` / `Slot::Unknown`: refuse |
/// | g | DPAPI works and everything is valid, but the record is for another path | [`Slot::Damaged`] (the one exception to f) |
///
/// **A valid checksum never replaces a DPAPI or inner check**, and it is checked before DPAPI is
/// called, so DPAPI never sees a value that is damaged. There is no path for `AGTKEY` records:
/// they fall under b. (Row d: an empty blob has no valid DPAPI output, and a write cut short
/// never leaves a matching checksum, so this is damage.)
///
/// No DPAPI error proves damage. The documentation of `CryptUnprotectData` says that tampering may
/// cause `ERROR_INVALID_DATA`, `ERROR_INVALID_PARAMETER` or even success, and that applications
/// should not rely on a specific code. In a local experiment, changing the key id inside the blob
/// caused `NTE_BAD_KEY_STATE`, which a key that is really unavailable also causes. So after a
/// matching checksum, a failed DPAPI call (row e) is never damage: that could replace a good
/// record, or send the owner to a review in which every device is revoked. No self-test of DPAPI
/// is used to decide either: it uses the current master key, and this value may need an older one.
///
/// **Limit.** If a power loss changes only the two version bytes, the value looks like a newer
/// version (row c) and every start is refused. That cannot be told from a real newer version.
///
/// **The checksum only detects accidental damage.** It is not authentication: anyone can compute
/// it, and tampering by the same user is out of scope.
fn decode(
    protector: &dyn KeyProtector,
    path_id: &PathId,
    value: &[u8],
) -> Result<Slot, ProtectError> {
    // b
    if value.len() < MAGIC.len() || !value.starts_with(MAGIC_PREFIX) {
        return Ok(Slot::Damaged("not a rollback record"));
    }
    // c
    if !value.starts_with(MAGIC) {
        return Ok(Slot::NewerVersion([
            value[MAGIC_PREFIX.len()],
            value[MAGIC_PREFIX.len() + 1],
        ]));
    }
    // d
    let Some((sum, blob)) = value[MAGIC.len()..].split_first_chunk::<CHECKSUM_LEN>() else {
        return Ok(Slot::Damaged("the checksum is incomplete"));
    };
    if blob.is_empty() {
        return Ok(Slot::Damaged("the blob is empty"));
    }
    if *sum != checksum(blob) {
        return Ok(Slot::Damaged("the checksum does not match"));
    }
    // e, f, g
    let purpose = KeyPurpose::RollbackRecord;
    match unprotect_payload(protector, purpose, "rollback record", blob) {
        Ok((store_id, body)) => Ok(decode_body(store_id, path_id, &body)),
        Err(OpenError::KeyLocked { source, .. }) => Err(source),
        // DPAPI accepted the blob, so this is the label or the length.
        Err(_) => Ok(Slot::Unknown("unknown content")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotName {
    A,
    B,
}

impl SlotName {
    fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }

    fn value_name(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
        }
    }
}

/// Both slots, as read after a successful flush.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Slots {
    pub a: Slot,
    pub b: Slot,
}

impl Slots {
    const ABSENT: Self = Self {
        a: Slot::Absent,
        b: Slot::Absent,
    };

    fn any(&self, test: impl Fn(&Slot) -> bool) -> bool {
        test(&self.a) || test(&self.b)
    }

    /// Why this record must never be changed or deleted. A known newer format is reported first.
    fn protected(&self) -> Option<RefuseReason> {
        let newer = |s: &Slot| matches!(s, Slot::NewerFormat(_) | Slot::NewerVersion(_));
        let slots = if newer(&self.b) {
            [&self.b, &self.a]
        } else {
            [&self.a, &self.b]
        };
        slots.into_iter().find_map(Slot::protected)
    }

    /// The newest valid record, and what the other slot holds.
    fn newest(&self) -> Option<(SlotName, Record, &Slot)> {
        match (&self.a, &self.b) {
            (Slot::Valid(a), Slot::Valid(b)) if b.order() > a.order() => {
                Some((SlotName::B, *b, &self.a))
            }
            (Slot::Valid(a), _) => Some((SlotName::A, *a, &self.b)),
            (_, Slot::Valid(b)) => Some((SlotName::B, *b, &self.a)),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------- startup decision

/// Identifies one open [`RecordStore`] in this process, and so also its directory and its lock.
/// Never reused. Facts and permits carry it, so they are useless anywhere else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Session(u64);

impl Session {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

/// What the caller's checks of an existing store found. They must not write anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StoreCheck {
    /// Missing parts, bad keys, or corruption.
    Invalid,
    /// A newer schema than this build supports. Only a newer Bridge can open it.
    NewerSchema,
    /// The database and its anchor neither match nor link.
    AnchorMismatch,
    /// Every existing store check passed, including that the identity belongs to the keys. The
    /// anchor matches or is one linked commit behind.
    Valid(StoreFacts),
}

/// The directory, listed and checked under the lock, plus the store checks. Only
/// [`RecordStore::decide`] makes this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirFacts {
    /// A new directory, or only the lock file.
    Empty(EmptyDir),
    /// The `initialized` marker, but no store.
    StoreMissing,
    /// `store.init`, but neither a store nor a marker.
    StagingOnly,
    /// `store` next to `store.init`, or anything else that should not be there.
    Unexpected,
    /// Missing parts, bad keys, or corruption.
    InvalidStore,
    /// A newer schema than this build supports.
    NewerSchema,
    /// The database and its anchor neither match nor link.
    AnchorMismatch,
    /// Every existing store check passed. The anchor matches or is one linked commit behind.
    Valid(StoreFacts),
}

/// Proof that the directory was listed under the lock and holds only the lock file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EmptyDir {
    session: Session,
    path_id: PathId,
}

/// One commit of a store that was checked under the lock. Only [`RecordStore::facts`] makes this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StoreFacts {
    session: Session,
    store_id: StoreId,
    generation: u64,
    root: Hash,
    prev_root: Hash,
}

impl StoreFacts {
    fn active(&self) -> State {
        State::Active {
            generation: self.generation,
            root: self.root,
        }
    }
}

/// Permission to replace unusable slots with exactly this first record. Only [`decide`] can create
/// it, and only for a valid store at generation 1.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct FirstRecord(StoreFacts);

/// Permission to record exactly the commit that is missing from the record. Only [`decide`] can
/// create it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct MissingCommit(StoreFacts);

/// The directory is empty, but its record still exists. Only [`decide`] can create this. The store
/// must not be created. `recover` can ask the owner to forget the record.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ForgetRequest(EmptyDir);

impl ForgetRequest {
    /// What the owner must type.
    pub(crate) fn code(&self) -> String {
        format!("FORGET {}", &self.0.path_id.to_string()[..8])
    }

    /// `typed` is one line without its line ending. It must match exactly: no trimming, and the
    /// letter case counts. After a wrong code, call [`RecordStore::decide`] again.
    pub(crate) fn confirm(self, typed: &str) -> Option<ForgetPermit> {
        (typed == self.code()).then_some(ForgetPermit(self.0.session))
    }
}

/// Permission to delete one record once. It cannot be copied, [`RecordStore::delete`] consumes it
/// even if that fails, and only the `RecordStore` it was made for accepts it.
#[derive(Debug)]
pub(crate) struct ForgetPermit(Session);

/// What `recover` may do for a review, decided by its reason alone. Appendix 7-가 and 7-나 (D1):
/// an older copy is never accepted, not even by revoking every device, so no review reason allows
/// anything that accepts the store. See [`review_action`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReviewAction {
    /// Only putting the newest copy back at this path helps. Otherwise the owner starts over:
    /// moves the whole data directory away, then confirms `FORGET` for the record that is left.
    NewestCopyOnly,
    /// No copy can make this pass. Only starting over helps: move the whole data directory away,
    /// then confirm `FORGET`.
    ForgetOnly,
}

/// The table for every review reason (appendix 7-가). **No wildcard**: a new reason must not
/// compile until someone decides its row. There is deliberately no row that accepts the store:
/// the database and its anchor agreeing never rules out an older copy, because they are restored
/// together (appendix 7-나).
#[deny(
    clippy::wildcard_enum_match_arm,
    clippy::match_wildcard_for_single_variants
)]
pub(crate) const fn review_action(reason: ReviewReason) -> ReviewAction {
    match reason {
        // No record at this path. The store may be an older copy moved or copied here, a copy
        // put back after its record was forgotten, or one on a volume whose ID changed after an
        // image restore. The newest copy at its own path still works.
        ReviewReason::NoRecord => ReviewAction::NewestCopyOnly,
        // The unreadable values may have held a newer generation. Every copy past generation 1
        // meets the same unreadable record, so no copy helps.
        ReviewReason::NoReadableRecord => ReviewAction::ForgetOnly,
        // A pending record holds no generation or root, so the store may have been replaced since
        // the recovery began. It stays newest whatever is put back.
        ReviewReason::RecoveryUnfinished => ReviewAction::ForgetOnly,
        // Another store is at this path: a swap or a restore. The store of the record still works.
        ReviewReason::DifferentStore => ReviewAction::NewestCopyOnly,
        // The damaged value may have been the newer record. If it was, the copy that it described
        // is one linked commit ahead and is accepted.
        ReviewReason::DamagedSlot => ReviewAction::NewestCopyOnly,
        // Older, forked, unlinked, or more than one commit ahead: evidence of a rollback or fork.
        ReviewReason::Mismatch => ReviewAction::NewestCopyOnly,
        // Two valid values that this program never writes together. They stay whatever store is
        // put back.
        ReviewReason::ImpossibleSlots => ReviewAction::ForgetOnly,
    }
}

/// What start-up must do. Match it without a wildcard arm. There is deliberately no helper such as
/// "may serve" that would let a caller skip a case. A lagging anchor must also be repaired before
/// serving.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Decision {
    FirstRun,
    /// The record matches. Change nothing in it.
    Serve,
    /// First call [`RecordStore::create_first`]. Serve only if it succeeds.
    CreateRecord(FirstRecord),
    /// The last commit is missing from the record. First call [`RecordStore::update`]. Serve only
    /// if it succeeds.
    UpdateRecord(MissingCommit),
    /// Change nothing. Start-up stops, and nothing ever accepts this store: what `recover` shows
    /// depends on [`review_action`].
    Review(ReviewReason),
    /// Change nothing. Only `recover` can forget the record, if the owner confirms that.
    StoreRemoved(ForgetRequest),
    /// Change nothing. `recover` cannot accept this store either.
    Refuse(RefuseReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ReviewReason {
    /// The store is past generation 1. The key depends on the volume GUID, and the record holds
    /// only a hash of the path. So this cannot safely tell a changed volume ID from a moved or
    /// copied directory, and no cause makes a review unnecessary.
    #[error(
        "this directory has no rollback record, so an older copy cannot be ruled out. This also \
         happens if the directory was moved, copied or renamed (even only its letter case), or if \
         the volume ID changed, for example after cloning a disk, restoring an image or \
         formatting. The Bridge cannot tell these causes apart, and all of them need a review"
    )]
    NoRecord,
    /// Records exist, but none is readable, and the store is past generation 1.
    #[error(
        "this directory's rollback record is damaged or was copied from another path, so an older \
         copy cannot be ruled out"
    )]
    NoReadableRecord,
    #[error("a recovery was started but not finished")]
    RecoveryUnfinished,
    #[error("the rollback record belongs to another store")]
    DifferentStore,
    /// The store matches the record, but the other slot is damaged and could be newer.
    #[error("part of the rollback record is damaged and could be newer than this store")]
    DamagedSlot,
    /// The store is older, forked, unlinked, or more than one commit ahead.
    #[error("the store does not match its rollback record. An older copy may have been put back")]
    Mismatch,
    /// Not in the design's table: this program never writes the two records in this order.
    #[error("the two parts of the rollback record contradict each other")]
    ImpossibleSlots,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum RefuseReason {
    #[error(
        "the rollback record has the newer format {0}. Install a newer AGETTALK Bridge. Do not \
         delete the record"
    )]
    NewerRecordFormat(u8),
    /// It may be from a newer version; see [`Slot::Unknown`].
    #[error(
        "this version does not know the content of the rollback record ({0}). A newer AGETTALK \
         Bridge may have written it. Install the newest one. Do not delete the record"
    )]
    UnknownRecord(&'static str),
    /// A newer version, or damage to exactly the two version bytes; see [`Slot::NewerVersion`].
    #[error(
        "the rollback record has the version bytes {0:02x?}, which this version does not know. A \
         newer AGETTALK Bridge may have written it, or a power loss damaged exactly those bytes. \
         Install the newest Bridge. Do not delete the record"
    )]
    NewerRecordVersion([u8; 2]),
    #[error("the directory was initialized before, but its store is missing")]
    StoreMissing,
    #[error("first-run setup was interrupted")]
    InterruptedFirstRun,
    #[error("the data directory has unexpected contents")]
    UnexpectedContents,
    #[error("the store is damaged or incomplete")]
    InvalidStore,
    /// Not damage: a newer Bridge wrote this store, and only a newer Bridge can read it.
    #[error(
        "the store was written by a newer AGETTALK Bridge. Install the newest Bridge. Do not \
         restore an older copy"
    )]
    NewerSchema,
    #[error("the database does not match its rollback anchor")]
    AnchorMismatch,
    /// Not in the design's table: no valid store has generation 0.
    #[error("the store has an impossible generation")]
    ImpossibleStore,
    /// A program error: the layout does not fit the store checks, the facts are not from this
    /// record, or the record was changed after it was read. Check again, or open it again.
    #[error("the directory or the rollback record changed after it was checked")]
    OutOfDate,
}

/// The table in section 6 of the design. Combinations it does not cover end in `Review` or
/// `Refuse`, never in serving or in a first run. If the record could not be read, there are no
/// slots, so there is no decision: [`RecordStore::open`] failed, and the start stops there.
fn decide(dir: &DirFacts, slots: &Slots) -> Decision {
    use Decision::{CreateRecord, FirstRun, Refuse, Review, Serve, StoreRemoved, UpdateRecord};
    // This applies to every row, so it comes first.
    if let Some(why) = slots.protected() {
        return Refuse(why);
    }
    let store = match dir {
        DirFacts::Empty(_) if *slots == Slots::ABSENT => return FirstRun,
        DirFacts::Empty(dir) => return StoreRemoved(ForgetRequest(*dir)),
        DirFacts::StoreMissing => return Refuse(RefuseReason::StoreMissing),
        DirFacts::StagingOnly => return Refuse(RefuseReason::InterruptedFirstRun),
        DirFacts::Unexpected => return Refuse(RefuseReason::UnexpectedContents),
        DirFacts::InvalidStore => return Refuse(RefuseReason::InvalidStore),
        DirFacts::NewerSchema => return Refuse(RefuseReason::NewerSchema),
        DirFacts::AnchorMismatch => return Refuse(RefuseReason::AnchorMismatch),
        DirFacts::Valid(store) => store,
    };
    // The previous root at generation 1 is not checked. It is not zero but the root of an empty
    // index, and the sealed manifest and the root already cover it. Whoever could forge those
    // could also use the right value here.
    if store.generation == 0 {
        return Refuse(RefuseReason::ImpossibleStore);
    }
    let review = Review;
    let Some((_, newest, other)) = slots.newest() else {
        return if store.generation == 1 {
            CreateRecord(FirstRecord(*store))
        } else if *slots == Slots::ABSENT {
            review(ReviewReason::NoRecord)
        } else {
            review(ReviewReason::NoReadableRecord)
        };
    };
    // Either record, not only the newest: one directory never holds records of two stores, except
    // during a recovery, which is `ReviewPending` anyway.
    if slots.any(|s| matches!(s, Slot::Valid(r) if r.store_id != store.store_id)) {
        return review(ReviewReason::DifferentStore);
    }
    let State::Active { generation, root } = newest.state else {
        return review(ReviewReason::RecoveryUnfinished);
    };
    if matches!(other, Slot::Valid(old) if !newest.follows(old)) {
        return review(ReviewReason::ImpossibleSlots);
    }
    if generation == store.generation && root == store.root {
        return if other.is_damaged() {
            review(ReviewReason::DamagedSlot)
        } else {
            Serve
        };
    }
    // Exactly one linked commit ahead. A torn write leaves exactly this gap, so a damaged slot is
    // fine here.
    if generation.checked_add(1) == Some(store.generation) && root == store.prev_root {
        return UpdateRecord(MissingCommit(*store));
    }
    review(ReviewReason::Mismatch)
}

// ---------------------------------------------------------------------------- location

/// The registry key above all records, relative to HKCU. There is deliberately no default: the
/// program and each test must name their own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RecordRoot(Vec<String>);

impl RecordRoot {
    /// Accepts only `Software\AGETTALK...`, optionally followed by more plain names.
    pub(crate) fn parse(path: &str) -> Result<Self, RecordError> {
        let mut names = path.split('\\');
        let plain = |n: &str| {
            (1..=64).contains(&n.len())
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        };
        let software = names.next();
        let names: Vec<String> = names.map(str::to_owned).collect();
        if software != Some(SOFTWARE)
            || !names.first().is_some_and(|n| n.starts_with("AGETTALK"))
            || !names.iter().all(|n| plain(n))
        {
            return Err(RecordError::InvalidRoot);
        }
        Ok(Self(names))
    }

    /// Whether this is below a key that only tests use. A test build accepts nothing else.
    #[cfg(feature = "test-hooks")]
    pub(crate) fn is_for_tests(&self) -> bool {
        let first = self.0.first();
        first.is_some_and(|n| n.starts_with(crate::test_support::KEY_PREFIX))
    }
}

const SOFTWARE: &str = "Software";

// ---------------------------------------------------------------------------- errors

/// The record could not be used. It never means "there is no record". No value was changed, but a
/// write may have created empty keys, and opening an existing key also flushes it, with whatever
/// Windows had not written yet. At start-up, this always refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum RecordError {
    #[error("the registry location for the rollback record is not valid")]
    InvalidRoot,
    #[error("cannot determine the current Windows user")]
    User,
    #[error("cannot {what} the registry key '{key}' (error {code})")]
    Access {
        what: &'static str,
        key: String,
        code: u32,
    },
    #[error("the registry key '{0}' is a symbolic link")]
    Link(String),
    #[error("the permissions of the registry key '{key}' are not safe: {violation}")]
    Permissions { key: String, violation: Violation },
    #[error("{}", protector_text(.0))]
    Protector(ProtectError),
}

/// Trying again can never help on a system that cannot protect keys, so it must not be suggested.
fn protector_text(e: &ProtectError) -> String {
    match e {
        ProtectError::Unsupported(_) => format!(
            "the rollback record cannot be protected or decrypted on this system: {e}. Do not \
             delete the record"
        ),
        ProtectError::Os(_) | ProtectError::Size | ProtectError::Empty => format!(
            "Windows could not protect or decrypt the rollback record ({e}). This does not show \
             whether the record is damaged or its key is only unavailable for now. Sign in to \
             the usual Windows profile and try again. Do not delete the record"
        ),
        // Only the macOS and Linux protectors return these; DPAPI never does.
        ProtectError::Rejected
        | ProtectError::KeyLocked(_)
        | ProtectError::BadKeyItem
        | ProtectError::Random => format!(
            "the rollback record could not be protected or decrypted ({e}). This does not show \
             whether the record is damaged or its key is only unavailable for now. Do not delete \
             the record"
        ),
    }
}

/// Why a record was not confirmed. Deliberately private and without `Display`: callers only get
/// [`Behind`], [`NotReady`] or [`StartError`], which say how it must be reported.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Failure {
    /// The request does not fit this record, or nothing may be written to it. Nothing was written.
    Refused(&'static str),
    SequenceExhausted,
    /// No slot was changed.
    NotWritten(RecordError),
    /// A slot may have been changed, but this was not confirmed. The last confirmed record is
    /// intact; a retry uses the same slot.
    Unconfirmed {
        what: &'static str,
        code: u32,
    },
}

impl Failure {
    /// Whether the same call can succeed later without opening the record again, at least once the
    /// cause was fixed.
    fn can_retry(&self) -> bool {
        match self {
            Self::Refused(_) | Self::SequenceExhausted => false,
            // This handle can never be used again, even if someone creates the key again.
            Self::NotWritten(RecordError::Access { code, .. }) | Self::Unconfirmed { code, .. } => {
                *code != ERROR_KEY_DELETED
            }
            Self::NotWritten(RecordError::Protector(e)) => match e {
                ProtectError::Unsupported(_) => false,
                ProtectError::Os(_) | ProtectError::Size | ProtectError::Empty => true,
                // Not from DPAPI. Like a DPAPI failure, the key may only be unavailable for now.
                ProtectError::Rejected
                | ProtectError::KeyLocked(_)
                | ProtectError::BadKeyItem
                | ProtectError::Random => true,
            },
            Self::NotWritten(
                RecordError::InvalidRoot
                | RecordError::User
                | RecordError::Link(_)
                | RecordError::Permissions { .. },
            ) => true,
        }
    }

    /// The only conversion to what the store reports, so a failure that can never be retried
    /// always stays permanent there.
    fn cause(&self) -> StoreCause {
        let text = match self {
            Self::Refused(why) => format!("the rollback record was not changed: {why}"),
            Self::SequenceExhausted => {
                "the rollback record has used its last sequence number".into()
            }
            Self::NotWritten(e) => format!("the rollback record was not written: {e}"),
            Self::Unconfirmed { what, code } => {
                format!("the rollback record may not be saved: cannot {what} (error {code})")
            }
        };
        if self.can_retry() {
            StoreCause::temporary(text)
        } else {
            StoreCause::permanent(text)
        }
    }
}

/// The database was already committed, but the record was not updated. Its only conversion is to
/// [`StoreError::AnchorBehind`]: saved, but not protected. It must never become
/// [`StoreError::NotSaved`], because the daemon would treat a saved device as never registered.
/// To make that impossible by accident, there is no `Display`, `Error` or public content to build
/// another error from.
///
/// A permanent failure is reported the same way, because the commit is still saved. Later requests
/// then fail in [`RecordStore::catch_up`], before they write anything.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Behind(Failure);

impl Behind {
    /// False if only stopping the Bridge can help. The text then says so.
    #[cfg(test)]
    pub(crate) fn can_retry(&self) -> bool {
        self.0.can_retry()
    }
}

impl From<Behind> for StoreError {
    fn from(e: Behind) -> Self {
        Self::AnchorBehind(e.0.cause())
    }
}

/// The record could not be brought up to date **before** this request wrote anything, so nothing
/// from this request was saved. Only [`RecordStore::catch_up`] returns this.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct NotReady(Failure);

impl NotReady {
    /// False if only stopping the Bridge can help. The text then says so.
    #[cfg(test)]
    pub(crate) fn can_retry(&self) -> bool {
        self.0.can_retry()
    }
}

impl From<NotReady> for StoreError {
    fn from(e: NotReady) -> Self {
        Self::NotSaved(e.0.cause())
    }
}

/// The record could not be written at start-up. Stop, and report
/// this as a failed start. It has no conversion to [`StoreError`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct StartError(Failure);

impl StartError {
    /// False if only a closer look by the owner can help. The text then says so.
    #[cfg(test)]
    pub(crate) fn can_retry(&self) -> bool {
        self.0.can_retry()
    }
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.cause())
    }
}

impl std::error::Error for StartError {}

#[derive(Debug, thiserror::Error)]
pub(crate) enum DeleteError {
    /// Nothing was deleted.
    #[error("the rollback record was not deleted: {0}")]
    Refused(&'static str),
    /// The directory could not be checked again. Nothing was deleted.
    #[error("the rollback record was not deleted: {0}")]
    Directory(DirError),
    /// The slots could not be read again. Nothing was deleted.
    #[error("the rollback record was not deleted: {0}")]
    Record(RecordError),
    /// Some, all or none of the record may be gone, or may come back after a power loss.
    #[error("it is unknown whether the rollback record was deleted: {what} (error {code})")]
    Unknown { what: &'static str, code: u32 },
}

// ---------------------------------------------------------------------------- store

/// Points where tests can inject a Windows error or stop the process. Public only so that tests
/// of the daemon can use it too, through `StoreOptions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    OpenFlush,
    Read(SlotName),
    Set(SlotName),
    /// The value was set but not flushed.
    Flush,
    Delete(SlotName),
    /// After `FORGET` deleted the first slot of [`forget_order`], and before it deletes the other
    /// one: the flush that makes the first deletion durable on its own.
    DeleteFlushFirst,
    /// The last flush of a deletion.
    DeleteFlush,
    /// The unusable slots are gone and that was flushed; the first record is not written yet.
    BeforeFirst,
}

#[cfg(feature = "test-hooks")]
pub type RecordFaultHook = Arc<dyn Fn(Fault) -> Result<(), u32> + Send + Sync>;

/// Empty without `test-hooks`, which no release build can have. So a real build cannot inject
/// anything.
#[derive(Default)]
pub(crate) struct Faults {
    #[cfg(feature = "test-hooks")]
    pub(crate) hook: Option<RecordFaultHook>,
}

impl Faults {
    #[cfg(feature = "test-hooks")]
    fn check(&self, point: Fault) -> Result<(), u32> {
        self.hook.as_ref().map_or(Ok(()), |h| h(point))
    }

    #[cfg(not(feature = "test-hooks"))]
    fn check(&self, _point: Fault) -> Result<(), u32> {
        Ok(())
    }
}

/// A record that was protected and checked, but not stored yet.
struct Prepared {
    slot: SlotName,
    record: Record,
    value: Vec<u8>,
}

/// Both slots as they were when the record was opened.
struct Found {
    /// The exact stored values. [`RecordStore::delete`] compares them again.
    values: [reg::Value; 2],
    slots: Slots,
}

/// The record of one data directory. It owns that directory's lock, which rules out a second
/// writer. Dropping this releases the lock; nothing else can.
pub(crate) struct RecordStore {
    root: RecordRoot,
    path_id: PathId,
    protector: Arc<dyn KeyProtector>,
    user: Sid,
    session: Session,
    /// `None` until the key exists. Only a write creates it.
    key: Option<reg::Key>,
    /// What [`Self::decide`] uses. `None` after the first attempt to change anything, because it
    /// may no longer be true then.
    found: Option<Found>,
    /// The newest record that a successful flush has confirmed, and its slot.
    confirmed: Option<(SlotName, Record)>,
    /// The last record that this tried to store. Until it is confirmed, its slot may hold it.
    attempted: Option<Record>,
    /// Whether start-up accepted the store, so normal commits may be recorded.
    accepted: bool,
    /// Set when nothing may be written: something a newer version may have written, or a deletion.
    blocked: Option<&'static str>,
    faults: Faults,
    /// Owns the lock. Keep this last, so that the lock is released after the key was closed.
    dir: VerifiedDir,
}

const NEWER: &str = "a newer version may have written the record";
const CHANGED: &str = "something else has changed the record";
const DELETED: &str = "the record was deleted";
const DELETE_UNKNOWN: &str = "the outcome of deleting the record is unknown";
const REVIEWING: &str = "a recovery is not finished";
const WRONG_SESSION: &str = "this was not checked under the lock of this record";

impl RecordStore {
    /// Check the keys, flush, and read both slots. Creates and changes nothing. `dir` proves that
    /// the directory was checked and locked first. On failure, the lock is released and the start
    /// must stop, whatever the directory holds.
    #[cfg(test)]
    pub(crate) fn open(
        dir: VerifiedDir,
        root: RecordRoot,
        protector: Arc<dyn KeyProtector>,
    ) -> Result<Self, RecordError> {
        Self::open_with(dir, root, protector, Faults::default())
    }

    pub(crate) fn open_with(
        dir: VerifiedDir,
        root: RecordRoot,
        protector: Arc<dyn KeyProtector>,
        faults: Faults,
    ) -> Result<Self, RecordError> {
        let user = acl::current_user().map_err(|_| RecordError::User)?;
        let path_id = dir.path_id();
        let key = reg::walk(&root, &path_id, &user, false)?;
        let mut store = Self {
            root,
            path_id,
            protector,
            user,
            session: Session::new(),
            key,
            found: None,
            confirmed: None,
            attempted: None,
            accepted: false,
            blocked: None,
            faults,
            dir,
        };
        let mut values = [reg::Value::Absent, reg::Value::Absent];
        if let Some(key) = &store.key {
            // Everything visible must be on disk before any of it is relied on, even if both
            // values are gone: that may be a deletion whose flush failed.
            store
                .faults
                .check(Fault::OpenFlush)
                .and_then(|()| key.flush())
                .map_err(|code| store.access("flush", code))?;
            values = store.read(key)?;
        }
        let slots = store.decode_all(&values)?;
        if slots.protected().is_some() {
            store.blocked = Some(NEWER);
        }
        store.confirmed = slots.newest().map(|(slot, record, _)| (slot, record));
        store.found = Some(Found { values, slots });
        Ok(store)
    }

    /// What the latest check of the directory found.
    pub(crate) fn layout(&self) -> Layout {
        self.dir.layout()
    }

    /// This directory's path id, in full. `FORGET` uses its first 8 hex digits.
    pub(crate) fn path_id(&self) -> String {
        self.path_id.to_string()
    }

    /// The full name of this directory's record key, from `HKCU`.
    pub(crate) fn key_name(&self) -> String {
        let names = self.root.0.iter().map(String::as_str);
        reg::show(names.chain([self.path_id.to_string().as_str()]))
    }

    /// Tests only: store a pending review for this store, as an older development build did. No
    /// production code can write one.
    #[cfg(test)]
    pub(crate) fn write_pending_for_tests(&mut self, store_id: StoreId) {
        self.write(store_id, State::ReviewPending).unwrap();
    }

    /// Both slots as they were when the record was opened, or `None` once anything was changed.
    pub(crate) fn found_slots(&self) -> Option<Slots> {
        self.found.as_ref().map(|f| f.slots)
    }

    /// Check the directory and everything in it again, under the same lock. Required after a store
    /// was created, before its keys are read. [`Self::decide`] refuses the new store otherwise.
    pub(crate) fn recheck_contents(&mut self) -> Result<Layout, DirError> {
        self.dir.recheck()
    }

    /// Describe a commit of the store in this directory. `index` must come from a database that
    /// was loaded and fully checked while this record was open, or from a commit made on top of
    /// that. This proves that the directory contents were checked and that the lock is still held.
    pub(crate) fn facts(&self, store_id: StoreId, index: &Index) -> StoreFacts {
        StoreFacts {
            session: self.session,
            store_id,
            generation: index.generation,
            root: index.root(),
            prev_root: index.prev_root,
        }
    }

    /// Decide what start-up must do, from the checked directory and the slots as they were when
    /// the record was opened. `store` is the result of checking the store, and `None` unless
    /// [`Self::layout`] is [`Layout::Store`]. Writes nothing.
    pub(crate) fn decide(&mut self, store: Option<StoreCheck>) -> Decision {
        self.accepted = false;
        let dir = match (self.dir.layout(), store) {
            (Layout::Empty, None) => DirFacts::Empty(EmptyDir {
                session: self.session,
                path_id: self.path_id,
            }),
            (Layout::StoreMissing, None) => DirFacts::StoreMissing,
            (Layout::StagingOnly, None) => DirFacts::StagingOnly,
            (Layout::Unexpected, None) => DirFacts::Unexpected,
            (Layout::Store, Some(StoreCheck::Invalid)) => DirFacts::InvalidStore,
            (Layout::Store, Some(StoreCheck::NewerSchema)) => DirFacts::NewerSchema,
            (Layout::Store, Some(StoreCheck::AnchorMismatch)) => DirFacts::AnchorMismatch,
            (Layout::Store, Some(StoreCheck::Valid(facts))) if facts.session == self.session => {
                DirFacts::Valid(facts)
            }
            _ => return Decision::Refuse(RefuseReason::OutOfDate),
        };
        let Some(found) = &self.found else {
            return Decision::Refuse(RefuseReason::OutOfDate);
        };
        let decision = decide(&dir, &found.slots);
        self.accepted = matches!(decision, Decision::Serve);
        decision
    }

    fn access(&self, what: &'static str, code: u32) -> RecordError {
        let names = self.root.0.iter().map(String::as_str);
        RecordError::Access {
            what,
            key: reg::show(names.chain([self.path_id.to_string().as_str()])),
            code,
        }
    }

    fn read(&self, key: &reg::Key) -> Result<[reg::Value; 2], RecordError> {
        Ok([
            self.read_slot(key, SlotName::A)?,
            self.read_slot(key, SlotName::B)?,
        ])
    }

    fn read_slot(&self, key: &reg::Key, slot: SlotName) -> Result<reg::Value, RecordError> {
        self.faults
            .check(Fault::Read(slot))
            .and_then(|()| key.value(slot.value_name(), MAX_VALUE))
            .map_err(|code| self.access("read", code))
    }

    /// Fails if DPAPI does not decrypt even one of the values.
    fn decode_all(&self, values: &[reg::Value; 2]) -> Result<Slots, RecordError> {
        let [a, b] = values;
        Ok(Slots {
            a: self.decode_slot(a)?,
            b: self.decode_slot(b)?,
        })
    }

    fn decode_slot(&self, value: &reg::Value) -> Result<Slot, RecordError> {
        Ok(match value {
            reg::Value::Absent => Slot::Absent,
            reg::Value::TooLarge => Slot::Unknown("too large"),
            reg::Value::Data { kind, .. } if *kind != REG_BINARY => {
                Slot::Unknown("unknown value type")
            }
            reg::Value::Data { data, .. } => {
                decode(&*self.protector, &self.path_id, data).map_err(RecordError::Protector)?
            }
        })
    }

    fn writable(&self) -> Result<(), Failure> {
        self.blocked
            .map_or(Ok(()), |why| Err(Failure::Refused(why)))
    }

    fn same_session(&self, facts: &StoreFacts) -> Result<(), Failure> {
        if facts.session == self.session {
            Ok(())
        } else {
            Err(Failure::Refused(WRONG_SESSION))
        }
    }

    /// Record `new`, which must be the commit right after the confirmed one: the same store, the
    /// next generation, and linked by its previous root. Repeating the confirmed commit does
    /// nothing. This never replaces a pending record from an older build.
    fn record_next(&mut self, new: &StoreFacts) -> Result<(), Failure> {
        self.writable()?;
        self.same_session(new)?;
        let Some((_, old)) = self.confirmed else {
            return Err(Failure::Refused("there is no record to continue from"));
        };
        let State::Active { generation, root } = old.state else {
            return Err(Failure::Refused(REVIEWING));
        };
        if old.store_id != new.store_id {
            return Err(Failure::Refused("this is another store"));
        }
        if old.state == new.active() {
            return Ok(());
        }
        if generation.checked_add(1) != Some(new.generation) {
            return Err(Failure::Refused("this is not the next generation"));
        }
        if root != new.prev_root {
            return Err(Failure::Refused(
                "this commit is not linked to the recorded one",
            ));
        }
        self.write(new.store_id, new.active())
    }

    fn accepted(&self) -> Result<(), Failure> {
        if self.accepted {
            Ok(())
        } else {
            Err(Failure::Refused("start-up did not accept this store"))
        }
    }

    /// Start-up: record the missing commit that [`Decision::UpdateRecord`] carries. The anchor
    /// must be up to date. Safe to repeat.
    pub(crate) fn update(&mut self, missing: &MissingCommit) -> Result<(), StartError> {
        self.record_next(&missing.0).map_err(StartError)?;
        self.accepted = true;
        Ok(())
    }

    /// **Before** a request writes anything: make sure that `current`, the last known commit, is
    /// recorded and that the next one can be. The anchor must be up to date. Always call this, even
    /// if the last update succeeded. Never call it after this request's own commit, because its
    /// error means that nothing was saved; use [`Self::advance`] there.
    pub(crate) fn catch_up(&mut self, current: &StoreFacts) -> Result<(), NotReady> {
        self.accepted()
            .and_then(|()| self.record_next(current))
            .and_then(|()| self.next_target().map(|_| ()))
            .map_err(NotReady)
    }

    /// **After** a commit and its anchor: record `new`. Safe to repeat.
    pub(crate) fn advance(&mut self, new: &StoreFacts) -> Result<(), Behind> {
        self.accepted()
            .and_then(|()| self.record_next(new))
            .map_err(Behind)
    }

    /// Start-up: delete unusable slots, flush, then write and flush the generation 1 record that
    /// [`Decision::CreateRecord`] carries. Repeating this after any interruption is safe.
    pub(crate) fn create_first(&mut self, first: &FirstRecord) -> Result<(), StartError> {
        self.try_create_first(&first.0).map_err(StartError)?;
        self.accepted = true;
        Ok(())
    }

    fn try_create_first(&mut self, first: &StoreFacts) -> Result<(), Failure> {
        self.writable()?;
        self.same_session(first)?;
        if self.confirmed.is_some() {
            return Err(Failure::Refused("a record already exists"));
        }
        let record = Record {
            store_id: first.store_id,
            seq: 1,
            state: first.active(),
        };
        self.found = None;
        // Before deleting anything: a record that does not fit must not cost the unusable slots.
        let prepared = self.prepare(record.store_id, record.state)?;
        if let Some(key) = &self.key {
            // Look again: never delete a usable record, except the one an earlier attempt set but
            // could not flush.
            let slots = self
                .read(key)
                .and_then(|values| self.decode_all(&values))
                .map_err(Failure::NotWritten)?;
            let blocks = |s: &Slot| match s {
                Slot::Valid(r) => *r != record,
                Slot::NewerVersion(_) | Slot::NewerFormat(_) | Slot::Unknown(_) => true,
                Slot::Absent | Slot::Damaged(_) => false,
            };
            if slots.any(blocks) {
                return Err(Failure::Refused("a record that must be kept appeared"));
            }
            // Even if both are absent: an earlier attempt may have deleted them without flushing.
            self.delete_values(key, [SlotName::A, SlotName::B])
                .map_err(|(what, code)| Failure::Unconfirmed { what, code })?;
        }
        self.faults
            .check(Fault::BeforeFirst)
            .map_err(|code| Failure::Unconfirmed {
                what: "write the first record",
                code,
            })?;
        self.store(prepared)
    }

    /// Where the next record goes. This depends only on the confirmed record, and a failed write
    /// does not change that. A retry therefore uses the same slot.
    fn next_target(&self) -> Result<(SlotName, u64), Failure> {
        match &self.confirmed {
            Some((slot, r)) => {
                let seq = r.seq.checked_add(1).ok_or(Failure::SequenceExhausted)?;
                Ok((slot.other(), seq))
            }
            None => Ok((SlotName::A, 1)),
        }
    }

    /// Protect the next record and check that it fits, **before** any slot, or the registry key,
    /// is touched. Nothing is stored.
    fn prepare(&self, store_id: StoreId, state: State) -> Result<Prepared, Failure> {
        let (slot, seq) = self.next_target()?;
        let record = Record {
            store_id,
            seq,
            state,
        };
        let value = encode(&*self.protector, &store_id, &record.body(&self.path_id))
            .map_err(|e| Failure::NotWritten(RecordError::Protector(e)))?;
        if value.len() > MAX_VALUE {
            // It could not be read back.
            let e = RecordError::Protector(ProtectError::Size);
            return Err(Failure::NotWritten(e));
        }
        Ok(Prepared {
            slot,
            record,
            value,
        })
    }

    /// Protect, set, flush, and only then confirm.
    fn write(&mut self, store_id: StoreId, state: State) -> Result<(), Failure> {
        self.writable()?;
        self.found = None;
        let prepared = self.prepare(store_id, state)?;
        self.store(prepared)
    }

    /// Look at the target slot again, right before it is written. Refuses for good if it holds
    /// anything that this must not replace: something a newer version may have written, or a
    /// record that is not older than the new one, unless it is the last one that this itself
    /// tried to store. If it cannot be read or decrypted, nothing is written either. Like before,
    /// a damaged or missing slot may be replaced, and how far the store may be ahead does not
    /// change: that depends only on the confirmed record.
    ///
    /// **This check and the write are not one atomic step**, and the registry has no such
    /// operation. Other Bridges are kept out by the directory lock. This catches what had already
    /// changed, such as a record from another program or version, but not a change by another
    /// program of the same user in between. It is not protection against tampering by that user,
    /// which is out of scope.
    fn check_target(&mut self, slot: SlotName, record: &Record) -> Result<(), Failure> {
        let Some(key) = &self.key else {
            return Ok(());
        };
        let found = self
            .read_slot(key, slot)
            .and_then(|value| self.decode_slot(&value))
            .map_err(Failure::NotWritten)?;
        let refused = match found {
            Slot::Absent | Slot::Damaged(_) => return Ok(()),
            Slot::Valid(old) if old.seq < record.seq || old == *record => return Ok(()),
            Slot::Valid(old) if self.attempted == Some(old) => return Ok(()),
            Slot::Valid(_) => CHANGED,
            Slot::NewerVersion(_) | Slot::NewerFormat(_) | Slot::Unknown(_) => NEWER,
        };
        self.blocked = Some(refused);
        Err(Failure::Refused(refused))
    }

    /// Check the target once more, set, flush, and only then confirm a prepared record.
    fn store(&mut self, prepared: Prepared) -> Result<(), Failure> {
        let Prepared {
            slot,
            record,
            value,
        } = prepared;
        if self.key.is_none() {
            self.key = reg::walk(&self.root, &self.path_id, &self.user, true)
                .map_err(Failure::NotWritten)?;
        }
        self.check_target(slot, &record)?;
        self.attempted = Some(record);
        let Some(key) = &self.key else {
            return Err(Failure::Refused("the registry key is missing"));
        };
        self.faults
            .check(Fault::Set(slot))
            .and_then(|()| key.set_value(slot.value_name(), &value))
            .map_err(|code| Failure::Unconfirmed {
                what: "set the value",
                code,
            })?;
        self.faults
            .check(Fault::Flush)
            .and_then(|()| key.flush())
            .map_err(|code| Failure::Unconfirmed {
                what: "flush it",
                code,
            })?;
        self.confirmed = Some((slot, record));
        Ok(())
    }

    /// `FORGET`: delete the two values `A` and `B` of this directory's record, and nothing else.
    /// The empty key, the keys above it, the directory, its files and every key file stay.
    ///
    /// Checked again first, under the same directory lock, and nothing is deleted if any check
    /// fails: the directory still holds only the lock file (so a store that was put back is never
    /// left without its record); the key path, walked again from `HKCU\Software`, has no link and
    /// no unsafe permissions at any level and still exists; the key has no subkey and no value
    /// other than `A` and `B`; and both values are byte for byte what was inspected. The lock
    /// keeps other Bridges out. It does not stop other programs of the same user, which are out
    /// of scope and could make a change between these checks and the deletion.
    ///
    /// **Order** ([`forget_order`]): one slot, a flush, the other slot, a flush. Valid records go
    /// first, the older one before the newer one; a damaged value goes last. So whatever survives
    /// a stop at any point, also a power loss, is both values, only the newest valid record, only
    /// a damaged value, or nothing. Never a valid record without a damaged value that may have
    /// been newer than it, or without a newer valid record: an older copy of the store could match
    /// that one. With the directory empty, everything but "nothing" is
    /// [`Decision::StoreRemoved`] again, and "nothing" is a first run. See [`forget_order`] for
    /// what a store that is put back meets in each case.
    ///
    /// This is the last thing this `RecordStore` does with the record, whatever the result. To
    /// continue, also after [`DeleteError::Unknown`], open the record again. That flushes first,
    /// so it settles the outcome. If something is left, the owner must confirm again.
    pub(crate) fn delete(&mut self, permit: ForgetPermit) -> Result<(), DeleteError> {
        if permit.0 != self.session {
            return Err(DeleteError::Refused(WRONG_SESSION));
        }
        if let Some(why) = self.blocked {
            return Err(DeleteError::Refused(why));
        }
        // Taking it means that no new permit can be made, and that the deletion cannot be repeated.
        let (Some(found), Some(key)) = (self.found.take(), &self.key) else {
            return Err(DeleteError::Refused("the record was already changed"));
        };
        self.accepted = false;
        if self.dir.recheck().map_err(DeleteError::Directory)? != Layout::Empty {
            return Err(DeleteError::Refused("the directory is not empty any more"));
        }
        // The path, from the top, without following links. Values are then only read and deleted
        // through the handle that was inspected: if that key was deleted, every call fails.
        if reg::walk(&self.root, &self.path_id, &self.user, false)
            .map_err(DeleteError::Record)?
            .is_none()
        {
            return Err(DeleteError::Refused("the registry key is gone"));
        }
        let (subkeys, names) = key
            .contents()
            .map_err(|code| DeleteError::Record(self.access("list", code)))?;
        let ours = |n: &String| {
            [SlotName::A, SlotName::B]
                .iter()
                .any(|s| s.value_name() == n)
        };
        if subkeys != 0 || !names.iter().all(ours) {
            return Err(DeleteError::Refused(
                "the registry key holds something that this version does not know",
            ));
        }
        if self.read(key).map_err(DeleteError::Record)? != found.values {
            return Err(DeleteError::Refused("the record changed"));
        }
        let [first, last] = forget_order(&found.slots);
        let deleted = self.delete_slot(key, first, Fault::DeleteFlushFirst);
        if let Err((what, code)) =
            deleted.and_then(|()| self.delete_slot(key, last, Fault::DeleteFlush))
        {
            self.blocked = Some(DELETE_UNKNOWN);
            return Err(DeleteError::Unknown { what, code });
        }
        self.confirmed = None;
        self.blocked = Some(DELETED);
        Ok(())
    }

    /// Delete one value, then flush, with `flush` as the fault point of the flush.
    fn delete_slot(
        &self,
        key: &reg::Key,
        slot: SlotName,
        flush: Fault,
    ) -> Result<(), (&'static str, u32)> {
        self.faults
            .check(Fault::Delete(slot))
            .and_then(|()| key.delete_value(slot.value_name()))
            .map_err(|code| ("cannot delete a value", code))?;
        self.faults
            .check(flush)
            .and_then(|()| key.flush())
            .map_err(|code| ("cannot flush the deletion", code))
    }

    fn delete_values(
        &self,
        key: &reg::Key,
        order: [SlotName; 2],
    ) -> Result<(), (&'static str, u32)> {
        for slot in order {
            self.faults
                .check(Fault::Delete(slot))
                .and_then(|()| key.delete_value(slot.value_name()))
                .map_err(|code| ("cannot delete a value", code))?;
        }
        self.faults
            .check(Fault::DeleteFlush)
            .and_then(|()| key.flush())
            .map_err(|code| ("cannot flush the deletion", code))
    }
}

/// The order in which `FORGET` deletes the two slots: valid records first, the older one before
/// the newer one ([`Record::order`]; on a tie `A` first), then an absent value (deleting it does
/// nothing), and a damaged value last. Values that block a deletion ([`Slots::protected`]) never
/// get here; they would go last as well.
///
/// The newest valid record alone cannot choose: [`Slots::newest`] skips a damaged value, which
/// may have held a newer generation. Deleting that one first could leave only the older valid
/// record, and a copy of the store that matches it would be served, although the same pair
/// refused it before (`DamagedSlot`).
///
/// What is left after the first deletion and its flush (a stop before that flush leaves that or
/// both values), and what a start or `recover` does then, with the directory still empty and with
/// a store put back. N is the generation of the valid record. "As before" means what the pair did
/// before `FORGET`. These rows are tested with real stops in `store/recovery/tests.rs`.
///
/// | Slots (either way round) | First | Left | Empty directory | Store put back |
/// |---|---|---|---|---|
/// | valid N-1, valid N | N-1 | valid N | `StoreRemoved` | N: `Serve`, N+1 linked: `UpdateRecord` (as before); older: `Mismatch` |
/// | valid N, damaged | valid | damaged | `StoreRemoved` | past generation 1: `NoReadableRecord`, also N (was `DamagedSlot`) and N+1 (was `UpdateRecord`) |
/// | damaged, damaged | `A` | damaged | `StoreRemoved` | past generation 1: `NoReadableRecord` (as before) |
/// | valid, absent | valid | nothing | first run | past generation 1: `NoRecord` |
/// | damaged, absent | absent | damaged | `StoreRemoved` | past generation 1: `NoReadableRecord` (as before) |
/// | active, newer pending | active | pending | `StoreRemoved` | `RecoveryUnfinished`, or `DifferentStore` (as before) |
/// | pending, newer active | pending | active | `StoreRemoved` | as "valid N-1, valid N" (as before if the active one follows) |
/// | two valid records never written together | the one that sorts older | the other | `StoreRemoved` | a copy that matches what is left: `Serve`; it was `ImpossibleSlots` or `DifferentStore` |
///
/// After both deletions nothing is left: a first run, and a copy past generation 1 is `NoRecord`.
/// A copy at generation 1 is accepted (`CreateRecord`) wherever no valid record is left. That is
/// by design: generation 1 holds no device and no emergency lock.
///
/// The last row is the only one where a stop lets a copy pass that the pair refused. This program
/// never writes such a pair: only a program error or tampering by the same user, which is out of
/// scope, can. A stop between two deletions cannot be ruled out for any pair: the registry has no
/// transaction that this could use.
fn forget_order(slots: &Slots) -> [SlotName; 2] {
    // Lower goes first.
    let rank = |slot: &Slot| match slot {
        Slot::Valid(record) => (0, record.order()),
        Slot::Absent => (1, (0, 0)),
        Slot::Damaged(_) | Slot::NewerVersion(_) | Slot::NewerFormat(_) | Slot::Unknown(_) => {
            (2, (0, 0))
        }
    };
    if rank(&slots.b) < rank(&slots.a) {
        [SlotName::B, SlotName::A]
    } else {
        [SlotName::A, SlotName::B]
    }
}

impl fmt::Debug for RecordStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordStore")
            .field("path_id", &self.path_id.to_string())
            .field("blocked", &self.blocked)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------- registry

/// The few registry calls needed here. Errors are Windows error codes. Only
/// `ERROR_FILE_NOT_FOUND` counts as "does not exist".
pub(crate) mod reg {
    use super::{
        KEY_CREATE_SUB_KEY, KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE, Object, PathId, REG_BINARY,
        RecordError, RecordRoot, SOFTWARE, Sid, acl,
    };
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_DATA, ERROR_MORE_DATA,
        ERROR_SUCCESS,
    };
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION};
    use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, REG_OPTION_NON_VOLATILE, REG_OPTION_OPEN_LINK, RegCloseKey,
        RegCreateKeyExW, RegDeleteValueW, RegEnumValueW, RegFlushKey, RegGetKeySecurity,
        RegOpenKeyExW, RegQueryInfoKeyW, RegQueryValueExW, RegSetValueExW,
    };

    /// An open key. Never a predefined one, so closing it is always right.
    pub struct Key(pub(super) HKEY);

    // SAFETY: a registry handle belongs to the process, not to a thread, and `Key` is its only
    // owner. It is not `Sync`, so it is never used by two threads at once.
    #[allow(unsafe_code)]
    unsafe impl Send for Key {}

    impl Drop for Key {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            // SAFETY: `self.0` is an open handle that we own, and it is closed only here.
            unsafe { RegCloseKey(self.0) };
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum Value {
        Absent,
        TooLarge,
        Data { kind: u32, data: Vec<u8> },
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn check(code: u32) -> Result<(), u32> {
        if code == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(code)
        }
    }

    pub fn show<'a>(names: impl Iterator<Item = &'a str>) -> String {
        names.fold(format!(r"HKCU\{SOFTWARE}"), |path, n| path + "\\" + n)
    }

    impl Key {
        /// Open one key below `parent` (or HKCU). A symbolic link is opened itself, never
        /// followed.
        #[allow(unsafe_code)]
        pub fn open(parent: Option<&Self>, name: &str, access: u32) -> Result<Option<Self>, u32> {
            let name = wide(name);
            let mut key = null_mut();
            // SAFETY: the parent is predefined or kept open by `parent`. `name` is NUL-terminated
            // and outlives the call, and `key` is writable.
            let code = unsafe {
                RegOpenKeyExW(
                    parent.map_or(HKEY_CURRENT_USER, |p| p.0),
                    name.as_ptr(),
                    REG_OPTION_OPEN_LINK,
                    access,
                    &mut key,
                )
            };
            match code {
                ERROR_SUCCESS => Ok(Some(Self(key))),
                ERROR_FILE_NOT_FOUND => Ok(None),
                code => Err(code),
            }
        }

        /// Create one key below this one. It inherits this key's ACL. The handle is dropped: the
        /// caller opens the key again with [`Self::open`], which does not follow links.
        ///
        /// `RegCreateKeyExW` is documented to need `KEY_CREATE_SUB_KEY` on the parent, but also to
        /// check the parent's ACL instead of the rights of the handle. A read-only handle really
        /// is enough; a test shows that. Still, ask for the documented right, and only here:
        /// reading must not need it. An empty name opens the same key again, not the same path, so
        /// the key that was checked cannot be swapped.
        #[allow(unsafe_code)]
        fn create(&self, name: &str) -> Result<(), u32> {
            let parent = Self::open(Some(self), "", KEY_CREATE_SUB_KEY)?;
            let parent = parent.ok_or(ERROR_FILE_NOT_FOUND)?;
            let name = wide(name);
            let mut key = null_mut();
            // SAFETY: `parent` stays open during the call. `name` is NUL-terminated and outlives
            // the call, `key` is writable, and the optional pointers are null.
            check(unsafe {
                RegCreateKeyExW(
                    parent.0,
                    name.as_ptr(),
                    0,
                    null(),
                    REG_OPTION_NON_VOLATILE,
                    READ_CONTROL,
                    null(),
                    &mut key,
                    null_mut(),
                )
            })?;
            drop(Self(key));
            Ok(())
        }

        /// Read a value of at most `max` bytes. The buffer only grows, up to that limit, so a
        /// value that changes between two calls cannot overflow it or loop forever.
        #[allow(unsafe_code)]
        pub fn value(&self, name: &str, max: usize) -> Result<Value, u32> {
            let name = wide(name);
            let mut data = vec![0u8; max.min(512)];
            loop {
                let (mut kind, mut len) = (0, data.len() as u32);
                // SAFETY: `self` keeps the key open. `name` is NUL-terminated, `data` is writable
                // for `len` bytes, and `kind` and `len` are writable.
                let code = unsafe {
                    RegQueryValueExW(
                        self.0,
                        name.as_ptr(),
                        null(),
                        &mut kind,
                        data.as_mut_ptr(),
                        &mut len,
                    )
                };
                let len = len as usize;
                match code {
                    ERROR_SUCCESS if len <= data.len() => {
                        data.truncate(len);
                        return Ok(Value::Data { kind, data });
                    }
                    ERROR_SUCCESS => return Err(ERROR_INVALID_DATA),
                    ERROR_FILE_NOT_FOUND => return Ok(Value::Absent),
                    ERROR_MORE_DATA if data.len() >= max => return Ok(Value::TooLarge),
                    ERROR_MORE_DATA => data.resize(len.max(data.len() * 2).min(max), 0),
                    code => return Err(code),
                }
            }
        }

        #[allow(unsafe_code)]
        pub fn set_value(&self, name: &str, data: &[u8]) -> Result<(), u32> {
            let name = wide(name);
            let len = u32::try_from(data.len()).map_err(|_| ERROR_INVALID_DATA)?;
            // SAFETY: `self` keeps the key open. `name` is NUL-terminated, `data` is readable for
            // `len` bytes, and both outlive the call.
            check(unsafe {
                RegSetValueExW(self.0, name.as_ptr(), 0, REG_BINARY, data.as_ptr(), len)
            })
        }

        /// Also succeeds if the value does not exist.
        #[allow(unsafe_code)]
        pub fn delete_value(&self, name: &str) -> Result<(), u32> {
            let name = wide(name);
            // SAFETY: `self` keeps the key open; `name` is NUL-terminated and outlives the call.
            match unsafe { RegDeleteValueW(self.0, name.as_ptr()) } {
                ERROR_FILE_NOT_FOUND => Ok(()),
                code => check(code),
            }
        }

        /// The number of subkeys, and the names of all values. Fails if they change while they are
        /// listed. Needs `KEY_QUERY_VALUE`.
        #[allow(unsafe_code)]
        pub fn contents(&self) -> Result<(u32, Vec<String>), u32> {
            let (mut subkeys, mut values, mut longest) = (0u32, 0u32, 0u32);
            // SAFETY: `self` keeps the key open, the three counts are writable, and every other
            // pointer is null, which the function allows.
            check(unsafe {
                RegQueryInfoKeyW(
                    self.0,
                    null_mut(),
                    null_mut(),
                    null(),
                    &mut subkeys,
                    null_mut(),
                    null_mut(),
                    &mut values,
                    &mut longest,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            })?;
            let mut names = Vec::new();
            for index in 0..values {
                // The length is in characters, without the terminating NUL.
                let mut name = vec![0u16; longest as usize + 1];
                let mut len = name.len() as u32;
                // SAFETY: `name` is writable for `len` characters, `len` is writable, and the
                // optional pointers are null.
                let code = unsafe {
                    RegEnumValueW(
                        self.0,
                        index,
                        name.as_mut_ptr(),
                        &mut len,
                        null(),
                        null_mut(),
                        null_mut(),
                        null_mut(),
                    )
                };
                // `ERROR_NO_MORE_ITEMS` and `ERROR_MORE_DATA`: fewer values, or a longer name, than
                // a moment ago. It changed, which is an error like any other.
                if code != ERROR_SUCCESS {
                    return Err(code);
                }
                names.push(String::from_utf16_lossy(&name[..len as usize]));
            }
            Ok((subkeys, names))
        }

        /// Returns only after the whole hive was written to its file.
        #[allow(unsafe_code)]
        pub fn flush(&self) -> Result<(), u32> {
            // SAFETY: `self` keeps the key open.
            check(unsafe { RegFlushKey(self.0) })
        }

        /// Owner and DACL. Same growing buffer as in [`Self::value`]; `u32` keeps it aligned.
        #[allow(unsafe_code)]
        pub fn security(&self) -> Result<Vec<u8>, u32> {
            let mut buf = vec![0u32; 128];
            while buf.len() <= 64 * 1024 {
                let mut len = (buf.len() * 4) as u32;
                // SAFETY: `self` keeps the key open, `buf` is writable for `len` bytes, and `len`
                // is writable.
                let code = unsafe {
                    RegGetKeySecurity(
                        self.0,
                        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                        buf.as_mut_ptr().cast(),
                        &mut len,
                    )
                };
                match code {
                    // `len` is only documented for the too-small case, so keep the whole zeroed
                    // buffer. The parser uses only what the descriptor refers to.
                    ERROR_SUCCESS => return Ok(buf.iter().flat_map(|w| w.to_ne_bytes()).collect()),
                    ERROR_INSUFFICIENT_BUFFER => {
                        let needed = (len as usize).div_ceil(4);
                        buf.resize(needed.max(buf.len() * 2), 0);
                    }
                    code => return Err(code),
                }
            }
            Err(ERROR_INSUFFICIENT_BUFFER)
        }
    }

    /// Open the record's key one name at a time from `HKCU\Software`, checking each key on its
    /// own handle. Returns `None` if a key does not exist and `create` is false. A new key is
    /// opened again and checked like any other.
    pub fn walk(
        root: &RecordRoot,
        path_id: &PathId,
        user: &Sid,
        create: bool,
    ) -> Result<Option<Key>, RecordError> {
        let id = path_id.to_string();
        let names: Vec<&str> = root.0.iter().map(String::as_str).chain([&*id]).collect();
        let access = |what, depth: usize, code| RecordError::Access {
            what,
            key: show(names[..depth].iter().copied()),
            code,
        };
        let verify = |key: &Key, depth: usize| {
            // A link to another key is a REG_LINK value with this name. Refuse it whatever its
            // type is, and refuse if that cannot be checked.
            match key.value("SymbolicLinkValue", 512) {
                Ok(Value::Absent) => {}
                Ok(_) => return Err(RecordError::Link(show(names[..depth].iter().copied()))),
                Err(code) => return Err(access("inspect", depth, code)),
            }
            let sd = key
                .security()
                .map_err(|code| access("read the permissions of", depth, code))?;
            acl::check_sd(Object::RegistryKey, &sd, user).map_err(|violation| {
                RecordError::Permissions {
                    key: show(names[..depth].iter().copied()),
                    violation,
                }
            })
        };
        let read = READ_CONTROL | KEY_READ;
        let mut key = Key::open(None, SOFTWARE, read)
            .and_then(|k| k.ok_or(ERROR_FILE_NOT_FOUND))
            .map_err(|code| access("open", 0, code))?;
        verify(&key, 0)?;
        for (i, name) in names.iter().enumerate() {
            let depth = i + 1;
            // Asking for write access here means that a missing permission shows up at start-up.
            let rights = if depth == names.len() {
                READ_CONTROL | KEY_QUERY_VALUE | KEY_SET_VALUE
            } else {
                read
            };
            let open = || Key::open(Some(&key), name, rights);
            let mut next = open().map_err(|code| access("open", depth, code))?;
            if next.is_none() {
                if !create {
                    return Ok(None);
                }
                key.create(name)
                    .map_err(|code| access("create", depth, code))?;
                next = open().map_err(|code| access("open", depth, code))?;
            }
            let next = next.ok_or_else(|| access("open", depth, ERROR_FILE_NOT_FOUND))?;
            verify(&next, depth)?;
            key = next;
        }
        Ok(Some(key))
    }
}

#[cfg(test)]
mod tests;
