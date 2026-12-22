//! Rollback record tests: real DPAPI and the real registry, but only below a fresh
//! `HKCU\Software\AGETTALK-Test-<random>` (see [`TestKey`]).
//!
//! Generations 0 to 9 use the roots of a real chain of commits (see [`chain`]), not made-up
//! values. The tests in the "real stores" and "start-up" sections use complete stores on disk, and
//! the ones that stop or kill a start use the real `Store::open`.
//!
//! Killing a process shows what survives in the registry that Windows still holds in memory. It
//! says nothing about power loss.

use std::collections::{BTreeMap, HashSet};
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::{Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant};

use super::*;
use crate::acl::tests::STRANGER;
use crate::acl::{CheckedDir, Rule};
use crate::db::{self, Step};
use crate::protect::platform_protector;
use crate::seal::Sealer;
use crate::store::{FaultPoint, Opened, STORE_DIR, Store, StoreOptions};
use crate::test_support::{KEY_PREFIX, TestRoot};
use bridge_security::update::{UpdateState, Version};
use time::OffsetDateTime;
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_KEY_DELETED, ERROR_SUCCESS};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{DELETE, READ_CONTROL, WRITE_DAC};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_ALL_ACCESS, KEY_CREATE_LINK, KEY_CREATE_SUB_KEY, KEY_READ,
    REG_BINARY, REG_LINK, REG_NONE, REG_OPTION_CREATE_LINK, REG_SZ, RegCreateKeyExW,
    RegDeleteTreeW, RegOpenKeyExW, RegSetKeySecurity, RegSetValueExW,
};
use zeroize::Zeroizing;

use Decision::{CreateRecord, FirstRun, Refuse, Review, Serve, StoreRemoved, UpdateRecord};
use SlotName::{A, B};

const ID: StoreId = [0x11; STORE_ID_LEN];
const OTHER_ID: StoreId = [0x22; STORE_ID_LEN];
/// Only for tests that use neither the registry nor a directory.
const PATH: PathId = PathId([0x33; 32]);
/// Never given to a real [`RecordStore`].
const NO_SESSION: Session = Session(0);
const EMPTY: DirFacts = DirFacts::Empty(EmptyDir {
    session: NO_SESSION,
    path_id: PATH,
});
/// An injected registry error (`ERROR_REGISTRY_IO_FAILED`).
const BROKEN: u32 = 1016;

// ------------------------------------------------------------------ helpers

/// A test key and a private data directory, both from the shared [`TestRoot`], which deletes them
/// afterwards. No key is created up front. The directory is checked and locked for real, so only one
/// [`RecordStore`] can be open at a time.
struct TestKey {
    name: String,
    id: PathId,
    dirs: TestRoot,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn verified(data: &Path) -> VerifiedDir {
    let dir = CheckedDir::prepare(data).unwrap();
    dir.lock().unwrap().check_contents().unwrap()
}

impl TestKey {
    /// The data directory is empty.
    fn empty() -> Self {
        let dirs = TestRoot::new();
        Self {
            name: dirs.key_name(),
            id: verified(&dirs.data()).path_id(),
            dirs,
        }
    }

    /// The data directory holds a `store` directory. Nothing here looks inside it.
    fn new() -> Self {
        let t = Self::empty();
        std::fs::create_dir(t.data().join(STORE_DIR)).unwrap();
        t
    }

    fn data(&self) -> PathBuf {
        self.dirs.data()
    }

    fn root_text(&self) -> String {
        self.dirs.record_root()
    }

    fn root(&self) -> RecordRoot {
        RecordRoot::parse(&self.root_text()).unwrap()
    }

    /// The names below `HKCU\Software`, down to the record of this directory.
    fn names(&self) -> Vec<String> {
        let mut names = self.root().0;
        names.push(self.id.to_string());
        names
    }

    /// How errors name the key at this depth.
    fn shown(&self, depth: usize) -> String {
        reg::show(self.names()[..depth].iter().map(String::as_str))
    }

    /// Open the key at this depth: 0 is `Software`, 1 the test key itself, 4 the record.
    fn key(&self, depth: usize, access: u32) -> Option<reg::Key> {
        let mut key = reg::Key::open(None, SOFTWARE, KEY_READ).unwrap().unwrap();
        for (i, name) in self.names()[..depth].iter().enumerate() {
            let access = if i + 1 == depth { access } else { KEY_READ };
            key = reg::Key::open(Some(&key), name, access).unwrap()?;
        }
        Some(key)
    }

    fn walk(&self, create: bool) -> Result<Option<reg::Key>, RecordError> {
        reg::walk(
            &self.root(),
            &self.id,
            &acl::current_user().unwrap(),
            create,
        )
    }

    /// Store raw bytes in a slot. The production code creates the keys.
    fn put(&self, slot: SlotName, value: &[u8]) {
        let key = self.walk(true).unwrap().unwrap();
        key.set_value(slot.value_name(), value).unwrap();
    }

    fn put_kind(&self, slot: SlotName, kind: u32, value: &[u8]) {
        self.put_kind_named(slot.value_name(), kind, value);
    }

    /// A subkey of the record's key, which no version writes.
    fn subkey(&self, name: &str) {
        let key = self.walk(true).unwrap().unwrap();
        assert_eq!(raw_create(&key, name), ERROR_SUCCESS);
    }

    /// Any value of the record's key, also one that no version writes.
    #[allow(unsafe_code)]
    fn put_kind_named(&self, name: &str, kind: u32, value: &[u8]) {
        let key = self.walk(true).unwrap().unwrap();
        let (name, len) = (wide(name), value.len() as u32);
        // SAFETY: the key is open, the name is NUL-terminated, and the data has the given length.
        let code = unsafe { RegSetValueExW(key.0, name.as_ptr(), 0, kind, value.as_ptr(), len) };
        assert_eq!(code, ERROR_SUCCESS);
    }

    fn put_record(&self, slot: SlotName, record: &Record) {
        self.put(slot, &blob(record, &self.id));
    }

    fn raw(&self, slot: SlotName) -> Option<Vec<u8>> {
        match self.key(4, KEY_READ)?.value(slot.value_name(), 64 * 1024) {
            Ok(reg::Value::Data { data, .. }) => Some(data),
            Ok(reg::Value::Absent) => None,
            _ => panic!("cannot read the slot"),
        }
    }

    fn both(&self) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        (self.raw(A), self.raw(B))
    }

    /// Read valid, absent or damaged slots without opening the record, which may still be open.
    fn peek(&self) -> Slots {
        let protector = platform_protector().unwrap();
        let slot = |s| match self.raw(s) {
            Some(value) => decode(&*protector, &self.id, &value).unwrap(),
            None => Slot::Absent,
        };
        Slots {
            a: slot(A),
            b: slot(B),
        }
    }

    fn open_with(&self, protector: Arc<dyn KeyProtector>) -> Result<RecordStore, RecordError> {
        RecordStore::open(verified(&self.data()), self.root(), protector)
    }

    fn open(&self) -> RecordStore {
        self.open_with(platform_protector().unwrap()).unwrap()
    }

    fn slots(&self) -> Slots {
        slots(&self.open())
    }

    /// Open, and let start-up accept the store at this generation.
    fn serve(&self, generation: u64) -> RecordStore {
        let mut s = self.open();
        assert_eq!(decide_at(&mut s, generation), serving());
        s
    }

    fn open_err(&self) -> RecordError {
        self.open_with(platform_protector().unwrap())
            .expect_err("the record had to be refused")
    }

    fn open_faults(
        &self,
        hook: impl Fn(Fault) -> Result<(), u32> + Send + Sync + 'static,
    ) -> Result<RecordStore, RecordError> {
        open_faults(&self.data(), self.root(), hook)
    }

    /// Open with a fault that can be switched on, and a log of every point reached after opening.
    fn open_switch(&self, point: Fault) -> (RecordStore, Arc<AtomicBool>, Arc<Mutex<Vec<Fault>>>) {
        let on = Arc::new(AtomicBool::new(false));
        let log: Arc<Mutex<Vec<Fault>>> = Arc::default();
        let (o, l) = (on.clone(), log.clone());
        let opened = self.open_faults(move |p| {
            l.lock().unwrap().push(p);
            if p == point && o.load(Ordering::SeqCst) {
                Err(BROKEN)
            } else {
                Ok(())
            }
        });
        log.lock().unwrap().clear();
        (opened.unwrap(), on, log)
    }

    #[allow(unsafe_code)]
    fn set_dacl(&self, depth: usize, sddl: &str) {
        assert!((1..=4).contains(&depth), "only keys of this test");
        let key = self.key(depth, WRITE_DAC).unwrap();
        let new = acl::LocalSd::from_sddl(sddl).unwrap();
        // SAFETY: `key` is open, and the descriptor outlives the call.
        let code = unsafe {
            RegSetKeySecurity(
                key.0,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                new.as_ptr(),
            )
        };
        assert_eq!(code, ERROR_SUCCESS);
    }

    fn security(&self, depth: usize) -> Vec<u8> {
        self.key(depth, READ_CONTROL).unwrap().security().unwrap()
    }

    /// Delete the key at this depth (never the test key itself) and everything below it.
    #[allow(unsafe_code)]
    fn delete_key(&self, depth: usize) {
        assert!((2..=4).contains(&depth));
        let parent = self.key(depth - 1, KEY_ALL_ACCESS).unwrap();
        let name = wide(&self.names()[depth - 1]);
        // SAFETY: the parent is open and the name is NUL-terminated.
        let code = unsafe { RegDeleteTreeW(parent.0, name.as_ptr()) };
        assert_eq!(code, ERROR_SUCCESS);
    }
}

fn open_faults(
    data: &Path,
    root: RecordRoot,
    hook: impl Fn(Fault) -> Result<(), u32> + Send + Sync + 'static,
) -> Result<RecordStore, RecordError> {
    let faults = Faults {
        hook: Some(Arc::new(hook)),
    };
    let protector = platform_protector().unwrap();
    RecordStore::open_with(verified(data), root, protector, faults)
}

/// The slots as they were when this record was opened.
fn slots(s: &RecordStore) -> Slots {
    s.found.as_ref().unwrap().slots
}

/// Start-up with a valid store at this generation.
fn decide_at(s: &mut RecordStore, generation: u64) -> Decision {
    let facts = facts(s, generation);
    s.decide(Some(StoreCheck::Valid(facts)))
}

/// [`decide`] for a valid store at this generation.
#[track_caller]
fn decide_valid(generation: u64, slots: &Slots) -> Decision {
    decide(&valid(generation), slots)
}

fn serving() -> Decision {
    Serve
}

fn reviewing(why: ReviewReason) -> Decision {
    Review(why)
}

/// Generations 1 to 9 of a real store: `db::initialize`, then ordinary commits. The seal uses
/// random nonces, so the roots are different in every process.
fn chain() -> &'static [Index] {
    static CHAIN: OnceLock<Vec<Index>> = OnceLock::new();
    CHAIN.get_or_init(|| {
        let sealer = Sealer::new(&[7; 32], ID).unwrap();
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        let state = db::State {
            identity: db::IdentityRow {
                bridge_id: "bridge".into(),
                server_spki: "server".into(),
                device_ca_spki: "ca".into(),
                device_ca_cert: "cert".into(),
            },
            devices: BTreeMap::new(),
            emergency_locked: false,
            update: UpdateState {
                installed_version: Version(0, 1, 0),
                highest_counter: 0,
                floor_version: Version(0, 0, 0),
            },
            rooms: Default::default(),
            network: Default::default(),
            exec_profiles: Default::default(),
            history: None,
            cert_grace: Default::default(),
            last_seen: Default::default(),
            retention: Default::default(),
            desktop_vm: Default::default(),
            key_change: Default::default(),
            ai: Default::default(),
            orch: Default::default(),
            browser: Default::default(),
        };
        let mut snap = db::initialize(&mut conn, &sealer, db::SCHEMA, state).unwrap();
        let mut all = vec![snap.index.clone()];
        while all.len() < 9 {
            let mut next = snap.state.clone();
            next.emergency_locked = !next.emergency_locked;
            (snap, _) = db::prepare_next(&sealer, 1, &snap, next, &[]).unwrap();
            all.push(snap.index.clone());
        }
        for (n, index) in all.iter().enumerate() {
            assert_eq!(index.generation, n as u64 + 1);
        }
        all
    })
}

/// 0 stands for what generation 1 of a real store has as its previous root. Only generations that
/// a test cannot reach with real commits get a made-up root.
fn root(n: u64) -> Hash {
    match usize::try_from(n) {
        Ok(0) => chain()[0].prev_root,
        Ok(n @ 1..=9) => chain()[n - 1].root(),
        _ => {
            let mut h = [0xaa; 32];
            h[..8].copy_from_slice(&n.to_be_bytes());
            h
        }
    }
}

fn active(seq: u64, generation: u64) -> Record {
    Record {
        store_id: ID,
        seq,
        state: State::Active {
            generation,
            root: root(generation),
        },
    }
}

fn pending(seq: u64) -> Record {
    Record {
        store_id: ID,
        seq,
        state: State::ReviewPending,
    }
}

fn foreign(record: Record) -> Record {
    Record {
        store_id: OTHER_ID,
        ..record
    }
}

/// A stored value (right magic, right checksum, real DPAPI) around this body.
fn wrap(body: &[u8]) -> Vec<u8> {
    encode(&*platform_protector().unwrap(), &ID, body).unwrap()
}

/// A stored value, as the production code writes it.
fn blob(record: &Record, path: &PathId) -> Vec<u8> {
    let protector = platform_protector().unwrap();
    encode(&*protector, &record.store_id, &record.body(path)).unwrap()
}

/// The raw DPAPI blob inside a stored value. Only for values made by [`blob`].
fn raw_blob(value: &[u8]) -> &[u8] {
    &value[MAGIC.len() + CHECKSUM_LEN..]
}

/// A stored value around any blob: the right magic and the right checksum, whatever the blob is.
fn framed(blob: &[u8]) -> Vec<u8> {
    [MAGIC, &checksum(blob), blob].concat()
}

/// A valid store at this generation, linked to the previous one.
fn store(generation: u64) -> StoreFacts {
    StoreFacts {
        session: NO_SESSION,
        store_id: ID,
        generation,
        root: root(generation),
        prev_root: root(generation.wrapping_sub(1)),
    }
}

/// The same, for this open record. Real generations go through the production constructor.
fn facts(s: &RecordStore, generation: u64) -> StoreFacts {
    let made = StoreFacts {
        session: s.session,
        ..store(generation)
    };
    if let Some(index) = chain().iter().find(|i| i.generation == generation) {
        assert_eq!(s.facts(ID, index), made, "the fixture is not a real store");
    }
    made
}

fn valid(generation: u64) -> DirFacts {
    DirFacts::Valid(store(generation))
}

fn first() -> Decision {
    CreateRecord(FirstRecord(store(1)))
}

fn missing(generation: u64) -> Decision {
    UpdateRecord(MissingCommit(store(generation)))
}

fn removed() -> Decision {
    StoreRemoved(ForgetRequest(EmptyDir {
        session: NO_SESSION,
        path_id: PATH,
    }))
}

/// Store `state` as the next record through the private write path, which only tests can reach
/// this way. No production code writes anything but the next commit (or the first record) any
/// more; this stands for what an older development build wrote, such as a pending review, and
/// for tests of the write path itself.
fn write_raw(s: &mut RecordStore, state: State) -> Result<(), Failure> {
    s.write(ID, state)
}

/// The state of [`active`] at this generation.
fn active_at(generation: u64) -> State {
    State::Active {
        generation,
        root: root(generation),
    }
}

/// Create the first record of a generation 1 store, the way start-up does.
fn create(s: &mut RecordStore) {
    let CreateRecord(permit) = decide_at(s, 1) else {
        panic!("the record must be created");
    };
    s.create_first(&permit).unwrap();
}

trait Reason {
    fn failure(&self) -> &Failure;
}

impl Reason for Behind {
    fn failure(&self) -> &Failure {
        &self.0
    }
}

impl Reason for NotReady {
    fn failure(&self) -> &Failure {
        &self.0
    }
}

impl Reason for Failure {
    fn failure(&self) -> &Failure {
        self
    }
}

impl Reason for StartError {
    fn failure(&self) -> &Failure {
        &self.0
    }
}

/// Refused with this reason (a part of it), and not worth a retry.
#[track_caller]
fn assert_refused<E: Reason + fmt::Debug>(result: Result<(), E>, reason: &str) {
    match result.as_ref().map_err(Reason::failure) {
        Err(f @ Failure::Refused(why)) if why.contains(reason) => assert!(!f.can_retry()),
        _ => panic!("expected '{reason}', got {result:?}"),
    }
}

// ------------------------------------------------------------------ format

#[test]
fn the_format_is_exact() {
    let mut want = vec![1, 1];
    want.extend([0x33; 32]);
    want.extend([0, 0, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 0, 0, 3, 4]);
    want.extend(root(0x0304));
    assert_eq!(want.len(), 82);
    assert_eq!(active(0x0102, 0x0304).body(&PATH), want);
    let mut want = vec![1, 2];
    want.extend([0x33; 32]);
    want.extend([0, 0, 0, 0, 0, 0, 0, 7]);
    want.extend([0; 40]);
    assert_eq!(pending(7).body(&PATH), want);

    // The stored value: `AGTREC01 || SHA-256(domain || blob) || blob`, where the blob is DPAPI over
    // label, 0, store id and body. (Replaces the old check of the `AGTKEY01` layout: the record
    // format changed, the inner contents did not.)
    let value = blob(&active(1, 1), &PATH);
    assert_eq!(&value[..8], b"AGTREC01");
    assert!(MAGIC.starts_with(MAGIC_PREFIX) && MAGIC.len() == MAGIC_PREFIX.len() + 2);
    let sealed = &value[8 + 32..];
    // The checksum, with a SHA-256 from another crate than the production code uses.
    let mut hashed = b"agettalk-rollback-record-checksum-v1\0".to_vec();
    hashed.extend(sealed);
    assert_eq!(value[8..8 + 32], bridge_security::rng::sha256(&hashed));
    let plain = platform_protector()
        .unwrap()
        .unprotect(KeyPurpose::RollbackRecord, sealed)
        .unwrap();
    let mut want = b"rollback-record\0".to_vec();
    want.extend(ID);
    want.extend(active(1, 1).body(&PATH));
    assert_eq!(*plain, want);
    assert!(value.len() < MAX_VALUE / 2, "{}", value.len());
}

/// The checksum against values that were calculated **without this code**, with Node.js 20
/// (`crypto.createHash('sha256')`) over the domain string, a NUL byte, and the blob:
///
/// ```js
/// const dom = Buffer.from('agettalk-rollback-record-checksum-v1\0', 'latin1');
/// const blob = Buffer.from(Array.from({length: 100}, (_, i) => i)); // bytes 0, 1, ... 99
/// crypto.createHash('sha256').update(Buffer.concat([dom, blob])).digest('hex');
/// ```
///
/// The blobs are made up, not DPAPI output. A hash without the domain string differs.
#[test]
fn the_checksum_matches_a_vector_calculated_elsewhere() {
    let hex = |sum: [u8; 32]| sum.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let counted: Vec<u8> = (0..100).collect();
    let vectors: [(&[u8], &str); 3] = [
        (
            &counted,
            "82d2afe097f7dc37a0e5e34785e352d93a3719353076da25189c0918e1c18ac4",
        ),
        (
            b"abc",
            "a343f61344c500eb7fb405fe6e255ce8dd1e95a1fd04af92d622742eb9dc805e",
        ),
        (
            b"",
            "6caef6bbcb6b780981111a1bd5334a3688910e007c2abfad096bf39964cfef84",
        ),
    ];
    for (blob, want) in vectors {
        assert_eq!(hex(checksum(blob)), want);
    }
    // Without the domain string, the hash of the first blob would be this one.
    let plain = "bce0aff19cf5aa6a7469a30d61d04e4376e4bbf6381052ee9e7f33925c954d52";
    assert_eq!(hex(bridge_security::rng::sha256(&counted)), plain);
    assert_ne!(hex(checksum(&counted)), plain);

    // The whole stored value, with a protector that returns exactly that blob.
    let spy = Spy::new();
    *spy.fixed.lock().unwrap() = Some(counted.clone());
    let value = encode(&*spy, &ID, &active(1, 1).body(&PATH)).unwrap();
    let mut want = b"AGTREC01".to_vec();
    want.extend(
        "82d2afe097f7dc37a0e5e34785e352d93a3719353076da25189c0918e1c18ac4"
            .as_bytes()
            .chunks(2)
            .map(|h| u8::from_str_radix(std::str::from_utf8(h).unwrap(), 16).unwrap()),
    );
    want.extend(&counted);
    assert_eq!(value, want);
    assert_eq!(value.len(), 8 + 32 + 100);
}

/// Each bad value goes through the real registry into slot A. Slot B must stay readable. Only
/// what neither a newer version nor a temporary failure can cause is damage. (The values that are
/// damaged because of the checksum are in [`damaged_values`].)
#[test]
fn only_certain_damage_counts_as_damaged() {
    let t = TestKey::new();
    let good = blob(&active(5, 5), &t.id);
    t.put(B, &good);
    let expect = |what: &str, value: &[u8], want: Slot| {
        t.put(A, value);
        let slots = t.slots();
        assert_eq!(slots.a, want, "{what}");
        assert_eq!(slots.b, Slot::Valid(active(5, 5)), "{what}");
    };
    let newest = blob(&active(6, 6), &t.id);
    expect("good", &newest, Slot::Valid(active(6, 6)));

    let not_ours = Slot::Damaged("not a rollback record");
    expect("empty", b"", not_ours);
    expect("zeros", &[0; 300], not_ours);
    expect("no magic", &good[8..], not_ours);
    expect("another program", b"something else", not_ours);
    for len in 1..8 {
        expect("cut inside the magic", &good[..len], not_ours);
    }
    // Changed with the format: a value in the old `AGTKEY01` format is not ours, so it is damaged.
    let old_format = [&b"AGTKEY01"[..], raw_blob(&good)].concat();
    expect("the old key file format", &old_format, not_ours);
    let copied = blob(&active(6, 6), &PATH);
    let elsewhere = Slot::Damaged("belongs to another path");
    expect("a complete copy from another path", &copied, elsewhere);
    let copied = blob(&pending(6), &PATH);
    expect("the same, pending", &copied, elsewhere);
}

/// A value, its registry type, and why it must be kept. Any of them could be from a newer version.
/// (The values with other version bytes are in [`newer_versions`]: they have a type of their own.)
fn kept_values(path: &PathId) -> Vec<(u32, Vec<u8>, &'static str)> {
    let good = blob(&active(6, 6), path);
    let edited = |record: Record, path: &PathId, at: usize, byte: u8| {
        let mut body = record.body(path);
        body[at] = byte;
        wrap(&body)
    };
    let full = active(6, 6).body(path);
    let mut all = vec![
        (REG_SZ, good.clone(), "unknown value type"),
        (REG_NONE, good.clone(), "unknown value type"),
        (REG_SZ, vec![], "unknown value type"),
        (0x1234, b"anything".to_vec(), "unknown value type"),
    ];
    let mut binary = |value, why| all.push((REG_BINARY, value, why));
    binary([&good[..], &vec![0; MAX_VALUE]].concat(), "too large");
    // Not even ours by its first bytes, but it was not read far enough to be sure.
    binary(vec![0; MAX_VALUE + 1], "too large");
    binary(vec![0; 60_000], "too large");
    binary(wrap(b""), "unknown format");
    binary(edited(active(6, 6), path, 0, 0), "unknown format");
    binary(wrap(&[1]), "wrong length");
    binary(wrap(&full[..81]), "wrong length");
    binary(wrap(&[&full[..], &[0]].concat()), "wrong length");
    binary(blob(&active(0, 6), path), "invalid sequence number");
    // Also when it claims another path: an unknown layout says nothing about the path either.
    for path in [path, &PATH] {
        binary(edited(active(6, 6), path, 1, 0), "invalid state");
        binary(edited(active(6, 6), path, 1, 3), "invalid state");
        binary(blob(&active(6, 0), path), "invalid state");
        // Ignoring one of these could end a review.
        binary(edited(pending(6), path, 49, 1), "invalid state");
        binary(edited(pending(6), path, 81, 1), "invalid state");
    }
    let protector = platform_protector().unwrap();
    for plain in [
        [&b"database\0"[..], &ID, &full].concat(),
        b"rollback-record\0short".to_vec(),
    ] {
        let sealed = protector.protect(KeyPurpose::RollbackRecord, &plain);
        binary(framed(&sealed.unwrap()), "unknown content");
    }
    all
}

/// F9: nothing that could be from a newer version is served, replaced, deleted, or sent to a
/// review, whatever the directory and the other slot hold.
#[test]
fn a_value_that_could_be_newer_is_refused_and_never_changed() {
    let user = [EMPTY, valid(1), valid(5), valid(6)];
    let (t, empty) = (TestKey::new(), TestKey::empty());
    for (kind, value, why) in kept_values(&t.id) {
        let want = || Refuse(RefuseReason::UnknownRecord(why));
        t.put_kind(A, kind, &value);
        for other in [None, Some(active(5, 5)), Some(pending(5))] {
            match &other {
                Some(record) => t.put_record(B, record),
                None => t.put(B, b"torn"),
            }
            let before = t.both();
            let mut s = t.open();
            let slots = slots(&s);
            assert_eq!(slots.a, Slot::Unknown(why));
            for dir in &user {
                assert_eq!(decide(dir, &slots), want(), "{dir:?}");
            }
            for generation in [1, 5, 6] {
                assert_eq!(decide_at(&mut s, generation), want());
            }
            // Even with permits that nobody can get here.
            let at = facts(&s, 1);
            assert_refused(s.create_first(&FirstRecord(at)), NEWER);
            let at = facts(&s, 6);
            assert_refused(s.update(&MissingCommit(at)), NEWER);
            s.accepted = true;
            assert_refused(s.catch_up(&at), NEWER);
            assert_refused(s.advance(&at), NEWER);
            assert_refused(write_raw(&mut s, State::ReviewPending), NEWER);
            let got = s.delete(ForgetPermit(s.session));
            assert!(matches!(got, Err(DeleteError::Refused(NEWER))), "{got:?}");
            assert_eq!(t.both(), before);
        }
    }
    // In an empty directory, there is nothing to confirm. The path id does not matter here.
    for (kind, value, why) in kept_values(&empty.id) {
        empty.put_kind(B, kind, &value);
        // Not compared with `value`: Windows can add a terminator to a string.
        let before = empty.raw(B);
        let got = empty.open().decide(None);
        assert_eq!(got, Refuse(RefuseReason::UnknownRecord(why)));
        assert_eq!(empty.raw(B), before);
    }
    let text = RefuseReason::UnknownRecord("too large").to_string();
    assert!(text.contains("newer") && text.contains("Do not delete"));
}

/// It appeared after the record was opened and the permit was given.
#[test]
fn generation_1_keeps_a_value_that_could_be_newer() {
    let t = TestKey::new();
    let mut values = kept_values(&t.id);
    values.push((REG_BINARY, wrap(&[2, 1, 2, 3]), ""));
    // Other version bytes. (Also in [`generation_1_keeps_a_newer_version_that_appears_later`].)
    values.push((REG_BINARY, b"AGTREC02".to_vec(), ""));
    for (kind, value, why) in values {
        for slot in [A, B] {
            t.put(A, b"torn");
            t.put(B, b"torn");
            let mut s = t.open();
            let CreateRecord(permit) = decide_at(&mut s, 1) else {
                panic!("the record must be created");
            };
            t.put_kind(slot, kind, &value);
            let before = t.both();
            assert_refused(s.create_first(&permit), "must be kept");
            assert_eq!(t.both(), before, "{why}");
        }
    }
}

/// Uses two real directories and one real registry root.
#[test]
fn a_record_does_not_work_for_another_path_or_store() {
    let t = TestKey::new();
    let other = t.dirs.path().join("other");
    std::fs::create_dir_all(other.join(STORE_DIR)).unwrap();
    create(&mut t.open());
    assert_eq!(t.slots().a, Slot::Valid(active(1, 1)));
    // Another directory has another key, so it sees nothing.
    let protector = platform_protector().unwrap();
    let mut s = RecordStore::open(verified(&other), t.root(), protector).unwrap();
    assert_ne!(s.path_id, t.id);
    assert_eq!(slots(&s), Slots::ABSENT);
    let got = decide_at(&mut s, 2);
    assert_eq!(got, reviewing(ReviewReason::NoRecord));

    // The same value, copied to the key of another path.
    let t2 = TestKey::new();
    t2.put(A, &t.raw(A).unwrap());
    let mut s = t2.open();
    assert_eq!(slots(&s).a, Slot::Damaged("belongs to another path"));
    let got = decide_at(&mut s, 2);
    assert_eq!(got, reviewing(ReviewReason::NoReadableRecord));
    drop(s);

    // Another store's record is valid, but for the wrong store.
    let other = foreign(active(1, 1));
    t2.put_record(A, &other);
    let mut s = t2.open();
    assert_eq!(slots(&s).a, Slot::Valid(other));
    for generation in [1, 2, 3] {
        let got = decide_at(&mut s, generation);
        assert_eq!(got, reviewing(ReviewReason::DifferentStore));
    }
}

// ------------------------------------------------------------------ DPAPI errors (F7)

/// Real DPAPI, unless an error is set. It is set separately for both directions.
struct Failing {
    inner: Arc<dyn KeyProtector>,
    protect: Mutex<Option<ProtectError>>,
    unprotect: Mutex<Option<ProtectError>>,
}

impl Failing {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: platform_protector().unwrap(),
            protect: Mutex::new(None),
            unprotect: Mutex::new(None),
        })
    }
}

impl KeyProtector for Failing {
    fn protect(&self, purpose: KeyPurpose, secret: &[u8]) -> Result<Vec<u8>, ProtectError> {
        match &*self.protect.lock().unwrap() {
            Some(e) => Err(e.clone()),
            None => self.inner.protect(purpose, secret),
        }
    }

    fn unprotect(
        &self,
        purpose: KeyPurpose,
        blob: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ProtectError> {
        match &*self.unprotect.lock().unwrap() {
            Some(e) => Err(e.clone()),
            None => self.inner.unprotect(purpose, blob),
        }
    }
}

/// Real DPAPI, unless told otherwise, and it counts every call. It can fail the next `n` calls to
/// `unprotect` (a failure that only happens once is `n = 1`), or return a fixed `protect` output.
struct Spy {
    inner: Arc<dyn KeyProtector>,
    protects: AtomicUsize,
    unprotects: AtomicUsize,
    fail: Mutex<Option<(ProtectError, usize)>>,
    fixed: Mutex<Option<Vec<u8>>>,
}

impl Spy {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: platform_protector().unwrap(),
            protects: AtomicUsize::new(0),
            unprotects: AtomicUsize::new(0),
            fail: Mutex::new(None),
            fixed: Mutex::new(None),
        })
    }

    fn failing(error: ProtectError, times: usize) -> Arc<Self> {
        let spy = Self::new();
        *spy.fail.lock().unwrap() = Some((error, times));
        spy
    }

    fn unprotected(&self) -> usize {
        self.unprotects.load(Ordering::SeqCst)
    }
}

impl KeyProtector for Spy {
    fn protect(&self, purpose: KeyPurpose, secret: &[u8]) -> Result<Vec<u8>, ProtectError> {
        self.protects.fetch_add(1, Ordering::SeqCst);
        match &*self.fixed.lock().unwrap() {
            Some(blob) => Ok(blob.clone()),
            None => self.inner.protect(purpose, secret),
        }
    }

    fn unprotect(
        &self,
        purpose: KeyPurpose,
        blob: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ProtectError> {
        self.unprotects.fetch_add(1, Ordering::SeqCst);
        let mut fail = self.fail.lock().unwrap();
        if let Some((error, times)) = fail.as_mut()
            && *times > 0
        {
            *times -= 1;
            return Err(error.clone());
        }
        drop(fail);
        self.inner.unprotect(purpose, blob)
    }
}

/// Every code that the experiments with real DPAPI returned, others that an outage could cause,
/// and unknown ones. They are injected, because most cannot be caused safely.
fn dpapi_errors() -> Vec<ProtectError> {
    let mut all: Vec<ProtectError> = [
        13,          // ERROR_INVALID_DATA: changed, wrong entropy. Not documented as only that
        87,          // ERROR_INVALID_PARAMETER: short values
        0x52d,       // ERROR_PASSWORD_RESTRICTION: one changed byte
        0xd000_000d, // STATUS_INVALID_PARAMETER as an error: changed or zeroed
        0x8009_000b, // NTE_BAD_KEY_STATE: a changed key id, but also an unavailable key
        2,           // ERROR_FILE_NOT_FOUND
        5,           // ERROR_ACCESS_DENIED
        8,           // ERROR_NOT_ENOUGH_MEMORY
        1722,        // RPC_S_SERVER_UNAVAILABLE
        0x8009_0005, // NTE_BAD_DATA
        0x8009_0016, // NTE_BAD_KEYSET
        0,
        0x1234_5678,
        u32::MAX,
    ]
    .map(ProtectError::Os)
    .into();
    all.extend([
        ProtectError::Size,
        ProtectError::Empty,
        ProtectError::Unsupported("test"),
    ]);
    all
}

/// Only a platform that has no key protection at all can never get better.
fn may_recover(e: &ProtectError) -> bool {
    !matches!(e, ProtectError::Unsupported(_))
}

/// F7: an outage must never end in a review or a first record. Both can lose every device.
#[test]
fn no_dpapi_error_is_ever_a_damaged_slot() {
    for error in dpapi_errors() {
        let want = RecordError::Protector(error.clone());
        for (a, b) in [(true, false), (false, true), (true, true)] {
            let t = TestKey::empty();
            for (slot, used) in [(A, a), (B, b)] {
                if used {
                    t.put_record(slot, &active(9, 9));
                }
            }
            let before = t.both();
            let protector = Failing::new();
            *protector.unprotect.lock().unwrap() = Some(error.clone());
            let got = t.open_with(protector.clone());
            assert_eq!(got.err(), Some(want.clone()));
            assert_eq!(t.both(), before);
            // It comes back unchanged once DPAPI works again. No slot became damaged meanwhile.
            *protector.unprotect.lock().unwrap() = None;
            let got = slots(&t.open_with(protector).unwrap());
            assert!(!got.any(Slot::is_damaged), "{got:?}");
        }

        // The second look before generation 1 deletes anything.
        let t = TestKey::new();
        t.put(A, b"torn");
        let protector = Failing::new();
        let mut s = t.open_with(protector.clone()).unwrap();
        let CreateRecord(permit) = decide_at(&mut s, 1) else {
            panic!("the record must be created");
        };
        t.put_record(A, &active(2, 2));
        let before = t.both();
        *protector.unprotect.lock().unwrap() = Some(error.clone());
        let e = s.create_first(&permit).unwrap_err();
        assert_eq!(e.0, Failure::NotWritten(want.clone()));
        assert_eq!(e.can_retry(), may_recover(&error));
        assert_eq!(t.both(), before);
        drop(s);

        // Nothing is written if the new value cannot be protected, and a retry works.
        let t = TestKey::new();
        t.put_record(A, &active(5, 5));
        let before = t.both();
        let protector = Failing::new();
        let mut s = t.open_with(protector.clone()).unwrap();
        assert_eq!(decide_at(&mut s, 5), serving());
        let next = facts(&s, 6);
        *protector.protect.lock().unwrap() = Some(error.clone());
        let e = s.advance(&next).unwrap_err();
        assert_eq!(e.0, Failure::NotWritten(want));
        assert_eq!(e.can_retry(), may_recover(&error));
        assert_eq!(t.both(), before);
        *protector.protect.lock().unwrap() = None;
        s.advance(&next).unwrap();
    }
}

/// F7 with real DPAPI. It only changes copies of values that this test made, **inside the blob and
/// with a correct checksum**: a value with a wrong checksum never reaches DPAPI (see
/// [`every_cut_and_every_bit_of_a_real_record_follows_the_table`]). The codes depend on the place
/// and may differ between Windows versions, so they are printed and not compared. What counts is
/// that no change is ever called damage, and that the checksum never replaces the DPAPI check.
/// Changed because the record format changed: the old version of this test changed the whole
/// `AGTKEY01` value, and DPAPI saw every change.
#[test]
fn real_dpapi_rejections_always_refuse() {
    let t = TestKey::new();
    let good = blob(&active(5, 5), &t.id);
    let good = raw_blob(&good);
    let mut seen: BTreeMap<(&str, String), usize> = BTreeMap::new();
    let mut check = |what, blob: &[u8]| {
        let got = decode(&*platform_protector().unwrap(), &t.id, &framed(blob));
        // DPAPI ignores some bytes, so the content can still be intact.
        let fine = match &got {
            Ok(slot) => *slot == Slot::Valid(active(5, 5)),
            Err(e) => matches!(e, ProtectError::Os(_)),
        };
        assert!(fine, "{what}: {got:?}");
        let result = got.map_or_else(|e| e.to_string(), |_| "still valid".into());
        *seen.entry((what, result)).or_default() += 1;
        fine
    };
    for at in 0..good.len() {
        for bit in [0x01, 0x80] {
            let mut bad = good.to_vec();
            bad[at] ^= bit;
            check("one bit changed", &bad);
        }
        let mut bad = good.to_vec();
        bad[at..].fill(0);
        check("zeroed from here on", &bad);
    }
    for len in 1..good.len() {
        check("cut off", &good[..len]);
    }
    check("random", &[0x5a; 300]);
    let full = active(5, 5).body(&t.id);
    let protector = platform_protector().unwrap();
    for purpose in [
        KeyPurpose::Database,
        KeyPurpose::ServerTls,
        KeyPurpose::DeviceCa,
    ] {
        let wrong = protect_payload(&*protector, purpose, &ID, &full).unwrap();
        check("wrong entropy", &wrong);
        assert!(decode(&*protector, &t.id, &framed(&wrong)).is_err());
    }
    for ((what, result), count) in &seen {
        println!("DPAPI: {what}: {result}: {count}");
    }
    // Through the registry, in both slots: no start, no change.
    for slot in [A, B] {
        let t = TestKey::new();
        let good = blob(&active(5, 5), &t.id);
        let good = raw_blob(&good);
        t.put(slot.other(), &blob(&active(5, 5), &t.id));
        for len in [1, 9, 40, good.len() / 2, good.len() - 1] {
            t.put(slot, &framed(&good[..len]));
            let before = t.both();
            let e = t.open_err();
            assert!(matches!(e, RecordError::Protector(ProtectError::Os(_))));
            let text = e.to_string();
            assert!(text.contains("only unavailable") && text.contains("Do not delete"));
            assert_eq!(t.both(), before);
        }
    }
}

// ------------------------------------------------------------------ location

#[test]
fn only_an_agettalk_root_is_accepted() {
    for ok in [
        r"Software\AGETTALK\Bridge\Rollback",
        r"Software\AGETTALK-Test-0a1b",
        r"Software\AGETTALK_x",
    ] {
        assert!(RecordRoot::parse(ok).is_ok(), "{ok}");
    }
    let long = format!(r"Software\AGETTALK\{}", "x".repeat(65));
    for bad in [
        "",
        "Software",
        r"Software\",
        r"Software\Classes",
        r"Software\Microsoft\AGETTALK",
        r"software\AGETTALK",
        r"\Software\AGETTALK",
        r"HKCU\Software\AGETTALK",
        r"AGETTALK\Rollback",
        r"Software\AGETTALK\",
        r"Software\AGETTALK\\Rollback",
        r"Software\AGETTALK\..",
        r"Software\AGETTALK\a b",
        "Software\\AGETTALK\\a\0",
        "Software/AGETTALK",
        &long,
    ] {
        let got = RecordRoot::parse(bad);
        assert_eq!(got, Err(RecordError::InvalidRoot), "{bad}");
    }
}

#[test]
fn opening_creates_nothing_and_a_missing_key_is_absent() {
    let t = TestKey::empty();
    let mut s = t.open();
    assert_eq!(slots(&s), Slots::ABSENT);
    assert_eq!(s.decide(None), FirstRun);
    let at = facts(&s, 1);
    assert_refused(s.advance(&at), "did not accept");
    assert_refused(s.catch_up(&at), "did not accept");
    assert_refused(s.update(&MissingCommit(at)), "no record");
    let got = s.delete(ForgetPermit(s.session));
    assert!(matches!(got, Err(DeleteError::Refused(_))), "{got:?}");
    drop(s);
    assert!(t.key(1, KEY_READ).is_none(), "no key may be created");
    // The first write creates the keys. A key without values is an absent record too.
    std::fs::create_dir(t.data().join(STORE_DIR)).unwrap();
    create(&mut t.open());
    assert_eq!(t.slots().a, Slot::Valid(active(1, 1)));
    std::fs::remove_dir(t.data().join(STORE_DIR)).unwrap();
    forget(&mut t.open()).unwrap();
    assert!(t.key(4, KEY_READ).is_some());
    assert_eq!(t.slots(), Slots::ABSENT);
}

/// Like the DACL that keys below `HKCU\Software` inherit.
fn private_dacl() -> String {
    let user = acl::current_user().unwrap();
    format!("D:P(A;CI;KA;;;{user})(A;CI;KA;;;SY)(A;CI;KA;;;BA)")
}

/// F10: reading needs no more than before. Creating a key needs `KEY_CREATE_SUB_KEY` on its
/// parent, which is asked for only then.
#[test]
fn only_creating_a_key_needs_the_right_to_create_subkeys() {
    use windows_sys::Win32::System::Registry::KEY_CREATE_SUB_KEY as CREATE;
    let user = acl::current_user().unwrap();
    let read_only = format!("D:P(A;CI;KR;;;{user})(A;CI;KA;;;SY)(A;CI;KA;;;BA)");
    // Read and create subkeys. The new keys themselves get full access.
    let may_create =
        format!("D:P(A;;0x2001d;;;{user})(A;CIIO;KA;;;{user})(A;CI;KA;;;SY)(A;CI;KA;;;BA)");
    for depth in 1..=3 {
        // Reading and updating an existing record, below a parent that only allows reading.
        let t = TestKey::new();
        t.put_record(A, &active(5, 5));
        t.set_dacl(depth, &read_only);
        let mut s = t.serve(5);
        let next = facts(&s, 6);
        s.advance(&next).unwrap();
        drop(s);
        t.set_dacl(depth, &private_dacl());

        // A missing child is still "no record" there, but it cannot be created.
        t.delete_key(depth + 1);
        t.set_dacl(depth, &read_only);
        let got = t.walk(false).map(|key| key.is_none());
        assert_eq!(got, Ok(true), "reading must not need more rights");
        let denied = RecordError::Access {
            what: "create",
            key: t.shown(depth + 1),
            code: ERROR_ACCESS_DENIED,
        };
        let got = t.walk(true).map(|_| ());
        // What Windows does without the right: neither asking for it nor using a read handle works.
        let asked = t.key(depth - 1, KEY_READ).unwrap();
        let name = &t.names()[depth - 1];
        let asked = reg::Key::open(Some(&asked), name, CREATE).map(|_| ());
        let raw = raw_create(&t.key(depth, KEY_READ).unwrap(), &t.names()[depth]);
        // With the right in the ACL, our documented way works, and so does a read handle.
        t.set_dacl(depth, &may_create);
        let allowed = raw_create(&t.key(depth, KEY_READ).unwrap(), "raw");
        let created = t.walk(true).map(|key| key.is_some());
        t.set_dacl(depth, &private_dacl());
        assert_eq!(got, Err(denied));
        assert_eq!(asked, Err(ERROR_ACCESS_DENIED));
        assert_eq!(raw, ERROR_ACCESS_DENIED);
        assert_eq!(allowed, ERROR_SUCCESS, "only the ACL of the parent counts");
        assert_eq!(created, Ok(true));
    }
}

/// `RegCreateKeyExW` directly on a handle, as `reg::Key::create` used to do.
#[allow(unsafe_code)]
fn raw_create(parent: &reg::Key, name: &str) -> u32 {
    let name = wide(name);
    let mut key = std::ptr::null_mut();
    // SAFETY: the parent is open, the name is NUL-terminated, `key` is writable, and the optional
    // pointers are null. On success we own the handle, and `Key` closes it.
    unsafe {
        let code = RegCreateKeyExW(
            parent.0,
            name.as_ptr(),
            0,
            std::ptr::null(),
            0,
            READ_CONTROL,
            std::ptr::null(),
            &mut key,
            std::ptr::null_mut(),
        );
        if code == ERROR_SUCCESS {
            drop(reg::Key(key));
        }
        code
    }
}

#[test]
fn unsafe_registry_permissions_are_refused_at_every_level_and_kept() {
    for depth in 1..=4 {
        for (flags, rights, excess) in [
            ("", "KA", 0xd0026),
            ("CI", "0x2", 0x2),
            ("", "0x4", 0x4),
            ("", "0x20", 0x20),
            ("", "SD", 0x10000),
            ("", "WD", WRITE_DAC),
            ("", "WO", 0x80000),
            ("", "KW", 0x6),
            // Inherit-only: it would apply to every key created below.
            ("CIIO", "KA", 0xd0026),
            ("CIIO", "GA", 0xd0026),
        ] {
            let t = TestKey::new();
            t.put_record(A, &active(1, 1));
            let loose = format!("{}(A;{flags};{rights};;;{STRANGER})", private_dacl());
            t.set_dacl(depth, &loose);
            let before = t.security(depth);
            let e = t.open_err();
            match &e {
                RecordError::Permissions { key, violation } => {
                    let want = (&t.shown(depth), Rule::Access(excess));
                    assert_eq!((key, violation.rule), want, "{loose}");
                }
                e => panic!("{e:?}"),
            }
            assert!(e.to_string().contains(STRANGER), "{e}");
            assert_eq!(t.security(depth), before, "the ACL must be left alone");
            assert!(t.raw(A).is_some(), "the record must be left alone");
        }
    }
    // Others may read, as they can in HKCU\Software.
    let t = TestKey::new();
    t.put_record(A, &active(1, 1));
    let readable = "(A;CI;KR;;;RC)(A;;KR;;;AC)(A;CIIO;KA;;;CO)";
    t.set_dacl(4, &format!("{}{readable}", private_dacl()));
    assert_eq!(t.slots().a, Slot::Valid(active(1, 1)));
    t.set_dacl(4, "D:NO_ACCESS_CONTROL");
    let want = RecordError::Permissions {
        key: t.shown(4),
        violation: Rule::NullDacl.into(),
    };
    assert_eq!(t.open_err(), want);
}

/// The key appeared, with unsafe permissions, after the record was opened. Its missing child keys
/// must not be created.
#[test]
fn nothing_is_created_below_an_unsafe_key() {
    let t = TestKey::new();
    let mut s = t.open();
    let CreateRecord(permit) = decide_at(&mut s, 1) else {
        panic!("the record must be created");
    };
    t.put_record(A, &active(1, 1));
    t.delete_key(2);
    t.set_dacl(1, &format!("{}(A;;KA;;;{STRANGER})", private_dacl()));
    let e = s.create_first(&permit).unwrap_err();
    assert!(
        matches!(&e.0, Failure::NotWritten(RecordError::Permissions { .. })),
        "{e:?}"
    );
    assert!(e.can_retry(), "the owner can fix this");
    assert!(t.key(2, KEY_READ).is_none());
}

#[link(name = "ntdll")]
#[allow(unsafe_code)]
unsafe extern "system" {
    /// Deletes the key behind a handle, so it can delete a link without following it.
    fn NtDeleteKey(key: HKEY) -> i32;
}

/// A symbolic link key. It is deleted before its [`TestKey`], whose cleanup could follow it.
struct Link(reg::Key);

impl Drop for Link {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: the handle is open with DELETE access and belongs to the link itself.
        let status = unsafe { NtDeleteKey(self.0.0) };
        if status != 0 {
            eprintln!("LEFT BEHIND: a registry link (status {status:#x})");
        }
    }
}

impl Link {
    /// Make the (missing) key at this depth a link to `target`, which is below `Software`. At depth
    /// 1, the link takes the place of the test key itself.
    #[allow(unsafe_code)]
    fn new(t: &TestKey, depth: usize, target: &str) -> Self {
        assert!(target.starts_with(KEY_PREFIX), "only to keys of a test");
        let user = acl::current_user().unwrap();
        let target = format!(r"\REGISTRY\USER\{user}\Software\{target}");
        let target: Vec<u8> = target.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let access = KEY_READ | KEY_CREATE_SUB_KEY | KEY_CREATE_LINK;
        let parent = match depth {
            1 => reg::Key::open(None, SOFTWARE, access).unwrap().unwrap(),
            _ => t.key(depth - 1, access).unwrap(),
        };
        let name = wide(&t.names()[depth - 1]);
        let mut key = std::ptr::null_mut();
        // SAFETY: the parent is open, the name is NUL-terminated, `key` is writable, and the
        // optional pointers are null.
        let code = unsafe {
            RegCreateKeyExW(
                parent.0,
                name.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_CREATE_LINK,
                KEY_ALL_ACCESS | DELETE,
                std::ptr::null(),
                &mut key,
                std::ptr::null_mut(),
            )
        };
        assert_eq!(code, ERROR_SUCCESS, "cannot create a registry link");
        let link = Self(reg::Key(key));
        let name = wide("SymbolicLinkValue");
        let len = target.len() as u32;
        // SAFETY: the key is open, the name is NUL-terminated, and the data has the given length.
        // A link target must not be NUL-terminated.
        let code = unsafe { RegSetValueExW(key, name.as_ptr(), 0, REG_LINK, target.as_ptr(), len) };
        assert_eq!(code, ERROR_SUCCESS, "cannot set the link target");
        link
    }
}

/// Whether the record's key opens when links are followed, as they are by default.
#[allow(unsafe_code)]
fn opens_when_followed(t: &TestKey) -> bool {
    let path = wide(&format!(r"{SOFTWARE}\{}", t.names().join(r"\")));
    let mut key = std::ptr::null_mut();
    // SAFETY: the path is NUL-terminated and `key` is writable. On success we own the handle, and
    // `Key` closes it.
    unsafe {
        let code = RegOpenKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, KEY_READ, &mut key);
        code == ERROR_SUCCESS && {
            drop(reg::Key(key));
            true
        }
    }
}

/// Including the top-level key, directly below `HKCU\Software`.
#[test]
fn registry_links_are_refused_at_every_level() {
    for depth in 1..=4 {
        let t = TestKey::new();
        // Dropped before `t`, but after the link. A separate key, so the link at depth 1 can point
        // out of the test key that it replaces.
        let other = TestKey::empty();
        if depth > 1 {
            t.put_record(A, &active(1, 1));
            t.delete_key(depth);
        }
        // The target has safe permissions and the rest of the path below it.
        let names = t.names();
        let mut full = format!(r"Software\{}\Target", other.name);
        for name in &names[depth..] {
            if *name != t.id.to_string() {
                full = format!(r"{full}\{name}");
            }
        }
        let user = acl::current_user().unwrap();
        let key = reg::walk(&RecordRoot::parse(&full).unwrap(), &t.id, &user, true);
        let key = key.unwrap().unwrap();
        key.set_value("A", &blob(&active(1, 1), &t.id)).unwrap();
        let target = format!(r"{}\Target", other.name);
        let link = if depth == 4 {
            Link::new(&t, depth, &format!(r"{target}\{}", t.id))
        } else {
            Link::new(&t, depth, &target)
        };
        assert!(opens_when_followed(&t), "the link must really work");
        assert_eq!(t.open_err(), RecordError::Link(t.shown(depth)));
        drop(link);
        assert!(matches!(
            key.value("A", MAX_VALUE),
            Ok(reg::Value::Data { .. })
        ));
    }
}

// ------------------------------------------------------------------ access errors

/// Real and injected failures. If one looked like an absent record, an empty directory would
/// become a first run, and generation 1 would get a new record. A failed open leaves nothing that
/// could decide anything.
#[test]
fn an_access_error_is_never_an_absent_record() {
    // Denied by Windows. We own the key, so we can still restore its DACL.
    for depth in 1..=4 {
        let t = TestKey::new();
        t.put_record(A, &active(5, 5));
        t.set_dacl(depth, "D:P(A;;KA;;;SY)");
        let result = t.open_with(platform_protector().unwrap());
        t.set_dacl(depth, &private_dacl());
        let denied = RecordError::Access {
            what: "open",
            key: t.shown(depth),
            code: ERROR_ACCESS_DENIED,
        };
        assert_eq!(result.expect_err("access must be denied"), denied);
        assert_eq!(t.slots().a, Slot::Valid(active(5, 5)));
    }
    // Read-only access is not enough, and that shows before anything is served.
    let t = TestKey::new();
    t.put_record(A, &active(5, 5));
    let user = acl::current_user().unwrap();
    t.set_dacl(4, &format!("D:P(A;;KR;;;{user})(A;;KA;;;SY)"));
    let result = t.open_with(platform_protector().unwrap());
    t.set_dacl(4, &private_dacl());
    let e = result.expect_err("write access must be required");
    assert!(
        matches!(&e, RecordError::Access { what: "open", .. }),
        "{e:?}"
    );

    for point in [Fault::Read(A), Fault::Read(B), Fault::OpenFlush] {
        let e = t
            .open_faults(move |p| if p == point { Err(BROKEN) } else { Ok(()) })
            .expect_err("the failure must be reported");
        assert!(
            matches!(&e, RecordError::Access { key, code: BROKEN, .. } if *key == t.shown(4)),
            "{e:?}"
        );
    }
}

#[test]
fn slots_are_flushed_before_they_are_read() {
    let t = TestKey::new();
    t.put_record(A, &active(1, 1));
    let log: Arc<Mutex<Vec<Fault>>> = Arc::default();
    let l = log.clone();
    t.open_faults(move |p| {
        l.lock().unwrap().push(p);
        Ok(())
    })
    .unwrap();
    let want = [Fault::OpenFlush, Fault::Read(A), Fault::Read(B)];
    assert_eq!(*log.lock().unwrap(), want);
}

// ------------------------------------------------------------------ order and binding (F2)

/// Fails to compile if the type implements the trait: both impls would then match.
macro_rules! assert_not_impl {
    ($($type:ty: $trait:path),+ $(,)?) => {$(
        const _: fn() = || {
            trait Ambiguous<A> {
                fn check() {}
            }
            impl<T: ?Sized> Ambiguous<()> for T {}
            struct Yes;
            impl<T: ?Sized + $trait> Ambiguous<Yes> for T {}
            let _ = <$type as Ambiguous<_>>::check;
        };
    )+};
}

// Nothing that proves something can be copied. A record error after a commit, or before a request,
// has no text to build another error from, and only one conversion (F4).
assert_not_impl!(
    acl::CheckedDir: Clone,
    acl::LockedDir: Clone,
    VerifiedDir: Clone,
    RecordStore: Clone,
    FirstRecord: Clone,
    MissingCommit: Clone,
    ForgetRequest: Clone,
    ForgetPermit: Clone,
    Decision: Clone,
    Behind: fmt::Display,
    Behind: std::error::Error,
    Behind: Into<String>,
    Behind: Into<NotReady>,
    NotReady: fmt::Display,
    NotReady: std::error::Error,
    NotReady: Into<Behind>,
    StartError: Into<StoreError>,
    StartError: Into<Behind>,
    StartError: Into<NotReady>,
    RecordError: Into<StoreError>,
);

/// The record owns the lock, also after it was moved to another thread, as the store worker will.
#[test]
fn the_lock_is_held_exactly_as_long_as_the_record() {
    let t = TestKey::new();
    t.put_record(A, &active(5, 5));
    let in_use = || {
        let e = CheckedDir::prepare(&t.data()).unwrap().lock();
        let e = e.expect_err("the lock must be held");
        assert!(matches!(e, DirError::InUse { .. }), "{e:?}");
    };
    let mut s = t.serve(5);
    in_use();
    let next = facts(&s, 6);
    s.advance(&next).unwrap();
    in_use();
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let worker = std::thread::spawn(move || {
        let next = facts(&s, 7);
        s.advance(&next).unwrap();
        done_rx.recv().unwrap();
    });
    in_use();
    done_tx.send(()).unwrap();
    worker.join().unwrap();
    drop(t.serve(7));
    // Failing to open the record releases the lock as well. (Changed with the format: a value cut
    // short is now damaged and opens. A failure needs a correct checksum that DPAPI then rejects.)
    t.put_kind(A, REG_BINARY, &framed(&[0x5a; 50]));
    t.open_err();
    drop(verified(&t.data()));
}

/// Facts and permits work only with the record that made them: not with another path, and not with
/// the same path after its lock was released.
#[test]
fn facts_and_permits_work_only_with_their_own_record() {
    for same_path in [false, true] {
        let t = TestKey::new();
        let t2 = TestKey::new();
        let mut old = t.open();
        let CreateRecord(create) = decide_at(&mut old, 1) else {
            panic!("the record must be created");
        };
        drop(old);
        t.put_record(A, &active(5, 5));
        t2.put_record(A, &active(5, 5));
        let mut old = t.open();
        let UpdateRecord(update) = decide_at(&mut old, 6) else {
            panic!("the record must be updated");
        };
        let (at5, at6) = (facts(&old, 5), facts(&old, 6));
        drop(old);

        let t = if same_path { &t } else { &t2 };
        let before = t.both();
        let mut s = t.open();
        let got = s.decide(Some(StoreCheck::Valid(at5)));
        assert_eq!(got, Refuse(RefuseReason::OutOfDate));
        assert_refused(s.create_first(&create), WRONG_SESSION);
        assert_refused(s.update(&update), WRONG_SESSION);
        assert_eq!(decide_at(&mut s, 5), serving());
        for at in [&at5, &at6] {
            assert_refused(s.catch_up(at), WRONG_SESSION);
            assert_refused(s.advance(at), WRONG_SESSION);
        }
        assert_eq!(t.both(), before);
    }
}

/// The layout comes from the checked listing, not from the caller, and a new store counts only
/// after another check.
#[test]
fn the_store_checks_must_fit_the_checked_layout() {
    let t = TestKey::empty();
    let mut s = t.open();
    let out_of_date = || Refuse(RefuseReason::OutOfDate);
    for check in [
        StoreCheck::Invalid,
        StoreCheck::NewerSchema,
        StoreCheck::AnchorMismatch,
        StoreCheck::Valid(facts(&s, 1)),
    ] {
        assert_eq!(s.decide(Some(check)), out_of_date());
    }
    assert_eq!(s.decide(None), FirstRun);
    std::fs::create_dir(t.data().join(STORE_DIR)).unwrap();
    assert_eq!(decide_at(&mut s, 1), out_of_date());
    assert_eq!(s.recheck_contents().unwrap(), Layout::Store);
    assert_eq!(s.decide(None), out_of_date());
    let got = s.decide(Some(StoreCheck::Invalid));
    assert_eq!(got, Refuse(RefuseReason::InvalidStore));
    let got = s.decide(Some(StoreCheck::NewerSchema));
    assert_eq!(got, Refuse(RefuseReason::NewerSchema));
    let got = s.decide(Some(StoreCheck::AnchorMismatch));
    assert_eq!(got, Refuse(RefuseReason::AnchorMismatch));
    let CreateRecord(permit) = decide_at(&mut s, 1) else {
        panic!("the record must be created");
    };
    // An unsafe entry: the older layout does not count any more.
    std::fs::create_dir(t.data().join("unexpected")).unwrap();
    s.recheck_contents().unwrap_err();
    assert_eq!(s.layout(), Layout::Unexpected);
    assert_eq!(decide_at(&mut s, 1), out_of_date());
    std::fs::remove_dir(t.data().join("unexpected")).unwrap();
    s.recheck_contents().unwrap();
    // The slots that were read are out of date after a write.
    s.create_first(&permit).unwrap();
    assert_eq!(decide_at(&mut s, 1), out_of_date());
    drop(s);
    assert_eq!(decide_at(&mut t.open(), 1), serving());

    for (name, why) in [
        ("initialized", RefuseReason::StoreMissing),
        ("store.init", RefuseReason::InterruptedFirstRun),
        ("other", RefuseReason::UnexpectedContents),
    ] {
        let t = TestKey::empty();
        let path = t.data().join(name);
        if name == "store.init" {
            std::fs::create_dir(path).unwrap();
        } else {
            std::fs::write(path, b"x").unwrap();
        }
        assert_eq!(t.open().decide(None), Refuse(why));
        assert_eq!(decide_at(&mut t.open(), 1), out_of_date());
    }
}

// ------------------------------------------------------------------ writing

#[test]
fn writes_alternate_between_the_slots() {
    let t = TestKey::new();
    let mut s = t.open();
    create(&mut s);
    for generation in 2..=6 {
        let next = facts(&s, generation);
        s.advance(&next).unwrap();
        drop(s);
        let new = Slot::Valid(active(generation, generation));
        let old = Slot::Valid(active(generation - 1, generation - 1));
        let want = if generation % 2 == 0 {
            Slots { a: old, b: new }
        } else {
            Slots { a: new, b: old }
        };
        // Continue with a newly opened record: a restart must not change the pattern.
        s = t.serve(generation);
        assert_eq!(slots(&s), want);
    }
    // Repeating the confirmed commit writes nothing.
    let before = t.both();
    let same = facts(&s, 6);
    s.advance(&same).unwrap();
    s.catch_up(&same).unwrap();
    s.update(&MissingCommit(same)).unwrap();
    assert_refused(s.create_first(&FirstRecord(facts(&s, 1))), "already exists");
    assert_eq!(t.both(), before);
}

/// F3: only the next generation of the same store, linked to the confirmed root. The same check is
/// behind every way to record a normal commit.
#[test]
fn only_the_linked_next_commit_of_the_same_store_is_recorded() {
    let t = TestKey::new();
    t.put_record(A, &active(5, 5));
    t.put_record(B, &active(4, 4));
    let before = t.both();
    let mut s = t.serve(5);
    let (current, next) = (facts(&s, 5), facts(&s, 6));
    let with = |change: &dyn Fn(&mut StoreFacts)| {
        let mut facts = next;
        change(&mut facts);
        facts
    };
    let not_next = "not the next generation";
    for (bad, why) in [
        (with(&|f| f.prev_root = root(4)), "not linked"),
        (with(&|f| f.prev_root = root(6)), "not linked"),
        (with(&|f| f.prev_root = Hash::default()), "not linked"),
        (with(&|f| f.store_id = OTHER_ID), "another store"),
        (
            StoreFacts {
                store_id: OTHER_ID,
                ..current
            },
            "another store",
        ),
        // A fork of the confirmed commit.
        (
            StoreFacts {
                root: root(99),
                ..current
            },
            not_next,
        ),
        (facts(&s, 4), not_next),
        (facts(&s, 7), not_next),
        // Linked by its root, but with the wrong generation.
        (with(&|f| f.generation = 7), not_next),
        (with(&|f| f.generation = 5), not_next),
        (facts(&s, 0), not_next),
        (facts(&s, u64::MAX), not_next),
    ] {
        assert_refused(s.advance(&bad), why);
        assert_refused(s.catch_up(&bad), why);
        assert_refused(s.update(&MissingCommit(bad)), why);
        assert_eq!(t.both(), before, "{bad:?}");
    }
    s.advance(&current).unwrap();
    assert_eq!(t.both(), before);
    s.advance(&next).unwrap();
    s.advance(&next).unwrap();
    assert_refused(s.advance(&current), not_next);
    assert_eq!(t.peek().b, Slot::Valid(active(6, 6)));
    assert_eq!(t.raw(A), before.0);
}

/// F3: the permits hold exactly what was decided on, so nothing else can be recorded. Before that,
/// nothing can be recorded at all.
#[test]
fn permits_record_exactly_what_was_decided_on() {
    let t = TestKey::new();
    let mut s = t.open();
    let CreateRecord(permit) = decide_at(&mut s, 1) else {
        panic!("the record must be created");
    };
    assert_eq!(permit.0, facts(&s, 1));
    let next = facts(&s, 2);
    assert_refused(s.advance(&next), "did not accept");
    assert_refused(s.catch_up(&permit.0), "did not accept");
    assert_eq!(t.peek(), Slots::ABSENT);
    s.create_first(&permit).unwrap();
    assert_eq!(t.peek().a, Slot::Valid(active(1, 1)));
    drop(s);

    let mut s = t.open();
    let UpdateRecord(permit) = decide_at(&mut s, 2) else {
        panic!("the record must be updated");
    };
    assert_eq!(permit.0, facts(&s, 2));
    let (second, third) = (facts(&s, 2), facts(&s, 3));
    assert_refused(s.advance(&second), "did not accept");
    s.update(&permit).unwrap();
    s.update(&permit).unwrap();
    assert_eq!(t.peek().b, Slot::Valid(active(2, 2)));
    s.catch_up(&second).unwrap();
    s.advance(&third).unwrap();
    drop(s);

    // Without a decision to serve, a linked commit is refused too. A later decision counts, even
    // if an earlier one had accepted the store.
    t.put(A, b"torn");
    let mut s = t.open();
    assert_eq!(slots(&s).b, Slot::Valid(active(2, 2)));
    let got = decide_at(&mut s, 2);
    assert_eq!(got, reviewing(ReviewReason::DamagedSlot));
    let next = facts(&s, 3);
    assert_refused(s.advance(&next), "did not accept");
    s.accepted = true;
    assert_eq!(decide_at(&mut s, 4), reviewing(ReviewReason::Mismatch));
    assert_refused(s.advance(&next), "did not accept");
}

/// After a failed flush, the new value may or may not reach the disk. Only the other slot is known
/// to be there, so a retry must not touch it.
#[test]
fn a_failed_flush_is_retried_on_the_same_slot() {
    let t = TestKey::new();
    t.put_record(A, &active(4, 4));
    t.put_record(B, &active(5, 5));
    let confirmed = t.raw(B);
    let (mut s, fail, log) = t.open_switch(Fault::Flush);
    assert_eq!(decide_at(&mut s, 5), serving());
    let next = facts(&s, 6);
    fail.store(true, Ordering::SeqCst);
    for _ in 0..3 {
        let want = Failure::Unconfirmed {
            what: "flush it",
            code: BROKEN,
        };
        assert_eq!(s.advance(&next), Err(Behind(want.clone())));
        assert_eq!(s.catch_up(&next), Err(NotReady(want)));
        assert_eq!(t.raw(B), confirmed, "the confirmed record must survive");
    }
    fail.store(false, Ordering::SeqCst);
    s.catch_up(&next).unwrap();
    assert_eq!(
        *log.lock().unwrap(),
        [Fault::Read(A), Fault::Set(A), Fault::Flush].repeat(7)
    );
    assert_eq!(t.raw(B), confirmed);
    drop(s);
    let want = Slots {
        a: Slot::Valid(active(6, 6)),
        b: Slot::Valid(active(5, 5)),
    };
    assert_eq!(t.slots(), want);
}

/// Until its flush succeeds, a commit is not recorded, and no later one is accepted.
#[test]
fn only_a_successful_flush_confirms_a_write() {
    let t = TestKey::new();
    t.put_record(A, &active(5, 5));
    let (mut s, fail, _) = t.open_switch(Fault::Flush);
    assert_eq!(decide_at(&mut s, 5), serving());
    let (next, after) = (facts(&s, 6), facts(&s, 7));
    fail.store(true, Ordering::SeqCst);
    assert!(s.advance(&next).is_err());
    assert!(t.raw(B).is_some(), "the value is set and visible");
    assert_eq!(s.confirmed, Some((A, active(5, 5))), "but not confirmed");
    fail.store(false, Ordering::SeqCst);
    assert_refused(s.advance(&after), "not the next generation");
    s.advance(&next).unwrap();
    assert_eq!(s.confirmed, Some((B, active(6, 6))));
    s.advance(&after).unwrap();
}

/// Setting the value can fail on its own, which is reported separately.
#[test]
fn a_failed_set_is_retried_on_the_same_slot() {
    let t = TestKey::new();
    t.put_record(A, &active(5, 5));
    t.put_record(B, &active(4, 4));
    let before = t.both();
    let (mut s, fail, log) = t.open_switch(Fault::Set(B));
    assert_eq!(decide_at(&mut s, 5), serving());
    let next = facts(&s, 6);
    fail.store(true, Ordering::SeqCst);
    let want = Failure::Unconfirmed {
        what: "set the value",
        code: BROKEN,
    };
    assert_eq!(s.advance(&next), Err(Behind(want)));
    assert_eq!(t.both(), before);
    assert_eq!(s.confirmed, Some((A, active(5, 5))));
    fail.store(false, Ordering::SeqCst);
    s.advance(&next).unwrap();
    assert_eq!(t.raw(A), before.0);
    let read = Fault::Read(B);
    let want = [read, Fault::Set(B), read, Fault::Set(B), Fault::Flush];
    assert_eq!(*log.lock().unwrap(), want);
}

/// The three calls that record one more commit, each with the slot that it writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Recording {
    Update,
    CatchUp,
    Advance,
}

/// Generation 5 is confirmed in slot A, and the store is ready to record generation 6 in slot B
/// with `how`. `change` runs after start-up has read and decided, right before the write.
fn record_six(
    how: Recording,
    s: &mut RecordStore,
    change: impl FnOnce(),
) -> (Result<(), Failure>, StoreFacts) {
    let six = facts(s, 6);
    let result = if how == Recording::Update {
        let UpdateRecord(missing) = decide_at(s, 6) else {
            panic!("the missing commit must be recorded");
        };
        change();
        s.update(&missing).map_err(|e| e.0)
    } else {
        assert_eq!(decide_at(s, 5), serving());
        change();
        match how {
            Recording::CatchUp => s.catch_up(&six).map_err(|e| e.0),
            _ => s.advance(&six).map_err(|e| e.0),
        }
    };
    (result, six)
}

const RECORDINGS: [Recording; 3] = [Recording::Update, Recording::CatchUp, Recording::Advance];

/// The slot is read again right before each write. Whatever appeared there meanwhile and could be
/// newer is kept, byte for byte, and the record is blocked for good.
#[test]
fn a_write_never_replaces_what_appeared_in_its_slot() {
    let t = TestKey::new();
    let mut values: Vec<(u32, Vec<u8>)> = kept_values(&t.id)
        .into_iter()
        .map(|(kind, value, _)| (kind, value))
        .collect();
    for (value, _) in newer_versions(&t.id) {
        values.push((REG_BINARY, value));
    }
    for record in [
        active(7, 7),
        active(6, 7),
        active(6, 5),
        pending(6),
        pending(9),
        foreign(active(6, 6)),
    ] {
        values.push((REG_BINARY, blob(&record, &t.id)));
    }
    // Authenticated, with a newer inner format.
    let mut body = active(6, 6).body(&t.id);
    body[0] = FORMAT + 1;
    values.push((REG_BINARY, wrap(&body)));
    for how in RECORDINGS {
        for (kind, value) in &values {
            t.put_record(A, &active(5, 5));
            t.put_record(B, &active(4, 4));
            let mut s = t.open();
            // As Windows returns it: it adds a terminator to some types.
            let read = || t.key(4, KEY_READ).unwrap().value("B", 64 * 1024).unwrap();
            let mut planted = None;
            let (got, six) = record_six(how, &mut s, || {
                t.put_kind(B, *kind, value);
                planted = Some(read());
            });
            let case = format!("{how:?} over {:02x?}", &value[..value.len().min(12)]);
            let f = got.unwrap_err();
            assert!(matches!(f, Failure::Refused(_)), "{case}: {f:?}");
            assert!(!f.can_retry(), "{case}");
            assert_eq!(Some(read()), planted, "{case}: it was replaced");
            // It stays refused, also after the value has gone again.
            t.put_record(B, &active(4, 4));
            let before = t.both();
            let permanent = |f: &Failure| !f.can_retry();
            assert!(s.catch_up(&six).is_err_and(|e| permanent(&e.0)), "{case}");
            assert!(s.advance(&six).is_err_and(|e| permanent(&e.0)), "{case}");
            assert_eq!(t.both(), before, "{case}");
        }
    }
}

/// If the slot cannot be read or decrypted again, nothing is written, whatever it holds. That can
/// be temporary: once it works again, the same call uses the same slot.
#[test]
fn a_slot_that_cannot_be_checked_again_is_not_written() {
    for how in RECORDINGS {
        for read_error in [true, false] {
            let t = TestKey::new();
            t.put_record(A, &active(5, 5));
            t.put_record(B, &active(4, 4));
            let before = t.both();
            let failing = Failing::new();
            let broken = Arc::new(AtomicBool::new(false));
            let on = broken.clone();
            let faults = Faults {
                hook: Some(Arc::new(move |p| {
                    if p == Fault::Read(B) && on.load(Ordering::SeqCst) {
                        return Err(BROKEN);
                    }
                    Ok(())
                })),
            };
            let opened =
                RecordStore::open_with(verified(&t.data()), t.root(), failing.clone(), faults);
            let mut s = opened.unwrap();
            let (got, six) = record_six(how, &mut s, || {
                if read_error {
                    broken.store(true, Ordering::SeqCst);
                } else {
                    *failing.unprotect.lock().unwrap() = Some(ProtectError::Os(13));
                }
            });
            let f = got.unwrap_err();
            let expected = if read_error {
                matches!(
                    &f,
                    Failure::NotWritten(RecordError::Access { code: BROKEN, .. })
                )
            } else {
                f == Failure::NotWritten(RecordError::Protector(ProtectError::Os(13)))
            };
            assert!(expected && f.can_retry(), "{how:?}: {f:?}");
            assert_eq!(t.both(), before, "{how:?}: something was written");
            broken.store(false, Ordering::SeqCst);
            *failing.unprotect.lock().unwrap() = None;
            let (again, _) = match how {
                // Its permit was used up, so this is a new start.
                Recording::Update => {
                    drop(s);
                    s = t.open();
                    record_six(how, &mut s, || ())
                }
                Recording::CatchUp => (s.catch_up(&six).map_err(|e| e.0), six),
                Recording::Advance => (s.advance(&six).map_err(|e| e.0), six),
            };
            again.unwrap();
            assert_eq!(t.peek().b, Slot::Valid(active(6, 6)), "{how:?}");
            assert_eq!(t.raw(A), before.0);
        }
    }
}

/// An empty DPAPI result is refused before anything is written, created or deleted.
#[test]
fn an_empty_blob_is_refused_before_anything_is_stored() {
    let empty = || Failure::NotWritten(RecordError::Protector(ProtectError::Empty));
    for how in RECORDINGS {
        let t = TestKey::new();
        t.put_record(A, &active(5, 5));
        t.put_record(B, &active(4, 4));
        let before = t.both();
        let spy = Spy::new();
        let mut s = t.open_with(spy.clone()).unwrap();
        let (got, _) = record_six(how, &mut s, || *spy.fixed.lock().unwrap() = Some(vec![]));
        assert_eq!(got, Err(empty()), "{how:?}");
        assert!(empty().can_retry());
        assert_eq!(t.both(), before, "{how:?}");
    }
    // The first record: neither is the key created, nor is a damaged slot deleted.
    for damaged in [false, true] {
        let t = TestKey::new();
        if damaged {
            t.put(A, b"torn");
            t.put(B, b"torn too");
        }
        let before = t.both();
        let spy = Spy::new();
        let mut s = t.open_with(spy.clone()).unwrap();
        let CreateRecord(permit) = decide_at(&mut s, 1) else {
            panic!("the record must be created");
        };
        *spy.fixed.lock().unwrap() = Some(vec![]);
        assert_eq!(s.create_first(&permit), Err(StartError(empty())));
        assert_eq!(t.both(), before);
        assert_eq!(t.key(1, KEY_READ).is_some(), damaged);
        *spy.fixed.lock().unwrap() = None;
        s.create_first(&permit).unwrap();
    }
}

/// A failed flush leaves our own newer value in the slot. Only that exact one may be replaced, also
/// by another record with the same number. (Ordinary commits retry with the same record; this uses
/// the private write path to show the rule itself.)
#[test]
fn only_our_own_unconfirmed_write_may_be_replaced() {
    for other in [false, true] {
        let t = TestKey::new();
        t.put_record(A, &active(5, 5));
        let (mut s, fail, _) = t.open_switch(Fault::Flush);
        let _ = decide_at(&mut s, 7);
        write_raw(&mut s, State::ReviewPending).unwrap();
        fail.store(true, Ordering::SeqCst);
        assert!(write_raw(&mut s, active_at(7)).is_err());
        assert_eq!(t.peek().a, Slot::Valid(active(7, 7)), "set, not flushed");
        fail.store(false, Ordering::SeqCst);
        if other {
            t.put_record(A, &active(7, 9));
        }
        let got = write_raw(&mut s, active_at(8));
        if other {
            assert_refused(got, CHANGED);
            assert_eq!(t.peek().a, Slot::Valid(active(7, 9)));
        } else {
            got.unwrap();
            assert_eq!(t.peek().a, Slot::Valid(active(7, 8)));
        }
    }
}

/// A key that was deleted under an open record never works again, not even if it is created again.
/// So each error is permanent, and nothing creates it silently.
#[test]
fn a_deleted_key_is_a_permanent_error() {
    let t = TestKey::new();
    t.put_record(A, &active(5, 5));
    let mut s = t.serve(5);
    t.delete_key(4);
    let six = facts(&s, 6);
    for _ in 0..2 {
        let Failure::NotWritten(RecordError::Access { code, .. }) = s.advance(&six).unwrap_err().0
        else {
            panic!("the deleted key was not noticed");
        };
        assert_eq!(code, ERROR_KEY_DELETED);
        assert!(!s.catch_up(&six).unwrap_err().can_retry());
        assert!(t.key(4, KEY_READ).is_none(), "it was created again");
    }
    for code in [ERROR_KEY_DELETED, BROKEN] {
        let f = Failure::Unconfirmed {
            what: "flush it",
            code,
        };
        assert_eq!(f.can_retry(), code == BROKEN);
    }
}

#[test]
fn a_damaged_or_missing_slot_is_the_next_target() {
    for survivor in [A, B] {
        for damage in [None, Some(&b"torn"[..])] {
            let t = TestKey::new();
            t.put_record(survivor, &active(5, 5));
            if let Some(value) = damage {
                t.put(survivor.other(), value);
            }
            let kept = t.raw(survivor);
            let mut s = t.open();
            let UpdateRecord(permit) = decide_at(&mut s, 6) else {
                panic!("the record must be updated");
            };
            s.update(&permit).unwrap();
            drop(s);
            assert_eq!(t.raw(survivor), kept);
            t.serve(6);
        }
    }
}

#[test]
fn the_last_sequence_number_is_refused_instead_of_wrapping() {
    let t = TestKey::new();
    t.put_record(A, &active(u64::MAX - 1, 4));
    t.put_record(B, &active(u64::MAX, 5));
    let before = t.both();
    let mut s = t.serve(5);
    let (current, next) = (facts(&s, 5), facts(&s, 6));
    // Already refused before the next commit, which could never be protected.
    assert_eq!(
        s.catch_up(&current),
        Err(NotReady(Failure::SequenceExhausted))
    );
    let e = s.advance(&next).unwrap_err();
    assert_eq!(e.0, Failure::SequenceExhausted);
    assert!(!e.can_retry());
    // Not even the private write path can use it, and nothing was changed.
    assert_eq!(
        write_raw(&mut s, active_at(6)),
        Err(Failure::SequenceExhausted)
    );
    assert_eq!(t.both(), before);
    drop(s);
    // The generation cannot wrap either.
    let t = TestKey::new();
    t.put_record(A, &active(1, u64::MAX));
    let mut s = t.serve(u64::MAX);
    let wrapped = facts(&s, 0);
    assert_refused(s.advance(&wrapped), "not the next generation");
}

#[test]
fn a_newer_format_is_never_changed() {
    for body in [vec![2, 1, 2, 3], vec![2], vec![2; 82], vec![2; 200]] {
        for other in [None, Some(active(5, 5))] {
            let t = TestKey::new();
            t.put(A, &wrap(&body));
            match &other {
                Some(record) => t.put_record(B, record),
                // A known newer format is named, even if the other slot is refused as well.
                None => t.put_kind(B, REG_SZ, b"x"),
            }
            let before = t.both();
            let mut s = t.open();
            let want = || Refuse(RefuseReason::NewerRecordFormat(2));
            for dir in [EMPTY, valid(1), valid(5), valid(6)] {
                assert_eq!(decide(&dir, &slots(&s)), want());
            }
            let (five, six) = (facts(&s, 5), facts(&s, 6));
            assert_eq!(decide_at(&mut s, 5), want());
            s.accepted = true;
            assert_refused(s.advance(&five), NEWER);
            assert_refused(s.advance(&six), NEWER);
            assert_refused(s.create_first(&FirstRecord(five)), NEWER);
            assert_refused(write_raw(&mut s, State::ReviewPending), NEWER);
            let got = s.delete(ForgetPermit(s.session));
            assert!(matches!(got, Err(DeleteError::Refused(NEWER))), "{got:?}");
            assert_eq!(t.both(), before);
        }
    }
}

// ------------------------------------------------------------------ reporting (F4)

/// Every way in which recording a commit can fail.
fn failures() -> Vec<(Failure, bool)> {
    let access = RecordError::Access {
        what: "flush",
        key: "key".into(),
        code: BROKEN,
    };
    vec![
        (Failure::Refused(NEWER), false),
        (Failure::Refused(DELETE_UNKNOWN), false),
        (Failure::SequenceExhausted, false),
        (Failure::NotWritten(access), true),
        (
            Failure::NotWritten(RecordError::Protector(ProtectError::Os(13))),
            true,
        ),
        (
            Failure::Unconfirmed {
                what: "set the value",
                code: BROKEN,
            },
            true,
        ),
        (
            Failure::Unconfirmed {
                what: "flush it",
                code: BROKEN,
            },
            true,
        ),
    ]
}

/// F4: after a commit, every failure means "saved, but not protected", even a permanent one. The
/// daemon's approval relies on `nothing_written()` being false. Before a commit, nothing was saved.
#[test]
fn a_failure_after_a_commit_is_always_reported_as_saved() {
    for (failure, retry) in failures() {
        let cause = failure.cause();
        let text = cause.to_string();
        assert_eq!(cause.is_permanent(), !retry, "{text}");
        assert_eq!(
            text.contains("Trying again will not help"),
            !retry,
            "{text}"
        );
        let after = Behind(failure.clone());
        assert_eq!(after.can_retry(), retry);
        let after = StoreError::from(after);
        assert_eq!(after, StoreError::AnchorBehind(cause.clone()));
        assert_eq!(after.is_permanent(), !retry);
        assert!(!after.nothing_written());
        let shown = after.to_string();
        assert!(shown.starts_with("saved, but the rollback protection could not be updated: the"));

        let before = NotReady(failure.clone());
        assert_eq!(before.can_retry(), retry);
        let before = StoreError::from(before);
        assert_eq!(before, StoreError::NotSaved(cause));
        assert_eq!(before.is_permanent(), !retry);
        assert!(before.nothing_written());

        let start = StartError(failure);
        assert_eq!((start.can_retry(), start.to_string()), (retry, text));
    }
}

/// The same with real calls: a commit that could not be recorded, then the next request, then the
/// repair. A permanent failure blocks every later request before it writes anything.
#[test]
fn real_failures_around_a_commit_are_reported_correctly() {
    for point in [Fault::Set(B), Fault::Flush] {
        let t = TestKey::new();
        t.put_record(A, &active(5, 5));
        let (mut s, fail, _) = t.open_switch(point);
        assert_eq!(decide_at(&mut s, 5), serving());
        let (five, six) = (facts(&s, 5), facts(&s, 6));
        s.catch_up(&five).unwrap();
        fail.store(true, Ordering::SeqCst);
        let e: StoreError = s.advance(&six).unwrap_err().into();
        assert!(matches!(e, StoreError::AnchorBehind(_)), "{e}");
        let e: StoreError = s.catch_up(&six).unwrap_err().into();
        assert!(matches!(e, StoreError::NotSaved(_)), "{e}");
        fail.store(false, Ordering::SeqCst);
        s.catch_up(&six).unwrap();
    }
    let t = TestKey::new();
    t.put_record(A, &active(5, 5));
    let mut s = t.serve(5);
    let (five, six) = (facts(&s, 5), facts(&s, 6));
    s.blocked = Some(NEWER);
    let e: StoreError = s.advance(&six).unwrap_err().into();
    assert!(
        matches!(&e, StoreError::AnchorBehind(m) if m.is_permanent()),
        "{e}"
    );
    // Even though the record is up to date with this one.
    let e: StoreError = s.catch_up(&five).unwrap_err().into();
    assert!(
        matches!(&e, StoreError::NotSaved(m) if m.is_permanent()),
        "{e}"
    );
}

/// F11: the review names a changed volume ID as one possible cause, and never as a reason to skip
/// the review.
#[test]
fn a_missing_record_names_its_possible_causes() {
    let text = ReviewReason::NoRecord.to_string();
    for word in [
        "volume ID",
        "cloning",
        "moved",
        "cannot tell",
        "need a review",
    ] {
        assert!(text.contains(word), "{word}: {text}");
    }
    for bad in ["delete", "registry", "skip", "ignore", "safe to"] {
        assert!(!text.contains(bad), "{bad}: {text}");
    }
}

// ------------------------------------------------------------------ generation 1

/// Unusable slots are deleted and that is flushed before the first record is written. Any failure
/// in between leads to the same step again, after a restart and in the same process.
#[test]
fn generation_1_replaces_unusable_slots() {
    let torn = Some(&b"torn"[..]);
    for (a, b) in [(None, None), (torn, None), (None, torn), (torn, torn)] {
        for point in [
            Fault::OpenFlush, // not reached again, so nothing fails
            Fault::Delete(A),
            Fault::Delete(B),
            Fault::DeleteFlush,
            Fault::BeforeFirst,
            Fault::Set(A),
            Fault::Flush,
        ] {
            let t = TestKey::new();
            for (slot, value) in [(A, a), (B, b)] {
                if let Some(value) = value {
                    t.put(slot, value);
                }
            }
            let (mut s, fail, log) = t.open_switch(point);
            let CreateRecord(permit) = decide_at(&mut s, 1) else {
                panic!("the record must be created");
            };
            fail.store(true, Ordering::SeqCst);
            let result = s.create_first(&permit);
            if log.lock().unwrap().contains(&point) {
                assert!(
                    matches!(result, Err(StartError(Failure::Unconfirmed { .. }))),
                    "{point:?}: {result:?}"
                );
                let got = decide_valid(1, &t.peek());
                let want = if point == Fault::Flush {
                    serving() // the record is visible; opening it would flush it first
                } else {
                    first()
                };
                assert_eq!(got, want, "{point:?}");
                fail.store(false, Ordering::SeqCst);
                // Only the successful attempt counts below. It must flush the deletion itself,
                // even if a failed one already deleted everything.
                log.lock().unwrap().clear();
                s.create_first(&permit).unwrap();
            } else {
                // There was nothing to delete.
                result.unwrap();
            }
            let log = log.lock().unwrap();
            let last = |p| log.iter().rposition(|x| *x == p);
            if a.is_some() || b.is_some() {
                assert!(last(Fault::DeleteFlush).unwrap() < last(Fault::Set(A)).unwrap());
            }
            drop(s);
            let want = Slots {
                a: Slot::Valid(active(1, 1)),
                b: Slot::Absent,
            };
            assert_eq!(t.slots(), want);
        }
    }
}

/// `create_first` looks again before it deletes anything.
#[test]
fn generation_1_never_deletes_a_usable_record() {
    for record in [
        active(1, 2),
        active(2, 1),
        pending(1),
        foreign(active(1, 1)),
    ] {
        for slot in [A, B] {
            let t = TestKey::new();
            t.put(slot, b"torn");
            let mut s = t.open();
            let CreateRecord(permit) = decide_at(&mut s, 1) else {
                panic!("the record must be created");
            };
            t.put_record(slot, &record);
            let before = t.raw(slot);
            assert_refused(s.create_first(&permit), "must be kept");
            assert_eq!(t.raw(slot), before);
        }
    }
}

// ------------------------------------------------------------------ deletion (F6)

/// What the owner would be asked, with the record still open.
#[track_caller]
fn request(s: &mut RecordStore) -> ForgetRequest {
    match s.decide(None) {
        StoreRemoved(request) => request,
        other => panic!("there is nothing to forget: {other:?}"),
    }
}

/// With the right code.
#[track_caller]
fn permit(s: &mut RecordStore) -> ForgetPermit {
    let request = request(s);
    let code = request.code();
    request.confirm(&code).unwrap()
}

fn forget(s: &mut RecordStore) -> Result<(), DeleteError> {
    let permit = permit(s);
    s.delete(permit)
}

#[track_caller]
fn assert_kept(result: Result<(), DeleteError>, reason: &str) {
    match &result {
        Err(DeleteError::Refused(why)) if why.contains(reason) => {
            let text = result.unwrap_err().to_string();
            assert!(text.contains("was not deleted"), "{text}");
        }
        _ => panic!("expected '{reason}', got {result:?}"),
    }
}

#[test]
fn deleting_removes_both_slots_and_flushes() {
    for (a, b) in [(active(4, 4), active(5, 5)), (active(6, 6), active(5, 5))] {
        let t = TestKey::empty();
        t.put_record(A, &a);
        t.put_record(B, &b);
        let (mut s, _, log) = t.open_switch(Fault::OpenFlush);
        forget(&mut s).unwrap();
        assert_eq!(t.both(), (None, None));
        // Both slots are read again first. Then the older one is deleted before the newer one.
        let older = if a.seq < b.seq { A } else { B };
        let want = [
            Fault::Read(A),
            Fault::Read(B),
            Fault::Delete(older),
            Fault::DeleteFlushFirst,
            Fault::Delete(older.other()),
            Fault::DeleteFlush,
        ];
        assert_eq!(*log.lock().unwrap(), want);
        drop(s);
        assert_eq!(t.open().decide(None), FirstRun);
    }
    // A single damaged slot, or an unfinished review, can be forgotten too.
    for value in [None, Some(pending(3))] {
        let t = TestKey::empty();
        match &value {
            Some(record) => t.put_record(B, record),
            None => t.put(B, b"torn"),
        }
        forget(&mut t.open()).unwrap();
        assert_eq!(t.slots(), Slots::ABSENT);
    }
}

/// Valid records go first, the older one first, and a damaged value goes last, whichever slot
/// holds what (the table at `forget_order`). The newest valid record alone would delete a damaged
/// value first, which may have been newer than the valid one.
#[test]
fn forgetting_deletes_valid_records_oldest_first_and_damage_last() {
    enum V {
        R(Record),
        Torn,
        None,
    }
    let cases = [
        (V::R(active(4, 4)), V::R(active(5, 5)), A),
        (V::R(active(6, 6)), V::R(active(5, 5)), B),
        (V::R(active(5, 5)), V::Torn, A),
        (V::Torn, V::R(active(5, 5)), B),
        (V::Torn, V::Torn, A),
        (V::R(active(5, 5)), V::None, A),
        (V::None, V::R(active(5, 5)), B),
        (V::Torn, V::None, B),
        (V::None, V::Torn, A),
        (V::R(active(4, 4)), V::R(pending(5)), A),
        (V::R(active(5, 5)), V::R(pending(4)), B),
    ];
    for (n, (a, b, first)) in cases.into_iter().enumerate() {
        let t = TestKey::empty();
        for (slot, value) in [(A, &a), (B, &b)] {
            match value {
                V::R(record) => t.put_record(slot, record),
                V::Torn => t.put(slot, b"torn"),
                V::None => {}
            }
        }
        let (mut s, _, log) = t.open_switch(Fault::OpenFlush);
        forget(&mut s).unwrap();
        let deletes: Vec<_> = log
            .lock()
            .unwrap()
            .iter()
            .copied()
            .filter(|p| {
                matches!(
                    p,
                    Fault::Delete(_) | Fault::DeleteFlushFirst | Fault::DeleteFlush
                )
            })
            .collect();
        let want = [
            Fault::Delete(first),
            Fault::DeleteFlushFirst,
            Fault::Delete(first.other()),
            Fault::DeleteFlush,
        ];
        assert_eq!(deletes, want, "case {n}");
        drop(s);
        assert_eq!(t.slots(), Slots::ABSENT, "case {n}");
    }
}

/// Only an empty directory with a record, and only the exact code.
#[test]
fn forgetting_needs_the_exact_code_for_an_empty_directory() {
    let t = TestKey::empty();
    t.put_record(A, &active(5, 5));
    let before = t.both();
    let mut s = t.open();
    let code = request(&mut s).code();
    let hex = &t.id.to_string()[..8];
    assert_eq!(code, format!("FORGET {hex}"));
    let mut wrong = vec![
        String::new(),
        "FORGET".into(),
        "FORGET ".into(),
        hex.into(),
        code.to_lowercase(),
        format!("{code}\n"),
        format!("{code}\r\n"),
        format!("{code} "),
        format!(" {code}"),
        format!("FORGET  {hex}"),
        format!("{code}0"),
        code[..code.len() - 1].into(),
        format!("FORGET {}", t.id),
        format!("REVOKE ALL {hex}"),
        format!("FORGET {}", &PATH.to_string()[..8]),
    ];
    if hex.bytes().any(|b| b.is_ascii_alphabetic()) {
        wrong.push(format!("FORGET {}", hex.to_uppercase()));
    }
    for typed in wrong.iter().filter(|w| **w != code) {
        assert!(request(&mut s).confirm(typed).is_none(), "{typed:?}");
    }
    assert_eq!(t.both(), before);
    forget(&mut s).unwrap();
    drop(s);

    // Nothing to forget, or not empty.
    assert_eq!(t.open().decide(None), FirstRun);
    for name in ["store", "store.init", "initialized", "other"] {
        let t = TestKey::empty();
        t.put_record(A, &active(5, 5));
        if name.starts_with("store") {
            std::fs::create_dir(t.data().join(name)).unwrap();
        } else {
            std::fs::write(t.data().join(name), b"x").unwrap();
        }
        let mut s = t.open();
        for check in [
            None,
            Some(StoreCheck::Invalid),
            Some(StoreCheck::NewerSchema),
            Some(StoreCheck::AnchorMismatch),
            Some(StoreCheck::Valid(facts(&s, 5))),
        ] {
            let got = s.decide(check);
            assert!(!matches!(got, StoreRemoved(_)), "{name}: {got:?}");
        }
    }
}

/// Something appeared in the directory after the owner confirmed, under the held lock.
#[test]
fn nothing_is_deleted_if_the_directory_changed_after_the_permit() {
    for name in ["store", "store.init", "initialized", "other"] {
        let t = TestKey::empty();
        t.put_record(A, &active(4, 4));
        t.put_record(B, &active(5, 5));
        let before = t.both();
        let mut s = t.open();
        let permit = permit(&mut s);
        let path = t.data().join(name);
        if name.starts_with("store") {
            std::fs::create_dir(path).unwrap();
        } else {
            std::fs::write(path, b"x").unwrap();
        }
        assert_kept(s.delete(permit), "not empty");
        assert_eq!(t.both(), before, "{name}");
    }
    // An unsafe entry cannot be judged at all.
    let t = TestKey::empty();
    t.put_record(A, &active(5, 5));
    let before = t.both();
    let mut s = t.open();
    let permit = permit(&mut s);
    std::fs::create_dir(t.data().join("unexpected")).unwrap();
    let got = s.delete(permit);
    assert!(matches!(got, Err(DeleteError::Directory(_))), "{got:?}");
    assert_eq!(t.both(), before);
}

/// The record changed after the owner confirmed. Even the same content in a new blob counts.
#[test]
fn nothing_is_deleted_if_the_record_changed_after_the_permit() {
    type Change = fn(&TestKey);
    let changes: [(&str, Change); 8] = [
        ("newer record", |t| t.put_record(A, &active(6, 6))),
        ("protected again", |t| t.put_record(B, &active(5, 5))),
        ("damaged", |t| t.put(A, b"torn")),
        ("other type", |t| {
            let value = t.raw(B).unwrap();
            t.put_kind(B, REG_SZ, &value);
        }),
        ("too large", |t| t.put(A, &vec![0; MAX_VALUE + 1])),
        ("newer format", |t| t.put(A, &wrap(&[2, 0]))),
        ("newer version", |t| {
            t.put(A, b"AGTREC02 and whatever follows")
        }),
        ("removed", |t| {
            let key = t.walk(false).unwrap().unwrap();
            key.delete_value("A").unwrap();
        }),
    ];
    for (what, change) in changes {
        let t = TestKey::empty();
        t.put_record(A, &active(4, 4));
        t.put_record(B, &active(5, 5));
        let mut s = t.open();
        let permit = permit(&mut s);
        change(&t);
        let before = t.both();
        assert_kept(s.delete(permit), "the record changed");
        assert_eq!(t.both(), before, "{what}");
    }
    // It cannot be read again: an error is not "unchanged". The key itself was replaced.
    let t = TestKey::empty();
    t.put_record(B, &active(5, 5));
    let (mut s, fail, _) = t.open_switch(Fault::Read(B));
    let first = permit(&mut s);
    fail.store(true, Ordering::SeqCst);
    let got = s.delete(first);
    assert!(matches!(got, Err(DeleteError::Record(_))), "{got:?}");
    drop(s);
    let mut s = t.open();
    let second = permit(&mut s);
    let value = t.raw(B).unwrap();
    t.delete_key(4);
    t.put(B, &value);
    let got = s.delete(second);
    assert!(matches!(got, Err(DeleteError::Record(_))), "{got:?}");
    assert_eq!(t.raw(B), Some(value));
}

/// The key is checked again before anything is deleted: no subkey, no value other than `A` and
/// `B` (not even the default value), and the whole path from `HKCU\Software` without a link and
/// with safe permissions. If any of that changed after the owner confirmed, nothing is deleted:
/// neither the two values nor anything that appeared.
#[test]
fn nothing_is_deleted_if_the_key_is_not_as_expected() {
    type Change = fn(&TestKey);
    let changes: [(&str, Change, &str); 4] = [
        (
            "another value",
            |t| t.put_kind_named("C", REG_BINARY, b"x"),
            "does not know",
        ),
        (
            "the default value",
            |t| t.put_kind_named("", REG_SZ, b"x\0"),
            "does not know",
        ),
        ("a subkey", |t| t.subkey("below"), "does not know"),
        (
            "unsafe permissions above",
            |t| {
                let loose = format!("{}(A;CI;KA;;;{STRANGER})", private_dacl());
                t.set_dacl(2, &loose);
            },
            "",
        ),
    ];
    for (what, change, reason) in changes {
        let t = TestKey::empty();
        t.put_record(A, &active(4, 4));
        t.put_record(B, &active(5, 5));
        let mut s = t.open();
        let permit = permit(&mut s);
        change(&t);
        let before = t.both();
        let got = s.delete(permit);
        if reason.is_empty() {
            let unsafe_key = matches!(
                &got,
                Err(DeleteError::Record(RecordError::Permissions { .. }))
            );
            assert!(unsafe_key, "{what}: {got:?}");
        } else {
            assert_kept(got, reason);
        }
        assert_eq!(t.both(), before, "{what}");
        assert!(t.both().0.is_some() && t.both().1.is_some(), "{what}");
    }
}

/// The record's key, or a key above it, was deleted after the owner confirmed, and nothing created
/// it again. The walk from the top finds no key, so nothing is deleted, and nothing is created.
#[test]
fn nothing_is_deleted_if_the_key_is_gone_after_the_permit() {
    for depth in [4, 2] {
        let t = TestKey::empty();
        t.put_record(A, &active(5, 5));
        let mut s = t.open();
        let permit = permit(&mut s);
        t.delete_key(depth);
        assert_kept(s.delete(permit), "the registry key is gone");
        assert!(
            t.key(depth, KEY_READ).is_none(),
            "depth {depth} was created again"
        );
    }
}

/// A permit works once, with one open record, for one path. The compiler already rules out using
/// the same permit twice (it is moved, and cannot be cloned). These are two permits.
#[test]
fn a_permit_cannot_be_used_elsewhere_or_twice() {
    let (t, t2) = (TestKey::empty(), TestKey::empty());
    for t in [&t, &t2] {
        t.put_record(A, &active(5, 5));
    }
    let before = t2.both();
    // Another path, with both records open.
    let (mut s, mut s2) = (t.open(), t2.open());
    let stolen = permit(&mut s);
    assert_kept(s2.delete(stolen), WRONG_SESSION);
    assert_eq!(t2.both(), before);
    // Another record at the same path: the permit outlived its lock.
    let stale = permit(&mut s);
    drop(s);
    let mut s = t.open();
    assert_kept(s.delete(stale), WRONG_SESSION);
    assert!(t.raw(A).is_some());
    // A second deletion, with a second permit from before the first one.
    let (one, two) = (permit(&mut s), permit(&mut s));
    s.delete(one).unwrap();
    assert_eq!(s.decide(None), Refuse(RefuseReason::OutOfDate));
    t.put_record(A, &active(5, 5));
    assert_kept(s.delete(two), DELETED);
    assert!(t.raw(A).is_some(), "the new record must survive");
    // A refused attempt uses up the permission as well.
    let (one, two) = (permit(&mut s2), permit(&mut s2));
    std::fs::write(t2.data().join("other"), b"x").unwrap();
    assert_kept(s2.delete(one), "not empty");
    std::fs::remove_file(t2.data().join("other")).unwrap();
    assert_kept(s2.delete(two), "already changed");
    assert_eq!(t2.both(), before);
}

#[test]
fn a_failed_deletion_has_an_unknown_outcome() {
    for (point, left) in [
        (Fault::Delete(A), (true, true)),
        (Fault::Delete(B), (false, true)),
        (Fault::DeleteFlushFirst, (false, true)),
        (Fault::DeleteFlush, (false, false)),
    ] {
        let t = TestKey::empty();
        t.put_record(A, &active(4, 4));
        t.put_record(B, &active(5, 5));
        let (mut s, fail, _) = t.open_switch(point);
        let (one, two) = (permit(&mut s), permit(&mut s));
        fail.store(true, Ordering::SeqCst);
        let got = s.delete(one);
        assert!(
            matches!(got, Err(DeleteError::Unknown { code: BROKEN, .. })),
            "{got:?}"
        );
        let text = got.unwrap_err().to_string();
        assert!(text.contains("unknown whether"), "{text}");
        assert_eq!((t.raw(A).is_some(), t.raw(B).is_some()), left);
        // Nothing more happens through this record, not even another deletion.
        fail.store(false, Ordering::SeqCst);
        let at = facts(&s, 6);
        s.accepted = true;
        assert_refused(s.advance(&at), DELETE_UNKNOWN);
        assert_refused(s.catch_up(&at), DELETE_UNKNOWN);
        assert_refused(write_raw(&mut s, active_at(6)), DELETE_UNKNOWN);
        assert_refused(s.create_first(&FirstRecord(at)), DELETE_UNKNOWN);
        assert_kept(s.delete(two), DELETE_UNKNOWN);
        assert_eq!(s.decide(None), Refuse(RefuseReason::OutOfDate));
        assert_eq!((t.raw(A).is_some(), t.raw(B).is_some()), left);
        drop(s);
        // Opening it again flushes first, and so settles it. What is left needs a new code.
        let (mut s, _, _) = t.open_switch(point);
        if left.1 {
            forget(&mut s).unwrap();
            drop(s);
            assert_eq!(t.open().decide(None), FirstRun);
        } else {
            assert_eq!(s.decide(None), FirstRun);
        }
    }
}

// ------------------------------------------------------------------ a pending review from before

/// No build writes `ReviewPending` any more, but an older development build could have. Such a
/// record is the newest whatever the other slot holds, needs a review for good, and nothing can
/// write over it: not an update, not a first record, and not an ordinary commit, even if start-up
/// had accepted the store by mistake.
#[test]
fn a_pending_review_from_an_older_build_blocks_every_write() {
    for (a, b) in [
        (Some(active(5, 5)), Some(pending(6))),
        (Some(pending(6)), Some(active(5, 5))),
        (None, Some(pending(6))),
        (Some(pending(1)), None),
    ] {
        let t = TestKey::new();
        for (slot, record) in [(A, a), (B, b)] {
            match record {
                Some(record) => t.put_record(slot, &record),
                None => t.put(slot, b"torn"),
            }
        }
        let before = t.both();
        let mut s = t.open();
        // Generation 6 would otherwise be exactly one linked commit ahead.
        for generation in [1, 5, 6] {
            let got = decide_at(&mut s, generation);
            assert_eq!(got, reviewing(ReviewReason::RecoveryUnfinished));
            let at = facts(&s, generation);
            assert_refused(s.advance(&at), "did not accept");
            assert_refused(s.update(&MissingCommit(at)), REVIEWING);
            assert_refused(s.create_first(&FirstRecord(at)), "already exists");
            s.accepted = true;
            assert_refused(s.advance(&at), REVIEWING);
            assert_refused(s.catch_up(&at), REVIEWING);
            s.accepted = false;
        }
        assert_eq!(
            review_action(ReviewReason::RecoveryUnfinished),
            ReviewAction::ForgetOnly
        );
        drop(s);
        assert_eq!(t.both(), before);
    }
}

// ------------------------------------------------------------------ real stores (F1)

const V1_0: Version = Version(0, 1, 0);
const V2_0: Version = Version(0, 2, 0);
const STEP_2: Step = &[("extra", "CREATE TABLE extra (id INTEGER PRIMARY KEY)")];
const STEP_3: Step = &[("more", "CREATE TABLE more (id INTEGER PRIMARY KEY)")];
/// Two migrations more than the real schema. (The name is older than the real schema 2.)
const SCHEMA_3: &[Step] = &[db::V1, db::V2, db::V3, db::V4, db::V5, db::V6, STEP_2, STEP_3];

/// Options with a record root of their own, next to the one of [`TestKey`]. So a store made with
/// them has no record as far as the rest of these tests is concerned, like one from before there
/// were records.
fn options(t: &Place, version: Version) -> StoreOptions {
    let mut o = real_options(t, version);
    o.record_root += "-Old";
    o
}

/// The options that a real start would use, with the same record as [`TestKey`].
fn real_options(t: &Place, version: Version) -> StoreOptions {
    let protector = platform_protector().unwrap();
    StoreOptions::new(t.data.clone(), protector, vec![], version, t.root.clone())
}

/// What the store's own checks found, as step 3 will pass it on.
fn checked(s: &RecordStore, opened: &Opened) -> StoreCheck {
    match opened.anchor {
        Ok(_) => StoreCheck::Valid(s.facts(opened.store_id, &opened.current.index)),
        Err(_) => StoreCheck::AnchorMismatch,
    }
}

/// Decide with the checks of a real store.
#[track_caller]
fn decide_checked(s: &mut RecordStore, check: StoreCheck) -> Decision {
    s.decide(Some(check))
}

/// F1, with nothing but `db::initialize`. The real previous root is not zero.
#[test]
fn f1_a_really_initialized_database_is_accepted_at_generation_1() {
    let index = &chain()[0];
    assert_eq!(index.generation, 1);
    assert_ne!(index.prev_root, Hash::default());
    let t = TestKey::new(); // must outlive the record, which holds the lock
    let mut s = t.open();
    let check = StoreCheck::Valid(s.facts(ID, index));
    let got = s.decide(Some(check));
    assert!(matches!(got, CreateRecord(_)), "{got:?}");
}

/// F1, with stores made and changed only by the production code: new, after the version was
/// raised, migrated, with a lagging anchor, and with a rolled-back database.
#[test]
fn f1_facts_from_real_stores_are_accepted() {
    let t = TestKey::empty();
    let data = t.data();
    let place = Place::of(&t);
    drop(Store::open(options(&place, V1_0)).unwrap());
    let look = |schema: &'static [Step]| {
        let opened = Opened::new(&data, schema);
        let generation = opened.current.index.generation;
        (opened, generation)
    };
    // A new store.
    let (opened, generation) = look(db::SCHEMA);
    assert!(matches!((generation, &opened.anchor), (1, Ok(true))));
    assert_ne!(opened.current.index.prev_root, Hash::default());
    let mut s = t.open();
    let check = checked(&s, &opened);
    let CreateRecord(permit) = s.decide(Some(check)) else {
        panic!("the real store must get its first record");
    };
    s.create_first(&permit).unwrap();
    drop((s, opened));
    let expect_update = |schema, want: u64, anchor_current| {
        let (opened, generation) = look(schema);
        assert_eq!(generation, want);
        assert_eq!(opened.anchor.as_ref().ok(), Some(&anchor_current));
        let mut s = t.open();
        let check = checked(&s, &opened);
        let UpdateRecord(permit) = s.decide(Some(check)) else {
            panic!("generation {want} must link to the record");
        };
        s.update(&permit).unwrap();
        drop(s);
        let mut s = t.open();
        let check = checked(&s, &opened);
        assert_eq!(
            decide_checked(&mut s, check),
            serving(),
            "also with a lagging anchor"
        );
    };
    // After `raise_installed_version`.
    drop(Store::open(options(&place, V2_0)).unwrap());
    expect_update(db::SCHEMA, 2, true);
    let old_db = std::fs::read(data.join(STORE_DIR).join("bridge.db")).unwrap();
    // After a migration.
    const SCHEMA_2: &[Step] = &[db::V1, db::V2, db::V3, db::V4, db::V5, db::V6, STEP_2];
    drop(Store::open_with_schema(options(&place, V2_0), SCHEMA_2).unwrap());
    expect_update(SCHEMA_2, 3, true);
    // The anchor is one generation behind.
    let mut o = options(&place, V2_0);
    let fail = Arc::new(AtomicBool::new(false));
    let on = fail.clone();
    o.fault_hook = Some(Arc::new(move |p| {
        if p == FaultPoint::BeforeAnchor && on.load(Ordering::SeqCst) {
            return Err(io::Error::other("injected"));
        }
        Ok(())
    }));
    let (mut real, _) = Store::open_with_schema(o, SCHEMA_2).unwrap();
    fail.store(true, Ordering::SeqCst);
    let got = real.set_emergency(true, OffsetDateTime::now_utc());
    assert!(matches!(got, Err(StoreError::AnchorBehind(_))), "{got:?}");
    drop(real);
    expect_update(SCHEMA_2, 4, false);
    // An older database with the newer anchor: the store's own check refuses, whatever the record.
    std::fs::write(data.join(STORE_DIR).join("bridge.db"), old_db).unwrap();
    let (opened, _) = look(db::SCHEMA);
    assert!(matches!(opened.anchor, Err(OpenError::RolledBack { .. })));
    let mut s = t.open();
    let check = checked(&s, &opened);
    let got = s.decide(Some(check));
    assert_eq!(got, Refuse(RefuseReason::AnchorMismatch));
}

/// The point of it all, with a real store: the database and anchor of generation 2 are put back
/// together. The store's own checks accept them, but the record does not.
#[test]
fn a_really_rolled_back_store_needs_a_review() {
    let t = TestKey::empty();
    let place = Place::of(&t);
    start_up(&place, db::SCHEMA, V1_0, &Stops::none()).unwrap();
    start_up(&place, db::SCHEMA, V2_0, &Stops::none()).unwrap();
    let files = ["bridge.db", "anchor"].map(|f| t.data().join(STORE_DIR).join(f));
    let old = files.each_ref().map(|f| std::fs::read(f).unwrap());
    start_up(&place, db::SCHEMA, Version(0, 3, 0), &Stops::none()).unwrap();
    for (file, old) in files.iter().zip(old) {
        std::fs::write(file, old).unwrap();
    }
    let opened = Opened::new(&t.data(), db::SCHEMA);
    assert!(matches!(opened.anchor, Ok(true)));
    let mut s = t.open();
    let check = checked(&s, &opened);
    let got = decide_checked(&mut s, check);
    assert_eq!(got, reviewing(ReviewReason::Mismatch));
}

// ------------------------------------------------------------------ start-up (F5)

/// Stops at the n-th boundary, and at every later one. In a child process, it waits to be killed
/// instead.
struct Stops {
    left: AtomicUsize,
    park: bool,
    log: Mutex<Vec<String>>,
}

#[derive(Debug)]
struct Stopped;

impl Stops {
    fn after(left: usize, park: bool) -> Arc<Self> {
        Arc::new(Self {
            left: AtomicUsize::new(left),
            park,
            log: Mutex::default(),
        })
    }

    fn none() -> Arc<Self> {
        Self::after(usize::MAX, false)
    }

    fn at(&self, boundary: &str) -> Result<(), Stopped> {
        self.log.lock().unwrap().push(boundary.into());
        let left = self.left.load(Ordering::SeqCst);
        if left > 0 {
            self.left.store(left - 1, Ordering::SeqCst);
            return Ok(());
        }
        if self.park {
            println!("\n{READY} {boundary}");
            loop {
                std::thread::park();
            }
        }
        Err(Stopped)
    }

    /// Any failure must come from a stop and not from a bug.
    #[track_caller]
    fn check<T, E: fmt::Debug>(&self, result: Result<T, E>) -> Result<T, Stopped> {
        result.map_err(|e| {
            let stopped = self.left.load(Ordering::SeqCst) == 0;
            assert!(stopped, "unexpected failure: {e:?}");
            Stopped
        })
    }
}

/// Where a record and its store are. Unlike [`TestKey`], a child process can have it too.
struct Place {
    root: String,
    data: PathBuf,
}

impl Place {
    fn of(t: &TestKey) -> Self {
        Self {
            root: t.root_text(),
            data: t.data(),
        }
    }
}

/// The **real** start, with every boundary in it as a possible stop: each step inside the record,
/// and each point of the store except the ones before a new store is complete. (A start that stops
/// there must be refused, and tests of the store check that.) Panics if a normal stop led to a
/// review, a refusal, or any other error that the owner would have to deal with.
fn start_up(
    place: &Place,
    schema: &'static [Step],
    version: Version,
    stops: &Arc<Stops>,
) -> Result<(), Stopped> {
    let mut o = real_options(place, version);
    stop_at_every_boundary(&mut o, stops);
    match Store::open_with_schema(o, schema) {
        Ok(_) => stops.at("started"),
        Err(e) => {
            let log = stops.log.lock().unwrap().clone();
            let stopped = matches!(
                e,
                OpenError::Io { .. } | OpenError::Record(_) | OpenError::NotStarted(_)
            );
            assert!(stopped, "a normal stop led to: {e} ({log:?})");
            stops.check(Err(e))
        }
    }
}

fn stop_at_every_boundary(o: &mut StoreOptions, stops: &Arc<Stops>) {
    use FaultPoint::*;
    let hook = stops.clone();
    o.fault_hook = Some(Arc::new(move |p| match p {
        InitStagingCreated | InitKeyWritten | InitKeysDone | InitDatabaseDone
        | InitBeforeRename => Ok(()),
        p => {
            let stop = hook.at(&format!("{p:?}"));
            stop.map_err(|Stopped| io::Error::other("stopped"))
        }
    }));
    let hook = stops.clone();
    o.record_fault_hook = Some(Arc::new(move |p| match p {
        Fault::Read(_) => Ok(()), // changes nothing
        p => hook.at(&format!("{p:?}")).map_err(|Stopped| BROKEN),
    }));
}

/// The situations that a start can begin with, and the generation it must end with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Before {
    /// A first run.
    Nothing,
    /// Generation 1 from before there were records, two migrations behind. If a migration came
    /// before the first record, a stop after it would need a review.
    OldStore,
    /// Generation 3. The anchor and the record are one commit behind.
    OneBehind,
}

impl Before {
    fn prepare(self, place: &Place) -> (&'static [Step], Version, u64) {
        let first = |v| drop(Store::open(options(place, v)).unwrap());
        match self {
            Self::Nothing => return (db::SCHEMA, V1_0, 1),
            Self::OldStore => {
                first(V1_0);
                return (SCHEMA_3, V2_0, 4);
            }
            Self::OneBehind => {}
        }
        start_up(place, db::SCHEMA, V1_0, &Stops::none()).unwrap();
        start_up(place, db::SCHEMA, Version(0, 1, 1), &Stops::none()).unwrap();
        let mut o = real_options(place, V1_0);
        o.fault_hook = Some(Arc::new(|p| match p {
            FaultPoint::BeforeAnchor => Err(io::Error::other("injected")),
            _ => Ok(()),
        }));
        let (mut real, _) = Store::open(o).unwrap();
        let got = real.set_emergency(true, OffsetDateTime::now_utc());
        assert!(matches!(got, Err(StoreError::AnchorBehind(_))), "{got:?}");
        (SCHEMA_3, V2_0, 6)
    }
}

const ALL_BEFORE: [Before; 3] = [Before::Nothing, Before::OldStore, Before::OneBehind];

/// The database, the anchor and the record agree, at this generation.
fn assert_settled(t: &TestKey, schema: &'static [Step], generation: u64) {
    let opened = Opened::new(&t.data(), schema);
    assert_eq!(opened.version as usize, schema.len());
    assert_eq!(opened.current.index.generation, generation);
    assert!(matches!(opened.anchor, Ok(true)));
    let mut s = t.open();
    let check = checked(&s, &opened);
    assert_eq!(decide_checked(&mut s, check), serving());
}

/// F5: stop at every boundary, also with a slot that is then certainly damaged, and start again.
/// A value torn inside its blob is covered by
/// [`a_record_torn_inside_the_blob_at_any_startup_boundary_never_needs_a_review`].
#[test]
fn a_stop_at_any_startup_boundary_never_needs_a_review() {
    for before in ALL_BEFORE {
        for torn in [false, true] {
            let mut stop = 0;
            loop {
                let t = TestKey::empty();
                let place = Place::of(&t);
                let (schema, version, generation) = before.prepare(&place);
                let stops = Stops::after(stop, false);
                let done = start_up(&place, schema, version, &stops).is_ok();
                let last = stops.log.lock().unwrap().last().unwrap().clone();
                if torn {
                    // The write that was about to happen left rubbish in its slot.
                    match last.as_str() {
                        "Set(A)" => t.put(A, b"torn"),
                        "Set(B)" => t.put(B, b"torn"),
                        _ => {}
                    }
                }
                start_up(&place, schema, version, &Stops::none()).unwrap();
                assert_settled(&t, schema, generation);
                if done {
                    println!("BOUNDARIES: {before:?}, torn {torn}: {stop}");
                    assert!(stop >= if before == Before::Nothing { 6 } else { 20 });
                    break;
                }
                stop += 1;
            }
        }
    }
}

/// F5: many stops in a row. Each start of the same store gets one boundary further than the one
/// before, from its own beginning.
#[test]
fn repeated_stops_never_need_a_review() {
    for before in ALL_BEFORE {
        let t = TestKey::empty();
        let place = Place::of(&t);
        let (schema, version, generation) = before.prepare(&place);
        let mut stop = 0;
        while start_up(&place, schema, version, &Stops::after(stop, false)).is_err() {
            stop += 1;
        }
        assert!(stop > 0);
        assert_settled(&t, schema, generation);
    }
}

/// Why the order matters: a migration before the first record, then a crash. The API cannot tell
/// this from an older copy of a store.
#[test]
fn a_migration_before_the_first_record_would_need_a_review() {
    let t = TestKey::empty();
    let place = Place::of(&t);
    let (schema, version, _) = Before::OldStore.prepare(&place);
    // One migration more than the store has.
    drop(
        Store::open_with_schema(options(&place, version), &schema[..db::SCHEMA.len() + 1]).unwrap(),
    );
    let opened = Opened::new(&t.data(), schema);
    let mut s = t.open();
    let check = checked(&s, &opened);
    assert_eq!(
        decide_checked(&mut s, check),
        reviewing(ReviewReason::NoRecord)
    );
}

// ------------------------------------------------------------------ the migrations to schema 2 (A33) and 3 (S5-1)

/// A store of an older build with `version` steps of the real schema (1: the last one without
/// device key fingerprints, 2: the last one without room records), with its record current and
/// one device, as an installed older version leaves it. Returns the generation that the
/// migration by one step must end with: one more.
fn old_store(place: &Place, version: usize) -> u64 {
    let schema = &db::SCHEMA[..version];
    let (mut s, _) = Store::open_with_schema(real_options(place, V1_0), schema).unwrap();
    let now = OffsetDateTime::now_utc();
    s.register_device(bridge_security::registry::DeviceRecord {
        device_id: "dev-a".into(),
        name: "phone".into(),
        platform: "android".into(),
        cert_serial_hex: "0a".into(),
        not_after: now + time::Duration::days(1),
        registered_at: now,
        revoked_at: None,
        permissions: Default::default(),
        device_spki_fingerprint: None,
    })
    .unwrap();
    drop(s);
    let opened = Opened::new(&place.data, schema);
    assert_eq!(opened.version as usize, version);
    opened.current.index.generation + 1
}

/// Settled at `schema`, and the device of [`old_store`] kept, with no fingerprint ("unknown"):
/// the migration never makes one up. A migrated store has no room records.
fn assert_migrated(t: &TestKey, schema: &'static [Step], generation: u64) {
    assert_settled(t, schema, generation);
    let opened = Opened::new(&t.data(), schema);
    assert_eq!(opened.version as usize, schema.len());
    let device = &opened.current.state.devices["dev-a"];
    assert_eq!(device.device_spki_fingerprint, None);
    assert!(device.revoked_at.is_none());
    assert!(opened.current.state.rooms.is_empty());
}

/// F5 for one step only: the real start of a store with `to - 1` steps, with the first `to` steps
/// of the real schema, stops at every boundary (catch_up, the migration's commit, the anchor,
/// advance, the marker and the installed version), and the next start finishes it without a
/// review.
fn stop_at_every_boundary_of_one_migration(to: usize) {
    let schema = &db::SCHEMA[..to];
    let mut stop = 0;
    let mut seen = Vec::new();
    loop {
        let t = TestKey::empty();
        let place = Place::of(&t);
        let generation = old_store(&place, to - 1);
        let stops = Stops::after(stop, false);
        let done = start_up(&place, schema, V1_0, &stops).is_ok();
        seen.push(stops.log.lock().unwrap().last().unwrap().clone());
        if done {
            // A start that finished left nothing for the next one to repair.
            assert_migrated(&t, schema, generation);
        }
        start_up(&place, schema, V1_0, &Stops::none()).unwrap();
        assert_migrated(&t, schema, generation);
        if done {
            println!("MIGRATION TO {to} BOUNDARIES: {stop}");
            for boundary in ["BeforeMigration", "AfterMigration", "AfterRecord"] {
                assert!(seen.iter().any(|b| b == boundary), "{boundary}: {seen:?}");
            }
            break;
        }
        stop += 1;
    }
}

/// The same, with the process really killed at every boundary of that start.
fn kill_at_every_boundary_of_one_migration(to: usize) {
    let schema = &db::SCHEMA[..to];
    let mut stop = 0;
    let mut seen = Vec::new();
    loop {
        let t = TestKey::empty();
        let place = Place::of(&t);
        let generation = old_store(&place, to - 1);
        let mut child = child_with(&place, &stop.to_string(), Some(to));
        let line = report(&mut child, CHILD_LIMIT);
        drop(child);
        let line = line.unwrap_or_else(|e| panic!("the child did not report: {e}"));
        seen.push(line.clone());
        if line.starts_with(DONE) {
            assert_migrated(&t, schema, generation);
        }
        start_up(&place, schema, V1_0, &Stops::none()).unwrap();
        assert_migrated(&t, schema, generation);
        if line.starts_with(DONE) {
            println!("KILLED WHILE MIGRATING TO {to}: {stop} boundaries");
            for boundary in ["BeforeMigration", "AfterMigration", "AfterRecord"] {
                let at = format!("{READY} {boundary}");
                assert!(seen.contains(&at), "{boundary}: {seen:?}");
            }
            break;
        }
        stop += 1;
    }
}

#[test]
fn a_stop_at_any_boundary_of_the_migration_to_schema_2_never_needs_a_review() {
    stop_at_every_boundary_of_one_migration(2);
}

#[test]
fn a_process_killed_while_migrating_to_schema_2_never_needs_a_review() {
    kill_at_every_boundary_of_one_migration(2);
}

/// S5-1: the same for the migration from schema 2 to 3 (the room tables).
#[test]
fn a_stop_at_any_boundary_of_the_migration_to_schema_3_never_needs_a_review() {
    stop_at_every_boundary_of_one_migration(3);
}

#[test]
fn a_process_killed_while_migrating_to_schema_3_never_needs_a_review() {
    kill_at_every_boundary_of_one_migration(3);
}

/// The same for the migration from schema 3 to 4 (the network settings). A migrated store has
/// the defaults: same-network access off.
#[test]
fn a_stop_at_any_boundary_of_the_migration_to_schema_4_never_needs_a_review() {
    stop_at_every_boundary_of_one_migration(4);
    let t = TestKey::empty();
    let place = Place::of(&t);
    old_store(&place, 3);
    let schema = &db::SCHEMA[..4];
    start_up(&place, schema, V1_0, &Stops::none()).unwrap();
    let opened = Opened::new(&t.data(), schema);
    assert_eq!(
        opened.current.state.network,
        crate::network::NetworkSettings::default()
    );
}

#[test]
fn a_process_killed_while_migrating_to_schema_4_never_needs_a_review() {
    kill_at_every_boundary_of_one_migration(4);
}

/// S4a: the same for the migration from schema 4 to 5 (execution profiles, AI room fields). A
/// migrated store has no execution profile.
#[test]
fn a_stop_at_any_boundary_of_the_migration_to_schema_5_never_needs_a_review() {
    let schema5 = &db::SCHEMA[..5];
    stop_at_every_boundary_of_one_migration(5);
    let t = TestKey::empty();
    let place = Place::of(&t);
    old_store(&place, 4);
    start_up(&place, schema5, V1_0, &Stops::none()).unwrap();
    let opened = Opened::new(&t.data(), schema5);
    assert_eq!(opened.version, 5);
    assert!(opened.current.state.exec_profiles.is_empty());
}

/// Step 5 of the agent browser: the migration from schema 5 to 6 (saved logins and their
/// approvals). A migrated store has none.
#[test]
fn a_stop_at_any_boundary_of_the_migration_to_schema_6_never_needs_a_review() {
    assert_eq!(db::SCHEMA.len(), 6, "the real schema is 6");
    stop_at_every_boundary_of_one_migration(6);
    let t = TestKey::empty();
    let place = Place::of(&t);
    old_store(&place, 5);
    start_up(&place, db::SCHEMA, V1_0, &Stops::none()).unwrap();
    let opened = Opened::new(&t.data(), db::SCHEMA);
    assert_eq!(opened.version, 6);
    assert!(opened.current.state.browser.sites.is_empty());
    assert!(opened.current.state.browser.approvals.is_empty());
}

#[test]
fn a_process_killed_while_migrating_to_schema_5_never_needs_a_review() {
    kill_at_every_boundary_of_one_migration(5);
}

// ------------------------------------------------------------------ process kill

const CHILD_ROOT: &str = "AGETTALK_TEST_RECORD_ROOT";
const CHILD_DATA: &str = "AGETTALK_TEST_RECORD_DATA";
/// A boundary number, or [`HANG`].
const CHILD_STOP: &str = "AGETTALK_TEST_RECORD_STOP";
/// Set to `N`: the child starts with the first `N` steps of the real schema (the migration to N:
/// A33 for 2, S5-1 for 3) instead of [`SCHEMA_3`].
const CHILD_REAL_SCHEMA: &str = "AGETTALK_TEST_RECORD_REAL_SCHEMA";
const HANG: &str = "hang";
const READY: &str = "CHILD-READY";
const DONE: &str = "CHILD-DONE";
/// Far more than a start needs, even on a busy PC.
const CHILD_LIMIT: Duration = Duration::from_secs(120);

/// Not a test of its own: the other half of the next ones. It does nothing unless started by them.
#[test]
fn child_process_helper() {
    let Ok(stop) = std::env::var(CHILD_STOP) else {
        return;
    };
    if stop == HANG {
        loop {
            std::thread::park();
        }
    }
    let place = Place {
        root: std::env::var(CHILD_ROOT).unwrap(),
        data: std::env::var_os(CHILD_DATA).unwrap().into(),
    };
    let stops = Stops::after(stop.parse().unwrap(), true);
    let (schema, version) = match std::env::var_os(CHILD_REAL_SCHEMA) {
        Some(to) => {
            let to: usize = to.to_str().unwrap().parse().unwrap();
            (&db::SCHEMA[..to], V1_0)
        }
        None => (SCHEMA_3, V2_0),
    };
    start_up(&place, schema, version, &stops).unwrap();
    println!("\n{DONE}");
}

/// Killed when dropped (`TerminateProcess`: no destructors), so a failed test leaves no process.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn child(place: &Place, stop: &str) -> KillOnDrop {
    child_with(place, stop, None)
}

/// `real_schema`: the steps of the real schema, see [`CHILD_REAL_SCHEMA`].
fn child_with(place: &Place, stop: &str, real_schema: Option<usize>) -> KillOnDrop {
    let mut command = Command::new(std::env::current_exe().unwrap());
    if let Some(to) = real_schema {
        command.env(CHILD_REAL_SCHEMA, to.to_string());
    }
    let child = command
        .args([
            "record::tests::child_process_helper",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_ROOT, &place.root)
        .env(CHILD_DATA, &place.data)
        .env(CHILD_STOP, stop)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    KillOnDrop(child)
}

/// The child's `READY` or `DONE` line. Never waits longer than `limit`.
fn report(child: &mut KillOnDrop, limit: Duration) -> Result<String, mpsc::RecvTimeoutError> {
    let out = BufReader::new(child.0.stdout.take().unwrap());
    let (tx, rx) = mpsc::channel();
    // Ends when the child does, because that closes its output.
    std::thread::spawn(move || {
        for line in out.lines().map_while(Result::ok) {
            if line.starts_with(READY) || line.starts_with(DONE) {
                let _ = tx.send(line);
            }
        }
    });
    rx.recv_timeout(limit)
}

/// A child that never reports must not block the tests, and must be gone afterwards.
#[test]
fn waiting_for_a_child_has_a_time_limit() {
    let t = TestKey::empty();
    let mut hanging = child(&Place::of(&t), HANG);
    let start = Instant::now();
    let got = report(&mut hanging, Duration::from_millis(300));
    assert_eq!(got, Err(mpsc::RecvTimeoutError::Timeout));
    assert!(start.elapsed() < Duration::from_secs(30));
    assert!(hanging.0.try_wait().unwrap().is_none(), "it still runs");
    drop(hanging);
}

/// Like the in-process test, but the process is really killed at every boundary, including
/// between setting a slot and flushing it. Windows still holds that value in memory, so it is
/// visible afterwards. **This does not test power loss.** There, the old value could come back, or
/// a damaged one.
#[test]
fn a_process_killed_at_any_startup_boundary_never_needs_a_review() {
    for before in ALL_BEFORE {
        let mut stop = 0;
        let mut flushes = 0;
        loop {
            let t = TestKey::empty();
            let place = Place::of(&t);
            // The child always uses the newest schema and version. A first run starts with them.
            let (schema, version, generation) = match before {
                Before::Nothing => (SCHEMA_3, V2_0, 1),
                before => before.prepare(&place),
            };
            let raw = t.both();
            let mut child = child(&place, &stop.to_string());
            let line = report(&mut child, CHILD_LIMIT);
            drop(child);
            let line = line.unwrap_or_else(|e| panic!("the child did not report: {e}"));
            if line == format!("{READY} {:?}", Fault::Flush) && flushes == 0 {
                flushes += 1;
                // Only the first write of this start: the confirmed slot is untouched.
                if before == Before::OneBehind {
                    assert!(raw.1.is_some() && t.raw(B) == raw.1 && t.raw(A) != raw.0);
                }
            }
            start_up(&place, schema, version, &Stops::none()).unwrap();
            assert_settled(&t, schema, generation);
            if line.starts_with(DONE) {
                println!("KILLED AT: {before:?}: {stop} boundaries");
                let least = if before == Before::Nothing { 6 } else { 20 };
                assert!(stop >= least && flushes == 1);
                break;
            }
            stop += 1;
        }
    }
}

// ------------------------------------------------------------------ decisions

const DAMAGED: Slot = Slot::Damaged("test");

/// Checks both orders: which slot is which must not matter.
#[track_caller]
fn expect(dir: &DirFacts, a: Slot, b: Slot, want: Decision) {
    for pair in [Slots { a, b }, Slots { a: b, b: a }] {
        let got = decide(dir, &pair);
        assert_eq!(got, want, "{dir:?} {pair:?}");
    }
}

fn all_dirs() -> Vec<DirFacts> {
    let mut dirs = vec![
        EMPTY,
        DirFacts::StoreMissing,
        DirFacts::StagingOnly,
        DirFacts::Unexpected,
        DirFacts::InvalidStore,
        DirFacts::NewerSchema,
        DirFacts::AnchorMismatch,
    ];
    for generation in [0, 1, 2, 3, 4, u64::MAX] {
        for store_id in [ID, OTHER_ID] {
            for own_root in [root(generation), root(99)] {
                for prev_root in [store(generation).prev_root, root(99)] {
                    dirs.push(DirFacts::Valid(StoreFacts {
                        session: NO_SESSION,
                        store_id,
                        generation,
                        root: own_root,
                        prev_root,
                    }));
                }
            }
        }
    }
    dirs
}

/// Section 6 of the design, row by row.
#[test]
fn every_row_of_the_startup_table() {
    use RefuseReason as No;
    use ReviewReason as Why;
    use Slot::{Absent, NewerFormat, NewerVersion, Unknown, Valid};
    let present = [Valid(active(1, 1)), Valid(pending(1)), DAMAGED];

    // Only the lock file, or a new directory.
    expect(&EMPTY, Absent, Absent, FirstRun);
    for slot in present {
        for other in [Absent, DAMAGED, Valid(active(2, 2))] {
            expect(&EMPTY, slot, other, removed());
        }
    }
    // These refuse with any record.
    for (dir, why) in [
        (DirFacts::StoreMissing, No::StoreMissing),
        (DirFacts::StagingOnly, No::InterruptedFirstRun),
        (DirFacts::Unexpected, No::UnexpectedContents),
        (DirFacts::InvalidStore, No::InvalidStore),
        (DirFacts::NewerSchema, No::NewerSchema),
        (DirFacts::AnchorMismatch, No::AnchorMismatch),
    ] {
        expect(&dir, Absent, Absent, Refuse(why));
        for slot in present {
            expect(&dir, slot, Absent, Refuse(why));
        }
    }
    // Valid, but no record or no readable slot: generation 1, then later ones.
    for a in [Absent, DAMAGED] {
        for b in [Absent, DAMAGED] {
            expect(&valid(1), a, b, first());
            let why = if (a, b) == (Absent, Absent) {
                Why::NoRecord
            } else {
                Why::NoReadableRecord
            };
            for generation in [2, 3, u64::MAX] {
                expect(&valid(generation), a, b, reviewing(why));
            }
        }
    }
    // A pending review, and another store, at any generation.
    for generation in [1, 2, 5, 6, 7] {
        let dir = valid(generation);
        for other in [Absent, DAMAGED, Valid(active(5, 5))] {
            let want = reviewing(Why::RecoveryUnfinished);
            expect(&dir, Valid(pending(6)), other, want);
        }
        for record in [active(5, 5), active(5, generation), pending(5)] {
            for other in [Absent, DAMAGED, Valid(active(4, 4))] {
                let want = reviewing(Why::DifferentStore);
                expect(&dir, Valid(foreign(record)), other, want);
            }
        }
    }
    let (g1, g4, g5) = (
        Valid(active(1, 1)),
        Valid(active(4, 4)),
        Valid(active(5, 5)),
    );
    // The same generation and root, without and with a damaged slot.
    expect(&valid(5), g5, g4, serving());
    expect(&valid(5), g5, Absent, serving());
    expect(&valid(5), g5, Valid(pending(4)), serving()); // after a finished recovery
    expect(&valid(1), g1, Absent, serving());
    expect(&valid(5), g5, DAMAGED, reviewing(Why::DamagedSlot));
    expect(&valid(1), g1, DAMAGED, reviewing(Why::DamagedSlot));
    // Exactly one linked generation ahead, with or without a damaged slot.
    for other in [g4, Absent, DAMAGED] {
        expect(&valid(6), g5, other, missing(6));
    }
    expect(&valid(2), g1, Absent, missing(2));
    // Older, forked, unlinked, or more than one ahead.
    let fork = DirFacts::Valid(StoreFacts {
        root: root(99),
        ..store(5)
    });
    let unlinked = DirFacts::Valid(StoreFacts {
        prev_root: root(99),
        ..store(6)
    });
    let dirs = [
        valid(1),
        valid(4),
        fork,
        unlinked,
        valid(7),
        valid(u64::MAX),
    ];
    for dir in dirs {
        for other in [g4, Absent, DAMAGED] {
            expect(&dir, g5, other, reviewing(Why::Mismatch));
        }
    }
    // What could be from a newer version comes before every row. (If the record cannot be read,
    // opening it fails, and there is nothing to decide with.)
    for dir in all_dirs() {
        for other in [Absent, DAMAGED, g5, Valid(pending(6)), Unknown("x")] {
            let want = Refuse(No::NewerRecordFormat(2));
            expect(&dir, NewerFormat(2), other, want);
        }
        for other in [Absent, DAMAGED, g5, Valid(pending(6))] {
            expect(&dir, Unknown("x"), other, Refuse(No::UnknownRecord("x")));
        }
        // Other version bytes: refused too, whatever the other slot holds (also a damaged one).
        for other in [Absent, DAMAGED, g5, Valid(pending(6)), Unknown("x")] {
            let want = Refuse(No::NewerRecordVersion(*b"02"));
            expect(&dir, NewerVersion(*b"02"), other, want);
        }
    }
}

/// What the table does not cover is never served and never a first run.
#[test]
fn combinations_outside_the_table_are_never_served() {
    use Slot::{Absent, Valid};
    let newest = Valid(active(5, 5));
    let impossible = || reviewing(ReviewReason::ImpossibleSlots);
    for old in [
        active(5, 5), // equal sequence numbers, even with equal content
        active(5, 4),
        active(3, 4), // a gap between the sequence numbers
        active(4, 3), // a gap between the generations
        active(4, 5), // the generation did not increase
        active(4, 9), // the generation went down
    ] {
        // The newest record alone would allow serving and updating.
        for generation in [5, 6] {
            expect(&valid(generation), newest, Valid(old), impossible());
        }
    }
    expect(&valid(5), newest, Valid(pending(3)), impossible());
    let last = Valid(active(u64::MAX, 5));
    expect(&valid(5), Valid(active(1, 4)), last, impossible());
    // With equal sequence numbers, the pending record counts as the newest.
    let want = reviewing(ReviewReason::RecoveryUnfinished);
    expect(&valid(5), newest, Valid(pending(5)), want);
    // Another store's record in the older slot.
    for generation in [5, 6] {
        let want = reviewing(ReviewReason::DifferentStore);
        let old = Valid(foreign(active(4, 4)));
        expect(&valid(generation), newest, old, want);
    }
    // No real store looks like this.
    for slot in [Absent, DAMAGED, Valid(active(1, 1))] {
        let want = Refuse(RefuseReason::ImpossibleStore);
        expect(&valid(0), slot, Absent, want);
    }
    // Nothing comes after the last generation.
    let want = reviewing(ReviewReason::Mismatch);
    expect(&valid(1), Valid(active(1, u64::MAX)), Absent, want);
}

/// All combinations of many directories and slots. Each decision that lets something happen must
/// meet conditions that are written here independently of `decide`.
#[test]
fn every_permissive_decision_meets_its_conditions() {
    let mut all = vec![
        Slot::Absent,
        DAMAGED,
        Slot::Unknown("x"),
        Slot::NewerFormat(2),
        Slot::NewerVersion(*b"02"),
    ];
    for seq in [1, 2, 3, u64::MAX] {
        let mut records = vec![pending(seq)];
        records.extend([1, 2, 3, u64::MAX].map(|generation| active(seq, generation)));
        for record in records {
            all.extend([Slot::Valid(record), Slot::Valid(foreign(record))]);
        }
    }
    let mut seen = HashSet::new();
    for dir in all_dirs() {
        for a in &all {
            for b in &all {
                let decision = decide(&dir, &Slots { a: *a, b: *b });
                assert!(
                    meets_conditions(&dir, [a, b], &decision),
                    "{dir:?} {a:?} {b:?} -> {decision:?}"
                );
                seen.insert(std::mem::discriminant(&decision));
            }
        }
    }
    assert_eq!(seen.len(), 7, "every kind of decision must occur");
}

fn meets_conditions(dir: &DirFacts, slots: [&Slot; 2], decision: &Decision) -> bool {
    let has = |test: fn(&Slot) -> bool| slots.into_iter().any(test);
    let newer = has(|s| {
        matches!(
            s,
            Slot::NewerFormat(_) | Slot::NewerVersion(_) | Slot::Unknown(_)
        )
    });
    let damaged = has(|s| matches!(s, Slot::Damaged(_)));
    let mut records: Vec<Record> = Vec::new();
    for slot in slots {
        if let Slot::Valid(record) = slot {
            records.push(*record);
        }
    }
    records.sort_by_key(|r| r.seq);
    // Two records must be consecutive writes.
    let consecutive = match &records[..] {
        [old, new] => {
            let generations = match (old.state, new.state) {
                (State::Active { generation: x, .. }, State::Active { generation: y, .. }) => {
                    y > x && y - x == 1
                }
                _ => true,
            };
            new.seq > old.seq && new.seq - old.seq == 1 && generations
        }
        _ => true,
    };
    let newest_is = |store: &StoreFacts, generation: u64, root: Hash| {
        !newer
            && consecutive
            && records.iter().all(|r| r.store_id == store.store_id)
            && records
                .last()
                .is_some_and(|r| r.state == State::Active { generation, root })
    };
    match (decision, dir) {
        (Decision::FirstRun, _) => *dir == EMPTY && slots == [&Slot::Absent, &Slot::Absent],
        (Decision::StoreRemoved(_), _) => {
            !newer && *dir == EMPTY && slots != [&Slot::Absent, &Slot::Absent]
        }
        (Decision::Serve, DirFacts::Valid(s)) => {
            !damaged && s.generation > 0 && newest_is(s, s.generation, s.root)
        }
        (Decision::UpdateRecord(permit), DirFacts::Valid(s)) => {
            permit.0 == *s && s.generation > 1 && newest_is(s, s.generation - 1, s.prev_root)
        }
        (Decision::CreateRecord(permit), DirFacts::Valid(s)) => {
            !newer && records.is_empty() && s.generation == 1 && permit.0 == *s
        }
        (Decision::Review(_), _) => !newer && matches!(dir, DirFacts::Valid(_)),
        (Decision::Refuse(_), _) => true,
        (Decision::Serve | Decision::UpdateRecord(_) | Decision::CreateRecord(_), _) => false,
    }
}

// ------------------------------------------------------------------ checksum and damage (F12)
//
// The record format is `AGTREC01 || SHA-256(domain || blob) || blob`. The table of what each stored
// value means is on `decode`. These tests follow it row by row (a to g).

/// Real damaged values for the record of `path`. Each one must be [`Slot::Damaged`], never reach
/// DPAPI (except the last, which is a complete record), and never be refused.
fn damaged_values(path: &PathId) -> Vec<(&'static str, Vec<u8>)> {
    let good = blob(&active(6, 6), path);
    let n = good.len();
    let mut flipped = good.clone();
    flipped[n - 1] ^= 1;
    let mut flipped_sum = good.clone();
    flipped_sum[20] ^= 0x10;
    let old = blob(&active(5, 5), path);
    let mut old_key_file = b"AGTKEY01".to_vec();
    old_key_file.extend(raw_blob(&good));
    vec![
        ("empty", vec![]),
        ("zeros", vec![0; 300]),
        ("cut inside the magic", good[..5].to_vec()),
        ("cut after the magic", good[..8].to_vec()),
        ("cut inside the checksum", good[..20].to_vec()),
        ("cut after the checksum", good[..40].to_vec()),
        ("cut inside the blob", good[..40 + (n - 40) / 2].to_vec()),
        ("cut one byte short", good[..n - 1].to_vec()),
        ("one bit flipped in the blob", flipped),
        ("one bit flipped in the checksum", flipped_sum),
        (
            "old slot bytes as the tail",
            [&good[..60], &old[60..]].concat(),
        ),
        ("a value in the old AGTKEY format", old_key_file),
        (
            "a complete record for another path",
            blob(&active(6, 6), &PATH),
        ),
    ]
}

/// Values that start with `AGTREC` but not with `AGTREC01`, and their version bytes.
fn newer_versions(path: &PathId) -> Vec<(Vec<u8>, [u8; 2])> {
    let good = blob(&active(6, 6), path);
    let mut all = Vec::new();
    for version in [
        *b"02",
        *b"00",
        *b"99",
        *b"xx",
        *b"1\0",
        [0, 0],
        [0xff, 0xff],
    ] {
        // A complete, valid record in which only these two bytes differ, and only the 8 bytes.
        all.push(([b"AGTREC", &version[..], &good[8..]].concat(), version));
        all.push(([b"AGTREC", &version[..]].concat(), version));
    }
    // A newer version can use any length, checksum and content.
    all.push((b"AGTREC02some other layout entirely".to_vec(), *b"02"));
    all
}

/// Row b, c and d of the table, one by one. DPAPI is never called for any of them.
#[test]
fn the_table_rows_b_c_and_d_never_reach_dpapi() {
    let t = TestKey::new();
    let spy = Spy::failing(ProtectError::Os(0x1234), usize::MAX);
    let run = |value: &[u8]| decode(&*spy, &t.id, value);
    let damaged = |why| Ok(Slot::Damaged(why));
    // b: shorter than 8 bytes, or not `AGTREC`.
    let good = blob(&active(6, 6), &t.id);
    for len in 0..8 {
        assert_eq!(run(&good[..len]), damaged("not a rollback record"), "{len}");
    }
    for value in [
        &b"AGTKEY01"[..],
        b"AGTKEY02",
        b"AGTRE\xff01",
        b"agtrec01",
        b" AGTREC01",
        &[0xff; 8],
        &good[8..],
    ] {
        assert_eq!(run(value), damaged("not a rollback record"), "{value:?}");
    }
    // An old key-file style value has no path of its own: it is just not ours.
    let key_style = [b"AGTKEY01", raw_blob(&good)].concat();
    assert_eq!(run(&key_style), damaged("not a rollback record"));
    // c: another version, even if everything else is a valid record.
    for (value, version) in newer_versions(&t.id) {
        assert_eq!(run(&value), Ok(Slot::NewerVersion(version)), "{value:?}");
    }
    // d: the checksum is incomplete or wrong, or the blob is empty.
    let sum = checksum(raw_blob(&good));
    for len in 8..40 {
        let value = [&b"AGTREC01"[..], &sum[..len - 8]].concat();
        assert_eq!(run(&value), damaged("the checksum is incomplete"), "{len}");
    }
    // Even with the correct checksum of an empty blob.
    for value in [framed(b""), good[..40].to_vec()] {
        assert_eq!(run(&value), damaged("the blob is empty"));
    }
    let wrong = [&b"AGTREC01"[..], &[0; 32], raw_blob(&good)].concat();
    assert_eq!(run(&wrong), damaged("the checksum does not match"));
    // The hash without the domain string, and with the domain after the blob.
    let plain = bridge_security::rng::sha256(raw_blob(&good));
    let value = [&b"AGTREC01"[..], &plain, raw_blob(&good)].concat();
    assert_eq!(run(&value), damaged("the checksum does not match"));
    let mut after = raw_blob(&good).to_vec();
    after.extend(CHECKSUM_DOMAIN);
    let late = bridge_security::rng::sha256(&after);
    let value = [&b"AGTREC01"[..], &late, raw_blob(&good)].concat();
    assert_eq!(run(&value), damaged("the checksum does not match"));
    // The checksum of another blob.
    let other = blob(&active(7, 7), &t.id);
    let other_sum = checksum(raw_blob(&other));
    let value = [&b"AGTREC01"[..], &other_sum, raw_blob(&good)].concat();
    assert_eq!(run(&value), damaged("the checksum does not match"));
    assert_eq!(
        spy.unprotected(),
        0,
        "DPAPI must not be called for any of these"
    );
}

/// Rows e, f and g: only a matching checksum reaches DPAPI, and then everything else is checked.
#[test]
fn the_table_rows_e_f_and_g_check_dpapi_and_the_inner_contents() {
    let t = TestKey::new();
    let good = blob(&active(6, 6), &t.id);
    // e: any DPAPI failure, with a correct checksum, is an error and never a slot.
    for error in dpapi_errors() {
        let spy = Spy::failing(error.clone(), usize::MAX);
        assert_eq!(decode(&*spy, &t.id, &good), Err(error));
        assert_eq!(spy.unprotected(), 1);
        // Also for a blob that is not DPAPI at all: the checksum does not make it damaged.
        let spy = Spy::new();
        let junk = framed(&[0x5a; 50]);
        assert!(matches!(
            decode(&*spy, &t.id, &junk),
            Err(ProtectError::Os(_))
        ));
        assert_eq!(spy.unprotected(), 1);
    }
    // f: DPAPI works, the contents are unknown or malformed.
    for (_, value, why) in kept_values(&t.id) {
        if value.starts_with(MAGIC) && why != "too large" && why != "unknown value type" {
            let got = decode(&*Spy::new(), &t.id, &value);
            assert_eq!(got, Ok(Slot::Unknown(why)), "{why}");
        }
    }
    assert_eq!(
        decode(&*Spy::new(), &t.id, &wrap(&[2, 1, 2, 3])),
        Ok(Slot::NewerFormat(2))
    );
    // g: everything is valid, but the record is for another path.
    let elsewhere = blob(&active(6, 6), &PATH);
    assert_eq!(
        decode(&*Spy::new(), &t.id, &elsewhere),
        Ok(Slot::Damaged("belongs to another path"))
    );
    // A valid checksum never replaces the inner checks: a record with an unknown format is
    // refused, not accepted, however valid its outer layers are.
    let unknown = wrap(&[0; 82]);
    assert_eq!(
        decode(&*Spy::new(), &t.id, &unknown),
        Ok(Slot::Unknown("unknown format"))
    );
    assert_eq!(
        decode(&*Spy::new(), &t.id, &good),
        Ok(Slot::Valid(active(6, 6)))
    );
}

/// Every length from 0 to the whole record, and every bit of every region.
#[test]
fn every_cut_and_every_bit_of_a_real_record_follows_the_table() {
    let t = TestKey::new();
    let spy = Spy::new();
    let run = |value: &[u8]| {
        let before = spy.unprotected();
        let got = decode(&*spy, &t.id, value);
        (got, spy.unprotected() - before)
    };
    let good = blob(&active(5, 5), &t.id);
    let n = good.len();
    assert!(
        n > 100,
        "a real record is long enough to have every region: {n}"
    );
    assert_eq!(run(&good), (Ok(Slot::Valid(active(5, 5))), 1));
    let damaged = |why| (Ok(Slot::Damaged(why)), 0);

    // Every length from 0 up to, but not including, the whole record.
    for len in 0..n {
        let want = match len {
            0..=7 => damaged("not a rollback record"),
            8..=39 => damaged("the checksum is incomplete"),
            40 => damaged("the blob is empty"),
            _ => damaged("the checksum does not match"),
        };
        assert_eq!(run(&good[..len]), want, "cut at {len}");
    }
    // Every bit of every byte: the magic prefix, the two version bytes, the checksum, the blob.
    for at in 0..n {
        for bit in 0..8 {
            let mut bad = good.clone();
            bad[at] ^= 1 << bit;
            let want = match at {
                0..=5 => damaged("not a rollback record"),
                6 | 7 => (Ok(Slot::NewerVersion([bad[6], bad[7]])), 0),
                _ => damaged("the checksum does not match"),
            };
            assert_eq!(run(&bad), want, "bit {bit} of byte {at}");
        }
    }
    // Every byte set to 0x00 and 0xff, the same regions.
    for at in 0..n {
        for to in [0x00, 0xff] {
            let mut bad = good.clone();
            if bad[at] == to {
                continue;
            }
            bad[at] = to;
            let want = match at {
                0..=5 => damaged("not a rollback record"),
                6 | 7 => (Ok(Slot::NewerVersion([bad[6], bad[7]])), 0),
                _ => damaged("the checksum does not match"),
            };
            assert_eq!(run(&bad), want, "byte {at} set to {to:#x}");
        }
    }
    // Other values: empty, all zero (several lengths), and the tail replaced by old slot bytes.
    for len in [0, 1, 7, 8, 39, 40, 41, 300, MAX_VALUE] {
        let (got, calls) = run(&vec![0; len]);
        assert_eq!(
            (got, calls),
            damaged("not a rollback record"),
            "{len} zeros"
        );
    }
    let old = blob(&active(4, 4), &t.id);
    for keep in 0..=n.min(old.len()) {
        let mixed = [&good[..keep], &old[keep.min(old.len())..]].concat();
        let (got, calls) = run(&mixed);
        if mixed == good {
            assert_eq!((got, calls), (Ok(Slot::Valid(active(5, 5))), 1), "{keep}");
        } else if mixed == old {
            // The first 8 bytes are the same in both, so nothing of the new record is left.
            assert_eq!((got, calls), (Ok(Slot::Valid(active(4, 4))), 1), "{keep}");
        } else {
            assert_eq!(
                (got, calls),
                damaged("the checksum does not match"),
                "the first {keep} bytes new, the rest old"
            );
        }
    }
}

/// The same through the registry, so also the read and the whole path of one slot. This is a
/// sample (the full sweep above is on the decoder): every open flushes the registry.
#[test]
fn damaged_values_in_the_registry_are_damaged_and_never_reach_dpapi() {
    let t = TestKey::new();
    let good = blob(&active(5, 5), &t.id);
    let n = good.len();
    let mut cases: Vec<(String, Vec<u8>, Slot)> = Vec::new();
    for len in [0, 1, 5, 6, 7, 8, 9, 39, 40, 41, n / 2, n - 1] {
        let why = match len {
            0..=7 => "not a rollback record",
            8..=39 => "the checksum is incomplete",
            40 => "the blob is empty",
            _ => "the checksum does not match",
        };
        cases.push((
            format!("cut at {len}"),
            good[..len].to_vec(),
            Slot::Damaged(why),
        ));
    }
    for at in [0, 3, 5, 8, 20, 39, 40, n / 2, n - 1] {
        let mut bad = good.clone();
        bad[at] ^= 0x04;
        cases.push((
            format!("bit in byte {at}"),
            bad,
            Slot::Damaged(if at < 6 {
                "not a rollback record"
            } else {
                "the checksum does not match"
            }),
        ));
    }
    for at in [6, 7] {
        let mut bad = good.clone();
        bad[at] ^= 0x04;
        let version = [bad[6], bad[7]];
        cases.push((
            format!("version byte {at}"),
            bad,
            Slot::NewerVersion(version),
        ));
    }
    for slot in [A, B] {
        t.put_record(slot.other(), &active(4, 4));
        for (what, value, want) in &cases {
            t.put(slot, value);
            let before = t.both();
            let spy = Spy::new();
            let got = t.open_with(spy.clone());
            if matches!(want, Slot::NewerVersion(_)) {
                // Refused, but the open itself works: the slots are read and nothing is decided.
                let s = got.unwrap();
                assert_eq!(s.blocked, Some(NEWER), "{what}");
                assert_eq!(slots(&s).by(slot), *want, "{what}");
            } else {
                let s = got.unwrap();
                assert_eq!(slots(&s).by(slot), *want, "{what}");
                assert_eq!(slots(&s).by(slot.other()), Slot::Valid(active(4, 4)));
                assert_eq!(s.blocked, None, "{what}");
            }
            // Only the valid slot was decrypted.
            assert_eq!(spy.unprotected(), 1, "{what}");
            assert_eq!(t.both(), before, "{what}");
        }
    }
}

impl Slots {
    fn by(&self, slot: SlotName) -> Slot {
        match slot {
            A => self.a,
            B => self.b,
        }
    }
}

/// Row e through the registry, with a correct checksum and an injected failure: the start refuses,
/// nothing is written or deleted, the same slot reads again afterwards, and no decision about the
/// record is possible (there is no [`RecordStore`] to decide with).
#[test]
fn a_dpapi_failure_after_a_correct_checksum_always_refuses_and_changes_nothing() {
    let mut errors: Vec<ProtectError> = [0xd, 0x57, 0x8009_000b, 0xdead_beef, 0x1234_5678]
        .map(ProtectError::Os)
        .into();
    errors.extend(dpapi_errors());
    for error in errors {
        let want = RecordError::Protector(error.clone());
        // (slot A, slot B), each a valid record or a damaged value.
        let torn = |t: &TestKey| {
            let value = blob(&active(6, 6), &t.id);
            value[..40 + (value.len() - 40) / 2].to_vec()
        };
        for layout in 0..5 {
            let t = TestKey::new();
            match layout {
                0 => t.put_record(A, &active(5, 5)),
                1 => t.put_record(B, &active(5, 5)),
                2 => {
                    t.put_record(A, &active(5, 5));
                    t.put_record(B, &active(4, 4));
                }
                // A valid record next to a torn write: the torn one may be the newer. The valid
                // one cannot be decrypted, so it must not be judged.
                3 => {
                    t.put_record(A, &active(5, 5));
                    t.put(B, &torn(&t));
                }
                _ => {
                    t.put(A, &torn(&t));
                    t.put_record(B, &active(5, 5));
                }
            }
            let before = t.both();
            let permanent = Spy::failing(error.clone(), usize::MAX);
            assert_eq!(t.open_with(permanent.clone()).err(), Some(want.clone()));
            assert!(permanent.unprotected() >= 1);
            assert_eq!(t.both(), before, "{error:?} {layout}");

            // A failure that only happens once: the first start refuses, the next one reads the
            // same slots again and sees exactly what was there.
            let once = Spy::failing(error.clone(), 1);
            assert_eq!(t.open_with(once.clone()).err(), Some(want.clone()));
            let mut s = t.open_with(once).unwrap();
            assert_eq!(t.both(), before);
            // No slot became damaged meanwhile, and a decision is again possible and correct.
            let found = slots(&s);
            let newest = if layout == 1 || layout == 4 { B } else { A };
            assert_eq!(found.by(newest), Slot::Valid(active(5, 5)));
            if layout < 3 {
                assert_eq!(decide_at(&mut s, 5), serving());
            } else {
                // The torn slot may have been newer: review, never serve.
                assert_eq!(decide_at(&mut s, 5), reviewing(ReviewReason::DamagedSlot));
            }
            assert_eq!(t.both(), before);
        }
        // Generation 1 with a torn slot and a slot that cannot be decrypted: the first record
        // must not be created, and nothing is deleted. (A valid record could be there.)
        let t = TestKey::new();
        let value = blob(&active(1, 1), &t.id);
        t.put(A, &value[..50]);
        t.put(B, &value);
        let before = t.both();
        let spy = Spy::failing(error.clone(), usize::MAX);
        assert_eq!(t.open_with(spy).err(), Some(want));
        assert_eq!(t.both(), before);
    }
}

/// A wrong checksum is damage, and DPAPI is not called for it: a protector that always fails would
/// otherwise make the start fail.
#[test]
fn a_wrong_checksum_is_damage_and_dpapi_is_never_called() {
    for (a, b) in [(true, true), (true, false), (false, true)] {
        let t = TestKey::new();
        let good = blob(&active(5, 5), &t.id);
        let mut wrong = good.clone();
        wrong[10] ^= 1;
        for (slot, used) in [(A, a), (B, b)] {
            if used {
                t.put(slot, &wrong);
            }
        }
        let before = t.both();
        let spy = Spy::failing(ProtectError::Os(0x8009_000b), usize::MAX);
        let mut s = t.open_with(spy.clone()).unwrap();
        assert_eq!(spy.unprotected(), 0);
        assert_eq!(spy.protects.load(Ordering::SeqCst), 0);
        let found = slots(&s);
        assert!(found.any(Slot::is_damaged));
        // Damaged slots follow the ordinary rules: generation 1 gets its record, a later one a
        // review.
        assert!(matches!(decide_at(&mut s, 1), CreateRecord(_)));
        assert_eq!(
            decide_at(&mut s, 5),
            reviewing(ReviewReason::NoReadableRecord)
        );
        assert_eq!(t.both(), before);
    }
}

/// Section 6 with a damaged slot next to a valid one: every order and every generation of the
/// table. A damaged slot must never hide a newer record.
#[test]
fn a_damaged_slot_never_hides_a_newer_record() {
    let t = TestKey::new();
    for (what, damaged) in damaged_values(&t.id) {
        for bad_slot in [A, B] {
            let good_slot = bad_slot.other();
            // One valid Active record at generation r (with the sequence number r), next to the
            // damaged slot, against a store at every generation s.
            for r in 1..=8u64 {
                t.put_record(good_slot, &active(r, r));
                t.put(bad_slot, &damaged);
                let found = t.peek();
                assert_eq!(found.by(good_slot), Slot::Valid(active(r, r)), "{what}");
                assert!(
                    matches!(found.by(bad_slot), Slot::Damaged(_)),
                    "{what}: {found:?}"
                );
                for s in 1..=9u64 {
                    let want = if s == r {
                        // The damaged slot could be newer than the matching record.
                        reviewing(ReviewReason::DamagedSlot)
                    } else if s == r + 1 {
                        // A torn next write leaves exactly this.
                        missing(s)
                    } else {
                        reviewing(ReviewReason::Mismatch)
                    };
                    let got = decide_valid(s, &found);
                    assert_eq!(
                        got, want,
                        "{what}: record {r}, store {s}, damaged {bad_slot:?}"
                    );
                }
            }
            // A pending review next to a damaged slot is still a pending review.
            t.put_record(good_slot, &pending(6));
            t.put(bad_slot, &damaged);
            for s in [1, 5, 6, 7] {
                let got = decide_valid(s, &t.peek());
                assert_eq!(got, reviewing(ReviewReason::RecoveryUnfinished), "{what}");
            }
            // The record of another store is still another store.
            t.put_record(good_slot, &foreign(active(5, 5)));
            t.put(bad_slot, &damaged);
            for s in [1, 5, 6] {
                let got = decide_valid(s, &t.peek());
                assert_eq!(got, reviewing(ReviewReason::DifferentStore), "{what}");
            }
            // Nothing else is there: generation 1 is created, a later one needs a review.
            t.clear();
            t.put(bad_slot, &damaged);
            for s in 1..=9 {
                let want = if s == 1 {
                    first()
                } else {
                    reviewing(ReviewReason::NoReadableRecord)
                };
                assert_eq!(decide_valid(s, &t.peek()), want, "{what}");
            }
            // Both damaged.
            t.put(good_slot, &damaged);
            for s in 1..=9 {
                let want = if s == 1 {
                    first()
                } else {
                    reviewing(ReviewReason::NoReadableRecord)
                };
                assert_eq!(decide_valid(s, &t.peek()), want, "{what}");
            }
            t.clear();
        }
    }
}

/// The same with the real record: it opens, and the decision is made by the store.
#[test]
fn a_damaged_slot_next_to_a_valid_one_through_the_real_store() {
    let t = TestKey::new();
    // A valid record at generation 5 in one slot, and the next write cut inside its blob.
    for bad_slot in [A, B] {
        let torn = {
            let next = blob(&active(6, 6), &t.id);
            next[..40 + (next.len() - 40) / 2].to_vec()
        };
        t.put_record(bad_slot.other(), &active(5, 5));
        t.put(bad_slot, &torn);
        let before = t.both();
        let mut s = t.open();
        // The torn write was generation 6: the store is one linked commit ahead.
        // At generation 5 the damaged slot could be a newer record. Review, not Serve.
        assert_eq!(decide_at(&mut s, 5), reviewing(ReviewReason::DamagedSlot));
        assert_eq!(decide_at(&mut s, 7), reviewing(ReviewReason::Mismatch));
        assert_eq!(t.both(), before);
        let UpdateRecord(permit) = decide_at(&mut s, 6) else {
            panic!("the record must be updated");
        };
        // The write replaces the damaged slot, never the valid one.
        s.update(&permit).unwrap();
        assert_eq!(t.raw(bad_slot.other()), pick(&before, bad_slot.other()));
        assert_ne!(t.raw(bad_slot), pick(&before, bad_slot));
        drop(s);
        assert_eq!(t.slots().by(bad_slot), Slot::Valid(active(6, 6)));
        t.serve(6);
    }
}

fn pick(both: &(Option<Vec<u8>>, Option<Vec<u8>>), slot: SlotName) -> Option<Vec<u8>> {
    match slot {
        A => both.0.clone(),
        B => both.1.clone(),
    }
}

impl TestKey {
    /// Remove the record key (and so both slots), if there is one.
    fn clear(&self) {
        if self.key(4, KEY_READ).is_some() {
            self.delete_key(4);
        }
    }
}

/// Generation 1 is created safely over every kind of damage, in either slot or both.
#[test]
fn generation_1_replaces_every_kind_of_damaged_slot() {
    let t = TestKey::new();
    for (what, damaged) in damaged_values(&t.id) {
        for layout in [(true, false), (false, true), (true, true)] {
            t.clear();
            if layout.0 {
                t.put(A, &damaged);
            }
            if layout.1 {
                t.put(B, &damaged);
            }
            let mut s = t.open();
            assert!(matches!(slots(&s).a, Slot::Damaged(_) | Slot::Absent));
            let CreateRecord(permit) = decide_at(&mut s, 1) else {
                panic!("{what}: the record must be created");
            };
            s.create_first(&permit).unwrap();
            drop(s);
            let want = Slots {
                a: Slot::Valid(active(1, 1)),
                b: Slot::Absent,
            };
            assert_eq!(t.slots(), want, "{what}");
            t.serve(1);
        }
        // At generation 2, the same values need a review. Nothing is created or deleted.
        t.clear();
        t.put(A, &damaged);
        t.put(B, &damaged);
        let before = t.both();
        let mut s = t.open();
        assert_eq!(
            decide_at(&mut s, 2),
            reviewing(ReviewReason::NoReadableRecord)
        );
        assert_eq!(t.both(), before);
    }
}

/// Refused whatever the other slot holds, in both slots: no change by any call that could write,
/// no first record, no review, no deletion. `reason` is what [`decide`] must name.
#[track_caller]
fn assert_refused_everywhere(t: &TestKey, reason: RefuseReason) {
    let before = t.both();
    let mut s = t.open();
    let found = slots(&s);
    assert!(s.blocked.is_some(), "{found:?}");
    for dir in [EMPTY, valid(1), valid(5), valid(6)] {
        assert_eq!(decide(&dir, &found), Refuse(reason), "{dir:?} {found:?}");
    }
    for generation in [1, 5, 6] {
        assert_eq!(decide_at(&mut s, generation), Refuse(reason));
    }
    let (one, six) = (facts(&s, 1), facts(&s, 6));
    assert_refused(s.create_first(&FirstRecord(one)), NEWER);
    // Every call that needs only facts. Start-up did not accept the store, so these refuse at
    // once, and the ones that do not need that refuse because of the record.
    assert_refused(s.advance(&six), "did not accept");
    assert_refused(s.catch_up(&six), "did not accept");
    assert_refused(write_raw(&mut s, State::ReviewPending), NEWER);
    assert_eq!(t.both(), before);
    drop(s);
    assert_eq!(t.both(), before);
}

/// Row c: a newer version, in both slots, with a valid, absent, damaged or refused other slot.
#[test]
fn a_newer_version_is_refused_in_both_slots_even_beside_a_damaged_one() {
    let t = TestKey::new();
    let damaged = damaged_values(&t.id);
    let (_, torn) = damaged[6].clone();
    for (value, version) in newer_versions(&t.id) {
        let reason = RefuseReason::NewerRecordVersion(version);
        for slot in [A, B] {
            for other in [None, Some(torn.clone()), Some(blob(&active(5, 5), &t.id))] {
                t.clear();
                t.put(slot, &value);
                if let Some(other) = &other {
                    t.put(slot.other(), other);
                }
                assert_refused_everywhere(&t, reason);
            }
            // The other slot is refused too, for another reason: the version is named.
            t.clear();
            t.put(slot, &value);
            t.put_kind(slot.other(), REG_SZ, b"x");
            assert_refused_everywhere(&t, reason);
        }
    }
    let text = RefuseReason::NewerRecordVersion(*b"02").to_string();
    assert!(
        text.contains("newer") && text.contains("Do not delete"),
        "{text}"
    );
    // A real newer format inside a valid record.
    for slot in [A, B] {
        t.clear();
        t.put(slot, &wrap(&[2, 1, 2, 3]));
        t.put(slot.other(), &torn);
        assert_refused_everywhere(&t, RefuseReason::NewerRecordFormat(2));
    }
}

/// Rows a and f: a wrong registry type, an oversized value and an unknown inner format are refused
/// in both slots, even when the other slot is damaged.
#[test]
fn every_refused_value_is_refused_in_both_slots_beside_a_damaged_one() {
    let t = TestKey::new();
    let damaged = damaged_values(&t.id);
    for (kind, value, why) in kept_values(&t.id) {
        for slot in [A, B] {
            // Absent, torn inside the blob, all zero, and a valid record.
            for other in [
                None,
                Some(damaged[6].1.clone()),
                Some(damaged[1].1.clone()),
                Some(blob(&active(5, 5), &t.id)),
            ] {
                t.clear();
                t.put_kind(slot, kind, &value);
                if let Some(other) = &other {
                    t.put(slot.other(), other);
                }
                assert_refused_everywhere(&t, RefuseReason::UnknownRecord(why));
            }
        }
    }
}

/// Late appearance: the refused value was not there when the permit was given. Replaces nothing of
/// the earlier test; it extends [`generation_1_keeps_a_value_that_could_be_newer`] to the new kinds.
#[test]
fn generation_1_keeps_a_newer_version_that_appears_later() {
    let t = TestKey::new();
    for (value, version) in newer_versions(&t.id) {
        for slot in [A, B] {
            t.clear();
            t.put(A, b"torn");
            t.put(B, b"torn");
            let mut s = t.open();
            let CreateRecord(permit) = decide_at(&mut s, 1) else {
                panic!("the record must be created");
            };
            t.put(slot, &value);
            let before = t.both();
            assert_refused(s.create_first(&permit), "must be kept");
            assert_eq!(t.both(), before, "{version:?}");
        }
    }
}

// ------------------------------------------------------------------ writes (F12)

/// The exact stored layout, the registry type, and the round trip after reopening.
#[test]
fn a_written_record_has_the_exact_layout_and_reads_back_after_reopening() {
    let t = TestKey::new();
    create(&mut t.open());
    let value = t.raw(A).unwrap();
    assert!(t.raw(B).is_none());
    assert_eq!(&value[..8], b"AGTREC01");
    let key = t.key(4, KEY_READ).unwrap();
    let got = key.value("A", MAX_VALUE).unwrap();
    assert!(
        matches!(
            got,
            reg::Value::Data {
                kind: REG_BINARY,
                ..
            }
        ),
        "{got:?}"
    );
    // The checksum, computed here with the other SHA-256 of the workspace.
    let mut hashed = b"agettalk-rollback-record-checksum-v1\0".to_vec();
    hashed.extend(&value[40..]);
    assert_eq!(value[8..40], bridge_security::rng::sha256(&hashed));
    // The blob is DPAPI over the label, a zero, the store id, and the 82-byte body.
    let plain = platform_protector()
        .unwrap()
        .unprotect(KeyPurpose::RollbackRecord, &value[40..])
        .unwrap();
    let mut want = b"rollback-record\0".to_vec();
    want.extend(ID);
    want.extend(active(1, 1).body(&t.id));
    assert_eq!(*plain, want);
    assert_eq!(plain.len(), 16 + 16 + 82);

    // Reopened, in a new process state: the same record, and it serves.
    assert_eq!(t.slots().a, Slot::Valid(active(1, 1)));
    let mut s = t.serve(1);
    s.advance(&facts(&s, 2)).unwrap();
    drop(s);
    let again = t.slots();
    assert_eq!(again.a, Slot::Valid(active(1, 1)));
    assert_eq!(again.b, Slot::Valid(active(2, 2)));
    let second = t.raw(B).unwrap();
    assert_eq!(&second[..8], b"AGTREC01");
    assert_eq!(second[8..40], checksum(&second[40..]));
    drop(t.serve(2));
}

/// The size limit is on the whole value, on write and on read. A record that does not fit is
/// refused before any slot, or the registry key, is touched.
#[test]
fn the_size_limit_is_checked_before_anything_is_stored() {
    const OVERHEAD: usize = 8 + 32;
    // Just under, at, and just over the limit, with a protector that returns a blob of any size.
    for (blob_len, fits) in [
        (MAX_VALUE - OVERHEAD - 1, true),
        (MAX_VALUE - OVERHEAD, true),
        (MAX_VALUE - OVERHEAD + 1, false),
        (MAX_VALUE * 2, false),
    ] {
        let t = TestKey::new();
        t.put_record(A, &active(5, 5));
        let spy = Spy::new();
        let mut s = t.open_with(spy.clone()).unwrap();
        assert_eq!(decide_at(&mut s, 5), serving());
        let before = t.both();
        let blob = vec![7; blob_len];
        *spy.fixed.lock().unwrap() = Some(blob.clone());
        let six = facts(&s, 6);
        let got = s.advance(&six);
        if fits {
            got.unwrap();
            let stored = t.raw(B).unwrap();
            assert_eq!(stored.len(), OVERHEAD + blob_len);
            assert_eq!(stored, [MAGIC, &checksum(&blob), &blob[..]].concat());
            assert_eq!(t.raw(A), before.0);
            // It is read in full, not "too large": with a fake blob, DPAPI is what refuses.
            drop(s);
            let e = t.open_err();
            assert!(matches!(e, RecordError::Protector(_)), "{e:?}");
        } else {
            let e = got.unwrap_err();
            assert_eq!(
                e.0,
                Failure::NotWritten(RecordError::Protector(ProtectError::Size))
            );
            assert_eq!(t.both(), before, "{blob_len}");
            // The same slot is the target afterwards.
            *spy.fixed.lock().unwrap() = None;
            s.advance(&six).unwrap();
            assert!(t.raw(B).is_some() && t.raw(A) == before.0);
        }
    }

    // The first record, with no key in the registry: a failed size check creates nothing.
    let t = TestKey::new();
    let spy = Spy::new();
    let mut s = t.open_with(spy.clone()).unwrap();
    let CreateRecord(permit) = decide_at(&mut s, 1) else {
        panic!("the record must be created");
    };
    *spy.fixed.lock().unwrap() = Some(vec![7; MAX_VALUE]);
    let e = s.create_first(&permit).unwrap_err();
    assert_eq!(
        e.0,
        Failure::NotWritten(RecordError::Protector(ProtectError::Size))
    );
    assert!(t.walk(false).unwrap().is_none(), "no key may be created");
    drop(s);

    // The first record over damaged slots: they are not deleted for a record that cannot be
    // stored. (The slots were deleted first before this check moved in front of the deletion.)
    for (a, b) in [(true, false), (false, true), (true, true)] {
        let t = TestKey::new();
        let torn = blob(&active(1, 1), &t.id)[..90].to_vec();
        for (slot, used) in [(A, a), (B, b)] {
            if used {
                t.put(slot, &torn);
            }
        }
        let before = t.both();
        let spy = Spy::new();
        let mut s = t.open_with(spy.clone()).unwrap();
        let CreateRecord(permit) = decide_at(&mut s, 1) else {
            panic!("the record must be created");
        };
        *spy.fixed.lock().unwrap() = Some(vec![7; MAX_VALUE]);
        let e = s.create_first(&permit).unwrap_err();
        assert!(e.can_retry());
        assert_eq!(t.both(), before);
        // It can be retried, and then deletes and writes as usual.
        *spy.fixed.lock().unwrap() = None;
        s.create_first(&permit).unwrap();
        drop(s);
        assert_eq!(t.slots().a, Slot::Valid(active(1, 1)));
    }

    // The same for the record of a missing commit. Its write uses the same path.
    let t = TestKey::new();
    t.put_record(A, &active(5, 5));
    let spy = Spy::new();
    let mut s = t.open_with(spy.clone()).unwrap();
    let before = t.both();
    let UpdateRecord(update) = decide_at(&mut s, 6) else {
        panic!("the record must be updated");
    };
    *spy.fixed.lock().unwrap() = Some(vec![7; MAX_VALUE]);
    let e = s.update(&update).unwrap_err();
    assert_eq!(
        e.0,
        Failure::NotWritten(RecordError::Protector(ProtectError::Size))
    );
    assert_eq!(t.both(), before);
    drop(s);

    // On read: exactly MAX_VALUE bytes are read, one more is "too large".
    let t = TestKey::new();
    let value = |len: usize| [&b"AGTREC01"[..], &vec![0; len - 8]].concat();
    t.put(A, &value(MAX_VALUE));
    t.put(B, &value(MAX_VALUE + 1));
    let found = t.slots();
    assert_eq!(found.a, Slot::Damaged("the checksum does not match"));
    assert_eq!(found.b, Slot::Unknown("too large"));
}

// ------------------------------------------------------------------ torn inside the blob (F12)

/// Where a record is cut: after this many bytes of the stored value.
const CUTS: [usize; 4] = [7, 20, 40, 1000];

/// `1000` stands for the middle of the blob, and the cut is never at or past the end.
fn cut_at(len: usize, cut: usize) -> usize {
    if cut == 1000 {
        40 + (len - 40) / 2
    } else {
        cut.min(len - 1)
    }
}

/// What a write that was stopped between setting and flushing, or before setting, can leave behind
/// in its slot, cut at `cut`. After `Set(X)` the slot has the whole new value; before it, the slot
/// gets a cut piece of another real value.
fn tear(t: &TestKey, log: &[String], cut: usize) {
    let last = log.last().unwrap().as_str();
    let slot = |name: &str| match name {
        "Set(A)" => Some(A),
        "Set(B)" => Some(B),
        _ => None,
    };
    if let Some(slot) = slot(last) {
        let value = blob(&active(9, 9), &t.id);
        t.put(slot, &value[..cut_at(value.len(), cut)]);
    } else if last == "Flush" {
        let slot = slot(&log[log.len() - 2]).expect("a flush follows a set");
        let value = t.raw(slot).unwrap();
        t.put(slot, &value[..cut_at(value.len(), cut)]);
    }
}

fn is_write_stop(last: &str) -> bool {
    last == "Flush" || last.starts_with("Set(")
}

/// The boundary test of F5 (see [`a_stop_at_any_startup_boundary_never_needs_a_review`]), at every
/// stop that leaves a record behind, with that record cut inside its checksum, at the end of the
/// checksum (an empty blob), or inside the blob. Before this format, such a value refused every
/// start. Now it is damaged, and start-up repairs it without a review.
#[test]
fn a_record_torn_inside_the_blob_at_any_startup_boundary_never_needs_a_review() {
    for before in ALL_BEFORE {
        let mut stop = 0;
        let mut torn_runs = 0;
        loop {
            let run = |cut: Option<usize>| {
                let t = TestKey::empty();
                let place = Place::of(&t);
                let (schema, version, generation) = before.prepare(&place);
                let stops = Stops::after(stop, false);
                let done = start_up(&place, schema, version, &stops).is_ok();
                let log = stops.log.lock().unwrap().clone();
                if let Some(cut) = cut {
                    tear(&t, &log, cut);
                }
                start_up(&place, schema, version, &Stops::none()).unwrap();
                assert_settled(&t, schema, generation);
                (done, log.last().unwrap().clone())
            };
            let (done, last) = run(None);
            if is_write_stop(&last) {
                for cut in CUTS {
                    run(Some(cut));
                    torn_runs += 1;
                }
            }
            if done {
                println!("TORN INSIDE THE BLOB: {before:?}: {stop} boundaries, {torn_runs} runs");
                assert!(torn_runs >= 2 * CUTS.len());
                break;
            }
            stop += 1;
        }
    }
}

/// The boundary indexes of `Flush` (between writing a record and flushing it), and the slot that
/// was set just before.
fn flush_stops(before: Before) -> Vec<(usize, SlotName)> {
    let t = TestKey::empty();
    let place = Place::of(&t);
    let (schema, version, _) = before.prepare(&place);
    let stops = Stops::none();
    start_up(&place, schema, version, &stops).unwrap();
    let log = stops.log.lock().unwrap().clone();
    let set = |i: usize| if log[i - 1] == "Set(A)" { A } else { B };
    (0..log.len())
        .filter(|i| log[*i] == "Flush")
        .map(|i| (i, set(i)))
        .collect()
}

/// The real kill of [`a_process_killed_at_any_startup_boundary_never_needs_a_review`], between
/// setting a slot and flushing it, followed by a record cut inside its blob. **This does not test
/// power loss**: Windows still holds the killed process's value in memory. The cut is made by this
/// test, to show what a start does with the value that a power loss might leave.
#[test]
fn a_killed_process_then_a_record_torn_inside_the_blob_never_needs_a_review() {
    for before in [Before::OldStore, Before::OneBehind] {
        let stops = flush_stops(before);
        assert!(stops.len() >= 3, "{stops:?}");
        for (stop, slot) in stops {
            for cut in [20, 40, 1000] {
                let t = TestKey::empty();
                let place = Place::of(&t);
                let (schema, version, generation) = before.prepare(&place);
                let mut child = child(&place, &stop.to_string());
                let line = report(&mut child, CHILD_LIMIT);
                drop(child);
                let line = line.unwrap_or_else(|e| panic!("the child did not report: {e}"));
                assert_eq!(line, format!("{READY} {:?}", Fault::Flush));
                // The slot that this start set last holds the whole new value.
                let value = t.raw(slot).unwrap();
                t.put(slot, &value[..cut_at(value.len(), cut)]);
                start_up(&place, schema, version, &Stops::none()).unwrap();
                assert_settled(&t, schema, generation);
                println!("KILLED, THEN TORN: {before:?}: stop {stop}, cut {cut}");
            }
        }
    }
}

/// Trying again never helps where keys cannot be protected at all, so the text must not suggest
/// it, next to "Trying again will not help". Every other protector error may be temporary.
#[test]
fn an_unsupported_system_is_never_told_to_try_again() {
    let shown = |e: ProtectError| {
        let failure = Failure::NotWritten(RecordError::Protector(e));
        StoreError::from(NotReady(failure))
    };
    let unsupported = shown(ProtectError::Unsupported("test"));
    let text = unsupported.to_string();
    assert!(unsupported.is_permanent(), "{text}");
    assert!(text.contains("Trying again will not help"), "{text}");
    assert!(!text.contains("try again"), "{text}");
    for e in [ProtectError::Os(5), ProtectError::Size, ProtectError::Empty] {
        let other = shown(e);
        let text = other.to_string();
        assert!(
            !other.is_permanent() && text.contains("try again"),
            "{text}"
        );
    }
}

// ------------------------------------------------------------------ review table (appendix 7-가, 7-나)

const ALL_REASONS: [ReviewReason; 7] = [
    ReviewReason::NoRecord,
    ReviewReason::NoReadableRecord,
    ReviewReason::RecoveryUnfinished,
    ReviewReason::DifferentStore,
    ReviewReason::DamagedSlot,
    ReviewReason::Mismatch,
    ReviewReason::ImpossibleSlots,
];

/// The place of a reason in [`ALL_REASONS`]. No wildcard: a new reason does not compile here
/// either, until it is listed.
const fn position(why: ReviewReason) -> usize {
    match why {
        ReviewReason::NoRecord => 0,
        ReviewReason::NoReadableRecord => 1,
        ReviewReason::RecoveryUnfinished => 2,
        ReviewReason::DifferentStore => 3,
        ReviewReason::DamagedSlot => 4,
        ReviewReason::Mismatch => 5,
        ReviewReason::ImpossibleSlots => 6,
    }
}

/// Appendix 7-가, written down a second time, independently of `review_action`. D1 and 7-나: no
/// reason rules out an older copy, so every review is either "the newest copy only" or "FORGET
/// only", and nothing accepts the store.
#[test]
fn the_review_table_follows_appendix_7_ga() {
    use ReviewAction::{ForgetOnly, NewestCopyOnly};
    use ReviewReason as Why;
    for (i, why) in ALL_REASONS.into_iter().enumerate() {
        assert_eq!(position(why), i);
        let want = match why {
            Why::NoRecord | Why::DifferentStore | Why::DamagedSlot | Why::Mismatch => {
                NewestCopyOnly
            }
            Why::NoReadableRecord | Why::RecoveryUnfinished | Why::ImpossibleSlots => ForgetOnly,
        };
        assert_eq!(review_action(why), want, "{why:?}");
    }
}

/// What the rows say about copies holds for every combination of slots: with a `ForgetOnly`
/// reason, no store past generation 1 passes with the same slots, and for every `NewestCopyOnly`
/// reason some store does (except `NoRecord`, whose newest copy is at another path). Every reason
/// occurs.
#[test]
fn forget_only_means_that_no_copy_passes() {
    let mut all = vec![Slot::Absent, DAMAGED];
    for seq in [1, 2, 3, u64::MAX] {
        let mut records = vec![pending(seq)];
        records.extend([1, 2, 3, u64::MAX].map(|generation| active(seq, generation)));
        for record in records {
            all.extend([Slot::Valid(record), Slot::Valid(foreign(record))]);
        }
    }
    let dirs = all_dirs();
    let (mut seen, mut passed) = (Vec::new(), Vec::new());
    for a in &all {
        for b in &all {
            let slots = Slots { a: *a, b: *b };
            let decisions: Vec<Decision> = dirs.iter().map(|d| decide(d, &slots)).collect();
            let passes = dirs.iter().zip(&decisions).any(|(dir, d)| {
                matches!(dir, DirFacts::Valid(s) if s.generation > 1)
                    && matches!(d, Serve | UpdateRecord(_))
            });
            for decision in decisions {
                let Review(why) = decision else {
                    continue;
                };
                seen.push(why);
                if passes {
                    passed.push(why);
                }
            }
        }
    }
    for why in ALL_REASONS {
        assert!(seen.contains(&why), "{why:?} never occurred");
        match review_action(why) {
            ReviewAction::ForgetOnly => assert!(!passed.contains(&why), "{why:?}: a copy passes"),
            ReviewAction::NewestCopyOnly => {
                let elsewhere = why == ReviewReason::NoRecord;
                assert!(
                    elsewhere || passed.contains(&why),
                    "{why:?}: no copy passes"
                );
            }
        }
    }
}

/// The same refusals as a start, through the inspection of `recover`, for what a newer version
/// may have written. Nothing is changed, and no store is created.
#[test]
fn recover_refuses_what_a_newer_version_may_have_written() {
    use crate::store::recovery::{Offer, Recovery};
    for (kind, value, want) in [
        (
            REG_BINARY,
            wrap(&[2, 1, 2, 3]),
            RefuseReason::NewerRecordFormat(2),
        ),
        (
            REG_SZ,
            b"x".to_vec(),
            RefuseReason::UnknownRecord("unknown value type"),
        ),
    ] {
        let t = TestKey::empty();
        t.put_kind(A, kind, &value);
        let before = t.both();
        let r = Recovery::inspect(real_options(&Place::of(&t), V1_0)).unwrap();
        assert_eq!(*r.offer(), Offer::Refuse(want));
        drop(r);
        assert_eq!(t.both(), before);
        assert!(!t.data().join(STORE_DIR).exists());
    }
}
