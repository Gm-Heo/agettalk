//! The helper's work, without any Windows call: requests are checked and turned into jobs, jobs
//! move the stage forward, and a periodic tick watches the install. Everything that touches the
//! system goes through [`Env`], so the tests drive the whole flow with a fake.
//!
//! The stored stage ([`Stored`]) holds no secret: the password and the product key live only in
//! the install request (wiped when dropped) and in the answer media, which is deleted at the end.

use std::io::Read;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::check;
use crate::guest_tools;
use crate::iso9660;
use crate::proto::{
    Edition, InstallRequest, PROTOCOL_VERSION, Problem, ProblemKind, Refusal, Request, Response,
    Stage, Status, VmView,
};
use crate::scripts::{self, Script};
use crate::unattend;

/// The helper's stage on disk (`state.json` in its admin-only folder). Read by the elevated
/// delete script too (`vmId`, `drive`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Stored {
    pub stage: Stage,
    pub since_unix: u64,
    pub drive: Option<char>,
    pub vm_id: Option<String>,
    pub editions: Vec<Edition>,
    pub signatures_ok: bool,
    pub problem: Option<Problem>,
    pub iso_bytes: u64,
    #[serde(default)]
    pub iso_name: String,
    #[serde(default)]
    pub iso_sha256: String,
    /// The tools disc (`tools.iso`) is in the VM's DVD drive ([`Request::AttachGuestTools`]).
    #[serde(default)]
    pub tools_attached: bool,
}

/// What the helper needs from the system.
pub trait Env: Send + Sync {
    fn now(&self) -> u64;
    fn ps(&self, script: &Script, input: &Value) -> Result<Value, String>;
    fn save(&self, stored: &Stored);
    fn write_file(&self, path: &str, bytes: &[u8]) -> Result<(), String>;
    fn remove_file(&self, path: &str);
    /// Copies `src` to `dest` (a new file in the VM folder), reporting bytes done.
    fn copy_in(
        &self,
        src: &mut dyn Read,
        dest: &str,
        progress: &mut dyn FnMut(u64),
    ) -> Result<u64, String>;
    /// The host's Windows time zone id (`tzutil /g`).
    fn time_zone(&self) -> Result<String, String>;
    /// The SID recorded at install: the only user allowed on the pipe and given the VM window.
    fn owner_sid(&self) -> String;
    /// The helper's own copy of the guest program (next to it, admin-only, hash-checked by the
    /// elevated install): at most [`guest_tools::MAX_GUEST_EXE`] bytes.
    fn guest_exe(&self) -> Result<Vec<u8>, String>;
    /// That copy's SHA-256 as read when the helper started (empty if it has none).
    fn guest_sha256(&self) -> String;
    /// One request text to the guest program of the VM `vm_id` (`crate::guest_relay`).
    fn guest(&self, vm_id: &str, body: &str) -> Response;
}

/// A long job, run on its own thread by the server.
pub enum Job {
    Import {
        source: Box<dyn Read + Send>,
        len: u64,
    },
    Verify,
    Install(Box<InstallRequest>),
    Boot,
}

/// Opens the owner's ISO **as the client** (the server impersonates): the file and its length.
pub type OpenIso<'a> = &'a dyn Fn(&str) -> Result<(Box<dyn Read + Send>, u64), String>;

/// Seconds of key presses at the first start.
pub const BOOT_KEY_SECONDS: u64 = 20;
/// Rough size of a freshly installed Windows 11 disk, for the install's estimate only.
pub const INSTALLED_ESTIMATE_BYTES: u64 = 14 << 30;
/// Free space the VM folder's drive needs before the VM is made (the disk grows as it is used).
pub const FREE_FOR_VM_BYTES: u64 = 24 << 30;
/// Free space left over after the ISO copy.
pub const FREE_AFTER_ISO_BYTES: u64 = 2 << 30;

pub fn root(drive: char) -> String {
    check::vm_root(drive)
}
pub fn iso_file(drive: char) -> String {
    format!("{}\\install.iso", root(drive))
}
pub fn answer_file(drive: char) -> String {
    format!("{}\\answer.iso", root(drive))
}
/// The tools disc ([`Request::AttachGuestTools`]).
pub fn tools_file(drive: char) -> String {
    format!("{}\\tools.iso", root(drive))
}
pub fn vhd_file(drive: char) -> String {
    format!("{}\\disk.vhdx", root(drive))
}

#[derive(Default)]
struct Core {
    stored: Stored,
    busy: bool,
    progress: Option<(u64, u64)>,
    vm: Option<VmView>,
    vm_read_at: u64,
    /// A [`Request::GuestUpdate`] runs (one at a time; it does not make the helper busy).
    updating: bool,
}

pub struct Helper<E: Env> {
    env: E,
    core: Mutex<Core>,
}

/// Reads ISO 9660's "CD001" (offset 0x8001) and hashes the bytes (SHA-256) while they go by.
struct Magic<'a> {
    inner: &'a mut dyn Read,
    at: u64,
    seen: [u8; 5],
    hash: sha2::Sha256,
}

const MAGIC_AT: u64 = 0x8001;

impl Read for Magic<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        sha2::Digest::update(&mut self.hash, &buf[..n]);
        for (i, b) in buf[..n].iter().enumerate() {
            let pos = self.at + i as u64;
            if (MAGIC_AT..MAGIC_AT + 5).contains(&pos) {
                self.seen[usize::try_from(pos - MAGIC_AT).unwrap_or(0)] = *b;
            }
        }
        self.at += n as u64;
        Ok(n)
    }
}

fn fail(stage: Stage, detail: impl Into<String>) -> Problem {
    Problem {
        at: stage,
        kind: ProblemKind::Failed,
        detail: detail.into(),
    }
}

fn bad(name: &str) -> Response {
    Response::Refused {
        reason: Refusal::BadArgument(name.to_owned()),
    }
}

fn refused(reason: Refusal) -> Response {
    Response::Refused { reason }
}

impl<E: Env> Helper<E> {
    /// Starts from the stored stage. A job that was cut by a restart is marked interrupted; an
    /// install that was running is watched again (Windows setup goes on in the VM).
    pub fn load(env: E, stored: Option<Stored>) -> Self {
        let mut stored = stored.unwrap_or_default();
        if stored.stage.working() && stored.stage != Stage::Installing && stored.problem.is_none() {
            stored.problem = Some(Problem {
                at: stored.stage,
                kind: ProblemKind::Interrupted,
                detail: String::new(),
            });
            env.save(&stored);
        }
        Helper {
            env,
            core: Mutex::new(Core {
                stored,
                ..Core::default()
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Core> {
        self.core.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn set(&self, f: impl FnOnce(&mut Stored)) {
        let mut core = self.lock();
        f(&mut core.stored);
        self.env.save(&core.stored);
    }

    fn enter(&self, stage: Stage) {
        let now = self.env.now();
        self.set(|s| {
            s.stage = stage;
            s.since_unix = now;
            s.problem = None;
        });
    }

    pub fn stored(&self) -> Stored {
        self.lock().stored.clone()
    }

    /// The answer to [`Request::Status`]. The VM's state is read at most every 5 seconds.
    pub fn status(&self) -> Status {
        let now = self.env.now();
        let (vm_id, stale) = {
            let core = self.lock();
            (
                core.stored.vm_id.clone(),
                core.vm.is_none() || now.saturating_sub(core.vm_read_at) >= 5,
            )
        };
        if let (Some(id), true) = (vm_id, stale) {
            let view = self.read_vm(&id).ok().flatten().map(|(v, _)| v);
            let mut core = self.lock();
            core.vm = view;
            core.vm_read_at = now;
        }
        let core = self.lock();
        Status {
            version: PROTOCOL_VERSION,
            helper_version: env!("CARGO_PKG_VERSION").to_owned(),
            stage: core.stored.stage,
            since_unix: core.stored.since_unix,
            now_unix: now,
            progress: core.progress,
            drive: core.stored.drive,
            editions: core.stored.editions.clone(),
            signatures_ok: core.stored.signatures_ok,
            iso_name: core.stored.iso_name.clone(),
            iso_bytes: core.stored.iso_bytes,
            iso_sha256: core.stored.iso_sha256.clone(),
            vm: core.vm.clone(),
            problem: core.stored.problem.clone(),
            busy: core.busy,
            guest_sha256: self.env.guest_sha256(),
            tools_attached: core.stored.tools_attached,
        }
    }

    /// `Ok(None)`: the VM is gone.
    fn read_vm(&self, id: &str) -> Result<Option<(VmView, bool)>, String> {
        let v = self.env.ps(&scripts::VM_STATE, &json!({ "id": id }))?;
        if v["exists"] != Value::Bool(true) {
            return Ok(None);
        }
        let n = |k: &str| v[k].as_u64().unwrap_or(0);
        Ok(Some((
            VmView {
                id: id.to_owned(),
                state: v["state"].as_str().unwrap_or("").chars().take(40).collect(),
                uptime_s: n("uptime"),
                memory_mb: n("memoryMb"),
                vhd_bytes: n("vhdBytes"),
            },
            v["setupDone"] == Value::Bool(true),
        )))
    }

    /// Checks one request. Quick commands are done here; long ones come back as a [`Job`] for
    /// the caller to run on its own thread (the helper is then busy until it ends).
    pub fn accept(&self, req: Request, open_iso: OpenIso<'_>) -> (Response, Option<Job>) {
        match req {
            Request::Status {} => (Response::Status(Box::new(self.status())), None),
            Request::ImportIso { drive, iso_path } => {
                self.accept_import(&drive, &iso_path, open_iso)
            }
            Request::Install(req) => self.accept_install(req),
            Request::Start {} => (self.quick(Stage::Ready, &scripts::START), None),
            Request::Stop {} => (self.quick_any(&scripts::STOP), None),
            Request::Retry {} => self.accept_retry(),
            Request::ConfirmInstalled {} => {
                let ok = {
                    let mut core = self.lock();
                    if core.busy || core.stored.stage != Stage::Installing {
                        false
                    } else {
                        core.busy = true;
                        true
                    }
                };
                if !ok {
                    return (refused(Refusal::WrongStage), None);
                }
                let r = self.finish();
                self.lock().busy = false;
                (
                    match r {
                        Ok(()) => Response::Done,
                        Err(e) => refused(Refusal::Failed(e)),
                    },
                    None,
                )
            }
            // Served by the helper's desktop session (`crate::desktop`) or passed to the guest
            // program (`crate::guest_relay`), never a job.
            Request::Screen { .. } | Request::Input(_) | Request::Guest { .. } => {
                (refused(Refusal::BadRequest), None)
            }
            Request::AttachGuestTools {} => (self.attach_tools(), None),
            Request::GuestUpdate {} => (self.guest_update(), None),
        }
    }

    fn accept_import(
        &self,
        drive: &str,
        iso_path: &str,
        open_iso: OpenIso<'_>,
    ) -> (Response, Option<Job>) {
        let Ok(drive) = check::drive(drive) else {
            return (bad("drive"), None);
        };
        if check::iso_path(iso_path).is_err() {
            return (bad("isoPath"), None);
        }
        // Checked before the file is opened, and again under the lock that takes the job (the
        // open runs without the lock).
        let allowed = |core: &Core| -> Result<(), Refusal> {
            let s = &core.stored;
            let stage_ok = matches!(s.stage, Stage::Empty | Stage::IsoReady)
                || (matches!(s.stage, Stage::Importing | Stage::Verifying) && s.problem.is_some());
            if core.busy {
                Err(Refusal::Busy)
            } else if !stage_ok || s.vm_id.is_some() {
                Err(Refusal::WrongStage)
            } else {
                Ok(())
            }
        };
        if let Err(r) = allowed(&self.lock()) {
            return (refused(r), None);
        }
        let (source, len) = match open_iso(iso_path) {
            Ok(v) => v,
            Err(e) => return (refused(Refusal::Failed(e)), None),
        };
        if !(check::ISO_MIN_BYTES..=check::ISO_MAX_BYTES).contains(&len) {
            return (bad("isoSize"), None);
        }
        let name: String = iso_path
            .rsplit('\\')
            .next()
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_control())
            .take(120)
            .collect();
        {
            let mut core = self.lock();
            if let Err(r) = allowed(&core) {
                return (refused(r), None);
            }
            core.busy = true;
            core.progress = Some((0, len));
            let now = self.env.now();
            let s = &mut core.stored;
            s.stage = Stage::Importing;
            s.since_unix = now;
            s.problem = None;
            s.drive = Some(drive);
            s.editions.clear();
            s.signatures_ok = false;
            s.iso_bytes = len;
            s.iso_name = name;
            s.iso_sha256.clear();
            self.env.save(s);
        }
        (Response::Accepted, Some(Job::Import { source, len }))
    }

    fn accept_install(&self, req: InstallRequest) -> (Response, Option<Job>) {
        let mut core = self.lock();
        if core.busy {
            return (refused(Refusal::Busy), None);
        }
        let s = &core.stored;
        let stage_ok = (s.stage == Stage::IsoReady && s.problem.is_none())
            || (matches!(s.stage, Stage::Building | Stage::Creating)
                && s.problem.is_some()
                && s.vm_id.is_none());
        if !stage_ok || s.drive.is_none() {
            return (refused(Refusal::WrongStage), None);
        }
        if let Err(check::Invalid(name)) = check::install(&req, &s.editions) {
            return (bad(name), None);
        }
        // The install is for the ISO that the owner saw on the form.
        if s.iso_sha256.is_empty() || req.iso_sha256 != s.iso_sha256 {
            return (bad("isoSha256"), None);
        }
        core.busy = true;
        core.stored.stage = Stage::Building;
        core.stored.since_unix = self.env.now();
        core.stored.problem = None;
        self.env.save(&core.stored);
        (Response::Accepted, Some(Job::Install(Box::new(req))))
    }

    fn accept_retry(&self) -> (Response, Option<Job>) {
        let mut core = self.lock();
        if core.busy {
            return (refused(Refusal::Busy), None);
        }
        let Some(p) = core.stored.problem.clone() else {
            return (refused(Refusal::WrongStage), None);
        };
        let now = self.env.now();
        match (p.at, p.kind) {
            (Stage::Verifying, _) => {
                core.busy = true;
                (Response::Accepted, Some(Job::Verify))
            }
            (Stage::Booting, _) if core.stored.vm_id.is_some() => {
                core.busy = true;
                (Response::Accepted, Some(Job::Boot))
            }
            (Stage::Installing, kind) if core.stored.vm_id.is_some() => {
                if kind == ProblemKind::VmOff || kind == ProblemKind::Failed {
                    // Turn it on again without key presses: setup goes on from the disk. Busy
                    // while it runs, so nothing else changes the stage meanwhile.
                    let id = core.stored.vm_id.clone().unwrap_or_default();
                    core.busy = true;
                    drop(core);
                    let started = self.env.ps(&scripts::START, &json!({ "id": id }));
                    core = self.lock();
                    core.busy = false;
                    if let Err(e) = started {
                        return (refused(Refusal::Failed(e)), None);
                    }
                    if core.stored.stage != Stage::Installing
                        || core.stored.vm_id.as_deref() != Some(id.as_str())
                    {
                        return (refused(Refusal::WrongStage), None);
                    }
                }
                core.stored.problem = None;
                core.stored.since_unix = now;
                self.env.save(&core.stored);
                (Response::Done, None)
            }
            _ => (refused(Refusal::WrongStage), None),
        }
    }

    /// Start (only in `stage`) or stop: one script on the helper's own VM.
    fn quick(&self, stage: Stage, script: &Script) -> Response {
        let id = {
            let mut core = self.lock();
            if core.busy {
                return refused(Refusal::Busy);
            }
            match (core.stored.vm_id.clone(), core.stored.stage == stage) {
                (Some(id), true) => {
                    core.busy = true;
                    id
                }
                _ => return refused(Refusal::WrongStage),
            }
        };
        self.run_quick(&id, script)
    }

    fn quick_any(&self, script: &Script) -> Response {
        let id = {
            let mut core = self.lock();
            match core.stored.vm_id.clone() {
                Some(id) if !core.busy => {
                    core.busy = true;
                    id
                }
                Some(_) => return refused(Refusal::Busy),
                None => return refused(Refusal::WrongStage),
            }
        };
        self.run_quick(&id, script)
    }

    /// Runs with `busy` set by the caller; clears it.
    fn run_quick(&self, id: &str, script: &Script) -> Response {
        let r = self.env.ps(script, &json!({ "id": id }));
        let mut core = self.lock();
        core.busy = false;
        match r {
            Ok(_) => {
                core.vm = None;
                Response::Done
            }
            Err(e) => refused(Refusal::Failed(e)),
        }
    }

    /// Runs a job to its end (or its problem). The helper is not busy afterwards.
    pub fn run(&self, job: Job) {
        let result = match job {
            Job::Import { mut source, len } => self
                .import(source.as_mut(), len)
                .and_then(|()| self.verify()),
            Job::Verify => self.verify(),
            Job::Install(req) => self.install(&req).and_then(|()| self.boot()),
            Job::Boot => self.boot(),
        };
        let mut core = self.lock();
        if let Err(problem) = result {
            core.stored.problem = Some(problem);
        }
        core.busy = false;
        core.progress = None;
        self.env.save(&core.stored);
    }

    fn drive(&self) -> Result<char, Problem> {
        let core = self.lock();
        core.stored
            .drive
            .ok_or_else(|| fail(core.stored.stage, "no drive"))
    }

    fn prepare_root(&self, stage: Stage, drive: char, need: u64) -> Result<(), Problem> {
        let v = self
            .env
            .ps(&scripts::PREPARE_ROOT, &json!({ "root": root(drive) }))
            .map_err(|e| fail(stage, e))?;
        let free = v["free"].as_u64().unwrap_or(0);
        if free < need {
            return Err(fail(
                stage,
                format!(
                    "not enough free space on {drive}: ({} GiB free)",
                    free >> 30
                ),
            ));
        }
        Ok(())
    }

    fn import(&self, source: &mut dyn Read, len: u64) -> Result<(), Problem> {
        let drive = self.drive()?;
        self.prepare_root(Stage::Importing, drive, len + FREE_AFTER_ISO_BYTES)?;
        let dest = iso_file(drive);
        // An earlier import's answer media is stale now.
        self.env.remove_file(&answer_file(drive));
        let mut magic = Magic {
            inner: source,
            at: 0,
            seen: [0; 5],
            hash: sha2::Digest::new(),
        };
        let copied = self
            .env
            .copy_in(&mut magic, &dest, &mut |done| {
                self.lock().progress = Some((done, len));
            })
            .map_err(|e| {
                self.env.remove_file(&dest);
                fail(Stage::Importing, e)
            })?;
        if copied != len || &magic.seen != b"CD001" {
            self.env.remove_file(&dest);
            return Err(fail(Stage::Importing, "the file is not an ISO image"));
        }
        let digest = hex::encode(sha2::Digest::finalize(magic.hash));
        self.set(|s| s.iso_sha256 = digest);
        Ok(())
    }

    fn verify(&self) -> Result<(), Problem> {
        let drive = self.drive()?;
        self.enter(Stage::Verifying);
        self.lock().progress = None;
        let iso = json!({ "iso": iso_file(drive) });
        let v = self.env.ps(&scripts::ISO_INFO, &iso).map_err(|e| {
            // A run killed at its time limit leaves the ISO mounted.
            let _ = self.env.ps(&scripts::DISMOUNT, &iso);
            fail(Stage::Verifying, e)
        })?;
        let signatures = v["signatures"].as_array().cloned().unwrap_or_default();
        let signed =
            !signatures.is_empty() && signatures.iter().all(|s| s["ok"] == Value::Bool(true));
        if !signed {
            return Err(fail(
                Stage::Verifying,
                "the boot files do not carry a valid Microsoft signature",
            ));
        }
        let editions: Vec<Edition> = v["editions"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            // 9 = x64; Hyper-V generation 2 here runs x64 guests.
            .filter(|e| e["arch"].as_u64() == Some(9))
            .filter_map(|e| {
                let index = u32::try_from(e["index"].as_u64()?).ok()?;
                let name = e["name"].as_str()?.to_owned();
                let language = e["language"].as_str()?.to_owned();
                (check::edition_name(&name).is_ok() && check::language(&language).is_ok())
                    .then_some(Edition {
                        index,
                        name,
                        language,
                    })
            })
            .take(64)
            .collect();
        if editions.is_empty() {
            return Err(fail(Stage::Verifying, "no x64 Windows edition on the ISO"));
        }
        let now = self.env.now();
        self.set(|s| {
            s.editions = editions;
            s.signatures_ok = true;
            s.stage = Stage::IsoReady;
            s.since_unix = now;
            s.problem = None;
        });
        Ok(())
    }

    fn install(&self, req: &InstallRequest) -> Result<(), Problem> {
        let drive = self.drive()?;
        let edition = {
            let core = self.lock();
            core.stored
                .editions
                .iter()
                .find(|e| e.index == req.edition_index)
                .cloned()
                .ok_or_else(|| fail(Stage::Building, "edition"))?
        };
        // Building: the answer media, written by Rust only, into a folder checked first.
        self.prepare_root(Stage::Building, drive, FREE_FOR_VM_BYTES)?;
        let tz = self.env.time_zone().map_err(|e| fail(Stage::Building, e))?;
        check::time_zone(&tz).map_err(|_| fail(Stage::Building, "host time zone"))?;
        let key = match &req.product_key {
            Some(k) => Some(
                check::product_key(k.expose()).map_err(|_| fail(Stage::Building, "productKey"))?,
            ),
            None => unattend::generic_key(&edition.name).map(str::to_owned),
        };
        let key = key.map(zeroize::Zeroizing::new);
        let xml = unattend::autounattend(&unattend::Answer {
            edition_index: edition.index,
            language: &edition.language,
            time_zone: &tz,
            account: &req.account,
            password: req.password.expose(),
            product_key: key.as_ref().map(|k| k.as_str()),
        })
        .map_err(|e| fail(Stage::Building, e.0))?;
        let complete = unattend::setup_complete(&req.account, req.password.expose())
            .map_err(|e| fail(Stage::Building, e.0))?;
        // The guest program goes in with Windows. Without the helper's copy the install stops
        // here (installing the helper again brings it), rather than making a VM without it.
        let guest = self.env.guest_exe().map_err(|e| {
            fail(
                Stage::Building,
                format!("the guest program next to the helper: {e} (install the helper again)"),
            )
        })?;
        let image = zeroize::Zeroizing::new(
            iso9660::build(&[
                (unattend::ANSWER_FILE, xml.as_bytes()),
                (unattend::SETUP_COMPLETE_FILE, complete.as_bytes()),
                (unattend::GUEST_FILE, &guest),
            ])
            .map_err(|e| fail(Stage::Building, e.to_string()))?,
        );
        let answer = answer_file(drive);
        self.env
            .write_file(&answer, &image)
            .map_err(|e| fail(Stage::Building, e))?;
        drop(image);

        // Creating.
        self.enter(Stage::Creating);
        let created = self
            .env
            .ps(
                &scripts::CREATE_VM,
                &json!({
                    "root": root(drive),
                    "vhd": vhd_file(drive),
                    "iso": iso_file(drive),
                    "answer": answer,
                    "ramMb": req.ram_mb,
                    "diskGb": req.disk_gb,
                    "ownerSid": self.env.owner_sid(),
                }),
            )
            .map_err(|e| fail(Stage::Creating, e))
            .and_then(|v| {
                v["id"]
                    .as_str()
                    .and_then(|id| check::vm_id(id).ok())
                    .ok_or_else(|| fail(Stage::Creating, "no VM id"))
            });
        match created {
            Ok(id) => {
                self.set(|s| s.vm_id = Some(id));
                Ok(())
            }
            Err(problem) => {
                // A run that was killed (time limit) may have left a VM: record it, so that
                // "VM 삭제" finds it; then the media stays for it.
                let left = self
                    .env
                    .ps(&scripts::FIND_VM, &json!({}))
                    .ok()
                    .and_then(|v| v["id"].as_str().and_then(|id| check::vm_id(id).ok()));
                match left {
                    Some(id) => self.set(|s| s.vm_id = Some(id)),
                    None => self.env.remove_file(&answer),
                }
                Err(problem)
            }
        }
    }

    fn boot(&self) -> Result<(), Problem> {
        self.enter(Stage::Booting);
        let id = self
            .lock()
            .stored
            .vm_id
            .clone()
            .ok_or_else(|| fail(Stage::Booting, "no VM"))?;
        self.env
            .ps(
                &scripts::BOOT_KEYS,
                &json!({ "id": id, "seconds": BOOT_KEY_SECONDS }),
            )
            .map_err(|e| fail(Stage::Booting, e))?;
        self.enter(Stage::Installing);
        Ok(())
    }

    /// Connects the network, ejects the media and deletes both ISO files: the stage is `Ready`.
    fn finish(&self) -> Result<(), String> {
        let (id, drive) = {
            let core = self.lock();
            (core.stored.vm_id.clone(), core.stored.drive)
        };
        let (Some(id), Some(drive)) = (id, drive) else {
            return Err("no VM".into());
        };
        self.env
            .ps(&scripts::CONNECT_NETWORK, &json!({ "id": id }))?;
        self.env.ps(&scripts::EJECT, &json!({ "id": id }))?;
        self.env.remove_file(&answer_file(drive));
        self.env.remove_file(&iso_file(drive));
        let now = self.env.now();
        {
            let mut core = self.lock();
            core.progress = None;
        }
        self.set(|s| {
            s.stage = Stage::Ready;
            s.since_unix = now;
            s.problem = None;
        });
        Ok(())
    }

    /// Called every few seconds: time limits, and the install's progress and end.
    pub fn tick(&self) {
        let now = self.env.now();
        let (stage, since, busy, problem, id) = {
            let core = self.lock();
            let s = &core.stored;
            (
                s.stage,
                s.since_unix,
                core.busy,
                s.problem.clone(),
                s.vm_id.clone(),
            )
        };
        let over = stage
            .time_limit()
            .is_some_and(|limit| now.saturating_sub(since) > limit);
        if over && problem.is_none() {
            self.set(|s| {
                s.problem = Some(Problem {
                    at: stage,
                    kind: ProblemKind::TooLong,
                    detail: String::new(),
                })
            });
        }
        if stage == Stage::Ready && !busy && self.lock().stored.tools_attached {
            self.tools_tick();
            return;
        }
        let watching = stage == Stage::Installing
            && !busy
            && problem
                .as_ref()
                .is_none_or(|p| p.kind == ProblemKind::TooLong);
        let Some(id) = id.filter(|_| watching) else {
            return;
        };
        match self.read_vm(&id) {
            Ok(None) => self.watch_problem(fail(Stage::Installing, "the VM is gone")),
            Ok(Some((view, done))) => {
                let off = view.state.eq_ignore_ascii_case("off");
                let bytes = view.vhd_bytes;
                {
                    let mut core = self.lock();
                    core.vm = Some(view);
                    core.vm_read_at = now;
                    core.progress = Some((
                        bytes.min(INSTALLED_ESTIMATE_BYTES),
                        INSTALLED_ESTIMATE_BYTES,
                    ));
                }
                // The done signal comes before the first sign-in: the install has ended only
                // once the guest program answers (someone is signed in and it runs).
                let answers = done
                    && !off
                    && guest_tools::read_hello(self.env.guest(&id, &guest_tools::hello_body()))
                        .is_ok();
                if answers {
                    {
                        let mut core = self.lock();
                        if core.busy || core.stored.stage != Stage::Installing {
                            return;
                        }
                        core.busy = true;
                    }
                    let r = self.finish();
                    // `busy` is cleared and a failure recorded under one lock, through the same
                    // rule as every other watched problem: once `busy` is clear another command
                    // may start, and its stage must never get this failure.
                    let mut core = self.lock();
                    core.busy = false;
                    if let Err(e) = r {
                        self.watch_problem_locked(&mut core, fail(Stage::Installing, e));
                    }
                } else if off && problem.is_none() {
                    self.watch_problem(Problem {
                        at: Stage::Installing,
                        kind: ProblemKind::VmOff,
                        detail: String::new(),
                    });
                }
            }
            // A failed read is tried again at the next tick.
            Err(_) => {}
        }
    }

    /// A problem that [`Self::tick`] saw: the VM was read without the lock, so it only counts if
    /// the install is still being watched (no job or command has started meanwhile).
    fn watch_problem(&self, problem: Problem) {
        let mut core = self.lock();
        self.watch_problem_locked(&mut core, problem);
    }

    fn watch_problem_locked(&self, core: &mut Core, problem: Problem) {
        if core.busy || core.stored.stage != Stage::Installing {
            return;
        }
        core.stored.problem = Some(problem);
        core.progress = None;
        self.env.save(&core.stored);
    }

    /// [`Request::AttachGuestTools`]: the tools disc into the installed VM (busy meanwhile). A
    /// disc of an earlier attach is taken out and deleted first.
    fn attach_tools(&self) -> Response {
        let (id, drive) = {
            let mut core = self.lock();
            if core.busy {
                return refused(Refusal::Busy);
            }
            match (
                core.stored.stage,
                core.stored.vm_id.clone(),
                core.stored.drive,
            ) {
                (Stage::Ready, Some(id), Some(drive)) => {
                    core.busy = true;
                    (id, drive)
                }
                _ => return refused(Refusal::WrongStage),
            }
        };
        let r = self.attach_tools_busy(&id, drive);
        self.lock().busy = false;
        match r {
            Ok(()) => Response::Done,
            Err(e) => refused(Refusal::Failed(e)),
        }
    }

    fn attach_tools_busy(&self, id: &str, drive: char) -> Result<(), String> {
        let exe = self
            .env
            .guest_exe()
            .map_err(|e| format!("the guest program next to the helper: {e}"))?;
        let image = guest_tools::tools_iso(&exe).map_err(|e| e.to_string())?;
        let iso = tools_file(drive);
        let data = json!({ "id": id, "iso": iso });
        self.env.ps(&scripts::EJECT_TOOLS, &data)?;
        self.env.remove_file(&iso);
        self.set(|s| s.tools_attached = false);
        // The folder is checked again before the helper writes into it.
        self.prepare_root(
            Stage::Ready,
            drive,
            image.len() as u64 + FREE_AFTER_ISO_BYTES,
        )
        .map_err(|p| p.detail)?;
        self.env.write_file(&iso, &image)?;
        if let Err(e) = self.env.ps(&scripts::ATTACH_TOOLS, &data) {
            self.env.remove_file(&iso);
            return Err(e);
        }
        self.set(|s| s.tools_attached = true);
        Ok(())
    }

    /// While the tools disc is in: once the guest program answers `hello` (read through the
    /// checked decoder only), the disc is taken out and deleted. Tried at every tick.
    fn tools_tick(&self) {
        let Ok(id) = self.desktop_vm() else {
            return;
        };
        let answer = self.env.guest(&id, &guest_tools::hello_body());
        if guest_tools::read_hello(answer).is_err() {
            return;
        }
        let drive = {
            let mut core = self.lock();
            let s = &core.stored;
            if core.busy
                || s.stage != Stage::Ready
                || !s.tools_attached
                || s.vm_id.as_deref() != Some(id.as_str())
            {
                return;
            }
            let Some(drive) = s.drive else {
                return;
            };
            core.busy = true;
            drive
        };
        let iso = tools_file(drive);
        let ejected = self
            .env
            .ps(&scripts::EJECT_TOOLS, &json!({ "id": id, "iso": iso }));
        if ejected.is_ok() {
            self.env.remove_file(&iso);
            self.set(|s| s.tools_attached = false);
        }
        self.lock().busy = false;
    }

    /// [`Request::GuestUpdate`]: the guest program of the installed VM to the helper's copy
    /// ([`guest_tools::push_update`] through [`Env::guest`]). One at a time; the helper is not
    /// busy meanwhile (start, stop and the screen go on).
    fn guest_update(&self) -> Response {
        let id = match self.desktop_vm() {
            Ok(id) => id,
            Err(reason) => return refused(reason),
        };
        {
            let mut core = self.lock();
            if core.updating {
                return refused(Refusal::Busy);
            }
            core.updating = true;
        }
        let r = self
            .env
            .guest_exe()
            .map_err(|e| Refusal::Failed(format!("the guest program next to the helper: {e}")));
        let r = r.and_then(|exe| {
            let deadline = std::time::Instant::now() + guest_tools::UPDATE_WAIT;
            guest_tools::push_update(&mut |body| self.env.guest(&id, body), &exe, deadline)
        });
        self.lock().updating = false;
        match r {
            Ok(_) => Response::Done,
            Err(reason) => refused(reason),
        }
    }

    /// The VM that screen and input requests act on: the helper's own, only once Windows is
    /// installed (`Ready`). Never a VM named by the caller.
    pub fn desktop_vm(&self) -> Result<String, Refusal> {
        let core = self.lock();
        match (&core.stored.vm_id, core.stored.stage) {
            (Some(id), Stage::Ready) => Ok(id.clone()),
            _ => Err(Refusal::WrongStage),
        }
    }
}

#[cfg(test)]
mod tests;
