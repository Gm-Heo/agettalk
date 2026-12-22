use std::collections::HashMap;
use std::sync::Mutex;

use super::*;
use crate::guest_tools::fake::{Conn, FakeGuest};
use crate::secret::Secret;
use std::sync::Arc;

/// The helper's copy of the guest program in these tests.
const GUEST_EXE: &[u8] = b"MZ guest program v2";
const VM_ID: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";

const GB: u64 = 1 << 30;

#[derive(Default)]
struct Fake {
    now: Mutex<u64>,
    calls: Mutex<Vec<(&'static str, Value)>>,
    answers: Mutex<HashMap<&'static str, Vec<Result<Value, String>>>>,
    files: Mutex<HashMap<String, Vec<u8>>>,
    saved: Mutex<Vec<Stored>>,
    /// The helper has no copy of the guest program.
    no_guest_exe: bool,
    /// The VM's guest program (none: unreachable).
    guest: Mutex<Option<Arc<Mutex<FakeGuest>>>>,
}

impl Fake {
    fn answer(&self, script: &Script, v: Result<Value, String>) {
        self.answers
            .lock()
            .unwrap()
            .entry(script.name)
            .or_default()
            .push(v);
    }
    fn names(&self) -> Vec<&'static str> {
        self.calls.lock().unwrap().iter().map(|c| c.0).collect()
    }
    fn input(&self, script: &Script) -> Value {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|c| c.0 == script.name)
            .map(|c| c.1.clone())
            .unwrap()
    }
    fn advance(&self, s: u64) {
        *self.now.lock().unwrap() += s;
    }
}

impl Env for &Fake {
    fn now(&self) -> u64 {
        *self.now.lock().unwrap()
    }
    fn ps(&self, script: &Script, input: &Value) -> Result<Value, String> {
        self.calls
            .lock()
            .unwrap()
            .push((script.name, input.clone()));
        let mut answers = self.answers.lock().unwrap();
        match answers.get_mut(script.name) {
            Some(list) if list.len() > 1 => list.remove(0),
            Some(list) if list.len() == 1 => list[0].clone(),
            _ => Ok(json!({"ok": true})),
        }
    }
    fn save(&self, stored: &Stored) {
        let text = serde_json::to_string(stored).unwrap();
        assert!(!text.contains("correct horse"), "a secret was stored");
        self.saved.lock().unwrap().push(stored.clone());
    }
    fn write_file(&self, path: &str, bytes: &[u8]) -> Result<(), String> {
        self.files
            .lock()
            .unwrap()
            .insert(path.to_owned(), bytes.to_vec());
        Ok(())
    }
    fn remove_file(&self, path: &str) {
        self.files.lock().unwrap().remove(path);
    }
    fn copy_in(
        &self,
        src: &mut dyn Read,
        dest: &str,
        progress: &mut dyn FnMut(u64),
    ) -> Result<u64, String> {
        let mut v = Vec::new();
        src.read_to_end(&mut v).map_err(|e| e.to_string())?;
        progress(v.len() as u64);
        let n = v.len() as u64;
        self.files.lock().unwrap().insert(dest.to_owned(), v);
        Ok(n)
    }
    fn time_zone(&self) -> Result<String, String> {
        Ok("Korea Standard Time".into())
    }
    fn guest_exe(&self) -> Result<Vec<u8>, String> {
        if self.no_guest_exe {
            return Err("NotFound".into());
        }
        Ok(GUEST_EXE.to_vec())
    }
    fn guest_sha256(&self) -> String {
        crate::guest_tools::sha256_hex(GUEST_EXE)
    }
    fn guest(&self, vm_id: &str, body: &str) -> Response {
        assert_eq!(vm_id, VM_ID);
        let g = self.guest.lock().unwrap().clone().unwrap_or_else(|| {
            let g = FakeGuest::with_exe(b"");
            g.lock().unwrap().unreachable = true;
            g
        });
        crate::guest_relay::relay(&Conn(g), vm_id, body)
    }
    fn owner_sid(&self) -> String {
        "S-1-5-21-1-2-3-1001".into()
    }
}

/// A fake ISO: zeros with "CD001" at 0x8001, `len` bytes long.
struct FakeIso {
    at: u64,
    len: u64,
    magic: bool,
}

impl Read for FakeIso {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        // Large reads would allocate gigabytes in the fake's copy: the length check is what the
        // tests need, so the fake ISO is small and its length is reported separately.
        let n = buf
            .len()
            .min(usize::try_from(self.len - self.at).unwrap_or(0));
        for (i, b) in buf[..n].iter_mut().enumerate() {
            let pos = self.at + i as u64;
            *b = if self.magic && (0x8001..0x8006).contains(&pos) {
                b"CD001"[usize::try_from(pos - 0x8001).unwrap()]
            } else {
                0
            };
        }
        self.at += n as u64;
        Ok(n)
    }
}

const SMALL: u64 = 0x9000;

fn open_ok(magic: bool) -> impl Fn(&str) -> Result<(Box<dyn Read + Send>, u64), String> {
    move |_| {
        Ok((
            Box::new(FakeIso {
                at: 0,
                len: SMALL,
                magic,
            }) as Box<dyn Read + Send>,
            SMALL,
        ))
    }
}

fn editions_answer() -> Value {
    json!({
        "signatures": [{"file": "efi\\boot\\bootx64.efi", "ok": true}, {"file": "sources\\setup.exe", "ok": true}],
        "editions": [
            {"index": 1, "name": "Windows 11 Home", "arch": 9, "language": "ko-KR"},
            {"index": 6, "name": "Windows 11 Pro", "arch": 9, "language": "ko-KR"},
            {"index": 7, "name": "Windows 11 Pro", "arch": 12, "language": "ko-KR"},
            {"index": 8, "name": "bad\nname", "arch": 9, "language": "ko-KR"},
        ]
    })
}

fn install_req() -> InstallRequest {
    InstallRequest {
        edition_index: 6,
        ram_mb: 4096,
        disk_gb: 64,
        account: "agent".into(),
        password: Secret::new("correct horse".into()),
        product_key: None,
        iso_sha256: fake_iso_sha256(),
    }
}

/// The SHA-256 of the small fake ISO that the imports copy.
fn fake_iso_sha256() -> String {
    let mut v = Vec::new();
    FakeIso {
        at: 0,
        len: SMALL,
        magic: true,
    }
    .read_to_end(&mut v)
    .unwrap();
    hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&v))
}

/// The ISO import accepts files from 1 GiB; the fake copies a small one, so the length that the
/// open reports is checked separately and the import runs with the small length.
fn import(h: &Helper<&Fake>, fake: &Fake) {
    fake.answer(&scripts::PREPARE_ROOT, Ok(json!({"free": 100 * GB})));
    fake.answer(&scripts::ISO_INFO, Ok(editions_answer()));
    let big = |_: &str| -> Result<(Box<dyn Read + Send>, u64), String> {
        Ok((
            Box::new(FakeIso {
                at: 0,
                len: SMALL,
                magic: true,
            }),
            6 * GB,
        ))
    };
    let (resp, job) = h.accept(
        Request::ImportIso {
            drive: "d".into(),
            iso_path: r"D:\iso\win11.iso".into(),
        },
        &big,
    );
    assert_eq!(resp, Response::Accepted);
    let Some(Job::Import { source, .. }) = job else {
        panic!("no import job")
    };
    assert!(h.status().busy);
    h.run(Job::Import { source, len: SMALL });
}

#[test]
fn whole_flow_from_iso_to_ready() {
    let fake = Fake::default();
    let h = Helper::load(&fake, None);
    import(&h, &fake);
    let st = h.status();
    assert_eq!(st.stage, Stage::IsoReady, "{:?}", st.problem);
    assert!(!st.busy);
    assert!(st.signatures_ok);
    assert_eq!(st.drive, Some('D'));
    assert_eq!(st.iso_name, "win11.iso");
    assert_eq!(st.iso_sha256, fake_iso_sha256());
    // Only x64 editions with clean names.
    assert_eq!(
        st.editions.iter().map(|e| e.index).collect::<Vec<_>>(),
        vec![1, 6]
    );
    assert_eq!(
        fake.input(&scripts::PREPARE_ROOT),
        json!({"root": r"D:\AGETTALK-VM"})
    );
    assert_eq!(
        fake.input(&scripts::ISO_INFO),
        json!({"iso": r"D:\AGETTALK-VM\install.iso"})
    );

    fake.answer(
        &scripts::CREATE_VM,
        Ok(json!({"id": "0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0"})),
    );
    let (resp, job) = h.accept(Request::Install(install_req()), &open_ok(true));
    assert_eq!(resp, Response::Accepted);
    h.run(job.unwrap());
    let st = h.stored();
    assert_eq!(st.stage, Stage::Installing, "{:?}", st.problem);
    assert_eq!(
        st.vm_id.as_deref(),
        Some("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0")
    );
    let create = fake.input(&scripts::CREATE_VM);
    assert_eq!(create["ownerSid"], "S-1-5-21-1-2-3-1001");
    assert_eq!(create["answer"], r"D:\AGETTALK-VM\answer.iso");
    assert_eq!(create["ramMb"], 4096);
    assert!(!create.to_string().contains("correct horse"));
    // The answer media exists, holds the generic Pro key and no plain password.
    let media = fake.files.lock().unwrap()[r"D:\AGETTALK-VM\answer.iso"].clone();
    let text = String::from_utf8_lossy(&media);
    assert!(text.contains("W269N-WFGWX-YVC9B-4J6C9-T83GX"));
    assert!(!text.contains("correct horse"));
    // ... and the helper's guest program, which SetupComplete.cmd installs for the account.
    let files = crate::iso9660::tests::read_root(&media, 16);
    let get = |n: &str| {
        files
            .iter()
            .find(|f| f.0 == format!("{n};1").into_bytes())
            .map(|f| f.1.clone())
            .unwrap()
    };
    assert_eq!(get("AGTGUEST.EXE"), GUEST_EXE);
    assert_eq!(
        get("AGTSETUP.CMD"),
        unattend::setup_complete("agent", "correct horse")
            .unwrap()
            .as_bytes()
            .to_vec()
    );
    assert_eq!(fake.input(&scripts::BOOT_KEYS)["seconds"], BOOT_KEY_SECONDS);
    // No script ever got the password.
    for (_, input) in fake.calls.lock().unwrap().iter() {
        assert!(!input.to_string().contains("correct horse"));
    }

    // Setup runs: progress from the disk's size, then the guest's signal.
    fake.answer(
        &scripts::VM_STATE,
        Ok(json!({"exists": true, "state": "Running", "vhdBytes": 7 * GB, "setupDone": false})),
    );
    fake.advance(10);
    h.tick();
    assert_eq!(
        h.status().progress,
        Some((7 * GB, INSTALLED_ESTIMATE_BYTES))
    );
    fake.answers.lock().unwrap().remove(scripts::VM_STATE.name);
    fake.answer(
        &scripts::VM_STATE,
        Ok(json!({"exists": true, "state": "Running", "vhdBytes": 13 * GB, "setupDone": true})),
    );
    // Setup said done, but nobody is signed in yet: not installed, no network.
    h.tick();
    assert_eq!(h.stored().stage, Stage::Installing);
    assert!(!fake.names().contains(&scripts::CONNECT_NETWORK.name));
    *fake.guest.lock().unwrap() = Some(FakeGuest::with_exe(GUEST_EXE));
    h.tick();
    let st = h.stored();
    assert_eq!(st.stage, Stage::Ready);
    assert!(fake.names().contains(&scripts::CONNECT_NETWORK.name));
    assert!(fake.names().contains(&scripts::EJECT.name));
    assert!(
        fake.files.lock().unwrap().is_empty(),
        "both ISOs are deleted"
    );

    // Start and stop work on the stored id only.
    assert_eq!(
        h.accept(Request::Start {}, &open_ok(true)).0,
        Response::Done
    );
    assert_eq!(
        fake.input(&scripts::START),
        json!({"id": "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"})
    );
    assert_eq!(h.accept(Request::Stop {}, &open_ok(true)).0, Response::Done);
    // No new import or install once a VM exists.
    let (resp, _) = h.accept(
        Request::ImportIso {
            drive: "D".into(),
            iso_path: r"D:\x.iso".into(),
        },
        &open_ok(true),
    );
    assert_eq!(resp, refused(Refusal::WrongStage));
    assert_eq!(
        h.accept(Request::Install(install_req()), &open_ok(true)).0,
        refused(Refusal::WrongStage)
    );
}

#[test]
fn arguments_are_checked_before_anything_runs() {
    let fake = Fake::default();
    let h = Helper::load(&fake, None);
    let opened = std::cell::Cell::new(false);
    let open = |_: &str| -> Result<(Box<dyn Read + Send>, u64), String> {
        opened.set(true);
        Err("x".into())
    };
    for (drive, path, name) in [
        ("DD", r"D:\x.iso", "drive"),
        ("D", r"\\srv\share\x.iso", "isoPath"),
        ("D", r"D:\x.iso:ads", "isoPath"),
    ] {
        let (resp, job) = h.accept(
            Request::ImportIso {
                drive: drive.into(),
                iso_path: path.into(),
            },
            &open,
        );
        assert_eq!(resp, bad(name));
        assert!(job.is_none());
    }
    assert!(!opened.get());
    // Too small for a Windows ISO.
    let (resp, _) = h.accept(
        Request::ImportIso {
            drive: "D".into(),
            iso_path: r"D:\x.iso".into(),
        },
        &open_ok(true),
    );
    assert_eq!(resp, bad("isoSize"));
    // Nothing to start, stop or install yet.
    assert_eq!(
        h.accept(Request::Start {}, &open).0,
        refused(Refusal::WrongStage)
    );
    assert_eq!(
        h.accept(Request::Stop {}, &open).0,
        refused(Refusal::WrongStage)
    );
    assert_eq!(
        h.accept(Request::Install(install_req()), &open).0,
        refused(Refusal::WrongStage)
    );
    assert!(fake.calls.lock().unwrap().is_empty());
}

#[test]
fn not_an_iso_or_unsigned_stops_with_a_problem() {
    let fake = Fake::default();
    let h = Helper::load(&fake, None);
    fake.answer(&scripts::PREPARE_ROOT, Ok(json!({"free": 100 * GB})));
    h.lock().stored.drive = Some('D');
    h.lock().busy = true;
    h.run(Job::Import {
        source: Box::new(FakeIso {
            at: 0,
            len: SMALL,
            magic: false,
        }),
        len: SMALL,
    });
    let st = h.stored();
    assert_eq!(st.problem.as_ref().unwrap().at, Stage::Importing);
    assert!(fake.files.lock().unwrap().is_empty(), "the copy is deleted");

    let mut unsigned = editions_answer();
    unsigned["signatures"][1]["ok"] = json!(false);
    fake.answer(&scripts::ISO_INFO, Ok(unsigned));
    h.lock().busy = true;
    h.run(Job::Verify);
    let st = h.stored();
    assert_eq!(st.problem.as_ref().unwrap().at, Stage::Verifying);
    assert!(st.editions.is_empty());
    // A failed or killed read dismounts the ISO.
    fake.answer(&scripts::ISO_INFO, Err("time limit".into()));
    let _ = fake
        .answers
        .lock()
        .unwrap()
        .get_mut(scripts::ISO_INFO.name)
        .unwrap()
        .remove(0);
    h.lock().busy = true;
    h.run(Job::Verify);
    assert_eq!(fake.names().last(), Some(&scripts::DISMOUNT.name));
    fake.answers.lock().unwrap().remove(scripts::ISO_INFO.name);
    // A new import is allowed after a failed one.
    import(&h, &fake);
}

#[test]
fn not_enough_space_stops_the_import() {
    let fake = Fake::default();
    let h = Helper::load(&fake, None);
    fake.answer(&scripts::PREPARE_ROOT, Ok(json!({"free": GB})));
    h.lock().stored.drive = Some('D');
    h.lock().busy = true;
    h.run(Job::Import {
        source: Box::new(FakeIso {
            at: 0,
            len: SMALL,
            magic: true,
        }),
        len: 6 * GB,
    });
    let p = h.stored().problem.unwrap();
    assert_eq!(p.at, Stage::Importing);
    assert!(p.detail.contains("free space"));
}

#[test]
fn failed_create_removes_the_media_and_may_be_tried_again() {
    let fake = Fake::default();
    let h = Helper::load(&fake, None);
    import(&h, &fake);
    fake.answer(&scripts::CREATE_VM, Err("Hyper-V said no".into()));
    let (_, job) = h.accept(Request::Install(install_req()), &open_ok(true));
    h.run(job.unwrap());
    let st = h.stored();
    assert_eq!(st.problem.as_ref().unwrap().at, Stage::Creating);
    assert_eq!(st.vm_id, None);
    assert!(
        !fake
            .files
            .lock()
            .unwrap()
            .contains_key(r"D:\AGETTALK-VM\answer.iso")
    );
    // Install again (with a new password) is allowed.
    fake.answers.lock().unwrap().remove(scripts::CREATE_VM.name);
    fake.answer(
        &scripts::CREATE_VM,
        Ok(json!({"id": "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"})),
    );
    let (resp, job) = h.accept(Request::Install(install_req()), &open_ok(true));
    assert_eq!(resp, Response::Accepted);
    h.run(job.unwrap());
    assert_eq!(h.stored().stage, Stage::Installing);
}

#[test]
fn bad_install_arguments_name_the_field() {
    let fake = Fake::default();
    let h = Helper::load(&fake, None);
    import(&h, &fake);
    let mut r = install_req();
    r.edition_index = 7; // ARM64 edition, filtered out.
    assert_eq!(
        h.accept(Request::Install(r), &open_ok(true)).0,
        bad("editionIndex")
    );
    let mut r = install_req();
    r.account = "Administrator".into();
    assert_eq!(
        h.accept(Request::Install(r), &open_ok(true)).0,
        bad("account")
    );
    let mut r = install_req();
    r.ram_mb = 1024;
    assert_eq!(
        h.accept(Request::Install(r), &open_ok(true)).0,
        bad("ramMb")
    );
    // Another ISO than the one on the form.
    let mut r = install_req();
    r.iso_sha256 = "00".repeat(32);
    assert_eq!(
        h.accept(Request::Install(r), &open_ok(true)).0,
        bad("isoSha256")
    );
}

#[test]
fn busy_refuses_other_jobs() {
    let fake = Fake::default();
    let h = Helper::load(&fake, None);
    fake.answer(&scripts::PREPARE_ROOT, Ok(json!({"free": 100 * GB})));
    let big = |_: &str| -> Result<(Box<dyn Read + Send>, u64), String> {
        Ok((
            Box::new(FakeIso {
                at: 0,
                len: SMALL,
                magic: true,
            }),
            6 * GB,
        ))
    };
    let req = Request::ImportIso {
        drive: "D".into(),
        iso_path: r"D:\x.iso".into(),
    };
    let (resp, job) = h.accept(req.clone(), &big);
    assert_eq!(resp, Response::Accepted);
    assert_eq!(h.accept(req, &big).0, refused(Refusal::Busy));
    assert_eq!(h.accept(Request::Retry {}, &big).0, refused(Refusal::Busy));
    drop(job);
}

#[test]
fn restart_marks_cut_jobs_and_keeps_watching_the_install() {
    let fake = Fake::default();
    let cut = Stored {
        stage: Stage::Importing,
        drive: Some('D'),
        ..Stored::default()
    };
    let h = Helper::load(&fake, Some(cut));
    let p = h.stored().problem.unwrap();
    assert_eq!((p.at, p.kind), (Stage::Importing, ProblemKind::Interrupted));

    let installing = Stored {
        stage: Stage::Installing,
        drive: Some('D'),
        vm_id: Some("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0".into()),
        ..Stored::default()
    };
    let fake = Fake::default();
    let h = Helper::load(&fake, Some(installing));
    assert!(h.stored().problem.is_none());
    fake.answer(
        &scripts::VM_STATE,
        Ok(json!({"exists": true, "state": "Off", "vhdBytes": GB, "setupDone": false})),
    );
    h.tick();
    let p = h.stored().problem.unwrap();
    assert_eq!(p.kind, ProblemKind::VmOff);
    // Retry turns it on without key presses (setup goes on from the disk).
    assert_eq!(
        h.accept(Request::Retry {}, &open_ok(true)).0,
        Response::Done
    );
    assert!(fake.names().contains(&scripts::START.name));
    assert!(!fake.names().contains(&scripts::BOOT_KEYS.name));
    assert!(h.stored().problem.is_none());
}

#[test]
fn a_stale_read_does_not_mark_a_newer_job() {
    let fake = Fake::default();
    let h = Helper::load(
        &fake,
        Some(Stored {
            stage: Stage::Installing,
            drive: Some('D'),
            vm_id: Some("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0".into()),
            ..Stored::default()
        }),
    );
    // A command took the helper while the VM was being read.
    h.lock().busy = true;
    h.watch_problem(fail(Stage::Installing, "the VM is gone"));
    assert!(h.stored().problem.is_none());
    assert!(h.lock().busy);
    // Or the stage moved on.
    h.lock().busy = false;
    h.lock().stored.stage = Stage::Ready;
    h.watch_problem(fail(Stage::Installing, "the VM is gone"));
    assert!(h.stored().problem.is_none());
}

#[test]
fn too_long_is_shown_but_the_install_may_still_end() {
    let fake = Fake::default();
    let st = Stored {
        stage: Stage::Installing,
        drive: Some('D'),
        vm_id: Some("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0".into()),
        ..Stored::default()
    };
    let h = Helper::load(&fake, Some(st));
    fake.answer(
        &scripts::VM_STATE,
        Ok(json!({"exists": true, "state": "Running", "vhdBytes": GB, "setupDone": false})),
    );
    fake.advance(Stage::Installing.time_limit().unwrap() + 1);
    h.tick();
    assert_eq!(h.stored().problem.unwrap().kind, ProblemKind::TooLong);
    fake.answers.lock().unwrap().remove(scripts::VM_STATE.name);
    fake.answer(
        &scripts::VM_STATE,
        Ok(json!({"exists": true, "state": "Running", "vhdBytes": GB, "setupDone": true})),
    );
    *fake.guest.lock().unwrap() = Some(FakeGuest::with_exe(GUEST_EXE));
    h.tick();
    assert_eq!(h.stored().stage, Stage::Ready);
}

/// The tick's end of the install failing (the media could not be ejected): recorded on the
/// install, with `busy` cleared in the same step, so no later command gets it.
#[test]
fn a_failed_finish_in_the_tick_is_a_watched_problem() {
    let fake = Fake::default();
    let st = Stored {
        stage: Stage::Installing,
        drive: Some('D'),
        vm_id: Some("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0".into()),
        ..Stored::default()
    };
    let h = Helper::load(&fake, Some(st));
    fake.answer(
        &scripts::VM_STATE,
        Ok(json!({"exists": true, "state": "Running", "vhdBytes": GB, "setupDone": true})),
    );
    fake.answer(&scripts::EJECT, Err("eject failed".into()));
    *fake.guest.lock().unwrap() = Some(FakeGuest::with_exe(GUEST_EXE));
    h.tick();
    let p = h.stored().problem.unwrap();
    assert_eq!((p.at, p.kind), (Stage::Installing, ProblemKind::Failed));
    assert!(p.detail.contains("eject failed"));
    assert!(!h.lock().busy);
    assert_eq!(h.stored().stage, Stage::Installing);
    // Screen and input requests are the desktop session's, never a job; no desktop before Ready.
    assert_eq!(h.desktop_vm(), Err(Refusal::WrongStage));
    assert_eq!(
        h.accept(
            Request::Screen {
                max_width: 100,
                max_bytes: 100_000
            },
            &open_ok(true)
        )
        .0,
        refused(Refusal::BadRequest)
    );
}

#[test]
fn owner_may_confirm_an_install_without_the_signal() {
    let fake = Fake::default();
    let st = Stored {
        stage: Stage::Installing,
        drive: Some('D'),
        vm_id: Some("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0".into()),
        ..Stored::default()
    };
    let h = Helper::load(&fake, Some(st));
    assert_eq!(
        h.accept(Request::ConfirmInstalled {}, &open_ok(true)).0,
        Response::Done
    );
    assert_eq!(h.stored().stage, Stage::Ready);
    assert_eq!(
        h.desktop_vm().as_deref(),
        Ok("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0")
    );
    assert_eq!(
        h.accept(Request::ConfirmInstalled {}, &open_ok(true)).0,
        refused(Refusal::WrongStage)
    );
}

#[test]
fn a_create_cut_after_the_vm_was_made_keeps_its_id() {
    let fake = Fake::default();
    let h = Helper::load(&fake, None);
    import(&h, &fake);
    fake.answer(&scripts::CREATE_VM, Err("did not finish in time".into()));
    fake.answer(
        &scripts::FIND_VM,
        Ok(json!({"id": "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"})),
    );
    let (_, job) = h.accept(Request::Install(install_req()), &open_ok(true));
    h.run(job.unwrap());
    let st = h.stored();
    assert_eq!(st.problem.as_ref().unwrap().at, Stage::Creating);
    // Recorded, so that "VM 삭제" finds it and no second VM is made.
    assert_eq!(
        st.vm_id.as_deref(),
        Some("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0")
    );
    assert_eq!(
        h.accept(Request::Install(install_req()), &open_ok(true)).0,
        refused(Refusal::WrongStage)
    );
}

#[test]
fn start_and_stop_hold_the_helper_busy_while_they_run() {
    let fake = Fake::default();
    let h = Helper::load(&fake, None);
    {
        let mut core = h.lock();
        core.stored.stage = Stage::Ready;
        core.stored.vm_id = Some("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0".into());
    }
    fake.answer(&scripts::START, Err("Hyper-V said no".into()));
    assert!(matches!(
        h.accept(Request::Start {}, &open_ok(true)).0,
        Response::Refused {
            reason: Refusal::Failed(_)
        }
    ));
    assert!(!h.status().busy, "busy is cleared after a failure too");
    h.lock().busy = true;
    assert_eq!(
        h.accept(Request::Stop {}, &open_ok(true)).0,
        refused(Refusal::Busy)
    );
}

fn ready(fake: &Fake) -> Helper<&Fake> {
    fake.answer(&scripts::PREPARE_ROOT, Ok(json!({"free": 100 * GB})));
    Helper::load(
        fake,
        Some(Stored {
            stage: Stage::Ready,
            drive: Some('D'),
            vm_id: Some(VM_ID.into()),
            ..Stored::default()
        }),
    )
}

const TOOLS: &str = r"D:\AGETTALK-VM\tools.iso";

#[test]
fn the_tools_disc_goes_in_and_comes_out_once_the_guest_answers() {
    let fake = Fake::default();
    let h = ready(&fake);
    assert_eq!(
        h.status().guest_sha256,
        crate::guest_tools::sha256_hex(GUEST_EXE)
    );
    assert_eq!(
        h.accept(Request::AttachGuestTools {}, &open_ok(true)).0,
        Response::Done
    );
    assert!(!h.status().busy);
    assert!(h.status().tools_attached);
    assert!(h.stored().tools_attached);
    // An earlier disc is taken out first; the folder is checked before the write.
    let names = fake.names();
    let pos = |n: &str| names.iter().position(|x| *x == n).unwrap();
    assert!(pos(scripts::EJECT_TOOLS.name) < pos(scripts::PREPARE_ROOT.name));
    assert!(pos(scripts::PREPARE_ROOT.name) < pos(scripts::ATTACH_TOOLS.name));
    let want = json!({"id": VM_ID, "iso": TOOLS});
    assert_eq!(fake.input(&scripts::ATTACH_TOOLS), want);
    assert_eq!(fake.input(&scripts::EJECT_TOOLS), want);
    let disc = fake.files.lock().unwrap()[TOOLS].clone();
    assert_eq!(disc, crate::guest_tools::tools_iso(GUEST_EXE).unwrap());

    // No guest program yet: the disc stays.
    fake.calls.lock().unwrap().clear();
    h.tick();
    assert!(h.stored().tools_attached);
    assert!(!fake.names().contains(&scripts::EJECT_TOOLS.name));
    // A guest that answers something else than a valid hello: still stays.
    let guest = FakeGuest::with_exe(b"MZ old");
    guest.lock().unwrap().hello_text = Some(r#"{"result":"done"}"#.into());
    *fake.guest.lock().unwrap() = Some(guest.clone());
    h.tick();
    assert!(h.stored().tools_attached);
    // It answers: the disc is taken out and deleted (even an older version: updates are
    // GuestUpdate's).
    guest.lock().unwrap().hello_text = None;
    h.tick();
    assert!(!h.stored().tools_attached);
    assert_eq!(fake.input(&scripts::EJECT_TOOLS), want);
    assert!(!fake.files.lock().unwrap().contains_key(TOOLS));
    assert!(!h.status().busy);
    // Nothing more to do at the next tick.
    fake.calls.lock().unwrap().clear();
    guest.lock().unwrap().ops.clear();
    h.tick();
    assert!(guest.lock().unwrap().ops.is_empty());
}

#[test]
fn the_tools_disc_needs_an_installed_vm_and_the_program() {
    // Not installed yet.
    let fake = Fake::default();
    let h = Helper::load(&fake, None);
    assert_eq!(
        h.accept(Request::AttachGuestTools {}, &open_ok(true)).0,
        refused(Refusal::WrongStage)
    );
    // Busy.
    let fake = Fake::default();
    let h = ready(&fake);
    h.lock().busy = true;
    assert_eq!(
        h.accept(Request::AttachGuestTools {}, &open_ok(true)).0,
        refused(Refusal::Busy)
    );
    // The attach fails: the file is deleted and nothing is marked.
    let fake = Fake::default();
    fake.answer(&scripts::ATTACH_TOOLS, Err("no drive".into()));
    let h = ready(&fake);
    assert!(matches!(
        h.accept(Request::AttachGuestTools {}, &open_ok(true)).0,
        Response::Refused {
            reason: Refusal::Failed(_)
        }
    ));
    assert!(!h.stored().tools_attached);
    assert!(!fake.files.lock().unwrap().contains_key(TOOLS));
    assert!(!h.status().busy);
    // No guest program next to the helper.
    let fake = Fake {
        no_guest_exe: true,
        ..Fake::default()
    };
    let h = ready(&fake);
    assert!(matches!(
        h.accept(Request::AttachGuestTools {}, &open_ok(true)).0,
        Response::Refused {
            reason: Refusal::Failed(_)
        }
    ));
    assert!(fake.files.lock().unwrap().is_empty());
}

#[test]
fn guest_update_pushes_the_helpers_copy() {
    let fake = Fake::default();
    let h = ready(&fake);
    // No guest program reachable.
    assert_eq!(
        h.accept(Request::GuestUpdate {}, &open_ok(true)).0,
        refused(Refusal::Guest(crate::proto::GuestFault::Unreachable))
    );
    let guest = FakeGuest::with_exe(b"MZ old");
    *fake.guest.lock().unwrap() = Some(guest.clone());
    assert_eq!(
        h.accept(Request::GuestUpdate {}, &open_ok(true)).0,
        Response::Done
    );
    assert_eq!(guest.lock().unwrap().exe, GUEST_EXE);
    assert_eq!(
        guest.lock().unwrap().ops,
        ["hello", "stage.write", "stage.apply"]
    );
    // Current already: nothing is sent but the hello.
    guest.lock().unwrap().ops.clear();
    assert_eq!(
        h.accept(Request::GuestUpdate {}, &open_ok(true)).0,
        Response::Done
    );
    assert_eq!(guest.lock().unwrap().ops, ["hello"]);
    // One at a time; never a busy helper.
    assert!(!h.status().busy);
    h.lock().updating = true;
    assert_eq!(
        h.accept(Request::GuestUpdate {}, &open_ok(true)).0,
        refused(Refusal::Busy)
    );
    h.lock().updating = false;
    // Only for the installed VM.
    let fake = Fake::default();
    let h = Helper::load(&fake, None);
    assert_eq!(
        h.accept(Request::GuestUpdate {}, &open_ok(true)).0,
        refused(Refusal::WrongStage)
    );
}

#[test]
fn an_install_without_the_guest_program_stops_before_the_media() {
    let fake = Fake {
        no_guest_exe: true,
        ..Fake::default()
    };
    let h = Helper::load(&fake, None);
    import(&h, &fake);
    let (resp, job) = h.accept(Request::Install(install_req()), &open_ok(true));
    assert_eq!(resp, Response::Accepted);
    h.run(job.unwrap());
    let st = h.stored();
    let p = st.problem.unwrap();
    assert_eq!((p.at, p.kind), (Stage::Building, ProblemKind::Failed));
    assert!(
        p.detail.contains("install the helper again"),
        "{}",
        p.detail
    );
    assert!(
        !fake
            .files
            .lock()
            .unwrap()
            .contains_key(r"D:\AGETTALK-VM\answer.iso")
    );
    assert!(!fake.names().contains(&scripts::CREATE_VM.name));
}
