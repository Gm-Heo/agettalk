use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::fake::{Conn, FakeGuest};
use super::*;
use crate::guest_relay;

const VM: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";

/// A program a little over two chunks long, starting like one.
fn program(seed: u8) -> Vec<u8> {
    let mut v = b"MZ".to_vec();
    v.extend((0..2 * MAX_CHUNK + 1000).map(|i| (i as u8).wrapping_mul(seed)));
    v
}

fn through_relay(guest: &Arc<Mutex<FakeGuest>>) -> impl FnMut(&str) -> Response {
    let conn = Conn(guest.clone());
    move |body| guest_relay::relay(&conn, VM, body)
}

fn later() -> Instant {
    Instant::now() + Duration::from_secs(60)
}

#[test]
fn update_stages_in_chunks_then_applies_and_is_idempotent() {
    let new = program(7);
    let guest = FakeGuest::with_exe(&program(3));
    let mut call = through_relay(&guest);
    assert_eq!(push_update(&mut call, &new, later()), Ok(Updated::Applied));
    {
        let g = guest.lock().unwrap();
        assert_eq!(g.exe, new);
        assert_eq!(
            g.ops,
            [
                "hello",
                "stage.write",
                "stage.write",
                "stage.write",
                "stage.apply"
            ]
        );
    }
    // Already that version: only `hello`.
    guest.lock().unwrap().ops.clear();
    assert_eq!(
        push_update(&mut call, &new, later()),
        Ok(Updated::AlreadyCurrent)
    );
    assert_eq!(guest.lock().unwrap().ops, ["hello"]);
}

#[test]
fn update_stops_at_the_first_problem() {
    let new = program(7);
    let old = program(3);
    // No guest program (VM off, not installed).
    let guest = FakeGuest::with_exe(&old);
    guest.lock().unwrap().unreachable = true;
    assert_eq!(
        push_update(&mut through_relay(&guest), &new, later()),
        Err(Refusal::Guest(GuestFault::Unreachable))
    );
    // The guest refuses a step: its code only, nothing applied.
    for op in ["stage.write", "stage.apply"] {
        let guest = FakeGuest::with_exe(&old);
        guest.lock().unwrap().fail_op = Some(op);
        assert_eq!(
            push_update(&mut through_relay(&guest), &new, later()),
            Err(Refusal::Failed("the guest program refused (Denied)".into())),
            "{op}"
        );
        assert_eq!(guest.lock().unwrap().exe, old);
        assert_eq!(guest.lock().unwrap().ops.last().unwrap(), op);
    }
    // Jobs still run in the guest: `busy`, nothing applied (the Bridge tries again later).
    let guest = FakeGuest::with_exe(&old);
    guest.lock().unwrap().jobs_running = true;
    assert_eq!(
        push_update(&mut through_relay(&guest), &new, later()),
        Err(Refusal::Busy)
    );
    assert_eq!(guest.lock().unwrap().exe, old);
    // A size that does not add up stops before the apply.
    let guest = FakeGuest::with_exe(&old);
    guest.lock().unwrap().wrong_size = true;
    assert!(matches!(
        push_update(&mut through_relay(&guest), &new, later()),
        Err(Refusal::Failed(_))
    ));
    assert_eq!(guest.lock().unwrap().ops, ["hello", "stage.write"]);
    // An answer outside the protocol (unknown field, bad hash) is a bad answer, never used.
    for bad in [
        r#"{"result":"hello","version":1,"exeSha256":"zz","elevated":true,"secureDesktop":false}"#,
        r#"{"result":"hello","version":1,"exeSha256":"00","elevated":true,"secureDesktop":false,"x":1}"#,
        r#"{"result":"done"}"#,
        "not json",
    ] {
        let guest = FakeGuest::with_exe(&old);
        guest.lock().unwrap().hello_text = Some(bad.into());
        assert_eq!(
            push_update(&mut through_relay(&guest), &new, later()),
            Err(Refusal::Guest(GuestFault::BadAnswer)),
            "{bad}"
        );
        assert_eq!(guest.lock().unwrap().ops, ["hello"], "{bad}");
    }
    // Past the deadline nothing more is sent.
    let guest = FakeGuest::with_exe(&old);
    assert_eq!(
        push_update(&mut through_relay(&guest), &new, Instant::now()),
        Err(Refusal::Guest(GuestFault::Timeout))
    );
    assert!(guest.lock().unwrap().ops.is_empty());
    // No program, or one too large for the helper.
    assert!(push_update(&mut through_relay(&guest), &[], later()).is_err());
    assert!(
        push_update(
            &mut through_relay(&guest),
            &vec![0u8; MAX_GUEST_EXE + 1],
            later()
        )
        .is_err()
    );
    assert!(guest.lock().unwrap().ops.is_empty());
}

#[test]
fn hello_is_read_through_the_checked_decoder() {
    let exe = program(5);
    let guest = FakeGuest::with_exe(&exe);
    let mut call = through_relay(&guest);
    let h = read_hello(call(&hello_body())).unwrap();
    assert_eq!(h.exe_sha256, sha256_hex(&exe));
    assert_eq!(hello_body(), r#"{"op":"hello"}"#);
    assert_eq!(
        read_hello(Response::Refused {
            reason: Refusal::WrongStage
        }),
        Err(Refusal::WrongStage)
    );
    assert_eq!(
        read_hello(Response::Guest {
            body: r#"{"result":"typed","chars":1}"#.into()
        }),
        Err(Refusal::Guest(GuestFault::BadAnswer))
    );
    assert_eq!(
        read_hello(Response::Done),
        Err(Refusal::Guest(GuestFault::BadAnswer))
    );
}

#[test]
fn install_script_runs_elevated_and_makes_the_task() {
    let cmd = install_cmd();
    assert!(cmd.is_ascii(), "cmd reads the file in the OEM code page");
    assert!(cmd.ends_with("\r\n"));
    assert!(!cmd.replace("\r\n", "").contains('\n'));
    // cmd's line limit.
    assert!(cmd.lines().all(|l| l.len() < 8000));
    // Elevates itself first, through the system's programs.
    let elevate = cmd.find("-Verb RunAs").unwrap();
    let block = cmd.find("\r\n(\r\n").unwrap();
    assert!(elevate < block);
    assert!(cmd.contains(r#""%SystemRoot%\System32\fltmc.exe" >nul 2>&1"#));
    // The work is one block that ends the script itself (the disc may be gone after it).
    let work = &cmd[block..];
    assert!(work.trim_end().ends_with("exit /b 0\r\n)"));
    assert!(!work.contains("goto"));
    for want in [
        "ConsentPromptBehaviorAdmin /t REG_DWORD /d 0",
        "PromptOnSecureDesktop /t REG_DWORD /d 0",
        r#"copy /y "%AGT_SRC%" "%ProgramFiles%\agettalk-guest\agettalk-vm-guest.exe""#,
        "-AtLogOn -User $env:AGT_USER",
        "-UserId $env:AGT_USER -LogonType Interactive -RunLevel Highest",
        "-ExecutionTimeLimit ([TimeSpan]::Zero)",
        &format!("Register-ScheduledTask -TaskName {TASK_NAME} "),
        &format!("schtasks /Run /TN {TASK_NAME}"),
        &format!("schtasks /End /TN {TASK_NAME}"),
    ] {
        assert!(work.contains(want), "{want}");
    }
    // UAC itself stays on (Store apps need it).
    assert!(!cmd.contains("EnableLUA"));
    assert!(cmd.contains(r#"set "AGT_SRC=%~dp0AGTGUEST.EXE""#));
    // The folder and file names agree with the protocol's.
    assert!(cmd.contains(&format!(r"\{GUEST_DIR}\{}", crate::proto::GUEST_EXE)));
    // The PowerShell line has exactly its two outer quotes (no quote of the data inside).
    let ps = INSTALL_LINES
        .iter()
        .find(|l| l.contains("Register-ScheduledTask"))
        .unwrap();
    let command = ps.split("-Command ").nth(1).unwrap();
    assert_eq!(command.matches('"').count(), 2);
    assert!(!command.contains('%'));
}

#[test]
fn tools_disc_holds_the_program_and_the_script() {
    let exe = program(9);
    let img = tools_iso(&exe).unwrap();
    for sector in [16, 17] {
        let files = crate::iso9660::tests::read_root(&img, sector);
        assert_eq!(files.len(), 2);
        let get = |n: &str| {
            files
                .iter()
                .find(|(name, _)| {
                    name.as_slice() == format!("{n};1").as_bytes()
                        || *name
                            == n.encode_utf16()
                                .flat_map(u16::to_be_bytes)
                                .collect::<Vec<_>>()
                })
                .map(|f| f.1.clone())
                .unwrap()
        };
        assert_eq!(get(GUEST_FILE), exe);
        assert_eq!(get(INSTALL_FILE), install_cmd().into_bytes());
    }
    assert_eq!(&img[16 * 2048 + 40..16 * 2048 + 49], TOOLS_LABEL.as_bytes());
    assert_eq!(
        tools_iso(&vec![0u8; MAX_GUEST_EXE + 1]),
        Err(IsoError::TooLarge)
    );
}
