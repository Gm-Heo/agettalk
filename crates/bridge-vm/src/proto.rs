//! The helper's pipe protocol: one request and one answer per connection, each a frame of a
//! little-endian `u32` length and that many bytes of JSON. The command set is closed: there is
//! no command that takes a script, a program, a VM name or a disk path. The helper works only on
//! the one VM that it made itself ([`VM_NAME`], and the id that it stored when it made it).

use std::io::{Read, Write};

use serde::{Deserialize, Serialize};

use crate::secret::Secret;

/// The pipe. Its descriptor allows only `SYSTEM` and the user who installed the helper.
pub const PIPE_NAME: &str = r"\\.\pipe\agettalk-vm-helper";
/// The Windows service.
pub const SERVICE_NAME: &str = "AgettalkVmHelper";
/// The helper program, next to the GUI in the per-user install (source of the elevated copy) and
/// in `%ProgramFiles%\agettalk-vm-helper` (the only copy that ever runs).
pub const HELPER_EXE: &str = "agettalk-vm-helper.exe";
/// The helper's folder under `%ProgramFiles%`.
pub const HELPER_DIR: &str = "agettalk-vm-helper";
/// The one VM that the helper makes and works on.
pub const VM_NAME: &str = "agettalk-desktop";
/// The VM's folder at the root of the chosen drive (admin-only, made by the helper).
pub const VM_ROOT_DIR: &str = "AGETTALK-VM";
/// Bumped when a request or an answer changes shape.
pub const PROTOCOL_VERSION: u32 = 2;
/// Largest request frame, and largest answer but a screen.
pub const MAX_FRAME: usize = 64 * 1024;
/// Largest answer frame (a [`Response::Screen`] carries a JPEG in Base64).
pub const MAX_RESPONSE_FRAME: usize = 2 * 1024 * 1024;
/// The largest JPEG a screen answer may carry.
pub const MAX_SCREEN_JPEG: u32 = 1024 * 1024;

/// One request. Unknown fields and unknown commands are refused.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "camelCase", deny_unknown_fields)]
pub enum Request {
    /// The helper's stage, the VM's state and the editions found on the ISO.
    Status {},
    /// Copy the owner's ISO into the VM folder on `drive` and read its editions. The helper opens
    /// the file **as the client** (impersonation): it can only read what the caller can.
    ImportIso { drive: String, iso_path: String },
    /// Make the VM and install Windows unattended.
    Install(InstallRequest),
    /// Turn the VM on (only when installed).
    Start {},
    /// Shut the VM down through the guest (no power cut).
    Stop {},
    /// Go on with a stage that stopped (time limit, a restart of the helper) where that is safe.
    Retry {},
    /// The install finished but its signal did not come: eject the media and mark it installed.
    ConfirmInstalled {},
    /// A JPEG of the VM's screen (only when installed and running), at most `maxWidth` pixels
    /// wide and `maxBytes` long (the quality goes down, then the size). Since protocol 2.
    #[serde(rename_all = "camelCase")]
    Screen { max_width: u32, max_bytes: u32 },
    /// One input to the VM's screen (synthetic mouse and keyboard). Since protocol 2.
    Input(DesktopInput),
}

/// A mouse button of the VM's synthetic mouse.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum MouseButton {
    Left,
    Right,
    Middle,
}

/// One input. Points are the guest screen's pixels (checked against its size). The set is
/// closed: no program, no file, no other VM.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum DesktopInput {
    Move {
        x: u32,
        y: u32,
    },
    /// `count` 1 (click) or 2 (double click).
    Click {
        x: u32,
        y: u32,
        button: MouseButton,
        count: u8,
    },
    /// Left button down at (x, y), moved to (toX, toY), up.
    #[serde(rename_all = "camelCase")]
    Drag {
        x: u32,
        y: u32,
        to_x: u32,
        to_y: u32,
    },
    /// Wheel notches at (x, y); positive scrolls down.
    Scroll {
        x: u32,
        y: u32,
        notches: i32,
    },
    /// A key with modifiers held (Windows virtual-key codes from [`crate::desktop::KEYS`] and
    /// [`crate::desktop::MODIFIERS`] only).
    Keys {
        modifiers: Vec<u8>,
        key: u8,
    },
    /// Text typed through the synthetic keyboard: printable ASCII, `\n` and `\t` only (the
    /// keyboard's `TypeText` is ASCII only; anything else is refused, never typed wrongly).
    Text {
        text: String,
    },
}

/// The answer to [`Request::Screen`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Screen {
    /// The JPEG's size.
    pub w: u32,
    pub h: u32,
    /// The guest screen's size (input points are in these pixels).
    pub guest_w: u32,
    pub guest_h: u32,
    /// Standard Base64 of the JPEG.
    pub jpeg: String,
}

/// What the owner chose for the install. The password and the key are wiped when dropped and are
/// never stored by the helper outside the answer media.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstallRequest {
    pub edition_index: u32,
    pub ram_mb: u32,
    pub disk_gb: u32,
    pub account: String,
    pub password: Secret,
    pub product_key: Option<Secret>,
    /// The SHA-256 of the imported ISO that the owner saw on the form: the install is refused
    /// if the helper's copy is another one.
    pub iso_sha256: String,
}

/// The answer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "result", rename_all = "camelCase")]
pub enum Response {
    Status(Box<Status>),
    /// The VM's screen ([`Request::Screen`]).
    Screen(Box<Screen>),
    /// A long job started; follow it with [`Request::Status`].
    Accepted,
    /// Done at once (start, stop, confirm).
    Done,
    Refused {
        reason: Refusal,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", content = "detail", rename_all = "camelCase")]
pub enum Refusal {
    /// Another job runs.
    Busy,
    /// Not possible in this stage.
    WrongStage,
    /// This argument is not valid (its name only, never its value).
    BadArgument(String),
    /// The client is not the user that installed the helper.
    NotAllowed,
    /// The request could not be read.
    BadRequest,
    /// The system call failed (a short, value-free description).
    Failed(String),
    /// The VM is not running (screen and input only).
    VmOff,
}

/// Where the setup is. The order is the order of the work.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub enum Stage {
    /// Nothing yet.
    #[default]
    Empty,
    /// Copying the ISO into the VM folder.
    Importing,
    /// Checking the boot files' signatures and reading the editions.
    Verifying,
    /// The ISO is checked; the owner picks the edition and the account.
    IsoReady,
    /// Writing the answer media.
    Building,
    /// Making the VM.
    Creating,
    /// First start, pressing a key at "Press any key to boot from CD or DVD".
    Booting,
    /// Windows setup runs in the VM.
    Installing,
    /// Windows is installed.
    Ready,
}

impl Stage {
    /// The longest a stage may take before the screen says that it looks stuck (seconds).
    pub fn time_limit(self) -> Option<u64> {
        match self {
            Stage::Importing => Some(60 * 60),
            Stage::Verifying => Some(15 * 60),
            Stage::Building => Some(5 * 60),
            Stage::Creating => Some(10 * 60),
            Stage::Booting => Some(5 * 60),
            Stage::Installing => Some(120 * 60),
            Stage::Empty | Stage::IsoReady | Stage::Ready => None,
        }
    }

    /// A stage in which a job of the helper runs.
    pub fn working(self) -> bool {
        self.time_limit().is_some()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Edition {
    pub index: u32,
    pub name: String,
    /// The image's default language, e.g. `ko-KR` (Windows setup's language).
    pub language: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ProblemKind {
    /// The stage failed; `detail` says why.
    Failed,
    /// The stage took longer than its time limit.
    TooLong,
    /// The helper or the PC restarted in the middle of the stage.
    Interrupted,
    /// The VM turned off during the install.
    VmOff,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Problem {
    pub at: Stage,
    pub kind: ProblemKind,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VmView {
    pub id: String,
    /// Hyper-V's state name (`Running`, `Off`, ...).
    pub state: String,
    pub uptime_s: u64,
    pub memory_mb: u64,
    pub vhd_bytes: u64,
}

/// The answer to [`Request::Status`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub version: u32,
    pub helper_version: String,
    pub stage: Stage,
    /// When the stage started (Unix seconds) and now, by the helper's clock.
    pub since_unix: u64,
    pub now_unix: u64,
    /// Bytes done and total (the ISO copy), or the install's estimate.
    pub progress: Option<(u64, u64)>,
    pub drive: Option<char>,
    pub editions: Vec<Edition>,
    /// Both boot files carry a valid Microsoft signature. This does **not** prove that the ISO is
    /// genuine: `install.wim`/`install.esd` themselves are not signed.
    pub signatures_ok: bool,
    /// The imported ISO: its file name (as the owner gave it), size and SHA-256 of the copy.
    pub iso_name: String,
    pub iso_bytes: u64,
    pub iso_sha256: String,
    pub vm: Option<VmView>,
    pub problem: Option<Problem>,
    /// A job runs now.
    pub busy: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("the frame is too large")]
    TooLarge,
    #[error("the frame is not valid JSON for this protocol")]
    Json,
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
}

/// Writes one frame.
pub fn write_frame(w: &mut impl Write, value: &impl Serialize) -> Result<(), FrameError> {
    write_frame_max(w, value, MAX_FRAME)
}

/// The helper's answer: up to [`MAX_RESPONSE_FRAME`].
pub fn write_response(w: &mut impl Write, value: &Response) -> Result<(), FrameError> {
    write_frame_max(w, value, MAX_RESPONSE_FRAME)
}

/// Reads the helper's answer (up to [`MAX_RESPONSE_FRAME`]).
pub fn read_response(r: &mut impl Read) -> Result<Response, FrameError> {
    read_frame_max(r, MAX_RESPONSE_FRAME)
}

fn write_frame_max(
    w: &mut impl Write,
    value: &impl Serialize,
    max: usize,
) -> Result<(), FrameError> {
    let body = zeroize::Zeroizing::new(serde_json::to_vec(value).map_err(|_| FrameError::Json)?);
    if body.len() > max {
        return Err(FrameError::TooLarge);
    }
    let len = u32::try_from(body.len()).map_err(|_| FrameError::TooLarge)?;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(&body)?;
    w.flush()?;
    Ok(())
}

/// Reads one frame. The buffer is wiped after parsing (a request may hold a password).
pub fn read_frame<T: serde::de::DeserializeOwned>(r: &mut impl Read) -> Result<T, FrameError> {
    read_frame_max(r, MAX_FRAME)
}

fn read_frame_max<T: serde::de::DeserializeOwned>(
    r: &mut impl Read,
    max: usize,
) -> Result<T, FrameError> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = usize::try_from(u32::from_le_bytes(len)).map_err(|_| FrameError::TooLarge)?;
    if len > max {
        return Err(FrameError::TooLarge);
    }
    let mut body = zeroize::Zeroizing::new(vec![0u8; len]);
    r.read_exact(&mut body)?;
    serde_json::from_slice(&body).map_err(|_| FrameError::Json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip_and_refuse_large_or_unknown() {
        let req = Request::ImportIso {
            drive: "D".into(),
            iso_path: r"D:\iso\win11.iso".into(),
        };
        let mut buf = Vec::new();
        write_frame(&mut buf, &req).unwrap();
        let back: Request = read_frame(&mut buf.as_slice()).unwrap();
        assert_eq!(back, req);
        for req in [
            Request::Status {},
            Request::Install(InstallRequest {
                edition_index: 6,
                ram_mb: 4096,
                disk_gb: 64,
                account: "agent".into(),
                password: Secret::new("pw-pw-pw-pw".into()),
                product_key: None,
                iso_sha256: "ab".repeat(32),
            }),
        ] {
            let mut buf = Vec::new();
            write_frame(&mut buf, &req).unwrap();
            assert_eq!(read_frame::<Request>(&mut buf.as_slice()).unwrap(), req);
        }
        assert_eq!(
            serde_json::to_string(&Request::Status {}).unwrap(),
            r#"{"op":"status"}"#
        );

        let mut big = (u32::try_from(MAX_FRAME).unwrap() + 1)
            .to_le_bytes()
            .to_vec();
        big.extend(vec![b' '; MAX_FRAME + 1]);
        assert!(matches!(
            read_frame::<Request>(&mut big.as_slice()),
            Err(FrameError::TooLarge)
        ));

        for bad in [
            r#"{"op":"runScript","script":"x"}"#,
            r#"{"op":"status","extra":1}"#,
            r#"{"op":"importIso","drive":"D","isoPath":"x","name":"other-vm"}"#,
        ] {
            let mut f = u32::try_from(bad.len()).unwrap().to_le_bytes().to_vec();
            f.extend(bad.as_bytes());
            assert!(read_frame::<Request>(&mut f.as_slice()).is_err(), "{bad}");
        }
    }

    #[test]
    fn desktop_requests_are_closed() {
        let ok = [
            (r#"{"op":"screen","maxWidth":1280,"maxBytes":200000}"#, true),
            (
                r#"{"op":"input","kind":"click","x":1,"y":2,"button":"left","count":1}"#,
                true,
            ),
            (
                r#"{"op":"input","kind":"keys","modifiers":[17],"key":65}"#,
                true,
            ),
            (r#"{"op":"input","kind":"text","text":"hi"}"#, true),
            (
                r#"{"op":"input","kind":"drag","x":1,"y":2,"toX":3,"toY":4}"#,
                true,
            ),
            (
                r#"{"op":"input","kind":"scroll","x":1,"y":2,"notches":-3}"#,
                true,
            ),
            // Unknown kinds and fields, other VMs, programs.
            (r#"{"op":"input","kind":"run","program":"cmd"}"#, false),
            (
                r#"{"op":"input","kind":"text","text":"x","vm":"other"}"#,
                false,
            ),
            (
                r#"{"op":"screen","maxWidth":1,"maxBytes":1,"vmName":"x"}"#,
                false,
            ),
            (
                r#"{"op":"input","kind":"click","x":1,"y":2,"button":"x","count":1}"#,
                false,
            ),
        ];
        for (text, good) in ok {
            let mut f = u32::try_from(text.len()).unwrap().to_le_bytes().to_vec();
            f.extend(text.as_bytes());
            assert_eq!(
                read_frame::<Request>(&mut f.as_slice()).is_ok(),
                good,
                "{text}"
            );
        }
        // A screen answer may be larger than a request.
        let big = Response::Screen(Box::new(Screen {
            w: 1,
            h: 1,
            guest_w: 1,
            guest_h: 1,
            jpeg: "A".repeat(MAX_FRAME * 2),
        }));
        let mut buf = Vec::new();
        assert!(write_frame(&mut buf, &big).is_err());
        write_response(&mut buf, &big).unwrap();
        assert_eq!(read_response(&mut buf.as_slice()).unwrap(), big);
    }

    #[test]
    fn install_request_debug_hides_secrets() {
        let req = InstallRequest {
            edition_index: 6,
            ram_mb: 4096,
            disk_gb: 64,
            account: "agent".into(),
            password: Secret::new("Sup3r-secret".into()),
            product_key: Some(Secret::new("AAAAA-BBBBB-CCCCC-DDDDD-EEEEE".into())),
            iso_sha256: String::new(),
        };
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("Sup3r"));
        assert!(!dbg.contains("AAAAA"));
    }
}
