//! The VM's screen and input (protocol 2): [`Request::Screen`] and [`Request::Input`], served by
//! the helper (SYSTEM) for the one VM it made, once Windows is installed.
//!
//! - Hyper-V's WMI does the work: `Msvm_VirtualSystemManagementService.
//!   GetVirtualSystemThumbnailImage` (raw RGB565) for the screen, `Msvm_SyntheticMouse` and
//!   `Msvm_Keyboard` for input. A **worker** (the system PowerShell running the fixed
//!   [`crate::scripts::DESKTOP_WORKER`]) keeps those objects between commands, so a frame does not
//!   start a process. It gets the VM's id once (the helper's stored id, never one from the
//!   caller) and then one JSON line per command on standard input; it answers with one JSON line
//!   (and, for a screen, the raw bytes after it). It ends when the helper drops it: after
//!   [`IDLE`] without use, after an error or a time-out, or when the VM changes.
//! - Every argument is checked here first ([`check_input`]): points inside the guest screen,
//!   keys from fixed lists, text printable ASCII (the keyboard's `TypeText` is ASCII only, so
//!   Korean and other text is **refused**, never typed as something else).
//! - The JPEG is made here (`bridge_browser::jpeg`), at most `maxBytes`: the quality goes down,
//!   then the size.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine;
use bridge_browser::jpeg;
use bridge_browser::mask::Rgba;
use serde_json::{Value, json};

use crate::proto::{
    DesktopInput, MAX_SCREEN_JPEG, MouseButton, Refusal, Request, Response, Screen,
};

/// A worker unused this long is ended.
pub const IDLE: Duration = Duration::from_secs(60);
/// One worker command at most (a screen of a large guest included).
pub const CALL_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest text of one input.
pub const MAX_TEXT_BYTES: usize = 1000;
/// Wheel notches of one input at most.
pub const MAX_NOTCHES: i32 = 20;
/// The smallest and largest screen width a caller may ask for.
pub const MIN_WIDTH: u32 = 160;
pub const MAX_WIDTH: u32 = 1920;
/// The smallest JPEG limit a caller may ask for.
pub const MIN_JPEG: u32 = 16 * 1024;
/// The guest screen's largest side accepted from the worker.
const MAX_GUEST_SIDE: u32 = 8192;

/// Modifier keys (Windows virtual-key codes): Shift, Ctrl, Alt, Windows.
pub const MODIFIERS: [u8; 4] = [0x10, 0x11, 0x12, 0x5B];

/// The keys an input may press (Windows virtual-key codes): Backspace, Tab, Enter, Esc, Space,
/// PageUp, PageDown, End, Home, the arrows, Insert, Delete, the Windows key, F1..F12, the
/// Korean IME's 한/영 (`VK_HANGUL`) and 한자 (`VK_HANJA`) keys, A..Z, 0..9, and the punctuation
/// keys of a US/Korean layout.
pub fn key_allowed(vk: u8) -> bool {
    matches!(vk,
        0x08 | 0x09 | 0x0D | 0x1B | 0x20 | 0x21..=0x28 | 0x2D | 0x2E | 0x5B
        | 0x70..=0x7B | 0x15 | 0x19 | b'A'..=b'Z' | b'0'..=b'9'
        | 0xBA..=0xC0 | 0xDB..=0xDE)
}

/// Text the synthetic keyboard can type: printable ASCII, `\n` and `\t`, 1..=[`MAX_TEXT_BYTES`].
pub fn text_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_TEXT_BYTES
        && s.chars().all(|c| matches!(c, ' '..='~' | '\n' | '\t'))
}

/// `Err(argument name)` when `input` is not allowed on a guest screen of `size`.
pub fn check_input(input: &DesktopInput, size: (u32, u32)) -> Result<(), &'static str> {
    let inside = |x: u32, y: u32| x < size.0 && y < size.1;
    match input {
        DesktopInput::Move { x, y } | DesktopInput::Scroll { x, y, .. } if !inside(*x, *y) => {
            Err("x")
        }
        DesktopInput::Click { x, y, count, .. } => {
            if !inside(*x, *y) {
                Err("x")
            } else if !(1..=2).contains(count) {
                Err("count")
            } else {
                Ok(())
            }
        }
        DesktopInput::Drag { x, y, to_x, to_y } => {
            if inside(*x, *y) && inside(*to_x, *to_y) {
                Ok(())
            } else {
                Err("x")
            }
        }
        DesktopInput::Scroll { notches, .. } => {
            if *notches != 0 && notches.abs() <= MAX_NOTCHES {
                Ok(())
            } else {
                Err("notches")
            }
        }
        DesktopInput::Move { .. } => Ok(()),
        DesktopInput::Keys { modifiers, key } => {
            let mut seen = [false; 4];
            for m in modifiers {
                let Some(i) = MODIFIERS.iter().position(|x| x == m) else {
                    return Err("modifiers");
                };
                if seen[i] {
                    return Err("modifiers");
                }
                seen[i] = true;
            }
            if key_allowed(*key) {
                Ok(())
            } else {
                Err("key")
            }
        }
        DesktopInput::Text { text } => {
            if text_ok(text) {
                Ok(())
            } else {
                Err("text")
            }
        }
    }
}

fn button_index(b: MouseButton) -> u32 {
    // Msvm_SyntheticMouse button indexes.
    match b {
        MouseButton::Left => 1,
        MouseButton::Right => 2,
        MouseButton::Middle => 3,
    }
}

/// The worker command for a checked input.
pub fn input_command(input: &DesktopInput) -> Value {
    match input {
        DesktopInput::Move { x, y } => json!({"op": "move", "x": x, "y": y}),
        DesktopInput::Click {
            x,
            y,
            button,
            count,
        } => {
            json!({"op": "click", "x": x, "y": y, "button": button_index(*button), "count": count})
        }
        DesktopInput::Drag { x, y, to_x, to_y } => {
            json!({"op": "drag", "x": x, "y": y, "toX": to_x, "toY": to_y})
        }
        // The synthetic mouse's wheel: positive is up (Windows' convention); notches count down.
        DesktopInput::Scroll { x, y, notches } => {
            json!({"op": "scroll", "x": x, "y": y, "delta": -notches})
        }
        DesktopInput::Keys { modifiers, key } => {
            json!({"op": "keys", "mods": modifiers, "key": key})
        }
        // `TypeText` for runs of text, `TypeKey` Enter/Tab for line breaks and tabs.
        DesktopInput::Text { text } => {
            let mut parts: Vec<Value> = Vec::new();
            let mut run = String::new();
            for c in text.chars() {
                let key = match c {
                    '\n' => Some(0x0D),
                    '\t' => Some(0x09),
                    _ => None,
                };
                match key {
                    Some(k) => {
                        if !run.is_empty() {
                            parts.push(json!({"t": std::mem::take(&mut run)}));
                        }
                        parts.push(json!({"k": k}));
                    }
                    None => run.push(c),
                }
            }
            if !run.is_empty() {
                parts.push(json!({"t": run}));
            }
            json!({"op": "text", "parts": parts})
        }
    }
}

/// The JPEG size for a guest of `gw`×`gh` at most `max_w` wide (even sides, the aspect kept).
pub fn scaled(gw: u32, gh: u32, max_w: u32) -> (u32, u32) {
    if gw == 0 || gh == 0 {
        return (0, 0);
    }
    let w = gw.min(max_w).max(2) & !1;
    let h = ((u64::from(gh) * u64::from(w) / u64::from(gw)) as u32).max(2) & !1;
    (w, h)
}

/// Hyper-V's thumbnail (RGB565, little endian, row by row) as RGBA.
pub fn rgb565_to_rgba(data: &[u8], w: u32, h: u32) -> Option<Rgba> {
    let n = usize::try_from(u64::from(w) * u64::from(h)).ok()?;
    let want = n.checked_mul(2)?;
    // `Invoke-CimMethod` gives the thumbnail as a CIM octet string: four bytes of length before
    // the pixels (seen on a real VM: 4 bytes more than w*h*2 at every size).
    let data = if data.len() == want.checked_add(4)? {
        &data[4..]
    } else {
        data
    };
    if w == 0 || h == 0 || data.len() != want {
        return None;
    }
    let mut px = Vec::with_capacity(n * 4);
    for p in data.as_chunks::<2>().0 {
        let v = u16::from_le_bytes(*p);
        let r = ((v >> 11) & 0x1f) as u8;
        let g = ((v >> 5) & 0x3f) as u8;
        let b = (v & 0x1f) as u8;
        px.extend_from_slice(&[
            (r << 3) | (r >> 2),
            (g << 2) | (g >> 4),
            (b << 3) | (b >> 2),
            255,
        ]);
    }
    Some(Rgba { w, h, px })
}

/// `img` as a JPEG of at most `max_bytes`: lower qualities first; `None` if even the lowest is
/// too large.
pub fn encode_within(img: &Rgba, max_bytes: usize) -> Option<Vec<u8>> {
    for q in [75u8, 60, 45, 30] {
        let j = jpeg::encode(img, q).ok()?;
        if j.len() <= max_bytes {
            return Some(j);
        }
    }
    None
}

/// One worker: a command in, its answer (and raw bytes for a screen) out.
pub trait Worker: Send {
    fn call(&mut self, cmd: &Value) -> Result<(Value, Vec<u8>), String>;
}

/// Starts a worker on the VM with this id (the helper's stored id).
pub trait Spawn: Send + Sync {
    fn spawn(&self, vm_id: &str) -> Result<Box<dyn Worker>, String>;
}

struct Session {
    vm: String,
    worker: Box<dyn Worker>,
    used: Instant,
}

/// The helper's desktop session: one worker at a time, one command at a time.
pub struct Desktop<S: Spawn> {
    spawn: S,
    st: Mutex<Option<Session>>,
}

fn failed(e: impl Into<String>) -> Response {
    Response::Refused {
        reason: Refusal::Failed(
            e.into()
                .chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect(),
        ),
    }
}

fn bad(name: &str) -> Response {
    Response::Refused {
        reason: Refusal::BadArgument(name.to_owned()),
    }
}

impl<S: Spawn> Desktop<S> {
    pub fn new(spawn: S) -> Self {
        Self {
            spawn,
            st: Mutex::new(None),
        }
    }

    /// Ends a worker unused for [`IDLE`] (the helper's tick).
    pub fn idle(&self, now: Instant) {
        let mut st = self.st.lock().unwrap_or_else(|p| p.into_inner());
        if st
            .as_ref()
            .is_some_and(|s| now.saturating_duration_since(s.used) >= IDLE)
        {
            *st = None;
        }
    }

    /// Whether a worker runs now (tests, status).
    pub fn active(&self) -> bool {
        self.st.lock().unwrap_or_else(|p| p.into_inner()).is_some()
    }

    /// Serves a [`Request::Screen`] or [`Request::Input`] on the helper's VM `vm` (installed).
    /// Anything else is refused.
    pub fn serve(&self, vm: &str, req: &Request) -> Response {
        let mut st = self.st.lock().unwrap_or_else(|p| p.into_inner());
        if st.as_ref().is_some_and(|s| s.vm != vm) {
            *st = None;
        }
        if st.is_none() {
            match self.spawn.spawn(vm) {
                Ok(worker) => {
                    *st = Some(Session {
                        vm: vm.to_owned(),
                        worker,
                        used: Instant::now(),
                    });
                }
                Err(e) => return failed(e),
            }
        }
        let Some(s) = st.as_mut() else {
            return failed("no worker");
        };
        s.used = Instant::now();
        let r = match req {
            Request::Screen {
                max_width,
                max_bytes,
            } => screen(s, *max_width, *max_bytes),
            Request::Input(input) => self::input(s, input),
            _ => Err(Response::Refused {
                reason: Refusal::BadRequest,
            }),
        };
        match r {
            Ok(resp) => resp,
            Err(resp) => {
                // A worker that failed is not trusted with the next command.
                if matches!(
                    &resp,
                    Response::Refused {
                        reason: Refusal::Failed(_)
                    }
                ) {
                    *st = None;
                }
                resp
            }
        }
    }
}

/// The guest screen's size, and whether the VM runs.
fn size(s: &mut Session) -> Result<(u32, u32), Response> {
    let (v, _) = s.worker.call(&json!({"op": "size"})).map_err(failed)?;
    if v["ok"] != Value::Bool(true) {
        return Err(failed(v["error"].as_str().unwrap_or("screen size")));
    }
    if v["running"] != Value::Bool(true) {
        return Err(Response::Refused {
            reason: Refusal::VmOff,
        });
    }
    let side = |k: &str| {
        v[k].as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| (1..=MAX_GUEST_SIDE).contains(n))
    };
    let (Some(w), Some(h)) = (side("w"), side("h")) else {
        return Err(failed("screen size"));
    };
    Ok((w, h))
}

fn screen(s: &mut Session, max_width: u32, max_bytes: u32) -> Result<Response, Response> {
    if !(MIN_WIDTH..=MAX_WIDTH).contains(&max_width) {
        return Err(bad("maxWidth"));
    }
    if !(MIN_JPEG..=MAX_SCREEN_JPEG).contains(&max_bytes) {
        return Err(bad("maxBytes"));
    }
    let (gw, gh) = size(s)?;
    let mut width = max_width;
    loop {
        let (w, h) = scaled(gw, gh, width);
        let (v, data) = s
            .worker
            .call(&json!({"op": "shot", "w": w, "h": h}))
            .map_err(failed)?;
        if v["ok"] != Value::Bool(true) {
            return Err(failed(v["error"].as_str().unwrap_or("screen")));
        }
        let img = rgb565_to_rgba(&data, w, h).ok_or_else(|| failed("screen data"))?;
        if let Some(j) = encode_within(&img, max_bytes as usize) {
            return Ok(Response::Screen(Box::new(Screen {
                w,
                h,
                guest_w: gw,
                guest_h: gh,
                jpeg: base64::engine::general_purpose::STANDARD.encode(j),
            })));
        }
        // Too large even at the lowest quality: smaller.
        if width <= MIN_WIDTH {
            return Err(failed("the screen does not fit the size limit"));
        }
        width = (width * 3 / 4).max(MIN_WIDTH);
    }
}

fn input(s: &mut Session, input: &DesktopInput) -> Result<Response, Response> {
    // Points are checked against the screen now (it may have changed since the last one).
    let needs_size = !matches!(input, DesktopInput::Keys { .. } | DesktopInput::Text { .. });
    let size = if needs_size {
        self::size(s)?
    } else {
        (u32::MAX, u32::MAX)
    };
    if let Err(name) = check_input(input, size) {
        return Err(bad(name));
    }
    let (v, _) = s.worker.call(&input_command(input)).map_err(failed)?;
    if v["ok"] == Value::Bool(true) {
        Ok(Response::Done)
    } else if v["running"] == Value::Bool(false) {
        Err(Response::Refused {
            reason: Refusal::VmOff,
        })
    } else {
        Err(failed(v["error"].as_str().unwrap_or("input")))
    }
}

/// The real worker: the system PowerShell with [`crate::scripts::DESKTOP_WORKER`].
#[cfg(windows)]
pub struct PowerShellSpawn;

#[cfg(windows)]
impl Spawn for PowerShellSpawn {
    fn spawn(&self, vm_id: &str) -> Result<Box<dyn Worker>, String> {
        real::spawn(vm_id).map(|w| Box::new(w) as Box<dyn Worker>)
    }
}

#[cfg(windows)]
mod real {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::windows::process::CommandExt;
    use std::process::{Child, ChildStdin, Command, Stdio};
    use std::sync::mpsc;

    use serde_json::{Value, json};

    use super::{CALL_TIMEOUT, Worker};

    /// Largest answer line and raw answer.
    const MAX_LINE: usize = 64 * 1024;
    const MAX_RAW: usize = 64 << 20;

    pub struct PsWorker {
        child: Child,
        stdin: ChildStdin,
        answers: mpsc::Receiver<Result<(Value, Vec<u8>), String>>,
    }

    impl Drop for PsWorker {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn read_answers(
        out: impl Read,
        tx: &mpsc::Sender<Result<(Value, Vec<u8>), String>>,
    ) -> Result<(), String> {
        let mut r = BufReader::new(out);
        loop {
            let mut line = Vec::new();
            let n = (&mut r)
                .take(MAX_LINE as u64)
                .read_until(b'\n', &mut line)
                .map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("the worker ended".into());
            }
            let v: Value = serde_json::from_slice(&line).map_err(|_| "unreadable answer")?;
            let raw = match v["bytes"].as_u64() {
                Some(len) => {
                    let len = usize::try_from(len).map_err(|_| "answer too large")?;
                    if len > MAX_RAW {
                        return Err("answer too large".into());
                    }
                    let mut buf = vec![0u8; len];
                    r.read_exact(&mut buf).map_err(|e| e.to_string())?;
                    buf
                }
                None => Vec::new(),
            };
            if tx.send(Ok((v, raw))).is_err() {
                return Ok(());
            }
        }
    }

    pub fn spawn(vm_id: &str) -> Result<PsWorker, String> {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        crate::check::vm_id(vm_id).map_err(|e| e.to_string())?;
        let exe = crate::win::system_program(r"WindowsPowerShell\v1.0\powershell.exe")?;
        let mut child = Command::new(exe)
            .args(crate::ps::BASE_ARGS)
            .arg("-EncodedCommand")
            .arg(crate::ps::encode(&crate::ps::worker_text(
                &crate::scripts::DESKTOP_WORKER,
            )))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .env("PSModulePath", crate::ps::system_module_path()?)
            .spawn()
            .map_err(|e| format!("the desktop worker could not be started: {e}"))?;
        let stdin = child.stdin.take().ok_or("no stdin")?;
        let stdout = child.stdout.take().ok_or("no stdout")?;
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            if let Err(e) = read_answers(stdout, &tx) {
                let _ = tx.send(Err(e));
            }
        });
        let mut w = PsWorker {
            child,
            stdin,
            answers: rx,
        };
        // The first line: the VM (the helper's stored id); the answer says it was found.
        let (v, _) = w.call(&json!({ "id": vm_id }))?;
        if v["ok"] != Value::Bool(true) {
            return Err(v["error"]
                .as_str()
                .unwrap_or("the VM was not found")
                .to_owned());
        }
        Ok(w)
    }

    impl Worker for PsWorker {
        fn call(&mut self, cmd: &Value) -> Result<(Value, Vec<u8>), String> {
            let mut line = cmd.to_string().into_bytes();
            line.push(b'\n');
            self.stdin
                .write_all(&line)
                .and_then(|()| self.stdin.flush())
                .map_err(|e| e.to_string())?;
            match self.answers.recv_timeout(CALL_TIMEOUT) {
                Ok(r) => r,
                Err(_) => {
                    let _ = self.child.kill();
                    Err("the desktop worker did not answer in time".into())
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    /// A fake guest: 1024x768, running; records the commands.
    #[derive(Clone, Default)]
    struct Fake {
        log: Arc<Mutex<Vec<Value>>>,
        spawned: Arc<Mutex<Vec<String>>>,
        off: Arc<Mutex<bool>>,
        fail_next: Arc<Mutex<bool>>,
    }

    struct FakeWorker(Fake);

    impl Worker for FakeWorker {
        fn call(&mut self, cmd: &Value) -> Result<(Value, Vec<u8>), String> {
            self.0.log.lock().unwrap().push(cmd.clone());
            if std::mem::take(&mut *self.0.fail_next.lock().unwrap()) {
                return Err("broken".into());
            }
            let running = !*self.0.off.lock().unwrap();
            Ok(match cmd["op"].as_str() {
                Some("size") => (
                    json!({"ok": true, "w": 1024, "h": 768, "running": running}),
                    vec![],
                ),
                Some("shot") => {
                    let (w, h) = (cmd["w"].as_u64().unwrap(), cmd["h"].as_u64().unwrap());
                    let len = usize::try_from(w * h * 2).unwrap();
                    // Smooth bands, so the JPEG has something to encode.
                    let data: Vec<u8> = (0..len).map(|i| ((i / 4096) % 251) as u8).collect();
                    (json!({"ok": true, "bytes": len}), data)
                }
                _ => (json!({"ok": true}), vec![]),
            })
        }
    }

    impl Spawn for Fake {
        fn spawn(&self, vm_id: &str) -> Result<Box<dyn Worker>, String> {
            self.spawned.lock().unwrap().push(vm_id.to_owned());
            Ok(Box::new(FakeWorker(self.clone())))
        }
    }

    const VM: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";

    #[test]
    fn screen_is_a_jpeg_within_the_limits() {
        let fake = Fake::default();
        let d = Desktop::new(fake.clone());
        let r = d.serve(
            VM,
            &Request::Screen {
                max_width: 800,
                max_bytes: 200_000,
            },
        );
        let Response::Screen(s) = r else {
            panic!("{r:?}")
        };
        assert_eq!((s.w, s.h, s.guest_w, s.guest_h), (800, 600, 1024, 768));
        let j = base64::engine::general_purpose::STANDARD
            .decode(&s.jpeg)
            .unwrap();
        assert_eq!(jpeg::dimensions(&j), Some((800, 600)));
        assert!(j.len() <= 200_000);
        assert!(d.active());
        // Out-of-range limits.
        for (w, b) in [
            (100, 200_000),
            (800, 100),
            (5000, 200_000),
            (800, MAX_SCREEN_JPEG + 1),
        ] {
            assert!(matches!(
                d.serve(
                    VM,
                    &Request::Screen {
                        max_width: w,
                        max_bytes: b
                    }
                ),
                Response::Refused {
                    reason: Refusal::BadArgument(_)
                }
            ));
        }
    }

    #[test]
    fn inputs_are_checked_and_sent() {
        let fake = Fake::default();
        let d = Desktop::new(fake.clone());
        let ok = |i: DesktopInput| d.serve(VM, &Request::Input(i));
        assert_eq!(
            ok(DesktopInput::Click {
                x: 10,
                y: 20,
                button: MouseButton::Left,
                count: 2
            }),
            Response::Done
        );
        let last = fake.log.lock().unwrap().last().cloned().unwrap();
        assert_eq!(
            last,
            json!({"op":"click","x":10,"y":20,"button":1,"count":2})
        );
        for bad_input in [
            DesktopInput::Click {
                x: 1024,
                y: 0,
                button: MouseButton::Left,
                count: 1,
            },
            DesktopInput::Click {
                x: 0,
                y: 0,
                button: MouseButton::Left,
                count: 3,
            },
            DesktopInput::Drag {
                x: 0,
                y: 0,
                to_x: 0,
                to_y: 768,
            },
            DesktopInput::Scroll {
                x: 0,
                y: 0,
                notches: 0,
            },
            DesktopInput::Scroll {
                x: 0,
                y: 0,
                notches: MAX_NOTCHES + 1,
            },
            DesktopInput::Keys {
                modifiers: vec![0x11, 0x11],
                key: b'A',
            },
            DesktopInput::Keys {
                modifiers: vec![0x01],
                key: b'A',
            },
            DesktopInput::Keys {
                modifiers: vec![],
                key: 0x2C, // Print Screen: not in the list
            },
            DesktopInput::Text {
                text: "안녕".into(),
            },
            DesktopInput::Text {
                text: String::new(),
            },
            DesktopInput::Text {
                text: "x".repeat(MAX_TEXT_BYTES + 1),
            },
            DesktopInput::Text {
                text: "a\u{7}b".into(),
            },
        ] {
            let n = fake.log.lock().unwrap().len();
            assert!(
                matches!(
                    ok(bad_input.clone()),
                    Response::Refused {
                        reason: Refusal::BadArgument(_)
                    }
                ),
                "{bad_input:?}"
            );
            // Nothing but (perhaps) the size reached the worker.
            assert!(
                fake.log.lock().unwrap()[n..]
                    .iter()
                    .all(|c| c["op"] == "size"),
                "{bad_input:?}"
            );
        }
        assert_eq!(
            ok(DesktopInput::Keys {
                modifiers: vec![0x11, 0x10],
                key: 0x1B
            }),
            Response::Done
        );
        assert_eq!(
            ok(DesktopInput::Text {
                text: "ab\ncd\t".into()
            }),
            Response::Done
        );
        let last = fake.log.lock().unwrap().last().cloned().unwrap();
        assert_eq!(
            last,
            json!({"op":"text","parts":[{"t":"ab"},{"k":13},{"t":"cd"},{"k":9}]})
        );
        assert_eq!(
            ok(DesktopInput::Scroll {
                x: 5,
                y: 5,
                notches: 3
            }),
            Response::Done
        );
        let last = fake.log.lock().unwrap().last().cloned().unwrap();
        assert_eq!(last["delta"], -3);
    }

    #[test]
    fn vm_off_failures_and_idle() {
        let fake = Fake::default();
        let d = Desktop::new(fake.clone());
        *fake.off.lock().unwrap() = true;
        assert_eq!(
            d.serve(
                VM,
                &Request::Screen {
                    max_width: 800,
                    max_bytes: 200_000
                }
            ),
            Response::Refused {
                reason: Refusal::VmOff
            }
        );
        *fake.off.lock().unwrap() = false;
        // A failed worker is dropped and started again for the next command.
        *fake.fail_next.lock().unwrap() = true;
        assert!(matches!(
            d.serve(VM, &Request::Input(DesktopInput::Move { x: 1, y: 1 })),
            Response::Refused {
                reason: Refusal::Failed(_)
            }
        ));
        assert!(!d.active());
        assert_eq!(
            d.serve(VM, &Request::Input(DesktopInput::Move { x: 1, y: 1 })),
            Response::Done
        );
        assert_eq!(fake.spawned.lock().unwrap().len(), 2);
        // Another VM id (a new VM after delete and install): a new worker.
        let other = "1f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
        d.serve(other, &Request::Input(DesktopInput::Move { x: 1, y: 1 }));
        assert_eq!(fake.spawned.lock().unwrap().last().unwrap(), other);
        d.idle(Instant::now());
        assert!(d.active());
        d.idle(Instant::now() + IDLE);
        assert!(!d.active());
        // Only screen and input.
        assert_eq!(
            d.serve(VM, &Request::Status {}),
            Response::Refused {
                reason: Refusal::BadRequest
            }
        );
    }

    #[test]
    fn pixels_and_sizes() {
        assert_eq!(scaled(1024, 768, 1280), (1024, 768));
        assert_eq!(scaled(1920, 1080, 1280), (1280, 720));
        assert_eq!(scaled(1025, 769, 1280), (1024, 768));
        let img = rgb565_to_rgba(&[0xff, 0xff, 0x00, 0xf8], 2, 1).unwrap();
        assert_eq!(img.px, vec![255, 255, 255, 255, 255, 0, 0, 255]);
        assert!(rgb565_to_rgba(&[0; 3], 1, 1).is_none());
        // A real VM's answer: the octet string's length (6), then the pixels.
        let framed = rgb565_to_rgba(&[0, 0, 0, 6, 0x00, 0xf8], 1, 1).unwrap();
        assert_eq!(framed.px, vec![255, 0, 0, 255]);
        assert!(key_allowed(0x15) && key_allowed(b'Z') && !key_allowed(0x2C) && !key_allowed(0xFF));
        assert!(text_ok("Hello, world! ~\n\t") && !text_ok("é"));
    }
}
