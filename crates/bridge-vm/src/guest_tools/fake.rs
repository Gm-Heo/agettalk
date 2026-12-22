//! A fake guest program for the tests: answers `hello`, `stage.write` and `stage.apply` as
//! `crates/bridge-vm-guest` does (offsets, SHA-256 check, swap), behind a fake Hyper-V
//! connection ([`Conn`], a [`GuestConnector`]) so that the real relay
//! (`crate::guest_relay::relay`) carries every request.

use std::io::{Cursor, Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;

use crate::guest_proto::{GuestErrorCode, GuestRequest, GuestResponse, Hello, VERSION};
use crate::guest_relay::{GuestConnector, GuestStream};

#[derive(Default)]
pub(crate) struct FakeGuest {
    /// The running program.
    pub exe: Vec<u8>,
    pub staged: Vec<u8>,
    /// The operations asked, in order.
    pub ops: Vec<String>,
    pub unreachable: bool,
    /// Answer an error to this operation.
    pub fail_op: Option<&'static str>,
    /// Report one byte more than was staged.
    pub wrong_size: bool,
    /// Answer `hello` with this text instead.
    pub hello_text: Option<String>,
    /// Jobs run: `stage.apply` is refused `busy`.
    pub jobs_running: bool,
}

fn text(r: &GuestResponse) -> String {
    serde_json::to_string(r).unwrap()
}

impl FakeGuest {
    pub fn with_exe(exe: &[u8]) -> Arc<Mutex<FakeGuest>> {
        Arc::new(Mutex::new(FakeGuest {
            exe: exe.to_vec(),
            ..FakeGuest::default()
        }))
    }

    /// The answer text to one request text.
    pub fn answer(&mut self, body: &str) -> String {
        let Ok(req) = serde_json::from_str::<GuestRequest>(body) else {
            return text(&error(GuestErrorCode::BadRequest));
        };
        let op = serde_json::from_str::<serde_json::Value>(body).unwrap()["op"]
            .as_str()
            .unwrap()
            .to_owned();
        self.ops.push(op.clone());
        if self.fail_op == Some(op.as_str()) {
            return text(&error(GuestErrorCode::Denied));
        }
        let r = match req {
            GuestRequest::Hello {} => {
                if let Some(t) = &self.hello_text {
                    return t.clone();
                }
                GuestResponse::Hello(Hello {
                    version: VERSION,
                    exe_sha256: super::sha256_hex(&self.exe),
                    elevated: true,
                    secure_desktop: false,
                })
            }
            GuestRequest::StageWrite { offset, data } => {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(data)
                    .unwrap();
                if offset == 0 {
                    self.staged.clear();
                }
                if offset != self.staged.len() as u64 {
                    return text(&error(GuestErrorCode::Conflict));
                }
                self.staged.extend(bytes);
                GuestResponse::Wrote {
                    size: self.staged.len() as u64 + u64::from(self.wrong_size),
                }
            }
            GuestRequest::StageApply { .. } if self.jobs_running => error(GuestErrorCode::Busy),
            GuestRequest::StageApply { sha256 } => {
                if super::sha256_hex(&self.staged) != sha256 {
                    return text(&error(GuestErrorCode::Conflict));
                }
                self.exe = std::mem::take(&mut self.staged);
                GuestResponse::Done {}
            }
            _ => error(GuestErrorCode::Unsupported),
        };
        text(&r)
    }
}

fn error(code: GuestErrorCode) -> GuestResponse {
    GuestResponse::Error {
        code,
        message: "fake".into(),
    }
}

/// Connections to the fake guest.
pub(crate) struct Conn(pub Arc<Mutex<FakeGuest>>);

struct Stream {
    guest: Arc<Mutex<FakeGuest>>,
    written: Vec<u8>,
    reply: Option<Cursor<Vec<u8>>>,
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.written.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.reply.is_none() {
            let n = u32::from_le_bytes(self.written[..4].try_into().unwrap()) as usize;
            assert_eq!(self.written.len(), 4 + n, "one whole frame");
            let body = std::str::from_utf8(&self.written[4..]).unwrap();
            let answer = self.guest.lock().unwrap().answer(body);
            let mut f = u32::try_from(answer.len()).unwrap().to_le_bytes().to_vec();
            f.extend(answer.as_bytes());
            self.reply = Some(Cursor::new(f));
        }
        self.reply.as_mut().unwrap().read(buf)
    }
}

impl GuestStream for Stream {
    fn set_deadline(&mut self, _at: Instant) {}
}

impl GuestConnector for Conn {
    fn connect(&self, _vm_id: &str, _wait: Duration) -> std::io::Result<Box<dyn GuestStream>> {
        if self.0.lock().unwrap().unreachable {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        Ok(Box::new(Stream {
            guest: self.0.clone(),
            written: Vec::new(),
            reply: None,
        }))
    }
}
