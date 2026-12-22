//! The transport and the accept loop: one request per connection (`u32` little-endian length,
//! then that many bytes of JSON; [`bridge_vm::guest_proto`]), one connection at a time. Every
//! readable request gets an answer, including a request that cannot be read as JSON
//! (`badRequest`) or names an operation this version does not know (`unsupported`).

use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use bridge_vm::guest_proto::{
    GuestErrorCode, GuestRequest, GuestResponse, MAX_ANSWER, MAX_REQUEST,
};

use crate::dispatch::{Guest, Outcome, Then};
use crate::sys::Fault;

/// How long a peer has to send its request, and again to take the answer.
pub const IO_WAIT: Duration = Duration::from_secs(10);

/// One connection. Reads and writes fail with [`io::ErrorKind::TimedOut`] after the deadline.
pub trait Conn: Read + Write {
    fn set_deadline(&mut self, at: Instant);
}

/// Where connections come from.
pub trait Listener {
    /// Waits for the next connection.
    fn accept(&mut self) -> io::Result<Box<dyn Conn>>;
}

/// The operations of this protocol version (to tell `unsupported` from `badRequest`).
pub const KNOWN_OPS: &[&str] = &[
    "hello",
    "type",
    "exec.start",
    "exec.read",
    "exec.kill",
    "exec.killAll",
    "open",
    "proc.list",
    "proc.kill",
    "fs.read",
    "fs.write",
    "fs.edit",
    "fs.list",
    "fs.op",
    "win.list",
    "win.act",
    "ui.tree",
    "ui.act",
    "page.read",
    "xfer.put",
    "xfer.get",
    "stage.write",
    "stage.apply",
    "cred.fill",
];

/// Why no request came out of a connection.
enum ReadFault {
    /// Answer this.
    Answer(Fault),
    /// The connection failed: nothing to answer.
    Gone,
}

/// The request's text → a checked request.
pub fn parse(body: &[u8]) -> Result<GuestRequest, Fault> {
    match serde_json::from_slice::<GuestRequest>(body) {
        Ok(req) => {
            req.check().map_err(|e| Fault::bad(e.to_string()))?;
            Ok(req)
        }
        Err(e) => {
            let op = serde_json::from_slice::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("op").and_then(|o| o.as_str()).map(str::to_owned));
            match op {
                Some(op) if !KNOWN_OPS.contains(&op.as_str()) => Err(Fault::new(
                    GuestErrorCode::Unsupported,
                    "this guest program version does not know the operation",
                )),
                _ => Err(Fault::bad(format!("the request is not valid: {e}"))),
            }
        }
    }
}

fn read_request(conn: &mut dyn Conn) -> Result<GuestRequest, ReadFault> {
    let mut len = [0u8; 4];
    conn.read_exact(&mut len).map_err(|_| ReadFault::Gone)?;
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_REQUEST {
        return Err(ReadFault::Answer(Fault::new(
            GuestErrorCode::TooLarge,
            "the request is too large",
        )));
    }
    // Wiped when dropped: a `cred.fill` carries a saved login's value.
    let mut body = zeroize::Zeroizing::new(vec![0u8; len]);
    conn.read_exact(&mut body).map_err(|_| ReadFault::Gone)?;
    parse(&body).map_err(ReadFault::Answer)
}

/// The answer's frame (an answer over [`MAX_ANSWER`] becomes a `tooLarge` error).
pub fn answer_frame(answer: &GuestResponse) -> Vec<u8> {
    let body = match serde_json::to_vec(answer) {
        Ok(b) if b.len() <= MAX_ANSWER => b,
        _ => serde_json::to_vec(
            &Fault::new(GuestErrorCode::TooLarge, "the answer is too large").into_response(),
        )
        .unwrap_or_default(),
    };
    let mut frame = Vec::with_capacity(body.len() + 4);
    frame.extend_from_slice(&u32::try_from(body.len()).unwrap_or(0).to_le_bytes());
    frame.extend_from_slice(&body);
    frame
}

/// Serves one connection: reads its request, answers, and returns what to do after.
pub fn serve_one(conn: &mut dyn Conn, guest: &mut Guest) -> Option<Then> {
    conn.set_deadline(Instant::now() + IO_WAIT);
    let outcome = match read_request(conn) {
        Ok(req) => guest.dispatch(req),
        Err(ReadFault::Answer(f)) => Outcome::answer(f.into_response()),
        Err(ReadFault::Gone) => return None,
    };
    conn.set_deadline(Instant::now() + IO_WAIT);
    let frame = answer_frame(&outcome.answer);
    let _ = conn.write_all(&frame).and_then(|()| conn.flush());
    outcome.then
}

/// Accepts and serves connections one at a time until a request asks for a restart.
pub fn serve(listener: &mut dyn Listener, guest: &mut Guest) -> Then {
    loop {
        match listener.accept() {
            Ok(mut conn) => {
                if let Some(then) = serve_one(conn.as_mut(), guest) {
                    return then;
                }
            }
            // A failed accept (the system short of resources): try again shortly.
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}
