//! The helper's side of [`Request::Guest`](crate::proto::Request::Guest): one connection to the
//! guest program of the helper's own VM per request, the request's text out and the answer's
//! text back, both in the `u32`-length framing. The helper checks only sizes and UTF-8; it
//! never parses either text (their shape is [`crate::guest_proto`]).
//!
//! Limits: [`CONNECT_WAIT`] to connect, then [`IO_WAIT`] to write the request and again
//! [`IO_WAIT`] to read the answer. The connection is closed after one answer.

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use crate::proto::{GuestFault, MAX_GUEST_ANSWER, MAX_GUEST_BODY, MAX_GUEST_RESPONSE_FRAME};
use crate::proto::{Refusal, Response};

pub const CONNECT_WAIT: Duration = Duration::from_secs(2);
pub const IO_WAIT: Duration = Duration::from_secs(8);

/// A connection to the guest program. Reads and writes fail with
/// [`std::io::ErrorKind::TimedOut`] once the deadline has passed.
pub trait GuestStream: Read + Write {
    fn set_deadline(&mut self, at: Instant);
}

/// Opens connections to the guest program of a VM.
pub trait GuestConnector {
    /// Connects to the guest program in the VM `vm_id` (a checked, lowercase VM id) within
    /// `wait`.
    fn connect(&self, vm_id: &str, wait: Duration) -> std::io::Result<Box<dyn GuestStream>>;
}

fn fault(f: GuestFault) -> Response {
    Response::Refused {
        reason: Refusal::Guest(f),
    }
}

fn io_fault(e: &std::io::Error) -> GuestFault {
    match e.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => GuestFault::Timeout,
        _ => GuestFault::BadAnswer,
    }
}

/// Sends `body` to the guest program of `vm_id` and returns its answer as
/// [`Response::Guest`], or a refusal.
pub fn relay(connector: &dyn GuestConnector, vm_id: &str, body: &str) -> Response {
    if body.len() > MAX_GUEST_BODY {
        return Response::Refused {
            reason: Refusal::BadArgument("body".into()),
        };
    }
    let Ok(mut s) = connector.connect(vm_id, CONNECT_WAIT) else {
        return fault(GuestFault::Unreachable);
    };
    s.set_deadline(Instant::now() + IO_WAIT);
    let len = u32::try_from(body.len()).unwrap_or(u32::MAX);
    let sent = s
        .write_all(&len.to_le_bytes())
        .and_then(|()| s.write_all(body.as_bytes()))
        .and_then(|()| s.flush());
    if let Err(e) = sent {
        return fault(io_fault(&e));
    }
    s.set_deadline(Instant::now() + IO_WAIT);
    let mut len = [0u8; 4];
    if let Err(e) = s.read_exact(&mut len) {
        return fault(io_fault(&e));
    }
    let n = u32::from_le_bytes(len) as usize;
    if n > MAX_GUEST_ANSWER {
        return fault(GuestFault::BadAnswer);
    }
    let mut answer = vec![0u8; n];
    if let Err(e) = s.read_exact(&mut answer) {
        return fault(io_fault(&e));
    }
    drop(s);
    let Ok(body) = String::from_utf8(answer) else {
        return fault(GuestFault::BadAnswer);
    };
    let resp = Response::Guest { body };
    // Raw control characters grow when escaped: an answer whose frame the helper could not send
    // is refused here instead of leaving the client without one.
    match serde_json::to_vec(&resp) {
        Ok(v) if v.len() <= MAX_GUEST_RESPONSE_FRAME => resp,
        _ => fault(GuestFault::BadAnswer),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// What the fake guest does with the connection.
    #[derive(Clone)]
    enum Guest {
        /// Answers these bytes (a frame is made of them unless `raw`).
        Answer(Vec<u8>),
        /// Sends these exact bytes (its own length prefix).
        Raw(Vec<u8>),
        /// Reads but never answers: the read hits the deadline.
        Silent,
        /// Takes no bytes: the write hits the deadline.
        NotReading,
        /// Closes after reading.
        Hangs,
    }

    struct FakeStream {
        guest: Guest,
        out: Arc<Mutex<Vec<u8>>>,
        input: std::io::Cursor<Vec<u8>>,
        deadlines: Arc<Mutex<Vec<Instant>>>,
    }

    impl Read for FakeStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            match self.guest {
                Guest::Silent => Err(std::io::ErrorKind::TimedOut.into()),
                Guest::Hangs => Ok(0),
                _ => self.input.read(buf),
            }
        }
    }

    impl Write for FakeStream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if matches!(self.guest, Guest::NotReading) {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            self.out.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl GuestStream for FakeStream {
        fn set_deadline(&mut self, at: Instant) {
            self.deadlines.lock().unwrap().push(at);
        }
    }

    struct Fake {
        guest: Option<Guest>,
        vm: Arc<Mutex<Vec<(String, Duration)>>>,
        out: Arc<Mutex<Vec<u8>>>,
        deadlines: Arc<Mutex<Vec<Instant>>>,
    }

    impl Fake {
        fn new(guest: Option<Guest>) -> Self {
            Fake {
                guest,
                vm: Arc::default(),
                out: Arc::default(),
                deadlines: Arc::default(),
            }
        }
    }

    impl GuestConnector for Fake {
        fn connect(&self, vm_id: &str, wait: Duration) -> std::io::Result<Box<dyn GuestStream>> {
            self.vm.lock().unwrap().push((vm_id.to_owned(), wait));
            let Some(guest) = self.guest.clone() else {
                return Err(std::io::ErrorKind::TimedOut.into());
            };
            let input = match &guest {
                Guest::Answer(b) => {
                    let mut f = u32::try_from(b.len()).unwrap().to_le_bytes().to_vec();
                    f.extend(b);
                    f
                }
                Guest::Raw(b) => b.clone(),
                _ => Vec::new(),
            };
            Ok(Box::new(FakeStream {
                guest,
                out: self.out.clone(),
                input: std::io::Cursor::new(input),
                deadlines: self.deadlines.clone(),
            }))
        }
    }

    const VM: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";

    fn refused(f: GuestFault) -> Response {
        fault(f)
    }

    #[test]
    fn passes_the_text_both_ways_untouched() {
        let fake = Fake::new(Some(Guest::Answer(
            r#"{"result":"typed","chars":2}"#.as_bytes().to_vec(),
        )));
        let t = Instant::now();
        let r = relay(&fake, VM, r#"{"op":"type","text":"한글"}"#);
        assert_eq!(
            r,
            Response::Guest {
                body: r#"{"result":"typed","chars":2}"#.into()
            }
        );
        assert_eq!(
            *fake.vm.lock().unwrap(),
            vec![(VM.to_owned(), CONNECT_WAIT)]
        );
        let body = r#"{"op":"type","text":"한글"}"#.as_bytes();
        let mut want = u32::try_from(body.len()).unwrap().to_le_bytes().to_vec();
        want.extend(body);
        assert_eq!(*fake.out.lock().unwrap(), want);
        // A deadline for the write and one for the read, each IO_WAIT away.
        let d = fake.deadlines.lock().unwrap();
        assert_eq!(d.len(), 2);
        for at in d.iter() {
            assert!(*at >= t + IO_WAIT && *at <= Instant::now() + IO_WAIT);
        }
        // The helper does not read the text: any UTF-8 goes through.
        let fake = Fake::new(Some(Guest::Answer(b"not json".to_vec())));
        assert_eq!(
            relay(&fake, VM, "also not json"),
            Response::Guest {
                body: "not json".into()
            }
        );
    }

    #[test]
    fn sizes_are_bounded_both_ways() {
        let fake = Fake::new(Some(Guest::Answer(b"{}".to_vec())));
        assert_eq!(
            relay(&fake, VM, &"x".repeat(MAX_GUEST_BODY + 1)),
            Response::Refused {
                reason: Refusal::BadArgument("body".into())
            }
        );
        assert!(fake.vm.lock().unwrap().is_empty(), "no connection made");
        assert!(matches!(
            relay(&fake, VM, &"x".repeat(MAX_GUEST_BODY)),
            Response::Guest { .. }
        ));

        // The largest answer passes; one byte more is refused without reading it.
        let fake = Fake::new(Some(Guest::Answer(vec![b'a'; MAX_GUEST_ANSWER])));
        assert!(
            matches!(relay(&fake, VM, "{}"), Response::Guest { body } if body.len() == MAX_GUEST_ANSWER)
        );
        let mut over = u32::try_from(MAX_GUEST_ANSWER + 1)
            .unwrap()
            .to_le_bytes()
            .to_vec();
        over.extend(b"aaaa");
        let fake = Fake::new(Some(Guest::Raw(over)));
        assert_eq!(relay(&fake, VM, "{}"), refused(GuestFault::BadAnswer));
        // An answer cut short.
        let mut short = 10u32.to_le_bytes().to_vec();
        short.extend(b"abc");
        let fake = Fake::new(Some(Guest::Raw(short)));
        assert_eq!(relay(&fake, VM, "{}"), refused(GuestFault::BadAnswer));
        // Control characters that would make the helper's frame too large.
        let fake = Fake::new(Some(Guest::Answer(vec![1u8; MAX_GUEST_ANSWER])));
        assert_eq!(relay(&fake, VM, "{}"), refused(GuestFault::BadAnswer));
    }

    #[test]
    fn answers_must_be_utf8() {
        for bad in [vec![0xff, 0xfe], vec![b'a', 0xc3], vec![0xed, 0xa0, 0x80]] {
            let fake = Fake::new(Some(Guest::Answer(bad.clone())));
            assert_eq!(
                relay(&fake, VM, "{}"),
                refused(GuestFault::BadAnswer),
                "{bad:?}"
            );
        }
        let fake = Fake::new(Some(Guest::Answer("가".as_bytes().to_vec())));
        assert_eq!(
            relay(&fake, VM, "{}"),
            Response::Guest { body: "가".into() }
        );
    }

    #[test]
    fn timeouts_and_absent_guests() {
        assert_eq!(
            relay(&Fake::new(None), VM, "{}"),
            refused(GuestFault::Unreachable)
        );
        assert_eq!(
            relay(&Fake::new(Some(Guest::Silent)), VM, "{}"),
            refused(GuestFault::Timeout)
        );
        assert_eq!(
            relay(&Fake::new(Some(Guest::NotReading)), VM, "{}"),
            refused(GuestFault::Timeout)
        );
        assert_eq!(
            relay(&Fake::new(Some(Guest::Hangs)), VM, "{}"),
            refused(GuestFault::BadAnswer)
        );
    }
}
