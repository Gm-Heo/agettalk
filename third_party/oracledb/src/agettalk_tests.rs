//-----------------------------------------------------------------------------
// agettalk_tests.rs
//
// AGETTALK addition (not upstream; see AGETTALK_PATCHES.md, O6): malformed
// server values must give an error, never a panic. A panic inside the driver
// is caught by the caller's blocking thread, but one raised while another
// unwinds (`Lob::drop`, pending value cleanup) aborts the whole process.
//-----------------------------------------------------------------------------

use crate::client::Client;
use crate::config::Config;
use crate::lob::{Lob, PendingLobData};
use crate::ora_type::{
    OracleIntervalDS, OracleIntervalYM, OracleNumber, OracleTimestamp,
};
use crate::read_buffer::FromBuf;

fn number(bytes: &[u8]) -> Option<String> {
    OracleNumber::from_buf(bytes).ok().map(|n| n.to_string())
}

#[test]
fn number_decoding_is_checked() {
    assert_eq!(number(&[0xC1, 0x02]).as_deref(), Some("1"));
    assert_eq!(number(&[0x3E, 0x64, 0x66]).as_deref(), Some("-1"));
    assert_eq!(number(&[0x80]).as_deref(), Some("0"));
    // A lone negative terminator byte (upstream: length underflow).
    assert!(number(&[0x66]).is_some());
    // Empty value.
    assert!(number(&[]).is_none());
    // More mantissa bytes than a NUMBER holds (upstream: index past the
    // 40-digit array).
    let mut long = vec![0xC1];
    long.extend([0x0B; 30]);
    assert!(number(&long).is_none());
    // A mantissa byte outside the encoding (upstream: underflow, or a digit
    // above 9 that panicked when printed).
    assert!(number(&[0xC1, 0x00]).is_none());
    assert!(number(&[0xC1, 0xFF]).is_none());
    assert!(number(&[0x3E, 0x70, 0x66]).is_none());
}

#[test]
fn date_and_interval_decoding_is_checked() {
    let ok = OracleTimestamp::from_buf(&[120, 124, 1, 2, 4, 5, 6]).unwrap();
    assert_eq!(ok.to_string(), "2024-01-02T03:04:05");
    // Short buffers (upstream: index past the end).
    assert!(OracleTimestamp::from_buf(&[120, 124, 1, 2, 4, 5]).is_err());
    assert!(OracleTimestamp::from_buf(&[]).is_err());
    // An hour byte of 0 (upstream: underflow).
    assert!(OracleTimestamp::from_buf(&[120, 124, 1, 2, 0, 5, 6]).is_err());
    assert!(OracleIntervalDS::from_buf(&[0; 10]).is_err());
    assert!(OracleIntervalDS::from_buf(&[0; 11]).is_ok());
    assert!(OracleIntervalYM::from_buf(&[0; 4]).is_err());
    assert!(OracleIntervalYM::from_buf(&[0; 5]).is_ok());
    assert!(f32::from_buf(&[0; 3]).is_err());
    assert!(f64::from_buf(&[0; 9]).is_err());
    assert!(bool::from_buf(&[]).is_err());
    assert!(u16::from_buf(&[1, 2, 3]).is_err());
    assert_eq!(u32::from_buf(&[1, 2, 3]).unwrap(), 0x010203);
    assert_eq!(
        u64::from_buf(&[1, 2, 3, 4, 5, 6, 7]).unwrap(),
        0x01020304050607
    );
}

fn client_ref() -> crate::client::ClientRef {
    std::sync::Arc::new(std::sync::Mutex::new(Client::new(
        Config::default(),
        String::new(),
    )))
}

/// A locator shorter than its flag offsets: queuing it to be freed (what
/// `Lob::drop` and pending value cleanup do) and reading its encoding must
/// not panic.
#[test]
fn short_lob_locator_never_panics() {
    let client = client_ref();
    client.lock().unwrap().add_lob_to_close(vec![1, 2, 3]);
    let lob = Lob::new(
        client.clone(),
        PendingLobData::from_locator(crate::DB_TYPE_CLOB, vec![0; 2]),
    );
    assert!(lob.agettalk_string_encoding_is_utf8());
    drop(lob);
    // A temporary LOB locator (flag 4 bit 0x01) is still queued.
    let mut temp = vec![0u8; 40];
    temp[crate::constants::TTC_LOB_LOC_OFFSET_FLAG_4] =
        crate::constants::TTC_LOB_LOC_FLAGS_TEMP;
    client.lock().unwrap().add_lob_to_close(temp);
    assert_eq!(client.lock().unwrap().agettalk_lobs_to_close(), 1);
}

/// `Lob::drop` on a thread that already holds the client (a row dropped
/// inside a client call, or while a panic unwinds) must neither block nor
/// panic.
#[test]
fn lob_drop_with_the_client_held_returns() {
    let client = client_ref();
    let lob = Lob::new(
        client.clone(),
        PendingLobData::from_locator(crate::DB_TYPE_BLOB, vec![0; 40]),
    );
    let guard = client.lock().unwrap();
    drop(lob);
    drop(guard);
}

/// A statement dropped while a panic unwinds, with the client mutex poisoned
/// (a panic inside a client call), must not panic again: that would abort the
/// process instead of ending only the caller's blocking thread.
#[test]
fn statement_drop_during_unwind_with_a_poisoned_client() {
    let client = client_ref();
    let stmt =
        crate::statement::StatementBuilder::new(&client, "SELECT 1 FROM dual")
            .build()
            .unwrap();
    let poison = client.clone();
    let _ = std::thread::spawn(move || {
        let _held = poison.lock().unwrap();
        panic!("poison the client");
    })
    .join();
    assert!(client.is_poisoned());
    let r =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _alive = stmt;
            panic!("unwind with a statement alive");
        }));
    assert!(r.is_err());
}
