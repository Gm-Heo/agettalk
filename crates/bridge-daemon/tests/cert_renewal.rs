//! Device certificate renewal end to end (PROTOCOL.md §1.3, SEC-RENEW-*): a real bridge, real
//! mTLS WebSockets (rustls client), real store.
//!
//! Windows only, like `security.rs`: the store opens only on Windows until the Unix store lands.

#![cfg(windows)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use bridge_daemon::{Bridge, BridgeConfig, BridgeHandle};
use bridge_security::device_cert::DevicePrincipal;
use bridge_security::fingerprint::spki_fingerprint;
use bridge_security::registry::{DeviceRecord, perm};
use bridge_security::tls::pinned_client_config;
use bridge_storage::AuditEvent;
use bridge_storage::test_support::TestRoot;
use futures_util::{SinkExt, StreamExt};
use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ECDSA_P256_SHA256, PublicKeyData};
use rustls::ClientConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;

type Ws = WebSocketStream<TlsStream<TcpStream>>;

fn b64(d: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(d)
}

fn unb64(s: &Value) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(s.as_str().unwrap())
        .unwrap()
}

fn config_in(dir: &TestRoot) -> BridgeConfig {
    BridgeConfig {
        service_addr: "127.0.0.1:0".parse().unwrap(),
        pairing_addr: "127.0.0.1:0".parse().unwrap(),
        recheck_interval: Duration::from_millis(200),
        handshake_timeout: Duration::from_secs(5),
        data_dir: Some(dir.data()),
        record_root: Some(dir.record_root()),
        ..BridgeConfig::default()
    }
}

/// A phone: its key and the certificate it presents.
struct Phone {
    id: String,
    key: KeyPair,
    cert: CertificateDer<'static>,
}

impl Phone {
    fn with_cert(&self, cert: CertificateDer<'static>) -> Phone {
        Phone {
            id: self.id.clone(),
            key: KeyPair::try_from(self.key.serialize_der().as_slice()).unwrap(),
            cert,
        }
    }

    fn csr(&self) -> Vec<u8> {
        csr_for(&self.key)
    }
}

fn csr_for(key: &KeyPair) -> Vec<u8> {
    let mut p = CertificateParams::new(vec![]).unwrap();
    // Ignored by the bridge, like at pairing.
    p.distinguished_name.push(DnType::CommonName, "admin");
    p.serialize_request(key).unwrap().der().to_vec()
}

/// Registers a phone whose certificate ends `left` from now. The approved key fingerprint is
/// stored, as after a real pairing.
async fn phone(h: &BridgeHandle, left: time::Duration) -> Phone {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let spki = rcgen::SubjectPublicKeyInfo::from_der(&key.subject_public_key_info()).unwrap();
    let id = uuid::Uuid::new_v4().to_string();
    let now = OffsetDateTime::now_utc();
    let issued = h
        .state()
        .identity
        .device_ca()
        .issue_with_validity(&id, &spki, now - time::Duration::days(80), now + left)
        .unwrap();
    h.seed_device(DeviceRecord {
        device_id: id.clone(),
        name: "test-phone".into(),
        platform: "android".into(),
        cert_serial_hex: issued.serial_hex.clone(),
        not_after: issued.not_after,
        registered_at: now,
        revoked_at: None,
        permissions: perm::default_grant().into_iter().collect(),
        device_spki_fingerprint: Some(spki_fingerprint(&key.subject_public_key_info())),
    })
    .await
    .unwrap();
    Phone {
        id,
        key,
        cert: issued.cert_der,
    }
}

fn client(h: &BridgeHandle, p: &Phone) -> Arc<ClientConfig> {
    let auth = (
        vec![p.cert.clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(p.key.serialize_der())),
    );
    Arc::new(pinned_client_config(&h.state().identity.server_fingerprint(), Some(auth)).unwrap())
}

async fn ws_connect(addr: SocketAddr, cfg: Arc<ClientConfig>) -> Result<Ws, String> {
    let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let tls = TlsConnector::from(cfg)
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .map_err(|e| e.to_string())?;
    let (ws, _) =
        tokio_tungstenite::client_async(format!("wss://127.0.0.1:{}/v1/ws", addr.port()), tls)
            .await
            .map_err(|e| e.to_string())?;
    Ok(ws)
}

async fn next(ws: &mut Ws) -> Value {
    loop {
        let m = tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .expect("timeout waiting for ws message")
            .expect("ws ended")
            .expect("ws error");
        match m {
            Message::Text(t) => return serde_json::from_str(t.as_str()).unwrap(),
            Message::Close(c) => panic!("unexpected close: {c:?}"),
            _ => continue,
        }
    }
}

async fn close_code(ws: &mut Ws) -> Option<u16> {
    loop {
        match tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .expect("server did not close the websocket in time")
        {
            None | Some(Err(_)) => return None,
            Some(Ok(Message::Close(c))) => return c.map(|f| u16::from(f.code)),
            Some(Ok(_)) => continue,
        }
    }
}

/// Connects and returns the socket and its `hello` payload.
async fn open(h: &BridgeHandle, p: &Phone) -> (Ws, Value) {
    let mut ws = ws_connect(h.service_addr(), client(h, p)).await.unwrap();
    let hello = next(&mut ws).await;
    assert_eq!(hello["type"], "hello");
    assert_eq!(hello["payload"]["deviceId"], p.id.as_str());
    (ws, hello["payload"].clone())
}

async fn renew(ws: &mut Ws, crid: &str, csr: &[u8]) -> Value {
    let frame = json!({"protocolVersion":1,"eventId":uuid::Uuid::new_v4().to_string(),
        "type":"cert.renew","clientRequestId":crid,"payload":{"csrDer": b64(csr)}});
    ws.send(Message::Text(frame.to_string().into()))
        .await
        .unwrap();
    let ev = next(ws).await;
    assert_eq!(ev["clientRequestId"], crid);
    ev
}

fn error_code(ev: &Value) -> &str {
    assert_eq!(ev["type"], "error", "{ev}");
    ev["payload"]["code"].as_str().unwrap()
}

async fn renewals(h: &BridgeHandle) -> usize {
    h.audit_log(500)
        .await
        .unwrap()
        .iter()
        .filter(|e| e.event == AuditEvent::DeviceCertRenewed)
        .count()
}

/// SEC-RENEW-01/05/07: a device inside its window renews for the same key; the new certificate
/// has the server's fields and the same key; the old one works until the new one is used, and
/// then stops (also on the WebSocket that asked); one audit entry.
#[tokio::test]
async fn sec_renew_01_renewal_end_to_end_then_confirmation() {
    let dir = TestRoot::new();
    let h = Bridge::start(config_in(&dir)).await.unwrap();
    let p = phone(&h, time::Duration::days(5)).await;
    let (mut ws, hello) = open(&h, &p).await;
    assert_eq!(hello["certRenewDue"], true);

    let ev = renew(&mut ws, "r-1", &p.csr()).await;
    assert_eq!(ev["type"], "cert.renewed", "{ev}");
    let cert = unb64(&ev["payload"]["certificateDer"]);
    let ca = unb64(&ev["payload"]["caCertDer"]);
    assert_eq!(&ca[..], &h.state().identity.device_ca().cert_der()[..]);
    let pr = DevicePrincipal::from_cert_der(&cert).unwrap();
    assert_eq!(pr.device_id, p.id);
    assert_eq!(pr.spki_der, p.key.subject_public_key_info(), "same key");
    let life = pr.not_after - OffsetDateTime::now_utc();
    assert!(life > time::Duration::days(89), "{life}");
    assert_eq!(renewals(&h).await, 1);

    // The old certificate still works (grace), the new one too.
    let (mut old_ws, hello) = open(&h, &p).await;
    assert_eq!(hello["certRenewDue"], true, "still the old certificate");
    let renewed = p.with_cert(CertificateDer::from(cert));
    let (_new_ws, hello) = open(&h, &renewed).await;
    assert!(hello.get("certRenewDue").is_none(), "{hello}");

    // Using the new one confirmed it: the old one is refused at the handshake and its
    // WebSockets end at the next check.
    // These two sockets sat unread for several check ticks, so their pongs may still be unread
    // on the server when it closes; Windows then resets the connection and the close frame can
    // be lost (PROTOCOL §1.2: a client cannot rely on the code). They must end either way.
    for old in [&mut old_ws, &mut ws] {
        let code = close_code(old).await;
        assert!(matches!(code, Some(4401) | None), "{code:?}");
    }
    let refused = ws_connect(h.service_addr(), client(&h, &p)).await;
    assert!(refused.is_err(), "old certificate after confirmation");
    // And it stays so after a restart.
    h.shutdown().await;
    drop(h);
    let h = Bridge::start(config_in(&dir)).await.unwrap();
    assert!(ws_connect(h.service_addr(), client(&h, &p)).await.is_err());
    let (_ws, _) = open(&h, &renewed).await;
    h.shutdown().await;
}

/// SEC-RENEW-05: before the confirmation, both certificates survive a restart. A renewal from
/// the old one again (the phone lost the answer) makes the lost certificate useless.
#[tokio::test]
async fn sec_renew_05_grace_survives_restart_and_lost_answer_is_replaced() {
    let dir = TestRoot::new();
    let h = Bridge::start(config_in(&dir)).await.unwrap();
    let p = phone(&h, time::Duration::days(3)).await;
    let (mut ws, _) = open(&h, &p).await;
    let lost = renew(&mut ws, "r-1", &p.csr()).await;
    assert_eq!(lost["type"], "cert.renewed");
    drop(ws);
    h.shutdown().await;
    drop(h);

    let h = Bridge::start(config_in(&dir)).await.unwrap();
    let (mut ws, hello) = open(&h, &p).await;
    assert_eq!(hello["certRenewDue"], true, "old certificate after restart");
    let again = renew(&mut ws, "r-2", &p.csr()).await;
    assert_eq!(again["type"], "cert.renewed");
    let lost = p.with_cert(CertificateDer::from(unb64(
        &lost["payload"]["certificateDer"],
    )));
    assert!(
        ws_connect(h.service_addr(), client(&h, &lost))
            .await
            .is_err(),
        "the certificate whose answer was lost is never valid again"
    );
    let kept = p.with_cert(CertificateDer::from(unb64(
        &again["payload"]["certificateDer"],
    )));
    let (_ws2, _) = open(&h, &kept).await;
    assert_eq!(renewals(&h).await, 2);
    h.shutdown().await;
}

/// SEC-RENEW-03/04: another key, a bad CSR, or a certificate outside the window: refused, nothing
/// written, the device keeps working.
#[tokio::test]
async fn sec_renew_03_04_refusals_change_nothing() {
    let dir = TestRoot::new();
    let h = Bridge::start(config_in(&dir)).await.unwrap();
    let early = phone(&h, time::Duration::days(60)).await;
    let (mut ws, hello) = open(&h, &early).await;
    assert!(hello.get("certRenewDue").is_none());
    assert_eq!(
        error_code(&renew(&mut ws, "r-1", &early.csr()).await),
        "cert.not_due"
    );

    let due = phone(&h, time::Duration::days(2)).await;
    let (mut ws, _) = open(&h, &due).await;
    let other = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    assert_eq!(
        error_code(&renew(&mut ws, "r-2", &csr_for(&other)).await),
        "cert.key_mismatch"
    );
    let mut tampered = due.csr();
    let pos = tampered.windows(5).position(|w| w == b"admin").unwrap();
    tampered[pos] ^= 1;
    assert_eq!(
        error_code(&renew(&mut ws, "r-3", &tampered).await),
        "proto.invalid"
    );
    // Not base64 at all.
    let frame = json!({"protocolVersion":1,"eventId":"e-x","type":"cert.renew",
        "clientRequestId":"r-4","payload":{"csrDer":"***"}});
    ws.send(Message::Text(frame.to_string().into()))
        .await
        .unwrap();
    assert_eq!(error_code(&next(&mut ws).await), "proto.invalid");

    assert_eq!(renewals(&h).await, 0);
    let rec = h
        .devices()
        .into_iter()
        .find(|d| d.device_id == due.id)
        .unwrap();
    assert_eq!(
        rec.cert_serial_hex,
        DevicePrincipal::from_cert_der(&due.cert)
            .unwrap()
            .serial_hex
    );
    let (_ws, _) = open(&h, &due).await;
    h.shutdown().await;
}

/// SEC-RENEW-06: at most 4 attempts per device and day; then `rate.limited`, also for a valid
/// request. Other devices are not affected.
#[tokio::test]
async fn sec_renew_06_attempts_are_rate_limited() {
    let dir = TestRoot::new();
    let h = Bridge::start(config_in(&dir)).await.unwrap();
    let p = phone(&h, time::Duration::days(2)).await;
    let (mut ws, _) = open(&h, &p).await;
    let other = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    for i in 0..4 {
        assert_eq!(
            error_code(&renew(&mut ws, &format!("r-{i}"), &csr_for(&other)).await),
            "cert.key_mismatch"
        );
    }
    assert_eq!(
        error_code(&renew(&mut ws, "r-x", &p.csr()).await),
        "rate.limited"
    );
    let q = phone(&h, time::Duration::days(2)).await;
    let (mut ws, _) = open(&h, &q).await;
    assert_eq!(
        renew(&mut ws, "r-q", &q.csr()).await["type"],
        "cert.renewed"
    );
    h.shutdown().await;
}

/// SEC-RENEW-02: revoked, expired and emergency-locked devices have no path to a renewal: the
/// connection itself is refused, and a revocation also ends the grace certificate.
#[tokio::test]
async fn sec_renew_02_revoked_expired_locked_never_renew() {
    let dir = TestRoot::new();
    let h = Bridge::start(config_in(&dir)).await.unwrap();

    let expired = phone(&h, time::Duration::seconds(1)).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(
        ws_connect(h.service_addr(), client(&h, &expired))
            .await
            .is_err()
    );

    let p = phone(&h, time::Duration::days(2)).await;
    let (mut ws, _) = open(&h, &p).await;
    assert_eq!(
        renew(&mut ws, "r-1", &p.csr()).await["type"],
        "cert.renewed"
    );
    h.revoke_device(&p.id).await.unwrap();
    // The close frame can be lost on Windows (see sec_renew_01); the socket must end either way,
    // and the refused reconnects below are the real check.
    let code = close_code(&mut ws).await;
    assert!(matches!(code, Some(4401) | None), "{code:?}");
    assert!(
        ws_connect(h.service_addr(), client(&h, &p)).await.is_err(),
        "grace one"
    );

    let q = phone(&h, time::Duration::days(2)).await;
    let (mut ws, _) = open(&h, &q).await;
    let _ = h.lock_now();
    let code = close_code(&mut ws).await;
    assert!(matches!(code, Some(4408) | None), "{code:?}");
    assert!(ws_connect(h.service_addr(), client(&h, &q)).await.is_err());
    assert_eq!(renewals(&h).await, 1);
    h.shutdown().await;
}
