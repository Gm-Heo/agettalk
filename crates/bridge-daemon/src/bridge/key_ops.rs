//! The server certificate, the server key and the Device CA (SEC-KEY-*, PROTOCOL.md §1.4), on
//! [`Ops`]. Started by the owner on the PC (admin protocol), except the automatic renewal.
//!
//! - **Renewal** (SEC-KEY-02): a new certificate for the same key. The pin stays, so no phone
//!   notices. The `serverCertRenewed` entry is written first; the new certificate is used from
//!   the next TLS handshake. The ticker renews by itself [`id::SERVER_CERT_AUTO_RENEW_DAYS`]
//!   before notAfter.
//! - **Key replacement** (SEC-KEY-04, SEC-KEY-05), in two steps. `prepare` makes a next key,
//!   saves it (protected like the key files) and announces it in `hello.serverKeyNext`, signed
//!   by the current key. Phones verify that over the connection they already trust and keep the
//!   next pin (`server.keyAck`). `activate` switches, within
//!   [`id::SERVER_KEY_ACTIVATE_WITHIN_DAYS`] of the announcement: disk first, then the identity
//!   (from the next handshake), then the pairing and every connection end. Phones that did not
//!   keep the next pin must be paired again. The Bridge never takes a key that it did not
//!   announce: `activate` names the announced key's fingerprint, and the store checks it.
//! - **CA lost** (SEC-KEY-07): every device is revoked first (in memory at once, fail closed),
//!   then a new Device CA **and** server key are saved in one commit, then installed, then every
//!   connection ends. If the commit fails, the devices stay revoked and the old keys stay: the
//!   owner can run it again.
//!
//! Lock order: `keys.changes` (async), then `pairing_starts` (async), then `settings_writes`
//! (async); the leaf mutex `keys.pending` is never held across an `await`.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use bridge_security::identity::{self as id, NextServerKey};
use bridge_security::registry::DeviceRegistry;
use bridge_storage::{PendingServerKey, StoreError};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::Ops;
use super::pc_admin::{admitted, saved};
use crate::keys::{ServerKeyAcks, ServerKeyNotice};
use crate::rooms::ChangeError;
use crate::saves::Work;

/// A failed automatic renewal is tried again after this.
const AUTO_RENEW_RETRY: Duration = Duration::from_secs(60 * 60);

/// The announced next key, as this run keeps it.
pub(super) struct Announced {
    key: Arc<NextServerKey>,
    prepared_at: OffsetDateTime,
    until: OffsetDateTime,
    acked: BTreeSet<String>,
}

impl Announced {
    fn activate_by(&self) -> OffsetDateTime {
        (self.prepared_at + time::Duration::days(id::SERVER_KEY_ACTIVATE_WITHIN_DAYS))
            .min(self.until)
    }
}

/// What the PC reads about the keys (`serverKeysGet`, the status).
#[derive(Debug, Clone)]
pub(crate) struct KeysInfo {
    pub(crate) fingerprint: String,
    pub(crate) not_after: OffsetDateTime,
    pub(crate) next: Option<NextInfo>,
}

#[derive(Debug, Clone)]
pub(crate) struct NextInfo {
    pub(crate) fingerprint: String,
    pub(crate) prepared_at: OffsetDateTime,
    pub(crate) until: OffsetDateTime,
    pub(crate) activate_by: OffsetDateTime,
    /// Active devices that confirmed, and all active devices.
    pub(crate) acked: usize,
    pub(crate) active: usize,
}

/// The state on [`Ops`].
pub(super) struct KeyBook {
    /// A leaf mutex, never held across an `await`.
    pending: Mutex<Option<Announced>>,
    /// One key change at a time, held across its write.
    changes: tokio::sync::Mutex<()>,
    /// The last automatic renewal that failed.
    auto_failed: Mutex<Option<Instant>>,
}

impl KeyBook {
    pub(super) fn new(pending: Option<PendingServerKey>) -> Self {
        KeyBook {
            pending: Mutex::new(pending.map(|p| Announced {
                key: Arc::new(p.key),
                prepared_at: p.prepared_at,
                until: p.until,
                acked: p.acked,
            })),
            changes: tokio::sync::Mutex::new(()),
            auto_failed: Mutex::new(None),
        }
    }

    fn pending(&self) -> MutexGuard<'_, Option<Announced>> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// `serverKeyActivate` and `deviceCaReset`: what was done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeysReplaced {
    /// The new pin.
    pub(crate) fingerprint: String,
    /// Devices revoked by the CA-lost procedure.
    pub(crate) revoked: usize,
    pub(crate) behind: bool,
}

/// RFC 3339 text of a time in whole seconds, as it is signed.
fn rfc3339(t: OffsetDateTime) -> Option<String> {
    t.format(&Rfc3339).ok()
}

/// The `hello.serverKeyNext` notice for `a`, signed with the identity's current key.
fn notice(identity: &id::BridgeIdentity, a: &Announced) -> Option<ServerKeyNotice> {
    use base64::Engine as _;
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let until = rfc3339(a.until)?;
    let (current, signature) = identity.sign_handover(&a.key, &until).ok()?;
    Some(ServerKeyNotice {
        fingerprint: a.key.fingerprint(),
        payload: serde_json::json!({
            "spkiDer": b64(&a.key.spki_der()),
            "currentSpkiDer": b64(&current),
            "until": until,
            "signature": b64(&signature),
        }),
        activate_by: a.activate_by(),
    })
}

/// Seconds since 1970 for a whole-second time.
fn whole(t: OffsetDateTime) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(t.unix_timestamp()).unwrap_or(t)
}

impl Ops {
    /// Make `hello` say what is announced now. Called after every change of `keys.pending` and
    /// of the server key, and at the start.
    pub(super) fn publish_key_notice(&self) {
        let made = self
            .keys
            .pending()
            .as_ref()
            .and_then(|a| notice(&self.state.identity, a))
            .map(Arc::new);
        *self
            .state
            .server_key_next
            .write()
            .unwrap_or_else(PoisonError::into_inner) = made;
    }

    /// The keys for the PC, from memory.
    pub(super) fn keys_info(&self) -> KeysInfo {
        let active: BTreeSet<String> = self
            .state
            .registry
            .list()
            .into_iter()
            .filter(|d| d.revoked_at.is_none())
            .map(|d| d.device_id)
            .collect();
        let next = self.keys.pending().as_ref().map(|a| NextInfo {
            fingerprint: a.key.fingerprint(),
            prepared_at: a.prepared_at,
            until: a.until,
            activate_by: a.activate_by(),
            acked: a.acked.intersection(&active).count(),
            active: active.len(),
        });
        KeysInfo {
            fingerprint: self.state.identity.server_fingerprint(),
            not_after: self.state.identity.server_cert_not_after(),
            next,
        }
    }

    /// A new server certificate for the same key, with its audit entry written first.
    /// `Ok((notAfter, behind))`. Run only when admitted.
    async fn renew_server_cert_now(&self, by: &str) -> Result<(OffsetDateTime, bool), ChangeError> {
        let _order = self.keys.changes.lock().await;
        let now = whole(OffsetDateTime::now_utc());
        let not_after = now + time::Duration::days(id::SERVER_CERT_LIFETIME_DAYS);
        let note = bridge_storage::AuditNote {
            at: now,
            event: bridge_storage::AuditEvent::ServerCertRenewed,
            device_id: None,
            detail: Some(format!("notAfter={} by={by}", not_after.unix_timestamp())),
        };
        let result = self.write(self.store.record_audit(note)).await;
        let written = match saved(result, "the server certificate renewal") {
            Err(e @ ChangeError::NotSaved(_)) => return Err(e),
            other => other,
        };
        let not_after = self.state.identity.renew_server_cert(now).map_err(|e| {
            tracing::error!(error = %e, "the server certificate was not renewed");
            ChangeError::NotSaved("the certificate could not be made".into())
        })?;
        tracing::info!(not_after = %not_after, by, "server certificate renewed (same key)");
        written.map(|behind| (not_after, behind))
    }

    /// `serverCertRenew` (SEC-KEY-02).
    pub(super) fn server_cert_renew(
        self: &Arc<Self>,
    ) -> impl Future<Output = Result<(OffsetDateTime, bool), ChangeError>> + Send + use<> {
        let admitted = admitted(self, Work::Config);
        let ops = self.clone();
        async move {
            let permit = admitted?;
            let runtime = ops.runtime.clone();
            super::detached(&runtime, async move {
                let _permit = permit;
                ops.renew_server_cert_now("pc").await
            })
            .await
        }
    }

    /// From the ticker: renew by itself once notAfter is near (SEC-KEY-02). A failure is logged
    /// and tried again after [`AUTO_RENEW_RETRY`].
    pub(super) async fn auto_renew_server_cert(&self) {
        let now = OffsetDateTime::now_utc();
        let left = self.state.identity.server_cert_not_after() - now;
        if left >= time::Duration::days(id::SERVER_CERT_AUTO_RENEW_DAYS) {
            return;
        }
        let at = Instant::now();
        {
            let mut g = self
                .keys
                .auto_failed
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if g.is_some_and(|t| at.saturating_duration_since(t) < AUTO_RENEW_RETRY) {
                return;
            }
            *g = Some(at);
        }
        let result = match admitted(self, Work::Config) {
            Ok(_permit) => self.renew_server_cert_now("auto").await,
            Err(e) => Err(e),
        };
        match result {
            Ok(_) => {
                *self
                    .keys
                    .auto_failed
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = None;
            }
            Err(e) => {
                tracing::warn!(error = %e, "the server certificate was not renewed by itself")
            }
        }
    }

    /// `serverKeyPrepare` (SEC-KEY-04): a next key, on disk, then announced.
    pub(super) fn server_key_prepare(
        self: &Arc<Self>,
    ) -> impl Future<Output = Result<(NextInfo, bool), ChangeError>> + Send + use<> {
        let admitted = admitted(self, Work::Config);
        let ops = self.clone();
        async move {
            let permit = admitted?;
            let runtime = ops.runtime.clone();
            super::detached(&runtime, async move {
                let _permit = permit;
                let _order = ops.keys.changes.lock().await;
                if ops.keys.pending().is_some() {
                    return Err(ChangeError::AlreadyExists);
                }
                let next = Arc::new(NextServerKey::generate().map_err(|e| {
                    tracing::error!(error = %e, "no next server key could be made");
                    ChangeError::NotSaved("no key could be made".into())
                })?);
                let now = whole(OffsetDateTime::now_utc());
                let until = now + time::Duration::days(id::SERVER_KEY_NEXT_VALID_DAYS);
                let result = ops
                    .write(ops.store.prepare_server_key(next.clone(), now, until))
                    .await;
                let behind = saved(result, "the next server key")?;
                let announced = Announced {
                    key: next,
                    prepared_at: now,
                    until,
                    acked: BTreeSet::new(),
                };
                let fingerprint = announced.key.fingerprint();
                let activate_by = announced.activate_by();
                *ops.keys.pending() = Some(announced);
                ops.publish_key_notice();
                tracing::warn!(next = %fingerprint, "a next server key is announced to the phones");
                let active = ops
                    .state
                    .registry
                    .list()
                    .iter()
                    .filter(|d| d.revoked_at.is_none())
                    .count();
                Ok((
                    NextInfo {
                        fingerprint,
                        prepared_at: now,
                        until,
                        activate_by,
                        acked: 0,
                        active,
                    },
                    behind,
                ))
            })
            .await
        }
    }

    /// `serverKeyCancel`: drop the announced key. `NotPending` if there is none.
    pub(super) fn server_key_cancel(
        self: &Arc<Self>,
    ) -> impl Future<Output = Result<(String, bool), ChangeError>> + Send + use<> {
        let admitted = admitted(self, Work::Config);
        let ops = self.clone();
        async move {
            let permit = admitted?;
            let runtime = ops.runtime.clone();
            super::detached(&runtime, async move {
                let _permit = permit;
                let _order = ops.keys.changes.lock().await;
                let Some(fingerprint) = ops.keys.pending().as_ref().map(|a| a.key.fingerprint())
                else {
                    return Err(ChangeError::NotPending);
                };
                let now = OffsetDateTime::now_utc();
                let result = ops.write(ops.store.cancel_server_key(now)).await;
                let behind = match result {
                    Ok(true) => false,
                    Err(StoreError::AnchorBehind(_)) => true,
                    // Memory and disk disagree: the disk wins at the next start.
                    Ok(false) => return Err(ChangeError::NotPending),
                    Err(e) => {
                        let e = saved(Err(e), "the cancel of the next server key").err();
                        return Err(e.unwrap_or(ChangeError::Internal));
                    }
                };
                *ops.keys.pending() = None;
                ops.publish_key_notice();
                tracing::warn!(next = %fingerprint, "the next server key was cancelled");
                Ok((fingerprint, behind))
            })
            .await
        }
    }

    /// `serverKeyActivate` (SEC-KEY-05): switch to the announced key `fingerprint`.
    pub(super) fn server_key_activate(
        self: &Arc<Self>,
        fingerprint: String,
    ) -> impl Future<Output = Result<KeysReplaced, ChangeError>> + Send + use<> {
        let admitted = admitted(self, Work::Config);
        let ops = self.clone();
        async move {
            let permit = admitted?;
            let runtime = ops.runtime.clone();
            super::detached(&runtime, async move {
                let _permit = permit;
                let _order = ops.keys.changes.lock().await;
                let now = whole(OffsetDateTime::now_utc());
                let key = {
                    let g = ops.keys.pending();
                    let Some(a) = g.as_ref() else {
                        return Err(ChangeError::NotPending);
                    };
                    if a.key.fingerprint() != fingerprint {
                        return Err(ChangeError::FingerprintMismatch);
                    }
                    if now >= a.activate_by() {
                        return Err(ChangeError::NotPending);
                    }
                    a.key.clone()
                };
                // No pairing starts with the old key's QR while this runs.
                let _starts = ops.pairing_starts.lock().await;
                ops.stop_pairing_now();
                let result = ops
                    .write(ops.store.activate_server_key(&fingerprint, now))
                    .await;
                let done = match result {
                    Ok(done) => done,
                    Err(e) if e.nothing_written() => {
                        return Err(ChangeError::NotSaved(e.to_string()));
                    }
                    Err(e) => {
                        // The next start uses what is on disk.
                        tracing::error!(error = %e, "it is unknown whether the server key switch was saved; restart the bridge");
                        return Err(ChangeError::SaveUnknown(e.to_string()));
                    }
                };
                if done.files_pending {
                    tracing::warn!("the new server key is saved; its key file is written at the next start");
                }
                *ops.keys.pending() = None;
                if let Err(e) = ops.state.identity.install_server_key(&key, now) {
                    // On disk but not in use: the next start uses it.
                    tracing::error!(error = %e, "THE NEW SERVER KEY IS SAVED BUT NOT IN USE: restart the bridge");
                    ops.publish_key_notice();
                    return Err(ChangeError::SaveUnknown(e.to_string()));
                }
                ops.publish_key_notice();
                let cut = ops.saves.cut_all_for_key_change();
                tracing::warn!(new = %fingerprint, cut, "the server key was replaced; phones that did not keep the next pin must be paired again");
                Ok(KeysReplaced {
                    fingerprint,
                    revoked: 0,
                    behind: done.behind,
                })
            })
            .await
        }
    }

    /// `deviceCaReset` (SEC-KEY-07): the CA-lost procedure. See the module docs.
    pub(super) fn device_ca_reset(
        self: &Arc<Self>,
    ) -> impl Future<Output = Result<KeysReplaced, ChangeError>> + Send + use<> {
        let admitted = admitted(self, Work::Config);
        let ops = self.clone();
        async move {
            let permit = admitted?;
            let runtime = ops.runtime.clone();
            super::detached(&runtime, async move {
                let _permit = permit;
                let _order = ops.keys.changes.lock().await;
                let _starts = ops.pairing_starts.lock().await;
                // Renewals issue with the CA: none runs while it changes.
                let _settings = ops.settings_writes.lock().await;
                ops.stop_pairing_now();
                // Fail closed first: every device loses access now, whatever happens next.
                let active: Vec<String> = ops
                    .state
                    .registry
                    .list()
                    .into_iter()
                    .filter(|d| d.revoked_at.is_none())
                    .map(|d| d.device_id)
                    .collect();
                for device in &active {
                    ops.revoke(device);
                }
                tracing::warn!(
                    count = active.len(),
                    "CA LOST PROCEDURE: every device was revoked; making a new Device CA and server key"
                );
                let now = whole(OffsetDateTime::now_utc());
                let parts = Arc::new(ops.state.identity.generate_replacement(now).map_err(|e| {
                    tracing::error!(error = %e, "no new Device CA could be made");
                    ChangeError::NotSaved("no key could be made".into())
                })?);
                let result = ops.write(ops.store.replace_device_ca(parts.clone(), now)).await;
                let done = match result {
                    Ok(done) => done,
                    Err(e) if e.nothing_written() => {
                        tracing::error!(error = %e, "the new Device CA was not saved; the devices stay revoked and the old keys stay");
                        return Err(ChangeError::NotSaved(e.to_string()));
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "it is unknown whether the new Device CA was saved; restart the bridge");
                        return Err(ChangeError::SaveUnknown(e.to_string()));
                    }
                };
                *ops.keys.pending() = None;
                if let Err(e) = ops.state.identity.install(&parts, now) {
                    tracing::error!(error = %e, "THE NEW DEVICE CA IS SAVED BUT NOT IN USE: restart the bridge");
                    ops.publish_key_notice();
                    return Err(ChangeError::SaveUnknown(e.to_string()));
                }
                ops.publish_key_notice();
                let cut = ops.saves.cut_all_for_key_change();
                let fingerprint = ops.state.identity.server_fingerprint();
                tracing::warn!(new = %fingerprint, revoked = active.len(), cut, "CA LOST PROCEDURE DONE: pair every phone again");
                Ok(KeysReplaced {
                    fingerprint,
                    revoked: active.len(),
                    behind: done.behind,
                })
            })
            .await
        }
    }
}

/// `server.keyAck` on [`Ops`].
pub(super) struct OpsKeyAcks(Weak<Ops>);

impl OpsKeyAcks {
    pub(super) fn new(ops: &Arc<Ops>) -> Arc<Self> {
        Arc::new(Self(Arc::downgrade(ops)))
    }
}

impl ServerKeyAcks for OpsKeyAcks {
    fn ack(&self, device_id: &str, fingerprint: &str) {
        let Some(ops) = self.0.upgrade() else {
            return;
        };
        let new =
            ops.keys.pending().as_ref().is_some_and(|a| {
                a.key.fingerprint() == fingerprint && !a.acked.contains(device_id)
            });
        if !new {
            return;
        }
        let Ok(permit) = ops.saves.admit(Work::Remote) else {
            return;
        };
        let (device, fp) = (device_id.to_owned(), fingerprint.to_owned());
        let runtime = ops.runtime.clone();
        runtime.spawn(async move {
            let _permit = permit;
            let _order = ops.keys.changes.lock().await;
            let still = ops
                .keys
                .pending()
                .as_ref()
                .is_some_and(|a| a.key.fingerprint() == fp);
            if !still {
                return;
            }
            match ops.write(ops.store.ack_server_key(&device, &fp)).await {
                Ok(_) | Err(StoreError::AnchorBehind(_)) => {
                    if let Some(a) = ops.keys.pending().as_mut()
                        && a.key.fingerprint() == fp
                    {
                        a.acked.insert(device);
                    }
                }
                Err(e) => {
                    tracing::warn!(device = %device, error = %e, "a phone's next-key confirmation was not saved");
                }
            }
        });
    }
}
