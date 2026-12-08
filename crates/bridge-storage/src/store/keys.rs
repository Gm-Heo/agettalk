//! Server key and Device CA changes in the store (SEC-KEY-*, PROTOCOL.md §1.4).
//!
//! Every private key stays protected by the OS key store, exactly like the key files: the next
//! server key, and the new keys of a committed change, are kept in the database as the bytes of a
//! key file ([`wrap_key`]), never in the clear.
//!
//! # One source of truth
//!
//! The identity row names the keys in use (their fingerprints). A change commits the new row
//! **together with** the new key files' bytes (`key_change.staged`), then replaces the files, then
//! clears `staged` in a second commit. Whatever is interrupted:
//! - before the first commit: nothing changed;
//! - after it: the start uses the staged keys (they win over the files, `check_existing`) and
//!   finishes the files ([`Store::finish_staged_keys`]); the old key is only gone from the disk
//!   once the file is replaced.
//!
//! So the database and the keys never disagree, and an unannounced key can never come from the
//! store: the only way to a new server key without the CA-lost procedure is the announced one.

use std::collections::BTreeSet;

use bridge_security::identity::{
    BridgeIdentity, IdentityParts, NextServerKey, SERVER_KEY_ACTIVATE_WITHIN_DAYS,
};
use bridge_security::rng::{b64std, b64std_decode};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use super::{
    KEYS, OpenError, Store, StoreCause, StoreError, fsutil, identity_row, unwrap_key, wrap_key,
};
use crate::db::{self, AuditEvent, AuditNote, KeyChange, NextKeyRow, StagedKeys};
use crate::protect::KeyPurpose;

/// The announced next server key, as loaded (SEC-KEY-04).
pub struct PendingServerKey {
    pub key: NextServerKey,
    pub prepared_at: OffsetDateTime,
    /// Phones keep the next pin until then.
    pub until: OffsetDateTime,
    /// Devices that said they keep the next pin.
    pub acked: BTreeSet<String>,
}

impl std::fmt::Debug for PendingServerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingServerKey")
            .field("key", &self.key)
            .field("prepared_at", &self.prepared_at)
            .field("until", &self.until)
            .field("acked", &self.acked.len())
            .finish()
    }
}

/// What a committed key change did. It is saved in every case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyChanged {
    /// The devices that were active and are revoked now, sorted (CA replacement only).
    pub revoked: Vec<String>,
    /// The key files were not all replaced yet (see the module docs); the next start does it.
    pub files_pending: bool,
    /// Saved, but the rollback protection is behind (`StoreError::AnchorBehind`).
    pub behind: bool,
}

impl Store {
    /// The answer to a key change's commit: saved (perhaps with the protection behind), then
    /// the files; or the commit's error, and nothing more.
    fn key_committed(
        &mut self,
        result: Result<(), StoreError>,
        revoked: Vec<String>,
    ) -> Result<KeyChanged, StoreError> {
        let behind = match result {
            Ok(()) => false,
            Err(StoreError::AnchorBehind(_)) => true,
            Err(e) => return Err(e),
        };
        Ok(KeyChanged {
            revoked,
            files_pending: self.finish_staged_keys().is_err(),
            behind,
        })
    }
}

const NEXT_PART: &str = "next server key";

fn unix(t: i64) -> Result<OffsetDateTime, StoreError> {
    OffsetDateTime::from_unix_timestamp(t).map_err(|_| StoreError::Refused("a time out of range"))
}

impl Store {
    /// The bytes of a key file for `secret`, base64.
    fn wrapped(&self, purpose: KeyPurpose, secret: &[u8]) -> Result<String, StoreError> {
        wrap_key(&*self.opts.protector, purpose, &self.store_id, secret)
            .map(|file| b64std(&file))
            .map_err(|_| {
                StoreError::NotSaved(StoreCause::temporary("a key could not be protected"))
            })
    }

    /// The announced next server key, unprotected. Called at the start.
    pub(super) fn pending_server_key(&self) -> Result<Option<PendingServerKey>, OpenError> {
        let Some(n) = &self.current.state.key_change.next else {
            return Ok(None);
        };
        let file = b64std_decode(&n.key).ok_or(OpenError::KeyMismatch(NEXT_PART))?;
        let (id, der) = unwrap_key(
            &*self.opts.protector,
            KeyPurpose::ServerTls,
            NEXT_PART,
            &file,
        )?;
        let key = NextServerKey::from_der(&der).map_err(|_| OpenError::KeyMismatch(NEXT_PART))?;
        if id != self.store_id || key.fingerprint() != n.spki {
            return Err(OpenError::KeyMismatch(NEXT_PART));
        }
        let time = |t| {
            OffsetDateTime::from_unix_timestamp(t).map_err(|_| OpenError::KeyMismatch(NEXT_PART))
        };
        Ok(Some(PendingServerKey {
            key,
            prepared_at: time(n.prepared_at)?,
            until: time(n.until)?,
            acked: n.acked.clone(),
        }))
    }

    /// Replace the key files from `key_change.staged`, then clear it. Nothing to do without a
    /// staged change. On an error the staged keys stay, and still win at the next start.
    pub fn finish_staged_keys(&mut self) -> Result<(), StoreError> {
        let Some(staged) = self.current.state.key_change.staged.clone() else {
            return Ok(());
        };
        self.ready()?;
        for (blob, part) in [(staged.server, KEYS[1].1), (staged.device_ca, KEYS[2].1)] {
            let Some(blob) = blob else {
                continue;
            };
            let file = Zeroizing::new(
                b64std_decode(&blob).ok_or(StoreError::Refused("a staged key is unreadable"))?,
            );
            fsutil::replace(&self.dir.join(part), &file)
                .map_err(|e| StoreError::NotSaved(StoreCause::io(&e)))?;
        }
        let mut next = self.current.state.clone();
        next.key_change.staged = None;
        self.commit(next, &[])
    }

    /// Announce `key` as the next server key until `until` (SEC-KEY-04), with a
    /// `server_key_prepared` entry in the same commit. `Refused` while one is announced.
    pub fn prepare_server_key(
        &mut self,
        key: &NextServerKey,
        at: OffsetDateTime,
        until: OffsetDateTime,
    ) -> Result<(), StoreError> {
        self.finish_staged_keys()?;
        self.ready()?;
        if (self.schema.len() as u32) < db::AI_ROOMS_SINCE {
            return Err(StoreError::Refused("a key change needs schema 5"));
        }
        if self.current.state.key_change.next.is_some() {
            return Err(StoreError::Refused(
                "a next server key is already announced",
            ));
        }
        if until <= at {
            return Err(StoreError::Refused("a time out of range"));
        }
        let fingerprint = key.fingerprint();
        if fingerprint == self.current.state.identity.server_spki {
            return Err(StoreError::Refused(
                "the next server key is the current one",
            ));
        }
        let wrapped = self.wrapped(KeyPurpose::ServerTls, &key.key_der())?;
        let mut next = self.current.state.clone();
        next.key_change.next = Some(NextKeyRow {
            spki: fingerprint.clone(),
            key: wrapped,
            prepared_at: at.unix_timestamp(),
            until: until.unix_timestamp(),
            acked: BTreeSet::new(),
        });
        self.commit_note(
            next,
            AuditNote {
                at,
                event: AuditEvent::ServerKeyPrepared,
                device_id: None,
                detail: Some(format!(
                    "next={fingerprint} until={}",
                    until.unix_timestamp()
                )),
            },
        )
    }

    /// Drop the announced next server key, with a `server_key_cancelled` entry. `Ok(false)`, and
    /// nothing written, if none is announced.
    pub fn cancel_server_key(&mut self, at: OffsetDateTime) -> Result<bool, StoreError> {
        self.ready()?;
        let Some(n) = &self.current.state.key_change.next else {
            return Ok(false);
        };
        let detail = format!("next={}", n.spki);
        let mut next = self.current.state.clone();
        next.key_change.next = None;
        self.commit_note(
            next,
            AuditNote {
                at,
                event: AuditEvent::ServerKeyCancelled,
                device_id: None,
                detail: Some(detail),
            },
        )?;
        Ok(true)
    }

    /// An active device said that it keeps the next pin `fingerprint`. `Ok(false)`, and nothing
    /// written, if that is not the announced key, the device is not active, or it is noted already.
    /// No audit entry (one per phone would only repeat the announcement).
    pub fn ack_server_key(
        &mut self,
        device_id: &str,
        fingerprint: &str,
    ) -> Result<bool, StoreError> {
        self.ready()?;
        let s = &self.current.state;
        let Some(n) = &s.key_change.next else {
            return Ok(false);
        };
        let active = s
            .devices
            .get(device_id)
            .is_some_and(|d| d.revoked_at.is_none());
        if n.spki != fingerprint || !active || n.acked.contains(device_id) {
            return Ok(false);
        }
        let mut next = s.clone();
        if let Some(n) = next.key_change.next.as_mut() {
            n.acked.insert(device_id.to_owned());
        }
        self.commit(next, &[])?;
        Ok(true)
    }

    /// Switch to the announced key `fingerprint` (SEC-KEY-05): the identity row names it and its
    /// file is staged in the same commit, with a `server_key_replaced` entry; then the file is
    /// replaced. `Refused`, and nothing written, if it is not the announced key or it was
    /// announced more than [`SERVER_KEY_ACTIVATE_WITHIN_DAYS`] ago.
    /// See [`KeyChanged`].
    pub fn activate_server_key(
        &mut self,
        fingerprint: &str,
        at: OffsetDateTime,
    ) -> Result<KeyChanged, StoreError> {
        self.finish_staged_keys()?;
        self.ready()?;
        let s = &self.current.state;
        let Some(n) = &s.key_change.next else {
            return Err(StoreError::Refused("no next server key is announced"));
        };
        if n.spki != fingerprint {
            return Err(StoreError::Refused("another next server key is announced"));
        }
        let deadline = unix(n.prepared_at)? + time::Duration::days(SERVER_KEY_ACTIVATE_WITHIN_DAYS);
        if at > deadline || at >= unix(n.until)? {
            return Err(StoreError::Refused(
                "the next server key was announced too long ago",
            ));
        }
        let acked = n
            .acked
            .iter()
            .filter(|d| s.devices.get(*d).is_some_and(|r| r.revoked_at.is_none()))
            .count();
        let detail = format!(
            "previous={} new={} acked={acked}",
            s.identity.server_spki, n.spki
        );
        let mut next = s.clone();
        next.identity.server_spki = n.spki.clone();
        next.key_change = KeyChange {
            next: None,
            staged: Some(StagedKeys {
                server: Some(n.key.clone()),
                device_ca: None,
            }),
        };
        let note = AuditNote {
            at,
            event: AuditEvent::ServerKeyReplaced,
            device_id: None,
            detail: Some(detail),
        };
        let result = self.commit_note(next, note);
        self.key_committed(result, Vec::new())
    }

    /// The CA-lost procedure (SEC-KEY-07), in one commit: the identity row names the new Device
    /// CA and server key in `parts` (their files staged), every active device is revoked (its
    /// grace certificate and the approval keys go too, as in `revoke_device`), an announced next
    /// key is dropped, with a `device_revoked` entry per device and one `device_ca_replaced`.
    /// Then the files are replaced. `Refused`, and nothing written, for parts of another bridge
    /// or that do not fit together.
    pub fn replace_device_ca(
        &mut self,
        parts: &IdentityParts,
        at: OffsetDateTime,
    ) -> Result<KeyChanged, StoreError> {
        // A change staged before is finished first, so its keys are never lost under the new ones.
        self.finish_staged_keys()?;
        self.ready()?;
        if parts.bridge_id != self.current.state.identity.bridge_id {
            return Err(StoreError::Refused("keys of another bridge"));
        }
        let identity = BridgeIdentity::restore(parts, &[], at)
            .map_err(|_| StoreError::Refused("the new keys do not fit together"))?;
        let row = identity_row(&identity);
        if row.server_spki == self.current.state.identity.server_spki
            || row.device_ca_spki == self.current.state.identity.device_ca_spki
        {
            return Err(StoreError::Refused("the new keys are not new"));
        }
        let server = self.wrapped(KeyPurpose::ServerTls, &parts.server_key_der)?;
        let ca = self.wrapped(KeyPurpose::DeviceCa, &parts.device_ca_key_der)?;
        let mut next = self.current.state.clone();
        let mut revoked = Vec::new();
        for (id, d) in next.devices.iter_mut() {
            if d.revoked_at.is_none() {
                d.revoked_at = Some(at);
                revoked.push(id.clone());
            }
        }
        next.cert_grace.clear();
        next.rooms.approval_keys.clear();
        let detail = format!("revoked={} server={}", revoked.len(), row.server_spki);
        next.identity = row;
        next.key_change = KeyChange {
            next: None,
            staged: Some(StagedKeys {
                server: Some(server),
                device_ca: Some(ca),
            }),
        };
        let not_saved = |e| StoreError::NotSaved(StoreCause::db(e));
        let mut entries = Vec::with_capacity(revoked.len() + 1);
        for id in &revoked {
            entries.push(
                db::encode_audit(at, AuditEvent::DeviceRevoked, Some(id.as_str()))
                    .map_err(not_saved)?,
            );
        }
        entries.push(
            db::encode_audit_detail(at, AuditEvent::DeviceCaReplaced, None, Some(&detail))
                .map_err(not_saved)?,
        );
        let result = self.try_commit_encoded(next, entries);
        let result = self.note(result);
        self.key_committed(result, revoked)
    }

    /// Whether key files of a committed change are still to be written.
    #[cfg(test)]
    pub(crate) fn key_files_pending(&self) -> bool {
        self.current.state.key_change.staged.is_some()
    }
}
