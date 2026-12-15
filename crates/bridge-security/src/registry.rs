//! Registered device store. CA-signed alone is NOT sufficient: every connection and every
//! command re-checks registration, revocation, expiry and that the presented certificate serial
//! is the one currently bound to the device.
//!
//! STORAGE: [`DeviceRegistry`] is the read-only view every authorization check uses.
//! [`InMemoryDeviceRegistry`] is the live copy, loaded from `bridge-storage` at start. It can be
//! shared freely, because it has no mutators. Only its one [`RegistryWriter`] can change it. The
//! daemon keeps that inside its save tracking, which pairs each change with a durable write
//! (register: disk first; revoke: memory first, then disk).
//!
//! ```
//! use bridge_security::registry::{InMemoryDeviceRegistry, RegistryWriter};
//! let (registry, mut writer) = InMemoryDeviceRegistry::load([]);
//! let now = time::OffsetDateTime::now_utc();
//! writer.revoke("d", now);
//! ```
//! The shared registry cannot revoke or register. (Each example below differs from the one above
//! only in its last line, so nothing else can be what fails to compile.)
//! ```compile_fail,E0599
//! use bridge_security::registry::{InMemoryDeviceRegistry, RegistryWriter};
//! let (registry, mut writer) = InMemoryDeviceRegistry::load([]);
//! let now = time::OffsetDateTime::now_utc();
//! registry.revoke("d", now);
//! ```
//! ```compile_fail,E0599
//! use bridge_security::registry::{InMemoryDeviceRegistry, RegistryWriter};
//! let (registry, mut writer) = InMemoryDeviceRegistry::load([]);
//! let now = time::OffsetDateTime::now_utc();
//! registry.register(todo!());
//! ```
//! The writer cannot be copied, or made for a registry that already exists.
//! ```compile_fail,E0599
//! use bridge_security::registry::{InMemoryDeviceRegistry, RegistryWriter};
//! let (registry, mut writer) = InMemoryDeviceRegistry::load([]);
//! let now = time::OffsetDateTime::now_utc();
//! writer.clone().revoke("d", now);
//! ```
//! ```compile_fail,E0423
//! use bridge_security::registry::{InMemoryDeviceRegistry, RegistryWriter};
//! let (registry, mut writer) = InMemoryDeviceRegistry::load([]);
//! let now = time::OffsetDateTime::now_utc();
//! RegistryWriter(registry).revoke("d", now);
//! ```

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, RwLock};

use time::OffsetDateTime;

/// Server-assigned permissions (PROTOCOL.md §3.1).
pub mod perm {
    pub const ROOM_READ: &str = "room.read";
    pub const ROOM_WRITE: &str = "room.write";
    pub const ROOM_APPROVE: &str = "room.approve";
    pub const ROOM_CREATE: &str = "room.create";
    /// Approve, on the phone, that the Bridge types a saved login into an agent's browser
    /// (design `agent-browser.md` step 5). Never granted by default; the owner grants it on
    /// the PC.
    pub const BROWSER_CREDENTIAL: &str = "browser.credential";

    /// Default grant for a newly paired device. `room.create` is NOT granted by default.
    pub fn default_grant() -> Vec<String> {
        vec![ROOM_READ.into(), ROOM_WRITE.into(), ROOM_APPROVE.into()]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRecord {
    pub device_id: String,
    pub name: String,
    pub platform: String,
    pub cert_serial_hex: String,
    pub not_after: OffsetDateTime,
    pub registered_at: OffsetDateTime,
    pub revoked_at: Option<OffsetDateTime>,
    pub permissions: BTreeSet<String>,
    /// The fingerprint of the device key that was approved (`fingerprint::spki_fingerprint`:
    /// `sha256:` and base64url of the SHA-256 of its SubjectPublicKeyInfo), stored at
    /// registration. `None` for a device registered before it was stored (schema 1): unknown,
    /// never made up. Only for display (admin-gui.md 3.3); authentication uses the certificate.
    pub device_spki_fingerprint: Option<String>,
}

impl DeviceRecord {
    pub fn has(&self, permission: &str) -> bool {
        self.permissions.contains(permission)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DeviceAuthError {
    #[error("device not registered")]
    Unknown,
    #[error("device revoked")]
    Revoked,
    #[error("device certificate expired")]
    Expired,
    #[error("certificate serial is not the one bound to this device")]
    SerialMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RegistryError {
    #[error("device id already registered")]
    Duplicate,
}

/// The certificate a device had before its last renewal (PROTOCOL.md §1.3). It stays valid, next
/// to the new one, until its own `not_after` or until the device has used the new one
/// (confirmation), whichever comes first. At most one per device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertGrace {
    pub serial_hex: String,
    pub not_after: OffsetDateTime,
}

/// The record and grace certificate after a renewal that was requested over a connection
/// authenticated with `presented_serial`, or `None` if that renewal is not allowed:
/// * the device is revoked, or
/// * `presented_serial` is neither the current certificate nor the grace one.
///
/// Presenting the current certificate moves it to the grace slot (replacing an older grace one).
/// Presenting the grace certificate means the phone never stored the certificate of the last
/// renewal: that one is replaced and never valid again, and the grace certificate stays as it
/// is. So at most two certificates are ever valid, and one of them is always one the phone has.
/// Pure, so that memory (`RegistryWriter::renew`) and disk (`bridge-storage`) make the same
/// change. Expiry is checked by the caller (the connection was authorized just before).
pub fn renewal_transition(
    record: &DeviceRecord,
    grace: Option<&CertGrace>,
    presented_serial: &str,
    new_serial_hex: &str,
    new_not_after: OffsetDateTime,
) -> Option<(DeviceRecord, Option<CertGrace>)> {
    if record.revoked_at.is_some() || new_serial_hex.is_empty() {
        return None;
    }
    let next_grace = if record.cert_serial_hex == presented_serial {
        CertGrace {
            serial_hex: record.cert_serial_hex.clone(),
            not_after: record.not_after,
        }
    } else {
        match grace {
            Some(g) if g.serial_hex == presented_serial => g.clone(),
            _ => return None,
        }
    };
    // A new serial is never one this device has been given before (current or grace).
    if new_serial_hex == next_grace.serial_hex
        || new_serial_hex == record.cert_serial_hex
        || grace.is_some_and(|g| g.serial_hex == new_serial_hex)
    {
        return None;
    }
    let mut next = record.clone();
    next.cert_serial_hex = new_serial_hex.to_owned();
    next.not_after = new_not_after;
    Some((next, Some(next_grace)))
}

/// [`DeviceRegistry::check`] on one consistent view of a record and its grace certificate.
fn check_record(
    rec: Option<DeviceRecord>,
    grace: Option<&CertGrace>,
    serial_hex: &str,
    now: OffsetDateTime,
) -> Result<DeviceRecord, DeviceAuthError> {
    let rec = rec.ok_or(DeviceAuthError::Unknown)?;
    if rec.revoked_at.is_some() {
        return Err(DeviceAuthError::Revoked);
    }
    let not_after = if rec.cert_serial_hex == serial_hex {
        rec.not_after
    } else {
        match grace {
            // The certificate before the last renewal (SEC-RENEW-05).
            Some(g) if g.serial_hex == serial_hex => g.not_after,
            _ => return Err(DeviceAuthError::SerialMismatch),
        }
    };
    if now >= not_after {
        return Err(DeviceAuthError::Expired);
    }
    Ok(rec)
}

pub trait DeviceRegistry: Send + Sync {
    fn get(&self, device_id: &str) -> Option<DeviceRecord>;
    fn list(&self) -> Vec<DeviceRecord>;

    /// The certificate from before the device's last renewal, while it is still accepted.
    fn grace(&self, _device_id: &str) -> Option<CertGrace> {
        None
    }

    /// The single authorization gate for a presented device certificate: registered, not
    /// revoked, the serial is the device's current certificate (or its grace certificate), and
    /// that certificate has not expired.
    fn check(
        &self,
        device_id: &str,
        serial_hex: &str,
        now: OffsetDateTime,
    ) -> Result<DeviceRecord, DeviceAuthError> {
        check_record(
            self.get(device_id),
            self.grace(device_id).as_ref(),
            serial_hex,
            now,
        )
    }
}

/// Read-only for everyone who shares it; see the module docs.
pub struct InMemoryDeviceRegistry {
    inner: RwLock<HashMap<String, DeviceRecord>>,
    /// Grace certificates by device id. Always locked after `inner` (read or write), so that a
    /// check sees a record and its grace certificate from the same moment.
    grace: RwLock<HashMap<String, CertGrace>>,
}

/// The only way to change its registry. There is exactly one for each registry: it cannot be
/// cloned, and only [`InMemoryDeviceRegistry::load`] creates one.
pub struct RegistryWriter(Arc<InMemoryDeviceRegistry>);

impl InMemoryDeviceRegistry {
    /// A new registry that holds `devices`. Ids must be unique; only the first record of an id
    /// is kept.
    pub fn load(devices: impl IntoIterator<Item = DeviceRecord>) -> (Arc<Self>, RegistryWriter) {
        let mut map = HashMap::new();
        for d in devices {
            map.entry(d.device_id.clone()).or_insert(d);
        }
        let registry = Arc::new(Self {
            inner: RwLock::new(map),
            grace: RwLock::new(HashMap::new()),
        });
        (registry.clone(), RegistryWriter(registry))
    }
}

impl RegistryWriter {
    /// Memory only. The record must already be durable, unless it is revoked (see module docs).
    pub fn register(&mut self, record: DeviceRecord) -> Result<(), RegistryError> {
        let mut g = self.0.inner.write().unwrap_or_else(|p| p.into_inner());
        if g.contains_key(&record.device_id) {
            return Err(RegistryError::Duplicate);
        }
        g.insert(record.device_id.clone(), record);
        Ok(())
    }

    /// Memory only; takes effect for every later check (every command re-reads the record).
    /// Gives (`on`) or takes one permission of a device that is not revoked. Returns false and
    /// changes nothing for an unknown or revoked device. The caller persists the change: a grant
    /// only after it is on disk, a removal before its write.
    pub fn set_permission(&mut self, device_id: &str, permission: &str, on: bool) -> bool {
        let mut g = self.0.inner.write().unwrap_or_else(|p| p.into_inner());
        match g.get_mut(device_id) {
            Some(r) if r.revoked_at.is_none() => {
                if on {
                    r.permissions.insert(permission.to_owned());
                } else {
                    r.permissions.remove(permission);
                }
                true
            }
            _ => false,
        }
    }

    /// Memory only; takes effect for every later check. Returns true if the device existed and
    /// was not already revoked. The caller must also persist the revocation.
    pub fn revoke(&mut self, device_id: &str, now: OffsetDateTime) -> bool {
        let mut g = self.0.inner.write().unwrap_or_else(|p| p.into_inner());
        match g.get_mut(device_id) {
            Some(r) if r.revoked_at.is_none() => {
                r.revoked_at = Some(now);
                true
            }
            _ => false,
        }
    }

    /// Memory only, at start: the grace certificates that were stored with the records. One for
    /// a device that is not loaded is ignored.
    pub fn restore_grace(&mut self, grace: impl IntoIterator<Item = (String, CertGrace)>) {
        let g = self.0.inner.read().unwrap_or_else(|p| p.into_inner());
        let mut gr = self.0.grace.write().unwrap_or_else(|p| p.into_inner());
        for (id, c) in grace {
            if g.contains_key(&id) {
                gr.insert(id, c);
            }
        }
    }

    /// Memory only: [`renewal_transition`]. The caller writes the same change to disk **first**
    /// (it makes a new certificate valid). False, and nothing changed, if it is not allowed.
    pub fn renew(
        &mut self,
        device_id: &str,
        presented_serial: &str,
        new_serial_hex: &str,
        new_not_after: OffsetDateTime,
    ) -> bool {
        let mut g = self.0.inner.write().unwrap_or_else(|p| p.into_inner());
        let mut gr = self.0.grace.write().unwrap_or_else(|p| p.into_inner());
        let Some(rec) = g.get(device_id) else {
            return false;
        };
        let Some((next, next_grace)) = renewal_transition(
            rec,
            gr.get(device_id),
            presented_serial,
            new_serial_hex,
            new_not_after,
        ) else {
            return false;
        };
        g.insert(device_id.to_owned(), next);
        match next_grace {
            Some(c) => gr.insert(device_id.to_owned(), c),
            None => gr.remove(device_id),
        };
        true
    }

    /// Memory only: the device used its current certificate `serial_hex`, so its grace
    /// certificate is no longer accepted. The caller does this **before** the disk write (it
    /// takes validity away). True if a grace certificate was removed.
    pub fn confirm(&mut self, device_id: &str, serial_hex: &str) -> bool {
        let g = self.0.inner.read().unwrap_or_else(|p| p.into_inner());
        let mut gr = self.0.grace.write().unwrap_or_else(|p| p.into_inner());
        if g.get(device_id)
            .is_some_and(|r| r.cert_serial_hex == serial_hex)
        {
            return gr.remove(device_id).is_some();
        }
        false
    }
}

impl DeviceRegistry for InMemoryDeviceRegistry {
    fn grace(&self, device_id: &str) -> Option<CertGrace> {
        let _devices = self.inner.read().unwrap_or_else(|p| p.into_inner());
        self.grace
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(device_id)
            .cloned()
    }

    fn check(
        &self,
        device_id: &str,
        serial_hex: &str,
        now: OffsetDateTime,
    ) -> Result<DeviceRecord, DeviceAuthError> {
        let g = self.inner.read().unwrap_or_else(|p| p.into_inner());
        let gr = self.grace.read().unwrap_or_else(|p| p.into_inner());
        check_record(
            g.get(device_id).cloned(),
            gr.get(device_id),
            serial_hex,
            now,
        )
    }

    fn get(&self, device_id: &str) -> Option<DeviceRecord> {
        self.inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(device_id)
            .cloned()
    }

    fn list(&self) -> Vec<DeviceRecord> {
        self.inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::Duration;

    fn rec(id: &str, serial: &str, now: OffsetDateTime) -> DeviceRecord {
        DeviceRecord {
            device_id: id.into(),
            name: "phone".into(),
            platform: "android".into(),
            cert_serial_hex: serial.into(),
            not_after: now + Duration::days(90),
            registered_at: now,
            revoked_at: None,
            permissions: perm::default_grant().into_iter().collect(),
            device_spki_fingerprint: None,
        }
    }

    #[test]
    fn check_enforces_registration_revocation_serial_and_expiry() {
        let now = OffsetDateTime::now_utc();
        let (r, mut writer) = InMemoryDeviceRegistry::load([]);
        assert_eq!(
            r.check("d1", "aa", now).unwrap_err(),
            DeviceAuthError::Unknown
        );
        writer.register(rec("d1", "aa", now)).unwrap();
        assert!(r.check("d1", "aa", now).is_ok());
        assert_eq!(
            r.check("d1", "bb", now).unwrap_err(),
            DeviceAuthError::SerialMismatch
        );
        assert_eq!(
            r.check("d1", "aa", now + Duration::days(91)).unwrap_err(),
            DeviceAuthError::Expired
        );
        assert!(writer.revoke("d1", now));
        assert!(!writer.revoke("d1", now), "second revoke is a no-op");
        assert_eq!(
            r.check("d1", "aa", now).unwrap_err(),
            DeviceAuthError::Revoked
        );
        assert_eq!(
            writer.register(rec("d1", "cc", now)).unwrap_err(),
            RegistryError::Duplicate
        );
        assert!(!rec("x", "y", now).has(perm::ROOM_CREATE));
    }

    #[test]
    fn set_permission_only_for_active_devices() {
        let now = OffsetDateTime::now_utc();
        let (r, mut writer) = InMemoryDeviceRegistry::load([rec("d1", "aa", now)]);
        assert!(!r.get("d1").unwrap().has(perm::ROOM_CREATE));
        assert!(writer.set_permission("d1", perm::ROOM_CREATE, true));
        assert!(r.check("d1", "aa", now).unwrap().has(perm::ROOM_CREATE));
        assert!(writer.set_permission("d1", perm::ROOM_CREATE, false));
        assert!(!r.get("d1").unwrap().has(perm::ROOM_CREATE));
        assert!(r.get("d1").unwrap().has(perm::ROOM_READ));
        assert!(!writer.set_permission("nope", perm::ROOM_CREATE, true));
        writer.revoke("d1", now);
        assert!(!writer.set_permission("d1", perm::ROOM_CREATE, true));
        assert!(!r.get("d1").unwrap().has(perm::ROOM_CREATE));
    }

    /// SEC-RENEW-05: after a renewal both certificates work until the new one is used; then only
    /// the new one. The old one also ends at its own notAfter.
    #[test]
    fn sec_renew_05_old_certificate_until_confirmed_or_expired() {
        let now = OffsetDateTime::now_utc();
        let (r, mut writer) = InMemoryDeviceRegistry::load([rec("d1", "aa", now)]);
        let new_after = now + Duration::days(170);
        assert!(writer.renew("d1", "aa", "bb", new_after));
        assert_eq!(r.get("d1").unwrap().cert_serial_hex, "bb");
        assert!(r.check("d1", "aa", now).is_ok(), "old one in grace");
        assert!(r.check("d1", "bb", now).is_ok());
        assert_eq!(
            r.check("d1", "aa", now + Duration::days(91)).unwrap_err(),
            DeviceAuthError::Expired,
            "grace ends at the old notAfter"
        );
        assert!(r.check("d1", "bb", now + Duration::days(91)).is_ok());
        assert!(!writer.confirm("d1", "aa"), "only the current one confirms");
        assert!(writer.confirm("d1", "bb"));
        assert!(!writer.confirm("d1", "bb"), "once");
        assert_eq!(
            r.check("d1", "aa", now).unwrap_err(),
            DeviceAuthError::SerialMismatch
        );
        assert!(r.grace("d1").is_none());
    }

    /// SEC-RENEW-05: a renewal from the grace certificate (the phone never stored the last new
    /// one) replaces that one; at most two serials are ever valid.
    #[test]
    fn sec_renew_05_lost_certificate_is_replaced_not_stacked() {
        let now = OffsetDateTime::now_utc();
        let (r, mut writer) = InMemoryDeviceRegistry::load([rec("d1", "aa", now)]);
        let later = now + Duration::days(100);
        assert!(writer.renew("d1", "aa", "bb", later));
        assert!(writer.renew("d1", "aa", "cc", later));
        assert!(r.check("d1", "aa", now).is_ok());
        assert!(r.check("d1", "cc", now).is_ok());
        assert_eq!(
            r.check("d1", "bb", now).unwrap_err(),
            DeviceAuthError::SerialMismatch,
            "the lost one is dead"
        );
        // An unknown serial cannot renew; neither can the same serial twice.
        assert!(!writer.renew("d1", "zz", "dd", later));
        assert!(!writer.renew("d1", "cc", "aa", later));
        assert!(!writer.renew("nope", "aa", "dd", later));
    }

    /// SEC-RENEW-02: a revoked device can never renew, and its grace certificate is refused too.
    #[test]
    fn sec_renew_02_revoked_device_cannot_renew() {
        let now = OffsetDateTime::now_utc();
        let (r, mut writer) = InMemoryDeviceRegistry::load([rec("d1", "aa", now)]);
        assert!(writer.renew("d1", "aa", "bb", now + Duration::days(100)));
        writer.revoke("d1", now);
        assert!(!writer.renew("d1", "bb", "cc", now + Duration::days(100)));
        assert_eq!(
            r.check("d1", "aa", now).unwrap_err(),
            DeviceAuthError::Revoked
        );
        assert_eq!(
            r.check("d1", "bb", now).unwrap_err(),
            DeviceAuthError::Revoked
        );
    }

    #[test]
    fn restored_grace_is_accepted_only_for_loaded_devices() {
        let now = OffsetDateTime::now_utc();
        let (r, mut writer) = InMemoryDeviceRegistry::load([rec("d1", "bb", now)]);
        let grace = |s: &str| CertGrace {
            serial_hex: s.into(),
            not_after: now + Duration::days(3),
        };
        writer.restore_grace([("d1".into(), grace("aa")), ("d2".into(), grace("xx"))]);
        assert!(r.check("d1", "aa", now).is_ok());
        assert!(r.grace("d2").is_none());
    }
}
