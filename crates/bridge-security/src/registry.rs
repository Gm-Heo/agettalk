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

pub trait DeviceRegistry: Send + Sync {
    fn get(&self, device_id: &str) -> Option<DeviceRecord>;
    fn list(&self) -> Vec<DeviceRecord>;

    /// The single authorization gate for a presented device certificate.
    fn check(
        &self,
        device_id: &str,
        serial_hex: &str,
        now: OffsetDateTime,
    ) -> Result<DeviceRecord, DeviceAuthError> {
        let rec = self.get(device_id).ok_or(DeviceAuthError::Unknown)?;
        if rec.revoked_at.is_some() {
            return Err(DeviceAuthError::Revoked);
        }
        if rec.cert_serial_hex != serial_hex {
            return Err(DeviceAuthError::SerialMismatch);
        }
        if now >= rec.not_after {
            return Err(DeviceAuthError::Expired);
        }
        Ok(rec)
    }
}

/// Read-only for everyone who shares it; see the module docs.
pub struct InMemoryDeviceRegistry {
    inner: RwLock<HashMap<String, DeviceRecord>>,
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
}

impl DeviceRegistry for InMemoryDeviceRegistry {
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
}
