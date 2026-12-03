//! Host-key trust (design §3.3 "호스트 키", threat T36).
//!
//! The trust store is filled **on the PC only**: [`MemoryHostKeyStore::trust`] and
//! [`MemoryHostKeyStore::approve_pending`] are PC/admin API (S5 wires them to the console and
//! later the admin GUI). The SSH adapter only calls [`HostKeyStore::check`] and
//! [`HostKeyStore::record_pending`].
//!
//! Rules:
//! - Keys are pinned per `(host as registered in the profile, port)`, by algorithm name and
//!   OpenSSH SHA-256 fingerprint (`SHA256:<base64, no padding>`).
//! - No trusted key → [`HostKeyVerdict::Unknown`]: the connection is aborted inside the key
//!   exchange, before any authentication request exists, and the key is recorded as pending.
//! - Trusted keys exist but none matches → [`HostKeyVerdict::Mismatch`]: aborted, never
//!   updated automatically. A server that switches to another algorithm also lands here.
//! - Nothing here learns a key without a PC call.

use std::collections::BTreeMap;
use std::sync::Mutex;

use russh::keys::{HashAlg, PublicKey};

/// Maximum pending (unapproved) keys kept for the PC to review.
pub const MAX_PENDING_HOST_KEYS: usize = 64;

/// A server host key as pinned: algorithm name and SHA-256 fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct HostKey {
    pub algorithm: String,
    /// OpenSSH form, e.g. `SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU`.
    pub fingerprint: String,
}

impl HostKey {
    pub fn from_public_key(key: &PublicKey) -> Self {
        HostKey {
            algorithm: key.algorithm().as_str().to_owned(),
            fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKeyVerdict {
    Trusted,
    Unknown,
    Mismatch,
}

/// A host key waiting for PC approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingHostKey {
    pub host: String,
    pub port: u16,
    pub key: HostKey,
}

/// Trust store used by the SSH adapter. Implementations must be fail-closed: any internal
/// error is `Unknown` or `Mismatch`, never `Trusted`.
pub trait HostKeyStore: Send + Sync {
    fn check(&self, host: &str, port: u16, key: &HostKey) -> HostKeyVerdict;
    /// Remember an unknown key so the PC can show it for approval (`hostkey.pending`).
    /// Returns `false` only when the pending queue is full and the key was **not** recorded
    /// (the connection then fails with [`crate::RemoteError::HostKeyPendingFull`]).
    fn record_pending(&self, host: &str, port: u16, key: &HostKey) -> bool;
    /// Keys trusted for `host:port`, used only to choose which host-key algorithms to offer.
    /// Fail-closed implementations may return nothing (russh's default order is then used and
    /// `check` still decides).
    fn trusted(&self, host: &str, port: u16) -> Vec<HostKey>;
}

type Endpoint = (String, u16);

#[derive(Debug, Default)]
struct Inner {
    trusted: BTreeMap<Endpoint, Vec<HostKey>>,
    pending: BTreeMap<Endpoint, HostKey>,
}

/// In-memory trust store. The daemon (S5) persists it as a `bridge-storage` record.
#[derive(Debug, Default)]
pub struct MemoryHostKeyStore {
    inner: Mutex<Inner>,
}

fn ep(host: &str, port: u16) -> Endpoint {
    (host.to_ascii_lowercase(), port)
}

impl MemoryHostKeyStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// PC only. Pin `key` for `host:port` (e.g. a fingerprint the owner compared by hand).
    pub fn trust(&self, host: &str, port: u16, key: HostKey) {
        let Ok(mut g) = self.inner.lock() else {
            return;
        };
        let e = ep(host, port);
        g.pending.remove(&e);
        let list = g.trusted.entry(e).or_default();
        if !list.contains(&key) {
            list.push(key);
        }
    }

    /// PC only. Approve the pending key of `host:port` if its full fingerprint equals
    /// `fingerprint`. Returns false (and trusts nothing) otherwise.
    pub fn approve_pending(&self, host: &str, port: u16, fingerprint: &str) -> bool {
        let Ok(mut g) = self.inner.lock() else {
            return false;
        };
        let e = ep(host, port);
        match g.pending.get(&e) {
            Some(k) if k.fingerprint == fingerprint => {
                let k = k.clone();
                g.pending.remove(&e);
                let list = g.trusted.entry(e).or_default();
                if !list.contains(&k) {
                    list.push(k);
                }
                true
            }
            _ => false,
        }
    }

    /// PC only. Forget every trusted key of `host:port` (key rotation is "forget, then
    /// approve the new one", never automatic).
    pub fn forget(&self, host: &str, port: u16) {
        if let Ok(mut g) = self.inner.lock() {
            g.trusted.remove(&ep(host, port));
        }
    }

    /// Keys waiting for PC approval.
    pub fn pending(&self) -> Vec<PendingHostKey> {
        let Ok(g) = self.inner.lock() else {
            return Vec::new();
        };
        g.pending
            .iter()
            .map(|((host, port), key)| PendingHostKey {
                host: host.clone(),
                port: *port,
                key: key.clone(),
            })
            .collect()
    }
}

impl HostKeyStore for MemoryHostKeyStore {
    fn check(&self, host: &str, port: u16, key: &HostKey) -> HostKeyVerdict {
        let Ok(g) = self.inner.lock() else {
            return HostKeyVerdict::Mismatch;
        };
        match g.trusted.get(&ep(host, port)) {
            None => HostKeyVerdict::Unknown,
            Some(list) if list.is_empty() => HostKeyVerdict::Unknown,
            Some(list) if list.contains(key) => HostKeyVerdict::Trusted,
            Some(_) => HostKeyVerdict::Mismatch,
        }
    }

    fn record_pending(&self, host: &str, port: u16, key: &HostKey) -> bool {
        let Ok(mut g) = self.inner.lock() else {
            return false;
        };
        let e = ep(host, port);
        if g.trusted.get(&e).is_some_and(|l| !l.is_empty()) {
            return true; // a mismatch is a warning, never a pending approval
        }
        if g.pending.len() >= MAX_PENDING_HOST_KEYS && !g.pending.contains_key(&e) {
            return false;
        }
        g.pending.insert(e, key.clone());
        true
    }

    fn trusted(&self, host: &str, port: u16) -> Vec<HostKey> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.trusted.get(&ep(host, port)).cloned())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(fp: &str) -> HostKey {
        HostKey {
            algorithm: "ssh-ed25519".into(),
            fingerprint: fp.into(),
        }
    }

    #[test]
    fn unknown_pending_then_pc_approval() {
        let s = MemoryHostKeyStore::new();
        assert_eq!(s.check("h", 22, &k("SHA256:a")), HostKeyVerdict::Unknown);
        s.record_pending("h", 22, &k("SHA256:a"));
        assert_eq!(s.pending().len(), 1);
        assert!(!s.approve_pending("h", 22, "SHA256:b"), "wrong fingerprint");
        assert_eq!(s.check("h", 22, &k("SHA256:a")), HostKeyVerdict::Unknown);
        assert!(s.approve_pending("H", 22, "SHA256:a"));
        assert!(s.pending().is_empty());
        assert_eq!(s.check("h", 22, &k("SHA256:a")), HostKeyVerdict::Trusted);
        assert_eq!(s.check("h", 2222, &k("SHA256:a")), HostKeyVerdict::Unknown);
        assert_eq!(s.check("h", 22, &k("SHA256:c")), HostKeyVerdict::Mismatch);
        assert!(s.record_pending("h", 22, &k("SHA256:c")));
        assert!(s.pending().is_empty(), "a changed key is never queued");
    }

    #[test]
    fn pending_queue_is_capped_and_says_so() {
        let s = MemoryHostKeyStore::new();
        for port in 0..MAX_PENDING_HOST_KEYS as u16 {
            assert!(s.record_pending("h", port, &k("SHA256:a")));
        }
        assert!(!s.record_pending("h", 9999, &k("SHA256:a")), "full");
        assert_eq!(s.pending().len(), MAX_PENDING_HOST_KEYS);
        // An endpoint already queued may still update its entry.
        assert!(s.record_pending("h", 0, &k("SHA256:b")));
    }
}
