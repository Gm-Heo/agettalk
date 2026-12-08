//! [`crate::renew::CertRenewal`] on [`Ops`]: the store, the registry writer and the Device CA.
//! See `renew.rs` for the order of a renewal.

use std::sync::{Arc, Mutex, Weak};

use bridge_security::device_cert::DevicePrincipal;
use bridge_security::registry::DeviceRegistry;
use bridge_security::renewal::{RenewError, RenewLimiter, check_renewal};
use bridge_storage::StoreError;
use time::OffsetDateTime;

use super::{Ops, detached};
use crate::renew::{CertRenewal, RenewFuture, RenewRefusal, Renewed};
use crate::saves::Work;

pub(super) struct OpsRenewer {
    ops: Weak<Ops>,
    /// Attempts per device (SEC-RENEW-06). A leaf mutex, never held across an `await`.
    limiter: Mutex<RenewLimiter>,
}

impl OpsRenewer {
    pub(super) fn new(ops: &Arc<Ops>) -> Arc<Self> {
        Arc::new(Self {
            ops: Arc::downgrade(ops),
            limiter: Mutex::new(RenewLimiter::policy()),
        })
    }

    fn try_acquire(&self, device_id: &str) -> bool {
        self.limiter
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .try_acquire(device_id, std::time::Instant::now())
    }
}

impl CertRenewal for OpsRenewer {
    fn renew(&self, principal: DevicePrincipal, csr_der: Vec<u8>) -> RenewFuture {
        let Some(ops) = self.ops.upgrade() else {
            return Box::pin(async { Err(RenewRefusal::Failed) });
        };
        // Counted before anything else that costs: a device can't make the CA sign without end.
        if !self.try_acquire(&principal.device_id) {
            tracing::warn!(device = %principal.device_id, "certificate renewal refused: rate limit");
            return Box::pin(async { Err(RenewRefusal::RateLimited) });
        }
        let permit = match ops.saves.admit(Work::Config) {
            Ok(p) => p,
            Err(_) => return Box::pin(async { Err(RenewRefusal::Failed) }),
        };
        let runtime = ops.runtime.clone();
        Box::pin(detached(&runtime, async move {
            let _permit = permit;
            // One device write at a time (with permissions and network settings).
            let _order = ops.settings_writes.lock().await;
            renew(&ops, &principal, &csr_der).await
        }))
    }

    fn confirm(&self, principal: &DevicePrincipal) {
        let Some(ops) = self.ops.upgrade() else {
            return;
        };
        let id = &principal.device_id;
        let current = ops
            .state
            .registry
            .get(id)
            .is_some_and(|r| r.cert_serial_hex == principal.serial_hex);
        if !current || ops.state.registry.grace(id).is_none() {
            return;
        }
        // Admitted first, so that memory and disk change together; if not, the next connection
        // tries again (the grace certificate is accepted until then, as before).
        let Ok(permit) = ops.saves.admit(Work::Config) else {
            return;
        };
        if !ops.saves.confirm_renewal(id, &principal.serial_hex) {
            return;
        }
        tracing::info!(device = %id, "renewed certificate in use; the previous one is no longer accepted");
        let (id, serial) = (id.clone(), principal.serial_hex.clone());
        let task_ops = ops.clone();
        drop(detached(&ops.runtime, async move {
            let _permit = permit;
            let _order = task_ops.settings_writes.lock().await;
            let call = task_ops.store.confirm_device_cert(&id, &serial);
            match task_ops.write(call).await {
                Ok(_) | Err(StoreError::AnchorBehind(_)) => {}
                // Memory already refuses the old certificate. After a restart it would be
                // accepted again until its notAfter, or until the next confirmation.
                Err(e) => {
                    tracing::warn!(device = %id, error = %e, "the confirmation of a renewed certificate was not saved")
                }
            }
        }));
    }
}

async fn renew(
    ops: &Arc<Ops>,
    principal: &DevicePrincipal,
    csr_der: &[u8],
) -> Result<Renewed, RenewRefusal> {
    let device_id = &principal.device_id;
    let now = OffsetDateTime::now_utc();
    // The gates of every command, again: the request may have waited for the order mutex.
    let record = ops
        .state
        .authorize(principal, now)
        .map_err(RenewRefusal::Access)?;
    let csr = check_renewal(principal, &record, csr_der, now).map_err(|e| {
        tracing::warn!(device = %device_id, error = %e, "certificate renewal refused");
        match e {
            RenewError::NotDue => RenewRefusal::NotDue,
            RenewError::KeyMismatch => RenewRefusal::KeyMismatch,
            RenewError::Csr(_) => RenewRefusal::BadCsr,
        }
    })?;
    let key = csr.public_key().map_err(|_| RenewRefusal::BadCsr)?;
    let issued = ops
        .state
        .identity
        .device_ca()
        .issue_device_cert(
            device_id,
            &key,
            now,
            bridge_security::policy::DEVICE_CERT_LIFETIME,
        )
        .map_err(|_| RenewRefusal::Failed)?;
    // Disk first: it makes a certificate valid.
    let call = ops.store.renew_device_cert(
        device_id,
        &principal.serial_hex,
        &issued.serial_hex,
        issued.not_after,
        now,
    );
    match ops.write(call).await {
        Ok(()) | Err(StoreError::AnchorBehind(_)) => {}
        Err(e) => {
            // Not delivered. If it was written after all, the presented certificate is its
            // grace certificate after the next start, so the phone keeps working.
            tracing::error!(device = %device_id, error = %e, "a certificate renewal was not saved");
            return Err(RenewRefusal::Failed);
        }
    }
    if !ops.saves.apply_renewal(
        device_id,
        &principal.serial_hex,
        &issued.serial_hex,
        issued.not_after,
    ) {
        tracing::warn!(device = %device_id, "a renewed certificate was saved for a device that changed meanwhile");
        return Err(RenewRefusal::Failed);
    }
    // Locked or revoked while this was written: nothing is handed out.
    ops.state
        .authorize(principal, OffsetDateTime::now_utc())
        .map_err(RenewRefusal::Access)?;
    tracing::info!(device = %device_id, serial = %issued.serial_hex, "device certificate renewed");
    Ok(Renewed {
        cert_der: issued.cert_der.to_vec(),
        ca_cert_der: ops.state.identity.device_ca().cert_der().to_vec(),
        not_after: issued.not_after,
    })
}
