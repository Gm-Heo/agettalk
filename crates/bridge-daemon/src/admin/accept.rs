//! The accept loop and the first frame of each connection (A30.4).
//!
//! Every connection gets a task of its own at once. Nothing in the loop waits for a client.
//! LockNow is applied **before** its reply is written, uses no table, rate limit or session
//! place, and only short in-memory mutexes. If the reply then fails, the lock stays.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bridge_admin::proto::{
    BridgeId, FirstFrame, FirstReply, FrozenPersistence, HelloMismatch, HelloOk, LockAppliedFrame,
    LockEpoch, ProtocolVersion, Refused, RefusedCode, RequestId, SafeU64, StopAccepted,
    StopGracefully, SupportedVersions, Version,
};
use bridge_admin::transport::{AdminListener, PendingConn};

use super::{Shared, session};

/// The loop wakes at least this often, to beat the heartbeat that the health check reads.
const BEAT_EVERY: Duration = Duration::from_secs(1);

/// Runs until the process ends (or a test stops it). Owns the listener all along, so the pipe's
/// name stays taken. After an `AcceptError`, which is final, it stops accepting but keeps the
/// listener and goes on beating: the health check reports the problem as proven. It never stops
/// the daemon (A21, A30-가).
pub(super) async fn run(mut listener: AdminListener, shared: Arc<Shared>) {
    let mut failed = false;
    loop {
        shared.beat();
        if failed {
            tokio::select! {
                () = shared.stop.cancelled() => return,
                () = tokio::time::sleep(BEAT_EVERY) => continue,
            }
        }
        tokio::select! {
            () = shared.stop.cancelled() => return,
            // Cancel-safe: no instance or client is lost when the sleep wins.
            accepted = listener.accept() => match accepted {
                Ok(pending) => {
                    tokio::spawn(first_frame(pending, shared.clone()));
                }
                Err(e) => {
                    tracing::error!(
                        error = %e,
                        "the admin channel can't take new connections any more. Emergency locks \
                         can't arrive through it. Disconnect the network first, check what is \
                         saved, then restart the bridge gracefully. Nothing is done automatically"
                    );
                    shared.accept_failed.store(true, Ordering::Release);
                    failed = true;
                }
            },
            () = tokio::time::sleep(BEAT_EVERY) => {}
        }
    }
}

fn refused(code: RefusedCode) -> FirstReply {
    FirstReply::Refused(Refused { code })
}

fn version() -> Option<Version> {
    Version::new(env!("CARGO_PKG_VERSION")).ok()
}

/// One connection, from its first frame on.
async fn first_frame(pending: PendingConn, shared: Arc<Shared>) {
    let request = match pending.verify_after_first_read().await {
        Ok(request) => request,
        // "Not confirmed" for the client. Nothing ran.
        Err(e) => {
            tracing::debug!(error = %e, "an admin connection ended before its first frame");
            return;
        }
    };
    let run = shared.instance;
    let reply = match request.frame() {
        Err(_) => {
            let _ = request.refuse_unreadable().await;
            return;
        }
        Ok(FirstFrame::Hello(hello)) => {
            let protocol = hello.protocol;
            return hello_session(request, protocol, shared).await;
        }
        Ok(FirstFrame::LockNow(lock)) => lock_now(&shared, lock.request_id),
        Ok(FirstFrame::StopGracefully(stop)) => stop_gracefully(&shared, stop),
    };
    if let Err(e) = request.reply_as(run, &reply).await {
        tracing::warn!(error = %e, "an admin reply to a first frame was not sent completely");
    }
}

/// Applies the lock first. Then the only refusal is `internal`.
pub(super) fn lock_now(shared: &Shared, request_id: RequestId) -> FirstReply {
    let applied = {
        let Some(_admitted) = shared.admitted() else {
            return refused(RefusedCode::Internal);
        };
        shared.bridge.lock_now()
    };
    // Dropping it doesn't stop the save.
    let seq = applied.seq.and_then(|s| SafeU64::new(s).ok());
    let Some(seq) = seq else {
        return refused(RefusedCode::Internal);
    };
    FirstReply::LockApplied(LockAppliedFrame {
        request_id,
        instance_id: shared.instance,
        seq,
        lock_epoch: LockEpoch::from_daemon(applied.epoch.to_wire()),
        connections_cut: super::map::count_u32(applied.connections_cut),
        persistence: FrozenPersistence::from(applied.persistence),
    })
}

/// Starts the graceful shutdown of this run. It doesn't end the process itself: `run_to_end` in
/// `main.rs` does, once the shutdown is over (A30.5).
fn stop_gracefully(shared: &Shared, stop: &StopGracefully) -> FirstReply {
    if stop.instance_id != shared.instance {
        return refused(RefusedCode::InstanceChanged);
    }
    {
        let Some(_admitted) = shared.admitted() else {
            return refused(RefusedCode::Internal);
        };
        let _ = shared.bridge.begin_shutdown();
    }
    tracing::info!("a graceful shutdown was requested over the admin channel");
    match shared.next_seq() {
        Some(seq) => FirstReply::StopAccepted(StopAccepted {
            request_id: stop.request_id,
            instance_id: shared.instance,
            seq,
        }),
        None => refused(RefusedCode::Internal),
    }
}

async fn hello_session(
    request: bridge_admin::transport::FirstRequest,
    protocol: ProtocolVersion,
    shared: Arc<Shared>,
) {
    match hello(&shared, protocol) {
        Ok((hello, slot)) => match request.start_session(hello).await {
            Ok(session) => session::run(session, shared, slot).await,
            Err(e) => tracing::debug!(error = %e, "an admin session could not be started"),
        },
        Err(reply) => {
            let _ = request.reply_as(shared.instance, &reply).await;
        }
    }
}

/// `helloOk` with a place for the session, or the reply that refuses it.
fn hello(
    shared: &Shared,
    protocol: ProtocolVersion,
) -> Result<(HelloOk, tokio::sync::OwnedSemaphorePermit), FirstReply> {
    let run = shared.instance;
    let internal = || refused(RefusedCode::Internal);
    let daemon_version = version().ok_or_else(internal)?;
    if protocol != ProtocolVersion::V1 {
        let supported =
            SupportedVersions::new(vec![ProtocolVersion::V1]).map_err(|_| internal())?;
        return Err(FirstReply::HelloMismatch(HelloMismatch {
            supported,
            daemon_version,
            instance_id: run,
        }));
    }
    let slot = shared
        .sessions
        .clone()
        .try_acquire_owned()
        .map_err(|_| refused(RefusedCode::Busy))?;
    let (bridge_id, seq) = {
        let _admitted = shared.admitted().ok_or_else(internal)?;
        (
            BridgeId::parse(shared.bridge.bridge_id()),
            shared.next_seq(),
        )
    };
    let (Ok(bridge_id), Some(seq)) = (bridge_id, seq) else {
        return Err(internal());
    };
    let hello = HelloOk {
        protocol: ProtocolVersion::V1,
        daemon_version,
        instance_id: run,
        bridge_id,
        seq,
    };
    Ok((hello, slot))
}
