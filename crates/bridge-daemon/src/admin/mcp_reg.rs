//! CLI MCP registration over the admin pipe (P3g2; design ai-talk-orchestration.md §9, §13;
//! PROTOCOL §13.5). PC only: a phone never reaches these commands.
//!
//! - `mcpStatus`, `mcpDetect`, `mcpPreview`: reads (the store, the approved profile's files, the
//!   CLIs' config files). **Detection never runs anything** (`detect.rs`, `pe_version.rs`).
//! - `mcpFeatureSet`, `mcpPortSet`, `cliVerifiedSet`, `cliVerifiedRemove`: the owner's records,
//!   compare-and-set, audited.
//! - `mcpApply`, `mcpRemove`, `mcpRestore`: a CLI's own config file, through every gate of
//!   `logic.rs` (while the owner's `cli_reg_auto_apply` switch is off, its default, `mcpApply`
//!   answers with the manual guide).
//! - `mcpStaticTokenIssue`, `mcpStaticTokenRevoke`: an agent-bound read-only token; only its
//!   hash is kept, the value is shown once.
//!
//! The store and the token registry come in through [`McpRegEnv`], which `bridge.rs` provides
//! (`BridgeHandle::mcp_reg_env`); without it every command is `internal`.

mod detect;
mod files;
mod logic;
mod pe_version;
pub(crate) mod store;

#[cfg(all(test, any(windows, target_os = "linux", target_os = "macos")))]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use bridge_admin::proto::{Command, CommandResult};
use bridge_rooms::exec_profile::ExecProfileState;
use bridge_rooms::mcp_reg::AdapterId;

use self::logic::{Agent, Live, LiveProbe, adapter_of_kind};
#[cfg(test)]
pub(crate) use self::logic::browser_switches_off;
pub(crate) use self::logic::{
    McpRegEnv, World, browser_switches_digest, browser_switches_on,
    needed_switches, switches_off,
    default_home, lane_config,
};
use super::map::internal;
use crate::bridge::BridgeHandle;

type Task = Pin<Box<dyn Future<Output = CommandResult> + Send>>;

/// The agents, their running lanes and the lock, taken at once. `None`: the rooms' state is
/// poisoned.
fn world_of(bridge: &BridgeHandle) -> Option<World> {
    let g = bridge.rooms().lock()?;
    let agents = g
        .exec()
        .registry()
        .iter()
        .filter(|p| *p.state() != ExecProfileState::Disabled)
        .map(|p| Agent {
            id: p.id().to_owned(),
            name: p.spec().name.clone(),
            adapter: adapter_of_kind(&p.agent().adapter_kind),
            approved: *p.state() == ExecProfileState::Approved,
            spec: p.spec().clone(),
        })
        .collect();
    drop(g);
    let running = bridge
        .ai_activity()
        .unwrap_or_default()
        .into_iter()
        .filter(|a| a.phase.is_running())
        .map(|a| a.profile_id)
        .collect();
    let shared = bridge.shared();
    let live: LiveProbe = Arc::new(move || live_of(&shared));
    Some(World {
        agents,
        running,
        locked: bridge.is_emergency_locked(),
        live: Some(live),
    })
}

/// The MCP registration commands, answered once done or refused. `None`: another command.
pub(super) fn change(bridge: &BridgeHandle, cmd: &Command) -> Option<Task> {
    if !matches!(
        cmd,
        Command::McpStatus(_)
            | Command::McpFeatureSet(_)
            | Command::McpPortSet(_)
            | Command::CliVerifiedSet(_)
            | Command::CliVerifiedRemove(_)
            | Command::McpDetect(_)
            | Command::McpPreview(_)
            | Command::McpApply(_)
            | Command::McpRemove(_)
            | Command::McpRestore(_)
            | Command::McpStaticTokenIssue(_)
            | Command::McpStaticTokenRevoke(_)
    ) {
        return None;
    }
    // SEC-PROF-11 (a CLI that only updated itself is approved again, through the usual change
    // path), on its own task: the answer never waits for a measurement; an approval shows from
    // the next read on.
    match cmd {
        Command::McpDetect(r) | Command::McpPreview(r) => {
            bridge.exec_vendor_update_later(r.profile_id.as_str());
        }
        Command::McpStatus(_) => bridge.exec_vendor_sweep(),
        _ => {}
    }
    let (Some(env), Some(world)) = (bridge.mcp_reg_env(), world_of(bridge)) else {
        return Some(Box::pin(async { internal() }));
    };
    let cmd = cmd.clone();
    if self::logic::writes_files(&cmd) {
        // Admitted like any other configuration change (refused while shutting down or busy),
        // then run to its end on its own task: the pipe's time limit drops only the answer.
        let permit = match bridge.admit_config_change() {
            Ok(p) => p,
            Err(e) => {
                let r = super::config::change_error(&e);
                return Some(Box::pin(async move { r }));
            }
        };
        let done = self::logic::run_detached(env, world, cmd, permit);
        return Some(Box::pin(async move { done.await.unwrap_or_else(internal) }));
    }
    Some(Box::pin(async move {
        self::logic::run(&env, &world, &cmd)
            .await
            .unwrap_or_else(internal)
    }))
}

/// The lock and the CLIs with a running lane, read now (the probe of [`World::live`]). A lane
/// whose profile is not in the registry any more counts for every CLI (it can't be told).
fn live_of(bridge: &BridgeHandle) -> Option<Live> {
    let g = bridge.rooms().lock()?;
    let kinds: BTreeMap<String, Option<AdapterId>> = g
        .exec()
        .registry()
        .iter()
        .map(|p| (p.id().to_owned(), adapter_of_kind(&p.agent().adapter_kind)))
        .collect();
    drop(g);
    let locked = bridge.is_emergency_locked();
    let mut running = BTreeSet::new();
    for a in bridge.ai_activity().unwrap_or_default() {
        if !a.phase.is_running() {
            continue;
        }
        match kinds.get(&a.profile_id) {
            Some(Some(adapter)) => {
                running.insert(*adapter);
            }
            Some(None) => {}
            None => running.extend([AdapterId::Claude, AdapterId::Codex, AdapterId::Gemini]),
        }
    }
    Some(Live { locked, running })
}
