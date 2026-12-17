//! The AI talk group's admin commands (G5, PROTOCOL §12.5, design ai-talk-group.md §1.2-§1.5):
//! the root folder, the agents' handle, kind, icon, model and MCP permission (`mcp`, inside the
//! digest with the model: `execProfileModelSet`), the model table, the agents and the project
//! folders.
//!
//! The agent changes go through the execution profiles' own plan and write
//! (`rooms/exec.rs`, `Kind::Content` and `Kind::Agent`), so the digest rules, the emergency
//! lock, the audit entry and the end of the sessions are the same as for any profile change.
//!
//! **Never answered, logged or audited:** the path of an icon file.
//!
//! Icons: `aiAgentIconSet` / `aiAgentIconClear` change only the icon (`ExecChange::icon`, merged
//! into the metadata as it is when the change runs), so a concurrent `execProfileAgentSet` is
//! never undone. Every path that stores, references or collects a custom icon
//! (`aiAgentIconSet`, `aiAgentIconClear`, `execProfileAgentSet`) runs under the bridge's icon
//! lock (`BridgeHandle::ai_icons_lock`): the clean-up of unused icons can never remove an icon
//! another change has just stored and is about to reference.
//!
//! Admission: the session's `admitted()` guard (a `std` read guard, which can't be held across
//! an `.await`) only covers building the task here; it is dropped before the task is first
//! polled. Each change is admitted again when it runs, by the save permit it takes
//! (`pc_admin::admitted`, `Work::Config`), which refuses once the shutdown began, and the permit
//! then lives until the change is on disk. A task polled late is therefore refused
//! (`ShuttingDown`), never run past the close. Reads take no permit and change nothing.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;

use bridge_admin::proto::{
    AI_MODEL_ARGS_MAX, AgentHandle, AgentIconRef, AgentIconSource, AiAdapterKind, AiAgentIconSaved,
    AiCwdPolicy, AiMcpAccess, AiModelCatalog, AiModelCatalogGet, AiParticipantState,
    AiParticipantView, AiParticipantsPage, AiProjectName, AiProjectsPage, AiRootForbidden,
    AiRootRefusal, AiRootRefused, AiRootReview, AiRootWarning, AiSettingsSaved, AiSettingsView,
    Bounded, Command, CommandResult, ConfigDone, ConfigSave, ConfigSaved, ConfirmText, DisplayName,
    ExecModelReview, ExecModelSwitchesOff, ExecPath, ExecProfileId, ExecProfileRef, McpFeature,
    ModelArg, ModelName,
    OkResult, SafeU64,
};
use bridge_os::chat_root::RootWarning;
use bridge_rooms::exec_profile::{CwdPolicy, ExecAgentContent, McpAccess, model_info};
use bridge_rooms::features::Feature;
use bridge_rooms::talk::AdapterKind;
use bridge_storage::exec_profiles::ExecAgentRecord;

use super::config::{change_error, exec_confirm, sha_bytes, sha_text};
use super::map::internal;
use crate::bridge::BridgeHandle;
use crate::bridge::ai_admin::AiRootOutcome;
use crate::rooms::ChangeError;
use crate::rooms::exec::{ExecChange, ExecDone, ExecOutcome, ExecReview};

type Task = Pin<Box<dyn Future<Output = CommandResult> + Send>>;

// ------------------------------------------------------------------ conversions

pub(super) fn wire_kind(k: AdapterKind) -> AiAdapterKind {
    match k {
        AdapterKind::Generic => AiAdapterKind::Generic,
        AdapterKind::Claude => AiAdapterKind::Claude,
        AdapterKind::Codex => AiAdapterKind::Codex,
        AdapterKind::Gemini => AiAdapterKind::Gemini,
    }
}

pub(super) fn kind_of(k: AiAdapterKind) -> AdapterKind {
    match k {
        AiAdapterKind::Generic => AdapterKind::Generic,
        AiAdapterKind::Claude => AdapterKind::Claude,
        AiAdapterKind::Codex => AdapterKind::Codex,
        AiAdapterKind::Gemini => AdapterKind::Gemini,
    }
}

fn wire_policy(p: CwdPolicy) -> AiCwdPolicy {
    match p {
        CwdPolicy::Choices => AiCwdPolicy::Choices,
        CwdPolicy::Root => AiCwdPolicy::Root,
    }
}

fn policy_of(p: AiCwdPolicy) -> CwdPolicy {
    match p {
        AiCwdPolicy::Choices => CwdPolicy::Choices,
        AiCwdPolicy::Root => CwdPolicy::Root,
    }
}

/// The stored MCP permission on the wire: off is `{on:false, rw:false}`. `rw` is passed through
/// as stored (it has no effect since 2026-12-10; the PC sends it back unchanged so a profile
/// keeps its digest).
fn wire_mcp(m: Option<McpAccess>) -> AiMcpAccess {
    match m {
        Some(m) if m.on => AiMcpAccess {
            on: true,
            rw: m.rw,
            browser: m.browser,
            desktop: m.desktop,
        },
        _ => AiMcpAccess::OFF,
    }
}

/// The asked MCP permission: off (`on:false`) is `None`, the one stored form. `rw` without `on`
/// never decodes (`AiMcpAccess::check`).
fn mcp_of(m: AiMcpAccess) -> Option<McpAccess> {
    m.on.then_some(McpAccess {
        on: true,
        rw: m.rw,
        browser: m.browser,
        desktop: m.desktop,
    })
}

fn wire_args(a: &Option<Vec<String>>) -> Option<Option<Bounded<ModelArg, AI_MODEL_ARGS_MAX>>> {
    match a {
        None => Some(None),
        Some(v) => Some(Some(
            Bounded::new(
                v.iter()
                    .map(|x| ModelArg::new(x.clone()).ok())
                    .collect::<Option<Vec<_>>>()?,
            )
            .ok()?,
        )),
    }
}

fn wire_model(m: &Option<String>) -> Option<Option<ModelName>> {
    match m {
        None => Some(None),
        Some(m) => Some(Some(ModelName::new(m.clone()).ok()?)),
    }
}

fn root_refused(code: &str, forbidden: Option<&str>) -> Option<AiRootRefused> {
    let reason = match code {
        "root_not_absolute" => AiRootRefusal::RootNotAbsolute,
        "root_not_directory" => AiRootRefusal::RootNotDirectory,
        "root_forbidden" => AiRootRefusal::RootForbidden,
        "root_unsafe_owner" => AiRootRefusal::RootUnsafeOwner,
        "root_unsafe_mode" => AiRootRefusal::RootUnsafeMode,
        "root_changed" => AiRootRefusal::RootChanged,
        "root_unavailable" => AiRootRefusal::RootUnavailable,
        _ => return None,
    };
    let forbidden = match forbidden {
        None => None,
        Some(f) => Some(match f {
            "device" => AiRootForbidden::Device,
            "network" => AiRootForbidden::Network,
            "filesystem_root" => AiRootForbidden::FilesystemRoot,
            "home" => AiRootForbidden::Home,
            "contains_home" => AiRootForbidden::ContainsHome,
            "data_dir" => AiRootForbidden::DataDir,
            "install_dir" => AiRootForbidden::InstallDir,
            "system_dir" => AiRootForbidden::SystemDir,
            "link" => AiRootForbidden::Link,
            "ai_cli_config" => AiRootForbidden::AiCliConfig,
            _ => return None,
        }),
    };
    Some(AiRootRefused { reason, forbidden })
}

fn wire_warning(w: RootWarning) -> AiRootWarning {
    match w {
        RootWarning::OwnerNotCurrentUser => AiRootWarning::OwnerNotCurrentUser,
        RootWarning::CanonicalDiffers => AiRootWarning::CanonicalDiffers,
        RootWarning::SensitiveFolder => AiRootWarning::SensitiveFolder,
    }
}

fn saved(behind: bool, change: ConfigDone) -> CommandResult {
    let save = if behind {
        ConfigSave::SavedRollbackProtectionBehind
    } else {
        ConfigSave::Saved
    };
    CommandResult::Ok(OkResult::ConfigSaved(ConfigSaved { change, save }))
}

fn profile_ref(id: &str) -> Option<ExecProfileRef> {
    Some(ExecProfileRef {
        profile_id: ExecProfileId::new(id.to_owned()).ok()?,
    })
}

// ------------------------------------------------------------------ reads

/// `aiModelCatalogGet`: the built-in table (**unverified**). Reads nothing else.
pub(super) fn model_catalog(c: &AiModelCatalogGet) -> CommandResult {
    let info = model_info(kind_of(c.adapter_kind));
    let suggested = info
        .suggested_models
        .iter()
        .map(|m| ModelName::new(*m).ok())
        .collect::<Option<Vec<_>>>();
    let defaults = info
        .default_model_args
        .map(|t| t.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
    let (Some(suggested), Some(default_model_args)) = (suggested, wire_args(&defaults)) else {
        return internal();
    };
    let Ok(suggested_models) = Bounded::new(suggested) else {
        return internal();
    };
    CommandResult::Ok(OkResult::AiModelCatalog(AiModelCatalog {
        adapter_kind: c.adapter_kind,
        suggested_models,
        default_model_args,
        catalog_refresh: info.catalog_refresh,
        // Nothing in the table was checked against the real CLIs.
        verified: false,
    }))
}

/// One profile as an agent. `None` if a value can't be sent.
fn participant_view(
    p: &crate::rooms::exec::ExecProfileView<'_>,
    participant: bool,
) -> Option<AiParticipantView> {
    let a = p.agent();
    let c = p.content();
    Some(AiParticipantView {
        profile_id: ExecProfileId::new(p.id().to_owned()).ok()?,
        name: DisplayName::new(p.spec().name.clone()).ok()?,
        handle: match &a.handle {
            None => None,
            Some(h) => Some(AgentHandle::new(h.clone()).ok()?),
        },
        adapter_kind: wire_kind(AdapterKind::parse(&a.adapter_kind)?),
        icon: match &a.icon {
            None => None,
            Some(i) => Some(AgentIconRef::new(i.clone()).ok()?),
        },
        cwd_policy: wire_policy(c.cwd_policy),
        model: wire_model(&c.model)?,
        model_args: wire_args(&c.model_args)?,
        mcp: wire_mcp(c.mcp),
        digest: sha_text(&p.digest())?,
        participant,
        state: AiParticipantState::Unknown,
    })
}

/// `aiParticipantsList`: every profile that is not disabled, with its agent part. Which are in
/// the group is read from the store first.
fn participants(bridge: &BridgeHandle) -> Task {
    let bridge = bridge.shared();
    // SEC-PROF-11 on its own task: a CLI that only updated itself shows approved next time.
    bridge.exec_vendor_sweep();
    Box::pin(async move {
        let invited = match bridge.ai_participant_ids().await {
            Ok(ids) => ids,
            Err(_) => return internal(),
        };
        let Some(g) = bridge.rooms().lock() else {
            return internal();
        };
        let mut items = Vec::new();
        let mut omitted = 0u32;
        for p in g.exec().registry().iter() {
            if *p.state() == bridge_rooms::exec_profile::ExecProfileState::Disabled {
                continue;
            }
            match participant_view(&p, invited.contains(p.id())) {
                Some(v) if items.len() < bridge_admin::proto::AI_PARTICIPANTS_MAX => items.push(v),
                _ => omitted = omitted.saturating_add(1),
            }
        }
        drop(g);
        match Bounded::new(items) {
            Ok(items) => CommandResult::Ok(OkResult::AiParticipants(AiParticipantsPage {
                items,
                omitted,
            })),
            Err(_) => internal(),
        }
    })
}

/// `aiSettingsGet`, from the store.
fn settings(bridge: &BridgeHandle) -> Task {
    let bridge = bridge.shared();
    Box::pin(async move {
        match bridge.ai_settings().await {
            Ok(None) => CommandResult::Ok(OkResult::AiSettings(AiSettingsView {
                root_path: None,
                revision: SafeU64::saturating(0),
            })),
            Ok(Some(s)) => match (ExecPath::new(s.root_canonical), SafeU64::new(s.revision)) {
                (Ok(p), Ok(revision)) => CommandResult::Ok(OkResult::AiSettings(AiSettingsView {
                    root_path: Some(p),
                    revision,
                })),
                _ => internal(),
            },
            Err(_) => internal(),
        }
    })
}

/// `aiProjectsList`: the names under the saved root (checked again: identity and owner).
fn projects(bridge: &BridgeHandle) -> Task {
    let bridge = bridge.shared();
    Box::pin(async move {
        let page =
            |root_set, refused, names: Vec<AiProjectName>, truncated| match Bounded::new(names) {
                Ok(names) => CommandResult::Ok(OkResult::AiProjects(AiProjectsPage {
                    root_set,
                    refused,
                    names,
                    truncated,
                })),
                Err(_) => internal(),
            };
        match bridge.ai_projects().await {
            Err(_) => internal(),
            Ok(None) => page(false, None, vec![], false),
            Ok(Some(Err(e))) => {
                let (code, forbidden) = crate::bridge::ai_admin::root_refusal(&e);
                match root_refused(code, forbidden) {
                    Some(r) => page(true, Some(r.reason), vec![], false),
                    None => internal(),
                }
            }
            Ok(Some(Ok(list))) => {
                let mut truncated = list.truncated;
                let names: Vec<AiProjectName> = list
                    .entries
                    .into_iter()
                    .filter_map(|e| {
                        let n = AiProjectName::new(e.name).ok();
                        truncated |= n.is_none();
                        n
                    })
                    .take(bridge_admin::proto::AI_PROJECTS_MAX)
                    .collect();
                page(true, None, names, truncated)
            }
        }
    })
}

// ------------------------------------------------------------------ changes

/// The agent part of a profile that is not disabled, as it is now: `(digest, meta, content)`.
fn current(
    bridge: &BridgeHandle,
    id: &str,
) -> Result<([u8; 32], ExecAgentRecord, ExecAgentContent), ChangeError> {
    let g = bridge.rooms().lock().ok_or(ChangeError::Internal)?;
    let p = g
        .exec()
        .registry()
        .get(id)
        .filter(|p| *p.state() != bridge_rooms::exec_profile::ExecProfileState::Disabled)
        .ok_or(ChangeError::NotFound)?;
    Ok((p.digest(), p.agent().clone(), p.content().clone()))
}

/// The agent content that `execProfileModelSet` asks for. `modelArgs: null` with a model is
/// the adapter kind's default template; a kind without one (`generic`) must send its own
/// (`InvalidProfile`). Without a model there is no template.
pub(super) fn requested_content(
    m: &bridge_admin::proto::ExecProfileModelSet,
    adapter_kind: &str,
) -> Result<ExecAgentContent, ChangeError> {
    let model = m.model.as_ref().map(|x| x.as_str().to_owned());
    let model_args = match (&model, &m.model_args) {
        (None, _) => None,
        (Some(_), Some(t)) => Some(t.as_slice().iter().map(|a| a.as_str().to_owned()).collect()),
        (Some(_), None) => {
            let kind = AdapterKind::parse(adapter_kind).ok_or(ChangeError::InvalidProfile)?;
            Some(
                bridge_rooms::exec_profile::default_model_args(kind)
                    .ok_or(ChangeError::InvalidProfile)?,
            )
        }
    };
    let content = ExecAgentContent {
        cwd_policy: policy_of(m.cwd_policy),
        model,
        model_args,
        mcp: mcp_of(m.mcp),
    };
    bridge_rooms::exec_profile::check_agent_content(&content)
        .map_err(|_| ChangeError::InvalidProfile)?;
    Ok(content)
}

/// An owner switch of the agent browser or the desktop VM on the wire.
fn wire_feature(f: Feature) -> Option<McpFeature> {
    Some(match f {
        Feature::McpServer => McpFeature::McpServer,
        Feature::McpBrowser => McpFeature::McpBrowser,
        Feature::BrowserCredentials => McpFeature::BrowserCredentials,
        Feature::BrowserLiveView => McpFeature::BrowserLiveView,
        Feature::McpDesktop => McpFeature::McpDesktop,
        Feature::DesktopLiveView => McpFeature::DesktopLiveView,
        _ => return None,
    })
}

/// The review of an agent content change as its wire answer. `features_on`: the owner
/// switches the confirmed change also turns on (bound by the review's digest).
fn model_review(r: &ExecReview, features_on: &[Feature]) -> Option<ExecModelReview> {
    let a = r.agent.as_ref()?;
    let features_on = features_on
        .iter()
        .map(|f| wire_feature(*f))
        .collect::<Option<Vec<_>>>()?;
    Some(ExecModelReview {
        profile_id: ExecProfileId::new(r.profile_id.clone()?).ok()?,
        name: DisplayName::new(r.spec.name.clone()).ok()?,
        old_cwd_policy: wire_policy(a.old.cwd_policy),
        old_model: wire_model(&a.old.model)?,
        old_model_args: wire_args(&a.old.model_args)?,
        cwd_policy: wire_policy(a.new.cwd_policy),
        model: wire_model(&a.new.model)?,
        model_args: wire_args(&a.new.model_args)?,
        old_mcp: wire_mcp(a.old.mcp),
        mcp: wire_mcp(a.new.mcp),
        // A review that keeps the content (only turning switches on) ends nothing.
        sessions_end: a.old != a.new,
        features_on: Bounded::new(features_on).ok()?,
        word: ConfirmText::new(r.word).ok()?,
        review: sha_text(&r.review)?,
    })
}

/// Run an agent change through the execution profiles' plan and write.
fn exec_task(
    bridge: &BridgeHandle,
    change: ExecChange,
    done: impl FnOnce(&str) -> Option<ConfigDone> + Send + 'static,
) -> Task {
    exec_task_with(bridge, change, Vec::new(), done)
}

/// [`exec_task`] for a change whose review lists `features_on`.
fn exec_task_with(
    bridge: &BridgeHandle,
    change: ExecChange,
    features_on: Vec<Feature>,
    done: impl FnOnce(&str) -> Option<ConfigDone> + Send + 'static,
) -> Task {
    let task = bridge.exec_change(change);
    Box::pin(async move {
        match task.await {
            Ok(ExecDone::Review(r)) => match model_review(&r, &features_on) {
                Some(v) => CommandResult::Ok(OkResult::ExecModelReview(v)),
                None => internal(),
            },
            Ok(ExecDone::Changed {
                outcome: ExecOutcome::ContentSet(id) | ExecOutcome::AgentSet(id),
                protection_behind,
            }) => match done(&id) {
                Some(change) => saved(protection_behind, change),
                None => internal(),
            },
            Ok(ExecDone::Changed { .. }) => internal(),
            Err(e) => change_error(&e),
        }
    })
}


/// `execProfileModelSet` whose content has the agent browser on (owner decision 2026-12-17: one
/// action). While any owner switch the browser needs is off (`mcp_server`, `mcp_browser`,
/// `browser_credentials`, `browser_live_view`; they are global, every agent's), the change is
/// always reviewed (the word `재승인`), also when the profile already had the browser on, and
/// the review lists them (`featuresOn`) and binds them with the switches' revision, so a switch
/// that changed before the confirmation is a new review, never silently another set. Once the
/// confirmed change is saved, exactly those switches are turned on: one audited write
/// (`mcpFeatureChanged`), applied at once to the live gate and the MCP listener. No second
/// confirmation. If they could not be turned on (store error, conflict, the emergency lock came
/// on) the answer says so (`execProfileModelSavedSwitchesOff`), never a plain success.
/// Switching the browser off turns no switch off.
///
/// The save and the switch write run as one detached task: the session's change limit drops
/// only the wait for the answer, never the switch write after a saved profile.
/// The same one action for an agent with the desktop VM tools (`mcp.desktop`, its switches
/// `mcp_server`, `mcp_desktop`, `desktop_live_view`), alone or together with the browser.
fn browser_task(bridge: &BridgeHandle, change: ExecChange, id: &str, wanted: Vec<Feature>) -> Task {
    let bridge = bridge.shared();
    let id = id.to_owned();
    let task = tokio::spawn(async move {
        let env = bridge.mcp_reg_env();
        let locked = || bridge.is_emergency_locked();
        switches_run(env.as_ref(), &locked, &wanted, change, &id, |change, features_on| {
            exec_task_with(&bridge, change, features_on, |id| {
                Some(ConfigDone::ExecProfileModelSaved(profile_ref(id)?))
            })
        })
        .await
    });
    Box::pin(async move {
        match task.await {
            Ok(r) => r,
            Err(e) => match e.try_into_panic() {
                Ok(p) => std::panic::resume_unwind(p),
                Err(_) => internal(),
            },
        }
    })
}

/// [`browser_task`]'s steps, with the change's run (`exec`) and the lock given (tests).
#[cfg(test)]
pub(crate) async fn browser_run<F, Fut>(
    env: Option<&crate::admin::mcp_reg::McpRegEnv>,
    locked: &(dyn Fn() -> bool + Send + Sync),
    change: ExecChange,
    id: &str,
    exec: F,
) -> CommandResult
where
    F: FnOnce(ExecChange, Vec<Feature>) -> Fut,
    Fut: Future<Output = CommandResult>,
{
    let wanted = crate::admin::mcp_reg::needed_switches(true, false);
    switches_run(env, locked, &wanted, change, id, exec).await
}

/// [`browser_run`] for any set of switches (`wanted`, in order).
pub(crate) async fn switches_run<F, Fut>(
    env: Option<&crate::admin::mcp_reg::McpRegEnv>,
    locked: &(dyn Fn() -> bool + Send + Sync),
    wanted: &[Feature],
    change: ExecChange,
    id: &str,
    exec: F,
) -> CommandResult
where
    F: FnOnce(ExecChange, Vec<Feature>) -> Fut,
    Fut: Future<Output = CommandResult>,
{
    use crate::admin::mcp_reg::{browser_switches_digest, browser_switches_on, switches_off};
    // Without the orchestration wiring there is no switch (and no browser) to turn on.
    let (revision, off) = match env {
        Some(env) => match switches_off(env, wanted).await {
            Ok(x) => x,
            Err(_) => return internal(),
        },
        None => (0, Vec::new()),
    };
    let change = if off.is_empty() {
        change
    } else {
        change.with_review_extra(browser_switches_digest(revision, &off))
    };
    let result = exec(change, off.clone()).await;
    let (Some(env), CommandResult::Ok(OkResult::ConfigSaved(s))) = (env, &result) else {
        return result;
    };
    if off.is_empty() {
        return result;
    }
    let turned_on = if locked() {
        tracing::warn!("the emergency lock came on: the agent browser's switches were not turned on");
        false
    } else {
        match browser_switches_on(env, &off, id).await {
            Ok(_) => true,
            Err(e) => {
                tracing::error!(error = ?e, "the agent browser's switches were not turned on");
                false
            }
        }
    };
    if turned_on {
        return result;
    }
    // Those of the reviewed switches that are still off (read again; all of them if unknown).
    let still: Vec<Feature> = match switches_off(env, wanted).await {
        Ok((_, now)) => off.iter().copied().filter(|f| now.contains(f)).collect(),
        Err(_) => off.clone(),
    };
    if still.is_empty() {
        return result;
    }
    let Some(features_off) = still
        .iter()
        .map(|f| wire_feature(*f))
        .collect::<Option<Vec<_>>>()
        .and_then(|v| Bounded::new(v).ok())
    else {
        return result;
    };
    let Some(profile_id) = ExecProfileId::new(id.to_owned()).ok() else {
        return result;
    };
    CommandResult::Ok(OkResult::ConfigSaved(ConfigSaved {
        change: ConfigDone::ExecProfileModelSavedSwitchesOff(ExecModelSwitchesOff {
            profile_id,
            features_off,
        }),
        save: s.save,
    }))
}

fn refused(e: ChangeError) -> Task {
    Box::pin(async move { change_error(&e) })
}

/// `aiSettingsSet`.
fn root_set(bridge: &BridgeHandle, s: &bridge_admin::proto::AiSettingsSet) -> Task {
    let confirm = match exec_confirm(&s.confirm) {
        Ok(c) => c,
        Err(e) => return refused(e),
    };
    let (bridge, path, expected) = (
        bridge.shared(),
        s.root_path.as_str().to_owned(),
        s.expected_revision.get(),
    );
    Box::pin(async move {
        match bridge.ai_root_set(path, expected, confirm).await {
            Ok(AiRootOutcome::Refused(code, forbidden)) => match root_refused(code, forbidden) {
                Some(r) => CommandResult::Ok(OkResult::AiRootRefused(r)),
                None => internal(),
            },
            Ok(AiRootOutcome::Review {
                canonical,
                warnings,
                running_lanes,
                word,
                review,
            }) => {
                let view = (|| -> Option<AiRootReview> {
                    Some(AiRootReview {
                        root_path: ExecPath::new(canonical).ok()?,
                        warnings: Bounded::new(warnings.into_iter().map(wire_warning).collect())
                            .ok()?,
                        running_lanes: u32::try_from(running_lanes).unwrap_or(u32::MAX),
                        lanes_end: true,
                        word: ConfirmText::new(word).ok()?,
                        review: sha_text(&review)?,
                    })
                })();
                match view {
                    Some(v) => CommandResult::Ok(OkResult::AiRootReview(v)),
                    None => internal(),
                }
            }
            Ok(AiRootOutcome::Saved {
                revision,
                root_changed,
                lanes_ended,
                behind,
            }) => saved(
                behind,
                ConfigDone::AiSettingsSaved(AiSettingsSaved {
                    revision: SafeU64::saturating(revision),
                    root_changed,
                    lanes_ended: u32::try_from(lanes_ended).unwrap_or(u32::MAX),
                }),
            ),
            Err(e) => change_error(&e),
        }
    })
}

/// `aiAgentIconSet`: a preset is used as it is; a file is read once, stored as bytes, and its
/// `custom:` ref set. An icon that could not be set is collected again (best effort).
fn icon_set(bridge: &BridgeHandle, i: &bridge_admin::proto::AiAgentIconSet) -> Task {
    let expected = match sha_bytes(&i.expected_digest) {
        Ok(d) => d,
        Err(e) => return refused(e),
    };
    let id = i.profile_id.as_str().to_owned();
    let source = i.source.clone();
    let bridge = bridge.shared();
    Box::pin(async move {
        // Store, reference and clean up as one step against other icon changes.
        let _icons = bridge.ai_icons_lock().await;
        if let Err(e) = current(&bridge, &id) {
            return change_error(&e);
        }
        let (icon, stored) = match source {
            AgentIconSource::Preset(p) => (p.id.as_str().to_owned(), false),
            AgentIconSource::File(f) => {
                match bridge
                    .ai_icon_from_file(PathBuf::from(f.absolute_path.as_str()))
                    .await
                {
                    Ok(icon) => (icon, true),
                    Err(e) => return change_error(&e),
                }
            }
        };
        let change = ExecChange::icon(id, Some(icon.clone()), expected);
        let result = exec_task(&bridge, change, move |id| {
            Some(ConfigDone::AiAgentIconSaved(AiAgentIconSaved {
                profile_id: ExecProfileId::new(id.to_owned()).ok()?,
                icon: AgentIconRef::new(icon).ok()?,
            }))
        })
        .await;
        // The new icon was not set, or an old one is not used any more.
        if stored || matches!(result, CommandResult::Ok(_)) {
            bridge.ai_icons_gc().await;
        }
        result
    })
}

/// A change task that runs under the icon lock (see the module docs).
fn under_icon_lock(bridge: &BridgeHandle, task: Task) -> Task {
    let bridge = bridge.shared();
    Box::pin(async move {
        let _icons = bridge.ai_icons_lock().await;
        task.await
    })
}

/// The AI group's changes and store reads, answered once on disk or refused. `None`: another
/// command (or a synchronous read, see `session::dispatch`).
pub(super) fn change(bridge: &BridgeHandle, cmd: &Command) -> Option<Task> {
    Some(match cmd {
        Command::AiSettingsGet(_) => settings(bridge),
        Command::AiParticipantsList(_) => participants(bridge),
        Command::AiProjectsList(_) => projects(bridge),
        Command::AiSettingsSet(s) => root_set(bridge, s),
        Command::ExecProfileAgentSet(a) => {
            let expected = match sha_bytes(&a.expected_digest) {
                Ok(d) => d,
                Err(e) => return Some(refused(e)),
            };
            let meta = ExecAgentRecord {
                handle: a.handle.as_ref().map(|h| h.as_str().to_owned()),
                adapter_kind: kind_of(a.adapter_kind).as_str().to_owned(),
                icon: a.icon.as_ref().map(|i| i.as_str().to_owned()),
            };
            let id = a.profile_id.as_str().to_owned();
            // It may reference a stored icon: never while the clean-up runs.
            let task = exec_task(bridge, ExecChange::agent(id, meta, expected), |id| {
                Some(ConfigDone::ExecProfileAgentSaved(profile_ref(id)?))
            });
            under_icon_lock(bridge, task)
        }
        Command::ExecProfileModelSet(m) => {
            let prepared = (|| -> Result<(ExecChange, Vec<Feature>), ChangeError> {
                let expected = sha_bytes(&m.expected_digest)?;
                let confirm = exec_confirm(&m.confirm)?;
                let id = m.profile_id.as_str();
                let (_, meta, _) = current(bridge, id)?;
                let content = requested_content(m, &meta.adapter_kind)?;
                // The browser or the desktop VM on (newly or kept): their switches are checked
                // and offered.
                let flag = |f: fn(&McpAccess) -> bool| content.mcp.as_ref().is_some_and(|x| x.on && f(x));
                let wanted = crate::admin::mcp_reg::needed_switches(
                    flag(|x| x.browser),
                    flag(|x| x.desktop),
                );
                Ok((
                    ExecChange::content(id.to_owned(), content, expected, confirm),
                    wanted,
                ))
            })();
            match prepared {
                Ok((change, wanted)) if !wanted.is_empty() => {
                    browser_task(bridge, change, m.profile_id.as_str(), wanted)
                }
                Ok((change, _)) => exec_task(bridge, change, |id| {
                    Some(ConfigDone::ExecProfileModelSaved(profile_ref(id)?))
                }),
                Err(e) => refused(e),
            }
        }
        Command::AiAgentIconSet(i) => icon_set(bridge, i),
        Command::AiAgentIconClear(c) => {
            let prepared = (|| -> Result<ExecChange, ChangeError> {
                let expected = sha_bytes(&c.expected_digest)?;
                let id = c.profile_id.as_str();
                current(bridge, id)?;
                // Only the icon: the rest of the metadata as it is when the change runs.
                Ok(ExecChange::icon(id.to_owned(), None, expected))
            })();
            let bridge2 = bridge.shared();
            match prepared {
                Ok(change) => {
                    let task = exec_task(bridge, change, |id| {
                        Some(ConfigDone::AiAgentIconCleared(profile_ref(id)?))
                    });
                    Box::pin(async move {
                        let _icons = bridge2.ai_icons_lock().await;
                        let result = task.await;
                        if matches!(result, CommandResult::Ok(_)) {
                            bridge2.ai_icons_gc().await;
                        }
                        result
                    })
                }
                Err(e) => refused(e),
            }
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bridge_admin::proto::{ExecProfileModelSet, Sha256Hex};

    fn model_set(model: Option<&str>, args: Option<Vec<&str>>) -> ExecProfileModelSet {
        ExecProfileModelSet {
            profile_id: ExecProfileId::new("exec-0123456789abcdef0123456789abcdef".to_owned())
                .unwrap(),
            cwd_policy: AiCwdPolicy::Root,
            model: model.map(|m| ModelName::new(m).unwrap()),
            model_args: args.map(|a| {
                Bounded::new(a.into_iter().map(|x| ModelArg::new(x).unwrap()).collect()).unwrap()
            }),
            mcp: AiMcpAccess::OFF,
            expected_digest: Sha256Hex::new(format!("sha256:{}", "0".repeat(64))).unwrap(),
            confirm: None,
        }
    }

    /// A model without `modelArgs` takes the kind's template; `generic` has none and is
    /// refused; no model means no template.
    #[test]
    fn model_args_are_filled_from_the_kind_or_refused() {
        let c = requested_content(&model_set(Some("m-1"), None), "claude").unwrap();
        assert_eq!(c.model.as_deref(), Some("m-1"));
        assert_eq!(
            c.model_args,
            bridge_rooms::exec_profile::default_model_args(AdapterKind::Claude)
        );
        assert_eq!(c.cwd_policy, CwdPolicy::Root);
        assert_eq!(
            requested_content(&model_set(Some("m-1"), None), "generic"),
            Err(ChangeError::InvalidProfile)
        );
        let own = requested_content(
            &model_set(Some("m-1"), Some(vec!["-q", "--model={model}"])),
            "generic",
        )
        .unwrap();
        assert_eq!(
            own.model_args,
            Some(vec!["-q".to_owned(), "--model={model}".to_owned()])
        );
        // A template without the placeholder breaks the rule.
        assert_eq!(
            requested_content(&model_set(Some("m-1"), Some(vec!["--model"])), "generic"),
            Err(ChangeError::InvalidProfile)
        );
        // B4: the placeholder must be an option's value, never first or an operand.
        for bad in [
            vec!["{model}"],
            vec!["--model={model}"],
            vec!["run", "{model}"],
            vec!["--", "{model}"],
        ] {
            assert_eq!(
                requested_content(&model_set(Some("m-1"), Some(bad.clone())), "generic"),
                Err(ChangeError::InvalidProfile),
                "{bad:?}"
            );
        }
        let none = requested_content(
            &model_set(None, Some(vec!["-q", "--model={model}"])),
            "codex",
        )
        .unwrap();
        assert_eq!((none.model, none.model_args), (None, None));
    }

    /// The MCP permission: off on the wire is `None` in the content (the one stored form), on
    /// maps both ways with its `rw` bit as it is (a legacy `rw: false` too); the model fields
    /// are untouched by it.
    #[test]
    fn the_mcp_permission_maps_to_the_content_and_back() {
        for (wire, want) in [
            (AiMcpAccess::OFF, None),
            (
                AiMcpAccess {
                    on: true,
                    rw: false,
                    browser: false,
                    desktop: false,
                },
                Some(McpAccess {
                    on: true,
                    rw: false,
                    browser: false,
                    desktop: false,
                }),
            ),
            (AiMcpAccess::RW, Some(McpAccess::RW)),
            (AiMcpAccess::RW_BROWSER, Some(McpAccess::RW_BROWSER)),
        ] {
            let m = ExecProfileModelSet {
                mcp: wire,
                ..model_set(Some("m-1"), None)
            };
            let c = requested_content(&m, "claude").unwrap();
            assert_eq!(c.mcp, want, "{wire:?}");
            assert_eq!(c.model.as_deref(), Some("m-1"));
            assert_eq!(wire_mcp(c.mcp), wire);
        }
        // A stored form that is not on (never loads) is shown as off.
        assert_eq!(
            wire_mcp(Some(McpAccess {
                on: false,
                rw: true,
                browser: true,
                desktop: false,
            })),
            AiMcpAccess::OFF
        );
    }

    /// The catalog is the built-in table, marked unverified, with no suggested names.
    #[test]
    fn the_model_catalog_is_unverified() {
        for kind in [
            AiAdapterKind::Generic,
            AiAdapterKind::Claude,
            AiAdapterKind::Codex,
            AiAdapterKind::Gemini,
        ] {
            let CommandResult::Ok(OkResult::AiModelCatalog(c)) =
                model_catalog(&AiModelCatalogGet { adapter_kind: kind })
            else {
                panic!("no catalog");
            };
            assert_eq!(c.adapter_kind, kind);
            assert!(!c.verified);
            assert!(!c.catalog_refresh);
            assert!(c.suggested_models.as_slice().is_empty());
            assert_eq!(
                c.default_model_args.is_none(),
                kind == AiAdapterKind::Generic
            );
        }
    }

    /// Every stable root code has its wire value, and nothing else does.
    #[test]
    fn root_codes_map_one_to_one() {
        for (code, want) in [
            ("root_not_absolute", AiRootRefusal::RootNotAbsolute),
            ("root_not_directory", AiRootRefusal::RootNotDirectory),
            ("root_forbidden", AiRootRefusal::RootForbidden),
            ("root_unsafe_owner", AiRootRefusal::RootUnsafeOwner),
            ("root_unsafe_mode", AiRootRefusal::RootUnsafeMode),
            ("root_changed", AiRootRefusal::RootChanged),
            ("root_unavailable", AiRootRefusal::RootUnavailable),
        ] {
            let r = root_refused(code, None).unwrap();
            assert_eq!((r.reason, r.reason.as_str()), (want, code));
        }
        let r = root_refused("root_forbidden", Some("contains_home")).unwrap();
        assert_eq!(r.forbidden, Some(AiRootForbidden::ContainsHome));
        // Every reason bridge-os can give has its wire value, spelled the same.
        use bridge_os::chat_root::ForbiddenReason as F;
        for f in [
            F::Device,
            F::Network,
            F::FilesystemRoot,
            F::Home,
            F::ContainsHome,
            F::DataDir,
            F::InstallDir,
            F::SystemDir,
            F::Link,
            F::AiCliConfig,
        ] {
            let r = root_refused("root_forbidden", Some(f.as_str())).unwrap();
            assert_eq!(r.forbidden.map(|w| w.as_str()), Some(f.as_str()));
        }
        assert_eq!(
            root_refused("root_forbidden", Some("ai_cli_config"))
                .unwrap()
                .forbidden,
            Some(AiRootForbidden::AiCliConfig)
        );
        // Project errors never answer a root change.
        assert_eq!(root_refused("project_unknown", None), None);
        assert_eq!(root_refused("root_forbidden", Some("elsewhere")), None);
    }

    /// The audit list shows the AI events by their stored names (admin-view has their text).
    #[test]
    fn the_ai_audit_events_have_their_stored_names() {
        use bridge_storage::AuditEvent;
        let label = super::super::map::audit_event(AuditEvent::AiSettingsChanged);
        assert_eq!(label.wire(), "aiSettingsChanged");
        let label = super::super::map::audit_event(AuditEvent::AiGroupParticipantChanged);
        assert_eq!(label.wire(), "aiGroupParticipantChanged");
    }
}
