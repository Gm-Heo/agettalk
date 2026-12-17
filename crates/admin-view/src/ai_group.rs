//! The AI talk group's PC screens (G6; `PROTOCOL.md` §12.5, design `ai-talk-group.md` §1): the
//! root folder, the agents (handle, kind, icon, model) and the participants overview.
//!
//! Forms and rules only. **Nothing here sends anything**: a change is made by the owner's click
//! in a [`crate::config::ConfigDialog`] (`ConfigTarget::ai_*`). The rules are the ones that the
//! daemon applies (`bridge_admin::proto`'s validated strings), so a bad value is shown next to
//! the field and never reaches the daemon; the daemon checks everything again.
//!
//! - **The root folder** is typed as an absolute path. The first send only asks Bridge to check
//!   it (`aiRootReview` or `aiRootRefused`); the word `루트 변경` and the review's digest save it.
//! - **An agent** is an approved AI CLI profile with a handle, an adapter kind, an icon (outside
//!   the digest: no new approval) and a model and folder policy (inside the digest: a review
//!   with the word `재승인`, and the profile's AI sessions end).
//! - **A PNG icon** is a path typed here and read once by Bridge. The path is never kept past
//!   the click: it is not printed by `Debug` ([`PathInput`], and the dialog's target).

use std::path::Path;

use bridge_admin::proto::{
    AI_MODEL_ARGS_MAX, AgentHandle, AgentIconRef, AiAdapterKind, AiCwdPolicy, AiMcpAccess,
    AiParticipantView, Bounded, ExecPath, ExecProfileAgentSet, InstanceId, ModelArg, ModelName,
    PRESET_ICON_IDS,
};

use crate::text;

/// The most elements of a model template (`bridge_rooms::exec_profile::MAX_MODEL_ARGS`).
pub const MODEL_ARGS_MAX: usize = AI_MODEL_ARGS_MAX;

/// The placeholder that a model template holds exactly once.
pub const MODEL_PLACEHOLDER: &str = "{model}";

/// A path that `Debug` never prints, held by the dialog of a PNG icon.
#[derive(Clone, PartialEq, Eq)]
pub struct HiddenPath(pub ExecPath);

impl std::fmt::Debug for HiddenPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HiddenPath(..)")
    }
}

/// A typed path that `Debug` never prints (an icon file's path is not kept, logged or sent
/// back: only the local Bridge reads it).
#[derive(Default, Clone, PartialEq, Eq)]
pub struct PathInput(pub String);

impl std::fmt::Debug for PathInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PathInput({} bytes)", self.0.len())
    }
}

/// The root folder as typed: an absolute path on this PC (Bridge checks the rest and shows the
/// real path in its review).
pub fn root_path(typed: &str) -> Result<ExecPath, String> {
    let t = typed.trim();
    if !Path::new(t).is_absolute() {
        return Err(text::ai_root_not_absolute(t));
    }
    ExecPath::new(t).map_err(|_| text::ai_root_unusable(t))
}

/// An icon file as typed: an absolute path on this PC. The message never repeats the path.
pub fn icon_file_path(typed: &str) -> Result<ExecPath, String> {
    let t = typed.trim();
    if !Path::new(t).is_absolute() {
        return Err(text::AI_ICON_PATH_NOT_ABSOLUTE.to_owned());
    }
    ExecPath::new(t).map_err(|_| text::AI_ICON_PATH_UNUSABLE.to_owned())
}

/// A preset icon as the wire form (`preset:<id>`), only for one of the 24.
pub fn preset_icon(id: &str) -> Option<AgentIconRef> {
    PRESET_ICON_IDS
        .contains(&id)
        .then(|| AgentIconRef::new(id).ok())
        .flatten()
}

/// What an agent's icon is, for drawing and text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IconShown {
    None,
    /// One of the 24 presets, as `preset:<id>`.
    Preset(String),
    /// A stored PNG; the PC does not draw it. The first 8 characters of its hash.
    Custom {
        hash_prefix: String,
    },
    /// A preset the PC does not know, or another form (a newer Bridge).
    Unknown,
}

pub fn icon_shown(icon: Option<&AgentIconRef>) -> IconShown {
    let Some(icon) = icon else {
        return IconShown::None;
    };
    let s = icon.as_str();
    if let Some(hash) = s.strip_prefix("custom:") {
        IconShown::Custom {
            hash_prefix: hash.chars().take(8).collect(),
        }
    } else if PRESET_ICON_IDS.contains(&s) {
        IconShown::Preset(s.to_owned())
    } else {
        IconShown::Unknown
    }
}

/// The agent form: handle, adapter kind and icon of one listed agent. Saved without a new
/// approval (`execProfileAgentSet`).
#[derive(Debug, Clone)]
pub struct AgentForm {
    /// The agent as listed: its digest goes with the save as `expectedDigest`.
    pub view: AiParticipantView,
    /// As typed; empty is no handle.
    pub handle: String,
    pub kind: AiAdapterKind,
    pub icon: Option<AgentIconRef>,
    /// The daemon run whose list showed `view`.
    pub listed_in: Option<InstanceId>,
}

impl AgentForm {
    pub fn new(view: &AiParticipantView, listed_in: Option<InstanceId>) -> Self {
        AgentForm {
            view: view.clone(),
            handle: view
                .handle
                .as_ref()
                .map(|h| h.as_str().to_owned())
                .unwrap_or_default(),
            kind: view.adapter_kind,
            icon: view.icon.clone(),
            listed_in,
        }
    }

    /// The handle as it would be sent: `None` for an empty field, `Err` for a bad one.
    fn typed_handle(&self) -> Result<Option<AgentHandle>, String> {
        let t = self.handle.trim();
        if t.is_empty() {
            return Ok(None);
        }
        AgentHandle::new(t)
            .map(Some)
            .map_err(|_| text::ai_handle_bad(t))
    }

    /// What to send, or what is wrong (one text per problem). A handle that another listed
    /// agent has is refused here too (the daemon answers `alreadyExists`).
    pub fn validate(&self, all: &[AiParticipantView]) -> Result<ExecProfileAgentSet, Vec<String>> {
        let handle = self.typed_handle().map_err(|p| vec![p])?;
        if let Some(h) = &handle
            && all
                .iter()
                .any(|o| o.profile_id != self.view.profile_id && o.handle.as_ref() == Some(h))
        {
            return Err(vec![text::ai_handle_taken(h.as_str())]);
        }
        Ok(ExecProfileAgentSet {
            profile_id: self.view.profile_id.clone(),
            handle,
            adapter_kind: self.kind,
            icon: self.icon.clone(),
            expected_digest: self.view.digest.clone(),
        })
    }

    /// Whether anything differs from the listed agent.
    pub fn changed(&self) -> bool {
        let typed = self.handle.trim();
        let same_handle = match (&self.view.handle, typed.is_empty()) {
            (None, true) => true,
            (Some(h), false) => h.as_str() == typed,
            _ => false,
        };
        !same_handle || self.kind != self.view.adapter_kind || self.icon != self.view.icon
    }

    /// Picks one of the 24 presets; any other id is refused (`false`).
    pub fn set_preset(&mut self, id: &str) -> bool {
        match preset_icon(id) {
            Some(icon) => {
                self.icon = Some(icon);
                true
            }
            None => false,
        }
    }
}

/// What the model form sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelDraft {
    pub cwd_policy: AiCwdPolicy,
    pub model: Option<ModelName>,
    pub model_args: Option<Bounded<ModelArg, AI_MODEL_ARGS_MAX>>,
    /// The MCP permission (inside the digest): `rw` only with `on`.
    pub mcp: AiMcpAccess,
}

/// The model form: folder policy, model name and (for `generic` only) the argument template of
/// one listed agent. **Inside the digest**: every change is reviewed (`execModelReview`).
#[derive(Debug, Clone)]
pub struct ModelForm {
    pub view: AiParticipantView,
    pub cwd_policy: AiCwdPolicy,
    /// As typed; empty is "the CLI's own default".
    pub model: String,
    /// One template element per line. Only a `generic` agent has an editable template: the
    /// other kinds use the kind's default (`aiModelCatalog`).
    pub args: String,
    /// "MCP 사용". There is no read-only mode (2026-12-10): an agent with MCP on may write.
    pub mcp_on: bool,
    /// "브라우저 사용": the agent browser's tools (needs MCP; owner decision 2026-12-17: when
    /// the confirmed change switches it on, the daemon also turns on the owner switches it
    /// needs, listed in the review).
    pub browser_on: bool,
    /// "데스크톱 VM 사용": the desktop VM's tools (needs MCP; as the browser: the confirmed change
    /// also turns on the owner switches it needs, listed in the review).
    pub desktop_on: bool,
    pub listed_in: Option<InstanceId>,
}

impl ModelForm {
    pub fn new(view: &AiParticipantView, listed_in: Option<InstanceId>) -> Self {
        ModelForm {
            view: view.clone(),
            cwd_policy: view.cwd_policy,
            model: view
                .model
                .as_ref()
                .map(|m| m.as_str().to_owned())
                .unwrap_or_default(),
            args: view
                .model_args
                .as_ref()
                .map(|a| {
                    a.as_slice()
                        .iter()
                        .map(ModelArg::as_str)
                        .collect::<Vec<_>>()
                        .join("\n")
                })
                .unwrap_or_default(),
            mcp_on: view.mcp.on,
            browser_on: view.mcp.on && view.mcp.browser,
            desktop_on: view.mcp.on && view.mcp.desktop,
            listed_in,
        }
    }

    /// The MCP permission as the boxes say. `rw` has no effect any more: switched on now it is
    /// sent as `rw` (the form the Bridge writes); left on, the listed value is sent back as it
    /// is, so a profile stored before 2026-12-10 keeps its digest. `browser` as its box says,
    /// only with MCP on (MCP off sends no browser).
    pub fn mcp(&self) -> AiMcpAccess {
        let base = match (self.mcp_on, self.view.mcp.on) {
            (false, _) => return AiMcpAccess::OFF,
            (true, true) => self.view.mcp,
            (true, false) => AiMcpAccess::RW,
        };
        AiMcpAccess {
            browser: self.browser_on,
            desktop: self.desktop_on,
            ..base
        }
    }

    /// Whether the "브라우저 사용" box can be used: only for a CLI agent (not `generic`) with
    /// MCP on.
    pub fn browser_allowed(&self) -> bool {
        self.mcp_on && self.view.adapter_kind != AiAdapterKind::Generic
    }

    /// Whether the template is typed by the owner (`generic`); else it is the kind's default.
    pub fn args_editable(&self) -> bool {
        self.view.adapter_kind == AiAdapterKind::Generic
    }

    /// What to send, or what is wrong.
    ///
    /// - No model: no template either (the CLI's own default).
    /// - A `generic` agent with a model: the typed template, 1 to 4 elements, `{model}` exactly
    ///   once (counted over all elements; the daemon checks the template again).
    /// - Another kind with a model: the template in use if the model is the same, else `null`
    ///   (the kind's default, filled in by Bridge).
    pub fn validate(&self) -> Result<ModelDraft, Vec<String>> {
        let typed = self.model.trim();
        let model = if typed.is_empty() {
            None
        } else {
            Some(ModelName::new(typed).map_err(|_| vec![text::ai_model_bad(typed)])?)
        };
        let model_args = match &model {
            None => None,
            Some(_) if self.args_editable() => {
                let lines: Vec<&str> = self
                    .args
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .collect();
                if lines.is_empty() {
                    return Err(vec![text::AI_ARGS_GENERIC_NEEDED.to_owned()]);
                }
                if lines.len() > MODEL_ARGS_MAX {
                    return Err(vec![text::ai_args_too_many(lines.len())]);
                }
                let mut problems = Vec::new();
                let mut args = Vec::new();
                for l in &lines {
                    match ModelArg::new(*l) {
                        Ok(a) => args.push(a),
                        Err(_) => problems.push(text::ai_arg_bad(l)),
                    }
                }
                if !problems.is_empty() {
                    return Err(problems);
                }
                let uses: usize = lines
                    .iter()
                    .map(|l| l.matches(MODEL_PLACEHOLDER).count())
                    .sum();
                if uses != 1 {
                    return Err(vec![text::AI_ARGS_MODEL_ONCE.to_owned()]);
                }
                // The shared rule (`bridge_rooms::exec_profile::check_model_args`): the first
                // element a flag, no `--`, and `{model}` only as a flag's value
                // (`--model={model}` after a flag, or `{model}` right after `--model`).
                if !bridge_admin::proto::is_model_template(&args) {
                    return Err(vec![text::AI_ARGS_MODEL_SHAPE.to_owned()]);
                }
                Some(Bounded::new(args).map_err(|_| vec![text::ai_args_too_many(lines.len())])?)
            }
            Some(m) => {
                if self.view.model.as_ref() == Some(m) {
                    self.view.model_args.clone()
                } else {
                    None
                }
            }
        };
        Ok(ModelDraft {
            cwd_policy: self.cwd_policy,
            model,
            model_args,
            mcp: self.mcp(),
        })
    }

    /// Whether `draft` differs from the listed agent.
    pub fn changed(&self, draft: &ModelDraft) -> bool {
        draft.cwd_policy != self.view.cwd_policy
            || draft.model != self.view.model
            || draft.model_args != self.view.model_args
            || draft.mcp != self.view.mcp
    }
}
