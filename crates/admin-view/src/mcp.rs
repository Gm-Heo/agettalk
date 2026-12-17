//! The MCP connection screen (P3g2; `PROTOCOL.md` §13.5, design `admin-gui.md` §3.15): the
//! orchestration feature switches, the MCP port, the CLI versions that the owner verified, and
//! each agent's connection to the Bridge's MCP endpoint through its CLI's own config file.
//!
//! Rules and small forms only. **Nothing here sends anything**: every change goes through a
//! [`crate::config::ConfigDialog`] (`ConfigTarget::mcp_*`), and every read is a
//! [`crate::config::ConfigList`].
//!
//! - **Reads.** `mcpStatus` is read when the screen opens. `mcpDetect` and `mcpPreview` are the
//!   owner's clicks, and only read (the daemon runs nothing, writes nothing). The manual guide
//!   comes with every preview and every `mcpManual` answer: the manual way is always there.
//! - **The static read-only token** (`mcpStaticTokenIssued`) is shown once. The desktop takes it
//!   out of the answer at once ([`take_token`]): the answer that stays in the action list holds
//!   [`TOKEN_PLACEHOLDER`] instead. The value lives only in a [`TokenReveal`] until the owner
//!   closes its window, is wiped on drop, and is never printed by `Debug`.
//! - **The model list step** of an agent ([`ModelListForm`]) picks a default model from the
//!   daemon's static catalog (or typed), and saves it with the usual reviewed
//!   `execProfileModelSet`.

use bridge_admin::proto::{
    AiAdapterKind, AiModelCatalog, AiParticipantView, ConfigDone, ConfigSaved, ExecProfileId,
    InstanceId, MCP_DEFAULT_PORT, McpAdapter, McpFeature, McpFeatureView, McpStaticToken,
    McpStatusView, McpVersionText, ModelName, OkResult,
};

use crate::ai_group::ModelForm;
use crate::text;

/// Lowest MCP port the daemon accepts (`invalidSetting` below it).
pub const MIN_PORT: u16 = 1024;

/// What stays in the answer of `mcpStaticTokenIssue` once the real value is taken out. Valid as
/// a token (16 to 128 of `[A-Za-z0-9_-]`), so that the answer keeps its shape; it is never shown.
pub const TOKEN_PLACEHOLDER: &str = "shown-once-not-kept";

/// The CLI registration adapter of an agent's kind. `generic` has none: no MCP connection is
/// managed for it.
pub fn mcp_adapter(kind: AiAdapterKind) -> Option<McpAdapter> {
    match kind {
        AiAdapterKind::Generic => None,
        AiAdapterKind::Claude => Some(McpAdapter::Claude),
        AiAdapterKind::Codex => Some(McpAdapter::Codex),
        AiAdapterKind::Gemini => Some(McpAdapter::Gemini),
    }
}

/// How one feature switch stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeatureState {
    /// This build does not include it: it can't be turned on (`featureNotBuilt`).
    NotBuilt,
    /// Included, the owner's switch is off.
    Off,
    /// The owner's switch is on, but a feature that it needs is not in effect.
    OnWaiting,
    /// In effect.
    On,
}

pub fn feature_state(v: &McpFeatureView) -> FeatureState {
    match (v.built, v.owner_on, v.effective) {
        (false, _, _) => FeatureState::NotBuilt,
        (true, false, _) => FeatureState::Off,
        (true, true, false) => FeatureState::OnWaiting,
        (true, true, true) => FeatureState::On,
    }
}

/// One feature of the status, if listed.
pub fn feature(status: &McpStatusView, f: McpFeature) -> Option<&McpFeatureView> {
    status.features.as_slice().iter().find(|v| v.feature == f)
}

/// The MCP endpoint is not in effect (`mcp_server` off, not built, or not listed): no CLI can
/// reach the Bridge through MCP now, whatever its config file says.
pub fn server_off(status: &McpStatusView) -> bool {
    !feature(status, McpFeature::McpServer).is_some_and(|v| v.effective)
}

/// The owner switches an agent with the browser needs (owner decision 2026-12-17; the daemon
/// turns those that are off on with a reviewed browser change). Never remote control.
pub const BROWSER_SWITCHES: [McpFeature; 4] = [
    McpFeature::McpServer,
    McpFeature::McpBrowser,
    McpFeature::BrowserCredentials,
    McpFeature::BrowserLiveView,
];

/// A switch the browser needs is built and off in `status` (not listed: not built, so not
/// counted). Unknown status (`None`): `false`.
pub fn browser_switches_off(status: Option<&McpStatusView>) -> bool {
    status.is_some_and(|s| {
        BROWSER_SWITCHES
            .iter()
            .any(|f| feature(s, *f).is_some_and(|v| v.built && !v.owner_on))
    })
}

/// The owner switches an agent with the desktop VM needs (as [`BROWSER_SWITCHES`]).
pub const DESKTOP_SWITCHES: [McpFeature; 3] = [
    McpFeature::McpServer,
    McpFeature::McpDesktop,
    McpFeature::DesktopLiveView,
];

/// A switch the desktop VM needs is built and off in `status` (unknown status: `false`).
pub fn desktop_switches_off(status: Option<&McpStatusView>) -> bool {
    status.is_some_and(|s| {
        DESKTOP_SWITCHES
            .iter()
            .any(|f| feature(s, *f).is_some_and(|v| v.built && !v.owner_on))
    })
}

/// The port as typed: digits, 1024 or above.
pub fn port_input(typed: &str) -> Result<u16, String> {
    let t = typed.trim();
    match t.parse::<u16>() {
        Ok(p) if p >= MIN_PORT => Ok(p),
        _ => Err(text::mcp_port_bad(t)),
    }
}

/// The port shown: the saved one, or the default while none is saved.
pub fn port_shown(status: &McpStatusView) -> u16 {
    if status.port_saved {
        status.port
    } else {
        MCP_DEFAULT_PORT
    }
}

/// A version as typed (`1.0.50`). The daemon parses it as semver and answers `invalidSetting`
/// otherwise; here only its characters are checked.
pub fn version_input(typed: &str) -> Result<McpVersionText, String> {
    let t = typed.trim();
    McpVersionText::new(t).map_err(|_| text::mcp_version_bad(t))
}

/// Takes the token out of an answer to `mcpStaticTokenIssue`, leaving [`TOKEN_PLACEHOLDER`] in
/// its place. `None` for any other answer (it is left as it is).
pub fn take_token(ok: &mut OkResult) -> Option<(ExecProfileId, McpStaticToken)> {
    let OkResult::ConfigSaved(ConfigSaved {
        change: ConfigDone::McpStaticTokenIssued(issued),
        ..
    }) = ok
    else {
        return None;
    };
    let placeholder = McpStaticToken::new(TOKEN_PLACEHOLDER).ok()?;
    let token = std::mem::replace(&mut issued.token, placeholder);
    Some((issued.profile_id.clone(), token))
}

/// A static read-only token, shown once in its own window. Wiped on drop (the token's own
/// buffer); `Debug` never prints it.
pub struct TokenReveal {
    profile_id: ExecProfileId,
    /// The agent's name as the status listed it, already made safe.
    name: Option<String>,
    instance_id: InstanceId,
    token: McpStaticToken,
}

impl std::fmt::Debug for TokenReveal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenReveal")
            .field("profile_id", &self.profile_id)
            .field("instance_id", &self.instance_id)
            .field("token", &"<redacted>")
            .finish()
    }
}

impl TokenReveal {
    pub fn new(
        profile_id: ExecProfileId,
        name: Option<String>,
        instance_id: InstanceId,
        token: McpStaticToken,
    ) -> Self {
        TokenReveal {
            profile_id,
            name,
            instance_id,
            token,
        }
    }

    pub fn profile_id(&self) -> &ExecProfileId {
        &self.profile_id
    }

    pub fn instance_id(&self) -> InstanceId {
        self.instance_id
    }

    /// The heading of its window: the agent's name if known, else its profile ID.
    pub fn agent(&self) -> String {
        match &self.name {
            Some(n) => n.clone(),
            None => text::safe_name(self.profile_id.as_str()),
        }
    }

    /// The value, for its one display and the copy button. Never log it.
    pub fn value(&self) -> &str {
        self.token.expose()
    }
}

/// The "MCP 연결과 모델 목록" step of one listed agent: a default model picked from the daemon's
/// static catalog or typed, saved with the reviewed `execProfileModelSet` (the folder policy and
/// template follow [`ModelForm`]'s rules).
#[derive(Debug, Clone)]
pub struct ModelListForm {
    pub view: AiParticipantView,
    /// As typed or picked; empty is "the CLI's own default".
    pub typed: String,
    pub listed_in: Option<InstanceId>,
}

impl ModelListForm {
    pub fn new(view: &AiParticipantView, listed_in: Option<InstanceId>) -> Self {
        ModelListForm {
            view: view.clone(),
            typed: view
                .model
                .as_ref()
                .map(|m| m.as_str().to_owned())
                .unwrap_or_default(),
            listed_in,
        }
    }

    /// The agent's CLI registration adapter: `None` for `generic` (nothing to detect).
    pub fn adapter(&self) -> Option<McpAdapter> {
        mcp_adapter(self.view.adapter_kind)
    }

    /// The catalog's names for this agent's kind (none if it is not read, or has none).
    pub fn suggestions<'a>(&self, catalog: Option<&'a AiModelCatalog>) -> &'a [ModelName] {
        catalog
            .filter(|c| c.adapter_kind == self.view.adapter_kind)
            .map_or(&[][..], |c| c.suggested_models.as_slice())
    }

    pub fn pick(&mut self, name: &ModelName) {
        self.typed = name.as_str().to_owned();
    }

    /// The model form that this step sends: the agent as listed, with the chosen model.
    pub fn model_form(&self) -> ModelForm {
        let mut form = ModelForm::new(&self.view, self.listed_in);
        form.model = self.typed.trim().to_owned();
        form
    }
}
