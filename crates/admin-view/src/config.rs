//! The SSH/DB configuration screens (design `ssh-db-rooms-and-mobile.md` §7, and the owner's
//! decision that targets are registered on the PC only): connection profiles, SSH keys, host
//! keys, approval keys and rooms.
//!
//! - The lists are reads ([`ConfigList`], [`ConfigLists`]): harmless to send again.
//! - **Every change goes through one dialog** ([`ConfigDialog`]) with the CLI's typed
//!   confirmations (`bridge-admin-cli`, `config_run.rs`): `yes` for a profile, `if-offered` as
//!   well to relax PostgreSQL channel binding, the full ID to disable a profile, remove a key,
//!   revoke an approval key or remove a room, `host:port` to forget a host key, the phone's
//!   six-digit code and `yes` to approve an approval key. Approving a host key needs the last 8
//!   characters of its fingerprint, which is shown in full. Only [`ConfigDialog::confirm`] makes a
//!   [`ConfigChange`], and only `AppVm::confirm_config` turns it into an intent.
//! - The profile form ([`crate::profile_form`]) is checked with `bridge-rooms`' own rules.
//! - **No secret**: a key passphrase or a DB password is never asked for here; an SSH key is
//!   imported as the encrypted file it is. The approval code lives only in the open dialog.
//! - Everything shown is made by [`crate::text`], through `text::safe_name`.
//! - A row (or a form filled from one) carries the daemon run it was listed in: no dialog opens
//!   for another run. A profile update shows each changed field as now and after, and every
//!   loosening by the daemon's own rule (`bridge_rooms::profile::loosenings`), which needs
//!   `완화` typed. During the emergency lock nothing that loosens can be opened or confirmed
//!   (the daemon refuses it anyway: `configLocked`).

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bridge_admin::proto::{
    AgentIconFile, AgentIconSource, AiAdapterKind, AiAgentIconSet, AiModelCatalog,
    AiModelCatalogGet, AiParticipantView, AiParticipantsPage, AiProjectsPage, AiRootReview,
    AiSettingsSet, AiSettingsView, ExecModelReview, ExecPath, ExecProfileAgentSet,
    ExecProfileModelSet, SafeU64,
};
use bridge_admin::proto::{
    ApprovalKeyApprove, ApprovalKeyRef, ApprovalKeyStatus, ApprovalKeyView, ApprovalKeysPage,
    AttemptProblem, Command, ConfirmText, DbChannelBinding, Device, DeviceId, DevicePermissionSet,
    DisplayName, EXEC_PROFILES_PAGE_MAX, Empty, EndpointRef, ExecConfirm, ExecCwdLabelsSet,
    ExecProfileCreate, ExecProfileId, ExecProfileReapprove, ExecProfileRef, ExecProfileReview,
    ExecProfileSpec, ExecProfileUpdate, ExecProfileView, ExecProfilesList, ExecReviewAction,
    ExecState, GrantablePermission, HostKeyApprove, HostKeyView, HostKeysPage, InstanceId,
    LanAddress, NetworkRunning, NetworkSpec, NetworkView, OkResult, PROFILES_PAGE_MAX, PageLimit,
    PcPath, ProfileId, ProfileKind, ProfileRef, ProfileSpec, ProfileUpdate, ProfileView,
    ProfilesList, ReadResult, RemoteHost, Revocation, RoomId, RoomRef, RoomView, RoomsPage, Sas,
    SshKeyImport, SshKeyRef, SshKeyView, SshKeysPage, TlsAnchor,
};
use bridge_admin::proto::{
    BACKUP_RESTORE_WORD, BackupFileRef, BackupPassphrase, BackupRestore, BackupSummaryView,
    Bounded, ProfileSensitiveSet, SENSITIVE_PATTERNS_MAX, SensitivePattern,
};
use bridge_admin::proto::{
    CLI_END_ALL_WORD, DESKTOP_IDLE_OFF_CHOICES, DEVICE_CA_RESET_WORD, DesktopVmSpec,
    HISTORY_CLEAR_WORD, NextServerKeyView, PcActivity, RETENTION_DAYS_MAX, RETENTION_DAYS_MIN,
    RetentionSpec, SERVER_KEY_ACTIVATE_WORD, ServerCertStatus, ServerKeyRef, ServerKeysView,
    SshKeyReplace,
};
use bridge_admin::proto::{
    CliVerifiedRemove, CliVerifiedSet, McpAdapter, McpAgentView, McpApply, McpChange,
    McpConnection, McpDetectedView, McpFeature, McpFeatureSet, McpFeatureView, McpPortSet,
    McpPreviewView, McpRestore, McpReviewAction, McpReviewView, McpStaticTokenIssue, McpStatusView,
    McpVerifiedView, McpVersionText,
};
use bridge_admin::proto::{ScheduleAdminView, ScheduleListView, ScheduleRef};
use bridge_admin::proto::{
    BROWSER_SITE_REMOVE_WORD, BROWSER_SITE_SAVE_WORD,
    BrowserSiteAdd, BrowserSiteEdit, BrowserSiteListView, BrowserSiteRef, BrowserSiteView,
    SiteSecret,
};

use crate::browser_site::SiteDraft;
use bridge_admin::transport::RequestError;
pub use zeroize::Zeroizing;

use crate::ai_group::{AgentForm, HiddenPath, ModelForm};
use crate::dialog::DialogClosed;
use crate::exec_profile::{ExecForm, ExecLabelsForm};
use crate::profile_form::{FormProblem, Loosening, ProfileForm, update_loosenings};
use crate::schedule::ScheduleAction;
use crate::status::{LastState, StateKind};
use crate::text;

/// The five screens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConfigScreen {
    Profiles,
    SshKeys,
    HostKeys,
    ApprovalKeys,
    Rooms,
    /// The network settings (server name, same-network access, address, ports).
    Network,
    /// A device permission. Has no list of its own: the devices screen shows the devices.
    DevicePermissions,
    /// The AI CLI profiles (execution profiles, S5b).
    ExecProfiles,
    /// What runs and what was refused (J2, J3, B5): refused connections, AI rooms with their
    /// phase and waiting approvals; ending every CLI (J4) and clearing a room's history (H4).
    Activity,
    /// The retention periods (H4).
    Retention,
    /// The server key, its certificate and the Device CA (SEC-KEY-*). Shown on the network
    /// screen.
    ServerKeys,
    /// The AI chat settings (G6): the root folder, its projects and the participants.
    AiChat,
    /// Lists of the AI screens, with no screen of their own: `aiSettingsGet`,
    /// `aiProjectsList`, `aiParticipantsList` and `aiModelCatalogGet` (once per kind).
    AiSettings,
    AiProjects,
    AiParticipants,
    AiModels,
    /// The MCP connection screen (P3g2): `mcpStatus`, read when it opens.
    Mcp,
    /// The newest `mcpDetect` and `mcpPreview` answers: no screen of their own, and never read
    /// by themselves (each is the owner's click for one agent).
    McpDetect,
    McpPreview,
    /// The AI talk group's schedules (P4e): `scheduleList`, read when the screen opens.
    Schedules,
    /// The agent browser's saved logins (step 5): `browserSiteList`, read when it opens.
    BrowserSites,
    /// The desktop VM's idle time: `desktopVmGet`, read when the desktop VM screen opens.
    DesktopVm,
}

impl ConfigScreen {
    pub const ALL: [ConfigScreen; 22] = [
        ConfigScreen::Profiles,
        ConfigScreen::SshKeys,
        ConfigScreen::HostKeys,
        ConfigScreen::ApprovalKeys,
        ConfigScreen::Rooms,
        ConfigScreen::Network,
        ConfigScreen::DevicePermissions,
        ConfigScreen::ExecProfiles,
        ConfigScreen::Activity,
        ConfigScreen::Retention,
        ConfigScreen::ServerKeys,
        ConfigScreen::AiChat,
        ConfigScreen::AiSettings,
        ConfigScreen::AiProjects,
        ConfigScreen::AiParticipants,
        ConfigScreen::AiModels,
        ConfigScreen::Mcp,
        ConfigScreen::McpDetect,
        ConfigScreen::McpPreview,
        ConfigScreen::Schedules,
        ConfigScreen::BrowserSites,
        ConfigScreen::DesktopVm,
    ];

    /// The lists that the screen shows. The profile form picks keys from the key list.
    pub fn lists(self) -> &'static [ConfigScreen] {
        match self {
            ConfigScreen::Profiles => &[ConfigScreen::Profiles, ConfigScreen::SshKeys],
            ConfigScreen::SshKeys => &[ConfigScreen::SshKeys],
            ConfigScreen::HostKeys => &[ConfigScreen::HostKeys],
            ConfigScreen::ApprovalKeys => &[ConfigScreen::ApprovalKeys],
            ConfigScreen::Rooms => &[ConfigScreen::Rooms],
            ConfigScreen::Network => &[ConfigScreen::Network, ConfigScreen::ServerKeys],
            ConfigScreen::DevicePermissions => &[],
            // The agent area reads the agents (`aiParticipantsList`), the model catalogs, and the
            // MCP status (whether the browser's switches are on, owner decision 2026-12-17).
            ConfigScreen::ExecProfiles => &[
                ConfigScreen::ExecProfiles,
                ConfigScreen::AiParticipants,
                ConfigScreen::AiModels,
                ConfigScreen::Mcp,
            ],
            ConfigScreen::AiChat => &[
                ConfigScreen::AiSettings,
                ConfigScreen::AiProjects,
                ConfigScreen::AiParticipants,
            ],
            ConfigScreen::AiSettings => &[ConfigScreen::AiSettings],
            ConfigScreen::AiProjects => &[ConfigScreen::AiProjects],
            ConfigScreen::AiParticipants => &[ConfigScreen::AiParticipants],
            ConfigScreen::AiModels => &[ConfigScreen::AiModels],
            ConfigScreen::Mcp => &[ConfigScreen::Mcp],
            // Never due by themselves (`wants_list`), but reloaded like a list.
            ConfigScreen::McpDetect => &[ConfigScreen::McpDetect],
            ConfigScreen::McpPreview => &[ConfigScreen::McpPreview],
            ConfigScreen::Schedules => &[ConfigScreen::Schedules],
            // No agents in the form any more (owner decision 2026-12-17).
            ConfigScreen::BrowserSites => &[ConfigScreen::BrowserSites],
            ConfigScreen::Activity => &[ConfigScreen::Activity, ConfigScreen::Retention],
            ConfigScreen::Retention => &[ConfigScreen::Retention],
            ConfigScreen::ServerKeys => &[ConfigScreen::ServerKeys],
            ConfigScreen::DesktopVm => &[ConfigScreen::DesktopVm],
        }
    }
}

/// One list read. **A read**: it changes nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigList {
    /// One page of 20, after this profile ID or from the start.
    Profiles {
        after: Option<ProfileId>,
    },
    SshKeys,
    HostKeys,
    ApprovalKeys,
    Rooms,
    Network,
    /// One page of 8, after this ID or from the start.
    ExecProfiles {
        after: Option<ExecProfileId>,
    },
    /// `pcActivity` (from the daemon's memory).
    Activity,
    /// `retentionGet`.
    Retention,
    /// `serverKeysGet`.
    ServerKeys,
    /// `aiSettingsGet`.
    AiSettings,
    /// `aiProjectsList`.
    AiProjects,
    /// `aiParticipantsList`.
    AiParticipants,
    /// `aiModelCatalogGet` for one kind. The four kinds are read one after the other.
    AiModels {
        kind: AiAdapterKind,
    },
    /// `mcpStatus`.
    McpStatus,
    /// `mcpDetect` of one agent: static detection, the daemon runs nothing. Only on a click.
    McpDetect {
        profile_id: ExecProfileId,
    },
    /// `mcpPreview` of one agent: what applying would change, and the manual guide. Writes
    /// nothing. Only on a click.
    McpPreview {
        profile_id: ExecProfileId,
    },
    /// `scheduleList` (P4e).
    Schedules,
    /// `browserSiteList` (step 5).
    BrowserSites,
    /// `desktopVmGet`.
    DesktopVm,
}

impl ConfigList {
    /// The first (or only) read of a list.
    pub fn first(screen: ConfigScreen) -> Self {
        match screen {
            ConfigScreen::Profiles => ConfigList::Profiles { after: None },
            ConfigScreen::SshKeys => ConfigList::SshKeys,
            ConfigScreen::HostKeys => ConfigList::HostKeys,
            ConfigScreen::ApprovalKeys => ConfigList::ApprovalKeys,
            ConfigScreen::Rooms => ConfigList::Rooms,
            ConfigScreen::ExecProfiles => ConfigList::ExecProfiles { after: None },
            ConfigScreen::Activity => ConfigList::Activity,
            ConfigScreen::Retention => ConfigList::Retention,
            ConfigScreen::ServerKeys => ConfigList::ServerKeys,
            ConfigScreen::AiSettings | ConfigScreen::AiChat => ConfigList::AiSettings,
            ConfigScreen::AiProjects => ConfigList::AiProjects,
            ConfigScreen::AiParticipants => ConfigList::AiParticipants,
            ConfigScreen::AiModels => ConfigList::AiModels {
                kind: AiAdapterKind::ALL[0],
            },
            ConfigScreen::Mcp => ConfigList::McpStatus,
            // Never asked: the permission screen has no list, and a detection or a preview needs
            // the agent that the owner clicked (`ConfigLists::ask`).
            ConfigScreen::Network | ConfigScreen::DevicePermissions => ConfigList::Network,
            ConfigScreen::McpDetect | ConfigScreen::McpPreview => ConfigList::McpStatus,
            ConfigScreen::Schedules => ConfigList::Schedules,
            ConfigScreen::BrowserSites => ConfigList::BrowserSites,
            ConfigScreen::DesktopVm => ConfigList::DesktopVm,
        }
    }

    pub fn screen(&self) -> ConfigScreen {
        match self {
            ConfigList::Profiles { .. } => ConfigScreen::Profiles,
            ConfigList::SshKeys => ConfigScreen::SshKeys,
            ConfigList::HostKeys => ConfigScreen::HostKeys,
            ConfigList::ApprovalKeys => ConfigScreen::ApprovalKeys,
            ConfigList::Rooms => ConfigScreen::Rooms,
            ConfigList::Network => ConfigScreen::Network,
            ConfigList::ExecProfiles { .. } => ConfigScreen::ExecProfiles,
            ConfigList::Activity => ConfigScreen::Activity,
            ConfigList::Retention => ConfigScreen::Retention,
            ConfigList::ServerKeys => ConfigScreen::ServerKeys,
            ConfigList::AiSettings => ConfigScreen::AiSettings,
            ConfigList::AiProjects => ConfigScreen::AiProjects,
            ConfigList::AiParticipants => ConfigScreen::AiParticipants,
            ConfigList::AiModels { .. } => ConfigScreen::AiModels,
            ConfigList::McpStatus => ConfigScreen::Mcp,
            ConfigList::McpDetect { .. } => ConfigScreen::McpDetect,
            ConfigList::McpPreview { .. } => ConfigScreen::McpPreview,
            ConfigList::Schedules => ConfigScreen::Schedules,
            ConfigList::BrowserSites => ConfigScreen::BrowserSites,
            ConfigList::DesktopVm => ConfigScreen::DesktopVm,
        }
    }

    /// The read command. `None` only if the page limit can't be built.
    pub fn command(&self) -> Option<Command> {
        Some(match self {
            ConfigList::Profiles { after } => Command::ProfilesList(ProfilesList {
                after: after.clone(),
                limit: PageLimit::new(PROFILES_PAGE_MAX).ok()?,
            }),
            ConfigList::SshKeys => Command::SshKeysList(Empty {}),
            ConfigList::HostKeys => Command::HostKeysList(Empty {}),
            ConfigList::ApprovalKeys => Command::ApprovalKeysList(Empty {}),
            ConfigList::Rooms => Command::RoomsList(Empty {}),
            ConfigList::Network => Command::NetworkGet(Empty {}),
            ConfigList::ExecProfiles { after } => Command::ExecProfilesList(ExecProfilesList {
                after: after.clone(),
                limit: PageLimit::new(EXEC_PROFILES_PAGE_MAX).ok()?,
            }),
            ConfigList::Activity => Command::PcActivity(Empty {}),
            ConfigList::Retention => Command::RetentionGet(Empty {}),
            ConfigList::ServerKeys => Command::ServerKeysGet(Empty {}),
            ConfigList::AiSettings => Command::AiSettingsGet(Empty {}),
            ConfigList::AiProjects => Command::AiProjectsList(Empty {}),
            ConfigList::AiParticipants => Command::AiParticipantsList(Empty {}),
            ConfigList::AiModels { kind } => Command::AiModelCatalogGet(AiModelCatalogGet {
                adapter_kind: *kind,
            }),
            ConfigList::McpStatus => Command::McpStatus(Empty {}),
            ConfigList::McpDetect { profile_id } => Command::McpDetect(ExecProfileRef {
                profile_id: profile_id.clone(),
            }),
            ConfigList::McpPreview { profile_id } => Command::McpPreview(ExecProfileRef {
                profile_id: profile_id.clone(),
            }),
            ConfigList::Schedules => Command::ScheduleList(Empty {}),
            ConfigList::BrowserSites => Command::BrowserSiteList(Empty {}),
            ConfigList::DesktopVm => Command::DesktopVmGet(Empty {}),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Lists
// ---------------------------------------------------------------------------------------------

/// One list as last read.
#[derive(Debug)]
pub struct Listed<T> {
    /// `None`: not read yet, or to be read again from the start.
    pub page: Option<T>,
    /// The daemon run that `page` came from.
    pub instance: Option<InstanceId>,
    /// A read is on its way.
    pub waiting: bool,
    /// The newest read got no list. Shown, and not read again until the owner asks.
    pub problem: Option<String>,
    /// A reload was asked for while a read was on its way: that read, and every page that
    /// would follow it, is dropped when it comes, and the list is read again from the start.
    /// So pages from before and after a change are never mixed.
    pub dirty: bool,
}

impl<T> Default for Listed<T> {
    fn default() -> Self {
        Listed {
            page: None,
            instance: None,
            waiting: false,
            problem: None,
            dirty: false,
        }
    }
}

impl<T> Listed<T> {
    /// Whether it should be read now, for the run whose state is shown.
    fn wants(&self, current: Option<InstanceId>) -> bool {
        !self.waiting
            && self.problem.is_none()
            && (self.page.is_none() || (current.is_some() && self.instance != current))
    }

    fn reload(&mut self) {
        if self.waiting {
            self.dirty = true;
        } else {
            self.page = None;
            self.problem = None;
        }
    }

    /// A read came back: if a reload was asked for meanwhile, drop what is shown and what came,
    /// and say so (`true`), so that the list is read again from the start.
    fn take_dirty(&mut self) -> bool {
        if !std::mem::take(&mut self.dirty) {
            return false;
        }
        self.page = None;
        self.instance = None;
        self.problem = None;
        true
    }
}

/// Profiles come in pages of 20; they are read one after the other.
#[derive(Debug, Default)]
pub struct ProfilePages {
    pub items: Vec<ProfileView>,
    pub omitted: u32,
    /// The next page is still to be read.
    pub more: Option<ProfileId>,
}

/// AI CLI profiles come in pages of 8; they are read one after the other.
#[derive(Debug, Default)]
pub struct ExecPages {
    pub items: Vec<ExecProfileView>,
    pub omitted: u32,
    /// The next page is still to be read.
    pub more: Option<ExecProfileId>,
}

/// The model catalogs, one per adapter kind, read one after the other.
#[derive(Debug, Default)]
pub struct AiCatalogs {
    pub items: Vec<AiModelCatalog>,
}

impl AiCatalogs {
    /// The catalog of one kind, once it is read.
    pub fn of(&self, kind: AiAdapterKind) -> Option<&AiModelCatalog> {
        self.items.iter().find(|c| c.adapter_kind == kind)
    }
}

/// Every list of the configuration screens.
#[derive(Debug, Default)]
pub struct ConfigLists {
    pub profiles: Listed<ProfilePages>,
    pub ssh_keys: Listed<SshKeysPage>,
    pub host_keys: Listed<HostKeysPage>,
    pub approval_keys: Listed<ApprovalKeysPage>,
    pub rooms: Listed<RoomsPage>,
    pub network: Listed<NetworkView>,
    pub exec_profiles: Listed<ExecPages>,
    pub activity: Listed<PcActivity>,
    pub retention: Listed<RetentionSpec>,
    /// `desktopVmGet`.
    pub desktop_vm: Listed<DesktopVmSpec>,
    pub server_keys: Listed<ServerKeysView>,
    pub ai_settings: Listed<AiSettingsView>,
    pub ai_projects: Listed<AiProjectsPage>,
    pub ai_participants: Listed<AiParticipantsPage>,
    pub ai_models: Listed<AiCatalogs>,
    /// `mcpStatus`.
    pub mcp: Listed<McpStatusView>,
    /// The newest `mcpDetect` answer (of the agent it names).
    pub mcp_detect: Listed<McpDetectedView>,
    /// The newest preview of one agent: an `mcpPreview` answer, or the new preview that answered
    /// an `mcpApply` without a matching confirmation ([`ConfigLists::set_mcp_preview`]).
    pub mcp_preview: Listed<McpPreviewView>,
    /// `scheduleList` (P4e).
    pub schedules: Listed<ScheduleListView>,
    /// `browserSiteList` (step 5).
    pub browser_sites: Listed<BrowserSiteListView>,
}

impl ConfigLists {
    fn wants_list(&self, list: ConfigScreen, current: Option<InstanceId>) -> bool {
        match list {
            ConfigScreen::Profiles => self.profiles.wants(current),
            ConfigScreen::SshKeys => self.ssh_keys.wants(current),
            ConfigScreen::HostKeys => self.host_keys.wants(current),
            ConfigScreen::ApprovalKeys => self.approval_keys.wants(current),
            ConfigScreen::Rooms => self.rooms.wants(current),
            ConfigScreen::Network => self.network.wants(current),
            ConfigScreen::ExecProfiles => self.exec_profiles.wants(current),
            ConfigScreen::Activity => self.activity.wants(current),
            ConfigScreen::Retention => self.retention.wants(current),
            ConfigScreen::DesktopVm => self.desktop_vm.wants(current),
            ConfigScreen::ServerKeys => self.server_keys.wants(current),
            ConfigScreen::AiSettings => self.ai_settings.wants(current),
            ConfigScreen::AiProjects => self.ai_projects.wants(current),
            ConfigScreen::AiParticipants => self.ai_participants.wants(current),
            ConfigScreen::AiModels => self.ai_models.wants(current),
            ConfigScreen::Mcp => self.mcp.wants(current),
            ConfigScreen::Schedules => self.schedules.wants(current),
            ConfigScreen::BrowserSites => self.browser_sites.wants(current),
            // Screens whose lists are read one by one, and the reads that only a click asks for.
            ConfigScreen::AiChat
            | ConfigScreen::DevicePermissions
            | ConfigScreen::McpDetect
            | ConfigScreen::McpPreview => false,
        }
    }

    fn set_waiting(&mut self, list: ConfigScreen, waiting: bool) {
        match list {
            ConfigScreen::Profiles => self.profiles.waiting = waiting,
            ConfigScreen::SshKeys => self.ssh_keys.waiting = waiting,
            ConfigScreen::HostKeys => self.host_keys.waiting = waiting,
            ConfigScreen::ApprovalKeys => self.approval_keys.waiting = waiting,
            ConfigScreen::Rooms => self.rooms.waiting = waiting,
            ConfigScreen::Network => self.network.waiting = waiting,
            ConfigScreen::ExecProfiles => self.exec_profiles.waiting = waiting,
            ConfigScreen::Activity => self.activity.waiting = waiting,
            ConfigScreen::Retention => self.retention.waiting = waiting,
            ConfigScreen::DesktopVm => self.desktop_vm.waiting = waiting,
            ConfigScreen::ServerKeys => self.server_keys.waiting = waiting,
            ConfigScreen::AiSettings => self.ai_settings.waiting = waiting,
            ConfigScreen::AiProjects => self.ai_projects.waiting = waiting,
            ConfigScreen::AiParticipants => self.ai_participants.waiting = waiting,
            ConfigScreen::AiModels => self.ai_models.waiting = waiting,
            ConfigScreen::Mcp => self.mcp.waiting = waiting,
            ConfigScreen::McpDetect => self.mcp_detect.waiting = waiting,
            ConfigScreen::McpPreview => self.mcp_preview.waiting = waiting,
            ConfigScreen::Schedules => self.schedules.waiting = waiting,
            ConfigScreen::BrowserSites => self.browser_sites.waiting = waiting,
            ConfigScreen::AiChat | ConfigScreen::DevicePermissions => {}
        }
    }

    /// The owner's click on "감지" or "미리보기" of one agent: the read to send, marked as on its
    /// way. `None` while one of the same kind is on its way, and for any other list (those are
    /// read by [`Self::due`]). **A read**: the daemon runs and writes nothing.
    pub fn ask(&mut self, list: ConfigList) -> Option<ConfigList> {
        let slot_waiting = match &list {
            ConfigList::McpDetect { .. } => {
                let s = &mut self.mcp_detect;
                (!s.waiting).then(|| {
                    s.waiting = true;
                    s.problem = None;
                })
            }
            ConfigList::McpPreview { .. } => {
                let s = &mut self.mcp_preview;
                (!s.waiting).then(|| {
                    s.waiting = true;
                    s.problem = None;
                })
            }
            _ => None,
        };
        slot_waiting.map(|()| list)
    }

    /// The preview that answered an `mcpApply` (nothing written): shown instead of the old one,
    /// so that the next apply is for the file as it is now.
    pub fn set_mcp_preview(&mut self, instance: InstanceId, view: McpPreviewView) {
        store(&mut self.mcp_preview, instance, view);
    }

    /// The reads that `screen` needs now, each marked as on its way. **Reads only.**
    pub fn due(&mut self, screen: ConfigScreen, current: Option<InstanceId>) -> Vec<ConfigList> {
        let mut out = Vec::new();
        for list in screen.lists() {
            if self.wants_list(*list, current) {
                self.set_waiting(*list, true);
                out.push(ConfigList::first(*list));
            }
        }
        out
    }

    /// "다시 읽기", or after a change of the screen: its lists are read again from the start.
    pub fn reload(&mut self, screen: ConfigScreen) {
        for list in screen.lists() {
            match list {
                ConfigScreen::Profiles => self.profiles.reload(),
                ConfigScreen::SshKeys => self.ssh_keys.reload(),
                ConfigScreen::HostKeys => self.host_keys.reload(),
                ConfigScreen::ApprovalKeys => self.approval_keys.reload(),
                ConfigScreen::Rooms => self.rooms.reload(),
                ConfigScreen::Network => self.network.reload(),
                ConfigScreen::ExecProfiles => self.exec_profiles.reload(),
                ConfigScreen::Activity => self.activity.reload(),
                ConfigScreen::Retention => self.retention.reload(),
                ConfigScreen::DesktopVm => self.desktop_vm.reload(),
                ConfigScreen::ServerKeys => self.server_keys.reload(),
                ConfigScreen::AiSettings => self.ai_settings.reload(),
                ConfigScreen::AiProjects => self.ai_projects.reload(),
                ConfigScreen::AiParticipants => self.ai_participants.reload(),
                ConfigScreen::AiModels => self.ai_models.reload(),
                // A change of the MCP screen: the preview and the detection shown may be of the
                // file as it was before. They go too (read again on the owner's click).
                ConfigScreen::Mcp => {
                    self.mcp.reload();
                    self.mcp_detect.reload();
                    self.mcp_preview.reload();
                }
                ConfigScreen::McpDetect => self.mcp_detect.reload(),
                ConfigScreen::McpPreview => self.mcp_preview.reload(),
                ConfigScreen::Schedules => self.schedules.reload(),
                ConfigScreen::BrowserSites => self.browser_sites.reload(),
                ConfigScreen::AiChat | ConfigScreen::DevicePermissions => {}
            }
        }
    }

    /// The answer to `list`. `current` is the run of the shown state. Returns the next profile
    /// page to read, if there is one (a read).
    pub fn on_reply(
        &mut self,
        list: &ConfigList,
        current: Option<InstanceId>,
        reply: Result<(InstanceId, ReadResult), &RequestError>,
    ) -> Option<ConfigList> {
        let screen = list.screen();
        self.set_waiting(screen, false);
        // A change (or the owner) asked for a reload while this was on its way: whatever it
        // holds may be from before the change. Read again from the start.
        if self.take_dirty(screen) {
            return None;
        }
        let what = text::config_list_name(screen);
        let (instance, result) = match reply {
            Ok(r) => r,
            Err(e) => {
                self.set_problem(screen, text::read_error(what, e));
                return None;
            }
        };
        // Another run than the shown state's: read again once they agree.
        if current.is_some_and(|run| run != instance) {
            self.reload(screen);
            return None;
        }
        let ok = match result {
            ReadResult::Answered(ok) => ok,
            ReadResult::NoAnswer(problem) => {
                self.set_problem(screen, text::config_list_problem(what, problem));
                return None;
            }
        };
        match (list, ok) {
            (ConfigList::Profiles { after }, OkResult::Profiles(page)) => {
                let pages = &mut self.profiles;
                // A later page of another run, or one that doesn't follow: from the start.
                let follows = match after {
                    None => true,
                    Some(a) => {
                        pages.instance == Some(instance)
                            && pages
                                .page
                                .as_ref()
                                .is_some_and(|p| p.more.as_ref() == Some(a))
                    }
                };
                if !follows {
                    pages.reload();
                    return None;
                }
                let into = match after {
                    None => pages.page.insert(ProfilePages::default()),
                    Some(_) => pages.page.get_or_insert_with(ProfilePages::default),
                };
                into.items.extend(page.items.into_vec());
                into.omitted = into.omitted.saturating_add(page.omitted);
                into.more = page.next_after.clone();
                pages.instance = Some(instance);
                pages.problem = None;
                let next = page
                    .next_after
                    .map(|after| ConfigList::Profiles { after: Some(after) });
                if next.is_some() {
                    pages.waiting = true;
                }
                next
            }
            (ConfigList::ExecProfiles { after }, OkResult::ExecProfiles(page)) => {
                let pages = &mut self.exec_profiles;
                // Like the profile pages: one that doesn't follow starts again.
                let follows = match after {
                    None => true,
                    Some(a) => {
                        pages.instance == Some(instance)
                            && pages
                                .page
                                .as_ref()
                                .is_some_and(|p| p.more.as_ref() == Some(a))
                    }
                };
                if !follows {
                    pages.reload();
                    return None;
                }
                let into = match after {
                    None => pages.page.insert(ExecPages::default()),
                    Some(_) => pages.page.get_or_insert_with(ExecPages::default),
                };
                into.items.extend(page.items.into_vec());
                into.omitted = into.omitted.saturating_add(page.omitted);
                into.more = page.next_after.clone();
                pages.instance = Some(instance);
                pages.problem = None;
                let next = page
                    .next_after
                    .map(|after| ConfigList::ExecProfiles { after: Some(after) });
                if next.is_some() {
                    pages.waiting = true;
                }
                next
            }
            (ConfigList::SshKeys, OkResult::SshKeys(page)) => {
                store(&mut self.ssh_keys, instance, page);
                None
            }
            (ConfigList::HostKeys, OkResult::HostKeys(page)) => {
                store(&mut self.host_keys, instance, page);
                None
            }
            (ConfigList::ApprovalKeys, OkResult::ApprovalKeys(page)) => {
                store(&mut self.approval_keys, instance, page);
                None
            }
            (ConfigList::Rooms, OkResult::Rooms(page)) => {
                store(&mut self.rooms, instance, page);
                None
            }
            (ConfigList::Network, OkResult::Network(view)) => {
                store(&mut self.network, instance, view);
                None
            }
            (ConfigList::Activity, OkResult::PcActivity(view)) => {
                store(&mut self.activity, instance, view);
                None
            }
            (ConfigList::ServerKeys, OkResult::ServerKeys(view)) => {
                store(&mut self.server_keys, instance, view);
                None
            }
            (ConfigList::Retention, OkResult::Retention(spec)) => {
                store(&mut self.retention, instance, spec);
                None
            }
            (ConfigList::DesktopVm, OkResult::DesktopVm(spec)) => {
                store(&mut self.desktop_vm, instance, spec);
                None
            }
            (ConfigList::AiSettings, OkResult::AiSettings(view)) => {
                store(&mut self.ai_settings, instance, view);
                None
            }
            (ConfigList::AiProjects, OkResult::AiProjects(page)) => {
                store(&mut self.ai_projects, instance, page);
                None
            }
            (ConfigList::AiParticipants, OkResult::AiParticipants(page)) => {
                store(&mut self.ai_participants, instance, page);
                None
            }
            (ConfigList::AiModels { kind }, OkResult::AiModelCatalog(catalog)) => {
                let pages = &mut self.ai_models;
                let index = AiAdapterKind::ALL.iter().position(|k| k == kind);
                // A catalog of another kind than asked for says nothing about this one.
                let Some(index) = index.filter(|_| catalog.adapter_kind == *kind) else {
                    self.set_problem(screen, text::config_list_unexpected(what));
                    return None;
                };
                // Like the profile pages: one that doesn't follow starts again.
                let follows = index == 0
                    || (pages.instance == Some(instance)
                        && pages.page.as_ref().is_some_and(|p| p.items.len() == index));
                if !follows {
                    pages.reload();
                    return None;
                }
                let into = if index == 0 {
                    pages.page.insert(AiCatalogs::default())
                } else {
                    pages.page.get_or_insert_with(AiCatalogs::default)
                };
                into.items.push(catalog);
                pages.instance = Some(instance);
                pages.problem = None;
                let next = AiAdapterKind::ALL
                    .get(index + 1)
                    .map(|kind| ConfigList::AiModels { kind: *kind });
                if next.is_some() {
                    pages.waiting = true;
                }
                next
            }
            (ConfigList::McpStatus, OkResult::McpStatus(view)) => {
                store(&mut self.mcp, instance, view);
                None
            }
            // Only the answer about the agent that was asked for.
            (ConfigList::McpDetect { profile_id }, OkResult::McpDetected(view))
                if view.profile_id == *profile_id =>
            {
                store(&mut self.mcp_detect, instance, view);
                None
            }
            (ConfigList::McpPreview { profile_id }, OkResult::McpPreview(view))
                if view.profile_id == *profile_id =>
            {
                store(&mut self.mcp_preview, instance, view);
                None
            }
            (ConfigList::Schedules, OkResult::ScheduleList(view)) => {
                store(&mut self.schedules, instance, view);
                None
            }
            (ConfigList::BrowserSites, OkResult::BrowserSiteList(view)) => {
                store(&mut self.browser_sites, instance, view);
                None
            }
            (_, _) => {
                self.set_problem(screen, text::config_list_unexpected(what));
                None
            }
        }
    }

    fn take_dirty(&mut self, screen: ConfigScreen) -> bool {
        match screen {
            ConfigScreen::Profiles => self.profiles.take_dirty(),
            ConfigScreen::SshKeys => self.ssh_keys.take_dirty(),
            ConfigScreen::HostKeys => self.host_keys.take_dirty(),
            ConfigScreen::ApprovalKeys => self.approval_keys.take_dirty(),
            ConfigScreen::Rooms => self.rooms.take_dirty(),
            ConfigScreen::Network => self.network.take_dirty(),
            ConfigScreen::ExecProfiles => self.exec_profiles.take_dirty(),
            ConfigScreen::Activity => self.activity.take_dirty(),
            ConfigScreen::Retention => self.retention.take_dirty(),
            ConfigScreen::DesktopVm => self.desktop_vm.take_dirty(),
            ConfigScreen::ServerKeys => self.server_keys.take_dirty(),
            ConfigScreen::AiSettings => self.ai_settings.take_dirty(),
            ConfigScreen::AiProjects => self.ai_projects.take_dirty(),
            ConfigScreen::AiParticipants => self.ai_participants.take_dirty(),
            ConfigScreen::AiModels => self.ai_models.take_dirty(),
            ConfigScreen::Mcp => self.mcp.take_dirty(),
            ConfigScreen::McpDetect => self.mcp_detect.take_dirty(),
            ConfigScreen::McpPreview => self.mcp_preview.take_dirty(),
            ConfigScreen::Schedules => self.schedules.take_dirty(),
            ConfigScreen::BrowserSites => self.browser_sites.take_dirty(),
            ConfigScreen::AiChat | ConfigScreen::DevicePermissions => false,
        }
    }

    fn set_problem(&mut self, screen: ConfigScreen, problem: String) {
        let slot = match screen {
            ConfigScreen::Profiles => &mut self.profiles.problem,
            ConfigScreen::SshKeys => &mut self.ssh_keys.problem,
            ConfigScreen::HostKeys => &mut self.host_keys.problem,
            ConfigScreen::ApprovalKeys => &mut self.approval_keys.problem,
            ConfigScreen::Rooms => &mut self.rooms.problem,
            ConfigScreen::Network => &mut self.network.problem,
            ConfigScreen::ExecProfiles => &mut self.exec_profiles.problem,
            ConfigScreen::Activity => &mut self.activity.problem,
            ConfigScreen::Retention => &mut self.retention.problem,
            ConfigScreen::DesktopVm => &mut self.desktop_vm.problem,
            ConfigScreen::ServerKeys => &mut self.server_keys.problem,
            ConfigScreen::AiSettings => &mut self.ai_settings.problem,
            ConfigScreen::AiProjects => &mut self.ai_projects.problem,
            ConfigScreen::AiParticipants => &mut self.ai_participants.problem,
            ConfigScreen::AiModels => &mut self.ai_models.problem,
            ConfigScreen::Mcp => &mut self.mcp.problem,
            ConfigScreen::McpDetect => &mut self.mcp_detect.problem,
            ConfigScreen::McpPreview => &mut self.mcp_preview.problem,
            ConfigScreen::Schedules => &mut self.schedules.problem,
            ConfigScreen::BrowserSites => &mut self.browser_sites.problem,
            ConfigScreen::AiChat | ConfigScreen::DevicePermissions => return,
        };
        *slot = Some(problem);
    }

    /// The imported keys, for the profile form's key choice.
    pub fn keys(&self) -> &[SshKeyView] {
        self.ssh_keys
            .page
            .as_ref()
            .map_or(&[][..], |p| p.items.as_slice())
    }
}

fn store<T>(slot: &mut Listed<T>, instance: InstanceId, page: T) {
    slot.page = Some(page);
    slot.instance = Some(instance);
    slot.problem = None;
}

// ---------------------------------------------------------------------------------------------
// Changes
// ---------------------------------------------------------------------------------------------

/// A configuration change, confirmed in its dialog. Only [`ConfigDialog::confirm`] makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigChange {
    ProfileCreate(ProfileSpec),
    ProfileUpdate(ProfileUpdate),
    ProfileDisable(ProfileRef),
    SshKeyImport(SshKeyImport),
    SshKeyRemove(SshKeyRef),
    HostKeyApprove(HostKeyApprove),
    HostKeyForget(EndpointRef),
    ApprovalKeyApprove(ApprovalKeyApprove),
    ApprovalKeyRevoke(ApprovalKeyRef),
    RoomRemove(RoomRef),
    NetworkSet(NetworkSpec),
    DevicePermissionSet(DevicePermissionSet),
    /// AI CLI profiles. Each can be answered with a review first (`confirm` is `None`), and
    /// is then sent again with the owner's word and the review's digest.
    ExecProfileCreate(ExecProfileCreate),
    ExecProfileUpdate(ExecProfileUpdate),
    ExecProfileReapprove(ExecProfileReapprove),
    ExecProfileDisable(ExecProfileRef),
    /// The folder labels only: never reviewed.
    ExecProfileCwdLabelsSet(ExecCwdLabelsSet),
    /// L4: a new file for an imported key, under the same ID.
    SshKeyReplace(SshKeyReplace),
    /// J4: end every AI CLI process.
    CliSessionsEndAll,
    /// H4: the retention periods.
    RetentionSet(RetentionSpec),
    /// The desktop VM's idle time.
    DesktopVmSet(DesktopVmSpec),
    /// H4: delete one AI room's history on the PC.
    HistoryClear(RoomRef),
    /// SEC-KEY-02: a new server certificate for the same key.
    ServerCertRenew,
    /// SEC-KEY-04: announce a next server key.
    ServerKeyPrepare,
    ServerKeyCancel,
    /// SEC-KEY-05: switch to the announced key.
    ServerKeyActivate(ServerKeyRef),
    /// SEC-KEY-07: the CA-lost procedure.
    DeviceCaReset,
    /// L8: the sensitive column patterns of a DB profile.
    ProfileSensitiveSet(ProfileSensitiveSet),
    /// L5: write an encrypted backup. The passphrase is in the command (wiped on drop, never
    /// printed).
    BackupCreate(BackupFileRef),
    /// L5: open a backup file and show what it holds. Changes nothing.
    BackupInspect(BackupFileRef),
    /// L5: add what a backup holds.
    BackupRestore(BackupRestore),
    /// G6: the AI root folder. The first send (no confirmation) only asks for a review.
    AiSettingsSet(AiSettingsSet),
    /// G6: an agent's handle, adapter kind and icon (outside the digest: no review).
    ExecProfileAgentSet(ExecProfileAgentSet),
    /// G6: an agent's folder policy, model and template (inside the digest: a review first).
    ExecProfileModelSet(ExecProfileModelSet),
    /// G6: a PNG file as an agent's icon (outside the digest).
    AiAgentIconSet(AiAgentIconSet),
    /// P3g2: the owner's switch of one feature. Turning one on is reviewed first.
    McpFeatureSet(McpFeatureSet),
    /// P3g2: the MCP endpoint's port.
    McpPortSet(McpPortSet),
    /// P3g2: a CLI version that the owner checked for real (reviewed first).
    CliVerifiedSet(CliVerifiedSet),
    CliVerifiedRemove(CliVerifiedRemove),
    /// P3g2: write the Bridge's entry into an agent's CLI config (the preview's word and hash).
    McpApply(McpApply),
    /// P3g2: remove the entry that the Bridge wrote, and only that one.
    McpRemove(ExecProfileRef),
    /// P3g2: put back the file from before the Bridge's last write (reviewed if it changed).
    McpRestore(McpRestore),
    /// P3g2: an agent's static read-only token (reviewed first; shown once).
    McpStaticTokenIssue(McpStaticTokenIssue),
    McpStaticTokenRevoke(ExecProfileRef),
    /// P4e: an AI talk group schedule (`schedule::request` makes the payload). The PC never
    /// approves one.
    /// Step 5: the agent browser's saved logins. The values are in the command (wiped on
    /// drop, never printed).
    BrowserSiteAdd(BrowserSiteAdd),
    BrowserSiteEdit(BrowserSiteEdit),
    BrowserSiteRemove(BrowserSiteRef),
    SchedulePause(ScheduleRef),
    ScheduleResume(ScheduleRef),
    ScheduleDelete(ScheduleRef),
}

impl ConfigChange {
    /// The same change with the owner's confirmation of a review. `None` for a change that has
    /// no review (a disable).
    pub fn with_confirm(&self, confirm: ExecConfirm) -> Option<ConfigChange> {
        match self {
            ConfigChange::ExecProfileCreate(c) => {
                Some(ConfigChange::ExecProfileCreate(ExecProfileCreate {
                    spec: c.spec.clone(),
                    confirm: Some(confirm),
                }))
            }
            ConfigChange::ExecProfileUpdate(u) => {
                Some(ConfigChange::ExecProfileUpdate(ExecProfileUpdate {
                    profile_id: u.profile_id.clone(),
                    spec: u.spec.clone(),
                    confirm: Some(confirm),
                }))
            }
            ConfigChange::ExecProfileReapprove(r) => {
                Some(ConfigChange::ExecProfileReapprove(ExecProfileReapprove {
                    profile_id: r.profile_id.clone(),
                    confirm: Some(confirm),
                }))
            }
            ConfigChange::AiSettingsSet(s) => {
                let mut s = s.clone();
                s.confirm = Some(confirm);
                Some(ConfigChange::AiSettingsSet(s))
            }
            ConfigChange::ExecProfileModelSet(m) => {
                let mut m = m.clone();
                m.confirm = Some(confirm);
                Some(ConfigChange::ExecProfileModelSet(m))
            }
            ConfigChange::McpFeatureSet(s) => {
                let mut s = s.clone();
                s.confirm = Some(confirm);
                Some(ConfigChange::McpFeatureSet(s))
            }
            ConfigChange::CliVerifiedSet(s) => {
                let mut s = s.clone();
                s.confirm = Some(confirm);
                Some(ConfigChange::CliVerifiedSet(s))
            }
            ConfigChange::McpRestore(r) => {
                let mut r = r.clone();
                r.confirm = Some(confirm);
                Some(ConfigChange::McpRestore(r))
            }
            ConfigChange::McpStaticTokenIssue(i) => {
                let mut i = i.clone();
                i.confirm = Some(confirm);
                Some(ConfigChange::McpStaticTokenIssue(i))
            }
            _ => None,
        }
    }

    /// Whether it already carries a confirmation (it is the second send).
    pub fn confirmed(&self) -> bool {
        match self {
            ConfigChange::ExecProfileCreate(c) => c.confirm.is_some(),
            ConfigChange::ExecProfileUpdate(u) => u.confirm.is_some(),
            ConfigChange::ExecProfileReapprove(r) => r.confirm.is_some(),
            ConfigChange::AiSettingsSet(s) => s.confirm.is_some(),
            ConfigChange::ExecProfileModelSet(m) => m.confirm.is_some(),
            ConfigChange::McpFeatureSet(s) => s.confirm.is_some(),
            ConfigChange::CliVerifiedSet(s) => s.confirm.is_some(),
            ConfigChange::McpApply(a) => a.confirm.is_some(),
            ConfigChange::McpRestore(r) => r.confirm.is_some(),
            ConfigChange::McpStaticTokenIssue(i) => i.confirm.is_some(),
            _ => false,
        }
    }

    /// The screen that shows its result.
    pub fn screen(&self) -> ConfigScreen {
        match self {
            ConfigChange::ProfileCreate(_)
            | ConfigChange::ProfileUpdate(_)
            | ConfigChange::ProfileDisable(_) => ConfigScreen::Profiles,
            ConfigChange::SshKeyImport(_)
            | ConfigChange::SshKeyRemove(_)
            | ConfigChange::SshKeyReplace(_) => ConfigScreen::SshKeys,
            ConfigChange::CliSessionsEndAll | ConfigChange::HistoryClear(_) => {
                ConfigScreen::Activity
            }
            ConfigChange::RetentionSet(_) => ConfigScreen::Retention,
            ConfigChange::DesktopVmSet(_) => ConfigScreen::DesktopVm,
            ConfigChange::ServerCertRenew
            | ConfigChange::ServerKeyPrepare
            | ConfigChange::ServerKeyCancel
            | ConfigChange::ServerKeyActivate(_)
            | ConfigChange::DeviceCaReset => ConfigScreen::ServerKeys,
            // Profiles and the SSH key files that a backup holds: shown with the profiles.
            ConfigChange::ProfileSensitiveSet(_)
            | ConfigChange::BackupCreate(_)
            | ConfigChange::BackupInspect(_)
            | ConfigChange::BackupRestore(_) => ConfigScreen::Profiles,
            ConfigChange::HostKeyApprove(_) | ConfigChange::HostKeyForget(_) => {
                ConfigScreen::HostKeys
            }
            ConfigChange::ApprovalKeyApprove(_) | ConfigChange::ApprovalKeyRevoke(_) => {
                ConfigScreen::ApprovalKeys
            }
            ConfigChange::RoomRemove(_) => ConfigScreen::Rooms,
            ConfigChange::NetworkSet(_) => ConfigScreen::Network,
            ConfigChange::DevicePermissionSet(_) => ConfigScreen::DevicePermissions,
            ConfigChange::ExecProfileCreate(_)
            | ConfigChange::ExecProfileUpdate(_)
            | ConfigChange::ExecProfileReapprove(_)
            | ConfigChange::ExecProfileDisable(_)
            | ConfigChange::ExecProfileCwdLabelsSet(_)
            | ConfigChange::ExecProfileAgentSet(_)
            | ConfigChange::ExecProfileModelSet(_)
            | ConfigChange::AiAgentIconSet(_) => ConfigScreen::ExecProfiles,
            ConfigChange::AiSettingsSet(_) => ConfigScreen::AiChat,
            ConfigChange::McpFeatureSet(_)
            | ConfigChange::McpPortSet(_)
            | ConfigChange::CliVerifiedSet(_)
            | ConfigChange::CliVerifiedRemove(_)
            | ConfigChange::McpApply(_)
            | ConfigChange::McpRemove(_)
            | ConfigChange::McpRestore(_)
            | ConfigChange::McpStaticTokenIssue(_)
            | ConfigChange::McpStaticTokenRevoke(_) => ConfigScreen::Mcp,
            ConfigChange::SchedulePause(_)
            | ConfigChange::ScheduleResume(_)
            | ConfigChange::ScheduleDelete(_) => ConfigScreen::Schedules,
            ConfigChange::BrowserSiteAdd(_)
            | ConfigChange::BrowserSiteEdit(_)
            | ConfigChange::BrowserSiteRemove(_) => ConfigScreen::BrowserSites,
        }
    }

    pub fn into_command(self) -> Command {
        match self {
            ConfigChange::ProfileCreate(s) => Command::ProfileCreate(s),
            ConfigChange::ProfileUpdate(u) => Command::ProfileUpdate(u),
            ConfigChange::ProfileDisable(p) => Command::ProfileDisable(p),
            ConfigChange::SshKeyImport(k) => Command::SshKeyImport(k),
            ConfigChange::SshKeyRemove(k) => Command::SshKeyRemove(k),
            ConfigChange::HostKeyApprove(h) => Command::HostKeyApprove(h),
            ConfigChange::HostKeyForget(e) => Command::HostKeyForget(e),
            ConfigChange::ApprovalKeyApprove(a) => Command::ApprovalKeyApprove(a),
            ConfigChange::ApprovalKeyRevoke(a) => Command::ApprovalKeyRevoke(a),
            ConfigChange::RoomRemove(r) => Command::RoomRemove(r),
            ConfigChange::NetworkSet(s) => Command::NetworkSet(s),
            ConfigChange::DevicePermissionSet(p) => Command::DevicePermissionSet(p),
            ConfigChange::ExecProfileCreate(c) => Command::ExecProfileCreate(c),
            ConfigChange::ExecProfileUpdate(u) => Command::ExecProfileUpdate(u),
            ConfigChange::ExecProfileReapprove(r) => Command::ExecProfileReapprove(r),
            ConfigChange::ExecProfileDisable(d) => Command::ExecProfileDisable(d),
            ConfigChange::ExecProfileCwdLabelsSet(l) => Command::ExecProfileCwdLabelsSet(l),
            ConfigChange::SshKeyReplace(k) => Command::SshKeyReplace(k),
            ConfigChange::CliSessionsEndAll => Command::CliSessionsEndAll(Empty {}),
            ConfigChange::RetentionSet(r) => Command::RetentionSet(r),
            ConfigChange::DesktopVmSet(d) => Command::DesktopVmSet(d),
            ConfigChange::HistoryClear(r) => Command::HistoryClear(r),
            ConfigChange::ServerCertRenew => Command::ServerCertRenew(Empty {}),
            ConfigChange::ServerKeyPrepare => Command::ServerKeyPrepare(Empty {}),
            ConfigChange::ServerKeyCancel => Command::ServerKeyCancel(Empty {}),
            ConfigChange::ServerKeyActivate(k) => Command::ServerKeyActivate(k),
            ConfigChange::DeviceCaReset => Command::DeviceCaReset(Empty {}),
            ConfigChange::ProfileSensitiveSet(p) => Command::ProfileSensitiveSet(p),
            ConfigChange::BackupCreate(b) => Command::BackupCreate(b),
            ConfigChange::BackupInspect(b) => Command::BackupInspect(b),
            ConfigChange::BackupRestore(b) => Command::BackupRestore(b),
            ConfigChange::AiSettingsSet(s) => Command::AiSettingsSet(s),
            ConfigChange::ExecProfileAgentSet(a) => Command::ExecProfileAgentSet(a),
            ConfigChange::ExecProfileModelSet(m) => Command::ExecProfileModelSet(m),
            ConfigChange::AiAgentIconSet(i) => Command::AiAgentIconSet(i),
            ConfigChange::McpFeatureSet(s) => Command::McpFeatureSet(s),
            ConfigChange::McpPortSet(s) => Command::McpPortSet(s),
            ConfigChange::CliVerifiedSet(s) => Command::CliVerifiedSet(s),
            ConfigChange::CliVerifiedRemove(s) => Command::CliVerifiedRemove(s),
            ConfigChange::McpApply(a) => Command::McpApply(a),
            ConfigChange::McpRemove(r) => Command::McpRemove(r),
            ConfigChange::McpRestore(r) => Command::McpRestore(r),
            ConfigChange::McpStaticTokenIssue(i) => Command::McpStaticTokenIssue(i),
            ConfigChange::McpStaticTokenRevoke(r) => Command::McpStaticTokenRevoke(r),
            ConfigChange::SchedulePause(r) => Command::SchedulePause(r),
            ConfigChange::ScheduleResume(r) => Command::ScheduleResume(r),
            ConfigChange::ScheduleDelete(r) => Command::ScheduleDelete(r),
            ConfigChange::BrowserSiteAdd(a) => Command::BrowserSiteAdd(a),
            ConfigChange::BrowserSiteEdit(e) => Command::BrowserSiteEdit(e),
            ConfigChange::BrowserSiteRemove(r) => Command::BrowserSiteRemove(r),
        }
    }
}

/// What a dialog is about. Made only by the constructors below, each from a list row or a
/// checked form, so that every dialog has the rule of its change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigTarget {
    target: Target,
    origin: Origin,
}

/// Where a target came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// A form that names nothing listed (a new profile, a key import).
    Form,
    /// A list row (or a form filled from one), read from this daemon run. A dialog is opened
    /// only for that run: a row of another run is never acted on.
    Listed(Option<InstanceId>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    ProfileCreate(ProfileSpec),
    ProfileUpdate {
        id: ProfileId,
        spec: ProfileSpec,
        /// The profile as listed. `None`: not known, so every change counts as loosening.
        old: Option<Box<ProfileView>>,
    },
    ProfileDisable(ProfileId),
    KeyImport(SshKeyImport),
    /// The key as listed, to show what its removal touches.
    KeyRemove(Box<SshKeyView>),
    /// A new file for a listed key (L4). `view`: the key as listed, with what it touches.
    KeyReplace {
        view: Box<SshKeyView>,
        path: PcPath,
    },
    /// End every AI CLI process (J4). `running`: the rooms whose process runs, as listed.
    CliEndAll {
        running: usize,
    },
    /// Save the retention periods (H4). `old`: as listed.
    RetentionSet {
        spec: RetentionSpec,
        old: Option<RetentionSpec>,
    },
    /// Save the desktop VM's idle time. `old`: as listed.
    DesktopVmSet {
        spec: DesktopVmSpec,
        old: Option<DesktopVmSpec>,
    },
    /// Delete one AI room's history on the PC (H4). `name`: as listed.
    HistoryClear {
        room_id: RoomId,
        name: String,
    },
    /// SEC-KEY-02. `cert`: as listed.
    ServerCertRenew {
        cert: Option<ServerCertStatus>,
    },
    /// SEC-KEY-04.
    ServerKeyPrepare,
    /// The announced key, as listed.
    ServerKeyCancel(Box<NextServerKeyView>),
    /// SEC-KEY-05: the announced key, as listed.
    ServerKeyActivate(Box<NextServerKeyView>),
    /// SEC-KEY-07. `active`: the devices as the status counted them.
    DeviceCaReset {
        active: Option<u64>,
    },
    /// Replace the sensitive column patterns of a DB profile (L8). Nothing about the old
    /// patterns is listed: the daemon decides whether this drops one (`configLocked`).
    ProfileSensitive {
        profile_id: ProfileId,
        patterns: Vec<SensitivePattern>,
    },
    /// Write an encrypted backup of the profiles and the SSH key files to a new file (L5).
    BackupCreate {
        path: PcPath,
    },
    /// Open a backup file and show what it holds (L5). Changes nothing.
    BackupInspect {
        path: PcPath,
    },
    /// Add what a backup holds, as `BackupInspect` showed it (L5): the file's SHA-256 goes with
    /// the command, so the daemon restores only the file that was shown.
    BackupRestore {
        path: PcPath,
        summary: Box<BackupSummaryView>,
    },
    HostKeyApprove(HostKeyApprove),
    HostKeyForget {
        endpoint: EndpointRef,
        /// The owner rejects a pending key (not a trusted one).
        rejecting: bool,
        /// Keys of this `host:port` in the list, which the daemon all forgets.
        trusted: usize,
        pending: usize,
    },
    ApprovalApprove(ApprovalKeyRef),
    ApprovalRevoke(ApprovalKeyRef),
    RoomRemove(RoomId),
    /// Save the network settings. `old`: the saved ones, as listed. `lan_now`: the running
    /// Bridge listens on the same network now; `external_now`: on the internet (every address).
    /// `old_unclear`: the newest save's result isn't known, so the disk may hold other values
    /// than `old`.
    NetworkSet {
        spec: NetworkSpec,
        old: Box<NetworkSpec>,
        lan_now: bool,
        external_now: bool,
        old_unclear: bool,
    },
    /// Give or take `room.create`. `name`: the device as listed, for the dialog.
    Permission {
        device_id: DeviceId,
        permission: GrantablePermission,
        granted: bool,
        name: String,
    },
    ExecCreate(ExecProfileSpec),
    ExecUpdate {
        id: ExecProfileId,
        spec: ExecProfileSpec,
        /// The profile as listed, to show what changes.
        old: Option<Box<ExecProfileView>>,
    },
    ExecReapprove(Box<ExecProfileView>),
    ExecDisable(Box<ExecProfileView>),
    /// Save the folder labels of a listed profile (shown on the phone; no approval).
    ExecLabels {
        view: Box<ExecProfileView>,
        set: ExecCwdLabelsSet,
    },
    /// Ask Bridge to check a folder as the AI root (first send, nothing is saved). `current`:
    /// the root as listed.
    AiRootSet {
        root_path: ExecPath,
        expected_revision: SafeU64,
        current: Option<ExecPath>,
    },
    /// Save an agent's handle, adapter kind and icon. `view`: the agent as listed.
    AiAgentSet {
        view: Box<AiParticipantView>,
        set: Box<ExecProfileAgentSet>,
    },
    /// A PNG file as an agent's icon. The path is never printed.
    AiIconFile {
        view: Box<AiParticipantView>,
        path: HiddenPath,
    },
    /// Ask for the review of a new folder policy and model (first send, nothing is changed).
    AiModelSet {
        view: Box<AiParticipantView>,
        set: Box<ExecProfileModelSet>,
    },
    /// Bridge's answer to a root change, **with nothing saved**: the word to type. `change` is
    /// what was sent (`again`: with a confirmation that Bridge's review didn't take).
    AiRootReview {
        change: Box<ConfigChange>,
        review: Box<AiRootReview>,
        again: bool,
    },
    /// Bridge's answer to a model change, **with nothing changed**.
    AiModelReview {
        change: Box<ConfigChange>,
        review: Box<ExecModelReview>,
        again: bool,
    },
    /// The daemon's answer to one of the four, **with nothing changed**: what it measured and
    /// the word to type. `change` is what was sent (`again`: with a confirmation, which the
    /// daemon didn't take because its review is another now).
    ExecReview {
        change: Box<ConfigChange>,
        review: Box<ExecProfileReview>,
        again: bool,
    },
    /// P3g2: one feature switch as listed, to `on`. Turning on asks for a review first (nothing
    /// saved by this send); turning off is saved at once.
    McpFeature {
        view: McpFeatureView,
        on: bool,
        revision: SafeU64,
    },
    /// P3g2: the MCP port. `old`: as shown (`saved`: a port was saved, else the default).
    McpPort {
        port: u16,
        old: u16,
        saved: bool,
        revision: SafeU64,
    },
    /// P3g2: a version that the owner checked for real (reviewed first).
    McpVerifiedAdd {
        adapter: McpAdapter,
        version: McpVersionText,
        revision: SafeU64,
    },
    McpVerifiedRemove {
        view: McpVerifiedView,
        revision: SafeU64,
    },
    /// P3g2: write the Bridge's entry, as the preview showed it (its plan holds the word and
    /// the review's digest). Only offered when the daemon said that every gate holds.
    McpApply {
        agent: Box<McpAgentView>,
        preview: Box<McpPreviewView>,
    },
    McpRemove(Box<McpAgentView>),
    McpRestore(Box<McpAgentView>),
    McpTokenIssue(Box<McpAgentView>),
    McpTokenRevoke(Box<McpAgentView>),
    /// The daemon's `mcpReview` of `change`, **with nothing changed**: the word to type.
    McpReview {
        change: Box<ConfigChange>,
        review: Box<McpReviewView>,
        again: bool,
    },
    /// P4e: pause, resume or delete one listed schedule. Its dialog is
    /// [`crate::schedule::dialog`], its confirmation [`crate::schedule::request`].
    Schedule {
        view: Box<ScheduleAdminView>,
        action: ScheduleAction,
    },
    /// Step 5: save a new login. The user name and the password are typed in the dialog.
    BrowserSiteAdd {
        draft: Box<SiteDraft>,
    },
    /// Step 5: change a listed login; each value is typed only when it changes.
    BrowserSiteEdit {
        view: Box<BrowserSiteView>,
        draft: Box<SiteDraft>,
        new_username: bool,
        new_password: bool,
    },
    BrowserSiteRemove(Box<BrowserSiteView>),
}

impl Target {
    /// What a profile update loosens. `Some(None)`: the old values aren't known.
    fn update_loosenings(&self) -> Option<Option<Vec<Loosening>>> {
        match self {
            Target::ProfileUpdate { spec, old, .. } => {
                Some(old.as_deref().and_then(|old| update_loosenings(old, spec)))
            }
            _ => None,
        }
    }

    /// Whether the daemon refuses it during the emergency lock (`configLocked`): anything that
    /// doesn't only tighten. An update counts unless it is known to narrow only.
    fn loosens(&self) -> bool {
        match self {
            Target::ProfileCreate(_)
            | Target::KeyImport(_)
            | Target::HostKeyApprove(_)
            | Target::ApprovalApprove(_) => true,
            // A new key: refused during the lock.
            Target::KeyReplace { .. } => true,
            // A backup takes keys out of the Bridge, a restore adds profiles and keys: refused
            // during the lock. Opening a file changes nothing. Patterns: adding is allowed
            // during the lock and dropping one is not; the client doesn't know the old ones,
            // so the daemon decides (`configLocked`).
            Target::BackupCreate { .. } | Target::BackupRestore { .. } => true,
            Target::BackupInspect { .. } | Target::ProfileSensitive { .. } => false,
            // They only stop or delete things.
            Target::CliEndAll { .. }
            | Target::RetentionSet { .. }
            | Target::HistoryClear { .. } => false,
            // Only when the VM is shut down; no access.
            Target::DesktopVmSet { .. } => false,
            // They change keys and take access; none loosens (the daemon allows them during the
            // lock).
            Target::ServerCertRenew { .. }
            | Target::ServerKeyPrepare
            | Target::ServerKeyCancel(_)
            | Target::ServerKeyActivate(_)
            | Target::DeviceCaReset { .. } => false,
            // An update may only narrow, which the client can't tell (the daemon's rule needs
            // the measured file): it counts as loosening, like a profile update of unknown
            // old values. The daemon decides.
            Target::ExecCreate(_)
            | Target::ExecUpdate { .. }
            | Target::ExecReapprove(_)
            | Target::ExecReview { .. } => true,
            // Not a tightening: the daemon refuses it during the lock.
            Target::ExecLabels { .. } => true,
            // The AI root and the agent's handle, kind, icon and model are refused during the
            // emergency lock (`configLocked`, PROTOCOL §12.5).
            Target::AiRootSet { .. }
            | Target::AiAgentSet { .. }
            | Target::AiIconFile { .. }
            | Target::AiModelSet { .. }
            | Target::AiRootReview { .. }
            | Target::AiModelReview { .. } => true,
            Target::ExecDisable(_) => false,
            // P3g2 (PROTOCOL §13.5): turning a feature on, the port, adding a verified version,
            // writing a CLI's config and issuing a token are refused during the lock; turning a
            // feature off, removing a version, removing or restoring an entry and revoking a
            // token are allowed.
            Target::McpFeature { on, .. } => *on,
            Target::McpPort { .. }
            | Target::McpVerifiedAdd { .. }
            | Target::McpApply { .. }
            | Target::McpTokenIssue(_) => true,
            Target::McpVerifiedRemove { .. }
            | Target::McpRemove(_)
            | Target::McpRestore(_)
            | Target::McpTokenRevoke(_) => false,
            Target::McpReview { review, .. } => match review.action {
                McpReviewAction::FeatureOn
                | McpReviewAction::CliVerified
                | McpReviewAction::StaticToken => true,
                McpReviewAction::Restore => false,
            },
            // Turning same-network or internet access on (or keeping it on), or giving a
            // permission.
            Target::NetworkSet { spec, .. } => spec.lan_access || spec.external_access,
            Target::Permission { granted, .. } => *granted,
            Target::ProfileUpdate { .. } => !matches!(
                self.update_loosenings(),
                Some(Some(list)) if list.is_empty()
            ),
            Target::ProfileDisable(_)
            | Target::KeyRemove(_)
            | Target::HostKeyForget { .. }
            | Target::ApprovalRevoke(_)
            | Target::RoomRemove(_) => false,
            // P4e: resuming makes runs happen again; pausing and deleting only narrow.
            Target::Schedule { action, .. } => action.loosens(),
            // Step 5: saving a login widens what an agent can do; removing only narrows.
            Target::BrowserSiteAdd { .. } | Target::BrowserSiteEdit { .. } => true,
            Target::BrowserSiteRemove(_) => false,
        }
    }

    fn screen(&self) -> ConfigScreen {
        match self {
            Target::ProfileCreate(_) | Target::ProfileUpdate { .. } | Target::ProfileDisable(_) => {
                ConfigScreen::Profiles
            }
            Target::KeyImport(_) | Target::KeyRemove(_) | Target::KeyReplace { .. } => {
                ConfigScreen::SshKeys
            }
            Target::ProfileSensitive { .. }
            | Target::BackupCreate { .. }
            | Target::BackupInspect { .. }
            | Target::BackupRestore { .. } => ConfigScreen::Profiles,
            Target::CliEndAll { .. } | Target::HistoryClear { .. } => ConfigScreen::Activity,
            Target::RetentionSet { .. } => ConfigScreen::Retention,
            Target::DesktopVmSet { .. } => ConfigScreen::DesktopVm,
            Target::ServerCertRenew { .. }
            | Target::ServerKeyPrepare
            | Target::ServerKeyCancel(_)
            | Target::ServerKeyActivate(_)
            | Target::DeviceCaReset { .. } => ConfigScreen::ServerKeys,
            Target::HostKeyApprove(_) | Target::HostKeyForget { .. } => ConfigScreen::HostKeys,
            Target::ApprovalApprove(_) | Target::ApprovalRevoke(_) => ConfigScreen::ApprovalKeys,
            Target::RoomRemove(_) => ConfigScreen::Rooms,
            Target::NetworkSet { .. } => ConfigScreen::Network,
            Target::Permission { .. } => ConfigScreen::DevicePermissions,
            Target::ExecCreate(_)
            | Target::ExecUpdate { .. }
            | Target::ExecReapprove(_)
            | Target::ExecDisable(_)
            | Target::ExecLabels { .. }
            | Target::ExecReview { .. }
            | Target::AiAgentSet { .. }
            | Target::AiIconFile { .. }
            | Target::AiModelSet { .. }
            | Target::AiModelReview { .. } => ConfigScreen::ExecProfiles,
            Target::AiRootSet { .. } | Target::AiRootReview { .. } => ConfigScreen::AiChat,
            Target::McpFeature { .. }
            | Target::McpPort { .. }
            | Target::McpVerifiedAdd { .. }
            | Target::McpVerifiedRemove { .. }
            | Target::McpApply { .. }
            | Target::McpRemove(_)
            | Target::McpRestore(_)
            | Target::McpTokenIssue(_)
            | Target::McpTokenRevoke(_)
            | Target::McpReview { .. } => ConfigScreen::Mcp,
            Target::Schedule { .. } => ConfigScreen::Schedules,
            Target::BrowserSiteAdd { .. }
            | Target::BrowserSiteEdit { .. }
            | Target::BrowserSiteRemove(_) => ConfigScreen::BrowserSites,
        }
    }

    /// Same-network access goes on, or to another address or port, with this change.
    fn opens_lan(&self) -> bool {
        match self {
            Target::NetworkSet {
                spec,
                old,
                old_unclear,
                ..
            } => {
                // Old values that may not be on disk count as off.
                spec.lan_access
                    && (*old_unclear
                        || !old.lan_access
                        || old.lan_address != spec.lan_address
                        || old.service_port != spec.service_port
                        || old.pairing_port != spec.pairing_port)
            }
            _ => false,
        }
    }

    fn firewall_step(&self) -> Option<bridge_admin::firewall::FirewallStep> {
        match self {
            Target::NetworkSet {
                spec,
                old,
                old_unclear,
                ..
            } => bridge_admin::firewall::plan(old, spec, *old_unclear),
            _ => None,
        }
    }

    /// Internet access goes on, or to another host or port, with this change.
    fn opens_external(&self) -> bool {
        match self {
            Target::NetworkSet {
                spec,
                old,
                old_unclear,
                ..
            } => {
                spec.external_access
                    && (*old_unclear
                        || !old.external_access
                        || old.external_host != spec.external_host
                        || old.service_port != spec.service_port
                        || old.pairing_port != spec.pairing_port)
            }
            _ => false,
        }
    }
}

/// A file on this PC: an absolute path (the CLI's rule; the daemon checks the rest).
pub fn pc_path(text: &str) -> Result<PcPath, String> {
    if !Path::new(text).is_absolute() {
        return Err(text::path_not_absolute(text));
    }
    PcPath::new(text).map_err(|_| text::path_unusable(text))
}

/// Whether the newest state says that the emergency lock is on. A state without the lock
/// (minimal) counts as locked: loosening changes are refused until it is known.
pub fn locked(last: &LastState) -> bool {
    match &last.state {
        StateKind::Full(s) => s.lock().locked,
        StateKind::Minimal(_) => true,
    }
}

impl ConfigTarget {
    fn listed(target: Target, run: Option<InstanceId>) -> Self {
        ConfigTarget {
            target,
            origin: Origin::Listed(run),
        }
    }

    /// Create or update, from a form that passes the daemon's rules. An update is bound to the
    /// run whose list the form was filled from.
    pub fn profile_save(form: &ProfileForm) -> Result<Self, Vec<FormProblem>> {
        let spec = form.validate()?;
        Ok(match &form.update {
            Some(id) => ConfigTarget::listed(
                Target::ProfileUpdate {
                    id: id.clone(),
                    spec,
                    old: form
                        .original
                        .as_ref()
                        .filter(|o| &o.profile_id == id)
                        .map(|o| Box::new(o.clone())),
                },
                form.listed_in,
            ),
            None => ConfigTarget {
                target: Target::ProfileCreate(spec),
                origin: Origin::Form,
            },
        })
    }

    /// `None` for a profile that is already disabled (it can't be enabled again either).
    pub fn profile_disable(view: &ProfileView, run: Option<InstanceId>) -> Option<Self> {
        view.enabled
            .then(|| ConfigTarget::listed(Target::ProfileDisable(view.profile_id.clone()), run))
    }

    /// Import from a path on this PC, as the CLI checks it. The file is sent as it is: still
    /// encrypted, never with a passphrase.
    pub fn key_import(name: &str, path: &str) -> Result<Self, String> {
        let name = DisplayName::new(name).map_err(|_| text::key_name_unusable(name))?;
        let path = pc_path(path)?;
        Ok(ConfigTarget {
            target: Target::KeyImport(SshKeyImport { name, path }),
            origin: Origin::Form,
        })
    }

    /// Refused while an enabled profile uses the key, as the daemon refuses it (`keyInUse`). A
    /// disabled profile may keep naming a removed key (it can never be enabled again); any
    /// remote session of a profile that names the key ends (L4). The dialog shows both.
    pub fn key_remove(view: &SshKeyView, run: Option<InstanceId>) -> Result<Self, &'static str> {
        if view.in_use {
            return Err(text::KEY_IN_USE);
        }
        Ok(ConfigTarget::listed(
            Target::KeyRemove(Box::new(view.clone())),
            run,
        ))
    }

    /// A new encrypted file for a listed key, under the same ID (L4). The dialog shows the
    /// profiles that use it and the sessions that end.
    pub fn key_replace(
        view: &SshKeyView,
        path: &str,
        run: Option<InstanceId>,
    ) -> Result<Self, String> {
        let path = pc_path(path)?;
        Ok(ConfigTarget::listed(
            Target::KeyReplace {
                view: Box::new(view.clone()),
                path,
            },
            run,
        ))
    }

    /// End every AI CLI process (J4), from the activity list of `run`.
    pub fn cli_end_all(activity: &PcActivity, run: Option<InstanceId>) -> Self {
        let running = activity
            .ai_rooms
            .as_slice()
            .iter()
            .filter(|r| r.phase.is_running())
            .count();
        ConfigTarget::listed(Target::CliEndAll { running }, run)
    }

    /// Delete one listed AI room's history (H4). Refused here while its process runs (the
    /// daemon refuses it too: `roomRunning`).
    pub fn history_clear(
        room: &bridge_admin::proto::AiRoomActivity,
        run: Option<InstanceId>,
    ) -> Result<Self, &'static str> {
        if room.phase.is_running() {
            return Err(text::HISTORY_CLEAR_RUNNING);
        }
        Ok(ConfigTarget::listed(
            Target::HistoryClear {
                room_id: room.room_id.clone(),
                name: room.name.as_str().to_owned(),
            },
            run,
        ))
    }

    /// A new server certificate for the same key (SEC-KEY-02). `view`: as listed, if read.
    pub fn server_cert_renew(view: Option<&ServerKeysView>, run: Option<InstanceId>) -> Self {
        ConfigTarget::listed(
            Target::ServerCertRenew {
                cert: view.map(|v| v.cert),
            },
            run,
        )
    }

    /// Announce a next server key (SEC-KEY-04). Refused here while one is announced (the
    /// daemon refuses it too: `alreadyExists`).
    pub fn server_key_prepare(
        view: &ServerKeysView,
        run: Option<InstanceId>,
    ) -> Result<Self, &'static str> {
        if view.next.is_some() {
            return Err(text::SERVER_KEY_ALREADY_PENDING);
        }
        Ok(ConfigTarget::listed(Target::ServerKeyPrepare, run))
    }

    /// Drop the announced next key, as listed.
    pub fn server_key_cancel(
        view: &ServerKeysView,
        run: Option<InstanceId>,
    ) -> Result<Self, &'static str> {
        let next = view.next.as_ref().ok_or(text::SERVER_KEY_NONE_PENDING)?;
        Ok(ConfigTarget::listed(
            Target::ServerKeyCancel(Box::new(next.clone())),
            run,
        ))
    }

    /// Switch to the announced key, as listed (SEC-KEY-05): its fingerprint goes with the
    /// command, so the daemon never switches to another key than the one shown.
    pub fn server_key_activate(
        view: &ServerKeysView,
        run: Option<InstanceId>,
    ) -> Result<Self, &'static str> {
        let next = view.next.as_ref().ok_or(text::SERVER_KEY_NONE_PENDING)?;
        Ok(ConfigTarget::listed(
            Target::ServerKeyActivate(Box::new(next.clone())),
            run,
        ))
    }

    /// The CA-lost procedure (SEC-KEY-07). `active`: the device count of the status, if known.
    pub fn device_ca_reset(active: Option<u64>, run: Option<InstanceId>) -> Self {
        ConfigTarget::listed(Target::DeviceCaReset { active }, run)
    }

    /// Save retention periods typed as days (empty: the built-in limit). `old`: as listed.
    pub fn retention_set(
        history_days: &str,
        audit_days: &str,
        old: Option<&RetentionSpec>,
        run: Option<InstanceId>,
    ) -> Result<Self, String> {
        let spec = RetentionSpec {
            history_days: retention_days(history_days)?,
            audit_days: retention_days(audit_days)?,
        };
        Ok(ConfigTarget::listed(
            Target::RetentionSet {
                spec,
                old: old.copied(),
            },
            run,
        ))
    }

    /// Save the desktop VM's idle time (`None`: never). `old`: as listed. Only the offered
    /// times.
    pub fn desktop_vm_set(
        minutes: Option<u32>,
        old: Option<&DesktopVmSpec>,
        run: Option<InstanceId>,
    ) -> Result<Self, String> {
        if minutes.is_some_and(|m| !DESKTOP_IDLE_OFF_CHOICES.contains(&m)) {
            return Err(text::desktop_idle_label(minutes));
        }
        Ok(ConfigTarget::listed(
            Target::DesktopVmSet {
                spec: DesktopVmSpec {
                    idle_off_minutes: minutes,
                },
                old: old.copied(),
            },
            run,
        ))
    }

    /// Replace the sensitive column patterns of a DB profile (L8), typed as words (empty: none,
    /// which drops them all). Lowercased, sorted, without repeats.
    pub fn profile_sensitive_set(
        profile_id: &ProfileId,
        patterns: &[String],
        run: Option<InstanceId>,
    ) -> Result<Self, String> {
        let mut words: Vec<String> = patterns.iter().map(|p| p.to_ascii_lowercase()).collect();
        words.sort();
        words.dedup();
        if words.len() > SENSITIVE_PATTERNS_MAX {
            return Err(text::sensitive_too_many());
        }
        let patterns = words
            .iter()
            .map(|w| SensitivePattern::new(w.clone()).map_err(|_| text::sensitive_unusable(w)))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ConfigTarget::listed(
            Target::ProfileSensitive {
                profile_id: profile_id.clone(),
                patterns,
            },
            run,
        ))
    }

    /// A new backup file at `path` (it must not exist).
    pub fn backup_create(path: &str, run: Option<InstanceId>) -> Result<Self, String> {
        let path = pc_path(path)?;
        Ok(ConfigTarget::listed(Target::BackupCreate { path }, run))
    }

    /// Open the backup file at `path` and show what it holds.
    pub fn backup_inspect(path: &str, run: Option<InstanceId>) -> Result<Self, String> {
        let path = pc_path(path)?;
        Ok(ConfigTarget::listed(Target::BackupInspect { path }, run))
    }

    /// Restore from the file that `summary` (the answer of `backupInspect`) describes.
    pub fn backup_restore(
        path: &str,
        summary: &BackupSummaryView,
        run: Option<InstanceId>,
    ) -> Result<Self, String> {
        let path = pc_path(path)?;
        Ok(ConfigTarget::listed(
            Target::BackupRestore {
                path,
                summary: Box::new(summary.clone()),
            },
            run,
        ))
    }

    /// For a **pending** host key: trust exactly this fingerprint.
    pub fn host_key_approve(pending: &HostKeyView, run: Option<InstanceId>) -> Self {
        ConfigTarget::listed(
            Target::HostKeyApprove(HostKeyApprove {
                host: pending.host.clone(),
                port: pending.port,
                fingerprint: pending.fingerprint.clone(),
            }),
            run,
        )
    }

    /// Forget **every** key of `host:port` (the daemon's rule): a trusted one, or a pending one
    /// to reject it. `page` is the list the row is in: the dialog says how many keys go, and
    /// that a trusted key goes too when a pending one is rejected.
    pub fn host_key_forget(
        view: &HostKeyView,
        page: &HostKeysPage,
        run: Option<InstanceId>,
    ) -> Self {
        let same = |k: &&HostKeyView| {
            k.port == view.port && k.host.as_str().eq_ignore_ascii_case(view.host.as_str())
        };
        let rejecting = page.pending.as_slice().iter().any(|k| k == view);
        ConfigTarget::listed(
            Target::HostKeyForget {
                endpoint: EndpointRef {
                    host: view.host.clone(),
                    port: view.port,
                },
                rejecting,
                trusted: page.trusted.as_slice().iter().filter(same).count(),
                pending: page.pending.as_slice().iter().filter(same).count(),
            },
            run,
        )
    }

    /// `None` unless the key is pending.
    pub fn approval_approve(view: &ApprovalKeyView, run: Option<InstanceId>) -> Option<Self> {
        (view.status == ApprovalKeyStatus::Pending).then(|| {
            ConfigTarget::listed(
                Target::ApprovalApprove(ApprovalKeyRef {
                    device_id: view.device_id,
                    key_fingerprint: view.key_fingerprint.clone(),
                }),
                run,
            )
        })
    }

    pub fn approval_revoke(view: &ApprovalKeyView, run: Option<InstanceId>) -> Self {
        ConfigTarget::listed(
            Target::ApprovalRevoke(ApprovalKeyRef {
                device_id: view.device_id,
                key_fingerprint: view.key_fingerprint.clone(),
            }),
            run,
        )
    }

    pub fn room_remove(view: &RoomView, run: Option<InstanceId>) -> Self {
        ConfigTarget::listed(Target::RoomRemove(view.room_id.clone()), run)
    }

    /// Save the network settings, from the network screen's form. Checked like the daemon
    /// checks them (`config::saved_ok`): a name that follows the rule, ports from 1024 that
    /// differ, and with same-network access on, one of this PC's private addresses as listed.
    /// `current` is the screen's last read, of run `run`.
    pub fn network_set(
        form: &NetworkForm,
        current: &NetworkView,
        run: Option<InstanceId>,
    ) -> Result<Self, String> {
        let spec = form.validate(current)?;
        Ok(ConfigTarget::listed(
            Target::NetworkSet {
                spec,
                old: Box::new(current.saved.clone()),
                lan_now: matches!(current.running, NetworkRunning::Lan(_)),
                external_now: matches!(current.running, NetworkRunning::External(_)),
                old_unclear: false,
            },
            run,
        ))
    }

    /// The newest network save's result isn't known (`configSaveUnknown`, or no answer): the
    /// listed saved values may not be what is on disk. Turning same-network access on then
    /// always needs its words, and the dialog says so.
    pub fn saved_unclear(mut self) -> Self {
        if let Target::NetworkSet { old_unclear, .. } = &mut self.target {
            *old_unclear = true;
        }
        self
    }

    /// The firewall step (Windows) that this network save needs once it is confirmed on disk
    /// (`bridge_admin::firewall::plan`). `None` for any other change.
    pub fn firewall_step(&self) -> Option<bridge_admin::firewall::FirewallStep> {
        self.target.firewall_step()
    }

    /// Give (`granted`) or take a grantable permission (`room.create`, `browser.credential`)
    /// of a listed device that is not revoked.
    pub fn permission_set(
        device: &Device,
        permission: GrantablePermission,
        granted: bool,
        run: Option<InstanceId>,
    ) -> Option<Self> {
        if !matches!(device.revocation, Revocation::NotRevoked(_)) {
            return None;
        }
        Some(ConfigTarget::listed(
            Target::Permission {
                device_id: device.device_id,
                permission,
                granted,
                name: text::device_name(device.name.as_ref().map(|n| n.as_str())),
            },
            run,
        ))
    }

    /// Register or update an AI CLI profile, from a form that passes the rules. An update is
    /// bound to the run whose list the form was filled from.
    pub fn exec_save(form: &ExecForm) -> Result<Self, Vec<crate::exec_profile::ExecProblem>> {
        let spec = form.validate()?;
        Ok(match &form.update {
            Some(id) => ConfigTarget::listed(
                Target::ExecUpdate {
                    id: id.clone(),
                    spec,
                    old: form
                        .original
                        .as_ref()
                        .filter(|o| &o.profile_id == id)
                        .map(|o| Box::new(o.clone())),
                },
                form.listed_in,
            ),
            None => ConfigTarget {
                target: Target::ExecCreate(spec),
                origin: Origin::Form,
            },
        })
    }

    /// Measure the files again and approve them. Not for a disabled profile.
    pub fn exec_reapprove(view: &ExecProfileView, run: Option<InstanceId>) -> Option<Self> {
        (view.state != ExecState::Disabled)
            .then(|| ConfigTarget::listed(Target::ExecReapprove(Box::new(view.clone())), run))
    }

    /// Disable for good. `None` for one that is already disabled.
    pub fn exec_disable(view: &ExecProfileView, run: Option<InstanceId>) -> Option<Self> {
        (view.state != ExecState::Disabled)
            .then(|| ConfigTarget::listed(Target::ExecDisable(Box::new(view.clone())), run))
    }

    /// Save the folder labels typed in `form`, for the run whose list showed the profile. Not
    /// for a disabled profile; every label must pass the rule.
    pub fn exec_labels(form: &ExecLabelsForm) -> Result<Self, Vec<(usize, String)>> {
        if form.profile.state == ExecState::Disabled {
            return Err(vec![(0, text::EXEC_DISABLED_NOTE.to_owned())]);
        }
        let set = form.validate()?;
        Ok(ConfigTarget::listed(
            Target::ExecLabels {
                view: Box::new(form.profile.clone()),
                set,
            },
            form.listed_in,
        ))
    }

    /// The daemon's review of `change`, sent to run `run`: the dialog that shows it and asks
    /// for its word. `None` if the review doesn't answer that change (another action or
    /// profile), so a review can't be confirmed for another command. `again`: `change` already
    /// carried a confirmation.
    pub fn exec_review(
        change: ConfigChange,
        review: ExecProfileReview,
        run: InstanceId,
    ) -> Option<Self> {
        let fits = match (&change, review.action) {
            (ConfigChange::ExecProfileCreate(_), ExecReviewAction::Create) => {
                review.profile_id.is_none()
            }
            (ConfigChange::ExecProfileUpdate(u), ExecReviewAction::Update) => {
                review.profile_id.as_ref() == Some(&u.profile_id)
            }
            (ConfigChange::ExecProfileReapprove(r), ExecReviewAction::Reapprove) => {
                review.profile_id.as_ref() == Some(&r.profile_id)
            }
            _ => false,
        };
        fits.then(|| {
            let again = change.confirmed();
            ConfigTarget::listed(
                Target::ExecReview {
                    change: Box::new(change),
                    review: Box::new(review),
                    again,
                },
                Some(run),
            )
        })
    }

    /// Ask Bridge to check `typed` as the AI root folder (G6). `view`: the root as listed (its
    /// revision goes with the command), read in run `run`. Nothing is saved by this send.
    pub fn ai_root_set(
        typed: &str,
        view: &AiSettingsView,
        run: Option<InstanceId>,
    ) -> Result<Self, String> {
        let root_path = crate::ai_group::root_path(typed)?;
        Ok(ConfigTarget::listed(
            Target::AiRootSet {
                root_path,
                expected_revision: view.revision,
                current: view.root_path.clone(),
            },
            run,
        ))
    }

    /// Save an agent's handle, adapter kind and icon (no new approval). `all`: every listed
    /// agent, for the handle rule. Nothing to save is a problem too.
    pub fn ai_agent_set(form: &AgentForm, all: &[AiParticipantView]) -> Result<Self, Vec<String>> {
        let set = form.validate(all)?;
        if !form.changed() {
            return Err(vec![text::AI_AGENT_UNCHANGED.to_owned()]);
        }
        Ok(ConfigTarget::listed(
            Target::AiAgentSet {
                view: Box::new(form.view.clone()),
                set: Box::new(set),
            },
            form.listed_in,
        ))
    }

    /// A PNG file as the icon of a listed agent. The path is read by the local Bridge once.
    pub fn ai_icon_file(
        view: &AiParticipantView,
        typed: &str,
        run: Option<InstanceId>,
    ) -> Result<Self, String> {
        let path = crate::ai_group::icon_file_path(typed)?;
        Ok(ConfigTarget::listed(
            Target::AiIconFile {
                view: Box::new(view.clone()),
                path: HiddenPath(path),
            },
            run,
        ))
    }

    /// Ask for the review of a new folder policy and model of a listed agent (inside the
    /// digest). Nothing is changed by this send.
    pub fn ai_model_set(form: &ModelForm) -> Result<Self, Vec<String>> {
        Self::ai_model_set_with(form, false)
    }

    /// [`Self::ai_model_set`]; `keep`: an unchanged form is sent too (the browser kept on while
    /// a switch it needs is off: Bridge reviews the switches, owner decision 2026-12-17).
    fn ai_model_set_with(form: &ModelForm, keep: bool) -> Result<Self, Vec<String>> {
        let draft = form.validate()?;
        if !keep && !form.changed(&draft) {
            return Err(vec![text::AI_MODEL_UNCHANGED.to_owned()]);
        }
        Ok(ConfigTarget::listed(
            Target::AiModelSet {
                view: Box::new(form.view.clone()),
                set: Box::new(ExecProfileModelSet {
                    profile_id: form.view.profile_id.clone(),
                    cwd_policy: draft.cwd_policy,
                    model: draft.model,
                    model_args: draft.model_args,
                    mcp: draft.mcp,
                    expected_digest: form.view.digest.clone(),
                    confirm: None,
                }),
            },
            form.listed_in,
        ))
    }

    /// Bridge's review of a root change, sent to run `run`. `None` if `change` is not a root
    /// change, so a review can't be confirmed for another command.
    pub fn ai_root_review(
        change: ConfigChange,
        review: AiRootReview,
        run: InstanceId,
    ) -> Option<Self> {
        matches!(change, ConfigChange::AiSettingsSet(_)).then(|| {
            let again = change.confirmed();
            ConfigTarget::listed(
                Target::AiRootReview {
                    change: Box::new(change),
                    review: Box::new(review),
                    again,
                },
                Some(run),
            )
        })
    }

    /// Bridge's review of a model change, sent to run `run`. `None` unless `change` is a model
    /// change of that very profile.
    pub fn ai_model_review(
        change: ConfigChange,
        review: ExecModelReview,
        run: InstanceId,
    ) -> Option<Self> {
        let fits = matches!(&change, ConfigChange::ExecProfileModelSet(m)
            if m.profile_id == review.profile_id);
        fits.then(|| {
            let again = change.confirmed();
            ConfigTarget::listed(
                Target::AiModelReview {
                    change: Box::new(change),
                    review: Box::new(review),
                    again,
                },
                Some(run),
            )
        })
    }

    /// The model list step of a listed agent (`crate::mcp::ModelListForm`): its chosen default
    /// model, sent like the model form (a review with `재승인` follows).
    pub fn ai_model_default(form: &crate::mcp::ModelListForm) -> Result<Self, Vec<String>> {
        Self::ai_model_set(&form.model_form())
    }

    /// The one-click "MCP 켜기" of a listed agent whose MCP is off: the agent's content as
    /// listed with only MCP switched on, through the same reviewed `execProfileModelSet` (the
    /// owner types the word on Bridge's review). Refused for an agent whose MCP is on.
    pub fn ai_mcp_on(
        view: &AiParticipantView,
        listed_in: Option<InstanceId>,
    ) -> Result<Self, Vec<String>> {
        let mut form = ModelForm::new(view, listed_in);
        form.mcp_on = true;
        Self::ai_model_set(&form)
    }

    /// The one-click "브라우저 켜기" of a listed CLI agent (owner decision 2026-12-17): its
    /// content as listed with MCP and the browser on, through the same reviewed
    /// `execProfileModelSet`; Bridge's review also lists the owner switches it turns on. Also
    /// for an agent whose browser is on already: sent unchanged, Bridge reviews the switches
    /// still off (or saves at once when none is). Refused
    /// for a `generic` agent.
    pub fn ai_browser_on(
        view: &AiParticipantView,
        listed_in: Option<InstanceId>,
    ) -> Result<Self, Vec<String>> {
        let mut form = ModelForm::new(view, listed_in);
        form.mcp_on = true;
        if !form.browser_allowed() {
            return Err(vec![text::AI_BROWSER_NOTE.to_owned()]);
        }
        let keep = form.browser_on;
        form.browser_on = true;
        Self::ai_model_set_with(&form, keep)
    }

    /// The desktop VM on for this agent in one step (with MCP), as [`Self::ai_browser_on`].
    pub fn ai_desktop_on(
        view: &AiParticipantView,
        listed_in: Option<InstanceId>,
    ) -> Result<Self, Vec<String>> {
        let mut form = ModelForm::new(view, listed_in);
        form.mcp_on = true;
        if !form.browser_allowed() {
            return Err(vec![text::AI_DESKTOP_NOTE.to_owned()]);
        }
        let keep = form.desktop_on;
        form.desktop_on = true;
        Self::ai_model_set_with(&form, keep)
    }

    // -------------------------------------------------------------- P3g2: MCP connection

    /// Turn a feature of `status` (read in run `run`) on or off. A feature that this build does
    /// not include can't be turned on; asking for the state it already has is refused here.
    pub fn mcp_feature_set(
        status: &McpStatusView,
        feature: McpFeature,
        on: bool,
        run: Option<InstanceId>,
    ) -> Result<Self, &'static str> {
        let view = crate::mcp::feature(status, feature).ok_or(text::MCP_FEATURE_NOT_LISTED)?;
        if on && !view.built {
            return Err(text::MCP_FEATURE_NOT_BUILT);
        }
        if view.owner_on == on {
            return Err(text::MCP_FEATURE_SAME);
        }
        Ok(ConfigTarget::listed(
            Target::McpFeature {
                view: *view,
                on,
                revision: status.features_revision,
            },
            run,
        ))
    }

    /// Save the MCP port as typed (1024 or above, another than the one shown).
    pub fn mcp_port_set(
        typed: &str,
        status: &McpStatusView,
        run: Option<InstanceId>,
    ) -> Result<Self, String> {
        let port = crate::mcp::port_input(typed)?;
        let old = crate::mcp::port_shown(status);
        if status.port_saved && port == old {
            return Err(text::MCP_PORT_SAME.to_owned());
        }
        Ok(ConfigTarget::listed(
            Target::McpPort {
                port,
                old,
                saved: status.port_saved,
                revision: status.settings_revision,
            },
            run,
        ))
    }

    /// Mark a version verified (reviewed first). One already listed is refused here too.
    pub fn mcp_verified_add(
        adapter: McpAdapter,
        typed: &str,
        status: &McpStatusView,
        run: Option<InstanceId>,
    ) -> Result<Self, String> {
        let version = crate::mcp::version_input(typed)?;
        if status
            .verified
            .as_slice()
            .iter()
            .any(|v| v.adapter == adapter && v.version == version)
        {
            return Err(text::mcp_version_listed(adapter, version.as_str()));
        }
        Ok(ConfigTarget::listed(
            Target::McpVerifiedAdd {
                adapter,
                version,
                revision: status.verified_revision,
            },
            run,
        ))
    }

    /// Take a listed version off the verified list (no word: it only narrows).
    pub fn mcp_verified_remove(
        view: &McpVerifiedView,
        status: &McpStatusView,
        run: Option<InstanceId>,
    ) -> Self {
        ConfigTarget::listed(
            Target::McpVerifiedRemove {
                view: view.clone(),
                revision: status.verified_revision,
            },
            run,
        )
    }

    /// Write the Bridge's entry into `agent`'s CLI config, as `preview` (of the same agent)
    /// showed it. Only when the daemon said that every gate but the word holds (`autoApply`)
    /// and there is something to write; otherwise the manual guide is the way.
    pub fn mcp_apply(
        agent: &McpAgentView,
        preview: &McpPreviewView,
        run: Option<InstanceId>,
    ) -> Result<Self, &'static str> {
        if preview.profile_id != agent.profile_id {
            return Err(text::MCP_PREVIEW_OTHER_AGENT);
        }
        let plan = preview.plan.as_ref().ok_or(text::MCP_APPLY_NO_PLAN)?;
        if !preview.auto_apply {
            return Err(text::MCP_APPLY_NOT_AUTO);
        }
        if plan.change == McpChange::Unchanged {
            return Err(text::MCP_APPLY_UNCHANGED);
        }
        Ok(ConfigTarget::listed(
            Target::McpApply {
                agent: Box::new(agent.clone()),
                preview: Box::new(preview.clone()),
            },
            run,
        ))
    }

    /// Remove the entry that the Bridge wrote. Only for a connection that is the Bridge's own
    /// (`auto`); any other is changed by hand (the daemon answers `notOwned` or
    /// `nothingRecorded`).
    pub fn mcp_remove(agent: &McpAgentView, run: Option<InstanceId>) -> Result<Self, &'static str> {
        if agent.connection != McpConnection::Auto {
            return Err(text::MCP_REMOVE_NOT_AUTO);
        }
        Ok(ConfigTarget::listed(
            Target::McpRemove(Box::new(agent.clone())),
            run,
        ))
    }

    /// Put back the file from before the Bridge's last write. The daemon decides whether the
    /// file changed since (then a review asks for `설정 복원`) or has nothing recorded.
    pub fn mcp_restore(agent: &McpAgentView, run: Option<InstanceId>) -> Self {
        ConfigTarget::listed(Target::McpRestore(Box::new(agent.clone())), run)
    }

    /// Issue the agent's static read-only token (reviewed first). One per agent: revoke first.
    pub fn mcp_token_issue(
        agent: &McpAgentView,
        run: Option<InstanceId>,
    ) -> Result<Self, &'static str> {
        if agent.static_token {
            return Err(text::MCP_TOKEN_ALREADY);
        }
        Ok(ConfigTarget::listed(
            Target::McpTokenIssue(Box::new(agent.clone())),
            run,
        ))
    }

    pub fn mcp_token_revoke(
        agent: &McpAgentView,
        run: Option<InstanceId>,
    ) -> Result<Self, &'static str> {
        if !agent.static_token {
            return Err(text::MCP_TOKEN_NONE);
        }
        Ok(ConfigTarget::listed(
            Target::McpTokenRevoke(Box::new(agent.clone())),
            run,
        ))
    }

    /// P4e: pause, resume or delete a listed schedule. `Err`: the action doesn't fit its state
    /// (the reason to show, [`crate::schedule::allowed`]). The PC never approves a schedule.
    /// Step 5: save a new login from a checked form.
    pub fn browser_site_add(
        draft: SiteDraft,
        run: Option<InstanceId>,
    ) -> Self {
        ConfigTarget::listed(
            Target::BrowserSiteAdd {
                draft: Box::new(draft),
            },
            run,
        )
    }

    /// Step 5: change a listed login (bound to its revision and to the run of the list).
    pub fn browser_site_edit(
        view: &BrowserSiteView,
        draft: SiteDraft,
        new_username: bool,
        new_password: bool,
        run: Option<InstanceId>,
    ) -> Self {
        ConfigTarget::listed(
            Target::BrowserSiteEdit {
                view: Box::new(view.clone()),
                draft: Box::new(draft),
                new_username,
                new_password,
            },
            run,
        )
    }

    pub fn browser_site_remove(view: &BrowserSiteView, run: Option<InstanceId>) -> Self {
        ConfigTarget::listed(Target::BrowserSiteRemove(Box::new(view.clone())), run)
    }

    pub fn schedule(
        view: &ScheduleAdminView,
        action: ScheduleAction,
        run: Option<InstanceId>,
    ) -> Result<Self, &'static str> {
        crate::schedule::allowed(view, action)?;
        Ok(ConfigTarget::listed(
            Target::Schedule {
                view: Box::new(view.clone()),
                action,
            },
            run,
        ))
    }

    /// The daemon's `mcpReview` of `change`, sent to run `run`. `None` unless the review is of
    /// that very command (its action, and the same agent or none), so a review can't be
    /// confirmed for another command.
    pub fn mcp_review(
        change: ConfigChange,
        review: McpReviewView,
        run: InstanceId,
    ) -> Option<Self> {
        let id = review.profile_id.as_ref();
        let fits = match (&change, review.action) {
            (ConfigChange::McpFeatureSet(s), McpReviewAction::FeatureOn) => s.on && id.is_none(),
            (ConfigChange::CliVerifiedSet(_), McpReviewAction::CliVerified) => id.is_none(),
            (ConfigChange::McpRestore(r), McpReviewAction::Restore) => id == Some(&r.profile_id),
            (ConfigChange::McpStaticTokenIssue(i), McpReviewAction::StaticToken) => {
                id == Some(&i.profile_id)
            }
            _ => false,
        };
        fits.then(|| {
            let again = change.confirmed();
            ConfigTarget::listed(
                Target::McpReview {
                    change: Box::new(change),
                    review: Box::new(review),
                    again,
                },
                Some(run),
            )
        })
    }

    /// The screen that shows its result.
    pub fn screen(&self) -> ConfigScreen {
        self.target.screen()
    }

    /// Whether the daemon refuses it during the emergency lock (`configLocked`).
    pub fn loosens(&self) -> bool {
        self.target.loosens()
    }

    /// Whether a dialog may be opened for it with this state: a listed row only for the run it
    /// was listed in.
    pub fn fits(&self, last: &LastState) -> bool {
        match self.origin {
            Origin::Form => true,
            Origin::Listed(run) => run == Some(last.instance_id),
        }
    }
}

/// What one input field of a dialog must hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expect {
    /// Exactly this: no trimming, no case folding, no prefix (the CLI's `typed_exactly`).
    Exact(String),
    /// Six digits: the code that the phone shows. The daemon compares it. A secret: drawn
    /// masked, and kept only in `Zeroizing` buffers here.
    SixDigits,
    /// A backup's passphrase: 12 to 1024 bytes, no control character. A secret: drawn masked,
    /// kept only in `Zeroizing` buffers, never printed.
    Passphrase,
    /// A saved login's user name or password: 3 characters to 1024 bytes, no control character. A secret
    /// like [`Expect::Passphrase`].
    SiteSecret,
}

impl Expect {
    pub fn met(&self, typed: &str) -> bool {
        match self {
            Expect::Exact(expected) => !expected.is_empty() && typed == expected,
            Expect::SixDigits => typed.len() == 6 && typed.bytes().all(|b| b.is_ascii_digit()),
            Expect::Passphrase => BackupPassphrase::new(typed).is_ok(),
            Expect::SiteSecret => {
                !typed.is_empty()
                    && SiteSecret::new(Zeroizing::new(typed.to_owned())).is_ok()
            }
        }
    }

    /// Drawn masked.
    pub fn secret(&self) -> bool {
        matches!(
            self,
            Expect::SixDigits | Expect::Passphrase | Expect::SiteSecret
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prompt {
    pub label: &'static str,
    pub expect: Expect,
}

/// The last 8 characters of a host key fingerprint, typed to approve it.
pub fn fingerprint_tail(fingerprint: &str) -> String {
    let chars: Vec<char> = fingerprint.chars().collect();
    chars[chars.len().saturating_sub(8)..].iter().collect()
}

/// How long a dialog with nothing to type must have been on screen before its button works:
/// the second click of a double click on the button that opened it never lands on it.
pub const ARM_DELAY: Duration = Duration::from_millis(300);

/// Each dialog gets its own number, so that its input fields are new widgets: nothing that the
/// toolkit kept for an earlier dialog's field (its text, its undo history) is reused.
static NEXT_SERIAL: AtomicU64 = AtomicU64::new(1);

/// The dialog of one configuration change. Closes like every risky dialog: when the state is
/// older than 5 s, or another daemon run answers; and when the emergency lock comes on while it
/// is a change that the lock refuses. Enter does nothing; only the owner's click on the button,
/// with every field typed as asked, makes the change.
///
/// What the owner types is kept in [`Zeroizing`] buffers and wiped when the dialog goes (on
/// confirm, cancel, a stale state or another run): the approval code is a secret.
pub struct ConfigDialog {
    instance_id: InstanceId,
    target: Target,
    typed: Vec<Zeroizing<String>>,
    serial: u64,
    /// The first frame that drew it: a dialog with nothing to type arms [`ARM_DELAY`] later.
    first_drawn: Option<Instant>,
}

/// Never prints what was typed.
impl std::fmt::Debug for ConfigDialog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigDialog")
            .field("instance_id", &self.instance_id)
            .field("target", &self.target)
            .field("typed", &self.typed.len())
            .field("serial", &self.serial)
            .field("first_drawn", &self.first_drawn)
            .finish()
    }
}

impl ConfigDialog {
    /// `None` for a listed row of another daemon run than the newest state's.
    pub fn open(last: &LastState, target: ConfigTarget) -> Option<Self> {
        if !target.fits(last) {
            return None;
        }
        let mut dialog = ConfigDialog {
            instance_id: last.instance_id,
            target: target.target,
            typed: Vec::new(),
            serial: NEXT_SERIAL.fetch_add(1, Ordering::Relaxed),
            first_drawn: None,
        };
        dialog.typed = (0..dialog.prompts().len())
            .map(|_| Zeroizing::new(String::new()))
            .collect();
        Some(dialog)
    }

    pub fn instance_id(&self) -> InstanceId {
        self.instance_id
    }

    /// Different for every dialog opened (see [`NEXT_SERIAL`]).
    pub fn serial(&self) -> u64 {
        self.serial
    }

    pub fn screen(&self) -> ConfigScreen {
        self.target.screen()
    }

    /// Whether the daemon refuses it during the emergency lock.
    pub fn loosens(&self) -> bool {
        self.target.loosens()
    }

    /// The firewall step that this dialog's network save needs once it is confirmed on disk
    /// ([`ConfigTarget::firewall_step`]).
    pub fn firewall_step(&self) -> Option<bridge_admin::firewall::FirewallStep> {
        self.target.firewall_step()
    }

    pub fn title(&self) -> &'static str {
        match &self.target {
            Target::ProfileCreate(_) => "접속 프로필 등록",
            Target::ProfileUpdate { .. } => "접속 프로필 수정",
            Target::ProfileDisable(_) => "접속 프로필 비활성화",
            Target::KeyImport(_) => "SSH 키 가져오기",
            Target::KeyRemove(_) => "SSH 키 지우기",
            Target::KeyReplace { .. } => "SSH 키 바꾸기",
            Target::CliEndAll { .. } => "AI CLI 모두 종료",
            Target::RetentionSet { .. } => "보관 기간 저장",
            Target::DesktopVmSet { .. } => "VM 자동 끄기 저장",
            Target::HistoryClear { .. } => "대화 기록 지우기",
            Target::ServerCertRenew { .. } => "서버 인증서 갱신",
            Target::ServerKeyPrepare => "다음 서버 키 준비",
            Target::ServerKeyCancel(_) => "준비한 서버 키 취소",
            Target::ServerKeyActivate(_) => "서버 키 교체",
            Target::DeviceCaReset { .. } => "CA 분실 처리",
            Target::ProfileSensitive { .. } => "민감한 열 이름 저장",
            Target::BackupCreate { .. } => "백업 만들기",
            Target::BackupInspect { .. } => "백업 확인",
            Target::BackupRestore { .. } => "백업 복원",
            Target::HostKeyApprove(_) => "호스트 키 신뢰",
            Target::HostKeyForget {
                rejecting: true, ..
            } => "호스트 키 거절(잊기)",
            Target::HostKeyForget { .. } => "호스트 키 잊기",
            Target::ApprovalApprove(_) => "승인 키 승인",
            Target::ApprovalRevoke(_) => "승인 키 폐기",
            Target::RoomRemove(_) => "방 지우기",
            Target::NetworkSet { .. } => "네트워크 설정 저장",
            Target::Permission {
                granted: true,
                permission,
                ..
            } => text::permission_title(*permission, true),
            Target::Permission { permission, .. } => text::permission_title(*permission, false),
            Target::ExecCreate(_) => "AI CLI 프로필 등록",
            Target::ExecUpdate { .. } => "AI CLI 프로필 수정",
            Target::ExecReapprove(_) => "AI CLI 프로필 재승인",
            Target::ExecDisable(_) => "AI CLI 프로필 비활성화",
            Target::ExecLabels { .. } => "작업 폴더 이름 저장",
            Target::ExecReview { review, .. } => text::exec_review_title(review.action),
            Target::AiRootSet { .. } => text::AI_ROOT_CHECK_TITLE,
            Target::AiAgentSet { .. } => text::AI_AGENT_SAVE_TITLE,
            Target::AiIconFile { .. } => text::AI_ICON_FILE_TITLE,
            Target::AiModelSet { .. } => text::AI_MODEL_SET_TITLE,
            Target::AiRootReview { .. } => text::AI_ROOT_REVIEW_TITLE,
            Target::AiModelReview { .. } => text::AI_MODEL_REVIEW_TITLE,
            Target::McpFeature { on: true, .. } => text::MCP_FEATURE_ON_TITLE,
            Target::McpFeature { .. } => text::MCP_FEATURE_OFF_TITLE,
            Target::McpPort { .. } => text::MCP_PORT_TITLE,
            Target::McpVerifiedAdd { .. } => text::MCP_VERIFIED_ADD_TITLE,
            Target::McpVerifiedRemove { .. } => text::MCP_VERIFIED_REMOVE_TITLE,
            Target::McpApply { .. } => text::MCP_APPLY_TITLE,
            Target::McpRemove(_) => text::MCP_REMOVE_TITLE,
            Target::McpRestore(_) => text::MCP_RESTORE_TITLE,
            Target::McpTokenIssue(_) => text::MCP_TOKEN_ISSUE_TITLE,
            Target::McpTokenRevoke(_) => text::MCP_TOKEN_REVOKE_TITLE,
            Target::McpReview { review, .. } => text::mcp_review_title(review.action),
            Target::Schedule { action, .. } => text::schedule_action_title(*action),
            Target::BrowserSiteAdd { .. } => "로그인 저장",
            Target::BrowserSiteEdit { .. } => "로그인 수정",
            Target::BrowserSiteRemove(_) => "로그인 삭제",
        }
    }

    pub fn confirm_label(&self) -> &'static str {
        match &self.target {
            Target::ProfileCreate(_) => "등록",
            Target::ProfileUpdate { .. } => "수정",
            Target::ProfileDisable(_) => "비활성화",
            Target::KeyImport(_) => "가져오기",
            Target::KeyRemove(_) | Target::RoomRemove(_) | Target::HistoryClear { .. } => "지우기",
            Target::KeyReplace { .. } => "바꾸기",
            Target::CliEndAll { .. } => "모두 종료",
            Target::RetentionSet { .. } => "저장",
            Target::DesktopVmSet { .. } => "저장",
            Target::ServerCertRenew { .. } => "갱신",
            Target::ServerKeyPrepare => "준비",
            Target::ServerKeyCancel(_) => "취소",
            Target::ServerKeyActivate(_) => "교체",
            Target::DeviceCaReset { .. } => "모든 기기 폐기 후 CA 교체",
            Target::ProfileSensitive { .. } => "저장",
            Target::BackupCreate { .. } => "백업 만들기",
            Target::BackupInspect { .. } => "확인",
            Target::BackupRestore { .. } => "복원",
            Target::HostKeyApprove(_) => "신뢰",
            Target::HostKeyForget { .. } => "잊기",
            Target::ApprovalApprove(_) => "승인",
            Target::ApprovalRevoke(_) => "폐기",
            Target::NetworkSet { .. } => "저장",
            Target::Permission { granted: true, .. } => "권한 주기",
            Target::Permission { .. } => "권한 빼기",
            Target::ExecCreate(_) => "등록",
            Target::ExecUpdate { .. } => "수정",
            Target::ExecReapprove(_) => "측정해서 확인 화면 열기",
            Target::ExecDisable(_) => "비활성화",
            Target::ExecLabels { .. } => "저장",
            Target::ExecReview { review, .. } => match review.action {
                ExecReviewAction::Create => "등록 확정",
                ExecReviewAction::Update => "수정 확정",
                ExecReviewAction::Reapprove => "재승인 확정",
            },
            Target::AiRootSet { .. } => text::AI_ROOT_CHECK_BUTTON,
            Target::AiAgentSet { .. } => text::AI_AGENT_SAVE_CONFIRM,
            Target::AiIconFile { .. } => text::AI_ICON_FILE_CONFIRM,
            Target::AiModelSet { .. } => text::AI_MODEL_SET_CONFIRM,
            Target::AiRootReview { .. } => text::AI_ROOT_REVIEW_BUTTON,
            Target::AiModelReview { .. } => text::AI_MODEL_REVIEW_CONFIRM,
            // The first sends of a reviewed change only ask for the review.
            Target::McpFeature { on: true, .. } | Target::McpVerifiedAdd { .. } => {
                text::MCP_REVIEW_OPEN
            }
            Target::McpFeature { .. } => text::MCP_FEATURE_OFF_CONFIRM,
            Target::McpPort { .. } => text::MCP_PORT_CONFIRM,
            Target::McpVerifiedRemove { .. } => text::MCP_VERIFIED_REMOVE_CONFIRM,
            Target::McpApply { .. } => text::MCP_APPLY_CONFIRM,
            Target::McpRemove(_) => text::MCP_REMOVE_CONFIRM,
            Target::McpRestore(_) => text::MCP_RESTORE_CONFIRM,
            Target::McpTokenIssue(_) => text::MCP_REVIEW_OPEN,
            Target::McpTokenRevoke(_) => text::MCP_TOKEN_REVOKE_CONFIRM,
            Target::McpReview { review, .. } => text::mcp_review_confirm(review.action),
            Target::Schedule { action, .. } => text::schedule_action_confirm(*action),
            Target::BrowserSiteAdd { .. } | Target::BrowserSiteEdit { .. } => "저장",
            Target::BrowserSiteRemove(_) => "삭제",
        }
    }

    /// What the dialog shows, as the CLI prints it before it asks. Every value is sanitized.
    /// An update shows each changed field as old and new, then every loosening.
    pub fn lines(&self) -> Vec<String> {
        match &self.target {
            Target::ProfileCreate(spec) => text::profile_confirm_lines(None, spec),
            Target::ProfileUpdate { id, spec, old } => {
                text::profile_update_lines(id, old.as_deref(), spec)
            }
            Target::ProfileDisable(id) => vec![text::profile_disable_line(id)],
            Target::KeyImport(k) => text::key_import_lines(k),
            Target::KeyRemove(view) => text::key_remove_lines(view),
            Target::KeyReplace { view, path } => text::key_replace_lines(view, path),
            Target::CliEndAll { running } => text::cli_end_all_lines(*running),
            Target::RetentionSet { spec, old } => text::retention_lines(old.as_ref(), spec),
            Target::DesktopVmSet { spec, old } => text::desktop_vm_lines(old.as_ref(), spec),
            Target::HistoryClear { room_id, name } => text::history_clear_lines(room_id, name),
            Target::ServerCertRenew { cert } => text::server_cert_renew_lines(cert.as_ref()),
            Target::ServerKeyPrepare => text::server_key_prepare_lines(),
            Target::ServerKeyCancel(n) => text::server_key_cancel_lines(n),
            Target::ServerKeyActivate(n) => text::server_key_activate_lines(n),
            Target::DeviceCaReset { active } => text::device_ca_reset_lines(*active),
            Target::ProfileSensitive {
                profile_id,
                patterns,
            } => text::sensitive_lines(profile_id, patterns),
            Target::BackupCreate { path } => text::backup_create_lines(path),
            Target::BackupInspect { path } => text::backup_inspect_lines(path),
            Target::BackupRestore { path, summary } => text::backup_restore_lines(path, summary),
            Target::HostKeyApprove(h) => text::host_key_approve_lines(h),
            Target::HostKeyForget {
                endpoint,
                trusted,
                pending,
                ..
            } => text::host_key_forget_lines(endpoint, *trusted, *pending),
            Target::ApprovalApprove(r) => text::approval_approve_lines(r),
            Target::ApprovalRevoke(r) => vec![text::approval_revoke_line(r)],
            Target::RoomRemove(id) => vec![text::room_remove_line(id)],
            Target::NetworkSet {
                spec,
                old,
                old_unclear,
                ..
            } => {
                let mut lines = text::network_set_lines(old, spec);
                if *old_unclear {
                    lines.insert(0, text::NETWORK_SAVE_UNCLEAR.to_owned());
                }
                lines
            }
            Target::Permission {
                device_id,
                permission,
                granted,
                name,
            } => text::permission_lines(device_id, name, *permission, *granted),
            Target::ExecCreate(spec) => text::exec_create_lines(spec),
            Target::ExecUpdate { id, spec, old } => {
                text::exec_update_lines(id.as_str(), old.as_deref(), spec)
            }
            Target::ExecReapprove(view) => text::exec_reapprove_lines(view),
            Target::ExecDisable(view) => vec![text::exec_disable_line(view)],
            Target::ExecLabels { view, set } => text::exec_labels_lines(view, set),
            Target::ExecReview { review, .. } => text::exec_review_lines(review),
            Target::AiRootSet {
                root_path, current, ..
            } => text::ai_root_set_lines(root_path, current.as_ref()),
            Target::AiAgentSet { view, set } => text::ai_agent_set_lines(view, set),
            Target::AiIconFile { view, path } => text::ai_icon_file_lines(view, &path.0),
            Target::AiModelSet { view, set } => text::ai_model_set_lines(view, set),
            Target::AiRootReview { review, .. } => text::ai_root_review_lines(review),
            Target::AiModelReview { review, .. } => text::ai_model_review_lines(review),
            Target::McpFeature { view, on, .. } => text::mcp_feature_set_lines(view, *on),
            Target::McpPort {
                port, old, saved, ..
            } => text::mcp_port_lines(*old, *saved, *port),
            Target::McpVerifiedAdd {
                adapter, version, ..
            } => text::mcp_verified_add_lines(*adapter, version.as_str()),
            Target::McpVerifiedRemove { view, .. } => {
                text::mcp_verified_remove_lines(view.adapter, view.version.as_str())
            }
            Target::McpApply { agent, preview } => text::mcp_apply_lines(agent, preview),
            Target::McpRemove(agent) => text::mcp_remove_lines(agent),
            Target::McpRestore(agent) => text::mcp_restore_lines(agent),
            Target::McpTokenIssue(agent) => text::mcp_token_issue_lines(agent),
            Target::McpTokenRevoke(agent) => text::mcp_token_revoke_lines(agent),
            Target::McpReview { review, .. } => text::mcp_review_lines(review),
            Target::Schedule { view, action } => text::schedule_dialog_lines(view, *action),
            Target::BrowserSiteAdd { draft } => {
                crate::browser_site::save_lines(draft, None)
            }
            Target::BrowserSiteEdit {
                view,
                draft,
                new_username,
                new_password,
            } => {
                let mut out = crate::browser_site::save_lines(draft, Some(view));
                out.push(format!(
                    "사용자 이름: {} · 비밀번호: {}",
                    if *new_username { "새로 입력" } else { "그대로" },
                    if *new_password { "새로 입력" } else { "그대로" }
                ));
                out
            }
            Target::BrowserSiteRemove(view) => crate::browser_site::remove_lines(view),
        }
    }

    /// Lines that must stand out: relaxing PostgreSQL channel binding, and each loosening of an
    /// update.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        match &self.target {
            Target::ProfileCreate(spec) | Target::ProfileUpdate { spec, .. }
                if relaxes_binding(spec) =>
            {
                out.extend(
                    text::CHANNEL_BINDING_WARNING
                        .iter()
                        .map(|l| (*l).to_owned()),
                );
            }
            Target::HostKeyForget {
                rejecting: true,
                trusted,
                ..
            } if *trusted > 0 => out.push(text::HOST_KEY_TRUSTED_TOO.to_owned()),
            Target::NetworkSet {
                spec,
                lan_now,
                external_now,
                ..
            } => {
                if spec.external_access {
                    out.extend(
                        text::EXTERNAL_DIALOG_WARNING
                            .iter()
                            .map(|l| (*l).to_owned()),
                    );
                } else if *external_now {
                    // Off only at the next start: until then the internet can still reach it.
                    out.extend(text::EXTERNAL_OFF_WARNING.iter().map(|l| (*l).to_owned()));
                }
                if spec.lan_access {
                    out.extend(text::LAN_DIALOG_WARNING.iter().map(|l| (*l).to_owned()));
                } else if *lan_now {
                    // Off only at the next start: until then the network can still reach it.
                    out.extend(text::LAN_OFF_WARNING.iter().map(|l| (*l).to_owned()));
                }
            }
            Target::Permission {
                granted: true,
                permission,
                ..
            } => {
                out.extend(
                    text::permission_warning(*permission)
                        .iter()
                        .map(|l| (*l).to_owned()),
                );
            }
            Target::ExecCreate(spec) | Target::ExecUpdate { spec, .. }
                if crate::exec_profile::spec_is_shell(spec) =>
            {
                out.push(text::EXEC_SHELL_WARNING.to_owned());
            }
            Target::ExecDisable(_) => out.push(text::EXEC_DISABLE_WARNING.to_owned()),
            Target::KeyReplace { view, .. } => out.extend(text::key_replace_warnings(view)),
            Target::KeyRemove(view) if view.active_sessions > 0 => {
                out.push(text::key_sessions_end(view.active_sessions));
            }
            Target::CliEndAll { .. } => out.push(text::CLI_END_ALL_WARNING.to_owned()),
            Target::HistoryClear { .. } => out.push(text::HISTORY_CLEAR_WARNING.to_owned()),
            Target::ServerKeyActivate(_) => out.push(text::SERVER_KEY_ACTIVATE_WARNING.to_owned()),
            Target::DeviceCaReset { .. } => out.push(text::DEVICE_CA_RESET_WARNING.to_owned()),
            Target::RetentionSet { spec, old } if retention_shortens(old.as_ref(), spec) => {
                out.push(text::RETENTION_SHORTER_WARNING.to_owned());
            }
            Target::ExecLabels { .. } => out.push(text::EXEC_LABELS_WARNING.to_owned()),
            Target::ExecReview { review, again, .. } => {
                out.extend(text::exec_review_warnings(review, *again));
            }
            Target::AiRootSet { .. } => out.push(text::AI_ROOT_ENDS_NOTE.to_owned()),
            Target::AiModelSet { .. } => out.push(text::AI_MODEL_REAPPROVAL_WARNING.to_owned()),
            Target::AiRootReview { review, again, .. } => {
                out.extend(text::ai_root_review_warnings(review, *again));
            }
            Target::AiModelReview { review, again, .. } => {
                out.extend(text::ai_model_review_warnings(review, *again));
            }
            Target::ProfileSensitive { .. } => {
                out.extend(text::SENSITIVE_WARNING.iter().map(|l| (*l).to_owned()));
            }
            Target::BackupCreate { .. } | Target::BackupInspect { .. } => {
                out.extend(text::BACKUP_CONTENT_NOTE.iter().map(|l| (*l).to_owned()));
            }
            Target::BackupRestore { .. } => {
                out.extend(text::BACKUP_RESTORE_WARNING.iter().map(|l| (*l).to_owned()));
            }
            Target::McpVerifiedAdd { .. } => {
                out.push(text::MCP_VERIFIED_ONLY_TRIED.to_owned());
            }
            Target::McpApply { .. } => {
                out.extend(text::MCP_APPLY_WARNINGS.iter().map(|l| (*l).to_owned()));
            }
            Target::McpTokenIssue(_) => out.push(text::MCP_TOKEN_ONCE_WARNING.to_owned()),
            Target::McpTokenRevoke(_) => out.push(text::MCP_TOKEN_REVOKE_WARNING.to_owned()),
            Target::McpReview { review, again, .. } => {
                out.extend(text::mcp_review_warnings(review, *again));
            }
            Target::Schedule { action, .. } => out.extend(text::schedule_dialog_warnings(*action)),
            Target::BrowserSiteAdd { draft, .. } | Target::BrowserSiteEdit { draft, .. } => {
                out.extend(draft.warnings.iter().cloned());
                out.push(text::BROWSER_SITE_SAVE_WARNING.to_owned());
            }
            _ => {}
        }
        if let Some(found) = self.target.update_loosenings() {
            out.extend(text::loosening_lines(found.as_deref()));
        }
        out
    }

    /// The typed confirmations, in order.
    pub fn prompts(&self) -> Vec<Prompt> {
        let exact = |label, expected: &str| Prompt {
            label,
            expect: Expect::Exact(expected.to_owned()),
        };
        let site_secret = |label| Prompt {
            label,
            expect: Expect::SiteSecret,
        };
        let passphrase = Prompt {
            label: text::BACKUP_PASSPHRASE_PROMPT,
            expect: Expect::Passphrase,
        };
        match &self.target {
            Target::ProfileCreate(spec) | Target::ProfileUpdate { spec, .. } => {
                let mut out = Vec::new();
                if relaxes_binding(spec) {
                    out.push(exact(text::CHANNEL_BINDING_PROMPT, "if-offered"));
                }
                // Any loosening of an update (or old values that aren't known): its own word.
                if let Some(found) = self.target.update_loosenings()
                    && found.is_none_or(|l| !l.is_empty())
                {
                    out.push(exact(text::LOOSENING_PROMPT, text::LOOSENING_WORD));
                }
                out.push(exact(text::PROFILE_YES_PROMPT, "yes"));
                out
            }
            Target::ProfileDisable(id) => vec![exact(text::PROFILE_ID_PROMPT, id.as_str())],
            // The CLI asks nothing for an import: the dialog and its button are the confirmation.
            Target::KeyImport(_) => Vec::new(),
            Target::KeyRemove(view) => vec![exact(text::KEY_ID_PROMPT, view.key_id.as_str())],
            Target::KeyReplace { view, .. } => {
                vec![exact(text::KEY_REPLACE_PROMPT, view.key_id.as_str())]
            }
            Target::CliEndAll { .. } => vec![exact(text::CLI_END_ALL_PROMPT, CLI_END_ALL_WORD)],
            // Same key, same pin: the button only (after the arming delay). A cancel only takes
            // the announcement back.
            Target::ServerCertRenew { .. } | Target::ServerKeyCancel(_) => Vec::new(),
            Target::ServerKeyPrepare => vec![exact(text::SERVER_KEY_PREPARE_PROMPT, "yes")],
            Target::ServerKeyActivate(_) => vec![exact(
                text::SERVER_KEY_ACTIVATE_PROMPT,
                SERVER_KEY_ACTIVATE_WORD,
            )],
            Target::DeviceCaReset { .. } => {
                vec![exact(text::DEVICE_CA_RESET_PROMPT, DEVICE_CA_RESET_WORD)]
            }
            Target::HistoryClear { .. } => {
                vec![exact(text::HISTORY_CLEAR_PROMPT, HISTORY_CLEAR_WORD)]
            }
            // The button only: it shuts nothing down at once and takes no access.
            Target::DesktopVmSet { .. } => Vec::new(),
            // Deleting by age sooner than now: `yes`. Anything else: the button only.
            Target::RetentionSet { spec, old } => {
                if retention_shortens(old.as_ref(), spec) {
                    vec![exact(text::RETENTION_PROMPT, "yes")]
                } else {
                    Vec::new()
                }
            }
            Target::ProfileSensitive { .. } => vec![exact(text::SENSITIVE_YES_PROMPT, "yes")],
            // A secret, typed masked: at least 12 characters. A new backup is checked with
            // `backup verify` afterwards (a typo can't be seen).
            Target::BackupCreate { .. } | Target::BackupInspect { .. } => vec![passphrase],
            Target::BackupRestore { .. } => vec![
                passphrase,
                exact(text::BACKUP_RESTORE_PROMPT, BACKUP_RESTORE_WORD),
            ],
            Target::HostKeyApprove(h) => vec![exact(
                text::HOST_KEY_TAIL_PROMPT,
                &fingerprint_tail(h.fingerprint.as_str()),
            )],
            Target::HostKeyForget { endpoint: e, .. } => vec![exact(
                text::ENDPOINT_PROMPT,
                &format!("{}:{}", e.host.as_str(), e.port),
            )],
            Target::ApprovalApprove(_) => vec![
                Prompt {
                    label: text::APPROVAL_CODE_PROMPT,
                    expect: Expect::SixDigits,
                },
                exact(text::APPROVAL_YES_PROMPT, "yes"),
            ],
            Target::ApprovalRevoke(r) => {
                vec![exact(text::DEVICE_ID_PROMPT, &r.device_id.to_string())]
            }
            Target::RoomRemove(id) => vec![exact(text::ROOM_ID_PROMPT, id.as_str())],
            // Opening the PC to the network or the internet: their own words. Anything else: the
            // button only.
            Target::NetworkSet { .. } => {
                let mut prompts = Vec::new();
                if self.target.opens_external() {
                    prompts.push(exact(text::EXTERNAL_PROMPT, text::EXTERNAL_WORD));
                }
                if self.target.opens_lan() {
                    prompts.push(exact(text::LAN_PROMPT, text::LAN_WORD));
                }
                prompts
            }
            Target::Permission {
                granted: true,
                permission,
                ..
            } => vec![exact(text::permission_prompt(*permission), "yes")],
            Target::Permission { .. } => Vec::new(),
            Target::ExecCreate(_) | Target::ExecUpdate { .. } => {
                vec![exact(text::EXEC_YES_PROMPT, "yes")]
            }
            // The review follows: its word is asked there. Nothing is changed by this send.
            Target::ExecReapprove(_) => Vec::new(),
            Target::ExecDisable(view) => {
                vec![exact(text::EXEC_ID_PROMPT, view.profile_id.as_str())]
            }
            // Display only, no approval: the dialog and its button are the confirmation.
            Target::ExecLabels { .. } => Vec::new(),
            Target::ExecReview { review, .. } => vec![exact(
                text::exec_word_prompt(review.word.as_str()),
                review.word.as_str(),
            )],
            // The first sends only ask for a review (nothing is saved or changed), and an agent's
            // handle, kind and icon are outside the digest: the dialog and its button are the
            // confirmation.
            Target::AiRootSet { .. }
            | Target::AiAgentSet { .. }
            | Target::AiIconFile { .. }
            | Target::AiModelSet { .. } => Vec::new(),
            Target::AiRootReview { review, .. } => vec![exact(
                text::ai_root_word_prompt(review.word.as_str()),
                review.word.as_str(),
            )],
            Target::AiModelReview { review, .. } => vec![exact(
                text::exec_word_prompt(review.word.as_str()),
                review.word.as_str(),
            )],
            // The first sends of a reviewed change only ask for the review (nothing is saved),
            // and the narrowing ones need no word: the dialog and its button (after the arming
            // delay) are the confirmation.
            Target::McpFeature { .. }
            | Target::McpPort { .. }
            | Target::McpVerifiedAdd { .. }
            | Target::McpVerifiedRemove { .. }
            | Target::McpRemove(_)
            | Target::McpRestore(_)
            | Target::McpTokenIssue(_)
            | Target::McpTokenRevoke(_) => Vec::new(),
            // The preview's own word (`설정 파일 수정`); without a plan there is no dialog.
            Target::McpApply { preview, .. } => match &preview.plan {
                Some(plan) => vec![exact(
                    text::mcp_word_prompt(plan.word.as_str()),
                    plan.word.as_str(),
                )],
                None => vec![exact(text::MCP_WORD_PROMPT_OTHER, "")],
            },
            Target::McpReview { review, .. } => vec![exact(
                text::mcp_word_prompt(review.word.as_str()),
                review.word.as_str(),
            )],
            // Delete: `예약 삭제` typed exactly. Pause and resume: the dialog and its button.
            Target::Schedule { view, action } => match crate::schedule::dialog(view, *action) {
                Ok(d) => d
                    .word
                    .map(|w| exact(text::SCHEDULE_WORD_PROMPT, w))
                    .into_iter()
                    .collect(),
                Err(_) => Vec::new(),
            },
            // The values, masked, then the typed word.
            Target::BrowserSiteAdd { .. } => vec![
                site_secret(text::BROWSER_SITE_USERNAME_PROMPT),
                site_secret(text::BROWSER_SITE_PASSWORD_PROMPT),
                exact(text::BROWSER_SITE_SAVE_PROMPT, BROWSER_SITE_SAVE_WORD),
            ],
            Target::BrowserSiteEdit {
                new_username,
                new_password,
                ..
            } => {
                let mut out = Vec::new();
                if *new_username {
                    out.push(site_secret(text::BROWSER_SITE_USERNAME_PROMPT));
                }
                if *new_password {
                    out.push(site_secret(text::BROWSER_SITE_PASSWORD_PROMPT));
                }
                out.push(exact(text::BROWSER_SITE_SAVE_PROMPT, BROWSER_SITE_SAVE_WORD));
                out
            }
            Target::BrowserSiteRemove(_) => vec![exact(
                text::BROWSER_SITE_REMOVE_PROMPT,
                BROWSER_SITE_REMOVE_WORD,
            )],
        }
    }

    /// What was typed in prompt `i`, as a value to send (`None`: it breaks the rule).
    fn site_secret(&self, i: usize) -> Option<SiteSecret> {
        let typed = self.typed(i);
        if !Expect::SiteSecret.met(typed) {
            return None;
        }
        SiteSecret::new(Zeroizing::new(typed.to_owned())).ok()
    }

    pub fn typed(&self, i: usize) -> &str {
        self.typed.get(i).map_or("", |s| s.as_str())
    }

    /// The old text is wiped, never just overwritten in place.
    pub fn set_typed(&mut self, i: usize, text: &str) {
        if let Some(slot) = self.typed.get_mut(i) {
            *slot = Zeroizing::new(text.to_owned());
        }
    }

    /// Every field holds what it must.
    pub fn ready(&self) -> bool {
        self.prompts()
            .iter()
            .enumerate()
            .all(|(i, p)| p.expect.met(self.typed(i)))
    }

    /// A frame drew it.
    pub fn on_drawn(&mut self, now: Instant) {
        self.first_drawn.get_or_insert(now);
    }

    /// Whether its button may work now: at once when something must be typed; otherwise once
    /// it has been drawn and [`ARM_DELAY`] has passed since.
    pub fn armed(&self, now: Instant) -> bool {
        !self.prompts().is_empty()
            || self
                .first_drawn
                .is_some_and(|at| now.saturating_duration_since(at) >= ARM_DELAY)
    }

    /// Another run closes it; so does the emergency lock, for a change that it refuses.
    pub fn still_valid(&self, last: &LastState) -> Result<(), DialogClosed> {
        if last.instance_id != self.instance_id {
            return Err(DialogClosed::Restarted);
        }
        if self.loosens() && locked(last) {
            return Err(DialogClosed::StateChanged);
        }
        Ok(())
    }

    /// **The owner's click** on the dialog's button. `None` unless every field is typed as
    /// asked.
    pub fn confirm(&self) -> Option<ConfigChange> {
        if !self.ready() {
            return None;
        }
        Some(match &self.target {
            Target::ProfileCreate(spec) => ConfigChange::ProfileCreate(spec.clone()),
            Target::ProfileUpdate { id, spec, .. } => ConfigChange::ProfileUpdate(ProfileUpdate {
                profile_id: id.clone(),
                spec: spec.clone(),
            }),
            Target::ProfileDisable(id) => ConfigChange::ProfileDisable(ProfileRef {
                profile_id: id.clone(),
            }),
            Target::KeyImport(k) => ConfigChange::SshKeyImport(k.clone()),
            Target::KeyRemove(view) => ConfigChange::SshKeyRemove(SshKeyRef {
                key_id: view.key_id.clone(),
            }),
            Target::KeyReplace { view, path } => ConfigChange::SshKeyReplace(SshKeyReplace {
                key_id: view.key_id.clone(),
                path: path.clone(),
            }),
            Target::CliEndAll { .. } => ConfigChange::CliSessionsEndAll,
            Target::ServerCertRenew { .. } => ConfigChange::ServerCertRenew,
            Target::ServerKeyPrepare => ConfigChange::ServerKeyPrepare,
            Target::ServerKeyCancel(_) => ConfigChange::ServerKeyCancel,
            Target::ServerKeyActivate(n) => ConfigChange::ServerKeyActivate(ServerKeyRef {
                fingerprint: n.fingerprint.clone(),
            }),
            Target::DeviceCaReset { .. } => ConfigChange::DeviceCaReset,
            Target::RetentionSet { spec, .. } => ConfigChange::RetentionSet(*spec),
            Target::DesktopVmSet { spec, .. } => ConfigChange::DesktopVmSet(*spec),
            Target::HistoryClear { room_id, .. } => ConfigChange::HistoryClear(RoomRef {
                room_id: room_id.clone(),
            }),
            Target::ProfileSensitive {
                profile_id,
                patterns,
            } => ConfigChange::ProfileSensitiveSet(ProfileSensitiveSet {
                profile_id: profile_id.clone(),
                patterns: Bounded::new(patterns.clone()).ok()?,
            }),
            Target::BackupCreate { path } => ConfigChange::BackupCreate(BackupFileRef {
                path: path.clone(),
                passphrase: BackupPassphrase::new(self.typed(0)).ok()?,
            }),
            Target::BackupInspect { path } => ConfigChange::BackupInspect(BackupFileRef {
                path: path.clone(),
                passphrase: BackupPassphrase::new(self.typed(0)).ok()?,
            }),
            Target::BackupRestore { path, summary } => ConfigChange::BackupRestore(BackupRestore {
                path: path.clone(),
                passphrase: BackupPassphrase::new(self.typed(0)).ok()?,
                sha256_confirm: summary.sha256.clone(),
            }),
            Target::HostKeyApprove(h) => ConfigChange::HostKeyApprove(h.clone()),
            Target::HostKeyForget { endpoint, .. } => ConfigChange::HostKeyForget(endpoint.clone()),
            Target::ApprovalApprove(r) => ConfigChange::ApprovalKeyApprove(ApprovalKeyApprove {
                device_id: r.device_id,
                key_fingerprint: r.key_fingerprint.clone(),
                code: Sas::new(self.typed(0)).ok()?,
            }),
            Target::ApprovalRevoke(r) => ConfigChange::ApprovalKeyRevoke(r.clone()),
            Target::RoomRemove(id) => ConfigChange::RoomRemove(RoomRef {
                room_id: id.clone(),
            }),
            Target::NetworkSet { spec, .. } => ConfigChange::NetworkSet(spec.clone()),
            Target::Permission {
                device_id,
                permission,
                granted,
                ..
            } => ConfigChange::DevicePermissionSet(DevicePermissionSet {
                device_id: *device_id,
                permission: *permission,
                granted: *granted,
            }),
            Target::ExecCreate(spec) => ConfigChange::ExecProfileCreate(ExecProfileCreate {
                spec: spec.clone(),
                confirm: None,
            }),
            Target::ExecUpdate { id, spec, .. } => {
                ConfigChange::ExecProfileUpdate(ExecProfileUpdate {
                    profile_id: id.clone(),
                    spec: spec.clone(),
                    confirm: None,
                })
            }
            Target::ExecReapprove(view) => {
                ConfigChange::ExecProfileReapprove(ExecProfileReapprove {
                    profile_id: view.profile_id.clone(),
                    confirm: None,
                })
            }
            Target::ExecDisable(view) => ConfigChange::ExecProfileDisable(ExecProfileRef {
                profile_id: view.profile_id.clone(),
            }),
            Target::ExecLabels { set, .. } => ConfigChange::ExecProfileCwdLabelsSet(set.clone()),
            // The word as typed (it equals the review's word, which `ready` checked) and the
            // review it was typed for: the daemon applies it only if it gets this very review.
            Target::ExecReview { change, review, .. } => change.with_confirm(ExecConfirm {
                word: ConfirmText::new(self.typed(0)).ok()?,
                review: review.review.clone(),
            })?,
            Target::AiRootSet {
                root_path,
                expected_revision,
                ..
            } => ConfigChange::AiSettingsSet(AiSettingsSet {
                root_path: root_path.clone(),
                expected_revision: *expected_revision,
                confirm: None,
            }),
            Target::AiAgentSet { set, .. } => ConfigChange::ExecProfileAgentSet((**set).clone()),
            Target::AiIconFile { view, path } => ConfigChange::AiAgentIconSet(AiAgentIconSet {
                profile_id: view.profile_id.clone(),
                source: AgentIconSource::File(AgentIconFile {
                    absolute_path: path.0.clone(),
                }),
                expected_digest: view.digest.clone(),
            }),
            Target::AiModelSet { set, .. } => ConfigChange::ExecProfileModelSet((**set).clone()),
            // The word as typed (it equals the review's word, which `ready` checked) and the
            // review it was typed for.
            Target::AiRootReview { change, review, .. } => change.with_confirm(ExecConfirm {
                word: ConfirmText::new(self.typed(0)).ok()?,
                review: review.review.clone(),
            })?,
            Target::AiModelReview { change, review, .. } => change.with_confirm(ExecConfirm {
                word: ConfirmText::new(self.typed(0)).ok()?,
                review: review.review.clone(),
            })?,
            Target::McpFeature { view, on, revision } => {
                ConfigChange::McpFeatureSet(McpFeatureSet {
                    feature: view.feature,
                    on: *on,
                    expected_revision: *revision,
                    confirm: None,
                })
            }
            Target::McpPort { port, revision, .. } => ConfigChange::McpPortSet(McpPortSet {
                port: *port,
                expected_revision: *revision,
            }),
            Target::McpVerifiedAdd {
                adapter,
                version,
                revision,
            } => ConfigChange::CliVerifiedSet(CliVerifiedSet {
                adapter: *adapter,
                version: version.clone(),
                expected_revision: *revision,
                confirm: None,
            }),
            Target::McpVerifiedRemove { view, revision } => {
                ConfigChange::CliVerifiedRemove(CliVerifiedRemove {
                    adapter: view.adapter,
                    version: view.version.clone(),
                    expected_revision: *revision,
                })
            }
            // The word as typed (it equals the plan's word, which `ready` checked), the plan's
            // review and the file's hash as the preview read it: the daemon writes only that.
            Target::McpApply { agent, preview } => {
                let plan = preview.plan.as_ref()?;
                ConfigChange::McpApply(McpApply {
                    profile_id: agent.profile_id.clone(),
                    expected_before_hash: plan.before_hash.clone(),
                    confirm: Some(ExecConfirm {
                        word: ConfirmText::new(self.typed(0)).ok()?,
                        review: plan.review.clone(),
                    }),
                })
            }
            Target::McpRemove(agent) => ConfigChange::McpRemove(ExecProfileRef {
                profile_id: agent.profile_id.clone(),
            }),
            Target::McpRestore(agent) => ConfigChange::McpRestore(McpRestore {
                profile_id: agent.profile_id.clone(),
                confirm: None,
            }),
            Target::McpTokenIssue(agent) => {
                ConfigChange::McpStaticTokenIssue(McpStaticTokenIssue {
                    profile_id: agent.profile_id.clone(),
                    confirm: None,
                })
            }
            Target::McpTokenRevoke(agent) => ConfigChange::McpStaticTokenRevoke(ExecProfileRef {
                profile_id: agent.profile_id.clone(),
            }),
            Target::McpReview { change, review, .. } => change.with_confirm(ExecConfirm {
                word: ConfirmText::new(self.typed(0)).ok()?,
                review: review.review.clone(),
            })?,
            // The typed word (delete) is checked again by `schedule::request`.
            Target::Schedule { view, action } => {
                let r = crate::schedule::request(view, *action, self.typed(0))?;
                match action {
                    ScheduleAction::Pause => ConfigChange::SchedulePause(r),
                    ScheduleAction::Resume => ConfigChange::ScheduleResume(r),
                    ScheduleAction::Delete => ConfigChange::ScheduleDelete(r),
                }
            }
            Target::BrowserSiteAdd { draft, .. } => ConfigChange::BrowserSiteAdd(BrowserSiteAdd {
                label: draft.label.clone(),
                origins: Bounded::new(draft.origins.clone()).ok()?,
                username: self.site_secret(0)?,
                password: self.site_secret(1)?,
                // Ignored by the daemon (owner decision 2026-12-17).
                allowed_agents: Bounded::new(Vec::new()).ok()?,
                headed: draft.headed,
                also_allow_origins: Bounded::new(draft.also_allow.clone()).ok()?,
                tos_checked: true,
            }),
            Target::BrowserSiteEdit {
                view,
                draft,
                new_username,
                new_password,
                ..
            } => {
                let mut i = 0;
                let mut next = |on: bool| -> Option<Option<SiteSecret>> {
                    if !on {
                        return Some(None);
                    }
                    let s = self.site_secret(i)?;
                    i += 1;
                    Some(Some(s))
                };
                let username = next(*new_username)?;
                let password = next(*new_password)?;
                ConfigChange::BrowserSiteEdit(BrowserSiteEdit {
                    site_id: view.site_id.clone(),
                    expected_revision: view.revision,
                    label: draft.label.clone(),
                    origins: Bounded::new(draft.origins.clone()).ok()?,
                    username,
                    password,
                    allowed_agents: Bounded::new(Vec::new()).ok()?,
                    headed: draft.headed,
                    also_allow_origins: Bounded::new(draft.also_allow.clone()).ok()?,
                    tos_checked: true,
                })
            }
            Target::BrowserSiteRemove(view) => ConfigChange::BrowserSiteRemove(BrowserSiteRef {
                site_id: view.site_id.clone(),
            }),
        })
    }
}

/// Days as typed: empty is "the built-in limit" (`None`).
pub fn retention_days(text: &str) -> Result<Option<u32>, String> {
    let t = text.trim();
    if t.is_empty() {
        return Ok(None);
    }
    match t.parse::<u32>() {
        Ok(d) if (RETENTION_DAYS_MIN..=RETENTION_DAYS_MAX).contains(&d) => Ok(Some(d)),
        _ => Err(text::retention_days_unusable(t)),
    }
}

/// Whether new periods delete sooner than the old ones (or than none): a period is set that
/// wasn't, or one gets shorter. Unknown old values count as none.
pub fn retention_shortens(old: Option<&RetentionSpec>, new: &RetentionSpec) -> bool {
    let shorter = |o: Option<u32>, n: Option<u32>| match (o, n) {
        (_, None) => false,
        (None, Some(_)) => true,
        (Some(o), Some(n)) => n < o,
    };
    let old = old.copied().unwrap_or(RetentionSpec {
        history_days: None,
        audit_days: None,
    });
    shorter(old.history_days, new.history_days) || shorter(old.audit_days, new.audit_days)
}

/// A PostgreSQL profile whose channel binding is relaxed: the CLI's warning and `if-offered`.
fn relaxes_binding(spec: &ProfileSpec) -> bool {
    spec.channel_binding == Some(DbChannelBinding::IfOffered)
}

/// Whether a profile's spec has a TLS anchor file to read (shown in the dialog).
pub fn anchor_path(spec: &ProfileSpec) -> Option<&str> {
    match &spec.tls_anchor {
        TlsAnchor::Path(p) => Some(p.path.as_str()),
        TlsAnchor::None(_) | TlsAnchor::Keep(_) => None,
    }
}

/// Whether a profile is a DB profile (for the read-only note).
pub fn is_db(kind: ProfileKind) -> bool {
    match kind {
        ProfileKind::Db => true,
        ProfileKind::Ssh => false,
    }
}

/// A list read's answer that isn't the list: the problem text needs the attempt.
pub(crate) fn attempt_refusal(problem: AttemptProblem) -> Option<bridge_admin::proto::Refusal> {
    match problem {
        AttemptProblem::Refusal(r) | AttemptProblem::NotAllowed(r) => Some(r),
        AttemptProblem::NoId
        | AttemptProblem::OtherRequest
        | AttemptProblem::OtherInstance
        | AttemptProblem::SameInstanceChanged
        | AttemptProblem::WrongAnswer => None,
    }
}

// ---------------------------------------------------------------------------------------------
// Network settings form
// ---------------------------------------------------------------------------------------------

/// Lowest port the daemon accepts (`config::MIN_PORT`).
pub const MIN_PORT: u16 = 1024;

/// Whether an external host is one that the daemon accepts (`config::external_host_ok`): an IP
/// address that is not loopback, unspecified or multicast, or a host name that both phone URL
/// parsers accept (labels of letters, digits and `-`, the last one starting with a letter).
pub fn external_host_ok(host: &str) -> bool {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast();
    }
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
        && host
            .rsplit('.')
            .next()
            .is_some_and(|last| last.starts_with(|c: char| c.is_ascii_alphabetic()))
}

/// The network screen's form, filled from the saved settings. Nothing is sent until the owner
/// confirms its dialog.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkForm {
    /// Empty: the built-in name.
    pub server_name: String,
    pub lan_access: bool,
    /// One of the listed addresses of this PC, or the saved one.
    pub lan_address: Option<String>,
    pub service_port: String,
    pub pairing_port: String,
    /// Internet access (owner decision 2026-12-08). Off by default.
    pub external_access: bool,
    /// The host name or public address that phones use from the internet. Empty: none.
    pub external_host: String,
}

impl NetworkForm {
    pub fn from_saved(s: &NetworkSpec) -> Self {
        NetworkForm {
            server_name: s
                .server_name
                .as_ref()
                .map(|n| n.as_str().to_owned())
                .unwrap_or_default(),
            lan_access: s.lan_access,
            lan_address: s.lan_address.as_ref().map(|a| a.as_str().to_owned()),
            service_port: s.service_port.to_string(),
            pairing_port: s.pairing_port.to_string(),
            external_access: s.external_access,
            external_host: s
                .external_host
                .as_ref()
                .map(|h| h.as_str().to_owned())
                .unwrap_or_default(),
        }
    }

    /// The settings to send, or what is wrong (shown next to the form). With same-network
    /// access on, the address must be one that `current` lists as this PC's now.
    pub fn validate(&self, current: &NetworkView) -> Result<NetworkSpec, String> {
        let server_name = if self.server_name.is_empty() {
            None
        } else {
            Some(
                DisplayName::new(self.server_name.as_str())
                    .map_err(|_| text::NETWORK_NAME_BAD.to_owned())?,
            )
        };
        let port = |s: &str| -> Result<u16, String> {
            match s.parse::<u16>() {
                Ok(p) if p >= MIN_PORT => Ok(p),
                _ => Err(text::network_port_bad(s)),
            }
        };
        let service_port = port(&self.service_port)?;
        let pairing_port = port(&self.pairing_port)?;
        if service_port == pairing_port {
            return Err(text::NETWORK_PORTS_SAME.to_owned());
        }
        let lan_address = match self.lan_address.as_deref() {
            None => None,
            Some(a) => Some(LanAddress::new(a).map_err(|_| text::NETWORK_ADDRESS_PICK.to_owned())?),
        };
        if self.lan_access {
            let listed = lan_address
                .as_ref()
                .is_some_and(|a| current.candidates.as_slice().contains(a));
            if !listed {
                return Err(text::NETWORK_ADDRESS_PICK.to_owned());
            }
        }
        let typed = self.external_host.trim();
        let external_host = if typed.is_empty() {
            None
        } else {
            Some(
                RemoteHost::new(typed)
                    .ok()
                    .filter(|h| external_host_ok(h.as_str()))
                    .ok_or_else(|| text::network_external_host_bad(typed))?,
            )
        };
        if self.external_access && external_host.is_none() {
            return Err(text::NETWORK_EXTERNAL_HOST_NEEDED.to_owned());
        }
        Ok(NetworkSpec {
            server_name,
            lan_access: self.lan_access,
            lan_address,
            service_port,
            pairing_port,
            external_access: self.external_access,
            external_host,
        })
    }
}
