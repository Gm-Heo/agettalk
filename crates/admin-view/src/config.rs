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
    ApprovalKeyApprove, ApprovalKeyRef, ApprovalKeyStatus, ApprovalKeyView, ApprovalKeysPage,
    AttemptProblem, Command, ConfirmText, DbChannelBinding, Device, DeviceId, DevicePermissionSet,
    DisplayName, EXEC_PROFILES_PAGE_MAX, Empty, EndpointRef, ExecConfirm, ExecCwdLabelsSet,
    ExecProfileCreate, ExecProfileId, ExecProfileReapprove, ExecProfileRef, ExecProfileReview,
    ExecProfileSpec, ExecProfileUpdate, ExecProfileView, ExecProfilesList, ExecReviewAction,
    ExecState, GrantablePermission, HostKeyApprove, HostKeyView, HostKeysPage, InstanceId,
    LanAddress, NetworkRunning, NetworkSpec, NetworkView, OkResult, PROFILES_PAGE_MAX, PageLimit,
    PcPath, ProfileId, ProfileKind, ProfileRef, ProfileSpec, ProfileUpdate, ProfileView,
    ProfilesList, ReadResult, Revocation, RoomId, RoomRef, RoomView, RoomsPage, Sas, SshKeyId,
    SshKeyImport, SshKeyRef, SshKeyView, SshKeysPage, TlsAnchor,
};
use bridge_admin::transport::RequestError;
pub use zeroize::Zeroizing;

use crate::dialog::DialogClosed;
use crate::exec_profile::{ExecForm, ExecLabelsForm};
use crate::profile_form::{FormProblem, Loosening, ProfileForm, update_loosenings};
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
}

impl ConfigScreen {
    pub const ALL: [ConfigScreen; 8] = [
        ConfigScreen::Profiles,
        ConfigScreen::SshKeys,
        ConfigScreen::HostKeys,
        ConfigScreen::ApprovalKeys,
        ConfigScreen::Rooms,
        ConfigScreen::Network,
        ConfigScreen::DevicePermissions,
        ConfigScreen::ExecProfiles,
    ];

    /// The lists that the screen shows. The profile form picks keys from the key list.
    pub fn lists(self) -> &'static [ConfigScreen] {
        match self {
            ConfigScreen::Profiles => &[ConfigScreen::Profiles, ConfigScreen::SshKeys],
            ConfigScreen::SshKeys => &[ConfigScreen::SshKeys],
            ConfigScreen::HostKeys => &[ConfigScreen::HostKeys],
            ConfigScreen::ApprovalKeys => &[ConfigScreen::ApprovalKeys],
            ConfigScreen::Rooms => &[ConfigScreen::Rooms],
            ConfigScreen::Network => &[ConfigScreen::Network],
            ConfigScreen::DevicePermissions => &[],
            ConfigScreen::ExecProfiles => &[ConfigScreen::ExecProfiles],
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
            // Never asked: the permission screen has no list.
            ConfigScreen::Network | ConfigScreen::DevicePermissions => ConfigList::Network,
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
            ConfigScreen::DevicePermissions => false,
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
            ConfigScreen::DevicePermissions => {}
        }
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
                ConfigScreen::DevicePermissions => {}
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
            ConfigScreen::DevicePermissions => false,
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
            ConfigScreen::DevicePermissions => return,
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
            _ => None,
        }
    }

    /// Whether it already carries a confirmation (it is the second send).
    pub fn confirmed(&self) -> bool {
        match self {
            ConfigChange::ExecProfileCreate(c) => c.confirm.is_some(),
            ConfigChange::ExecProfileUpdate(u) => u.confirm.is_some(),
            ConfigChange::ExecProfileReapprove(r) => r.confirm.is_some(),
            _ => false,
        }
    }

    /// The screen that shows its result.
    pub fn screen(&self) -> ConfigScreen {
        match self {
            ConfigChange::ProfileCreate(_)
            | ConfigChange::ProfileUpdate(_)
            | ConfigChange::ProfileDisable(_) => ConfigScreen::Profiles,
            ConfigChange::SshKeyImport(_) | ConfigChange::SshKeyRemove(_) => ConfigScreen::SshKeys,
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
            | ConfigChange::ExecProfileCwdLabelsSet(_) => ConfigScreen::ExecProfiles,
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
    KeyRemove(SshKeyId),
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
    /// Bridge listens on the network now. `old_unclear`: the newest save's result isn't known,
    /// so the disk may hold other values than `old`.
    NetworkSet {
        spec: NetworkSpec,
        old: Box<NetworkSpec>,
        lan_now: bool,
        old_unclear: bool,
    },
    /// Give or take `room.create`. `name`: the device as listed, for the dialog.
    Permission {
        device_id: DeviceId,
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
    /// The daemon's answer to one of the four, **with nothing changed**: what it measured and
    /// the word to type. `change` is what was sent (`again`: with a confirmation, which the
    /// daemon didn't take because its review is another now).
    ExecReview {
        change: Box<ConfigChange>,
        review: Box<ExecProfileReview>,
        again: bool,
    },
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
            // An update may only narrow, which the client can't tell (the daemon's rule needs
            // the measured file): it counts as loosening, like a profile update of unknown
            // old values. The daemon decides.
            Target::ExecCreate(_)
            | Target::ExecUpdate { .. }
            | Target::ExecReapprove(_)
            | Target::ExecReview { .. } => true,
            // Not a tightening: the daemon refuses it during the lock.
            Target::ExecLabels { .. } => true,
            Target::ExecDisable(_) => false,
            // Turning same-network access on (or keeping it on), or giving a permission.
            Target::NetworkSet { spec, .. } => spec.lan_access,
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
        }
    }

    fn screen(&self) -> ConfigScreen {
        match self {
            Target::ProfileCreate(_) | Target::ProfileUpdate { .. } | Target::ProfileDisable(_) => {
                ConfigScreen::Profiles
            }
            Target::KeyImport(_) | Target::KeyRemove(_) => ConfigScreen::SshKeys,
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
            | Target::ExecReview { .. } => ConfigScreen::ExecProfiles,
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

    /// Refused while an enabled profile uses the key (the daemon also refuses one that a
    /// disabled profile uses).
    pub fn key_remove(view: &SshKeyView, run: Option<InstanceId>) -> Result<Self, &'static str> {
        if view.in_use {
            return Err(text::KEY_IN_USE);
        }
        Ok(ConfigTarget::listed(
            Target::KeyRemove(view.key_id.clone()),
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

    /// Give (`granted`) or take `room.create` of a listed device that is not revoked.
    pub fn permission_set(device: &Device, granted: bool, run: Option<InstanceId>) -> Option<Self> {
        if !matches!(device.revocation, Revocation::NotRevoked(_)) {
            return None;
        }
        Some(ConfigTarget::listed(
            Target::Permission {
                device_id: device.device_id,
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
}

impl Expect {
    pub fn met(&self, typed: &str) -> bool {
        match self {
            Expect::Exact(expected) => !expected.is_empty() && typed == expected,
            Expect::SixDigits => typed.len() == 6 && typed.bytes().all(|b| b.is_ascii_digit()),
        }
    }

    /// Drawn masked.
    pub fn secret(&self) -> bool {
        matches!(self, Expect::SixDigits)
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

    pub fn title(&self) -> &'static str {
        match &self.target {
            Target::ProfileCreate(_) => "접속 프로필 등록",
            Target::ProfileUpdate { .. } => "접속 프로필 수정",
            Target::ProfileDisable(_) => "접속 프로필 비활성화",
            Target::KeyImport(_) => "SSH 키 가져오기",
            Target::KeyRemove(_) => "SSH 키 지우기",
            Target::HostKeyApprove(_) => "호스트 키 신뢰",
            Target::HostKeyForget {
                rejecting: true, ..
            } => "호스트 키 거절(잊기)",
            Target::HostKeyForget { .. } => "호스트 키 잊기",
            Target::ApprovalApprove(_) => "승인 키 승인",
            Target::ApprovalRevoke(_) => "승인 키 폐기",
            Target::RoomRemove(_) => "방 지우기",
            Target::NetworkSet { .. } => "네트워크 설정 저장",
            Target::Permission { granted: true, .. } => "방 만들기 권한 주기",
            Target::Permission { .. } => "방 만들기 권한 빼기",
            Target::ExecCreate(_) => "AI CLI 프로필 등록",
            Target::ExecUpdate { .. } => "AI CLI 프로필 수정",
            Target::ExecReapprove(_) => "AI CLI 프로필 재승인",
            Target::ExecDisable(_) => "AI CLI 프로필 비활성화",
            Target::ExecLabels { .. } => "작업 폴더 이름 저장",
            Target::ExecReview { review, .. } => text::exec_review_title(review.action),
        }
    }

    pub fn confirm_label(&self) -> &'static str {
        match &self.target {
            Target::ProfileCreate(_) => "등록",
            Target::ProfileUpdate { .. } => "수정",
            Target::ProfileDisable(_) => "비활성화",
            Target::KeyImport(_) => "가져오기",
            Target::KeyRemove(_) | Target::RoomRemove(_) => "지우기",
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
            Target::KeyRemove(id) => text::key_remove_lines(id),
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
                granted,
                name,
            } => text::permission_lines(device_id, name, *granted),
            Target::ExecCreate(spec) => text::exec_create_lines(spec),
            Target::ExecUpdate { id, spec, old } => {
                text::exec_update_lines(id.as_str(), old.as_deref(), spec)
            }
            Target::ExecReapprove(view) => text::exec_reapprove_lines(view),
            Target::ExecDisable(view) => vec![text::exec_disable_line(view)],
            Target::ExecLabels { view, set } => text::exec_labels_lines(view, set),
            Target::ExecReview { review, .. } => text::exec_review_lines(review),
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
            Target::NetworkSet { spec, .. } if spec.lan_access => {
                out.extend(text::LAN_DIALOG_WARNING.iter().map(|l| (*l).to_owned()));
            }
            // Off only at the next start: until then the network can still reach the Bridge.
            Target::NetworkSet { lan_now: true, .. } => {
                out.extend(text::LAN_OFF_WARNING.iter().map(|l| (*l).to_owned()));
            }
            Target::Permission { granted: true, .. } => {
                out.extend(text::ROOM_CREATE_WARNING.iter().map(|l| (*l).to_owned()));
            }
            Target::ExecCreate(spec) | Target::ExecUpdate { spec, .. }
                if crate::exec_profile::spec_is_shell(spec) =>
            {
                out.push(text::EXEC_SHELL_WARNING.to_owned());
            }
            Target::ExecDisable(_) => out.push(text::EXEC_DISABLE_WARNING.to_owned()),
            Target::ExecLabels { .. } => out.push(text::EXEC_LABELS_WARNING.to_owned()),
            Target::ExecReview { review, again, .. } => {
                out.extend(text::exec_review_warnings(review, *again));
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
            Target::KeyRemove(id) => vec![exact(text::KEY_ID_PROMPT, id.as_str())],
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
            // Opening the PC to the network: its own words. Anything else: the button only.
            Target::NetworkSet { .. } if self.target.opens_lan() => {
                vec![exact(text::LAN_PROMPT, text::LAN_WORD)]
            }
            Target::NetworkSet { .. } => Vec::new(),
            Target::Permission { granted: true, .. } => vec![exact(text::PERMISSION_PROMPT, "yes")],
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
        }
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
            Target::KeyRemove(id) => ConfigChange::SshKeyRemove(SshKeyRef { key_id: id.clone() }),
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
                device_id, granted, ..
            } => ConfigChange::DevicePermissionSet(DevicePermissionSet {
                device_id: *device_id,
                permission: GrantablePermission::RoomCreate,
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
        })
    }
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
        Ok(NetworkSpec {
            server_name,
            lan_access: self.lan_access,
            lan_address,
            service_port,
            pairing_port,
        })
    }
}
