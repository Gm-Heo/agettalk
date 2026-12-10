//! The notification-area icon (B2). Windows only: elsewhere [`Tray`] can't be made and the
//! window behaves as before (closing it ends the program).
//!
//! The decisions are here, without the OS, so that they can be tested: what a close request
//! does, which icon and tooltip a state gets, and what a click or a menu item does. `os.rs`
//! only shows them.
//!
//! Rules:
//! - **The tray never sends anything.** Its lock item only opens the window, where the lock
//!   button and Ctrl+Shift+L work as always.
//! - Closing the window hides it only while the icon exists. Without one (it couldn't be made,
//!   or not Windows), closing ends the program: never a process without a window or an icon.
//!   When Explorer restarts, `tray-icon` (0.28, `platform_impl/windows`) adds the icon again on
//!   the broadcast `TaskbarCreated` message, with its last picture and tooltip (also for an
//!   elevated process: it lets that message through UIPI). Not covered: if the taskbar is not
//!   there at all when the icon is made, `build` still succeeds and the icon appears only once
//!   Explorer starts; `tray-icon` does not say whether it is shown, so a window hidden meanwhile
//!   waits for Explorer (review B9; the owner can still end the program from Task Manager).
//! - The real exit is the menu's "Quit" (or the OS ending the session).
//! - It shows the view-model's state; it reads nothing by itself.

// Outside Windows only the tests use the pictures, the menu and the inputs.
#![cfg_attr(
    not(windows),
    allow(dead_code, reason = "only the Windows tray shows these")
)]

#[cfg(windows)]
mod os;

use std::time::Instant;

use admin_view::actions::ConnState;
use admin_view::app::AppVm;
use admin_view::status::LockLine;
use admin_view::text;
use bridge_admin::proto::PairingPhase;

use crate::fonts::Lang;
use crate::ui::english;

#[cfg(windows)]
pub use os::Tray;

/// No tray outside Windows: this type has no values.
#[cfg(not(windows))]
pub enum Tray {}

#[cfg(not(windows))]
impl Tray {
    pub fn drain(&self) -> Vec<Input> {
        match *self {}
    }

    pub fn show(&mut self, _state: TrayState) {
        match *self {}
    }
}

/// Makes the icon. `None` when it can't be made, or outside Windows; the reason goes to stderr.
pub fn create(ctx: &eframe::egui::Context, lang: Lang) -> Option<Tray> {
    #[cfg(windows)]
    {
        match os::Tray::new(ctx, lang) {
            Ok(tray) => Some(tray),
            Err(e) => {
                eprintln!("agettalk-desktop: no notification-area icon: {e}");
                None
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (ctx, lang);
        None
    }
}

/// Which picture the icon shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Look {
    /// Connected to a running Bridge.
    Running,
    /// Not connected, starting, shutting down, or a state to check in the window. Greyed out.
    Stopped,
    /// A lock read within the last 5 s, whatever the connection. A white ■ in the corner.
    Locked,
}

/// What the icon shows. Built from the view-model every frame; shown only when it changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrayState {
    pub conn: ConnState,
    pub look: Look,
    /// A current lock (the tooltip says so).
    pub locked: bool,
    /// A phone's pairing request waits for the owner: an orange ▲ in the corner.
    pub attention: bool,
}

impl TrayState {
    pub fn new(conn: ConnState, lock: &LockLine, pairing: Option<PairingPhase>) -> Self {
        let locked = matches!(lock, LockLine::Locked { current: true, .. });
        let look = match (locked, conn) {
            (true, _) => Look::Locked,
            (false, ConnState::Connected) => Look::Running,
            (
                false,
                ConnState::Starting
                | ConnState::DisconnectedOrStale
                | ConnState::ShuttingDown
                | ConnState::VersionMismatch
                | ConnState::UntrustedServer
                | ConnState::ModeUnknown
                | ConnState::Stopping
                | ConnState::Stopped,
            ) => Look::Stopped,
        };
        // Only from a current state of a connected Bridge: an old request may be gone.
        let attention = conn == ConnState::Connected
            && matches!(
                pairing,
                Some(PairingPhase::AwaitingReveal | PairingPhase::Pending)
            );
        TrayState {
            conn,
            look,
            locked,
            attention,
        }
    }

    /// From the newest state the window already has. Reads nothing.
    pub fn of(vm: &AppVm, now: Instant) -> Self {
        let pairing = vm
            .last_state()
            .and_then(|l| l.state.full())
            .and_then(|s| s.pairing.as_ref())
            .map(|p| p.phase);
        TrayState::new(vm.conn_state(now), &vm.status(now).lock, pairing)
    }

    /// One line each: the name and state, the lock, the pairing request.
    pub fn tooltip(&self, lang: Lang) -> String {
        let (name, state, locked, pairing) = match lang {
            Lang::Korean => (
                text::TRAY_NAME,
                text::tray_state(self.conn),
                text::TRAY_LOCKED,
                text::TRAY_PAIRING,
            ),
            Lang::English => (
                english::TRAY_NAME,
                english::tray_state(self.conn),
                english::TRAY_LOCKED,
                english::TRAY_PAIRING,
            ),
        };
        let mut tip = format!("{name} · {state}");
        if self.locked {
            tip.push('\n');
            tip.push_str(locked);
        }
        if self.attention {
            tip.push('\n');
            tip.push_str(pairing);
        }
        tip
    }
}

/// The menu's items.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MenuItem {
    Open,
    /// Opens the window; never sends the lock.
    Lock,
    Quit,
}

impl MenuItem {
    pub const ALL: [MenuItem; 3] = [MenuItem::Open, MenuItem::Lock, MenuItem::Quit];

    /// The menu item's id in the OS menu.
    pub fn id(self) -> &'static str {
        match self {
            MenuItem::Open => "agettalk-open",
            MenuItem::Lock => "agettalk-lock",
            MenuItem::Quit => "agettalk-quit",
        }
    }

    pub fn from_id(id: &str) -> Option<MenuItem> {
        MenuItem::ALL.into_iter().find(|item| item.id() == id)
    }

    pub fn label(self, lang: Lang) -> &'static str {
        match (self, lang) {
            (MenuItem::Open, Lang::Korean) => text::TRAY_OPEN,
            (MenuItem::Lock, Lang::Korean) => text::TRAY_LOCK,
            (MenuItem::Quit, Lang::Korean) => text::TRAY_QUIT,
            (MenuItem::Open, Lang::English) => english::TRAY_OPEN,
            (MenuItem::Lock, Lang::English) => english::TRAY_LOCK,
            (MenuItem::Quit, Lang::English) => english::TRAY_QUIT,
        }
    }
}

/// What came from the icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Input {
    /// The left button went up on the icon (or a double click).
    LeftClick,
    Menu(MenuItem),
}

/// What the window does about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Show, restore and focus the window. `pairing`: go to the pairing screen, where the
    /// request's own prompt is. Never leaves a screen for another one otherwise.
    Show { pairing: bool },
    /// End the program (the Bridge keeps running).
    Quit,
}

pub fn action(input: Input, state: TrayState) -> Action {
    match input {
        Input::LeftClick | Input::Menu(MenuItem::Open) => Action::Show {
            pairing: state.attention,
        },
        // The window, where the lock button is: the same press as always, never a silent one.
        Input::Menu(MenuItem::Lock) => Action::Show { pairing: false },
        Input::Menu(MenuItem::Quit) => Action::Quit,
    }
}

/// What a close request (the window's X, Alt+F4) does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnClose {
    /// Cancel the close and hide the window in the tray.
    Hide,
    /// Let it close: the program ends.
    Exit,
}

/// `tray`: the icon exists. `quitting`: the owner chose "Quit" in its menu.
pub fn on_close(tray: bool, quitting: bool) -> OnClose {
    if tray && !quitting {
        OnClose::Hide
    } else {
        OnClose::Exit
    }
}

// ---------------------------------------------------------------------------------------------
// The icon's pixels
// ---------------------------------------------------------------------------------------------

/// The ■ of a lock: the Mono Dusk accent (white), with a dark edge for light taskbars.
const LOCK_FILL: [u8; 4] = [0xED, 0xED, 0xED, 0xFF];
/// The ▲ of a request: the dark theme's warning colour.
const ATTENTION_FILL: [u8; 4] = [0xFF, 0xB8, 0x6B, 0xFF];
const EDGE: [u8; 4] = [0x0B, 0x0B, 0x0C, 0xFF];

/// The icon for a state, from the square RGBA picture `base` of `size` px.
pub fn paint(base: &[u8], size: u32, state: TrayState) -> Vec<u8> {
    let mut px = base.to_vec();
    if state.look == Look::Stopped {
        for p in px.as_chunks_mut::<4>().0 {
            let grey =
                ((u32::from(p[0]) * 30 + u32::from(p[1]) * 59 + u32::from(p[2]) * 11) / 100) as u8;
            p[0] = grey;
            p[1] = grey;
            p[2] = grey;
            p[3] = (u32::from(p[3]) * 3 / 5) as u8;
        }
    }
    // About 7/16 of the side (14 px of 32). Too small a picture gets no corner marks.
    let badge = size * 7 / 16;
    if badge < 5 {
        return px;
    }
    if state.look == Look::Locked {
        let at = size - badge;
        fill(&mut px, size, at, at, badge, EDGE);
        fill(&mut px, size, at + 1, at + 1, badge - 2, LOCK_FILL);
    }
    if state.attention {
        triangle(&mut px, size, size - badge, 0, badge, EDGE);
        triangle(
            &mut px,
            size,
            size - badge + 1,
            1,
            badge - 2,
            ATTENTION_FILL,
        );
    }
    px
}

fn put(px: &mut [u8], size: u32, x: u32, y: u32, rgba: [u8; 4]) {
    if x < size && y < size {
        let i = ((y * size + x) * 4) as usize;
        px[i..i + 4].copy_from_slice(&rgba);
    }
}

/// A `side` px square with its top left at (`x`, `y`).
fn fill(px: &mut [u8], size: u32, x: u32, y: u32, side: u32, rgba: [u8; 4]) {
    for dy in 0..side {
        for dx in 0..side {
            put(px, size, x + dx, y + dy, rgba);
        }
    }
}

/// A triangle pointing up in the `side` px square with its top left at (`x`, `y`).
fn triangle(px: &mut [u8], size: u32, x: u32, y: u32, side: u32, rgba: [u8; 4]) {
    for dy in 0..side {
        // From the middle at the top to the full width at the bottom.
        let half = dy.div_ceil(2);
        let mid = side / 2;
        for dx in mid.saturating_sub(half)..=(mid + half).min(side - 1) {
            put(px, size, x + dx, y + dy, rgba);
        }
    }
}

#[cfg(test)]
mod tests;
