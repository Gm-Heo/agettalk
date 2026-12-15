//! View-model of the PC admin GUI (`agettalk-desktop`). Design: `docs/design/admin-gui.md`,
//! slice G1.
//!
//! Every display decision is here, so that the egui app only draws what this crate gives it.
//! It has no egui and no I/O, and it **never reads the clock**: every function that depends on
//! time takes an [`Instant`](std::time::Instant).
//!
//! # Rules that this crate keeps (design section 1)
//! - The emergency lock is enabled in every connection state, also with a dialog open
//!   ([`actions::lock_button`]).
//! - "Not confirmed" is never shown as "not done": no text says "차단 안 됨" or "실패" for a
//!   result that isn't confirmed ([`text`]).
//! - **Nothing here issues a change by itself.** The view-model only returns [`Intent`]s, and
//!   only methods that stand for an owner's click return a change. Timers, warnings,
//!   reconnects and new daemon runs only ever return reads ([`app::AppVm::tick`]).
//! - Unknown values (exit blockers, modes, lifecycles, operations) are shown as "다른 이유" or
//!   "알 수 없음", never left out. A missing state is "알 수 없음", never safe or healthy.
//!
//! # Modules
//! - [`freshness`]: how old the last state is (2 s delayed, 5 s unconfirmed).
//! - [`actions`]: connection states, what each allows, and the lock button.
//! - [`status`]: [`status::status_vm`], the home screen and the global bar.
//! - [`health`]: warnings, and the admin channel report from the daemon (`adminChannel`).
//! - [`exit`]: daemon and `recover` exit codes.
//! - [`pairing`]: the approval gate, bound to the six shown values.
//! - [`force`]: [`force::ForceScreenRecorder`] and the forced shutdown dialog.
//! - [`abandon`]: [`abandon::AbandonScreenRecorder`] and the "확인 후 종료" dialog.
//! - [`dialog`]: unlock and revoke dialogs, and when they close.
//! - [`config`]: the SSH/DB configuration screens: their lists, and the one dialog of each
//!   change with the CLI's typed confirmations.
//! - [`profile_form`]: the profile form, checked with `bridge-rooms`' own rules.
//! - [`exec_profile`]: the AI CLI profile form, checked with `bridge-rooms`' own rules.
//! - [`ai_group`]: the AI talk group screens (root folder, agents, participants): forms and rules.
//! - [`mcp`]: the MCP connection screen (feature switches, port, verified CLI versions, each
//!   agent's CLI config): rules, the one-time token window and the model list step.
//! - [`schedule`]: the "AI 예약" screen's rules and dialogs (its admin commands are not wired yet).
//! - [`convert`]: the one thin conversion from bridge-admin's results into this crate's enums.
//! - [`app`]: [`app::AppVm`], which ties them together.
//! - [`look`]: the dim headline's bright words and the section labels (Mono Dusk).
//! - [`grain`]: the stippled backdrop's dots and how they react to the mouse.
//! - [`text`]: every Korean text, with exhaustive matches.

pub mod abandon;
pub mod actions;
pub mod ai_group;
pub mod app;
pub mod browser_site;
pub mod config;
pub mod convert;
pub mod dialog;
pub mod exec_profile;
pub mod exit;
pub mod force;
pub mod freshness;
pub mod grain;
pub mod health;
pub mod intent;
pub mod look;
pub mod mcp;
pub mod pairing;
pub mod profile_form;
pub mod schedule;
pub mod status;
pub mod text;

pub use intent::{ChangeIntent, Intent, ReadIntent};

#[cfg(test)]
mod tests;
