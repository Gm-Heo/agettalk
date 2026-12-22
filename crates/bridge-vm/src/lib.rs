//! The agent desktop VM (docs/design/agent-desktop-vm.md), slice 1: a Hyper-V Windows 11 VM that
//! the PC admin GUI makes, installs unattended from the owner's own ISO, starts, stops and opens.
//!
//! - [`proto`]: the helper's pipe protocol (closed command set).
//! - [`check`]: every argument's check.
//! - [`job`]: the helper's stages and jobs, without system calls (tested with a fake).
//! - [`unattend`], [`iso9660`]: the answer media, written in Rust.
//! - [`scripts`], [`ps`]: the fixed PowerShell scripts and how they are run.
//! - [`host`]: the GUI side (no rights) and the administrator-prompt actions.
//! - [`desktop`]: the VM's screen and input for the agents (protocol 2), served by the helper.
//! - [`guest_proto`]: the guest program's protocol (inside the VM); [`guest_relay`]: the helper
//!   passes a guest request on over a Hyper-V socket (`hvsock`, Windows) (protocol 3).
//! - [`guest_tools`]: getting the guest program into the VM (answer media, tools disc, update)
//!   (protocol 4).
//! - `helper` (Windows): the LocalSystem service and its pipe server.

pub mod check;
pub mod desktop;
pub mod guest_proto;
pub mod guest_relay;
pub mod guest_tools;
pub mod host;
pub mod iso9660;
pub mod job;
pub mod proto;
pub mod ps;
pub mod scripts;
pub mod secret;
pub mod unattend;

#[cfg(windows)]
pub mod helper;
#[cfg(windows)]
pub mod hvsock;
#[cfg(windows)]
pub mod win;
