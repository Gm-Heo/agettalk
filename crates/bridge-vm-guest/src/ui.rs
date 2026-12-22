//! The UI Automation operations (`win.list`, `win.act`, `ui.tree`, `ui.act`, `page.read`): the
//! dispatcher hands every such request (already checked) to an [`Automation`] and nothing else.
//!
//! - [`Live`]: the real one. `win.*` runs on the serving thread with calls that never wait on a
//!   window; `ui.*` and `page.read` run on a UI Automation worker ([`offload`],
//!   `crate::win::uia`) that the serving thread waits for at most [`UIA_WAIT`].
//! - [`model`]: the plain parts (roles, states, references, limits).
//! - [`NotYet`]: answers `unsupported` (the dispatcher's tests).

pub mod model;
pub mod offload;

use std::sync::Arc;
use std::time::Duration;

use bridge_vm::guest_proto::{GuestErrorCode, GuestRequest, GuestResponse};

use crate::sys::Fault;
use crate::win::{toplevel, uia};

/// Answers the UI Automation operations.
pub trait Automation {
    /// `req` is one for which [`is_ui`] holds.
    fn handle(&mut self, req: &GuestRequest) -> GuestResponse;
}

/// The operations of this seam.
pub fn is_ui(req: &GuestRequest) -> bool {
    matches!(
        req,
        GuestRequest::WinList {}
            | GuestRequest::WinAct { .. }
            | GuestRequest::UiTree { .. }
            | GuestRequest::UiAct { .. }
            | GuestRequest::PageRead { .. }
            | GuestRequest::CredFill { .. }
    )
}

/// Answers every UI Automation operation `unsupported`.
pub struct NotYet;

pub const NOT_YET: &str = "win.*, ui.* and page.read are not supported yet by this guest program version; use the screenshot, click and type tools";

impl Automation for NotYet {
    fn handle(&mut self, _req: &GuestRequest) -> GuestResponse {
        Fault::new(GuestErrorCode::Unsupported, NOT_YET).into_response()
    }
}

/// The longest the serving thread waits for the UI Automation worker (the host gives up after
/// 8 s; the answer still has to be written).
pub const UIA_WAIT: Duration = Duration::from_millis(6500);
/// UI Automation workers alive at most (the current one and those left behind on a window that
/// does not answer).
pub const MAX_UIA_WORKERS: usize = 4;

/// The real UI Automation.
pub struct Live {
    worker: offload::Offload,
}

impl Live {
    pub fn new() -> Self {
        Live {
            worker: offload::Offload::new(Arc::new(uia::start), UIA_WAIT, MAX_UIA_WORKERS),
        }
    }
}

impl Default for Live {
    fn default() -> Self {
        Self::new()
    }
}

impl Automation for Live {
    fn handle(&mut self, req: &GuestRequest) -> GuestResponse {
        let r = match req {
            GuestRequest::WinList {} => Ok(GuestResponse::Windows {
                windows: toplevel::list(),
            }),
            GuestRequest::WinAct { window, action } => {
                toplevel::act(*window, *action).map(|()| GuestResponse::Done {})
            }
            GuestRequest::UiTree { window, .. } | GuestRequest::UiAct { window, .. } => {
                toplevel::existing(*window).map(|_| self.worker.run(req.clone()))
            }
            GuestRequest::PageRead { window, mode } => {
                let window = match window {
                    Some(w) => toplevel::existing(*w).map(|_| *w),
                    None => toplevel::foreground(),
                };
                window.map(|w| {
                    self.worker.run(GuestRequest::PageRead {
                        window: Some(w),
                        mode: *mode,
                    })
                })
            }
            // Checked and typed on the worker, in one go (`uia::Uia::fill`).
            GuestRequest::CredFill { .. } => Ok(self.worker.run(req.clone())),
            _ => Err(Fault::failed("internal: not a UI Automation request")),
        };
        r.unwrap_or_else(Fault::into_response)
    }
}

#[cfg(test)]
mod tests;
