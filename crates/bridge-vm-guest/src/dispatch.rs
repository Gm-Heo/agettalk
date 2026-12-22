//! One request → one answer (and, for `stage.apply`, a restart after the answer is sent).

use bridge_vm::guest_proto::{self, GuestErrorCode, GuestRequest, GuestResponse, Hello};

use crate::exec::Jobs;
use crate::fsops;
use crate::stage::Stage;
use crate::sys::{Fault, System};
use crate::ui::{self, Automation};
use crate::win;

/// What the program does once the answer is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Then {
    /// The program was replaced (`stage.apply`): start the new one and end.
    Restart,
}

/// An answer and what follows it.
#[derive(Debug)]
pub struct Outcome {
    pub answer: GuestResponse,
    pub then: Option<Then>,
}

impl Outcome {
    pub fn answer(answer: GuestResponse) -> Self {
        Outcome { answer, then: None }
    }
}

/// The program's state across connections.
pub struct Guest {
    sys: Box<dyn System>,
    ui: Box<dyn Automation>,
    jobs: Jobs,
    stage: Stage,
    exe_sha256: Option<String>,
}

fn jobs_running() -> Fault {
    Fault::new(
        GuestErrorCode::Busy,
        "jobs still run; the update waits until they have ended",
    )
}

fn answer(r: Result<GuestResponse, Fault>) -> GuestResponse {
    r.unwrap_or_else(Fault::into_response)
}

impl Guest {
    pub fn new(sys: Box<dyn System>, ui: Box<dyn Automation>, stage: Stage) -> Self {
        Guest {
            sys,
            ui,
            jobs: Jobs::new(),
            stage,
            exe_sha256: None,
        }
    }

    /// The jobs (tests look inside).
    pub fn jobs(&mut self) -> &mut Jobs {
        &mut self.jobs
    }

    /// The new version (after [`Then::Restart`]) could not be started: put the previous program
    /// back and keep serving with it. `hello` then reports the program on disk again.
    pub fn restart_failed(&mut self) -> Result<(), Fault> {
        self.exe_sha256 = None;
        self.stage.roll_back()
    }

    fn hello(&mut self) -> Result<GuestResponse, Fault> {
        let sha = match &self.exe_sha256 {
            Some(s) => s.clone(),
            None => {
                let s = self.stage.exe_sha256()?;
                self.exe_sha256 = Some(s.clone());
                s
            }
        };
        Ok(GuestResponse::Hello(Hello {
            version: guest_proto::VERSION,
            exe_sha256: sha,
            elevated: self.sys.elevated(),
            secure_desktop: self.sys.secure_desktop(),
        }))
    }

    /// Answers a checked request.
    pub fn dispatch(&mut self, req: GuestRequest) -> Outcome {
        // A saved login is typed only by UI Automation's worker, right after its checks; not
        // while the secure desktop shows (typing would go nowhere, or into a prompt).
        if matches!(req, GuestRequest::CredFill { .. }) && self.sys.secure_desktop() {
            return Outcome::answer(
                Fault::new(
                    GuestErrorCode::SecureDesktop,
                    "the secure desktop (a UAC prompt or the lock screen) is showing; nothing was typed",
                )
                .into_response(),
            );
        }
        if ui::is_ui(&req) {
            return Outcome::answer(self.ui.handle(&req));
        }
        let r = match req {
            GuestRequest::Hello {} => self.hello(),
            GuestRequest::Type { text } => {
                if self.sys.secure_desktop() {
                    Err(Fault::new(
                        GuestErrorCode::SecureDesktop,
                        "the secure desktop (a UAC prompt or the lock screen) is showing; use the VM keyboard",
                    ))
                } else {
                    self.sys
                        .type_text(&text)
                        .map(|chars| GuestResponse::Typed { chars })
                }
            }
            GuestRequest::ExecStart {
                command,
                shell,
                args,
                cwd,
                wait_ms,
            } => self
                .jobs
                .start(&command, shell, &args, cwd.as_deref(), wait_ms)
                .map(GuestResponse::Exec),
            GuestRequest::ExecRead { job_id, since } => {
                self.jobs.read(job_id, since).map(GuestResponse::Exec)
            }
            GuestRequest::ExecKill { job_id } => self.jobs.kill(job_id).map(GuestResponse::Exec),
            GuestRequest::ExecKillAll {} => {
                self.jobs.kill_all();
                Ok(GuestResponse::Done {})
            }
            GuestRequest::Open { target } => {
                self.sys.open(&target).map(|()| GuestResponse::Done {})
            }
            GuestRequest::ProcList {} => {
                win::procs::list().map(|procs| GuestResponse::Procs { procs })
            }
            GuestRequest::ProcKill { pid } => {
                win::procs::kill(pid).map(|()| GuestResponse::Done {})
            }
            GuestRequest::FsRead {
                path,
                offset,
                limit,
            } => fsops::read(&path, offset, limit).map(GuestResponse::File),
            GuestRequest::FsWrite {
                path,
                content,
                append,
            } => fsops::write(&path, &content, append).map(|size| GuestResponse::Wrote { size }),
            GuestRequest::FsEdit {
                path,
                old,
                new,
                replace_all,
            } => fsops::edit(&path, &old, &new, replace_all)
                .map(|replacements| GuestResponse::Edited { replacements }),
            GuestRequest::FsList { path, pattern } => fsops::list(&path, pattern.as_deref())
                .map(|(entries, truncated)| GuestResponse::Listing { entries, truncated }),
            GuestRequest::FsOp { kind, path, to } => {
                fsops::op(kind, &path, to.as_deref()).map(|()| GuestResponse::Done {})
            }
            GuestRequest::XferPut { path, offset, data } => {
                fsops::put(&path, offset, &data).map(|size| GuestResponse::Wrote { size })
            }
            GuestRequest::XferGet {
                path,
                offset,
                limit,
            } => fsops::get(&path, offset, limit).map(GuestResponse::Chunk),
            // An update restarts the program, which ends every job (kill-on-close): not while
            // one runs. Checked when staging starts (no transfer for nothing) and at the swap.
            GuestRequest::StageWrite { offset: 0, .. } if self.jobs.any_running() => {
                Err(jobs_running())
            }
            GuestRequest::StageWrite { offset, data } => self
                .stage
                .write(offset, &data)
                .map(|size| GuestResponse::Wrote { size }),
            GuestRequest::StageApply { .. } if self.jobs.any_running() => Err(jobs_running()),
            GuestRequest::StageApply { sha256 } => {
                return match self.stage.apply(&sha256) {
                    Ok(()) => {
                        self.exe_sha256 = Some(sha256);
                        Outcome {
                            answer: GuestResponse::Done {},
                            then: Some(Then::Restart),
                        }
                    }
                    Err(f) => Outcome::answer(f.into_response()),
                };
            }
            GuestRequest::WinList {}
            | GuestRequest::WinAct { .. }
            | GuestRequest::UiTree { .. }
            | GuestRequest::UiAct { .. }
            | GuestRequest::PageRead { .. }
            | GuestRequest::CredFill { .. } => Err(Fault::failed("internal: not routed")),
        };
        Outcome::answer(answer(r))
    }
}
