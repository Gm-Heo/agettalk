//! The "데스크톱 VM" screen's state and its background work (docs/design/agent-desktop-vm.md,
//! slice 1). The GUI talks to the VM helper service directly over its pipe; the Bridge (daemon)
//! is not involved in this slice. Every call runs on its own short-lived thread, one at a time,
//! so the window never waits for PowerShell, Hyper-V or an administrator prompt.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bridge_vm::host::{ElevatedOutcome, HostCheck};
use bridge_vm::proto::{InstallRequest, Refusal, Request, Response, Status};
use bridge_vm::secret::Secret;
use eframe::egui;
use zeroize::Zeroize;

/// What the screen needs from the system. Real on Windows; absent in tests and elsewhere.
pub trait Backend: Send + Sync + 'static {
    fn check(&self) -> Result<HostCheck, String>;
    fn call(&self, req: &Request) -> Result<Response, String>;
    fn enable_hyper_v(&self) -> ElevatedOutcome;
    fn install_helper(&self) -> ElevatedOutcome;
    fn remove_helper(&self) -> ElevatedOutcome;
    fn delete_vm(&self) -> ElevatedOutcome;
    fn open_window(&self, vm_id: &str, as_admin: bool) -> Result<(), String>;
}

/// The SHA-256 of the helper program built together with this GUI, set by
/// `installers/windows/build.ps1` (`AGETTALK_VM_HELPER_SHA256`). Without it (a plain
/// `cargo build`) the helper can't be installed from this GUI.
pub const HELPER_SHA256: Option<&str> = option_env!("AGETTALK_VM_HELPER_SHA256");

#[cfg(windows)]
#[cfg_attr(
    test,
    allow(dead_code, reason = "the tests draw the screen without a backend")
)]
pub struct System;

#[cfg(windows)]
impl Backend for System {
    fn check(&self) -> Result<HostCheck, String> {
        bridge_vm::host::check()
    }
    fn call(&self, req: &Request) -> Result<Response, String> {
        bridge_vm::host::call(req).map_err(|e| e.to_string())
    }
    fn enable_hyper_v(&self) -> ElevatedOutcome {
        bridge_vm::host::enable_hyper_v()
    }
    fn install_helper(&self) -> ElevatedOutcome {
        bridge_vm::host::install_helper(HELPER_SHA256)
    }
    fn remove_helper(&self) -> ElevatedOutcome {
        bridge_vm::host::remove_helper()
    }
    fn delete_vm(&self) -> ElevatedOutcome {
        bridge_vm::host::delete_vm()
    }
    fn open_window(&self, vm_id: &str, as_admin: bool) -> Result<(), String> {
        bridge_vm::host::open_window(vm_id, as_admin)
    }
}

/// The owner's choices. The password fields and the key are wiped when dropped or sent.
#[derive(Default)]
pub struct Form {
    pub drive: Option<char>,
    pub iso_path: String,
    pub edition: Option<u32>,
    pub account: String,
    pub password: String,
    pub password2: String,
    pub product_key: String,
    pub show_password: bool,
    pub ram_gb: u32,
    pub disk_gb: u32,
    pub confirm_delete: bool,
    pub confirm_remove: bool,
}

impl Form {
    pub fn wipe_secrets(&mut self) {
        self.password.zeroize();
        self.password2.zeroize();
        self.product_key.zeroize();
        self.show_password = false;
    }
}

impl Drop for Form {
    fn drop(&mut self) {
        self.wipe_secrets();
    }
}

/// What the background threads report.
#[derive(Default)]
pub struct Shared {
    pub check: Option<Result<HostCheck, String>>,
    pub status: Option<Result<Status, String>>,
    /// The action that runs now (its Korean name).
    pub running: Option<&'static str>,
    /// The last action's result: (ok, text).
    pub message: Option<(bool, String)>,
    pub refreshing: bool,
    /// An action just ended: read the PC's state again at once (a read that began during the
    /// action may show the old state).
    pub reread: bool,
}

pub struct VmPanel {
    backend: Option<Arc<dyn Backend>>,
    pub shared: Arc<Mutex<Shared>>,
    pub form: Form,
    last_check: Option<Instant>,
    last_status: Option<Instant>,
}

impl Default for VmPanel {
    fn default() -> Self {
        #[cfg(all(windows, not(test)))]
        let backend: Option<Arc<dyn Backend>> = Some(Arc::new(System));
        #[cfg(any(not(windows), test))]
        let backend: Option<Arc<dyn Backend>> = None;
        VmPanel::with_backend(backend)
    }
}

/// How often the PC's state (a PowerShell run) and the helper's status are read: while an action
/// or a helper job runs, at rest, and at rest with the window in the background.
const BUSY: (Duration, Duration) = (Duration::from_secs(30), Duration::from_secs(4));
const RESTING: (Duration, Duration) = (Duration::from_secs(180), Duration::from_secs(20));
const BACKGROUND: (Duration, Duration) = (Duration::from_secs(600), Duration::from_secs(60));

/// (check every, status every).
fn intervals(busy: bool, focused: bool) -> (Duration, Duration) {
    match (busy, focused) {
        (true, _) => BUSY,
        (false, true) => RESTING,
        (false, false) => BACKGROUND,
    }
}

/// A helper refusal in Korean.
pub fn refusal_text(r: &Refusal) -> String {
    match r {
        Refusal::Busy => "도우미가 다른 작업 중입니다".into(),
        Refusal::WrongStage => "지금 단계에서는 할 수 없습니다".into(),
        Refusal::BadArgument(name) => format!("값이 올바르지 않습니다 ({name})"),
        Refusal::NotAllowed => "도우미를 설치한 계정이 아닙니다".into(),
        Refusal::BadRequest => "요청을 읽지 못했습니다".into(),
        Refusal::Failed(why) => format!("실패: {why}"),
        Refusal::VmOff => "VM이 꺼져 있습니다".into(),
    }
}

pub fn outcome_text(o: &ElevatedOutcome) -> (bool, String) {
    match o {
        ElevatedOutcome::Done => (true, "완료했습니다".into()),
        ElevatedOutcome::RestartNeeded => (
            true,
            "Hyper-V를 켰습니다. PC를 다시 시작한 뒤에 쓸 수 있습니다".into(),
        ),
        ElevatedOutcome::Cancelled => (false, "관리자 확인 창에서 취소했습니다".into()),
        ElevatedOutcome::Failed(why) => (false, format!("실패: {why}")),
    }
}

impl VmPanel {
    pub fn with_backend(backend: Option<Arc<dyn Backend>>) -> Self {
        VmPanel {
            backend,
            shared: Arc::new(Mutex::new(Shared::default())),
            form: {
                let mut f = Form::default();
                f.ram_gb = bridge_vm::check::RAM_DEFAULT_MB / 1024;
                f.disk_gb = bridge_vm::check::DISK_DEFAULT_GB;
                f.account = "agent".into();
                f
            },
            last_check: None,
            last_status: None,
        }
    }

    pub fn available(&self) -> bool {
        self.backend.is_some()
    }

    pub fn lock(&self) -> std::sync::MutexGuard<'_, Shared> {
        self.shared.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Reads the PC's state and the helper's stage now and then while the screen is shown.
    pub fn poll(&mut self, ctx: &egui::Context, now: Instant) {
        let Some(backend) = self.backend.clone() else {
            return;
        };
        let due = |at: Option<Instant>, every| at.is_none_or(|t| now.duration_since(t) >= every);
        let reread = {
            let mut s = self.lock();
            if s.refreshing {
                false
            } else {
                std::mem::take(&mut s.reread)
            }
        };
        if reread {
            self.refresh_soon();
        }
        let focused = ctx.input(|i| {
            let v = i.viewport();
            v.focused != Some(false) && v.minimized != Some(true)
        });
        let (helper_running, busy) = {
            let s = self.lock();
            (
                matches!(&s.check, Some(Ok(c)) if c.helper_running()),
                s.running.is_some()
                    || matches!(&s.status, Some(Ok(st)) if st.busy || st.stage.working()),
            )
        };
        let (check_every, status_every) = intervals(busy, focused);
        let want_check = due(self.last_check, check_every);
        let want_status = helper_running && due(self.last_status, status_every);
        {
            let mut s = self.lock();
            if s.refreshing || !(want_check || want_status) {
                return;
            }
            s.refreshing = true;
        }
        if want_check {
            self.last_check = Some(now);
        }
        if want_status || want_check {
            self.last_status = Some(now);
        }
        let shared = self.shared.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let check = if want_check {
                Some(backend.check())
            } else {
                None
            };
            let running = match &check {
                Some(Ok(c)) => c.helper_running(),
                Some(Err(_)) => false,
                None => true,
            };
            let status = running.then(|| match backend.call(&Request::Status {}) {
                Ok(Response::Status(s)) => Ok(*s),
                Ok(Response::Refused { reason }) => Err(refusal_text(&reason)),
                Ok(_) => Err("도우미의 응답을 읽지 못했습니다".into()),
                Err(e) => Err(e),
            });
            let mut s = shared.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(c) = check {
                s.check = Some(c);
            }
            if !running {
                s.status = None;
            } else if let Some(st) = status {
                s.status = Some(st);
            }
            s.refreshing = false;
            drop(s);
            ctx.request_repaint();
        });
    }

    /// Reads everything again at the next frame.
    pub fn refresh_soon(&mut self) {
        self.last_check = None;
        self.last_status = None;
    }

    /// Runs one action on its own thread, unless another one runs.
    fn spawn(
        &mut self,
        ctx: &egui::Context,
        what: &'static str,
        work: impl FnOnce(&dyn Backend) -> (bool, String) + Send + 'static,
    ) {
        let Some(backend) = self.backend.clone() else {
            return;
        };
        {
            let mut s = self.lock();
            if s.running.is_some() {
                return;
            }
            s.running = Some(what);
            s.message = None;
        }
        self.refresh_soon();
        let shared = self.shared.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = work(backend.as_ref());
            let mut s = shared.lock().unwrap_or_else(|p| p.into_inner());
            s.running = None;
            s.reread = true;
            s.message = Some(result);
            drop(s);
            ctx.request_repaint();
        });
        self.last_check = None;
        self.last_status = None;
    }

    fn request(&mut self, ctx: &egui::Context, what: &'static str, req: Request) {
        self.spawn(ctx, what, move |b| match b.call(&req) {
            Ok(Response::Accepted) => (true, "시작했습니다".into()),
            Ok(Response::Done) => (true, "완료했습니다".into()),
            Ok(Response::Refused { reason }) => (false, refusal_text(&reason)),
            Ok(Response::Status(_) | Response::Screen(_)) => (true, String::new()),
            Err(e) => (false, e),
        });
    }

    pub fn enable_hyper_v(&mut self, ctx: &egui::Context) {
        self.spawn(ctx, "Hyper-V 켜기", |b| outcome_text(&b.enable_hyper_v()));
    }
    pub fn install_helper(&mut self, ctx: &egui::Context) {
        self.spawn(ctx, "도우미 설치", |b| {
            outcome_text(&b.install_helper())
        });
    }
    pub fn remove_helper(&mut self, ctx: &egui::Context) {
        self.form.confirm_remove = false;
        self.spawn(ctx, "도우미 제거", |b| {
            outcome_text(&b.remove_helper())
        });
    }
    pub fn delete_vm(&mut self, ctx: &egui::Context) {
        self.form.confirm_delete = false;
        self.spawn(ctx, "VM 삭제", |b| outcome_text(&b.delete_vm()));
    }
    pub fn open_window(&mut self, ctx: &egui::Context, vm_id: String, as_admin: bool) {
        self.spawn(ctx, "VM 창 열기", move |b| {
            match b.open_window(&vm_id, as_admin) {
                Ok(()) => (true, "VM 창을 열었습니다".into()),
                Err(e) => (false, format!("VM 창을 열지 못했습니다: {e}")),
            }
        });
    }
    pub fn import_iso(&mut self, ctx: &egui::Context) {
        let Some(drive) = self.form.drive else {
            return;
        };
        let req = Request::ImportIso {
            drive: drive.to_string(),
            iso_path: self.form.iso_path.trim().trim_matches('"').to_owned(),
        };
        self.request(ctx, "ISO 가져오기", req);
    }
    pub fn start(&mut self, ctx: &egui::Context) {
        self.request(ctx, "VM 켜기", Request::Start {});
    }
    pub fn stop(&mut self, ctx: &egui::Context) {
        self.request(ctx, "VM 끄기", Request::Stop {});
    }
    pub fn retry(&mut self, ctx: &egui::Context) {
        self.request(ctx, "다시 시도", Request::Retry {});
    }
    pub fn confirm_installed(&mut self, ctx: &egui::Context) {
        self.request(ctx, "설치 완료로 표시", Request::ConfirmInstalled {});
    }

    /// Sends the install with the form's values; the secrets are wiped from the form at once.
    /// `iso_sha256`: the hash of the imported ISO as shown on the form; the helper refuses the
    /// install if its copy is another one.
    pub fn install(&mut self, ctx: &egui::Context, edition_index: u32, iso_sha256: String) {
        let key = zeroize::Zeroizing::new(self.form.product_key.trim().to_owned());
        let req = InstallRequest {
            edition_index,
            ram_mb: self.form.ram_gb * 1024,
            disk_gb: self.form.disk_gb,
            account: self.form.account.trim().to_owned(),
            password: Secret::new(std::mem::take(&mut self.form.password)),
            product_key: (!key.is_empty()).then(|| Secret::new(key.to_string())),
            iso_sha256,
        };
        self.form.wipe_secrets();
        self.request(ctx, "Windows 설치 시작", Request::Install(req));
    }
}

#[cfg(test)]
mod tests {
    use super::{BACKGROUND, BUSY, RESTING, intervals};

    #[test]
    fn reads_are_frequent_only_while_something_runs() {
        assert_eq!(intervals(true, true), BUSY);
        assert_eq!(intervals(true, false), BUSY);
        assert_eq!(intervals(false, true), RESTING);
        assert_eq!(intervals(false, false), BACKGROUND);
    }
}
