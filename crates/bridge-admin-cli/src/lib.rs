//! `agettalk-admin`: the PC admin CLI (design `docs/design/admin-ipc-and-gui.md`, A30.6).
//!
//! A thin wrapper over bridge-admin's typed client. The logic that can be tested without a
//! daemon is here: parsing ([`args`]), exit codes ([`codes`]), the console and its
//! confirmations ([`console`]), and every result as text and code ([`render`]). [`run`] has the
//! commands. `main.rs` only calls [`main_with`] and ends the process with its code.

pub mod activity_run;
pub mod ai_run;
pub mod args;
pub mod backup_run;
pub mod browser_site_run;
pub mod codes;
pub mod config_args;
pub mod config_run;
pub mod console;
pub mod mcp_run;
pub mod note;
pub mod render;
pub mod run;
pub mod settings_run;
#[cfg(target_os = "linux")]
pub mod unlock_keys;

use std::io::Write;
use std::path::PathBuf;

use bridge_admin::process_token::check_current_process;
use bridge_admin::proto::StateLog;
use bridge_admin::transport::{AdminTarget, TargetError};

use crate::args::Cmd;
use crate::codes::Code;
use crate::console::{Console, StdConsole};

/// The daemon's own default (`bridge_admin::paths`, which the daemon uses too).
fn default_data_dir() -> Option<PathBuf> {
    bridge_admin::paths::default_data_dir()
}

fn help(console: &mut dyn Console) {
    console.print(args::USAGE);
    #[cfg(target_os = "linux")]
    console.print(args::UNLOCK_USAGE);
    console.print("");
    console.print(config_args::USAGE);
    console.print("");
    console.print(ai_run::USAGE);
    console.print("");
    console.print(mcp_run::USAGE);
    console.print("");
    for line in codes::TABLE {
        console.print(line);
    }
}

/// The whole program, up to the exit code. Every output has been written when it returns.
pub fn main_with(argv: &[String]) -> i32 {
    let mut console = StdConsole;
    let code = program(argv, &mut console);
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    code.as_i32()
}

fn program(argv: &[String], console: &mut dyn Console) -> Code {
    let args = match args::parse(argv) {
        Ok(args) => args,
        Err(why) => {
            let _ = writeln!(std::io::stderr(), "{why}\n\n{}", args::USAGE);
            return Code::Usage;
        }
    };
    if args.cmd == Cmd::Help {
        help(console);
        return Code::Done;
    }
    let process = match check_current_process() {
        Ok(process) => process,
        Err(e) => {
            console.print(&format!(
                "이 프로세스로는 관리 채널을 쓸 수 없습니다(관리자 권한 등): {e}. 아무것도 보내지 않았습니다."
            ));
            return Code::Usage;
        }
    };
    let Some(dir) = args.data_dir.clone().or_else(default_data_dir) else {
        console.print("데이터 폴더를 알 수 없습니다. --data-dir로 절대 경로를 지정하세요.");
        return Code::Usage;
    };
    #[cfg(target_os = "linux")]
    if args.cmd == Cmd::UnlockKeys {
        return unlock_keys::run(&dir, &process, console);
    }
    // A Bridge that waits for its key file's passphrase has no admin channel yet (S7-S8); the
    // admin channel is still tried, in case something answers there.
    #[cfg(target_os = "linux")]
    let waiting: Option<&[&str]> = (args.cmd == Cmd::Status
        && bridge_admin::unlock::is_waiting_now(&dir, &process))
    .then_some(&unlock_keys::WAITING_STATUS[..]);
    #[cfg(not(target_os = "linux"))]
    let waiting: Option<&[&str]> = None;
    let target = match (AdminTarget::for_existing_dir(&dir, &process), waiting) {
        (Ok(target), _) => target,
        (Err(_), Some(lines)) => {
            for line in lines {
                console.print(line);
            }
            return Code::Unconfirmed;
        }
        (Err(e), None) => {
            let why = match e {
                TargetError::Directory(_) => {
                    "데이터 폴더를 열 수 없습니다(Bridge가 이 폴더로 실행된 적이 없을 수 있음)"
                }
                TargetError::DirectoryId(_) | TargetError::Hash(_) => {
                    "관리 채널 이름을 만들 수 없습니다"
                }
                TargetError::Unsupported => "이 운영체제에서는 지원하지 않습니다",
                // Linux and macOS only.
                TargetError::RuntimeDir(_) => {
                    "관리 채널 폴더를 쓸 수 없습니다(Linux는 XDG_RUNTIME_DIR이 설정되어 있고 이 계정 전용이어야 함)"
                }
                TargetError::PathTooLong => "관리 채널 경로가 너무 깁니다",
            };
            console.print(&format!(
                "Bridge에 연결할 수 없습니다: {why}. 아무것도 보내지 않았습니다."
            ));
            return Code::Unconfirmed;
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            console.print("실행 환경을 준비하지 못했습니다. 아무것도 보내지 않았습니다.");
            return Code::NotRun;
        }
    };
    // One log for every session of this process.
    let log = StateLog::new();
    let mut ctx = run::Ctx {
        target: &target,
        log: &log,
        console,
    };
    match waiting {
        Some(lines) => runtime.block_on(run::status_waiting(&mut ctx, lines)),
        None => runtime.block_on(run::run(&args.cmd, &mut ctx)),
    }
}

#[cfg(test)]
mod tests;
