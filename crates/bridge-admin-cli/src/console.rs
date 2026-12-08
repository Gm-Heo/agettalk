//! The console, and every typed confirmation.
//!
//! A confirmation only counts if it was typed at an interactive console: stdin **and** stdout
//! must be terminals, so that the owner sees what they confirm and a pipe, a file or a script
//! can't answer. There is no `--yes`, no environment variable and no other way. `lock` needs no
//! confirmation and works from anywhere.

use std::io::{BufRead, IsTerminal, Write};

use zeroize::Zeroizing;

use crate::codes::Code;

/// Where the CLI writes and reads. A trait so that the tests can check the confirmations.
pub trait Console {
    fn stdin_is_terminal(&self) -> bool;
    fn stdout_is_terminal(&self) -> bool;
    fn print(&mut self, line: &str);
    /// One line as typed, without its line end. `None`: end of input or an error.
    fn read_line(&mut self, prompt: &str) -> Option<Zeroizing<String>>;
    /// One line **without echo** (a passphrase). `None`: no way to hide it, end of input or an
    /// error. The default refuses: a console that can't hide what is typed never reads a secret.
    fn read_secret(&mut self, _prompt: &str) -> Option<Zeroizing<String>> {
        None
    }
}

/// The process's own stdin and stdout.
#[derive(Debug, Default)]
pub struct StdConsole;

impl Console for StdConsole {
    fn stdin_is_terminal(&self) -> bool {
        std::io::stdin().is_terminal()
    }

    fn stdout_is_terminal(&self) -> bool {
        std::io::stdout().is_terminal()
    }

    fn print(&mut self, line: &str) {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{line}");
    }

    fn read_line(&mut self, prompt: &str) -> Option<Zeroizing<String>> {
        {
            let mut out = std::io::stdout().lock();
            let _ = write!(out, "{prompt} ");
            let _ = out.flush();
        }
        let mut line = Zeroizing::new(String::new());
        match std::io::stdin().lock().read_line(&mut line) {
            Ok(0) | Err(_) => None,
            Ok(_) => {
                while line.ends_with(['\n', '\r']) {
                    line.pop();
                }
                Some(line)
            }
        }
    }

    #[cfg(unix)]
    fn read_secret(&mut self, prompt: &str) -> Option<Zeroizing<String>> {
        // The terminal itself (/dev/tty), at most 1024 bytes: the longest backup passphrase.
        let secret = bridge_os::tty::read_secret(&format!("{prompt} "), 1024).ok()?;
        std::str::from_utf8(secret.as_bytes())
            .ok()
            .map(|t| Zeroizing::new(t.to_owned()))
    }

    #[cfg(windows)]
    fn read_secret(&mut self, prompt: &str) -> Option<Zeroizing<String>> {
        bridge_admin::console_secret::read_hidden_line(prompt)
    }
}

pub const NOT_INTERACTIVE: &str = "이 명령은 대화형 콘솔에서만 확인할 수 있습니다. 파이프나 파일로 입력·출력을 연결하면 아무것도 보내지 않고 끝냅니다(코드 2).";
pub const CANCELLED: &str = "입력이 일치하지 않아 취소했습니다. 아무것도 보내지 않았습니다.";

/// Both ends must be a terminal. Every risky command calls this before it connects, and every
/// confirmation calls it again right before it reads.
pub fn require_interactive(c: &dyn Console) -> Result<(), Code> {
    if c.stdin_is_terminal() && c.stdout_is_terminal() {
        Ok(())
    } else {
        Err(Code::Usage)
    }
}

/// Exactly `expected`: no trimming, no case folding, no prefix.
pub fn typed_exactly(typed: &str, expected: &str) -> bool {
    !expected.is_empty() && typed == expected
}

/// One prompt that must be answered with exactly `expected`.
fn ask(c: &mut dyn Console, prompt: &str, expected: &str) -> Result<(), Code> {
    require_interactive(c).inspect_err(|_| c.print(NOT_INTERACTIVE))?;
    match c.read_line(prompt) {
        Some(typed) if typed_exactly(&typed, expected) => Ok(()),
        Some(_) | None => {
            c.print(CANCELLED);
            Err(Code::NotRun)
        }
    }
}

/// Exactly `yes` (S5-1 configuration changes).
pub fn confirm_yes(c: &mut dyn Console, prompt: &str) -> Result<(), Code> {
    ask(c, prompt, "yes")
}

/// Exactly `expected`, for example the whole ID that was shown (S5-1).
pub fn confirm_text(c: &mut dyn Console, prompt: &str, expected: &str) -> Result<(), Code> {
    ask(c, prompt, expected)
}

/// The six-digit code that a phone shows for its approval key (S5-1). Typed here only, never
/// on the command line. Anything but six digits cancels.
pub fn read_code(c: &mut dyn Console) -> Result<Zeroizing<String>, Code> {
    require_interactive(c).inspect_err(|_| c.print(NOT_INTERACTIVE))?;
    match c.read_line("휴대폰에 표시된 6자리 코드를 입력하세요:") {
        Some(code) if code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()) => Ok(code),
        Some(_) | None => {
            c.print(CANCELLED);
            Err(Code::NotRun)
        }
    }
}

/// A backup passphrase, typed without echo: at least 12 characters. Typed here only, never on
/// the command line or in the environment; wiped when dropped; never printed.
pub fn read_passphrase(c: &mut dyn Console, prompt: &str) -> Result<Zeroizing<String>, Code> {
    require_interactive(c).inspect_err(|_| c.print(NOT_INTERACTIVE))?;
    match c.read_secret(prompt) {
        Some(p) if admin_view::config::Expect::Passphrase.met(&p) => Ok(p),
        Some(_) => {
            c.print("백업 암호는 12자 이상(제어 문자 없이, 1024바이트까지)이어야 합니다. 아무것도 보내지 않았습니다.");
            Err(Code::NotRun)
        }
        None => {
            c.print(CANCELLED);
            Err(Code::NotRun)
        }
    }
}

/// Unlock: the lock number that was shown (`#N`).
pub fn confirm_unlock(c: &mut dyn Console, number: u64) -> Result<(), Code> {
    ask(
        c,
        &format!("해제하려면 화면에 보인 차단 번호({number})를 입력하세요:"),
        &number.to_string(),
    )
}

/// Revoke: the full device ID that was shown.
pub fn confirm_revoke(c: &mut dyn Console, device_id: &str) -> Result<(), Code> {
    ask(c, "폐기하려면 위의 기기 ID 전체를 입력하세요:", device_id)
}

/// Approve: the six-digit code **and** an explicit `yes`, in this order.
pub fn confirm_approve(c: &mut dyn Console, sas: &str) -> Result<(), Code> {
    ask(c, "휴대폰에 입력한 6자리 코드를 여기에도 입력하세요:", sas)?;
    ask(
        c,
        "휴대폰에 ‘일치’가 표시된 것을 직접 확인했으면 yes를 입력하세요:",
        "yes",
    )
}

/// Forced shutdown: exactly `FORCE <last 4 digits of the revision>`.
pub fn confirm_force(c: &mut dyn Console, phrase: &str) -> Result<(), Code> {
    ask(c, &format!("확인하려면 입력: {phrase}\n>"), phrase)
}

/// Abandoning a stuck shutdown: exactly `ABANDON <4 digits>` (`admin_view::abandon::abandon_phrase`).
pub fn confirm_abandon(c: &mut dyn Console, phrase: &str) -> Result<(), Code> {
    ask(c, &format!("확인하려면 입력: {phrase}\n>"), phrase)
}
