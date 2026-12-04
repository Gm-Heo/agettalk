//! `agettalk-admin unlock-keys` (Linux, design unix-bridge.md 2.1 and D1): sends the key file's
//! passphrase to a Bridge of this data directory that waits for it, over the unlock socket
//! (`bridge_admin::unlock`), not the admin channel. The passphrase is read from the terminal
//! without echo, never from arguments, the environment or a pipe; it is wiped after use and never
//! printed. The socket and the waiting Bridge must belong to this account before it is sent.

use std::path::Path;
use std::time::Duration;

use bridge_admin::process_token::AllowedProcess;
use bridge_admin::unlock::{MAX_PASSPHRASE, Reply, SendError, is_waiting, send_passphrase};
use bridge_os::tty::{TtyError, read_secret};

use crate::codes::Code;
use crate::console::Console;

/// How long to wait for the answer: the Bridge may pause up to 30 s after wrong passphrases,
/// serves one client at a time, and the key derivation takes a moment.
const ANSWER_LIMIT: Duration = Duration::from_secs(120);

pub fn run(dir: &Path, process: &AllowedProcess, console: &mut dyn Console) -> Code {
    // Before the question: nothing to type if nobody waits.
    if !is_waiting(dir, process) {
        console.print(NOT_WAITING);
        return Code::NotRun;
    }
    let secret = match read_secret("키 파일 비밀번호: ", MAX_PASSPHRASE) {
        Ok(s) => s,
        Err(TtyError::NoTerminal) => {
            console.print(
                "비밀번호는 터미널에서만 입력할 수 있습니다(파이프·파일로는 안 됨). 아무것도 보내지 않았습니다.",
            );
            return Code::Usage;
        }
        Err(TtyError::TooLong) => {
            console.print(&format!(
                "비밀번호가 너무 깁니다(최대 {MAX_PASSPHRASE}바이트). 아무것도 보내지 않았습니다."
            ));
            return Code::Usage;
        }
        Err(_) => {
            console.print("입력이 끝났습니다. 아무것도 보내지 않았습니다.");
            return Code::NotRun;
        }
    };
    if secret.as_bytes().is_empty() {
        console.print("비밀번호가 비어 있습니다. 아무것도 보내지 않았습니다.");
        return Code::Usage;
    }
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
    console.print("Bridge의 답을 기다립니다(틀린 시도가 많았다면 최대 30초).");
    let sent = runtime.block_on(send_passphrase(
        dir,
        process,
        secret.as_bytes(),
        ANSWER_LIMIT,
    ));
    drop(secret);
    let (code, text) = shown(&sent);
    console.print(text);
    code
}

/// `status` while a Bridge of this data directory waits for the passphrase: it serves nothing
/// yet, and its admin channel isn't open (code 4: the state can't be read).
pub const WAITING_STATUS: [&str; 3] = [
    "상태: 키 파일 비밀번호 대기 중. Bridge가 시작됐지만 키를 풀기 전이라 아직 아무 연결도 받지 않고, 관리 채널도 열리지 않았습니다.",
    "비밀번호 보내기: agettalk-admin unlock-keys (같은 계정, 같은 --data-dir, 터미널에서 입력)",
    "기다리는 동안에는 저장소·네트워크를 열지 않습니다. 그만두려면 Bridge를 실행한 터미널에서 Ctrl+C를 누르거나 SIGTERM을 보내세요.",
];

const NOT_WAITING: &str = "이 데이터 폴더의 비밀번호를 기다리는 Bridge가 없습니다(이미 풀렸거나, 실행 중이 아니거나, 다른 --data-dir). 아무것도 보내지 않았습니다.";

/// The code and the text of a result.
pub fn shown(sent: &Result<Reply, SendError>) -> (Code, &'static str) {
    match sent {
        Ok(Reply::Unlocked) => (
            Code::Done,
            "키 파일의 잠금을 풀었습니다. Bridge가 이제 시작합니다(상태는 'agettalk-admin status').",
        ),
        Ok(Reply::Rejected) => (
            Code::NotRun,
            "비밀번호가 틀렸습니다. Bridge는 계속 기다립니다. 다시 실행해 입력하세요.",
        ),
        Ok(Reply::BadRequest) => (
            Code::NotRun,
            "Bridge가 요청을 받지 않았습니다(형식 오류). 잠금은 풀리지 않았습니다.",
        ),
        Ok(Reply::Failed) => (
            Code::NotRun,
            "Bridge가 비밀번호를 확인하지 못하고 끝났습니다. 잠금은 풀리지 않았습니다. Bridge의 로그를 보세요.",
        ),
        Err(SendError::NotWaiting) => (Code::NotRun, NOT_WAITING),
        Err(SendError::Untrusted(_)) => (
            Code::Untrusted,
            "비밀번호 소켓을 믿을 수 없습니다(이 계정의 것이 아님). 비밀번호를 보내지 않았습니다.",
        ),
        Err(SendError::BadLength) => (
            Code::Usage,
            "비밀번호는 1~1024바이트여야 합니다. 아무것도 보내지 않았습니다.",
        ),
        Err(SendError::NoAnswer | SendError::BadAnswer) => (
            Code::Unconfirmed,
            "비밀번호를 보냈지만 답을 받지 못했습니다. 풀렸는지 알 수 없습니다. 'agettalk-admin status'로 확인하세요.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only an unlock is 0; a wrong passphrase changed nothing (1); a socket of someone else is 5
    /// and nothing was sent; a lost answer is 4 (it may have unlocked).
    #[test]
    fn every_result_has_its_code() {
        use bridge_admin::transport::{ConnectError, UntrustedReason};
        let cases = [
            (Ok(Reply::Unlocked), Code::Done),
            (Ok(Reply::Rejected), Code::NotRun),
            (Ok(Reply::BadRequest), Code::NotRun),
            (Ok(Reply::Failed), Code::NotRun),
            (Err(SendError::NotWaiting), Code::NotRun),
            (
                Err(SendError::Untrusted(ConnectError::UntrustedServer(
                    UntrustedReason::AccessDenied,
                ))),
                Code::Untrusted,
            ),
            (Err(SendError::BadLength), Code::Usage),
            (Err(SendError::NoAnswer), Code::Unconfirmed),
            (Err(SendError::BadAnswer), Code::Unconfirmed),
        ];
        for (sent, code) in cases {
            assert_eq!(shown(&sent).0, code, "{sent:?}");
        }
    }

    #[test]
    fn it_is_parsed_only_alone() {
        use crate::args::{Cmd, parse};
        let words = |w: &[&str]| w.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            parse(&words(&["unlock-keys"])).unwrap().cmd,
            Cmd::UnlockKeys
        );
        let with_dir = parse(&words(&["--data-dir", "/x/agettalk", "unlock-keys"])).unwrap();
        assert_eq!(with_dir.cmd, Cmd::UnlockKeys);
        assert!(parse(&words(&["unlock-keys", "pass"])).is_err());
    }
}
