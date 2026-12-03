//! The CLI's own exit codes (design A30.6). **They are not the daemon's exit codes**, which say
//! how Bridge itself ended (`ShutdownMeaning::daemon_exit_code`, docs/RECOVERY.md). This CLI
//! never returns a daemon's code as its own.

/// What one run of `agettalk-admin` came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    /// 0: done, and saved where saving applies.
    Done,
    /// 1: this request certainly didn't run: not sent, refused before it started, cancelled at
    /// the prompt, or an outcome that changed nothing (for example "still locked").
    NotRun,
    /// 2: usage error, or a confirmation that didn't come from an interactive console.
    Usage,
    /// 3: applied but not saved, saving pending or unknown, or a forced or abandoned shutdown
    /// committed.
    AppliedUnsaved,
    /// 4: Bridge can't be reached, or the result isn't confirmed: it may have run.
    Unconfirmed,
    /// 5: the pipe's server isn't trusted.
    Untrusted,
    /// 6: another protocol version. Only `lock` and `stop` work then.
    VersionMismatch,
}

impl Code {
    pub fn as_i32(self) -> i32 {
        match self {
            Code::Done => 0,
            Code::NotRun => 1,
            Code::Usage => 2,
            Code::AppliedUnsaved => 3,
            Code::Unconfirmed => 4,
            Code::Untrusted => 5,
            Code::VersionMismatch => 6,
        }
    }
}

/// The table, for `--help`.
pub const TABLE: [&str; 8] = [
    "agettalk-admin 종료 코드 (Bridge 자체의 종료 코드와 다릅니다):",
    "  0  완료(저장이 필요한 작업은 저장됨)",
    "  1  이번 요청은 실행되지 않음(보내지 못함, 실행 전 거부, 확인 입력이 다름, 바뀐 것 없음)",
    "  2  사용법 오류, 또는 대화형 콘솔이 아님(파이프·파일 입력으로는 확인할 수 없음)",
    "  3  적용됐지만 저장되지 않음·저장 중·저장 여부 알 수 없음, 또는 강제 종료·확인 후 종료 확정",
    "  4  Bridge에 연결할 수 없음, 또는 결과 확인 안 됨(실행됐을 수도 있음)",
    "  5  신뢰할 수 없는 서버(다른 프로그램이 Bridge인 척할 수 있음)",
    "  6  버전이 다름(lock과 stop만 쓸 수 있음)",
];
