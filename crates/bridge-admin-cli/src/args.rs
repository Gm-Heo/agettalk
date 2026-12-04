//! Command-line parsing. Nothing here connects or reads the console.

use std::path::PathBuf;

use bridge_admin::proto::{AUDIT_PAGE_MAX, DeviceId};

pub use crate::config_args::{ApprovalKeyCmd, HostKeyCmd, KeyCmd, ProfileCmd, RoomCmd};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingCmd {
    Start,
    Qr,
    Show,
    Approve,
    Reject,
    Cancel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // one per run
pub enum Cmd {
    Help,
    Status,
    Lock,
    /// `N` is the lock number that `status` shows as `#N`. It is only compared with the newest
    /// state: the unlock always names that state's own lock, never a number typed here.
    Unlock {
        number: u64,
    },
    Devices,
    Revoke(DeviceId),
    Pairing(PairingCmd),
    Audit {
        limit: usize,
    },
    Shutdown {
        force: bool,
    },
    /// "확인 후 종료" (`shutdownAbandon`, A30-가): `stop --abandon` or `shutdown --abandon`.
    Abandon,
    Stop,
    /// SSH/DB configuration (S5-1).
    Profile(ProfileCmd),
    Key(KeyCmd),
    HostKey(HostKeyCmd),
    ApprovalKey(ApprovalKeyCmd),
    /// Rooms that phones made (S5-2 review).
    Room(RoomCmd),
    /// Linux: send the key file's passphrase to a Bridge that waits for it (unix-bridge.md D1).
    /// Not the admin channel: the unlock socket (`bridge_admin::unlock`).
    #[cfg(target_os = "linux")]
    UnlockKeys,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    /// `None`: the default folder, like the daemon (`bridge_admin::paths::default_data_dir`:
    /// `%LOCALAPPDATA%\AGETTALK`, Linux `$XDG_DATA_HOME/agettalk`).
    pub data_dir: Option<PathBuf>,
    pub cmd: Cmd,
}

pub const USAGE: &str = "\
사용법: agettalk-admin [--data-dir 절대경로] <명령>

  status                     상태(차단·저장, 종료 단계, 저장 안 된 항목, 연결, 관리 채널)
  lock                       원격 접속 긴급 차단. 언제나 쓸 수 있습니다
  unlock --epoch N           차단 해제. N은 status에 보이는 차단 번호 #N. 대화형 확인 필요
  devices                    기기 목록(50개씩 모두 읽음)
  revoke <기기 ID>           기기 폐기. 대화형 확인 필요
  pairing start              페어링 시작
  pairing qr                 QR 표시(대화형 콘솔에서만)
  pairing show               페어링 요청 보기
  pairing approve            요청 승인. 6자리 코드와 yes 입력 필요(대화형 확인)
  pairing reject             요청 거절
  pairing cancel             페어링 취소
  audit [N]                  최근 감사 기록 N개(1~100, 기본 100)
  shutdown                   정상 종료 요청(저장을 기다림)
  shutdown --force           강제 종료. 경고 전체를 보고 FORCE 문구 입력 필요(대화형 확인)
  stop --abandon             종료가 멈췄을 때 확인 후 종료(Bridge 코드 5). 저장 안 된 항목이 없을 때만.
                             경고 전체를 보고 ABANDON 문구 입력 필요(대화형 확인). shutdown --abandon도 같음
  stop                       정상 종료 요청(버전이 달라도 동작)

한 번 실행에 요청은 하나입니다. 자동으로 다시 보내지 않습니다.
확인 입력은 대화형 콘솔에서만 받습니다. 파이프·파일·환경 변수·--yes로는 확인할 수 없습니다.";

/// Linux only, added to the help.
#[cfg(target_os = "linux")]
pub const UNLOCK_USAGE: &str = "\
  unlock-keys                (Linux) 키 파일 비밀번호를 기다리는 Bridge에 비밀번호를 보냄.
                             터미널에서 화면에 보이지 않게 입력. 같은 계정으로만 동작";

pub fn parse(args: &[String]) -> Result<Args, String> {
    let mut data_dir = None;
    let mut rest = args;
    loop {
        match rest {
            [flag, dir, tail @ ..] if flag == "--data-dir" => {
                if data_dir.is_some() {
                    return Err("--data-dir가 두 번 있습니다".to_owned());
                }
                let dir = PathBuf::from(dir);
                if !dir.is_absolute() {
                    return Err("--data-dir는 절대 경로여야 합니다".to_owned());
                }
                data_dir = Some(dir);
                rest = tail;
            }
            [flag] if flag == "--data-dir" => {
                return Err("--data-dir 뒤에 경로가 없습니다".to_owned());
            }
            _ => break,
        }
    }
    let words: Vec<&str> = rest.iter().map(String::as_str).collect();
    let cmd = match words.as_slice() {
        [] | ["help" | "--help" | "-h"] => Cmd::Help,
        ["status"] => Cmd::Status,
        ["lock"] => Cmd::Lock,
        ["unlock", "--epoch", n] => Cmd::Unlock {
            number: parse_number(n).ok_or("--epoch 뒤에는 차단 번호(숫자)가 와야 합니다")?,
        },
        ["unlock", ..] => return Err("unlock에는 --epoch N이 필요합니다".to_owned()),
        ["devices"] => Cmd::Devices,
        ["revoke", id] => {
            Cmd::Revoke(DeviceId::parse(id).map_err(|_| "기기 ID는 소문자 UUID 형식이어야 합니다")?)
        }
        ["pairing", sub] => Cmd::Pairing(match *sub {
            "start" => PairingCmd::Start,
            "qr" => PairingCmd::Qr,
            "show" => PairingCmd::Show,
            "approve" => PairingCmd::Approve,
            "reject" => PairingCmd::Reject,
            "cancel" => PairingCmd::Cancel,
            other => return Err(format!("모르는 pairing 명령: {other}")),
        }),
        ["audit"] => Cmd::Audit {
            limit: AUDIT_PAGE_MAX,
        },
        ["audit", n] => Cmd::Audit {
            limit: parse_number(n)
                .and_then(|n| usize::try_from(n).ok())
                .filter(|n| (1..=AUDIT_PAGE_MAX).contains(n))
                .ok_or("audit 개수는 1~100입니다")?,
        },
        ["shutdown"] => Cmd::Shutdown { force: false },
        ["shutdown", "--force"] => Cmd::Shutdown { force: true },
        ["stop"] => Cmd::Stop,
        // `stop --force` in the design's first list is `shutdown --force` here.
        ["stop", "--force"] => Cmd::Shutdown { force: true },
        ["stop" | "shutdown", "--abandon"] => Cmd::Abandon,
        ["profile", rest @ ..] => Cmd::Profile(crate::config_args::profile(rest)?),
        ["key", rest @ ..] => Cmd::Key(crate::config_args::key(rest)?),
        ["hostkey", rest @ ..] => Cmd::HostKey(crate::config_args::host_key(rest)?),
        ["approvalkey", rest @ ..] => Cmd::ApprovalKey(crate::config_args::approval_key(rest)?),
        ["room", rest @ ..] => Cmd::Room(crate::config_args::room(rest)?),
        #[cfg(target_os = "linux")]
        ["unlock-keys"] => Cmd::UnlockKeys,
        _ => return Err(format!("알 수 없는 명령: {}", words.join(" "))),
    };
    Ok(Args { data_dir, cmd })
}

/// Plain ASCII digits only: no sign, no spaces.
fn parse_number(s: &str) -> Option<u64> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}
