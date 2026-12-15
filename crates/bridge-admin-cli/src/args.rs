//! Command-line parsing. Nothing here connects or reads the console.

use std::path::PathBuf;

use bridge_admin::proto::{AUDIT_PAGE_MAX, DeviceId, GrantablePermission, ProfileId, RoomId, SshKeyId};

pub use crate::config_args::{
    ApprovalKeyCmd, ExecProfileCmd, HostKeyCmd, KeyCmd, ProfileCmd, RoomCmd,
};

/// The server key commands (SEC-KEY-*).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerKeyCmd {
    /// `server-key`: the key, the certificate's days left, an announced next key.
    Show,
    /// `server-key cert-renew` (SEC-KEY-02).
    CertRenew,
    /// `server-key prepare` (SEC-KEY-04): `yes` typed.
    Prepare,
    /// `server-key cancel`.
    Cancel,
    /// `server-key activate` (SEC-KEY-05): `서버 키 교체` typed.
    Activate,
    /// `ca-reset` (SEC-KEY-07): `모든 기기 다시 페어링` typed.
    CaReset,
}

/// `backup create|verify|restore --file <absolute path>` (L5). The passphrase is typed at the
/// console, masked: never an argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupCmd {
    /// A new file (must not exist). Passphrase twice.
    Create,
    /// Open the file and show what it holds and its SHA-256. Changes nothing.
    Verify,
    /// Show what the file holds, then add it: `백업 복원` typed.
    Restore,
}

/// What `retention set` changes (H4). `None`: as saved; `Some(None)`: the built-in limit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetentionChange {
    pub history: Option<Option<u32>>,
    pub audit: Option<Option<u32>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingCmd {
    Start,
    Qr,
    Show,
    Approve,
    Reject,
    Cancel,
}

/// `network`: show, or save new settings (S8). Saving starts from the saved settings and changes
/// only what is given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkCmd {
    Show,
    Set(NetworkChange),
}

/// What `network set` changes. `None`: as saved. Values are checked against the daemon's rules
/// (`admin_view::config::NetworkForm::validate`) once the saved settings have been read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkChange {
    pub lan: Option<bool>,
    pub address: Option<String>,
    pub service_port: Option<String>,
    pub pairing_port: Option<String>,
    /// `Some(None)`: the built-in name.
    pub name: Option<Option<String>>,
    /// Internet access (owner decision 2026-12-08).
    pub internet: Option<bool>,
    /// The host name or public address that phones use from the internet.
    pub external_host: Option<String>,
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
    /// AI CLI execution profiles (S5b).
    ExecProfile(ExecProfileCmd),
    /// The network settings (S8, the GUI's network screen).
    Network(NetworkCmd),
    /// Give (`granted`) or take `room.create` or `browser.credential` of a paired device (S8,
    /// the GUI's device list).
    Permission {
        device: DeviceId,
        permission: GrantablePermission,
        granted: bool,
    },
    /// Refused connections and the AI rooms with their phase (J2, J3, B5). A read.
    Activity,
    /// End every AI CLI process (J4). `모두 종료` typed.
    CliEndAll,
    /// Delete one AI room's history on the PC (H4). `기록 삭제` typed.
    HistoryClear(RoomId),
    /// Show (`None`) or save the retention periods (H4).
    Retention(Option<RetentionChange>),
    /// The server key, its certificate and the Device CA (SEC-KEY-*).
    ServerKey(ServerKeyCmd),
    /// A new file for an imported key (L4). The key ID typed.
    KeyReplace {
        id: SshKeyId,
        path: String,
    },
    /// Replace the sensitive column patterns of a DB profile (L8). `yes` typed. No patterns
    /// (`--none`) drops them all.
    ProfileSensitive {
        id: ProfileId,
        patterns: Vec<String>,
    },
    /// The encrypted backup (L5). `file`: an absolute path on this PC.
    Backup {
        cmd: BackupCmd,
        file: String,
    },
    /// Linux: send the key file's passphrase to a Bridge that waits for it (unix-bridge.md D1).
    /// Not the admin channel: the unlock socket (`bridge_admin::unlock`).
    #[cfg(target_os = "linux")]
    UnlockKeys,
    /// The AI talk group's PC settings (G5): root folder, agents, models, projects.
    Ai(crate::ai_run::AiCmd),
    /// Connecting the AI CLIs to the Bridge's MCP endpoint (P3g2).
    Mcp(crate::mcp_run::McpCmd),
    /// The agent browser's saved logins (step 5).
    BrowserSite(crate::browser_site_run::BrowserSiteCmd),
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
  network                    네트워크 설정 보기(저장된 값, 지금 쓰는 값, 이 PC의 사설 주소)
  network set <옵션>         네트워크 설정 저장. 다음 시작부터 적용. 바꿀 것만 지정:
                             --lan on|off  --address <이 PC의 사설 주소>
                             --service-port N  --pairing-port N  --name <서버 이름> | --default-name
                             --internet on|off  --external-host <공인 IP나 DDNS 이름>
                             같은 네트워크 접속을 켜거나, 켠 채 주소·포트를 바꾸면
                             ‘같은 네트워크’를, 인터넷 접속을 켜거나 켠 채 외부 주소·포트를
                             바꾸면 ‘인터넷 접속’을 직접 입력해야 함(대화형 확인).
                             (Windows) 저장 뒤 Windows의 netsh.exe에만 관리자 권한을 한 번
                             물어 방화벽 규칙을 맞춤
  device permission <기기 ID> room.create|browser.credential on|off
                             방 만들기·로그인 승인 권한 주기(yes 입력 필요, 대화형
                             확인)·빼기
  browser-site list          에이전트 브라우저의 저장된 로그인과 기억된 휴대폰 승인(값은 안 보임)
  browser-site add --label <이름> --origin <https 주소>... --agent <프로필 ID>...
                   [--also-allow <주소>...] [--headed] --tos-checked
                             로그인 저장. 사용자 이름·비밀번호는 가려서 입력, ‘로그인 저장’ 입력
  browser-site edit <사이트 ID> [같은 옵션] [--new-username] [--new-password]
                             주지 않은 옵션은 그대로. 값은 요청할 때만 가려서 입력
  browser-site remove <사이트 ID>
                             로그인과 그 승인을 삭제. ‘로그인 삭제’ 입력
  browser-site revoke <승인 ID>
                             기억된 휴대폰 승인 취소
  activity                   AI 방(상태·시작 시각·승인 대기)과 거부된 연결(시각·이유·주소).
                             출력·메시지·프로세스 번호는 보이지 않음
  cli end-all                실행 중인 AI CLI를 모두 종료(긴급 차단과 별개). ‘모두 종료’ 입력 필요
  room history-clear <방 ID> AI 방의 대화 기록 지우기(CLI가 멈춘 방만). ‘기록 삭제’ 입력 필요
  retention                  보관 기간 보기(대화 기록·감사 기록)
  retention set --history <일>|default --audit <일>|default
                             보관 기간 저장(1~3650일, default는 기간 없이 크기·개수 한도만).
                             줄이면 yes 입력 필요. 1시간 이내에 적용
  server-key                 서버 키·인증서 남은 일수·준비된 다음 키 보기
  server-key cert-renew      서버 인증서 갱신(같은 키, 휴대폰 재페어링 없음)
  server-key prepare         다음 서버 키 준비. 휴대폰에 현재 키로 서명해 알림. yes 입력 필요
  server-key cancel          준비한 다음 서버 키 취소
  server-key activate        준비한 키로 교체(60일 안). 모든 연결이 끊기고, 새 키를 확인하지
                             않은 휴대폰은 다시 페어링. ‘서버 키 교체’ 입력 필요
  ca-reset                   CA 분실·유출 처리: 모든 기기 폐기, 새 기기 CA·서버 키. 모든
                             휴대폰을 다시 페어링. ‘모든 기기 다시 페어링’ 입력 필요
  key replace <키 ID> <PC의 새 키 파일>
                             SSH 키 파일 바꾸기(같은 ID). 쓰는 프로필·끝나는 세션을 보여 주고
                             키 ID 전체 입력 필요

  profile sensitive set <프로필 ID> <열 이름 패턴>... | --none
                             DB 프로필의 민감한 열(예: password token *secret*)을 지정. 그 열의
                             값은 휴대폰으로 가기 전에 Bridge가 가림. 모두 해제는 --none.
                             이름을 더하는 것은 긴급 차단 중에도 되고 빼는 것은 안 됨. yes 입력 필요
  backup create --file <절대 경로>
                             암호화된 백업 파일 만들기(없는 경로만). 내용: 접속 프로필과 암호화된
                             SSH 키 파일뿐. 비밀번호·기기·승인 키·감사 기록은 없음. 암호(12자
                             이상)는 화면에 보이지 않게 두 번 입력. 긴급 차단 중에는 안 됨
  backup verify --file <절대 경로>
                             백업 파일을 열어 내용과 SHA-256을 보여 줌(아무것도 바꾸지 않음)
  backup restore --file <절대 경로>
                             내용과 SHA-256을 보여 준 뒤 ‘백업 복원’ 입력 시 없는 프로필·키를 더함.
                             복원한 프로필의 호스트 키는 처음 접속할 때 다시 승인해야 함

한 번 실행에 요청은 하나입니다. 자동으로 다시 보내지 않습니다.
확인 입력은 대화형 콘솔에서만 받습니다. 파이프·파일·환경 변수·--yes로는 확인할 수 없습니다.";

/// Linux only, added to the help.
#[cfg(target_os = "linux")]
pub const UNLOCK_USAGE: &str = "\
  unlock-keys                (Linux) 키 파일 비밀번호를 기다리는 Bridge에 비밀번호를 보냄.
                             터미널에서 화면에 보이지 않게 입력. 같은 계정으로만 동작";

const PROFILE_SENSITIVE_USAGE: &str = "profile sensitive set <프로필 ID> <열 이름 패턴>... | profile sensitive set <프로필 ID> --none";
const BACKUP_USAGE: &str = "backup create|verify|restore --file <절대 경로>";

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
        ["profile", "sensitive", "set", id, patterns @ ..] => Cmd::ProfileSensitive {
            id: ProfileId::new(*id).map_err(|_| format!("프로필 ID가 맞지 않습니다: {id}"))?,
            patterns: match patterns {
                [] => return Err(PROFILE_SENSITIVE_USAGE.to_owned()),
                ["--none"] => Vec::new(),
                list if list.iter().any(|p| p.starts_with("--")) => {
                    return Err(PROFILE_SENSITIVE_USAGE.to_owned());
                }
                list => list.iter().map(|p| (*p).to_owned()).collect(),
            },
        },
        ["profile", "sensitive", ..] => return Err(PROFILE_SENSITIVE_USAGE.to_owned()),
        [
            "backup",
            sub @ ("create" | "verify" | "restore"),
            "--file",
            file,
        ] => Cmd::Backup {
            cmd: match *sub {
                "create" => BackupCmd::Create,
                "verify" => BackupCmd::Verify,
                _ => BackupCmd::Restore,
            },
            file: (*file).to_owned(),
        },
        ["backup", ..] => return Err(BACKUP_USAGE.to_owned()),
        ["profile", rest @ ..] => Cmd::Profile(crate::config_args::profile(rest)?),
        ["key", "replace", id, path] => Cmd::KeyReplace {
            id: SshKeyId::new(*id)
                .map_err(|_| format!("키 ID는 key-와 32자리 16진수입니다: {id}"))?,
            path: (*path).to_owned(),
        },
        ["key", rest @ ..] => Cmd::Key(crate::config_args::key(rest)?),
        ["hostkey", rest @ ..] => Cmd::HostKey(crate::config_args::host_key(rest)?),
        ["approvalkey", rest @ ..] => Cmd::ApprovalKey(crate::config_args::approval_key(rest)?),
        ["room", "history-clear", id] => Cmd::HistoryClear(
            RoomId::new(id.to_string())
                .map_err(|_| format!("방 ID는 room-으로 시작하는 전체 ID여야 합니다: {id}"))?,
        ),
        ["room", rest @ ..] => Cmd::Room(crate::config_args::room(rest)?),
        ["activity"] => Cmd::Activity,
        ["server-key"] | ["server-key", "show"] => Cmd::ServerKey(ServerKeyCmd::Show),
        ["server-key", "cert-renew"] => Cmd::ServerKey(ServerKeyCmd::CertRenew),
        ["server-key", "prepare"] => Cmd::ServerKey(ServerKeyCmd::Prepare),
        ["server-key", "cancel"] => Cmd::ServerKey(ServerKeyCmd::Cancel),
        ["server-key", "activate"] => Cmd::ServerKey(ServerKeyCmd::Activate),
        ["server-key", ..] => {
            return Err("server-key [show|cert-renew|prepare|cancel|activate]".to_owned());
        }
        ["ca-reset"] => Cmd::ServerKey(ServerKeyCmd::CaReset),
        ["cli", "end-all"] => Cmd::CliEndAll,
        ["cli", ..] => return Err("cli end-all".to_owned()),
        ["retention"] | ["retention", "show"] => Cmd::Retention(None),
        ["retention", "set", opts @ ..] => Cmd::Retention(Some(retention_change(opts)?)),
        ["retention", ..] => {
            return Err(
                "retention [show] | retention set --history <일>|default --audit <일>|default"
                    .to_owned(),
            );
        }
        ["ai", rest @ ..] => Cmd::Ai(crate::ai_run::parse(rest)?),
        ["mcp", rest @ ..] => Cmd::Mcp(crate::mcp_run::parse(rest)?),
        ["browser-site", rest @ ..] => {
            Cmd::BrowserSite(crate::browser_site_run::parse(rest)?)
        }
        ["exec-profile", rest @ ..] => Cmd::ExecProfile(crate::config_args::exec_profile(rest)?),
        ["network"] | ["network", "show"] => Cmd::Network(NetworkCmd::Show),
        ["network", "set", opts @ ..] => Cmd::Network(NetworkCmd::Set(network_change(opts)?)),
        [
            "device",
            "permission",
            id,
            which @ ("room.create" | "browser.credential"),
            on @ ("on" | "off"),
        ] => Cmd::Permission {
            device: DeviceId::parse(id).map_err(|_| "기기 ID는 소문자 UUID 형식이어야 합니다")?,
            permission: if *which == "room.create" {
                GrantablePermission::RoomCreate
            } else {
                GrantablePermission::BrowserCredential
            },
            granted: *on == "on",
        },
        ["device", ..] => {
            return Err(
                "device permission <기기 ID> room.create|browser.credential on|off".to_owned(),
            );
        }
        #[cfg(target_os = "linux")]
        ["unlock-keys"] => Cmd::UnlockKeys,
        _ => return Err(format!("알 수 없는 명령: {}", words.join(" "))),
    };
    Ok(Args { data_dir, cmd })
}

/// The options of `retention set`. Each at most once, and at least one. The range is checked
/// with the dialog (`admin_view::config::retention_days`).
fn retention_change(opts: &[&str]) -> Result<RetentionChange, String> {
    let mut change = RetentionChange::default();
    let mut rest = opts;
    while let [flag, value, tail @ ..] = rest {
        let days = if *value == "default" {
            None
        } else {
            Some(
                value
                    .parse::<u32>()
                    .map_err(|_| format!("{flag} 뒤에는 일 수나 default가 와야 합니다"))?,
            )
        };
        let slot = match *flag {
            "--history" => &mut change.history,
            "--audit" => &mut change.audit,
            other => return Err(format!("모르는 옵션: {other}")),
        };
        if slot.is_some() {
            return Err(format!("{flag}가 두 번 있습니다"));
        }
        *slot = Some(days);
        rest = tail;
    }
    if !rest.is_empty() {
        return Err(format!("{} 뒤에 값이 없습니다", rest[0]));
    }
    if change == RetentionChange::default() {
        return Err("retention set --history <일>|default --audit <일>|default".to_owned());
    }
    Ok(change)
}

/// The options of `network set`. Each at most once, and at least one.
fn network_change(opts: &[&str]) -> Result<NetworkChange, String> {
    let mut change = NetworkChange::default();
    let mut rest = opts;
    while let Some((flag, tail)) = rest.split_first() {
        let twice = || format!("{flag}가 두 번 있습니다");
        if *flag == "--default-name" {
            if change.name.is_some() {
                return Err("--name과 --default-name은 하나만 씁니다".to_owned());
            }
            change.name = Some(None);
            rest = tail;
            continue;
        }
        let Some((value, tail)) = tail.split_first() else {
            return Err(format!("{flag} 뒤에 값이 없습니다"));
        };
        let value = (*value).to_owned();
        match *flag {
            "--lan" => {
                let on = match value.as_str() {
                    "on" => true,
                    "off" => false,
                    _ => return Err(format!("--lan은 on 또는 off입니다: {value}")),
                };
                if change.lan.replace(on).is_some() {
                    return Err(twice());
                }
            }
            "--internet" => {
                let on = match value.as_str() {
                    "on" => true,
                    "off" => false,
                    _ => return Err(format!("--internet은 on 또는 off입니다: {value}")),
                };
                if change.internet.replace(on).is_some() {
                    return Err(twice());
                }
            }
            "--external-host" if change.external_host.is_none() => {
                change.external_host = Some(value);
            }
            "--external-host" => return Err(twice()),
            "--address" if change.address.is_none() => change.address = Some(value),
            "--service-port" if change.service_port.is_none() => {
                change.service_port = Some(value);
            }
            "--pairing-port" if change.pairing_port.is_none() => {
                change.pairing_port = Some(value);
            }
            "--name" if change.name.is_none() => {
                if value.is_empty() {
                    return Err("기본 이름으로 되돌리려면 --default-name을 쓰세요".to_owned());
                }
                change.name = Some(Some(value));
            }
            "--address" | "--service-port" | "--pairing-port" => return Err(twice()),
            "--name" => return Err("--name과 --default-name은 하나만 씁니다".to_owned()),
            other => return Err(format!("모르는 옵션: {other}")),
        }
        rest = tail;
    }
    if change == NetworkChange::default() {
        return Err("network set에는 바꿀 값이 하나 이상 필요합니다".to_owned());
    }
    Ok(change)
}

/// Plain ASCII digits only: no sign, no spaces.
fn parse_number(s: &str) -> Option<u64> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}
