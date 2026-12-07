//! Command-line parsing of the SSH/DB configuration commands (S5-1): `profile`, `key`,
//! `hostkey`, `approvalkey`. Nothing here connects. Values are checked only as text; Bridge
//! checks every rule again (forbidden targets, normalised paths, key formats) and refuses.

use std::path::Path;

use bridge_admin::proto::{
    ApprovalKeyRef, AuthMethod, Bounded, ConfirmText, DbChannelBinding, DbDialect, DbName,
    DeviceId, DisplayName, EXEC_CWD_MAX, Empty, EndpointRef, EnvLabel, EnvName, EnvValue,
    ExecApproval, ExecArg, ExecConfirm, ExecCwdLabel, ExecDetectors, ExecEnvVar, ExecPath,
    ExecProfileId, ExecProfileSpec, ExecPty, ExecReadiness, Fingerprint, HostKeyApprove, LogPath,
    PROFILE_LOGS_MAX, PathRef, PcPath, ProfileId, ProfileKind, ProfileSpec, RemoteHost, RemoteUser,
    RoomId, Sha256Hex, SshFingerprint, SshKeyId, TlsAnchor, TunnelSpec,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileCmd {
    List,
    Create(ProfileSpec),
    Update(ProfileId, ProfileSpec),
    Disable(ProfileId),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyCmd {
    List,
    Import { name: DisplayName, path: PcPath },
    Remove(SshKeyId),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyCmd {
    List,
    Approve(HostKeyApprove),
    Forget(EndpointRef),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalKeyCmd {
    List,
    /// The six-digit code is asked for at the console, never on the command line.
    Approve(ApprovalKeyRef),
    Revoke(ApprovalKeyRef),
}

/// Rooms that phones made (S5-2). The PC lists and removes them; it never makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoomCmd {
    List,
    /// Confirmed by typing the whole room ID at the console.
    Remove(RoomId),
}

/// AI CLI profiles (S5b). A change that needs the owner's word is first answered with a review
/// (nothing is changed); the word and the review's digest then come back as `confirm`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecProfileCmd {
    List,
    Create {
        spec: ExecProfileSpec,
        confirm: Option<ExecConfirm>,
    },
    Update {
        id: ExecProfileId,
        spec: ExecProfileSpec,
        confirm: Option<ExecConfirm>,
    },
    Reapprove {
        id: ExecProfileId,
        confirm: Option<ExecConfirm>,
    },
    /// Confirmed by typing the whole profile ID at the console.
    Disable(ExecProfileId),
    /// The folder labels shown on the phone, by folder position. No approval. The profile's
    /// digest (`expectedDigest`) is read from Bridge's list in the same session before sending.
    Labels {
        id: ExecProfileId,
        labels: Bounded<ExecCwdLabel, EXEC_CWD_MAX>,
    },
}

pub const USAGE: &str = "\
SSH·DB 설정 (PC에서만. 휴대폰은 등록된 프로필을 고르기만 합니다):
  profile list                         접속 프로필 목록
  profile create ssh|db <옵션>         프로필 등록. 대상을 보여 주고 yes 입력 필요(대화형 확인)
  profile update <프로필 ID> ssh|db <옵션>
                                       프로필 내용 바꾸기(종류는 그대로). yes 입력 필요
  profile disable <프로필 ID>          비활성화(되돌릴 수 없음). ID 전체 입력 필요
    옵션: --env prod|dev  --target 계정@호스트:포트  [--auth password|keyboard-interactive|key]
          [--key <키 ID>]  [--log /절대/경로 (SSH, 여러 번)]
          DB: --database 이름 [--dialect mysql|mariadb|postgres|oracle] [--read-only]
              [--tunnel 계정@호스트:포트 [--tunnel-auth ...] [--tunnel-key <키 ID>]]
              [--tls-anchor <PC의 인증서 파일> | --keep-tls] [--tls-name <이름>]
              PostgreSQL: [--channel-binding required|if-offered] (기본 required. 완화하면
              경고를 보여 주고 if-offered를 직접 입력해야 함)
  key list                             가져온 SSH 키(메타데이터만)
  key import <이름> <PC의 키 파일>     암호화된 OpenSSH 키만(ed25519·ecdsa). 평문·RSA는 거부
  key remove <키 ID>                   키 지우기. 키 ID 전체 입력 필요
  hostkey list                         신뢰한·승인 대기 중인 호스트 키
  hostkey approve <호스트> <포트> <SHA256:지문 전체>
                                       대기 중인 키를 신뢰. yes 입력 필요
  hostkey forget <호스트> <포트>       그 주소의 키를 모두 잊기. 호스트:포트 입력 필요
  approvalkey list                     기기별 승인 키(대기·승인)
  approvalkey approve <기기 ID> <키 지문>
                                       휴대폰의 6자리 코드를 입력하고 yes로 승인
  approvalkey revoke <기기 ID> <키 지문>
                                       승인 키 폐기. 기기 ID 전체 입력 필요
  room list                            휴대폰이 만든 방(만든 기기, 세션 여부)
  room remove <방 ID>                  방 지우기. 열린 세션은 끝남. 방 ID 전체 입력 필요

AI CLI 실행 프로필 (PC에서만. 휴대폰은 등록된 프로필을 고르기만 합니다):
  exec-profile list                    프로필 목록(상태, 해시 앞 12자리, 작업 폴더, 환경 변수)
  exec-profile create <옵션>           등록. Bridge가 파일을 직접 읽어 해시·크기를 잼
  exec-profile update <프로필 ID> <옵션>
                                       고치기(모든 값을 다시 지정). 넓어지는 항목은 표로 보여 줌
  exec-profile reapprove <프로필 ID>   파일을 다시 재서 승인(재승인 단어 필요)
  exec-profile disable <프로필 ID>     비활성화(되돌릴 수 없음). ID 전체 입력 필요
  exec-profile labels <프로필 ID> [--label <이름> (작업 폴더 순서대로, 여러 번)]
                                       휴대폰에 보이는 작업 폴더 이름. 재승인 없음. 빈 이름(\"\")은
                                       '폴더 N'으로 보임. --label 없이 실행하면 모두 지움.
                                       64바이트까지, 줄바꿈·제어 문자·/ \\ : 는 안 됨. 같은 이름 두 번 불가.
                                       비밀을 적지 마세요. 먼저 목록을 읽어 보내며, 그 사이 프로필이
                                       바뀌면 Bridge가 거부합니다(다시 실행)
    옵션: --name 이름  --path <실행 파일 절대경로>  [--shell](셸로 등록)
          [--entry <진입 파일> (여러 번)]  [--arg <인자> (여러 번)]  [--resume-arg <인자> (여러 번)]
          --cwd <작업 폴더> (1~16번)  [--env 이름=값 (여러 번)]  [--env-pass 이름 (여러 번)]
          [--sign-allow on|off (기본 on)]  [--detectors off|basic (기본 basic)]  [--ttl 30~3600 (기본 300)]
          [--ready user-confirm|first-output (기본 user-confirm)]  [--pty 행x열 (기본 40x100)]
    한 번의 요청은 모든 값을 합쳐 4 KiB까지입니다(인자·환경 변수·경로가 길면 거부됩니다).
    확인이 필요한 변경(셸 등록, 재승인, 넓히는 수정)은 먼저 표로 보여 주고 아무것도 바꾸지 않습니다.
    대화형 콘솔에서는 확인 단어(셸 실행 / 재승인)를 입력하면 같은 명령을 다시 보내 적용합니다.
    대화형이 아니면 표의 확인 번호를 붙여 같은 명령을 다시 실행하세요:
      --confirm <확인 단어> --review sha256:<표의 확인 번호>
    그 사이 파일이나 값이 바뀌면 Bridge가 새 표를 보내고 적용하지 않습니다.";

fn kind(word: &str) -> Result<ProfileKind, String> {
    match word {
        "ssh" => Ok(ProfileKind::Ssh),
        "db" => Ok(ProfileKind::Db),
        other => Err(format!("프로필 종류는 ssh 또는 db입니다: {other}")),
    }
}

fn auth(word: &str) -> Result<AuthMethod, String> {
    match word {
        "password" => Ok(AuthMethod::Password),
        "keyboard-interactive" => Ok(AuthMethod::KeyboardInteractive),
        "key" => Ok(AuthMethod::Key),
        other => Err(format!(
            "인증 방식은 password, keyboard-interactive, key 중 하나입니다: {other}"
        )),
    }
}

fn port(text: &str) -> Result<u16, String> {
    let ok = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    ok.then(|| text.parse::<u16>().ok())
        .flatten()
        .filter(|p| *p != 0)
        .ok_or_else(|| format!("포트는 1~65535입니다: {text}"))
}

fn host(text: &str) -> Result<RemoteHost, String> {
    RemoteHost::new(text).map_err(|_| format!("호스트 형식이 맞지 않습니다: {text}"))
}

/// `user@host:port`, with an IPv6 host in brackets (`user@[::1]:22`).
pub fn target(text: &str) -> Result<(RemoteUser, RemoteHost, u16), String> {
    let bad = || format!("대상은 계정@호스트:포트 형식입니다: {text}");
    let (user, rest) = text.split_once('@').ok_or_else(bad)?;
    let (h, p) = match rest.strip_prefix('[') {
        Some(v6) => {
            let (h, p) = v6.split_once("]:").ok_or_else(bad)?;
            (h, p)
        }
        None => rest.rsplit_once(':').ok_or_else(bad)?,
    };
    let user = RemoteUser::new(user).map_err(|_| format!("계정 형식이 맞지 않습니다: {user}"))?;
    Ok((user, host(h)?, port(p)?))
}

fn key_id(text: &str) -> Result<SshKeyId, String> {
    SshKeyId::new(text).map_err(|_| format!("키 ID는 key-와 32자리 16진수입니다: {text}"))
}

fn profile_id(text: &str) -> Result<ProfileId, String> {
    ProfileId::new(text).map_err(|_| format!("프로필 ID는 prof-와 32자리 16진수입니다: {text}"))
}

/// A file on this PC: an absolute path.
fn pc_path(text: &str) -> Result<PcPath, String> {
    if !Path::new(text).is_absolute() {
        return Err(format!("파일은 절대 경로로 지정하세요: {text}"));
    }
    PcPath::new(text).map_err(|_| format!("경로를 쓸 수 없습니다: {text}"))
}

/// The options of `profile create` and `profile update`.
fn spec(kind_word: &str, opts: &[&str], update: bool) -> Result<ProfileSpec, String> {
    let kind = kind(kind_word)?;
    let (mut env, mut tgt, mut auth_method, mut key) = (None, None, AuthMethod::Password, None);
    let (mut database, mut dialect, mut read_only, mut logs) = (None, None, false, Vec::new());
    let (mut tunnel, mut tunnel_auth, mut tunnel_key) = (None, AuthMethod::Password, None);
    let (mut anchor, mut keep, mut tls_name) = (None, false, None);
    let mut channel_binding = None;
    let mut rest = opts;
    while let Some((flag, tail)) = rest.split_first() {
        let mut value = || -> Result<&str, String> {
            let (v, t) = tail
                .split_first()
                .ok_or_else(|| format!("{flag} 뒤에 값이 없습니다"))?;
            rest = t;
            Ok(v)
        };
        match *flag {
            "--env" => {
                env = Some(match value()? {
                    "prod" => EnvLabel::Prod,
                    "dev" => EnvLabel::Dev,
                    other => return Err(format!("--env는 prod 또는 dev입니다: {other}")),
                });
            }
            "--target" => tgt = Some(target(value()?)?),
            "--auth" => auth_method = auth(value()?)?,
            "--key" => key = Some(key_id(value()?)?),
            "--log" => {
                let v = value()?;
                logs.push(
                    LogPath::new(v)
                        .map_err(|_| format!("로그 경로는 /로 시작하는 절대 경로입니다: {v}"))?,
                );
            }
            "--database" => {
                let v = value()?;
                database =
                    Some(DbName::new(v).map_err(|_| format!("DB 이름 형식이 맞지 않습니다: {v}"))?);
            }
            "--dialect" => {
                dialect = Some(match value()? {
                    "mysql" => DbDialect::Mysql,
                    "mariadb" => DbDialect::Mariadb,
                    "postgres" => DbDialect::Postgres,
                    "oracle" => DbDialect::Oracle,
                    other => return Err(format!("모르는 DB 종류: {other}")),
                });
            }
            "--tunnel" => tunnel = Some(target(value()?)?),
            "--tunnel-auth" => tunnel_auth = auth(value()?)?,
            "--tunnel-key" => tunnel_key = Some(key_id(value()?)?),
            "--tls-anchor" => anchor = Some(pc_path(value()?)?),
            "--tls-name" => tls_name = Some(host(value()?)?),
            "--channel-binding" => {
                channel_binding = Some(match value()? {
                    "required" => DbChannelBinding::Required,
                    "if-offered" => DbChannelBinding::IfOffered,
                    other => {
                        return Err(format!(
                            "--channel-binding은 required 또는 if-offered입니다: {other}"
                        ));
                    }
                });
            }
            "--read-only" => {
                read_only = true;
                rest = tail;
            }
            "--keep-tls" => {
                keep = true;
                rest = tail;
            }
            other => return Err(format!("모르는 옵션: {other}")),
        }
    }
    let env = env.ok_or("--env prod|dev가 필요합니다")?;
    let (user, host, port) = tgt.ok_or("--target 계정@호스트:포트가 필요합니다")?;
    let tls_anchor = match (anchor, keep) {
        (Some(_), true) => return Err("--tls-anchor와 --keep-tls는 함께 쓸 수 없습니다".into()),
        (Some(path), false) => TlsAnchor::Path(PathRef { path }),
        (None, true) if update => TlsAnchor::Keep(Empty {}),
        (None, true) => return Err("--keep-tls는 update에서만 씁니다".into()),
        (None, false) => TlsAnchor::None(Empty {}),
    };
    let tunnel = tunnel.map(|(user, host, port)| TunnelSpec {
        user,
        host,
        port,
        auth_method: tunnel_auth,
        key_id: tunnel_key,
    });
    if kind == ProfileKind::Db && dialect.is_none() {
        dialect = Some(DbDialect::Mysql);
    }
    if channel_binding.is_some() && dialect != Some(DbDialect::Postgres) {
        return Err("--channel-binding은 PostgreSQL DB 프로필에서만 씁니다".into());
    }
    let logs = Bounded::<_, PROFILE_LOGS_MAX>::new(logs).map_err(|_| "로그는 64개까지입니다")?;
    Ok(ProfileSpec {
        kind,
        env_label: env,
        user,
        host,
        port,
        database,
        dialect,
        auth_method,
        key_id: key,
        read_only,
        tunnel,
        logs,
        tls_anchor,
        tls_server_name: tls_name,
        channel_binding,
    })
}

fn approval_ref(device: &str, fingerprint: &str) -> Result<ApprovalKeyRef, String> {
    Ok(ApprovalKeyRef {
        device_id: DeviceId::parse(device)
            .map_err(|_| "기기 ID는 소문자 UUID 형식이어야 합니다")?,
        key_fingerprint: Fingerprint::new(fingerprint)
            .map_err(|_| "키 지문은 sha256:으로 시작하는 전체 지문이어야 합니다")?,
    })
}

fn exec_profile_id(text: &str) -> Result<ExecProfileId, String> {
    ExecProfileId::new(text).map_err(|_| format!("프로필 ID는 exec-와 32자리 16진수입니다: {text}"))
}

/// `--confirm <단어>` and `--review sha256:…`, both or neither.
fn exec_confirm(word: Option<&str>, review: Option<&str>) -> Result<Option<ExecConfirm>, String> {
    match (word, review) {
        (None, None) => Ok(None),
        (Some(word), Some(review)) => Ok(Some(ExecConfirm {
            word: ConfirmText::new(word)
                .map_err(|_| format!("--confirm 단어를 쓸 수 없습니다: {word}"))?,
            review: Sha256Hex::new(review).map_err(|_| {
                format!("--review는 sha256:과 64자리 소문자 16진수입니다: {review}")
            })?,
        })),
        (Some(_), None) => Err("--confirm에는 --review도 필요합니다(표의 확인 번호)".into()),
        (None, Some(_)) => Err("--review에는 --confirm도 필요합니다(확인 단어)".into()),
    }
}

/// `행x열`.
fn exec_pty(text: &str) -> Result<ExecPty, String> {
    let bad = || format!("--pty는 행x열입니다(예: 40x100): {text}");
    let (rows, cols) = text.split_once('x').ok_or_else(bad)?;
    let num = |s: &str| {
        (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<u16>().ok())
            .flatten()
    };
    Ok(ExecPty {
        rows: num(rows).ok_or_else(bad)?,
        cols: num(cols).ok_or_else(bad)?,
    })
}

/// The options of `exec-profile create` and `update`: what the owner registers as typed. The
/// file is measured by Bridge, so there is no option for a hash. Checked with the rules that
/// `bridge-rooms` applies (through `admin_view::exec_profile::check_spec`); Bridge checks again.
fn exec_spec(opts: &[&str]) -> Result<(ExecProfileSpec, Option<ExecConfirm>), String> {
    let (mut name, mut path, mut shell) = (None, None, false);
    let (mut entries, mut args, mut resume) = (Vec::new(), Vec::new(), None::<Vec<ExecArg>>);
    let (mut cwd, mut env_set, mut env_pass) = (Vec::new(), Vec::new(), Vec::new());
    let (mut sign_allow, mut detectors, mut ttl) = (true, ExecDetectors::Basic, None);
    let (mut readiness, mut pty) = (ExecReadiness::UserConfirm, None);
    let (mut confirm_word, mut review) = (None::<&str>, None::<&str>);
    let mut rest = opts;
    while let Some((flag, tail)) = rest.split_first() {
        let mut value = || -> Result<&str, String> {
            let (v, t) = tail
                .split_first()
                .ok_or_else(|| format!("{flag} 뒤에 값이 없습니다"))?;
            rest = t;
            Ok(v)
        };
        let twice = || format!("{flag}가 두 번 있습니다");
        match *flag {
            "--name" => {
                let v = value()?;
                let n = DisplayName::new(v).map_err(|_| format!("이름을 쓸 수 없습니다: {v}"))?;
                if name.replace(n).is_some() {
                    return Err(twice());
                }
            }
            "--path" => {
                let v = value()?;
                let p = ExecPath::new(v)
                    .map_err(|_| format!("실행 파일 경로를 쓸 수 없습니다: {v}"))?;
                if path.replace(p).is_some() {
                    return Err(twice());
                }
            }
            "--shell" => {
                shell = true;
                rest = tail;
            }
            "--entry" => {
                let v = value()?;
                entries.push(
                    ExecPath::new(v)
                        .map_err(|_| format!("진입 파일 경로를 쓸 수 없습니다: {v}"))?,
                );
            }
            "--arg" => {
                let v = value()?;
                args.push(ExecArg::new(v).map_err(|_| format!("인자를 쓸 수 없습니다: {v}"))?);
            }
            "--resume-arg" => {
                let v = value()?;
                resume
                    .get_or_insert_with(Vec::new)
                    .push(ExecArg::new(v).map_err(|_| format!("인자를 쓸 수 없습니다: {v}"))?);
            }
            "--cwd" => {
                let v = value()?;
                cwd.push(
                    ExecPath::new(v)
                        .map_err(|_| format!("작업 폴더 경로를 쓸 수 없습니다: {v}"))?,
                );
            }
            "--env" => {
                let v = value()?;
                let (n, val) = v
                    .split_once('=')
                    .ok_or_else(|| format!("--env는 이름=값입니다: {v}"))?;
                env_set.push(ExecEnvVar {
                    name: EnvName::new(n)
                        .map_err(|_| format!("환경 변수 이름을 쓸 수 없습니다: {n}"))?,
                    value: EnvValue::new(val)
                        .map_err(|_| format!("환경 변수 값을 쓸 수 없습니다: {n}"))?,
                });
            }
            "--env-pass" => {
                let v = value()?;
                env_pass.push(
                    EnvName::new(v).map_err(|_| format!("환경 변수 이름을 쓸 수 없습니다: {v}"))?,
                );
            }
            "--sign-allow" => {
                sign_allow = match value()? {
                    "on" => true,
                    "off" => false,
                    other => return Err(format!("--sign-allow는 on 또는 off입니다: {other}")),
                };
            }
            "--detectors" => {
                detectors = match value()? {
                    "off" => ExecDetectors::Off,
                    "basic" => ExecDetectors::Basic,
                    other => return Err(format!("--detectors는 off 또는 basic입니다: {other}")),
                };
            }
            "--ttl" => {
                let v = value()?;
                let t = (!v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
                    .then(|| v.parse::<u32>().ok())
                    .flatten()
                    .ok_or_else(|| format!("--ttl은 초 단위 숫자입니다: {v}"))?;
                if ttl.replace(t).is_some() {
                    return Err(twice());
                }
            }
            "--ready" => {
                readiness = match value()? {
                    "user-confirm" => ExecReadiness::UserConfirm,
                    "first-output" => ExecReadiness::FirstOutput,
                    other => {
                        return Err(format!(
                            "--ready는 user-confirm 또는 first-output입니다: {other}"
                        ));
                    }
                };
            }
            "--pty" => {
                let p = exec_pty(value()?)?;
                if pty.replace(p).is_some() {
                    return Err(twice());
                }
            }
            "--confirm" => {
                if confirm_word.replace(value()?).is_some() {
                    return Err(twice());
                }
            }
            "--review" => {
                if review.replace(value()?).is_some() {
                    return Err(twice());
                }
            }
            other => return Err(format!("모르는 옵션: {other}")),
        }
    }
    let list = |what: &str| format!("{what}이(가) 너무 많습니다");
    let spec = ExecProfileSpec {
        name: name.ok_or("--name 이름이 필요합니다")?,
        path: path.ok_or("--path 실행 파일 경로가 필요합니다")?,
        shell,
        entry_files: Bounded::new(entries).map_err(|_| list("--entry"))?,
        args: Bounded::new(args).map_err(|_| list("--arg"))?,
        resume_args: match resume {
            None => None,
            Some(r) => Some(Bounded::new(r).map_err(|_| list("--resume-arg"))?),
        },
        cwd_choices: Bounded::new(cwd).map_err(|_| list("--cwd"))?,
        env_set: Bounded::new(env_set).map_err(|_| list("--env"))?,
        env_pass: Bounded::new(env_pass).map_err(|_| list("--env-pass"))?,
        approval: ExecApproval {
            sign_allow,
            detectors,
            interaction_ttl_sec: ttl.unwrap_or(admin_view::exec_profile::DEFAULT_TTL_SEC),
        },
        readiness,
        pty_default: pty.unwrap_or(admin_view::exec_profile::DEFAULT_PTY),
    };
    if spec.cwd_choices.as_slice().is_empty() {
        return Err("--cwd 작업 폴더가 하나 이상 필요합니다".into());
    }
    admin_view::exec_profile::check_spec(&spec)?;
    Ok((spec, exec_confirm(confirm_word, review)?))
}

pub fn exec_profile(words: &[&str]) -> Result<ExecProfileCmd, String> {
    match words {
        ["list"] => Ok(ExecProfileCmd::List),
        ["create", opts @ ..] => {
            let (spec, confirm) = exec_spec(opts)?;
            Ok(ExecProfileCmd::Create { spec, confirm })
        }
        ["update", id, opts @ ..] => {
            let (spec, confirm) = exec_spec(opts)?;
            Ok(ExecProfileCmd::Update {
                id: exec_profile_id(id)?,
                spec,
                confirm,
            })
        }
        ["reapprove", id, opts @ ..] => {
            let (mut word, mut review) = (None, None);
            let mut rest = opts;
            while let Some((flag, tail)) = rest.split_first() {
                let Some((value, tail)) = tail.split_first() else {
                    return Err(format!("{flag} 뒤에 값이 없습니다"));
                };
                let slot = match *flag {
                    "--confirm" => &mut word,
                    "--review" => &mut review,
                    other => return Err(format!("모르는 옵션: {other}")),
                };
                if slot.replace(*value).is_some() {
                    return Err(format!("{flag}가 두 번 있습니다"));
                }
                rest = tail;
            }
            Ok(ExecProfileCmd::Reapprove {
                id: exec_profile_id(id)?,
                confirm: exec_confirm(word, review)?,
            })
        }
        ["disable", id] => Ok(ExecProfileCmd::Disable(exec_profile_id(id)?)),
        ["labels", id, opts @ ..] => {
            let mut labels = Vec::new();
            let mut rest = opts;
            while let Some((flag, tail)) = rest.split_first() {
                let Some((value, tail)) = tail.split_first() else {
                    return Err(format!("{flag} 뒤에 값이 없습니다"));
                };
                if *flag != "--label" {
                    return Err(format!("모르는 옵션: {flag}"));
                }
                let n = labels.len() + 1;
                let label = ExecCwdLabel::new(*value).map_err(|_| {
                    format!(
                        "폴더 {n} 이름을 쓸 수 없습니다(64바이트까지, 줄바꿈·제어 문자·보이지 않는 문자·/ \\ : 는 안 됨): {}",
                        admin_view::text::safe_name(value)
                    )
                })?;
                if !label.as_str().is_empty()
                    && let Some(first) = labels.iter().position(|l| *l == label)
                {
                    return Err(admin_view::text::exec_same_cwd_label(first, n - 1));
                }
                labels.push(label);
                rest = tail;
            }
            while labels.last().is_some_and(|l| l.as_str().is_empty()) {
                labels.pop();
            }
            let cwd_labels = Bounded::new(labels)
                .map_err(|_| "작업 폴더는 16개까지라 --label도 16번까지입니다".to_owned())?;
            Ok(ExecProfileCmd::Labels {
                id: exec_profile_id(id)?,
                labels: cwd_labels,
            })
        }
        _ => Err("exec-profile list|create|update|reapprove|disable|labels".into()),
    }
}

pub fn profile(words: &[&str]) -> Result<ProfileCmd, String> {
    match words {
        ["list"] => Ok(ProfileCmd::List),
        ["create", k, opts @ ..] => Ok(ProfileCmd::Create(spec(k, opts, false)?)),
        ["update", id, k, opts @ ..] => {
            Ok(ProfileCmd::Update(profile_id(id)?, spec(k, opts, true)?))
        }
        ["disable", id] => Ok(ProfileCmd::Disable(profile_id(id)?)),
        _ => Err("profile list|create|update|disable".into()),
    }
}

pub fn key(words: &[&str]) -> Result<KeyCmd, String> {
    match words {
        ["list"] => Ok(KeyCmd::List),
        ["import", name, path] => Ok(KeyCmd::Import {
            name: DisplayName::new(*name)
                .map_err(|_| format!("키 이름을 쓸 수 없습니다: {name}"))?,
            path: pc_path(path)?,
        }),
        ["remove", id] => Ok(KeyCmd::Remove(key_id(id)?)),
        _ => Err("key list|import <이름> <파일>|remove <키 ID>".into()),
    }
}

pub fn host_key(words: &[&str]) -> Result<HostKeyCmd, String> {
    match words {
        ["list"] => Ok(HostKeyCmd::List),
        ["approve", h, p, fp] => Ok(HostKeyCmd::Approve(HostKeyApprove {
            host: host(h)?,
            port: port(p)?,
            fingerprint: SshFingerprint::new(*fp)
                .map_err(|_| format!("지문은 SHA256:으로 시작하는 전체 지문이어야 합니다: {fp}"))?,
        })),
        ["forget", h, p] => Ok(HostKeyCmd::Forget(EndpointRef {
            host: host(h)?,
            port: port(p)?,
        })),
        _ => Err("hostkey list|approve <호스트> <포트> <지문>|forget <호스트> <포트>".into()),
    }
}

pub fn room(words: &[&str]) -> Result<RoomCmd, String> {
    match words {
        ["list"] => Ok(RoomCmd::List),
        ["remove", id] => Ok(RoomCmd::Remove(RoomId::new(id.to_string()).map_err(
            |_| format!("방 ID는 room-으로 시작하는 전체 ID여야 합니다: {id}"),
        )?)),
        _ => Err("room list|remove <방 ID>".into()),
    }
}

pub fn approval_key(words: &[&str]) -> Result<ApprovalKeyCmd, String> {
    match words {
        ["list"] => Ok(ApprovalKeyCmd::List),
        ["approve", d, fp] => Ok(ApprovalKeyCmd::Approve(approval_ref(d, fp)?)),
        ["revoke", d, fp] => Ok(ApprovalKeyCmd::Revoke(approval_ref(d, fp)?)),
        _ => Err("approvalkey list|approve <기기 ID> <키 지문>|revoke <기기 ID> <키 지문>".into()),
    }
}
