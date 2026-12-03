//! Command-line parsing of the SSH/DB configuration commands (S5-1): `profile`, `key`,
//! `hostkey`, `approvalkey`. Nothing here connects. Values are checked only as text; Bridge
//! checks every rule again (forbidden targets, normalised paths, key formats) and refuses.

use std::path::Path;

use bridge_admin::proto::{
    ApprovalKeyRef, AuthMethod, Bounded, DbChannelBinding, DbDialect, DbName, DeviceId,
    DisplayName, Empty, EndpointRef, EnvLabel, Fingerprint, HostKeyApprove, LogPath,
    PROFILE_LOGS_MAX, PathRef, PcPath, ProfileId, ProfileKind, ProfileSpec, RemoteHost, RemoteUser,
    RoomId, SshFingerprint, SshKeyId, TlsAnchor, TunnelSpec,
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
  room remove <방 ID>                  방 지우기. 열린 세션은 끝남. 방 ID 전체 입력 필요";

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
