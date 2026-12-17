//! Every argument that crosses the pipe is checked here, by the helper (and, for the owner's
//! messages, by the GUI first). A failed check names the argument, never its value.

use crate::proto::{Edition, InstallRequest, VM_ROOT_DIR};

pub const RAM_MIN_MB: u32 = 4096;
pub const RAM_MAX_MB: u32 = 32768;
pub const RAM_DEFAULT_MB: u32 = 4096;
pub const DISK_MIN_GB: u32 = 64;
pub const DISK_MAX_GB: u32 = 1024;
pub const DISK_DEFAULT_GB: u32 = 64;
/// A Windows 11 ISO is about 5-7 GiB; anything far outside is not one.
pub const ISO_MIN_BYTES: u64 = 1 << 30;
pub const ISO_MAX_BYTES: u64 = 16 << 30;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0} is not valid")]
pub struct Invalid(pub &'static str);

/// `"D"` or `"d"` → `'D'`.
pub fn drive(s: &str) -> Result<char, Invalid> {
    let mut chars = s.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if c.is_ascii_alphabetic() => Ok(c.to_ascii_uppercase()),
        _ => Err(Invalid("drive")),
    }
}

/// `X:\AGETTALK-VM`: the VM folder of a checked drive letter.
pub fn vm_root(drive: char) -> String {
    format!("{drive}:\\{VM_ROOT_DIR}")
}

/// The owner's ISO: a plain local path `X:\...\name.iso`. No UNC, no device or `\\?\` paths, no
/// alternate data streams, no `..`. Only the form is checked here; the helper opens it as the
/// caller, so a link can only lead to a file the caller may read anyway.
pub fn iso_path(s: &str) -> Result<(), Invalid> {
    let bad = Invalid("isoPath");
    let b = s.as_bytes();
    if s.len() < 8 || s.len() > 1024 || s.chars().any(char::is_control) {
        return Err(bad);
    }
    if !(b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\') {
        return Err(bad);
    }
    if s[2..].contains(':') || s.contains('/') || s.contains('"') {
        return Err(bad);
    }
    if s.split('\\').any(|part| part == ".." || part == ".") {
        return Err(bad);
    }
    if !s.to_ascii_lowercase().ends_with(".iso") {
        return Err(bad);
    }
    Ok(())
}

pub fn ram_mb(v: u32) -> Result<u32, Invalid> {
    if (RAM_MIN_MB..=RAM_MAX_MB).contains(&v) && v.is_multiple_of(2) {
        Ok(v)
    } else {
        Err(Invalid("ramMb"))
    }
}

pub fn disk_gb(v: u32) -> Result<u32, Invalid> {
    if (DISK_MIN_GB..=DISK_MAX_GB).contains(&v) {
        Ok(v)
    } else {
        Err(Invalid("diskGb"))
    }
}

/// A local account name for the VM: ASCII letters, digits, `-`, `_`, `.`, 1-20 characters, not a
/// built-in name.
pub fn account(s: &str) -> Result<(), Invalid> {
    let bad = Invalid("account");
    if s.is_empty() || s.len() > 20 {
        return Err(bad);
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(bad);
    }
    if s.starts_with('.') || s.ends_with('.') || s.chars().all(|c| c.is_ascii_digit()) {
        return Err(bad);
    }
    const RESERVED: [&str; 8] = [
        "administrator",
        "guest",
        "defaultaccount",
        "wdagutilityaccount",
        "defaultuser0",
        "system",
        "administrators",
        "users",
    ];
    if RESERVED.contains(&s.to_ascii_lowercase().as_str()) {
        return Err(bad);
    }
    Ok(())
}

/// 8-127 characters, no control characters, not the account name.
pub fn password(s: &str, account: &str) -> Result<(), Invalid> {
    let n = s.chars().count();
    if !(8..=127).contains(&n) || s.chars().any(char::is_control) || s.eq_ignore_ascii_case(account)
    {
        return Err(Invalid("password"));
    }
    Ok(())
}

/// `XXXXX-XXXXX-XXXXX-XXXXX-XXXXX`, letters and digits; returned upper-case.
pub fn product_key(s: &str) -> Result<String, Invalid> {
    let up = s.trim().to_ascii_uppercase();
    let groups: Vec<&str> = up.split('-').collect();
    if groups.len() == 5
        && groups
            .iter()
            .all(|g| g.len() == 5 && g.chars().all(|c| c.is_ascii_alphanumeric()))
    {
        Ok(up)
    } else {
        Err(Invalid("productKey"))
    }
}

/// A Windows time zone id as `tzutil /g` prints it (`Korea Standard Time`).
pub fn time_zone(s: &str) -> Result<(), Invalid> {
    if !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '(' | ')' | '.' | '+' | '-'))
    {
        Ok(())
    } else {
        Err(Invalid("timeZone"))
    }
}

/// A language tag from the image (`ko-KR`, `en-US`, `zh-Hant-TW`).
pub fn language(s: &str) -> Result<(), Invalid> {
    let parts: Vec<&str> = s.split('-').collect();
    if (2..=3).contains(&parts.len())
        && parts
            .iter()
            .all(|p| (2..=4).contains(&p.len()) && p.chars().all(|c| c.is_ascii_alphabetic()))
    {
        Ok(())
    } else {
        Err(Invalid("language"))
    }
}

/// An edition name read from the image, for display and for the generic-key table only.
pub fn edition_name(s: &str) -> Result<(), Invalid> {
    if !s.is_empty() && s.chars().count() <= 100 && !s.chars().any(char::is_control) {
        Ok(())
    } else {
        Err(Invalid("editionName"))
    }
}

/// A Hyper-V VM id (a GUID), lower-case.
pub fn vm_id(s: &str) -> Result<String, Invalid> {
    let lower = s.to_ascii_lowercase();
    let lens = [8, 4, 4, 4, 12];
    let parts: Vec<&str> = lower.split('-').collect();
    if parts.len() == 5
        && parts
            .iter()
            .zip(lens)
            .all(|(p, n)| p.len() == n && p.chars().all(|c| c.is_ascii_hexdigit()))
    {
        Ok(lower)
    } else {
        Err(Invalid("vmId"))
    }
}

/// A user SID as the helper's owner (`S-1-5-21-a-b-c-rid`).
pub fn user_sid(s: &str) -> Result<(), Invalid> {
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() == 8
        && parts[..4] == ["S", "1", "5", "21"]
        && parts[4..]
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 10 && p.chars().all(|c| c.is_ascii_digit()))
    {
        Ok(())
    } else {
        Err(Invalid("sid"))
    }
}

/// The whole install request against the editions found on the ISO.
pub fn install(req: &InstallRequest, editions: &[Edition]) -> Result<(), Invalid> {
    if !editions.iter().any(|e| e.index == req.edition_index) {
        return Err(Invalid("editionIndex"));
    }
    ram_mb(req.ram_mb)?;
    disk_gb(req.disk_gb)?;
    account(&req.account)?;
    password(req.password.expose(), &req.account)?;
    if let Some(k) = &req.product_key {
        product_key(k.expose())?;
    }
    Ok(())
}

/// The edition the screen picks first: "Windows 11 Pro" (not N, Education or Workstations), else
/// the first.
pub fn default_edition(editions: &[Edition]) -> Option<u32> {
    editions
        .iter()
        .find(|e| e.name.trim().to_ascii_lowercase().ends_with(" pro"))
        .or_else(|| editions.first())
        .map(|e| e.index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::Secret;

    #[test]
    fn drives_and_paths() {
        assert_eq!(drive("d"), Ok('D'));
        for bad in ["", "DD", "1", ":", "D:"] {
            assert!(drive(bad).is_err(), "{bad}");
        }
        assert_eq!(vm_root('D'), r"D:\AGETTALK-VM");
        assert!(iso_path(r"D:\Downloads\Win11_24H2_Korean_x64.iso").is_ok());
        assert!(iso_path(r"C:\Users\홍길동\Downloads\win11.ISO").is_ok());
        for bad in [
            r"\\server\share\win.iso",
            r"\\?\C:\win.iso",
            r"\\.\C:\win.iso",
            r"C:\x\win.iso:stream",
            r"C:\x\..\win.iso",
            r"C:\x\win.vhdx",
            r"C:/x/win.iso",
            "C:\\x\\w\u{0}in.iso",
            r"win.iso",
        ] {
            assert!(iso_path(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn numbers_and_names() {
        assert!(ram_mb(4096).is_ok());
        assert!(ram_mb(2048).is_err());
        assert!(ram_mb(4097).is_err());
        assert!(disk_gb(64).is_ok());
        assert!(disk_gb(63).is_err());
        assert!(account("agent").is_ok());
        assert!(account("agent.1").is_ok());
        for bad in [
            "",
            "Administrator",
            "a b",
            "a\"b",
            "abc@x",
            "123",
            ".a",
            "x".repeat(21).as_str(),
        ] {
            assert!(account(bad).is_err(), "{bad}");
        }
        assert!(password("correct horse", "agent").is_ok());
        assert!(password("short", "agent").is_err());
        assert!(password("agentAGENT", "agentagent").is_err());
        assert!(password("line\nbreak!!", "agent").is_err());
        assert_eq!(
            product_key(" vk7jg-nphtm-c97jm-9mpgt-3v66t "),
            Ok("VK7JG-NPHTM-C97JM-9MPGT-3V66T".into())
        );
        assert!(product_key("VK7JG-NPHTM-C97JM-9MPGT").is_err());
        assert!(product_key("VK7JG-NPHTM-C97JM-9MPGT-3V6<T").is_err());
        assert!(time_zone("Korea Standard Time").is_ok());
        assert!(time_zone("UTC+12").is_ok());
        assert!(time_zone("a<b").is_err());
        assert!(language("ko-KR").is_ok());
        assert!(language("zh-Hant-TW").is_ok());
        assert!(language("ko").is_err());
        assert!(language("ko-KR'x").is_err());
        assert!(vm_id("0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0").is_ok());
        assert!(vm_id("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f").is_err());
        assert!(user_sid("S-1-5-21-1004336348-1177238915-682003330-1001").is_ok());
        assert!(user_sid("S-1-5-18").is_err());
        assert!(user_sid("S-1-5-21-1-2-3-4;x").is_err());
    }

    #[test]
    fn install_requests_and_default_edition() {
        let editions = vec![
            Edition {
                index: 1,
                name: "Windows 11 Home".into(),
                language: "ko-KR".into(),
            },
            Edition {
                index: 5,
                name: "Windows 11 Pro N".into(),
                language: "ko-KR".into(),
            },
            Edition {
                index: 6,
                name: "Windows 11 Pro".into(),
                language: "ko-KR".into(),
            },
        ];
        assert_eq!(default_edition(&editions), Some(6));
        assert_eq!(default_edition(&editions[..1]), Some(1));
        let mut req = InstallRequest {
            edition_index: 6,
            ram_mb: 4096,
            disk_gb: 64,
            account: "agent".into(),
            password: Secret::new("correct horse".into()),
            product_key: None,
            iso_sha256: String::new(),
        };
        assert!(install(&req, &editions).is_ok());
        req.edition_index = 9;
        assert_eq!(install(&req, &editions), Err(Invalid("editionIndex")));
        req.edition_index = 6;
        req.product_key = Some(Secret::new("nope".into()));
        assert_eq!(install(&req, &editions), Err(Invalid("productKey")));
    }
}
