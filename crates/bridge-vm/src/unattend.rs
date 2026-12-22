//! The answer media for an unattended Windows 11 install: `autounattend.xml` and a
//! `SetupComplete.cmd` that the specialize pass copies into the new Windows.
//!
//! Every value is checked first (`check`) and XML-escaped here. The account password is written
//! in the answer file's own encoding (Base64 of UTF-16LE of the password followed by `Password`,
//! `PlainText` false). That is **not encryption**: anyone who can read the media can recover it.
//! The media lives in the admin-only VM folder and is deleted when the install ends;
//! `SetupComplete.cmd` deletes the copies that Windows setup leaves inside the VM.

use base64::Engine;

use crate::check;

/// What goes into the answer file. Built only from checked values.
pub struct Answer<'a> {
    pub edition_index: u32,
    /// Setup's display language: the image's default language.
    pub language: &'a str,
    pub time_zone: &'a str,
    pub account: &'a str,
    pub password: &'a str,
    /// The owner's key, else the edition's KMS client setup key ([`generic_key`], no activation).
    pub product_key: Option<&'a str>,
}

/// The guest-to-host key-value item that `SetupComplete.cmd` sets when setup is done. Written
/// under the guest's `HKLM\SOFTWARE\Microsoft\Virtual Machine\Guest`, which the host reads as
/// `Msvm_KvpExchangeComponent.GuestExchangeItems` (`...\Auto` holds the intrinsic items).
pub const DONE_KVP_NAME: &str = "AgettalkSetup";
pub const DONE_KVP_VALUE: &str = "done";

/// File names on the answer media (ISO 9660 names are upper-case).
pub const ANSWER_FILE: &str = "AUTOUNATTEND.XML";
pub const SETUP_COMPLETE_FILE: &str = "AGTSETUP.CMD";
/// The guest program on the answer media ([`crate::guest_tools::GUEST_FILE`]).
pub use crate::guest_tools::GUEST_FILE;
/// Where the specialize pass puts the guest program for `SetupComplete.cmd` (next to it).
pub const GUEST_STAGED: &str = "agtguest.exe";
/// The longest `RunSynchronousCommand` path Windows Setup takes.
pub const MAX_COMMAND_PATH: usize = 259;

/// The edition-selecting key used when the owner types none: Microsoft's **KMS client setup keys
/// (GVLK)** for Windows 11, as published in "Key Management Services (KMS) client activation and
/// product keys" (learn.microsoft.com/windows-server/get-started/kms-client-activation-keys,
/// table "Windows 11 and Windows 10 Semi-Annual Channel", read 2026-12-17). They select the
/// edition during setup and never activate without a KMS host (the owner enters a real key
/// later). Home has no such key: it, and any unknown edition, gets no key element.
pub fn generic_key(edition_name: &str) -> Option<&'static str> {
    let n = edition_name.trim().to_ascii_lowercase();
    let n = n.strip_prefix("windows 11 ").unwrap_or(&n);
    match n {
        "pro" => Some("W269N-WFGWX-YVC9B-4J6C9-T83GX"),
        "pro n" => Some("MH37W-N47XK-V7XM9-C7227-GCQG9"),
        "pro for workstations" => Some("NRG8B-VKK3Q-CXVCJ-9G2XF-6Q84J"),
        "pro for workstations n" => Some("9FNHH-K3HBT-3W4TD-6383H-6XYWF"),
        "pro education" => Some("6TP4R-GNPTD-KYYHQ-7B7DP-J447Y"),
        "pro education n" => Some("YVWGF-BXNMC-HTQYQ-CPQ99-66QFC"),
        "education" => Some("NW6C2-QMPVW-D7KKK-3GKT6-VCFB2"),
        "education n" => Some("2WH4N-8QGBV-H22JP-CT43Q-MDWWJ"),
        "enterprise" => Some("NPPR9-FWDCX-D2C8J-H872K-2YT43"),
        "enterprise n" => Some("DPH2V-TTNVB-4X9Q3-TJR4H-KHJW4"),
        _ => None,
    }
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// The answer file's password encoding: Base64(UTF-16LE(password + suffix)).
fn encoded_password(password: &str, suffix: &str) -> zeroize::Zeroizing<String> {
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    for unit in password.encode_utf16().chain(suffix.encode_utf16()) {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    zeroize::Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(bytes.as_slice()))
}

fn component(name: &str, body: &str) -> String {
    format!(
        "    <component name=\"{name}\" processorArchitecture=\"amd64\" \
         publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">\n{body}    </component>\n"
    )
}

/// Korean keyboard and formats; Setup's language is the image's own.
fn international(lang: &str, pe: bool) -> String {
    let mut s = String::new();
    if pe {
        s.push_str(&format!(
            "      <SetupUILanguage><UILanguage>{lang}</UILanguage></SetupUILanguage>\n"
        ));
    }
    s.push_str(&format!(
        "      <InputLocale>0412:00000412</InputLocale>\n      <SystemLocale>ko-KR</SystemLocale>\n      \
         <UILanguage>{lang}</UILanguage>\n      <UserLocale>ko-KR</UserLocale>\n"
    ));
    s
}

/// `autounattend.xml`. Fails when a value does not pass its check.
pub fn autounattend(a: &Answer<'_>) -> Result<zeroize::Zeroizing<String>, check::Invalid> {
    check::language(a.language)?;
    check::time_zone(a.time_zone)?;
    check::account(a.account)?;
    check::password(a.password, a.account)?;
    let key = a.product_key.map(check::product_key).transpose()?;
    let lang = esc(a.language);
    let account = esc(a.account);
    let password = encoded_password(a.password, "Password");

    let disk = "      <DiskConfiguration>\n        <Disk wcm:action=\"add\">\n          <DiskID>0</DiskID>\n          \
        <WillWipeDisk>true</WillWipeDisk>\n          <CreatePartitions>\n            \
        <CreatePartition wcm:action=\"add\"><Order>1</Order><Type>EFI</Type><Size>300</Size></CreatePartition>\n            \
        <CreatePartition wcm:action=\"add\"><Order>2</Order><Type>MSR</Type><Size>16</Size></CreatePartition>\n            \
        <CreatePartition wcm:action=\"add\"><Order>3</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition>\n          \
        </CreatePartitions>\n          <ModifyPartitions>\n            \
        <ModifyPartition wcm:action=\"add\"><Order>1</Order><PartitionID>1</PartitionID><Format>FAT32</Format><Label>System</Label></ModifyPartition>\n            \
        <ModifyPartition wcm:action=\"add\"><Order>2</Order><PartitionID>2</PartitionID></ModifyPartition>\n            \
        <ModifyPartition wcm:action=\"add\"><Order>3</Order><PartitionID>3</PartitionID><Format>NTFS</Format><Label>Windows</Label><Letter>C</Letter></ModifyPartition>\n          \
        </ModifyPartitions>\n        </Disk>\n      </DiskConfiguration>\n";
    let image = format!(
        "      <ImageInstall>\n        <OSImage>\n          <InstallFrom>\n            \
         <MetaData wcm:action=\"add\"><Key>/IMAGE/INDEX</Key><Value>{}</Value></MetaData>\n          \
         </InstallFrom>\n          <InstallTo><DiskID>0</DiskID><PartitionID>3</PartitionID></InstallTo>\n        \
         </OSImage>\n      </ImageInstall>\n",
        a.edition_index
    );
    let key_xml = match &key {
        Some(k) => format!(
            "        <ProductKey><Key>{}</Key><WillShowUI>OnError</WillShowUI></ProductKey>\n",
            esc(k)
        ),
        None => String::new(),
    };
    let user_data = format!(
        "      <UserData>\n        <AcceptEula>true</AcceptEula>\n{key_xml}      </UserData>\n"
    );
    let pe = component(
        "Microsoft-Windows-International-Core-WinPE",
        &international(&lang, true),
    ) + &component(
        "Microsoft-Windows-Setup",
        &(disk.to_owned() + &image + &user_data),
    );

    // Copy SetupComplete.cmd and the guest program from the answer media (any drive letter)
    // into the new Windows: two commands, each within Setup's path limit.
    let commands: String = specialize_commands()
        .iter()
        .enumerate()
        .map(|(i, c)| {
            format!(
                "        <RunSynchronousCommand wcm:action=\"add\">\n          \
                 <Order>{}</Order>\n          <Path>{}</Path>\n        </RunSynchronousCommand>\n",
                i + 1,
                esc(c)
            )
        })
        .collect();
    let specialize = component(
        "Microsoft-Windows-Deployment",
        &format!("      <RunSynchronous>\n{commands}      </RunSynchronous>\n"),
    );

    let shell = format!(
        "      <TimeZone>{}</TimeZone>\n      <OOBE>\n        <HideEULAPage>true</HideEULAPage>\n        \
         <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>\n        \
         <HideOnlineAccountScreens>true</HideOnlineAccountScreens>\n        \
         <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>\n        \
         <HideLocalAccountScreen>true</HideLocalAccountScreen>\n        <ProtectYourPC>3</ProtectYourPC>\n      \
         </OOBE>\n      <UserAccounts>\n        <LocalAccounts>\n          <LocalAccount wcm:action=\"add\">\n            \
         <Name>{account}</Name>\n            <DisplayName>{account}</DisplayName>\n            \
         <Group>Administrators</Group>\n            <Password><Value>{}</Value><PlainText>false</PlainText></Password>\n          \
         </LocalAccount>\n        </LocalAccounts>\n      </UserAccounts>\n      <AutoLogon>\n        \
         <Password><Value>{}</Value><PlainText>false</PlainText></Password>\n        \
         <Enabled>true</Enabled>\n        <LogonCount>999</LogonCount>\n        <Username>{account}</Username>\n      \
         </AutoLogon>\n",
        esc(a.time_zone),
        password.as_str(),
        password.as_str()
    );
    let oobe = component(
        "Microsoft-Windows-International-Core",
        &international(&lang, false),
    ) + &component("Microsoft-Windows-Shell-Setup", &shell);

    Ok(zeroize::Zeroizing::new(format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<unattend xmlns=\"urn:schemas-microsoft-com:unattend\" \
         xmlns:wcm=\"http://schemas.microsoft.com/WMIConfig/2002/State\">\n  <settings pass=\"windowsPE\">\n{pe}  </settings>\n  \
         <settings pass=\"specialize\">\n{specialize}  </settings>\n  <settings pass=\"oobeSystem\">\n{oobe}  </settings>\n</unattend>\n"
    )))
}

/// The specialize pass's commands (unescaped): `SetupComplete.cmd`, then the guest program
/// next to it (as [`GUEST_STAGED`]), then OOBE's "no network" allowance (the VM has none until the
/// install ends, so that OOBE never stops at an update). Each is at most [`MAX_COMMAND_PATH`] characters.
/// The second always exits 0: a failed copy of the guest program must not abort Windows Setup.
pub fn specialize_commands() -> [String; 3] {
    const DRIVES: &str = "D E F G H I J K L M N O P Q R S T U V W X Y Z";
    [
        format!(
            "cmd.exe /c for %d in ({DRIVES}) do @if exist %d:\\{SETUP_COMPLETE_FILE} \
             (mkdir C:\\Windows\\Setup\\Scripts 2>nul & copy /y %d:\\{SETUP_COMPLETE_FILE} C:\\Windows\\Setup\\Scripts\\SetupComplete.cmd)"
        ),
        format!(
            "cmd.exe /c (for %d in ({DRIVES}) do @if exist %d:\\{GUEST_FILE} \
             copy /y %d:\\{GUEST_FILE} C:\\Windows\\Setup\\Scripts\\{GUEST_STAGED}) & exit /b 0"
        ),
        "cmd.exe /c reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\OOBE \
         /v BypassNRO /t REG_DWORD /d 1 /f"
            .to_owned(),
    ]
}

/// `SetupComplete.cmd`: runs as SYSTEM after setup, before the first sign-in. Deletes the answer
/// file copies that setup leaves (they hold the encoded password and the key), writes the
/// automatic sign-in into Winlogon itself (owner, 2026-12-19: the password is then readable in
/// plain text by an administrator inside the VM) and drops its sign-in count, turns off
/// sleep, screen-off and the lock on wake so agents can always use the screen (owner,
/// 2026-12-18), installs the guest program for `account` (`crate::guest_tools::install_lines`:
/// the program, its logon task, no UAC prompt for administrators), tells the host that setup is
/// done (a guest-to-host key-value item), then deletes itself and the program's copy.
pub fn setup_complete(
    account: &str,
    password: &str,
) -> Result<zeroize::Zeroizing<String>, check::Invalid> {
    check::account(account)?;
    check::password(password, account)?;
    let mut lines: Vec<String> = [
        "@echo off",
        "del /f /q \"C:\\Windows\\Panther\\unattend.xml\" \"C:\\Windows\\Panther\\unattend-original.xml\" \
         \"C:\\Windows\\Panther\\autounattend.xml\" \"C:\\Windows\\Panther\\Unattend\\unattend.xml\" \
         \"C:\\Windows\\Panther\\Unattend\\autounattend.xml\" \"C:\\Windows\\System32\\Sysprep\\unattend.xml\" >nul 2>&1",
        "reg delete \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\" /v AutoLogonCount /f >nul 2>&1",
        "powercfg /change standby-timeout-ac 0 >nul 2>&1",
        "powercfg /change monitor-timeout-ac 0 >nul 2>&1",
        "powercfg /setacvalueindex SCHEME_CURRENT SUB_NONE CONSOLELOCK 0 >nul 2>&1",
        "powercfg /setactive SCHEME_CURRENT >nul 2>&1",
    ]
    .iter()
    .map(|l| (*l).to_owned())
    .collect();
    // The password goes through Base64: cmd gives many of its characters a meaning.
    let secret = encoded_password(password, "");
    lines.push(format!(
        "\"%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -NoProfile -NonInteractive -Command \
         \"$k='HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon';\
         Set-ItemProperty $k AutoAdminLogon '1';Set-ItemProperty $k DefaultUserName '{account}';\
         Set-ItemProperty $k DefaultDomainName '.';Set-ItemProperty $k DefaultPassword \
         ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{}')))\" >nul 2>&1",
        secret.as_str()
    ));
    // The guest program, when the specialize pass found it on the media. The account name
    // passed its check (letters, digits, `-_.`): nothing in it means anything to cmd.
    lines.push(format!("set \"AGT_USER={account}\""));
    lines.push(format!("set \"AGT_SRC=%~dp0{GUEST_STAGED}\""));
    lines.push("set AGT_FAIL=".into());
    lines.push(format!("if exist \"%~dp0{GUEST_STAGED}\" ("));
    lines.extend(crate::guest_tools::install_lines());
    // Setup's last steps sign the account out again: the guest program's minute task undoes it.
    lines.push(format!(
        r#"if not defined AGT_FAIL schtasks /Create /TN AgettalkAutoLogon /SC MINUTE /MO 1 /RU SYSTEM /RL HIGHEST /F /TR "\"%ProgramFiles%\agettalk-guest\agettalk-vm-guest.exe\" --keep-signed-in {account}" >nul 2>&1"#
    ));
    lines.push(format!("del /f /q \"%~dp0{GUEST_STAGED}\" >nul 2>&1"));
    lines.push(")".into());
    lines.push(format!(
        "reg add \"HKLM\\SOFTWARE\\Microsoft\\Virtual Machine\\Guest\" /v {DONE_KVP_NAME} /t REG_SZ /d {DONE_KVP_VALUE} /f >nul 2>&1"
    ));
    lines.push("del /f /q \"%~f0\" >nul 2>&1".into());
    lines.push(String::new());
    Ok(zeroize::Zeroizing::new(lines.join("\r\n")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer<'a>(key: Option<&'a str>, account: &'a str, password: &'a str) -> Answer<'a> {
        Answer {
            edition_index: 6,
            language: "ko-KR",
            time_zone: "Korea Standard Time",
            account,
            password,
            product_key: key,
        }
    }

    #[test]
    fn answer_file_has_the_choices_and_no_plain_password() {
        let xml = autounattend(&answer(None, "agent", "P&ss<w>rd'\"x")).unwrap();
        assert!(xml.contains("<Value>6</Value>"));
        assert!(xml.contains("<UILanguage>ko-KR</UILanguage>"));
        assert!(xml.contains("<InputLocale>0412:00000412</InputLocale>"));
        assert!(xml.contains("<TimeZone>Korea Standard Time</TimeZone>"));
        assert!(xml.contains("<Name>agent</Name>"));
        assert!(xml.contains("<PlainText>false</PlainText>"));
        assert!(xml.contains("<AutoLogon>"));
        assert!(xml.contains("<Username>agent</Username>"));
        assert!(!xml.contains("P&ss"));
        assert!(!xml.contains("ProductKey"));
        // The answer file's encoding of the password, as Windows SIM writes it.
        let expected = encoded_password("P&ss<w>rd'\"x", "Password");
        assert!(xml.contains(expected.as_str()));
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(expected.as_bytes())
            .unwrap();
        let units: Vec<u16> = decoded
            .chunks(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(String::from_utf16(&units).unwrap(), "P&ss<w>rd'\"xPassword");
        // Every `&` is an entity: the command line's `&` too.
        for (i, _) in xml.match_indices('&') {
            let rest = &xml[i..];
            assert!(
                ["&amp;", "&lt;", "&gt;", "&quot;", "&apos;"]
                    .iter()
                    .any(|e| rest.starts_with(e)),
                "{}",
                &rest[..rest.len().min(12)]
            );
        }
        assert!(xml.contains("2&gt;nul &amp; copy /y %d:\\AGTSETUP.CMD"));
    }

    #[test]
    fn keys_are_checked_and_written() {
        let xml = autounattend(&answer(
            Some("vk7jg-nphtm-c97jm-9mpgt-3v66t"),
            "agent",
            "longenough",
        ))
        .unwrap();
        assert!(xml.contains("<Key>VK7JG-NPHTM-C97JM-9MPGT-3V66T</Key>"));
        assert!(autounattend(&answer(Some("x</Key>"), "agent", "longenough")).is_err());
        assert!(autounattend(&answer(None, "bad name", "longenough")).is_err());
        assert!(
            autounattend(&Answer {
                time_zone: "x</TimeZone>",
                ..answer(None, "agent", "longenough")
            })
            .is_err()
        );
        assert_eq!(
            generic_key("Windows 11 Pro"),
            Some("W269N-WFGWX-YVC9B-4J6C9-T83GX")
        );
        assert_eq!(
            generic_key("Windows 11 Pro N"),
            Some("MH37W-N47XK-V7XM9-C7227-GCQG9")
        );
        assert_eq!(generic_key("Windows 11 Home"), None);
    }

    #[test]
    fn setup_complete_deletes_answer_copies_and_signals() {
        let s = setup_complete("agent", "longenough").unwrap();
        assert!(s.contains("Panther\\unattend.xml"));
        assert!(s.contains("Virtual Machine\\Guest\" /v AgettalkSetup"));
        assert!(s.contains("/v AutoLogonCount /f"));
        assert!(s.contains("Set-ItemProperty $k AutoAdminLogon '1'"));
        assert!(s.contains(encoded_password("longenough", "").as_str()));
        assert!(!s.contains("longenough"));
        assert!(s.contains("CONSOLELOCK 0"));
        assert!(s.ends_with("\r\n"));
        assert!(s.is_ascii());
        assert!(setup_complete("bad name", "longenough").is_err());
        assert!(setup_complete("a&b", "longenough").is_err());
    }

    /// Setup signs the account out again after `SetupComplete.cmd`: the minute task undoes that.
    #[test]
    fn setup_complete_keeps_the_account_signed_in() {
        let s = setup_complete("agent", "longenough").unwrap();
        let task = s.find("/TN AgettalkAutoLogon").unwrap();
        assert!(task < s.find("/v AgettalkSetup").unwrap());
        assert!(s.contains(r#"agettalk-vm-guest.exe\" --keep-signed-in agent""#));
    }

    /// The guest program goes in before the done signal (which ends the install and ejects
    /// the media), for the auto-signed-in account, through the shared install steps.
    #[test]
    fn setup_complete_installs_the_guest_program() {
        let s = setup_complete("agent", "longenough").unwrap();
        let start = s.find("if exist \"%~dp0agtguest.exe\" (\r\n").unwrap();
        let signal = s.find("/v AgettalkSetup").unwrap();
        assert!(start < signal);
        assert!(s.contains("set \"AGT_USER=agent\"\r\n"));
        assert!(s.contains("set \"AGT_SRC=%~dp0agtguest.exe\"\r\n"));
        let block = &s[start..signal];
        for line in crate::guest_tools::install_lines() {
            assert!(block.contains(&format!("\r\n{line}\r\n")), "{line}");
        }
        assert!(block.contains("del /f /q \"%~dp0agtguest.exe\""));
        assert!(block.contains(&format!(
            "Register-ScheduledTask -TaskName {}",
            crate::guest_proto::TASK_NAME
        )));
        assert!(block.contains("-ExecutionTimeLimit ([TimeSpan]::Zero)"));
        assert!(block.contains("-RunLevel Highest"));
        // Not at logon only: the first automatic sign-in may be before the registration.
        assert!(block.contains("-RepetitionInterval (New-TimeSpan -Minutes 1)"));
        assert!(block.contains("-Trigger @($t,$r)"));
        assert!(block.contains("ConsentPromptBehaviorAdmin /t REG_DWORD /d 0"));
        // SYSTEM has no one to start it for: the logon task does, at the auto sign-in.
        assert!(!s.contains("schtasks /Run"));
    }

    #[test]
    fn specialize_copies_both_files_within_setups_path_limit() {
        let cmds = specialize_commands();
        for c in &cmds {
            assert!(c.len() <= MAX_COMMAND_PATH, "{}: {c}", c.len());
        }
        assert!(
            cmds[0].contains(
                "copy /y %d:\\AGTSETUP.CMD C:\\Windows\\Setup\\Scripts\\SetupComplete.cmd"
            )
        );
        assert!(
            cmds[1].contains("copy /y %d:\\AGTGUEST.EXE C:\\Windows\\Setup\\Scripts\\agtguest.exe")
        );
        assert!(cmds[1].starts_with("cmd.exe /c (for %d in ("));
        assert!(cmds[1].ends_with("\\agtguest.exe) & exit /b 0"));
        let xml = autounattend(&answer(None, "agent", "longenough")).unwrap();
        assert!(xml.contains("<Order>1</Order>"));
        assert!(xml.contains("<Order>2</Order>"));
        assert!(xml.contains("<Order>3</Order>") && xml.contains("BypassNRO"));
        assert!(xml.contains("copy /y %d:\\AGTGUEST.EXE"));
    }
}
