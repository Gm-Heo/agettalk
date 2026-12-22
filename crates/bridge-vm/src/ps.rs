//! Running the fixed scripts of [`crate::scripts`] with Windows PowerShell from the system folder.
//!
//! Helper scripts get their data as JSON on standard input and answer with JSON on standard
//! output (both UTF-8). The script text goes in `-EncodedCommand` (Base64 of UTF-16LE), so no
//! quoting of the text is involved. The elevated scripts cannot get standard input (they are
//! started through the administrator prompt): their data is one Base64 literal in front of the
//! fixed text ([`elevated_parameters`]).

use base64::Engine;
use serde_json::Value;

use crate::scripts::{self, Script};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PsError {
    #[error("PowerShell could not be started: {0}")]
    NotStarted(String),
    #[error("{script} did not finish in time")]
    Timeout { script: &'static str },
    #[error("{script} failed: {detail}")]
    Failed {
        script: &'static str,
        detail: String,
    },
    #[error("{script} gave an answer that could not be read")]
    BadOutput { script: &'static str },
}

/// Runs one script with JSON input and returns its JSON output.
pub trait Runner {
    fn run(&mut self, script: &Script, input: &Value) -> Result<Value, PsError>;
}

/// The whole text of a helper script: [`scripts::MODULE_PATH`] first.
pub fn helper_text(script: &Script) -> String {
    format!(
        "{}{}{}{}{}",
        scripts::MODULE_PATH,
        scripts::PRELUDE,
        scripts::FOLDER_FUNCTIONS,
        scripts::FOLDER_DELETE_FUNCTIONS,
        script.body
    )
}

/// The whole text of a long-running worker script ([`scripts::DESKTOP_WORKER`]):
/// [`scripts::MODULE_PATH`] first, then [`scripts::WORKER_PRELUDE`] (line by line input).
pub fn worker_text(script: &Script) -> String {
    format!(
        "{}{}{}",
        scripts::MODULE_PATH,
        scripts::WORKER_PRELUDE,
        script.body
    )
}

/// PowerShell's `-EncodedCommand` form: Base64 of UTF-16LE.
pub fn encode(text: &str) -> String {
    let bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// The arguments for `powershell.exe` before the encoded script.
pub const BASE_ARGS: [&str; 7] = [
    "-NoLogo",
    "-NoProfile",
    "-NonInteractive",
    "-ExecutionPolicy",
    "Bypass",
    "-WindowStyle",
    "Hidden",
];

/// The whole parameter string for an elevated `powershell.exe`: the base arguments and
/// `-EncodedCommand` of `$d='<Base64 of the JSON data>';` + the fixed prelude + the script.
/// The literal holds only `A-Z a-z 0-9 + / =`, so it can't end its quotes.
pub fn elevated_parameters(script: &Script, data: &Value) -> String {
    format!(
        "{} -EncodedCommand {}",
        BASE_ARGS.join(" "),
        encode(&elevated_text(script, data))
    )
}

/// The whole text of an elevated script: [`scripts::MODULE_PATH`] first, then the data literal,
/// the prelude, the folder functions, the body and the exit. The delete functions
/// ([`scripts::FOLDER_DELETE_FUNCTIONS`]) only for a body that calls `Remove-VmFolder`.
pub fn elevated_text(script: &Script, data: &Value) -> String {
    let json = data.to_string();
    let literal = base64::engine::general_purpose::STANDARD.encode(json.as_bytes());
    debug_assert!(
        literal
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    );
    format!(
        "{}$d='{literal}';\n{}{}{}{}{}",
        scripts::MODULE_PATH,
        scripts::ELEVATED_PRELUDE,
        scripts::FOLDER_FUNCTIONS,
        if script.body.contains("Remove-VmFolder") {
            scripts::FOLDER_DELETE_FUNCTIONS
        } else {
            ""
        },
        script.body,
        scripts::ELEVATED_END
    )
}

/// The system PowerShell's module folder, for the `PSModulePath` of the processes started here.
#[cfg(windows)]
pub fn system_module_path() -> Result<std::path::PathBuf, String> {
    crate::win::system_program(r"WindowsPowerShell\v1.0\Modules")
}

/// The last JSON value on standard output.
pub fn parse_output(script: &Script, stdout: &[u8]) -> Result<Value, PsError> {
    let text = String::from_utf8_lossy(stdout);
    let line = text
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .ok_or(PsError::BadOutput {
            script: script.name,
        })?;
    serde_json::from_str(line.trim()).map_err(|_| PsError::BadOutput {
        script: script.name,
    })
}

/// A short, single-line reason from standard error (at most 200 characters).
pub fn error_detail(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("#< CLIXML") && !l.starts_with('<'))
        .unwrap_or("no detail");
    line.chars().filter(|c| !c.is_control()).take(200).collect()
}

/// The real runner: `<system folder>\WindowsPowerShell\v1.0\powershell.exe`, never one from
/// `PATH`. Each run has a time limit; past it the process is killed.
#[cfg(windows)]
pub struct SystemPowerShell {
    pub timeout: std::time::Duration,
}

#[cfg(windows)]
impl Runner for SystemPowerShell {
    fn run(&mut self, script: &Script, input: &Value) -> Result<Value, PsError> {
        use std::io::{Read, Write};
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let exe = crate::win::system_program(r"WindowsPowerShell\v1.0\powershell.exe")
            .map_err(PsError::NotStarted)?;
        let mut child = Command::new(exe)
            .args(BASE_ARGS)
            .arg("-EncodedCommand")
            .arg(encode(&helper_text(script)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW)
            // Only the system modules, also before the script's own first statement.
            .env(
                "PSModulePath",
                system_module_path().map_err(PsError::NotStarted)?,
            )
            .spawn()
            .map_err(|e| PsError::NotStarted(e.to_string()))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(input.to_string().as_bytes());
        }
        let mut out_pipe = child.stdout.take();
        let mut err_pipe = child.stderr.take();
        let out = std::thread::spawn(move || {
            let mut v = Vec::new();
            if let Some(p) = out_pipe.as_mut() {
                let _ = p.take(1 << 20).read_to_end(&mut v);
            }
            v
        });
        let err = std::thread::spawn(move || {
            let mut v = Vec::new();
            if let Some(p) = err_pipe.as_mut() {
                let _ = p.take(64 << 10).read_to_end(&mut v);
            }
            v
        });
        let deadline = std::time::Instant::now() + self.timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break s,
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(PsError::Timeout {
                        script: script.name,
                    });
                }
            }
        };
        let stdout = out.join().unwrap_or_default();
        let stderr = err.join().unwrap_or_default();
        if !status.success() {
            return Err(PsError::Failed {
                script: script.name,
                detail: error_detail(&stderr),
            });
        }
        parse_output(script, &stdout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn encode_is_utf16le_base64() {
        assert_eq!(encode("ab"), "YQBiAA==");
    }

    #[test]
    fn elevated_data_is_a_base64_literal_only() {
        let data = json!({"source": "C:\\Users\\x';Remove-Item C:\\ -Recurse;'\\agettalk-vm-helper.exe", "sid": "S-1-5-21-1-2-3-1001"});
        let params = elevated_parameters(&scripts::INSTALL_HELPER, &data);
        assert!(params.starts_with("-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand "));
        let enc = params.rsplit(' ').next().unwrap();
        let raw = base64::engine::general_purpose::STANDARD
            .decode(enc)
            .unwrap();
        let units: Vec<u16> = raw
            .chunks(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let text = String::from_utf16(&units).unwrap();
        let mut lines = text.lines();
        assert_eq!(lines.next().unwrap(), scripts::MODULE_PATH.trim_end());
        let first = lines.next().unwrap();
        assert!(first.starts_with("$d='") && first.ends_with("';"));
        let literal = &first[4..first.len() - 2];
        assert!(
            literal
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        );
        assert!(!text.contains("Remove-Item C:\\ -Recurse"));
        assert!(text.ends_with(&format!(
            "{}{}",
            scripts::INSTALL_HELPER.body,
            scripts::ELEVATED_END
        )));
        assert!(helper_text(&scripts::START).starts_with(scripts::MODULE_PATH));
        // Well below the 32767-character command line limit.
        eprintln!("elevated install parameters: {} characters", params.len());
        assert!(params.len() < 20_000, "{}", params.len());
        for s in [scripts::REMOVE_HELPER, scripts::DELETE_VM] {
            let n = elevated_parameters(&s, &data).len();
            eprintln!("elevated {} parameters: {n} characters", s.name);
            assert!(n < 20_000, "{}: {n}", s.name);
        }
    }

    #[test]
    fn output_and_errors() {
        let s = &scripts::START;
        assert_eq!(
            parse_output(s, b"\r\n{\"ok\":true}\r\n").unwrap(),
            json!({"ok": true})
        );
        assert!(parse_output(s, b"").is_err());
        assert!(parse_output(s, b"not json").is_err());
        assert_eq!(
            error_detail(b"#< CLIXML\r\n<Objs/>\r\nthe VM is gone\r\n"),
            "the VM is gone"
        );
        assert_eq!(error_detail(&b"x".repeat(500)).len(), 200);
    }
}

/// Run by hand (`cargo test -p bridge-vm -- --ignored`): they start the system's PowerShell, but
/// only to parse the scripts and to read the PC's state (no change).
#[cfg(all(test, windows))]
mod system_tests {
    use super::*;
    use serde_json::json;

    const PARSE: Script = Script {
        name: "parse check",
        body: r#"$t=$null;$e=$null
[void][Management.Automation.Language.Parser]::ParseInput([string]$in.text,[ref]$t,[ref]$e)
Out-Json @{errors=@($e|ForEach-Object{$_.Message})}
"#,
    };

    #[test]
    #[ignore = "starts the system PowerShell"]
    fn a_thrown_error_reaches_the_detail() {
        let mut runner = SystemPowerShell {
            timeout: std::time::Duration::from_secs(60),
        };
        for (body, part) in [
            ("throw '드라이브 is not safe'\n", "드라이브 is not safe"),
            (
                "try{throw 'rethrown'}catch{throw}finally{$x=1}\n",
                "rethrown",
            ),
            (
                "Get-Item -LiteralPath 'C:\\no-such-agettalk-item'\n",
                "no-such-agettalk-item",
            ),
        ] {
            let script = Script {
                name: "throw check",
                body,
            };
            match runner.run(&script, &json!({})) {
                Err(PsError::Failed { detail, .. }) => {
                    assert!(detail.contains(part), "{detail}")
                }
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    #[ignore = "starts the system PowerShell"]
    fn system_drive_roots_pass_the_parent_check() {
        let mut runner = SystemPowerShell {
            timeout: std::time::Duration::from_secs(60),
        };
        let script = Script {
            name: "parent check",
            body: r#"$n=@()
foreach($x in [IO.DriveInfo]::GetDrives()){if($x.DriveType -eq 'Fixed' -and $x.IsReady -and @('NTFS','ReFS') -contains $x.DriveFormat){Test-ParentSafe $x.Name;$n+=$x.Name}}
Out-Json @{drives=$n}
"#,
        };
        let v = runner.run(&script, &json!({})).unwrap();
        eprintln!("{v}");
    }

    #[test]
    #[ignore = "starts the system PowerShell"]
    fn every_script_parses() {
        let mut runner = SystemPowerShell {
            timeout: std::time::Duration::from_secs(60),
        };
        let all = [
            scripts::HOST_CHECK,
            scripts::PREPARE_ROOT,
            scripts::ISO_INFO,
            scripts::DISMOUNT,
            scripts::CREATE_VM,
            scripts::FIND_VM,
            scripts::BOOT_KEYS,
            scripts::VM_STATE,
            scripts::EJECT,
            scripts::CONNECT_NETWORK,
            scripts::ATTACH_TOOLS,
            scripts::EJECT_TOOLS,
            scripts::START,
            scripts::STOP,
        ];
        for s in all {
            let v = runner
                .run(&PARSE, &json!({ "text": helper_text(&s) }))
                .unwrap();
            assert_eq!(v["errors"], json!([]), "{}", s.name);
        }
        // The PowerShell commands of the guest-side install (INSTALL.CMD, SetupComplete.cmd).
        let cmd = crate::guest_tools::install_cmd();
        let commands: Vec<&str> = cmd
            .lines()
            .filter_map(|l| l.split(" -Command \"").nth(1))
            .map(|c| c.strip_suffix('"').unwrap())
            .collect();
        assert_eq!(commands.len(), 2);
        for c in commands {
            let v = runner.run(&PARSE, &json!({ "text": c })).unwrap();
            assert_eq!(v["errors"], json!([]), "{c}");
        }
        let worker = worker_text(&scripts::DESKTOP_WORKER);
        let v = runner.run(&PARSE, &json!({ "text": worker })).unwrap();
        assert_eq!(v["errors"], json!([]), "desktop worker");
        for s in [
            scripts::INSTALL_HELPER,
            scripts::REMOVE_HELPER,
            scripts::DELETE_VM,
        ] {
            let text = elevated_text(&s, &json!({}));
            let v = runner.run(&PARSE, &json!({ "text": text })).unwrap();
            assert_eq!(v["errors"], json!([]), "{}", s.name);
        }
    }

    /// Every command the scripts use resolves with only the system module folder, from a module
    /// in that folder (or the engine itself), and nothing of the user's folders is searched.
    #[test]
    #[ignore = "starts the system PowerShell"]
    fn every_command_resolves_from_the_system_modules_only() {
        const RESOLVE: Script = Script {
            name: "resolve check",
            body: r#"$out=@()
foreach($n in $in.names){$c=Get-Command -Name $n -ErrorAction SilentlyContinue|Select-Object -First 1
$base='';if($c -and $c.Module){$base=[string]$c.Module.ModuleBase}
$out+=@{name=$n;found=[bool]$c;base=$base}}
Out-Json @{path=$env:PSModulePath;commands=$out}
"#,
        };
        let names = [
            "Get-ItemProperty",
            "Get-CimInstance",
            "Get-Service",
            "Get-Item",
            "Get-Acl",
            "Set-Acl",
            "New-Item",
            "Test-Path",
            "Get-ChildItem",
            "Mount-DiskImage",
            "Get-Volume",
            "Get-AuthenticodeSignature",
            "Get-WindowsImage",
            "Dismount-DiskImage",
            "Get-VM",
            "New-VHD",
            "New-VM",
            "Set-VM",
            "Get-VMSwitch",
            "Connect-VMNetworkAdapter",
            "Set-VMFirmware",
            "Set-VMKeyProtector",
            "Enable-VMTPM",
            "Get-VMIntegrationService",
            "Disable-VMIntegrationService",
            "Add-VMDvdDrive",
            "Grant-VMConnectAccess",
            "Remove-VM",
            "Remove-Item",
            "Start-VM",
            "Stop-VM",
            "Invoke-CimMethod",
            "Get-Date",
            "Start-Sleep",
            "Where-Object",
            "Get-VMHardDiskDrive",
            "Select-Object",
            "Get-VMDvdDrive",
            "Set-VMDvdDrive",
            "Stop-Service",
            "Start-Service",
            "Copy-Item",
            "Get-FileHash",
            "Move-Item",
            "Set-ItemProperty",
            "New-Service",
            "Get-Content",
            "ConvertFrom-Json",
            "ConvertTo-Json",
            "Out-Null",
            "Join-Path",
            "ForEach-Object",
            "New-Object",
            "Get-CimAssociatedInstance",
        ];
        let v = SystemPowerShell {
            timeout: std::time::Duration::from_secs(120),
        }
        .run(&RESOLVE, &json!({ "names": names.to_vec() }))
        .unwrap();
        let system = system_module_path().unwrap();
        let system = system.to_string_lossy().to_ascii_lowercase();
        assert_eq!(v["path"].as_str().unwrap().to_ascii_lowercase(), system);
        for c in v["commands"].as_array().unwrap() {
            assert_eq!(c["found"], json!(true), "{c}");
            let base = c["base"].as_str().unwrap().to_ascii_lowercase();
            let windir = system.split("\\system32").next().unwrap().to_owned();
            assert!(
                base.is_empty() || base.starts_with(&system) || base.starts_with(&windir),
                "{c}"
            );
        }
    }

    /// The worker's WMI names ([`scripts::WMI_METHODS`], and the properties it reads) against this
    /// PC's Hyper-V classes (`Get-CimClass`, read only; needs Hyper-V).
    #[test]
    #[ignore = "starts the system PowerShell and reads Hyper-V's WMI classes"]
    fn wmi_names_match_this_pc() {
        const CLASSES: Script = Script {
            name: "WMI class check",
            body: r#"$ns='root\virtualization\v2';$out=@()
foreach($m in $in.methods){$k=Get-CimClass -Namespace $ns -ClassName ([string]$m.class)
$x=$k.CimClassMethods|Where-Object{$_.Name -ceq [string]$m.method}|Select-Object -First 1
$ins=@();$req=@();if($x){foreach($p in $x.Parameters){$q=@($p.Qualifiers|ForEach-Object{$_.Name.ToLowerInvariant()})
if($q -contains 'in'){$ins+=[string]$p.Name;if($q -contains 'required'){$req+=[string]$p.Name}}}}
$out+=@{class=[string]$m.class;method=[string]$m.method;found=[bool]$x;ins=$ins;required=$req}}
$props=@()
foreach($p in $in.props){$k=Get-CimClass -Namespace $ns -ClassName ([string]$p.class)
$props+=@{class=[string]$p.class;name=[string]$p.name;found=[bool]($k.CimClassProperties|Where-Object{$_.Name -ceq [string]$p.name})}}
Out-Json @{methods=$out;props=$props}
"#,
        };
        let methods: Vec<_> = scripts::WMI_METHODS
            .iter()
            .map(|(c, m, _)| json!({"class": c, "method": m}))
            .collect();
        let props: Vec<_> = [
            ("Msvm_ComputerSystem", "Name"),
            ("Msvm_ComputerSystem", "ElementName"),
            ("Msvm_ComputerSystem", "EnabledState"),
            ("Msvm_VideoHead", "CurrentHorizontalResolution"),
            ("Msvm_VideoHead", "CurrentVerticalResolution"),
            ("Msvm_VirtualSystemSettingData", "VirtualSystemType"),
            ("Msvm_KvpExchangeComponent", "GuestExchangeItems"),
            ("Msvm_KvpExchangeComponent", "SystemName"),
            ("Msvm_Keyboard", "SystemName"),
        ]
        .iter()
        .map(|(c, n)| json!({"class": c, "name": n}))
        .collect();
        let v = SystemPowerShell {
            timeout: std::time::Duration::from_secs(120),
        }
        .run(&CLASSES, &json!({"methods": methods, "props": props}))
        .unwrap();
        eprintln!("{v}");
        let names = |x: &serde_json::Value| -> Vec<String> {
            let mut v: Vec<String> = x
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|s| s.as_str().map(str::to_owned))
                        .collect()
                })
                .or_else(|| x.as_str().map(|s| vec![s.to_owned()]))
                .unwrap_or_default();
            v.sort();
            v
        };
        for ((class, method, params), got) in scripts::WMI_METHODS
            .iter()
            .zip(v["methods"].as_array().unwrap())
        {
            assert_eq!(got["found"], json!(true), "{class}.{method}");
            let mut want: Vec<String> = params.iter().map(|s| (*s).to_owned()).collect();
            want.sort();
            assert_eq!(names(&got["ins"]), want, "{class}.{method} inputs");
            // Every required input is passed (the table passes all inputs).
            for r in names(&got["required"]) {
                assert!(want.contains(&r), "{class}.{method} needs {r}");
            }
        }
        for p in v["props"].as_array().unwrap() {
            assert_eq!(p["found"], json!(true), "{p}");
        }
    }

    #[test]
    #[ignore = "starts the system PowerShell"]
    fn host_check_reads_this_pc() {
        let c = crate::host::check().unwrap();
        eprintln!("{c:?} -> {:?}", c.hyper_v());
        assert!(!c.edition.is_empty());
        assert!(c.ram_mb > 0);
    }
}
