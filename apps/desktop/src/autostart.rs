//! Starting the Bridge when the owner signs in to Windows (B1): **per user, opt-in**, from a
//! checkbox on the activity screen. It is one value under
//! `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` that starts `agettalk-bridge.exe` from
//! this GUI's own folder ([`crate::launch::bridge_exe`]). Never a service, never a scheduled task,
//! never a password: the Bridge starts like the Start Menu shortcut does, in the owner's session.
//! Unchecking the box deletes the value; so does the uninstaller (`installers/windows/agettalk.iss`).
//!
//! The registry is behind [`RunKey`], so the tests use a fake and never write the real one.
//! Other platforms have no backend: the checkbox is not shown there.

use std::io;
use std::path::Path;

/// The key under `HKEY_CURRENT_USER`.
pub const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
/// The value's name. The uninstaller deletes the same name.
pub const VALUE_NAME: &str = "AGETTALK Bridge";

/// Shown with the checkbox: what it does and what it does not.
pub const AUTOSTART_NOTES: [&str; 3] = [
    "이 Windows 계정으로 로그인하면 Bridge를 시작합니다(이 사용자만, 서비스 아님, 암호 저장 없음).",
    "PC가 절전·최대 절전 모드이거나 노트북 덮개를 닫으면 Bridge도 멈춥니다. 휴대폰에서 쓰려면 전원 설정에서 절전을 끄세요.",
    "로그인하기 전에는 시작하지 않습니다. 끄면 이 설정을 바로 지우며, 프로그램을 제거할 때도 지웁니다.",
];

/// The one value this module reads and writes. A fake in the tests.
pub trait RunKey {
    /// The value's text, `None` if there is none.
    fn get(&self) -> io::Result<Option<String>>;
    fn set(&self, value: &str) -> io::Result<()>;
    /// No value is not an error.
    fn delete(&self) -> io::Result<()>;
}

/// What the value says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoStart {
    Off,
    /// It starts this install's Bridge.
    On,
    /// It starts something else (an older install's folder, or edited by hand): shown as off
    /// with a note; checking the box writes this install's command.
    Other,
}

/// The command line for `exe`: the path in quotes, nothing else. `None` for a path that can't be
/// written that way (a quote in it, not absolute, or a `\\?\` path that has no plain form).
pub fn command_line(exe: &Path) -> Option<String> {
    let text = exe.to_str()?;
    // `canonicalize` gives `\\?\C:\...`: the Run key wants the plain form.
    let plain = match text.strip_prefix(r"\\?\") {
        Some(rest) if rest.starts_with(r"UNC\") => return None,
        Some(rest) => rest,
        None => text,
    };
    if plain.contains('"') || !Path::new(plain).is_absolute() || plain.chars().any(char::is_control)
    {
        return None;
    }
    Some(format!("\"{plain}\""))
}

/// The state for this install's `exe`.
pub fn state(key: &dyn RunKey, exe: &Path) -> io::Result<AutoStart> {
    let Some(value) = key.get()? else {
        return Ok(AutoStart::Off);
    };
    Ok(match command_line(exe) {
        Some(ours) if value.trim().eq_ignore_ascii_case(&ours) => AutoStart::On,
        _ => AutoStart::Other,
    })
}

/// Turn it on (this install's command) or off (the value deleted).
pub fn set(key: &dyn RunKey, exe: &Path, on: bool) -> io::Result<()> {
    if !on {
        return key.delete();
    }
    let Some(line) = command_line(exe) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the Bridge's path can't be written to the Run key",
        ));
    };
    key.set(&line)
}

/// The real value under `HKEY_CURRENT_USER`.
#[cfg(windows)]
pub struct RegistryRunKey;

#[cfg(windows)]
mod registry {
    use std::io;

    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_SZ, RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW,
    };

    use super::{RUN_SUBKEY, RegistryRunKey, RunKey, VALUE_NAME};

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn error(code: u32) -> io::Error {
        io::Error::from_raw_os_error(i32::try_from(code).unwrap_or(i32::MAX))
    }

    /// Longest value read back, in UTF-16 units (a path in quotes is far shorter).
    const MAX_UNITS: usize = 4096;

    impl RunKey for RegistryRunKey {
        #[allow(unsafe_code)]
        fn get(&self) -> io::Result<Option<String>> {
            let (key, name) = (wide(RUN_SUBKEY), wide(VALUE_NAME));
            let mut buf = vec![0u16; MAX_UNITS];
            let mut bytes = u32::try_from(buf.len() * 2).unwrap_or(u32::MAX);
            // SAFETY: both names end with NUL; `buf` is writable for `bytes` bytes, which the
            // call updates to the length it wrote.
            let r = unsafe {
                RegGetValueW(
                    HKEY_CURRENT_USER,
                    key.as_ptr(),
                    name.as_ptr(),
                    RRF_RT_REG_SZ,
                    std::ptr::null_mut(),
                    buf.as_mut_ptr().cast(),
                    &mut bytes,
                )
            };
            if r == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            if r != ERROR_SUCCESS {
                return Err(error(r));
            }
            let units = (bytes as usize / 2).min(buf.len());
            let text = &buf[..units];
            let text = text.strip_suffix(&[0]).unwrap_or(text);
            Ok(Some(String::from_utf16_lossy(text)))
        }

        #[allow(unsafe_code)]
        fn set(&self, value: &str) -> io::Result<()> {
            let (key, name, data) = (wide(RUN_SUBKEY), wide(VALUE_NAME), wide(value));
            let bytes = u32::try_from(data.len() * 2)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too long"))?;
            // SAFETY: NUL-terminated names; `data` is `bytes` bytes of a NUL-terminated string.
            let r = unsafe {
                RegSetKeyValueW(
                    HKEY_CURRENT_USER,
                    key.as_ptr(),
                    name.as_ptr(),
                    REG_SZ,
                    data.as_ptr().cast(),
                    bytes,
                )
            };
            if r == ERROR_SUCCESS {
                Ok(())
            } else {
                Err(error(r))
            }
        }

        #[allow(unsafe_code)]
        fn delete(&self) -> io::Result<()> {
            let (key, name) = (wide(RUN_SUBKEY), wide(VALUE_NAME));
            // SAFETY: NUL-terminated names.
            let r = unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr()) };
            if r == ERROR_SUCCESS || r == ERROR_FILE_NOT_FOUND {
                Ok(())
            } else {
                Err(error(r))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::path::PathBuf;

    use super::*;

    /// A fake Run key: never the real registry.
    #[derive(Default)]
    struct FakeKey {
        value: RefCell<Option<String>>,
        fail: bool,
    }

    impl RunKey for FakeKey {
        fn get(&self) -> io::Result<Option<String>> {
            Ok(self.value.borrow().clone())
        }
        fn set(&self, value: &str) -> io::Result<()> {
            if self.fail {
                return Err(io::Error::other("denied"));
            }
            *self.value.borrow_mut() = Some(value.to_owned());
            Ok(())
        }
        fn delete(&self) -> io::Result<()> {
            *self.value.borrow_mut() = None;
            Ok(())
        }
    }

    fn exe() -> PathBuf {
        PathBuf::from(r"C:\Users\me\AppData\Local\Programs\agettalk\agettalk-bridge.exe")
    }

    #[cfg(windows)]
    #[test]
    fn the_command_line_is_the_quoted_plain_path() {
        assert_eq!(
            command_line(&exe()).as_deref(),
            Some(r#""C:\Users\me\AppData\Local\Programs\agettalk\agettalk-bridge.exe""#)
        );
        let verbatim = PathBuf::from(r"\\?\C:\Program Files\agettalk\agettalk-bridge.exe");
        assert_eq!(
            command_line(&verbatim).as_deref(),
            Some(r#""C:\Program Files\agettalk\agettalk-bridge.exe""#)
        );
        assert_eq!(
            command_line(Path::new(r"\\?\UNC\server\share\agettalk-bridge.exe")),
            None
        );
        assert_eq!(command_line(Path::new("agettalk-bridge.exe")), None);
        assert_eq!(
            command_line(Path::new("C:\\a\"b\\agettalk-bridge.exe")),
            None
        );
    }

    #[cfg(windows)]
    #[test]
    fn on_writes_the_value_and_off_deletes_it() {
        let key = FakeKey::default();
        assert_eq!(state(&key, &exe()).unwrap(), AutoStart::Off);
        set(&key, &exe(), true).unwrap();
        assert_eq!(
            key.value.borrow().as_deref(),
            Some(r#""C:\Users\me\AppData\Local\Programs\agettalk\agettalk-bridge.exe""#)
        );
        assert_eq!(state(&key, &exe()).unwrap(), AutoStart::On);
        // Another install's value is not ours.
        *key.value.borrow_mut() = Some(r#""D:\old\agettalk-bridge.exe""#.to_owned());
        assert_eq!(state(&key, &exe()).unwrap(), AutoStart::Other);
        set(&key, &exe(), false).unwrap();
        assert_eq!(*key.value.borrow(), None);
        // Deleting what isn't there is fine.
        set(&key, &exe(), false).unwrap();
    }

    #[test]
    fn a_refused_write_is_an_error_and_nothing_else() {
        let key = FakeKey {
            fail: true,
            ..FakeKey::default()
        };
        assert!(set(&key, &exe(), true).is_err());
        assert_eq!(*key.value.borrow(), None);
    }

    #[test]
    fn the_notes_say_no_service_no_password_and_sleep() {
        let all = AUTOSTART_NOTES.join(" ");
        assert!(all.contains("서비스 아님"));
        assert!(all.contains("암호 저장 없음"));
        assert!(all.contains("절전"));
        assert_eq!(VALUE_NAME, "AGETTALK Bridge");
    }

    /// The uninstaller deletes the same value under the same key.
    #[test]
    fn the_uninstaller_deletes_the_same_value() {
        let iss = include_str!("../../../installers/windows/agettalk.iss");
        assert!(iss.contains(&format!("AutoStartValue = '{VALUE_NAME}';")));
        assert!(iss.contains(&format!("RunKey = '{RUN_SUBKEY}';")));
        assert!(iss.contains("RemoveAutoStart();"));
    }
}
