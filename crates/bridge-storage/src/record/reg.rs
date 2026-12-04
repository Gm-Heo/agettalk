//! The few registry calls needed here, and the Windows [`SlotBackend`]: the slots are the values
//! `A` and `B` of `HKCU\Software\<root>\<path id>`. Errors are Windows error codes. Only
//! `ERROR_FILE_NOT_FOUND` counts as "does not exist".

use super::{RecordError, RecordRoot, SOFTWARE, SlotBackend, SlotName, Stored};
use crate::acl::{self, Object, PathId, Sid};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_DATA, ERROR_KEY_DELETED,
    ERROR_MORE_DATA, ERROR_SUCCESS,
};
use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION};
use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_CREATE_SUB_KEY, KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE,
    REG_BINARY, REG_OPTION_NON_VOLATILE, REG_OPTION_OPEN_LINK, RegCloseKey, RegCreateKeyExW,
    RegDeleteValueW, RegEnumValueW, RegFlushKey, RegGetKeySecurity, RegOpenKeyExW,
    RegQueryInfoKeyW, RegQueryValueExW, RegSetValueExW,
};

/// An open key. Never a predefined one, so closing it is always right.
pub struct Key(pub(super) HKEY);

// SAFETY: a registry handle belongs to the process, not to a thread, and `Key` is its only
// owner. It is not `Sync`, so it is never used by two threads at once.
#[allow(unsafe_code)]
unsafe impl Send for Key {}

impl Drop for Key {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: `self.0` is an open handle that we own, and it is closed only here.
        unsafe { RegCloseKey(self.0) };
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Value {
    Absent,
    TooLarge,
    Data { kind: u32, data: Vec<u8> },
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn check(code: u32) -> Result<(), u32> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(code)
    }
}

pub fn show<'a>(names: impl Iterator<Item = &'a str>) -> String {
    names.fold(format!(r"HKCU\{SOFTWARE}"), |path, n| path + "\\" + n)
}

impl Key {
    /// Open one key below `parent` (or HKCU). A symbolic link is opened itself, never
    /// followed.
    #[allow(unsafe_code)]
    pub fn open(parent: Option<&Self>, name: &str, access: u32) -> Result<Option<Self>, u32> {
        let name = wide(name);
        let mut key = null_mut();
        // SAFETY: the parent is predefined or kept open by `parent`. `name` is NUL-terminated
        // and outlives the call, and `key` is writable.
        let code = unsafe {
            RegOpenKeyExW(
                parent.map_or(HKEY_CURRENT_USER, |p| p.0),
                name.as_ptr(),
                REG_OPTION_OPEN_LINK,
                access,
                &mut key,
            )
        };
        match code {
            ERROR_SUCCESS => Ok(Some(Self(key))),
            ERROR_FILE_NOT_FOUND => Ok(None),
            code => Err(code),
        }
    }

    /// Create one key below this one. It inherits this key's ACL. The handle is dropped: the
    /// caller opens the key again with [`Self::open`], which does not follow links.
    ///
    /// `RegCreateKeyExW` is documented to need `KEY_CREATE_SUB_KEY` on the parent, but also to
    /// check the parent's ACL instead of the rights of the handle. A read-only handle really
    /// is enough; a test shows that. Still, ask for the documented right, and only here:
    /// reading must not need it. An empty name opens the same key again, not the same path, so
    /// the key that was checked cannot be swapped.
    #[allow(unsafe_code)]
    fn create(&self, name: &str) -> Result<(), u32> {
        let parent = Self::open(Some(self), "", KEY_CREATE_SUB_KEY)?;
        let parent = parent.ok_or(ERROR_FILE_NOT_FOUND)?;
        let name = wide(name);
        let mut key = null_mut();
        // SAFETY: `parent` stays open during the call. `name` is NUL-terminated and outlives
        // the call, `key` is writable, and the optional pointers are null.
        check(unsafe {
            RegCreateKeyExW(
                parent.0,
                name.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                READ_CONTROL,
                null(),
                &mut key,
                null_mut(),
            )
        })?;
        drop(Self(key));
        Ok(())
    }

    /// Read a value of at most `max` bytes. The buffer only grows, up to that limit, so a
    /// value that changes between two calls cannot overflow it or loop forever.
    #[allow(unsafe_code)]
    pub fn value(&self, name: &str, max: usize) -> Result<Value, u32> {
        let name = wide(name);
        let mut data = vec![0u8; max.min(512)];
        loop {
            let (mut kind, mut len) = (0, data.len() as u32);
            // SAFETY: `self` keeps the key open. `name` is NUL-terminated, `data` is writable
            // for `len` bytes, and `kind` and `len` are writable.
            let code = unsafe {
                RegQueryValueExW(
                    self.0,
                    name.as_ptr(),
                    null(),
                    &mut kind,
                    data.as_mut_ptr(),
                    &mut len,
                )
            };
            let len = len as usize;
            match code {
                ERROR_SUCCESS if len <= data.len() => {
                    data.truncate(len);
                    return Ok(Value::Data { kind, data });
                }
                ERROR_SUCCESS => return Err(ERROR_INVALID_DATA),
                ERROR_FILE_NOT_FOUND => return Ok(Value::Absent),
                ERROR_MORE_DATA if data.len() >= max => return Ok(Value::TooLarge),
                ERROR_MORE_DATA => data.resize(len.max(data.len() * 2).min(max), 0),
                code => return Err(code),
            }
        }
    }

    #[allow(unsafe_code)]
    pub fn set_value(&self, name: &str, data: &[u8]) -> Result<(), u32> {
        let name = wide(name);
        let len = u32::try_from(data.len()).map_err(|_| ERROR_INVALID_DATA)?;
        // SAFETY: `self` keeps the key open. `name` is NUL-terminated, `data` is readable for
        // `len` bytes, and both outlive the call.
        check(unsafe { RegSetValueExW(self.0, name.as_ptr(), 0, REG_BINARY, data.as_ptr(), len) })
    }

    /// Also succeeds if the value does not exist.
    #[allow(unsafe_code)]
    pub fn delete_value(&self, name: &str) -> Result<(), u32> {
        let name = wide(name);
        // SAFETY: `self` keeps the key open; `name` is NUL-terminated and outlives the call.
        match unsafe { RegDeleteValueW(self.0, name.as_ptr()) } {
            ERROR_FILE_NOT_FOUND => Ok(()),
            code => check(code),
        }
    }

    /// The number of subkeys, and the names of all values. Fails if they change while they are
    /// listed. Needs `KEY_QUERY_VALUE`.
    #[allow(unsafe_code)]
    pub fn contents(&self) -> Result<(u32, Vec<String>), u32> {
        let (mut subkeys, mut values, mut longest) = (0u32, 0u32, 0u32);
        // SAFETY: `self` keeps the key open, the three counts are writable, and every other
        // pointer is null, which the function allows.
        check(unsafe {
            RegQueryInfoKeyW(
                self.0,
                null_mut(),
                null_mut(),
                null(),
                &mut subkeys,
                null_mut(),
                null_mut(),
                &mut values,
                &mut longest,
                null_mut(),
                null_mut(),
                null_mut(),
            )
        })?;
        let mut names = Vec::new();
        for index in 0..values {
            // The length is in characters, without the terminating NUL.
            let mut name = vec![0u16; longest as usize + 1];
            let mut len = name.len() as u32;
            // SAFETY: `name` is writable for `len` characters, `len` is writable, and the
            // optional pointers are null.
            let code = unsafe {
                RegEnumValueW(
                    self.0,
                    index,
                    name.as_mut_ptr(),
                    &mut len,
                    null(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            // `ERROR_NO_MORE_ITEMS` and `ERROR_MORE_DATA`: fewer values, or a longer name, than
            // a moment ago. It changed, which is an error like any other.
            if code != ERROR_SUCCESS {
                return Err(code);
            }
            names.push(String::from_utf16_lossy(&name[..len as usize]));
        }
        Ok((subkeys, names))
    }

    /// Returns only after the whole hive was written to its file.
    #[allow(unsafe_code)]
    pub fn flush(&self) -> Result<(), u32> {
        // SAFETY: `self` keeps the key open.
        check(unsafe { RegFlushKey(self.0) })
    }

    /// Owner and DACL. Same growing buffer as in [`Self::value`]; `u32` keeps it aligned.
    #[allow(unsafe_code)]
    pub fn security(&self) -> Result<Vec<u8>, u32> {
        let mut buf = vec![0u32; 128];
        while buf.len() <= 64 * 1024 {
            let mut len = (buf.len() * 4) as u32;
            // SAFETY: `self` keeps the key open, `buf` is writable for `len` bytes, and `len`
            // is writable.
            let code = unsafe {
                RegGetKeySecurity(
                    self.0,
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                    buf.as_mut_ptr().cast(),
                    &mut len,
                )
            };
            match code {
                // `len` is only documented for the too-small case, so keep the whole zeroed
                // buffer. The parser uses only what the descriptor refers to.
                ERROR_SUCCESS => return Ok(buf.iter().flat_map(|w| w.to_ne_bytes()).collect()),
                ERROR_INSUFFICIENT_BUFFER => {
                    let needed = (len as usize).div_ceil(4);
                    buf.resize(needed.max(buf.len() * 2), 0);
                }
                code => return Err(code),
            }
        }
        Err(ERROR_INSUFFICIENT_BUFFER)
    }
}

/// Open the record's key one name at a time from `HKCU\Software`, checking each key on its
/// own handle. Returns `None` if a key does not exist and `create` is false. A new key is
/// opened again and checked like any other.
pub fn walk(
    root: &RecordRoot,
    path_id: &PathId,
    user: &Sid,
    create: bool,
) -> Result<Option<Key>, RecordError> {
    let id = path_id.to_string();
    let names: Vec<&str> = root.0.iter().map(String::as_str).chain([&*id]).collect();
    let access = |what, depth: usize, code| RecordError::Access {
        what,
        key: show(names[..depth].iter().copied()),
        code,
    };
    let verify = |key: &Key, depth: usize| {
        // A link to another key is a REG_LINK value with this name. Refuse it whatever its
        // type is, and refuse if that cannot be checked.
        match key.value("SymbolicLinkValue", 512) {
            Ok(Value::Absent) => {}
            Ok(_) => return Err(RecordError::Link(show(names[..depth].iter().copied()))),
            Err(code) => return Err(access("inspect", depth, code)),
        }
        let sd = key
            .security()
            .map_err(|code| access("read the permissions of", depth, code))?;
        acl::check_sd(Object::RegistryKey, &sd, user).map_err(|violation| {
            RecordError::Permissions {
                key: show(names[..depth].iter().copied()),
                violation,
            }
        })
    };
    let read = READ_CONTROL | KEY_READ;
    let mut key = Key::open(None, SOFTWARE, read)
        .and_then(|k| k.ok_or(ERROR_FILE_NOT_FOUND))
        .map_err(|code| access("open", 0, code))?;
    verify(&key, 0)?;
    for (i, name) in names.iter().enumerate() {
        let depth = i + 1;
        // Asking for write access here means that a missing permission shows up at start-up.
        let rights = if depth == names.len() {
            READ_CONTROL | KEY_QUERY_VALUE | KEY_SET_VALUE
        } else {
            read
        };
        let open = || Key::open(Some(&key), name, rights);
        let mut next = open().map_err(|code| access("open", depth, code))?;
        if next.is_none() {
            if !create {
                return Ok(None);
            }
            key.create(name)
                .map_err(|code| access("create", depth, code))?;
            next = open().map_err(|code| access("open", depth, code))?;
        }
        let next = next.ok_or_else(|| access("open", depth, ERROR_FILE_NOT_FOUND))?;
        verify(&next, depth)?;
        key = next;
    }
    Ok(Some(key))
}

/// The registry as the record's [`SlotBackend`]. Each method is exactly the registry call that
/// `record.rs` made before the backend was split off (docs/design/unix-bridge.md W8).
impl SlotBackend for Key {
    type Value = Value;

    const ABSENT: Value = Value::Absent;
    const GONE: u32 = ERROR_KEY_DELETED;

    fn display_name(root: &RecordRoot, path_id: &PathId) -> String {
        let names = root.0.iter().map(String::as_str);
        show(names.chain([path_id.to_string().as_str()]))
    }

    fn locate(
        root: &RecordRoot,
        path_id: &PathId,
        user: &Sid,
        create: bool,
    ) -> Result<Option<Self>, RecordError> {
        walk(root, path_id, user, create)
    }

    fn flush_slots(&self) -> Result<(), u32> {
        self.flush()
    }

    fn read(&self, slot: SlotName, max: usize) -> Result<Value, u32> {
        self.value(slot.value_name(), max)
    }

    /// Only a REG_BINARY value can be a record (see `MAGIC_PREFIX`).
    fn stored(value: &Value) -> Stored<'_> {
        match value {
            Value::Absent => Stored::Absent,
            Value::TooLarge => Stored::TooLarge,
            Value::Data { kind, .. } if *kind != REG_BINARY => Stored::OtherType,
            Value::Data { data, .. } => Stored::Bytes(data),
        }
    }

    fn write(&self, slot: SlotName, data: &[u8]) -> Result<(), u32> {
        self.set_value(slot.value_name(), data)
    }

    fn remove(&self, slot: SlotName) -> Result<(), u32> {
        self.delete_value(slot.value_name())
    }

    /// No subkey, and no value other than `A` and `B` (not even the default value).
    fn holds_only_slots(&self) -> Result<bool, u32> {
        let (subkeys, names) = self.contents()?;
        let ours = |n: &String| {
            [SlotName::A, SlotName::B]
                .iter()
                .any(|s| s.value_name() == n)
        };
        Ok(subkeys == 0 && names.iter().all(ours))
    }
}
