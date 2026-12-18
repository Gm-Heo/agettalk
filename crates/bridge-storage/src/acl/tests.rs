//! Permission tests. Real directories are only ever created below a fresh, private test root
//! (see [`TestRoot`]). The ACL of anything outside it is read at most, never changed.

use std::cell::RefCell;
use std::ffi::OsString;
use std::process::Command;

use super::*;
use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
};
use windows_sys::Win32::Security::{
    LookupAccountNameW, PROTECTED_DACL_SECURITY_INFORMATION, SetFileSecurityW,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_NOTIFY_CHANGE_SECURITY, FindCloseChangeNotification, FindFirstChangeNotificationW,
};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

/// Owner of the SDDL examples.
const USER: &str = "S-1-5-21-3530450475-522277417-3902681428-1001";
/// Not an account on any PC, so a loose test ACL exposes nothing.
pub(crate) const STRANGER: &str = "S-1-5-21-1111111111-2222222222-3333333333-4444";
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

// ------------------------------------------------------------------ helpers

type CreateHook = Box<dyn FnOnce(&Path)>;

thread_local! {
    static BEFORE_CREATE: RefCell<Option<CreateHook>> = const { RefCell::new(None) };
}

/// Called when a directory was found missing, just before it is created.
pub(super) fn before_create(path: &Path) {
    if let Some(f) = BEFORE_CREATE.with(|h| h.borrow_mut().take()) {
        f(path);
    }
}

pub(crate) use crate::test_support::TestRoot;

fn sd(sddl: &str) -> Vec<u8> {
    LocalSd::from_sddl(sddl).unwrap().bytes().unwrap()
}

fn sid(text: &str) -> Sid {
    parse_sd(&sd(&format!("O:{text}D:")))
        .unwrap()
        .owner
        .unwrap()
}

fn check(object: Object, sddl: &str) -> Result<(), Violation> {
    check_sd(object, &sd(sddl), &sid(USER))
}

fn violation(rule: Rule, sid_text: &str) -> Result<(), Violation> {
    Err(Violation {
        rule,
        sid: Some(sid(sid_text)),
    })
}

/// Replace the DACL of something this test created.
#[allow(unsafe_code)]
pub(crate) fn set_dacl(path: &Path, sddl: &str) {
    let new = LocalSd::from_sddl(sddl).unwrap();
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: the path is NUL-terminated, and it and the descriptor outlive the call.
    let ok = unsafe {
        SetFileSecurityW(
            wide.as_ptr(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            new.as_ptr(),
        )
    };
    assert_ne!(ok, 0, "{}", io::Error::last_os_error());
}

fn security(path: &Path) -> Vec<u8> {
    file_security(&open_nofollow(path).unwrap()).unwrap()
}

/// The DACL as SDDL, the way Windows prints it.
#[allow(unsafe_code)]
fn dacl_sddl(path: &Path) -> String {
    let mut bytes: Vec<u32> = vec![0; security(path).len().div_ceil(4)];
    for (word, b) in bytes.iter_mut().zip(security(path).chunks(4)) {
        let mut w = [0; 4];
        w[..b.len()].copy_from_slice(b);
        *word = u32::from_ne_bytes(w);
    }
    let mut text = null_mut();
    // SAFETY: `bytes` is an aligned copy of a valid self-relative descriptor, and `text` is
    // writable. On success it is a NUL-terminated string that we own and free once.
    unsafe {
        let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
            bytes.as_mut_ptr().cast(),
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            null_mut(),
        );
        assert_ne!(ok, 0, "{}", io::Error::last_os_error());
        take_string(text)
    }
}

/// # Safety
/// `text` must be a NUL-terminated string from `LocalAlloc` that the caller owns.
#[allow(unsafe_code)]
unsafe fn take_string(text: *mut u16) -> String {
    // SAFETY: guaranteed by the caller.
    unsafe {
        let len = (0..).take_while(|i| *text.add(*i) != 0).count();
        let s = String::from_utf16(std::slice::from_raw_parts(text, len)).unwrap();
        LocalFree(text.cast());
        s
    }
}

pub(crate) fn private_dacl() -> String {
    private_sddl(&current_user().unwrap())
}

/// A DACL that lets the stranger do `rights` on top of the private access.
pub(crate) fn loose(flags: &str, rights: &str) -> String {
    format!("{}(A;{flags};{rights};;;{STRANGER})", private_dacl())
}

fn prepare_err(path: &Path) -> DirError {
    CheckedDir::prepare(path).expect_err("the directory had to be refused")
}

#[track_caller]
fn assert_kind(e: &DirError, at: &Path, want: KindProblem) {
    match e {
        DirError::Kind { path, problem } => assert_eq!((path, *problem), (&show(at), want)),
        e => panic!("expected {want:?}, got {e:?}"),
    }
}

#[track_caller]
fn assert_permissions(e: &DirError, at: &Path, want: Rule) {
    match e {
        DirError::Permissions { path, violation } => {
            assert_eq!((path, violation.rule), (&show(at), want));
            assert_eq!(violation.sid, Some(sid(STRANGER)));
            // The owner needs all three to fix it.
            let text = e.to_string();
            assert!(
                text.contains(&show(at)) && text.contains(STRANGER),
                "{text}"
            );
            assert!(text.contains(&want.to_string()), "{text}");
        }
        e => panic!("expected {want:?}, got {e:?}"),
    }
}

/// Create a junction with `mklink /J`, which needs no privilege. Not being able to is a failure.
pub(crate) fn junction(link: &Path, target: &Path) {
    let out = Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .args([link, target])
        .output()
        .unwrap();
    assert!(out.status.success(), "cannot create a junction: {out:?}");
}

fn locked(dir: &Path) -> LockedDir {
    CheckedDir::prepare(dir).unwrap().lock().unwrap()
}

// ------------------------------------------------------------------ pure: real ACLs

/// The ACLs in section 2 of the design, as read (without changing them) on the development PC.
const C_ROOT: &str = "O:S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464\
    D:(A;;LC;;;AU)(A;OICIIO;SDGXGWGR;;;AU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)\
    (A;OICI;0x1200a9;;;BU)(A;;0x1000a1;;;S-1-15-3-65536-1888954469-739942743-1668119174-\
    2468466756-4239452838-1296943325-355587736-700089176)";
const C_USERS: &str = "O:SYD:PAI(A;OICIIO;GXGR;;;WD)(A;;0x1200a9;;;WD)(A;OICI;FA;;;SY)\
    (A;OICI;FA;;;BA)(A;;0x1200a9;;;BU)(A;OICIIO;GXGR;;;BU)(A;;0x100021;;;S-1-15-3-65536-\
    4045685566-1323397456-4055816110-285687253-194181-4019357623-1925838800-191844675)";
const PROFILE: &str = "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)\
    (A;OICI;FA;;;S-1-5-21-3530450475-522277417-3902681428-1001)(A;;0x100020;;;S-1-15-3-65536-\
    599108337-2355189375-1353122160-3480128286-3345335107-485756383-4087318168-230526575)";
/// `AppData` and `AppData\Local` have the same owner and DACL.
const APPDATA: &str = "O:S-1-5-21-3530450475-522277417-3902681428-1001\
    D:(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)\
    (A;OICIID;FA;;;S-1-5-21-3530450475-522277417-3902681428-1001)";
const D_ROOT: &str = "O:SYD:(A;OICIIO;SDGXGWGR;;;AU)(A;;0x1301bf;;;AU)(A;;FA;;;SY)\
    (A;OICIIO;GA;;;SY)(A;OICIIO;GA;;;BA)(A;;FA;;;BA)(A;;0x1200a9;;;BU)(A;OICIIO;GXGR;;;BU)";
const D_PROJECT: &str = "O:S-1-5-21-3530450475-522277417-3902681428-1001\
    D:(A;ID;FA;;;BA)(A;OICIIOID;GA;;;BA)(A;ID;FA;;;SY)(A;OICIIOID;GA;;;SY)\
    (A;ID;0x1301bf;;;AU)(A;OICIIOID;SDGXGWGR;;;AU)(A;ID;0x1200a9;;;BU)(A;OICIIOID;GXGR;;;BU)";
const TEMP: &str = "O:S-1-5-21-3530450475-522277417-3902681428-1001\
    D:AI(A;OICI;0x1301bf;;;S-1-5-21-819072806-1264431958-457423393-81723583)\
    (A;OICIID;FA;;;S-1-5-21-3530450475-522277417-3902681428-1001)(A;OICIID;FA;;;SY)\
    (A;OICIID;FA;;;BA)";
const HKCU_SOFTWARE: &str = "O:SYD:P(A;OICI;KR;;;RC)(A;OICI;KA;;;SY)(A;OICI;KA;;;BA)\
    (A;OICI;KA;;;S-1-5-21-3530450475-522277417-3902681428-1001)(A;;KR;;;AC)\
    (A;;KR;;;S-1-15-3-1024-1065365936-1281604716-3511738428-1654721687-432734479-3232135806-\
    4053264122-3456934681)";

#[test]
fn real_acls_from_the_design() {
    assert_eq!(check(Object::VolumeRoot, C_ROOT), Ok(()));
    assert_eq!(check(Object::VolumeRoot, D_ROOT), Ok(()));
    for parent in [C_USERS, PROFILE, APPDATA] {
        assert_eq!(check(Object::Parent, parent), Ok(()), "{parent}");
    }
    // A store that only inherits from AppData\Local passes. No protected DACL is needed.
    assert_eq!(check(Object::Data, APPDATA), Ok(()));
    assert_eq!(check(Object::RegistryKey, HKCU_SOFTWARE), Ok(()));

    // DELETE, adding files, and attribute and EA writes: exactly what 0x1200ad does not allow.
    let excess = Rule::Access(0x1301bf & !PARENT_ALLOWED);
    assert_eq!(excess, Rule::Access(0x10112));
    assert_eq!(check(Object::Parent, D_PROJECT), violation(excess, "AU"));
    let temp_sid = "S-1-5-21-819072806-1264431958-457423393-81723583";
    assert_eq!(check(Object::Parent, TEMP), violation(excess, temp_sid));
    // The access that D:\ needs is fine only on a volume root.
    assert_eq!(check(Object::Parent, D_ROOT), violation(excess, "AU"));
    // What a directory created in D:\ inherits, as opposed to our protected DACL.
    let inherited = format!("O:{USER}D:AI(A;OICIID;FA;;;SY)(A;OICIID;0x1301bf;;;AU)");
    assert_eq!(
        check(Object::Data, &inherited),
        violation(Rule::Access(0x1301bf), "AU")
    );
    let private = format!("O:{USER}{}", private_sddl(&sid(USER)));
    assert_eq!(check(Object::Data, &private), Ok(()));
}

// ------------------------------------------------------------------ pure: rules

#[test]
fn only_the_listed_owners_are_allowed() {
    use Object::{Data, Parent, RegistryKey, VolumeRoot};
    for object in [VolumeRoot, Parent, Data, RegistryKey] {
        for owner in [USER, "SY", "BA"] {
            assert_eq!(
                check(object, &format!("O:{owner}D:P")),
                Ok(()),
                "{object:?}"
            );
        }
        for owner in ["BU", "AU", "WD", "LS", "NS", "CO", "OW", STRANGER] {
            let got = check(object, &format!("O:{owner}D:P"));
            assert_eq!(got, violation(Rule::Owner, owner), "{object:?}");
        }
        let got = check(object, &format!("O:{TRUSTED_INSTALLER}D:P"));
        if matches!(object, VolumeRoot | Parent) {
            assert_eq!(got, Ok(()));
        } else {
            assert_eq!(got, violation(Rule::Owner, TRUSTED_INSTALLER));
        }
        assert_eq!(check(object, "D:P"), Err(Rule::NoOwner.into()));
    }
}

#[test]
fn missing_and_null_dacls_are_refused_and_empty_ones_are_not() {
    for object in [
        Object::VolumeRoot,
        Object::Parent,
        Object::Data,
        Object::RegistryKey,
    ] {
        assert_eq!(check(object, "O:SY"), Err(Rule::MissingDacl.into()));
        let null = check(object, "O:SYD:NO_ACCESS_CONTROL");
        assert_eq!(null, Err(Rule::NullDacl.into()));
        // An empty DACL grants nothing.
        assert_eq!(check(object, "O:SYD:"), Ok(()));
    }
}

/// Every single right, so a change of any mask is noticed.
#[test]
fn access_limits_are_exact() {
    for (object, allowed) in [
        (
            Object::VolumeRoot,
            !(FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER),
        ),
        (Object::Parent, 0x0012_00ad),
        (Object::Data, 0),
        (Object::RegistryKey, 0x0002_0019),
    ] {
        for bit in (0..28).map(|n| 1u32 << n) {
            let got = check(object, &format!("O:SYD:(A;;{bit:#x};;;{STRANGER})"));
            let want = if bit & allowed == 0 {
                violation(Rule::Access(bit), STRANGER)
            } else {
                Ok(())
            };
            assert_eq!(got, want, "{object:?} {bit:#x}");
        }
    }
    // Including read access to the data directory, and nothing at all is harmless.
    let read = format!("O:SYD:(A;;FR;;;{STRANGER})");
    assert_eq!(
        check(Object::Data, &read),
        violation(Rule::Access(FILE_GENERIC_READ), STRANGER)
    );
    let nothing = format!("O:SYD:(A;;0x0;;;{STRANGER})");
    assert_eq!(check(Object::Data, &nothing), Ok(()));
}

#[test]
fn generic_rights_are_mapped_before_they_are_judged() {
    let check = |object, rights| check(object, &format!("O:SYD:(A;;{rights};;;{STRANGER})"));
    let refused = |mask| violation(Rule::Access(mask), STRANGER);
    let dangerous = FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER;
    for rights in ["GR", "GW", "GX"] {
        assert_eq!(check(Object::VolumeRoot, rights), Ok(()));
    }
    assert_eq!(check(Object::VolumeRoot, "GA"), refused(dangerous));
    assert_eq!(check(Object::Parent, "GR"), Ok(()));
    assert_eq!(check(Object::Parent, "GX"), Ok(()));
    assert_eq!(check(Object::Parent, "GW"), refused(0x0112));
    assert_eq!(
        check(Object::Parent, "GA"),
        refused(0x001f_01ff & !PARENT_ALLOWED)
    );
    assert_eq!(check(Object::Data, "GR"), refused(0x0012_0089));
    assert_eq!(check(Object::Data, "GX"), refused(0x0012_00a0));
    assert_eq!(check(Object::RegistryKey, "GR"), Ok(()));
    assert_eq!(check(Object::RegistryKey, "GX"), Ok(()));
    assert_eq!(check(Object::RegistryKey, "GW"), refused(0x0006));
    assert_eq!(check(Object::RegistryKey, "GA"), refused(0x000d_0026));
}

#[test]
fn inherit_only_creator_owner_and_owner_rights() {
    use Object::{Data, Parent, RegistryKey, VolumeRoot};
    let full =
        |object, flags: &str, who: &str| check(object, &format!("O:SYD:(A;{flags};GA;;;{who})"));
    for object in [VolumeRoot, Parent] {
        // It does not apply to the parent, and the child is checked itself.
        assert_eq!(full(object, "OICIIO", STRANGER), Ok(()));
        assert_eq!(full(object, "OICIIO", "CO"), Ok(()));
        assert!(full(object, "OICI", STRANGER).is_err());
        assert!(full(object, "OICI", "CO").is_err());
        assert_eq!(full(object, "", "OW"), Ok(()));
    }
    for object in [Data, RegistryKey] {
        // It would apply to every new file or key.
        assert!(full(object, "OICIIO", STRANGER).is_err());
        assert_eq!(full(object, "OICIIO", "CO"), Ok(()));
        assert!(full(object, "OICI", "CO").is_err());
        assert!(full(object, "", "CO").is_err());
        assert!(full(object, "OICIIO", "CG").is_err());
        assert_eq!(full(object, "", "OW"), Ok(()));
        // TrustedInstaller is trusted only above the data directory.
        assert!(full(object, "", TRUSTED_INSTALLER).is_err());
    }
    assert_eq!(full(Parent, "", TRUSTED_INSTALLER), Ok(()));
    // OWNER RIGHTS does not excuse a bad owner.
    let got = check(Data, &format!("O:{STRANGER}D:(A;;GA;;;OW)"));
    assert_eq!(got, violation(Rule::Owner, STRANGER));
}

/// Unknown users, groups of the user, package and capability SIDs: all untrusted.
#[test]
fn every_other_sid_is_untrusted() {
    for who in [
        "WD",
        "AU",
        "BU",
        "IU",
        "AC",
        "RC",
        "S-1-15-2-2",
        "S-1-15-3-1024-1",
        "S-1-5-32-545",
        // A similar SID must not match by prefix.
        "S-1-5-18-1",
        "S-1-5-21-3530450475-522277417-3902681428-1002",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478465",
    ] {
        let got = check(Object::Data, &format!("O:SYD:(A;;FR;;;{who})"));
        assert_eq!(got, violation(Rule::Access(FILE_GENERIC_READ), who));
    }
}

/// An ACL with one ACE of the given type. It is complete for type 0 and also large enough for the
/// headers of the other types.
fn sd_with_ace(kind: u8, flags: u8) -> Vec<u8> {
    let mut b = sd(&format!("O:SYD:(A;;FA;;;{STRANGER})"));
    let ace = u32_at(&b, 16).unwrap() as usize + ACL_HEADER;
    b[ace] = kind;
    b[ace + 1] = flags;
    b
}

#[test]
fn deny_aces_are_ignored_and_unsupported_allow_aces_are_refused() {
    let user = sid(USER);
    // A deny ACE never makes another entry acceptable.
    for object in [Object::Parent, Object::Data, Object::RegistryKey] {
        let deny = format!("O:SYD:(D;;GA;;;{STRANGER})");
        assert_eq!(check(object, &deny), Ok(()));
        assert!(check(object, &format!("{deny}(A;;GA;;;{STRANGER})")).is_err());
    }
    for kind in 0..=u8::MAX {
        for flags in [0, INHERIT_ONLY_ACE as u8] {
            let got = check_sd(Object::Parent, &sd_with_ace(kind, flags), &user);
            match kind {
                0 if flags != 0 => assert_eq!(got, Ok(())),
                0 => assert!(matches!(got.unwrap_err().rule, Rule::Access(_))),
                1 | 6 | 10 | 12 => assert_eq!(got, Ok(()), "{kind}"),
                _ => assert_eq!(got, Err(Rule::UnsupportedAce(kind).into())),
            }
        }
    }
    // Conditional and object ACEs the way Windows writes them, even for a trusted SID.
    let conditional = "O:SYD:(XA;;FA;;;SY;(Member_of {SID(BA)}))";
    assert_eq!(
        check(Object::Data, conditional),
        Err(Rule::UnsupportedAce(9).into())
    );
    let object = "O:SYD:(OA;;FA;bf967aba-0de6-11d0-a285-00aa003049e2;;SY)";
    assert_eq!(
        check(Object::Data, object),
        Err(Rule::UnsupportedAce(5).into())
    );
}

// ------------------------------------------------------------------ pure: malformed input

/// No input may panic or be accepted because of an out-of-bounds length.
#[test]
fn malformed_descriptors_are_refused() {
    let user = sid(USER);
    let good = sd(&format!(
        "O:{USER}D:(A;;FA;;;{USER})(D;;FA;;;WD)(A;;FR;;;SY)"
    ));
    assert_eq!(check_sd(Object::Data, &good, &user), Ok(()));
    let acl = u32_at(&good, 16).unwrap() as usize;
    let owner = u32_at(&good, 4).unwrap() as usize;
    let ace = acl + ACL_HEADER;

    for len in 0..good.len() {
        // Windows places the owner and the DACL in either order, so any cut loses one of them.
        let got = check_sd(Object::Data, &good[..len], &user);
        assert!(
            matches!(
                got,
                Err(Violation {
                    rule: Rule::Malformed(_),
                    ..
                })
            ),
            "cut at {len}: {got:?}"
        );
    }
    #[track_caller]
    fn malformed(good: &[u8], user: &Sid, at: usize, bytes: &[u8]) {
        let mut bad = good.to_vec();
        bad[at..at + bytes.len()].copy_from_slice(bytes);
        let got = check_sd(Object::Data, &bad, user);
        assert!(
            matches!(
                got,
                Err(Violation {
                    rule: Rule::Malformed(_),
                    ..
                })
            ),
            "{got:?}"
        );
    }
    let bad = |at: usize, bytes: &[u8]| malformed(&good, &user, at, bytes);
    bad(0, &[2]); // descriptor revision
    bad(2, &[0x04, 0x00]); // not self-relative
    for field in [4, 16] {
        for offset in [
            1u32,
            19,
            4,
            21,
            22,
            0xffff_fffc,
            u32::MAX,
            good.len() as u32 + 4,
        ] {
            bad(field, &offset.to_le_bytes());
        }
    }
    bad(owner, &[2]); // SID revision
    bad(owner + 1, &[16]); // more sub-authorities than a SID may have
    bad(owner + 1, &[255]);
    for revision in [0, 1, 5, 255] {
        bad(acl, &[revision]);
    }
    for size in [0u16, 7, 8, u16::MAX] {
        bad(acl + 2, &size.to_le_bytes());
    }
    bad(acl + 4, &4u16.to_le_bytes()); // more ACEs than there are
    bad(acl + 4, &u16::MAX.to_le_bytes());
    for size in [0u16, 1, 3, 4, 8, 12, 37, 38, u16::MAX - 3, u16::MAX] {
        bad(ace + 2, &size.to_le_bytes());
    }
    bad(ace + 8, &[0]); // ACE SID revision
    bad(ace + 9, &[15]); // ACE SID longer than its ACE, but still inside the descriptor

    // Every value of every byte, only to show that nothing panics.
    for at in 0..good.len() {
        for value in 0..=u8::MAX {
            let mut any = good.clone();
            any[at] = value;
            let _ = check_sd(Object::Data, &any, &user);
        }
    }
}

// ------------------------------------------------------------------ pure: SIDs, volume, path

#[test]
#[allow(unsafe_code)]
fn sids_match_windows() {
    for text in [USER, "S-1-5-18", "S-1-1-0", "S-1-0x010000000000-7"] {
        assert_eq!(sid(text).to_string().to_lowercase(), text.to_lowercase());
    }
    for (short, ours) in [
        ("SY", Sid::system()),
        ("BA", Sid::administrators()),
        ("CO", Sid::creator_owner()),
        ("OW", Sid::owner_rights()),
        (TRUSTED_INSTALLER, Sid::trusted_installer()),
    ] {
        assert_eq!(sid(short), ours, "{short}");
    }
    // Ask Windows for the TrustedInstaller SID and compare it with the constant.
    let name: Vec<u16> = "NT SERVICE\\TrustedInstaller\0".encode_utf16().collect();
    let mut buf = [0u32; 32];
    let mut domain = [0u16; 256];
    let (mut size, mut domain_len, mut kind) = (128, 256, 0);
    let mut text = null_mut();
    // SAFETY: every buffer is as large as stated and aligned, `name` is NUL-terminated, and on
    // success `text` is a string from `LocalAlloc` that we own.
    let found = unsafe {
        let ok = LookupAccountNameW(
            std::ptr::null(),
            name.as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut size,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        );
        assert_ne!(ok, 0, "{}", io::Error::last_os_error());
        assert_ne!(
            ConvertSidToStringSidW(buf.as_mut_ptr().cast(), &mut text),
            0
        );
        take_string(text)
    };
    assert_eq!(found, Sid::trusted_installer().to_string());
    assert!(current_user().unwrap().to_string().starts_with("S-1-5-21-"));
}

#[test]
fn volume_rules_use_only_the_given_facts() {
    let good = VolumeFacts {
        drive_type: DRIVE_FIXED,
        guid_path: Some(r"\\?\Volume{0a1b2c3d-0000-4444-8888-ABCDEF012345}\".into()),
        filesystem: Some(("NTFS".into(), 0x3e7_06ff)),
    };
    assert_eq!(check_volume(&good), Ok(()));
    let with = |change: &dyn Fn(&mut VolumeFacts)| {
        let mut facts = good.clone();
        change(&mut facts);
        check_volume(&facts)
    };
    // 0 unknown, 1 no root, 2 removable, 4 network, 5 CD-ROM, 6 RAM disk.
    for drive_type in [0, 1, 2, 4, 5, 6, 7] {
        let got = with(&|f| f.drive_type = drive_type);
        assert_eq!(got, Err(VolumeProblem::NotFixed));
    }
    let got = with(&|f| f.guid_path = None);
    assert_eq!(got, Err(VolumeProblem::NoGuidPath));
    for path in [
        // What `subst X: D:\Project` looks like.
        r"\\?\Volume{0a1b2c3d-0000-4444-8888-abcdef012345}\Project",
        r"\\?\Volume{0a1b2c3d-0000-4444-8888-abcdef012345}",
        r"\\?\Volume{0a1b2c3d-0000-4444-8888-abcdef012345}\\",
        r"\\?\Volume{0a1b2c3d-0000-4444-8888-abcdef01234}\",
        r"\\?\Volume{0a1b2c3d00000-444-8888-abcdef012345}\",
        r"\\?\Volume{0a1b2c3g-0000-4444-8888-abcdef012345}\",
        r"\\?\Volume{}\",
        r"\\?\D:\",
        r"\\?\UNC\server\share\",
        "",
    ] {
        let got = with(&|f| f.guid_path = Some(path.into()));
        assert_eq!(got, Err(VolumeProblem::NotVolumeRoot), "{path}");
    }
    let got = with(&|f| f.filesystem = None);
    assert_eq!(got, Err(VolumeProblem::NoInformation));
    for name in ["FAT", "FAT32", "exFAT", "ReFS", "CDFS", "ntfs", "NTFS2", ""] {
        let got = with(&|f| f.filesystem = Some((name.into(), u32::MAX)));
        assert_eq!(got, Err(VolumeProblem::NotNtfs), "{name}");
    }
    let got = with(&|f| f.filesystem = Some(("NTFS".into(), !FILE_PERSISTENT_ACLS)));
    assert_eq!(got, Err(VolumeProblem::NoAcls));
}

#[test]
fn only_plain_drive_paths_are_accepted() {
    for (path, verbatim) in [
        (r"C:\a", r"\\?\C:\a"),
        (r"d:\agettalk-dev\", r"\\?\D:\agettalk-dev"),
        (r"D:\한글 폴더\b.c", r"\\?\D:\한글 폴더\b.c"),
    ] {
        let parsed = DrivePath::parse(Path::new(path)).unwrap();
        assert_eq!(parsed.verbatim(parsed.parts.len()), Path::new(verbatim));
        let root = format!(r"\\?\{}:\", parsed.drive);
        assert_eq!(parsed.verbatim(0), Path::new(&root));
    }
    for path in [
        "",
        "a",
        r"\a",
        "C:",
        r"C:\",
        r"C:\\",
        "C:a",
        "C:/a",
        r"C:\a/b",
        r"C:\a\\b",
        r"C:\a\\",
        r"C:\a\..\b",
        r"C:\a\.",
        r"C:\a.",
        r"C:\a \b",
        r"C:\a:stream",
        r"C:\a::$DATA",
        r"C:\CON",
        r"C:\a\nul.txt",
        r"C:\COM1\a",
        r"C:\a*",
        r"C:\a?b",
        r"\\server\share\a",
        r"\\?\C:\a",
        r"\\.\C:\a",
        r"\??\C:\a",
        r"\\?\Volume{0a1b2c3d-0000-4444-8888-abcdef012345}\a",
        "C:\\a\u{7}",
        "C:\\a\u{202e}b",
        "é:\\a",
    ] {
        assert!(DrivePath::parse(Path::new(path)).is_err(), "{path:?}");
        // Refused before anything is opened or created.
        assert!(matches!(
            prepare_err(Path::new(path)),
            DirError::Path { .. }
        ));
    }
    let lone_surrogate = OsString::from_wide(&[0x43, 0x3a, 0x5c, 0xd800]);
    assert!(DrivePath::parse(Path::new(&lone_surrogate)).is_err());
}

#[test]
fn final_paths_are_compared_exactly() {
    let wide = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    let name = |child: &str, parent: &str| {
        child_name(&wide(child), &wide(parent)).map(|n| String::from_utf16(n).unwrap())
    };
    assert_eq!(name(r"V\a", r"V\"), Some("a".into()));
    assert_eq!(name(r"V\a\b", r"V\a"), Some("b".into()));
    for (child, parent) in [
        (r"V\a", r"V\a"),
        (r"V\ab", r"V\a"),
        (r"V\a\b\c", r"V\a"),
        (r"V\A\b", r"V\a"),
        (r"V\a\", r"V\a"),
        (r"W\a\b", r"V\a"),
    ] {
        assert_eq!(name(child, parent), None, "{child} in {parent}");
    }
    // A name planted by someone else cannot control the owner's terminal.
    let shown = show(Path::new("\\\\?\\C:\\a\u{1b}[2J\u{202e}x"));
    assert_eq!(shown, r"C:\a\u{1b}[2J\u{202e}x");
}

/// A fixed value, checked against another SHA-256 input: changing the encoding would orphan every
/// existing record.
#[test]
fn path_id_is_the_documented_hash() {
    let path = r"\\?\Volume{0a1b2c3d-0000-4444-8888-abcdef012345}\Data-가";
    let mut input = b"agettalk-data-dir-v1\0".to_vec();
    for unit in path.encode_utf16() {
        input.push((unit & 0xff) as u8);
        input.push((unit >> 8) as u8);
    }
    let hash = digest::digest(&digest::SHA256, &input);
    let units: Vec<u16> = path.encode_utf16().collect();
    let id = PathId::of(&units);
    assert_eq!(hash.as_ref(), &id.0[..]);
    let text = id.to_string();
    assert!(text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(text, text.to_lowercase());
    let lower: Vec<u16> = path.to_lowercase().encode_utf16().collect();
    assert_ne!(PathId::of(&lower), id, "letter case is part of the path");
}

// ------------------------------------------------------------------ real directories

/// The real `C:\` and `%LOCALAPPDATA%` pass. Reads only.
#[test]
fn the_real_volume_root_and_its_owner_are_accepted() {
    let root = open_nofollow(Path::new(r"\\?\C:\")).unwrap();
    let facts = volume_facts(&root, 'C');
    assert_eq!(check_volume(&facts), Ok(()), "{facts:?}");
    let security = file_security(&root).unwrap();
    let user = current_user().unwrap();
    assert_eq!(check_sd(Object::VolumeRoot, &security, &user), Ok(()));
}

#[test]
fn new_directories_have_exactly_the_private_dacl() {
    let t = TestRoot::new();
    let data = t.join(r"a\b\data");
    let first = CheckedDir::prepare(&data).unwrap();
    for dir in [t.path(), t.join("a"), t.join(r"a\b"), data.clone()] {
        let got = dacl_sddl(&dir);
        // Windows may also note that inheritance was considered (`AI`); that grants nothing.
        assert_eq!(got.replacen("D:PAI", "D:P", 1), private_dacl(), "{dir:?}");
    }
    // Files and directories inside inherit that access and nothing else.
    let lock = locked(&data);
    fs::create_dir(data.join(STORE_DIR)).unwrap();
    fs::write(data.join(STORE_DIR).join("bridge.db"), b"x").unwrap();
    lock.check_contents().unwrap();

    // Opening it again gives the same id, whatever the spelling. Another directory has another.
    let again = CheckedDir::prepare(&data).unwrap();
    assert_eq!(again.path_id(), first.path_id());
    let upper = PathBuf::from(data.to_str().unwrap().to_uppercase());
    assert_eq!(
        CheckedDir::prepare(&upper).unwrap().path_id(),
        first.path_id()
    );
    let other = CheckedDir::prepare(&t.join("other")).unwrap();
    assert_ne!(other.path_id(), first.path_id());
}

/// An object that signals when the security descriptor of something in a directory changes.
struct SecurityWatch(HANDLE);

impl SecurityWatch {
    #[allow(unsafe_code)]
    fn new(dir: &Path) -> Self {
        let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: the path is NUL-terminated and outlives the call.
        let h =
            unsafe { FindFirstChangeNotificationW(wide.as_ptr(), 1, FILE_NOTIFY_CHANGE_SECURITY) };
        assert_ne!(h, INVALID_HANDLE_VALUE, "{}", io::Error::last_os_error());
        Self(h)
    }

    #[allow(unsafe_code)]
    fn wait(&self, ms: u32) -> u32 {
        // SAFETY: `self` keeps the handle open.
        unsafe { WaitForSingleObject(self.0, ms) }
    }
}

impl Drop for SecurityWatch {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: we own the handle and close it only here.
        unsafe { FindCloseChangeNotification(self.0) };
    }
}

/// Creating a directory and then tightening it would leave a gap in which someone else could open
/// it. Windows reports every change of a security descriptor, so there must not be one.
#[test]
fn the_dacl_is_set_by_the_call_that_creates_the_directory() {
    let t = TestRoot::new();
    let parent = t.join("parent");
    CheckedDir::prepare(&parent).unwrap();
    // Inheritable, so a directory created without its own DACL would be loose. Inherit-only, so
    // the parent itself is still acceptable.
    set_dacl(&parent, &loose("OICIIO", "FA"));

    let watch = SecurityWatch::new(&parent);
    CheckedDir::prepare(&parent.join("data")).unwrap();
    assert_eq!(
        watch.wait(500),
        WAIT_TIMEOUT,
        "a security descriptor changed after its directory was created"
    );
    let got = dacl_sddl(&parent.join("data"));
    assert_eq!(got.replacen("D:PAI", "D:P", 1), private_dacl());
    // The watch does work: the same kind of change is reported now.
    set_dacl(&parent.join("data"), &private_dacl());
    assert_eq!(watch.wait(5000), WAIT_OBJECT_0);
}

#[test]
fn a_loose_parent_is_refused_at_every_level() {
    for (level, rights, excess) in [
        ("a", "0x1301bf", 0x10112),
        (r"a\b", "0x1301bf", 0x10112),
        ("a", "DC", 0x2),
        (r"a\b", "0x40", FILE_DELETE_CHILD),
        ("a", "SD", 0x10000),
        ("a", "WD", WRITE_DAC),
    ] {
        let t = TestRoot::new();
        let data = t.join(r"a\b\data");
        CheckedDir::prepare(&data).unwrap();
        // The data directory itself keeps its private DACL.
        set_dacl(&t.join(level), &loose("", rights));
        let before = security(&t.join(level));
        for target in [data.clone(), t.join(r"a\b\new")] {
            let e = prepare_err(&target);
            assert_permissions(&e, &t.join(level), Rule::Access(excess));
        }
        assert_eq!(security(&t.join(level)), before);
        assert!(!t.join(r"a\b\new").exists(), "nothing may be created");
    }
    // Read, traverse and adding subdirectories are fine, like on `C:\`.
    let t = TestRoot::new();
    CheckedDir::prepare(&t.join("a")).unwrap();
    set_dacl(&t.join("a"), &loose("", "0x1200ad"));
    CheckedDir::prepare(&t.join(r"a\data")).unwrap();
}

#[test]
fn a_loose_existing_data_directory_is_refused_and_not_changed() {
    let all = FILE_ALL_ACCESS;
    for (flags, rights, excess) in [
        ("", "FA", all),
        // Read access alone lets someone block the anchor.
        ("", "FR", FILE_GENERIC_READ),
        ("", "0x1", 0x1),
        ("OICIIO", "FR", FILE_GENERIC_READ),
        ("OICIIO", "GA", all),
    ] {
        let t = TestRoot::new();
        let data = t.join("data");
        CheckedDir::prepare(&data).unwrap();
        set_dacl(&data, &loose(flags, rights));
        let before = security(&data);
        assert_permissions(&prepare_err(&data), &data, Rule::Access(excess));
        assert_eq!(security(&data), before, "the ACL must be left alone");
        assert_eq!(fs::read_dir(&data).unwrap().count(), 0);
    }
    let t = TestRoot::new();
    let data = t.join("data");
    CheckedDir::prepare(&data).unwrap();
    set_dacl(&data, "D:NO_ACCESS_CONTROL");
    let before = security(&data);
    match prepare_err(&data) {
        DirError::Permissions { violation, .. } => assert_eq!(violation, Rule::NullDacl.into()),
        e => panic!("{e:?}"),
    }
    assert_eq!(security(&data), before);
}

/// Someone else creates the directory after it was found missing. It gets no special treatment:
/// not trusted, not repaired.
#[test]
fn a_directory_created_first_by_someone_else_is_checked_like_any_other() {
    for (rel, object_rights) in [("data", "FR"), (r"parent\data", "0x1301bf")] {
        let t = TestRoot::new();
        let planted = t.join(rel.split('\\').next().unwrap());
        let plant = planted.clone();
        BEFORE_CREATE.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |path| {
                assert_eq!(show(path), show(&plant));
                fs::create_dir(&plant).unwrap();
                set_dacl(&plant, &loose("OICI", object_rights));
            }));
        });
        let e = prepare_err(&t.join(rel));
        assert!(matches!(&e, DirError::Permissions { path, .. } if *path == show(&planted)));
        let want = loose("OICI", object_rights);
        let left = dacl_sddl(&planted).replacen("D:PAI", "D:P", 1);
        assert_eq!(sd(&left), sd(&want), "the ACL must be left alone");
        assert_eq!(fs::read_dir(&planted).unwrap().count(), 0);
    }
    // A safe one is fine.
    let t = TestRoot::new();
    let data = t.join("data");
    let plant = data.clone();
    BEFORE_CREATE.with(|h| {
        *h.borrow_mut() = Some(Box::new(move |_| fs::create_dir(&plant).unwrap()));
    });
    CheckedDir::prepare(&data).unwrap();
}

#[test]
fn a_junction_at_any_level_is_refused() {
    for level in ["a", r"a\b", r"a\b\data"] {
        let t = TestRoot::new();
        let link = t.join(level);
        // The target is completely safe, so only the junction itself can be the reason.
        let target = t.join("target");
        CheckedDir::prepare(&target.join(r"b\data")).unwrap();
        CheckedDir::prepare(&target.join("data")).unwrap();
        CheckedDir::prepare(link.parent().unwrap()).unwrap();
        junction(&link, &target);
        let data = t.join(r"a\b\data");
        assert_kind(&prepare_err(&data), &link, KindProblem::ReparsePoint);
        assert_eq!(fs::read_dir(&target).unwrap().count(), 2);
    }
    // A file where a directory should be.
    let t = TestRoot::new();
    fs::write(t.join("a"), b"").unwrap();
    let e = prepare_err(&t.join(r"a\data"));
    assert_kind(&e, &t.join("a"), KindProblem::NotADirectory);
}

// ------------------------------------------------------------------ contents

/// A safe data directory, locked, with every name the store uses, including leftovers.
fn filled() -> (TestRoot, PathBuf, LockedDir) {
    let t = TestRoot::new();
    let data = t.join("data");
    let dir = locked(&data);
    fs::create_dir(data.join(STORE_DIR)).unwrap();
    for file in [
        "initialized",
        "initialized.tmp",
        "unknown",
        r"store\bridge.db",
        r"store\bridge.db-journal",
        r"store\anchor",
        r"store\anchor.tmp",
        r"store\db.key",
    ] {
        fs::write(data.join(file), b"x").unwrap();
    }
    (t, data, dir)
}

#[test]
fn safe_contents_and_crash_leftovers_are_accepted() {
    let (_t, data, dir) = filled();
    dir.check().unwrap();
    fs::create_dir(data.join(STAGING_DIR)).unwrap();
    fs::write(data.join(r"store.init\db.key"), b"x").unwrap();
    dir.check().unwrap();
}

/// The folders the daemon makes beside the store do not stop the next start.
#[test]
fn the_daemons_own_folders_are_accepted() {
    let (_t, data, dir) = filled();
    for sub in [crate::MCP_BACKUP_DIR, crate::ATTACH_STAGING_DIR] {
        fs::create_dir(data.join(sub)).unwrap();
        fs::write(data.join(sub).join("file"), b"x").unwrap();
    }
    // The browser's profiles are trees: only their folder is checked.
    fs::create_dir_all(data.join(crate::BROWSER_DIR).join(r"p-1\Default")).unwrap();
    dir.check().unwrap();
}

#[test]
fn every_planted_entry_is_checked_whatever_its_name() {
    for planted in [
        "initialized",
        "unknown",
        STORE_DIR,
        LOCK_FILE,
        r"store\anchor",
        r"store\anchor.tmp",
        r"store\bridge.db-journal",
        r"store\something-else",
        r"store.init\planted",
    ] {
        let (_t, data, dir) = filled();
        let path = data.join(planted);
        if !path.exists() {
            let _ = fs::create_dir(path.parent().unwrap());
            fs::write(&path, b"x").unwrap();
        }
        // Read access is enough to be refused, and the ACL stays.
        set_dacl(&path, &loose("", "FR"));
        let before = security(&path);
        let e = dir.check().unwrap_err();
        assert_permissions(&e, &path, Rule::Access(FILE_GENERIC_READ));
        assert_eq!(security(&path), before);
    }
    // The directory itself is checked again as well.
    let (_t, data, dir) = filled();
    set_dacl(&data, &loose("", "FR"));
    let e = dir.check().unwrap_err();
    assert_permissions(&e, &data, Rule::Access(FILE_GENERIC_READ));
}

#[test]
fn wrong_types_links_and_hard_links_are_refused() {
    use KindProblem::{HardLinks, NotADirectory, ReparsePoint, UnexpectedDirectory};
    // Unexpected directories, including a known name in the wrong letter case.
    for name in ["Store", "other", r"store\deeper", r"store\store"] {
        let (_t, data, dir) = filled();
        if name == "Store" {
            fs::rename(data.join(STORE_DIR), data.join("moved")).unwrap();
            fs::rename(data.join("moved"), data.join("Store")).unwrap();
        } else {
            fs::create_dir(data.join(name)).unwrap();
        }
        let e = dir.check().unwrap_err();
        assert_kind(&e, &data.join(name), UnexpectedDirectory);
    }
    // A known directory name used by a file.
    let (_t, data, dir) = filled();
    fs::write(data.join(STAGING_DIR), b"x").unwrap();
    let e = dir.check().unwrap_err();
    assert_kind(&e, &data.join(STAGING_DIR), NotADirectory);

    // Junctions, under known and unknown names. The target is safe.
    for name in [STAGING_DIR, "unknown-link", r"store\link"] {
        let (t, data, dir) = filled();
        let target = t.join("target");
        CheckedDir::prepare(&target).unwrap();
        junction(&data.join(name), &target);
        let e = dir.check().unwrap_err();
        assert_kind(&e, &data.join(name), ReparsePoint);
    }

    // Hard links, from inside or outside the directory.
    for name in ["initialized", r"store\anchor", r"store\planted", LOCK_FILE] {
        let (t, data, dir) = filled();
        let path = data.join(name);
        if name.ends_with("planted") {
            fs::write(t.join("outside"), b"x").unwrap();
            fs::hard_link(t.join("outside"), &path).unwrap();
        } else if name == LOCK_FILE {
            // The lock cannot be opened again, so put a linked file in its place and lock that.
            drop(dir);
            fs::hard_link(&path, t.join("outside")).unwrap();
            let e = locked(&data).check().unwrap_err();
            assert_kind(&e, &path, HardLinks(2));
            continue;
        } else {
            fs::hard_link(&path, t.join("outside")).unwrap();
        }
        let e = dir.check().unwrap_err();
        assert_kind(&e, &path, HardLinks(2));
    }
}

/// The lock is held without sharing, so reading it through another handle fails. It is checked
/// through its own handle, which must be the lock file of this directory.
#[test]
fn the_held_lock_file_is_checked_through_its_own_handle() {
    let (t, data, dir) = filled();
    let e = File::open(data.join(LOCK_FILE)).unwrap_err();
    assert_eq!(e.raw_os_error(), Some(32), "ERROR_SHARING_VIOLATION");
    dir.check().unwrap();

    // Other code cannot build these pairs.
    let other = t.join("other");
    let foreign = locked(&other);
    let e = dir.dir.check_contents(&foreign.lock).unwrap_err();
    assert_kind(&e, &data.join(LOCK_FILE), KindProblem::Elsewhere);
    // Locked, but not under its own name.
    let odd = match DirLock::acquire_nofollow(&other.join("odd.lock")) {
        Ok(lock) => lock,
        Err(_) => panic!("cannot lock"),
    };
    drop(foreign);
    fs::remove_file(other.join(LOCK_FILE)).unwrap();
    let other_dir = CheckedDir::prepare(&other).unwrap();
    let e = other_dir.check_contents(&odd).unwrap_err();
    assert_kind(&e, &other.join(LOCK_FILE), KindProblem::LockNotListed);
}

#[link(name = "kernel32")]
#[allow(unsafe_code)]
unsafe extern "system" {
    /// Declared here because the crate does not enable the `windows-sys` feature that has it.
    fn DeviceIoControl(
        file: HANDLE,
        code: u32,
        input: *const core::ffi::c_void,
        input_len: u32,
        output: *mut core::ffi::c_void,
        output_len: u32,
        returned: *mut u32,
        overlapped: *mut core::ffi::c_void,
    ) -> i32;
}

/// Turn a file that this test created into a reparse point with a made-up tag that is not from
/// Microsoft. Unlike a symlink, that needs no privilege.
#[allow(unsafe_code)]
fn make_reparse_point(path: &Path) {
    const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00a4;
    // REPARSE_GUID_DATA_BUFFER: tag, data length, reserved, GUID, data.
    let mut buffer = 0x0000_1f2eu32.to_le_bytes().to_vec();
    buffer.extend([4, 0, 0, 0]);
    buffer.extend(uuid::Uuid::new_v4().into_bytes());
    buffer.extend(*b"test");
    let file = OpenOptions::new()
        .write(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .unwrap();
    let mut returned = 0;
    // SAFETY: the file is open, `buffer` is readable for its length, `returned` is writable, and
    // the unused pointers are null.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_REPARSE_POINT,
            buffer.as_ptr().cast(),
            buffer.len() as u32,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
        )
    };
    let error = io::Error::last_os_error();
    assert_ne!(ok, 0, "cannot create a reparse point: {error}");
}

/// Opening a reparse point normally makes Windows act on it. Only an open that does not follow it
/// reaches the file itself, and then the check of that same handle refuses it. A real symlink is
/// covered by an ignored test below.
#[test]
fn the_lock_file_is_opened_without_following_a_link() {
    let t = TestRoot::new();
    let data = t.join("data");
    drop(locked(&data));
    let path = data.join(LOCK_FILE);
    make_reparse_point(&path);
    // The control: following it fails, so the next step shows that it was not followed.
    let e = File::open(&path).unwrap_err();
    assert_eq!(e.raw_os_error(), Some(1920), "ERROR_CANT_ACCESS_FILE: {e}");
    let dir = match CheckedDir::prepare(&data).unwrap().lock() {
        Ok(dir) => dir,
        Err(e) => panic!("the link was followed: {e}"),
    };
    let e = dir.check_contents().unwrap_err();
    assert_kind(&e, &path, KindProblem::ReparsePoint);
}

/// A dangling link would also create its target if it were followed.
#[test]
#[ignore = "NOT TESTED by default: file symlinks need Developer Mode or the symlink privilege"]
fn a_symlinked_lock_file_is_not_followed() {
    for target_exists in [true, false] {
        let t = TestRoot::new();
        let data = t.join("data");
        CheckedDir::prepare(&data).unwrap();
        let (target, path) = (t.join("target"), data.join(LOCK_FILE));
        if target_exists {
            fs::write(&target, b"").unwrap();
        }
        if let Err(e) = std::os::windows::fs::symlink_file(&target, &path) {
            panic!("NOT TESTED: cannot create a file symlink: {e}");
        }
        let dir = locked(&data);
        assert_eq!(target.exists(), target_exists, "the target was created");
        let e = dir.check_contents().unwrap_err();
        assert_kind(&e, &path, KindProblem::ReparsePoint);
    }
}

/// The lock lasts exactly as long as what owns it, at each step, and excludes the old lock path
/// that the store still uses. The old path also excludes the new one.
#[test]
fn the_lock_lives_as_long_as_the_verified_directory() {
    let t = TestRoot::new();
    let data = t.join("data");
    let prepare = || CheckedDir::prepare(&data).unwrap();
    let in_use = || {
        let e = prepare().lock().expect_err("the directory must be in use");
        assert!(matches!(&e, DirError::InUse { .. }), "{e:?}");
        assert!(e.to_string().contains(&show(&data)), "{e}");
        let old = DirLock::acquire(&data.join(LOCK_FILE));
        assert!(matches!(old, Err(LockError::InUse)));
    };
    let dir = prepare().lock().unwrap();
    in_use();
    let mut dir = dir.check_contents().unwrap();
    in_use();
    assert_eq!(dir.recheck().unwrap(), Layout::Empty);
    assert_eq!(dir.path_id(), prepare().path_id());
    in_use();
    drop(dir);
    let old = match DirLock::acquire(&data.join(LOCK_FILE)) {
        Ok(lock) => lock,
        Err(_) => panic!("the lock was not released"),
    };
    let e = prepare().lock().expect_err("the old lock must count");
    assert!(matches!(e, DirError::InUse { .. }), "{e:?}");
    drop(old);
    // A failed check of the contents releases it as well.
    fs::create_dir(data.join("unexpected")).unwrap();
    assert!(locked(&data).check_contents().is_err());
    locked(&data);
}

#[test]
fn the_layout_comes_from_the_checked_listing() {
    use Layout::{Empty, StagingOnly, Store, StoreMissing, Unexpected};
    for (names, want) in [
        (&[][..], Empty),
        (&["store/"], Store),
        (&["store/", "initialized"], Store),
        (&["store/", "initialized", "other"], Store),
        (&["store/", "store.init/"], Unexpected),
        (&["store/", "initialized", "store.init/"], Unexpected),
        (&["initialized"], StoreMissing),
        (&["initialized", "other"], StoreMissing),
        (&["initialized", "store.init/"], StoreMissing),
        (&["store.init/"], StagingOnly),
        (&["store.init/", "other"], StagingOnly),
        (&["other"], Unexpected),
        (&["initialized.tmp"], Unexpected),
        // Windows would find this under the right name, but it must not count as empty either.
        (&["Initialized"], Unexpected),
    ] {
        let t = TestRoot::new();
        let data = t.join("data");
        let mut dir = locked(&data).check_contents().unwrap();
        assert_eq!(dir.layout(), Empty);
        for name in names {
            match name.strip_suffix('/') {
                Some(name) => fs::create_dir(data.join(name)).unwrap(),
                None => fs::write(data.join(name), b"x").unwrap(),
            }
        }
        assert_eq!(dir.layout(), Empty, "only a check may change it");
        assert_eq!(dir.recheck().unwrap(), want, "{names:?}");
        drop(dir);
        let dir = locked(&data).check_contents().unwrap();
        assert_eq!(dir.layout(), want, "{names:?}");
    }
    // After a failed check, an older layout must not count any more.
    let t = TestRoot::new();
    let data = t.join("data");
    let mut dir = locked(&data).check_contents().unwrap();
    fs::create_dir(data.join("deep")).unwrap();
    dir.recheck().unwrap_err();
    assert_eq!(dir.layout(), Unexpected);
    fs::remove_dir(data.join("deep")).unwrap();
    assert_eq!(dir.recheck().unwrap(), Empty);
}

/// Errors name the real cause and never suggest changing permissions, links or the registry.
#[test]
fn refusals_explain_unsupported_places() {
    let t = TestRoot::new();
    let target = t.join("target");
    CheckedDir::prepare(&target).unwrap();
    junction(&t.join("link"), &target);
    let link = prepare_err(&t.join(r"link\data")).to_string();
    let volume = |problem| DirError::Volume {
        path: r"E:\".into(),
        problem,
    };
    let refs = volume(VolumeProblem::NotNtfs).to_string();
    let subst = volume(VolumeProblem::NotVolumeRoot).to_string();
    for (text, words) in [
        (&link, &["junction", "profile", "AppData", "no links"][..]),
        (&refs, &["ReFS", "Dev Drive", "local NTFS drive"]),
        (&subst, &["subst", "real drive"]),
    ] {
        for word in words {
            assert!(text.contains(word), "{word}: {text}");
        }
        for unsafe_advice in ["delete", "icacls", "take ownership", "disable", "registry"] {
            assert!(!text.to_lowercase().contains(unsafe_advice), "{text}");
        }
    }
}

/// Another process really creates the directory between our check and our attempt to create it.
/// **It runs as the same user.** So this proves that losing the race is handled, with the result
/// checked like any other directory. It does not prove anything about the owner check, which only
/// the SDDL tests cover. A real second account was not tested.
#[test]
fn a_directory_created_by_another_process_at_the_same_moment_is_checked() {
    for (parent_dacl, safe) in [(private_dacl(), true), (loose("OICIIO", "FA"), false)] {
        let t = TestRoot::new();
        let parent = t.join("parent");
        CheckedDir::prepare(&parent).unwrap();
        // Our own call would not inherit this; the other process's plain `mkdir` does.
        set_dacl(&parent, &parent_dacl);
        let data = parent.join("data");
        let plant = data.clone();
        let ran = std::rc::Rc::new(std::cell::Cell::new(false));
        let done = ran.clone();
        BEFORE_CREATE.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |path| {
                assert_eq!(show(path), show(&plant));
                assert!(!plant.exists());
                let mut mkdir = Command::new("cmd");
                let out = mkdir.args(["/c", "mkdir"]).arg(&plant).output().unwrap();
                assert!(out.status.success() && plant.is_dir(), "{out:?}");
                done.set(true);
            }));
        });
        let result = CheckedDir::prepare(&data);
        assert!(ran.get(), "the other process did not run");
        let left = security(&data);
        if safe {
            let again = CheckedDir::prepare(&data).unwrap();
            assert_eq!(result.unwrap().path_id(), again.path_id());
        } else {
            let e = result.expect_err("the loose directory must be refused");
            assert_permissions(&e, &data, Rule::Access(FILE_ALL_ACCESS));
            prepare_err(&data);
            assert_eq!(security(&data), left, "the ACL must be left alone");
        }
    }
}

/// The default run lists this as ignored, not as passed. Running it on a volume without short
/// names fails.
#[test]
#[ignore = "NOT TESTED by default: needs 8.3 short names on the volume of the test root"]
#[allow(unsafe_code)]
fn a_short_name_gives_the_same_directory() {
    use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
    let t = TestRoot::new();
    let data = t.join(r"a long parent name\a long data directory name");
    let want = CheckedDir::prepare(&data).unwrap().path_id();
    let wide: Vec<u16> = data.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut buf = [0u16; 1024];
    // SAFETY: the path is NUL-terminated, and `buf` is writable for the given number of units.
    let len =
        unsafe { GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    assert!(len > 0 && len < buf.len(), "{}", io::Error::last_os_error());
    let short = PathBuf::from(OsString::from_wide(&buf[..len]));
    let (name, long) = (short.file_name().unwrap(), data.file_name().unwrap());
    if name == long || !name.to_string_lossy().contains('~') {
        panic!("NOT TESTED: this volume has no 8.3 short names ({short:?})");
    }
    let dir = CheckedDir::prepare(&short).unwrap();
    assert_eq!(dir.path_id(), want);
    dir.lock().unwrap().check_contents().unwrap();
    println!("TESTED with {}", short.display());
}

/// The default run lists this as ignored, not as passed. Running it without the privilege fails.
#[test]
#[ignore = "NOT TESTED by default: file symlinks need Developer Mode or the symlink privilege"]
fn file_symlinks_are_refused() {
    let (t, data, dir) = filled();
    fs::write(t.join("target"), b"x").unwrap();
    let link = data.join(r"store\link");
    if let Err(e) = std::os::windows::fs::symlink_file(t.join("target"), &link) {
        panic!("NOT TESTED: cannot create a file symlink: {e}");
    }
    let e = dir.check().unwrap_err();
    assert_kind(&e, &link, KindProblem::ReparsePoint);
}
