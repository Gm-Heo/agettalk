//! `chat_root` on a real file system (docs/design/ai-talk-group.md §1.4, T67, SEC-TALK-05,
//! SEC-TALK-06).
//!
//! Folders are made below `AGETTALK_TEST_ROOT` (on D: on Windows; `.work/env.sh` sets it, the
//! Linux check image sets its own) and removed at the end of each test. The context (home, data,
//! install and system folders) is made of folders inside the test folder, so nothing outside it
//! is judged.

#![cfg(any(target_os = "linux", target_os = "macos", windows))]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use bridge_os::chat_root::{
    ForbiddenReason, MAX_PROJECTS, MAX_ROOT_ENTRIES, PlaceError, PlacedFile, RootContext,
    RootError, RoomFileError, RootWarning, SubdirSize, UPLOADS_DIR, UserId, ValidatedRoot,
    create_chat_folder, create_room_file, free_space, is_chat_folder_name, list_projects,
    measure_room_subdir, new_chat_folder_name, open_chat_folder, open_root_checked,
    read_room_file, read_room_file_part, remove_empty_chat_folder, remove_room_file,
    resolve_project, room_relative_path, validate_root,
};
use bridge_os::exe_identity::HeldDir;

/// A fresh, private folder below the test root (canonical), removed on drop.
struct Temp(PathBuf);

impl Temp {
    fn new(tag: &str) -> Temp {
        static N: AtomicU32 = AtomicU32::new(0);
        let root = std::env::var_os("AGETTALK_TEST_ROOT")
            .filter(|r| !r.is_empty())
            .map(PathBuf::from)
            .expect("AGETTALK_TEST_ROOT is not set (source .work/env.sh)");
        #[cfg(windows)]
        assert!(
            !root
                .to_string_lossy()
                .to_ascii_uppercase()
                .starts_with("C:"),
            "AGETTALK_TEST_ROOT must not be on C: ({})",
            root.display()
        );
        fs::create_dir_all(&root).unwrap();
        let p = root.join(format!(
            "bridge-os-root-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        mkdir(&p);
        Temp(fs::canonicalize(&p).unwrap())
    }

    /// `rel` with `/` between names. Joined name by name: the base is a `\\?\` path on Windows,
    /// where `/` is not a separator.
    fn p(&self, rel: &str) -> PathBuf {
        rel.split('/').fold(self.0.clone(), |p, name| p.join(name))
    }

    fn dir(&self, rel: &str) -> PathBuf {
        let p = self.p(rel);
        mkdir(&p);
        p
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        // Junctions and links are removed, not followed (std).
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A folder only the owner may write (the Unix root rule).
fn mkdir(p: &Path) {
    fs::create_dir(p).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

fn s(p: &Path) -> &str {
    p.to_str().expect("test paths are Unicode")
}

/// The character part of the ProjectName rule of design §1.4 (first a Unicode letter or digit,
/// then letters, digits or `._-`, 1 to 64 characters, no trailing dot), as the daemon passes it
/// from bridge-rooms.
fn accept(n: &str) -> bool {
    let mut chars = n.chars();
    n.chars().count() <= 64
        && chars.next().is_some_and(char::is_alphanumeric)
        && chars.all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && !n.ends_with('.')
}

/// A permissive rule: only the module's own floor applies.
fn any(_: &str) -> bool {
    true
}

/// home (with the data folder inside), install, a system folder and `work`, the root to use.
struct Fixture {
    t: Temp,
    ctx: RootContext,
    work: PathBuf,
}

fn fixture(tag: &str) -> Fixture {
    let t = Temp::new(tag);
    let home = t.dir("home");
    let data = t.dir("home/data");
    let install = t.dir("install");
    let sys = t.dir("sys");
    let work = t.dir("work");
    let ctx = RootContext {
        data_dir: data,
        install_dir: install,
        home_dir: home,
        current_user: UserId::current().unwrap(),
        system_dirs: vec![sys],
    };
    Fixture { t, ctx, work }
}

fn refused(r: Result<ValidatedRoot, RootError>) -> RootError {
    match r {
        Err(e) => e,
        Ok(v) => panic!("accepted: {v:?}"),
    }
}

fn forbidden(r: Result<ValidatedRoot, RootError>) -> ForbiddenReason {
    match refused(r) {
        RootError::Forbidden(reason) => reason,
        e => panic!("{e:?}"),
    }
}

// ---- Both platforms ----

#[test]
fn sec_talk_05_root_rejections() {
    let f = fixture("reject");
    let ctx = &f.ctx;
    let t = &f.t;

    for p in ["", "relative", "relative/x"] {
        let e = refused(validate_root(p, ctx));
        assert!(matches!(e, RootError::NotAbsolute), "{p}: {e:?}");
        assert_eq!(e.code(), "root_not_absolute");
    }

    fs::write(t.0.join("file.txt"), b"x").unwrap();
    for p in [t.0.join("missing"), t.0.join("file.txt")] {
        let e = refused(validate_root(s(&p), ctx));
        assert!(
            matches!(e, RootError::NotDirectory),
            "{}: {e:?}",
            p.display()
        );
        assert_eq!(e.code(), "root_not_directory");
    }

    let sub_data = t.dir("home/data/db");
    let sub_install = t.dir("install/bin");
    let sub_sys = t.dir("sys/config");
    for (p, want) in [
        (t.p("home"), ForbiddenReason::Home),
        (t.0.clone(), ForbiddenReason::ContainsHome),
        (t.p("home/data"), ForbiddenReason::DataDir),
        (sub_data, ForbiddenReason::DataDir),
        (t.0.join("install"), ForbiddenReason::InstallDir),
        (sub_install, ForbiddenReason::InstallDir),
        (t.0.join("sys"), ForbiddenReason::SystemDir),
        (sub_sys, ForbiddenReason::SystemDir),
    ] {
        let r = validate_root(s(&p), ctx);
        assert_eq!(forbidden(r), want, "{}", p.display());
    }
    assert_eq!(
        refused(validate_root(s(&t.0.join("home")), ctx)).code(),
        "root_forbidden"
    );

    // A folder below home that is none of the above is fine (home is not a system folder).
    let code = t.dir("home/code");
    validate_root(s(&code), ctx).unwrap();

    // The file system root.
    #[cfg(unix)]
    assert_eq!(
        forbidden(validate_root("/", ctx)),
        ForbiddenReason::FilesystemRoot
    );
    #[cfg(windows)]
    {
        let drive = PathBuf::from(&s(&t.0)[..r"\\?\D:\".len()]);
        assert_eq!(
            forbidden(validate_root(s(&drive), ctx)),
            ForbiddenReason::FilesystemRoot,
            "{}",
            drive.display()
        );
        let plain = &s(&t.0)[r"\\?\".len()..r"\\?\D:\".len()];
        assert_eq!(
            forbidden(validate_root(plain, ctx)),
            ForbiddenReason::FilesystemRoot,
            "{plain}"
        );
    }

    // The root that is allowed.
    let ok = validate_root(s(&f.work), ctx).unwrap();
    assert_eq!(ok.canonical, f.work);
    assert_eq!(ok.file_id, HeldDir::open(&f.work).unwrap().file_id());
    assert!(!ok.warnings.contains(&RootWarning::CanonicalDiffers));
    assert_eq!(ok.saved().canonical, f.work);
}

/// The given path itself is a link (Unix symlink; Windows junction or symbolic link where they
/// can be made without administrator rights).
#[test]
fn sec_talk_05_link_as_root_is_refused() {
    let f = fixture("rootlink");
    let link = f.t.0.join("link");
    if !make_dir_link(&f.work, &link) {
        eprintln!("SKIP: no directory link could be made without administrator rights");
        return;
    }
    assert_eq!(
        forbidden(validate_root(s(&link), &f.ctx)),
        ForbiddenReason::Link
    );
    // With a trailing separator too (Unix would follow `link/`).
    let trailing = format!("{}{}", s(&link), std::path::MAIN_SEPARATOR);
    assert_eq!(
        forbidden(validate_root(&trailing, &f.ctx)),
        ForbiddenReason::Link
    );
}

/// SEC-TALK-06 / T67: the saved file ID is checked at every lane start.
#[test]
fn sec_talk_06_fileid_recheck_on_start() {
    let f = fixture("swap");
    let saved = validate_root(s(&f.work), &f.ctx).unwrap().saved();
    let first = open_root_checked(&saved).unwrap();
    assert_eq!(first.canonical_path(), f.work.as_path());
    assert_eq!(first.file_id(), saved.file_id);
    drop(first);

    // Renamed away and a new folder made under the old name: another object.
    let old = f.t.0.join("work-old");
    fs::rename(&f.work, &old).unwrap();
    mkdir(&f.work);
    let e = open_root_checked(&saved).unwrap_err();
    assert!(matches!(e, RootError::Changed), "{e:?}");
    assert_eq!(e.code(), "root_changed");

    // Gone.
    fs::remove_dir(&f.work).unwrap();
    assert!(matches!(open_root_checked(&saved), Err(RootError::Changed)));

    // A file in its place.
    fs::write(&f.work, b"x").unwrap();
    assert!(matches!(open_root_checked(&saved), Err(RootError::Changed)));
    fs::remove_file(&f.work).unwrap();

    // The original back under its name: accepted again.
    fs::rename(&old, &f.work).unwrap();
    open_root_checked(&saved).unwrap();
}

/// Swapping the root after it was opened for a lane: Windows refuses the rename while the root
/// is held; on Unix the next project lookup sees that the path leads elsewhere.
#[test]
fn sec_talk_06_swap_after_open_is_seen() {
    let f = fixture("swapheld");
    fs::create_dir(f.work.join("proj")).unwrap();
    let saved = validate_root(s(&f.work), &f.ctx).unwrap().saved();
    let root = open_root_checked(&saved).unwrap();
    resolve_project(&root, &f.ctx, "proj", accept).unwrap();
    let old = f.t.0.join("work-old");

    #[cfg(windows)]
    {
        assert!(
            fs::rename(&f.work, &old).is_err(),
            "a held root must not be renamable"
        );
        drop(root);
        fs::rename(&f.work, &old).unwrap();
    }
    #[cfg(unix)]
    {
        fs::rename(&f.work, &old).unwrap();
        mkdir(&f.work);
        fs::create_dir(f.work.join("proj")).unwrap();
        let e = resolve_project(&root, &f.ctx, "proj", accept).unwrap_err();
        assert!(matches!(e, RootError::Changed), "{e:?}");
        drop(root);
    }
    assert!(matches!(open_root_checked(&saved), Err(RootError::Changed)));
}

#[test]
fn projects_are_direct_folders_with_valid_names_in_byte_order() {
    let f = fixture("list");
    for d in [
        "alpha",
        "Beta",
        "gamma-1",
        ".hidden",
        "-dash",
        "bad name",
        "dot.",
        "왔다감",
        "a$b",
    ] {
        // `dot.` cannot be made on Windows (the trailing dot is dropped): skip it there.
        if cfg!(windows) && d.ends_with('.') {
            continue;
        }
        fs::create_dir(f.work.join(d)).unwrap();
    }
    fs::create_dir(f.work.join("alpha").join("nested")).unwrap();
    fs::write(f.work.join("file.txt"), b"x").unwrap();
    let linked = make_dir_link(&f.work.join("alpha"), &f.work.join("linked"));
    let outside = make_dir_link(&f.t.0.join("home"), &f.work.join("outside"));
    if !linked || !outside {
        eprintln!(
            "SKIP (links part): no directory link could be made without administrator rights"
        );
    }

    let root = open_root_checked(&validate_root(s(&f.work), &f.ctx).unwrap().saved()).unwrap();
    let names = |l: bridge_os::chat_root::ProjectList| -> Vec<String> {
        assert!(!l.truncated);
        l.entries.into_iter().map(|e| e.name).collect()
    };
    assert_eq!(
        names(list_projects(&root, &f.ctx, accept).unwrap()),
        ["Beta", "alpha", "gamma-1", "왔다감"]
    );
    // The floor alone has the same character rule (B8): a leading `.` or `-`, a space or `$`
    // never pass, whatever the caller's rule; links, files and `dot.` stay out too.
    assert_eq!(
        names(list_projects(&root, &f.ctx, any).unwrap()),
        ["Beta", "alpha", "gamma-1", "왔다감"]
    );
}

/// B2: a root that contains the install folder is refused, as one that contains the data folder.
#[test]
fn sec_talk_05_root_containing_install_is_refused() {
    let mut f = fixture("instout");
    let outer = f.t.dir("outer");
    f.ctx.install_dir = f.t.dir("outer/bin");
    assert_eq!(
        forbidden(validate_root(s(&outer), &f.ctx)),
        ForbiddenReason::InstallDir
    );
    validate_root(s(&f.work), &f.ctx).unwrap();
}

/// B2: a home at the file system root would switch the system-folder check off; such a context
/// refuses everything (`root_unavailable`).
#[test]
fn a_context_home_at_the_filesystem_root_is_refused() {
    let mut f = fixture("homeroot");
    f.ctx.home_dir = f.work.ancestors().last().unwrap().to_path_buf();
    let e = refused(validate_root(s(&f.work), &f.ctx));
    assert_eq!(e.code(), "root_unavailable", "{e:?}");
}

/// B2: a root in a home subfolder that holds keys is allowed with a warning.
#[test]
fn a_root_in_a_sensitive_home_folder_is_warned_about() {
    let f = fixture("sensitive");
    let ssh = f.t.dir("home/.ssh");
    let v = validate_root(s(&ssh), &f.ctx).unwrap();
    assert!(v.warnings.contains(&RootWarning::SensitiveFolder), "{v:?}");
    f.t.dir("home/AppData");
    f.t.dir("home/AppData/Roaming");
    let roaming = f.t.dir("home/AppData/Roaming/tool");
    let v = validate_root(s(&roaming), &f.ctx).unwrap();
    assert!(v.warnings.contains(&RootWarning::SensitiveFolder), "{v:?}");
    let code = f.t.dir("home/code");
    let v = validate_root(s(&code), &f.ctx).unwrap();
    assert!(!v.warnings.contains(&RootWarning::SensitiveFolder), "{v:?}");
}

/// B3: context folders given through a link (junction on Windows, no administrator rights) are
/// still recognised (canonical keys and file IDs).
#[test]
fn sec_talk_05_context_reached_through_a_link() {
    let mut f = fixture("ctxlink");
    let link = f.t.0.join("homelink");
    if !make_dir_link(&f.t.p("home"), &link) {
        eprintln!("SKIP: no directory link could be made without administrator rights");
        return;
    }
    f.ctx.home_dir = link.clone();
    f.ctx.data_dir = link.join("data");
    assert_eq!(
        forbidden(validate_root(s(&f.t.p("home")), &f.ctx)),
        ForbiddenReason::Home
    );
    assert_eq!(
        forbidden(validate_root(s(&f.t.p("home/data")), &f.ctx)),
        ForbiddenReason::DataDir
    );
    validate_root(s(&f.work), &f.ctx).unwrap();
}

/// B2: `list_projects` and `resolve_project` check the root and the project against the context
/// again: a context that changed since the root was saved refuses.
#[test]
fn projects_are_checked_against_the_context_again() {
    let f = fixture("recheck");
    fs::create_dir(f.work.join("proj")).unwrap();
    let root = open_root_checked(&validate_root(s(&f.work), &f.ctx).unwrap().saved()).unwrap();
    resolve_project(&root, &f.ctx, "proj", accept).unwrap();
    // The install folder is now the project folder.
    let mut ctx = f.ctx.clone();
    ctx.install_dir = f.work.join("proj");
    let e = resolve_project(&root, &ctx, "proj", accept).unwrap_err();
    assert!(
        matches!(e, RootError::Forbidden(ForbiddenReason::InstallDir)),
        "{e:?}"
    );
    assert!(matches!(
        list_projects(&root, &ctx, accept),
        Err(RootError::Forbidden(ForbiddenReason::InstallDir))
    ));
    // The project hands the CLI a plain path.
    let r = resolve_project(&root, &f.ctx, "proj", accept).unwrap();
    let cli = r.cli_path().unwrap();
    assert!(
        !cli.to_string_lossy().starts_with(r"\\?\"),
        "{}",
        cli.display()
    );
    assert_eq!(fs::canonicalize(&cli).unwrap(), r.path);
}

#[test]
fn project_lists_stop_at_64() {
    let f = fixture("many");
    for i in 0..70 {
        fs::create_dir(f.work.join(format!("p{i:02}"))).unwrap();
    }
    let root = open_root_checked(&validate_root(s(&f.work), &f.ctx).unwrap().saved()).unwrap();
    let l = list_projects(&root, &f.ctx, accept).unwrap();
    assert!(l.truncated);
    assert_eq!(l.entries.len(), MAX_PROJECTS);
    assert_eq!(l.entries[0].name, "p00");
    assert_eq!(l.entries[63].name, "p63");
}

#[test]
fn projects_resolve_by_exact_name_only() {
    let f = fixture("resolve");
    fs::create_dir(f.work.join("alpha")).unwrap();
    fs::write(f.work.join("file.txt"), b"x").unwrap();
    let root = open_root_checked(&validate_root(s(&f.work), &f.ctx).unwrap().saved()).unwrap();

    let r = resolve_project(&root, &f.ctx, "alpha", accept).unwrap();
    assert_eq!(r.path, f.work.join("alpha"));
    assert_eq!(r.held().canonical_path(), r.path.as_path());
    assert_eq!(r.file_id, HeldDir::open(&r.path).unwrap().file_id());
    drop(r);

    for name in [
        "",
        ".",
        "..",
        "../work",
        "alpha/..",
        "alpha/nested",
        r"alpha\..",
        "x:y",
        // Another letter case (a case-insensitive file system would open it).
        "ALPHA",
        "Alpha",
        "missing",
        "file.txt",
        "alpha.",
        "alpha ",
    ] {
        let e = resolve_project(&root, &f.ctx, name, any).unwrap_err();
        assert!(matches!(e, RootError::UnknownProject), "{name:?}: {e:?}");
        assert_eq!(e.code(), "project_unknown");
    }
    #[cfg(windows)]
    for name in ["CON", "nul", "com1"] {
        assert!(matches!(
            resolve_project(&root, &f.ctx, name, any),
            Err(RootError::UnknownProject)
        ));
    }
    // The caller's rule is applied too.
    assert!(matches!(
        resolve_project(&root, &f.ctx, "alpha", |_| false),
        Err(RootError::UnknownProject)
    ));
}

/// SEC-TALK-06: a project that is a link (to a folder inside or outside the root) is refused.
#[test]
fn sec_talk_06_symlink_project_rejected() {
    let f = fixture("projlink");
    fs::create_dir(f.work.join("alpha")).unwrap();
    let inside = make_dir_link(&f.work.join("alpha"), &f.work.join("inside"));
    let outside = make_dir_link(&f.t.0.join("home"), &f.work.join("outside"));
    if !inside || !outside {
        eprintln!("SKIP: no directory link could be made without administrator rights");
        return;
    }
    let root = open_root_checked(&validate_root(s(&f.work), &f.ctx).unwrap().saved()).unwrap();
    for name in ["inside", "outside"] {
        let e = resolve_project(&root, &f.ctx, name, accept).unwrap_err();
        assert!(matches!(e, RootError::ProjectEscapes), "{name}: {e:?}");
        assert_eq!(e.code(), "project_escapes");
    }
    resolve_project(&root, &f.ctx, "alpha", accept).unwrap();
}

// ---- Room folders (owner decision 2026-12-10) ----

#[test]
fn chat_folder_names_are_random_and_well_formed() {
    let a = new_chat_folder_name().unwrap();
    let b = new_chat_folder_name().unwrap();
    assert!(is_chat_folder_name(&a), "{a}");
    assert!(is_chat_folder_name(&b), "{b}");
    assert_ne!(a, b);
    assert_eq!(a.len(), 15);
    for bad in [
        "",
        "chat-",
        "chat-abcdefghi",
        "chat-abcdefghijk",
        "chat-ABCDEFGHIJ",
        "chat-abcdefgh01",
        "Chat-abcdefghij",
        "chat_abcdefghij",
        "alpha",
    ] {
        assert!(!is_chat_folder_name(bad), "{bad}");
    }
}

#[test]
fn chat_folder_create_open_and_remove() {
    let f = fixture("chatfolder");
    let root = open_root_checked(&validate_root(s(&f.work), &f.ctx).unwrap().saved()).unwrap();
    let made = create_chat_folder(&root, &f.ctx).unwrap();
    assert!(is_chat_folder_name(&made.name));
    let path = f.work.join(&made.name);
    assert!(path.is_dir());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }
    let opened = open_chat_folder(&root, &f.ctx, &made.name, made.file_id).unwrap();
    assert_eq!(opened.path, path);
    assert_eq!(opened.file_id, made.file_id);
    drop(opened);
    // A second folder gets another name.
    let other = create_chat_folder(&root, &f.ctx).unwrap();
    assert_ne!(other.name, made.name);
    // Not empty: left alone.
    fs::write(path.join("work.txt"), b"x").unwrap();
    assert!(!remove_empty_chat_folder(&root, &made.name, made.file_id).unwrap());
    assert!(path.is_dir());
    // Another folder's ID: left alone.
    assert!(!remove_empty_chat_folder(&root, &other.name, made.file_id).unwrap());
    assert!(remove_empty_chat_folder(&root, &other.name, other.file_id).unwrap());
    assert!(!f.work.join(&other.name).exists());
}

#[test]
fn chat_folder_replaced_or_missing_is_unknown() {
    let f = fixture("chatswap");
    let root = open_root_checked(&validate_root(s(&f.work), &f.ctx).unwrap().saved()).unwrap();
    let made = create_chat_folder(&root, &f.ctx).unwrap();
    let path = f.work.join(&made.name);
    fs::remove_dir(&path).unwrap();
    let e = open_chat_folder(&root, &f.ctx, &made.name, made.file_id).unwrap_err();
    assert!(matches!(e, RootError::UnknownProject), "{e:?}");
    // Made again by someone else: another object, not the room's folder.
    mkdir(&path);
    let e = open_chat_folder(&root, &f.ctx, &made.name, made.file_id).unwrap_err();
    assert!(matches!(e, RootError::UnknownProject), "{e:?}");
    // Names that are not room folder names are never opened.
    fs::create_dir(f.work.join("alpha")).unwrap();
    let alpha = HeldDir::open(&f.work.join("alpha")).unwrap().file_id();
    for name in ["alpha", "..", "chat-ABCDEFGHIJ"] {
        let e = open_chat_folder(&root, &f.ctx, name, alpha).unwrap_err();
        assert!(matches!(e, RootError::UnknownProject), "{name}: {e:?}");
    }
}

/// The root is not listed: a folder past `MAX_ROOT_ENTRIES` other entries still opens.
#[test]
fn chat_folder_opens_in_a_crowded_root() {
    let f = fixture("chatcrowd");
    let root = open_root_checked(&validate_root(s(&f.work), &f.ctx).unwrap().saved()).unwrap();
    for i in 0..(MAX_ROOT_ENTRIES + 4) {
        fs::write(f.work.join(format!("f{i:03}")), b"").unwrap();
    }
    let made = create_chat_folder(&root, &f.ctx).unwrap();
    open_chat_folder(&root, &f.ctx, &made.name, made.file_id).unwrap();
}

#[test]
fn chat_folder_link_is_refused() {
    let f = fixture("chatlink");
    let root = open_root_checked(&validate_root(s(&f.work), &f.ctx).unwrap().saved()).unwrap();
    let made = create_chat_folder(&root, &f.ctx).unwrap();
    let path = f.work.join(&made.name);
    let elsewhere = f.t.dir("elsewhere");
    fs::remove_dir(&path).unwrap();
    if !make_dir_link(&elsewhere, &path) {
        eprintln!("SKIP: no directory link could be made without administrator rights");
        return;
    }
    let id = HeldDir::open(&elsewhere).unwrap().file_id();
    let e = open_chat_folder(&root, &f.ctx, &made.name, id).unwrap_err();
    assert!(
        matches!(e, RootError::ProjectEscapes | RootError::UnknownProject),
        "{e:?}"
    );
    assert!(!remove_empty_chat_folder(&root, &made.name, id).unwrap());
}

/// A root that is a forbidden place by now (the context changed): nothing is made.
#[test]
fn chat_folder_not_made_in_a_forbidden_root() {
    let f = fixture("chatforbid");
    let root = open_root_checked(&validate_root(s(&f.work), &f.ctx).unwrap().saved()).unwrap();
    let mut ctx = f.ctx.clone();
    ctx.data_dir = f.t.dir("work/data");
    let e = create_chat_folder(&root, &ctx).unwrap_err();
    assert!(matches!(e, RootError::Forbidden(_)), "{e:?}");
    let made = fs::read_dir(&f.work)
        .unwrap()
        .filter_map(Result::ok)
        .any(|e| is_chat_folder_name(&e.file_name().to_string_lossy()));
    assert!(!made);
}

// ---- read_room_file (MCP send_image, SEC-TALK-18) ----

/// A room folder with `img/a.png`, and a file outside it.
fn room_fixture(tag: &str) -> (Temp, PathBuf) {
    let t = Temp::new(tag);
    let room = t.dir("room");
    t.dir("room/img");
    t.dir("outside");
    fs::write(t.p("room/img/a.png"), b"PNGDATA").unwrap();
    fs::write(t.p("room/top.png"), b"TOP").unwrap();
    fs::write(t.p("outside/secret.png"), b"SECRET").unwrap();
    (t, room)
}

/// Relative and absolute paths below the folder are read; `..`, a path outside, UNC, device and
/// stream paths, a device name and an oversized file are refused before or at the read.
#[test]
fn sec_talk_18_room_file_paths_are_confined() {
    let (t, room) = room_fixture("roomfile");
    assert_eq!(read_room_file(&room, "img/a.png", 64).unwrap(), b"PNGDATA");
    assert_eq!(read_room_file(&room, "top.png", 64).unwrap(), b"TOP");
    // Absolute below the folder (with or without the verbatim prefix).
    let abs = s(&t.p("room/img/a.png")).to_owned();
    assert_eq!(read_room_file(&room, &abs, 64).unwrap(), b"PNGDATA");
    let plain_abs = abs.trim_start_matches(r"\\?\").to_owned();
    assert_eq!(read_room_file(&room, &plain_abs, 64).unwrap(), b"PNGDATA");
    // Up and out, absolute outside, the folder itself.
    for p in ["../outside/secret.png", "img/../../outside/secret.png", "./top.png", ""] {
        assert_eq!(read_room_file(&room, p, 64), Err(RoomFileError::Refused), "{p}");
    }
    let outside = s(&t.p("outside/secret.png")).to_owned();
    assert_eq!(read_room_file(&room, &outside, 64), Err(RoomFileError::Outside));
    assert_eq!(read_room_file(&room, s(&room), 64), Err(RoomFileError::Outside));
    // A stream, a drive in the middle, a device name, a control character.
    for p in ["top.png:secret", "img/a.png::$DATA", "C:x.png", "img/NUL", "con.png", "a\u{1}.png"] {
        assert!(read_room_file(&room, p, 64).is_err(), "{p}");
    }
    // Not a file, too large, missing.
    assert_eq!(read_room_file(&room, "img", 64), Err(RoomFileError::NotFile));
    assert_eq!(read_room_file(&room, "img/a.png", 3), Err(RoomFileError::TooLarge));
    assert_eq!(read_room_file(&room, "img/none.png", 64), Err(RoomFileError::Unreadable));
    #[cfg(windows)]
    {
        for p in [
            r"\\server\share\a.png",
            r"\\.\C:\a.png",
            r"\\?\UNC\server\share\a.png",
            "//server/share/a.png",
        ] {
            assert!(
                matches!(
                    read_room_file(&room, p, 64),
                    Err(RoomFileError::Refused | RoomFileError::Outside)
                ),
                "{p}"
            );
        }
    }
}

/// A folder on the way that is a link (junction on Windows) is refused, even though the file it
/// reaches looks fine; so is a room folder that is itself a link.
#[test]
fn sec_talk_18_links_on_the_way_are_refused() {
    let (t, room) = room_fixture("roomlink");
    if !make_dir_link(&t.p("outside"), &t.p("room/via")) {
        eprintln!("skipped: no directory link could be made");
        return;
    }
    assert_eq!(read_room_file(&room, "via/secret.png", 64), Err(RoomFileError::Link));
    if make_dir_link(&t.p("room"), &t.p("roomlink")) {
        assert_eq!(
            read_room_file(&t.p("roomlink"), "top.png", 64),
            Err(RoomFileError::Link)
        );
    }
    // A file link (needs rights on Windows; skipped there when it can't be made).
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(t.p("outside/secret.png"), t.p("room/l.png")).unwrap();
        assert_eq!(read_room_file(&room, "l.png", 64), Err(RoomFileError::Link));
    }
    #[cfg(windows)]
    {
        let made = std::os::windows::fs::symlink_file(t.p("outside/secret.png"), t.p("room/l.png"));
        if made.is_ok() {
            assert_eq!(read_room_file(&room, "l.png", 64), Err(RoomFileError::Link));
        }
    }
}

/// A file with a second name (a hard link, here to a file outside the folder) is refused, by
/// either name; once the other name is gone the file reads again.
#[test]
fn sec_talk_18_hard_links_are_refused() {
    let (t, room) = room_fixture("roomhard");
    fs::hard_link(t.p("outside/secret.png"), t.p("room/hard.png")).unwrap();
    assert_eq!(read_room_file(&room, "hard.png", 64), Err(RoomFileError::HardLinked));
    fs::hard_link(t.p("room/top.png"), t.p("room/top2.png")).unwrap();
    assert_eq!(read_room_file(&room, "top.png", 64), Err(RoomFileError::HardLinked));
    fs::remove_file(t.p("room/top2.png")).unwrap();
    assert_eq!(read_room_file(&room, "top.png", 64).unwrap(), b"TOP");
}

// ---- create_room_file and read_room_file_part (phone attachments, SEC-ATT-01/08/09) ----

/// A root with one chat folder, opened as a lane start would.
fn chat_room(tag: &str) -> (Fixture, bridge_os::chat_root::ResolvedProject) {
    let f = fixture(tag);
    let root = open_root_checked(&validate_root(s(&f.work), &f.ctx).unwrap().saved()).unwrap();
    let made = create_chat_folder(&root, &f.ctx).unwrap();
    let opened = open_chat_folder(&root, &f.ctx, &made.name, made.file_id).unwrap();
    (f, opened)
}

fn place(
    room: &bridge_os::chat_root::ResolvedProject,
    name: &str,
    bytes: &[u8],
) -> Result<PlacedFile, PlaceError> {
    create_room_file(room, UPLOADS_DIR, name, &mut &bytes[..])
}

/// The desktop VM's pulled files: the Internet zone mark goes on the file just made, only once,
/// and never on another file (a wrong file ID leaves no stream behind).
#[cfg(windows)]
#[test]
fn a_placed_file_is_marked_as_from_the_internet() {
    use bridge_os::chat_root::mark_room_file_from_internet;
    let (_f, room) = chat_room("zone");
    let a = create_room_file(&room, "vm-exchange", "a.docx", &mut &b"DOC"[..]).unwrap();
    let b = create_room_file(&room, "vm-exchange", "b.docx", &mut &b"OTHER"[..]).unwrap();
    let zone = |n: &str| {
        let mut p = room.path.join("vm-exchange").join(n).into_os_string();
        p.push(":Zone.Identifier");
        fs::read(PathBuf::from(p))
    };
    assert!(mark_room_file_from_internet(&room.path, "vm-exchange/a.docx", a.file_id));
    assert_eq!(zone("a.docx").unwrap(), b"[ZoneTransfer]\r\nZoneId=3\r\n");
    assert_eq!(fs::read(room.path.join("vm-exchange").join("a.docx")).unwrap(), b"DOC");
    // Made new only: a second mark is refused (the first stays).
    assert!(!mark_room_file_from_internet(&room.path, "vm-exchange/a.docx", a.file_id));
    assert!(zone("a.docx").is_ok());
    // Another file's ID: nothing is left on `b.docx`.
    assert!(!mark_room_file_from_internet(&room.path, "vm-exchange/b.docx", a.file_id));
    assert!(zone("b.docx").is_err());
    assert!(mark_room_file_from_internet(&room.path, "vm-exchange/b.docx", b.file_id));
    // Path rules: outside, `..`, a stream name.
    for bad in ["../x", "vm-exchange/../a.docx", "vm-exchange/a.docx:s"] {
        assert!(!mark_room_file_from_internet(&room.path, bad, a.file_id), "{bad}");
    }
}

/// SEC-ATT-01: an existing `Uploads` (another case) is the uploads folder where names ignore
/// case; the file is placed in it (not refused as a changed folder), and never overwrites.
#[test]
fn sec_att_01_uploads_in_another_case_is_used() {
    let (_f, room) = chat_room("attcase");
    fs::create_dir(room.path.join("Uploads")).unwrap();
    let a = place(&room, "20261214-093012-a.jpg", b"FIRST").unwrap();
    assert_eq!(a.bytes, 5);
    if cfg!(any(windows, target_os = "macos")) {
        let p = room.path.join("Uploads").join("20261214-093012-a.jpg");
        assert_eq!(fs::read(&p).unwrap(), b"FIRST");
        assert_eq!(
            place(&room, "20261214-093012-a.jpg", b"SECOND"),
            Err(PlaceError::Exists)
        );
        assert_eq!(fs::read(&p).unwrap(), b"FIRST");
    } else {
        // Case-sensitive: `uploads` is its own folder beside `Uploads`.
        let p = room.path.join(UPLOADS_DIR).join("20261214-093012-a.jpg");
        assert_eq!(fs::read(&p).unwrap(), b"FIRST");
    }
}

/// SEC-ATT-09: a placed file never has an execute bit, even a shell script by its content
/// and whatever the process umask lets through.
#[cfg(unix)]
#[test]
fn sec_att_09_no_exec_bit() {
    use std::os::unix::fs::PermissionsExt;
    let (_f, room) = chat_room("attexec");
    place(&room, "20261214-093012-run.txt", b"#!/bin/sh\necho hi\n").unwrap();
    let p = room.path.join(UPLOADS_DIR).join("20261214-093012-run.txt");
    let mode = fs::metadata(&p).unwrap().permissions().mode();
    assert_eq!(mode & 0o111, 0, "{mode:o}");
    assert_eq!(mode & 0o077, 0, "{mode:o}");
}

/// SEC-ATT-01, SEC-ATT-09: `uploads/` is made on first use; a file is only ever created (a taken
/// name is `Exists`, the old bytes stay); names that are not plain names are refused; on Unix the
/// file is 0600 (no execute bit) and the folder 0700.
#[test]
fn sec_att_01_never_overwrites_and_numbers_collisions() {
    let (_f, room) = chat_room("attnew");
    let a = place(&room, "20261214-093012-a.jpg", b"FIRST").unwrap();
    assert_eq!(a.bytes, 5);
    let p = room.path.join(UPLOADS_DIR).join("20261214-093012-a.jpg");
    assert_eq!(fs::read(&p).unwrap(), b"FIRST");
    assert_eq!(
        place(&room, "20261214-093012-a.jpg", b"SECOND"),
        Err(PlaceError::Exists)
    );
    assert_eq!(fs::read(&p).unwrap(), b"FIRST");
    // Another case of the same name on a case-insensitive file system is the same name.
    #[cfg(windows)]
    assert_eq!(
        place(&room, "20261214-093012-A.JPG", b"THIRD"),
        Err(PlaceError::Exists)
    );
    for bad in ["", ".", "..", "a/b.jpg", r"a\b.jpg", "a.jpg:zone", "CON", "a.jpg.", "x\u{1}.md"] {
        assert_eq!(place(&room, bad, b"x"), Err(PlaceError::Refused), "{bad:?}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        let d = room.path.join(UPLOADS_DIR);
        assert_eq!(fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o700);
    }
    // Rolled back: removed only while the name is still that file.
    assert!(!remove_room_file(&room.path, "uploads/20261214-093012-a.jpg", room.file_id));
    assert!(remove_room_file(&room.path, "uploads/20261214-093012-a.jpg", a.file_id));
    assert!(!p.exists());
}

/// SEC-ATT-01: an `uploads` that is a junction (Windows) or symbolic link (Unix) to a folder
/// outside, or a file, is refused and nothing is written anywhere.
#[test]
fn sec_att_01_uploads_link_or_junction_refused() {
    let (f, room) = chat_room("attlink");
    let outside = f.t.dir("outside");
    if make_dir_link(&outside, &room.path.join(UPLOADS_DIR)) {
        assert_eq!(place(&room, "a.jpg", b"X"), Err(PlaceError::Folder));
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
        fs::remove_dir(room.path.join(UPLOADS_DIR))
            .or_else(|_| fs::remove_file(room.path.join(UPLOADS_DIR)))
            .unwrap();
    } else {
        eprintln!("skipped the link part: no directory link could be made");
    }
    fs::write(room.path.join(UPLOADS_DIR), b"not a folder").unwrap();
    assert_eq!(place(&room, "a.jpg", b"X"), Err(PlaceError::Folder));
}

/// SEC-ATT-01: the folder swapped for a link to a folder outside while the bytes are written.
/// Where the swap goes through (Unix; Windows refuses renaming a folder with a file open inside
/// it), the written file is removed and the result is `Folder`; nothing lands outside.
#[test]
fn sec_att_01_folder_swapped_while_writing_is_removed() {
    struct Swap<'a> {
        uploads: PathBuf,
        outside: &'a Path,
        done: Option<bool>,
    }
    impl std::io::Read for Swap<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.done.is_some() {
                return Ok(0);
            }
            let old = self.uploads.with_file_name("uploads-old");
            let moved = fs::rename(&self.uploads, &old).is_ok();
            if moved {
                make_dir_link(self.outside, &self.uploads);
            }
            self.done = Some(moved);
            buf[..4].copy_from_slice(b"DATA");
            Ok(4)
        }
    }
    let (f, room) = chat_room("attswap");
    let outside = f.t.dir("outside");
    place(&room, "first.jpg", b"1").unwrap();
    let mut src = Swap {
        uploads: room.path.join(UPLOADS_DIR),
        outside: &outside,
        done: None,
    };
    let r = create_room_file(&room, UPLOADS_DIR, "b.jpg", &mut src);
    if src.done == Some(true) {
        assert_eq!(r, Err(PlaceError::Folder));
        assert!(!room.path.join("uploads-old").join("b.jpg").exists());
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    } else {
        eprintln!("the swap was refused by the file system: written in place");
        assert!(r.is_ok());
    }
}

/// SEC-ATT-08: a range of the file, with its size and ID; the read_room_file rules hold (a hard
/// link, a path outside, a link on the way); too large is refused.
#[test]
fn sec_att_08_get_reads_the_indexed_file_only() {
    let (f, room) = chat_room("attget");
    let placed = place(&room, "t.md", b"0123456789").unwrap();
    let rel = "uploads/t.md";
    let (b, seen) = read_room_file_part(&room.path, rel, 2, 3, 64).unwrap();
    assert_eq!(b, b"234");
    assert_eq!(seen.size, 10);
    assert_eq!(seen.file_id, placed.file_id);
    let (b, _) = read_room_file_part(&room.path, rel, 8, 100, 64).unwrap();
    assert_eq!(b, b"89");
    let (b, _) = read_room_file_part(&room.path, rel, 10, 100, 64).unwrap();
    assert!(b.is_empty());
    assert_eq!(
        read_room_file_part(&room.path, rel, 0, 4, 9),
        Err(RoomFileError::TooLarge)
    );
    assert_eq!(
        read_room_file_part(&room.path, "../x", 0, 4, 64),
        Err(RoomFileError::Refused)
    );
    fs::hard_link(room.path.join("uploads").join("t.md"), f.t.dir("o").join("t.md")).unwrap();
    assert_eq!(
        read_room_file_part(&room.path, rel, 0, 4, 64),
        Err(RoomFileError::HardLinked)
    );
    assert_eq!(room_relative_path(&room.path, r"img\a.png").unwrap(), "img/a.png");
    assert!(room_relative_path(&room.path, "../a.png").is_err());
}

/// SEC-ATT-08: a file replaced under the same name has another ID and size (the caller refuses
/// it as `attach.changed`).
#[test]
fn sec_att_08_changed_file_is_refused() {
    let (_f, room) = chat_room("attchg");
    let placed = place(&room, "a.txt", b"abc").unwrap();
    let p = room.path.join(UPLOADS_DIR).join("a.txt");
    fs::remove_file(&p).unwrap();
    fs::write(&p, b"abcdef").unwrap();
    let (_, seen) = read_room_file_part(&room.path, "uploads/a.txt", 0, 10, 64).unwrap();
    assert!(seen.size != 3 || seen.file_id != placed.file_id);
}

/// SEC-ATT-04: the room's `uploads/` measured on disk (links not entered), and free space known.
#[test]
fn sec_att_04_uploads_are_measured_on_disk() {
    let (f, room) = chat_room("attsize");
    assert_eq!(
        measure_room_subdir(&room.path, UPLOADS_DIR, 10).unwrap(),
        SubdirSize::default()
    );
    place(&room, "a.bin", &[0u8; 100]).unwrap();
    place(&room, "b.bin", &[0u8; 50]).unwrap();
    fs::create_dir(room.path.join("uploads").join("sub")).unwrap();
    fs::write(room.path.join("uploads").join("sub").join("c"), [0u8; 7]).unwrap();
    let big = f.t.dir("big");
    fs::write(big.join("huge"), vec![0u8; 4096]).unwrap();
    let linked = make_dir_link(&big, &room.path.join("uploads").join("via"));
    let m = measure_room_subdir(&room.path, UPLOADS_DIR, 10).unwrap();
    assert_eq!(m.bytes, 157);
    assert!(!m.over);
    assert_eq!(m.entries, if linked { 5 } else { 4 });
    assert!(measure_room_subdir(&room.path, UPLOADS_DIR, 2).unwrap().over);
    assert!(free_space(&room.path).unwrap() > 0);
}

// ---- Platform helpers ----

/// A directory link at `link` to `target`. Unix: a symbolic link. Windows: a junction
/// (`mklink /J`, no administrator rights needed), else a directory symbolic link (needs developer
/// mode). `false` when neither could be made.
fn make_dir_link(target: &Path, link: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).unwrap();
        true
    }
    #[cfg(windows)]
    {
        use std::process::{Command, Stdio};
        let plain = |p: &Path| s(p).trim_start_matches(r"\\?\").to_owned();
        let cmd = PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot"))
            .join("System32")
            .join("cmd.exe");
        let junction = Command::new(cmd)
            .args(["/D", "/C", "mklink", "/J"])
            .arg(plain(link))
            .arg(plain(target))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|st| st.success());
        junction || std::os::windows::fs::symlink_dir(target, link).is_ok()
    }
}

// ---- Linux and macOS ----

#[cfg(unix)]
mod unix {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn chmod(p: &Path, mode: u32) {
        fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn sec_talk_05_root_writable_by_others_is_refused() {
        let f = fixture("mode");
        for mode in [0o770, 0o707, 0o777, 0o1777] {
            chmod(&f.work, mode);
            let e = refused(validate_root(s(&f.work), &f.ctx));
            assert!(
                matches!(e, RootError::UnsafeMode { mode: m } if m == mode),
                "{mode:o}: {e:?}"
            );
            assert_eq!(e.code(), "root_unsafe_mode");
        }
        chmod(&f.work, 0o755);
        let saved = validate_root(s(&f.work), &f.ctx).unwrap().saved();
        // Loosened after it was saved: refused at the next lane start.
        chmod(&f.work, 0o777);
        assert!(matches!(
            open_root_checked(&saved),
            Err(RootError::UnsafeMode { .. })
        ));
        chmod(&f.work, 0o700);
    }

    #[test]
    fn sec_talk_05_root_of_another_owner_is_refused() {
        let mut f = fixture("owner");
        let me = f.ctx.current_user.uid();
        f.ctx.current_user = UserId::from_uid(me.wrapping_add(1));
        let e = refused(validate_root(s(&f.work), &f.ctx));
        assert!(
            matches!(e, RootError::UnsafeOwner { uid } if uid == me),
            "{e:?}"
        );
        assert_eq!(e.code(), "root_unsafe_owner");
    }

    /// A link above the root is resolved; the canonical path is reported for confirmation.
    #[test]
    fn a_link_above_the_root_is_resolved_and_reported() {
        let f = fixture("above");
        let up = f.t.0.join("up");
        symlink(&f.t.0, &up).unwrap();
        let v = validate_root(s(&up.join("work")), &f.ctx).unwrap();
        assert_eq!(v.canonical, f.work);
        assert!(v.warnings.contains(&RootWarning::CanonicalDiffers));
    }
}

// ---- Windows ----

#[cfg(windows)]
mod windows {
    use super::*;

    #[test]
    fn sec_talk_05_device_and_network_paths_are_refused_unopened() {
        let f = fixture("device");
        for (p, want) in [
            (r"\\.\D:\x", ForbiddenReason::Device),
            (
                r"\\?\GLOBALROOT\Device\HarddiskVolume1\x",
                ForbiddenReason::Device,
            ),
            (r"D:\x\CON", ForbiddenReason::Device),
            (r"D:\x:stream", ForbiddenReason::Device),
            // Never contacted: refused by the string.
            (
                r"\\agettalk-no-such-host.invalid\share\x",
                ForbiddenReason::Network,
            ),
            (
                r"\\?\UNC\agettalk-no-such-host.invalid\share\x",
                ForbiddenReason::Network,
            ),
        ] {
            assert_eq!(forbidden(validate_root(p, &f.ctx)), want, "{p}");
        }
    }

    /// Another owner is a warning, not a refusal.
    #[test]
    fn sec_talk_05_other_owner_is_a_warning() {
        let mut f = fixture("sid");
        // S-1-5-18 (LocalSystem): never the owner of a folder this test made.
        f.ctx.current_user = UserId::from_sid_bytes(vec![1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
        let v = validate_root(s(&f.work), &f.ctx).unwrap();
        assert!(
            v.warnings.contains(&RootWarning::OwnerNotCurrentUser),
            "{v:?}"
        );
    }

    /// A `subst` drive, removed again on drop.
    struct Subst(String);

    impl Drop for Subst {
        fn drop(&mut self) {
            let _ = subst_cmd().args([self.0.as_str(), "/D"]).status();
        }
    }

    fn subst_cmd() -> std::process::Command {
        let exe = PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot"))
            .join("System32")
            .join("subst.exe");
        let mut c = std::process::Command::new(exe);
        c.stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        c
    }

    /// `subst X: <folder>` on a free letter, or `None` (no `subst`, no free letter).
    fn subst(target: &Path) -> Option<Subst> {
        let plain = s(target).trim_start_matches(r"\\?\").to_owned();
        for letter in ('M'..='Y').rev() {
            let drive = format!("{letter}:");
            if Path::new(&format!(r"{drive}\")).exists() {
                continue;
            }
            let ok = subst_cmd()
                .args([drive.as_str(), plain.as_str()])
                .status()
                .is_ok_and(|st| st.success());
            return ok.then(|| Subst(drive));
        }
        None
    }

    /// B3: the context named through a `subst` drive (no administrator rights needed) is still
    /// the same place: refused by its canonical key and its file ID, under either name.
    #[test]
    fn sec_talk_05_subst_drive_context_is_recognised() {
        let mut f = fixture("subst");
        let Some(drive) = subst(&f.t.0) else {
            eprintln!("SKIP: subst is not available or no drive letter is free");
            return;
        };
        let d = |rel: &str| PathBuf::from(format!(r"{}\{rel}", drive.0));
        f.ctx.home_dir = d("home");
        f.ctx.data_dir = d(r"home\data");
        f.ctx.install_dir = d("install");
        for (p, want) in [
            (f.t.p("home"), ForbiddenReason::Home),
            (d("home"), ForbiddenReason::Home),
            (f.t.p("home/data"), ForbiddenReason::DataDir),
            (d("install"), ForbiddenReason::InstallDir),
            (f.t.p("install"), ForbiddenReason::InstallDir),
        ] {
            assert_eq!(
                forbidden(validate_root(s(&p), &f.ctx)),
                want,
                "{}",
                p.display()
            );
        }
        // The subst drive root is the test folder, which contains home.
        let e = refused(validate_root(&format!(r"{}\", drive.0), &f.ctx));
        assert!(matches!(e, RootError::Forbidden(_)), "{e:?}");
        // The work folder through the subst drive: allowed, stored by its real path.
        let v = validate_root(s(&d("work")), &f.ctx).unwrap();
        assert_eq!(v.canonical, f.work);
        drop(drive);
    }

    /// Letter case: the canonical spelling is stored and the difference reported; names of
    /// projects must match exactly.
    #[test]
    fn other_letter_case_is_canonicalized_and_reported() {
        let f = fixture("case");
        let upper = s(&f.work).to_uppercase().replacen(r"\\?\", "", 1);
        let v = validate_root(&upper, &f.ctx).unwrap();
        assert_eq!(v.canonical, f.work);
        assert!(v.warnings.contains(&RootWarning::CanonicalDiffers), "{v:?}");
    }
}
