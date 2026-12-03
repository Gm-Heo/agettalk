//! Whose identity the peer check sees, and which tokens it refuses. Everything here uses this
//! account, so it says nothing about a second account.

use std::os::windows::ffi::OsStrExt;

use windows_sys::Win32::Foundation::ERROR_INVALID_OWNER;
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    DISABLE_MAX_PRIVILEGE, EqualSid, FreeSid, GetTokenInformation, IsTokenRestricted, LUA_TOKEN,
    PSID, SECURITY_CAPABILITIES, TokenHasRestrictions, WRITE_RESTRICTED,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateProcessW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
    GetExitCodeProcess, InitializeProcThreadAttributeList,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_INFORMATION, STARTUPINFOEXW,
    TerminateProcess, UpdateProcThreadAttribute,
};

use super::*;

// ---------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------

fn sid(authority: u8, parts: &[u32]) -> Sid {
    Sid::new(authority, parts).unwrap()
}

/// Reads a token in three ways: our check, `IsTokenRestricted` and `TokenHasRestrictions`.
fn restrictions(token: &OwnedHandle) -> (bool, bool, bool) {
    // SAFETY: the token is open.
    let is_restricted = unsafe { IsTokenRestricted(token.as_raw_handle()) } != 0;
    // Documented as a DWORD, but Windows doesn't return 4 bytes here. Any size is fine: this
    // is only for comparison.
    let (mut filtered, mut len) = ([0u32; 2], 0);
    // SAFETY: the token is open, and both outputs are writable and have the given size.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenHasRestrictions,
            (&raw mut filtered).cast(),
            size_of_val(&filtered) as u32,
            &mut len,
        )
    };
    assert_ne!(ok, 0, "{}", last_error());
    println!("TokenHasRestrictions: {len} byte(s)");
    (
        token::has_restricting_sids(token.as_handle()).unwrap(),
        is_restricted,
        filtered != [0, 0],
    )
}

#[test]
fn only_a_list_of_restricting_sids_counts_as_restricted() {
    run(async {
        let me = me();
        let restricted_code = sid(5, &[12]);
        let everyone = sid(1, &[0]);
        let cases = [
            ("our own token", normal_token(), false),
            (
                "filtered: LUA_TOKEN",
                filtered_token(LUA_TOKEN, &[], &[]),
                false,
            ),
            (
                "filtered: privileges removed",
                filtered_token(DISABLE_MAX_PRIVILEGE, &[], &[]),
                false,
            ),
            ("deny-only user", restricted_token(), false),
            (
                "restricting SIDs include the user",
                filtered_token(0, &[], &[me.clone(), everyone.clone()]),
                true,
            ),
            (
                "like a sandbox: deny-only user, restricting SIDs",
                filtered_token(
                    DISABLE_MAX_PRIVILEGE,
                    std::slice::from_ref(&me),
                    &[restricted_code],
                ),
                true,
            ),
            (
                "write-restricted",
                filtered_token(WRITE_RESTRICTED, &[], &[me, everyone]),
                true,
            ),
        ];
        for (what, token, expected) in &cases {
            let (ours, is_restricted, filtered) = restrictions(token);
            println!("{what}: list {ours}, IsTokenRestricted {is_restricted}, filtered {filtered}");
            assert_eq!(ours, *expected, "{what}");
        }
        // A real, ordinary process is accepted, whatever kind of account this is.
        process();
        let own = own_token(TOKEN_QUERY);
        let kind = token::read_u32(own.as_handle(), 18, "elevation type").unwrap(); // TokenElevationType
        println!(
            "this process: elevation type {kind}, {:?}",
            restrictions(&own)
        );
        assert!(!token::has_restricting_sids(own.as_handle()).unwrap());
        // A filtered token without a list, as a whole: the real peer check accepts it.
        let filtered = filtered_token(LUA_TOKEN, &[], &[]);
        check_client_token(filtered.as_handle(), &super::me()).unwrap();
    });
}

/// Only the new check can refuse these: the user is enabled and the integrity is medium. The
/// tokens can open the real pipe, because their restricting SIDs include the user's.
#[test]
fn a_client_with_restricting_sids_is_refused() {
    run(async {
        for flags in [0, WRITE_RESTRICTED] {
            let token = filtered_token(flags, &[], &[me(), sid(1, &[0])]);
            let (user, attributes) = token::user(token.as_handle()).unwrap();
            assert_eq!((user, attributes & 0x10), (me(), 0));
            assert_eq!(
                token::integrity(token.as_handle()).unwrap(),
                token::integrity(normal_token().as_handle()).unwrap()
            );

            let (_dir, target, mut listener) = bound();
            let mut client = acting_as(&token, || identified(&target.name));
            client.write_all(&wire(LOCK_NOW)).unwrap();
            let pending = listener.accept().await.unwrap();
            let result = pending.verify_raw().await;
            assert_eq!(
                result.err(),
                Some(PeerError::Refused(PeerRefusal::RestrictedToken)),
                "flags {flags}"
            );
            assert!(!impersonating());
            cut_off(&mut client);
        }
    });
}

#[test]
fn an_unreadable_session_is_not_a_reason_to_refuse() {
    run(async {
        let unreadable = |_: BorrowedHandle<'_>| {
            Err(FactError {
                what: "the session",
                code: 5,
            })
        };
        let me = me();
        let good = normal_token();
        let peer = check_client_token_with(good.as_handle(), &me, unreadable);
        assert_eq!(peer, Ok(PeerInfo { session_id: None }));
        // Control: normally it can be read.
        let peer = check_client_token(good.as_handle(), &me).unwrap();
        assert!(peer.session_id.is_some());

        // It doesn't help a client that the policy refuses.
        let low = low_token();
        let peer = check_client_token_with(low.as_handle(), &me, unreadable);
        let refused = PeerError::Refused(PeerRefusal::IntegrityTooLow);
        assert_eq!(peer, Err(refused));

        // If a fact for the policy can't be read, the session doesn't matter. This handle
        // can't be queried.
        let mut raw = null_mut();
        // SAFETY: the token is open, default attributes are allowed, and `raw` is writable.
        let ok = unsafe {
            DuplicateTokenEx(
                normal_token_for_copying().as_raw_handle(),
                TOKEN_IMPERSONATE,
                null(),
                SecurityImpersonation,
                TokenImpersonation,
                &mut raw,
            )
        };
        assert_ne!(ok, 0, "{}", last_error());
        // SAFETY: the call succeeded and only we own the handle.
        let closed = unsafe { OwnedHandle::from_raw_handle(raw) };
        let peer = check_client_token_with(closed.as_handle(), &me, |_| Ok(1));
        assert!(matches!(peer, Err(PeerError::IdentityUnreadable { .. })));
    });
}

fn normal_token_for_copying() -> OwnedHandle {
    own_token(TOKEN_QUERY | TOKEN_DUPLICATE)
}

/// This process can't give its pipe an owner that its token isn't allowed to assign. It shows
/// nothing about whether a *different* account could assign *our* SID: that needs a second
/// account.
#[test]
fn this_process_cannot_create_a_pipe_owned_by_another_sid() {
    run(async {
        let create = |owner: &str| {
            let me = me();
            let sddl = format!("O:{owner}D:P(A;;GA;;;{me})");
            let descriptor = build_descriptor(&sddl).unwrap();
            create_instance(&unique_pipe(), &descriptor, true)
        };
        // Control: only the owner differs.
        drop(create(&me().to_string()).unwrap());
        for owner in ["S-1-5-18", "S-1-5-21-1-2-3-1001"] {
            let code = os_code(&create(owner).unwrap_err());
            println!("owner {owner}: Windows error {code}");
            assert_eq!(code, ERROR_INVALID_OWNER, "{owner}");
        }
    });
}

// ---------------------------------------------------------------------------
// Several writers
// ---------------------------------------------------------------------------

/// What it shows, who opens the handle, whether tracking is dynamic, the writes, and the
/// expected result.
type Case<'a> = (
    &'a str,
    Writer,
    bool,
    &'a [(Writer, &'a [u8])],
    Result<(), PeerError>,
);

#[derive(Debug, Clone, Copy, PartialEq)]
enum Writer {
    Low,
    /// This process, at medium integrity.
    Me,
}

fn as_writer<T>(writer: Writer, low: &OwnedHandle, f: impl FnOnce() -> T) -> T {
    match writer {
        Writer::Low => acting_as(low, f),
        Writer::Me => f(),
    }
}

/// Sends these writes, then checks the first frame. If `slow`, the server is already reading
/// and waits before each write. Otherwise, everything is already in the pipe.
async fn check_writes(
    opener: Writer,
    dynamic: bool,
    writes: &[(Writer, &[u8])],
    slow: bool,
) -> Result<(), PeerError> {
    let (name, mut listener) = open_to_all();
    let low = low_token();
    let qos = SECURITY_IDENTIFICATION
        | if dynamic {
            SECURITY_CONTEXT_TRACKING
        } else {
            0
        };
    let mut client = as_writer(opener, &low, || open_client(&name, qos));
    let mut send = |writer, bytes: &[u8]| {
        as_writer(writer, &low, || {
            // `write_all` would skip an empty write.
            let written = client.write(bytes);
            assert!(matches!(written, Ok(n) if n == bytes.len()), "{written:?}");
        });
    };
    if !slow {
        for &(writer, bytes) in writes {
            send(writer, bytes);
        }
    }
    let pending = listener.accept().await.unwrap();
    let check = async {
        let result = pending.verify_raw().await;
        // Keep the connection until every write is done.
        sleep(Duration::from_millis(100)).await;
        result.map(drop)
    };
    let write = async {
        if slow {
            for &(writer, bytes) in writes {
                sleep(Duration::from_millis(30)).await;
                send(writer, bytes);
            }
        }
    };
    let (result, ()) = tokio::join!(check, write);
    assert!(!impersonating());
    result
}

/// The check sees whoever wrote the *last* bytes that were read (dynamic tracking), or whoever
/// opened the handle (static tracking). It doesn't prove who wrote the whole frame.
#[test]
fn the_last_writer_or_the_opener_decides_the_identity() {
    use Writer::{Low, Me};
    run(async {
        let whole = wire(LOCK_NOW);
        let (header, body) = whole.split_at(HEADER_BYTES);
        let (start, end) = body.split_at(body.len() - 1);
        let low = Err(PeerError::Refused(PeerRefusal::IntegrityTooLow));
        for slow in [false, true] {
            let cases: &[Case] = &[
                (
                    "low header, medium body",
                    Low,
                    true,
                    &[(Low, header), (Me, body)],
                    Ok(()),
                ),
                (
                    "medium header, low body",
                    Me,
                    true,
                    &[(Me, header), (Low, body)],
                    low,
                ),
                (
                    "everything but the last byte is low",
                    Low,
                    true,
                    &[(Low, header), (Low, start), (Me, end)],
                    Ok(()),
                ),
                (
                    "only the last byte is low",
                    Me,
                    true,
                    &[(Me, header), (Me, start), (Low, end)],
                    low,
                ),
                (
                    "static, opened by us, written by low",
                    Me,
                    false,
                    &[(Low, &whole)],
                    Ok(()),
                ),
                (
                    "static, opened by low, written by us",
                    Low,
                    false,
                    &[(Me, &whole)],
                    low,
                ),
            ];
            for (what, opener, dynamic, writes, expected) in cases {
                let result = check_writes(*opener, *dynamic, writes, slow).await;
                println!("slow {slow}, {what}: {result:?}");
                assert_eq!(result, *expected, "slow {slow}, {what}");
            }
        }
    });
}

/// With dynamic tracking, another writer's empty write never changes the result. With static
/// tracking, the opener decides anyway.
#[test]
fn an_empty_write_does_not_change_the_identity() {
    use Writer::{Low, Me};
    run(async {
        let whole = wire(LOCK_NOW);
        let (header, body) = whole.split_at(HEADER_BYTES);
        for slow in [false, true] {
            for (sender, other, expected) in [
                (
                    Low,
                    Me,
                    Err(PeerError::Refused(PeerRefusal::IntegrityTooLow)),
                ),
                (Me, Low, Ok(())),
            ] {
                for place in 0..4 {
                    // By then, a refused client is already disconnected, so it can't write.
                    // The next test covers this point.
                    if slow && place == 2 {
                        continue;
                    }
                    let mut writes: Vec<(Writer, &[u8])> = vec![(sender, header), (sender, body)];
                    if place < 3 {
                        writes.insert(place, (other, b""));
                    } // 3 is the control: no empty write
                    let result = check_writes(sender, true, &writes, slow).await;
                    println!("slow {slow}, sender {sender:?}, empty at {place}: {result:?}");
                    assert_eq!(result, expected, "slow {slow}, {sender:?}, {place}");
                }
            }
        }
    });
}

/// The same, one direct read at a time: before, during and after each read, and between the
/// last read and the check, where a timing-based test can't reach reliably.
#[test]
fn an_empty_write_around_each_direct_read_does_not_change_the_identity() {
    use Writer::{Low, Me};
    run(async {
        let low = low_token();
        let refused = PeerError::Refused(PeerRefusal::IntegrityTooLow);
        for (sender, other, expected) in [(Low, Me, Some(refused)), (Me, Low, None)] {
            for waiting in [false, true] {
                let (name, mut listener) = open_to_all();
                let qos = SECURITY_IDENTIFICATION | SECURITY_CONTEXT_TRACKING;
                let mut client = as_writer(sender, &low, || open_client(&name, qos));
                let mut pending = listener.accept().await.unwrap();
                let lease = pending.io.stream_mut().unwrap();
                let empty = |client: &mut File| {
                    as_writer(other, &low, || assert_eq!(client.write(b"").unwrap(), 0));
                };
                for byte in *b"ab" {
                    empty(&mut client);
                    let mut got = [0u8; 1];
                    if waiting {
                        // The read is already pending when the empty write arrives.
                        let write = async {
                            sleep(Duration::from_millis(30)).await;
                            empty(&mut client);
                            sleep(Duration::from_millis(30)).await;
                            as_writer(sender, &low, || client.write_all(&[byte]).unwrap());
                        };
                        let read = timeout(Duration::from_secs(5), lease.read_exact(&mut got));
                        let (read, ()) = tokio::join!(read, write);
                        read.unwrap().unwrap();
                    } else {
                        as_writer(sender, &low, || client.write_all(&[byte]).unwrap());
                        empty(&mut client);
                        let read = timeout(Duration::from_secs(5), lease.read_exact(&mut got));
                        read.await.unwrap().unwrap();
                    }
                    assert_eq!(got, [byte]);
                    empty(&mut client);
                }
                let result = lease.check_peer(2, soon()).await.err();
                println!("{sender:?}, read already waiting {waiting}: {result:?}");
                assert_eq!(result, expected, "{sender:?}, {waiting}");
            }
        }
    });
}

// ---------------------------------------------------------------------------
// A real AppContainer process. Off by default: see `AGETTALK_TEST_APP_CONTAINER`.
// ---------------------------------------------------------------------------

/// A temporary profile with a unique name. Deleted on drop, but only if its name still maps to
/// the SID that Windows returned when this test created it.
struct Profile {
    name: String,
    sid: PSID,
}

impl Profile {
    fn create() -> Result<Self, String> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("agettalk-test-{:x}-{n}-{time:x}", std::process::id());
        assert!(name.len() <= 64, "{name}");
        let (wide_name, text) = (wide(&name), wide("AGETTALK temporary test"));
        let mut sid = null_mut();
        // SAFETY: the strings are NUL-terminated, there are no capabilities, and `sid` is
        // writable.
        let result = unsafe {
            CreateAppContainerProfile(
                wide_name.as_ptr(),
                text.as_ptr(),
                text.as_ptr(),
                null(),
                0,
                &mut sid,
            )
        };
        // Anything but S_OK, "already exists" included, means that it isn't ours to delete.
        if result != 0 {
            return Err(format!("CreateAppContainerProfile: {result:#x}"));
        }
        println!("created AppContainer profile {name}");
        Ok(Profile { name, sid })
    }

    fn folder(&self) -> PathBuf {
        let local = std::env::var_os("LOCALAPPDATA").unwrap();
        PathBuf::from(local).join("Packages").join(&self.name)
    }

    fn delete(&mut self) -> Result<(), String> {
        if self.sid.is_null() {
            return Ok(());
        }
        let name = wide(&self.name);
        let mut derived = null_mut();
        // SAFETY: the name is NUL-terminated and `derived` is writable.
        let result =
            unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut derived) };
        if result != 0 {
            return Err(format!("{}: can't check its SID: {result:#x}", self.name));
        }
        // SAFETY: both SIDs came from Windows. `derived` isn't used after it is freed.
        let same = unsafe {
            let same = EqualSid(self.sid, derived) != 0;
            FreeSid(derived);
            same
        };
        if !same {
            return Err(format!("{}: another SID, so not deleted", self.name));
        }
        // If it fails, Microsoft says to call it again.
        for _ in 0..5 {
            // SAFETY: the name is NUL-terminated. This is the profile we created.
            let result = unsafe { DeleteAppContainerProfile(name.as_ptr()) };
            if result == 0 {
                // SAFETY: `sid` came from `CreateAppContainerProfile`, and is cleared below.
                unsafe { FreeSid(self.sid) };
                self.sid = null_mut();
                println!("deleted AppContainer profile {}", self.name);
                return Ok(());
            }
            eprintln!("DeleteAppContainerProfile {}: {result:#x}", self.name);
            std::thread::sleep(Duration::from_millis(200));
        }
        Err(format!("couldn't delete profile {}", self.name))
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        if let Err(e) = self.delete() {
            let _ = writeln!(std::io::stderr(), "\nCLEANUP FAILED: {e}");
        }
    }
}

/// A process this test started. Ended on drop if it is still running.
struct Started(OwnedHandle);

impl Started {
    /// Its exit code, or `None` if it takes too long.
    fn exit_code(&self) -> Option<u32> {
        if !system_wait(self.0.as_handle(), Duration::from_secs(10)).unwrap() {
            return None;
        }
        let mut code = 0;
        // SAFETY: the process handle is open and `code` is writable.
        assert_ne!(
            unsafe { GetExitCodeProcess(self.0.as_raw_handle(), &mut code) },
            0
        );
        Some(code)
    }
}

impl Drop for Started {
    fn drop(&mut self) {
        if !system_wait(self.0.as_handle(), Duration::ZERO).unwrap_or(false) {
            // SAFETY: the handle is open and belongs to the process this test started.
            unsafe { TerminateProcess(self.0.as_raw_handle(), 1) };
            let _ = system_wait(self.0.as_handle(), Duration::from_secs(5));
        }
    }
}

/// Runs `cmd.exe` in this AppContainer, without capabilities, so that it writes to the pipe.
/// Windows already lets AppContainers run `cmd.exe`, so no ACL has to change.
fn write_from_container(container: PSID, pipe: &str) -> Result<Started, String> {
    let root = std::env::var_os("SystemRoot").unwrap();
    let system = PathBuf::from(root).join("System32");
    let wide_path = |p: &Path| -> Vec<u16> { p.as_os_str().encode_wide().chain(Some(0)).collect() };
    let program = wide_path(&system.join("cmd.exe"));
    let directory = wide_path(&system);
    let mut command = wide(&format!("cmd.exe /d /c echo hello>{pipe}"));
    let capabilities = SECURITY_CAPABILITIES {
        AppContainerSid: container,
        ..SECURITY_CAPABILITIES::default()
    };

    let mut size = 0;
    // SAFETY: a null list only asks for the size, which is written to `size`.
    unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size) };
    let mut list = vec![0usize; size.div_ceil(size_of::<usize>())];
    let attributes = list.as_mut_ptr().cast::<c_void>();
    // SAFETY: the list has the size that Windows asked for, and is aligned.
    if unsafe { InitializeProcThreadAttributeList(attributes, 1, 0, &mut size) } == 0 {
        return Err(format!("attribute list: {}", last_error()));
    }
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: the list is initialized, and deleted once. `capabilities`, the SID, the strings
    // and the list outlive the call. `command` is writable. No handles are inherited.
    let (ok, code) = unsafe {
        let mut ok = UpdateProcThreadAttribute(
            attributes,
            0,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
            (&raw const capabilities).cast(),
            size_of::<SECURITY_CAPABILITIES>(),
            null_mut(),
            null(),
        );
        if ok != 0 {
            let mut startup = STARTUPINFOEXW::default();
            startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
            startup.lpAttributeList = attributes;
            ok = CreateProcessW(
                program.as_ptr(),
                command.as_mut_ptr(),
                null(),
                null(),
                0,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW,
                null(),
                directory.as_ptr(),
                (&raw const startup).cast(),
                &mut info,
            );
        }
        let code = last_error();
        DeleteProcThreadAttributeList(attributes);
        (ok, code)
    };
    if ok == 0 {
        return Err(format!("starting cmd.exe: Windows error {code}"));
    }
    // SAFETY: the call succeeded, so both handles are open and only we own them.
    unsafe {
        drop(OwnedHandle::from_raw_handle(info.hThread));
        Ok(Started(OwnedHandle::from_raw_handle(info.hProcess)))
    }
}

#[test]
fn a_real_app_container_is_refused() {
    const TEST: &str = "real AppContainer";
    if std::env::var_os(APP_CONTAINER).is_none_or(|v| v != "1") {
        return skipped(
            TEST,
            "off by default, because Windows briefly writes a profile folder under \
             %LOCALAPPDATA%\\Packages; set AGETTALK_TEST_APP_CONTAINER=1 to run it",
        );
    }
    run(async {
        let mut profile = match Profile::create() {
            Ok(profile) => profile,
            Err(e) => return skipped(TEST, &e),
        };
        let folder = profile.folder();
        let me = me();

        // Control: a pipe that allows this container gets its connection and its bytes.
        let mut package = Vec::new();
        // SAFETY: Windows created this SID with 8 sub-authorities (8 + 4 * 8 bytes).
        package
            .extend_from_slice(unsafe { std::slice::from_raw_parts(profile.sid.cast::<u8>(), 40) });
        let package = Sid::parse_prefix(&package).unwrap();
        assert!(package.to_string().starts_with("S-1-15-2-"), "{package}");
        let name = unique_pipe();
        let open = format!("O:{me}D:P(A;;GA;;;{me})(A;;GA;;;{package})S:(ML;;NW;;;LW)");
        let mut server = tokio_instance(&name, &open);
        let started = match write_from_container(profile.sid, &name) {
            Ok(started) => started,
            Err(e) => return skipped(TEST, &e),
        };
        let got = timeout(Duration::from_secs(5), async {
            server.connect().await?;
            server.read_u8().await
        });
        match got.await {
            Ok(Ok(byte)) => assert_eq!(byte, b'h'),
            other => {
                let code = started.exit_code();
                let e = format!("the control didn't connect: {other:?}, exit code {code:?}");
                return skipped(TEST, &e);
            }
        }
        // What the server sees, and what the real peer check says.
        let client = open_client_token(server.as_handle()).unwrap();
        let client = client.as_handle();
        assert_eq!(token::user(client).unwrap().0, me);
        assert!(token::is_app_container(client).unwrap());
        let integrity = token::integrity(client).unwrap();
        println!("container token: integrity {integrity:#x}");
        let low = PeerError::Refused(PeerRefusal::IntegrityTooLow);
        assert_eq!(check_client_token(client, &me).err(), Some(low));
        // Low integrity is refused first. Without that, the AppContainer fact would be.
        let facts = PeerFacts {
            impersonation: true,
            level: SecurityIdentification,
            user: me.clone(),
            user_deny_only: false,
            integrity: INTEGRITY_MEDIUM,
            app_container: token::is_app_container(client).unwrap(),
            restricting_sids: false,
        };
        assert_eq!(evaluate_peer(&facts, &me), Err(PeerRefusal::AppContainer));
        started.exit_code().expect("cmd.exe is stuck");
        drop(started);

        // Only the container's DACL entry differs, so the DACL alone keeps it out.
        let name = unique_pipe();
        let server = tokio_instance(&name, &open.replace(&format!("(A;;GA;;;{package})"), ""));
        let started = write_from_container(profile.sid, &name).unwrap();
        let code = started.exit_code().expect("cmd.exe is stuck");
        assert_ne!(code, 0);
        let connected = timeout(Duration::from_millis(200), server.connect()).await;
        assert!(connected.is_err(), "{connected:?}");
        drop(identified(&name)); // it was really listening
        drop(started);

        // The real pipe, with its DACL and its label.
        let (_dir, target, mut listener) = bound();
        let started = write_from_container(profile.sid, &target.name).unwrap();
        let code = started.exit_code().expect("cmd.exe is stuck");
        assert_ne!(code, 0);
        let accepted = timeout(Duration::from_millis(200), listener.accept()).await;
        assert!(accepted.is_err());
        drop(started);

        profile.delete().unwrap();
        assert!(!folder.exists(), "{}", folder.display());
    });
}
