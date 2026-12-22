use super::*;

fn b64(n: usize) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(vec![7u8; n])
}

fn every_request() -> Vec<GuestRequest> {
    vec![
        GuestRequest::Hello {},
        GuestRequest::Type {
            text: "안녕하세요\n".into(),
        },
        GuestRequest::ExecStart {
            command: "Get-ChildItem".into(),
            shell: Shell::Powershell,
            args: vec![],
            cwd: Some(r"C:\Users\agent".into()),
            wait_ms: 6000,
        },
        GuestRequest::ExecStart {
            command: "notepad.exe".into(),
            shell: Shell::None,
            args: vec!["a.txt".into()],
            cwd: None,
            wait_ms: 0,
        },
        GuestRequest::ExecRead {
            job_id: 3,
            since: 100,
        },
        GuestRequest::ExecKill { job_id: 3 },
        GuestRequest::ExecKillAll {},
        GuestRequest::Open {
            target: "https://example.com".into(),
        },
        GuestRequest::ProcList {},
        GuestRequest::ProcKill { pid: 42 },
        GuestRequest::FsRead {
            path: r"C:\a.txt".into(),
            offset: 0,
            limit: MAX_READ_BYTES,
        },
        GuestRequest::FsWrite {
            path: r"C:\a.txt".into(),
            content: "x".into(),
            append: true,
        },
        GuestRequest::FsEdit {
            path: r"C:\a.txt".into(),
            old: "a".into(),
            new: String::new(),
            replace_all: false,
        },
        GuestRequest::FsList {
            path: r"C:\".into(),
            pattern: Some("*.txt".into()),
        },
        GuestRequest::FsOp {
            kind: FsOpKind::Move,
            path: r"C:\a".into(),
            to: Some(r"C:\b".into()),
        },
        GuestRequest::FsOp {
            kind: FsOpKind::Mkdir,
            path: r"C:\a".into(),
            to: None,
        },
        GuestRequest::WinList {},
        GuestRequest::WinAct {
            window: 0x1_0042,
            action: WinAction::Maximize,
        },
        GuestRequest::UiTree {
            window: 1,
            depth: MAX_TREE_DEPTH,
        },
        GuestRequest::UiAct {
            window: 1,
            node: "e12".into(),
            action: UiAction::SetValue,
            value: Some("값".into()),
        },
        GuestRequest::UiAct {
            window: 1,
            node: "e1".into(),
            action: UiAction::ScrollIntoView,
            value: None,
        },
        GuestRequest::PageRead {
            window: None,
            mode: PageMode::Links,
        },
        GuestRequest::XferPut {
            path: r"C:\in\a.bin".into(),
            offset: 0,
            data: b64(MAX_CHUNK),
        },
        GuestRequest::XferGet {
            path: r"C:\out\a.bin".into(),
            offset: 10,
            limit: 1000,
        },
        GuestRequest::StageWrite {
            offset: 0,
            data: b64(10),
        },
        GuestRequest::StageApply {
            sha256: "ab".repeat(32),
        },
        GuestRequest::CredFill {
            field: CredKind::Username,
            sites: vec!["https://accounts.google.com".into()],
            value: Secret::new("me@example.com"),
        },
    ]
}

#[test]
fn every_request_round_trips_and_passes_its_check() {
    for req in every_request() {
        let text = encode_request(&req).unwrap();
        assert!(text.len() <= MAX_REQUEST);
        // As the guest reads it off the socket.
        let mut frame = u32::try_from(text.len()).unwrap().to_le_bytes().to_vec();
        frame.extend(text.as_bytes());
        assert_eq!(read_request(&mut frame.as_slice()).unwrap(), req);
    }
}

#[test]
fn wire_names() {
    let j = |r: &GuestRequest| serde_json::to_string(r).unwrap();
    assert_eq!(j(&GuestRequest::Hello {}), r#"{"op":"hello"}"#);
    assert_eq!(
        j(&GuestRequest::ExecRead {
            job_id: 1,
            since: 2
        }),
        r#"{"op":"exec.read","jobId":1,"since":2}"#
    );
    assert_eq!(j(&GuestRequest::ExecKillAll {}), r#"{"op":"exec.killAll"}"#);
    assert_eq!(
        j(&GuestRequest::UiAct {
            window: 5,
            node: "e3".into(),
            action: UiAction::ScrollIntoView,
            value: None
        }),
        r#"{"op":"ui.act","window":5,"ref":"e3","action":"scrollIntoView","value":null}"#
    );
    let parsed: GuestRequest =
        serde_json::from_str(r#"{"op":"exec.start","command":"dir","shell":"cmd","waitMs":100}"#)
            .unwrap();
    assert_eq!(
        parsed,
        GuestRequest::ExecStart {
            command: "dir".into(),
            shell: Shell::Cmd,
            args: vec![],
            cwd: None,
            wait_ms: 100
        }
    );
    assert_eq!(
        serde_json::to_string(&GuestResponse::Done {}).unwrap(),
        r#"{"result":"done"}"#
    );
}

#[test]
fn unknown_operations_fields_and_values_are_refused() {
    for bad in [
        r#"{"op":"run","command":"x"}"#,
        r#"{"op":"hello","extra":1}"#,
        r#"{"op":"type","text":"x","host":"c"}"#,
        r#"{"op":"exec.start","command":"x","shell":"bash","waitMs":1}"#,
        r#"{"op":"exec.start","command":"x","shell":"cmd","waitMs":1,"env":{}}"#,
        r#"{"op":"fs.op","kind":"chmod","path":"x"}"#,
        r#"{"op":"win.act","window":1,"action":"resize"}"#,
        r#"{"op":"ui.act","window":1,"ref":"e1","action":"click"}"#,
        r#"{"op":"page.read","mode":"html"}"#,
        r#"{"op":"xfer.put","path":"x","offset":0,"data":"","hostPath":"C:\\x"}"#,
        r#"{"op":"ui.tree","window":1,"depth":2,"nodes":[]}"#,
    ] {
        assert!(serde_json::from_str::<GuestRequest>(bad).is_err(), "{bad}");
    }
    for bad in [
        r#"{"result":"done","run":"x"}"#,
        r#"{"result":"exec","jobId":1,"running":false,"exitCode":0,"output":"","next":0,"dropped":false,"cmd":"x"}"#,
        r#"{"result":"runOnHost","command":"x"}"#,
        r#"{"result":"error","code":"panic","message":""}"#,
    ] {
        assert!(decode_response(bad).is_err(), "{bad}");
    }
}

#[test]
fn checks_name_the_field_over_its_limit() {
    let name = |r: GuestRequest| r.check().err().map(|e| e.0);
    assert_eq!(
        name(GuestRequest::Type {
            text: "가".repeat(MAX_TYPE_CHARS + 1)
        }),
        Some("text")
    );
    assert_eq!(
        name(GuestRequest::Type {
            text: "가".repeat(MAX_TYPE_CHARS)
        }),
        None
    );
    assert_eq!(
        name(GuestRequest::Type {
            text: String::new()
        }),
        Some("text")
    );
    assert_eq!(
        name(GuestRequest::ExecStart {
            command: "x".into(),
            shell: Shell::Cmd,
            args: vec![],
            cwd: None,
            wait_ms: MAX_EXEC_WAIT_MS + 1
        }),
        Some("waitMs")
    );
    assert_eq!(
        name(GuestRequest::FsRead {
            path: "x".into(),
            offset: 0,
            limit: MAX_READ_BYTES + 1
        }),
        Some("limit")
    );
    assert_eq!(
        name(GuestRequest::FsWrite {
            path: "x".into(),
            content: "x".repeat(MAX_WRITE_BYTES + 1),
            append: false
        }),
        Some("content")
    );
    assert_eq!(
        name(GuestRequest::FsWrite {
            path: "a\0b".into(),
            content: String::new(),
            append: false
        }),
        Some("path")
    );
    assert_eq!(
        name(GuestRequest::FsOp {
            kind: FsOpKind::Copy,
            path: "x".into(),
            to: None
        }),
        Some("to")
    );
    assert_eq!(
        name(GuestRequest::FsOp {
            kind: FsOpKind::Delete,
            path: "x".into(),
            to: Some("y".into())
        }),
        Some("to")
    );
    assert_eq!(
        name(GuestRequest::UiTree {
            window: 1,
            depth: MAX_TREE_DEPTH + 1
        }),
        Some("depth")
    );
    for bad_ref in ["1", "e", "ex", "e1234567", "E1"] {
        assert_eq!(
            name(GuestRequest::UiAct {
                window: 1,
                node: bad_ref.into(),
                action: UiAction::Invoke,
                value: None
            }),
            Some("ref"),
            "{bad_ref}"
        );
    }
    assert_eq!(
        name(GuestRequest::UiAct {
            window: 1,
            node: "e1".into(),
            action: UiAction::SetValue,
            value: None
        }),
        Some("value")
    );
    assert_eq!(
        name(GuestRequest::UiAct {
            window: 1,
            node: "e1".into(),
            action: UiAction::Invoke,
            value: Some("x".into())
        }),
        Some("value")
    );
    assert_eq!(
        name(GuestRequest::XferPut {
            path: "x".into(),
            offset: 0,
            data: b64(MAX_CHUNK + 1)
        }),
        Some("data")
    );
    assert_eq!(
        name(GuestRequest::StageWrite {
            offset: 0,
            data: "not base64!".into()
        }),
        Some("data")
    );
    assert_eq!(
        name(GuestRequest::XferGet {
            path: "x".into(),
            offset: 0,
            limit: u32::try_from(MAX_CHUNK).unwrap() + 1
        }),
        Some("limit")
    );
    assert_eq!(
        name(GuestRequest::StageApply {
            sha256: "AB".repeat(32)
        }),
        Some("sha256")
    );
    // The guest refuses an over-limit request it reads, and an oversize frame before reading it.
    let text = serde_json::to_string(&GuestRequest::UiTree {
        window: 1,
        depth: 99,
    })
    .unwrap();
    let mut frame = u32::try_from(text.len()).unwrap().to_le_bytes().to_vec();
    frame.extend(text.as_bytes());
    assert!(matches!(
        read_request(&mut frame.as_slice()),
        Err(GuestFrameError::Invalid(Invalid("depth")))
    ));
    let mut huge = u32::try_from(MAX_REQUEST + 1)
        .unwrap()
        .to_le_bytes()
        .to_vec();
    huge.extend([b' '; 8]);
    assert!(matches!(
        read_request(&mut huge.as_slice()),
        Err(GuestFrameError::Frame(FrameError::TooLarge))
    ));
}

fn node(i: usize) -> UiNode {
    UiNode {
        node: format!("e{i}"),
        depth: 1,
        role: "button".into(),
        name: "확인".into(),
        value: None,
        states: vec!["focused".into()],
        rect: Some(Rect {
            x: -5,
            y: 0,
            w: 10,
            h: 10,
        }),
    }
}

#[test]
fn answers_round_trip_and_are_held_to_their_limits() {
    let answers = vec![
        GuestResponse::Hello(Hello {
            version: VERSION,
            exe_sha256: "0f".repeat(32),
            elevated: false,
            secure_desktop: true,
        }),
        GuestResponse::Typed { chars: 5 },
        GuestResponse::Exec(ExecState {
            job_id: 1,
            running: false,
            exit_code: Some(-1),
            output: "ok\r\n".into(),
            next: 4,
            dropped: false,
        }),
        GuestResponse::Done {},
        GuestResponse::Procs {
            procs: vec![ProcInfo {
                pid: 4,
                name: "explorer.exe".into(),
                title: None,
            }],
        },
        GuestResponse::File(FileText {
            content: "줄\n".into(),
            size: 4,
            next: 4,
            eof: true,
        }),
        GuestResponse::Wrote { size: 9 },
        GuestResponse::Edited { replacements: 2 },
        GuestResponse::Listing {
            entries: vec![DirEntry {
                name: "a".into(),
                dir: true,
                size: 0,
                modified_unix: 1,
            }],
            truncated: false,
        },
        GuestResponse::Windows {
            windows: vec![WindowInfo {
                id: 1,
                title: "메모장".into(),
                process: "notepad.exe".into(),
                pid: 9,
                rect: Rect::default(),
                state: WindowState::Maximized,
                focused: true,
            }],
        },
        GuestResponse::Tree(UiTree {
            nodes: (1..=MAX_TREE_NODES).map(node).collect(),
            truncated: true,
        }),
        GuestResponse::Page(Page {
            title: "t".into(),
            url: Some("https://example.com/".into()),
            text: String::new(),
            links: vec![Link {
                name: "n".into(),
                url: "https://example.com/a".into(),
            }],
            truncated: false,
        }),
        GuestResponse::Chunk(Chunk {
            data: b64(MAX_CHUNK),
            size: MAX_CHUNK as u64,
            eof: true,
        }),
        GuestResponse::Error {
            code: GuestErrorCode::SecureDesktop,
            message: "UAC".into(),
        },
    ];
    for a in answers {
        let mut buf = Vec::new();
        write_response(&mut buf, &a).unwrap();
        let text = std::str::from_utf8(&buf[4..]).unwrap();
        assert_eq!(decode_response(text).unwrap(), a);
    }

    // Over the limits: refused by the host, whatever the guest sent.
    let too_many = GuestResponse::Tree(UiTree {
        nodes: (1..=MAX_TREE_NODES + 1).map(node).collect(),
        truncated: false,
    });
    assert_eq!(too_many.check().unwrap_err().0, "nodes");
    let mut bad_ref = node(1);
    bad_ref.node = "x1".into();
    let t = GuestResponse::Tree(UiTree {
        nodes: vec![bad_ref],
        truncated: false,
    });
    assert_eq!(t.check().unwrap_err().0, "ref");
    let big_chunk = GuestResponse::Chunk(Chunk {
        data: b64(MAX_CHUNK + 3),
        size: 0,
        eof: false,
    });
    assert_eq!(big_chunk.check().unwrap_err().0, "data");
    let hello = GuestResponse::Hello(Hello {
        version: 1,
        exe_sha256: "x".into(),
        elevated: true,
        secure_desktop: false,
    });
    assert_eq!(hello.check().unwrap_err().0, "exeSha256");
    let out = GuestResponse::Exec(ExecState {
        job_id: 1,
        running: true,
        exit_code: None,
        output: "x".repeat(MAX_EXEC_OUTPUT + 1),
        next: 0,
        dropped: true,
    });
    assert_eq!(out.check().unwrap_err().0, "output");
    assert!(decode_response(&"x".repeat(MAX_ANSWER + 1)).is_err());
}

fn fill(field: CredKind, sites: &[&str], value: &str) -> GuestRequest {
    GuestRequest::CredFill {
        field,
        sites: sites.iter().map(|s| (*s).to_owned()).collect(),
        value: Secret::new(value),
    }
}

#[test]
fn cred_fill_round_trips_and_never_shows_its_value() {
    let req = fill(CredKind::Password, &["https://accounts.google.com"], "pa ss");
    let text = encode_request(&req).unwrap();
    assert_eq!(
        text,
        r#"{"op":"cred.fill","field":"password","sites":["https://accounts.google.com"],"value":"pa ss"}"#
    );
    let back: GuestRequest = serde_json::from_str(&text).unwrap();
    assert_eq!(back, req);
    // Debug output, a failed check: never the value.
    assert!(!format!("{req:?}").contains("pa ss"), "{req:?}");
    let bad = fill(CredKind::Username, &["https://a.example"], "a\tb");
    assert_eq!(bad.check().unwrap_err().0, "value");
    assert!(!format!("{:?}", encode_request(&bad).unwrap_err()).contains("a\tb"));
}

#[test]
fn cred_fill_limits() {
    let ok = |sites: &[&str], v: &str| fill(CredKind::Username, sites, v).check();
    assert!(ok(&["https://a.example", "https://*.b.example:8443"], "x").is_ok());
    assert!(ok(&["https://a.example"], &"가".repeat(MAX_SECRET_CHARS)).is_ok());
    assert_eq!(ok(&["https://a.example"], "").unwrap_err().0, "value");
    assert_eq!(
        ok(&["https://a.example"], &"x".repeat(MAX_SECRET_CHARS + 1)).unwrap_err().0,
        "value"
    );
    assert_eq!(ok(&["https://a.example"], "a\nb").unwrap_err().0, "value");
    assert_eq!(ok(&[], "x").unwrap_err().0, "sites");
    // Only https entries; no wildcard over a public suffix.
    assert_eq!(ok(&["http://a.example"], "x").unwrap_err().0, "sites");
    assert_eq!(ok(&["https://*.com"], "x").unwrap_err().0, "sites");
    assert_eq!(ok(&["not a url"], "x").unwrap_err().0, "sites");
    let many: Vec<String> = (0..=MAX_FILL_SITES).map(|i| format!("https://s{i}.example")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    assert_eq!(ok(&many, "x").unwrap_err().0, "sites");
}

#[test]
fn fill_origin_follows_the_saved_site_rules() {
    let sites = vec![
        "https://accounts.google.com".to_owned(),
        "https://*.example.org".to_owned(),
    ];
    assert_eq!(
        fill_origin("https://accounts.google.com/v3/signin/identifier?x=1", &sites),
        Ok("https://accounts.google.com".to_owned())
    );
    assert_eq!(
        fill_origin("https://login.example.org/", &sites),
        Ok("https://login.example.org".to_owned())
    );
    for (url, why) in [
        ("http://accounts.google.com/", FillRefusal::NotHttps),
        ("about:blank", FillRefusal::NotHttps),
        ("", FillRefusal::NotHttps),
        ("edge://settings", FillRefusal::NotHttps),
        ("https://accounts.google.com.evil.example/", FillRefusal::WrongSite),
        ("https://accounts.google.com@evil.example/", FillRefusal::NotHttps),
        ("https://accounts.google.com:8443/", FillRefusal::WrongSite),
        // A wildcard entry is for subdomains only.
        ("https://example.org/", FillRefusal::WrongSite),
        ("https://mail.google.com/", FillRefusal::WrongSite),
    ] {
        assert_eq!(fill_origin(url, &sites), Err(why), "{url}");
    }
    // An entry that does not parse matches nothing.
    assert_eq!(
        fill_origin("https://a.example/", &["a.example".to_owned()]),
        Err(FillRefusal::WrongSite)
    );
}

#[test]
fn fill_answers_are_checked() {
    for r in FillRefusal::ALL {
        let a = GuestResponse::FillRefused { reason: r };
        let back = decode_response(&serde_json::to_string(&a).unwrap()).unwrap();
        assert_eq!(back, a);
    }
    let ok = GuestResponse::Filled {
        origin: "https://a.example".into(),
    };
    assert_eq!(
        serde_json::to_string(&ok).unwrap(),
        r#"{"result":"filled","origin":"https://a.example"}"#
    );
    assert!(decode_response(&serde_json::to_string(&ok).unwrap()).is_ok());
    let long = GuestResponse::Filled {
        origin: "x".repeat(MAX_PATH_BYTES + 1),
    };
    assert_eq!(long.check().unwrap_err().0, "origin");
    assert!(decode_response(r#"{"result":"fillRefused","reason":"other"}"#).is_err());
}
