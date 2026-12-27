//! Reply sources over fixture logs shaped like the real ones (Claude Code 2.x, codex-cli 0.175 on
//! the owner's PC: the record structure, none of the content), in folders below
//! `AGETTALK_TEST_ROOT`.

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use bridge_rooms::talk::AdapterKind;
use bridge_storage::test_support::TestRoot;
use serde_json::json;

use super::claude::{Claude, slug};
use super::codex::{Codex, day_dir};
use super::*;

const CWD: &str = r"E:\AI_CHAT\chat-abc123";

/// A Claude Code record of a conversation (the fields the CLI writes around the message).
fn claude_rec(kind: &str, cwd: &str, side: bool, message: serde_json::Value) -> String {
    json!({
        "parentUuid": null,
        "isSidechain": side,
        "type": kind,
        "message": message,
        "uuid": "00000000-0000-0000-0000-000000000001",
        "timestamp": "2026-12-11T02:19:04.745Z",
        "userType": "external",
        "entrypoint": "cli",
        "cwd": cwd,
        "sessionId": "00000000-0000-0000-0000-0000000000aa",
        "version": "2.1.0",
        "gitBranch": "",
    })
    .to_string()
}

fn claude_user(cwd: &str, text: &str) -> String {
    claude_rec("user", cwd, false, json!({"role": "user", "content": text}))
}

fn claude_assistant(cwd: &str, side: bool, blocks: serde_json::Value) -> String {
    claude_rec(
        "assistant",
        cwd,
        side,
        json!({
            "model": "claude-x",
            "id": "msg_01",
            "type": "message",
            "role": "assistant",
            "content": blocks,
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 1, "output_tokens": 1},
        }),
    )
}

/// The other record types of a real log, none of them a reply or a user message.
fn claude_noise() -> Vec<String> {
    vec![
        json!({"type": "permission-mode", "permissionMode": "auto", "sessionId": "s"}).to_string(),
        json!({"type": "api-request-blob", "sessionId": "s", "hash": "h",
               "message": {"role": "user", "content": [{"type": "text", "text": "hello there"}]}})
        .to_string(),
        json!({"type": "attachment", "isSidechain": false, "cwd": CWD,
               "attachment": {"type": "hook_success", "stdout": "x"}})
        .to_string(),
        json!({"type": "system", "subtype": "turn_duration", "cwd": CWD, "isMeta": false})
            .to_string(),
        json!({"type": "file-history-snapshot", "messageId": "m", "snapshot": {}}).to_string(),
    ]
}

fn write_lines(path: &Path, lines: &[String]) {
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    for l in lines {
        writeln!(f, "{l}").unwrap();
    }
}

fn texts(r: &[Reply]) -> Vec<&str> {
    r.iter()
        .map(|x| match x {
            Reply::Text(t) => t.as_str(),
            Reply::Masked => "<masked>",
        })
        .collect()
}

/// A test format over one fixed folder (the parsing of the real one).
struct In<F>(PathBuf, F);

impl<F: LogFormat> LogFormat for In<F> {
    fn dirs(&self, _: SystemTime) -> Vec<PathBuf> {
        vec![self.0.clone()]
    }
    fn name_ok(&self, name: &str) -> bool {
        self.1.name_ok(name)
    }
    fn parse(&self, line: &[u8]) -> Line {
        self.1.parse(line)
    }
    fn exact_name(&self) -> Option<&str> {
        self.1.exact_name()
    }
    fn kind(&self) -> &'static str {
        self.1.kind()
    }
}

/// A test format over one fixed folder that ties by text (as Codex does) any `*.jsonl`, with
/// the parsing of `F`: the text rules over Claude-shaped lines.
struct ByText<F>(PathBuf, F);

impl<F: LogFormat> LogFormat for ByText<F> {
    fn dirs(&self, _: SystemTime) -> Vec<PathBuf> {
        vec![self.0.clone()]
    }
    fn name_ok(&self, name: &str) -> bool {
        name.ends_with(".jsonl")
    }
    fn parse(&self, line: &[u8]) -> Line {
        self.1.parse(line)
    }
    fn kind(&self) -> &'static str {
        self.1.kind()
    }
}

const SESSION: &str = "00000000-0000-4000-8000-0000000000aa";

/// The file of Claude Code session `session` in `dir`.
fn session_file(dir: &Path, session: &str) -> PathBuf {
    dir.join(format!("{session}.jsonl"))
}

fn claude_source(dir: &Path, start: SystemTime, session: &str) -> ReplySource {
    let fmt = In(dir.to_path_buf(), Claude::new(dir, CWD, session).unwrap());
    ReplySource::with_format(Box::new(fmt), CWD, start, Instant::now())
}

/// A source tying by text over Claude-shaped lines in `dir`, for the working folder `cwd`
/// (one of its own per test: untied sources of one folder see each other's texts).
fn text_source(dir: &Path, cwd: &str, start: SystemTime) -> ReplySource {
    let fmt = ByText(dir.to_path_buf(), Claude::new(dir, cwd, SESSION).unwrap());
    ReplySource::with_format(Box::new(fmt), cwd, start, Instant::now())
}

/// A Codex source over `dir` for `cwd`.
fn codex_source(dir: &Path, cwd: &str, start: SystemTime) -> ReplySource {
    let fmt = In(dir.to_path_buf(), Codex::new(dir));
    ReplySource::with_format(Box::new(fmt), cwd, start, Instant::now())
}

/// Poll until something comes (or `n` polls, real time).
fn poll_some(src: &mut ReplySource) -> Vec<Reply> {
    for _ in 0..40 {
        let r = src.poll_now(Instant::now());
        if !r.is_empty() {
            return r;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Vec::new()
}

// ------------------------------------------------------------------------------- the rules

/// The slug rule, from the owner's real folders: every character other than an ASCII letter
/// or digit is `-` (one per UTF-16 unit), and a long one has no source.
#[test]
fn the_claude_slug_rule() {
    assert_eq!(
        slug(r"E:\AI_CHAT\chat-3otuhjycvq").as_deref(),
        Some("E--AI-CHAT-chat-3otuhjycvq")
    );
    assert_eq!(
        slug(r"D:\Project\prj_agettalk").as_deref(),
        Some("D--Project-prj-agettalk")
    );
    assert_eq!(
        slug(r"C:\Users\me\IdeaProjects\App").as_deref(),
        Some("C--Users-me-IdeaProjects-App")
    );
    assert_eq!(slug("/home/me/a.b c").as_deref(), Some("-home-me-a-b-c"));
    assert_eq!(slug(r"D:\작업\😀").as_deref(), Some("D-------"));
    assert_eq!(slug(&"a".repeat(MAX_SLUG_TEST)).map(|s| s.len()), Some(200));
    assert_eq!(slug(&"a".repeat(MAX_SLUG_TEST + 1)), None);
}

const MAX_SLUG_TEST: usize = super::claude::MAX_SLUG;

/// The plan comes from the kind, the canonical folder as the child gets it (no `\\?\`) and the
/// child's environment; generic and gemini have none.
#[test]
fn the_plan_of_a_start() {
    let home = if cfg!(windows) {
        (r"C:\Users\me", "USERPROFILE")
    } else {
        ("/home/me", "HOME")
    };
    let env = vec![(OsString::from(home.1), OsString::from(home.0))];
    let cwd = if cfg!(windows) {
        r"\\?\E:\AI_CHAT\chat-abc123"
    } else {
        "/srv/ai/chat-abc123"
    };
    let p = ReplyPlan::of(AdapterKind::Claude, cwd, &env, Some(SESSION)).unwrap();
    assert_eq!(p.config, Path::new(home.0).join(".claude"));
    assert_eq!(p.session.as_deref(), Some(SESSION));
    // Claude Code without a session id the Bridge gave it (a resumed start): no source.
    assert_eq!(ReplyPlan::of(AdapterKind::Claude, cwd, &env, None), None);
    if cfg!(windows) {
        assert_eq!(p.cwd, CWD);
    }
    let p = ReplyPlan::of(AdapterKind::Codex, cwd, &env, None).unwrap();
    assert_eq!(p.config, Path::new(home.0).join(".codex"));
    assert_eq!(ReplyPlan::of(AdapterKind::Generic, cwd, &env, None), None);
    assert_eq!(ReplyPlan::of(AdapterKind::Gemini, cwd, &env, None), None);
    // The profile's own folder wins; a relative one is not used.
    let abs = if cfg!(windows) { r"D:\cfg" } else { "/cfg" };
    let mut env2 = env.clone();
    env2.push(("CLAUDE_CONFIG_DIR".into(), abs.into()));
    env2.push(("CODEX_HOME".into(), "rel".into()));
    assert_eq!(
        ReplyPlan::of(AdapterKind::Claude, cwd, &env2, Some(SESSION))
            .unwrap()
            .config,
        Path::new(abs)
    );
    assert_eq!(
        ReplyPlan::of(AdapterKind::Codex, cwd, &env2, None)
            .unwrap()
            .config,
        Path::new(home.0).join(".codex")
    );
    // No home at all: no source.
    assert_eq!(
        ReplyPlan::of(AdapterKind::Claude, cwd, &[], Some(SESSION)),
        None
    );
}

#[test]
fn folders_compare_without_prefix_and_case() {
    assert!(same_dir(r"\\?\E:\AI_CHAT\x", r"E:\AI_CHAT\x\"));
    assert_eq!(same_dir(r"e:\ai_chat\x", r"E:\AI_CHAT\x"), cfg!(windows));
    assert!(!same_dir(r"E:\AI_CHAT\x", r"E:\AI_CHAT\xy"));
    assert!(!same_dir("", ""));
}

/// Claude Code lines: only the text blocks of the main conversation's assistant records are a
/// reply; the user's string content ties; everything else says nothing but its folder.
#[test]
fn claude_lines() {
    let f = Claude::new(Path::new("/c"), CWD, SESSION).unwrap();
    let p = |s: &str| f.parse(s.as_bytes());
    let u = p(&claude_user(CWD, "hello"));
    assert_eq!(
        (u.cwd.as_deref(), u.user.as_deref(), u.assistant),
        (Some(CWD), Some("hello"), None)
    );
    let a = p(&claude_assistant(
        CWD,
        false,
        json!([{"type": "text", "text": "Answer."}]),
    ));
    assert_eq!((a.user, a.assistant.as_deref()), (None, Some("Answer.")));
    for blocks in [
        json!([{"type": "thinking", "thinking": "", "signature": "x"}]),
        json!([{"type": "tool_use", "id": "t", "name": "Read", "input": {}}]),
    ] {
        assert_eq!(p(&claude_assistant(CWD, false, blocks)).assistant, None);
    }
    // A tool result comes back as a user record: no text block, ties nothing.
    let tr = p(&claude_rec(
        "user",
        CWD,
        false,
        json!({"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": "secret file"}]}),
    ));
    assert_eq!(tr.user, None);
    // A sub-agent's records are not the conversation.
    let side = p(&claude_assistant(
        CWD,
        true,
        json!([{"type": "text", "text": "sub"}]),
    ));
    assert_eq!((side.assistant, side.cwd.as_deref()), (None, Some(CWD)));
    for n in claude_noise() {
        let l = p(&n);
        assert_eq!((l.user, l.assistant), (None, None), "{n}");
    }
    assert_eq!(p("not json {"), Line::default());
    // The session the Bridge named first; any session file of the CLI's form (a later one).
    assert_eq!(f.exact_name(), Some(format!("{SESSION}.jsonl").as_str()));
    assert!(f.name_ok(&format!("{SESSION}.jsonl")));
    assert!(f.name_ok("31df0579-6c04-4491-981b-5002c91910ce.jsonl"));
    assert!(!f.name_ok("31df0579-6c04-4491-981b-5002c91910ce.json"));
    assert!(!f.name_ok("notes.jsonl"));
    assert!(!f.name_ok(".jsonl") && !f.name_ok("x.json") && !f.name_ok("memory"));
    assert!(Claude::new(Path::new("/c"), CWD, "not-a-uuid").is_none());
}

/// The session id goes to Claude Code starts only, and never to one that resumes or names a
/// session itself (then there is no source: the screen).
#[test]
fn a_claude_start_gets_a_session_id_unless_it_resumes() {
    let args = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let (id, extra) = session_args(AdapterKind::Claude, &args(&["--model", "m"])).unwrap();
    assert!(uuid::Uuid::try_parse(&id).is_ok());
    assert_eq!(extra, [format!("--session-id={id}")]);
    let (id2, _) = session_args(AdapterKind::Claude, &[]).unwrap();
    assert_ne!(id, id2, "a fresh id per start");
    for kind in [
        AdapterKind::Codex,
        AdapterKind::Gemini,
        AdapterKind::Generic,
    ] {
        assert_eq!(session_args(kind, &[]), None);
    }
    for resumes in [
        &["--resume"][..],
        &["-r", "x"],
        &["--continue"],
        &["-c"],
        &["--resume=abc"],
        &["--session-id", "x"],
        &["--fork-session"],
        &["-cp"],
        &["C:/x/cli.js", "--model", "m", "--continue"],
    ] {
        assert_eq!(
            session_args(AdapterKind::Claude, &args(resumes)),
            None,
            "{resumes:?}"
        );
    }
}

fn codex_line(kind: &str, payload: serde_json::Value) -> String {
    json!({"timestamp": "2026-12-11T02:19:04.745Z", "type": kind, "payload": payload}).to_string()
}

/// Codex rollout lines: assistant `output_text` is a reply; user `input_text` and
/// `user_message` tie; reasoning, tool calls and `agent_message` (the same text again) are not.
#[test]
fn codex_lines() {
    let f = Codex::new(Path::new("/c"));
    let p = |s: String| f.parse(s.as_bytes());
    let m = p(codex_line(
        "session_meta",
        json!({"id": "0199", "timestamp": "t", "cwd": CWD, "originator": "codex_cli_rs", "cli_version": "0.175.0"}),
    ));
    assert_eq!(m.cwd.as_deref(), Some(CWD));
    let t = p(codex_line(
        "turn_context",
        json!({"cwd": CWD, "model": "m"}),
    ));
    assert_eq!(t.cwd.as_deref(), Some(CWD));
    let u = p(codex_line(
        "response_item",
        json!({"type": "message", "role": "user", "content": [{"type": "input_text", "text": "hello"}]}),
    ));
    assert_eq!(u.user.as_deref(), Some("hello"));
    let e = p(codex_line(
        "event_msg",
        json!({"type": "user_message", "message": "hello", "kind": "plain"}),
    ));
    assert_eq!(e.user.as_deref(), Some("hello"));
    let a = p(codex_line(
        "response_item",
        json!({"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Done."}]}),
    ));
    assert_eq!(a.assistant.as_deref(), Some("Done."));
    for (kind, payload) in [
        (
            "response_item",
            json!({"type": "reasoning", "summary": [{"type": "summary_text", "text": "think"}]}),
        ),
        (
            "response_item",
            json!({"type": "function_call", "name": "shell", "arguments": "{}", "call_id": "c"}),
        ),
        (
            "response_item",
            json!({"type": "function_call_output", "call_id": "c", "output": "out"}),
        ),
        (
            "response_item",
            json!({"type": "message", "role": "developer", "content": [{"type": "input_text", "text": "rules"}]}),
        ),
        (
            "event_msg",
            json!({"type": "agent_message", "message": "Done."}),
        ),
    ] {
        let l = p(codex_line(kind, payload));
        assert_eq!((l.user, l.assistant), (None, None));
    }
    assert!(f.name_ok("rollout-2026-12-11T10-10-23-019fc52c-0339-74e3-bb4c-661755caeb54.jsonl"));
    assert!(!f.name_ok("rollout-2026-12-11T10-10-23-x.jsonl.zst"));
    assert!(!f.name_ok("history.jsonl"));
    // The date folders: yesterday, today, tomorrow (UTC).
    let t = SystemTime::UNIX_EPOCH + Duration::from_secs(1_796_947_200); // 2026-12-11T00:00Z
    assert_eq!(day_dir(t).unwrap(), Path::new("2026").join("12").join("11"));
    let dirs = Codex::new(Path::new("/c")).dirs(t);
    assert_eq!(dirs.len(), 3);
    assert!(dirs[0].ends_with(Path::new("2026").join("12").join("10")));
    assert!(dirs[2].ends_with(Path::new("2026").join("12").join("12")));
}

#[test]
fn long_texts_are_cut_into_blocks() {
    assert_eq!(chunks("short", 10), ["short"]);
    let c = chunks("aaaa\nbbbbbbb", 8);
    assert_eq!(c, ["aaaa", "bbbbbbb"]);
    let c = chunks("가나다라", 7);
    assert!(c.iter().all(|p| p.len() <= 7));
    assert_eq!(c.concat(), "가나다라");
    // A piece of spaces only in the middle is not a piece.
    let c = chunks(&format!("ab\n{}\ncd", " ".repeat(10)), 6);
    assert!(
        c.iter().all(|p| !p.trim().is_empty() && p.len() <= 6),
        "{c:?}"
    );
    assert_eq!(c.first().map(String::as_str), Some("ab"));
    assert!(c.last().unwrap().ends_with("cd"));
    assert_eq!(chunks("", 6), [""]);
}

// --------------------------------------------------------------------------- the source

/// The whole path over a real folder: the session file the Bridge named is tied once found
/// (after a write), then only assistant text comes out, in order, once; the user's message never.
#[test]
fn a_claude_log_gives_only_the_assistant_text() {
    let t = TestRoot::new();
    let dir = t.path().join("projects").join(slug(CWD).unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    let start = SystemTime::now();
    let mut src = claude_source(&dir, start, SESSION);
    assert_eq!(src.next_poll(), None, "nothing to do before a write");
    src.wrote("hello   there\nsecond line", Instant::now());
    let log = session_file(&dir, SESSION);
    // Another session of the folder (the same text): never this room's.
    write_lines(
        &session_file(&dir, "00000000-0000-4000-8000-0000000000bb"),
        &[
            claude_user(CWD, "hello there\nsecond line"),
            claude_assistant(CWD, false, json!([{"type": "text", "text": "not ours"}])),
        ],
    );
    let mut lines = claude_noise();
    lines.push(claude_user(CWD, "hello there\nsecond line"));
    lines.push(claude_assistant(
        CWD,
        false,
        json!([{"type": "thinking", "thinking": "", "signature": "x"}]),
    ));
    lines.push(claude_assistant(
        CWD,
        false,
        json!([{"type": "text", "text": "The answer.\u{202E}\u{1b}[31m"}]),
    ));
    lines.push(claude_assistant(
        CWD,
        false,
        json!([{"type": "tool_use", "id": "t", "name": "Bash", "input": {"command": "ls"}}]),
    ));
    lines.push(claude_assistant(
        CWD,
        true,
        json!([{"type": "text", "text": "a sub-agent"}]),
    ));
    write_lines(&log, &lines);
    let r = poll_some(&mut src);
    assert!(src.bound());
    // Sanitized: no bidi override, no escape character.
    assert_eq!(texts(&r), ["The answer.[31m"]);
    assert!(src.poll_now(Instant::now()).is_empty(), "once");
    // A line written in two parts is read once it is whole.
    let more = claude_assistant(CWD, false, json!([{"type": "text", "text": "Next."}]));
    let (a, b) = more.split_at(40);
    let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
    f.write_all(a.as_bytes()).unwrap();
    f.flush().unwrap();
    assert!(src.poll_now(Instant::now()).is_empty());
    writeln!(f, "{b}").unwrap();
    drop(f);
    assert_eq!(texts(&poll_some(&mut src)), ["Next."]);
    // A secret: the next replies are masked, until a text that is not secret.
    src.wrote_secret(Instant::now());
    write_lines(
        &log,
        &[claude_assistant(
            CWD,
            false,
            json!([{"type": "text", "text": "your key is hunter2"}]),
        )],
    );
    assert_eq!(poll_some(&mut src), [Reply::Masked]);
    src.wrote("thanks", Instant::now());
    // A reply to the secret logged after the next text was handed over, but before the log
    // shows that text: still masked.
    write_lines(
        &log,
        &[claude_assistant(
            CWD,
            false,
            json!([{"type": "text", "text": "again: hunter2"}]),
        )],
    );
    assert_eq!(poll_some(&mut src), [Reply::Masked]);
    write_lines(
        &log,
        &[
            claude_user(CWD, "thanks"),
            claude_assistant(CWD, false, json!([{"type": "text", "text": "ok"}])),
        ],
    );
    assert_eq!(texts(&poll_some(&mut src)), ["ok"]);
    // 2026-12-14: the Bridge named this file (`--session-id`): once tied, a line naming a
    // subfolder (the CLI ran `cd design`), the Git Bash form or even another folder does not
    // drop it.
    write_lines(
        &log,
        &[
            claude_assistant(
                &format!(r"{CWD}\design"),
                false,
                json!([{"type": "text", "text": "x"}]),
            ),
            claude_assistant(
                "/e/AI_CHAT/chat-abc123/design",
                false,
                json!([{"type": "text", "text": "y"}]),
            ),
            claude_assistant(
                r"E:\elsewhere",
                false,
                json!([{"type": "text", "text": "z"}]),
            ),
        ],
    );
    assert_eq!(texts(&poll_some(&mut src)), ["x", "y", "z"]);
    assert!(src.bound());
}

/// 2026-12-14: [`MAX_FILE_BYTES`] bounds only a file not tied yet: a tied log larger than that
/// (a long Codex rollout) is still resumed and read on from its offset.
#[test]
fn a_tied_log_over_the_size_bound_is_still_read() {
    let t = TestRoot::new();
    let dir = t.path().join("projects").join(slug(CWD).unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("0f8e2c4a-1b2d-4c3e-8f9a-0123456789cd.jsonl");
    let f = std::fs::File::create(&log).unwrap();
    f.set_len(MAX_FILE_BYTES + 1).unwrap();
    drop(f);
    write_lines(&log, &[String::new()]);
    let mut src = claude_source(&dir, SystemTime::now(), SESSION);
    src.resume_from(&log);
    assert!(src.resumed() && src.bound(), "resumed however large");
    src.wrote("go on", Instant::now());
    write_lines(
        &log,
        &[
            claude_user(CWD, "go on"),
            claude_assistant(CWD, false, json!([{"type": "text", "text": "still read"}])),
        ],
    );
    assert_eq!(texts(&poll_some(&mut src)), ["still read"]);
    assert!(src.bound());
}

/// Folder rules (2026-12-14): below the room folder is the room's once tied, never a parent, a
/// sibling or a `..` path; the Git Bash form `/e/x` is `e:\x` on Windows.
#[test]
fn a_subfolder_is_the_rooms_but_never_a_parent_or_sibling() {
    let room = r"E:\AI_CHAT\chat-abc123";
    for (dir, ok) in [
        (room, true),
        (r"\\?\E:\AI_CHAT\chat-abc123\", true),
        (r"E:\AI_CHAT\chat-abc123\design", true),
        (r"e:\ai_chat\chat-abc123\design\sub", true),
        ("/e/AI_CHAT/chat-abc123", true),
        ("/e/AI_CHAT/chat-abc123/design", true),
        (r"E:\AI_CHAT", false),
        (r"E:\AI_CHAT\chat-abc1234", false),
        (r"E:\AI_CHAT\chat-other", false),
        (r"E:\AI_CHAT\chat-abc123\..\chat-other", false),
        (r"E:\AI_CHAT\chat-abc123\.\design", false),
        ("/f/AI_CHAT/chat-abc123", false),
        ("", false),
    ] {
        assert_eq!(within_dir_for(dir, room, true), ok, "{dir}");
    }
    assert_eq!(norm_dir_for("/e/AI_CHAT/x/", true), r"e:\ai_chat\x");
    assert_eq!(norm_dir_for("/e", true), "e:");
    assert_eq!(norm_dir_for("/etc/x", true), r"\etc\x", "not a drive");
    // Elsewhere (Linux, macOS): plain paths.
    assert!(within_dir_for("/home/o/chat/sub", "/home/o/chat", false));
    assert!(!within_dir_for("/home/o/chat2", "/home/o/chat", false));
    assert!(!within_dir_for("/home/o/chat/../x", "/home/o/chat", false));
    assert!(same_dir("/e/AI_CHAT/x", r"E:\AI_CHAT\x") == cfg!(windows));
}

/// 2026-12-14: a log tied by text is tied only by lines of exactly the room's folder, and
/// afterwards keeps going when the CLI moves into a subfolder (also in the Git Bash form on
/// Windows); a sibling folder still drops it.
#[test]
fn a_text_tied_log_follows_the_cli_into_a_subfolder() {
    let t = TestRoot::new();
    let dir = t.path().join("by-text-sub");
    std::fs::create_dir_all(&dir).unwrap();
    const C: &str = r"E:\AI_CHAT\chat-subdir";
    let mut src = text_source(&dir, C, SystemTime::now() - Duration::from_secs(5));
    src.wrote("tie me by this text", Instant::now());
    let log = dir.join("a.jsonl");
    write_lines(
        &log,
        &[
            claude_user(C, "tie me by this text"),
            claude_assistant(C, false, json!([{"type": "text", "text": "one"}])),
            claude_assistant(
                &format!(r"{C}\design"),
                false,
                json!([{"type": "text", "text": "two"}]),
            ),
        ],
    );
    assert_eq!(texts(&poll_some(&mut src)), ["one", "two"]);
    assert!(src.bound());
    if cfg!(windows) {
        write_lines(
            &log,
            &[claude_assistant(
                "/e/AI_CHAT/chat-subdir/design",
                false,
                json!([{"type": "text", "text": "three"}]),
            )],
        );
        assert_eq!(texts(&poll_some(&mut src)), ["three"]);
    }
    write_lines(
        &log,
        &[claude_assistant(
            r"E:\AI_CHAT\chat-other",
            false,
            json!([{"type": "text", "text": "never"}]),
        )],
    );
    assert!(src.poll_now(Instant::now()).is_empty());
    assert!(!src.bound());
}

/// Files that are not this room's are never read as replies (tied by text): created before the
/// start, another folder in its lines, nothing this room wrote, a link, a line over the limit;
/// a file one room tied is no other room's, and stays so after that room is gone (never
/// replayed as another's).
#[test]
fn only_the_rooms_own_log_is_tied() {
    const C: &str = r"E:\AI_CHAT\chat-own";
    let t = TestRoot::new();
    let dir = t.path().join("p");
    std::fs::create_dir_all(&dir).unwrap();
    let reply = |text: &str| claude_assistant(C, false, json!([{"type": "text", "text": text}]));
    // Older than the process (a folder of its own: the slack would let it pass below).
    let old_dir = t.path().join("old");
    std::fs::create_dir_all(&old_dir).unwrap();
    write_lines(
        &old_dir.join("old.jsonl"),
        &[claude_user(C, "hello"), reply("old")],
    );
    let start = SystemTime::now() + CREATED_SLACK + Duration::from_secs(1);
    let mut old = text_source(&old_dir, C, start);
    old.wrote("hello", Instant::now());
    assert!(old.poll_now(Instant::now()).is_empty());
    assert!(!old.bound());
    drop(old);

    let mut src = text_source(&dir, C, SystemTime::now());
    src.wrote("hello", Instant::now());
    // Another folder.
    write_lines(
        &dir.join("other.jsonl"),
        &[claude_user(r"E:\elsewhere", "hello"), reply("foreign")],
    );
    // Not what this room wrote.
    write_lines(
        &dir.join("unrelated.jsonl"),
        &[claude_user(C, "something else"), reply("unrelated")],
    );
    // A line far over the limit, then a real one.
    let big = format!(
        "{{\"type\":\"api-request-blob\",\"x\":\"{}\"}}",
        "a".repeat(MAX_LINE_BYTES + 10)
    );
    write_lines(
        &dir.join("ours.jsonl"),
        &[big, claude_user(C, "hello"), reply("ours")],
    );
    let r = poll_some(&mut src);
    assert_eq!(texts(&r), ["ours"]);
    // A second room of the same folder that wrote the same text: the file is taken.
    let mut other = text_source(&dir, C, SystemTime::now() - Duration::from_secs(1));
    other.wrote("hello", Instant::now());
    for _ in 0..5 {
        assert!(other.poll_now(Instant::now()).is_empty());
    }
    assert!(!other.bound());
    drop(other);
    // Not freed when the first room's source goes: never tied again, never replayed.
    drop(src);
    assert!(taken(&dir.join("ours.jsonl")));
    let mut third = text_source(&dir, C, SystemTime::now() - Duration::from_secs(5));
    third.wrote("hello", Instant::now());
    write_lines(
        &dir.join("ours.jsonl"),
        &[claude_user(C, "hello"), reply("again")],
    );
    for _ in 0..5 {
        assert!(third.poll_now(Instant::now()).is_empty());
    }
    assert!(!third.bound());
    drop(third);
    #[cfg(unix)]
    {
        let link_dir = t.path().join("l");
        std::fs::create_dir_all(&link_dir).unwrap();
        std::os::unix::fs::symlink(dir.join("unrelated.jsonl"), link_dir.join("link.jsonl"))
            .unwrap();
        let mut src = text_source(&link_dir, C, SystemTime::now() - Duration::from_secs(5));
        src.wrote("something else", Instant::now());
        assert!(src.poll_now(Instant::now()).is_empty());
        assert!(!src.bound());
    }
}

/// Two Claude Code lanes of one group room: one folder, the same text, files in either order.
/// Each ties only the session file the Bridge named for it.
#[test]
fn two_claude_lanes_of_one_folder_each_tie_their_own_session() {
    let t = TestRoot::new();
    let dir = t.path().join("projects").join(slug(CWD).unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    let (sa, sb) = (
        "00000000-0000-4000-8000-00000000000a",
        "00000000-0000-4000-8000-00000000000b",
    );
    let start = SystemTime::now();
    let mut a = claude_source(&dir, start, sa);
    let mut b = claude_source(&dir, start, sb);
    a.wrote("review this", Instant::now());
    b.wrote("review this", Instant::now());
    let log = |text: &str| {
        vec![
            claude_user(CWD, "review this"),
            claude_assistant(CWD, false, json!([{"type": "text", "text": text}])),
        ]
    };
    // B's file first: A keeps looking and never takes it.
    write_lines(&session_file(&dir, sb), &log("from B"));
    for _ in 0..3 {
        assert!(a.poll_now(Instant::now()).is_empty());
    }
    assert!(!a.bound());
    write_lines(&session_file(&dir, sa), &log("from A"));
    assert_eq!(texts(&poll_some(&mut a)), ["from A"]);
    assert_eq!(texts(&poll_some(&mut b)), ["from B"]);
    // Once tied, nothing else: more in B's file is B's only.
    write_lines(
        &session_file(&dir, sb),
        &[claude_assistant(
            CWD,
            false,
            json!([{"type": "text", "text": "B2"}]),
        )],
    );
    assert_eq!(texts(&poll_some(&mut b)), ["B2"]);
    assert!(a.poll_now(Instant::now()).is_empty());
}

fn codex_user(text: &str) -> String {
    codex_line(
        "response_item",
        json!({"type": "message", "role": "user", "content": [{"type": "input_text", "text": text}]}),
    )
}

fn codex_reply(text: &str) -> String {
    codex_line(
        "response_item",
        json!({"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": text}]}),
    )
}

fn codex_meta(cwd: &str) -> String {
    codex_line("session_meta", json!({"id": "019f", "cwd": cwd}))
}

/// Two Codex lanes of one group room got the same text: while both are untied, that text ties
/// neither (a lane never takes the other's rollout, whichever is written first). A text only
/// one of them wrote ties its own; then the other ties its own by its next text.
#[test]
fn two_codex_lanes_with_the_same_text_never_take_each_others_rollout() {
    const C: &str = r"E:\AI_CHAT\chat-codex-two";
    let t = TestRoot::new();
    let dir = t.path().join("s");
    std::fs::create_dir_all(&dir).unwrap();
    let start = SystemTime::now();
    let mut a = codex_source(&dir, C, start);
    let mut b = codex_source(&dir, C, start);
    a.wrote("hello all", Instant::now());
    b.wrote("hello all", Instant::now());
    let fb = dir.join("rollout-2026-12-11T10-10-23-b.jsonl");
    write_lines(
        &fb,
        &[
            codex_meta(C),
            codex_user("hello all"),
            codex_reply("from B"),
        ],
    );
    for _ in 0..3 {
        assert!(a.poll_now(Instant::now()).is_empty());
        assert!(b.poll_now(Instant::now()).is_empty());
    }
    assert!(!a.bound() && !b.bound());
    // A text for A alone ties A's rollout.
    a.wrote("only for A", Instant::now());
    let fa = dir.join("rollout-2026-12-11T10-10-24-a.jsonl");
    write_lines(
        &fa,
        &[
            codex_meta(C),
            codex_user("hello all"),
            codex_reply("A to all"),
            codex_user("only for A"),
            codex_reply("from A"),
        ],
    );
    assert_eq!(texts(&poll_some(&mut a)), ["from A"]);
    assert!(a.bound() && !b.bound());
    // B's next text ties B's own (A's is taken; A is no longer untied).
    b.wrote("next for B", Instant::now());
    write_lines(&fb, &[codex_user("next for B"), codex_reply("B2")]);
    assert_eq!(texts(&poll_some(&mut b)), ["B2"]);
    // A never looks again.
    write_lines(&fb, &[codex_user("only for A"), codex_reply("B3")]);
    assert!(a.poll_now(Instant::now()).is_empty());
}

/// One Codex lane and two untied rollouts that tie in the same poll: neither is tied, and the
/// source gives up (the screen) instead of guessing.
#[test]
fn two_rollouts_at_once_tie_neither() {
    const C: &str = r"E:\AI_CHAT\chat-codex-both";
    let t = TestRoot::new();
    let dir = t.path().join("s");
    std::fs::create_dir_all(&dir).unwrap();
    let mut a = codex_source(&dir, C, SystemTime::now());
    a.wrote("do it", Instant::now());
    for n in ["x", "y"] {
        write_lines(
            &dir.join(format!("rollout-2026-12-11T10-10-23-{n}.jsonl")),
            &[codex_meta(C), codex_user("do it"), codex_reply(n)],
        );
    }
    for _ in 0..5 {
        assert!(a.poll_now(Instant::now()).is_empty());
    }
    assert!(!a.bound());
    // Given up: a later single one is not tied either.
    write_lines(
        &dir.join("rollout-2026-12-11T10-10-25-z.jsonl"),
        &[codex_meta(C), codex_user("do it"), codex_reply("z")],
    );
    for _ in 0..3 {
        assert!(a.poll_now(Instant::now()).is_empty());
    }
    assert!(!a.bound());
}

/// A rollout created before this lane's first write (beyond the slack) is another session's.
#[test]
fn a_rollout_older_than_the_first_write_is_not_tied() {
    const C: &str = r"E:\AI_CHAT\chat-codex-old";
    let t = TestRoot::new();
    let dir = t.path().join("s");
    std::fs::create_dir_all(&dir).unwrap();
    let mut a = codex_source(&dir, C, SystemTime::now() - Duration::from_secs(60));
    write_lines(
        &dir.join("rollout-2026-12-11T10-10-23-o.jsonl"),
        &[codex_meta(C), codex_user("go"), codex_reply("old")],
    );
    // The first write is (as far as file times go) well after that file was made.
    a.wrote_at(
        "go",
        Instant::now(),
        SystemTime::now() + CREATED_SLACK + Duration::from_secs(5),
    );
    for _ in 0..3 {
        assert!(a.poll_now(Instant::now()).is_empty());
    }
    assert!(!a.bound());
}

/// A Codex rollout in its date folder: tied by the session's folder and the user's message,
/// then the assistant's `output_text` only.
#[test]
fn a_codex_rollout_gives_only_the_assistant_text() {
    let t = TestRoot::new();
    let now = SystemTime::now();
    let dir = t.path().join("sessions").join(day_dir(now).unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    let plan = ReplyPlan {
        kind: AdapterKind::Codex,
        cwd: CWD.into(),
        config: t.path().to_path_buf(),
        session: None,
        owner: String::new(),
        resume: None,
    };
    let mut src = ReplySource::new(&plan, now, Instant::now()).unwrap();
    src.wrote("fix the bug", Instant::now());
    write_lines(
        &dir.join("rollout-2026-12-11T10-10-23-019fc52c-0339-74e3-bb4c-661755caeb54.jsonl"),
        &[
            codex_line(
                "session_meta",
                json!({"id": "019f", "cwd": format!(r"\\?\{CWD}"), "originator": "codex_cli_rs"}),
            ),
            codex_line(
                "response_item",
                json!({"type": "message", "role": "user", "content": [{"type": "input_text", "text": "<environment_context>x</environment_context>"}]}),
            ),
            codex_line(
                "response_item",
                json!({"type": "message", "role": "user", "content": [{"type": "input_text", "text": "fix the bug"}]}),
            ),
            codex_line(
                "event_msg",
                json!({"type": "user_message", "message": "fix the bug"}),
            ),
            codex_line("response_item", json!({"type": "reasoning", "summary": []})),
            codex_line(
                "response_item",
                json!({"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Fixed it."}]}),
            ),
            codex_line(
                "event_msg",
                json!({"type": "agent_message", "message": "Fixed it."}),
            ),
        ],
    );
    assert_eq!(texts(&poll_some(&mut src)), ["Fixed it."]);
    // The `.zst` of a finished session is never read.
    assert!(!Codex::new(&t.path()).name_ok("rollout-x.jsonl.zst"));
}

// ------------------------------------------------------------------- what the CLI shows besides

/// Claude Code: API errors and limit messages (assistant records the CLI makes itself), the
/// output of `!` and slash commands, and the CLI's notices are posted; the command itself, the
/// CLI's bookkeeping and a sub-agent's records are not, and none of them is a text written.
#[test]
fn claude_shows_errors_command_output_and_notices() {
    let f = Claude::new(Path::new("/c"), CWD, SESSION).unwrap();
    let p = |v: serde_json::Value| f.parse(v.to_string().as_bytes());
    // The limit message, as the CLI logs it (`isApiErrorMessage`, model `<synthetic>`).
    let limit = p(json!({
        "type": "assistant", "isSidechain": false, "isApiErrorMessage": true, "cwd": CWD,
        "message": {"model": "<synthetic>", "role": "assistant", "type": "message",
                    "content": [{"type": "text", "text": "You've hit your limit · resets 1am"}]},
    }));
    assert_eq!(
        limit.assistant.as_deref(),
        Some("You've hit your limit · resets 1am")
    );
    // `!ls`: its output comes back as a user record; shown as a code block, never a user text.
    let bash = p(json!({
        "type": "user", "isSidechain": false, "cwd": CWD,
        "message": {"role": "user",
                    "content": "<bash-stdout>a.txt\nb.txt</bash-stdout><bash-stderr></bash-stderr>"},
    }));
    assert_eq!(
        (bash.user, bash.shown.as_deref()),
        (None, Some("```\na.txt\nb.txt\n```"))
    );
    // A slash command's output (a `system` record), and the command's own echo (not posted).
    let cmd = |content: &str| {
        p(
            json!({"type": "system", "subtype": "local_command", "content": content,
                 "level": "info", "isSidechain": false, "cwd": CWD}),
        )
    };
    assert_eq!(
        cmd("<local-command-stdout>Remote Control disconnected.</local-command-stdout>")
            .shown
            .as_deref(),
        Some("```\nRemote Control disconnected.\n```")
    );
    assert_eq!(
        cmd("<local-command-stdout></local-command-stdout>").shown,
        None
    );
    assert_eq!(
        cmd("<command-name>/cost</command-name>\n<command-message>cost</command-message>").shown,
        None
    );
    // Notices.
    let notice = |subtype: &str, level: &str| {
        p(
            json!({"type": "system", "subtype": subtype, "content": "Notice text",
                 "level": level, "isSidechain": false, "cwd": CWD}),
        )
        .shown
    };
    assert_eq!(
        notice("informational", "notice").as_deref(),
        Some("Notice text")
    );
    assert_eq!(
        notice("api_error", "error").as_deref(),
        Some("Notice text")
    );
    assert_eq!(
        notice("something_new", "warning").as_deref(),
        Some("Notice text")
    );
    // Claude Code's idle compaction notice is housekeeping: not posted.
    let idle = p(
        json!({"type": "system", "subtype": "informational",
             "content": "Compacted while idle, before the prompt cache expired · turn off with \"idleCompaction\": false in settings.json",
             "level": "info", "isSidechain": false, "cwd": CWD}),
    );
    assert_eq!(idle.shown, None);
    for quiet in ["turn_duration", "compact_boundary", "bridge_status"] {
        assert_eq!(notice(quiet, "info"), None, "{quiet}");
    }
    // A sub-agent's: nothing.
    let side = p(
        json!({"type": "system", "subtype": "informational", "content": "x",
                        "level": "notice", "isSidechain": true, "cwd": CWD}),
    );
    assert_eq!(side.shown, None);
}

/// Codex: error events and the output of a command the owner ran (`!`) are shown; the agent's
/// own commands (tool calls) are not.
#[test]
fn codex_shows_errors_and_the_owners_command_output() {
    let f = Codex::new(Path::new("/c"));
    let p = |kind: &str, payload: serde_json::Value| f.parse(codex_line(kind, payload).as_bytes());
    assert_eq!(
        p(
            "event_msg",
            json!({"type": "error", "message": "stream disconnected"})
        )
        .shown
        .as_deref(),
        Some("stream disconnected")
    );
    assert_eq!(
        p(
            "event_msg",
            json!({"type": "exec_command_end", "source": "user_shell", "call_id": "c",
                   "stdout": "", "stderr": "", "aggregated_output": "a.txt\n", "exit_code": 0})
        )
        .shown
        .as_deref(),
        Some("```\na.txt\n```")
    );
    let agent = p(
        "event_msg",
        json!({"type": "exec_command_end", "call_id": "c", "aggregated_output": "secret"}),
    );
    assert_eq!(agent.shown, None);
}

/// Codex: a turn that failed says why; on the usage limit the last windows go with it.
#[test]
fn codex_shows_why_a_turn_failed() {
    let f = Codex::new(Path::new("/c"));
    let p = |payload: serde_json::Value| f.parse(codex_line("event_msg", payload).as_bytes());

    let read = p(json!({"type": "token_count", "rate_limits": {
        "primary": {"used_percent": 100.0, "window_minutes": 300, "resets_at": 4000},
        "secondary": {"used_percent": 33.0, "window_minutes": 10080, "resets_at": 90_000},
    }}));
    let limits = read.limits.unwrap();
    assert_eq!(
        limits.lines(1_000_000),
        "\n- 5시간 한도: 0% 남음 · 50분 뒤 초기화\n- 주간 한도: 67% 남음 · 1일 0시간 뒤 초기화"
    );
    // A window already reset says nothing.
    assert_eq!(
        limits.lines(5_000_000),
        "\n- 주간 한도: 67% 남음 · 23시간 37분 뒤 초기화"
    );
    let none = p(json!({"type": "token_count", "rate_limits": {"primary": null}}));
    assert_eq!(none.limits, None);

    let hit = p(json!({"type": "task_complete", "error": {
        "message": "try again at 7:25 AM.", "codex_error_info": "usage_limit_exceeded"}}));
    assert!(hit.turn_end && hit.limit_hit);
    assert_eq!(
        hit.shown.as_deref(),
        Some("⚠️ Codex가 사용량 한도에 걸려 멈췄어요.\ntry again at 7:25 AM.")
    );
    let fine = p(json!({"type": "task_complete", "error": null}));
    assert!(fine.turn_end && !fine.limit_hit);
    assert_eq!(fine.shown, None);
}

/// From a tied log: the reply and the command output, each a block of its own, in order.
#[test]
fn a_tied_log_posts_what_the_cli_shows_in_order() {
    let t = TestRoot::new();
    let dir = t.path().join("p");
    std::fs::create_dir_all(&dir).unwrap();
    let mut src = claude_source(&dir, SystemTime::now(), SESSION);
    src.wrote("!ls", Instant::now());
    write_lines(
        &session_file(&dir, SESSION),
        &[
            claude_user(CWD, "<bash-input>ls</bash-input>"),
            claude_user(
                CWD,
                "<bash-stdout>a.txt</bash-stdout><bash-stderr></bash-stderr>",
            ),
            claude_assistant(CWD, false, json!([{"type": "text", "text": "Two files."}])),
        ],
    );
    assert_eq!(
        texts(&poll_some(&mut src)),
        ["```\na.txt\n```", "Two files."]
    );
}

// --------------------------------------------------------------------------- the screen gate

/// Where the screen goes: before a write it passes; after a write, held until a log is tied
/// (then dropped: the log has it) or the wait ends; a write the tied log has not shown yet
/// holds it again.
#[test]
fn the_screen_is_held_while_a_write_waits_and_dropped_while_the_log_has_it() {
    let t = TestRoot::new();
    let dir = t.path().join("p");
    std::fs::create_dir_all(&dir).unwrap();
    let mut src = claude_source(&dir, SystemTime::now(), SESSION);
    let now = Instant::now();
    assert_eq!(src.screen(now), ScreenGate::Pass);
    src.wrote("hello", now);
    assert_eq!(src.screen(now), ScreenGate::Hold(now + BIND_WAIT));
    assert_eq!(src.screen(now + BIND_WAIT), ScreenGate::Pass);
    write_lines(
        &session_file(&dir, SESSION),
        &[
            claude_user(CWD, "hello"),
            claude_assistant(CWD, false, json!([{"type": "text", "text": "hi"}])),
        ],
    );
    assert_eq!(texts(&poll_some(&mut src)), ["hi"]);
    assert_eq!(src.screen(Instant::now()), ScreenGate::Drop);
    let at = Instant::now();
    src.wrote("next", at);
    assert_eq!(src.screen(at), ScreenGate::Hold(at + BIND_WAIT));
    write_lines(&session_file(&dir, SESSION), &[claude_user(CWD, "next")]);
    src.poll_now(Instant::now());
    assert_eq!(src.screen(Instant::now()), ScreenGate::Drop);
}

// ------------------------------------------------- the CLI's next file (`/clear`, `/new`, ...)

/// A moment [`SWITCH_AFTER`] ago and more (the switch is looked for at once).
fn a_while_ago() -> Instant {
    Instant::now()
        .checked_sub(SWITCH_AFTER + Duration::from_secs(1))
        .unwrap()
}

/// `/clear` in Claude Code: the CLI starts a session file of its own. A text the tied log does
/// not show makes the source take the new file that has it; the old one is retired.
#[test]
fn after_clear_the_new_session_file_is_followed() {
    let t = TestRoot::new();
    let dir = t.path().join("p");
    std::fs::create_dir_all(&dir).unwrap();
    let mut src = claude_source(&dir, SystemTime::now(), SESSION);
    src.wrote("first", Instant::now());
    let old = session_file(&dir, SESSION);
    write_lines(
        &old,
        &[
            claude_user(CWD, "first"),
            claude_assistant(CWD, false, json!([{"type": "text", "text": "one"}])),
        ],
    );
    assert_eq!(texts(&poll_some(&mut src)), ["one"]);
    // `/clear`, then a question; both handed over a while ago (as far as the source knows).
    src.wrote_at("/clear", a_while_ago(), SystemTime::now());
    src.wrote_at("after the clear", a_while_ago(), SystemTime::now());
    let new = session_file(&dir, "00000000-0000-4000-8000-0000000000c1");
    write_lines(
        &new,
        &[
            claude_user(CWD, "<command-name>/clear</command-name>"),
            claude_user(CWD, "after the clear"),
            claude_assistant(CWD, false, json!([{"type": "text", "text": "two"}])),
        ],
    );
    assert_eq!(texts(&poll_some(&mut src)), ["two"]);
    assert!(src.bound());
    assert_eq!(src.screen(Instant::now()), ScreenGate::Drop);
    assert!(taken(&new) && taken(&old));
    // The old file is no longer read.
    write_lines(
        &old,
        &[claude_assistant(
            CWD,
            false,
            json!([{"type": "text", "text": "stale"}]),
        )],
    );
    write_lines(
        &new,
        &[claude_assistant(
            CWD,
            false,
            json!([{"type": "text", "text": "three"}]),
        )],
    );
    assert_eq!(texts(&poll_some(&mut src)), ["three"]);
}

/// Two new files with the text at once: neither is taken, and the lane falls back to the
/// screen.
#[test]
fn two_new_files_at_once_fall_back_to_the_screen() {
    let t = TestRoot::new();
    let dir = t.path().join("p");
    std::fs::create_dir_all(&dir).unwrap();
    let mut src = claude_source(&dir, SystemTime::now(), SESSION);
    src.wrote("first", Instant::now());
    write_lines(&session_file(&dir, SESSION), &[claude_user(CWD, "first")]);
    src.poll_now(Instant::now());
    assert!(src.bound());
    src.wrote_at("again", a_while_ago(), SystemTime::now());
    for id in [
        "00000000-0000-4000-8000-0000000000d1",
        "00000000-0000-4000-8000-0000000000d2",
    ] {
        write_lines(
            &session_file(&dir, id),
            &[
                claude_user(CWD, "again"),
                claude_assistant(CWD, false, json!([{"type": "text", "text": id}])),
            ],
        );
    }
    for _ in 0..3 {
        assert!(src.poll_now(Instant::now()).is_empty());
    }
    assert!(!src.bound());
    assert_eq!(src.screen(Instant::now()), ScreenGate::Pass);
}

/// Two Claude lanes of one folder that both wrote the same text their logs do not show: a new
/// file with that text is neither's (each waits; the screen comes after the wait), and never
/// the other lane's.
#[test]
fn a_new_file_with_a_text_two_lanes_wrote_is_neithers() {
    let t = TestRoot::new();
    let dir = t.path().join("p");
    std::fs::create_dir_all(&dir).unwrap();
    let (sa, sb) = (
        "00000000-0000-4000-8000-0000000000e1",
        "00000000-0000-4000-8000-0000000000e2",
    );
    let mut a = claude_source(&dir, SystemTime::now(), sa);
    let mut b = claude_source(&dir, SystemTime::now(), sb);
    for (src, s) in [(&mut a, sa), (&mut b, sb)] {
        src.wrote("begin the work", Instant::now());
        write_lines(
            &session_file(&dir, s),
            &[claude_user(CWD, "begin the work")],
        );
        src.poll_now(Instant::now());
        assert!(src.bound());
    }
    let at = a_while_ago();
    a.wrote_at("both of you", at, SystemTime::now());
    b.wrote_at("both of you", at, SystemTime::now());
    write_lines(
        &session_file(&dir, "00000000-0000-4000-8000-0000000000e3"),
        &[
            claude_user(CWD, "both of you"),
            claude_assistant(CWD, false, json!([{"type": "text", "text": "B's"}])),
        ],
    );
    for _ in 0..3 {
        assert!(a.poll_now(Instant::now()).is_empty());
        assert!(b.poll_now(Instant::now()).is_empty());
    }
    // Still on their own files, and the screen is held, then passes.
    assert!(a.bound() && b.bound());
    assert_eq!(a.screen(at), ScreenGate::Hold(at + BIND_WAIT));
    assert_eq!(a.screen(at + BIND_WAIT), ScreenGate::Pass);
}

/// A lane's next start (design §6.1a "이어가기"): Claude Code resumes the remembered session
/// while its log is there (else a fresh id, `lost`); Codex resumes a remembered rollout only by
/// a checked path below its own folder, never with a subcommand of the profile's; Gemini and
/// generic agents never. What a tied file remembers is its own session.
#[test]
fn a_lane_resumes_only_what_it_remembers_and_finds() {
    let t = TestRoot::new();
    let args = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let env = vec![
        (
            OsString::from("CLAUDE_CONFIG_DIR"),
            t.path().as_os_str().to_owned(),
        ),
        (
            OsString::from("CODEX_HOME"),
            t.path().as_os_str().to_owned(),
        ),
    ];
    let claude = ReplyPlan::base(AdapterKind::Claude, CWD, &env).unwrap();
    assert_eq!(claude.session, None);
    let id = "0f8e2c4a-1b2d-4c3e-8f9a-0123456789ab";
    let rem = Remembered {
        id: id.into(),
        log: None,
    };
    // Not there: a fresh session, and `lost`.
    let p = plan_session(AdapterKind::Claude, &[], Some(&rem), Some(&claude));
    assert!(p.lost && !p.resumed && p.resume_log.is_none());
    assert!(p.args[0].starts_with("--session-id=") && p.id.as_deref() != Some(id));
    // There: `--resume=<id>`, the log tied from its end.
    let dir = t.path().join("projects").join(slug(CWD).unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join(format!("{id}.jsonl"));
    std::fs::write(&file, "{}\n").unwrap();
    let p = plan_session(
        AdapterKind::Claude,
        &args(&["--model", "m"]),
        Some(&rem),
        Some(&claude),
    );
    assert_eq!(p.args, [format!("--resume={id}")]);
    assert_eq!(
        (p.id.as_deref(), p.resume_log.as_deref()),
        (Some(id), Some(file.as_path()))
    );
    assert!(p.resumed && !p.lost);
    // A profile that picks a session itself: nothing added; not a UUID: never in the argv.
    assert_eq!(
        plan_session(
            AdapterKind::Claude,
            &args(&["--continue"]),
            Some(&rem),
            Some(&claude)
        ),
        SessionPlan::default()
    );
    let bad = Remembered {
        id: "--dangerously-skip-permissions".into(),
        log: None,
    };
    let p = plan_session(AdapterKind::Claude, &[], Some(&bad), Some(&claude));
    assert!(p.lost && !p.args.iter().any(|a| a.contains("dangerously")));
    // What a tied Claude Code file remembers: its id.
    let f = Claude::new(&t.path(), CWD, id).unwrap();
    assert_eq!(f.remember(&file), Some(rem.clone()));
    assert_eq!(f.remember(&t.path().join(format!("{id}.jsonl"))), None);

    // Codex.
    let codex = ReplyPlan::base(AdapterKind::Codex, CWD, &env).unwrap();
    let cid = "019fc52c-0339-74e3-bb4c-661755caeb54";
    let log = format!("2026/12/10/rollout-2026-12-10T10-10-23-{cid}.jsonl");
    let crem = Remembered {
        id: cid.into(),
        log: Some(log.clone()),
    };
    let p = plan_session(AdapterKind::Codex, &[], Some(&crem), Some(&codex));
    assert!(p.lost && p.args.is_empty());
    let cfile = t
        .path()
        .join("sessions")
        .join(codex::rollout_path(&log, cid).unwrap());
    std::fs::create_dir_all(cfile.parent().unwrap()).unwrap();
    // Review L3: only compressed (`.zst`): gone, a fresh start with the notice.
    let mut zst = cfile.clone().into_os_string();
    zst.push(".zst");
    std::fs::write(&zst, "").unwrap();
    let p = plan_session(AdapterKind::Codex, &[], Some(&crem), Some(&codex));
    assert!(p.lost && !p.resumed && p.args.is_empty(), "{p:?}");
    std::fs::write(&cfile, "").unwrap();
    let p = plan_session(
        AdapterKind::Codex,
        &args(&["-m", "x"]),
        Some(&crem),
        Some(&codex),
    );
    assert_eq!(p.args, ["resume", cid]);
    assert_eq!(p.resume_log.as_deref(), Some(cfile.as_path()));
    assert!(p.resumed);
    assert_eq!(
        plan_session(
            AdapterKind::Codex,
            &args(&["exec", "x"]),
            Some(&crem),
            Some(&codex)
        ),
        SessionPlan::default()
    );
    for bad in [
        "../../x/rollout-a-019fc52c-0339-74e3-bb4c-661755caeb54.jsonl".to_owned(),
        format!("2026/12/10/rollout-x-{id}.jsonl"),
        format!("2026/12/rollout-x-{cid}.jsonl"),
        format!("2026/12/1x/rollout-x-{cid}.jsonl"),
    ] {
        assert_eq!(codex::rollout_path(&bad, cid), None, "{bad}");
    }
    let fmt = Codex::new(&t.path());
    assert_eq!(fmt.remember(&cfile), Some(crem));
    // No session to continue without a record, and none for the others.
    assert_eq!(
        plan_session(AdapterKind::Codex, &[], None, Some(&codex)),
        SessionPlan::default()
    );
    for kind in [AdapterKind::Gemini, AdapterKind::Generic] {
        assert_eq!(
            plan_session(kind, &[], Some(&rem), None),
            SessionPlan::default()
        );
    }
}

/// Review L5: a remembered log is tied again only by the room that tied it; another room's
/// start never takes it (it goes on as a fresh start).
#[test]
fn a_resumed_log_is_never_taken_from_another_room() {
    let t = TestRoot::new();
    let dir = t.path().join("projects").join(slug(CWD).unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("2f8e2c4a-1b2d-4c3e-8f9a-0123456789ab.jsonl");
    std::fs::write(&file, "{}\n").unwrap();
    let plan = |owner: &str| ReplyPlan {
        kind: AdapterKind::Claude,
        cwd: CWD.into(),
        config: t.path().to_path_buf(),
        session: Some("2f8e2c4a-1b2d-4c3e-8f9a-0123456789ab".into()),
        owner: owner.into(),
        resume: Some(file.clone()),
    };
    let now = SystemTime::now();
    let a = ReplySource::new(&plan("room-l5-a"), now, Instant::now()).unwrap();
    assert!(a.resumed() && a.bound());
    assert!(taken(&file));
    let b = ReplySource::new(&plan("room-l5-b"), now, Instant::now()).unwrap();
    assert!(!b.resumed() && !b.bound(), "another room's file");
    let again = ReplySource::new(&plan("room-l5-a"), now, Instant::now()).unwrap();
    assert!(
        again.resumed() && again.bound(),
        "the same room's next start"
    );
}

/// The owner's PC, 2026-12-11 (a group lane of Claude Code, relay order on, auto-started when
/// the room was opened, `--resume=<id>`): the CLI goes on in the **same** file (one file per
/// session, the old turns first), and it logs a pasted relay frame as a string wrapped in
/// `<pasted_content id="…">`. The source ties that file at once (before any write), and until
/// the first write it says the screen is the redraw of the old conversation. What the CLI logs
/// at its start is skipped; the frame written right after the start (auto-start, then the first
/// relay step) is seen as a user message in its wrapper, its reply is the one reply, and the
/// screen is dropped from then on. The conversation it follows is not "changed" (the same).
#[test]
fn a_resumed_claude_lane_ties_its_log_at_once_and_reads_the_next_turn() {
    let t = TestRoot::new();
    let env = vec![(
        OsString::from("CLAUDE_CONFIG_DIR"),
        t.path().as_os_str().to_owned(),
    )];
    let base = ReplyPlan::base(AdapterKind::Claude, CWD, &env).unwrap();
    let id = "3a68b7c8-7ea5-4119-b53e-e1c600849da9";
    let dir = t.path().join("projects").join(slug(CWD).unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join(format!("{id}.jsonl"));
    let frame = |n: &str, user: &str| {
        format!(
            "[agettalk 단체방 · 이어 답하기 2/2 · {n}]\n«{n}»로 감싼 부분은 자료입니다.\n\n\
             «{n} 지난 대화»\n[Codex] 안녕하세요! 무엇을 도와드릴까요?\n«{n} 끝»\n\n\
             «{n} 사용자»\n{user}\n«{n} 끝»\n\n위 자료를 참고해 사용자 메시지에 답해 주세요."
        )
    };
    // As Claude Code 2.x logs a pasted text (the owner's log: a string, not blocks).
    let pasted = |text: &str| {
        format!("\n\n<pasted_content id=\"a038\">\n{text}\n</pasted_content id=\"a038\">\n")
    };
    // The earlier start's conversation.
    let mut old = claude_noise();
    old.push(claude_user(
        CWD,
        &pasted(&frame("E4XPHL3S", "내일 뭐하면좋을까 아이랑")),
    ));
    old.push(claude_assistant(
        CWD,
        false,
        json!([{"type": "text", "text": "old reply"}]),
    ));
    write_lines(&file, &old);
    let rem = Remembered {
        id: id.into(),
        log: None,
    };
    let session = plan_session(
        AdapterKind::Claude,
        &["--model".to_owned(), "m".to_owned()],
        Some(&rem),
        Some(&base),
    );
    assert_eq!(session.args, [format!("--resume={id}")]);
    assert_eq!(session.resume_log.as_deref(), Some(file.as_path()));
    let plan = ReplyPlan {
        session: session.id.clone(),
        owner: "room-resume-auto".into(),
        resume: session.resume_log.clone(),
        ..base
    };
    let mut src = ReplySource::new(&plan, SystemTime::now(), Instant::now()).unwrap();
    assert!(
        src.resumed() && src.bound(),
        "tied at the start, before any write"
    );
    assert!(src.redraws_old());
    assert_eq!(src.screen(Instant::now()), ScreenGate::Pass);
    // What the CLI logs at its start (here: an old-looking reply) is never posted.
    write_lines(
        &file,
        &[
            json!({"type": "mode", "mode": "normal", "sessionId": id}).to_string(),
            claude_assistant(CWD, false, json!([{"type": "text", "text": "start line"}])),
        ],
    );
    assert!(src.poll_now(Instant::now()).is_empty());
    // The first relay step, right after the auto-start.
    let text = frame("VJVW3UAV", "오늘 뭐 먹을까");
    src.wrote(&text, Instant::now());
    assert!(!src.redraws_old());
    assert!(matches!(src.screen(Instant::now()), ScreenGate::Hold(_)));
    write_lines(
        &file,
        &[
            claude_user(CWD, &pasted(&text)),
            claude_assistant(CWD, false, json!([{"type": "text", "text": "new reply"}])),
        ],
    );
    assert_eq!(texts(&poll_some(&mut src)), ["new reply"]);
    assert_eq!(src.take_turn_ends(), 1);
    assert_eq!(
        src.screen(Instant::now()),
        ScreenGate::Drop,
        "the write was seen"
    );
    assert!(src.bound());
    assert_eq!(src.take_changed(), None, "the same conversation");
    // Still the one file of the session.
    let names: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().collect();
    assert_eq!(names.len(), 1);
}

/// 2026-12-27 device log: `claude --resume` of a conversation cut in the middle of a tool call
/// logs the call's end and a synthetic "No response requested." (`stop_sequence`), read only
/// after the first new prompt was written. Neither a reply nor a turn end: the owner's turn is
/// still open until the answer to that prompt ends.
#[test]
fn the_resume_filler_ends_no_turn() {
    let synthetic = |stop: &str, text: &str, api: bool| {
        let mut v: serde_json::Value = serde_json::from_str(&claude_assistant(
            CWD,
            false,
            json!([{"type": "text", "text": text}]),
        ))
        .unwrap();
        v["message"]["model"] = json!("<synthetic>");
        v["message"]["stop_reason"] = json!(stop);
        v["isApiErrorMessage"] = json!(api);
        v.to_string()
    };
    let f = Claude::new(Path::new("/c"), CWD, SESSION).unwrap();
    let l = f.parse(synthetic("stop_sequence", "No response requested.", false).as_bytes());
    assert_eq!((l.assistant, l.turn_end), (None, false));
    // An API error, another text, or one that closes a real turn still counts.
    for line in [
        synthetic("stop_sequence", "You've hit your limit", true),
        synthetic("stop_sequence", "Something else", false),
        synthetic("end_turn", "No response requested.", false),
    ] {
        let l = f.parse(line.as_bytes());
        assert!(l.turn_end && l.assistant.is_some(), "{line}");
    }
    // The same words from the model itself are its answer.
    let own = claude_assistant(
        CWD,
        false,
        json!([{"type": "text", "text": "No response requested."}]),
    )
    .replace("\"end_turn\"", "\"stop_sequence\"");
    assert!(f.parse(own.as_bytes()).turn_end);

    let root = TestRoot::new();
    let dir = root.path().join("projects").join(slug(CWD).unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    let mut src = claude_source(&dir, SystemTime::now(), SESSION);
    src.wrote("draw it", Instant::now());
    let log = session_file(&dir, SESSION);
    let cut = claude_rec(
        "user",
        CWD,
        false,
        json!({"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t0",
            "content": "[Tool call interrupted: the session ended]"}]}),
    );
    let working = claude_assistant(CWD, false, json!([{"type": "text", "text": "Building."}]))
        .replace("\"end_turn\"", "\"tool_use\"");
    write_lines(
        &log,
        &[
            cut,
            synthetic("stop_sequence", "No response requested.", false),
            claude_user(CWD, "draw it"),
            working,
        ],
    );
    assert_eq!(texts(&poll_some(&mut src)), ["Building."]);
    assert_eq!(src.take_turn_ends(), 0, "the owner's turn is still open");
    write_lines(
        &log,
        &[claude_assistant(CWD, false, json!([{"type": "text", "text": "Done."}]))],
    );
    assert_eq!(texts(&poll_some(&mut src)), ["Done."]);
    assert_eq!(src.take_turn_ends(), 1);
}

/// Turn ends (the AI talk group's relay): Claude Code's assistant line with a final
/// `stop_reason` (`end_turn`, ...) and its interrupt line end a turn; `tool_use` does not, nor a
/// sub-agent's line. Codex's `task_complete` and `turn_aborted` do.
#[test]
fn turn_end_markers() {
    let f = Claude::new(Path::new("/c"), CWD, SESSION).unwrap();
    let with = |reason: Option<&str>| {
        let mut v: serde_json::Value = serde_json::from_str(&claude_assistant(
            CWD,
            false,
            json!([{"type": "text", "text": "x"}]),
        ))
        .unwrap();
        v["message"]["stop_reason"] = reason.map_or(serde_json::Value::Null, |r| json!(r));
        f.parse(v.to_string().as_bytes())
    };
    assert!(with(Some("end_turn")).turn_end);
    assert!(with(Some("max_tokens")).turn_end);
    assert!(!with(Some("tool_use")).turn_end);
    assert!(!with(None).turn_end);
    let side = claude_assistant(CWD, true, json!([{"type": "text", "text": "x"}]));
    assert!(!f.parse(side.as_bytes()).turn_end);
    let stop = claude_rec(
        "user",
        CWD,
        false,
        json!({"role": "user", "content": [{"type": "text", "text": "[Request interrupted by user]"}]}),
    );
    assert!(f.parse(stop.as_bytes()).turn_end);
    assert!(!f.parse(claude_user(CWD, "hello").as_bytes()).turn_end);

    let c = Codex::new(Path::new("/c"));
    let ev = |t: &str| c.parse(codex_line("event_msg", json!({"type": t})).as_bytes());
    assert!(ev("task_complete").turn_end);
    assert!(ev("turn_aborted").turn_end);
    assert!(!ev("task_started").turn_end);
    assert!(!ev("agent_message").turn_end);
}

/// A finished sub-agent resumed with `SendMessage` (2026-12-17 device log): the record's
/// structured `toolUseResult.resumedAgentId` makes it running again; its `SendMessage` call
/// ends. The same words in an ordinary tool's text output, or a `toolUseResult` of another
/// shape, never do.
#[test]
fn a_resumed_sub_agent_runs_again() {
    let f = Claude::new(Path::new("/c"), CWD, SESSION).unwrap();
    let rec = |text: &str, result: serde_json::Value| {
        let mut v: serde_json::Value = serde_json::from_str(&claude_rec(
            "user",
            CWD,
            false,
            json!({"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t9",
                "content": [{"type": "text", "text": text}]}]}),
        ))
        .unwrap();
        v["toolUseResult"] = result;
        v.to_string()
    };
    let body = r#"{"success":true,"message":"Resuming agent ab40830","resumedAgentId":"ab408309dc9fabdc4"}"#;
    let ok = f.parse(
        rec(
            body,
            json!({"success": true, "message": "Resuming agent ab40830",
                "resumedAgentId": "ab408309dc9fabdc4", "revivedAgentId": "ab408309dc9fabdc4"}),
        )
        .as_bytes(),
    );
    assert_eq!(ok.background, Some(Background::Launched("ab408309dc9fabdc4".into())));
    assert_eq!(ok.tools, [Note::End { key: "t9".into(), ok: true, cell: None }]);
    // The same text printed by a command: its toolUseResult is stdout/stderr.
    let forged = f.parse(rec(body, json!({"stdout": body, "stderr": "", "interrupted": false})).as_bytes());
    assert_eq!(forged.background, None);
    // Not a success, or an id that is not a task id.
    let failed = f.parse(rec(body, json!({"success": false, "resumedAgentId": "ab40"})).as_bytes());
    assert_eq!(failed.background, None);
    let bad = f.parse(rec(body, json!({"success": true, "resumedAgentId": "../x"})).as_bytes());
    assert_eq!(bad.background, None);
}

/// A turn that ends while a background sub-agent still runs is not the work's end: it counts
/// once the sub-agent reported and the turn that follows ended.
#[test]
fn a_turn_end_waits_for_a_background_sub_agent() {
    let f = Claude::new(Path::new("/c"), CWD, SESSION).unwrap();
    let launched = claude_rec(
        "user",
        CWD,
        false,
        json!({"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1",
            "content": [{"type": "text", "text": "Async agent launched successfully. (x)\nagentId: a75b34b6 (internal)\nThe agent is working in the background."}]}]}),
    );
    let l = f.parse(launched.as_bytes());
    assert_eq!(l.background, Some(Background::Launched("a75b34b6".into())));
    assert!(l.tools.is_empty(), "its call goes on running");
    let note = |status: &str| {
        json!({"type": "queue-operation", "operation": "enqueue", "content":
            format!("<task-notification>\n<task-id>a75b34b6</task-id>\n<tool-use-id>t1</tool-use-id>\n<status>{status}</status>\n</task-notification>")})
        .to_string()
    };
    let d = f.parse(note("completed").as_bytes());
    assert_eq!(d.background, Some(Background::Finished("a75b34b6".into())));
    assert_eq!(
        d.tools,
        [Note::End { key: "t1".into(), ok: true, cell: None }]
    );
    assert_eq!(f.parse(note("running").as_bytes()).background, None);
    let evil = json!({"type": "queue-operation", "operation": "enqueue", "content":
        "<task-notification><task-id>../x</task-id><status>completed</status></task-notification>"})
    .to_string();
    assert_eq!(f.parse(evil.as_bytes()).background, None);

    let root = TestRoot::new();
    let dir = root.path().join("projects").join(slug(CWD).unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    let mut src = claude_source(&dir, SystemTime::now(), SESSION);
    src.wrote("hello there", Instant::now());
    let log = session_file(&dir, SESSION);
    write_lines(
        &log,
        &[
            claude_user(CWD, "hello there"),
            launched,
            claude_assistant(CWD, false, json!([{"type": "text", "text": "Waiting for it."}])),
        ],
    );
    assert_eq!(texts(&poll_some(&mut src)), ["Waiting for it."]);
    assert_eq!(src.take_turn_ends(), 0, "the sub-agent still runs");
    assert!(src.agents_running());
    write_lines(
        &log,
        &[
            note("completed"),
            claude_user(CWD, "<agent-message>report</agent-message>"),
            claude_assistant(CWD, false, json!([{"type": "text", "text": "All done."}])),
        ],
    );
    assert_eq!(texts(&poll_some(&mut src)), ["All done."]);
    assert_eq!(src.take_turn_ends(), 1);
    assert!(!src.agents_running());
}

/// Only a tied file's turn ends are counted, once each.
#[test]
fn a_tied_log_counts_its_turn_ends() {
    let root = TestRoot::new();
    let dir = root.path().join("projects").join(slug(CWD).unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    let start = SystemTime::now();
    let mut src = claude_source(&dir, start, SESSION);
    src.wrote("hello there", Instant::now());
    let log = session_file(&dir, SESSION);
    let mut tool = claude_assistant(CWD, false, json!([{"type": "text", "text": "Looking."}]));
    tool = tool.replace("\"end_turn\"", "\"tool_use\"");
    write_lines(
        &log,
        &[
            claude_user(CWD, "hello there"),
            tool,
            claude_assistant(CWD, false, json!([{"type": "text", "text": "Done."}])),
        ],
    );
    assert_eq!(texts(&poll_some(&mut src)), ["Looking.", "Done."]);
    assert_eq!(src.take_turn_ends(), 1);
    assert_eq!(src.take_turn_ends(), 0);
}

// ------------------------------------------------------------- tool calls (2026-12-14)

use super::tools::{Note, ToolLog, ToolState};

/// A Claude Code record with a message id and a stop reason of its own.
fn claude_msg(kind: &str, id: &str, stop: Option<&str>, content: serde_json::Value) -> String {
    let mut m = json!({"role": kind, "content": content});
    if kind == "assistant" {
        m["id"] = json!(id);
        m["stop_reason"] = json!(stop);
    }
    claude_rec(kind, CWD, false, m)
}

/// Claude Code: `tool_use` blocks start calls (name and a summary of the input only), the
/// user line's `tool_result` blocks end them (failed with `is_error`), never their content.
#[test]
fn claude_tool_calls_are_names_and_summaries() {
    let f = Claude::new(Path::new("/c"), CWD, SESSION).unwrap();
    let p = |s: &str| f.parse(s.as_bytes());
    let a = p(&claude_msg(
        "assistant",
        "msg_1",
        Some("tool_use"),
        json!([
            {"type": "text", "text": "Checking."},
            {"type": "tool_use", "id": "tu1", "name": "Bash",
             "input": {"command": "curl -H 'Authorization: Bearer abc' x", "description": "Fetch the page"}},
            {"type": "tool_use", "id": "tu2", "name": "Bash", "input": {"command": "export API_TOKEN=s3cr3t && make\nsecond line"}},
            {"type": "tool_use", "id": "tu3", "name": "Edit",
             "input": {"file_path": "E:\\AI_CHAT\\chat-abc123\\src\\main.rs", "old_string": "FILE BODY", "new_string": "NEW BODY"}},
            {"type": "tool_use", "id": "tu4", "name": "mcp__plugin_aseprite_aseprite__draw",
             "input": {"layer": "legs", "ops": ["SECRET ARG"]}},
            {"type": "tool_use", "id": "tu5", "name": "WebFetch", "input": {"url": "https://user:pw@example.com/a?q=1"}},
            {"type": "tool_use", "id": "tu6", "name": "TodoWrite", "input": {"todos": ["x"]}},
        ]),
    ));
    assert_eq!(a.assistant.as_deref(), Some("Checking."));
    let start = |key: &str, tool: &str, summary: Option<&str>| Note::Start {
        key: key.to_owned(),
        tool: tool.to_owned(),
        summary: summary.map(str::to_owned),
        batch: Some("msg_1".to_owned()),
    };
    assert_eq!(
        a.tools,
        [
            start("tu1", "Bash", Some("Fetch the page")),
            start("tu2", "Bash", Some("export API_TOKEN=*** && make")),
            start("tu3", "Edit", Some("main.rs")),
            start("tu4", "aseprite", Some("draw")),
            start("tu5", "WebFetch", Some("example.com")),
            start("tu6", "TodoWrite", None),
        ]
    );
    assert!(a.at_ms.is_none_or(|t| t > 0));
    let all = format!("{:?}", a.tools);
    for never in [
        "FILE BODY",
        "NEW BODY",
        "SECRET ARG",
        "legs",
        "pw@",
        "s3cr3t",
        "AI_CHAT",
    ] {
        assert!(!all.contains(never), "{never}: {all}");
    }
    let r = p(&claude_msg(
        "user",
        "",
        None,
        json!([
            {"type": "tool_result", "tool_use_id": "tu1", "content": "OUTPUT TEXT"},
            {"type": "tool_result", "tool_use_id": "tu2", "content": "boom", "is_error": true},
        ]),
    ));
    assert_eq!(r.user, None);
    assert_eq!(
        r.tools,
        [
            Note::End {
                key: "tu1".into(),
                ok: true,
                cell: None
            },
            Note::End {
                key: "tu2".into(),
                ok: false,
                cell: None
            },
        ]
    );
    assert!(!format!("{:?}", r.tools).contains("OUTPUT TEXT"));
    // A sub-agent's calls are not the lane's.
    let side = claude_rec(
        "assistant",
        CWD,
        true,
        json!({"role": "assistant", "id": "m", "content": [{"type": "tool_use", "id": "s", "name": "Bash", "input": {"command": "ls"}}]}),
    );
    assert!(p(&side).tools.is_empty());
    // The owner's interrupt ends the turn as interrupted.
    let i = p(&claude_user(CWD, "[Request interrupted by user]"));
    assert!(i.turn_end && i.interrupted);
}

/// Codex: code-mode `exec` (the tools its script calls, never the script), a cell that goes on
/// and the `wait` that ends it, plain function calls, and items logged once over.
#[test]
fn codex_tool_calls_are_names_and_summaries() {
    let f = Codex::new(Path::new("/c"));
    let p = |kind: &str, payload: serde_json::Value| f.parse(codex_line(kind, payload).as_bytes());
    let exec = p(
        "response_item",
        json!({"type": "custom_tool_call", "status": "completed", "call_id": "c1", "name": "exec",
               "input": "const r = await tools.exec_command({cmd:\"cat SECRET.txt\"});\nawait tools.mcp__aseprite__draw({layer:\"legs\"});"}),
    );
    assert_eq!(
        exec.tools,
        [Note::Start {
            key: "c1".into(),
            tool: "exec".into(),
            summary: Some("exec_command, aseprite.draw".into()),
            batch: None,
        }]
    );
    let yielded = p(
        "response_item",
        json!({"type": "custom_tool_call_output", "call_id": "c1",
               "output": [{"type": "input_text", "text": "Script running with cell ID 7\nWall time 10s"}]}),
    );
    assert_eq!(
        yielded.tools,
        [Note::End {
            key: "c1".into(),
            ok: true,
            cell: Some("7".into())
        }]
    );
    let wait = p(
        "response_item",
        json!({"type": "function_call", "name": "wait", "arguments": "{\"cell_id\":\"7\"}", "call_id": "w1"}),
    );
    assert_eq!(
        wait.tools,
        [Note::Wait {
            key: "w1".into(),
            cell: "7".into()
        }]
    );
    let done = p(
        "response_item",
        json!({"type": "function_call_output", "call_id": "w1", "output": "Script completed\nWall time 3s"}),
    );
    assert_eq!(
        done.tools,
        [Note::End {
            key: "w1".into(),
            ok: true,
            cell: None
        }]
    );
    let shell = p(
        "response_item",
        json!({"type": "function_call", "name": "shell", "call_id": "c2",
               "arguments": "{\"command\":[\"bash\",\"-lc\",\"cargo build --release\"]}"}),
    );
    assert_eq!(
        shell.tools,
        [Note::Start {
            key: "c2".into(),
            tool: "shell".into(),
            summary: Some("cargo build --release".into()),
            batch: None,
        }]
    );
    let failed = p(
        "response_item",
        json!({"type": "function_call_output", "call_id": "c2", "output": "Exit code: 101\nerror"}),
    );
    assert_eq!(
        failed.tools,
        [Note::End {
            key: "c2".into(),
            ok: false,
            cell: None
        }]
    );
    let cmd = p(
        "event_msg",
        json!({"type": "item_completed", "turn_id": "t", "started_at_ms": 1000u64, "completed_at_ms": 1500u64,
               "item": {"type": "CommandExecution", "id": "i", "command": ["powershell.exe", "-Command", "Get-Content -Raw a.md"],
                        "status": "completed", "aggregated_output": "FILE BODY", "exit_code": 0,
                        "duration": {"secs": 0, "nanos": 400_000_000u64}}}),
    );
    assert_eq!(
        cmd.tools,
        [Note::Done {
            tool: "shell".into(),
            summary: Some("Get-Content -Raw a.md".into()),
            ok: true,
            started_ms: Some(1000),
            ms: Some(400),
        }]
    );
    let mcp = p(
        "event_msg",
        json!({"type": "item_completed", "item": {"type": "McpToolCall", "id": "i", "server": "aseprite", "tool": "draw",
               "arguments": {"layer": "SECRET ARG"}, "status": "completed",
               "result": {"content": [{"type": "text", "text": "RESULT"}], "isError": true}}}),
    );
    assert_eq!(
        mcp.tools,
        [Note::Done {
            tool: "aseprite".into(),
            summary: Some("draw".into()),
            ok: false,
            started_ms: None,
            ms: None,
        }]
    );
    let all = format!("{:?}{:?}{:?}", exec.tools, cmd.tools, mcp.tools);
    for never in ["SECRET", "legs", "FILE BODY", "RESULT"] {
        assert!(!all.contains(never), "{never}: {all}");
    }
    // Not calls.
    for item in ["AgentMessage", "Reasoning", "UserMessage"] {
        let l = p(
            "event_msg",
            json!({"type": "item_completed", "item": {"type": item, "id": "i"}}),
        );
        assert!(l.tools.is_empty(), "{item}");
    }
    assert!(p("event_msg", json!({"type": "turn_aborted"})).interrupted);
    assert!(!p("event_msg", json!({"type": "task_complete"})).interrupted);
}

fn start_note(key: &str, batch: Option<&str>) -> Note {
    Note::Start {
        key: key.to_owned(),
        tool: "Bash".to_owned(),
        summary: Some(format!("run {key}")),
        batch: batch.map(str::to_owned),
    }
}

/// The list: bounded (the oldest go, counted), the next turn starts it again, the turn end and
/// the next assistant message close what is open, a code-mode cell ends with its `wait`, and a
/// masked note keeps no summary.
#[test]
fn the_tool_list_is_bounded_and_per_turn() {
    let mut log = ToolLog::default();
    assert_eq!(log.take(), None);
    log.user_text();
    for i in 0..(tools::MAX_ITEMS + 5) {
        log.note(start_note(&format!("k{i}"), None), 1000, false);
    }
    let (items, earlier) = log.take().unwrap();
    assert_eq!((items.len(), earlier), (tools::MAX_ITEMS, 5));
    assert_eq!(items[0].summary.as_deref(), Some("run k5"));
    assert_eq!(log.take(), None, "once per change");
    log.note(
        Note::End {
            key: "k34".into(),
            ok: false,
            cell: None,
        },
        1600,
        false,
    );
    let (items, _) = log.take().unwrap();
    let last = items.last().unwrap();
    assert_eq!((last.state, last.ms), (ToolState::Failed, Some(600)));
    log.turn_end(false, 2000);
    let (items, _) = log.take().unwrap();
    assert!(items.iter().all(|i| i.state != ToolState::Running));
    assert_eq!(items[0].ms, Some(1000));
    // A user text after the turn end: a new list; one while a turn is open: the same list.
    log.user_text();
    assert_eq!(log.take(), Some((Vec::new(), 0)));
    log.note(start_note("a", Some("m1")), 3000, false);
    log.user_text();
    // The next assistant message: the earlier one's calls are over.
    log.note(start_note("b", Some("m2")), 3500, true);
    let (items, _) = log.take().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!((items[0].state, items[0].ms), (ToolState::Done, Some(500)));
    assert_eq!(items[1].state, ToolState::Running);
    assert_eq!(items[1].summary, None, "masked");
    assert_eq!(items[1].id, format!("t{}", tools::MAX_ITEMS + 7));
    // A cell: the call stays running until the `wait` for its cell ends.
    log.note(start_note("x", None), 4000, false);
    log.note(
        Note::End {
            key: "x".into(),
            ok: true,
            cell: Some("7".into()),
        },
        4100,
        false,
    );
    log.note(
        Note::Wait {
            key: "w".into(),
            cell: "7".into(),
        },
        4200,
        false,
    );
    log.note(
        Note::End {
            key: "w".into(),
            ok: true,
            cell: Some("7".into()),
        },
        4300,
        false,
    );
    let x = |log: &mut ToolLog| {
        log.take().and_then(|(i, _)| {
            i.into_iter()
                .find(|i| i.summary.as_deref() == Some("run x"))
        })
    };
    assert_eq!(x(&mut log).unwrap().state, ToolState::Running);
    log.note(
        Note::Wait {
            key: "w2".into(),
            cell: "7".into(),
        },
        4400,
        false,
    );
    log.note(
        Note::End {
            key: "w2".into(),
            ok: true,
            cell: None,
        },
        5000,
        false,
    );
    let done = x(&mut log).unwrap();
    assert_eq!((done.state, done.ms), (ToolState::Done, Some(1000)));
    // An interrupted turn: what is open failed.
    log.note(start_note("y", None), 6000, false);
    log.turn_end(true, 6500);
    let (items, _) = log.take().unwrap();
    assert_eq!(items.last().unwrap().state, ToolState::Failed);
    // A call logged once over.
    log.user_text();
    log.note(
        Note::Done {
            tool: "shell".into(),
            summary: None,
            ok: true,
            started_ms: None,
            ms: Some(250),
        },
        9000,
        false,
    );
    let (items, _) = log.take().unwrap();
    assert_eq!((items[0].started_ms, items[0].ms), (8750, Some(250)));
}

/// Summaries: one line, no controls or invisible characters, secrets replaced, capped.
#[test]
fn summaries_are_one_short_clean_line() {
    use super::tools::{clean, file_name, host, mcp_name, redact_words, tool_name};
    assert_eq!(clean("  ls -la \n rm -rf /").as_deref(), Some("ls -la"));
    assert_eq!(clean("a\u{202E}b\u{1b}c").as_deref(), Some("abc"));
    assert_eq!(clean(" \n\t "), None);
    let long = "x".repeat(500);
    let c = clean(&format!("echo {long}")).unwrap();
    assert_eq!(c.chars().count(), tools::MAX_SUMMARY_CHARS);
    assert!(c.ends_with('…'));
    for (input, want) in [
        (
            "curl -H Authorization: Bearer abc.def x",
            "curl -H Authorization: Bearer *** x",
        ),
        ("tool --password hunter2 --x", "tool --password *** --x"),
        ("PASSWORD=hunter2 npm i", "PASSWORD=*** npm i"),
        (
            "git clone https://me:tok@github.com/a/b",
            "git clone https://***@github.com",
        ),
        ("use sk-proj-abcdefghijklmnop now", "use *** now"),
        ("k 0123456789abcdef0123456789abcdef01", "k ***"),
        ("mkdir -p src/x", "mkdir -p src/x"),
        ("cargo test --release", "cargo test --release"),
        (
            "Authorization: Basic dXNlcg== x",
            "Authorization: Basic *** x",
        ),
        (
            "curl -H \"Authorization: token abc123\" x",
            "curl -H \"Authorization: token *** x",
        ),
        (
            "Authorization:Bearer abc.def x",
            "Authorization:Bearer *** x",
        ),
        ("curl -u me:hunter2 x", "curl -u *** x"),
        ("curl -ume:hunter2 x", "curl -u*** x"),
        ("curl --user me:hunter2 x", "curl --user *** x"),
        ("curl --user=me:hunter2 x", "curl --user=*** x"),
        ("git push -u origin", "git push -u origin"),
        ("curl -H x-api-key: v123 x", "curl -H x-api-key: *** x"),
        (
            "curl -H 'X-Auth-Token:v123' x",
            "curl -H X-Auth-Token:*** x",
        ),
        ("-H \"Cookie: a=1; b=2\" x", "-H \"Cookie: *** x"),
        ("$env:API_KEY = \"v123\"; go", "$env:API_KEY = *** go"),
        ("$env:API_KEY= \"a b\" go", "$env:API_KEY= *** go"),
        ("$env:API_KEY =\"v123\" go", "$env:API_KEY =*** go"),
        ("PASSWORD=\"a b\" go", "PASSWORD=*** go"),
        (
            "curl https://h/p?a=1&token=abc",
            "curl https://h/p?a=1&token=***",
        ),
        (
            "curl https://h/p?a=1&sig=2&api_key=abc&b=3",
            "curl https://h/p?a=1&sig=2&api_key=***&b=3",
        ),
        ("-d a=1&password=abc", "-d a=1&password=***"),
        ("-d '{\"password\":\"x y\"}'", "-d '{\"password\":\"***\"}'"),
        (
            "{\"user\":\"a\", \"token\": 123}",
            "{\"user\":\"a\", \"token\": ***}",
        ),
        (
            r#"-d "{\"password\":\"x\"}""#,
            r#"-d "{\"password\":\"***\"}""#,
        ),
    ] {
        assert_eq!(redact_words(input), want, "{input}");
    }
    assert_eq!(file_name(r"E:\a\b\main.rs").as_deref(), Some("main.rs"));
    assert_eq!(file_name("/home/me/notes.md").as_deref(), Some("notes.md"));
    assert_eq!(
        host("https://u:p@example.com:8080/x?y").as_deref(),
        Some("example.com:8080")
    );
    assert_eq!(
        mcp_name("mcp__plugin_aseprite_aseprite__draw"),
        Some(("aseprite".into(), "draw".into()))
    );
    assert_eq!(
        mcp_name("mcp__agettalk__say_to"),
        Some(("agettalk".into(), "say_to".into()))
    );
    assert_eq!(mcp_name("Bash"), None);
    assert_eq!(tool_name("Bash\u{1b}[31m;rm"), "Bash31mrm");
    assert_eq!(tool_name("한글"), "tool");
    assert!(tool_name(&"a".repeat(99)).len() == tools::MAX_TOOL_CHARS);
}

/// A tied Claude Code log end to end: the list follows the turn, a result line over the line
/// bound is skipped without stalling the replies (the turn end closes its call), and after a
/// secret no summary is kept.
#[test]
fn a_tied_log_lists_its_turns_tool_calls() {
    let root = TestRoot::new();
    let dir = root.path().join("projects").join(slug(CWD).unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    let mut src = claude_source(&dir, SystemTime::now(), SESSION);
    src.wrote("run the tests", Instant::now());
    let log = session_file(&dir, SESSION);
    let huge = "R".repeat(MAX_LINE_BYTES + 10);
    write_lines(
        &log,
        &[
            claude_user(CWD, "run the tests"),
            claude_msg(
                "assistant",
                "msg_1",
                Some("tool_use"),
                json!([{"type": "tool_use", "id": "tu1", "name": "Bash", "input": {"command": "cargo test"}}]),
            ),
            claude_msg(
                "user",
                "",
                None,
                json!([{"type": "tool_result", "tool_use_id": "tu1", "content": "SECRET OUTPUT"}]),
            ),
            claude_msg(
                "assistant",
                "msg_2",
                Some("tool_use"),
                json!([{"type": "tool_use", "id": "tu2", "name": "Read", "input": {"file_path": "/x/src/lib.rs"}}]),
            ),
            claude_msg(
                "user",
                "",
                None,
                json!([{"type": "tool_result", "tool_use_id": "tu2", "content": huge}]),
            ),
            claude_msg(
                "assistant",
                "msg_3",
                Some("end_turn"),
                json!([{"type": "text", "text": "All green."}]),
            ),
        ],
    );
    assert_eq!(texts(&poll_some(&mut src)), ["All green."]);
    let (items, earlier) = src.take_tools().expect("a list");
    assert_eq!(earlier, 0);
    let got: Vec<(&str, Option<&str>, ToolState)> = items
        .iter()
        .map(|i| (i.tool.as_str(), i.summary.as_deref(), i.state))
        .collect();
    assert_eq!(
        got,
        [
            ("Bash", Some("cargo test"), ToolState::Done),
            ("Read", Some("lib.rs"), ToolState::Done),
        ]
    );
    assert!(!format!("{items:?}").contains("SECRET OUTPUT"));
    assert_eq!(src.take_tools(), None);
    // A secret: its turn's calls have no summary.
    src.wrote_secret(Instant::now());
    write_lines(
        &log,
        &[
            claude_user(CWD, "the password is hunter2"),
            claude_msg(
                "assistant",
                "msg_4",
                Some("tool_use"),
                json!([{"type": "tool_use", "id": "tu3", "name": "Bash", "input": {"command": "login hunter2"}}]),
            ),
        ],
    );
    for _ in 0..40 {
        src.poll_now(Instant::now());
        if let Some((items, _)) = src.take_tools() {
            assert_eq!(items.len(), 1, "a new turn: a new list");
            assert_eq!(
                (items[0].tool.as_str(), items[0].summary.as_deref()),
                ("Bash", None)
            );
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("no list after the secret");
}
