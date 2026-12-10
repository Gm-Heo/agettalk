//! Detection on a folder tree of its own (under the repository's `target`, removed afterwards):
//! the npm shim, `package.json`, Codex's own program, and that nothing is offered twice.

use std::path::{Path, PathBuf};

use super::*;

/// A folder under `target/tmp-tests`, removed when dropped.
struct Tree(PathBuf);

impl Tree {
    fn new(name: &str) -> Self {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("target")
            .join("tmp-tests")
            .join(format!("cli-detect-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // An absolute path without `..`, as the environment's folders are.
        Tree(std::path::absolute(dir).unwrap().components().collect())
    }

    fn file(&self, rel: &str, body: &str) -> PathBuf {
        let p = self.0.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, body).unwrap();
        p
    }

    fn dir(&self, rel: &str) -> PathBuf {
        let p = self.0.join(rel);
        std::fs::create_dir_all(&p).unwrap();
        p
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What npm 10 writes as `claude.cmd`.
const NPM_SHIM: &str = "@ECHO off\r\nGOTO start\r\n:find_dp0\r\nSET dp0=%~dp0\r\nEXIT /b\r\n:start\r\nSETLOCAL\r\nCALL :find_dp0\r\n\r\nIF EXIST \"%dp0%\\node.exe\" (\r\n  SET \"_prog=%dp0%\\node.exe\"\r\n) ELSE (\r\n  SET \"_prog=node\"\r\n  SET PATHEXT=%PATHEXT:;.JS;=;%\r\n)\r\n\r\nendLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & \"%_prog%\"  \"%dp0%\\node_modules\\@anthropic-ai\\claude-code\\cli.js\" %*\r\n";

#[cfg(windows)]
fn shim(target: &str) -> String {
    NPM_SHIM.replace(r"node_modules\@anthropic-ai\claude-code\cli.js", target)
}

#[test]
fn the_shim_names_its_script_never_node() {
    assert_eq!(
        parse_cmd_shim(NPM_SHIM).as_deref(),
        Some(r"node_modules\@anthropic-ai\claude-code\cli.js")
    );
    // An older shim writes `%~dp0\`.
    assert_eq!(
        parse_cmd_shim(
            "@\"%~dp0\\node.exe\" \"%~dp0\\node_modules\\@google\\gemini-cli\\dist\\index.js\" %*"
        )
        .as_deref(),
        Some(r"node_modules\@google\gemini-cli\dist\index.js")
    );
    assert_eq!(parse_cmd_shim("@\"%dp0%\\node.exe\" %*"), None);
    assert_eq!(parse_cmd_shim("@\"C:\\elsewhere\\x.js\" %*"), None);
    assert_eq!(parse_cmd_shim(""), None);
}

#[test]
fn a_relative_target_stays_below_its_folder() {
    let base = Path::new(if cfg!(windows) { r"C:\npm" } else { "/npm" });
    assert_eq!(
        below(base, r"node_modules\a\cli.js"),
        Some(base.join("node_modules").join("a").join("cli.js"))
    );
    assert_eq!(
        below(base, "node_modules/a/cli.js"),
        Some(base.join("node_modules/a/cli.js"))
    );
    for bad in [
        r"..\x.js",
        r"node_modules\..\..\x.js",
        r"C:\x.js",
        "",
        ".",
        r".\..\x.js",
        r"a\.\..\..\b",
        "./C:x.js",
    ] {
        assert_eq!(below(base, bad), None, "{bad}");
    }
}

#[test]
fn a_dot_part_is_skipped_not_rejected() {
    let base = Path::new(if cfg!(windows) { r"C:\npm\a" } else { "/npm/a" });
    let want = Some(base.join("bin").join("cli.js"));
    assert_eq!(below(base, "./bin/cli.js"), want);
    assert_eq!(below(base, r".\bin\cli.js"), want);
    assert_eq!(below(base, r"bin\.\cli.js"), want);
    assert_eq!(below(base, "bin/./cli.js"), want);
}

#[test]
fn the_bin_entry_is_read_as_a_string_or_by_command() {
    let one = serde_json::json!({"bin": "bin/codex.js"});
    assert_eq!(package_bin(&one, "codex").as_deref(), Some("bin/codex.js"));
    let many = serde_json::json!({"bin": {"gemini": "dist/index.js", "other": "x.js"}});
    assert_eq!(
        package_bin(&many, "gemini").as_deref(),
        Some("dist/index.js")
    );
    assert_eq!(package_bin(&many, "claude"), None);
    assert_eq!(package_bin(&serde_json::json!({}), "claude"), None);
}

#[test]
fn versions_are_only_shown_when_they_look_like_one() {
    assert_eq!(clean_version("1.2.3").as_deref(), Some("1.2.3"));
    assert_eq!(
        clean_version("v0.9.0-beta.1").as_deref(),
        Some("0.9.0-beta.1")
    );
    assert_eq!(clean_version("latest"), None);
    assert_eq!(clean_version("1.0\u{202E}"), None);
    assert_eq!(clean_version(&"1".repeat(41)), None);
}

/// Windows: a native Claude Code (also on `PATH`: once), Codex's installer with its manifest,
/// Codex from npm with its own program (offered instead of node), Gemini CLI from npm as node
/// plus the script the shim names, and an empty file and a shim without a target ignored.
#[cfg(windows)]
#[test]
fn windows_installs_are_found_from_files_only() {
    let t = Tree::new("win");
    let claude = t.file(r"home\.local\bin\claude.exe", "MZ");
    let codex_native = t.file(r"local\Programs\OpenAI\Codex\bin\codex.exe", "MZ");
    t.file(
        r"local\Programs\OpenAI\Codex\codex-package.json",
        r#"{"layoutVersion":1,"version":"0.153.4","entrypoint":"bin/codex.exe"}"#,
    );
    let node = t.file(r"pf\nodejs\node.exe", "MZ");
    // Gemini CLI in the default prefix: the shim names the script.
    t.file(
        r"appdata\npm\gemini.cmd",
        &shim(r"node_modules\@google\gemini-cli\dist\index.js"),
    );
    t.file(
        r"appdata\npm\node_modules\@google\gemini-cli\package.json",
        r#"{"name":"@google/gemini-cli","version":"0.9.0","bin":{"gemini":"dist/index.js"}}"#,
    );
    let gemini_js = t.file(
        r"appdata\npm\node_modules\@google\gemini-cli\dist\index.js",
        "import x",
    );
    // Codex in another prefix on `PATH`, with its program in the platform package.
    t.file(
        r"npm2\codex.cmd",
        &shim(r"node_modules\@openai\codex\bin\codex.js"),
    );
    t.file(
        r"npm2\node_modules\@openai\codex\package.json",
        r#"{"name":"@openai/codex","version":"0.50.0","bin":{"codex":"bin/codex.js"}}"#,
    );
    t.file(
        r"npm2\node_modules\@openai\codex\bin\codex.js",
        "#!/usr/bin/env node",
    );
    let codex_vendor = t.file(
        r"npm2\node_modules\@openai\codex-win32-x64\vendor\x86_64-pc-windows-msvc\codex\codex.exe",
        "MZ",
    );
    // Ignored: an empty `claude.exe` (an app alias) and a shim whose script is missing.
    t.file(r"alias\claude.exe", "");
    t.file(r"broken\claude.cmd", NPM_SHIM);
    t.dir(r"broken\node_modules");

    let places = Places {
        home: Some(t.0.join("home")),
        appdata: Some(t.0.join("appdata")),
        local_appdata: Some(t.0.join("local")),
        program_files: vec![t.0.join("pf")],
        path: vec![
            t.0.join(r"home\.local\bin"),
            t.0.join("alias"),
            t.0.join("broken"),
            t.0.join("npm2"),
        ],
    };
    let found = windows_scan(&places);
    let s = |p: &Path| p.to_str().unwrap().to_owned();
    assert_eq!(
        found,
        vec![
            DetectedCli {
                kind: CliKind::ClaudeCode,
                version: None,
                executable: s(&claude),
                entry: None,
            },
            DetectedCli {
                kind: CliKind::Codex,
                version: Some("0.153.4".into()),
                executable: s(&codex_native),
                entry: None,
            },
            DetectedCli {
                kind: CliKind::Codex,
                version: Some("0.50.0".into()),
                executable: s(&codex_vendor),
                entry: None,
            },
            DetectedCli {
                kind: CliKind::Gemini,
                version: Some("0.9.0".into()),
                executable: s(&node),
                entry: Some(s(&gemini_js)),
            },
        ]
    );
    // Never a shim.
    assert!(found.iter().all(|d| d.executable.ends_with(".exe")));
}

/// Without a shim the package's `bin` entry is used; `node.exe` beside the prefix comes first.
#[cfg(windows)]
#[test]
fn without_a_shim_the_package_bin_is_used() {
    let t = Tree::new("bin");
    let node = t.file(r"appdata\npm\node.exe", "MZ");
    t.file(r"pf\nodejs\node.exe", "MZ");
    t.file(
        r"appdata\npm\node_modules\@anthropic-ai\claude-code\package.json",
        r#"{"name":"@anthropic-ai/claude-code","version":"1.0.100","bin":{"claude":"cli.js"}}"#,
    );
    let cli = t.file(
        r"appdata\npm\node_modules\@anthropic-ai\claude-code\cli.js",
        "x",
    );
    let places = Places {
        appdata: Some(t.0.join("appdata")),
        program_files: vec![t.0.join("pf")],
        ..Places::default()
    };
    let found = windows_scan(&places);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].kind, CliKind::ClaudeCode);
    assert_eq!(found[0].executable, node.to_str().unwrap());
    assert_eq!(found[0].entry.as_deref(), cli.to_str());
    assert_eq!(found[0].version.as_deref(), Some("1.0.100"));
}

/// Linux and macOS (the rules only; run on every OS): a `node` script on `PATH` is node plus
/// the script, a native program is itself, and a shell wrapper is not offered.
#[test]
fn unix_commands_are_followed_to_a_script_or_a_program() {
    let t = Tree::new("unix");
    let bin = t.dir("lib/node_modules/@google/gemini-cli/bin");
    t.file(
        "lib/node_modules/@google/gemini-cli/package.json",
        r#"{"name":"@google/gemini-cli","version":"0.8.1"}"#,
    );
    t.file(
        "lib/node_modules/@google/gemini-cli/bin/gemini",
        "#!/usr/bin/env node\nimport x\n",
    );
    t.file("lib/node_modules/@google/gemini-cli/bin/node", "\x7fELF");
    let other = t.dir("other");
    t.file("other/codex", "\x7fELF native");
    let codex = other.join("codex");
    t.file("other/claude", "#!/bin/sh\nexec something\n");
    let places = Places {
        path: vec![bin.clone(), other],
        ..Places::default()
    };
    let found = unix_scan(&places);
    assert_eq!(found.len(), 2, "{found:?}");
    assert_eq!(found[0].kind, CliKind::Codex);
    assert_eq!(found[0].executable, codex.to_str().unwrap());
    assert_eq!(found[0].entry, None);
    assert_eq!(found[1].kind, CliKind::Gemini);
    assert_eq!(found[1].executable, bin.join("node").to_str().unwrap());
    assert!(found[1].entry.as_deref().unwrap().ends_with("gemini"));
    assert_eq!(found[1].version.as_deref(), Some("0.8.1"));
}
