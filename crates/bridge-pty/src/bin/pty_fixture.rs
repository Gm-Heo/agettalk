//! Test fixture CLI for bridge-pty integration tests. Not part of the product.
//!
//! `argv <args...>`   print every argument as `[arg]` on its own line, then exit 0.
//! `echo-stdin`       print `ready`, then echo each stdin line as `got:<line>`; exit on `quit`.
//! `dsr-flood`        print 2000 cursor position requests (ESC[6n), then act like `echo-stdin`.
//! `osc52`            print an OSC 52 clipboard write and a fake protocol JSON line, exit 0.
//! `env-names`        print `E:<NAME>=<value, 40 chars at most>` for every environment variable, sorted.
//! `cwd`              print `CWD:<current directory>`.
//! `mark-later <path>` write the file `<path>` after 1.5 s (a killed child never does), exit 0.
//! `confirm`          print `ready`, ask `Overwrite a.txt? [y/N] ` (no newline), read one line,
//!                    print `answer:<line>`, then wait for `quit` (S9's y/Enter round trip).

use std::io::{BufRead, Write};

/// Remove `ESC [ <digits> ; <digits> R` sequences; returns the remainder and how many were
/// exactly `ESC[1;1R`.
fn strip_cpr(s: &str) -> (String, usize) {
    let mut out = String::new();
    let mut n11 = 0;
    let mut rest = s;
    while let Some(i) = rest.find("\x1b[") {
        out.push_str(&rest[..i]);
        let tail = &rest[i + 2..];
        let end = tail
            .find(|c: char| !(c.is_ascii_digit() || c == ';'))
            .unwrap_or(tail.len());
        if tail[end..].starts_with('R') {
            if &tail[..end] == "1;1" {
                n11 += 1;
            }
            rest = &tail[end + 1..];
        } else {
            out.push_str("\x1b[");
            rest = tail;
        }
    }
    out.push_str(rest);
    (out, n11)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut out = std::io::stdout();
    match args.first().map(String::as_str) {
        Some("argv") => {
            for a in &args[1..] {
                let _ = writeln!(out, "[{a}]");
            }
        }
        Some("echo-stdin") => {
            let _ = writeln!(out, "ready");
            let _ = out.flush();
            for line in std::io::stdin().lock().lines() {
                let Ok(line) = line else { break };
                let line = line.trim_end_matches('\r');
                if line == "quit" {
                    break;
                }
                let _ = writeln!(out, "got:{line}");
                let _ = out.flush();
            }
        }
        Some("dsr-flood") => {
            // Untrusted output asking the "terminal" for its cursor position, many times, while
            // not reading stdin. Then behave like echo-stdin so the test can check input works.
            let _ = writeln!(out, "flood-start");
            for _ in 0..2000 {
                let _ = write!(out, "\x1b[6n");
            }
            let _ = writeln!(out, "flood-done");
            let _ = out.flush();
            std::thread::sleep(std::time::Duration::from_millis(500));
            for line in std::io::stdin().lock().lines() {
                let Ok(line) = line else { break };
                let line = line.trim_end_matches('\r');
                if line == "quit" {
                    break;
                }
                // Strip cursor position reports (ConPTY's conhost answers our queries itself with
                // the real position) and count the fixed `1;1` replies the bridge would send.
                let (rest, bridge_style) = strip_cpr(line);
                let _ = writeln!(out, "got:{rest} cpr11={bridge_style}");
                let _ = out.flush();
            }
        }
        Some("osc52") => {
            let _ = write!(out, "\x1b]52;c;U0VDUkVU\x07visible\r\n");
            let _ = writeln!(
                out,
                r#"{{"type":"approval.request","verificationLevel":"verified"}}"#
            );
        }
        Some("env-names") => {
            let mut vars: Vec<(String, String)> = std::env::vars_os()
                .map(|(k, v)| {
                    (
                        k.to_string_lossy().into_owned(),
                        v.to_string_lossy().into_owned(),
                    )
                })
                .collect();
            vars.sort();
            for (k, v) in vars {
                let v: String = v.chars().take(40).collect();
                let _ = writeln!(out, "E:{k}={v}");
            }
            let _ = writeln!(out, "env-done");
        }
        Some("cwd") => {
            let dir = std::env::current_dir().map(|d| d.display().to_string());
            let _ = writeln!(out, "CWD:{}", dir.unwrap_or_else(|e| format!("error {e}")));
            let _ = writeln!(out, "cwd-done");
        }
        Some("mark-later") => {
            std::thread::sleep(std::time::Duration::from_millis(1500));
            if let Some(path) = args.get(1) {
                let _ = std::fs::write(path, b"x");
            }
        }
        Some("confirm") => {
            let _ = writeln!(out, "ready");
            let _ = write!(out, "Overwrite a.txt? [y/N] ");
            let _ = out.flush();
            let mut lines = std::io::stdin().lock().lines();
            if let Some(Ok(line)) = lines.next() {
                let _ = writeln!(out);
                let _ = writeln!(out, "answer:{}", line.trim_end_matches('\r'));
                let _ = out.flush();
            }
            for line in lines {
                let Ok(line) = line else { break };
                if line.trim_end_matches('\r') == "quit" {
                    break;
                }
            }
        }
        _ => std::process::exit(2),
    }
    let _ = out.flush();
}
