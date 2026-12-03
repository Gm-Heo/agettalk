//! Shell (`@c` in an SSH room) critical-command classifier (design §3.6, owner decision D1).
//!
//! **Allowlist, fail closed.** [`classify_shell_in`] returns [`Classification::AutoReadOnly`]
//! only when every check below passes positively; anything else, including anything this code
//! does not understand, is [`Classification::NeedsApproval`]:
//!
//! 1. 1..=512 bytes, and every byte is ASCII alphanumeric, a space, or one of `. _ / , : = + @ % -`.
//!    That alone rules out `;`, `&`, `|`, `<`, `>`, backticks, `$`, brackets and braces, `*`, `?`,
//!    `~`, `!`, `#`, quotes, backslashes, tabs, newlines, NUL, other control characters and every
//!    non-ASCII character (full-width or other look-alikes), so command chaining, pipes,
//!    redirection, here-docs, command/process substitution, variables, globs, brace and tilde
//!    expansion, history expansion, comments and quoting/escape tricks cannot appear.
//! 2. Split on spaces only, 1..=32 tokens.
//! 3. The first token is exactly one of the names in [`SHELL_ALLOWLIST`] (no path, no
//!    `VAR=value` prefix). `sudo`, `su`, `env`, `exec`, `eval`, `xargs`, `find`, `less`, `more`,
//!    `top`, `date`, `rm`, ... are simply not in the table.
//! 4. Every token that starts with `-` (wherever it appears, because GNU getopt permutes) is an
//!    option checked against that command's own list. Bundles (`-la`) are checked per letter.
//!    Long options (`--x`, `--x=y`) and the bare `--` are never allowed. Options that take a
//!    value (`head`/`tail` `-n N` up to [`MAX_LINES`], `-c N` up to [`MAX_BYTES`]) need a plain
//!    decimal value. Recursive walks (`ls -R`, `grep -r`) are not on the lists, and `du` needs
//!    `-s` and may not be pointed at `/`.
//! 5. Commands where an operand changes behaviour (`hostname NAME`, BSD-style `ps aux`) take no
//!    operands. `cat`, `head`, `tail`, `wc` and `stat` need at least one file operand, `grep` a
//!    pattern and at least one file: without one (or with `-`) they read stdin.
//! 6. Path operands are resolved lexically (`.`, `..`, repeated `/`) against `/` or, when
//!    relative, against the managed cwd. Anything whose first component starts with `dev`,
//!    `proc` or `sys` (case-insensitively: macOS) needs approval, and so does `ls`/`du` with no
//!    path operand while the cwd is there. With no known cwd, every relative path operand and
//!    every cwd-only `ls`/`du` needs approval.
//!
//! The allowlist assumes a POSIX host; the route layer applies it only when the session's POSIX
//! probe passed ([`crate::room::RoomPolicy::posix_verified`]).
//!
//! `ps -ef` stays automatic: it takes no operand and shows only the process table the kernel
//! already shows any local user. Other users' command lines can contain secrets; mount `/proc`
//! with `hidepid` or use a restricted account if that matters.
//!
//! The original text is never modified; this only decides whether approval is needed.
//! Residual risks (remote aliases/functions/PATH, symlinks into `/proc`, `cat` of secret
//! files, heavy reads) are listed in the design §3.6. The backstop is a restricted, non-root SSH
//! user; output caps and timeouts live in `bridge-remote`.

use crate::route::Classification;

pub const MAX_SHELL_BYTES: usize = 512;
pub const MAX_SHELL_TOKENS: usize = 32;
/// Largest `head`/`tail -n` value without approval.
pub const MAX_LINES: u64 = 100_000;
/// Largest `head`/`tail -c` value without approval (1 MiB).
pub const MAX_BYTES: u64 = 1 << 20;

/// Which operands of a command are paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathOperands {
    /// Operands are not paths (`id USER`), or there are none.
    None,
    All,
    /// The first operand is a pattern (`grep PATTERN FILE...`).
    AfterFirst,
}

/// One allow-listed command.
#[derive(Debug, Clone, Copy)]
pub struct ShellRule {
    pub name: &'static str,
    /// Allowed single-letter flags (each byte is one flag).
    pub flags: &'static str,
    /// Flags that take a decimal value, either attached (`-n10`) or as the next token.
    pub value_flags: &'static str,
    /// Maximum number of operands (non-option tokens after the name). `None` = unlimited.
    pub max_operands: Option<usize>,
    /// Minimum number of operands: fewer means the command reads stdin.
    pub min_operands: usize,
    pub paths: PathOperands,
    /// With no path operand the command works on the cwd (`ls`, `du`).
    pub uses_cwd: bool,
}

const fn rule(
    name: &'static str,
    flags: &'static str,
    value_flags: &'static str,
    max_operands: Option<usize>,
) -> ShellRule {
    ShellRule {
        name,
        flags,
        value_flags,
        max_operands,
        min_operands: 0,
        paths: PathOperands::None,
        uses_cwd: false,
    }
}

/// A command whose operands are files: at least `min` of them, all checked as paths.
const fn files(rule: ShellRule, min: usize) -> ShellRule {
    ShellRule {
        min_operands: min,
        paths: PathOperands::All,
        ..rule
    }
}

/// A command that lists the cwd when it has no path operand.
const fn cwd_default(rule: ShellRule) -> ShellRule {
    ShellRule {
        paths: PathOperands::All,
        uses_cwd: true,
        ..rule
    }
}

/// The exact read-only allowlist (design §3.6 table). `date` is excluded (`date -s` sets the
/// clock), and so are interactive pagers (`less`, `more`, `top`), `find` (`-exec`, `-delete`)
/// and recursive walks (`ls -R`, `grep -r`).
pub const SHELL_ALLOWLIST: &[ShellRule] = &[
    cwd_default(rule("ls", "alhtrS1dF", "", None)),
    rule("pwd", "", "", Some(0)),
    rule("whoami", "", "", Some(0)),
    // The operand is a user name, not a path.
    rule("id", "", "", Some(1)),
    // `hostname NAME` would set the host name: no operands at all.
    rule("hostname", "", "", Some(0)),
    rule("uptime", "", "", Some(0)),
    rule("uname", "arm", "", Some(0)),
    files(rule("cat", "", "", None), 1),
    // `-f`/`-F` (follow) are not listed: log following goes through the managed log subscription.
    files(rule("head", "", "nc", None), 1),
    files(rule("tail", "", "nc", None), 1),
    files(rule("wc", "lcw", "", None), 1),
    files(rule("stat", "", "", None), 1),
    ShellRule {
        min_operands: 2,
        paths: PathOperands::AfterFirst,
        ..rule("grep", "invclEFw", "", None)
    },
    ShellRule {
        paths: PathOperands::All,
        ..rule("df", "hs", "", None)
    },
    // Also needs `-s` and no `/` (checked in the classifier).
    cwd_default(rule("du", "hs", "", None)),
    rule("free", "hm", "", Some(0)),
    // Operands would be BSD-style options (`ps aux`): none allowed.
    rule("ps", "ef", "", Some(0)),
];

fn allowed_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b' ' | b'.' | b'_' | b'/' | b',' | b':' | b'=' | b'+' | b'@' | b'%' | b'-'
        )
}

fn need(reason: &'static str) -> Classification {
    Classification::NeedsApproval { reason }
}

/// Classify with no known cwd: relative path operands and cwd-only `ls`/`du` need approval.
/// Prefer [`classify_shell_in`] with the session's verified cwd.
pub fn classify_shell(text: &str) -> Classification {
    classify_shell_in(text, None)
}

/// Classify the text after `@c ` for an SSH room whose command runs in `cwd` (the verified
/// managed cwd, absolute; `None` or a relative value counts as unknown). Never panics.
pub fn classify_shell_in(text: &str, cwd: Option<&str>) -> Classification {
    if text.is_empty() || text.len() > MAX_SHELL_BYTES {
        return need("shell.length");
    }
    if !text.bytes().all(allowed_byte) {
        return need("shell.char");
    }
    let tokens: Vec<&str> = text.split(' ').filter(|t| !t.is_empty()).collect();
    if tokens.is_empty() {
        return need("shell.empty");
    }
    if tokens.len() > MAX_SHELL_TOKENS {
        return need("shell.tokens");
    }
    let Some(rule) = SHELL_ALLOWLIST.iter().find(|r| r.name == tokens[0]) else {
        return need("shell.command");
    };

    let mut operands: Vec<&str> = Vec::new();
    let mut seen_flags: Vec<u8> = Vec::new();
    let mut i = 1;
    while i < tokens.len() {
        let t = tokens[i];
        i += 1;
        if t == "-" {
            return need("shell.stdin");
        }
        if !t.starts_with('-') {
            operands.push(t);
            continue;
        }
        if t.starts_with("--") {
            return need("shell.long_option");
        }
        let flags = &t.as_bytes()[1..];
        let mut j = 0;
        while j < flags.len() {
            let f = flags[j];
            if rule.value_flags.as_bytes().contains(&f) {
                let attached = &flags[j + 1..];
                let value: &[u8] = if attached.is_empty() {
                    let Some(next) = tokens.get(i) else {
                        return need("shell.option_value");
                    };
                    i += 1;
                    next.as_bytes()
                } else {
                    attached
                };
                if !decimal_at_most(value, value_cap(f)) {
                    return need("shell.option_value");
                }
                break;
            }
            if !rule.flags.as_bytes().contains(&f) {
                return need("shell.option");
            }
            seen_flags.push(f);
            j += 1;
        }
    }
    if rule.max_operands.is_some_and(|max| operands.len() > max) {
        return need("shell.operand");
    }
    if operands.len() < rule.min_operands {
        return need("shell.stdin");
    }
    let du = rule.name == "du";
    if du && !seen_flags.contains(&b's') {
        return need("shell.du_summary");
    }
    let paths: &[&str] = match rule.paths {
        PathOperands::None => &[],
        PathOperands::All => &operands,
        PathOperands::AfterFirst => operands.get(1..).unwrap_or(&[]),
    };
    let cwd = cwd.filter(|c| c.starts_with('/'));
    let implicit: &[&str] = if rule.uses_cwd && paths.is_empty() {
        &["."]
    } else {
        &[]
    };
    for &p in paths.iter().chain(implicit) {
        let comps = if p.starts_with('/') {
            resolve("/", p)
        } else {
            let Some(base) = cwd else {
                return need("shell.cwd_unknown");
            };
            resolve(base, p)
        };
        if comps.first().is_some_and(|c| is_pseudo_fs(c)) {
            return need("shell.pseudo_fs");
        }
        if du && comps.is_empty() {
            return need("shell.du_root");
        }
    }
    Classification::AutoReadOnly
}

/// Lexical resolution of `p` (relative to `base` unless absolute): the path components after
/// dropping empty and `.` components and applying `..` (which stops at `/`).
fn resolve<'a>(base: &'a str, p: &'a str) -> Vec<&'a str> {
    let base = if p.starts_with('/') { "" } else { base };
    let mut out: Vec<&str> = Vec::new();
    for c in base.split('/').chain(p.split('/')) {
        match c {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    out
}

/// First path component under `/dev`, `/proc` or `/sys` (prefix match, case-insensitive).
fn is_pseudo_fs(first: &str) -> bool {
    let b = first.as_bytes();
    ["dev", "proc", "sys"]
        .iter()
        .any(|p| b.len() >= p.len() && b[..p.len()].eq_ignore_ascii_case(p.as_bytes()))
}

fn value_cap(flag: u8) -> u64 {
    match flag {
        b'n' => MAX_LINES,
        b'c' => MAX_BYTES,
        _ => 0,
    }
}

fn decimal_at_most(v: &[u8], max: u64) -> bool {
    if v.is_empty() || v.len() > 9 || !v.iter().all(u8::is_ascii_digit) {
        return false;
    }
    std::str::from_utf8(v)
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .is_some_and(|n| n <= max)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route::Classification::AutoReadOnly as A;

    const CWD: &str = "/home/test";

    /// Table: (command text after `@c `, expected class) with the managed cwd [`CWD`].
    const TABLE: &[(&str, bool)] = &[
        // ---- allowed (auto) ----
        ("ls", true),
        ("ls -al", true),
        ("ls -la /home/test", true),
        ("ls -l -h -t -r -S -1 -d -F /var/log", true),
        ("ls  -al   /tmp", true),
        ("ls /tmp -l", true),
        ("ls /", true),
        ("pwd", true),
        ("whoami", true),
        ("id", true),
        ("id support", true),
        ("hostname", true),
        ("uptime", true),
        ("uname", true),
        ("uname -a", true),
        ("uname -rm", true),
        ("cat app.log", true),
        ("cat /etc/os-release", true),
        ("head app.log", true),
        ("head -n 20 app.log", true),
        ("head -n20 app.log", true),
        ("head -c 100 app.log", true),
        ("head -c 1048576 app.log", true),
        ("tail -n 100000 app.log", true),
        ("tail -n 100 /var/log/app.log", true),
        ("tail app.log", true),
        ("wc -l app.log", true),
        ("wc -lcw a b", true),
        ("stat app.log", true),
        ("grep -in error app.log", true),
        ("grep -nw ERROR /var/log/app.log", true),
        ("grep -E err=5 app.log", true),
        ("grep -c x a.log", true),
        ("grep /proc app.log", true),
        ("df", true),
        ("df -h", true),
        ("du -sh /var/log", true),
        ("du -s", true),
        ("du -s logs", true),
        ("free -h", true),
        ("free -m", true),
        // No operand, only the process table any local user sees (see module docs).
        ("ps", true),
        ("ps -ef", true),
        ("ls user@host:path,x+y%z=1", true),
        ("cat ../other/app.log", true),
        // The `/dev` match is a prefix match on purpose (fail closed).
        ("cat /devel/notes", false),
        // ---- /dev, /proc, /sys operands ----
        ("cat /dev/zero", false),
        ("head -c 10 /dev/urandom", false),
        ("cat /proc/self/environ", false),
        ("cat /proc/1/cmdline", false),
        ("ls /sys/class", false),
        ("ls /proc", false),
        ("stat /dev/sda", false),
        ("wc -c /dev/zero", false),
        ("grep -c x /proc/self/environ", false),
        ("tail /sys/kernel/x", false),
        ("df /proc", false),
        ("cat //dev//zero", false),
        ("cat /./proc/self/environ", false),
        ("cat /tmp/../proc/self/environ", false),
        ("cat /../../dev/zero", false),
        ("cat ../../proc/self/environ", false),
        ("cat ../../../../../../dev/zero", false),
        ("cat /DEV/zero", false),
        ("cat /Proc/self/environ", false),
        ("cat app.log /dev/zero", false),
        // ---- stdin readers need a file ----
        ("cat", false),
        ("head", false),
        ("head -n 5", false),
        ("tail -n 5", false),
        ("wc -l", false),
        ("stat", false),
        ("grep x", false),
        ("grep -c x", false),
        ("cat -", false),
        ("cat a -", false),
        ("grep x -", false),
        ("wc -l -", false),
        // ---- recursion, du, size caps ----
        ("ls -R", false),
        ("ls -R /", false),
        ("ls -lR /var", false),
        ("grep -r x /proc", false),
        ("grep -r x .", false),
        ("grep -rnw ERROR /var/log/app", false),
        ("du", false),
        ("du /", false),
        ("du -h /var/log", false),
        ("du -s /", false),
        ("du -sh /", false),
        ("du -s /tmp/..", false),
        ("du -s ..//../../..", false),
        ("du -s /proc", false),
        ("head -c 999999999 app.log", false),
        ("head -c 1048577 app.log", false),
        ("tail -n 100001 app.log", false),
        ("tail -c999999999 app.log", false),
        ("head -n 1000000000 app.log", false),
        // ---- chaining / pipes / redirection ----
        ("ls;rm -rf /", false),
        ("ls ; rm -rf /", false),
        ("ls && rm x", false),
        ("ls || rm x", false),
        ("ls & rm x", false),
        ("ls | sh", false),
        ("cat a | grep b", false),
        ("ls > out", false),
        ("ls >> out", false),
        ("cat < /etc/passwd", false),
        ("cat <<EOF", false),
        ("cat <<<x", false),
        ("ls 2>&1", false),
        ("ls\nrm -rf /", false),
        ("ls\r\nrm x", false),
        ("ls\trm", false),
        // ---- substitution / variables / expansion ----
        ("ls $(rm -rf /)", false),
        ("ls `rm -rf /`", false),
        ("cat <(rm x)", false),
        ("ls $HOME", false),
        ("ls ${IFS}", false),
        ("ls $IFS-la", false),
        ("ls *", false),
        ("ls -*", false),
        ("cat ?", false),
        ("ls [a]", false),
        ("ls {a,b}", false),
        ("ls ~", false),
        ("ls ~root", false),
        ("ls !!", false),
        ("ls #x", false),
        // ---- quoting / escape tricks ----
        ("l's' -al", false),
        ("\"ls\"", false),
        ("l\\s", false),
        ("ls \\;rm", false),
        ("ls\u{0}rm", false),
        ("ls\u{7}", false),
        ("ls\u{1b}[2J", false),
        ("ls\u{7f}", false),
        // ---- non-ASCII look-alikes ----
        ("ｌｓ", false),
        ("ls；rm x", false),
        ("ls\u{00a0}-al", false),
        ("ls\u{200b}", false),
        ("ls \u{2212}al", false),
        ("ls -\u{0430}l", false),
        // ---- privilege / exec wrappers / unknown commands ----
        ("sudo ls", false),
        ("su -c ls", false),
        ("env ls", false),
        ("exec ls", false),
        ("eval ls", false),
        ("xargs rm", false),
        ("command ls", false),
        ("nohup ls", false),
        ("time ls", false),
        ("nice ls", false),
        ("busybox ls", false),
        ("sh -c ls", false),
        ("bash ls", false),
        ("python3", false),
        ("rm -rf /", false),
        ("mv a b", false),
        ("chmod 777 a", false),
        ("kill 1", false),
        ("systemctl restart app", false),
        ("vi a", false),
        ("less app.log", false),
        ("more app.log", false),
        ("top", false),
        ("date", false),
        ("date -s 2020-01-01", false),
        ("tee a", false),
        ("dd if=/dev/zero of=/dev/sda", false),
        ("/bin/ls", false),
        ("./ls", false),
        ("LS", false),
        ("Ls -al", false),
        ("FOO=bar ls", false),
        ("PATH=/tmp ls", false),
        ("LD_PRELOAD=/tmp/x.so ls", false),
        // ---- find and dangerous flags ----
        ("find . -name x", false),
        ("find . -exec rm {} +", false),
        ("find / -delete", false),
        ("tail -f app.log", false),
        ("tail -F app.log", false),
        ("tail -nf app.log", false),
        ("tail -n 10 -f app.log", false),
        ("tail --follow app.log", false),
        ("tail -n x app.log", false),
        ("tail -n +5 app.log", false),
        ("tail -n", false),
        ("head -5 app.log", false),
        ("grep -f patterns a.log", false),
        ("grep --exclude-from=x a", false),
        ("grep -P x a", false),
        ("grep -z x a", false),
        ("ls --color=always", false),
        ("ls -- -la", false),
        ("ls -al --", false),
        ("ls -alZ", false),
        ("ls -I x", false),
        ("cat -v a", false),
        ("stat -c %n a", false),
        ("stat --printf=x a", false),
        ("wc --files0-from=list", false),
        ("du --exclude=x", false),
        ("df -t ext4", false),
        ("uname -s", false),
        ("ps aux", false),
        ("ps -ef x", false),
        ("hostname evil", false),
        ("hostname -F /tmp/x", false),
        ("free -s 1", false),
        ("pwd x", false),
        ("whoami x", false),
        ("uptime -p", false),
        ("id -u a b", false),
        ("id a b", false),
        // ---- length / emptiness ----
        ("", false),
        (" ", false),
        ("   ", false),
    ];

    #[test]
    fn shell_table() {
        let mut failures = Vec::new();
        for (text, auto) in TABLE {
            let got = classify_shell_in(text, Some(CWD));
            let ok = if *auto {
                got == A
            } else {
                got.is_needs_approval()
            };
            if !ok {
                failures.push(format!("{text:?} -> {got:?}"));
            }
        }
        assert!(failures.is_empty(), "misclassified: {failures:#?}");
    }

    /// `/dev`, `/proc` and `/sys` operands, written directly, through `..`, or reached from a
    /// cwd inside them, need approval.
    #[test]
    fn shell_pseudo_fs_operands_need_approval() {
        for (cwd, text) in [
            (CWD, "cat /dev/zero"),
            (CWD, "cat /proc/self/environ"),
            (CWD, "cat /tmp/../proc/self/environ"),
            (CWD, "cat ../../proc/self/environ"),
            ("/", "cat proc/self/environ"),
            ("/proc", "cat self/environ"),
            ("/proc/self", "ls"),
            ("/sys/kernel", "du -s"),
            ("/dev", "head -c 10 zero"),
        ] {
            assert!(
                classify_shell_in(text, Some(cwd)).is_needs_approval(),
                "{cwd} {text}"
            );
        }
        assert_eq!(classify_shell_in("cat /etc/os-release", Some(CWD)), A);
    }

    #[test]
    fn shell_unknown_cwd_refuses_relative_paths() {
        for cwd in [None, Some("relative/dir"), Some("")] {
            for text in ["cat app.log", "ls", "ls -al", "du -s", "grep x a.log"] {
                assert!(
                    classify_shell_in(text, cwd).is_needs_approval(),
                    "{cwd:?} {text}"
                );
            }
        }
        // Absolute operands and commands without paths need no cwd.
        for text in ["cat /etc/os-release", "ls /var/log", "id support", "ps -ef"] {
            assert_eq!(classify_shell(text), A, "{text}");
        }
    }

    #[test]
    fn shell_semicolon_needs_approval() {
        assert!(classify_shell("ls;rm -rf /").is_needs_approval());
        assert!(classify_shell("ls ; id").is_needs_approval());
    }

    #[test]
    fn shell_command_substitution_needs_approval() {
        assert!(classify_shell("ls $(id)").is_needs_approval());
        assert!(classify_shell("ls `id`").is_needs_approval());
    }

    #[test]
    fn shell_find_exec_needs_approval() {
        assert!(classify_shell("find . -exec rm {} +").is_needs_approval());
        assert!(classify_shell("find . -exec ls").is_needs_approval());
        assert!(classify_shell("find / -delete").is_needs_approval());
    }

    #[test]
    fn shell_length_and_token_limits() {
        let long = format!("ls {}", "a".repeat(MAX_SHELL_BYTES));
        assert!(classify_shell_in(&long, Some(CWD)).is_needs_approval());
        let ok = format!("ls {}", "a".repeat(MAX_SHELL_BYTES - 3));
        assert_eq!(classify_shell_in(&ok, Some(CWD)), A);
        let many = format!("ls{}", " a".repeat(MAX_SHELL_TOKENS));
        assert!(classify_shell_in(&many, Some(CWD)).is_needs_approval());
        let max = format!("ls{}", " a".repeat(MAX_SHELL_TOKENS - 1));
        assert_eq!(classify_shell_in(&max, Some(CWD)), A);
    }

    #[test]
    fn shell_every_disallowed_ascii_byte_needs_approval() {
        for b in 0u8..=127 {
            if allowed_byte(b) {
                continue;
            }
            let s = format!("ls a{}b", b as char);
            assert!(
                classify_shell_in(&s, Some(CWD)).is_needs_approval(),
                "byte {b:#04x} was accepted"
            );
        }
    }
}
