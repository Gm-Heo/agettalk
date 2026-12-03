//! `input.submit` routing: `@c` detection, plain-query parsing and critical-command
//! classification (design §3.5, §3.6, request §3).
//!
//! **`@c` rule.** Text is direct only when its first three bytes are exactly `@`, `c` and then
//! U+0020 (space) or U+000A (line feed). Everything else is plain: leading whitespace or a BOM,
//! `@C`, `@cat`, `@c` at the end with nothing after it, `@c\t`, `@c\r\n`, full-width `＠ｃ`, other
//! look-alikes, `@c` in the middle of the text, inside quotes or inside a code block. The
//! command is `text[3..]`, byte for byte: it is executed exactly as written and never trimmed
//! or rewritten. The client's `mode` is only a claim; if it disagrees with this rule the input
//! is refused (`proto.invalid`) and nothing runs.
//!
//! Plain input only ever becomes a typed [`crate::query`] action or `query.unsupported`. There
//! is no path from plain input to the shell or SQL classifiers or to execution of raw text.

use std::time::Instant;

use crate::challenge::sha256;
use crate::classify_sh::classify_shell_in;
use crate::classify_sql::classify_sql_for;
use crate::command::{CommandBook, ExecPolicy};
use crate::error::RoomError;
use crate::query::{self, DbQuery, QueryParse, SshQuery, Unsupported};
use crate::room::{RoomKind, RoomPolicy};
use crate::wire::InputMode;

/// Bumped whenever an allowlist or rule changes. A classification recorded under a different
/// version is treated as `NeedsApproval`: [`CommandBook::auto_authorize`] records it, and
/// [`start_direct`] classifies the text again with the current rules before anything runs.
/// Version 2: one SQL rule set per dialect (MySQL, MariaDB, PostgreSQL, Oracle). Version 3:
/// quoted identifiers checked, `WITH`/`CONNECT BY`/`MODEL`/Oracle sequences, PostgreSQL typed
/// literals and sensitive catalogs need approval; shell `/dev`/`/proc`/`/sys` operands, stdin
/// readers, recursion, `du` and size caps; the shell allowlist needs a POSIX-verified session.
/// The dialect itself is not folded into this number: it comes from the room's profile
/// ([`RoomPolicy::dialect`]) at classification time, and a dialect change alters the profile
/// digest (except to/from MySQL, which is the pre-dialect value), so challenges issued under
/// the old dialect become stale.
pub const CLASSIFIER_VERSION: u32 = 3;

/// Classifier result. `AutoReadOnly` only when every check passed positively.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Classification {
    AutoReadOnly,
    /// `reason` is a static code for audit/UI (never echoes the command text).
    NeedsApproval {
        reason: &'static str,
    },
}

impl Classification {
    pub fn is_needs_approval(self) -> bool {
        matches!(self, Classification::NeedsApproval { .. })
    }

    pub fn exec_policy(self) -> ExecPolicy {
        match self {
            Classification::AutoReadOnly => ExecPolicy::AutoReadOnly,
            Classification::NeedsApproval { .. } => ExecPolicy::ApprovalRequired,
        }
    }

    /// Re-check a classification recorded earlier: a version mismatch fails closed.
    pub fn for_version(self, recorded_version: u32) -> Classification {
        if recorded_version == CLASSIFIER_VERSION {
            self
        } else {
            Classification::NeedsApproval {
                reason: "classifier.version",
            }
        }
    }
}

/// The text after a valid `@c` prefix, or `None` when the text is not direct.
pub fn direct_command(text: &str) -> Option<&str> {
    match text.as_bytes() {
        [b'@', b'c', b' ' | b'\n', ..] => Some(&text[3..]),
        _ => None,
    }
}

/// [`classify_direct_in`] with no known cwd (relative shell paths need approval).
pub fn classify_direct(kind: RoomKind, policy: RoomPolicy, command: &str) -> Classification {
    classify_direct_in(kind, policy, None, command)
}

/// Classify a direct command for a room. Strict rooms, SSH sessions whose shell did not pass
/// the POSIX probe ([`RoomPolicy::posix_verified`]), non-read-only DB profiles, DB rooms
/// without a dialect, AI rooms, and a panicking classifier all give `NeedsApproval`. DB rooms
/// use the allowlist of the profile's dialect. SSH rooms resolve relative paths against `cwd`,
/// the session's verified managed cwd (`None`: unknown). The mobile's own risk hint is
/// ignored (it is not an input here).
pub fn classify_direct_in(
    kind: RoomKind,
    policy: RoomPolicy,
    cwd: Option<&str>,
    command: &str,
) -> Classification {
    if policy.strict {
        return Classification::NeedsApproval {
            reason: "room.strict",
        };
    }
    let run = || match kind {
        RoomKind::Ssh if policy.posix_verified => classify_shell_in(command, cwd),
        RoomKind::Ssh => Classification::NeedsApproval {
            reason: "shell.posix_unverified",
        },
        RoomKind::Db if policy.read_only => match policy.dialect {
            Some(dialect) => classify_sql_for(dialect, command),
            None => Classification::NeedsApproval {
                reason: "db.dialect",
            },
        },
        RoomKind::Db => Classification::NeedsApproval {
            reason: "db.not_read_only",
        },
        RoomKind::Ai => Classification::NeedsApproval {
            reason: "room.kind",
        },
    };
    std::panic::catch_unwind(run).unwrap_or(Classification::NeedsApproval {
        reason: "classifier.panic",
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlainAction {
    Ssh(SshQuery),
    Db(DbQuery),
}

/// Result of routing one `input.submit`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Routed<'a> {
    /// Execute `command` unmodified, after `class` is applied with [`authorize`].
    Direct {
        command: &'a str,
        class: Classification,
    },
    /// A typed plain-query action (SFTP / fixed metadata query).
    Query(PlainAction),
    /// `query.unsupported`: show the message and suggestions; nothing runs.
    Unsupported(Unsupported),
}

/// [`route_in`] with no known cwd.
pub fn route(
    kind: RoomKind,
    policy: RoomPolicy,
    claimed: InputMode,
    text: &str,
) -> Result<Routed<'_>, RoomError> {
    route_in(kind, policy, None, claimed, text)
}

/// Route one `input.submit` text. The caller has already checked the room ACL
/// (`query` for plain, `exec` for direct) and the session state. `cwd` is the SSH session's
/// verified managed cwd, used to classify direct shell commands.
pub fn route_in<'a>(
    kind: RoomKind,
    policy: RoomPolicy,
    cwd: Option<&str>,
    claimed: InputMode,
    text: &'a str,
) -> Result<Routed<'a>, RoomError> {
    if kind == RoomKind::Ai {
        return Err(RoomError::NotImplemented);
    }
    let direct = direct_command(text);
    match (claimed, direct) {
        (InputMode::Direct, Some(command)) => {
            if command.trim().is_empty() {
                return Err(RoomError::Invalid);
            }
            Ok(Routed::Direct {
                command,
                class: classify_direct_in(kind, policy, cwd, command),
            })
        }
        (InputMode::Query, None) => Ok(match kind {
            RoomKind::Ssh => match query::parse_ssh(text) {
                QueryParse::Parsed(q) => Routed::Query(PlainAction::Ssh(q)),
                QueryParse::Unsupported(u) => Routed::Unsupported(u),
            },
            RoomKind::Db => match query::parse_db(text) {
                QueryParse::Parsed(q) => Routed::Query(PlainAction::Db(q)),
                QueryParse::Unsupported(u) => Routed::Unsupported(u),
            },
            RoomKind::Ai => return Err(RoomError::NotImplemented),
        }),
        // The client's mode disagrees with the server's reading of the text.
        (InputMode::Direct, None) | (InputMode::Query, Some(_)) => Err(RoomError::Invalid),
    }
}

/// Apply a classification to a `prepared` command in [`CommandBook`].
///
/// - `AutoReadOnly` → `auto_authorize` (must start within 30 s).
/// - `NeedsApproval` → `issue_challenge()` gives `(challengeId, deadline)`, then `require_auth`.
///   If issuing fails the command is rejected and the error is returned (nothing runs).
pub fn authorize(
    book: &mut CommandBook,
    request_id: &str,
    class: Classification,
    issue_challenge: impl FnOnce() -> Result<(String, Instant), RoomError>,
) -> Result<ExecPolicy, RoomError> {
    match class {
        Classification::AutoReadOnly => {
            book.auto_authorize(request_id)?;
        }
        Classification::NeedsApproval { .. } => match issue_challenge() {
            Ok((challenge_id, deadline)) => {
                if let Err(e) = book.require_auth(request_id, &challenge_id, deadline) {
                    let _ = book.reject(request_id);
                    return Err(e);
                }
            }
            Err(e) => {
                let _ = book.reject(request_id);
                return Err(e);
            }
        },
    }
    Ok(class.exec_policy())
}

/// `authorized → executing` for a direct command: the only way to start one that was
/// auto-authorized. `command` is the exact text about to be sent; it is hashed and must match
/// the prepared digest, and it is classified again with the current rules, `policy` and `cwd`
/// (the same inputs as at submit, read again now). If an auto-authorized command no longer
/// classifies as `AutoReadOnly` it is rejected (`approval.stale`) and nothing runs. Commands
/// with a signed approval are not re-classified.
pub fn start_direct(
    book: &mut CommandBook,
    request_id: &str,
    kind: RoomKind,
    policy: RoomPolicy,
    cwd: Option<&str>,
    command: &str,
    audit_written: bool,
) -> Result<(), RoomError> {
    let current = classify_direct_in(kind, policy, cwd, command);
    book.start_rechecked(
        request_id,
        sha256(command.as_bytes()),
        current,
        audit_written,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::{Clock, ManualClock};
    use crate::command::{CommandState, Submitted};
    use crate::profile::DbDialect;
    use std::sync::Arc;
    use std::time::Duration;

    const RO: RoomPolicy = RoomPolicy {
        strict: false,
        read_only: true,
        dialect: Some(DbDialect::MySql),
        posix_verified: true,
    };

    /// Verified managed cwd of the SSH session in these tests.
    const CWD: &str = "/home/test";

    fn ro(dialect: Option<DbDialect>) -> RoomPolicy {
        RoomPolicy { dialect, ..RO }
    }

    /// `@c` detection table: (text, expected command after the prefix).
    const PREFIX_TABLE: &[(&str, Option<&str>)] = &[
        ("@c ls -al", Some("ls -al")),
        ("@c\nls", Some("ls")),
        ("@c  ls", Some(" ls")),
        ("@c ls ", Some("ls ")),
        ("@c SELECT 1;\n", Some("SELECT 1;\n")),
        ("@c \n", Some("\n")),
        ("@cat /etc/passwd", None),
        ("@cls", None),
        ("@c", None),
        ("@c\tls", None),
        ("@c\r\nls", None),
        ("@C ls", None),
        (" @c ls", None),
        ("\n@c ls", None),
        ("\t@c ls", None),
        ("\u{feff}@c ls", None),
        ("\u{200b}@c ls", None),
        ("＠c ls", None),
        ("@ｃ ls", None),
        ("＠ｃ ls", None),
        ("@с ls", None), // Cyrillic es
        ("@c\u{00a0}ls", None),
        ("@c\u{3000}ls", None),
        ("ls @c rm", None),
        ("please @c ls", None),
        ("\"@c ls\"", None),
        ("'@c ls'", None),
        ("`@c ls`", None),
        ("```\n@c ls\n```", None),
        ("    @c ls", None),
        ("> @c ls", None),
        ("@@c ls", None),
        ("c ls", None),
        ("", None),
    ];

    #[test]
    fn prefix_table() {
        for (text, want) in PREFIX_TABLE {
            assert_eq!(direct_command(text), *want, "{text:?}");
        }
    }

    #[test]
    fn at_cat_is_not_the_prefix() {
        assert_eq!(direct_command("@cat x"), None);
        assert_eq!(
            route(RoomKind::Ssh, RO, InputMode::Direct, "@cat x"),
            Err(RoomError::Invalid)
        );
    }

    #[test]
    fn direct_text_is_kept_byte_for_byte() {
        let text = "@c  ls   -al\n";
        match route(RoomKind::Ssh, RO, InputMode::Direct, text).unwrap() {
            Routed::Direct { command, class } => {
                assert_eq!(command, " ls   -al\n");
                assert!(std::ptr::eq(command.as_ptr(), text[3..].as_ptr()));
                assert!(class.is_needs_approval());
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn mode_mismatch_is_invalid() {
        for kind in [RoomKind::Ssh, RoomKind::Db] {
            assert_eq!(
                route(kind, RO, InputMode::Direct, "ls -al"),
                Err(RoomError::Invalid)
            );
            assert_eq!(
                route(kind, RO, InputMode::Query, "@c ls -al"),
                Err(RoomError::Invalid)
            );
            assert_eq!(
                route(kind, RO, InputMode::Direct, "@c   "),
                Err(RoomError::Invalid)
            );
        }
        assert_eq!(
            route(RoomKind::Ai, RO, InputMode::Direct, "@c ls"),
            Err(RoomError::NotImplemented)
        );
    }

    #[test]
    fn direct_classification_by_room_and_policy() {
        let cases: &[(RoomKind, RoomPolicy, &str, bool)] = &[
            (RoomKind::Ssh, RO, "@c ls -al", true),
            (RoomKind::Ssh, RO, "@c cat app.log", true),
            (RoomKind::Ssh, RO, "@c cat /proc/self/environ", false),
            (RoomKind::Ssh, RO, "@c cat ../../proc/self/environ", false),
            (RoomKind::Ssh, RO, "@c cat", false),
            // The shell allowlist needs a session whose shell passed the POSIX probe.
            (RoomKind::Ssh, RoomPolicy::default(), "@c ls -al", false),
            (
                RoomKind::Ssh,
                ro(None).with_posix_verified(false),
                "@c pwd",
                false,
            ),
            (RoomKind::Ssh, RO, "@c ls;rm -rf /", false),
            (RoomKind::Ssh, RO, "@c\nrm -rf /", false),
            (
                RoomKind::Ssh,
                RoomPolicy {
                    strict: true,
                    read_only: true,
                    dialect: Some(DbDialect::MySql),
                    posix_verified: true,
                },
                "@c ls",
                false,
            ),
            (RoomKind::Db, RO, "@c SELECT id FROM orders LIMIT 20;", true),
            (RoomKind::Db, RoomPolicy::default(), "@c SELECT 1", false),
            (
                RoomKind::Db,
                RoomPolicy {
                    strict: true,
                    read_only: true,
                    dialect: Some(DbDialect::MySql),
                    posix_verified: false,
                },
                "@c SELECT 1",
                false,
            ),
            (
                RoomKind::Db,
                RO,
                "@c SELECT * FROM t INTO OUTFILE '/tmp/x'",
                false,
            ),
            (RoomKind::Db, RO, "@c ls -al", false),
            (RoomKind::Ssh, RO, "@c SELECT 1", false),
            // A read-only DB room without a dialect never auto-allows.
            (RoomKind::Db, ro(None), "@c SELECT 1", false),
            // The profile's dialect selects the allowlist.
            (
                RoomKind::Db,
                ro(Some(DbDialect::MariaDb)),
                "@c SELECT 1",
                true,
            ),
            (
                RoomKind::Db,
                ro(Some(DbDialect::MariaDb)),
                "@c SELECT NEXT VALUE FOR s",
                false,
            ),
            (
                RoomKind::Db,
                ro(Some(DbDialect::Postgres)),
                "@c TABLE orders",
                true,
            ),
            (RoomKind::Db, RO, "@c TABLE orders", false),
            (
                RoomKind::Db,
                ro(Some(DbDialect::Postgres)),
                "@c SELECT \"id\" FROM \"Orders\"",
                true,
            ),
            (RoomKind::Db, RO, "@c SELECT \"id\" FROM \"Orders\"", false),
            (
                RoomKind::Db,
                ro(Some(DbDialect::Postgres)),
                "@c SELECT a$b$; DROP TABLE t; $b$",
                false,
            ),
            (
                RoomKind::Db,
                ro(Some(DbDialect::Oracle)),
                "@c SELECT 1 FROM dual",
                true,
            ),
            (
                RoomKind::Db,
                ro(Some(DbDialect::Oracle)),
                "@c SELECT 1",
                false,
            ),
            (
                RoomKind::Db,
                ro(Some(DbDialect::Oracle)),
                "@c BEGIN NULL; END;",
                false,
            ),
            (
                RoomKind::Db,
                RoomPolicy {
                    strict: false,
                    read_only: false,
                    dialect: Some(DbDialect::Postgres),
                    posix_verified: false,
                },
                "@c SELECT 1",
                false,
            ),
        ];
        for (kind, policy, text, auto) in cases {
            match route_in(*kind, *policy, Some(CWD), InputMode::Direct, text).unwrap() {
                Routed::Direct { class, .. } => {
                    assert_eq!(
                        !class.is_needs_approval(),
                        *auto,
                        "{kind:?} {policy:?} {text:?}"
                    )
                }
                other => panic!("{text:?}: {other:?}"),
            }
        }
    }

    /// Plain inputs that look like shell or SQL must never reach a classifier or execution.
    #[test]
    fn plain_input_never_falls_back_to_shell_or_sql() {
        let inputs = [
            "ls -al",
            "rm -rf /",
            "cat /etc/passwd",
            "sudo reboot",
            "SELECT * FROM orders",
            "DROP TABLE orders",
            "ls; rm -rf /",
            "$(rm -rf /)",
            "@cat /etc/passwd",
            " @c ls",
            "＠ｃ ls",
            "```\n@c rm -rf /\n```",
            "보여줘",
            "orders 삭제해줘",
            "TABLE orders",
            "SHOW search_path",
            "SELECT 1 FROM dual",
            "BEGIN NULL; END;",
            "$$x$$",
        ];
        for kind in [RoomKind::Ssh, RoomKind::Db] {
            for dialect in DbDialect::ALL.map(Some).into_iter().chain([None]) {
                for text in inputs {
                    match route(kind, ro(dialect), InputMode::Query, text).unwrap() {
                        Routed::Unsupported(u) => {
                            assert_eq!(u.message, query::UNSUPPORTED_MESSAGE);
                            assert!(!u.suggestions.is_empty());
                        }
                        other => panic!("{kind:?} {dialect:?} {text:?} -> {other:?}"),
                    }
                }
            }
        }
    }

    #[test]
    fn plain_supported_queries_route_to_typed_actions() {
        assert_eq!(
            route(
                RoomKind::Ssh,
                RO,
                InputMode::Query,
                "/home/test 파일목록 보여줘"
            )
            .unwrap(),
            Routed::Query(PlainAction::Ssh(SshQuery::ListDir {
                path: "/home/test".into()
            }))
        );
        assert_eq!(
            route(RoomKind::Db, RO, InputMode::Query, "orders 구조 보여줘").unwrap(),
            Routed::Query(PlainAction::Db(DbQuery::DescribeTable {
                table: "orders".into()
            }))
        );
        // SSH phrases are not DB phrases and vice versa.
        assert!(matches!(
            route(RoomKind::Db, RO, InputMode::Query, "로그 중지").unwrap(),
            Routed::Unsupported(_)
        ));
        assert!(matches!(
            route(RoomKind::Ssh, RO, InputMode::Query, "테이블 목록 보여줘").unwrap(),
            Routed::Unsupported(_)
        ));
    }

    #[test]
    fn version_mismatch_and_strict_fail_closed() {
        let a = Classification::AutoReadOnly;
        assert_eq!(a.for_version(CLASSIFIER_VERSION), a);
        assert!(a.for_version(CLASSIFIER_VERSION + 1).is_needs_approval());
        let strict = RoomPolicy {
            strict: true,
            read_only: true,
            dialect: Some(DbDialect::MySql),
            posix_verified: true,
        };
        assert!(classify_direct(RoomKind::Ssh, strict, "ls").is_needs_approval());
    }

    fn prepared() -> (Arc<ManualClock>, CommandBook, String) {
        let clock = Arc::new(ManualClock::new(0));
        let mut book = CommandBook::new(clock.clone());
        let Submitted::New { request_id } = book.prepare("dev-1", "c-1", [0; 32]).unwrap() else {
            panic!("dup")
        };
        (clock, book, request_id)
    }

    #[test]
    fn authorize_maps_onto_command_book() {
        let (_c, mut book, rid) = prepared();
        let p = authorize(&mut book, &rid, Classification::AutoReadOnly, || {
            panic!("no challenge for auto")
        })
        .unwrap();
        assert_eq!(p, ExecPolicy::AutoReadOnly);
        assert_eq!(book.state(&rid), Some(CommandState::Authorized));

        let (clock, mut book, rid) = prepared();
        let class = classify_direct(RoomKind::Ssh, RO, "rm -rf /");
        let deadline = clock.now() + Duration::from_secs(30);
        let p = authorize(&mut book, &rid, class, || Ok(("ch-1".into(), deadline))).unwrap();
        assert_eq!(p, ExecPolicy::ApprovalRequired);
        assert_eq!(book.state(&rid), Some(CommandState::AwaitingAuth));
        // Not startable without a signed approval.
        assert!(book.start(&rid, [0; 32], true).is_err());

        let (_c, mut book, rid) = prepared();
        let class = Classification::NeedsApproval { reason: "x" };
        let r = authorize(&mut book, &rid, class, || Err(RoomError::RateLimited));
        assert_eq!(r, Err(RoomError::RateLimited));
        assert_eq!(book.state(&rid), Some(CommandState::Rejected));
    }

    /// Submit `@c <command>` in an SSH room with cwd [`CWD`] and authorize it; returns the
    /// book and request id (auto-authorized when the classifier says so).
    fn submitted(command: &str) -> (CommandBook, String) {
        let clock = Arc::new(ManualClock::new(0));
        let mut book = CommandBook::new(clock);
        let Submitted::New { request_id } = book
            .prepare("dev-1", "c-1", sha256(command.as_bytes()))
            .unwrap()
        else {
            panic!("dup")
        };
        let text = format!("@c {command}");
        let Routed::Direct { class, .. } =
            route_in(RoomKind::Ssh, RO, Some(CWD), InputMode::Direct, &text).unwrap()
        else {
            panic!("not direct")
        };
        assert_eq!(class, Classification::AutoReadOnly, "{command}");
        authorize(&mut book, &request_id, class, || panic!("no challenge")).unwrap();
        (book, request_id)
    }

    /// An auto-authorized command is classified again at execution with the current rules and
    /// inputs; if it is no longer `AutoReadOnly` it is rejected and nothing runs.
    #[test]
    fn start_direct_reclassifies_with_current_rules() {
        let (mut book, rid) = submitted("cat app.log");
        assert_eq!(
            start_direct(
                &mut book,
                &rid,
                RoomKind::Ssh,
                RO,
                Some(CWD),
                "cat app.log",
                true
            ),
            Ok(())
        );
        assert_eq!(book.state(&rid), Some(CommandState::Executing));

        // The cwd moved into /proc between submit and start.
        let (mut book, rid) = submitted("cat self/environ");
        let r = start_direct(
            &mut book,
            &rid,
            RoomKind::Ssh,
            RO,
            Some("/proc"),
            "cat self/environ",
            true,
        );
        assert_eq!(r, Err(RoomError::ApprovalStale));
        assert_eq!(book.state(&rid), Some(CommandState::Rejected));

        // The room became strict, or the shell lost its POSIX verification.
        for policy in [
            RoomPolicy { strict: true, ..RO },
            RO.with_posix_verified(false),
        ] {
            let (mut book, rid) = submitted("ls");
            let r = start_direct(
                &mut book,
                &rid,
                RoomKind::Ssh,
                policy,
                Some(CWD),
                "ls",
                true,
            );
            assert_eq!(r, Err(RoomError::ApprovalStale), "{policy:?}");
            assert_eq!(book.state(&rid), Some(CommandState::Rejected));
        }

        // A different text than the one prepared never runs.
        let (mut book, rid) = submitted("ls");
        let r = start_direct(&mut book, &rid, RoomKind::Ssh, RO, Some(CWD), "pwd", true);
        assert_eq!(r, Err(RoomError::TextMismatch));

        // The plain start cannot skip the re-classification.
        let (mut book, rid) = submitted("ls");
        assert_eq!(
            book.start(&rid, sha256(b"ls"), true),
            Err(RoomError::IllegalTransition)
        );
    }
}
