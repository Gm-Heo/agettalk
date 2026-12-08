//! The AI talk group's pure parts (G7): route errors on the wire, same-folder order
//! (SEC-TALK-09), the activity estimate (idle, no_reply, limits never remove an agent), the
//! icon limit, the small checks.

use std::time::{Duration, Instant};

use bridge_rooms::talk::{ParticipantView, RouteError, parse_routing, resolve_routing};
use bridge_storage::ai_group::{ManualLimit, ParticipantRecord};

use super::order::{FolderOrder, Offer, Waiting};
use super::state::{Activity, IDLE_QUIET, LaneTrack, NO_REPLY, Tick, hint};
use super::*;

fn w(lane: &str, gmid: &str) -> Waiting<u32> {
    Waiting {
        lane: lane.into(),
        group_message_id: gmid.into(),
        item: 0,
    }
}

fn goes(o: Offer<u32>) -> bool {
    matches!(o, Offer::Go(_))
}

fn waits(o: Offer<u32>) -> bool {
    matches!(o, Offer::Waits)
}

fn view(id: &str, handle: &str, manual: bool) -> ParticipantView {
    ParticipantView {
        agent_id: id.into(),
        handle: handle.into(),
        enabled: true,
        manual_limited: manual,
        invited: true,
    }
}

// ------------------------------------------------------------------------------- routing

#[test]
fn route_errors_map_to_the_protocol_kinds() {
    let k = |e: RouteError| route_kind(&e).0;
    assert_eq!(
        k(RouteError::UnknownAgent {
            token: "@x".into(),
            choices: vec!["a".into()]
        }),
        "unknown"
    );
    assert_eq!(
        k(RouteError::UnknownProject {
            token: "#p".into(),
            choices: vec![]
        }),
        "project_not_allowed"
    );
    assert_eq!(
        k(RouteError::NotActive { token: "@a".into() }),
        "not_invited"
    );
    assert_eq!(k(RouteError::NoTargets), "no_targets");
    assert_eq!(k(RouteError::TooManyTargets), "too_many");
    assert_eq!(k(RouteError::TooManyTokens), "too_many");
    assert_eq!(k(RouteError::MultipleProjects), "multiple_projects");
    assert_eq!(k(RouteError::EmptyBody), "empty_body");
    let (_, token, choices) = route_kind(&RouteError::UnknownAgent {
        token: "@x".into(),
        choices: vec!["a".into(), "b".into()],
    });
    assert_eq!(token.as_deref(), Some("@x"));
    assert_eq!(choices, ["a", "b"]);
}

/// Manual limit: out of untargeted and `@all` routing, still reached by `@name`.
#[test]
fn a_manual_limit_drops_only_untargeted_routing() {
    let ps = [view("p1", "claude", true), view("p2", "codex", false)];
    let none = parse_routing("hello").unwrap();
    let r = resolve_routing(&none.tokens, &ps, &[]).unwrap();
    assert_eq!(
        r.targets
            .iter()
            .map(|t| t.agent_id.as_str())
            .collect::<Vec<_>>(),
        ["p2"]
    );
    let all = parse_routing("@all hello").unwrap();
    let r = resolve_routing(&all.tokens, &ps, &[]).unwrap();
    assert_eq!(r.targets.len(), 1);
    let named = parse_routing("@claude hello").unwrap();
    let r = resolve_routing(&named.tokens, &ps, &[]).unwrap();
    assert_eq!(r.targets[0].agent_id, "p1");
}

/// T66: a token not at the very start is text, never a route.
#[test]
fn tokens_inside_text_do_not_route() {
    let p = parse_routing("please ask @codex later").unwrap();
    assert!(p.tokens.is_empty());
}

#[test]
fn manual_limits_hold_until_their_time() {
    let mut r = ParticipantRecord {
        group_id: "g".into(),
        profile_id: "p".into(),
        invited_by: "d".into(),
        invited_at: 0,
        enabled: true,
        manual_limited: Some(ManualLimit { until: Some(100) }),
    };
    assert!(manual_limited(&r, 99));
    assert!(!manual_limited(&r, 100));
    r.manual_limited = Some(ManualLimit { until: None });
    assert!(manual_limited(&r, i64::MAX));
    r.manual_limited = None;
    assert!(!manual_limited(&r, 0));
}

#[test]
fn until_is_in_the_future_and_at_most_thirty_days() {
    let now = 1_000_000;
    assert!(until_ok(None, now));
    assert!(until_ok(Some(now + 1), now));
    assert!(!until_ok(Some(now), now));
    assert!(until_ok(Some(now + 30 * 24 * 3600), now));
    assert!(!until_ok(Some(now + 30 * 24 * 3600 + 1), now));
    assert_eq!(parse_until("1970-01-01T00:01:40Z"), Some(100));
    assert_eq!(parse_until("tomorrow"), None);
}

#[test]
fn projects_are_the_folders_directly_below_the_root() {
    let root = if cfg!(windows) { r"D:\root" } else { "/root" };
    let sep = std::path::MAIN_SEPARATOR;
    assert_eq!(project_of(root, root), None);
    assert_eq!(
        project_of(&format!("{root}{sep}app"), root).as_deref(),
        Some("app")
    );
    assert_eq!(project_of(&format!("{root}{sep}a{sep}b"), root), None);
    assert!(project_ok(None));
    assert!(project_ok(Some("app")));
    assert!(!project_ok(Some("../x")));
}

#[test]
fn excerpts_are_cut_on_a_character_and_lose_controls() {
    assert_eq!(excerpt("a\u{7}b\nc", 10), "abc");
    assert_eq!(excerpt("가나다", 7), "가나");
    assert!(excerpt(&"x".repeat(500), MAX_EXCERPT_BYTES).len() <= MAX_EXCERPT_BYTES);
}

/// B11: ANSI sequences go whole (CSI, OSC with BEL or ST, two-character escapes, C1 CSI).
#[test]
fn excerpts_lose_ansi_sequences() {
    assert_eq!(excerpt("\u{1b}[1;31mred\u{1b}[0m!", 50), "red!");
    assert_eq!(
        excerpt("a\u{1b}]8;;https://x.example\u{7}link\u{1b}]8;;\u{7}b", 50),
        "alinkb"
    );
    assert_eq!(excerpt("a\u{1b}]0;title\u{1b}\\b", 50), "ab");
    assert_eq!(excerpt("a\u{1b}cb", 50), "ab");
    assert_eq!(excerpt("a\u{9b}2Jb", 50), "ab");
    // Unfinished at the end: nothing of it is kept.
    assert_eq!(excerpt("ok\u{1b}[12", 50), "ok");
}

/// B11 / T68: bidi controls, zero-width and other format characters are removed.
#[test]
fn excerpts_lose_invisible_format_characters() {
    let all = [
        '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}',
        '\u{2068}', '\u{2069}', '\u{200B}', '\u{200C}', '\u{200D}', '\u{200E}', '\u{200F}',
        '\u{FEFF}', '\u{2028}', '\u{2029}', '\u{00AD}', '\u{2060}', '\u{061C}',
    ];
    for c in all {
        assert_eq!(
            excerpt(&format!("a{c}b"), 50),
            "ab",
            "U+{:04X}",
            u32::from(c)
        );
    }
    // "limit reached" spoofed backwards with an override: shown as plain text, no override.
    assert_eq!(
        excerpt("\u{202E}dehcaer timil\u{202C}", 50),
        "dehcaer timil"
    );
}

/// A1/A4/B6: every reason the daemon can put in a group `message.delivery{failed}` is in the
/// one list PROTOCOL §12.3 and the phone mirror; the list has nothing else and no duplicate.
#[test]
fn every_delivery_reason_is_listed() {
    use crate::rooms::ai::FailReason;
    let lane = [
        FailReason::Exited,
        FailReason::EmergencyLocked,
        FailReason::InputBlocked,
        FailReason::LeaseLost,
        FailReason::HistoryUnavailable,
        FailReason::Stale,
    ];
    // A new `FailReason` must be added above (and to the list).
    let _exhaustive = |f: FailReason| match f {
        FailReason::Exited
        | FailReason::EmergencyLocked
        | FailReason::InputBlocked
        | FailReason::LeaseLost
        | FailReason::HistoryUnavailable
        | FailReason::Stale => (),
    };
    let emitted: Vec<&str> = GroupFail::ALL
        .iter()
        .map(|g| g.as_str())
        .chain(lane.iter().map(|f| f.as_str()))
        .collect();
    for r in &emitted {
        assert!(
            DELIVERY_REASONS.contains(r),
            "{r} is not in DELIVERY_REASONS"
        );
    }
    let mut listed = DELIVERY_REASONS.to_vec();
    listed.sort_unstable();
    listed.dedup();
    assert_eq!(listed.len(), DELIVERY_REASONS.len(), "a duplicate");
    for r in DELIVERY_REASONS {
        assert!(emitted.contains(r), "{r} is listed but never emitted");
    }
    // The two the review named.
    assert!(DELIVERY_REASONS.contains(&"root_changed"));
    assert!(DELIVERY_REASONS.contains(&"invalid"));
}

/// `GroupFail::ALL` has every variant.
#[test]
fn group_fail_all_is_complete() {
    let _exhaustive = |g: GroupFail| match g {
        GroupFail::NotRunning
        | GroupFail::Busy
        | GroupFail::Lease
        | GroupFail::InputLocked
        | GroupFail::EmergencyLocked
        | GroupFail::Revoked
        | GroupFail::TooLarge
        | GroupFail::Invalid
        | GroupFail::RootChanged
        | GroupFail::Perm
        | GroupFail::HistoryUnavailable => (),
    };
    assert_eq!(GroupFail::ALL.len(), 11);
}

#[test]
fn icon_requests_are_thirty_a_minute_per_device() {
    let mut l = IconLimit::default();
    let t = Instant::now();
    for _ in 0..ICONS_PER_MINUTE {
        assert!(l.allow("a", t));
    }
    assert!(!l.allow("a", t));
    assert!(l.allow("b", t));
    assert!(l.allow("a", t + Duration::from_secs(60)));
}

// ---------------------------------------------------------------------- same-folder order

/// SEC-TALK-09: one folder, one lane at a time, in target order; the next goes on idle.
#[test]
fn one_folder_goes_one_lane_at_a_time_in_order() {
    let mut o = FolderOrder::default();
    let t = Instant::now();
    assert!(goes(o.offer("D:/r", w("l1", "g1"), t)));
    assert!(waits(o.offer("D:/r", w("l2", "g1"), t)));
    assert!(waits(o.offer("D:/r", w("l3", "g1"), t)));
    // Another folder is not held up.
    assert!(goes(o.offer("D:/s", w("l4", "g1"), t)));
    assert_eq!(o.waiting_for("l2"), Some("l1"));
    assert_eq!(o.waiting_for("l1"), None);
    let next = o.release("l1", t);
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].lane, "l2");
    assert_eq!(o.waiting_for("l3"), Some("l2"));
    // The holder's own next message is not held behind the others.
    assert!(goes(o.offer("D:/r", w("l2", "g2"), t)));
}

/// SEC-TALK-09 across a lock (emergency, history): what waited is handed back to fail, but the
/// holder (its lane still runs) keeps its folder; a later message to another lane there still
/// waits, and goes once the holder lets go.
#[test]
fn a_lock_fails_what_waits_and_keeps_the_holder() {
    let mut o = FolderOrder::default();
    let t = Instant::now();
    assert!(goes(o.offer("f", w("l1", "g1"), t)));
    assert!(waits(o.offer("f", w("l2", "g1"), t)));
    assert!(goes(o.offer("g", w("l3", "g1"), t)));
    let failed = o.clear_waiting();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].lane, "l2");
    assert!(o.holds("l1") && o.holds("l3"));
    // After the lock: l2 waits behind l1 again.
    assert!(waits(o.offer("f", w("l2", "g2"), t)));
    assert_eq!(o.waiting_for("l2"), Some("l1"));
    let next = o.release("l1", t);
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].group_message_id, "g2");
    // A root change takes the holders too.
    assert!(o.clear().is_empty());
    assert!(!o.holds("l2") && !o.holds("l3"));
}

#[test]
fn a_folder_goes_on_after_ten_minutes_or_on_next() {
    let mut o = FolderOrder::default();
    let t = Instant::now();
    o.offer("f", w("l1", "g"), t);
    o.offer("f", w("l2", "g"), t);
    o.offer("f", w("l3", "g"), t);
    assert!(
        o.expired(t + SAME_FOLDER_WAIT - Duration::from_secs(1))
            .is_empty()
    );
    let next = o.expired(t + SAME_FOLDER_WAIT);
    assert_eq!(next[0].lane, "l2");
    // `participant.next` for l3: l2 lets go now.
    let next = o.next_for("l3", t + SAME_FOLDER_WAIT);
    assert_eq!(next[0].lane, "l3");
    assert!(o.next_for("l3", t).is_empty());
}

#[test]
fn an_ended_lane_fails_what_waited_for_it_and_frees_its_folder() {
    let mut o = FolderOrder::default();
    let t = Instant::now();
    o.offer("f", w("l1", "g1"), t);
    o.offer("f", w("l2", "g1"), t);
    o.offer("f", w("l1", "g2"), t);
    let (failed, next) = o.drop_lane("l1", t);
    assert!(failed.iter().all(|x| x.lane == "l1"));
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].lane, "l2");
    assert_eq!(o.clear().len(), 0);
}

// --------------------------------------------------------------------- activity estimate

#[test]
fn idle_is_output_then_quiet_for_one_and_a_half_seconds() {
    let t = Instant::now();
    let mut l = LaneTrack::new(0);
    assert_eq!(l.shown(false).0, "idle");
    l.written(t, 1, Some("hi".into()));
    assert_eq!(l.shown(false).0, "running");
    l.output(t + Duration::from_secs(1));
    l.quiet(t + Duration::from_secs(2));
    assert_eq!(
        l.tick(
            t + Duration::from_secs(2) + IDLE_QUIET - Duration::from_millis(1),
            2
        ),
        Tick::Nothing
    );
    assert_eq!(
        l.tick(t + Duration::from_secs(2) + IDLE_QUIET, 3),
        Tick::Settled
    );
    assert_eq!(l.activity, Activity::Settled);
    // Never "done": the state is `idle`.
    assert_eq!(l.shown(false), ("idle", None, None));
}

#[test]
fn no_output_for_two_minutes_after_a_write_is_no_reply() {
    let t = Instant::now();
    let mut l = LaneTrack::new(0);
    l.written(t, 1, None);
    assert_eq!(
        l.tick(t + NO_REPLY - Duration::from_millis(1), 2),
        Tick::Nothing
    );
    assert_eq!(l.tick(t + NO_REPLY, 3), Tick::NoReply);
    assert_eq!(l.shown(false), ("idle", Some("no_reply"), None));
    // Late output: running again.
    l.output(t + NO_REPLY + Duration::from_secs(1));
    assert_eq!(l.shown(false).0, "running");
}

/// A limit is a guess shown with its line; the next normal reply lifts it. Nothing here
/// removes the agent from routing (only `limited_manual` does, in `resolve_routing`).
#[test]
fn a_limit_guess_shows_and_the_next_normal_reply_lifts_it() {
    let t = Instant::now();
    let mut l = LaneTrack::new(0);
    // Before any write a block is not looked at.
    assert!(!l.block(hint("claude"), "usage limit reached", t));
    l.written(t, 1, Some("hi".into()));
    let guessed = l.block(
        hint("claude"),
        "You've hit your usage limit. resets at 3pm",
        t,
    );
    if guessed {
        let (state, _, ex) = l.shown(false);
        assert!(state == "limited?" || state == "login_needed?");
        assert!(ex.is_some_and(|x| x.len() <= MAX_EXCERPT_BYTES));
        assert!(l.block(hint("claude"), "Here is the answer.", t));
        assert_eq!(l.shown(false).0, "running");
    }
    // A manual limit shows over everything.
    assert_eq!(l.shown(true).0, "limited_manual");
}

/// After a secret write, a guess shows its state but no excerpt (the CLI may have echoed the
/// secret) until the lane next settles, however long the CLI takes (no fixed time); then the
/// excerpt shows again.
#[test]
fn a_guess_after_a_secret_write_has_no_excerpt_until_the_lane_settles() {
    let t = Instant::now();
    let s = |n: u64| t + Duration::from_secs(n);
    let line = "Please log in to continue";
    let mut l = LaneTrack::new(0);
    l.written_secret(t, 1);
    assert!(l.block(hint("generic"), line, s(1)));
    let (state, _, ex) = l.shown(false);
    assert_eq!(state, "login_needed?");
    assert_eq!(ex, None);
    // A later normal write does not end the hold.
    l.written(s(2), 2, Some("next".into()));
    l.block(hint("generic"), line, s(3));
    assert_eq!(l.shown(false).2, None);
    // A slow CLI: still output 30 s later, not settled, so still no excerpt (the old fixed
    // 10 s would have shown it here).
    l.output(s(30));
    assert_eq!(l.tick(s(31), 3), Tick::Nothing);
    l.block(hint("generic"), line, s(31));
    assert_eq!(l.shown(false).2, None);
    // The lane settles: the next block's excerpt shows.
    l.quiet(s(32));
    assert_eq!(l.tick(s(32) + IDLE_QUIET, 4), Tick::Settled);
    l.written(s(40), 5, Some("again".into()));
    assert!(l.block(hint("generic"), "Other text", s(41)));
    assert!(l.block(hint("generic"), line, s(42)));
    assert!(l.shown(false).2.is_some_and(|x| x.contains("log in")));
}

/// A lane that never settles after a secret write (it keeps printing): the hold ends after the
/// safety cap at the latest.
#[test]
fn a_secret_hold_ends_at_its_cap_without_a_settle() {
    use super::state::SECRET_EXCERPT_MAX_HOLD;
    let t = Instant::now();
    let line = "Please log in to continue";
    let mut l = LaneTrack::new(0);
    l.written_secret(t, 1);
    l.output(t + Duration::from_secs(1));
    let before = t + SECRET_EXCERPT_MAX_HOLD - Duration::from_millis(1);
    l.output(before);
    assert_eq!(l.tick(before, 2), Tick::Nothing);
    assert!(l.block(hint("generic"), line, before));
    assert_eq!(l.shown(false).2, None);
    l.block(hint("generic"), "Other text", t + SECRET_EXCERPT_MAX_HOLD);
    assert!(l.block(hint("generic"), line, t + SECRET_EXCERPT_MAX_HOLD));
    assert!(l.shown(false).2.is_some_and(|x| x.contains("log in")));
}

/// Same-folder order: at most eight wait per folder; the holder's own next message is never
/// counted against it.
#[test]
fn a_folder_takes_at_most_eight_waiting() {
    use super::order::MAX_WAITING_PER_FOLDER;
    let mut o = FolderOrder::default();
    let t = Instant::now();
    assert!(!o.full("f", "l0"));
    assert!(goes(o.offer("f", w("l0", "g"), t)));
    for i in 0..MAX_WAITING_PER_FOLDER {
        let lane = format!("l{}", i + 1);
        assert!(!o.full("f", &lane), "{i}");
        assert!(waits(o.offer("f", w(&lane, "g"), t)));
    }
    assert!(o.full("f", "lx"));
    // `offer` itself refuses one more (whatever the caller checked): handed back, not kept.
    match o.offer("f", w("lx", "g-full"), t) {
        Offer::Full(back) => assert_eq!(back.group_message_id, "g-full"),
        other => panic!("{other:?}"),
    }
    assert_eq!(o.waiting_for("lx"), None);
    // The holder itself goes at once, whatever waits.
    assert!(!o.full("f", "l0"));
    assert!(goes(o.offer("f", w("l0", "g2"), t)));
    // Another folder is not affected.
    assert!(!o.full("g", "lx"));
}
