//! The AI talk group's pure parts (G7): route errors on the wire, same-folder order
//! (SEC-TALK-09), the activity estimate (idle, no_reply, limits never remove an agent), the
//! icon limit, the small checks.

use std::time::{Duration, Instant};

use bridge_rooms::talk::{ParticipantView, RouteError, parse_routing, resolve_routing};
use bridge_storage::ai_group::{ManualLimit, ParticipantRecord};

use super::order::{FolderOrder, Offer, Waiting};
use super::state::{Activity, IDLE_QUIET, LaneTrack, NO_REPLY, Tick, hint};
use super::*;

/// A relay step or a single `@x` delivery: it never joins its lane's open turn.
fn w(lane: &str, gmid: &str) -> Waiting<u32> {
    Waiting::new(lane.into(), gmid.into(), 0, false)
}

/// A raw delivery (a CLI command, a secret): it joins its lane's open turn at once.
fn wj(lane: &str, gmid: &str) -> Waiting<u32> {
    Waiting::new(lane.into(), gmid.into(), 0, true)
}

fn goes(o: Offer<u32>) -> bool {
    matches!(o, Offer::Go(_))
}

/// It went to a lane that held its folder already (it does not own the folder).
fn joined(o: Offer<u32>) -> bool {
    matches!(o, Offer::Go(w) if w.joined)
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
        FailReason::InteractionPending,
    ];
    // A new `FailReason` must be added above (and to the list).
    let _exhaustive = |f: FailReason| match f {
        FailReason::Exited
        | FailReason::EmergencyLocked
        | FailReason::InputBlocked
        | FailReason::LeaseLost
        | FailReason::HistoryUnavailable
        | FailReason::Stale
        | FailReason::InteractionPending => (),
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
        | GroupFail::HistoryUnavailable
        | GroupFail::Superseded => (),
    };
    assert_eq!(GroupFail::ALL.len(), 12);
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
    // The holder's own raw delivery (a CLI command) is not held behind the others: it joins
    // the open turn and does not own the folder.
    assert!(joined(o.offer("D:/r", wj("l2", "g2"), t)));
    // Its own next relay step or `@x` message waits for its turn like the others (design
    // §6.1): it answers the current one fully first.
    assert!(waits(o.offer("D:/r", w("l2", "g3"), t)));
    assert_eq!(o.waiting_for("l2"), Some("l2"));
    let next = o.release("l2", t);
    assert_eq!(next.len(), 1, "l3 waited first");
    assert_eq!((next[0].lane.as_str(), next[0].joined), ("l3", false));
    let next = o.release("l3", t);
    assert_eq!(
        (next[0].lane.as_str(), next[0].group_message_id.as_str()),
        ("l2", "g3")
    );
}

/// After a release, joining deliveries right behind the new holder's go with it (joined); a
/// non-joining one of the same lane waits for that turn.
#[test]
fn a_release_hands_on_joining_deliveries_with_the_first() {
    let mut o = FolderOrder::default();
    let t = Instant::now();
    assert!(goes(o.offer("f", w("l0", "g0"), t)));
    assert!(waits(o.offer("f", w("l1", "g1"), t)));
    assert!(waits(o.offer("f", wj("l1", "g2"), t)));
    assert!(waits(o.offer("f", w("l1", "g3"), t)));
    let next = o.release("l0", t);
    let got: Vec<(&str, bool)> = next
        .iter()
        .map(|x| (x.group_message_id.as_str(), x.joined))
        .collect();
    assert_eq!(got, [("g1", false), ("g2", true)]);
    assert_eq!(o.waiting_for("l1"), Some("l1"));
    let next = o.release("l1", t);
    assert_eq!(next[0].group_message_id, "g3");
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
        o.expired(t + SAME_FOLDER_WAIT - Duration::from_secs(1), |_| false)
            .1
            .is_empty()
    );
    // A holder whose turn its own estimate times (it runs) is not let go by the folder.
    assert!(o.expired(t + SAME_FOLDER_WAIT, |l| l == "l1").1.is_empty());
    let (gone, next) = o.expired(t + SAME_FOLDER_WAIT, |_| false);
    assert_eq!(gone, ["l1"]);
    assert_eq!(next[0].lane, "l2");
    // `participant.next` for l3: l2 lets go now.
    let next = o.next_for("l3", t + SAME_FOLDER_WAIT);
    assert_eq!(next[0].lane, "l3");
    assert!(o.next_for("l3", t).is_empty());
}

/// "바로 전달" (2026-12-17): only the chosen delivery leaves the queue, once. To the holder
/// itself it joins the open turn (the holder keeps the folder); to another lane that lane holds
/// the folder from then on and the rest wait for it.
#[test]
fn take_now_moves_only_the_chosen_delivery_once() {
    let mut o = FolderOrder::default();
    let t = Instant::now();
    assert!(goes(o.offer("f", w("l1", "g1"), t)));
    assert!(waits(o.offer("f", w("l2", "g1"), t)));
    assert!(waits(o.offer("f", w("l1", "g2"), t)));
    assert!(waits(o.offer("f", w("l1", "g3"), t)));
    // The holder's own later message: it joins, l1 still holds.
    let (_, holder) = o.find_waiting("l1", |x| x.group_message_id == "g3").unwrap();
    assert_eq!(holder, Some("l1"));
    let x = o.take_now("l1", |x| x.group_message_id == "g3", t).unwrap();
    assert!(x.joined);
    assert!(o.holds("l1"));
    assert!(o.take_now("l1", |x| x.group_message_id == "g3", t).is_none());
    // l1 settles: the queue goes on in its order, without g3.
    let next = o.release("l1", t);
    assert_eq!(next.len(), 1);
    assert_eq!((next[0].lane.as_str(), next[0].group_message_id.as_str()), ("l2", "g1"));
    // Another lane's: l1's g2 now takes the folder from l2.
    let x = o.take_now("l1", |x| x.group_message_id == "g2", t).unwrap();
    assert!(!x.joined);
    assert!(o.holds("l1") && !o.holds("l2"));
    assert!(o.release("l1", t).is_empty());
    assert!(o.find_waiting("l1", |_| true).is_none());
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
fn running_since_is_when_the_work_started() {
    let t = Instant::now();
    let mut l = LaneTrack::new(0);
    l.written(t, 100, None);
    assert_eq!(l.since_ms, 100);
    // A second message while it runs does not restart the clock.
    l.written(t + Duration::from_secs(5), 200, None);
    assert_eq!(l.since_ms, 100);
    // Nor does output after `no_reply`.
    assert_eq!(
        l.tick(t + Duration::from_secs(5) + NO_REPLY, 300),
        Tick::NoReply
    );
    assert_eq!(l.since_ms, 300);
    l.output(t + Duration::from_secs(200));
    assert_eq!(l.since_ms, 100);
    // Once settled, the next write starts a new one.
    l.turn_end(t + Duration::from_secs(201), 400);
    l.turn_end(t + Duration::from_secs(202), 500);
    assert_eq!((l.activity, l.since_ms), (Activity::Settled, 500));
    l.written(t + Duration::from_secs(203), 600, None);
    assert_eq!(l.since_ms, 600);
    // A write after `no_reply` is new work: the clock starts over.
    assert_eq!(
        l.tick(t + Duration::from_secs(203) + NO_REPLY, 700),
        Tick::NoReply
    );
    l.written(t + Duration::from_secs(400), 800, None);
    assert_eq!((l.activity, l.since_ms), (Activity::Running, 800));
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
    assert!(!o.full("f", "l0", false));
    assert!(goes(o.offer("f", w("l0", "g"), t)));
    for i in 0..MAX_WAITING_PER_FOLDER {
        let lane = format!("l{}", i + 1);
        assert!(!o.full("f", &lane, false), "{i}");
        assert!(waits(o.offer("f", w(&lane, "g"), t)));
    }
    assert!(o.full("f", "lx", false));
    // `offer` itself refuses one more (whatever the caller checked): handed back, not kept.
    match o.offer("f", w("lx", "g-full"), t) {
        Offer::Full(back) => assert_eq!(back.group_message_id, "g-full"),
        other => panic!("{other:?}"),
    }
    assert_eq!(o.waiting_for("lx"), None);
    // The holder's own joining delivery goes at once, whatever waits; a non-joining one of it
    // is refused like any other.
    assert!(!o.full("f", "l0", true));
    assert!(o.full("f", "l0", false));
    assert!(joined(o.offer("f", wj("l0", "g2"), t)));
    assert!(matches!(o.offer("f", w("l0", "g3"), t), Offer::Full(_)));
    // Another folder is not affected.
    assert!(!o.full("g", "lx", false));
}

// ------------------------------------------------------------------ relay (design §6.1)

/// A lane with a tied log: the quiet does not settle it; its log's turn end does.
#[test]
fn a_bound_lane_settles_on_its_turn_end_not_on_the_quiet() {
    let t = Instant::now();
    let s = |n: u64| t + Duration::from_secs(n);
    let mut l = LaneTrack::new(0);
    l.bind(true);
    l.written(t, 1, Some("hi".into()));
    l.output(s(1));
    l.quiet(s(2));
    assert_eq!(l.tick(s(60), 2), Tick::Nothing, "quiet alone");
    assert_eq!(l.activity, Activity::Running);
    assert_eq!(l.turn_end(s(61), 3), Tick::Settled);
    assert_eq!(l.activity, Activity::Settled);
    // A late turn end of nothing open changes nothing.
    assert_eq!(l.turn_end(s(62), 4), Tick::Nothing);
    // Unbound again: the quiet estimate as before.
    l.bind(false);
    l.written(s(70), 5, None);
    l.output(s(71));
    l.quiet(s(72));
    assert_eq!(l.tick(s(72) + IDLE_QUIET, 6), Tick::Settled);
}

/// Two writes the CLI answered in one turn: one turn end leaves one open; the quiet after it
/// settles the lane ([`TURN_END_QUIET`]).
#[test]
fn two_writes_in_one_turn_settle_after_the_quiet() {
    use super::state::TURN_END_QUIET;
    let t = Instant::now();
    let s = |n: u64| t + Duration::from_secs(n);
    let mut l = LaneTrack::new(0);
    l.bind(true);
    l.written(t, 1, None);
    l.written(s(1), 2, None);
    l.output(s(2));
    assert_eq!(l.turn_end(s(3), 3), Tick::Nothing);
    l.quiet(s(4));
    assert_eq!(
        l.tick(s(4) + TURN_END_QUIET - Duration::from_millis(1), 4),
        Tick::Nothing
    );
    assert_eq!(l.tick(s(4) + TURN_END_QUIET, 5), Tick::Settled);
}

/// 2026-12-14: a lane without a tied log whose room's quiet never came (a late screen card
/// cleared it and no new one followed) settles after [`UNBOUND_QUIET_FALLBACK`] with no output
/// at all, instead of waiting for the former 30-minute stall; any output keeps it running. A
/// turn that keeps working is never let go by time (no stall, no cap: development tasks run for
/// hours), bound or not.
#[test]
fn an_unbound_lane_settles_without_its_quiet_and_a_working_turn_is_never_let_go() {
    use super::state::UNBOUND_QUIET_FALLBACK;
    let t = Instant::now();
    let s = |n: u64| t + Duration::from_secs(n);
    assert_eq!(UNBOUND_QUIET_FALLBACK, Duration::from_secs(60));
    let mut l = LaneTrack::new(0);
    l.written(t, 1, None);
    // Nothing came: `no_reply` is its business, not this fallback.
    assert_eq!(l.tick(s(30), 2), Tick::Nothing);
    l.output(s(31));
    l.quiet(s(32));
    // The quiet is cleared by later output (a late screen card) and never comes again.
    l.output(s(40));
    assert_eq!(
        l.tick(s(40) + UNBOUND_QUIET_FALLBACK - Duration::from_millis(1), 3),
        Tick::Nothing
    );
    assert_eq!(l.tick(s(40) + UNBOUND_QUIET_FALLBACK, 4), Tick::Settled);
    assert_eq!(l.activity, Activity::Settled);
    // Busy for 12 hours (a long build redrawing its screen every 10 s): never let go.
    for bound in [true, false] {
        let mut l = LaneTrack::new(0);
        l.bind(bound);
        l.written(t, 1, None);
        let mut now = t;
        while now < t + Duration::from_secs(12 * 3600) {
            now += Duration::from_secs(10);
            l.output(now);
            assert_eq!(l.tick(now, 2), Tick::Nothing, "bound {bound}");
            assert!(l.holds_turn(), "bound {bound}");
        }
        assert_eq!(l.activity, Activity::Running);
    }
}

/// An open card pauses the no-output fallback, `no_reply` and quiet clocks: the time it was
/// open does not count for them, and the quiet never settles the lane then. The owner may
/// answer hours later, and the lane keeps its turn meanwhile.
#[test]
fn an_open_card_pauses_the_fallback_no_reply_and_quiet_clocks() {
    let t = Instant::now();
    let m = |n: u64| t + Duration::from_secs(60 * n);
    let sec = Duration::from_secs;
    let mut l = LaneTrack::new(0);
    l.written(t, 1, None);
    l.output(t);
    assert_eq!(l.tick(t + sec(10), 2), Tick::Nothing);
    l.pause(true);
    for i in 1..20 {
        assert_eq!(l.tick(m(i), 3), Tick::Nothing, "paused at {i} min");
    }
    l.pause(false);
    // Paused from 10 s to 19 min: the 60 s with no output end 50 s after that.
    assert_eq!(
        l.tick(m(19) + sec(50) - Duration::from_millis(1), 4),
        Tick::Nothing
    );
    assert_eq!(l.tick(m(19) + sec(50), 5), Tick::Settled);

    // No output yet: `no_reply` waits too.
    let mut l = LaneTrack::new(0);
    l.written(t, 1, None);
    assert_eq!(l.tick(m(1), 2), Tick::Nothing);
    l.pause(true);
    assert_eq!(l.tick(m(5), 3), Tick::Nothing);
    l.pause(false);
    // 4 minutes paused: `no_reply` at 2 + 4.
    assert_eq!(l.tick(m(6) - Duration::from_millis(1), 4), Tick::Nothing);
    assert_eq!(l.tick(m(6), 5), Tick::NoReply);

    // A card open for 10 hours: the lane keeps its turn throughout, and after it closes the
    // lane keeps working (output every 10 s) and keeps its turn (no cap).
    let mut l = LaneTrack::new(0);
    l.written(t, 1, None);
    l.output(m(1));
    assert_eq!(l.tick(m(1), 2), Tick::Nothing);
    l.pause(true);
    for i in 2..=601 {
        assert_eq!(l.tick(m(i), 2), Tick::Nothing, "paused at {i} min");
        assert!(l.holds_turn(), "the lane keeps its turn at {i} min");
    }
    l.pause(false);
    let mut now = m(601);
    while now < m(1200) {
        now += Duration::from_secs(10);
        l.output(now);
        assert_eq!(l.tick(now, 3), Tick::Nothing, "{now:?}");
    }
    assert!(l.holds_turn());

    // The quiet never settles a lane with a card open (the CLI waits for the owner); once
    // the card closes a fresh quiet is needed.
    let mut l = LaneTrack::new(0);
    l.written(t, 1, None);
    l.output(t);
    l.pause(true);
    assert_eq!(l.tick(m(1), 2), Tick::Nothing);
    l.output(m(1));
    l.quiet(m(1));
    for i in 2..10 {
        assert_eq!(l.tick(m(i), 3), Tick::Nothing, "card open at {i} min");
    }
    l.pause(false);
    // The quiet counts again from the last paused tick (9 min).
    assert_eq!(
        l.tick(m(9) + IDLE_QUIET - Duration::from_millis(1), 4),
        Tick::Nothing
    );
    assert_eq!(l.tick(m(9) + IDLE_QUIET, 5), Tick::Settled);
}

/// A lane with a tied log whose turn end never comes settles after output and a long quiet
/// with no output of any kind; later turns count from zero again.
#[test]
fn a_bound_lane_without_a_turn_end_settles_after_a_long_quiet() {
    use super::state::BOUND_QUIET_FALLBACK;
    let t = Instant::now();
    let s = |n: u64| t + Duration::from_secs(n);
    let mut l = LaneTrack::new(0);
    l.bind(true);
    l.written(t, 1, None);
    // Nothing came: `no_reply` is its business, not this fallback.
    assert_eq!(l.tick(s(59), 2), Tick::Nothing);
    l.output(s(1));
    l.quiet(s(2));
    assert_eq!(
        l.tick(s(1) + BOUND_QUIET_FALLBACK - Duration::from_millis(1), 3),
        Tick::Nothing
    );
    // A screen change (any output) keeps it running.
    l.output(s(30));
    assert_eq!(l.tick(s(1) + BOUND_QUIET_FALLBACK, 4), Tick::Nothing);
    assert_eq!(l.tick(s(30) + BOUND_QUIET_FALLBACK, 5), Tick::Settled);
    assert_eq!(l.activity, Activity::Settled);
    // That turn's late turn end changes nothing; the next write is one open turn again.
    assert_eq!(l.turn_end(s(100), 6), Tick::Nothing);
    l.written(s(200), 7, None);
    l.output(s(201));
    assert_eq!(l.turn_end(s(202), 8), Tick::Settled);
}

/// `no_reply` lets the folder go too, once.
#[test]
fn no_reply_lets_the_folder_go_once() {
    let t = Instant::now();
    let mut l = LaneTrack::new(0);
    l.written(t, 1, None);
    assert_eq!(l.tick(t + NO_REPLY, 2), Tick::NoReply);
    assert_eq!(l.tick(t + NO_REPLY * 10, 3), Tick::Nothing);
    assert!(!l.holds_turn());
}

/// A newer message to the room: what waits there is handed back (superseded), the holder
/// keeps its turn, other folders are not touched.
#[test]
fn a_newer_message_supersedes_what_waits() {
    let mut o: FolderOrder<u32> = FolderOrder::default();
    let t = Instant::now();
    assert!(goes(o.offer("f", w("l1", "g1"), t)));
    assert!(waits(o.offer("f", w("l2", "g1"), t)));
    assert!(waits(o.offer("f", w("l3", "g1"), t)));
    assert!(goes(o.offer("h", w("l9", "g0"), t)));
    let gone = o.cancel_waiting("f", |x| x.group_message_id == "g1");
    assert_eq!(gone.len(), 2);
    assert!(o.holds("l1") && o.holds("l9"));
    assert_eq!(o.waiting_for("l2"), None);
    // The new message's first target waits behind the one answering now.
    assert!(waits(o.offer("f", w("l2", "g2"), t)));
    assert_eq!(o.release("l1", t)[0].group_message_id, "g2");
    assert!(o.cancel_waiting("none", |_| true).is_empty());
}

/// Design §6.2: a step an agent causes goes right behind the turn under way, ahead of what the
/// owner's message queued already (which still runs after it); a free folder takes it at once.
#[test]
fn an_inserted_step_goes_right_behind_the_holder() {
    let mut o = FolderOrder::default();
    let t = Instant::now();
    // The owner's chain: codex (l2) answers, claude (l1) and gemini (l3) wait.
    assert!(goes(o.offer("f", w("l2", "g1"), t)));
    assert!(waits(o.offer("f", w("l1", "g1"), t)));
    assert!(waits(o.offer("f", w("l3", "g1"), t)));
    // Codex asks gemini: gemini's ask step is next, before claude's own step.
    assert!(waits(o.offer_front("f", w("l3", "g1-ask"), t)));
    assert_eq!(o.waiting_for("l3"), Some("l2"));
    let next = o.release("l2", t);
    assert_eq!(
        (next[0].lane.as_str(), next[0].group_message_id.as_str()),
        ("l3", "g1-ask")
    );
    // Gemini's answer back to codex goes before claude's own step too.
    assert!(waits(o.offer_front("f", w("l2", "g1-back"), t)));
    let next = o.release("l3", t);
    assert_eq!(next[0].group_message_id, "g1-back");
    // Then the owner's chain goes on in its order.
    assert_eq!(o.release("l2", t)[0].lane, "l1");
    assert_eq!(o.release("l1", t)[0].lane, "l3");
    // A free folder: at once, holding it.
    let mut o = FolderOrder::default();
    assert!(goes(o.offer_front("f", w("l1", "g"), t)));
    assert!(o.holds("l1"));
    // The stale holders are named without being let go.
    assert_eq!(o.stale(t + SAME_FOLDER_WAIT, |_| false), ["l1"]);
    assert!(o.holds("l1"));
}
