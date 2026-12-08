//! The Mono Dusk look's pure parts: the dim headline, the section labels and the stippled
//! backdrop (`docs/design/ui-style.md`).

use crate::grain::{self, Grain, GrainShape, MAX_POINTS, Push};
use crate::look::{dim_split, headline_parts, section_label};

fn joined(parts: &[(&str, bool)]) -> String {
    parts.iter().map(|(s, _)| *s).collect()
}

#[test]
fn the_dim_headline_brightens_only_the_chosen_words_and_keeps_the_text() {
    let parts = dim_split("Work from anywhere", &["anywhere"]);
    assert_eq!(parts, vec![("Work from ", false), ("anywhere", true)]);

    // Every occurrence, the longest word first, Hangul boundaries kept.
    let parts = dim_split("방 목록과 방 만들기", &["방", "방 만들기"]);
    assert_eq!(
        parts,
        vec![("방", true), (" 목록과 ", false), ("방 만들기", true)]
    );
    assert_eq!(joined(&parts), "방 목록과 방 만들기");

    // Nothing to highlight, or no match: all bright, never all dim.
    assert_eq!(dim_split("상태", &[]), vec![("상태", true)]);
    assert_eq!(dim_split("상태", &["없음", ""]), vec![("상태", true)]);
    assert!(dim_split("", &["x"]).is_empty());
}

#[test]
fn a_screen_headline_brightens_its_last_word() {
    assert_eq!(
        headline_parts("접속 프로필"),
        vec![("접속 ", false), ("프로필", true)]
    );
    assert_eq!(
        headline_parts("AI CLI 프로필"),
        vec![("AI CLI ", false), ("프로필", true)]
    );
    assert_eq!(headline_parts("도움말·복구"), vec![("도움말·복구", true)]);
    for title in ["상태", "SSH·DB 방", "감사 기록", "승인 키"] {
        let parts = headline_parts(title);
        assert_eq!(joined(&parts), title);
        assert!(parts.iter().any(|(_, bright)| *bright), "{title}");
    }
}

#[test]
fn section_labels_are_upper_case_and_leave_hangul_alone() {
    assert_eq!(section_label("devices"), "DEVICES");
    assert_eq!(section_label(" Help center "), "HELP CENTER");
    assert_eq!(section_label("SSH·DB·AI CLI"), "SSH·DB·AI CLI");
    assert_eq!(section_label("Bridge 종료 코드"), "BRIDGE 종료 코드");
    assert_eq!(section_label("마지막 변경 요청"), "마지막 변경 요청");
}

fn dots(g: &Grain) -> Vec<(u32, u32, u8)> {
    g.points()
        .map(|d| (d.x.to_bits(), d.y.to_bits(), d.layer))
        .collect()
}

#[test]
fn the_same_seed_gives_the_same_dots_and_the_count_is_capped() {
    for shape in [GrainShape::Hills, GrainShape::Wave] {
        let a = Grain::new(640.0, 120.0, shape, 7);
        let b = Grain::new(640.0, 120.0, shape, 7);
        assert!(!a.is_empty());
        assert_eq!(dots(&a), dots(&b), "{shape:?}: not the same dots");
        let c = Grain::new(640.0, 120.0, shape, 8);
        assert_ne!(dots(&a), dots(&c), "{shape:?}: the seed changed nothing");
        // Every dot inside the backdrop, in one of three layers.
        for d in a.points() {
            assert!((0.0..=640.0).contains(&d.x) && (0.0..=120.0).contains(&d.y));
            assert!(d.layer <= 2);
        }
        // A whole 4K screen still has at most the cap.
        let big = Grain::new(3840.0, 2160.0, shape, 7);
        assert!(big.len() <= MAX_POINTS, "{}", big.len());
    }
    assert_eq!(grain::count_for(3840.0, 2160.0), MAX_POINTS);
    assert_eq!(grain::count_for(0.0, 100.0), 0);
    assert_eq!(grain::count_for(f32::NAN, 100.0), 0);
}

const FRAME: f32 = 1.0 / 60.0;

#[test]
fn at_rest_no_frame_is_asked_for() {
    let mut g = Grain::new(600.0, 110.0, GrainShape::Hills, 7);
    let before = dots(&g);
    for _ in 0..10 {
        assert!(
            !g.step(FRAME, None, true),
            "a still backdrop asked for a frame"
        );
    }
    assert!(g.is_still());
    assert_eq!(dots(&g), before);
}

#[test]
fn dots_move_away_from_the_pointer_then_come_home_and_stop_asking() {
    let mut g = Grain::new(600.0, 110.0, GrainShape::Hills, 7);
    let home = dots(&g);
    // A dot to aim at.
    let target = g.points().next().expect("dots");
    let push = Push {
        x: target.x + 3.0,
        y: target.y + 3.0,
        strength: grain::PRESS_STRENGTH,
    };
    assert!(g.step(FRAME, Some(push), true), "a push asked for no frame");
    for _ in 0..30 {
        g.step(FRAME, Some(push), true);
    }
    assert!(g.max_moved() > 1.0, "nothing moved: {}", g.max_moved());
    assert!(g.max_moved() <= grain::PUSH_DISTANCE * grain::PRESS_STRENGTH * 1.5);
    // A pointer that stays put: the dots settle, then no more frames.
    let mut settled = false;
    for _ in 0..600 {
        if !g.step(FRAME, Some(push), true) {
            settled = true;
            break;
        }
    }
    assert!(settled, "dots under a still pointer kept asking for frames");
    // The pointer leaves: frames until home, then none.
    let mut frames = 0;
    while g.step(FRAME, None, true) {
        frames += 1;
        assert!(frames < 600, "the dots never came home");
    }
    assert!(frames > 3, "came home at once ({frames} frames)");
    assert!(g.is_still());
    assert_eq!(
        dots(&g),
        home,
        "the dots didn't come back to the same place"
    );
    assert!(!g.step(FRAME, None, true));
}

#[test]
fn with_motion_off_the_dots_never_move() {
    let mut g = Grain::new(600.0, 110.0, GrainShape::Wave, 3);
    let home = dots(&g);
    let target = g.points().next().expect("dots");
    let push = Push {
        x: target.x,
        y: target.y,
        strength: grain::PRESS_STRENGTH,
    };
    for _ in 0..20 {
        assert!(
            !g.step(FRAME, Some(push), false),
            "motion off asked for a frame"
        );
    }
    assert_eq!(dots(&g), home);
    // Turned off while dots were away: back home at once.
    for _ in 0..10 {
        g.step(FRAME, Some(push), true);
    }
    assert!(g.max_moved() > 0.0);
    assert!(!g.step(FRAME, None, false));
    assert_eq!(dots(&g), home);
    assert!(g.is_still());
}

#[test]
fn a_frame_without_time_still_brings_the_dots_home() {
    let mut g = Grain::new(300.0, 80.0, GrainShape::Hills, 1);
    let target = g.points().next().expect("dots");
    let push = Push {
        x: target.x,
        y: target.y,
        strength: 1.0,
    };
    for _ in 0..20 {
        g.step(FRAME, Some(push), true);
    }
    let mut frames = 0;
    while g.step(0.0, None, true) || g.step(f32::NAN, None, true) {
        frames += 1;
        assert!(frames < 5_000, "stuck away from home");
    }
    assert!(g.is_still());
}
