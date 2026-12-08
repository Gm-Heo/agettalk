//! The tray's decisions, without the OS (B2).

use std::time::{Duration, Instant};

use admin_view::actions::{ConnState, Link};
use admin_view::app::AppVm;
use admin_view::status::LockLine;
use bridge_admin::proto::{Lifecycle, PairingPhase, SaveState, StateLog};

use super::*;
use crate::test_support::{PairingSpec, Spec, inst, last};

const LOCKED: LockLine = LockLine::Locked {
    number: Some(4),
    save: admin_view::status::LockSaveLine::Known(SaveState::Saved),
    retry_ok: true,
    current: true,
};
const OLD_LOCK: LockLine = LockLine::Locked {
    number: Some(4),
    save: admin_view::status::LockSaveLine::Known(SaveState::Saved),
    retry_ok: true,
    current: false,
};
const UNLOCKED: LockLine = LockLine::NotLocked {
    unclear: None,
    current: true,
};

#[test]
fn closing_hides_only_while_the_icon_exists() {
    assert_eq!(on_close(true, false), OnClose::Hide);
    // Quit from the menu, or no icon (it couldn't be made, or not Windows): really close.
    assert_eq!(on_close(true, true), OnClose::Exit);
    assert_eq!(on_close(false, false), OnClose::Exit);
    assert_eq!(on_close(false, true), OnClose::Exit);
}

#[test]
fn look_follows_the_connection_and_a_current_lock() {
    for conn in ConnState::ALL {
        let state = TrayState::new(conn, &UNLOCKED, None);
        let want = if conn == ConnState::Connected {
            Look::Running
        } else {
            Look::Stopped
        };
        assert_eq!(state.look, want, "{conn:?}");
        assert!(!state.locked && !state.attention, "{conn:?}");
        // A current lock shows whatever the connection.
        let locked = TrayState::new(conn, &LOCKED, None);
        assert_eq!(locked.look, Look::Locked, "{conn:?}");
        assert!(locked.locked);
        // An old one is only "last known": never shown as the lock of now.
        assert_ne!(TrayState::new(conn, &OLD_LOCK, None).look, Look::Locked);
    }
    assert_eq!(
        TrayState::new(ConnState::Connected, &LockLine::Unknown, None).look,
        Look::Running
    );
}

#[test]
fn a_waiting_pairing_request_needs_the_owner_only_when_connected() {
    let phases = [
        (PairingPhase::Open, false),
        (PairingPhase::AwaitingReveal, true),
        (PairingPhase::Pending, true),
        (PairingPhase::Approving, false),
        (PairingPhase::ApprovedNotCollected, false),
        (PairingPhase::ResultReturned, false),
        (PairingPhase::Rejected, false),
        (PairingPhase::Closed, false),
    ];
    for (phase, wanted) in phases {
        let state = TrayState::new(ConnState::Connected, &UNLOCKED, Some(phase));
        assert_eq!(state.attention, wanted, "{phase:?}");
        for conn in ConnState::ALL
            .into_iter()
            .filter(|c| *c != ConnState::Connected)
        {
            assert!(!TrayState::new(conn, &UNLOCKED, Some(phase)).attention);
        }
    }
    assert!(!TrayState::new(ConnState::Connected, &UNLOCKED, None).attention);
}

#[test]
fn state_comes_from_the_view_model() {
    let now = Instant::now();
    let log = StateLog::new();
    let mut vm = AppVm::new();
    assert_eq!(TrayState::of(&vm, now).look, Look::Stopped);

    vm.on_link(
        Link::Connected {
            instance_id: inst(1),
            conn_no: 1,
        },
        now,
    );
    let pairing = Spec {
        lifecycle: Lifecycle::Running,
        pairing: Some(PairingSpec::pending()),
        ..Spec::default()
    };
    vm.on_state(last(pairing.kind(), 1, 1, 1, now), &log, now)
        .expect("state accepted");
    let state = TrayState::of(&vm, now);
    assert_eq!((state.look, state.attention), (Look::Running, true));

    let locked = Spec {
        lifecycle: Lifecycle::Running,
        lock: Some(SaveState::Saved),
        ..Spec::default()
    };
    vm.on_state(last(locked.kind(), 1, 1, 2, now), &log, now)
        .expect("state accepted");
    let state = TrayState::of(&vm, now);
    assert_eq!((state.look, state.attention), (Look::Locked, false));

    // The state grows old: not a claim about now any more.
    let later = now + Duration::from_secs(30);
    assert_eq!(TrayState::of(&vm, later).look, Look::Stopped);
}

#[test]
fn tooltips_say_the_state_and_fit_the_notification_area() {
    for lang in [Lang::Korean, Lang::English] {
        for conn in ConnState::ALL {
            for lock in [&UNLOCKED, &LOCKED] {
                for pairing in [None, Some(PairingPhase::Pending)] {
                    let state = TrayState::new(conn, lock, pairing);
                    let tip = state.tooltip(lang);
                    // Windows keeps 128 UTF-16 units with the closing NUL.
                    assert!(tip.encode_utf16().count() <= 127, "{tip}");
                    let (locked, request) = match lang {
                        Lang::Korean => (text::TRAY_LOCKED, text::TRAY_PAIRING),
                        Lang::English => (english::TRAY_LOCKED, english::TRAY_PAIRING),
                    };
                    assert_eq!(tip.contains(locked), state.locked, "{tip}");
                    assert_eq!(tip.contains(request), state.attention, "{tip}");
                    assert!(!tip.contains("실패") && !tip.contains("차단 안"), "{tip}");
                }
            }
        }
    }
}

#[test]
fn menu_ids_round_trip_and_labels_have_no_mnemonic_marks() {
    for item in MenuItem::ALL {
        assert_eq!(MenuItem::from_id(item.id()), Some(item));
        for lang in [Lang::Korean, Lang::English] {
            // muda reads "&" as a mnemonic.
            assert!(!item.label(lang).contains('&'));
        }
    }
    assert_eq!(MenuItem::from_id("other"), None);
}

#[test]
fn the_lock_item_only_opens_the_window() {
    let quiet = TrayState::new(ConnState::Connected, &UNLOCKED, None);
    let waiting = TrayState::new(ConnState::Connected, &UNLOCKED, Some(PairingPhase::Pending));
    for state in [quiet, waiting] {
        assert_eq!(
            action(Input::Menu(MenuItem::Lock), state),
            Action::Show { pairing: false }
        );
        assert_eq!(action(Input::Menu(MenuItem::Quit), state), Action::Quit);
    }
    // Open and a left click show the window, at the request's prompt when one waits.
    for input in [Input::LeftClick, Input::Menu(MenuItem::Open)] {
        assert_eq!(action(input, quiet), Action::Show { pairing: false });
        assert_eq!(action(input, waiting), Action::Show { pairing: true });
    }
}

fn base(size: u32) -> Vec<u8> {
    // A saturated blue, half transparent in one corner.
    let mut px = Vec::new();
    for i in 0..size * size {
        let alpha = if i == 0 { 0x80 } else { 0xFF };
        px.extend_from_slice(&[0x20, 0x40, 0xC0, alpha]);
    }
    px
}

fn pixel(px: &[u8], size: u32, x: u32, y: u32) -> [u8; 4] {
    let i = ((y * size + x) * 4) as usize;
    [px[i], px[i + 1], px[i + 2], px[i + 3]]
}

#[test]
fn every_state_has_its_own_picture() {
    let size = 32;
    let base = base(size);
    let running = TrayState::new(ConnState::Connected, &UNLOCKED, None);
    let stopped = TrayState::new(ConnState::DisconnectedOrStale, &UNLOCKED, None);
    let locked = TrayState::new(ConnState::Connected, &LOCKED, None);
    let waiting = TrayState::new(ConnState::Connected, &UNLOCKED, Some(PairingPhase::Pending));

    assert_eq!(paint(&base, size, running), base);

    let grey = paint(&base, size, stopped);
    assert_eq!(grey.len(), base.len());
    assert!(
        grey.as_chunks::<4>()
            .0
            .iter()
            .all(|p| p[0] == p[1] && p[1] == p[2] && p[3] < 0xFF)
    );

    let lock = paint(&base, size, locked);
    assert_eq!(pixel(&lock, size, size - 1, size - 1), EDGE);
    assert_eq!(pixel(&lock, size, size - 3, size - 3), LOCK_FILL);
    // The rest is the base picture.
    assert_eq!(pixel(&lock, size, 2, 2), pixel(&base, size, 2, 2));
    assert_eq!(
        pixel(&lock, size, size - 1, 0),
        pixel(&base, size, size - 1, 0)
    );

    let request = paint(&base, size, waiting);
    let badge = size * 7 / 16;
    // The ▲: its tip at the top, its base along the bottom of the badge.
    assert_eq!(
        pixel(&request, size, size - badge + badge / 2, 3),
        ATTENTION_FILL
    );
    assert_eq!(
        pixel(&request, size, size - badge + 1, 3),
        pixel(&base, size, size - badge + 1, 3)
    );
    assert_eq!(
        pixel(&request, size, size - badge + 1, badge - 2),
        ATTENTION_FILL
    );
    assert_eq!(
        pixel(&request, size, 2, size - 2),
        pixel(&base, size, 2, size - 2)
    );

    // Locked with a request: both corners.
    let both = paint(
        &base,
        size,
        TrayState::new(
            ConnState::Connected,
            &LOCKED,
            Some(PairingPhase::AwaitingReveal),
        ),
    );
    assert_eq!(pixel(&both, size, size - 3, size - 3), LOCK_FILL);
    assert_eq!(
        pixel(&both, size, size - badge + badge / 2, 3),
        ATTENTION_FILL
    );
}

#[test]
fn small_pictures_keep_their_size() {
    for size in [1, 4, 16] {
        let base = base(size);
        for look in [Look::Running, Look::Stopped, Look::Locked] {
            let state = TrayState {
                conn: ConnState::Connected,
                look,
                locked: look == Look::Locked,
                attention: true,
            };
            assert_eq!(paint(&base, size, state).len(), base.len());
        }
    }
}
