//! The stippled backdrop (Mono Dusk): the dots of `admin_view::grain`, painted faintly with
//! egui's painter, pushed away by the mouse and drifting back.
//!
//! - Only on the home screen's head and in empty lists, and never while a dialog is open:
//!   never behind security texts, approvals, confirmation phrases or the emergency lock.
//! - With motion on, the dots undulate slowly like water (the idle wave), and a painted
//!   backdrop asks for frames about [`WAVE_FRAME`] apart; hover pushes gently, a press pushes
//!   further, and a push asks for every frame until the dots are home.
//! - With motion off ([`super::motion`]) the dots are still, react to nothing and ask for no
//!   frame (the app's own 250 ms refresh is not this module's).
//! - Not in the accessibility tree: it is painted, not a widget, and senses only hover, so
//!   every widget over it still gets its clicks.

use std::time::Duration;

use admin_view::grain::{self, Grain, GrainShape, Push};
use eframe::egui::{self, Id, Rect, Sense, Shape, Ui, pos2};

use super::{motion, theme};

/// How a backdrop looks.
#[derive(Debug, Clone, Copy)]
pub struct Look {
    pub shape: GrainShape,
    pub seed: u64,
    /// 1 is the faint default. Lower behind text.
    pub intensity: f32,
}

/// The alpha (before intensity) of the brightest layer, and each layer's alpha factor and dot
/// radius (logical px): fine grain, not pixels.
const MAX_ALPHA_DARK: f32 = 0.26;
const MAX_ALPHA_LIGHT: f32 = 0.20;
const LAYERS: [(f32, f32); 3] = [(1.0, 0.75), (0.62, 0.65), (0.30, 0.55)];

/// How far apart the idle wave's frames are (about 30 a second): smooth enough for a slow
/// wave, light on the CPU.
pub const WAVE_FRAME: Duration = Duration::from_millis(33);

/// Steps the dots of the backdrop `id` over `rect` and returns their shapes, to be painted
/// behind what is drawn over the backdrop (see [`paint_behind`]). With motion on, asks for the
/// idle wave's next frame [`WAVE_FRAME`] later, and for the very next one while pushed dots
/// move; with motion off, for none.
pub fn shapes(ui: &Ui, rect: Rect, id: Id, look: Look) -> Vec<Shape> {
    if !rect.is_positive() || look.intensity <= 0.0 {
        return Vec::new();
    }
    let ctx = ui.ctx().clone();
    let motion = motion::allowed(&ctx);
    // Hover only: never takes a click from a widget drawn over the backdrop.
    let response = ui.interact(rect, id, Sense::hover());
    // Over the backdrop and not under another layer (a window), also while the button is held
    // (a press on the backdrop starts a drag of whatever is behind it).
    let pointer = response
        .contains_pointer()
        .then(|| ctx.pointer_latest_pos())
        .flatten()
        .filter(|at| rect.contains(*at));
    let push = pointer.filter(|_| motion).map(|at| Push {
        x: at.x - rect.left(),
        y: at.y - rect.top(),
        strength: if ctx.input(|i| i.pointer.primary_down()) {
            grain::PRESS_STRENGTH
        } else {
            1.0
        },
    });
    let (dt, time) = ctx.input(|i| (i.stable_dt, i.time));
    let p = *theme::palette(ui);
    let max_alpha = if ui.visuals().dark_mode {
        MAX_ALPHA_DARK
    } else {
        MAX_ALPHA_LIGHT
    };
    let colors = LAYERS.map(|(a, _)| {
        p.text
            .gamma_multiply((max_alpha * a * look.intensity).clamp(0.0, 1.0))
    });
    let (w, h) = (rect.width(), rect.height());
    let (needs_frame, waving, out) = ctx.data_mut(|d| {
        let g = d.get_temp_mut_or_insert_with(id, || Grain::new(w, h, look.shape, look.seed));
        if !g.matches(w, h, look.shape, look.seed) {
            *g = Grain::new(w, h, look.shape, look.seed);
        }
        let needs_frame = g.step(dt, push, motion);
        let waving = g.wave(time, motion);
        let out: Vec<Shape> = g
            .points()
            .map(|dot| {
                let layer = usize::from(dot.layer.min(2));
                let at = pos2(rect.left() + dot.x, rect.top() + dot.y);
                Shape::circle_filled(at, LAYERS[layer].1, colors[layer])
            })
            .filter(|s| match s {
                Shape::Circle(c) => rect.contains(c.center),
                _ => true,
            })
            .collect();
        (needs_frame, waving, out)
    });
    if needs_frame {
        ctx.request_repaint();
    } else if waving {
        ctx.request_repaint_after(WAVE_FRAME);
    }
    out
}

/// Reserves a place for a backdrop before the contents over it are drawn: fill it with
/// [`paint_behind`] once their rectangle is known.
pub fn reserve(ui: &Ui) -> egui::layers::ShapeIdx {
    ui.painter().add(Shape::Noop)
}

/// Paints the backdrop `id` over `rect` into the place reserved by [`reserve`]: behind the
/// contents drawn since.
pub fn paint_behind(ui: &Ui, slot: egui::layers::ShapeIdx, rect: Rect, id: Id, look: Look) {
    let shapes = shapes(ui, rect, id, look);
    ui.painter()
        .with_clip_rect(rect)
        .set(slot, Shape::Vec(shapes));
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use eframe::egui::{
        self, Event, Id, Modifiers, PointerButton, Pos2, RawInput, Rect, ViewportId, pos2, vec2,
    };

    use super::{Look, WAVE_FRAME, paint_behind, reserve};
    use admin_view::grain::{Grain, GrainShape};

    struct Backdrop {
        ctx: egui::Context,
        time: f64,
    }

    const RECT: Rect = Rect {
        min: Pos2 { x: 0.0, y: 0.0 },
        max: Pos2 { x: 400.0, y: 120.0 },
    };

    fn id() -> Id {
        Id::unique("test-grain")
    }

    impl Backdrop {
        fn new(motion: bool) -> Self {
            let ctx = crate::ui::theme::test_context();
            crate::ui::motion::set(&ctx, motion);
            Backdrop { ctx, time: 0.0 }
        }

        /// One frame with only the backdrop. Returns how soon egui was asked for another frame
        /// (`Duration::MAX`: never).
        fn run(&mut self, events: Vec<Event>) -> Duration {
            self.time += 1.0 / 60.0;
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(400.0, 200.0))),
                time: Some(self.time),
                events,
                ..Default::default()
            };
            let mut output = self.ctx.run_ui(input, |ui| {
                let slot = reserve(ui);
                paint_behind(
                    ui,
                    slot,
                    RECT,
                    id(),
                    Look {
                        shape: GrainShape::Hills,
                        seed: 7,
                        intensity: 1.0,
                    },
                );
            });
            output.textures_delta.clear();
            output.viewport_output[&ViewportId::ROOT].repaint_delay
        }

        fn moved(&self) -> f32 {
            self.ctx
                .data(|d| d.get_temp::<Grain>(id()))
                .map_or(0.0, |g| g.max_moved())
        }

        /// Where the dots are drawn now.
        fn dots(&self) -> Vec<(u32, u32)> {
            self.ctx
                .data(|d| d.get_temp::<Grain>(id()))
                .map(|g| g.points().map(|p| (p.x.to_bits(), p.y.to_bits())).collect())
                .unwrap_or_default()
        }
    }

    /// The idle wave's throttled frame: soon, but not at once.
    fn throttled(delay: Duration) -> bool {
        delay > Duration::ZERO && delay <= WAVE_FRAME
    }

    /// A dot of the backdrop, to point at.
    fn a_dot() -> Pos2 {
        let g = Grain::new(RECT.width(), RECT.height(), GrainShape::Hills, 7);
        let d = g.points().nth(g.len() / 2).expect("dots");
        pos2(d.x, d.y)
    }

    #[test]
    fn with_motion_on_the_backdrop_waves_at_a_throttled_frame_rate() {
        let mut b = Backdrop::new(true);
        // The first frames lay out.
        b.run(Vec::new());
        b.run(Vec::new());
        let mut before = b.dots();
        assert!(!before.is_empty());
        for i in 0..5 {
            let delay = b.run(Vec::new());
            assert!(throttled(delay), "frame {i}: asked for a frame in {delay:?}");
            let now = b.dots();
            assert_ne!(now, before, "frame {i}: the idle wave moved no dot");
            before = now;
        }
        // The wave is not a push.
        assert_eq!(b.moved(), 0.0);
    }

    #[test]
    fn the_mouse_pushes_dots_and_full_frames_stop_once_they_are_home() {
        let mut b = Backdrop::new(true);
        b.run(Vec::new());
        b.run(Vec::new());
        let at = a_dot();
        let press = |pressed| Event::PointerButton {
            pos: at,
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        assert_eq!(
            b.run(vec![Event::PointerMoved(at), press(true)]),
            Duration::ZERO,
            "a press asked for no immediate frame"
        );
        for _ in 0..10 {
            b.run(Vec::new());
        }
        assert!(b.moved() > 1.0, "no dot moved");
        // Released and gone: every frame until the dots are home, then only the wave's.
        b.run(vec![press(false), Event::PointerGone]);
        let mut frames = 0;
        while b.run(Vec::new()) == Duration::ZERO {
            frames += 1;
            assert!(frames < 600, "the backdrop never stopped asking for frames");
        }
        assert_eq!(b.moved(), 0.0);
        assert!(throttled(b.run(Vec::new())));
    }

    #[test]
    fn with_motion_off_the_backdrop_is_still_and_asks_for_no_frame() {
        let mut b = Backdrop::new(false);
        b.run(Vec::new());
        b.run(Vec::new());
        let still = b.dots();
        assert!(!still.is_empty());
        for i in 0..5 {
            assert_eq!(
                b.run(Vec::new()),
                Duration::MAX,
                "frame {i}: motion off asked for a frame"
            );
            assert_eq!(b.dots(), still, "frame {i}: a dot moved with motion off");
        }
        let at = a_dot();
        b.run(vec![
            Event::PointerMoved(at),
            Event::PointerButton {
                pos: at,
                button: PointerButton::Primary,
                pressed: true,
                modifiers: Modifiers::NONE,
            },
        ]);
        for _ in 0..5 {
            b.run(vec![Event::PointerMoved(at + vec2(1.0, 0.0))]);
            assert_eq!(b.moved(), 0.0, "a dot moved with motion off");
            assert_eq!(b.dots(), still, "a dot moved with motion off");
        }
    }
}
