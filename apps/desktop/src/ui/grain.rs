//! The stippled backdrop (Mono Dusk): the dots of `admin_view::grain`, painted faintly with
//! egui's painter, pushed away by the mouse and drifting back.
//!
//! - Only on the home screen's head and in empty lists, and never while a dialog is open:
//!   never behind security texts, approvals, confirmation phrases or the emergency lock.
//! - With motion on, the dots undulate slowly like water (the idle wave), and a painted
//!   backdrop asks for frames about [`WAVE_FRAME`] apart while the window is seen (not
//!   minimized, hidden or in the background); hover pushes gently, a press pushes further, and a
//!   push asks for every frame until the dots are home.
//! - After [`REST_AFTER`] without any pointer or keyboard input the wave rests (the dots stop
//!   and no frame is asked for) until the next input.
//! - With motion off ([`super::motion`]) the dots are still, react to nothing and ask for no
//!   frame (the app's own 250 ms refresh is not this module's).
//! - Not in the accessibility tree: it is painted, not a widget, and senses only hover, so
//!   every widget over it still gets its clicks.
//! - Light: all the dots are one mesh of small soft squares, built into buffers kept from frame
//!   to frame.

use std::sync::Arc;
use std::time::Duration;

use admin_view::grain::{self, Grain, GrainShape, Push};
use eframe::egui::{self, Color32, Id, Mesh, Pos2, Rect, Sense, Shape, Ui, epaint::Vertex, pos2};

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

/// How far apart the idle wave's frames are (about 10 a second): each one redraws the whole
/// window, and the wave is slow enough (some 10 px a second) to stay smooth.
pub const WAVE_FRAME: Duration = Duration::from_millis(100);

/// How long without input before the idle wave rests.
pub const REST_AFTER: Duration = Duration::from_secs(30);

/// A backdrop's wave clock: it runs only while the wave does, so resting or being out of sight
/// never makes the dots jump.
#[derive(Debug, Clone, Copy)]
struct Clock {
    wave_time: f64,
    drawn_at: f64,
    input_at: f64,
}

/// Steps the clock of the backdrop `id`. Returns the wave's time and whether it rests.
fn wave_clock(ctx: &egui::Context, id: Id) -> (f64, bool) {
    let (now, input) = ctx.input(|i| (i.time, !i.events.is_empty() || i.pointer.any_down()));
    ctx.data_mut(|d| {
        let c = d.get_temp_mut_or_insert_with(id.with("clock"), || Clock {
            wave_time: 0.0,
            drawn_at: now,
            input_at: now,
        });
        let gap = now - c.drawn_at;
        c.drawn_at = now;
        // Shown again after not being drawn (another screen): that took input too.
        if input || gap > 1.0 {
            c.input_at = now;
        }
        let resting = now - c.input_at >= REST_AFTER.as_secs_f64();
        if !resting {
            c.wave_time += gap.clamp(0.0, 0.25);
        }
        (c.wave_time, resting)
    })
}

/// Half the side of a square as large as a disc of radius 1 (sqrt(pi) / 2): a dot drawn as a
/// square is as bright as the round one was.
const SQUARE_HALF: f32 = 0.886_227;

/// Whether the window is seen: not minimized, not hidden, and in front. Unknown counts as seen.
fn window_seen(ctx: &egui::Context) -> bool {
    ctx.input(|i| {
        let v = i.viewport();
        v.minimized != Some(true) && v.occluded != Some(true) && v.focused != Some(false)
    })
}

/// Adds one soft dot: a solid square of half side `inner` inside a ring that fades out to half
/// side `outer` (the anti-aliasing), 8 vertices and 10 triangles.
fn add_dot(mesh: &mut Mesh, at: Pos2, inner: f32, outer: f32, color: Color32) {
    let base = mesh.vertices.len() as u32;
    for (h, c) in [(inner, color), (outer, Color32::TRANSPARENT)] {
        for (dx, dy) in [(-h, -h), (h, -h), (h, h), (-h, h)] {
            mesh.vertices.push(Vertex {
                pos: pos2(at.x + dx, at.y + dy),
                uv: egui::epaint::WHITE_UV,
                color: c,
            });
        }
    }
    // The solid middle.
    mesh.indices
        .extend_from_slice(&[base, base + 1, base + 2, base, base + 2, base + 3]);
    // The fading ring, one side at a time.
    for k in 0..4 {
        let (i0, i1) = (base + k, base + (k + 1) % 4);
        let (o0, o1) = (i0 + 4, i1 + 4);
        mesh.indices.extend_from_slice(&[i0, o0, o1, i0, o1, i1]);
    }
}

/// Steps the dots of the backdrop `id` over `rect` and returns their shapes, to be painted
/// behind what is drawn over the backdrop (see [`paint_behind`]). With motion on and the window
/// seen, asks for the idle wave's next frame [`WAVE_FRAME`] later, and for the very next one
/// while pushed dots move; with motion off, for none.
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
    let dt = ctx.input(|i| i.stable_dt);
    let (time, resting) = wave_clock(&ctx, id);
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
    // The anti-aliasing ring: one physical pixel, half inside the dot and half outside.
    let feather = 0.5 / ctx.pixels_per_point().max(0.1);
    let sizes = LAYERS.map(|(_, r)| {
        let half = r * SQUARE_HALF;
        ((half - feather).max(0.0), half + feather)
    });
    let (w, h) = (rect.width(), rect.height());
    let mesh_id = id.with("mesh");
    let (needs_frame, waving, mesh) = ctx.data_mut(|d| {
        // Last frame's mesh, painted and dropped by now: its buffers are reused.
        let mut mesh: Arc<Mesh> = d.remove_temp(mesh_id).unwrap_or_default();
        let g = d.get_temp_mut_or_insert_with(id, || Grain::new(w, h, look.shape, look.seed));
        if !g.matches(w, h, look.shape, look.seed) {
            *g = Grain::new(w, h, look.shape, look.seed);
        }
        let needs_frame = g.step(dt, push, motion);
        let waving = g.wave(time, motion);
        let m = Arc::make_mut(&mut mesh);
        m.clear();
        m.reserve_vertices(g.len() * 8);
        m.reserve_triangles(g.len() * 10);
        for dot in g.points() {
            let at = pos2(rect.left() + dot.x, rect.top() + dot.y);
            if !rect.contains(at) {
                continue;
            }
            let layer = usize::from(dot.layer.min(2));
            let (inner, outer) = sizes[layer];
            add_dot(m, at, inner, outer, colors[layer]);
        }
        d.insert_temp(mesh_id, Arc::clone(&mesh));
        (needs_frame, waving, mesh)
    });
    if needs_frame {
        ctx.request_repaint();
    } else if waving && !resting && window_seen(&ctx) {
        ctx.request_repaint_after(WAVE_FRAME);
    }
    if mesh.is_empty() {
        Vec::new()
    } else {
        vec![Shape::Mesh(mesh)]
    }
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

    use super::{Look, REST_AFTER, WAVE_FRAME, paint_behind, reserve};
    use admin_view::grain::{Grain, GrainShape};

    struct Backdrop {
        ctx: egui::Context,
        time: f64,
        /// What the system says about the window.
        window: egui::ViewportInfo,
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
            Backdrop {
                ctx,
                time: 0.0,
                window: egui::ViewportInfo::default(),
            }
        }

        /// One frame with only the backdrop. Returns how soon egui was asked for another frame
        /// (`Duration::MAX`: never).
        fn run(&mut self, events: Vec<Event>) -> Duration {
            self.time += 1.0 / 60.0;
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(400.0, 200.0))),
                time: Some(self.time),
                events,
                viewports: std::iter::once((ViewportId::ROOT, self.window.clone())).collect(),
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
            assert!(
                throttled(delay),
                "frame {i}: asked for a frame in {delay:?}"
            );
            let now = b.dots();
            assert_ne!(now, before, "frame {i}: the idle wave moved no dot");
            before = now;
        }
        // The wave is not a push.
        assert_eq!(b.moved(), 0.0);
    }

    #[test]
    fn the_wave_asks_for_no_frame_while_the_window_is_not_seen() {
        let mut b = Backdrop::new(true);
        b.run(Vec::new());
        b.run(Vec::new());
        assert!(throttled(b.run(Vec::new())));
        for (what, window) in [
            (
                "minimized",
                egui::ViewportInfo {
                    minimized: Some(true),
                    ..Default::default()
                },
            ),
            (
                "in the background",
                egui::ViewportInfo {
                    focused: Some(false),
                    ..Default::default()
                },
            ),
            (
                "hidden",
                egui::ViewportInfo {
                    occluded: Some(true),
                    ..Default::default()
                },
            ),
        ] {
            b.window = window;
            assert_eq!(
                b.run(Vec::new()),
                Duration::MAX,
                "{what}: asked for a frame"
            );
        }
        // Back in front: the wave goes on.
        b.window = egui::ViewportInfo {
            focused: Some(true),
            ..Default::default()
        };
        assert!(throttled(b.run(Vec::new())));
        // A drawn backdrop is one mesh.
        let mesh = b
            .ctx
            .data(|d| d.get_temp::<std::sync::Arc<egui::Mesh>>(id().with("mesh")));
        assert!(mesh.is_some_and(|m| !m.is_empty()), "no mesh");
    }

    #[test]
    fn the_wave_rests_without_input_and_goes_on_at_the_next() {
        let mut b = Backdrop::new(true);
        b.run(Vec::new());
        b.run(Vec::new());
        // Frames a wave apart, as the app draws them, until past the rest time.
        for _ in 0..(REST_AFTER.as_millis() / 250 + 2) {
            b.time += 0.25 - 1.0 / 60.0;
            b.run(Vec::new());
        }
        let still = b.dots();
        b.time += 0.25;
        assert_eq!(
            b.run(Vec::new()),
            Duration::MAX,
            "at rest: asked for a frame"
        );
        assert_eq!(b.dots(), still, "at rest: a dot moved");
        // Input elsewhere in the window wakes it.
        b.run(vec![Event::PointerMoved(pos2(10.0, 180.0))]);
        // (egui itself asks for a frame or two after input.)
        b.run(Vec::new());
        b.run(Vec::new());
        assert!(throttled(b.run(Vec::new())));
        assert_ne!(b.dots(), still);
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
