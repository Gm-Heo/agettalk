//! The stippled hills and waves of the Mono Dusk look (`docs/design/ui-style.md`, "입자 질감" and
//! "인터랙티브 애니메이션"): where the dots are, and how they move away from the mouse and come
//! back. No egui and no clock: the GUI passes the time step and the pointer, and paints
//! [`Grain::points`].
//!
//! - The same size, shape and seed always give the same dots ([`Grain::new`]), at most
//!   [`MAX_POINTS`] of them.
//! - With motion on, the whole ridge undulates slowly like water ([`Grain::wave`], driven by the
//!   GUI's elapsed time): a travelling wave of a few pixels, under the pointer's push.
//! - Without the wave and at rest nothing moves and [`Grain::step`] asks for no frame: only a
//!   pointer that moves the dots, or dots on their way back, ask for one.
//! - With motion off ([`Grain::step`]'s or [`Grain::wave`]'s `motion`), the dots stay where they
//!   are drawn, and any that were moved are put back at once.
//! - Only for the home screen, empty lists and connection guides: never behind security texts,
//!   approvals, confirmation phrases or the emergency lock.

/// The most dots that one backdrop draws (the PC; phones draw fewer). The wave redraws every
/// dot on every frame, so few and fine.
pub const MAX_POINTS: usize = 1_500;

/// One dot per this many square logical pixels, before the cap.
pub const AREA_PER_POINT: f32 = 240.0;

/// The radius (logical px) around the pointer in which dots are pushed.
pub const PUSH_RADIUS: f32 = 64.0;

/// How far (logical px) a dot right at the pointer is pushed by hovering. A press pushes
/// [`PRESS_STRENGTH`] times as far.
pub const PUSH_DISTANCE: f32 = 14.0;
pub const PRESS_STRENGTH: f32 = 2.0;

/// The time constants (seconds) of following the pointer and of coming back (about five of
/// these and the dots are home).
pub const PUSH_TAU: f32 = 0.07;
pub const RETURN_TAU: f32 = 0.45;

/// Below this (logical px), a dot is home.
const HOME: f32 = 0.05;
/// Under the pointer, a step that moves no dot by more than this (logical px) asks for no
/// further frame.
const STILL: f32 = 0.01;
/// The shortest step: a frame that reports no time still moves the dots.
const MIN_DT: f32 = 1.0 / 240.0;

/// The idle wave: the seconds one crest takes to pass a point, and its length (logical px).
pub const WAVE_PERIOD: f64 = 3.0;
pub const WAVE_LENGTH: f32 = 360.0;
/// The idle wave's height (logical px): this share of the backdrop's height, within
/// [`WAVE_MIN`]..[`WAVE_MAX`].
const WAVE_SHARE: f32 = 0.035;
pub const WAVE_MIN: f32 = 2.5;
pub const WAVE_MAX: f32 = 5.0;
/// The sideways sway, as a share of the height.
const WAVE_SWAY: f32 = 0.35;
/// A second, slower and shorter swell running the other way, as a share of the first: the
/// surface never repeats exactly.
const SWELL: f32 = 0.35;
const SWELL_PERIOD: f64 = 5.0;
const SWELL_LENGTH: f32 = 210.0;
/// How far each dot's phase is off the wave's (radians): water, not a rigid sheet.
const PHASE_JITTER: f32 = 0.6;
/// How much each layer follows the wave: the far, faint layers less.
const LAYER_WAVE: [f32; 3] = [1.0, 0.8, 0.6];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrainShape {
    /// Rolling hills, dense under the ridge.
    Hills,
    /// A gentle wave, dense on both sides of the line.
    Wave,
}

/// Where the pointer is, in the backdrop's own coordinates, and how hard it pushes (1 for a
/// hover, [`PRESS_STRENGTH`] for a press).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Push {
    pub x: f32,
    pub y: f32,
    pub strength: f32,
}

/// One dot as it is drawn now: its position and its layer (0 near the ridge and brightest, 2
/// far and faintest).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Dot {
    pub x: f32,
    pub y: f32,
    pub layer: u8,
}

/// The dots of one backdrop.
#[derive(Debug, Clone)]
pub struct Grain {
    width: f32,
    height: f32,
    shape: GrainShape,
    seed: u64,
    /// Home positions and layers.
    home: Vec<Dot>,
    /// How far each dot is from home.
    moved: Vec<[f32; 2]>,
    /// No dot is away from home.
    still: bool,
    /// Each dot's phase offset in the idle wave (radians).
    phase: Vec<f32>,
    /// The idle wave's time (seconds), `None` with motion off or before [`Grain::wave`].
    wave_t: Option<f64>,
}

/// SplitMix64: small, fixed, and the same on every platform.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// In `[0, 1)`.
    fn unit(&mut self) -> f32 {
        // 24 bits: exactly representable in an f32.
        (self.next_u64() >> 40) as f32 / (1u64 << 24) as f32
    }
}

/// The ridge's height at `x` (both 0..1, 0 at the top).
fn ridge(shape: GrainShape, x: f32) -> f32 {
    use std::f32::consts::TAU;
    let (amp, base) = match shape {
        GrainShape::Hills => (0.14, 0.52),
        GrainShape::Wave => (0.08, 0.50),
    };
    let tilt = match shape {
        GrainShape::Hills => 0.10 * x,
        GrainShape::Wave => 0.0,
    };
    base + amp * (TAU * (1.1 * x + 0.15)).sin() + amp * 0.55 * (TAU * (2.6 * x + 0.55)).sin() - tilt
}

/// How many dots a backdrop of this size has: by area, at most [`MAX_POINTS`].
pub fn count_for(width: f32, height: f32) -> usize {
    if !(width > 0.0 && height > 0.0) {
        return 0;
    }
    let n = (width * height / AREA_PER_POINT).round();
    if n >= MAX_POINTS as f32 {
        MAX_POINTS
    } else {
        n as usize
    }
}

impl Grain {
    /// The dots of a `width` × `height` backdrop. The same arguments always give the same dots.
    pub fn new(width: f32, height: f32, shape: GrainShape, seed: u64) -> Self {
        let mut rng = Rng(seed);
        let tries = count_for(width, height);
        let mut home = Vec::with_capacity(tries);
        let spread = match shape {
            GrainShape::Hills => 0.13,
            GrainShape::Wave => 0.09,
        };
        for _ in 0..tries {
            let x = rng.unit();
            let ridge_y = ridge(shape, x) * height;
            // Below the ridge, dense near it and sparser further down; few above it.
            let u = rng.unit();
            let mut d = -(1.0 - u).ln() * height * spread;
            let flip = rng.unit();
            match shape {
                GrainShape::Wave if flip < 0.5 => d = -d,
                GrainShape::Hills if flip < 0.06 => d = -d * 0.4,
                GrainShape::Hills | GrainShape::Wave => {}
            }
            let y = ridge_y + d;
            if !(0.0..=height).contains(&y) {
                continue;
            }
            let k = d.abs() / height;
            let layer = if k < 0.035 {
                0
            } else if k < 0.11 {
                1
            } else {
                2
            };
            home.push(Dot {
                x: x * width,
                y,
                layer,
            });
        }
        let moved = vec![[0.0; 2]; home.len()];
        // From a stream of its own, so the dots are where they always were.
        let mut rng = Rng(seed ^ 0x5741_5645_5741_5645);
        let phase = (0..home.len())
            .map(|_| (rng.unit() * 2.0 - 1.0) * PHASE_JITTER)
            .collect();
        Grain {
            width,
            height,
            shape,
            seed,
            home,
            moved,
            still: true,
            phase,
            wave_t: None,
        }
    }

    /// Whether these are the dots of that backdrop (else make new ones).
    pub fn matches(&self, width: f32, height: f32, shape: GrainShape, seed: u64) -> bool {
        self.width == width && self.height == height && self.shape == shape && self.seed == seed
    }

    pub fn len(&self) -> usize {
        self.home.len()
    }

    pub fn is_empty(&self) -> bool {
        self.home.is_empty()
    }

    /// No dot is away from home.
    pub fn is_still(&self) -> bool {
        self.still
    }

    /// The dots where they are now: home, pushed, and on the idle wave.
    pub fn points(&self) -> impl Iterator<Item = Dot> + '_ {
        use std::f32::consts::TAU;
        // The wave's phase now, in turns, from f64 so a long-running app keeps its precision.
        let wave = self.wave_t.map(|t| {
            let amp = (self.height * WAVE_SHARE).clamp(WAVE_MIN, WAVE_MAX);
            let main = (t / WAVE_PERIOD).rem_euclid(1.0) as f32;
            let swell = (t / SWELL_PERIOD).rem_euclid(1.0) as f32;
            (amp, main, swell)
        });
        self.home
            .iter()
            .zip(&self.moved)
            .zip(&self.phase)
            .map(move |((h, m), ph)| {
                let (wx, wy) = match wave {
                    Some((amp, main, swell)) => {
                        let a = amp * LAYER_WAVE[usize::from(h.layer.min(2))];
                        let p = TAU * (h.x / WAVE_LENGTH - main) + ph;
                        // The swell runs the other way.
                        let q = TAU * (h.x / SWELL_LENGTH + swell) + ph * 0.5;
                        (
                            a * WAVE_SWAY * p.cos(),
                            a * (p.sin() + SWELL * q.sin()) / (1.0 + SWELL),
                        )
                    }
                    None => (0.0, 0.0),
                };
                Dot {
                    x: h.x + m[0] + wx,
                    y: h.y + m[1] + wy,
                    layer: h.layer,
                }
            })
    }

    /// Sets the idle wave to `time` (seconds since any fixed start: the GUI's elapsed time).
    /// Returns whether it wants frames: always with `motion` on (and dots to move), never with
    /// it off, which stops the wave and leaves the dots where they are drawn.
    pub fn wave(&mut self, time: f64, motion: bool) -> bool {
        if !motion || self.home.is_empty() || !time.is_finite() {
            self.wave_t = None;
            return false;
        }
        self.wave_t = Some(time);
        true
    }

    /// Whether the idle wave is moving the dots.
    pub fn is_waving(&self) -> bool {
        self.wave_t.is_some()
    }

    /// The farthest any dot has been pushed from home (logical px; the idle wave not counted).
    pub fn max_moved(&self) -> f32 {
        self.moved
            .iter()
            .map(|m| m[0].hypot(m[1]))
            .fold(0.0, f32::max)
    }

    /// Puts every dot back home.
    pub fn reset(&mut self) {
        self.moved.iter_mut().for_each(|m| *m = [0.0; 2]);
        self.still = true;
    }

    /// One step of `dt` seconds (clamped to 1/240..0.05). Dots near `push` move away from it, the
    /// others go back home. Returns whether another frame is needed: `false` at rest, when the
    /// dots have settled under a pointer that doesn't move, and always with `motion` off (the
    /// dots are put back home at once and stay there).
    pub fn step(&mut self, dt: f32, push: Option<Push>, motion: bool) -> bool {
        if !motion {
            self.wave_t = None;
            if !self.still {
                self.reset();
            }
            return false;
        }
        if push.is_none() && self.still {
            return false;
        }
        // Never zero: the dots on their way home always get closer.
        let dt = if dt.is_finite() {
            dt.clamp(MIN_DT, 0.05)
        } else {
            1.0 / 60.0
        };
        let follow = 1.0 - (-dt / PUSH_TAU).exp();
        let decay = (-dt / RETURN_TAU).exp();
        let r2 = PUSH_RADIUS * PUSH_RADIUS;
        let mut change: f32 = 0.0;
        let mut farthest: f32 = 0.0;
        for (h, m) in self.home.iter().zip(self.moved.iter_mut()) {
            let mut target = None;
            if let Some(p) = push {
                let (ox, oy) = (h.x - p.x, h.y - p.y);
                let d2 = ox * ox + oy * oy;
                if d2 < r2 {
                    let dist = d2.sqrt();
                    let f = (1.0 - dist / PUSH_RADIUS).powi(2) * PUSH_DISTANCE * p.strength;
                    target = Some(if dist > 1e-3 {
                        [ox / dist * f, oy / dist * f]
                    } else {
                        [0.0, -f]
                    });
                }
            }
            let next = match target {
                Some(t) => [m[0] + (t[0] - m[0]) * follow, m[1] + (t[1] - m[1]) * follow],
                None => [m[0] * decay, m[1] * decay],
            };
            change = change.max((next[0] - m[0]).abs() + (next[1] - m[1]).abs());
            *m = next;
            farthest = farthest.max(next[0].abs() + next[1].abs());
        }
        if push.is_none() && farthest < HOME {
            self.reset();
            return false;
        }
        self.still = farthest < HOME;
        // On the way home: frames until they are home. Under the pointer: frames until they
        // have settled (the next move of the mouse brings a frame of its own).
        push.is_none() || change > STILL
    }
}
