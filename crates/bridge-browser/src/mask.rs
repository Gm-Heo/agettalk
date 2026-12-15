//! Screenshot masking (docs/design/agent-browser.md, step 5): every password input of the page
//! and every field the Bridge filled are painted over before a screenshot reaches an agent.
//!
//! The browser draws a password as dots already, but a filled **user name** is plain text, and a
//! page may turn a filled password input into a text input. So the caller asks the page (in an
//! isolated world, by the filled nodes' backend ids) where those fields are, captures a PNG, and
//! this module paints solid boxes over them. Only when there is something to mask: otherwise the
//! caller keeps its JPEG and nothing is decoded.
//!
//! The live view (step 6) uses the same boxes on a PNG capture of the view and sends a JPEG
//! ([`masked_jpeg`]: paint, then scale, then encode with [`crate::jpeg`]).
//!
//! Pure, no I/O. The boxes are in the screenshot's pixels (CSS pixels at device scale 1).

/// A box to paint, in pixels (may reach past the image; it is clipped).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MaskRect {
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
}

/// The paint colour (opaque dark grey, so a masked box is visibly masked).
const FILL: [u8; 4] = [0x30, 0x30, 0x30, 0xff];
/// Largest PNG accepted (pixels): far above a 1280x720 viewport.
const MAX_PIXELS: u64 = 4096 * 4096;
/// Extra pixels around each box (focus rings, anti-aliased edges).
const PAD: f64 = 2.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MaskError {
    #[error("the screenshot could not be read")]
    Decode,
    #[error("the screenshot could not be written")]
    Encode,
}

/// An 8-bit RGBA image (`px.len() == w * h * 4`).
#[derive(Clone, PartialEq, Eq)]
pub struct Rgba {
    pub w: u32,
    pub h: u32,
    pub px: Vec<u8>,
}

impl std::fmt::Debug for Rgba {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Rgba({}x{})", self.w, self.h)
    }
}

/// `png` with every box of `rects` painted over, as a new PNG (8-bit RGBA).
pub fn mask_png(png_bytes: &[u8], rects: &[MaskRect]) -> Result<Vec<u8>, MaskError> {
    let mut img = decode_png(png_bytes)?;
    paint_all(&mut img, rects);
    let mut out = Vec::with_capacity(png_bytes.len());
    {
        let mut enc = png::Encoder::new(&mut out, img.w, img.h);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut wr = enc.write_header().map_err(|_| MaskError::Encode)?;
        wr.write_image_data(&img.px).map_err(|_| MaskError::Encode)?;
        wr.finish().map_err(|_| MaskError::Encode)?;
    }
    Ok(out)
}

/// Every box of `rects` painted over in `img` (pixels; clipped).
pub fn paint_all(img: &mut Rgba, rects: &[MaskRect]) {
    for r in rects {
        paint(&mut img.px, img.w, img.h, r);
    }
}

/// The live view's masked frame (design step 6): `png` (a 1:1 capture of the view, CSS pixels
/// at device scale 1) with `rects` painted over, scaled down to at most `max_width` pixels wide
/// and encoded as a baseline JPEG of at most `max_bytes`: the quality is lowered first
/// (`quality`, 35, 20), then the width (×3/4 each step, not below 320). `None`: it does not fit
/// (the frame is dropped, never sent unmasked). Masking happens **before** any scaling or
/// encoding, so no unmasked pixel reaches the output.
pub fn masked_jpeg(
    png_bytes: &[u8],
    rects: &[MaskRect],
    max_width: u32,
    quality: u8,
    max_bytes: usize,
) -> Result<Option<(Vec<u8>, u32, u32)>, MaskError> {
    let mut img = decode_png(png_bytes)?;
    paint_all(&mut img, rects);
    let mut width = max_width.min(img.w).max(1);
    loop {
        let scaled = downscale(&img, width);
        for q in [quality, 35, 20] {
            if q > quality {
                continue;
            }
            let j = crate::jpeg::encode(&scaled, q).map_err(|_| MaskError::Encode)?;
            if j.len() <= max_bytes {
                return Ok(Some((j, scaled.w, scaled.h)));
            }
        }
        if width <= 320 {
            return Ok(None);
        }
        width = (width * 3 / 4).max(320);
    }
}

/// `img` scaled to `width` pixels wide (aspect kept, at least 1x1) by averaging each output
/// pixel's source area. Never larger than the source.
pub fn downscale(img: &Rgba, width: u32) -> Rgba {
    if width >= img.w || img.w == 0 || img.h == 0 {
        return img.clone();
    }
    let w = width.max(1);
    let h = ((u64::from(img.h) * u64::from(w) / u64::from(img.w)) as u32).max(1);
    let mut px = vec![0u8; w as usize * h as usize * 4];
    let (sw, sh) = (img.w as usize, img.h as usize);
    for y in 0..h as usize {
        let y0 = y * sh / h as usize;
        let y1 = ((y + 1) * sh / h as usize).max(y0 + 1).min(sh);
        for x in 0..w as usize {
            let x0 = x * sw / w as usize;
            let x1 = ((x + 1) * sw / w as usize).max(x0 + 1).min(sw);
            let mut acc = [0u32; 4];
            for sy in y0..y1 {
                let row = &img.px[(sy * sw + x0) * 4..(sy * sw + x1) * 4];
                for p in row.as_chunks::<4>().0 {
                    for c in 0..4 {
                        acc[c] += u32::from(p[c]);
                    }
                }
            }
            let n = ((y1 - y0) * (x1 - x0)) as u32;
            let d = &mut px[(y * w as usize + x) * 4..][..4];
            for c in 0..4 {
                d[c] = ((acc[c] + n / 2) / n) as u8;
            }
        }
    }
    Rgba { w, h, px }
}

/// A PNG as 8-bit RGBA (palette, grey and 16-bit images converted).
pub fn decode_png(png_bytes: &[u8]) -> Result<Rgba, MaskError> {
    let mut dec = png::Decoder::new(std::io::Cursor::new(png_bytes));
    // Palette, 16-bit and grey images come out as 8-bit RGB(A) or grey.
    dec.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = dec.read_info().map_err(|_| MaskError::Decode)?;
    let (w, h) = {
        let i = reader.info();
        (i.width, i.height)
    };
    if u64::from(w) * u64::from(h) > MAX_PIXELS {
        return Err(MaskError::Decode);
    }
    let size = reader.output_buffer_size().ok_or(MaskError::Decode)?;
    let mut buf = vec![0u8; size];
    let frame = reader.next_frame(&mut buf).map_err(|_| MaskError::Decode)?;
    let channels = match frame.color_type {
        png::ColorType::Rgba => 4,
        png::ColorType::Rgb => 3,
        png::ColorType::GrayscaleAlpha => 2,
        png::ColorType::Grayscale => 1,
        png::ColorType::Indexed => return Err(MaskError::Decode),
    };
    if frame.bit_depth != png::BitDepth::Eight {
        return Err(MaskError::Decode);
    }
    let stride = frame.line_size;
    // Always written back as RGBA.
    let mut rgba = vec![0u8; w as usize * h as usize * 4];
    for y in 0..h as usize {
        for x in 0..w as usize {
            let s = &buf[y * stride + x * channels..][..channels];
            let d = &mut rgba[(y * w as usize + x) * 4..][..4];
            match channels {
                4 => d.copy_from_slice(s),
                3 => {
                    d[..3].copy_from_slice(s);
                    d[3] = 0xff;
                }
                2 => d.copy_from_slice(&[s[0], s[0], s[0], s[1]]),
                _ => d.copy_from_slice(&[s[0], s[0], s[0], 0xff]),
            }
        }
    }
    Ok(Rgba { w, h, px: rgba })
}

fn paint(rgba: &mut [u8], w: u32, h: u32, r: &MaskRect) {
    if !(r.x.is_finite() && r.y.is_finite() && r.w.is_finite() && r.h.is_finite()) {
        return;
    }
    let clamp = |v: f64, max: u32| v.clamp(0.0, f64::from(max)) as u32;
    let (x0, y0) = (clamp((r.x - PAD).floor(), w), clamp((r.y - PAD).floor(), h));
    let (x1, y1) = (
        clamp((r.x + r.w + PAD).ceil(), w),
        clamp((r.y + r.h + PAD).ceil(), h),
    );
    for y in y0..y1 {
        for x in x0..x1 {
            let i = (y as usize * w as usize + x as usize) * 4;
            rgba[i..i + 4].copy_from_slice(&FILL);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png_of(w: u32, h: u32, color: png::ColorType, px: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut e = png::Encoder::new(&mut out, w, h);
        e.set_color(color);
        e.set_depth(png::BitDepth::Eight);
        let mut wr = e.write_header().unwrap();
        wr.write_image_data(px).unwrap();
        wr.finish().unwrap();
        out
    }

    fn decode(b: &[u8]) -> (u32, u32, Vec<u8>) {
        let mut r = png::Decoder::new(std::io::Cursor::new(b))
            .read_info()
            .unwrap();
        let mut buf = vec![0; r.output_buffer_size().unwrap()];
        let f = r.next_frame(&mut buf).unwrap();
        assert_eq!(f.color_type, png::ColorType::Rgba);
        (f.width, f.height, buf)
    }

    #[test]
    fn boxes_are_painted_and_the_rest_is_kept() {
        let (w, h) = (20u32, 10u32);
        let src = png_of(w, h, png::ColorType::Rgb, &vec![0xff; (w * h * 3) as usize]);
        let rect = MaskRect {
            x: 5.0,
            y: 3.0,
            w: 4.0,
            h: 2.0,
        };
        let out = mask_png(&src, &[rect]).unwrap();
        let (ow, oh, px) = decode(&out);
        assert_eq!((ow, oh), (w, h));
        let at = |x: u32, y: u32| &px[((y * w + x) * 4) as usize..][..4];
        assert_eq!(at(6, 4), &FILL, "inside");
        assert_eq!(at(3, 1), &FILL, "the pad");
        assert_eq!(at(0, 0), &[0xff, 0xff, 0xff, 0xff], "outside");
        assert_eq!(at(19, 9), &[0xff, 0xff, 0xff, 0xff], "outside");
    }

    #[test]
    fn boxes_past_the_edge_are_clipped_and_bad_numbers_ignored() {
        let src = png_of(4, 4, png::ColorType::Rgba, &[0x10; 64]);
        let out = mask_png(
            &src,
            &[
                MaskRect {
                    x: -50.0,
                    y: -50.0,
                    w: 1e9,
                    h: 1e9,
                },
                MaskRect {
                    x: f64::NAN,
                    y: 0.0,
                    w: 1.0,
                    h: 1.0,
                },
            ],
        )
        .unwrap();
        let (_, _, px) = decode(&out);
        assert!(px.chunks(4).all(|p| p == FILL));
        assert_eq!(mask_png(b"not a png", &[]), Err(MaskError::Decode));
    }

    fn noise(w: u32, h: u32) -> Vec<u8> {
        let mut s: u32 = 0x1234_5678;
        (0..w * h * 3)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 17;
                s ^= s << 5;
                s as u8
            })
            .collect()
    }

    #[test]
    fn downscale_averages_and_keeps_the_aspect() {
        let img = Rgba {
            w: 4,
            h: 2,
            px: [[0u8, 0, 0, 255], [255, 255, 255, 255]]
                .iter()
                .cycle()
                .take(8)
                .flatten()
                .copied()
                .collect(),
        };
        let d = downscale(&img, 2);
        assert_eq!((d.w, d.h), (2, 1));
        assert!(d.px.chunks(4).all(|p| p == [128, 128, 128, 255]));
        assert_eq!(downscale(&img, 10), img, "never larger");
    }

    /// The live view's frame: a fully masked capture gives exactly the JPEG of a plain masked
    /// image (no pixel of the page survives), at the asked width, within the byte limit.
    #[test]
    fn masked_frames_hold_nothing_of_the_masked_area() {
        let (w, h) = (64u32, 36u32);
        let src = png_of(w, h, png::ColorType::Rgb, &noise(w, h));
        let all = MaskRect {
            x: 0.0,
            y: 0.0,
            w: 64.0,
            h: 36.0,
        };
        let (j, jw, jh) = masked_jpeg(&src, &[all], 32, 50, 1 << 20).unwrap().unwrap();
        assert_eq!((jw, jh), (32, 18));
        assert_eq!(&j[..3], &[0xff, 0xd8, 0xff]);
        let plain = Rgba {
            w: 32,
            h: 18,
            px: FILL.repeat(32 * 18),
        };
        assert_eq!(j, crate::jpeg::encode(&plain, 50).unwrap());
        // Unmasked noise differs.
        let (u, _, _) = masked_jpeg(&src, &[], 32, 50, 1 << 20).unwrap().unwrap();
        assert_ne!(u, j);
    }

    #[test]
    fn masked_frames_shrink_to_fit_or_are_dropped() {
        let (w, h) = (640u32, 360u32);
        let src = png_of(w, h, png::ColorType::Rgb, &noise(w, h));
        let big = masked_jpeg(&src, &[], 640, 50, 1 << 24).unwrap().unwrap();
        let limit = big.0.len() / 3;
        let (j, jw, _) = masked_jpeg(&src, &[], 640, 50, limit).unwrap().unwrap();
        assert!(j.len() <= limit);
        assert!(jw <= 640);
        // Nothing fits in 100 bytes: dropped, never sent unmasked or oversized.
        assert_eq!(masked_jpeg(&src, &[], 640, 50, 100).unwrap(), None);
        assert_eq!(
            masked_jpeg(b"not a png", &[], 640, 50, 100),
            Err(MaskError::Decode)
        );
    }
}
