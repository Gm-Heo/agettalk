//! Screenshot masking (docs/design/agent-browser.md, step 5): every password input of the page
//! and every field the Bridge filled are painted over before a screenshot reaches an agent.
//!
//! The browser draws a password as dots already, but a filled **user name** is plain text, and a
//! page may turn a filled password input into a text input. So the caller asks the page (in an
//! isolated world, by the filled nodes' backend ids) where those fields are, captures a PNG, and
//! this module paints solid boxes over them. Only when there is something to mask: otherwise the
//! caller keeps its JPEG and nothing is decoded.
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

/// `png` with every box of `rects` painted over, as a new PNG (8-bit RGBA).
pub fn mask_png(png_bytes: &[u8], rects: &[MaskRect]) -> Result<Vec<u8>, MaskError> {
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
    for r in rects {
        paint(&mut rgba, w, h, r);
    }
    let mut out = Vec::with_capacity(png_bytes.len());
    {
        let mut enc = png::Encoder::new(&mut out, w, h);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut wr = enc.write_header().map_err(|_| MaskError::Encode)?;
        wr.write_image_data(&rgba).map_err(|_| MaskError::Encode)?;
        wr.finish().map_err(|_| MaskError::Encode)?;
    }
    Ok(out)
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
}
