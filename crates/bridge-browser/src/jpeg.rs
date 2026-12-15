//! A small baseline JPEG encoder (design `agent-browser.md` step 6): the live view's masked
//! frames are painted over in RGBA ([`crate::mask`]) and must leave the Bridge as JPEG, and no
//! JPEG codec is in the dependency tree. Encoder only (the Bridge never decodes a JPEG: a frame
//! that needs a mask is captured as PNG).
//!
//! Baseline sequential DCT, 8-bit, three components (YCbCr, JFIF), no subsampling (4:4:4), the
//! standard quantisation tables of ITU-T T.81 Annex K scaled by quality like libjpeg, and the
//! standard Huffman tables of Annex K.3. Pure, no I/O, no `unsafe`.

use crate::mask::Rgba;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum JpegError {
    #[error("the image size is not supported")]
    Size,
}

/// Largest side accepted (far above the 1280x720 view).
const MAX_SIDE: u32 = 8192;

/// Zigzag position → natural (row-major) index.
const ZIGZAG: [usize; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20,
    13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59,
    52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

/// Annex K.1, natural order.
const LUMA_Q: [u16; 64] = [
    16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57, 69, 56,
    14, 17, 22, 29, 51, 87, 80, 62, 18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113,
    92, 49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99,
];

/// Annex K.2, natural order.
const CHROMA_Q: [u16; 64] = [
    17, 18, 24, 47, 99, 99, 99, 99, 18, 21, 26, 66, 99, 99, 99, 99, 24, 26, 56, 99, 99, 99, 99, 99,
    47, 66, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
];

// Annex K.3: code counts per length 1..16, then the symbols.
const DC_LUMA_BITS: [u8; 16] = [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0];
const DC_CHROMA_BITS: [u8; 16] = [0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0];
const DC_VALS: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
const AC_LUMA_BITS: [u8; 16] = [0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 0x7d];
const AC_LUMA_VALS: [u8; 162] = [
    0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07,
    0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xa1, 0x08, 0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52, 0xd1, 0xf0,
    0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0a, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2a, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
    0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69,
    0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
    0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
    0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5,
    0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2,
    0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8,
    0xf9, 0xfa,
];
const AC_CHROMA_BITS: [u8; 16] = [0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 0x77];
const AC_CHROMA_VALS: [u8; 162] = [
    0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61, 0x71,
    0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91, 0xa1, 0xb1, 0xc1, 0x09, 0x23, 0x33, 0x52, 0xf0,
    0x15, 0x62, 0x72, 0xd1, 0x0a, 0x16, 0x24, 0x34, 0xe1, 0x25, 0xf1, 0x17, 0x18, 0x19, 0x1a, 0x26,
    0x27, 0x28, 0x29, 0x2a, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
    0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
    0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5,
    0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3,
    0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda,
    0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8,
    0xf9, 0xfa,
];

/// A Huffman table as (code, length) per symbol.
struct Huff {
    code: [u16; 256],
    len: [u8; 256],
}

impl Huff {
    /// The canonical codes of T.81 Annex C.
    fn new(bits: &[u8; 16], vals: &[u8]) -> Self {
        let mut h = Huff {
            code: [0; 256],
            len: [0; 256],
        };
        let mut code: u16 = 0;
        let mut k = 0;
        for (i, &n) in bits.iter().enumerate() {
            for _ in 0..n {
                let s = usize::from(vals[k]);
                h.code[s] = code;
                h.len[s] = (i + 1) as u8;
                code += 1;
                k += 1;
            }
            code <<= 1;
        }
        h
    }
}

/// libjpeg's quality scaling of a base table (natural order).
fn scaled(base: &[u16; 64], quality: u8) -> [u16; 64] {
    let q = u32::from(quality.clamp(1, 100));
    let scale = if q < 50 { 5000 / q } else { 200 - 2 * q };
    let mut out = [0u16; 64];
    for (o, &b) in out.iter_mut().zip(base) {
        *o = ((u32::from(b) * scale + 50) / 100).clamp(1, 255) as u16;
    }
    out
}

struct BitWriter {
    out: Vec<u8>,
    acc: u32,
    n: u32,
}

impl BitWriter {
    fn put(&mut self, code: u16, len: u8) {
        if len == 0 {
            return;
        }
        let len = u32::from(len);
        self.acc = (self.acc << len) | (u32::from(code) & ((1 << len) - 1));
        self.n += len;
        while self.n >= 8 {
            let b = (self.acc >> (self.n - 8)) as u8;
            self.out.push(b);
            if b == 0xff {
                // Byte stuffing.
                self.out.push(0);
            }
            self.n -= 8;
        }
        self.acc &= (1 << self.n) - 1;
    }

    /// Pad the last byte with one bits.
    fn flush(&mut self) {
        if self.n > 0 {
            let pad = 8 - self.n;
            self.put(((1u32 << pad) - 1) as u16, pad as u8);
        }
    }
}

/// The bit category of `v` and its appended bits (T.81 F.1.2.1).
fn category(v: i32) -> (u8, u16) {
    let a = v.unsigned_abs();
    let size = (32 - a.leading_zeros()) as u8;
    let bits = if v < 0 {
        (v - 1) as u32 & ((1u32 << size) - 1)
    } else {
        v as u32
    };
    (size, bits as u16)
}

/// The 2D forward DCT of one level-shifted block, scaled as in T.81 A.3.3.
fn fdct(block: &[f32; 64], cos: &[[f32; 8]; 8]) -> [f32; 64] {
    let mut tmp = [0f32; 64];
    // Rows.
    for y in 0..8 {
        for u in 0..8 {
            let mut s = 0.0;
            for x in 0..8 {
                s += block[y * 8 + x] * cos[u][x];
            }
            tmp[y * 8 + u] = s;
        }
    }
    let mut out = [0f32; 64];
    // Columns.
    for u in 0..8 {
        for v in 0..8 {
            let mut s = 0.0;
            for y in 0..8 {
                s += tmp[y * 8 + u] * cos[v][y];
            }
            out[v * 8 + u] = s;
        }
    }
    out
}

/// `cos[u][x] = C(u)/2 * cos((2x+1)uπ/16)`, so a row pass then a column pass is the T.81 DCT.
fn cos_table() -> [[f32; 8]; 8] {
    let mut t = [[0f32; 8]; 8];
    for (u, row) in t.iter_mut().enumerate() {
        let c = if u == 0 {
            std::f64::consts::FRAC_1_SQRT_2
        } else {
            1.0
        };
        for (x, v) in row.iter_mut().enumerate() {
            *v = (c / 2.0 * (((2 * x + 1) as f64) * (u as f64) * std::f64::consts::PI / 16.0).cos())
                as f32;
        }
    }
    t
}

fn marker(out: &mut Vec<u8>, m: u8, body: &[u8]) {
    out.extend_from_slice(&[0xff, m]);
    let len = (body.len() + 2) as u16;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
}

/// `img` as a baseline JPEG at `quality` (1..=100). The alpha channel is ignored.
pub fn encode(img: &Rgba, quality: u8) -> Result<Vec<u8>, JpegError> {
    let (w, h) = (img.w, img.h);
    if w == 0 || h == 0 || w > MAX_SIDE || h > MAX_SIDE || img.px.len() != (w * h * 4) as usize {
        return Err(JpegError::Size);
    }
    let qy = scaled(&LUMA_Q, quality);
    let qc = scaled(&CHROMA_Q, quality);
    let mut out = Vec::with_capacity((w * h / 4) as usize + 1024);
    out.extend_from_slice(&[0xff, 0xd8]);
    marker(
        &mut out,
        0xe0,
        &[b'J', b'F', b'I', b'F', 0, 1, 1, 0, 0, 1, 0, 1, 0, 0],
    );
    for (id, q) in [(0u8, &qy), (1u8, &qc)] {
        let mut b = vec![id];
        b.extend(ZIGZAG.iter().map(|&n| q[n] as u8));
        marker(&mut out, 0xdb, &b);
    }
    let mut sof = vec![8];
    sof.extend_from_slice(&(h as u16).to_be_bytes());
    sof.extend_from_slice(&(w as u16).to_be_bytes());
    sof.extend_from_slice(&[3, 1, 0x11, 0, 2, 0x11, 1, 3, 0x11, 1]);
    marker(&mut out, 0xc0, &sof);
    for (class_id, bits, vals) in [
        (0x00u8, &DC_LUMA_BITS, &DC_VALS[..]),
        (0x10, &AC_LUMA_BITS, &AC_LUMA_VALS[..]),
        (0x01, &DC_CHROMA_BITS, &DC_VALS[..]),
        (0x11, &AC_CHROMA_BITS, &AC_CHROMA_VALS[..]),
    ] {
        let mut b = vec![class_id];
        b.extend_from_slice(bits);
        b.extend_from_slice(vals);
        marker(&mut out, 0xc4, &b);
    }
    marker(&mut out, 0xda, &[3, 1, 0x00, 2, 0x11, 3, 0x11, 0, 63, 0]);
    let tables = [
        (
            Huff::new(&DC_LUMA_BITS, &DC_VALS),
            Huff::new(&AC_LUMA_BITS, &AC_LUMA_VALS),
            qy,
        ),
        (
            Huff::new(&DC_CHROMA_BITS, &DC_VALS),
            Huff::new(&AC_CHROMA_BITS, &AC_CHROMA_VALS),
            qc,
        ),
        (
            Huff::new(&DC_CHROMA_BITS, &DC_VALS),
            Huff::new(&AC_CHROMA_BITS, &AC_CHROMA_VALS),
            qc,
        ),
    ];
    let cos = cos_table();
    let mut bw = BitWriter { out, acc: 0, n: 0 };
    let mut prev_dc = [0i32; 3];
    let (wu, hu) = (w as usize, h as usize);
    for by in (0..hu).step_by(8) {
        for bx in (0..wu).step_by(8) {
            // The block's three planes, edge pixels repeated past the image.
            let mut planes = [[0f32; 64]; 3];
            for y in 0..8 {
                let sy = (by + y).min(hu - 1);
                for x in 0..8 {
                    let sx = (bx + x).min(wu - 1);
                    let p = &img.px[(sy * wu + sx) * 4..][..3];
                    let (r, g, b) = (f32::from(p[0]), f32::from(p[1]), f32::from(p[2]));
                    let i = y * 8 + x;
                    planes[0][i] = 0.299 * r + 0.587 * g + 0.114 * b - 128.0;
                    planes[1][i] = -0.168_736 * r - 0.331_264 * g + 0.5 * b;
                    planes[2][i] = 0.5 * r - 0.418_688 * g - 0.081_312 * b;
                }
            }
            for c in 0..3 {
                let (dc_h, ac_h, q) = &tables[c];
                let f = fdct(&planes[c], &cos);
                let mut zz = [0i32; 64];
                for (k, &n) in ZIGZAG.iter().enumerate() {
                    // In range for the tables (a DC difference stays within 11 bits).
                    zz[k] = ((f[n] / f32::from(q[n])).round() as i32).clamp(-1023, 1023);
                }
                let diff = zz[0] - prev_dc[c];
                prev_dc[c] = zz[0];
                let (s, bits) = category(diff);
                bw.put(dc_h.code[usize::from(s)], dc_h.len[usize::from(s)]);
                bw.put(bits, s);
                let mut run = 0u8;
                for &v in &zz[1..] {
                    if v == 0 {
                        run += 1;
                        continue;
                    }
                    while run >= 16 {
                        bw.put(ac_h.code[0xf0], ac_h.len[0xf0]);
                        run -= 16;
                    }
                    let (s, bits) = category(v);
                    let sym = usize::from((run << 4) | s);
                    bw.put(ac_h.code[sym], ac_h.len[sym]);
                    bw.put(bits, s);
                    run = 0;
                }
                if run > 0 {
                    bw.put(ac_h.code[0], ac_h.len[0]);
                }
            }
        }
    }
    bw.flush();
    let mut out = bw.out;
    out.extend_from_slice(&[0xff, 0xd9]);
    Ok(out)
}

/// The (width, height) of a JPEG from its frame header (any SOF marker), walking the segments
/// before the scan. `None`: not a JPEG, or no frame header before the scan.
pub fn dimensions(j: &[u8]) -> Option<(u32, u32)> {
    if j.len() < 4 || j[..2] != [0xff, 0xd8] {
        return None;
    }
    let mut i = 2;
    while i + 4 <= j.len() {
        if j[i] != 0xff {
            return None;
        }
        let m = j[i + 1];
        if m == 0xff {
            // Fill byte.
            i += 1;
            continue;
        }
        let len = usize::from(u16::from_be_bytes([j[i + 2], j[i + 3]]));
        if len < 2 {
            return None;
        }
        let sof = matches!(m, 0xc0..=0xcf) && !matches!(m, 0xc4 | 0xc8 | 0xcc);
        if sof {
            let b = j.get(i + 4..i + 9)?;
            let h = u32::from(u16::from_be_bytes([b[1], b[2]]));
            let w = u32::from(u16::from_be_bytes([b[3], b[4]]));
            return (w > 0 && h > 0).then_some((w, h));
        }
        if m == 0xda || m == 0xd9 {
            return None;
        }
        i += 2 + len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn dimensions_are_read_from_the_frame_header() {
        let px = vec![200u8; 19 * 7 * 4];
        let j = encode(&Rgba { w: 19, h: 7, px }, 50).unwrap();
        assert_eq!(dimensions(&j), Some((19, 7)));
        assert_eq!(dimensions(b"\x89PNG\r\n\x1a\n"), None);
        assert_eq!(dimensions(&j[..20]), None);
        assert_eq!(dimensions(&[0xff, 0xd8, 0xff, 0xda, 0, 2]), None);
    }

    fn every_ac_symbol() -> HashSet<u8> {
        let mut s: HashSet<u8> = [0x00, 0xf0].into_iter().collect();
        for run in 0..16u8 {
            for size in 1..=10u8 {
                s.insert((run << 4) | size);
            }
        }
        s
    }

    /// The tables were typed in: each AC table holds every (run, size) symbol exactly once,
    /// the counts add up, and the codes are a complete prefix code without an all-ones code.
    #[test]
    fn huffman_tables_are_the_standard_ones() {
        for (bits, vals) in [
            (&AC_LUMA_BITS, &AC_LUMA_VALS[..]),
            (&AC_CHROMA_BITS, &AC_CHROMA_VALS[..]),
        ] {
            assert_eq!(
                bits.iter().map(|&b| usize::from(b)).sum::<usize>(),
                vals.len()
            );
            let set: HashSet<u8> = vals.iter().copied().collect();
            assert_eq!(set.len(), vals.len(), "no symbol twice");
            assert_eq!(set, every_ac_symbol());
        }
        for (bits, vals) in [(&DC_LUMA_BITS, &DC_VALS), (&DC_CHROMA_BITS, &DC_VALS)] {
            assert_eq!(
                bits.iter().map(|&b| usize::from(b)).sum::<usize>(),
                vals.len()
            );
        }
        for (bits, vals) in [
            (&DC_LUMA_BITS, &DC_VALS[..]),
            (&DC_CHROMA_BITS, &DC_VALS[..]),
            (&AC_LUMA_BITS, &AC_LUMA_VALS[..]),
            (&AC_CHROMA_BITS, &AC_CHROMA_VALS[..]),
        ] {
            let h = Huff::new(bits, vals);
            let codes: Vec<(u16, u8)> = vals
                .iter()
                .map(|&v| (h.code[usize::from(v)], h.len[usize::from(v)]))
                .collect();
            // Kraft sum < 1 (the all-ones code of each length is never used).
            let kraft: f64 = codes.iter().map(|(_, l)| 0.5f64.powi(i32::from(*l))).sum();
            assert!(kraft < 1.0);
            for (i, a) in codes.iter().enumerate() {
                assert!(u32::from(a.0) != (1u32 << a.1) - 1, "all-ones code");
                for b in &codes[i + 1..] {
                    let (s, l) = if a.1 <= b.1 { (a, b) } else { (b, a) };
                    assert_ne!(l.0 >> (l.1 - s.1), s.0, "a code is a prefix of another");
                }
            }
        }
    }

    #[test]
    fn categories_and_appended_bits() {
        assert_eq!(category(0), (0, 0));
        assert_eq!(category(1), (1, 1));
        assert_eq!(category(-1), (1, 0));
        assert_eq!(category(3), (2, 3));
        assert_eq!(category(-3), (2, 0));
        assert_eq!(category(-2), (2, 1));
        assert_eq!(category(255), (8, 255));
        assert_eq!(category(-255), (8, 0));
        assert_eq!(category(1023), (10, 1023));
    }

    #[test]
    fn quality_scaling_matches_libjpeg() {
        assert_eq!(scaled(&LUMA_Q, 50), LUMA_Q);
        assert_eq!(scaled(&LUMA_Q, 100), [1; 64]);
        assert_eq!(scaled(&LUMA_Q, 25)[0], 32);
        assert_eq!(scaled(&LUMA_Q, 1)[63], 255);
    }

    /// The DCT of a flat block is its DC only (8 × mean in this scaling).
    #[test]
    fn a_flat_block_has_only_a_dc() {
        let f = fdct(&[10.0; 64], &cos_table());
        assert!((f[0] - 80.0).abs() < 1e-3);
        assert!(f[1..].iter().all(|v| v.abs() < 1e-3));
    }

    fn markers(j: &[u8]) -> Vec<u8> {
        // Walk the segments up to SOS.
        let mut m = Vec::new();
        let mut i = 2;
        while i + 4 <= j.len() {
            assert_eq!(j[i], 0xff);
            let k = j[i + 1];
            m.push(k);
            let len = usize::from(u16::from_be_bytes([j[i + 2], j[i + 3]]));
            i += 2 + len;
            if k == 0xda {
                break;
            }
        }
        m
    }

    #[test]
    fn output_is_a_well_formed_baseline_jpeg() {
        let (w, h) = (37u32, 21u32);
        let mut px = Vec::new();
        for y in 0..h {
            for x in 0..w {
                px.extend_from_slice(&[(x * 7) as u8, (y * 11) as u8, ((x + y) * 3) as u8, 255]);
            }
        }
        let j = encode(&Rgba { w, h, px }, 50).unwrap();
        assert_eq!(&j[..3], &[0xff, 0xd8, 0xff]);
        assert_eq!(&j[j.len() - 2..], &[0xff, 0xd9]);
        assert_eq!(
            markers(&j),
            vec![0xe0, 0xdb, 0xdb, 0xc0, 0xc4, 0xc4, 0xc4, 0xc4, 0xda]
        );
        // The frame header carries the size.
        let sof = j.windows(2).position(|p| p == [0xff, 0xc0]).unwrap();
        assert_eq!(u16::from_be_bytes([j[sof + 5], j[sof + 6]]), h as u16);
        assert_eq!(u16::from_be_bytes([j[sof + 7], j[sof + 8]]), w as u16);
        // Inside the scan, every 0xFF is stuffed (no marker before EOI).
        let sos = j.windows(2).position(|p| p == [0xff, 0xda]).unwrap();
        let len = usize::from(u16::from_be_bytes([j[sos + 2], j[sos + 3]]));
        let scan = &j[sos + 2 + len..j.len() - 2];
        for (i, b) in scan.iter().enumerate() {
            if *b == 0xff {
                assert_eq!(scan[i + 1], 0, "unstuffed 0xFF in the scan");
            }
        }
        assert_eq!(
            encode(
                &Rgba {
                    w: 0,
                    h: 1,
                    px: vec![]
                },
                50
            ),
            Err(JpegError::Size)
        );
    }

    /// **Manual check, opt-in**: writes a test picture for a real decoder (Windows:
    /// `[System.Drawing.Image]::FromFile`) to `$AGETTALK_JPEG_OUT`.
    #[test]
    #[ignore = "writes a file for a manual decode check"]
    fn write_a_sample_for_a_real_decoder() {
        let Ok(path) = std::env::var("AGETTALK_JPEG_OUT") else {
            return;
        };
        let (w, h) = (203u32, 117u32);
        let mut px = Vec::new();
        for y in 0..h {
            for x in 0..w {
                let (r, g, b) = if x < w / 2 && y < h / 2 {
                    (255, 0, 0)
                } else if x >= w / 2 && y < h / 2 {
                    (0, 255, 0)
                } else if x < w / 2 {
                    (0, 0, 255)
                } else {
                    (255, 255, 255)
                };
                px.extend_from_slice(&[r, g, b, 255]);
            }
        }
        std::fs::write(path, encode(&Rgba { w, h, px }, 90).unwrap()).unwrap();
    }
}
