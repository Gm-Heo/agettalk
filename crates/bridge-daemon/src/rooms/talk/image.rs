//! What an image an agent posts must be (MCP `send_image`, design `ai-talk-group.md` §6.3,
//! SEC-TALK-18): PNG, JPEG, GIF or WebP **by its bytes** (never by a file name), at most
//! [`MAX_SIDE`] pixels a side and [`MAX_PIXELS`] in all, as the header says. Only the header is
//! read (no decoder, nothing re-encoded): enough for the type and the dimensions the phone is
//! told before it fetches anything. The phone decodes with its own platform decoder and a size
//! bound of its own.
//!
//! Metadata: JPEG `APP1` (Exif, with GPS, and XMP), `APP2` other than the ICC profile (`MPF`),
//! `APP13` (IPTC) and `COM` segments, everything after the primary image's `EOI` (further
//! images, trailers), and the PNG `eXIf` chunk are dropped (whole segments, nothing else
//! changes; a JPEG loses its Exif orientation with them; `APP0` JFIF and the ICC profile stay).
//! WebP and GIF metadata stays as it is (documented in SEC-TALK-18).

/// Pixels a side at most.
pub(crate) const MAX_SIDE: u32 = 8192;
/// Pixels in all at most (what a phone decodes into memory: 24 MP is about 96 MiB of RGBA).
pub(crate) const MAX_PIXELS: u64 = 24_000_000;

/// Why an image is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ImageRefusal {
    /// Not one of the four types, or its header is cut or malformed.
    Type,
    /// A side of 0 or over [`MAX_SIDE`], or over [`MAX_PIXELS`].
    Dimensions,
}

impl ImageRefusal {
    pub(crate) fn code(self) -> &'static str {
        match self {
            ImageRefusal::Type => "image.type",
            ImageRefusal::Dimensions => "image.dimensions",
        }
    }
}

/// An image that passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Checked {
    pub(crate) mime: &'static str,
    pub(crate) width: u32,
    pub(crate) height: u32,
    /// The bytes to store (metadata dropped where that is cheap and safe).
    pub(crate) bytes: Vec<u8>,
}

/// The type by its first bytes.
pub(crate) fn sniff(b: &[u8]) -> Option<&'static str> {
    if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if b.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if b.starts_with(b"GIF87a") || b.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if b.len() >= 12 && &b[0..4] == b"RIFF" && &b[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

fn be16(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from(u16::from_be_bytes(b.get(i..i + 2)?.try_into().ok()?)))
}
fn le16(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from(u16::from_le_bytes(b.get(i..i + 2)?.try_into().ok()?)))
}
fn be32(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(i..i + 4)?.try_into().ok()?))
}
fn le24(b: &[u8], i: usize) -> Option<u32> {
    let s = b.get(i..i + 3)?;
    Some(u32::from(s[0]) | u32::from(s[1]) << 8 | u32::from(s[2]) << 16)
}

fn png_size(b: &[u8]) -> Option<(u32, u32)> {
    // Signature, then the first chunk must be a 13-byte IHDR.
    (be32(b, 8)? == 13 && b.get(12..16)? == b"IHDR").then_some(())?;
    Some((be32(b, 16)?, be32(b, 20)?))
}

fn gif_size(b: &[u8]) -> Option<(u32, u32)> {
    Some((le16(b, 6)?, le16(b, 8)?))
}

fn webp_size(b: &[u8]) -> Option<(u32, u32)> {
    match b.get(12..16)? {
        b"VP8 " => {
            // Frame tag (3), start code 9d 01 2a, then 14-bit width and height.
            (b.get(23..26)? == [0x9d, 0x01, 0x2a]).then_some(())?;
            Some((le16(b, 26)? & 0x3fff, le16(b, 28)? & 0x3fff))
        }
        b"VP8L" => {
            (*b.get(20)? == 0x2f).then_some(())?;
            let s = b.get(21..25)?;
            let w = 1 + (u32::from(s[0]) | (u32::from(s[1]) & 0x3f) << 8);
            let h = 1 + (u32::from(s[1]) >> 6 | u32::from(s[2]) << 2 | (u32::from(s[3]) & 0x0f) << 10);
            Some((w, h))
        }
        b"VP8X" => Some((le24(b, 24)? + 1, le24(b, 27)? + 1)),
        _ => None,
    }
}

/// Start-of-frame markers (not DHT C4, JPG C8, DAC CC).
fn is_sof(m: u8) -> bool {
    matches!(m, 0xC0..=0xCF) && !matches!(m, 0xC4 | 0xC8 | 0xCC)
}

/// Whether a JPEG segment (`seg`: its length bytes and body) is kept. Dropped: `APP1` (Exif
/// with GPS, XMP), `APP2` other than an ICC profile (`MPF`: the index of further images after
/// the primary one; FlashPix), `APP13` (Photoshop IPTC) and `COM` comments. Kept: everything
/// else, `APP0` (JFIF), the `APP2` `ICC_PROFILE` (colours) and `APP14` (Adobe colour transform)
/// among them.
fn jpeg_keeps(m: u8, seg: &[u8]) -> bool {
    match m {
        0xE1 | 0xED | 0xFE => false,
        0xE2 => seg.get(2..).is_some_and(|p| p.starts_with(b"ICC_PROFILE\0")),
        _ => true,
    }
}

/// Where the entropy-coded data that starts at `i` ends: the index of the `0xFF` of the next
/// marker. Stuffed bytes (`FF 00`), restart markers (`FF D0`..`FF D7`) and fill bytes before
/// them are data. `None`: the file ends inside the data (cut).
fn jpeg_scan_end(b: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let at = i + b.get(i..)?.iter().position(|&x| x == 0xFF)?;
        let mut j = at + 1;
        while *b.get(j)? == 0xFF {
            j += 1;
        }
        match b[j] {
            0x00 | 0xD0..=0xD7 => i = j + 1,
            _ => return Some(at),
        }
    }
}

/// The JPEG's dimensions and its primary image's bytes, metadata dropped ([`jpeg_keeps`]).
/// Every segment is walked, the scans' entropy-coded data skipped ([`jpeg_scan_end`]), also the
/// tables and scans between the scans of a progressive JPEG; the file is cut at the primary
/// image's `EOI` (whatever follows, such as the further images an `MPF` index names or a
/// trailer, is dropped). A file without a frame before its first scan, without a scan, cut
/// before its `EOI` or with a second `SOI` is refused.
fn jpeg(b: &[u8]) -> Option<((u32, u32), Vec<u8>)> {
    let mut out = Vec::with_capacity(b.len());
    out.extend_from_slice(&b[..2]);
    let mut i = 2;
    let mut size = None;
    let mut scanned = false;
    loop {
        // Fill bytes (0xFF) before a marker are allowed.
        if *b.get(i)? != 0xFF {
            return None;
        }
        while *b.get(i)? == 0xFF {
            i += 1;
        }
        let m = *b.get(i)?;
        i += 1;
        match m {
            // Markers without a length.
            0x01 | 0xD0..=0xD7 => {
                out.extend_from_slice(&[0xFF, m]);
                continue;
            }
            // The primary image ends: nothing after it is kept.
            0xD9 if scanned => {
                out.extend_from_slice(&[0xFF, 0xD9]);
                return Some((size?, out));
            }
            0xD8 | 0xD9 | 0x00 => return None,
            _ => {}
        }
        let len = usize::try_from(be16(b, i)?).ok()?;
        if len < 2 {
            return None;
        }
        let seg = b.get(i..i.checked_add(len)?)?;
        if is_sof(m) && size.is_none() {
            // Precision (1), height (2), width (2).
            size = Some((be16(seg, 5)?, be16(seg, 3)?));
        }
        if jpeg_keeps(m, seg) {
            out.extend_from_slice(&[0xFF, m]);
            out.extend_from_slice(seg);
        }
        i += len;
        if m == 0xDA {
            // Start of scan: the frame must have been seen; its data goes as it is.
            if size.is_none() {
                return None;
            }
            scanned = true;
            let end = jpeg_scan_end(b, i)?;
            out.extend_from_slice(&b[i..end]);
            i = end;
        }
    }
}

/// The PNG without `eXIf` chunks (each chunk carries its own CRC: dropping one changes no
/// other). A cut or malformed chunk list is refused.
fn png_strip(b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(b.len());
    out.extend_from_slice(&b[..8]);
    let mut i = 8;
    loop {
        let len = usize::try_from(be32(b, i)?).ok()?;
        let kind = b.get(i + 4..i + 8)?;
        let end = i.checked_add(12)?.checked_add(len)?;
        let chunk = b.get(i..end)?;
        if kind != b"eXIf" {
            out.extend_from_slice(chunk);
        }
        i = end;
        if kind == b"IEND" {
            return Some(out);
        }
    }
}

/// Check `b` (the whole file): its type by the bytes, its dimensions, then the bytes to store.
pub(crate) fn check(b: Vec<u8>) -> Result<Checked, ImageRefusal> {
    let mime = sniff(&b).ok_or(ImageRefusal::Type)?;
    let ((width, height), bytes) = match mime {
        "image/png" => {
            let size = png_size(&b).ok_or(ImageRefusal::Type)?;
            (size, png_strip(&b).ok_or(ImageRefusal::Type)?)
        }
        "image/jpeg" => jpeg(&b).ok_or(ImageRefusal::Type)?,
        "image/gif" => (gif_size(&b).ok_or(ImageRefusal::Type)?, b),
        _ => (webp_size(&b).ok_or(ImageRefusal::Type)?, b),
    };
    if width == 0
        || height == 0
        || width > MAX_SIDE
        || height > MAX_SIDE
        || u64::from(width) * u64::from(height) > MAX_PIXELS
    {
        return Err(ImageRefusal::Dimensions);
    }
    Ok(Checked {
        mime,
        width,
        height,
        bytes,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A 1×1 PNG (valid chunks and CRCs).
    pub(crate) const TINY_PNG: &[u8] = &[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F,
        0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0xF8,
        0xCF, 0xC0, 0xF0, 0x1F, 0x00, 0x05, 0x00, 0x01, 0xFF, 0x89, 0x99, 0x3D, 0x1D, 0x00, 0x00,
        0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ];

    /// A PNG header of `w`×`h` with an `eXIf` chunk before `IEND` (CRCs not checked here).
    fn png(w: u32, h: u32, exif: bool) -> Vec<u8> {
        let mut b = b"\x89PNG\r\n\x1a\n".to_vec();
        let chunk = |b: &mut Vec<u8>, kind: &[u8], data: &[u8]| {
            b.extend_from_slice(&(data.len() as u32).to_be_bytes());
            b.extend_from_slice(kind);
            b.extend_from_slice(data);
            b.extend_from_slice(&[0, 0, 0, 0]);
        };
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&w.to_be_bytes());
        ihdr.extend_from_slice(&h.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        chunk(&mut b, b"IHDR", &ihdr);
        if exif {
            chunk(&mut b, b"eXIf", b"GPS-SECRET");
        }
        chunk(&mut b, b"IDAT", b"xx");
        chunk(&mut b, b"IEND", b"");
        b
    }

    fn jpg(w: u16, h: u16) -> Vec<u8> {
        let mut b = vec![0xFF, 0xD8];
        // APP0 JFIF, APP1 Exif (with "GPS"), SOF0, SOS + data, EOI.
        b.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x07, b'J', b'F', b'I', b'F', 0]);
        let exif = b"Exif\0\0GPS-SECRET";
        b.extend_from_slice(&[0xFF, 0xE1]);
        b.extend_from_slice(&((exif.len() + 2) as u16).to_be_bytes());
        b.extend_from_slice(exif);
        b.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x0B, 8]);
        b.extend_from_slice(&h.to_be_bytes());
        b.extend_from_slice(&w.to_be_bytes());
        b.extend_from_slice(&[1, 1, 0x11, 0]);
        b.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 1, 1, 0, 0, 0x3F, 0, 0x12, 0x34]);
        b.extend_from_slice(&[0xFF, 0xD9]);
        b
    }

    #[test]
    fn the_four_types_are_known_by_their_bytes_only() {
        let c = check(TINY_PNG.to_vec()).unwrap();
        assert_eq!((c.mime, c.width, c.height), ("image/png", 1, 1));
        assert_eq!(c.bytes, TINY_PNG);
        let c = check(jpg(640, 480)).unwrap();
        assert_eq!((c.mime, c.width, c.height), ("image/jpeg", 640, 480));
        let mut gif = b"GIF89a".to_vec();
        gif.extend_from_slice(&[0x20, 0x03, 0x58, 0x02, 0, 0, 0]);
        let c = check(gif).unwrap();
        assert_eq!((c.mime, c.width, c.height), ("image/gif", 800, 600));
        // WebP: lossy, lossless and extended headers.
        let riff = |kind: &[u8], body: &[u8]| {
            let mut b = b"RIFF\0\0\0\0WEBP".to_vec();
            b.extend_from_slice(kind);
            b.extend_from_slice(&[0, 0, 0, 0]);
            b.extend_from_slice(body);
            b
        };
        let lossy = riff(b"VP8 ", &[0, 0, 0, 0x9d, 0x01, 0x2a, 0x40, 0x01, 0xF0, 0x00]);
        assert_eq!(check(lossy).map(|c| (c.width, c.height)), Ok((320, 240)));
        // 100×50 lossless: w-1 = 99, h-1 = 49.
        let (w, h) = (99u32, 49u32);
        let bits = w | h << 14;
        let lossless = riff(b"VP8L", &[0x2f, bits as u8, (bits >> 8) as u8, (bits >> 16) as u8, (bits >> 24) as u8]);
        assert_eq!(check(lossless).map(|c| (c.width, c.height)), Ok((100, 50)));
        let ext = riff(b"VP8X", &[0, 0, 0, 0, 0xFF, 0x03, 0, 0xFF, 0x01, 0]);
        let c = check(ext).unwrap();
        assert_eq!((c.mime, c.width, c.height), ("image/webp", 1024, 512));
        // A text file named .png, an SVG, a BMP, nothing: refused.
        for b in [&b"hello, I am text"[..], b"<svg xmlns=", b"BM\0\0\0\0", b"", b"\x89PNG"] {
            assert_eq!(check(b.to_vec()), Err(ImageRefusal::Type), "{b:?}");
        }
    }

    #[test]
    fn dimensions_are_bounded() {
        assert!(check(png(MAX_SIDE, 2, false)).is_ok());
        for (w, h) in [(0, 1), (1, 0), (MAX_SIDE + 1, 1), (1, MAX_SIDE + 1), (8000, 8000)] {
            assert_eq!(check(png(w, h, false)), Err(ImageRefusal::Dimensions), "{w}x{h}");
        }
        assert_eq!(check(jpg(9000, 10)), Err(ImageRefusal::Dimensions));
    }

    #[test]
    fn exif_goes_from_jpeg_and_png() {
        let has = |b: &[u8]| b.windows(10).any(|w| w == b"GPS-SECRET");
        let j = jpg(10, 10);
        assert!(has(&j));
        let c = check(j.clone()).unwrap();
        assert!(!has(&c.bytes));
        // Only the APP1 segment went.
        assert_eq!(c.bytes.len(), j.len() - (4 + 16));
        let p = png(4, 4, true);
        let c = check(p.clone()).unwrap();
        assert!(!has(&c.bytes));
        assert_eq!(c.bytes, png(4, 4, false));
        // Cut files are refused, not guessed.
        assert_eq!(check(j[..20].to_vec()), Err(ImageRefusal::Type));
        assert_eq!(check(p[..p.len() - 6].to_vec()), Err(ImageRefusal::Type));
        // Cut inside the scan data (no EOI).
        assert_eq!(check(j[..j.len() - 2].to_vec()), Err(ImageRefusal::Type));
    }

    /// A segment `FF m` with `body`.
    fn seg(m: u8, body: &[u8]) -> Vec<u8> {
        let mut b = vec![0xFF, m];
        b.extend_from_slice(&((body.len() + 2) as u16).to_be_bytes());
        b.extend_from_slice(body);
        b
    }

    /// The markers of a JPEG in order, walking segments and skipping scan data; `None` if the
    /// structure is broken. Ends with `D9`, which must be the last two bytes.
    fn markers(b: &[u8]) -> Option<Vec<u8>> {
        (b.get(..2)? == [0xFF, 0xD8]).then_some(())?;
        let mut out = vec![0xD8];
        let mut i = 2;
        loop {
            (*b.get(i)? == 0xFF).then_some(())?;
            let m = *b.get(i + 1)?;
            out.push(m);
            if m == 0xD9 {
                return (i + 2 == b.len()).then_some(out);
            }
            let len = be16(b, i + 2)? as usize;
            i += 2 + len;
            if m == 0xDA {
                i = jpeg_scan_end(b, i)?;
            }
        }
    }

    #[test]
    fn jpeg_metadata_and_trailers_go() {
        let icc = b"ICC_PROFILE\0\x01\x01colours";
        let mut b = vec![0xFF, 0xD8];
        b.extend(seg(0xE0, b"JFIF\0\x01\x02"));
        b.extend(seg(0xE1, b"Exif\0\0GPS-SECRET"));
        b.extend(seg(0xE2, icc));
        b.extend(seg(0xE2, b"MPF\0MM-SECRET"));
        b.extend(seg(0xED, b"Photoshop 3.0\0IPTC-SECRET"));
        b.extend(seg(0xFE, b"COMMENT-SECRET"));
        b.extend(seg(0xC0, &[8, 0, 10, 0, 20, 1, 1, 0x11, 0]));
        b.extend(seg(0xDA, &[1, 1, 0, 0, 0x3F, 0]));
        // Data with a stuffed FF 00 and a restart marker.
        b.extend_from_slice(&[0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56]);
        b.extend_from_slice(&[0xFF, 0xD9]);
        let primary_end = b.len();
        // After the primary image: a second (MPF) image and a trailer.
        b.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x08]);
        b.extend_from_slice(b"SECRET");
        b.extend_from_slice(&[0xFF, 0xD9]);
        b.extend_from_slice(b"TRAILER-SECRET");
        let c = check(b.clone()).unwrap();
        assert_eq!((c.mime, c.width, c.height), ("image/jpeg", 20, 10));
        assert!(!c.bytes.windows(6).any(|w| w == b"SECRET"));
        assert!(c.bytes.windows(icc.len()).any(|w| w == icc));
        assert!(c.bytes.windows(4).any(|w| w == b"JFIF"));
        assert_eq!(
            markers(&c.bytes),
            Some(vec![0xD8, 0xE0, 0xE2, 0xC0, 0xDA, 0xD9])
        );
        // What is kept is exactly the primary image without the four segments.
        // Each: marker and length (4) and its body.
        let dropped = 4 * 4 + 16 + 13 + 25 + 14;
        assert_eq!(c.bytes.len(), primary_end - dropped);
        // Stored bytes pass again unchanged.
        assert_eq!(check(c.bytes.clone()).unwrap().bytes, c.bytes);
    }

    #[test]
    fn a_progressive_jpeg_keeps_its_scans() {
        let mut b = vec![0xFF, 0xD8];
        b.extend(seg(0xE0, b"JFIF\0\x01\x02"));
        b.extend(seg(0xDB, &[0; 65]));
        b.extend(seg(0xC2, &[8, 0, 4, 0, 6, 1, 1, 0x11, 0]));
        b.extend(seg(0xC4, &[0; 17]));
        b.extend(seg(0xDA, &[1, 1, 0, 0, 0, 0]));
        b.extend_from_slice(&[0xAA, 0xFF, 0x00, 0xBB]);
        // Between the scans: a table, a comment (dropped), a restart interval, the next scan.
        b.extend(seg(0xC4, &[1; 17]));
        b.extend(seg(0xFE, b"COMMENT-SECRET"));
        b.extend(seg(0xDD, &[0, 4]));
        b.extend(seg(0xDA, &[1, 1, 0, 1, 5, 0]));
        b.extend_from_slice(&[0xCC, 0xFF, 0xD1, 0xDD]);
        b.extend(seg(0xDA, &[1, 1, 0, 6, 63, 0]));
        b.extend_from_slice(&[0xEE]);
        b.extend_from_slice(&[0xFF, 0xFF, 0xD9]);
        b.extend_from_slice(b"TRAILER");
        let c = check(b).unwrap();
        assert_eq!((c.width, c.height), (6, 4));
        assert_eq!(
            markers(&c.bytes),
            Some(vec![0xD8, 0xE0, 0xDB, 0xC2, 0xC4, 0xDA, 0xC4, 0xDD, 0xDA, 0xDA, 0xD9])
        );
        assert!(!c.bytes.windows(6).any(|w| w == b"SECRET"));
        assert!(c.bytes.windows(4).any(|w| w == [0xAA, 0xFF, 0x00, 0xBB]));
        assert!(c.bytes.windows(4).any(|w| w == [0xCC, 0xFF, 0xD1, 0xDD]));
    }
}
