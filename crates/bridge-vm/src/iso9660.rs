//! A tiny ISO 9660 image writer (with Joliet names) for the answer media: a few small files in
//! the root folder, nothing else. Written here instead of through IMAPI2 so that it is plain,
//! testable code without COM or a script.
//!
//! Layout (2048-byte sectors): 0-15 empty, 16 primary descriptor, 17 Joliet descriptor, 18
//! terminator, 19-22 path tables (ISO L/M, Joliet L/M), 23 ISO root folder, 24 Joliet root
//! folder, then the files, each from a new sector.

const SECTOR: usize = 2048;
const ROOT_ISO: u32 = 23;
const ROOT_JOLIET: u32 = 24;
const FIRST_FILE: u32 = 25;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IsoError {
    #[error("a file name is not a plain upper-case 8.3-style name")]
    BadName,
    #[error("too many or too large files for the answer media")]
    TooLarge,
}

fn both16(v: u16) -> [u8; 4] {
    let l = v.to_le_bytes();
    let b = v.to_be_bytes();
    [l[0], l[1], b[0], b[1]]
}

fn both32(v: u32) -> [u8; 8] {
    let l = v.to_le_bytes();
    let b = v.to_be_bytes();
    [l[0], l[1], l[2], l[3], b[0], b[1], b[2], b[3]]
}

/// 2026-01-01 00:00:00 UTC in the 7-byte directory form (a fixed time: the image is the same
/// for the same files).
const DIR_TIME: [u8; 7] = [126, 1, 1, 0, 0, 0, 0];

fn dir_record(name: &[u8], extent: u32, size: u32, is_dir: bool) -> Vec<u8> {
    let mut len = 33 + name.len();
    if len % 2 == 1 {
        len += 1;
    }
    let mut r = vec![0u8; len];
    r[0] = u8::try_from(len).unwrap_or(0);
    r[2..10].copy_from_slice(&both32(extent));
    r[10..18].copy_from_slice(&both32(size));
    r[18..25].copy_from_slice(&DIR_TIME);
    r[25] = if is_dir { 2 } else { 0 };
    r[28..32].copy_from_slice(&both16(1));
    r[32] = u8::try_from(name.len()).unwrap_or(0);
    r[33..33 + name.len()].copy_from_slice(name);
    r
}

fn ucs2be(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_be_bytes).collect()
}

fn padded(field: &mut [u8], text: &[u8], pad: &[u8]) {
    for (i, b) in field.iter_mut().enumerate() {
        *b = pad[i % pad.len()];
    }
    field[..text.len()].copy_from_slice(text);
}

fn descriptor(
    label: &str,
    kind: u8,
    total: u32,
    root: &[u8],
    path_l: u32,
    path_m: u32,
    joliet: bool,
) -> Vec<u8> {
    let mut d = vec![0u8; SECTOR];
    d[0] = kind;
    d[1..6].copy_from_slice(b"CD001");
    d[6] = 1;
    let (space, id): (&[u8], Vec<u8>) = if joliet {
        (&[0, 0x20], ucs2be(label))
    } else {
        (b" ", label.as_bytes().to_vec())
    };
    padded(&mut d[8..40], &[], space);
    padded(&mut d[40..72], &id, space);
    d[80..88].copy_from_slice(&both32(total));
    if joliet {
        // UCS-2 level 3.
        d[88..91].copy_from_slice(b"%/E");
    }
    d[120..124].copy_from_slice(&both16(1));
    d[124..128].copy_from_slice(&both16(1));
    d[128..132].copy_from_slice(&both16(2048));
    d[132..140].copy_from_slice(&both32(10));
    d[140..144].copy_from_slice(&path_l.to_le_bytes());
    d[148..152].copy_from_slice(&path_m.to_be_bytes());
    d[156..190].copy_from_slice(root);
    for range in [
        190..318,
        318..446,
        446..574,
        574..702,
        702..739,
        739..776,
        776..813,
    ] {
        padded(&mut d[range], &[], space);
    }
    // Four "not specified" dates: sixteen '0' digits and a zero offset.
    for start in [813, 830, 847, 864] {
        d[start..start + 16].copy_from_slice(&[b'0'; 16]);
    }
    d[881] = 1;
    d
}

fn path_table(root: u32, big_endian: bool) -> Vec<u8> {
    let mut t = vec![0u8; SECTOR];
    t[0] = 1;
    let (extent, parent) = if big_endian {
        (root.to_be_bytes(), 1u16.to_be_bytes())
    } else {
        (root.to_le_bytes(), 1u16.to_le_bytes())
    };
    t[2..6].copy_from_slice(&extent);
    t[6..8].copy_from_slice(&parent);
    t
}

/// The answer media's volume label.
pub const ANSWER_LABEL: &str = "AGT_ANSWER";

/// An ISO image labelled [`ANSWER_LABEL`] with `files` in its root ([`build_labeled`]).
pub fn build(files: &[(&str, &[u8])]) -> Result<Vec<u8>, IsoError> {
    build_labeled(ANSWER_LABEL, files)
}

/// An ISO image labelled `label` (`A-Z 0-9 _`, 1-16 characters, which fits both descriptors)
/// with `files` (name, content) in its root. Names: `A-Z 0-9 _` with one `.`, at most 30
/// characters (ISO 9660 level 2); Joliet carries the same name. Files: 16 MiB each at most.
pub fn build_labeled(label: &str, files: &[(&str, &[u8])]) -> Result<Vec<u8>, IsoError> {
    let label_ok = (1..=16).contains(&label.len())
        && label
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
    if !label_ok {
        return Err(IsoError::BadName);
    }
    let mut files: Vec<&(&str, &[u8])> = files.iter().collect();
    files.sort_by(|a, b| a.0.cmp(b.0));
    for (name, _) in &files {
        let ok = !name.is_empty()
            && name.len() <= 30
            && name.matches('.').count() == 1
            && name
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_' || c == '.');
        if !ok {
            return Err(IsoError::BadName);
        }
    }
    let mut extents = Vec::with_capacity(files.len());
    let mut next = FIRST_FILE;
    for (_, data) in &files {
        let size = u32::try_from(data.len()).map_err(|_| IsoError::TooLarge)?;
        if size > 16 * 1024 * 1024 {
            return Err(IsoError::TooLarge);
        }
        extents.push(next);
        next += size.div_ceil(SECTOR as u32).max(1);
    }
    let total = next;

    let folder = |root: u32, joliet: bool| -> Result<Vec<u8>, IsoError> {
        let mut dir = Vec::new();
        dir.extend(dir_record(&[0], root, SECTOR as u32, true));
        dir.extend(dir_record(&[1], root, SECTOR as u32, true));
        for ((name, data), extent) in files.iter().zip(&extents) {
            let id = if joliet {
                ucs2be(name)
            } else {
                format!("{name};1").into_bytes()
            };
            dir.extend(dir_record(&id, *extent, data.len() as u32, false));
        }
        if dir.len() > SECTOR {
            return Err(IsoError::TooLarge);
        }
        dir.resize(SECTOR, 0);
        Ok(dir)
    };

    let mut img = vec![0u8; 16 * SECTOR];
    img.extend(descriptor(
        label,
        1,
        total,
        &dir_record(&[0], ROOT_ISO, SECTOR as u32, true),
        19,
        20,
        false,
    ));
    img.extend(descriptor(
        label,
        2,
        total,
        &dir_record(&[0], ROOT_JOLIET, SECTOR as u32, true),
        21,
        22,
        true,
    ));
    let mut term = vec![0u8; SECTOR];
    term[0] = 255;
    term[1..6].copy_from_slice(b"CD001");
    term[6] = 1;
    img.extend(term);
    img.extend(path_table(ROOT_ISO, false));
    img.extend(path_table(ROOT_ISO, true));
    img.extend(path_table(ROOT_JOLIET, false));
    img.extend(path_table(ROOT_JOLIET, true));
    img.extend(folder(ROOT_ISO, false)?);
    img.extend(folder(ROOT_JOLIET, true)?);
    for (_, data) in &files {
        let start = img.len();
        img.extend_from_slice(data);
        let used = (img.len() - start).div_ceil(SECTOR).max(1) * SECTOR;
        img.resize(start + used, 0);
    }
    debug_assert_eq!(img.len(), total as usize * SECTOR);
    Ok(img)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn u32le(b: &[u8]) -> u32 {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    }

    /// Reads the root folder that a descriptor points at: (name bytes, content).
    pub(crate) fn read_root(img: &[u8], descriptor_sector: usize) -> Vec<(Vec<u8>, Vec<u8>)> {
        let d = &img[descriptor_sector * SECTOR..][..SECTOR];
        assert_eq!(&d[1..6], b"CD001");
        let root = &d[156..190];
        let extent = u32le(&root[2..]) as usize;
        let mut out = Vec::new();
        let dir = &img[extent * SECTOR..][..SECTOR];
        let mut at = 0;
        while at < SECTOR && dir[at] != 0 {
            let len = dir[at] as usize;
            let rec = &dir[at..at + len];
            assert_eq!(
                rec[2..6],
                rec[6..10].iter().rev().copied().collect::<Vec<_>>()[..]
            );
            let name_len = rec[32] as usize;
            let name = rec[33..33 + name_len].to_vec();
            let ext = u32le(&rec[2..]) as usize;
            let size = u32le(&rec[10..]) as usize;
            if rec[25] & 2 == 0 {
                out.push((name, img[ext * SECTOR..ext * SECTOR + size].to_vec()));
            }
            at += len;
        }
        out
    }

    #[test]
    fn image_holds_the_files_under_both_names() {
        let xml = b"<unattend/>".repeat(300);
        let img = build(&[
            ("AUTOUNATTEND.XML", &xml),
            ("AGTSETUP.CMD", b"@echo off\r\n"),
        ])
        .unwrap();
        assert_eq!(img.len() % SECTOR, 0);
        assert_eq!(&img[0x8001..0x8006], b"CD001");
        let total = u32le(&img[16 * SECTOR + 80..]) as usize;
        assert_eq!(total * SECTOR, img.len());
        assert_eq!(&img[17 * SECTOR + 88..17 * SECTOR + 91], b"%/E");
        assert_eq!(img[18 * SECTOR], 255);

        let iso = read_root(&img, 16);
        assert_eq!(iso.len(), 2);
        assert_eq!(iso[0].0, b"AGTSETUP.CMD;1");
        assert_eq!(iso[0].1, b"@echo off\r\n");
        assert_eq!(iso[1].0, b"AUTOUNATTEND.XML;1");
        assert_eq!(iso[1].1, xml);

        let joliet = read_root(&img, 17);
        assert_eq!(joliet[1].0, ucs2be("AUTOUNATTEND.XML"));
        assert_eq!(joliet[1].1, xml);
    }

    #[test]
    fn names_are_checked() {
        for bad in ["autounattend.xml", "A/B.XML", "NODOT", "A.B.C", ""] {
            assert_eq!(build(&[(bad, b"x")]), Err(IsoError::BadName), "{bad}");
        }
        for bad in ["", "agt", "A B", "A2345678901234567"] {
            assert_eq!(
                build_labeled(bad, &[("A.B", b"x")]),
                Err(IsoError::BadName),
                "{bad}"
            );
        }
        let img = build_labeled("AGT_TOOLS", &[("A.B", b"x")]).unwrap();
        assert_eq!(&img[16 * SECTOR + 40..16 * SECTOR + 50], b"AGT_TOOLS ");
        assert_eq!(
            &img[17 * SECTOR + 40..17 * SECTOR + 60],
            &[ucs2be("AGT_TOOLS"), vec![0, 0x20]].concat()[..]
        );
        assert_eq!(
            build(&[("BIG.BIN", &vec![0u8; 16 * 1024 * 1024 + 1])]),
            Err(IsoError::TooLarge)
        );
    }
}
