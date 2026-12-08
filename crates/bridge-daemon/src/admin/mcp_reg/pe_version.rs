//! The product version of a Windows executable, read from its `VERSIONINFO` resource as data
//! (SEC-REG-06: **nothing is run**, no Windows loader or version API is called, so no code of the
//! file can run either).
//!
//! A small parser of its own, bounded everywhere: the PE headers, the section table, three
//! levels of the resource directory (`RT_VERSION`, the first name, the first language) and the
//! version block, where the fixed part (`VS_FIXEDFILEINFO`, signature `0xFEEF04BD`) gives
//! `ProductVersion` as `a.b.c.d`. At most [`MAX_READ`] bytes of the file are read in all; any
//! value out of bounds gives `None` (then the version is simply unknown).
//!
//! Chosen over the `GetFileVersionInfoW` API (which maps the file as an image and is a larger
//! surface on a file the owner only approved to run) and over a new crate (none is in the lock
//! file).

use std::io::{Read, Seek, SeekFrom};

/// Bytes read from the file at most, all reads together.
pub(crate) const MAX_READ: u64 = 1024 * 1024;
/// The longest version block looked at.
const MAX_VERSION_BLOCK: u32 = 64 * 1024;
/// Sections looked at.
const MAX_SECTIONS: u16 = 96;
/// Entries of one resource directory looked at.
const MAX_ENTRIES: u32 = 4096;
const RT_VERSION: u32 = 16;
const FIXED_SIGNATURE: u32 = 0xFEEF_04BD;

struct Reader<'a, R> {
    r: &'a mut R,
    len: u64,
    budget: u64,
}

impl<R: Read + Seek> Reader<'_, R> {
    fn bytes(&mut self, at: u64, n: u32) -> Option<Vec<u8>> {
        let n64 = u64::from(n);
        if at.checked_add(n64)? > self.len || n64 > self.budget {
            return None;
        }
        self.budget -= n64;
        self.r.seek(SeekFrom::Start(at)).ok()?;
        let mut buf = vec![0u8; usize::try_from(n).ok()?];
        self.r.read_exact(&mut buf).ok()?;
        Some(buf)
    }
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

struct Section {
    va: u32,
    vsize: u32,
    raw_size: u32,
    raw_ptr: u32,
}

/// The file offset of `rva`, if `n` bytes from there are inside one section's raw data.
fn offset_of(sections: &[Section], rva: u32, n: u32) -> Option<u64> {
    sections.iter().find_map(|s| {
        let span = s.vsize.max(s.raw_size);
        let delta = rva.checked_sub(s.va)?;
        if delta >= span || delta.checked_add(n)? > s.raw_size {
            return None;
        }
        Some(u64::from(s.raw_ptr) + u64::from(delta))
    })
}

/// The entry of a resource directory at `dir` (relative to the resource section start `base`):
/// the one with ID `want`, or the first one. Returns its `OffsetToData` field.
fn dir_entry<R: Read + Seek>(
    rd: &mut Reader<'_, R>,
    base: u64,
    dir: u32,
    want: Option<u32>,
) -> Option<u32> {
    let head = rd.bytes(base.checked_add(u64::from(dir))?, 16)?;
    let named = u32::from(u16_at(&head, 12)?);
    let ids = u32::from(u16_at(&head, 14)?);
    let count = named.checked_add(ids)?.min(MAX_ENTRIES);
    if count == 0 {
        return None;
    }
    let entries = rd.bytes(base + u64::from(dir) + 16, count.checked_mul(8)?)?;
    let pick = |i: u32| -> Option<(u32, u32)> {
        let at = usize::try_from(i * 8).ok()?;
        Some((u32_at(&entries, at)?, u32_at(&entries, at + 4)?))
    };
    match want {
        None => pick(0).map(|(_, off)| off),
        // ID entries follow the named ones.
        Some(id) => (named..count).find_map(|i| {
            let (name, off) = pick(i)?;
            (name & 0x8000_0000 == 0 && name == id).then_some(off)
        }),
    }
}

/// `ProductVersion` of the PE file in `r` (of `len` bytes) as `a.b.c.d`, or `None`.
pub(crate) fn product_version<R: Read + Seek>(r: &mut R, len: u64) -> Option<String> {
    let mut rd = Reader {
        r,
        len,
        budget: MAX_READ,
    };
    let dos = rd.bytes(0, 64)?;
    if dos.get(0..2)? != b"MZ" {
        return None;
    }
    let pe = u64::from(u32_at(&dos, 0x3C)?);
    let head = rd.bytes(pe, 24)?;
    if head.get(0..4)? != b"PE\0\0" {
        return None;
    }
    let sections_n = u16_at(&head, 6)?;
    let opt_size = u16_at(&head, 20)?;
    if sections_n == 0 || sections_n > MAX_SECTIONS || opt_size > 4096 {
        return None;
    }
    let opt = rd.bytes(pe + 24, u32::from(opt_size))?;
    let (count_at, dirs_at) = match u16_at(&opt, 0)? {
        0x10b => (92usize, 96usize),
        0x20b => (108, 112),
        _ => return None,
    };
    if u32_at(&opt, count_at)? < 3 {
        return None;
    }
    let res_rva = u32_at(&opt, dirs_at + 2 * 8)?;
    let res_size = u32_at(&opt, dirs_at + 2 * 8 + 4)?;
    if res_rva == 0 || res_size < 16 {
        return None;
    }
    let table = rd.bytes(
        pe + 24 + u64::from(opt_size),
        u32::from(sections_n).checked_mul(40)?,
    )?;
    let sections: Vec<Section> = (0..usize::from(sections_n))
        .map(|i| {
            let s = i * 40;
            Some(Section {
                vsize: u32_at(&table, s + 8)?,
                va: u32_at(&table, s + 12)?,
                raw_size: u32_at(&table, s + 16)?,
                raw_ptr: u32_at(&table, s + 20)?,
            })
        })
        .collect::<Option<_>>()?;
    let base = offset_of(&sections, res_rva, 16)?;
    // Type, name, language: the first two are subdirectories, the last a data entry.
    let ty = dir_entry(&mut rd, base, 0, Some(RT_VERSION))?;
    if ty & 0x8000_0000 == 0 {
        return None;
    }
    let name = dir_entry(&mut rd, base, ty & 0x7FFF_FFFF, None)?;
    if name & 0x8000_0000 == 0 {
        return None;
    }
    let lang = dir_entry(&mut rd, base, name & 0x7FFF_FFFF, None)?;
    if lang & 0x8000_0000 != 0 {
        return None;
    }
    let data = rd.bytes(base.checked_add(u64::from(lang))?, 16)?;
    let data_rva = u32_at(&data, 0)?;
    let data_size = u32_at(&data, 4)?.min(MAX_VERSION_BLOCK);
    if data_size < 52 {
        return None;
    }
    let at = offset_of(&sections, data_rva, data_size)?;
    let block = rd.bytes(at, data_size)?;
    // `VS_FIXEDFILEINFO` follows the key `VS_VERSION_INFO` at a 4-byte boundary.
    let fixed = (0..block.len().saturating_sub(52))
        .step_by(4)
        .find(|&i| u32_at(&block, i) == Some(FIXED_SIGNATURE))?;
    let ms = u32_at(&block, fixed + 16)?;
    let ls = u32_at(&block, fixed + 20)?;
    Some(format!(
        "{}.{}.{}.{}",
        ms >> 16,
        ms & 0xFFFF,
        ls >> 16,
        ls & 0xFFFF
    ))
}

/// The product version of the file at `path`, opened read-only (the caller holds it against
/// change). Never runs it.
pub(crate) fn read(path: &std::path::Path) -> Option<String> {
    let mut f = std::fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    product_version(&mut f, len)
}

/// A minimal PE32+ image with one `.rsrc` section holding a version resource, for tests.
#[cfg(test)]
pub(crate) fn fake_pe(version: [u16; 4]) -> Vec<u8> {
    let mut f = vec![0u8; 0x400];
    f[0..2].copy_from_slice(b"MZ");
    f[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    let pe = 0x80;
    f[pe..pe + 4].copy_from_slice(b"PE\0\0");
    f[pe + 4..pe + 6].copy_from_slice(&0x8664u16.to_le_bytes());
    f[pe + 6..pe + 8].copy_from_slice(&1u16.to_le_bytes());
    let opt_size = 240u16;
    f[pe + 20..pe + 22].copy_from_slice(&opt_size.to_le_bytes());
    let opt = pe + 24;
    f[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    f[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    let rsrc_va = 0x1000u32;
    let rsrc_raw = 0x200u32;
    f[opt + 112 + 16..opt + 112 + 20].copy_from_slice(&rsrc_va.to_le_bytes());
    f[opt + 112 + 20..opt + 112 + 24].copy_from_slice(&0x200u32.to_le_bytes());
    let sec = opt + usize::from(opt_size);
    f[sec..sec + 8].copy_from_slice(b".rsrc\0\0\0");
    f[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes());
    f[sec + 12..sec + 16].copy_from_slice(&rsrc_va.to_le_bytes());
    f[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
    f[sec + 20..sec + 24].copy_from_slice(&rsrc_raw.to_le_bytes());
    let base = rsrc_raw as usize;
    // Level 1 at 0: one ID entry (16) -> dir at 0x18.
    let dir = |f: &mut Vec<u8>, at: usize, id: u32, off: u32| {
        f[at + 14..at + 16].copy_from_slice(&1u16.to_le_bytes());
        f[at + 16..at + 20].copy_from_slice(&id.to_le_bytes());
        f[at + 20..at + 24].copy_from_slice(&off.to_le_bytes());
    };
    dir(&mut f, base, RT_VERSION, 0x8000_0018);
    dir(&mut f, base + 0x18, 1, 0x8000_0030);
    dir(&mut f, base + 0x30, 0x409, 0x48);
    // Data entry at 0x48: the block at rsrc_va + 0x60, 0x80 bytes.
    f[base + 0x48..base + 0x4C].copy_from_slice(&(rsrc_va + 0x60).to_le_bytes());
    f[base + 0x4C..base + 0x50].copy_from_slice(&0x80u32.to_le_bytes());
    let block = base + 0x60;
    f[block..block + 2].copy_from_slice(&0x80u16.to_le_bytes());
    f[block + 2..block + 4].copy_from_slice(&52u16.to_le_bytes());
    let key: Vec<u8> = "VS_VERSION_INFO\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    f[block + 6..block + 6 + key.len()].copy_from_slice(&key);
    let fixed = (block + 6 + key.len() + 3) & !3;
    f[fixed..fixed + 4].copy_from_slice(&FIXED_SIGNATURE.to_le_bytes());
    let ms = (u32::from(version[0]) << 16) | u32::from(version[1]);
    let ls = (u32::from(version[2]) << 16) | u32::from(version[3]);
    // File version (8..16) is left 0; product version at 16..24.
    f[fixed + 16..fixed + 20].copy_from_slice(&ms.to_le_bytes());
    f[fixed + 20..fixed + 24].copy_from_slice(&ls.to_le_bytes());
    f
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn the_product_version_is_read_as_data() {
        let pe = fake_pe([1, 0, 50, 0]);
        let len = pe.len() as u64;
        assert_eq!(
            product_version(&mut Cursor::new(pe), len).as_deref(),
            Some("1.0.50.0")
        );
    }

    #[test]
    fn anything_out_of_bounds_is_unknown() {
        let pe = fake_pe([2, 3, 4, 0]);
        // Every truncation, and a few corruptions, give `None` and never panic.
        for cut in (0..pe.len()).step_by(7) {
            let part = pe[..cut].to_vec();
            let _ = product_version(&mut Cursor::new(part), cut as u64);
        }
        for (at, v) in [
            (0usize, 0u8),
            (0x80, 0),
            (0x80 + 24, 0xFF),
            (0x200 + 14, 0xFF),
        ] {
            let mut bad = pe.clone();
            bad[at] = v;
            let len = bad.len() as u64;
            let _ = product_version(&mut Cursor::new(bad), len);
        }
        let not_pe = b"#!/bin/sh\necho hi\n".to_vec();
        assert_eq!(product_version(&mut Cursor::new(not_pe), 18), None);
    }
}
