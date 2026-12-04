//! Key file format and cryptography. Platform independent: these run on Windows too.

use super::*;

/// The cheapest parameters the bounds allow, so the tests stay quick in a debug build.
const CHEAP: KdfParams = KdfParams {
    m_kib: KdfParams::MIN_M_KIB,
    t: 1,
    p: 1,
};
const KEK: [u8; KEK_LEN] = [0x4b; KEK_LEN];
const SALT: [u8; SALT_LEN] = [0x53; SALT_LEN];
const NONCE: [u8; NONCE_LEN] = [0x4e; NONCE_LEN];

fn pass(s: &str) -> Passphrase {
    Passphrase::new(s.as_bytes()).unwrap()
}

fn cheap_file(p: &Passphrase) -> [u8; FILE_LEN] {
    seal_with(&KEK, p, CHEAP, SALT, NONCE).unwrap()
}

fn with_params(file: &[u8; FILE_LEN], params: KdfParams) -> [u8; FILE_LEN] {
    let mut f = *file;
    for (i, v) in [params.m_kib, params.t, params.p].into_iter().enumerate() {
        f[PARAMS_AT + 4 * i..PARAMS_AT + 4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
    f
}

#[test]
fn round_trip_and_layout() {
    let p = pass("correct horse battery");
    let file = cheap_file(&p);
    assert_eq!(FILE_LEN, 97);
    assert_eq!(&file[..8], b"AGTKEK01");
    assert_eq!(file[8], 1);
    assert_eq!(&file[9..13], &CHEAP.m_kib.to_le_bytes());
    assert_eq!(&file[13..17], &1u32.to_le_bytes());
    assert_eq!(&file[17..21], &1u32.to_le_bytes());
    assert_eq!(&file[21..37], &SALT);
    assert_eq!(&file[37..49], &NONCE);
    assert!(!file.windows(KEK.len()).any(|w| w == KEK));
    assert!(!file.windows(p.as_bytes().len()).any(|w| w == p.as_bytes()));
    assert_eq!(check_header(&file), Ok(CHEAP));
    assert_eq!(*open(&file, &p).unwrap(), KEK);
}

/// The body is exactly AES-256-GCM(Argon2id(pass, salt), nonce, aad = bytes 0..49) of the KEK,
/// built here with the libraries directly. A change of the format breaks this test before it
/// breaks an owner's key file.
#[test]
fn format_is_the_documented_one() {
    let p = pass("correct horse battery");
    let file = cheap_file(&p);
    let mut key = [0u8; 32];
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(CHEAP.m_kib, 1, 1, Some(32)).unwrap(),
    )
    .hash_password_into_with_memory(
        p.as_bytes(),
        &SALT,
        &mut key,
        vec![Block::default(); Params::new(CHEAP.m_kib, 1, 1, None).unwrap().block_count()],
    )
    .unwrap();
    let mut body = KEK.to_vec();
    let tag = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key).unwrap())
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(NONCE),
            Aad::from(&file[..49]),
            &mut body,
        )
        .unwrap();
    assert_eq!(&file[49..81], body.as_slice());
    assert_eq!(&file[81..], tag.as_ref());
}

/// `seal` uses the default parameters and a new salt and nonce each time.
#[test]
fn seal_uses_the_defaults_and_fresh_randomness() {
    let p = pass("correct horse battery");
    let a = seal(&KEK, &p).unwrap();
    assert_eq!(check_header(&a), Ok(KdfParams::DEFAULT));
    assert_eq!(
        KdfParams::DEFAULT,
        KdfParams {
            m_kib: 65536,
            t: 3,
            p: 1
        }
    );
    assert_eq!(*open(&a, &p).unwrap(), KEK);
    let b = seal(&KEK, &p).unwrap();
    assert_ne!(a[SALT_AT..NONCE_AT], b[SALT_AT..NONCE_AT]);
    assert_ne!(a[NONCE_AT..HEADER_LEN], b[NONCE_AT..HEADER_LEN]);
}

#[test]
fn wrong_passphrases_are_rejected() {
    let file = cheap_file(&pass("correct horse battery"));
    for wrong in [
        "correct horse batterz",
        "Correct horse battery",
        "correct horse battery ",
        "correct horse batter",
    ] {
        assert_eq!(
            open(&file, &Passphrase::existing(wrong.as_bytes()).unwrap()).unwrap_err(),
            FormatError::Rejected,
            "{wrong:?}"
        );
    }
}

/// Every byte of the file is authenticated: the header through the associated data, the rest by
/// the tag. Checked with the derived key, so the header bytes are seen to be bound by the AEAD
/// itself and not only by changing the derived key.
#[test]
fn every_changed_byte_fails_authentication() {
    let p = pass("correct horse battery");
    let file = cheap_file(&p);
    let key = derive(CHEAP, &SALT, &p).unwrap();
    assert_eq!(*unseal(&file, &key).unwrap(), KEK);
    for i in 0..FILE_LEN {
        for bit in [0x01, 0x80] {
            let mut bad = file;
            bad[i] ^= bit;
            assert_eq!(
                unseal(&bad, &key).unwrap_err(),
                FormatError::Rejected,
                "byte {i} bit {bit:#x}"
            );
        }
    }
}

/// End to end, through Argon2: a changed salt or changed (but valid) parameters give another key.
#[test]
fn changed_salt_or_parameters_are_rejected() {
    let p = pass("correct horse battery");
    let file = cheap_file(&p);
    let mut salt = file;
    salt[SALT_AT] ^= 1;
    assert_eq!(open(&salt, &p).unwrap_err(), FormatError::Rejected);
    let t2 = with_params(&file, KdfParams { t: 2, ..CHEAP });
    assert_eq!(open(&t2, &p).unwrap_err(), FormatError::Rejected);
}

/// Parameters out of bounds are refused before Argon2 runs: with m = 4 TiB, a derivation would
/// end in `OutOfMemory` (or worse), not `Params`.
#[test]
fn parameter_bounds_are_checked_before_derivation() {
    let p = pass("correct horse battery");
    let file = cheap_file(&p);
    let max = KdfParams {
        m_kib: KdfParams::MAX_M_KIB,
        t: KdfParams::MAX_T,
        p: KdfParams::MAX_P,
    };
    assert_eq!(max.check(), Ok(()));
    assert_eq!(CHEAP.check(), Ok(()));
    for bad in [
        KdfParams {
            m_kib: u32::MAX,
            ..CHEAP
        },
        KdfParams {
            m_kib: KdfParams::MAX_M_KIB + 1,
            ..CHEAP
        },
        KdfParams {
            m_kib: KdfParams::MIN_M_KIB - 1,
            ..CHEAP
        },
        KdfParams { m_kib: 8, ..CHEAP },
        KdfParams { t: 0, ..CHEAP },
        KdfParams {
            t: KdfParams::MAX_T + 1,
            ..CHEAP
        },
        KdfParams {
            t: u32::MAX,
            ..CHEAP
        },
        KdfParams { p: 0, ..CHEAP },
        KdfParams {
            p: KdfParams::MAX_P + 1,
            ..CHEAP
        },
        KdfParams {
            p: u32::MAX,
            ..CHEAP
        },
    ] {
        let f = with_params(&file, bad);
        assert_eq!(check_header(&f), Err(FormatError::Params(bad)), "{bad:?}");
        assert_eq!(
            open(&f, &p).unwrap_err(),
            FormatError::Params(bad),
            "{bad:?}"
        );
        // Never written either.
        assert_eq!(
            seal_with(&KEK, &p, bad, SALT, NONCE).unwrap_err(),
            FormatError::Params(bad)
        );
    }
}

#[test]
fn foreign_or_damaged_files_are_refused_by_their_header() {
    let p = pass("correct horse battery");
    let file = cheap_file(&p);
    for len in [0, 8, FILE_LEN - 1] {
        assert_eq!(
            open(&file[..len], &p).unwrap_err(),
            FormatError::Length(len as u64)
        );
    }
    let mut longer = file.to_vec();
    longer.push(0);
    assert_eq!(
        open(&longer, &p).unwrap_err(),
        FormatError::Length(FILE_LEN as u64 + 1)
    );
    for i in 0..8 {
        let mut bad = file;
        bad[i] ^= 0x20;
        assert_eq!(open(&bad, &p).unwrap_err(), FormatError::Magic, "{i}");
    }
    // The other file format of this crate is not a key file.
    let mut wrp = file;
    wrp[..8].copy_from_slice(b"AGTWRP01");
    assert_eq!(open(&wrp, &p).unwrap_err(), FormatError::Magic);
    for kdf in [0u8, 2, 0x13, 0xff] {
        let mut bad = file;
        bad[8] = kdf;
        assert_eq!(open(&bad, &p).unwrap_err(), FormatError::Kdf(kdf));
    }
}

#[test]
fn new_passphrases_need_twelve_characters() {
    assert_eq!(
        Passphrase::new(b"abcdefghijk").unwrap_err(),
        PassphraseError::TooShort
    );
    assert!(Passphrase::new(b"abcdefghijkl").is_ok());
    // Characters, not bytes: 11 Hangul syllables are 33 bytes but too short; 12 are enough.
    let eleven = "가나다라마바사아자차카";
    assert_eq!(eleven.chars().count(), 11);
    assert_eq!(
        Passphrase::new(eleven.as_bytes()).unwrap_err(),
        PassphraseError::TooShort
    );
    assert!(Passphrase::new(format!("{eleven}타").as_bytes()).is_ok());
    assert_eq!(Passphrase::new(b"").unwrap_err(), PassphraseError::Empty);
    // Not trimmed: spaces count.
    assert!(Passphrase::new(b"     a      ").is_ok());
    let mut not_text = b"abcdefghijklmnop".to_vec();
    not_text[3] = 0xff;
    assert_eq!(
        Passphrase::new(&not_text).unwrap_err(),
        PassphraseError::NotText
    );
    assert!(Passphrase::new(&[b'a'; 1024]).is_ok());
    assert_eq!(
        Passphrase::new(&[b'a'; 1025]).unwrap_err(),
        PassphraseError::TooLong
    );
}

/// Unlocking takes any 1..=1024 bytes, so a passphrase set under older rules still works.
#[test]
fn existing_passphrases_are_not_held_to_the_new_rules() {
    assert!(Passphrase::existing(b"short").is_ok());
    assert!(Passphrase::existing(&[0xff, 0xfe]).is_ok());
    assert!(Passphrase::existing(&[b'a'; 1024]).is_ok());
    assert_eq!(
        Passphrase::existing(&[b'a'; 1025]).unwrap_err(),
        PassphraseError::TooLong
    );
    assert_eq!(
        Passphrase::existing(b"").unwrap_err(),
        PassphraseError::Empty
    );
}

#[test]
fn debug_hides_the_passphrase() {
    let text = format!("{:?}", pass("correct horse battery"));
    assert_eq!(text, "Passphrase(21 bytes)");
}
