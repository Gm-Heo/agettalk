//! Nonce commitment and short authentication string, v2 (PROTOCOL.md §2.1, ADR-0006).
//!
//! `LP(x)` = u32 big-endian byte length || x.
//! `commitment = SHA-256(LP("agettalk-commit-v1") || LP(bridgeId) || LP(serverSPKI) ||
//!        LP(deviceSPKI) || LP(clientNonce))`
//! `SAS = decimal6(SHA-256(LP("agettalk-sas-v2") || LP(bridgeId) || LP(serverSPKI) ||
//!        LP(deviceSPKI) || LP(clientNonce) || LP(serverNonce)))`
//! where `bridgeId` is the UTF-8 of the canonical lowercase UUID, SPKIs are DER, nonces are the
//! raw 32 bytes, and `decimal6(h) = format!("{:06}", u64::from_be_bytes(h[0..8]) % 1_000_000)`.
//!
//! Hashing both keys and both nonces is not enough: six digits can be searched by whoever picks
//! the last input. The commitment fixes `clientNonce` before `serverNonce` exists, and the phone
//! fixes `serverNonce` before it reveals `clientNonce`, so neither side can search. The bridge's
//! half of that order is enforced in [`crate::pairing`].

use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

pub const COMMIT_DOMAIN: &[u8] = b"agettalk-commit-v1";
pub const SAS_DOMAIN: &[u8] = b"agettalk-sas-v2";

/// SHA-256 over the fields, each preceded by its length, so bytes cannot move between fields.
fn hash_fields(fields: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for field in fields {
        // Every field is a constant, a key, a nonce or part of a size-limited request.
        let len = u32::try_from(field.len()).expect("hash field longer than u32::MAX");
        h.update(len.to_be_bytes());
        h.update(field);
    }
    h.finalize().into()
}

pub fn compute_commitment(
    bridge_id: &str,
    server_spki_der: &[u8],
    device_spki_der: &[u8],
    client_nonce: &[u8; 32],
) -> [u8; 32] {
    hash_fields(&[
        COMMIT_DOMAIN,
        bridge_id.as_bytes(),
        server_spki_der,
        device_spki_der,
        client_nonce,
    ])
}

fn sas_digest(
    bridge_id: &str,
    server_spki_der: &[u8],
    device_spki_der: &[u8],
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
) -> [u8; 32] {
    hash_fields(&[
        SAS_DOMAIN,
        bridge_id.as_bytes(),
        server_spki_der,
        device_spki_der,
        client_nonce,
        server_nonce,
    ])
}

/// Wipes its own copies of the digest's bytes and of the number. Only the returned code is left.
fn decimal6(digest: &[u8; 32]) -> String {
    let mut first = Zeroizing::new([0u8; 8]);
    first.copy_from_slice(&digest[..8]);
    let mut number = u64::from_be_bytes(*first) % 1_000_000;
    let code = format!("{number:06}");
    number.zeroize();
    code
}

/// Only call this once the client nonce has been checked against its commitment. The digest
/// it is taken from is wiped (A31). The caller owns the code, and should keep it in a
/// [`Zeroizing`] (the pairing manager does).
pub fn compute_sas(
    bridge_id: &str,
    server_spki_der: &[u8],
    device_spki_der: &[u8],
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
) -> String {
    let digest = Zeroizing::new(sas_digest(
        bridge_id,
        server_spki_der,
        device_spki_der,
        client_nonce,
        server_nonce,
    ));
    decimal6(&digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::b64url;

    const ID: &str = "00000000-0000-4000-8000-000000000001";
    const SERVER: &[u8] = b"server-spki";
    const DEVICE: &[u8] = b"device-spki";
    const CN: [u8; 32] = [1; 32];
    const SN: [u8; 32] = [2; 32];

    /// Cross-language vectors (PROTOCOL.md §9). The Dart implementation must match them too.
    #[test]
    fn cross_language_vectors() {
        let c = compute_commitment(ID, SERVER, DEVICE, &CN);
        assert_eq!(
            hex::encode(c),
            "b326e07968f8c6a215f060efcd5cfc54349bf1c1b8aaf68da7443222710de91d"
        );
        assert_eq!(b64url(&c), "sybgeWj4xqIV8GDvzVz8VDSb8cG4qvaNp0QyInEN6R0");
        assert_eq!(compute_sas(ID, SERVER, DEVICE, &CN, &SN), "510148");
    }

    #[test]
    fn decimal6_is_big_endian_and_zero_padded() {
        let mut d = [0xff; 32];
        d[..8].copy_from_slice(&42u64.to_be_bytes());
        assert_eq!(decimal6(&d), "000042");
        d[..8].copy_from_slice(&1_000_007u64.to_be_bytes());
        assert_eq!(decimal6(&d), "000007");
    }

    /// SEC-PAIR-05: every input changes the hash. Compared before truncation, because six digits
    /// may be equal by chance.
    #[test]
    fn sec_pair_05_every_input_changes_the_digest() {
        let id2 = "00000000-0000-4000-8000-000000000002";
        let sas = sas_digest(ID, SERVER, DEVICE, &CN, &SN);
        for other in [
            sas_digest(id2, SERVER, DEVICE, &CN, &SN),
            sas_digest(ID, b"server-spkj", DEVICE, &CN, &SN),
            sas_digest(ID, SERVER, b"device-spkj", &CN, &SN),
            sas_digest(ID, SERVER, DEVICE, &[3; 32], &SN),
            sas_digest(ID, SERVER, DEVICE, &CN, &[3; 32]),
            sas_digest(ID, SERVER, DEVICE, &SN, &CN),
            sas_digest(ID, DEVICE, SERVER, &CN, &SN),
        ] {
            assert_ne!(sas, other);
        }
        let commitment = compute_commitment(ID, SERVER, DEVICE, &CN);
        for other in [
            compute_commitment(id2, SERVER, DEVICE, &CN),
            compute_commitment(ID, b"server-spkj", DEVICE, &CN),
            compute_commitment(ID, SERVER, b"device-spkj", &CN),
            compute_commitment(ID, SERVER, DEVICE, &[3; 32]),
            compute_commitment(ID, DEVICE, SERVER, &CN),
            // Same fields, other domain.
            hash_fields(&[SAS_DOMAIN, ID.as_bytes(), SERVER, DEVICE, &CN]),
        ] {
            assert_ne!(commitment, other);
        }
    }

    /// SEC-PAIR-05: moving one byte across any field boundary changes the hash, although the
    /// plain concatenation stays the same.
    #[test]
    fn sec_pair_05_moving_bytes_between_fields_changes_the_digest() {
        let sas: [&[u8]; 6] = [SAS_DOMAIN, ID.as_bytes(), SERVER, DEVICE, &CN, &SN];
        let commit: [&[u8]; 5] = [COMMIT_DOMAIN, ID.as_bytes(), SERVER, DEVICE, &CN];
        for fields in [&sas[..], &commit[..]] {
            let original = hash_fields(fields);
            for i in 0..fields.len() - 1 {
                let pair = [fields[i], fields[i + 1]].concat();
                for split in [fields[i].len() - 1, fields[i].len() + 1] {
                    let (left, right) = pair.split_at(split);
                    let mut moved = fields.to_vec();
                    moved[i] = left;
                    moved[i + 1] = right;
                    assert_eq!(moved.concat(), fields.concat());
                    assert_ne!(hash_fields(&moved), original, "boundary {i}");
                }
            }
        }
        // The same through the functions that are actually used.
        let (server, device) = (b"server-spkid", b"evice-spki");
        assert_ne!(
            compute_commitment(ID, server, device, &CN),
            compute_commitment(ID, SERVER, DEVICE, &CN)
        );
        assert_ne!(
            sas_digest(ID, server, device, &CN, &SN),
            sas_digest(ID, SERVER, DEVICE, &CN, &SN)
        );
    }

    const FAKE_SERVER: &[u8] = b"attacker-server-spki";

    fn counter_nonce(n: u64) -> [u8; 32] {
        let mut sn = [0u8; 32];
        sn[24..].copy_from_slice(&n.to_be_bytes());
        sn
    }

    /// SEC-PAIR-10: v1 could be searched. The phone had already sent its nonce when the fake
    /// bridge chose `serverNonce`, so the bridge tried values until the phone showed the real
    /// PC's code. `GROUND` was found that way (249,420 tries); the test only checks the result.
    #[test]
    fn sec_pair_10_v1_code_could_be_ground() {
        fn v1(server: &[u8], device: &[u8], cn: &[u8; 32], sn: &[u8; 32]) -> String {
            let fields: [&[u8]; 6] = [b"agettalk-sas-v1", ID.as_bytes(), server, device, cn, sn];
            decimal6(&Sha256::digest(fields.concat()).into())
        }
        const GROUND: u64 = 249_419;
        // Shown by the real PC, for the attacker's own key and nonce.
        let pc = v1(SERVER, b"attacker-device-spki", &[3; 32], &[4; 32]);
        assert_eq!(pc, "070158");
        // Shown by the phone, which talks to the fake bridge.
        let phone = |n| v1(FAKE_SERVER, DEVICE, &CN, &counter_nonce(n));
        assert_eq!(phone(GROUND), pc);
    }

    /// The phone's side of PROTOCOL.md §2, reduced to its order. The real phone is written in
    /// Dart and tested there. The types enforce the order here: the nonce can only be taken from
    /// [`FixedPhone`], and creating one uses up the [`CommittedPhone`].
    struct CommittedPhone([u8; 32]);

    struct FixedPhone {
        nonce: [u8; 32],
        server_nonce: [u8; 32],
    }

    impl CommittedPhone {
        fn commitment(&self) -> [u8; 32] {
            compute_commitment(ID, FAKE_SERVER, DEVICE, &self.0)
        }
        fn fix(self, server_nonce: [u8; 32]) -> FixedPhone {
            FixedPhone {
                nonce: self.0,
                server_nonce,
            }
        }
    }

    impl FixedPhone {
        fn reveal(&self) -> [u8; 32] {
            self.nonce
        }
        fn digest(&self) -> [u8; 32] {
            sas_digest(ID, FAKE_SERVER, DEVICE, &self.nonce, &self.server_nonce)
        }
    }

    /// SEC-PAIR-10: in v2 the fake bridge must fix `serverNonce` while it only knows the
    /// commitment. The same search still finds a fitting value after the reveal (here for one
    /// digit, to keep it short), but by then it cannot change the phone's code any more. So the
    /// protection is the order, not the hash, and this test does not rely on codes that merely
    /// happen to differ.
    #[test]
    fn sec_pair_10_v2_server_nonce_is_fixed_before_the_reveal() {
        let phone = CommittedPhone(CN);
        // Everything the fake bridge has when it must answer. It is not enough to compute a code:
        // another client nonce would give another digest for the same server nonce.
        let commitment = phone.commitment();
        let sent = counter_nonce(0);
        assert_ne!(
            sas_digest(ID, FAKE_SERVER, DEVICE, &CN, &sent),
            sas_digest(ID, FAKE_SERVER, DEVICE, &[9; 32], &sent)
        );
        let phone = phone.fix(sent);

        // Only now is the nonce known, and it must be the committed one.
        let nonce = phone.reveal();
        assert_eq!(
            compute_commitment(ID, FAKE_SERVER, DEVICE, &nonce),
            commitment
        );
        let last_digit = |sn: &[u8; 32]| {
            let code = compute_sas(ID, FAKE_SERVER, DEVICE, &nonce, sn);
            code.as_bytes()[5] - b'0'
        };
        // Any digit other than the one the fixed value gives.
        let target = (last_digit(&sent) + 1) % 10;
        let late = (1..1000)
            .map(counter_nonce)
            .find(|sn| last_digit(sn) == target)
            .expect("a one-digit search succeeds; the inputs are fixed");
        // Too late: the phone's digest still belongs to the value that was sent first.
        assert_eq!(
            phone.digest(),
            sas_digest(ID, FAKE_SERVER, DEVICE, &nonce, &sent)
        );
        assert_ne!(
            phone.digest(),
            sas_digest(ID, FAKE_SERVER, DEVICE, &nonce, &late)
        );
    }
}
