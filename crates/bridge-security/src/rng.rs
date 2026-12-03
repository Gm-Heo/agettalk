//! OS CSPRNG access. Failures are surfaced (fail closed), never replaced by a weaker RNG.

#[derive(Debug, thiserror::Error)]
#[error("OS random number generator unavailable")]
pub struct RngError;

pub fn random_bytes<const N: usize>() -> Result<[u8; N], RngError> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|_| RngError)?;
    Ok(buf)
}

pub fn b64url(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .ok()
}

/// Exactly 32 bytes in their one canonical spelling: no padding, no other alphabet, and no stray
/// bits in the last character.
pub fn b64url_decode_32(s: &str) -> Option<[u8; 32]> {
    let bytes: [u8; 32] = b64url_decode(s)?.try_into().ok()?;
    (b64url(&bytes) == s).then_some(bytes)
}

pub fn b64std(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

pub fn b64std_decode(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(s).ok()
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let out = Sha256::digest(data);
    let mut a = [0u8; 32];
    a.copy_from_slice(out.as_slice());
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64url_decode_32_accepts_only_the_canonical_form() {
        let bytes = [0xfb; 32];
        let good = b64url(&bytes);
        assert_eq!(good.len(), 43);
        assert!(good.contains('-') || good.contains('_'));
        assert_eq!(b64url_decode_32(&good), Some(bytes));
        let zeros = b64url(&[0; 32]);
        for bad in [
            String::new(),
            format!("{good}="),
            format!(" {good}"),
            format!("{good}\n"),
            b64std(&bytes),
            b64std(&bytes).trim_end_matches('=').to_string(),
            b64url(&[0; 31]),
            b64url(&[0; 33]),
            // The same 32 bytes, but with an unused bit of the last character set.
            format!("{}B", &zeros[..42]),
        ] {
            assert_eq!(b64url_decode_32(&bad), None, "{bad:?}");
        }
    }
}
