//! A password or product key: wiped when dropped, never shown by `Debug`.

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: String) -> Self {
        Secret(value)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// A password for the VM account that the "만들기" button offers: 16 characters from a set
/// without look-alikes, with at least one lower-case letter, upper-case letter and digit.
pub fn generate_password() -> Result<Secret, getrandom::Error> {
    const SET: &[u8] = b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    loop {
        let mut raw = zeroize::Zeroizing::new([0u8; 16]);
        getrandom::fill(raw.as_mut())?;
        let mut s = String::with_capacity(16);
        for b in raw.iter() {
            // 256 % 56 != 0: a tiny bias, irrelevant for a 16-character password.
            s.push(char::from(SET[usize::from(*b) % SET.len()]));
        }
        let ok = s.chars().any(|c| c.is_ascii_lowercase())
            && s.chars().any(|c| c.is_ascii_uppercase())
            && s.chars().any(|c| c.is_ascii_digit());
        let secret = Secret::new(s);
        if ok {
            return Ok(secret);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_passwords_pass_the_rules() {
        for _ in 0..20 {
            let p = generate_password().unwrap();
            assert_eq!(p.expose().len(), 16);
            assert!(crate::check::password(p.expose(), "agent").is_ok());
        }
    }
}
