use ring::rand::{SecureRandom, SystemRandom};

use crate::error::RoomError;

/// 32 bytes from the OS CSPRNG. RNG failure fails closed.
pub(crate) fn bytes32() -> Result<[u8; 32], RoomError> {
    let mut b = [0u8; 32];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| RoomError::Internal)?;
    Ok(b)
}

/// Unguessable identifier: `prefix` + 32 lowercase hex chars (128 bits). Fits the protocol
/// identifier charset.
pub(crate) fn id(prefix: &str) -> Result<String, RoomError> {
    let mut b = [0u8; 16];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| RoomError::Internal)?;
    let mut s = String::with_capacity(prefix.len() + 32);
    s.push_str(prefix);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    Ok(s)
}
