use ed25519_dalek::SigningKey;
use zeroize::Zeroizing;

#[derive(Debug, PartialEq, Eq)]
pub enum CryptoError {
    RngFailure(String),
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CryptoError::RngFailure(msg) => write!(f, "CSPRNG failure: {msg}"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Generates a fresh Ed25519 keypair, returning `[32-byte secret seed || 32-byte public key]`.
/// All secret buffers are wrapped in `Zeroizing` so they are wiped from memory on drop.
pub fn generate_ed25519_keypair() -> Result<Zeroizing<[u8; 64]>, CryptoError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(seed.as_mut()).map_err(|e| CryptoError::RngFailure(e.to_string()))?;

    let signing_key = SigningKey::from_bytes(&seed);
    let verifying_key = signing_key.verifying_key();

    let mut combined = Zeroizing::new([0u8; 64]);
    combined[..32].copy_from_slice(seed.as_ref());
    combined[32..64].copy_from_slice(verifying_key.as_bytes());
    Ok(combined)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{SigningKey, VerifyingKey};

    #[test]
    fn generates_valid_unique_ed25519_keypairs() {
        let kp1 = generate_ed25519_keypair().expect("first keygen should succeed");
        let kp2 = generate_ed25519_keypair().expect("second keygen should succeed");

        assert_ne!(&kp1[..], &kp2[..], "two generated keypairs must be distinct");

        let seed1: [u8; 32] = kp1[..32].try_into().unwrap();
        let pub1: [u8; 32] = kp1[32..64].try_into().unwrap();

        let signing_key = SigningKey::from_bytes(&seed1);
        let derived_pub = signing_key.verifying_key();
        let parsed_pub = VerifyingKey::from_bytes(&pub1).expect("public key must be valid Ed25519");

        assert_eq!(derived_pub, parsed_pub, "public key must match secret seed");
    }
}
