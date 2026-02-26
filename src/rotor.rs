use sha3::{Sha3_256, Digest};

pub fn derive_rotor_key(
    seed: &[u8],
    epoch: u32,
    previous_ciphertext: &[u8]
) -> [u8; 32] {

    let mut hasher = Sha3_256::new();
    hasher.update(seed);
    hasher.update(epoch.to_be_bytes());
    hasher.update(previous_ciphertext);

    let result = hasher.finalize();

    let mut key = [0u8; 32];
    key.copy_from_slice(&result[..32]);

    key
}
