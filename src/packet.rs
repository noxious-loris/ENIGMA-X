use serde::{Serialize, Deserialize};
#[derive(Serialize, Deserialize)]
pub struct EnigmaPacket {
    pub version: u8,
    pub rotor_epoch: u32,
    pub nonce: [u8; 12],
    pub kyber_ciphertext: Vec<u8>,
    pub encrypted_payload: Vec<u8>,
    pub signature: Vec<u8>,
}
