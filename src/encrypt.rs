use rand::rngs::OsRng;
use rand::RngCore;

use chacha20poly1305::{
    ChaCha20Poly1305,
    Key,
    Nonce,
};
use chacha20poly1305::aead::{Aead, KeyInit};

use pqcrypto_kyber::kyber512;
use pqcrypto_dilithium::dilithium2;

use pqcrypto_traits::kem::Ciphertext as _;
use pqcrypto_traits::sign::SignedMessage as _;

use crate::rotor::derive_rotor_key;
use crate::packet::EnigmaPacket;

use pqcrypto_traits::kem::SharedSecret as _;

pub fn encrypt_message(
    payload: &[u8],
    peer_pub: &kyber512::PublicKey,
    signing_sk: &dilithium2::SecretKey,
    epoch: u32,
    previous_ciphertext: &[u8],
) -> Vec<u8> {

    // PQ key encapsulation
    let (shared_secret, kyber_ct) = kyber512::encapsulate(peer_pub);

    // Rotor-derived key
    let key_bytes = derive_rotor_key(shared_secret.as_bytes(), epoch, previous_ciphertext);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));

    // Nonce
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);

    let ciphertext = cipher
    .encrypt(Nonce::from_slice(&nonce), payload)
    .expect("encryption failure");

    // Sign encrypted payload
    let signed = dilithium2::sign(&ciphertext, signing_sk);

    let packet = EnigmaPacket {
        version: 1,
        rotor_epoch: epoch,
        nonce,
        kyber_ciphertext: kyber_ct.as_bytes().to_vec(),
        encrypted_payload: ciphertext,
        signature: signed.as_bytes().to_vec(),
    };

    bincode::serialize(&packet).unwrap()
}
