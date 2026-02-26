use chacha20poly1305::{
    ChaCha20Poly1305,
    Key,
    Nonce,
};
use chacha20poly1305::aead::{Aead, KeyInit};

use pqcrypto_kyber::kyber512;
use pqcrypto_dilithium::dilithium2;


use pqcrypto_traits::kem::SharedSecret as _;

use pqcrypto_traits::kem::Ciphertext as _;
use pqcrypto_traits::sign::SignedMessage as _;

use crate::rotor::derive_rotor_key;
use crate::packet::EnigmaPacket;

use crate::session::SessionState;

pub fn decrypt_message(
    packet_bytes: &[u8],
    kyber_sk: &kyber512::SecretKey,
    verify_pk: &dilithium2::PublicKey,
    previous_ciphertext: &[u8],
    session: &mut SessionState,
) -> Option<Vec<u8>> {

    let packet: EnigmaPacket = bincode::deserialize(packet_bytes).ok()?;

    if !session.check_replay(packet.rotor_epoch){
        return None; //rejct replayed packet
    }

    let kyber_ct =
    kyber512::Ciphertext::from_bytes(packet.kyber_ciphertext.as_slice()).ok()?;

    let shared_secret = kyber512::decapsulate(&kyber_ct, kyber_sk);

    let key_bytes = derive_rotor_key(shared_secret.as_bytes(), packet.rotor_epoch, previous_ciphertext);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));

    let signed =
    dilithium2::SignedMessage::from_bytes(packet.signature.as_slice()).ok()?;

    let verified =
    dilithium2::open(&signed, verify_pk).ok()?;

    if verified != packet.encrypted_payload {
        return None;
    }

    let plaintext = cipher.decrypt(
        Nonce::from_slice(&packet.nonce),
        packet.encrypted_payload.as_ref(),
    ).ok()?;
    //update rotor State
    session.update_key(&packet.encrypted_payload, packet.rotor_epoch);

    Some(plaintext)
}
