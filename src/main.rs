use enigma_x::encrypt;
use enigma_x::decrypt;
use enigma_x::session::SessionState;

use pqcrypto_kyber::kyber512;
use pqcrypto_dilithium::dilithium2;
use encrypt::encrypt_message;
use decrypt::decrypt_message;

fn main() {
    let initial_key =[0u8;32];
    let mut session = SessionState::new(initial_key);
    println!("=== ENIGMA-X Network Simulation ===");

    // -----------------------------
    // DEVICE A (Sender)
    // -----------------------------

    // Kyber keypair (for key exchange)
    let (a_kyber_pk, a_kyber_sk) = kyber512::keypair();

    // Dilithium keypair (for identity)
    let (a_sign_pk, a_sign_sk) = dilithium2::keypair();


    // -----------------------------
    // DEVICE B (Receiver)
    // -----------------------------

    let (b_kyber_pk, b_kyber_sk) = kyber512::keypair();
    let (b_sign_pk, b_sign_sk) = dilithium2::keypair();


    // -----------------------------
    // SIMULATED MESSAGE
    // -----------------------------

    let message = b"Secure IoT/Web3 Message via ENIGMA-X";
    let epoch = 1;

    // First packet has no previous ciphertext
    let previous_ciphertext: Vec<u8> = vec![];

    println!("Original Message: {}", String::from_utf8_lossy(message));


    // -----------------------------
    // ENCRYPTION (Device A -> B)
    // -----------------------------

    let encrypted_packet = encrypt_message(
        message,
        &b_kyber_pk,
        &a_sign_sk,
        epoch,
        &previous_ciphertext
    );

    println!("Encrypted Packet Size: {} bytes", encrypted_packet.len());


    // -----------------------------
    // DECRYPTION (Device B)
    // -----------------------------

    let decrypted = decrypt_message(
        &encrypted_packet,
        &b_kyber_sk,
        &a_sign_pk,
        &previous_ciphertext,
        &mut session,
    );

    match decrypted {
        Some(plaintext) => {
            println!("Decrypted Message: {}", String::from_utf8_lossy(&plaintext));
        },
        None => {
            println!("Decryption failed or signature invalid.");
        }
    }

    println!("=== Simulation Complete ===");
}
