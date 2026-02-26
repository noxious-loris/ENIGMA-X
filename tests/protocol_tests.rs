use enigma_x::*;
use pqcrypto_kyber::kyber512;
use pqcrypto_dilithium::dilithium2;

#[test]
fn test_encrypt_decrypt() {
    let (pk, sk) = kyber512::keypair();
    let (sign_pk, sign_sk) = dilithium2::keypair();

    let mut session = session::SessionState::new([0u8; 32]);

    let message = b"secure test message";
    let prev = vec![];

    let encrypted = encrypt::encrypt_message(
        message,
        &pk,
        &sign_sk,
        1,
        &prev,
    );

    let decrypted = decrypt::decrypt_message(
        &encrypted,
        &sk,
        &sign_pk,
        &prev,
        &mut session,
    ).unwrap();

    assert_eq!(message.to_vec(), decrypted);
}
