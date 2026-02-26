use enigma_x::*;
use pqcrypto_kyber::kyber512;
use pqcrypto_dilithium::dilithium2;
use rand::Rng;

#[test]
fn test_replay_attack_rejected() {
    let (pk, sk) = kyber512::keypair();
    let (sign_pk, sign_sk) = dilithium2::keypair();

    let mut session = session::SessionState::new([0u8; 32]);
    let prev = vec![];
    let msg = b"replay test";

    let packet = encrypt::encrypt_message(msg, &pk, &sign_sk, 1, &prev);

    let _ = decrypt::decrypt_message(&packet, &sk, &sign_pk, &prev, &mut session).unwrap();

    let replay = decrypt::decrypt_message(&packet, &sk, &sign_pk, &prev, &mut session);

    assert!(replay.is_none());
}

#[test]
fn test_ciphertext_tampering_fails() {
    let (pk, sk) = kyber512::keypair();
    let (sign_pk, sign_sk) = dilithium2::keypair();

    let mut session = session::SessionState::new([0u8; 32]);
    let prev = vec![];
    let msg = b"tamper test";

    let mut packet = encrypt::encrypt_message(msg, &pk, &sign_sk, 1, &prev);

    packet[20] ^= 0xFF;

    let result = decrypt::decrypt_message(&packet, &sk, &sign_pk, &prev, &mut session);

    assert!(result.is_none());
}

#[test]
fn test_signature_forgery_fails() {
    let (pk, sk) = kyber512::keypair();
    let (sign_pk, sign_sk) = dilithium2::keypair();
    let (_, fake_sk) = dilithium2::keypair();

    let mut session = session::SessionState::new([0u8; 32]);
    let prev = vec![];
    let msg = b"signature test";

    let packet = encrypt::encrypt_message(msg, &pk, &fake_sk, 1, &prev);

    let result = decrypt::decrypt_message(&packet, &sk, &sign_pk, &prev, &mut session);

    assert!(result.is_none());
}

#[test]
fn test_epoch_rollback_rejected() {
    let (pk, sk) = kyber512::keypair();
    let (sign_pk, sign_sk) = dilithium2::keypair();

    let mut session = session::SessionState::new([0u8; 32]);
    let prev = vec![];

    let packet1 = encrypt::encrypt_message(b"msg1", &pk, &sign_sk, 2, &prev);
    let _ = decrypt::decrypt_message(&packet1, &sk, &sign_pk, &prev, &mut session).unwrap();

    let packet2 = encrypt::encrypt_message(b"msg2", &pk, &sign_sk, 1, &prev);

    let result = decrypt::decrypt_message(&packet2, &sk, &sign_pk, &prev, &mut session);

    assert!(result.is_none());
}

#[test]
fn test_truncated_packet_fails() {
    let (pk, sk) = kyber512::keypair();
    let (sign_pk, sign_sk) = dilithium2::keypair();

    let mut session = session::SessionState::new([0u8; 32]);
    let prev = vec![];

    let packet = encrypt::encrypt_message(b"truncate test", &pk, &sign_sk, 1, &prev);

    let truncated = &packet[..packet.len()/2];

    let result = decrypt::decrypt_message(truncated, &sk, &sign_pk, &prev, &mut session);

    assert!(result.is_none());
}

#[test]
fn test_random_packet_fails() {
    let (_, sk) = kyber512::keypair();
    let (sign_pk, _) = dilithium2::keypair();

    let mut session = session::SessionState::new([0u8; 32]);
    let prev = vec![];

    let mut rng = rand::thread_rng();
    let mut random_packet = vec![0u8; 512];
    rng.fill(&mut random_packet[..]);

    let result = decrypt::decrypt_message(&random_packet, &sk, &sign_pk, &prev, &mut session);

    assert!(result.is_none());
}

#[test]
fn test_large_payload() {
    let (pk, sk) = kyber512::keypair();
    let (sign_pk, sign_sk) = dilithium2::keypair();

    let mut session = session::SessionState::new([0u8; 32]);
    let prev = vec![];

    let large_msg = vec![0u8; 1024 * 64];

    let packet = encrypt::encrypt_message(&large_msg, &pk, &sign_sk, 1, &prev);

    let decrypted = decrypt::decrypt_message(&packet, &sk, &sign_pk, &prev, &mut session).unwrap();

    assert_eq!(large_msg, decrypted);
}
