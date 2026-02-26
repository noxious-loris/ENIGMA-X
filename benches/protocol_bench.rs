use criterion::{criterion_group, criterion_main, Criterion};
use enigma_x::encrypt::encrypt_message;
use enigma_x::decrypt::decrypt_message;
use enigma_x::session::SessionState;
use pqcrypto_kyber::kyber512;
use pqcrypto_dilithium::dilithium2;

fn full_protocol(c: &mut Criterion) {
    let (pk, sk) = kyber512::keypair();
    let (sign_pk, sign_sk) = dilithium2::keypair();

    let mut session = SessionState::new([0u8; 32]);

    let message = vec![0u8; 1024];
    let prev = vec![];

    c.bench_function("full encrypt-decrypt 1KB", |b| {
        b.iter(|| {
            let enc = encrypt_message(&message, &pk, &sign_sk, 1, &prev);
            decrypt_message(&enc, &sk, &sign_pk, &prev, &mut session);
        })
    });
}

criterion_group!(benches, full_protocol);
criterion_main!(benches);
