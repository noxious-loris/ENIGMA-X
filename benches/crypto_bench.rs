use criterion::{criterion_group, criterion_main, Criterion};
use pqcrypto_kyber::kyber512;
use pqcrypto_dilithium::dilithium2;
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use chacha20poly1305::aead::{Aead, KeyInit};

fn kyber_bench(c: &mut Criterion) {
    let (pk, sk) = kyber512::keypair();

    c.bench_function("kyber keypair", |b| {
        b.iter(|| kyber512::keypair())
    });

    c.bench_function("kyber encapsulate", |b| {
        b.iter(|| kyber512::encapsulate(&pk))
    });

    let (ss, ct) = kyber512::encapsulate(&pk);

    c.bench_function("kyber decapsulate", |b| {
        b.iter(|| kyber512::decapsulate(&ct, &sk))
    });
}

fn dilithium_bench(c: &mut Criterion) {
    let (pk, sk) = dilithium2::keypair();
    let msg = b"benchmark message";

    c.bench_function("dilithium sign", |b| {
        b.iter(|| dilithium2::sign(msg, &sk))
    });

    let signed = dilithium2::sign(msg, &sk);

    c.bench_function("dilithium verify", |b| {
        b.iter(|| dilithium2::open(&signed, &pk))
    });
}

fn chacha_bench(c: &mut Criterion) {
    let key = [0u8; 32];
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    let nonce = [0u8; 12];
    let msg = vec![0u8; 1024];

    c.bench_function("chacha encrypt 1KB", |b| {
        b.iter(|| cipher.encrypt(Nonce::from_slice(&nonce), msg.as_ref()))
    });
}

criterion_group!(benches, kyber_bench, dilithium_bench, chacha_bench);
criterion_main!(benches);
