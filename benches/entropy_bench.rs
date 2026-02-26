use criterion::{criterion_group, criterion_main, Criterion};
use enigma_x::rotor::derive_rotor_key;

use std::collections::HashMap;
use std::fs::File;
use std::io::Write;

fn compute_shannon_entropy(data: &[u8]) -> f64 {
    let mut freq = [0usize; 256];
    for byte in data {
        freq[*byte as usize] += 1;
    }

    let len = data.len() as f64;
    let mut entropy = 0.0;

    for count in freq.iter() {
        if *count > 0 {
            let p = *count as f64 / len;
            entropy -= p * p.log2();
        }
    }

    entropy
}

fn compute_min_entropy(data: &[u8]) -> f64 {
    let mut freq = [0usize; 256];
    for byte in data {
        freq[*byte as usize] += 1;
    }

    let max_freq = *freq.iter().max().unwrap() as f64;
    let len = data.len() as f64;

    - (max_freq / len).log2()
}

fn rotor_entropy_analysis(c: &mut Criterion) {
    let mut all_bytes = Vec::new();

    let seed = [0u8; 32];
    let prev = vec![1u8; 32];

    for i in 0..100_000 {
        let key = derive_rotor_key(&seed, i, &prev);
        all_bytes.extend_from_slice(&key);
    }

    let shannon = compute_shannon_entropy(&all_bytes);
    let min_entropy = compute_min_entropy(&all_bytes);

    println!("Shannon entropy per byte: {:.6}", shannon);
    println!("Min entropy per byte: {:.6}", min_entropy);

    let mut file = File::create("rotor_keys.bin").unwrap();
    file.write_all(&all_bytes).unwrap();

    c.bench_function("rotor_generation_100k", |b| {
        b.iter(|| {
            for i in 0..1000 {
                derive_rotor_key(&seed, i, &prev);
            }
        })
    });
}

criterion_group!(benches, rotor_entropy_analysis);
criterion_main!(benches);
