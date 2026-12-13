use criterion::{black_box, criterion_group, criterion_main, Criterion};
use topayz512::hash::Hash;
use topayz512::kem::Kem;
use topayz512::sig::Sig;

fn bench_ml_kem_1024(c: &mut Criterion) {
    let (pk, sk) = Kem::keygen();
    let (ct, _) = Kem::encapsulate(&pk).expect("encapsulate");

    c.bench_function("ml_kem_1024_keygen", |b| b.iter(|| black_box(Kem::keygen())));
    c.bench_function("ml_kem_1024_encapsulate", |b| {
        b.iter(|| black_box(Kem::encapsulate(&pk).expect("encapsulate")))
    });
    c.bench_function("ml_kem_1024_decapsulate", |b| {
        b.iter(|| black_box(Kem::decapsulate(&sk, &ct).expect("decapsulate")))
    });
}

fn bench_ml_dsa_87(c: &mut Criterion) {
    let (vk, sk) = Sig::keygen();
    let msg = b"TOPAY-Z512 benchmark transaction payload";
    let sig = Sig::sign(&sk, msg);

    c.bench_function("ml_dsa_87_keygen", |b| b.iter(|| black_box(Sig::keygen())));
    c.bench_function("ml_dsa_87_sign", |b| {
        b.iter(|| black_box(Sig::sign(&sk, black_box(msg))))
    });
    c.bench_function("ml_dsa_87_verify", |b| {
        b.iter(|| black_box(Sig::verify(&vk, black_box(msg), &sig).expect("verify")))
    });
}

fn bench_sha3_512(c: &mut Criterion) {
    let payload = [0xABu8; 1024];
    c.bench_function("sha3_512_1kb", |b| {
        b.iter(|| black_box(Hash::new(black_box(&payload))))
    });
}

criterion_group!(benches, bench_ml_kem_1024, bench_ml_dsa_87, bench_sha3_512);
criterion_main!(benches);
