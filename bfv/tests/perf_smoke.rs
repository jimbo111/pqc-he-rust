//! Phase 11 — manual timing smoke test (no Criterion dep).
//!
//! Realease 빌드 + `cargo test --release -p bfv --test perf_smoke -- --nocapture`.
//! n=1024 q=12289 t=2 toy params 으로 측정.

use std::time::Instant;

use bfv::{decrypt::try_decrypt, encrypt::try_encrypt, keygen::keygen, ops::try_hom_add, params::BfvParams};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

#[test]
fn perf_smoke_n1024_binary() {
    let params = BfvParams::toy_n1024();
    let mut rng = ChaCha20Rng::from_seed([0xAB; 32]);

    let t0 = Instant::now();
    let (sk, pk) = keygen(&mut rng, &params);
    let dt_keygen = t0.elapsed();

    let m_a: Vec<u64> = (0..params.n()).map(|i| (i as u64) & 1).collect();
    let m_b: Vec<u64> = (0..params.n()).map(|i| ((i + 1) as u64) & 1).collect();

    let t0 = Instant::now();
    let ct_a = try_encrypt(&mut rng, &params, &pk, &m_a).unwrap();
    let dt_encrypt = t0.elapsed();

    let ct_b = try_encrypt(&mut rng, &params, &pk, &m_b).unwrap();

    let t0 = Instant::now();
    let ct_sum = try_hom_add(&params, &ct_a, &ct_b).unwrap();
    let dt_homadd = t0.elapsed();

    let t0 = Instant::now();
    let dec = try_decrypt(&params, &sk, &ct_sum).unwrap();
    let dt_decrypt = t0.elapsed();

    println!("\n=== BFV perf (n={}, q={}, t={}) ===", params.n(), params.q(), params.t());
    println!("  keygen:   {:>8.3} ms", dt_keygen.as_secs_f64() * 1000.0);
    println!("  encrypt:  {:>8.3} ms", dt_encrypt.as_secs_f64() * 1000.0);
    println!("  hom_add:  {:>8.3} ms", dt_homadd.as_secs_f64() * 1000.0);
    println!("  decrypt:  {:>8.3} ms", dt_decrypt.as_secs_f64() * 1000.0);

    // sanity check correctness
    let expected: Vec<u64> = m_a.iter().zip(&m_b).map(|(a, b)| (a + b) % params.t()).collect();
    assert_eq!(dec, expected);
}
