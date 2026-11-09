//! SEAL `BFVDefault(4096)` 파라미터 (n = 4096, Q ≈ 2^109, 3 prime) 에서의 회귀 테스트 (REVIEW R-19).
//!
//! 지금 되는 것 (keygen / encrypt / decrypt / HomAdd / RNS-native mod switch) 과
//! 아직 안 되는 것 (HomMul — lifted-i128 bound, HPS 필요) 을 둘 다 고정한다.
//! HPS 가 들어오면 `hom_mul_needs_hps_at_seal_scale` 를 정확성 테스트로 바꿀 것.

use bfv::rns_bfv::{
    decrypt::{decrypt, invariant_noise_budget},
    encrypt::encrypt,
    keygen::keygen,
    mod_switch::{mod_switch, next_level_params, switch_sk},
    ops::{hom_add, hom_mul},
    params::RnsBfvParams,
};
use bfv::SecretDist;
use lattice_math::primes::{find_primitive_2n_root, SEAL_N4096_Q_PRIMES};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

const N: usize = 4096;
const T: u64 = 65537; // batching 호환 (65537 ≡ 1 mod 8192)

fn seal_params() -> RnsBfvParams {
    let primes = SEAL_N4096_Q_PRIMES.to_vec();
    let psis = primes.iter().map(|&q| find_primitive_2n_root(N, q)).collect();
    RnsBfvParams::new(N, primes, psis, T, SecretDist::UniformTernary, 21)
}

fn plaintext(seed: u64) -> Vec<u64> {
    (0..N as u64).map(|i| (i.wrapping_mul(7919) ^ seed) % T).collect()
}

#[test]
fn seal_parameters_are_128_bit_and_levels_rise_as_primes_drop() {
    let top = seal_params();
    assert_eq!(top.security_level(), Some(128));
    let mid = next_level_params(&top); // 72 bit
    assert_eq!(mid.security_level(), Some(192));
    assert_eq!(next_level_params(&mid).security_level(), Some(256)); // 36 bit
}

#[test]
fn encrypt_decrypt_and_add_at_seal_scale() {
    let p = seal_params();
    let mut rng = ChaCha20Rng::from_seed([0x5E; 32]);
    let (sk, pk) = keygen(&mut rng, &p);

    let (m1, m2) = (plaintext(1), plaintext(2));
    let c1 = encrypt(&mut rng, &p, &pk, &m1);
    let c2 = encrypt(&mut rng, &p, &pk, &m2);
    assert_eq!(decrypt(&p, &sk, &c1), m1);
    assert!(invariant_noise_budget(&p, &sk, &c1) > 60, "fresh budget at Q≈2^109");

    let sum: Vec<u64> = m1.iter().zip(&m2).map(|(a, b)| (a + b) % T).collect();
    assert_eq!(decrypt(&p, &sk, &hom_add(&p, &c1, &c2)), sum);
}

#[test]
fn mod_switch_chain_at_seal_scale() {
    // REVIEW R-06 이전엔 Q·Q' ≥ 2^128 로 첫 단계에서 assert.
    let top = seal_params();
    let mid = next_level_params(&top);
    let low = next_level_params(&mid);
    let mut rng = ChaCha20Rng::from_seed([0x5F; 32]);
    let (sk, pk) = keygen(&mut rng, &top);
    let m = plaintext(3);
    let c = encrypt(&mut rng, &top, &pk, &m);

    let (c_mid, sk_mid) = (mod_switch(&top, &mid, &c), switch_sk(&sk, &top, &mid));
    assert_eq!(decrypt(&mid, &sk_mid, &c_mid), m, "3 → 2 primes");
    let (c_low, sk_low) = (mod_switch(&mid, &low, &c_mid), switch_sk(&sk_mid, &mid, &low));
    assert_eq!(decrypt(&low, &sk_low, &c_low), m, "2 → 1 prime");

    // budget 은 prime 을 하나 뗄 때마다 대략 log2(q_ℓ) ≈ 36 비트씩 줄어야 한다.
    let b = [
        invariant_noise_budget(&top, &sk, &c),
        invariant_noise_budget(&mid, &sk_mid, &c_mid),
        invariant_noise_budget(&low, &sk_low, &c_low),
    ];
    assert!(b[0] > b[1] && b[1] > b[2] && b[2] > 0, "budgets {b:?}");
    assert!((25..=40).contains(&(b[0] - b[1])), "drop per prime {b:?}");
}

#[test]
#[should_panic(expected = "HPS needed")]
fn hom_mul_needs_hps_at_seal_scale() {
    // 알려진 한계: lifted-i128 tensor 는 t·N·Q² + Q < 2^128 필요 (결정 B1).
    let p = seal_params();
    let mut rng = ChaCha20Rng::from_seed([0x60; 32]);
    let (_sk, pk) = keygen(&mut rng, &p);
    let c = encrypt(&mut rng, &p, &pk, &plaintext(4));
    let _ = hom_mul(&p, &c, &c);
}
