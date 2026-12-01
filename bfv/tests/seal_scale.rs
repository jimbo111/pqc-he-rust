//! SEAL `BFVDefault(4096)` 소수 (n = 4096, 3 prime ≈ 2^109) 에서의 회귀 테스트 (REVIEW R-19).
//!
//! keygen / encrypt / decrypt / HomAdd / RNS-native mod switch / **HPS HomMul** (REVIEW R-22) 을 고정한다.
//! (이전엔 lifted-i128 tensor 의 `t·N·Q² < 2^128` 때문에 HomMul 이 assert 로 멈췄다.)
//!
//! 두 가지 파라미터 (BFV-1 — `security_level()` 은 key-switching modulus `Q·P` 를 센다):
//! - [`seal_params`]: **SEAL 과 같은 구조** — data = 처음 2 prime (72 bit), special = 마지막 prime (37 bit).
//!   합 109 bit → 128-bit. 곱셈 depth 1.
//! - [`wide_params`]: 3 prime 전부 data (109 bit) + 자동 61-bit special prime → 합 170 bit, **보안 주장 불가
//!   (`None`)**. Q ≈ 2^109 규모의 HPS / mod switch 회귀용.

mod common;

use bfv::rns_bfv::{
    decrypt::{try_decrypt, try_invariant_noise_budget},
    encrypt::try_encrypt,
    keygen::keygen,
    mod_switch::{try_mod_switch, try_next_level_params},
    ops::{try_hom_add, try_hom_mul},
    relin::{try_keygen_relin, try_relinearize},
    params::RnsBfvParams,
};
use bfv::SecretDist;
use lattice_math::primes::{find_primitive_2n_root, SEAL_N4096_Q_PRIMES};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

use common::negacyclic_mul_mod_t;

const N: usize = 4096;
const T: u64 = 65537; // batching 호환 (65537 ≡ 1 mod 8192)

/// SEAL `BFVDefault(4096)` 그대로: 마지막 prime = special prime.
fn seal_params() -> RnsBfvParams {
    common::seal_n4096_params(T)
}

/// 3 prime 전부 data + 자동 special prime — 보안 표 밖 (170 bit), 규모 회귀용.
fn wide_params() -> RnsBfvParams {
    let primes = SEAL_N4096_Q_PRIMES.to_vec();
    let psis = primes.iter().map(|&q| find_primitive_2n_root(N, q)).collect();
    RnsBfvParams::try_new(N, primes, psis, T, SecretDist::UniformTernary, 21).unwrap()
}

fn plaintext(seed: u64) -> Vec<u64> {
    common::plaintext(N, T, seed)
}

/// BFV-1 회귀: `security_level()` 은 data level 이 아니라 **eval key 가 사는 Q·P** 로 판정한다.
/// (수정 전: 3 prime 을 전부 data 로 쓰고 61-bit special prime 을 얹은 170-bit 키에 128 을 주장했다.)
#[test]
fn security_level_counts_the_special_prime() {
    let seal = seal_params();
    assert_eq!(seal.special_prime(), SEAL_N4096_Q_PRIMES[2]);
    assert_eq!(seal.total_modulus_bits(), 109);
    assert_eq!(seal.security_level(), Some(128));
    // 하위 level 도 같은 P: 36 + 37 = 73 bit ≤ 75 → 192.
    let low = try_next_level_params(&seal).unwrap();
    assert_eq!(low.special_prime(), seal.special_prime());
    assert_eq!((low.total_modulus_bits(), low.security_level()), (73, Some(192)));

    let wide = wide_params();
    assert_eq!(wide.special_prime() >> 60, 1, "auto special prime is 61-bit");
    assert_eq!(wide.total_modulus_bits(), 109 + 61);
    assert_eq!(wide.security_level(), None, "109-bit data + 61-bit special prime exceeds the n=4096 table");
    let mid = try_next_level_params(&wide).unwrap(); // 72 + 61 = 133
    assert_eq!(mid.security_level(), None);
    assert_eq!(try_next_level_params(&mid).unwrap().security_level(), Some(128)); // 36 + 61 = 97 ≤ 109
    // 키의 실제 modulus 가 판정에 쓴 값과 같다.
    let mut rng = ChaCha20Rng::from_seed([0x5D; 32]);
    for p in [&seal, &wide] {
        let (sk, _) = keygen(&mut rng, p);
        let rk = try_keygen_relin(&mut rng, p, &sk).unwrap();
        assert_eq!(rk.special_prime(), p.special_prime());
        assert_eq!(rk.keys()[0].0.k(), p.k() + 1, "key residues live over Q·P");
    }
}

#[test]
fn encrypt_decrypt_and_add_at_seal_scale() {
    let p = wide_params();
    let mut rng = ChaCha20Rng::from_seed([0x5E; 32]);
    let (sk, pk) = keygen(&mut rng, &p);

    let (m1, m2) = (plaintext(1), plaintext(2));
    let c1 = try_encrypt(&mut rng, &p, &pk, &m1).unwrap();
    let c2 = try_encrypt(&mut rng, &p, &pk, &m2).unwrap();
    assert_eq!(try_decrypt(&p, &sk, &c1).unwrap(), m1);
    let fresh = try_invariant_noise_budget(&p, &sk, &c1).unwrap();
    eprintln!("n=4096 109-bit data: fresh budget {fresh}");
    assert!(fresh > 60, "fresh budget at Q≈2^109 = {fresh}");

    let sum: Vec<u64> = m1.iter().zip(&m2).map(|(a, b)| (a + b) % T).collect();
    assert_eq!(try_decrypt(&p, &sk, &try_hom_add(&p, &c1, &c2).unwrap()).unwrap(), sum);
}

#[test]
fn mod_switch_chain_at_seal_scale() {
    // REVIEW R-06 이전엔 Q·Q' ≥ 2^128 로 첫 단계에서 assert.
    let top = wide_params();
    let mid = try_next_level_params(&top).unwrap();
    let low = try_next_level_params(&mid).unwrap();
    let mut rng = ChaCha20Rng::from_seed([0x5F; 32]);
    let (sk, pk) = keygen(&mut rng, &top);
    let m = plaintext(3);
    let c = try_encrypt(&mut rng, &top, &pk, &m).unwrap();

    let (c_mid, sk_mid) = (try_mod_switch(&top, &mid, &c).unwrap(), sk.at_level(&mid).unwrap());
    assert_eq!(try_decrypt(&mid, &sk_mid, &c_mid).unwrap(), m, "3 → 2 primes");
    let (c_low, sk_low) = (try_mod_switch(&mid, &low, &c_mid).unwrap(), sk_mid.at_level(&low).unwrap());
    assert_eq!(try_decrypt(&low, &sk_low, &c_low).unwrap(), m, "2 → 1 prime");

    // budget 은 prime 을 하나 뗄 때마다 대략 log2(q_ℓ) ≈ 36 비트씩 줄어야 한다.
    let b = [
        try_invariant_noise_budget(&top, &sk, &c).unwrap(),
        try_invariant_noise_budget(&mid, &sk_mid, &c_mid).unwrap(),
        try_invariant_noise_budget(&low, &sk_low, &c_low).unwrap(),
    ];
    eprintln!("mod switch chain (3 → 2 → 1 prime) budgets: {b:?}");
    assert!(b[0] > b[1] && b[1] > b[2] && b[2] > 0, "budgets {b:?}");
    assert!((25..=40).contains(&(b[0] - b[1])), "drop per prime {b:?}");
}

#[test]
fn hps_hom_mul_at_seal_scale() {
    let p = wide_params();
    let mut rng = ChaCha20Rng::from_seed([0x60; 32]);
    let (sk, pk) = keygen(&mut rng, &p);
    let (m1, m2) = (plaintext(4), plaintext(9));
    let c1 = try_encrypt(&mut rng, &p, &pk, &m1).unwrap();
    let c2 = try_encrypt(&mut rng, &p, &pk, &m2).unwrap();
    let prod = try_hom_mul(&p, &c1, &c2).unwrap();
    assert_eq!(prod.dim(), 3, "relinearization 없음 (R-21) → 3 성분");
    assert_eq!(try_decrypt(&p, &sk, &prod).unwrap(), negacyclic_mul_mod_t(&m1, &m2, T));
    // fresh ≈ 79 bit, t = 2^16 에서 곱셈 1 회 ≈ log2(t·N·‖s‖) ≈ 16 + 12 + 12 → 약 40 bit 남아야 한다.
    let budget = try_invariant_noise_budget(&p, &sk, &prod).unwrap();
    eprintln!("n=4096 109-bit data: budget after one HPS mul {budget}");
    assert!((25..=60).contains(&budget), "budget after one mul = {budget}");
}

/// 상수 평문 3 의 반복 제곱 (곱셈 + RNS relin) — 단계별 budget (fresh 포함). 복호가 틀리거나 budget 0 이면 멈춤.
fn squaring_budgets(p: &RnsBfvParams, seed: u8) -> Vec<u32> {
    let n = p.n();
    let mut rng = ChaCha20Rng::from_seed([seed; 32]);
    let (sk, pk) = keygen(&mut rng, p);
    let rk = try_keygen_relin(&mut rng, p, &sk).unwrap();
    let mut m = vec![0u64; n];
    m[0] = 3;
    let mut ct = try_encrypt(&mut rng, p, &pk, &m).unwrap();
    let mut expect = 3u64;
    let mut budgets = vec![try_invariant_noise_budget(p, &sk, &ct).unwrap()];
    loop {
        let next = try_relinearize(p, &try_hom_mul(p, &ct, &ct).unwrap(), &rk).unwrap();
        expect = expect * expect % T;
        let b = try_invariant_noise_budget(p, &sk, &next).unwrap();
        let mut want = vec![0u64; n];
        want[0] = expect;
        if b == 0 || try_decrypt(p, &sk, &next).unwrap() != want {
            break;
        }
        budgets.push(b);
        ct = next;
    }
    budgets
}

/// 곱셈 + RNS relin (special prime) 반복 — n = 4096 에서의 실측 depth 와 단계별 budget (`dir/noise-notes.md` §3.3).
#[test]
fn depth_with_relinearization_at_seal_scale() {
    // SEAL 구조 (72-bit data, 37-bit special prime, 128-bit): depth 1.
    let seal = squaring_budgets(&seal_params(), 0x61);
    eprintln!("SEAL BFVDefault(4096) (72-bit data + 37-bit P) t=65537 budgets: {seal:?} → depth {}", seal.len() - 1);
    assert!(seal.len() > 1, "budgets {seal:?}");
    // 109-bit data + 61-bit special prime (보안 표 밖): depth 2.
    let wide = squaring_budgets(&wide_params(), 0x61);
    eprintln!("n=4096 109-bit data + 61-bit P t=65537 budgets: {wide:?} → depth {}", wide.len() - 1);
    assert!(wide.len() > 2, "budgets {wide:?}");
}

/// Batching (SIMD) 은 평문 공간 연산이라 RNS 와 무관 — `BatchEncoder` + RNS HPS 곱 + relin 이
/// slot 별 곱이 되는지 (REVIEW R-21 의 batching 절반). t = 65537 ≡ 1 (mod 2N).
#[test]
fn batched_slotwise_multiply_at_seal_scale() {
    use bfv::encoder::BatchEncoder;
    let p = seal_params();
    let enc = BatchEncoder::try_new(N, T, find_primitive_2n_root(N, T)).unwrap();
    let mut rng = ChaCha20Rng::from_seed([0x62; 32]);
    let (sk, pk) = keygen(&mut rng, &p);
    let rk = try_keygen_relin(&mut rng, &p, &sk).unwrap();
    let x: Vec<u64> = (0..N as u64).map(|i| (i * 31 + 7) % T).collect();
    let y: Vec<u64> = (0..N as u64).map(|i| (i * i + 3) % T).collect();
    let cx = try_encrypt(&mut rng, &p, &pk, &enc.try_encode(&x).unwrap()).unwrap();
    let cy = try_encrypt(&mut rng, &p, &pk, &enc.try_encode(&y).unwrap()).unwrap();
    let prod = try_relinearize(&p, &try_hom_mul(&p, &cx, &cy).unwrap(), &rk).unwrap();
    let got = enc.try_decode(&try_decrypt(&p, &sk, &prod).unwrap()).unwrap();
    let want: Vec<u64> = x.iter().zip(&y).map(|(a, b)| a * b % T).collect();
    assert_eq!(got, want);
}

/// n = 8192, SEAL `BFVDefault(8192)` 그대로 (data = 처음 4 prime ≈ 2^174 — 이전 Q < 2^127 제한 밖, special =
/// 5 번째 44-bit prime; 합 218 bit = 128-bit 상한). 곱셈 + RNS relin 반복의 실측 depth. SEAL 없이 도는 회귀
/// 테스트 — SEAL 과의 대조는 `cross_check_seal.rs` 시나리오 6.
#[test]
fn n8192_depth_beyond_the_old_q_bound() {
    use lattice_math::primes::SEAL_N8192_Q_PRIMES;
    let n = 8192;
    let p = common::seal_params(n, &SEAL_N8192_Q_PRIMES, T);
    assert!(p.basis().q_total().is_none(), "Q must exceed 2^127");
    assert_eq!((p.k(), p.special_prime()), (4, SEAL_N8192_Q_PRIMES[4]));
    assert_eq!((p.total_modulus_bits(), p.security_level()), (218, Some(128)));
    // BFV-1: 같은 data level 에 자동 61-bit special prime 을 얹으면 235 bit > 218 → 128-bit 주장 불가.
    let auto = RnsBfvParams::try_new_auto_psi(n, SEAL_N8192_Q_PRIMES[..4].to_vec(), T, SecretDist::UniformTernary, 21).unwrap();
    assert_eq!((auto.total_modulus_bits(), auto.security_level()), (235, None));

    let budgets = squaring_budgets(&p, 0x81);
    let depth = budgets.len() - 1;
    eprintln!("n=8192 BFVDefault (174-bit data + 44-bit P), t=65537: budgets {budgets:?} → depth {depth}");
    assert!(depth >= 4, "depth {depth}, budgets {budgets:?}");
    let auto_budgets = squaring_budgets(&auto, 0x81);
    eprintln!("n=8192 174-bit data + 61-bit P (no security claim): budgets {auto_budgets:?}");
    assert!(auto_budgets.len() > 4);
}
