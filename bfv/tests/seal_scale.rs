//! SEAL `BFVDefault(4096)` 파라미터 (n = 4096, Q ≈ 2^109, 3 prime) 에서의 회귀 테스트 (REVIEW R-19).
//!
//! keygen / encrypt / decrypt / HomAdd / RNS-native mod switch / **HPS HomMul** (REVIEW R-22) 을 고정한다.
//! (이전엔 lifted-i128 tensor 의 `t·N·Q² < 2^128` 때문에 HomMul 이 assert 로 멈췄다.)

use bfv::rns_bfv::{
    decrypt::{decrypt, invariant_noise_budget},
    encrypt::encrypt,
    keygen::keygen,
    mod_switch::{mod_switch, next_level_params, switch_sk},
    ops::{hom_add, hom_mul},
    relin::{keygen_relin, relinearize},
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

/// 평문 공간 `Z_t[X]/(X^N+1)` 의 schoolbook 곱 (기대값).
fn negacyclic_mul_mod_t(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut out = vec![0u64; N];
    for (i, &x) in a.iter().enumerate() {
        if x == 0 {
            continue;
        }
        for (j, &y) in b.iter().enumerate() {
            let prod = x * y % T;
            let k = i + j;
            if k < N {
                out[k] = (out[k] + prod) % T;
            } else {
                out[k - N] = (out[k - N] + T - prod) % T;
            }
        }
    }
    out
}

#[test]
fn hps_hom_mul_at_seal_scale() {
    let p = seal_params();
    let mut rng = ChaCha20Rng::from_seed([0x60; 32]);
    let (sk, pk) = keygen(&mut rng, &p);
    let (m1, m2) = (plaintext(4), plaintext(9));
    let c1 = encrypt(&mut rng, &p, &pk, &m1);
    let c2 = encrypt(&mut rng, &p, &pk, &m2);
    let prod = hom_mul(&p, &c1, &c2);
    assert_eq!(prod.dim(), 3, "relinearization 없음 (R-21) → 3 성분");
    assert_eq!(decrypt(&p, &sk, &prod), negacyclic_mul_mod_t(&m1, &m2));
    // fresh ≈ 79 bit, t = 2^16 에서 곱셈 1 회 ≈ log2(t·N·‖s‖) ≈ 16 + 12 + 12 → 약 40 bit 남아야 한다.
    let budget = invariant_noise_budget(&p, &sk, &prod);
    assert!((25..=60).contains(&budget), "budget after one mul = {budget}");
}

/// 곱셈 + RNS relin (special prime) 반복 — SEAL 파라미터에서의 실측 depth 와 단계별 budget.
#[test]
fn depth_with_relinearization_at_seal_scale() {
    let p = seal_params();
    let mut rng = ChaCha20Rng::from_seed([0x61; 32]);
    let (sk, pk) = keygen(&mut rng, &p);
    let rk = keygen_relin(&mut rng, &p, &sk);
    // 상수 평문 3 → 3^(2^d) mod t.
    let mut m = vec![0u64; N];
    m[0] = 3;
    let mut ct = encrypt(&mut rng, &p, &pk, &m);
    let mut expect = 3u64;
    let mut budgets = vec![invariant_noise_budget(&p, &sk, &ct)];
    let mut depth = 0;
    loop {
        let next = relinearize(&p, &hom_mul(&p, &ct, &ct), &rk);
        expect = expect * expect % T;
        let b = invariant_noise_budget(&p, &sk, &next);
        let mut want = vec![0u64; N];
        want[0] = expect;
        if b == 0 || decrypt(&p, &sk, &next) != want {
            break;
        }
        budgets.push(b);
        depth += 1;
        ct = next;
    }
    eprintln!("SEAL n=4096 t=65537 budgets with relin: {budgets:?} → depth {depth}");
    assert!(depth >= 2, "depth {depth}, budgets {budgets:?}");
}

/// Batching (SIMD) 은 평문 공간 연산이라 RNS 와 무관 — `BatchEncoder` + RNS HPS 곱 + relin 이
/// slot 별 곱이 되는지 (REVIEW R-21 의 batching 절반). t = 65537 ≡ 1 (mod 2N).
#[test]
fn batched_slotwise_multiply_at_seal_scale() {
    use bfv::encoder::BatchEncoder;
    let p = seal_params();
    let enc = BatchEncoder::new(N, T, find_primitive_2n_root(N, T));
    let mut rng = ChaCha20Rng::from_seed([0x62; 32]);
    let (sk, pk) = keygen(&mut rng, &p);
    let rk = keygen_relin(&mut rng, &p, &sk);
    let x: Vec<u64> = (0..N as u64).map(|i| (i * 31 + 7) % T).collect();
    let y: Vec<u64> = (0..N as u64).map(|i| (i * i + 3) % T).collect();
    let cx = encrypt(&mut rng, &p, &pk, &enc.encode(&x));
    let cy = encrypt(&mut rng, &p, &pk, &enc.encode(&y));
    let prod = relinearize(&p, &hom_mul(&p, &cx, &cy), &rk);
    let got = enc.decode(&decrypt(&p, &sk, &prod));
    let want: Vec<u64> = x.iter().zip(&y).map(|(a, b)| a * b % T).collect();
    assert_eq!(got, want);
}

/// n = 8192, SEAL `BFVDefault(8192)` 의 data level (4 prime ≈ 2^174 — 이전 Q < 2^127 제한 밖, 2026-11-10 해제).
/// 128-bit (HE Standard), 곱셈 + RNS relin 반복의 실측 depth. SEAL 없이 도는 회귀 테스트 —
/// SEAL 과의 대조는 `cross_check_seal.rs` 시나리오 6.
#[test]
fn n8192_depth_beyond_the_old_q_bound() {
    use lattice_math::primes::SEAL_N8192_Q_PRIMES;
    let n = 8192;
    let p = RnsBfvParams::new_auto_psi(n, SEAL_N8192_Q_PRIMES[..4].to_vec(), T, SecretDist::UniformTernary, 21);
    assert!(p.basis.q_total.is_none(), "Q must exceed 2^127");
    assert_eq!(p.security_level(), Some(128));
    let mut rng = ChaCha20Rng::from_seed([0x81; 32]);
    let (sk, pk) = keygen(&mut rng, &p);
    let rk = keygen_relin(&mut rng, &p, &sk);
    let mut m = vec![0u64; n];
    m[0] = 3;
    let mut ct = encrypt(&mut rng, &p, &pk, &m);
    let mut expect = 3u64;
    let mut budgets = vec![invariant_noise_budget(&p, &sk, &ct)];
    loop {
        let next = relinearize(&p, &hom_mul(&p, &ct, &ct), &rk);
        expect = expect * expect % T;
        let b = invariant_noise_budget(&p, &sk, &next);
        let mut want = vec![0u64; n];
        want[0] = expect;
        if b == 0 || decrypt(&p, &sk, &next) != want {
            break;
        }
        budgets.push(b);
        ct = next;
    }
    let depth = budgets.len() - 1;
    eprintln!("n=8192 BFVDefault data level (174 bit), t=65537: budgets {budgets:?} → depth {depth}");
    assert!(depth >= 4, "depth {depth}, budgets {budgets:?}");
}
