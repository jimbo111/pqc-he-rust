//! 통합 테스트 공용 helper (REF-17) — 파라미터 builder, 평문 생성, 평문 공간 곱. 각 테스트 파일이 같은 함수를
//! 따로 갖고 있었다 (`plaintext()` 2 벌, 손으로 쓴 LCG, `params()` / `seal_params()` / `params_for()`).
//!
//! 테스트 binary 마다 쓰는 함수가 달라 `dead_code` 를 허용한다 (`tests/common/mod.rs` 관례).
#![allow(dead_code)]

use bfv::rns_bfv::RnsBfvParams;
use bfv::SecretDist;
use cross_test_harness::Lcg64;
use lattice_math::primes::SEAL_N4096_Q_PRIMES;

/// SEAL 과 같은 구조의 파라미터: `coeff_modulus` 의 **마지막 prime = special prime**, 나머지가 data level.
/// uniform ternary, CBD η = 21 (SEAL 기본 오류 분포와 같은 σ ≈ 3.2).
pub fn seal_params(n: usize, coeff_modulus: &[u64], t: u64) -> RnsBfvParams {
    RnsBfvParams::try_from_coeff_modulus(n, coeff_modulus.to_vec(), t, SecretDist::UniformTernary, 21).unwrap()
}

/// SEAL `BFVDefault(4096)` 그대로: data = 처음 2 prime (72 bit), special = 마지막 prime (37 bit) → 합 109 bit,
/// 128-bit.
pub fn seal_n4096_params(t: u64) -> RnsBfvParams {
    seal_params(4096, &SEAL_N4096_Q_PRIMES, t)
}

/// 작은 RNS 파라미터 (API · 입력 검증 테스트용): n = 64, 3 prime, t = 17, CBD η = 1. 보안 주장 없음.
pub const SMALL_N: usize = 64;
/// [`small_rns_params`] 의 소수 — 모두 ≡ 1 (mod 128).
pub const SMALL_PRIMES: [u64; 3] = [12289, 40961, 65537];
/// [`small_rns_params`] 의 평문 modulus.
pub const SMALL_T: u64 = 17;

/// [`SMALL_N`] / [`SMALL_PRIMES`] / [`SMALL_T`] 로 만든 파라미터 (special prime 은 자동).
pub fn small_rns_params() -> RnsBfvParams {
    RnsBfvParams::try_new_auto_psi(SMALL_N, SMALL_PRIMES.to_vec(), SMALL_T, SecretDist::UniformTernary, 1).unwrap()
}

/// 재현 가능한 의사 난수 평문: 계수 `n` 개, 각 `[0, t)`. 같은 `(n, t, seed)` 는 같은 평문.
/// (`cross_test_harness::Lcg64` — 암호학적 난수 아님.)
pub fn plaintext(n: usize, t: u64, seed: u64) -> Vec<u64> {
    Lcg64::new(seed).vec_below(n, t)
}

/// 평문 공간 `Z_t[X]/(X^N+1)` 의 schoolbook 곱 (HomMul 의 기대값). `t < 2^32` (곱이 u64 에 들어가야 함).
pub fn negacyclic_mul_mod_t(a: &[u64], b: &[u64], t: u64) -> Vec<u64> {
    assert!(t < 1 << 32 && a.len() == b.len());
    let n = a.len();
    let mut out = vec![0u64; n];
    for (i, &x) in a.iter().enumerate() {
        if x == 0 {
            continue;
        }
        for (j, &y) in b.iter().enumerate() {
            let prod = x * y % t;
            let k = i + j;
            if k < n {
                out[k] = (out[k] + prod) % t;
            } else {
                out[k - n] = (out[k - n] + t - prod) % t;
            }
        }
    }
    out
}
