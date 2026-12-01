//! 통합 테스트 공용 helper (REF-17) — `seal_scale.rs` 와 `cross_check_seal.rs` 가 같은 함수를 각자 갖고 있었다.
//!
//! 테스트 binary 마다 쓰는 함수가 달라 `dead_code` 를 허용한다 (`tests/common/mod.rs` 관례).
#![allow(dead_code)]

use bfv::rns_bfv::RnsBfvParams;
use bfv::SecretDist;
use lattice_math::primes::SEAL_N4096_Q_PRIMES;

/// SEAL `BFVDefault(4096)` 그대로: data = 처음 2 prime (72 bit), special = 마지막 prime (37 bit) → 합 109 bit,
/// 128-bit. uniform ternary, CBD η = 21.
pub fn seal_n4096_params(t: u64) -> RnsBfvParams {
    RnsBfvParams::from_coeff_modulus(4096, SEAL_N4096_Q_PRIMES.to_vec(), t, SecretDist::UniformTernary, 21)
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
