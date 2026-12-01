//! 파라미터 보안 수준 — Homomorphic Encryption Standard 표 (REVIEW R-12, 결정 B11).
//!
//! 표: HE Standard (Albrecht et al., 2018; v1.1 2024 동일) 의 **ternary secret, error σ ≈ 3.19,
//! classical** 최대 `log₂ q`. SEAL `util/hestdparms.h` 의 `SEAL_HE_STD_PARMS_{128,192,256}_TC` 와 같은 값.
//!
//! 판정 규칙 (보수적):
//! - secret 이 [`SecretDist::UniformTernary`] 가 아니면 `None` — sparse secret 은 표의 전제 밖.
//! - error 표준편차 `σ = √(η/2)` 가 3.19 미만 (`η < 21`) 이면 `None` — 표는 σ ≈ 3.19 기준.
//! - `log₂ q` 는 SEAL 처럼 **각 prime 비트 수의 합** (곱의 비트 수보다 크거나 같음 → 보수적).
//! - RNS 변종은 data prime 에 **key-switching special prime 을 더한** 비트 수로 판정한다
//!   ([`crate::rns_bfv::RnsBfvParams::total_modulus_bits`]) — eval key 가 `R_{Q·P}` 위의 RLWE 표본이기 때문.
//! - 표에 없는 N (< 1024 등) 은 `None`.
//!
//! `None` 은 "안전하지 않다" 가 아니라 "이 표로 주장할 수 없다" 는 뜻이다.

use crate::secret::SecretDist;

/// `(N, [max log q for 128, 192, 256-bit])`.
const HE_STD_TERNARY_CLASSICAL: [(usize, [u32; 3]); 6] = [
    (1024, [27, 19, 14]),
    (2048, [54, 37, 29]),
    (4096, [109, 75, 58]),
    (8192, [218, 152, 118]),
    (16384, [438, 305, 237]),
    (32768, [881, 611, 476]),
];

/// σ ≥ 3.19 를 만족하는 최소 CBD η (`√(21/2) ≈ 3.24`; η = 20 은 3.16).
pub const MIN_CBD_ETA: usize = 21;

/// HE Standard 표로 주장 가능한 최고 보안 수준 (128 / 192 / 256 bit), 없으면 `None`.
pub fn he_standard_level(n: usize, log_q_bits: u32, secret: SecretDist, cbd_eta: usize) -> Option<u32> {
    if secret != SecretDist::UniformTernary || cbd_eta < MIN_CBD_ETA {
        return None;
    }
    let (_, limits) = HE_STD_TERNARY_CLASSICAL.iter().find(|(m, _)| *m == n)?;
    [256u32, 192, 128]
        .into_iter()
        .zip(limits.iter().rev())
        .find(|(_, &max)| log_q_bits <= max)
        .map(|(level, _)| level)
}

/// prime 들의 비트 수 합 (SEAL `total_coeff_modulus_bit_count` 와 같은 정의).
pub fn total_bit_count(primes: &[u64]) -> u32 {
    primes.iter().map(|&p| 64 - p.leading_zeros()).sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use SecretDist::*;

    #[test]
    fn seal_default_4096_is_128_bit() {
        // SEAL BFVDefault(4096): 36 + 36 + 37 = 109 bit = 128-bit 상한 정확히.
        let bits = total_bit_count(&lattice_math::primes::SEAL_N4096_Q_PRIMES);
        assert_eq!(bits, 109);
        assert_eq!(he_standard_level(4096, bits, UniformTernary, 21), Some(128));
        assert_eq!(he_standard_level(4096, 110, UniformTernary, 21), None);
    }

    #[test]
    fn levels_step_down_with_q() {
        assert_eq!(he_standard_level(4096, 72, UniformTernary, 21), Some(192));
        assert_eq!(he_standard_level(4096, 58, UniformTernary, 21), Some(256));
        assert_eq!(he_standard_level(4096, 76, UniformTernary, 21), Some(128));
    }

    #[test]
    fn table_does_not_cover_sparse_small_sigma_or_unknown_n() {
        assert_eq!(he_standard_level(4096, 60, SparseTernary(64), 21), None);
        assert_eq!(he_standard_level(4096, 60, UniformTernary, 20), None, "σ = 3.16 < 3.19");
        assert_eq!(he_standard_level(4, 3, UniformTernary, 21), None);
    }
}
