//! 파라미터 보안 수준 — Homomorphic Encryption Standard 표 (REVIEW R-12, 결정 B11).
//!
//! 표: HE Standard (Albrecht et al., 2018; v1.1 2024 동일) 의 **ternary secret, error σ ≈ 3.19,
//! classical** 최대 `log₂ q`. SEAL `util/hestdparms.h` 의 `SEAL_HE_STD_PARMS_{128,192,256}_TC` 와 같은 값.
//!
//! 판정 규칙 (보수적):
//! - secret 이 [`SecretDist::UniformTernary`] 가 아니면 `None` — sparse secret 은 표의 전제 밖.
//! - error 표준편차가 3.19 미만이면 `None` — 표는 σ ≈ 3.19 기준 (아래 "오차 분포").
//! - `log₂ q` 는 SEAL 처럼 **각 prime 비트 수의 합** (곱의 비트 수보다 크거나 같음 → 보수적).
//! - RNS 변종은 data prime 에 **key-switching special prime 을 더한** 비트 수로 판정한다
//!   ([`crate::rns_bfv::RnsBfvParams::total_modulus_bits`]) — eval key 가 `R_{Q·P}` 위의 RLWE 표본이기 때문.
//! - 표에 없는 N (< 1024 등) 은 `None`.
//!
//! `None` 은 "안전하지 않다" 가 아니라 "이 표로 주장할 수 없다" 는 뜻이다.
//!
//! # 오차 분포 ([`crate::ErrorDist`])
//!
//! HE Standard (Albrecht et al. 2018, §2.1 "Error distribution" 과 표 1–2 의 전제) 는 오차를 **표준편차
//! σ = 8/√(2π) ≈ 3.19 의 discrete Gaussian** 으로 두고 표를 계산했다 (SEAL 의 `noise_standard_deviation = 3.2` 도
//! 같은 값의 반올림). 표를 적용하는 규칙 ([`he_standard_level_for`], [`crate::ErrorDist::meets_he_standard_sigma`]):
//!
//! - **Gaussian** `D_{Z,σ}`: `σ ≥ 3.19` (유리수 `num/den` 의 정수 비교 `100·num ≥ 319·den`) 이면 표 그대로.
//!   [`crate::ErrorDist::gaussian_he_standard`] (σ = 3.19) 가 표의 전제 분포다. σ 가 더 크면 LWE 는 더 어려울
//!   뿐이므로 같은 표를 (보수적으로) 쓴다. **σ < 3.19 는 `None`** — 더 좁은 오차에 대한 표가 없다 (낮은 수준을
//!   추정해 돌려주지 않는다). tail bound 는 판정에 넣지 않는다: 허용 범위가 `≥ ⌈6σ⌉` 이고 (SEAL 의 Gaussian
//!   모드와 같은 6σ clip), 잘린 질량 ≈ 2^-27 은 lattice estimator 가 보는 σ 를 바꾸지 않는다.
//! - **CBD(η)**: `σ = √(η/2) ≥ 3.19` ⇔ `η ≥ 21` ([`MIN_CBD_ETA`]). CBD 는 같은 분산의 Gaussian 의 근사로 취급한다
//!   (SEAL 4.x 기본과 같은 관행 — 결정 B5).

use crate::error_dist::ErrorDist;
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

/// HE Standard 표로 주장 가능한 최고 보안 수준 (128 / 192 / 256 bit), 없으면 `None` — **CBD(η) 오차** 판.
/// 다른 오차 분포는 [`he_standard_level_for`].
pub fn he_standard_level(n: usize, log_q_bits: u32, secret: SecretDist, cbd_eta: usize) -> Option<u32> {
    he_standard_level_for(n, log_q_bits, secret, &ErrorDist::cbd(cbd_eta))
}

/// [`he_standard_level`] 의 일반형: 오차 분포가 σ ≥ 3.19 ([`ErrorDist::meets_he_standard_sigma`] — CBD η ≥ 21,
/// Gaussian σ ≥ 3.19) 이고 secret 이 uniform ternary 일 때만 표를 적용한다 (모듈 doc 의 "오차 분포").
pub fn he_standard_level_for(n: usize, log_q_bits: u32, secret: SecretDist, error: &ErrorDist) -> Option<u32> {
    if secret != SecretDist::UniformTernary || !error.meets_he_standard_sigma() {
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

    /// Gaussian 오차: σ ≥ 3.19 이면 CBD(21) 과 같은 표, 미만이면 `None`. tail bound (6σ clip) 는 판정에 무관.
    #[test]
    fn gaussian_error_uses_the_same_table_from_sigma_3_19() {
        let g = ErrorDist::gaussian_he_standard();
        for (n, bits) in [(4096usize, 109u32), (4096, 110), (4096, 72), (4096, 58), (1024, 14), (32768, 881), (4, 3)] {
            assert_eq!(
                he_standard_level_for(n, bits, UniformTernary, &g),
                he_standard_level(n, bits, UniformTernary, 21),
                "n = {n}, {bits} bit"
            );
        }
        assert_eq!(he_standard_level_for(4096, 109, UniformTernary, &g), Some(128));
        let clipped = ErrorDist::try_gaussian_with_tail_bound(319, 100, 20).unwrap();
        assert_eq!(he_standard_level_for(4096, 109, UniformTernary, &clipped), Some(128));
        let wide = ErrorDist::try_gaussian(8, 1).unwrap();
        assert_eq!(he_standard_level_for(4096, 109, UniformTernary, &wide), Some(128), "wider error: same table");
        for (num, den) in [(318u32, 100u32), (3, 1), (1, 2)] {
            let narrow = ErrorDist::try_gaussian(num, den).unwrap();
            assert_eq!(he_standard_level_for(4096, 58, UniformTernary, &narrow), None, "σ = {num}/{den} < 3.19");
        }
        assert_eq!(he_standard_level_for(4096, 58, SparseTernary(64), &g), None);
    }
}
