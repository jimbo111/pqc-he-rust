//! Secret / ephemeral 분포 선택 (결정 B11, REVIEW R-10).
//!
//! - [`SecretDist::UniformTernary`] (**기본**): 각 계수 독립 균등 {−1, 0, 1}. HE Standard 보안 표와
//!   SEAL 이 전제하는 분포 → [`crate::security`] 의 보안 수준 판정이 가능. Constant-time sampler.
//! - [`SecretDist::SparseTernary`]: 정확히 h 개만 ±1. noise 가 작아 (‖s‖₁ = h) 곱셈 depth 에
//!   유리하지만, sparse secret 은 hybrid / meet-in-the-middle 공격에 약해 HE Standard 표가
//!   **적용되지 않는다** (`security_level()` 은 `None`). sampler 도 variable-time. 명시적 opt-in.

use alloc::vec::Vec;
use lattice_math::sampler::{sample_ternary_hw, sample_ternary_uniform_signed};
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

extern crate alloc;

/// secret `s` 와 encryption ephemeral `u` 의 분포.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SecretDist {
    /// 각 계수 독립 균등 {−1, 0, 1} (기대 Hamming weight 2N/3). 기본값.
    #[default]
    UniformTernary,
    /// 정확히 `h` 개 계수만 ±1 (위치·부호 균등). 보안 표 미적용, variable-time.
    SparseTernary(usize),
}

impl SecretDist {
    /// `n` 개 signed 계수 ∈ {−1, 0, 1}. 결과는 secret → `Zeroizing`.
    pub fn sample_signed<R: RngCore + CryptoRng>(&self, rng: &mut R, n: usize) -> Zeroizing<Vec<i64>> {
        match *self {
            SecretDist::UniformTernary => Zeroizing::new(sample_ternary_uniform_signed(rng, n)),
            SecretDist::SparseTernary(h) => {
                // mod-3 표현 {0, 1, 2} 로 뽑아 2 → −1. (이 경로는 원래 variable-time.)
                let mut m3 = sample_ternary_hw(rng, n, h, 3);
                let out = m3.iter().map(|&v| if v == 2 { -1 } else { v as i64 }).collect();
                zeroize::Zeroize::zeroize(&mut m3);
                Zeroizing::new(out)
            }
        }
    }

    /// `‖s‖₁` 의 기대값 — noise 어림용 (`dir/noise-notes.md` §2 의 h).
    pub fn expected_weight(&self, n: usize) -> usize {
        match *self {
            SecretDist::UniformTernary => 2 * n / 3,
            SecretDist::SparseTernary(h) => h,
        }
    }
}
