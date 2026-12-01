//! Secret / ephemeral 분포 선택 (결정 B11, REVIEW R-10).
//!
//! - [`SecretDist::UniformTernary`] (**기본**): 각 계수 독립 균등 {−1, 0, 1}. HE Standard 보안 표와
//!   SEAL 이 전제하는 분포 → [`crate::security`] 의 보안 수준 판정이 가능. Constant-time sampler.
//! - [`SecretDist::SparseTernary`]: 정확히 h 개만 ±1. noise 가 작아 (‖s‖₁ = h) 곱셈 depth 에
//!   유리하지만, sparse secret 은 hybrid / meet-in-the-middle 공격에 약해 HE Standard 표가
//!   **적용되지 않는다** (`security_level()` 은 `None`). sampler 도 variable-time. 명시적 opt-in.
//!   weight 하한 [`MIN_SPARSE_WEIGHT`].
//!
//! 이 분포는 **장기 secret `s` 에만** 적용된다. 암호화의 ephemeral `u` 는 항상 uniform ternary 다 (BFV-6):
//! `c1 = a·u + e2` 는 `u` 를 비밀로 하는 RLWE 표본이라, `u` 까지 sparse 로 뽑으면 암호문 하나하나가
//! sparse-secret 공격 (hybrid / meet-in-the-middle) 의 표적이 된다. depth 이득은 `‖s‖₁` 에서 오므로
//! (`dir/noise-notes.md` §2 의 곱셈 항) `u` 를 uniform 으로 두어도 잃는 것은 fresh noise ≈ 1–2 bit 뿐이다.

use alloc::vec::Vec;
use lattice_math::sampler::{sample_ternary_hw, sample_ternary_uniform_signed};
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

extern crate alloc;

/// `SparseTernary(h)` 의 최소 weight (BFV-6). `N ≥ 64` 이면 `h ≥ 64`, 더 작은 (어차피 보안 없는) 토이 차수는
/// `h = N` 만 허용 — 즉 `h ∈ [min(64, N), N]`.
///
/// 근거: weight h secret 의 조합 탐색 공간은 `C(N, h)·2^h`, meet-in-the-middle 로 그 제곱근. h = 64, N = 1024
/// 에서 ≈ 2^412 → MITM ≈ 2^206 이지만 h 가 한 자릿수면 (예: h = 8, N = 1024 → 2^72, MITM 2^36) 바로 깨진다.
/// 64 는 sparse-secret HE 구현 (HElib, HEAAN) 이 써 온 관례적 하한이다. 이 하한을 넘어도 sparse secret 은
/// HE Standard 표 밖이므로 `security_level()` 은 여전히 `None` — 하한은 "명백히 깨진 파라미터" 만 막는다.
pub const MIN_SPARSE_WEIGHT: usize = 64;

/// 장기 secret `s` 의 분포 (ephemeral `u` 는 항상 uniform ternary — 모듈 doc).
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
