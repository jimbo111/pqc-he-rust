//! Samplers — uniform / ternary / centered-binomial (Gaussian approximation) / CDT discrete Gaussian.
//!
//! ⚠️ σ ≈ √(η/2) for CBD(η). Used as BFV error distribution.
//! - CBD(20) → σ ≈ 3.16 (HE Standard σ = 3.19 보다 약간 작음), CBD(21) → σ ≈ 3.24 (SEAL 과 같음).
//! - 진짜 discrete Gaussian `D_{Z,σ}` 는 [`cdt`] — σ = 3.19 기본 ([`sample_gaussian_signed`]), 128-bit CDT,
//!   통계적 거리 < 2^-122. CBD 보다 느리다 (표 전체 scan) — 수치는 `cdt` 모듈 문서.
//!
//! # Constant-time 범위 (REVIEW R-09, 결정 B7)
//!
//! secret 을 만드는 sampler 는 **값에 의존하는 분기·메모리 접근이 없다**:
//! [`sample_ternary_uniform_signed`], [`sample_cbd_signed`] 와 그 mod-q 판, [`CdtSampler`]
//! ([`sample_gaussian_signed`] / [`sample_gaussian_poly`]), [`signed_to_mod`].
//! 예외: [`sample_ternary_hw`] (fixed-weight sparse) 는 Fisher-Yates 라 위치가 secret 의존 —
//! opt-in 전용으로 남긴다. rejection 횟수는 출력값과 독립이라 누출 아님.
//!
//! rejection loop 는 모두 **상한이 있다** (CDT 는 rejection 자체가 없다): 정상 RNG 에서 2^-128 미만의 확률로만 닿는 연속 거부 횟수에서
//! panic 한다 (all-ones 만 내는 고장난 RNG 에서 keygen 이 영원히 멈추지 않게). RNG 소비량과 출력은 그대로.
//!
//! signed 판 (`i64`) 은 RNS 처럼 같은 secret 을 여러 modulus 로 옮겨야 할 때 쓴다.
//!
//! # RNG requirement
//!
//! Every sampler that produces secret material takes `R: RngCore + CryptoRng`, like [`CdtSampler`]. A
//! plain `RngCore` (a test LCG, a non-cryptographic generator) is rejected at compile time:
//!
//! ```compile_fail
//! # struct Lcg(u64);
//! # impl rand_core::RngCore for Lcg {
//! #     fn next_u32(&mut self) -> u32 { self.next_u64() as u32 }
//! #     fn next_u64(&mut self) -> u64 { self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1); self.0 }
//! #     fn fill_bytes(&mut self, dest: &mut [u8]) { for b in dest { *b = self.next_u64() as u8; } }
//! #     fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> { self.fill_bytes(dest); Ok(()) }
//! # }
//! // `Lcg` implements `RngCore` only.
//! let _ = lattice_math::sampler::sample_cbd_signed(&mut Lcg(1), 8, 21);
//! ```
//!
//! ```compile_fail
//! # struct Lcg(u64);
//! # impl rand_core::RngCore for Lcg {
//! #     fn next_u32(&mut self) -> u32 { self.next_u64() as u32 }
//! #     fn next_u64(&mut self) -> u64 { self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1); self.0 }
//! #     fn fill_bytes(&mut self, dest: &mut [u8]) { for b in dest { *b = self.next_u64() as u8; } }
//! #     fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> { self.fill_bytes(dest); Ok(()) }
//! # }
//! let _ = lattice_math::sampler::sample_ternary_uniform_signed(&mut Lcg(1), 8);
//! ```
//!
//! The same generator is accepted once it is declared cryptographic (which is the caller's claim to make):
//!
//! ```
//! # struct Lcg(u64);
//! # impl rand_core::RngCore for Lcg {
//! #     fn next_u32(&mut self) -> u32 { self.next_u64() as u32 }
//! #     fn next_u64(&mut self) -> u64 { self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1); self.0 }
//! #     fn fill_bytes(&mut self, dest: &mut [u8]) { for b in dest { *b = self.next_u64() as u8; } }
//! #     fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> { self.fill_bytes(dest); Ok(()) }
//! # }
//! impl rand_core::CryptoRng for Lcg {}
//! use lattice_math::sampler::*;
//! let mut rng = Lcg(1);
//! let _ = (sample_cbd_signed(&mut rng, 8, 21), sample_cbd_poly(&mut rng, 8, 21, 12289));
//! let _ = (sample_ternary_uniform_signed(&mut rng, 8), sample_ternary_hw(&mut rng, 8, 4, 12289));
//! ```

pub mod cbd;
pub mod cdt;
pub mod ternary;
pub mod uniform;

pub use cbd::{sample_cbd_poly, sample_cbd_signed};
pub use cdt::{sample_gaussian_poly, sample_gaussian_signed, CdtError, CdtSampler};
pub use ternary::{sample_ternary_hw, sample_ternary_uniform_signed};
pub use uniform::sample_uniform_poly;

/// 거부 확률이 1/2 미만인 rejection loop 의 연속 거부 상한 (정상 RNG 에서 도달 확률 < 2^-128).
pub(crate) const MAX_HALF_REJECTIONS: u32 = 128;
/// byte 하나를 확률 1/256 로 거부하는 loop 의 연속 거부 상한 (정상 RNG 에서 도달 확률 2^-256).
pub(crate) const MAX_BYTE_REJECTIONS: u32 = 32;
/// rejection loop 가 상한에 닿았을 때의 panic 메시지. 고장난 RNG (예: stuck-at-1) 에서 끝없이 도는 대신
/// 원인을 알리고 멈춘다 — 그런 RNG 로 만든 키는 어차피 쓸 수 없다.
pub(crate) const STUCK_RNG: &str = "RNG appears to be stuck: rejection sampling saw only rejected values";

/// signed `x` (|x| < q) → `[0, q)` 표현, **branchless** (secret 값 의존 분기 없음).
#[inline]
#[must_use = "returns the mod-q representation; the input is not modified"]
pub fn signed_to_mod(x: i64, q: u64) -> u64 {
    debug_assert!(x.unsigned_abs() < q);
    let v = (x as u64).wrapping_add(q); // x < 0 → q − |x|; x ≥ 0 → q + x (≥ q)
    let ge = crate::mod_arith::ct_mask(v >= q); // all-ones mask if v ≥ q (optimizer 에 불투명)
    v.wrapping_sub(q & ge)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_to_mod_matches_rem_euclid() {
        for &q in &[3u64, 17, 7681, (1u64 << 61) - 1] {
            for x in [-(q as i64 - 1), -2, -1, 0, 1, 2, q as i64 - 1] {
                if x.unsigned_abs() < q {
                    assert_eq!(signed_to_mod(x, q), x.rem_euclid(q as i64) as u64, "x={x} q={q}");
                }
            }
        }
    }
}
