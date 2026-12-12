//! 오차 (error) 분포 선택 — CBD(η) 또는 CDT discrete Gaussian (결정 B5 의 원래 분포).
//!
//! - [`ErrorDist::Cbd`] (**기본**): centered binomial, `σ = √(η/2)`, `|e| ≤ η`. 모든 기존 생성자
//!   (`try_new*`, `from_coeff_modulus`, preset) 가 이것을 쓴다 — 같은 seed 에서 출력이 이전과 bit 단위로 같다.
//!   SEAL 4.3.2 의 기본 (`SEAL_USE_GAUSSIAN_NOISE` off) 도 CBD(21) 이다.
//! - [`ErrorDist::Gaussian`]: `D_{Z,σ}` 를 128-bit CDT 로 뽑는다 ([`CdtSampler`], constant-time 전체 scan).
//!   HE Standard 의 분포 (σ = 8/√(2π) ≈ 3.19) 그대로: [`ErrorDist::gaussian_he_standard`]. `|e| ≤ B`
//!   (tail bound, 기본 `⌈13.5σ⌉` = 44; 통계적 거리 < 2^-122).
//!
//! 고르는 방법: 생성 뒤에 [`crate::BfvParams::with_error_dist`] /
//! [`crate::rns_bfv::RnsBfvParams::with_error_dist`] (다시 검증한다).
//!
//! ```
//! use bfv::{rns_bfv::RnsBfvParams, ErrorDist, SecretDist};
//! let primes = lattice_math::primes::SEAL_N4096_Q_PRIMES.to_vec();
//! let cbd = RnsBfvParams::try_from_coeff_modulus(4096, primes, 65537, SecretDist::UniformTernary, 21).unwrap();
//! let gauss = cbd.clone().with_error_dist(ErrorDist::gaussian_he_standard()).unwrap();
//! assert_eq!(gauss.error_dist().max_abs(), 44);
//! assert_eq!((cbd.security_level(), gauss.security_level()), (Some(128), Some(128)));
//! ```
//!
//! # 어디에 쓰이나
//!
//! params 의 분포가 **모든** 오차 표본에 쓰인다: 공개키의 `e`, 암호화의 `e1` / `e2`, key-switching key
//! (RNS relin · Galois, single-prime base-2^w relin) 의 `e_i`. 장기 secret `s` 와 ephemeral `u` 는
//! [`crate::SecretDist`] 가 정한다 (오차 분포와 무관).
//!
//! # 상수 시간 · zeroize
//!
//! 두 sampler 모두 값에 의존하는 분기 · 메모리 접근이 없다 (CBD: popcount, CDT: 표 전체 scan + borrow 비교).
//! 어느 분포인지는 **공개 파라미터**이므로 [`ErrorDist::sample_signed`] 의 `match` 는 secret 분기가 아니다.
//! 표본은 `Zeroizing` 으로 돌려준다. CDT 는 sample 당 난수 17 byte + 표 44 entry 비교라 CBD(21) 보다 느리다
//! (n = 4096 에서 ≈ 0.30 ms vs 0.08 ms — `lattice_math::sampler::cdt` 모듈 doc).

use alloc::vec::Vec;
use lattice_math::sampler::sample_cbd_signed;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

pub use lattice_math::sampler::{CdtError, CdtSampler};

use crate::error::ParamError;
use crate::secret::SecretDist;

extern crate alloc;

/// HE Standard 표가 전제하는 최소 오차 표준편차 σ = 3.19 = `319/100` 의 (분자, 분모) —
/// [`crate::security`] 모듈 doc.
pub const HE_STD_SIGMA: (u32, u32) = (319, 100);

/// BFV 오차 분포 (모듈 doc). 공개 파라미터 — secret 이 아니다.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorDist {
    /// Centered binomial CBD(η): 분산 η/2, `|e| ≤ η`. `η ∈ [1, 32]`.
    Cbd {
        /// CBD η.
        eta: usize,
    },
    /// CDT discrete Gaussian `D_{Z,σ}` — σ 와 tail bound 는 [`CdtSampler`] 가 갖는다 (`σ ∈ [1/2, 64]`).
    Gaussian(CdtSampler),
}

impl ErrorDist {
    /// CBD(η). 범위 (`η ∈ [1, 32]`, `2η < min q_i`) 는 params 에 넣을 때 검증된다.
    #[must_use]
    pub const fn cbd(eta: usize) -> Self {
        Self::Cbd { eta }
    }

    /// HE Standard / SEAL 문서의 분포: `D_{Z, 3.19}`, tail bound 44 (≈ 13.8σ). 미리 계산한 const 표.
    #[must_use]
    pub const fn gaussian_he_standard() -> Self {
        Self::Gaussian(CdtSampler::he_standard())
    }

    /// `D_{Z,σ}`, σ = `sigma_num / sigma_den` ∈ `[1/2, 64]`, 기본 tail bound `⌈13.5σ⌉`.
    /// 범위 밖이면 [`ParamError::Gaussian`].
    pub fn try_gaussian(sigma_num: u32, sigma_den: u32) -> Result<Self, ParamError> {
        Ok(Self::Gaussian(CdtSampler::try_new(sigma_num, sigma_den)?))
    }

    /// tail 을 `bound` (`⌈6σ⌉ ≤ bound ≤ ⌈13.5σ⌉`) 에서 자른 `D_{Z,σ}` — 최악값 `|e| ≤ bound` 가 작아야 할 때
    /// (SEAL 의 Gaussian 모드도 6σ 에서 자른다). 이상적인 Gaussian 과의 통계적 거리는 잘린 질량만큼 커진다
    /// ([`CdtSampler::try_with_tail_bound`]).
    pub fn try_gaussian_with_tail_bound(sigma_num: u32, sigma_den: u32, bound: u64) -> Result<Self, ParamError> {
        Ok(Self::Gaussian(CdtSampler::try_with_tail_bound(sigma_num, sigma_den, bound)?))
    }

    /// 표본 절댓값의 상한: CBD 는 η, Gaussian 은 tail bound `B`. 최악값 bound 는 모두 이것을 쓴다.
    #[must_use]
    pub fn max_abs(&self) -> u64 {
        match self {
            Self::Cbd { eta } => *eta as u64,
            Self::Gaussian(cdt) => cdt.max_abs(),
        }
    }

    /// 분산의 **상한** 을 유리수 `(분자, 분모)` 로: CBD 는 정확히 `η/2`, Gaussian 은 `σ² = num²/den²`
    /// (`D_{Z,σ}` 의 2 차 moment 는 σ² 이하이고 — Micciancio–Regev 2004, Lemma 4.2 — tail 을 자르면 더 작아진다).
    #[must_use]
    pub fn variance_bound(&self) -> (u64, u64) {
        match self {
            Self::Cbd { eta } => (*eta as u64, 2),
            Self::Gaussian(cdt) => {
                let (num, den) = cdt.sigma_ratio();
                (u64::from(num) * u64::from(num), u64::from(den) * u64::from(den))
            }
        }
    }

    /// 표준편차 (f64 근사 — 표시 · noise 어림용): CBD `√(η/2)`, Gaussian σ.
    #[must_use]
    pub fn sigma(&self) -> f64 {
        match self {
            Self::Cbd { eta } => (*eta as f64 / 2.0).sqrt(),
            Self::Gaussian(cdt) => cdt.sigma(),
        }
    }

    /// 분산이 이 분포 이상인 가장 작은 CBD 의 η: CBD 는 η 그대로, Gaussian 은 `⌈2σ²⌉` (σ = 3.19 → 21).
    /// `cbd_eta()` getter 가 돌려주는 값 — noise 어림을 η 로 하던 코드가 Gaussian params 에서도 (보수적으로)
    /// 맞게 한다. **보안 판정 · 최악값에는 쓰지 말 것** ([`Self::meets_he_standard_sigma`], [`Self::max_abs`]).
    #[must_use]
    pub fn equivalent_cbd_eta(&self) -> usize {
        let (num, den) = self.variance_bound();
        (2 * num).div_ceil(den) as usize
    }

    /// σ ≥ 3.19 인가 — HE Standard 표를 적용할 수 있는 오차 폭 ([`crate::security`]). 정수 비교:
    /// CBD 는 `η/2 ≥ 3.19²` ⇔ `η ≥ 21`, Gaussian 은 `100·num ≥ 319·den`.
    #[must_use]
    pub fn meets_he_standard_sigma(&self) -> bool {
        match self {
            Self::Cbd { eta } => *eta >= crate::security::MIN_CBD_ETA,
            Self::Gaussian(cdt) => {
                let (num, den) = cdt.sigma_ratio();
                u64::from(num) * u64::from(HE_STD_SIGMA.1) >= u64::from(HE_STD_SIGMA.0) * u64::from(den)
            }
        }
    }

    /// `n` 개 signed 오차 표본 ∈ `[−max_abs, max_abs]`. 결과는 secret (오차 노출 = 키 노출) → `Zeroizing`.
    ///
    /// CBD 는 `sample_cbd_signed` 와 같은 RNG 소비 · 같은 값 (η byte 수 고정), Gaussian 은 `17·n` byte.
    /// `Cbd { eta }` 의 η 가 `[1, 32]` 밖이면 panic — params 에 들어간 분포는 검증돼 있다.
    #[must_use = "the returned samples are secret error material; discarding them still advances the RNG"]
    pub fn sample_signed<R: RngCore + CryptoRng>(&self, rng: &mut R, n: usize) -> Zeroizing<Vec<i64>> {
        // 분포 종류는 공개 파라미터 — 이 분기는 secret 에 의존하지 않는다.
        match self {
            Self::Cbd { eta } => Zeroizing::new(sample_cbd_signed(rng, n, *eta)),
            Self::Gaussian(cdt) => cdt.sample_signed(rng, n),
        }
    }

    /// fresh 암호문 잡음 `v = e·u + e1 + e2·s` 의 계수 크기 상한 `B` — [`crate::error::fresh_noise_bound`] 의
    /// 일반형 (그 함수 doc 에 유도):
    /// `min(max_abs·(2N + 1), 8·(⌊√(var·(4N + 3)/3)⌋ + 1))`, `var` = [`Self::variance_bound`].
    ///
    /// This is the bound for a uniform ternary secret (`Var(s) = 2/3`); it also covers
    /// `SparseTernary(h)` with `h ≤ 2N/3`. For any secret distribution use [`Self::fresh_noise_bound_for`].
    #[must_use]
    pub fn fresh_noise_bound(&self, n: usize) -> u64 {
        self.fresh_noise_bound_for(n, SecretDist::UniformTernary)
    }

    /// [`Self::fresh_noise_bound`] for the secret distribution `secret`.
    ///
    /// Per coefficient `v` is a sum of independent terms with total variance
    /// `var·(N·Var(u) + 1 + N·Var(s))`, `Var(u) = 2/3`. A weight-`h` secret has exactly `h` non-zero
    /// (±1) coefficients, so `N·Var(s) = h` — larger than the uniform value `2N/3` when `h > 2N/3`.
    /// The bound uses `max(h, 2N/3)`: lighter secrets keep the uniform bound (an upper bound for them).
    #[must_use]
    pub fn fresh_noise_bound_for(&self, n: usize, secret: SecretDist) -> u64 {
        let n = n as u128;
        let (num, den) = self.variance_bound();
        let worst = u128::from(self.max_abs()).saturating_mul(2 * n + 1);
        // 3·(N·Var(u) + 1 + N·Var(s)) = 2N + 3 + 3·N·Var(s); uniform secret: 4N + 3.
        let secret_terms3 = match secret {
            SecretDist::UniformTernary => 2 * n,
            SecretDist::SparseTernary(h) => (3 * h as u128).max(2 * n),
        };
        let var_sum = u128::from(num).saturating_mul(2 * n + 3 + secret_terms3) / (3 * u128::from(den).max(1));
        let tail = 8 * (var_sum.isqrt() + 1);
        u64::try_from(worst.min(tail)).unwrap_or(u64::MAX)
    }

    /// modulus 와의 정합성: signed 표본의 mod q 표현이 겹치지 않도록 `2·max_abs < q` (CBD 의 `2η < q` 와 같은
    /// 조건). `min_q` = 검사할 modulus 중 가장 작은 것 (data prime 또는 special prime).
    pub(crate) fn validate(&self, min_q: u64) -> Result<(), ParamError> {
        match self {
            Self::Cbd { eta } => {
                if !(1..=32).contains(eta) || 2 * (*eta as u64) >= min_q {
                    return Err(ParamError::EtaOutOfRange { eta: *eta, min_q });
                }
            }
            Self::Gaussian(cdt) => {
                // σ · tail bound 범위는 `CdtSampler` 생성자가 이미 보장 (σ ∈ [1/2, 64], B ≤ 864).
                let max_abs = cdt.max_abs();
                if 2 * max_abs >= min_q {
                    return Err(ParamError::ErrorBoundTooLarge { max_abs, min_q });
                }
            }
        }
        Ok(())
    }
}

impl Default for ErrorDist {
    /// CBD(21) — preset 과 SEAL 의 기본 (σ ≈ 3.24).
    fn default() -> Self {
        Self::Cbd { eta: crate::security::MIN_CBD_ETA }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn bounds_and_equivalents() {
        let g = ErrorDist::gaussian_he_standard();
        assert_eq!((g.max_abs(), g.variance_bound(), g.equivalent_cbd_eta()), (44, (319 * 319, 10_000), 21));
        assert!((g.sigma() - 3.19).abs() < 1e-12);
        let c = ErrorDist::cbd(21);
        assert_eq!((c.max_abs(), c.variance_bound(), c.equivalent_cbd_eta()), (21, (21, 2), 21));
        assert_eq!(ErrorDist::default(), c);
        // σ 경계: 3.19 는 통과, 3.18 · CBD(20) 은 불가.
        assert!(g.meets_he_standard_sigma() && c.meets_he_standard_sigma());
        assert!(ErrorDist::try_gaussian(16, 5).unwrap().meets_he_standard_sigma());
        assert!(!ErrorDist::try_gaussian(318, 100).unwrap().meets_he_standard_sigma());
        assert!(!ErrorDist::cbd(20).meets_he_standard_sigma());
        // 6σ clip: 최악값만 줄고 σ 는 그대로.
        let clipped = ErrorDist::try_gaussian_with_tail_bound(319, 100, 20).unwrap();
        assert_eq!((clipped.max_abs(), clipped.equivalent_cbd_eta()), (20, 21));
        assert!(clipped.meets_he_standard_sigma());
    }

    #[test]
    fn constructor_errors_are_param_errors() {
        use lattice_math::sampler::CdtError as C;
        assert_eq!(ErrorDist::try_gaussian(1, 3).err(), Some(ParamError::Gaussian(C::SigmaOutOfRange { num: 1, den: 3 })));
        assert_eq!(ErrorDist::try_gaussian(1, 0).err(), Some(ParamError::Gaussian(C::SigmaOutOfRange { num: 1, den: 0 })));
        assert_eq!(ErrorDist::try_gaussian(65, 1).err(), Some(ParamError::Gaussian(C::SigmaOutOfRange { num: 65, den: 1 })));
        assert_eq!(
            ErrorDist::try_gaussian_with_tail_bound(319, 100, 19).err(),
            Some(ParamError::Gaussian(C::TailBoundOutOfRange { bound: 19, min: 20, max: 44 }))
        );
        // modulus 검사: 2·B < q.
        let g = ErrorDist::gaussian_he_standard();
        assert_eq!(g.validate(88).err(), Some(ParamError::ErrorBoundTooLarge { max_abs: 44, min_q: 88 }));
        assert!(g.validate(89).is_ok());
        assert_eq!(ErrorDist::cbd(33).validate(1 << 20).err(), Some(ParamError::EtaOutOfRange { eta: 33, min_q: 1 << 20 }));
        assert_eq!(ErrorDist::cbd(0).validate(1 << 20).err(), Some(ParamError::EtaOutOfRange { eta: 0, min_q: 1 << 20 }));
    }

    /// 일반형 bound 는 CBD 에서 기존 `fresh_noise_bound(n, η)` 와 같은 값이고, Gaussian σ = 3.19 는 CBD(21) 보다
    /// 크지 않다 (분산이 더 작다).
    #[test]
    fn fresh_noise_bound_generalizes_the_cbd_formula() {
        for (n, eta) in [(4usize, 1usize), (4, 9), (64, 3), (1024, 21), (4096, 21), (32768, 32), (1 << 17, 32)] {
            let (nn, e) = (n as u64, eta as u64);
            let old = (e * (2 * nn + 1)).min(8 * ((e * (4 * nn + 3) / 6).isqrt() + 1));
            assert_eq!(ErrorDist::cbd(eta).fresh_noise_bound(n), old, "n = {n}, η = {eta}");
            assert_eq!(crate::error::fresh_noise_bound(n, eta), old);
        }
        let g = ErrorDist::gaussian_he_standard();
        assert_eq!(g.fresh_noise_bound(4), 8 * 9); // σ²·19/3 ≈ 64.4 → 8·(8 + 1): 확률적 상한이 최악값 44·9 보다 작다
        assert_eq!(g.fresh_noise_bound(4096), 8 * (((319u64 * 319 * 16387) / 30_000).isqrt() + 1));
        assert!(g.fresh_noise_bound(4096) <= ErrorDist::cbd(21).fresh_noise_bound(4096));
        // 검증 전의 터무니없는 η 도 overflow 없이.
        let _ = ErrorDist::cbd(usize::MAX).fresh_noise_bound(usize::MAX);
    }

    /// A weight-`h` secret with `h > 2N/3` has a larger `e2·s` variance than a uniform ternary one; the
    /// secret-aware bound stays above 8σ there and equals the uniform bound otherwise.
    #[test]
    fn fresh_noise_bound_covers_dense_sparse_secrets() {
        use crate::SecretDist::{SparseTernary, UniformTernary};
        let d = ErrorDist::cbd(21);
        for n in [1024usize, 4096, 32768] {
            let uniform = d.fresh_noise_bound(n);
            assert_eq!(d.fresh_noise_bound_for(n, UniformTernary), uniform);
            assert_eq!(d.fresh_noise_bound_for(n, SparseTernary(64)), uniform);
            assert_eq!(d.fresh_noise_bound_for(n, SparseTernary(2 * n / 3)), uniform);
            // h = N: 6·Var(v) = η·(2N + 3N + 3).
            let var6 = 21 * (5 * n as u64 + 3);
            let dense = d.fresh_noise_bound_for(n, SparseTernary(n));
            assert_eq!(dense, 8 * ((var6 / 6).isqrt() + 1));
            assert!(6 * dense * dense > 64 * var6, "n = {n}: bound below 8 sigma");
            assert!(6 * uniform * uniform < 64 * var6, "n = {n}: the uniform bound is below 8 sigma for h = N");
        }
        // Worst case still caps the bound; absurd weights do not overflow.
        assert_eq!(ErrorDist::cbd(1).fresh_noise_bound_for(4, SparseTernary(4)), 9);
        let _ = ErrorDist::cbd(usize::MAX).fresh_noise_bound_for(usize::MAX, SparseTernary(usize::MAX));
    }

    /// CBD 경로는 `sample_cbd_signed` 와 bit 단위로 같다 (기존 고정 seed 출력 유지), Gaussian 은 CDT 그대로.
    #[test]
    fn sampling_delegates_bit_exactly() {
        let seed = [0x5A; 32];
        let a = ErrorDist::cbd(21).sample_signed(&mut ChaCha20Rng::from_seed(seed), 257);
        let b = sample_cbd_signed(&mut ChaCha20Rng::from_seed(seed), 257, 21);
        assert_eq!(*a, b);
        let g = ErrorDist::gaussian_he_standard().sample_signed(&mut ChaCha20Rng::from_seed(seed), 257);
        let h = CdtSampler::he_standard().sample_signed(&mut ChaCha20Rng::from_seed(seed), 257);
        assert_eq!(*g, *h);
        assert_ne!(*a, *g);
        assert!(g.iter().all(|x| x.unsigned_abs() <= 44));
    }
}
