//! CDT (cumulative distribution table) discrete Gaussian `D_{Z,σ}` — constant-time, 128-bit 정밀도.
//!
//! `D_{Z,σ}(x) ∝ ρ(x) = exp(−x² / 2σ²)` (x ∈ Z). HE Standard / SEAL 의 오차 분포 σ = 3.19 가 기본
//! ([`CdtSampler::he_standard`], [`sample_gaussian_signed`]). CBD(21) (σ ≈ 3.24, [`super::cbd`]) 는 근사이고
//! 이쪽이 계획 문서 (`dir/track-2-lattice-bfv.md` §1.5, 결정 B5) 의 원래 분포다.
//!
//! # 방법
//!
//! 크기 `m = |x|` 의 누적 분포를 2^128 고정소수점 표로 둔다 (`B` = tail bound, `S = Σ_{|k| ≤ B} ρ(k)`):
//!
//! ```text
//! T[i] = ⌊2^128 · (ρ(0) + 2·Σ_{k=1..i} ρ(k)) / S⌋,   i = 0 .. B−1
//! ```
//!
//! sample 하나 = 난수 17 byte: 앞 16 byte 는 균등 `u ∈ [0, 2^128)` (little-endian), 마지막 byte 의 최하위
//! bit 는 부호. `m = #{ i : u ≥ T[i] }` ∈ `[0, B]`, 출력은 `±m` (m = 0 의 부호는 무의미 — 편향 없음).
//! rejection 이 없어서 RNG 소비량이 정확히 `17·n` byte 로 고정이고, 고장난 RNG 에서 멈출 loop 도 없다.
//!
//! # 정밀도 — 왜 128 bit, 왜 13.5σ
//!
//! - **tail cut** `B = ⌈13.5σ⌉` (σ = 3.19 → 44). `Pr[|X| > kσ] ≤ 2·exp(−k²/2)` (Lyubashevsky 2012, Lemma 4.4)
//!   이므로 잘린 질량은 `2·e^{−91.125} < 2^-130`. 표는 `[−B, B]` 로 **재정규화한** 분포를 담는다.
//! - **표 정밀도** 각 entry 의 오차 < 2^-128 (floor). 크기 `B+1` 개의 확률이 각각 < 2^-128 씩 어긋나므로
//!   통계적 거리 (이상적인 `D_{Z,σ}` 기준, sample 당) 는 `< (B+2)·2^-128` — σ = 3.19 에서 **< 2^-122**,
//!   허용 범위 전체 (σ ≤ 64, B ≤ 864) 에서 < 2^-118. 64-bit 표였다면 ≈ 2^-58 로 2^-64 목표에 못 미친다.
//!   (floor 라 부족분은 맨 끝 값으로 모인다: σ = 3.19 표에서 `Pr[|x| = 44] = 2^-128`, 이상값 ≈ 2^-139.)
//! - **표 계산** 은 f64 를 쓰지 않는다. σ 는 유리수 `num/den` 으로 받고 (f64 `3.19` 는 3.19 가 아니다),
//!   `exp(−den²/2num²)` 를 256-bit 소수부 고정소수점 Taylor 급수로 구한 뒤 `ρ(k+1) = ρ(k)·r^{2k+1}` 점화식과
//!   긴 나눗셈으로 표를 만든다 (모듈 안의 `fixed`; 계산 오차 ≪ 2^-240). σ = 3.19 표는 const 로 박아 두었고
//!   (Python `decimal` 200 자리로 따로 계산한 값), 테스트 `he_standard_table_is_rederived_exactly` 가 이
//!   builder 로 다시 유도해 bit 단위로 비교한다.
//! - [`CdtSampler::try_with_tail_bound`] 로 tail 을 더 짧게 (`≥ ⌈6σ⌉`, SEAL 의 `noise_max_deviation` 과 같은
//!   6σ clip) 자를 수 있다. 그 경우 분포는 "`[−B, B]` 로 조건화한 `D_{Z,σ}`" 를 2^-128 정밀도로 따르지만
//!   이상적인 `D_{Z,σ}` 와의 거리는 잘린 질량 (6σ 에서 ≈ 2^-27) 이다 — 최악값 bound 가 필요할 때만.
//!
//! # Constant-time
//!
//! - 표 **전체** 를 항상 훑는다 (early exit 없음, 표 index 는 공개 loop 변수). 비교는 128-bit 뺄셈의 borrow
//!   (`ct_lt_u128`) — 값 의존 분기 없음.
//! - 부호는 [`crate::mod_arith::ct_mask`] 로 조건부 negate, mod-q 변환은 [`super::signed_to_mod`].
//! - 난수 buffer 와 signed 중간 벡터는 `Zeroizing` (panic 경로 포함). 반환값도 `Zeroizing`.
//! - 표 자체 · σ · tail bound 는 공개값이라 표 생성 (`fixed`) 은 variable-time 이어도 된다.
//! - 확인: `tests/ct_smoke.rs` 의 `cdt_gaussian_timing` (dudect, 같은-buffer 방식),
//!   `tests/stack_residue.rs` 의 `cdt_leaves_no_random_bytes`.
//!
//! # 비용
//!
//! sample 당 표 entry 44 개의 128-bit 비교 + 난수 17 byte (CBD(21) 은 6 byte + popcount 2 번).
//! n = 4096, ChaCha20, 2026-12 실측 (`tests/sampler_distribution.rs` 의 `sampling_throughput_cdt_vs_cbd`,
//! 중앙값): CDT ≈ 0.30 ms (72 ns/sample) vs CBD(21) ≈ 0.08 ms (20 ns/sample) — 약 3.6 배.
//! tail bound 20 (6σ clip) 이면 ≈ 0.16 ms.

use std::borrow::Cow;

use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::mod_arith::ct_mask;

/// sample 하나가 쓰는 난수 byte 수: 128-bit `u` + 부호 byte.
pub const CDT_BYTES_PER_SAMPLE: usize = 17;
/// 한 번의 `fill_bytes` 로 뽑는 sample 수 (stack buffer = 64 · 17 = 1088 byte).
const CHUNK_SAMPLES: usize = 64;

/// 허용 σ 범위의 하한 `1/2` 과 상한 `64` (표 크기 ≤ 864 entry, Taylor 급수 인수 `1/2σ² ≤ 2`).
const SIGMA_MIN_RECIP: u64 = 2;
const SIGMA_MAX: u64 = 64;

/// σ = 3.19 = 319/100, tail bound 44 (= ⌈13.5σ⌉) 의 CDT. `T[i] = ⌊2^128 · Pr[|X| ≤ i]⌋`.
///
/// Python `decimal` (200 자리) 로 계산 — 테스트가 crate 의 고정소수점 builder 로 다시 유도해 비교한다.
const HE_STANDARD_TABLE: [u128; 44] = [
    0x2003f343659528d0faed2f8a16a89230, 0x5cf9e7de0f06d96bb3497fcb71cc915f, 0x9194fd0bb0694af3a08c714d00a1b1c6,
    0xbabaa2ef1eec1101453835bf2090c4e2, 0xd7e6ab30aa08436070f32da37b192cf2, 0xeaa5b92100f77daba949e4c38354f4b3,
    0xf591040ac34992e9b4de9799971b23e4, 0xfb54cb2ca496fffa7103e7ba64ff35e5, 0xfe1702297749d9726bfc087a594b3041,
    0xff4953f8bd4ae9d176593f6f82d92ebe, 0xffc1c20ef5de7233ea0f502f46d14631, 0xffecac7f021e2ba020c04dc88d0d2410,
    0xfffa892133378b29a978f2306822957e, 0xfffe9810099a70db4af789c32a0c5917, 0xffffabc31cffb4306fc042db54a58814,
    0xffffee138cf385dbfd106c7fa2458c0a, 0xfffffc88b8f21ed7d89769bec9349555, 0xffffff641ef54a94fea7a4a30799f6ba,
    0xffffffe7207a46ba83269137cb27dde2, 0xfffffffc6560da3aec80c6babdbf1708, 0xffffffff86a24b98d4c5d672473b442d,
    0xfffffffff1822ec97f6bb115c45790dc, 0xfffffffffe6dfc66921e90814fe8615f, 0xffffffffffd877effcc8018cbd1a094b,
    0xfffffffffffc79166ab849b186f0eca7, 0xffffffffffffb6ea82d045284a29ea09, 0xfffffffffffffaa23d556157d046b0b9,
    0xffffffffffffffa4815560d6cc7417ff, 0xfffffffffffffffa7919ad56e830b4b3, 0xffffffffffffffffb27bf57d09050886,
    0xfffffffffffffffffc26130927eca052, 0xffffffffffffffffffd39450746d7aae, 0xfffffffffffffffffffe2f686cd01f6e,
    0xffffffffffffffffffffeec9fa487bfc, 0xffffffffffffffffffffff6c00be79d2, 0xfffffffffffffffffffffffb7e218505,
    0xffffffffffffffffffffffffe023814a, 0xffffffffffffffffffffffffff33ce64, 0xfffffffffffffffffffffffffffb5d91,
    0xffffffffffffffffffffffffffffe796, 0xffffffffffffffffffffffffffffff8b, 0xfffffffffffffffffffffffffffffffe,
    0xffffffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff,
];

/// [`CdtSampler`] 파라미터 오류.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CdtError {
    /// σ = `num/den` 이 허용 범위 `[1/2, 64]` 밖이거나 `den = 0`.
    SigmaOutOfRange {
        /// σ 의 분자.
        num: u32,
        /// σ 의 분모.
        den: u32,
    },
    /// tail bound 가 `[⌈6σ⌉, ⌈13.5σ⌉]` 밖.
    TailBoundOutOfRange {
        /// 요청한 tail bound.
        bound: u64,
        /// 허용 최소 `⌈6σ⌉`.
        min: u64,
        /// 허용 최대 (= 기본값) `⌈13.5σ⌉`.
        max: u64,
    },
}

impl core::fmt::Display for CdtError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Self::SigmaOutOfRange { num, den } => {
                write!(f, "CDT sigma = {num}/{den} is outside the supported range [1/2, 64]")
            }
            Self::TailBoundOutOfRange { bound, min, max } => {
                write!(f, "CDT tail bound {bound} is outside [{min}, {max}] (6 sigma .. 13.5 sigma)")
            }
        }
    }
}

impl std::error::Error for CdtError {}

/// CDT discrete Gaussian sampler — σ 와 tail bound 가 고정된 표. 표는 공개값 (secret 아님).
///
/// 모듈 문서 ([`self`]) 에 방법 · 정밀도 근거 · constant-time 범위.
///
/// ```
/// use lattice_math::sampler::CdtSampler;
/// # use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
/// # let mut rng = ChaCha20Rng::from_seed([7; 32]);
/// let cdt = CdtSampler::he_standard(); // σ = 3.19
/// let e = cdt.sample_signed(&mut rng, 4096); // Zeroizing<Vec<i64>>, |e_i| ≤ 44
/// assert!(e.iter().all(|x| x.unsigned_abs() <= cdt.max_abs()));
/// // RNS: 같은 signed 벡터를 prime 마다 `signed_to_mod` 로 옮긴다 (CBD 와 같은 방식).
/// let other = CdtSampler::new(16, 5); // σ = 3.2
/// assert_eq!(other.max_abs(), 44);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CdtSampler {
    /// `T[i] = ⌊2^128 · Pr[|X| ≤ i]⌋`, `i = 0 .. B−1`. 길이 = tail bound `B`.
    table: Cow<'static, [u128]>,
    sigma_num: u32,
    sigma_den: u32,
}

impl Default for CdtSampler {
    /// [`Self::he_standard`] (σ = 3.19).
    fn default() -> Self {
        Self::he_standard()
    }
}

impl CdtSampler {
    /// HE Standard / SEAL 의 σ = 3.19, tail bound 44 (≈ 13.8σ). 미리 계산한 const 표 — 생성 비용 없음.
    #[must_use]
    pub const fn he_standard() -> Self {
        Self { table: Cow::Borrowed(&HE_STANDARD_TABLE), sigma_num: 319, sigma_den: 100 }
    }

    /// σ = `sigma_num / sigma_den`, 기본 tail bound `⌈13.5σ⌉` (통계적 거리 < 2^-118). 범위 밖이면 panic —
    /// 신뢰할 수 없는 입력은 [`Self::try_new`].
    #[must_use]
    pub fn new(sigma_num: u32, sigma_den: u32) -> Self {
        Self::try_new(sigma_num, sigma_den).unwrap_or_else(|e| panic!("{e}"))
    }

    /// [`Self::new`] 의 `Result` 판. σ ∈ `[1/2, 64]`.
    pub fn try_new(sigma_num: u32, sigma_den: u32) -> Result<Self, CdtError> {
        let (_, max) = tail_bound_range(sigma_num, sigma_den)?;
        Self::try_with_tail_bound(sigma_num, sigma_den, max)
    }

    /// tail 을 `bound` 에서 자른 표: 출력은 `[−bound, bound]`, 분포는 그 구간으로 조건화한 `D_{Z,σ}`.
    /// `⌈6σ⌉ ≤ bound ≤ ⌈13.5σ⌉`. 기본값보다 작은 bound 는 이상적인 Gaussian 과의 통계적 거리가 잘린 질량만큼
    /// 커진다 (6σ: ≈ 2^-27) — 모듈 문서 참조.
    pub fn try_with_tail_bound(sigma_num: u32, sigma_den: u32, bound: u64) -> Result<Self, CdtError> {
        let (min, max) = tail_bound_range(sigma_num, sigma_den)?;
        if !(min..=max).contains(&bound) {
            return Err(CdtError::TailBoundOutOfRange { bound, min, max });
        }
        let table = fixed::build_table(sigma_num, sigma_den, bound as usize);
        Ok(Self { table: Cow::Owned(table), sigma_num, sigma_den })
    }

    /// σ 의 (분자, 분모) — 생성 시 넘긴 그대로.
    #[must_use]
    pub fn sigma_ratio(&self) -> (u32, u32) {
        (self.sigma_num, self.sigma_den)
    }

    /// σ (f64 근사 — 표시 · noise 추정용. 표 계산에는 쓰이지 않는다).
    #[must_use]
    pub fn sigma(&self) -> f64 {
        f64::from(self.sigma_num) / f64::from(self.sigma_den)
    }

    /// 출력 절댓값의 상한 (tail bound `B`). 모든 sample 이 `[−B, B]` 안.
    #[must_use]
    pub fn max_abs(&self) -> u64 {
        self.table.len() as u64
    }

    /// 누적 분포표 `T[i] = ⌊2^128 · Pr[|X| ≤ i]⌋` (`i = 0 .. B−1`; `Pr[|X| ≤ B] = 1` 은 생략). 공개값.
    #[must_use]
    pub fn cdf_table(&self) -> &[u128] {
        &self.table
    }

    /// `n` 개 signed sample ∈ `[−B, B]`. Constant-time (표 전체 scan, branchless 비교 · 부호).
    ///
    /// 난수 `17·n` byte 를 쓴다. 반환값은 secret (오차 계수) — `Zeroizing` 이라 drop 시 지워진다.
    #[must_use = "the returned samples are secret error material; discarding them still advances the RNG"]
    pub fn sample_signed<R: RngCore + CryptoRng>(&self, rng: &mut R, n: usize) -> Zeroizing<Vec<i64>> {
        let mut out = Zeroizing::new(vec![0i64; n]);
        // 난수 byte = sample 을 그대로 결정하는 secret → `Zeroizing` (volatile write, RNG 가 panic 해도 지움).
        let mut buf = Zeroizing::new([0u8; CHUNK_SAMPLES * CDT_BYTES_PER_SAMPLE]);
        for chunk in out.chunks_mut(CHUNK_SAMPLES) {
            let bytes = &mut buf[..chunk.len() * CDT_BYTES_PER_SAMPLE];
            rng.fill_bytes(bytes);
            for (c, b) in chunk.iter_mut().zip(bytes.chunks_exact(CDT_BYTES_PER_SAMPLE)) {
                let mut u_bytes = [0u8; 16];
                u_bytes.copy_from_slice(&b[..16]);
                let m = magnitude(&self.table, u128::from_le_bytes(u_bytes)) as i64;
                // 부호 bit = 1 → −m. (m ^ −1) − (−1) = −m, (m ^ 0) − 0 = m.
                let neg = ct_mask(b[16] & 1 == 1) as i64;
                *c = (m ^ neg).wrapping_sub(neg);
            }
        }
        out
    }

    /// `n` 개 sample 의 mod-q 표현 (`[0, q)`). `B < q` (아니면 panic). [`super::signed_to_mod`] 로 branchless 변환.
    ///
    /// RNS 에서는 [`Self::sample_signed`] 로 한 번 뽑아 prime 마다 `signed_to_mod` 로 옮긴다.
    #[must_use = "the returned samples are secret error material; discarding them still advances the RNG"]
    pub fn sample_poly<R: RngCore + CryptoRng>(&self, rng: &mut R, n: usize, q: u64) -> Zeroizing<Vec<u64>> {
        assert!(self.max_abs() < q, "CDT tail bound {} too large for q = {q}", self.max_abs());
        let signed = self.sample_signed(rng, n);
        let mut out = Zeroizing::new(vec![0u64; n]);
        for (o, &x) in out.iter_mut().zip(signed.iter()) {
            *o = super::signed_to_mod(x, q);
        }
        out
    }
}

/// `D_{Z, 3.19}` — `n` 개 signed sample ∈ `[−44, 44]` ([`CdtSampler::he_standard`]). Constant-time.
///
/// [`super::sample_cbd_signed`] 자리에 그대로 쓸 수 있는 형태 (RNG 는 `CryptoRng` 필수, 반환은 `Zeroizing`).
#[must_use = "the returned samples are secret error material; discarding them still advances the RNG"]
pub fn sample_gaussian_signed<R: RngCore + CryptoRng>(rng: &mut R, n: usize) -> Zeroizing<Vec<i64>> {
    CdtSampler::he_standard().sample_signed(rng, n)
}

/// `D_{Z, 3.19}` — `n` 개 sample 의 mod-q 표현. `q > 44`. [`super::sample_cbd_poly`] 에 대응.
#[must_use = "the returned samples are secret error material; discarding them still advances the RNG"]
pub fn sample_gaussian_poly<R: RngCore + CryptoRng>(rng: &mut R, n: usize, q: u64) -> Zeroizing<Vec<u64>> {
    CdtSampler::he_standard().sample_poly(rng, n, q)
}

/// σ 검사 + tail bound 의 허용 범위 `(⌈6σ⌉, ⌈13.5σ⌉)`.
fn tail_bound_range(num: u32, den: u32) -> Result<(u64, u64), CdtError> {
    let (n, d) = (u64::from(num), u64::from(den));
    if d == 0 || n * SIGMA_MIN_RECIP < d || n > SIGMA_MAX * d {
        return Err(CdtError::SigmaOutOfRange { num, den });
    }
    // ⌈6·n/d⌉, ⌈13.5·n/d⌉ = ⌈27n / 2d⌉ — 정수 산술 (n < 2^32 라 overflow 없음).
    Ok(((6 * n).div_ceil(d), (27 * n).div_ceil(2 * d)))
}

/// `a < b` → 1, 아니면 0. 128-bit 뺄셈 `a − b` 의 borrow — 분기 · 비교 명령 없이 bit 연산만.
#[inline(always)]
fn ct_lt_u128(a: u128, b: u128) -> u64 {
    (((!a & b) | (!(a ^ b) & a.wrapping_sub(b))) >> 127) as u64
}

/// `#{ i : u ≥ T[i] }` — 표 **전체** 를 훑는다 (early exit 없음; index 는 공개 loop 변수).
#[inline]
fn magnitude(table: &[u128], u: u128) -> u64 {
    let mut m = 0u64;
    for &t in table {
        m += 1 - ct_lt_u128(u, t);
    }
    m
}

/// 표 생성용 고정소수점 (64-bit 정수부 + 256-bit 소수부, little-endian limb). 공개값만 다루므로
/// variable-time. 모든 연산은 내림 (오차 < 2^-256 / 연산) 이고 overflow 는 panic.
mod fixed {
    const LIMBS: usize = 5;
    /// 소수부 limb 수 (256 bit).
    const FRAC_LIMBS: usize = 4;
    type Fx = [u64; LIMBS];
    const ZERO: Fx = [0; LIMBS];
    const ONE: Fx = [0, 0, 0, 0, 1];

    fn add(a: &Fx, b: &Fx) -> Fx {
        let mut r = ZERO;
        let mut carry = 0u128;
        for i in 0..LIMBS {
            let s = u128::from(a[i]) + u128::from(b[i]) + carry;
            r[i] = s as u64;
            carry = s >> 64;
        }
        assert_eq!(carry, 0, "fixed-point overflow");
        r
    }

    fn sub(a: &Fx, b: &Fx) -> Fx {
        let mut r = ZERO;
        let mut borrow = false;
        for i in 0..LIMBS {
            let (d, b1) = a[i].overflowing_sub(b[i]);
            let (d, b2) = d.overflowing_sub(u64::from(borrow));
            r[i] = d;
            borrow = b1 | b2;
        }
        assert!(!borrow, "fixed-point underflow");
        r
    }

    fn ge(a: &Fx, b: &Fx) -> bool {
        for i in (0..LIMBS).rev() {
            if a[i] != b[i] {
                return a[i] > b[i];
            }
        }
        true
    }

    fn mul_small(a: &Fx, m: u64) -> Fx {
        let mut r = ZERO;
        let mut carry = 0u128;
        for i in 0..LIMBS {
            let p = u128::from(a[i]) * u128::from(m) + carry;
            r[i] = p as u64;
            carry = p >> 64;
        }
        assert_eq!(carry, 0, "fixed-point overflow");
        r
    }

    /// `⌊a / d⌋`.
    fn div_small(a: &Fx, d: u64) -> Fx {
        let mut r = ZERO;
        let mut rem = 0u128;
        for i in (0..LIMBS).rev() {
            let cur = (rem << 64) | u128::from(a[i]);
            r[i] = (cur / u128::from(d)) as u64;
            rem = cur % u128::from(d);
        }
        r
    }

    /// `⌊a·b⌋` (소수부 256 bit 로 내림).
    fn mul(a: &Fx, b: &Fx) -> Fx {
        let mut wide = [0u64; 2 * LIMBS];
        for i in 0..LIMBS {
            let mut carry = 0u128;
            for j in 0..LIMBS {
                let p = u128::from(a[i]) * u128::from(b[j]) + u128::from(wide[i + j]) + carry;
                wide[i + j] = p as u64;
                carry = p >> 64;
            }
            wide[i + LIMBS] = carry as u64;
        }
        assert!(wide[FRAC_LIMBS + LIMBS..].iter().all(|&w| w == 0), "fixed-point overflow");
        let mut r = ZERO;
        r.copy_from_slice(&wide[FRAC_LIMBS..FRAC_LIMBS + LIMBS]);
        r
    }

    /// `⌊2^128 · num / den⌋`, `num < den` (결과 < 2^128). bit 단위 긴 나눗셈.
    fn div_frac128(num: &Fx, den: &Fx) -> u128 {
        assert!(!ge(num, den), "CDT entry must be < 1");
        assert!(den[LIMBS - 1] >> 62 == 0, "shift headroom");
        let mut rem = *num;
        let mut q = 0u128;
        for _ in 0..128 {
            // rem ← 2·rem (rem < den < 2^318 이라 넘치지 않는다).
            let mut carry = 0u64;
            for limb in rem.iter_mut() {
                let next = *limb >> 63;
                *limb = (*limb << 1) | carry;
                carry = next;
            }
            q <<= 1;
            if ge(&rem, den) {
                rem = sub(&rem, den);
                q |= 1;
            }
        }
        q
    }

    /// `r = exp(−den² / 2·num²)` = `exp(−1/2σ²)`. Taylor 급수 (양 · 음 항을 따로 더해 한 번 뺀다).
    ///
    /// 인수 `x = 1/2σ² ≤ 2` (σ ≥ 1/2) 라 항은 `x^j / j! ≤ 2` 이고 j ≈ 70 에서 2^-256 아래로 내려간다.
    fn exp_neg_inv_2sigma2(num: u32, den: u32) -> Fx {
        let (num, den) = (u64::from(num), u64::from(den));
        let (mut pos, mut neg, mut term) = (ONE, ZERO, ONE);
        for j in 1u64.. {
            assert!(j < 256, "Taylor series did not converge");
            // term ← term · (den/num)² / 2j. 곱하고 바로 나눠 정수부 (64 bit) 를 넘지 않게: 중간값 < 2·2^32·2.
            term = div_small(&mul_small(&term, den), num);
            term = div_small(&mul_small(&term, den), num);
            term = div_small(&term, 2 * j);
            if term == ZERO {
                break;
            }
            if j % 2 == 1 {
                neg = add(&neg, &term);
            } else {
                pos = add(&pos, &term);
            }
        }
        sub(&pos, &neg)
    }

    /// `T[i] = ⌊2^128 · (ρ(0) + 2·Σ_{k=1..i} ρ(k)) / S⌋`, `i = 0 .. bound−1`, `S = ρ(0) + 2·Σ_{k=1..bound} ρ(k)`.
    pub(super) fn build_table(num: u32, den: u32, bound: usize) -> Vec<u128> {
        let r = exp_neg_inv_2sigma2(num, den);
        let r2 = mul(&r, &r);
        // ρ(k) = r^{k²}: ρ(k+1) = ρ(k)·r^{2k+1}, step = r^{2k+1} 은 매번 r² 을 곱한다.
        let mut rho = ONE;
        let mut step = r;
        let mut cumulative = Vec::with_capacity(bound + 1);
        let mut acc = ONE; // ρ(0)
        cumulative.push(acc);
        for _ in 1..=bound {
            rho = mul(&rho, &step);
            step = mul(&step, &r2);
            acc = add(&acc, &mul_small(&rho, 2));
            cumulative.push(acc);
        }
        let total = cumulative[bound];
        cumulative[..bound].iter().map(|c| div_frac128(c, &total)).collect()
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn to_f64(a: &Fx) -> f64 {
            a.iter().enumerate().map(|(i, &l)| l as f64 * 2f64.powi(64 * (i as i32 - FRAC_LIMBS as i32))).sum()
        }

        #[test]
        fn exp_matches_f64_and_known_digits() {
            for (num, den) in [(1u32, 2u32), (1, 1), (319, 100), (16, 5), (64, 1), (4_000_000, 1_000_003)] {
                let s = f64::from(num) / f64::from(den);
                let want = (-1.0 / (2.0 * s * s)).exp();
                let got = to_f64(&exp_neg_inv_2sigma2(num, den));
                assert!((got - want).abs() < 1e-15, "σ={num}/{den}: {got} vs {want}");
            }
            // σ = 1/2 → e^-2, σ = 1 → e^-1/2: 상위 128 bit 를 알려진 값 (Python decimal) 과 비교.
            let top128 = |a: &Fx| (u128::from(a[3]) << 64) | u128::from(a[2]);
            assert_eq!(top128(&exp_neg_inv_2sigma2(1, 2)), 0x22a555477f03973fb6edd5c25a052ae3);
            assert_eq!(top128(&exp_neg_inv_2sigma2(1, 1)), 0x9b4597e37cb04ff3d675a35530cdd767);
        }

        #[test]
        fn arithmetic_identities() {
            let third = div_small(&ONE, 3);
            assert_eq!(third, [0x5555_5555_5555_5555, 0x5555_5555_5555_5555, 0x5555_5555_5555_5555, 0x5555_5555_5555_5555, 0]);
            let x = add(&mul_small(&third, 3), &[1, 0, 0, 0, 0]); // 3·⌊1/3⌋ + ulp = 1
            assert_eq!(x, ONE);
            assert_eq!(mul(&ONE, &third), third);
            assert_eq!(sub(&ONE, &ONE), ZERO);
            assert!(ge(&ONE, &third) && !ge(&third, &ONE) && ge(&third, &third));
            // ⌊2^128 / 3⌋.
            assert_eq!(div_frac128(&third, &ONE), u128::MAX / 3);
            assert_eq!(div_frac128(&ONE, &mul_small(&ONE, 3)), u128::MAX / 3);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    /// 정해진 byte 열을 그대로 내주는 RNG (경계값 · 참조 구현 비교용). 다 쓰면 panic.
    struct BytesRng {
        data: Vec<u8>,
        pos: usize,
    }
    impl RngCore for BytesRng {
        fn next_u32(&mut self) -> u32 {
            unimplemented!()
        }
        fn next_u64(&mut self) -> u64 {
            unimplemented!()
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            dest.copy_from_slice(&self.data[self.pos..self.pos + dest.len()]);
            self.pos += dest.len();
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl CryptoRng for BytesRng {}

    fn one_sample(cdt: &CdtSampler, u: u128, sign: u8) -> i64 {
        let mut data = u.to_le_bytes().to_vec();
        data.push(sign);
        cdt.sample_signed(&mut BytesRng { data, pos: 0 }, 1)[0]
    }

    /// (d) const 표 (Python decimal 로 계산) == crate 의 고정소수점 builder 가 다시 유도한 표, bit 단위.
    #[test]
    fn he_standard_table_is_rederived_exactly() {
        let derived = CdtSampler::new(319, 100);
        assert_eq!(derived.cdf_table(), &HE_STANDARD_TABLE[..]);
        assert_eq!(derived, CdtSampler::he_standard());
        assert_eq!(CdtSampler::default().max_abs(), 44);
        assert_eq!(CdtSampler::he_standard().sigma_ratio(), (319, 100));
        // 같은 σ 의 다른 표기 → 같은 표.
        assert_eq!(CdtSampler::new(638, 200).cdf_table(), &HE_STANDARD_TABLE[..]);
    }

    /// builder 를 다른 σ / tail bound 에서도 독립 계산 (Python decimal 200 자리) 과 비교.
    #[test]
    fn builder_matches_independent_high_precision_tables() {
        // σ = 1/2, bound 7 (= ⌈13.5σ⌉).
        let half: [u128; 7] = [
            0xc95cb2a6bc9c822987c3c68d1966c28e, 0xffdd69c15982a7961bceda296b0a6a29, 0xffffff9918e03b29bcb0f110cc2fcc48,
            0xfffffffffffa646e4e47d46e351cdec4, 0xfffffffffffffffffe91302c876496bb, 0xfffffffffffffffffffffffffe4888e2,
            0xffffffffffffffffffffffffffffffff,
        ];
        assert_eq!(CdtSampler::new(1, 2).cdf_table(), &half[..]);
        // σ = 3.2, bound 20 (SEAL 식 6σ clip → 재정규화된 표).
        let clipped: [u128; 20] = [
            0x1fea5680da9031eeb77d385ea5012de3, 0x5cb44ba8371ed66835b2da5b3f654fd0, 0x9135c4d0ab2f894aeb1d31f028a88f45,
            0xba57841c32f1d04db72778c8105752d8, 0xd790d2958135a318d9b0f7568de2e552, 0xea65b13252ae193f7e5b70fa1c62654a,
            0xf5672d9386edf50b021fdcc7e7db899c, 0xfb3c9d1f565b4485c5d512391a6004f4, 0xfe0a92acb3c543c626c09a3482378283,
            0xff439d347c122971f5eb9d91f3bd4939, 0xffbf67e09fbbbbc28da60bb10e03ec5f, 0xffebcdf01db036a395380b2b7f4149b7,
            0xfffa3f2bf1a2b3421c0f165ac16e4a9c, 0xfffe81f07a1d40cfa6bd94986d75f0ce, 0xffffa5cce4cb2418b8f3af9835d1c857,
            0xffffeca100149d8523f399bb346b5edb, 0xfffffc37e1f3a39677a3d9402de19c60, 0xffffff548d41f3638b78d136ba6ebf6c,
            0xffffffe4c9d4cbfb671b25cedcf34cb2, 0xfffffffc79065b01a4e3b6af611bf6c6,
        ];
        assert_eq!(CdtSampler::try_with_tail_bound(16, 5, 20).unwrap().cdf_table(), &clipped[..]);
    }

    /// 표가 f64 로 계산한 누적 분포와 맞고 (상대 1e-12), 단조 증가하며, 꼬리가 2^-128 근처까지 채워져 있다.
    #[test]
    fn table_matches_f64_cdf_and_is_monotone() {
        for (num, den) in [(1u32, 2u32), (1, 1), (319, 100), (16, 5), (8, 1), (64, 1)] {
            let cdt = CdtSampler::new(num, den);
            let s = cdt.sigma();
            let b = cdt.max_abs() as usize;
            assert_eq!(b, (13.5 * s).ceil() as usize, "σ={s}");
            let rho: Vec<f64> = (0..=b).map(|k| (-((k * k) as f64) / (2.0 * s * s)).exp()).collect();
            let total = rho[0] + 2.0 * rho[1..].iter().sum::<f64>();
            let mut acc = 0.0;
            for (i, &t) in cdt.cdf_table().iter().enumerate() {
                acc += if i == 0 { rho[0] } else { 2.0 * rho[i] };
                let got = t as f64 / 2f64.powi(128);
                assert!((got - acc / total).abs() < 1e-12, "σ={s} i={i}: {got} vs {}", acc / total);
                if i > 0 {
                    assert!(t >= cdt.cdf_table()[i - 1], "σ={s}: table not monotone at {i}");
                }
            }
            // 기본 tail bound: 마지막 entry 의 부족분 = Pr[|X| = B] ≤ 2^-128 수준 (잘린 질량 < 2^-130).
            assert!(u128::MAX - cdt.cdf_table()[b - 1] <= 1, "σ={s}: tail not exhausted");
        }
    }

    /// 표 경계에서의 대응: u < T[0] → 0, T[i−1] ≤ u < T[i] → i, u ≥ T[B−1] → B. 부호 bit 는 최하위 bit 만.
    #[test]
    fn magnitude_boundaries_and_sign() {
        let cdt = CdtSampler::he_standard();
        let t = cdt.cdf_table();
        assert_eq!(one_sample(&cdt, 0, 0), 0);
        assert_eq!(one_sample(&cdt, 0, 1), 0, "−0 = 0");
        assert_eq!(one_sample(&cdt, t[0] - 1, 0), 0);
        for i in 1..=40usize {
            assert_eq!(one_sample(&cdt, t[i - 1], 0), i as i64, "u = T[{}]", i - 1);
            assert_eq!(one_sample(&cdt, t[i] - 1, 0), i as i64, "u = T[{i}] − 1");
            assert_eq!(one_sample(&cdt, t[i] - 1, 1), -(i as i64));
            assert_eq!(one_sample(&cdt, t[i] - 1, 0xFE), i as i64, "only bit 0 of the sign byte is used");
            assert_eq!(one_sample(&cdt, t[i] - 1, 0xFF), -(i as i64));
        }
        // (c) 최악값: u = 2^128 − 1 → ±B, 그 이상은 없다.
        assert_eq!(one_sample(&cdt, u128::MAX, 0), 44);
        assert_eq!(one_sample(&cdt, u128::MAX, 1), -44);
        // limb 경계: 상위 limb 이 같고 하위만 다른 비교.
        for (a, b) in [(0u128, 0u128), (1, 2), (2, 1), (1 << 64, (1 << 64) - 1), ((1 << 64) - 1, 1 << 64), (u128::MAX, 0), (0, u128::MAX), (u128::MAX, u128::MAX), (1 << 127, (1 << 127) - 1)] {
            assert_eq!(ct_lt_u128(a, b), u64::from(a < b), "{a:#x} < {b:#x}");
        }
    }

    /// constant-time 구현 == 평범한 참조 구현 (`u >= t` 비교, sample 마다 17 byte), 같은 byte 열에서.
    /// RNG 소비량은 정확히 17·n byte (chunk 경계 63/64/65/129 포함).
    #[test]
    fn matches_plain_reference_and_consumes_17_bytes_per_sample() {
        use rand_chacha::rand_core::RngCore as _;
        for cdt in [CdtSampler::he_standard(), CdtSampler::new(1, 2), CdtSampler::try_with_tail_bound(16, 5, 20).unwrap()] {
            for n in [0usize, 1, 63, 64, 65, 129, 1000] {
                let mut data = vec![0u8; n * CDT_BYTES_PER_SAMPLE];
                ChaCha20Rng::from_seed([n as u8; 32]).fill_bytes(&mut data);
                let mut rng = BytesRng { data: data.clone(), pos: 0 };
                let got = cdt.sample_signed(&mut rng, n);
                assert_eq!(rng.pos, n * CDT_BYTES_PER_SAMPLE, "n={n}: RNG consumption");
                let want: Vec<i64> = data
                    .chunks(CDT_BYTES_PER_SAMPLE)
                    .map(|b| {
                        let u = u128::from_le_bytes(b[..16].try_into().unwrap());
                        let m = cdt.cdf_table().iter().take_while(|&&t| u >= t).count() as i64;
                        if b[16] & 1 == 1 { -m } else { m }
                    })
                    .collect();
                assert_eq!(&got[..], &want[..], "n={n}");
            }
        }
    }

    /// mod-q 판 == signed 판의 `signed_to_mod` 사상 (같은 seed), 자유 함수 == `he_standard()`.
    #[test]
    fn poly_matches_signed_and_free_functions_use_he_standard() {
        let cdt = CdtSampler::he_standard();
        for q in [45u64, 97, 12289, (1 << 61) - 1] {
            let signed = cdt.sample_signed(&mut ChaCha20Rng::from_seed([0x5A; 32]), 257);
            let poly = cdt.sample_poly(&mut ChaCha20Rng::from_seed([0x5A; 32]), 257, q);
            for (x, y) in signed.iter().zip(poly.iter()) {
                assert_eq!(x.rem_euclid(q as i64) as u64, *y, "q={q}");
            }
            assert_eq!(sample_gaussian_signed(&mut ChaCha20Rng::from_seed([0x5A; 32]), 257), signed);
            assert_eq!(sample_gaussian_poly(&mut ChaCha20Rng::from_seed([0x5A; 32]), 257, q), poly);
        }
    }

    #[test]
    #[should_panic(expected = "CDT tail bound 44 too large for q = 44")]
    fn poly_rejects_modulus_not_above_tail_bound() {
        let _ = sample_gaussian_poly(&mut ChaCha20Rng::from_seed([0; 32]), 4, 44);
    }

    #[test]
    fn parameter_validation() {
        let sigma_err = |num, den| Err(CdtError::SigmaOutOfRange { num, den });
        assert_eq!(CdtSampler::try_new(1, 0), sigma_err(1, 0));
        assert_eq!(CdtSampler::try_new(0, 1), sigma_err(0, 1));
        assert_eq!(CdtSampler::try_new(49, 100), sigma_err(49, 100));
        assert_eq!(CdtSampler::try_new(6401, 100), sigma_err(6401, 100));
        assert_eq!(CdtSampler::try_new(u32::MAX, 1), sigma_err(u32::MAX, 1));
        assert!(CdtSampler::try_new(1, 2).is_ok());
        assert!(CdtSampler::try_new(u32::MAX, u32::MAX).is_ok(), "σ = 1 with the largest representable ratio");
        assert_eq!(CdtSampler::try_new(64, 1).unwrap().max_abs(), 864);
        // σ = 3.19: tail bound ∈ [⌈19.14⌉, ⌈43.065⌉] = [20, 44].
        let bound_err = |bound| Err(CdtError::TailBoundOutOfRange { bound, min: 20, max: 44 });
        assert_eq!(CdtSampler::try_with_tail_bound(319, 100, 19), bound_err(19));
        assert_eq!(CdtSampler::try_with_tail_bound(319, 100, 45), bound_err(45));
        assert_eq!(CdtSampler::try_with_tail_bound(319, 100, 20).unwrap().max_abs(), 20);
        assert_eq!(
            CdtSampler::try_new(1, 3).unwrap_err().to_string(),
            "CDT sigma = 1/3 is outside the supported range [1/2, 64]"
        );
        assert_eq!(bound_err(19).unwrap_err().to_string(), "CDT tail bound 19 is outside [20, 44] (6 sigma .. 13.5 sigma)");
    }

    #[test]
    #[should_panic(expected = "CDT sigma = 100/1 is outside the supported range")]
    fn new_panics_with_the_error_message() {
        let _ = CdtSampler::new(100, 1);
    }

    /// 모든 bit 가 1 인 (고장난) RNG 에서도 멈추지 않는다 — rejection loop 가 없다. 전부 −B.
    #[test]
    fn stuck_rng_terminates() {
        let data = vec![0xFF; 100 * CDT_BYTES_PER_SAMPLE];
        let s = sample_gaussian_signed(&mut BytesRng { data, pos: 0 }, 100);
        assert!(s.iter().all(|&x| x == -44));
    }
}
