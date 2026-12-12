//! 오류 타입 — 파라미터 검증 ([`ParamError`], 결정 A3) 과 연산 입력 검증 ([`Error`], BFV-3).
//!
//! # 신뢰할 수 없는 입력 (BFV-3)
//!
//! 암호문·공개키·평가 키는 네트워크나 파일에서 온다. 이전엔 모양이 틀린 입력 (성분 0 개, 길이가 다른 residue
//! 행, 소수 개수 불일치) 이 index / assert panic 을 냈고, **residue ≥ q_i 는 release 빌드에서 panic 없이 틀린
//! 결과** (`hom_add` 가 q 이상인 residue 를 그대로 돌려줌) 를 냈다. 이제:
//!
//! - 각 타입에 `validate(&self, params) -> Result<(), Error>` 가 있다 (`Ciphertext`, `RnsCiphertext`, `PublicKey`,
//!   `RnsPublicKey`, `RelinKey`, `KeySwitchKey`, `GaloisKeys`).
//! - 연산마다 `try_*` 판이 있어 입력을 검증하고 `Err` 를 돌려준다 — **외부 입력에는 `try_*` 를 쓸 것.**
//! - 기존 이름 (`decrypt`, `hom_add`, …) 은 같은 검증을 하고 `Err` 면 그 메시지로 panic 하는 얇은 wrapper 다 —
//!   **deprecated** (결정 A3, 2026-12-01 "Result 우선": 삭제하지 않고 경고로 `try_*` 를 안내; 목록은 crate doc 의
//!   "오류 처리"). 즉 어느 쪽을 쓰든 "조용히 틀린 결과" 는 없다.
//!
//! 검증은 모양과 범위만 본다 — 암호문이 "정직하게 만들어졌는지" 는 알 수 없다 (BFV 는 malleable, crate doc 의
//! 보안 모델 참조).
//!
//! HPS (B1) 이후 lifted 경로의 크기 bound 가 사라졌으므로, 남은 검증은 전부 "파라미터가 수학적으로
//! 성립하는가" 이다. Q = ∏ q_i 의 크기 제한은 소수 개수뿐이다 (data 소수 ≤ 64 개, 각 < 2^62, HPS 보조 소수 ≤ 64 개 —
//! `Σ bits(q_i) + bits(t) + log₂N + 3 ≤ 3840`), 차수는 N ≤ 2^17 ([`MAX_DEGREE`]).
//! [`crate::params::BfvParams::try_new`] / [`crate::rns_bfv::RnsBfvParams::try_new`] 는
//! 하위 계층 (`NttTables`, `Modulus`, `RnsBasis`, `BaseConverter`) 이 assert 로 막을 조건까지 **미리** 검사해
//! `Err` 로 돌려준다. `new` 는 같은 검사를 하고 메시지와 함께 panic 하는 얇은 wrapper (deprecated — 기존 호출부 호환).
//!
//! 연산 함수의 입력 오류 (성분 수 불일치 등) 는 [`Error`] — `try_*` 는 `Err`, 기존 이름 (deprecated) 은 그 메시지로 panic.

use alloc::vec::Vec;
use core::fmt;

use lattice_math::mod_arith::Modulus;
use lattice_math::primes::{find_primitive_2n_root, is_prime_u64};
use lattice_math::rns::BaseConverter;

use crate::error_dist::ErrorDist;
use crate::rns_bfv::hps::HpsContext;
use crate::secret::SecretDist;

extern crate alloc;

/// 지원하는 최대 차수 N = 2^17 (SEAL 의 최대 32768 의 4 배). 이 상한이 `2N` 등 모든 차수 산술의 overflow 를
/// 막는다 — `usize` 로는 2^63 도 "2 의 거듭제곱" 이라 상한이 없으면 `2·N` 이 0 으로 wrap 한다 (BFV-2).
pub const MAX_DEGREE: usize = 1 << 17;

/// 암호문 성분 수의 상한: fresh / relin 후 2, HomMul 직후 3. 이보다 긴 암호문을 만드는 연산은 없다.
pub const MAX_CIPHERTEXT_COMPONENTS: usize = 3;

/// 연산 입력 (암호문 · 키 · 평문) 검증 오류 — `try_*` API 와 각 타입의 `validate` 가 돌려준다 (BFV-3).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// 파라미터 자체가 성립하지 않음.
    Param(ParamError),
    /// 암호문 성분 수가 이 연산이 받는 범위 `[min, max]` 밖 (일반 암호문 2..=3, HomMul / 회전 입력 2, relin 입력 3).
    ComponentCount {
        /// 받은 성분 수.
        got: usize,
        /// 허용 최소.
        min: usize,
        /// 허용 최대.
        max: usize,
    },
    /// 길이 불일치 — 다항식 계수 수 (≠ N), 키 성분 수, 평문 길이 등.
    Dimension {
        /// 무엇의 길이인지.
        what: &'static str,
        /// 기대값.
        expected: usize,
        /// 받은 값.
        got: usize,
    },
    /// RNS 소수 개수 (level) 불일치 — 다른 level 의 암호문 / 키.
    Level {
        /// 무엇의 level 인지.
        what: &'static str,
        /// params 의 소수 개수.
        expected: usize,
        /// 받은 residue 행 수.
        got: usize,
    },
    /// residue 가 `[0, q_i)` 밖 (정규화되지 않은 입력).
    ResidueOutOfRange {
        /// 어느 객체인지.
        what: &'static str,
    },
    /// 이 Galois 원소의 key 가 없음.
    MissingGaloisKey(u64),
    /// Galois 원소가 홀수가 아니거나 `[1, 2N)` 밖, 또는 key 집합에 중복.
    InvalidGaloisElement(u64),
    /// 회전 step 이 범위 밖 (`|step| < N/2`, `rotate_rows` 는 step ≠ 0).
    InvalidRotation(i64),
    /// 평문 계수가 `[0, t)` 밖.
    PlaintextRange,
    /// 키가 이 params 와 맞지 않음 (다른 basis · special prime · level, 잘못된 relin base 등).
    KeyMismatch(&'static str),
    /// 비밀키가 ternary 가 아니거나 소수 간 residue 가 서로 다른 계수를 가리킴.
    InvalidSecretKey,
    /// 두 파라미터 집합이 이 연산에 맞지 않음 (mod switch 의 `from` / `to` 가 이웃 level 이 아님 등).
    ParamsMismatch(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Param(e) => write!(f, "{e}"),
            Error::ComponentCount { got, min, max } if min == max => {
                write!(f, "ciphertext has {got} components, this operation expects {min}")
            }
            Error::ComponentCount { got, min, max } => {
                write!(f, "ciphertext has {got} components, expected {min}..={max}")
            }
            Error::Dimension { what, expected, got } => write!(f, "{what}: length {got}, expected {expected}"),
            Error::Level { what, expected, got } => {
                write!(f, "{what}: {got} RNS residue rows, parameters have {expected} primes")
            }
            Error::ResidueOutOfRange { what } => write!(f, "{what}: residue not in [0, q_i)"),
            Error::MissingGaloisKey(g) => write!(f, "no Galois key for element {g}"),
            Error::InvalidGaloisElement(g) => write!(f, "invalid Galois element {g} (must be odd, in [1, 2N), unique)"),
            Error::InvalidRotation(s) => write!(f, "rotation step {s} out of range (|step| < N/2; rows need step ≠ 0)"),
            Error::PlaintextRange => f.write_str("plaintext coefficient not in [0, t)"),
            Error::KeyMismatch(why) => write!(f, "key does not match the parameters: {why}"),
            Error::InvalidSecretKey => f.write_str("secret key is not a consistent ternary polynomial"),
            Error::ParamsMismatch(why) => write!(f, "parameter sets do not fit this operation: {why}"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Error::Param(e) => Some(e),
            _ => None,
        }
    }
}

impl From<ParamError> for Error {
    fn from(e: ParamError) -> Self {
        Error::Param(e)
    }
}

/// `rows` 가 `moduli.len()` 개의 길이 `n` 행이고 모든 residue 가 `< moduli[i]` 인지 (공개 데이터 전용 — 분기함).
pub(crate) fn check_rows(what: &'static str, rows: &[Vec<u64>], moduli: &[u64], n: usize) -> Result<(), Error> {
    if rows.len() != moduli.len() {
        return Err(Error::Level { what, expected: moduli.len(), got: rows.len() });
    }
    for (row, &q) in rows.iter().zip(moduli) {
        if row.len() != n {
            return Err(Error::Dimension { what, expected: n, got: row.len() });
        }
        if row.iter().any(|&x| x >= q) {
            return Err(Error::ResidueOutOfRange { what });
        }
    }
    Ok(())
}

/// 성분 수가 `[min, max]` 안인지.
pub(crate) fn check_dim(got: usize, min: usize, max: usize) -> Result<(), Error> {
    if (min..=max).contains(&got) {
        Ok(())
    } else {
        Err(Error::ComponentCount { got, min, max })
    }
}

/// BFV 파라미터 오류.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParamError {
    /// N 이 2 의 거듭제곱 (≥ 2) 이 아님.
    DegreeNotPowerOfTwo(usize),
    /// N > [`MAX_DEGREE`].
    DegreeTooLarge(usize),
    /// 소수 목록이 비었거나 `BaseConverter::MAX_FROM` 개 초과, 또는 Q 가 너무 커서 HPS 보조 basis 가
    /// `BaseConverter::MAX_FROM` 개를 넘음 (`Σ bits(q_i) + bits(t) + log₂N + 3 > 3840`). 값 = data 소수 개수.
    /// (`try_from_coeff_modulus` 는 소수 < 2 개일 때, `try_next_level_params` 는 더 뗄 소수가 없을 때도.)
    PrimeCount(usize),
    /// `primes` 와 `psis` 길이 불일치.
    LengthMismatch,
    /// q 가 소수가 아니거나 범위 `[3, 2^62)` 밖.
    BadModulus(u64),
    /// 같은 소수가 두 번.
    DuplicatePrime(u64),
    /// `2N ∤ q − 1` — negacyclic NTT 불가.
    NotNttFriendly {
        /// 소수.
        q: u64,
        /// 차수.
        n: usize,
    },
    /// ψ 가 primitive 2N-th root 가 아님 (`ψ^N ≢ −1`).
    NotPrimitiveRoot {
        /// 소수.
        q: u64,
        /// 주어진 ψ.
        psi: u64,
    },
    /// t ≤ 1, t ≥ 2^62, 또는 gcd(t, q_i) ≠ 1.
    BadPlaintextModulus(u64),
    /// Δ = ⌊Q/t⌋ < 2.
    DeltaTooSmall {
        /// 평문 modulus.
        t: u64,
    },
    /// t 가 Q 에 비해 너무 커서 **fresh 암호문조차 복호를 보장할 수 없음**:
    /// `2·(t·B + (t − 1)²) ≥ Q`, `B` = [`fresh_noise_bound`]`(N, η)`. 근거는 그 함수의 doc.
    /// (대략 `bits(Q) < 2·bits(t)` — 예: t ≈ 2^61.5, Q ≈ 2^89 는 Δ ≥ 2 여도 복호 불가.)
    PlaintextModulusTooLarge {
        /// 평문 modulus.
        t: u64,
    },
    /// 2η ≥ min q_i (signed 오차의 mod q 표현이 겹침) 또는 η ∉ [1, 32].
    EtaOutOfRange {
        /// CBD η.
        eta: usize,
        /// 가장 작은 q_i.
        min_q: u64,
    },
    /// `SparseTernary(h)` 의 h 가 `[min(64, N), N]` 밖 ([`crate::secret::MIN_SPARSE_WEIGHT`]).
    SparseWeight(usize),
    /// key-switching special prime P 가 소수가 아니거나, 범위 `[3, 2^62)` 밖이거나, `2N ∤ P − 1` 이거나,
    /// data prime 과 겹침 (RNS BFV 전용).
    BadSpecialPrime(u64),
    /// Gaussian 오차 분포의 σ 또는 tail bound 가 범위 밖 (`σ ∈ [1/2, 64]`, `⌈6σ⌉ ≤ B ≤ ⌈13.5σ⌉`) —
    /// [`crate::ErrorDist::try_gaussian`] / [`crate::ErrorDist::try_gaussian_with_tail_bound`].
    Gaussian(lattice_math::sampler::CdtError),
    /// Gaussian 오차의 tail bound `B` 가 modulus 에 비해 너무 큼: `2·B ≥ min q_i` (special prime 포함) —
    /// signed 오차의 mod q 표현이 겹친다. CBD 의 [`ParamError::EtaOutOfRange`] 에 대응.
    ErrorBoundTooLarge {
        /// 오차 절댓값 상한 (tail bound).
        max_abs: u64,
        /// 가장 작은 modulus.
        min_q: u64,
    },
}

impl fmt::Display for ParamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParamError::DegreeNotPowerOfTwo(n) => write!(f, "N = {n} must be a power of 2 (≥ 2)"),
            ParamError::DegreeTooLarge(n) => write!(f, "N = {n} exceeds the supported maximum {MAX_DEGREE}"),
            ParamError::PrimeCount(k) => write!(
                f,
                "unsupported prime count {k}: need 1..={max} data primes and Σ bits(q_i) + bits(t) + log2(N) + 3 ≤ {bits} \
                 (≤ {max} HPS auxiliary primes)",
                max = BaseConverter::MAX_FROM,
                bits = 60 * BaseConverter::MAX_FROM
            ),
            ParamError::LengthMismatch => f.write_str("primes and psis must have the same length"),
            ParamError::BadModulus(q) => write!(f, "modulus {q} is not prime or not in [3, 2^62)"),
            ParamError::DuplicatePrime(q) => write!(f, "duplicate RNS prime {q}"),
            ParamError::NotNttFriendly { q, n } => write!(f, "q = {q}: 2N = {} must divide q − 1", 2 * n),
            ParamError::NotPrimitiveRoot { q, psi } => {
                write!(f, "ψ = {psi} is not a primitive 2N-th root mod {q} (ψ^N ≢ −1)")
            }
            ParamError::BadPlaintextModulus(t) => {
                write!(f, "plaintext modulus t = {t} must be in (1, 2^62) and coprime to every q_i")
            }
            ParamError::DeltaTooSmall { t } => write!(f, "t = {t} too large: Δ = ⌊q/t⌋ must be ≥ 2"),
            ParamError::PlaintextModulusTooLarge { t } => write!(
                f,
                "t = {t} too large for Q: fresh ciphertexts need 2·(t·B + (t − 1)²) < Q (B = fresh noise bound)"
            ),
            ParamError::EtaOutOfRange { eta, min_q } => {
                write!(f, "CBD η = {eta} out of [1, 32] or too large for smallest prime {min_q}")
            }
            ParamError::SparseWeight(h) => write!(
                f,
                "sparse ternary weight h = {h} must be in min({}, N)..=N",
                crate::secret::MIN_SPARSE_WEIGHT
            ),
            ParamError::BadSpecialPrime(p) => write!(
                f,
                "special prime P = {p} must be a prime in [3, 2^62) with 2N | P − 1 that is not a data prime"
            ),
            ParamError::Gaussian(e) => write!(f, "Gaussian error distribution: {e}"),
            ParamError::ErrorBoundTooLarge { max_abs, min_q } => {
                write!(f, "error tail bound {max_abs} too large for smallest modulus {min_q} (need 2·B < q)")
            }
        }
    }
}

impl core::error::Error for ParamError {}

impl From<lattice_math::sampler::CdtError> for ParamError {
    fn from(e: lattice_math::sampler::CdtError) -> Self {
        ParamError::Gaussian(e)
    }
}

fn gcd(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

/// fresh 암호문의 잡음 `v = e·u + e1 + e2·s` 의 계수 크기 상한 `B` (정수).
///
/// `e, e1, e2 ← CBD(η)` (`|·| ≤ η`, 분산 η/2), `u` uniform ternary (분산 2/3), `s` ternary (`|·| ≤ 1`):
/// - 최악: `|v| ≤ η·N + η + η·N = η·(2N + 1)`.
/// - 확률적: 계수마다 독립 항 2N + 1 개의 합, `σ² ≤ 2N·(η/2)·(2/3) + η/2 = η·(4N + 3)/6`
///   (uniform ternary secret; a weight-`h` secret has `h` in place of `2N/3` in the `e2·s` term, which is
///   smaller only for `h ≤ 2N/3` — [`ErrorDist::fresh_noise_bound_for`]). `8·(⌊σ⌋ + 1) > 8σ` 를 넘을 확률은 계수당 < 2^−49.
///
/// `B = min(η·(2N + 1), 8·(⌊√(η·(4N + 3)/6)⌋ + 1))`.
///
/// # 복호 조건 ([`ParamError::PlaintextModulusTooLarge`])
///
/// `Q = Δ·t + r` (`r = Q mod t < t`) 이므로 fresh phase `Δ·m + v` 에 대해
/// `t·(Δ·m + v) = Q·m + (t·v − r·m)` — 복호 `round(t·phase / Q)` 가 `m` 이려면 `|t·v − r·m| < Q/2`.
/// `r, m ≤ t − 1` 이므로 **`2·(t·B + (t − 1)²) < Q`** 이면 충분하다. `r·m` 항은 잡음과 달리 결정적 (평문이
/// 고른다) 이라, `t² > Q/2` 이면 잡음이 0 이어도 틀린다 — `Δ ≥ 2` 검사만으로는 못 막던 경우 (fuzz: t ≈ 2^61.5,
/// Q ≈ 2^89). 이 조건은 fresh 암호문 기준의 **하한**이다: 곱셈 depth 는 `invariant_noise_budget` 로 따로 잴 것.
///
/// # 다른 오차 분포
///
/// 이 함수는 CBD(η) 판이다. 일반형은 [`ErrorDist::fresh_noise_bound`]: 오차의 절댓값 상한 `A`
/// ([`ErrorDist::max_abs`]) 와 분산 상한 `var` ([`ErrorDist::variance_bound`]) 로
/// `B = min(A·(2N + 1), 8·(⌊√(var·(4N + 3)/3)⌋ + 1))` — CBD 는 `A = η`, `var = η/2` 라 위 식과 같고,
/// Gaussian 은 `A` = tail bound, `var = σ²`. 파라미터 검증은 params 의 분포로 일반형을 쓴다.
pub fn fresh_noise_bound(n: usize, eta: usize) -> u64 {
    ErrorDist::cbd(eta).fresh_noise_bound(n)
}

/// secret 분포 자체의 검증 (`SparseTernary(h)` 의 h 범위) — [`validate`] 의 한 단계. The fresh-decryption condition also depends on
/// the secret distribution for `h > 2N/3` ([`ErrorDist::fresh_noise_bound_for`]) — [`validate`] checks it.
pub(crate) fn validate_secret_dist(n: usize, secret: SecretDist) -> Result<(), ParamError> {
    if let SecretDist::SparseTernary(h) = secret {
        // 너무 가벼운 secret 은 조합 탐색으로 바로 깨진다 (BFV-6) — 하한의 근거는 `MIN_SPARSE_WEIGHT` doc.
        if h < crate::secret::MIN_SPARSE_WEIGHT.min(n) || h > n {
            return Err(ParamError::SparseWeight(h));
        }
    }
    Ok(())
}

/// 산술 계층 (NTT · `Modulus` · RNS basis · HPS 보조 basis) 이 성립하는 조건 — BFV 의 복호 조건 (Δ, fresh noise)
/// 과 분포는 보지 않는다. [`validate`] 의 앞부분이자 [`HpsContext::try_new`] 의 검증 전체.
/// 성공하면 `∏ primes` 를 돌려준다 (u128 을 넘으면 `None`).
///
/// `psis_len` = 호출자가 넘긴 ψ 의 개수 (없으면 `None`) — 소수 개수와 다르면 [`ParamError::LengthMismatch`]
/// (오류 보고 순서를 [`validate`] 가 하나로 있던 때와 같게 유지하려고 여기서 본다).
pub(crate) fn validate_arithmetic(
    n: usize,
    primes: &[u64],
    psis_len: Option<usize>,
    t: u64,
) -> Result<Option<u128>, ParamError> {
    if n < 2 || !n.is_power_of_two() {
        return Err(ParamError::DegreeNotPowerOfTwo(n));
    }
    // 어떤 산술보다 먼저: 아래 `2 * n as u64` 는 n = 2^63 에서 0 으로 wrap → `% 0` panic 이었다 (BFV-2).
    if n > MAX_DEGREE {
        return Err(ParamError::DegreeTooLarge(n));
    }
    if primes.is_empty() || primes.len() > BaseConverter::MAX_FROM {
        return Err(ParamError::PrimeCount(primes.len()));
    }
    if psis_len.is_some_and(|len| len != primes.len()) {
        return Err(ParamError::LengthMismatch);
    }
    let mut product: Option<u128> = Some(1);
    for (i, &q) in primes.iter().enumerate() {
        if !(3..Modulus::MAX_Q).contains(&q) || !is_prime_u64(q) {
            return Err(ParamError::BadModulus(q));
        }
        if primes[..i].contains(&q) {
            return Err(ParamError::DuplicatePrime(q));
        }
        if (q - 1) % (2 * n as u64) != 0 {
            return Err(ParamError::NotNttFriendly { q, n });
        }
        product = product.and_then(|p| p.checked_mul(q as u128));
    }
    if !(2..Modulus::MAX_Q).contains(&t) || primes.iter().any(|&q| gcd(t, q) != 1) {
        return Err(ParamError::BadPlaintextModulus(t));
    }
    // HPS 보조 basis P (> 2·t·N·Q) 도 `BaseConverter` 의 source 가 된다 (P → Q). 큰 소수 62 개 이상이면
    // 보조 소수가 64 개를 넘어 `BaseConverter::new` 가 assert 로 멈췄다 (BFV-2). 아래 [`validate`] 의 Δ 검사보다
    // 앞이지만 둘이 함께 걸리는 입력은 없다 (보조 소수가 넘치려면 Q ≥ 2^3000 ≫ 2t).
    if HpsContext::aux_prime_count(n, primes, t) > BaseConverter::MAX_FROM {
        return Err(ParamError::PrimeCount(primes.len()));
    }
    Ok(product)
}

/// 공통 검증. `psis = None` 이면 각 소수의 최소 primitive root 를 찾아 돌려준다.
/// 성공하면 하위 계층의 어떤 assert 도 걸리지 않는다.
pub(crate) fn validate(
    n: usize,
    primes: &[u64],
    psis: Option<&[u64]>,
    t: u64,
    secret: SecretDist,
    error: &ErrorDist,
) -> Result<Vec<u64>, ParamError> {
    // Q 크기 제한 없음 (2026-11-10). u128 에 들어가면 Δ ≥ 2 를 정확히 검사, 아니면 Q ≥ 2^128 > 2t 이므로 자명.
    let product = validate_arithmetic(n, primes, psis.map(<[u64]>::len), t)?;
    if product.is_some_and(|p| p / (t as u128) < 2) {
        return Err(ParamError::DeltaTooSmall { t });
    }
    let min_q = *primes.iter().min().expect("non-empty");
    // 오차 분포: CBD 는 η ∈ [1, 32] 과 2η < min q_i, Gaussian 은 2·(tail bound) < min q_i.
    error.validate(min_q)?;
    validate_secret_dist(n, secret)?;
    // fresh 암호문 복호 조건 `2·(t·B + (t − 1)²) < Q` ([`fresh_noise_bound`]). 좌변 < 2^127 (t < 2^62, B < 2^24)
    // 이므로 Q 가 u128 을 넘으면 자명. η 검사 뒤에 둔다 (B 가 η 에 의존 — η 오류가 먼저 보고되도록).
    // B 는 params 의 오차 분포 기준 (Gaussian: tail bound ≤ 864, σ ≤ 64 → 여전히 B < 2^24).
    let b = error.fresh_noise_bound_for(n, secret) as u128;
    let need = 2 * (t as u128 * b + (t as u128 - 1) * (t as u128 - 1));
    if product.is_some_and(|q| need >= q) {
        return Err(ParamError::PlaintextModulusTooLarge { t });
    }
    match psis {
        Some(psis) => {
            for (&q, &psi) in primes.iter().zip(psis) {
                if Modulus::new(q).pow(psi, n as u64) != q - 1 {
                    return Err(ParamError::NotPrimitiveRoot { q, psi });
                }
            }
            Ok(psis.to_vec())
        }
        None => Ok(primes.iter().map(|&q| find_primitive_2n_root(n, q)).collect()),
    }
}

/// `2^61` 아래에서 가장 큰 `≡ 1 mod 2N` 소수 중 `q_primes` 에 없는 것 — special prime 을 따로 주지 않는
/// 생성자의 기본 선택. `n` 은 [`validate`] 를 통과한 값이어야 한다.
pub(crate) fn choose_special_prime(n: usize, q_primes: &[u64]) -> u64 {
    // 2^60..2^61 구간의 `≡ 1 mod 2N` 소수는 매우 많다 — data prime ≤ 64 개로는 못 없앤다.
    lattice_math::primes::ntt_primes_below(61, n)
        .take_while(|&p| p > 1u64 << 60)
        .find(|p| !q_primes.contains(p))
        .expect("no 61-bit special prime found")
}

/// special prime P 검증 (data prime 은 [`validate`] 를 이미 통과). P 는 소수, `[3, 2^62)`, `2N | P − 1`,
/// data prime 과 다름, `2·max|e| < P` (signed 오차의 mod P 표현 — CBD 는 `2η < P`, Gaussian 은 tail bound).
///
/// `q_i < P` 는 **요구하지 않는다** — ModDown `round(x / P)` 은 서로 소인 임의의 P 에서 정확하다. P 가 작으면
/// key-switch 잡음 `Σ d_i·e_i / P` (`d_i < q_i`) 가 그만큼 커질 뿐이다 (`dir/noise-notes.md` §3.5).
pub(crate) fn validate_special_prime(n: usize, primes: &[u64], p: u64, error: &ErrorDist) -> Result<(), ParamError> {
    if !(3..Modulus::MAX_Q).contains(&p)
        || !is_prime_u64(p)
        || (p - 1) % (2 * n as u64) != 0
        || primes.contains(&p)
    {
        return Err(ParamError::BadSpecialPrime(p));
    }
    error.validate(p)
}
