//! 파라미터 검증 오류 (결정 A3).
//!
//! HPS (B1) 이후 lifted 경로의 크기 bound 가 사라졌으므로, 남은 검증은 전부 "파라미터가 수학적으로
//! 성립하는가" 이다. [`crate::params::BfvParams::try_new`] / [`crate::rns_bfv::RnsBfvParams::try_new`] 는
//! 하위 계층 (`NttTables`, `Modulus`, `RnsBasis`, `BaseConverter`) 이 assert 로 막을 조건까지 **미리** 검사해
//! `Err` 로 돌려준다. `new` 는 같은 검사를 하고 메시지와 함께 panic 하는 얇은 wrapper (기존 호출부 호환).
//!
//! 연산 함수 (`hom_mul` 의 성분 수 불일치 등) 의 assert 는 프로그래머 오류라 panic 으로 남긴다.

use alloc::vec::Vec;
use core::fmt;

use lattice_math::mod_arith::Modulus;
use lattice_math::primes::{find_primitive_2n_root, is_prime_u64};
use lattice_math::rns::BaseConverter;

use crate::secret::SecretDist;

extern crate alloc;

/// BFV 파라미터 오류.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParamError {
    /// N 이 2 의 거듭제곱 (≥ 2) 이 아님.
    DegreeNotPowerOfTwo(usize),
    /// 소수 목록이 비었거나 `BaseConverter::MAX_FROM` 개 초과.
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
    /// Q = ∏ q_i ≥ 2^127 (`RnsBasis` 의 CRT / noise budget 진단 한계).
    ProductTooLarge,
    /// t ≤ 1, t ≥ 2^62, 또는 gcd(t, q_i) ≠ 1.
    BadPlaintextModulus(u64),
    /// Δ = ⌊Q/t⌋ < 2.
    DeltaTooSmall {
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
    /// `SparseTernary(h)` 의 h 가 0 이거나 N 초과.
    SparseWeight(usize),
}

impl fmt::Display for ParamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParamError::DegreeNotPowerOfTwo(n) => write!(f, "N = {n} must be a power of 2 (≥ 2)"),
            ParamError::PrimeCount(k) => {
                write!(f, "need 1..={} primes, got {k}", BaseConverter::MAX_FROM)
            }
            ParamError::LengthMismatch => f.write_str("primes and psis must have the same length"),
            ParamError::BadModulus(q) => write!(f, "modulus {q} is not prime or not in [3, 2^62)"),
            ParamError::DuplicatePrime(q) => write!(f, "duplicate RNS prime {q}"),
            ParamError::NotNttFriendly { q, n } => write!(f, "q = {q}: 2N = {} must divide q − 1", 2 * n),
            ParamError::NotPrimitiveRoot { q, psi } => {
                write!(f, "ψ = {psi} is not a primitive 2N-th root mod {q} (ψ^N ≢ −1)")
            }
            ParamError::ProductTooLarge => f.write_str("∏ primes must be < 2^127"),
            ParamError::BadPlaintextModulus(t) => {
                write!(f, "plaintext modulus t = {t} must be in (1, 2^62) and coprime to every q_i")
            }
            ParamError::DeltaTooSmall { t } => write!(f, "t = {t} too large: Δ = ⌊q/t⌋ must be ≥ 2"),
            ParamError::EtaOutOfRange { eta, min_q } => {
                write!(f, "CBD η = {eta} out of [1, 32] or too large for smallest prime {min_q}")
            }
            ParamError::SparseWeight(h) => write!(f, "sparse ternary weight h = {h} must be in 1..=N"),
        }
    }
}

impl core::error::Error for ParamError {}

fn gcd(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

/// 공통 검증. `psis = None` 이면 각 소수의 최소 primitive root 를 찾아 돌려준다.
/// 성공하면 하위 계층의 어떤 assert 도 걸리지 않는다.
pub(crate) fn validate(
    n: usize,
    primes: &[u64],
    psis: Option<&[u64]>,
    t: u64,
    secret: SecretDist,
    eta: usize,
) -> Result<Vec<u64>, ParamError> {
    if n < 2 || !n.is_power_of_two() {
        return Err(ParamError::DegreeNotPowerOfTwo(n));
    }
    if primes.is_empty() || primes.len() > BaseConverter::MAX_FROM {
        return Err(ParamError::PrimeCount(primes.len()));
    }
    if psis.is_some_and(|p| p.len() != primes.len()) {
        return Err(ParamError::LengthMismatch);
    }
    let mut product: u128 = 1;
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
        product = product.checked_mul(q as u128).filter(|&p| p < 1u128 << 127).ok_or(ParamError::ProductTooLarge)?;
    }
    if !(2..Modulus::MAX_Q).contains(&t) || primes.iter().any(|&q| gcd(t, q) != 1) {
        return Err(ParamError::BadPlaintextModulus(t));
    }
    if product / (t as u128) < 2 {
        return Err(ParamError::DeltaTooSmall { t });
    }
    let min_q = *primes.iter().min().expect("non-empty");
    if !(1..=32).contains(&eta) || 2 * (eta as u64) >= min_q {
        return Err(ParamError::EtaOutOfRange { eta, min_q });
    }
    if let SecretDist::SparseTernary(h) = secret {
        if h == 0 || h > n {
            return Err(ParamError::SparseWeight(h));
        }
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
