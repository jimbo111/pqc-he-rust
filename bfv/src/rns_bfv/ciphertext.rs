//! RNS ciphertext — vec of RnsPoly components.

use alloc::vec::Vec;
use lattice_math::rns_poly::RnsPoly;
use zeroize::Zeroize;

use super::params::RnsBfvParams;
use crate::error::{check_dim, check_rows, Error, MAX_CIPHERTEXT_COMPONENTS};

extern crate alloc;

/// RNS ciphertext — typically 2 components (post-encrypt) or 3 (post-HomMul, pre-relin).
///
/// `components` 는 공개 필드다 (암호문은 공개 데이터, 직렬화는 호출자 몫). 그래서 외부에서 온 암호문은 모양·범위가
/// 보장되지 않는다 — 모든 연산이 진입부에서 [`Self::validate`] 를 부른다 (`try_*` 는 `Err`, deprecated 인 기존 이름은 panic).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RnsCiphertext {
    /// `components[i]` is the i-th polynomial, stored in RNS NTT-domain.
    pub components: Vec<RnsPoly>,
}

/// 암호문을 **성분 × prime 행** 으로 읽는 view (REF-13).
///
/// RNS 연산의 본체 (`validate_rows`, `ops::add_rows` / `mul_rows`, `decrypt::phase_rows`, …) 는 이 view 위에서
/// 돈다. [`RnsCiphertext`] 는 성분의 residue 행을 그대로 내주고, single-prime [`crate::Ciphertext`] 는 성분 하나를
/// `slice::from_ref` 로 **한 행짜리 slice** 로 내준다 — 그래서 single-prime 경로가 다항식을 복사하지 않고 k = 1 인
/// RNS 구현을 그대로 쓴다 (산술 구현은 하나).
pub(crate) trait CtRows {
    /// 성분 수.
    fn dim(&self) -> usize;
    /// 성분 `i` 의 prime 별 행 (NTT 도메인). `i < dim()`.
    fn rows(&self, i: usize) -> &[Vec<u64>];
}

impl CtRows for RnsCiphertext {
    fn dim(&self) -> usize {
        self.components.len()
    }
    fn rows(&self, i: usize) -> &[Vec<u64>] {
        &self.components[i].residues
    }
}

/// 모양·범위 검증의 본체 (BFV-3): 성분 `min_dim..=max_dim` 개 ([`Error::ComponentCount`]), 모든 성분이
/// `params.k()` 행 ([`Error::Level`]), 각 행 길이 N ([`Error::Dimension`]), 모든 residue `< q_i`
/// ([`Error::ResidueOutOfRange`]).
pub(crate) fn validate_rows(ct: &impl CtRows, params: &RnsBfvParams, min_dim: usize, max_dim: usize) -> Result<(), Error> {
    check_dim(ct.dim(), min_dim, max_dim)?;
    (0..ct.dim()).try_for_each(|i| check_rows("ciphertext component", ct.rows(i), params.basis.primes(), params.n))
}

impl RnsCiphertext {
    /// 성분 행들로부터 (연산 본체의 출력).
    pub(crate) fn from_rows(components: impl IntoIterator<Item = Vec<Vec<u64>>>) -> Self {
        Self { components: components.into_iter().map(RnsPoly::from_residues).collect() }
    }

    /// Component 개수 (2 = fresh, 3 = post-HomMul pre-relin).
    pub fn dim(&self) -> usize {
        self.components.len()
    }
    /// Polynomial degree N (첫 성분 첫 행의 길이; 비어 있으면 0 — 이전엔 index panic).
    pub fn n(&self) -> usize {
        self.components.first().and_then(|c| c.residues.first()).map_or(0, Vec::len)
    }
    /// RNS prime 개수 k (첫 성분의 행 수; 성분이 없으면 0).
    pub fn k(&self) -> usize {
        self.components.first().map_or(0, |c| c.residues.len())
    }

    /// 모양·범위 검증 (BFV-3): 성분 2..=[`MAX_CIPHERTEXT_COMPONENTS`] 개, **모든** 성분이 `params.k()` 행
    /// ([`Error::Level`]), 각 행 길이 N ([`Error::Dimension`]), 모든 residue `< q_i`
    /// ([`Error::ResidueOutOfRange`]). `params` 는 이 암호문의 level 의 것.
    pub fn validate(&self, params: &RnsBfvParams) -> Result<(), Error> {
        validate_rows(self, params, 2, MAX_CIPHERTEXT_COMPONENTS)
    }

    /// [`Self::validate`] + 성분 수가 정확히 `dim` (`2..=MAX_CIPHERTEXT_COMPONENTS` 안의 값).
    pub(crate) fn validate_dim(&self, params: &RnsBfvParams, dim: usize) -> Result<(), Error> {
        validate_rows(self, params, dim, dim)
    }
}

impl Zeroize for RnsCiphertext {
    fn zeroize(&mut self) {
        for c in &mut self.components {
            c.zeroize();
        }
    }
}
