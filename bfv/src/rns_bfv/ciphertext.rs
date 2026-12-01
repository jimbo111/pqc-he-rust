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
/// 보장되지 않는다 — 모든 연산이 진입부에서 [`Self::validate`] 를 부른다 (`try_*` 는 `Err`, 기존 이름은 panic).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RnsCiphertext {
    /// `components[i]` is the i-th polynomial, stored in RNS NTT-domain.
    pub components: Vec<RnsPoly>,
}

impl RnsCiphertext {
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
        check_dim(self.dim(), 2, MAX_CIPHERTEXT_COMPONENTS)?;
        self.components
            .iter()
            .try_for_each(|c| check_rows("ciphertext component", &c.residues, params.basis.primes(), params.n))
    }

    /// [`Self::validate`] + 성분 수가 정확히 `dim`.
    pub(crate) fn validate_dim(&self, params: &RnsBfvParams, dim: usize) -> Result<(), Error> {
        check_dim(self.dim(), dim, dim)?;
        self.validate(params)
    }
}

impl Zeroize for RnsCiphertext {
    fn zeroize(&mut self) {
        for c in &mut self.components {
            c.zeroize();
        }
    }
}
