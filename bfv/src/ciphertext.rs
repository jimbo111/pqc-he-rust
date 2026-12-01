//! Ciphertext — NTT-domain components. Length 2 after encrypt, 3 after HomMul before relin.

use alloc::vec::Vec;
use zeroize::Zeroize;

use crate::error::{check_dim, check_rows, Error, MAX_CIPHERTEXT_COMPONENTS};
use crate::params::BfvParams;

extern crate alloc;

/// Ciphertext = (c_0, c_1, ...) — NTT 도메인 components.
///
/// 필드는 공개 (암호문은 공개 데이터이고 직렬화는 호출자 몫) — 그래서 **외부에서 온 암호문은 모양·범위가
/// 보장되지 않는다**. 모든 연산이 진입부에서 [`Self::validate`] 를 부른다 (`try_*` 는 `Err`, 기존 이름은 panic).
#[derive(Clone, Debug)]
pub struct Ciphertext {
    /// Length 2 (post-encrypt) 또는 3 (post-HomMul, pre-relin).
    pub components_ntt: Vec<Vec<u64>>,
}

impl Ciphertext {
    /// 차원 (= length of components, k+1 for k-degree).
    pub fn dim(&self) -> usize {
        self.components_ntt.len()
    }

    /// Polynomial degree N (첫 성분의 길이; 성분이 없으면 0 — 이전엔 index panic).
    pub fn n(&self) -> usize {
        self.components_ntt.first().map_or(0, Vec::len)
    }

    /// 모양·범위 검증 (BFV-3): 성분 2..=[`MAX_CIPHERTEXT_COMPONENTS`] 개, 각 성분 길이 N, 모든 residue `< q`.
    pub fn validate(&self, params: &BfvParams) -> Result<(), Error> {
        check_dim(self.dim(), 2, MAX_CIPHERTEXT_COMPONENTS)?;
        self.components_ntt.iter().try_for_each(|c| {
            check_rows("ciphertext component", core::slice::from_ref(c), &[params.q()], params.n())
        })
    }

    /// [`Self::validate`] + 성분 수가 정확히 `dim`.
    pub(crate) fn validate_dim(&self, params: &BfvParams, dim: usize) -> Result<(), Error> {
        check_dim(self.dim(), dim, dim)?;
        self.validate(params)
    }
}

impl Zeroize for Ciphertext {
    fn zeroize(&mut self) {
        for c in &mut self.components_ntt {
            c.zeroize();
        }
    }
}
