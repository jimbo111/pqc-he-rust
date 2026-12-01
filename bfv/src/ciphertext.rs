//! Ciphertext — NTT-domain components. Length 2 after encrypt, 3 after HomMul before relin.

use alloc::vec::Vec;
use zeroize::Zeroize;

use crate::error::{Error, MAX_CIPHERTEXT_COMPONENTS};
use crate::params::BfvParams;
use crate::rns_bfv::ciphertext::{validate_rows, CtRows};

extern crate alloc;

/// Ciphertext = (c_0, c_1, ...) — NTT 도메인 components.
///
/// 필드는 공개 (암호문은 공개 데이터이고 직렬화는 호출자 몫) — 그래서 **외부에서 온 암호문은 모양·범위가
/// 보장되지 않는다**. 모든 연산이 진입부에서 [`Self::validate`] 를 부른다 (`try_*` 는 `Err`, deprecated 인 기존 이름은 panic).
#[derive(Clone, Debug)]
pub struct Ciphertext {
    /// Length 2 (post-encrypt) 또는 3 (post-HomMul, pre-relin).
    pub components_ntt: Vec<Vec<u64>>,
}

/// single-prime 암호문 = 성분마다 행이 하나인 RNS 암호문 (k = 1) — 복사 없이 그렇게 읽는다 (REF-13).
impl CtRows for Ciphertext {
    fn dim(&self) -> usize {
        self.components_ntt.len()
    }
    fn rows(&self, i: usize) -> &[Vec<u64>] {
        core::slice::from_ref(&self.components_ntt[i])
    }
}

impl Ciphertext {
    /// k = 1 RNS 연산 본체의 출력 (성분 × 한 행) 을 옮겨 담는다 — 다항식 복사 없음.
    pub(crate) fn from_rows(components: impl IntoIterator<Item = Vec<Vec<u64>>>) -> Self {
        Self { components_ntt: components.into_iter().map(crate::kernel::only_row).collect() }
    }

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
        validate_rows(self, params.rns(), 2, MAX_CIPHERTEXT_COMPONENTS)
    }

    /// [`Self::validate`] + 성분 수가 정확히 `dim` (`2..=MAX_CIPHERTEXT_COMPONENTS` 안의 값).
    pub(crate) fn validate_dim(&self, params: &BfvParams, dim: usize) -> Result<(), Error> {
        validate_rows(self, params.rns(), dim, dim)
    }
}

impl Zeroize for Ciphertext {
    fn zeroize(&mut self) {
        for c in &mut self.components_ntt {
            c.zeroize();
        }
    }
}
