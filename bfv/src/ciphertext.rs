//! Ciphertext — NTT-domain components. Length 2 after encrypt, 3 after HomMul before relin.

use alloc::vec::Vec;
use zeroize::Zeroize;

extern crate alloc;

/// Ciphertext = (c_0, c_1, ...) — NTT 도메인 components.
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

    /// Polynomial degree N.
    pub fn n(&self) -> usize {
        self.components_ntt[0].len()
    }
}

impl Zeroize for Ciphertext {
    fn zeroize(&mut self) {
        for c in &mut self.components_ntt {
            c.zeroize();
        }
    }
}
