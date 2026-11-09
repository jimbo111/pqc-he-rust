//! RNS ciphertext — vec of RnsPoly components.

use alloc::vec::Vec;
use lattice_math::rns_poly::RnsPoly;
use zeroize::Zeroize;

extern crate alloc;

/// RNS ciphertext — typically 2 components (post-encrypt) or 3 (post-HomMul, pre-relin).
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
    /// Polynomial degree N.
    pub fn n(&self) -> usize {
        self.components[0].n()
    }
    /// RNS prime 개수 k.
    pub fn k(&self) -> usize {
        self.components[0].k()
    }
}

impl Zeroize for RnsCiphertext {
    fn zeroize(&mut self) {
        for c in &mut self.components {
            c.zeroize();
        }
    }
}
