//! RNS ciphertext — vec of RnsPoly components.

use alloc::vec::Vec;
use lattice_math::rns_poly::RnsPoly;
use zeroize::Zeroize;

extern crate alloc;

/// RNS ciphertext — typically 2 components (post-encrypt) or 3 (post-HomMul, pre-relin).
#[derive(Clone, Debug)]
pub struct RnsCiphertext {
    /// `components[i]` is the i-th polynomial, stored in RNS NTT-domain.
    pub components: Vec<RnsPoly>,
}

impl RnsCiphertext {
    pub fn dim(&self) -> usize {
        self.components.len()
    }
    pub fn n(&self) -> usize {
        self.components[0].n()
    }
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
