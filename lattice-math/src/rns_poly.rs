//! Multi-prime polynomial in residue number system.
//!
//! `RnsPoly` 는 각 prime q_i 에 대한 polynomial residue 를 저장: `residues[i][j]` = poly coefficient j mod q_i.
//! NTT 변환은 prime 별 독립적으로.
//!
//! HomAdd / pointwise mul 등 trivially RNS (per-prime).
//! Reconstruction to lifted integer requires CRT (제공: u128 for Q < 2^128).

use alloc::vec;
use alloc::vec::Vec;
use zeroize::Zeroize;

use crate::ntt::{ntt_forward, ntt_inverse, NttTables};
use crate::rns::RnsBasis;

extern crate alloc;

/// 다항식 in `R_Q = Z_Q[X]/(X^N+1)` represented in RNS form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RnsPoly {
    /// `residues[i][j]` = poly coefficient j mod prime i.
    pub residues: Vec<Vec<u64>>,
}

impl RnsPoly {
    /// All-zero RnsPoly. `n` = polynomial degree, `k` = number of RNS primes.
    pub fn zero(n: usize, k: usize) -> Self {
        Self { residues: vec![vec![0u64; n]; k] }
    }

    /// Polynomial degree N.
    pub fn n(&self) -> usize {
        self.residues[0].len()
    }

    /// Number of RNS primes k.
    pub fn k(&self) -> usize {
        self.residues.len()
    }

    /// Convert a single coefficient-domain polynomial (mod single prime) into RnsPoly
    /// over given basis. Caller must ensure each `p[j] < basis.primes[i]` per i.
    pub fn from_single_prime(coeffs_per_prime: Vec<Vec<u64>>) -> Self {
        Self { residues: coeffs_per_prime }
    }

    /// Lift each coefficient from RNS to u128 via exact CRT. **Q < 2^127 전용** (`basis.q_total` 이 `Some`).
    /// Output length = N, each value ∈ [0, Q).
    pub fn to_lifted_u128(&self, basis: &RnsBasis) -> Vec<u128> {
        let n = self.n();
        assert_eq!(self.k(), basis.primes.len());
        (0..n)
            .map(|j| {
                let residues: Vec<u64> = (0..self.k()).map(|i| self.residues[i][j]).collect();
                basis.from_rns_u128(&residues)
            })
            .collect()
    }

    /// Construct RnsPoly from lifted u128 coefficients (each ∈ [0, Q)).
    pub fn from_lifted_u128(lifted: &[u128], basis: &RnsBasis) -> Self {
        let n = lifted.len();
        let k = basis.primes.len();
        let mut residues = vec![vec![0u64; n]; k];
        for (j, &x) in lifted.iter().enumerate() {
            for (i, &p) in basis.primes.iter().enumerate() {
                residues[i][j] = (x % p as u128) as u64;
            }
        }
        Self { residues }
    }

    /// `self += other` (per-prime pointwise).
    pub fn add_assign(&mut self, other: &Self, basis: &RnsBasis) {
        assert_eq!(self.k(), basis.primes.len());
        assert_eq!(self.k(), other.k());
        assert_eq!(self.n(), other.n());
        for i in 0..self.k() {
            let m = &basis.moduli[i];
            for j in 0..self.n() {
                self.residues[i][j] = m.add(self.residues[i][j], other.residues[i][j]);
            }
        }
    }

    /// `self -= other`.
    pub fn sub_assign(&mut self, other: &Self, basis: &RnsBasis) {
        for i in 0..self.k() {
            let m = &basis.moduli[i];
            for j in 0..self.n() {
                self.residues[i][j] = m.sub(self.residues[i][j], other.residues[i][j]);
            }
        }
    }

    /// Pointwise mul (assumes both already in NTT domain per prime).
    pub fn pointwise_mul_assign(&mut self, other: &Self, basis: &RnsBasis) {
        for i in 0..self.k() {
            let m = &basis.moduli[i];
            for j in 0..self.n() {
                self.residues[i][j] = m.mul(self.residues[i][j], other.residues[i][j]);
            }
        }
    }

    /// Negate self per-prime.
    pub fn neg_assign(&mut self, basis: &RnsBasis) {
        for i in 0..self.k() {
            let m = &basis.moduli[i];
            for j in 0..self.n() {
                self.residues[i][j] = m.neg(self.residues[i][j]);
            }
        }
    }

    /// Forward NTT per prime.
    pub fn ntt_forward_assign(&mut self, tables: &[NttTables]) {
        assert_eq!(self.k(), tables.len());
        for (r, tab) in self.residues.iter_mut().zip(tables) {
            ntt_forward(r, tab);
        }
    }

    /// Inverse NTT per prime.
    pub fn ntt_inverse_assign(&mut self, tables: &[NttTables]) {
        assert_eq!(self.k(), tables.len());
        for (r, tab) in self.residues.iter_mut().zip(tables) {
            ntt_inverse(r, tab);
        }
    }
}

impl Zeroize for RnsPoly {
    fn zeroize(&mut self) {
        for r in &mut self.residues {
            r.zeroize();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn small_basis() -> RnsBasis {
        RnsBasis::new(vec![113, 127, 131])
    }

    #[test]
    fn round_trip_via_lifted() {
        let basis = small_basis();
        let lifted: Vec<u128> = vec![0, 1, 100, 1000, 12345, basis.q_total.unwrap() - 1];
        let n = lifted.len();
        let poly = RnsPoly::from_lifted_u128(&lifted, &basis);
        assert_eq!(poly.n(), n);
        assert_eq!(poly.k(), 3);
        let back = poly.to_lifted_u128(&basis);
        assert_eq!(back, lifted);
    }

    #[test]
    fn add_per_prime() {
        let basis = small_basis();
        let a = RnsPoly::from_lifted_u128(&[100u128, 200, 300, 400], &basis);
        let b = RnsPoly::from_lifted_u128(&[1u128, 2, 3, 4], &basis);
        let mut c = a.clone();
        c.add_assign(&b, &basis);
        let lifted = c.to_lifted_u128(&basis);
        assert_eq!(lifted, vec![101u128, 202, 303, 404]);
    }

    #[test]
    fn sub_with_underflow() {
        let basis = small_basis();
        let a = RnsPoly::from_lifted_u128(&[5u128, 10], &basis);
        let b = RnsPoly::from_lifted_u128(&[10u128, 5], &basis);
        let mut c = a.clone();
        c.sub_assign(&b, &basis);
        let lifted = c.to_lifted_u128(&basis);
        // 5-10 mod Q = Q-5
        assert_eq!(lifted[0], basis.q_total.unwrap() - 5);
        assert_eq!(lifted[1], 5);
    }
}
