//! Multi-prime BFV parameters.

use alloc::sync::Arc;
use alloc::vec::Vec;
use lattice_math::mod_arith::Modulus;
use lattice_math::ntt::NttTables;
use lattice_math::rns::RnsBasis;

extern crate alloc;

/// Multi-prime BFV parameters.
#[derive(Clone, Debug)]
pub struct RnsBfvParams {
    /// Polynomial degree N (power of 2).
    pub n: usize,
    /// RNS basis for ciphertext modulus Q = ∏ q_i.
    pub basis: Arc<RnsBasis>,
    /// NTT tables per prime.
    pub ntt_tables: Arc<Vec<NttTables>>,
    /// Primitive 2N-th root ψ_i per prime (`ntt_tables[i]` 의 생성 인자). 하위 level params 재구성용.
    pub psis: Vec<u64>,
    /// Plaintext modulus t.
    pub t: u64,
    /// Δ = ⌊Q / t⌋ — encoded as RNS (Δ mod each q_i).
    pub delta_rns: Vec<u64>,
    /// Secret hamming weight.
    pub hamming_weight: usize,
    /// CBD η for error sampler.
    pub cbd_eta: usize,
}

impl RnsBfvParams {
    /// Build params from RNS primes + their primitive 2n-th roots.
    /// `(prime, psi)` pairs per RNS slot.
    pub fn new(n: usize, primes: Vec<u64>, psis: Vec<u64>, t: u64, hw: usize, eta: usize) -> Self {
        assert!(n.is_power_of_two(), "N must be power of 2");
        assert_eq!(primes.len(), psis.len());
        assert!(t > 1);
        for &q in &primes {
            assert_eq!((q - 1) % (2 * n as u64), 0, "q-1 must be divisible by 2N");
            assert_eq!(gcd_u64(t, q), 1, "gcd(t, q_i) must be 1");
        }
        let basis = Arc::new(RnsBasis::new(primes.clone()));
        let ntt_tables: Vec<NttTables> = primes
            .iter()
            .zip(&psis)
            .map(|(&q, &psi)| NttTables::build(n, q, psi))
            .collect();

        // Δ = floor(Q / t). For RNS: compute as integer, then RNS.
        let delta_int = basis.q_total / t as u128;
        let delta_rns: Vec<u64> = primes
            .iter()
            .map(|&q| (delta_int % q as u128) as u64)
            .collect();

        Self {
            n,
            basis,
            ntt_tables: Arc::new(ntt_tables),
            psis,
            t,
            delta_rns,
            hamming_weight: hw,
            cbd_eta: eta,
        }
    }

    /// Auto-search primitive 2n-th roots per prime.
    pub fn new_auto_psi(n: usize, primes: Vec<u64>, t: u64, hw: usize, eta: usize) -> Self {
        let psis: Vec<u64> = primes
            .iter()
            .map(|&q| find_primitive_2n_root(n, q))
            .collect();
        Self::new(n, primes, psis, t, hw, eta)
    }

    /// k = number of RNS primes.
    pub fn k(&self) -> usize {
        self.basis.primes.len()
    }
}

fn gcd_u64(a: u64, b: u64) -> u64 {
    let (mut a, mut b) = (a, b);
    while b != 0 {
        let tmp = b;
        b = a % b;
        a = tmp;
    }
    a
}

fn find_primitive_2n_root(n: usize, q: u64) -> u64 {
    let m = Modulus::new(q);
    for c in 2u64..q {
        if m.pow(c, n as u64) == q - 1 {
            return c;
        }
    }
    panic!("no primitive 2n root for q={}", q);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_two_prime_basis() {
        // n=4, primes both ≡ 1 mod 8. 17 and 41 both qualify (17-1=16=2^4, 41-1=40=8*5).
        let params = RnsBfvParams::new_auto_psi(4, vec![17, 41], 8, 2, 1);
        assert_eq!(params.n, 4);
        assert_eq!(params.k(), 2);
        assert_eq!(params.basis.q_total, 17 * 41);
        // Δ should equal floor(697 / 8) = 87. In RNS: 87 mod 17, 87 mod 41.
        assert_eq!(params.delta_rns, vec![87 % 17, 87 % 41]);
    }

    #[test]
    fn build_three_prime_basis_for_n4096() {
        // n=4 with 3 small primes for testing RNS structure.
        let primes = vec![17u64, 41, 73]; // all ≡ 1 mod 8
        let params = RnsBfvParams::new_auto_psi(4, primes, 8, 2, 1);
        assert_eq!(params.k(), 3);
    }
}
