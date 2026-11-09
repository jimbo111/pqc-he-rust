//! Residue Number System (RNS) over a set of coprime primes.
//!
//! Represents `x ∈ [0, Q)` (Q = ∏q_i) as `(x mod q_1, x mod q_2, ..., x mod q_k)`.
//!
//! - [`RnsBasis`] holds primes + precomputed `M_i = Q/q_i` factors.
//! - [`RnsBasis::to_rns`] / [`RnsBasis::from_rns_u128`] — exact for small Q ≤ 2^128.
//! - [`RnsBasis::fast_bconv`] — approximate basis extension (used in BFV HomMul).

use alloc::vec;
use alloc::vec::Vec;

use crate::mod_arith::Modulus;

extern crate alloc;

/// RNS basis over k primes.
#[derive(Clone, Debug)]
pub struct RnsBasis {
    /// Prime moduli (각 ≥ 2). 모두 pairwise coprime 가정.
    pub primes: Vec<u64>,
    /// `Modulus` wrapper per prime.
    pub moduli: Vec<Modulus>,
    /// `Q = ∏ primes` (u128 fit).
    pub q_total: u128,
    /// `M_i = Q / q_i` for each i (u128).
    pub m_i: Vec<u128>,
    /// `M_i^{-1} mod q_i` (각 prime 내).
    pub m_i_inv: Vec<u64>,
}

impl RnsBasis {
    /// Build basis. `∏ primes < 2^127` 필수 (CRT 재구성 시 `acc + term < 2Q` headroom).
    pub fn new(primes: Vec<u64>) -> Self {
        assert!(!primes.is_empty(), "RNS basis needs ≥ 1 prime");
        for (i, &p) in primes.iter().enumerate() {
            assert!(crate::primes::is_prime_u64(p), "RNS modulus {p} is not prime");
            assert!(!primes[..i].contains(&p), "duplicate RNS prime {p}");
        }
        let q_total: u128 = primes
            .iter()
            .try_fold(1u128, |acc, &p| acc.checked_mul(p as u128))
            .expect("RNS basis: ∏ primes overflows u128");
        assert!(q_total < (1u128 << 127), "RNS basis: ∏ primes must be < 2^127");
        let moduli: Vec<Modulus> = primes.iter().map(|&p| Modulus::new(p)).collect();
        let m_i: Vec<u128> = primes.iter().map(|&p| q_total / p as u128).collect();
        let m_i_inv: Vec<u64> = primes
            .iter()
            .enumerate()
            .map(|(i, &p)| {
                let m_i_mod_p = (m_i[i] % p as u128) as u64;
                moduli[i].inv(m_i_mod_p)
            })
            .collect();
        Self { primes, moduli, q_total, m_i, m_i_inv }
    }

    /// 정수 `x < Q` → RNS 표현.
    pub fn to_rns(&self, x: u128) -> Vec<u64> {
        self.primes.iter().map(|&p| (x % p as u128) as u64).collect()
    }

    /// RNS 표현 → 정수 (CRT, exact). `Q < 2^127` (`new` 가 보장).
    pub fn from_rns_u128(&self, residues: &[u64]) -> u128 {
        assert_eq!(residues.len(), self.primes.len());
        let mut acc: u128 = 0;
        for (i, &res) in residues.iter().enumerate() {
            // term_i = (r_i · M_i^{-1} mod q_i) · M_i — coeff < q_i, M_i = Q/q_i → term < Q (overflow 없음).
            let r = res % self.primes[i];
            let coeff = self.moduli[i].mul(r, self.m_i_inv[i]) as u128;
            let term = (coeff * self.m_i[i]) % self.q_total;
            // acc, term < Q < 2^127 → acc + term < 2^128. 매 step reduce 로 wrap 원천 차단.
            acc = (acc + term) % self.q_total;
        }
        acc
    }

    /// FastBconv: `(residues mod q_i)` in self basis → approximate `(residues mod p_j)` in target basis.
    ///
    /// HPS variant 의 핵심 primitive — 단, 현재 `bfv` HomMul 은 lifted-CRT 경로를 써서 아직 미사용.
    /// 출력 = `x + δ·Q_src` (mod p_j), `δ ∈ [0, k)`. (real CRT reconstruction 후 mod p_j 가 exact, FastBconv 는 그 근사.)
    pub fn fast_bconv(&self, target: &RnsBasis, residues: &[u64]) -> Vec<u64> {
        assert_eq!(residues.len(), self.primes.len());
        let k = self.primes.len();
        let mut out = vec![0u64; target.primes.len()];

        // For each source residue, transform to "centered" Garner form.
        let xi: Vec<u64> = (0..k)
            .map(|i| self.moduli[i].mul(residues[i] % self.primes[i], self.m_i_inv[i]))
            .collect();

        // For each target prime, sum xi_i * (M_i mod target_p_j).
        for (j, &target_p) in target.primes.iter().enumerate() {
            let tm = &target.moduli[j];
            let mut acc: u64 = 0;
            for (&xi_i, &m_i) in xi.iter().zip(&self.m_i) {
                let mi_mod_pj = (m_i % target_p as u128) as u64;
                let term = tm.mul(xi_i, mi_mod_pj);
                acc = tm.add(acc, term);
            }
            out[j] = acc;
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn small_basis() -> RnsBasis {
        // 3 small NTT-friendly primes (just for arithmetic; pairwise coprime).
        RnsBasis::new(vec![113, 127, 131])
    }

    #[test]
    #[should_panic(expected = "is not prime")]
    fn rejects_composite_modulus() {
        let _ = RnsBasis::new(vec![15, 7]);
    }

    #[test]
    #[should_panic(expected = "duplicate RNS prime")]
    fn rejects_duplicate_prime() {
        let _ = RnsBasis::new(vec![7, 7]);
    }

    #[test]
    fn round_trip_zero() {
        let b = small_basis();
        let r = b.to_rns(0);
        assert_eq!(r, vec![0, 0, 0]);
        assert_eq!(b.from_rns_u128(&r), 0);
    }

    #[test]
    fn round_trip_small_values() {
        let b = small_basis();
        for x in [0u128, 1, 100, 1000, 12345, 100000, b.q_total - 1] {
            let r = b.to_rns(x);
            assert_eq!(b.from_rns_u128(&r), x, "round-trip failed for {}", x);
        }
    }

    #[test]
    fn round_trip_random() {
        let b = small_basis();
        let mut seed = 0xCAFE_BABEu64;
        for _ in 0..1000 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let x = (seed as u128) % b.q_total;
            let r = b.to_rns(x);
            assert_eq!(b.from_rns_u128(&r), x);
        }
    }

    #[test]
    fn fast_bconv_round_trip_no_error_with_same_basis() {
        let b = small_basis();
        // Self-bconv 는 identity (각 q_i mod q_i = 0 except for the i-th term).
        // 단, FastBconv 의 출력은 ±k 의 작은 가산 오차 있을 수 있음. mod q_j 의 결과를 다시 CRT 로 복구
        // 해서 본래 x 와 차이를 측정.
        let x: u128 = 12345;
        let r = b.to_rns(x);
        let r_after = b.fast_bconv(&b, &r);

        // r_after should be congruent to r mod each prime (mod the error).
        // 정확히는 r_after[i] ≡ r[i] (mod p_i) 인지 확인.
        for i in 0..b.primes.len() {
            assert_eq!(r_after[i], r[i] % b.primes[i]);
        }
    }

    #[test]
    fn fast_bconv_to_different_basis_approximates_x_modulo_q_src() {
        let src = small_basis();
        // 다른 basis (4 primes, larger Q).
        let target = RnsBasis::new(vec![137, 139, 149, 151]);

        for x in [0u128, 1, 100, 12345, 1_000_000, src.q_total - 1] {
            let r_src = src.to_rns(x);
            let r_tgt_approx = src.fast_bconv(&target, &r_src);
            let x_approx = target.from_rns_u128(&r_tgt_approx);

            // FastBconv: result = x + δ·Q_src for some δ ∈ [0, k_src).
            // 즉 (x_approx - x) / Q_src 의 결과가 [0, k_src) 정수여야.
            assert!(
                x_approx >= x,
                "x_approx ({}) < x ({}) for input {}", x_approx, x, x
            );
            let delta_q = x_approx - x;
            assert_eq!(
                delta_q % src.q_total,
                0,
                "FastBconv error {} not a multiple of Q_src {}",
                delta_q,
                src.q_total
            );
            let delta = delta_q / src.q_total;
            assert!(
                delta < src.primes.len() as u128,
                "δ = {} ≥ k_src = {}",
                delta,
                src.primes.len()
            );
        }
    }

    #[test]
    fn fast_bconv_residue_consistency_with_overlap() {
        // src 와 target 이 한 prime 공유 — 그 prime 에서는 exact 일치 (mod δ·Q_src).
        let src = RnsBasis::new(vec![113, 127, 131]);
        let target = RnsBasis::new(vec![113, 137, 139]); // 113 공유

        let x: u128 = 50_000;
        let r_src = src.to_rns(x);
        let r_tgt = src.fast_bconv(&target, &r_src);
        // r_tgt[0] (= mod 113) 은 x mod 113 + δ * Q_src mod 113.
        // Q_src = 113*127*131 → mod 113 = 0. So δ*Q_src mod 113 = 0. → r_tgt[0] == x mod 113.
        assert_eq!(r_tgt[0], (x % 113) as u64);
    }
}
