//! CRT batching encoder — pack `N` plaintext slots (each ∈ Z_t) into a single ciphertext.
//!
//! Requires `t` prime, `t ≡ 1 (mod 2N)`. Then `R_t = Z_t[X]/(X^N + 1) ≅ Z_t^N` (CRT).
//!
//! `encode(slots) = INTT_t(slots)`. `decode(poly) = NTT_t(poly)`.
//!
//! ⚠️ SEAL uses a specific bit-reversed slot permutation for matrix-style operations.
//! 본 구현은 raw INTT/NTT — slot 순서가 SEAL 와 다를 수 있음 (cross-test 시 권장은 inner-product correctness).

use alloc::vec::Vec;
use lattice_math::mod_arith::Modulus;
use lattice_math::ntt::{ntt_forward, ntt_inverse, NttTables};

extern crate alloc;

/// Batching encoder over Z_t.
#[derive(Clone, Debug)]
pub struct BatchEncoder {
    /// Polynomial degree N.
    pub n: usize,
    /// Plaintext modulus t (prime, t ≡ 1 mod 2N).
    pub t: u64,
    /// NTT tables over Z_t.
    pub tables: NttTables,
}

impl BatchEncoder {
    /// Build encoder. Requires `t` prime + `t ≡ 1 (mod 2n)` + `psi_t` primitive 2n-th root mod t.
    pub fn new(n: usize, t: u64, psi_t: u64) -> Self {
        assert_eq!((t - 1) % (2 * n as u64), 0, "t-1 must be divisible by 2n for batching");
        let tables = NttTables::build(n, t, psi_t);
        Self { n, t, tables }
    }

    /// Encode `n` slot values → plaintext polynomial (coefficient domain, each ∈ [0, t)).
    pub fn encode(&self, slots: &[u64]) -> Vec<u64> {
        assert_eq!(slots.len(), self.n);
        for &s in slots {
            assert!(s < self.t, "slot value {} ≥ t={}", s, self.t);
        }
        // INTT_t(slots) — interpret slots as NTT-domain, recover coeff-domain poly.
        let mut tmp = slots.to_vec();
        ntt_inverse(&mut tmp, &self.tables);
        tmp
    }

    /// Decode plaintext polynomial → slot vector.
    pub fn decode(&self, poly: &[u64]) -> Vec<u64> {
        assert_eq!(poly.len(), self.n);
        let mut tmp = poly.to_vec();
        ntt_forward(&mut tmp, &self.tables);
        tmp
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decrypt::decrypt;
    use crate::encrypt::encrypt;
    use crate::keygen::keygen;
    use crate::ops::hom_mul;
    use crate::params::BfvParams;
    use crate::relin::{keygen_relin, relinearize};
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn n4_t17_encoder() -> BatchEncoder {
        // n=4, t=17 (17 ≡ 1 mod 8). ψ_t = 9 (primitive 8-th root mod 17).
        BatchEncoder::new(4, 17, 9)
    }

    fn find_psi(n: usize, q: u64) -> u64 {
        let m = Modulus::new(q);
        for c in 2u64..q {
            if m.pow(c, n as u64) == q - 1 {
                return c;
            }
        }
        panic!("no primitive 2n root")
    }

    #[test]
    fn encode_decode_round_trip() {
        let enc = n4_t17_encoder();
        let cases: &[Vec<u64>] = &[
            vec![0, 0, 0, 0],
            vec![1, 0, 0, 0],
            vec![1, 2, 3, 4],
            vec![16, 15, 14, 13],
            vec![5, 10, 15, 7],
        ];
        for s in cases {
            let p = enc.encode(s);
            let s_dec = enc.decode(&p);
            assert_eq!(&s_dec, s, "round-trip failed for {:?}", s);
        }
    }

    #[test]
    fn encode_decode_random() {
        let enc = n4_t17_encoder();
        let mut seed = 0xCAFEu64;
        for _ in 0..50 {
            let mut s = vec![0u64; 4];
            for c in s.iter_mut() {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *c = (seed >> 17) % 17;
            }
            let p = enc.encode(&s);
            let s_dec = enc.decode(&p);
            assert_eq!(s_dec, s);
        }
    }

    /// SIMD multiplication: pointwise slot mul corresponds to polynomial mul.
    #[test]
    fn batched_hom_mul_simd_n4() {
        // BFV n=4 with batched t=17. Need larger q for noise budget — q=65537 (Fermat prime).
        // 65537 ≡ 1 mod 8 ✓. gcd(17, 65537) = 1 ✓.
        let q = 65537u64;
        let params = BfvParams::new_auto_psi(4, q, 17, 2, 1);
        let plain_mod = Modulus::new(params.t);
        let encoder = n4_t17_encoder();
        let mut rng = ChaCha20Rng::from_seed([0xAB; 32]);
        let (sk, pk) = keygen(&mut rng, &params);
        let rk = keygen_relin(&mut rng, &params, &sk, 4);

        // 4 slots: (1, 2, 3, 4) × (5, 6, 7, 8) → (5, 12, 21, 32) mod 17 = (5, 12, 4, 15)
        let slots_a = vec![1u64, 2, 3, 4];
        let slots_b = vec![5u64, 6, 7, 8];
        let pa = encoder.encode(&slots_a);
        let pb = encoder.encode(&slots_b);
        let ct_a = encrypt(&mut rng, &params, &pk, &pa);
        let ct_b = encrypt(&mut rng, &params, &pk, &pb);
        let ct_prod = hom_mul(&params, &ct_a, &ct_b);
        let ct_relin = relinearize(&params, &ct_prod, &rk);
        let dec_poly = decrypt(&params, &sk, &ct_relin);
        let slots_dec = encoder.decode(&dec_poly);

        let expected: Vec<u64> = slots_a
            .iter()
            .zip(&slots_b)
            .map(|(a, b)| plain_mod.mul(*a, *b))
            .collect();
        assert_eq!(slots_dec, expected, "SIMD slot mul mismatch");
    }
}
