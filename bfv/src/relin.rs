//! Relinearization — 3-component ciphertext → 2-component via key switching.
//!
//! Gadget decomposition with base `T = 2^w` reduces `c_2 · s²` term via:
//! - Decompose `c_2 = Σ c_2_i · T^i` (digit i ∈ [0, T))
//! - Pre-shared `rk_i = (-(a_i · s) + e_i + T^i · s², a_i)`
//! - Sum gives `c_2 · s² + (noise ≈ k · σ · T)`
//!
//! 단일-prime variant. Multi-prime RNS gadget 는 후속 (HPS).

use alloc::vec;
use alloc::vec::Vec;
use lattice_math::ntt::{ntt_forward, ntt_inverse};
use lattice_math::sampler::{sample_cbd_poly, sample_uniform_poly};
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::ciphertext::Ciphertext;
use crate::keygen::SecretKey;
use crate::params::BfvParams;

extern crate alloc;

/// Relin key — `k` gadget components, each `(b_ntt, a_ntt)`.
#[derive(Clone, Debug)]
pub struct RelinKey {
    /// `(b_i, a_i)` for i ∈ [0, k).
    pub keys: Vec<(Vec<u64>, Vec<u64>)>,
    /// `T = 2^base_bits` — decomposition base.
    pub base_bits: u32,
    /// Number of gadget digits k = ceil(log_T(q)).
    pub k: usize,
}

/// Generate a relin key from `sk`.
pub fn keygen_relin<R: RngCore + CryptoRng>(
    rng: &mut R,
    params: &BfvParams,
    sk: &SecretKey,
    base_bits: u32,
) -> RelinKey {
    assert!((1..=32).contains(&base_bits));
    let n = params.n;
    let m = &params.modulus;
    let q_bits = 64 - params.q.leading_zeros();
    let k = (q_bits as usize).div_ceil(base_bits as usize);

    // s² in NTT domain.
    let s2_ntt: Zeroizing<Vec<u64>> = Zeroizing::new(sk.s_ntt.iter().map(|&s| m.mul(s, s)).collect());

    let mut keys = Vec::with_capacity(k);
    for i in 0..k {
        let mut a_ntt = sample_uniform_poly(rng, n, params.q);
        // e_i 노출 시 rk_i 에서 T^i·s² − a_i·s 를 얻음 → zeroize (REVIEW R-07).
        let mut e_ntt = Zeroizing::new(sample_cbd_poly(rng, n, params.cbd_eta, params.q));
        ntt_forward(&mut a_ntt, &params.ntt);
        ntt_forward(&mut e_ntt, &params.ntt);

        // T^i mod q
        let t_power = m.pow(1u64 << base_bits, i as u64);

        let mut b_ntt = vec![0u64; n];
        for j in 0..n {
            let as_term = m.mul(a_ntt[j], sk.s_ntt[j]);
            let neg_as = m.neg(as_term);
            let s2_scaled = m.mul(s2_ntt[j], t_power);
            b_ntt[j] = m.add(m.add(neg_as, e_ntt[j]), s2_scaled);
        }
        keys.push((b_ntt, a_ntt));
    }
    RelinKey { keys, base_bits, k }
}

/// Relinearize a 3-component ciphertext to 2-component.
pub fn relinearize(params: &BfvParams, ct: &Ciphertext, rk: &RelinKey) -> Ciphertext {
    assert_eq!(ct.dim(), 3, "relinearize expects 3-component input");
    let n = params.n;
    let m = &params.modulus;

    // INTT c2 (the s² coefficient) for digit decomposition.
    let mut c2_coeff = ct.components_ntt[2].clone();
    ntt_inverse(&mut c2_coeff, &params.ntt);

    let t_mask = (1u64 << rk.base_bits) - 1;

    let mut new_c0 = ct.components_ntt[0].clone();
    let mut new_c1 = ct.components_ntt[1].clone();

    for i in 0..rk.k {
        let shift = (i as u32) * rk.base_bits;
        // Extract i-th digit of each coefficient.
        let mut digit_coeff = vec![0u64; n];
        for j in 0..n {
            digit_coeff[j] = (c2_coeff[j] >> shift) & t_mask;
        }
        let mut digit_ntt = digit_coeff;
        ntt_forward(&mut digit_ntt, &params.ntt);

        let (rk_b, rk_a) = &rk.keys[i];
        for j in 0..n {
            let b_term = m.mul(rk_b[j], digit_ntt[j]);
            new_c0[j] = m.add(new_c0[j], b_term);
            let a_term = m.mul(rk_a[j], digit_ntt[j]);
            new_c1[j] = m.add(new_c1[j], a_term);
        }
    }

    Ciphertext { components_ntt: vec![new_c0, new_c1] }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decrypt::decrypt;
    use crate::encrypt::encrypt;
    use crate::keygen::keygen;
    use crate::ops::hom_mul;
    use lattice_math::mod_arith::Modulus;
    use lattice_math::poly::Poly;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn relin_produces_two_components() {
        let params = BfvParams::toy_n4();
        let mut rng = ChaCha20Rng::from_seed([0xAA; 32]);
        let (sk, pk) = keygen(&mut rng, &params);
        let rk = keygen_relin(&mut rng, &params, &sk, 4);

        let m1 = vec![2u64, 0, 0, 0];
        let m2 = vec![3u64, 0, 0, 0];
        let ct1 = encrypt(&mut rng, &params, &pk, &m1);
        let ct2 = encrypt(&mut rng, &params, &pk, &m2);
        let ct_prod = hom_mul(&params, &ct1, &ct2);
        assert_eq!(ct_prod.dim(), 3);

        let ct_relin = relinearize(&params, &ct_prod, &rk);
        assert_eq!(ct_relin.dim(), 2);
    }

    #[test]
    fn relin_preserves_plaintext_constant() {
        let params = BfvParams::toy_n4();
        let mut rng = ChaCha20Rng::from_seed([0xBB; 32]);
        let (sk, pk) = keygen(&mut rng, &params);
        let rk = keygen_relin(&mut rng, &params, &sk, 4);

        let m1 = vec![2u64, 0, 0, 0];
        let m2 = vec![3u64, 0, 0, 0];
        let ct1 = encrypt(&mut rng, &params, &pk, &m1);
        let ct2 = encrypt(&mut rng, &params, &pk, &m2);
        let ct_mul = hom_mul(&params, &ct1, &ct2);
        let ct_relin = relinearize(&params, &ct_mul, &rk);

        let dec_no_relin = decrypt(&params, &sk, &ct_mul);
        let dec_relin = decrypt(&params, &sk, &ct_relin);
        assert_eq!(dec_no_relin, vec![6, 0, 0, 0]);
        assert_eq!(dec_relin, vec![6, 0, 0, 0]);
    }

    #[test]
    fn relin_preserves_random_n4() {
        let params = BfvParams::toy_n4();
        let plain_mod = Modulus::new(params.t);
        let mut rng = ChaCha20Rng::from_seed([0xCC; 32]);
        let (sk, pk) = keygen(&mut rng, &params);
        let rk = keygen_relin(&mut rng, &params, &sk, 4);

        let mut seed = 0xDEADu64;
        for _ in 0..15 {
            let mut m1 = vec![0u64; 4];
            let mut m2 = vec![0u64; 4];
            for c in m1.iter_mut() {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *c = (seed >> 17) % params.t;
            }
            for c in m2.iter_mut() {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *c = (seed >> 17) % params.t;
            }
            let expected = Poly::from_coeffs(m1.clone())
                .mul_schoolbook(&Poly::from_coeffs(m2.clone()), &plain_mod);

            let ct1 = encrypt(&mut rng, &params, &pk, &m1);
            let ct2 = encrypt(&mut rng, &params, &pk, &m2);
            let ct_mul = hom_mul(&params, &ct1, &ct2);
            let ct_relin = relinearize(&params, &ct_mul, &rk);

            let dec_mul = decrypt(&params, &sk, &ct_mul);
            let dec_relin = decrypt(&params, &sk, &ct_relin);
            assert_eq!(dec_mul, expected.coeffs);
            assert_eq!(dec_relin, expected.coeffs);
        }
    }
}
