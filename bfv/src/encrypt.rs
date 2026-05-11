//! BFV encryption: ct = (b*u + e_1 + Δ*m, a*u + e_2) in NTT domain.

use alloc::vec::Vec;
use lattice_math::ntt::ntt_forward;
use lattice_math::sampler::{sample_cbd_poly, sample_ternary_hw};
use rand_core::RngCore;

use crate::ciphertext::Ciphertext;
use crate::keygen::PublicKey;
use crate::params::BfvParams;

extern crate alloc;

/// Encrypt a plaintext polynomial `m ∈ R_t` (coefficient domain, each coefficient ∈ [0, t)).
pub fn encrypt<R: RngCore>(
    rng: &mut R,
    params: &BfvParams,
    pk: &PublicKey,
    m_coeff: &[u64],
) -> Ciphertext {
    assert_eq!(m_coeff.len(), params.n);
    for &c in m_coeff {
        assert!(c < params.t, "plaintext coefficient {} ≥ t={}", c, params.t);
    }

    let n = params.n;
    let modulus = &params.modulus;

    // Sample u (ternary), e1, e2 (CBD).
    let u_coeff = sample_ternary_hw(rng, n, params.hamming_weight, params.q);
    let e1_coeff = sample_cbd_poly(rng, n, params.cbd_eta, params.q);
    let e2_coeff = sample_cbd_poly(rng, n, params.cbd_eta, params.q);

    let mut u_ntt = u_coeff.clone();
    let mut e1_ntt = e1_coeff.clone();
    let mut e2_ntt = e2_coeff.clone();
    ntt_forward(&mut u_ntt, &params.ntt);
    ntt_forward(&mut e1_ntt, &params.ntt);
    ntt_forward(&mut e2_ntt, &params.ntt);

    // Δ * m in NTT domain — first scale plaintext in coeff domain, then NTT.
    let mut dm_coeff: Vec<u64> = m_coeff.iter().map(|&c| modulus.mul(c, params.delta)).collect();
    ntt_forward(&mut dm_coeff, &params.ntt);
    let dm_ntt = dm_coeff;

    // c0 = b*u + e1 + Δ*m
    let mut c0_ntt = vec![0u64; n];
    for i in 0..n {
        let bu = modulus.mul(pk.b_ntt[i], u_ntt[i]);
        let s = modulus.add(bu, e1_ntt[i]);
        c0_ntt[i] = modulus.add(s, dm_ntt[i]);
    }
    // c1 = a*u + e2
    let mut c1_ntt = vec![0u64; n];
    for i in 0..n {
        let au = modulus.mul(pk.a_ntt[i], u_ntt[i]);
        c1_ntt[i] = modulus.add(au, e2_ntt[i]);
    }

    Ciphertext { components_ntt: vec![c0_ntt, c1_ntt] }
}
