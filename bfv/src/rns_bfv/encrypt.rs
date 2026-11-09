//! Multi-prime BFV encrypt.

use lattice_math::rns_poly::RnsPoly;
use lattice_math::sampler::{sample_cbd_poly, sample_ternary_hw};
use rand_core::RngCore;
use zeroize::Zeroizing;

use super::ciphertext::RnsCiphertext;
use super::keygen::RnsPublicKey;
use super::params::RnsBfvParams;

extern crate alloc;

/// Encrypt a plaintext polynomial `m ∈ R_t` (coefficient domain, each ∈ [0, t)).
pub fn encrypt<R: RngCore>(
    rng: &mut R,
    params: &RnsBfvParams,
    pk: &RnsPublicKey,
    m_coeff: &[u64],
) -> RnsCiphertext {
    assert_eq!(m_coeff.len(), params.n);
    for &c in m_coeff {
        assert!(c < params.t, "plaintext coef {} ≥ t={}", c, params.t);
    }
    let n = params.n;
    let k = params.k();
    let basis = &params.basis;

    // u ← ternary, e1, e2 ← CBD — sample once, lift to each prime.
    let smallest_q = *basis.primes.iter().min().unwrap();
    // ephemeral secret (u 노출 → 이 암호문 복호화 가능) → drop 시 zeroize (REVIEW R-07).
    let u_canonical = Zeroizing::new(sample_ternary_hw(rng, n, params.hamming_weight, smallest_q));
    let e1_canonical = Zeroizing::new(sample_cbd_poly(rng, n, params.cbd_eta, smallest_q));
    let e2_canonical = Zeroizing::new(sample_cbd_poly(rng, n, params.cbd_eta, smallest_q));

    let to_rns = |coeffs: &[u64], is_ternary: bool| -> Zeroizing<RnsPoly> {
        let mut residues = vec![vec![0u64; n]; k];
        for (i, &q) in basis.primes.iter().enumerate() {
            for j in 0..n {
                let v = coeffs[j];
                let half = smallest_q / 2;
                residues[i][j] = if is_ternary {
                    match v {
                        0 => 0,
                        1 => 1,
                        _ => q - 1,
                    }
                } else if v <= half {
                    v % q
                } else {
                    q - (smallest_q - v)
                };
            }
        }
        Zeroizing::new(RnsPoly { residues })
    };

    let mut u_ntt = to_rns(&u_canonical, true);
    let mut e1_ntt = to_rns(&e1_canonical, false);
    let mut e2_ntt = to_rns(&e2_canonical, false);
    u_ntt.ntt_forward_assign(&params.ntt_tables);
    e1_ntt.ntt_forward_assign(&params.ntt_tables);
    e2_ntt.ntt_forward_assign(&params.ntt_tables);

    // Δ * m in each prime — m_coeff is in [0, t), Δ_rns[i] = floor(Q/t) mod q_i.
    let mut dm_residues = vec![vec![0u64; n]; k];
    for (i, &q) in basis.primes.iter().enumerate() {
        let modulus = &basis.moduli[i];
        let delta_i = params.delta_rns[i];
        for j in 0..n {
            dm_residues[i][j] = modulus.mul(m_coeff[j] % q, delta_i);
        }
    }
    let mut dm_ntt = Zeroizing::new(RnsPoly { residues: dm_residues }); // Δ·m = 평문
    dm_ntt.ntt_forward_assign(&params.ntt_tables);

    // c0 = b*u + e1 + Δ*m, c1 = a*u + e2 (in NTT)
    let mut c0 = pk.b_ntt.clone();
    c0.pointwise_mul_assign(&u_ntt, basis);
    c0.add_assign(&e1_ntt, basis);
    c0.add_assign(&dm_ntt, basis);

    let mut c1 = pk.a_ntt.clone();
    c1.pointwise_mul_assign(&u_ntt, basis);
    c1.add_assign(&e2_ntt, basis);

    RnsCiphertext { components: vec![c0, c1] }
}
