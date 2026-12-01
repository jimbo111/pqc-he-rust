//! Multi-prime BFV encrypt.

use lattice_math::rns_poly::RnsPoly;
use lattice_math::sampler::sample_cbd_signed;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use super::ciphertext::RnsCiphertext;
use super::keygen::{signed_to_rns, RnsPublicKey};
use super::params::RnsBfvParams;

extern crate alloc;

/// Encrypt a plaintext polynomial `m ∈ R_t` (coefficient domain, each ∈ [0, t)).
pub fn encrypt<R: RngCore + CryptoRng>(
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

    // u ← params.secret_dist, e1, e2 ← CBD — signed 로 한 번 뽑아 각 prime 으로 branchless 매핑.
    // ephemeral secret (u 노출 → 이 암호문 복호화 가능) → drop 시 zeroize (REVIEW R-07).
    let u_signed = params.secret_dist.sample_signed(rng, n);
    let e1_signed = Zeroizing::new(sample_cbd_signed(rng, n, params.cbd_eta));
    let e2_signed = Zeroizing::new(sample_cbd_signed(rng, n, params.cbd_eta));
    let mut u_ntt = Zeroizing::new(signed_to_rns(&u_signed, basis));
    let mut e1_ntt = Zeroizing::new(signed_to_rns(&e1_signed, basis));
    let mut e2_ntt = Zeroizing::new(signed_to_rns(&e2_signed, basis));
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
