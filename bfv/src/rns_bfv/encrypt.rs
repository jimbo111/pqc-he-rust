//! Multi-prime BFV encrypt.

use lattice_math::rns_poly::RnsPoly;
use lattice_math::sampler::sample_cbd_signed;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use super::ciphertext::RnsCiphertext;
use super::keygen::{signed_to_rns, RnsPublicKey};
use super::params::RnsBfvParams;
use crate::error::Error;
use crate::secret::SecretDist;

extern crate alloc;

/// Encrypt a plaintext polynomial `m ∈ R_t` (coefficient domain, each ∈ [0, t)).
///
/// 입력이 틀리면 (평문 길이 / 범위, 공개키 모양) panic — `Result` 판은 [`try_encrypt`].
pub fn encrypt<R: RngCore + CryptoRng>(
    rng: &mut R,
    params: &RnsBfvParams,
    pk: &RnsPublicKey,
    m_coeff: &[u64],
) -> RnsCiphertext {
    try_encrypt(rng, params, pk, m_coeff).unwrap_or_else(|e| panic!("rns_bfv::encrypt: {e}"))
}

/// [`encrypt`] 의 `Result` 판 (BFV-3): 평문 길이 ≠ N → [`Error::Dimension`], 계수 ≥ t →
/// [`Error::PlaintextRange`], 공개키 → [`RnsPublicKey::validate`] 의 오류. 오류면 RNG 를 쓰지 않는다.
pub fn try_encrypt<R: RngCore + CryptoRng>(
    rng: &mut R,
    params: &RnsBfvParams,
    pk: &RnsPublicKey,
    m_coeff: &[u64],
) -> Result<RnsCiphertext, Error> {
    crate::encrypt::check_plaintext(m_coeff, params.n, params.t)?;
    pk.validate(params)?;
    let n = params.n;
    let k = params.k();
    let basis = &params.basis;

    // u ← uniform ternary, e1, e2 ← CBD — signed 로 한 번 뽑아 각 prime 으로 branchless 매핑.
    // ephemeral secret (u 노출 → 이 암호문 복호화 가능) → drop 시 zeroize (REVIEW R-07).
    // u 는 `params.secret_dist` (장기 secret s 전용) 와 무관하게 항상 uniform (BFV-6 — `crate::secret` doc).
    let u_signed = SecretDist::UniformTernary.sample_signed(rng, n);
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

    Ok(RnsCiphertext { components: vec![c0, c1] })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    /// BFV-6 회귀 (RNS): pk = (B, 0) → `c0 = B·u + e1`, 첫 residue 에서 `u` 를 복원해 weight 를 본다.
    #[test]
    fn ephemeral_u_is_uniform_even_for_sparse_secret_params() {
        let n = 1024;
        let primes = vec![0x3FFFFFFFFC001, 0x3FFFFFFF000001];
        let p = RnsBfvParams::new_auto_psi(n, primes, 2, SecretDist::SparseTernary(64), 21);
        let big = 1u64 << 20;
        let pk = RnsPublicKey {
            b_ntt: RnsPoly { residues: vec![vec![big; n]; 2] },
            a_ntt: RnsPoly { residues: vec![vec![0; n]; 2] },
        };
        let mut rng = ChaCha20Rng::from_seed([0x67; 32]);
        let ct = encrypt(&mut rng, &p, &pk, &vec![0u64; n]);
        let mut c0 = ct.components[0].clone();
        c0.ntt_inverse_assign(&p.ntt_tables);
        let q0 = p.basis.primes[0];
        let weight = c0.residues[0]
            .iter()
            .filter(|&&c| {
                let centered = if c > q0 / 2 { c as i64 - q0 as i64 } else { c as i64 };
                (centered + (big as i64) / 2).div_euclid(big as i64) != 0
            })
            .count();
        assert!((weight as i64 - 683).abs() < 90, "ephemeral weight {weight} (sparse would be 64)");
    }
}
