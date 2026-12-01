//! BFV encryption: ct = (b*u + e_1 + Δ*m, a*u + e_2) in NTT domain.

use alloc::vec::Vec;
use lattice_math::ntt::ntt_forward;
use lattice_math::sampler::{sample_cbd_poly, signed_to_mod};
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::ciphertext::Ciphertext;
use crate::error::Error;
use crate::keygen::PublicKey;
use crate::params::BfvParams;
use crate::secret::SecretDist;

extern crate alloc;

/// 평문 검증: 길이 N, 모든 계수 `< t`. 평문은 secret 이므로 **위치에 따라 일찍 끝내지 않는다** (전체를 훑어
/// 결과 하나만 분기).
pub(crate) fn check_plaintext(m_coeff: &[u64], n: usize, t: u64) -> Result<(), Error> {
    if m_coeff.len() != n {
        return Err(Error::Dimension { what: "plaintext", expected: n, got: m_coeff.len() });
    }
    if m_coeff.iter().fold(false, |bad, &c| bad | (c >= t)) {
        return Err(Error::PlaintextRange);
    }
    Ok(())
}

/// Encrypt a plaintext polynomial `m ∈ R_t` (coefficient domain, each coefficient ∈ [0, t)).
///
/// 입력이 틀리면 (평문 길이 / 범위, 공개키 모양) panic — `Result` 판은 [`try_encrypt`].
pub fn encrypt<R: RngCore + CryptoRng>(
    rng: &mut R,
    params: &BfvParams,
    pk: &PublicKey,
    m_coeff: &[u64],
) -> Ciphertext {
    try_encrypt(rng, params, pk, m_coeff).unwrap_or_else(|e| panic!("bfv::encrypt: {e}"))
}

/// [`encrypt`] 의 `Result` 판 (BFV-3): 평문 길이 ≠ N → [`Error::Dimension`], 계수 ≥ t →
/// [`Error::PlaintextRange`], 공개키 모양·범위 → [`PublicKey::validate`] 의 오류. 오류면 RNG 를 쓰지 않는다.
pub fn try_encrypt<R: RngCore + CryptoRng>(
    rng: &mut R,
    params: &BfvParams,
    pk: &PublicKey,
    m_coeff: &[u64],
) -> Result<Ciphertext, Error> {
    check_plaintext(m_coeff, params.n, params.t)?;
    pk.validate(params)?;

    let n = params.n;
    let modulus = &params.modulus;

    // Sample u (ternary), e1, e2 (CBD). 모두 ephemeral secret — u 를 알면 이 암호문이 복호화됨
    // (c0 − b·u − e1 = Δm). Δ·m 은 평문 자체. → 전부 drop 시 zeroize (REVIEW R-07).
    // u 는 `params.secret_dist` 와 무관하게 **항상 uniform ternary** (BFV-6): sparse 는 장기 secret s 의
    // noise 를 줄이려는 opt-in 이고, u 까지 sparse 면 암호문마다 sparse-secret RLWE 표본 (a, a·u + e2) 이 된다.
    let mut u_ntt: Zeroizing<Vec<u64>> = Zeroizing::new(
        SecretDist::UniformTernary.sample_signed(rng, n).iter().map(|&x| signed_to_mod(x, params.q)).collect(),
    );
    let mut e1_ntt = Zeroizing::new(sample_cbd_poly(rng, n, params.cbd_eta, params.q));
    let mut e2_ntt = Zeroizing::new(sample_cbd_poly(rng, n, params.cbd_eta, params.q));
    ntt_forward(&mut u_ntt, &params.ntt);
    ntt_forward(&mut e1_ntt, &params.ntt);
    ntt_forward(&mut e2_ntt, &params.ntt);

    // Δ * m in NTT domain — first scale plaintext in coeff domain, then NTT.
    let mut dm_ntt: Zeroizing<Vec<u64>> =
        Zeroizing::new(m_coeff.iter().map(|&c| modulus.mul(c, params.delta)).collect());
    ntt_forward(&mut dm_ntt, &params.ntt);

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

    Ok(Ciphertext { components_ntt: vec![c0_ntt, c1_ntt] })
}

#[cfg(test)]
mod tests {
    use super::*;
    use lattice_math::ntt::ntt_inverse;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    /// BFV-6 회귀: sparse secret 파라미터에서도 ephemeral `u` 는 uniform ternary.
    /// pk = (b, a) = (B, 0) (상수 다항식 B = 2^20) 로 두면 `c0 = B·u + e1` → `round(c0 / B) = u`.
    /// 수정 전엔 `u` 의 weight 가 정확히 64 였다.
    #[test]
    fn ephemeral_u_is_uniform_even_for_sparse_secret_params() {
        let n = 1024;
        let p = BfvParams::new_auto_psi(n, lattice_math::primes::N1024_Q50, 2, SecretDist::SparseTernary(64), 21);
        let big = 1u64 << 20;
        let pk = PublicKey { b_ntt: vec![big; n], a_ntt: vec![0; n] }; // 상수 다항식의 NTT = 모든 점에서 같은 값
        let mut rng = ChaCha20Rng::from_seed([0x66; 32]);
        let ct = encrypt(&mut rng, &p, &pk, &vec![0u64; n]);
        let mut c0 = ct.components_ntt[0].clone();
        ntt_inverse(&mut c0, &p.ntt);
        let u: Vec<i64> = c0
            .iter()
            .map(|&c| {
                let centered = if c > p.q / 2 { c as i64 - p.q as i64 } else { c as i64 };
                (centered + (big as i64) / 2).div_euclid(big as i64)
            })
            .collect();
        assert!(u.iter().all(|x| (-1..=1).contains(x)));
        let weight = u.iter().filter(|&&x| x != 0).count();
        // uniform ternary: 기대 2N/3 ≈ 683 (σ ≈ 15).
        assert!((weight as i64 - 683).abs() < 90, "ephemeral weight {weight} (sparse would be 64)");
    }
}
