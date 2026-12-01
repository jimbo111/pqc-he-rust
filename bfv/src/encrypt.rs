//! BFV encryption: ct = (b*u + e_1 + round(q·m/t), a*u + e_2) in NTT domain (`round(q·m/t) = Δ·m + ⌊((q mod t)·m + ⌊(t+1)/2⌋)/t⌋`).

use alloc::vec::Vec;
use rand_core::{CryptoRng, RngCore};

use crate::ciphertext::Ciphertext;
use crate::error::Error;
use crate::keygen::PublicKey;
use crate::params::BfvParams;

extern crate alloc;

/// Encrypt a plaintext polynomial `m ∈ R_t` (coefficient domain, each coefficient ∈ [0, t)).
///
/// 입력이 틀리면 (평문 길이 / 범위, 공개키 모양) panic — `Result` 판은 [`try_encrypt`].
#[deprecated(since = "0.2.0", note = "use try_encrypt: returns bfv::Error instead of panicking on invalid input")]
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
    // k = 1 RNS 암호화 그대로 (REF-13): 공개키는 한 행짜리 view, 출력 행은 옮겨 담는다 — 표본 (`u` 는 항상 uniform
    // ternary — BFV-6, `e1`, `e2`), RNG 순서, zeroize 는 [`crate::rns_bfv::encrypt`] 의 본체가 한다.
    let row = core::slice::from_ref::<Vec<u64>>;
    let rows = crate::rns_bfv::encrypt::encrypt_rows(rng, params.rns(), row(&pk.b_ntt), row(&pk.a_ntt), m_coeff)?;
    Ok(Ciphertext::from_rows(rows))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SecretDist;
    use lattice_math::ntt::ntt_inverse;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    /// BFV-6 회귀: sparse secret 파라미터에서도 ephemeral `u` 는 uniform ternary.
    /// pk = (b, a) = (B, 0) (상수 다항식 B = 2^20) 로 두면 `c0 = B·u + e1` → `round(c0 / B) = u`.
    /// 수정 전엔 `u` 의 weight 가 정확히 64 였다.
    #[test]
    fn ephemeral_u_is_uniform_even_for_sparse_secret_params() {
        let n = 1024;
        let p = BfvParams::try_new_auto_psi(n, lattice_math::primes::N1024_Q50, 2, SecretDist::SparseTernary(64), 21).unwrap();
        let big = 1u64 << 20;
        let pk = PublicKey { b_ntt: vec![big; n], a_ntt: vec![0; n] }; // 상수 다항식의 NTT = 모든 점에서 같은 값
        let mut rng = ChaCha20Rng::from_seed([0x66; 32]);
        let ct = try_encrypt(&mut rng, &p, &pk, &vec![0u64; n]).unwrap();
        let mut c0 = ct.components_ntt[0].clone();
        ntt_inverse(&mut c0, p.ntt_tables());
        let u: Vec<i64> = c0
            .iter()
            .map(|&c| {
                let centered = if c > p.q() / 2 { c as i64 - p.q() as i64 } else { c as i64 };
                (centered + (big as i64) / 2).div_euclid(big as i64)
            })
            .collect();
        assert!(u.iter().all(|x| (-1..=1).contains(x)));
        let weight = u.iter().filter(|&&x| x != 0).count();
        // uniform ternary: 기대 2N/3 ≈ 683 (σ ≈ 15).
        assert!((weight as i64 - 683).abs() < 90, "ephemeral weight {weight} (sparse would be 64)");
    }
}
