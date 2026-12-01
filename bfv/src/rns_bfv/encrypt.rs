//! Multi-prime BFV encrypt.

use rand_core::{CryptoRng, RngCore};

use super::ciphertext::RnsCiphertext;
use super::keygen::RnsPublicKey;
use super::params::RnsBfvParams;
use crate::error::{check_rows, Error};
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
    let [c0, c1] = encrypt_rows(rng, params, &pk.b_ntt.residues, &pk.a_ntt.residues, m_coeff)?;
    Ok(RnsCiphertext::from_rows([c0, c1]))
}

/// 평문 검증: 길이 N, 모든 계수 `< t`. 평문은 secret 이므로 **위치에 따라 일찍 끝내지 않는다** (전체를 훑어
/// 결과 하나만 분기).
fn check_plaintext(m_coeff: &[u64], n: usize, t: u64) -> Result<(), Error> {
    if m_coeff.len() != n {
        return Err(Error::Dimension { what: "plaintext", expected: n, got: m_coeff.len() });
    }
    if m_coeff.iter().fold(false, |bad, &c| bad | (c >= t)) {
        return Err(Error::PlaintextRange);
    }
    Ok(())
}

/// 암호화의 본체 — 검증 (평문, 공개키 행) + 표본 + prime 별 kernel. 출력 `[c0, c1]`, 각각 `[prime][계수]` (NTT).
/// RNS 와 single-prime (k = 1 view: `pk_b` / `pk_a` 가 한 행짜리 slice) 이 공유한다 (REF-13). 오류면 RNG 를 쓰지
/// 않는다.
pub(crate) fn encrypt_rows<R: RngCore + CryptoRng>(
    rng: &mut R,
    params: &RnsBfvParams,
    pk_b: &[Vec<u64>],
    pk_a: &[Vec<u64>],
    m_coeff: &[u64],
) -> Result<[Vec<Vec<u64>>; 2], Error> {
    check_plaintext(m_coeff, params.n, params.t)?;
    check_rows("public key b", pk_b, params.basis.primes(), params.n)?;
    check_rows("public key a", pk_a, params.basis.primes(), params.n)?;
    let n = params.n;
    let k = params.k();

    // u ← uniform ternary, e1, e2 ← params 의 오차 분포 (CBD / Gaussian) — signed 로 한 번 뽑아 각 prime 으로 branchless 매핑.
    // ephemeral secret (u 노출 → 이 암호문 복호화 가능) → drop 시 zeroize (REVIEW R-07).
    // u 는 `params.secret_dist` (장기 secret s 전용) 와 무관하게 항상 uniform (BFV-6 — `crate::secret` doc).
    let u_signed = SecretDist::UniformTernary.sample_signed(rng, n);
    let e1_signed = params.error_dist.sample_signed(rng, n);
    let e2_signed = params.error_dist.sample_signed(rng, n);

    // 평문 scaling 의 반올림 항 (prime 과 무관): round(Q·m/t) = Δ·m + fix. 평문에서 나온 값 → zeroize.
    let fix = crate::kernel::plain_rounding_fix(m_coeff, params.t, params.hps.q_mod_t());

    // c0 = b*u + e1 + round(Q·m/t), c1 = a*u + e2 (NTT) — prime 별 kernel (single-prime 판은 이 함수를 k = 1 로 부른다).
    let mut c0 = Vec::with_capacity(k);
    let mut c1 = Vec::with_capacity(k);
    for (i, tab) in params.ntt_tables().iter().enumerate() {
        let (r0, r1) = crate::kernel::encrypt_row(
            &u_signed,
            &e1_signed,
            &e2_signed,
            m_coeff,
            &fix,
            params.t,
            params.delta_rns[i],
            &pk_b[i],
            &pk_a[i],
            tab,
        );
        c0.push(r0);
        c1.push(r1);
    }
    Ok([c0, c1])
}

#[cfg(test)]
mod tests {
    use super::*;
    use lattice_math::rns_poly::RnsPoly;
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
        c0.ntt_inverse_assign(p.ntt_tables());
        let q0 = p.basis.primes()[0];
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
