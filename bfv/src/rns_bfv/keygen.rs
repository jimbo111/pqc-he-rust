//! Multi-prime BFV keygen.

use lattice_math::rns_poly::RnsPoly;
use lattice_math::rns::RnsBasis;
use lattice_math::sampler::{sample_cbd_signed, sample_uniform_poly, signed_to_mod};
use rand_core::{CryptoRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::params::RnsBfvParams;
use crate::error::{check_rows, Error};

extern crate alloc;

/// Multi-prime BFV 비밀키 — sparse ternary `s`, RNS 표현 (coefficient + NTT cache). Drop 시 zeroize.
/// `Debug` 는 redacted (REVIEW R-08).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RnsSecretKey {
    /// Coefficient-domain ternary key (mod q_i per prime).
    pub s_coeff: RnsPoly,
    /// NTT-domain cache.
    pub s_ntt: RnsPoly,
}

impl core::fmt::Debug for RnsSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RnsSecretKey(<redacted>)")
    }
}

/// Multi-prime BFV 공개키 `(b, a)` — 둘 다 RNS NTT 도메인.
#[derive(Clone, Debug)]
pub struct RnsPublicKey {
    /// b = -(a·s) + e.
    pub b_ntt: RnsPoly,
    /// a ← U(R_Q).
    pub a_ntt: RnsPoly,
}

impl RnsPublicKey {
    /// 모양·범위 검증 (BFV-3): `b`, `a` 둘 다 `params.k()` 행 × N, residue `< q_i`.
    pub fn validate(&self, params: &RnsBfvParams) -> Result<(), Error> {
        check_rows("public key b", &self.b_ntt.residues, &params.basis.primes, params.n)?;
        check_rows("public key a", &self.a_ntt.residues, &params.basis.primes, params.n)
    }
}

impl RnsSecretKey {
    /// 이 params (level) 의 키인지 — **행 수와 길이만** 본다 (값은 secret 이라 분기하지 않는다).
    /// 다른 level 의 키로 복호하면 이전엔 `RnsPoly` 의 assert 가 panic 했다.
    pub(crate) fn check_shape(&self, params: &RnsBfvParams) -> Result<(), Error> {
        for poly in [&self.s_coeff, &self.s_ntt] {
            if poly.residues.len() != params.k() {
                return Err(Error::Level { what: "secret key", expected: params.k(), got: poly.residues.len() });
            }
            if let Some(row) = poly.residues.iter().find(|r| r.len() != params.n) {
                return Err(Error::Dimension { what: "secret key", expected: params.n, got: row.len() });
            }
        }
        Ok(())
    }
}

/// signed 작은 계수 → 각 prime residue (branchless). `|x| < min q_i` 는 params 가 보장.
pub(crate) fn signed_to_rns(x: &[i64], basis: &RnsBasis) -> RnsPoly {
    RnsPoly {
        residues: basis.primes.iter().map(|&q| x.iter().map(|&v| signed_to_mod(v, q)).collect()).collect(),
    }
}

/// BFV keygen (multi-prime).
pub fn keygen<R: RngCore + CryptoRng>(rng: &mut R, params: &RnsBfvParams) -> (RnsSecretKey, RnsPublicKey) {
    let n = params.n;
    let k = params.k();
    let basis = &params.basis;

    // 1. s ← params.secret_dist, signed → 각 prime 으로 branchless 매핑 (REVIEW R-09).
    //    이전엔 가장 작은 prime 기준으로 뽑은 뒤 `match` 로 secret 값에 분기했다.
    let s_signed = params.secret_dist.sample_signed(rng, n);
    let s_coeff = signed_to_rns(&s_signed, basis);
    let mut s_ntt = s_coeff.clone(); // s_coeff·s_ntt 는 RnsSecretKey 로 이동 → ZeroizeOnDrop
    s_ntt.ntt_forward_assign(&params.ntt_tables);

    // 2. a ← uniform R_Q, per-prime
    let mut a_ntt_residues = vec![vec![0u64; n]; k];
    for (i, &q) in basis.primes.iter().enumerate() {
        a_ntt_residues[i] = sample_uniform_poly(rng, n, q);
    }
    let a_ntt_coeff = RnsPoly { residues: a_ntt_residues };
    let mut a_ntt = a_ntt_coeff;
    a_ntt.ntt_forward_assign(&params.ntt_tables);

    // 3. e ← CBD error. e 노출 = s 노출 (b = −a·s + e) → drop 시 zeroize (REVIEW R-07).
    let e_signed = Zeroizing::new(sample_cbd_signed(rng, n, params.cbd_eta));
    let mut e_ntt = Zeroizing::new(signed_to_rns(&e_signed, basis));
    e_ntt.ntt_forward_assign(&params.ntt_tables);

    // 4. b = -(a*s) + e (per-prime NTT pointwise)
    let mut b_ntt = a_ntt.clone();
    b_ntt.pointwise_mul_assign(&s_ntt, basis); // a*s
    b_ntt.neg_assign(basis); // -a*s
    b_ntt.add_assign(&e_ntt, basis); // -a*s + e

    (RnsSecretKey { s_coeff, s_ntt }, RnsPublicKey { b_ntt, a_ntt })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn test_params() -> RnsBfvParams {
        RnsBfvParams::new_auto_psi(4, vec![17, 41], 8, crate::SecretDist::UniformTernary, 1)
    }

    #[test]
    fn secret_key_debug_is_redacted() {
        let mut rng = ChaCha20Rng::from_seed([2u8; 32]);
        let (sk, _) = keygen(&mut rng, &test_params());
        assert_eq!(format!("{:?}", sk), "RnsSecretKey(<redacted>)");
    }

    #[test]
    fn keygen_produces_correct_sizes() {
        let params = test_params();
        let mut rng = ChaCha20Rng::from_seed([0; 32]);
        let (sk, pk) = keygen(&mut rng, &params);
        assert_eq!(sk.s_coeff.n(), 4);
        assert_eq!(sk.s_coeff.k(), 2);
        assert_eq!(pk.b_ntt.n(), 4);
        assert_eq!(pk.a_ntt.k(), 2);
    }

    #[test]
    fn pk_b_plus_as_is_small() {
        let params = test_params();
        let mut rng = ChaCha20Rng::from_seed([0xAA; 32]);
        let (sk, pk) = keygen(&mut rng, &params);

        // Compute (b + a*s) in NTT, then INTT, then check small.
        let mut t = pk.b_ntt.clone();
        let mut as_term = pk.a_ntt.clone();
        as_term.pointwise_mul_assign(&sk.s_ntt, &params.basis);
        t.add_assign(&as_term, &params.basis);
        t.ntt_inverse_assign(&params.ntt_tables);
        // After inverse, each prime's residues represent e mod q_i.
        // The smallest prime should have e in [-η, η] range (centered).
        let q0 = params.basis.primes[0];
        for j in 0..params.n {
            let v = t.residues[0][j];
            // Centered: |v| ≤ η, so v ∈ [0, η] ∪ [q-η, q-1]
            let abs = if v > q0 / 2 { q0 - v } else { v };
            assert!(abs <= params.cbd_eta as u64, "noise too big: {}", abs);
        }
    }
}
