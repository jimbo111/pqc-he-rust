//! BFV key generation — sk (ternary), pk = (-a*s + e, a).
//!
//! sk 는 coefficient 도메인 (decrypt 직관성 위해), pk 는 NTT 도메인 (encrypt mul 빠르게).

use alloc::vec::Vec;
use lattice_math::ntt::ntt_forward;
use lattice_math::sampler::{sample_cbd_poly, sample_uniform_poly, signed_to_mod};
use rand_core::{CryptoRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{check_rows, Error};
use crate::params::BfvParams;

extern crate alloc;

/// 비밀키 — sparse ternary `s ∈ R_q` (coefficient domain) + cached NTT form.
///
/// `Debug` 는 수동 구현으로 계수를 출력하지 않는다 (REVIEW R-08 — derive 시 `{:?}` 로그에 s 전체 유출).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey {
    /// Coefficient-domain ternary key.
    pub s_coeff: Vec<u64>,
    /// NTT-domain cache for decryption fast path.
    pub s_ntt: Vec<u64>,
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

/// 공개키 — `(b_ntt, a_ntt)` 둘 다 NTT 도메인.
#[derive(Clone, Debug)]
pub struct PublicKey {
    /// b = -a*s + e (NTT domain).
    pub b_ntt: Vec<u64>,
    /// a = uniform random (NTT domain).
    pub a_ntt: Vec<u64>,
}

impl PublicKey {
    /// 모양·범위 검증 (BFV-3): `b`, `a` 둘 다 길이 N, residue `< q`.
    pub fn validate(&self, params: &BfvParams) -> Result<(), Error> {
        check_rows("public key b", core::slice::from_ref(&self.b_ntt), &[params.q], params.n)?;
        check_rows("public key a", core::slice::from_ref(&self.a_ntt), &[params.q], params.n)
    }
}

impl SecretKey {
    /// 이 params 로 만든 키인지 — **길이만** 본다 (값은 secret 이라 분기하지 않는다).
    pub(crate) fn check_shape(&self, params: &BfvParams) -> Result<(), Error> {
        for len in [self.s_coeff.len(), self.s_ntt.len()] {
            if len != params.n {
                return Err(Error::Dimension { what: "secret key", expected: params.n, got: len });
            }
        }
        Ok(())
    }
}

/// BFV keygen. Returns `(sk, pk)`.
pub fn keygen<R: RngCore + CryptoRng>(rng: &mut R, params: &BfvParams) -> (SecretKey, PublicKey) {
    let n = params.n;
    let m = &params.modulus;

    // 1. s ← params.secret_dist (기본 uniform ternary, CT). s_coeff / s_ntt 는 SecretKey 로 이동
    //    (ZeroizeOnDrop) — signed 중간값만 Zeroizing.
    let s_signed = params.secret_dist.sample_signed(rng, n);
    let s_coeff: Vec<u64> = s_signed.iter().map(|&x| signed_to_mod(x, params.q)).collect();
    let mut s_ntt = s_coeff.clone();
    ntt_forward(&mut s_ntt, &params.ntt);

    // 2. a ← uniform R_q
    let a_coeff = sample_uniform_poly(rng, n, params.q);
    let mut a_ntt = a_coeff.clone();
    ntt_forward(&mut a_ntt, &params.ntt);

    // 3. e ← CBD error
    // e 는 s 만큼 민감: b = −a·s + e 이므로 e 를 알면 NTT 도메인에서 s = (e − b)/a.
    // → drop 시 zeroize (REVIEW R-07).
    let mut e_ntt = Zeroizing::new(sample_cbd_poly(rng, n, params.cbd_eta, params.q));
    ntt_forward(&mut e_ntt, &params.ntt);

    // 4. b = -a*s + e (NTT domain pointwise)
    let mut b_ntt = vec![0u64; n];
    for i in 0..n {
        // -(a*s) + e
        let as_term = m.mul(a_ntt[i], s_ntt[i]);
        let neg = m.neg(as_term);
        b_ntt[i] = m.add(neg, e_ntt[i]);
    }

    (SecretKey { s_coeff, s_ntt }, PublicKey { b_ntt, a_ntt })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn keygen_produces_correct_sizes() {
        let params = BfvParams::toy_n4();
        let mut rng = ChaCha20Rng::from_seed([0u8; 32]);
        let (sk, pk) = keygen(&mut rng, &params);
        assert_eq!(sk.s_coeff.len(), 4);
        assert_eq!(sk.s_ntt.len(), 4);
        assert_eq!(pk.b_ntt.len(), 4);
        assert_eq!(pk.a_ntt.len(), 4);
    }

    #[test]
    fn secret_key_debug_is_redacted() {
        let params = BfvParams::toy_n4();
        let mut rng = ChaCha20Rng::from_seed([1u8; 32]);
        let (sk, _) = keygen(&mut rng, &params);
        assert_eq!(format!("{:?}", sk), "SecretKey(<redacted>)");
    }

    #[test]
    fn sk_is_uniform_ternary_by_default() {
        let params = BfvParams::toy_n1024();
        assert_eq!(params.secret_dist, crate::SecretDist::UniformTernary);
        let mut rng = ChaCha20Rng::from_seed([0x33; 32]);
        let (sk, _) = keygen(&mut rng, &params);
        let q = params.q;
        assert!(sk.s_coeff.iter().all(|&c| c == 0 || c == 1 || c == q - 1));
        // 균등 ternary: 0 / 1 / −1 각 ≈ N/3 = 341 (σ ≈ 15) → ±6σ.
        for v in [0, 1, q - 1] {
            let k = sk.s_coeff.iter().filter(|&&c| c == v).count() as i64;
            assert!((k - 341).abs() < 90, "value {v}: {k}");
        }
    }

    #[test]
    fn sk_is_sparse_ternary_when_requested() {
        let mut params = BfvParams::toy_n1024();
        params.secret_dist = crate::SecretDist::SparseTernary(64);
        let mut rng = ChaCha20Rng::from_seed([0x34; 32]);
        let (sk, _) = keygen(&mut rng, &params);
        assert_eq!(sk.s_coeff.iter().filter(|&&c| c != 0).count(), 64);
        assert!(sk.s_coeff.iter().all(|&c| c == 0 || c == 1 || c == params.q - 1));
    }

    #[test]
    fn pk_relation_b_plus_as_is_small() {
        // b + a*s = e (small). Verify in coefficient domain after INTT.
        use lattice_math::ntt::ntt_inverse;
        let params = BfvParams::toy_n4();
        let mut rng = ChaCha20Rng::from_seed([0xAB; 32]);
        let (sk, pk) = keygen(&mut rng, &params);

        // Compute (b + a*s)_ntt
        let mut t: Vec<u64> = (0..params.n)
            .map(|i| params.modulus.add(pk.b_ntt[i], params.modulus.mul(pk.a_ntt[i], sk.s_ntt[i])))
            .collect();
        ntt_inverse(&mut t, &params.ntt);

        // |t|_∞ should be ≤ cbd_eta (since e ∈ [-η, η]).
        let max_abs: u64 = t.iter().map(|&c| {
            if c > params.q / 2 { params.q - c } else { c }
        }).max().unwrap();
        assert!(
            max_abs <= params.cbd_eta as u64,
            "(b + a*s) should equal small error e, got max_abs={}",
            max_abs
        );
    }
}
