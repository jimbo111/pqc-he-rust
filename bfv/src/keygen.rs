//! BFV key generation — sk (ternary), pk = (-a*s + e, a).
//!
//! sk 는 coefficient 도메인 (decrypt 직관성 위해), pk 는 NTT 도메인 (encrypt mul 빠르게).
//!
//! 키 생성 · 외부 키 검증은 k = 1 인 RNS 구현 ([`mod@crate::rns_bfv::keygen`]) 을 그대로 부른다 (REF-13) — 이 모듈은
//! single-prime 키 타입 (공개 API) 과 그 모양 검사만 갖는다.

use alloc::vec::Vec;
use rand_core::{CryptoRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{check_rows, Error};
use crate::kernel::only_row;
use crate::params::BfvParams;
use crate::rns_bfv::RnsSecretKey;

extern crate alloc;

/// 비밀키 — sparse ternary `s ∈ R_q` (coefficient domain) + cached NTT form.
///
/// `Debug` 는 수동 구현으로 계수를 출력하지 않는다 (REVIEW R-08 — derive 시 `{:?}` 로그에 s 전체 유출).
///
/// 필드는 비공개 (REF-7): `s_coeff` 와 그 NTT cache `s_ntt` 가 따로 `pub` 이면 한쪽만 바꿔 어긋나게 할 수 있다
/// (복호는 `s_ntt`, relin keygen 은 `s_ntt` — 조용히 다른 키). 외부 계수는 [`Self::from_coeffs`] 로만 들어온다.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey {
    /// Coefficient-domain ternary key.
    pub(crate) s_coeff: Vec<u64>,
    /// NTT-domain cache for decryption fast path.
    pub(crate) s_ntt: Vec<u64>,
    /// Modulus `q` of the params this key was made for (public).
    q: u64,
    /// ψ of those params — the NTT table `s_ntt` is relative to (public).
    psi: u64,
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

/// 공개키 — `(b_ntt, a_ntt)` 둘 다 NTT 도메인. 필드는 공개 (공개 데이터, 직렬화는 호출자 몫) — 외부에서 온 키는
/// [`PublicKey::validate`] 로 확인된다 (`encrypt` / `try_encrypt` 가 진입부에서 부른다).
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
        check_rows("public key b", core::slice::from_ref(&self.b_ntt), &[params.q()], params.n())?;
        check_rows("public key a", core::slice::from_ref(&self.a_ntt), &[params.q()], params.n())
    }
}

impl SecretKey {
    /// 외부 계수 (coefficient 도메인, mod q 의 ternary 표현 {0, 1, q − 1}) 로부터 생성. NTT cache 는 여기서
    /// 만든다. 길이 ≠ N → [`Error::Dimension`], ternary 가 아님 → [`Error::InvalidSecretKey`] (어느 계수가
    /// 틀렸는지는 알리지 않는다 — 전체를 훑은 뒤 결과 하나만 분기). 입력 벡터는 키로 이동하거나 zeroize 된다.
    pub fn from_coeffs(params: &BfvParams, coeffs: Vec<u64>) -> Result<Self, Error> {
        // k = 1 RNS 키의 검증 (길이, ternary — mask 산술) 과 NTT 를 그대로 쓴다 (REF-13). 입력 벡터는 그쪽에서
        // `Zeroizing` 으로 감싸진다.
        RnsSecretKey::from_coeff_residues(params.rns(), alloc::vec![coeffs]).map(|sk| Self::from_rns(params, sk))
    }

    /// k = 1 RNS 비밀키의 두 행 (계수 · NTT) 을 옮겨 담는다 — 복사 없음. 비워진 RNS 키는 여기서 drop 된다.
    /// `params` = the params `sk` was made for.
    fn from_rns(params: &BfvParams, sk: RnsSecretKey) -> Self {
        let (s_coeff, s_ntt) = sk.into_single_rows();
        SecretKey { s_coeff, s_ntt, q: params.q(), psi: params.psi() }
    }

    /// coefficient 도메인 계수의 사본 (mod q 의 ternary 표현) — drop 시 zeroize. 직렬화 / 외부 oracle 용.
    pub fn coeffs(&self) -> Zeroizing<Vec<u64>> {
        Zeroizing::new(self.s_coeff.clone())
    }

    /// 이 params 로 만든 키인지 — 공개값 (길이 · q · ψ) 만 본다 (값은 secret 이라 분기하지 않는다).
    /// A key made for another `q` or another ψ of the same `N` would decrypt to garbage without an error.
    pub(crate) fn check_shape(&self, params: &BfvParams) -> Result<(), Error> {
        for len in [self.s_coeff.len(), self.s_ntt.len()] {
            if len != params.n() {
                return Err(Error::Dimension { what: "secret key", expected: params.n(), got: len });
            }
        }
        if self.q != params.q() || self.psi != params.psi() {
            return Err(Error::KeyMismatch("secret key was made for a different modulus or NTT root"));
        }
        Ok(())
    }
}

/// BFV keygen. Returns `(sk, pk)`.
pub fn keygen<R: RngCore + CryptoRng>(rng: &mut R, params: &BfvParams) -> (SecretKey, PublicKey) {
    // k = 1 RNS keygen 그대로 (REF-13): 표본 (`s`, `a`, `e`) 과 RNG 순서, `e` 의 zeroize 는 그쪽 본체가 한다.
    // 키의 행은 single-prime 타입으로 옮긴다 (복사 없음; `SecretKey` 도 `ZeroizeOnDrop`).
    let (sk, pk) = crate::rns_bfv::keygen(rng, params.rns());
    let pk = PublicKey { b_ntt: only_row(pk.b_ntt.residues), a_ntt: only_row(pk.a_ntt.residues) };
    (SecretKey::from_rns(params, sk), pk)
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
        assert_eq!(params.secret_dist(), crate::SecretDist::UniformTernary);
        let mut rng = ChaCha20Rng::from_seed([0x33; 32]);
        let (sk, _) = keygen(&mut rng, &params);
        let q = params.q();
        assert!(sk.s_coeff.iter().all(|&c| c == 0 || c == 1 || c == q - 1));
        // 균등 ternary: 0 / 1 / −1 각 ≈ N/3 = 341 (σ ≈ 15) → ±6σ.
        for v in [0, 1, q - 1] {
            let k = sk.s_coeff.iter().filter(|&&c| c == v).count() as i64;
            assert!((k - 341).abs() < 90, "value {v}: {k}");
        }
    }

    /// REF-6 / REF-7: 필드를 직접 고치는 대신 검증하는 경로만 남았다.
    #[test]
    fn with_secret_dist_revalidates_and_from_coeffs_checks_the_key() {
        use crate::error::{Error, ParamError};
        use crate::SecretDist::{SparseTernary, UniformTernary};
        let p = BfvParams::toy_n1024();
        // 이전: `params.secret_dist() = SparseTernary(1025)` 가 컴파일됐고 keygen 이 sampler 안에서 panic / 오동작.
        for h in [0usize, 63, 1025] {
            assert_eq!(p.clone().with_secret_dist(SparseTernary(h)).err(), Some(ParamError::SparseWeight(h)));
        }
        let sparse = p.clone().with_secret_dist(SparseTernary(64)).unwrap();
        assert_eq!((sparse.secret_dist(), sparse.security_level()), (SparseTernary(64), None));
        assert_eq!(sparse.with_secret_dist(UniformTernary).unwrap().security_level(), Some(256));
        assert_eq!((p.n(), p.q(), p.t(), p.delta(), p.cbd_eta()), (1024, 12289, 2, 6144, 21));
        assert_eq!((p.modulus().q(), p.ntt_tables().n()), (12289, 1024));

        // from_coeffs ↔ coeffs round trip: 같은 키 (같은 복호).
        let mut rng = ChaCha20Rng::from_seed([0x35; 32]);
        let (sk, pk) = keygen(&mut rng, &p);
        let rebuilt = SecretKey::from_coeffs(&p, sk.coeffs().to_vec()).unwrap();
        assert_eq!((&rebuilt.s_coeff, &rebuilt.s_ntt), (&sk.s_coeff, &sk.s_ntt));
        let m: Vec<u64> = (0..1024u64).map(|i| i & 1).collect();
        let ct = crate::encrypt::try_encrypt(&mut rng, &p, &pk, &m).unwrap();
        assert_eq!(crate::decrypt::try_decrypt(&p, &rebuilt, &ct).unwrap(), m);
        // ternary 가 아닌 값 / 길이.
        for bad in [2u64, 12287, 12289, u64::MAX] {
            let mut c = sk.coeffs().to_vec();
            c[1023] = bad;
            assert_eq!(SecretKey::from_coeffs(&p, c).err(), Some(Error::InvalidSecretKey), "coefficient {bad}");
        }
        assert_eq!(
            SecretKey::from_coeffs(&p, vec![0; 1023]).err(),
            Some(Error::Dimension { what: "secret key", expected: 1024, got: 1023 })
        );
        assert!(SecretKey::from_coeffs(&p, vec![12288; 1024]).is_ok(), "all −1 is ternary");
    }

    #[test]
    fn sk_is_sparse_ternary_when_requested() {
        let params = BfvParams::toy_n1024().with_secret_dist(crate::SecretDist::SparseTernary(64)).unwrap();
        let mut rng = ChaCha20Rng::from_seed([0x34; 32]);
        let (sk, _) = keygen(&mut rng, &params);
        assert_eq!(sk.s_coeff.iter().filter(|&&c| c != 0).count(), 64);
        assert!(sk.s_coeff.iter().all(|&c| c == 0 || c == 1 || c == params.q() - 1));
    }

    #[test]
    fn pk_relation_b_plus_as_is_small() {
        // b + a*s = e (small). Verify in coefficient domain after INTT.
        use lattice_math::ntt::ntt_inverse;
        let params = BfvParams::toy_n4();
        let mut rng = ChaCha20Rng::from_seed([0xAB; 32]);
        let (sk, pk) = keygen(&mut rng, &params);

        // Compute (b + a*s)_ntt
        let mut t: Vec<u64> = (0..params.n())
            .map(|i| params.modulus().add(pk.b_ntt[i], params.modulus().mul(pk.a_ntt[i], sk.s_ntt[i])))
            .collect();
        ntt_inverse(&mut t, params.ntt_tables());

        // |t|_∞ should be ≤ cbd_eta (since e ∈ [-η, η]).
        let max_abs: u64 = t.iter().map(|&c| {
            if c > params.q() / 2 { params.q() - c } else { c }
        }).max().unwrap();
        assert!(
            max_abs <= params.cbd_eta() as u64,
            "(b + a*s) should equal small error e, got max_abs={}",
            max_abs
        );
    }
}
