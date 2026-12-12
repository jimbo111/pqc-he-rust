//! Relinearization — 3-component ciphertext → 2-component via key switching.
//!
//! Gadget decomposition with base `T = 2^w` reduces `c_2 · s²` term via:
//! - Decompose `c_2 = Σ c_2_i · T^i` (digit i ∈ [0, T))
//! - Pre-shared `rk_i = (-(a_i · s) + e_i + T^i · s², a_i)`
//! - Sum gives `c_2 · s² + (noise ≈ k · σ · T)`
//!
//! 단일-prime variant. Multi-prime RNS gadget 는 후속 (HPS).

use alloc::vec;
use alloc::vec::Vec;
use lattice_math::ntt::{ntt_forward, ntt_inverse};
use lattice_math::sampler::{sample_uniform_poly, signed_to_mod};
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::ciphertext::Ciphertext;
use crate::error::{check_rows, Error};
use crate::keygen::SecretKey;
use crate::params::BfvParams;

extern crate alloc;

/// Relin key — `k` gadget components, each `(b_ntt, a_ntt)`.
///
/// 필드는 비공개 (BFV-3): 이전엔 `base_bits` / `k` 가 `pub` 이라 `relinearize` 가 검증 없이 믿었다
/// (`base_bits = 64` → shift overflow, `k > keys.len()` → index panic). 만드는 길은 [`keygen_relin`] 과, 외부에서
/// 받은 키를 검증하는 [`RelinKey::try_from_parts`] 둘뿐이다. `Debug` 는 모양만 출력한다.
#[derive(Clone)]
pub struct RelinKey {
    /// `(b_i, a_i)` for i ∈ [0, k).
    keys: Vec<(Vec<u64>, Vec<u64>)>,
    /// `T = 2^base_bits` — decomposition base.
    base_bits: u32,
    /// Modulus `q` of the params this key was made for.
    q: u64,
    /// ψ of those params — the NTT table the residues are relative to.
    psi: u64,
}

impl core::fmt::Debug for RelinKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RelinKey")
            .field("base_bits", &self.base_bits)
            .field("k", &self.keys.len())
            .field("n", &self.keys.first().map_or(0, |(b, _)| b.len()))
            .finish()
    }
}

impl RelinKey {
    /// gadget digit 수 `k = ⌈bits(q) / base_bits⌉`.
    fn digits(params: &BfvParams, base_bits: u32) -> usize {
        let q_bits = 64 - params.q().leading_zeros();
        (q_bits as usize).div_ceil(base_bits as usize)
    }

    /// 외부에서 받은 성분으로 생성 — [`Self::validate`] 를 통과해야 한다.
    pub fn try_from_parts(params: &BfvParams, base_bits: u32, keys: Vec<(Vec<u64>, Vec<u64>)>) -> Result<Self, Error> {
        let rk = Self { keys, base_bits, q: params.q(), psi: params.psi() };
        rk.validate(params)?;
        Ok(rk)
    }

    /// 검증 (BFV-3): `base_bits ∈ 1..=32`, 성분 수 = `⌈bits(q) / base_bits⌉` (digit 이 q 전체를 덮고 shift 가
    /// 64 bit 를 넘지 않음), 각 `(b_i, a_i)` 길이 N, residue `< q`.
    pub fn validate(&self, params: &BfvParams) -> Result<(), Error> {
        if self.q != params.q() || self.psi != params.psi() {
            return Err(Error::KeyMismatch("relin key was made for a different modulus or NTT root"));
        }
        if !(1..=32).contains(&self.base_bits) {
            return Err(Error::KeyMismatch("relin base_bits must be in 1..=32"));
        }
        let k = Self::digits(params, self.base_bits);
        if self.keys.len() != k {
            return Err(Error::Dimension { what: "relin key digits", expected: k, got: self.keys.len() });
        }
        for (b, a) in &self.keys {
            check_rows("relin key b", core::slice::from_ref(b), &[params.q()], params.n())?;
            check_rows("relin key a", core::slice::from_ref(a), &[params.q()], params.n())?;
        }
        Ok(())
    }

    /// Compatibility with `params` only (O(1)): same `q`, ψ and N. Every constructor runs
    /// [`Self::validate`] against the params whose `(q, ψ)` the key records and the fields are private,
    /// so shape and residue range are invariants of the type — operations do not rescan the residues
    /// (same split as `rns_bfv::relin::KeySwitchKey`).
    fn check_compat(&self, params: &BfvParams) -> Result<(), Error> {
        if self.q != params.q() || self.psi != params.psi() {
            return Err(Error::KeyMismatch("relin key was made for a different modulus or NTT root"));
        }
        let n = self.keys.first().map_or(0, |(b, _)| b.len());
        if n != params.n() {
            return Err(Error::Dimension { what: "relin key b", expected: params.n(), got: n });
        }
        Ok(())
    }

    /// `(b_i, a_i)` (NTT 도메인), i ∈ [0, k).
    pub fn keys(&self) -> &[(Vec<u64>, Vec<u64>)] {
        &self.keys
    }

    /// decomposition base `T = 2^base_bits`.
    pub fn base_bits(&self) -> u32 {
        self.base_bits
    }

    /// gadget digit 수 k.
    pub fn k(&self) -> usize {
        self.keys.len()
    }
}

/// Generate a relin key from `sk`. `base_bits ∉ 1..=32` 이거나 `sk` 가 다른 params 의 것이면 panic —
/// `Result` 판은 [`try_keygen_relin`].
#[deprecated(since = "0.2.0", note = "use try_keygen_relin: returns bfv::Error instead of panicking on invalid input")]
pub fn keygen_relin<R: RngCore + CryptoRng>(
    rng: &mut R,
    params: &BfvParams,
    sk: &SecretKey,
    base_bits: u32,
) -> RelinKey {
    try_keygen_relin(rng, params, sk, base_bits).unwrap_or_else(|e| panic!("bfv::keygen_relin: {e}"))
}

/// [`keygen_relin`] 의 `Result` 판.
pub fn try_keygen_relin<R: RngCore + CryptoRng>(
    rng: &mut R,
    params: &BfvParams,
    sk: &SecretKey,
    base_bits: u32,
) -> Result<RelinKey, Error> {
    if !(1..=32).contains(&base_bits) {
        return Err(Error::KeyMismatch("relin base_bits must be in 1..=32"));
    }
    sk.check_shape(params)?;
    let n = params.n();
    let m = params.modulus();
    let k = RelinKey::digits(params, base_bits);

    // s² in NTT domain.
    let s2_ntt: Zeroizing<Vec<u64>> = Zeroizing::new(sk.s_ntt.iter().map(|&s| m.mul(s, s)).collect());

    let mut keys = Vec::with_capacity(k);
    for i in 0..k {
        let mut a_ntt = sample_uniform_poly(rng, n, params.q());
        // e_i 노출 시 rk_i 에서 T^i·s² − a_i·s 를 얻음 → zeroize (REVIEW R-07).
        // params 의 오차 분포 (CBD / Gaussian) 로 signed 표본 → branchless mod q (CBD 는 이전 `sample_cbd_poly` 와
        // 같은 RNG 소비 · 같은 값).
        let e_signed = params.error_dist().sample_signed(rng, n);
        let mut e_ntt: Zeroizing<Vec<u64>> =
            Zeroizing::new(e_signed.iter().map(|&x| signed_to_mod(x, params.q())).collect());
        ntt_forward(&mut a_ntt, params.ntt_tables());
        ntt_forward(&mut e_ntt, params.ntt_tables());

        // T^i mod q
        let t_power = m.pow(1u64 << base_bits, i as u64);

        let mut b_ntt = vec![0u64; n];
        for j in 0..n {
            let as_term = m.mul(a_ntt[j], sk.s_ntt[j]);
            let neg_as = m.neg(as_term);
            let s2_scaled = m.mul(s2_ntt[j], t_power);
            b_ntt[j] = m.add(m.add(neg_as, e_ntt[j]), s2_scaled);
        }
        keys.push((b_ntt, a_ntt));
    }
    Ok(RelinKey { keys, base_bits, q: params.q(), psi: params.psi() })
}

/// Relinearize a 3-component ciphertext to 2-component. 입력이 3 성분이 아니거나 암호문 / 키가 검증을
/// 통과하지 못하면 panic — `Result` 판은 [`try_relinearize`].
#[deprecated(since = "0.2.0", note = "use try_relinearize: returns bfv::Error instead of panicking on invalid input")]
pub fn relinearize(params: &BfvParams, ct: &Ciphertext, rk: &RelinKey) -> Ciphertext {
    try_relinearize(params, ct, rk).unwrap_or_else(|e| panic!("bfv::relinearize: {e}"))
}

/// [`relinearize`] 의 `Result` 판 (BFV-3): 암호문은 정확히 3 성분 + [`Ciphertext::validate`], 키는 params 와의
/// 호환 (`q`, ψ, N — 다른 params 로 만든 키는 여기서 걸린다). The key's shape and residue range were
/// validated when it was built ([`RelinKey::validate`]) and are not rescanned per call.
pub fn try_relinearize(params: &BfvParams, ct: &Ciphertext, rk: &RelinKey) -> Result<Ciphertext, Error> {
    ct.validate_dim(params, 3)?;
    rk.check_compat(params)?;
    let n = params.n();
    let m = params.modulus();

    // INTT c2 (the s² coefficient) for digit decomposition.
    let mut c2_coeff = ct.components_ntt[2].clone();
    ntt_inverse(&mut c2_coeff, params.ntt_tables());

    let t_mask = (1u64 << rk.base_bits) - 1;

    let mut new_c0 = ct.components_ntt[0].clone();
    let mut new_c1 = ct.components_ntt[1].clone();

    for i in 0..rk.k() {
        let shift = (i as u32) * rk.base_bits;
        // Extract i-th digit of each coefficient.
        let mut digit_coeff = vec![0u64; n];
        for j in 0..n {
            digit_coeff[j] = (c2_coeff[j] >> shift) & t_mask;
        }
        let mut digit_ntt = digit_coeff;
        ntt_forward(&mut digit_ntt, params.ntt_tables());

        let (rk_b, rk_a) = &rk.keys[i];
        for j in 0..n {
            let b_term = m.mul(rk_b[j], digit_ntt[j]);
            new_c0[j] = m.add(new_c0[j], b_term);
            let a_term = m.mul(rk_a[j], digit_ntt[j]);
            new_c1[j] = m.add(new_c1[j], a_term);
        }
    }

    Ok(Ciphertext { components_ntt: vec![new_c0, new_c1] })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decrypt::try_decrypt;
    use crate::encrypt::try_encrypt;
    use crate::keygen::keygen;
    use crate::ops::try_hom_mul;
    use lattice_math::mod_arith::Modulus;
    use lattice_math::poly::Poly;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn relin_produces_two_components() {
        let params = BfvParams::toy_n4();
        let mut rng = ChaCha20Rng::from_seed([0xAA; 32]);
        let (sk, pk) = keygen(&mut rng, &params);
        let rk = try_keygen_relin(&mut rng, &params, &sk, 4).unwrap();

        let m1 = vec![2u64, 0, 0, 0];
        let m2 = vec![3u64, 0, 0, 0];
        let ct1 = try_encrypt(&mut rng, &params, &pk, &m1).unwrap();
        let ct2 = try_encrypt(&mut rng, &params, &pk, &m2).unwrap();
        let ct_prod = try_hom_mul(&params, &ct1, &ct2).unwrap();
        assert_eq!(ct_prod.dim(), 3);

        let ct_relin = try_relinearize(&params, &ct_prod, &rk).unwrap();
        assert_eq!(ct_relin.dim(), 2);
    }

    #[test]
    fn relin_preserves_plaintext_constant() {
        let params = BfvParams::toy_n4();
        let mut rng = ChaCha20Rng::from_seed([0xBB; 32]);
        let (sk, pk) = keygen(&mut rng, &params);
        let rk = try_keygen_relin(&mut rng, &params, &sk, 4).unwrap();

        let m1 = vec![2u64, 0, 0, 0];
        let m2 = vec![3u64, 0, 0, 0];
        let ct1 = try_encrypt(&mut rng, &params, &pk, &m1).unwrap();
        let ct2 = try_encrypt(&mut rng, &params, &pk, &m2).unwrap();
        let ct_mul = try_hom_mul(&params, &ct1, &ct2).unwrap();
        let ct_relin = try_relinearize(&params, &ct_mul, &rk).unwrap();

        let dec_no_relin = try_decrypt(&params, &sk, &ct_mul).unwrap();
        let dec_relin = try_decrypt(&params, &sk, &ct_relin).unwrap();
        assert_eq!(dec_no_relin, vec![6, 0, 0, 0]);
        assert_eq!(dec_relin, vec![6, 0, 0, 0]);
    }

    #[test]
    fn relin_preserves_random_n4() {
        let params = BfvParams::toy_n4();
        let plain_mod = Modulus::new(params.t());
        let mut rng = ChaCha20Rng::from_seed([0xCC; 32]);
        let (sk, pk) = keygen(&mut rng, &params);
        let rk = try_keygen_relin(&mut rng, &params, &sk, 4).unwrap();

        let mut seed = 0xDEADu64;
        for _ in 0..15 {
            let mut m1 = vec![0u64; 4];
            let mut m2 = vec![0u64; 4];
            for c in m1.iter_mut() {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *c = (seed >> 17) % params.t();
            }
            for c in m2.iter_mut() {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *c = (seed >> 17) % params.t();
            }
            let expected = Poly::from_coeffs(m1.clone())
                .mul_schoolbook(&Poly::from_coeffs(m2.clone()), &plain_mod);

            let ct1 = try_encrypt(&mut rng, &params, &pk, &m1).unwrap();
            let ct2 = try_encrypt(&mut rng, &params, &pk, &m2).unwrap();
            let ct_mul = try_hom_mul(&params, &ct1, &ct2).unwrap();
            let ct_relin = try_relinearize(&params, &ct_mul, &rk).unwrap();

            let dec_mul = try_decrypt(&params, &sk, &ct_mul).unwrap();
            let dec_relin = try_decrypt(&params, &sk, &ct_relin).unwrap();
            assert_eq!(dec_mul, expected.coeffs);
            assert_eq!(dec_relin, expected.coeffs);
        }
    }
}
