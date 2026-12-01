//! Homomorphic operations — HomAdd, HomMul.
//!
//! - **HomAdd**: pointwise add in NTT domain. Output: same-dim ciphertext.
//! - **HomMul**: tensor product → 3-component ciphertext + `(t/q)` scale-down. single prime 을 k = 1 RNS 로
//!   보고 HPS ([`crate::rns_bfv::hps`]) 를 그대로 쓴다 — O(N log N), q 크기 bound 없음 (REVIEW R-26).
//!   이전 lifted-i128 O(N²) 구현은 테스트의 bit-exact 참조로만 남는다.
//!
//! ⚠️ HomMul output 은 3-component. Phase 8 relinearization 으로 2 로 축소.

use alloc::vec;
use alloc::vec::Vec;
use lattice_math::rns_poly::RnsPoly;

use crate::ciphertext::Ciphertext;
use crate::error::Error;
use crate::params::BfvParams;

extern crate alloc;

/// Homomorphic addition. Same-dim → same-dim. Operands can have differing dims (pad shorter).
///
/// 입력이 [`Ciphertext::validate`] 를 통과하지 못하면 panic — `Result` 판은 [`try_hom_add`].
pub fn hom_add(params: &BfvParams, a: &Ciphertext, b: &Ciphertext) -> Ciphertext {
    try_hom_add(params, a, b).unwrap_or_else(|e| panic!("bfv::hom_add: {e}"))
}

/// [`hom_add`] 의 `Result` 판 (BFV-3). residue ≥ q 인 입력은 이전에 release 빌드에서 panic 없이 q 이상인
/// residue 를 그대로 내보냈다 (이후 연산이 조용히 틀림) — 이제 [`Error::ResidueOutOfRange`].
pub fn try_hom_add(params: &BfvParams, a: &Ciphertext, b: &Ciphertext) -> Result<Ciphertext, Error> {
    a.validate(params)?;
    b.validate(params)?;
    let max_dim = a.dim().max(b.dim());
    let n = params.n;
    let m = &params.modulus;

    let mut out = Vec::with_capacity(max_dim);
    for i in 0..max_dim {
        let mut row = vec![0u64; n];
        for src in [a, b] {
            if let Some(c) = src.components_ntt.get(i) {
                for (r, &x) in row.iter_mut().zip(c) {
                    *r = m.add(*r, x);
                }
            }
        }
        out.push(row);
    }
    Ok(Ciphertext { components_ntt: out })
}

/// Homomorphic mult of two 2-component ciphertexts → 3-component result (HPS).
///
/// Output `c''` 은 `c''[0] + c''[1]·s + c''[2]·s² ≈ Δ · (m_1 · m_2)`.
/// Decrypt 는 이미 3-component 지원 (loop 1..dim).
///
/// 입력이 2 성분이 아니거나 [`Ciphertext::validate`] 를 통과하지 못하면 panic — `Result` 판은 [`try_hom_mul`].
pub fn hom_mul(params: &BfvParams, a: &Ciphertext, b: &Ciphertext) -> Ciphertext {
    try_hom_mul(params, a, b).unwrap_or_else(|e| panic!("bfv::hom_mul: {e}"))
}

/// [`hom_mul`] 의 `Result` 판 (BFV-3): 두 입력 모두 정확히 2 성분 ([`Error::ComponentCount`]) + 모양·범위.
pub fn try_hom_mul(params: &BfvParams, a: &Ciphertext, b: &Ciphertext) -> Result<Ciphertext, Error> {
    a.validate_dim(params, 2)?;
    b.validate_dim(params, 2)?;
    let wrap = |c: &[u64]| RnsPoly::from_residues(vec![c.to_vec()]);
    let (a0, a1, b0, b1) = (
        wrap(&a.components_ntt[0]),
        wrap(&a.components_ntt[1]),
        wrap(&b.components_ntt[0]),
        wrap(&b.components_ntt[1]),
    );
    let out = params.hps.hom_mul(core::slice::from_ref(&*params.ntt), [&a0, &a1], [&b0, &b1]);
    Ok(Ciphertext { components_ntt: out.into_iter().map(|p| p.residues.into_iter().next().expect("k = 1")).collect() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decrypt::decrypt;
    use crate::encrypt::encrypt;
    use crate::keygen::keygen;
    use lattice_math::ntt::{ntt_forward, ntt_inverse};
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    /// 이전 lifted-i128 O(N²) tensor — HPS 판과의 bit-exact 비교용 참조.
    ///
    /// Output `c''` 은 `c''[0] + c''[1]·s + c''[2]·s² ≈ Δ · (m_1 · m_2)`.
    /// Decrypt 는 이미 3-component 지원 (loop 1..dim).
    ///
    /// 계수를 **centered** `(−q/2, q/2]` 로 i128 lift (RNS 판과 동일). 이전 uncentered `[0, q)`
    /// lift 는 tensor 값을 ~4 배 키워 bound 를 낭비했다 (REVIEW R-29).
    ///
    /// **Bound**: `|x| ≤ q/2` → `|d_1| ≤ N·q²/2`, `t·d_1 ± q/2` 가 i128 에 들어가야 함
    /// → `t·N·q² + q < 2^128` 를 assert (silent wrap 방지).
    fn hom_mul_lifted_reference(params: &BfvParams, a: &Ciphertext, b: &Ciphertext) -> Ciphertext {
        assert_eq!(a.dim(), 2, "HomMul requires 2-component inputs");
        assert_eq!(b.dim(), 2);
        assert_eq!(a.n(), params.n);
        assert_eq!(b.n(), params.n);

        let n = params.n;
        let bound_ok = (params.t as u128)
            .checked_mul(n as u128)
            .and_then(|x| x.checked_mul(params.q as u128))
            .and_then(|x| x.checked_mul(params.q as u128))
            .and_then(|x| x.checked_add(params.q as u128))
            .is_some();
        assert!(
            bound_ok,
            "hom_mul: t·N·q² + q must be < 2^128 for the lifted-i128 tensor (t={}, N={}, q={})",
            params.t, n, params.q
        );
        let q = params.q as i128;
        let t = params.t as i128;
        let modulus = &params.modulus;

        // 1. INTT to coeff domain, centered lift to (−q/2, q/2].
        let half = params.q / 2;
        let intt = |c_ntt: &[u64]| -> Vec<i128> {
            let mut tmp = c_ntt.to_vec();
            ntt_inverse(&mut tmp, &params.ntt);
            tmp.into_iter()
                .map(|c| if c > half { c as i128 - q } else { c as i128 })
                .collect()
        };
        let a0 = intt(&a.components_ntt[0]);
        let a1 = intt(&a.components_ntt[1]);
        let b0 = intt(&b.components_ntt[0]);
        let b1 = intt(&b.components_ntt[1]);

        // 2. Tensor product, lifted to i128 (handles negacyclic sign + accumulation).
        // d[0] = a0*b0, d[1] = a0*b1 + a1*b0, d[2] = a1*b1.
        // For X^N=-1, coefficients at index k = i+j ≥ n get negated and placed at k-n.
        let mut d0 = vec![0i128; n];
        let mut d1 = vec![0i128; n];
        let mut d2 = vec![0i128; n];

        for i in 0..n {
            for j in 0..n {
                let k = i + j;
                let (kk, sign): (usize, i128) = if k < n { (k, 1) } else { (k - n, -1) };
                let (a0_i, a1_i, b0_j, b1_j) = (a0[i], a1[i], b0[j], b1[j]);
                // bound assert 가 overflow 불가를 보장 → 일반 산술 (debug 에선 overflow 시 panic).
                d0[kk] += sign * a0_i * b0_j;
                d1[kk] += sign * (a0_i * b1_j + a1_i * b0_j);
                d2[kk] += sign * a1_i * b1_j;
            }
        }

        // 3. Scale-down: c_i = round(t·d_i / q) mod q. d_i is signed; q is positive.
        let scale_round = |x: i128| -> u64 {
            // round(t*x / q) — rounded division.
            let prod = t * x;
            let half_q = q / 2;
            let scaled = if prod >= 0 {
                (prod + half_q) / q
            } else {
                (prod - half_q) / q
            };
            let scaled_mod = ((scaled % q) + q) % q;
            scaled_mod as u64
        };
        let mut c0: Vec<u64> = d0.iter().map(|&x| scale_round(x)).collect();
        let mut c1: Vec<u64> = d1.iter().map(|&x| scale_round(x)).collect();
        let mut c2: Vec<u64> = d2.iter().map(|&x| scale_round(x)).collect();
        let _ = modulus; // silence unused warning at this scope

        // 4. NTT back.
        ntt_forward(&mut c0, &params.ntt);
        ntt_forward(&mut c1, &params.ntt);
        ntt_forward(&mut c2, &params.ntt);

        Ciphertext { components_ntt: vec![c0, c1, c2] }
    }

    #[test]
    fn hom_add_basic_n4() {
        let params = BfvParams::toy_n4();
        let mut rng = ChaCha20Rng::from_seed([0x11; 32]);
        let (sk, pk) = keygen(&mut rng, &params);

        let m1 = vec![1u64, 2, 3, 4];
        let m2 = vec![0u64, 5, 1, 2];
        let ct1 = encrypt(&mut rng, &params, &pk, &m1);
        let ct2 = encrypt(&mut rng, &params, &pk, &m2);
        let ct_sum = hom_add(&params, &ct1, &ct2);

        let dec = decrypt(&params, &sk, &ct_sum);
        // (1+0, 2+5, 3+1, 4+2) mod t=8 = (1, 7, 4, 6)
        assert_eq!(dec, vec![1, 7, 4, 6]);
    }

    #[test]
    fn hom_add_with_wraparound() {
        let params = BfvParams::toy_n4();
        let mut rng = ChaCha20Rng::from_seed([0x22; 32]);
        let (sk, pk) = keygen(&mut rng, &params);

        let m1 = vec![7u64, 7, 7, 7];
        let m2 = vec![5u64, 5, 5, 5];
        let ct1 = encrypt(&mut rng, &params, &pk, &m1);
        let ct2 = encrypt(&mut rng, &params, &pk, &m2);
        let ct_sum = hom_add(&params, &ct1, &ct2);

        let dec = decrypt(&params, &sk, &ct_sum);
        // 7+5=12 mod 8 = 4
        assert_eq!(dec, vec![4, 4, 4, 4]);
    }

    #[test]
    fn hom_mul_zero_times_anything() {
        let params = BfvParams::toy_n4();
        let mut rng = ChaCha20Rng::from_seed([0x33; 32]);
        let (sk, pk) = keygen(&mut rng, &params);

        let m1 = vec![0u64; 4];
        let m2 = vec![3, 1, 4, 1];
        let ct1 = encrypt(&mut rng, &params, &pk, &m1);
        let ct2 = encrypt(&mut rng, &params, &pk, &m2);
        let ct_prod = hom_mul(&params, &ct1, &ct2);

        let dec = decrypt(&params, &sk, &ct_prod);
        assert_eq!(dec, vec![0, 0, 0, 0]);
    }

    #[test]
    fn hom_mul_constant_by_constant() {
        let params = BfvParams::toy_n4();
        let mut rng = ChaCha20Rng::from_seed([0x44; 32]);
        let (sk, pk) = keygen(&mut rng, &params);

        // m1 = 2 (constant), m2 = 3 (constant) → 6.
        let m1 = vec![2u64, 0, 0, 0];
        let m2 = vec![3u64, 0, 0, 0];
        let ct1 = encrypt(&mut rng, &params, &pk, &m1);
        let ct2 = encrypt(&mut rng, &params, &pk, &m2);
        let ct_prod = hom_mul(&params, &ct1, &ct2);

        let dec = decrypt(&params, &sk, &ct_prod);
        assert_eq!(dec, vec![6, 0, 0, 0]);
    }

    #[test]
    fn hom_mul_poly_times_poly_n4() {
        let params = BfvParams::toy_n4();
        let mut rng = ChaCha20Rng::from_seed([0x55; 32]);
        let (sk, pk) = keygen(&mut rng, &params);

        // m1 = 1 + X, m2 = 1 - X (in plaintext mod t=8 space, -1 = 7).
        // (1+X)(1-X) = 1 - X² mod (X^4+1) = (1, 0, -1, 0) = (1, 0, 7, 0) mod 8.
        let m1 = vec![1u64, 1, 0, 0];
        let m2 = vec![1u64, 7, 0, 0]; // 7 ≡ -1 mod 8
        let ct1 = encrypt(&mut rng, &params, &pk, &m1);
        let ct2 = encrypt(&mut rng, &params, &pk, &m2);
        let ct_prod = hom_mul(&params, &ct1, &ct2);

        let dec = decrypt(&params, &sk, &ct_prod);
        assert_eq!(dec, vec![1, 0, 7, 0]);
    }

    #[test]
    fn hom_mul_x_times_x3_wraparound() {
        let params = BfvParams::toy_n4();
        let mut rng = ChaCha20Rng::from_seed([0x66; 32]);
        let (sk, pk) = keygen(&mut rng, &params);

        // X · X³ = X^4 = -1 in R_q. plaintext mod 8: 7.
        let m1 = vec![0u64, 1, 0, 0];
        let m2 = vec![0u64, 0, 0, 1];
        let ct1 = encrypt(&mut rng, &params, &pk, &m1);
        let ct2 = encrypt(&mut rng, &params, &pk, &m2);
        let ct_prod = hom_mul(&params, &ct1, &ct2);

        let dec = decrypt(&params, &sk, &ct_prod);
        assert_eq!(dec, vec![7, 0, 0, 0]);
    }

    #[test]
    fn hom_mul_random_correctness_n4() {
        use lattice_math::mod_arith::Modulus;
        use lattice_math::poly::Poly;

        let params = BfvParams::toy_n4();
        let plain_mod = Modulus::new(params.t);
        let mut rng = ChaCha20Rng::from_seed([0x77; 32]);
        let (sk, pk) = keygen(&mut rng, &params);

        let mut seed = 0x1234_5678u64;
        for _ in 0..20 {
            let mut m1 = vec![0u64; 4];
            let mut m2 = vec![0u64; 4];
            for c in m1.iter_mut() {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *c = (seed >> 17) % params.t;
            }
            for c in m2.iter_mut() {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *c = (seed >> 17) % params.t;
            }
            // expected = schoolbook negacyclic mul in mod t
            let expected = Poly::from_coeffs(m1.clone())
                .mul_schoolbook(&Poly::from_coeffs(m2.clone()), &plain_mod);
            let ct1 = encrypt(&mut rng, &params, &pk, &m1);
            let ct2 = encrypt(&mut rng, &params, &pk, &m2);
            let ct_prod = hom_mul(&params, &ct1, &ct2);
            let dec = decrypt(&params, &sk, &ct_prod);
            assert_eq!(
                dec, expected.coeffs,
                "HomMul mismatch: m1={:?}, m2={:?}, expected={:?}, got={:?}",
                m1, m2, expected.coeffs, dec
            );
        }
    }

    /// HPS (k = 1) 와 이전 lifted-i128 경로가 bit-exact.
    #[test]
    fn hps_matches_lifted_reference_single_prime() {
        for p in [BfvParams::toy_n4(), BfvParams::toy_n1024(), BfvParams::toy_n1024_q50()] {
            let mut rng = ChaCha20Rng::from_seed([p.n as u8 ^ 0x3C; 32]);
            let (_sk, pk) = keygen(&mut rng, &p);
            for trial in 0..3u64 {
                let m1: Vec<u64> = (0..p.n as u64).map(|i| (i * 5 + trial) % p.t).collect();
                let m2: Vec<u64> = (0..p.n as u64).map(|i| (i + 2 * trial) % p.t).collect();
                let c1 = encrypt(&mut rng, &p, &pk, &m1);
                let c2 = encrypt(&mut rng, &p, &pk, &m2);
                assert_eq!(
                    hom_mul(&p, &c1, &c2).components_ntt,
                    hom_mul_lifted_reference(&p, &c1, &c2).components_ntt,
                    "n={} trial={trial}",
                    p.n
                );
            }
        }
    }
}
