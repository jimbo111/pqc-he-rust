//! Multi-prime BFV homomorphic ops.
//!
//! - HomAdd: trivial RNS pointwise.
//! - HomMul: HPS ([`super::hps`]) — O(k'·N log N), Q 크기 제한 없음 (REVIEW R-22, R-26).

use alloc::vec::Vec;

use super::ciphertext::{validate_rows, CtRows, RnsCiphertext};
use super::params::RnsBfvParams;
use crate::error::{Error, MAX_CIPHERTEXT_COMPONENTS};

extern crate alloc;

/// HomAdd — per-prime pointwise (same dim) or padded with zeros (different dim).
///
/// 입력이 [`RnsCiphertext::validate`] 를 통과하지 못하면 panic — `Result` 판은 [`try_hom_add`].
#[deprecated(since = "0.2.0", note = "use try_hom_add: returns bfv::Error instead of panicking on invalid input")]
pub fn hom_add(params: &RnsBfvParams, a: &RnsCiphertext, b: &RnsCiphertext) -> RnsCiphertext {
    try_hom_add(params, a, b).unwrap_or_else(|e| panic!("rns_bfv::hom_add: {e}"))
}

/// [`hom_add`] 의 `Result` 판 (BFV-3). residue ≥ q_i 인 입력은 이전에 release 빌드에서 panic 없이 q_i 이상인
/// residue 를 그대로 내보냈다 (오염된 결과가 이후 연산으로 퍼짐) — 이제 [`Error::ResidueOutOfRange`].
pub fn try_hom_add(params: &RnsBfvParams, a: &RnsCiphertext, b: &RnsCiphertext) -> Result<RnsCiphertext, Error> {
    Ok(RnsCiphertext::from_rows(add_rows(params, a, b)?))
}

/// HomAdd 의 본체 — 검증 + 성분별 · prime 별 덧셈. 출력 `[성분][prime][계수]`. RNS 와 single-prime (k = 1 view)
/// 이 공유한다 (REF-13). 한쪽에만 있는 성분 (2 성분 + 3 성분) 은 그대로 복사된다 (0 을 더한 것과 같은 값).
pub(crate) fn add_rows(params: &RnsBfvParams, a: &impl CtRows, b: &impl CtRows) -> Result<Vec<Vec<Vec<u64>>>, Error> {
    validate_rows(a, params, 2, MAX_CIPHERTEXT_COMPONENTS)?;
    validate_rows(b, params, 2, MAX_CIPHERTEXT_COMPONENTS)?;
    let moduli = params.basis.moduli();
    Ok((0..a.dim().max(b.dim()))
        .map(|i| match (i < a.dim(), i < b.dim()) {
            (true, true) => a
                .rows(i)
                .iter()
                .zip(b.rows(i))
                .zip(moduli)
                .map(|((x, y), m)| x.iter().zip(y).map(|(&x, &y)| m.add(x, y)).collect())
                .collect(),
            (true, false) => a.rows(i).to_vec(),
            _ => b.rows(i).to_vec(),
        })
        .collect())
}

/// HomMul (2-comp × 2-comp → 3-comp) — HPS. 입력·출력 NTT 도메인.
///
/// 입력이 2 성분이 아니거나 [`RnsCiphertext::validate`] 를 통과하지 못하면 panic — `Result` 판은 [`try_hom_mul`].
#[deprecated(since = "0.2.0", note = "use try_hom_mul: returns bfv::Error instead of panicking on invalid input")]
pub fn hom_mul(params: &RnsBfvParams, a: &RnsCiphertext, b: &RnsCiphertext) -> RnsCiphertext {
    try_hom_mul(params, a, b).unwrap_or_else(|e| panic!("rns_bfv::hom_mul: {e}"))
}

/// [`hom_mul`] 의 `Result` 판 (BFV-3): 두 입력 모두 정확히 2 성분 ([`Error::ComponentCount`]) + 모양·범위.
/// 이전엔 첫 성분의 N 만 봐서 둘째 성분의 소수 개수가 다르면 HPS 안쪽에서 panic 했다.
pub fn try_hom_mul(params: &RnsBfvParams, a: &RnsCiphertext, b: &RnsCiphertext) -> Result<RnsCiphertext, Error> {
    Ok(RnsCiphertext::from_rows(mul_rows(params, a, b)?))
}

/// HomMul 의 본체 — 검증 (정확히 2 성분) + HPS. 출력 `[성분; 3][prime][계수]`. RNS 와 single-prime (k = 1 view)
/// 이 공유한다 (REF-13).
pub(crate) fn mul_rows(params: &RnsBfvParams, a: &impl CtRows, b: &impl CtRows) -> Result<[Vec<Vec<u64>>; 3], Error> {
    validate_rows(a, params, 2, 2)?;
    validate_rows(b, params, 2, 2)?;
    // 같은 암호문끼리 (`hom_mul(p, &ct, &ct)`) 면 HPS 가 확장을 한 번만 한다 (slice 주소 비교).
    Ok(params.hps.hom_mul_rows([a.rows(0), a.rows(1)], [b.rows(0), b.rows(1)]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lattice_math::rns_poly::RnsPoly;
    use crate::rns_bfv::decrypt::try_decrypt;
    use crate::rns_bfv::encrypt::try_encrypt;
    use crate::rns_bfv::keygen::keygen;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use alloc::vec;

    /// PERF-5: 같은 암호문끼리의 곱 (HPS 가 확장을 한 번만 하는 경로) 은 사본과의 곱과 bit-exact.
    #[test]
    fn squaring_fast_path_matches_the_general_path() {
        let p = RnsBfvParams::try_new_auto_psi(1024, vec![0x3FFFFFFFFC001, 0x3FFFFFFF000001], 257, crate::SecretDist::UniformTernary, 21).unwrap();
        let mut rng = ChaCha20Rng::from_seed([0x52; 32]);
        let (_, pk) = keygen(&mut rng, &p);
        let m: Vec<u64> = (0..p.n as u64).map(|i| (i * 5 + 1) % 257).collect();
        let ct = try_encrypt(&mut rng, &p, &pk, &m).unwrap();
        assert_eq!(try_hom_mul(&p, &ct, &ct).unwrap(), try_hom_mul(&p, &ct, &ct.clone()).unwrap());
    }

    /// 이전 lifted-CRT i128 tensor (O(N²), `t·N·Q² + Q < 2^128` 한정) — HPS 와의 bit-exact 비교용 참조.
    /// **Bound**: centered 계수 `|x| ≤ Q/2` → `|d_1| ≤ N·Q²/2`, `t·d_1 + Q/2` 가 i128 에 들어가야 함
    /// → `t·N·Q² + Q < 2^128` 를 assert. SEAL-scale (Q ≈ 2^109) 은 HPS auxiliary basis 필요.
    fn hom_mul_lifted_reference(params: &RnsBfvParams, a: &RnsCiphertext, b: &RnsCiphertext) -> RnsCiphertext {
        assert_eq!(a.dim(), 2);
        assert_eq!(b.dim(), 2);
        let n = params.n;
        let basis = &params.basis;
        let bound_ok = basis
            .q_total()
            .unwrap()
            .checked_mul(basis.q_total().unwrap())
            .and_then(|x| x.checked_mul(n as u128))
            .and_then(|x| x.checked_mul(params.t as u128))
            .and_then(|x| x.checked_add(basis.q_total().unwrap()))
            .is_some();
        assert!(
            bound_ok,
            "hom_mul (RNS): t·N·Q² + Q must be < 2^128 for the lifted-i128 tensor (t={}, N={}, Q={}) — HPS needed",
            params.t, n, basis.q_total().unwrap()
        );

        // 1. INTT both → coefficient domain per-prime.
        let intt = |poly_ntt: &RnsPoly| -> RnsPoly { poly_ntt.to_coeff(params.ntt_tables()) };
        let a0 = intt(&a.components[0]);
        let a1 = intt(&a.components[1]);
        let b0 = intt(&b.components[0]);
        let b1 = intt(&b.components[1]);

        // 2. Lift to u128 via CRT.
        let a0_l = a0.to_lifted_u128(basis);
        let a1_l = a1.to_lifted_u128(basis);
        let b0_l = b0.to_lifted_u128(basis);
        let b1_l = b1.to_lifted_u128(basis);

        // 3. Tensor product in i128 (signed centered).
        let q_total = basis.q_total().unwrap();
        let to_signed = |x: u128| -> i128 {
            if x > q_total / 2 { (x as i128) - (q_total as i128) } else { x as i128 }
        };
        let a0_s: Vec<i128> = a0_l.iter().map(|&x| to_signed(x)).collect();
        let a1_s: Vec<i128> = a1_l.iter().map(|&x| to_signed(x)).collect();
        let b0_s: Vec<i128> = b0_l.iter().map(|&x| to_signed(x)).collect();
        let b1_s: Vec<i128> = b1_l.iter().map(|&x| to_signed(x)).collect();

        let mut d0 = vec![0i128; n];
        let mut d1 = vec![0i128; n];
        let mut d2 = vec![0i128; n];

        for i in 0..n {
            for j in 0..n {
                let k = i + j;
                let (kk, sign): (usize, i128) = if k < n { (k, 1) } else { (k - n, -1) };
                d0[kk] = d0[kk].wrapping_add(sign.wrapping_mul(a0_s[i]).wrapping_mul(b0_s[j]));
                let cross = a0_s[i].wrapping_mul(b1_s[j]).wrapping_add(a1_s[i].wrapping_mul(b0_s[j]));
                d1[kk] = d1[kk].wrapping_add(sign.wrapping_mul(cross));
                d2[kk] = d2[kk].wrapping_add(sign.wrapping_mul(a1_s[i]).wrapping_mul(b1_s[j]));
            }
        }

        // 4. Scale-down: c_i = round(t · d_i / Q) mod Q (centered).
        let q_i128 = q_total as i128;
        let t_i128 = params.t as i128;
        let half_q = q_i128 / 2;
        let scale_round = |x: i128| -> u128 {
            let prod = t_i128.wrapping_mul(x);
            let scaled = if prod >= 0 {
                (prod + half_q) / q_i128
            } else {
                (prod - half_q) / q_i128
            };
            let r = ((scaled % q_i128) + q_i128) % q_i128;
            r as u128
        };
        let c0_l: Vec<u128> = d0.iter().map(|&x| scale_round(x)).collect();
        let c1_l: Vec<u128> = d1.iter().map(|&x| scale_round(x)).collect();
        let c2_l: Vec<u128> = d2.iter().map(|&x| scale_round(x)).collect();

        // 5. Lift back to RNS + NTT.
        let mut c0_rns = RnsPoly::from_lifted_u128(&c0_l, basis);
        let mut c1_rns = RnsPoly::from_lifted_u128(&c1_l, basis);
        let mut c2_rns = RnsPoly::from_lifted_u128(&c2_l, basis);
        c0_rns.ntt_forward_assign(params.ntt_tables());
        c1_rns.ntt_forward_assign(params.ntt_tables());
        c2_rns.ntt_forward_assign(params.ntt_tables());

        RnsCiphertext { components: vec![c0_rns, c1_rns, c2_rns] }
    }

    fn params() -> RnsBfvParams {
        RnsBfvParams::try_new_auto_psi(4, vec![7681, 65537], 8, crate::SecretDist::UniformTernary, 1).unwrap()
    }

    #[test]
    fn hom_add_basic() {
        let p = params();
        let mut rng = ChaCha20Rng::from_seed([0x11; 32]);
        let (sk, pk) = keygen(&mut rng, &p);
        let m1 = vec![1u64, 2, 3, 4];
        let m2 = vec![0u64, 5, 1, 2];
        let ct1 = try_encrypt(&mut rng, &p, &pk, &m1).unwrap();
        let ct2 = try_encrypt(&mut rng, &p, &pk, &m2).unwrap();
        let ct_sum = try_hom_add(&p, &ct1, &ct2).unwrap();
        let dec = try_decrypt(&p, &sk, &ct_sum).unwrap();
        assert_eq!(dec, vec![1, 7, 4, 6]); // (1+0, 2+5, 3+1, 4+2) mod 8
    }

    #[test]
    fn hom_mul_constants() {
        let p = params();
        let mut rng = ChaCha20Rng::from_seed([0x22; 32]);
        let (sk, pk) = keygen(&mut rng, &p);
        let m1 = vec![2u64, 0, 0, 0];
        let m2 = vec![3u64, 0, 0, 0];
        let ct1 = try_encrypt(&mut rng, &p, &pk, &m1).unwrap();
        let ct2 = try_encrypt(&mut rng, &p, &pk, &m2).unwrap();
        let ct_prod = try_hom_mul(&p, &ct1, &ct2).unwrap();
        let dec = try_decrypt(&p, &sk, &ct_prod).unwrap();
        assert_eq!(dec, vec![6, 0, 0, 0]);
    }

    #[test]
    fn hom_mul_negacyclic_wraparound() {
        let p = params();
        let mut rng = ChaCha20Rng::from_seed([0x33; 32]);
        let (sk, pk) = keygen(&mut rng, &p);
        // X · X³ = X⁴ = -1 in R, -1 ≡ 7 mod 8.
        let m1 = vec![0u64, 1, 0, 0];
        let m2 = vec![0u64, 0, 0, 1];
        let ct1 = try_encrypt(&mut rng, &p, &pk, &m1).unwrap();
        let ct2 = try_encrypt(&mut rng, &p, &pk, &m2).unwrap();
        let ct_prod = try_hom_mul(&p, &ct1, &ct2).unwrap();
        let dec = try_decrypt(&p, &sk, &ct_prod).unwrap();
        assert_eq!(dec, vec![7, 0, 0, 0]);
    }

    /// HPS 와 이전 lifted 경로가 같은 결과 (bit-exact) — lifted bound 안의 파라미터에서.
    #[test]
    fn hps_matches_lifted_reference() {
        for (n, primes, t) in [
            (4usize, vec![7681u64, 65537], 8u64),
            (16, vec![97, 193, 257], 2),
            (64, vec![12289, 40961], 17),
            (1024, vec![0x3FFFFFFFFC001], 2),
        ] {
            let p = RnsBfvParams::try_new_auto_psi(n, primes, t, crate::SecretDist::UniformTernary, 1).unwrap();
            let mut rng = ChaCha20Rng::from_seed([n as u8; 32]);
            let (_sk, pk) = keygen(&mut rng, &p);
            for trial in 0..3u64 {
                let m1: Vec<u64> = (0..n as u64).map(|i| (i * 7 + trial) % t).collect();
                let m2: Vec<u64> = (0..n as u64).map(|i| (i * 3 + 1 + trial) % t).collect();
                let ct1 = try_encrypt(&mut rng, &p, &pk, &m1).unwrap();
                let ct2 = try_encrypt(&mut rng, &p, &pk, &m2).unwrap();
                let hps = try_hom_mul(&p, &ct1, &ct2).unwrap();
                let lifted = hom_mul_lifted_reference(&p, &ct1, &ct2);
                assert_eq!(hps, lifted, "n={n} trial={trial}");
            }
        }
    }
}
