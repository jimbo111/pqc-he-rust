//! Multi-prime BFV decrypt.

use alloc::vec::Vec;
use lattice_math::rns_poly::RnsPoly;
use zeroize::Zeroizing;

use super::ciphertext::RnsCiphertext;
use super::keygen::RnsSecretKey;
use super::params::RnsBfvParams;
use crate::error::Error;

extern crate alloc;

/// phase `m̃ = Σ ct[i] · s^i mod Q` (coefficient domain, RNS). secret → `Zeroizing`.
///
/// 암호문 ([`RnsCiphertext::validate`]) 과 비밀키의 level (`sk.k() == params.k()`) 을 먼저 검사한다 — 성분 0 개,
/// 길이가 다른 행, 소수 개수 불일치, 다른 level 의 sk 는 이전엔 index / assert panic 이었다 (BFV-3).
fn phase_rns(params: &RnsBfvParams, sk: &RnsSecretKey, ct: &RnsCiphertext) -> Result<Zeroizing<RnsPoly>, Error> {
    ct.validate(params)?;
    sk.check_shape(params)?;

    let basis = &params.basis;

    // Σ ct[i] · s^i (NTT domain pointwise).
    // s^i 사본, c_i·s^i, 누적값 (= Δm + noise) 은 모두 secret → drop 시 zeroize (REVIEW R-07).
    let mut acc_ntt = Zeroizing::new(ct.components[0].clone());
    let mut s_pow_ntt: Zeroizing<RnsPoly> = Zeroizing::new(sk.s_ntt.clone());

    for i in 1..ct.dim() {
        let mut term = Zeroizing::new(ct.components[i].clone());
        term.pointwise_mul_assign(&s_pow_ntt, basis);
        acc_ntt.add_assign(&term, basis);
        if i + 1 < ct.dim() {
            s_pow_ntt.pointwise_mul_assign(&sk.s_ntt, basis);
        }
    }

    // INTT → coefficient domain per prime.
    let mut m_tilde_rns = acc_ntt;
    m_tilde_rns.ntt_inverse_assign(&params.ntt_tables);
    Ok(m_tilde_rns)
}

/// phase 를 CRT 로 u128 lift — 테스트 (lifted 공식과의 대조) 전용. Q < 2^127.
#[cfg(test)]
fn phase_lifted(params: &RnsBfvParams, sk: &RnsSecretKey, ct: &RnsCiphertext) -> Zeroizing<Vec<u128>> {
    Zeroizing::new(phase_rns(params, sk, ct).expect("valid test input").to_lifted_u128(&params.basis))
}

/// Decrypt `ct` using `sk`. Output: plaintext coefficients ∈ [0, t).
///
/// **RNS-native** (REVIEW R-29): `round(t·m̃/Q) ≡ −[t·m̃]_Q · Q⁻¹ (mod t)` — centered `[t·m̃]_Q` 의
/// mod t 를 HPS exact base extension (Q → {t}) 으로 구한다. u128 CRT lift 와 `(t+1)·Q < 2^128`
/// 제약이 없다 ([`super::hps`]).
///
/// 암호문 / 키의 모양이 틀리면 panic — `Result` 판은 [`try_decrypt`].
pub fn decrypt(params: &RnsBfvParams, sk: &RnsSecretKey, ct: &RnsCiphertext) -> Vec<u64> {
    try_decrypt(params, sk, ct).unwrap_or_else(|e| panic!("rns_bfv::decrypt: {e}"))
}

/// [`decrypt`] 의 `Result` 판 (BFV-3) — 암호문 [`RnsCiphertext::validate`] + 비밀키 level 검사.
///
/// ⚠️ `Ok` 는 "모양이 맞다" 는 뜻일 뿐이다. 신뢰할 수 없는 암호문의 복호 결과 (또는 성공 여부) 를 밖으로
/// 돌려주면 안 된다는 점은 그대로다 (crate doc 의 보안 모델 — BFV 는 IND-CPA 뿐).
pub fn try_decrypt(params: &RnsBfvParams, sk: &RnsSecretKey, ct: &RnsCiphertext) -> Result<Vec<u64>, Error> {
    let phase = phase_rns(params, sk, ct)?;
    Ok(params.hps.decrypt_scale(&phase))
}

/// RNS 판 invariant noise budget (bits) — 정의는 [`crate::decrypt::invariant_noise_budget`] 와 같음
/// (`bits(Q) − bits(max_j |[t·m̃_j]_Q|) − 1`, SEAL 과 같음).
///
/// ⚠️ **진단값이지 정확성 증명이 아니다.** "budget > 0 ⇒ 복호 정확" 은 **잡음이 아직 `Q/2` 를 넘지 않은**
/// (정상 회로를 거친) 암호문에서만 참이다. budget 은 `[t·m̃]_Q` 의 centered 크기만 보므로, 잡음이 이미 넘쳐
/// wrap 한 계수는 `(−Q/2, Q/2)` 의 임의 값처럼 보이고 확률 ≈ 2^−B 로 "budget ≥ B" 가 된다 — 작은 Q 에서는
/// 흔하다 (fuzz 실측: q = 17, t = 8 은 fresh 부터 budget 1 인데 복호가 틀림). 공격자가 만든 암호문은 임의의
/// budget 을 보이게 할 수 있다. 0 이면 실패했거나 직전이다. (single-prime 판 doc 과 같은 주의.)
///
/// **Q 크기 제한 없음** (2026-11-10): `t·m̃ mod q_i` 를 RNS 로 만든 뒤 계수마다 Garner mixed-radix 로 정확히
/// 재구성 ([`lattice_math::rns::RnsBasis::centered_abs_bits`]). 이전 u128 lift 판은 `(t+1)·Q < 2^128` 이 필요해
/// n = 8192 급 Q (≈ 2^218) 에서 쓸 수 없었다. f64 는 잡음이 작을 때 상쇄 오차로 정밀도가 모자라 쓰지 않는다.
///
/// 암호문 / 키의 모양이 틀리면 panic — `Result` 판은 [`try_invariant_noise_budget`].
pub fn invariant_noise_budget(params: &RnsBfvParams, sk: &RnsSecretKey, ct: &RnsCiphertext) -> u32 {
    try_invariant_noise_budget(params, sk, ct).unwrap_or_else(|e| panic!("rns_bfv::invariant_noise_budget: {e}"))
}

/// [`invariant_noise_budget`] 의 `Result` 판 (BFV-3).
pub fn try_invariant_noise_budget(
    params: &RnsBfvParams,
    sk: &RnsSecretKey,
    ct: &RnsCiphertext,
) -> Result<u32, Error> {
    let phase = phase_rns(params, sk, ct)?;
    let basis = &params.basis;
    let k = basis.primes.len();
    let t_mod_q: Vec<u64> = basis.moduli.iter().map(|m| params.t % m.q).collect();
    let mut residues = Zeroizing::new(vec![0u64; k]);
    let mut max_bits = 0u32;
    for j in 0..params.n {
        for i in 0..k {
            residues[i] = basis.moduli[i].mul(phase.residues[i][j], t_mod_q[i]);
        }
        max_bits = max_bits.max(basis.centered_abs_bits(&residues));
    }
    Ok(basis.q_bits().saturating_sub(max_bits).saturating_sub(1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rns_bfv::encrypt::encrypt;
    use crate::rns_bfv::keygen::keygen;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn test_params() -> RnsBfvParams {
        // 2 primes for n=4, both ≡ 1 mod 8.
        RnsBfvParams::new_auto_psi(4, vec![17, 41], 8, crate::SecretDist::UniformTernary, 1)
    }

    fn larger_params() -> RnsBfvParams {
        // 2 primes 13-bit for n=4. Larger Q → more noise budget.
        RnsBfvParams::new_auto_psi(4, vec![7681, 65537], 8, crate::SecretDist::UniformTernary, 1)
    }

    #[test]
    fn encrypt_decrypt_roundtrip_2prime_small() {
        // Small primes — noise budget tight, may fail for some plaintexts.
        // Use single-coefficient plaintext to keep noise low.
        let params = test_params();
        let mut rng = ChaCha20Rng::from_seed([0xA5; 32]);
        let (sk, pk) = keygen(&mut rng, &params);

        for m_const in [0u64, 1, 3, 7] {
            let m = vec![m_const, 0, 0, 0];
            let ct = encrypt(&mut rng, &params, &pk, &m);
            let dec = decrypt(&params, &sk, &ct);
            assert_eq!(dec, m, "fail for m={}", m_const);
        }
    }

    #[test]
    fn encrypt_decrypt_roundtrip_2prime_large() {
        // Q = 7681 * 65537 ≈ 2^29 — much more noise budget.
        let params = larger_params();
        let mut rng = ChaCha20Rng::from_seed([0xBB; 32]);
        let (sk, pk) = keygen(&mut rng, &params);

        let cases: &[Vec<u64>] = &[
            vec![0, 0, 0, 0],
            vec![1, 2, 3, 4],
            vec![7, 5, 3, 1],
            vec![3, 1, 4, 1],
        ];
        for m in cases {
            let ct = encrypt(&mut rng, &params, &pk, m);
            let dec = decrypt(&params, &sk, &ct);
            assert_eq!(&dec, m);
        }
    }

    /// RNS-native decrypt == 이전 u128 lift 공식 `⌊(t·m̃ + ⌊Q/2⌋)/Q⌋ mod t` (잡음이 큰 암호문 포함).
    #[test]
    fn rns_native_decrypt_matches_lifted_formula() {
        let params = RnsBfvParams::new_auto_psi(16, vec![97, 193, 257], 5, crate::SecretDist::UniformTernary, 3);
        let mut rng = ChaCha20Rng::from_seed([0x5D; 32]);
        let (sk, pk) = keygen(&mut rng, &params);
        let q = params.basis.q_total.unwrap();
        let t = params.t as u128;
        for trial in 0..50u64 {
            let m: Vec<u64> = (0..16).map(|i| (i * trial + 3) % 5).collect();
            let mut ct = encrypt(&mut rng, &params, &pk, &m);
            // 잡음을 키워 반올림 경계 근처 계수도 생기게: c0 에 임의 다항식 더하기.
            let junk: Vec<u128> = (0..16u128).map(|i| (i * 0x9E37_79B9 + trial as u128 * 77_777) % q).collect();
            let mut junk = lattice_math::rns_poly::RnsPoly::from_lifted_u128(&junk, &params.basis);
            junk.ntt_forward_assign(&params.ntt_tables);
            ct.components[0].add_assign(&junk, &params.basis);
            let expected: Vec<u64> =
                phase_lifted(&params, &sk, &ct).iter().map(|&c| (((t * c + q / 2) / q) % t) as u64).collect();
            assert_eq!(decrypt(&params, &sk, &ct), expected, "trial {trial}");
        }
    }

    /// doc 의 주의를 고정: budget 은 진단값이다 — `c0 += Δ` 로 변조한 암호문은 budget 이 그대로 (> 0) 인데
    /// 평문은 원본과 다르다 (계수 0 이 +1). "budget > 0 ⇒ 원하는 평문" 이 임의 암호문에 성립하지 않는다.
    #[test]
    fn noise_budget_is_not_a_correctness_proof_for_arbitrary_ciphertexts() {
        let params = larger_params();
        let mut rng = ChaCha20Rng::from_seed([0x6C; 32]);
        let (sk, pk) = keygen(&mut rng, &params);
        let m = vec![1u64, 2, 3, 4];
        let ct = encrypt(&mut rng, &params, &pk, &m);
        let fresh = invariant_noise_budget(&params, &sk, &ct);
        assert!(fresh > 0);
        // Δ (상수 다항식) 의 NTT = 모든 점에서 Δ mod q_i.
        let mut tampered = ct.clone();
        let delta = RnsPoly::from_residues(params.delta_rns.iter().map(|&d| vec![d; params.n]).collect());
        tampered.components[0].add_assign(&delta, &params.basis);
        assert_eq!(invariant_noise_budget(&params, &sk, &tampered), fresh, "budget cannot see the tampering");
        assert_eq!(decrypt(&params, &sk, &tampered), vec![2, 2, 3, 4]);
    }

    /// Garner 판 noise budget == 이전 u128 lift 판 (Q < 2^127 에서) — 정의 보존 확인.
    #[test]
    fn noise_budget_matches_u128_lift_formula() {
        let params = RnsBfvParams::new_auto_psi(16, vec![97, 193, 257], 5, crate::SecretDist::UniformTernary, 3);
        let mut rng = ChaCha20Rng::from_seed([0x6B; 32]);
        let (sk, pk) = keygen(&mut rng, &params);
        let q = params.basis.q_total.unwrap();
        let t = params.t as u128;
        for trial in 0..20u64 {
            let m: Vec<u64> = (0..16).map(|i| (i + trial) % 5).collect();
            let mut ct = encrypt(&mut rng, &params, &pk, &m);
            let junk: Vec<u128> = (0..16u128).map(|i| (i * 7919 + trial as u128 * 104_729) % (q / 64)).collect();
            let mut junk = lattice_math::rns_poly::RnsPoly::from_lifted_u128(&junk, &params.basis);
            junk.ntt_forward_assign(&params.ntt_tables);
            ct.components[0].add_assign(&junk, &params.basis);
            let norm = phase_lifted(&params, &sk, &ct)
                .iter()
                .map(|&c| {
                    let v = (t * c) % q;
                    if v > q / 2 { q - v } else { v }
                })
                .max()
                .unwrap();
            assert_eq!(invariant_noise_budget(&params, &sk, &ct), crate::decrypt::budget_bits(q, norm), "trial {trial}");
        }
    }
}
