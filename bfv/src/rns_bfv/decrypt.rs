//! Multi-prime BFV decrypt.

use alloc::vec::Vec;
use lattice_math::rns_poly::RnsPoly;
use zeroize::Zeroizing;

use super::ciphertext::RnsCiphertext;
use super::keygen::RnsSecretKey;
use super::params::RnsBfvParams;

extern crate alloc;

/// phase `m̃ = Σ ct[i] · s^i mod Q` (coefficient domain, RNS). secret → `Zeroizing`.
fn phase_rns(params: &RnsBfvParams, sk: &RnsSecretKey, ct: &RnsCiphertext) -> Zeroizing<RnsPoly> {
    assert_eq!(ct.n(), params.n);
    assert_eq!(ct.k(), params.k());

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
    m_tilde_rns
}

/// phase 를 CRT 로 u128 lift — noise budget (진단) 전용.
fn phase_lifted(params: &RnsBfvParams, sk: &RnsSecretKey, ct: &RnsCiphertext) -> Zeroizing<Vec<u128>> {
    Zeroizing::new(phase_rns(params, sk, ct).to_lifted_u128(&params.basis))
}

/// Decrypt `ct` using `sk`. Output: plaintext coefficients ∈ [0, t).
///
/// **RNS-native** (REVIEW R-29): `round(t·m̃/Q) ≡ −[t·m̃]_Q · Q⁻¹ (mod t)` — centered `[t·m̃]_Q` 의
/// mod t 를 HPS exact base extension (Q → {t}) 으로 구한다. u128 CRT lift 와 `(t+1)·Q < 2^128`
/// 제약이 없다 ([`super::hps`]).
pub fn decrypt(params: &RnsBfvParams, sk: &RnsSecretKey, ct: &RnsCiphertext) -> Vec<u64> {
    let phase = phase_rns(params, sk, ct);
    params.hps.decrypt_scale(&phase)
}

/// RNS 판 invariant noise budget (bits) — 정의는 [`crate::decrypt::invariant_noise_budget`] 와 같음.
/// 진단용이라 u128 lift 를 유지 — `(t+1)·Q < 2^128` 제약 (decrypt 자체는 RNS-native 라 제약 없음).
/// RNS-native 로 하려면 `[t·m̃]_Q / Q` 를 f64 로 구하게 되는데, budget 이 큰 (잡음이 작은) 경우 상쇄 오차로
/// 정밀도가 모자란다.
pub fn invariant_noise_budget(params: &RnsBfvParams, sk: &RnsSecretKey, ct: &RnsCiphertext) -> u32 {
    let lifted = phase_lifted(params, sk, ct);
    let q = params.basis.q_total;
    let t = params.t as u128;
    assert!(q.checked_mul(t + 1).is_some(), "noise budget (RNS): (t+1)·Q must fit in u128");
    let norm = lifted
        .iter()
        .map(|&c| {
            let v = (t * c) % q;
            if v > q / 2 { q - v } else { v }
        })
        .max()
        .unwrap_or(0);
    crate::decrypt::budget_bits(q, norm)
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
        let q = params.basis.q_total;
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
}
