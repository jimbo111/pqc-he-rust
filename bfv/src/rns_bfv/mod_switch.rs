//! Multi-prime modulus switching — drop highest prime from RNS basis.
//!
//! Maps `ct mod Q` → `ct' mod Q'` where `Q' = Q / q_last`.
//! `ct'_i ≈ round(ct_i · Q'/Q)` per polynomial coefficient.

use alloc::vec::Vec;
use lattice_math::ntt::{ntt_forward, ntt_inverse};
use lattice_math::rns_poly::RnsPoly;

use super::ciphertext::RnsCiphertext;
use super::keygen::RnsSecretKey;
use super::params::RnsBfvParams;

extern crate alloc;

/// Drop the last prime (highest by convention) from `params` → returns shrunk params.
///
/// ψ_i 는 `params.psis` 에서 그대로 가져온다 — 재탐색 없음. (이전 brute-force 재탐색은
/// 36-bit SEAL prime 에서 비현실적이었고, 다른 ψ 를 고르면 상위 level 의 NTT-domain 데이터와
/// 호환되지 않는 table 이 생겼다.)
pub fn next_level_params(params: &RnsBfvParams) -> RnsBfvParams {
    let k = params.k();
    assert!(k >= 2, "cannot drop prime from single-prime basis");
    let new_primes: Vec<u64> = params.basis.primes[..k - 1].to_vec();
    let new_psis: Vec<u64> = params.psis[..k - 1].to_vec();
    RnsBfvParams::new(
        params.n,
        new_primes,
        new_psis,
        params.t,
        params.secret_dist,
        params.cbd_eta,
    )
}

/// Switch ciphertext from `from` (basis Q) to `to` (basis Q' = Q / q_ℓ, 마지막 prime 제거).
///
/// **RNS-native, bound 없음** (REVIEW R-06). 각 계수 c 에 대해 `round(c / q_ℓ) mod Q'` 를 계산:
///
/// ```text
/// r    = [c]_{q_ℓ} 를 (−q_ℓ/2, q_ℓ/2] 로 centered     (c − r 는 q_ℓ 의 배수, |r/q_ℓ| ≤ 1/2)
/// c'_i = (c_i − r mod q_i) · q_ℓ^{-1}  mod q_i        (i < ℓ)  =  (c − r)/q_ℓ  mod q_i
/// ```
///
/// q_ℓ 홀수 → 동률 (|r| = q_ℓ/2) 이 없으므로 이전 lifted 구현 `⌊(c·Q' + ⌊Q/2⌋) / Q⌋` 과
/// **bit-exact 동일** (테스트로 확인). 이전 구현은 `Q·Q' < 2^128` 이 필요해 SEAL n=4096
/// (Q ≈ 2^109) 에서 assert 로 멈췄다.
///
/// 연산량: 제거되는 prime 의 residue 만 INTT 1 회, 남는 prime 마다 r 의 NTT 1 회 —
/// 뺄셈과 `q_ℓ^{-1}` 곱은 NTT 도메인에서 (선형이므로 동일). SEAL 의
/// `divide_and_round_q_last_ntt_inplace` 와 같은 구조. 남는 prime 의 ψ 가 `from`/`to` 에서
/// 같아야 하므로 (`next_level_params` 가 보장) assert 한다.
pub fn mod_switch(
    from: &RnsBfvParams,
    to: &RnsBfvParams,
    ct: &RnsCiphertext,
) -> RnsCiphertext {
    let k = from.k();
    assert_eq!(ct.k(), k);
    assert_eq!(to.k() + 1, k, "mod_switch drops exactly one prime");
    assert_eq!(to.n, from.n);
    assert_eq!(&from.basis.primes[..k - 1], &to.basis.primes[..], "to must keep from's first k−1 primes");
    assert_eq!(&from.psis[..k - 1], &to.psis[..], "NTT roots must match across levels");

    let q_l = from.basis.primes[k - 1];
    let half = q_l / 2;
    let q_l_inv: Vec<u64> = to.basis.moduli.iter().map(|m| m.inv(q_l % m.q)).collect();

    let components = ct
        .components
        .iter()
        .map(|comp| {
            let mut last = comp.residues[k - 1].clone();
            ntt_inverse(&mut last, &from.ntt_tables[k - 1]);
            let residues = (0..k - 1)
                .map(|i| {
                    let m = &to.basis.moduli[i];
                    let q_l_mod = q_l % m.q;
                    // centered r 를 q_i 로: c > q_ℓ/2 이면 r = c − q_ℓ.
                    let mut r: Vec<u64> = last
                        .iter()
                        .map(|&c| if c > half { m.sub(c % m.q, q_l_mod) } else { c % m.q })
                        .collect();
                    ntt_forward(&mut r, &to.ntt_tables[i]);
                    comp.residues[i]
                        .iter()
                        .zip(&r)
                        .map(|(&c, &ri)| m.mul(m.sub(c, ri), q_l_inv[i]))
                        .collect()
                })
                .collect();
            RnsPoly { residues }
        })
        .collect();
    RnsCiphertext { components }
}

/// Switch secret key correspondingly — drop residues for the dropped prime.
pub fn switch_sk(sk: &RnsSecretKey, _from: &RnsBfvParams, to: &RnsBfvParams) -> RnsSecretKey {
    let new_k = to.k();
    let trim = |p: &RnsPoly| -> RnsPoly {
        RnsPoly { residues: p.residues[..new_k].to_vec() }
    };
    let new_s_coeff = trim(&sk.s_coeff);
    let mut new_s_ntt = trim(&sk.s_coeff);
    new_s_ntt.ntt_forward_assign(&to.ntt_tables);
    RnsSecretKey { s_coeff: new_s_coeff, s_ntt: new_s_ntt }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rns_bfv::decrypt::decrypt;
    use crate::rns_bfv::encrypt::encrypt;
    use crate::rns_bfv::keygen::keygen;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    /// 이전 lifted-u128 구현 — RNS-native 판과의 bit-exact 동등성 검증용 reference.
    fn mod_switch_lifted_reference(from: &RnsBfvParams, to: &RnsBfvParams, ct: &RnsCiphertext) -> RnsCiphertext {
        let (q_from, q_to) = (from.basis.q_total.unwrap(), to.basis.q_total.unwrap());
        let half_q_from = q_from / 2;
        let components = ct
            .components
            .iter()
            .map(|comp| {
                let mut c = comp.clone();
                c.ntt_inverse_assign(&from.ntt_tables);
                let scaled: Vec<u128> = c
                    .to_lifted_u128(&from.basis)
                    .iter()
                    .map(|&x| ((x * q_to + half_q_from) / q_from) % q_to)
                    .collect();
                let mut out = RnsPoly::from_lifted_u128(&scaled, &to.basis);
                out.ntt_forward_assign(&to.ntt_tables);
                out
            })
            .collect();
        RnsCiphertext { components }
    }

    #[test]
    fn rns_native_matches_lifted_reference_bit_exact() {
        use crate::rns_bfv::ops::{hom_add, hom_mul};
        let from = RnsBfvParams::new_auto_psi(8, vec![7681, 65537, 12289, 40961], 8, crate::SecretDist::UniformTernary, 1);
        let to = next_level_params(&from);
        let mut rng = ChaCha20Rng::from_seed([0x5A; 32]);
        let (_sk, pk) = keygen(&mut rng, &from);
        for trial in 0..20u64 {
            let m1: Vec<u64> = (0..8).map(|i| (i * 3 + trial) % 8).collect();
            let m2: Vec<u64> = (0..8).map(|i| (i + 5 * trial) % 8).collect();
            let c1 = encrypt(&mut rng, &from, &pk, &m1);
            let c2 = encrypt(&mut rng, &from, &pk, &m2);
            // fresh, 덧셈 결과, 3-component 곱 결과 모두 비교 (계수 분포가 다름).
            for ct in [c1.clone(), hom_add(&from, &c1, &c2)] {
                let a = mod_switch(&from, &to, &ct);
                let b = mod_switch_lifted_reference(&from, &to, &ct);
                assert_eq!(a.components, b.components, "trial {trial}");
            }
            let small_from = RnsBfvParams::new_auto_psi(4, vec![7681, 65537], 8, crate::SecretDist::UniformTernary, 1);
            let small_to = next_level_params(&small_from);
            let (_s2, p2) = keygen(&mut rng, &small_from);
            let d1 = encrypt(&mut rng, &small_from, &p2, &[1, 2, 3, 4]);
            let d2 = encrypt(&mut rng, &small_from, &p2, &[4, 3, 2, 1]);
            let prod = hom_mul(&small_from, &d1, &d2);
            assert_eq!(
                mod_switch(&small_from, &small_to, &prod).components,
                mod_switch_lifted_reference(&small_from, &small_to, &prod).components
            );
        }
    }

    #[test]
    fn drop_one_prime_preserves_correctness() {
        // 2 primes → after switch, 1 prime.
        let from = RnsBfvParams::new_auto_psi(4, vec![7681, 65537], 8, crate::SecretDist::UniformTernary, 1);
        let mut rng = ChaCha20Rng::from_seed([0xCC; 32]);
        let (sk, pk) = keygen(&mut rng, &from);

        let m = vec![3u64, 1, 4, 1];
        let ct = encrypt(&mut rng, &from, &pk, &m);

        // Decrypt before switch.
        let dec_pre = decrypt(&from, &sk, &ct);
        assert_eq!(dec_pre, m, "pre-switch decrypt");

        // Switch.
        let to = next_level_params(&from);
        assert_eq!(to.k(), 1);
        let ct2 = mod_switch(&from, &to, &ct);
        let sk2 = switch_sk(&sk, &from, &to);

        // Decrypt after switch.
        let dec_post = decrypt(&to, &sk2, &ct2);
        assert_eq!(dec_post, m, "post-switch decrypt");
    }

    #[test]
    fn three_to_two_to_one() {
        // 3 primes → 2 primes → 1 prime.
        let from = RnsBfvParams::new_auto_psi(4, vec![7681, 65537, 12289], 8, crate::SecretDist::UniformTernary, 1);
        let mut rng = ChaCha20Rng::from_seed([0xDD; 32]);
        let (sk, pk) = keygen(&mut rng, &from);

        let m = vec![5u64, 2, 7, 3];
        let ct = encrypt(&mut rng, &from, &pk, &m);

        let mid = next_level_params(&from);
        let ct_mid = mod_switch(&from, &mid, &ct);
        let sk_mid = switch_sk(&sk, &from, &mid);
        let dec_mid = decrypt(&mid, &sk_mid, &ct_mid);
        assert_eq!(dec_mid, m, "mid-level decrypt");

        let low = next_level_params(&mid);
        assert_eq!(low.k(), 1);
        let ct_low = mod_switch(&mid, &low, &ct_mid);
        let sk_low = switch_sk(&sk_mid, &mid, &low);
        let dec_low = decrypt(&low, &sk_low, &ct_low);
        assert_eq!(dec_low, m, "low-level decrypt");
    }
}
