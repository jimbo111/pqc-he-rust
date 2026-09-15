//! Multi-prime modulus switching — drop highest prime from RNS basis.
//!
//! Maps `ct mod Q` → `ct' mod Q'` where `Q' = Q / q_last`.
//! `ct'_i ≈ round(ct_i · Q'/Q)` per polynomial coefficient.

use alloc::vec::Vec;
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
        params.hamming_weight,
        params.cbd_eta,
    )
}

/// Switch ciphertext from `from_params` (basis Q) to `to_params` (basis Q' = Q/q_last).
///
/// 알고리즘:
/// 1. INTT each ct component from NTT to coefficient domain.
/// 2. CRT reconstruct each coefficient to u128 ∈ [0, Q).
/// 3. Multiply by Q' / Q in lifted form → round.
/// 4. Convert to new RNS basis + NTT.
pub fn mod_switch(
    from: &RnsBfvParams,
    to: &RnsBfvParams,
    ct: &RnsCiphertext,
) -> RnsCiphertext {
    assert_eq!(ct.k(), from.k());
    assert_eq!(from.k(), to.k() + 1);
    let q_from = from.basis.q_total;
    let q_to = to.basis.q_total;
    let half_q_from = q_from / 2;
    // c < Q → c·Q' + Q/2 < Q·Q' + Q. u128 wrap 방지.
    assert!(
        q_from.checked_mul(q_to).and_then(|x| x.checked_add(q_from)).is_some(),
        "mod_switch: Q·Q' + Q must fit in u128 (Q={}, Q'={})",
        q_from, q_to
    );

    let mut new_comps = Vec::with_capacity(ct.dim());
    for comp in &ct.components {
        // INTT to coeff domain.
        let mut c_coeff = comp.clone();
        c_coeff.ntt_inverse_assign(&from.ntt_tables);
        // CRT lift.
        let lifted = c_coeff.to_lifted_u128(&from.basis);
        // For each coefficient: round(c * Q' / Q) mod Q'.
        let scaled: Vec<u128> = lifted
            .iter()
            .map(|&c| {
                // round(c · Q'/Q) mod Q'. c ∈ [0, Q) uncentered 로 충분: c ↦ c + Q 는 결과를
                // 정확히 Q' 만큼 이동시키므로 mod Q' 에서 불변.
                let num = c * q_to + half_q_from;
                let s = num / q_from;
                s % q_to
            })
            .collect();
        // Convert to new RNS basis.
        let mut new_rns = RnsPoly::from_lifted_u128(&scaled, &to.basis);
        new_rns.ntt_forward_assign(&to.ntt_tables);
        new_comps.push(new_rns);
    }
    RnsCiphertext { components: new_comps }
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

    #[test]
    fn drop_one_prime_preserves_correctness() {
        // 2 primes → after switch, 1 prime.
        let from = RnsBfvParams::new_auto_psi(4, vec![7681, 65537], 8, 2, 1);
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
        let from = RnsBfvParams::new_auto_psi(4, vec![7681, 65537, 12289], 8, 2, 1);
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
