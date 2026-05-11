//! Multi-prime modulus switching — drop highest prime from RNS basis.
//!
//! Maps `ct mod Q` → `ct' mod Q'` where `Q' = Q / q_last`.
//! `ct'_i ≈ round(ct_i · Q'/Q)` per polynomial coefficient.

use alloc::sync::Arc;
use alloc::vec::Vec;
use lattice_math::ntt::NttTables;
use lattice_math::rns::RnsBasis;
use lattice_math::rns_poly::RnsPoly;

use super::ciphertext::RnsCiphertext;
use super::keygen::{RnsPublicKey, RnsSecretKey};
use super::params::RnsBfvParams;

extern crate alloc;

/// Drop the last prime (highest by convention) from `params` → returns shrunk params.
pub fn next_level_params(params: &RnsBfvParams) -> RnsBfvParams {
    assert!(params.k() >= 2, "cannot drop prime from single-prime basis");
    let new_primes: Vec<u64> = params.basis.primes[..params.k() - 1].to_vec();
    let new_psis: Vec<u64> = params
        .ntt_tables
        .iter()
        .take(params.k() - 1)
        .map(|t| {
            // Recover ψ from first non-trivial entry (psi_powers[1] = ψ since bit_reverse(1, log_n)=2^(log_n-1)).
            // Simpler: re-derive via auto search; ψ is fixed.
            psi_recover_or_search(t.n, t.modulus.q)
        })
        .collect();
    RnsBfvParams::new(
        params.n,
        new_primes,
        new_psis,
        params.t,
        params.hamming_weight,
        params.cbd_eta,
    )
}

fn psi_recover_or_search(n: usize, q: u64) -> u64 {
    use lattice_math::mod_arith::Modulus;
    let m = Modulus::new(q);
    for c in 2u64..q {
        if m.pow(c, n as u64) == q - 1 {
            return c;
        }
    }
    panic!("no primitive 2n root for q={}", q);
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
                // Treat as signed: if c > Q/2, c - Q (= -(Q-c))
                let prod = c.wrapping_mul(q_to);
                // round((c * Q') / Q) = (c*Q' + Q/2) / Q
                let num = prod.wrapping_add(half_q_from);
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
