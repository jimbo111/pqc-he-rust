//! Multi-prime BFV decrypt.

use alloc::vec::Vec;
use lattice_math::rns_poly::RnsPoly;
use zeroize::Zeroizing;

use super::ciphertext::RnsCiphertext;
use super::keygen::RnsSecretKey;
use super::params::RnsBfvParams;

extern crate alloc;

/// Decrypt `ct` using `sk`. Output: plaintext coefficients ∈ [0, t).
///
/// 알고리즘:
/// 1. `Σ ct[i] · s^i` (in NTT domain per prime) → INTT → coefficient domain per prime
/// 2. For each coefficient j: CRT reconstruct to u128 in [0, Q)
/// 3. Round to nearest multiple of Δ: m_j = ⌊(t · m̃_j + Q/2) / Q⌋ mod t
pub fn decrypt(params: &RnsBfvParams, sk: &RnsSecretKey, ct: &RnsCiphertext) -> Vec<u64> {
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

    // CRT reconstruct each coefficient to u128 → round.
    let m_tilde_lifted = Zeroizing::new(m_tilde_rns.to_lifted_u128(basis));
    let q = basis.q_total;
    let t = params.t as u128;
    let half_q = q / 2;
    // c < Q → t·c + Q/2 < (t+1)·Q. u128 wrap 방지.
    assert!(q.checked_mul(t + 1).is_some(), "decrypt (RNS): (t+1)·Q must fit in u128");
    m_tilde_lifted
        .iter()
        .map(|&c| {
            let num = t * c + half_q;
            ((num / q) % t) as u64
        })
        .collect()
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
        RnsBfvParams::new_auto_psi(4, vec![17, 41], 8, 2, 1)
    }

    fn larger_params() -> RnsBfvParams {
        // 2 primes 13-bit for n=4. Larger Q → more noise budget.
        RnsBfvParams::new_auto_psi(4, vec![7681, 65537], 8, 2, 1)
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
}
