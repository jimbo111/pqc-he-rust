//! BFV decryption: m = ⌊(t/q) · (c_0 + c_1·s + c_2·s² + ...)⌉ mod t.

use alloc::vec::Vec;
use lattice_math::ntt::ntt_inverse;
use zeroize::Zeroizing;

use crate::ciphertext::Ciphertext;
use crate::keygen::SecretKey;
use crate::params::BfvParams;

extern crate alloc;

/// Decrypt `ct` using `sk`. Output: plaintext coefficients ∈ [0, t).
pub fn decrypt(params: &BfvParams, sk: &SecretKey, ct: &Ciphertext) -> Vec<u64> {
    assert_eq!(ct.n(), params.n);
    let modulus = &params.modulus;

    // Σ ct[i] · s^i  in NTT domain. s^i 사본과 누적값 (= Δm + noise) 은 secret → drop 시 zeroize.
    let mut acc_ntt = Zeroizing::new(ct.components_ntt[0].clone());
    let mut s_pow_ntt = Zeroizing::new(sk.s_ntt.clone()); // s^1

    for i in 1..ct.dim() {
        let term = &ct.components_ntt[i];
        for ((acc, &c), &sp) in acc_ntt.iter_mut().zip(term).zip(s_pow_ntt.iter()) {
            *acc = modulus.add(*acc, modulus.mul(c, sp));
        }
        // Next power: s^(i+1) = s^i · s. Only compute if needed.
        if i + 1 < ct.dim() {
            for (sp, &s) in s_pow_ntt.iter_mut().zip(&sk.s_ntt) {
                *sp = modulus.mul(*sp, s);
            }
        }
    }

    // INTT → coefficient domain.
    let mut m_tilde = acc_ntt;
    ntt_inverse(&mut m_tilde, &params.ntt);

    // Round: m_j = ⌊(t · m̃_j + q/2) / q⌋ mod t.
    let q = params.q as u128;
    let t = params.t as u128;
    let half_q = q / 2;
    m_tilde
        .iter()
        .map(|&c| {
            let num = (t * c as u128).wrapping_add(half_q);
            ((num / q) % t) as u64
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encrypt::encrypt;
    use crate::keygen::keygen;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn encrypt_decrypt_roundtrip_toy_n4() {
        let params = BfvParams::toy_n4();
        let mut rng = ChaCha20Rng::from_seed([0xA5; 32]);
        let (sk, pk) = keygen(&mut rng, &params);

        // Try several plaintexts.
        let plaintexts: &[Vec<u64>] = &[
            vec![0, 0, 0, 0],
            vec![1, 0, 0, 0],
            vec![0, 1, 2, 3],
            vec![7, 7, 7, 7],
            vec![3, 1, 4, 1],
        ];
        for m in plaintexts {
            let ct = encrypt(&mut rng, &params, &pk, m);
            let decoded = decrypt(&params, &sk, &ct);
            assert_eq!(&decoded, m, "decrypt(encrypt({:?})) = {:?}", m, decoded);
        }
    }

    #[test]
    fn encrypt_decrypt_roundtrip_random_n4() {
        let params = BfvParams::toy_n4();
        let mut rng = ChaCha20Rng::from_seed([0xCD; 32]);
        let (sk, pk) = keygen(&mut rng, &params);

        let mut seed = 0xDEADBEEFu64;
        for _ in 0..50 {
            let mut m = vec![0u64; 4];
            for c in m.iter_mut() {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *c = (seed >> 17) % params.t;
            }
            let ct = encrypt(&mut rng, &params, &pk, &m);
            let decoded = decrypt(&params, &sk, &ct);
            assert_eq!(decoded, m);
        }
    }

    #[test]
    fn encrypt_decrypt_roundtrip_n1024_binary() {
        // t=2 binary plaintext at n=1024, q=12289.
        let params = BfvParams::toy_n1024();
        let mut rng = ChaCha20Rng::from_seed([0xEE; 32]);
        let (sk, pk) = keygen(&mut rng, &params);

        for trial in 0..3 {
            let m: Vec<u64> = (0..params.n).map(|i| ((i + trial) as u64) & 1).collect();
            let ct = encrypt(&mut rng, &params, &pk, &m);
            let decoded = decrypt(&params, &sk, &ct);
            assert_eq!(decoded, m, "trial {} failed", trial);
        }
    }
}
