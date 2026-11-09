//! BFV decryption: m = ⌊(t/q) · (c_0 + c_1·s + c_2·s² + ...)⌉ mod t.

use alloc::vec::Vec;
use lattice_math::ntt::ntt_inverse;
use zeroize::Zeroizing;

use crate::ciphertext::Ciphertext;
use crate::keygen::SecretKey;
use crate::params::BfvParams;

extern crate alloc;

/// 암호문의 phase `m̃ = Σ ct[i] · s^i mod q` (coefficient domain). `decrypt` 와 noise budget 이 공유.
///
/// 결과는 `Δ·m + noise` 를 담으므로 secret — `Zeroizing` 으로 반환.
fn phase(params: &BfvParams, sk: &SecretKey, ct: &Ciphertext) -> Zeroizing<Vec<u64>> {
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
    m_tilde
}

/// Decrypt `ct` using `sk`. Output: plaintext coefficients ∈ [0, t).
pub fn decrypt(params: &BfvParams, sk: &SecretKey, ct: &Ciphertext) -> Vec<u64> {
    let m_tilde = phase(params, sk, ct);

    // Round: m_j = ⌊(t · m̃_j + q/2) / q⌋ mod t.
    let q = params.q as u128;
    let t = params.t as u128;
    let half_q = q / 2;
    m_tilde
        .iter()
        .map(|&c| {
            let num = t * c as u128 + half_q;
            ((num / q) % t) as u64
        })
        .collect()
}

/// **Invariant noise budget** (bits) — SEAL `Decryptor::invariant_noise_budget` 와 같은 정의.
///
/// `t·m̃ ≡ t·v − (q mod t)·m (mod q)` 이므로 `v_j = [t·m̃_j]_q` (centered) 의 크기가
/// invariant noise × q. 복호화가 맞으려면 `‖v‖∞ < q/2`. 남은 여유:
///
/// ```text
/// budget = bits(q) − bits(max_j |[t·m̃_j]_q|) − 1      (음수면 0 으로 clamp)
/// ```
///
/// budget > 0 이면 복호화가 정확함이 보장된다. 0 이면 실패했거나 직전. 곱셈마다 대략
/// `log2(t·N·‖s‖)` 비트씩 소모 — `dir/noise-notes.md` 참조 (REVIEW R-20).
pub fn invariant_noise_budget(params: &BfvParams, sk: &SecretKey, ct: &Ciphertext) -> u32 {
    let m_tilde = phase(params, sk, ct);
    let q = params.q as u128;
    let t = params.t as u128;
    let norm = m_tilde
        .iter()
        .map(|&c| {
            let v = (t * c as u128) % q;
            if v > q / 2 { q - v } else { v }
        })
        .max()
        .unwrap_or(0);
    budget_bits(q, norm)
}

/// `bits(q) − bits(norm) − 1`, 0 이하는 0. RNS 판과 공유.
pub(crate) fn budget_bits(q: u128, norm: u128) -> u32 {
    let bits = |x: u128| 128 - x.leading_zeros();
    bits(q).saturating_sub(bits(norm)).saturating_sub(1)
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

    /// n=1024, t=2 용 NTT prime (q ≡ 1 mod 2048) 중 2^bits 미만 최대값.
    fn ntt_prime(bits: u32, n: usize) -> u64 {
        let step = 2 * n as u64;
        let mut q = ((1u64 << bits) / step) * step + 1;
        while !lattice_math::primes::is_prime_u64(q) {
            q -= step;
        }
        q
    }

    #[test]
    fn noise_budget_tracks_decryption_correctness() {
        use crate::ops::hom_mul;
        use crate::relin::{keygen_relin, relinearize};
        let n = 1024;
        let q = ntt_prime(40, n);
        let params = BfvParams::new_auto_psi(n, q, 2, crate::SecretDist::UniformTernary, 21);
        let mut rng = ChaCha20Rng::from_seed([0x0B; 32]);
        let (sk, pk) = keygen(&mut rng, &params);
        let rk = keygen_relin(&mut rng, &params, &sk, 16);
        let mut one = vec![0u64; n];
        one[0] = 1;

        let mut ct = encrypt(&mut rng, &params, &pk, &one);
        let mut prev = invariant_noise_budget(&params, &sk, &ct);
        assert!(prev > 0, "fresh ciphertext must have budget");
        let mut saw_exhaustion = false;
        for _ in 0..8 {
            let f = encrypt(&mut rng, &params, &pk, &one);
            ct = relinearize(&params, &hom_mul(&params, &ct, &f), &rk);
            let b = invariant_noise_budget(&params, &sk, &ct);
            let correct = decrypt(&params, &sk, &ct) == one;
            // budget > 0 ⇒ 정확. (역은 아님: 0 이어도 운 좋게 맞을 수 있음.)
            if b > 0 {
                assert!(correct, "budget {b} > 0 but decryption failed");
                assert!(b < prev, "budget must shrink after a multiplication ({prev} → {b})");
            } else {
                saw_exhaustion = true;
                break;
            }
            prev = b;
        }
        assert!(saw_exhaustion, "q ≈ 2^40 must run out of budget within 8 multiplications");
    }

    #[test]
    fn toy_n1024_has_no_room_for_a_multiplication() {
        // REVIEW R-18: 이 preset 은 곱셈 0 회 — budget 으로 확인.
        use crate::ops::hom_mul;
        let params = BfvParams::toy_n1024();
        let mut rng = ChaCha20Rng::from_seed([0x0C; 32]);
        let (sk, pk) = keygen(&mut rng, &params);
        let m = vec![1u64; params.n];
        let ct = encrypt(&mut rng, &params, &pk, &m);
        assert!(invariant_noise_budget(&params, &sk, &ct) > 0);
        let prod = hom_mul(&params, &ct, &ct);
        assert_eq!(invariant_noise_budget(&params, &sk, &prod), 0);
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
