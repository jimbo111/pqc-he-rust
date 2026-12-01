//! BFV decryption: m = ⌊(t/q) · (c_0 + c_1·s + c_2·s² + ...)⌉ mod t.

use alloc::vec::Vec;
use lattice_math::ntt::ntt_inverse;
use lattice_math::rns_poly::RnsPoly;
use zeroize::Zeroizing;

use crate::ciphertext::Ciphertext;
use crate::error::Error;
use crate::keygen::SecretKey;
use crate::params::BfvParams;

extern crate alloc;

/// 암호문의 phase `m̃ = Σ ct[i] · s^i mod q` (coefficient domain). `decrypt` 와 noise budget 이 공유.
///
/// 결과는 `Δ·m + noise` 를 담으므로 secret — `Zeroizing` 으로 반환.
///
/// 호출 전에 `ct.validate(params)` 와 `sk.check_shape(params)` 가 통과해야 한다 (`try_*` 가 보장).
fn phase(params: &BfvParams, sk: &SecretKey, ct: &Ciphertext) -> Zeroizing<Vec<u64>> {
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
///
/// 마지막 단계 `round(t·m̃/q) mod t` 는 **HPS `decrypt_scale`** (k = 1 인 RNS — `hom_mul` 과 같은 경로) 로 계산한다:
/// `round(t·m̃/q) ≡ −[t·m̃]_q · q⁻¹ (mod t)`, Barrett 곱과 mask 보정만 쓴다 (BFV-9). 이전 구현은 secret phase 에
/// u128 `/ q` 와 `% t` (가변 시간 libcall `__udivti3` / `__umodti3`) 를 썼다.
///
/// 이전 식 `⌊(t·m̃ + ⌊q/2⌋)/q⌋ mod t` 와 bit-exact — 단 `[t·m̃]_q` 가 반올림 경계 `±q/2` 의 `≈ 2^-52·q` 이내
/// (q ≥ 2^52 일 때만 가능, noise budget 0 인 지점) 이면 f64 보정이 다른 대표값을 골라 그 계수가 ±1 달라질 수 있다
/// ([`crate::rns_bfv::hps`] 모듈 doc — RNS decrypt 와 같은 성질, 테스트 `hps_decrypt_matches_u128_reference`).
///
/// 암호문 / 키의 모양이 틀리면 panic — `Result` 판은 [`try_decrypt`].
pub fn decrypt(params: &BfvParams, sk: &SecretKey, ct: &Ciphertext) -> Vec<u64> {
    try_decrypt(params, sk, ct).unwrap_or_else(|e| panic!("bfv::decrypt: {e}"))
}

/// [`decrypt`] 의 `Result` 판 (BFV-3) — 암호문은 [`Ciphertext::validate`], 비밀키는 길이를 검사한다.
/// 성분 0 개 / 길이가 다른 성분 / residue ≥ q 는 이전에 index panic 이거나 (release) 조용히 틀린 값이었다.
///
/// ⚠️ `Ok` 는 "모양이 맞다" 는 뜻일 뿐이다. 신뢰할 수 없는 암호문의 복호 결과를 밖으로 돌려주면 안 된다는
/// 점은 그대로다 (crate doc 의 보안 모델).
pub fn try_decrypt(params: &BfvParams, sk: &SecretKey, ct: &Ciphertext) -> Result<Vec<u64>, Error> {
    ct.validate(params)?;
    sk.check_shape(params)?;
    let mut m_tilde = phase(params, sk, ct);
    // phase (= Δ·m + noise) 는 secret → RnsPoly 로 옮긴 뒤에도 drop 시 zeroize.
    let phase_rns = Zeroizing::new(RnsPoly::from_residues(alloc::vec![core::mem::take(&mut *m_tilde)]));
    Ok(params.hps.decrypt_scale(&phase_rns))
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
/// **잡음이 아직 `q/2` 를 넘지 않은** 암호문에서는 budget > 0 ⇔ 복호화 정확이고, 0 이면 실패했거나 직전이다.
/// 주의: budget 은 `[t·m̃]_q` 의 centered 크기라 **이미 잡음이 넘친 (wrap 한) 암호문도 확률 ≈ 2^−B 로
/// "budget ≥ B" 로 보인다** — 작은 q 에서는 흔하다 (q = 17, t = 8 은 fresh 부터 budget 1 인데 복호가 틀림).
/// 즉 budget 은 정상 회로의 여유를 재는 진단값이지, 임의 암호문의 정확성 증명이 아니다. 곱셈마다 대략
/// `log2(t·N·‖s‖)` 비트씩 소모 — `dir/noise-notes.md` 참조 (REVIEW R-20).
///
/// 암호문 / 키의 모양이 틀리면 panic — `Result` 판은 [`try_invariant_noise_budget`].
pub fn invariant_noise_budget(params: &BfvParams, sk: &SecretKey, ct: &Ciphertext) -> u32 {
    try_invariant_noise_budget(params, sk, ct).unwrap_or_else(|e| panic!("bfv::invariant_noise_budget: {e}"))
}

/// [`invariant_noise_budget`] 의 `Result` 판 (BFV-3).
pub fn try_invariant_noise_budget(params: &BfvParams, sk: &SecretKey, ct: &Ciphertext) -> Result<u32, Error> {
    ct.validate(params)?;
    sk.check_shape(params)?;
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
    Ok(budget_bits(q, norm))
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

    /// 이전 구현 (BFV-9 이전) 의 마지막 단계 — u128 나눗셈. bit-exact 비교용 reference.
    fn round_u128_reference(q: u64, t: u64, phase: &[u64]) -> Vec<u64> {
        let (q, t) = (q as u128, t as u128);
        phase.iter().map(|&c| (((t * c as u128 + q / 2) / q) % t) as u64).collect()
    }

    /// phase 를 직접 지정한 암호문 (c0 = NTT(phase), c1 = 0) — sk 와 무관하게 `decrypt` 의 반올림만 본다.
    fn ct_with_phase(p: &BfvParams, phase: &[u64]) -> Ciphertext {
        let mut c0 = phase.to_vec();
        lattice_math::ntt::ntt_forward(&mut c0, &p.ntt);
        Ciphertext { components_ntt: vec![c0, vec![0u64; p.n]] }
    }

    /// BFV-9: HPS 경로 decrypt 가 이전 u128 식과 bit-exact.
    /// - 임의 phase: 모든 (q, t) 에서 정확히 같다.
    /// - 반올림 경계 (`[t·m̃]_q ≈ ±q/2`): q < 2^50 이면 여전히 정확히 같고, 62-bit q 에서는 경계의 2^10 이내에서만
    ///   ±1 (mod t) 차이를 허용 (f64 보정 — doc 참조), 그 밖 (거리 ≥ 2^12) 은 정확히 같다.
    #[test]
    fn hps_decrypt_matches_u128_reference() {
        use rand_chacha::rand_core::RngCore;
        let u = crate::SecretDist::UniformTernary;
        let n = 64usize;
        let q62 = ntt_prime(62, n); // < 2^62 의 최대 NTT prime
        let cases: [(u64, u64); 9] = [
            (ntt_prime(13, n), 2),
            (ntt_prime(13, n), 257),
            (ntt_prime(30, n), 65537),
            (ntt_prime(50, n), 2),
            (ntt_prime(50, n), 65537),
            (ntt_prime(50, n), (1u64 << 40) + 15),
            (q62, 2),
            (q62, 65537),
            (q62, (1u64 << 60) + 1),
        ];
        let mut rng = ChaCha20Rng::from_seed([0xD9; 32]);
        let mut through_params = 0;
        for (q, t) in cases {
            // 반올림 산술 자체는 t 가 q 에 가까워도 정의된다 → `HpsContext` 를 직접 쓴다. 그런 (q, t) 는 이제
            // `BfvParams` 로는 만들 수 없다 (`PlaintextModulusTooLarge` — fresh 암호문도 복호 불가). 만들 수 있는
            // 조합에서는 `decrypt` (phase 계산 + 같은 반올림) 가 같은 값을 내는지도 본다.
            let hps = crate::rns_bfv::hps::HpsContext::new(n, &[q], t);
            let with_params = BfvParams::try_new_auto_psi(n, q, t, u, 1).ok().map(|p| {
                let (sk, _) = keygen(&mut rng, &p);
                (p, sk)
            });
            through_params += with_params.is_some() as usize;
            let decrypt = |phase: &[u64]| -> Vec<u64> {
                let got = hps.decrypt_scale(&RnsPoly::from_residues(vec![phase.to_vec()]));
                if let Some((p, sk)) = &with_params {
                    assert_eq!(super::decrypt(p, sk, &ct_with_phase(p, phase)), got, "q={q} t={t}");
                }
                got
            };
            let m = lattice_math::mod_arith::Modulus::new(q);
            let t_inv = m.inv(t % q);
            // (1) 임의 phase + 양 끝.
            for round in 0..200 {
                let mut phase: Vec<u64> = (0..n).map(|_| rng.next_u64() % q).collect();
                if round == 0 {
                    phase[..4].copy_from_slice(&[0, 1, q - 1, q / 2]);
                }
                // 경계 근처 (거리 < 2^12) 는 (2) 에서 따로 — 임의 phase 가 우연히 들어갈 확률은 62-bit q 에서 ≈ 2^-49.
                assert_eq!(decrypt(&phase), round_u128_reference(q, t, &phase), "q={q} t={t}");
            }
            // (2) 반올림 경계: t·c ≡ ⌊q/2⌋ + δ (mod q).
            let deltas: Vec<i64> = (-32..=32).chain([-(1 << 12), 1 << 12, -(1 << 20), 1 << 20]).collect();
            for chunk in deltas.chunks(n) {
                let mut phase = vec![0u64; n];
                for (c, &d) in phase.iter_mut().zip(chunk) {
                    let target = (q / 2).wrapping_add_signed(d) % q;
                    *c = m.mul(target, t_inv);
                }
                let got = decrypt(&phase);
                let want = round_u128_reference(q, t, &phase);
                for (j, &d) in chunk.iter().enumerate() {
                    if q < 1 << 50 || d.unsigned_abs() >= 1 << 12 {
                        assert_eq!(got[j], want[j], "q={q} t={t} δ={d}");
                    } else {
                        let diff = (got[j] + t - want[j]) % t;
                        assert!(diff == 0 || diff == 1 || diff == t - 1, "q={q} t={t} δ={d}: {} vs {}", got[j], want[j]);
                    }
                }
            }
        }
        assert_eq!(through_params, 5, "the five decryptable (q, t) pairs must also go through decrypt()");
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
            // 정상 회로 (잡음이 q/2 를 넘기 전) 에서는 budget > 0 ⇒ 정확 — 이 q ≈ 2^40 에서 wrap 한 암호문이
            // 우연히 budget > 0 으로 보일 확률은 무시할 만하다. (역은 아님: 0 이어도 운 좋게 맞을 수 있음.)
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
