//! Multi-prime modulus switching — drop highest prime from RNS basis.
//!
//! Maps `ct mod Q` → `ct' mod Q'` where `Q' = Q / q_last`.
//! `ct'_i ≈ round(ct_i · Q'/Q)` per polynomial coefficient.

use alloc::vec::Vec;
use lattice_math::mod_arith::ct_mask;
use lattice_math::ntt::{ntt_forward, ntt_inverse, NttTables};
use lattice_math::rns_poly::RnsPoly;

use super::ciphertext::RnsCiphertext;
use super::keygen::RnsSecretKey;
use super::params::RnsBfvParams;
use crate::error::{Error, ParamError};

extern crate alloc;

/// Drop the last prime (highest by convention) from `params` → returns shrunk params.
///
/// ψ_i 는 `params.psis` 에서 그대로 가져온다 — 재탐색 없음. (이전 brute-force 재탐색은
/// 36-bit SEAL prime 에서 비현실적이었고, 다른 ψ 를 고르면 상위 level 의 NTT-domain 데이터와
/// 호환되지 않는 table 이 생겼다.) **special prime 은 그대로 유지**한다 — 상위 level 에서 만든
/// relin / Galois key 가 하위 level 에서도 동작하고, `security_level()` 은 `bits(Q') + bits(P)` 로 판정.
///
/// 하위 level 이 성립하지 않으면 panic — [`try_next_level_params`] 는 같은 일을 `Result` 로.
#[deprecated(since = "0.2.0", note = "use try_next_level_params: returns bfv::ParamError instead of panicking on invalid input")]
pub fn next_level_params(params: &RnsBfvParams) -> RnsBfvParams {
    assert!(params.k() >= 2, "cannot drop prime from single-prime basis");
    try_next_level_params(params).unwrap_or_else(|e| panic!("RnsBfvParams: {e}"))
}

/// [`next_level_params`] 의 `Result` 판 (BFV-2). 실패하는 경우:
/// - 소수가 1 개뿐 → [`ParamError::PrimeCount`]`(0)` (뗄 소수가 없음);
/// - 남는 `Q' = Q / q_last` 가 `2t` 미만 → [`ParamError::DeltaTooSmall`] (t 가 큰 파라미터의 최하위 level);
/// - 남는 `Q'` 가 fresh 복호 조건 `2·(t·B + (t − 1)²) < Q'` 을 못 채움 → [`ParamError::PlaintextModulusTooLarge`];
/// - 남는 소수 중 가장 작은 것이 `2η` 이하 → [`ParamError::EtaOutOfRange`] (불가능 — 상위 level 이 이미 검사).
pub fn try_next_level_params(params: &RnsBfvParams) -> Result<RnsBfvParams, ParamError> {
    let k = params.k();
    if k < 2 {
        return Err(ParamError::PrimeCount(k - 1));
    }
    params.try_lower_level(k - 1)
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
/// 같아야 하므로 (`next_level_params` 가 보장) 확인한다.
///
/// `from` / `to` 가 이웃 level 이 아니거나 암호문이 검증을 통과하지 못하면 panic — `Result` 판은
/// [`try_mod_switch`].
#[deprecated(since = "0.2.0", note = "use try_mod_switch: returns bfv::Error instead of panicking on invalid input")]
pub fn mod_switch(
    from: &RnsBfvParams,
    to: &RnsBfvParams,
    ct: &RnsCiphertext,
) -> RnsCiphertext {
    try_mod_switch(from, to, ct).unwrap_or_else(|e| panic!("rns_bfv::mod_switch: {e}"))
}

/// [`mod_switch`] 의 `Result` 판 (BFV-3): `to` 가 `from` 의 바로 아래 level (소수 하나 적고, 남는 소수와 ψ 가
/// 같고, N 과 special prime 이 같음) 이 아니면 [`Error::ParamsMismatch`], 암호문은 `from` 기준 [`RnsCiphertext::validate`].
pub fn try_mod_switch(from: &RnsBfvParams, to: &RnsBfvParams, ct: &RnsCiphertext) -> Result<RnsCiphertext, Error> {
    let k = from.k();
    if to.k() + 1 != k {
        return Err(Error::ParamsMismatch("mod_switch drops exactly one prime"));
    }
    if to.n != from.n {
        return Err(Error::ParamsMismatch("mod_switch levels must share N"));
    }
    if from.basis.primes()[..k - 1] != to.basis.primes()[..] {
        return Err(Error::ParamsMismatch("to must keep from's first k−1 primes"));
    }
    if from.psis[..k - 1] != to.psis[..] {
        return Err(Error::ParamsMismatch("NTT roots must match across levels"));
    }
    // 암호문 자체는 special prime 과 무관하지만, P 가 다른 params 는 "같은 체인의 아래 level" 이 아니다 —
    // 상위 level 의 평가 키가 그 params 에서 동작하지 않는다 (fuzz `bfv_ct_malformed` 가 찾은 느슨함).
    if from.special_prime() != to.special_prime() {
        return Err(Error::ParamsMismatch("mod_switch levels must share the special prime"));
    }
    ct.validate(from)?;

    let q_l = from.basis.primes()[k - 1];
    let components = ct
        .components
        .iter()
        .map(|comp| {
            let mut last = comp.residues[k - 1].clone();
            ntt_inverse(&mut last, &from.ntt_tables()[k - 1]);
            RnsPoly { residues: divide_round_by_prime(&last, q_l, &comp.residues[..k - 1], to.ntt_tables()) }
        })
        .collect();
    Ok(RnsCiphertext { components })
}

/// `round(x / p) mod q_j` — RNS 에서 소수 하나 (`p`) 를 나눠 떼는 공통 연산 (REF-14). [`try_mod_switch`] (`p` =
/// 마지막 data prime) 와 key switching 의 ModDown ([`super::relin`], `p` = special prime) 이 같이 쓴다.
///
/// ```text
/// r    = [x]_p 를 (−p/2, p/2] 로 centered         (x − r 는 p 의 배수, |r/p| ≤ 1/2)
/// out_j = (x_j − NTT_j(r mod q_j)) · p⁻¹  mod q_j  = (x − r)/p mod q_j
/// ```
///
/// - `x_p_coeff`: `x mod p` 의 **계수 도메인** residue (`< p`).
/// - `rest_ntt[j]`: `x mod q_j` 의 NTT 도메인 residue; `tables[j]` 가 그 소수의 table (modulus 포함).
///
/// 암호문 (공개 데이터) 전용이지만 분기는 없다 (PERF-3): 이전의 `if c > p/2 { … c % q … }` 는 계수마다 50/50 으로
/// 갈리는 예측 불가 분기 + 나눗셈이었다. `c mod q_j` 는 Shoup 곱 (`w = 1`, 임의의 u64 입력에 정확), centered 보정은
/// mask, 마지막 `· p⁻¹` 도 Shoup. 결과는 이전 식과 bit-exact (lifted reference 테스트).
pub(crate) fn divide_round_by_prime(
    x_p_coeff: &[u64],
    p: u64,
    rest_ntt: &[Vec<u64>],
    tables: &[NttTables],
) -> Vec<Vec<u64>> {
    debug_assert_eq!(rest_ntt.len(), tables.len());
    let half = p / 2;
    let mut r = alloc::vec![0u64; x_p_coeff.len()];
    rest_ntt
        .iter()
        .zip(tables)
        .map(|(x_j, tab)| {
            let m = tab.modulus();
            let p_mod_q = p % m.q();
            let one_shoup = m.shoup(1);
            let p_inv = m.inv(p_mod_q);
            let p_inv_shoup = m.shoup(p_inv);
            for (o, &c) in r.iter_mut().zip(x_p_coeff) {
                // c > p/2 이면 r = c − p.
                *o = m.sub(m.mul_shoup(c, 1, one_shoup), p_mod_q & ct_mask(c > half));
            }
            ntt_forward(&mut r, tab);
            x_j.iter().zip(&r).map(|(&x, &ri)| m.mul_shoup(m.sub(x, ri), p_inv, p_inv_shoup)).collect()
        })
        .collect()
}

/// Switch secret key correspondingly — drop residues for the dropped prime.
///
/// [`RnsSecretKey::at_level`] 의 옛 이름 (`_from` 은 쓰이지 않았다). `to` 가 키의 하위 level 이 아니면 panic.
#[deprecated(note = "use `RnsSecretKey::at_level(&to)` — it returns a Result and does not recompute the NTT")]
pub fn switch_sk(sk: &RnsSecretKey, _from: &RnsBfvParams, to: &RnsBfvParams) -> RnsSecretKey {
    sk.at_level(to).unwrap_or_else(|e| panic!("rns_bfv::switch_sk: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rns_bfv::decrypt::try_decrypt;
    use crate::rns_bfv::encrypt::try_encrypt;
    use crate::rns_bfv::keygen::keygen;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    /// 이전 lifted-u128 구현 — RNS-native 판과의 bit-exact 동등성 검증용 reference.
    fn mod_switch_lifted_reference(from: &RnsBfvParams, to: &RnsBfvParams, ct: &RnsCiphertext) -> RnsCiphertext {
        let (q_from, q_to) = (from.basis.q_total().unwrap(), to.basis.q_total().unwrap());
        let half_q_from = q_from / 2;
        let components = ct
            .components
            .iter()
            .map(|comp| {
                let scaled: Vec<u128> = comp
                    .to_coeff(from.ntt_tables())
                    .to_lifted_u128(&from.basis)
                    .iter()
                    .map(|&x| ((x * q_to + half_q_from) / q_from) % q_to)
                    .collect();
                RnsPoly::from_lifted_u128(&scaled, &to.basis).into_ntt(to.ntt_tables())
            })
            .collect();
        RnsCiphertext { components }
    }

    #[test]
    fn rns_native_matches_lifted_reference_bit_exact() {
        use crate::rns_bfv::ops::{try_hom_add, try_hom_mul};
        let from = RnsBfvParams::try_new_auto_psi(8, vec![7681, 65537, 12289, 40961], 8, crate::SecretDist::UniformTernary, 1).unwrap();
        let to = try_next_level_params(&from).unwrap();
        let mut rng = ChaCha20Rng::from_seed([0x5A; 32]);
        let (_sk, pk) = keygen(&mut rng, &from);
        for trial in 0..20u64 {
            let m1: Vec<u64> = (0..8).map(|i| (i * 3 + trial) % 8).collect();
            let m2: Vec<u64> = (0..8).map(|i| (i + 5 * trial) % 8).collect();
            let c1 = try_encrypt(&mut rng, &from, &pk, &m1).unwrap();
            let c2 = try_encrypt(&mut rng, &from, &pk, &m2).unwrap();
            // fresh, 덧셈 결과, 3-component 곱 결과 모두 비교 (계수 분포가 다름).
            for ct in [c1.clone(), try_hom_add(&from, &c1, &c2).unwrap()] {
                let a = try_mod_switch(&from, &to, &ct).unwrap();
                let b = mod_switch_lifted_reference(&from, &to, &ct);
                assert_eq!(a.components, b.components, "trial {trial}");
            }
            let small_from = RnsBfvParams::try_new_auto_psi(4, vec![7681, 65537], 8, crate::SecretDist::UniformTernary, 1).unwrap();
            let small_to = try_next_level_params(&small_from).unwrap();
            let (_s2, p2) = keygen(&mut rng, &small_from);
            let d1 = try_encrypt(&mut rng, &small_from, &p2, &[1, 2, 3, 4]).unwrap();
            let d2 = try_encrypt(&mut rng, &small_from, &p2, &[4, 3, 2, 1]).unwrap();
            let prod = try_hom_mul(&small_from, &d1, &d2).unwrap();
            assert_eq!(
                try_mod_switch(&small_from, &small_to, &prod).unwrap().components,
                mod_switch_lifted_reference(&small_from, &small_to, &prod).components
            );
        }
    }

    /// BFV-2 회귀: 하위 level 이 성립하지 않을 때 `Err` (이전엔 `next_level_params` 가 panic 뿐).
    // deprecated panic wrapper 의 동작 (같은 검증 + panic) 을 고정하는 테스트 — 결정 A3.
    #[allow(deprecated)]
    #[test]
    fn try_next_level_params_reports_instead_of_panicking() {
        let u = crate::SecretDist::UniformTernary;
        // Q = 17·786433 ≈ 1.3·10^7, t = 1000: 최상위는 성립 (2·(t·B + (t − 1)²) ≈ 2.0·10^6 < Q), 하위 (Q' = 17) 는 Δ = 0.
        let top = RnsBfvParams::try_new_auto_psi(4, vec![17, 786433], 1000, u, 1).unwrap();
        assert_eq!(try_next_level_params(&top).err(), Some(ParamError::DeltaTooSmall { t: 1000 }));
        assert!(std::panic::catch_unwind(|| next_level_params(&top)).is_err());
        // Δ ≥ 2 여도 fresh 복호 조건이 깨지는 하위 level: Q' = 17, t = 8 (Δ = 2, 2·(t·B + 49) = 242 ≥ 17).
        let top = RnsBfvParams::try_new_auto_psi(4, vec![17, 7681], 8, u, 1).unwrap();
        assert_eq!(try_next_level_params(&top).err(), Some(ParamError::PlaintextModulusTooLarge { t: 8 }));
        let one = RnsBfvParams::try_new_auto_psi(4, vec![7681], 8, u, 1).unwrap();
        assert_eq!(try_next_level_params(&one).err(), Some(ParamError::PrimeCount(0)));
        let ok = RnsBfvParams::try_new_auto_psi(4, vec![7681, 65537], 8, u, 1).unwrap();
        let low = try_next_level_params(&ok).unwrap();
        assert_eq!((low.k(), low.special_prime()), (1, ok.special_prime()));
    }

    #[test]
    fn drop_one_prime_preserves_correctness() {
        // 2 primes → after switch, 1 prime.
        let from = RnsBfvParams::try_new_auto_psi(4, vec![7681, 65537], 8, crate::SecretDist::UniformTernary, 1).unwrap();
        let mut rng = ChaCha20Rng::from_seed([0xCC; 32]);
        let (sk, pk) = keygen(&mut rng, &from);

        let m = vec![3u64, 1, 4, 1];
        let ct = try_encrypt(&mut rng, &from, &pk, &m).unwrap();

        // Decrypt before switch.
        let dec_pre = try_decrypt(&from, &sk, &ct).unwrap();
        assert_eq!(dec_pre, m, "pre-switch decrypt");

        // Switch.
        let to = try_next_level_params(&from).unwrap();
        assert_eq!(to.k(), 1);
        let ct2 = try_mod_switch(&from, &to, &ct).unwrap();
        let sk2 = sk.at_level(&to).unwrap();

        // Decrypt after switch.
        let dec_post = try_decrypt(&to, &sk2, &ct2).unwrap();
        assert_eq!(dec_post, m, "post-switch decrypt");
    }

    #[test]
    fn three_to_two_to_one() {
        // 3 primes → 2 primes → 1 prime.
        let from = RnsBfvParams::try_new_auto_psi(4, vec![7681, 65537, 12289], 8, crate::SecretDist::UniformTernary, 1).unwrap();
        let mut rng = ChaCha20Rng::from_seed([0xDD; 32]);
        let (sk, pk) = keygen(&mut rng, &from);

        let m = vec![5u64, 2, 7, 3];
        let ct = try_encrypt(&mut rng, &from, &pk, &m).unwrap();

        let mid = try_next_level_params(&from).unwrap();
        let ct_mid = try_mod_switch(&from, &mid, &ct).unwrap();
        let sk_mid = sk.at_level(&mid).unwrap();
        let dec_mid = try_decrypt(&mid, &sk_mid, &ct_mid).unwrap();
        assert_eq!(dec_mid, m, "mid-level decrypt");

        let low = try_next_level_params(&mid).unwrap();
        assert_eq!(low.k(), 1);
        let ct_low = try_mod_switch(&mid, &low, &ct_mid).unwrap();
        let sk_low = sk_mid.at_level(&low).unwrap();
        let dec_low = try_decrypt(&low, &sk_low, &ct_low).unwrap();
        assert_eq!(dec_low, m, "low-level decrypt");
    }
}
