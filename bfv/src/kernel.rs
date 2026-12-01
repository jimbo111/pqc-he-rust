//! prime 하나에 대한 BFV 핵심 loop — [`crate::rns_bfv`] 가 prime 마다 한 번씩 부른다.
//!
//! single-prime BFV 는 k = 1 인 RNS 다 (REF-13): 최상위 모듈의 keygen / encrypt / decrypt / HomAdd / HomMul 은
//! 자체 산술 없이 [`crate::rns_bfv`] 의 본체를 k = 1 로 부른다 ([`crate::BfvParams`] 가 k = 1 params 를 감싸고,
//! 암호문 · 키는 `slice::from_ref` 로 한 행짜리 view 가 된다 — 복사 없음). 그래서 같은 seed 에서 두 변종의 키 ·
//! 암호문은 bit 단위로 같다 (테스트 `single_prime_is_bit_identical_to_k1_rns`,
//! `single_prime_fixed_seed_pipeline_hash_is_pinned`). RNG 는 여기서 쓰지 않는다 — 호출자가 signed 표본을 넘긴다.
//!
//! 모든 함수는 secret 을 다룬다 (오차, ephemeral `u`, 평문, phase). 산술은 Barrett / Shoup 곱과 mask 보정뿐이고
//! (secret 의존 분기 · 나눗셈 없음), secret 임시값은 `Zeroizing` 이다. 여러 항의 합은 u128 에 모아 Barrett 을
//! 한 번만 한다 (`a·b + c < 2^124 + 2^62`) — 항마다 `mul` + `add` 를 하던 이전 코드와 값은 같다 (정확한 mod 연산).

use alloc::vec::Vec;
use lattice_math::mod_arith::ct_mask;
use lattice_math::ntt::{ntt_forward, ntt_inverse, NttTables};
use lattice_math::sampler::signed_to_mod;
use zeroize::Zeroizing;

/// k = 1 RNS 다항식 (행 하나) 의 그 행을 꺼낸다 — single-prime 타입으로 옮길 때 (복사 없음). 행이 없으면 panic.
pub(crate) fn only_row(rows: Vec<Vec<u64>>) -> Vec<u64> {
    debug_assert_eq!(rows.len(), 1, "single-prime view must have exactly one RNS row");
    rows.into_iter().next().expect("k = 1")
}

/// signed 작은 계수 (`|x| < q`) → mod q (branchless) → NTT.
pub(crate) fn signed_to_ntt(x: &[i64], tab: &NttTables) -> Vec<u64> {
    let q = tab.modulus().q();
    let mut r: Vec<u64> = x.iter().map(|&v| signed_to_mod(v, q)).collect();
    ntt_forward(&mut r, tab);
    r
}

/// 공개키의 한 prime 행: `a` (uniform, **계수 도메인** — 이 함수가 NTT 한다), `s` (NTT), `e` (signed 오차) →
/// `(b, a)` = `(−a·s + e, a)`, 둘 다 NTT 도메인.
pub(crate) fn public_key_row(mut a: Vec<u64>, s_ntt: &[u64], e_signed: &[i64], tab: &NttTables) -> (Vec<u64>, Vec<u64>) {
    let m = tab.modulus();
    ntt_forward(&mut a, tab);
    // e 노출 = s 노출 (b = −a·s + e) → drop 시 zeroize (REVIEW R-07).
    let e_ntt = Zeroizing::new(signed_to_ntt(e_signed, tab));
    let b = a.iter().zip(s_ntt).zip(e_ntt.iter()).map(|((&a, &s), &e)| m.sub(e, m.mul(a, s))).collect();
    (b, a)
}

/// 평문 scaling 의 반올림 항 (prime 과 무관, 암호화당 한 번): `fix_j = ⌊((Q mod t)·m_j + ⌊(t+1)/2⌋) / t⌋`.
///
/// `round(Q·m/t) = Δ·m + fix` (`Δ = ⌊Q/t⌋`, 동률은 올림) — SEAL `multiply_add_plain_with_scaling_variant` 와 같은
/// 식. `Δ·m` 만 더하면 `t·phase ≡ t·v − (Q mod t)·m` 의 둘째 항 (≈ t²) 이 invariant noise 에 남는다; `fix` 를 더하면
/// 그 항이 `|t·fix − (Q mod t)·m| ≤ t/2` 로 줄어든다 (`dir/noise-notes.md` §3.6: t = 65537 에서 fresh budget +6 bit).
///
/// 평문은 secret 이다 → 나눗셈 명령을 쓰지 않는다. Shoup 상수 `w = ⌊r·2^64/t⌋` (`r = Q mod t < t`),
/// `w_h = ⌊h·2^64/t⌋` (`h = ⌊(t+1)/2⌋ < t`) 로 `q̂ = ⌊(m·w + w_h)/2^64⌋`: 두 floor 의 오차 합이 `(m + 1)/2^64 < 1`
/// (`m < 2^62`) 이라 `q̂ ∈ {fix − 1, fix}` (Harvey 2014, Lemma 2 와 같은 논법). 나머지 `r·m + h − q̂·t ∈ [0, 2t)`
/// (`< 2^63`, wrapping 산술로 정확) 가 `t` 이상이면 1 을 더한다 — 계수당 [`ct_mask`] 한 번. 결과 `< t`
/// (`r ≤ t − 1`, `m ≤ t − 1` → `r·m + h < t²`).
pub(crate) fn plain_rounding_fix(m_coeff: &[u64], t: u64, q_mod_t: u64) -> Zeroizing<Vec<u64>> {
    debug_assert!(q_mod_t < t && t < 1 << 62);
    let half_up = t.div_ceil(2); // ⌊(t+1)/2⌋
    // 공개 상수 (params 당 고정).
    let w = (((q_mod_t as u128) << 64) / t as u128) as u64;
    let w_h = (((half_up as u128) << 64) / t as u128) as u64;
    Zeroizing::new(
        m_coeff
            .iter()
            .map(|&mj| {
                let q_hat = ((mj as u128 * w as u128 + w_h as u128) >> 64) as u64;
                let rem = q_mod_t.wrapping_mul(mj).wrapping_add(half_up).wrapping_sub(q_hat.wrapping_mul(t));
                q_hat.wrapping_add(1 & ct_mask(rem >= t))
            })
            .collect(),
    )
}

/// key level 암호화의 **special prime 행** — [`special_prime_row`] 의 출력, [`encrypt_row`] 가 data prime 마다 쓴다.
///
/// key level 암호문 `c' = (b·u + e1, a·u + e2) mod Q·P` 의 성분마다 `d = e − r + P` (`r = [c']_P` 를 `(−P/2, P/2]`
/// 로 centered) 를 **양의 정수 그대로** 갖고 있다 (prime 과 무관, `0 < d ≤ 2P < 2^63`).
/// data prime `q` 에서 `round(c'/P) = (c' − r)·P⁻¹ = (b·u)·P⁻¹ + (d·P⁻¹ − 1)` 이므로 prime 당 Shoup 곱 한 번이면 된다
/// (Shoup 곱은 임의의 u64 `d` 에 정확). ephemeral secret 에서 나온 값이고 암호문으로 나가지 않는다 → drop 시 zeroize.
pub(crate) struct SpecialRow {
    /// special prime P.
    p: u64,
    d0: Zeroizing<Vec<u64>>,
    d1: Zeroizing<Vec<u64>>,
}

/// key level (`Q·P`) 암호문의 mod P 행으로부터 [`SpecialRow`] 를 만든다. `pk_b` / `pk_a` = 공개키의 P 행 (NTT),
/// `tab` = P 의 table. NTT 1 회 (`u`) + INTT 2 회.
///
/// `x = (pk·u) mod P ∈ [0, P)` (계수 도메인) 이면 `c' ≡ z = x + e (mod P)`, `z ∈ (−P/2, 3P/2)` (`|e| < P/2` 는 params
/// 가 보장). centered 나머지는 `r = z − P·[z > P/2]` (z 를 `[0, P)` 로 줄이지 않아도 같은 값: `z < 0` 이면 `r = z`,
/// `z ≥ P` 이면 `r = z − P`) 이므로 `d = e − r + P = (P − x) + P·[z > P/2]` — 계수당 [`ct_mask`] 한 번, 분기 없음.
pub(crate) fn special_prime_row(
    u_signed: &[i64],
    e1_signed: &[i64],
    e2_signed: &[i64],
    pk_b: &[u64],
    pk_a: &[u64],
    tab: &NttTables,
) -> SpecialRow {
    let m = tab.modulus();
    let p = m.q();
    let half = (p / 2) as i64;
    let u_ntt = Zeroizing::new(signed_to_ntt(u_signed, tab));
    let row = |pk: &[u64], e_signed: &[i64]| -> Zeroizing<Vec<u64>> {
        let mut x: Zeroizing<Vec<u64>> = Zeroizing::new(pk.iter().zip(u_ntt.iter()).map(|(&k, &u)| m.mul(k, u)).collect());
        ntt_inverse(&mut x, tab);
        for (x, &e) in x.iter_mut().zip(e_signed) {
            debug_assert!(e.unsigned_abs() < p / 2);
            let z = *x as i64 + e; // P < 2^62 → i64 에 들어간다
            *x = (p - *x) + (p & ct_mask(z > half));
        }
        x
    };
    SpecialRow { p, d0: row(pk_b, e1_signed), d1: row(pk_a, e2_signed) }
}

/// 암호화의 한 prime 행 (NTT 도메인).
///
/// - `special = None` (data level 공개키, single-prime): `(c0, c1) = (b·u + e1 + round(Q·m/t), a·u + e2)`.
/// - `special = Some` (key level 공개키 — SEAL 방식): key level 암호문 `c' = (b·u + e1, a·u + e2) mod Q·P` 를
///   **P 로 나눠 반올림한 뒤** 평문 항을 더한다: `(c0, c1) = (round(c0'/P) + round(Q·m/t), round(c1'/P))`.
///   fresh 잡음 `v = e·u + e1 + e2·s` 가 `v/P + (반올림 ≤ ½)·(1 + ‖s‖₁)` 로 줄어든다 (`dir/noise-notes.md` §3.6:
///   SEAL `BFVDefault(4096)` 에서 +4 bit). `round(x/P) mod q = (x − r)·P⁻¹`, `r = [x]_P` centered `(−P/2, P/2]`
///   — `rns_bfv::mod_switch` 의 `divide_round_by_prime` 과 같은 식 · 같은 반올림 (bit-exact, 테스트로 고정).
///   따로 mod switch 하지 않고 계수 도메인 항 `(e − r)·P⁻¹` 과 `u·P⁻¹` 로 접어 넣는다 → data prime 당 NTT 는 그대로
///   3 회 (나중에 나누면 5 회), 추가 비용은 계수당 Shoup 곱 2 회 ([`SpecialRow`]) 와 P 행의 NTT 3 회.
///
/// 입력:
/// - `u`, `e1`, `e2`: signed 표본 (ephemeral secret — `u` 를 알면 이 암호문이 복호된다).
/// - `m_coeff`: 평문 계수 (`< t`; `t ≥ q` 여도 된다 — Shoup 곱은 임의의 u64 에 정확), `delta` = `Δ mod q`,
///   `fix` = [`plain_rounding_fix`] (`< t`; `round(Q·m/t) = Δ·m + fix`).
/// - `pk_b`, `pk_a`: 공개키의 이 prime 행.
///
/// `e1 + Δ·m + fix` 는 **계수 도메인에서 더한 뒤 NTT 한 번** (PERF-8: NTT 는 선형이라 따로 변환해 더한 것과 같은 값 —
/// prime 당 NTT 4 → 3 회). 평문에 `% q` 를 쓰지 않는다 (이전 RNS 판은 `m % q` — 평문에 대한 가변 시간 나눗셈).
/// 모든 계수 연산은 Shoup 곱 + mask 보정 (secret 의존 분기 없음); 분기는 공개값 (`t ≤ q`, `special` 유무) 뿐.
#[allow(clippy::too_many_arguments)]
pub(crate) fn encrypt_row(
    u_signed: &[i64],
    e1_signed: &[i64],
    e2_signed: &[i64],
    m_coeff: &[u64],
    fix: &[u64],
    t: u64,
    delta: u64,
    pk_b: &[u64],
    pk_a: &[u64],
    tab: &NttTables,
    special: Option<&SpecialRow>,
) -> (Vec<u64>, Vec<u64>) {
    let m = tab.modulus();
    let q = m.q();
    let delta_shoup = m.shoup(delta);
    // `fix < t`: t ≤ q 이면 이미 mod q 표현, 아니면 Shoup 곱 (w = 1) 으로 줄인다. 분기 조건은 공개값 (t, q).
    let fix_is_reduced = t <= q;
    let one_shoup = m.shoup(1);
    // `[0, 4q)` → `[0, q)` (mask 2 회). 여러 항 (각 `< q` 또는 `< 2q`) 을 먼저 더하고 한 번에 줄인다 — `4q < 2^64`.
    let reduce_4q = |x: u64| -> u64 {
        let x = x.wrapping_sub((2 * q) & ct_mask(x >= 2 * q));
        x.wrapping_sub(q & ct_mask(x >= q))
    };
    // 평문 항 round(Q·m/t) 의 두 조각 (각 `< q`): Δ·m, fix.
    let plain = |mj: u64, f: u64| -> u64 {
        let f = if fix_is_reduced { f } else { m.mul_shoup(f, 1, one_shoup) };
        m.mul_shoup(mj, delta, delta_shoup) + f
    };
    type Secret = Zeroizing<Vec<u64>>;
    let (u_ntt, mut e1_dm, mut e2_c): (Secret, Secret, Secret) = match special {
        None => (
            Zeroizing::new(signed_to_ntt(u_signed, tab)),
            // e + q ∈ (0, 2q) (|e| < q), Δ·m + fix < 2q.
            Zeroizing::new(
                e1_signed
                    .iter()
                    .zip(m_coeff)
                    .zip(fix)
                    .map(|((&e, &mj), &f)| reduce_4q((e as u64).wrapping_add(q) + plain(mj, f)))
                    .collect(),
            ),
            Zeroizing::new(e2_signed.iter().map(|&e| signed_to_mod(e, q)).collect()),
        ),
        Some(sp) => {
            // P⁻¹ mod q (공개 상수; P ≠ q 인 소수). (e − r)·P⁻¹ = d·P⁻¹ − 1 (d = e − r + P — `SpecialRow`).
            let p_inv = m.inv(sp.p % q);
            let p_inv_shoup = m.shoup(p_inv);
            // d·P⁻¹ − 1 을 `[0, 2q)` 로: Shoup 곱 (`< q`, 임의의 u64 `d` 에 정확) + (q − 1).
            let div_p = |d: u64| -> u64 { m.mul_shoup(d, p_inv, p_inv_shoup) + (q - 1) };
            // u·P⁻¹: `u + q` (`|u| < q` → `(0, 2q)`) 에 Shoup 곱 — ternary 가정을 kernel 에 넣지 않는다.
            let mut u: Secret =
                Zeroizing::new(u_signed.iter().map(|&v| m.mul_shoup((v as u64).wrapping_add(q), p_inv, p_inv_shoup)).collect());
            ntt_forward(&mut u, tab);
            (
                u,
                Zeroizing::new(
                    sp.d0.iter().zip(m_coeff.iter().zip(fix)).map(|(&d, (&mj, &f))| reduce_4q(div_p(d) + plain(mj, f))).collect(),
                ),
                Zeroizing::new(sp.d1.iter().map(|&d| reduce_4q(div_p(d))).collect()),
            )
        }
    };
    ntt_forward(&mut e1_dm, tab);
    ntt_forward(&mut e2_c, tab);
    let mul_add = |pk: &[u64], add: &[u64]| -> Vec<u64> {
        pk.iter()
            .zip(u_ntt.iter())
            .zip(add)
            .map(|((&p, &u), &x)| m.reduce_u128(p as u128 * u as u128 + x as u128))
            .collect()
    };
    (mul_add(pk_b, &e1_dm), mul_add(pk_a, &e2_c))
}

/// 복호의 한 prime 행: phase `Σ_i c_i·s^i` (Horner: `(…(c_d·s + c_{d−1})·s + …)·s + c_0`) → INTT.
///
/// `acc` (길이 N) 에 계수 도메인 phase 를 쓴다 — 호출자가 `Zeroizing` buffer 를 준다 (phase = `Δ·m + noise` 는
/// secret). Horner 라 `s^i` 사본도 `c_i·s^i` 임시 다항식도 없다 (PERF-8; 이전: `s` 사본 + 항마다 사본). 성분이
/// 2 개면 한 pass.
///
/// `rows` = 암호문 성분들의 이 prime 행 (`c_0, c_1, …`), 비어 있으면 panic (검증된 암호문은 ≥ 1 성분).
pub(crate) fn phase_row_into<'a>(
    acc: &mut [u64],
    mut rows: impl DoubleEndedIterator<Item = &'a [u64]>,
    s_ntt: &[u64],
    tab: &NttTables,
) {
    let m = tab.modulus();
    acc.copy_from_slice(rows.next_back().expect("validated ciphertext has ≥ 1 component"));
    for c in rows.rev() {
        for ((x, &ci), &s) in acc.iter_mut().zip(c).zip(s_ntt) {
            *x = m.reduce_u128(*x as u128 * s as u128 + ci as u128);
        }
    }
    ntt_inverse(acc, tab);
}

#[cfg(test)]
mod tests {
    use crate::rns_bfv::{self, RnsBfvParams};
    use crate::{BfvParams, SecretDist};
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    /// REF-13: single-prime 경로와 k = 1 RNS 경로 (data level 공개키) 는 같은 seed 에서 bit 단위로 같은 키 · 암호문 ·
    /// 곱 · 복호 결과를 낸다 (같은 kernel, 같은 RNG 순서). uniform / sparse secret, 작은 q 와 50-bit q.
    #[test]
    fn single_prime_is_bit_identical_to_k1_rns() {
        let q50 = lattice_math::primes::N1024_Q50;
        let cases = [
            (4usize, 7681u64, 8u64, SecretDist::UniformTernary, 1usize),
            (1024, q50, 257, SecretDist::UniformTernary, 21),
            (1024, q50, 2, SecretDist::SparseTernary(64), 21),
        ];
        for (n, q, t, dist, eta) in cases {
            let sp = BfvParams::try_new_auto_psi(n, q, t, dist, eta).unwrap();
            let rp = RnsBfvParams::try_new_auto_psi(n, vec![q], t, dist, eta).unwrap();
            assert_eq!(sp.delta(), rp.delta_rns()[0]);
            let (mut r1, mut r2) = (ChaCha20Rng::from_seed([0x51; 32]), ChaCha20Rng::from_seed([0x51; 32]));
            let (ssk, spk) = crate::keygen(&mut r1, &sp);
            let (rsk, mut rpk) = rns_bfv::keygen(&mut r2, &rp);
            assert_eq!(*ssk.coeffs(), rsk.coeff_residues()[0]);
            assert_eq!((&spk.b_ntt, &spk.a_ntt), (&rpk.b_ntt.residues[0], &rpk.a_ntt.residues[0]));
            // RNS keygen 은 special prime 행을 하나 더 만든다 (key level 공개키 — 그 행의 `a` 를 맨 뒤에 뽑는다).
            // single-prime 과 같은 것은 **data level 공개키** (앞 k 행) 로 한 암호화다: P 행을 떼고, RNG 를 다시 맞춘다.
            assert_eq!((rpk.b_ntt.k(), rpk.a_ntt.k()), (2, 2));
            rpk.b_ntt.residues.truncate(1);
            rpk.a_ntt.residues.truncate(1);
            (r1, r2) = (ChaCha20Rng::from_seed([0x52; 32]), ChaCha20Rng::from_seed([0x52; 32]));

            let m: Vec<u64> = (0..n as u64).map(|i| (i * 7 + 3) % t).collect();
            let sct = crate::encrypt::try_encrypt(&mut r1, &sp, &spk, &m).unwrap();
            let rct = rns_bfv::encrypt::try_encrypt(&mut r2, &rp, &rpk, &m).unwrap();
            let rows = |c: &rns_bfv::RnsCiphertext| -> Vec<Vec<u64>> { c.components.iter().map(|p| p.residues[0].clone()).collect() };
            assert_eq!(sct.components_ntt, rows(&rct));
            assert_eq!(crate::decrypt::try_decrypt(&sp, &ssk, &sct).unwrap(), m);
            assert_eq!(rns_bfv::decrypt::try_decrypt(&rp, &rsk, &rct).unwrap(), m);

            // 3 성분 (곱) 도: tensor 와 Horner phase 가 같은 값.
            let sprod = crate::ops::try_hom_mul(&sp, &sct, &sct).unwrap();
            let rprod = rns_bfv::ops::try_hom_mul(&rp, &rct, &rct).unwrap();
            assert_eq!(sprod.components_ntt, rows(&rprod));
            assert_eq!(crate::decrypt::try_decrypt(&sp, &ssk, &sprod).unwrap(), rns_bfv::decrypt::try_decrypt(&rp, &rsk, &rprod).unwrap());
            assert_eq!(
                crate::decrypt::try_invariant_noise_budget(&sp, &ssk, &sprod).unwrap(),
                rns_bfv::decrypt::try_invariant_noise_budget(&rp, &rsk, &rprod).unwrap()
            );
        }
    }
    /// `plain_rounding_fix` = `⌊((Q mod t)·m + ⌊(t+1)/2⌋) / t⌋` (u128 나눗셈 참조) — 경계 t (2, 3, 2^62 − 1), 경계 r, 경계 m
    /// (0, 1, t − 1, 동률 근처) + 난수. `m ≥ t` (검증을 통과하지 못하는 입력) 는 대상이 아니다.
    #[test]
    fn plain_rounding_fix_matches_u128_division() {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let ts = [2u64, 3, 4, 5, 257, 65537, (1 << 20) + 7, (1 << 32) - 5, (1 << 61) + 1, (1 << 62) - 1, (1 << 62) - 2];
        for t in ts {
            let mut rs = vec![0, 1 % t, t / 2, t.div_ceil(2) % t, t - 1];
            rs.extend((0..6).map(|_| next() % t));
            for r in rs {
                let mut ms = vec![0, 1 % t, t / 2, (t / 2 + 1) % t, t - 1, t.saturating_sub(2)];
                ms.extend((0..64).map(|_| next() % t));
                // 동률 (r·m ≡ ⌊t/2⌋ 근처) 을 일부러 만든다: m ≈ (k·t + t/2) / r.
                if r > 0 {
                    ms.extend((0..16).map(|k| (((k as u128 * t as u128 + t as u128 / 2) / r as u128) as u64) % t));
                }
                let got = super::plain_rounding_fix(&ms, t, r);
                for (&m, &g) in ms.iter().zip(got.iter()) {
                    let want = ((r as u128 * m as u128 + (t as u128).div_ceil(2)) / t as u128) as u64;
                    assert_eq!(g, want, "t={t} r={r} m={m}");
                    assert!(g < t);
                }
            }
        }
    }

    /// 암호화의 평문 항은 정확히 `round(Q·m/t) mod q_i` 다 (동률은 올림 — SEAL 과 같은 식). 공개키 `(0, 0)` 이면
    /// `c0 = e1 + scale(m)`, `c1 = e2` 이고 표본은 평문과 무관하므로, 같은 seed 의 0 평문 암호문과의 차가 평문 항이다.
    /// single-prime (t = 2, 큰 t, `Q mod t` 가 큰 경우) 과 RNS (`t > q_i` 인 소수 포함) 모두.
    #[test]
    fn encryption_scales_the_plaintext_by_round_q_m_over_t() {
        use crate::rns_bfv::encrypt::encrypt_rows;
        let q50 = lattice_math::primes::N1024_Q50;
        let q62 = lattice_math::primes::ntt_primes_below(62, 64).next().unwrap();
        let small: Vec<u64> = lattice_math::primes::ntt_primes_below(20, 64).take(4).collect();
        let u = SecretDist::UniformTernary;
        let cases = [
            RnsBfvParams::try_single_prime(4, 7681, None, 8, u, 1).unwrap(),
            RnsBfvParams::try_single_prime(1024, 12289, None, 2, u, 21).unwrap(),
            RnsBfvParams::try_single_prime(1024, q50, None, 257, u, 21).unwrap(),
            RnsBfvParams::try_single_prime(64, q62, None, 65537, u, 21).unwrap(),
            RnsBfvParams::try_single_prime(64, q62, None, (1 << 24) - 3, u, 21).unwrap(),
            RnsBfvParams::try_new_auto_psi(64, small, (1 << 22) + 15, u, 3).unwrap(), // t > q_i (20-bit 소수 4 개)
            RnsBfvParams::try_new_auto_psi(16, vec![97, 193, 257], 5, u, 3).unwrap(),
        ];
        for p in cases {
            let (n, k, t) = (p.n(), p.k(), p.t());
            let zero_pk = vec![vec![0u64; n]; k];
            let mut m: Vec<u64> = (0..n as u64).map(|i| (i * i * 7919 + 3 * i + 1) % t).collect();
            (m[0], m[1], m[2]) = (t - 1, t / 2, 0);
            let enc = |m: &[u64]| {
                let mut rng = ChaCha20Rng::from_seed([0x5C; 32]);
                encrypt_rows(&mut rng, &p, &zero_pk, &zero_pk, m).unwrap()
            };
            let ([c0, c1], [z0, z1]) = (enc(&m), enc(&vec![0u64; n]));
            assert_eq!(c1, z1, "c1 does not depend on the plaintext");
            let big_q: u128 = p.primes().iter().map(|&q| q as u128).product(); // 이 테스트의 Q < 2^84
            for (i, tab) in p.ntt_tables().iter().enumerate() {
                let md = tab.modulus();
                let mut diff: Vec<u64> = c0[i].iter().zip(&z0[i]).map(|(&a, &b)| md.sub(a, b)).collect();
                lattice_math::ntt::ntt_inverse(&mut diff, tab);
                for (j, (&d, &mj)) in diff.iter().zip(&m).enumerate() {
                    // round(Q·m/t) = ⌊(Q·m + ⌊(t+1)/2⌋)/t⌋ — Q·m < 2^84·2^25 이라 u128 에 들어간다.
                    let want = (big_q * mj as u128 + (t as u128).div_ceil(2)) / t as u128;
                    assert_eq!(d as u128, want % md.q() as u128, "t={t} prime {i} coeff {j}");
                }
            }
        }
    }

    /// FNV-1a 64 — 고정 seed pipeline 의 출력을 한 값으로 묶는 용도 (암호학적 hash 가 아니다; 회귀 pin 전용).
    struct Fnv(u64);
    impl Fnv {
        fn words(&mut self, tag: u8, w: &[u64]) {
            for b in [tag].into_iter().chain((w.len() as u64).to_le_bytes()).chain(w.iter().flat_map(|x| x.to_le_bytes())) {
                self.0 = (self.0 ^ b as u64).wrapping_mul(0x0000_0100_0000_01B3);
            }
        }
        fn ct(&mut self, tag: u8, ct: &crate::Ciphertext) {
            self.words(tag, &[ct.dim() as u64]);
            ct.components_ntt.iter().for_each(|c| self.words(tag, c));
        }
    }

    /// REF-13 pin: single-prime **공개 API** 만으로 돌린 고정 seed pipeline (키 · 암호문 · 합 · 곱 · relin · 복호 ·
    /// noise budget · RNG 소비량) 의 hash — 리팩터가 한 bit 라도 바꾸면 (RNG 를 쓰는 순서 포함) 여기서 걸린다.
    ///
    /// 상수의 이력: `0xEBE9_48E3_218C_7BB5` 는 single-prime 경로를 k = 1 RNS 위임으로 바꾸기 **전** (3626a34) 에
    /// 기록한 값. 지금 값은 암호화의 평문 scaling 을 `Δ·m` → `round(Q·m/t)` 로 바꾼 뒤 다시 기록했다. 그때 확인한 것:
    /// 키 · relin key · RNG 소비량의 부분 hash 는 그대로, budget > 0 인 모든 암호문 (45 개 중 37 개) 의 복호 결과도
    /// 그대로, budget 은 같거나 커짐 (t = 65537 case: fresh 33–36 → 38), 달라진 것은 암호문 (과 budget 0 인 — 이미
    /// 잡음이 넘친 — 곱의 복호 쓰레기값) 뿐. 암호문 차이가 정확히 반올림 항이라는 것은
    /// `encryption_scales_the_plaintext_by_round_q_m_over_t` 가 고정한다.
    #[test]
    fn single_prime_fixed_seed_pipeline_hash_is_pinned() {
        use crate::decrypt::{try_decrypt, try_invariant_noise_budget};
        use crate::encrypt::try_encrypt;
        use crate::ops::{try_hom_add, try_hom_mul};
        use crate::relin::{try_keygen_relin, try_relinearize};
        use rand_chacha::rand_core::RngCore;

        let q50 = lattice_math::primes::N1024_Q50;
        let q62 = lattice_math::primes::ntt_primes_below(62, 64).next().unwrap();
        let cases = [
            (4usize, 7681u64, 8u64, SecretDist::UniformTernary, 1usize, 4u32),
            (1024, 12289, 2, SecretDist::UniformTernary, 21, 2),
            (1024, q50, 257, SecretDist::UniformTernary, 21, 16),
            (1024, q50, 2, SecretDist::SparseTernary(64), 21, 4),
            (64, q62, 65537, SecretDist::UniformTernary, 21, 32),
        ];
        let mut h = Fnv(0xCBF2_9CE4_8422_2325);
        for (case, (n, q, t, dist, eta, base_bits)) in cases.into_iter().enumerate() {
            let p = BfvParams::try_new_auto_psi(n, q, t, dist, eta).unwrap();
            h.words(1, &[p.n() as u64, p.q(), p.t(), p.delta(), p.cbd_eta() as u64, p.modulus().q()]);
            h.words(1, &[p.security_level().map_or(0, u64::from), p.ntt_tables().n() as u64]);
            let mut rng = ChaCha20Rng::from_seed([0xE0 | case as u8; 32]);
            let (sk, pk) = crate::keygen(&mut rng, &p);
            h.words(2, &sk.coeffs());
            h.words(3, &pk.b_ntt);
            h.words(3, &pk.a_ntt);
            let rk = try_keygen_relin(&mut rng, &p, &sk, base_bits).unwrap();
            rk.keys().iter().for_each(|(b, a)| {
                h.words(4, b);
                h.words(4, a);
            });

            let m1: Vec<u64> = (0..n as u64).map(|i| (i * 7 + 3) % t).collect();
            let m2: Vec<u64> = (0..n as u64).map(|i| (i * i + 1) % t).collect();
            let c1 = try_encrypt(&mut rng, &p, &pk, &m1).unwrap();
            let c2 = try_encrypt(&mut rng, &p, &pk, &m2).unwrap();
            let sum = try_hom_add(&p, &c1, &c2).unwrap();
            let prod = try_hom_mul(&p, &c1, &c2).unwrap();
            let square = try_hom_mul(&p, &c1, &c1).unwrap();
            let mixed = try_hom_add(&p, &prod, &c2).unwrap(); // 3 성분 + 2 성분
            let mixed_rev = try_hom_add(&p, &c2, &prod).unwrap();
            let relin = try_relinearize(&p, &prod, &rk).unwrap();
            let again = try_hom_mul(&p, &relin, &c2).unwrap();
            let rebuilt = crate::SecretKey::from_coeffs(&p, sk.coeffs().to_vec()).unwrap();
            for (tag, ct) in [&c1, &c2, &sum, &prod, &square, &mixed, &mixed_rev, &relin, &again].into_iter().enumerate() {
                h.ct(0x10 + tag as u8, ct);
                h.words(0x20 + tag as u8, &try_decrypt(&p, &sk, ct).unwrap());
                h.words(0x30 + tag as u8, &[try_invariant_noise_budget(&p, &sk, ct).unwrap() as u64]);
                assert_eq!(try_decrypt(&p, &rebuilt, ct).unwrap(), try_decrypt(&p, &sk, ct).unwrap());
            }
            assert_eq!(try_decrypt(&p, &sk, &c1).unwrap(), m1);
            h.words(5, &[rng.next_u64()]); // RNG 를 같은 양만큼 썼는가
        }
        assert_eq!(h.0, 0xDD9A_15E7_84F7_FC67, "fixed-seed single-prime pipeline changed");
    }
}
