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

/// 암호화의 한 prime 행: `(c0, c1) = (b·u + e1 + Δ·m, a·u + e2)` (NTT 도메인).
///
/// - `u`, `e1`, `e2`: signed 표본 (ephemeral secret — `u` 를 알면 이 암호문이 복호된다).
/// - `m_coeff`: 평문 계수 (`< t`; `t ≥ q` 여도 된다 — Shoup 곱은 임의의 u64 에 정확), `delta` = `Δ mod q`.
///
/// `e1 + Δ·m` 은 **계수 도메인에서 더한 뒤 NTT 한 번** (PERF-8: NTT 는 선형이라 따로 변환해 더한 것과 같은 값 —
/// prime 당 NTT 4 → 3 회). 평문에 `% q` 를 쓰지 않는다 (이전 RNS 판은 `m % q` — 평문에 대한 가변 시간 나눗셈).
#[allow(clippy::too_many_arguments)]
pub(crate) fn encrypt_row(
    u_signed: &[i64],
    e1_signed: &[i64],
    e2_signed: &[i64],
    m_coeff: &[u64],
    delta: u64,
    pk_b: &[u64],
    pk_a: &[u64],
    tab: &NttTables,
) -> (Vec<u64>, Vec<u64>) {
    let m = tab.modulus();
    let q = m.q();
    let u_ntt = Zeroizing::new(signed_to_ntt(u_signed, tab));
    let delta_shoup = m.shoup(delta);
    let mut e1_dm: Zeroizing<Vec<u64>> = Zeroizing::new(
        e1_signed
            .iter()
            .zip(m_coeff)
            .map(|(&e, &mj)| m.add(signed_to_mod(e, q), m.mul_shoup(mj, delta, delta_shoup)))
            .collect(),
    );
    ntt_forward(&mut e1_dm, tab);
    let e2_ntt = Zeroizing::new(signed_to_ntt(e2_signed, tab));
    let mul_add = |pk: &[u64], add: &[u64]| -> Vec<u64> {
        pk.iter()
            .zip(u_ntt.iter())
            .zip(add)
            .map(|((&p, &u), &x)| m.reduce_u128(p as u128 * u as u128 + x as u128))
            .collect()
    };
    (mul_add(pk_b, &e1_dm), mul_add(pk_a, &e2_ntt))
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

    /// REF-13: single-prime 경로와 k = 1 RNS 경로는 같은 seed 에서 bit 단위로 같은 키 · 암호문 · 곱 · 복호 결과를
    /// 낸다 (같은 kernel, 같은 RNG 순서). uniform / sparse secret, 작은 q 와 50-bit q.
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
            let (rsk, rpk) = rns_bfv::keygen(&mut r2, &rp);
            assert_eq!(*ssk.coeffs(), rsk.coeff_residues()[0]);
            assert_eq!((&spk.b_ntt, &spk.a_ntt), (&rpk.b_ntt.residues[0], &rpk.a_ntt.residues[0]));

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
    /// noise budget · RNG 소비량) 의 hash. 상수는 single-prime 경로를 k = 1 RNS 위임으로 바꾸기 **전** (3626a34)
    /// 에 기록했다 — 리팩터가 한 bit 라도 바꾸면 (RNG 를 쓰는 순서 포함) 여기서 걸린다.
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
        assert_eq!(h.0, 0xEBE9_48E3_218C_7BB5, "fixed-seed single-prime pipeline changed");
    }
}
