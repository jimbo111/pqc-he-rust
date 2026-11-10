//! Multi-prime relinearization — **hybrid key switching with a special prime** (SEAL 방식).
//! REVIEW R-21, 결정 B8.
//!
//! # 구성
//!
//! 특수 소수 `P` (61-bit, `≡ 1 mod 2N`, Q 의 어떤 소수보다 큼) 를 키 생성 시 하나 고른다.
//! `ε_i` = Q 의 CRT idempotent (`≡ 1 mod q_i`, `≡ 0 mod q_j (j≠i)`).
//!
//! ```text
//! rk_i = (b_i, a_i) ∈ R_{QP}²,   b_i = −a_i·s + e_i + P·ε_i·s²
//!        RNS 로는: q_i 성분에만 (P mod q_i)·s² 를 더하고, 나머지 q_j·P 성분은 −a_i·s + e_i.
//!
//! relin(c0, c1, c2):
//!   d_i = [c2]_{q_i}  (계수 도메인 residue, 0 ≤ d_i < q_i — 작은 정수로 보고 QP 전체로 그대로 옮김)
//!   (B, A) = Σ_i d_i · rk_i            (mod QP)
//!          → B + A·s = P·c2·s² + Σ d_i·e_i        (Σ d_i ε_i ≡ c2 mod Q 이므로 P·Σ d_i ε_i ≡ P·c2 mod QP)
//!   (c0', c1') = (c0, c1) + ModDown_P(B, A)       (ModDown = round(·/P), mod_switch 와 같은 RNS 식)
//! ```
//!
//! key-switch 잡음 `Σ d_i·e_i ≈ k·q_max·N·σ` 가 `P ≈ 2^61` 로 나뉘어 사라지고, ModDown 의 반올림
//! `≈ ½(1 + ‖s‖₁)` 만 남는다. single-prime base-2^w relin (`crate::relin`) 은 digit 크기 2^w 만큼의 잡음을
//! 그대로 남긴다 (`dir/noise-notes.md` §3.2) — 이것이 SEAL 이 special prime 을 두는 이유다.
//!
//! **하위 level**: `rk_i` 의 `q_0..q_{ℓ−1}, P` 성분만 쓰면 Q' = q_0⋯q_{ℓ−1} 의 idempotent 를 encode 한
//! 키가 된다 (P 성분에는 s² 항이 없으므로). → top-level 키 하나로 mod switch 이후에도 relin 가능.

use alloc::vec;
use alloc::vec::Vec;
use lattice_math::mod_arith::Modulus;
use lattice_math::ntt::{ntt_forward, ntt_inverse, NttTables};
use lattice_math::primes::{find_primitive_2n_root, is_prime_u64};
use lattice_math::rns_poly::RnsPoly;
use lattice_math::sampler::{sample_cbd_signed, sample_uniform_poly, signed_to_mod};
use rand_core::RngCore;
use zeroize::Zeroizing;

use super::ciphertext::RnsCiphertext;
use super::keygen::RnsSecretKey;
use super::params::RnsBfvParams;

extern crate alloc;

/// Special-prime key-switching key `s_from → s` — `k` 개의 `(b_i, a_i)`, 각 성분은 `q_0..q_{k−1}, P` 위의
/// NTT 도메인 residue. relin (`s_from = s²`) 과 Galois 회전 (`s_from = s(X^g)`, [`super::galois`]) 이 공유.
#[derive(Clone, Debug)]
pub struct KeySwitchKey {
    /// 특수 소수 P.
    pub special_prime: u64,
    special_ntt: NttTables,
    /// 키를 만든 level 의 Q 소수들 (하위 level 은 이 prefix 여야 함).
    q_primes: Vec<u64>,
    /// `keys[i] = (b_i, a_i)`; residues 순서 `[q_0, …, q_{k−1}, P]`.
    pub keys: Vec<(RnsPoly, RnsPoly)>,
}

/// RNS relinearization key (`s² → s`).
pub type RnsRelinKey = KeySwitchKey;

/// `2^61` 아래에서 가장 큰 `≡ 1 mod 2N` 소수 중 `q_primes` 에 없는 것.
fn choose_special_prime(n: usize, q_primes: &[u64]) -> u64 {
    let two_n = 2 * n as u64;
    let mut cand = ((1u64 << 61) - 1) / two_n * two_n + 1;
    loop {
        assert!(cand > 1u64 << 60, "no 61-bit special prime found");
        if is_prime_u64(cand) && !q_primes.contains(&cand) {
            return cand;
        }
        cand -= two_n;
    }
}

/// `sk` 의 signed 계수 (|s_j| ≤ 1) — q_0 residue 에서 복원. secret → `Zeroizing`.
pub(crate) fn secret_signed(params: &RnsBfvParams, sk: &RnsSecretKey) -> Zeroizing<Vec<i64>> {
    let q0 = params.basis.primes[0];
    Zeroizing::new(
        sk.s_coeff.residues[0].iter().map(|&c| if c > q0 / 2 { c as i64 - q0 as i64 } else { c as i64 }).collect(),
    )
}

/// Key-switching key 생성. `from_qp` = 바꿀 대상 비밀 `s_from` 의 QP 위 NTT residue (`[q_0..q_{k−1}, P]`)
/// 를 만드는 함수 — `s` 의 QP NTT residue 를 받는다.
pub(crate) fn keyswitch_keygen<R: RngCore>(
    rng: &mut R,
    params: &RnsBfvParams,
    sk: &RnsSecretKey,
    from_qp: impl FnOnce(&[Modulus], &[&NttTables], &[Vec<u64>]) -> Zeroizing<Vec<Vec<u64>>>,
) -> KeySwitchKey {
    let n = params.n;
    let k = params.k();
    let q_primes = params.basis.primes.clone();
    let p = choose_special_prime(n, &q_primes);
    assert!(q_primes.iter().all(|&q| q < p), "special prime must exceed every q_i");
    let p_mod = Modulus::new(p);
    let special_ntt = NttTables::build(n, p, find_primitive_2n_root(n, p));

    // QP 위의 모든 modulus / table (마지막이 P).
    let moduli: Vec<Modulus> = params.basis.moduli.iter().copied().chain([p_mod]).collect();
    let tables: Vec<&NttTables> = params.ntt_tables.iter().chain([&special_ntt]).collect();

    let to_qp_ntt = |x: &[i64]| -> Zeroizing<Vec<Vec<u64>>> {
        let mut out = Zeroizing::new(Vec::with_capacity(k + 1));
        for (m, tab) in moduli.iter().zip(&tables) {
            let mut r: Vec<u64> = x.iter().map(|&v| signed_to_mod(v, m.q)).collect();
            ntt_forward(&mut r, tab);
            out.push(r);
        }
        out
    };
    let s_qp = to_qp_ntt(&secret_signed(params, sk));
    let target = from_qp(&moduli, &tables, &s_qp);

    let keys = (0..k)
        .map(|i| {
            // e_i 노출 = s 노출 → zeroize (REVIEW R-07).
            let e = Zeroizing::new(sample_cbd_signed(rng, n, params.cbd_eta));
            let e_qp = to_qp_ntt(&e);
            let mut b = Vec::with_capacity(k + 1);
            let mut a = Vec::with_capacity(k + 1);
            for (l, (m, tab)) in moduli.iter().zip(&tables).enumerate() {
                let mut a_l = sample_uniform_poly(rng, n, m.q);
                ntt_forward(&mut a_l, tab);
                let p_mod_ql = p % m.q; // l == i 일 때만 사용 (l < k)
                let b_l: Vec<u64> = (0..n)
                    .map(|j| {
                        let v = m.add(m.neg(m.mul(a_l[j], s_qp[l][j])), e_qp[l][j]);
                        if l == i { m.add(v, m.mul(p_mod_ql, target[l][j])) } else { v }
                    })
                    .collect();
                b.push(b_l);
                a.push(a_l);
            }
            (RnsPoly { residues: b }, RnsPoly { residues: a })
        })
        .collect();

    KeySwitchKey { special_prime: p, special_ntt, q_primes, keys }
}

/// Relin key 생성 (top-level `params`) — `s² → s`.
pub fn keygen_relin<R: RngCore>(rng: &mut R, params: &RnsBfvParams, sk: &RnsSecretKey) -> RnsRelinKey {
    keyswitch_keygen(rng, params, sk, |moduli, _, s_qp| {
        Zeroizing::new(s_qp.iter().zip(moduli).map(|(r, m)| r.iter().map(|&x| m.mul(x, x)).collect()).collect())
    })
}

/// Key switching: NTT 도메인 다항식 `c` (s_from 의 계수) → `(δ_b, δ_a)` with `δ_b + δ_a·s ≈ c·s_from`.
/// `params` 는 키 생성 level 또는 그 하위 level.
pub(crate) fn key_switch(params: &RnsBfvParams, c_ntt: &RnsPoly, key: &KeySwitchKey) -> (RnsPoly, RnsPoly) {
    let n = params.n;
    let l = params.k();
    assert!(l <= key.keys.len(), "ciphertext level above the key-switching key level");
    assert_eq!(&key.q_primes[..l], &params.basis.primes[..], "key was made for a different basis");
    let p = key.special_prime;
    let p_mod = Modulus::new(p);
    let k_key = key.keys.len();

    // 대상 modulus: q_0..q_{l−1}, P. 키 residue index: j (<l) 그대로, P 는 k_key.
    let moduli: Vec<Modulus> = params.basis.moduli.iter().copied().chain([p_mod]).collect();
    let tables: Vec<&NttTables> = params.ntt_tables.iter().chain([&key.special_ntt]).collect();
    let key_index = |j: usize| if j < l { j } else { k_key };

    // d_i = [c]_{q_i} (계수 도메인).
    let mut c = c_ntt.clone();
    c.ntt_inverse_assign(&params.ntt_tables);

    let mut acc_b = vec![vec![0u64; n]; l + 1];
    let mut acc_a = vec![vec![0u64; n]; l + 1];
    for (i, d_i) in c.residues.iter().enumerate() {
        let (key_b, key_a) = &key.keys[i];
        for (j, (m, tab)) in moduli.iter().zip(&tables).enumerate() {
            // d_i < q_i: 작은 정수 → modulus j 로 reduce 후 NTT.
            let mut d = Vec::with_capacity(n);
            d.extend(d_i.iter().map(|&x| if x >= m.q { x % m.q } else { x }));
            ntt_forward(&mut d, tab);
            let (kb, ka) = (&key_b.residues[key_index(j)], &key_a.residues[key_index(j)]);
            for c in 0..n {
                acc_b[j][c] = m.add(acc_b[j][c], m.mul(d[c], kb[c]));
                acc_a[j][c] = m.add(acc_a[j][c], m.mul(d[c], ka[c]));
            }
        }
    }

    // ModDown: round(x / P) mod q_j = (x_j − [x]_P) · P⁻¹  (NTT 도메인에서 선형).
    let p_inv: Vec<u64> = params.basis.moduli.iter().map(|m| m.inv(p % m.q)).collect();
    let mod_down = |mut acc: Vec<Vec<u64>>| -> Vec<Vec<u64>> {
        let mut x_p = acc.pop().expect("P residue");
        ntt_inverse(&mut x_p, &key.special_ntt);
        acc.iter_mut()
            .enumerate()
            .map(|(j, x_j)| {
                let m = &params.basis.moduli[j];
                let p_mod_q = p % m.q;
                let mut r: Vec<u64> =
                    x_p.iter().map(|&c| if c > p / 2 { m.sub(c % m.q, p_mod_q) } else { c % m.q }).collect();
                ntt_forward(&mut r, &params.ntt_tables[j]);
                x_j.iter().zip(&r).map(|(&x, &ri)| m.mul(m.sub(x, ri), p_inv[j])).collect()
            })
            .collect()
    };
    (RnsPoly { residues: mod_down(acc_b) }, RnsPoly { residues: mod_down(acc_a) })
}

/// 3 성분 → 2 성분. `params` 는 키 생성 level 또는 그 하위 level (`next_level_params` 로 만든 것).
pub fn relinearize(params: &RnsBfvParams, ct: &RnsCiphertext, rk: &RnsRelinKey) -> RnsCiphertext {
    assert_eq!(ct.dim(), 3, "relinearize expects 3-component input");
    let (delta_b, delta_a) = key_switch(params, &ct.components[2], rk);
    let mut c0 = ct.components[0].clone();
    let mut c1 = ct.components[1].clone();
    c0.add_assign(&delta_b, &params.basis);
    c1.add_assign(&delta_a, &params.basis);
    RnsCiphertext { components: vec![c0, c1] }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rns_bfv::decrypt::{decrypt, invariant_noise_budget};
    use crate::rns_bfv::encrypt::encrypt;
    use crate::rns_bfv::keygen::keygen;
    use crate::rns_bfv::ops::hom_mul;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn params() -> RnsBfvParams {
        // n = 1024, 2 × 50-bit-ish NTT primes, t = 2.
        RnsBfvParams::new_auto_psi(1024, vec![0x3FFFFFFFFC001, 0x3FFFFFFF000001], 2, crate::SecretDist::UniformTernary, 21)
    }

    #[test]
    fn relin_is_almost_free_and_enables_depth() {
        let p = params();
        let mut rng = ChaCha20Rng::from_seed([0x21; 32]);
        let (sk, pk) = keygen(&mut rng, &p);
        let rk = keygen_relin(&mut rng, &p, &sk);

        // m = 1 + X → 제곱 반복: (1+X)^(2^d)  (t = 2 에서 Frobenius: 1 + X^(2^d)).
        let mut m = vec![0u64; p.n];
        m[0] = 1;
        m[1] = 1;
        let mut ct = encrypt(&mut rng, &p, &pk, &m);
        let mut budgets = vec![invariant_noise_budget(&p, &sk, &ct)];
        for d in 1..=4 {
            let prod = hom_mul(&p, &ct, &ct);
            let before = invariant_noise_budget(&p, &sk, &prod);
            ct = relinearize(&p, &prod, &rk);
            let after = invariant_noise_budget(&p, &sk, &ct);
            assert_eq!(ct.dim(), 2);
            assert!(before - after <= 1, "relin cost {} bits at depth {d}", before - after);
            let mut expect = vec![0u64; p.n];
            expect[0] = 1;
            expect[1 << d] = 1;
            assert_eq!(decrypt(&p, &sk, &ct), expect, "depth {d}");
            budgets.push(after);
        }
        assert!(budgets.windows(2).all(|w| w[0] > w[1]), "budgets {budgets:?}");
    }

    #[test]
    fn top_level_key_works_after_mod_switch() {
        use crate::rns_bfv::mod_switch::{mod_switch, next_level_params, switch_sk};
        let top = params();
        let low = next_level_params(&top);
        let mut rng = ChaCha20Rng::from_seed([0x22; 32]);
        let (sk, pk) = keygen(&mut rng, &top);
        let rk = keygen_relin(&mut rng, &top, &sk);
        let sk_low = switch_sk(&sk, &top, &low);

        let m: Vec<u64> = (0..top.n as u64).map(|i| (i * i + 1) % 2).collect();
        let ct = mod_switch(&top, &low, &encrypt(&mut rng, &top, &pk, &m));
        let one = {
            let mut one = vec![0u64; top.n];
            one[0] = 1;
            mod_switch(&top, &low, &encrypt(&mut rng, &top, &pk, &one))
        };
        let out = relinearize(&low, &hom_mul(&low, &ct, &one), &rk);
        assert_eq!(out.dim(), 2);
        assert_eq!(decrypt(&low, &sk_low, &out), m);
    }
}
