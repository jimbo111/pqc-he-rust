//! HPS RNS HomMul + RNS-native decrypt (REVIEW R-22, R-26, R-29; 결정 B1).
//!
//! Halevi–Polyakov–Shoup, "An Improved RNS Variant of the BFV Homomorphic Encryption Scheme"
//! (CT-RSA 2019, eprint 2018/117). 큰 정수 재구성 없이 RNS 위에서만 곱셈의 `round(t·d/Q)` 를 계산한다.
//! 모든 basis 변환은 [`BaseConverter`] (HPS 의 float 보정 exact centered extension) 하나로 한다.
//!
//! # HomMul (`ct_a ⊗ ct_b`, 각 2 성분 → 3 성분)
//!
//! 보조 basis `P = ∏ p_j` (`P > 2·t·N·Q`, 61-bit NTT-friendly 소수, Q 와 서로 소) 를 둔다.
//!
//! 1. 입력 4 다항식을 **centered** 대표값으로 Q → P 확장 (`|a| ≤ Q/2`).
//! 2. Q∪P 의 각 소수에서 NTT 도메인 tensor: `d₀ = a₀b₀`, `d₁ = a₀b₁ + a₁b₀`, `d₂ = a₁b₁`.
//!    각 residue 는 정수 다항식 곱 `d` 의 정확한 `d mod r` 이다 (`|d| ≤ N·Q²/2`).
//! 3. `c = round(t·d/Q) = (t·d − [t·d]_Q) / Q` (정확한 나눗셈, Q 홀수 + gcd(Q,t)=1 이라 동률 없음):
//!    `[t·d]_Q` 를 Q → P 로 확장한 뒤 `c mod p_j = (t·d − [t·d]_Q)·Q⁻¹ mod p_j`.
//! 4. `|c| ≤ t·N·Q/2 + 1 < P/2` 이므로 c 를 P → Q 로 centered 확장하면 정확한 `c mod q_i`.
//!
//! 연산량 O(k'·N log N + k·k'·N) (k = |Q|, k' = |P|) — 이전 lifted-i128 tensor 의 O(N²) 와
//! `t·N·Q² < 2^128` 제약 (SEAL n=4096 Q≈2^109 불가) 을 모두 없앤다 (R-26).
//!
//! # Decrypt
//!
//! 같은 항등식으로 `round(t·m̃/Q) ≡ −[t·m̃]_Q · Q⁻¹ (mod t)`. `[t·m̃]_Q mod t` 는 Q → {t} 확장 한 번.
//! u128 CRT lift (`(t+1)·Q < 2^128`) 가 필요 없다 (R-29).
//!
//! f64 보정이 틀릴 수 있는 경우는 값이 `±A/2` 의 `~k·2^-52·A` 이내일 때뿐 — 결과가 다른 대표값
//! (`±A`) 이 되어 c 가 ±1 (반올림 경계) 바뀐다. 잡음 분석상 무해하며, 작은 파라미터에서 lifted 참조
//! 구현과 bit-exact 임을 테스트로 확인한다.

use alloc::vec;
use alloc::vec::Vec;
use lattice_math::mod_arith::Modulus;
use lattice_math::ntt::{ntt_forward, ntt_inverse, NttTables};
use lattice_math::primes::{find_primitive_2n_root, is_prime_u64};
use lattice_math::rns::BaseConverter;
use lattice_math::rns_poly::RnsPoly;

extern crate alloc;

/// HPS 곱셈 / RNS-native decrypt 용 사전계산 (params 생성 시 1 회).
///
/// **저수준 API** — [`Self::hom_mul`] / [`Self::decrypt_scale`] 는 입력을 검증하지 않는다 (행 수 = Q 의 소수 수,
/// 행 길이 = N, residue `< q_i` 가 아니면 panic 하거나 틀린 값). 외부 입력은 `try_hom_mul` / `try_decrypt` 로.
///
/// 상수곱 (`t·`, `−Q⁻¹·`) 은 따로 pass 를 돌지 않고 [`BaseConverter::with_scales`] 로 변환 안에 접어 넣는다
/// (PERF-5/8 — 결과는 이전의 "곱 → 변환 → 곱" 과 bit-exact).
#[derive(Clone, Debug)]
pub struct HpsContext {
    /// 보조 basis P 의 소수들 (61-bit, `≡ 1 mod 2N`).
    p_primes: Vec<u64>,
    p_moduli: Vec<Modulus>,
    p_ntt: Vec<NttTables>,
    q_moduli: Vec<Modulus>,
    /// 입력 다항식의 Q → P centered 확장.
    q_to_p: BaseConverter,
    /// `d mod q_i` → `−Q⁻¹·[t·d]_Q mod p_j` (입력 scale `t`, 출력 scale `−Q⁻¹`).
    q_to_p_scaled: BaseConverter,
    p_to_q: BaseConverter,
    /// phase `m̃ mod q_i` → `−Q⁻¹·[t·m̃]_Q mod t` = 평문 (입력 scale `t`, 출력 scale `−Q⁻¹ mod t`).
    q_to_t_scaled: BaseConverter,
    /// `t mod q_i`.
    t_mod_q: Vec<u64>,
    /// `t·Q⁻¹ mod p_j` 와 Shoup 상수.
    t_q_inv_mod_p: Vec<(u64, u64)>,
}

impl HpsContext {
    /// P 소수 크기 상한 (bit). 각 P 소수 ≥ 2^60.
    const P_PRIME_BITS: u32 = 61;

    /// 보조 basis P 에 필요한 소수 개수 — `P > 2·t·N·Q` 이면 충분 (모듈 doc 4 단계), bit 수는 넉넉히 상한으로.
    /// 파라미터 검증 ([`crate::error`]) 이 `BaseConverter::MAX_FROM` 초과를 미리 `Err` 로 돌려주는 데 쓴다.
    pub(crate) fn aux_prime_count(n: usize, q_primes: &[u64], t: u64) -> usize {
        let q_bits: u32 = q_primes.iter().map(|&q| 64 - q.leading_zeros()).sum();
        let need_bits = q_bits + (64 - t.leading_zeros()) + n.trailing_zeros() + 3;
        need_bits.div_ceil(Self::P_PRIME_BITS - 1) as usize
    }

    /// 보조 basis P 의 소수들 (61-bit, `≡ 1 mod 2N`, Q 와 서로 소).
    pub fn aux_primes(&self) -> &[u64] {
        &self.p_primes
    }

    /// `t mod q_i` (noise budget 계산과 공유).
    pub(crate) fn t_mod_q(&self) -> &[u64] {
        &self.t_mod_q
    }

    /// `n`, Q 소수들, 평문 modulus t 로부터 생성.
    pub fn new(n: usize, q_primes: &[u64], t: u64) -> Self {
        let two_n = 2 * n as u64;
        let k_p = Self::aux_prime_count(n, q_primes, t);

        let mut p_primes = Vec::with_capacity(k_p);
        let mut cand = ((1u64 << Self::P_PRIME_BITS) - 1) / two_n * two_n + 1;
        while p_primes.len() < k_p {
            assert!(cand > 1u64 << (Self::P_PRIME_BITS - 1), "HPS: ran out of 61-bit NTT primes");
            if is_prime_u64(cand) && !q_primes.contains(&cand) && t % cand != 0 {
                p_primes.push(cand);
            }
            cand -= two_n;
        }

        let p_moduli: Vec<Modulus> = p_primes.iter().map(|&p| Modulus::new(p)).collect();
        let q_moduli: Vec<Modulus> = q_primes.iter().map(|&q| Modulus::new(q)).collect();
        let p_ntt = p_primes.iter().map(|&p| NttTables::build(n, p, find_primitive_2n_root(n, p))).collect();
        let t_mod = Modulus::new(t);
        let q_mod_t = q_primes.iter().fold(1u64, |acc, &q| t_mod.mul(acc, q));
        let q_inv_mod_p: Vec<u64> =
            p_moduli.iter().map(|m| m.inv(q_primes.iter().fold(1u64, |acc, &q| m.mul(acc, q)))).collect();
        let neg_q_inv_mod_p: Vec<u64> = p_moduli.iter().zip(&q_inv_mod_p).map(|(m, &qi)| m.neg(qi)).collect();
        let t_scale = vec![t; q_primes.len()];
        Self {
            q_to_p: BaseConverter::new(q_primes, &p_primes),
            q_to_p_scaled: BaseConverter::with_scales(q_primes, &p_primes, &t_scale, &neg_q_inv_mod_p),
            p_to_q: BaseConverter::new(&p_primes, q_primes),
            q_to_t_scaled: BaseConverter::with_scales(q_primes, &[t], &t_scale, &[t_mod.neg(t_mod.inv(q_mod_t))]),
            t_mod_q: q_moduli.iter().map(|m| t % m.q).collect(),
            t_q_inv_mod_p: p_moduli
                .iter()
                .zip(&q_inv_mod_p)
                .map(|(m, &qi)| {
                    let w = m.mul(t % m.q, qi);
                    (w, m.shoup(w))
                })
                .collect(),
            p_primes,
            p_moduli,
            p_ntt,
            q_moduli,
        }
    }

    /// NTT 도메인 Q-다항식 (행 = `q_i` residue) → P 부분 (centered 확장 후 NTT). Q 부분은 호출자가 입력을
    /// 그대로 빌려 쓴다 (이전엔 Q 행을 한 번 더 복사했다).
    fn extend_to_p(&self, rows_ntt: &[Vec<u64>], q_ntt: &[NttTables]) -> Vec<Vec<u64>> {
        let mut coeff = rows_ntt.to_vec();
        for (r, tab) in coeff.iter_mut().zip(q_ntt) {
            ntt_inverse(r, tab);
        }
        let n = coeff[0].len();
        let mut p_part = vec![vec![0u64; n]; self.p_primes.len()];
        self.q_to_p.convert(&coeff, &mut p_part);
        for (r, tab) in p_part.iter_mut().zip(&self.p_ntt) {
            ntt_forward(r, tab);
        }
        p_part
    }

    /// HPS HomMul. 입력·출력 모두 Q 위의 NTT 도메인.
    pub fn hom_mul(&self, q_ntt: &[NttTables], a: [&RnsPoly; 2], b: [&RnsPoly; 2]) -> [RnsPoly; 3] {
        self.hom_mul_rows(q_ntt, [&a[0].residues, &a[1].residues], [&b[0].residues, &b[1].residues])
            .map(RnsPoly::from_residues)
    }

    /// [`Self::hom_mul`] 의 본체 — 다항식을 residue 행의 slice 로 받는다 (single-prime 경로가 복사 없이
    /// `slice::from_ref` 로 넘길 수 있게).
    pub(crate) fn hom_mul_rows(
        &self,
        q_ntt: &[NttTables],
        a: [&[Vec<u64>]; 2],
        b: [&[Vec<u64>]; 2],
    ) -> [Vec<Vec<u64>>; 3] {
        let (k, k_p) = (self.q_moduli.len(), self.p_primes.len());
        let n = a[0][0].len();
        let ext_a = [self.extend_to_p(a[0], q_ntt), self.extend_to_p(a[1], q_ntt)];
        // 제곱 (같은 암호문끼리의 곱) 이면 확장은 한 번만 (값은 같다).
        let squaring = core::ptr::eq(a[0], b[0]) && core::ptr::eq(a[1], b[1]);
        let ext_b_owned = if squaring { None } else { Some([self.extend_to_p(b[0], q_ntt), self.extend_to_p(b[1], q_ntt)]) };
        let ext_b = ext_b_owned.as_ref().unwrap_or(&ext_a);

        // prime 하나씩: tensor → 그 prime 의 INTT (table 하나가 cache 에 남아 있는 동안).
        let mut d: [Vec<Vec<u64>>; 3] = core::array::from_fn(|_| Vec::with_capacity(k + k_p));
        for l in 0..k + k_p {
            let (m, tab, x0, x1, y0, y1) = if l < k {
                (&self.q_moduli[l], &q_ntt[l], &a[0][l], &a[1][l], &b[0][l], &b[1][l])
            } else {
                let j = l - k;
                (&self.p_moduli[j], &self.p_ntt[j], &ext_a[0][j], &ext_a[1][j], &ext_b[0][j], &ext_b[1][j])
            };
            let mut d0 = Vec::with_capacity(n);
            let mut d1 = Vec::with_capacity(n);
            let mut d2 = Vec::with_capacity(n);
            for (((&x0, &x1), &y0), &y1) in x0.iter().zip(x1).zip(y0).zip(y1) {
                d0.push(m.mul(x0, y0));
                // 교차항: 두 곱 (각 < 2^124) 을 u128 에 더한 뒤 Barrett 1 회.
                d1.push(m.reduce_u128(x0 as u128 * y1 as u128 + x1 as u128 * y0 as u128));
                d2.push(m.mul(x1, y1));
            }
            for (dk, mut row) in d.iter_mut().zip([d0, d1, d2]) {
                ntt_inverse(&mut row, tab);
                dk.push(row);
            }
        }
        d.map(|dk| self.scale_round(dk, q_ntt))
    }

    /// 계수 도메인 `d` (Q∪P residues) → `round(t·d/Q) mod Q`, NTT 도메인.
    fn scale_round(&self, mut d: Vec<Vec<u64>>, q_ntt: &[NttTables]) -> Vec<Vec<u64>> {
        let k = self.q_moduli.len();
        let n = d[0].len();
        let dp = d.split_off(k);
        // −Q⁻¹·[t·d]_Q (centered) mod p_j — `t·` 와 `−Q⁻¹·` 는 변환에 접혀 있다.
        let mut c_p = vec![vec![0u64; n]; self.p_primes.len()];
        self.q_to_p_scaled.convert(&d, &mut c_p);
        // c mod p_j = (t·d − [t·d]_Q)·Q⁻¹ = d·(t·Q⁻¹) + (−Q⁻¹·[t·d]_Q).
        for ((cj, dj), (m, &(w, w_shoup))) in c_p.iter_mut().zip(&dp).zip(self.p_moduli.iter().zip(&self.t_q_inv_mod_p)) {
            for (x, &dv) in cj.iter_mut().zip(dj) {
                *x = m.add(m.mul_shoup(dv, w, w_shoup), *x);
            }
        }
        // c (|c| < P/2) → mod q_i. Q 행 buffer 를 출력으로 재사용.
        let mut c_q = d;
        self.p_to_q.convert(&c_p, &mut c_q);
        for (r, tab) in c_q.iter_mut().zip(q_ntt) {
            ntt_forward(r, tab);
        }
        c_q
    }

    /// RNS-native decrypt 의 마지막 단계: 계수 도메인 phase `m̃ mod q_i` → `round(t·m̃/Q) mod t`.
    ///
    /// 변환 한 번 (`−Q⁻¹·[t·m̃]_Q mod t`, scale 은 변환에 접혀 있음) — phase 의 사본이나 `t·m̃` 임시 다항식을
    /// 만들지 않는다. secret 파생 중간값은 [`BaseConverter::convert`] 의 scratch 뿐이고 거기서 zeroize 된다.
    /// 산술은 Shoup 곱 · Barrett · mask 보정뿐 (secret 의존 분기 / 나눗셈 없음).
    pub fn decrypt_scale(&self, phase: &RnsPoly) -> Vec<u64> {
        let mut out = [vec![0u64; phase.n()]];
        self.q_to_t_scaled.convert(&phase.residues, &mut out);
        let [m] = out;
        m
    }
}
