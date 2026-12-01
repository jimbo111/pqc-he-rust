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
use zeroize::Zeroizing;

extern crate alloc;

/// HPS 곱셈 / RNS-native decrypt 용 사전계산 (params 생성 시 1 회).
///
/// **저수준 API** — [`Self::hom_mul`] / [`Self::decrypt_scale`] 는 입력을 검증하지 않는다 (행 수 = Q 의 소수 수,
/// 행 길이 = N, residue `< q_i` 가 아니면 panic 하거나 틀린 값). 외부 입력은 `try_hom_mul` / `try_decrypt` 로.
#[derive(Clone, Debug)]
pub struct HpsContext {
    /// 보조 basis P 의 소수들 (61-bit, `≡ 1 mod 2N`).
    p_primes: Vec<u64>,
    p_moduli: Vec<Modulus>,
    p_ntt: Vec<NttTables>,
    q_moduli: Vec<Modulus>,
    q_to_p: BaseConverter,
    p_to_q: BaseConverter,
    q_to_t: BaseConverter,
    /// `t mod q_i`.
    t_mod_q: Vec<u64>,
    /// `t mod p_j`.
    t_mod_p: Vec<u64>,
    /// `Q⁻¹ mod p_j`.
    q_inv_mod_p: Vec<u64>,
    /// `−Q⁻¹ mod t`.
    neg_q_inv_mod_t: u64,
    t_mod: Modulus,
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
        Self {
            q_to_p: BaseConverter::new(q_primes, &p_primes),
            p_to_q: BaseConverter::new(&p_primes, q_primes),
            q_to_t: BaseConverter::new(q_primes, &[t]),
            t_mod_q: q_moduli.iter().map(|m| t % m.q).collect(),
            t_mod_p: p_moduli.iter().map(|m| t % m.q).collect(),
            q_inv_mod_p: p_moduli
                .iter()
                .map(|m| m.inv(q_primes.iter().fold(1u64, |acc, &q| m.mul(acc, q))))
                .collect(),
            neg_q_inv_mod_t: t_mod.neg(t_mod.inv(q_mod_t)),
            t_mod,
            p_primes,
            p_moduli,
            p_ntt,
            q_moduli,
        }
    }

    /// NTT 도메인 Q-다항식 → (Q 부분 그대로, P 부분 = centered 확장 후 NTT).
    fn extend_to_qp(&self, poly_ntt: &RnsPoly, q_ntt: &[NttTables]) -> Vec<Vec<u64>> {
        let mut coeff = poly_ntt.clone();
        coeff.ntt_inverse_assign(q_ntt);
        let n = coeff.n();
        let mut p_part = vec![vec![0u64; n]; self.p_primes.len()];
        self.q_to_p.convert(&coeff.residues, &mut p_part);
        for (r, tab) in p_part.iter_mut().zip(&self.p_ntt) {
            ntt_forward(r, tab);
        }
        let mut all = poly_ntt.residues.clone();
        all.extend(p_part);
        all
    }

    /// HPS HomMul. 입력·출력 모두 Q 위의 NTT 도메인.
    pub fn hom_mul(&self, q_ntt: &[NttTables], a: [&RnsPoly; 2], b: [&RnsPoly; 2]) -> [RnsPoly; 3] {
        let k = self.q_moduli.len();
        let a0 = self.extend_to_qp(a[0], q_ntt);
        let a1 = self.extend_to_qp(a[1], q_ntt);
        let b0 = self.extend_to_qp(b[0], q_ntt);
        let b1 = self.extend_to_qp(b[1], q_ntt);
        let n = a0[0].len();

        let moduli: Vec<&Modulus> = self.q_moduli.iter().chain(&self.p_moduli).collect();
        let tables: Vec<&NttTables> = q_ntt.iter().chain(&self.p_ntt).collect();
        let mut d = [vec![vec![0u64; n]; k + self.p_primes.len()], Vec::new(), Vec::new()];
        d[1] = d[0].clone();
        d[2] = d[0].clone();
        for (l, m) in moduli.iter().enumerate() {
            for c in 0..n {
                let (x0, x1, y0, y1) = (a0[l][c], a1[l][c], b0[l][c], b1[l][c]);
                d[0][l][c] = m.mul(x0, y0);
                d[1][l][c] = m.add(m.mul(x0, y1), m.mul(x1, y0));
                d[2][l][c] = m.mul(x1, y1);
            }
        }

        d.map(|mut dk| {
            for (r, tab) in dk.iter_mut().zip(&tables) {
                ntt_inverse(r, tab);
            }
            self.scale_round(dk, q_ntt)
        })
    }

    /// 계수 도메인 `d` (Q∪P residues) → `round(t·d/Q) mod Q`, NTT 도메인.
    fn scale_round(&self, mut d: Vec<Vec<u64>>, q_ntt: &[NttTables]) -> RnsPoly {
        let k = self.q_moduli.len();
        let n = d[0].len();
        let dp = d.split_off(k);
        // t·d mod q_i
        let mut td_q = d;
        for ((r, m), &t_i) in td_q.iter_mut().zip(&self.q_moduli).zip(&self.t_mod_q) {
            for x in r.iter_mut() {
                *x = m.mul(*x, t_i);
            }
        }
        // [t·d]_Q (centered) mod p_j
        let mut r_p = vec![vec![0u64; n]; self.p_primes.len()];
        self.q_to_p.convert(&td_q, &mut r_p);
        // c mod p_j = (t·d − [t·d]_Q) · Q⁻¹
        for (j, (rj, dj)) in r_p.iter_mut().zip(&dp).enumerate() {
            let (m, t_j, q_inv) = (&self.p_moduli[j], self.t_mod_p[j], self.q_inv_mod_p[j]);
            for (x, &dv) in rj.iter_mut().zip(dj) {
                *x = m.mul(m.sub(m.mul(dv, t_j), *x), q_inv);
            }
        }
        // c (|c| < P/2) → mod q_i
        let mut c_q = vec![vec![0u64; n]; k];
        self.p_to_q.convert(&r_p, &mut c_q);
        let mut out = RnsPoly::from_residues(c_q);
        out.ntt_forward_assign(q_ntt);
        out
    }

    /// RNS-native decrypt 의 마지막 단계: 계수 도메인 phase `m̃ mod q_i` → `round(t·m̃/Q) mod t`.
    pub fn decrypt_scale(&self, phase: &RnsPoly) -> Vec<u64> {
        let n = phase.n();
        // t·m̃ 과 그 centered 대표값의 mod t 는 secret 파생값 → Zeroizing.
        let mut t_phase = Zeroizing::new(phase.residues.clone());
        for ((r, m), &t_i) in t_phase.iter_mut().zip(&self.q_moduli).zip(&self.t_mod_q) {
            for x in r.iter_mut() {
                *x = m.mul(*x, t_i);
            }
        }
        let mut centered_mod_t = Zeroizing::new(vec![vec![0u64; n]]);
        self.q_to_t.convert(&t_phase, &mut centered_mod_t);
        centered_mod_t[0].iter().map(|&x| self.t_mod.mul(x, self.neg_q_inv_mod_t)).collect()
    }
}
