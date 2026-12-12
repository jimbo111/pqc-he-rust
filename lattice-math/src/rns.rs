//! Residue Number System (RNS) over a set of coprime primes.
//!
//! Represents `x ∈ [0, Q)` (Q = ∏q_i) as `(x mod q_1, x mod q_2, ..., x mod q_k)`.
//!
//! - [`RnsBasis`] holds primes + precomputed `M_i = Q/q_i` factors.
//! - `RnsBasis::to_rns` / `RnsBasis::from_rns_u128` — u128 CRT, **Q < 2^127 전용** (`q_total` 이 `Some`).
//!   테스트 reference 전용 (`#[doc(hidden)]`) — 연산 경로는 쓰지 않는다.
//! - [`BaseConverter`] — **exact centered** basis extension (HPS float 보정). basis 곱 크기 제한 없음 —
//!   BFV HPS HomMul / RNS-native decrypt 의 primitive (REVIEW R-22, R-29).

use zeroize::Zeroizing;

use crate::mod_arith::Modulus;

/// RNS basis over k primes.
///
/// Q 의 크기 제한은 없다 (2026-11-10 — 이전엔 `∏ < 2^127`). u128 CRT 재구성
/// (`from_rns_u128`, 테스트 reference 전용) 만 `q_total` 이 `Some` 일 때 (Q < 2^127) 쓸 수 있고, 큰 Q 의 정확한 크기 / 중심화
/// 값은 Garner mixed-radix 재구성 ([`Self::centered_abs_bits`], [`Self::q_bits`]) 으로 다룬다.
#[derive(Clone, Debug)]
pub struct RnsBasis {
    // field 는 crate 밖에서 바꿀 수 없다 (REF-11): 아래 값들과 private Garner 상수 · `Q` limb 가 모두 `primes` 에서
    // 계산된다. 읽기는 getter ([`Self::primes`], [`Self::moduli`], [`Self::q_total`], [`Self::m_i_inv`]).
    /// Prime moduli — 서로 다른 소수 (생성 시 검사).
    /// `moduli` / `m_i_inv` / private Garner 상수 · `Q` limb 가 모두 이 목록에서 계산된다.
    pub(crate) primes: Vec<u64>,
    /// `Modulus` wrapper per prime.
    pub(crate) moduli: Vec<Modulus>,
    /// `Q = ∏ primes` — **Q < 2^127 일 때만 `Some`** (u128 CRT 경로용).
    pub(crate) q_total: Option<u128>,
    /// `M_i^{-1} mod q_i` (`M_i = Q / q_i`, 각 prime 내).
    pub(crate) m_i_inv: Vec<u64>,
    /// Garner 상수 `(q_0 ⋯ q_{i−1})^{-1} mod q_i` (i ≥ 1; `[0]` 은 1).
    garner_inv: Vec<u64>,
    /// `Q` 의 little-endian u64 limbs.
    q_limbs: Vec<u64>,
}

/// 작은 다정밀도 정수 (little-endian u64 limbs) — Garner 재구성 전용.
mod big {

    /// `a = a·m + add`.
    pub fn mul_add(a: &mut Vec<u64>, m: u64, add: u64) {
        let mut carry = add as u128;
        for limb in a.iter_mut() {
            let v = (*limb as u128) * (m as u128) + carry;
            *limb = v as u64;
            carry = v >> 64;
        }
        if carry != 0 {
            a.push(carry as u64);
        }
    }

    pub fn trim(a: &mut Vec<u64>) {
        while a.len() > 1 && *a.last().unwrap() == 0 {
            a.pop();
        }
    }

    pub fn bits(a: &[u64]) -> u32 {
        for (i, &l) in a.iter().enumerate().rev() {
            if l != 0 {
                return 64 * i as u32 + (64 - l.leading_zeros());
            }
        }
        0
    }

    pub fn cmp(a: &[u64], b: &[u64]) -> core::cmp::Ordering {
        let n = a.len().max(b.len());
        for i in (0..n).rev() {
            let (x, y) = (a.get(i).copied().unwrap_or(0), b.get(i).copied().unwrap_or(0));
            if x != y {
                return x.cmp(&y);
            }
        }
        core::cmp::Ordering::Equal
    }

    /// `a − b` (a ≥ b).
    pub fn sub(a: &[u64], b: &[u64]) -> Vec<u64> {
        let mut out = Vec::with_capacity(a.len());
        let mut borrow = 0u64;
        for (i, &x) in a.iter().enumerate() {
            let y = b.get(i).copied().unwrap_or(0);
            let (d1, b1) = x.overflowing_sub(y);
            let (d2, b2) = d1.overflowing_sub(borrow);
            out.push(d2);
            borrow = (b1 | b2) as u64;
        }
        debug_assert_eq!(borrow, 0);
        out
    }
}

impl RnsBasis {
    /// Build basis. 소수 / 중복 검사. Q 크기 제한 없음.
    pub fn new(primes: Vec<u64>) -> Self {
        assert!(!primes.is_empty(), "RNS basis needs ≥ 1 prime");
        for (i, &p) in primes.iter().enumerate() {
            assert!(crate::primes::is_prime_u64(p), "RNS modulus {p} is not prime");
            assert!(!primes[..i].contains(&p), "duplicate RNS prime {p}");
        }
        let q_total = primes
            .iter()
            .try_fold(1u128, |acc, &p| acc.checked_mul(p as u128))
            .filter(|&q| q < 1u128 << 127);
        let moduli: Vec<Modulus> = primes.iter().map(|&p| Modulus::new(p)).collect();
        // M_i mod q_i = ∏_{l≠i} q_l mod q_i — u128 없이.
        let m_i_inv = moduli
            .iter()
            .enumerate()
            .map(|(i, m)| {
                let hat = primes.iter().enumerate().filter(|&(l, _)| l != i).fold(1u64, |acc, (_, &p)| m.mul(acc, p));
                m.inv(hat)
            })
            .collect();
        let garner_inv = moduli
            .iter()
            .enumerate()
            .map(|(i, m)| m.inv(primes[..i].iter().fold(1u64, |acc, &p| m.mul(acc, p))))
            .collect();
        let mut q_limbs = vec![1u64];
        for &p in &primes {
            big::mul_add(&mut q_limbs, p, 0);
        }
        Self { primes, moduli, q_total, m_i_inv, garner_inv, q_limbs }
    }

    /// basis 의 소수 목록 `q_0, …, q_{k−1}`.
    #[inline]
    pub fn primes(&self) -> &[u64] {
        &self.primes
    }

    /// 소수별 [`Modulus`] (`primes()` 와 같은 순서).
    #[inline]
    pub fn moduli(&self) -> &[Modulus] {
        &self.moduli
    }

    /// basis 크기 k (소수 개수, ≥ 1).
    #[inline]
    pub fn len(&self) -> usize {
        self.primes.len()
    }

    /// 항상 `false` — basis 는 소수를 1 개 이상 갖는다 (`len` 과 짝을 맞추기 위한 것).
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.primes.is_empty()
    }

    /// `Q = ∏ q_i` — **Q < 2^127 일 때만 `Some`** (u128 CRT 경로용). 큰 Q 는 [`Self::q_bits`].
    #[inline]
    pub fn q_total(&self) -> Option<u128> {
        self.q_total
    }

    /// `(Q/q_i)^{-1} mod q_i` (`primes()` 와 같은 순서).
    #[inline]
    pub fn m_i_inv(&self) -> &[u64] {
        &self.m_i_inv
    }

    /// Q 의 정확한 bit 수.
    pub fn q_bits(&self) -> u32 {
        big::bits(&self.q_limbs)
    }

    /// Garner mixed-radix 재구성: residue → `x ∈ [0, Q)` 의 limbs.
    ///
    /// decrypt 의 noise 진단에서 `x` 는 **정확한 phase** (secret) — mixed-radix digit `v` 와 결과 limb 를
    /// `Zeroizing` 으로 감싸고, 재할당 (지워지지 않는 옛 buffer) 이 없도록 용량을 미리 잡는다 (REVIEW BFV-5 / REF-3).
    fn reconstruct(&self, residues: &[u64]) -> Zeroizing<Vec<u64>> {
        let k = self.primes.len();
        let mut v = Zeroizing::new(vec![0u64; k]);
        for i in 0..k {
            let m = &self.moduli[i];
            // (v_0 + v_1 q_0 + … + v_{i−1} q_0⋯q_{i−2}) mod q_i (Horner).
            let mut acc = 0u64;
            for j in (0..i).rev() {
                acc = m.add(m.mul(acc, self.primes[j]), v[j] % m.q);
            }
            v[i] = m.mul(m.sub(residues[i] % m.q, acc), self.garner_inv[i]);
        }
        // x < Q < 2^(62k) → limb ≤ k 개. +1 은 `mul_add` 의 carry push 여유 (재할당 방지).
        let mut x = Zeroizing::new(Vec::with_capacity(k + 1));
        x.push(v[k - 1]);
        for i in (0..k - 1).rev() {
            big::mul_add(&mut x, self.primes[i], v[i]);
        }
        debug_assert!(x.len() <= k);
        big::trim(&mut x);
        x
    }

    /// residue 가 나타내는 값의 **centered** 대표값 `x̄ ∈ (−Q/2, Q/2]` 의 `|x̄|` bit 수 — Q 크기 무관 (정확).
    ///
    /// ⚠️ **진단용 — constant-time 이 아니다.** Garner 재구성의 limb 수·비교·`bits` 가 값에 의존한다.
    /// noise budget 측정 (`invariant_noise_budget`) 같은 진단 경로에서만 쓰고, 복호 경로에 넣지 말 것.
    /// 중간값 (mixed-radix digit, 재구성한 `x`, `Q − x`) 은 반환 전에 zeroize 한다.
    #[must_use = "pure diagnostic: the bit count is the only result"]
    pub fn centered_abs_bits(&self, residues: &[u64]) -> u32 {
        assert_eq!(residues.len(), self.primes.len());
        let x = self.reconstruct(residues);
        // 2x > Q ⇔ x > Q − x. (`2x` 를 따로 만들지 않는다 — secret 사본 하나 줄임.)
        let neg = Zeroizing::new(big::sub(&self.q_limbs, &x));
        if big::cmp(&x, &neg) == core::cmp::Ordering::Greater {
            big::bits(&neg)
        } else {
            big::bits(&x)
        }
    }

    /// 정수 `x < Q` → RNS 표현.
    ///
    /// **테스트 reference 전용** (u128 lifted 경로) — 문서에서 숨긴다. 연산은 RNS-native 로 할 것.
    #[doc(hidden)]
    pub fn to_rns(&self, x: u128) -> Vec<u64> {
        self.primes.iter().map(|&p| (x % p as u128) as u64).collect()
    }

    /// RNS 표현 → 정수 (CRT, exact). **Q < 2^127 일 때만** (`q_total` 이 `Some`) — 아니면 panic.
    ///
    /// **테스트 reference 전용** — 문서에서 숨긴다. variable-time (u128 `%`) 이고 큰 Q 에서는 쓸 수 없다.
    /// `bfv` 의 lifted reference 테스트가 쓰므로 feature 로 가리지는 않는다. 진단에는
    /// [`Self::centered_abs_bits`] (Garner, Q 크기 무관).
    #[doc(hidden)]
    pub fn from_rns_u128(&self, residues: &[u64]) -> u128 {
        assert_eq!(residues.len(), self.primes.len());
        let q_total = self.q_total.expect("from_rns_u128 needs Q < 2^127 (use centered_abs_bits for large Q)");
        let mut acc: u128 = 0;
        for (i, &res) in residues.iter().enumerate() {
            // term_i = (r_i · M_i^{-1} mod q_i) · M_i — coeff < q_i, M_i = Q/q_i → term < Q (overflow 없음).
            let r = res % self.primes[i];
            let coeff = self.moduli[i].mul(r, self.m_i_inv[i]) as u128;
            let term = (coeff * (q_total / self.primes[i] as u128)) % q_total;
            // acc, term < Q < 2^127 → acc + term < 2^128. 매 step reduce 로 wrap 원천 차단.
            acc = (acc + term) % q_total;
        }
        acc
    }
}

/// Exact centered basis extension `A = ∏ a_i → {b_j}` (Halevi–Polyakov–Shoup 2018, §2.3).
///
/// 입력 `x mod a_i` 로부터 **centered 대표값** `x̄ ∈ [−A/2, A/2)` 의 `x̄ mod b_j` 를 계산:
///
/// ```text
/// y_i = [x_i · (A/a_i)^{-1}]_{a_i}
/// x̄   = Σ y_i · (A/a_i) − v · A,   v = round(Σ y_i / a_i)      (Σ y_i/a_i 는 f64 로)
/// ```
///
/// FastBconv 의 오차 `αA` 를 v 로 정확히 제거한다. f64 오차는 `k·2^-52` 수준이라 x̄ 가 `±A/2` 에
/// 그만큼 가까울 때만 `x̄ ± A` (다른 대표값) 를 낼 수 있다 — BFV 에서는 무해 (반올림 경계와 같은 상황).
///
/// `A` 의 크기에 제한이 없다 (u128 재구성을 하지 않으므로 Q·P ≈ 2^290 같은 basis 도 가능).
/// 원소 모듈러스는 pairwise coprime 이어야 하고 (검사), 대상 `b_j` 는 소수가 아니어도 된다 (예: `t`).
#[derive(Clone, Debug)]
pub struct BaseConverter {
    from: Vec<Modulus>,
    to: Vec<Modulus>,
    /// `(A/a_i)^{-1} mod a_i` 와 Shoup 상수.
    a_hat_inv: Vec<(u64, u64)>,
    /// `a_hat_mod_b[j][i] = (A/a_i) mod b_j`.
    a_hat_mod_b: Vec<Vec<u64>>,
    /// `1 / a_i` (f64).
    inv_a: Vec<f64>,
    /// `−A mod b_j = b_j − (A mod b_j)` (0 이면 0) — 보정 `−v·A` 를 덧셈으로 누적하기 위한 것.
    neg_a_mod_b: Vec<u64>,
}

impl BaseConverter {
    /// 원본 basis 의 최대 원소 수. `Σ_i y_i·(A/a_i mod b_j)` 는 u128 에 지연 누적하되 (각 항 < 2^124)
    /// 15 항마다 한 번 reduce 해 overflow 를 막는다 — 이전 한도 16 (n = 32768 의 `BFVDefault` 16 prime + HPS 보조
    /// basis 를 못 담음) 을 64 로 (2026-11-10). f64 보정 오차 `k·2^-52` 는 k = 64 에서도 무시 가능.
    pub const MAX_FROM: usize = 64;

    /// [`Self::convert`] 가 한 번에 처리하는 계수 수 (scratch 크기 `k × CHUNK` u64 — L1 에 들어가는 크기).
    const CHUNK: usize = 64;

    /// `from` (pairwise coprime) → `to`. 각 원소 `2 ≤ m < 2^62`.
    pub fn new(from: &[u64], to: &[u64]) -> Self {
        Self::build(from, to, None, None)
    }

    /// 입력·출력 상수곱을 사전계산에 접어 넣은 변환 (PERF-5/8): `x_i` 를 넣으면 `z ≡ in_scale[i]·x_i (mod a_i)` 인
    /// `z` 의 centered 대표값 `z̄` 에 대해 `output[j] = out_scale[j]·z̄ mod b_j`.
    ///
    /// "입력에 `in_scale` 을 곱하는 pass → [`Self::new`] 의 `convert` → 출력에 `out_scale` 을 곱하는 pass" 와
    /// **bit-exact** 하게 같은 값이다 — `y_i = [x_i·s_i·(A/a_i)⁻¹]_{a_i}` 는 곱하는 순서와 무관한 정확한 mod 연산이라
    /// f64 보정 `v` 까지 같고, 출력 쪽은 `(v·(−A) + Σ y_i·(A/a_i))·s'_j` 를 항별로 분배한 것. pass 2 개와 임시 다항식
    /// 2 개가 없어진다 (BFV 의 `t·m̃` 곱 / `−Q⁻¹` 곱). scale 은 임의의 u64 (각 modulus 로 줄여 쓴다).
    pub fn with_scales(from: &[u64], to: &[u64], in_scale: &[u64], out_scale: &[u64]) -> Self {
        assert_eq!(in_scale.len(), from.len(), "BaseConverter: one input scale per source modulus");
        assert_eq!(out_scale.len(), to.len(), "BaseConverter: one output scale per target modulus");
        Self::build(from, to, Some(in_scale), Some(out_scale))
    }

    fn build(from: &[u64], to: &[u64], in_scale: Option<&[u64]>, out_scale: Option<&[u64]>) -> Self {
        let mut conv = Self::build_plain(from, to);
        if let Some(scale) = in_scale {
            for ((inv, m), &s) in conv.a_hat_inv.iter_mut().zip(&conv.from).zip(scale) {
                let w = m.mul(inv.0, s);
                *inv = (w, m.shoup(w));
            }
        }
        if let Some(scale) = out_scale {
            for (j, (mb, &s)) in conv.to.iter().zip(scale).enumerate() {
                for r in conv.a_hat_mod_b[j].iter_mut() {
                    *r = mb.mul(*r, s);
                }
                conv.neg_a_mod_b[j] = mb.mul(conv.neg_a_mod_b[j], s);
            }
        }
        conv
    }

    fn build_plain(from: &[u64], to: &[u64]) -> Self {
        assert!(!from.is_empty() && from.len() <= Self::MAX_FROM, "BaseConverter: 1..=64 source moduli");
        let from_m: Vec<Modulus> = from.iter().map(|&a| Modulus::new(a)).collect();
        let to_m: Vec<Modulus> = to.iter().map(|&b| Modulus::new(b)).collect();
        // (A/a_i) mod a_i 의 역원 — 없으면 (a 들이 coprime 이 아님) inv 가 panic.
        let a_hat_inv = from_m
            .iter()
            .enumerate()
            .map(|(i, mi)| {
                let hat = from.iter().enumerate().filter(|&(l, _)| l != i).fold(1u64, |acc, (_, &a)| mi.mul(acc, a));
                let inv = mi.inv(hat);
                (inv, mi.shoup(inv))
            })
            .collect();
        let a_hat_mod_b = to_m
            .iter()
            .map(|mb| {
                (0..from.len())
                    .map(|i| {
                        from.iter().enumerate().filter(|&(l, _)| l != i).fold(1u64, |acc, (_, &a)| mb.mul(acc, a))
                    })
                    .collect()
            })
            .collect();
        let neg_a_mod_b =
            to_m.iter().map(|mb| mb.neg(from.iter().fold(1u64, |acc, &a| mb.mul(acc, a)))).collect();
        let inv_a = from.iter().map(|&a| 1.0 / a as f64).collect();
        Self { from: from_m, to: to_m, a_hat_inv, a_hat_mod_b, inv_a, neg_a_mod_b }
    }

    /// 원본 basis 크기.
    pub fn from_len(&self) -> usize {
        self.from.len()
    }

    /// 대상 basis 크기.
    pub fn to_len(&self) -> usize {
        self.to.len()
    }

    /// 다항식 단위 변환: `input[i][c] = x_c mod a_i` (∈ [0, a_i)) → `output[j][c] = x̄_c mod b_j`.
    ///
    /// 계수 64 개 (`CHUNK`) 씩 2-pass (PERF-2):
    /// 1. 원본 prime 별로 `y_i = [x_i·(A/a_i)^{-1}]_{a_i}` 와 `frac += y_i / a_i` — prime 하나의 상수만 쓰는
    ///    연속 loop. `frac` 은 계수마다 **i 오름차순**으로 더하므로 `v` 는 계수별 계산과 bit 단위로 같다.
    /// 2. 대상 modulus 별로 `v·(b − A mod b) + Σ y_i·(A/a_i mod b)` 를 u128 에 지연 누적 → Barrett 1 회
    ///    (보정 `−v·A` 를 같은 누적에 넣어 `mul` + `sub` 를 없앰).
    ///
    /// 분기·메모리 접근은 값에 무관 (길이·k 만 의존). scratch (`y`, `frac`, `v`) 는 입력에서 유도된 값
    /// (decrypt 경로에선 phase) 이라 반환 전에 zeroize.
    pub fn convert<I: AsRef<[u64]>, O: AsMut<[u64]>>(&self, input: &[I], output: &mut [O]) {
        assert_eq!(input.len(), self.from.len());
        assert_eq!(output.len(), self.to.len());
        const CH: usize = BaseConverter::CHUNK;
        let n = input[0].as_ref().len();
        assert!(
            input.iter().all(|r| r.as_ref().len() == n) && output.iter_mut().all(|r| r.as_mut().len() == n),
            "BaseConverter::convert: every row must have the same length"
        );
        let k = self.from.len();
        let mut y = Zeroizing::new(vec![[0u64; CH]; k]);
        let mut frac = Zeroizing::new([0.0f64; CH]);
        let mut v = Zeroizing::new([0u64; CH]);
        let mut start = 0;
        while start < n {
            let len = CH.min(n - start);
            // pass 1 — y_i, Σ y_i/a_i.
            frac.fill(0.0);
            for (i, yi) in y.iter_mut().enumerate() {
                let (inv, inv_shoup) = self.a_hat_inv[i];
                let (m, inv_a) = (&self.from[i], self.inv_a[i]);
                let xs = &input[i].as_ref()[start..start + len];
                for ((yo, f), &xi) in yi.iter_mut().zip(frac.iter_mut()).zip(xs) {
                    debug_assert!(xi < m.q);
                    let t = m.mul_shoup(xi, inv, inv_shoup);
                    *yo = t;
                    *f += t as f64 * inv_a;
                }
            }
            // v = round(Σ y_i/a_i) ∈ [0, k]. frac ≥ 0 → `as u64` 는 floor.
            for (vo, &f) in v.iter_mut().zip(frac.iter()) {
                *vo = (f + 0.5) as u64;
            }
            // pass 2 — 대상 modulus 별 누적.
            for (j, mb) in self.to.iter().enumerate() {
                let row = &self.a_hat_mod_b[j];
                let neg_a = self.neg_a_mod_b[j] as u128;
                let out = &mut output[j].as_mut()[start..start + len];
                if k <= 14 {
                    // 항 < 2^124, v·neg_a < 2^69 → 14 항 + 보정 < 2^128: 중간 reduce 불필요.
                    for (c, o) in out.iter_mut().enumerate() {
                        let mut acc = v[c] as u128 * neg_a;
                        for (yi, &ri) in y.iter().zip(row) {
                            acc += yi[c] as u128 * ri as u128;
                        }
                        *o = mb.reduce_u128(acc);
                    }
                } else {
                    for (c, o) in out.iter_mut().enumerate() {
                        let mut acc = 0u128;
                        for (i, (yi, &ri)) in y.iter().zip(row).enumerate() {
                            acc += yi[c] as u128 * ri as u128;
                            // 항 < 2^124 → 15 항 + 직전 나머지 (< 2^62) < 2^128.
                            if i % 15 == 14 {
                                acc = mb.reduce_u128(acc) as u128;
                            }
                        }
                        // 남은 항 ≤ 14 개 + 나머지 + 보정 (< 2^69) < 2^128.
                        acc += v[c] as u128 * neg_a;
                        *o = mb.reduce_u128(acc);
                    }
                }
            }
            start += len;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cross_test_harness::Lcg64;

    fn small_basis() -> RnsBasis {
        // 3 small NTT-friendly primes (just for arithmetic; pairwise coprime).
        RnsBasis::new(vec![113, 127, 131])
    }

    /// `convert` takes N from the first input row. Other rows of a different length used to be
    /// truncated silently (longer input / output rows: the tail was ignored and stale output kept) or
    /// hit a slice-index panic (shorter input row). All rows must have the same length.
    #[test]
    fn convert_rejects_ragged_rows() {
        let conv = BaseConverter::new(&[113, 127], &[131]);
        let msg = |r: std::thread::Result<()>| *r.expect_err("ragged rows must panic").downcast::<&str>().expect("message");
        type Rows = Vec<Vec<u64>>;
        let cases: [(Rows, Rows); 3] = [
            (vec![vec![1, 2], vec![1, 2]], vec![vec![u64::MAX; 4]]), // long output row
            (vec![vec![1], vec![1, 2, 3]], vec![vec![0]]),            // long second input row
            (vec![vec![1, 2, 3], vec![1]], vec![vec![0; 3]]),         // short second input row
        ];
        for (input, mut output) in cases {
            let m = msg(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| conv.convert(&input, &mut output))));
            assert!(m.contains("BaseConverter::convert: every row must have the same length"), "{m}");
        }
        // Equal lengths (including N = 0) still work.
        let mut out = vec![vec![0u64; 2]];
        conv.convert(&[vec![1u64, 2], vec![1, 2]], &mut out);
        assert_eq!(out, vec![vec![1, 2]]);
        let mut empty: Vec<Vec<u64>> = vec![vec![]];
        conv.convert(&[Vec::<u64>::new(), vec![]], &mut empty);
    }

    #[test]
    fn getters_match_construction() {
        let b = small_basis();
        assert_eq!(b.primes(), &[113, 127, 131]);
        assert_eq!((b.len(), b.is_empty()), (3, false));
        assert_eq!(b.q_total(), Some(113 * 127 * 131));
        assert_eq!(b.q_bits(), 128 - (113u128 * 127 * 131).leading_zeros());
        for ((m, &p), &inv) in b.moduli().iter().zip(b.primes()).zip(b.m_i_inv()) {
            assert_eq!(m.q(), p);
            // (Q/q_i) · (Q/q_i)^{-1} ≡ 1 (mod q_i).
            let hat = (b.q_total().unwrap() / p as u128 % p as u128) as u64;
            assert_eq!(m.mul(hat, inv), 1);
        }
        // Q ≥ 2^127 이면 q_total 은 None, q_bits 는 정확.
        let big = RnsBasis::new(vec![(1 << 61) - 1, (1 << 62) - 57, 2305843009213693921]);
        assert_eq!(big.q_total(), None);
        assert!(big.q_bits() > 127);
    }

    #[test]
    #[should_panic(expected = "is not prime")]
    fn rejects_composite_modulus() {
        let _ = RnsBasis::new(vec![15, 7]);
    }

    #[test]
    #[should_panic(expected = "duplicate RNS prime")]
    fn rejects_duplicate_prime() {
        let _ = RnsBasis::new(vec![7, 7]);
    }

    #[test]
    fn round_trip_zero() {
        let b = small_basis();
        let r = b.to_rns(0);
        assert_eq!(r, vec![0, 0, 0]);
        assert_eq!(b.from_rns_u128(&r), 0);
    }

    #[test]
    fn round_trip_small_values() {
        let b = small_basis();
        for x in [0u128, 1, 100, 1000, 12345, 100000, b.q_total.unwrap() - 1] {
            let r = b.to_rns(x);
            assert_eq!(b.from_rns_u128(&r), x, "round-trip failed for {}", x);
        }
    }

    #[test]
    fn round_trip_random() {
        let b = small_basis();
        let mut lcg = Lcg64::new(0xCAFE_BABE);
        for _ in 0..1000 {
            let x = (lcg.next_u64() as u128) % b.q_total.unwrap();
            let r = b.to_rns(x);
            assert_eq!(b.from_rns_u128(&r), x);
        }
    }

    /// 작은 basis 에서 정수로 직접 비교: 출력 = centered 대표값 mod b_j.
    #[test]
    fn base_converter_is_exact_and_centered() {
        let from = [113u64, 127, 131];
        let a: i128 = 113 * 127 * 131;
        let to = [137u64, 139, 2, 65537];
        let conv = BaseConverter::new(&from, &to);
        let xs: Vec<i128> = (0..a).step_by(97).chain([0, 1, a / 2, a / 2 + 1, a - 1]).collect();
        let input: Vec<Vec<u64>> = from.iter().map(|&p| xs.iter().map(|&x| (x % p as i128) as u64).collect()).collect();
        let mut out = vec![vec![0u64; xs.len()]; to.len()];
        conv.convert(&input, &mut out);
        for (c, &x) in xs.iter().enumerate() {
            let centered = if x > a / 2 { x - a } else { x };
            for (j, &b) in to.iter().enumerate() {
                assert_eq!(out[j][c] as i128, centered.rem_euclid(b as i128), "x={x} b={b}");
            }
        }
    }

    /// A ≈ 2^180 (u128 재구성 불가 크기) — 알려진 작은 centered 값 (음수 포함) 이 정확히 복원되는지.
    #[test]
    fn base_converter_handles_basis_beyond_u128() {
        let mut from = Vec::new();
        let mut p = (1u64 << 61) - 1;
        while from.len() < 3 {
            if crate::primes::is_prime_u64(p) {
                from.push(p);
            }
            p -= 2;
        }
        let to = [0xFFFFEE001u64, 0xFFFFC4001, 1 << 16];
        let conv = BaseConverter::new(&from, &to);
        let xs: [i128; 6] = [0, 1, -1, 123_456_789_012_345, -(1i128 << 120), (1i128 << 126) - 7];
        let input: Vec<Vec<u64>> =
            from.iter().map(|&p| xs.iter().map(|&x| x.rem_euclid(p as i128) as u64).collect()).collect();
        let mut out = vec![vec![0u64; xs.len()]; to.len()];
        conv.convert(&input, &mut out);
        for (c, &x) in xs.iter().enumerate() {
            for (j, &b) in to.iter().enumerate() {
                assert_eq!(out[j][c] as i128, x.rem_euclid(b as i128), "x={x} b={b}");
            }
        }
    }

    /// Q > 2^127 (SEAL BFVDefault(8192) 급): q_bits 와 centered |x| bits 를 알려진 값으로 확인.
    #[test]
    fn large_basis_bits_and_centered_magnitude() {
        // 3 × ~60-bit 소수 — Q ≈ 2^180.
        let mut primes = Vec::new();
        let mut p = (1u64 << 60) - 1;
        while primes.len() < 3 {
            if crate::primes::is_prime_u64(p) {
                primes.push(p);
            }
            p -= 2;
        }
        let b = RnsBasis::new(primes.clone());
        assert!(b.q_total.is_none(), "Q ≥ 2^127 → no u128 view");
        assert_eq!(b.q_bits(), 180);
        // 작은 양수 / 음수 (centered) — residue 로 만들어 bits 확인.
        let enc = |x: i128| -> Vec<u64> { primes.iter().map(|&q| x.rem_euclid(q as i128) as u64).collect() };
        assert_eq!(b.centered_abs_bits(&enc(0)), 0);
        assert_eq!(b.centered_abs_bits(&enc(1)), 1);
        assert_eq!(b.centered_abs_bits(&enc(-1)), 1);
        assert_eq!(b.centered_abs_bits(&enc(12345)), 14);
        assert_eq!(b.centered_abs_bits(&enc(-(1i128 << 100))), 101);
        assert_eq!(b.centered_abs_bits(&enc((1i128 << 126) + 5)), 127);
        // Q/2 근처: x = ⌊Q/2⌋ → 179 bits; x = ⌊Q/2⌋ + 1 → −(Q − x), 역시 179 bits.
        let half: Vec<u64> = primes
            .iter()
            .map(|&q| {
                let m = Modulus::new(q);
                // ⌊Q/2⌋ = (Q − 1)/2 (Q 홀수) ≡ −2^{-1} mod q.
                m.neg(m.inv(2))
            })
            .collect();
        assert_eq!(b.centered_abs_bits(&half), 179);
    }

    #[test]
    fn small_basis_centered_bits_match_u128() {
        let b = small_basis();
        let q = b.q_total.unwrap();
        for x in [0u128, 1, 2, 1000, q / 2, q / 2 + 1, q - 1] {
            let c = if x > q / 2 { q - x } else { x };
            assert_eq!(b.centered_abs_bits(&b.to_rns(x)), 128 - c.leading_zeros(), "x={x}");
        }
        assert_eq!(b.q_bits(), 128 - q.leading_zeros());
    }

    /// `2x > Q` 판정을 `x > Q − x` 로 바꾼 뒤에도 모든 x 에서 u128 기준과 같은지 (작은 basis 전수 + 홀수/짝수 Q).
    #[test]
    fn centered_bits_exhaustive_small_bases() {
        for primes in [vec![3u64, 5, 7], vec![2, 3, 5], vec![13], vec![113, 127]] {
            let b = RnsBasis::new(primes);
            let q = b.q_total.unwrap();
            for x in 0..q {
                // centered 대표값 (−Q/2, Q/2]: 2x > Q 이면 −(Q − x).
                let c = if 2 * x > q { q - x } else { x };
                assert_eq!(b.centered_abs_bits(&b.to_rns(x)), 128 - c.leading_zeros(), "Q={q} x={x}");
            }
        }
    }

    /// PERF-2 이전의 계수별 구현 — chunk 2-pass 판과 bit-exact 비교용 reference.
    fn convert_reference(conv: &BaseConverter, input: &[Vec<u64>], output: &mut [Vec<u64>]) {
        let (n, k) = (input[0].len(), conv.from.len());
        for c in 0..n {
            let mut y = [0u64; BaseConverter::MAX_FROM];
            let mut frac = 0.0f64;
            for i in 0..k {
                let (inv, inv_shoup) = conv.a_hat_inv[i];
                y[i] = conv.from[i].mul_shoup(input[i][c], inv, inv_shoup);
                frac += y[i] as f64 * conv.inv_a[i];
            }
            let v = (frac + 0.5) as u64;
            for (j, mb) in conv.to.iter().enumerate() {
                let mut acc: u128 = 0;
                for (i, (&yi, &ri)) in y[..k].iter().zip(&conv.a_hat_mod_b[j]).enumerate() {
                    acc += yi as u128 * ri as u128;
                    if i % 15 == 14 {
                        acc = mb.reduce_u128(acc) as u128;
                    }
                }
                let a_mod_b = conv.from.iter().fold(1u64, |acc, a| mb.mul(acc, a.q));
                output[j][c] = mb.sub(mb.reduce_u128(acc), mb.mul(v, a_mod_b));
            }
        }
    }

    /// chunk 2-pass `convert` 가 계수별 reference 와 **bit-exact** — k 가 reduce 주기 (15) 경계를 넘는 경우,
    /// n 이 chunk (64) 의 배수가 아닌 경우, 대상이 2 / t / 원본과 겹치는 소수인 경우, 극단값 입력 포함.
    #[test]
    fn chunked_convert_is_bit_exact_with_per_coefficient_reference() {
        let mut pool = Vec::new();
        let mut p = (1u64 << 61) - 1;
        while pool.len() < 48 {
            if crate::primes::is_prime_u64(p) {
                pool.push(p);
            }
            p -= 2;
        }
        let small: Vec<u64> = vec![0xFFFFEE001, 0xFFFFC4001, 0x1FFFFE0001];
        let mut lcg = Lcg64::new(0x9E37_79B9_7F4A_7C15);
        let mut rnd = move || lcg.next_u64() >> 1;
        for k in [1usize, 2, 3, 13, 14, 15, 16, 29, 30, 31, 45, 46] {
            for from in [pool[..k].to_vec(), small[..k.min(3)].to_vec()] {
                // 대상: 큰 소수 (원본 밖), 원본과 겹치는 소수, 2, 2^16, 65537.
                let to = vec![pool[47], from[0], 2, 1 << 16, 65537, 0xFFFFEE001];
                let conv = BaseConverter::new(&from, &to);
                for n in [1usize, 63, 64, 65, 200] {
                    for case in 0..3 {
                        let input: Vec<Vec<u64>> = from
                            .iter()
                            .map(|&a| {
                                (0..n)
                                    .map(|c| match case {
                                        0 => rnd() % a,
                                        1 => a - 1,
                                        _ => (c as u64 % 2) * (a - 1), // 0 / 최댓값 교대
                                    })
                                    .collect()
                            })
                            .collect();
                        let mut got = vec![vec![u64::MAX; n]; to.len()];
                        let mut want = vec![vec![0u64; n]; to.len()];
                        conv.convert(&input, &mut got);
                        convert_reference(&conv, &input, &mut want);
                        assert_eq!(got, want, "k={} n={n} case={case}", from.len());
                    }
                }
            }
        }
    }

    /// 40 개 (> 이전 한도 16) 원본 소수 — 주기적 reduce 경로 포함, 작은 centered 값이 정확히 옮겨지는지.
    /// `with_scales` 는 "입력 곱 → 변환 → 출력 곱" 3 단계와 bit-exact (k = 1, 3, 17; 합성수 대상 포함).
    #[test]
    fn scaled_converter_matches_scale_convert_scale() {
        let mut lcg = Lcg64::new(0x1234_5678);
        let mut rnd = move || lcg.next_u64() >> 1;
        let big: Vec<u64> = {
            let mut v = Vec::new();
            let mut c = (1u64 << 61) - 1;
            while v.len() < 17 {
                if crate::primes::is_prime_u64(c) {
                    v.push(c);
                }
                c -= 2;
            }
            v
        };
        let cases: [(&[u64], &[u64]); 4] =
            [(&[1125899906826241], &[257]), (&[113, 127, 131], &[65536, 97, 1 << 40]), (&big[..3], &big[3..6]), (&big, &[65537, 12])];
        for (from, to) in cases {
            let n = 150; // CHUNK (64) 의 배수가 아닌 길이
            let in_scale: Vec<u64> = from.iter().map(|_| rnd()).collect();
            let out_scale: Vec<u64> = to.iter().map(|_| rnd()).collect();
            let input: Vec<Vec<u64>> = from.iter().map(|&a| (0..n).map(|_| rnd() % a).collect()).collect();
            // reference: 곱 → 변환 → 곱.
            let scaled_in: Vec<Vec<u64>> = input
                .iter()
                .zip(from.iter().zip(&in_scale))
                .map(|(r, (&a, &sc))| {
                    let m = Modulus::new(a);
                    r.iter().map(|&x| m.mul(x, sc)).collect()
                })
                .collect();
            let mut want = vec![vec![0u64; n]; to.len()];
            BaseConverter::new(from, to).convert(&scaled_in, &mut want);
            for (r, (&b, &sc)) in want.iter_mut().zip(to.iter().zip(&out_scale)) {
                let m = Modulus::new(b);
                r.iter_mut().for_each(|x| *x = m.mul(*x, sc));
            }
            let mut got = vec![vec![0u64; n]; to.len()];
            BaseConverter::with_scales(from, to, &in_scale, &out_scale).convert(&input, &mut got);
            assert_eq!(got, want, "k = {}", from.len());
        }
    }

    #[test]
    fn base_converter_with_many_source_moduli() {
        let mut from = Vec::new();
        let mut p = (1u64 << 61) - 1;
        while from.len() < 40 {
            if crate::primes::is_prime_u64(p) {
                from.push(p);
            }
            p -= 2;
        }
        let to = [0xFFFFEE001u64, 65537];
        let conv = BaseConverter::new(&from, &to);
        let xs: [i128; 5] = [0, 1, -1, 987_654_321_987, -(1i128 << 120)];
        let input: Vec<Vec<u64>> = from.iter().map(|&q| xs.iter().map(|&x| x.rem_euclid(q as i128) as u64).collect()).collect();
        let mut out = vec![vec![0u64; xs.len()]; to.len()];
        conv.convert(&input, &mut out);
        for (c, &x) in xs.iter().enumerate() {
            for (j, &b) in to.iter().enumerate() {
                assert_eq!(out[j][c] as i128, x.rem_euclid(b as i128), "x={x} b={b}");
            }
        }
    }
}
