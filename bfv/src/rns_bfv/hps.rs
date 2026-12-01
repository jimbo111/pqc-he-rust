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

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use lattice_math::mod_arith::Modulus;
use lattice_math::ntt::{ntt_forward, ntt_inverse, NttTables};
use lattice_math::primes::{find_primitive_2n_root, ntt_primes_below};
use lattice_math::rns::BaseConverter;
use lattice_math::rns_poly::RnsPoly;

use crate::error::{Error, ParamError};

extern crate alloc;

/// HPS 곱셈 / RNS-native decrypt 용 사전계산 (params 생성 시 1 회).
///
/// **자기 완결적** (REF-12): Q 의 NTT table 을 직접 갖고 있다 ([`Self::ntt_tables`]) — 이전엔 `hom_mul` 이 호출자가
/// 넘긴 table 을 썼고, context 의 소수와 다른 table 을 넘겨도 조용히 틀린 값이 나왔다. params 를 거쳐 만들면
/// ([`super::params::RnsBfvParams::hps`]) params 의 table 과 같은 `Arc` 를 공유한다.
///
/// **저수준 API** — [`Self::try_hom_mul`] / [`Self::try_decrypt_scale`] 는 입력의 모양 (행 수 = Q 의 소수 수,
/// 행 길이 = N, residue `< q_i`) 을 검증한다. 검증 없는 옛 이름 (`new`, `hom_mul`, `decrypt_scale`) 은 deprecated
/// (결정 A3) — 틀린 입력에 panic 하거나 틀린 값을 낸다. 암호문 수준의 외부 입력은 `try_hom_mul` / `try_decrypt` 로.
///
/// 상수곱 (`t·`, `−Q⁻¹·`) 은 따로 pass 를 돌지 않고 [`BaseConverter::with_scales`] 로 변환 안에 접어 넣는다
/// (PERF-5/8 — 결과는 이전의 "곱 → 변환 → 곱" 과 bit-exact).
#[derive(Clone, Debug)]
pub struct HpsContext {
    /// 보조 basis P 의 소수들 (61-bit, `≡ 1 mod 2N`).
    p_primes: Vec<u64>,
    /// P 소수별 NTT table (modulus 포함) — 하위 level 의 context 와 `Arc` 로 공유 (PERF-9).
    p_ntt: Vec<Arc<NttTables>>,
    /// Q 소수별 NTT table (modulus 포함) — params 의 table 벡터를 복사하지 않고 공유한다 (최상위 level 의 것
    /// 전체; 이 context 는 앞 `k` 개만 쓴다).
    q_ntt: Arc<Vec<NttTables>>,
    /// Q 의 소수 개수 (`q_ntt` 의 앞 `k` 개).
    k: usize,
    /// 입력 다항식의 Q → P centered 확장.
    q_to_p: BaseConverter,
    /// `d mod q_i` → `−Q⁻¹·[t·d]_Q mod p_j` (입력 scale `t`, 출력 scale `−Q⁻¹`).
    q_to_p_scaled: BaseConverter,
    p_to_q: BaseConverter,
    /// phase `m̃ mod q_i` → `−Q⁻¹·[t·m̃]_Q mod t` = 평문 (입력 scale `t`, 출력 scale `−Q⁻¹ mod t`).
    q_to_t_scaled: BaseConverter,
    /// `t mod q_i`.
    t_mod_q: Vec<u64>,
    /// `Q mod t`.
    q_mod_t: u64,
    /// `t·Q⁻¹ mod p_j` 와 Shoup 상수.
    t_q_inv_mod_p: Vec<(u64, u64)>,
}

/// `∏ primes mod m`.
fn product_mod(primes: &[u64], m: &Modulus) -> u64 {
    primes.iter().fold(1u64 % m.q(), |acc, &q| m.mul(acc, q))
}

impl HpsContext {
    /// P 소수 크기 상한 (bit). 각 P 소수 ≥ 2^60.
    const P_PRIME_BITS: u32 = 61;

    /// 보조 basis P 에 필요한 소수 개수 — `P > 2·t·N·Q` 이면 충분 (모듈 doc 4 단계), bit 수는 넉넉히 상한으로.
    /// 파라미터 검증 ([`crate::error`]) 이 `BaseConverter::MAX_FROM` 초과를 미리 `Err` 로 돌려주는 데 쓴다.
    pub(crate) fn aux_prime_count(n: usize, q_primes: &[u64], t: u64) -> usize {
        let need_bits = crate::security::total_bit_count(q_primes) + (64 - t.leading_zeros()) + n.trailing_zeros() + 3;
        need_bits.div_ceil(Self::P_PRIME_BITS - 1) as usize
    }

    /// 보조 basis P 의 소수들 (61-bit, `≡ 1 mod 2N`, Q 와 서로 소).
    pub fn aux_primes(&self) -> &[u64] {
        &self.p_primes
    }

    /// Q 소수별 NTT table — [`Self::try_hom_mul`] 의 입력·출력이 사는 NTT 도메인.
    pub fn ntt_tables(&self) -> &[NttTables] {
        &self.q_ntt[..self.k]
    }

    /// `t mod q_i` (noise budget 계산과 공유).
    pub(crate) fn t_mod_q(&self) -> &[u64] {
        &self.t_mod_q
    }

    /// `Q mod t` (`Δ = ⌊Q/t⌋` 의 RNS 표현 계산과 공유).
    pub(crate) fn q_mod_t(&self) -> u64 {
        self.q_mod_t
    }

    /// `n`, Q 소수들, 평문 modulus t 로부터 생성 — Q 의 NTT table 은 각 소수의 **최소** primitive 2N-th root 로
    /// 만든다 ([`Self::ntt_tables`]). 입력은 검증하지 않는다 (소수가 아니거나 `2N ∤ q − 1` 이면 panic).
    #[deprecated(since = "0.2.0", note = "use try_new: returns bfv::ParamError instead of panicking on invalid input")]
    pub fn new(n: usize, q_primes: &[u64], t: u64) -> Self {
        let tables = q_primes.iter().map(|&q| NttTables::build(n, q, find_primitive_2n_root(n, q))).collect();
        Self::with_tables(n, q_primes, t, Arc::new(tables), None)
    }

    /// 검증 후 생성 — **산술이 성립하는 조건만** 본다 ([`crate::error`] 의 파라미터 검증 앞부분과 같은 검사 · 같은
    /// 오류): N 은 2 의 거듭제곱 ≤ 2^17, 각 `q_i` 는 서로 다른 소수 ∈ `[3, 2^62)` 이고 `2N | q_i − 1`, 소수 ≤ 64 개
    /// (보조 basis 포함), `t ∈ [2, 2^62)`, gcd(t, q_i) = 1. BFV 로서의 복호 조건 (Δ ≥ 2, fresh noise) 은 요구하지
    /// 않는다 — 반올림 산술은 `t` 가 `Q` 에 가까워도 정의된다 (그 조건은 params 생성자가 본다). 통과한 입력에서는
    /// 생성이 panic 하지 않는다. Q 의 NTT table 은 각 소수의 **최소** primitive 2N-th root 로 만든다.
    pub fn try_new(n: usize, q_primes: &[u64], t: u64) -> Result<Self, ParamError> {
        crate::error::validate_arithmetic(n, q_primes, None, t)?;
        let tables = q_primes.iter().map(|&q| NttTables::build(n, q, find_primitive_2n_root(n, q))).collect();
        Ok(Self::with_tables(n, q_primes, t, Arc::new(tables), None))
    }

    /// 다항식이 이 context 의 Q 위에 있는지: 행 수 = 소수 수 ([`Error::Level`]), 행 길이 N ([`Error::Dimension`]),
    /// residue `< q_i` ([`Error::ResidueOutOfRange`]).
    fn check_poly(&self, what: &'static str, poly: &RnsPoly) -> Result<(), Error> {
        let tabs = self.ntt_tables();
        let primes: Vec<u64> = tabs.iter().map(|tab| tab.modulus().q()).collect();
        crate::error::check_rows(what, &poly.residues, &primes, tabs[0].n())
    }

    /// params 의 table 을 공유하는 생성자. `q_ntt` 의 (앞 `q_primes.len()` 개) table 이 `q_primes` 의 것이어야 한다.
    /// `reuse` = 상위 level 의 context — 보조 소수가 같으면 그 NTT table 을 `Arc` 로 공유한다 (PERF-9: 하위 level
    /// 을 만들 때 table 을 다시 만들지 않는다).
    pub(crate) fn with_tables(
        n: usize,
        q_primes: &[u64],
        t: u64,
        q_ntt: Arc<Vec<NttTables>>,
        reuse: Option<&HpsContext>,
    ) -> Self {
        let k = q_primes.len();
        let k_p = Self::aux_prime_count(n, q_primes, t);
        let floor = 1u64 << (Self::P_PRIME_BITS - 1);
        // 후보열 = 61-bit NTT 소수 내림차순에서 Q 의 소수와 t 의 약수를 뺀 것. 상위 level 의 Q 에 61-bit 소수가
        // 없었다면 그 제외 규칙이 한 번도 걸리지 않았으므로, 하위 level (Q 의 부분집합, 같은 t · N) 의 후보열은
        // 상위 level 것의 prefix 다 → 소수 탐색 (Miller–Rabin 수백 회) 을 건너뛴다.
        let inherited = reuse.filter(|ctx| {
            ctx.p_primes.len() >= k_p
                && ctx.ntt_tables().iter().all(|tab| tab.n() == n && tab.modulus().q() <= floor)
                && q_primes.iter().all(|&q| q <= floor)
        });
        let p_primes: Vec<u64> = match inherited {
            Some(ctx) => ctx.p_primes[..k_p].to_vec(),
            None => ntt_primes_below(Self::P_PRIME_BITS, n)
                .take_while(|&p| p > floor)
                .filter(|p| !q_primes.contains(p) && t % p != 0)
                .take(k_p)
                .collect(),
        };
        assert_eq!(p_primes.len(), k_p, "HPS: ran out of 61-bit NTT primes");

        let p_ntt: Vec<Arc<NttTables>> = p_primes
            .iter()
            .map(|&p| {
                reuse
                    .and_then(|ctx| ctx.p_primes.iter().position(|&x| x == p).map(|i| ctx.p_ntt[i].clone()))
                    .filter(|tab| tab.n() == n)
                    .unwrap_or_else(|| Arc::new(NttTables::build(n, p, find_primitive_2n_root(n, p))))
            })
            .collect();
        let t_mod = Modulus::new(t);
        let q_mod_t = product_mod(q_primes, &t_mod);
        let q_inv_mod_p: Vec<u64> = p_ntt.iter().map(|tab| tab.modulus().inv(product_mod(q_primes, tab.modulus()))).collect();
        let neg_q_inv_mod_p: Vec<u64> = p_ntt.iter().zip(&q_inv_mod_p).map(|(tab, &qi)| tab.modulus().neg(qi)).collect();
        let t_scale = vec![t; k];
        let ctx = Self {
            q_to_p: BaseConverter::new(q_primes, &p_primes),
            q_to_p_scaled: BaseConverter::with_scales(q_primes, &p_primes, &t_scale, &neg_q_inv_mod_p),
            p_to_q: BaseConverter::new(&p_primes, q_primes),
            q_to_t_scaled: BaseConverter::with_scales(q_primes, &[t], &t_scale, &[t_mod.neg(t_mod.inv(q_mod_t))]),
            t_mod_q: q_primes.iter().map(|&q| t % q).collect(),
            q_mod_t,
            t_q_inv_mod_p: p_ntt
                .iter()
                .zip(&q_inv_mod_p)
                .map(|(tab, &qi)| {
                    let m = tab.modulus();
                    let w = m.mul(t % m.q(), qi);
                    (w, m.shoup(w))
                })
                .collect(),
            p_primes,
            p_ntt,
            q_ntt,
            k,
        };
        debug_assert!(ctx.ntt_tables().iter().zip(q_primes).all(|(tab, &q)| tab.modulus().q() == q && tab.n() == n));
        ctx
    }

    /// NTT 도메인 Q-다항식 (행 = `q_i` residue) → P 부분 (centered 확장 후 NTT). Q 부분은 호출자가 입력을
    /// 그대로 빌려 쓴다 (이전엔 Q 행을 한 번 더 복사했다).
    fn extend_to_p(&self, rows_ntt: &[Vec<u64>]) -> Vec<Vec<u64>> {
        let mut coeff = rows_ntt.to_vec();
        for (r, tab) in coeff.iter_mut().zip(self.ntt_tables()) {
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

    /// HPS HomMul. 입력·출력 모두 Q 위의 NTT 도메인 ([`Self::ntt_tables`] 기준). 입력을 검증하지 않는다.
    #[deprecated(since = "0.2.0", note = "use try_hom_mul: returns bfv::Error instead of panicking on invalid input")]
    pub fn hom_mul(&self, a: [&RnsPoly; 2], b: [&RnsPoly; 2]) -> [RnsPoly; 3] {
        self.hom_mul_rows([&a[0].residues, &a[1].residues], [&b[0].residues, &b[1].residues]).map(RnsPoly::from_residues)
    }

    /// HPS HomMul 의 검증판: 네 다항식 모두 이 context 의 Q 위 (행 수 · 길이 · 범위) 여야 한다 — 아니면 [`Error`]
    /// (이전엔 panic 하거나 틀린 값). 입력·출력 모두 Q 위의 NTT 도메인 ([`Self::ntt_tables`] 기준).
    pub fn try_hom_mul(&self, a: [&RnsPoly; 2], b: [&RnsPoly; 2]) -> Result<[RnsPoly; 3], Error> {
        for poly in a.into_iter().chain(b) {
            self.check_poly("HPS hom_mul operand", poly)?;
        }
        Ok(self.hom_mul_rows([&a[0].residues, &a[1].residues], [&b[0].residues, &b[1].residues]).map(RnsPoly::from_residues))
    }

    /// [`Self::try_hom_mul`] 의 본체 — 다항식을 residue 행의 slice 로 받는다 (single-prime 경로가 복사 없이
    /// `slice::from_ref` 로 넘길 수 있게).
    pub(crate) fn hom_mul_rows(&self, a: [&[Vec<u64>]; 2], b: [&[Vec<u64>]; 2]) -> [Vec<Vec<u64>>; 3] {
        let q_ntt = self.ntt_tables();
        let (k, k_p) = (self.k, self.p_primes.len());
        let n = a[0][0].len();
        let ext_a = [self.extend_to_p(a[0]), self.extend_to_p(a[1])];
        // 제곱 (같은 암호문끼리의 곱) 이면 확장은 한 번만 (값은 같다).
        let squaring = core::ptr::eq(a[0], b[0]) && core::ptr::eq(a[1], b[1]);
        let ext_b_owned = if squaring { None } else { Some([self.extend_to_p(b[0]), self.extend_to_p(b[1])]) };
        let ext_b = ext_b_owned.as_ref().unwrap_or(&ext_a);

        // prime 하나씩: tensor → 그 prime 의 INTT (table 하나가 cache 에 남아 있는 동안).
        let mut d: [Vec<Vec<u64>>; 3] = core::array::from_fn(|_| Vec::with_capacity(k + k_p));
        for l in 0..k + k_p {
            let (tab, x0, x1, y0, y1): (&NttTables, _, _, _, _) = if l < k {
                (&q_ntt[l], &a[0][l], &a[1][l], &b[0][l], &b[1][l])
            } else {
                let j = l - k;
                (&self.p_ntt[j], &ext_a[0][j], &ext_a[1][j], &ext_b[0][j], &ext_b[1][j])
            };
            let m = tab.modulus();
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
        d.map(|dk| self.scale_round(dk))
    }

    /// 계수 도메인 `d` (Q∪P residues) → `round(t·d/Q) mod Q`, NTT 도메인.
    fn scale_round(&self, mut d: Vec<Vec<u64>>) -> Vec<Vec<u64>> {
        let n = d[0].len();
        let dp = d.split_off(self.k);
        // −Q⁻¹·[t·d]_Q (centered) mod p_j — `t·` 와 `−Q⁻¹·` 는 변환에 접혀 있다.
        let mut c_p = vec![vec![0u64; n]; self.p_primes.len()];
        self.q_to_p_scaled.convert(&d, &mut c_p);
        // c mod p_j = (t·d − [t·d]_Q)·Q⁻¹ = d·(t·Q⁻¹) + (−Q⁻¹·[t·d]_Q).
        for ((cj, dj), (tab, &(w, w_shoup))) in c_p.iter_mut().zip(&dp).zip(self.p_ntt.iter().zip(&self.t_q_inv_mod_p)) {
            let m = tab.modulus();
            for (x, &dv) in cj.iter_mut().zip(dj) {
                *x = m.add(m.mul_shoup(dv, w, w_shoup), *x);
            }
        }
        // c (|c| < P/2) → mod q_i. Q 행 buffer 를 출력으로 재사용.
        let mut c_q = d;
        self.p_to_q.convert(&c_p, &mut c_q);
        for (r, tab) in c_q.iter_mut().zip(self.ntt_tables()) {
            ntt_forward(r, tab);
        }
        c_q
    }

    /// RNS-native decrypt 의 마지막 단계: 계수 도메인 phase `m̃ mod q_i` → `round(t·m̃/Q) mod t`.
    ///
    /// 변환 한 번 (`−Q⁻¹·[t·m̃]_Q mod t`, scale 은 변환에 접혀 있음) — phase 의 사본이나 `t·m̃` 임시 다항식을
    /// 만들지 않는다. secret 파생 중간값은 [`BaseConverter::convert`] 의 scratch 뿐이고 거기서 zeroize 된다.
    /// 산술은 Shoup 곱 · Barrett · mask 보정뿐 (secret 의존 분기 / 나눗셈 없음).
    #[deprecated(since = "0.2.0", note = "use try_decrypt_scale: returns bfv::Error instead of panicking on invalid input")]
    pub fn decrypt_scale(&self, phase: &RnsPoly) -> Vec<u64> {
        self.decrypt_scale_unchecked(phase)
    }

    /// [`Self::try_decrypt_scale`] 의 본체 — `phase` 는 검증된 모양이어야 한다 (crate 안의 복호 경로가 보장).
    pub(crate) fn decrypt_scale_unchecked(&self, phase: &RnsPoly) -> Vec<u64> {
        let mut out = [vec![0u64; phase.n()]];
        self.q_to_t_scaled.convert(&phase.residues, &mut out);
        let [m] = out;
        m
    }

    /// `decrypt_scale` 의 검증판: `phase` 가 이 context 의 Q 위 (행 수 · 길이 · 범위) 가 아니면 [`Error`].
    /// 모양 검사는 공개 정보 (길이) 와 "residue `< q_i`" 여부만 본다 — 정상 phase 는 항상 통과한다.
    pub fn try_decrypt_scale(&self, phase: &RnsPoly) -> Result<Vec<u64>, Error> {
        self.check_poly("HPS decrypt_scale phase", phase)?;
        Ok(self.decrypt_scale_unchecked(phase))
    }
}
