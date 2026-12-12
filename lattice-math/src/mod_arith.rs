//! Modular arithmetic over a 64-bit prime `q`.
//!
//! **q < 2^62 를 `Modulus::new` 가 강제**:
//! - `add` 의 `a + b` 와 Barrett 보정 전 값 (`< 3q`), NTT Harvey lazy butterfly 의 `[0, 4q)` 가 u64 에
//!   들어가야 한다 (q ≥ 2^63 이면 release 에서 조용히 wrap — REVIEW R-01 에서 실측). SEAL 도 60-bit 상한.
//!
//! # 구현 (REVIEW R-27, 결정 B6/B7)
//!
//! - [`Modulus::mul`] / [`Modulus::reduce_u128`]: **Barrett** — `μ = ⌊(2^128 − 1)/q⌋` 를 미리 계산해
//!   몫을 곱셈 4 번으로 추정, 오차 ≤ 2 를 branchless 감산 2 회로 보정. 이전의 u128 `%`
//!   (소프트웨어 128-bit 나눗셈) 를 제거. **입력 범위 제약 없음** (모든 u64 × u64) — 이전 `%` 판과
//!   같은 계약이라 미정규화 입력을 넘기는 caller 가 조용히 틀릴 일이 없다.
//! - [`Modulus::mul_shoup`]: 한쪽이 고정된 상수 `w` (NTT twiddle, `N⁻¹` 등) 일 때
//!   `w' = ⌊w·2^64/q⌋` 를 미리 계산하면 곱셈 2 번 + 보정 1 회 (Shoup / Harvey).
//! - `add` / `sub` / `neg` / 최종 보정은 **branchless mask** (`x − (q & mask)`) — secret 계수의
//!   값에 따라 분기하지 않는다 (REVIEW R-09). 컴파일러 수준의 CT 보장은 아니며 (Rust 에 CT
//!   intrinsic 없음), 분기를 코드에 쓰지 않는 것까지가 범위.
//! - `pow` / `inv` 는 공개값 (ψ, N, CRT 상수) 전용 — variable-time.

/// `cond` 이면 all-ones, 아니면 0 — **optimizer 에 불투명한** mask.
///
/// `x − (q & mask)` 같은 mask 산술도 LLVM 은 "select" 로 인식해 x86 에서 **조건 분기 (`jb`)** 로 바꿀 수 있다
/// (실측: NTT 최종 보정 loop, `add/sub/neg` — dudect |t| ≈ 180–230, `tests/ct_smoke.rs`). 컴파일러가
/// "mask ∈ {0, −1}" 임을 증명하지 못하게 하면 select / 분기로 되돌리지 못한다 (`subtle` crate 와 같은 발상;
/// best-effort — 언어 수준 CT 보장은 아님).
///
/// # 불투명하게 만드는 것은 **공개 상수 0** 이지 mask 가 아니다
///
/// `core::hint::black_box(v)` 는 `v` 를 호출자 frame 의 stack slot 에 **저장** 하고 그 주소를 빈 inline asm 에
/// 넘기는 방식으로 구현되어 있다. 이전 구현은 mask 자체 (`black_box(−cond)`) 를 통과시켰기 때문에, 함수가
/// 반환한 뒤에도 마지막 조건 (= secret 1 bit: 마지막 오차 sample 의 부호, 마지막 계수의 `x ≥ q` 여부 등) 이
/// 0 / all-ones word 로 stack 에 남았고 아무도 지우지 않았다 (`tests/stack_residue.rs` 의 `*_mask_slot_*`).
///
/// 지금은 `z = black_box(0)` — 공개 상수 — 만 spill 하고 `mask = z − cond` 로 만든다. 컴파일러는 `z` 의 값을
/// 모르므로 mask 의 범위를 알 수 없고 (`z − 1` 과 `z` 중 하나라는 것만 안다), stack slot 에는 항상 0 이 남는다.
/// secret 은 register (flag → `sbb` / `adc`) 로만 흐른다.
///
/// - `(−cond) ^ z` / `(−cond) & black_box(!0)` 꼴은 쓰지 말 것: `sext(cond)` 가 IR 에 그대로 남아 LLVM 이
///   `select(cond, …)` 로 접을 여지가 있다. `z − cond` 는 select 의 **canonical 형태가 아닌 쪽** 이다.
/// - 비용: x86-64 에서 `mov $0,(slot); mov (slot),r; sbb $0,r` — 이전 (`sbb; mov r,(slot); mov (slot),r`)
///   과 명령 수가 같고, load 가 secret 계산에 의존하지 않아 store-forward 지연이 critical path 에서 빠진다
///   (2026-12 실측, 중앙값: `mul_shoup` −27 %, `add` / `sub` −6–8 %, `mul` −2 %, NTT n = 4096 forward −1 % /
///   inverse −3 %).
/// - 바꾼 뒤에는 release asm (분기 · spill 대상) + `tests/ct_smoke.rs` (dudect) + `tests/stack_residue.rs` 로 확인.
#[inline(always)]
#[must_use = "the mask is the only result; a discarded mask means the conditional correction was not applied"]
pub fn ct_mask(cond: bool) -> u64 {
    // z 는 공개값 0 (stack 에 남아도 무해). 0 − 1 = all-ones, 0 − 0 = 0.
    core::hint::black_box(0u64).wrapping_sub(cond as u64)
}

/// 조건부 감산 1 회: `x ≥ bound` 이면 `x − bound`, 아니면 `x` (branchless, [`ct_mask`]).
///
/// `[0, 2·bound)` → `[0, bound)`. `bound` 는 `q` (최종 보정) 또는 `2q` (NTT lazy butterfly) —
/// crate 안의 유일한 정의다 (이전엔 `ntt.rs` 에 같은 함수가 하나 더 있었다, REF-19).
#[inline(always)]
pub(crate) fn csub(x: u64, bound: u64) -> u64 {
    x.wrapping_sub(bound & ct_mask(x >= bound))
}

/// 단일 소수 q 에 대한 modular arithmetic context. 모든 메서드는 결과 ∈ [0, q) (lazy 변종 제외).
#[derive(Clone, Copy, Debug)]
pub struct Modulus {
    /// 소수 q, `2 ≤ q < 2^62` (생성 시 검사). 읽기는 [`Self::q`].
    ///
    /// crate 밖에서는 바꿀 수 없다 (REF-11): Barrett 상수 (`mu_hi`, `mu_lo`) 가 이 값에서 계산되므로, 생성 뒤에
    /// 바꾸면 모든 곱셈이 조용히 틀린다.
    pub(crate) q: u64,
    /// Barrett 상수 `μ = ⌊(2^128 − 1)/q⌋` 의 상위 64 bit.
    mu_hi: u64,
    /// Barrett 상수의 하위 64 bit.
    mu_lo: u64,
}

impl Modulus {
    /// 허용되는 modulus 상한 (exclusive).
    pub const MAX_Q: u64 = 1 << 62;

    /// Modulus 생성. `2 ≤ q < 2^62` assert.
    pub const fn new(q: u64) -> Self {
        assert!(q >= 2, "modulus must be ≥ 2");
        assert!(q < Self::MAX_Q, "modulus must be < 2^62 (add / NTT butterfly overflow headroom)");
        let mu = u128::MAX / q as u128;
        Self { q, mu_hi: (mu >> 64) as u64, mu_lo: mu as u64 }
    }

    /// modulus `q` (`2 ≤ q < 2^62`).
    #[inline(always)]
    pub const fn q(&self) -> u64 {
        self.q
    }

    /// `x mod q` for **any** `x < 2^128` — Barrett, 나눗셈 없음.
    ///
    /// `q̂ = ⌊x·μ / 2^128⌋` 를 정확히 (256-bit 곱의 상위 절반) 계산하면
    /// `x/q − 3 < q̂ ≤ x/q` 이므로 `r = x − q̂·q ∈ [0, 3q)` → 보정 2 회.
    #[inline]
    pub fn reduce_u128(&self, x: u128) -> u64 {
        const LO: u128 = u64::MAX as u128;
        let (x1, x0) = ((x >> 64) as u64, x as u64);
        let (m1, m0) = (self.mu_hi as u128, self.mu_lo as u128);
        let x0m0_hi = (x0 as u128 * m0) >> 64;
        let x1m0 = x1 as u128 * m0;
        let x0m1 = x0 as u128 * m1;
        let mid = x0m0_hi + (x1m0 & LO) + (x0m1 & LO); // < 3·2^64
        let q_hat = x1 as u128 * m1 + (x1m0 >> 64) + (x0m1 >> 64) + (mid >> 64);
        // 진짜 나머지 < 3q < 2^64 → wrapping 연산의 하위 64 bit 가 정확한 값.
        let r = (x as u64).wrapping_sub((q_hat as u64).wrapping_mul(self.q));
        csub(csub(r, self.q), self.q)
    }

    /// `a + b mod q`. 입력은 [0, q) 범위 가정. branchless.
    #[inline]
    pub fn add(&self, a: u64, b: u64) -> u64 {
        debug_assert!(a < self.q && b < self.q, "Modulus::add input must be reduced");
        csub(a + b, self.q)
    }

    /// `a - b mod q`. 입력은 [0, q) 범위 가정. branchless.
    #[inline]
    pub fn sub(&self, a: u64, b: u64) -> u64 {
        debug_assert!(a < self.q && b < self.q, "Modulus::sub input must be reduced");
        a.wrapping_sub(b).wrapping_add(self.q & ct_mask(a < b))
    }

    /// `a * b mod q` — 임의의 u64 입력 허용 (Barrett, [`Self::reduce_u128`]).
    #[inline]
    pub fn mul(&self, a: u64, b: u64) -> u64 {
        self.reduce_u128(a as u128 * b as u128)
    }

    /// Shoup 상수 `w' = ⌊w·2^64 / q⌋` (`w < q`). [`Self::mul_shoup`] 와 짝.
    ///
    /// Panics if `w ≥ q` (the quotient would not fit 64 bits). `w` is a public precomputed constant in
    /// every use, and the check is negligible next to the 128-bit division.
    #[inline]
    pub fn shoup(&self, w: u64) -> u64 {
        assert!(w < self.q, "Shoup multiplier must be reduced: w = {w} >= q = {}", self.q);
        (((w as u128) << 64) / self.q as u128) as u64
    }

    /// `x · w mod q` 를 `[0, 2q)` 로 (lazy). `w < q`, `w_shoup = self.shoup(w)`, **x 는 임의의 u64**.
    ///
    /// `q̂ = ⌊x·w'/2^64⌋` 는 `⌊x·w/q⌋` 보다 최대 1 작다 → `x·w − q̂·q ∈ [0, 2q)` (Harvey 2014, Lemma 2).
    #[inline]
    pub fn mul_shoup_lazy(&self, x: u64, w: u64, w_shoup: u64) -> u64 {
        let q_hat = ((x as u128 * w_shoup as u128) >> 64) as u64;
        x.wrapping_mul(w).wrapping_sub(q_hat.wrapping_mul(self.q))
    }

    /// `x · w mod q` ∈ [0, q) — Shoup. 조건은 [`Self::mul_shoup_lazy`] 와 같다.
    #[inline]
    pub fn mul_shoup(&self, x: u64, w: u64, w_shoup: u64) -> u64 {
        csub(self.mul_shoup_lazy(x, w, w_shoup), self.q)
    }

    /// `base^exp mod q` (square-and-multiply, NOT constant-time in exp).
    pub fn pow(&self, base: u64, mut exp: u64) -> u64 {
        let mut result = 1u64 % self.q;
        let mut b = base % self.q;
        while exp > 0 {
            if exp & 1 == 1 {
                result = self.mul(result, b);
            }
            b = self.mul(b, b);
            exp >>= 1;
        }
        result
    }

    /// `a^{-1} mod q` — extended Euclid. `gcd(a, q) ≠ 1` 이면 panic.
    ///
    /// 이전의 Fermat (`a^(q−2)`) 은 q 가 합성수면 **조용히 틀린 값**을 냈다 (REVIEW R-02).
    /// Euclid 는 q 소수 여부와 무관하게 정확하고, 역원이 없으면 반드시 실패한다.
    pub fn inv(&self, a: u64) -> u64 {
        let a = a % self.q;
        let (mut old_r, mut r) = (a as i128, self.q as i128);
        let (mut old_s, mut s) = (1i128, 0i128);
        while r != 0 {
            let quot = old_r / r;
            (old_r, r) = (r, old_r - quot * r);
            (old_s, s) = (s, old_s - quot * s);
        }
        assert!(old_r == 1, "{a} has no inverse mod {} (gcd = {old_r})", self.q);
        old_s.rem_euclid(self.q as i128) as u64
    }

    /// `-a mod q` (a ∈ [0, q)). branchless.
    #[inline]
    pub fn neg(&self, a: u64) -> u64 {
        debug_assert!(a < self.q, "Modulus::neg input must be reduced");
        (self.q - a) & ct_mask(a != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cross_test_harness::Lcg64;

    /// `shoup(w)` needs `w < q`: for `w ≥ q` the quotient does not fit 64 bits and the truncated
    /// constant is silently wrong (`shoup(5q)` = 0). Checked in every build profile.
    #[test]
    fn shoup_rejects_an_unreduced_multiplier() {
        let m = Modulus::new(12289);
        for w in [12289u64, 5 * 12289, u64::MAX] {
            let r = std::panic::catch_unwind(|| m.shoup(w));
            let msg = *r.expect_err("w >= q must panic").downcast::<String>().expect("message");
            assert!(msg.contains("Shoup multiplier must be reduced"), "w = {w}: {msg}");
        }
        assert_eq!(m.shoup(12288), ((12288u128 << 64) / 12289) as u64);
    }

    /// `add` / `sub` / `neg` assume inputs in `[0, q)` and return out-of-range values otherwise
    /// (`add(q, q) = q`, `neg(q + 1)` wraps). Debug builds check the precondition.
    #[cfg(debug_assertions)]
    #[test]
    fn add_sub_neg_check_their_input_range_in_debug_builds() {
        let m = Modulus::new(12289);
        let q = m.q();
        type Op = fn(&Modulus, u64) -> u64;
        let calls: [(&str, Op); 5] = [
            ("add", |m, x| m.add(x, 1)),
            ("add", |m, x| m.add(1, x)),
            ("sub", |m, x| m.sub(x, 1)),
            ("sub", |m, x| m.sub(1, x)),
            ("neg", |m, x| m.neg(x)),
        ];
        for (name, f) in calls {
            assert!(f(&m, q - 1) < q);
            for x in [q, q + 1, u64::MAX] {
                let r = std::panic::catch_unwind(|| f(&m, x));
                let msg = *r.expect_err("unreduced input must panic in debug").downcast::<&str>().expect("message");
                assert!(msg.contains("input must be reduced"), "{name}({x}): {msg}");
            }
        }
    }

    const Q_SMALL: u64 = 7681; // n=4 NTT 친화 prime
    // 50-bit prime ≡ 1 (mod 2^14). ⚠️ 이전 값 0x3FFFFFFFFA001 은 합성수였음 (REVIEW R-03).
    const Q_LARGE: u64 = 0x3FFFFFFFFC001;

    #[test]
    fn ct_mask_is_all_ones_or_zero() {
        assert_eq!(ct_mask(true), u64::MAX);
        assert_eq!(ct_mask(false), 0);
        // 호출부에서 조건이 runtime 값일 때도 (상수 folding 이 아닌 경로).
        for x in 0..8u64 {
            let c = core::hint::black_box(x) & 1 == 1;
            assert_eq!(ct_mask(c), if c { u64::MAX } else { 0 });
            assert_eq!(csub(core::hint::black_box(x), 4), x % 4);
        }
    }

    #[test]
    #[should_panic(expected = "modulus must be < 2^62")]
    fn rejects_modulus_at_or_above_2_62() {
        // 2^64 − 59 (최대 64-bit prime): 이전엔 add(q−1, q−1) 이 release 에서 조용히 wrap.
        let _ = Modulus::new(0xFFFF_FFFF_FFFF_FFC5);
    }

    #[test]
    fn accepts_largest_allowed_modulus_and_add_is_exact() {
        let q = Modulus::MAX_Q - 57; // 2^62 − 57 (prime)
        let m = Modulus::new(q);
        assert_eq!(m.q(), q);
        assert_eq!(m.add(q - 1, q - 1), q - 2);
        assert_eq!(m.sub(0, q - 1), 1);
    }

    #[test]
    fn add_no_overflow() {
        let m = Modulus::new(Q_SMALL);
        assert_eq!(m.add(7000, 700), 19); // 7700 - 7681
        assert_eq!(m.add(0, 0), 0);
        assert_eq!(m.add(Q_SMALL - 1, 1), 0);
    }

    #[test]
    fn sub_underflow_handled() {
        let m = Modulus::new(Q_SMALL);
        assert_eq!(m.sub(3, 5), Q_SMALL - 2);
        assert_eq!(m.sub(0, 0), 0);
        assert_eq!(m.sub(5, 3), 2);
    }

    #[test]
    fn mul_small_prime() {
        let m = Modulus::new(Q_SMALL);
        assert_eq!(m.mul(1925, 1925), 3383); // ψ² = ω for n=4
        assert_eq!(m.mul(3383, 3383), Q_SMALL - 1); // ω² = ψ^4 = -1
        assert_eq!(m.mul(0, 12345), 0);
        assert_eq!(m.mul(1, 12345 % Q_SMALL), 12345 % Q_SMALL);
    }

    #[test]
    fn mul_large_prime() {
        let m = Modulus::new(Q_LARGE);
        // (q-1)² ≡ 1 은 모든 q 에서 참이라 소수성을 검증하지 못함 → 역원 round-trip 을 함께 확인.
        assert_eq!(m.mul(Q_LARGE - 1, Q_LARGE - 1), 1);
        for a in [2u64, 3, 12345, Q_LARGE - 2] {
            assert_eq!(m.mul(a, m.inv(a)), 1, "inv({a}) mod Q_LARGE");
        }
    }

    #[test]
    fn pow_basics() {
        let m = Modulus::new(Q_SMALL);
        assert_eq!(m.pow(2, 0), 1);
        assert_eq!(m.pow(2, 1), 2);
        assert_eq!(m.pow(2, 12), 4096);
        // ψ^(2n) ≡ 1 for n=4, ψ=1925
        assert_eq!(m.pow(1925, 8), 1);
        assert_eq!(m.pow(1925, 4), Q_SMALL - 1); // ψ^n = -1
    }

    #[test]
    fn fermat_inverse() {
        let m = Modulus::new(Q_SMALL);
        for a in [1u64, 2, 7, 100, 1925, 3383, Q_SMALL - 1] {
            let a_inv = m.inv(a);
            assert_eq!(m.mul(a, a_inv), 1, "inv({}) failed", a);
        }
    }

    #[test]
    fn inverse_on_composite_modulus_is_exact_or_panics() {
        // 697 = 17·41. Fermat 은 여기서 틀린 값을 냈다; Euclid 는 정확.
        let m = Modulus::new(697);
        for a in [2u64, 3, 100, 696] {
            assert_eq!(m.mul(a, m.inv(a)), 1, "inv({a}) mod 697");
        }
    }

    #[test]
    #[should_panic(expected = "has no inverse")]
    fn inverse_of_non_unit_panics() {
        let _ = Modulus::new(697).inv(17);
    }

    #[test]
    #[should_panic(expected = "has no inverse")]
    fn inverse_of_zero_panics() {
        let _ = Modulus::new(7681).inv(0);
    }

    #[test]
    fn neg_correct() {
        let m = Modulus::new(Q_SMALL);
        assert_eq!(m.neg(0), 0);
        assert_eq!(m.neg(1), Q_SMALL - 1);
        assert_eq!(m.add(123, m.neg(123)), 0);
    }

    #[test]
    fn random_mul_consistency_small() {
        let m = Modulus::new(Q_SMALL);
        let mut lcg = Lcg64::new(0xDEADBEEF);
        for _ in 0..10_000 {
            let a = (lcg.next_u64() >> 17) % Q_SMALL;
            let b = (lcg.next_u64() >> 17) % Q_SMALL;
            let expected = ((a as u128 * b as u128) % Q_SMALL as u128) as u64;
            assert_eq!(m.mul(a, b), expected);
        }
    }

    /// Barrett: 경계값 + 임의 u128 (q 작은 것 / 2^62 근처 / 2) — 이전 `%` 와 bit-exact.
    #[test]
    fn barrett_reduce_matches_rem_for_all_u128() {
        let mut lcg = Lcg64::new(0x0123_4567_89AB_CDEF);
        let mut next = || lcg.next_u64();
        for &q in &[2u64, 3, Q_SMALL, Q_LARGE, 0xFFFFEE001, Modulus::MAX_Q - 57] {
            let m = Modulus::new(q);
            let edges = [0u128, 1, q as u128 - 1, q as u128, (q as u128) * (q as u128) - 1, u128::MAX, u128::MAX - 1, 1u128 << 127];
            for &x in &edges {
                assert_eq!(m.reduce_u128(x) as u128, x % q as u128, "q={q} x={x}");
            }
            for _ in 0..20_000 {
                let x = ((next() as u128) << 64) | next() as u128;
                assert_eq!(m.reduce_u128(x) as u128, x % q as u128, "q={q} x={x}");
                let (a, b) = (next(), next()); // 미정규화 u64 입력도 허용 (이전 계약 유지)
                assert_eq!(m.mul(a, b) as u128, (a as u128 * b as u128) % q as u128);
            }
        }
    }

    #[test]
    fn shoup_matches_mul_for_any_u64_x() {
        let mut lcg = Lcg64::new(0xFEED_FACE);
        for &q in &[3u64, Q_SMALL, Q_LARGE, Modulus::MAX_Q - 57] {
            let m = Modulus::new(q);
            for _ in 0..2_000 {
                let r = lcg.next_u64();
                let w = r % q;
                let ws = m.shoup(w);
                for x in [0u64, 1, q - 1, 4 * q - 1, u64::MAX, r.rotate_left(17)] {
                    let lazy = m.mul_shoup_lazy(x, w, ws);
                    assert!(lazy < 2 * q, "lazy range q={q} x={x} w={w}");
                    assert_eq!(m.mul_shoup(x, w, ws), m.mul(x, w), "q={q} x={x} w={w}");
                }
            }
        }
    }

    #[test]
    fn branchless_add_sub_neg_exhaustive_small_q() {
        for q in [2u64, 3, 17] {
            let m = Modulus::new(q);
            for a in 0..q {
                assert_eq!(m.neg(a), (q - a) % q);
                for b in 0..q {
                    assert_eq!(m.add(a, b), (a + b) % q);
                    assert_eq!(m.sub(a, b), (a + q - b) % q);
                }
            }
        }
    }

    #[test]
    fn random_mul_consistency_large() {
        let m = Modulus::new(Q_LARGE);
        let mut lcg = Lcg64::new(0xCAFE_BABE_DEAD_BEEF);
        for _ in 0..10_000 {
            let a = lcg.next_u64() % Q_LARGE;
            let b = lcg.next_u64() % Q_LARGE;
            let expected = ((a as u128 * b as u128) % Q_LARGE as u128) as u64;
            assert_eq!(m.mul(a, b), expected);
        }
    }
}
