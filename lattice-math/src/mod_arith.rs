//! Modular arithmetic over a 64-bit prime `q`.
//!
//! 본 단계 — `u128` 기반 보수적 구현. **q < 2^62 를 `Modulus::new` 가 강제**:
//! - `add` 의 `a + b` 와 NTT butterfly 의 `u + q − v` 는 `< 2q` → q ≥ 2^63 이면 u64 overflow
//!   (release 에서는 조용히 wrap — REVIEW R-01 에서 실측).
//! - 2^62 로 잡아 향후 Harvey lazy butterfly 의 `[0, 4q)` 범위까지 여유 확보 (SEAL 도 60-bit 상한).
//!
//! NTT butterfly hot path 의 perf 최적화 (Barrett / Montgomery / lazy) 는 Phase 11 후속.

/// 단일 소수 q 에 대한 modular arithmetic context. 모든 메서드는 결과 ∈ [0, q).
#[derive(Clone, Copy, Debug)]
pub struct Modulus {
    /// 소수 q, `2 ≤ q < 2^62` (생성 시 검사).
    pub q: u64,
}

impl Modulus {
    /// 허용되는 modulus 상한 (exclusive).
    pub const MAX_Q: u64 = 1 << 62;

    /// Modulus 생성. `2 ≤ q < 2^62` assert.
    pub const fn new(q: u64) -> Self {
        assert!(q >= 2, "modulus must be ≥ 2");
        assert!(q < Self::MAX_Q, "modulus must be < 2^62 (add / NTT butterfly overflow headroom)");
        Self { q }
    }

    /// `a + b mod q`. 입력은 [0, q) 범위 가정.
    #[inline]
    pub fn add(&self, a: u64, b: u64) -> u64 {
        let s = a + b;
        if s >= self.q { s - self.q } else { s }
    }

    /// `a - b mod q`.
    #[inline]
    pub fn sub(&self, a: u64, b: u64) -> u64 {
        if a >= b { a - b } else { self.q - b + a }
    }

    /// `a * b mod q`. u128 중간값.
    #[inline]
    pub fn mul(&self, a: u64, b: u64) -> u64 {
        ((a as u128).wrapping_mul(b as u128) % self.q as u128) as u64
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

    /// `-a mod q`.
    #[inline]
    pub fn neg(&self, a: u64) -> u64 {
        if a == 0 { 0 } else { self.q - a }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const Q_SMALL: u64 = 7681; // n=4 NTT 친화 prime
    // 50-bit prime ≡ 1 (mod 2^14). ⚠️ 이전 값 0x3FFFFFFFFA001 은 합성수였음 (REVIEW R-03).
    const Q_LARGE: u64 = 0x3FFFFFFFFC001;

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
        let mut seed = 0xDEADBEEFu64;
        for _ in 0..10_000 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let a = (seed >> 17) % Q_SMALL;
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let b = (seed >> 17) % Q_SMALL;
            let expected = ((a as u128 * b as u128) % Q_SMALL as u128) as u64;
            assert_eq!(m.mul(a, b), expected);
        }
    }

    #[test]
    fn random_mul_consistency_large() {
        let m = Modulus::new(Q_LARGE);
        let mut seed = 0xCAFE_BABE_DEAD_BEEFu64;
        for _ in 0..10_000 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let a = seed % Q_LARGE;
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let b = seed % Q_LARGE;
            let expected = ((a as u128 * b as u128) % Q_LARGE as u128) as u64;
            assert_eq!(m.mul(a, b), expected);
        }
    }
}
