//! Phase 3 — NTT-friendly prime constants + 소수 판정.
//!
//! ⚠️ 이 crate 의 모든 modulus 는 **소수여야** 한다: `Modulus::inv` 역원, NTT 의 ψ 검증
//! (`ψ^N ≡ −1` 이 primitive 2N-th root 를 함의하는 것은 q 소수일 때뿐), CRT 재구성 모두 그 전제.
//! 합성수가 조용히 통과하면 결과가 틀린다 (REVIEW R-02 — q = 697 에서 NTT round-trip 오답 실측).

/// Toy prime — n=4 NTT KAT (eprint 2024/585 "Complete Beginner Guide to the NTT" 의 예제).
pub const TOY_N4_Q: u64 = 7681;
/// Primitive 2n-th root of unity mod TOY_N4_Q, for n=4 (so 8-th root).
pub const TOY_N4_PSI: u64 = 1925;

/// SEAL BFV n=4096 default coefficient modulus primes (36+36+37 bits ≈ 109 bits total).
/// 각 prime ≡ 1 mod 2n=8192.
pub const SEAL_N4096_Q_PRIMES: [u64; 3] = [
    0xFFFFEE001,  // 36-bit (68_719_403_009)
    0xFFFFC4001,  // 36-bit (68_719_230_977)
    0x1FFFFE0001, // 37-bit (137_438_822_401)
];

// ===========================================================================
// 소수 판정 — deterministic Miller-Rabin (u64 전 범위)
// ===========================================================================

const MR_BASES: [u64; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];

const fn mulmod(a: u64, b: u64, m: u64) -> u64 {
    ((a as u128 * b as u128) % m as u128) as u64
}

const fn powmod(mut b: u64, mut e: u64, m: u64) -> u64 {
    let mut r = 1 % m;
    b %= m;
    while e > 0 {
        if e & 1 == 1 {
            r = mulmod(r, b, m);
        }
        b = mulmod(b, b, m);
        e >>= 1;
    }
    r
}

/// `n` 이 소수인지 판정. **결정적** — 첫 12 개 소수를 witness 로 쓰는 Miller-Rabin 은
/// n < 3.3·10^24 에서 정확하므로 u64 전 범위에서 오판 없음. `const fn` 이라 상수 검증에도 사용 가능.
pub const fn is_prime_u64(n: u64) -> bool {
    if n < 2 {
        return false;
    }
    let mut i = 0;
    while i < MR_BASES.len() {
        if n % MR_BASES[i] == 0 {
            return n == MR_BASES[i];
        }
        i += 1;
    }
    let mut d = n - 1;
    let mut s = 0;
    while d % 2 == 0 {
        d /= 2;
        s += 1;
    }
    let mut i = 0;
    while i < MR_BASES.len() {
        let mut x = powmod(MR_BASES[i], d, n);
        if x != 1 && x != n - 1 {
            let mut r = 1;
            let mut witness = true;
            while r < s {
                x = mulmod(x, x, n);
                if x == n - 1 {
                    witness = false;
                    break;
                }
                r += 1;
            }
            if witness {
                return false;
            }
        }
        i += 1;
    }
    true
}

// 상수 자체를 컴파일 타임에 검증 — 합성수 상수가 다시 들어오면 빌드 실패.
const _: () = {
    assert!(is_prime_u64(TOY_N4_Q));
    assert!(is_prime_u64(SEAL_N4096_Q_PRIMES[0]));
    assert!(is_prime_u64(SEAL_N4096_Q_PRIMES[1]));
    assert!(is_prime_u64(SEAL_N4096_Q_PRIMES[2]));
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_numbers() {
        let primes: [u64; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
        for n in 0u64..1000 {
            let naive = n >= 2 && (2..n).take_while(|d| d * d <= n).all(|d| n % d != 0);
            assert_eq!(is_prime_u64(n), naive, "n = {n}");
        }
        for p in primes {
            assert!(is_prime_u64(p));
        }
    }

    #[test]
    fn known_large_values() {
        // REVIEW R-03 에서 발견된 합성수 — 다시는 "prime" 으로 쓰이지 않도록.
        assert!(!is_prime_u64(0x3FFFFFFFFA001));
        assert!(!is_prime_u64(0x7FFFFFFFFE001));
        assert!(is_prime_u64(0x3FFFFFFFFC001));
        // u64 끝 근처, strong pseudoprime 계열.
        assert!(is_prime_u64(0xFFFF_FFFF_FFFF_FFC5)); // 2^64 − 59
        assert!(!is_prime_u64(3_215_031_751)); // base 2,3,5,7 에 대한 strong pseudoprime
        assert!(!is_prime_u64(3_825_123_056_546_413_051)); // base 2..23 에 대한 strong pseudoprime
        assert!(!is_prime_u64(17 * 41));
    }
}
