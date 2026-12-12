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

/// SEAL `CoeffModulus::BFVDefault(8192)` (43+43+44+44+44 = 218 bits, HE Standard 128-bit 상한).
/// 각 prime ≡ 1 mod 2n = 16384. 마지막 prime 은 SEAL 에서 key-switching 용 special prime —
/// 암호화는 처음 4 개 (≈ 174 bit) 위. SEAL 4.3.2 에서 직접 출력해 확인 (2026-11-10).
pub const SEAL_N8192_Q_PRIMES: [u64; 5] = [
    0x7FFFFFD8001, // 43-bit
    0x7FFFFFC8001, // 43-bit
    0xFFFFFFFC001, // 44-bit
    0xFFFFFF6C001, // 44-bit
    0xFFFFFEBC001, // 44-bit
];

/// 50-bit NTT prime for n ≤ 8192 (`q ≡ 1 mod 2^14`) — 2^50 미만 최대. `bfv::BfvParams::toy_n1024_q50` 용.
pub const N1024_Q50: u64 = 0x3FFFFFFFFC001;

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
#[must_use = "a discarded primality check means the modulus was never validated"]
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

/// `2^bits` 미만의 NTT 소수 (`≡ 1 mod 2N`) 를 **큰 것부터** 차례로 내는 iterator (끝나면 `None`).
///
/// BFV 의 special prime · HPS 보조 basis · 테스트가 각자 같은 내림차순 탐색 loop 를 갖고 있었다 (REF-15).
/// `n` 은 2 의 거듭제곱, `1 ≤ bits ≤ 62` (every yielded prime fits [`crate::mod_arith::Modulus`], `q < 2^62`).
/// 공개값 전용 (variable-time).
pub fn ntt_primes_below(bits: u32, n: usize) -> impl Iterator<Item = u64> {
    assert!(n.is_power_of_two(), "N = {n} must be a power of 2");
    assert!((1..=62).contains(&bits), "bits = {bits} must be in 1..=62");
    let two_n = 2 * n as u64;
    // 2^bits 미만에서 가장 큰 `k·2N + 1`.
    let first = ((1u64 << bits) - 1).checked_sub(1).map(|x| x / two_n * two_n + 1);
    core::iter::successors(first, move |&c| c.checked_sub(two_n)).filter(|&c| is_prime_u64(c))
}

// ===========================================================================
// Primitive 2N-th root of unity — cofactor 방법 (REVIEW R-17)
// ===========================================================================

/// `q` 소수, `2N | q − 1` 일 때 **최소** primitive 2N-th root ψ (`ψ^N ≡ −1`) 를 반환.
///
/// 방법: 임의 g 에 대해 `x = g^((q−1)/2N)` 의 order 는 2N 의 약수. N 이 2 의 거듭제곱이므로
/// `x^N ≡ −1` ⇔ order 가 정확히 2N. 한 g 당 성공 확률 1/2 → 기대 2 회. 그 다음
/// primitive 2N-th root 전체 = `{ψ^k : k 홀수, 1 ≤ k < 2N}` (N 개) 중 최솟값을 고른다 (O(N)).
///
/// - 최솟값 선택 → 결과가 결정적이고 SEAL 의 `try_minimal_primitive_root` 와 같은 ψ.
///   또한 이전 brute-force 탐색 ("ψ^N ≡ −1 인 가장 작은 c") 과 **같은 값**이라 기존 동작 불변.
/// - 이전 brute force 는 기대 ~q/2N 후보 (36-bit SEAL prime 에서 ~2^23, 60-bit 에선 불가능);
///   이 함수는 µs 단위 + O(N) 곱셈.
pub fn find_primitive_2n_root(n: usize, q: u64) -> u64 {
    use crate::mod_arith::Modulus;
    assert!(n.is_power_of_two(), "N = {n} must be a power of 2");
    assert!(is_prime_u64(q), "q = {q} is not prime");
    let two_n = 2 * n as u64;
    assert_eq!((q - 1) % two_n, 0, "q = {q}: 2N = {two_n} must divide q − 1");
    let m = Modulus::new(q);
    let cofactor = (q - 1) / two_n;
    let psi = (2u64..)
        .map(|g| m.pow(g, cofactor))
        .find(|&x| m.pow(x, n as u64) == q - 1)
        .expect("a primitive 2N-th root exists when 2N | q − 1");
    let psi_sq = m.mul(psi, psi);
    let (mut cur, mut best) = (psi, psi);
    for _ in 1..n {
        cur = m.mul(cur, psi_sq); // ψ^(2j+1)
        best = best.min(cur);
    }
    best
}

// 상수 자체를 컴파일 타임에 검증 — 합성수 상수가 다시 들어오면 빌드 실패.
const _: () = {
    assert!(is_prime_u64(TOY_N4_Q));
    assert!(is_prime_u64(SEAL_N4096_Q_PRIMES[0]));
    assert!(is_prime_u64(SEAL_N4096_Q_PRIMES[1]));
    assert!(is_prime_u64(SEAL_N4096_Q_PRIMES[2]));
    assert!(is_prime_u64(N1024_Q50));
    let mut i = 0;
    while i < SEAL_N8192_Q_PRIMES.len() {
        assert!(is_prime_u64(SEAL_N8192_Q_PRIMES[i]));
        assert!((SEAL_N8192_Q_PRIMES[i] - 1) % 16384 == 0);
        i += 1;
    }
};

#[cfg(test)]
mod tests {
    use super::*;

    /// Every yielded prime must be usable as a `Modulus` (`< 2^62`). `bits = 63` used to be accepted
    /// and yielded primes that every consumer rejects with a panic.
    #[test]
    #[should_panic(expected = "bits = 63 must be in 1..=62")]
    fn ntt_primes_below_rejects_bits_above_the_modulus_limit() {
        let _ = ntt_primes_below(63, 2).next();
    }

    #[test]
    fn ntt_primes_below_62_fits_modulus() {
        let p = ntt_primes_below(62, 2).next().unwrap();
        assert!(p < crate::mod_arith::Modulus::MAX_Q);
        let _ = crate::mod_arith::Modulus::new(p);
    }

    #[test]
    fn ntt_primes_below_is_descending_and_complete() {
        // 작은 범위는 전수 대조.
        for (bits, n) in [(8u32, 4usize), (13, 4), (14, 1024), (17, 16), (1, 2), (3, 2)] {
            let two_n = 2 * n as u64;
            let want: Vec<u64> =
                (2..1u64 << bits).rev().filter(|&c| c % two_n == 1 && is_prime_u64(c)).collect();
            assert_eq!(ntt_primes_below(bits, n).collect::<Vec<_>>(), want, "bits={bits} n={n}");
        }
        // 큰 범위: 내림차순, 조건 만족, 그리고 손으로 쓴 탐색 loop 와 같은 첫 원소들.
        let got: Vec<u64> = ntt_primes_below(61, 4096).take(5).collect();
        assert!(got.windows(2).all(|w| w[0] > w[1]));
        assert!(got.iter().all(|&p| p < 1 << 61 && p % 8192 == 1 && is_prime_u64(p)));
        let mut cand = ((1u64 << 61) - 1) / 8192 * 8192 + 1;
        let mut manual = Vec::new();
        while manual.len() < 5 {
            if is_prime_u64(cand) {
                manual.push(cand);
            }
            cand -= 8192;
        }
        assert_eq!(got, manual);
    }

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

    fn brute_force_minimal_root(n: usize, q: u64) -> u64 {
        let m = crate::mod_arith::Modulus::new(q);
        (2..q).find(|&c| m.pow(c, n as u64) == q - 1).unwrap()
    }

    #[test]
    fn root_matches_brute_force_minimum_on_small_primes() {
        for &(n, q) in &[(4usize, 7681u64), (4, 17), (8, 17), (4, 65537), (1024, 12289), (2, 13)] {
            assert_eq!(find_primitive_2n_root(n, q), brute_force_minimal_root(n, q), "n={n} q={q}");
        }
        // TOY_N4_PSI = 1925 (eprint 예제) 는 primitive root 이지만 최솟값은 아님 (최소 = 1213).
        // 같은 root 집합 {ψ^k : k 홀수} 에 속하는지만 확인.
        let m = crate::mod_arith::Modulus::new(TOY_N4_Q);
        let psi = find_primitive_2n_root(4, TOY_N4_Q);
        assert_eq!(psi, 1213);
        assert!([1u64, 3, 5, 7].iter().any(|&k| m.pow(psi, k) == TOY_N4_PSI));
    }

    #[test]
    fn root_on_seal_primes_is_primitive() {
        let n = 4096usize;
        for &q in SEAL_N4096_Q_PRIMES.iter() {
            let m = crate::mod_arith::Modulus::new(q);
            let psi = find_primitive_2n_root(n, q);
            assert_eq!(m.pow(psi, n as u64), q - 1);
            assert_eq!(m.pow(psi, 2 * n as u64), 1);
        }
    }

    #[test]
    #[should_panic(expected = "must divide q − 1")]
    fn root_requires_2n_dividing_q_minus_1() {
        let _ = find_primitive_2n_root(4, 13); // 2N = 8 ∤ 12
    }
}
