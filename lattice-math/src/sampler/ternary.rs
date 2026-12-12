//! Ternary `{-1, 0, 1}` sampling.
//!
//! - [`sample_ternary_uniform_signed`]: 각 계수 독립 균등 {−1, 0, 1} (mod-q 표현은
//!   [`crate::sampler::signed_to_mod`] 로 — RNS 에서는 같은 signed 벡터를 prime 마다 옮긴다).
//!   HE Standard 보안 표와 SEAL 이 전제하는 분포 (결정 B11 기본값). **constant-time** —
//!   byte 를 뽑아 255 를 버리고 (확률 1/256, 출력과 독립) `mod 3` 후 branchless 매핑.
//! - [`sample_ternary_hw`]: 정확히 h 개만 ±1 인 sparse 벡터 (Fisher-Yates, index 는 rejection sampling —
//!   bias 없음). ⚠️ 위치가 secret 의존 메모리 접근 → variable-time. HE Standard 표가 적용되지 않음. opt-in 전용.

use rand_core::{CryptoRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

/// 균등 ternary `s ∈ {−1, 0, +1}^n`, signed. Constant-time (값 의존 분기·인덱스 없음).
#[must_use = "the returned samples are secret key / error material: use them, then zeroize"]
pub fn sample_ternary_uniform_signed<R: RngCore + CryptoRng>(rng: &mut R, n: usize) -> Vec<i64> {
    let mut out = vec![0i64; n];
    let mut buf = [0u8; 64];
    let mut pos = buf.len();
    for c in out.iter_mut() {
        // 255 거부 → 0..=254 는 3 의 배수 (255 개) → mod 3 이 정확히 균등.
        let mut rejected = 0u32;
        let byte = loop {
            if pos == buf.len() {
                rng.fill_bytes(&mut buf);
                pos = 0;
            }
            let b = buf[pos];
            pos += 1;
            if b != 255 {
                break b;
            }
            // 정상 RNG 에서 0xFF 가 32 번 연속일 확률은 2^-256 — 고장난 (stuck-at-1) RNG 에서 영원히 도는 대신 panic.
            rejected += 1;
            assert!(rejected < super::MAX_BYTE_REJECTIONS, "{}", super::STUCK_RNG);
        };
        // r ∈ {0,1,2} → {0, 1, −1}: r − 3·(r == 2), branchless.
        let r = (byte % 3) as i64;
        let is_two = ((r ^ 2) - 1) >> 63 & 1; // r == 2 → 1, else 0
        *c = r - 3 * is_two;
    }
    // 난수 byte = 계수를 그대로 결정하는 secret. `buf.fill(0)` 은 직후 반환되는 지역 변수에 대한 dead store 라
    // release 에서 제거되었다 (tests/stack_residue.rs 로 실측) → volatile write.
    buf.zeroize();
    out
}

/// `[0, bound)` 균등 index — **rejection sampling** (modulo bias 없음). `bound ≥ 1`.
///
/// `bound` 이상을 덮는 최소 2^b − 1 mask 로 자른 뒤 범위 밖이면 다시 뽑는다 (기대 시도 < 2 회).
/// 거부된 값은 버려지고 채택된 값과 독립이라, 시도 횟수는 결과를 누출하지 않는다.
fn uniform_index<R: RngCore>(rng: &mut R, bound: usize) -> usize {
    debug_assert!(bound >= 1);
    // bound − 1 의 최상위 bit 까지 덮는 mask (bound = 1 → 0).
    let mask = u64::MAX.checked_shr((bound as u64 - 1).leading_zeros()).unwrap_or(0);
    for _ in 0..super::MAX_HALF_REJECTIONS {
        let r = rng.next_u64() & mask;
        if r < bound as u64 {
            return r as usize;
        }
    }
    // 시도당 거부 확률 < 1/2 → 128 번 연속 거부는 2^-128 미만. 고장난 RNG 로 판단.
    panic!("{}", super::STUCK_RNG);
}

/// Ternary `s ∈ {-1, 0, +1}^N` with exactly `h` non-zero positions. Returned in mod-q form.
///
/// ⚠️ variable-time (secret 위치 의존 메모리 접근) — opt-in sparse secret 전용.
///
/// - 위치 선택은 Fisher-Yates + rejection sampling index (이전 `next_u32() % (n − i)` 는 modulo bias —
///   REVIEW BFV-6).
/// - 위치 목록 (secret 의 support) 은 반환 전에 zeroize. **반환 벡터는 secret — 호출자가 zeroize** 해야 한다.
#[must_use = "the returned samples are secret key / error material: use them, then zeroize"]
pub fn sample_ternary_hw<R: RngCore + CryptoRng>(rng: &mut R, n: usize, h: usize, q: u64) -> Vec<u64> {
    assert!(h <= n, "hamming weight {} exceeds polynomial degree {}", h, n);
    assert!(q >= 3, "q must be at least 3 to represent -1 as q - 1 (got {q})");
    let mut s = vec![0u64; n];

    // Fisher-Yates shuffle 으로 h 개 위치 선택.
    let mut positions: Zeroizing<Vec<usize>> = Zeroizing::new((0..n).collect());
    for i in 0..h {
        let pick = i + uniform_index(rng, n - i);
        positions.swap(i, pick);
    }

    // 첫 h positions 에 ±1 할당 (random sign) — 부호는 branchless 선택 (1 또는 q − 1).
    for &pos in &positions[..h] {
        let neg = crate::mod_arith::ct_mask(rng.next_u32() & 1 == 0);
        s[pos] = 1 ^ ((1 ^ (q - 1)) & neg);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn uniform_ternary_values_and_balance() {
        let mut rng = ChaCha20Rng::from_seed([9u8; 32]);
        let s = sample_ternary_uniform_signed(&mut rng, 30_000);
        let count = |v: i64| s.iter().filter(|&&x| x == v).count() as f64;
        assert_eq!(count(-1) + count(0) + count(1), 30_000.0, "only {{-1,0,1}}");
        for v in [-1, 0, 1] {
            // 기대 10_000, σ ≈ 82 → ±5σ.
            assert!((count(v) - 10_000.0).abs() < 410.0, "value {v}: {}", count(v));
        }
    }

    /// 모든 bit 가 1 인 출력만 내는 고장난 RNG (stuck-at-1).
    struct StuckRng;
    impl RngCore for StuckRng {
        fn next_u32(&mut self) -> u32 {
            u32::MAX
        }
        fn next_u64(&mut self) -> u64 {
            u64::MAX
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            dest.fill(0xFF);
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    // Test double: the samplers require `CryptoRng`.
    impl CryptoRng for StuckRng {}

    /// 이전엔 0xFF 만 내는 RNG 에서 rejection loop 가 끝나지 않았다 (hang). 이제 panic.
    #[test]
    #[should_panic(expected = "RNG appears to be stuck")]
    fn uniform_ternary_panics_instead_of_hanging_on_stuck_rng() {
        let _ = sample_ternary_uniform_signed(&mut StuckRng, 8);
    }

    /// bound 가 2 의 거듭제곱이 아니면 all-ones 는 항상 거부된다 — hang 대신 panic.
    #[test]
    #[should_panic(expected = "RNG appears to be stuck")]
    fn fixed_weight_ternary_panics_instead_of_hanging_on_stuck_rng() {
        let _ = sample_ternary_hw(&mut StuckRng, 5, 2, 7681);
    }

    /// 대본대로 값을 내는 RNG — index 추출 방식을 결정적으로 구분하기 위한 것.
    struct ScriptRng(std::collections::VecDeque<u64>);
    impl RngCore for ScriptRng {
        fn next_u32(&mut self) -> u32 {
            self.next_u64() as u32
        }
        fn next_u64(&mut self) -> u64 {
            self.0.pop_front().expect("script exhausted")
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for chunk in dest.chunks_mut(8) {
                let v = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&v[..chunk.len()]);
            }
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl CryptoRng for ScriptRng {}

    /// `q − 1` represents −1: `q = 0` wrapped to `u64::MAX` coefficients in release (overflow panic in
    /// debug) and `q = 1` produced the coefficient 1 ∉ [0, 1). Both are rejected up front.
    #[test]
    fn fixed_weight_ternary_rejects_a_modulus_that_cannot_hold_minus_one() {
        for q in [0u64, 1, 2] {
            let r = std::panic::catch_unwind(|| {
                let mut rng = ScriptRng([0u64; 8].into_iter().collect());
                sample_ternary_hw(&mut rng, 4, 2, q)
            });
            let m = *r.expect_err("q < 3 must panic").downcast::<String>().expect("message");
            assert!(m.contains("q must be at least 3"), "q = {q}: {m}");
        }
    }

    /// 회귀 (BFV-6): 범위 밖 난수는 **버려야** 한다. n = 3, h = 1 → bound 3, mask 3.
    /// 대본 [3, 1, sign]: rejection 은 3 을 버리고 1 을 골라 위치 1; 이전 `% 3` 은 3 → 0 (위치 0, bias 의 원인).
    #[test]
    fn hw_index_rejects_out_of_range_draws_instead_of_reducing() {
        let q = 7681u64;
        let mut rng = ScriptRng([3u64, 1, 1].into_iter().collect());
        let s = sample_ternary_hw(&mut rng, 3, 1, q);
        assert_eq!(s, vec![0, 1, 0], "out-of-range draw must be rejected, not reduced mod bound");
        assert!(rng.0.is_empty(), "exactly: rejected draw, accepted draw, sign");
        // 부호 bit 0 → −1 (q − 1).
        let mut rng = ScriptRng([2u64, 0].into_iter().collect());
        assert_eq!(sample_ternary_hw(&mut rng, 3, 1, q), vec![0, 0, q - 1]);
    }

    /// `uniform_index` 의 범위 + 균등성 (χ², 2 의 거듭제곱이 아닌 bound 포함).
    #[test]
    fn uniform_index_is_in_range_and_uniform() {
        let mut rng = ChaCha20Rng::from_seed([0x31; 32]);
        for bound in [1usize, 2, 3, 5, 7, 12, 100, 257] {
            let draws = 2000 * bound;
            let mut counts = vec![0u32; bound];
            for _ in 0..draws {
                counts[uniform_index(&mut rng, bound)] += 1; // 범위 밖이면 여기서 panic
            }
            let e = 2000f64;
            let chi2: f64 = counts.iter().map(|&c| (c as f64 - e) * (c as f64 - e) / e).sum();
            // 자유도 bound − 1; 평균 df, 표준편차 √(2df) → df + 5·√(2df) + 5 는 넉넉한 상한.
            let df = (bound - 1) as f64;
            assert!(chi2 <= df + 5.0 * (2.0 * df).sqrt() + 5.0, "bound={bound}: χ² = {chi2:.1}");
        }
        // 큰 bound (mask 가 u64 전체) 도 범위 안.
        assert!(uniform_index(&mut rng, usize::MAX) < usize::MAX);
    }

    /// 모든 위치가 같은 확률로 support 에 들어가는지 (n = 6, h = 2 → 각 위치 1/3).
    #[test]
    fn hw_support_positions_are_uniform() {
        let mut rng = ChaCha20Rng::from_seed([0x32; 32]);
        let (n, h, trials) = (6usize, 2usize, 30_000usize);
        let mut hits = vec![0u32; n];
        for _ in 0..trials {
            for (c, &v) in hits.iter_mut().zip(&sample_ternary_hw(&mut rng, n, h, 3)) {
                *c += (v != 0) as u32;
            }
        }
        // 기대 10_000, σ = √(30000·(1/3)·(2/3)) ≈ 82 → ±5σ.
        for (i, &c) in hits.iter().enumerate() {
            assert!((c as f64 - 10_000.0).abs() < 410.0, "position {i}: {c}");
        }
    }

    #[test]
    fn exact_hamming_weight() {
        let mut rng = ChaCha20Rng::from_seed([0u8; 32]);
        let q = 7681u64;
        for h in [0, 1, 4, 32, 64, 100] {
            let s = sample_ternary_hw(&mut rng, 256, h, q);
            let nonzero = s.iter().filter(|&&v| v != 0).count();
            assert_eq!(nonzero, h, "h={}", h);
        }
    }

    #[test]
    fn only_ternary_values() {
        let mut rng = ChaCha20Rng::from_seed([0u8; 32]);
        let q = 7681u64;
        let s = sample_ternary_hw(&mut rng, 1024, 256, q);
        for &v in &s {
            assert!(v == 0 || v == 1 || v == q - 1, "non-ternary value {}", v);
        }
    }

    #[test]
    fn balanced_signs_approximately() {
        let mut rng = ChaCha20Rng::from_seed([0x55; 32]);
        let q = 7681u64;
        let n = 4096;
        let h = 2000;
        let s = sample_ternary_hw(&mut rng, n, h, q);
        let pos = s.iter().filter(|&&v| v == 1).count();
        let neg = s.iter().filter(|&&v| v == q - 1).count();
        // ~50% 비율 (3σ ≈ 67 deviation 허용)
        assert!((pos as i64 - neg as i64).abs() < 200, "imbalanced: {} vs {}", pos, neg);
    }
}
