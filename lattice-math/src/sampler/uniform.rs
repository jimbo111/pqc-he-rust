//! Uniform sampling mod q via rejection sampling.

use rand_core::RngCore;

/// `n` 개 uniform u64 in `[0, q)`. Rejection sampling (`q` 의 배수인 `threshold` 미만만 채택 — bias 없음).
///
/// `q ≥ 1` (0 이면 panic). RNG 가 128 번 연속 거부되는 값만 내면 (고장) hang 대신 panic.
#[must_use = "discarding the samples still advances the RNG, desynchronising everything drawn after"]
pub fn sample_uniform_poly<R: RngCore>(rng: &mut R, n: usize, q: u64) -> Vec<u64> {
    let mut out = vec![0u64; n];
    let threshold = u64::MAX - (u64::MAX % q);
    for c in out.iter_mut() {
        let mut accepted = false;
        for _ in 0..super::MAX_HALF_REJECTIONS {
            let mut buf = [0u8; 8];
            rng.fill_bytes(&mut buf);
            let x = u64::from_le_bytes(buf);
            if x < threshold {
                *c = x % q;
                accepted = true;
                break;
            }
        }
        // 시도당 거부 확률 < 1/2 (threshold > 2^63) → 128 번 연속 거부는 2^-128 미만. 고장난 RNG 로 판단.
        assert!(accepted, "{}", super::STUCK_RNG);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn output_in_range() {
        let mut rng = ChaCha20Rng::from_seed([0u8; 32]);
        let q = 7681u64;
        let s = sample_uniform_poly(&mut rng, 10_000, q);
        for &v in &s {
            assert!(v < q);
        }
    }

    #[test]
    fn mean_close_to_q_div_2() {
        let mut rng = ChaCha20Rng::from_seed([0xA5; 32]);
        let q = 12289u64; // 14-bit NTT-friendly prime
        let s = sample_uniform_poly(&mut rng, 100_000, q);
        let mean: f64 = s.iter().map(|&v| v as f64).sum::<f64>() / s.len() as f64;
        let expected = q as f64 / 2.0;
        let deviation = (mean - expected).abs() / expected;
        assert!(deviation < 0.01, "mean {} deviates from {} by {:.4}", mean, expected, deviation);
    }

    /// 이전엔 all-ones 만 내는 RNG 에서 rejection loop 가 끝나지 않았다 (`u64::MAX ≥ threshold` 는 항상 거부).
    #[test]
    #[should_panic(expected = "RNG appears to be stuck")]
    fn panics_instead_of_hanging_on_stuck_rng() {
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
        let _ = sample_uniform_poly(&mut StuckRng, 4, 7681);
    }

    /// 채택 구간 `[0, threshold)` 의 크기는 q 의 배수 (bias 없음) 이고 2^63 보다 크다 (거부 확률 < 1/2) —
    /// 작은 q, 2 의 거듭제곱, 최대 62-bit prime, 2^63 을 넘는 q 까지.
    #[test]
    fn acceptance_threshold_is_a_multiple_of_q_and_above_half() {
        for q in [1u64, 2, 3, 7681, 1 << 32, (1 << 62) - 57, (1 << 63) + 1, u64::MAX] {
            let threshold = u64::MAX - (u64::MAX % q);
            assert_eq!(threshold % q, 0, "q={q}");
            assert!(threshold > 1 << 63, "q={q}");
        }
    }

    #[test]
    fn deterministic_given_same_seed() {
        let mut r1 = ChaCha20Rng::from_seed([0xC3; 32]);
        let mut r2 = ChaCha20Rng::from_seed([0xC3; 32]);
        let s1 = sample_uniform_poly(&mut r1, 100, 7681);
        let s2 = sample_uniform_poly(&mut r2, 100, 7681);
        assert_eq!(s1, s2);
    }
}
