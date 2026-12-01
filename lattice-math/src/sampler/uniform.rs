//! Uniform sampling mod q via rejection sampling.

use rand_core::RngCore;

/// `n` 개 uniform u64 in `[0, q)`. Rejection sampling.
#[must_use = "discarding the samples still advances the RNG, desynchronising everything drawn after"]
pub fn sample_uniform_poly<R: RngCore>(rng: &mut R, n: usize, q: u64) -> Vec<u64> {
    let mut out = vec![0u64; n];
    let threshold = u64::MAX - (u64::MAX % q);
    for c in out.iter_mut() {
        loop {
            let mut buf = [0u8; 8];
            rng.fill_bytes(&mut buf);
            let x = u64::from_le_bytes(buf);
            if x < threshold {
                *c = x % q;
                break;
            }
        }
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

    #[test]
    fn deterministic_given_same_seed() {
        let mut r1 = ChaCha20Rng::from_seed([0xC3; 32]);
        let mut r2 = ChaCha20Rng::from_seed([0xC3; 32]);
        let s1 = sample_uniform_poly(&mut r1, 100, 7681);
        let s2 = sample_uniform_poly(&mut r2, 100, 7681);
        assert_eq!(s1, s2);
    }
}
