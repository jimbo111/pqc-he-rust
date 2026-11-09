//! Centered Binomial Distribution (CBD) — Gaussian approximation.
//!
//! CBD(η): X = (Σ a_i) - (Σ b_i) for i ∈ [1, η], a_i, b_i ∈ {0, 1} uniform.
//! - 평균 0, 분산 η/2.
//! - σ=3.19 (HE Standard) 근사 → η=20 (σ_cbd ≈ 3.16).
//!
//! Constant-time per-sample (η bit pairs xor + popcount).

use alloc::vec;
use alloc::vec::Vec;
use rand_core::RngCore;

extern crate alloc;

/// CBD(η) — n samples in mod-q representation. `η ≤ 32` (u32 byte budget).
pub fn sample_cbd_poly<R: RngCore>(rng: &mut R, n: usize, eta: usize, q: u64) -> Vec<u64> {
    assert!((1..=32).contains(&eta), "η must be in [1, 32]");
    let mut out = vec![0u64; n];
    for c in out.iter_mut() {
        // 2η bits = a (η bits) || b (η bits).
        let need_bytes = (2 * eta).div_ceil(8);
        let mut buf = [0u8; 8];
        rng.fill_bytes(&mut buf[..need_bytes]);
        let raw = u64::from_le_bytes(buf);
        let mask = (1u64 << eta) - 1;
        let a = raw & mask;
        let b = (raw >> eta) & mask;
        let a_pop = a.count_ones() as i64;
        let b_pop = b.count_ones() as i64;
        let x = a_pop - b_pop; // ∈ [-η, η]
        *c = if x >= 0 { x as u64 } else { q - ((-x) as u64) };
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn signed_value(c: u64, q: u64) -> i64 {
        if c > q / 2 { (c as i64) - q as i64 } else { c as i64 }
    }

    #[test]
    fn cbd_output_in_range_eta1() {
        let mut rng = ChaCha20Rng::from_seed([0u8; 32]);
        let q = 7681u64;
        let s = sample_cbd_poly(&mut rng, 10_000, 1, q);
        for &v in &s {
            let sv = signed_value(v, q);
            assert!((-1..=1).contains(&sv), "η=1 sample out of range: {}", sv);
        }
    }

    #[test]
    fn cbd_output_in_range_eta20() {
        let mut rng = ChaCha20Rng::from_seed([0u8; 32]);
        let q = 12289u64;
        let s = sample_cbd_poly(&mut rng, 10_000, 20, q);
        for &v in &s {
            let sv = signed_value(v, q);
            assert!((-20..=20).contains(&sv), "η=20 sample out of range: {}", sv);
        }
    }

    #[test]
    fn cbd_mean_near_zero() {
        let mut rng = ChaCha20Rng::from_seed([0x77; 32]);
        let q = 12289u64;
        let s = sample_cbd_poly(&mut rng, 100_000, 20, q);
        let mean: f64 = s
            .iter()
            .map(|&v| signed_value(v, q) as f64)
            .sum::<f64>()
            / s.len() as f64;
        assert!(mean.abs() < 0.1, "CBD mean {} not near 0", mean);
    }

    #[test]
    fn cbd_variance_close_to_eta_over_2() {
        let mut rng = ChaCha20Rng::from_seed([0x88; 32]);
        let q = 12289u64;
        let eta = 20usize;
        let s = sample_cbd_poly(&mut rng, 100_000, eta, q);
        let signed: Vec<f64> = s.iter().map(|&v| signed_value(v, q) as f64).collect();
        let mean: f64 = signed.iter().sum::<f64>() / signed.len() as f64;
        let var: f64 = signed.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / signed.len() as f64;
        let expected = eta as f64 / 2.0;
        let deviation = (var - expected).abs() / expected;
        assert!(deviation < 0.05, "variance {} far from {}, dev {:.4}", var, expected, deviation);
    }
}
