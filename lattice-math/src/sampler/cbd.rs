//! Centered Binomial Distribution (CBD) — Gaussian approximation.
//!
//! CBD(η): X = (Σ a_i) - (Σ b_i) for i ∈ [1, η], a_i, b_i ∈ {0, 1} uniform.
//! - 평균 0, 분산 η/2.
//! - σ = √(η/2). HE Standard σ = 3.19 이상이 되는 최소 η = **21** (σ ≈ 3.24, SEAL 과 같음 — 결정 B5).
//!   η = 20 은 σ ≈ 3.16. bfv preset 기본은 21.
//! - 분포 검정: 테스트 `cbd_matches_binomial_pmf_chi_square` (10^6 sample, χ²).
//!
//! Constant-time per-sample (η bit pairs xor + popcount).

use rand_core::{CryptoRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

/// CBD(η) — n signed samples in `[−η, η]`. Constant-time (popcount 차이, 분기 없음). `η ≤ 32`.
///
/// 반환값은 secret (오차 / secret key 계수) — **호출자가 zeroize** 해야 한다. 내부의 난수 byte buffer 는
/// 반환 전에 지운다 (REVIEW REF-3 / BFV-11).
#[must_use = "the returned samples are secret key / error material: use them, then zeroize"]
pub fn sample_cbd_signed<R: RngCore + CryptoRng>(rng: &mut R, n: usize, eta: usize) -> Vec<i64> {
    assert!((1..=32).contains(&eta), "η must be in [1, 32]");
    let mut out = vec![0i64; n];
    // 2η bits = a (η bits) || b (η bits).
    let need_bytes = (2 * eta).div_ceil(8);
    // 난수 byte = sample 을 그대로 결정하는 secret. loop 밖에 두고 끝에서 한 번 지운다
    // (need_bytes 밖의 byte 는 항상 0 이라 매번 초기화할 필요 없음).
    let mut buf = [0u8; 8];
    for c in out.iter_mut() {
        rng.fill_bytes(&mut buf[..need_bytes]);
        let raw = u64::from_le_bytes(buf);
        let mask = (1u64 << eta) - 1;
        let a = raw & mask;
        let b = (raw >> eta) & mask;
        let a_pop = a.count_ones() as i64;
        let b_pop = b.count_ones() as i64;
        *c = a_pop - b_pop; // ∈ [-η, η]
    }
    buf.zeroize();
    out
}

/// CBD(η) — n samples in mod-q representation. `η ≤ 32`, `2η < q`.
///
/// 이전 구현은 `if x >= 0 { … } else { … }` 로 **secret 오차의 부호에 분기**했다 (REVIEW R-09
/// 보강). 이제 [`crate::sampler::signed_to_mod`] 로 branchless 매핑.
#[must_use = "the returned samples are secret key / error material: use them, then zeroize"]
pub fn sample_cbd_poly<R: RngCore + CryptoRng>(rng: &mut R, n: usize, eta: usize, q: u64) -> Vec<u64> {
    assert!(2 * (eta as u64) < q, "CBD η = {eta} too large for q = {q}");
    // `fill(0)` 은 직후 drop 되는 buffer 에 대한 dead store 라 지워질 수 있다 → `Zeroizing` (volatile write).
    let signed = Zeroizing::new(sample_cbd_signed(rng, n, eta));
    signed.iter().map(|&x| crate::sampler::signed_to_mod(x, q)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn signed_value(c: u64, q: u64) -> i64 {
        if c > q / 2 { (c as i64) - q as i64 } else { c as i64 }
    }

    /// zeroize 리팩터 (buffer 를 loop 밖으로, `Zeroizing`) 가 출력·RNG 소비를 바꾸지 않았는지:
    /// 고정 seed 값 pin + mod-q 판 == signed 판의 사상.
    #[test]
    fn cbd_fixed_seed_output_is_pinned_and_poly_matches_signed() {
        for eta in [1usize, 2, 3, 4, 21, 32] {
            let q = 12289u64;
            let signed = sample_cbd_signed(&mut ChaCha20Rng::from_seed([0x5A; 32]), 257, eta);
            let poly = sample_cbd_poly(&mut ChaCha20Rng::from_seed([0x5A; 32]), 257, eta, q);
            for (x, y) in signed.iter().zip(&poly) {
                assert_eq!(crate::sampler::signed_to_mod(*x, q), *y, "η={eta}");
            }
            // 참조 구현 (sample 마다 새 buffer) 과 같은 stream.
            let mut rng = ChaCha20Rng::from_seed([0x5A; 32]);
            for &x in &signed {
                let mut buf = [0u8; 8];
                rng.fill_bytes(&mut buf[..(2 * eta).div_ceil(8)]);
                let raw = u64::from_le_bytes(buf);
                let mask = (1u64 << eta) - 1;
                assert_eq!(x, (raw & mask).count_ones() as i64 - ((raw >> eta) & mask).count_ones() as i64);
            }
        }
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

    /// χ² 적합도: CBD(η) 의 이론 pmf `P(X = k) = C(2η, η + k) / 4^η` 와 10^6 sample 비교 (결정 B5 의 χ² gate).
    /// 기대 빈도 < 5 인 꼬리는 합친다. seed 고정이라 결정적; 임계값은 p = 0.001 (자유도별).
    #[test]
    fn cbd_matches_binomial_pmf_chi_square() {
        for eta in [2usize, 21] {
            let n_samples = 1_000_000usize;
            let mut rng = ChaCha20Rng::from_seed([eta as u8; 32]);
            let samples = sample_cbd_signed(&mut rng, n_samples, eta);
            let width = 2 * eta + 1;
            let mut counts = vec![0f64; width];
            for &x in &samples {
                counts[(x + eta as i64) as usize] += 1.0;
            }
            // C(2η, j) / 4^η, j = 0..=2η.
            let mut pmf = vec![0f64; width];
            let mut c = 1f64;
            for (j, p) in pmf.iter_mut().enumerate() {
                if j > 0 {
                    c = c * (2 * eta + 1 - j) as f64 / j as f64;
                }
                *p = c / 4f64.powi(eta as i32);
            }
            // 꼬리 병합: 양 끝에서 기대 빈도 ≥ 5 가 될 때까지.
            let expected: Vec<f64> = pmf.iter().map(|p| p * n_samples as f64).collect();
            let mut lo = 0;
            while expected[..=lo].iter().sum::<f64>() < 5.0 {
                lo += 1;
            }
            let mut hi = width - 1;
            while expected[hi..].iter().sum::<f64>() < 5.0 {
                hi -= 1;
            }
            let mut bins: Vec<(f64, f64)> = vec![(counts[..=lo].iter().sum(), expected[..=lo].iter().sum())];
            bins.extend((lo + 1..hi).map(|j| (counts[j], expected[j])));
            bins.push((counts[hi..].iter().sum(), expected[hi..].iter().sum()));
            let chi2: f64 = bins.iter().map(|(o, e)| (o - e) * (o - e) / e).sum();
            let df = bins.len() - 1;
            // p = 0.001 임계값 (Wilson–Hilferty 근사): df·(1 − 2/(9df) + z·√(2/(9df)))³, z = 3.09.
            let d = df as f64;
            let crit = d * (1.0 - 2.0 / (9.0 * d) + 3.09 * (2.0 / (9.0 * d)).sqrt()).powi(3);
            assert!(chi2 < crit, "η={eta}: χ² = {chi2:.1} ≥ {crit:.1} (df {df})");
            // 분산 = η/2 도 확인.
            let var = samples.iter().map(|&x| (x * x) as f64).sum::<f64>() / n_samples as f64;
            // 표준오차 ≈ √2·σ²/√n ≈ 0.015 (η=21) → 0.1 이면 η=20 (분산 10) 과 21 (10.5) 을 구별.
            assert!((var - eta as f64 / 2.0).abs() < 0.1, "η={eta}: var {var}");
        }
    }
}
