//! CDT discrete Gaussian 의 분포 검정 (`dir/track-2-lattice-bfv.md` Phase 5.4, 결정 B5 의 χ² gate).
//!
//! 기준 pmf 는 표와 **독립적으로** 여기서 f64 로 계산한다: `p(x) = exp(−x²/2σ²) / Σ_{|k| ≤ B} exp(−k²/2σ²)`.
//! (f64 의 상대 오차 ~1e-15 는 10^6 sample 의 통계 오차 ~1e-3 에 비해 무시할 수 있다. 표 자체의 128-bit
//! 정밀도는 `sampler/cdt.rs` 의 재유도 테스트가 본다.)
//!
//! seed 고정이라 결정적이다. χ² 임계값은 p = 0.001 (CBD 의 χ² 테스트와 같은 기준).
//!
//! throughput 측정 (informational):
//! ```bash
//! cargo test -p lattice-math --release --test sampler_distribution -- --ignored --nocapture
//! ```

use lattice_math::sampler::{sample_cbd_signed, sample_gaussian_signed, CdtSampler};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

const N_SAMPLES: usize = 1_000_000;

/// `[−B, B]` 위의 정확한 pmf (index = x + B).
fn exact_pmf(sigma: f64, bound: i64) -> Vec<f64> {
    let rho: Vec<f64> = (-bound..=bound).map(|x| (-((x * x) as f64) / (2.0 * sigma * sigma)).exp()).collect();
    let total: f64 = rho.iter().sum();
    rho.iter().map(|r| r / total).collect()
}

/// χ² 통계량과 자유도. 기대 빈도 < 5 인 양쪽 꼬리는 합친다.
fn chi_square(counts: &[f64], expected: &[f64]) -> (f64, usize) {
    let mut lo = 0;
    while expected[..=lo].iter().sum::<f64>() < 5.0 {
        lo += 1;
    }
    let mut hi = expected.len() - 1;
    while expected[hi..].iter().sum::<f64>() < 5.0 {
        hi -= 1;
    }
    let mut bins: Vec<(f64, f64)> = vec![(counts[..=lo].iter().sum(), expected[..=lo].iter().sum())];
    bins.extend((lo + 1..hi).map(|j| (counts[j], expected[j])));
    bins.push((counts[hi..].iter().sum(), expected[hi..].iter().sum()));
    (bins.iter().map(|(o, e)| (o - e) * (o - e) / e).sum(), bins.len() - 1)
}

/// p = 0.001 임계값 (Wilson–Hilferty 근사): df·(1 − 2/(9df) + z·√(2/(9df)))³, z = 3.09.
fn chi_square_critical_p001(df: usize) -> f64 {
    let d = df as f64;
    d * (1.0 - 2.0 / (9.0 * d) + 3.09 * (2.0 / (9.0 * d)).sqrt()).powi(3)
}

/// (a) χ² 적합도, (b) 평균 · 분산, (c) tail bound — σ = 3.19 (기본), 3.2 의 6σ clip, 작은 σ, 큰 σ.
#[test]
fn cdt_matches_exact_discrete_gaussian_pmf() {
    let cases = [
        ("3.19 (he_standard)", CdtSampler::he_standard()),
        ("3.2 clipped at 20", CdtSampler::try_with_tail_bound(16, 5, 20).unwrap()),
        ("0.75", CdtSampler::new(3, 4)),
        ("12.5", CdtSampler::new(25, 2)),
    ];
    for (i, (name, cdt)) in cases.iter().enumerate() {
        let bound = cdt.max_abs() as i64;
        let sigma = cdt.sigma();
        let samples = cdt.sample_signed(&mut ChaCha20Rng::from_seed([0xC0 + i as u8; 32]), N_SAMPLES);
        assert_eq!(samples.len(), N_SAMPLES);

        // (c) tail bound 를 넘는 값이 없다.
        assert!(samples.iter().all(|&x| x.abs() <= bound), "σ={name}: sample outside [−{bound}, {bound}]");

        // (a) χ².
        let pmf = exact_pmf(sigma, bound);
        let mut counts = vec![0f64; pmf.len()];
        for &x in samples.iter() {
            counts[(x + bound) as usize] += 1.0;
        }
        let expected: Vec<f64> = pmf.iter().map(|p| p * N_SAMPLES as f64).collect();
        let (chi2, df) = chi_square(&counts, &expected);
        let crit = chi_square_critical_p001(df);
        assert!(df >= 4, "σ={name}: too few bins ({df})");
        assert!(chi2 < crit, "σ={name}: χ² = {chi2:.1} ≥ {crit:.1} (df {df})");

        // (b) 평균 0 (±5 표준오차), 분산 = pmf 의 정확한 분산 (±4 표준오차; 표준오차 ≈ √2·σ²/√n).
        let n = N_SAMPLES as f64;
        let mean = samples.iter().sum::<i64>() as f64 / n;
        let var = samples.iter().map(|&x| (x * x) as f64).sum::<f64>() / n - mean * mean;
        let exact_var: f64 = pmf.iter().enumerate().map(|(j, p)| p * ((j as i64 - bound).pow(2)) as f64).sum();
        assert!(mean.abs() < 5.0 * exact_var.sqrt() / n.sqrt(), "σ={name}: mean {mean}");
        let var_se = (2.0f64).sqrt() * exact_var / n.sqrt();
        assert!((var - exact_var).abs() < 4.0 * var_se, "σ={name}: var {var} vs {exact_var} (se {var_se:.4})");
        // σ ≥ 1 에서 discrete Gaussian 의 분산은 σ² 와 사실상 같다 (σ = 3.19 → 10.1761).
        if sigma >= 1.0 && bound as f64 >= 13.0 * sigma {
            assert!((exact_var - sigma * sigma).abs() < 1e-9, "σ={name}: exact var {exact_var}");
        }
        // 부호 대칭: 양 · 음의 개수 차이가 5 표준오차 안.
        let pos = samples.iter().filter(|&&x| x > 0).count() as f64;
        let neg = samples.iter().filter(|&&x| x < 0).count() as f64;
        assert!((pos - neg).abs() < 5.0 * (pos + neg).sqrt(), "σ={name}: {pos} positive vs {neg} negative");
    }
}

/// χ² 검정이 실제로 구별력이 있는지 (음성 대조): CBD(21) (σ ≈ 3.24) 과 σ = 3.2 표는 σ = 3.19 pmf 에 대해
/// 기각되어야 한다. 이게 통과해 버리면 위 테스트의 "적합" 은 의미가 없다.
#[test]
fn chi_square_rejects_nearby_distributions() {
    let pmf = exact_pmf(3.19, 44);
    let expected: Vec<f64> = pmf.iter().map(|p| p * N_SAMPLES as f64).collect();
    let cbd = sample_cbd_signed(&mut ChaCha20Rng::from_seed([0xD1; 32]), N_SAMPLES, 21);
    let other = CdtSampler::new(16, 5).sample_signed(&mut ChaCha20Rng::from_seed([0xD2; 32]), 4 * N_SAMPLES);
    for (name, samples, scale) in [("CBD(21)", &cbd[..], 1.0), ("σ = 3.2 (4·10^6 samples)", &other[..], 4.0)] {
        let mut counts = vec![0f64; pmf.len()];
        for &x in samples {
            counts[(x + 44) as usize] += 1.0;
        }
        let scaled: Vec<f64> = expected.iter().map(|e| e * scale).collect();
        let (chi2, df) = chi_square(&counts, &scaled);
        assert!(chi2 > chi_square_critical_p001(df), "{name} was not rejected: χ² = {chi2:.1} (df {df})");
    }
}

/// 자유 함수 `sample_gaussian_signed` 도 같은 분포 (σ = 3.19) — 분산으로 CBD(21) (10.5) 과 구별.
#[test]
fn free_function_has_he_standard_variance() {
    let s = sample_gaussian_signed(&mut ChaCha20Rng::from_seed([0xE1; 32]), N_SAMPLES);
    let var = s.iter().map(|&x| (x * x) as f64).sum::<f64>() / N_SAMPLES as f64;
    // σ² = 10.1761, 표준오차 ≈ 0.0144.
    assert!((var - 3.19 * 3.19).abs() < 0.06, "var {var}");
}

/// throughput: n = 4096 다항식 하나의 오차를 뽑는 시간, CDT (σ = 3.19, 44 entry) vs CBD(21). 같은 process,
/// 같은 RNG (ChaCha20), 각 2001 회의 중앙값.
#[test]
#[ignore = "timing — run manually (see module doc)"]
fn sampling_throughput_cdt_vs_cbd() {
    use std::hint::black_box;
    use std::time::Instant;
    const N: usize = 4096;
    const RUNS: usize = 2001;
    fn median_ns(mut f: impl FnMut()) -> f64 {
        for _ in 0..200 {
            f();
        }
        let mut t: Vec<f64> = (0..RUNS)
            .map(|_| {
                let t0 = Instant::now();
                f();
                t0.elapsed().as_nanos() as f64
            })
            .collect();
        t.sort_by(|a, b| a.partial_cmp(b).unwrap());
        t[RUNS / 2]
    }
    let mut rng = ChaCha20Rng::from_seed([1; 32]);
    let cdt = CdtSampler::he_standard();
    let clipped = CdtSampler::try_with_tail_bound(319, 100, 20).unwrap();
    let rows = [
        ("CBD(21) signed", median_ns(|| drop(black_box(sample_cbd_signed(&mut rng, N, 21))))),
        ("CDT σ=3.19 (B=44) signed", median_ns(|| drop(black_box(cdt.sample_signed(&mut rng, N))))),
        ("CDT σ=3.19 (B=44) mod q", median_ns(|| drop(black_box(cdt.sample_poly(&mut rng, N, 0xFFFFFFFF00001))))),
        ("CDT σ=3.19 (B=20) signed", median_ns(|| drop(black_box(clipped.sample_signed(&mut rng, N))))),
    ];
    for (name, ns) in rows {
        eprintln!("{name:<28} n={N}: {:>8.1} µs  ({:>6.1} ns/sample, {:>6.2} M samples/s)", ns / 1e3, ns / N as f64, N as f64 / ns * 1e3);
    }
}
