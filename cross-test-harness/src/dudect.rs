//! dudect 식 상수 시간 smoke test (Reparaz–Balasch–Verbauwhede 2017) — Track 1 Phase 12.2.
//!
//! 두 입력 class (예: 고정 secret vs 무작위 secret) 를 **무작위 순서로 섞어** 같은 연산을 반복 실행하고,
//! 실행 시간 분포의 평균 차이를 Welch t-통계량으로 잰다. 큰 이상값 (OS 인터럽트 등) 의 영향을 줄이려고
//! 여러 percentile 에서 잘라 본 뒤 **가장 큰 |t|** 를 보고한다 (dudect 원 논문의 cropping).
//!
//! 해석 (dudect 관례): |t| > 4.5 이면 "시간이 class 에 의존한다" 는 강한 증거. 작다고 상수 시간이 증명되는
//! 것은 아니다 — 이 측정 (머신, 컴파일러, 샘플 수) 에서 누출을 못 찾았다는 뜻일 뿐. 그래서 **informational**:
//! 테스트는 `#[ignore]` 로 두고 수동 실행, 결과는 문서에 기록.
//!
//! 하네스 자체가 누출을 잡을 수 있는지는 의도적으로 새는 함수 (early-exit 비교) 로 확인한다
//! ([`leaky_eq`] — 양성 대조군).

use std::hint::black_box;
use std::time::Instant;

/// dudect 의 누출 판정 임계값.
pub const T_THRESHOLD: f64 = 4.5;

/// 측정 결과.
#[derive(Clone, Debug)]
pub struct Report {
    /// 여러 crop 중 최대 |t|.
    pub max_abs_t: f64,
    /// class 별 측정 수.
    pub samples_per_class: (usize, usize),
    /// class 별 중앙값 (ns) — 효과 크기 해석용.
    pub median_ns: (f64, f64),
}

impl Report {
    /// |t| < [`T_THRESHOLD`].
    pub fn looks_constant_time(&self) -> bool {
        self.max_abs_t < T_THRESHOLD
    }
}

/// Welch t-통계량.
pub fn welch_t(a: &[f64], b: &[f64]) -> f64 {
    let stats = |x: &[f64]| {
        let n = x.len() as f64;
        let mean = x.iter().sum::<f64>() / n;
        let var = x.iter().map(|v| (v - mean) * (v - mean)).sum::<f64>() / (n - 1.0);
        (mean, var, n)
    };
    let (ma, va, na) = stats(a);
    let (mb, vb, nb) = stats(b);
    let denom = (va / na + vb / nb).sqrt();
    if denom == 0.0 { 0.0 } else { (ma - mb) / denom }
}

/// `n` 회 측정. 매 회 내부 결정적 PRNG 로 class (false/true) 를 고르고 `op(class)` 의 시간을 잰다.
/// `op` 는 class 에 맞는 입력을 **미리 준비해 둔 것**에서 꺼내 써야 한다 (입력 생성 시간이 섞이지 않게).
pub fn measure<F: FnMut(bool)>(n: usize, seed: u64, mut op: F) -> Report {
    let mut state = seed | 1;
    let mut times: [Vec<f64>; 2] = [Vec::with_capacity(n / 2), Vec::with_capacity(n / 2)];
    // 워밍업 (캐시, 주파수).
    for i in 0..(n / 20).max(10) {
        op(i % 2 == 0);
    }
    for _ in 0..n {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let class = state & 1 == 1;
        let t0 = Instant::now();
        op(black_box(class));
        let dt = t0.elapsed().as_nanos() as f64;
        times[class as usize].push(dt);
    }
    let mut all: Vec<f64> = times.iter().flatten().copied().collect();
    all.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mut max_abs_t = welch_t(&times[0], &times[1]).abs();
    for pct in [0.5, 0.7, 0.9, 0.99] {
        let cut = all[((all.len() as f64 * pct) as usize).min(all.len() - 1)];
        let a: Vec<f64> = times[0].iter().copied().filter(|&t| t <= cut).collect();
        let b: Vec<f64> = times[1].iter().copied().filter(|&t| t <= cut).collect();
        if a.len() > 10 && b.len() > 10 {
            max_abs_t = max_abs_t.max(welch_t(&a, &b).abs());
        }
    }
    let median = |v: &[f64]| {
        let mut v = v.to_vec();
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        v[v.len() / 2]
    };
    Report {
        max_abs_t,
        samples_per_class: (times[0].len(), times[1].len()),
        median_ns: (median(&times[0]), median(&times[1])),
    }
}

/// **의도적으로 새는** 비교 (첫 불일치에서 반환) — 하네스의 양성 대조군 전용.
pub fn leaky_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for (x, y) in a.iter().zip(b) {
        if black_box(x) != black_box(y) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn welch_t_basics() {
        assert_eq!(welch_t(&[1.0, 1.0, 1.0], &[1.0, 1.0, 1.0]), 0.0);
        assert!(welch_t(&[1.0, 2.0, 3.0, 2.0], &[10.0, 11.0, 12.0, 11.0]) < -10.0);
    }

    /// 양성 대조: early-exit 비교는 반드시 잡혀야 한다 (같은 4 KiB vs 첫 바이트가 다른 4 KiB).
    #[test]
    #[ignore = "timing — run manually: cargo test -p cross-test-harness --release -- --ignored"]
    fn dudect_detects_a_deliberately_leaky_compare() {
        let a = vec![0x5Au8; 4096];
        let same = a.clone();
        let mut diff = a.clone();
        diff[0] ^= 1;
        let r = measure(20_000, 0xD0DEC7, |class| {
            black_box(leaky_eq(&a, if class { &diff } else { &same }));
        });
        eprintln!("leaky_eq: {r:?}");
        assert!(!r.looks_constant_time(), "harness failed to detect an obvious leak: {r:?}");
    }
}
