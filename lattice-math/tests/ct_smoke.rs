//! 상수 시간 smoke test (Phase 12.2, 결정 B7) — informational, `#[ignore]`.
//!
//! ```bash
//! cargo test -p lattice-math --release --test ct_smoke -- --ignored --nocapture --test-threads 1
//! ```
//!
//! class A = secret operand 가 전부 0, class B = 무작위 — "값에 따라 빨라지는 경로" 를 겨냥.
//! 측정 1 회 = 같은 연산 256 번 (타이머 해상도 위로). |t| < 4.5 면 이 머신에서 누출을 못 찾았다는 뜻
//! (증명 아님). R-27 이전의 `u128 %` 구현을 비교 기준으로 같이 잰다.

use cross_test_harness::dudect::{measure, Report};
use lattice_math::mod_arith::Modulus;
use lattice_math::ntt::{ntt_forward, ntt_inverse, NttTables};
use lattice_math::primes::{find_primitive_2n_root, SEAL_N4096_Q_PRIMES};
use std::hint::black_box;

const BATCH: usize = 256;
const N_MEAS: usize = 40_000;

fn random_vec(q: u64, len: usize, seed: u64) -> Vec<u64> {
    let mut x = seed;
    (0..len)
        .map(|_| {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            x % q
        })
        .collect()
}

fn report(name: &str, r: &Report) {
    let verdict = if r.looks_constant_time() { "ok" } else { "LEAK?" };
    eprintln!(
        "{name:<36} max|t| = {:>9.2}  median ns {:>8.0} / {:>8.0}  {verdict}",
        r.max_abs_t, r.median_ns.0, r.median_ns.1
    );
}

#[test]
#[ignore = "timing — run manually (see module doc)"]
fn modulus_arithmetic_timing() {
    let q = SEAL_N4096_Q_PRIMES[0];
    let m = Modulus::new(q);
    let ops = [vec![0u64; BATCH], random_vec(q, BATCH, 1)];
    let w = q - 12_345; // 36-bit: 무작위 a 와의 곱은 2^64 를 넘는다 (old `%` 의 느린 경로), a = 0 이면 0
    let ws = m.shoup(w);

    let mul = measure(N_MEAS, 11, |c| {
        let mut acc = 0u64;
        for &a in &ops[c as usize] {
            acc ^= m.mul(black_box(a), black_box(w));
        }
        black_box(acc);
    });
    report("Modulus::mul (Barrett)", &mul);

    let shoup = measure(N_MEAS, 12, |c| {
        let mut acc = 0u64;
        for &a in &ops[c as usize] {
            acc ^= m.mul_shoup(black_box(a), w, ws);
        }
        black_box(acc);
    });
    report("Modulus::mul_shoup", &shoup);

    let addsub = measure(N_MEAS, 13, |c| {
        let mut acc = 0u64;
        for &a in &ops[c as usize] {
            acc ^= m.sub(m.add(black_box(a), w), black_box(a)) ^ m.neg(black_box(a));
        }
        black_box(acc);
    });
    report("Modulus::add/sub/neg", &addsub);

    // 비교 기준: R-27 이전의 u128 `%` (소프트웨어 128-bit 나눗셈).
    let old = measure(N_MEAS, 14, |c| {
        let mut acc = 0u64;
        for &a in &ops[c as usize] {
            acc ^= ((black_box(a) as u128 * w as u128) % q as u128) as u64;
        }
        black_box(acc);
    });
    report("(old) u128 % q", &old);

    assert!(mul.samples_per_class.0 > 1000 && mul.samples_per_class.1 > 1000);
}

#[test]
#[ignore = "timing — run manually (see module doc)"]
fn ntt_timing_zero_vs_random_input() {
    let (n, q) = (1024usize, SEAL_N4096_Q_PRIMES[0]);
    let tab = NttTables::build(n, q, find_primitive_2n_root(n, q));
    let inputs = [vec![0u64; n], random_vec(q, n, 7)];
    let mut buf = vec![0u64; n];
    let r = measure(10_000, 21, |c| {
        buf.copy_from_slice(&inputs[c as usize]);
        ntt_forward(black_box(&mut buf), &tab);
        black_box(&buf);
    });
    report("ntt_forward n=1024 (lazy Harvey)", &r);
    let r = measure(10_000, 22, |c| {
        buf.copy_from_slice(&inputs[c as usize]);
        ntt_inverse(black_box(&mut buf), &tab);
        black_box(&buf);
    });
    report("ntt_inverse n=1024 (lazy GS + N^-1)", &r);
}

/// `BaseConverter::convert` (HPS decrypt / HomMul 의 basis 변환) — 입력 = phase (secret 의존).
#[test]
#[ignore = "timing — run manually (see module doc)"]
fn base_converter_timing_zero_vs_random_input() {
    use lattice_math::rns::BaseConverter;
    let n = 256usize;
    let from = [SEAL_N4096_Q_PRIMES[0], SEAL_N4096_Q_PRIMES[1]];
    for (name, to) in [("BaseConverter Q→P (2→2 prime)", vec![SEAL_N4096_Q_PRIMES[2], 0x1FFFFE0001]), ("BaseConverter Q→t", vec![65537])] {
        let conv = BaseConverter::new(&from, &to);
        let random: Vec<Vec<u64>> = from.iter().enumerate().map(|(i, &q)| random_vec(q, n, 40 + i as u64)).collect();
        let mut out = vec![vec![0u64; n]; to.len()];
        // 두 class 가 **같은 source·같은 buffer·같은 명령열** 을 쓰도록: buf = random & mask(class).
        // (class 별로 다른 Vec 을 읽으면 buffer 주소 / 정렬 차이가 ±0.2 % 수준으로 t 에 섞인다 — 실측.)
        let mut buf: Vec<Vec<u64>> = from.iter().map(|_| vec![0u64; n]).collect();
        let r = measure(N_MEAS, 41, |c| {
            let mask = black_box((c as u64).wrapping_neg());
            for (b, src) in buf.iter_mut().zip(&random) {
                for (x, &y) in b.iter_mut().zip(src) {
                    *x = y & mask;
                }
            }
            conv.convert(black_box(&buf), &mut out);
            black_box(&out);
        });
        report(name, &r);
    }
}

#[test]
#[ignore = "timing — run manually (see module doc)"]
fn signed_to_mod_timing() {
    use lattice_math::sampler::signed_to_mod;
    let q = SEAL_N4096_Q_PRIMES[0];
    let mut x = 3u64;
    let random: Vec<i64> = (0..BATCH)
        .map(|_| {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (x % 43) as i64 - 21 // CBD(21) 범위 [−21, 21]
        })
        .collect();
    let inputs = [vec![0i64; BATCH], random];
    let r = measure(N_MEAS, 31, |c| {
        let mut acc = 0u64;
        for &v in &inputs[c as usize] {
            acc ^= signed_to_mod(black_box(v), q);
        }
        black_box(acc);
    });
    report("signed_to_mod (CBD error)", &r);
}

