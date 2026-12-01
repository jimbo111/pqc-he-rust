//! 상수 시간 smoke test (Phase 12.2, 결정 B7) — informational, `#[ignore]`.
//!
//! ```bash
//! cargo test -p lattice-math --release --test ct_smoke -- --ignored --nocapture --test-threads 1
//! ```
//!
//! class A = secret operand 가 전부 0, class B = 무작위 — "값에 따라 빨라지는 경로" 를 겨냥.
//! 두 class 의 입력은 **같은 buffer** 에 넣는다 (복사 또는 `random & mask(class)`): class 마다 다른 Vec 을
//! 읽으면 주소·정렬 차이만으로 |t| 가 10 을 넘는 거짓 양성이 나온다 (2026-12 실측).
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
    let random = random_vec(q, BATCH, 1);
    let w = q - 12_345; // 36-bit: 무작위 a 와의 곱은 2^64 를 넘는다 (old `%` 의 느린 경로), a = 0 이면 0
    let ws = m.shoup(w);
    // class A = 0, class B = 무작위. 두 class 가 **같은 buffer** 를 읽는다 (`random & mask(class)` 로 채움):
    // class 별로 다른 Vec 을 읽으면 buffer 주소·정렬 차이가 중앙값 1 ns 수준으로 섞여 mul_shoup 이
    // |t| ≈ 7–17 로 거짓 양성을 냈다 (실측, 2026-12 — 연산은 동일한데 source 만 달랐음).
    let mut ops = vec![0u64; BATCH];
    let fill = |c: bool, ops: &mut [u64]| {
        let mask = black_box((c as u64).wrapping_neg());
        for (x, &r) in ops.iter_mut().zip(&random) {
            *x = r & mask;
        }
    };

    let mul = measure(N_MEAS, 11, |c| {
        fill(c, &mut ops);
        let mut acc = 0u64;
        for &a in &ops {
            acc ^= m.mul(black_box(a), black_box(w));
        }
        black_box(acc);
    });
    report("Modulus::mul (Barrett)", &mul);

    let shoup = measure(N_MEAS, 12, |c| {
        fill(c, &mut ops);
        let mut acc = 0u64;
        for &a in &ops {
            acc ^= m.mul_shoup(black_box(a), w, ws);
        }
        black_box(acc);
    });
    report("Modulus::mul_shoup", &shoup);

    let addsub = measure(N_MEAS, 13, |c| {
        fill(c, &mut ops);
        let mut acc = 0u64;
        for &a in &ops {
            acc ^= m.sub(m.add(black_box(a), w), black_box(a)) ^ m.neg(black_box(a));
        }
        black_box(acc);
    });
    report("Modulus::add/sub/neg", &addsub);

    // 비교 기준: R-27 이전의 u128 `%`. q 를 black_box 로 가려 컴파일러가 상수 나눗셈을 곱셈으로 바꾸지
    // 못하게 한다. `div` 지연이 값에 무관한 CPU (최근 x86) 에서는 이 기준도 누출로 잡히지 않는다 —
    // 확실한 양성 대조는 `cross-test-harness` 의 `leaky_eq`.
    let old = measure(N_MEAS, 14, |c| {
        fill(c, &mut ops);
        let mut acc = 0u64;
        for &a in &ops {
            acc ^= ((black_box(a) as u128 * w as u128) % black_box(q) as u128) as u64;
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

/// 양성 대조 — 같은-buffer 방식 (`random & mask(class)`) 으로도 진짜 누출은 잡히는지. 값 의존 early-exit
/// (`leaky_eq`: class A = 전부 0 → 끝까지 비교, class B = 무작위 → 첫 byte 에서 반환) 은 반드시 LEAK.
#[test]
#[ignore = "timing — run manually (see module doc)"]
fn same_buffer_method_still_detects_a_real_leak() {
    use cross_test_harness::dudect::leaky_eq;
    let random: Vec<u8> = random_vec(251, 1024, 99).iter().map(|&x| x as u8 | 1).collect();
    let zeros = vec![0u8; 1024];
    let mut buf = vec![0u8; 1024];
    let r = measure(N_MEAS, 51, |c| {
        let mask = black_box((c as u8).wrapping_neg());
        for (x, &v) in buf.iter_mut().zip(&random) {
            *x = v & mask;
        }
        black_box(leaky_eq(black_box(&buf), &zeros));
    });
    report("positive control (leaky_eq)", &r);
    assert!(!r.looks_constant_time(), "same-buffer method failed to detect an early-exit compare: {r:?}");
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
    // 같은 buffer 에 `random & mask(class)` 를 채워 class 간 주소 차이를 없앤다 (modulus_arithmetic_timing 참고).
    let mut buf = vec![0i64; BATCH];
    let r = measure(N_MEAS, 31, |c| {
        let mask = black_box((c as i64).wrapping_neg());
        for (x, &v) in buf.iter_mut().zip(&random) {
            *x = v & mask;
        }
        let mut acc = 0u64;
        for &v in &buf {
            acc ^= signed_to_mod(black_box(v), q);
        }
        black_box(acc);
    });
    report("signed_to_mod (CBD error)", &r);
}


/// 미리 채워 둔 byte buffer 를 그대로 내주는 RNG — sampler 의 "secret 입력" (난수) 을 class 별로 고정하기 위한 것.
struct BufferRng<'a> {
    data: &'a [u8],
    pos: usize,
}

impl rand_core::RngCore for BufferRng<'_> {
    fn next_u32(&mut self) -> u32 {
        unimplemented!("samplers under test only call fill_bytes")
    }
    fn next_u64(&mut self) -> u64 {
        unimplemented!("samplers under test only call fill_bytes")
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.copy_from_slice(&self.data[self.pos..self.pos + dest.len()]);
        self.pos += dest.len();
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl rand_core::CryptoRng for BufferRng<'_> {}

/// CDT discrete Gaussian (`sampler/cdt.rs`) — secret = RNG 가 내준 byte (출력 sample 을 그대로 결정).
///
/// 세 가지 class 쌍, 모두 **같은 buffer** 에 `random & mask` / `random | mask` 로 채운다:
/// - 0 vs 무작위: u = 0 → 모든 표 entry 에서 `u < T[i]` (크기 0, 부호 +).
/// - 0xFF vs 무작위: u = 2^128 − 1 → 모든 entry 에서 `u ≥ T[i]` (크기 44, 부호 −).
/// - mod-q 판 (`sample_poly`) 0 vs 무작위: `signed_to_mod` 까지 포함.
///
/// early-exit CDT (표를 앞에서부터 보다가 멈추는 구현) 라면 첫 쌍은 class A 가 1 entry, 둘째 쌍은 44 entry 를
/// 보게 되어 반드시 LEAK 이다 — 아래 `(early-exit reference)` 행이 그 양성 대조.
#[test]
#[ignore = "timing — run manually (see module doc)"]
fn cdt_gaussian_timing() {
    use lattice_math::sampler::cdt::CDT_BYTES_PER_SAMPLE;
    use lattice_math::sampler::CdtSampler;
    let cdt = CdtSampler::he_standard();
    let q = SEAL_N4096_Q_PRIMES[0];
    let len = BATCH * CDT_BYTES_PER_SAMPLE;
    let random: Vec<u8> = random_vec(256, len, 77).iter().map(|&x| x as u8).collect();
    let mut buf = vec![0u8; len];
    // or = false: buf = random & mask(class) (class A = 0). or = true: buf = random | !mask(class) (class A = 0xFF).
    let fill = |c: bool, or: bool, buf: &mut [u8]| {
        let mask = black_box((c as u8).wrapping_neg());
        let or_mask = black_box((or as u8).wrapping_neg()) & !mask;
        for (x, &r) in buf.iter_mut().zip(&random) {
            *x = (r & mask) | or_mask;
        }
    };

    let r = measure(N_MEAS, 61, |c| {
        fill(c, false, &mut buf);
        black_box(cdt.sample_signed(&mut BufferRng { data: black_box(&buf), pos: 0 }, BATCH));
    });
    report("CDT sample_signed (0 vs random)", &r);
    assert!(r.samples_per_class.0 > 1000 && r.samples_per_class.1 > 1000);

    let r = measure(N_MEAS, 62, |c| {
        fill(c, true, &mut buf);
        black_box(cdt.sample_signed(&mut BufferRng { data: black_box(&buf), pos: 0 }, BATCH));
    });
    report("CDT sample_signed (0xFF vs random)", &r);

    let r = measure(N_MEAS, 63, |c| {
        fill(c, false, &mut buf);
        black_box(cdt.sample_poly(&mut BufferRng { data: black_box(&buf), pos: 0 }, BATCH, q));
    });
    report("CDT sample_poly (0 vs random)", &r);

    // 양성 대조: 같은 표 · 같은 buffer 방식으로, 표를 앞에서부터 보다 멈추는 (early-exit) 구현은 잡혀야 한다.
    let table = cdt.cdf_table();
    let leaky = measure(N_MEAS, 64, |c| {
        fill(c, true, &mut buf);
        let mut acc = 0usize;
        for b in black_box(&buf).chunks_exact(CDT_BYTES_PER_SAMPLE) {
            let u = u128::from_le_bytes(b[..16].try_into().unwrap());
            acc += table.iter().take_while(|&&t| black_box(u) >= t).count();
        }
        black_box(acc);
    });
    report("(early-exit reference CDT)", &leaky);
    assert!(!leaky.looks_constant_time(), "positive control: early-exit CDT scan was not detected: {leaky:?}");
}
