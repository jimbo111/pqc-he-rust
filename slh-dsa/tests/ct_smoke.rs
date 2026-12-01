//! Track 1 Phase 12.2 — SLH-DSA 서명의 상수 시간 smoke test (informational, `#[ignore]`).
//!
//! ```bash
//! cargo test -p slh-dsa --release --test ct_smoke -- --ignored --nocapture --test-threads 1
//! ```
//!
//! dudect 의 fixed-vs-random: class A = 고정 키 하나, class B = 미리 만든 무작위 키 풀에서 돌아가며.
//! 메시지·ctx 는 같고 서명은 deterministic (opt_rand 차이를 빼기 위해). verify-before-release 포함.
//! SLH-DSA 는 hash 만 쓰므로 비밀값 의존 분기·주소가 없어야 한다.
//!
//! ## 측정 방법 — 두 class 가 같은 buffer 를 읽는다
//!
//! 이전 판은 class A 가 `&fixed`, class B 가 `&pool[i]` 를 직접 읽었다 — class 마다 SK 가 놓인 heap 주소가
//! 달랐다. `lattice-math/tests/ct_smoke.rs` 에서 같은 배치가 주소·정렬 차이만으로 |t| > 10 의 거짓 양성을 낸
//! 적이 있어 (2026-12 실측) 같은 방법으로 맞춘다: 측정마다 **하나의** SK buffer 를
//! `fixed ^ ((fixed ^ pool[i]) & mask(class))` 로 채운다. 두 source 를 class 와 무관하게 항상 읽고, pool
//! index 도 항상 전진하며, mask 는 `black_box` 를 거친다. 서명은 그 buffer 로 만든 `SigningKey` 로 한다
//! (`from_bytes` 의 `Vec` 할당은 두 class 에 똑같이 일어난다).
//!
//! ## 값에 따라 달라지는 것 — 공개 정보뿐
//!
//! 서명 + 자체 검증의 hash 호출 수는 키에 따라 **조금** 다르다: 마지막 자체 검증의 WOTS+ `pk_from_sig` 가
//! layer 마다 `Σ (w−1−d_i)` 번 F 를 부르는데, `d_i` 는 서명되는 XMSS root 의 digit — 서명과 공개키에서
//! 누구나 계산하는 공개 값이다 (128f: 전체 ≈ 10⁵ F 호출 중 표준편차 ≈ 130 회, 0.1 %). 서명 생성 쪽은
//! layer 마다 `wots_sign` (`Σ d_i`) + root 재계산 (`Σ (w−1−d_i)`) 이라 합이 일정하다. 이 차이가 이 표본
//! 수에서 |t| 로 드러날 수 있다 — 그 경우 중앙값 차이가 0.1 % 수준인지 볼 것 (그보다 크면 조사 대상).
//!
//! ## 양성 대조
//!
//! `leaky tail` 줄은 같은 배치에 **일부러 새는** 꼬리 (SK 를 고정 키와 앞에서부터 비교하다 첫 불일치에서
//! 멈추고, 일치한 byte 마다 일정량의 일을 더 한다) 를 붙인 것이다. 반드시 `LEAK` 로 나와야 한다 — 안 나오면
//! 이 머신 / 표본 수로는 하네스가 그 크기 (서명 시간의 수 % — 실측 7–8 %) 의 누출도 못 본다는 뜻이고 위의 "ok" 는 의미가 없다.

use cross_test_harness::dudect::{measure, Report};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use slh_dsa::params::{SlhDsaSha2_128f, SlhDsaShake128f, SlhParam};
use slh_dsa::SigningKey;
use std::hint::black_box;

/// 일부러 새는 꼬리: `sk` 가 `reference` 와 일치하는 앞부분 byte 마다 `work` 회 곱셈. 첫 불일치에서 반환.
#[inline(never)]
fn leaky_tail(sk: &[u8], reference: &[u8], work: u32) -> u64 {
    let mut acc = 0x9E37_79B9_7F4A_7C15u64;
    for (a, b) in sk.iter().zip(reference) {
        if a != b {
            break;
        }
        for _ in 0..work {
            acc = black_box(acc).wrapping_mul(6364136223846793005).wrapping_add(*a as u64);
        }
    }
    acc
}

fn report(name: &str, what: &str, r: &Report, expect_leak: bool) {
    let verdict = match (r.looks_constant_time(), expect_leak) {
        (true, false) => "ok",
        (false, false) => "LEAK?",
        (false, true) => "LEAK (expected — positive control)",
        (true, true) => "NOT DETECTED — harness too weak here",
    };
    let (a, b) = r.median_ns;
    eprintln!(
        "{name:<11} {what:<11} max|t| = {:>7.2}  median µs {:>9.1} / {:>9.1}  (Δ {:+.2} %)  {verdict}",
        r.max_abs_t,
        a / 1e3,
        b / 1e3,
        (b - a) / a * 100.0,
    );
}

fn run<P: SlhParam>(name: &str, n: usize) {
    let mut rng = ChaCha20Rng::from_seed([0xC7; 32]);
    let fixed = SigningKey::<P>::generate(&mut rng).to_bytes();
    let pool: Vec<_> = (0..64).map(|_| SigningKey::<P>::generate(&mut rng).to_bytes()).collect();

    // 두 class 공용 SK buffer. class A → fixed, class B → pool[i]; 읽는 주소와 연산은 class 와 무관.
    let mut cur = vec![0u8; P::SK_BYTES];
    let mut i = 0usize;
    let mut fill = |class: bool, cur: &mut [u8]| {
        i = (i + 1) % pool.len();
        let mask = black_box((class as u8).wrapping_neg());
        for ((c, &f), &p) in cur.iter_mut().zip(fixed.iter()).zip(pool[i].iter()) {
            *c = f ^ ((f ^ p) & mask);
        }
    };

    let sign = measure(n, 0x5D5A, |class| {
        fill(class, &mut cur);
        let sk = SigningKey::<P>::from_bytes(black_box(&cur)).unwrap();
        black_box(sk.sign_deterministic(black_box(b"ct smoke"), b"").unwrap());
    });
    report(name, "sign", &sign, false);

    // 양성 대조 — 같은 배치 + 일부러 새는 꼬리. `work` 는 꼬리 전체 (4N byte 일치 = class A) 가 서명 시간의
    // 수 % 가 되도록 서명 중앙값에서 잡는다 (곱셈 1 회 ≈ 1 ns 로 어림 — `black_box` 때문에 실측은 ≈ 3 ns, 7–8 %).
    let work = ((sign.median_ns.0 * 0.025) / P::SK_BYTES as f64).max(1.0) as u32;
    let leaky = measure(n, 0x5D5B, |class| {
        fill(class, &mut cur);
        let sk = SigningKey::<P>::from_bytes(black_box(&cur)).unwrap();
        black_box(sk.sign_deterministic(black_box(b"ct smoke"), b"").unwrap());
        black_box(leaky_tail(black_box(&cur), &fixed, work));
    });
    report(name, "leaky tail", &leaky, true);
    assert!(sign.samples_per_class.0 > n / 4 && sign.samples_per_class.1 > n / 4);
}

#[test]
#[ignore = "timing — run manually (see module doc)"]
fn sign_timing_fixed_vs_random_key() {
    run::<SlhDsaSha2_128f>("SHA2-128f", 600);
    run::<SlhDsaShake128f>("SHAKE-128f", 200);
}
