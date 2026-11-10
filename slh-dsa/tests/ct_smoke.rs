//! Track 1 Phase 12.2 — SLH-DSA 서명의 상수 시간 smoke test (informational, `#[ignore]`).
//!
//! ```bash
//! cargo test -p slh-dsa --release --test ct_smoke -- --ignored --nocapture --test-threads 1
//! ```
//!
//! dudect 의 fixed-vs-random: class A = 고정 키 하나, class B = 미리 만든 무작위 키 풀에서 돌아가며.
//! 메시지·ctx 는 같고 서명은 deterministic (opt_rand 차이를 빼기 위해). verify-before-release 포함.
//! SLH-DSA 는 hash 만 쓰므로 비밀값 의존 분기·주소가 없어야 한다 — 다만 leaf 위치 (idx_tree / idx_leaf) 는
//! `R = PRF_msg(SK.prf, …)` 에서 나와 키마다 달라지고, 트리 순회의 작업량은 위치와 무관하게 같아야 한다.

use cross_test_harness::dudect::measure;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use slh_dsa::params::{SlhDsaSha2_128f, SlhParam, SlhDsaShake128f};
use slh_dsa::SigningKey;
use std::hint::black_box;

fn run<P: SlhParam>(name: &str, n: usize) {
    let mut rng = ChaCha20Rng::from_seed([0xC7; 32]);
    let fixed = SigningKey::<P>::generate(&mut rng);
    let pool: Vec<SigningKey<P>> = (0..64).map(|_| SigningKey::<P>::generate(&mut rng)).collect();
    let mut i = 0usize;
    let r = measure(n, 0x5D5A, |class| {
        let sk = if class {
            i = (i + 1) % pool.len();
            &pool[i]
        } else {
            &fixed
        };
        black_box(sk.sign_deterministic(black_box(b"ct smoke"), b"").unwrap());
    });
    eprintln!(
        "{name:<12} sign: max|t| = {:>6.2}  median µs {:>8.1} / {:>8.1}  {}",
        r.max_abs_t,
        r.median_ns.0 / 1e3,
        r.median_ns.1 / 1e3,
        if r.looks_constant_time() { "ok" } else { "LEAK?" }
    );
}

#[test]
#[ignore = "timing — run manually (see module doc)"]
fn sign_timing_fixed_vs_random_key() {
    run::<SlhDsaSha2_128f>("SHA2-128f", 600);
    run::<SlhDsaShake128f>("SHAKE-128f", 200);
}
