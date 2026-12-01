//! SHAKE 변종 keygen / sign / verify timing (수동 측정용, Criterion 없음) — `dir/perf-notes.md` 의 SLH-DSA 표.
//!
//! ```text
//! cargo test -p slh-dsa --release --test perf_shake -- --ignored --nocapture
//! RUSTFLAGS="-C target-cpu=x86-64-v3" cargo test -p slh-dsa --release --test perf_shake -- --ignored --nocapture
//! PERF_SHAKE_S=1 …   # 128s 포함 (느림)
//! PERF_SHAKE_SHA2=1 … # 대조군: SHA2-128f / 256f (4-way Keccak 과 무관 — 바뀌지 않아야 한다)
//! ```
//!
//! - `sign` = [`slh_dsa::hazmat::slh_sign_internal`] (deterministic, 자체 검증 없음) — 서명 자체의 비용.
//!   타입 API (`SigningKey::sign`) 는 여기에 verify 1 회가 더해진다.
//! - 각 연산을 `REPS` 회 재서 **중앙값** 을 출력. 마지막 줄의 hash 는 모든 서명 / 공개키의 XOR-fold —
//!   두 빌드 (기준 / 새 코드) 의 출력이 같은지 한눈에 대조할 수 있다.
//! - 다른 작업이 같은 머신을 쓰면 절대값은 흔들린다. 기준 binary 와 번갈아 실행해 비율을 볼 것.

use std::hint::black_box;
use std::time::Instant;

use slh_dsa::hazmat::{slh_keygen_internal, slh_sign_internal, slh_verify_internal};
use slh_dsa::params::{
    SlhDsaSha2_128f, SlhDsaSha2_256f, SlhDsaShake128f, SlhDsaShake128s, SlhDsaShake192f, SlhDsaShake256f, SlhParam,
};

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

/// FNV-1a — 출력 대조용 (암호학적 의미 없음).
fn fnv(acc: u64, data: &[u8]) -> u64 {
    data.iter().fold(acc, |h, &b| (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01B3))
}

fn run<P: SlhParam>(name: &str, reps: usize) -> u64 {
    let n = P::N;
    let sk_seed: Vec<u8> = (0..n as u8).map(|i| i.wrapping_mul(7) ^ 0x31).collect();
    let sk_prf: Vec<u8> = (0..n as u8).map(|i| i.wrapping_mul(11) ^ 0x52).collect();
    let pk_seed: Vec<u8> = (0..n as u8).map(|i| i.wrapping_mul(13) ^ 0x73).collect();
    let msg = b"perf_shake: SLH-DSA SHAKE timing message";

    let (mut kg, mut sg, mut vf) = (Vec::new(), Vec::new(), Vec::new());
    let mut digest = 0xCBF2_9CE4_8422_2325u64;
    for r in 0..reps {
        let t = Instant::now();
        let (sk, pk) = slh_keygen_internal::<P::Hash, P>(black_box(&sk_seed), &sk_prf, &pk_seed);
        kg.push(t.elapsed().as_secs_f64() * 1e3);
        let pk_root = &pk[n..];

        let t = Instant::now();
        let sig = slh_sign_internal::<P::Hash, P>(black_box(msg), &sk_seed, &sk_prf, &pk_seed, pk_root, None);
        sg.push(t.elapsed().as_secs_f64() * 1e3);

        let t = Instant::now();
        let ok = slh_verify_internal::<P::Hash, P>(black_box(msg), &sig, &pk_seed, pk_root);
        vf.push(t.elapsed().as_secs_f64() * 1e3);
        assert!(ok, "{name}: self-verify");
        if r == 0 {
            digest = fnv(fnv(fnv(digest, &sk), &pk), &sig);
        }
    }
    println!(
        "{name:10} keygen {:9.3} ms   sign {:9.3} ms   verify {:8.3} ms   (median of {reps})",
        median(kg),
        median(sg),
        median(vf)
    );
    digest
}

#[test]
#[ignore = "timing — run manually (see module doc)"]
fn shake_sign_verify_timing() {
    let mut d = 0u64;
    d ^= run::<SlhDsaShake128f>("SHAKE-128f", 21);
    d ^= run::<SlhDsaShake192f>("SHAKE-192f", 15).rotate_left(1);
    d ^= run::<SlhDsaShake256f>("SHAKE-256f", 11).rotate_left(2);
    if std::env::var_os("PERF_SHAKE_S").is_some() {
        d ^= run::<SlhDsaShake128s>("SHAKE-128s", 3).rotate_left(3);
    }
    if std::env::var_os("PERF_SHAKE_SHA2").is_some() {
        d ^= run::<SlhDsaSha2_128f>("SHA2-128f", 21).rotate_left(4);
        d ^= run::<SlhDsaSha2_256f>("SHA2-256f", 11).rotate_left(5);
    }
    println!("output digest {d:016x}");
}
