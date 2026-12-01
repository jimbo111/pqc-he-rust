//! Stack residue 회귀 테스트 — secret sampler 가 반환한 뒤, 그 함수가 쓰던 stack 영역에 **sample 을 그대로
//! 결정하는 난수 byte** 가 남아 있지 않은지 본다 (`slh-dsa/tests/stack_residue.rs` 와 같은 stack probe).
//!
//! 방법: ① 현재 frame 아래 256 KiB 를 0xEE 로 덮고 ② sampler 를 부른 뒤 ③ 같은 영역을 volatile read 로 훑어
//! needle (RNG 가 마지막으로 내준 byte 열) 을 찾는다. sampler 의 frame 은 이미 pop 되었으므로 발견되면
//! "지우지 않고 남긴" 사본이다.
//!
//! 수정 전: `sample_ternary_uniform_signed` 는 64-byte 난수 buffer 를 `buf.fill(0)` 으로 지웠는데, 직후
//! 반환되는 지역 변수에 대한 dead store 라 release 빌드에서 제거되어 마지막 64 byte (= 마지막 계수들을
//! 결정하는 값) 가 stack 에 남았다 (이 테스트로 실측: 4 needle 전부 hit). `zeroize` (volatile write) 로 수정.
//!
//! - release 전용: debug 빌드는 모든 임시값을 stack 에 spill 해 의미가 없다.
//! - 현재 stack pointer 아래를 읽는 것은 엄밀히는 정의되지 않은 동작 — 테스트 전용 진단이고 x86-64 / aarch64
//!   Linux 에서만 켠다 (직전에 `poison` 이 쓴 범위만 읽는다).
//! - RNG 는 byte 를 하나씩 `dest` 에 직접 쓰는 LCG — RNG 자신이 출력 block 의 사본을 stack 에 남기지 않는다
//!   (ChaCha 는 keystream block 을 자기 frame 에 둔다 → 거짓 양성).
#![cfg(all(not(debug_assertions), target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]

use std::hint::black_box;

use lattice_math::sampler::{sample_cbd_signed, sample_ternary_uniform_signed, CdtSampler};
use rand_core::RngCore;

const DEPTH: usize = 256 * 1024;
/// poison 영역의 바닥 쪽 여유 — scan frame 이 poison frame 보다 약간 깊을 수 있어 끝까지 읽지 않는다.
const SKIP: usize = 8192;

/// 현재 frame 아래 `DEPTH` bytes 를 0xEE 로 채운다.
#[inline(never)]
fn poison() {
    let mut b = [0u8; DEPTH];
    for x in b.iter_mut() {
        *x = 0xEE;
    }
    black_box(&mut b);
}

/// 현재 frame 바로 아래 `DEPTH − SKIP` bytes 에서 각 needle 의 출현 횟수와, 아직 0xEE 인 byte 수
/// (0 이면 scanner 가 엉뚱한 곳을 읽은 것).
#[inline(never)]
fn scan(needles: &[Vec<u8>]) -> (Vec<usize>, usize) {
    let here = 0u8;
    let top = black_box(&here) as *const u8 as usize;
    let len = DEPTH - SKIP;
    let base = top - len;
    let mut copy = vec![0u8; len];
    for (i, c) in copy.iter_mut().enumerate() {
        // SAFETY: 테스트 전용 진단 — 같은 thread 의 매핑된 stack (16 MiB 로 생성) 안, 직전에 `poison` 이
        // 실제로 썼던 주소 범위만 읽는다. 값의 의미는 가정하지 않는다.
        *c = unsafe { std::ptr::read_volatile((base + i) as *const u8) };
    }
    let untouched = copy.iter().filter(|&&b| b == 0xEE).count();
    let hits = needles.iter().map(|n| copy.windows(n.len()).filter(|w| *w == &n[..]).count()).collect();
    (hits, untouched)
}

/// `f` 를 4 KiB 더 깊은 frame 에서 실행 — `f` 가 남긴 것이 scan frame 자신의 지역 변수에 덮이지 않게.
#[inline(never)]
fn deeper<R>(f: impl FnOnce() -> R) -> R {
    let mut pad = [0xEEu8; 4096];
    black_box(&mut pad);
    let r = f();
    black_box(&mut pad);
    r
}

fn on_big_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new().stack_size(16 << 20).spawn(f).unwrap().join().unwrap();
}

/// byte 단위 LCG. 마지막 `fill_bytes` 호출이 쓴 byte 열을 heap (`last`) 에 기록한다 — needle 용.
struct ByteLcg {
    state: u64,
    last: Vec<u8>,
}

impl ByteLcg {
    fn new(seed: u64) -> Self {
        Self { state: seed, last: Vec::with_capacity(64) }
    }
    #[inline(always)]
    fn next_byte(&mut self) -> u8 {
        self.state = self.state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.state >> 56) as u8
    }
}

/// 테스트 전용 표시 — CDT sampler 는 `CryptoRng` 를 요구한다 (이 LCG 는 암호학적 RNG 가 아니다).
impl rand_core::CryptoRng for ByteLcg {}

impl RngCore for ByteLcg {
    fn next_u32(&mut self) -> u32 {
        (0..4).fold(0, |acc, _| (acc << 8) | self.next_byte() as u32)
    }
    fn next_u64(&mut self) -> u64 {
        (0..8).fold(0, |acc, _| (acc << 8) | self.next_byte() as u64)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.last.clear();
        for d in dest.iter_mut() {
            let b = self.next_byte();
            *d = b;
            self.last.push(b);
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

/// scanner 자체가 동작하는지 — 지우지 않는 함수는 반드시 잡혀야 한다 (양성 대조).
#[test]
fn positive_control_unzeroized_buffer_is_found() {
    #[inline(never)]
    fn leaky(rng: &mut ByteLcg) -> u8 {
        let mut b = [0u8; 64];
        rng.fill_bytes(&mut b);
        black_box(&mut b);
        b[3]
    }
    on_big_stack(|| {
        let mut rng = ByteLcg::new(1);
        poison();
        black_box(deeper(|| leaky(&mut rng)));
        let (hits, untouched) = scan(&[rng.last[..16].to_vec()]);
        assert!(untouched > DEPTH / 2, "scanner is not looking at the poisoned region");
        assert!(hits[0] >= 1, "positive control not detected — scanner broken");
    });
}

/// 균등 ternary: 마지막 64-byte 난수 block (16 byte 씩 4 조각) 이 stack 에 남지 않는다.
#[test]
fn ternary_uniform_leaves_no_random_bytes() {
    on_big_stack(|| {
        for (n, seed) in [(4096usize, 7u64), (1000, 8), (64, 9), (1, 10)] {
            let mut rng = ByteLcg::new(seed);
            poison();
            let s = deeper(|| sample_ternary_uniform_signed(&mut rng, n));
            let needles: Vec<Vec<u8>> = rng.last.chunks(16).map(<[u8]>::to_vec).collect();
            assert_eq!(needles.len(), 4, "sampler draws 64-byte blocks");
            let (hits, untouched) = scan(&needles);
            black_box(&s);
            assert!(untouched > DEPTH / 2);
            assert_eq!(hits, [0; 4], "n={n}: random bytes that determine the secret were left on the stack");
        }
    });
}

/// CBD: sample 하나를 결정하는 `⌈2η/8⌉` byte (η = 21 → 6 byte) 가 stack 에 남지 않는다.
#[test]
fn cbd_leaves_no_random_bytes() {
    on_big_stack(|| {
        for eta in [21usize, 32] {
            let mut rng = ByteLcg::new(0xC0FFEE + eta as u64);
            poison();
            let s = deeper(|| sample_cbd_signed(&mut rng, 4096, eta));
            let needle = rng.last.clone();
            assert_eq!(needle.len(), (2 * eta).div_ceil(8));
            let (hits, untouched) = scan(&[needle]);
            black_box(&s);
            assert!(untouched > DEPTH / 2);
            assert_eq!(hits, [0], "η={eta}: random bytes of the last sample were left on the stack");
        }
    });
}

/// CDT discrete Gaussian: 난수 buffer (sample 당 17 byte = 128-bit `u` + 부호 byte, 64 sample 씩) 와 그로부터
/// 읽은 `u` 가 stack 에 남지 않는다. needle = 마지막 `fill_bytes` 의 첫 · 마지막 sample 과 가운데 조각들의 `u`
/// (16 byte) — buffer 사본과, spill 된 `u` (little-endian 16 byte 로 같은 byte 열) 를 모두 잡는다.
#[test]
fn cdt_leaves_no_random_bytes() {
    on_big_stack(|| {
        let samplers = [CdtSampler::he_standard(), CdtSampler::try_with_tail_bound(16, 5, 20).unwrap()];
        for (i, cdt) in samplers.iter().enumerate() {
            // n = 4096 (64 sample chunk 로 나눠떨어짐), 1000 (마지막 chunk 40 sample), 1.
            for (n, seed) in [(4096usize, 21u64), (1000, 22), (1, 23)] {
                let mut rng = ByteLcg::new(seed + 100 * i as u64);
                poison();
                let s = deeper(|| cdt.sample_signed(&mut rng, n));
                let last_chunk = if n % 64 == 0 { 64 } else { n % 64 };
                assert_eq!(rng.last.len(), last_chunk * 17, "sampler draws 17 bytes per sample");
                let needles: Vec<Vec<u8>> =
                    rng.last.chunks(17).step_by((last_chunk / 4).max(1)).chain(rng.last.chunks(17).last()).map(|c| c[..16].to_vec()).collect();
                let (hits, untouched) = scan(&needles);
                black_box(&s);
                assert!(untouched > DEPTH / 2);
                assert!(hits.iter().all(|&h| h == 0), "n={n}: random bytes that determine the samples were left on the stack: {hits:?}");
                // mod-q 판: signed 중간 벡터는 heap (`Zeroizing`), 난수 buffer 는 같은 경로.
                let mut rng = ByteLcg::new(seed + 100 * i as u64 + 50);
                poison();
                let p = deeper(|| cdt.sample_poly(&mut rng, n, 12289));
                let needles: Vec<Vec<u8>> = rng.last.chunks(17).step_by((last_chunk / 4).max(1)).map(|c| c[..16].to_vec()).collect();
                let (hits, untouched) = scan(&needles);
                black_box(&p);
                assert!(untouched > DEPTH / 2);
                assert!(hits.iter().all(|&h| h == 0), "n={n}: sample_poly left random bytes on the stack: {hits:?}");
            }
        }
    });
}
