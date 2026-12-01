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
//! # mask slot (2026-12)
//!
//! needle 방식은 "난수 byte 열" 만 찾는다. `ct_mask` 가 mask 자체를 `black_box` 에 넘기던 때에는 **마지막 조건
//! 1 bit** 가 0 / all-ones word 로 stack 에 남았는데 (값이 흔해서 needle 로는 못 찾는다), 이것은 차분으로 잡는다:
//! secret 의 마지막 bit 만 다른 두 입력으로 같은 함수를 같은 stack 깊이에서 실행하고, 두 snapshot 에서
//! **한쪽은 0, 다른 쪽은 all-ones 인 word** 를 센다 (`mask_slot_diffs`). 그런 word 는 secret bit 에서 만든 mask 의
//! 사본 말고는 생길 이유가 없다 (heap pointer · 반환 주소 · 길이는 0 / all-ones 가 아니다).
//!
//! 확인 (2026-12-01, x86-64, rustc 1.97): `ct_mask` 를 이전 구현 `black_box((cond as u64).wrapping_neg())` 으로
//! 되돌리면 `*_mask_slot` 테스트 5 개가 전부 실패한다 — 하위 사례별로 `signed_to_mod`, `Modulus::{add, sub, neg,
//! mul_shoup}`, `ntt_inverse` (seed 4/4), `ntt_forward` (seed 3/4), `CdtSampler::{sample_signed, sample_poly}`
//! (n = 64, 40, 1), `sample_ternary_hw` 모두 word 1 개씩 검출. 현재 구현 (`black_box(0) − cond`) 에서는 전부 0.
//! 양성 대조 (`positive_control_spilled_mask_is_found`) 는 이전 구현을 테스트 안에 그대로 둔 것이다.
//!
//! - release 전용: debug 빌드는 모든 임시값을 stack 에 spill 해 의미가 없다.
//! - 현재 stack pointer 아래를 읽는 것은 엄밀히는 정의되지 않은 동작 — 테스트 전용 진단이고 x86-64 / aarch64
//!   Linux 에서만 켠다 (직전에 `poison` 이 쓴 범위만 읽는다).
//! - RNG 는 byte 를 하나씩 `dest` 에 직접 쓰는 LCG — RNG 자신이 출력 block 의 사본을 stack 에 남기지 않는다
//!   (ChaCha 는 keystream block 을 자기 frame 에 둔다 → 거짓 양성).
#![cfg(all(not(debug_assertions), target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]

use std::hint::black_box;

use lattice_math::mod_arith::Modulus;
use lattice_math::ntt::{ntt_forward, ntt_inverse, NttTables};
use lattice_math::primes::{find_primitive_2n_root, SEAL_N4096_Q_PRIMES};
use lattice_math::sampler::{sample_cbd_signed, sample_ternary_hw, sample_ternary_uniform_signed, signed_to_mod, CdtSampler};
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

// ───────────────────────── mask slot (secret 1 bit) ─────────────────────────

const WORDS: usize = (DEPTH - SKIP) / 8;
const POISON_WORD: u64 = 0xEEEE_EEEE_EEEE_EEEE;

/// 현재 frame 바로 아래 `DEPTH − SKIP` bytes 를 8-byte word (stack slot 정렬) 로 `out` 에 복사한다.
/// `out` 은 미리 할당된 heap buffer — 여기서 할당하면 allocator 의 frame 이 보려는 영역을 덮는다.
#[inline(never)]
fn snapshot(out: &mut [u64]) {
    let here = 0u64;
    let top = (black_box(&here) as *const u64 as usize) & !7;
    let base = top - out.len() * 8;
    for (i, w) in out.iter_mut().enumerate() {
        // SAFETY: `scan` 과 같다 — 같은 thread 의 매핑된 stack 안, 직전에 `poison` 이 쓴 범위, 8-byte 정렬.
        *w = unsafe { std::ptr::read_volatile((base + 8 * i) as *const u64) };
    }
}

/// poison → (4 KiB 더 깊은 곳에서) `f(bit)` → snapshot. 두 번의 호출이 같은 주소 범위를 보도록 `inline(never)`.
#[inline(never)]
fn run_and_snapshot(f: &mut dyn FnMut(bool), bit: bool, out: &mut [u64]) {
    poison();
    deeper(|| f(bit));
    snapshot(out);
}

/// `f(false)` 와 `f(true)` 를 같은 stack 깊이에서 실행한 뒤, 두 snapshot 에서 **한쪽은 0 이고 다른 쪽은 all-ones**
/// 인 word 의 수 — secret bit 에서 만든 mask 가 stack 에 남았다는 표시. (둘째 값: 아직 poison 인 word 수.)
fn mask_slot_diffs(mut f: impl FnMut(bool)) -> (usize, usize) {
    let (mut s0, mut s1) = (vec![0u64; WORDS], vec![0u64; WORDS]);
    run_and_snapshot(&mut f, false, &mut s0);
    run_and_snapshot(&mut f, true, &mut s1);
    let diffs = s0.iter().zip(&s1).filter(|&(&a, &b)| (a == 0 && b == u64::MAX) || (a == u64::MAX && b == 0)).count();
    let untouched = s0.iter().zip(&s1).filter(|&(&a, &b)| a == POISON_WORD && b == POISON_WORD).count();
    (diffs, untouched)
}

fn assert_no_mask_slot(what: &str, f: impl FnMut(bool)) {
    let (diffs, untouched) = mask_slot_diffs(f);
    assert!(untouched > WORDS / 2, "{what}: scanner is not looking at the poisoned region");
    assert_eq!(diffs, 0, "{what}: a 0 / all-ones word that follows the last secret bit was left on the stack");
}

/// 양성 대조: 이전 `ct_mask` (mask 자체를 `black_box` 에 넘김) 는 차분 scanner 에 반드시 잡힌다.
#[test]
fn positive_control_spilled_mask_is_found() {
    #[inline(always)]
    fn old_ct_mask(cond: bool) -> u64 {
        black_box((cond as u64).wrapping_neg())
    }
    #[inline(never)]
    fn old_signed_to_mod_all(xs: &[i64], out: &mut [u64], q: u64) {
        for (o, &x) in out.iter_mut().zip(xs) {
            let v = (x as u64).wrapping_add(q);
            *o = v.wrapping_sub(q & old_ct_mask(v >= q));
        }
    }
    on_big_stack(|| {
        let mut xs = vec![3i64; 64];
        let mut out = vec![0u64; 64];
        let (diffs, untouched) = mask_slot_diffs(|bit| {
            xs[63] = if bit { 5 } else { -5 };
            old_signed_to_mod_all(black_box(&xs), &mut out, 12289);
            black_box(&out);
        });
        assert!(untouched > WORDS / 2, "scanner is not looking at the poisoned region");
        assert!(diffs >= 1, "positive control not detected — differential scanner broken");
    });
}

#[inline(never)]
fn signed_to_mod_all(xs: &[i64], out: &mut [u64], q: u64) {
    for (o, &x) in out.iter_mut().zip(xs) {
        *o = signed_to_mod(x, q);
    }
}

/// `signed_to_mod`: 마지막 오차 계수의 부호가 mask word 로 남지 않는다.
#[test]
fn signed_to_mod_leaves_no_mask_slot() {
    on_big_stack(|| {
        let mut xs = vec![3i64; 64];
        let mut out = vec![0u64; 64];
        assert_no_mask_slot("signed_to_mod", |bit| {
            xs[63] = if bit { 5 } else { -5 };
            signed_to_mod_all(black_box(&xs), &mut out, 12289);
            black_box(&out);
        });
    });
}

#[inline(never)]
fn add_all(m: &Modulus, a: &mut [u64], b: &[u64]) {
    for (x, &y) in a.iter_mut().zip(b) {
        *x = m.add(*x, y);
    }
}
#[inline(never)]
fn sub_all(m: &Modulus, a: &mut [u64], b: &[u64]) {
    for (x, &y) in a.iter_mut().zip(b) {
        *x = m.sub(*x, y);
    }
}
#[inline(never)]
fn neg_all(m: &Modulus, a: &mut [u64]) {
    for x in a.iter_mut() {
        *x = m.neg(*x);
    }
}
#[inline(never)]
fn mul_shoup_all(m: &Modulus, a: &mut [u64], w: u64, ws: u64) {
    for x in a.iter_mut() {
        *x = m.mul_shoup(*x, w, ws);
    }
}

/// `Modulus::{add, sub, neg, mul_shoup}`: 마지막 계수의 보정 여부 (`a + b ≥ q`, `a < b`, `a ≠ 0`, lazy 결과 ≥ q)
/// 가 mask word 로 남지 않는다.
#[test]
fn modulus_ops_leave_no_mask_slot() {
    on_big_stack(|| {
        let q = SEAL_N4096_Q_PRIMES[0];
        let m = Modulus::new(q);
        let b = vec![7u64; 64];
        let mut a = vec![0u64; 64];
        // add: a + 7 ≥ q ⇔ a = q − 1.
        assert_no_mask_slot("Modulus::add", |bit| {
            a.fill(1);
            a[63] = if bit { q - 1 } else { 1 };
            add_all(&m, black_box(&mut a), &b);
        });
        // sub: a < 7 ⇔ a = 1.
        assert_no_mask_slot("Modulus::sub", |bit| {
            a.fill(9);
            a[63] = if bit { 1 } else { 9 };
            sub_all(&m, black_box(&mut a), &b);
        });
        assert_no_mask_slot("Modulus::neg", |bit| {
            a.fill(9);
            a[63] = bit as u64;
            neg_all(&m, black_box(&mut a));
        });
        // mul_shoup (w = 1, w' = ⌊2^64/q⌋): x = q 이면 q̂ = ⌊q·w'/2^64⌋ = 0 → lazy 결과 = q (보정 필요),
        // x = 0 이면 lazy 결과 = 0 (보정 없음).
        let ws = m.shoup(1);
        assert_eq!(m.mul_shoup_lazy(q, 1, ws), q, "x = q must need the final correction");
        assert_no_mask_slot("Modulus::mul_shoup", |bit| {
            a.fill(9);
            a[63] = if bit { q } else { 0 };
            mul_shoup_all(&m, black_box(&mut a), 1, ws);
        });
    });
}

/// NTT: 입력 0 (모든 보정 mask = 0) 과 무작위 입력 (마지막 butterfly 의 보정 mask 가 절반쯤 all-ones) 사이에
/// mask word 차이가 없다 (seed 4 개).
#[test]
fn ntt_leaves_no_mask_slot() {
    on_big_stack(|| {
        let (n, q) = (64usize, SEAL_N4096_Q_PRIMES[0]);
        let tab = NttTables::build(n, q, find_primitive_2n_root(n, q));
        let mut buf = vec![0u64; n];
        for seed in 1..=4u64 {
            let mut x = seed;
            let random: Vec<u64> = (0..n)
                .map(|_| {
                    x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    (x >> 11) % q
                })
                .collect();
            assert_no_mask_slot("ntt_forward", |bit| {
                buf.fill(0);
                if bit {
                    buf.copy_from_slice(&random);
                }
                ntt_forward(black_box(&mut buf), &tab);
            });
            assert_no_mask_slot("ntt_inverse", |bit| {
                buf.fill(0);
                if bit {
                    buf.copy_from_slice(&random);
                }
                ntt_inverse(black_box(&mut buf), &tab);
            });
        }
    });
}

/// heap 의 byte 열을 그대로 내주는 RNG (자기 frame 에 사본을 두지 않는다).
struct BufferRng {
    data: Vec<u8>,
    pos: usize,
}

impl rand_core::CryptoRng for BufferRng {}

impl RngCore for BufferRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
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

/// CDT discrete Gaussian: **마지막 sample 의 부호 bit** 만 다른 두 난수열 — 부호 mask (`sample_signed`) 와
/// mod-q 변환의 mask (`sample_poly` → `signed_to_mod`) 가 stack 에 남지 않는다. finding 의 원래 사례.
#[test]
fn cdt_leaves_no_mask_slot() {
    on_big_stack(|| {
        let cdt = CdtSampler::he_standard();
        for n in [64usize, 40, 1] {
            let mut lcg = ByteLcg::new(0x5EED + n as u64);
            let mut data = vec![0u8; n * 17];
            lcg.fill_bytes(&mut data);
            // 마지막 sample 의 크기가 0 이면 부호가 값에 드러나지 않는다 → u 를 최댓값으로 (크기 = tail bound).
            let last = (n - 1) * 17;
            data[last..last + 16].fill(0xFF);
            let mut rng = BufferRng { data, pos: 0 };
            assert_no_mask_slot("CdtSampler::sample_signed", |bit| {
                rng.pos = 0;
                rng.data[last + 16] = bit as u8;
                let s = cdt.sample_signed(&mut rng, n);
                assert_eq!(s[n - 1], if bit { -44 } else { 44 });
                black_box(&s);
            });
            assert_no_mask_slot("CdtSampler::sample_poly", |bit| {
                rng.pos = 0;
                rng.data[last + 16] = bit as u8;
                let p = cdt.sample_poly(&mut rng, n, 12289);
                assert_eq!(p[n - 1], if bit { 12289 - 44 } else { 44 });
                black_box(&p);
            });
        }
    });
}

/// sparse ternary (`sample_ternary_hw`): 마지막 non-zero 위치의 부호 mask 가 남지 않는다. 난수열은 마지막
/// `next_u32` (= 마지막 부호) 의 bit 0 만 다르다.
#[test]
fn ternary_hw_leaves_no_mask_slot() {
    on_big_stack(|| {
        let (n, h, q) = (64usize, 16usize, 12289u64);
        // 먼저 한 번 돌려 소비한 byte 수를 센다 (위치 선택의 rejection 횟수는 난수열에 따라 다르다).
        let mut lcg = ByteLcg::new(0x7E47);
        let mut data = vec![0u8; 16 * 1024];
        lcg.fill_bytes(&mut data);
        let mut rng = BufferRng { data, pos: 0 };
        black_box(sample_ternary_hw(&mut rng, n, h, q));
        let last_sign = rng.pos - 4; // 마지막 `next_u32` (little-endian) 의 첫 byte = bit 0 을 가진 byte
        assert_no_mask_slot("sample_ternary_hw", |bit| {
            rng.pos = 0;
            rng.data[last_sign] = (rng.data[last_sign] & !1) | bit as u8;
            let s = sample_ternary_hw(&mut rng, n, h, q);
            assert_eq!(s.iter().filter(|&&c| c != 0).count(), h);
            black_box(&s);
        });
    });
}
