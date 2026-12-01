//! Stack residue 회귀 테스트 (audit SLH-1 / SLH-3) — secret 을 다루는 함수가 반환한 뒤, 그 함수가 쓰던
//! stack 영역에 secret (또는 key-equivalent 값) 이 **그대로** 남아 있지 않은지 본다.
//!
//! 방법 (audit 의 stack probe 와 같다): ① 현재 frame 아래 512 KiB 를 0xEE 로 덮고 ② 대상 함수를 부른 뒤
//! ③ 같은 영역을 volatile read 로 훑어 needle 을 찾는다. 대상 함수의 frame 은 이미 pop 되었으므로
//! 발견되면 "지우지 않고 남긴" 사본이다.
//!
//! - release 빌드 전용 (`debug_assertions` 가 없을 때만 실행): debug 빌드는 모든 임시값·intrinsic 인자를
//!   stack 에 spill 하고 의존 crate (`sha2`) 내부도 그렇게 컴파일되어 의미가 없다.
//! - 현재 stack pointer 아래를 읽는 것은 엄밀히는 정의되지 않은 동작이다 — 테스트 전용 진단이고,
//!   x86-64 / aarch64 Linux 에서만 켠다 (직전에 `poison` 이 쓴 범위만 읽는다).
//! - needle 을 **byte 그대로** 찾는다. `sha2::compress256` software fallback 의 byte-swap 된 message
//!   schedule 같은 변형된 사본은 잡지 못한다 (SHA-NI 가 있으면 레지스터에만 있음).
//!
//! 수정 전 (RustCrypto hasher 객체): `prf_alone` 2 hit, `hmac_midstates` inner 1 + outer 1 hit,
//! `sign_sha2_128f` 1 hit (1697 B 아래). 수정 후: 모두 0.
#![cfg(all(not(debug_assertions), target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]

use std::hint::black_box;

use slh_dsa::adrs::Adrs;
use slh_dsa::hash::sha2::Sha2Hash;
use slh_dsa::hash::shake::ShakeHash;
use slh_dsa::hash::HashFns;
use slh_dsa::keys::SigningKey;
use slh_dsa::params::{SlhDsaSha2_128f, SlhDsaSha2_192f, SlhDsaShake128f, SlhParam};

const DEPTH: usize = 512 * 1024;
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

/// 현재 frame (의 지역 변수 `here`) 바로 아래 `DEPTH − SKIP` bytes 에서 각 needle 의 출현 횟수. 두 번째 값 = 아직 0xEE 인 byte 수
/// (0 이면 scanner 가 엉뚱한 곳을 읽은 것).
#[inline(never)]
fn scan(needles: &[&[u8]]) -> (Vec<usize>, usize) {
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
    let hits = needles.iter().map(|n| copy.windows(n.len()).filter(|w| w == n).count()).collect();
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

/// 16 MiB stack 의 새 thread 에서 `f` 실행 (main test thread 의 2 MiB 로는 512 KiB poison 이 빠듯하다).
fn on_big_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new().stack_size(16 << 20).spawn(f).unwrap().join().unwrap();
}

fn pattern(n: usize, mul: u8, add: u8, xor: u8) -> Vec<u8> {
    (0..n).map(|i| mul.wrapping_mul(i as u8 + add) ^ xor).collect()
}

/// scanner 자체가 동작하는지 — 지우지 않는 함수는 반드시 잡혀야 한다 (양성 대조).
#[test]
fn positive_control_unzeroized_buffer_is_found() {
    #[inline(never)]
    fn leaky(secret: &[u8]) -> u8 {
        let mut b = [0u8; 256];
        b[100..100 + secret.len()].copy_from_slice(secret);
        black_box(&mut b);
        b[3]
    }
    on_big_stack(|| {
        let secret = pattern(16, 0x51, 3, 0xA7);
        poison();
        black_box(deeper(|| leaky(black_box(&secret))));
        let (hits, untouched) = scan(&[&secret]);
        assert!(untouched > DEPTH / 2, "scanner is not looking at the poisoned region");
        assert!(hits[0] >= 1, "positive control not detected — scanner broken");
    });
}

/// SLH-1: `PRF(PK.seed, SK.seed, ADRS)` 단독 호출 후 `SK.seed` 가 stack 에 남지 않는다.
#[test]
fn prf_alone_leaves_no_sk_seed() {
    fn check<H: HashFns>(name: &str) {
        let sk_seed = pattern(H::N, 0x51, 3, 0xA7);
        let ctx = H::ctx(&pattern(H::N, 0x77, 7, 0x42));
        poison();
        let out = deeper(|| H::prf(&ctx, black_box(&sk_seed), &Adrs::new()));
        let (hits, untouched) = scan(&[&sk_seed]);
        black_box(out);
        assert!(untouched > DEPTH / 2);
        assert_eq!(hits[0], 0, "{name}: SK.seed left on the stack by PRF");
    }
    on_big_stack(|| {
        check::<Sha2Hash<16>>("SHA2 n=16");
        check::<Sha2Hash<24>>("SHA2 n=24");
        check::<Sha2Hash<32>>("SHA2 n=32");
        check::<ShakeHash<16>>("SHAKE n=16");
        check::<ShakeHash<32>>("SHAKE n=32");
    });
}

/// SLH-1: 타입 API 로 keygen + 서명 (자체 검증 포함) 한 뒤 `SK.seed` / `SK.prf` / `opt_rand` 가
/// stack 에 남지 않는다.
#[test]
fn keygen_and_sign_leave_no_seed_on_stack() {
    fn check<P: SlhParam>(name: &str) {
        let n = P::N;
        let sk_seed = pattern(n, 0x51, 3, 0xA7);
        let sk_prf = pattern(n, 0x3D, 5, 0x1B);
        let pk_seed = pattern(n, 0x77, 7, 0x42);
        let opt = pattern(n, 0x2F, 11, 0x99);
        let needles: [&[u8]; 3] = [&sk_seed, &sk_prf, &opt];

        poison();
        let sk = deeper(|| SigningKey::<P>::from_seeds(&sk_seed, &sk_prf, &pk_seed).unwrap());
        let (hits, untouched) = scan(&needles);
        assert!(untouched > DEPTH / 2);
        assert_eq!(hits, [0, 0, 0], "{name}: keygen left [SK.seed, SK.prf, opt_rand] on the stack");

        poison();
        let sig = deeper(|| sk.sign_with_randomness(b"probe message", b"ctx", &opt).unwrap());
        let (hits, untouched) = scan(&needles);
        black_box(sig);
        assert!(untouched > DEPTH / 4);
        assert_eq!(hits, [0, 0, 0], "{name}: sign left [SK.seed, SK.prf, opt_rand] on the stack");
    }
    on_big_stack(|| {
        check::<SlhDsaSha2_128f>("SHA2-128f");
        check::<SlhDsaSha2_192f>("SHA2-192f");
        check::<SlhDsaShake128f>("SHAKE-128f");
    });
}
