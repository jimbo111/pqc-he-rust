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
//!   x86-64 / aarch64 의 Linux 와 macOS 에서만 켠다 (직전에 `poison` 이 쓴 범위만 읽는다).
//! - needle 을 **byte 그대로** 찾는다. `sha2::compress256` software fallback 의 byte-swap 된 message
//!   schedule 같은 변형된 사본은 잡지 못한다 (SHA-NI 가 있으면 레지스터에만 있음).
//!
//! 수정 전 (RustCrypto hasher 객체): `prf_alone` 2 hit, `prf_msg` 의 HMAC midstate inner 1 + outer 1 hit,
//! `sign_sha2_128f` 1 hit (1697 B 아래). 수정 후: 모두 0.
#![cfg(all(not(debug_assertions), any(target_os = "linux", target_os = "macos"), any(target_arch = "x86_64", target_arch = "aarch64")))]

use std::hint::black_box;

use slh_dsa::adrs::Adrs;
use slh_dsa::hash::sha2::Sha2Hash;
use slh_dsa::hash::shake::ShakeHash;
use slh_dsa::hash::HashFns;
use slh_dsa::keys::SigningKey;
use slh_dsa::params::{SlhDsaSha2_128f, SlhDsaSha2_192f, SlhDsaShake128f, SlhDsaShake256f, SlhParam};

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
        // SHA-2 블록은 `ADRSc (22 B) ‖ SK.seed` — software SHA-256 의 message schedule 은 블록을 big-endian
        // u32 로 읽어 둔다. SK.seed[2..14] 가 word 6..9 에 정렬되므로 4 bytes 씩 뒤집힌 형태도 찾는다.
        let swapped: Vec<u8> = sk_seed[2..14].chunks(4).flat_map(|w| w.iter().rev().copied()).collect();
        let (hits, untouched) = scan(&[&sk_seed, &swapped]);
        black_box(out);
        assert!(untouched > DEPTH / 2);
        assert_eq!(hits, [0, 0], "{name}: [SK.seed, byte-swapped SK.seed words] left on the stack by PRF");
    }
    on_big_stack(|| {
        check::<Sha2Hash<16>>("SHA2 n=16");
        check::<Sha2Hash<24>>("SHA2 n=24");
        check::<Sha2Hash<32>>("SHA2 n=32");
        check::<ShakeHash<16>>("SHAKE n=16");
        check::<ShakeHash<32>>("SHAKE n=32");
    });
}

/// 4-way Keccak 의 lane 우선 state (`[[u64; 4]; 25]`) 에 들어간 모양: 8-byte lane 마다 4 번 반복.
/// (`PRF` 는 모든 way 가 같은 `SK.seed` 를 흡수한다 — byte 그대로의 needle 로는 이 사본을 찾지 못한다.)
fn broadcast_x4(secret: &[u8]) -> Vec<u8> {
    secret.chunks(8).flat_map(|lane| lane.repeat(4)).collect()
}

/// gap 5 (4-way Keccak): 묶음 PRF ([`HashFns::prf_many`] — WOTS+ secret 원소 35 / 67 개, FORS leaf 4 개) 뒤에
/// `SK.seed` 가 byte 그대로도, 4-way lane state 의 모양으로도 stack 에 남지 않는다.
///
/// 현재 구현에서 이 테스트는 **가드** 다 (zeroize 를 빼도 실패하지 않는 것을 확인했다): 입력 lane 은
/// permutation 이 제자리에서 덮어쓰므로 `SK.seed` 가 원래 모양으로 남는 곳이 없다. `SK.seed` 를 template 에
/// 미리 넣어 두는 식으로 구조를 바꾸면 (그 template 을 지우지 않는 한) 여기서 잡힌다.
#[test]
fn prf_many_leaves_no_sk_seed() {
    fn check<H: HashFns>(name: &str, count: usize) {
        let sk_seed = pattern(H::N, 0x51, 3, 0xA7);
        let ctx = H::ctx(&pattern(H::N, 0x77, 7, 0x42));
        let adrs: Vec<Adrs> = (0..count as u32)
            .map(|i| {
                let mut a = Adrs::new();
                a.set_chain_address(i);
                a
            })
            .collect();
        let mut out = vec![0u8; count * H::N];
        poison();
        deeper(|| H::prf_many(&ctx, black_box(&sk_seed), &adrs, &mut out));
        let wide = broadcast_x4(&sk_seed);
        let (hits, untouched) = scan(&[&sk_seed, &wide]);
        black_box(out);
        assert!(untouched > DEPTH / 2);
        assert_eq!(hits, [0, 0], "{name} ×{count}: [SK.seed, 4-way broadcast SK.seed] left on the stack by prf_many");
    }
    on_big_stack(|| {
        for count in [4, 35, 67] {
            check::<ShakeHash<16>>("SHAKE n=16", count);
            check::<ShakeHash<24>>("SHAKE n=24", count);
            check::<ShakeHash<32>>("SHAKE n=32", count);
            check::<Sha2Hash<16>>("SHA2 n=16", count);
            check::<Sha2Hash<32>>("SHA2 n=32", count);
        }
    });
}

/// `K' ⊕ pad` 한 블록을 흡수한 SHA-256 / SHA-512 state 를 메모리 표현 (native-endian word) 그대로.
fn hmac_midstates(key: &[u8], wide: bool) -> (Vec<u8>, Vec<u8>) {
    let mid = |pad: u8| -> Vec<u8> {
        if wide {
            let mut block = [pad; 128];
            key.iter().zip(block.iter_mut()).for_each(|(k, b)| *b ^= k);
            let mut st: [u64; 8] = [
                0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
                0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
            ];
            sha2::compress512(&mut st, &[block.into()]);
            st.iter().flat_map(|w| w.to_ne_bytes()).collect()
        } else {
            let mut block = [pad; 64];
            key.iter().zip(block.iter_mut()).for_each(|(k, b)| *b ^= k);
            let mut st: [u32; 8] =
                [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
            sha2::compress256(&mut st, &[block.into()]);
            st.iter().flat_map(|w| w.to_ne_bytes()).collect()
        }
    };
    (mid(0x36), mid(0x5c))
}

/// SLH-3: `PRF_msg` (SHA-2 = HMAC) 단독 호출 후 `SK.prf` 도, key 와 동등한 HMAC inner / outer midstate 도
/// stack 에 남지 않는다. (midstate 는 8 word 전체가 아니라 앞 16 bytes 만 일치해도 잡는다.)
#[test]
fn prf_msg_leaves_no_key_or_hmac_midstate() {
    fn check<H: HashFns>(name: &str, wide: bool) {
        let sk_prf = pattern(H::N, 0x3D, 5, 0x1B);
        let (inner, outer) = hmac_midstates(&sk_prf, wide);
        poison();
        let out = deeper(|| H::prf_msg(black_box(&sk_prf), &[1u8; 16], b"msg"));
        let (hits, untouched) = scan(&[&sk_prf, &inner[..16], &outer[..16]]);
        black_box(out);
        assert!(untouched > DEPTH / 2);
        assert_eq!(hits, [0, 0, 0], "{name}: PRF_msg left [SK.prf, HMAC inner midstate, outer midstate] on the stack");
    }
    on_big_stack(|| {
        check::<Sha2Hash<16>>("SHA2 n=16 (HMAC-SHA-256)", false);
        check::<Sha2Hash<24>>("SHA2 n=24 (HMAC-SHA-512)", true);
        check::<Sha2Hash<32>>("SHA2 n=32 (HMAC-SHA-512)", true);
        check::<ShakeHash<16>>("SHAKE n=16", false);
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
        // 넷째 needle: 4-way Keccak lane state 에 들어간 모양의 SK.seed (SHAKE 의 묶음 PRF, gap 5).
        let wide = broadcast_x4(&sk_seed);
        let needles: [&[u8]; 4] = [&sk_seed, &sk_prf, &opt, &wide];

        poison();
        let sk = deeper(|| SigningKey::<P>::from_seeds(&sk_seed, &sk_prf, &pk_seed).unwrap());
        let (hits, untouched) = scan(&needles);
        assert!(untouched > DEPTH / 2);
        assert_eq!(hits, [0, 0, 0, 0], "{name}: keygen left [SK.seed, SK.prf, opt_rand, SK.seed ×4-way] on the stack");

        poison();
        let sig = deeper(|| sk.sign_with_randomness(b"probe message", b"ctx", &opt).unwrap());
        let (hits, untouched) = scan(&needles);
        black_box(sig);
        assert!(untouched > DEPTH / 4);
        assert_eq!(hits, [0, 0, 0, 0], "{name}: sign left [SK.seed, SK.prf, opt_rand, SK.seed ×4-way] on the stack");
    }
    on_big_stack(|| {
        check::<SlhDsaSha2_128f>("SHA2-128f");
        check::<SlhDsaSha2_192f>("SHA2-192f");
        check::<SlhDsaShake128f>("SHAKE-128f");
        check::<SlhDsaShake256f>("SHAKE-256f");
    });
}

/// Occurrences of each 8-byte lane of each `N`-byte value (a Keccak lane spilled by the permutation is
/// an aligned 8-byte copy; the full value never sits contiguously in the permutation's frame).
fn lane_hits(values: &[u8]) -> (usize, usize) {
    let lanes: Vec<&[u8]> = values.chunks_exact(8).collect();
    let (hits, untouched) = scan(&lanes);
    (hits.iter().sum(), untouched)
}

/// The PRF output is a WOTS+ secret chain start / FORS secret leaf. On the scalar SHAKE path
/// `keccak::f1600` leaves output lanes in its own frame; the callers scrub it. The outputs live on the
/// heap here, so any hit is a leftover copy. Before the scrub: 1 lane (n = 16) or 2 lanes (n = 24 / 32)
/// per call on aarch64.
#[test]
fn prf_output_is_not_left_on_stack() {
    fn check<H: HashFns>(name: &str) {
        let sk_seed = pattern(H::N, 0x51, 3, 0xA7);
        let ctx = H::ctx(&pattern(H::N, 0x77, 7, 0x42));
        let adrs: Vec<Adrs> = (0..35u32)
            .map(|i| {
                let mut a = Adrs::new();
                a.set_chain_address(i);
                a
            })
            .collect();

        let mut out = vec![0u8; H::N];
        poison();
        deeper(|| H::prf_into(&ctx, black_box(&sk_seed), &adrs[1], &mut out));
        let (hits, untouched) = lane_hits(&out);
        assert!(untouched > DEPTH / 2);
        assert_eq!(hits, 0, "{name}: prf_into left PRF output lanes on the stack");

        poison();
        let out = deeper(|| H::prf(&ctx, black_box(&sk_seed), &adrs[2]));
        let (hits, untouched) = lane_hits(&out);
        assert!(untouched > DEPTH / 2);
        assert_eq!(hits, 0, "{name}: prf left PRF output lanes on the stack");

        for count in [1, 2, 4, 35] {
            let mut out = vec![0u8; count * H::N];
            poison();
            deeper(|| H::prf_many(&ctx, black_box(&sk_seed), &adrs[..count], &mut out));
            let (hits, untouched) = lane_hits(&out);
            assert!(untouched > DEPTH / 2);
            assert_eq!(hits, 0, "{name} ×{count}: prf_many left PRF output lanes on the stack");
        }
    }
    on_big_stack(|| {
        check::<ShakeHash<16>>("SHAKE n=16");
        check::<ShakeHash<24>>("SHAKE n=24");
        check::<ShakeHash<32>>("SHAKE n=32");
        check::<Sha2Hash<16>>("SHA2 n=16");
        check::<Sha2Hash<24>>("SHA2 n=24");
        check::<Sha2Hash<32>>("SHA2 n=32");
    });
}

/// WOTS+ chain intermediates (`F^k(x)` for `k` below the signed digit) let a forger sign a smaller
/// digit. After a chain only its end value (public) may remain anywhere.
#[test]
fn chain_intermediates_are_not_left_on_stack() {
    fn check<H: HashFns>(name: &str) {
        let ctx = H::ctx(&pattern(H::N, 0x77, 7, 0x42));
        let adrs = Adrs::new();
        let x0 = pattern(H::N, 0x51, 3, 0xA7);
        // Intermediates F^0 .. F^8 of a 9-step chain (the end value F^9 is not included).
        let mut inter = Vec::new();
        let mut x = x0.clone();
        for j in 0..9u32 {
            inter.extend_from_slice(&x);
            H::chain_inplace(&ctx, &adrs, &mut x, j, 1);
        }
        let mut buf = x0.clone();
        poison();
        deeper(|| H::chain_inplace(&ctx, &adrs, black_box(&mut buf), 0, 9));
        let (hits, untouched) = lane_hits(&inter);
        assert!(untouched > DEPTH / 2);
        assert_eq!(buf, x);
        assert_eq!(hits, 0, "{name}: chain_inplace left intermediate chain values on the stack");

        let mut bufs = x0.repeat(5);
        let many = vec![adrs; 5];
        poison();
        deeper(|| H::chains_inplace(&ctx, &many, black_box(&mut bufs), &[0; 5], &[9; 5]));
        let (hits, untouched) = lane_hits(&inter);
        assert!(untouched > DEPTH / 2);
        assert_eq!(hits, 0, "{name}: chains_inplace left intermediate chain values on the stack");
    }
    on_big_stack(|| {
        check::<ShakeHash<16>>("SHAKE n=16");
        check::<ShakeHash<32>>("SHAKE n=32");
        check::<Sha2Hash<16>>("SHA2 n=16");
        check::<Sha2Hash<32>>("SHA2 n=32");
    });
}
