//! 서명 / 검증 내부 경로가 heap 을 쓰지 않는지 — counting allocator 로 실측.
//!
//! `*_into` 계층 (WOTS+ / FORS / XMSS / HT) 은 결과를 호출자 버퍼에 직접 쓰고 중간값은 stack 에 둔다
//! (`wots` 모듈 doc 의 버퍼 규율). 이전에는 `msg_to_chain_digits` (WOTS+ 호출마다 `Vec` 2 개 + 재할당) 와
//! `fors_msg_to_indices` (`Vec<u32>`) 가 그 규율의 예외였다 — SHAKE-128f 서명 한 번에 heap 할당이 134 회,
//! 검증 한 번에 68 회였다 (실측). 지금은 0 이어야 하고, 최상위 `slh_*_internal` 은 아래에 적은 `Vec` 만 만든다.
//!
//! allocator 는 thread-local counter 를 쓴다 — 다른 테스트 thread / harness 의 할당이 섞이지 않는다.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use slh_dsa::adrs::{Adrs, AdrsType};
use slh_dsa::hazmat::fors::{fors_pk_from_sig_into, fors_sign_into};
use slh_dsa::hash::HashFns;
use slh_dsa::hazmat::{slh_keygen_internal, slh_sign_internal, slh_verify_internal, split_sk, SkParts};
use slh_dsa::hazmat::ht::{ht_sign_into, ht_verify};
use slh_dsa::params::*;
use slh_dsa::hazmat::wots::{wots_pk_from_sig_into, wots_pkgen_into, wots_sign_into};

thread_local! {
    // const 초기화 + Drop 없음 → TLS 접근 자체가 할당하지 않는다 (allocator 안에서 안전).
    static ALLOCS: Cell<u64> = const { Cell::new(0) };
}

struct Counting;

// SAFETY: 모든 호출을 `System` 에 그대로 위임한다. 추가 동작은 thread-local 정수 증가뿐.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.with(|c| c.set(c.get() + 1));
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCS.with(|c| c.set(c.get() + 1));
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// `f` 가 이 thread 에서 일으킨 heap 할당 (alloc + realloc) 횟수.
fn allocs_in<T>(f: impl FnOnce() -> T) -> (T, u64) {
    let before = ALLOCS.with(Cell::get);
    let r = f();
    (r, ALLOCS.with(Cell::get) - before)
}

fn check<P: SlhParam>() {
    let name = core::any::type_name::<P>();
    let n = P::N;
    let (seed_a, seed_b, seed_c) = (vec![0x11u8; n], vec![0x22u8; n], vec![0x33u8; n]);
    let (sk, _pk) = slh_keygen_internal::<P::Hash, P>(&seed_a, &seed_b, &seed_c);
    let SkParts { sk_seed, sk_prf, pk_seed, pk_root } = split_sk::<P>(&sk).expect("4N-byte SK");
    let ctx = <P::Hash as HashFns>::ctx(pk_seed);
    let msg_n = vec![0xA7u8; n];

    // 버퍼는 측정 구간 밖에서 미리 잡는다.
    let mut node = vec![0u8; n];
    let mut wots_sig = vec![0u8; P::LEN * n];
    let mut fors_sig = vec![0u8; P::K * (P::A + 1) * n];
    let mut ht_sig = vec![0u8; P::D * (P::LEN + P::HP) * n];
    let md = vec![0x5Cu8; (P::K * P::A).div_ceil(8)];

    let mut wots_adrs = Adrs::new();
    wots_adrs.set_type_and_clear(AdrsType::WotsHash);
    wots_adrs.set_keypair_address(3);
    let mut fors_adrs = Adrs::new();
    fors_adrs.set_type_and_clear(AdrsType::ForsTree);
    fors_adrs.set_keypair_address(1);

    // --- WOTS+ ---
    let ((), a) = allocs_in(|| wots_pkgen_into::<P::Hash, P>(sk_seed, &ctx, &wots_adrs, &mut node));
    assert_eq!(a, 0, "{name}: wots_pkgen_into allocated");
    let wots_pk = node.clone();
    let ((), a) = allocs_in(|| wots_sign_into::<P::Hash, P>(&msg_n, sk_seed, &ctx, &wots_adrs, &mut wots_sig));
    assert_eq!(a, 0, "{name}: wots_sign_into allocated");
    let ((), a) = allocs_in(|| wots_pk_from_sig_into::<P::Hash, P>(&wots_sig, &msg_n, &ctx, &wots_adrs, &mut node));
    assert_eq!(a, 0, "{name}: wots_pk_from_sig_into allocated");
    assert_eq!(node, wots_pk, "{name}: WOTS+ pk recovered from signature");

    // --- FORS ---
    let ((), a) = allocs_in(|| fors_sign_into::<P::Hash, P>(&md, sk_seed, &ctx, &fors_adrs, &mut fors_sig));
    assert_eq!(a, 0, "{name}: fors_sign_into allocated");
    let ((), a) = allocs_in(|| fors_pk_from_sig_into::<P::Hash, P>(&fors_sig, &md, &ctx, &fors_adrs, &mut node));
    assert_eq!(a, 0, "{name}: fors_pk_from_sig_into allocated");

    // --- hypertree (XMSS 포함) ---
    let fors_pk = node.clone();
    let ((), a) = allocs_in(|| ht_sign_into::<P::Hash, P>(&fors_pk, sk_seed, &ctx, 5, 1, &mut ht_sig));
    assert_eq!(a, 0, "{name}: ht_sign_into allocated");
    let (ok, a) = allocs_in(|| ht_verify::<P::Hash, P>(&fors_pk, &ht_sig, &ctx, 5, 1, pk_root));
    assert!(ok, "{name}: ht_verify");
    assert_eq!(a, 0, "{name}: ht_verify allocated");

    // --- 최상위: 문서화된 `Vec` 만 ---
    // sign = 서명 버퍼 1 + PRF_msg 출력 1 + H_msg digest (SHA-2 는 MGF1 출력 1 개, SHAKE 는 squeeze 1 개).
    let msg = b"allocation count probe";
    let (sig, a) = allocs_in(|| slh_sign_internal::<P::Hash, P>(msg, sk_seed, sk_prf, pk_seed, pk_root, None));
    assert!(a <= 3, "{name}: slh_sign_internal made {a} heap allocations (expected ≤ 3: sig, R, digest)");
    // verify = H_msg digest 1.
    let (ok, a) = allocs_in(|| slh_verify_internal::<P::Hash, P>(msg, &sig, pk_seed, pk_root));
    assert!(ok, "{name}: verify");
    assert!(a <= 1, "{name}: slh_verify_internal made {a} heap allocations (expected ≤ 1: digest)");
}

/// 양성 대조 — counter 가 실제로 `Vec` 할당과 재할당을 센다.
#[test]
fn counting_allocator_sees_allocations() {
    let (v, a) = allocs_in(|| std::hint::black_box(vec![0u8; 64]));
    assert_eq!(a, 1);
    let (_, a) = allocs_in(move || {
        let mut v = v;
        v.reserve_exact(4096);
        std::hint::black_box(&v);
    });
    assert_eq!(a, 1, "realloc counted");
}

#[test]
fn sign_and_verify_layers_do_not_allocate_fast_variants() {
    check::<SlhDsaShake128f>();
    check::<SlhDsaShake192f>();
    check::<SlhDsaShake256f>();
    check::<SlhDsaSha2_128f>();
    check::<SlhDsaSha2_192f>();
    check::<SlhDsaSha2_256f>();
}

/// `s` 변종은 K / A / LEN 조합이 다르다 (stack 버퍼 경계). keygen + sign 이 느려 debug 에선 건너뛴다.
#[test]
#[cfg_attr(debug_assertions, ignore = "slow s variant in debug builds: run with --release")]
fn sign_and_verify_layers_do_not_allocate_small_variants() {
    check::<SlhDsaShake128s>();
    check::<SlhDsaSha2_192s>();
    check::<SlhDsaSha2_256s>();
}
