//! Heap residue 회귀 테스트 (audit SLH-2) — verify-before-release 가 [`Error::FaultDetected`] 로 서명을
//! 폐기할 때, 그 (잘못된) 서명의 어떤 원소도 **해제된 heap 블록**에 남지 않아야 한다.
//!
//! 잘못된 서명은 같은 WOTS+ / FORS 키로 "다른 메시지" 에 서명한 값을 담을 수 있어 (grafting 공격의 재료),
//! 밖으로 내보내지 않는 것만큼 메모리에 흘리지 않는 것도 중요하다. 수정 전에는 `fors_sign` / `wots_sign` /
//! `xmss_sign` / `ht_sign` 이 각자 `Vec` 을 만들어 위로 복사했고, 마지막 `sig` 만 zeroize 되어 중간 `Vec` 들이
//! 서명 bytes 를 담은 채 free 되었다 (allocator probe: 원소마다 2–4 개 블록).
//! 이제 모든 층이 최종 서명 버퍼의 sub-slice 에 직접 쓰므로 `sig.zeroize()` 하나가 전부를 덮는다.
//!
//! 방법: `#[global_allocator]` 가 `dealloc` 시점에 블록 내용을 훑어, 미리 등록한 needle (잘못된 서명의
//! **모든** N-byte 원소 — R, FORS sk / auth path, WOTS+ 원소, XMSS auth path) 의 앞 16 bytes 가 있는지 센다.
//! 잘못된 서명 자체는 저수준 서명 함수 (자체 검증 없음) 로 미리 계산해 둔다 — deterministic 이라 같은 bytes.
//!
//! 수정 전: SHAKE-128f 에서 수천 hit. 수정 후: 0 (양성 대조: 서명 사본을 그냥 drop 하면 hit).

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};

use slh_dsa::hazmat::{slh_sign, split_sk, SkParts};
use slh_dsa::keys::{Error, SigningKey};
use slh_dsa::params::{SlhDsaSha2_128f, SlhDsaSha2_192f, SlhDsaShake128f, SlhParam};

const CAP: usize = 4096;
/// needle 의 bytes 0..8 (정렬됨) / bytes 8..16 — atomics 라 allocator 안에서 lock·할당 없이 읽는다.
static KEY: [AtomicU64; CAP] = [const { AtomicU64::new(0) }; CAP];
static REST: [AtomicU64; CAP] = [const { AtomicU64::new(0) }; CAP];
static COUNT: AtomicUsize = AtomicUsize::new(0);
static ARMED: AtomicBool = AtomicBool::new(false);
/// needle 을 담은 채 free 된 블록 수 / armed 상태에서 검사한 블록 수.
static HIT_BLOCKS: AtomicUsize = AtomicUsize::new(0);
static SCANNED_BLOCKS: AtomicUsize = AtomicUsize::new(0);

fn contains_needle(block: &[u8]) -> bool {
    let count = COUNT.load(Relaxed);
    block.windows(16).any(|w| {
        let key = u64::from_le_bytes(w[..8].try_into().unwrap());
        let rest = u64::from_le_bytes(w[8..].try_into().unwrap());
        // 정렬된 KEY 에서 lower bound, 같은 key 가 이어지는 동안 REST 비교.
        let (mut lo, mut hi) = (0, count);
        while lo < hi {
            let mid = (lo + hi) / 2;
            if KEY[mid].load(Relaxed) < key {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        (lo..count).take_while(|&i| KEY[i].load(Relaxed) == key).any(|i| REST[i].load(Relaxed) == rest)
    })
}

struct ScanningAllocator;

// SAFETY: 모든 호출을 `System` 에 그대로 위임한다. `dealloc` 은 해제 직전의 (아직 유효한) 블록을 읽기만
// 한다 — 초기화되지 않은 byte 를 읽을 수 있으나 테스트 전용 진단이다. `realloc` 은 override 하지 않아
// 기본 구현 (alloc + copy + dealloc) 이 쓰이므로 옮겨지는 옛 블록도 검사된다.
unsafe impl GlobalAlloc for ScanningAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ARMED.load(Relaxed) {
            SCANNED_BLOCKS.fetch_add(1, Relaxed);
            if contains_needle(std::slice::from_raw_parts(ptr, layout.size())) {
                HIT_BLOCKS.fetch_add(1, Relaxed);
            }
        }
        System.dealloc(ptr, layout)
    }
}

#[global_allocator]
static GLOBAL: ScanningAllocator = ScanningAllocator;

/// `sig` 의 모든 N-byte 원소를 needle 로 등록 (앞 16 bytes).
fn set_needles(sig: &[u8], n: usize) {
    let mut pairs: Vec<(u64, u64)> = sig
        .chunks_exact(n)
        .map(|e| (u64::from_le_bytes(e[..8].try_into().unwrap()), u64::from_le_bytes(e[8..16].try_into().unwrap())))
        .collect();
    pairs.sort_unstable();
    assert!(pairs.len() <= CAP);
    for (i, (k, r)) in pairs.iter().enumerate() {
        KEY[i].store(*k, Relaxed);
        REST[i].store(*r, Relaxed);
    }
    COUNT.store(pairs.len(), Relaxed);
}

/// armed 상태로 `f` 실행 → (needle 을 담고 free 된 블록 수, 검사한 블록 수).
fn armed<R>(f: impl FnOnce() -> R) -> (R, usize, usize) {
    HIT_BLOCKS.store(0, Relaxed);
    SCANNED_BLOCKS.store(0, Relaxed);
    ARMED.store(true, Relaxed);
    let r = f();
    ARMED.store(false, Relaxed);
    (r, HIT_BLOCKS.load(Relaxed), SCANNED_BLOCKS.load(Relaxed))
}

fn check<P: SlhParam>(name: &str) {
    let n = P::N;
    let honest = SigningKey::<P>::from_seeds(&vec![0x11; n], &vec![0x22; n], &vec![0x33; n]).unwrap();
    // PK.root 를 1 bit 바꾼 SK — 서명 계산은 정상이지만 자체 검증이 실패한다 (= 계산 중 fault 와 같은 결과).
    let mut bad = honest.to_bytes().to_vec();
    bad[4 * n - 1] ^= 1;
    let (msg, ctx) = (b"fault residue probe".as_slice(), b"ctx".as_slice());
    // 폐기될 서명과 같은 bytes (deterministic) 를 자체 검증 없는 저수준 함수로.
    let SkParts { sk_seed, sk_prf, pk_seed, pk_root } = split_sk::<P>(&bad).expect("4N-byte SK");
    let faulty = slh_sign::<P::Hash, P>(msg, ctx, sk_seed, sk_prf, pk_seed, pk_root, None).unwrap();
    assert_eq!(faulty.len(), P::sig_bytes());
    set_needles(&faulty, n);
    let bad_sk = SigningKey::<P>::from_bytes(&bad).unwrap();

    // 양성 대조: 서명 사본을 zeroize 없이 drop → scanner 가 잡아야 한다.
    let copy = faulty.clone();
    let ((), hits, _) = armed(move || drop(copy));
    assert_eq!(hits, 1, "{name}: positive control — scanner must see an un-zeroized signature copy");

    let (result, hits, scanned) = armed(|| bad_sk.sign_deterministic(msg, ctx));
    assert_eq!(result, Err(Error::FaultDetected), "{name}");
    assert!(scanned >= 1, "{name}: the discarded signature buffer itself must have been freed while armed");
    assert_eq!(
        hits, 0,
        "{name}: {hits} freed heap block(s) (of {scanned}) still contained bytes of the discarded faulty signature"
    );
}

/// 한 테스트 함수에서 순차 실행 — allocator 상태 (needle 표) 가 전역이라 병렬 테스트로 나누지 않는다.
#[test]
fn fault_detected_leaves_no_signature_bytes_in_freed_heap() {
    check::<SlhDsaShake128f>("SHAKE-128f");
    check::<SlhDsaSha2_128f>("SHA2-128f");
    check::<SlhDsaSha2_192f>("SHA2-192f");
}
