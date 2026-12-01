//! 🎯 Phase 11 — liboqs 0.15.0 bidirectional interop.
//!
//! 우리 impl 와 liboqs (Open Quantum Safe) FIPS 205 reference 의 wire-format 일치 검증.
//!
//! 직접 FFI 사용 — `oqs` / `oqs-sys` (0.11) 는 liboqs 0.13 lag: SLH-DSA enum 미노출 +
//! `OQS_SIG` struct 에 `sig_with_ctx_support` 필드 없음 (0.12+ 추가) → layout 불일치.
//! 아래 `OqsSig` 는 liboqs 0.12–0.15 의 `sig.h` prefix layout 을 그대로 선언 (function
//! pointer 들은 length 필드 뒤에 오므로 생략 가능).
//!
//! 시스템 요구 (build.rs 가 link):
//!   macOS: `brew install liboqs` ≥ 0.15.0 (Apple Silicon: `/opt/homebrew/opt/liboqs`)
//!   Linux: `LIBOQS_PREFIX=<prefix>` (`<prefix>/lib/liboqs.a` 또는 `liboqs.so`)
//!
//! Test 시나리오 (fast 6 변종 × 2 방향 = 12 tests; slow `s` 변종 6 은 미포함):
//!   A. 우리 keygen + sign → liboqs verify
//!   B. liboqs keygen + sign → 우리 verify

#![cfg(feature = "liboqs-interop")]

use std::ffi::{c_char, c_int, CString};

use slh_dsa::hazmat::{slh_keygen_internal, slh_sign, slh_verify, split_sk, SkParts};
use slh_dsa::params::*;

// === Raw oqs.h FFI declarations ===

#[repr(C)]
#[derive(Debug)]
struct OqsSig {
    method_name: *const c_char,
    alg_version: *const c_char,
    claimed_nist_level: u8,
    euf_cma: bool,
    suf_cma: bool,
    sig_with_ctx_support: bool,
    length_public_key: usize,
    length_secret_key: usize,
    length_signature: usize,
    // function pointers follow ...
}

const OQS_SUCCESS: c_int = 0;

unsafe extern "C" {
    fn OQS_init();
    #[allow(dead_code)]
    fn OQS_destroy();
    fn OQS_SIG_alg_count() -> c_int;
    fn OQS_SIG_new(method_name: *const c_char) -> *mut OqsSig;
    fn OQS_SIG_free(sig: *mut OqsSig);
    fn OQS_SIG_keypair(sig: *const OqsSig, public_key: *mut u8, secret_key: *mut u8) -> c_int;
    fn OQS_SIG_sign(
        sig: *const OqsSig,
        signature: *mut u8,
        signature_len: *mut usize,
        message: *const u8,
        message_len: usize,
        secret_key: *const u8,
    ) -> c_int;
    fn OQS_SIG_verify(
        sig: *const OqsSig,
        message: *const u8,
        message_len: usize,
        signature: *const u8,
        signature_len: usize,
        public_key: *const u8,
    ) -> c_int;
}

/// 모든 test 진입 시 한 번만 호출되도록 보장.
fn ensure_oqs_init() {
    use std::sync::Once;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        unsafe { OQS_init() };
        let count = unsafe { OQS_SIG_alg_count() };
        assert!(count > 0, "OQS_SIG_alg_count returned {} — liboqs not loaded", count);
    });
}

struct OqsSigHandle(*mut OqsSig);

impl OqsSigHandle {
    fn new(alg: &str) -> Self {
        ensure_oqs_init();
        let c_alg = CString::new(alg).unwrap();
        let ptr = unsafe { OQS_SIG_new(c_alg.as_ptr()) };
        assert!(
            !ptr.is_null(),
            "liboqs OQS_SIG_new(\"{}\") returned NULL — brew install liboqs ≥ 0.15.0",
            alg
        );
        Self(ptr)
    }
    fn inner(&self) -> *const OqsSig {
        self.0 as *const OqsSig
    }
}

impl Drop for OqsSigHandle {
    fn drop(&mut self) {
        unsafe { OQS_SIG_free(self.0) }
    }
}

unsafe fn read_fields(sig: *const OqsSig) -> (usize, usize, usize) {
    let r = unsafe { &*sig };
    (r.length_public_key, r.length_secret_key, r.length_signature)
}

// === Bidirectional test factored as generic function ===

fn ours_to_liboqs<P: SlhParam>(alg: &str) {
    let oqs = OqsSigHandle::new(alg);
    let (pk_len, _sk_len, sig_max_len) = unsafe { read_fields(oqs.inner()) };
    assert_eq!(pk_len, P::PK_BYTES, "{}: PK size mismatch", alg);

    // Our keygen.
    let sk_seed = vec![0xAAu8; P::N];
    let sk_prf = vec![0xBBu8; P::N];
    let pk_seed = vec![0xCCu8; P::N];
    let (sk, pk) = slh_keygen_internal::<P::Hash, P>(&sk_seed, &sk_prf, &pk_seed);
    assert_eq!(pk.len(), pk_len);
    let SkParts { sk_seed, sk_prf, pk_seed, pk_root } = split_sk::<P>(&sk).expect("4N-byte SK");

    // Our sign (pure mode, empty ctx).
    let msg = b"liboqs interop pure ctx empty";
    let sig = slh_sign::<P::Hash, P>(msg, b"", sk_seed, sk_prf, pk_seed, pk_root, None)
        .expect("our slh_sign returns Some");
    assert_eq!(sig.len(), P::sig_bytes());
    assert!(sig.len() <= sig_max_len);

    // liboqs verify.
    let rc = unsafe {
        OQS_SIG_verify(
            oqs.inner(),
            msg.as_ptr(),
            msg.len(),
            sig.as_ptr(),
            sig.len(),
            pk.as_ptr(),
        )
    };
    assert_eq!(
        rc, OQS_SUCCESS,
        "{}: liboqs rejected our signature (wire format mismatch)",
        alg
    );
}

fn liboqs_to_ours<P: SlhParam>(alg: &str) {
    let oqs = OqsSigHandle::new(alg);
    let (pk_len, sk_len, sig_max_len) = unsafe { read_fields(oqs.inner()) };

    // liboqs keygen.
    let mut pk = vec![0u8; pk_len];
    let mut sk = vec![0u8; sk_len];
    let rc = unsafe { OQS_SIG_keypair(oqs.inner(), pk.as_mut_ptr(), sk.as_mut_ptr()) };
    assert_eq!(rc, OQS_SUCCESS, "{}: liboqs keygen failed", alg);

    // liboqs sign.
    let msg = b"liboqs interop reverse direction";
    let mut sig = vec![0u8; sig_max_len];
    let mut sig_len: usize = 0;
    let rc = unsafe {
        OQS_SIG_sign(
            oqs.inner(),
            sig.as_mut_ptr(),
            &mut sig_len,
            msg.as_ptr(),
            msg.len(),
            sk.as_ptr(),
        )
    };
    assert_eq!(rc, OQS_SUCCESS, "{}: liboqs sign failed", alg);
    sig.truncate(sig_len);

    // Our verify with liboqs pk + sig.
    let pk_seed = &pk[..P::N];
    let pk_root = &pk[P::N..2 * P::N];
    assert!(
        slh_verify::<P::Hash, P>(msg, b"", &sig, pk_seed, pk_root),
        "{}: our verifier rejected liboqs signature",
        alg
    );
}

// ===========================================================================
// 12 변종 × 2 방향 = 24 tests. `s` 변종은 서명이 느려 debug 빌드에선 ignore (release 에선 실행).
// ===========================================================================

macro_rules! interop_pair {
    ($mod_name:ident, $param:ty, $alg:expr $(, #[$attr:meta])?) => {
        mod $mod_name {
            use super::*;

            #[test]
            $(#[$attr])?
            fn ours_to_liboqs() {
                super::ours_to_liboqs::<$param>($alg);
            }

            #[test]
            $(#[$attr])?
            fn liboqs_to_ours() {
                super::liboqs_to_ours::<$param>($alg);
            }
        }
    };
}

interop_pair!(shake_128f, SlhDsaShake128f, "SLH_DSA_PURE_SHAKE_128F");
interop_pair!(shake_192f, SlhDsaShake192f, "SLH_DSA_PURE_SHAKE_192F");
interop_pair!(shake_256f, SlhDsaShake256f, "SLH_DSA_PURE_SHAKE_256F");
interop_pair!(sha2_128f,   SlhDsaSha2_128f,  "SLH_DSA_PURE_SHA2_128F");
interop_pair!(sha2_192f,  SlhDsaSha2_192f,  "SLH_DSA_PURE_SHA2_192F");
interop_pair!(sha2_256f,  SlhDsaSha2_256f,  "SLH_DSA_PURE_SHA2_256F");

// `s` 변종 (2026-11-10 추가 — 이전엔 외부 oracle 은 ACVP 뿐).
interop_pair!(shake_128s, SlhDsaShake128s, "SLH_DSA_PURE_SHAKE_128S", #[cfg_attr(debug_assertions, ignore = "slow s variant in debug builds: run with --release")]);
interop_pair!(shake_192s, SlhDsaShake192s, "SLH_DSA_PURE_SHAKE_192S", #[cfg_attr(debug_assertions, ignore = "slow s variant in debug builds: run with --release")]);
interop_pair!(shake_256s, SlhDsaShake256s, "SLH_DSA_PURE_SHAKE_256S", #[cfg_attr(debug_assertions, ignore = "slow s variant in debug builds: run with --release")]);
interop_pair!(sha2_128s,  SlhDsaSha2_128s,  "SLH_DSA_PURE_SHA2_128S",  #[cfg_attr(debug_assertions, ignore = "slow s variant in debug builds: run with --release")]);
interop_pair!(sha2_192s,  SlhDsaSha2_192s,  "SLH_DSA_PURE_SHA2_192S",  #[cfg_attr(debug_assertions, ignore = "slow s variant in debug builds: run with --release")]);
interop_pair!(sha2_256s,  SlhDsaSha2_256s,  "SLH_DSA_PURE_SHA2_256S",  #[cfg_attr(debug_assertions, ignore = "slow s variant in debug builds: run with --release")]);
