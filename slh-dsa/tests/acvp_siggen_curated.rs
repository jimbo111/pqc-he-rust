//! 🎯 Phase 10 (sigGen) — NIST ACVP signature byte-exact cross-validation.
//!
//! sigGen 은 keyGen 보다 훨씬 강한 spec 검증:
//! - FORS sign (big-endian base_2^a — round-3 incompatible landmine)
//! - H_msg digest split → md / idx_tree / idx_leaf
//! - HT 22-layer chain
//! - PRF_msg deterministic mode (opt_rand = PK.seed)
//!
//! Curated cases: internal interface + deterministic 모드 (단 1 케이스 / 변종).

#![cfg(feature = "nist-acvp")]

mod common;

use common::dispatch_param;
use cross_test_harness::acvp::{self, SigGenCase};
use cross_test_harness::hex;
use slh_dsa::hazmat::{slh_sign_internal, split_sk, SkParts};
use slh_dsa::params::*;

const CURATED: &str = include_str!("vectors/sigGen_curated.json");

/// internal interface, deterministic (`addrnd = None` → `opt_rand = PK.seed`) — 서명 byte-exact.
fn check_siggen_internal<P: SlhParam>(case: &SigGenCase) {
    let sk = hex::decode(&case.sk);
    let (msg, expected) = (hex::decode(&case.message), hex::decode(&case.signature));
    let SkParts { sk_seed, sk_prf, pk_seed, pk_root } = split_sk::<P>(&sk).expect("4N-byte SK");
    let sig = slh_sign_internal::<P::Hash, P>(&msg, sk_seed, sk_prf, pk_seed, pk_root, None);
    // 불일치 시: R = [0, N), FORS = [N, N + K(A+1)N), 그 뒤가 HT.
    common::assert_sig_eq(&sig, &expected, &format!("{} tcId={}", case.parameter_set, case.tc_id));
    println!("✓ {} tcId={} ({} byte sig)", case.parameter_set, case.tc_id, sig.len());
}

#[test]
fn acvp_siggen_curated_all_internal_deterministic() {
    let cases: Vec<SigGenCase> = acvp::load(CURATED);
    // 빠른 변종 6 개 (SHA-2 + SHAKE × 128/192/256) 가 모두 들어 있어야 한다.
    let mut seen: Vec<&str> = cases.iter().map(|c| c.parameter_set.as_str()).collect();
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), 6, "expected the 6 fast variants, got {seen:?}");
    assert!(seen.iter().all(|ps| ps.ends_with('f')), "curated file holds fast variants only: {seen:?}");
    for case in &cases {
        dispatch_param!(case.parameter_set.as_str(), check_siggen_internal(case));
    }
}
