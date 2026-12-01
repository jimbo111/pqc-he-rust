//! NIST ACVP — external interface (FIPS 205 Alg 22 / 24), **hedged** signing, non-empty context,
//! sigVer negative cases, 그리고 `s` 변종 (REVIEW R-15, 결정 B3).
//!
//! 이 경로들은 이전엔 어떤 외부 oracle 로도 검증된 적이 없었다:
//! - `addrnd` (opt_rand) 가 있는 hedged 서명 — 기존 ACVP 벡터는 deterministic 만.
//! - `M' = 0x00 ‖ |ctx| ‖ ctx ‖ M` 의 non-empty ctx — liboqs interop 은 빈 ctx 만.
//! - sigVer 거부 경로 (R / SIG_FORS / SIG_HT 변조, 메시지 변조, 길이 ±).
//! - `s` 변종 6 개 — 기존엔 self-roundtrip 만.
//!
//! Vector: ACVP-Server `gen-val/json-files/SLH-DSA-{sigGen,sigVer}-FIPS205/internalProjection.json`
//! 에서 curate (sigGen: param 당 external/pure/hedged/ctx 1 case, 가장 짧은 메시지;
//! sigVer: SHA2-128f·SHAKE-128f 의 7 개 결과 유형 전부). preHash (HashSLH-DSA) 그룹은 미구현이라 제외.

#![cfg(feature = "nist-acvp")]

use cross_test_harness::acvp::{self, SigGenCase, SigVerCase};
use cross_test_harness::hex;
mod common;

use common::dispatch_param;
use slh_dsa::hazmat::{slh_sign, slh_verify, slh_verify_internal, split_sk, SkParts};
use slh_dsa::params::*;

const SIGGEN: &str = include_str!("vectors/sigGen_external_hedged_curated.json");
const SIGVER: &str = include_str!("vectors/sigVer_curated.json");

fn check_siggen<P: SlhParam>(c: &SigGenCase) {
    assert_eq!(c.signature_interface, "external");
    assert!(!c.deterministic);
    let n = P::N;
    let sk = hex::decode(&c.sk);
    let (msg, expected) = (hex::decode(&c.message), hex::decode(&c.signature));
    let ctx = hex::decode(c.context.as_deref().expect("curated cases have context"));
    let addrnd = hex::decode(c.additional_randomness.as_deref().expect("hedged case"));
    assert!(!ctx.is_empty(), "curated to exercise non-empty context");
    let SkParts { sk_seed, sk_prf, pk_seed, pk_root } = split_sk::<P>(&sk).expect("4N-byte SK");

    let sig = slh_sign::<P::Hash, P>(&msg, &ctx, sk_seed, sk_prf, pk_seed, pk_root, Some(&addrnd))
        .expect("ctx ≤ 255");
    common::assert_sig_eq(&sig, &expected, &format!("{} tcId={}", c.parameter_set, c.tc_id));
    assert!(slh_verify::<P::Hash, P>(&msg, &ctx, &sig, pk_seed, pk_root));
    // 다른 ctx 로는 검증 실패해야 함 (domain separation).
    assert!(!slh_verify::<P::Hash, P>(&msg, b"", &sig, pk_seed, pk_root));

    // 타입 API (B4/B12) 도 같은 벡터에 byte-exact — verify-before-release 경로 포함.
    let typed = slh_dsa::SigningKey::<P>::from_bytes(&sk).expect("4N-byte SK");
    assert_eq!(typed.sign_with_randomness(&msg, &ctx, &addrnd).as_ref(), Ok(&expected), "typed API tcId={}", c.tc_id);
    let vk = slh_dsa::VerifyingKey::<P>::from_bytes(&sk[2 * n..]).expect("2N-byte PK");
    assert!(vk.verify(&msg, &ctx, &expected));
}

fn check_sigver<P: SlhParam>(c: &SigVerCase) {
    let n = P::N;
    let pk = hex::decode(&c.pk);
    let (msg, sig) = (hex::decode(&c.message), hex::decode(&c.signature));
    let (pk_seed, pk_root) = (&pk[..n], &pk[n..]);
    let got = match c.signature_interface.as_str() {
        "external" => {
            let ctx = hex::decode(c.context.as_deref().unwrap_or(""));
            slh_verify::<P::Hash, P>(&msg, &ctx, &sig, pk_seed, pk_root)
        }
        "internal" => slh_verify_internal::<P::Hash, P>(&msg, &sig, pk_seed, pk_root),
        other => panic!("unknown interface {other}"),
    };
    assert_eq!(
        got, c.test_passed,
        "{} tcId={} ({}): expected verify = {}",
        c.parameter_set, c.tc_id, c.reason.as_deref().unwrap_or("?"), c.test_passed
    );
}

fn run_siggen(slow: bool) -> usize {
    let cases: Vec<SigGenCase> = acvp::load(SIGGEN);
    let mut ran = 0;
    for c in cases.iter().filter(|c| c.parameter_set.ends_with('s') == slow) {
        dispatch_param!(c.parameter_set.as_str(), check_siggen(c));
        ran += 1;
    }
    ran
}

#[test]
fn acvp_siggen_external_hedged_with_context_fast_variants() {
    assert_eq!(run_siggen(false), 6);
}

/// `s` 변종 서명은 release 에서 0.3–1.7 s, debug 에선 수십 배 — debug 에선 건너뛴다 (CI 는 release).
#[test]
#[cfg_attr(debug_assertions, ignore = "slow s variant in debug builds: run with --release")]
fn acvp_siggen_external_hedged_with_context_small_variants() {
    assert_eq!(run_siggen(true), 6);
}

#[test]
fn acvp_sigver_all_outcomes() {
    let cases: Vec<SigVerCase> = acvp::load(SIGVER);
    assert_eq!(cases.len(), 14);
    assert_eq!(cases.iter().filter(|c| !c.test_passed).count(), 12, "6 tamper kinds × 2 params");
    for c in &cases {
        dispatch_param!(c.parameter_set.as_str(), check_sigver(c));
    }
}
