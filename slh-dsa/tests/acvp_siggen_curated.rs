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

use serde::Deserialize;
use slh_dsa::api::slh_sign_internal;
use slh_dsa::hash::{sha2::Sha2Hash, shake::ShakeHash};
use slh_dsa::params::*;

#[derive(Deserialize)]
struct SigGenCase {
    #[serde(rename = "parameterSet")]
    parameter_set: String,
    #[serde(rename = "tcId")]
    _tc_id: u32,
    sk: String,
    message: String,
    signature: String,
}

fn hex_to_bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn split_sk<P: SlhParam>(sk: &[u8]) -> (&[u8], &[u8], &[u8], &[u8]) {
    let n = P::N;
    (&sk[..n], &sk[n..2 * n], &sk[2 * n..3 * n], &sk[3 * n..])
}

const CURATED: &str = include_str!("vectors/sigGen_curated.json");

#[test]
fn acvp_siggen_curated_all_internal_deterministic() {
    let cases: Vec<SigGenCase> = serde_json::from_str(CURATED).expect("parse curated JSON");
    assert!(!cases.is_empty(), "no test cases loaded");

    let mut pass_count = 0;
    for case in &cases {
        let sk_bytes = hex_to_bytes(&case.sk);
        let msg = hex_to_bytes(&case.message);
        let expected_sig = hex_to_bytes(&case.signature);

        let our_sig = match case.parameter_set.as_str() {
            "SLH-DSA-SHAKE-128f" => {
                type P = SlhDsaShake128f;
                type H = ShakeHash<16>;
                assert_eq!(sk_bytes.len(), P::SK_BYTES);
                let (sk_seed, sk_prf, pk_seed, pk_root) = split_sk::<P>(&sk_bytes);
                slh_sign_internal::<H, P>(&msg, sk_seed, sk_prf, pk_seed, pk_root, None)
            }
            "SLH-DSA-SHAKE-192f" => {
                type P = SlhDsaShake192f;
                type H = ShakeHash<24>;
                let (sk_seed, sk_prf, pk_seed, pk_root) = split_sk::<P>(&sk_bytes);
                slh_sign_internal::<H, P>(&msg, sk_seed, sk_prf, pk_seed, pk_root, None)
            }
            "SLH-DSA-SHAKE-256f" => {
                type P = SlhDsaShake256f;
                type H = ShakeHash<32>;
                let (sk_seed, sk_prf, pk_seed, pk_root) = split_sk::<P>(&sk_bytes);
                slh_sign_internal::<H, P>(&msg, sk_seed, sk_prf, pk_seed, pk_root, None)
            }
            "SLH-DSA-SHA2-128f" => {
                type P = SlhDsaSha2_128f;
                type H = Sha2Hash<16>;
                let (sk_seed, sk_prf, pk_seed, pk_root) = split_sk::<P>(&sk_bytes);
                slh_sign_internal::<H, P>(&msg, sk_seed, sk_prf, pk_seed, pk_root, None)
            }
            "SLH-DSA-SHA2-192f" => {
                type P = SlhDsaSha2_192f;
                type H = Sha2Hash<24>;
                let (sk_seed, sk_prf, pk_seed, pk_root) = split_sk::<P>(&sk_bytes);
                slh_sign_internal::<H, P>(&msg, sk_seed, sk_prf, pk_seed, pk_root, None)
            }
            "SLH-DSA-SHA2-256f" => {
                type P = SlhDsaSha2_256f;
                type H = Sha2Hash<32>;
                let (sk_seed, sk_prf, pk_seed, pk_root) = split_sk::<P>(&sk_bytes);
                slh_sign_internal::<H, P>(&msg, sk_seed, sk_prf, pk_seed, pk_root, None)
            }
            other => panic!("unhandled parameter set in curated: {}", other),
        };

        assert_eq!(
            our_sig.len(),
            expected_sig.len(),
            "{} tcId={}: sig length mismatch",
            case.parameter_set, case._tc_id
        );

        // Find first byte mismatch for debugging.
        for (i, (a, b)) in our_sig.iter().zip(&expected_sig).enumerate() {
            assert_eq!(
                a, b,
                "{} tcId={}: byte {} mismatch (our=0x{:02X}, expected=0x{:02X}). \
                 Look in FORS region (offset 16..3712) or HT region (offset 3712..) for landmines.",
                case.parameter_set, case._tc_id, i, a, b
            );
        }
        pass_count += 1;
        println!("✓ {} tcId={} ({} byte sig)", case.parameter_set, case._tc_id, our_sig.len());
    }
    assert!(pass_count >= 6, "expected 6 fast variants (all SHA-2 + SHAKE * 128/192/256)");
}
