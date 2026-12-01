//! Edge case audit — double-check per the CONTRIBUTING.md checklist.
//!
//! 다음 항목 cover:
//! - Wrong pk (cross-key forgery)
//! - Truncated sig (length check)
//! - Empty message
//! - ctx > 255 (Option::None return)
//! - Sig from sk1 verified by pk2 fails
//! - Different (seed) → different (sk, pk)

use slh_dsa::hazmat::{slh_keygen_internal, slh_sign, slh_sign_internal, slh_verify, slh_verify_internal};
use slh_dsa::hash::shake::ShakeHash;
use slh_dsa::params::*;

fn keys() -> (Vec<u8>, Vec<u8>) {
    let sk_seed = [0xAAu8; 16];
    let sk_prf = [0xBBu8; 16];
    let pk_seed = [0xCCu8; 16];
    let (sk, pk) = slh_keygen_internal::<ShakeHash<16>, SlhDsaShake128f>(&sk_seed, &sk_prf, &pk_seed);
    (sk, pk)
}

#[test]
fn empty_message_sign_verify() {
    let (sk, pk) = keys();
    let pk_root = &pk[16..];
    let sig = slh_sign_internal::<ShakeHash<16>, SlhDsaShake128f>(
        b"", &sk[..16], &sk[16..32], &sk[32..48], pk_root, None,
    );
    assert!(slh_verify_internal::<ShakeHash<16>, SlhDsaShake128f>(b"", &sig, &pk[..16], pk_root));
}

#[test]
fn truncated_sig_rejected() {
    let (sk, pk) = keys();
    let pk_root = &pk[16..];
    let sig = slh_sign_internal::<ShakeHash<16>, SlhDsaShake128f>(
        b"msg", &sk[..16], &sk[16..32], &sk[32..48], pk_root, None,
    );
    let truncated = &sig[..sig.len() - 1];
    assert!(!slh_verify_internal::<ShakeHash<16>, SlhDsaShake128f>(
        b"msg", truncated, &pk[..16], pk_root
    ));
}

#[test]
fn extended_sig_rejected() {
    let (sk, pk) = keys();
    let pk_root = &pk[16..];
    let mut sig = slh_sign_internal::<ShakeHash<16>, SlhDsaShake128f>(
        b"msg", &sk[..16], &sk[16..32], &sk[32..48], pk_root, None,
    );
    sig.push(0); // extend by 1 byte
    assert!(!slh_verify_internal::<ShakeHash<16>, SlhDsaShake128f>(
        b"msg", &sig, &pk[..16], pk_root
    ));
}

#[test]
fn cross_key_forgery_rejected() {
    // Sig from sk_A verified with pk_B (different keys) must fail.
    let sk_seed_a = [0xAAu8; 16];
    let sk_prf_a = [0xBBu8; 16];
    let pk_seed_a = [0xCCu8; 16];
    let (sk_a, _pk_a) = slh_keygen_internal::<ShakeHash<16>, SlhDsaShake128f>(
        &sk_seed_a, &sk_prf_a, &pk_seed_a,
    );

    let sk_seed_b = [0x11u8; 16];
    let sk_prf_b = [0x22u8; 16];
    let pk_seed_b = [0x33u8; 16];
    let (_sk_b, pk_b) = slh_keygen_internal::<ShakeHash<16>, SlhDsaShake128f>(
        &sk_seed_b, &sk_prf_b, &pk_seed_b,
    );

    let pk_root_a = &pk_b[16..]; // <- using pk_B
    let sig = slh_sign_internal::<ShakeHash<16>, SlhDsaShake128f>(
        b"forgery", &sk_a[..16], &sk_a[16..32], &sk_a[32..48], &sk_a[48..64], None,
    );

    let pk_seed_b_only = &pk_b[..16];
    assert!(!slh_verify_internal::<ShakeHash<16>, SlhDsaShake128f>(
        b"forgery", &sig, pk_seed_b_only, pk_root_a,
    ));
}

#[test]
fn ctx_length_over_255_returns_none() {
    let (sk, pk) = keys();
    let pk_root = &pk[16..];
    let oversized_ctx = vec![0u8; 256];
    let sig = slh_sign::<ShakeHash<16>, SlhDsaShake128f>(
        b"msg", &oversized_ctx, &sk[..16], &sk[16..32], &sk[32..48], pk_root, None,
    );
    assert!(sig.is_none(), "ctx.len() > 255 must return None");
}

#[test]
fn ctx_length_exactly_255_works() {
    let (sk, pk) = keys();
    let pk_root = &pk[16..];
    let ctx = vec![0xFFu8; 255];
    let sig = slh_sign::<ShakeHash<16>, SlhDsaShake128f>(
        b"msg", &ctx, &sk[..16], &sk[16..32], &sk[32..48], pk_root, None,
    )
    .expect("ctx.len() = 255 should succeed");
    assert!(slh_verify::<ShakeHash<16>, SlhDsaShake128f>(
        b"msg", &ctx, &sig, &pk[..16], pk_root
    ));
}

#[test]
fn different_seeds_produce_different_keys() {
    let (sk1, pk1) = slh_keygen_internal::<ShakeHash<16>, SlhDsaShake128f>(
        &[0x01u8; 16], &[0x02u8; 16], &[0x03u8; 16],
    );
    let (sk2, pk2) = slh_keygen_internal::<ShakeHash<16>, SlhDsaShake128f>(
        &[0x04u8; 16], &[0x05u8; 16], &[0x06u8; 16],
    );
    assert_ne!(sk1, sk2);
    assert_ne!(pk1, pk2);
}

#[test]
fn empty_ctx_different_from_nonempty_ctx_signature() {
    let (sk, pk) = keys();
    let pk_root = &pk[16..];
    let sig_empty_ctx = slh_sign::<ShakeHash<16>, SlhDsaShake128f>(
        b"msg", b"", &sk[..16], &sk[16..32], &sk[32..48], pk_root, None,
    ).unwrap();
    let sig_with_ctx = slh_sign::<ShakeHash<16>, SlhDsaShake128f>(
        b"msg", b"some-ctx", &sk[..16], &sk[16..32], &sk[32..48], pk_root, None,
    ).unwrap();
    assert_ne!(sig_empty_ctx, sig_with_ctx, "ctx must affect sig (no-domain-separation bug)");

    // Cross-verify: sig produced with ctx="" should not verify with ctx="some-ctx".
    assert!(!slh_verify::<ShakeHash<16>, SlhDsaShake128f>(
        b"msg", b"some-ctx", &sig_empty_ctx, &pk[..16], pk_root
    ));
    assert!(!slh_verify::<ShakeHash<16>, SlhDsaShake128f>(
        b"msg", b"", &sig_with_ctx, &pk[..16], pk_root
    ));
}

// === REVIEW R-05: 입력 길이 검사가 release 에서도 동작해야 함 ===

#[test]
#[should_panic(expected = "SK.seed must be N bytes")]
fn keygen_rejects_short_sk_seed() {
    // 이전엔 release 에서 63-byte SK 를 반환했다.
    let _ = slh_keygen_internal::<ShakeHash<16>, SlhDsaShake128f>(&[1u8; 15], &[2u8; 16], &[3u8; 16]);
}

#[test]
#[should_panic(expected = "addrnd (opt_rand) must be N bytes")]
fn sign_rejects_wrong_length_addrnd() {
    let (sk, pk) = keys();
    let _ = slh_sign_internal::<ShakeHash<16>, SlhDsaShake128f>(
        b"msg", &sk[..16], &sk[16..32], &sk[32..48], &pk[16..], Some(&[0u8; 3]),
    );
}

#[test]
#[should_panic(expected = "PK.root must be N bytes")]
fn sign_rejects_wrong_length_pk_root() {
    let (sk, _) = keys();
    let _ = slh_sign_internal::<ShakeHash<16>, SlhDsaShake128f>(
        b"msg", &sk[..16], &sk[16..32], &sk[32..48], &sk[48..63], None,
    );
}

#[test]
fn verify_returns_false_on_wrong_length_public_key() {
    let (sk, pk) = keys();
    let sig = slh_sign_internal::<ShakeHash<16>, SlhDsaShake128f>(
        b"msg", &sk[..16], &sk[16..32], &sk[32..48], &pk[16..], None,
    );
    assert!(!slh_verify_internal::<ShakeHash<16>, SlhDsaShake128f>(b"msg", &sig, &pk[..15], &pk[16..]));
    assert!(!slh_verify_internal::<ShakeHash<16>, SlhDsaShake128f>(b"msg", &sig, &pk[..16], &pk[16..31]));
    assert!(slh_verify_internal::<ShakeHash<16>, SlhDsaShake128f>(b"msg", &sig, &pk[..16], &pk[16..]));
}
