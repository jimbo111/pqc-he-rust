//! Phase 9 — 12 parameter set 일괄 활성화 검증.
//!
//! 빠른 변종 (`f`) 만 default test 에 포함. 느린 `s` 변종은 `#[ignore]` 처리
//! (h'=8~9 → 256~512 leaves of top-layer XMSS tree, sign 당 수십초 ~ 수 분 소요).
//! `cargo test --release -- --ignored` 로 별도 실행.

use crate::hazmat::{slh_keygen_internal, slh_sign_internal, slh_verify_internal, split_sk, SkParts};
use crate::params::*;

/// keygen → sign (hedged, 고정 addrnd) → verify → 변조 거부. hash 계열과 `N` 은 `P` 가 결정한다.
fn roundtrip<P: SlhParam>() {
    let n = P::N;
    let name = core::any::type_name::<P>();
    let (sk_seed, sk_prf, pk_seed) = (vec![0xA5u8; n], vec![0x5Au8; n], vec![0xC3u8; n]);

    let (sk, pk) = slh_keygen_internal::<P::Hash, P>(&sk_seed, &sk_prf, &pk_seed);
    assert_eq!(sk.len(), P::SK_BYTES);
    assert_eq!(pk.len(), P::PK_BYTES);
    let SkParts { sk_seed, sk_prf, pk_seed, pk_root } = split_sk::<P>(&sk).expect("4N-byte SK");
    assert_eq!(pk, [pk_seed, pk_root].concat(), "{name}: PK = PK.seed ‖ PK.root");

    let msg = b"phase 9 12-param roundtrip";
    let addrnd = vec![0xFFu8; n];
    let sig = slh_sign_internal::<P::Hash, P>(msg, sk_seed, sk_prf, pk_seed, pk_root, Some(&addrnd));
    assert_eq!(sig.len(), P::sig_bytes());
    assert!(slh_verify_internal::<P::Hash, P>(msg, &sig, pk_seed, pk_root), "verify failed for {name}");

    // Tamper
    let mut bad = sig.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 1;
    assert!(!slh_verify_internal::<P::Hash, P>(msg, &bad, pk_seed, pk_root), "tamper not detected for {name}");
}

// 느린 변종은 `#[ignore = "…"]` 를 attribute 로 넘긴다. 이전의 `#[cfg_attr($is_slow, ignore)]`
// (true/false literal) 은 `cfg(true)` 가 Rust 1.88 에서야 안정화되어 MSRV 1.85 에서 컴파일 불가였음.
macro_rules! roundtrip_test {
    ($(#[$attr:meta])* $name:ident, $param:ty) => {
        #[test]
        $(#[$attr])*
        fn $name() {
            roundtrip::<$param>();
        }
    };
}

// === fast variants (default) ===
roundtrip_test!(rt_shake_128f, SlhDsaShake128f);
roundtrip_test!(rt_shake_192f, SlhDsaShake192f);
roundtrip_test!(rt_shake_256f, SlhDsaShake256f);

roundtrip_test!(rt_sha2_128f, SlhDsaSha2_128f);
roundtrip_test!(rt_sha2_192f, SlhDsaSha2_192f);
roundtrip_test!(rt_sha2_256f, SlhDsaSha2_256f);

// === slow `s` variants (ignored by default) ===
// h' = 8–9 (256–512 leaves per XMSS tree): debug 빌드에서 keygen + sign 이 수 분.
roundtrip_test!(#[ignore = "slow s variant: run with --release -- --ignored"] rt_shake_128s, SlhDsaShake128s);
roundtrip_test!(#[ignore = "slow s variant: run with --release -- --ignored"] rt_shake_192s, SlhDsaShake192s);
roundtrip_test!(#[ignore = "slow s variant: run with --release -- --ignored"] rt_shake_256s, SlhDsaShake256s);

roundtrip_test!(#[ignore = "slow s variant: run with --release -- --ignored"] rt_sha2_128s, SlhDsaSha2_128s);
roundtrip_test!(#[ignore = "slow s variant: run with --release -- --ignored"] rt_sha2_192s, SlhDsaSha2_192s);
roundtrip_test!(#[ignore = "slow s variant: run with --release -- --ignored"] rt_sha2_256s, SlhDsaSha2_256s);
