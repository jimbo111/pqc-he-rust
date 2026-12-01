//! Phase 9 — 12 parameter set 일괄 활성화 검증.
//!
//! 빠른 변종 (`f`) 만 default test 에 포함. 느린 `s` 변종은 `#[ignore]` 처리
//! (h'=8~9 → 256~512 leaves of top-layer XMSS tree, sign 당 수십초 ~ 수 분 소요).
//! `cargo test --release -- --ignored` 로 별도 실행.

use crate::hazmat::{slh_keygen_internal, slh_sign_internal, slh_verify_internal};
use crate::hash::{sha2::Sha2Hash, shake::ShakeHash};
use crate::params::*;

// ===========================================================================
// SHAKE 변종 6 — roundtrip
// ===========================================================================

// 느린 변종은 `#[ignore]` 를 attribute 로 넘긴다. 이전의 `#[cfg_attr($is_slow, ignore)]`
// (true/false literal) 은 `cfg(true)` 가 Rust 1.88 에서야 안정화되어 MSRV 1.85 에서 컴파일 불가였음.
macro_rules! roundtrip_test {
    ($(#[$attr:meta])* $name:ident, $hash:ty, $param:ty, $n:expr) => {
        #[test]
        $(#[$attr])*
        fn $name() {
            let sk_seed = [0xA5u8; $n];
            let sk_prf = [0x5Au8; $n];
            let pk_seed = [0xC3u8; $n];

            let (sk, pk) = slh_keygen_internal::<$hash, $param>(&sk_seed, &sk_prf, &pk_seed);
            assert_eq!(sk.len(), <$param as SlhParam>::SK_BYTES);
            assert_eq!(pk.len(), <$param as SlhParam>::PK_BYTES);
            let pk_root = &pk[$n..];

            let msg = b"phase 9 12-param roundtrip";
            let addrnd = [0xFFu8; $n];
            let sig = slh_sign_internal::<$hash, $param>(
                msg, &sk[..$n], &sk[$n..2 * $n], &sk[2 * $n..3 * $n], pk_root, Some(&addrnd),
            );
            assert_eq!(sig.len(), <$param as SlhParam>::sig_bytes());

            assert!(
                slh_verify_internal::<$hash, $param>(msg, &sig, &pk[..$n], pk_root),
                "verify failed for {}", stringify!($name)
            );

            // Tamper
            let mut bad = sig.clone();
            let mid = bad.len() / 2;
            bad[mid] ^= 1;
            assert!(
                !slh_verify_internal::<$hash, $param>(msg, &bad, &pk[..$n], pk_root),
                "tamper not detected for {}", stringify!($name)
            );
        }
    };
}

// === fast variants (default) ===
roundtrip_test!(rt_shake_128f, ShakeHash<16>, SlhDsaShake128f, 16);
roundtrip_test!(rt_shake_192f, ShakeHash<24>, SlhDsaShake192f, 24);
roundtrip_test!(rt_shake_256f, ShakeHash<32>, SlhDsaShake256f, 32);

roundtrip_test!(rt_sha2_128f, Sha2Hash<16>, SlhDsaSha2_128f, 16);
roundtrip_test!(rt_sha2_192f, Sha2Hash<24>, SlhDsaSha2_192f, 24);
roundtrip_test!(rt_sha2_256f, Sha2Hash<32>, SlhDsaSha2_256f, 32);

// === slow `s` variants (ignored by default) ===
// SHAKE-128s: h'=9 (512 leaves), keygen+sign ~수 분.
roundtrip_test!(#[ignore] rt_shake_128s, ShakeHash<16>, SlhDsaShake128s, 16);
roundtrip_test!(#[ignore] rt_shake_192s, ShakeHash<24>, SlhDsaShake192s, 24);
roundtrip_test!(#[ignore] rt_shake_256s, ShakeHash<32>, SlhDsaShake256s, 32);

roundtrip_test!(#[ignore] rt_sha2_128s, Sha2Hash<16>, SlhDsaSha2_128s, 16);
roundtrip_test!(#[ignore] rt_sha2_192s, Sha2Hash<24>, SlhDsaSha2_192s, 24);
roundtrip_test!(#[ignore] rt_sha2_256s, Sha2Hash<32>, SlhDsaSha2_256s, 32);
