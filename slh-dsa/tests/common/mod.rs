//! 통합 테스트 공용 helper — `mod common;` 으로 끌어 쓴다 (cargo 는 `tests/<dir>/mod.rs` 를 테스트 crate 로
//! 빌드하지 않는다).
//!
//! 파라미터 셋 `P` 하나가 hash 계열 (`P::Hash`) 과 `N` 을 결정하므로, 테스트는 `(Hash, Param, N)` 세 값을
//! 따로 들고 다니지 않는다 — generic 함수는 `P: SlhParam` 만 받고 저수준 호출에 `P::Hash` 를 넘긴다.

// 테스트 crate 마다 쓰는 항목이 달라 일부는 항상 미사용이다.
#![allow(dead_code, unused_macros, unused_imports)]

/// ACVP `parameterSet` 문자열 → 파라미터 타입 `P` 로 generic 함수 호출: `$f::<P>(args…)`.
///
/// 호출하는 쪽에 `slh_dsa::params::*` 가 import 되어 있어야 한다.
macro_rules! dispatch_param {
    ($ps:expr, $f:ident ( $($arg:expr),* )) => {
        match $ps {
            "SLH-DSA-SHA2-128s" => $f::<SlhDsaSha2_128s>($($arg),*),
            "SLH-DSA-SHA2-128f" => $f::<SlhDsaSha2_128f>($($arg),*),
            "SLH-DSA-SHA2-192s" => $f::<SlhDsaSha2_192s>($($arg),*),
            "SLH-DSA-SHA2-192f" => $f::<SlhDsaSha2_192f>($($arg),*),
            "SLH-DSA-SHA2-256s" => $f::<SlhDsaSha2_256s>($($arg),*),
            "SLH-DSA-SHA2-256f" => $f::<SlhDsaSha2_256f>($($arg),*),
            "SLH-DSA-SHAKE-128s" => $f::<SlhDsaShake128s>($($arg),*),
            "SLH-DSA-SHAKE-128f" => $f::<SlhDsaShake128f>($($arg),*),
            "SLH-DSA-SHAKE-192s" => $f::<SlhDsaShake192s>($($arg),*),
            "SLH-DSA-SHAKE-192f" => $f::<SlhDsaShake192f>($($arg),*),
            "SLH-DSA-SHAKE-256s" => $f::<SlhDsaShake256s>($($arg),*),
            "SLH-DSA-SHAKE-256f" => $f::<SlhDsaShake256f>($($arg),*),
            other => panic!("unknown parameter set {other}"),
        }
    };
}
pub(crate) use dispatch_param;

/// 두 서명이 byte-exact 인지 — 다르면 첫 불일치 offset 을 알려 준다 (R / FORS / HT 어느 영역인지 바로 보이게).
pub fn assert_sig_eq(ours: &[u8], expected: &[u8], what: &str) {
    assert_eq!(ours.len(), expected.len(), "{what}: signature length mismatch");
    if let Some(i) = ours.iter().zip(expected).position(|(a, b)| a != b) {
        panic!("{what}: first mismatch at byte {i} (ours=0x{:02X}, expected=0x{:02X})", ours[i], expected[i]);
    }
}
