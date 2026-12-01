//! SLH-DSA fuzz target 공용 조각 — `#[path = "slh_common.rs"] mod common;` 으로 끌어 쓴다 (target 아님).
//!
//! 파라미터 셋 번호 (입력 첫 byte 로 고른다 — 모든 `slh_*` target 공통):
//!
//! | id | 셋 | id | 셋 |
//! |---|---|---|---|
//! | 0 | SHA2-128f | 6 | SHA2-128s |
//! | 1 | SHA2-192f | 7 | SHA2-192s |
//! | 2 | SHA2-256f | 8 | SHA2-256s |
//! | 3 | SHAKE-128f | 9 | SHAKE-128s |
//! | 4 | SHAKE-192f | 10 | SHAKE-192s |
//! | 5 | SHAKE-256f | 11 | SHAKE-256s |
//!
//! 서명이 필요한 target 은 `% 6` (f 변종만 — s 변종 서명은 fuzz 하기엔 느리다), 검증만 하는 target 은 `% 12`.
#![allow(dead_code)]

/// 파라미터 셋 이름 (panic 메시지용).
pub const SET_NAMES: [&str; 12] = [
    "SHA2-128f", "SHA2-192f", "SHA2-256f", "SHAKE-128f", "SHAKE-192f", "SHAKE-256f",
    "SHA2-128s", "SHA2-192s", "SHA2-256s", "SHAKE-128s", "SHAKE-192s", "SHAKE-256s",
];

/// `$f::<P>(id, args…)` 를 셋 번호 `$id` (0..12) 에 맞는 `P` 로 부른다.
#[allow(unused_macros)]
macro_rules! with_set {
    ($id:expr, $f:ident ( $($a:expr),* )) => {
        match $id {
            0 => $f::<slh_dsa::params::SlhDsaSha2_128f>(0, $($a),*),
            1 => $f::<slh_dsa::params::SlhDsaSha2_192f>(1, $($a),*),
            2 => $f::<slh_dsa::params::SlhDsaSha2_256f>(2, $($a),*),
            3 => $f::<slh_dsa::params::SlhDsaShake128f>(3, $($a),*),
            4 => $f::<slh_dsa::params::SlhDsaShake192f>(4, $($a),*),
            5 => $f::<slh_dsa::params::SlhDsaShake256f>(5, $($a),*),
            6 => $f::<slh_dsa::params::SlhDsaSha2_128s>(6, $($a),*),
            7 => $f::<slh_dsa::params::SlhDsaSha2_192s>(7, $($a),*),
            8 => $f::<slh_dsa::params::SlhDsaSha2_256s>(8, $($a),*),
            9 => $f::<slh_dsa::params::SlhDsaShake128s>(9, $($a),*),
            10 => $f::<slh_dsa::params::SlhDsaShake192s>(10, $($a),*),
            11 => $f::<slh_dsa::params::SlhDsaShake256s>(11, $($a),*),
            _ => unreachable!("set id is reduced mod 12 (or 6) by the caller"),
        }
    };
}

/// 입력을 **순환** 해서 읽는 cursor — 짧은 입력으로도 원소 수십 개짜리 호출을 만들 수 있게.
/// 한 바퀴 돌 때마다 바퀴 수를 XOR 해 같은 값이 그대로 반복되지 않게 한다. 빈 입력은 0.
pub struct Cur<'a> {
    d: &'a [u8],
    i: usize,
}

impl<'a> Cur<'a> {
    pub fn new(d: &'a [u8]) -> Self {
        Self { d, i: 0 }
    }
    pub fn u8(&mut self) -> u8 {
        if self.d.is_empty() {
            return 0;
        }
        let b = self.d[self.i % self.d.len()] ^ (self.i / self.d.len()) as u8;
        self.i += 1;
        b
    }
    pub fn u32(&mut self) -> u32 {
        u32::from_le_bytes([self.u8(), self.u8(), self.u8(), self.u8()])
    }
    pub fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            *b = self.u8();
        }
    }
    pub fn vec(&mut self, len: usize) -> Vec<u8> {
        let mut v = vec![0u8; len];
        self.fill(&mut v);
        v
    }
}
