//! SLH-DSA / SPHINCS+ (FIPS 205) pure-Rust 구현.
//!
//! KCMVP 검증대상 **외** R&D crate. root `/crypto-module` 와 dep 격리.
//!
//! Phase 진행 상태는 [`../../dir/README.md`](../../dir/README.md) 참조.
//!
//! ⚠️ 본 crate 는 KCMVP 검증대상 아님. 학습 / interop 용도.
//!
//! 응용 코드는 [`keys`] 의 타입 API ([`SigningKey`] / [`VerifyingKey`]) 를 쓸 것 — hedged 서명 기본,
//! verify-before-release, drop 시 zeroize. [`api`] 의 positional 함수는 ACVP / KAT / interop 용 저수준 층.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod params;
pub mod adrs;
pub mod hash;
pub mod wots;
pub mod xmss;
pub mod fors;
pub mod ht;
pub mod api;
pub mod keys;

pub use api::{slh_keygen_internal, slh_sign, slh_sign_internal, slh_verify, slh_verify_internal};
pub use keys::{Error, SigningKey, VerifyingKey};

#[cfg(test)]
mod tests_all_params;
