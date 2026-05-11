//! SLH-DSA / SPHINCS+ (FIPS 205) pure-Rust 구현.
//!
//! KCMVP 검증대상 **외** R&D crate. root `/crypto-module` 와 dep 격리.
//!
//! Phase 진행 상태는 [`../../dir/README.md`](../../dir/README.md) 참조.
//!
//! ⚠️ 본 crate 는 KCMVP 검증대상 아님. 학습 / interop 용도.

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

pub use api::{slh_keygen_internal, slh_sign, slh_sign_internal, slh_verify, slh_verify_internal};

#[cfg(test)]
mod tests_all_params;
// pub mod hash;
// pub mod wots;
// pub mod fors;
// pub mod xmss;
// pub mod ht;
// pub mod api;
