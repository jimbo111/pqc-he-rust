//! SLH-DSA / SPHINCS+ (FIPS 205) pure-Rust 구현.
//!
//! KCMVP 검증대상 **외** R&D crate. root `/crypto-module` 와 dep 격리.
//!
//! Phase 진행 상태는 [`../../dir/README.md`](../../dir/README.md) 참조.
//!
//! ⚠️ 본 crate 는 KCMVP 검증대상 아님. 학습 / interop 용도.
//!
//! 응용 코드는 [`keys`] 의 타입 API ([`SigningKey`] / [`VerifyingKey`]) 를 쓸 것 — hedged 서명 기본,
//! verify-before-release, drop 시 zeroize.
//!
//! [`hazmat`] 의 positional 함수 (`slh_sign_internal` 등) 는 ACVP / KAT / interop 용 저수준 층이다 —
//! 자체 검증 없이 서명을 그대로 반환하고 (fault 대책 없음), deterministic 모드를 인자 하나로 고르며, 키
//! 조각을 같은 타입 `&[u8]` 로 받는다. 그래서 crate root 에는 re-export 하지 않는다: 쓰려면
//! `slh_dsa::hazmat::…` 라고 적어야 한다 (audit SLH-5).
//!
//! ## 빌드 주의 — `-C target-cpu=native` / `x86-64-v4` (AVX-512)
//!
//! AVX-512 가 켜진 target 으로 빌드하면 scalar `keccak::f1600` 이 ~2.2× 느려진다 (387 → 846 ns). SHAKE 변종의
//! permutation 중 ≈ 95 % (WOTS+ chain, PRF, FORS leaf) 는 4-way batched Keccak 으로 계산하고 그 경로는
//! AVX-512 에서 오히려 가장 빠르지만 (x86-64 한정), scalar 로 남은 호출 (`T_len`, tree node, `H_msg`) 은 여전히
//! 느려진다 — 자세한 수치는 [`hash::shake`] 모듈 doc 과 `dir/perf-notes.md`. SHA-2 변종은 Keccak 을 쓰지 않는다.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod params;
pub mod adrs;
pub mod hash;
pub mod wots;
pub mod xmss;
pub mod fors;
pub mod ht;
pub mod hazmat;
pub mod keys;

pub use keys::{Error, SigningKey, VerifyingKey};

#[cfg(test)]
mod tests_all_params;
