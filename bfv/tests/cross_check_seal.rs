//! Phase 10 — SEAL 4.3.2 cross-check (feature `seal-interop`).
//!
//! ## Activation (사용자가 직접 실행)
//!
//! 1. SEAL from-source build with SEAL_C:
//! ```bash
//! git clone https://github.com/microsoft/SEAL && cd SEAL
//! git checkout v4.3.2
//! cmake -S . -B build \
//!   -DSEAL_BUILD_SEAL_C=ON \
//!   -DSEAL_USE_INTRIN=ON \
//!   -DCMAKE_BUILD_TYPE=Release \
//!   -DCMAKE_INSTALL_PREFIX=$HOME/.local
//! cmake --build build -j && cmake --install build
//! ```
//!
//! 2. seal_shim.cpp 의 `HAVE_SEAL` 가드 활성화 (build.rs 가 SEAL_DIR env 확인 시 정의):
//! ```bash
//! export SEAL_DIR=$HOME/.local
//! cargo test -p bfv --features seal-interop --test cross_check_seal -- --nocapture
//! ```
//!
//! ## Scenarios (구현 시)
//!
//! **A. Keygen + decrypt 호환**: SEAL keygen 으로 sk/pk 생성 → 우리 RnsBfv 로 decrypt.
//! **B. Encrypt 호환**: SEAL encrypt → 우리 decrypt (vice versa).
//! **C. HomAdd 호환**: SEAL 양쪽 ciphertext 다 작성 → SEAL hom_add → 우리 decrypt.
//! **D. HomMul 호환** (stretch): SEAL hom_mul → 우리 decrypt. **HPS auxiliary basis 필요** —
//!    현재 우리 lifted-i128 HomMul 은 SEAL 의 HPS 와 algebraically equivalent 지만 internal
//!    intermediate representation 이 다름. End-to-end (encrypt → mul → decrypt) 만 cross-test
//!    가능.
//!
//! ## 현재 상태
//!
//! Shim 헤더 + cpp file 작성 완료 (`bfv/c_shims/seal_shim.{h,cpp}`).
//! Live activation 은 SEAL build dependency 필요 — defer to user.

#![cfg(feature = "seal-interop")]

#[test]
fn placeholder_documents_activation() {
    eprintln!("=== SEAL cross-check stub ===");
    eprintln!("Activation requires:");
    eprintln!("  1. SEAL from-source build with -DSEAL_BUILD_SEAL_C=ON");
    eprintln!("  2. SEAL_DIR env var → linker finds libseal-4.3");
    eprintln!("  3. Uncomment HAVE_SEAL macros in build.rs");
    eprintln!();
    eprintln!("Currently using stub — RNS BFV API ready for SEAL parameter matching.");
}
