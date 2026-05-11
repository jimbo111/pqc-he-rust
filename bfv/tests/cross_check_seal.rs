//! Phase 10 — SEAL 4.3.2 cross-check (feature `seal-interop`).
//!
//! ⚠️ **현재 상태**: shim 작성 완료, 본격 활성화는 SEAL from-source build (SEAL_BUILD_SEAL_C=ON) 필요.
//!
//! 활성화 절차:
//! ```bash
//! git clone https://github.com/microsoft/SEAL && cd SEAL
//! cmake -S . -B build \
//!   -DSEAL_BUILD_SEAL_C=ON \
//!   -DSEAL_USE_INTRIN=ON \
//!   -DCMAKE_BUILD_TYPE=Release \
//!   -DCMAKE_INSTALL_PREFIX=$HOME/.local
//! cmake --build build -j && cmake --install build
//!
//! export SEAL_DIR=$HOME/.local
//! cargo test -p bfv --features seal-interop --test cross_check_seal
//! ```
//!
//! 시나리오 (예정):
//! - A. SEAL keygen + SEAL encrypt → 우리 decrypt — verify SEAL → ours wire format
//! - B. SEAL keygen + 우리 encrypt → SEAL decrypt — verify ours → SEAL wire format
//! - C. 우리 keygen + 우리 encrypt → SEAL HomMul → 우리 decrypt — verify HomMul correctness
//! - D. depth-2: 우리 encrypt → 우리 HomMul → 우리 relin → SEAL decrypt — end-to-end

#![cfg(feature = "seal-interop")]

#[test]
fn placeholder_seal_link_check() {
    // Placeholder — verifies build.rs successfully links libseal.
    // When SEAL_BUILD_SEAL_C=ON installed, shim function pointers resolve.
    eprintln!("SEAL cross-check stub — see comment for activation steps.");
}
