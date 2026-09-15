//! BFV homomorphic encryption.
//!
//! Track 2 의 메인 crate. `lattice-math` 위에 BFV 풀체 구축. 두 변종 공존:
//! - 최상위 모듈: **single-prime** (`q` 64-bit 1개) — keygen/encrypt/decrypt/HomAdd/HomMul/relin/batching.
//! - [`rns_bfv`]: **multi-prime RNS** — 같은 API + real modulus switching.
//!
//! ⚠️ 두 변종 모두 HomMul 의 `(t/q)` scale-down 을 **lifted-CRT (i128) tensor** 로 수행한다.
//! HPS auxiliary-basis (FastBconv) 경로는 미구현 → SEAL-scale (n=4096, Q≈2^109) HomMul 불가.
//! 각 함수 진입부의 bound assert 가 silent wrap 을 막는다. SEAL cross-check 는 stub (build.rs 없음).
//!
//! Phase 진행 상태는 [`../../dir/README.md`](../../dir/README.md) 참조.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod params;
pub mod keygen;
pub mod ciphertext;
pub mod encrypt;
pub mod decrypt;
pub mod ops;
pub mod relin;
pub mod encoder;
pub mod mod_switch;

// Multi-prime RNS BFV (Phase 10/12 prerequisite).
pub mod rns_bfv;

pub use ciphertext::Ciphertext;
pub use keygen::{keygen, PublicKey, SecretKey};
pub use params::BfvParams;
