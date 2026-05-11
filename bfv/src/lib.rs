//! BFV homomorphic encryption — single-prime variant first, HPS RNS 후속.
//!
//! Track 2 의 메인 crate. `lattice-math` 위에 BFV 풀체 구축.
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
