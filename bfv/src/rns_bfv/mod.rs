//! Multi-prime RNS BFV.
//!
//! Ciphertext modulus `Q = ∏ q_i` decomposed into RNS basis (k primes).
//! Each polynomial in `R_Q` stored as `RnsPoly` (per-prime residues).
//!
//! - Keygen, encrypt, decrypt — per-prime, straightforward.
//! - HomAdd — per-prime pointwise.
//! - HomMul — exact CRT reconstruction → lifted i128 tensor → scale-down. **Limit**: `N · Q²< 2^127`.
//!   SEAL-scale parameters require HPS auxiliary basis (future work).
//! - Mod switching — drops highest prime from RNS basis (real impl).
//!
//! ⚠️ This is RNS-structurally compatible but uses lifted-u128 tensor (not HPS).
//! SEAL cross-test for HomMul requires HPS impl; storage / keygen / decrypt cross-tests work.

pub mod ciphertext;
pub mod decrypt;
pub mod encrypt;
pub mod keygen;
pub mod mod_switch;
pub mod ops;
pub mod params;

pub use ciphertext::RnsCiphertext;
pub use keygen::{keygen, RnsPublicKey, RnsSecretKey};
pub use params::RnsBfvParams;
