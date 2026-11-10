//! Multi-prime RNS BFV.
//!
//! Ciphertext modulus `Q = ∏ q_i` decomposed into RNS basis (k primes).
//! Each polynomial in `R_Q` stored as `RnsPoly` (per-prime residues).
//!
//! - Keygen, encrypt, decrypt — per-prime, straightforward.
//! - HomAdd — per-prime pointwise.
//! - HomMul — **HPS** ([`hps`]): 보조 basis P 위 NTT tensor + exact RNS scale-and-round. Q 크기 제한 없음
//!   (SEAL n=4096, Q≈2^109 동작). 결과 3 성분 → [`relin`] (special prime hybrid key switching) 으로 2 성분.
//! - Decrypt — RNS-native (`[t·m̃]_Q` 를 Q → {t} 확장). noise budget 만 u128 lift (진단용).
//! - Mod switching — drops highest prime from RNS basis (RNS-native).
//! - Galois 회전 ([`galois`]) — SEAL 행렬 batching 배치에서 `rotate_rows` / `rotate_columns`.

pub mod ciphertext;
pub mod decrypt;
pub mod encrypt;
pub mod galois;
pub mod hps;
pub mod keygen;
pub mod mod_switch;
pub mod ops;
pub mod params;
pub mod relin;

pub use ciphertext::RnsCiphertext;
pub use keygen::{keygen, RnsPublicKey, RnsSecretKey};
pub use params::RnsBfvParams;
