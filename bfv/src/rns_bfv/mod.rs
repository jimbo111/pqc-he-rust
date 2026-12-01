//! Multi-prime RNS BFV.
//!
//! Ciphertext modulus `Q = ∏ q_i` decomposed into RNS basis (k primes).
//! Each polynomial in `R_Q` stored as `RnsPoly` (per-prime residues).
//!
//! - Keygen, encrypt, decrypt — per-prime, straightforward.
//! - HomAdd — per-prime pointwise.
//! - HomMul — **HPS** ([`hps`]): 보조 basis P 위 NTT tensor + exact RNS scale-and-round. Q 크기 제한 없음
//!   (SEAL n=4096, Q≈2^109 동작). 결과 3 성분 → [`relin`] (special prime hybrid key switching) 으로 2 성분.
//! - Decrypt — RNS-native (`[t·m̃]_Q` 를 Q → {t} 확장). noise budget (진단용) 은 Garner 재구성.
//! - Mod switching — drops highest prime from RNS basis (RNS-native).
//! - Galois 회전 ([`galois`]) — SEAL 행렬 batching 배치에서 `rotate_rows` / `rotate_columns`.
//!
//! 모든 연산에 `Result` 를 돌려주는 `try_*` 판이 있다 (BFV-3, [`crate::error`]) — 외부에서 온 암호문 · 키에는
//! 그쪽을 쓸 것. `try_` 가 없는 기존 이름은 같은 검증을 하고 `Err` 면 panic 하는 **deprecated** wrapper 다
//! (결정 A3 — crate doc 의 "오류 처리").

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
