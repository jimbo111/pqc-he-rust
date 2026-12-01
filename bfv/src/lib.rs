//! BFV homomorphic encryption.
//!
//! Track 2 의 메인 crate. `lattice-math` 위에 BFV 풀체 구축. 두 변종 공존:
//! - 최상위 모듈: **single-prime** (`q` 64-bit 1개) — keygen/encrypt/decrypt/HomAdd/HomMul/relin (base 2^w)/batching.
//! - [`rns_bfv`]: **multi-prime RNS** — keygen/encrypt/decrypt/HomAdd/HomMul/relin (special prime)/mod switch.
//!
//! HomMul 은 두 변종 모두 **HPS** ([`rns_bfv::hps`]) — 보조 basis 위 NTT tensor + exact RNS scale-and-round,
//! Q 크기 제한 없음 (SEAL n=4096, Q≈2^109 동작). 이전 lifted-i128 구현은 bit-exact 비교용 test reference 로만
//! 남는다. SEAL cross-check 는 stub (build.rs 없음 — 결정 B2).
//!
//! # 보안 모델 (REVIEW R-13)
//!
//! - **IND-CPA 만** 보장. BFV 는 malleable 하고 IND-CCA 가 아니다.
//! - **장기 키로 신뢰할 수 없는 암호문을 복호화해 그 결과 (또는 성공/실패 여부) 를 외부에 돌려주지
//!   말 것.** 공격자가 고른 암호문의 복호화 결과를 반복 관찰하면 secret key 를 복구할 수 있다
//!   (decryption-oracle key-recovery, 예: Chenal–Tang 2014).
//! - 상수 시간 범위 (결정 B7): 기본 sampler (uniform ternary, CBD) 와 `Modulus` 산술 (Barrett / Shoup,
//!   branchless 보정) 은 secret 값에 따라 분기·나눗셈하지 않는다. 예외: opt-in `SecretDist::SparseTernary`
//!   (Fisher-Yates), 공개값 전용 `pow`/`inv`. 컴파일러 수준 CT 보장은 아니다.
//! - 보안 수준: [`params::BfvParams::security_level`] / [`rns_bfv::RnsBfvParams::security_level`] —
//!   HE Standard ternary 표, uniform secret + CBD η ≥ 21 일 때만 값을 낸다. preset (`toy_*`) 은 `None`.
//!   RNS 변종은 **key-switching special prime 까지 포함한 `Q·P`** 로 판정한다 (relin / Galois key 가 그 modulus
//!   위의 RLWE 표본) — SEAL 과 같은 구조는 [`rns_bfv::RnsBfvParams::from_coeff_modulus`].
//!
//! Phase 진행 상태는 [`../../dir/README.md`](../../dir/README.md) 참조.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod error;
pub mod params;
pub mod secret;
pub mod security;
pub mod keygen;
pub mod ciphertext;
pub mod encrypt;
pub mod decrypt;
pub mod ops;
pub mod relin;
pub mod encoder;

// Multi-prime RNS BFV (Phase 10/12 prerequisite).
pub mod rns_bfv;

pub use ciphertext::Ciphertext;
pub use error::ParamError;
pub use keygen::{keygen, PublicKey, SecretKey};
pub use params::BfvParams;
pub use secret::SecretDist;
