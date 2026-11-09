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
//! # 보안 모델 (REVIEW R-13)
//!
//! - **IND-CPA 만** 보장. BFV 는 malleable 하고 IND-CCA 가 아니다.
//! - **장기 키로 신뢰할 수 없는 암호문을 복호화해 그 결과 (또는 성공/실패 여부) 를 외부에 돌려주지
//!   말 것.** 공격자가 고른 암호문의 복호화 결과를 반복 관찰하면 secret key 를 복구할 수 있다
//!   (decryption-oracle key-recovery, 예: Chenal–Tang 2014).
//! - 상수 시간 아님: `Modulus::mul` 의 u128 나눗셈, ternary sampler 의 Fisher-Yates 가
//!   secret 의존 timing / 메모리 접근을 가진다 (REVIEW R-09, 결정 B7).
//! - 보안 수준 검사 없음: preset (`toy_n4` 등) 은 정확성 테스트용이며 안전하지 않다. secret 이
//!   fixed-weight sparse ternary 라 HE Standard 표를 그대로 적용할 수 없다 (결정 B11).
//!
//! Phase 진행 상태는 [`../../dir/README.md`](../../dir/README.md) 참조.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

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
pub use keygen::{keygen, PublicKey, SecretKey};
pub use params::BfvParams;
pub use secret::SecretDist;
