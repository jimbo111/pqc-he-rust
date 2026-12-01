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
//! - **신뢰할 수 없는 입력** (BFV-3): 암호문 · 공개키 · 평가 키는 모양과 범위가 보장되지 않는다. 모든 연산은
//!   진입부에서 `validate` 를 부르며, `try_*` 판 (`try_decrypt`, `try_hom_add`, `try_hom_mul`, `try_relinearize`,
//!   `try_apply_galois` / `try_rotate_*`, `try_mod_switch`, `try_encrypt`) 은 [`Error`] 를 돌려주고 기존 이름은 같은
//!   오류로 panic 한다 — index panic 이나 "q 이상인 residue 가 조용히 퍼지는" 일은 없다. 외부 입력을 다루는
//!   서비스는 `try_*` 를 쓸 것 (panic = DoS). 평가 키는 필드가 비공개이고 `try_from_parts` 로만 외부 성분을
//!   받는다. 자세한 내용은 [`error`] 모듈 doc. 검증은 모양·범위만 본다 — 위의 decryption-oracle 경고는 그대로다.
//!
//! - **난수원** (BFV-4): 비밀을 만드는 모든 진입점 (keygen, encrypt, relin / Galois keygen,
//!   [`SecretDist::sample_signed`]) 은 `R: RngCore + CryptoRng` 를 요구한다 — 통계용 PRNG (`SmallRng`, 카운터 등)
//!   를 실수로 넘기면 컴파일되지 않는다. 테스트의 고정 seed 는 `ChaCha20Rng` (CSPRNG) 로.
//!
//! ```compile_fail,E0277
//! // `CryptoRng` 가 아닌 RNG 로는 키를 만들 수 없다.
//! struct Counter(u64);
//! impl rand_core::RngCore for Counter {
//!     fn next_u32(&mut self) -> u32 { self.next_u64() as u32 }
//!     fn next_u64(&mut self) -> u64 { self.0 += 1; self.0 }
//!     fn fill_bytes(&mut self, d: &mut [u8]) { d.fill(0) }
//!     fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), rand_core::Error> { d.fill(0); Ok(()) }
//! }
//! let _ = bfv::keygen(&mut Counter(0), &bfv::BfvParams::toy_n4());
//! ```
//!
//! ```
//! // 대조: 같은 코드에 `CryptoRng` 표시만 더하면 컴파일된다 (위 실패가 다른 이유가 아님을 고정).
//! struct Counter(u64);
//! impl rand_core::RngCore for Counter {
//!     fn next_u32(&mut self) -> u32 { self.next_u64() as u32 }
//!     fn next_u64(&mut self) -> u64 { self.0 += 1; self.0 }
//!     fn fill_bytes(&mut self, d: &mut [u8]) { d.fill(0) }
//!     fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), rand_core::Error> { d.fill(0); Ok(()) }
//! }
//! impl rand_core::CryptoRng for Counter {}
//! fn accepts<R: rand_core::RngCore + rand_core::CryptoRng>(_: fn(&mut R, &bfv::BfvParams) -> (bfv::SecretKey, bfv::PublicKey)) {}
//! accepts::<Counter>(bfv::keygen);
//! ```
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
pub use error::{Error, ParamError};
pub use keygen::{keygen, PublicKey, SecretKey};
pub use params::BfvParams;
pub use secret::SecretDist;
