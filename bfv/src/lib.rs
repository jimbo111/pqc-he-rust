//! BFV homomorphic encryption.
//!
//! Track 2 의 메인 crate. `lattice-math` 위에 BFV 풀체 구축. 두 변종 공존:
//! - 최상위 모듈: **single-prime** (`q` 64-bit 1개) — keygen/encrypt/decrypt/HomAdd/HomMul/relin (base 2^w)/batching.
//! - [`rns_bfv`]: **multi-prime RNS** — keygen/encrypt/decrypt/HomAdd/HomMul/relin (special prime)/mod switch.
//!
//! **산술 구현은 하나다** (REF-13): single-prime 변종은 k = 1 인 RNS 변종이다. [`BfvParams`] 는 data prime 하나짜리
//! `RnsBfvParams` (special prime 없음) 를 감싸고, 최상위 keygen / encrypt / decrypt / noise budget / HomAdd / HomMul
//! 은 [`rns_bfv`] 의 본체를 그대로 부른다 — 암호문 · 키는 한 행짜리 view 로 넘어가 다항식 복사가 없고, 같은 seed 에서
//! 두 변종의 출력은 bit 단위로 같다. single-prime 쪽에 따로 남는 알고리즘은 base-2^w relin ([`relin`]) 뿐이다.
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
//!   HE Standard ternary 표, uniform secret + 오차 σ ≥ 3.19 (CBD η ≥ 21, 또는 Gaussian σ ≥ 3.19) 일 때만 값을
//!   낸다. preset (`toy_*`) 은 `None`.
//! - 오차 분포: 기본 CBD(η), 선택으로 CDT discrete Gaussian `D_{Z,σ}` ([`ErrorDist`],
//!   `with_error_dist`) — 둘 다 constant-time sampler.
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
//! # 불변식을 지키는 API (REF-6 / REF-7 / REF-8)
//!
//! 파라미터 ([`BfvParams`], [`rns_bfv::RnsBfvParams`]), 비밀키, 평가 키 (`RelinKey`, `KeySwitchKey`, `GaloisKeys`)
//! 의 필드는 **비공개**다 — 읽기는 getter, 만들기 / 바꾸기는 검증하는 생성자 (`try_new*`, `with_secret_dist`,
//! `from_coeffs` / `from_coeff_residues`, `at_level`, `try_from_parts`) 로만 한다. 이전엔 `pub` 필드로 검증을
//! 우회할 수 있었다:
//!
//! ```compile_fail,E0616
//! // 생성 뒤에 sparse weight 를 범위 밖으로 — 이제 컴파일되지 않는다 (`with_secret_dist` 가 다시 검증).
//! let mut p = bfv::BfvParams::toy_n4();
//! p.secret_dist = bfv::SecretDist::SparseTernary(5);
//! ```
//!
//! ```compile_fail,E0616
//! // t 만 바꾸면 Δ / HPS 사전계산과 어긋났다.
//! let mut p = bfv::rns_bfv::RnsBfvParams::new_auto_psi(4, vec![7681, 65537], 8, bfv::SecretDist::UniformTernary, 1);
//! p.t = 16;
//! ```
//!
//! ```compile_fail,E0616
//! // s_coeff 와 NTT cache s_ntt 를 따로 건드릴 수 없다.
//! use rand_chacha::rand_core::SeedableRng;
//! let p = bfv::rns_bfv::RnsBfvParams::new_auto_psi(4, vec![7681, 65537], 8, bfv::SecretDist::UniformTernary, 1);
//! let (mut sk, _) = bfv::rns_bfv::keygen(&mut rand_chacha::ChaCha20Rng::from_seed([0; 32]), &p);
//! sk.s_ntt.residues[0][0] = 1;
//! ```
//!
//! ```compile_fail,E0616
//! // key-switching key 의 special prime 은 params 가 정한다.
//! use rand_chacha::rand_core::SeedableRng;
//! let p = bfv::rns_bfv::RnsBfvParams::new_auto_psi(4, vec![7681, 65537], 8, bfv::SecretDist::UniformTernary, 1);
//! let mut rng = rand_chacha::ChaCha20Rng::from_seed([0; 32]);
//! let (sk, _) = bfv::rns_bfv::keygen(&mut rng, &p);
//! let mut rk = bfv::rns_bfv::relin::keygen_relin(&mut rng, &p, &sk);
//! rk.special_prime = 17;
//! ```
//!
//! ```
//! // 대조: 같은 일을 하는 검증된 경로는 컴파일되고 동작한다.
//! use rand_chacha::rand_core::SeedableRng;
//! let p = bfv::rns_bfv::RnsBfvParams::new_auto_psi(4, vec![7681, 65537], 8, bfv::SecretDist::UniformTernary, 1);
//! assert_eq!((p.n(), p.t(), p.primes()), (4, 8, &[7681u64, 65537][..]));
//! assert!(p.clone().with_secret_dist(bfv::SecretDist::SparseTernary(5)).is_err());
//! let mut rng = rand_chacha::ChaCha20Rng::from_seed([0; 32]);
//! let (sk, _) = bfv::rns_bfv::keygen(&mut rng, &p);
//! let rk = bfv::rns_bfv::relin::keygen_relin(&mut rng, &p, &sk);
//! assert_eq!(rk.special_prime(), p.special_prime());
//! let same = bfv::rns_bfv::RnsSecretKey::from_coeff_residues(&p, sk.coeff_residues().to_vec()).unwrap();
//! assert_eq!(same.k(), 2);
//! ```
//!
//! 암호문과 공개키의 성분은 공개 필드로 남는다 (공개 데이터이고 직렬화 형식을 crate 가 정하지 않는다) —
//! 대신 모든 연산이 `validate` 를 부른다 (BFV-3).
//!
//! Phase 진행 상태는 [`../../dir/README.md`](../../dir/README.md) 참조.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod error;
pub mod error_dist;
mod kernel;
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
pub use error_dist::ErrorDist;
pub use keygen::{keygen, PublicKey, SecretKey};
pub use params::BfvParams;
pub use secret::SecretDist;
