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
//! 남는다. SEAL 4.3.2 cross-check 는 **live** (결정 B2): `bfv/tests/cross_check_seal.rs` 15 test — `build.rs` 가
//! `SEAL_PREFIX` 의 SEAL 에 C shim 을 link 한다 (feature `seal-interop`; `SEAL_PREFIX` 없이는 shim 미빌드).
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
//!   `try_apply_galois` / `try_rotate_*`, `try_mod_switch`, `try_encrypt`) 은 [`Error`] 를 돌려준다 — index panic
//!   이나 "q 이상인 residue 가 조용히 퍼지는" 일은 없다. 같은 오류로 panic 하는 기존 이름은 **deprecated** 다
//!   (아래 "오류 처리"; panic = DoS). 평가 키는 필드가 비공개이고 `try_from_parts` 로만 외부 성분을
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
//! # 오류 처리 — `Result` 우선 (결정 A3, 2026-12-01)
//!
//! 호출자가 넘긴 데이터로 실패할 수 있는 모든 공개 함수는 **`try_*` 가 본체**이고 `Result` 를 돌려준다
//! (연산 입력 → [`Error`], 파라미터 → [`ParamError`]). 같은 이름에서 `try_` 를 뗀 **panic 판은 삭제하지 않고
//! `#[deprecated(since = "0.2.0")]`** 로 남긴다 — `try_*` 를 부르고 `Err` 면 그 메시지로 panic 하는 얇은 wrapper 이며,
//! 호출하면 컴파일 경고가 `try_*` 를 안내한다. crate 안의 비테스트 코드는 deprecated 함수를 부르지 않는다.
//!
//! | 범위 | deprecated (panic) | 대체 (`Result`) |
//! |---|---|---|
//! | single-prime 연산 | [`encrypt::encrypt`], [`decrypt::decrypt`], [`decrypt::invariant_noise_budget`], [`ops::hom_add`], [`ops::hom_mul`], [`relin::keygen_relin`], [`relin::relinearize`] | 같은 모듈의 `try_*` |
//! | RNS 연산 ([`rns_bfv`]) | `encrypt`, `decrypt`, `invariant_noise_budget`, `hom_add`, `hom_mul`, `keygen_relin`, `relinearize`, `galois_elt_from_step`, `keygen_galois`, `apply_galois`, `rotate_rows`, `rotate_columns`, `mod_switch`, `next_level_params` | 같은 모듈의 `try_*` |
//! | 파라미터 생성자 | [`BfvParams::new`], [`BfvParams::new_auto_psi`], `RnsBfvParams::{new, new_auto_psi, new_with_special_prime, from_coeff_modulus}`, [`encoder::BatchEncoder::new`] | `try_new`, `try_new_auto_psi`, `try_with_special_prime`, `try_from_coeff_modulus` |
//! | batching | `BatchEncoder::{encode, decode, encode_matrix, decode_matrix}` | `try_encode`, `try_decode`, `try_encode_matrix`, `try_decode_matrix` |
//! | HPS 저수준 | `HpsContext::{new, hom_mul, decrypt_scale}` (검증 없음) | `try_new`, `try_hom_mul`, `try_decrypt_scale` |
//! | (이전부터) | `rns_bfv::mod_switch::switch_sk` | [`rns_bfv::RnsSecretKey::at_level`] |
//!
//! 범위를 정한 기준:
//!
//! - **deprecated 대상 = panic 이 호출자 데이터로 도달 가능한 함수.** 연산 함수뿐 아니라 파라미터 생성자의 panic
//!   판 (`new*`, `from_coeff_modulus`) 도 포함한다 — 결정문은 "연산 함수" 를 말하지만, 파라미터는 이미 `try_new`
//!   가 본체였고 (2026-11-10) `new` 는 임의의 `(n, q, t, …)` 로 panic 한다. 한쪽만 남기면 "panic 판은 경고" 라는
//!   규칙에 예외가 생긴다. preset (`BfvParams::toy_*`) 은 상수 입력이라 실패할 수 없으므로 그대로다 (안에서
//!   `try_*` + `expect`).
//! - **`try_*` 가 없던 것은 먼저 추가했다**: `BatchEncoder::try_encode*` / `try_decode*` (길이 · 범위),
//!   `HpsContext::try_new` (파라미터 검증) / `try_hom_mul` / `try_decrypt_scale` (모양 · 범위).
//! - **실패할 수 없는 함수는 그대로다** (둘 다 필요 없음): [`keygen()`] / [`rns_bfv::keygen()`] (검증된 params 만
//!   받는다), getter, `validate`, [`security`] 의 표 조회, [`error::fresh_noise_bound`], `ErrorDist::cbd` (범위는
//!   params 에 넣을 때 `Result` 로 검증).
//! - **예외 (panic 판이 deprecated 가 아님)**: [`SecretDist::sample_signed`] / [`ErrorDist::sample_signed`] —
//!   params 를 거치지 않고 직접 만든 분포 (`SparseTernary(h)` 의 `h > n`, `Cbd { eta }` 의 `η ∉ [1, 32]`) 로 부르면
//!   하위 sampler 의 assert 로 panic 한다. 이 둘은 keygen / encrypt 본체가 **검증된 params 의 분포로** 부르는 내부
//!   경로이기도 해서 deprecated 로 만들 수 없다 (분포는 `with_secret_dist` / `with_error_dist` / `try_gaussian` 이
//!   `Result` 로 검증한다 — 직접 부를 때의 전제는 각 함수 doc).
//! - `#[deprecated]` 는 **inherent 함수 · 메서드에만** 달았다. trait impl 의 메서드에는 lint 가 적용되지 않지만,
//!   이 crate 의 공개 trait impl (`Debug`, `Display`, `Zeroize`, `Default`, `From`) 은 panic 하지 않아 해당이 없다.
//! - deprecated wrapper 의 동작 (같은 검증 + 같은 메시지로 panic) 은 테스트가 고정한다
//!   (`bfv/tests/malformed_inputs.rs` — 그 테스트들만 `#[allow(deprecated)]`).
//!
//! ```compile_fail
//! // panic 판은 deprecated — 경고를 오류로 올리면 컴파일되지 않는다 (속성이 빠지면 이 doctest 가 실패한다).
//! #![deny(deprecated)]
//! let p = bfv::BfvParams::toy_n4();
//! let (sk, pk) = bfv::keygen(&mut rand_chacha::ChaCha20Rng::from_seed([0; 32]), &p);
//! use rand_chacha::rand_core::SeedableRng;
//! let ct = bfv::encrypt::encrypt(&mut rand_chacha::ChaCha20Rng::from_seed([1; 32]), &p, &pk, &[1, 2, 3, 4]);
//! assert_eq!(bfv::decrypt::decrypt(&p, &sk, &ct), [1, 2, 3, 4]);
//! ```
//!
//! ```
//! // 대조: 같은 일을 `try_*` 로 — `deny(deprecated)` 아래에서도 컴파일되고, 틀린 입력은 `Err` 다.
//! #![deny(deprecated)]
//! use rand_chacha::rand_core::SeedableRng;
//! let p = bfv::BfvParams::toy_n4();
//! let (sk, pk) = bfv::keygen(&mut rand_chacha::ChaCha20Rng::from_seed([0; 32]), &p);
//! let mut rng = rand_chacha::ChaCha20Rng::from_seed([1; 32]);
//! let ct = bfv::encrypt::try_encrypt(&mut rng, &p, &pk, &[1, 2, 3, 4])?;
//! assert_eq!(bfv::decrypt::try_decrypt(&p, &sk, &ct)?, [1, 2, 3, 4]);
//! assert_eq!(bfv::encrypt::try_encrypt(&mut rng, &p, &pk, &[8, 0, 0, 0]).err(), Some(bfv::Error::PlaintextRange));
//! assert!(bfv::BfvParams::try_new_auto_psi(4, 7681, 7681, bfv::SecretDist::UniformTernary, 1).is_err());
//! # Ok::<(), bfv::Error>(())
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
//! let mut p = bfv::rns_bfv::RnsBfvParams::try_new_auto_psi(4, vec![7681, 65537], 8, bfv::SecretDist::UniformTernary, 1).unwrap();
//! p.t = 16;
//! ```
//!
//! ```compile_fail,E0616
//! // s_coeff 와 NTT cache s_ntt 를 따로 건드릴 수 없다.
//! use rand_chacha::rand_core::SeedableRng;
//! let p = bfv::rns_bfv::RnsBfvParams::try_new_auto_psi(4, vec![7681, 65537], 8, bfv::SecretDist::UniformTernary, 1).unwrap();
//! let (mut sk, _) = bfv::rns_bfv::keygen(&mut rand_chacha::ChaCha20Rng::from_seed([0; 32]), &p);
//! sk.s_ntt.residues[0][0] = 1;
//! ```
//!
//! ```compile_fail,E0616
//! // key-switching key 의 special prime 은 params 가 정한다.
//! use rand_chacha::rand_core::SeedableRng;
//! let p = bfv::rns_bfv::RnsBfvParams::try_new_auto_psi(4, vec![7681, 65537], 8, bfv::SecretDist::UniformTernary, 1).unwrap();
//! let mut rng = rand_chacha::ChaCha20Rng::from_seed([0; 32]);
//! let (sk, _) = bfv::rns_bfv::keygen(&mut rng, &p);
//! let mut rk = bfv::rns_bfv::relin::try_keygen_relin(&mut rng, &p, &sk).unwrap();
//! rk.special_prime = 17;
//! ```
//!
//! ```
//! // 대조: 같은 일을 하는 검증된 경로는 컴파일되고 동작한다.
//! use rand_chacha::rand_core::SeedableRng;
//! let p = bfv::rns_bfv::RnsBfvParams::try_new_auto_psi(4, vec![7681, 65537], 8, bfv::SecretDist::UniformTernary, 1).unwrap();
//! assert_eq!((p.n(), p.t(), p.primes()), (4, 8, &[7681u64, 65537][..]));
//! assert!(p.clone().with_secret_dist(bfv::SecretDist::SparseTernary(5)).is_err());
//! let mut rng = rand_chacha::ChaCha20Rng::from_seed([0; 32]);
//! let (sk, _) = bfv::rns_bfv::keygen(&mut rng, &p);
//! let rk = bfv::rns_bfv::relin::try_keygen_relin(&mut rng, &p, &sk).unwrap();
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
