# pqc-he-rust — 개발 가이드

> 기여 · 개발용 안내: 원칙, 문서 지도, 구현 함정, 빌드 / 테스트 명령, 알려진 gap. 사용자용 소개는 [README](./README.md).

## 프로젝트 개요

KCMVP 검증대상 **외** PQC + 고급 암호 R&D 워크스페이스. KCMVP 모듈 저장소 ([crypto-module-kcmvp](https://github.com/jimbo111/crypto-module-kcmvp)) 와 완전 분리 (path dependency 양방향 0).

**현 상태 (2026-12-02 Task 13 기준):** 🚧 구현 진행 — ~24,100 LOC (Rust + shim). `cargo test --workspace --release` **450 pass** (2026-12-12 aarch64 macOS 실측, doc test 포함; `--features slh-dsa/nist-acvp` 454; SEAL cross-check 는 `SEAL_PREFIX` 가 있을 때 추가로 돈다), clippy `-D warnings` 는 로컬 toolchain 에서 0 (CI 의 stable toolchain 에서는 실패 — 아래 gap #1), rustdoc 0 warning, MSRV 1.85 ✅. [`dir/REVIEW-2026-11.md`](./dir/REVIEW-2026-11.md) 37 건 **전부 처리**. [`dir/DECISIONS-PENDING.md`](./dir/DECISIONS-PENDING.md) 의 결정은 **전부 확정** (2026-11-10) — 미결 없음. **2026-12 내부 보안 검토 (자체 수행, 독립 감사 아님) · 리팩터 · 성능** finding 대응표 = [`dir/AUDIT-2026-12.md`](./dir/AUDIT-2026-12.md) (보안 finding 전부 patch). **알려진 gap #2–#5 는 2026-12-02 Task 13 에서 닫힘** (장시간 fuzz, CDT, `try_*` 우선 + panic 판 deprecated, 4-way Keccak). **Task 14 (같은 날): 8 fuzz target × ≈ 1 h 53 m, 0 crash** (`fuzz/longrun.sh`).
- Track 1 (SLH-DSA): ✅ NIST ACVP curated subset (keyGen · deterministic sigGen = fast 6 변종; external hedged + ctx sigGen = 12 변종 각 1 case; sigVer = SHA2-128f · SHAKE-128f 14 case — sigGen / sigVer 는 `--features nist-acvp`) + **liboqs 0.15 양방향 (12 변종 24 test, Linux 에서 실측 — A1 확인)**. Phase 12: stable 성질 테스트 + cargo-fuzz (SLH 5 target, 12 변종 전부) + dudect. SHAKE 는 **4-way batched Keccak** (`hash/keccak_x4.rs`, safe autovectorize). **응용 API = `slh_dsa::keys::{SigningKey<P>, VerifyingKey<P>}`** — hedged 기본, verify-before-release, drop 시 zeroize. `try_generate` / `try_sign` (RNG 실패 → `Err`), `verify` 는 `#[must_use]`, `verify_strict` → `Result`. 저수준 positional 함수는 `slh_dsa::hazmat::slh_*` (ACVP/KAT 용; crate root 재노출 없음). 일회용 서명 부품 WOTS+ / XMSS / FORS / hypertree 는 `slh_dsa::hazmat::{wots,xmss,fors,ht}` 로만 열려 있다. `SlhParam` / `HashFns` 는 sealed.
- Track 2 (BFV): 🟡 RNS BFV — **HPS HomMul** (Q 크기 무제한, 이전 lifted 구현과 bit-exact), **special-prime relin** (≤ 1 bit), batching, RNS-native mod switch / decrypt, noise budget, `security_level()`. secret 기본 = uniform ternary. SEAL 파라미터 n=4096 (data 72 bit + special 37 bit, depth 1) 와 **n=8192 (`BFVDefault(8192)`, data level 174 bit, depth 5 — Q < 2^127 제한 해제)** 에서 동작. **Galois 회전** (`rotate_rows` / `rotate_columns`, SEAL 행렬 배치). **SEAL 4.3.2 live cross-check ✅ 15 test** (양방향 복호, HomMul/relin, mod switch bit-exact, 행렬 batching 배치 일치, 회전, n=8192·16384·32768 — HE Standard 128-bit 표 전 범위; noise budget 일치) — `SEAL_PREFIX` 필요. 신뢰할 수 없는 암호문 · 키는 `validate()` / `try_*` (`bfv::Error`); **panic 판은 `#[deprecated]` (bfv 0.2.0, 결정 A3 재결정)**; params · key 필드는 private + getter. 오류 분포 선택 `ErrorDist::{Cbd, Gaussian}` (기본 CBD(21), CDT σ = 3.19). 암호화는 SEAL 과 같은 `round(Q·m/t)` scaling + key level (QP) 암호화 → fresh budget 이 SEAL 과 같다 (n=4096 49 bit). single-prime 은 k=1 RNS 위의 얇은 층.
- 문서와 코드가 다르면 **코드가 진실**. 상세 gap 은 아래 "알려진 gap" + `dir/PROGRESS.md` Task 6.

**Track 구조:**
- **Track 1** — SLH-DSA / SPHINCS+ (FIPS 205 final, 12 parameter sets) pure-Rust from-scratch + liboqs 0.15.0 cross-check
- **Track 2** — Lattice math foundation (R_q + NTT + RNS/exact base extension + samplers) + BFV homomorphic encryption (single-prime + multi-prime RNS, HPS HomMul, special-prime relin) + SEAL 4.3.2 cross-check

## 핵심 원칙

| 항목 | 결정 |
|---|---|
| KCMVP boundary | 본 워크스페이스 = 외부. KCMVP 모듈 (crypto-module-kcmvp) 의 Cargo.toml 에 dep 추가 절대 X. |
| TDD | failing KAT first. round-trip → cross-check → fuzz. |
| Cross-validation | 모든 알고리즘은 ≥ 1 개 외부 oracle (liboqs / SEAL / OpenFHE / NIST ACVP) 와 byte-exact 또는 black-box equivalence 검증. |
| 의존성 | well-maintained pure-Rust crate. C/C++ 는 feature-gated optional만. |
| Zeroize | 모든 CSP 보유 타입에 `#[derive(Zeroize, ZeroizeOnDrop)]` |
| CT compare | `subtle::ConstantTimeEq` — secret comparison. |
| 주석 언어 | 한국어. 파일/심볼명은 영문. |
| 커밋 단위 | 논리적 변경 1 개 = 1 커밋. Phase 끝에 commit. |

## Phase 별 plan

| 문서 | 역할 |
|---|---|
| [`dir/README.md`](./dir/README.md) | Phase 체크포인트 표 — 처음 읽을 문서 |
| [`dir/track-1-slh-dsa.md`](./dir/track-1-slh-dsa.md) | Track 1 phase-by-phase TDD plan |
| [`dir/track-2-lattice-bfv.md`](./dir/track-2-lattice-bfv.md) | Track 2 phase-by-phase TDD plan |
| [`dir/cross-test-harness.md`](./dir/cross-test-harness.md) | 외부 oracle 통합 (build.rs, FFI 패턴, CI matrix) |
| `dir/PROGRESS.md` | 시간순 작업 일지 (Task 1–14) |
| [`dir/fuzz-campaign-2026-12.md`](./dir/fuzz-campaign-2026-12.md) · [`dir/fuzz-campaign-bfv-2026-12.md`](./dir/fuzz-campaign-bfv-2026-12.md) | 장시간 fuzz campaign (SLH 12 변종 · BFV) — 방법, target 별 결과, 재현 명령 |
| [`dir/AUDIT-2026-12.md`](./dir/AUDIT-2026-12.md) | 2026-12 내부 보안 검토 finding (BFV-1…11, SLH-1…8, LM) → 수정 커밋 → 회귀 테스트 |
| [`dir/perf-notes.md`](./dir/perf-notes.md) | BFV 연산 timing (before/after, 측정 방법) |
| [`dir/noise-notes.md`](./dir/noise-notes.md) | BFV noise 증가 식 + 실측 budget 표 + 파라미터 고르는 순서 |
| [`dir/DECISIONS-PENDING.md`](./dir/DECISIONS-PENDING.md) | **결정 항목** (A1–A5, B1–B12, C1–C2) — 체크박스 + 선택지 + 권고 + 결정 후 할 일. 하단에 **잠정 적용 표** (Task 9) |
| [`dir/REVIEW-2026-11.md`](./dir/REVIEW-2026-11.md) | finding R-01…R-37 (**전부 처리 완료**) (severity S1–S5, evidence, patch sketch, test plan) + 7 batch 순서 (이력) |

## ⚠️ 1순위 KAT-breaker 함정 (실 구현 시작 시 매번 확인)

| Track | 함정 | 방어 |
|---|---|---|
| 1 | FORS index 추출 **big-endian** `base_w` (round-3 는 little-endian) | `track-1-slh-dsa.md` Phase 6.1 의 `fors_msg_to_indices` |
| 1 | ADRS type 5 (`WOTS_PRF`), 6 (`FORS_PRF`) — FIPS 205 신규 (일부 reference 가 6/8 로 잘못 인용) | `track-1-slh-dsa.md` Phase 2.1 의 enum |
| 1 | SHA-2 n≥24 변종에서 H/T_l/PRF_msg/H_msg = **SHA-512** (n=16 만 SHA-256) | `track-1-slh-dsa.md` Phase 3.5 분기 |
| 1 | SHA-2 변종은 22-byte **compressed ADRS** (SHAKE 는 32-byte raw) | `track-1-slh-dsa.md` Phase 3.5 |
| 2 | ψ = primitive **2n**-th root (negacyclic), ω = primitive n-th root (cyclic) — 헷갈리면 add 만 맞고 mul silent wrong | `track-2-lattice-bfv.md` Phase 3, verify `ψ^n ≡ -1 (mod q)` |
| 2 | BFV `(t/q) scale-down after mul` vs BGV `mod switch` — 빠뜨리면 noise 폭발 | `track-2-lattice-bfv.md` Phase 7.1 |
| 2 | SEAL serialization version-locked — raw coefficient I/O 만 cross-test | `cross-test-harness.md` §3.5 |
| 2 | lifted-CRT 경로의 i128·u128 **silent wrap** — 비테스트 bfv 코드에는 lifted 경로가 없다 (HPS · Garner). lifted 함수 (`to_lifted_u128` 등, `#[doc(hidden)]`) 는 bit-exact **테스트 참조** 전용 | 남은 lifted 함수의 `assert!` 지우지 말 것 |
| 1 | SHAKE256 은 `keccak::f1600` 위 **직접 sponge** (`hash/shake.rs`) — `sha3` 는 test oracle. 바꾸면 `direct_sponge_matches_sha3_for_all_lengths` + ACVP 로 확인 | `slh-dsa/src/hash/shake.rs` |
| 1 | HMAC 을 RustCrypto `hmac` 으로 "교체" 하지 말 것 — 0.12.1 은 키 블록을 zeroize 하지 않음 (test oracle 로만 사용) | `hash/sha2.rs` `hmac_matches_rustcrypto_hmac_oracle` |
| 2 | **source 상 branchless 인 mask 산술 (`x − (q & mask)`) 을 LLVM 이 분기로 되돌린다** — 실측 (NTT, add/sub). mask 는 반드시 `mod_arith::ct_mask` 로 만들 것 — **`black_box` 는 공개 상수 0 에만** 건다 (secret mask 자체를 black_box 하면 stack slot 에 spill 되어 secret bit 가 남는다, `tests/stack_residue.rs` 차분 테스트). 바꾼 뒤엔 `ct_smoke` 로 확인 | `lattice-math/tests/ct_smoke.rs` |
| 2 | `Modulus::mul` 은 **모든 u64 입력에 정확** (full-width Barrett). HAC Barrett (x < q² 전제) 로 "최적화" 하면 미정규화 입력 caller 가 조용히 틀림 | `mod_arith.rs` `barrett_reduce_matches_rem_for_all_u128` |
| 2 | `RnsBasis::q_total` 은 `Option<u128>` — **Q ≥ 2^127 이면 `None`**. u128 CRT (`from_rns_u128`, `to_lifted_u128`) 는 작은 Q 의 테스트 전용. 큰 Q 의 크기·중심화는 `q_bits()` / `centered_abs_bits()` (Garner, 정확) | `lattice-math/src/rns.rs` |
| 2 | HPS `BaseConverter` 의 f64 보정 — 값이 ±A/2 근처일 때만 다른 대표값 (반올림 경계, 무해). Q / P 소수 ≤ 64 개 (15 항마다 reduce) | `lattice-math/src/rns.rs`, `bfv/src/rns_bfv/hps.rs` 모듈 doc |
| 1 | SLH-DSA `SlhParam` 과 `HashFns` 를 따로 넘기는 저수준 generic 은 N 이 다른 조합을 받는다 — 진입부 `assert_eq!(H::N, P::N)`. 응용은 `P::Hash` 를 쓰는 타입 API 로 | `slh-dsa/src/keys.rs` |
| 2 | **합성수 modulus 가 조용히 통과** — `ψ^n ≡ −1` 검사는 q 소수일 때만 primitivity 를 보장. plan 문서의 "SEAL prime" 3 개 중 2 개, 테스트 상수 `Q_LARGE` 가 합성수였음 | REVIEW R-02/R-03 — 상수 추가 시 Miller-Rabin 으로 확인 |
| 2 | ψ brute-force 탐색은 O(q/2n) — 36-bit prime 에서 ~2^23 후보, 60-bit 에선 불가 | REVIEW R-17 — cofactor 방법 `g^((q−1)/2n)` (µs) |
| 2 | **SEAL 은 마지막 prime 을 special prime 으로 뺀다** — `BFVDefault(4096)` 암호화는 처음 2 prime (≈72 bit) 에서. 3 prime 그대로 쓰면 SEAL 암호문과 basis 불일치 | `noise-notes.md` §3.3, 결정 B2 — cross-check 는 `RnsBfvParams::from_coeff_modulus(n, seal_primes, ..)` (마지막 = special prime) 로 |
| 2 | single-prime relin base 2^16 은 첫 곱셈만큼 noise 를 먹는다 (RNS relin 은 special prime 이라 ≤ 1 bit) | `noise-notes.md` §3.2 / §3.3 |
| 2 | **SEAL shim 에 seed 를 넘기면 모든 암호화가 같은 (u, e1, e2) 를 재사용** — SEAL 4.3.2 고정 seed `Blake2xbPRNGFactory` 는 `create()` 마다 같은 stream | 테스트는 `seed = NULL` (OS 난수). `seal_encryptions_are_randomized` |
| 1 | SHA-2 / HMAC 상태를 `sha2` hasher 로 되돌리면 SK.seed · HMAC midstate 가 stack 에 남는다 (SLH-1/3). 서명 중간 결과를 `Vec` 으로 만들면 fault 경로에서 해제 heap 에 남는다 (SLH-2) | `slh-dsa/tests/{stack_residue,fault_heap_residue}.rs` (release) 로 확인 |
| 2 | dudect 두 class 를 **다른 buffer** 에서 읽으면 주소 · 정렬 차이로 \|t\| 7–17 거짓 양성 | 같은 buffer 에 `random & mask(class)` — `lattice-math/tests/ct_smoke.rs` |
| 2 | **RNS 공개키는 k+1 행** (마지막 = special prime P) — key level (QP) 암호화 후 P 로 나눠 SEAL 과 같은 fresh budget. k 행 (data level) 키도 받지만 budget 이 ≈ 4 bit 작다. `round(Q·m/t)` scaling 을 `⌊Q/t⌋·m` 로 되돌리면 ≈ 6 bit 손실 | `noise-notes.md` §3.6, `bfv/tests/fresh_noise_budget.rs` |
| infra | dudect 는 **부하가 있는 머신에서 거짓 양성** (SLH SHA2-128f sign \|t\| 7.66 — fuzz 동시 실행 중; 조용한 머신 재측정 ≤ 2.2). 판정 전 load average 를 확인하고 반복할 것 | `slh-dsa/tests/ct_smoke.rs` |
| infra | `oqs` / `oqs-sys` Rust binding 사용 시도 (0.11 = liboqs 0.13 lag, `OQS_SIG` layout 불일치) | `cross-test-harness.md` §2.2 — 손으로 쓴 `extern "C"` + `build.rs` link |

## 빌드 & 테스트

```bash
# 워크스페이스 전체 (외부 oracle 없이) — 450 tests (release, doc test 포함; s 변종 6 + timing 10 은 #[ignore])
cargo test --workspace --release
cargo test --workspace --lib   # unit 만

# 품질 게이트 (CI 와 동일 — push 전에 로컬에서도 돌릴 것)
cargo clippy --workspace --all-targets --features slh-dsa/nist-acvp,bfv/seal-interop -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo +1.85 check --workspace --all-targets --features slh-dsa/nist-acvp,bfv/seal-interop   # MSRV
# ⚠️ --all-features 금지: liboqs-interop 이 켜져 build.rs 가 system liboqs 를 요구

# Track 별 단독 빌드 확인
cargo check -p slh-dsa
cargo check -p lattice-math
cargo check -p bfv

# Track 1 cross-checks
cargo test -p slh-dsa --features nist-acvp        # NIST ACVP curated JSON (sigGen 6 + 12 cases, sigVer 14 cases; dep: serde_json 만)
cargo test -p slh-dsa --features liboqs-interop   # macOS: brew install liboqs ≥0.15 / Linux: LIBOQS_PREFIX=<prefix>
cargo test -p slh-dsa --features all-cross-checks # 위 둘 (slh-dsa 에만 존재하는 feature)

# Track 2 cross-check — SEAL 4.3.2 (빌드 절차: bfv/tests/cross_check_seal.rs 상단 doc / cross-test-harness.md §3)
SEAL_PREFIX=<SEAL install prefix> cargo test -p bfv --release --features seal-interop --test cross_check_seal
# SEAL_PREFIX 없이 feature 만 켜면 shim 미빌드 (경고 1 줄) — 게이트용으로는 그대로 OK

# 느린 s 변종 self-roundtrip (release 권장)
cargo test -p slh-dsa --release --lib -- --ignored

# liboqs 0.15.0 빌드 (static, OpenSSL off) 후 interop — 24 test (s 변종 12 개는 release 에서만)
#   cmake -S liboqs -B build -G Ninja -DOQS_BUILD_ONLY_LIB=ON -DBUILD_SHARED_LIBS=OFF -DOQS_USE_OPENSSL=OFF \
#         -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DCMAKE_INSTALL_PREFIX=$PREFIX && cmake --build build && cmake --install build
LIBOQS_PREFIX=$PREFIX cargo test -p slh-dsa --release --features liboqs-interop --test cross_check_liboqs

# cargo-fuzz (nightly, 자체 workspace) — fuzz/README.md
cd fuzz && cargo +nightly fuzz run -O bfv_params_try_new -- -max_total_time=180
cd fuzz && cargo +nightly fuzz run -O bfv_ct_malformed -- -max_total_time=120 -max_len=256   # 악의적 암호문 · 키 → try_*

# 상수 시간 smoke (dudect, informational — |t| < 4.5 면 이 머신에서 누출 미발견. 중앙값도 함께 볼 것)
cargo test -p cross-test-harness --release -- --ignored --nocapture     # 양성 대조 (반드시 LEAK)
cargo test -p lattice-math --release --test ct_smoke -- --ignored --nocapture --test-threads 1
cargo test -p slh-dsa --release --test ct_smoke -- --ignored --nocapture --test-threads 1
```

**빌드 환경 주의**: `liboqs-interop` 는 Rust binding crate 를 쓰지 않는다 (`oqs-sys` 0.11 = liboqs 0.13 lag). `slh-dsa/build.rs` 가 `LIBOQS_PREFIX` (또는 macOS brew) 의 static/shared liboqs 를 직접 link.

## 알려진 gap (2026-12-02 Task 14 갱신 — 우선순위순)

| # | Gap | 위치 / 다음 행동 |
|---|---|---|
| 1 | CI (`ci` workflow) 가 main 에서 실패 상태 — 2026-12-04 실행: `unit` · `msrv` · `seal-interop` 통과, `clippy` 실패 (CI 의 stable toolchain 이 로컬보다 새 lint 를 낸다), `liboqs-interop` 은 취소됨. 이 문서의 게이트 · cross-check 수치는 로컬 실측이다 | clippy lint 수정 또는 clippy toolchain 고정, macOS liboqs job 재실행 |
| 2 | fuzz 는 target 당 ≈ 1 h 53 m (8 target 15 h, 0 crash — `fuzz/longrun.sh`). **다중 worker (`-jobs`/`-fork`) 와 하루 단위는 미실행**; `slh_keys_malformed` · `slh_wots_fors_diff` · `slh_sign_verify` · `bfv_enc_differential` 은 아직 ft 증가 중. `bfv_params_try_new` RSS 증가 = ASan quarantine (누수 아님) | `dir/fuzz-campaign-bfv-2026-12.md` §9, `dir/fuzz-campaign-2026-12.md` §8 |
| 3 | SHAKE 4-way Keccak 은 x86-64 에서만 켜짐 (`cfg!(target_arch)`) — aarch64 NEON 은 미측정. 기본 빌드에서 AVX2 를 쓰려면 runtime detection + `#[target_feature]` = `unsafe` (현 `forbid(unsafe_code)`) — **결정 전에 측정부터** | `slh-dsa/src/hash/keccak_x4.rs` |
| 4 | key level 암호화는 encrypt 가 27–39 % 느리다 (SEAL 과 같은 비용) — 속도가 우선이면 공개키를 data 행 k 개로 잘라 쓸 것 (budget −4 bit) | `noise-notes.md` §3.6 |
| 5 | CDT 는 CBD 보다 ≈ 3.6× 느려 기본값 아님. HE Standard 의 정확한 σ = 8/√(2π) ≈ 3.1915 와 repo 의 3.19 는 다름 (보안 규칙은 3.19 기준) | `bfv/src/security.rs` doc |
