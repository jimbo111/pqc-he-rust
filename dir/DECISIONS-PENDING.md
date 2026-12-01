# 결정 대기 항목 — 2026-09-15 코드 리뷰 (Task 6)

> **읽는 법**: 각 항목은 `[ ]` 체크박스 + 선택지 + 리뷰어 권고 + "결정 후 할 일" 로 구성.
> 로컬 세션에서 결정하면 체크박스를 채우고, "결정 후 할 일" 을 그대로 실행한 뒤 이 파일에서 항목을 `## 결정됨` 섹션으로 옮길 것.
> 리뷰 세션은 **cargo 실행 불가** 환경이었음 → §A 는 "이미 적용했지만 확인/되돌림 필요" 항목.
>
> **2026-11-10 — 전부 결정됨.** 사용자가 (1) 잠정 적용한 결정 전부를 **확정**, (2) B2: **이 빌드 환경에서 SEAL 4.3.2
> clone·build 허용** → shim 실구현·검증 완료 (`b0b79d3`), (3) B8: **single-prime 모듈 유지** 를 선택. 남은 미결 없음.
> 아래 Task 9 노트는 기록으로 남긴다.
>
> **2026-11-09 갱신 (Task 9) — 권고안 일괄 적용 (잠정)**: `/goal "patch them and improve"` 지시에 따라 B1, B3, B4, B6,
> B7, B8(이식), B9, B11, B12 를 **권고안대로 적용**했다. 사용자가 명시적으로 고른 것은 아니므로 각 항목에
> `[x] 확정 (2026-11-10)` 으로 표시하고 맨 아래 "결정됨 (잠정)" 표에 되돌릴 커밋을 적었다 — 다르게 결정하면 해당 커밋을
> `git revert`. 같은 날 후속으로 A1–A5, B5, B10, C1, C2 도 권고안 적용.
> **아직 열린 것 (사용자만 결정 가능)**: **B2 (SEAL shim — SEAL 4.3.2 clone·build 권한/환경)**, B8 의 마지막 선택지
> (single-prime 모듈 **삭제** 여부 — 되돌리기 어려운 코드 삭제라 임의로 하지 않음), 그리고 위 잠정 항목 전부의 확인.
>
> **2026-11-09 갱신 (Task 8)**: REVIEW Batch 1–4 + R-06 패치 완료 (232 tests, clippy/rustdoc 0 warning, MSRV 1.85 ✅). A3·A5·B2·B8 에 결과 반영. 남은 패치는 전부 이 파일의 결정에 걸려 있음 — REVIEW §4 체크리스트 참조.
>
> **2026-11-09 갱신 (Task 7)**: Task 6 커밋을 처음으로 컴파일·실행 → `cargo test --workspace --release` **203/203 pass**, ACVP sigGen pass, `s` 변종 6 pass. 각 항목에 근거를 덧붙였고 B11, B12 를 신규 추가. 패치 대상 전체 목록은 [`REVIEW-2026-11.md`](./REVIEW-2026-11.md) (R-01 … R-37).

---

## A. 이미 적용됨 — 확인 또는 되돌림 결정 (1순위: 로컬에서 `cargo test --workspace` 먼저)

### A1. `oqs-sys` 의존성 제거 + `slh-dsa/build.rs` 재작성
- [x] 확정 + **실측 확인 (2026-11-10, `b681ca0`)** — 사용자 허용 후 liboqs 0.15.0 (static, OpenSSL off) 빌드,
  `LIBOQS_PREFIX` 로 `build.rs` 경로 그대로 link → interop 12/12 (+ `s` 변종 추가로 24/24). 아래는 당시 기록: 남은 확인은 liboqs link 1 회: macOS CI job `liboqs-interop` (`f61fa92`) 이 녹색이 되면 확정 (Actions minutes 소진 중이라 미실행).
- **배경**: `oqs-sys` 는 feature 에 선언만 되고 코드에서 미사용 (test 가 raw `extern "C"`). 제거 시 bindgen/cmake/libclang 빌드 요구 사라짐. `build.rs` 는 `LIBOQS_PREFIX` env 우선, macOS 만 brew fallback.
- **위험**: macOS 에서 `cargo test -p slh-dsa --features liboqs-interop` 이 link 실패할 가능성 (이전엔 oqs-sys 의 build script 가 link flag 를 일부 제공했을 수 있음).
- **확인 명령**: `cargo test -p slh-dsa --release --features liboqs-interop` (brew liboqs 설치 머신).
- **되돌림 시**: `git revert 6f709fc` 의 Cargo.toml/Cargo.lock/build.rs 부분만. crypto-bigint 제거(A2)는 별도 유지 가능.
- **권고**: 유지. 실패하면 되돌리지 말고 build.rs 의 link flag 만 보완 (`cargo build -vv` 로 linker line 확인).
- **2026-11-09**: default / `nist-acvp` 빌드는 oqs-sys 없이 정상 확인. **liboqs link 경로는 여전히 미검증** (리뷰 머신에 liboqs 없음) — macOS 에서 위 확인 명령 1 회 필요.

### A2. `crypto-bigint` 의존성 제거 (lattice-math)
- [x] 확정 (2026-11-10) — **유지 (제거)**. HPS (`f5137a0`) 이후 큰 정수가 필요한 경로 자체가 없다 (`BaseConverter` 가 basis 크기 무제한).
- **배경**: plan 은 "RNS prime trial / verify" 용도로 예정했으나 코드 참조 0. 현재 u128 산술로 충분 (Q < 2^127 assert).
- **재추가 시점**: SEAL n=8192 (Q ≈ 2^218) 이상을 lifted 방식으로 다루려 할 때 — 단, 그 시점엔 HPS(B1) 로 가야 하므로 사실상 불필요.
- **권고**: 유지 (제거).

### A3. Bound 위반 처리 = `assert!` (panic) 로 통일
- [x] 확정 (2026-11-10) — **혼합**: 파라미터 생성은 `try_new` / `try_new_auto_psi` → `Result<_, ParamError>` (`48bbbf6`), `new` 는 같은 메시지로 panic 하는 wrapper 로 유지. 연산 함수의 assert (성분 수 불일치 등 프로그래머 오류) 는 panic. SLH-DSA 타입 API 는 `Result` (`b761c5a`).
- [x] **2026-12-01 적용 완료** (`0fe26c6`) — panic 판 전부 `#[deprecated(since = "0.2.0")]`, 호출부 `try_*` 로 이전, bfv 0.2.0.
- [x] **2026-12-01 사용자 재결정 — Result 우선**: 연산 함수마다 `try_*` (`Result<_, bfv::Error>`) 가 생긴 뒤 (BFV-3), panic 판은 **`#[deprecated]`** (삭제하지 않음 — 호출부는 경고로 `try_*` 안내). 신뢰할 수 없는 입력은 항상 `try_*` / `validate()`.
- **배경**: `hom_mul` ×2, `rns_bfv::mod_switch`, `rns_bfv::decrypt`, `RnsBasis::new` 에 bound assert 추가. 파라미터가 bound 밖이면 **조용한 오답 → 즉시 panic**. R&D crate 에선 panic 이 정직하지만, 라이브러리 API 로 노출할 계획이면 `Result` 가 맞음.
- **영향**: Result 전환 시 모든 호출부 + 테스트 시그니처 변경 (bfv 전체).
- **권고**: HPS(B1) 완료 전까지 panic 유지. HPS 후 bound 자체가 사라지므로 그때 API 정리.
- **2026-11-09**: SEAL-scale 실측에서 assert 가 의도대로 동작 (HomMul·mod_switch 에서 silent wrap 대신 명확한 메시지로 정지). 단 SLH-DSA 는 입력 길이 검사가 `debug_assert!` 뿐이라 release 에서 15-byte seed 가 63-byte SK 를 만든다 (REVIEW R-05) — 이 결정과 무관하게 `assert!` 승격은 즉시 권장.
- **2026-11-09 (Task 8) 적용 현황**: panic 관례 그대로 유지하며 검사 추가 — `Modulus` q < 2^62, 소수 / 중복 prime, t < q, CBD η, SLH-DSA 길이 (keygen/sign 은 panic, **verify 는 false**). 나중에 `Result` 로 전환하면 이 assert 들이 그대로 `Err` variant 후보 목록이 된다 (`grep -rn "assert" lattice-math/src bfv/src slh-dsa/src/api.rs`).

### A4. `bfv/benches/bfv_ops.rs` (빈 placeholder) 삭제
- [x] 확정 (2026-11-10) — **삭제 유지**. 성능 수치는 커밋 메시지 / REVIEW §7 에 측정 방법과 함께 기록 (criterion 미도입).
- **배경**: 파일 내용이 주석 8줄뿐. `cargo bench` 가 빈 target 을 컴파일하던 상태. perf 는 `tests/perf_smoke.rs` 로 측정 중.
- **권고**: 삭제 유지. B6 (perf) 결정 시 criterion dev-dep 와 함께 정식 bench 추가.

### A5. CI 구성 (`.github/workflows/ci.yml`)
- [x] release 유지 (`9b5f2ff`, Task 8).
- [x] blocking (`9b5f2ff`, Task 8).
- [x] 확정 (2026-11-10) — **추가** (`f61fa92`, B3 과 함께라는 권고대로).
- **배경**: 저장소에 CI 가 없었음. SLH-DSA fast 변종 sign 이 debug 에서 느려 release 로 설정. clippy 클린 여부는 미확인이라 informational.
- **권고**: 로컬 `cargo clippy --workspace --all-targets -- -D warnings` 가 클린이면 blocking 으로 전환. liboqs job 은 B3 (s 변종 확장) 와 함께.
- **2026-11-09**: clippy 는 error 0, warning ~30 (REVIEW R-30 — 대부분 `--fix` 로 자동). R-30 처리 후 blocking 전환 가능. `--all-features` 는 liboqs 없는 머신에서 build.rs panic (R-33) → CI/문서는 feature 를 명시 나열할 것.
- **2026-11-09 (Task 8) 권고대로 적용함** (`9b5f2ff`): R-30 으로 clippy `-D warnings` 0 → clippy job blocking, rustdoc `-D warnings`, MSRV 1.85 job 신설 (실제로 깨져 있던 것을 고침), release 테스트 유지 + `s` 변종 포함. **되돌리려면 이 commit 만 revert.** macOS liboqs job 은 여전히 미결. ⚠️ 이 repo 의 GitHub Actions minutes 가 소진되어 현재 job 이 runner 를 받지 못함 — 모든 명령은 로컬에서 검증.

---

## B. 설계 결정 — 목표 대비 gap 을 어떻게 메울지

### B1. BFV HomMul: HPS 구현 vs 목표 축소
- [x] 확정 (2026-11-10) — **HPS 구현** (`ad0b8af`, `f5137a0`). SEAL n=4096 Q≈2^109 HomMul ✅ 6.8 ms; single-prime n=4096 110 → 2.6 ms.
- **배경**: plan = FullRNS-HPS. 코드 = lifted-CRT i128 (`t·N·Q² + Q < 2^128`). SEAL default n=4096 (Q ≈ 2^109) 에서 Q² ≈ 2^218 → 불가. `RnsBasis::fast_bconv` 는 이미 있음.
- **선택지**:
  - **HPS** (eprint 2018/117; SEAL/OpenFHE default): 보조 basis B, q→B 확장, B 에서 `⌊t·d/q⌉` 근사, B→q. floating-point 없이 정수 근사 + 보정. 구현량 중 (~300 LOC), 문헌·참조 구현 풍부.
  - **BEHZ** (eprint 2016/510): 순수 정수, Montgomery 변환 + Shenoy-Kumaresan 보정. 구현량 중~상. plan 은 stretch 로 분류.
  - **목표 축소**: SEAL cross-check 를 keygen/encrypt/decrypt/HomAdd 만으로 제한 (HomMul 제외). Track 2 의 "SEAL 4 시나리오" 중 2개 포기.
- **결정 후 할 일 (HPS)**: `rns_bfv/params.rs` 에 aux basis + 사전계산 추가 → `rns_bfv/ops.rs::hom_mul` 교체 → bound assert 제거 → n=4096 SEAL prime 3개로 round-trip test → B2.
- **권고**: HPS. SEAL 과 같은 variant 라 cross-test 시 noise 특성까지 비교 가능.
- **2026-11-09 실측**: 현재 lifted 경로의 실 사용 영역 — n=4096 에서 t=2 이면 Q < 2^49.5, t=65537 이면 Q < 2^42 (HE Standard 128-bit 상한 2^109 의 절반 이하). tensor 가 O(N²) 이라 n=4096 HomMul 110–118 ms. HPS 전에 **RNS-native modulus switching (REVIEW R-06)** 을 먼저 하면 bound-free RNS 산술의 연습 + mod_switch 의 SEAL-scale 실패 해결.

### B2. SEAL cross-check 활성화 범위와 시점
- [x] 확정 (2026-11-10, 사용자) — **지금 shim 실구현**, SEAL 4.3.2 를 이 빌드 환경에서 clone·build 허용. `b0b79d3`:
  C++ API shim (data-level 계수 residue 교환), 시나리오 1–3 + 음성 대조 5 test 녹색. noise budget 이 SEAL 과 **일치**
  (fresh 49 / 49, 곱셈 후 HPS 21 / SEAL 21). CI job `seal-interop` (`623aca2`).
- [x] 확정 — `bfv/build.rs` + `cc` (optional build-dep, feature `seal-interop`). `SEAL_PREFIX` 없으면 경고만 (inert).
- **배경**: `c_shims/seal_shim.cpp` 4 함수 전부 NOT_IMPLEMENTED, `build.rs` 없음. SEAL from-source (`-DSEAL_BUILD_SEAL_C=ON`) 는 사용자 머신에서만 가능. Track 2 는 현재 **외부 oracle 0** — CONTRIBUTING.md 원칙 위반.
- **부분 활성화 가능**: keygen export + encrypt/decrypt (시나리오 1, 2) 는 HPS 없이도 n=4096 에서 동작 가능 (우리 encrypt/decrypt 는 lifted 아님 — decrypt 만 `(t+1)·Q < 2^128` 조건, Q ≈ 2^109 이면 OK). HomMul 시나리오 3, 4 만 B1 의존.
- **권고**: 시나리오 1·2 를 먼저 (B1 과 독립), `cc` build-dep 은 그때 추가. 그 자체로 Track 2 의 첫 외부 oracle.
- **2026-11-09 확인**: SEAL 파라미터 (n=4096, SEAL 3 prime Q≈2^109, t=65537) 로 우리 RNS BFV 의 keygen 2.3 ms / encrypt 3.1 ms / decrypt 1.1 ms / round-trip ✅ / HomAdd ✅. **시나리오 1·2 는 지금 바로 가능함이 실증됨.** 남은 준비: ψ 탐색을 cofactor 방법으로 (REVIEW R-17; brute force 는 36-bit prime 에서 ~2^23 후보) — coefficient-domain I/O 만 쓰면 SEAL 과 ψ 일치는 불필요.
- **2026-11-09 (Task 8) 준비 완료 항목**: cofactor ψ (R-17, SEAL 과 같은 **최소** root 를 반환 → NTT-domain 교환도 가능), RNS-native mod switch (R-06, SEAL 3→2→1 동작), noise budget (R-20, SEAL 과 같은 정의 → 숫자 직접 비교), `tests/seal_scale.rs` 회귀 테스트.
- **2026-11-09 (Task 9) — 남은 것은 권한뿐**: HPS (B1) 와 RNS relin (B8) 이 들어가 시나리오 3·4 (HomMul, relin) 도
  우리 쪽 준비 완료. 우리 relin 도 SEAL 과 같은 **special prime hybrid key switching**. shim 실구현에는 SEAL 4.3.2 를
  GitHub 에서 clone·build 해야 하는데, 빌드 환경의 네트워크 정책이 외부 코드 clone/build 를 거부했다 →
  **사용자 결정 필요**: (a) 로컬 머신에서 `SEAL_PREFIX` 로 빌드해 두고 shim 작업, (b) 이 cloud 환경에서 SEAL clone·build 를
  명시적으로 허용, (c) OpenFHE 등 다른 oracle. 하는 일: `bfv/build.rs` (`cc`, feature `seal-interop` 에서만) →
  `c_shims/seal_shim.cpp` 4 함수 (keygen export, encrypt, decrypt, multiply) → coefficient-domain I/O 로 양방향 테스트.
- **⚠️ 새로 확인된 함정 — SEAL 의 special prime**: SEAL 은 `BFVDefault(4096)` 의 **마지막 prime 을 key-switching 전용 special prime** 으로 떼어 두고 암호화·복호화는 **처음 2 prime (≈72 bit)** 의 "data level" 에서 한다. 우리 `RnsBfvParams` 에 3 prime 을 다 넣으면 SEAL 암호문과 basis 가 안 맞는다 → 시나리오 1·2 는 우리 쪽도 `next_level_params(&seal3)` (= 2 prime) 로 맞출 것. 근거: 우리 2-prime fresh budget 51 bit (t=2^16) ↔ SEAL 예제 ~55 bit (t=2^10) — `dir/noise-notes.md` §3.3.

### B3. SLH-DSA `s` 변종 6 + ACVP sigVer 커버리지
- [x] 확정 (2026-11-10) — `s` 변종 ACVP 추가 (`e7c7a0a`, debug 에선 ignore). liboqs 쪽 `s` 는 미추가 (liboqs 없는 환경).
- [x] 확정 (2026-11-10) — sigVer curated JSON 추가 (`e7c7a0a`, 554 KB, 14 cases).
- **배경**: plan 36 ACVP functions / 24 liboqs → 실제 12 / 12. `s` 변종은 hypertree h'=8~9 라 keygen·sign 이 debug 에서 수 분. sigVer 는 negative case (변조 sig) 까지 검증하는 유일한 외부 벡터.
- **권고**: 둘 다 추가하되 `--release` + `--ignored` 로 격리. sigVer 는 param 당 2–3 case 만 curate.
- **2026-11-09**: `s` 변종 6 self-roundtrip 이 release 에서 **합계 4.6 s** — "느려서 제외" 근거 약함. 또 현재 ACVP vector 는 internal + deterministic + context 없음 뿐이라 **hedged (`addrnd`) 경로와 non-empty `ctx` 인코딩은 어떤 외부 oracle 로도 검증된 적 없음** (liboqs 는 빈 ctx) — REVIEW R-15. curate 시 `signatureInterface=external`, `deterministic=false`, non-empty `context` case 를 반드시 포함 권장.

### B4. SLH-DSA CSP 타입 설계
- [x] 확정 (2026-11-10) — `slh_dsa::keys::{SigningKey<P>, VerifyingKey<P>}` 도입 (`b761c5a`). `SlhParam::Hash` 로 hash 계열도 타입이 결정. 저수준 positional API 는 ACVP/KAT 용으로 유지.
- [x] 확정 (2026-11-10) — `SigningKey::generate(rng)` (Alg 21, 3N 한 번에 뽑아 split) + `rand_core` dep (`b761c5a`).
- **배경**: CONTRIBUTING.md 원칙 "모든 CSP 보유 타입에 ZeroizeOnDrop" 인데 SLH-DSA 에 CSP 타입이 없음. 내부 임시 secret 은 zeroize 됨(Task 6). 타입 도입은 public API 변경 (테스트 `sk[..16]` slicing 등 전부 수정).
- **권고**: `SecretKey<P>` 도입 (Deref<Target=[u8]> 로 기존 slicing 유지). Alg 21 은 `rand_core::CryptoRngCore` generic 으로 제공 — 단일 3N 호출 후 순차 split (KAT 관례).

### B5. Error / secret 분포 — CBD vs CDT, fixed-HW vs uniform ternary
- [x] 확정 (2026-11-10) — **CBD η = 21** (preset 기본, `258b372`) + CBD χ² 적합도 test (10^6 sample). CDT 는 보류.
- [x] **2026-12-01 CDT 구현 (gap #3)** — 상수 시간 CDT `D_{Z,σ}` (σ = 319/100, 128-bit 표, tail B = ⌈13.5σ⌉ = 44, 통계 거리 < 2^−122/표본) `lattice_math::sampler::CdtSampler` + bfv `ErrorDist::{Cbd, Gaussian}` 선택 (`with_error_dist`). **기본은 CBD(21) 유지** (출력 불변, CDT 는 ~3.6× 느림). SEAL 15/15 에 Gaussian 시나리오 포함.
- [ ] ~~결정: fixed-Hamming-weight ternary 유지 / SEAL 식 uniform ternary 추가~~ → **B11 로 이동** (보안 근거 포함해 독립 항목화, 2026-11-09). B5 는 error 분포 (CBD η / CDT) 만 다룸.
- **배경**: plan = CDT σ=3.19 + χ² gate. 코드 = CBD(20), σ≈3.16. SEAL 4.x 는 CBD(21) σ≈3.24, secret 은 uniform ternary (HW 고정 아님). black-box 등가성(같은 pk/sk 로 enc↔dec)엔 분포가 무관하지만, noise budget 비교나 보안 파라미터 주장엔 유관.
- **권고**: η=21 로 맞추고 CDT 는 보류. χ² test 는 CBD 에 대해서도 추가 가능 (이론 pmf 가 닫힌 형태) — 10^6 sample, p>0.05.

### B6. Perf 목표 (n=4096 HomMul ≤ 10 ms) 를 지금 추구할지
- [x] 확정 (2026-11-10) — 지금: Barrett + Shoup + Harvey lazy NTT (`a15a4aa`, NTT 6×) 와 HPS (`f5137a0`) 로 **목표 ≤ 10 ms 달성** (SEAL-scale 6.8 ms).
- **배경**: `Modulus::mul` = u128 `%` (느리고 **variable-time division** — decrypt 에서 secret `s` 와 곱함 → timing side-channel 표면). NTT 는 butterfly 마다 strict reduce.
- **권고**: HPS·SEAL 이후. 단, **CT 관점**에선 Montgomery/Barrett 이 perf 가 아니라 side-channel 이슈이므로 B7 과 묶어 판단.

### B7. Constant-time 범위 선언
- [x] 확정 (2026-11-10) — CT 화: uniform ternary / CBD sampler branchless (`35b318f`), `Modulus` 산술 나눗셈·분기 제거 (`a15a4aa`). 범위 밖: sparse `sample_ternary_hw` (opt-in), `pow`/`inv` (공개값), f64 base extension (값 무관 연산), 컴파일러 수준 보장 없음.
- **배경**: `subtle::ct_eq` 는 SLH-DSA verify 의 public 값 비교에만 사용. BFV 는 secret 곱셈이 `%`, ternary sampler 는 secret-dependent swap index. plan 의 "CT samplers" 문구는 Task 6 에서 제거.
- **권고**: 명시적 "non-CT R&D" 선언. KCMVP root 통합 시점에 CT 화.
- **2026-11-09 보강**: 리뷰 결과 **SLH-DSA 는 구조적으로 CT** (secret 의존 분기·인덱스 없음; WOTS chain 길이·FORS index·XMSS parity 모두 public digest 유래) — 선언은 "BFV/lattice-math 만 non-CT" 로 범위를 좁힐 수 있음. BFV 의 구체적 누출 표면 3 곳은 REVIEW R-09.

### B8. `rns_bfv` 를 유일 변종으로 통합할지
- [x] 확정 (2026-11-10) — **relin·batching 을 `rns_bfv` 에 이식** (`966d093`, special prime hybrid key switching — relin 비용 ≤ 1 bit). single-prime 은 유지하되 HomMul 은 같은 HPS 코드 (k=1) 를 공유. **2026-11-10 사용자: single-prime 모듈 유지 (삭제 안 함) 확정.**
- **배경**: relin (`relin.rs`) 과 batching (`encoder.rs`) 은 single-prime 에만 존재. `rns_bfv` 는 HomMul 후 3-component 그대로. k=1 RNS 는 single-prime 과 동치라 코드 중복.
- **권고**: HPS(B1) 시점에 `rns_bfv` 로 통합, single-prime 은 k=1 wrapper 또는 삭제. relin 은 RNS gadget (per-prime `q/q_i`) 로 재작성.
- **2026-11-09 측정 근거**: base-2^w relin 의 noise 가 첫 곱셈과 같은 크기 (base 2^16 에서 ~8 bit) — base 2^4 로 줄이면 depth +1 (`dir/noise-notes.md` §3.2). 순수 RNS gadget (digit < q_i ≈ 2^36) 은 이보다 훨씬 나쁠 것이므로, RNS relin 을 만들 때는 **special prime (hybrid key switching, SEAL 방식) 을 처음부터** 권장. 그러면 B2 의 special prime 함정과도 자연히 정합.

### B9. `cross-test-harness` crate 처리
- [x] 확정 (2026-11-10) — 실 헬퍼로 채움 (`2462647`: hex, Lcg64, ACVP 타입+loader). FFI guard 는 SEAL shim (B2) 과 함께.
- **배경**: 빈 lib + feature marker 3개. 현재 각 crate 의 tests/ 가 `hex_to_bytes` 등을 중복 정의.
- **권고**: 헬퍼로 채움 (dev-dependency 로 각 crate 에서 사용). 삭제해도 무방.

### B10. `no_std` 주장 유지 여부
- [x] 확정 (2026-11-10) — **문구 삭제** (`59aabc9`).
- **배경**: 세 crate 모두 `extern crate alloc` 은 쓰지만 `#![no_std]` 아님. `rns_bfv/params.rs` 의 `Arc` 는 alloc 에 있음. std 의존은 `tests/perf_smoke.rs` (`std::time`) 와 build.rs 뿐.
- **권고**: 문구 삭제. KCMVP root 통합 시 필요하면 그때.

### B11. BFV secret / ephemeral 분포 — fixed-HW sparse ternary vs uniform ternary (2026-11-09 신규)
- [x] 확정 (2026-11-10) — **uniform ternary 기본 + `SecretDist::SparseTernary(h)` opt-in** (`f01596b`). `security_level()` (`7fa627c`) 은 uniform + η ≥ 21 일 때만 레벨을 반환.
- **배경**: `keygen` 의 secret `s` 와 `encrypt` 의 ephemeral `u` 가 모두 `sample_ternary_hw(n, h)` — 정확히 h 개 (toy_n1024: 64, toy_n4: 2) 만 ±1 인 sparse 벡터. HE Standard v1.1 의 n ↔ log q 보안 표는 **uniform ternary** (각 계수 독립 {−1,0,1}) 전제이고, SEAL 4.x 도 uniform ternary.
- **왜 중요한가**: sparse secret 은 hybrid (lattice reduction + guessing) / meet-in-the-middle 공격에 더 약하다. 같은 (n, q) 라도 h 가 작으면 보안 수준이 표의 값보다 낮다. 즉 지금 코드로 "n=4096, log q=109 → 128-bit" 라고 주장할 수 없다. 반대로 sparse 는 noise 가 작아 (‖s‖₁ = h) 곱셈 depth 에 유리 — 그래서 일부 bootstrapping 문헌이 sparse 를 씀 (단 별도 파라미터 표 필요).
- **부수 효과**:
  - uniform 으로 바꾸면 Fisher-Yates (secret 의존 메모리 접근, REVIEW R-09 ③) 가 사라져 CT 문제도 해결.
  - noise 는 h=64 → 기대 ‖s‖₁ ≈ 2n/3 (n=4096 이면 ≈2731) 으로 커짐 → REVIEW R-18 의 depth 표가 줄어듦. noise budget 함수 (R-20) 로 재측정 필요.
  - SEAL cross-check 시 우리 keygen 과 SEAL keygen 의 분포가 같아져 noise 비교가 의미를 가짐.
- **선택지**:
  - **uniform 기본**: `sample_ternary_uniform(n)` 추가 (계수당 CT: 2 bit 뽑아 {−1,0,1,(재시도)} 또는 CBD(1) 변형). `BfvParams` 에서 `hamming_weight` 필드 → `SecretDist::{UniformTernary, SparseTernary(h)}` enum.
  - **sparse 유지**: 문서에 "HE Standard 표 미적용, lattice-estimator 로 별도 추정 필요" 명시 + R-12 의 `security_level()` 은 None 반환.
- **결정 후 할 일 (uniform)**: sampler 추가 → `SecretDist` enum → keygen/encrypt 2 곳 (single + RNS) 교체 → R-18 depth 재측정 → R-12 보안 표 연결.
- **권고**: **uniform 기본 + sparse opt-in**. 보안 주장과 SEAL 정합 모두 uniform 이 전제.

### B12. SLH-DSA 서명 기본 모드 + fault 공격 대책 (2026-11-09 신규)
- [x] 확정 (2026-11-10) ① — **hedged 기본**: `SigningKey::sign(rng, ..)`; deterministic 은 `sign_deterministic` (`b761c5a`).
- [x] 확정 (2026-11-10) ② — **기본 on**: 모든 타입 API 서명이 자체 검증, 실패 시 서명 zeroize + `Error::FaultDetected` (fault 주입 테스트 포함).
- **배경**: `slh_sign(.., addrnd: Option<&[u8]>)` 에서 `None` 이 가장 쉬운 호출이고 그 결과는 deterministic. FIPS 205 §9.2 는 hedged 를 기본으로 권장하고 deterministic 은 "RNG 가 없을 때" 의 대안으로 둔다.
- **왜 중요한가 (fault 공격)**: SPHINCS+/SLH-DSA 류 hypertree 서명은 한 layer 의 계산에 fault 를 넣으면 (전압·클럭 glitch, rowhammer 등) 같은 WOTS+ 키가 **서로 다른 두 메시지**를 서명하게 된다 — WOTS+ 는 one-time 이므로 두 서명에서 chain 중간값을 모아 임의 메시지 위조가 가능 (Castelnovi–Martinelli–Prest 2018 "Grafting Trees"; Genêt et al. 2018). deterministic 모드는 같은 메시지 재서명 시 같은 경로를 반복하므로 공격자가 fault 실험을 반복·비교하기 쉽다. hedged 는 매번 다른 leaf 로 가서 재현을 어렵게 한다 (근절은 아님).
- **대책 비용 (2026-11-09 실측, release)**: verify 는 sign 대비 SHAKE-128f 4.7 ms / 78 ms (+6%), SHA2-128f 0.93 / 16 ms (+6%), SHAKE-128s 1.7 ms / 1.64 s (+0.1%). 서명 직후 자체 verify 는 "fault 로 망가진 서명 방출" 을 막는 표준 countermeasure 이며 비용이 작다. (더 강한 대책은 layer 별 중복 계산이지만 비용 2 배.)
- **선택지**:
  - ① hedged 기본: `slh_sign<R: CryptoRngCore>(rng, ..)` 를 주 API 로, `slh_sign_deterministic(..)` 을 명시 이름으로 분리. `rand_core` 가 slh-dsa 의 의존성이 됨 (B4 의 Alg 21 keygen 과 공유).
  - ② verify-before-release: `slh_sign` 내부에서 `slh_verify_internal` 호출 후 실패 시 panic/Err — 결과를 절대 반환하지 않음.
  - 현행 유지: 문서에 위험 명시만.
- **결정 후 할 일**: B4 (SecretKey 타입) 와 같은 PR 로 API 재구성 → ACVP test 는 deterministic 함수로, liboqs interop 은 hedged 로 (liboqs 도 hedged 기본) → verify-before-release 를 위한 fault-injection 단위 테스트 (서명 버퍼 1 bit 뒤집는 test hook 으로 Err 확인).
- **권고**: ① hedged 기본, ② verify-before-release **기본 on** (비용 ≤ 6%).

---

## C. 문서 정책

### C1. Plan 문서 (track-1/2, cross-test-harness) 의 원 계획 본문 처리
- [x] 확정 (2026-11-10) — **원문 유지 + 편차표** (권고). 코드 변경 없음.
- **배경**: Task 6 은 헤더·§0 편차표·§6 완료 기준만 수정하고 Phase 본문(코드 블록 포함)은 원 계획대로 남김. 일부 코드 블록은 실제 구현과 다름 (예: track-1 Phase 11 의 oqs-sys 예제).
- **권고**: 유지. plan 은 "왜 이렇게 설계했나" 의 기록, 편차표가 diff 역할.

### C2. `dir/PROGRESS.md` 의 과거 오기 (Task 2 의 "WotsPrf = 6, ForsPrf = 8")
- [x] 확정 (2026-11-10) — **그대로** (권고). 코드 변경 없음.
- **권고**: 그대로.

---

## 결정됨

(결정 후 항목을 여기로 이동. 형식: `- YYYY-MM-DD A1: 유지 — 근거 한 줄`)

### 확정 (2026-11-09 Task 9 권고안 적용 → 2026-11-10 사용자 확인)

나중에 바꾸려면 아래 커밋을 `git revert` (역순 권장 — 뒤 커밋이 앞 커밋 위에 쌓여 있음).

| 항목 | 적용 내용 | 커밋 |
|---|---|---|
| B9 | `cross-test-harness` 를 실 헬퍼로 | `2462647` |
| B3 | ACVP hedged/ctx sigGen 12 + sigVer 14 + `s` 변종 | `e7c7a0a` |
| B7 | CT sampler (uniform ternary, signed CBD, branchless `signed_to_mod`) | `35b318f` |
| B11 | uniform ternary 기본, sparse opt-in | `f01596b` (+ 보안 레벨 `7fa627c`) |
| B6 / B7 | Barrett + Shoup + lazy NTT, branchless 산술 | `a15a4aa` |
| B1 | HPS HomMul + RNS-native decrypt | `ad0b8af`, `f5137a0` |
| B8 | RNS relin (special prime) + batching on `rns_bfv` | `966d093` |
| B4 / B12 | `SigningKey<P>` / `VerifyingKey<P>`, hedged 기본, verify-before-release, Alg 21 | `b761c5a` |
| (R-28) | SHA-2 midstate, 할당 없는 chain — B4 와 같은 trait 변경 | `c4770f9` |
| B5 | preset CBD η = 21 + χ² test | `258b372` |
| (R-28 ③) | HMAC 은 교체하지 않고 `hmac` crate 를 test oracle 로 (hmac 0.12 는 키 블록 미-zeroize) | `5476298` |
| A3 | `try_new` → `Result<_, ParamError>` | `48bbbf6` |
| A5 / A1 | macOS liboqs CI job (A1 확인 수단) | `f61fa92` |
| B10 | no_std 문구 삭제 | `59aabc9` |
| A2, A4, C1, C2 | 현행 유지 (코드 변경 없음) | — |
| **B2** | SEAL 4.3.2 live cross-check (사용자 허용 후 구현) + CI job | `b0b79d3`, `623aca2` |
| B8 (잔여) | single-prime 모듈 유지 (사용자 선택) | — |
