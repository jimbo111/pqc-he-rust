# 결정 대기 항목 — 2026-09-15 코드 리뷰 (Task 6)

> **읽는 법**: 각 항목은 `[ ]` 체크박스 + 선택지 + 리뷰어 권고 + "결정 후 할 일" 로 구성.
> 로컬 세션에서 결정하면 체크박스를 채우고, "결정 후 할 일" 을 그대로 실행한 뒤 이 파일에서 항목을 `## 결정됨` 섹션으로 옮길 것.
> 리뷰 세션은 **cargo 실행 불가** 환경이었음 → §A 는 "이미 적용했지만 확인/되돌림 필요" 항목.

---

## A. 이미 적용됨 — 확인 또는 되돌림 결정 (1순위: 로컬에서 `cargo test --workspace` 먼저)

### A1. `oqs-sys` 의존성 제거 + `slh-dsa/build.rs` 재작성
- [ ] 결정: **유지** / 되돌림
- **배경**: `oqs-sys` 는 feature 에 선언만 되고 코드에서 미사용 (test 가 raw `extern "C"`). 제거 시 bindgen/cmake/libclang 빌드 요구 사라짐. `build.rs` 는 `LIBOQS_PREFIX` env 우선, macOS 만 brew fallback.
- **위험**: macOS 에서 `cargo test -p slh-dsa --features liboqs-interop` 이 link 실패할 가능성 (이전엔 oqs-sys 의 build script 가 link flag 를 일부 제공했을 수 있음).
- **확인 명령**: `cargo test -p slh-dsa --release --features liboqs-interop` (brew liboqs 설치 머신).
- **되돌림 시**: `git revert 6f709fc` 의 Cargo.toml/Cargo.lock/build.rs 부분만. crypto-bigint 제거(A2)는 별도 유지 가능.
- **권고**: 유지. 실패하면 되돌리지 말고 build.rs 의 link flag 만 보완 (`cargo build -vv` 로 linker line 확인).

### A2. `crypto-bigint` 의존성 제거 (lattice-math)
- [ ] 결정: **유지** / 재추가
- **배경**: plan 은 "RNS prime trial / verify" 용도로 예정했으나 코드 참조 0. 현재 u128 산술로 충분 (Q < 2^127 assert).
- **재추가 시점**: SEAL n=8192 (Q ≈ 2^218) 이상을 lifted 방식으로 다루려 할 때 — 단, 그 시점엔 HPS(B1) 로 가야 하므로 사실상 불필요.
- **권고**: 유지 (제거).

### A3. Bound 위반 처리 = `assert!` (panic) 로 통일
- [ ] 결정: **panic 유지** / `Result<_, BfvError>` 로 전환
- **배경**: `hom_mul` ×2, `rns_bfv::mod_switch`, `rns_bfv::decrypt`, `RnsBasis::new` 에 bound assert 추가. 파라미터가 bound 밖이면 **조용한 오답 → 즉시 panic**. R&D crate 에선 panic 이 정직하지만, 라이브러리 API 로 노출할 계획이면 `Result` 가 맞음.
- **영향**: Result 전환 시 모든 호출부 + 테스트 시그니처 변경 (bfv 전체).
- **권고**: HPS(B1) 완료 전까지 panic 유지. HPS 후 bound 자체가 사라지므로 그때 API 정리.

### A4. `bfv/benches/bfv_ops.rs` (빈 placeholder) 삭제
- [ ] 결정: **삭제 유지** / criterion 도입해 복구
- **배경**: 파일 내용이 주석 8줄뿐. `cargo bench` 가 빈 target 을 컴파일하던 상태. perf 는 `tests/perf_smoke.rs` 로 측정 중.
- **권고**: 삭제 유지. B6 (perf) 결정 시 criterion dev-dep 와 함께 정식 bench 추가.

### A5. CI 구성 (`.github/workflows/ci.yml`)
- [ ] 결정: release 모드 테스트 **유지** / debug 로 변경
- [ ] 결정: clippy job `continue-on-error` **유지** / blocking 으로
- [ ] 결정: macOS + brew liboqs job 추가 여부 (러너 시간 ↑, interop 자동 검증 ↑)
- **배경**: 저장소에 CI 가 없었음. SLH-DSA fast 변종 sign 이 debug 에서 느려 release 로 설정. clippy 클린 여부는 미확인이라 informational.
- **권고**: 로컬 `cargo clippy --workspace --all-targets -- -D warnings` 가 클린이면 blocking 으로 전환. liboqs job 은 B3 (s 변종 확장) 와 함께.

---

## B. 설계 결정 — 목표 대비 gap 을 어떻게 메울지

### B1. BFV HomMul: HPS 구현 vs 목표 축소
- [ ] 결정: **HPS 구현** / BEHZ 구현 / "toy-scale BFV" 로 목표 축소 (plan 문서 수정)
- **배경**: plan = FullRNS-HPS. 코드 = lifted-CRT i128 (`t·N·Q² + Q < 2^128`). SEAL default n=4096 (Q ≈ 2^109) 에서 Q² ≈ 2^218 → 불가. `RnsBasis::fast_bconv` 는 이미 있음.
- **선택지**:
  - **HPS** (eprint 2018/117; SEAL/OpenFHE default): 보조 basis B, q→B 확장, B 에서 `⌊t·d/q⌉` 근사, B→q. floating-point 없이 정수 근사 + 보정. 구현량 중 (~300 LOC), 문헌·참조 구현 풍부.
  - **BEHZ** (eprint 2016/510): 순수 정수, Montgomery 변환 + Shenoy-Kumaresan 보정. 구현량 중~상. plan 은 stretch 로 분류.
  - **목표 축소**: SEAL cross-check 를 keygen/encrypt/decrypt/HomAdd 만으로 제한 (HomMul 제외). Track 2 의 "SEAL 4 시나리오" 중 2개 포기.
- **결정 후 할 일 (HPS)**: `rns_bfv/params.rs` 에 aux basis + 사전계산 추가 → `rns_bfv/ops.rs::hom_mul` 교체 → bound assert 제거 → n=4096 SEAL prime 3개로 round-trip test → B2.
- **권고**: HPS. SEAL 과 같은 variant 라 cross-test 시 noise 특성까지 비교 가능.

### B2. SEAL cross-check 활성화 범위와 시점
- [ ] 결정: 지금 shim 실구현 / B1 이후 / 포기(OpenFHE 로 대체)
- [ ] 결정: `bfv/build.rs` + `cc` build-dependency 를 **지금** 추가할지 (feature off 시 inert)
- **배경**: `c_shims/seal_shim.cpp` 4 함수 전부 NOT_IMPLEMENTED, `build.rs` 없음. SEAL from-source (`-DSEAL_BUILD_SEAL_C=ON`) 는 사용자 머신에서만 가능. Track 2 는 현재 **외부 oracle 0** — CONTRIBUTING.md 원칙 위반.
- **부분 활성화 가능**: keygen export + encrypt/decrypt (시나리오 1, 2) 는 HPS 없이도 n=4096 에서 동작 가능 (우리 encrypt/decrypt 는 lifted 아님 — decrypt 만 `(t+1)·Q < 2^128` 조건, Q ≈ 2^109 이면 OK). HomMul 시나리오 3, 4 만 B1 의존.
- **권고**: 시나리오 1·2 를 먼저 (B1 과 독립), `cc` build-dep 은 그때 추가. 그 자체로 Track 2 의 첫 외부 oracle.

### B3. SLH-DSA `s` 변종 6 + ACVP sigVer 커버리지
- [ ] 결정: `s` 변종 ACVP/liboqs 추가 (release 전용 job) / 현행 유지 (`#[ignore]` self-roundtrip 만)
- [ ] 결정: ACVP sigVer curated JSON 추가 (repo +수백 KB) / 생략
- **배경**: plan 36 ACVP functions / 24 liboqs → 실제 12 / 12. `s` 변종은 hypertree h'=8~9 라 keygen·sign 이 debug 에서 수 분. sigVer 는 negative case (변조 sig) 까지 검증하는 유일한 외부 벡터.
- **권고**: 둘 다 추가하되 `--release` + `--ignored` 로 격리. sigVer 는 param 당 2–3 case 만 curate.

### B4. SLH-DSA CSP 타입 설계
- [ ] 결정: `SecretKey<P>` (`ZeroizeOnDrop`) 타입 도입 / `Vec<u8>` 유지 + caller 책임 명시(현행)
- [ ] 결정: FIPS 205 Alg 21 `slh_keygen` (RBG 호출) 제공 — RNG dep (`rand_core`) 추가 / 제공 안 함
- **배경**: CONTRIBUTING.md 원칙 "모든 CSP 보유 타입에 ZeroizeOnDrop" 인데 SLH-DSA 에 CSP 타입이 없음. 내부 임시 secret 은 zeroize 됨(Task 6). 타입 도입은 public API 변경 (테스트 `sk[..16]` slicing 등 전부 수정).
- **권고**: `SecretKey<P>` 도입 (Deref<Target=[u8]> 로 기존 slicing 유지). Alg 21 은 `rand_core::CryptoRngCore` generic 으로 제공 — 단일 3N 호출 후 순차 split (KAT 관례).

### B5. Error / secret 분포 — CBD vs CDT, fixed-HW vs uniform ternary
- [ ] 결정: CBD 유지 (η=20) / CBD η=21 로 SEAL 정합 / CDT discrete Gaussian 구현
- [ ] 결정: fixed-Hamming-weight ternary 유지 / SEAL 식 uniform ternary 추가
- **배경**: plan = CDT σ=3.19 + χ² gate. 코드 = CBD(20), σ≈3.16. SEAL 4.x 는 CBD(21) σ≈3.24, secret 은 uniform ternary (HW 고정 아님). black-box 등가성(같은 pk/sk 로 enc↔dec)엔 분포가 무관하지만, noise budget 비교나 보안 파라미터 주장엔 유관.
- **권고**: η=21 로 맞추고 CDT 는 보류. χ² test 는 CBD 에 대해서도 추가 가능 (이론 pmf 가 닫힌 형태) — 10^6 sample, p>0.05.

### B6. Perf 목표 (n=4096 HomMul ≤ 10 ms) 를 지금 추구할지
- [ ] 결정: 지금 (Barrett/Montgomery + lazy NTT) / HPS·SEAL 이후 / 목표 삭제
- **배경**: `Modulus::mul` = u128 `%` (느리고 **variable-time division** — decrypt 에서 secret `s` 와 곱함 → timing side-channel 표면). NTT 는 butterfly 마다 strict reduce.
- **권고**: HPS·SEAL 이후. 단, **CT 관점**에선 Montgomery/Barrett 이 perf 가 아니라 side-channel 이슈이므로 B7 과 묶어 판단.

### B7. Constant-time 범위 선언
- [ ] 결정: "R&D — CT 보장 안 함" 을 README 에 명시 / decrypt·keygen 경로 CT 화 (Barrett, CT sampler)
- **배경**: `subtle::ct_eq` 는 SLH-DSA verify 의 public 값 비교에만 사용. BFV 는 secret 곱셈이 `%`, ternary sampler 는 secret-dependent swap index. plan 의 "CT samplers" 문구는 Task 6 에서 제거.
- **권고**: 명시적 "non-CT R&D" 선언. KCMVP root 통합 시점에 CT 화.

### B8. `rns_bfv` 를 유일 변종으로 통합할지
- [ ] 결정: single-prime 모듈 유지(두 변종 공존) / `rns_bfv` 로 통합 + single-prime 삭제 / relin·batching 을 `rns_bfv` 에 이식
- **배경**: relin (`relin.rs`) 과 batching (`encoder.rs`) 은 single-prime 에만 존재. `rns_bfv` 는 HomMul 후 3-component 그대로. k=1 RNS 는 single-prime 과 동치라 코드 중복.
- **권고**: HPS(B1) 시점에 `rns_bfv` 로 통합, single-prime 은 k=1 wrapper 또는 삭제. relin 은 RNS gadget (per-prime `q/q_i`) 로 재작성.

### B9. `cross-test-harness` crate 처리
- [ ] 결정: 삭제 (workspace member 제거) / 실 헬퍼 (hex, ACVP JSON loader, FFI guard) 로 채움
- **배경**: 빈 lib + feature marker 3개. 현재 각 crate 의 tests/ 가 `hex_to_bytes` 등을 중복 정의.
- **권고**: 헬퍼로 채움 (dev-dependency 로 각 crate 에서 사용). 삭제해도 무방.

### B10. `no_std` 주장 유지 여부
- [ ] 결정: `#![no_std]` + `alloc` 실제 적용 / plan 의 "no_std 가능" 문구 삭제
- **배경**: 세 crate 모두 `extern crate alloc` 은 쓰지만 `#![no_std]` 아님. `rns_bfv/params.rs` 의 `Arc` 는 alloc 에 있음. std 의존은 `tests/perf_smoke.rs` (`std::time`) 와 build.rs 뿐.
- **권고**: 문구 삭제. KCMVP root 통합 시 필요하면 그때.

---

## C. 문서 정책

### C1. Plan 문서 (track-1/2, cross-test-harness) 의 원 계획 본문 처리
- [ ] 결정: 원문 유지 + 상단 편차표 (현행) / 본문 자체를 코드 기준으로 재작성
- **배경**: Task 6 은 헤더·§0 편차표·§6 완료 기준만 수정하고 Phase 본문(코드 블록 포함)은 원 계획대로 남김. 일부 코드 블록은 실제 구현과 다름 (예: track-1 Phase 11 의 oqs-sys 예제).
- **권고**: 유지. plan 은 "왜 이렇게 설계했나" 의 기록, 편차표가 diff 역할.

### C2. `dir/PROGRESS.md` 의 과거 오기 (Task 2 의 "WotsPrf = 6, ForsPrf = 8")
- [ ] 결정: 그대로 (역사 기록, Task 3 Bug 1 이 정정 사실 기록) / 각주 추가
- **권고**: 그대로.

---

## 결정됨

(결정 후 항목을 여기로 이동. 형식: `- YYYY-MM-DD A1: 유지 — 근거 한 줄`)
