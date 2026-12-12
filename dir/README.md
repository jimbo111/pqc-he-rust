# pqc-he-rust — Implementation Status Board

> KCMVP 검증대상 **외** PQC + 고급 암호 R&D. KCMVP 모듈 저장소 (crypto-module-kcmvp) 와 완전 분리 (path dependency 없음). 본 워크스페이스의 어떤 crate 도 root KCMVP boundary 에 영향 주지 않음.

**현재 단계 (2026-12-02 Task 14):** 장시간 fuzz campaign — 8 target × ≈ 1 h 53 m, 0 crash; `bfv_params_try_new` RSS 증가 = ASan quarantine (누수 아님). 테스트 425.

이전 (2026-12-02 Task 13): 알려진 gap #2–#5 닫힘 — 25 분 fuzz 0 crash, CDT Gaussian 선택 가능, panic API deprecated (`try_*` 우선), 4-way Keccak, fresh budget = SEAL.
이전 (2026-12-01 Task 12): 보안 감사 · 리팩터 · 성능 — 보안 finding 전부 patch ([`AUDIT-2026-12.md`](./AUDIT-2026-12.md)), BFV 1.2–1.6× · SLH-DSA 1.16–1.36× (bit-exact), 테스트 367.
이전 (2026-11-10 Task 10): Track 2 **SEAL 4.3.2 live cross-check ✅** — 두 Track 모두 외부 oracle 확보. 결정 전부 확정. Track 1 Phase 12 ✅. dudect 로 찾은 lattice-math timing 누출 (LLVM 이 mask 를 분기로 되돌림) 수정.
이전 (2026-11-09 Task 9): 🚧 구현 진행. Track 1 ✅ (12 변종 ACVP — keyGen/sigGen deterministic·hedged·ctx/sigVer; fast 6 liboqs; 타입 API + hedged 기본 + verify-before-release) · Track 2 🟡 (RNS BFV **HPS HomMul + special-prime relin + batching**, SEAL n=4096 동작 — **SEAL cross-check 만 남음**, 외부 코드 빌드 권한 대기). 아래 표는 **코드 기준**.

---

## Track 진행 상태

| Track | Scope | 상태 | Plan |
|---|---|:---:|---|
| **1** | SLH-DSA / SPHINCS+ (FIPS 205) — 12 param sets | ✅ 12 변종 ACVP (sigGen hedged+ctx, sigVer) · fast 6 liboqs · 타입 API | [`track-1-slh-dsa.md`](./track-1-slh-dsa.md) |
| **2** | lattice-math foundation + BFV homomorphic encryption | ✅ HPS + RNS relin + **SEAL 4.3.2 양방향 cross-check** | [`track-2-lattice-bfv.md`](./track-2-lattice-bfv.md) |
| **infra** | Cross-test harness (liboqs / SEAL / OpenFHE / ACVP) | 🟡 ACVP + liboqs + SEAL 활성 · OpenFHE 미착수 · CI 최소 (unit + ACVP) | [`cross-test-harness.md`](./cross-test-harness.md) |

상태 마커: 📐 계획 / 🚧 진행중 / ✅ 완료 / ❌ 보류

---

## Track 1 — SLH-DSA Phase 체크포인트

| Phase | 내용 | 상태 |
|:---:|---|:---:|
| 0 | Workspace + crate scaffolding | ✅ 2026-05-10 |
| 1 | 12 parameter set 정의 + size assertion | ✅ 2026-05-10 (17 tests) |
| 2 | ADRS 인코딩 (7 type, FIPS 205 §4.2) | ✅ 2026-05-10 (15 tests) |
| 3 | Hash tweak (SHAKE + SHA-2 모두) | ✅ 2026-05-10 (22 tests, RFC 4231 HMAC KAT 포함) |
| 4 | WOTS+ pkgen / sign / verify | ✅ 2026-05-10 (12 tests) |
| 5 | XMSS single-tree treehash + path | ✅ 2026-05-10 (6 tests) |
| 6 | FORS (⚠️ big-endian base_w!) | ✅ 2026-05-10 (10 tests) |
| 7 | Hypertree d-layer 연쇄 | ✅ 2026-05-10 (5 tests) |
| 8 | `slh_keygen / slh_sign / slh_verify` API | ✅ 2026-05-10 (5 tests, ACVP gate 통과) |
| 9 | 12 param 일괄 활성화 | ✅ 2026-05-10 (6 fast + 6 slow ignored) |
| 10 | NIST ACVP curated KAT | ✅ 2026-05-10 fast 6 keyGen + sigGen · **2026-11-09 `e7c7a0a`**: 12 변종 external hedged+ctx sigGen, sigVer 14 (7 결과 유형), `s` 변종 포함 — 타입 API 도 같은 벡터로 byte-exact |
| 11 | liboqs 0.15.0 양방향 interop | ✅ 2026-05-10 fast 6 × 2 · **2026-11-10 `b681ca0` 12 변종 × 2 = 24 test** (plan 대로), Linux 에서 liboqs 0.15.0 빌드해 실측 (A1 확인) |
| 12 | fuzz + CT smoke | ✅ 2026-11-10 `bcaa26c` 성질 테스트 (stable) + **`26aa974` cargo-fuzz 3 target** (ASan, 각 180 s, 0 crash) → 2026-12-02 **8 target, target 당 25 분 campaign, 0 crash** (`dir/fuzz-campaign-*.md`). dudect 서명 timing (고정 키 vs 무작위 키): SHA2-128f \|t\| 0.7, SHAKE-128f 1.2 |
| **추가** | 타입 API · hedged 기본 · verify-before-release · Alg 21 keygen (B4/B12) · SHA-2 midstate (R-28) | ✅ 2026-11-09 `b761c5a`, `c4770f9` — SHA2-128f sign 18 → 9.3 ms (자체 검증 포함) |
| **추가** | SHAKE256 직접 sponge (`keccak::f1600`) | ✅ 2026-11-10 `38f735b` — SHAKE-128f 80 → 36 ms, 256f 247 → 124, 128s 1260 → 717 |

## Track 2 — BFV Phase 체크포인트

| Phase | 내용 | 상태 |
|:---:|---|:---:|
| 0 | Workspace + 두 crate (lattice-math, bfv) | ✅ 2026-05-10 |
| 1 | Barrett mod reduction + pow/inv (`Modulus` struct) | ✅ 2026-05-10 (u128 `%`) → **2026-11-09 `a15a4aa` 실제 Barrett + Shoup + branchless** (`mul` 3.1 → 2.0 ns) |
| 2 | Poly<N> add/sub/schoolbook 부정형 다항식 곱 | ✅ 2026-05-10 (11 tests) |
| 3 | Negacyclic NTT + KAT (n=4 q=7681 ψ=1925 hand-computed) | ✅ 2026-05-10 · 2026-11-09 Harvey lazy butterfly (n=4096 fwd+inv 460 → 60–80 µs, strict 판과 bit-exact) |
| 4 | RNS + FastBconv basis extension | ✅ 2026-05-10 · 2026-11-09 **exact centered `BaseConverter`** (HPS float 보정, basis 크기 무제한) |
| 5 | Uniform / Ternary / CBD samplers (Gaussian 근사) | ✅ 2026-05-10 · 2026-11-09 CT uniform ternary (기본, B11) + signed CBD · 2026-12-02 CDT discrete Gaussian (`sampler/cdt.rs`) + χ² 분포 검정 (`tests/sampler_distribution.rs`). 기본 오차 분포는 CBD(21) — SEAL 도 CBD 사용 |
| 6 | BFV keygen + encrypt + decrypt (single-prime) | ✅ 2026-05-10 (8 tests, n=4 + n=1024) |
| 7 | HomAdd + HomMul | ✅ 2026-05-10 lifted i128 · **2026-11-09 `f5137a0` HPS** (보조 basis NTT tensor + exact scale-and-round, Q 무제한, 이전 구현과 bit-exact). n=4096 single-prime 110 → 2.6 ms, SEAL-scale 6.8 ms. noise budget + `toy_n1024_q50` (uniform depth 3) |
| 8 | Relinearization | ✅ 2026-05-10 single-prime base-2^w · **2026-11-09 `966d093` RNS special-prime hybrid key switching** (비용 ≤ 1 bit, mod switch 후에도 top-level key 사용) |
| 9 | CRT batching encoder (SIMD slot multiply) | ✅ 2026-05-10 · 2026-11-09 `rns_bfv` + SEAL 파라미터에서 slot 별 곱 테스트 |
| 10 | SEAL 4.3.2 cross-check | ✅ 2026-11-10 `b0b79d3` + `ff9e186` + `193f3bd` + `5944a8f` — 11 시나리오 (+ **회전 `rotate_rows`/`rotate_columns`**, **n = 16384, 32768** — HE Standard 128-bit 표 전 범위): 양방향 복호, 우리 HomAdd/HPS HomMul/relin → SEAL, SEAL multiply(+relin) → 우리, **mod switch bit-exact**, **행렬 batching 배치 일치**, **n = 8192 BFVDefault**, 음성 대조. noise budget 일치 (49/49, 21/21, 13/13, n=8192 150/150 · 122/122) |
| 11 | Perf benchmark (std::time, no Criterion dep) | ✅ 2026-11-09 — **n=4096 HomMul ≤ 10 ms 달성** (SEAL-scale 6.8 ms, single-prime 2.6 ms). 측정값은 REVIEW §7 |
| 12 | Modulus switching (leveled circuits) | ✅ 2026-05-10 **RNS multi-prime 구현** — 2→1, 3→2→1 chain 검증. 2026-11-09 **RNS-native** 로 교체 (R-06): bound 없음, SEAL n=4096 3→2→1 ✅, 이전 구현과 bit-exact |
| **추가** | **Galois 회전** (`8a2532e`) | ✅ 2026-11-10 — special-prime key switching 공유 (`2786767`), 회전당 ≤ 1 bit, SEAL 과 양방향 일치 |
| **추가** | **Q < 2^127 제한 해제** (`a143322`) | ✅ 2026-11-10 — Garner 재구성 + RNS Δ. n = 8192 / 218 bit (128-bit) depth 5 |
| **추가** | **RNS BFV multi-prime infrastructure** | ✅ `rns_bfv` — keygen/encrypt/decrypt (RNS-native)/HomAdd/HomMul (HPS)/relin (special prime)/mod_switch/batching. `security_level()` (HE Standard). SEAL 파라미터 depth 2 (t = 65537) |

---

## Cross-test 완료 기준 (사용자 명시 — 2026-05-10)

> "Once module is functioning make sure to cross test with other verified libraries extensively."

자체 round-trip 만 GREEN 인 상태는 **functional 아님**. 각 Phase 의 완료 정의:

| 상태 | 의미 | Phase 완료? |
|---|---|:---:|
| (1) 내부 unit test GREEN | self-consistency 만 검증 — 스펙 오역 detect X | ❌ |
| (2) 한 외부 oracle GREEN | 일부 cross-check (e.g. ACVP intermediate KAT 만) | 🟡 부분 |
| (3) 계획된 모든 oracle GREEN | ACVP + liboqs 양방향 (또는 SEAL 4 시나리오) | ✅ 완료 |

**Phase 별 cross-test gate:**

| Track 1 Phase | 외부 oracle | 시점 |
|---|---|---|
| 3 (Hash) | FIPS 205 Appendix C intermediate value KAT | 첫 SHAKE-128f case |
| 4-7 (WOTS+, XMSS, FORS, HT) | ACVP intermediate values (per-primitive) | 각 module 완료 직후 |
| 8 (slh_keygen/sign/verify) | **liboqs 0.15.0 bidirectional** (1 param) + ACVP keygen/sigGen/sigVer | end-to-end 닫는 즉시 |
| 9 (12 param 일괄) | liboqs 양방향 24 tests (12 param × 2 dir) | 일괄 활성화 직후 |
| 10 | NIST ACVP curated KAT — plan 36 functions → **실제 12 cases (fast 6 × keyGen/sigGen)** | ✅ 부분 |
| 11 | liboqs — plan 24 tests → **실제 12 (fast 6 × 2 dir)** | ✅ 부분 |

| Track 2 Phase | 외부 oracle | 시점 |
|---|---|---|
| 3 (NTT) | n=4 q=7681 ψ=1925 hand-computed KAT | 첫 forward NTT 구현 직후 |
| 4 (RNS) | round-trip + small-prime CRT 재구성 | basis extension 구현 직후 |
| 5 (Samplers) | χ² goodness-of-fit (≥99%) — **미실행** (mean/variance 모멘트 테스트만) | — |
| 6-9 (BFV scheme) | 내부 round-trip 만 | (외부 oracle 부재) |
| 10 | **SEAL 4.3.2 black-box equivalence 4 시나리오** — **0/4 (stub)** | HPS HomMul 후 |

## 핵심 함정 (Track 별 1순위 KAT-breaker)

| Track | 함정 | 방어 |
|---|---|---|
| 1 | FORS index 추출 endianness — round-3 little-endian ≠ FIPS 205 big-endian `base_w` | Phase 6 의 `fors_msg_to_indices` 에 명시. ACVP 첫 case 로 즉시 검증. |
| 1 | `WotsPrf=5`, `ForsPrf=6` ADRS type 누락 (FIPS 205 final values — 일부 reference 가 6/8 로 잘못 인용) | Phase 2 의 `AdrsType` enum + Phase 4.2 / 6.2 사용처 |
| 1 | SHA-2 n≥24 변종에서 H/T 가 SHA-512 (n=16 은 SHA-256) | Phase 3.5 의 분기 |
| 1 | SHA-2 변종의 22-byte compressed ADRS (SHAKE 는 32-byte raw) | Phase 3.5 의 `compressed_22()` 호출 |
| 2 | ψ (primitive 2n-th root) ≠ ω (primitive n-th root) — negacyclic 핵심 | Phase 3 의 ψ verify: `ψ^n ≡ -1 (mod q)` |
| 2 | Encrypt 의 `Δ = ⌊q/t⌋` ceiling/floor 잘못 | Phase 6.3 의 명시 |
| 2 | BFV `(t/q) scale-down` vs BGV `mod switch` 혼동 | Phase 7 의 HomMul 마지막 단계 |
| 2 | SEAL serialization version-lock — raw coefficient I/O 만 사용 | cross-test-harness §3.5 |

---

## Workspace 의존 정책

| Crate | KCMVP boundary | depends on | 외부 oracle (feature-gated) |
|---|---|---|---|
| `slh-dsa` | ❌ 외부 | sha2, sha3, zeroize, subtle (+ serde/serde_json optional) | liboqs (raw `extern "C"` + build.rs link — **oqs-sys 미사용**), ACVP JSON |
| `lattice-math` | ❌ 외부 | zeroize, subtle, rand_core (crypto-bigint / rayon 제거·미사용) | (없음) |
| `bfv` | ❌ 외부 | lattice-math, zeroize, subtle, rand_core | SEAL 4.3.2 (shim) |
| `cross-test-harness` | ❌ 외부 | (test utility — workspace member) | — |

⚠️ **root `crypto-module` 의 `Cargo.toml` 은 본 워크스페이스를 의존하지 않음**. workspace member 등재만으로는 KCMVP 빌드 산출물에 영향 없음 (cargo 가 lib crate 의 dep tree 만 따라감).

---

## 다음 액션

> **이 절은 2026-09-15 ~ 2026-11-09 시점의 기록이다 (이력 보존용, 갱신하지 않음).** 아래 1–5 (HPS HomMul, SEAL cross-check, ACVP sigVer · `s` 변종, `SigningKey` 타입, fuzz · CT smoke) 는 그 뒤 모두 구현됐고, 아래 테스트 수 표도 당시 값이다. 현재 상태는 위 Phase 표와 [`../CONTRIBUTING.md`](../CONTRIBUTING.md) 의 "알려진 gap" 을 볼 것.

> **2026-11-09 패치 (Task 8)**: REVIEW Batch 1–4 + R-06 완료 → **232 tests**, clippy/rustdoc 0 warning, MSRV 1.85 ✅, S1 0 건. 남은 항목 1–5 는 모두 결정 대기.
>
> **2026-11-09 전체 리뷰 (Task 7)**: 203/203 pass 실측. 패치 대기 37 건 → [`REVIEW-2026-11.md`](./REVIEW-2026-11.md) §4 batch 표. 그중 S1 (조용히 틀린 결과) 5 건은 결정 없이 바로 패치 가능 (Batch 2).

**2026-09-15 코드 리뷰 후 우선순위** (상세: `PROGRESS.md` Task 6, `../CONTRIBUTING.md` "알려진 gap"). ⚠️ 아래 1–4 는 각각 **사용자 결정 필요** — [`DECISIONS-PENDING.md`](./DECISIONS-PENDING.md) B1/B2/B3/B4 를 먼저 확정할 것:

1. 🔴 **Track 2 — HPS auxiliary-basis HomMul** (`bfv/src/rns_bfv/ops.rs`). `RnsBasis::fast_bconv` 는 있음; q→B 확장 → `(t/q)` scale-down → B→q 로 lifted-i128 경로 대체. 이게 없으면 SEAL-scale 파라미터 자체가 불가.
2. 🔴 **Track 2 Phase 10 — SEAL cross-check 실구현**: `bfv/build.rs` (`cc` build-dep, `SEAL_DIR` 감지) + `seal_shim.cpp` 의 NOT_IMPLEMENTED 4 함수 구현 → 4 시나리오. Track 2 는 현재 **외부 oracle 0** — CONTRIBUTING.md 원칙 위반 상태.
   ```bash
   git clone https://github.com/microsoft/SEAL && cd SEAL && git checkout v4.3.2
   cmake -S . -B build -DSEAL_BUILD_SEAL_C=ON -DCMAKE_INSTALL_PREFIX=$HOME/.local
   cmake --build build -j && cmake --install build
   SEAL_DIR=$HOME/.local cargo test -p bfv --features seal-interop
   ```
3. 🟡 Track 1 — ACVP sigVer + `s` 변종 6 의 ACVP/liboqs 확장 (release 빌드로 `--ignored` 포함).
4. 🟡 Track 1 — `SecretKey` 타입 (`ZeroizeOnDrop`) 도입. 현재 SK = `Vec<u8>`.
5. ⏸️ Track 1 Phase 12 (fuzz + CT smoke), Track 2 perf (n=4096 HomMul ≤ 10 ms — Barrett/lazy NTT 필요).

**현재 상태 (실측, release, 2026-11-09 Task 8)**:

| Crate | default (`cargo test --release`) | feature-gated |
|---|---|---|
| slh-dsa | 99 unit (+6 `#[ignore]` s 변종 — 실행 시 6/6 pass, 4.6 s) + 18 integration (12 edge + 6 ACVP keyGen) | `nist-acvp` +1 (6 sigGen cases), `liboqs-interop` +12 |
| lattice-math | 62 unit (NTT at SEAL n=4096, Miller-Rabin, cofactor ψ 포함) | — |
| bfv | 41 unit + 12 integration (8 edge + 1 perf + 3 SEAL-scale) | `seal-interop` +1 (placeholder) |
| **합계** | **232** | **246** (모든 feature) |

외부 oracle: SLH-DSA 2종 (ACVP, liboqs) 활성 / BFV **0종** (SEAL stub).

## PROGRESS.md

각 Phase 완료 시 `PROGRESS.md` (이 디렉토리에 생성) 에 시간순으로 What/Why/How/Up-to-where/Next 기록. crypto-module 본체의 패턴과 동일.
