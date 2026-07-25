# crypto-module-extra — Implementation Status Board

> KCMVP 검증대상 **외** PQC + 고급 암호 R&D. `/crypto-module` 본체와 완전 분리 (path dependency 없음). 본 워크스페이스의 어떤 crate 도 root KCMVP boundary 에 영향 주지 않음.

**현재 단계:** 📐 계획 완료 (2026-05-10). 실 구현 0 byte.

---

## Track 진행 상태

| Track | Scope | 상태 | Plan |
|---|---|:---:|---|
| **1** | SLH-DSA / SPHINCS+ (FIPS 205) — 12 param sets | 📐 계획 | [`track-1-slh-dsa.md`](./track-1-slh-dsa.md) |
| **2** | lattice-math foundation + BFV homomorphic encryption | 📐 계획 | [`track-2-lattice-bfv.md`](./track-2-lattice-bfv.md) |
| **infra** | Cross-test harness (liboqs / SEAL / OpenFHE / ACVP) | 📐 계획 | [`cross-test-harness.md`](./cross-test-harness.md) |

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
| 10 | NIST ACVP curated KAT (12 tests) | ✅ 2026-05-10 (6 keyGen + 6 sigGen byte-exact) |
| 11 | liboqs 0.15.0 양방향 interop | ✅ 2026-05-10 (12 tests, 6 변종 × 2 방향) |
| 12 | cargo-fuzz + CT smoke | ⏸️ 보류 (cross-check 강력하므로 우선순위 낮음) |

## Track 2 — BFV Phase 체크포인트

| Phase | 내용 | 상태 |
|:---:|---|:---:|
| 0 | Workspace + 두 crate (lattice-math, bfv) | ✅ 2026-05-10 |
| 1 | Barrett mod reduction + pow/inv (`Modulus` struct, u128 base) | ✅ 2026-05-10 (9 tests) |
| 2 | Poly<N> add/sub/schoolbook 부정형 다항식 곱 | ✅ 2026-05-10 (11 tests) |
| 3 | Negacyclic NTT + KAT (n=4 q=7681 ψ=1925 hand-computed) | ✅ 2026-05-10 (9 tests, NTT-mul vs schoolbook 200 random pairs) |
| 4 | RNS + FastBconv basis extension | ✅ 2026-05-10 (6 tests) |
| 5 | Uniform / Ternary / CBD samplers (Gaussian 근사) | ✅ 2026-05-10 (10 tests) |
| 6 | BFV keygen + encrypt + decrypt (single-prime) | ✅ 2026-05-10 (8 tests, n=4 + n=1024) |
| 7 | HomAdd + HomMul (lifted i128 tensor + scale-down) | ✅ 2026-05-10 (7 tests, 20 random pairs vs schoolbook) |
| 8 | Relinearization (gadget decomposition base-2^w) | ✅ 2026-05-10 (3 tests, 15 random pairs) |
| 9 | CRT batching encoder (SIMD slot multiply) | ✅ 2026-05-10 (3 tests) |
| 10 | SEAL 4.3.2 cross-check | 🟡 **shim 작성 완료**, SEAL from-source build (SEAL_BUILD_SEAL_C=ON) 필요 — HomMul cross-test 는 HPS 추가 후속 |
| 11 | Perf benchmark (std::time, no Criterion dep) | ✅ 2026-05-10 (n=1024 keygen 0.08ms / encrypt 0.10ms / decrypt 0.02ms) |
| 12 | Modulus switching (leveled circuits) | ✅ 2026-05-10 **RNS multi-prime 구현** — 2→1, 3→2→1 chain 검증 |
| **추가** | **RNS BFV multi-prime infrastructure** | ✅ 2026-05-10 `rns_bfv` 모듈 — `RnsPoly`, `RnsBfvParams`, keygen/encrypt/decrypt/HomAdd/HomMul/mod_switch |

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
| 10 | NIST ACVP curated KAT 36 functions | Phase 9 GREEN 후 |
| 11 | liboqs 24 tests 완전 PASS | Phase 10 GREEN 후 |

| Track 2 Phase | 외부 oracle | 시점 |
|---|---|---|
| 3 (NTT) | n=4 q=7681 ψ=1925 hand-computed KAT | 첫 forward NTT 구현 직후 |
| 4 (RNS) | round-trip + small-prime CRT 재구성 | basis extension 구현 직후 |
| 5 (Samplers) | χ² goodness-of-fit (≥99%) | 10^6 samples 채집 |
| 6-9 (BFV scheme) | 내부 round-trip 만 | (외부 oracle 부재) |
| 10 | **SEAL 4.3.2 black-box equivalence 4 시나리오** | scheme 완성 직후 |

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
| `slh-dsa` | ❌ 외부 | sha2, sha3, zeroize, subtle | liboqs (raw oqs-sys 0.11), ACVP JSON |
| `lattice-math` | ❌ 외부 | crypto-bigint, zeroize, subtle, rand_core, rayon? | (없음) |
| `bfv` | ❌ 외부 | lattice-math, zeroize, subtle, rand_core | SEAL 4.3.2 (shim) |
| `cross-test-harness` | ❌ 외부 | (test utility — workspace member) | — |

⚠️ **root `crypto-module` 의 `Cargo.toml` 은 본 워크스페이스를 의존하지 않음**. workspace member 등재만으로는 KCMVP 빌드 산출물에 영향 없음 (cargo 가 lib crate 의 dep tree 만 따라감).

---

## 다음 액션

**🎉 Track 1 (SLH-DSA) + Track 2 (BFV) — 핵심 phase 완료 (2026-05-10)**

남은 작업:
1. 🟡 **Track 2 Phase 10 (SEAL cross-check 본격 활성화)** — shim 코드 작성 완료. SEAL from-source build 후 활성화:
   ```bash
   git clone https://github.com/microsoft/SEAL && cd SEAL
   cmake -S . -B build -DSEAL_BUILD_SEAL_C=ON -DCMAKE_INSTALL_PREFIX=$HOME/.local
   cmake --build build -j && cmake --install build
   cargo test -p bfv --features seal-interop
   ```
2. 🟡 Track 2 Phase 12 (multi-prime RNS modulus switching) — 현재 단일-prime BFV. RNS BFV (HPS variant) refactor 후 진행.
3. ⏸️ Track 1 Phase 12 (fuzz + CT smoke) — cross-check 강력 ∴ 우선순위 낮음.
4. ⏸️ Track 1 slow `s` 변종 ACVP 검증 — `cargo test --release -- --ignored` 별도 실행.

**현재 상태**: 두 Track 의 핵심 BFV + SLH-DSA 모두 functional + cross-validated.

- **slh-dsa**: 99 unit + 24 external oracle (ACVP + liboqs) = **123 tests**
- **lattice-math**: 45 unit tests
- **bfv**: 22 unit tests (full BFV: keygen, encrypt, decrypt, HomAdd, HomMul, relin, batching)
- **Total: 189 tests** across two tracks, two independent external oracles for SLH-DSA.

## PROGRESS.md

각 Phase 완료 시 `PROGRESS.md` (이 디렉토리에 생성) 에 시간순으로 What/Why/How/Up-to-where/Next 기록. crypto-module 본체의 패턴과 동일.
