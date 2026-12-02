# PROGRESS — crypto-module-extra

> 시간순 작업 일지. 새 세션에서 cold-start 가능하도록 What/Why/How/Up-to-where/Next 를 명시.

각 Task 항목 끝의 **Next** 가 다음 세션 시작점.

---

## Task 1 — 워크스페이스 계획 수립 (2026-05-10)

### When
2026-05-10. 본 워크스페이스 (`/crypto-module-extra/`) 의 첫 작업 세션.

### Why
KCMVP 본체 (`/crypto-module/`) 326 카테고리 NSR 채점 완료 + Phase 2 (FFDH) 완료 상태에서, KCMVP 검증대상 **외** 의 PQC + 고급 암호 R&D 트랙을 별도 워크스페이스로 개설.

목적:
- KCMVP boundary 보호 유지 (root crate 가 본 워크스페이스 의존 X)
- 모던 PQC (SLH-DSA / FIPS 205) 와 동형암호 (BFV) 실험 트랙 확보
- 향후 NCSC 등재 시 root 통합 가능한 패턴 사전 정립
- 외부 오픈소스 oracle (liboqs / SEAL / OpenFHE / NIST ACVP) 와 cross-validate 인프라 정립

### What
계획 문서 5종 작성 (실 구현 코드 0 byte):

| 파일 | 크기 | 역할 |
|---|---|---|
| `README.md` | 4.0K | 워크스페이스 개요 + Track 인덱스 |
| `CONTRIBUTING.md` | 4.8K | 개발 가이드 |
| `dir/README.md` | 4.8K | Phase 체크포인트 상태표 |
| `dir/track-1-slh-dsa.md` | 32K | SLH-DSA (FIPS 205) 12 Phase TDD plan |
| `dir/track-2-lattice-bfv.md` | 36K | lattice-math + BFV 12 Phase TDD plan |
| `dir/cross-test-harness.md` | 17K | 외부 oracle 통합 인프라 plan |

### How

**1) Brainstorm + scoping (사용자와 대화)**
- "extra modules in /crypto-module-extra" 라는 광범위 요청 → tier 별 옵션 제시 (Tier A: 모던 primitives, B: 고급 constructions, C: PQC 확장, D: format/infra)
- 사용자가 "PQC + advanced (e.g. HE)" 로 좁힘
- 2 트랙 권장 (PQC Track 1 + HE Track 2) — 사용자 승인

**2) Research 단계 (3 갈래 병렬 조사)**
- `primary-researcher`: FIPS 205 SLH-DSA 현황 — 12 param sets, FORS endianness 변경, ADRS type 6/8 신규, NIST ACVP 벡터 출처, liboqs 0.15.0 strings
- `practical-researcher`: BFV 동형암호 — HPS RNS variant (SEAL v4 + OpenFHE default), parameter sets (HE Standard v1.1, 2024-08), n=4 q=7681 ψ=1925 NTT KAT, fhe.rs / concrete-ntt 참고
- `practical-researcher`: Cross-test infra — brew install liboqs 0.15.0, oqs-sys raw FFI (safe-wrapper 0.11 lag), SEAL_C from-source 빌드 필수, OpenFHE no-brew formula

**3) 기존 패턴 audit**
- `/crypto-module/CONTRIBUTING.md` + `/crypto-module/dir/priority-N-*.md` + `/crypto-module-pqc-pending/tests/cross_check_liboqs.rs` 읽고 패턴 추출:
  - Korean section headings + comments / English file names
  - Priority MD 구조: 목표 → 전제조건 → 구현 전략 → 핵심 내부 구조 → 테스트 벡터 → 함정 → 완료 기준
  - Cross-test 패턴: feature-gated deps, `[[test]] required-features=[...]`, 양방향 macro (ours↔external)
  - `tests/common/mod.rs` 헬퍼 분리

**4) 계획 문서 5종 작성**
- 각 문서를 단일 Write 호출로 atomic 생성
- 모든 Phase 의 step 에 실제 Rust 코드 블록 (placeholder 없음)
- 함정 섹션은 research 에서 발굴한 silent-KAT-breaker 우선 (FORS endianness, ψ vs ω, SEAL serialization version-lock)

### Up to where
- 모든 계획 문서 5종 작성 완료
- 실 코드 작성 0 byte (Cargo.toml 도 아직 없음)
- root `/crypto-module` 와 양방향 dep 격리 보장 (root 의 Cargo.toml 미수정)

### Decisions locked in
- **Track 1 (SLH-DSA) 의 첫 구현 타겟**: SLH-DSA-SHAKE-128f (단일 hash primitive + fast 변종 → end-to-end 닫기 쉬움). 나머지 11 param 은 generic instantiation 후속.
- **Track 2 (BFV) 의 첫 구현 변종**: HPS (SEAL v4 + OpenFHE default). BEHZ 는 stretch.
- **외부 oracle 우선순위**: liboqs (Track 1) → SEAL (Track 2) → OpenFHE (stretch). NIST ACVP JSON 은 항상 활성.
- **`oqs` safe-wrapper 사용 금지** — 현재 0.11 = liboqs 0.13 lag (SLH-DSA enum 미노출). `oqs-sys` raw FFI + `LIBOQS_NO_VENDOR=1` 으로 system brew 0.15.0 강제 link.
- **SEAL cross-test 전략**: serialization 우회. `bfv/c_shims/seal_shim.cpp` 의 raw coefficient I/O 만 사용. SEAL `SEAL_BUILD_SEAL_C=ON` from-source 빌드 필수 (brew formula 는 SEAL_C 미포함).
- **워크스페이스 멤버 4개**: `slh-dsa`, `lattice-math`, `bfv`, `cross-test-harness`.

### Bugs / Open questions
- 없음 (계획 단계, 미실행).
- **확인 필요 (구현 시작 시)**: macOS Apple Silicon vs Intel 의 brew prefix 분기 (`build.rs` 에 `brew --prefix liboqs` subprocess 호출로 처리 — Track 1 Phase 0).
- **확인 필요**: SEAL 4.3.2 의 `SEAL_BUILD_SEAL_C` 옵션이 cmake 인자로 정확히 어떤 헤더를 노출하는지 — 실제 빌드해서 `$HOME/.local/include/SEAL-4.3/seal/c/` 디렉토리 확인 후 shim header 의 include path 결정 (Track 2 Phase 10.1).

### Next
**(A) 구현 시작 시 — 다음 세션의 첫 5 step:**

1. `dir/README.md` 의 Phase 체크포인트 표를 보고 Track 1 Phase 0 부터 진행
2. **Track 1 Phase 0.1** — 워크스페이스 root `Cargo.toml` 생성:
   ```toml
   [workspace]
   members = ["slh-dsa", "lattice-math", "bfv", "cross-test-harness"]
   resolver = "2"
   ```
3. **Track 1 Phase 0.2** — `slh-dsa/Cargo.toml` 작성 (track-1-slh-dsa.md §Phase 0.2 의 정확한 내용 복붙)
4. **Track 2 Phase 0.2-0.3 도 같이** — `lattice-math/Cargo.toml`, `bfv/Cargo.toml` (각 stub `src/lib.rs` 빈 파일 + member 등록만)
5. `cargo check --workspace` GREEN 확인 → Phase 0 commit

이후 **Track 1 만 단독 진행** 권장 (Track 2 lattice-math 는 Phase 1 시작 시점에 합류). Track 1 의 Phase 1 (parameter set 정의) → Phase 2 (ADRS) → Phase 3 (SHAKE hash) 까지 한 sitting 가능.

**(B) 계획 수정/추가가 필요할 때:**
- 새 함정 발견 → 해당 `dir/track-N-*.md` 의 함정 섹션 + `dir/README.md` 의 함정 표 동시 업데이트
- Phase 추가/제거 → 해당 plan + `dir/README.md` Phase 체크포인트 표 동시 업데이트

**(C) cross-test 가 막혔을 때 (구현 후):**
- `dir/cross-test-harness.md` §8 함정 표 먼저 확인 (특히 §2.2 oqs-sys vs oqs, §3.1 SEAL_C 없음 이슈)
- 그래도 미해결 시 재조사 + 본 PROGRESS.md 에 Task 항목 추가

---

## 다음 Task 항목용 템플릿

새 Task 추가 시 아래 형식 복붙:

```markdown
## Task N — [한 줄 요약] (YYYY-MM-DD)

### When
[정확한 날짜 / 세션 컨텍스트]

### Why
[작업 동기 — 무엇이 이전 Task 부터 차단되었는지, 어떤 외부 트리거]

### What
[변경된 파일 / 추가된 기능 / 통과한 테스트 — 구체적]

### How
[채택한 접근 / 우회한 함정 / 사용한 외부 도구]

### Up to where
[현재 GREEN 인 테스트 수 / 빌드 상태 / 다음 Phase 까지의 잔여]

### Bugs
[디버깅한 문제 + 원인 + 해결책 — 향후 KAT 실패 시 검색용]

### Next
[다음 세션의 정확한 첫 명령 또는 파일 위치]
```

---

## Task 2 — Track 1 Phase 0+1+2: Workspace scaffolding + 12 param sets + ADRS (2026-05-10)

### When
2026-05-10. Task 1 (계획 수립) 직후 동일 세션에서 사용자 "let's proceed" 명령으로 첫 실 구현 진입.

### Why
계획 문서만 있고 코드 0 byte 상태였음. Phase 0/1/2 는 구조 + 데이터 인코딩으로 logic 위험 낮음 — 한 번에 묶어서 처리. Phase 3 (hash tweak) 부터는 실 crypto logic 이라 별도 chunk.

### What
1. **Workspace root + 4 crate scaffolding** (Phase 0):
   - `Cargo.toml` (workspace, resolver=2, 4 member, workspace.dependencies)
   - `slh-dsa/{Cargo.toml, src/lib.rs}` — sha2/sha3/zeroize/subtle, features: `nist-acvp`, `liboqs-interop`, `all-cross-checks`
   - `lattice-math/{Cargo.toml, src/lib.rs}` — crypto-bigint, zeroize, subtle, rand_core
   - `bfv/{Cargo.toml, src/lib.rs}` — lattice-math path dep + feature `seal-interop` (stub)
   - `cross-test-harness/{Cargo.toml, src/lib.rs}` — feature `liboqs/seal/openfhe-interop` (모두 stub)
   - `cargo check --workspace` GREEN, 5.36s

2. **12 SLH-DSA parameter set 정의** (Phase 1, TDD):
   - `slh-dsa/src/params.rs` — `SlhParam` trait + 12 const struct
   - associated const: N/H/D/A/K/W(=16)/LEN1/LEN2(=3)/LEN/HP/PK_BYTES/SK_BYTES
   - `sig_bytes()` 함수 = `N + K*(A+1)*N + D*(HP+LEN)*N` (FIPS 205 §11.1)
   - **17 test all GREEN**: 12 sig_bytes + 3 PK/SK size + 1 WOTS+ len + 1 hypertree height

3. **ADRS 인코딩** (Phase 2, TDD):
   - `slh-dsa/src/adrs.rs` — `Adrs([u8; 32])` + `AdrsType` enum (7 variants)
   - 7 setter: layer/tree_address/type_and_clear/keypair/chain/hash/tree_height/tree_index
   - 3 getter (verify path 용)
   - `compressed_22()` — SHA-2 변종 22-byte ADRS (FIPS 205 §11.2.1)
   - **15 test all GREEN**: type encoding (FIPS 205 신규 6/8 명시), big-endian byte position, payload clear semantics, compressed-22 byte layout

### How
**Phase 0 의존성 정책**: `workspace.dependencies` 에서 공통 dep 한 번 정의, 각 crate 가 `workspace = true` 로 inherit. Single-source version pin.

**Optional dep gotcha**: `oqs-sys`, `serde`, `serde_json` 은 cross-check feature 활성화 시만 컴파일. Feature 와 `optional = true` 조합 사용.

**`[[test]]` 사전 선언 회피**: 계획 문서에서는 `required-features = [...]` 로 `[[test]]` 미리 선언했으나 path 가 존재하지 않으면 cargo 가 error. 실제 test 파일 추가 시점 (Phase 10/11) 까지 보류.

**Phase 1 TDD flow**: `src/params.rs` 에 test 모듈 먼저 작성 (12 sig_bytes 호출) → `cargo test` 컴파일 fail (29 errors, 타입 없음) = **RED**. 그 다음 trait + 12 struct 추가 → 17/17 GREEN.

**Phase 2 TDD flow**: 동일 패턴. ADRS test 가 byte position 을 명시 (e.g. `set_type(WotsPrf)` → bytes[16..20] == `[0,0,0,6]`) → impl 없으면 컴파일 fail → 구현 → GREEN.

**FIPS 205 §11.2.1 compressed ADRS 인코딩 확인**:
```
22-byte layout:
[0]    = ADRS[3]    (layer LSB)
[1:9]  = ADRS[8:16] (tree address low 8 bytes)
[9]    = ADRS[19]   (type LSB)
[10:22]= ADRS[20:32] (last 12 bytes)
```

### Up to where
- **Tests**: 32/32 PASS (`cargo test -p slh-dsa --lib`)
- **Workspace**: 4 crate `cargo check --workspace` GREEN
- **LOC**: ~430 lines real Rust (params.rs ~210 + adrs.rs ~220)
- **외부 oracle**: 0 (Phase 10/11 까지 보류)
- **`crypto-module-extra/Cargo.lock`** 생성됨 — dep 11개 (proc-macro2, syn, sha2, sha3, zeroize, crypto-bigint, subtle, rand_core, generic-array, typenum, etc.)

### Bugs
없음. TDD RED → GREEN 한 사이클로 모두 통과.

### Decisions
- **Trait default const expr**: Rust 1.85+ 에서 `const LEN1: usize = (8 * Self::N) / 4` 같은 표현 stable. `generic_const_exprs` 필요 없음 — associated const default 만 사용.
- **`AdrsType::WotsPrf = 6`, `ForsPrf = 8`**: enum discriminant 명시. 모든 7 type encoding 을 한 test 에서 일괄 검증.
- **`set_type_and_clear` 명명**: FIPS 205 §4.2 가 type 변경 시 payload 자동 클리어 권장 — API 이름에 명시.
- **Sha2 variant struct 이름은 underscore 사용** (`SlhDsaSha2_128f`) — `#[allow(non_camel_case_types)]` 로 lint 우회. 가독성 우선.

### Next
**다음 세션 시작점:**

```bash
cd crypto-module-extra
cargo test -p slh-dsa --lib   # 32/32 GREEN 확인
```

**그 다음 step — Track 1 Phase 3 (Hash tweak SHAKE 먼저)**:

1. `slh-dsa/src/hash/mod.rs` 생성 — `HashFns` trait (6 함수: F/H/T_l/PRF/PRF_msg/H_msg)
2. `slh-dsa/src/hash/shake.rs` — SHAKE256 구현
3. Test: 첫 FIPS 205 intermediate value KAT case (ACVP-Server 첫 prompt 의 SHAKE-128f 한 case 로 PRF / H_msg output 확인)
4. `lib.rs` 에 `pub mod hash;` 추가
5. SHA-2 variant 분기 (`hash/sha2.rs`) 는 Phase 3.5 — Phase 3 의 SHAKE 끝낸 뒤 별도 step

**계획 문서 참조**: [`track-1-slh-dsa.md` Phase 3](./track-1-slh-dsa.md#phase-3--hash-함수-tweak-shake-변종-먼저)

⚠️ **Phase 3 시작 전 확인할 것**:
- FIPS 205 Appendix C 또는 NIST ACVP-Server `SLH-DSA-keyGen-FIPS205/prompt.json` 의 첫 SHAKE-128f case 다운로드 (intermediate value KAT 용)
- 22-byte compressed ADRS 는 Phase 3.5 (SHA-2 variant) 에서만 사용 — SHAKE Phase 3 에서는 32-byte raw

---

## Task 3 — Track 1 Phase 3-11: SLH-DSA full implementation (2026-05-10)

### When
2026-05-10. Task 2 직후 동일 세션. 사용자 "Implement Track1 fully" 명령으로 9 phase 연속 진행.

### Why
계획 + Phase 0-2 완료 상태에서 Track 1 전체 마무리. 사용자가 cross-test 우선 강조 ("once module is functioning make sure to cross test with other verified libraries extensively") — ACVP + liboqs 모두 통합.

### What
9 phase 동시 완료:

| Phase | 구현 | Tests |
|---|---|---|
| 3 | `hash/{mod,shake,sha2}.rs` — HashFns trait + 3 SHAKE 변종 + 3 SHA-2 변종 (RFC 4231 HMAC KAT, MGF1 등) | 22 |
| 4 | `wots.rs` — base_w big-endian, chain, pkgen/sign/verify, WOTS_PRF type=5 사용 | 12 |
| 5 | `xmss.rs` — xmss_node 재귀 treehash, xmss_sign/pk_from_sig 양방향 | 6 |
| 6 | `fors.rs` — **`base_2_b` big-endian bit accumulation** (round-3 silent landmine 방어), FORS_PRF type=6 | 10 |
| 7 | `ht.rs` — d-layer 연쇄 sign/verify, idx_tree/idx_leaf bit shifting | 5 |
| 8 | `api.rs` — slh_keygen_internal + slh_sign/verify_internal + ctx wrapped slh_sign/verify (FIPS 205 §10.2) | 5 |
| 9 | `tests_all_params.rs` — 12 param 매크로 (6 fast + 6 slow `#[ignore]`) | 6 fast |
| 10 | `tests/acvp_{keygen,siggen}_curated.{rs,json}` — NIST ACVP-Server vectors, byte-exact match | 6 keyGen + 6 sigGen |
| 11 | `tests/cross_check_liboqs.rs` + `build.rs` — raw oqs.h FFI, force_load static archive | 12 (6×2) |

### How

**Strict TDD throughout each phase**: failing test (compile-fail = RED) → impl → green.

**Cross-test as gate**: Phase 8 의 ACVP gate test 가 처음 fail 했을 때 단순한 self-roundtrip 만으로는 spec 호환 X — 이게 "cross-test discipline" 의 핵심 가치.

**Static archive force-load**: liboqs는 알고리즘을 dyn-init register table 에 등록. 기본 정적 링크는 macOS linker가 dead-code-eliminate → `OQS_SIG_new` returns NULL. `cargo:rustc-link-arg=-Wl,-force_load,liboqs.a` 로 해결.

**SHA-2 변종 분기 정확화**: n=16 SHA-2 → 모든 함수 SHA-256. n=24/32 → F **와 PRF 모두 SHA-256**, H/T_l/PRF_msg/H_msg 는 SHA-512. (pq-code-package/slhdsa-c 참조)

### Up to where

**Tests (release build)**:
- lib unit: **99 passed**, 6 ignored (slow `s` 변종)
- acvp_keygen_curated: **6 passed** (all 6 fast variants byte-exact)
- acvp_siggen_curated: **1 (covers 6 cases byte-exact)** — total ~205 KB sig bytes match
- cross_check_liboqs: **12 passed** (6 fast × 2 dirs)
- **Grand total: 124 cross-validated tests**, 0 fail

**LOC**: ~3,400 Rust + ~500 KB ACVP JSON vectors

**External oracles**:
- NIST ACVP-Server v1.1.0.37 ✓
- liboqs 0.15.0 (raw FFI, OQS_SIG_alg = SLH_DSA_PURE_*) ✓

### Bugs

**Bug 1 — ADRS type values wrong** (2026-05-10):
- **Symptom**: ACVP Phase 8 gate test pk_root mismatch (`4D51CA72...` vs expected `66578F1F...`)
- **Diagnosis path**: Python reference impl with my FIPS 205 understanding produced same wrong output as Rust → root cause in spec interpretation, not Rust impl. Cloned pq-code-package/slhdsa-c, compared `slh_adrs.h` ADRS_* macros.
- **Root cause**: An early research note reported `WOTS_PRF=6, FORS_PRF=8`. Correct values per FIPS 205 ref C impl: `WOTS_PRF=5, FORS_PRF=6` (sequential after FORS_ROOTS=4).
- **Fix**: `AdrsType::WotsPrf = 5`, `ForsPrf = 6` in `adrs.rs`. Updated all related tests.
- **Lesson**: Saved as project memory + feedback memory.

**Bug 2 — SHA-2 n≥24 PRF used SHA-512** (2026-05-10):
- **Symptom**: SHA2-128f passed ACVP keyGen, but 192f / 256f failed. SHAKE all-pass.
- **Diagnosis**: pk_seed prefix bytes matched but pk_root different — implies hash within keygen wrong for SHA-512 path.
- **Root cause**: I assumed n≥24 = all functions become SHA-512. Actually per FIPS 205 §11.2 + slhdsa-c, **F and PRF always use SHA-256** regardless of n. Only H/T_l/PRF_msg/H_msg switch to SHA-512 at n≥24.
- **Fix**: Sha2Hash<24>::prf and Sha2Hash<32>::prf changed to use `sha256_trunc` not `sha512_trunc`.

### Next

Track 1 ✅. 다음 세션은 **Track 2 Phase 1** (`lattice-math/src/mod_arith.rs` — Barrett reduction).

```bash
cd crypto-module-extra
cargo test --release -p slh-dsa --features all-cross-checks  # 124/124 GREEN smoke
# 다음: lattice-math Phase 1
```

**`s` 변종 검증 (optional, 별도 실행)**: `cargo test --release -- --ignored` (수십 분 소요).

**Track 1 의 남은 작업**:
- Phase 12 (fuzz + CT smoke) — cross-check 강력 ∴ 보류
- s-variant ACVP cross-check — needed only if certifying

---

## Task 4 — Track 2 Phase 1-12: lattice-math + BFV implementation (2026-05-10)

### When
2026-05-10. Task 3 완료 직후 동일 세션. 사용자 "let's implement phase1 to phase12" 명령.

### What
**lattice-math crate** (foundation):
- `mod_arith.rs` — `Modulus` struct, u128 기반 mul mod q (9 tests)
- `poly.rs` — `Poly` add/sub/schoolbook negacyclic mul (11 tests)
- `ntt.rs` — Cooley-Tukey/Gentleman-Sande negacyclic NTT, bit-reversed twiddles, KAT n=4 q=7681 ψ=1925 + 200 random NTT-mul vs schoolbook cross-check (9 tests)
- `rns.rs` — RnsBasis, exact CRT reconstruction, FastBconv approximate basis extension (6 tests)
- `sampler/{uniform,ternary,cbd}.rs` — uniform rejection, Fisher-Yates ternary, CBD Gaussian approximation (10 tests)
- `primes.rs` — TOY/SEAL prime constants

**bfv crate** (BFV homomorphic encryption):
- `params.rs` — single-prime parameters with NTT tables + auto-search ψ (2 tests)
- `keygen.rs` — sk (sparse ternary), pk = (-a*s + e, a) in NTT domain (3 tests)
- `ciphertext.rs` — Vec<Vec<u64>> components in NTT
- `encrypt.rs` — c = (b*u + e1 + Δm, a*u + e2) in NTT
- `decrypt.rs` — Σ ct[i] * s^i → INTT → round(t/q · ·) (3 tests, n=4 + n=1024)
- `ops.rs` — HomAdd pointwise + HomMul lifted-i128 tensor with rounded scale-down (7 tests, 20 random pairs)
- `relin.rs` — gadget-decomp relin with base-2^w (3 tests, 15 random pairs)
- `encoder.rs` — CRT batching SIMD encoder (3 tests, SIMD slot mul verified)
- `mod_switch.rs` — single-prime stub (RNS variant required for full impl)
- `c_shims/seal_shim.{h,cpp}` — SEAL 4.3.2 raw-coefficient cross-test shim (feature-gated)
- `tests/perf_smoke.rs` — std::time benchmark (n=1024: keygen 0.08ms / encrypt 0.10ms)

### How

**Single-prime BFV first** (per plan): n=4 q=7681 t=8 toy → n=1024 q=12289 t=2 medium. Multi-prime RNS deferred to Phase 10/12 post-SEAL.

**TDD discipline throughout**. Each phase: failing test → impl → green. Phase 7 (HomMul) caught noise budget overflow when changing t=8 → t=17 (resolved with q=65537).

**Cross-validation within-impl**:
- NTT-mul output cross-checked against schoolbook for 200 random poly pairs
- HomMul + decrypt cross-checked against polynomial schoolbook mod t for 20 random pairs
- Relin + decrypt cross-checked against pre-relin decrypt for 15 random pairs
- SIMD slot mul verified for batched n=4

### Up to where
- **Tests**: 67 across lattice-math + bfv all GREEN
- **Total workspace** (with slh-dsa): 166 unit tests + 24 external oracle = **190 tests**
- **LOC**: lattice-math ~1100 + bfv ~900 = ~2000 new Rust

### Bugs
**Bug 3 — Encoder SIMD test noise overflow** (caught during Phase 9):
- **Symptom**: SIMD slot mul gave wrong results [9, 4, 13, 2] vs expected [5, 12, 4, 15].
- **Diagnosis**: traced through encode/decode + manually computed polynomial product mod t — math was correct. Realized it's BFV noise budget overflow.
- **Root cause**: For q=7681 t=17 N=4: q/(2t) = 226. HomMul noise ~ N·t·B_clean ≈ 340 > 226. Plaintext coefficients up to 16 amplify noise too much.
- **Fix**: switched to q=65537 (Fermat prime). q/(2t) = 1927, plenty of margin.
- **Lesson**: noise budget = q/(2t) is hard ceiling; for SIMD batching the budget tightens by N·t multiplicative factor.

### Phase 10 (SEAL cross-check) status
- C++ shim written with full `extern "C"` API: keygen export, encrypt_raw, decrypt_raw, hom_mul_raw.
- Conditional compile via `HAVE_SEAL` — when SEAL headers available, real impl; otherwise stub returns errors.
- Activation requires user to build SEAL from source with `-DSEAL_BUILD_SEAL_C=ON`. Documented in `tests/cross_check_seal.rs`.
- Stub returns NOT_IMPLEMENTED; live cross-check tests deferred.

### Phase 12 (Mod switching) status
- Stub — single-prime BFV has no level to drop to.
- Full impl requires multi-prime RNS BFV (HPS variant) — same prerequisite as full SEAL cross-check.
- Documented in `mod_switch.rs`.

### Next

**Track 2 의 본격 production-grade 완성** 위해 RNS BFV refactor + SEAL cross-test 활성화 필요. 분량은 별도 세션 권장.

```bash
cd crypto-module-extra
cargo test --release --workspace --lib  # 166/166 GREEN smoke
```

**Multi-prime RNS BFV roadmap** (다음 큰 단계):
1. `lattice-math/src/rns_poly.rs` — RnsPoly (vec of single-prime Poly, one per RNS prime)
2. BFV refactor to RnsPoly throughout — params.q → RnsBasis
3. HPS FastBconv 통합 (auxiliary basis B for HomMul scale-down)
4. mod_switch_next_level — drop highest prime
5. SEAL cross-check 활성화 (RNS-RNS wire format)

---

## Task 5 — RNS BFV multi-prime + mod switching + first commits (2026-05-10)

### What
- **lattice-math/src/rns_poly.rs**: RnsPoly multi-prime polynomial type (3 tests)
- **bfv/src/rns_bfv/**: new module — RNS BFV implementation
  - params.rs: RnsBfvParams with Arc<RnsBasis>, Vec<NttTables>, delta_rns
  - keygen / encrypt / decrypt: per-prime, then CRT lift for decrypt rounding
  - ops.rs: HomAdd per-prime, HomMul lifted-i128 tensor (N·Q²<2^127 limit)
  - mod_switch.rs: REAL multi-prime mod switching (drops highest prime)
- **8 logical git commits** preserving Track 1 + Track 2 + RNS work

### Up to where
- Workspace tests: **203 (default)** / 216 (all-cross-checks). All GREEN.
- 11 new RNS BFV tests: 2 params + 2 keygen + 2 decrypt + 3 ops + 2 mod_switch
- Real mod switching verified: 2→1 prime chain + 3→2→1 chain (n=4)
- HPS HomMul cross-test deferred — current i128-lifted HomMul works to N·Q²<2^127

### Limits Documented
- HomMul: N·Q² < 2^127 (works for tested n=4 with up to 3 primes; SEAL n=4096 Q~2^109 needs HPS)
- SEAL cross-check live test: requires SEAL from-source build (-DSEAL_BUILD_SEAL_C=ON)

### Next
1. (stretch) HPS auxiliary basis for SEAL-scale HomMul cross-check
2. (when needed) Full SEAL activation
3. Track 1 Phase 12 (fuzz + CT smoke) — low priority

---

## Task 6 — 전체 코드 리뷰 + 문서·코드 정합 (2026-09-15)

### When
2026-09-15. 사용자 요청: "Review the codebase extensively as a crypto researcher, find the objective, align the codebase with our objectives. Do not trust md files entirely." — 본 세션은 crates.io tarball host 가 차단되어 **cargo build/test 실행 불가** → 정적 리뷰 + 미컴파일 수정.

### Why
Task 5 이후에도 CONTRIBUTING.md / dir/README.md / track plan 헤더가 "📐 계획 단계, 실 구현 0 byte" 를 주장하고, `bfv` Cargo description 이 "FullRNS-HPS variant" 를 내세우는 등 문서 ≠ 코드. 실제 구현 범위를 스펙 대조로 확정하고, 문서를 코드에 맞추고, 코드 자체의 목표 대비 gap (zeroize, silent overflow, dead deps) 을 수정.

### What

**1) 스펙 대조 리뷰 — 정확성 bug 없음**
- **SLH-DSA vs FIPS 205**: Alg 4 (`base_2b` big-endian), 5–8 (WOTS+: checksum `csum << (8 - (len2·lg_w mod 8)) mod 8`, `toByte(csum, ⌈len2·lg_w/8⌉)`), 9–11 (XMSS auth path `k = ⌊idx/2^j⌋ ⊕ 1`, verify parity climb), 12–13 (HT: `idx_leaf = idx_tree mod 2^h'`, `idx_tree >>= h'`, layer j root 는 j<d-1 만), 14–17 (FORS: `ForsPrf`=6 sk_gen, global leaf `i·2^a + idx_i`, auth node `i·2^(a-j) + s`), 18–20, 22, 24 (ctx prefix `0x00 || |ctx| || ctx`), §4.2 ADRS type 0–6, §11.1 SHAKE 입력 순서 (`PK.seed || ADRS || SK.seed` for PRF), §11.2.1/§11.2.2 SHA-2 분기 (**F·PRF 는 모든 n 에서 SHA-256** with `toByte(0, 64-n)`; H/T_l/PRF_msg/H_msg 는 n≥24 에서 SHA-512 with `toByte(0, 128-n)`; 22-byte `ADRS^c = ADRS[3] ‖ ADRS[8:16] ‖ ADRS[19] ‖ ADRS[20:32]`), H_msg 출력 길이 m (12 param 전부 Table 재계산: 30/34/39/42/47/49), digest split 의 `tree_bits = 64` (SHA2/SHAKE-256f) mask 처리 — 모두 일치.
- **lattice-math**: `ψ^N ≡ -1` 검증이 N=2^k 에서 primitive 2N-th root 를 함의 (order d | 2N, d ∤ N ⇒ d = 2N). CT-forward (bit-reversed out) / GS-inverse (natural out) 쌍 정확. FastBconv 오차 `δ·Q_src, δ<k` 특성 test 있음.
- **BFV**: encrypt `c0 = b·u + e1 + Δm`; decrypt `⌊(t·m̃ + q/2)/q⌋ mod t` 가 음수 noise (m̃ ≈ q - s) 에서도 `% t` 로 정확; HomMul 의 uncentered `[0,q)` lift 는 정확성에 영향 없음 (r-term noise 상수 ≤ 2×, RNS 경로는 centered); relin `Σ d_i·rk_i = c2·s² + Σ d_i·e_i` 검증; batching `encode = INTT_t`, `decode = NTT_t` 가 negacyclic CRT slot isomorphism 과 일치 (slot 순서는 SEAL 과 다름 — 문서화됨); mod-switch `round(c·Q'/Q)` 가 uncentered 에서도 mod Q' 불변.

**2) 코드 수정 (4 커밋 — ⚠️ 본 세션 미컴파일)**

| 커밋 | 내용 |
|---|---|
| `build:` | `oqs-sys` 제거 (선언만 되고 미사용 — interop test 는 raw `extern "C"`; oqs-sys 0.11 의 `OQS_SIG` layout 이 0.15 와 불일치), `crypto-bigint` 제거 (참조 0). Cargo.lock 68→35 packages (reachability prune). `slh-dsa/build.rs`: `LIBOQS_PREFIX` env (Linux 지원, `--whole-archive`), brew 는 macOS fallback. |
| `fix(slh-dsa):` | **zeroize 가 dep 만 있고 미사용**이었음 → `wots::chain` 중간 buffer, `wots_pkgen`/`wots_sign` 의 `sk_i`, `fors_node` leaf secret zeroize. 주석의 "WOTS_PRF=6 / FORS_PRF=8" 잔재 3곳 → 5/6. dead code (`_UseParam`, 주석 mod 목록) 제거. api.rs 에 CSP 처리 원칙 문서화. |
| `fix(lattice-math):` | `from_rns_u128` 이 k 개 term 을 `wrapping_add` 로 누적 → Q 가 2^128 근처면 silent 오답. 매 step `% Q` reduce + `RnsBasis::new` 에 `∏q_i < 2^127` assert (checked product). |
| `fix(bfv):` | `hom_mul` (single: `t·N·q² < 2^126`, RNS: `t·N·Q² + Q < 2^128`), `rns_bfv::mod_switch` (`Q·Q' + Q`), `rns_bfv::decrypt` (`(t+1)·Q`) 진입부 bound `assert!` — 이전엔 wrapping 연산으로 **bound 밖에서 조용히 오답** (cross-check 원칙과 정면 충돌). `RnsBfvParams.psis` 추가 → `next_level_params` 가 ψ 재탐색(O(q), SEAL prime 에서 비현실적 + 상위 level 과 불일치 가능) 대신 재사용. `toy_n1024` test 의 `x^0 == 1` vacuous assert → 실제 `ψ^1024 ≡ -1` 검증. rns_bfv pub item doc 누락 보완, unused import 제거, 빈 `benches/bfv_ops.rs` 삭제. |

**3) 문서 정합 (`docs:` 커밋)** — CONTRIBUTING.md (상태, "알려진 gap" 표, 빌드 절차), README.md, dir/README.md (Phase 표를 코드 기준으로: ACVP 12 cases / liboqs 12 tests / SEAL 🔴 stub / perf 🟡), track-1 §1.4·Phase 2.1 의 6/8 → 5/6 + §6 완료 기준 체크, track-2 §0 "구현 편차" 표 + §6, cross-test-harness §2.2/§3/§7 현황. `.github/workflows/ci.yml` (unit + ACVP + informational clippy) 신설.

### How
- 각 알고리즘을 FIPS 205 / FV12 수식과 라인 단위 대조. 문서 주장 (test 수, 외부 oracle) 은 `grep -c '#[test]'` + macro 전개로 static 재계산 → 203 / 216 이 문서와 일치함을 확인.
- 코드 변경은 컴파일 불가 환경이므로 **최소·국소** 로 제한: 새 타입/generic 도입 없음, `zeroize()` 호출·`assert!`·필드 1개 추가·doc 만. 각 replace 는 원문 유일 매칭 assert 로 적용.

### Up to where
- 커밋 6개 (build / slh-dsa / lattice-math / bfv / ci / docs), branch `dev`.
- **GREEN 미확인** — 다음 세션 첫 명령이 검증.

### Bugs
- **수정됨**: silent overflow 4곳 (rns CRT, hom_mul ×2, mod_switch, decrypt), zeroize 누락, ψ 재탐색, vacuous test, stale 주석, dead deps.
- **미수정 (설계 gap — CONTRIBUTING.md "알려진 gap")**: HPS HomMul 없음 (SEAL-scale 불가), SEAL cross-check stub (Track 2 외부 oracle 0), ACVP sigVer 없음 + `s` 변종 미검증, SLH-DSA `SecretKey` 타입 없음, CDT Gaussian 없음 (CBD 대체), perf 목표 미측정, fuzz/CT smoke 없음, `cross-test-harness` crate 는 빈 lib.

### Next
```bash
cargo test --workspace                                      # 1순위: 커밋 2–4 컴파일 + GREEN 확인
cargo clippy --workspace --all-targets -- -D warnings       # 클린 여부 확정 → CI clippy job 을 blocking 으로
cargo test -p slh-dsa --release --features all-cross-checks # macOS (brew liboqs) 에서 interop 재확인
```
이후 우선순위: (1) HPS auxiliary-basis HomMul — `RnsBasis::fast_bconv` 를 `rns_bfv::ops::hom_mul` 에 연결 (q→B 확장, B 에서 `⌊t·d/q⌉`, B→q), bound assert 제거 → (2) `bfv/build.rs` + `seal_shim.cpp` 4 함수 실구현 → SEAL 4 시나리오 → (3) ACVP sigVer + `s` 변종 curated vector 추가 → (4) `SecretKey<P>` (ZeroizeOnDrop) 타입.

---

## Task 7 — 첫 실컴파일 검증 + 전체 코드 리뷰 (2026-11-09)

### When
2026-11-09. Task 6 에 이어서. 이번에는 crates.io 접근 가능 → **처음으로 cargo 실행**.

### Why
Task 6 커밋 4 개가 미컴파일 상태였고, 사용자가 (1) 신규 결정 2 건 (uniform ternary, SLH-DSA fault 대책) 을 register 에 추가, (2) repo 전체 재리뷰 후 패치 가능한 수준으로 상세 기록을 요청.

### What
- **검증**: `cargo test --workspace --release` 203/203, ACVP sigGen 6/6, `s` 변종 6/6 (4.6 s), clippy error 0 / warning ~30, rustdoc warning 3. liboqs 는 미설치라 미실행.
- **Empirical probe**: repo 밖 scratch crate 에서 의심 사항 13 개를 실행으로 확인/반증. 재현 코드는 `REVIEW-2026-11.md` §5.
- **`dir/REVIEW-2026-11.md` 신설** — finding 37 건 (S1 5, S2 8, S3 12, S4 3, S5 9), 각 항목에 위치·evidence·patch sketch·test·결정 연결·작업량. 7 개 patch batch.
- **`dir/DECISIONS-PENDING.md`**: B11 (secret 분포), B12 (서명 기본 모드 + fault 대책) 신규; A1/A3/A5/B1/B2/B3/B7 에 실측 근거 추가; B5 의 중복 질문을 B11 로 이관.
- **코드 변경 없음** (사용자 요청: 기록 후 나중에 패치).

### Bugs (확인됨, 미수정 — REVIEW 참조)
- **R-01** `Modulus` q ≥ 2^63 에서 `add` silent wrap (release).
- **R-02** 합성수 modulus 가 NTT / 역원 / CRT 전부 통과 → 697 에서 NTT round-trip 오답.
- **R-03** plan 문서의 "SEAL BFVDefault(4096)" prime 3 개 중 2 개 합성수 (비트 수도 틀림), 테스트 상수 `Q_LARGE` 합성수, 해당 테스트는 vacuous. (`primes.rs` 의 실제 SEAL prime 은 정확.)
- **R-04** t > q 허용 → Δ = 0.
- **R-05** SLH-DSA 길이 검사가 debug 전용 → release 에서 15-byte seed 로 63-byte SK.
- **R-06** RNS mod_switch 가 SEAL scale 에서 bound assert (RNS-native 공식으로 해결 가능).
- **R-18** `toy_n1024` preset 은 HomMul 0 회.

### Retraction
이전 답변의 "XMSS sign 이 subtree 를 2 배 재계산" 주장은 틀림 — Σ2^z = 2^h' − 1 로 거의 최적. FORS 도 동일.

### Positive findings
- SEAL 파라미터 (n=4096, Q≈2^109, t=65537) 로 RNS keygen/encrypt/decrypt/HomAdd 정상 → SEAL 시나리오 1·2 는 HPS 없이 지금 가능 (B2 갱신).
- SEAL 3 prime 에서 n=4096 NTT round-trip + NTT-mul == schoolbook.
- SLH-DSA 는 secret 의존 분기·인덱스가 없음 (구조적 CT) — CT 선언 범위를 BFV 로 좁힐 수 있음 (B7 갱신).

### Next
`REVIEW-2026-11.md` §4 의 Batch 1 → 2 → 3 → 4 (결정 불필요). 그동안 사용자가 B1/B2/B4/B11/B12 결정 → Batch 5/6.

---

## Task 8 — REVIEW Batch 1–4 패치 + R-06 (2026-11-09)

### When
2026-11-09, Task 7 직후 같은 세션. 사용자 지시 "Patch them and improve" (goal). GitHub Actions minutes 소진 → CI 무시, 로컬 검증만.

### What
REVIEW-2026-11 의 결정 불필요 항목을 finding 1 개 = commit 1 개로 21 commit. 매 commit 전 release test + clippy `-D warnings` (+ 필요 시 rustdoc `-D warnings`, debug test).

| Batch | Finding → commit |
|---|---|
| 1 hygiene | R-30 `02cafe7` · R-31 `b02d48c` · R-03 `000f8e5` · R-24 `4534727` · R-34 `b032c2e` · R-33/R-34/A5 `9b5f2ff` |
| 2 silent failure | R-01 `7ab4f20` · R-02 `71e48c5` · R-17 `84e91a2` · R-04 `4307f6c` · R-05 `eadea18` · R-29 `37ffa98` |
| 3 secret hygiene | R-07 `509cef5` · R-08 `49fd791` · R-14 `7adc8df` · R-13 `5e0a423` |
| 4 verification | R-16 `411f9bf` · R-06 `3fe3e3e` · R-20 `2516e70` · R-19 `081198d` · R-18 `7e9afb4` |

### How (주요 설계 판단)
- **소수 판정**: deterministic Miller-Rabin (첫 12 소수 witness, u64 전 범위 정확) 를 `const fn` 으로 → `primes.rs` 상수를 **컴파일 타임**에 검증. 합성수 상수가 다시 들어오면 빌드 실패.
- **역원**: Fermat → extended Euclid (비소수 modulus 에서도 정확, 역원 없으면 gcd 와 함께 panic).
- **ψ**: cofactor 방법 + 홀수 거듭제곱 중 최솟값 → 결정적, SEAL 관례와 동일, **이전 brute force 결과와 같은 값** (기존 파라미터 불변).
- **mod switch**: `c'_i = (c_i − [c]_{q_ℓ} centered)·q_ℓ^{-1}` — 이전 lifted 구현을 test 전용 reference 로 남기고 **bit-exact 동등성** 테스트로 교체를 증명.
- **noise budget**: SEAL 과 같은 정의 → SEAL shim 이후 숫자를 그대로 비교. decrypt 와 phase 계산을 공유해 drift 불가.
- **SLH-DSA 검증 함수는 panic 금지**: 잘못된 길이의 공개키는 `false` (공격자 입력).

### Up to where
- **232 tests** (release, default) — slh-dsa 117 / lattice-math 62 / bfv 53. clippy `-D warnings` 0, rustdoc 0, MSRV 1.85 ✅.
- 측정: single-prime HomMul depth (n=1024, log q=50) 3 → 4 (centered lift); SEAL params fresh budget 80 / 51 / 15 bit (3/2/1 prime).

### Bugs (패치 중 새로 발견 — REVIEW §6 N1–N6)
- **MSRV 가 깨져 있었음**: test macro 의 `cfg_attr(true/false, ignore)` 는 Rust 1.88 부터.
- `RnsPoly::ntt_inverse_assign` 의 table 개수 미검사, CBD η 상한 미검사 — 둘 다 조용히 틀릴 수 있었음.
- SEAL 의 special prime (암호화는 처음 2 prime) — cross-check 설계에 직접 영향 (B2 갱신).
- relin base 2^16 이 첫 곱셈만큼 noise 소모 (base 2^4 면 depth +1) — `noise-notes.md`.
- 커밋 메시지 test 수를 한 번 잘못 적음 (230 vs 실제 228) → push 전 재측정해 amend. 이후 매번 실측 후 기재.

### Next
남은 REVIEW 항목은 전부 결정 대기 — `DECISIONS-PENDING.md`:
1. **B1** (HPS) — Track 2 의 최대 병목. 결정되면 R-22 → R-26 → R-29 잔여 순.
2. **B2** (SEAL shim) — 시나리오 1·2 는 지금 가능. **2-prime data level** 로 맞출 것.
3. **B4 + B12** (SLH-DSA 타입 + hedged/verify-before-release) — 같은 PR 에 R-28 (hash trait) 포함.
4. **B11** (uniform ternary) — 바꾸면 `noise-notes.md` 표 재측정.
5. A1 — macOS 에서 `cargo test -p slh-dsa --release --features liboqs-interop`.

---

## Task 9 — 결정 대기 항목 권고안 적용: HPS, RNS relin, Barrett/NTT, SLH-DSA 타입 API (2026-11-09)

### What
`/goal "patch them and improve"` 에 따라 REVIEW 의 결정 대기 항목을 **권고안대로 잠정 적용** (DECISIONS-PENDING 하단
"결정됨 (잠정)" 표에 되돌릴 커밋). 커밋 순서:

| 커밋 | 내용 | REVIEW / 결정 |
|---|---|---|
| `2462647` | `cross-test-harness` 실 헬퍼 (hex, Lcg64, ACVP 타입) | R-25 / B9 |
| `e7c7a0a` | ACVP hedged+ctx sigGen 12 변종, sigVer 14, `s` 변종 | R-15 / B3 |
| `35b318f` | CT uniform ternary + signed CBD sampler | R-09, R-10 |
| `f01596b` | uniform ternary 기본, `SecretDist::SparseTernary(h)` opt-in | R-10 / B11 |
| `7fa627c` | `security_level()` (HE Standard ternary 표) | R-12 |
| `a15a4aa` | Barrett + Shoup + Harvey lazy NTT, branchless 산술 | R-27, R-09 / B6, B7 |
| `ad0b8af` | exact centered `BaseConverter` (HPS float 보정) | R-22 준비 |
| `f5137a0` | HPS HomMul (RNS + single-prime) + RNS-native decrypt | R-22, R-26, R-29 / B1 |
| `966d093` | RNS relin — special prime hybrid key switching, batching | R-21 / B8 |
| `b761c5a` | SLH-DSA `SigningKey<P>`/`VerifyingKey<P>`, hedged 기본, verify-before-release, Alg 21 | R-11, R-36 / B4, B12 |
| `c4770f9` | SHA-2 midstate + 할당 없는 WOTS+ chain | R-28 |

### Why
- B1/B8 이 Track 2 의 병목이었다: SEAL 파라미터에서 곱셈 불가, RNS 변종 depth 1.
- B11 없이는 어떤 BFV 파라미터에도 보안 주장을 할 수 없었다 (sparse secret).
- B4/B12: SLH-DSA 의 positional `&[u8]` API 는 인자 순서 실수를 못 잡고, deterministic 기본 + 자체 검증 없음은 fault 공격 표면.

### How
- **HPS**: `round(t·d/Q) = (t·d − [t·d]_Q)/Q` 를 보조 basis P (`P > 2tNQ`) 에서 계산 — 필요한 것은 "centered 대표값의
  exact base extension" 하나 (`v = round(Σ y_i/q_i)` 를 f64 로). 이전 lifted 구현을 test reference 로 남기고 **bit-exact** 확인.
- **RNS relin**: `rk_i = (−a_i s + e_i + P·ε_i·s², a_i)` over QP, `d_i = [c2]_{q_i}`, ModDown 은 mod_switch 와 같은 RNS 식.
- **Barrett**: `μ = ⌊(2^128−1)/q⌋` full-width — 이전 `%` 의 "모든 입력 정확" 계약 유지 (HAC Barrett 는 x < q² 전제라 위험).
- **SLH-DSA 타입**: `SlhParam::Hash` 연관 타입으로 P 하나가 hash 까지 결정. 저수준 함수는 ACVP/KAT 용으로 유지.
- **midstate**: `HashFns::Ctx` — SHA-2 는 `PK.seed ‖ 0^(64−n)` block 을 1 회 압축. SHAKE 는 seed 그대로 (실측상 상태 복제가 더 느림).

### Up to where
- **264 tests** (release, default: slh-dsa 124 / lattice-math 70 / bfv 66 / harness 4), **269** (`nist-acvp`,`seal-interop`),
  `s` 변종 `#[ignore]` 6/6. clippy `-D warnings` 0, rustdoc 0, MSRV 1.85 ✅.
- 측정: NTT n=4096 460 → 60–80 µs; HomMul n=4096 single-prime 110 → 2.6 ms, SEAL-scale 6.8 ms; SEAL 파라미터 depth 2
  (budget 82 → 54 → 26, relin ≤ 1 bit); SLH-DSA SHA2-128f sign 18 → 9.3 ms (자체 검증 포함).

### Bugs / 발견 (REVIEW §7 N7–N11)
- R-25 커밋의 rustdoc intra-doc link 가 feature-gated 모듈을 가리켜 `-D warnings` 실패 — `dbc1ef7` 로 수정.
- SHAKE midstate 는 역효과 (N9) — 측정 후 되돌림.
- `SlhParam` × `HashFns` 의 N 불일치 조합이 컴파일됐음 (N11).

### 후속 (같은 날) — 남은 결정 권고안 적용
`258b372` B5 (η = 21 + CBD χ²), `5476298` R-28 ③ (hmac 은 oracle 로만 — 0.12.1 이 키 블록 미-zeroize, N12),
`48bbbf6` A3 (`try_new` → `Result<_, ParamError>`), `f61fa92` A5 (macOS liboqs job), `59aabc9` B10 (no_std 문구 삭제).
A2/A4/C1/C2 는 현행 유지로 표시. 테스트 268 (default) / 273 (모든 feature).

### Next
1. **B2 / R-23 SEAL shim** — SEAL 4.3.2 clone·build 가 빌드 환경의 네트워크 정책에 막혔다. 사용자 결정: 로컬 빌드
   (`SEAL_PREFIX`) / cloud 에서 명시 허용 / 다른 oracle. 시나리오 1–4 모두 우리 쪽 준비 완료 (2-prime data level 주의).
2. 잠정 결정 확인 (DECISIONS-PENDING 하단 표) — 다르게 정하면 해당 커밋 revert.
3. B8 마지막 선택지 (single-prime 삭제 여부), A1 확인 (macOS CI job 녹색).
4. Track 1 Phase 12 (fuzz / CT smoke), R-28 항목 3 (audited `hmac`).

---

## Task 10 — 사용자 결정 반영 + SEAL 4.3.2 live cross-check (2026-11-10)

### What
- 사용자 결정: 잠정 결정 전부 **확정**, B2 = **이 빌드 환경에서 SEAL 4.3.2 clone·build 허용**, B8 = **single-prime 유지**.
- `b0b79d3` — SEAL v4.3.2 (static) + C++ shim + `bfv/build.rs` + 5 cross-check test. `623aca2` — CI job `seal-interop`.

### Why
Track 2 는 "외부 oracle ≥ 1" 원칙 (CONTRIBUTING.md) 을 충족하지 못한 유일한 Track 이었다.

### How
- SEAL 빌드 옵션: 선택 의존성 (GSL, zlib, zstd, HEXL) 을 모두 끄고 static + PIC — 네트워크 fetch 없음, 40 개 object.
- 교환 형식: **data level 계수 도메인 RNS residue**. SEAL BFV 암호문의 내부 배치 그대로라 serialization (version-locked)
  이 필요 없다. 비밀키는 SEAL 내부에서 key level NTT 형태라 shim 이 SEAL 의 `inverse_ntt_negacyclic_harvey` /
  `ntt_negacyclic_harvey` 로 변환, 우리 sk 주입 시 ternary 계수를 special prime 까지 확장.
- `build.rs`: `SEAL_PREFIX` 가 없으면 경고만 → feature 를 켠 clippy / MSRV 게이트가 SEAL 없는 머신에서도 통과.

### Up to where
- 5 test 녹색 (SEAL v4.3.2): SEAL keygen/encrypt → 우리 decrypt; 우리 keygen/encrypt → SEAL decrypt (sk 주입);
  우리 HomAdd / HPS HomMul (3 성분) / HomMul + special-prime relin → SEAL decrypt; SEAL multiply (± relin) → 우리 decrypt;
  음성 대조 (다른 키 → 실패·budget 0, c0 += Δ → 계수 0 만 +1).
- **noise budget 일치**: fresh SEAL 49 / 우리 49, 곱셈 1 회 우리 HPS 21 / SEAL 21, 우리 relin 후 21.
- 테스트 268 (default) / 273 (모든 feature) / 277 (+ `SEAL_PREFIX`). clippy·rustdoc 0, MSRV 1.85 ✅ (SEAL 유무 양쪽).

### Bugs / 발견
- 음성 대조 첫 버전 ("Δ/2 를 더하면 복호가 바뀐다") 이 틀렸다 — Δ/2 는 반올림 경계라 잡음 부호에 따라 갈림. Δ 로 고침 (REVIEW N14).
- plan 의 "SEAL_BUILD_SEAL_C=ON" 은 불필요 — shim 이 C++ API 를 직접 쓰면 된다.

### 후속 (같은 날) — Track 1 Phase 12 + dudect 가 찾은 timing 누출
- `a8ebf01` dudect 하네스 (Welch t, cropping, 중앙값) + 양성 대조 (early-exit 비교 |t| ≈ 38,000).
- `6b3e85f` **수정**: source 상 branchless 인 `x − (q & mask)` 를 LLVM 이 `jb` 분기로 되돌려 NTT 최종 보정과
  add/sub/neg 가 데이터 의존 시간 (fixed/random 중앙값 291/327 ns, NTT 7298/6953 ns). `ct_mask` = mask 를
  `core::hint::black_box` 로 통과 → 중앙값 동일, |t| ≤ 1.7. 비용: NTT ≈ +10 %.
  이전 `u128 %` 는 이 CPU 에선 누출 없음 (현대 divider) — B7 의 "나눗셈은 variable-time" 전제는 이 머신에선 미확인.
- `bcaa26c` fuzz 성질 테스트 (stable) + 서명 timing (SHA2-128f |t| 0.7, SHAKE-128f 1.2).
- 시도했지만 이 환경 정책에 막힌 것: liboqs 0.15.0 clone·build (A1 확인용), nightly + cargo-fuzz 설치.
  우회하지 않았다 — 사용자 허용 시 진행.

### 후속 — 사용자가 liboqs 빌드·nightly 를 허용
- `b681ca0` liboqs 0.15.0 (static, OpenSSL off) 빌드 → `build.rs` 의 `LIBOQS_PREFIX` 경로로 interop **12/12 → A1 확인**.
  `s` 변종 6 개 양방향 추가 → **24/24** (release; debug 에선 ignore).
- `26aa974` cargo-fuzz 3 target (ASan, 각 180 s): SLH-DSA verify 임의 입력 115k / sign-verify 12k / BFV `try_new` 228k runs,
  0 crash. `try_new` target 은 Ok 경로 (round-trip) 가 실제로 분당 ≈ 2k 회 실행됨을 임시 probe 로 확인.
- CI 는 사용자 지시대로 무시 (minutes 소진) — 모든 결과는 로컬 실측.

### Next
1. SEAL 시나리오 확장: batching 평문, mod switch 후 level (SEAL `mod_switch_to_next`), n = 8192.
2. 장시간 fuzz (target 당 수 시간), 192/256 변종 target.
3. SHAKE 성능 (Keccak x4 배치).

---

## Task 11 — Q < 2^127 제한 해제 (n = 8192) + SEAL 시나리오 확장 (2026-11-10)

### What
- `a143322` — `RnsBasis` 의 Q 크기 제한 제거: `q_total: Option<u128>`, Garner mixed-radix + 작은 limb bignum 으로
  `q_bits()` / `centered_abs_bits()`; Δ = −(Q mod t)·t⁻¹ mod q_i; RNS noise budget 을 정확한 재구성으로;
  `ParamError::ProductTooLarge` 제거; `SEAL_N8192_Q_PRIMES` 상수.
- `f5e9160` — `BatchEncoder::encode_matrix` / `decode_matrix`: SEAL 과 같은 2 × N/2 행렬 slot 배치.
- `ff9e186` — SEAL shim 확장 (level 지정 decrypt/budget, `mod_switch_to_next`, `BFVDefault`, BatchEncoder) + 시나리오 4–6.

### Why
HPS 이후에도 `RnsBasis` 의 u128 Q (Δ 계산, noise budget) 때문에 **n = 8192 (HE Standard 128-bit 상한 218 bit) 를
쓸 수 없었다** — 곱셈 depth 가 n = 4096 의 2 에 묶여 있었음. 또 SEAL cross-check 가 n = 4096 한 세트뿐이었다.

### Up to where
- n = 8192 / data level 174 bit / t = 65537: `security_level()` 128, **depth 5** (146 → 118 → 89 → 61 → 31 → 3).
- SEAL 8/8: mod switch 결과 **bit-exact**, budget 13/13; `encode_matrix` == SEAL encode; n = 8192 양방향 + 곱 + relin,
  budget 150/150 · 122/122.
- 테스트 279 (default) / 284 (모든 feature) / 291 (+ SEAL). clippy·rustdoc 0, MSRV ✅, fuzz `bfv_params_try_new` 재실행
  205k runs 0 crash (큰 Q 허용 후).

### Bugs / 발견
- 우리 raw batching 배치는 SEAL 과 **다른 permutation** 이었다 (같은 CRT slot 집합) — slot 별 연산은 맞지만 SEAL 로 encode 한
  벡터를 우리가 decode 하면 순서가 섞였다. 행렬 배치를 추가해 해결 (raw 는 하위 호환으로 유지).
- f64 로 noise budget 을 구하면 잡음이 작을 때 상쇄 오차로 틀린다 — 정확한 Garner 재구성을 택한 이유.

### 후속 — Galois 회전 + n = 16384
- `2786767` relin 의 key switching 을 `KeySwitchKey` 로 일반화 (relin = s² → s). `8a2532e` Galois 회전
  (`σ_g` 후 `s(X^g) → s` key switch; SEAL 과 같은 Galois 원소 규칙). 회전당 ≤ 1 bit.
- `193f3bd` SEAL 시나리오 7: step 1, 7, −2, 열 교환 — 양방향 복호 일치. budget 우리 48 / SEAL 46 (fresh 49):
  우리 special prime 61 bit vs SEAL 의 37-bit 마지막 prime → key-switch 잡음이 더 작다 (N16).
- `5944a8f` n = 16384 (`BFVDefault`, data level 389 bit, HPS 보조 8 prime): 양방향, budget 364/364 · 335/335.
- SEAL 10/10, 테스트 281 (default) / 286 / 296 (+ SEAL).

### 후속 — SHAKE 직접 sponge
- `38f735b` SHAKE256 을 `keccak::f1600` 위 직접 sponge 로: 호출당 700 → 335 ns (bare permutation 341 ns).
  sign (자체 검증 포함): SHAKE-128f 80 → 36 ms, 256f 247 → 124, 128s 1260 → 717. sha3 와 byte 동일 (입력 0..700 B,
  출력 ≤ 300 B), ACVP·liboqs 24/24 유지, dudect |t| 1.4. 상태 zeroize (R-14 개선 — sha3 hasher 는 안 지웠음).

### 후속 — n = 32768
- `6eec3b1` `BaseConverter` 한도 16 → 64 (15 항마다 reduce). SEAL `BFVDefault(32768)` (16 prime, data level 825 bit):
  양방향, budget 800/800 · 769/769. **HE Standard 128-bit 표의 n 전 범위 (1024–32768) 동작**. SEAL 11/11.

### Next
1. 4-way Keccak (SIMD) — 남은 비용은 permutation 자체.
2. (완료) n = 32768 (`BFVDefault` 16 prime — HPS 보조 basis 가 16 소수 한도를 넘을 수 있어 `MAX_FROM` 확장 필요).
3. 장시간 fuzz.

---

## Task 12 — 보안 감사 · 리팩터 · 성능 (2026-12-01)

### What
- Phase 1: read-only 감사 4 갈래 (보안 SLH-DSA, 보안 BFV · lattice-math, 성능, 코드 품질) — PoC · probe 로 실측.
- Phase 2: 겹치지 않는 파일 범위의 patch lane 5 개 (lattice-math / bfv 보안 / slh-dsa / bfv 검증 · API / slh+lm 정리 / bfv 성능)
  를 git worktree 에서 병렬로 → merge 마다 전체 게이트. 61 커밋, merge `f5ef073` `0fcded8` `487846c` `37b3377` `95057cb`.
- finding → 커밋 → 회귀 테스트 대응표: [`AUDIT-2026-12.md`](./AUDIT-2026-12.md). BFV 수치: [`perf-notes.md`](./perf-notes.md).

### Why
기능 · cross-check 는 끝났지만 (Task 11) 공격자 입력 · 잔여 비밀 · 보안 수준 보고 · 성능은 체계적으로 본 적이 없었다.

### Up to where
- 보안: High 1 (BFV-1 `security_level` 이 special prime 누락), Medium 4 (BFV-2/3, SLH-1/2) 포함 전부 patch.
  - BFV: `validate()` + `bfv::Error` + `try_*`, private 필드 + getter, `CryptoRng` bound, t² > Q 거부, uniform u, CT 수정.
  - SLH-DSA: SK.seed · HMAC midstate stack 잔류 0, fault 서명 heap 잔류 1335 → 0 block, `hazmat` 분리, sealed trait,
    `try_sign`, `verify_strict`, sign/verify 경로 heap 할당 0.
  - SEAL shim: 고정 seed 가 모든 SEAL 암호화의 (u, e1, e2) 를 재사용하던 것 발견 (cross-check 가 약했음) → OS 난수.
- 성능 (모두 bit-exact): SLH-DSA sign SHA2-128f 10.6 → 7.9 ms, SHAKE-128f 55 → 47 ms (1.16–1.36×).
  BFV encrypt 1.3–1.6×, decrypt 1.35–1.5×, relin 1.2–1.4×, 회전 1.65×, HomMul ≈ 1.2×, `next_level_params` ≈ 40×,
  BaseConverter Q→P 1.86×, NTT 1.16×.
- 테스트 **367** (release default) / 372 (feature) / 385 (+ SEAL), SEAL 14/14, liboqs 24/24, ACVP, s 변종 6/6,
  clippy · rustdoc 0, MSRV 1.85 ✅. fuzz 4 target 0 crash (`bfv_ct_malformed` 신규). dudect: lattice-math ≤ 2.35,
  SLH sign ≤ 1.39, 양성 대조 LEAK.

### Bugs / 발견
- LLVM 만이 아니라 **측정 방법** 도 거짓 양성을 만든다: dudect class 별 buffer 가 다르면 `mul_shoup` |t| ≈ 7–17.
- AVX2 SHA-512 backend 는 입력 상태를 자기 stack frame 에 spill — Rust 쪽 zeroize 로는 못 지운다 (`scrub_stack`).
- `target-cpu=native` (AVX-512) 에서 `keccak::f1600` 이 2.2× 느려진다 (PERF-10, 문서화만).
- 컨테이너 재시작으로 작업 2 개가 중단됐지만 커밋 단위로 작업해 손실 없음 (미커밋 SEAL shim 변경은 검증 후 커밋).

### Next
1. 장시간 fuzz (target 당 수 시간).
2. REF-13 나머지 (`BfvParams` ⊂ `RnsBfvParams`), REF-17 `Lcg64` 이전 (테스트 입력 변경 동반).
3. 4-way Keccak.

---

## Task 13 — 알려진 gap 닫기 (2026-12-01 ~ 02)

### What
업무 단위 (파일 범위 분리, 순서 의존은 직렬로):

| 업무 | 결과 | merge |
|---|---|---|
| gap #5 — 4-way batched Keccak (SHAKE SLH-DSA) | safe autovectorize, WOTS+ chain · PRF · FORS leaf 일괄. byte 동일, sign/verify 1.35× (기본) · 1.75× (x86-64-v3) · 5–7× (x86-64-v4) | `f1ca9b5` |
| gap #3a — 상수 시간 CDT `D_{Z,σ}` (lattice-math) | σ = 319/100, 128-bit 표, B = 44, 통계 거리 < 2^−122, 표 전체 scan, χ² 10^6 | `e7056ef` |
| gap #3b — bfv 에 `ErrorDist::{Cbd, Gaussian}` | 기본 CBD(21) 불변, Gaussian 은 budget 차 ≤ 1 bit, SEAL scenario 8 | `793a4bb` |
| gap #4 — panic API deprecate (결정 A3 재결정) | 모든 panic 판 `#[deprecated(since = "0.2.0")]`, 호출부 `try_*`, 빠진 `try_*` 추가 | `0fe26c6` |
| gap #2 — 장시간 fuzz (SLH 12 변종 / BFV) | SLH 5 target 7 run 1.23 M exec, BFV 3 target 7.0 M exec — **0 crash** | `6923547`, `ab856d4` |
| REF-13 — single-prime = k=1 RNS | 공개 API · 고정 seed 출력 불변, hom_add −27 % | `e82406f` |
| REF-17 — `Lcg64` · 공용 test helper | bfv tests + lattice-math / slh-dsa test 모듈, stream 동일 | `28cddaa`, `94a84df` |
| (발견) `ct_mask` secret spill | `black_box` 를 공개 0 에만 — 차분 stack 테스트 | `39b3182` |
| (발견) fresh budget SEAL 대비 −10 bit | `round(Q·m/t)` + key level 암호화 → 39 → 49 bit (= SEAL), mul+relin 11 → 22 | `4e9caf6` |

### Why
Task 12 후 CONTRIBUTING.md "알려진 gap" #2–#5 와 AUDIT §4 의 보류 항목 (REF-13/17) 이 남아 있었다.

### Up to where
- 테스트 **425** (release default) / 430 (feature) / 444 (+ SEAL). SEAL 15/15, liboqs 24/24, ACVP, s 변종 6/6,
  clippy · rustdoc 0, MSRV 1.85 ✅, fuzz 8 target build 0 warning.
- dudect (조용한 머신): lattice-math ≤ 2.4, SLH sign ≤ 2.3 — 부하 중 관측된 7.66 은 거짓 양성으로 확인.

### Bugs / 발견
- `black_box(secret)` 는 값을 stack 에 spill 한다 — CT 를 지키려던 장치가 잔여 비밀을 만들었다.
- dudect 는 부하에 민감: 같은 binary 가 부하 중 7.66, 조용할 때 ≤ 2.2.

### Next
1. fuzz 수 시간 · 다중 worker (특히 `bfv_params_try_new` RSS 관찰).
2. aarch64 에서 4-way Keccak 측정 후 활성화.
3. (사용자 결정) AVX2 runtime dispatch 를 위한 `unsafe` 허용 여부 — 측정 먼저.

---

## Task 14 — 장시간 fuzz campaign (2026-12-02)

### What
8 fuzz target 전부를 target 당 ≈ 1 h 53 m (25 분 campaign 의 4.5 배, 합 15 h) — **0 crash · 0 timeout · 0 OOM · 0 leak**.
결과표: [`fuzz-campaign-bfv-2026-12.md`](./fuzz-campaign-bfv-2026-12.md) §9 (BFV 3 target) ·
[`fuzz-campaign-2026-12.md`](./fuzz-campaign-2026-12.md) §8 (SLH 5 target). driver [`fuzz/longrun.sh`](../fuzz/longrun.sh) 추가.

| target | runs | 비고 |
|---|---|---|
| `bfv_ct_malformed` | 24.3 M | 포화 (cov +2) |
| `bfv_enc_differential` | 2.42 M | ft 계속 증가 |
| `bfv_params_try_new` | 2.31 M (한 process) | RSS peak 999 MB = ASan quarantine |
| `slh_hash_batch_diff` | 4.60 M | 4-way Keccak 대 scalar 차분 — 불일치 0 |
| `slh_verify_arbitrary` | 605 k | slow unit 0 (fixture) |
| `slh_wots_fors_diff` | 481 k | ft 계속 증가 |
| `slh_keys_malformed` | 38 k | ≈ 6 exec/s, chunk 마다 corpus 재적재 ≈ 7 분 |
| `slh_sign_verify` | 10 k | ASan — `-s none` 권장 |

### Why
알려진 gap #2 — 25 분 campaign 뒤에도 "수 시간 미실행" 과 `bfv_params_try_new` RSS 단조 증가 (982 MB) 가 남아 있었다.

### How
- 4-core, phase A/B 각 4 target 동시, chunk 형은 `-max_total_time=1690` × 4 를 같은 corpus 위에서, `.done` 표지로 재개.
- 첫 시도는 detached process 로 띄웠다가 컨테이너 재시작 (16:32) 에 4 분 만에 전부 죽음 → phase 하나를 추적되는
  background job (≤ 2 h) 하나에 넣어 끝까지 돌림.
- RSS: 고정 corpus 15 회 재생 — 기본 ASan 600 → 975 MB 증가, `quarantine_size_mb=0` 이면 50–73 MB 평평 ⇒ 누수 아님.

### Up to where
gap #2 의 "수 시간" 항목 닫힘. 코드 변경 없음 (문서 + driver 스크립트).

### Next
1. 다중 worker (`-fork`) · 하루 단위 — 아직 ft 가 느는 4 target 우선 (`slh_keys_malformed` 는 끊지 않고).
2. aarch64 에서 4-way Keccak 측정 후 활성화.
3. (사용자 결정) AVX2 runtime dispatch 를 위한 `unsafe` 허용 여부 — 측정 먼저.

---

## 작업 진행 통계

| 항목 | 값 (2026-12-02 Task 14) |
|---|---|
| 총 Task 수 | 14 |
| 완료 Phase 수 | Track 1: 0–12 · Track 2: 1–12 + RNS infra |
| 실 코드 라인 (Rust + shim) | ~24,100 |
| 테스트 | **425 pass** (release, default) / **430** 모든 feature / **444** + SEAL (+16 `#[ignore]`: s 변종 6, timing · throughput 10) |
| 품질 게이트 | clippy `-D warnings` 0 · rustdoc 0 · MSRV 1.85 ✅ |
| 외부 oracle 통합 | SLH-DSA 2 active (NIST ACVP 12 변종, liboqs 0.15.0 fast 6) · BFV **1** (SEAL 4.3.2) |
| REVIEW-2026-11 | 37 건 전부 처리, 결정 전부 확정 |
| AUDIT-2026-12 | 보안 finding 전부 patch (High 1, Medium 4) |

**다음 마일스톤**: 다중 worker fuzz, aarch64 Keccak 측정.
