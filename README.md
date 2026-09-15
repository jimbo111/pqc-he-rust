# crypto-module-extra

> **KCMVP 검증대상 외** PQC + 고급 암호 R&D Rust 워크스페이스. `/crypto-module` 본체와 path dependency 없이 완전 분리.

본 디렉토리는 NCSC kcmvp.or.kr 검증대상 **밖** 의 알고리즘 — FIPS 205 SLH-DSA, BFV 동형암호 등 — 을 실험적으로 구현하는 별도 Rust 워크스페이스입니다. **이 워크스페이스의 어떤 crate 도 root `/crypto-module` 의 KCMVP boundary 안으로 들어가지 않습니다.**

**상태 (2026-09-15):** Track 1 SLH-DSA ✅ core (fast 6 변종 ACVP + liboqs cross-validated) · Track 2 BFV 🟡 (RNS BFV 동작, HPS HomMul + SEAL cross-check 미완). 상세: [`dir/README.md`](./dir/README.md), gap 목록: [`CONTRIBUTING.md`](./CONTRIBUTING.md).

## 디자인 원칙

| 항목 | 결정 |
|---|---|
| KCMVP boundary | ❌ **외부**. 본 워크스페이스의 dep tree 가 root `crypto-module` 빌드에 진입하지 않음. |
| Cross-validation | 모든 알고리즘은 최소 1 개의 외부 오픈소스 reference (liboqs, SEAL, OpenFHE, NIST ACVP) 와 byte-exact 또는 black-box equivalence 검증 |
| TDD | failing test 우선. KAT 부터 → roundtrip → cross-check → fuzz |
| 의존성 | well-maintained pure-Rust crate 만. C/C++ 는 feature-gated optional |
| Zeroize | 모든 비밀 보유 타입 |
| 주석 언어 | 한국어 (사용자 선호) — 파일명은 영문 |

## Track 구조

| Track | Scope | Plan 문서 |
|---|---|---|
| **1 — SLH-DSA** | FIPS 205 의 모든 12 parameter set, pure-Rust, liboqs interop | [`dir/track-1-slh-dsa.md`](./dir/track-1-slh-dsa.md) |
| **2 — Lattice + BFV** | R_q + NTT + RNS foundation, BFV homomorphic encryption, SEAL cross-check | [`dir/track-2-lattice-bfv.md`](./dir/track-2-lattice-bfv.md) |
| **infra** | 외부 oracle (liboqs / SEAL / OpenFHE / ACVP) 통합 cross-test 인프라 | [`dir/cross-test-harness.md`](./dir/cross-test-harness.md) |

상태표: [`dir/README.md`](./dir/README.md)

## 워크스페이스 레이아웃

```
crypto-module-extra/
├── Cargo.toml                  # workspace root
├── README.md                   # 본 파일
├── dir/                        # 계획 문서
│   ├── README.md               # 상태표
│   ├── track-1-slh-dsa.md
│   ├── track-2-lattice-bfv.md
│   ├── cross-test-harness.md
│   └── PROGRESS.md             # 시간순 일지 (Task 1–6)
├── slh-dsa/                    # Track 1 crate (build.rs = liboqs link, tests/vectors = ACVP sigGen JSON)
├── lattice-math/               # Track 2 foundation crate
├── bfv/                        # Track 2 BFV crate (src/ = single-prime, src/rns_bfv/ = multi-prime; c_shims/ = SEAL stub)
└── cross-test-harness/         # workspace member (현재 빈 crate — feature marker 만)
```

## 빌드 & 테스트

```bash
# 전체 (외부 oracle 없이 GREEN) — 203 tests, s 변종 6 은 #[ignore]
cargo test --workspace

# Track 1 — NIST ACVP curated KAT (sigGen JSON; keyGen 은 default 에 포함)
cargo test -p slh-dsa --features nist-acvp

# Track 1 — liboqs 0.15.0 interop (system liboqs 필요)
brew install liboqs                                   # macOS
LIBOQS_PREFIX=/usr/local cargo test -p slh-dsa --features liboqs-interop   # Linux

# Track 2 — SEAL 4.3.2 cross-check: ⚠️ stub (placeholder test 만). HPS HomMul 선행 필요.
cargo test -p bfv --features seal-interop
```

CI (`.github/workflows/ci.yml`) 는 외부 oracle 없는 job 만 실행 (workspace test + ACVP). liboqs / SEAL job 은 system lib 이 필요해 수동.

## 시작점

새 세션 진입 시 읽을 순서:

1. `dir/README.md` — 현 Phase 위치
2. 진행 중 Track 의 `dir/track-N-*.md` — 다음 task
3. `dir/cross-test-harness.md` — 외부 oracle 통합 필요 시
4. `dir/PROGRESS.md` 최신 항목 — 직전 작업의 What/Why/How

## 참고 — root `/crypto-module` 와의 관계

| 항목 | root `crypto-module/` | 본 `crypto-module-extra/` |
|---|---|---|
| KCMVP 제출 단위 | ✅ 예 | ❌ 아니오 |
| NSR 채점 대상 | ✅ 326 카테고리 NSR PASS | — |
| 격리 PQC crate | `crypto-module-pqc-pending/` (workspace member, ML-KEM-768 + ML-DSA-65) | (본 워크스페이스 — SLH-DSA + BFV) |
| 의존 방향 | `crypto-module-extra` 의존 X (양방향 분리) | root 의존 X |

NCSC 가 SLH-DSA 를 검증대상에 등재할 경우의 root 통합 절차는 [`dir/track-1-slh-dsa.md` §6 향후 확장](./dir/track-1-slh-dsa.md#7-향후-확장-out-of-scope) 참조. BFV 는 통합 가능성 매우 낮음 (HE 는 검증대상 아님).
