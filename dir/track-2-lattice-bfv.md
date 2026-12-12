# Track 2 — Lattice-Math Foundation + BFV Homomorphic Encryption


**상태 (2026-09-15):** 🟡 Phase 1–9, 11(부분), 12 구현 (`lattice-math/` ~1,250 LOC, `bfv/` ~1,700 LOC). **Phase 10 SEAL cross-check 는 stub.** 아래 본문은 원 계획 — 실제 구현과의 편차는 바로 아래 §0 참조.

**Goal:** 두 단계로 구현. (1) `lattice-math` crate — R_q = Z_q[X]/(X^n+1) 산술 + negacyclic NTT + RNS basis extension + CT-safe sampler. (2) `bfv` crate — FullRNS-HPS variant 의 keygen/encrypt/decrypt/add/mul/relinearize/modulus-switch. SEAL v4.x 와 동일 parameter 에서 black-box equivalence cross-test.

**Architecture:** Modular leveled FHE. `lattice-math` 는 BFV 외에도 향후 CKKS/BGV/Falcon 등이 공유 사용 가능한 foundation. `bfv` 는 HPS RNS variant (SEAL v4 + OpenFHE default) — BEHZ 변종은 stretch.

**Tech Stack:** Rust 2021, std (no_std 미지원 — 결정 B10; `alloc` 만 쓰도록 작성돼 있어 나중에 전환 가능), `zeroize`, `subtle` (CT-eq), `rand_chacha` v0.3 (deterministic test RNG), `rayon` (optional parallel batch NTT). 외부 cross-test (feature-gated): `cc` crate + Microsoft SEAL 4.3.2 (from-source with `SEAL_BUILD_SEAL_C=ON`).

**KCMVP boundary 상태:** 본 crate 는 boundary **외부** (HE 는 검증대상 아님). KCMVP 모듈 (crypto-module-kcmvp) 이 의존하지 않음.

---

## 0. 구현 편차 (2026-09-15 코드 리뷰)

| 항목 | Plan | 실제 코드 | 영향 |
|---|---|---|---|
| HomMul scale-down | HPS auxiliary basis (FastBconv q→B→q) | **lifted-CRT i128 tensor** (`bfv/src/ops.rs`, `rns_bfv/ops.rs`) — `t·N·Q² (+Q) < 2^128` 까지만, 진입부 assert | SEAL-scale (n=4096, Q≈2^109) HomMul 불가 → Phase 10 차단 |
| Error sampler | CDT discrete Gaussian σ=3.19, CT | **CBD(η)** (`sampler/cbd.rs`), η=20 → σ≈3.16 | SEAL 도 CBD(21) 사용 — black-box 등가성엔 무관. χ² gate 미실행 |
| Ternary secret | fixed HW Fisher-Yates | 동일 (variable-time, 문서화됨) | SEAL 은 uniform ternary (HW 고정 아님) — 역시 black-box 무관 |
| Modular mul | Barrett (`mu`, lazy) | `u128 %` (`Modulus::mul`) | perf 목표 미달 (Phase 11) |
| NTT | Harvey lazy butterfly | strict reduction 매 butterfly | perf |
| Relin / batching | RNS gadget (per-prime) | **single-prime 에만** 존재 (`relin.rs` base-2^w, `encoder.rs`); `rns_bfv` 에 없음 | RNS 경로는 depth-1 mul 후 3-component 그대로 |
| Mod switching | RNS drop-last-prime | ✅ `rns_bfv/mod_switch.rs` (single-prime `mod_switch.rs` 는 identity stub). ψ 는 `RnsBfvParams::psis` 에서 재사용 (2026-09-15) | — |
| SEAL cross-check | 4 시나리오, shim + build.rs | **stub**: `bfv/build.rs` 없음, shim 4 함수 NOT_IMPLEMENTED, test 는 placeholder | Track 2 외부 oracle **0** |
| Perf | n=4096 HomMul ≤ 10 ms (criterion) | n=1024 keygen/encrypt/decrypt smoke 만 (`tests/perf_smoke.rs`), criterion 없음 | 미측정 |
| Zeroize | SecretKey, Plaintext | `SecretKey`/`RnsSecretKey` ✅ ZeroizeOnDrop, `Poly` ✅. Plaintext 는 `Vec<u64>` (타입 없음) | 부분 |

---

## 1. BFV 핵심 사실 (FullRNS-HPS variant)

### 1.1 Scheme equations

```
Ring:  R_q = Z_q[X]/(X^n + 1)             n = power of 2
       q = q_1 · q_2 · ... · q_k          각 q_i ≈ 60-bit NTT-friendly prime
                                            q_i ≡ 1 (mod 2n) — 2n-th root 존재 보장
       t = plaintext modulus              gcd(t, q) = 1
       Δ = ⌊q / t⌋                        encrypt 시 scale-up factor

KeyGen:
  s ← χ_key      # ternary {-1,0,1}, hamming weight h (h=64 for n≥4096, h=32 for n=2048)
  a ← U(R_q)     # uniform random
  e ← χ_err      # discrete Gaussian σ=3.19
  pk = (b = -(a·s) + e, a)        # b, a 둘 다 R_q
  # relin key (FIPS-style RNS gadget decomposition):
  for i in 0..k:
    a_i' ← U(R_q), e_i' ← χ_err
    rk_i = (-(a_i' · s) + e_i' + (q/q_i) · s^2, a_i')
  rk = [rk_0, ..., rk_{k-1}]

Encrypt(m ∈ R_t, pk):
  u ← χ_key, e_1, e_2 ← χ_err
  c_0 = b·u + e_1 + Δ·m  (mod q)
  c_1 = a·u + e_2        (mod q)
  ct = (c_0, c_1)

Decrypt(ct, s):
  m̃ = c_0 + c_1·s (mod q)
  m = ⌊(t/q) · m̃⌉ mod t              # round-to-nearest, scale-down

HomAdd((c_0,c_1), (c'_0,c'_1)):
  (c_0 + c'_0 mod q,  c_1 + c'_1 mod q)        # 점별

HomMul((c_0,c_1), (c'_0,c'_1)):
  # 1) tensor product → 3-component ct'
  (d_0, d_1, d_2) = (c_0·c'_0,  c_0·c'_1 + c_1·c'_0,  c_1·c'_1)
  # 2) scale-down by t/q (HPS variant 는 auxiliary basis 사용)
  (c''_0, c''_1, c''_2) = ⌊(t/q) · (d_0, d_1, d_2)⌉ mod q

Relinearize((c''_0, c''_1, c''_2), rk) → 2-component:
  # gadget-decomposition key-switching
  decomp = rns_decompose(c''_2)        # k 개 component
  acc_0, acc_1 = 0, 0
  for i in 0..k: acc_j += rk_i[j] · decomp_i
  (c'''_0, c'''_1) = (c''_0 + acc_0,  c''_1 + acc_1)
```

### 1.2 Parameter sets (HE Standard v1.1, 2024-08)

ternary secret, σ=3.19, max log₂(q):

| n | 128-bit | 192-bit | 256-bit | 권장 prime split |
|---:|---:|---:|---:|---|
| 1024 | 27 | — | — | 27-bit single |
| 2048 | 54 | 37 | 29 | 2 × 27-bit |
| 4096 | **109** | 75 | 58 | 36+36+37-bit (SEAL default) |
| 8192 | 218 | 152 | 118 | 3 × 60 + 38 |
| 16384 | 438 | 305 | 237 | 7 × 60 + partial |
| 32768 | 881 | 611 | 476 | 14 × 60 + 41 |

**Plaintext modulus t**: batching 사용 시 `t prime, t ≡ 1 (mod 2n)` 필요. 일반 `t = 65537` 은 n=4096 batching 호환 (충분 조건은 `2n | (t-1)`).

**Phase 0 default (개발 편의)**: `n=4096, q = {0xFFFFEE001, 0xFFFFC4001, 0x1FFFFE0001}` (36+36+37 bit, SEAL `CoeffModulus::BFVDefault(4096)` = `lattice_math::primes::SEAL_N4096_Q_PRIMES`) — ⚠️ 2026-11-09 정정: 이전 목록 `{0x3FFFFFFFFA001, 0x3FFFFFFFFC001, 0x7FFFFFFFFE001}` 은 비트 수가 50/51 이고 첫째·셋째가 **합성수**였음 (REVIEW R-03), `t=65537`, hamming weight `h=64`.

### 1.3 NTT — negacyclic, 2n-th root of unity

X^n + 1 은 cyclic NTT 가 아닌 **negacyclic**. 핵심: prime `q ≡ 1 (mod 2n)` → primitive 2n-th root ψ 존재, ψ^n ≡ -1 (mod q).

**ψ 찾는 법**:
1. `q ≡ 1 (mod 2n)` 확인
2. primitive root `g of Z_q*` 발견 (e.g. Sage 또는 trial)
3. `ψ = g^((q-1)/(2n)) mod q`
4. Verify: `ψ^n ≡ -1 (mod q)`, `ψ^(2n) ≡ 1 (mod q)`

**Worked example for tests** (eprint 2024/585, "Complete Beginner Guide to NTT"):
- `n=4, q=7681, q ≡ 1 mod 8 ✓`
- `ψ = 1925`, `ω = ψ² = 3383` (primitive 4th root)
- Hand-computable, KAT용.

**Cooley-Tukey forward butterfly** (Harvey-style, lazy Barrett):
```
ζ ∈ precomputed twiddle table = ψ^(bit_reverse(group_idx))
t = ζ · a[j+stride]  (mod q, lazy: result in [0, 2q))
a[j+stride] = a[j] + q - t  (in [0, 2q))
a[j]        = a[j] + t      (in [0, 2q))
```

마지막 layer 통과 후 한 번만 strict reduction. INTT 는 Gentleman-Sande butterfly + n^{-1} final scale.

### 1.4 RNS Basis Extension (HPS 의 핵심)

HomMul 의 scale-down `⌊(t/q) · prod⌉` 을 RNS 로 수행하려면 보조 base `B = {p_1, ..., p_l}` (q 와 disjoint primes) 가 필요. HPS variant 는 **integer-only approximation** 으로 `q → B` basis extension 후 scale-down 후 `B → q` extension.

```
FastBconv_{q→B}(x): for x represented in RNS basis q = {q_1, ..., q_k},
  produce approximate representation in basis B = {p_1, ..., p_l}.
  Pre-computed: M_{q→B} matrix of size l × k.
  For each p_j:
    y_j = sum_{i=1..k} (x_i · (q/q_i)^{-1} mod q_i) · (q/q_i)  mod p_j
  Result: y in basis B, ±k·q error vs true CRT reconstruction (acceptable).
```

### 1.5 Discrete Gaussian sampling

`χ_err = D_{Z, σ}` with σ=3.19. CDT (cumulative distribution table) approach:

| Step | Detail |
|---|---|
| 1. Precompute | CDF table `F[i] = Pr[|X| ≤ i]` for i ∈ [0, ⌈10σ⌉] ≈ 32 entries, fixed-point κ=64 bits |
| 2. Sample bits | Draw uniform u ∈ [0, 2^64) from CSPRNG |
| 3. CT binary search | Find smallest i s.t. F[i] ≥ u — **all entries probed** (no early exit) |
| 4. Sign bit | Separate uniform bit → if 1, negate magnitude |

→ Constant-time. 시간복잡도 O(log table_size) but probes are oblivious.

### 1.6 Test vector — n=4 NTT (hardcoded baseline)

```
q = 7681, n = 4, ψ = 1925
a = [1, 2, 3, 4]   # polynomial 1 + 2X + 3X^2 + 4X^3

NTT_ψ(a) = [?, ?, ?, ?]   # hardcode 4 values from hand computation
INTT_{ψ^{-1}}(NTT_ψ(a)) = [1, 2, 3, 4]   # round-trip
b = [4, 3, 2, 1]
neg_cyclic_mul(a, b) mod (X^4 + 1, 7681) = expected polynomial   # hardcode
NTT_ψ(a) · NTT_ψ(b) element-wise mod q, then INTT = same expected
```

이 한 KAT 만 GREEN 이면 NTT 로직 90% 검증.

---

## 2. 의존성 정책

| 카테고리 | 선택 | 정당성 |
|---|---|---|
| Big-integer (RNS prime trial / verify) | `crypto-bigint` 0.7 | crypto-module-kcmvp 와 동일 |
| Deterministic RNG (테스트) | `rand_chacha` 0.3 | reproducible cross-test |
| OS entropy | `getrandom` 0.2 | production keygen 시 |
| Zeroize | `zeroize` 1.8 | CSP |
| CT compare | `subtle` 2.5 | secret-equality |
| Parallel (optional) | `rayon` 1.10, feature-gated | batch NTT |
| SEAL FFI (cross-test) | `cc` 1.x + `bindgen` 0.70, feature-gated | system SEAL 4.3.2 + SEAL_C |

**참고만 (의존 X)**: `fhe.rs` (tlepoint, BFV HPS Rust impl). `concrete-ntt` (Zama, production-quality NTT). Microsoft SEAL (C++, canonical reference).

---

## 3. File Structure

```
pqc-he-rust/
├── Cargo.toml                           # workspace
├── lattice-math/                        # crate
│   ├── Cargo.toml
│   ├── src/
│   │   ├── lib.rs
│   │   ├── mod_arith.rs                 # Barrett + Montgomery + Solinas reductions
│   │   ├── poly.rs                      # Poly<N, MODULUS> + add/sub/scalar mul
│   │   ├── ntt.rs                       # negacyclic NTT (CT + GS butterflies)
│   │   ├── ntt_tables.rs                # build-time generated ψ tables (build.rs)
│   │   ├── rns.rs                       # RNS conversion + FastBconv
│   │   ├── sampler/
│   │   │   ├── mod.rs
│   │   │   ├── uniform.rs               # rejection-sampling for U(Z_q)
│   │   │   ├── ternary.rs               # hamming-weight ternary secret
│   │   │   └── gaussian_cdt.rs          # CT Gaussian via CDT (σ=3.19 default)
│   │   └── primes.rs                    # NTT-friendly prime constants
│   ├── build.rs                         # generate ψ tables for known (n, q) pairs
│   └── tests/
│       ├── ntt_kat.rs                   # n=4, q=7681, ψ=1925 KAT
│       ├── rns_kat.rs                   # FastBconv round-trip
│       └── sampler_distribution.rs      # χ² goodness-of-fit on χ_err, χ_key
│
├── bfv/                                 # crate
│   ├── Cargo.toml                        # deps: lattice-math, zeroize, subtle
│   ├── src/
│   │   ├── lib.rs
│   │   ├── params.rs                    # BfvParams<N, Q, T> + presets
│   │   ├── plaintext.rs                 # Plaintext encode/decode (no batching first)
│   │   ├── encoder.rs                   # CRT batching encoder (Phase 7)
│   │   ├── keygen.rs                    # sk, pk, rk (relin)
│   │   ├── ciphertext.rs                # Ciphertext (2 or 3 components, RNS)
│   │   ├── encrypt.rs
│   │   ├── decrypt.rs
│   │   ├── ops.rs                       # HomAdd / HomMul (no relin)
│   │   ├── relin.rs                     # relinearization gadget decomp
│   │   ├── mod_switch.rs                # level drop
│   │   └── api.rs                       # public traits
│   ├── benches/
│   │   └── bfv_ops.rs                   # criterion benchmarks
│   └── tests/
│       ├── correctness/
│       │   ├── encrypt_decrypt.rs
│       │   ├── hom_add.rs
│       │   ├── hom_mul_no_relin.rs
│       │   ├── hom_mul_with_relin.rs
│       │   └── batching.rs
│       └── cross_check_seal.rs          # required-features=["seal-interop"]
│
└── (cross-test-harness — see dir/cross-test-harness.md)
```

---

## 4. Phased Task Plan

> 우선 `n=4, q=7681` 의 단일-prime 토이 변종으로 모든 primitive GREEN, 그 다음 RNS 다중 prime 확장, 그 다음 BFV 풀체.

### Phase 0 — Workspace + crate scaffolding

- [ ] **0.1** Workspace root `Cargo.toml` 에 `lattice-math`, `bfv` member 추가 (Track 1 의 0.1 과 같은 워크스페이스).
- [ ] **0.2** `lattice-math/Cargo.toml`:

```toml
[package]
name = "lattice-math"
version = "0.1.0"
edition = "2021"

[features]
default = ["std"]
std = []
parallel = ["dep:rayon"]

[dependencies]
zeroize = { version = "1.8", features = ["derive"] }
subtle = { version = "2.5", default-features = false }
crypto-bigint = { version = "0.7", default-features = false, features = ["alloc"] }
rand_core = { version = "0.6", default-features = false }
rayon = { version = "1.10", optional = true }

[build-dependencies]
crypto-bigint = "0.7"

[dev-dependencies]
rand_chacha = "0.3"
```

- [ ] **0.3** `bfv/Cargo.toml`:

```toml
[package]
name = "bfv"
version = "0.1.0"
edition = "2021"

[features]
default = []
seal-interop = []

[dependencies]
lattice-math = { path = "../lattice-math" }
zeroize = { version = "1.8", features = ["derive"] }
subtle = "2.5"
rand_core = "0.6"

[build-dependencies]
cc = { version = "1", optional = true }
bindgen = { version = "0.70", optional = true }

[dev-dependencies]
rand_chacha = "0.3"

[[test]]
name = "cross_check_seal"
path = "tests/cross_check_seal.rs"
required-features = ["seal-interop"]
```

- [ ] **0.4** `cargo check -p lattice-math -p bfv` GREEN.
- [ ] **0.5** Commit: `feat(lattice-bfv): workspace scaffolding`

### Phase 1 — Modular arithmetic primitives

- [ ] **1.1** `src/mod_arith.rs`: Barrett reduction for `u64 % q` where `q < 2^62` (so `q²` 가 u128 에 들어감).

```rust
pub struct Barrett {
    pub q: u64,
    pub mu: u128,   // mu = floor(2^128 / q)
}

impl Barrett {
    pub const fn new(q: u64) -> Self {
        let mu = (u128::MAX / q as u128).wrapping_add(1);  // adjust for floor
        Self { q, mu }
    }
    /// constant-time `x % q` where x ∈ [0, q²)
    #[inline]
    pub fn reduce(&self, x: u128) -> u64 {
        let q_hat = ((x.wrapping_mul(self.mu)) >> 64) as u64;
        let r = (x as u64).wrapping_sub(q_hat.wrapping_mul(self.q));
        // r in [0, 2q); branchless final subtract
        let mask = (r >= self.q) as u64;
        r.wrapping_sub(self.q.wrapping_mul(mask))
    }
}
```

- [ ] **1.2** Test: 1M random `(x, q)` with `q ∈ {7681, 0x3FFFFFFFFC001}` → `barrett.reduce(x) == (x % q as u128)`. CT smoke: timing variance < 10% across uniform x.
- [ ] **1.3** `pow_mod`, `inv_mod` (Fermat's little 또는 ext-Euclid) — `q^{-1} mod 2^64` 등 setup 용.
- [ ] **1.4** Commit: `feat(lattice-math): Barrett mod reduction + pow/inv`

### Phase 2 — Poly<N> over single prime

- [ ] **2.1** `src/poly.rs`:

```rust
/// 다항식 mod (X^N+1, q). coefficient 표현.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Poly<const N: usize> {
    pub coeffs: Vec<u64>,   // length = N, all in [0, q)
}

impl<const N: usize> Poly<N> {
    pub fn zero() -> Self { Self { coeffs: vec![0u64; N] } }
    pub fn add_assign(&mut self, other: &Self, br: &Barrett) {
        for i in 0..N {
            self.coeffs[i] = br.reduce((self.coeffs[i] as u128) + (other.coeffs[i] as u128));
        }
    }
    pub fn sub_assign(&mut self, other: &Self, br: &Barrett) {
        for i in 0..N {
            self.coeffs[i] = br.reduce((self.coeffs[i] as u128) + (br.q as u128) - (other.coeffs[i] as u128));
        }
    }
    /// Schoolbook negacyclic mul mod (X^N+1, q). O(N²). NTT 도착 전까지 테스트용.
    pub fn mul_schoolbook(&self, other: &Self, br: &Barrett) -> Self {
        let mut out = vec![0u128; N];
        for i in 0..N {
            for j in 0..N {
                let prod = (self.coeffs[i] as u128) * (other.coeffs[j] as u128);
                if i + j < N {
                    out[i + j] += prod;
                } else {
                    // X^N = -1 → coefficient (i+j-N) gets `-prod`
                    out[i + j - N] += (br.q as u128) * (br.q as u128) - prod;
                }
            }
        }
        Self { coeffs: out.iter().map(|x| br.reduce(*x)).collect() }
    }
}
```

- [ ] **2.2** Test: `a + 0 = a`, `a + b == b + a`, `(a + b) - b = a`, schoolbook mul small known case.
- [ ] **2.3** Commit: `feat(lattice-math): Poly<N> add/sub/schoolbook mul`

### Phase 3 — Negacyclic NTT

- [ ] **3.1** `src/primes.rs` const table: known NTT-friendly primes for `n ∈ {4, 1024, 4096, 8192}` with their ψ.

```rust
pub const TOY_N4_Q7681: (usize, u64, u64) = (4, 7681, 1925);   // (n, q, ψ)
pub const SEAL_BFV_4096_Q0: (usize, u64, u64) = (4096, 0xFFFFEE001, /*precomputed ψ*/ 0xDEAD_BEEF);
// ... 더 추가
```

- [ ] **3.2** `build.rs` 가 `lattice-math/src/ntt_tables.rs` 자동 생성. 각 (n, q) 에 대해 `ψ^0, ψ^1, ..., ψ^{n-1}` (bit-reversed order) + INTT inverse table.

```rust
// build.rs
fn main() {
    let primes = [(4u64, 7681u64), (4096, 0xFFFFEE001), /*...*/];
    let mut src = String::new();
    for (n, q) in primes {
        let psi = find_primitive_2n_root(q, n);
        let table = (0..n).map(|i| pow_mod(psi, bit_reverse(i, log2(n)), q)).collect();
        // emit `pub static NTT_TABLE_Q_xxx: [u64; N] = [...]`;
    }
    std::fs::write(out_dir.join("ntt_tables.rs"), src).unwrap();
}
```

- [ ] **3.3** `src/ntt.rs` — Harvey-style lazy CT butterfly:

```rust
pub fn ntt_forward(coeffs: &mut [u64], table: &[u64], br: &Barrett) {
    let n = coeffs.len();
    let mut k = 1;
    let mut m = n / 2;
    while m >= 1 {
        for i in 0..k {
            let zeta = table[k + i];
            for j in (i * 2 * m)..((i * 2 + 1) * m) {
                let t = br.reduce((coeffs[j + m] as u128) * (zeta as u128));
                coeffs[j + m] = br.reduce((coeffs[j] as u128) + 2 * br.q as u128 - t as u128);
                coeffs[j]     = br.reduce((coeffs[j] as u128) + t as u128);
            }
        }
        k *= 2;
        m /= 2;
    }
}
```

- [ ] **3.4** `ntt_inverse` — Gentleman-Sande + final n^{-1} scale.
- [ ] **3.5** **KAT test** (필수): `tests/ntt_kat.rs`:

```rust
const N: usize = 4;
const Q: u64 = 7681;
const PSI: u64 = 1925;
const EXPECTED_FORWARD: [u64; 4] = [/* 4 values from hand computation */];

#[test]
fn ntt_n4_q7681_forward_kat() {
    let mut a = vec![1u64, 2, 3, 4];
    ntt_forward(&mut a, &TOY_TABLE, &Barrett::new(Q));
    assert_eq!(a, EXPECTED_FORWARD);
}

#[test]
fn ntt_n4_q7681_round_trip() {
    let original = vec![1u64, 2, 3, 4];
    let mut a = original.clone();
    ntt_forward(&mut a, &TOY_TABLE, &Barrett::new(Q));
    ntt_inverse(&mut a, &TOY_INV_TABLE, &Barrett::new(Q));
    assert_eq!(a, original);
}

#[test]
fn ntt_multiply_matches_schoolbook() {
    let a = vec![1u64, 2, 3, 4];
    let b = vec![4u64, 3, 2, 1];
    let mut ah = a.clone(); ntt_forward(&mut ah, &TOY_TABLE, &Barrett::new(Q));
    let mut bh = b.clone(); ntt_forward(&mut bh, &TOY_TABLE, &Barrett::new(Q));
    let mut ch: Vec<u64> = ah.iter().zip(&bh).map(|(x,y)| Barrett::new(Q).reduce((*x as u128) * (*y as u128))).collect();
    ntt_inverse(&mut ch, &TOY_INV_TABLE, &Barrett::new(Q));
    let expected = Poly::<4>{coeffs:a}.mul_schoolbook(&Poly{coeffs:b}, &Barrett::new(Q));
    assert_eq!(ch, expected.coeffs);
}
```

- [ ] **3.6** SEAL prime KAT: `q = 0xFFFFEE001, n=4096` 한 sample 로 round-trip GREEN.
- [ ] **3.7** Commit: `feat(lattice-math): negacyclic NTT + KAT (q=7681 + SEAL prime)`

### Phase 4 — RNS / FastBconv

- [ ] **4.1** `src/rns.rs`:

```rust
pub struct RnsBasis {
    pub primes: Vec<u64>,
    pub barretts: Vec<Barrett>,
    pub q_total_inv_modeach: Vec<u64>,    // (q/q_i)^{-1} mod q_i
}

impl RnsBasis {
    /// 평문 integer → RNS rep.
    pub fn to_rns(&self, x: u128) -> Vec<u64> {
        self.primes.iter().map(|p| (x % (*p as u128)) as u64).collect()
    }
    /// RNS → integer (CRT 재구성). 단, total q 가 u128 에 들어가야.
    pub fn from_rns_small(&self, residues: &[u64]) -> u128 {
        // CRT 표준
    }
    /// FastBconv: q-basis residues → B-basis residues (approximate, ±k·q error).
    pub fn fast_bconv(&self, target: &RnsBasis, residues: &[u64]) -> Vec<u64> {
        let mut out = vec![0u128; target.primes.len()];
        for i in 0..self.primes.len() {
            let q_i = self.primes[i];
            let q_hat_i_inv = self.q_total_inv_modeach[i];  // (q/q_i)^{-1} mod q_i
            let xi_i = ((residues[i] as u128) * (q_hat_i_inv as u128)) % (q_i as u128);
            for j in 0..target.primes.len() {
                let q_hat_i_mod_pj = /* precomputed */;
                out[j] = (out[j] + xi_i * (q_hat_i_mod_pj as u128)) % (target.primes[j] as u128);
            }
        }
        out.iter().map(|x| *x as u64).collect()
    }
}
```

- [ ] **4.2** Test (`tests/rns_kat.rs`):
   - basis q = [113, 127, 131] (small primes), pick `x ∈ [0, 113*127*131)`.
   - `from_rns_small(to_rns(x)) == x` for 1000 random x.
   - basis B = [137, 139]. `fast_bconv(q→B, to_rns(x))` 의 결과를 CRT 재구성하면 `x + δ`, `|δ| ≤ 3·max(q_i)`.
- [ ] **4.3** Commit: `feat(lattice-math): RNS + FastBconv approximate basis extension`

### Phase 5 — Samplers

- [ ] **5.1** `src/sampler/uniform.rs`:

```rust
pub fn sample_u64_mod_q<R: RngCore>(rng: &mut R, q: u64) -> u64 {
    // rejection: draw u64, reject if >= floor(u64::MAX / q) * q
    let threshold = u64::MAX - (u64::MAX % q);
    loop {
        let x = rng.next_u64();
        if x < threshold {
            return x % q;
        }
    }
}
```

- [ ] **5.2** `src/sampler/ternary.rs`: secret `s ∈ {-1, 0, 1}^n` with exactly `h` nonzero positions. Fisher-Yates 권장. **Note**: variable-time in iteration count; secret key 는 offline 생성이라 허용. CT 가 필요하면 SS (sample-then-truncate) 변형.

- [ ] **5.3** `src/sampler/gaussian_cdt.rs` — CT discrete Gaussian σ=3.19. Precomputed `CDF: [u64; 33]` for `|x| ≤ 32`. 단일 CDF lookup 은 모든 entry 비교 (CT).

```rust
pub fn sample_gaussian_cdt<R: RngCore>(rng: &mut R) -> i32 {
    const CDF: [u64; 33] = [/* precomputed κ=64 bit fixed-point */];
    let u = rng.next_u64();
    let mut idx: u64 = 0;
    for i in 0..33 {
        let bit = ((u >= CDF[i]) as u64) & 1;
        idx += bit;   // CT increment without branch
    }
    let sign_bit = rng.next_u64() & 1;
    let mag = idx as i32;
    if sign_bit == 1 { -mag } else { mag }
}
```

- [ ] **5.4** Tests (`tests/sampler_distribution.rs`): 10^6 samples → χ² goodness-of-fit `≥ 99%` (p > 0.05). Empirical mean ≈ 0, variance ≈ σ² = 10.2 ± 0.5.
- [ ] **5.5** Commit: `feat(lattice-math): uniform + ternary + CT-Gaussian samplers`

### Phase 6 — BFV keygen + encrypt + decrypt (single-prime toy first)

- [ ] **6.1** `bfv/src/params.rs`:

```rust
pub struct BfvParams {
    pub n: usize,
    pub q: RnsBasis,         // RNS basis (k primes)
    pub t: u64,              // plaintext modulus
    pub delta: u64,          // Δ = floor(q_total / t) per-prime via RNS
    pub h: usize,            // secret hamming weight
    pub sigma: f64,          // error stdev (default 3.19)
}

pub fn bfv_4096_default() -> BfvParams { /* SEAL CoeffModulus::BFVDefault(4096) */ }
```

- [ ] **6.2** `bfv/src/keygen.rs`:

```rust
pub fn keygen<R: RngCore>(rng: &mut R, params: &BfvParams) -> (SecretKey, PublicKey) {
    let s = sample_ternary_hw(rng, params.n, params.h);   // R_q sk
    let a = sample_uniform_poly(rng, params.n, &params.q);  // U(R_q)
    let e = sample_gaussian_poly(rng, params.n, params.sigma);
    // pk = (-(a·s) + e, a) — NTT 도메인에서 곱셈
    let mut a_ntt = a.clone();
    let mut s_ntt = s.clone();
    rns_ntt_forward(&mut a_ntt, &params.q);
    rns_ntt_forward(&mut s_ntt, &params.q);
    let mut as_ntt = rns_pointwise_mul(&a_ntt, &s_ntt, &params.q);
    rns_ntt_inverse(&mut as_ntt, &params.q);
    let mut b = e.clone();
    b.sub_assign_rns(&as_ntt, &params.q);   // b = -as + e
    let pk = PublicKey { b, a };
    let sk = SecretKey { s };
    (sk, pk)
}
```

- [ ] **6.3** `bfv/src/encrypt.rs`, `bfv/src/decrypt.rs`.

```rust
pub fn encrypt<R: RngCore>(rng: &mut R, params: &BfvParams, pk: &PublicKey, m: &Plaintext) -> Ciphertext {
    let u = sample_ternary_hw(rng, params.n, params.h);
    let e1 = sample_gaussian_poly(rng, params.n, params.sigma);
    let e2 = sample_gaussian_poly(rng, params.n, params.sigma);
    let bu = rns_poly_mul(&pk.b, &u, &params.q);
    let au = rns_poly_mul(&pk.a, &u, &params.q);
    let delta_m = rns_scale_plaintext(m, params.delta, &params.q);
    let mut c0 = bu; c0.add_assign_rns(&e1, &params.q); c0.add_assign_rns(&delta_m, &params.q);
    let mut c1 = au; c1.add_assign_rns(&e2, &params.q);
    Ciphertext { components: vec![c0, c1] }
}

pub fn decrypt(params: &BfvParams, sk: &SecretKey, ct: &Ciphertext) -> Plaintext {
    // m̃ = sum_i ct[i] · s^i mod q
    let mut m_tilde = ct.components[0].clone();
    let mut s_pow = sk.s.clone();
    for i in 1..ct.components.len() {
        let term = rns_poly_mul(&ct.components[i], &s_pow, &params.q);
        m_tilde.add_assign_rns(&term, &params.q);
        s_pow = rns_poly_mul(&s_pow, &sk.s, &params.q);   // 다음 power
    }
    // ⌊(t/q) · m̃⌉ mod t — full CRT 재구성 후 scale 또는 RNS-friendly scale (Phase 8 에서 최적화)
    rns_scale_t_over_q_and_round(&m_tilde, params.t, &params.q)
}
```

- [ ] **6.4** Test (`tests/correctness/encrypt_decrypt.rs`):

```rust
#[test]
fn encrypt_decrypt_roundtrip_n4096() {
    let params = bfv_4096_default();
    let mut rng = ChaCha20Rng::from_seed([0xA5; 32]);   // deterministic
    let (sk, pk) = keygen(&mut rng, &params);
    for _ in 0..100 {
        let m = Plaintext::random(&mut rng, &params);
        let ct = encrypt(&mut rng, &params, &pk, &m);
        let m_dec = decrypt(&params, &sk, &ct);
        assert_eq!(m, m_dec);
    }
}
```

- [ ] **6.5** Commit: `feat(bfv): keygen + encrypt + decrypt single-component (no batching)`

### Phase 7 — HomAdd + HomMul (no relin)

- [ ] **7.1** `bfv/src/ops.rs`:

```rust
pub fn hom_add(params: &BfvParams, a: &Ciphertext, b: &Ciphertext) -> Ciphertext {
    let max_len = a.components.len().max(b.components.len());
    let mut result = Vec::with_capacity(max_len);
    for i in 0..max_len {
        let z_a = a.components.get(i).cloned().unwrap_or_else(|| Poly::zero_rns(&params.q));
        let z_b = b.components.get(i).cloned().unwrap_or_else(|| Poly::zero_rns(&params.q));
        let mut sum = z_a;
        sum.add_assign_rns(&z_b, &params.q);
        result.push(sum);
    }
    Ciphertext { components: result }
}

pub fn hom_mul(params: &BfvParams, a: &Ciphertext, b: &Ciphertext) -> Ciphertext {
    // tensor product: 2×2 → 3 components
    // (a0+a1·s)(b0+b1·s) = a0·b0 + (a0·b1+a1·b0)·s + a1·b1·s²
    let d0 = rns_poly_mul(&a.components[0], &b.components[0], &params.q);
    let d01 = rns_poly_mul(&a.components[0], &b.components[1], &params.q);
    let d10 = rns_poly_mul(&a.components[1], &b.components[0], &params.q);
    let mut d1 = d01; d1.add_assign_rns(&d10, &params.q);
    let d2 = rns_poly_mul(&a.components[1], &b.components[1], &params.q);
    // scale-down by t/q (HPS variant: auxiliary basis extension)
    let scaled = scale_down_t_over_q_hps(&[d0, d1, d2], params.t, &params.q, &params.aux_basis);
    Ciphertext { components: scaled }
}
```

- [ ] **7.2** Test: `Dec(Enc(m1) + Enc(m2)) == (m1 + m2) mod t`. `Dec(Enc(m1) × Enc(m2)) == (m1 × m2) mod t` at depth 1.
- [ ] **7.3** Noise budget tracking helper: estimate `log2(noise) - log2(q)` after each op. Test 가 noise overflow 하면 명확히 알 수 있게.
- [ ] **7.4** Commit: `feat(bfv): HomAdd + HomMul (tensor + HPS scale-down)`

### Phase 8 — Relinearization

- [ ] **8.1** `bfv/src/relin.rs`: gadget decomposition + key-switching.

```rust
pub fn relinearize(params: &BfvParams, ct3: &Ciphertext, rk: &RelinKey) -> Ciphertext {
    let c2 = &ct3.components[2];
    let decomp = rns_decompose(c2, &params.q);   // k 개 component, 각각 < q_i
    let mut acc0 = Poly::zero_rns(&params.q);
    let mut acc1 = Poly::zero_rns(&params.q);
    for i in 0..params.q.primes.len() {
        let term0 = rns_poly_mul(&rk.0[i], &decomp[i], &params.q);
        let term1 = rns_poly_mul(&rk.1[i], &decomp[i], &params.q);
        acc0.add_assign_rns(&term0, &params.q);
        acc1.add_assign_rns(&term1, &params.q);
    }
    let mut new_c0 = ct3.components[0].clone(); new_c0.add_assign_rns(&acc0, &params.q);
    let mut new_c1 = ct3.components[1].clone(); new_c1.add_assign_rns(&acc1, &params.q);
    Ciphertext { components: vec![new_c0, new_c1] }
}
```

- [ ] **8.2** Test: depth-1 mul with relin == depth-1 mul without relin (decrypted plaintext 동일). Noise level 차이 측정.
- [ ] **8.3** Commit: `feat(bfv): relinearization via RNS gadget decomposition`

### Phase 9 — CRT batching encoder

- [ ] **9.1** `bfv/src/encoder.rs`: n 개 Z_t slot → Plaintext poly.

```rust
pub struct BatchEncoder {
    pub n: usize, pub t: u64,
    pub primitive_2n_root_mod_t: u64,  // t prime + t ≡ 1 mod 2n 필요
    pub permutation: Vec<usize>,        // slot-to-coeff index map
}

impl BatchEncoder {
    pub fn encode(&self, slots: &[u64]) -> Plaintext {
        assert_eq!(slots.len(), self.n);
        // INTT_{ψ_t} on permuted slots (in Z_t domain)
        let mut tmp = vec![0u64; self.n];
        for i in 0..self.n { tmp[self.permutation[i]] = slots[i]; }
        ntt_inverse_in_zt(&mut tmp, self.t, self.primitive_2n_root_mod_t);
        Plaintext { coeffs: tmp }
    }
    pub fn decode(&self, m: &Plaintext) -> Vec<u64> {
        let mut tmp = m.coeffs.clone();
        ntt_forward_in_zt(&mut tmp, self.t, self.primitive_2n_root_mod_t);
        let mut slots = vec![0u64; self.n];
        for i in 0..self.n { slots[i] = tmp[self.permutation[i]]; }
        slots
    }
}
```

- [ ] **9.2** Test: `decode(encode(slots)) == slots`. `decode(decrypt(encrypt(encode(s1)) × encrypt(encode(s2))))` == `(s1 .* s2) mod t` element-wise.
- [ ] **9.3** Commit: `feat(bfv): CRT batching encoder for SIMD slot ops`

### Phase 10 — Cross-test against Microsoft SEAL

> SEAL serialization 은 version-locked → 호환성 어려움. **대신 shared-key 접근**: SEAL 으로 keygen → poly coefficient 를 raw byte 로 dump → Rust 가 같은 sk/pk 로 encrypt 한 ciphertext 를 SEAL 에서 decrypt → plaintext 비교.

- [ ] **10.1** Build SEAL from source with `SEAL_BUILD_SEAL_C=ON`. 설치 위치: `$HOME/.local`.

```bash
git clone https://github.com/microsoft/SEAL && cd SEAL
cmake -S . -B build \
  -DSEAL_BUILD_SEAL_C=ON \
  -DSEAL_BUILD_STATIC_SEAL_C=ON \
  -DCMAKE_INSTALL_PREFIX=$HOME/.local
cmake --build build -j$(sysctl -n hw.logicalcpu)
cmake --install build
```

- [ ] **10.2** `bfv/c_shims/seal_shim.cpp` — extern "C" wrappers for `seal::KeyGenerator`, `seal::Encryptor::encrypt`, `seal::Decryptor::decrypt`, raw poly coefficient I/O (skip SEAL serialization entirely).

```cpp
extern "C" {
    void* seal_create_context(uint32_t n, const uint64_t* q_primes, size_t q_len, uint64_t t);
    void seal_keygen_with_seed(void* ctx, const uint8_t* seed32, /*out*/ uint64_t* sk_coeffs, uint64_t* pk_b, uint64_t* pk_a);
    void seal_encrypt_with_known_keys(void* ctx, const uint64_t* pk_b, const uint64_t* pk_a, const uint64_t* m_coeffs, /*out*/ uint64_t* ct0, uint64_t* ct1);
    void seal_decrypt_with_known_sk(void* ctx, const uint64_t* sk, const uint64_t* ct0, const uint64_t* ct1, /*out*/ uint64_t* m_coeffs);
    void seal_destroy(void*);
}
```

- [ ] **10.3** `bfv/build.rs` 가 `cc::Build` 로 shim 컴파일 (feature `seal-interop` 일 때).

- [ ] **10.4** `tests/cross_check_seal.rs`:

```rust
#![cfg(feature = "seal-interop")]

#[test]
fn seal_encrypt_ours_decrypt() {
    let params = bfv_4096_default();
    let mut seal = unsafe { SealCtx::new(&params) };
    let seed = [0xA5u8; 32];
    let (sk_coeffs, pk_b, pk_a) = unsafe { seal.keygen_with_seed(&seed) };
    // Import into our types
    let sk = SecretKey::from_coeffs(&sk_coeffs, &params);
    let pk = PublicKey::from_coeffs(&pk_b, &pk_a, &params);
    // SEAL encrypts
    let m_coeffs = vec![42u64; 4096];  // 단순 const plaintext
    let (ct0, ct1) = unsafe { seal.encrypt_with_known_keys(&pk_b, &pk_a, &m_coeffs) };
    let ct = Ciphertext::from_coeffs(&ct0, &ct1, &params);
    // Ours decrypts
    let m_dec = decrypt(&params, &sk, &ct);
    assert_eq!(m_dec.coeffs(), m_coeffs, "SEAL encrypt → ours decrypt 실패");
}

#[test]
fn ours_encrypt_seal_decrypt() { /* 대칭 */ }

#[test]
fn hom_add_cross_check() { /* SEAL adds → our decrypts */ }

#[test]
fn hom_mul_cross_check() { /* ours encrypts both, ours muls, SEAL decrypts */ }
```

- [ ] **10.5** Commit: `test(bfv): SEAL 4.3.2 black-box cross-check (4 scenarios)`

### Phase 11 — Benchmarks + perf sanity

- [ ] **11.1** `benches/bfv_ops.rs` (criterion):

```rust
fn bench_hom_mul_n4096(c: &mut Criterion) {
    let params = bfv_4096_default();
    let mut rng = ChaCha20Rng::seed_from_u64(0xFEED);
    let (sk, pk) = keygen(&mut rng, &params);
    let ct_a = encrypt(&mut rng, &params, &pk, &Plaintext::random(&mut rng, &params));
    let ct_b = encrypt(&mut rng, &params, &pk, &Plaintext::random(&mut rng, &params));
    c.bench_function("hom_mul_n4096", |b| b.iter(|| hom_mul(&params, &ct_a, &ct_b)));
}
```

- [ ] **11.2** Sanity goal: n=4096 HomMul (no relin) ≤ 10 ms scalar Rust. SEAL non-HEXL baseline ≈ 2-5 ms. 10× slower → 보통 non-lazy Barrett 또는 NTT layer 누락이 원인.
- [ ] **11.3** Commit: `bench(bfv): hom_mul/hom_add n=4096 + n=8192`

### Phase 12 — Modulus switching (level drop)

- [ ] **12.1** `bfv/src/mod_switch.rs` — leveled circuit 지원. RNS 에서는 가장 큰 prime 을 drop.
- [ ] **12.2** Test: depth-2 circuit `(m1 × m2) + m3` GREEN.
- [ ] **12.3** Commit: `feat(bfv): modulus switching for leveled circuits`

---

## 5. 함정 (필독)

1. **ψ vs ω** — negacyclic NTT 는 **primitive 2n-th root** ψ. cyclic NTT 의 primitive n-th root ω 가 아님. ψ^n ≡ -1 (mod q). 잘못 쓰면 add 는 맞고 multiply 만 silent wrong.

2. **Δ scale-up in encrypt 누락** — `c_0 += Δ·m` 에서 `Δ = ⌊q/t⌋` 의 ceiling/floor 잘못 → 모든 decrypt fail.

3. **BFV vs BGV 혼동** — BFV 는 `(t/q)·prod` 후 round. BGV 는 modulus switch. BGV 코드 포팅 시 scale-down 빠뜨리면 noise 폭발.

4. **Relin 의 scale-up 누락** — c̃₂ key-switching 시 `q/p` (auxiliary modulus) scale-up 필요. 빠뜨리면 relin output garbage.

5. **CRT batching encoder permutation** — slot-to-coeff 순서가 BFV multiply 의 polynomial coefficient 순서와 다름. SEAL 의 특정 permutation 과 일치시켜야 cross-test 통과.

6. **Non-lazy Barrett 성능 핫스팟** — NTT butterfly 마다 strict reduce 하면 perf 2× 느림. butterfly 누적 후 layer 끝에서만 reduce.

7. **INTT 의 1/n normalization 누락** — m=0 plaintext 는 통과, nonzero 만 fail → 디버깅 헛다리.

8. **RNS basis extension off-by-one** — FastBconv matrix indexing 의 prime 순서가 컨스트럭션과 일치해야. bconv(x in q) → x ∈ [0, q_i) 가 정확히 보존되는 sanity test 필수.

9. **SEAL serialization 사용 시도** — version-locked. shared-key + raw coefficient I/O 가 유일한 안정 cross-test.

10. **n=24/32 SHA2 변종 H/T 분기** — (이건 Track 1 의 함정. BFV 는 아님. Track 2 에서 SHA 의존 없음.)

11. **Gaussian sampler timing** — CDT 의 모든 entry probe 강제. early-exit 변종은 σ leak.

12. **Ternary secret sampler variable-time** — Fisher-Yates 의 iteration 자체는 variable-time. keygen 이 offline 이면 허용; online keygen 이면 sample-then-mask CT 변종.

---

## 6. 완료 기준 (2026-09-15 코드 기준 체크)

- [x] `lattice-math`: NTT KAT n=4 q=7681 ψ=1925 + n=8 q=17 GREEN, 200 random NTT-mul vs schoolbook, RNS round-trip GREEN. **SEAL prime (n=4096) NTT round-trip 미테스트**, Gaussian χ² **미실행** (CBD 모멘트만).
- [x] `bfv`: encrypt/decrypt round-trip (n=4, n=1024), HomAdd/HomMul depth-1 (20 random pairs vs schoolbook), relin (15 pairs), batching slot multiply GREEN — 모두 **toy 파라미터** (q ≤ 65537).
- [ ] SEAL 4.3.2 cross-check 4 scenarios PASS → **0/4 (stub)**.
- [ ] HomMul n=4096 단일 thread ≤ 10 ms → **미측정** (n=4096 은 현재 HomMul bound 밖일 수 있음 — assert 로 확인).
- [ ] `cargo clippy --all-features -- -D warnings` 클린 — 미확인.
- [ ] CSP zeroize: `SecretKey` ✅ / `Plaintext` 타입 없음 (`Vec<u64>`).

## 7. 향후 확장 (out-of-scope)

- **BEHZ variant** 추가 — HPS 가 안정되면 BEHZ 도 같이 (mod arith pure integer, FP 없음).
- **CKKS** — approximate FHE for floats/ML. 같은 lattice-math foundation 위에 새 `ckks` crate.
- **TFHE** — bit-level FHE. 격자 변종이지만 BFV 와 schemes 다름. 다른 foundation 필요 → 별도 track.
- **OpenFHE cross-check** — SEAL 안정 후 추가. OpenFHE 는 brew 없어 build-from-source + cxx shim 필요. (cross-test-harness.md 참조)
- **HEXL-style AVX-512** — pure Rust 안정 후. `concrete-ntt` 참고.

## 8. 참고 자료

- [HE Standard v1.1 (2024-08)](https://homomorphicencryption.org/wp-content/uploads/2024/08/Homomorphic-Encryption-Standard-v1.1.pdf) — parameter tables
- [eprint 2018/117 — HPS RNS variant](https://eprint.iacr.org/2018/117.pdf) — SEAL/OpenFHE 의 default
- [eprint 2018/589 — BFV RNS implementations comparison](https://eprint.iacr.org/2018/589.pdf) — BEHZ vs HPS
- [eprint 2024/585 — Complete Beginner Guide to NTT](https://eprint.iacr.org/2024/585) — pedagogy, n=4 q=7681 example
- [fhe.rs (tlepoint/fhe.rs)](https://github.com/tlepoint/fhe.rs) — Rust BFV HPS reference (study only)
- [concrete-ntt (Zama)](https://github.com/zama-ai/concrete-ntt) — production-quality Rust NTT (study only)
- [Microsoft SEAL](https://github.com/microsoft/SEAL) — canonical C++ reference + cross-test target
- [OpenFHE](https://github.com/openfheorg/openfhe-development) — alternative C++ reference (stretch goal)
- [SEAL `1_bfv_basics.cpp` example](https://github.com/microsoft/SEAL/blob/main/native/examples/1_bfv_basics.cpp)
