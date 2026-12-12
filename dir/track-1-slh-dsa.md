# Track 1 — SLH-DSA / SPHINCS+ (FIPS 205) Pure-Rust Implementation


**상태 (2026-11-10):** ✅ Phase 0–12 (Phase 12 = stable 성질 테스트 + dudect). 이전 (2026-09-15): Phase 0–11 구현 완료 (`slh-dsa/`, ~3,400 LOC). **plan 대비 축소**: ACVP 는 fast 6 변종 × keyGen/sigGen 만 (sigVer 없음, `s` 변종 없음); liboqs 는 fast 6 × 2 방향 = 12 tests. 아래 Phase 본문은 원 계획 그대로 — 실제 구현과 다른 점은 §6 완료 기준 참조.

**Goal:** FIPS 205 final standard (Aug 2024) 의 모든 12 parameter set 을 from-scratch pure-Rust 로 구현하고, NIST ACVP JSON KAT + liboqs 0.15.0 양방향 wire-format 으로 cross-validate.

**Architecture:** Hash-based stateless signature (XMSS hypertree + FORS few-time signature + WOTS+ one-time signature). 격자가 없으므로 lattice-math 의존 없음 → Track 2 와 독립. SHA-2 / SHAKE256 만 의존 (RustCrypto `sha2`/`sha3` 또는 자체 구현).

**Tech Stack:** Rust 2021 edition, std (no_std 미지원 — 결정 B10), `zeroize` (CSP), `sha2` v0.10, `sha3` v0.10 (SHAKE256), `subtle` v2.5 (CT-eq), feature-gated `oqs-sys` v0.11 (raw FFI, system liboqs 0.15.0).

**KCMVP boundary 상태:** 본 crate 는 **boundary 외부**. KCMVP 모듈 (crypto-module-kcmvp) 이 절대 의존하지 않음. NCSC 가 SLH-DSA 를 검증대상 등재 시 root 통합 절차는 별도 진행.

---

## 1. FIPS 205 핵심 사실

### 1.1 12 Parameter Sets (FIPS 205 Table 2)

| Parameter Set | n | h | d | h' | a | k | w | PK | SK | Sig |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| SLH-DSA-SHA2-128s | 16 | 63 | 7 | 9 | 12 | 14 | 16 | 32 | 64 | 7,856 |
| SLH-DSA-SHA2-128f | 16 | 66 | 22 | 3 | 6 | 33 | 16 | 32 | 64 | 17,088 |
| SLH-DSA-SHA2-192s | 24 | 63 | 7 | 9 | 14 | 17 | 16 | 48 | 96 | 16,224 |
| SLH-DSA-SHA2-192f | 24 | 66 | 22 | 3 | 8 | 33 | 16 | 48 | 96 | 35,664 |
| SLH-DSA-SHA2-256s | 32 | 64 | 8 | 8 | 14 | 22 | 16 | 64 | 128 | 29,792 |
| SLH-DSA-SHA2-256f | 32 | 68 | 17 | 4 | 9 | 35 | 16 | 64 | 128 | 49,856 |
| SLH-DSA-SHAKE-128s | 16 | 63 | 7 | 9 | 12 | 14 | 16 | 32 | 64 | 7,856 |
| SLH-DSA-SHAKE-128f | 16 | 66 | 22 | 3 | 6 | 33 | 16 | 32 | 64 | 17,088 |
| SLH-DSA-SHAKE-192s | 24 | 63 | 7 | 9 | 14 | 17 | 16 | 48 | 96 | 16,224 |
| SLH-DSA-SHAKE-192f | 24 | 66 | 22 | 3 | 8 | 33 | 16 | 48 | 96 | 35,664 |
| SLH-DSA-SHAKE-256s | 32 | 64 | 8 | 8 | 14 | 22 | 16 | 64 | 128 | 29,792 |
| SLH-DSA-SHAKE-256f | 32 | 68 | 17 | 4 | 9 | 35 | 16 | 64 | 128 | 49,856 |

- `n` = security parameter / hash output (bytes). `h` = total hypertree height. `d` = layers. `h' = h/d` = per-XMSS-tree height.
- `a` = FORS tree height, `k` = FORS trees. `w` = Winternitz parameter (= 16 항상).
- SK = `4n` bytes = `SK.seed || SK.prf || PK.seed || PK.root`. PK = `2n` bytes = `PK.seed || PK.root`.
- SHA2 와 SHAKE 변종은 같은 `(level, s/f)` 조합에서 구조 동일, hash primitive 만 다름.

### 1.2 SHA-2 변종 hash 함수 매핑 (n 의존)

| n | F (단일 노드) | H (트리 노드 2-input) | T_l (다입력) | PRF / PRF_msg / H_msg |
|---|---|---|---|---|
| 16 | SHA-256 trunc | SHA-256 trunc | SHA-256 trunc | SHA-256 |
| 24, 32 | SHA-256 trunc | **SHA-512 trunc** | **SHA-512 trunc** | **SHA-512** |

> ⚠️ n=24/32 SHA2 변종에서 `H` 와 `T_l` 에 SHA-256 을 쓰면 KAT silent fail. FIPS 205 Section 11 의 hash 함수 정의표 참조.

### 1.3 SHAKE 변종 hash 함수

모든 hash 호출은 `SHAKE256(input, 8n bits)`. 단일 primitive. SHA2 변종보다 코드 분기 적음 → 첫 구현 권장.

### 1.4 Round-3 → FIPS 205 silent-breaking 변경 (필독)

1. **FORS index 추출 endianness**: round-3 reference 는 little-endian. FIPS 205 는 big-endian `base_w`. **이게 1순위 KAT 실패 원인**.
2. **ADRS type 추가**: `WOTS_PRF = 5`, `FORS_PRF = 6` — secret key 유도 전용. round-3 는 `WOTS_HASH` 재사용 → 잘못된 leaf 값. (⚠️ 초기 research 는 6/8 로 잘못 인용 — Task 3 Bug 1 에서 정정.)
3. **Index 추출 마스킹**: `tmp_idx_tree`, `tmp_idx_leaf` 는 정수 추출 후 LSB 마스킹 (round-3 와 다름).
4. **`simple` tweak 만**: round-3 의 `robust` 변종은 사라짐. FIPS 205 는 simple 단일.
5. **Haraka 제거**: SHA-2 / SHAKE 만.

(출처: pqc-forum [88tuvtb7nN4](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/88tuvtb7nN4) "planned changes")

### 1.5 SK 유도 방식

NIST KAT 은 단일 `3n`-byte RBG 호출 후 sequential split: `SK.seed || SK.prf || PK.seed`. 세 번의 독립 호출이 아니다. 테스트할 때 외부 seed 주입 API 도 이 컨벤션 따라야 KAT 매칭.

---

## 2. 의존성 정책

| 카테고리 | 선택 | 정당성 |
|---|---|---|
| Hash | RustCrypto `sha2` 0.10, `sha3` 0.10 | 감사 이력 + CT for fixed-length input |
| Zeroize | `zeroize` 1.8 | crypto-module-kcmvp 와 동일 |
| CT compare | `subtle` 2.5 | tag/leaf 비교 |
| 외부 oracle | `oqs-sys` 0.11 (feature-gated) | system liboqs 0.15.0 직접 link — `oqs` safe-wrapper 는 아직 0.13 lag |
| JSON (ACVP) | `serde_json` 1 (feature-gated) | NIST ACVP-Server v1.1.0.37 JSON 파싱 |

**참고만 (의존 X)**: RustCrypto `slh-dsa` crate (Trail of Bits, 2024-08 merge, unaudited). 내부 로직 비교용 reference 만 사용.

---

## 3. File Structure

```
pqc-he-rust/
├── Cargo.toml                       # workspace root
└── slh-dsa/                         # crate
    ├── Cargo.toml
    ├── src/
    │   ├── lib.rs                   # 공개 API + feature gate
    │   ├── params.rs                # 12 parameter set const 정의
    │   ├── adrs.rs                  # ADRS struct + 7 type encoding
    │   ├── hash/
    │   │   ├── mod.rs
    │   │   ├── sha2.rs              # F/H/T_l/PRF/PRF_msg/H_msg (SHA-256 + SHA-512)
    │   │   └── shake.rs             # 동일 인터페이스, SHAKE256
    │   ├── wots.rs                  # WOTS+ chain, pk gen, sign, verify
    │   ├── fors.rs                  # FORS sign, verify, pk recovery
    │   ├── xmss.rs                  # single XMSS tree treehash + path
    │   ├── ht.rs                    # hypertree sign / verify
    │   ├── api.rs                   # slh_keygen / slh_sign / slh_verify
    │   └── kat_vectors.rs           # hardcoded ACVP curated subset (small)
    └── tests/
        ├── common/
        │   └── mod.rs               # parameter table iter, helpers
        ├── round_trip.rs            # 12 param × keygen→sign→verify
        ├── kat_acvp.rs              # NIST ACVP JSON, required-features=["nist-acvp"]
        └── cross_check_liboqs.rs    # required-features=["liboqs-interop"]
```

---

## 4. Phased Task Plan

> 각 Phase 끝에 `cargo test -p slh-dsa --lib` GREEN + 1 logical commit. 우선 **SLH-DSA-SHAKE-128f** (가장 작은 hash 분기 + 빠른 fast 변종) 로 end-to-end 닫은 뒤 나머지 11 param 일괄 확장.

### Phase 0 — Workspace + crate scaffolding

- [ ] **0.1** Workspace root `Cargo.toml` (members = `["slh-dsa", "lattice-math", "bfv", "cross-test-harness"]`) 생성. lattice-math/bfv/cross-test-harness 는 stub crate 로 같이 등록 (빈 lib.rs) — 워크스페이스 dep resolver 통일.
- [ ] **0.2** `slh-dsa/Cargo.toml` 작성:

```toml
[package]
name = "slh-dsa"
version = "0.1.0"
edition = "2021"

[features]
default = []
nist-acvp = ["dep:serde", "dep:serde_json"]
liboqs-interop = ["dep:oqs-sys"]
all-cross-checks = ["nist-acvp", "liboqs-interop"]

[dependencies]
sha2 = { version = "0.10", default-features = false }
sha3 = { version = "0.10", default-features = false }
zeroize = { version = "1.8", features = ["derive"] }
subtle = { version = "2.5", default-features = false }
serde = { version = "1", features = ["derive"], optional = true }
serde_json = { version = "1", optional = true }
oqs-sys = { version = "0.11", default-features = false, optional = true }

[[test]]
name = "kat_acvp"
path = "tests/kat_acvp.rs"
required-features = ["nist-acvp"]

[[test]]
name = "cross_check_liboqs"
path = "tests/cross_check_liboqs.rs"
required-features = ["liboqs-interop"]
```

- [ ] **0.3** `src/lib.rs` skeleton — 모든 모듈 mod 선언만, `pub use api::*;` 보류 (각 Phase 종료 시 추가).
- [ ] **0.4** `cargo check -p slh-dsa` GREEN.
- [ ] **0.5** Commit: `feat(slh-dsa): scaffold crate + workspace`

### Phase 1 — Parameter sets

- [ ] **1.1** `src/params.rs` 작성:

```rust
//! FIPS 205 Table 2 — 12 parameter sets.
//! Trait-based associated const 패턴 (zero-cost).

pub trait SlhParam {
    /// 보안 파라미터 / hash 출력 길이 (bytes)
    const N: usize;
    /// 전체 hypertree 높이
    const H: usize;
    /// hypertree layer 수
    const D: usize;
    /// FORS 트리 높이 (각 트리 2^A leaves)
    const A: usize;
    /// FORS 트리 개수
    const K: usize;
    /// Winternitz parameter (전부 16)
    const W: usize = 16;
    /// WOTS+ chain 길이 = ceil(8n/log2(w)) + len2
    const LEN1: usize = (8 * Self::N) / 4;        // w=16 → log2 w = 4
    const LEN2: usize = 3;                          // w=16 → 모든 param 에서 3
    const LEN: usize = Self::LEN1 + Self::LEN2;
    /// XMSS 트리 높이
    const HP: usize = Self::H / Self::D;

    /// 사이즈 (bytes)
    const PK_BYTES: usize = 2 * Self::N;
    const SK_BYTES: usize = 4 * Self::N;
    fn sig_bytes() -> usize {
        Self::N                                              // R
        + Self::K * (Self::N * (Self::A + 1))                // FORS
        + Self::D * (Self::LEN * Self::N + Self::HP * Self::N) // HT
    }
}

pub struct SlhDsaShake128f;
impl SlhParam for SlhDsaShake128f {
    const N: usize = 16;
    const H: usize = 66;
    const D: usize = 22;
    const A: usize = 6;
    const K: usize = 33;
}
// ... 나머지 11 param 동일 패턴
```

- [ ] **1.2** Test: 각 param 의 `sig_bytes()` 가 Table 2 명시값과 일치.

```rust
#[test] fn shake_128f_sig_size() { assert_eq!(SlhDsaShake128f::sig_bytes(), 17_088); }
#[test] fn shake_128s_sig_size() { assert_eq!(SlhDsaShake128s::sig_bytes(), 7_856); }
// ... 12 param 전체
```

- [ ] **1.3** Commit: `feat(slh-dsa): FIPS 205 parameter set definitions`

### Phase 2 — ADRS encoding

- [ ] **2.1** `src/adrs.rs`:

```rust
//! FIPS 205 §4.2 — Address structure (32 bytes).
//! Type field at offset 12-15 (big-endian u32).
//! 7 type 값: WOTS_HASH=0, WOTS_PK=1, TREE=2, FORS_TREE=3,
//!           FORS_ROOTS=4, WOTS_PRF=5, FORS_PRF=6.
//! ⚠️ 일부 reference (NIST draft / 초기 research source) 는 WOTS_PRF=6, FORS_PRF=8 로 잘못 인용.
//! 정정된 final FIPS 205 + pq-code-package/slhdsa-c 기준값 = 5, 6.

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Adrs(pub [u8; 32]);

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdrsType {
    WotsHash = 0, WotsPk = 1, Tree = 2, ForsTree = 3,
    ForsRoots = 4, WotsPrf = 5, ForsPrf = 6,   // ⚠️ 6/8 아님 — FIPS 205 final
}

impl Adrs {
    pub fn set_layer_address(&mut self, layer: u32) {
        self.0[0..4].copy_from_slice(&layer.to_be_bytes());
    }
    pub fn set_tree_address(&mut self, tree: u64) {
        // FIPS 205: tree address = 12 bytes big-endian (96 bit).
        // 상위 32 bit = 0 (현재 모든 param 에서 unused), 하위 64 bit = tree.
        self.0[4..8].fill(0);
        self.0[8..16].copy_from_slice(&tree.to_be_bytes());
    }
    pub fn set_type(&mut self, ty: AdrsType) {
        self.0[16..20].copy_from_slice(&(ty as u32).to_be_bytes());
        // Type 변경 시 last 12 bytes 는 caller 가 다시 채워야 함.
    }
    pub fn set_keypair_address(&mut self, kp: u32) {
        self.0[20..24].copy_from_slice(&kp.to_be_bytes());
    }
    pub fn set_chain_address(&mut self, chain: u32) {
        self.0[24..28].copy_from_slice(&chain.to_be_bytes());
    }
    pub fn set_hash_address(&mut self, hash: u32) {
        self.0[28..32].copy_from_slice(&hash.to_be_bytes());
    }
    // Tree-mode (TREE / FORS_TREE): tree_height @ 24..28, tree_index @ 28..32
    pub fn set_tree_height(&mut self, h: u32) {
        self.0[24..28].copy_from_slice(&h.to_be_bytes());
    }
    pub fn set_tree_index(&mut self, idx: u32) {
        self.0[28..32].copy_from_slice(&idx.to_be_bytes());
    }
}
```

- [ ] **2.2** Tests: `set_type(WotsPrf)` → byte[16..20] == `[0,0,0,6]`. `set_tree_index(0xDEADBEEF)` → byte[28..32] == `[0xDE,0xAD,0xBE,0xEF]`. byte ordering 검증이 핵심 — endianness 함정 차단.
- [ ] **2.3** Commit: `feat(slh-dsa): ADRS encoding per FIPS 205 §4.2`

### Phase 3 — Hash 함수 tweak (SHAKE 변종 먼저)

- [ ] **3.1** `src/hash/mod.rs` 에 trait 정의:

```rust
pub trait HashFns {
    const N: usize;
    fn f(pk_seed: &[u8], adrs: &Adrs, m: &[u8]) -> Vec<u8>;
    fn h(pk_seed: &[u8], adrs: &Adrs, m_left: &[u8], m_right: &[u8]) -> Vec<u8>;
    fn t_l(pk_seed: &[u8], adrs: &Adrs, m: &[u8]) -> Vec<u8>;
    fn prf(pk_seed: &[u8], adrs: &Adrs, sk_seed: &[u8]) -> Vec<u8>;
    fn prf_msg(sk_prf: &[u8], opt_rand: &[u8], msg: &[u8]) -> Vec<u8>;
    fn h_msg(r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg: &[u8], out_len: usize) -> Vec<u8>;
}
```

- [ ] **3.2** `src/hash/shake.rs` 구현 — `Shake256` for all functions, output `8n` bits 트렁케이트. `h_msg` 는 `m = ceil((ka + 7)/8) + ceil((h - h/d + 7)/8) + ceil((h/d + 7)/8)` bytes 출력 (param 의존).
- [ ] **3.3** Tests: FIPS 205 Appendix C intermediate value KAT (SHAKE-128f 대표 1 case) 로 hash output 확인. ACVP-Server 의 첫 keygen prompt 의 `pk_seed` 로 시작해서 root 까지 따라가는 검증.
- [ ] **3.4** Commit: `feat(slh-dsa): SHAKE256 hash tweaks (F/H/T_l/PRF/H_msg)`
- [ ] **3.5** `src/hash/sha2.rs` 동일 trait 구현 — n=16 은 SHA-256, n≥24 는 H/T_l/PRF/H_msg 가 SHA-512.

```rust
// n=16 변종
impl HashFns for Sha2_128 {
    const N: usize = 16;
    fn f(pk_seed: &[u8], adrs: &Adrs, m: &[u8]) -> Vec<u8> {
        // F = SHA-256(pk_seed || toByte(0, 64-n) || ADRS_c || m) [:n]
        // toByte 는 zero-padding to 64-n bytes (SHA-2 압축 패딩 영역 fixed).
        let mut h = Sha256::new();
        h.update(pk_seed);
        h.update(&[0u8; 64 - 16]);  // n=16 padding
        h.update(&adrs.compressed_22()); // SHA-2 변종은 22-byte compressed ADRS 사용
        h.update(m);
        h.finalize()[..16].to_vec()
    }
    // ...
}
```

> ⚠️ SHA-2 변종은 **22-byte compressed ADRS** 사용 (FIPS 205 §11.2). 일반 32-byte 가 아닌 별도 인코딩. SHAKE 변종은 32-byte 그대로. 이거 빼먹으면 SHA2 변종 전체 KAT fail.

- [ ] **3.6** Tests: SHA-2 128f intermediate value KAT 1 case.
- [ ] **3.7** Commit: `feat(slh-dsa): SHA-2 hash tweaks with compressed ADRS`

### Phase 4 — WOTS+

- [ ] **4.1** `src/wots.rs` — chain 함수:

```rust
/// WOTS+ chain — apply F i 번 starting from x[0].
fn chain<H: HashFns>(x_in: &[u8], i: usize, s: usize, pk_seed: &[u8], mut adrs: Adrs) -> Vec<u8> {
    if s == 0 { return x_in.to_vec(); }
    let mut tmp = x_in.to_vec();
    for j in i..(i + s) {
        adrs.set_hash_address(j as u32);
        tmp = H::f(pk_seed, &adrs, &tmp);
    }
    tmp
}
```

- [ ] **4.2** `wots_pkgen`:

```rust
pub fn wots_pkgen<H: HashFns, P: SlhParam>(sk_seed: &[u8], pk_seed: &[u8], mut adrs: Adrs) -> Vec<u8> {
    let mut tmp = Vec::with_capacity(P::LEN * P::N);
    let kp_address = adrs;  // save
    for i in 0..P::LEN {
        // ⚠️ FIPS 205 NEW: WOTS_PRF address type for sk
        let mut sk_adrs = kp_address;
        sk_adrs.set_type(AdrsType::WotsPrf);
        sk_adrs.set_keypair_address(/* from kp_address */);
        sk_adrs.set_chain_address(i as u32);
        let sk_i = H::prf(pk_seed, &sk_adrs, sk_seed);

        let mut chain_adrs = kp_address;
        chain_adrs.set_type(AdrsType::WotsHash);
        chain_adrs.set_chain_address(i as u32);
        let chain_i = chain::<H>(&sk_i, 0, P::W - 1, pk_seed, chain_adrs);
        tmp.extend_from_slice(&chain_i);
    }
    let mut wots_pk_adrs = kp_address;
    wots_pk_adrs.set_type(AdrsType::WotsPk);
    H::t_l(pk_seed, &wots_pk_adrs, &tmp)
}
```

- [ ] **4.3** `wots_sign`, `wots_pk_from_sig` (verification path):

`base_w` 변환:

```rust
/// FIPS 205 §4.1 — 정수 msg 를 base-w (here w=16) digit 으로 분해.
/// out_len digits, big-endian.
fn base_w(x: &[u8], w: usize, out_len: usize) -> Vec<u8> {
    let log_w = (w as u32).trailing_zeros();   // w=16 → 4
    let mut total = 0u32;
    let mut bits = 0u32;
    let mut consumed_in = 0;
    let mut out = Vec::with_capacity(out_len);
    for _ in 0..out_len {
        if bits == 0 {
            total = x[consumed_in] as u32;
            consumed_in += 1;
            bits = 8;
        }
        bits -= log_w;
        out.push(((total >> bits) & (w as u32 - 1)) as u8);
    }
    out
}
```

- [ ] **4.4** WOTS+ checksum:

```rust
// msg = base_w(M, w, len1). checksum csum = sum(w-1 - msg[i]).
// csum 을 left-shift 후 base_w(csum_bytes, w, len2) → msg 에 append.
let mut csum: u32 = 0;
for d in &msg_digits[..P::LEN1] { csum += (P::W as u32 - 1) - (*d as u32); }
csum <<= ((P::LEN2 * 4) - ((P::LEN2 * 4) % 8)) % 8;
let csum_bytes = csum.to_be_bytes();  // 4 bytes
let csum_digits = base_w(&csum_bytes[csum_bytes.len() - ((P::LEN2 * 4 + 7) / 8)..], P::W, P::LEN2);
msg_digits.extend_from_slice(&csum_digits);
```

- [ ] **4.5** Tests: WOTS+ pkgen 결정성 (같은 sk_seed → 같은 pk). `wots_sign` 후 `wots_pk_from_sig` 가 같은 pk 재구성. SHAKE-128f 단일 인스턴스로 우선.
- [ ] **4.6** Commit: `feat(slh-dsa): WOTS+ pkgen/sign/verify with len2=3`

### Phase 5 — XMSS (single tree)

- [ ] **5.1** `src/xmss.rs` — `treehash` 재귀 (or iterative with stack):

```rust
fn treehash<H: HashFns, P: SlhParam>(
    sk_seed: &[u8], start_idx: u32, target_height: u32, pk_seed: &[u8], mut adrs: Adrs,
) -> Vec<u8> {
    assert!(start_idx % (1u32 << target_height) == 0);
    let mut stack: Vec<(u32, Vec<u8>)> = Vec::new();  // (height, node)
    for i in 0..(1u32 << target_height) {
        let mut wots_adrs = adrs;
        wots_adrs.set_type(AdrsType::WotsHash);
        wots_adrs.set_keypair_address(start_idx + i);
        let node = wots_pkgen::<H, P>(sk_seed, pk_seed, wots_adrs);
        let mut current_height = 0;
        let mut current_node = node;
        while let Some(&(top_h, _)) = stack.last() {
            if top_h != current_height { break; }
            let (_, left) = stack.pop().unwrap();
            let mut h_adrs = adrs;
            h_adrs.set_type(AdrsType::Tree);
            h_adrs.set_tree_height(current_height + 1);
            h_adrs.set_tree_index((start_idx + i) >> (current_height + 1));
            current_node = H::h(pk_seed, &h_adrs, &left, &current_node);
            current_height += 1;
        }
        stack.push((current_height, current_node));
    }
    stack.pop().unwrap().1
}
```

- [ ] **5.2** `xmss_sign`: WOTS+ sig + auth path. `xmss_pk_from_sig` for verify.
- [ ] **5.3** Test: 작은 height (h'=3, 8 leaves) 로 treehash → leaf 8개 manual hash → assert root 일치.
- [ ] **5.4** Commit: `feat(slh-dsa): XMSS single-tree treehash + sign/verify`

### Phase 6 — FORS

- [ ] **6.1** `src/fors.rs` — `fors_sk_gen`, `fors_node`, `fors_sign`, `fors_pk_from_sig`.

⚠️ **endianness landmine** — `base_w` 의 big-endian 추출이 FIPS 205 의 핵심 변경. round-3 little-endian 코드를 보면 안 됨.

```rust
fn fors_msg_to_indices<P: SlhParam>(md: &[u8]) -> Vec<u32> {
    // md 에서 k 개 인덱스 추출, 각 a bits, **big-endian** (base_w 와 동일 로직).
    let mut indices = Vec::with_capacity(P::K);
    let mut offset_bits = 0;
    for _ in 0..P::K {
        let mut idx: u32 = 0;
        for j in 0..P::A {
            let bit_pos = offset_bits + j;
            let byte = md[bit_pos / 8];
            let bit = (byte >> (7 - (bit_pos % 8))) & 1;
            idx = (idx << 1) | bit as u32;  // big-endian accumulation
        }
        indices.push(idx);
        offset_bits += P::A;
    }
    indices
}
```

- [ ] **6.2** FORS secret leaf 는 **`FORS_PRF` ADRS** 사용:

```rust
fn fors_sk_gen<H: HashFns>(sk_seed: &[u8], pk_seed: &[u8], mut adrs: Adrs, idx: u32) -> Vec<u8> {
    adrs.set_type(AdrsType::ForsPrf);  // ⚠️ NEW in FIPS 205
    adrs.set_tree_index(idx);
    H::prf(pk_seed, &adrs, sk_seed)
}
```

- [ ] **6.3** Test: `fors_msg_to_indices` 의 KAT 1 case — 알려진 md byte 입력 → 알려진 indices output. ACVP prompt 한 row 로 verify.
- [ ] **6.4** Commit: `feat(slh-dsa): FORS sign/verify with big-endian base_w`

### Phase 7 — Hypertree

- [ ] **7.1** `src/ht.rs` — d 개 XMSS 트리 연쇄:

```rust
pub fn ht_sign<H: HashFns, P: SlhParam>(
    msg: &[u8], sk_seed: &[u8], pk_seed: &[u8],
    mut idx_tree: u64, mut idx_leaf: u32,
) -> Vec<u8> {
    let mut sig_ht = Vec::with_capacity(P::D * (P::LEN * P::N + P::HP * P::N));
    let mut adrs = Adrs::default();
    adrs.set_layer_address(0);
    adrs.set_tree_address(idx_tree);
    let mut current_msg = msg.to_vec();
    for layer in 0..P::D {
        let sig_tmp = xmss_sign::<H, P>(&current_msg, sk_seed, idx_leaf, pk_seed, adrs);
        sig_ht.extend_from_slice(&sig_tmp);
        current_msg = xmss_pk_from_sig::<H, P>(idx_leaf, &sig_tmp, &current_msg, pk_seed, adrs);
        // 다음 layer 의 (idx_tree, idx_leaf) 계산
        idx_leaf = (idx_tree & ((1u64 << P::HP) - 1)) as u32;
        idx_tree >>= P::HP;
        adrs.set_layer_address((layer + 1) as u32);
        adrs.set_tree_address(idx_tree);
    }
    sig_ht
}
```

- [ ] **7.2** `ht_verify` 대칭 구현.
- [ ] **7.3** Test: SHAKE-128f 작은 ad-hoc seed → ht_sign → ht_verify GREEN.
- [ ] **7.4** Commit: `feat(slh-dsa): hypertree d-layer chained sign/verify`

### Phase 8 — Top-level API

- [ ] **8.1** `src/api.rs`:

```rust
pub fn slh_keygen<H: HashFns, P: SlhParam>(seed: &[u8; /*3N*/]) -> (SecretKey<P>, PublicKey<P>) {
    let (sk_seed, sk_prf, pk_seed) = split_3n::<P>(seed);
    // PK.root = xmss_pkgen on top-layer single tree
    let mut adrs = Adrs::default();
    adrs.set_layer_address((P::D - 1) as u32);
    adrs.set_tree_address(0);
    let pk_root = xmss_pkgen::<H, P>(sk_seed, pk_seed, adrs);
    let sk = SecretKey { sk_seed, sk_prf, pk_seed, pk_root: pk_root.clone() };
    let pk = PublicKey { pk_seed, pk_root };
    (sk, pk)
}

pub fn slh_sign<H: HashFns, P: SlhParam>(msg: &[u8], sk: &SecretKey<P>, ctx: &[u8], rng: Option<&[u8; /*N*/]>) -> Signature<P> {
    // 1. R = PRF_msg(sk.sk_prf, opt_rand, ctx_padded || msg)
    let opt_rand = rng.copied().unwrap_or(sk.pk_seed.into());  // 결정적 fallback
    let r = H::prf_msg(&sk.sk_prf, &opt_rand, &[ctx_prefix(ctx), msg].concat());
    // 2. digest = H_msg(R, sk.pk_seed, sk.pk_root, ctx_padded || msg, m_bytes)
    let digest = H::h_msg(&r, &sk.pk_seed, &sk.pk_root, &[ctx_prefix(ctx), msg].concat(), m_bytes::<P>());
    // 3. md, idx_tree, idx_leaf 분리 (LSB masking per FIPS 205)
    let (md, idx_tree, idx_leaf) = split_digest::<P>(&digest);
    // 4. FORS sign over md
    let sig_fors = fors_sign::<H, P>(&md, &sk.sk_seed, &sk.pk_seed, idx_tree, idx_leaf);
    // 5. recover FORS pk
    let pk_fors = fors_pk_from_sig::<H, P>(&sig_fors, &md, &sk.pk_seed, idx_tree, idx_leaf);
    // 6. HT sign pk_fors
    let sig_ht = ht_sign::<H, P>(&pk_fors, &sk.sk_seed, &sk.pk_seed, idx_tree, idx_leaf);
    Signature { r, sig_fors, sig_ht }
}

pub fn slh_verify<H: HashFns, P: SlhParam>(pk: &PublicKey<P>, msg: &[u8], ctx: &[u8], sig: &Signature<P>) -> bool { /* ... */ }
```

- [ ] **8.2** Round-trip test (SHAKE-128f): 100 random msg × 100 keygen → sign → verify all PASS. Tamper detection: 1 byte flip → verify FAIL.
- [ ] **8.3** Commit: `feat(slh-dsa): top-level slh_keygen/sign/verify API`

### Phase 9 — 나머지 11 param sets 일괄 활성화

- [ ] **9.1** SHAKE-128s, 192s/f, 256s/f 추가 — `slh_keygen` generic 만 instantiate.
- [ ] **9.2** SHA-2 변종 6 개 — `Sha2N16/24/32` HashFns 분기 + compressed ADRS 확인.
- [ ] **9.3** Round-trip test parameterize 매크로:

```rust
macro_rules! roundtrip_for {
    ($name:ident, $hash:ty, $param:ty) => {
        #[test]
        fn $name() {
            let seed = [0xA5u8; 3 * <$param as SlhParam>::N];
            let (sk, pk) = slh_keygen::<$hash, $param>(&seed);
            let sig = slh_sign::<$hash, $param>(b"test message", &sk, b"", None);
            assert!(slh_verify::<$hash, $param>(&pk, b"test message", b"", &sig));
        }
    };
}
roundtrip_for!(rt_shake_128s, Shake, SlhDsaShake128s);
roundtrip_for!(rt_shake_128f, Shake, SlhDsaShake128f);
// ... 12 invocations
```

- [ ] **9.4** Commit: `feat(slh-dsa): activate all 12 parameter sets`

### Phase 10 — NIST ACVP KAT cross-validation

- [ ] **10.1** `tests/vectors/` 디렉토리 생성. ACVP-Server v1.1.0.37 `gen-val/json-files/SLH-DSA-keyGen-FIPS205/prompt.json` + `expectedResults.json` 의 **curated subset** (param 당 1-2 test, 총 ~24 records) 다운로드 → 가공해서 적재. 전체 파일은 수십 MB 라 제외.
- [ ] **10.2** `tests/kat_acvp.rs`:

```rust
#![cfg(feature = "nist-acvp")]

use serde::Deserialize;

#[derive(Deserialize)]
struct AcvpKeyGenCase {
    tcId: u32,
    skSeed: String, skPrf: String, pkSeed: String,
    sk: String, pk: String,
}

#[test]
fn acvp_keygen_shake_128f() {
    let cases: Vec<AcvpKeyGenCase> = serde_json::from_str(
        include_str!("vectors/SLH-DSA-keyGen-curated.json")
    ).unwrap();
    for case in cases.iter().filter(|c| c.parameterSet == "SLH-DSA-SHAKE-128f") {
        let seed = [hex(&case.skSeed), hex(&case.skPrf), hex(&case.pkSeed)].concat();
        let (sk, pk) = slh_keygen::<Shake, SlhDsaShake128f>(&seed.try_into().unwrap());
        assert_eq!(sk.to_bytes(), hex(&case.sk), "tc {}", case.tcId);
        assert_eq!(pk.to_bytes(), hex(&case.pk), "tc {}", case.tcId);
    }
}
// sigGen, sigVer 동일 패턴
```

- [ ] **10.3** Test 모든 12 param × 3 항 (keyGen / sigGen / sigVer) = 36 test functions.
- [ ] **10.4** Commit: `test(slh-dsa): ACVP curated KAT cross-validation`

### Phase 11 — liboqs cross-check

- [ ] **11.1** Pre-req: `brew install liboqs` (0.15.0+). `LIBOQS_NO_VENDOR=1` 환경변수.
- [ ] **11.2** `oqs-sys` raw FFI 사용 (safe-wrapper `oqs` 0.11 는 0.13 lag, SLH_DSA_PURE_* 미노출):

```rust
#![cfg(feature = "liboqs-interop")]

use std::ffi::CString;
use oqs_sys::sig as oqs_sig;

unsafe fn liboqs_sig_new(alg: &str) -> *mut oqs_sig::OQS_SIG {
    let c_alg = CString::new(alg).unwrap();
    oqs_sig::OQS_SIG_new(c_alg.as_ptr())
}

#[test]
fn ours_to_liboqs_shake_128f() {
    unsafe {
        let oqs = liboqs_sig_new("SLH_DSA_PURE_SHAKE_128F");
        assert!(!oqs.is_null(), "liboqs 0.15.0+ 필요");
        let oqs_ref = &*oqs;
        // 1. our keygen
        let seed = [0xC3u8; 48];  // 3*16
        let (sk, pk) = slh_keygen::<Shake, SlhDsaShake128f>(&seed);
        // 2. our sign
        let msg = b"liboqs interop";
        let our_sig = slh_sign::<Shake, SlhDsaShake128f>(msg, &sk, b"", None);
        // 3. liboqs verify with our pk + our sig
        let mut pk_bytes = pk.to_bytes();
        let our_sig_bytes = our_sig.to_bytes();
        let rc = (oqs_ref.verify.unwrap())(
            msg.as_ptr(), msg.len(),
            our_sig_bytes.as_ptr(), our_sig_bytes.len(),
            pk_bytes.as_mut_ptr(),
        );
        assert_eq!(rc, oqs_sys::common::OQS_STATUS_OQS_SUCCESS,
                   "liboqs 가 our sig 검증 실패 — wire format 불일치");
        oqs_sig::OQS_SIG_free(oqs);
    }
}

#[test]
fn liboqs_to_ours_shake_128f() {
    unsafe {
        let oqs = liboqs_sig_new("SLH_DSA_PURE_SHAKE_128F");
        let oqs_ref = &*oqs;
        let mut pk = vec![0u8; oqs_ref.length_public_key];
        let mut sk = vec![0u8; oqs_ref.length_secret_key];
        (oqs_ref.keypair.unwrap())(pk.as_mut_ptr(), sk.as_mut_ptr());
        let msg = b"liboqs interop reverse";
        let mut sig = vec![0u8; oqs_ref.length_signature];
        let mut sig_len: usize = 0;
        (oqs_ref.sign.unwrap())(
            sig.as_mut_ptr(), &mut sig_len,
            msg.as_ptr(), msg.len(),
            sk.as_ptr(),
        );
        sig.truncate(sig_len);
        let our_pk = PublicKey::<SlhDsaShake128f>::from_bytes(&pk).unwrap();
        let our_sig = Signature::<SlhDsaShake128f>::from_bytes(&sig).unwrap();
        assert!(slh_verify::<Shake, SlhDsaShake128f>(&our_pk, msg, b"", &our_sig),
                "our verifier rejects liboqs sig — wire format 불일치");
        oqs_sig::OQS_SIG_free(oqs);
    }
}
```

- [ ] **11.3** 매크로로 12 param × 2 방향 = 24 tests 일괄 생성. `SLH_DSA_PURE_*` string 표 (Section 1.4 의 algorithm name 표).
- [ ] **11.4** Pre-flight check: 첫 test 에서 `OQS_SIG_new` null 이면 graceful panic with "brew install liboqs 0.15.0+" 메시지 (CI 가 정확한 원인 알게).
- [ ] **11.5** Commit: `test(slh-dsa): liboqs 0.15.0 bidirectional interop, 12 params × 2 dirs`

### Phase 12 — Fuzz + sanity

- [x] **12.1** (2026-11-10 `bcaa26c` — cargo-fuzz 대신 stable 결정적 성질 테스트 `tests/fuzz_properties.rs`; nightly 설치 불가) `cargo-fuzz` target: random msg/seed → keygen → sign → verify(self) MUST PASS. random bit flip in sig → verify MUST FAIL.
- [x] **12.2** (2026-11-10 `a8ebf01`, `bcaa26c` — `tests/ct_smoke.rs`, 고정 키 vs 무작위 키 |t| < 1.2) Constant-time smoke (informational, not enforced): `dudect` 또는 `cycle counter` 로 sign() 의 secret-dependent branch 가 있는지 sweep.
- [x] **12.3** Commit: `test(slh-dsa): fuzz target + CT smoke harness`

---

## 5. 함정 (필독)

1. **FORS endianness** — `fors_msg_to_indices` 는 **big-endian bit accumulation**. round-3 reference C 의 `message_to_indices()` (little-endian) 를 보고 베끼면 KAT silent fail. ACVP 한 case 라도 동작하면 endianness 통과.

2. **ADRS type 5, 6** — `WOTS_PRF` (5) 와 `FORS_PRF` (6) 는 FIPS 205 신규. round-3 코드는 `WOTS_HASH` (0) 재사용. ⚠️ 일부 초기 reference 는 6/8 로 잘못 인용 — pq-code-package/slhdsa-c 기준 final 값 = 5, 6. Phase 4.2 / 6.2 에서 명시.

3. **SHA-2 변종의 compressed ADRS** — SHA-2 hash functions 의 ADRS 입력은 22 bytes (`layer || tree[8] || type[1] || keypair_or_tree[4] || chain_or_height[4] || hash_or_index[4]` 의 인코딩). SHAKE 변종 (32 bytes raw) 와 다름. Phase 3.5 에서 명시.

4. **n=24/32 SHA2 의 H/T_l/PRF_msg/H_msg = SHA-512** — n=16 는 SHA-256 만. Phase 3.5 의 분기 누락 시 192/256 SHA2 변종 6개 전체 KAT fail.

5. **`base_w` len2 = 3 (w=16)** — `len2 = floor(log2(len1*(w-1)) / log2(w)) + 1`. w=16 에서 모든 param 에서 3. hardcode 가능.

6. **keygen seed = 단일 3n RBG, sequential split** — NIST KAT 매칭 위해. 세 번의 독립 호출 NO.

7. **idx_tree, idx_leaf 추출의 LSB masking** — FIPS 205 §10.2. round-3 의 다른 추출 로직 따라하면 KAT fail.

8. **liboqs algorithm string 변경** — `OQS_SIG_alg_sphincs_*` (round-3) 는 liboqs 0.16 에서 제거. **0.15+ 에서 `SLH_DSA_PURE_*`** 만 사용. Phase 11.2 의 string 표.

9. **`oqs` Rust safe-wrapper 사용 금지** — 현재 0.11 = liboqs 0.13 lag. `oqs-sys` raw FFI + `LIBOQS_NO_VENDOR=1` 강제로 system brew 0.15.0 link.

10. **Implicit rejection in sig verify** — sig deserialize 실패 시 verify must return false silently. panic / early-return-error 금지 (side-channel + DoS surface).

---

## 6. 완료 기준 (2026-09-15 코드 기준 체크)

- [x] 12 parameter set × keygen/sign/verify roundtrip 통과 (`s` 6 은 `#[ignore]`, release 로 별도 실행)
- [x] 각 param 의 PK/SK/Sig byte size = FIPS 205 Table 2 명시값
- [ ] ACVP curated KAT 36 functions PASS → **실제 12 cases** (fast 6 × keyGen + sigGen). sigVer 미구현, `s` 변종 미포함
- [ ] liboqs 양방향 interop 24 tests PASS → **실제 12** (fast 6 × 2 dir). Rust binding 없이 raw `extern "C"` (oqs-sys 0.11 layout lag)
- [ ] `cargo clippy --all-features -- -D warnings` 클린 — 미확인 (CI clippy job 은 informational)
- [ ] `cargo doc --no-deps` 빌드 성공 — CI 에 포함, 미확인
- [ ] CSP zeroize: **`SecretKey` 타입 없음** (SK = `Vec<u8>`, caller 책임). 내부 임시 secret (WOTS+ `sk_i`, chain 중간값, FORS leaf secret) 은 zeroize 됨 (2026-09-15)

## 7. 향후 확장 (out-of-scope)

- HashSLH-DSA (pre-hash mode) — FIPS 205 신규 옵션이지만 12 base param 안정화 후
- AVX2 / NEON SIMD 가속 — pure scalar 로 KAT 통과 후
- KCMVP boundary 통합 — NCSC 가 SLH-DSA 등재 시 root crate 에 path dep 추가 + Engine API 노출

## 8. 참고 자료

- [FIPS 205 Final PDF](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.205.pdf) — normative
- [pqc-forum: planned changes (FORS endianness, ADRS)](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/88tuvtb7nN4)
- [pqc-forum: implementation findings (Saarinen)](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/n4J9zH0yo4Y)
- [NIST ACVP-Server (test vectors)](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files)
- [ACVP SLH-DSA JSON spec](https://pages.nist.gov/ACVP/draft-livelsberger-acvp-slh-dsa.html)
- [RustCrypto slh-dsa](https://github.com/RustCrypto/signatures/tree/master/slh-dsa) — reference (unaudited)
- [liboqs SLH-DSA algorithm page](https://openquantumsafe.org/liboqs/algorithms/sig/slh-dsa.html)
- [sphincs/sphincsplus reference C](https://github.com/sphincs/sphincsplus) — round-3, FORS endianness 다름 (주의)
