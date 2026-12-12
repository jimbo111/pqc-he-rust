# Cross-Test Harness — liboqs / SEAL / OpenFHE 외부 oracle 통합

**상태 (2026-12-12 갱신):** ACVP + liboqs (raw FFI, 12 변종 × 2 방향) + SEAL 4.3.2 (`bfv/build.rs` 가 C++ shim 을 컴파일해 `libseal-4.3.a` 를 static link, `bfv/tests/cross_check_seal.rs`) 활성 · OpenFHE 미착수 · CI job 은 `.github/workflows/ci.yml` (unit, clippy, msrv, liboqs-interop, seal-interop). `cross-test-harness` crate 는 hex / LCG / dudect helper 와 ACVP JSON loader (feature `acvp`) 를 담는다. **아래 본문은 2026-09-15 시점의 계획 문서이며 일부가 현재 코드와 다르다** (예: SEAL 은 `SEAL_BUILD_SEAL_C` 없이 C++ 라이브러리를 직접 link 한다 — 빌드 옵션은 `ci.yml` 의 seal-interop job 참조).

**Goal:** Track 1 (SLH-DSA) 와 Track 2 (BFV) 가 공유하는 cross-validation 인프라. 외부 오픈소스 라이브러리와 byte-exact (서명) / black-box equivalent (FHE) 검증을 자동화.

본 문서는 두 track 의 `tests/cross_check_*.rs` 들이 의존하는 공통 사항 — system library 설치, feature flag 컨벤션, FFI 패턴, CI matrix — 을 한 곳에 모은다. **Track 별 test 코드는 본 문서가 아니라 각 crate 의 `tests/` 디렉토리에 존재**.

---

## 1. 외부 oracle 매트릭스

| Library | 버전 (2026-05) | 설치 방법 | License | Track | Wire format |
|---|---|---|---|---|---|
| liboqs | 0.15.0 | `brew install liboqs` | MIT | Track 1 (SLH-DSA) | NIST FIPS 205 byte format |
| RustCrypto `slh-dsa` | 0.1.x | 계획만 — **사용하지 않음** (dev-dependency 에 없다) | Apache-2.0 | Track 1 (보조) | 동일 |
| Microsoft SEAL | 4.3.2 | source + `SEAL_BUILD_SEAL_C=ON` | MIT | Track 2 (BFV) | raw coefficient I/O |
| OpenFHE | 1.5.1 | source (brew formula 없음) | BSD-2 | Track 2 (stretch) | raw coefficient I/O via cxx shim |

**현 단계 권장 우선순위**: liboqs (Track 1) → SEAL (Track 2) → OpenFHE (stretch). NIST ACVP curated JSON KAT 은 dep-free (`serde_json` 만) 이므로 셋과 별개로 무조건 추가.

---

## 2. liboqs (Track 1)

> **2026-11-10 실측 (`b681ca0`)**: Linux 에서 liboqs 0.15.0 을 `-DOQS_BUILD_ONLY_LIB=ON -DBUILD_SHARED_LIBS=OFF
> -DOQS_USE_OPENSSL=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=ON` 으로 빌드 → `LIBOQS_PREFIX=<prefix>` 로 `slh-dsa/build.rs`
> (whole-archive static link) 그대로 동작. 12 변종 × 2 방향 = 24 test 녹색.

### 2.1 설치 (macOS)

```bash
brew install liboqs               # formula 이름은 "liboqs" (not "oqs")
# 의존: openssl@3, cmake, ninja, doxygen (자동)

# 헤더/라이브러리 위치
$(brew --prefix liboqs)/include/oqs/oqs.h
$(brew --prefix liboqs)/lib/liboqs.dylib

# Apple Silicon: /opt/homebrew/opt/liboqs
# Intel:        /usr/local/opt/liboqs
```

### 2.2 ⚠️ Rust 바인딩 버전 lag

- `oqs` (safe-wrapper) 0.11 = liboqs **0.13.0** lag. `Algorithm::SlhDsaSha2_128f` enum 미노출.
- `oqs-sys` (raw FFI) 0.11 도 0.13 헤더 generate. 하지만 system library link 시 0.15.0 의 새 symbol (`OQS_SIG_alg_slh_dsa_*` strings) 사용 가능.
- **결론**: `oqs-sys` + `CString::new("SLH_DSA_PURE_SHAKE_128F")` 패턴 사용. enum 우회.

> **구현 결과 (2026-09-15)**: `oqs-sys` 도 쓰지 않는다. 0.11 이 생성하는 `OQS_SIG` 는 liboqs 0.13 layout 이라 0.12+ 의 `sig_with_ctx_support` 필드가 빠져 `length_*` offset 이 어긋난다. `slh-dsa/tests/cross_check_liboqs.rs` 가 `OQS_init / OQS_SIG_alg_count / OQS_SIG_new / OQS_SIG_free / OQS_SIG_keypair / OQS_SIG_sign / OQS_SIG_verify` 를 직접 `extern "C"` 선언하고 `OqsSig` prefix struct 를 0.12–0.15 `sig.h` 와 동일하게 정의. link 는 `slh-dsa/build.rs` (`LIBOQS_PREFIX` 또는 macOS brew; static archive 는 `-force_load` / `--whole-archive` 필수 — liboqs 의 알고리즘 registry 가 static constructor 라 dead-strip 되면 `OQS_SIG_new` 가 NULL).

### 2.3 build.rs 패턴

```rust
// crypto-module-extra/slh-dsa/build.rs
fn main() {
    if std::env::var("CARGO_FEATURE_LIBOQS_INTEROP").is_ok() {
        // system liboqs 강제 (vendored 우회)
        println!("cargo:rustc-env=LIBOQS_NO_VENDOR=1");
        let prefix = brew_prefix("liboqs");
        println!("cargo:rustc-link-search={prefix}/lib");
        println!("cargo:rustc-link-lib=oqs");
        println!("cargo:rustc-link-arg=-Wl,-rpath,{prefix}/lib");
    }
}

fn brew_prefix(pkg: &str) -> String {
    String::from_utf8(
        std::process::Command::new("brew")
            .args(["--prefix", pkg]).output().unwrap().stdout
    ).unwrap().trim().to_string()
}
```

### 2.4 Algorithm strings — FIPS 205 final

| Level | SHA2-f | SHA2-s | SHAKE-f | SHAKE-s |
|---|---|---|---|---|
| 128 | `SLH_DSA_PURE_SHA2_128F` | `SLH_DSA_PURE_SHA2_128S` | `SLH_DSA_PURE_SHAKE_128F` | `SLH_DSA_PURE_SHAKE_128S` |
| 192 | `SLH_DSA_PURE_SHA2_192F` | `SLH_DSA_PURE_SHA2_192S` | `SLH_DSA_PURE_SHAKE_192F` | `SLH_DSA_PURE_SHAKE_192S` |
| 256 | `SLH_DSA_PURE_SHA2_256F` | `SLH_DSA_PURE_SHA2_256S` | `SLH_DSA_PURE_SHAKE_256F` | `SLH_DSA_PURE_SHAKE_256S` |

> ⚠️ liboqs 0.16 부터 `OQS_SIG_alg_sphincs_*` (round-3) 제거 예정. **새 코드는 `SLH_DSA_PURE_*` 만 사용.**

### 2.5 FFI 사용 패턴 (raw oqs-sys)

```rust
#![cfg(feature = "liboqs-interop")]

use std::ffi::CString;
use oqs_sys::sig as oqs_sig;
use oqs_sys::common::OQS_STATUS_OQS_SUCCESS;

pub unsafe fn liboqs_sig_new(alg: &str) -> *mut oqs_sig::OQS_SIG {
    let c_alg = CString::new(alg).expect("alg name has no nulls");
    let ptr = oqs_sig::OQS_SIG_new(c_alg.as_ptr());
    if ptr.is_null() {
        panic!("liboqs OQS_SIG_new(\"{alg}\") returned NULL — \
                check `brew install liboqs` ≥ 0.15.0");
    }
    ptr
}

pub unsafe fn drop_oqs_sig(ptr: *mut oqs_sig::OQS_SIG) {
    oqs_sig::OQS_SIG_free(ptr);
}
```

Test 코드 패턴은 [`track-1-slh-dsa.md` Phase 11](./track-1-slh-dsa.md#phase-11--liboqs-cross-check) 참조.

---

## 3. Microsoft SEAL (Track 2)

> **2026-11-10 실제 구현 (`b0b79d3`) — 아래 원 계획과 다른 점**:
> - SEAL C API (`SEAL_BUILD_SEAL_C`) 대신 **C++ API 를 직접** 쓰는 shim (`bfv/c_shims/seal_shim.{h,cpp}`).
> - SEAL 빌드: `-DSEAL_BUILD_DEPS=OFF -DSEAL_USE_MSGSL=OFF -DSEAL_USE_ZLIB=OFF -DSEAL_USE_ZSTD=OFF -DBUILD_SHARED_LIBS=OFF
>   -DCMAKE_POSITION_INDEPENDENT_CODE=ON` (네트워크 의존성 0, static). env 이름은 **`SEAL_PREFIX`** (install prefix).
> - 교환 형식: data level (마지막 special prime 제외) 의 계수 도메인 RNS residue — SEAL BFV 암호문 내부 배치 그대로.
> - 실행: `SEAL_PREFIX=<prefix> cargo test -p bfv --release --features seal-interop --test cross_check_seal` (5 test).
>   CI job `seal-interop` 이 같은 절차.

> **현 상태 (2026-09-15)**: `bfv/c_shims/seal_shim.{h,cpp}` 는 API 골격만 — `HAVE_SEAL` 분기 안의 4 함수(`seal_keypair_export / encrypt_raw / decrypt_raw / hom_mul_raw`)가 전부 `return -1` (NOT_IMPLEMENTED). `bfv/build.rs` 자체가 없어 shim 은 컴파일되지 않고, `cargo test -p bfv --features seal-interop` 은 placeholder test 1개만 돈다. 아래 §3.1–3.5 는 여전히 유효한 **활성화 계획**이며, 선행 조건은 HPS HomMul (SEAL-scale 파라미터에서 우리 HomMul 이 돌아야 시나리오 3/4 가능).

### 3.1 ⚠️ brew formula 한계

`brew install seal` (formula 이름은 "seal", "microsoft-seal" 아님) 은 가능하지만 **`SEAL_BUILD_SEAL_C` 옵션 꺼진 상태로 설치**. C ABI 가 없으므로 Rust 에서 직접 호출 불가.

→ **From-source 빌드 필수**:

```bash
# prereq
brew install cmake

# build + install to $HOME/.local
git clone https://github.com/microsoft/SEAL && cd SEAL
git checkout v4.3.2
cmake -S . -B build \
  -DSEAL_BUILD_SEAL_C=ON \
  -DSEAL_BUILD_STATIC_SEAL_C=OFF \
  -DSEAL_USE_INTRIN=ON \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX=$HOME/.local
cmake --build build -j$(sysctl -n hw.logicalcpu)
cmake --install build

# 검증
ls $HOME/.local/lib/libseal-4.3*
ls $HOME/.local/include/SEAL-4.3/seal/c/
```

설치 결과 (Apple Silicon 기준):
- 헤더: `$HOME/.local/include/SEAL-4.3/seal/{seal.h, c/...}`
- 라이브러리: `$HOME/.local/lib/libseal-4.3.dylib`, `libsealc-4.3.dylib`

### 3.2 SEAL_C API 접근

SEAL 의 `native/src/c/` 디렉토리는 **공식 `extern "C"` ABI** (원래 .NET wrapper 목적이지만 stable). 헤더 목록:

```
$HOME/.local/include/SEAL-4.3/seal/c/
├── batchencoder.h
├── ciphertext.h
├── context.h
├── decryptor.h
├── encryptor.h
├── evaluator.h
├── keygenerator.h
├── plaintext.h
├── publickey.h
├── secretkey.h
└── encryptionparams.h
```

각 함수 prototype 예시 (`encryptor.h`):

```c
HRESULT Encryptor_Create(void *context, void *public_key, void *secret_key, void **encryptor);
HRESULT Encryptor_EncryptZero(void *encryptor, void *parms_id, void *destination, void *pool);
HRESULT Encryptor_Encrypt(void *encryptor, void *plaintext, void *destination, void *pool);
```

### 3.3 ⚠️ SEAL_C 접근의 현실

SEAL_C 는 opaque void* handle + HRESULT return — Rust 에서 직접 쓰기 까다로움. **현실적 선택지**:

#### A. 작은 wrapper shim 손작성 (권장)

`bfv/c_shims/seal_shim.cpp` 에 우리가 필요한 6 가지 동작만 노출:

```cpp
// seal_shim.cpp
#include "seal/seal.h"
#include <cstdint>
#include <cstring>
using namespace seal;

extern "C" {

struct SealHandle {
    EncryptionParameters parms;
    SEALContext* context;
    KeyGenerator* keygen;
    PublicKey pk;
    SecretKey sk;
    // ...
};

// 1) Context 생성: n, q primes, t
SealHandle* seal_init(uint32_t n, const uint64_t* q_primes, size_t q_len, uint64_t t) {
    auto* h = new SealHandle{ EncryptionParameters(scheme_type::bfv), nullptr, nullptr, {}, {} };
    h->parms.set_poly_modulus_degree(n);
    std::vector<Modulus> mods(q_len);
    for (size_t i = 0; i < q_len; ++i) mods[i] = Modulus(q_primes[i]);
    h->parms.set_coeff_modulus(mods);
    h->parms.set_plain_modulus(t);
    h->context = new SEALContext(h->parms);
    h->keygen = new KeyGenerator(*h->context);
    h->keygen->create_public_key(h->pk);
    h->sk = h->keygen->secret_key();
    return h;
}

// 2) sk/pk coefficient 추출 (NTT-domain → coeff-domain 변환 포함)
void seal_export_keys(SealHandle* h, uint64_t* sk_out, uint64_t* pkb_out, uint64_t* pka_out);

// 3) raw plaintext coefficients 로부터 ciphertext 생성
void seal_encrypt_raw(SealHandle* h, const uint64_t* m_coeffs, uint64_t* ct0_out, uint64_t* ct1_out);

// 4) raw ciphertext coefficients 로부터 plaintext decrypt
void seal_decrypt_raw(SealHandle* h, const uint64_t* ct0, const uint64_t* ct1, uint64_t* m_out);

// 5) HomAdd / HomMul on raw coefficients (cross-check ops)
void seal_hom_mul_raw(SealHandle* h, const uint64_t* a0, const uint64_t* a1, const uint64_t* b0, const uint64_t* b1, uint64_t* out0, uint64_t* out1, uint64_t* out2);

// 6) 해제
void seal_destroy(SealHandle* h);

}  // extern "C"
```

이 shim 은 **우리 Rust BFV 와 같은 parameter 로 SEAL 을 구성**하므로 black-box equivalence 검증 가능.

#### B. `cxx` crate 사용 (대안)

`cxx` 가 C++ class hierarchy 를 더 ergonomic 하게 노출. 하지만 BFV cross-test 만을 위해서는 overkill — 6개 함수면 충분.

#### C. `seal_fhe` crate 사용 (비권장)

기존 Rust→SEAL wrapper 가 있지만 unmaintained + version-bound + 우리가 원하는 raw coefficient I/O 없음. 사용 X.

### 3.4 Rust build.rs (SEAL feature)

```rust
// bfv/build.rs
fn main() {
    if std::env::var("CARGO_FEATURE_SEAL_INTEROP").is_ok() {
        let seal_prefix = std::env::var("SEAL_DIR")
            .unwrap_or_else(|_| format!("{}/.local", std::env::var("HOME").unwrap()));
        let include = format!("{seal_prefix}/include/SEAL-4.3");
        let lib = format!("{seal_prefix}/lib");

        cc::Build::new()
            .cpp(true)
            .flag("-std=c++17")
            .flag("-O2")
            .file("c_shims/seal_shim.cpp")
            .include(&include)
            .compile("seal_shim");

        println!("cargo:rustc-link-search={lib}");
        println!("cargo:rustc-link-lib=seal-4.3");
        println!("cargo:rustc-link-arg=-Wl,-rpath,{lib}");

        // bindgen for shim header (선택, 수동 declare 도 가능)
        let bindings = bindgen::Builder::default()
            .header("c_shims/seal_shim.h")
            .clang_arg(format!("-I{include}"))
            .generate()
            .expect("bindgen seal_shim");
        bindings.write_to_file(format!("{}/seal_shim.rs", std::env::var("OUT_DIR").unwrap())).unwrap();
    }
}
```

### 3.5 Cross-test 시나리오 (4가지)

| # | Setup | 검증 |
|---|---|---|
| 1 | SEAL keygen + SEAL encrypt → our decrypt | wire format 호환 (SEAL → Rust 단방향) |
| 2 | SEAL keygen + our encrypt → SEAL decrypt | Rust → SEAL 단방향 |
| 3 | our keygen + our encrypt → SEAL HomMul → our decrypt | HomMul correctness |
| 4 | (depth-2) our encrypt → our HomMul → our relin → SEAL decrypt → assert | end-to-end |

> SEAL ciphertext serialization 은 절대 시도 X. shim 의 raw coefficient I/O 로만.

---

## 4. OpenFHE (Track 2 stretch)

### 4.1 ⚠️ brew formula 없음

source build 만 가능:

```bash
brew install cmake libomp autoconf
git clone https://github.com/openfheorg/openfhe-development
cd openfhe-development && git checkout v1.5.1
mkdir build && cd build
cmake .. -DCMAKE_INSTALL_PREFIX=$HOME/.local -DWITH_OPENMP=ON
make -j$(sysctl -n hw.logicalcpu) && make install
```

### 4.2 C++ only — `cxx` crate 권장

OpenFHE 는 stable C API 없음. 두 가지 길:

- **`cxx` crate** — `[cxx::bridge]` 매크로로 C++ class 일부 노출. 학습 곡선 있음.
- **손작성 `extern "C"` shim** — SEAL 방식 동일. BFV 만 다루면 6 함수면 됨.

후자 권장 — 우리 cross-test 표면이 작음.

### 4.3 사용 시점

- Stretch goal. SEAL cross-test 4 시나리오 GREEN 이후 추가.
- Linux Docker container (e.g. `ghcr.io/openfheorg/openfhe-development`) 가 더 안정 — macOS 빌드 fragility.
- CI 에서 별도 job 으로 분리 (macOS matrix 차단 회피).

---

## 5. NIST ACVP curated KAT (dep-free)

SLH-DSA 만. liboqs/SEAL 과 무관하게 항상 실행.

### 5.1 Vector 출처

```
https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files
├── SLH-DSA-keyGen-FIPS205/
│   ├── prompt.json           (input: skSeed, skPrf, pkSeed)
│   └── expectedResults.json  (output: sk, pk)
├── SLH-DSA-sigGen-FIPS205/
└── SLH-DSA-sigVer-FIPS205/
```

### 5.2 Curated subset 선택 기준

원본 prompt.json 은 param 당 25-50 case → 12 param × 3 ops × 50 = 1800 case = 수십 MB. Repo 에는 **param 당 2 case = 72 records ~250 KB** 만 commit. 선택 기준:
- 각 param 의 첫 case (tcId 가장 작은)
- 큰 message length case 1개 (edge case)

### 5.3 파일 위치

```
slh-dsa/tests/vectors/
├── SLH-DSA-keyGen-curated.json
├── SLH-DSA-sigGen-curated.json
└── SLH-DSA-sigVer-curated.json
```

각 ≤ 100 KB. `include_str!()` 로 임베드. `serde_json` 으로 파싱.

### 5.4 Test 구조 — Track 1 의 Phase 10 참조

---

## 6. Feature flag 컨벤션 (전 crate 공통)

| Feature | Crate | 의미 |
|---|---|---|
| `nist-acvp` | slh-dsa | NIST ACVP curated JSON KAT |
| `liboqs-interop` | slh-dsa | liboqs 0.15.0 bidirectional FFI |
| `seal-interop` | bfv | SEAL 4.3.2 black-box cross-check |
| `openfhe-interop` | bfv (future) | OpenFHE 1.5.1 (stretch) |
| `all-cross-checks` | slh-dsa, bfv | 위 모든 oracle |

⚠️ **Default features 는 무조건 빈 set**. system library 없는 빌드 환경에서도 `cargo build` / `cargo test` 가 GREEN. CI 만 각 oracle 별 job 으로 분리해서 실행.

---

## 7. CI matrix (GitHub Actions 권장)

> **현 상태**: `.github/workflows/ci.yml` 에 `unit` (ubuntu, `cargo test --workspace --release` + `cargo doc`), `nist-acvp`, `clippy` (continue-on-error) 만 존재. 아래 liboqs / seal / openfhe job 은 system lib 필요 — 미추가. Linux 에서 liboqs job 을 추가할 땐 `LIBOQS_PREFIX` env 로 build.rs 에 prefix 전달.

```yaml
name: cross-checks
on: [push, pull_request]

jobs:
  unit:
    runs-on: macos-14
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo test --workspace --lib   # 외부 dep 없는 모든 unit test

  nist-acvp:
    runs-on: macos-14
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo test -p slh-dsa --features nist-acvp

  liboqs:
    runs-on: macos-14
    steps:
      - uses: actions/checkout@v4
      - run: brew install liboqs
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo test -p slh-dsa --features liboqs-interop
        env:
          LIBOQS_NO_VENDOR: "1"

  seal:
    runs-on: macos-14
    steps:
      - uses: actions/checkout@v4
      - name: Build SEAL with SEAL_C
        run: |
          git clone --depth 1 --branch v4.3.2 https://github.com/microsoft/SEAL
          cd SEAL
          cmake -S . -B build -DSEAL_BUILD_SEAL_C=ON -DCMAKE_INSTALL_PREFIX=$HOME/.local
          cmake --build build -j$(sysctl -n hw.logicalcpu)
          cmake --install build
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo test -p bfv --features seal-interop
        env:
          SEAL_DIR: ${{ runner.workspace }}/.local

  openfhe:
    runs-on: ubuntu-22.04   # Linux 별도 job (macOS 빌드 fragility 회피)
    container: ghcr.io/openfheorg/openfhe-development:latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo test -p bfv --features openfhe-interop
```

---

## 8. 함정 (cross-test 특유)

1. **`oqs` Rust safe-wrapper 사용 시도** — 현재 0.11 = liboqs 0.13 lag. SLH-DSA enum 미노출. **`oqs-sys` raw FFI 만** 사용.

2. **liboqs algorithm string 오타** — `SLH_DSA_PURE_SHAKE_128F` (대소문자 ALL CAPS), `OQS_SIG_alg_*` C macro 와 다름. `OQS_SIG_new` 가 NULL 반환 시 즉시 panic + 명확 메시지.

3. **SEAL brew formula 의 `SEAL_C` 없음** — 무조건 from-source. brew SEAL 로 cross-test 시도하면 link error.

4. **SEAL serialization version-locked** — 4.1 ↔ 4.3 ciphertext 호환 안됨. shim 의 raw coefficient I/O 만 사용.

5. **macOS dylib rpath** — `cargo:rustc-link-arg=-Wl,-rpath,...` 빠뜨리면 runtime "library not loaded" error. `DYLD_LIBRARY_PATH` 는 SIP 차단 → rpath 가 정답.

6. **OpenFHE macOS source build fragility** — libomp + Apple clang 충돌 흔함. Linux Docker 가 더 안정. macOS 에서 시간 낭비 X — Linux job 으로 격리.

7. **FFI 오버헤드가 CT-timing test 흔듬** — cross-test 는 **functional correctness only**. timing/CT 검증은 in-process pure-Rust 로 별도.

8. **`SEAL_C` HRESULT 무시** — 모든 SEAL_C 함수는 HRESULT 반환. shim 에서 ≠ 0 이면 panic with detail.

9. **Random seed 일관성** — SEAL `KeyGenerator` 는 default 로 `random_device` 사용. shim 이 seed 받는 API 추가 (또는 사전 sk/pk import API).

---

## 9. 참고

- [liboqs Homebrew formula](https://formulae.brew.sh/formula/liboqs)
- [liboqs RELEASE.md](https://github.com/open-quantum-safe/liboqs/blob/main/RELEASE.md) — 0.15.0 changelog, 0.16 deprecations
- [liboqs SLH-DSA page](https://openquantumsafe.org/liboqs/algorithms/sig/slh-dsa.html)
- [liboqs sig.h](https://github.com/open-quantum-safe/liboqs/blob/main/src/sig/sig.h) — `OQS_SIG_alg_*` 상수
- [liboqs-rust GitHub](https://github.com/open-quantum-safe/liboqs-rust) — 0.11 lag 이슈
- [Microsoft SEAL CMake options](https://github.com/microsoft/SEAL#building-microsoft-seal-manually) — `SEAL_BUILD_SEAL_C` 등
- [SEAL_C headers](https://github.com/microsoft/SEAL/tree/main/native/src/seal/c) — extern C API
- [OpenFHE macOS install](https://openfhe-development.readthedocs.io/en/latest/sphinx_rsts/intro/installation/macos.html)
- [fairmath/openfhe-rs](https://github.com/fairmath/openfhe-rs) — WIP Rust wrapper
- [NIST ACVP-Server JSON vectors](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files)
- [Cargo dylib rpath issue](https://github.com/rust-lang/cargo/issues/3366)
