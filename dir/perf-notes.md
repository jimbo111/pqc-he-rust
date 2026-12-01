# BFV 성능 메모 (2026-12-01, wave 3 — bfv 내부 최적화)

기준 = 커밋 `37b3377` (wave 2c merge), 대상 = 그 위의 PERF-3/4/5/8/9 + REF-11…17 커밋.
모든 연산의 출력은 기준과 **bit-exact** (같은 seed 의 키 · 암호문 · 곱 · 복호 결과를 hash 로 대조) 이고,
SEAL 4.3.2 cross-check 14/14 통과.

## 측정 방법

- 같은 process 안에서 기준 crate 와 새 crate 를 번갈아 실행 (A/B), 각 `Instant` 중앙값 → 3–5 회 반복 중 최솟값.
- 공유 4-core 머신 (다른 작업 동시 실행) — **절대값은 ±10–20 % 흔들린다. 비율을 볼 것.** 같은 코드끼리의 A/B 도
  HomMul 에서 ≈ 1.1× 차이가 난 적이 있다 (할당 / 배치 효과로 추정).
- 파라미터: uniform ternary, CBD η = 21, t = 65537.
  - `n=4096 k=2`: SEAL `BFVDefault(4096)` (`from_coeff_modulus` — data 2 prime 72 bit + special 37 bit).
  - `n=4096 k=3`: 같은 3 prime 전부 data + 자동 61-bit special prime.
  - `n=8192 k=4`: SEAL `BFVDefault(8192)` (data 4 prime 174 bit + special 44 bit).
  - single-prime: n = 1024, q = 50 bit, t = 257.

## 결과 (µs, 기준 → 새 코드)

| 연산 | n=4096 k=2 | n=4096 k=3 | n=8192 k=4 |
|---|---|---|---|
| keygen | 515 → 496 (1.04×) | 712 → 671 (1.06×) | 1978 → 1853 (1.07×) |
| keygen_relin | 1351 → 1271 (1.06×) | 2494 → 2335 (1.07×) | 8659 → 7939 (1.09×) |
| keygen_galois (원소 1 개) | 1148 → 1109 (1.04×) | 2383 → 2269 (1.05×) | 7125 → 6710 (1.06×) |
| encrypt | 697 → 523 (1.33×) | 926 → 668 (1.39×) | 2372 → 1468 (1.62×) |
| decrypt | 213 → 140 (1.52×) | 280 → 203 (1.38×) | 645 → 479 (1.35×) |
| hom_mul (HPS) | 2748 → 2290 (1.20×) | 4141 → 3482 (1.19×) | 10043 → 8259 (1.22×) |
| relinearize | 960 → 775 (1.24×) | 1697 → 1262 (1.35×) | 5487 → 3906 (1.40×) |
| apply_galois (회전) | 1333 → 805 (1.66×) | 2210 → 1324 (1.67×) | 7194 → 4450 (1.62×) |
| mod_switch | 206 → 171 (1.20×) | 362 → 301 (1.20×) | 1169 → 745 (1.57×) |
| next_level_params | 453 → 10 (45×) | 485 → 17 (28×) | 1152 → 28 (41×) |
| hom_add | 24 → 24 | 37 → 38 | 89 → 92 |
| invariant_noise_budget | 505 → 446 (1.13×) | 757 → 607 (1.25×) | 1671 → 1520 (1.10×) |

| single-prime (n = 1024) | 기준 → 새 코드 |
|---|---|
| keygen | 59 → 57 |
| encrypt | 86 → 74 (1.16×) |
| **decrypt** | **25.4 → 18.6 (1.36×)** — 상수 시간화 (BFV-9) 이전의 ≈ 21 µs 보다 빠름 |
| hom_mul | 437 → 352 (1.24×) |
| relinearize (base 2^16) | 76 → 76 (손대지 않음) |

## 무엇이 바뀌었나

| 항목 | 내용 |
|---|---|
| PERF-3 key switching | 대상 modulus 를 바깥 loop 로: `Σ d_i·key_i` 를 u128 에 지연 누적 (15 항마다 접음) 후 Barrett 1 회; `i == j` digit 은 입력 NTT 행을 그대로 써서 NTT l 회 생략; ModDown 은 `divide_round_by_prime` (mod switch 와 공유 — Shoup reduce + mask + Shoup `·p⁻¹`, `%` 와 50/50 분기 제거) |
| PERF-4 Galois | σ_g 를 NTT 도메인 permutation 으로 (`NTT(a(X^g))[i] = NTT(a)[br((g·(2·br(i)+1) mod 2N − 1)/2)]`). 표는 `GaloisKeys` 에 원소별로 cache. 다항식당 INTT/NTT 2k 회 제거 |
| PERF-5 HPS | `t·` / `−Q⁻¹·` 곱을 `BaseConverter::with_scales` 로 변환에 접음 (pass 2 개 제거); tensor 교차항을 u128 합 + Barrett 1 회; Q 행 복사 제거; prime 별 tensor → INTT; 제곱 (`hom_mul(ct, ct)`) 은 확장 1 회 |
| PERF-8 encrypt / decrypt | encrypt: `e1 + Δ·m` 을 계수 도메인에서 더해 NTT 1 회 (prime 당 4 → 3), 평문의 `% q` 제거 (Shoup). decrypt: Horner phase (s 사본 · 항별 임시 다항식 없음), `decrypt_scale` 은 변환 1 회 |
| PERF-9 level | 하위 level params 가 상위 level 의 NTT table (data / special / HPS 보조) 을 `Arc` 로 공유, 보조 소수 탐색도 상속 |
| REF-13 (kernel) | keygen / encrypt / phase 의 prime 별 loop 를 `bfv::kernel` 한 곳에 — single-prime 과 RNS 가 같은 코드 |

## 남은 것 / 하지 않은 것

- keygen 류는 uniform / CBD 표본 추출 (ChaCha20) 이 지배한다 — RNG 소비 순서를 바꾸면 고정 seed 재현성이 깨져 손대지 않았다.
- HomMul (k = 2) 은 NTT 34 회 (추정 ≈ 55 %) + base conversion 10 회 (추정 ≈ 25 %) — HPS 구조상 필요한 횟수다 (횟수 × 단품 시간으로 어림). 더 줄이려면
  NTT 자체 (SIMD) 나 BEHZ 계열로의 변경이 필요.
- single-prime relin (base 2^w gadget) 은 별개 알고리즘이라 그대로.

---

# SLH-DSA SHAKE 성능 메모 (2026-12-01 — 4-way batched Keccak, "알려진 gap" 5)

기준 = 커밋 `3626a34` (scalar `keccak::f1600` 위 직접 sponge + chain lane template), 대상 = `5104c14`.
출력은 기준과 **byte 단위로 같다**: ACVP (keyGen / sigGen / sigVer), liboqs 0.15 양방향 24/24, s 변종 6 개,
`perf_shake` 의 output digest (키 + 서명의 FNV fold) 가 기준 binary 와 일치.

## 측정 방법

- `slh-dsa/tests/perf_shake.rs` (`cargo test -p slh-dsa --release --test perf_shake -- --ignored --nocapture`,
  128s 는 `PERF_SHAKE_S=1`). `sign` = `hazmat::slh_sign_internal` (deterministic, 자체 검증 없음) — 타입 API
  `SigningKey::sign` 은 여기에 verify 1 회가 더해진다.
- 기준 commit 과 새 commit 의 테스트 binary 를 각각 빌드해 **번갈아 3 회씩** 실행 (base, new, base, new, …),
  각 실행은 연산별 중앙값 (128f 21 회, 192f 15 회, 256f 11 회, 128s 3 회) → 3 회 실행의 중앙값을 표에 적었다.
  (같은 process A/B 는 아니다 — 기준 코드가 crate 안에 남아 있지 않다.)
- AVX-512 Xeon 2.1 GHz, 공유 4-core 머신 (다른 작업 동시 실행, load 1.5–2.7) — **절대값은 ±10 % 흔들린다.
  비율을 볼 것.**
- target 3 가지: 기본 (x86-64 baseline = SSE2), `RUSTFLAGS="-C target-cpu=x86-64-v3"` (AVX2),
  `x86-64-v4` (AVX-512VL; `native` 도 이 머신에서는 같다).

## permutation 단품 (ns / state, 무작위 아닌 고정 state 2 만 회 × 15 의 중앙값)

| target | scalar `keccak::f1600` | 4-way (`hash/keccak_x4.rs`) | 비 |
|---|---|---|---|
| 기본 (SSE2) | 405 | 283 | 1.43× |
| x86-64-v3 (AVX2) | 305 | 160 | 1.9× |
| x86-64-v4 (AVX-512VL) | 860 (LLVM 이 scalar 를 512-bit 로 잘못 벡터화 — PERF-10) | 72 | 12× |

생성 코드 (asm 확인, `cargo rustc -p slh-dsa --release --lib -- --emit asm` 의 `f1600_x4`): 기본 = `pxor` 152 /
`pandn` 50 / `psllq`+`psrlq`+`por` (회전), 128-bit × 2 반복; v3 = 같은 연산의 `ymm` 판 × 1; v4 = `vprolq` 58 /
`vpternlogq` 70. scalar 명령 (`rolq` 등) 은 없다. frame: 184 / 1384 / 520 bytes (spill — `scrub_stack` 2 KiB 로 덮음).

같은 일을 하는 다른 모양은 **벡터화되지 않는다** (실측): lane 연산 helper (`xor(a, b)`, `rot(a, n)`) 조합은
SLP 가 회전을 scalar 로 꺼내 665–770 ns / state (scalar 보다 1.7× 느림), `W = 2` 는 440 ns, `W = 8` 은 `W = 4` 와 같거나 느리다.

## 결과 (ms, 기준 → 새 코드)

| | 128f keygen | 128f sign | 128f verify | 192f sign | 192f verify | 256f sign | 256f verify | 128s sign | 128s verify |
|---|---|---|---|---|---|---|---|---|---|
| 기본 | 1.81 → 1.32 (1.37×) | 42.9 → 31.3 (1.37×) | 2.58 → 1.93 (1.33×) | 68.8 → 50.7 (1.36×) | 3.62 → 2.67 (1.35×) | 143.5 → 105.4 (1.36×) | 3.76 → 2.80 (1.34×) | 898 → 665 (1.35×) | 0.86 → 0.69 (1.26×) |
| x86-64-v3 | 1.44 → 0.78 (1.84×) | 33.9 → 20.3 (1.67×) | 2.07 → 1.19 (1.73×) | 54.7 → 31.3 (1.75×) | 2.93 → 1.63 (1.80×) | 115.2 → 64.0 (1.80×) | 3.00 → 1.75 (1.72×) | 712 → 396 (1.80×) | 0.71 → 0.53 (1.35×) |
| x86-64-v4 | 3.89 → 0.44 (8.9×) | 92.2 → 13.9 (6.6×) | 5.56 → 1.08 (5.1×) | 147.8 → 24.9 (5.9×) | 7.78 → 1.44 (5.4×) | 303.4 → 53.5 (5.7×) | 8.02 → 1.58 (5.1×) | 1923 → 272 (7.1×) | 1.88 → 0.45 (4.2×) |

keygen (192f / 256f / 128s): 기본 2.62 → 1.89, 7.01 → 4.94, 118.8 → 85.8; v3 2.12 → 1.26, 5.49 → 3.08, 93.6 → 49.9;
v4 5.69 → 0.75, 14.7 → 1.69, 257 → 29.1.

대조군 (SHA-2, `PERF_SHAKE_SHA2=1`, 기본 target, 번갈아 3 회): SHA2-128f sign 7.6 → 7.6 ms, SHA2-256f sign 41.4 → 31.7 ms
(기준 3 회 = 41.8 / 41.4 / 32.1, 새 코드 3 회 = 31.5 / 40.8 / 31.7 — 머신 부하에 따른 흔들림이고 차이가 아니다). 출력 digest 동일.

dudect (`ct_smoke`, 새 코드, 기본 target): SHAKE-128f sign max|t| = 1.16 (양성 대조 24.5), SHA2-128f 3.38 (양성 대조 38.1).

## 무엇이 바뀌었나

| 항목 | 내용 |
|---|---|
| `hash/keccak_x4.rs` | lane 우선 `[[u64; 4]; 25]` state, round = "way `k` 의 scalar round" 를 본문으로 하는 `for k in 0..4` — LLVM loop vectorizer 가 lane 하나를 vector register 하나로. safe / stable / MSRV 1.85, intrinsic 없음 |
| `HashFns::{prf_many, f_many, chains_inplace}` | 독립 호출 묶음. 기본 구현 = scalar 반복 (SHA-2 는 그대로), SHAKE 는 x86-64 에서 4-way |
| WOTS+ (`wots.rs`) | pkgen / sign: secret 원소 PRF `LEN` 개 → `prf_many`; chain `LEN` 개 → `chains_inplace`. chain scheduler 는 끝난 way 에 다음 chain 을 채워 (길이가 제각각인 sign / verify 에서도) 4 way 를 계속 채운다. 남은 chain < 3 이면 scalar |
| FORS (`fors.rs`) | treehash 의 높이 2 subtree (leaf 4 개): PRF 4 + F 4 를 묶음 |
| 그대로 (scalar) | `T_len` (WOTS+ pk 압축, FORS roots), tree node `H`, `H_msg`, `PRF_msg`, FORS auth path 의 높이 0 · 1 노드 — permutation 의 ≈ 5 % |

## 남은 것 / 하지 않은 것

- **x86-64 밖 (aarch64 NEON 등) 은 scalar 그대로** — 벡터화 여부와 속도를 측정할 수 없어 켜지 않았다
  (`hash/shake.rs` 의 `BATCH`). aarch64 는 scalar Keccak 이 빠르고 (GPR 31 개) NEON 2-wide 의 이득이 작거나 음수일 수 있다 —
  켜려면 그 머신에서 `perf_shake` 를 돌려 볼 것.
- AVX-512 target 에서 scalar 로 남은 ≈ 5 % 는 여전히 860 ns / 회 (PERF-10) — 128f sign 13.9 ms 중 ≈ 3.5 ms (호출 수 × 단품 시간으로 어림).
  `cfg!(target_feature = "avx512vl")` 일 때 단일 호출도 4-way 의 way 0 으로 돌리면 (288 ns) 줄일 수 있다. 하지 않았다.
- 기본 target 의 1.37× 는 SSE2 (128-bit, 회전 = shift 2 + or) 의 한계다. 빌드 플래그 없이 AVX2 급 (1.7–1.8×) 을 내려면
  runtime CPU 감지 + `#[target_feature(enable = "avx2")]` 함수가 필요하고, 그 호출은 `unsafe` 다 (Rust 1.86 의 safe
  `target_feature` 함수도 feature 가 없는 문맥에서 부르려면 `unsafe` 블록이 필요) — `#![forbid(unsafe_code)]` 와 MSRV 1.85 를
  바꾸는 **사용자 결정** 사항. 손으로 쓴 AVX2 4-way (XKCP `KeccakP-1600-times4` 류) 가 자동 벡터화 (160 ns / state)
  보다 얼마나 빠른지는 **측정하지 않았다** — 결정 전에 잴 것.
- tree node `H` 를 level 단위로 묶기, XMSS leaf 8 개의 `T_len` 묶기 — permutation 수의 1–4 % 라 하지 않았다.
