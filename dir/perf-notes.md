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
