# BFV fuzz campaign — 2026-12

> 알려진 gap #2 ("fuzz 는 각 target 60–240 s 만 돌림") 의 BFV 쪽 대응. 대상 코드 = base `4e9caf6`
> (하니스 · seed = `cf3ddd5`; `4e9caf6..cf3ddd5` 는 `fuzz/` 만 바꾼다 — 라이브러리 코드는 같다)
> (SEAL-parity fresh noise budget — `round(Q·m/t)` scaling + key level 암호화 merge 직후). SLH-DSA target 은 다른
> campaign 이 맡는다 — 여기서는 `fuzz/fuzz_targets/bfv_*.rs` 만 다룬다. 라이브러리 crate 는 건드리지 않았다.

## 1. 요약

| | |
|---|---|
| target | 3 개 (`bfv_ct_malformed` 확장, `bfv_enc_differential` 신규, `bfv_params_try_new` 그대로) |
| 실행 | target 당 1500 s (25 분) × worker 1 개, ASan — 합계 **7,002,764 runs** (`bfv_ct_malformed` 5.70 M, `bfv_enc_differential` 670 k, `bfv_params_try_new` 637 k). `bfv_params_try_new` 의 첫 시도는 실행 환경 재시작으로 ≈ 10 분 (246.6 k runs, 0 crash) 에서 끊겨 처음부터 다시 25 분 돌렸다 (§4) |
| 결과 | **라이브러리 crash / panic / 성질 위반 0 건**, ASan · LeakSanitizer 보고 0 건, timeout (30 s) · OOM 0 건 — `fuzz/artifacts/bfv_*` 3 개 모두 비어 있음 |
| 하니스가 작성 중에 잡은 것 | 하니스 자신의 오류 2 건 (§5.2) — 라이브러리 결함 아님 |
| `fuzz/regressions/bfv/` | 만들지 않음 (commit 할 재현 입력이 없다) |

## 2. 방법

- 도구: `cargo +nightly fuzz` (libFuzzer), `-O` (release + debug assertion 없음), sanitizer = **AddressSanitizer**
  (cargo-fuzz 기본). nightly `rustc 1.102.0-nightly (ac8310ba6 2026-11-09)`, cargo-fuzz `0.13.2`.
  `cargo +nightly fuzz build -O` 경고 0.
- 머신: 4 core (Linux). SLH-DSA campaign 이 동시에 2 core 를 쓰므로 **동시에 최대 2 target**, target 당 worker 1 개
  (`-jobs` / `-fork` 없음). 실제 배치: `bfv_ct_malformed` ‖ `bfv_enc_differential` 동시 (2026-12-01 18:35:42–19:00:44Z,
  시작 시점에 SLH-DSA campaign 의 fuzz 프로세스가 돌고 있었다), 이어서 `bfv_params_try_new` — 첫 시도 (19:00:44Z~) 가 실행 환경 재시작으로
  죽어 2026-12-02 06:33:09–06:58:12Z 에 **혼자** 다시 돌렸다 (다른 fuzz 프로세스 없음). 그래서 이 target 의 exec/s 는
  다른 둘과 부하 조건이 다르다.
- 공통 옵션: `-max_total_time=1500` (25 분), `-timeout=30` (입력 1 개가 30 s 를 넘으면 hang 으로 보고),
  `-print_final_stats=1`. `-max_len` 은 target 별 (§4 표).
- 출발 corpus: `fuzz/seeds/<target>/` (commit 된 seed) + 하니스 작성 중 smoke run (60–180 s) 이 만든 corpus. 파일 수:
  `bfv_ct_malformed` 1767, `bfv_enc_differential` 986, `bfv_params_try_new` 584 (smoke corpus 가 없어 seed 24 개였고,
  끊긴 첫 시도 10 분이 560 개를 보탰다).
  `corpus/` 는 gitignore 라 commit 하지 않는다 — 재현은 §6 의 명령으로 seed 에서 다시 시작한다.
- 판정: 하니스의 `assert!` / 라이브러리 panic / ASan 오류 / timeout / OOM (rss 2 GB) 은 모두 libFuzzer 가 crash 로
  기록한다 (`fuzz/artifacts/<target>/`). 아무것도 없으면 "그 시간 동안 성질 위반을 찾지 못함" 이다 — 부재의 증명이
  아니다 (§5.3 한계).

## 3. target 과 성질

### 3.1 `bfv_ct_malformed` (확장)

BFV-3: 신뢰할 수 없는 암호문 · 키 · 평문에 `try_*` 가 panic 없이 `Ok` / `Err`. 이전 성질 1–4 (`fuzz/README.md`) 는
그대로이고, 이번에 바뀐 것:

| 구멍 (이전) | 지금 |
|---|---|
| 공개키 행을 **data prime 목록만으로** 변형 — key level 공개키 (`k + 1` 행) 의 special prime (P) 행에는 `q_last` 기준 값만 들어가, P 행의 범위 검사 (`x < P`) 경계를 한 번도 겨누지 않았다 | 변형기에 `[q_0 … q_{k−1}, P]` 를 넘기고, **P 행 전용 변형** 추가: 한 칸 또는 행 전체를 `P`, `P − 1`, `u64::MAX`, `0`, `P + 1 + byte`, `q_{k−1}` 로 |
| 공개키 모양은 fixture 의 것 (`k + 1` 행) 하나, top level params 만 | **두 모양** (`k + 1` 행 / `k` 행) 을 출발점으로, **모든 level** (k = 3, 2, 1) 의 params 에서. 행 수를 b · a **따로** `k − 1 / k / k + 1 / k + 2` 로 (늘릴 때 P 자리에는 진짜 P 행 — data level 키를 key level 로 "올린" 유효한 키도 만든다) |
| 판정 기준이 `pk.validate()` 자신 (순환) | 하니스가 따로 쓴 참조 검사 `pk_reference_ok` — `validate` 와 `try_encrypt` 둘 다 이것과 같은 판정이어야 한다 |
| `Ok` 인 암호화는 `validate` 만 확인 | + `(dim, k, n)`, 복호 · budget 이 panic 없이 `Ok`, deprecated `encrypt` (같은 seed) 와 같은 암호문, **변형되지 않은 키면 복호 = 평문** (두 모양 · 세 level · 세 오차 분포 모두) |
| 오차 분포는 CBD(1) 뿐 | fixture 를 분포별로 3 벌: CBD(1), `ErrorDist::gaussian_he_standard()` (σ = 3.19, `|e| ≤ 44`), `try_gaussian(32, 4)` (σ = 8, `|e| ≤ 108`). RNS · single-prime 둘 다. 하위 level 이 분포를 이어받는지도 fixture 생성 때 확인 |

입력 인코딩 (byte 를 앞에서부터 소비, 모자라면 0):

- **첫 byte**: bit 0–1 = 경우 (0–1 RNS 암호문, 2 RNS 키 · 평문, 3 single-prime), **fixture pool = `(first ≫ 2) % 3`**
  (0 CBD, 1 Gaussian 3.19, 2 Gaussian 8) — bit 2–3 만이 아니라 **bit 2–7 전부**가 pool 에 들어간다. 이전 입력 (첫 byte 의
  bit 2–7 은 무시됐다) 은 `(first ≫ 2) % 3 = 0` 일 때만 이전과 같은 fixture (CBD) 로 해석된다. (하니스 상단 주석과
  `f4950db` 의 commit message 는 "bit 2–3" 이라고 적었는데 코드와 다르다 — 코드가 진실.)
- 경우 0, 1, 3 과 경우 2 의 key-switching key / 비밀키 / Galois keygen 부분: `fuzz/README.md` 그대로.
- **경우 2 의 공개키 부분 (바뀜 — 이전 corpus 의 경우 2 입력은 다른 뜻이 된다)**:

| 순서 | 의미 |
|---|---|
| 1 | level `% 3` (params 와 그 level 의 `k`) |
| 2 | shape: bit 0 = 출발 모양 (0 key level `k + 1` 행, 1 data level `k` 행), `(≫1) % 5` = b 의 행 수, `(≫4) % 5` = a 의 행 수 (0 그대로, 1 → `k − 1`, 2 → `k`, 3 → `k + 1`, 4 → `k + 2`) |
| 3 | P 행 변형 횟수 `% 4`, 각각: selector (bit 0 = a (0 이면 b), bit 1 = 0 이면 index k 행 · 1 이면 마지막 행, `(≫2) % 6` = 값 `P`, `P − 1`, `u64::MAX`, `0`, `P + 1 + byte`, `q_{k−1}`, bit 7 = 행 전체), 열 index `% N`, (값 4 면 byte 1 개) |
| 4 | 일반 변형 횟수 `% 3` + 변형들 (`fuzz/README.md` 의 "변형 1 개" — modulus 목록이 `[q_0 … q_{k−1}, P]`) |
| 5 | 평문 변형 `% 5` (+ 인자), RNG seed (u64) |

### 3.2 `bfv_enc_differential` (신규)

같은 평문 · 같은 seed 를 서로 다른 경로로 암호화 · 연산해 대조한다. params 는 입력이 고른다 — `N ∈ {8, 16, 32, 64}`,
data prime 1–3 개 (20–61 bit 의 실제 NTT 소수), special prime (자동 61 bit / 20–61 bit — data prime 보다 큰 경우와 작은
경우 모두), `t` (2 … 2^62), secret (uniform / `SparseTernary(N)`), 오차 (CBD η ∈ [1, 32] / Gaussian 3.19 / σ = b/4 /
tail 을 자른 Gaussian). params 가 `Err` 면 거기서 끝난다.

| # | 성질 | 대조 기준 |
|---|---|---|
| 1 | `keygen` 의 공개키는 `k + 1` 행이고 `validate` 통과, 앞 `k` 행만 남긴 키도 통과 | — |
| 2 | 같은 seed 로 key level 키 / data level 키에 암호화 → 둘 다 `validate` 통과, **같은 평문으로 복호** | 평문 |
| 3 | **budget 차이가 식대로** (아래) | 정수 부등식 3 개 |
| 4 | 평문 0 의 key level 암호문 = `Q·P` 를 전부 data prime 으로 둔 params 에서 같은 seed 로 암호화 → `try_mod_switch` 로 P 제거 (**bit-exact**). 평문 ≠ 0 이면 참조 경로도 같은 평문으로 복호 | 독립 경로 (mod switch) |
| 5 | 하위 level (`try_next_level_params` 가 `Ok` 일 때): 그 level 의 data 행 (+ P 행) 만 남긴 키로도 2 · 3 성립, 상위 암호문의 mod switch 도 같은 평문. `k + 1` 행 키를 `k − 1` level 에 주면 `Err` | 평문 |
| 6 | `Enc_key(m) + Enc_data(m)` = `2m`, `Enc_key(m) · Enc_data(m)` (+ relin) = `m²` in `R_t` (budget 여유가 있을 때: 덧셈은 두 fresh budget ≥ 4, 곱셈은 결과 budget ≥ 30 — `noise-notes.md` §1 의 wrap 주의) | 평문 연산 (하니스의 negacyclic 곱) |
| 7 | **`try_*` vs deprecated wrapper**: 유효 입력에서 panic 판은 panic 하지 않고 같은 값 — 생성자 4 종 (RNS) + 2 종 (single), `encrypt` (같은 seed, 두 키 모양), `decrypt`, `invariant_noise_budget`, `hom_add`, `hom_mul`, `keygen_relin` (같은 seed), `relinearize`, `galois_elt_from_step`, `keygen_galois`, `apply_galois`, `rotate_rows`, `rotate_columns`, `next_level_params`, `mod_switch`, `BatchEncoder::{new, encode, decode, encode_matrix, decode_matrix}` | `try_*` |
| 8 | **single-prime `BfvParams` = k = 1 RNS view**: 같은 seed 에서 같은 비밀키, 공개키 data 행, 암호문, 복호, budget, HomAdd, HomMul (bit-exact) | RNS k = 1 |

성질 3 의 근거. 같은 seed 면 두 암호화의 `(u, e1, e2)` 가 같다 (P 행 계산은 RNG 를 쓰지 않는다). data level 잡음을
`v = e·u + e1 + e2·s` 라 하면 key level 암호문은 `Q·P` 위의 같은 `v` 를 P 로 나눠 반올림한 것이라 잡음이
`(v − r0 − r1·s)/P`, `|r0|, |r1| ≤ P/2`. `W = max_j |t·잡음 − ε|` (`ε` = `round(Q·m/t)` 의 반올림, `|ε| ≤ t/2`),
`A` = 오차 최악값 (`error_dist().max_abs()`), `‖s‖₁ ≤ N` 으로:

```text
W_data ≤ t·A·(2N + 1) + t/2                       (최악값)
W_key  ≤ t·A·(2N + 1)/P + t·(N + 2)/2             (최악값)
W_key  ≤ (W_data + t/2)/P + t·(N + 2)/2           (관측한 data budget 으로부터 — P 만큼의 이득)
```

budget = `bits(Q) − bits(W) − 1` 이므로 각 우변의 bit 수가 budget 의 하한을 준다. 하니스는 u128 정수 산술로만 계산한다
(f64 근사 없음). 세 번째 식은 `budget_data > 0` (포화 아님) 일 때 `W_data < 2^(bits(Q) − 1 − budget_data)` 를 넣는다.
"key level 이 항상 더 좋다" 는 **성질이 아니다**: 오차가 아주 작으면 (CBD(1), N = 8) 반올림 항 `t·(N + 2)/2` 가
`t·v` 보다 클 수 있다 — 그래서 하한을 `max` 가 아니라 합으로 쓴다.

성질 7 의 범위: libFuzzer 는 panic 을 crash 로 처리하므로 (`catch_unwind` 불가) **"`Err` 인 입력에서 wrapper 가
panic 한다" 쪽은 여기서 볼 수 없다** — 그쪽은 `bfv/tests/malformed_inputs.rs` 가 고정한다. deprecated 함수를 부르는
곳은 `#[allow(deprecated)]` 를 단 함수 2 개 (`rns_wrappers_agree`, `single_wrappers_agree`) 뿐이고 이유를 주석으로
적었다.

입력 인코딩 (앞에서부터, 모자라면 0):

| 순서 | 의미 |
|---|---|
| 1 | `N = 8 ≪ (b % 4)` |
| 2 | data prime 개수 `k = 1 + b % 3` |
| 3 … | 소수마다 1 byte: `bits = 20 + b % 42`, 그 bit 수 아래의 실제 NTT 소수 중 `(i + (b / 42) % 4)` 번째 |
| 다음 | special prime: 0 = 자동 (`try_new_auto_psi`), 아니면 `bits = 20 + b % 42` 의 `(4 + (b / 42) % 4)` 번째 (`try_with_special_prime`) |
| 다음 | `t` selector `% 8`: 2, 17, 257, 65537, 2^20 + 7, `2 + byte`, `u64 ≫ 24`, `u64 ≫ 2` |
| 다음 | 분포 byte: bit 7 = `SparseTernary(N)`, `% 6` = CBD(1), CBD(21), CBD(`1 + (b ≫ 3) % 32`), Gaussian 3.19, `try_gaussian(byte, 4)`, `try_gaussian_with_tail_bound(byte, 4, byte)` |
| 다음 | flags: bit 0 성질 4, bit 1 성질 5, bit 2 성질 6, bit 3 성질 7 (RNS), bit 4 성질 7 (single-prime; bit 5–7 = relin base `1 + 4·x`) |
| 다음 | keygen seed (u64), 암호화 seed (u64), 회전 step (i8, `% N/2`) |
| 나머지 | 평문 계수마다 selector `% 8`: 0, 0, 1, `t − 1`, `⌊t/2⌋`, `(⌊t/2⌋ + 1) % t`, `byte % t`, `u64 % t` |

### 3.3 `bfv_params_try_new` (변경 없음)

성질 · 인코딩은 `fuzz/README.md`. 이번 campaign 에서는 **merge 된 최종 코드로 길게 다시 돌리기만** 했다 (이전 최장
240 s). 이 target 은 `keygen` → relin / Galois keygen → HomMul → relin → 회전 → mod switch → decrypt 를 key level 공개키로
통과하므로, key level 암호화의 "임의 params (k ≤ 64, N ≤ 64) 에서의 panic 없음 + 정확성" 은 이쪽이 맡는다.

## 4. 실행 결과

| target | `-max_len` | 출발 corpus (파일 → INITED) | runs | exec/s | cov (INITED → 끝) | ft (INITED → 끝) | corp (끝, 메모리) | corpus 파일 (끝) | new units | peak rss | crash / timeout / OOM / leak | wall |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `bfv_ct_malformed` | 256 | 1767 → 876 | 5,695,901 | 3794 | 2817 → 2817 | 5930 → 5934 | 880 / 10.7 KB | 2007 | 243 | 511 MB | 0 / 0 / 0 / 0 | 1501 s |
| `bfv_enc_differential` | 640 | 986 → 550 | 670,116 | 446 | 2547 → 2548 | 7465 → 7467 | 552 / 7.8 KB | 1130 | 144 | 558 MB | 0 / 0 / 0 / 0 | 1501 s |
| `bfv_params_try_new` | 600 | 584 → 405 | 636,747 | 424 | 2371 → 2383 | 8725 → 9081 | 521 / 38 KB | 1123 | 721 | 982 MB | 0 / 0 / 0 / 0 | 1501 s |
| (`bfv_params_try_new` 끊긴 첫 시도) | 600 | 24 → 23 | 246,632 (마지막 status) | 405 | 2168 → 2377 | 5684 → 8759 | 578 / 50 KB | 584 | — | 821 MB (마지막 status) | 0 / 0 / 0 / 0 | ≈ 600 s (재시작으로 종료, final stats 없음) |

`stat::slowest_unit_time_sec` 는 세 target 모두 0 (가장 느린 입력도 1 s 미만 — `-timeout=30` 에 한참 못 미친다).
libFuzzer seed (`INFO: Seed:`) = 3562362057 (`bfv_ct_malformed`), 3566198569 (`bfv_enc_differential`), 3207485404
(`bfv_params_try_new` 본 실행).

읽는 법: `cov` = 도달한 edge 수 (sancov), `ft` = feature 수 (edge × hit-count bucket 등), `corp` = corpus 입력 수.
exec/s 는 libFuzzer 의 최종 통계 (`stat::average_exec_per_sec`), wall 은 `-max_total_time` 기준.

- **coverage 는 거의 정체**: `bfv_ct_malformed` 는 25 분 동안 edge 0 개 · feature 4 개, `bfv_enc_differential` 는 edge 1 개 ·
  feature 2 개만 늘었다 — 출발 corpus (smoke run) 가 이미 이 하니스들이 닿는 edge 를 거의 다 덮었다는 뜻이다. 같은 하니스로
  시간만 늘리는 것의 한계 이득은 작다; 더 찾으려면 하니스 구조 (새 경로 · 새 성질) 를 바꿔야 한다.
  `bfv_params_try_new` 만 의미 있게 늘었다 (cov +12, ft +356, new units 721) — 입력 공간 (params 자체) 이 가장 넓다.
- `corp` (메모리) 와 corpus 파일 수가 다른 것은 libFuzzer 가 줄어든 (REDUCE) 입력의 옛 파일을 지우지 않기 때문이다.
- **rss**: `bfv_params_try_new` 의 rss 가 단조 증가했다 (본 실행 INITED 394 MB → 133 k runs 724 MB → 452 k 882 MB → 끝
  982 MB, 증가 속도는 줄어듦). LeakSanitizer 보고는 없고 다른 두 target 은 ≈ 510–560 MB 에서 평평하므로 라이브러리
  누수보다는 libFuzzer 의 corpus / feature 표 + ASan quarantine 증가로 보인다 (확인은 안 함). 기본 `-rss_limit_mb=2048`
  에서 25 분은 여유가 있지만, 수 시간짜리 run 에서는 OOM artifact 가 "가짜" 로 나올 수 있으니 rss 를 볼 것.
- `bfv_ct_malformed` 의 exec/s 가 다른 둘의 ≈ 9 배인 것은 fixture 를 thread-local 로 한 번 만들고 입력마다 변형 · 검사만
  하기 때문 (다른 둘은 입력마다 params · keygen 부터).

## 5. finding

### 5.1 라이브러리

**없음.** 세 target 모두 crash / panic / 성질 위반 / ASan 보고 / timeout / OOM 0 건.

구체적으로 이 시간 동안 반례를 찾지 못한 것:

- key level 공개키의 P 행 범위 검사: `P − 1` 은 받아들이고 `P`, `u64::MAX`, `P + 1 + x` 는 `Err` — 참조 검사와 불일치 0.
- 행 수 `k − 1`, `k + 2`, b 와 a 의 행 수 불일치 → 항상 `Err` (panic 아님). `k` / `k + 1` 은 모양이 맞으면 `Ok`.
- P 행이 전부 `P − 1` / 전부 0 / data 행이 전부 `q_i − 1` 인 (유효하지만 극단적인) 키로 암호화한 결과가 범위 안.
- key level / data level 암호화의 복호 일치, budget 부등식 3 개, `Q·P` 암호화 + mod switch 와의 bit-exact 일치
  (special prime 이 data prime 보다 큰 / 작은 / 61 bit / 20 bit 인 경우 포함).
- deprecated wrapper 와 `try_*` 의 값 일치, single-prime 과 k = 1 RNS view 의 bit-exact 일치.

### 5.2 하니스 작성 중 (라이브러리 결함 아님 — 기록용)

| 증상 | 원인 | 조치 |
|---|---|---|
| `bfv_enc_differential`: `same_params` 불일치 (special prime 67101569 vs 2305843009213689601) | 하니스가 ψ 지정 생성자 `RnsBfvParams::new(.., psis, ..)` 의 결과를 `try_with_special_prime` 로 만든 params 와 비교 — `new` 는 special prime 을 자동으로 고르므로 다른 것이 정상 | 자동 special prime 일 때만 비교 |
| `bfv_enc_differential`: `data-level encryption: PlaintextRange` | 평문 parser 가 `t = 2` 에서 `⌊t/2⌋ + 1 = 2 ≥ t` 를 만듦 | `% t` |

둘 다 첫 smoke run (60–120 s) 에서 나왔고, 고친 뒤 180 s smoke + 본 campaign 에서 재발 없음.

### 5.3 한계 (이 campaign 이 **말해 주지 않는** 것)

- **하니스 민감도를 mutation 으로 확인하지 못했다.** "P 행 범위 검사를 일부러 끄면 `bfv_ct_malformed` 가 잡는가" 를
  라이브러리를 임시로 고쳐 확인하려 했으나, 이 campaign 은 라이브러리 crate 를 고치지 않는 범위라 하지 않았다.
  대신 seed 가 그 경로를 직접 밟는 것 (`pk_prow_eq_p_*`, `pk_prow_max_*` 가 `Err`, `pk_prow_p_minus_1_*` 가 `Ok`) 과
  참조 검사가 라이브러리와 독립이라는 것만 확인했다. 후속 작업으로 `check_public_key_rows` 의 P 행 modulus 를
  `u64::MAX` 로 바꾼 채 이 target 을 60 s 돌려 crash 가 나는지 볼 것 (나와야 한다).
- `N ≤ 64`. 큰 N (4096+) 의 key level 암호화는 unit test · SEAL cross-check 가 맡는다 — fuzz 는 작은 N 의 경계 조건용.
- 성질 3 은 **하한** 이다. key level budget 이 식보다 지나치게 *좋게* 나오는 결함 (예: 잡음 항 누락) 은 budget 으로는
  못 잡고 성질 4 (bit-exact 참조) 가 잡는다.
- 성질 7 은 유효 입력 쪽만 (§3.2).
- worker 1 개 × 25 분. libFuzzer 는 결정적이지 않으므로 (seed = 시각) 같은 명령을 다시 돌리면 다른 경로를 탄다.
- coverage 정체 (§4) — 이 시간에서 "더 돌리면 찾는다" 는 근거는 없다. 하니스가 닿지 않는 코드 (큰 N, `seal-interop`,
  CT 성질) 는 fuzz 의 범위 밖이다.

## 6. 재현

```bash
cd fuzz
python3 seeds/gen_bfv_campaign_seeds.py seeds          # seed 재생성 (commit 된 것과 같은 byte)
for t in bfv_ct_malformed bfv_enc_differential bfv_params_try_new; do
  mkdir -p corpus/$t && cp seeds/$t/* corpus/$t/
done
cargo +nightly fuzz build -O                           # 경고 0
cargo +nightly fuzz run -O bfv_ct_malformed     -- -max_total_time=1500 -max_len=256 -timeout=30 -print_final_stats=1
cargo +nightly fuzz run -O bfv_enc_differential -- -max_total_time=1500 -max_len=640 -timeout=30 -print_final_stats=1
cargo +nightly fuzz run -O bfv_params_try_new   -- -max_total_time=1500 -max_len=600 -timeout=30 -print_final_stats=1
# seed 만 한 번씩 (회귀 확인, 수 초 — 2026-12-02 확인: 세 target 모두 0 crash):
for t in bfv_ct_malformed bfv_enc_differential bfv_params_try_new; do
  cargo +nightly fuzz run -O $t seeds/$t -- -runs=0
done
```

crash 가 나면 `fuzz/artifacts/<target>/crash-*` 에 입력이 남는다 — `cargo +nightly fuzz tmin -O <target> <file>` 로 줄여
`fuzz/regressions/bfv/<이름>` 에 commit 하고 (입력, stack, 원인 가설) 을 이 문서 §5.1 에 추가할 것.

## 7. 남은 일 (이 campaign 범위 밖)

- `fuzz/README.md`: target 표에 `bfv_enc_differential` 추가, `bfv_ct_malformed` 의 성질 5 · 첫 byte pool bit · 경우 2 공개키
  인코딩 갱신, 이 문서 링크. (README 는 SLH campaign 결과와 함께 나중에 합친다.)
- `CONTRIBUTING.md` 알려진 gap #2 의 BFV 부분 갱신.
- §5.3 의 mutation 확인.

## 8. 후속 조치 (2026-12-02 — 위 본문은 campaign 당시 기록 그대로)

### 8.1 §5.3 의 mutation 확인 — `bfv_ct_malformed` 는 깨진 P 행 범위 검사를 잡는다

라이브러리를 **commit 하지 않는 임시 수정** 으로 약하게 만든 뒤 target 을 빌드해 binary 만 따로 두고, 곧바로
`git checkout -- bfv/` 로 되돌렸다 (`git diff -- bfv/` 비어 있음을 매번 확인). mutant 3 개:

| mutant | 임시 수정 | commit 된 seed 75 개를 읽기만 (`-runs=0`) | 혼자서 crash 하는 seed | 그 seed 를 **뺀** corpus 에서 변이로 재발견 (libFuzzer `-seed=1 / 2 / 3`, 한도 300 s) |
|---|---|---|---|---|
| A — P 행 범위 검사 끔 | `encrypt.rs` `check_public_key_rows`: P 행의 modulus 를 `u64::MAX` 로 (`validate` 와 `try_encrypt` 가 공유하는 검사) | crash, 0.30 s | 6 개 (`pk_prow_eq_p_*`, `pk_prow_p_plus_*`) | 82 / 73 / 93 번째 실행 (seed 69 개 읽기 포함), 각 0.33–0.36 s |
| B — `validate` 가 P 행을 건너뜀 | `keygen.rs` `RnsPublicKey::validate`: `k + 1` 행 키의 앞 `k` 행만 검사에 넘김 (`try_encrypt` 는 그대로) | crash, 0.29 s | 21 개 (`pk_prow_eq_p_*`, `pk_prow_max_*`, `pk_prow_p_plus_*`, `pk_lifted_*`, `pk_rows_b_only_3_*`, `pk_rows_both_{2,3}_*` — P 행의 모양 검사도 같이 빠지므로) | 98 / 61 / 100 번째 실행, 각 0.36–0.38 s |
| C — off-by-one | `check_public_key_rows`: P 행의 modulus 를 `P + 1` 로 (`x = P` 를 받아들임) | crash, 0.39 s | 3 개 (`pk_prow_eq_p_*`) | 146 / 180 / 175 번째 실행, 각 0.38–0.43 s |

세 mutant 모두 같은 단언에서 멈춘다 — `fuzz_targets/bfv_ct_malformed.rs:481`
`RnsPublicKey::validate vs reference check` (`left: true, right: false`): 라이브러리는 받아들였는데 하니스의 독립 참조
검사 `pk_reference_ok` 는 거부. 즉 (a) commit 된 seed 만으로 **첫 0.3–0.4 s 안에** 보고되고, (b) 그 seed 가 없어도
P 행 전용 변형 (§3.1) 덕에 **수십–백여 번의 변이, 1 s 미만** 에 다시 찾는다. 대조: 되돌린 (정상) 라이브러리로 빌드한
target 은 seed 75 개 `-runs=0` exit 0, 위 mutant 들의 crash 입력 3 개에도 exit 0.

재현 (라이브러리 수정은 끝나면 반드시 되돌릴 것):

```bash
# 예: mutant A — bfv/src/rns_bfv/encrypt.rs 의 `special.map(|tab| tab.modulus().q())` 를 `special.map(|_| u64::MAX)` 로
cd fuzz && cargo +nightly fuzz build -O bfv_ct_malformed
mkdir /tmp/c && cp seeds/bfv_ct_malformed/* /tmp/c/
target/x86_64-unknown-linux-gnu/release/bfv_ct_malformed /tmp/c -runs=0     # crash 가 나와야 한다
git checkout -- ../bfv && git diff --exit-code -- ../bfv
```

한계: mutant 는 P 행의 **범위 · 모양 검사** 3 가지뿐이다 — 하니스 전체의 mutation score 가 아니다.

### 8.2 그 밖

- `fuzz_targets/bfv_ct_malformed.rs` 상단 주석의 "bit 2–3" → `(first ≫ 2) % 3` (bit 2–7) 로 고침 (§3.1 의 지적).
- `fuzz/README.md` 통합 — §7 의 첫 항목: 8 target 표 (`bfv_enc_differential` 포함), 두 campaign 문서 링크, 권장 명령
  (`bfv_params_try_new` 장시간 run 의 RSS 주의 포함), 경우 2 공개키 인코딩 · pool bit 갱신. §7 의 `CONTRIBUTING.md` 항목은
  이 campaign 범위 밖이라 그대로 남아 있다.

## 9. 장시간 campaign (2026-12-02 — 알려진 gap #2 의 "수 시간" 항목)

8 target 전부를 target 당 **≈ 1 h 53 m** (25 분 campaign 의 4.5 배) 돌렸다. 0 crash · 0 timeout · 0 OOM · 0 leak.
BFV 세 target 은 아래, SLH 다섯 target 은 [`fuzz-campaign-2026-12.md`](./fuzz-campaign-2026-12.md) §8.

### 9.1 방법

- driver: [`fuzz/longrun.sh`](../fuzz/longrun.sh) `A` 다음 `B` — 4-core 머신에서 phase 마다 target 4 개 동시
  (phase A 17:30–19:23 UTC, phase B 19:23–21:16 UTC). `cargo +nightly fuzz build -O` (ASan) binary 를 직접 실행.
- chunk 형: `-max_total_time=1690` × 4 를 **같은 corpus** 위에서 이어 감 (`-timeout=30 -rss_limit_mb=2048`). 끝난
  chunk 는 `.done` 을 남겨 재실행 시 건너뛴다 — 첫 시도는 16:32 실행 환경 재시작으로 4 분 만에 모두 죽었고 (0 crash,
  산출물 없음), 그 뒤 phase 하나를 추적되는 job 하나에 넣어 끝까지 돌렸다.
- `bfv_params_try_new` 는 RSS 관찰을 위해 **끊지 않는 process 하나** (6,780 s, `-rss_limit_mb=4096`), 1 분마다 RSS 기록.
- corpus 는 25 분 campaign 이 남긴 것에서 출발 (`fuzz/corpus/`, gitignore).

### 9.2 결과

| target | `-max_len` | runs (4 chunk 합) | cov (INITED → 끝) | ft (INITED → 끝) | corpus 파일 (끝) | peak rss | crash / timeout / OOM / leak |
|---|---|---|---|---|---|---|---|
| `bfv_ct_malformed` | 256 | 24,346,384 | 2886 → 2888 | 6112 → 6139 | 2,019 | 523 MB | 0 / 0 / 0 / 0 |
| `bfv_enc_differential` | 640 | 2,419,494 | 2411 → 2609 | 5137 → 7686 | 1,163 | 564 MB | 0 / 0 / 0 / 0 |
| `bfv_params_try_new` (1 process) | 600 | 2,307,426 | 2436 → 2442 | 9051 → 9440 | 1,698 | 999 MB | 0 / 0 / 0 / 0 |

- `bfv_ct_malformed` 는 25 분 campaign 에서 이미 포화 — 1 h 53 m 동안 cov +2. 이 target 의 다음 이득은 시간이 아니라
  새 변형 종류 (하니스) 에서 온다.
- `bfv_enc_differential` 은 chunk 마다 ft 가 계속 늘었다 (7669 → 7675 → 7683 → 7686, cov 는 2609 에서 멈춤) — 여전히
  천천히 새 경로를 찾는 유일한 BFV target.

### 9.3 `bfv_params_try_new` 의 RSS 증가 = ASan quarantine (누수 아님)

25 분 run 의 "RSS 단조 증가 (982 MB)" (§4) 를 확인했다:

1. **장시간 추이** (1 분 표본, 15 분 평균): 641 → 715 → 722 → 728 → 749 → 764 → 795 → 772 MB, 최대 999 MB (peak).
   증가 속도가 줄며 4096 MB 한도와는 거리가 멀다.
2. **corpus 고정 재생** — 끝난 corpus (1,698 파일) 를 한 process 에서 15 번씩 실행 (`<binary> -runs=15 corpus/*`,
   새 입력 0):
   - 기본 ASan: 600 → 975 MB 로 **계속 증가** — corpus · feature 표 증가로는 설명이 안 됨.
   - `ASAN_OPTIONS=quarantine_size_mb=0:allocator_release_to_os_interval_ms=500`: **50–73 MB 에서 평평**.
3. LeakSanitizer 보고 없음, `lattice-math` · `bfv` 에는 전역 cache 가 없다 (`OnceLock` / `thread_local!` / `static`
   grep 0); 하니스의 `PRIME_CACHE` 는 (bits ≤ 64) × (2N 64 종) 키 × 소수 ≤ 64 개로 유한하다.

⇒ 증가는 ASan 이 해제된 block 을 quarantine 에 붙잡고 큰 할당 (N · 소수 수에 비례하는 NTT 표) 이 섞이며 생기는
allocator 보유량이다. 라이브러리 누수 아님. 긴 run 은 `-rss_limit_mb=4096` 이면 충분하고, 메모리를 아끼려면 위
`ASAN_OPTIONS` 를 주면 된다 (use-after-free 탐지 창이 줄어드는 대가).

### 9.4 한계

- worker 1 개 / target (`-jobs` · `-fork` 미사용) — 4 core 를 8 target 이 나눠 썼다.
- chunk 마다 corpus 를 다시 읽는다 (이 BFV 셋은 수 초 — SLH `slh_keys_malformed` 는 ≈ 7 분, SLH §8).
- 위 표의 cov / ft 는 25 분 campaign (§4) 과 숫자 그대로 비교할 수 없다 (그 사이 fixture · 하니스 변경).
