# Fuzz targets (cargo-fuzz / libFuzzer, nightly)

자체 workspace — stable `cargo test --workspace` 에 포함되지 않는다. `corpus/`, `artifacts/`, `coverage/`, `target/`,
`longrun-logs/` 는 gitignore. commit 되는 것은 `Cargo.lock` (재현 가능한 빌드용), `fuzz_targets/` (target 8 개 + 공용 조각
`slh_common.rs`, `slh_fixtures.rs`), `seeds/` (출발 입력 — 데이터만 있고 생성 스크립트는 저장소에 없다), `fixtures/`
(하니스가 `include_bytes!` 로 읽는 고정값), `examples/` (fixture 생성기).

```bash
rustup toolchain install nightly && cargo install cargo-fuzz
cd fuzz
cargo +nightly fuzz build -O        # 8 target 전부 (release, ASan) — 경고 0 이어야 한다
```

## 1. target 과 성질

| target | 대상 | 성질 (한 줄) |
|---|---|---|
| `slh_verify_arbitrary` | SLH-DSA 12 셋 | 공격자 입력 (공개키 / 서명 / 메시지 / ctx) 에 `verify` 가 panic 없이 false — true 는 입력이 정확히 정상 (키, 메시지, ctx, 서명) 일 때뿐, `verify_strict` 와 일치 |
| `slh_sign_verify` | SLH-DSA f 변종 6 셋 | 임의 시드 · opt_rand · 메시지 · ctx 로 만든 서명은 반드시 검증되고 (verify-before-release 가 `Err` 면 crash) 재서명과 byte 동일, 1 bit flip · 메시지 / ctx 변경은 반드시 거부 |
| `slh_hash_batch_diff` | hash 인스턴스 6 개 | batched · 제자리 메서드 (`prf_many`, `f_many`, `chains_inplace`, `*_into` — 4-way Keccak, SHA-2 midstate chain) 가 scalar 메서드를 원소마다 부른 것과 byte 단위로 같다 |
| `slh_wots_fors_diff` | SLH-DSA 12 셋 | WOTS+ (`wots_sign` / `wots_pkgen` / `wots_pk_from_sig`) 와 FORS (`fors_node` / `fors_sign` / `fors_pk_from_sig`) 가 target 안에 FIPS 205 알고리즘을 scalar 로 다시 쓴 기준 구현과 같다 |
| `slh_keys_malformed` | SLH-DSA 12 셋 (서명은 f 변종) | 길이가 틀린 키 / 시드 / opt_rand / ctx, 일관되지 않은 SK, 실패하는 RNG → panic 없이 문서화된 `Error`; 일관되지 않은 키로는 서명이 나오지 않는다 (`FaultDetected`) |
| `bfv_params_try_new` | BFV params (RNS + single-prime) | `try_*` 생성자 4 종은 어떤 (N, 소수 1..64 개, special prime, t, 분포) 에도 panic · hang 없이 `Ok` / `Err`; `Ok` + N ≤ 64 면 keygen → HomMul → relin → 회전 → mod switch → decrypt 전체가 돌고 budget ≥ 30 bit 인 단계는 평문 연산과 일치 |
| `bfv_ct_malformed` | BFV 암호문 · 키 · 평문 | BFV-3: 변형한 암호문 · 공개키 (data 행 + special prime 행) · 평가 키 · 평문에 모든 `try_*` 가 panic 없이 `Ok` / `Err`; `validate` 가 `Err` 면 `try_*` 도 `Err`, `Ok` 면 결과가 다시 `validate` 통과; 공개키 판정은 하니스의 독립 참조 검사와 같다 |
| `bfv_enc_differential` | BFV 암호화 경로 | 같은 평문 · seed 를 key level / data level 키, `Q·P` 암호화 + mod switch (bit-exact), deprecated wrapper, single-prime (= k = 1 RNS) 로 계산한 결과가 서로 맞고 budget 차이가 식대로 |

성질 전체와 입력 인코딩은 각 target 소스 상단 doc 과 campaign 문서 (SLH: [`dir/fuzz-campaign-2026-12.md`](../dir/fuzz-campaign-2026-12.md) §3,
BFV: [`dir/fuzz-campaign-bfv-2026-12.md`](../dir/fuzz-campaign-bfv-2026-12.md) §3). `bfv_params_try_new` / `bfv_ct_malformed` 의 인코딩 표는
아래 §5.

SLH target 은 입력 첫 byte 로 파라미터 셋을 고른다 (`fuzz_targets/slh_common.rs` 표: 0–5 = f 변종, 6–11 = s 변종; 서명을
만드는 target 은 `% 6`, 검증만 하는 target 은 `% 12`).

## 2. 최근 결과

2026-12 campaign — target 당 25 분 (ASan, worker 1 개). 방법 · 한계 · 재현 명령은 두 문서에 있다.

| target | 실행 수 | exec/s | crash / leak / timeout / OOM | 문서 |
|---|---|---|---|---|
| `slh_verify_arbitrary` | 191,859 (25 분 + 10 분) | 92 / 89 | 0 (slow unit 1 = 하니스 초기화 비용 — 지금은 fixture 로 제거, 아래) | SLH §2, §4.2, §7 |
| `slh_sign_verify` | 4,425 (25 분 × 2) | 1 | 0 | SLH §2, §5 |
| `slh_hash_batch_diff` | 928,338 | 618 | 0 | SLH §2 |
| `slh_wots_fors_diff` | 95,999 | 63 | 0 | SLH §2 |
| `slh_keys_malformed` | 11,615 | 7 | 0 | SLH §2 |
| `bfv_params_try_new` | 636,747 (+ 끊긴 첫 시도 246,632) | 424 | 0 | BFV §4 |
| `bfv_ct_malformed` | 5,695,901 | 3,794 | 0 | BFV §4 |
| `bfv_enc_differential` | 670,116 | 446 | 0 | BFV §4 |

SLH 합계 1,232,236 실행, BFV 합계 7,002,764 실행 — **라이브러리 crash · panic · 성질 위반 0 건**.

campaign 뒤의 후속 조치 (2026-12-02, 각 문서 마지막 절):

- SLH 정상 (키, 서명) 을 fixture 로 — ASan 첫 입력 지연 (12 셋 합) ≈ 26 s → ≈ 0.15 s (SLH §7).
- `slh_verify_arbitrary` 모드 2 full-length seed 를 서명 ≤ 20,000 B 인 6 셋 전부로, 12 셋 전부에 `m1_honestpk` seed (SLH §7).
- mutation 확인: 깨진 special prime 행 범위 검사 3 가지를 `bfv_ct_malformed` 가 seed 만으로 0.3–0.4 s 안에, seed 를
  빼도 1 s 미만에 보고한다 (BFV §8.1).
- 60 s smoke (2026-12-02, ASan, seed 에서 출발, 0 crash): `slh_verify_arbitrary` 8,800 runs (144 exec/s),
  `slh_keys_malformed` 1,404 runs (23 exec/s), `bfv_ct_malformed` 266,249 runs (4,364 exec/s).

이전 기록 (2026-11-10, 2026-12-01 의 60–240 s run) 은 git history 의 이 파일에 있다.

## 3. 권장 명령

출발 corpus 는 seed 를 복사해 만든다 (`corpus/` 는 gitignore; 입력 인코딩이 바뀐 target 의 옛 corpus 는 버릴 것).

```bash
cd fuzz
for t in slh_verify_arbitrary slh_sign_verify slh_hash_batch_diff slh_wots_fors_diff slh_keys_malformed \
         bfv_params_try_new bfv_ct_malformed bfv_enc_differential; do
  mkdir -p corpus/$t && cp seeds/$t/* corpus/$t/
done

T=1500   # 초 — smoke 는 60
# SLH-DSA
cargo +nightly fuzz run -O slh_verify_arbitrary -- -max_total_time=$T -max_len=20000 -len_control=0 -print_final_stats=1
cargo +nightly fuzz run -O -s none slh_sign_verify -- -max_total_time=$T -max_len=512 -print_final_stats=1
cargo +nightly fuzz run -O slh_hash_batch_diff  -- -max_total_time=$T -max_len=2048 -print_final_stats=1
cargo +nightly fuzz run -O slh_wots_fors_diff   -- -max_total_time=$T -max_len=4096 -print_final_stats=1
cargo +nightly fuzz run -O slh_keys_malformed   -- -max_total_time=$T -max_len=512 -print_final_stats=1
# BFV
cargo +nightly fuzz run -O bfv_params_try_new   -- -max_total_time=$T -max_len=600 -timeout=30 -print_final_stats=1
cargo +nightly fuzz run -O bfv_ct_malformed     -- -max_total_time=$T -max_len=256 -timeout=30 -print_final_stats=1
cargo +nightly fuzz run -O bfv_enc_differential -- -max_total_time=$T -max_len=640 -timeout=30 -print_final_stats=1

# seed 만 한 번씩 읽기 (회귀 확인, 수 초)
cargo +nightly fuzz run -O bfv_ct_malformed seeds/bfv_ct_malformed -- -runs=0
```

target 별 주의:

- **`slh_sign_verify` 는 `-s none`** (sanitizer 없음) 으로. 실행마다 키 생성 + 서명이라 ASan 에서 1–3 exec/s 이고
  campaign 25 분 × 2 동안 cov 가 4 분 만에 멈췄다. 라이브러리 crate 는 `#![forbid(unsafe_code)]` 라 ASan 이 지키는 것은
  주로 의존 crate 의 unsafe 다. 같은 seed corpus · 같은 60 s · 동시 실행 비교 (2026-12-02): ASan 198 runs →
  `-s none` **1,100 runs (5.6 배)**. sanitizer 가 다른 빌드는 flag 가 달라 `target/` 을 다시 빌드하므로
  `--target-dir target-none` 처럼 따로 두면 ASan 빌드와 번갈아 쓸 때 재빌드를 피한다. cov 숫자는 ASan 빌드와 비교할 수 없다.
- **`slh_verify_arbitrary` 의 `-max_len=20000 -len_control=0`**: 모드 2 (임의 길이 서명) 는 입력이 정확히 서명 길이일 때만
  FORS / hypertree 재계산까지 간다. libFuzzer 기본 `-max_len` 은 4096 이고 길이 제어는 수백 byte 에서 멈추므로
  full-length seed (`set{0,3,6,7,9,10}_m2_full` — SHA2 / SHAKE 의 128s 7,856 B, 192s 16,224 B, 128f 17,088 B) 와
  `-len_control=0` 을 같이 쓴다.
  **서명이 20,000 B 를 넘는 6 셋** (192f 35,664 B, 256s 29,792 B, 256f 49,856 B × SHA2 / SHAKE) 은 이 `-max_len` 에서
  모드 2 로 닿지 않는다 — 길이 맞는 변형 서명은 모드 1 (`set*_m1_honestpk`: 정상 공개키 아래에서 모든 byte 가 다른 서명,
  입력 2N + 11 B), 모드 4 (원소 교체 · 넓은 영역 덮어쓰기), 모드 0 이 본다. 모드 2 자체로 보려면:

  ```bash
  python3 seeds/slh_gen_seeds.py --large corpus/slh_verify_arbitrary     # 6 파일 ≈ 230 KB (commit 안 함)
  cargo +nightly fuzz run -O slh_verify_arbitrary -- -max_total_time=$T -max_len=50000 -len_control=0
  ```

  (60 s 비교: 130 exec/s 대 20,000 일 때 144 exec/s.) libFuzzer 는 새 feature 를 주는 입력만 corpus 에 남기므로
  full-length seed 는 시작할 때마다 실행은 되지만 변이의 출발점으로는 빠질 수 있다.
- **장시간 campaign 은 [`longrun.sh`](./longrun.sh)** (`./longrun.sh A && ./longrun.sh B` — 4 target 씩 동시, target 당
  ≈ 1 h 53 m, 끝난 chunk 는 건너뛰어 재개 가능, crash 는 `longrun-logs/FINDINGS`). 2026-12-02 실행: 8 target 0 crash
  (BFV §9, SLH §8). chunk 마다 corpus 를 다시 읽는다 — `slh_keys_malformed` 는 ≈ 6 exec/s 라 재적재에 ≈ 7 분.
- **`bfv_params_try_new` 의 RSS 증가는 ASan quarantine 이다 (누수 아님, BFV §9.3).** 1 h 53 m 한 process 에서 peak
  999 MB; 고정 corpus 15 회 재생이 기본 ASan 에서는 600 → 975 MB 로 늘고 `ASAN_OPTIONS=quarantine_size_mb=0` 에서는
  50–73 MB 로 평평하다. 긴 run 은 `-rss_limit_mb=4096` (`longrun.sh` 기본) 이면 되고, `oom-*` 가 나오면 그 입력을 단독으로
  다시 실행해 (`cargo +nightly fuzz run -O bfv_params_try_new <file>`) 재현되는지 먼저 본다.
- `-jobs` / `-fork` 로 worker 를 늘릴 때: SLH 하니스의 fixture 확인은 worker 마다 ≈ 0.15 s (이전 ≈ 26 s) 다.
- exec/s 는 공유 4-core 머신 수치다 — 절대값보다 target 간 비율로 볼 것. cov / ft 는 target 사이에서 비교할 수 없다.

crash 가 나면 `artifacts/<target>/crash-*` 에 입력이 남는다 — `cargo +nightly fuzz tmin -O <target> <file>` 로 줄여
`fuzz/regressions/<영역>/<이름>` 에 commit 하고 (입력, stack, 원인 가설) 을 해당 campaign 문서의 finding 절에 추가한다
(지금까지 commit 할 재현 입력이 없어 `regressions/` 는 없다).

## 4. fixture · seed 재생성

모두 결정적이다 (난수 없음) — 다시 만들면 commit 된 것과 같은 byte 가 나와야 한다 (`git status` 로 확인).

```bash
cd fuzz
# SLH 정상 (공개키, 서명) 12 벌 → fixtures/slh/<set>.{pk,sig} (24 파일, 313,536 B). stable, 수 초.
cargo run --release --example gen_slh_fixtures
cargo run --release --example gen_slh_fixtures -- --check    # 쓰지 않고 byte 비교 (다르면 exit 1)

# seed (fixture 다음에 — slh_verify_arbitrary 의 m1_honestpk 가 fixtures/slh/*.pk 를 읽는다)
python3 seeds/slh_gen_seeds.py seeds                         # slh_* 5 target
python3 seeds/gen_bfv_params_try_new.py seeds/bfv_params_try_new
python3 seeds/gen_bfv_campaign_seeds.py seeds                # bfv_ct_malformed, bfv_enc_differential
```

**fixture** (`fixtures/slh/`): `slh_verify_arbitrary` · `slh_keys_malformed` 가 쓰는 정상 키 (시드 `[1; N]`, `[2; N]`,
`[3; N]`) 와 `b"fuzz"` / 빈 ctx 의 deterministic 서명. 값의 정의는 `fuzz_targets/slh_common.rs` `honest_generate` 하나이고
생성기 (`examples/gen_slh_fixtures.rs`) 가 그것을 부른다. 하니스 (`fuzz_targets/slh_fixtures.rs`) 는 셋마다 처음 쓸 때
길이 · `PK.seed` · `verify` 를 확인해 **낡은 fixture 면 재생성 명령과 함께 panic** 한다. 서명 형식이나 정상 값의 정의를
바꾸는 라이브러리 변경 뒤에는 `--check` → 다르면 재생성해 commit. `corpus/` 가 아니라 `fixtures/` 에 두는 이유:
fuzzer 입력이 아니라 하니스의 일부다 (libFuzzer 가 줄이거나 지우면 안 된다).

**seed** (`seeds/<target>/`): 유효한 (그리고 경계에서 거부되는) 인코딩 — 각 (셋, 모드) 조합, `Ok` 경로, 한도
(k = 61 / 64 × 62-bit, N = 2^17 / 2^18 / 2^63), special prime 행 경계값을 처음부터 밟게 하는 출발점일 뿐이고 성질
판정은 하니스가 한다.

## 5. 입력 인코딩 (BFV)

SLH target 과 `bfv_enc_differential` 의 인코딩은 target 소스 상단 doc 과 campaign 문서에 있다.

### `bfv_params_try_new`

| offset | 의미 |
|---|---|
| 0 | `log₂N = b % 64` |
| 1 | flags: bit 0–1 생성자 (0 `try_new_auto_psi`, 1 `try_with_special_prime`, 2 `try_from_coeff_modulus`, 3 `try_new` ψ 지정), bit 2 = t 를 2^62 까지 (아니면 20 bit), bit 3 = `SparseTernary(byte 20)`, **bit 4–5 = 오차 분포** (아래), bit 7 = N 에 이 byte 를 더함 (2 의 거듭제곱 아님) |
| 2 | 소수 개수 `b % 64 + 1` (지원 범위의 N 에선 `N·k ≤ 2^14` 로 줄임) |
| 3 | 분포 0: `η = b % 40`. 분포 2 · 3: Gaussian `σ = b / 4` (b < 2 는 범위 밖 → `Err`) |
| 4..12 | t (LE u64) |
| 12..20 | special prime (아래 소수 인코딩) |
| 20 | sparse weight / single-prime relin base (`1 + b % 32`) |
| 21 | 회전 step (i8, `% N/2`); 분포 3 에서는 Gaussian tail bound 로도 쓴다 |
| 22 + 8i | i 번째 소수 (LE u64): 하위 2 bit = 0 → `((raw ≫ 20) mod 2^40)·2N + 1`, 1 → raw 그대로, 2 → `2^(59 + (raw ≫ 2 & 3))` 아래 `(i + (raw ≫ 4 & 63))` 번째 실제 NTT 소수, 3 → `((raw ≫ 8) mod 2^52)·2N + 1` |

오차 분포 (flags bit 4–5 — 이 두 bit 가 0 인 입력은 CBD(η)):

| bit 4–5 | 분포 |
|---|---|
| 0 | CBD(η) |
| 1 | `ErrorDist::gaussian_he_standard()` (σ = 3.19, tail bound 44) |
| 2 | `ErrorDist::try_gaussian(byte 3, 4)` — σ ∈ [0, 63.75] |
| 3 | `ErrorDist::try_gaussian_with_tail_bound(byte 3, 4, byte 21)` — 대부분 범위 밖 |

Gaussian (1–3) 은 CBD(1) 로 만든 params 에 `with_error_dist` 로 얹는다 (single-prime · RNS 둘 다). 하니스가 보는 것:
σ / tail bound 범위 판정이 맞는지, `Ok` 면 `2·max|e| <` 모든 modulus (special prime 포함) 이고 getter 가 그 분포를
돌려주는지, 하위 level 이 분포를 이어받는지, 그리고 재검증을 통과한 params 로 fresh 복호 · 파이프라인 전체가
성립하는지 (σ = 63.75, `|e| ≤ 861` 까지).

정확성 oracle 이 "budget ≥ 30" 인 이유: budget 은 `[t·m̃]_Q` 의 centered 크기라 잡음이 이미 Q/2 를 넘어 wrap 한 계수는
확률 2^−B 로 "budget ≥ B" 로 보인다 (q = 17, t = 8 은 fresh 부터 budget 1 인데 복호가 틀린다 — 확장 중 발견).

### `bfv_ct_malformed`

byte 를 앞에서부터 소비 (모자라면 0).

- **첫 byte**: bit 0–1 = 경우 (0–1 RNS 암호문, 2 RNS 키 · 평문, 3 single-prime). fixture pool (오차 분포) =
  `(first ≫ 2) % 3` — 0 CBD(1), 1 Gaussian σ = 3.19, 2 Gaussian σ = 8. **bit 2–7 전부** 가 pool 에 들어간다.
- RNS 암호문 (경우 0–1): level (`% 3`), 출발 암호문 (2 / 3 성분), 변형 횟수 (`% 5`), 변형들, Galois 원소 · step 선택,
  mod switch 의 `(from, to)` (`% 5` — level 0..2, special prime 이 다른 params, N 이 다른 params).
- 변형 1 개 = op (`% 10`: 0–2 값 덮어쓰기, 3 행 길이, 4 행 삭제, 5 행 추가, 6 성분 삭제, 7 성분 복제, 8 빈 성분,
  9 전부 삭제) + 성분 index + op 별 인자. 덮어쓸 값 (`% 6`): `q`, `q − 1`, `u64::MAX`, 0, `q + byte`, 임의 u64.
- RNS 키 · 평문 (경우 2) 의 공개키 부분:

| 순서 | 의미 |
|---|---|
| 1 | level `% 3` (params 와 그 level 의 `k`) |
| 2 | shape: bit 0 = 출발 모양 (0 key level `k + 1` 행, 1 data level `k` 행), `(≫1) % 5` = b 의 행 수, `(≫4) % 5` = a 의 행 수 (0 그대로, 1 → `k − 1`, 2 → `k`, 3 → `k + 1`, 4 → `k + 2`) |
| 3 | P 행 변형 횟수 `% 4`, 각각: selector (bit 0 = a (0 이면 b), bit 1 = 0 이면 index k 행 · 1 이면 마지막 행, `(≫2) % 6` = 값 `P`, `P − 1`, `u64::MAX`, `0`, `P + 1 + byte`, `q_{k−1}`, bit 7 = 행 전체), 열 index `% N`, (값 4 면 byte 1 개) |
| 4 | 일반 변형 횟수 `% 3` + 변형들 (위 "변형 1 개" — modulus 목록이 `[q_0 … q_{k−1}, P]`) |
| 5 | 평문 변형 `% 5` (+ 인자), RNG seed (u64) |

  이어서 key-switching key / 비밀키 / Galois keygen 부분 (target 소스의 `rns_key_case`).
