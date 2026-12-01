# Fuzz targets (cargo-fuzz / libFuzzer, nightly)

자체 workspace — stable `cargo test --workspace` 에 포함되지 않는다.

```bash
rustup toolchain install nightly && cargo install cargo-fuzz
cd fuzz
# -max_len=20000: 모드 2 가 길이 맞는 (17,088 B) 임의 서명을 만들 수 있게 — libFuzzer 기본은 4096
cargo +nightly fuzz run -O slh_verify_arbitrary -- -max_len=20000 -max_total_time=180
cargo +nightly fuzz run -O slh_sign_verify      -- -max_total_time=180
mkdir -p corpus/bfv_params_try_new && cp seeds/bfv_params_try_new/* corpus/bfv_params_try_new/
cargo +nightly fuzz run -O bfv_params_try_new   -- -max_total_time=240 -max_len=600
cargo +nightly fuzz run -O bfv_ct_malformed     -- -max_total_time=120 -max_len=256
```

| target | 성질 | 2026-11-10 (ASan, 180 s) |
|---|---|---|
| `slh_verify_arbitrary` | 공격자 입력 (pk / sig / msg / ctx) 에 verify 가 panic 없이 false; 정상 서명 XOR 변형은 원본일 때만 true | 115k runs, 0 crash |
| `slh_sign_verify` | 임의 시드·opt_rand·msg·ctx → 서명 검증 true, 1 bit flip → false (verify-before-release 가 Err 내면 crash) | 12k runs, 0 crash |
| `bfv_params_try_new` | 결정 A3 / BFV-2: `try_*` 생성자 4 종은 어떤 (n ≤ 2^63, q_i × 1..64, special prime, t < 2^62, η, secret) 에도 panic · hang 없이 Ok/Err; Ok + N ≤ 64 면 keygen → relin/Galois keygen → HomMul → relin → 회전 → `try_next_level_params`/mod switch → decrypt 전체가 panic 없이 돌고, noise budget ≥ 30 bit 인 단계는 평문 연산과 일치. single-prime 파이프라인과 `BatchEncoder::try_new` 포함 | (2026-11-10, 이전 target) 228k runs, 0 crash → **2026-12-01 확장판 (240 s, `-max_len=600`): 24.6k runs, 0 crash, cov 1904** — 실행당 파이프라인 전체라 ≈ 100 exec/s |
| `bfv_ct_malformed` | BFV-3: 정상 암호문 · 공개키 · 평가 키 성분 · 평문을 변형 (성분 / residue 행 추가·삭제·길이 변경, 값 = `q_i`, `q_i − 1`, `u64::MAX`, 임의) 해 모든 `try_*` (decrypt, budget, HomAdd, HomMul, relin, Galois / 회전, mod switch, encrypt, `KeySwitchKey` / `GaloisKeys` / `RelinKey::try_from_parts`, `RnsSecretKey::from_coeff_residues` / `at_level`, `SecretKey::from_coeffs`, keygen) 를 부른다 — RNS (3 level) 와 single-prime. panic 없음; `validate` 가 `Err` 면 `try_*` 도 `Err`; `Ok` 면 결과가 다시 `validate` 를 통과하고 panic API 와 같은 값 | **2026-12-01 (ASan, 120 s, `-max_len=256`): 450k runs, 0 crash** — 작성 중 하니스가 찾은 것: `try_mod_switch` 가 special prime 이 다른 params 쌍을 받아들임 (수정) |

2026-12-01 재실행 (audit 패치 후, ASan, 각 75 s): `slh_verify_arbitrary -max_len=20000` 61k runs / 0 crash —
모드 1 · 2 가 이제 깊은 검증 경로 (FORS / hypertree 재계산) 까지 들어가고, 모드 3 은 ctx > 255 거부를 본다.
`slh_sign_verify` 10.7k runs / 0 crash (서명이 빨라져 exec/s 가 ~2× — 이전 12k runs / 180 s).

`seeds/` 는 유효 (그리고 경계에서 거부되는) 파라미터 인코딩 — Ok 경로와 한도 (k = 61/64 × 62-bit, N = 2^17/2^18/2^63) 를
바로 밟게. `corpus/`, `artifacts/` 는 gitignore.

### `bfv_params_try_new` 입력 인코딩 (2026-12-01 변경 — 이전 corpus 는 버릴 것)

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

오차 분포 (flags bit 4–5, 2026-12-01 추가 — **이전 인코딩과 호환**: 이 두 bit 가 0 인 입력 (기존 seed · corpus) 은
이전과 똑같이 CBD(η) 로 해석된다):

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

2026-12-01 (오차 분포 추가 후, ASan, 60 s, `-max_len=600`, seed 24 개): **33.0k runs, 0 crash, cov 2305**.

### `bfv_ct_malformed` 입력 인코딩

byte 를 앞에서부터 소비 (모자라면 0). 첫 byte `% 4`: 0–1 = RNS 암호문, 2 = RNS 키 · 평문, 3 = single-prime.
- RNS 암호문: level (`% 3`), 출발 암호문 (2 / 3 성분), 변형 횟수 (`% 5`), 변형들, Galois 원소 · step 선택,
  mod switch 의 `(from, to)` (`% 5` — level 0..2, special prime 이 다른 params, N 이 다른 params).
- 변형 1 개 = op (`% 10`: 0–2 값 덮어쓰기, 3 행 길이, 4 행 삭제, 5 행 추가, 6 성분 삭제, 7 성분 복제, 8 빈 성분,
  9 전부 삭제) + 성분 index + op 별 인자. 덮어쓸 값 (`% 6`): `q`, `q − 1`, `u64::MAX`, 0, `q + byte`, 임의 u64.

seed 재생성: `python3 fuzz/seeds/gen_bfv_params_try_new.py fuzz/seeds/bfv_params_try_new`.

정확성 oracle 이 "budget ≥ 30" 인 이유: budget 은 `[t·m̃]_Q` 의 centered 크기라 잡음이 이미 Q/2 를 넘어 wrap 한 계수는
확률 2^−B 로 "budget ≥ B" 로 보인다 (q = 17, t = 8 은 fresh 부터 budget 1 인데 복호가 틀린다 — 확장 중 발견).
