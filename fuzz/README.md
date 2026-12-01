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
```

| target | 성질 | 2026-11-10 (ASan, 180 s) |
|---|---|---|
| `slh_verify_arbitrary` | 공격자 입력 (pk / sig / msg / ctx) 에 verify 가 panic 없이 false; 정상 서명 XOR 변형은 원본일 때만 true | 115k runs, 0 crash |
| `slh_sign_verify` | 임의 시드·opt_rand·msg·ctx → 서명 검증 true, 1 bit flip → false (verify-before-release 가 Err 내면 crash) | 12k runs, 0 crash |
| `bfv_params_try_new` | 결정 A3 / BFV-2: `try_*` 생성자 4 종은 어떤 (n ≤ 2^63, q_i × 1..64, special prime, t < 2^62, η, secret) 에도 panic · hang 없이 Ok/Err; Ok + N ≤ 64 면 keygen → relin/Galois keygen → HomMul → relin → 회전 → `try_next_level_params`/mod switch → decrypt 전체가 panic 없이 돌고, noise budget ≥ 30 bit 인 단계는 평문 연산과 일치. single-prime 파이프라인과 `BatchEncoder::try_new` 포함 | (2026-11-10, 이전 target) 228k runs, 0 crash → **2026-12-01 확장판 (240 s, `-max_len=600`): 24.6k runs, 0 crash, cov 1904** — 실행당 파이프라인 전체라 ≈ 100 exec/s |

2026-12-01 재실행 (audit 패치 후, ASan, 각 75 s): `slh_verify_arbitrary -max_len=20000` 61k runs / 0 crash —
모드 1 · 2 가 이제 깊은 검증 경로 (FORS / hypertree 재계산) 까지 들어가고, 모드 3 은 ctx > 255 거부를 본다.
`slh_sign_verify` 10.7k runs / 0 crash (서명이 빨라져 exec/s 가 ~2× — 이전 12k runs / 180 s).

`seeds/` 는 유효 (그리고 경계에서 거부되는) 파라미터 인코딩 — Ok 경로와 한도 (k = 61/64 × 62-bit, N = 2^17/2^18/2^63) 를
바로 밟게. `corpus/`, `artifacts/` 는 gitignore.

### `bfv_params_try_new` 입력 인코딩 (2026-12-01 변경 — 이전 corpus 는 버릴 것)

| offset | 의미 |
|---|---|
| 0 | `log₂N = b % 64` |
| 1 | flags: bit 0–1 생성자 (0 `try_new_auto_psi`, 1 `try_with_special_prime`, 2 `try_from_coeff_modulus`, 3 `try_new` ψ 지정), bit 2 = t 를 2^62 까지 (아니면 20 bit), bit 3 = `SparseTernary(byte 20)`, bit 7 = N 에 이 byte 를 더함 (2 의 거듭제곱 아님) |
| 2 | 소수 개수 `b % 64 + 1` (지원 범위의 N 에선 `N·k ≤ 2^14` 로 줄임) |
| 3 | `η = b % 40` |
| 4..12 | t (LE u64) |
| 12..20 | special prime (아래 소수 인코딩) |
| 20 | sparse weight / single-prime relin base (`1 + b % 32`) |
| 21 | 회전 step (i8, `% N/2`) |
| 22 + 8i | i 번째 소수 (LE u64): 하위 2 bit = 0 → `((raw ≫ 20) mod 2^40)·2N + 1`, 1 → raw 그대로, 2 → `2^(59 + (raw ≫ 2 & 3))` 아래 `(i + (raw ≫ 4 & 63))` 번째 실제 NTT 소수, 3 → `((raw ≫ 8) mod 2^52)·2N + 1` |

seed 재생성: `python3 fuzz/seeds/gen_bfv_params_try_new.py fuzz/seeds/bfv_params_try_new`.

정확성 oracle 이 "budget ≥ 30" 인 이유: budget 은 `[t·m̃]_Q` 의 centered 크기라 잡음이 이미 Q/2 를 넘어 wrap 한 계수는
확률 2^−B 로 "budget ≥ B" 로 보인다 (q = 17, t = 8 은 fresh 부터 budget 1 인데 복호가 틀린다 — 확장 중 발견).
