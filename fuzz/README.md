# Fuzz targets (cargo-fuzz / libFuzzer, nightly)

자체 workspace — stable `cargo test --workspace` 에 포함되지 않는다.

```bash
rustup toolchain install nightly && cargo install cargo-fuzz
cd fuzz
# -max_len=20000: 모드 2 가 길이 맞는 (17,088 B) 임의 서명을 만들 수 있게 — libFuzzer 기본은 4096
cargo +nightly fuzz run -O slh_verify_arbitrary -- -max_len=20000 -max_total_time=180
cargo +nightly fuzz run -O slh_sign_verify      -- -max_total_time=180
mkdir -p corpus/bfv_params_try_new && cp seeds/bfv_params_try_new/* corpus/bfv_params_try_new/
cargo +nightly fuzz run -O bfv_params_try_new   -- -max_total_time=180
```

| target | 성질 | 2026-11-10 (ASan, 180 s) |
|---|---|---|
| `slh_verify_arbitrary` | 공격자 입력 (pk / sig / msg / ctx) 에 verify 가 panic 없이 false; 정상 서명 XOR 변형은 원본일 때만 true | 115k runs, 0 crash |
| `slh_sign_verify` | 임의 시드·opt_rand·msg·ctx → 서명 검증 true, 1 bit flip → false (verify-before-release 가 Err 내면 crash) | 12k runs, 0 crash |
| `bfv_params_try_new` | 결정 A3: `try_new*` 는 어떤 (n, q_i, t, η, secret) 에도 panic 없이 Ok/Err; Ok 면 keygen→encrypt→decrypt round-trip (잡음 여유 있을 때) | 228k runs, 0 crash, Ok 경로 ≈ 2k 회/분 |

2026-12-01 재실행 (audit 패치 후, ASan, 각 75 s): `slh_verify_arbitrary -max_len=20000` 61k runs / 0 crash —
모드 1 · 2 가 이제 깊은 검증 경로 (FORS / hypertree 재계산) 까지 들어가고, 모드 3 은 ctx > 255 거부를 본다.
`slh_sign_verify` 10.7k runs / 0 crash (서명이 빨라져 exec/s 가 ~2× — 이전 12k runs / 180 s).

`seeds/` 는 손으로 만든 유효 파라미터 인코딩 (Ok 경로를 바로 밟게). `corpus/`, `artifacts/` 는 gitignore.
