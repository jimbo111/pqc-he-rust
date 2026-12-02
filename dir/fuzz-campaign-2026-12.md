# SLH-DSA 장시간 fuzz 캠페인 (2026-12-01, 알려진 gap #2)

대상 커밋 = `2a47d1e` (12 파라미터 셋 + differential target) + seed `9d09eb7`, `fe8353a`.
5 target · 7 run · 총 **1,232,236 실행, 2.67 h (wall), crash 0 / assert 실패 0 / leak 0 / timeout · OOM 0**.
`slh_verify_arbitrary` 에서 보고된 **slow unit 1 개 (2 bytes, 10–11 s) 는 하니스의 1 회성 초기화 비용** (SHAKE-192s
정상 키 생성 + 서명, ASan) 이며 라이브러리 `verify` 의 문제가 아니다 (§4.2). 라이브러리 버그 · DoS 발견 없음.

## 1. 방법

| 항목 | 값 |
|---|---|
| 도구 | `rustc 1.102.0-nightly (ac8310ba6 2026-11-09)`, `cargo-fuzz 0.13.2`, `libfuzzer-sys 0.4.13` (stable 측정은 `rustc 1.97.0`) |
| 빌드 | `cargo +nightly fuzz run -O` — release + debug-assertions, **ASan** (cargo-fuzz 기본 sanitizer), SanitizerCoverage (inline 8-bit counter, PC table) |
| libFuzzer 옵션 | `-max_total_time=1500 -max_len=<target 별> -print_final_stats=1`, 나머지는 기본 (entropic schedule, `-timeout=1200`, `-rss_limit_mb=2048`, `-report_slow_units=10`, leak 검출 on). `slh_verify_arbitrary` 2 차 run 만 `-max_total_time=600 -len_control=0` |
| corpus | 시작 전 `seeds/<target>/*` 를 `corpus/<target>/` 로 복사 (`cp -n`). 1 차 run 은 seed 만, 2 차 run 은 1 차 run 이 남긴 corpus 위에서 |
| 머신 | Intel Xeon @ 2.10 GHz, 4 vCPU, 15 GiB RAM, Linux 6.18 — 다른 작업 lane 과 공유 |
| 동시성 | target 2 개씩 동시 (각 1 process, `-jobs` / `-fork` 없음). 일정 (UTC, 2026-12-01): 17:11–17:36 `slh_sign_verify` r1 ∥ `slh_verify_arbitrary` r1 → 17:36–18:01 `slh_hash_batch_diff` ∥ `slh_wots_fors_diff` → 18:01–18:26 `slh_keys_malformed` ∥ `slh_sign_verify` r2 → 18:26–18:36 `slh_verify_arbitrary` r2 (단독) |

exec/s 는 공유 머신 · 2 동시 실행 기준이다 — 절대값보다 target 간 비율로 볼 것.

## 2. target 별 결과

cov / ft 는 target binary 마다 계측 대상이 달라 **target 사이에서 비교할 수 없다** (같은 target 의 시작 → 끝 변화만 의미).
"시작" 은 seed (또는 이전 corpus) 를 다 읽은 직후의 `INITED` 줄.

| target | run | `-max_len` | wall (s) | 실행 수 | exec/s | cov / ft (시작 → 끝) | 최종 corpus (active) | 새 unit | peak RSS | crash | slowest unit |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `slh_sign_verify` | r1 | 512 | 1,502 | 2,530 | 1 | 2796 / 4461 → **2805 / 6722** | 455 / 90 KB | 449 | 385 MB | 0 | 0 s |
| `slh_sign_verify` | r2 | 512 | 1,504 | 1,895 | 1 | 2805 / 6722 → **2805 / 6963** | 461 / 89 KB | 74 | 274 MB | 0 | 0 s |
| `slh_verify_arbitrary` | r1 | 20,000 | 1,501 | 138,201 | 92 | 5506 / 9407 → **5815 / 11994** | 1061 / 40 KB (lim 215) | 1,680 | 408 MB | 0 | **11 s** |
| `slh_verify_arbitrary` | r2 (600 s, `-len_control=0`) | 20,000 | 602 | 53,658 | 89 | 5815 / 11897 → **5822 / 12031** | 973 / 47 KB (최대 17,090 B) | 185 | 395 MB | 0 | **10 s** |
| `slh_hash_batch_diff` | r1 | 2,048 | 1,502 | 928,338 | 618 | 2780 / 4961 → **3031 / 9382** | 802 / 29 KB (lim 2048) | 3,097 | 534 MB | 0 | 0 s |
| `slh_wots_fors_diff` | r1 | 4,096 | 1,503 | 95,999 | 63 | 4525 / 7916 → **5016 / 12653** | 810 / 42 KB (lim 149) | 1,485 | 518 MB | 0 | 0 s |
| `slh_keys_malformed` | r1 | 512 | 1,505 | 11,615 | 7 | 9757 / 13444 → **10738 / 19184** | 1693 / 68 KB (lim 135) | 1,723 | 457 MB | 0 | 0 s |
| **합계** | 7 run | | 9,619 | **1,232,236** | | | | | | **0** | |

모든 run 의 종료 코드 0 (`EXIT 0`), `artifacts/` 에는 `slow-unit-00b28ff0…` 하나뿐 (crash- / leak- / timeout- / oom- 없음).
corpus 디렉터리 파일 수 (축소 전 unit 포함, gitignore): `slh_verify_arbitrary` 1431, `slh_sign_verify` 529,
`slh_hash_batch_diff` 1022, `slh_wots_fors_diff` 891, `slh_keys_malformed` 1726.

관찰:

- `slh_sign_verify` 는 r1 의 #470 실행 (시작 후 ≈ 4 분) 에서 cov 2805 에 도달한 뒤 r2 (25 분) 동안 cov 가 **한 번도 늘지 않았다** (ft 만 +241).
  실행당 키 생성 + 서명 (+ 4 번에 1 번 재서명) 이라 ASan 에서 1 exec/s — 깊이가 얕다 (§5).
- `slh_verify_arbitrary` r1 은 길이 제어가 lim 215 에서 멈춰 모드 2 의 "길이 맞는 임의 서명" (깊은 경로) 을 만들지
  못했다. `fe8353a` 가 full-length seed 3 개 (SHA2-128s 7,858 B / SHA2-128f 17,090 B / SHA2-192s 16,226 B) 를 넣고 r2 를
  `-len_control=0` 으로 돌렸다. full-length seed 를 포함한 `INITED` cov 는 r1 끝과 같은 5815 였고 (seed 의 깊은 경로는
  모드 0 / 1 / 4 가 이미 밟던 코드), 이후 변이에서 +7 (5822, 마지막 증가 #32205 — 짧은 입력) 이 나왔다.
- `slh_hash_batch_diff` 는 618 exec/s 로 유일하게 실행 수가 충분하다 (92 만). lim 이 `-max_len` (2048) 까지 자랐다.
- `slh_wots_fors_diff` · `slh_keys_malformed` 의 lim 은 149 / 135 에 머물렀지만 두 target 은 입력을 순환 cursor
  (`slh_common.rs` `Cur`) 로 읽어 길이가 짧아도 모든 인자를 채우므로 큰 제약은 아니다.

## 3. 각 target 이 단언하는 것 (소스 기준)

입력 첫 byte = 파라미터 셋 (`fuzz_targets/slh_common.rs` 표: 0–5 = f 변종, 6–11 = s 변종). 서명을 만드는 target 은
`% 6` (f 변종만), 검증만 하는 target 은 `% 12`.

### `slh_sign_verify` (f 변종 6 셋)

입력 `set ‖ SK.seed ‖ SK.prf ‖ PK.seed ‖ opt_rand ‖ flip (3) ‖ extra ‖ ctx_len ‖ ctx ‖ msg`.

- 임의 시드로 `SigningKey::from_seeds` → `sign_with_randomness` 가 반드시 `Ok` (verify-before-release 가 정상 키에서
  `FaultDetected` 를 내면 crash), 서명 길이 = `sig_bytes()`.
- `verify` = true, `verify_strict` = `Ok(())`, hazmat `slh_verify` = true; `to_bytes` → `hazmat::split_sk` 레이아웃이 시드 · 공개키와 일치.
- `extra % 4 == 0` 이면 hazmat `slh_sign` 으로 다시 서명해 **byte 단위 동일** (결정성, batched 경로에 호출 간 상태 없음).
- 입력이 고른 1 bit 를 뒤집은 서명, 1 byte 늘린 메시지, 1 byte 늘린 ctx, ctx / msg 경계를 1 byte 옮긴 입력 → 모두 거부.

### `slh_verify_arbitrary` (12 셋 — s 변종 포함)

셋마다 고정 시드 (1, 2, 3) 의 정상 (공개키, `b"fuzz"` / 빈 ctx 결정적 서명) 을 process 당 한 번 만들어 `OnceLock` 에 둔다. `mode % 5`:

- 0: 정상 서명의 흩어진 위치 (`i · 977 mod len`) 에 입력을 XOR → 결과가 원본과 같을 때만 true.
- 1: 임의 공개키 · ctx · 메시지 + 정상 서명 XOR 순환 mask (길이 항상 맞음 → FORS / hypertree 재계산까지) → true 는
  입력이 정확히 정상일 때뿐, `verify_strict` 와 `verify` 결과 일치.
- 2: 임의 ctx + 임의 길이 서명 — 길이가 정확히 `sig_bytes` 면 깊은 경로, true 는 정상 서명일 때뿐.
- 3: ctx > 255 bytes 는 정상 서명이어도 거부.
- 4: 서명을 N-byte 원소 열로 보고 원소 교체 / 맞바꿈 / 복사 / 넓은 영역 덮어쓰기 / 1..=2N bytes 길이 변경 → 원본과 같을 때만 true.

### `slh_hash_batch_diff` (hash 인스턴스 6 개)

`Sha2Hash<16/24/32>`, `ShakeHash<16/24/32>` 의 batched · 제자리 메서드 (`prf_many`, `f_many`, `chains_inplace`,
`chain_inplace`, `prf_into`, `f_into`, `h_into`, `t_l_into`) 가 `Vec` 을 돌려주는 scalar 메서드 (`prf`, `f`, `h`, `t_l` —
ACVP · liboqs 가 고정하는 경로) 를 원소마다 부른 것과 **byte 단위로 같다**. SHAKE 는 4-way Keccak (`keccak_x4`) 대 scalar
sponge. 원소 수 0..=9 (4-way 묶음 경계 · 꼬리), 30..=70, WOTS+ 의 35 / 51 / 67, chain 길이 · 시작 u8 전 범위.
추가로 `chains_inplace` 가 caller 의 hash address 필드를 무시함, `H(l, r) = T_l(l ‖ r)`, `t_l` 입력 0..=600 B (블록 경계).

### `slh_wots_fors_diff` (12 셋)

target 안에 FIPS 205 Alg 4–8, 14–17 을 `prf / f / h / t_l` 만으로 다시 쓴 scalar 기준 구현과 비교. `op % 4`:

- 0: `msg_to_chain_digits`, `wots_sign`, `wots_pkgen` 이 기준과 같고 `wots_pk_from_sig(wots_sign(msg)) = wots_pkgen`.
- 1: 임의 WOTS+ 서명에 대한 `wots_pk_from_sig` (verify 모양 chain) = 기준.
- 2: `fors_node(i, z ≤ 4)` = 묶음 없는 재귀 기준 (높이 2 묶음 경로 포함).
- 3 (A ≤ 9 인 f 변종만, 아니면 op 2): `fors_msg_to_indices` = 기준 `base_2^b`, `fors_sign` 의 secret leaf 전부와 고른
  트리의 auth path (높이 ≤ 4) = 기준, `fors_pk_from_sig(fors_sign(md)) = T_k(roots)`, 서명 1 byte 변조 → 다른 공개키.

### `slh_keys_malformed` (12 셋, 서명이 실제로 도는 것은 f 변종)

`op % 5`:

- 0: `SigningKey::from_bytes` / `VerifyingKey::from_bytes` / `hazmat::split_sk` 는 길이가 정확할 때만 Ok, `from_seeds` 는
  세 시드가 모두 N 일 때만 Ok (아니면 `InvalidLength`), `Debug` 는 `SigningKey(<redacted>)`.
- 1: 임의 `SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root` 로 서명 — `PK.root` 가 시드에서 나온 값이면 Ok + 검증 + 정상 키 서명과 동일,
  아니면 **반드시 `FaultDetected`** (일관되지 않은 키로 서명이 밖으로 나오지 않음).
- 2: `sign_with_randomness` 오류 우선순위 — opt_rand 길이 ≠ N → `InvalidLength`, 그다음 ctx > 255 → `ContextTooLong`.
- 3: hazmat `slh_verify` / `slh_verify_internal` 에 임의 길이 `PK.seed` / `PK.root` → panic 없이 false, true 는 정상 입력일 때뿐.
- 4: 실패하는 RNG 에 `try_generate` / `try_sign` 은 `Err(Rng)`; 정상 RNG 의 hedged `sign` = 같은 stream 첫 N bytes 를 준 `sign_with_randomness`.

## 4. Finding

### 4.1 crash · 단언 실패 없음

1.23 M 실행 동안 panic, 단언 실패, ASan 보고, leak 이 하나도 없었다. 특히 차등 target 두 개
(`slh_hash_batch_diff` 92.8 만, `slh_wots_fors_diff` 9.6 만 실행) 에서 4-way Keccak · midstate chain · WOTS+ / FORS
묶음 경로가 scalar 기준과 어긋난 입력이 없었다.

### 4.2 slow unit `slow-unit-00b28ff06b788b9b67c6b259800f404f9f3761fd` — 하니스 비용, 라이브러리 DoS 아님

입력은 `0a 00` (base64 `CgA=`) — set 10 (**SHAKE-192s**), mode 0, 나머지 없음. SHA-1 이 seed
`fuzz/seeds/slh_verify_arbitrary/set10_m0_honest` 와 같다 (`00b28ff06b788b9b67c6b259800f404f9f3761fd`). 즉 fuzzer 가 만든
입력이 아니라 seed 이고, 두 run 모두 corpus 를 크기순으로 읽는 초기 단계 (`INITED` 이전) 에서 보고되었다.

이 입력이 하는 일: `honest::<SlhDsaShake192s>(10)` 의 `OnceLock` 초기화 (`from_seeds` — 최상위 XMSS 트리 계산,
`sign_deterministic` — 서명 + verify-before-release) → mode 0, 변형 없는 정상 서명 `verify` 한 번.

**측정 1 — ASan 하니스, 같은 process 에서 같은 입력 2 번** (첫 번째 = 초기화 + verify, 두 번째 = verify 만):

| set | 첫 실행 (ms) | 두 번째 (ms) | set | 첫 실행 (ms) | 두 번째 (ms) |
|---|---|---|---|---|---|
| 0 SHA2-128f | 21 | 1 | 6 SHA2-128s | 356 | 0 |
| 1 SHA2-192f | 41 | 2 | 7 SHA2-192s | 1,069 | 1 |
| 2 SHA2-256f | 65 | 1 | 8 SHA2-256s | 963 | 1 |
| 3 SHAKE-128f | 257 | 12 | 9 SHAKE-128s | 5,415 | 3 |
| 4 SHAKE-192f | 444 | 18 | **10 SHAKE-192s** | **8,993** | **6** |
| 5 SHAKE-256f | 748 | 16 | 11 SHAKE-256s | 7,485 | 9 |

단독 `cargo +nightly fuzz run -O slh_verify_arbitrary <slow-unit>` 는 8,974 ms / 9,396 ms (동시 실행 BFV fuzz 1 core).
**9 초 중 verify 는 6 ms, 나머지 ≈ 99.9 % 는 정상 키 생성 + 서명** 이다.

**측정 2 — release (ASan 없음, stable `rustc 1.97.0`), 별도 프로그램** (keygen · sign 은 1 회, verify 는 15 회 중앙값):

| set | keygen (ms) | sign (ms) | verify 정상 | 1 byte 변조 서명 | 의사난수 서명 | 의사난수 공개키 |
|---|---|---|---|---|---|---|
| SHA2-128f | 0.32 | 7.2 | 0.42 | 0.38 | 0.41 | 0.39 |
| SHA2-192f | 0.42 | 13.9 | 0.71 | 0.69 | 0.67 | 0.71 |
| SHA2-256f | 1.17 | 30.2 | 0.84 | 0.87 | 0.91 | 0.88 |
| SHAKE-128f | 1.96 | 29.8 | 1.87 | 1.75 | 1.74 | 1.73 |
| SHAKE-192f | 1.66 | 49.5 | 2.38 | 2.39 | 2.41 | 2.43 |
| SHAKE-256f | 4.27 | 101.8 | 2.39 | 2.32 | 2.67 | 3.71 |
| SHA2-128s | 18.9 | 128.2 | 0.11 | 0.10 | 0.11 | 0.10 |
| SHA2-192s | 21.0 | 246.4 | 0.21 | 0.21 | 0.21 | 0.22 |
| SHA2-256s | 14.4 | 278.9 | 0.33 | 0.31 | 0.31 | 0.31 |
| SHAKE-128s | 68.3 | 708.7 | 0.57 | 0.53 | 0.60 | 0.58 |
| **SHAKE-192s** | **114.2** | **1,341.3** | **1.11** | 0.83 | 0.78 | 0.76 |
| SHAKE-256s | 94.6 | 1,024.2 | 1.20 | 1.15 | 1.23 | 1.19 |

(verify 열은 ms. 공유 머신 · 1 회 측정이라 keygen · sign 은 ±20 % 정도 흔들릴 수 있다.)

- 공격자 입력 (변조 서명, 의사난수 서명, 의사난수 공개키) 의 verify 는 **모든 셋에서 0.1–3.7 ms** 이고 정상 서명과
  같은 크기다. s 변종 verify 는 f 변종보다 오히려 싸다 (hypertree 층 d 가 적다).
- SHAKE-192s 초기화 ≈ 1.46 s (release) × ASan · 계측 ≈ 6× = 9 s. SHAKE-192s 가 SHAKE-256s 보다 느린 것은 release 에서도
  같다 (h' = 9 — 512-leaf XMSS 트리 — 대 256s 의 h' = 8).
- verify 비용의 상한은 입력과 무관하게 파라미터로 정해진다: hazmat `slh_verify` / `slh_verify_internal` 은 서명 · 키 조각
  길이를 계산 전에 검사하고 (`hazmat.rs` `sig.len() != P::sig_bytes()`), 그 뒤 일은 FORS k·a 개 H + hypertree d 층 ×
  (WOTS+ chain, XMSS auth h' 개) 고정 횟수다. 공격자가 바꿀 수 있는 것은 WOTS+ chain 걸음 수 (digit 가 0 이면 15 걸음) 뿐 —
  평균 7.5 걸음 대비 최대 ≈ 2× 이고 그마저 메시지 digest 를 맞추려면 hash grinding 이 필요하다. 메시지 길이에 비례하는
  H_msg 1 회는 서명 방식 자체의 성질이다.
- 왜 SHAKE-192s 만 보고되었나: libFuzzer 는 한 unit 이 `-report_slow_units` (기본 10 s) 이상이고 이전 최장의 1.1 배를
  넘을 때만 `slow-unit-` 을 쓴다. 2 target 동시 실행 부하에서 SHAKE-192s 첫 실행이 10–11 s 로 문턱을 넘었고,
  SHAKE-256s (7.5 s) · SHAKE-128s (5.4 s) 는 문턱 아래였다. 두 run 모두 같은 seed 라 같은 파일 이름이다.

**판정: 하니스 쪽 비용 (ASan 아래 s 변종 정상 키 생성 + 서명, process 당 셋마다 1 회).** 라이브러리 `verify` 는 공격자
입력에서 ms 단위이며 DoS finding 이 아니다. 라이브러리 버그가 아니므로 `fuzz/regressions/` 에 회귀 입력을 추가하지 않았다
(artifact 는 gitignore 된 `fuzz/artifacts/` 에 남아 있고, 같은 내용이 seed `set10_m0_honest` 로 이미 커밋되어 있다).

하니스 개선안 (이번 작업에서는 바꾸지 않음):

1. **고정 fixture**: 정상 (공개키, 서명) 은 시드 1 / 2 / 3 · `b"fuzz"` 로 결정적이므로 release 빌드로 한 번 만들어
   `include_bytes!` 로 넣고, 하니스는 시작 시 verify 만 한 번 (ms) 한다 — ASan 아래 keygen · sign 이 사라진다. 서명 12 개
   합계 ≈ 313 KB (+ 공개키 576 B). 생성 스크립트가 라이브러리와 어긋나면 시작 시 verify 가 즉시 실패하므로 안전하다.
2. **`fuzz_target!(init: …)`** (libfuzzer-sys 0.4.13 지원): 12 셋 초기화를 `LLVMFuzzerInitialize` 로 옮기면 어떤 unit 에도
   시간이 귀속되지 않아 slow-unit 보고가 사라진다. 다만 process 시작마다 ASan 에서 ≈ 26 s (위 표 첫 실행 합 25.9 s) 가 들고,
   `-jobs` / `-fork` worker 마다 반복된다.
3. 최소 조치: 이 target 에만 `-report_slow_units=30` — 보고만 감춘다. 진짜 느린 verify 를 놓칠 수 있어 1 · 2 보다 못하다.

`slh_keys_malformed` 의 `honest()` 도 같은 모양 (f 변종 6 셋, 첫 실행 ≤ 0.75 s) 이라 지금은 문제없지만 1 을 적용한다면 함께.

## 5. 한계

- **`slh_sign_verify` 깊이가 낮다** — ASan 에서 실행당 0.02 s (SHA2-128f) … 1.8 s (SHAKE-256f, ctx 있는 seed) 라 평균
  ≈ 1 exec/s, 두 run 합쳐 4,425 실행 (셋당 ≈ 740). bit flip 단언은 실행당 bit 1 개라 서명 bit 수 (SHA2-128f 136,704 …
  SHAKE-256f 398,848) 에 비해 표본이 매우 적다. r2 에서 cov 증가 0 — 이 속도로 더 돌려도 얻는 것이 적다.
  라이브러리 crate 는 `#![forbid(unsafe_code)]` 이므로 이 target 은 `-s none` (sanitizer 없음) 으로 돌려 exec/s 를 수 배
  올리는 편이 낫다 (ASan 이 지키는 것은 주로 의존 crate 의 unsafe 다).
- **s 변종 서명은 fuzz 하지 않았다** — `slh_sign_verify` 는 f 변종만, `slh_keys_malformed` 는 s 변종의 Ok 경로를 건너뛴다.
  s 변종 서명 경로는 NIST ACVP (12 셋) 와 liboqs 0.15 양방향 cross-check 가 지킨다. FORS 서명 전체 차등 (`slh_wots_fors_diff`
  op 3) 도 A ≤ 9 인 f 변종만 — s 변종 FORS 는 `fors_node` z ≤ 4 까지만.
- **`slh_verify_arbitrary` 모드 2 의 깊은 경로 (길이 맞는 임의 서명) 는 seed 가 있는 3 셋 (SHA2-128s, SHA2-128f, SHA2-192s)
  에서만 확실히 밟혔고** 그것도 r2 의 600 s 동안만이다. 길이가 같은 SHAKE-128s / 128f / 192s 는 첫 byte 변이로만 닿고,
  서명이 20,000 B 를 넘는 6 셋 (192f, 256f, 256s × 2 계열) 은 `-max_len=20000` 때문에 불가능하다. 나머지 셋의 길이 맞는 임의 서명은 모드 0 / 1 / 4 (정상 서명
  위 변형) 로만 본다. r1 의 길이 제어는 lim 215 에서 멈췄다.
- coverage 는 hash 내부가 거의 직선 코드라 빨리 포화한다 — cov 가 멈췄다고 값 공간을 다 본 것은 아니다. 차등 target 두 개가
  이를 보완하지만 그 효과는 실행 수 (`slh_hash_batch_diff` 92.8 만, `slh_wots_fors_diff` 9.6 만) 에 비례한다.
- 각 run 25 분 (r2 10 분), 단일 머신 · 단일 process — `-jobs` / `-fork` 병렬, 수 시간 단위 run, 다른 sanitizer (MSan,
  UBSan) 는 하지 않았다. exec/s 는 다른 lane 과 공유한 4-core 머신 수치다.
- 이전 형식 corpus (2026-11, set byte 없음) 는 쓰지 않았다 — 입력 인코딩이 바뀌어 의미가 없다.

## 6. 재현

```bash
cd fuzz
cargo +nightly fuzz build -O                      # 7 target 전부 (ASan)

# 캠페인 (run 하나 = 아래 one(); 2 개씩 동시)
one() { # name max_len
  mkdir -p corpus/$1 && cp -n seeds/$1/* corpus/$1/
  cargo +nightly fuzz run -O $1 -- -max_total_time=1500 -max_len=$2 -print_final_stats=1
}
one slh_sign_verify 512 & one slh_verify_arbitrary 20000 & wait
one slh_hash_batch_diff 2048 & one slh_wots_fors_diff 4096 & wait
one slh_keys_malformed 512 & one slh_sign_verify 512 & wait          # 두 번째 slh_sign_verify = r2 (r1 corpus 위)
cargo +nightly fuzz run -O slh_verify_arbitrary -- \
  -max_total_time=600 -max_len=20000 -len_control=0 -print_final_stats=1   # r2

# slow unit 재현 (artifact 와 같은 내용의 seed)
cargo +nightly fuzz run -O slh_verify_arbitrary seeds/slh_verify_arbitrary/set10_m0_honest   # ≈ 9 s

# 초기화 대 verify 분리: 셋마다 같은 2-byte 입력 (set, 0) 을 두 번 — 두 번째는 OnceLock 이 차 있어 verify 만
D=$(mktemp -d); A=""
for k in $(seq 0 11); do printf "\\x$(printf %02x $k)\\x00" > $D/s${k}_a; cp $D/s${k}_a $D/s${k}_b; A="$A $D/s${k}_a $D/s${k}_b"; done
./target/x86_64-unknown-linux-gnu/release/slh_verify_arbitrary $A 2>&1 | grep Executed
```

release 측정 프로그램 (§4.2 측정 2) 은 `slh-dsa` 를 path 의존으로 둔 별도 binary crate 의 `main` 이다 — 셋마다:

```rust
let sk = SigningKey::<P>::from_seeds(&vec![1; n], &vec![2; n], &vec![3; n]).unwrap(); // keygen 시간
let sig = sk.sign_deterministic(b"fuzz", b"").unwrap();                               // sign 시간
let vk = sk.verifying_key();
// verify 15 회 중앙값: (vk, sig) 정상 / sig[len/2] ^= 1 / xorshift 의사난수 서명 /
// VerifyingKey::from_bytes(의사난수 2N bytes) + 정상 서명 — 정상만 true 인지 assert
```

(`cargo build --release` — 워크스페이스 `Cargo.lock` 을 복사해 `--offline` 으로 빌드.)

## 7. 후속 조치 (2026-12-02 — 위 본문은 캠페인 당시 기록 그대로)

- **§4.2 개선안 1 (고정 fixture) 적용.** `slh_verify_arbitrary` · `slh_keys_malformed` 의 정상 (키, 서명) 은 이제
  `fuzz/fixtures/slh/<set>.{pk,sig}` (24 파일, 313,536 B — 같은 시드 1 / 2 / 3 · `b"fuzz"` · 빈 ctx) 를 `include_bytes!` 로
  읽는다 (`fuzz_targets/slh_fixtures.rs`). 셋마다 처음 쓸 때 길이 · `PK.seed` · `verify` 를 확인하고 틀리면 재생성 명령과
  함께 panic 한다 (서명 1 byte 를 바꿔 확인: `stale fixture … signature does not verify`). 생성 · byte 비교:
  `cd fuzz && cargo run --release --example gen_slh_fixtures [-- --check]` (stable, 수 초).
  ASan 첫 입력 지연 (셋마다 `(set, 0)` 2-byte 입력, 같은 process, 12 셋 첫 실행 합, 3 회):
  **25.7 / 23.6 / 26.9 s → 0.151 / 0.155 / 0.159 s**; SHAKE-192s 8.0–8.7 s → 13 ms (그중 verify 6 ms). slow unit 보고가
  사라진다 (60 s smoke: `slowest_unit_time_sec` 0). `slh_keys_malformed` (f 변종 6 셋 합): 1,387 ms → 43 ms.
  이 target 들은 더 이상 keygen · sign 코드를 실행하지 않으므로 `slh_verify_arbitrary` 의 cov 숫자는 §2 표와 비교할 수 없다
  (seed 만 읽은 `INITED` cov 3219).
- **§5 모드 2 깊은 경로 seed 보강.** `seeds/slh_verify_arbitrary/set{9,3,10}_m2_full` (SHAKE-128s 7,858 B / SHAKE-128f
  17,090 B / SHAKE-192s 16,226 B) 추가 — 서명 ≤ 20,000 B 인 여섯 셋 모두 full-length seed 가 있다. 깊은 경로에 닿는지는
  실행 시간으로 확인했다 (ASan, 같은 process, ms): full-length seed = 정상 서명 verify 와 같고 (SHAKE-128f 13 / 13,
  SHAKE-128s 4 / 4, SHAKE-192s 7 / 7), 마지막 1 byte 를 뗀 입력 = 0.
  **서명 > 20,000 B 의 6 셋 (192f, 256f, 256s)**: 권장 `-max_len=20000` 에서는 모드 2 로 닿지 않는다. 대신
  (a) 새 seed `set*_m1_honestpk` (12 셋 전부, 2N + 11 B) — 모드 1 에 **정상 공개키** · 정상 메시지 · 빈 ctx + 4-byte 순환
  mask: 정상 키 아래에서 길이는 맞고 모든 byte 가 정상 서명과 다른 서명 (verify + `verify_strict` 로 깊은 경로 2 번 —
  실행 시간이 정상 verify 의 ≈ 2 배인 것으로 확인), (b) 모드 4 kind 3 (넓은 영역 덮어쓰기), (c) 모드 0 이 길이 맞는 변형
  서명을 본다. 모드 2 자체로 보고 싶으면 `python3 seeds/slh_gen_seeds.py --large corpus/slh_verify_arbitrary` (6 파일,
  ≈ 230 KB, commit 안 함) + `-max_len=50000 -len_control=0` — 60 s 비교에서 130 exec/s (20,000 일 때 144), 0 crash.
  한계: libFuzzer 는 새 feature 를 주는 입력만 corpus 에 남긴다 — full-length seed 는 시작할 때마다 한 번씩 실행되지만
  (60 s smoke: 139 파일 중 135 개 · 44 KB 가 남음) 깊은 경로의 feature 를 짧은 `m1_honestpk` 가 먼저 덮으면 변이의
  출발점으로는 빠질 수 있다.
- **`fuzz/README.md` 통합.** 8 target 표, 이 문서와 BFV campaign 문서로의 링크, 권장 명령 — §5 의 권고대로
  `slh_sign_verify` 는 `-s none` (같은 seed · 60 s · 동시 실행: ASan 198 runs → 1,100 runs, 5.6 배).

## 8. 장시간 campaign (2026-12-02 — 알려진 gap #2 의 "수 시간" 항목)

SLH 다섯 target 을 target 당 **≈ 1 h 53 m** 돌렸다 (§2 의 25 분 대비 4.5 배). **0 crash · 0 timeout · 0 OOM · 0 leak,
slow unit 보고 0** (§7 의 고정 fixture 덕분 — §4.2 의 10 s slow unit 은 다시 나오지 않았다).
방법 · driver ([`fuzz/longrun.sh`](../fuzz/longrun.sh)) · BFV 결과는 [`fuzz-campaign-bfv-2026-12.md`](./fuzz-campaign-bfv-2026-12.md) §9.
모두 ASan 빌드 (`slh_sign_verify` 도 — README 권장 `-s none` 이면 ≈ 5 배 빠름).

| target | `-max_len` | runs (4 chunk 합) | cov (INITED → 끝) | ft (INITED → 끝) | corpus 파일 (끝) | peak rss | crash / timeout / OOM / leak |
|---|---|---|---|---|---|---|---|
| `slh_verify_arbitrary` | 20000 | 605,445 | 3589 → 3635 | 9212 → 9786 | 2,402 | 405 MB | 0 / 0 / 0 / 0 |
| `slh_keys_malformed` | 512 | 38,263 | 9500 → 9915 | 16518 → 19703 | 2,326 | 437 MB | 0 / 0 / 0 / 0 |
| `slh_hash_batch_diff` | 2048 | 4,601,000 | 2825 → 3073 | 5092 → 9726 | 1,747 | 571 MB | 0 / 0 / 0 / 0 |
| `slh_wots_fors_diff` | 4096 | 480,833 | 4674 → 5165 | 8223 → 13227 | 1,588 | 526 MB | 0 / 0 / 0 / 0 |
| `slh_sign_verify` | 512 | 10,491 | 2918 → 2924 | 4702 → 7390 | 617 | 390 MB | 0 / 0 / 0 / 0 |

- **`slh_hash_batch_diff` 4.6 M runs** — 4-way batched Keccak (`keccak_x4`) 과 scalar 경로의 byte 일치가 6 hash
  인스턴스에서 한 번도 깨지지 않았다 (Task 13 에서 새로 들어온 코드의 차분 검사).
- `slh_keys_malformed` · `slh_wots_fors_diff` · `slh_sign_verify` 는 마지막 chunk 까지 ft 가 늘었다 (포화 전) — 다음 장시간
  run 의 우선순위. `slh_keys_malformed` 는 ≈ 6 exec/s (f 변종 서명이 입력마다 돈다) 라 chunk 시작마다 corpus 재적재에
  ≈ 7 분이 든다 — 이 target 은 chunk 를 더 길게 (또는 끊지 않고) 돌리는 편이 낫다.
- `slh_sign_verify` 는 ≈ 1.5 exec/s (ASan, 입력마다 keygen + sign) — 10 k runs 는 작다. `-s none` 권장 (§7).
