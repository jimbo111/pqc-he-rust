# BFV Noise Notes — 파라미터 선택용 (2026-11-09, REVIEW R-20)

> 목적: "이 회로에 어떤 (n, q, t) 가 필요한가" 를 시행착오 대신 계산 + 측정으로 정하기.
> 측정 도구: `bfv::decrypt::invariant_noise_budget` / `bfv::rns_bfv::decrypt::invariant_noise_budget`.
> 아래 수식은 **최악/전형 크기의 감** 을 위한 것이고, 표의 숫자는 실측이다 (release, seed 고정).

---

## 1. Invariant noise budget 의 정의

암호문 `ct = (c₀, c₁, …)` 의 phase `m̃ = Σ cᵢ·sⁱ mod q` 는

```text
m̃ = Δ·m + v + q·r        (Δ = ⌊q/t⌋, v = noise)
t·m̃ ≡ t·v − (q mod t)·m   (mod q)
```

이므로 `[t·m̃]_q` (centered) 의 크기가 `q × (invariant noise)` 다. 복호화 `⌊t·m̃/q⌉ mod t` 가
맞으려면 `‖[t·m̃]_q‖∞ < q/2`. 남은 여유를 비트로:

```text
budget = bits(q) − bits(max_j |[t·m̃_j]_q|) − 1        (0 이하는 0)
```

SEAL `Decryptor::invariant_noise_budget` 와 같은 정의 → SEAL cross-check 시 숫자를 직접 비교 가능.

> **2026-12-01 — 우리 암호화는 `Δ·m` 이 아니라 `round(Q·m/t) = Δ·m + ⌊((Q mod t)·m + ⌊(t+1)/2⌋)/t⌋` 를 더한다**
> (SEAL 과 같은 식, §3.7). 그러면 `t·round(Q·m/t) = Q·m − ε`, `|ε| ≤ t/2` 이라 `t·m̃ ≡ t·v − ε` — 위 식의
> `(q mod t)·m` 항 (≈ t²) 이 fresh 암호문에 없다. 위 식은 `Δ·m` 으로 scale 한 암호문 (다른 구현, 이전 버전) 에 그대로
> 적용된다 — 복호와 budget 계산은 어느 쪽이든 같다.

- **잡음이 아직 Q/2 를 넘지 않았다면** budget > 0 ⇒ 복호화 정확 (테스트 `noise_budget_tracks_decryption_correctness`
  가 고정).
- budget = 0 이어도 우연히 맞을 수 있다 — 역은 성립 안 함.
- ⚠️ budget 은 `[t·m̃]_q` 의 centered 크기라 **이미 넘친 (wrap 한) 암호문도 확률 ≈ 2^−B 로 "budget ≥ B" 로 보인다**
  (2026-12-01, fuzz 확장 중 확인: q = 17, t = 8 은 fresh 부터 budget 1 인데 복호가 틀림). 정상 회로의 여유를 재는
  진단값이지 임의 암호문의 정확성 증명이 아니다 — 자동 검사에는 넉넉한 하한 (fuzz target 은 30 bit) 을 둘 것.

---

## 2. 연산별 noise 증가 (근사)

기호: N = 차수, h = ‖s‖₁ (uniform ternary 기본이면 ≈ 2N/3, `SparseTernary(h)` 면 h — 결정 B11), η = CBD 파라미터
(오차 계수 ∈ [−η, η]), w = relin 분해 base 의 비트 수, k = ⌈log₂q / w⌉ (digit 수).

오차 분포가 Gaussian (`ErrorDist::Gaussian`, §3.6) 이면 아래 식의 **η 자리에 최악값은 tail bound `B`
(`error_dist().max_abs()`, σ = 3.19 → 44), 전형값은 `2σ²`** (분산 σ² = CBD 의 η/2) 를 넣는다. `cbd_eta()` 는
Gaussian params 에서 `⌈2σ²⌉` 를 돌려준다 (σ = 3.19 → 21) — 전형값 식은 그대로 쓸 수 있다.

| 연산 | noise | budget 소모 (비트) |
|---|---|---|
| **Fresh** (public-key enc, **data level** 공개키 / single-prime) | `v = −e·u + e₁ + e₂·s` → `‖v‖∞ ≤ η·(h_u + h + 1)` (s 는 weight h, **u 는 항상 uniform — h_u ≈ 2N/3**, 2026-12-01 BFV-6) | budget ≈ `log₂q − log₂(t·η·(2h+1)) − 1` (최악) — 전형은 ~5 비트 더 좋음 |
| **Fresh** (RNS, **key level** 공개키 — `keygen` 의 기본, §3.7) | `v/P + (반올림 ≤ ½)·(1 + ‖s‖₁)` — P ≳ 2^30 이면 반올림 항만 (전형 `≈ 4·√((1 + h)/12)`, N = 4096 에서 ≈ 2^6) | budget ≈ `log₂Q − log₂(t·√N) − 2` — n = 4096 SEAL 구조에서 data level 보다 **+4 bit** |
| **HomAdd** | `v₁ + v₂` | ≤ 1 |
| **HomMul** (tensor + `t/q` scale) | `≈ t·(1 + ‖s‖₁)·(‖v₁‖ + ‖v₂‖)` + 반올림 `≈ t·‖s‖₁²` | ≈ `log₂(t·(h+1)·2)` — h=64, t=2 이면 ≈ 8 |
| **Relin** (single-prime, base 2^w) | `Σᵢ dᵢ·eᵢ`, `‖dᵢ‖∞ < 2^w` → 전형 `≈ √N·2^w·η·√k` | 첫 곱셈 직후엔 이것이 지배적 — w 를 줄이면 회복 (§3.2) |
| **Relin** (RNS, special prime P) | `(Σᵢ dᵢ·eᵢ)/P + 반올림 ½·(1 + ‖s‖₁)` (`dᵢ < qᵢ`) | P ≥ q_max 이면 **≤ 1** (곱셈 직후엔 P ≈ q_max 여도 0 — 곱셈 잡음이 지배). P ≪ q_max 이면 `≈ log₂(q_max/P)` 만큼 더 (§3.5) |
| **Galois 회전** (같은 key switching) | 위와 같음 (σ_g 는 잡음 크기를 보존) | fresh 암호문에서: P = 61 bit 이면 ≤ 1, **SEAL 구조 (P = 37 bit ≈ q_i) 면 ≈ 2–3** — 실측 49 → 46–47, SEAL 4.3.2 도 49 → 46–47 |
| **Mod switch** (q_ℓ 제거) | `v·Q'/Q + (반올림 ≤ ½)·(1 + ‖s‖₁)` | ≈ `log₂ q_ℓ` 만큼 budget 감소 (q 가 줄어드니 당연), 반올림 항은 무시 가능 |

곱셈 1 회당 소모가 `log₂(t·h)` 수준이라는 것이 핵심: **depth d 회로에는 대략**

```text
log₂q ≳ fresh 비용 + d · (log₂(t·(h+1)) + 1) + relin 비용
```

이 필요하다. t 가 크면 (batching 용 t ≈ 2^16–2^20) 곱셈당 소모가 그만큼 커진다.

---

## 3. 실측

> 2026-11-09 재측정 — **secret 분포 기본값이 uniform ternary 로 바뀜** (결정 B11). 평문 = 1,
> 매 단계 `relin(ct · Enc(1))`, η = 20, seed 고정, release. (이후 B5 로 preset η = 21 — σ 3.16 → 3.24, 잡음 차이 ≈ 0.04 bit 라 표는 그대로 유효.) "uniform" = 기본, "sparse64" = `SparseTernary(64)` opt-in.

### 3.1 single-prime — 분포 × relin base

| n | log q | t | 분포 | relin base | fresh | +add | mul 1 | mul 2 | mul 3 | mul 4 | mul 5 | depth |
|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1024 | 14 (`toy_n1024`) | 2 | uniform | 2^16 | 3 | 2 | 0 | | | | | **0** |
| 1024 | 40 | 2 | uniform | 2^16 | 29 | 28 | 14 | 5 | 0 | | | 2 |
| 1024 | 40 | 2 | sparse64 | 2^4 | 31 | 30 | 22 | 15 | 6 | 0 | | 3 |
| 1024 | 50 (`toy_n1024_q50`) | 2 | uniform | 2^16 | 39 | 39 | 24 | 15 | 6 | 0 | | **3** |
| 1024 | 50 | 2 | uniform | 2^4 | 39 | 38 | 29 | 19 | 10 | 0 | | 3 |
| 1024 | 50 | 2 | sparse64 | 2^16 | 41 | 40 | 24 | 16 | 9 | 1 | 0 | 4 |
| 1024 | 50 | 2 | sparse64 | 2^4 | 41 | 40 | 33 | 25 | 17 | 9 | 1 | 5 |
| 2048 | 54 | 2 | uniform | 2^16 | 42 | 42 | 27 | 17 | 7 | 0 | | 3 |
| 2048 | 54 | 2 | sparse64 | 2^4 | 44 | 44 | 36 | 28 | 19 | 10 | 2 | 5 |
| 4096 | 50 | 2 | uniform | 2^16 | 38 | 37 | 22 | 12 | 1 | 0 | | 3 |
| 4096 | 50 | 2 | sparse64 | 2^4 | 40 | 40 | 31 | 22 | 13 | 4 | 0 | 4 |
| 4096 | 50 | 257 | uniform | 2^16 | 31 | 30 | 12 | 0 | | | | 1 |
| 4096 | 50 | 257 | sparse64 | 2^4 | 33 | 33 | 17 | 1 | 0 | | | 2 |

> 2026-12-01 (scaling): 이 표의 t = 2 / 257 행은 `round(q·m/t)` scaling 뒤에도 그대로다 (`(q mod t)·m ≤ t²` 이 원래
> 잡음 아래). 큰 t 에서만 달라진다 — n = 1024, q = 2^50, t = 65537: 임의 평문 fresh 17 → 24 (§3.7).
>
> 2026-12-01 (BFV-6): 암호화의 ephemeral `u` 는 이제 sparse 파라미터에서도 uniform ternary 다. 위 표의
> **sparse64 행의 fresh / +add 값은 그 전 (u 도 sparse) 측정**이라 지금은 uniform 행과 거의 같다 (≈ −2 bit).
> 곱셈당 소모 (‖s‖₁ 이 지배) 와 depth 는 최대 1 단계 차이 — 필요하면 재측정할 것. `SparseTernary(h)` 는
> `h ≥ min(64, N)` 만 허용.

읽는 법:
- **uniform 의 비용**: fresh −2 bit, 곱셈당 +1–2 bit → 같은 파라미터에서 depth 약 −1. 보안 표가 적용되는
  대가 (결정 B11). §2 식으로는 h ≈ 2N/3 이라 `log₂(t·(h+1)·2)` 가 sparse64 보다 커짐.
- 곱셈 1 회 ≈ 9–10 bit (uniform, t = 2), ≈ 8 bit (sparse64, t = 2), t = 257 이면 ≈ +8 bit.
- **relin base**: 2^16 의 첫 relin 은 곱셈 자체만큼 먹는다. sparse 에선 base 2^4 로 depth +1;
  uniform 에선 곱셈 noise 자체가 커서 이득이 작다 (위 1024/50: 둘 다 depth 3).

### 3.2 relin base 의 영향 (n = 1024, log q = 50, t = 2, **sparse64** — 효과가 가장 잘 보이는 경우)

| base | digit k | budgets (fresh → mul …) | depth |
|---:|---:|---|---:|
| 2^4 | 13 | 41, 33, 25, 17, 9, 1 | **5** |
| 2^16 | 4 | 41, 24, 16, 9, 1 | 4 |

base 를 줄이면 relin key 와 relin 시간이 k 에 비례해 늘지만 depth 를 회복. SEAL 은 이 문제를 **special prime 을
둔 hybrid key switching** 으로 해결한다 (결정 B8 / REVIEW R-21).

### 3.3 RNS, SEAL 소수 (n = 4096, `SEAL_N4096_Q_PRIMES`, t = 65537, η = 21)

> ⚠️ **2026-12-01 (BFV-1)**: 아래 "3 prime 전부 data" 표는 **보안 표 밖**이다. relin / Galois key 는 `Q·P` 위의
> RLWE 표본이라 `security_level()` 은 data 109 bit + 자동 special prime 61 bit = **170 bit** 로 판정 → `None`
> (n = 4096 의 128-bit 상한은 109). 128-bit 를 주장하려면 SEAL 과 같은 구조 (data = 처음 2 prime 72 bit,
> special = 3 번째 37-bit prime; `RnsBfvParams::from_coeff_modulus`) 를 써야 하고, 그러면 depth 는 1 이다 (§3.5).

| 상태 | prime 수 | log Q | uniform (기본) | sparse64 |
|---|---:|---:|---:|---:|
| fresh | 3 | 109 | 79 | 80 |
| fresh + fresh | 3 | 109 | 78 | 79 |
| mod switch → | 2 | 72 | 49 | 51 |
| mod switch → | 1 | 36 | 12 | 15 |

> 위 표는 `Δ·m` scaling + data level 암호화 때의 측정이다. **2026-12-01 이후 (§3.7)** uniform 열: fresh 86,
> mod switch → 49 → 13 (`seal_scale.rs` `mod_switch_chain_at_seal_scale`). mod switch 뒤의 값이 같은 것은 그 단계의
> 반올림 잡음이 지배하기 때문이다 — fresh 를 2-prime level 에서 바로 만들어도 이제 같은 49 가 나온다.

**SEAL cross-check 주의 (결정 B2)**: SEAL 은 `BFVDefault(4096)` 의 마지막 prime 을 key-switching 용
special prime 으로 따로 두고 **처음 2 개 prime (≈72 bit) 위에서 암호화**한다. SEAL 예제
(`1_bfv_basics`, t = 1024, uniform ternary) 가 보고하는 fresh budget ≈ 55 bit 는 우리 2-prime uniform 49 bit
(t = 2^16, 6 비트 더 큼) 와 정확히 같은 범위다. **2026-11-10 SEAL 4.3.2 live cross-check 로 확인**: 같은 암호문에
SEAL `invariant_noise_budget` = 49 = 우리 값; 곱셈 1 회 후 우리 HPS 21 / SEAL 21, 우리 relin 후 21.
→ 시나리오 1·2 는 우리 쪽도 **2-prime data level** 로 맞춰야
암호문이 호환된다.

**HomMul + RNS relin (HPS, special prime — 2026-11-09)**, uniform, 상수 평문 3 의 반복 제곱 (`seal_scale.rs`
`depth_with_relinearization_at_seal_scale`), **3 prime 전부 data + 61-bit P (보안 주장 없음)**:

| 단계 | budget (이전: `Δ·m`, data level) | budget (2026-12-01, §3.7) |
|---|---:|---:|
| fresh | 82 | 86 |
| mul 1 + relin | 54 | 58 |
| mul 2 + relin | 26 | 31 |
| mul 3 + relin | 0 (복호 실패) → depth 2 | 3 → **depth 3** |

곱셈 1 회 ≈ 28 bit = `log₂(t·N·‖s‖₁ 근처)` (t = 2^16, N = 2^12) — §2 식과 맞다. relin 은 ≤ 1 bit.
(이전 열의 fresh 82 는 상수 평문 3 — `(Q mod t)·m` 이 작은 평문 — 이라 위 표의 79 보다 컸다.) depth 를 늘리려면 t 를 줄이거나 (batching 이면 t ≡ 1 mod 2N 인 더 작은 소수),
N = 8192 / Q ≈ 2^218 로.

### 3.4 n = 8192, SEAL `BFVDefault(8192)` (2026-11-10 — Q < 2^127 제한 해제 후)

data level = 처음 4 prime (43+43+44+44 = 174 bit), **special prime = 5 번째 44-bit prime** (SEAL 과 같음 —
`from_coeff_modulus`), t = 65537, uniform ternary, η = 21. 합 218 bit → `security_level()` = 128.
상수 3 의 반복 제곱 (`bfv/tests/seal_scale.rs` `n8192_depth_beyond_the_old_q_bound`, 2026-12-01 재측정):

| 단계 | P = 44 bit (SEAL, 128-bit) | P = 61 bit 자동 (235 bit, 보안 주장 없음) | 2026-12-01 이후 (§3.7), P = 44 bit |
|---|---:|---:|---:|
| fresh | 146 | 146 | 150 |
| mul + relin 1 | 118 | 118 | 122 |
| 2 | 89 | 89 | 93 |
| 3 | 60 | 61 | 64 |
| 4 | 31 | 31 | 35 |
| 5 | 3 → **depth 5** | 3 → depth 5 | 6 → depth 5 |

special prime 을 61 → 44 bit 로 줄여도 depth 는 그대로다 (곱셈 잡음이 지배; 차이 ≤ 1 bit).

곱셈당 ≈ 28–30 bit (n = 4096 과 같은 크기 — §2 식의 `log₂(t·N·‖s‖)` 에서 N 이 2 배라 +1–2 bit).
SEAL 대조 (`cross_check_seal.rs` 시나리오 6, 다른 seed): fresh SEAL 150 / 우리 150, mul + relin 후 122 / 122
(2026-12-01 이후는 우리 암호문도: 우리 fresh 150 / SEAL 자신의 fresh 150).

### 3.5 special prime 의 크기 — 보안 예산 vs key-switch 잡음 (2026-12-01, BFV-1)

relin / Galois key 는 `R_{Q·P}` 위의 RLWE 표본이므로 **보안 판정은 `bits(Q) + bits(P)`**
(`RnsBfvParams::total_modulus_bits`, SEAL `total_coeff_modulus_bit_count` 와 같은 정의). P 를 크게 잡으면 key-switch
잡음이 사라지지만 그만큼 data level 에 쓸 수 있는 비트가 줄어든다.

| 구성 | data | P | 합 | `security_level()` | depth (t = 65537, 상수 3 제곱) |
|---|---:|---:|---:|---|---|
| n = 4096 SEAL 구조 (`from_coeff_modulus`) | 72 | 37 | 109 | **128** | 1 (budget 49 → 21; 이전 45 → 17) |
| n = 4096 3 prime data + 자동 P | 109 | 61 | 170 | `None` | 3 (86 → 58 → 31 → 3; 이전 depth 2: 82 → 54 → 26) |
| n = 8192 SEAL 구조 | 174 | 44 | 218 | **128** | 5 |
| n = 8192 4 prime data + 자동 P | 174 | 61 | 235 | `None` | 5 |

수정 전에는 2·4 번째 행이 128 을 주장했다 (data level 만 셌음).

key-switch 잡음과 P (n = 1024, t = 2, `ct·ct` 직후 relin 의 budget 소모 — `relin.rs`
`data_primes_at_or_above_the_special_prime_still_relinearize`):

| data prime | P | relin 비용 |
|---|---|---:|
| 50 bit × 2 | 61 bit (자동) | 0 |
| 61 bit (가장 큰 NTT 소수) | 61 bit (그 다음 소수, q > P) | 0 |
| 62 bit | 61 bit (q ≈ 2P) | 0 |
| 50 bit × 2 | **30 bit** (q ≈ 2^20·P) | **16** (이전 12 — 곱셈 직후 budget 이 4 bit 커져 같은 relin 잡음이 더 많이 보인다) |

`q_i < P` 는 정확성 조건이 아니다 (ModDown 은 서로 소인 P 면 정확) — 그래서 `q_i ≥ P` 를 막던 assert 를 없앴다.
잡음 `Σ dᵢ·eᵢ / P` 는 `q_max / P` 에 비례하므로 P 는 가장 큰 data prime 과 같은 크기 이상으로 잡을 것 (SEAL
`BFVDefault` 가 그렇다). fresh 암호문의 회전은 SEAL 구조 (P ≈ q_i) 에서 ≈ 3 bit (SEAL 과 동일), 곱셈 뒤의
relin 은 0 bit.

### 3.6 오차 분포 — CBD(21) vs CDT Gaussian σ = 3.19 (2026-12-01, gap #3 / 결정 B5)

`RnsBfvParams::with_error_dist` / `BfvParams::with_error_dist` 로 오차 분포를 고른다 (`bfv::ErrorDist`). 기본은
CBD(η) 그대로 (기존 생성자 · 고정 seed 출력 불변). `ErrorDist::gaussian_he_standard()` 는 HE Standard 의 분포
`D_{Z, 3.19}` (128-bit CDT, tail bound 44, constant-time). keygen `e`, 암호화 `e1` / `e2`, key-switching key (relin ·
Galois · single-prime relin) 의 오차가 모두 이 분포에서 나온다.

| | CBD(21) | Gaussian σ = 3.19 | Gaussian σ = 8 |
|---|---:|---:|---:|
| 분산 | 10.5 | 10.18 (실측 10.10, 표본 8 만) | 64 |
| 최악값 `max\|e\|` | 21 | 44 (6σ clip 이면 20) | 108 |
| `fresh_noise_bound(4096)` (검증용 `B`) | 1920 | 1888 | 4736 |
| `security_level()` (SEAL n = 4096 구조) | 128 | 128 | 128 (σ < 3.19 는 `None`) |
| sample 비용 (n = 4096) | ≈ 0.08 ms | ≈ 0.30 ms | 표 108 entry — 더 느림 |

**noise budget** — SEAL `BFVDefault(4096)` 구조 (data 72 bit, P 37 bit), t = 65537, seed 4 개
(`bfv/tests/gaussian_error.rs` `gaussian_noise_budget_is_within_one_bit_of_cbd21_at_seal_n4096`):

| 측정 | CBD(21) | Gaussian σ = 3.19 | Gaussian σ = 8 |
|---|---:|---:|---:|
| fresh, 임의 평문 | 39 | 39 | 39 |
| HomMul + relin, 임의 평문 | 11–12 | 11–12 | 11–12 |
| fresh, **0 평문** (순수 잡음) | 45 | 44–45 | 43 |
| 회전 (0 평문) | 44–45 | 45 | 43 |
| HomAdd (0 평문 2 개) | 44 | 44 | 43 |

- σ = 3.19 와 CBD(21) (σ ≈ 3.24) 의 잡음 폭 차이는 `log₂(3.24/3.19) ≈ 0.02 bit` — 모든 단계에서 1 bit 안
  (테스트가 고정). σ = 8 은 `log₂(8/3.19) ≈ 1.3 bit` 더 든다 (0 평문 fresh 45 → 43).
- **위 표의 "fresh, 임의 평문 39" 는 오차 분포가 아니라 암호화 방식이 정한 값이었다** — `Δ·m` scaling 의
  `(Q mod t)·m` 항 (≈ t² = 2^32 → 72 − 32 − 1) 과 data level 암호화. 2026-12-01 에 둘 다 고쳤다 (**§3.7**): 지금은
  임의 평문 · 0 평문 모두 **49** (SEAL 4.3.2 자신의 fresh 암호문과 같다), HomMul + relin 22. 위 표의 0 평문 열
  (45 / 44–45 / 43) 은 **data level 공개키** (P 행을 뗀 것) 로 암호화하면 그대로 나온다 — key level 암호화는 P 로 나눈 뒤
  반올림 항만 남아 오차 분포가 fresh budget 에 보이지 않는다 (σ = 8 도 49). 그래서 분포 비교 테스트는 data level
  공개키로 잰다.
- SEAL cross-check 시나리오 8: Gaussian params 의 키 · 암호문 · relin key 를 SEAL 이 복호 (fresh 49 / 49,
  mul + relin 22 / 22 — SEAL 계산 / 우리 계산; §3.7 이전엔 39 / 39, 11 / 11). 우리 Gaussian fresh 암호문과 SEAL 자신의
  (CBD) fresh 암호문의 budget 도 1 bit 안. SEAL 기본 빌드의 오차는 CBD(21) 이라 분포는 다르지만 복호는
  분포에 의존하지 않는다.
- 검증 (`with_error_dist`): `2·max|e| < q_i` (special prime 포함) — 아니면 `ParamError::ErrorBoundTooLarge`;
  fresh 복호 조건은 새 분포의 `B` 로 다시 본다 (§4 의 1).

### 3.7 fresh budget — SEAL 과의 10 bit 차이와 그 원인 (2026-12-01)

SEAL `BFVDefault(4096)`, t = 65537, 임의 평문: 우리 fresh 암호문 39 bit, SEAL 4.3.2 자신의 fresh 암호문 49 bit 였다.
원인 후보 둘을 **따로** 적용해 쟀다 (seed 3 개, 같은 키; 바꾸기 전 코드에 공개 API 로 덧붙여 측정):

| 암호화 방식 | n = 4096, t = 65537 | n = 4096, t = 1024 | n = 8192, t = 65537 |
|---|---:|---:|---:|
| 이전: data level + `Δ·m` — 0 평문 | 45 | 51 | 146 |
| 이전: data level + `Δ·m` — 임의 평문 | **39** | 50–51 | **141** |
| (a) `round(Q·m/t)` scaling 만 — 임의 평문 | 44–45 | 50–51 | 146 |
| (b) key level (`Q·P`) 암호화 + P 나눗셈만 — 0 평문 | 49 | 55 | 150 |
| (b) 만 — 임의 평문 (`Δ·m` 그대로) | 39 | 55 | 141 |
| **(a) + (b)** — 임의 평문 | **49** | **55** | **150** |
| SEAL 4.3.2 자신의 fresh 암호문 | 49 | 55 (`1_bfv_basics`) | 150 |

- **(a) 평문 scaling: +6 bit (t = 65537).** `Δ·m` 은 `t·m̃ ≡ t·v − (Q mod t)·m` 의 둘째 항 (≈ t² = 2^32) 을 남긴다.
  SEAL `multiply_add_plain_with_scaling_variant` 는 `Δ·m + ⌊((Q mod t)·m + ⌊(t+1)/2⌋)/t⌋ = round(Q·m/t)` 를 더해
  그 항이 `≤ t/2` 다. t = 1024 에선 t² = 2^20 이 원래 잡음 `t·v ≈ 2^20` 과 비슷해 차이가 없다.
- **(b) key level 암호화: +4 bit.** SEAL `encrypt_zero_internal` 은 전체 `coeff_modulus` (`Q·P`) 에서 0 을 암호화한 뒤
  special prime 을 나눠 뗀다 (`divide_and_round_q_last`). 잡음 `v = e·u + e1 + e2·s` (N = 4096 에서 ≈ 2^10) 가 `v/P`
  가 되고 반올림 항 `(δ₀ + δ₁·s)`, `|δ| ≤ ½` (≈ 2^6) 만 남는다.
- 둘은 독립이고 **둘 다 있어야 49** 다: (a) 만이면 45 (잡음 `v` 가 지배), (b) 만이면 39 (평문 항이 지배).

구현 (둘 다 적용):

- `kernel::plain_rounding_fix` — 반올림 항을 암호화당 한 번, 나눗셈 명령 없이 (Shoup 몫 추정 + `ct_mask` 1 회), 평문에서
  나온 값이라 `Zeroizing`. single-prime 과 RNS 가 같은 kernel 을 쓴다.
- `RnsPublicKey` 는 **key level** — `keygen` 이 data prime `k` 행 뒤에 special prime 행을 하나 더 만든다 (같은 `s`, `e`;
  `a_P` 는 맨 뒤에 뽑아 data 행은 이전과 같은 seed 에서 bit 단위로 같다). `encrypt` 는 행이 `k + 1` 이면 key level 경로,
  `k` 면 (P 행을 뗀 키, 직접 조립한 키) 이전과 같은 data level 경로. P 나눗셈은 prime 별 kernel 에 접어 넣었다
  (`round(c'/P) = (b·u)·P⁻¹ + (d·P⁻¹ − 1)`, `d = e − [c']_P + P`) — `Q·P` 에서 암호화한 뒤 `mod_switch` 한 것과
  **bit 단위로 같다** (`rns_bfv::encrypt` 테스트 `key_level_encryption_equals_encrypt_at_qp_then_mod_switch`).
- single-prime 변종은 special prime 이 없어 (a) 만 적용된다.
- 공개키가 `R_{Q·P}` 위의 RLWE 표본이 되지만 `security_level()` 은 원래 `Q·P` 기준 (§3.5) — 주장은 그대로.
- 복호 · 파라미터 검증은 그대로. fresh 복호 조건 `2·(t·B + (t − 1)²) < Q` (§4 의 1) 은 우리 암호문에는 보수적인 값이 됐고
  (`(t − 1)²` 자리에 `t/2` 면 충분; key level 잡음 `v/P + 반올림` 도 `B` 아래), `Δ·m` 으로 scale 한 외부 암호문에는 여전히
  정확한 조건이라 바꾸지 않았다.

**before → after** (`bfv/tests/fresh_noise_budget.rs` 가 하한으로 고정; `[ ]` = SEAL 4.3.2, cross-check 가 출력):

| 파라미터 | fresh (임의 평문) | fresh + fresh | HomMul + relin | fresh 의 회전 |
|---|---:|---:|---:|---:|
| n = 4096 `BFVDefault`, t = 65537 | 39 → **49** [49] | 38 → 48 | 11 → 22 [22] | 39 → 47 [SEAL 암호문의 회전 46–47] |
| n = 4096 `BFVDefault`, t = 1024 | 51 → 55 | 50 → 54 | 30 → 34 | 51 → 53 |
| n = 8192 `BFVDefault`, t = 65537 | 141 → **150** [150] | 140 → 149 | 113 → 122 [122] | 141 → 147 |
| n = 16384 / 32768 `BFVDefault`, t = 65537 | → 364 [364] / 800 [800] | | | |
| 같은 n = 4096, **data level 공개키** | 39 → 45 | | | |
| single-prime n = 1024, q = 2^50, t = 65537 | 17 → 24 | | 0 → 0 | — |
| single-prime n = 1024, q = 2^50, t = 257 / t = 2 | 32 / 39 (그대로) | | 15 / 29 (base 2^4, 그대로) | — |

- 곱셈 뒤에도 10 bit 가 남는다 (n = 4096: 11 → 22): HomMul 잡음은 `t·‖s‖₁·(‖v₁‖ + ‖v₂‖)` 라 fresh 잡음에 비례한다.
  3-prime data + 61-bit P (보안 주장 없음) 는 depth 2 → 3 (§3.3).
- SEAL cross-check (시나리오 1 · 6 · 8): 같은 키 · 같은 평문에서 **우리 fresh 암호문과 SEAL 자신의 fresh 암호문의 budget 이
  1 bit 안** (48–49 / 48–49, 150 / 150, 364 / 364, 800 / 800) — assert 로 고정.

**암호화 시간** (release, 중앙값, 이전 / 이후 binary 를 번갈아 실행 — 다른 작업이 도는 4-core 머신, 편차 ±3 %):

| | 이전 | 이후 | |
|---|---:|---:|---|
| n = 4096 (k = 2), `keygen` 의 공개키 | 620 µs | 860 µs | +39 % — key level 경로 |
| n = 4096, data level 공개키 | 627 µs | 645 µs | +3 % — scaling 만 |
| n = 8192 (k = 4), `keygen` 의 공개키 | 2280 µs | 2900 µs | +27 % |
| n = 8192, data level 공개키 | 2345 µs | 2380–2490 µs | +2–6 % |
| single-prime n = 1024 | 91 µs | 95–96 µs | +5 % |

key level 경로의 추가 비용은 소수 하나 분량의 일이다: P 행의 NTT 3 회 (`u` 의 NTT, `b_P·u` · `a_P·u` 의 INTT) 와 data
prime 마다 Shoup 곱 2 pass (n = 4096 에서 NTT 1 회 ≈ 37 µs). `Q·P` 암호문을 만든 뒤 따로 mod switch 하면 data prime 당
NTT 가 3 → 5 회라 더 든다. SEAL 도 같은 일을 한다. 암호화 속도가 4 bit 보다 중요하면 **P 행을 뗀 공개키** (`b_ntt` /
`a_ntt` 의 `residues.truncate(k)`) 로 암호화하면 된다 — 이전과 같은 비용, budget 45.

## 4. 파라미터 고르는 순서 (현재 코드 기준)

1. 필요한 곱셈 depth d 와 평문 modulus t 를 정한다 (batching 이면 t 소수, t ≡ 1 mod 2N).
   **t² 은 Q 보다 충분히 작아야 한다**: `Δ·m` 으로 scale 한 암호문의 복호 조건은 `|t·v − (Q mod t)·m| < Q/2` 이고
   둘째 항이 t² 까지 커진다 (우리 암호화는 `round(Q·m/t)` 라 그 항이 `≤ t/2` 지만 — §3.7 — 검증은 다른 구현의 암호문도
   받는 쪽 기준으로 그대로 둔다).
   파라미터 검증이 이 조건을 본다 (2026-12-01, `ParamError::PlaintextModulusTooLarge`):
   **`2·(t·B + (t − 1)²) < Q`**, `B = min(η·(2N + 1), 8·(⌊√(η·(4N + 3)/6)⌋ + 1))` = fresh 잡음 `v = e·u + e1 + e2·s`
   의 상한 (`bfv::error::fresh_noise_bound` — 최악값 또는 8σ, 계수당 초과 확률 < 2^−49; 일반형은
   `ErrorDist::fresh_noise_bound`: `B = min(A·(2N + 1), 8·(⌊√(var·(4N + 3)/3)⌋ + 1))`, CBD 는 `A = η, var = η/2`,
   Gaussian 은 `A` = tail bound, `var = σ²` — §3.6). 이전엔 `Δ = ⌊Q/t⌋ ≥ 2` 만
   봐서 `t ≈ 2^61.5, Q ≈ 2^89` 같은 조합이 생성되고 fresh 암호문부터 복호가 틀렸다 (fuzz 로 확인 — budget 0).
   하위 level (`try_next_level_params`) 도 같은 조건으로 거부된다. fresh 기준의 **하한**일 뿐 — depth 는 2 번 이하로.
2. §2 식으로 필요한 log q 를 어림 → 보안 표 (HE Standard, 결정 B11 이후 `security_level()`) 로 최소 N 결정.
   RNS 변종은 **special prime 까지 합친 비트 수**가 표 안이어야 한다 (§3.5) — data level 에 쓸 수 있는 건
   `상한 − bits(P)`.
3. ~~lifted 경로 제약~~ — HPS (2026-11-09) 이후 HomMul·decrypt, 2026-11-10 이후 Δ·noise budget 까지 Q 크기 제약 없음.
   남은 제약: 각 소수 < 2^62, Q 의 소수 ≤ 64 개 (`BaseConverter::MAX_FROM`). n = 8192 / 16384 / 32768 (SEAL
   `BFVDefault`, data level 174 / 389 / 825 bit) 모두 SEAL 과 budget 일치 — fresh 150 / 364 / 800, 곱셈+relin 후
   122 / 335 / 769 (우리 fresh 암호문도 같은 값 — §3.7).
4. `invariant_noise_budget` 로 실측 — fresh / 각 곱셈 후 budget 이 0 에 닿기 전에 회로가 끝나는지.
5. 여유가 모자라면: RNS 변종은 relin 이 거의 공짜이므로 t / N / Q 를 조정. single-prime 은 relin base 를 줄이거나
   (§3.2). 다음 레벨로 mod switch 하는 위치도 조정 가능 (top-level relin key 가 하위 level 에서도 동작).
