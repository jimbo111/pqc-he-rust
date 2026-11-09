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

- **budget > 0 ⇒ 복호화 정확** (테스트 `noise_budget_tracks_decryption_correctness` 가 고정).
- budget = 0 이어도 우연히 맞을 수 있다 — 역은 성립 안 함.

---

## 2. 연산별 noise 증가 (근사)

기호: N = 차수, h = secret Hamming weight (현재 fixed-weight sparse — 결정 B11), η = CBD 파라미터
(오차 계수 ∈ [−η, η]), w = relin 분해 base 의 비트 수, k = ⌈log₂q / w⌉ (digit 수).

| 연산 | noise | budget 소모 (비트) |
|---|---|---|
| **Fresh** (public-key enc) | `v = −e·u + e₁ + e₂·s` → `‖v‖∞ ≤ η·(2h + 1)` (u, s 모두 weight h) | budget ≈ `log₂q − log₂(t·η·(2h+1)) − 1` (최악) — 전형은 ~5 비트 더 좋음 |
| **HomAdd** | `v₁ + v₂` | ≤ 1 |
| **HomMul** (tensor + `t/q` scale) | `≈ t·(1 + ‖s‖₁)·(‖v₁‖ + ‖v₂‖)` + 반올림 `≈ t·‖s‖₁²` | ≈ `log₂(t·(h+1)·2)` — h=64, t=2 이면 ≈ 8 |
| **Relin** (base 2^w) | `Σᵢ dᵢ·eᵢ`, `‖dᵢ‖∞ < 2^w` → 전형 `≈ √N·2^w·η·√k` | 첫 곱셈 직후엔 이것이 지배적 — w 를 줄이면 회복 (§3.2) |
| **Mod switch** (q_ℓ 제거) | `v·Q'/Q + (반올림 ≤ ½)·(1 + ‖s‖₁)` | ≈ `log₂ q_ℓ` 만큼 budget 감소 (q 가 줄어드니 당연), 반올림 항은 무시 가능 |

곱셈 1 회당 소모가 `log₂(t·h)` 수준이라는 것이 핵심: **depth d 회로에는 대략**

```text
log₂q ≳ fresh 비용 + d · (log₂(t·(h+1)) + 1) + relin 비용
```

이 필요하다. t 가 크면 (batching 용 t ≈ 2^16–2^20) 곱셈당 소모가 그만큼 커진다.

---

## 3. 실측

### 3.1 single-prime, relin base 2^16, h = 64, η = 20 (평문 = 1, 매 단계 `(ct · Enc(1))` 후 relin)

| n | log q | t | fresh | +add | mul 1 (relin 전) | mul 1 | mul 2 | mul 3 | mul 4 | 최대 depth |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1024 | 14 (`toy_n1024`) | 2 | 5 | 4 | 0 | 0 | — | — | — | **0** |
| 1024 | 40 | 2 | 31 | 30 | 22 | 14 | 7 | 0 | — | 2 |
| 1024 | 50 | 2 | 41 | 40 | 32 | 24 | 16 | 9 | 1 | 4 |
| 2048 | 54 | 2 | 45 | 44 | 36 | 27 | 19 | 11 | 3 | 4 |
| 4096 | 50 | 2 | 40 | 40 | 31 | 22 | 14 | 6 | 0 | 3 |
| 4096 | 50 | 257 | 33 | 33 | 17 | 15 | 0 | — | — | 1 |
| 1024 | 50 | 2 (h=512) | 39 | 39 | 29 | 24 | 15 | 6 | 0 | 3 |

읽는 법:
- 곱셈 1 회 ≈ 8 비트 (t=2, h=64) — §2 의 `log₂(2·65·2) ≈ 8` 과 일치.
- t=257 은 곱셈당 ≈ 16 비트 (`log₂(257·65·2)` ≈ 15).
- h 를 64 → 512 로 키우면 fresh 는 2 비트, 곱셈당 ~1 비트 더 소모 (uniform ternary 는 기대 h ≈ 2N/3 → 더 큼; 결정 B11 의 trade-off).

### 3.2 relin base 의 영향 (n = 1024, log q = 50, t = 2)

| base | digit k | budgets (fresh → mul …) | depth |
|---:|---:|---|---:|
| 2^4 | 13 | 41, 32, 25, 17, 9, 1 | **5** |
| 2^8 | 7 | 41, 31, 24, 16, 8 | 4 |
| 2^16 | 4 | 41, 24, 16, 9, 1 | 4 |
| 2^24 | 3 | 41, 16, 9, 1 | 3 |

base 2^16 의 첫 relin 은 곱셈 자체 (9 비트) 와 비슷한 8 비트를 추가로 먹는다. base 를 줄이면 relin key 와
relin 시간이 k 에 비례해 늘지만 depth 를 1 단계 회복. SEAL 은 이 문제를 **special prime 을 둔 hybrid key
switching** 으로 해결한다 (결정 B8 / REVIEW R-21).

### 3.3 RNS, SEAL 파라미터 (n = 4096, `SEAL_N4096_Q_PRIMES`, Q ≈ 2^109, t = 65537, h = 64, η = 21)

| 상태 | prime 수 | log Q | budget |
|---|---:|---:|---:|
| fresh | 3 | 109 | 80 |
| fresh + fresh | 3 | 109 | 79 |
| mod switch → | 2 | 72 | 51 |
| mod switch → | 1 | 36 | 15 |

**SEAL cross-check 주의 (결정 B2)**: SEAL 은 `BFVDefault(4096)` 의 마지막 prime 을 key-switching 용
special prime 으로 따로 두고 **처음 2 개 prime (≈72 bit) 위에서 암호화**한다. SEAL 예제
(`1_bfv_basics`, t = 1024) 가 보고하는 fresh budget ≈ 55 bit 는 우리 2-prime 51 bit (t = 2^16, 6 비트 더 큼)
와 같은 범위다. → 시나리오 1·2 는 우리 쪽도 **2-prime data level** 로 맞춰야 암호문이 호환된다.

HomMul 은 이 파라미터에서 lifted 경로 bound 에 걸려 측정 불가 (HPS 필요 — 결정 B1).

---

## 4. 파라미터 고르는 순서 (현재 코드 기준)

1. 필요한 곱셈 depth d 와 평문 modulus t 를 정한다 (batching 이면 t 소수, t ≡ 1 mod 2N).
2. §2 식으로 필요한 log q 를 어림 → 보안 표 (HE Standard, 결정 B11 이후 `security_level()`) 로 최소 N 결정.
3. lifted 경로 제약 확인: single-prime 은 `t·N·q² + q < 2^128`, RNS HomMul 은 `t·N·Q² + Q < 2^128`.
   (예: N = 4096, t = 2 → Q < 2^49.5.) 넘으면 HPS 전까지 불가.
4. `invariant_noise_budget` 로 실측 — fresh / 각 곱셈 후 budget 이 0 에 닿기 전에 회로가 끝나는지.
5. 여유가 모자라면 relin base 를 줄이거나 (§3.2) 다음 레벨로 mod switch 하는 위치를 조정.
