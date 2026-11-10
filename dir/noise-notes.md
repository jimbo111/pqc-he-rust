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

기호: N = 차수, h = ‖s‖₁ (uniform ternary 기본이면 ≈ 2N/3, `SparseTernary(h)` 면 h — 결정 B11), η = CBD 파라미터
(오차 계수 ∈ [−η, η]), w = relin 분해 base 의 비트 수, k = ⌈log₂q / w⌉ (digit 수).

| 연산 | noise | budget 소모 (비트) |
|---|---|---|
| **Fresh** (public-key enc) | `v = −e·u + e₁ + e₂·s` → `‖v‖∞ ≤ η·(2h + 1)` (u, s 모두 weight h) | budget ≈ `log₂q − log₂(t·η·(2h+1)) − 1` (최악) — 전형은 ~5 비트 더 좋음 |
| **HomAdd** | `v₁ + v₂` | ≤ 1 |
| **HomMul** (tensor + `t/q` scale) | `≈ t·(1 + ‖s‖₁)·(‖v₁‖ + ‖v₂‖)` + 반올림 `≈ t·‖s‖₁²` | ≈ `log₂(t·(h+1)·2)` — h=64, t=2 이면 ≈ 8 |
| **Relin** (single-prime, base 2^w) | `Σᵢ dᵢ·eᵢ`, `‖dᵢ‖∞ < 2^w` → 전형 `≈ √N·2^w·η·√k` | 첫 곱셈 직후엔 이것이 지배적 — w 를 줄이면 회복 (§3.2) |
| **Relin** (RNS, special prime P) | `(Σᵢ dᵢ·eᵢ)/P + 반올림 ½·(1 + ‖s‖₁)` (`dᵢ < qᵢ`) | **≤ 1** — P ≈ 2^61 이 key-switch 잡음을 지운다 (§3.3) |
| **Galois 회전** (같은 key switching) | 위와 같음 (σ_g 는 잡음 크기를 보존) | **≤ 1** (SEAL 4.3.2 은 37-bit special prime 이라 ≈ 3 — 실측 49 → 46 vs 우리 49 → 48) |
| **Mod switch** (q_ℓ 제거) | `v·Q'/Q + (반올림 ≤ ½)·(1 + ‖s‖₁)` | ≈ `log₂ q_ℓ` 만큼 budget 감소 (q 가 줄어드니 당연), 반올림 항은 무시 가능 |

곱셈 1 회당 소모가 `log₂(t·h)` 수준이라는 것이 핵심: **depth d 회로에는 대략**

```text
log₂q ≳ fresh 비용 + d · (log₂(t·(h+1)) + 1) + relin 비용
```

이 필요하다. t 가 크면 (batching 용 t ≈ 2^16–2^20) 곱셈당 소모가 그만큼 커진다.

---

## 3. 실측

> 2026-11-09 Task 9 재측정 — **secret 분포 기본값이 uniform ternary 로 바뀜** (결정 B11). 평문 = 1,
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

### 3.3 RNS, SEAL 파라미터 (n = 4096, `SEAL_N4096_Q_PRIMES`, Q ≈ 2^109, t = 65537, η = 21)

| 상태 | prime 수 | log Q | uniform (기본) | sparse64 |
|---|---:|---:|---:|---:|
| fresh | 3 | 109 | 79 | 80 |
| fresh + fresh | 3 | 109 | 78 | 79 |
| mod switch → | 2 | 72 | 49 | 51 |
| mod switch → | 1 | 36 | 12 | 15 |

**SEAL cross-check 주의 (결정 B2)**: SEAL 은 `BFVDefault(4096)` 의 마지막 prime 을 key-switching 용
special prime 으로 따로 두고 **처음 2 개 prime (≈72 bit) 위에서 암호화**한다. SEAL 예제
(`1_bfv_basics`, t = 1024, uniform ternary) 가 보고하는 fresh budget ≈ 55 bit 는 우리 2-prime uniform 49 bit
(t = 2^16, 6 비트 더 큼) 와 정확히 같은 범위다. **2026-11-10 SEAL 4.3.2 live cross-check 로 확인**: 같은 암호문에
SEAL `invariant_noise_budget` = 49 = 우리 값; 곱셈 1 회 후 우리 HPS 21 / SEAL 21, 우리 relin 후 21.
→ 시나리오 1·2 는 우리 쪽도 **2-prime data level** 로 맞춰야
암호문이 호환된다.

**HomMul + RNS relin (HPS, special prime — Task 9)**, uniform, 상수 평문 3 의 반복 제곱 (`seal_scale.rs`
`depth_with_relinearization_at_seal_scale`):

| 단계 | budget |
|---|---:|
| fresh | 82 |
| mul 1 + relin | 54 |
| mul 2 + relin | 26 |
| mul 3 | 0 (복호 실패) → **depth 2** |

곱셈 1 회 ≈ 28 bit = `log₂(t·N·‖s‖₁ 근처)` (t = 2^16, N = 2^12) — §2 식과 맞다. relin 은 ≤ 1 bit.
(fresh 82 vs 위 표 79 의 차이는 seed.) depth 를 늘리려면 t 를 줄이거나 (batching 이면 t ≡ 1 mod 2N 인 더 작은 소수),
N = 8192 / Q ≈ 2^218 로.

### 3.4 n = 8192, SEAL `BFVDefault(8192)` (2026-11-10 — Q < 2^127 제한 해제 후)

data level = 처음 4 prime (43+43+44+44 = 174 bit), t = 65537, uniform ternary, η = 21, RNS relin (special prime).
`security_level()` = 128. 상수 3 의 반복 제곱 (`bfv/tests/seal_scale.rs` `n8192_depth_beyond_the_old_q_bound`):

| 단계 | budget |
|---|---:|
| fresh | 146 |
| mul + relin 1 | 118 |
| 2 | 89 |
| 3 | 61 |
| 4 | 31 |
| 5 | 3 → **depth 5** |

곱셈당 ≈ 28–30 bit (n = 4096 과 같은 크기 — §2 식의 `log₂(t·N·‖s‖)` 에서 N 이 2 배라 +1–2 bit).
SEAL 대조 (`cross_check_seal.rs` 시나리오 6, 다른 seed): fresh SEAL 150 / 우리 150, mul + relin 후 122 / 122.

## 4. 파라미터 고르는 순서 (현재 코드 기준)

1. 필요한 곱셈 depth d 와 평문 modulus t 를 정한다 (batching 이면 t 소수, t ≡ 1 mod 2N).
2. §2 식으로 필요한 log q 를 어림 → 보안 표 (HE Standard, 결정 B11 이후 `security_level()`) 로 최소 N 결정.
3. ~~lifted 경로 제약~~ — HPS (Task 9) 이후 HomMul·decrypt, 2026-11-10 이후 Δ·noise budget 까지 Q 크기 제약 없음.
   남은 제약: 각 소수 < 2^62, Q 의 소수 ≤ 64 개 (`BaseConverter::MAX_FROM`). n = 8192 / 16384 / 32768 (SEAL
   `BFVDefault`, data level 174 / 389 / 825 bit) 모두 SEAL 과 budget 일치 — fresh 150 / 364 / 800, 곱셈+relin 후
   122 / 335 / 769.
4. `invariant_noise_budget` 로 실측 — fresh / 각 곱셈 후 budget 이 0 에 닿기 전에 회로가 끝나는지.
5. 여유가 모자라면: RNS 변종은 relin 이 거의 공짜이므로 t / N / Q 를 조정. single-prime 은 relin base 를 줄이거나
   (§3.2). 다음 레벨로 mod switch 하는 위치도 조정 가능 (top-level relin key 가 하위 level 에서도 동작).
