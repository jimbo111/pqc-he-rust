// SEAL 4.3.2 black-box cross-test shim — extern "C" API (REVIEW R-23, 결정 B2).
//
// Build: bfv/build.rs 가 feature `seal-interop` + env `SEAL_PREFIX` (SEAL install prefix) 일 때 컴파일·링크.
//   SEAL 은 C++ API 를 직접 쓰므로 SEAL_BUILD_SEAL_C 불필요. 예:
//     cmake -S SEAL -B build -DSEAL_BUILD_DEPS=OFF -DSEAL_USE_MSGSL=OFF -DSEAL_USE_ZLIB=OFF \
//           -DSEAL_USE_ZSTD=OFF -DBUILD_SHARED_LIBS=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
//           -DCMAKE_INSTALL_PREFIX=$SEAL_PREFIX && cmake --build build && cmake --install build
//
// 교환 형식 (serialization 은 version-locked 라 쓰지 않음 — cross-test-harness.md §3.5):
//   다항식 = **data level** (SEAL 의 first_context_data — coeff_modulus 의 마지막 prime 은 key-switching
//   전용 special prime 이라 제외) 의 **계수 도메인 RNS residue**, prime-major: poly[i * N + j] = 계수 j mod q_i.
//   암호문 = 성분 다항식을 이어 붙인 것 (dim × k_data × N). SEAL BFV 암호문의 내부 배치와 같다.
//   비밀키도 같은 형식 (ternary 계수의 mod q_i 표현).
//
// 반환값: 0 = 성공, 음수 = 실패 (메시지는 seal_last_error).
//
// 견고성 (BFV-7): 모든 함수는 NULL context / NULL 버퍼에 crash 하지 않고 음수를 돌려준다 (C++ 예외는 extern "C"
// 경계를 넘지 않는다 — 할당 실패 포함). 평문 / 암호문 값은 범위 (< t, < q_i) 를 검사한다.

#ifndef BFV_SEAL_SHIM_H
#define BFV_SEAL_SHIM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct SealCtx SealCtx;

// BFV context. `primes` = SEAL coeff_modulus 전체 (마지막 = special prime), `k_total` ≥ 2.
// 보안 수준 검사는 끔 (sec_level none).
//
// `seed` = **NULL (OS 난수) 을 쓸 것.** NULL 이 아니면 8 × u64 를 SEAL `Blake2xbPRNGFactory(seed)` 의 default seed 로
// 넣는데, SEAL 4.3.2 의 고정 seed factory 는 `create()` 마다 **같은 stream** 을 돌려준다 (randomgen.h:
// `use_random_seed_ ? create_impl(random) : create_impl(default_seed_)`). `Encryptor` 는 암호화마다, `KeyGenerator`
// 는 키마다 `create()` 를 부르므로 고정 seed 에서는 **모든 암호화가 같은 (u, e1, e2) 를 재사용**하고, 그 u 는
// secret key 와 같은 ternary 표본이다. 결정적 재현이 꼭 필요한 디버깅에만 쓸 것 (테스트
// `seeded_seal_context_reuses_encryption_randomness` 가 이 동작을 고정).
//
// 실패하면 NULL 을 돌려주고, `err` 가 NULL 이 아니면 원인 (SEAL 의 예외 메시지 / parameter_error_message) 을
// NUL 종료 문자열로 `err[0..err_len)` 에 쓴다 (길면 잘림). 이전엔 실패 시 메시지가 사라졌다.
SealCtx *seal_ctx_create(uint32_t n, const uint64_t *primes, size_t k_total, uint64_t t, const uint64_t *seed,
                         char *err, size_t err_len);
void seal_ctx_destroy(SealCtx *ctx);
// 마지막 실패의 메시지 (context 별). `ctx` 가 NULL 이면 "null context".
const char *seal_last_error(const SealCtx *ctx);

// data level 의 prime 개수 (= k_total − 1).
size_t seal_data_primes(const SealCtx *ctx);

// SEAL KeyGenerator 로 sk / pk / relin key 생성, sk 를 data-level 계수 residue 로 export (k_data × N).
int seal_keygen(SealCtx *ctx, uint64_t *sk_out);

// 외부 sk (data-level 계수 residue, ternary) 를 SEAL 에 넣고 pk / relin key 를 그 sk 로 다시 만든다.
int seal_set_secret_key(SealCtx *ctx, const uint64_t *sk_in);

// SEAL public-key 암호화. m = N 계수 ∈ [0, t) — t 이상이면 실패 (이전엔 검사 없이 SEAL 에 넘겼다).
// 출력 2 성분 (2 × k_data × N).
int seal_encrypt(SealCtx *ctx, const uint64_t *m, uint64_t *ct_out);

// SEAL 복호화. `dim` 성분 (2 또는 3) 암호문. 출력 N 계수 ∈ [0, t).
int seal_decrypt(SealCtx *ctx, const uint64_t *ct, size_t dim, uint64_t *m_out);

// SEAL invariant noise budget (bits). 실패 시 음수.
int seal_noise_budget(SealCtx *ctx, const uint64_t *ct, size_t dim);

// --- level 지정판 (2026-11-10). `k` = 암호문이 가진 prime 수 (data level 이면 k_data, mod switch 후 더 작음).
int seal_decrypt_at(SealCtx *ctx, const uint64_t *ct, size_t dim, size_t k, uint64_t *m_out);
int seal_noise_budget_at(SealCtx *ctx, const uint64_t *ct, size_t dim, size_t k);
// SEAL Evaluator::mod_switch_to_next: k primes → k−1 primes (dim 성분 그대로).
int seal_mod_switch_to_next(SealCtx *ctx, const uint64_t *ct, size_t dim, size_t k, uint64_t *out);

// SEAL CoeffModulus::BFVDefault(n) (128-bit). `out` 에 최대 `cap` 개, 실제 개수를 `*len` 에. 성공 0.
int seal_bfv_default_primes(uint32_t n, uint64_t *out, size_t cap, size_t *len);

// SEAL BatchEncoder: slots (N 개, ∈ [0, t)) → 평문 다항식 계수 (N 개), 그리고 역방향.
int seal_batch_encode(SealCtx *ctx, const uint64_t *slots, uint64_t *poly_out);
int seal_batch_decode(SealCtx *ctx, const uint64_t *poly, uint64_t *slots_out);

// SEAL Evaluator::rotate_rows (step ≠ 0) / rotate_columns (step == 0) — 2 성분 data-level 암호문.
// 현재 sk 로 그 step 의 Galois key 를 만든다.
int seal_rotate(SealCtx *ctx, const uint64_t *ct, int step, uint64_t *out);

// SEAL Evaluator::multiply (2 × 2 → 3 성분). `relin` ≠ 0 이면 relinearize_inplace 후 2 성분.
int seal_multiply(SealCtx *ctx, const uint64_t *a, const uint64_t *b, int relin, uint64_t *out);

#ifdef __cplusplus
}
#endif

#endif
