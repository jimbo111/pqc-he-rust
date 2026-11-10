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

#ifndef BFV_SEAL_SHIM_H
#define BFV_SEAL_SHIM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct SealCtx SealCtx;

// BFV context. `primes` = SEAL coeff_modulus 전체 (마지막 = special prime), `k_total` ≥ 2.
// `seed` = 8 × u64 PRNG seed (SEAL Blake2xb) 또는 NULL (OS 난수). 보안 수준 검사는 끔 (sec_level none).
SealCtx *seal_ctx_create(uint32_t n, const uint64_t *primes, size_t k_total, uint64_t t, const uint64_t *seed);
void seal_ctx_destroy(SealCtx *ctx);
const char *seal_last_error(const SealCtx *ctx);

// data level 의 prime 개수 (= k_total − 1).
size_t seal_data_primes(const SealCtx *ctx);

// SEAL KeyGenerator 로 sk / pk / relin key 생성, sk 를 data-level 계수 residue 로 export (k_data × N).
int seal_keygen(SealCtx *ctx, uint64_t *sk_out);

// 외부 sk (data-level 계수 residue, ternary) 를 SEAL 에 넣고 pk / relin key 를 그 sk 로 다시 만든다.
int seal_set_secret_key(SealCtx *ctx, const uint64_t *sk_in);

// SEAL public-key 암호화. m = N 계수 ∈ [0, t). 출력 2 성분 (2 × k_data × N).
int seal_encrypt(SealCtx *ctx, const uint64_t *m, uint64_t *ct_out);

// SEAL 복호화. `dim` 성분 (2 또는 3) 암호문. 출력 N 계수 ∈ [0, t).
int seal_decrypt(SealCtx *ctx, const uint64_t *ct, size_t dim, uint64_t *m_out);

// SEAL invariant noise budget (bits). 실패 시 음수.
int seal_noise_budget(SealCtx *ctx, const uint64_t *ct, size_t dim);

// SEAL Evaluator::multiply (2 × 2 → 3 성분). `relin` ≠ 0 이면 relinearize_inplace 후 2 성분.
int seal_multiply(SealCtx *ctx, const uint64_t *a, const uint64_t *b, int relin, uint64_t *out);

#ifdef __cplusplus
}
#endif

#endif
