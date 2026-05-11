// SEAL 4.3.2 black-box cross-test shim — extern "C" API.
//
// Build via build.rs (feature `seal-interop`):
//   brew install seal  + from-source build with SEAL_BUILD_SEAL_C=ON
//   (brew formula 의 default 는 SEAL_C 미포함)
//
// API: minimal subset for raw coefficient I/O cross-test.

#ifndef BFV_SEAL_SHIM_H
#define BFV_SEAL_SHIM_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// Opaque handle.
typedef struct SealCtx SealCtx;

// 1) Create context with given parameters.
//   - poly_modulus_degree: N
//   - q_primes: array of `q_len` 64-bit primes (ciphertext modulus = ∏)
//   - plain_modulus: t
// Returns NULL on failure.
SealCtx* seal_ctx_create(uint32_t poly_modulus_degree,
                         const uint64_t* q_primes, size_t q_len,
                         uint64_t plain_modulus);

// 2) Generate keypair with optional seed (32 bytes, may be NULL for default RNG).
//   Output: sk_coeffs (N coefficients in mod q_total), pk_b (N), pk_a (N).
//   These are in NATURAL coefficient order (not NTT).
int seal_keypair_export(SealCtx* ctx, const uint8_t* seed32,
                        uint64_t* sk_out, uint64_t* pk_b_out, uint64_t* pk_a_out);

// 3) Encrypt with explicit pk arrays (so caller has full control of pk material).
//   m_coeffs is a plaintext poly (length N, each ∈ [0, t)).
//   Output: ct_c0, ct_c1 in coefficient domain.
int seal_encrypt_raw(SealCtx* ctx,
                     const uint64_t* pk_b, const uint64_t* pk_a,
                     const uint64_t* m_coeffs,
                     uint64_t* ct_c0_out, uint64_t* ct_c1_out);

// 4) Decrypt with explicit sk.
int seal_decrypt_raw(SealCtx* ctx, const uint64_t* sk_coeffs,
                     const uint64_t* ct_c0, const uint64_t* ct_c1,
                     uint64_t* m_out);

// 5) Hom mult on raw coefficients → 3-component output (pre-relin).
int seal_hom_mul_raw(SealCtx* ctx,
                     const uint64_t* a0, const uint64_t* a1,
                     const uint64_t* b0, const uint64_t* b1,
                     uint64_t* out0, uint64_t* out1, uint64_t* out2);

// 6) Destroy.
void seal_ctx_destroy(SealCtx* ctx);

#ifdef __cplusplus
}
#endif

#endif
