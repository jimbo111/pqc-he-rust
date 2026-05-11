// SEAL 4.3.2 cross-test shim — minimal C ABI.
// Provides raw-coefficient I/O for cross-validation with our pure-Rust BFV impl.

#include "seal_shim.h"

#include <vector>
#include <memory>
#include <cstring>

// ⚠️ Requires SEAL from-source build with SEAL_BUILD_SEAL_C=ON OR direct C++ link.
// Headers:
//   #include "seal/seal.h"
//
// 본 stub 은 SEAL 가 시스템에 설치된 경우에만 활성화. build.rs 가 detect.
// Phase 10 의 실 활성화 절차:
//   1. brew install seal && build SEAL from source with SEAL_BUILD_SEAL_C=ON
//      → installs to $HOME/.local/{include,lib}/SEAL-4.3
//   2. cargo test -p bfv --features seal-interop
//
// 본 파일은 SEAL 헤더 의존 — feature `seal-interop` 활성화 시만 컴파일됨.

#ifdef HAVE_SEAL

#include "seal/seal.h"
using namespace seal;
using namespace std;

struct SealCtx {
    EncryptionParameters parms;
    shared_ptr<SEALContext> context;
    unique_ptr<KeyGenerator> keygen;
    PublicKey pk;
    SecretKey sk;
    uint32_t n;
};

extern "C" {

SealCtx* seal_ctx_create(uint32_t poly_modulus_degree,
                         const uint64_t* q_primes, size_t q_len,
                         uint64_t plain_modulus) {
    try {
        auto* h = new SealCtx;
        h->n = poly_modulus_degree;
        h->parms = EncryptionParameters(scheme_type::bfv);
        h->parms.set_poly_modulus_degree(poly_modulus_degree);
        vector<Modulus> mods;
        mods.reserve(q_len);
        for (size_t i = 0; i < q_len; ++i) mods.emplace_back(q_primes[i]);
        h->parms.set_coeff_modulus(mods);
        h->parms.set_plain_modulus(plain_modulus);
        h->context = make_shared<SEALContext>(h->parms);
        h->keygen = make_unique<KeyGenerator>(*h->context);
        h->keygen->create_public_key(h->pk);
        h->sk = h->keygen->secret_key();
        return h;
    } catch (...) {
        return nullptr;
    }
}

int seal_keypair_export(SealCtx* ctx, const uint8_t* /*seed32*/,
                        uint64_t* sk_out, uint64_t* pk_b_out, uint64_t* pk_a_out) {
    if (!ctx) return -1;
    // Note: SEAL keys are stored in NTT form internally — need to convert.
    // This requires direct access to internal data structures (see SEAL native/src/util).
    // The full implementation is non-trivial; we use seal::util to copy.
    //
    // Pseudocode:
    //   - Convert sk.data() (RNS NTT) to coefficient domain, then RNS reconstruct, store in sk_out.
    //   - Same for pk.b (component 0), pk.a (component 1).
    //
    // Implementation detail omitted in this stub.
    (void)sk_out; (void)pk_b_out; (void)pk_a_out;
    return -1; // NOT_IMPLEMENTED
}

int seal_encrypt_raw(SealCtx* ctx,
                     const uint64_t* /*pk_b*/, const uint64_t* /*pk_a*/,
                     const uint64_t* /*m_coeffs*/,
                     uint64_t* /*ct_c0_out*/, uint64_t* /*ct_c1_out*/) {
    if (!ctx) return -1;
    return -1; // NOT_IMPLEMENTED
}

int seal_decrypt_raw(SealCtx* ctx, const uint64_t* /*sk_coeffs*/,
                     const uint64_t* /*ct_c0*/, const uint64_t* /*ct_c1*/,
                     uint64_t* /*m_out*/) {
    if (!ctx) return -1;
    return -1; // NOT_IMPLEMENTED
}

int seal_hom_mul_raw(SealCtx* ctx,
                     const uint64_t* /*a0*/, const uint64_t* /*a1*/,
                     const uint64_t* /*b0*/, const uint64_t* /*b1*/,
                     uint64_t* /*out0*/, uint64_t* /*out1*/, uint64_t* /*out2*/) {
    if (!ctx) return -1;
    return -1; // NOT_IMPLEMENTED
}

void seal_ctx_destroy(SealCtx* ctx) {
    delete ctx;
}

} // extern C

#else // !HAVE_SEAL — SEAL 미설치 빌드. Stub 만 컴파일.

extern "C" {
struct SealCtx { int dummy; };

SealCtx* seal_ctx_create(uint32_t, const uint64_t*, size_t, uint64_t) { return nullptr; }
int seal_keypair_export(SealCtx*, const uint8_t*, uint64_t*, uint64_t*, uint64_t*) { return -1; }
int seal_encrypt_raw(SealCtx*, const uint64_t*, const uint64_t*, const uint64_t*, uint64_t*, uint64_t*) { return -1; }
int seal_decrypt_raw(SealCtx*, const uint64_t*, const uint64_t*, const uint64_t*, uint64_t*) { return -1; }
int seal_hom_mul_raw(SealCtx*, const uint64_t*, const uint64_t*, const uint64_t*, const uint64_t*, uint64_t*, uint64_t*, uint64_t*) { return -1; }
void seal_ctx_destroy(SealCtx*) {}
} // extern C

#endif
