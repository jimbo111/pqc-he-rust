// SEAL 4.3.2 cross-test shim 구현 — seal_shim.h 참조 (REVIEW R-23, 결정 B2).

#include "seal_shim.h"

#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "seal/seal.h"
#include "seal/util/ntt.h"

using namespace seal;

struct SealCtx {
    std::unique_ptr<SEALContext> context;
    std::size_t n = 0;
    std::size_t k_total = 0;
    std::size_t k_data = 0;
    std::unique_ptr<SecretKey> sk;
    std::unique_ptr<PublicKey> pk;
    std::unique_ptr<RelinKeys> rk;
    std::string err;
};

namespace {

template <typename F>
int guarded(SealCtx *ctx, F &&f) {
    try {
        f();
        return 0;
    } catch (const std::exception &e) {
        if (ctx) ctx->err = e.what();
        return -1;
    } catch (...) {
        if (ctx) ctx->err = "unknown C++ exception";
        return -2;
    }
}

void require(bool cond, const char *msg) {
    if (!cond) throw std::invalid_argument(msg);
}

// 현재 sk 로 pk / relin key 재생성.
void derive_public_keys(SealCtx *ctx) {
    KeyGenerator keygen(*ctx->context, *ctx->sk);
    ctx->pk = std::make_unique<PublicKey>();
    keygen.create_public_key(*ctx->pk);
    ctx->rk = std::make_unique<RelinKeys>();
    keygen.create_relin_keys(*ctx->rk);
}

// coeff_modulus 크기가 k 인 level 의 context data (data level 부터 아래로).
std::shared_ptr<const SEALContext::ContextData> level_with(SealCtx *ctx, std::size_t k) {
    for (auto cd = ctx->context->first_context_data(); cd; cd = cd->next_context_data()) {
        if (cd->parms().coeff_modulus().size() == k) return cd;
    }
    throw std::invalid_argument("no SEAL level with that many primes");
}

// raw (dim × k × N) → level-k Ciphertext (계수 도메인).
Ciphertext import_ct_at(SealCtx *ctx, const uint64_t *raw, std::size_t dim, std::size_t k) {
    require(dim >= 2, "ciphertext needs >= 2 components");
    auto cd = level_with(ctx, k);
    auto parms_id = cd->parms_id();
    Ciphertext ct(*ctx->context, parms_id);
    ct.resize(*ctx->context, parms_id, dim);
    const auto &q = cd->parms().coeff_modulus();
    const std::size_t len = k * ctx->n;
    for (std::size_t c = 0; c < dim; ++c) {
        for (std::size_t i = 0; i < k; ++i) {
            for (std::size_t j = 0; j < ctx->n; ++j) {
                require(raw[c * len + i * ctx->n + j] < q[i].value(), "ciphertext residue >= q_i");
            }
        }
        std::memcpy(ct.data(c), raw + c * len, len * sizeof(uint64_t));
    }
    ct.is_ntt_form() = false;
    return ct;
}

Ciphertext import_ct(SealCtx *ctx, const uint64_t *raw, std::size_t dim) {
    return import_ct_at(ctx, raw, dim, ctx->k_data);
}

void export_ct(SealCtx *ctx, const Ciphertext &ct, uint64_t *out) {
    require(!ct.is_ntt_form(), "BFV ciphertext unexpectedly in NTT form");
    const std::size_t len = ct.coeff_modulus_size() * ctx->n;
    for (std::size_t c = 0; c < ct.size(); ++c) {
        std::memcpy(out + c * len, ct.data(c), len * sizeof(uint64_t));
    }
}

} // namespace

extern "C" {

SealCtx *seal_ctx_create(uint32_t n, const uint64_t *primes, size_t k_total, uint64_t t, const uint64_t *seed) {
    auto ctx = std::make_unique<SealCtx>();
    int rc = guarded(ctx.get(), [&] {
        require(k_total >= 2, "need data primes + 1 special prime");
        EncryptionParameters parms(scheme_type::bfv);
        parms.set_poly_modulus_degree(n);
        std::vector<Modulus> q;
        for (size_t i = 0; i < k_total; ++i) q.emplace_back(primes[i]);
        parms.set_coeff_modulus(q);
        parms.set_plain_modulus(t);
        if (seed) {
            prng_seed_type s;
            for (std::size_t i = 0; i < s.size(); ++i) s[i] = seed[i];
            parms.set_random_generator(std::make_shared<Blake2xbPRNGFactory>(s));
        }
        ctx->context = std::make_unique<SEALContext>(parms, true, sec_level_type::none);
        require(ctx->context->parameters_set(), ctx->context->parameter_error_message());
        ctx->n = n;
        ctx->k_total = k_total;
        ctx->k_data = ctx->context->first_context_data()->parms().coeff_modulus().size();
        require(ctx->k_data == k_total - 1, "unexpected data level size");
    });
    return rc == 0 ? ctx.release() : nullptr;
}

void seal_ctx_destroy(SealCtx *ctx) {
    delete ctx; // SecretKey 는 SEAL 이 clear-on-destruction 메모리 풀로 할당 → 소멸 시 0 으로 지워짐.
}

const char *seal_last_error(const SealCtx *ctx) {
    return ctx ? ctx->err.c_str() : "null context";
}

size_t seal_data_primes(const SealCtx *ctx) {
    return ctx ? ctx->k_data : 0;
}

int seal_keygen(SealCtx *ctx, uint64_t *sk_out) {
    return guarded(ctx, [&] {
        KeyGenerator keygen(*ctx->context);
        ctx->sk = std::make_unique<SecretKey>(keygen.secret_key());
        derive_public_keys(ctx);
        // SEAL sk 는 key level (special prime 포함) NTT 도메인 → prime 별 INTT 후 data level 부분만 export.
        auto key_data = ctx->context->key_context_data();
        const auto *tables = key_data->small_ntt_tables();
        std::vector<uint64_t> coeffs(ctx->sk->data().data(), ctx->sk->data().data() + ctx->k_total * ctx->n);
        for (std::size_t i = 0; i < ctx->k_data; ++i) {
            util::inverse_ntt_negacyclic_harvey(coeffs.data() + i * ctx->n, tables[i]);
        }
        std::memcpy(sk_out, coeffs.data(), ctx->k_data * ctx->n * sizeof(uint64_t));
        util::seal_memzero(coeffs.data(), coeffs.size() * sizeof(uint64_t));
    });
}

int seal_set_secret_key(SealCtx *ctx, const uint64_t *sk_in) {
    return guarded(ctx, [&] {
        auto key_data = ctx->context->key_context_data();
        const auto &q = key_data->parms().coeff_modulus();
        const auto *tables = key_data->small_ntt_tables();
        const uint64_t q0 = q[0].value();
        // ternary 계수를 q_0 residue 에서 복원해 key level 전체 (special prime 포함) 로 옮긴다.
        auto sk = std::make_unique<SecretKey>();
        sk->data().resize(ctx->k_total * ctx->n);
        uint64_t *dst = sk->data().data();
        for (std::size_t j = 0; j < ctx->n; ++j) {
            uint64_t r = sk_in[j];
            require(r <= 1 || r == q0 - 1, "secret key must be ternary");
            for (std::size_t i = 0; i < ctx->k_total; ++i) {
                uint64_t v = (r == q0 - 1) ? q[i].value() - 1 : r;
                if (i < ctx->k_data) require(sk_in[i * ctx->n + j] == v, "secret key residues inconsistent");
                dst[i * ctx->n + j] = v;
            }
        }
        for (std::size_t i = 0; i < ctx->k_total; ++i) {
            util::ntt_negacyclic_harvey(dst + i * ctx->n, tables[i]);
        }
        sk->parms_id() = key_data->parms_id();
        ctx->sk = std::move(sk);
        derive_public_keys(ctx);
    });
}

int seal_encrypt(SealCtx *ctx, const uint64_t *m, uint64_t *ct_out) {
    return guarded(ctx, [&] {
        require(ctx->pk != nullptr, "no public key (call seal_keygen / seal_set_secret_key)");
        Plaintext pt(ctx->n);
        for (std::size_t j = 0; j < ctx->n; ++j) pt[j] = m[j];
        Encryptor enc(*ctx->context, *ctx->pk);
        Ciphertext ct;
        enc.encrypt(pt, ct);
        export_ct(ctx, ct, ct_out);
    });
}

int seal_decrypt(SealCtx *ctx, const uint64_t *ct_raw, size_t dim, uint64_t *m_out) {
    return guarded(ctx, [&] {
        require(ctx->sk != nullptr, "no secret key");
        Ciphertext ct = import_ct(ctx, ct_raw, dim);
        Decryptor dec(*ctx->context, *ctx->sk);
        Plaintext pt;
        dec.decrypt(ct, pt);
        for (std::size_t j = 0; j < ctx->n; ++j) m_out[j] = j < pt.coeff_count() ? pt[j] : 0;
    });
}

int seal_noise_budget(SealCtx *ctx, const uint64_t *ct_raw, size_t dim) {
    int budget = -1;
    int rc = guarded(ctx, [&] {
        require(ctx->sk != nullptr, "no secret key");
        Ciphertext ct = import_ct(ctx, ct_raw, dim);
        Decryptor dec(*ctx->context, *ctx->sk);
        budget = dec.invariant_noise_budget(ct);
    });
    return rc == 0 ? budget : rc;
}

int seal_multiply(SealCtx *ctx, const uint64_t *a, const uint64_t *b, int relin, uint64_t *out) {
    return guarded(ctx, [&] {
        Ciphertext ca = import_ct(ctx, a, 2);
        Ciphertext cb = import_ct(ctx, b, 2);
        Evaluator ev(*ctx->context);
        Ciphertext prod;
        ev.multiply(ca, cb, prod);
        if (relin) {
            require(ctx->rk != nullptr, "no relin keys");
            ev.relinearize_inplace(prod, *ctx->rk);
        }
        export_ct(ctx, prod, out);
    });
}

int seal_decrypt_at(SealCtx *ctx, const uint64_t *ct_raw, size_t dim, size_t k, uint64_t *m_out) {
    return guarded(ctx, [&] {
        require(ctx->sk != nullptr, "no secret key");
        Ciphertext ct = import_ct_at(ctx, ct_raw, dim, k);
        Decryptor dec(*ctx->context, *ctx->sk);
        Plaintext pt;
        dec.decrypt(ct, pt);
        for (std::size_t j = 0; j < ctx->n; ++j) m_out[j] = j < pt.coeff_count() ? pt[j] : 0;
    });
}

int seal_noise_budget_at(SealCtx *ctx, const uint64_t *ct_raw, size_t dim, size_t k) {
    int budget = -1;
    int rc = guarded(ctx, [&] {
        require(ctx->sk != nullptr, "no secret key");
        Ciphertext ct = import_ct_at(ctx, ct_raw, dim, k);
        Decryptor dec(*ctx->context, *ctx->sk);
        budget = dec.invariant_noise_budget(ct);
    });
    return rc == 0 ? budget : rc;
}

int seal_mod_switch_to_next(SealCtx *ctx, const uint64_t *ct_raw, size_t dim, size_t k, uint64_t *out) {
    return guarded(ctx, [&] {
        Ciphertext ct = import_ct_at(ctx, ct_raw, dim, k);
        Evaluator ev(*ctx->context);
        ev.mod_switch_to_next_inplace(ct);
        require(ct.coeff_modulus_size() == k - 1, "mod switch did not drop exactly one prime");
        export_ct(ctx, ct, out);
    });
}

int seal_rotate(SealCtx *ctx, const uint64_t *ct_raw, int step, uint64_t *out) {
    return guarded(ctx, [&] {
        require(ctx->sk != nullptr, "no secret key");
        Ciphertext ct = import_ct(ctx, ct_raw, 2);
        KeyGenerator keygen(*ctx->context, *ctx->sk);
        GaloisKeys gk;
        keygen.create_galois_keys(std::vector<int>{step}, gk);
        Evaluator ev(*ctx->context);
        if (step == 0) {
            ev.rotate_columns_inplace(ct, gk);
        } else {
            ev.rotate_rows_inplace(ct, step, gk);
        }
        export_ct(ctx, ct, out);
    });
}

int seal_bfv_default_primes(uint32_t n, uint64_t *out, size_t cap, size_t *len) {
    try {
        auto q = CoeffModulus::BFVDefault(n);
        if (q.size() > cap) return -1;
        for (std::size_t i = 0; i < q.size(); ++i) out[i] = q[i].value();
        *len = q.size();
        return 0;
    } catch (...) {
        return -2;
    }
}

int seal_batch_encode(SealCtx *ctx, const uint64_t *slots, uint64_t *poly_out) {
    return guarded(ctx, [&] {
        BatchEncoder enc(*ctx->context);
        std::vector<uint64_t> v(slots, slots + ctx->n);
        Plaintext pt;
        enc.encode(v, pt);
        for (std::size_t j = 0; j < ctx->n; ++j) poly_out[j] = j < pt.coeff_count() ? pt[j] : 0;
    });
}

int seal_batch_decode(SealCtx *ctx, const uint64_t *poly, uint64_t *slots_out) {
    return guarded(ctx, [&] {
        BatchEncoder enc(*ctx->context);
        Plaintext pt(ctx->n);
        for (std::size_t j = 0; j < ctx->n; ++j) pt[j] = poly[j];
        std::vector<uint64_t> v;
        enc.decode(pt, v);
        std::copy(v.begin(), v.end(), slots_out);
    });
}

} // extern "C"
