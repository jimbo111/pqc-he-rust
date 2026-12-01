//! Phase 10 — Microsoft SEAL 4.3.2 cross-check (feature `seal-interop`, REVIEW R-23, 결정 B2).
//!
//! Track 2 의 첫 외부 oracle. SEAL `BFVDefault(4096)` 와 같은 3 prime (마지막 = special prime),
//! t = 65537. 교환은 **data level (처음 2 prime) 의 계수 도메인 RNS residue** — SEAL serialization 은
//! version-locked 라 쓰지 않는다 (`bfv/c_shims/seal_shim.h`).
//!
//! ## 실행
//!
//! ```bash
//! # SEAL 4.3.2 빌드 (C API 불필요 — shim 이 C++ API 를 직접 씀)
//! git clone --depth 1 --branch v4.3.2 https://github.com/microsoft/SEAL.git && cd SEAL
//! cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DSEAL_BUILD_DEPS=OFF \
//!   -DSEAL_USE_MSGSL=OFF -DSEAL_USE_ZLIB=OFF -DSEAL_USE_ZSTD=OFF -DBUILD_SHARED_LIBS=OFF \
//!   -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DCMAKE_INSTALL_PREFIX=$HOME/seal-4.3.2
//! cmake --build build && cmake --install build
//!
//! SEAL_PREFIX=$HOME/seal-4.3.2 cargo test -p bfv --release --features seal-interop --test cross_check_seal
//! ```
//!
//! `SEAL_PREFIX` 없이 feature 만 켜면 shim 이 빌드되지 않고 (`cfg(seal_linked)` off) 안내 테스트만 돈다.
//!
//! ## 시나리오
//!
//! 1. **키·암호문 호환** — SEAL keygen → SEAL encrypt → 우리 decrypt; 우리 keygen → SEAL 에 sk 주입 →
//!    우리 encrypt → SEAL decrypt. 같은 암호문의 **noise budget 을 SEAL 과 우리가 각각 계산해 비교**
//!    (같은 정의 — R-20). 그리고 **우리 fresh 암호문과 SEAL 자신의 fresh 암호문의 budget 이 1 bit 안** (같은 키 ·
//!    같은 평문; n = 4096 … 32768, Gaussian params 포함).
//! 2. **우리 연산 → SEAL 복호** — 우리 HomAdd, HPS HomMul (3 성분), HomMul + special-prime relin.
//! 3. **SEAL 연산 → 우리 복호** — SEAL multiply (3 성분, relin 없이) 와 multiply + relinearize.
//!
//! SEAL context 는 **OS 난수** 로 만든다 (BFV-7): 고정 seed 를 주면 SEAL 의 PRNG factory 가 암호화마다 같은 stream 을
//! 돌려줘 모든 SEAL 암호문이 같은 `(u, e1, e2)` 를 쓴다 — `seeded_seal_context_reuses_encryption_randomness` 가 그
//! 동작을, `seal_encryptions_are_randomized` 가 기본 경로를 고정한다. shim 의 오류 경로 (NULL context, 생성 실패
//! 메시지, 평문 범위) 는 `seal_shim_reports_errors_instead_of_crashing`.
//!
//! 암호문 bit 단위 비교는 하지 않는다: SEAL 의 BFV multiply 는 BEHZ 계열이고 우리는 HPS 라 반올림이
//! 다를 수 있다 (둘 다 정확한 BFV). 대신 복호 결과 일치 + noise budget 근접을 본다.

#![cfg(feature = "seal-interop")]

#[cfg(not(seal_linked))]
#[test]
fn seal_prefix_not_set() {
    eprintln!("seal-interop: SEAL_PREFIX 미설정 → SEAL shim 미빌드. 실행 방법은 이 파일 상단 doc.");
}

#[cfg(seal_linked)]
mod common;

#[cfg(seal_linked)]
mod live {
    use bfv::encoder::BatchEncoder;
    use bfv::rns_bfv::{
        ciphertext::RnsCiphertext,
        decrypt::{try_decrypt, try_invariant_noise_budget},
        encrypt::try_encrypt,
        keygen::{keygen, RnsSecretKey},
        mod_switch::{try_mod_switch, try_next_level_params},
        ops::{try_hom_add, try_hom_mul},
        params::RnsBfvParams,
        galois::{try_keygen_galois, try_rotate_columns, try_rotate_rows},
        relin::{try_keygen_relin, try_relinearize},
    };
    use lattice_math::primes::{find_primitive_2n_root, SEAL_N4096_Q_PRIMES};
    use lattice_math::rns_poly::RnsPoly;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use std::ffi::CStr;
    use std::os::raw::{c_char, c_int};

    #[repr(C)]
    struct SealCtx {
        _private: [u8; 0],
    }

    extern "C" {
        fn seal_ctx_create(
            n: u32,
            primes: *const u64,
            k_total: usize,
            t: u64,
            seed: *const u64,
            err: *mut c_char,
            err_len: usize,
        ) -> *mut SealCtx;
        fn seal_ctx_destroy(ctx: *mut SealCtx);
        fn seal_last_error(ctx: *const SealCtx) -> *const c_char;
        fn seal_data_primes(ctx: *const SealCtx) -> usize;
        fn seal_keygen(ctx: *mut SealCtx, sk_out: *mut u64) -> c_int;
        fn seal_set_secret_key(ctx: *mut SealCtx, sk_in: *const u64) -> c_int;
        fn seal_encrypt(ctx: *mut SealCtx, m: *const u64, ct_out: *mut u64) -> c_int;
        fn seal_decrypt_at(ctx: *mut SealCtx, ct: *const u64, dim: usize, k: usize, m_out: *mut u64) -> c_int;
        fn seal_noise_budget_at(ctx: *mut SealCtx, ct: *const u64, dim: usize, k: usize) -> c_int;
        fn seal_mod_switch_to_next(ctx: *mut SealCtx, ct: *const u64, dim: usize, k: usize, out: *mut u64) -> c_int;
        fn seal_multiply(ctx: *mut SealCtx, a: *const u64, b: *const u64, relin: c_int, out: *mut u64) -> c_int;
        fn seal_bfv_default_primes(n: u32, out: *mut u64, cap: usize, len: *mut usize) -> c_int;
        fn seal_batch_encode(ctx: *mut SealCtx, slots: *const u64, poly_out: *mut u64) -> c_int;
        fn seal_batch_decode(ctx: *mut SealCtx, poly: *const u64, slots_out: *mut u64) -> c_int;
        fn seal_rotate(ctx: *mut SealCtx, ct: *const u64, step: c_int, out: *mut u64) -> c_int;
    }

    const T: u64 = 65537; // batching 호환 (65537 ≡ 1 mod 2N, N ≤ 32768)

    /// SEAL context + 우리 data-level 파라미터. 버퍼 길이는 모두 여기서 맞춘다.
    struct Seal {
        ctx: *mut SealCtx,
        n: usize,
        /// data level prime 수.
        k: usize,
    }

    /// `seal_ctx_create` 호출 — 실패하면 shim 이 돌려준 오류 메시지.
    fn try_create(n: usize, primes: &[u64], t: u64, seed: Option<u64>) -> Result<*mut SealCtx, String> {
        let seed = seed.map(|s| [s; 8]);
        let seed_ptr = seed.as_ref().map_or(std::ptr::null(), |s| s.as_ptr());
        let mut err = [0 as c_char; 256];
        let ctx =
            unsafe { seal_ctx_create(n as u32, primes.as_ptr(), primes.len(), t, seed_ptr, err.as_mut_ptr(), err.len()) };
        if ctx.is_null() {
            Err(unsafe { CStr::from_ptr(err.as_ptr()) }.to_string_lossy().into_owned())
        } else {
            Ok(ctx)
        }
    }

    impl Seal {
        /// `primes` = SEAL coeff_modulus 전체 (마지막 = special prime). **OS 난수** (seed = NULL) — BFV-7:
        /// 이전엔 모든 테스트가 `[seed; 8]` 을 넘겼는데, SEAL 의 고정 seed factory 는 `create()` 마다 같은 stream 을
        /// 주므로 SEAL 쪽 암호화가 전부 같은 `(u, e1, e2)` 를 재사용했다 (`seal_shim.h` 의 `seal_ctx_create` doc).
        fn new(n: usize, primes: &[u64]) -> Self {
            Self::with_seed(n, primes, None)
        }
        /// 결정적 재현이 필요할 때만 (`seeded_seal_context_reuses_encryption_randomness`).
        fn with_seed(n: usize, primes: &[u64], seed: Option<u64>) -> Self {
            let ctx = try_create(n, primes, T, seed).unwrap_or_else(|e| panic!("seal_ctx_create failed: {e}"));
            let k = unsafe { seal_data_primes(ctx) };
            assert_eq!(k, primes.len() - 1);
            Seal { ctx, n, k }
        }
        fn n4096() -> Self {
            Self::new(4096, &SEAL_N4096_Q_PRIMES)
        }
        fn check(&self, rc: c_int, what: &str) {
            if rc < 0 {
                let msg = unsafe { CStr::from_ptr(seal_last_error(self.ctx)) };
                panic!("SEAL {what} failed: {}", msg.to_string_lossy());
            }
        }
        /// raw 길이 → (dim, k) — 성분 수는 호출자가 안다.
        fn level_of(&self, raw: &[u64], dim: usize) -> usize {
            assert_eq!(raw.len() % (dim * self.n), 0);
            raw.len() / (dim * self.n)
        }
        fn keygen(&mut self) -> Vec<u64> {
            let mut sk = vec![0u64; self.k * self.n];
            self.check(unsafe { seal_keygen(self.ctx, sk.as_mut_ptr()) }, "keygen");
            sk
        }
        fn set_secret_key(&mut self, sk: &[u64]) {
            assert_eq!(sk.len(), self.k * self.n);
            self.check(unsafe { seal_set_secret_key(self.ctx, sk.as_ptr()) }, "set_secret_key");
        }
        fn encrypt(&mut self, m: &[u64]) -> Vec<u64> {
            assert_eq!(m.len(), self.n);
            let mut ct = vec![0u64; 2 * self.k * self.n];
            self.check(unsafe { seal_encrypt(self.ctx, m.as_ptr(), ct.as_mut_ptr()) }, "encrypt");
            ct
        }
        fn decrypt(&mut self, ct: &[u64], dim: usize) -> Vec<u64> {
            let k = self.level_of(ct, dim);
            let mut m = vec![0u64; self.n];
            self.check(unsafe { seal_decrypt_at(self.ctx, ct.as_ptr(), dim, k, m.as_mut_ptr()) }, "decrypt");
            m
        }
        fn noise_budget(&mut self, ct: &[u64], dim: usize) -> u32 {
            let k = self.level_of(ct, dim);
            let rc = unsafe { seal_noise_budget_at(self.ctx, ct.as_ptr(), dim, k) };
            self.check(rc, "noise_budget");
            rc as u32
        }
        fn mod_switch(&mut self, ct: &[u64], dim: usize) -> Vec<u64> {
            let k = self.level_of(ct, dim);
            let mut out = vec![0u64; dim * (k - 1) * self.n];
            self.check(unsafe { seal_mod_switch_to_next(self.ctx, ct.as_ptr(), dim, k, out.as_mut_ptr()) }, "mod_switch");
            out
        }
        fn multiply(&mut self, a: &[u64], b: &[u64], relin: bool) -> Vec<u64> {
            let len = 2 * self.k * self.n;
            assert_eq!((a.len(), b.len()), (len, len));
            let mut out = vec![0u64; if relin { 2 } else { 3 } * self.k * self.n];
            self.check(
                unsafe { seal_multiply(self.ctx, a.as_ptr(), b.as_ptr(), relin as c_int, out.as_mut_ptr()) },
                "multiply",
            );
            out
        }
        fn batch_encode(&mut self, slots: &[u64]) -> Vec<u64> {
            let mut p = vec![0u64; self.n];
            self.check(unsafe { seal_batch_encode(self.ctx, slots.as_ptr(), p.as_mut_ptr()) }, "batch_encode");
            p
        }
        fn rotate(&mut self, ct: &[u64], step: i32) -> Vec<u64> {
            assert_eq!(ct.len(), 2 * self.k * self.n);
            let mut out = vec![0u64; ct.len()];
            self.check(unsafe { seal_rotate(self.ctx, ct.as_ptr(), step, out.as_mut_ptr()) }, "rotate");
            out
        }
        fn batch_decode(&mut self, poly: &[u64]) -> Vec<u64> {
            let mut s = vec![0u64; self.n];
            self.check(unsafe { seal_batch_decode(self.ctx, poly.as_ptr(), s.as_mut_ptr()) }, "batch_decode");
            s
        }
    }

    impl Drop for Seal {
        fn drop(&mut self) {
            unsafe { seal_ctx_destroy(self.ctx) }
        }
    }

    fn bfv_default_primes(n: usize) -> Vec<u64> {
        let mut out = [0u64; 32];
        let mut len = 0usize;
        assert_eq!(unsafe { seal_bfv_default_primes(n as u32, out.as_mut_ptr(), out.len(), &mut len) }, 0);
        out[..len].to_vec()
    }

    /// 우리 쪽 = SEAL 과 같은 구조 (BFV-1): data level = 마지막을 뺀 prime, **special prime = SEAL 의 마지막
    /// prime**. key switching (relin / 회전) 의 modulus 와 `security_level()` 판정이 SEAL 과 같아진다.
    fn params_for(seal: &Seal, primes: &[u64]) -> RnsBfvParams {
        let p = crate::common::seal_params(seal.n, primes, T);
        assert_eq!((p.k(), p.special_prime()), (seal.k, *primes.last().unwrap()));
        p
    }

    fn params() -> RnsBfvParams {
        let p = crate::common::seal_n4096_params(T);
        assert_eq!((p.k(), p.total_modulus_bits(), p.security_level()), (2, 109, Some(128)));
        p
    }

    /// NTT 도메인 RNS 암호문 → 계수 도메인 residue (prime-major, 성분 연결).
    fn to_raw(p: &RnsBfvParams, ct: &RnsCiphertext) -> Vec<u64> {
        let mut out = Vec::with_capacity(ct.dim() * p.k() * p.n());
        for comp in &ct.components {
            for r in &comp.to_coeff(p.ntt_tables()).residues {
                out.extend_from_slice(r);
            }
        }
        out
    }

    fn from_raw(p: &RnsBfvParams, raw: &[u64]) -> RnsCiphertext {
        let (n, k) = (p.n(), p.k());
        let components = raw
            .chunks(k * n)
            .map(|poly| RnsPoly { residues: poly.chunks(n).map(<[u64]>::to_vec).collect() }.into_ntt(p.ntt_tables()))
            .collect();
        RnsCiphertext { components }
    }

    fn sk_from_raw(p: &RnsBfvParams, raw: &[u64]) -> RnsSecretKey {
        // SEAL 이 export 한 계수를 검증된 경로로: ternary + 소수 간 일관성을 `from_coeff_residues` 가 확인한다.
        RnsSecretKey::from_coeff_residues(p, raw.chunks(p.n()).map(<[u64]>::to_vec).collect())
            .expect("SEAL secret key must be a consistent ternary polynomial")
    }

    fn sk_to_raw(sk: &RnsSecretKey) -> Vec<u64> {
        sk.coeff_residues().concat()
    }

    /// 우리 쪽 평문 입력 (결정적). SEAL 쪽 난수 (keygen · encrypt) 는 이것과 무관하게 OS 난수다.
    fn plaintext(n: usize, seed: u64) -> Vec<u64> {
        crate::common::plaintext(n, T, seed)
    }

    #[test]
    fn scenario1_seal_keys_and_ciphertexts_decrypt_with_ours() {
        let p = params();
        let mut seal = Seal::n4096();
        let sk = sk_from_raw(&p, &seal.keygen());
        for seed in 0..3 {
            let m = plaintext(4096, seed);
            let raw = seal.encrypt(&m);
            let ct = from_raw(&p, &raw);
            assert_eq!(try_decrypt(&p, &sk, &ct).unwrap(), m, "SEAL ct → our decrypt (seed {seed})");
            let (theirs, ours) = (seal.noise_budget(&raw, 2), try_invariant_noise_budget(&p, &sk, &ct).unwrap());
            eprintln!("fresh SEAL ct: budget SEAL {theirs} / ours {ours}");
            assert!(theirs.abs_diff(ours) <= 1, "noise budget SEAL {theirs} vs ours {ours}");
        }
    }

    #[test]
    fn scenario1_our_keys_and_ciphertexts_decrypt_with_seal() {
        let p = params();
        let mut rng = ChaCha20Rng::from_seed([0xB2; 32]);
        let (sk, pk) = keygen(&mut rng, &p);
        let mut seal = Seal::n4096();
        seal.set_secret_key(&sk_to_raw(&sk));
        for seed in 10..13 {
            let m = plaintext(4096, seed);
            let ct = try_encrypt(&mut rng, &p, &pk, &m).unwrap();
            let raw = to_raw(&p, &ct);
            assert_eq!(seal.decrypt(&raw, 2), m, "our ct → SEAL decrypt (seed {seed})");
            let (theirs, ours) = (seal.noise_budget(&raw, 2), try_invariant_noise_budget(&p, &sk, &ct).unwrap());
            assert!(theirs.abs_diff(ours) <= 1, "noise budget SEAL {theirs} vs ours {ours}");
            // **fresh budget 이 SEAL 자신의 암호문과 같다** (같은 키 · 같은 평문): 우리 암호화도 key level (Q·P) 에서
            // 한 뒤 P 로 나누고 `round(Q·m/t)` 로 scale 한다. 이전 (data level, `Δ·m`) 엔 39 vs 49 였다
            // (`dir/noise-notes.md` §3.7).
            let seal_raw = seal.encrypt(&m);
            let seal_fresh = seal.noise_budget(&seal_raw, 2);
            eprintln!("fresh budget, same key and plaintext: our ct {theirs} / SEAL's own ct {seal_fresh}");
            assert!(theirs >= 48, "fresh budget of our ciphertext (SEAL's count) {theirs} < 48");
            assert!(theirs.abs_diff(seal_fresh) <= 1, "fresh budget: our ct {theirs} vs SEAL's own ct {seal_fresh}");
            assert_eq!(try_decrypt(&p, &sk, &from_raw(&p, &seal_raw)).unwrap(), m);
        }
    }

    #[test]
    fn scenario2_our_homomorphic_ops_on_seal_ciphertexts_decrypt_with_seal() {
        let p = params();
        let mut seal = Seal::n4096();
        let sk = sk_from_raw(&p, &seal.keygen());
        let mut rng = ChaCha20Rng::from_seed([0xB3; 32]);
        let rk = try_keygen_relin(&mut rng, &p, &sk).unwrap();
        let (m1, m2) = (plaintext(4096, 20), plaintext(4096, 21));
        let (c1, c2) = (from_raw(&p, &seal.encrypt(&m1)), from_raw(&p, &seal.encrypt(&m2)));

        let sum: Vec<u64> = m1.iter().zip(&m2).map(|(a, b)| (a + b) % T).collect();
        assert_eq!(seal.decrypt(&to_raw(&p, &try_hom_add(&p, &c1, &c2).unwrap()), 2), sum, "our HomAdd");

        let prod = crate::common::negacyclic_mul_mod_t(&m1, &m2, T);
        let ours3 = try_hom_mul(&p, &c1, &c2).unwrap();
        let raw3 = to_raw(&p, &ours3);
        assert_eq!(seal.decrypt(&raw3, 3), prod, "our HPS HomMul (3 components) → SEAL decrypt");
        let ours2 = try_relinearize(&p, &ours3, &rk).unwrap();
        let raw2 = to_raw(&p, &ours2);
        assert_eq!(seal.decrypt(&raw2, 2), prod, "our HomMul + special-prime relin → SEAL decrypt");

        let seal3 = seal.multiply(&to_raw(&p, &c1), &to_raw(&p, &c2), false);
        let (b_ours, b_seal) = (seal.noise_budget(&raw3, 3), seal.noise_budget(&seal3, 3));
        eprintln!("after one mul: our HPS {b_ours} / SEAL {b_seal}; after our relin {}", seal.noise_budget(&raw2, 2));
        assert!(b_ours.abs_diff(b_seal) <= 2, "mul budget ours {b_ours} vs SEAL {b_seal}");
        assert!(seal.noise_budget(&raw2, 2) + 1 >= b_ours, "relin (SEAL's 37-bit special prime) must cost ≤ 1 bit after a mul");
    }

    #[test]
    fn scenario3_seal_multiply_decrypts_with_ours() {
        let p = params();
        let mut seal = Seal::n4096();
        let sk = sk_from_raw(&p, &seal.keygen());
        let (m1, m2) = (plaintext(4096, 30), plaintext(4096, 31));
        let (r1, r2) = (seal.encrypt(&m1), seal.encrypt(&m2));
        let prod = crate::common::negacyclic_mul_mod_t(&m1, &m2, T);
        let three = seal.multiply(&r1, &r2, false);
        assert_eq!(try_decrypt(&p, &sk, &from_raw(&p, &three)).unwrap(), prod, "SEAL multiply (3 comp) → our decrypt");
        let two = seal.multiply(&r1, &r2, true);
        let ct2 = from_raw(&p, &two);
        assert_eq!(try_decrypt(&p, &sk, &ct2).unwrap(), prod, "SEAL multiply + relin → our decrypt");
        let (theirs, ours) = (seal.noise_budget(&two, 2), try_invariant_noise_budget(&p, &sk, &ct2).unwrap());
        assert!(theirs.abs_diff(ours) <= 1, "noise budget SEAL {theirs} vs ours {ours}");
    }

    /// 시나리오 4 — mod switch 양방향. SEAL `mod_switch_to_next` 결과를 우리 하위 level 로 복호, 우리 RNS-native
    /// mod switch 결과를 SEAL 이 복호. 두 구현의 mod switch 결과 암호문은 **bit 단위로 같아야** 한다 (둘 다
    /// `round(c / q_last)` 의 RNS 식 — SEAL `divide_and_round_q_last_inplace`).
    #[test]
    fn scenario4_mod_switch_matches_seal_bit_exactly() {
        let top = params();
        let low = try_next_level_params(&top).unwrap();
        let mut seal = Seal::n4096();
        let sk = sk_from_raw(&top, &seal.keygen());
        let sk_low = sk.at_level(&low).unwrap();
        let m = plaintext(4096, 50);
        let raw = seal.encrypt(&m);

        let seal_low = seal.mod_switch(&raw, 2);
        let ours_low = to_raw(&low, &try_mod_switch(&top, &low, &from_raw(&top, &raw)).unwrap());
        assert_eq!(ours_low, seal_low, "mod switch: our ciphertext differs from SEAL's");
        assert_eq!(try_decrypt(&low, &sk_low, &from_raw(&low, &seal_low)).unwrap(), m, "SEAL mod switch → our decrypt");
        assert_eq!(seal.decrypt(&ours_low, 2), m, "our mod switch → SEAL decrypt");
        let (theirs, ours) = (seal.noise_budget(&seal_low, 2), try_invariant_noise_budget(&low, &sk_low, &from_raw(&low, &seal_low)).unwrap());
        eprintln!("after mod switch (1 prime): budget SEAL {theirs} / ours {ours}");
        assert!(theirs.abs_diff(ours) <= 1);
    }

    /// 시나리오 5 — batching. SEAL BatchEncoder 와 우리 BatchEncoder 의 slot 배치가 같은지 (같지 않으면 permutation
    /// 을 기록), 그리고 배치와 무관한 성질: SEAL 로 encode·암호화 → 우리 HomMul → SEAL 복호·decode = slot 별 곱.
    #[test]
    fn scenario5_batching_slotwise_product_and_layout() {
        let p = params();
        let mut seal = Seal::n4096();
        let sk = sk_from_raw(&p, &seal.keygen());
        let mut rng = ChaCha20Rng::from_seed([0xB6; 32]);
        let rk = try_keygen_relin(&mut rng, &p, &sk).unwrap();
        let (x, y) = (plaintext(4096, 60), plaintext(4096, 61));
        let (px, py) = (seal.batch_encode(&x), seal.batch_encode(&y));
        let (cx, cy) = (from_raw(&p, &seal.encrypt(&px)), from_raw(&p, &seal.encrypt(&py)));
        let prod = try_relinearize(&p, &try_hom_mul(&p, &cx, &cy).unwrap(), &rk).unwrap();
        let dec = seal.decrypt(&to_raw(&p, &prod), 2);
        let got = seal.batch_decode(&dec);
        let want: Vec<u64> = x.iter().zip(&y).map(|(a, b)| a * b % T).collect();
        assert_eq!(got, want, "SEAL-batched slots × our HomMul → slot-wise product");

        // 배치 비교: 같은 slot 벡터의 두 encoding 은 같은 slot 집합의 다른 순서여야 한다 (둘 다 CRT 분해).
        let ours = BatchEncoder::try_new(4096, T, find_primitive_2n_root(4096, T)).unwrap();
        let seal_poly = seal.batch_encode(&x);
        let ours_slots_of_seal_poly = ours.try_decode(&seal_poly).unwrap();
        let mut a = ours_slots_of_seal_poly.clone();
        let mut b = x.clone();
        a.sort_unstable();
        b.sort_unstable();
        assert_eq!(a, b, "SEAL and our batch encodings must be permutations of each other");
        eprintln!("raw batch layout identical to SEAL: {}", ours.try_encode(&x).unwrap() == seal_poly);
        // SEAL 행렬 배치: 계수 단위로 같아야 한다 (양방향).
        assert_eq!(ours.try_encode_matrix(&x).unwrap(), seal_poly, "encode_matrix must equal SEAL BatchEncoder::encode");
        assert_eq!(ours.try_decode_matrix(&seal_poly).unwrap(), x);
        assert_eq!(seal.batch_decode(&ours.try_encode_matrix(&y).unwrap()), y);
    }

    /// 시나리오 6 — **n = 8192, SEAL `BFVDefault(8192)`** (data level ≈ 2^174 > 2^127). Q < 2^127 제한을 푼 뒤
    /// (2026-11-10) 처음 가능해진 128-bit 파라미터. 양방향 복호, 우리 HPS 곱 + relin → SEAL, noise budget 일치.
    #[test]
    fn scenario6_n8192_bfv_default() {
        large_n_against_seal(8192, 5);
    }

    /// n = 16384, `BFVDefault(16384)` — 9 prime (438 bit), data level 8 prime (≈ 389 bit). HPS 보조 basis 도
    /// 8 prime 이라 `BaseConverter` 의 ≤ 16 소수 한도를 실제로 쓴다. 느려서 debug 빌드에선 ignore.
    #[test]
    #[cfg_attr(debug_assertions, ignore)]
    fn scenario6b_n16384_bfv_default() {
        large_n_against_seal(16384, 9);
    }

    /// n = 32768, `BFVDefault(32768)` — 16 prime (881 bit), data level 15 prime. HPS 보조 basis 도 ~16 prime
    /// → 이전 `BaseConverter` 한도 16 을 넘는다 (2026-11-10 64 로 확장). 느려서 debug 에선 ignore.
    #[test]
    #[cfg_attr(debug_assertions, ignore)]
    fn scenario6c_n32768_bfv_default() {
        large_n_against_seal(32768, 16);
    }

    fn large_n_against_seal(n: usize, total_primes: usize) {
        let primes = bfv_default_primes(n);
        assert_eq!(primes.len(), total_primes);
        let mut seal = Seal::new(n, &primes);
        let p = params_for(&seal, &primes);
        assert!(p.basis().q_total().is_none() && p.basis().q_bits() > 127, "data level must exceed 2^127");
        // SEAL BFVDefault(N) 은 전체 coeff_modulus (special prime 포함) 가 HE Standard 128-bit 상한과 같다.
        let total_bits: u32 = primes.iter().map(|q| 64 - q.leading_zeros()).sum();
        assert_eq!(p.total_modulus_bits(), total_bits);
        assert_eq!(p.security_level(), Some(128));
        let sk = sk_from_raw(&p, &seal.keygen());
        let mut rng = ChaCha20Rng::from_seed([0xB7; 32]);
        let rk = try_keygen_relin(&mut rng, &p, &sk).unwrap();

        let (m1, m2) = (plaintext(n, 70), plaintext(n, 71));
        let raw1 = seal.encrypt(&m1);
        let c1 = from_raw(&p, &raw1);
        assert_eq!(try_decrypt(&p, &sk, &c1).unwrap(), m1, "SEAL n={n} ct → our decrypt");
        let (theirs, ours) = (seal.noise_budget(&raw1, 2), try_invariant_noise_budget(&p, &sk, &c1).unwrap());
        eprintln!("n={n} fresh: budget SEAL {theirs} / ours {ours} (Q bits {})", p.basis().q_bits());
        assert!(theirs.abs_diff(ours) <= 1);

        // 우리 쪽에서 SEAL pk 없이 암호화하려면 우리 pk 가 필요 → 같은 sk 로 우리 keygen 대신 SEAL 암호문 사용.
        let c2 = from_raw(&p, &seal.encrypt(&m2));
        let prod = try_relinearize(&p, &try_hom_mul(&p, &c1, &c2).unwrap(), &rk).unwrap();
        let raw = to_raw(&p, &prod);
        let want = crate::common::negacyclic_mul_mod_t(&m1, &m2, T);
        assert_eq!(seal.decrypt(&raw, 2), want, "our n={n} HomMul + relin → SEAL decrypt");
        assert_eq!(try_decrypt(&p, &sk, &prod).unwrap(), want);
        let seal_prod = seal.multiply(&raw1, &to_raw(&p, &c2), true);
        let (b_ours, b_seal) = (seal.noise_budget(&raw, 2), seal.noise_budget(&seal_prod, 2));
        eprintln!("n={n} after mul+relin: our {b_ours} / SEAL {b_seal}");
        assert!(b_ours.abs_diff(b_seal) <= 2);

        // 우리 keygen / encrypt 도 n = 8192 big-Q 에서: 우리 키를 SEAL 에 주입해 SEAL 이 복호.
        let (sk2, pk2) = keygen(&mut rng, &p);
        let mut seal2 = Seal::new(n, &primes);
        seal2.set_secret_key(&sk_to_raw(&sk2));
        let ct = try_encrypt(&mut rng, &p, &pk2, &m1).unwrap();
        let raw_ours = to_raw(&p, &ct);
        assert_eq!(seal2.decrypt(&raw_ours, 2), m1, "our n={n} encrypt → SEAL decrypt");
        // fresh budget: 우리 암호문 = SEAL 자신의 암호문 (같은 키 · 같은 평문, SEAL 이 계산).
        let seal_own = seal2.encrypt(&m1);
        let (b_ours, b_seal) = (seal2.noise_budget(&raw_ours, 2), seal2.noise_budget(&seal_own, 2));
        eprintln!("n={n} fresh, same key and plaintext: our ct {b_ours} / SEAL's own ct {b_seal}");
        assert!(b_ours.abs_diff(b_seal) <= 1, "n={n} fresh budget: our ct {b_ours} vs SEAL's own ct {b_seal}");
    }

    /// 시나리오 7 — Galois 회전. 같은 SEAL 행렬 배치 암호문을 SEAL `rotate_rows` / `rotate_columns` 와 우리
    /// `rotate_rows` / `rotate_columns` 로 각각 돌린 뒤, 둘 다 SEAL 로 복호·decode 해 같은 slot 벡터인지 + 기대한
    /// 회전인지. SEAL 회전 결과를 우리가 복호한 것도 같아야 한다. noise budget 비교.
    #[test]
    fn scenario7_rotations_match_seal() {
        let p = params();
        let mut seal = Seal::n4096();
        let sk = sk_from_raw(&p, &seal.keygen());
        let mut rng = ChaCha20Rng::from_seed([0xB9; 32]);
        let steps = [1i64, 7, -2, 0];
        let gk = try_keygen_galois(&mut rng, &p, &sk, &steps).unwrap();
        let enc = BatchEncoder::try_new(4096, T, find_primitive_2n_root(4096, T)).unwrap();
        let x = plaintext(4096, 90);
        let px = seal.batch_encode(&x);
        let raw = seal.encrypt(&px);
        let ct = from_raw(&p, &raw);
        let row = 2048usize;
        for step in steps {
            let ours = if step == 0 { try_rotate_columns(&p, &ct, &gk).unwrap() } else { try_rotate_rows(&p, &ct, step, &gk).unwrap() };
            let ours_raw = to_raw(&p, &ours);
            let theirs_raw = seal.rotate(&raw, step as i32);
            let dec_ours = seal.decrypt(&ours_raw, 2);
            let got_ours = seal.batch_decode(&dec_ours);
            let got_theirs = enc.try_decode_matrix(&try_decrypt(&p, &sk, &from_raw(&p, &theirs_raw)).unwrap()).unwrap();
            let want: Vec<u64> = if step == 0 {
                (0..4096).map(|i| x[(i + row) % 4096]).collect()
            } else {
                (0..4096).map(|i| x[(i / row) * row + ((i % row) as i64 + step).rem_euclid(row as i64) as usize]).collect()
            };
            assert_eq!(got_ours, want, "our rotation (step {step}) → SEAL decrypt/decode");
            assert_eq!(got_theirs, want, "SEAL rotation (step {step}) → our decrypt/decode");
            let (b_ours, b_seal) = (seal.noise_budget(&ours_raw, 2), seal.noise_budget(&theirs_raw, 2));
            eprintln!("rotation step {step}: budget ours {b_ours} / SEAL {b_seal}");
            // 같은 special prime (SEAL 의 37-bit) → 회전 비용도 SEAL 과 같아야 한다 (±1).
            assert!(b_ours.abs_diff(b_seal) <= 1, "rotation budget ours {b_ours} vs SEAL {b_seal}");
        }
    }

    /// BFV-7 (a): OS 난수 context 에서 같은 평문의 SEAL 암호화 두 번은 서로 다르다 (둘 다 복호는 된다).
    #[test]
    fn seal_encryptions_are_randomized() {
        let p = params();
        let mut seal = Seal::n4096();
        let sk = sk_from_raw(&p, &seal.keygen());
        let m = plaintext(4096, 100);
        let (c1, c2) = (seal.encrypt(&m), seal.encrypt(&m));
        assert_ne!(c1, c2, "two SEAL encryptions of one plaintext must differ");
        // c1 (= a·u + e2) 성분까지 다르다 — u 가 새로 뽑혔다는 뜻.
        let half = c1.len() / 2;
        assert_ne!(c1[half..], c2[half..]);
        for raw in [&c1, &c2] {
            assert_eq!(try_decrypt(&p, &sk, &from_raw(&p, raw)).unwrap(), m);
        }
        // 다른 context 는 다른 키.
        let mut other = Seal::n4096();
        assert_ne!(other.keygen(), sk_to_raw(&sk));
    }

    /// BFV-7 (a) 의 근거를 고정: 고정 seed context 는 **암호화마다 같은 난수를 재사용**한다 — 같은 평문의 암호문이
    /// bit 단위로 같고, 평문이 달라도 `c1 = a·u + e2` 성분이 같다. 그래서 테스트는 seed 를 넘기지 않는다.
    /// (SEAL 4.3.2 `UniformRandomGeneratorFactory::create()` — 고정 seed 면 매번 `create_impl(default_seed_)`.)
    #[test]
    fn seeded_seal_context_reuses_encryption_randomness() {
        let mut seal = Seal::with_seed(4096, &SEAL_N4096_Q_PRIMES, Some(1));
        let _ = seal.keygen();
        let (m1, m2) = (plaintext(4096, 101), plaintext(4096, 102));
        let (a, b, c) = (seal.encrypt(&m1), seal.encrypt(&m1), seal.encrypt(&m2));
        assert_eq!(a, b, "fixed-seed factory: identical ciphertexts");
        let half = a.len() / 2;
        assert_eq!(a[half..], c[half..], "same (u, e2) for a different plaintext");
        assert_ne!(a[..half], c[..half]);
        // 같은 seed 의 두 context 는 같은 키 (결정적 재현 — seed 를 받는 유일한 이유).
        let mut again = Seal::with_seed(4096, &SEAL_N4096_Q_PRIMES, Some(1));
        let mut first = Seal::with_seed(4096, &SEAL_N4096_Q_PRIMES, Some(1));
        assert_eq!(again.keygen(), first.keygen());
    }

    /// BFV-7 (b)(c)(d): shim 은 NULL context / 잘못된 입력에 crash 하지 않고 오류를 돌려주며, 생성 실패의 원인을
    /// 알려준다.
    #[test]
    fn seal_shim_reports_errors_instead_of_crashing() {
        // (c) 생성 실패 → NULL + 메시지. 이전엔 메시지가 context 와 함께 사라졌다.
        let err = |n: usize, primes: &[u64], t: u64| try_create(n, primes, t, None).expect_err("must fail");
        assert_eq!(err(4096, &SEAL_N4096_Q_PRIMES[..1], T), "need data primes + 1 special prime");
        let e = err(4096, &[SEAL_N4096_Q_PRIMES[0], SEAL_N4096_Q_PRIMES[0]], T);
        assert!(!e.is_empty(), "duplicate primes must be reported");
        eprintln!("duplicate primes → {e:?}");
        let e = err(4095, &SEAL_N4096_Q_PRIMES, T);
        assert!(!e.is_empty(), "bad degree must be reported");
        eprintln!("n = 4095 → {e:?}");
        let e = err(4096, &[SEAL_N4096_Q_PRIMES[0], 0], T);
        assert!(!e.is_empty());
        // NULL 소수 목록, 그리고 err 버퍼가 없어도 / 아주 작아도 (잘림) 안전.
        let mut tiny = [0x7F as c_char; 4];
        let ctx = unsafe { seal_ctx_create(4096, std::ptr::null(), 3, T, std::ptr::null(), tiny.as_mut_ptr(), tiny.len()) };
        assert!(ctx.is_null());
        assert_eq!(unsafe { CStr::from_ptr(tiny.as_ptr()) }.to_str().unwrap(), "nul", "truncated, NUL-terminated");
        let ctx = unsafe { seal_ctx_create(4096, std::ptr::null(), 3, T, std::ptr::null(), std::ptr::null_mut(), 0) };
        assert!(ctx.is_null());

        // (b) NULL context: 모든 entry point 가 음수 (이전엔 lambda 안에서 NULL 역참조).
        let null: *mut SealCtx = std::ptr::null_mut();
        let mut buf = vec![0u64; 2 * 2 * 4096];
        let m = vec![0u64; 4096];
        unsafe {
            assert_eq!(CStr::from_ptr(seal_last_error(null)).to_str().unwrap(), "null context");
            assert_eq!(seal_data_primes(null), 0);
            assert!(seal_keygen(null, buf.as_mut_ptr()) < 0);
            assert!(seal_set_secret_key(null, buf.as_ptr()) < 0);
            assert!(seal_encrypt(null, m.as_ptr(), buf.as_mut_ptr()) < 0);
            assert!(seal_decrypt_at(null, buf.as_ptr(), 2, 2, buf.as_mut_ptr()) < 0);
            assert!(seal_noise_budget_at(null, buf.as_ptr(), 2, 2) < 0);
            assert!(seal_mod_switch_to_next(null, buf.as_ptr(), 2, 2, buf.as_mut_ptr()) < 0);
            assert!(seal_multiply(null, buf.as_ptr(), buf.as_ptr(), 0, buf.as_mut_ptr()) < 0);
            assert!(seal_batch_encode(null, m.as_ptr(), buf.as_mut_ptr()) < 0);
            assert!(seal_batch_decode(null, m.as_ptr(), buf.as_mut_ptr()) < 0);
            assert!(seal_rotate(null, buf.as_ptr(), 1, buf.as_mut_ptr()) < 0);
            seal_ctx_destroy(null);
        }

        let mut seal = Seal::n4096();
        let last_error = |seal: &Seal| unsafe { CStr::from_ptr(seal_last_error(seal.ctx)) }.to_string_lossy().into_owned();
        // 키가 없을 때 / NULL 버퍼.
        assert!(unsafe { seal_encrypt(seal.ctx, m.as_ptr(), buf.as_mut_ptr()) } < 0);
        assert!(last_error(&seal).contains("no public key"));
        assert!(unsafe { seal_keygen(seal.ctx, std::ptr::null_mut()) } < 0);
        assert_eq!(last_error(&seal), "null output buffer");
        let _ = seal.keygen();
        assert!(unsafe { seal_encrypt(seal.ctx, std::ptr::null(), buf.as_mut_ptr()) } < 0);
        assert_eq!(last_error(&seal), "null buffer");
        assert!(unsafe { seal_decrypt_at(seal.ctx, std::ptr::null(), 2, 2, buf.as_mut_ptr()) } < 0);
        assert_eq!(last_error(&seal), "null ciphertext buffer");

        // (d) 평문 계수 ≥ t: 이전엔 검사 없이 SEAL 에 넘어갔다.
        for bad in [T, T + 1, u64::MAX] {
            let mut over = m.clone();
            over[4095] = bad;
            assert!(unsafe { seal_encrypt(seal.ctx, over.as_ptr(), buf.as_mut_ptr()) } < 0, "m[j] = {bad}");
            assert_eq!(last_error(&seal), "plaintext coefficient >= t");
            assert!(unsafe { seal_batch_decode(seal.ctx, over.as_ptr(), buf.as_mut_ptr()) } < 0);
        }
        let mut edge = m.clone();
        edge[4095] = T - 1;
        assert_eq!(unsafe { seal_encrypt(seal.ctx, edge.as_ptr(), buf.as_mut_ptr()) }, 0, "t − 1 is in range");
        // 암호문: residue ≥ q_i, 성분 수, 없는 level.
        let ct = seal.encrypt(&m);
        let mut bad = ct.clone();
        bad[0] = SEAL_N4096_Q_PRIMES[0];
        assert!(unsafe { seal_decrypt_at(seal.ctx, bad.as_ptr(), 2, 2, buf.as_mut_ptr()) } < 0);
        assert_eq!(last_error(&seal), "ciphertext residue >= q_i");
        for dim in [0usize, 1, 4] {
            assert!(unsafe { seal_decrypt_at(seal.ctx, ct.as_ptr(), dim, 2, buf.as_mut_ptr()) } < 0, "dim {dim}");
        }
        assert!(unsafe { seal_decrypt_at(seal.ctx, ct.as_ptr(), 2, 7, buf.as_mut_ptr()) } < 0);
        // 오류 뒤에도 context 는 계속 쓸 수 있다.
        assert_eq!(seal.decrypt(&ct, 2), m);
    }

    /// 음성 대조: 다른 키 → 실패·budget 0. c0 의 계수 0 에 Δ 를 더하면 복호 결과 계수 0 만 정확히 +1.
    /// (Δ/2 는 반올림 경계라 잡음 부호에 따라 갈린다 — 결정적이지 않아 쓰지 않음.)
    #[test]
    fn negative_controls_wrong_key_and_tampered_ciphertext() {
        let p = params();
        let mut rng = ChaCha20Rng::from_seed([0xB5; 32]);
        let (sk, pk) = keygen(&mut rng, &p);
        let m = plaintext(4096, 40);
        let raw = to_raw(&p, &try_encrypt(&mut rng, &p, &pk, &m).unwrap());

        let mut other = Seal::n4096();
        let _ = other.keygen();
        assert_ne!(other.decrypt(&raw, 2), m, "wrong key must not decrypt");
        assert_eq!(other.noise_budget(&raw, 2), 0);

        let mut seal = Seal::n4096();
        seal.set_secret_key(&sk_to_raw(&sk));
        let mut tampered = raw.clone();
        let q: u128 = SEAL_N4096_Q_PRIMES[..2].iter().map(|&q| q as u128).product();
        let delta = q / T as u128;
        for (i, &qi) in SEAL_N4096_Q_PRIMES[..2].iter().enumerate() {
            tampered[i * 4096] = ((tampered[i * 4096] as u128 + delta) % qi as u128) as u64;
        }
        let got = seal.decrypt(&tampered, 2);
        assert_eq!(got[0], (m[0] + 1) % T, "c0 += Δ must add exactly 1 to coefficient 0");
        assert_eq!(&got[1..], &m[1..], "other coefficients untouched");
    }

    /// 시나리오 8 — **Gaussian 오차 params** (`ErrorDist::gaussian_he_standard`, σ = 3.19 CDT) 와 SEAL 의 black-box
    /// 호환. SEAL 4.3.2 기본 빌드의 오차는 CBD(21) (`SEAL_USE_GAUSSIAN_NOISE` off) 이라 분포는 다르지만, 복호는
    /// 분포에 의존하지 않는다: 우리 키 · 암호문 · 연산 결과 (Gaussian `e`, `e1` / `e2`, relin key 오차) 를 SEAL 이
    /// 복호하고, SEAL 암호문을 Gaussian params 로 복호 · 연산한다. noise budget 도 SEAL 계산과 1 bit 안.
    #[test]
    fn scenario8_gaussian_error_params_interoperate_with_seal() {
        let p = params().with_error_dist(bfv::ErrorDist::gaussian_he_standard()).unwrap();
        assert_eq!((p.error_dist().max_abs(), p.security_level()), (44, Some(128)));
        let mut rng = ChaCha20Rng::from_seed([0xB8; 32]);
        let (sk, pk) = keygen(&mut rng, &p);
        let rk = try_keygen_relin(&mut rng, &p, &sk).unwrap();
        let mut seal = Seal::n4096();
        seal.set_secret_key(&sk_to_raw(&sk));

        // 우리 (Gaussian) 암호문 → SEAL 복호, budget 비교.
        let (m1, m2) = (plaintext(4096, 80), plaintext(4096, 81));
        let (c1, c2) = (try_encrypt(&mut rng, &p, &pk, &m1).unwrap(), try_encrypt(&mut rng, &p, &pk, &m2).unwrap());
        let raw1 = to_raw(&p, &c1);
        assert_eq!(seal.decrypt(&raw1, 2), m1, "our Gaussian-error ct → SEAL decrypt");
        let (theirs, ours) = (seal.noise_budget(&raw1, 2), try_invariant_noise_budget(&p, &sk, &c1).unwrap());
        eprintln!("fresh budget of our Gaussian ct: SEAL says {theirs}, we say {ours}");
        assert!(theirs.abs_diff(ours) <= 1, "noise budget SEAL {theirs} vs ours {ours}");
        // SEAL 자신의 fresh 암호문 (CBD 오차) 과도 같은 budget: key level 암호화는 P 로 나눈 뒤 반올림 항만 남아
        // 오차 분포가 fresh budget 에 보이지 않는다 (`dir/noise-notes.md` §3.7; 이전엔 39 vs 49).
        let seal_fresh = seal.encrypt(&m1);
        let seal_fresh_budget = seal.noise_budget(&seal_fresh, 2);
        assert!(theirs.abs_diff(seal_fresh_budget) <= 1, "fresh budget: our Gaussian ct {theirs} vs SEAL's own ct {seal_fresh_budget}");

        // 우리 HomMul + relin (Gaussian relin key) → SEAL 복호.
        let prod = crate::common::negacyclic_mul_mod_t(&m1, &m2, T);
        let ours2 = try_relinearize(&p, &try_hom_mul(&p, &c1, &c2).unwrap(), &rk).unwrap();
        let raw2 = to_raw(&p, &ours2);
        assert_eq!(seal.decrypt(&raw2, 2), prod, "our HomMul + relin under Gaussian errors → SEAL decrypt");
        let seal2 = seal.multiply(&raw1, &to_raw(&p, &c2), true);
        assert_eq!(try_decrypt(&p, &sk, &from_raw(&p, &seal2)).unwrap(), prod, "SEAL multiply + relin of our Gaussian cts → our decrypt");
        let (b_ours, b_seal) = (seal.noise_budget(&raw2, 2), seal.noise_budget(&seal2, 2));
        eprintln!("after mul + relin: ours {b_ours} / SEAL {b_seal}");
        assert!(b_ours.abs_diff(b_seal) <= 2, "mul + relin budget ours {b_ours} vs SEAL {b_seal}");

        // SEAL (CBD) 암호문 → Gaussian params 로 복호 · 연산.
        let from_seal = from_raw(&p, &seal_fresh);
        assert_eq!(try_decrypt(&p, &sk, &from_seal).unwrap(), m1, "SEAL ct → our decrypt under Gaussian params");
        let mixed = try_relinearize(&p, &try_hom_mul(&p, &from_seal, &c2).unwrap(), &rk).unwrap();
        assert_eq!(seal.decrypt(&to_raw(&p, &mixed), 2), prod, "SEAL ct × our Gaussian ct → SEAL decrypt");
    }
}
