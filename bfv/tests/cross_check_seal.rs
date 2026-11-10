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
//!    (같은 정의 — R-20).
//! 2. **우리 연산 → SEAL 복호** — 우리 HomAdd, HPS HomMul (3 성분), HomMul + special-prime relin.
//! 3. **SEAL 연산 → 우리 복호** — SEAL multiply (3 성분, relin 없이) 와 multiply + relinearize.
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
mod live {
    use bfv::rns_bfv::{
        ciphertext::RnsCiphertext,
        decrypt::{decrypt, invariant_noise_budget},
        encrypt::encrypt,
        keygen::{keygen, RnsSecretKey},
        ops::{hom_add, hom_mul},
        params::RnsBfvParams,
        relin::{keygen_relin, relinearize},
    };
    use bfv::SecretDist;
    use lattice_math::primes::SEAL_N4096_Q_PRIMES;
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
        fn seal_ctx_create(n: u32, primes: *const u64, k_total: usize, t: u64, seed: *const u64) -> *mut SealCtx;
        fn seal_ctx_destroy(ctx: *mut SealCtx);
        fn seal_last_error(ctx: *const SealCtx) -> *const c_char;
        fn seal_data_primes(ctx: *const SealCtx) -> usize;
        fn seal_keygen(ctx: *mut SealCtx, sk_out: *mut u64) -> c_int;
        fn seal_set_secret_key(ctx: *mut SealCtx, sk_in: *const u64) -> c_int;
        fn seal_encrypt(ctx: *mut SealCtx, m: *const u64, ct_out: *mut u64) -> c_int;
        fn seal_decrypt(ctx: *mut SealCtx, ct: *const u64, dim: usize, m_out: *mut u64) -> c_int;
        fn seal_noise_budget(ctx: *mut SealCtx, ct: *const u64, dim: usize) -> c_int;
        fn seal_multiply(ctx: *mut SealCtx, a: *const u64, b: *const u64, relin: c_int, out: *mut u64) -> c_int;
    }

    const N: usize = 4096;
    const T: u64 = 65537;
    const K: usize = 2; // data level

    /// 안전한 wrapper — 모든 버퍼 길이를 여기서 맞춘다.
    struct Seal(*mut SealCtx);

    impl Seal {
        fn new(seed: u64) -> Self {
            let seed = [seed; 8];
            let ctx = unsafe { seal_ctx_create(N as u32, SEAL_N4096_Q_PRIMES.as_ptr(), 3, T, seed.as_ptr()) };
            assert!(!ctx.is_null(), "seal_ctx_create failed");
            assert_eq!(unsafe { seal_data_primes(ctx) }, K);
            Seal(ctx)
        }
        fn check(&self, rc: c_int, what: &str) {
            if rc < 0 {
                let msg = unsafe { CStr::from_ptr(seal_last_error(self.0)) };
                panic!("SEAL {what} failed: {}", msg.to_string_lossy());
            }
        }
        fn keygen(&mut self) -> Vec<u64> {
            let mut sk = vec![0u64; K * N];
            self.check(unsafe { seal_keygen(self.0, sk.as_mut_ptr()) }, "keygen");
            sk
        }
        fn set_secret_key(&mut self, sk: &[u64]) {
            assert_eq!(sk.len(), K * N);
            self.check(unsafe { seal_set_secret_key(self.0, sk.as_ptr()) }, "set_secret_key");
        }
        fn encrypt(&mut self, m: &[u64]) -> Vec<u64> {
            assert_eq!(m.len(), N);
            let mut ct = vec![0u64; 2 * K * N];
            self.check(unsafe { seal_encrypt(self.0, m.as_ptr(), ct.as_mut_ptr()) }, "encrypt");
            ct
        }
        fn decrypt(&mut self, ct: &[u64]) -> Vec<u64> {
            let dim = ct.len() / (K * N);
            let mut m = vec![0u64; N];
            self.check(unsafe { seal_decrypt(self.0, ct.as_ptr(), dim, m.as_mut_ptr()) }, "decrypt");
            m
        }
        fn noise_budget(&mut self, ct: &[u64]) -> u32 {
            let rc = unsafe { seal_noise_budget(self.0, ct.as_ptr(), ct.len() / (K * N)) };
            self.check(rc, "noise_budget");
            rc as u32
        }
        fn multiply(&mut self, a: &[u64], b: &[u64], relin: bool) -> Vec<u64> {
            assert_eq!((a.len(), b.len()), (2 * K * N, 2 * K * N));
            let mut out = vec![0u64; if relin { 2 } else { 3 } * K * N];
            self.check(unsafe { seal_multiply(self.0, a.as_ptr(), b.as_ptr(), relin as c_int, out.as_mut_ptr()) }, "multiply");
            out
        }
    }

    impl Drop for Seal {
        fn drop(&mut self) {
            unsafe { seal_ctx_destroy(self.0) }
        }
    }

    /// 우리 쪽 = SEAL 의 data level (처음 2 prime).
    fn params() -> RnsBfvParams {
        RnsBfvParams::new_auto_psi(N, SEAL_N4096_Q_PRIMES[..K].to_vec(), T, SecretDist::UniformTernary, 21)
    }

    /// NTT 도메인 RNS 암호문 → 계수 도메인 residue (prime-major, 성분 연결).
    fn to_raw(p: &RnsBfvParams, ct: &RnsCiphertext) -> Vec<u64> {
        let mut out = Vec::with_capacity(ct.dim() * K * N);
        for comp in &ct.components {
            let mut c = comp.clone();
            c.ntt_inverse_assign(&p.ntt_tables);
            for r in &c.residues {
                out.extend_from_slice(r);
            }
        }
        out
    }

    fn from_raw(p: &RnsBfvParams, raw: &[u64]) -> RnsCiphertext {
        let components = raw
            .chunks(K * N)
            .map(|poly| {
                let mut c = RnsPoly { residues: poly.chunks(N).map(<[u64]>::to_vec).collect() };
                c.ntt_forward_assign(&p.ntt_tables);
                c
            })
            .collect();
        RnsCiphertext { components }
    }

    fn sk_from_raw(p: &RnsBfvParams, raw: &[u64]) -> RnsSecretKey {
        let s_coeff = RnsPoly { residues: raw.chunks(N).map(<[u64]>::to_vec).collect() };
        let mut s_ntt = s_coeff.clone();
        s_ntt.ntt_forward_assign(&p.ntt_tables);
        RnsSecretKey { s_coeff, s_ntt }
    }

    fn sk_to_raw(sk: &RnsSecretKey) -> Vec<u64> {
        sk.s_coeff.residues.concat()
    }

    fn plaintext(seed: u64) -> Vec<u64> {
        let mut x = seed;
        (0..N)
            .map(|_| {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                (x >> 33) % T
            })
            .collect()
    }

    fn negacyclic_mul_mod_t(a: &[u64], b: &[u64]) -> Vec<u64> {
        let mut out = vec![0u64; N];
        for (i, &x) in a.iter().enumerate() {
            for (j, &y) in b.iter().enumerate() {
                let prod = x * y % T;
                let k = i + j;
                if k < N {
                    out[k] = (out[k] + prod) % T;
                } else {
                    out[k - N] = (out[k - N] + T - prod) % T;
                }
            }
        }
        out
    }

    #[test]
    fn scenario1_seal_keys_and_ciphertexts_decrypt_with_ours() {
        let p = params();
        let mut seal = Seal::new(1);
        let sk = sk_from_raw(&p, &seal.keygen());
        for seed in 0..3 {
            let m = plaintext(seed);
            let raw = seal.encrypt(&m);
            let ct = from_raw(&p, &raw);
            assert_eq!(decrypt(&p, &sk, &ct), m, "SEAL ct → our decrypt (seed {seed})");
            // 같은 정의의 noise budget — 같은 암호문에서 두 구현의 값이 같아야 한다.
            let (theirs, ours) = (seal.noise_budget(&raw), invariant_noise_budget(&p, &sk, &ct));
            eprintln!("fresh SEAL ct: budget SEAL {theirs} / ours {ours}");
            assert!(theirs.abs_diff(ours) <= 1, "noise budget SEAL {theirs} vs ours {ours}");
        }
    }

    #[test]
    fn scenario1_our_keys_and_ciphertexts_decrypt_with_seal() {
        let p = params();
        let mut rng = ChaCha20Rng::from_seed([0xB2; 32]);
        let (sk, pk) = keygen(&mut rng, &p);
        let mut seal = Seal::new(2);
        seal.set_secret_key(&sk_to_raw(&sk));
        for seed in 10..13 {
            let m = plaintext(seed);
            let ct = encrypt(&mut rng, &p, &pk, &m);
            let raw = to_raw(&p, &ct);
            assert_eq!(seal.decrypt(&raw), m, "our ct → SEAL decrypt (seed {seed})");
            let (theirs, ours) = (seal.noise_budget(&raw), invariant_noise_budget(&p, &sk, &ct));
            assert!(theirs.abs_diff(ours) <= 1, "noise budget SEAL {theirs} vs ours {ours}");
            // 주입한 sk 로 SEAL 이 만든 pk 의 암호문도 우리가 푼다 (pk 재생성 경로 확인).
            assert_eq!(decrypt(&p, &sk, &from_raw(&p, &seal.encrypt(&m))), m);
        }
    }

    #[test]
    fn scenario2_our_homomorphic_ops_on_seal_ciphertexts_decrypt_with_seal() {
        let p = params();
        let mut seal = Seal::new(3);
        let sk = sk_from_raw(&p, &seal.keygen());
        let mut rng = ChaCha20Rng::from_seed([0xB3; 32]);
        let rk = keygen_relin(&mut rng, &p, &sk);
        let (m1, m2) = (plaintext(20), plaintext(21));
        let (c1, c2) = (from_raw(&p, &seal.encrypt(&m1)), from_raw(&p, &seal.encrypt(&m2)));

        let sum: Vec<u64> = m1.iter().zip(&m2).map(|(a, b)| (a + b) % T).collect();
        assert_eq!(seal.decrypt(&to_raw(&p, &hom_add(&p, &c1, &c2))), sum, "our HomAdd");

        let prod = negacyclic_mul_mod_t(&m1, &m2);
        let ours3 = hom_mul(&p, &c1, &c2);
        let raw3 = to_raw(&p, &ours3);
        assert_eq!(seal.decrypt(&raw3), prod, "our HPS HomMul (3 components) → SEAL decrypt");
        let ours2 = relinearize(&p, &ours3, &rk);
        let raw2 = to_raw(&p, &ours2);
        assert_eq!(seal.decrypt(&raw2), prod, "our HomMul + special-prime relin → SEAL decrypt");

        // 같은 입력에 대한 SEAL 자신의 곱과 noise 가 비슷해야 한다 (구현은 달라도 같은 BFV).
        let seal3 = seal.multiply(&to_raw(&p, &c1), &to_raw(&p, &c2), false);
        let (b_ours, b_seal) = (seal.noise_budget(&raw3), seal.noise_budget(&seal3));
        eprintln!("after one mul: our HPS {b_ours} / SEAL {b_seal}; after our relin {}", seal.noise_budget(&raw2));
        assert!(b_ours.abs_diff(b_seal) <= 2, "mul budget ours {b_ours} vs SEAL {b_seal}");
        assert!(seal.noise_budget(&raw2) + 1 >= b_ours, "relin must cost ≤ 1 bit");
    }

    #[test]
    fn scenario3_seal_multiply_decrypts_with_ours() {
        let p = params();
        let mut seal = Seal::new(4);
        let sk = sk_from_raw(&p, &seal.keygen());
        let (m1, m2) = (plaintext(30), plaintext(31));
        let (r1, r2) = (seal.encrypt(&m1), seal.encrypt(&m2));
        let prod = negacyclic_mul_mod_t(&m1, &m2);
        let three = seal.multiply(&r1, &r2, false);
        assert_eq!(decrypt(&p, &sk, &from_raw(&p, &three)), prod, "SEAL multiply (3 comp) → our decrypt");
        let two = seal.multiply(&r1, &r2, true);
        let ct2 = from_raw(&p, &two);
        assert_eq!(decrypt(&p, &sk, &ct2), prod, "SEAL multiply + relin → our decrypt");
        let (theirs, ours) = (seal.noise_budget(&two), invariant_noise_budget(&p, &sk, &ct2));
        assert!(theirs.abs_diff(ours) <= 1, "noise budget SEAL {theirs} vs ours {ours}");
    }

    /// 음성 대조: oracle 이 "무엇이든 통과" 하지 않는지. 다른 키의 SEAL 은 우리 암호문을 못 풀고
    /// budget 0. 같은 키에서 c0 의 계수 0 에 Δ = ⌊Q/t⌋ 를 더하면 SEAL 복호 결과의 계수 0 만 정확히 +1.
    /// (Δ/2 는 반올림 경계라 잡음 부호에 따라 결과가 갈린다 — 결정적이지 않아 쓰지 않음.)
    #[test]
    fn negative_controls_wrong_key_and_tampered_ciphertext() {
        let p = params();
        let mut rng = ChaCha20Rng::from_seed([0xB5; 32]);
        let (sk, pk) = keygen(&mut rng, &p);
        let m = plaintext(40);
        let raw = to_raw(&p, &encrypt(&mut rng, &p, &pk, &m));

        let mut other = Seal::new(5);
        let _ = other.keygen(); // 다른 sk
        assert_ne!(other.decrypt(&raw), m, "wrong key must not decrypt");
        assert_eq!(other.noise_budget(&raw), 0);

        let mut seal = Seal::new(6);
        seal.set_secret_key(&sk_to_raw(&sk));
        let mut tampered = raw.clone();
        let q: u128 = SEAL_N4096_Q_PRIMES[..K].iter().map(|&q| q as u128).product();
        let delta = q / T as u128;
        for (i, &qi) in SEAL_N4096_Q_PRIMES[..K].iter().enumerate() {
            tampered[i * N] = ((tampered[i * N] as u128 + delta) % qi as u128) as u64;
        }
        let got = seal.decrypt(&tampered);
        assert_eq!(got[0], (m[0] + 1) % T, "c0 += Δ must add exactly 1 to coefficient 0");
        assert_eq!(&got[1..], &m[1..], "other coefficients untouched");
    }
}
