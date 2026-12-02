//! 암호화 경로의 differential target (2026-12 campaign): 같은 평문 · 같은 seed 를 **서로 다른 경로**로 암호화 ·
//! 연산해 결과를 대조한다. 입력 byte 가 고르는 것: `N ∈ {8, 16, 32, 64}`, data prime 1–3 개 (20–61 bit 의 실제 NTT
//! 소수), special prime (자동 / 20–61 bit), `t`, secret 분포, 오차 분포 (CBD / Gaussian), 두 seed, 평문 계수.
//! params 가 `Err` 면 거기서 끝 (그 판정은 `bfv_params_try_new` 의 몫).
//!
//! 성질 (하나라도 어긋나면 panic → libFuzzer crash):
//!
//! 1. **공개키 모양**: `keygen` 의 공개키는 `k + 1` 행 (마지막 = special prime 행) 이고 `validate` 통과, 앞 `k` 행만
//!    남긴 data level 키도 통과.
//! 2. **key level vs data level 암호화**: 같은 seed 로 두 키에 암호화한 것이 둘 다 `validate` 를 통과하고 같은 평문
//!    으로 복호된다.
//! 3. **budget 차이가 식대로**: 같은 seed 면 두 암호문의 `(u, e1, e2)` 가 같으므로 data level 잡음 `v` 에 대해 key
//!    level 잡음은 `(v − r0 − r1·s)/P`, `|r| ≤ P/2`. `W = max|t·잡음 − ε|` (`|ε| ≤ t/2` 는 `round(Q·m/t)` 의 반올림) 로
//!    - `W_data ≤ t·A·(2N + 1) + t/2` (`A` = 오차 최악값),
//!    - `W_key ≤ t·A·(2N + 1)/P + t·(N + 2)/2`,
//!    - `W_key ≤ (W_data + t/2)/P + t·(N + 2)/2` — **관측한** data budget 으로부터의 하한 (P 만큼의 이득).
//!    budget = `bits(Q) − bits(W) − 1` 이므로 세 식 모두 budget 의 하한이 된다 (정수 산술, 근사 없음).
//! 4. **bit-exact 참조**: 평문 0 의 key level 암호문 = "같은 소수를 전부 data prime 으로 둔 params (`Q·P`) 에서 같은
//!    seed 로 암호화한 뒤 `try_mod_switch` 로 P 를 뗀 것" (SEAL `encrypt_zero_internal` 의 구조). 평문이 0 이 아니면
//!    참조 경로도 같은 평문으로 복호된다.
//! 5. **하위 level**: `try_next_level_params` 가 `Ok` 면 그 level 의 data 행 (+ P 행) 만 남긴 키로 한 암호화도 2 · 3
//!    을 만족하고, 상위 암호문을 mod switch 한 것도 같은 평문.
//! 6. **섞어 쓰기**: key level 암호문 + data level 암호문의 HomAdd / HomMul → relin 결과가 평문 연산과 일치
//!    (budget 여유가 있을 때 — `fuzz/README.md` 의 "budget ≥ 30" 주의).
//! 7. **`try_*` vs deprecated wrapper**: 유효한 입력에서 panic 판 (결정 A3 로 deprecated) 은 panic 하지 않고 `try_*`
//!    와 같은 값을 낸다 — 생성자, encrypt (같은 seed), decrypt, budget, HomAdd, HomMul, relin keygen (같은 seed),
//!    relin, Galois keygen / 적용 / 회전, mod switch, `next_level_params`, `BatchEncoder`. single-prime 도 같다.
//! 8. **single-prime = k = 1 RNS view**: `BfvParams` 와 소수 하나짜리 `RnsBfvParams` 는 같은 seed 에서 같은 비밀키 ·
//!    공개키 (data 행) · 암호문 · 복호 · budget · HomAdd · HomMul 을 낸다 (REF-13 — 같은 kernel).
//!
//! 입력 인코딩은 `dir/fuzz-campaign-bfv-2026-12.md` §3.
#![no_main]

use bfv::encoder::BatchEncoder;
use bfv::rns_bfv::{
    ciphertext::RnsCiphertext,
    decrypt::{try_decrypt, try_invariant_noise_budget},
    encrypt::try_encrypt,
    galois::{
        try_apply_galois, try_galois_elt_from_step, try_keygen_galois, try_rotate_columns, try_rotate_rows, GaloisKeys,
    },
    keygen::{keygen, RnsPublicKey, RnsSecretKey},
    mod_switch::{try_mod_switch, try_next_level_params},
    ops::{try_hom_add, try_hom_mul},
    params::RnsBfvParams,
    relin::{try_keygen_relin, try_relinearize, KeySwitchKey},
};
use bfv::{BfvParams, ErrorDist, SecretDist};
use lattice_math::primes::{find_primitive_2n_root, ntt_primes_below};
use lattice_math::rns_poly::RnsPoly;
use libfuzzer_sys::fuzz_target;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

/// 입력 byte 를 순서대로 소비 (끝나면 0).
struct Bytes<'a>(&'a [u8]);

impl Bytes<'_> {
    fn u8(&mut self) -> u8 {
        match self.0.split_first() {
            Some((b, rest)) => {
                self.0 = rest;
                *b
            }
            None => 0,
        }
    }
    fn u64(&mut self) -> u64 {
        let mut v = 0u64;
        for i in 0..8 {
            v |= (self.u8() as u64) << (8 * i);
        }
        v
    }
}

fn rng(seed: u64) -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(seed)
}

fn bits(x: u128) -> u32 {
    128 - x.leading_zeros()
}

/// `bits` bit 아래의 실제 NTT 소수 중 `idx` 번째 (없으면 `None` — 작은 bit 수에서 소수가 모자랄 때).
fn nth_prime(bits: u32, n: usize, idx: usize) -> Option<u64> {
    ntt_primes_below(bits, n).nth(idx)
}

/// 입력이 고른 구성. `eta` 는 생성자에 넘기는 CBD η, `gauss` 가 있으면 그 뒤 `with_error_dist` 로 얹는다.
struct Config {
    n: usize,
    primes: Vec<u64>,
    special: Option<u64>,
    t: u64,
    secret: SecretDist,
    eta: usize,
    gauss: Option<ErrorDist>,
}

fn parse_config(b: &mut Bytes) -> Option<Config> {
    let n = 8usize << (b.u8() % 4);
    let k = 1 + (b.u8() % 3) as usize;
    let mut primes = Vec::with_capacity(k);
    for i in 0..k {
        let sel = b.u8();
        // 같은 bit 수를 고른 소수끼리 겹치지 않게 index 를 민다.
        primes.push(nth_prime(20 + (sel % 42) as u32, n, i + (sel / 42) as usize % 4)?);
    }
    let sel = b.u8();
    let special = if sel == 0 { None } else { Some(nth_prime(20 + (sel % 42) as u32, n, 4 + (sel / 42) as usize % 4)?) };
    let t = match b.u8() % 8 {
        0 => 2,
        1 => 17,
        2 => 257,
        3 => 65537,
        4 => (1 << 20) + 7,
        5 => 2 + b.u8() as u64,
        6 => b.u64() >> 24, // 40 bit 까지
        _ => b.u64() >> 2,  // 62 bit 까지 (대부분 Err)
    };
    let dist = b.u8();
    let secret = if dist & 0x80 != 0 { SecretDist::SparseTernary(n) } else { SecretDist::UniformTernary };
    let (eta, gauss) = match dist % 6 {
        0 => (1, None),
        1 => (21, None),
        2 => (1 + (dist as usize >> 3) % 32, None),
        3 => (1, Some(ErrorDist::gaussian_he_standard())),
        // σ = b/4: b < 2 는 범위 밖 → Err → 끝.
        4 => (1, Some(ErrorDist::try_gaussian(b.u8() as u32, 4).ok()?)),
        // tail 을 자른 Gaussian (⌈6σ⌉ ≤ bound ≤ ⌈13.5σ⌉ 일 때만 Ok).
        _ => {
            let (s, bound) = (b.u8() as u32, b.u8() as u64);
            (1, Some(ErrorDist::try_gaussian_with_tail_bound(s, 4, bound).ok()?))
        }
    };
    Some(Config { n, primes, special, t, secret, eta, gauss })
}

fn build_rns(c: &Config) -> Option<RnsBfvParams> {
    let p = match c.special {
        None => RnsBfvParams::try_new_auto_psi(c.n, c.primes.clone(), c.t, c.secret, c.eta),
        Some(sp) => RnsBfvParams::try_with_special_prime(c.n, c.primes.clone(), sp, c.t, c.secret, c.eta),
    }
    .ok()?;
    match &c.gauss {
        None => Some(p),
        Some(g) => p.with_error_dist(g.clone()).ok(),
    }
}

/// 평문 계수: 계수마다 selector 1 byte (+ 임의값이면 8 byte). 경계값 (0, 1, t − 1, ⌊t/2⌋) 을 쉽게 밟게.
fn parse_plain(b: &mut Bytes, n: usize, t: u64) -> Vec<u64> {
    (0..n)
        .map(|_| match b.u8() % 8 {
            0 | 1 => 0,
            2 => 1,
            3 => t - 1,
            4 => t / 2,
            5 => (t / 2 + 1) % t,
            6 => (b.u8() as u64) % t,
            _ => b.u64() % t,
        })
        .collect()
}

/// `R_t = Z_t[X]/(X^N + 1)` 의 곱 (평문 참조).
fn negacyclic_mul(a: &[u64], b: &[u64], t: u64) -> Vec<u64> {
    let n = a.len();
    let t = t as u128;
    let mut out = vec![0u128; n];
    for (i, &x) in a.iter().enumerate() {
        for (j, &y) in b.iter().enumerate() {
            let prod = (x as u128 * y as u128) % t;
            let k = (i + j) % n;
            out[k] = if i + j < n { (out[k] + prod) % t } else { (out[k] + t - prod) % t };
        }
    }
    out.into_iter().map(|x| x as u64).collect()
}

/// 성질 2 · 3: 같은 seed 로 data level 키 / key level 키에 암호화 → 둘 다 `m` 으로 복호, budget 하한.
/// `(ct_data, ct_key, budget_data, budget_key)` 를 돌려준다.
fn encrypt_both(
    p: &RnsBfvParams,
    sk: &RnsSecretKey,
    pk_data: &RnsPublicKey,
    pk_key: &RnsPublicKey,
    m: &[u64],
    seed: u64,
) -> (RnsCiphertext, RnsCiphertext, u32, u32) {
    let k = p.k();
    assert_eq!((pk_data.b_ntt.residues.len(), pk_data.a_ntt.residues.len()), (k, k));
    assert_eq!((pk_key.b_ntt.residues.len(), pk_key.a_ntt.residues.len()), (k + 1, k + 1));
    assert_eq!(pk_data.validate(p), Ok(()), "data-level public key must validate");
    assert_eq!(pk_key.validate(p), Ok(()), "key-level public key must validate");
    let ct_d = try_encrypt(&mut rng(seed), p, pk_data, m).expect("data-level encryption");
    let ct_k = try_encrypt(&mut rng(seed), p, pk_key, m).expect("key-level encryption");
    for ct in [&ct_d, &ct_k] {
        assert_eq!(ct.validate(p), Ok(()));
        assert_eq!((ct.dim(), ct.k(), ct.n()), (2, k, p.n()));
    }
    assert_eq!(try_decrypt(p, sk, &ct_d).as_deref(), Ok(m), "data-level ciphertext decrypts to m");
    assert_eq!(try_decrypt(p, sk, &ct_k).as_deref(), Ok(m), "key-level ciphertext decrypts to m");

    let bd = try_invariant_noise_budget(p, sk, &ct_d).unwrap();
    let bk = try_invariant_noise_budget(p, sk, &ct_k).unwrap();
    let (n, t, a, sp) = (p.n() as u128, p.t() as u128, p.error_dist().max_abs() as u128, p.special_prime() as u128);
    let qb = p.basis().q_bits();
    let floor = |w: u128| qb.saturating_sub(bits(w)).saturating_sub(1);
    // W_data ≤ t·A·(2N + 1) + t/2.
    let worst = t * a * (2 * n + 1);
    assert!(bd >= floor(worst + t / 2 + 1), "data-level budget {bd} below the worst-case bound");
    // W_key ≤ t·A·(2N + 1)/P + t·(N + 2)/2.
    let rounding = (t * (n + 2)).div_ceil(2);
    assert!(bk >= floor(worst / sp + 1 + rounding), "key-level budget {bk} below the worst-case bound");
    // 관측한 data budget 으로부터: W_data < 2^(qb − 1 − bd) (bd > 0 이면 포화 아님).
    if bd > 0 && qb - 1 - bd < 120 {
        let w_data = 1u128 << (qb - 1 - bd);
        let bound = (w_data + t / 2) / sp + 1 + rounding;
        assert!(bk >= floor(bound), "key-level budget {bk} vs data-level {bd}: expected ≥ {} (P = {sp})", floor(bound));
    }
    (ct_d, ct_k, bd, bk)
}

/// 공개키에서 data 행 `rows` 개 (+ `with_special` 이면 마지막 P 행) 만 남긴다.
fn pk_rows(pk: &RnsPublicKey, rows: usize, with_special: bool) -> RnsPublicKey {
    let pick = |p: &RnsPoly| {
        let mut r: Vec<Vec<u64>> = p.residues[..rows].to_vec();
        if with_special {
            r.push(p.residues.last().unwrap().clone());
        }
        RnsPoly { residues: r }
    };
    RnsPublicKey { b_ntt: pick(&pk.b_ntt), a_ntt: pick(&pk.a_ntt) }
}

fn same_params(a: &RnsBfvParams, b: &RnsBfvParams) {
    assert_eq!(
        (a.n(), a.t(), a.primes(), a.psis(), a.delta_rns(), a.special_prime(), a.secret_dist(), a.error_dist()),
        (b.n(), b.t(), b.primes(), b.psis(), b.delta_rns(), b.special_prime(), b.secret_dist(), b.error_dist()),
    );
}

fn same_key(a: &KeySwitchKey, b: &KeySwitchKey) {
    assert_eq!(a.keys(), b.keys());
    assert_eq!((a.special_prime(), a.level_primes()), (b.special_prime(), b.level_primes()));
}

fn same_galois(a: &GaloisKeys, b: &GaloisKeys) {
    assert_eq!(a.elements(), b.elements());
    for g in a.elements() {
        same_key(a.get(g).unwrap(), b.get(g).unwrap());
    }
}

/// 성질 7 (RNS): 유효한 입력에서 deprecated panic wrapper 는 `try_*` 와 같은 값.
///
/// 결정 A3 로 panic 판은 `#[deprecated]` — 이 함수는 **그 wrapper 를 대조하려고 일부러 부른다**. lint 를 끄는
/// 범위는 이 함수와 [`single_wrappers_agree`] 뿐이다 (다른 곳에서 panic 판을 부르면 `fuzz build` 가 경고를 낸다).
#[allow(deprecated)]
#[allow(clippy::too_many_arguments)]
fn rns_wrappers_agree(
    c: &Config,
    p: &RnsBfvParams,
    sk: &RnsSecretKey,
    pk: &RnsPublicKey,
    m: &[u64],
    ct_d: &RnsCiphertext,
    ct_k: &RnsCiphertext,
    seed: u64,
    step: i64,
) {
    use bfv::rns_bfv::{decrypt, encrypt, galois, mod_switch, ops, relin};
    // 생성자.
    if c.gauss.is_none() {
        let q = match c.special {
            None => RnsBfvParams::new_auto_psi(c.n, c.primes.clone(), c.t, c.secret, c.eta),
            Some(sp) => RnsBfvParams::new_with_special_prime(c.n, c.primes.clone(), sp, c.t, c.secret, c.eta),
        };
        same_params(p, &q);
        // ψ 를 지정하는 생성자는 special prime 을 자동으로 고른다 — 자동 special prime 일 때만 같은 params.
        if c.special.is_none() {
            same_params(p, &RnsBfvParams::new(c.n, c.primes.clone(), p.psis().to_vec(), c.t, c.secret, c.eta));
            let tried = RnsBfvParams::try_new(c.n, c.primes.clone(), p.psis().to_vec(), c.t, c.secret, c.eta).unwrap();
            same_params(p, &tried);
        }
        // `from_coeff_modulus`: 마지막 소수 = special prime (data prime 이 하나 이상 남을 때).
        if let Some(sp) = c.special {
            let all: Vec<u64> = c.primes.iter().copied().chain([sp]).collect();
            let tried = RnsBfvParams::try_from_coeff_modulus(c.n, all.clone(), c.t, c.secret, c.eta).unwrap();
            same_params(p, &tried);
            same_params(p, &RnsBfvParams::from_coeff_modulus(c.n, all, c.t, c.secret, c.eta));
        }
    }
    // encrypt (같은 seed) — 두 키 모양 모두.
    assert_eq!(&encrypt::encrypt(&mut rng(seed), p, pk, m), ct_k);
    assert_eq!(&encrypt::encrypt(&mut rng(seed), p, &pk_rows(pk, p.k(), false), m), ct_d);
    for ct in [ct_d, ct_k] {
        assert_eq!(decrypt::decrypt(p, sk, ct), try_decrypt(p, sk, ct).unwrap());
        assert_eq!(decrypt::invariant_noise_budget(p, sk, ct), try_invariant_noise_budget(p, sk, ct).unwrap());
    }
    let sum = try_hom_add(p, ct_d, ct_k).unwrap();
    assert_eq!(ops::hom_add(p, ct_d, ct_k), sum);
    let prod = try_hom_mul(p, ct_d, ct_k).unwrap();
    assert_eq!(ops::hom_mul(p, ct_d, ct_k), prod);
    let rk = try_keygen_relin(&mut rng(seed ^ 1), p, sk).unwrap();
    same_key(&rk, &relin::keygen_relin(&mut rng(seed ^ 1), p, sk));
    let relined = try_relinearize(p, &prod, &rk).unwrap();
    assert_eq!(relin::relinearize(p, &prod, &rk), relined);
    // Galois.
    assert_eq!(galois::galois_elt_from_step(p.n(), step), try_galois_elt_from_step(p.n(), step).unwrap());
    let gk = try_keygen_galois(&mut rng(seed ^ 2), p, sk, &[step, 0]).unwrap();
    same_galois(&gk, &galois::keygen_galois(&mut rng(seed ^ 2), p, sk, &[step, 0]));
    let g = try_galois_elt_from_step(p.n(), step).unwrap();
    assert_eq!(galois::apply_galois(p, ct_k, g, &gk), try_apply_galois(p, ct_k, g, &gk).unwrap());
    assert_eq!(galois::rotate_columns(p, ct_d, &gk), try_rotate_columns(p, ct_d, &gk).unwrap());
    if step != 0 {
        assert_eq!(galois::rotate_rows(p, ct_k, step, &gk), try_rotate_rows(p, ct_k, step, &gk).unwrap());
    }
    // level.
    if let Ok(low) = try_next_level_params(p) {
        same_params(&low, &mod_switch::next_level_params(p));
        assert_eq!(mod_switch::mod_switch(p, &low, ct_k), try_mod_switch(p, &low, ct_k).unwrap());
    }
    // batching (t 가 NTT-friendly 소수일 때).
    if let Some(psi_t) = batching_root(p.n(), p.t()) {
        if let Ok(enc) = BatchEncoder::try_new(p.n(), p.t(), psi_t) {
            let old = BatchEncoder::new(p.n(), p.t(), psi_t);
            let poly = enc.try_encode(m).unwrap();
            assert_eq!(old.encode(m), poly);
            assert_eq!(enc.try_decode(&poly).as_deref(), Ok(m));
            assert_eq!(old.decode(&poly), m);
            let mat = enc.try_encode_matrix(m).unwrap();
            assert_eq!(old.encode_matrix(m), mat);
            assert_eq!(enc.try_decode_matrix(&mat).as_deref(), Ok(m));
            assert_eq!(old.decode_matrix(&mat), m);
        }
    }
}

/// `t` 가 소수이고 `2N | t − 1` 이면 primitive 2N-th root (batching 용). 판정은 작은 t 만 (trial division).
fn batching_root(n: usize, t: u64) -> Option<u64> {
    let ok = t < (1 << 22) && t > 2 && (t - 1) % (2 * n as u64) == 0 && (2..).take_while(|d| d * d <= t).all(|d| t % d != 0);
    ok.then(|| find_primitive_2n_root(n, t))
}

/// 성질 7 (single-prime) — lint 범위는 [`rns_wrappers_agree`] 의 설명과 같다.
#[allow(deprecated)]
#[allow(clippy::too_many_arguments)]
fn single_wrappers_agree(
    c: &Config,
    p: &BfvParams,
    sk: &bfv::SecretKey,
    pk: &bfv::PublicKey,
    m: &[u64],
    ct: &bfv::Ciphertext,
    seed: u64,
    base_bits: u32,
    psi: u64,
) {
    use bfv::{decrypt, encrypt, ops, relin};
    let q = c.primes[0];
    if c.gauss.is_none() {
        let a = BfvParams::new_auto_psi(c.n, q, c.t, c.secret, c.eta);
        let b = BfvParams::new(c.n, q, c.t, psi, c.secret, c.eta);
        let _ = BfvParams::try_new(c.n, q, c.t, psi, c.secret, c.eta).expect("explicit ψ of the RNS view");
        for x in [&a, &b] {
            assert_eq!((x.n(), x.q(), x.t(), x.delta(), x.secret_dist(), x.error_dist()), (p.n(), p.q(), p.t(), p.delta(), p.secret_dist(), p.error_dist()));
        }
    }
    assert_eq!(encrypt::encrypt(&mut rng(seed), p, pk, m).components_ntt, ct.components_ntt);
    assert_eq!(decrypt::decrypt(p, sk, ct), decrypt::try_decrypt(p, sk, ct).unwrap());
    assert_eq!(decrypt::invariant_noise_budget(p, sk, ct), decrypt::try_invariant_noise_budget(p, sk, ct).unwrap());
    assert_eq!(ops::hom_add(p, ct, ct).components_ntt, ops::try_hom_add(p, ct, ct).unwrap().components_ntt);
    let prod = ops::try_hom_mul(p, ct, ct).unwrap();
    assert_eq!(ops::hom_mul(p, ct, ct).components_ntt, prod.components_ntt);
    let rk = relin::try_keygen_relin(&mut rng(seed ^ 3), p, sk, base_bits).unwrap();
    let old = relin::keygen_relin(&mut rng(seed ^ 3), p, sk, base_bits);
    assert_eq!((rk.keys(), rk.base_bits()), (old.keys(), old.base_bits()));
    let relined = relin::try_relinearize(p, &prod, &rk).unwrap();
    assert_eq!(relin::relinearize(p, &prod, &rk).components_ntt, relined.components_ntt);
    assert_eq!(relined.validate(p), Ok(()));
}

/// 성질 8: single-prime `BfvParams` = 소수 하나짜리 RNS view.
#[allow(clippy::too_many_arguments)]
fn single_prime_view(
    c: &Config,
    p: &RnsBfvParams,
    rsk: &RnsSecretKey,
    rpk: &RnsPublicKey,
    m: &[u64],
    rct: &RnsCiphertext,
    (key_seed, enc_seed): (u64, u64),
    flags: u8,
) {
    use bfv::{decrypt, encrypt, ops};
    let Ok(sp) = BfvParams::try_new_auto_psi(c.n, c.primes[0], c.t, c.secret, c.eta) else { return };
    let sp = match &c.gauss {
        None => sp,
        Some(g) => match sp.with_error_dist(g.clone()) {
            Ok(sp) => sp,
            Err(_) => return,
        },
    };
    assert_eq!((sp.n(), sp.q(), sp.t(), sp.delta()), (p.n(), p.primes()[0], p.t(), p.delta_rns()[0]));
    assert_eq!((sp.error_dist(), sp.secret_dist()), (p.error_dist(), p.secret_dist()));
    // 같은 seed → 같은 비밀키, 공개키의 data 행 (RNS 판은 P 행의 `a` 를 맨 뒤에 뽑는다).
    let (sk, pk) = bfv::keygen(&mut rng(key_seed), &sp);
    assert_eq!(*sk.coeffs(), rsk.coeff_residues()[0], "single-prime secret key = RNS k = 1 secret key");
    assert_eq!((&pk.b_ntt, &pk.a_ntt), (&rpk.b_ntt.residues[0], &rpk.a_ntt.residues[0]));
    assert_eq!(pk.validate(&sp), Ok(()));
    // 같은 seed → 같은 암호문 (RNS 쪽은 data level 키).
    let ct = encrypt::try_encrypt(&mut rng(enc_seed), &sp, &pk, m).expect("single-prime encryption");
    assert_eq!(ct.validate(&sp), Ok(()));
    for (i, row) in ct.components_ntt.iter().enumerate() {
        assert_eq!(row, &rct.components[i].residues[0], "component {i}");
    }
    assert_eq!(decrypt::try_decrypt(&sp, &sk, &ct).as_deref(), Ok(m));
    assert_eq!(decrypt::try_invariant_noise_budget(&sp, &sk, &ct), try_invariant_noise_budget(p, rsk, rct));
    // HomAdd / HomMul 도 같은 kernel.
    let (sum, rsum) = (ops::try_hom_add(&sp, &ct, &ct).unwrap(), try_hom_add(p, rct, rct).unwrap());
    let (prod, rprod) = (ops::try_hom_mul(&sp, &ct, &ct).unwrap(), try_hom_mul(p, rct, rct).unwrap());
    for (single, rns) in [(&sum, &rsum), (&prod, &rprod)] {
        assert_eq!(single.dim(), rns.dim());
        for (i, row) in single.components_ntt.iter().enumerate() {
            assert_eq!(row, &rns.components[i].residues[0]);
        }
        assert_eq!(decrypt::try_decrypt(&sp, &sk, single), try_decrypt(p, rsk, rns));
    }
    if flags & 0x10 != 0 {
        single_wrappers_agree(c, &sp, &sk, &pk, m, &ct, enc_seed, 1 + (flags as u32 >> 5) * 4, p.psis()[0]);
    }
}

fuzz_target!(|data: &[u8]| {
    let mut b = Bytes(data);
    let Some(c) = parse_config(&mut b) else { return };
    let Some(p) = build_rns(&c) else { return };
    let flags = b.u8();
    let (key_seed, enc_seed) = (b.u64(), b.u64());
    let step_raw = b.u8() as i8 as i64;
    let m = parse_plain(&mut b, c.n, c.t);
    let (n, k, t) = (p.n(), p.k(), p.t());

    // --- 성질 1 · 2 · 3
    let (sk, pk) = keygen(&mut rng(key_seed), &p);
    assert_eq!(pk.b_ntt.residues.len(), k + 1, "keygen makes a key-level public key");
    let pk_data = pk_rows(&pk, k, false);
    let (ct_d, ct_k, bd, bk) = encrypt_both(&p, &sk, &pk_data, &pk, &m, enc_seed);
    // 같은 seed · 같은 키 · 같은 평문 → 결정적.
    assert_eq!(try_encrypt(&mut rng(enc_seed), &p, &pk, &m).as_ref(), Ok(&ct_k));

    // --- 성질 4: Q·P 에서 암호화 + mod switch 와 bit-exact (평문 0), 평문 ≠ 0 은 복호 일치.
    if flags & 0x01 != 0 {
        let all: Vec<u64> = c.primes.iter().copied().chain([p.special_prime()]).collect();
        let wide = RnsBfvParams::try_new_auto_psi(n, all, t, c.secret, c.eta)
            .and_then(|w| match &c.gauss {
                None => Ok(w),
                Some(g) => w.with_error_dist(g.clone()),
            });
        if let Ok(wide) = wide {
            let low = try_next_level_params(&wide).expect("Q·P minus P is the validated basis Q");
            assert_eq!((low.primes(), low.psis()), (p.primes(), p.psis()));
            let zero = vec![0u64; n];
            // key level 공개키 (k + 1 행) 는 wide 의 data level 키다.
            assert_eq!(pk.validate(&wide), Ok(()));
            let at_qp = try_encrypt(&mut rng(enc_seed), &wide, &pk, &zero).unwrap();
            let reference = try_mod_switch(&wide, &low, &at_qp).unwrap();
            let ct_zero = try_encrypt(&mut rng(enc_seed), &p, &pk, &zero).unwrap();
            assert_eq!(ct_zero, reference, "key-level encryption ≠ encrypt at Q·P then mod switch");
            // c1 은 평문과 무관.
            assert_eq!(ct_zero.components[1], ct_k.components[1]);
            let at_qp = try_encrypt(&mut rng(enc_seed), &wide, &pk, &m).unwrap();
            let reference = try_mod_switch(&wide, &low, &at_qp).unwrap();
            assert_eq!(try_decrypt(&p, &sk, &reference).as_deref(), Ok(&m[..]));
        }
    }

    // --- 성질 5: 하위 level
    if flags & 0x02 != 0 {
        if let Ok(low) = try_next_level_params(&p) {
            let sk_low = sk.at_level(&low).expect("lower-level secret key");
            let (pk_low_d, pk_low_k) = (pk_rows(&pk, k - 1, false), pk_rows(&pk, k - 1, true));
            encrypt_both(&low, &sk_low, &pk_low_d, &pk_low_k, &m, enc_seed ^ 5);
            // 상위 level 키 (행이 하나 더 많다) 는 하위 params 에서 거부되거나 (k 행 = data level 키로는 유효하지
            // 않다: 마지막 행이 q_{k−1} 의 residue 인데 P 로 검사된다) 범위가 우연히 맞을 때만 통과 — panic 은 없다.
            let _ = try_encrypt(&mut rng(enc_seed), &low, &pk_data, &m);
            assert!(try_encrypt(&mut rng(enc_seed), &low, &pk, &m).is_err(), "k + 1 rows at a k − 1 level");
            for ct in [&ct_d, &ct_k] {
                let down = try_mod_switch(&p, &low, ct).unwrap();
                assert_eq!(down.validate(&low), Ok(()));
                assert_eq!(try_decrypt(&low, &sk_low, &down).as_deref(), Ok(&m[..]));
            }
        }
    }

    // --- 성질 6: 섞어 쓰기
    if flags & 0x04 != 0 {
        let sum = try_hom_add(&p, &ct_k, &ct_d).unwrap();
        if bd.min(bk) >= 4 {
            let want: Vec<u64> = m.iter().map(|&x| ((2 * x as u128) % t as u128) as u64).collect();
            assert_eq!(try_decrypt(&p, &sk, &sum), Ok(want), "Enc_key(m) + Enc_data(m)");
        }
        let prod = try_hom_mul(&p, &ct_k, &ct_d).unwrap();
        assert_eq!((prod.validate(&p), prod.dim()), (Ok(()), 3));
        let rk = try_keygen_relin(&mut rng(enc_seed ^ 7), &p, &sk).unwrap();
        let relined = try_relinearize(&p, &prod, &rk).unwrap();
        assert_eq!((relined.validate(&p), relined.dim()), (Ok(()), 2));
        let want = negacyclic_mul(&m, &m, t);
        for ct in [&prod, &relined] {
            if try_invariant_noise_budget(&p, &sk, ct).unwrap() >= 30 {
                assert_eq!(try_decrypt(&p, &sk, ct).as_ref(), Ok(&want), "Enc_key(m) · Enc_data(m)");
            }
        }
    }

    // --- 성질 7
    if flags & 0x08 != 0 {
        let step = step_raw % (n as i64 / 2);
        rns_wrappers_agree(&c, &p, &sk, &pk, &m, &ct_d, &ct_k, enc_seed, step);
    }

    // --- 성질 8
    if k == 1 {
        single_prime_view(&c, &p, &sk, &pk, &m, &ct_d, (key_seed, enc_seed), flags);
    }
});
