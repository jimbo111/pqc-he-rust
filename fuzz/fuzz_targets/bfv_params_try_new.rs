//! 결정 A3 / BFV-2 / BFV-10: `try_*` 생성자는 어떤 입력에도 panic · hang 없이 `Ok` / `Err` 를 내고,
//! `Ok` 면 **그 파라미터로 하는 모든 연산의 하위 assert 가 걸리지 않는다**.
//!
//! 도달 범위 (2026-12-01 확장):
//! - `log₂N` 0..=63 (2^63 포함 — `2·N` wrap), 2 의 거듭제곱이 아닌 N
//! - 소수 1..=64 개: 임의 u64 / `2N·m + 1` 후보 / **59–62 bit 의 실제 NTT 소수** (HPS 보조 basis 한도, `q_i ≥ P`)
//! - t: 20 bit 이하 또는 2^62 까지
//! - 생성자 4 종: `try_new_auto_psi`, `try_with_special_prime`, `try_from_coeff_modulus`, `try_new` (ψ 지정)
//! - **오차 분포** (2026-12-01 추가, flags bit 4–5): CBD(η) (기본 — 이전 인코딩 그대로) / Gaussian σ = 3.19 (const
//!   CDT) / Gaussian σ = b/4 (범위 밖 σ 포함) / tail bound 지정 Gaussian. Gaussian 은 CBD(1) 로 만든 params 에
//!   `with_error_dist` 로 얹는다 — **재검증** (`2·B < q_i, P`, fresh 복호 조건) 이 `Ok` 면 아래 파이프라인이
//!   그대로 성립해야 한다.
//! - `Ok` + N ≤ 64: keygen → relin / Galois keygen → encrypt → HomMul → relin → 회전 →
//!   `try_next_level_params` / mod switch (최대 3 단계, 하위 level 에서 relin · 회전) → decrypt.
//!   **noise budget ≥ 30 bit 이면 복호 결과가 평문 연산과 같아야 한다** (검증·연산 버그 탐지 — 아래 `MIN_BUDGET`).
//! - single-prime `BfvParams` (keygen → mul → base-2^w relin → decrypt) 와 `BatchEncoder::try_new`.
//!
//! 입력 인코딩은 `fuzz/README.md` 와 `fuzz/seeds/bfv_params_try_new/` 참조.
#![no_main]

use bfv::encoder::BatchEncoder;
use bfv::rns_bfv::{
    ciphertext::RnsCiphertext,
    decrypt::{try_decrypt, try_invariant_noise_budget},
    encrypt::try_encrypt,
    galois::{try_apply_galois, try_galois_elt_from_step, try_keygen_galois},
    keygen::{keygen, RnsSecretKey},
    mod_switch::{try_mod_switch, try_next_level_params},
    ops::try_hom_mul,
    params::RnsBfvParams,
    relin::{try_keygen_relin, try_relinearize},
};
use bfv::{BfvParams, ErrorDist, ParamError, SecretDist};
use libfuzzer_sys::fuzz_target;
use rand_chacha::rand_core::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use std::cell::RefCell;
use std::collections::HashMap;

/// 지원 최대 차수 (bfv::error::MAX_DEGREE 와 같은 값 — 하니스의 비용 계산용).
const MAX_N: usize = 1 << 17;
/// 생성 비용 상한: NTT table 은 (소수 수 × N) 에 비례.
const COST_CAP: usize = 1 << 14;
/// 정확성을 요구하는 최소 noise budget (bit).
///
/// "budget > 0 ⇒ 복호 정확" 은 **잡음이 아직 Q/2 를 넘지 않았을 때만** 참이다: budget 은 `[t·m̃]_Q` 의 centered
/// 크기라, 잡음이 이미 wrap 했으면 그 계수는 (−Q/2, Q/2) 의 임의 값처럼 보이고 확률 2^−B 로 "budget ≥ B" 가 된다
/// (예: q = 17, t = 8 은 fresh 부터 wrap — budget 1 인데 복호는 틀림). 30 bit 면 오탐 확률 ≈ 2^−30.
const MIN_BUDGET: u32 = 30;
/// 전체 파이프라인을 돌리는 최대 차수.
const PIPELINE_MAX_N: usize = 64;

fn u64_at(d: &[u8], i: usize) -> u64 {
    let mut b = [0u8; 8];
    for (k, x) in d.iter().skip(i).take(8).enumerate() {
        b[k] = *x;
    }
    u64::from_le_bytes(b)
}

fn mul_mod(a: u64, b: u64, m: u64) -> u64 {
    (a as u128 * b as u128 % m as u128) as u64
}

fn pow_mod(mut b: u64, mut e: u64, m: u64) -> u64 {
    let mut acc = 1 % m;
    b %= m;
    while e != 0 {
        if e & 1 == 1 {
            acc = mul_mod(acc, b, m);
        }
        b = mul_mod(b, b, m);
        e >>= 1;
    }
    acc
}

/// 결정적 Miller–Rabin (u64 전 범위) — 하니스가 큰 NTT 소수를 직접 만들기 위한 것.
fn is_prime(n: u64) -> bool {
    if n < 2 {
        return false;
    }
    for p in [2u64, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
        if n % p == 0 {
            return n == p;
        }
    }
    let (mut d, mut s) = (n - 1, 0);
    while d % 2 == 0 {
        d /= 2;
        s += 1;
    }
    'witness: for a in [2u64, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
        let mut x = pow_mod(a, d, n);
        if x == 1 || x == n - 1 {
            continue;
        }
        for _ in 1..s {
            x = mul_mod(x, x, n);
            if x == n - 1 {
                continue 'witness;
            }
        }
        return false;
    }
    true
}

thread_local! {
    /// (bits, 2N) → 2^bits 아래의 `≡ 1 mod 2N` 소수들 (큰 것부터), 필요한 만큼만 채운다.
    static PRIME_CACHE: RefCell<HashMap<(u32, u64), (Vec<u64>, u64)>> = RefCell::new(HashMap::new());
}

/// `2^bits` 아래에서 `skip` 번째로 큰 `≡ 1 mod 2N` 소수.
fn nth_ntt_prime_below(bits: u32, two_n: u64, skip: usize) -> u64 {
    PRIME_CACHE.with(|c| {
        let mut c = c.borrow_mut();
        let (list, next) = c.entry((bits, two_n)).or_insert_with(|| (Vec::new(), ((1u64 << bits) - 1) / two_n * two_n + 1));
        while list.len() <= skip {
            if *next <= two_n {
                return 1; // 후보 소진 (작은 bits × 큰 2N) — 거부될 값
            }
            if is_prime(*next) {
                list.push(*next);
            }
            *next -= two_n;
        }
        list[skip]
    })
}

/// 평문 공간 `Z_t[X]/(X^N + 1)` 의 곱 (기대값).
fn negacyclic(a: &[u64], b: &[u64], t: u64) -> Vec<u64> {
    let n = a.len();
    let t = t as u128;
    let mut o = vec![0u128; n];
    for i in 0..n {
        for j in 0..n {
            let p = a[i] as u128 * b[j] as u128 % t;
            let k = i + j;
            if k < n {
                o[k] = (o[k] + p) % t;
            } else {
                o[k - n] = (o[k - n] + t - p) % t;
            }
        }
    }
    o.into_iter().map(|x| x as u64).collect()
}

/// 평문에 σ_g: 계수 j → 위치 `j·g mod 2N` (≥ N 이면 부호 반전).
fn galois_pt(a: &[u64], g: u64, t: u64) -> Vec<u64> {
    let n = a.len();
    let m = 2 * n as u64;
    let mut o = vec![0u64; n];
    for j in 0..n {
        let e = j as u64 * g % m;
        if e < n as u64 {
            o[e as usize] = a[j];
        } else {
            o[(e - n as u64) as usize] = (t - a[j]) % t;
        }
    }
    o
}

/// fresh 암호문은 **생성된 모든 파라미터에서** 맞아야 한다 — 검증이 `2·(t·B + (t − 1)²) < Q`
/// (`bfv::error::fresh_noise_bound`, `ParamError::PlaintextModulusTooLarge`) 를 보장한다. 이전엔 하니스가 따로
/// 크기 조건 (`bits(Q) > 2·bits(t) + 2·log₂N + 16`) 을 두고 그 밖의 파라미터는 budget 으로만 걸렀다.
/// B 가 확률적 상한 (8σ) 인 큰 N 에서의 실패 확률은 계수당 < 2^−49.
const FRESH_MUST_DECRYPT: bool = true;

/// budget ≥ `MIN_BUDGET` (또는 `force`) 이면 복호가 기대값과 같아야 한다.
fn check(what: &str, p: &RnsBfvParams, sk: &RnsSecretKey, ct: &RnsCiphertext, want: &[u64]) {
    check_if(what, p, sk, ct, want, false)
}

fn check_if(what: &str, p: &RnsBfvParams, sk: &RnsSecretKey, ct: &RnsCiphertext, want: &[u64], force: bool) {
    if force || try_invariant_noise_budget(p, sk, ct).unwrap() >= MIN_BUDGET {
        assert_eq!(
            try_decrypt(p, sk, ct).unwrap(),
            want,
            "{what}: wrong plaintext (n={} primes={:?} P={} t={})",
            p.n(),
            p.primes(),
            p.special_prime(),
            p.t()
        );
    }
}

fn rns_pipeline(p: &RnsBfvParams, data: &[u8]) {
    let (n, t) = (p.n(), p.t());
    let mut rng = ChaCha20Rng::seed_from_u64(u64_at(data, 0) ^ u64_at(data, 8));
    let (sk, pk) = keygen(&mut rng, p);
    let rk = try_keygen_relin(&mut rng, p, &sk).unwrap();
    // 회전 step: 0 (열 교환) 은 항상, 행 회전은 |step| < N/2 인 것만 (N ≥ 4).
    let mut steps = vec![0i64];
    let half = (n / 2) as i64;
    if half > 1 {
        steps.push(1);
        let s = (data.get(21).copied().unwrap_or(0) as i8 as i64) % half;
        if s != 0 && s != 1 {
            steps.push(s);
        }
    }
    let gk = try_keygen_galois(&mut rng, p, &sk, &steps).unwrap();

    let m1: Vec<u64> = (0..n).map(|_| rng.next_u64() % t).collect();
    let m2: Vec<u64> = (0..n).map(|_| rng.next_u64() % t).collect();
    let (c1, c2) = (try_encrypt(&mut rng, p, &pk, &m1).unwrap(), try_encrypt(&mut rng, p, &pk, &m2).unwrap());
    check_if("fresh", p, &sk, &c1, &m1, FRESH_MUST_DECRYPT);
    // 최대 평문 (모든 계수 t − 1) — `(Q mod t)·m` 항의 최악.
    let m_max = vec![t - 1; n];
    check_if("fresh (max plaintext)", p, &sk, &try_encrypt(&mut rng, p, &pk, &m_max).unwrap(), &m_max, FRESH_MUST_DECRYPT);
    let prod = negacyclic(&m1, &m2, t);
    let c3 = try_hom_mul(p, &c1, &c2).unwrap();
    check("mul", p, &sk, &c3, &prod);
    let cr = try_relinearize(p, &c3, &rk).unwrap();
    check("relin", p, &sk, &cr, &prod);
    for &step in &steps {
        let g = try_galois_elt_from_step(n, step).unwrap();
        check("rotate", p, &sk, &try_apply_galois(p, &cr, g, &gk).unwrap(), &galois_pt(&prod, g, t));
    }

    // 하위 level: top-level 키 그대로 relin / 회전.
    let (mut pp, mut ss, mut c3l, mut crl) = (p.clone(), sk.clone(), c3, cr);
    for _ in 0..3 {
        let Ok(np) = try_next_level_params(&pp) else { break };
        assert_eq!(np.special_prime(), p.special_prime());
        assert_eq!(np.error_dist(), p.error_dist(), "lower level keeps the error distribution");
        c3l = try_mod_switch(&pp, &np, &c3l).unwrap();
        crl = try_mod_switch(&pp, &np, &crl).unwrap();
        ss = ss.at_level(&np).expect("next level of the same chain");
        pp = np;
        check("mod_switch(mul)", &pp, &ss, &c3l, &prod);
        check("mod_switch(relin)", &pp, &ss, &crl, &prod);
        check("relin@low", &pp, &ss, &try_relinearize(&pp, &c3l, &rk).unwrap(), &prod);
        let g = try_galois_elt_from_step(n, 0).unwrap();
        check("rotate@low", &pp, &ss, &try_apply_galois(&pp, &crl, g, &gk).unwrap(), &galois_pt(&prod, g, t));
    }
}

fn single_pipeline(p: &BfvParams, data: &[u8]) {
    use bfv::decrypt::{try_decrypt, try_invariant_noise_budget};
    use bfv::{encrypt::try_encrypt, ops::try_hom_mul, relin};
    let (n, t) = (p.n(), p.t());
    let mut rng = ChaCha20Rng::seed_from_u64(u64_at(data, 4) ^ 0x51);
    let (sk, pk) = bfv::keygen(&mut rng, p);
    let base_bits = 1 + (data.get(20).copied().unwrap_or(0) % 32) as u32;
    let rk = relin::try_keygen_relin(&mut rng, p, &sk, base_bits).unwrap();
    let m1: Vec<u64> = (0..n).map(|_| rng.next_u64() % t).collect();
    let m2: Vec<u64> = (0..n).map(|_| rng.next_u64() % t).collect();
    let (c1, c2) = (try_encrypt(&mut rng, p, &pk, &m1).unwrap(), try_encrypt(&mut rng, p, &pk, &m2).unwrap());
    if FRESH_MUST_DECRYPT {
        assert_eq!(try_decrypt(p, &sk, &c1).unwrap(), m1, "single fresh n={n} q={} t={t}", p.q());
    }
    let prod = negacyclic(&m1, &m2, t);
    let c3 = try_hom_mul(p, &c1, &c2).unwrap();
    if try_invariant_noise_budget(p, &sk, &c3).unwrap() >= MIN_BUDGET {
        assert_eq!(try_decrypt(p, &sk, &c3).unwrap(), prod, "single mul n={n} q={} t={t}", p.q());
    }
    let cr = relin::try_relinearize(p, &c3, &rk).unwrap();
    if try_invariant_noise_budget(p, &sk, &cr).unwrap() >= MIN_BUDGET {
        assert_eq!(try_decrypt(p, &sk, &cr).unwrap(), prod, "single relin n={n} q={} t={t} w={base_bits}", p.q());
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    // ---- 디코드 (README 의 표)
    let log_n = data[0] % 64;
    let flags = data[1];
    let mut n = 1usize << log_n;
    if flags & 0x80 != 0 {
        n = n.wrapping_add(flags as usize); // 2 의 거듭제곱이 아닌 N
    }
    let ctor = flags & 3;
    let mut k = (data[2] % 64) as usize + 1;
    // 오차 분포 (flags bit 4–5). 0 = CBD(η) — 이전 인코딩과 같다. 그 밖엔 CBD(1) 로 만든 뒤 `with_error_dist`.
    let dist_mode = (flags >> 4) & 3;
    let eta = if dist_mode == 0 { (data[3] % 40) as usize } else { 1 };
    let gaussian: Option<Result<ErrorDist, ParamError>> = match dist_mode {
        0 => None,
        1 => Some(Ok(ErrorDist::gaussian_he_standard())),
        // σ = b/4 ∈ [0, 63.75] — b < 2 는 범위 밖 (Err 여야 한다).
        2 => Some(ErrorDist::try_gaussian(data[3] as u32, 4)),
        // tail bound = byte 21 — 대부분 [⌈6σ⌉, ⌈13.5σ⌉] 밖 (Err).
        _ => Some(ErrorDist::try_gaussian_with_tail_bound(data[3] as u32, 4, data.get(21).copied().unwrap_or(0) as u64)),
    };
    if let Some(g) = &gaussian {
        if dist_mode != 1 {
            let sigma_ok = data[3] >= 2; // 1/2 ≤ b/4 (≤ 63.75 < 64)
            assert!(g.is_ok() || dist_mode == 3 || !sigma_ok, "σ = {}/4 rejected", data[3]);
            assert!(g.is_err() || sigma_ok, "σ = {}/4 accepted", data[3]);
            if let Ok(d) = g {
                // tail bound ∈ [⌈6σ⌉, ⌈13.5σ⌉], σ < 64 → ≤ 861.
                let b = data[3] as u64;
                assert!((6 * b).div_ceil(4) <= d.max_abs() && d.max_abs() <= (27 * b).div_ceil(8));
            }
        }
        if let Ok(d) = g {
            let _ = (d.sigma(), d.equivalent_cbd_eta(), d.meets_he_standard_sigma(), d.fresh_noise_bound(n));
        }
    }
    // params 에 분포를 얹는다: Ok 면 getter 가 그 분포를 돌려주고 `2·max|e| < q` 가 모든 modulus 에서 성립.
    let apply_rns = |p: RnsBfvParams| -> Result<RnsBfvParams, ParamError> {
        let Some(g) = &gaussian else { return Ok(p) };
        let d = g.clone()?;
        let moduli: Vec<u64> = p.primes().iter().copied().chain([p.special_prime()]).collect();
        let out = p.with_error_dist(d.clone())?;
        assert_eq!(out.error_dist(), &d);
        assert!(moduli.iter().all(|&q| 2 * d.max_abs() < q), "tail bound {} vs moduli {moduli:?}", d.max_abs());
        Ok(out)
    };
    let apply_single = |p: BfvParams| -> Result<BfvParams, ParamError> {
        let Some(g) = &gaussian else { return Ok(p) };
        let d = g.clone()?;
        let q = p.q();
        let out = p.with_error_dist(d.clone())?;
        assert!(out.error_dist() == &d && 2 * d.max_abs() < q);
        Ok(out)
    };
    let t_raw = u64_at(data, 4);
    let t = if flags & 4 != 0 { t_raw % (1 << 62) } else { t_raw % (1 << 20) };
    let secret = if flags & 8 != 0 {
        SecretDist::SparseTernary(data.get(20).copied().unwrap_or(0) as usize)
    } else {
        SecretDist::UniformTernary
    };
    // 비용 제한: 지원 범위의 N 에서는 (소수 수 × N) 을 묶는다. 범위 밖 N 은 검증에서 바로 거부돼야 한다.
    let in_range = (2..=MAX_N).contains(&n) && n.is_power_of_two();
    if in_range {
        k = k.min(COST_CAP / n).max(1);
    } else if n <= MAX_N {
        k = k.min(4);
    }
    let two_n = if in_range { 2 * n as u64 } else { 2 };
    let decode_prime = |raw: u64, idx: usize| -> u64 {
        match raw & 3 {
            // 2N·m + 1 (작은 NTT-friendly 후보 — 소수일 수도 아닐 수도)
            0 => ((raw >> 20) % (1 << 40)).wrapping_mul(two_n).wrapping_add(1),
            // 임의 u64
            1 => raw,
            // 2^bits (59..=62) 아래의 실제 NTT 소수, (idx + skip) 번째
            2 => nth_ntt_prime_below(59 + ((raw >> 2) & 3) as u32, two_n, idx + ((raw >> 4) & 0x3F) as usize),
            // 2N·m + 1, m 최대 52 bit
            _ => ((raw >> 8) % (1 << 52)).wrapping_mul(two_n).wrapping_add(1),
        }
    };
    let special = decode_prime(u64_at(data, 12), 64);
    let primes: Vec<u64> = (0..k).map(|i| decode_prime(u64_at(data, 22 + 8 * i), i)).collect();

    // ---- single-prime + encoder
    let single = BfvParams::try_new_auto_psi(n, primes[0], t, secret, eta);
    if let Ok(p) = &single {
        let _ = BfvParams::try_new(n, p.q(), t, special, secret, eta); // 임의 ψ — Ok / Err 무엇이든
    }
    let single = single.and_then(apply_single);
    if let Ok(p) = &single {
        if n <= PIPELINE_MAX_N {
            single_pipeline(p, data);
        }
    }
    let _ = BatchEncoder::try_new(n, t, t_raw >> 32);
    let _ = BatchEncoder::try_new(n, primes[0], special);

    // ---- RNS
    let rns = match ctor {
        0 => RnsBfvParams::try_new_auto_psi(n, primes.clone(), t, secret, eta),
        1 => RnsBfvParams::try_with_special_prime(n, primes.clone(), special, t, secret, eta),
        2 => RnsBfvParams::try_from_coeff_modulus(n, primes.clone(), t, secret, eta),
        _ => {
            // ψ 지정 생성자: 자동 ψ 는 반드시 통과, 한 개를 망가뜨린 것은 Ok / Err 무엇이든 (panic 만 아니면).
            let auto = RnsBfvParams::try_new_auto_psi(n, primes.clone(), t, secret, eta);
            if let Ok(a) = &auto {
                let again = RnsBfvParams::try_new(n, primes.clone(), a.psis().to_vec(), t, secret, eta);
                assert!(again.is_ok(), "auto ψ rejected by try_new");
                let mut bad = a.psis().to_vec();
                bad[0] = special % primes[0].max(1);
                let _ = RnsBfvParams::try_new(n, primes.clone(), bad, t, secret, eta);
                let _ = RnsBfvParams::try_new(n, primes.clone(), a.psis()[1..].to_vec(), t, secret, eta);
            }
            auto
        }
    };
    let Ok(p) = rns.and_then(apply_rns) else { return };
    assert!(in_range, "accepted N = {n} outside the supported range");
    // 보안 판정은 key-switching modulus 기준 (BFV-1).
    let bits = |q: u64| 64 - q.leading_zeros();
    assert_eq!(p.total_modulus_bits(), p.primes().iter().map(|&q| bits(q)).sum::<u32>() + bits(p.special_prime()));
    let _ = p.security_level();

    if n <= PIPELINE_MAX_N {
        rns_pipeline(&p, data);
    } else if n <= 256 {
        // 중간 크기: round trip 만.
        let mut rng = ChaCha20Rng::seed_from_u64(u64_at(data, 0));
        let (sk, pk) = keygen(&mut rng, &p);
        let m: Vec<u64> = (0..n as u64).map(|i| i % 2 % p.t()).collect();
        check_if("fresh (mid n)", &p, &sk, &try_encrypt(&mut rng, &p, &pk, &m).unwrap(), &m, FRESH_MUST_DECRYPT);
    }
});
