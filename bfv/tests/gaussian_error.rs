//! 오차 분포 선택 (`ErrorDist`) — CDT discrete Gaussian 을 BFV 오차로 쓰는 경로 (CONTRIBUTING.md gap #3, 결정 B5).
//!
//! - 검증: `with_error_dist` 가 modulus / fresh 복호 조건을 다시 본다.
//! - plumbing: 공개키 · 암호문 · key-switching key (relin, Galois, single-prime relin) 에서 **오차를 복원**해
//!   분산이 고른 분포의 σ² 인지 확인한다 (어느 한 곳이라도 CBD 로 남아 있으면 실패).
//! - 동작: 고정 seed round trip, HomMul + relin, 회전, mod switch (RNS · single-prime).
//! - noise: SEAL `BFVDefault(4096)` 에서 Gaussian σ = 3.19 의 budget 이 CBD(21) 과 1 bit 안.

mod common;

use bfv::rns_bfv::{
    ciphertext::RnsCiphertext,
    decrypt::{try_decrypt, try_invariant_noise_budget},
    encrypt::try_encrypt,
    galois::{try_apply_galois, try_galois_elt_from_step, try_keygen_galois},
    keygen::{keygen, RnsPublicKey, RnsSecretKey},
    mod_switch::{try_mod_switch, try_next_level_params},
    ops::{try_hom_add, try_hom_mul},
    relin::{try_keygen_relin, try_relinearize, KeySwitchKey},
    RnsBfvParams,
};
use bfv::{BfvParams, ErrorDist, ParamError, SecretDist};
use common::{negacyclic_mul_mod_t, plaintext, seal_n4096_params};
use lattice_math::ntt::{ntt_forward, ntt_inverse, NttTables};
use lattice_math::primes::{find_primitive_2n_root, ntt_primes_below};
use lattice_math::rns_poly::RnsPoly;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

const U: SecretDist = SecretDist::UniformTernary;

fn rng(tag: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([tag; 32])
}

/// `b + a·s` (NTT 도메인 행) 의 계수 표현을 centered 로 — RLWE 표본 `(b, a)` 의 오차.
fn rlwe_error(b_ntt: &[u64], a_ntt: &[u64], s_coeff: &[u64], tab: &NttTables) -> Vec<i64> {
    let m = tab.modulus();
    let mut s = s_coeff.to_vec();
    ntt_forward(&mut s, tab);
    let mut e: Vec<u64> = b_ntt.iter().zip(a_ntt).zip(&s).map(|((&b, &a), &s)| m.add(b, m.mul(a, s))).collect();
    ntt_inverse(&mut e, tab);
    e.into_iter().map(|c| centered(c, m.q())).collect()
}

fn centered(c: u64, q: u64) -> i64 {
    if c > q / 2 {
        c as i64 - q as i64
    } else {
        c as i64
    }
}

/// (표본 분산, 최대 절댓값).
fn stats(e: &[i64]) -> (f64, u64) {
    let n = e.len() as f64;
    let mean = e.iter().sum::<i64>() as f64 / n;
    let var = e.iter().map(|&x| (x as f64 - mean).powi(2)).sum::<f64>() / n;
    (var, e.iter().map(|x| x.unsigned_abs()).max().unwrap_or(0))
}

/// 공개키 `(0, 0)` 으로 0 을 암호화하면 `c0 = e1`, `c1 = e2` — 암호화 오차를 그대로 읽는다.
fn encryption_errors(p: &RnsBfvParams, rng: &mut ChaCha20Rng) -> Vec<i64> {
    let (n, k) = (p.n(), p.k());
    let zero = || RnsPoly { residues: vec![vec![0; n]; k] };
    let pk = RnsPublicKey { b_ntt: zero(), a_ntt: zero() };
    let ct = try_encrypt(rng, p, &pk, &vec![0u64; n]).unwrap();
    let mut out = Vec::new();
    for c in &ct.components {
        let mut row = c.residues[0].clone();
        ntt_inverse(&mut row, &p.ntt_tables()[0]);
        // 모든 prime 행이 같은 signed 오차를 가리킨다.
        for (i, tab) in p.ntt_tables().iter().enumerate().skip(1) {
            let mut other = c.residues[i].clone();
            ntt_inverse(&mut other, tab);
            let q = tab.modulus().q();
            assert!(row.iter().zip(&other).all(|(&a, &b)| centered(a, p.primes()[0]) == centered(b, q)));
        }
        out.extend(row.into_iter().map(|c| centered(c, p.primes()[0])));
    }
    out
}

/// key-switching key 의 오차: 성분 i 의 행 l ≠ i (special prime 행 포함) 에서 `b + a·s = e_i`.
fn keyswitch_errors(p: &RnsBfvParams, sk: &RnsSecretKey, key: &KeySwitchKey) -> Vec<i64> {
    let n = p.n();
    let sp = p.special_prime();
    let sp_tab = NttTables::build(n, sp, find_primitive_2n_root(n, sp));
    let s = sk.coeff_residues();
    // s 의 mod P 표현: ternary 라 q_0 표현에서 옮긴다.
    let q0 = p.primes()[0];
    let s_p: Vec<u64> = s[0].iter().map(|&c| if c == q0 - 1 { sp - 1 } else { c }).collect();
    let mut out = Vec::new();
    for (i, (b, a)) in key.keys().iter().enumerate() {
        let on_p = rlwe_error(&b.residues[p.k()], &a.residues[p.k()], &s_p, &sp_tab);
        for (l, tab) in p.ntt_tables().iter().enumerate() {
            if l != i {
                let on_q = rlwe_error(&b.residues[l], &a.residues[l], &s[l], tab);
                assert_eq!(on_q, on_p, "component {i}: row {l} and the special-prime row carry the same error");
            }
        }
        out.extend(on_p);
    }
    out
}

/// 평문에 σ_g: 계수 j → 위치 `j·g mod 2N` (≥ N 이면 부호 반전).
fn galois_pt(a: &[u64], g: u64, t: u64) -> Vec<u64> {
    let n = a.len() as u64;
    let mut o = vec![0u64; a.len()];
    for (j, &x) in a.iter().enumerate() {
        let e = j as u64 * g % (2 * n);
        if e < n {
            o[e as usize] = x;
        } else {
            o[(e - n) as usize] = (t - x) % t;
        }
    }
    o
}

/// n = 1024, 59-bit data prime 3 개, t = 257 — 분포 plumbing · 동작 테스트용 (보안 주장 없음).
fn mid_params() -> RnsBfvParams {
    let primes: Vec<u64> = ntt_primes_below(59, 1024).take(3).collect();
    RnsBfvParams::try_new_auto_psi(1024, primes, 257, U, 21).unwrap()
}

#[test]
fn default_is_cbd_and_with_error_dist_revalidates() {
    let cbd = seal_n4096_params(65537);
    assert_eq!((cbd.error_dist(), cbd.cbd_eta()), (&ErrorDist::cbd(21), 21));
    let g = cbd.clone().with_error_dist(ErrorDist::gaussian_he_standard()).unwrap();
    assert_eq!(g.error_dist(), &ErrorDist::gaussian_he_standard());
    assert_eq!((g.error_dist().max_abs(), g.cbd_eta()), (44, 21), "cbd_eta() = ⌈2σ²⌉ for Gaussian");
    // 다른 필드는 그대로, 하위 level 은 분포를 이어받는다.
    assert_eq!((g.n(), g.t(), g.primes(), g.special_prime()), (cbd.n(), cbd.t(), cbd.primes(), cbd.special_prime()));
    assert_eq!(try_next_level_params(&g).unwrap().error_dist(), g.error_dist());
    assert_eq!(g.clone().with_secret_dist(SecretDist::SparseTernary(64)).unwrap().error_dist(), g.error_dist());
    // 보안 판정: σ ≥ 3.19 이면 CBD(21) 과 같은 표, 미만이면 None.
    assert_eq!((cbd.security_level(), g.security_level()), (Some(128), Some(128)));
    let narrow = cbd.clone().with_error_dist(ErrorDist::try_gaussian(3, 1).unwrap()).unwrap();
    assert_eq!(narrow.security_level(), None);
    assert_eq!(cbd.clone().with_error_dist(ErrorDist::cbd(20)).unwrap().security_level(), None);
    assert_eq!(cbd.clone().with_error_dist(ErrorDist::cbd(21)).unwrap().security_level(), Some(128));

    // 검증 오류.
    use lattice_math::sampler::CdtError;
    let small = |q: Vec<u64>, sp: u64| RnsBfvParams::try_with_special_prime(4, q, sp, 2, U, 1).unwrap();
    let he = ErrorDist::gaussian_he_standard;
    assert_eq!(
        small(vec![17, 7681], 12289).with_error_dist(he()).err(),
        Some(ParamError::ErrorBoundTooLarge { max_abs: 44, min_q: 17 }),
        "2·B must stay below every data prime"
    );
    assert_eq!(
        small(vec![7681, 12289], 73).with_error_dist(he()).err(),
        Some(ParamError::ErrorBoundTooLarge { max_abs: 44, min_q: 73 }),
        "… and below the special prime"
    );
    assert!(small(vec![7681, 12289], 89).with_error_dist(he()).is_ok(), "2·44 < 89");
    assert_eq!(
        small(vec![7681, 12289], 40961).with_error_dist(ErrorDist::cbd(33)).err(),
        Some(ParamError::EtaOutOfRange { eta: 33, min_q: 7681 })
    );
    assert_eq!(
        ErrorDist::try_gaussian(1, 4).err(),
        Some(ParamError::Gaussian(CdtError::SigmaOutOfRange { num: 1, den: 4 }))
    );
    // fresh 복호 조건은 새 분포의 bound 로 다시 본다: q = 257, t = 8 은 CBD(1) (B = 9) 로는 통과, Gaussian
    // (B = 72) 으로는 2·(8·72 + 49) ≥ 257.
    let edge = BfvParams::try_new_auto_psi(4, 257, 8, U, 1).unwrap();
    assert_eq!(edge.clone().with_error_dist(he()).err(), Some(ParamError::PlaintextModulusTooLarge { t: 8 }));
    assert_eq!(edge.error_dist(), &ErrorDist::cbd(1));
    // single-prime: 같은 규칙, special prime 없음.
    let sp = BfvParams::toy_n1024().with_error_dist(he()).unwrap();
    assert_eq!((sp.error_dist().max_abs(), sp.cbd_eta(), sp.security_level()), (44, 21, Some(256)));
    assert_eq!(
        BfvParams::try_new_auto_psi(4, 73, 2, U, 1).unwrap().with_error_dist(he()).err(),
        Some(ParamError::ErrorBoundTooLarge { max_abs: 44, min_q: 73 })
    );
}

/// 모든 오차 표본이 params 의 분포에서 나온다: 공개키 `e`, 암호화 `e1` / `e2`, relin key, Galois key 의 오차를
/// 복원해 분산을 본다. σ = 8 (분산 64) 은 어떤 CBD(η ≤ 32, 분산 ≤ 16) 와도 헷갈리지 않는다.
#[test]
fn every_error_sample_follows_the_selected_distribution() {
    let base = mid_params();
    let n = base.n();
    for (dist, var_want) in [
        (ErrorDist::try_gaussian(8, 1).unwrap(), 64.0),
        (ErrorDist::gaussian_he_standard(), 3.19 * 3.19),
        (ErrorDist::cbd(21), 10.5),
        (ErrorDist::cbd(2), 1.0),
    ] {
        let p = base.clone().with_error_dist(dist.clone()).unwrap();
        let mut rng = rng(0xE1);
        let (sk, pk) = keygen(&mut rng, &p);
        let s = sk.coeff_residues();
        let pk_e = rlwe_error(&pk.b_ntt.residues[0], &pk.a_ntt.residues[0], &s[0], &p.ntt_tables()[0]);
        let enc_e = encryption_errors(&p, &mut rng);
        let rk_e = keyswitch_errors(&p, &sk, &try_keygen_relin(&mut rng, &p, &sk).unwrap());
        let gk = try_keygen_galois(&mut rng, &p, &sk, &[1, 0]).unwrap();
        let mut gk_e = Vec::new();
        for g in gk.elements() {
            gk_e.extend(keyswitch_errors(&p, &sk, gk.get(g).unwrap()));
        }
        // 하위 level 의 암호화도 같은 분포.
        let low_e = encryption_errors(&try_next_level_params(&p).unwrap(), &mut rng);
        assert_eq!((pk_e.len(), enc_e.len(), rk_e.len(), gk_e.len(), low_e.len()), (n, 2 * n, 3 * n, 6 * n, 2 * n));
        for (what, e) in [("pk", pk_e), ("encrypt", enc_e), ("relin key", rk_e), ("galois keys", gk_e), ("low level", low_e)] {
            let (var, max) = stats(&e);
            // 표본 분산의 표준오차 = σ²·√(2/N) ≤ 4.5 % (N = 1024) → 20 % 허용 (고정 seed).
            assert!((var / var_want - 1.0).abs() < 0.2, "σ = {:.2} {what}: variance {var:.2}, want {var_want:.2}", dist.sigma());
            assert!(max <= dist.max_abs(), "σ = {:.2} {what}: |e| = {max} above the bound", dist.sigma());
        }
    }
}

/// σ = 3.19 Gaussian (분산 10.18) 과 CBD(21) (분산 10.5) 는 3 % 차이 — 표본 8 만 개로 구분한다.
#[test]
fn he_standard_gaussian_variance_is_sigma_squared_not_cbd21() {
    let cbd = seal_n4096_params(65537);
    let gauss = cbd.clone().with_error_dist(ErrorDist::gaussian_he_standard()).unwrap();
    let collect = |p: &RnsBfvParams| {
        let mut rng = rng(0xE2);
        let mut e = Vec::new();
        for _ in 0..10 {
            e.extend(encryption_errors(p, &mut rng));
        }
        stats(&e)
    };
    // N = 81920 → 표준오차 ≈ 0.05.
    let (vg, mg) = collect(&gauss);
    let (vc, mc) = collect(&cbd);
    println!("variance: gaussian {vg:.4} (σ² = 10.1761), cbd21 {vc:.4} (10.5); max |e| {mg} / {mc}");
    assert!((vg - 10.1761).abs() < 0.16, "gaussian variance {vg}");
    assert!((vc - 10.5).abs() < 0.16, "cbd variance {vc}");
    assert!(mg <= 44 && mc <= 21);
}

/// single-prime 변종: keygen · encrypt 는 k = 1 RNS 본체, relin key (base 2^w) 는 따로 뽑는다 — 둘 다 확인.
#[test]
fn single_prime_uses_the_selected_distribution() {
    use bfv::relin::try_keygen_relin;
    let p = BfvParams::toy_n1024_q50().with_error_dist(ErrorDist::try_gaussian(8, 1).unwrap()).unwrap();
    let mut rng = rng(0xE3);
    let (sk, pk) = bfv::keygen(&mut rng, &p);
    let (m, tab) = (p.modulus(), p.ntt_tables());
    let s = sk.coeffs();
    let pk_e = rlwe_error(&pk.b_ntt, &pk.a_ntt, &s, tab);
    // relin key: b_i + a_i·s − T^i·s² = e_i.
    let rk = try_keygen_relin(&mut rng, &p, &sk, 16).unwrap();
    let mut s_ntt = s.to_vec();
    ntt_forward(&mut s_ntt, tab);
    let mut rk_e = Vec::new();
    for (i, (b, a)) in rk.keys().iter().enumerate() {
        let t_pow = m.pow(1 << 16, i as u64);
        let mut e: Vec<u64> = (0..p.n())
            .map(|j| m.sub(m.add(b[j], m.mul(a[j], s_ntt[j])), m.mul(t_pow, m.mul(s_ntt[j], s_ntt[j]))))
            .collect();
        ntt_inverse(&mut e, tab);
        rk_e.extend(e.into_iter().map(|c| centered(c, p.q())));
    }
    assert_eq!(rk_e.len(), rk.k() * p.n());
    for (what, e) in [("pk", pk_e), ("relin key", rk_e)] {
        let (var, max) = stats(&e);
        assert!((var / 64.0 - 1.0).abs() < 0.2, "single-prime {what}: variance {var:.2}, want 64");
        assert!(max <= 108, "single-prime {what}: |e| = {max}");
    }

    // 동작: HomMul + base-2^16 relin, σ = 3.19.
    let p = BfvParams::toy_n1024_q50().with_error_dist(ErrorDist::gaussian_he_standard()).unwrap();
    let (sk, pk) = bfv::keygen(&mut rng, &p);
    let rk = try_keygen_relin(&mut rng, &p, &sk, 16).unwrap();
    let (m1, m2) = (plaintext(p.n(), 2, 1), plaintext(p.n(), 2, 2));
    let c1 = bfv::encrypt::try_encrypt(&mut rng, &p, &pk, &m1).unwrap();
    let c2 = bfv::encrypt::try_encrypt(&mut rng, &p, &pk, &m2).unwrap();
    assert_eq!(bfv::decrypt::try_decrypt(&p, &sk, &c1).unwrap(), m1);
    let prod = bfv::relin::try_relinearize(&p, &bfv::ops::try_hom_mul(&p, &c1, &c2).unwrap(), &rk).unwrap();
    assert!(bfv::decrypt::try_invariant_noise_budget(&p, &sk, &prod).unwrap() > 10);
    assert_eq!(bfv::decrypt::try_decrypt(&p, &sk, &prod).unwrap(), negacyclic_mul_mod_t(&m1, &m2, 2));
}

/// 고정 seed 전체 파이프라인 (Gaussian σ = 3.19): round trip, HomAdd, HomMul + relin, 회전, mod switch 두 단계,
/// 하위 level 에서 relin · 회전. 같은 seed 는 같은 암호문 (재현성), CBD params 와는 다른 암호문.
#[test]
fn fixed_seed_pipeline_with_gaussian_errors() {
    let cbd = mid_params();
    let p = cbd.clone().with_error_dist(ErrorDist::gaussian_he_standard()).unwrap();
    let (n, t) = (p.n(), p.t());
    let run = |p: &RnsBfvParams| -> (RnsSecretKey, RnsCiphertext, RnsCiphertext) {
        let mut rng = rng(0xE4);
        let (sk, pk) = keygen(&mut rng, p);
        let c1 = try_encrypt(&mut rng, p, &pk, &plaintext(n, t, 11)).unwrap();
        let c2 = try_encrypt(&mut rng, p, &pk, &plaintext(n, t, 12)).unwrap();
        (sk, c1, c2)
    };
    let (sk, c1, c2) = run(&p);
    let (_, again, _) = run(&p);
    let (_, with_cbd, _) = run(&cbd);
    assert_eq!(c1, again, "same seed, same ciphertext");
    assert_ne!(c1, with_cbd, "the distribution changes the samples");

    let (m1, m2) = (plaintext(n, t, 11), plaintext(n, t, 12));
    assert_eq!(try_decrypt(&p, &sk, &c1).unwrap(), m1);
    let sum: Vec<u64> = m1.iter().zip(&m2).map(|(a, b)| (a + b) % t).collect();
    assert_eq!(try_decrypt(&p, &sk, &try_hom_add(&p, &c1, &c2).unwrap()).unwrap(), sum);

    let mut rng = rng(0xE5);
    let rk = try_keygen_relin(&mut rng, &p, &sk).unwrap();
    let gk = try_keygen_galois(&mut rng, &p, &sk, &[1, -3, 0]).unwrap();
    let prod = negacyclic_mul_mod_t(&m1, &m2, t);
    let c3 = try_hom_mul(&p, &c1, &c2).unwrap();
    assert_eq!(try_decrypt(&p, &sk, &c3).unwrap(), prod);
    let cr = try_relinearize(&p, &c3, &rk).unwrap();
    assert_eq!(try_decrypt(&p, &sk, &cr).unwrap(), prod);
    for step in [1i64, -3, 0] {
        let g = try_galois_elt_from_step(n, step).unwrap();
        assert_eq!(try_decrypt(&p, &sk, &try_apply_galois(&p, &cr, g, &gk).unwrap()).unwrap(), galois_pt(&prod, g, t), "step {step}");
    }

    // mod switch: 3 → 2 → 1 prime, top-level 키 그대로.
    let (mut level, mut sk_l, mut c3_l, mut cr_l) = (p.clone(), sk.clone(), c3, cr);
    while level.k() > 1 {
        let next = try_next_level_params(&level).unwrap();
        c3_l = try_mod_switch(&level, &next, &c3_l).unwrap();
        cr_l = try_mod_switch(&level, &next, &cr_l).unwrap();
        sk_l = sk_l.at_level(&next).unwrap();
        level = next;
        assert!(try_invariant_noise_budget(&level, &sk_l, &cr_l).unwrap() > 0, "k = {}", level.k());
        assert_eq!(try_decrypt(&level, &sk_l, &cr_l).unwrap(), prod, "k = {}", level.k());
        assert_eq!(try_decrypt(&level, &sk_l, &try_relinearize(&level, &c3_l, &rk).unwrap()).unwrap(), prod, "relin at k = {}", level.k());
        let g = try_galois_elt_from_step(n, 1).unwrap();
        assert_eq!(try_decrypt(&level, &sk_l, &try_apply_galois(&level, &cr_l, g, &gk).unwrap()).unwrap(), galois_pt(&prod, g, t));
    }
}

/// SEAL `BFVDefault(4096)` (data 72 bit + special 37 bit), t = 65537: Gaussian σ = 3.19 의 noise budget 은
/// CBD(21) 과 1 bit 안 (σ 3.19 vs 3.24 — 잡음 폭 차이 ≈ 0.02 bit).
///
/// 측정 5 가지: 임의 평문의 fresh / HomMul + relin (`keygen` 의 key level 공개키 — 기본 경로), 그리고 **data level
/// 공개키** (P 행을 뗀 것) 로 암호화한 0 평문의 fresh / 회전 / HomAdd. key level 암호화는 `Q·P` 에서 한 뒤 P 로 나누므로
/// fresh 잡음이 반올림 항뿐이라 (budget 49) 오차 분포가 보이지 않는다 — data level 암호화가 순수한 잡음
/// `t·(e·u + e1 + e2·s)` 를 잰다. 대조로 σ = 8 Gaussian 은 그 budget 이 1 bit 이상 **작아야** 한다
/// (`log₂(8/3.19) ≈ 1.3`): 이 측정이 분포를 실제로 구분한다는 확인.
#[test]
fn gaussian_noise_budget_is_within_one_bit_of_cbd21_at_seal_n4096() {
    const NAMES: [&str; 5] = ["fresh", "mul+relin", "fresh(0)", "rotate(0)", "add(0)"];
    let cbd = seal_n4096_params(65537);
    let gauss = cbd.clone().with_error_dist(ErrorDist::gaussian_he_standard()).unwrap();
    let wide = cbd.clone().with_error_dist(ErrorDist::try_gaussian(8, 1).unwrap()).unwrap();
    let n = cbd.n();
    let measure = |p: &RnsBfvParams, seed: u8| -> [u32; 5] {
        let mut rng = rng(seed);
        let (sk, pk) = keygen(&mut rng, p);
        let rk = try_keygen_relin(&mut rng, p, &sk).unwrap();
        let gk = try_keygen_galois(&mut rng, p, &sk, &[1]).unwrap();
        let (m1, m2) = (plaintext(n, 65537, seed as u64), plaintext(n, 65537, 100 + seed as u64));
        let c1 = try_encrypt(&mut rng, p, &pk, &m1).unwrap();
        let c2 = try_encrypt(&mut rng, p, &pk, &m2).unwrap();
        assert_eq!(try_decrypt(p, &sk, &c1).unwrap(), m1);
        let cr = try_relinearize(p, &try_hom_mul(p, &c1, &c2).unwrap(), &rk).unwrap();
        assert_eq!(try_decrypt(p, &sk, &cr).unwrap(), negacyclic_mul_mod_t(&m1, &m2, 65537));
        let zero = vec![0u64; n];
        let mut pk_data = pk.clone();
        pk_data.b_ntt.residues.truncate(p.k());
        pk_data.a_ntt.residues.truncate(p.k());
        let z1 = try_encrypt(&mut rng, p, &pk_data, &zero).unwrap();
        let z2 = try_encrypt(&mut rng, p, &pk_data, &zero).unwrap();
        let rot = try_apply_galois(p, &z1, try_galois_elt_from_step(n, 1).unwrap(), &gk).unwrap();
        assert_eq!(try_decrypt(p, &sk, &rot).unwrap(), zero);
        let budget = |ct: &RnsCiphertext| try_invariant_noise_budget(p, &sk, ct).unwrap();
        [budget(&c1), budget(&cr), budget(&z1), budget(&rot), budget(&try_hom_add(p, &z1, &z2).unwrap())]
    };
    for seed in 0..4u8 {
        let (g, c, w) = (measure(&gauss, 0x40 + seed), measure(&cbd, 0x40 + seed), measure(&wide, 0x40 + seed));
        println!("seed {seed}: {NAMES:?} gaussian(3.19) {g:?}  cbd21 {c:?}  gaussian(8) {w:?}");
        for (what, (&g, &c)) in NAMES.iter().zip(g.iter().zip(&c)) {
            assert!(g.abs_diff(c) <= 1, "{what}: gaussian {g} bit vs CBD(21) {c} bit");
            assert!(g > 0);
        }
        assert!(w[2] < g[2] && w[2] + 3 >= g[2], "σ = 8 must cost 1–3 bit of fresh budget: {} vs {}", w[2], g[2]);
    }
}
