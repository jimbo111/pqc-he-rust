//! fresh 암호문의 noise budget — SEAL 과 같은 수준인지 고정한다 (`dir/noise-notes.md` §3.7).
//!
//! 이전 (`Δ·m` scaling, data level 암호화) 엔 SEAL `BFVDefault(4096)`, t = 65537 의 임의 평문 fresh budget 이 39 bit
//! 였다 (SEAL 4.3.2 자신의 암호문은 49). 원인 두 가지를 따로 재서 확인했고 (§3.7 표), 둘 다 고쳤다:
//!
//! 1. **평문 scaling** — `Δ·m` 은 invariant noise 에 `(Q mod t)·m` (≈ t²) 을 남긴다. `round(Q·m/t)` 면 ≤ t/2. (+6 bit)
//! 2. **key level 암호화** — `Q·P` 에서 암호화한 뒤 special prime P 로 나누면 잡음 `e·u + e1 + e2·s` 가 `1/P` 가 되고
//!    반올림 항만 남는다. `keygen` 의 공개키 (k + 1 행) 가 이 경로를 쓴다. (+4 bit)
//!
//! 여기 숫자는 하한이다 (seed 3 개). SEAL 과의 직접 대조는 `cross_check_seal.rs` (`SEAL_PREFIX` 필요).

mod common;

use bfv::rns_bfv::{
    ciphertext::RnsCiphertext,
    decrypt::{try_decrypt, try_invariant_noise_budget},
    encrypt::try_encrypt,
    galois::{try_apply_galois, try_galois_elt_from_step, try_keygen_galois},
    keygen::{keygen, RnsPublicKey},
    ops::{try_hom_add, try_hom_mul},
    relin::{try_keygen_relin, try_relinearize},
    RnsBfvParams,
};
use bfv::{BfvParams, SecretDist};
use common::{negacyclic_mul_mod_t, plaintext, seal_params};
use lattice_math::primes::{N1024_Q50, SEAL_N4096_Q_PRIMES, SEAL_N8192_Q_PRIMES};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

const T: u64 = 65537;

/// 공개키의 data level 판 — special prime 행을 뗀 것 (이전 형식). 이 키로는 `Q` 에서 바로 암호화한다.
fn data_level(p: &RnsBfvParams, pk: &RnsPublicKey) -> RnsPublicKey {
    let mut pk = pk.clone();
    pk.b_ntt.residues.truncate(p.k());
    pk.a_ntt.residues.truncate(p.k());
    pk
}

/// 한 seed 의 측정값 (bit).
#[derive(Debug)]
struct Budgets {
    /// 임의 평문, key level 공개키 (기본 경로).
    fresh: u32,
    /// 0 평문, key level 공개키.
    fresh_zero: u32,
    /// 임의 평문, data level 공개키 (scaling 만의 효과).
    fresh_data_level: u32,
    /// 0 평문, data level 공개키 (순수한 `t·(e·u + e1 + e2·s)`).
    fresh_zero_data_level: u32,
    /// fresh 둘의 합.
    add: u32,
    /// HomMul + relin (fresh × fresh).
    mul_relin: u32,
    /// fresh 암호문의 회전 1 회.
    rotate: u32,
}

fn measure(p: &RnsBfvParams, seed: u8) -> Budgets {
    let (n, t) = (p.n(), p.t());
    let mut rng = ChaCha20Rng::from_seed([seed; 32]);
    let (sk, pk) = keygen(&mut rng, p);
    assert_eq!(pk.b_ntt.k(), p.k() + 1, "keygen makes a key-level public key");
    
    let pk_data = data_level(p, &pk);
    let rk = try_keygen_relin(&mut rng, p, &sk).unwrap();
    let gk = try_keygen_galois(&mut rng, p, &sk, &[1]).unwrap();
    let (m1, m2) = (plaintext(n, t, seed as u64), plaintext(n, t, 1000 + seed as u64));
    let zero = vec![0u64; n];
    let budget = |ct: &RnsCiphertext| try_invariant_noise_budget(p, &sk, ct).unwrap();
    let dec = |ct: &RnsCiphertext| try_decrypt(p, &sk, ct).unwrap();

    let c1 = try_encrypt(&mut rng, p, &pk, &m1).unwrap();
    let c2 = try_encrypt(&mut rng, p, &pk, &m2).unwrap();
    let z = try_encrypt(&mut rng, p, &pk, &zero).unwrap();
    let d1 = try_encrypt(&mut rng, p, &pk_data, &m1).unwrap();
    let dz = try_encrypt(&mut rng, p, &pk_data, &zero).unwrap();
    assert_eq!((dec(&c1), dec(&c2), dec(&z), dec(&d1), dec(&dz)), (m1.clone(), m2.clone(), zero.clone(), m1.clone(), zero));

    let sum = try_hom_add(p, &c1, &c2).unwrap();
    assert_eq!(dec(&sum), m1.iter().zip(&m2).map(|(a, b)| (a + b) % t).collect::<Vec<_>>());
    let prod = try_relinearize(p, &try_hom_mul(p, &c1, &c2).unwrap(), &rk).unwrap();
    if t < 1 << 32 {
        assert_eq!(dec(&prod), negacyclic_mul_mod_t(&m1, &m2, t));
    }
    let rot = try_apply_galois(p, &c1, try_galois_elt_from_step(n, 1).unwrap(), &gk).unwrap();
    Budgets {
        fresh: budget(&c1),
        fresh_zero: budget(&z),
        fresh_data_level: budget(&d1),
        fresh_zero_data_level: budget(&dz),
        add: budget(&sum),
        mul_relin: budget(&prod),
        rotate: budget(&rot),
    }
}

/// SEAL `BFVDefault(4096)` (data 72 bit + special 37 bit), t = 65537: fresh budget **≥ 48** (실측 49 = SEAL 4.3.2
/// 자신의 fresh 암호문; 이전 39). 임의 평문과 0 평문의 budget 이 같다 (평문 항이 잡음에 남지 않는다).
/// data level 공개키로는 scaling 수정만 반영돼 45 (이전 39). HomAdd 48 (이전 38), HomMul + relin 22 (이전 11–12),
/// fresh 암호문의 회전 47 (이전 39).
#[test]
fn fresh_budget_at_seal_n4096_matches_seal() {
    let p = seal_params(4096, &SEAL_N4096_Q_PRIMES, T);
    assert_eq!((p.basis().q_bits(), p.security_level()), (72, Some(128)));
    for seed in [0x90u8, 0x91, 0x92] {
        let b = measure(&p, seed);
        println!("n=4096 BFVDefault t=65537 seed {seed:#x}: {b:?}");
        assert!(b.fresh >= 48, "fresh budget {} < 48", b.fresh);
        assert!(b.fresh.abs_diff(b.fresh_zero) <= 1, "plaintext must not cost budget: {b:?}");
        assert!(b.fresh_data_level >= 44, "data-level public key: {b:?}");
        assert!(b.fresh_data_level.abs_diff(b.fresh_zero_data_level) <= 1, "{b:?}");
        assert!(b.fresh >= b.fresh_data_level + 3, "dividing by the special prime must gain ≥ 3 bit: {b:?}");
        assert!(b.add + 1 >= b.fresh, "an addition costs ≤ 1 bit: {b:?}");
        assert!(b.mul_relin >= 20, "{b:?}");
        assert!(b.rotate >= 45, "{b:?}");
    }
}

/// 작은 평문 modulus (SEAL 예제 `1_bfv_basics` 의 t = 1024): SEAL 이 보고하는 fresh budget 55 bit.
/// (이전 51 — `(Q mod t)·m` 항은 원래 작았고, key level 암호화의 4 bit 만 모자랐다.)
#[test]
fn fresh_budget_at_seal_n4096_small_t() {
    let p = seal_params(4096, &SEAL_N4096_Q_PRIMES, 1024);
    let b = measure(&p, 0x93);
    println!("n=4096 BFVDefault t=1024: {b:?}");
    assert!(b.fresh >= 54 && b.fresh_data_level >= 50, "{b:?}");
}

/// SEAL `BFVDefault(8192)` (data 174 bit + special 44 bit), t = 65537: fresh **≥ 149** (실측 150 = SEAL; 이전 141),
/// HomMul + relin 122 (SEAL 122; 이전 113), 회전 147 (이전 141).
#[test]
fn fresh_budget_at_seal_n8192_matches_seal() {
    let p = seal_params(8192, &SEAL_N8192_Q_PRIMES, T);
    let b = measure(&p, 0x94);
    println!("n=8192 BFVDefault t=65537: {b:?}");
    assert!(b.fresh >= 149, "fresh budget {} < 149", b.fresh);
    assert!(b.fresh_data_level >= 145 && b.mul_relin >= 120 && b.rotate >= 146, "{b:?}");
}

/// single-prime (special prime 없음 — scaling 수정만 적용): n = 1024, q = 50 bit.
/// t = 65537 에서 임의 평문의 fresh budget 17 → 24 (= 0 평문; 이 q 로는 곱셈 여유가 없다). t = 2 / 257 은
/// `(q mod t)·m` 이 원래 잡음보다 작아 그대로 (fresh 39 / 32, 곱 + relin (base 2^4) 29 / 15).
#[test]
fn fresh_budget_single_prime_n1024() {
    use bfv::decrypt::{try_decrypt, try_invariant_noise_budget};
    use bfv::encrypt::try_encrypt;
    use bfv::ops::try_hom_mul;
    use bfv::relin::{try_keygen_relin, try_relinearize};
    let n = 1024;
    let mut rows = Vec::new();
    for t in [2u64, 257, T] {
        let p = BfvParams::try_new_auto_psi(n, N1024_Q50, t, SecretDist::UniformTernary, 21).unwrap();
        let mut rng = ChaCha20Rng::from_seed([0x95; 32]);
        let (sk, pk) = bfv::keygen(&mut rng, &p);
        let rk = try_keygen_relin(&mut rng, &p, &sk, 4).unwrap();
        let (m1, m2) = (plaintext(n, t, 7), plaintext(n, t, 8));
        let c1 = try_encrypt(&mut rng, &p, &pk, &m1).unwrap();
        let c2 = try_encrypt(&mut rng, &p, &pk, &m2).unwrap();
        let z = try_encrypt(&mut rng, &p, &pk, &vec![0u64; n]).unwrap();
        assert_eq!(try_decrypt(&p, &sk, &c1).unwrap(), m1);
        let prod = try_relinearize(&p, &try_hom_mul(&p, &c1, &c2).unwrap(), &rk).unwrap();
        let budget = |ct| try_invariant_noise_budget(&p, &sk, ct).unwrap();
        let (fresh, fresh_zero, mul_relin) = (budget(&c1), budget(&z), budget(&prod));
        if mul_relin > 0 {
            assert_eq!(try_decrypt(&p, &sk, &prod).unwrap(), negacyclic_mul_mod_t(&m1, &m2, t));
        }
        println!("single-prime n=1024 q=2^50 t={t}: fresh {fresh} (zero plaintext {fresh_zero}), mul+relin {mul_relin}");
        assert!(fresh.abs_diff(fresh_zero) <= 1, "t = {t}: plaintext must not cost budget ({fresh} vs {fresh_zero})");
        rows.push(fresh);
    }
    assert!(rows[0] >= 38 && rows[1] >= 31 && rows[2] >= 23, "fresh budgets (t = 2, 257, 65537): {rows:?}");
}
