//! BFV-3 회귀: 신뢰할 수 없는 암호문 · 키 · 평문은 `try_*` 에서 `Err`, 기존 이름에서는 **panic** 이다 —
//! index panic 이나 (release 빌드의) 조용히 틀린 결과가 아니다.
//!
//! 수정 전 (감사 PoC `sec-bfv/probe/src/bin/ct.rs`): 성분 0 개 → `ciphertext.rs` index panic, 길이가 다른 행 /
//! 소수 개수 불일치 → `RnsPoly` assert, 잘린 `c2` 의 relin → `ntt.rs` 안쪽 panic, residue = `u64::MAX` →
//! **release 에서 panic 없이 `hom_add` 가 q 이상인 residue 를 반환**. 이 파일의 `try_*` 는 그때 존재하지 않았다.

mod common;

use bfv::error::Error;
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
    relin::{try_keygen_relin, try_relinearize, KeySwitchKey, RnsRelinKey},
};
// deprecated panic wrapper (결정 A3) — 이 파일은 "기존 이름은 같은 검증을 하고 panic 한다" 를 고정한다. import 만
// 여기서 허용하고, 쓰는 테스트는 각자 `#[allow(deprecated)]` 를 단다 (그 밖의 호출은 경고 = 오류).
#[allow(deprecated)]
use bfv::rns_bfv::{
    decrypt::{decrypt, invariant_noise_budget},
    encrypt::encrypt,
    galois::{apply_galois, rotate_rows},
    mod_switch::mod_switch,
    ops::{hom_add, hom_mul},
    relin::relinearize,
};
use bfv::{BfvParams, SecretDist};
use lattice_math::rns_poly::RnsPoly;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use std::panic::{catch_unwind, AssertUnwindSafe};

use common::{SMALL_N as N, SMALL_PRIMES as PRIMES, SMALL_T as T};

struct Fixture {
    p: RnsBfvParams,
    sk: RnsSecretKey,
    pk: RnsPublicKey,
    rk: RnsRelinKey,
    gk: GaloisKeys,
    m: Vec<u64>,
    /// 정상 2 성분 암호문.
    ct: RnsCiphertext,
    /// 정상 3 성분 암호문 (`ct·ct`).
    ct3: RnsCiphertext,
    rng: ChaCha20Rng,
}

fn fixture() -> Fixture {
    let p = common::small_rns_params();
    let mut rng = ChaCha20Rng::from_seed([0xE3; 32]);
    let (sk, pk) = keygen(&mut rng, &p);
    let rk = try_keygen_relin(&mut rng, &p, &sk).unwrap();
    let gk = try_keygen_galois(&mut rng, &p, &sk, &[1, 0]).unwrap();
    let m: Vec<u64> = (0..N as u64).map(|i| (i * 5 + 3) % T).collect();
    let ct = try_encrypt(&mut rng, &p, &pk, &m).unwrap();
    let ct3 = try_hom_mul(&p, &ct, &ct).unwrap();
    Fixture { p, sk, pk, rk, gk, m, ct, ct3, rng }
}

fn panics<R>(f: impl FnOnce() -> R) -> bool {
    catch_unwind(AssertUnwindSafe(f)).is_err()
}

/// 2 성분 암호문을 받는 모든 `try_*` 가 `want` 를 돌려주고, 대응하는 panic API 는 panic 한다.
///
/// 성분 수 오류는 연산이 받는 범위를 담는다: 일반 연산 `2..=3`, 정확히 2 성분을 받는 연산 (HomMul, 회전) `2..=2`.
// deprecated panic wrapper 의 동작 (같은 검증 + panic) 을 고정하는 테스트 — 결정 A3.
#[allow(deprecated)]
fn all_two_component_ops_reject(f: &Fixture, bad: &RnsCiphertext, want: &Error, what: &str) {
    let (p, low) = (&f.p, try_next_level_params(&f.p).unwrap());
    let g = try_galois_elt_from_step(N, 1).unwrap();
    let exact = match want {
        Error::ComponentCount { got, .. } => Error::ComponentCount { got: *got, min: 2, max: 2 },
        other => other.clone(),
    };
    assert_eq!(try_decrypt(p, &f.sk, bad).as_ref(), Err(want), "{what}: try_decrypt");
    assert_eq!(try_invariant_noise_budget(p, &f.sk, bad).as_ref(), Err(want), "{what}: budget");
    assert_eq!(try_hom_add(p, bad, &f.ct).as_ref(), Err(want), "{what}: try_hom_add (lhs)");
    assert_eq!(try_hom_add(p, &f.ct, bad).as_ref(), Err(want), "{what}: try_hom_add (rhs)");
    assert_eq!(try_hom_mul(p, bad, &f.ct).as_ref(), Err(&exact), "{what}: try_hom_mul (lhs)");
    assert_eq!(try_hom_mul(p, &f.ct, bad).as_ref(), Err(&exact), "{what}: try_hom_mul (rhs)");
    assert_eq!(try_apply_galois(p, bad, g, &f.gk).as_ref(), Err(&exact), "{what}: try_apply_galois");
    assert_eq!(try_rotate_rows(p, bad, 1, &f.gk).as_ref(), Err(&exact), "{what}: try_rotate_rows");
    assert_eq!(try_rotate_columns(p, bad, &f.gk).as_ref(), Err(&exact), "{what}: try_rotate_columns");
    assert_eq!(try_mod_switch(p, &low, bad).as_ref(), Err(want), "{what}: try_mod_switch");
    // panic API: 조용히 계속하지 않는다.
    assert!(panics(|| decrypt(p, &f.sk, bad)), "{what}: decrypt must panic");
    assert!(panics(|| invariant_noise_budget(p, &f.sk, bad)), "{what}: budget must panic");
    assert!(panics(|| hom_add(p, bad, &f.ct)), "{what}: hom_add must panic");
    assert!(panics(|| hom_mul(p, &f.ct, bad)), "{what}: hom_mul must panic");
    assert!(panics(|| apply_galois(p, bad, g, &f.gk)), "{what}: apply_galois must panic");
    assert!(panics(|| mod_switch(p, &low, bad)), "{what}: mod_switch must panic");
}

// deprecated panic wrapper 의 동작 (같은 검증 + panic) 을 고정하는 테스트 — 결정 A3.
#[allow(deprecated)]
#[test]
fn valid_inputs_pass_and_try_variants_match_the_panicking_api() {
    let mut f = fixture();
    let (p, low) = (f.p.clone(), try_next_level_params(&f.p).unwrap());
    for ct in [&f.ct, &f.ct3] {
        assert_eq!(ct.validate(&p), Ok(()));
    }
    assert_eq!(f.pk.validate(&p), Ok(()));
    assert_eq!(f.rk.validate(&p), Ok(()));
    assert_eq!(f.rk.validate(&low), Ok(()), "a top-level key is valid for lower levels");
    assert_eq!(f.gk.validate(&p), Ok(()));

    assert_eq!(try_decrypt(&p, &f.sk, &f.ct), Ok(f.m.clone()));
    assert_eq!(try_invariant_noise_budget(&p, &f.sk, &f.ct), Ok(invariant_noise_budget(&p, &f.sk, &f.ct)));
    assert_eq!(try_hom_add(&p, &f.ct, &f.ct3), Ok(hom_add(&p, &f.ct, &f.ct3)));
    assert_eq!(try_hom_mul(&p, &f.ct, &f.ct), Ok(f.ct3.clone()));
    let relin = try_relinearize(&p, &f.ct3, &f.rk).unwrap();
    assert_eq!(relin, relinearize(&p, &f.ct3, &f.rk));
    assert_eq!(try_rotate_rows(&p, &f.ct, 1, &f.gk), Ok(rotate_rows(&p, &f.ct, 1, &f.gk)));
    assert!(try_rotate_columns(&p, &f.ct, &f.gk).is_ok());
    let switched = try_mod_switch(&p, &low, &relin).unwrap();
    assert_eq!(switched, mod_switch(&p, &low, &relin));
    // 연산 결과는 다시 검증을 통과한다 (닫힘).
    for (params, ct) in [(&p, &relin), (&low, &switched), (&p, &try_hom_add(&p, &f.ct, &f.ct3).unwrap())] {
        assert_eq!(ct.validate(params), Ok(()));
    }
    let fresh = try_encrypt(&mut f.rng, &p, &f.pk, &f.m).unwrap();
    assert_eq!(decrypt(&p, &f.sk, &fresh), f.m);
}

// deprecated panic wrapper 의 동작 (같은 검증 + panic) 을 고정하는 테스트 — 결정 A3.
#[allow(deprecated)]
#[test]
fn component_count_is_checked() {
    let f = fixture();
    let empty = RnsCiphertext { components: vec![] };
    assert_eq!((empty.dim(), empty.n(), empty.k()), (0, 0, 0), "accessors must not index-panic");
    all_two_component_ops_reject(&f, &empty, &Error::ComponentCount { got: 0, min: 2, max: 3 }, "dim 0");
    let one = RnsCiphertext { components: vec![f.ct.components[0].clone()] };
    all_two_component_ops_reject(&f, &one, &Error::ComponentCount { got: 1, min: 2, max: 3 }, "dim 1");
    let mut four = f.ct3.clone();
    four.components.push(f.ct.components[0].clone());
    assert_eq!(four.validate(&f.p), Err(Error::ComponentCount { got: 4, min: 2, max: 3 }));
    assert_eq!(try_decrypt(&f.p, &f.sk, &four), Err(Error::ComponentCount { got: 4, min: 2, max: 3 }));

    // 성분 수가 정해진 연산.
    let exact = |got, n| Error::ComponentCount { got, min: n, max: n };
    assert_eq!(try_hom_mul(&f.p, &f.ct3, &f.ct), Err(exact(3, 2)));
    assert_eq!(try_hom_mul(&f.p, &f.ct, &f.ct3), Err(exact(3, 2)));
    assert_eq!(try_relinearize(&f.p, &f.ct, &f.rk), Err(exact(2, 3)));
    assert_eq!(try_rotate_columns(&f.p, &f.ct3, &f.gk), Err(exact(3, 2)));
    assert!(panics(|| relinearize(&f.p, &f.ct, &f.rk)));
    // HomAdd / decrypt / mod switch 는 3 성분도 받는다.
    assert!(try_hom_add(&f.p, &f.ct3, &f.ct3).is_ok());
    assert!(try_decrypt(&f.p, &f.sk, &f.ct3).is_ok());
}

// deprecated panic wrapper 의 동작 (같은 검증 + panic) 을 고정하는 테스트 — 결정 A3.
#[allow(deprecated)]
#[test]
fn ragged_rows_and_wrong_prime_counts_are_rejected() {
    let f = fixture();
    // (c) 둘째 성분 둘째 소수의 행만 짧다.
    let mut ragged = f.ct.clone();
    ragged.components[1].residues[1].truncate(10);
    let want = Error::Dimension { what: "ciphertext component", expected: N, got: 10 };
    all_two_component_ops_reject(&f, &ragged, &want, "ragged");
    // 긴 행도.
    let mut long = f.ct.clone();
    long.components[0].residues[2].push(0);
    assert_eq!(long.validate(&f.p), Err(Error::Dimension { what: "ciphertext component", expected: N, got: N + 1 }));

    // (d) 모든 성분의 소수가 1 개.
    let mut k1 = f.ct.clone();
    for c in &mut k1.components {
        c.residues.truncate(1);
    }
    let want = Error::Level { what: "ciphertext component", expected: 3, got: 1 };
    all_two_component_ops_reject(&f, &k1, &want, "k = 1");
    // (e) 둘째 성분만 소수 수가 다르다 — 이전엔 첫 성분만 검사했다.
    let mut k1b = f.ct.clone();
    k1b.components[1] = RnsPoly::from_residues(vec![vec![0; N]]);
    all_two_component_ops_reject(&f, &k1b, &want, "component 1 has k = 1");
    // 빈 residue 목록.
    let mut none = f.ct.clone();
    none.components[0].residues.clear();
    all_two_component_ops_reject(&f, &none, &Error::Level { what: "ciphertext component", expected: 3, got: 0 }, "k = 0");

    // 3 성분: 잘린 c2 의 relin (이전엔 ntt.rs 안쪽에서 panic).
    let mut three = f.ct3.clone();
    three.components[2].residues[0].truncate(5);
    assert_eq!(
        try_relinearize(&f.p, &three, &f.rk),
        Err(Error::Dimension { what: "ciphertext component", expected: N, got: 5 })
    );
    assert!(panics(|| relinearize(&f.p, &three, &f.rk)));
}

#[test]
fn residues_at_or_above_the_modulus_are_rejected_not_propagated() {
    let f = fixture();
    let want = Error::ResidueOutOfRange { what: "ciphertext component" };
    // (a) 전부 u64::MAX — 이전엔 release 에서 hom_add 가 panic 없이 q 이상인 residue 를 돌려줬다.
    let mut big = f.ct.clone();
    for c in &mut big.components {
        for r in &mut c.residues {
            r.fill(u64::MAX);
        }
    }
    all_two_component_ops_reject(&f, &big, &want, "u64::MAX");
    // 경계: residue == q_i 하나만 (마지막 성분, 마지막 소수, 마지막 계수) → 거부, q_i − 1 → 통과.
    for (i, &q) in PRIMES.iter().enumerate() {
        let mut edge = f.ct.clone();
        edge.components[1].residues[i][N - 1] = q;
        all_two_component_ops_reject(&f, &edge, &want, "residue == q_i");
        edge.components[1].residues[i][N - 1] = q - 1;
        assert_eq!(edge.validate(&f.p), Ok(()));
        let sum = try_hom_add(&f.p, &edge, &edge).expect("in-range residues");
        assert_eq!(sum.validate(&f.p), Ok(()), "outputs stay in range");
    }
    let mut three = f.ct3.clone();
    three.components[2].residues[1][0] = PRIMES[1];
    assert_eq!(try_relinearize(&f.p, &three, &f.rk), Err(want.clone()));
    assert_eq!(try_decrypt(&f.p, &f.sk, &three), Err(want));
}

// deprecated panic wrapper 의 동작 (같은 검증 + panic) 을 고정하는 테스트 — 결정 A3.
#[allow(deprecated)]
#[test]
fn plaintexts_and_public_keys_are_checked_on_encrypt() {
    let mut f = fixture();
    let p = f.p.clone();
    let short = vec![0u64; N - 1];
    assert_eq!(
        try_encrypt(&mut f.rng, &p, &f.pk, &short),
        Err(Error::Dimension { what: "plaintext", expected: N, got: N - 1 })
    );
    let mut over = f.m.clone();
    over[N - 1] = T;
    assert_eq!(try_encrypt(&mut f.rng, &p, &f.pk, &over), Err(Error::PlaintextRange));
    assert!(panics(|| encrypt(&mut f.rng, &p, &f.pk, &over)));

    // keygen 의 공개키는 key level: data prime 3 행 + special prime 1 행. `b` 의 행 수가 모양을 정하고 `a` 는 같아야 한다.
    assert_eq!((f.pk.b_ntt.residues.len(), f.pk.a_ntt.residues.len()), (4, 4));
    let mut pk = f.pk.clone();
    pk.a_ntt.residues.pop();
    let want = Error::Level { what: "public key a", expected: 4, got: 3 };
    assert_eq!(pk.validate(&p), Err(want.clone()));
    assert_eq!(try_encrypt(&mut f.rng, &p, &pk, &f.m), Err(want));
    // special prime 행까지 둘 다 떼면 data level 공개키 — 유효하고, 같은 평문으로 복호된다.
    pk.b_ntt.residues.pop();
    assert_eq!(pk.validate(&p), Ok(()));
    let ct = try_encrypt(&mut f.rng, &p, &pk, &f.m).unwrap();
    assert_eq!(try_decrypt(&p, &f.sk, &ct), Ok(f.m.clone()));
    // 그보다 적거나 (2 행) 많으면 (5 행) data level 기준으로 거부.
    pk.b_ntt.residues.pop();
    assert_eq!(pk.validate(&p), Err(Error::Level { what: "public key b", expected: 3, got: 2 }));
    let mut pk = f.pk.clone();
    pk.b_ntt.residues.push(vec![0; N]);
    assert_eq!(pk.validate(&p), Err(Error::Level { what: "public key b", expected: 3, got: 5 }));
    // special prime 행의 residue 는 P 미만이어야 한다.
    let mut pk = f.pk.clone();
    pk.a_ntt.residues[3][0] = p.special_prime();
    assert_eq!(try_encrypt(&mut f.rng, &p, &pk, &f.m), Err(Error::ResidueOutOfRange { what: "public key a" }));
    let mut pk = f.pk.clone();
    pk.b_ntt.residues[0][3] = PRIMES[0];
    assert_eq!(try_encrypt(&mut f.rng, &p, &pk, &f.m), Err(Error::ResidueOutOfRange { what: "public key b" }));
    let mut pk = f.pk.clone();
    pk.b_ntt.residues[2].clear();
    assert_eq!(pk.validate(&p), Err(Error::Dimension { what: "public key b", expected: N, got: 0 }));
    assert!(panics(|| encrypt(&mut f.rng, &p, &pk, &f.m)));
}

// deprecated panic wrapper 의 동작 (같은 검증 + panic) 을 고정하는 테스트 — 결정 A3.
#[allow(deprecated)]
#[test]
fn secret_keys_and_levels_must_match_the_parameters() {
    let mut f = fixture();
    let p = f.p.clone();
    let low = try_next_level_params(&p).unwrap();
    let sk_low = f.sk.at_level(&low).unwrap();
    // 다른 level 의 sk — 이전엔 RnsPoly assert.
    let want = Error::Level { what: "secret key", expected: 3, got: 2 };
    assert_eq!(try_decrypt(&p, &sk_low, &f.ct), Err(want.clone()));
    assert_eq!(try_invariant_noise_budget(&p, &sk_low, &f.ct), Err(want.clone()));
    assert_eq!(try_keygen_relin(&mut f.rng, &p, &sk_low).err(), Some(want.clone()));
    assert_eq!(try_keygen_galois(&mut f.rng, &p, &sk_low, &[1]).err(), Some(want));
    assert!(panics(|| decrypt(&p, &sk_low, &f.ct)));
    let want = Error::Level { what: "secret key", expected: 2, got: 3 };
    assert_eq!(try_decrypt(&low, &f.sk, &try_mod_switch(&p, &low, &f.ct).unwrap()), Err(want));
    // 다른 level 의 암호문.
    let ct_low = try_mod_switch(&p, &low, &f.ct).unwrap();
    assert_eq!(
        try_hom_add(&p, &f.ct, &ct_low),
        Err(Error::Level { what: "ciphertext component", expected: 3, got: 2 })
    );
    assert_eq!(try_decrypt(&low, &sk_low, &ct_low), Ok(f.m.clone()));

    // mod switch 의 params 쌍.
    let lowest = try_next_level_params(&low).unwrap();
    let mismatch = |r: Result<RnsCiphertext, Error>| matches!(r, Err(Error::ParamsMismatch(_)));
    assert!(mismatch(try_mod_switch(&p, &lowest, &f.ct)), "two levels at once");
    assert!(mismatch(try_mod_switch(&p, &p, &f.ct)), "same level");
    assert!(mismatch(try_mod_switch(&low, &p, &ct_low)), "upwards");
    let other = RnsBfvParams::try_new_auto_psi(N, vec![12289, 786433], T, SecretDist::UniformTernary, 1).unwrap();
    assert!(mismatch(try_mod_switch(&p, &other, &f.ct)), "different primes");
    let other_n = RnsBfvParams::try_new_auto_psi(N / 2, PRIMES[..2].to_vec(), T, SecretDist::UniformTernary, 1).unwrap();
    assert!(mismatch(try_mod_switch(&p, &other_n, &f.ct)), "different N");
    assert!(panics(|| mod_switch(&p, &lowest, &f.ct)));
}

// deprecated panic wrapper 의 동작 (같은 검증 + panic) 을 고정하는 테스트 — 결정 A3.
#[allow(deprecated)]
#[test]
fn key_switching_keys_must_match_the_parameters() {
    let mut f = fixture();
    let p = f.p.clone();
    let low = try_next_level_params(&p).unwrap();
    let sk_low = f.sk.at_level(&low).unwrap();
    // 하위 level 에서 만든 키를 상위 level 에 쓰면 거부.
    let rk_low = try_keygen_relin(&mut f.rng, &low, &sk_low).unwrap();
    let want = Error::KeyMismatch("ciphertext level above the key-switching key level");
    assert_eq!(try_relinearize(&p, &f.ct3, &rk_low), Err(want.clone()));
    assert_eq!(rk_low.validate(&p), Err(want));
    // 다른 special prime.
    let other_p = RnsBfvParams::try_with_special_prime(N, PRIMES.to_vec(), 786433, T, SecretDist::UniformTernary, 1).unwrap();
    let want = Error::KeyMismatch("key was made for a different special prime");
    assert_eq!(try_relinearize(&other_p, &f.ct3, &f.rk), Err(want.clone()));
    assert_eq!(try_rotate_columns(&other_p, &f.ct, &f.gk), Err(want));
    assert!(panics(|| relinearize(&other_p, &f.ct3, &f.rk)));
    // 다른 basis (같은 소수 수).
    let other_q = RnsBfvParams::try_with_special_prime(
        N,
        vec![12289, 40961, 786433],
        p.special_prime(),
        T,
        SecretDist::UniformTernary,
        1,
    ).unwrap();
    let ct3_other = RnsCiphertext { components: vec![RnsPoly::zero(N, 3); 3] };
    assert_eq!(
        try_relinearize(&other_q, &ct3_other, &f.rk),
        Err(Error::KeyMismatch("key was made for a different basis"))
    );
    // 다른 N.
    let other_n = RnsBfvParams::try_with_special_prime(
        N / 2,
        PRIMES.to_vec(),
        p.special_prime(),
        T,
        SecretDist::UniformTernary,
        1,
    ).unwrap();
    let ct3_small = RnsCiphertext { components: vec![RnsPoly::zero(N / 2, 3); 3] };
    assert_eq!(
        try_relinearize(&other_n, &ct3_small, &f.rk),
        Err(Error::Dimension { what: "key-switching key", expected: N / 2, got: N })
    );
}

#[test]
fn key_switching_keys_from_untrusted_parts_are_validated() {
    let f = fixture();
    let p = &f.p;
    let parts = f.rk.keys().to_vec();
    // 정상 성분 → 같은 키 (같은 relin 결과).
    let rebuilt = KeySwitchKey::try_from_parts(p, parts.clone()).expect("round trip");
    assert_eq!((rebuilt.special_prime(), rebuilt.level_primes()), (p.special_prime(), &PRIMES[..]));
    assert_eq!(try_relinearize(p, &f.ct3, &rebuilt).unwrap(), try_relinearize(p, &f.ct3, &f.rk).unwrap());

    type Parts = Vec<(RnsPoly, RnsPoly)>;
    let bad = |edit: &dyn Fn(&mut Parts)| {
        let mut parts = parts.clone();
        edit(&mut parts);
        KeySwitchKey::try_from_parts(p, parts).err()
    };
    let count = |got| Some(Error::Dimension { what: "key-switching key components", expected: 3, got });
    assert_eq!(bad(&|k| k.truncate(2)), count(2));
    assert_eq!(bad(&|k| k.push(k[0].clone())), count(4));
    assert_eq!(bad(&|k| k.clear()), count(0));
    // P 행이 없음 (k 행뿐) / 행이 하나 더.
    let level = |what, got| Some(Error::Level { what, expected: 4, got });
    assert_eq!(bad(&|k| k[1].0.residues.truncate(3)), level("key-switching key b", 3));
    assert_eq!(bad(&|k| k[2].1.residues.push(vec![0; N])), level("key-switching key a", 5));
    // 행 길이.
    assert_eq!(
        bad(&|k| k[0].1.residues[3].truncate(N - 1)),
        Some(Error::Dimension { what: "key-switching key a", expected: N, got: N - 1 })
    );
    // 범위: q_i 행에 q_i, P 행에 P.
    let sp = p.special_prime();
    assert_eq!(bad(&|k| k[0].0.residues[1][0] = PRIMES[1]), Some(Error::ResidueOutOfRange { what: "key-switching key b" }));
    assert_eq!(bad(&|k| k[2].1.residues[3][N - 1] = sp), Some(Error::ResidueOutOfRange { what: "key-switching key a" }));
    assert!(bad(&|k| k[2].1.residues[3][N - 1] = sp - 1).is_none(), "P − 1 is in range");

    // Debug 는 모양만 (derive 는 residue 전체 — n = 1024, k = 2 에서 ≈ 16 만 자).
    let dbg = format!("{:?}", f.rk);
    assert!(dbg.len() < 120 && dbg.contains("KeySwitchKey") && dbg.contains("k: 3"), "{dbg}");
    assert!(format!("{:?}", f.gk).len() < 400);
}

// deprecated panic wrapper 의 동작 (같은 검증 + panic) 을 고정하는 테스트 — 결정 A3.
#[allow(deprecated)]
#[test]
fn galois_inputs_are_validated() {
    let mut f = fixture();
    let p = f.p.clone();
    let g5 = try_galois_elt_from_step(N, 5).unwrap();
    assert_eq!(try_apply_galois(&p, &f.ct, g5, &f.gk), Err(Error::MissingGaloisKey(g5)));
    assert_eq!(try_rotate_rows(&p, &f.ct, 5, &f.gk), Err(Error::MissingGaloisKey(g5)));
    assert!(panics(|| rotate_rows(&p, &f.ct, 5, &f.gk)));
    assert!(f.gk.get(g5).is_none() && f.gk.get(3).is_some());
    // 짝수 / 범위 밖 원소 — 이전엔 (key 가 있다면) permutation 이 아닌 사상을 조용히 적용했을 값.
    for g in [0u64, 2, 2 * N as u64, 2 * N as u64 + 1, u64::MAX] {
        assert_eq!(try_apply_galois(&p, &f.ct, g, &f.gk), Err(Error::InvalidGaloisElement(g)), "g = {g}");
    }
    // step.
    assert_eq!(try_rotate_rows(&p, &f.ct, 0, &f.gk), Err(Error::InvalidRotation(0)));
    for step in [N as i64 / 2, -(N as i64) / 2, i64::MAX, i64::MIN] {
        assert_eq!(try_rotate_rows(&p, &f.ct, step, &f.gk), Err(Error::InvalidRotation(step)));
        assert_eq!(try_galois_elt_from_step(N, step), Err(Error::InvalidRotation(step)));
        assert_eq!(try_keygen_galois(&mut f.rng, &p, &f.sk, &[1, step]).err(), Some(Error::InvalidRotation(step)));
    }
    assert!(matches!(try_galois_elt_from_step(12, 1), Err(Error::Param(_))));
    assert!(matches!(try_galois_elt_from_step(1 << 63, 1), Err(Error::Param(_))));
    // 같은 원소가 되는 step 은 한 번만.
    let gk = try_keygen_galois(&mut f.rng, &p, &f.sk, &[1, 1, 0, 0]).unwrap();
    assert_eq!(gk.elements(), vec![3, 2 * N as u64 - 1]);

    // 외부 성분으로 만들기.
    let k3 = f.gk.get(3).unwrap().clone();
    let ok = GaloisKeys::try_from_parts(&p, vec![(3, k3.clone())]).expect("valid");
    assert_eq!(try_rotate_rows(&p, &f.ct, 1, &ok).unwrap(), try_rotate_rows(&p, &f.ct, 1, &f.gk).unwrap());
    let err = |parts| GaloisKeys::try_from_parts(&p, parts).err();
    assert_eq!(err(vec![(3, k3.clone()), (3, k3.clone())]), Some(Error::InvalidGaloisElement(3)), "duplicate");
    assert_eq!(err(vec![(4, k3.clone())]), Some(Error::InvalidGaloisElement(4)), "even");
    assert_eq!(err(vec![(2 * N as u64 + 1, k3.clone())]), Some(Error::InvalidGaloisElement(2 * N as u64 + 1)));
    let low = try_next_level_params(&p).unwrap();
    let sk_low = f.sk.at_level(&low).unwrap();
    let low_key = try_keygen_galois(&mut f.rng, &low, &sk_low, &[1]).unwrap().get(3).unwrap().clone();
    assert!(matches!(err(vec![(3, low_key)]), Some(Error::KeyMismatch(_))), "key from a lower level");
}

// ---------------------------------------------------------------- single-prime

mod single {
    use super::panics;
    use bfv::decrypt::{try_decrypt, try_invariant_noise_budget};
    use bfv::encrypt::try_encrypt;
    use bfv::error::Error;
    use bfv::ops::{try_hom_add, try_hom_mul};
    use bfv::relin::{try_keygen_relin, try_relinearize, RelinKey};
    // deprecated panic wrapper — 위 (RNS) 와 같은 이유.
    #[allow(deprecated)]
    use bfv::{
        decrypt::{decrypt, invariant_noise_budget},
        ops::{hom_add, hom_mul},
        relin::{keygen_relin, relinearize},
    };
    use bfv::{keygen, BfvParams, Ciphertext};
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    // deprecated panic wrapper 의 동작 (같은 검증 + panic) 을 고정하는 테스트 — 결정 A3.
    #[allow(deprecated)]
    #[test]
    fn malformed_ciphertexts_are_rejected() {
        let p = BfvParams::toy_n1024_q50();
        let (n, q) = (1024usize, lattice_math::primes::N1024_Q50);
        let mut rng = ChaCha20Rng::from_seed([0xE4; 32]);
        let (sk, pk) = keygen(&mut rng, &p);
        let rk = try_keygen_relin(&mut rng, &p, &sk, 16).unwrap();
        let m: Vec<u64> = (0..n as u64).map(|i| i & 1).collect();
        let ct = try_encrypt(&mut rng, &p, &pk, &m).unwrap();
        let ct3 = try_hom_mul(&p, &ct, &ct).unwrap();
        assert_eq!((ct.validate(&p), ct3.validate(&p), pk.validate(&p), rk.validate(&p)), (Ok(()), Ok(()), Ok(()), Ok(())));
        assert_eq!(try_decrypt(&p, &sk, &ct), Ok(m.clone()));
        assert_eq!(try_invariant_noise_budget(&p, &sk, &ct), Ok(invariant_noise_budget(&p, &sk, &ct)));
        assert_eq!(try_relinearize(&p, &ct3, &rk).unwrap().components_ntt, relinearize(&p, &ct3, &rk).components_ntt);

        let reject = |bad: &Ciphertext, want: Error, what: &str| {
            assert_eq!(try_decrypt(&p, &sk, bad), Err(want.clone()), "{what}");
            assert_eq!(try_invariant_noise_budget(&p, &sk, bad), Err(want.clone()), "{what}");
            assert_eq!(try_hom_add(&p, bad, &ct).err(), Some(want.clone()), "{what}");
            assert_eq!(try_hom_add(&p, &ct, bad).err(), Some(want.clone()), "{what}");
            let exact = match want {
                Error::ComponentCount { got, .. } => Error::ComponentCount { got, min: 2, max: 2 },
                other => other,
            };
            assert_eq!(try_hom_mul(&p, bad, &ct).err(), Some(exact.clone()), "{what}");
            assert_eq!(try_hom_mul(&p, &ct, bad).err(), Some(exact), "{what}");
            assert!(panics(|| decrypt(&p, &sk, bad)), "{what}: decrypt must panic");
            assert!(panics(|| hom_add(&p, bad, &ct)), "{what}: hom_add must panic");
            assert!(panics(|| hom_mul(&p, &ct, bad)), "{what}: hom_mul must panic");
        };
        let empty = Ciphertext { components_ntt: vec![] };
        assert_eq!((empty.dim(), empty.n()), (0, 0));
        reject(&empty, Error::ComponentCount { got: 0, min: 2, max: 3 }, "dim 0");
        let mut ragged = ct.clone();
        ragged.components_ntt[1].truncate(7);
        reject(&ragged, Error::Dimension { what: "ciphertext component", expected: n, got: 7 }, "ragged");
        let mut big = ct.clone();
        big.components_ntt[0].fill(u64::MAX);
        reject(&big, Error::ResidueOutOfRange { what: "ciphertext component" }, "u64::MAX");
        let mut edge = ct.clone();
        edge.components_ntt[1][n - 1] = q;
        reject(&edge, Error::ResidueOutOfRange { what: "ciphertext component" }, "residue == q");

        let exact = |got, want| Error::ComponentCount { got, min: want, max: want };
        assert_eq!(try_hom_mul(&p, &ct3, &ct).err(), Some(exact(3, 2)));
        assert_eq!(try_relinearize(&p, &ct, &rk).err(), Some(exact(2, 3)));
        let mut three = ct3.clone();
        three.components_ntt[2].truncate(5);
        assert_eq!(
            try_relinearize(&p, &three, &rk).err(),
            Some(Error::Dimension { what: "ciphertext component", expected: n, got: 5 })
        );
        assert!(panics(|| relinearize(&p, &three, &rk)));

        // 평문 / 공개키 / 비밀키.
        let mut over = m.clone();
        over[0] = 2;
        assert_eq!(try_encrypt(&mut rng, &p, &pk, &over).err(), Some(Error::PlaintextRange));
        assert_eq!(
            try_encrypt(&mut rng, &p, &pk, &m[..10]).err(),
            Some(Error::Dimension { what: "plaintext", expected: n, got: 10 })
        );
        let mut bad_pk = pk.clone();
        bad_pk.a_ntt[5] = q;
        assert_eq!(try_encrypt(&mut rng, &p, &bad_pk, &m).err(), Some(Error::ResidueOutOfRange { what: "public key a" }));
        bad_pk.a_ntt.pop();
        assert_eq!(bad_pk.validate(&p), Err(Error::Dimension { what: "public key a", expected: n, got: n - 1 }));
        let small = BfvParams::toy_n4();
        let (sk4, _) = keygen(&mut rng, &small);
        assert_eq!(try_decrypt(&p, &sk4, &ct), Err(Error::Dimension { what: "secret key", expected: n, got: 4 }));
        assert_eq!(
            try_keygen_relin(&mut rng, &p, &sk4, 16).err(),
            Some(Error::Dimension { what: "secret key", expected: n, got: 4 })
        );
    }

    /// 이전엔 `RelinKey { keys, base_bits, k }` 가 전부 `pub` 이라 `relinearize` 가 그대로 믿었다:
    /// `base_bits = 64` → `1u64 << 64` overflow, `k > keys.len()` → index panic, `k·base_bits < bits(q)` →
    /// 상위 digit 이 빠진 채 조용히 틀린 relin.
    // deprecated panic wrapper 의 동작 (같은 검증 + panic) 을 고정하는 테스트 — 결정 A3.
    #[allow(deprecated)]
    #[test]
    fn relin_keys_from_untrusted_parts_are_validated() {
        let p = BfvParams::toy_n1024_q50();
        let n = 1024usize;
        let mut rng = ChaCha20Rng::from_seed([0xE5; 32]);
        let (sk, pk) = keygen(&mut rng, &p);
        let rk = try_keygen_relin(&mut rng, &p, &sk, 16).unwrap();
        assert_eq!((rk.base_bits(), rk.k(), rk.keys().len()), (16, 4, 4)); // ⌈50 / 16⌉
        let ct = try_encrypt(&mut rng, &p, &pk, &vec![1u64; n]).unwrap();
        let ct3 = try_hom_mul(&p, &ct, &ct).unwrap();

        let parts = rk.keys().to_vec();
        let rebuilt = RelinKey::try_from_parts(&p, 16, parts.clone()).expect("round trip");
        assert_eq!(try_relinearize(&p, &ct3, &rebuilt).unwrap().components_ntt, try_relinearize(&p, &ct3, &rk).unwrap().components_ntt);

        let base_err = Some(Error::KeyMismatch("relin base_bits must be in 1..=32"));
        for base in [0u32, 33, 64, u32::MAX] {
            assert_eq!(RelinKey::try_from_parts(&p, base, parts.clone()).err(), base_err, "base_bits = {base}");
            assert_eq!(try_keygen_relin(&mut rng, &p, &sk, base).err(), base_err);
            assert!(panics(|| keygen_relin(&mut rng.clone(), &p, &sk, base)));
        }
        // digit 수가 base 와 맞지 않음: base 8 은 7 개가 필요한데 4 개 (상위 digit 누락), base 32 는 2 개인데 4 개.
        let digits = |expected, got| Some(Error::Dimension { what: "relin key digits", expected, got });
        assert_eq!(RelinKey::try_from_parts(&p, 8, parts.clone()).err(), digits(7, 4));
        assert_eq!(RelinKey::try_from_parts(&p, 32, parts.clone()).err(), digits(2, 4));
        assert_eq!(RelinKey::try_from_parts(&p, 16, parts[..3].to_vec()).err(), digits(4, 3));
        assert_eq!(RelinKey::try_from_parts(&p, 16, vec![]).err(), digits(4, 0));
        let mut short = parts.clone();
        short[2].1.truncate(n - 1);
        assert_eq!(
            RelinKey::try_from_parts(&p, 16, short).err(),
            Some(Error::Dimension { what: "relin key a", expected: n, got: n - 1 })
        );
        let mut big = parts.clone();
        big[3].0[0] = lattice_math::primes::N1024_Q50;
        assert_eq!(RelinKey::try_from_parts(&p, 16, big).err(), Some(Error::ResidueOutOfRange { what: "relin key b" }));

        // 다른 params 의 키 (n = 4) 를 그대로 쓰면 거부.
        let small = BfvParams::toy_n4();
        let (sk4, _) = keygen(&mut rng, &small);
        let rk4 = try_keygen_relin(&mut rng, &small, &sk4, 4).unwrap();
        assert!(try_relinearize(&p, &ct3, &rk4).is_err());
        assert!(panics(|| relinearize(&p, &ct3, &rk4)));

        let dbg = format!("{rk:?}");
        assert!(dbg.len() < 100 && dbg.contains("base_bits: 16"), "{dbg}");
    }
}

/// `Error` 는 `std::error::Error` 이고 `ParamError` 에서 변환된다.
#[test]
fn error_type_plumbing() {
    fn takes_std_error(_: &dyn std::error::Error) {}
    let e: Error = BfvParams::try_new_auto_psi(6, 7681, 8, SecretDist::UniformTernary, 1).unwrap_err().into();
    takes_std_error(&e);
    assert!(matches!(e, Error::Param(bfv::ParamError::DegreeNotPowerOfTwo(6))));
    assert!(std::error::Error::source(&e).is_some());
    assert_eq!(e.to_string(), "N = 6 must be a power of 2 (≥ 2)");
    let e = Error::ComponentCount { got: 0, min: 2, max: 3 };
    assert_eq!(e.to_string(), "ciphertext has 0 components, expected 2..=3");
    assert_eq!(Error::MissingGaloisKey(9).to_string(), "no Galois key for element 9");
}
