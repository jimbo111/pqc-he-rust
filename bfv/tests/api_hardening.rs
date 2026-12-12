//! REF-6 / REF-7 / REF-8 회귀: 파라미터 · 비밀키 · 평가 키는 검증된 경로로만 만들고 바꾼다.
//!
//! "필드가 비공개" 라는 사실 자체는 `bfv/src/lib.rs` 의 `compile_fail` doctest 가 고정한다 (수정 전엔 그 코드가
//! 컴파일됐다). 이 파일은 그 대체 경로 — getter, `with_secret_dist`, `from_coeff_residues` / `coeff_residues`,
//! `at_level` — 의 동작을 본다.

mod common;

use bfv::error::{Error, ParamError};
use bfv::rns_bfv::{
    decrypt::try_decrypt,
    encrypt::try_encrypt,
    keygen::{keygen, RnsSecretKey},
    mod_switch::{try_mod_switch, try_next_level_params},
    params::RnsBfvParams,
    relin::{try_keygen_relin, try_relinearize},
};
use bfv::SecretDist::{SparseTernary, UniformTernary};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

use common::{small_rns_params as params, SMALL_N as N, SMALL_PRIMES as PRIMES, SMALL_T as T};

#[test]
fn getters_expose_the_validated_state() {
    let p = params();
    assert_eq!((p.n(), p.k(), p.t(), p.cbd_eta(), p.secret_dist()), (N, 3, T, 1, UniformTernary));
    assert_eq!(p.primes(), &PRIMES);
    assert_eq!(p.basis().primes(), PRIMES);
    assert_eq!((p.ntt_tables().len(), p.psis().len(), p.delta_rns().len()), (3, 3, 3));
    for ((tab, &q), &psi) in p.ntt_tables().iter().zip(p.primes()).zip(p.psis()) {
        assert_eq!((tab.n(), tab.modulus().q()), (N, q));
        // ψ^N ≡ −1 (mod q)
        let mut acc = 1u128;
        for _ in 0..N {
            acc = acc * psi as u128 % q as u128;
        }
        assert_eq!(acc as u64, q - 1);
    }
    // Δ = ⌊Q/t⌋ mod q_i.
    let q: u128 = PRIMES.iter().map(|&q| q as u128).product();
    let delta = q / T as u128;
    assert_eq!(p.delta_rns(), PRIMES.map(|qi| (delta % qi as u128) as u64));
    assert!(!p.hps().aux_primes().is_empty());
}

/// 이전: `params.secret_dist = SparseTernary(N + 1)` 가 컴파일됐고, keygen 이 sampler 안쪽에서 panic 했다.
#[test]
fn with_secret_dist_revalidates() {
    let p = params();
    for h in [0usize, 1, 63, N + 1, usize::MAX] {
        assert_eq!(p.clone().with_secret_dist(SparseTernary(h)).err(), Some(ParamError::SparseWeight(h)), "h = {h}");
    }
    let sparse = p.clone().with_secret_dist(SparseTernary(N)).expect("h = N is allowed");
    assert_eq!(sparse.secret_dist(), SparseTernary(N));
    // 나머지는 그대로 (table 공유) — 같은 키 재료로 서로 호환.
    assert_eq!((sparse.primes(), sparse.special_prime(), sparse.psis()), (p.primes(), p.special_prime(), p.psis()));
    let mut rng = ChaCha20Rng::from_seed([0x41; 32]);
    let (sk, pk) = keygen(&mut rng, &sparse);
    let weight = sk.coeff_residues()[0].iter().filter(|&&c| c != 0).count();
    assert_eq!(weight, N, "SparseTernary(N): every coefficient is ±1");
    let m: Vec<u64> = (0..N as u64).map(|i| i % T).collect();
    assert_eq!(try_decrypt(&p, &sk, &try_encrypt(&mut rng, &p, &pk, &m).unwrap()).unwrap(), m, "params differ only in the secret distribution");
    assert_eq!(sparse.with_secret_dist(UniformTernary).unwrap().secret_dist(), UniformTernary);
}

#[test]
fn secret_key_from_coeff_residues_round_trips_and_validates() {
    let p = params();
    let mut rng = ChaCha20Rng::from_seed([0x42; 32]);
    let (sk, pk) = keygen(&mut rng, &p);
    let m: Vec<u64> = (0..N as u64).map(|i| (i * 3) % T).collect();
    let ct = try_encrypt(&mut rng, &p, &pk, &m).unwrap();

    let raw = sk.coeff_residues();
    assert_eq!((raw.len(), raw[0].len(), sk.k(), sk.n()), (3, N, 3, N));
    let rebuilt = RnsSecretKey::from_coeff_residues(&p, raw.to_vec()).expect("round trip");
    assert_eq!(*rebuilt.coeff_residues(), *raw);
    assert_eq!(try_decrypt(&p, &rebuilt, &ct).unwrap(), m, "rebuilt key (fresh NTT cache) decrypts");
    // 다시 만든 키로 relin key 를 만들어도 원래 키와 호환 (s_ntt 가 같은 값이라는 뜻).
    let rk = try_keygen_relin(&mut rng, &p, &rebuilt).unwrap();
    let sq = try_relinearize(&p, &bfv::rns_bfv::ops::try_hom_mul(&p, &ct, &ct).unwrap(), &rk).unwrap();
    assert_eq!(try_decrypt(&p, &sk, &sq).unwrap(), try_decrypt(&p, &rebuilt, &sq).unwrap());

    let bad = |edit: &dyn Fn(&mut Vec<Vec<u64>>)| {
        let mut r = raw.to_vec();
        edit(&mut r);
        RnsSecretKey::from_coeff_residues(&p, r).err()
    };
    // 모양.
    assert_eq!(bad(&|r| r.truncate(2)), Some(Error::Level { what: "secret key", expected: 3, got: 2 }));
    assert_eq!(bad(&|r| r.push(vec![0; N])), Some(Error::Level { what: "secret key", expected: 3, got: 4 }));
    assert_eq!(bad(&|r| r[1].truncate(N - 1)), Some(Error::Dimension { what: "secret key", expected: N, got: N - 1 }));
    // ternary 가 아님 (모든 소수에서 같은 "2").
    assert_eq!(bad(&|r| r.iter_mut().for_each(|row| row[5] = 2)), Some(Error::InvalidSecretKey));
    // 소수마다 다른 계수를 가리킴: q_0 에서는 1, q_1 에서는 −1.
    assert_eq!(
        bad(&|r| {
            r[0][7] = 1;
            r[1][7] = PRIMES[1] - 1;
            r[2][7] = 1;
        }),
        Some(Error::InvalidSecretKey)
    );
    // 한 residue 만 범위 밖 / 다른 소수의 −1.
    assert_eq!(bad(&|r| r[2][N - 1] = u64::MAX), Some(Error::InvalidSecretKey));
    assert_eq!(bad(&|r| r[0][0] = PRIMES[0]), Some(Error::InvalidSecretKey));
    assert_eq!(
        bad(&|r| {
            r[0][0] = PRIMES[0] - 1;
            r[1][0] = PRIMES[0] - 1; // q_1 에서는 −1 이 아니다
            r[2][0] = PRIMES[2] - 1;
        }),
        Some(Error::InvalidSecretKey)
    );
    // 일관된 −1 / 0 / 1 은 통과.
    assert!(bad(&|r| {
        for (row, q) in r.iter_mut().zip(PRIMES) {
            row[0] = q - 1;
            row[1] = 0;
            row[2] = 1;
        }
    })
    .is_none());
}

/// `at_level` 은 `s_ntt` 를 잘라내기만 한다 — 다시 NTT 한 키 (`from_coeff_residues`) 와 같은 키여야 하고,
/// 체인 밖의 params 는 거부한다. 이전 `switch_sk` 는 `to` 가 무엇이든 받아 조용히 다른 키를 만들 수 있었다.
#[test]
fn at_level_truncates_and_checks_the_chain() {
    let top = params();
    let mid = try_next_level_params(&top).unwrap();
    let low = try_next_level_params(&mid).unwrap();
    let mut rng = ChaCha20Rng::from_seed([0x43; 32]);
    let (sk, pk) = keygen(&mut rng, &top);
    let m: Vec<u64> = (0..N as u64).map(|i| (i + 2) % T).collect();
    let ct = try_encrypt(&mut rng, &top, &pk, &m).unwrap();
    let ct_mid = try_mod_switch(&top, &mid, &ct).unwrap();
    let ct_low = try_mod_switch(&mid, &low, &ct_mid).unwrap();

    let sk_mid = sk.at_level(&mid).unwrap();
    let sk_low = sk_mid.at_level(&low).unwrap();
    assert_eq!((sk_mid.k(), sk_low.k()), (2, 1));
    assert_eq!(try_decrypt(&mid, &sk_mid, &ct_mid).unwrap(), m);
    assert_eq!(try_decrypt(&low, &sk_low, &ct_low).unwrap(), m);
    // 두 level 을 한 번에, 같은 level 로도.
    assert_eq!(try_decrypt(&low, &sk.at_level(&low).unwrap(), &ct_low).unwrap(), m);
    assert_eq!(try_decrypt(&top, &sk.at_level(&top).unwrap(), &ct).unwrap(), m);
    // 잘라낸 NTT cache == 다시 NTT 한 것: 같은 계수로 새로 만든 키와 key-switching key 가 호환.
    let renewed = RnsSecretKey::from_coeff_residues(&mid, sk_mid.coeff_residues().to_vec()).unwrap();
    assert_eq!(*renewed.coeff_residues(), sk.coeff_residues()[..2]);
    let rk = try_keygen_relin(&mut rng, &mid, &renewed).unwrap();
    let sq = try_relinearize(&mid, &bfv::rns_bfv::ops::try_hom_mul(&mid, &ct_mid, &ct_mid).unwrap(), &rk).unwrap();
    assert_eq!(try_decrypt(&mid, &sk_mid, &sq).unwrap(), try_decrypt(&mid, &renewed, &sq).unwrap());

    // 위로는 못 간다.
    assert_eq!(sk_low.at_level(&mid).err(), Some(Error::Level { what: "secret key", expected: 2, got: 1 }));
    // 다른 basis (같은 소수 수) / 다른 ψ / 다른 N.
    let mismatch = Some(Error::KeyMismatch("secret key was made for a different basis"));
    let other_primes = RnsBfvParams::try_new_auto_psi(N, vec![12289, 786433], T, UniformTernary, 1).unwrap();
    assert_eq!(sk.at_level(&other_primes).err(), mismatch);
    let reordered = RnsBfvParams::try_new_auto_psi(N, vec![40961, 12289], T, UniformTernary, 1).unwrap();
    assert_eq!(sk.at_level(&reordered).err(), mismatch);
    // 같은 소수, 다른 primitive root (ψ³ 도 primitive 2N-th root): NTT cache 를 그대로 쓰면 틀린 키가 된다.
    let psi3: Vec<u64> = mid
        .psis()
        .iter()
        .zip(mid.primes())
        .map(|(&psi, &q)| (psi as u128 * psi as u128 % q as u128 * psi as u128 % q as u128) as u64)
        .collect();
    let other_psi = RnsBfvParams::try_new(N, PRIMES[..2].to_vec(), psi3, T, UniformTernary, 1).unwrap();
    assert_eq!(sk.at_level(&other_psi).err(), mismatch);
    let other_n = RnsBfvParams::try_new_auto_psi(N / 2, PRIMES[..2].to_vec(), T, UniformTernary, 1).unwrap();
    assert_eq!(sk.at_level(&other_n).err(), Some(Error::Dimension { what: "secret key", expected: N / 2, got: N }));

    // 그런 params 와 함께 쓰면 연산도 거부 (이전엔 조용히 틀린 평문 / 틀린 키).
    assert_eq!(try_decrypt(&other_psi, &sk_mid, &ct_mid), Err(Error::KeyMismatch("secret key was made for a different basis")));
    assert!(try_keygen_relin(&mut rng, &other_primes, &sk_mid).is_err());
    assert_eq!(try_decrypt(&mid, &sk, &ct_mid), Err(Error::Level { what: "secret key", expected: 2, got: 3 }));
}

/// deprecated `switch_sk` 는 `at_level` 과 같은 키를 낸다 (호환 shim).
#[test]
#[allow(deprecated)]
fn deprecated_switch_sk_still_works() {
    let top = params();
    let low = try_next_level_params(&top).unwrap();
    let mut rng = ChaCha20Rng::from_seed([0x44; 32]);
    let (sk, pk) = keygen(&mut rng, &top);
    let m = vec![3u64; N];
    let ct = try_mod_switch(&top, &low, &try_encrypt(&mut rng, &top, &pk, &m).unwrap()).unwrap();
    let old = bfv::rns_bfv::mod_switch::switch_sk(&sk, &top, &low);
    assert_eq!(*old.coeff_residues(), *sk.at_level(&low).unwrap().coeff_residues());
    assert_eq!(try_decrypt(&low, &old, &ct), Ok(m));
}

/// 비밀키 `Debug` 는 여전히 redacted, 평가 키 `Debug` 는 모양만.
#[test]
fn debug_output_is_bounded() {
    let p = RnsBfvParams::try_new_auto_psi(1024, vec![0x3FFFFFFFFC001, 0x3FFFFFFF000001], 2, UniformTernary, 21).unwrap();
    let mut rng = ChaCha20Rng::from_seed([0x45; 32]);
    let (sk, _) = keygen(&mut rng, &p);
    assert_eq!(format!("{sk:?}"), "RnsSecretKey(<redacted>)");
    let rk = try_keygen_relin(&mut rng, &p, &sk).unwrap();
    // 이전 derive 출력은 이 파라미터에서 ≈ 16 만 자 (residue 전체).
    let dbg = format!("{rk:?}");
    assert!(dbg.len() < 120, "{} chars: {dbg}", dbg.len());
    let gk = bfv::rns_bfv::galois::try_keygen_galois(&mut rng, &p, &sk, &[1, 2, 0]).unwrap();
    assert!(format!("{gk:?}").len() < 500);
}

/// 결정 A3 (Result 우선): `BatchEncoder` 의 encode / decode 는 `try_*` 가 본체 — 길이 · 범위 오류는 `Err`.
/// 이전엔 `try_*` 가 없어 `assert!` panic 뿐이었고, `decode` 는 `t` 이상인 계수를 검사 없이 NTT 에 넣었다.
#[test]
fn batch_encoder_try_api_reports_instead_of_panicking() {
    use bfv::encoder::BatchEncoder;
    let enc = BatchEncoder::try_new(4, 17, 9).unwrap();
    let slots = [1u64, 2, 3, 16];
    for (encode, decode) in [
        (BatchEncoder::try_encode as fn(&BatchEncoder, &[u64]) -> Result<Vec<u64>, Error>, BatchEncoder::try_decode as fn(&BatchEncoder, &[u64]) -> Result<Vec<u64>, Error>),
        (BatchEncoder::try_encode_matrix, BatchEncoder::try_decode_matrix),
    ] {
        let poly = encode(&enc, &slots).unwrap();
        assert_eq!(decode(&enc, &poly), Ok(slots.to_vec()));
        assert_eq!(encode(&enc, &slots[..3]), Err(Error::Dimension { what: "batch slots", expected: 4, got: 3 }));
        assert_eq!(encode(&enc, &[1, 2, 3, 17]), Err(Error::PlaintextRange));
        assert_eq!(decode(&enc, &[0; 5]), Err(Error::Dimension { what: "plaintext polynomial", expected: 4, got: 5 }));
        assert_eq!(decode(&enc, &[0, 0, 0, u64::MAX]), Err(Error::PlaintextRange));
    }
}

/// deprecated `BatchEncoder` panic 판은 같은 값을 내고, 틀린 입력엔 (조용히 계산하지 않고) panic 한다.
#[test]
#[allow(deprecated)]
fn deprecated_batch_encoder_wrappers_agree_and_panic() {
    use bfv::encoder::BatchEncoder;
    let enc = BatchEncoder::new(4, 17, 9);
    let slots = [5u64, 0, 16, 7];
    assert_eq!(Ok(enc.encode(&slots)), enc.try_encode(&slots));
    assert_eq!(Ok(enc.encode_matrix(&slots)), enc.try_encode_matrix(&slots));
    assert_eq!(enc.decode(&enc.encode(&slots)), slots);
    assert_eq!(enc.decode_matrix(&enc.encode_matrix(&slots)), slots);
    let panics = |f: &dyn Fn()| std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).is_err();
    assert!(panics(&|| drop(enc.encode(&slots[..2]))));
    assert!(panics(&|| drop(enc.encode_matrix(&[17; 4]))));
    assert!(panics(&|| drop(enc.decode(&[17; 4]))));
    assert!(panics(&|| drop(enc.decode_matrix(&[0; 3]))));
}

/// 결정 A3: 저수준 `HpsContext` 도 검증하는 `try_*` 가 본체 — 이전 `new` / `hom_mul` / `decrypt_scale` 는 틀린
/// 입력에 panic 하거나 틀린 값을 냈다.
#[test]
fn hps_context_try_api_validates_parameters_and_shapes() {
    use bfv::rns_bfv::hps::HpsContext;
    use lattice_math::rns_poly::RnsPoly;
    assert_eq!(HpsContext::try_new(N, &[12289, 12289], T).err(), Some(ParamError::DuplicatePrime(12289)));
    assert_eq!(HpsContext::try_new(N, &[12291], T).err(), Some(ParamError::BadModulus(12291)));
    assert_eq!(HpsContext::try_new(N, &[13], T).err(), Some(ParamError::NotNttFriendly { q: 13, n: N }));
    assert_eq!(HpsContext::try_new(48, &PRIMES, T).err(), Some(ParamError::DegreeNotPowerOfTwo(48)));
    assert!(HpsContext::try_new(N, &PRIMES, 0).is_err());

    // params 의 context 와 같은 값 (같은 최소 ψ).
    let p = params();
    let hps = HpsContext::try_new(N, &PRIMES, T).unwrap();
    let mut rng = ChaCha20Rng::from_seed([0x46; 32]);
    let (sk, pk) = keygen(&mut rng, &p);
    let m: Vec<u64> = (0..N as u64).map(|i| i % T).collect();
    let ct = try_encrypt(&mut rng, &p, &pk, &m).unwrap();
    let c = [&ct.components[0], &ct.components[1]];
    let prod = hps.try_hom_mul(c, c).unwrap();
    assert_eq!(prod.to_vec(), bfv::rns_bfv::ops::try_hom_mul(&p, &ct, &ct).unwrap().components);
    assert_eq!(p.hps().try_hom_mul(c, c).unwrap(), prod);

    // 모양 · 범위가 틀린 다항식.
    let short = RnsPoly::from_residues(ct.components[0].residues[..2].to_vec());
    assert_eq!(hps.try_hom_mul([&short, c[1]], c).err(), Some(Error::Level { what: "HPS hom_mul operand", expected: 3, got: 2 }));
    let mut ragged = ct.components[1].clone();
    ragged.residues[2].pop();
    assert_eq!(
        hps.try_hom_mul(c, [c[0], &ragged]).err(),
        Some(Error::Dimension { what: "HPS hom_mul operand", expected: N, got: N - 1 })
    );
    let mut big = ct.components[0].clone();
    big.residues[1][5] = PRIMES[1];
    assert_eq!(hps.try_hom_mul([c[0], &big], c).err(), Some(Error::ResidueOutOfRange { what: "HPS hom_mul operand" }));
    assert_eq!(hps.try_decrypt_scale(&big), Err(Error::ResidueOutOfRange { what: "HPS decrypt_scale phase" }));
    assert_eq!(hps.try_decrypt_scale(&short), Err(Error::Level { what: "HPS decrypt_scale phase", expected: 3, got: 2 }));

    // 정상 phase: Δ·m (잡음 0) 의 계수 표현 → m.
    let phase = RnsPoly::from_residues(
        p.delta_rns().iter().zip(PRIMES).map(|(&d, q)| m.iter().map(|&mj| (d as u128 * mj as u128 % q as u128) as u64).collect()).collect(),
    );
    assert_eq!(hps.try_decrypt_scale(&phase), Ok(m.clone()));
    #[allow(deprecated)] // deprecated 판은 검증만 빼고 같은 값
    let old = hps.decrypt_scale(&phase);
    assert_eq!(old, m);
    assert_eq!(try_decrypt(&p, &sk, &ct), Ok(m));
}

/// deprecated panic 판 가운데 다른 테스트가 고정하지 않는 것들 (생성자, Galois keygen / 열 교환) — `try_*` 와 같은
/// 결과를 낸다 (삭제 · 동작 변경 방지).
#[test]
#[allow(deprecated)]
fn deprecated_constructors_and_galois_wrappers_agree_with_try() {
    use bfv::rns_bfv::galois::{keygen_galois, rotate_columns, try_keygen_galois, try_rotate_columns};
    let same = |a: &RnsBfvParams, b: &RnsBfvParams| {
        assert_eq!((a.n(), a.t(), a.primes(), a.psis(), a.special_prime()), (b.n(), b.t(), b.primes(), b.psis(), b.special_prime()));
    };
    let primes = PRIMES.to_vec();
    let top = params();
    same(&RnsBfvParams::new_auto_psi(N, primes.clone(), T, UniformTernary, 1), &top);
    same(&RnsBfvParams::new(N, primes.clone(), top.psis().to_vec(), T, UniformTernary, 1), &top);
    same(
        &RnsBfvParams::new_with_special_prime(N, primes[..2].to_vec(), primes[2], T, UniformTernary, 1),
        &RnsBfvParams::try_with_special_prime(N, primes[..2].to_vec(), primes[2], T, UniformTernary, 1).unwrap(),
    );
    same(
        &RnsBfvParams::from_coeff_modulus(N, primes.clone(), T, UniformTernary, 1),
        &RnsBfvParams::try_from_coeff_modulus(N, primes.clone(), T, UniformTernary, 1).unwrap(),
    );
    same(&bfv::rns_bfv::mod_switch::next_level_params(&top), &try_next_level_params(&top).unwrap());
    let single = |p: &bfv::BfvParams| (p.n(), p.q(), p.t(), p.delta(), p.cbd_eta());
    assert_eq!(
        single(&bfv::BfvParams::new_auto_psi(N, PRIMES[0], T, UniformTernary, 1)),
        single(&bfv::BfvParams::try_new_auto_psi(N, PRIMES[0], T, UniformTernary, 1).unwrap())
    );
    assert_eq!(single(&bfv::BfvParams::new(4, 7681, 8, 1925, UniformTernary, 1)), single(&bfv::BfvParams::toy_n4()));

    let mut rng = ChaCha20Rng::from_seed([0x47; 32]);
    let (sk, pk) = keygen(&mut rng, &top);
    let ct = try_encrypt(&mut rng, &top, &pk, &vec![1u64; N]).unwrap();
    let (mut r1, mut r2) = (ChaCha20Rng::from_seed([0x48; 32]), ChaCha20Rng::from_seed([0x48; 32]));
    let (gk_old, gk_new) = (keygen_galois(&mut r1, &top, &sk, &[0, 1]), try_keygen_galois(&mut r2, &top, &sk, &[0, 1]).unwrap());
    assert_eq!(gk_old.elements(), gk_new.elements());
    assert_eq!(Ok(rotate_columns(&top, &ct, &gk_old)), try_rotate_columns(&top, &ct, &gk_new));
}

/// The fresh-decryption check `2·(t·B + (t − 1)²) < Q` must use a noise bound that covers the secret
/// distribution in use. The `e2·s` term has variance `h·Var(e)` for a weight-`h` secret; for
/// `h > 2N/3` that exceeds the uniform-ternary value `(2N/3)·Var(e)` the bound was derived for, so
/// `B` was only ≈ 7.2σ instead of 8σ at `h = N`. A modulus that sits between the two bounds is
/// accepted for uniform / light secrets and rejected for `SparseTernary(N)`.
#[test]
fn fresh_decryption_check_accounts_for_dense_sparse_secrets() {
    let (n, t, eta) = (1024usize, 257u64, 21usize);
    // B = 8·(⌊√(Var)⌋ + 1): Var = (η/2)·(4N + 3)/3 for uniform, (η/2)·(5N + 3)/3 for h = N.
    let bound = |terms3: u64| 8 * ((eta as u64 * terms3 / 6).isqrt() + 1);
    let (b_uniform, b_dense) = (bound(4 * n as u64 + 3), bound(5 * n as u64 + 3));
    assert_eq!(b_uniform, bfv::error::fresh_noise_bound(n, eta));
    let need = |b: u64| 2 * (t * b + (t - 1) * (t - 1));
    // An NTT prime strictly between the two requirements.
    let q = (need(b_uniform) + 1..=need(b_dense))
        .find(|&q| q % (2 * n as u64) == 1 && lattice_math::primes::is_prime_u64(q))
        .expect("an NTT prime between the uniform and the dense requirement");

    let uniform = bfv::BfvParams::try_new_auto_psi(n, q, t, UniformTernary, eta).expect("uniform secret fits");
    assert!(bfv::BfvParams::try_new_auto_psi(n, q, t, SparseTernary(64), eta).is_ok());
    assert!(bfv::BfvParams::try_new_auto_psi(n, q, t, SparseTernary(2 * n / 3), eta).is_ok());
    let too_large = Some(ParamError::PlaintextModulusTooLarge { t });
    assert_eq!(bfv::BfvParams::try_new_auto_psi(n, q, t, SparseTernary(n), eta).err(), too_large);
    assert_eq!(RnsBfvParams::try_new_auto_psi(n, vec![q], t, SparseTernary(n), eta).err(), too_large);
    // Switching the distribution afterwards re-checks the same condition.
    assert_eq!(uniform.clone().with_secret_dist(SparseTernary(n)).err(), too_large);
    assert!(uniform.with_secret_dist(SparseTernary(64)).is_ok());
}
