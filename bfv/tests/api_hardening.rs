//! REF-6 / REF-7 / REF-8 회귀: 파라미터 · 비밀키 · 평가 키는 검증된 경로로만 만들고 바꾼다.
//!
//! "필드가 비공개" 라는 사실 자체는 `bfv/src/lib.rs` 의 `compile_fail` doctest 가 고정한다 (수정 전엔 그 코드가
//! 컴파일됐다). 이 파일은 그 대체 경로 — getter, `with_secret_dist`, `from_coeff_residues` / `coeff_residues`,
//! `at_level` — 의 동작을 본다.

use bfv::error::{Error, ParamError};
use bfv::rns_bfv::{
    decrypt::{decrypt, try_decrypt},
    encrypt::encrypt,
    keygen::{keygen, RnsSecretKey},
    mod_switch::{mod_switch, next_level_params},
    params::RnsBfvParams,
    relin::{keygen_relin, relinearize, try_keygen_relin},
};
use bfv::SecretDist::{SparseTernary, UniformTernary};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

const N: usize = 64;
const PRIMES: [u64; 3] = [12289, 40961, 65537];
const T: u64 = 17;

fn params() -> RnsBfvParams {
    RnsBfvParams::new_auto_psi(N, PRIMES.to_vec(), T, UniformTernary, 1)
}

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
    assert_eq!(decrypt(&p, &sk, &encrypt(&mut rng, &p, &pk, &m)), m, "params differ only in the secret distribution");
    assert_eq!(sparse.with_secret_dist(UniformTernary).unwrap().secret_dist(), UniformTernary);
}

#[test]
fn secret_key_from_coeff_residues_round_trips_and_validates() {
    let p = params();
    let mut rng = ChaCha20Rng::from_seed([0x42; 32]);
    let (sk, pk) = keygen(&mut rng, &p);
    let m: Vec<u64> = (0..N as u64).map(|i| (i * 3) % T).collect();
    let ct = encrypt(&mut rng, &p, &pk, &m);

    let raw = sk.coeff_residues();
    assert_eq!((raw.len(), raw[0].len(), sk.k(), sk.n()), (3, N, 3, N));
    let rebuilt = RnsSecretKey::from_coeff_residues(&p, raw.to_vec()).expect("round trip");
    assert_eq!(*rebuilt.coeff_residues(), *raw);
    assert_eq!(decrypt(&p, &rebuilt, &ct), m, "rebuilt key (fresh NTT cache) decrypts");
    // 다시 만든 키로 relin key 를 만들어도 원래 키와 호환 (s_ntt 가 같은 값이라는 뜻).
    let rk = keygen_relin(&mut rng, &p, &rebuilt);
    let sq = relinearize(&p, &bfv::rns_bfv::ops::hom_mul(&p, &ct, &ct), &rk);
    assert_eq!(decrypt(&p, &sk, &sq), decrypt(&p, &rebuilt, &sq));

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
    let mid = next_level_params(&top);
    let low = next_level_params(&mid);
    let mut rng = ChaCha20Rng::from_seed([0x43; 32]);
    let (sk, pk) = keygen(&mut rng, &top);
    let m: Vec<u64> = (0..N as u64).map(|i| (i + 2) % T).collect();
    let ct = encrypt(&mut rng, &top, &pk, &m);
    let ct_mid = mod_switch(&top, &mid, &ct);
    let ct_low = mod_switch(&mid, &low, &ct_mid);

    let sk_mid = sk.at_level(&mid).unwrap();
    let sk_low = sk_mid.at_level(&low).unwrap();
    assert_eq!((sk_mid.k(), sk_low.k()), (2, 1));
    assert_eq!(decrypt(&mid, &sk_mid, &ct_mid), m);
    assert_eq!(decrypt(&low, &sk_low, &ct_low), m);
    // 두 level 을 한 번에, 같은 level 로도.
    assert_eq!(decrypt(&low, &sk.at_level(&low).unwrap(), &ct_low), m);
    assert_eq!(decrypt(&top, &sk.at_level(&top).unwrap(), &ct), m);
    // 잘라낸 NTT cache == 다시 NTT 한 것: 같은 계수로 새로 만든 키와 key-switching key 가 호환.
    let renewed = RnsSecretKey::from_coeff_residues(&mid, sk_mid.coeff_residues().to_vec()).unwrap();
    assert_eq!(*renewed.coeff_residues(), sk.coeff_residues()[..2]);
    let rk = keygen_relin(&mut rng, &mid, &renewed);
    let sq = relinearize(&mid, &bfv::rns_bfv::ops::hom_mul(&mid, &ct_mid, &ct_mid), &rk);
    assert_eq!(decrypt(&mid, &sk_mid, &sq), decrypt(&mid, &renewed, &sq));

    // 위로는 못 간다.
    assert_eq!(sk_low.at_level(&mid).err(), Some(Error::Level { what: "secret key", expected: 2, got: 1 }));
    // 다른 basis (같은 소수 수) / 다른 ψ / 다른 N.
    let mismatch = Some(Error::KeyMismatch("secret key was made for a different basis"));
    let other_primes = RnsBfvParams::new_auto_psi(N, vec![12289, 786433], T, UniformTernary, 1);
    assert_eq!(sk.at_level(&other_primes).err(), mismatch);
    let reordered = RnsBfvParams::new_auto_psi(N, vec![40961, 12289], T, UniformTernary, 1);
    assert_eq!(sk.at_level(&reordered).err(), mismatch);
    // 같은 소수, 다른 primitive root (ψ³ 도 primitive 2N-th root): NTT cache 를 그대로 쓰면 틀린 키가 된다.
    let psi3: Vec<u64> = mid
        .psis()
        .iter()
        .zip(mid.primes())
        .map(|(&psi, &q)| (psi as u128 * psi as u128 % q as u128 * psi as u128 % q as u128) as u64)
        .collect();
    let other_psi = RnsBfvParams::new(N, PRIMES[..2].to_vec(), psi3, T, UniformTernary, 1);
    assert_eq!(sk.at_level(&other_psi).err(), mismatch);
    let other_n = RnsBfvParams::new_auto_psi(N / 2, PRIMES[..2].to_vec(), T, UniformTernary, 1);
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
    let low = next_level_params(&top);
    let mut rng = ChaCha20Rng::from_seed([0x44; 32]);
    let (sk, pk) = keygen(&mut rng, &top);
    let m = vec![3u64; N];
    let ct = mod_switch(&top, &low, &encrypt(&mut rng, &top, &pk, &m));
    let old = bfv::rns_bfv::mod_switch::switch_sk(&sk, &top, &low);
    assert_eq!(*old.coeff_residues(), *sk.at_level(&low).unwrap().coeff_residues());
    assert_eq!(decrypt(&low, &old, &ct), m);
}

/// 비밀키 `Debug` 는 여전히 redacted, 평가 키 `Debug` 는 모양만.
#[test]
fn debug_output_is_bounded() {
    let p = RnsBfvParams::new_auto_psi(1024, vec![0x3FFFFFFFFC001, 0x3FFFFFFF000001], 2, UniformTernary, 21);
    let mut rng = ChaCha20Rng::from_seed([0x45; 32]);
    let (sk, _) = keygen(&mut rng, &p);
    assert_eq!(format!("{sk:?}"), "RnsSecretKey(<redacted>)");
    let rk = keygen_relin(&mut rng, &p, &sk);
    // 이전 derive 출력은 이 파라미터에서 ≈ 16 만 자 (residue 전체).
    let dbg = format!("{rk:?}");
    assert!(dbg.len() < 120, "{} chars: {dbg}", dbg.len());
    let gk = bfv::rns_bfv::galois::keygen_galois(&mut rng, &p, &sk, &[1, 2, 0]);
    assert!(format!("{gk:?}").len() < 500);
}
