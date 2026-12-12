//! Keys are bound to the parameters they were made for: the modulus **and** the NTT root ψ.
//!
//! NTT-domain key material only means something relative to the NTT table (ψ) it was produced with.
//! A key made under the same primes but another ψ, or (single-prime) under another `q` of the same
//! size, used to pass validation and give silently wrong results.

mod common;

use bfv::error::Error;
use bfv::rns_bfv::{
    encrypt::try_encrypt,
    galois::{try_apply_galois, try_keygen_galois},
    keygen::keygen,
    ops::try_hom_mul,
    params::RnsBfvParams,
    relin::{try_keygen_relin, try_relinearize, KeySwitchKey},
};
use bfv::{BfvParams, SecretDist};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

use common::{SMALL_N as N, SMALL_PRIMES as PRIMES, SMALL_T as T};

/// `psi^3 mod q` — another primitive 2N-th root (3 is coprime to 2N).
fn other_root(psi: u64, q: u64) -> u64 {
    let (psi, q) = (u128::from(psi), u128::from(q));
    (psi * psi % q * psi % q) as u64
}

#[test]
fn key_switching_key_is_bound_to_psi() {
    let a = common::small_rns_params();
    let mut psis = a.psis().to_vec();
    psis[0] = other_root(psis[0], PRIMES[0]);
    let b = RnsBfvParams::try_new(N, PRIMES.to_vec(), psis, T, SecretDist::UniformTernary, 1).unwrap();
    assert_eq!((a.primes(), a.special_prime()), (b.primes(), b.special_prime()));

    let mut rng = ChaCha20Rng::from_seed([0x51; 32]);
    let (sk_a, _) = keygen(&mut rng, &a);
    let rk_a = try_keygen_relin(&mut rng, &a, &sk_a).unwrap();
    let gk_a = try_keygen_galois(&mut rng, &a, &sk_a, &[1]).unwrap();
    assert!(rk_a.validate(&a).is_ok());

    let mismatch = |r: Result<(), Error>| matches!(r, Err(Error::KeyMismatch(_)));
    assert!(mismatch(rk_a.validate(&b)), "relin key made under another psi must not validate");

    let (_, pk_b) = keygen(&mut rng, &b);
    let ct = try_encrypt(&mut rng, &b, &pk_b, &common::plaintext(N, T, 1)).unwrap();
    let ct3 = try_hom_mul(&b, &ct, &ct).unwrap();
    assert!(mismatch(try_relinearize(&b, &ct3, &rk_a).map(|_| ())));
    let elt = gk_a.elements()[0];
    assert!(mismatch(try_apply_galois(&b, &ct, elt, &gk_a).map(|_| ())));

    // Lower levels of the key's own chain keep working (psi prefix).
    let low = bfv::rns_bfv::mod_switch::try_next_level_params(&a).unwrap();
    assert!(rk_a.validate(&low).is_ok());

    // Parts exported under `a` re-import under `a`; the same parts under `b` are a different key and
    // only `b` accepts the result.
    let parts: Vec<_> = rk_a.keys().to_vec();
    let again = KeySwitchKey::try_from_parts(&b, parts).unwrap();
    assert!(mismatch(again.validate(&a)));
}

#[test]
fn single_prime_keys_are_bound_to_modulus_and_psi() {
    let u = SecretDist::UniformTernary;
    let (q1, q2) = (40961u64, 65537u64);
    let p1 = BfvParams::try_new_auto_psi(N, q1, T, u, 1).unwrap();
    let p2 = BfvParams::try_new_auto_psi(N, q2, T, u, 1).unwrap();
    let psi1 = lattice_math::primes::find_primitive_2n_root(N, q1);
    let p1_other_root = BfvParams::try_new(N, q1, T, other_root(psi1, q1), u, 1).unwrap();

    let mut rng = ChaCha20Rng::from_seed([0x52; 32]);
    let (sk1, pk1) = bfv::keygen(&mut rng, &p1);
    let rk1 = bfv::relin::try_keygen_relin(&mut rng, &p1, &sk1, 8).unwrap();
    let m = common::plaintext(N, T, 2);
    assert_eq!(bfv::decrypt::try_decrypt(&p1, &sk1, &bfv::encrypt::try_encrypt(&mut rng, &p1, &pk1, &m).unwrap()).unwrap(), m);
    assert!(rk1.validate(&p1).is_ok());

    for (name, other) in [("another q", &p2), ("another psi", &p1_other_root)] {
        let (_, pk) = bfv::keygen(&mut rng, other);
        let ct = bfv::encrypt::try_encrypt(&mut rng, other, &pk, &m).unwrap();
        assert!(
            matches!(bfv::decrypt::try_decrypt(other, &sk1, &ct), Err(Error::KeyMismatch(_))),
            "{name}: secret key accepted by foreign params"
        );
        assert!(matches!(bfv::decrypt::try_invariant_noise_budget(other, &sk1, &ct), Err(Error::KeyMismatch(_))), "{name}");
        assert!(matches!(bfv::relin::try_keygen_relin(&mut rng, other, &sk1, 8), Err(Error::KeyMismatch(_))), "{name}");
        assert!(matches!(rk1.validate(other), Err(Error::KeyMismatch(_))), "{name}: relin key accepted by foreign params");
        let ct3 = bfv::ops::try_hom_mul(other, &ct, &ct).unwrap();
        assert!(matches!(bfv::relin::try_relinearize(other, &ct3, &rk1), Err(Error::KeyMismatch(_))), "{name}: relinearize");
    }
}
