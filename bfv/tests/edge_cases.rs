//! Edge case audit per CONTRIBUTING.md double-check checklist.
//!
//! - HomMul squaring (c * c)
//! - HomAdd identity (ct + zero ct)
//! - Long chain of HomAdd (noise budget under accumulation)
//! - HomMul of constant polynomials in different positions
//! - Cross-key decryption fails (using wrong sk)

use bfv::{decrypt::try_decrypt, encrypt::try_encrypt, keygen::keygen, ops::{try_hom_add, try_hom_mul}, params::BfvParams, relin::{try_keygen_relin, try_relinearize}};
use cross_test_harness::Lcg64;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

#[test]
fn hom_mul_squaring() {
    // c * c — must work the same as c * (copy of c).
    let params = BfvParams::toy_n4();
    let mut rng = ChaCha20Rng::from_seed([0xA1; 32]);
    let (sk, pk) = keygen(&mut rng, &params);
    let rk = try_keygen_relin(&mut rng, &params, &sk, 4).unwrap();

    let m = vec![3u64, 0, 0, 0];
    let ct = try_encrypt(&mut rng, &params, &pk, &m).unwrap();
    let ct2 = try_encrypt(&mut rng, &params, &pk, &m).unwrap();
    let ct_sq = try_hom_mul(&params, &ct, &ct2).unwrap();
    let ct_sq_relin = try_relinearize(&params, &ct_sq, &rk).unwrap();
    let dec = try_decrypt(&params, &sk, &ct_sq_relin).unwrap();
    assert_eq!(dec, vec![1, 0, 0, 0]); // 3*3=9 mod 8 = 1
}

#[test]
fn hom_add_identity_with_zero_ct() {
    let params = BfvParams::toy_n4();
    let mut rng = ChaCha20Rng::from_seed([0xA2; 32]);
    let (sk, pk) = keygen(&mut rng, &params);

    let m = vec![3u64, 1, 4, 1];
    let zero = vec![0u64; 4];
    let ct_m = try_encrypt(&mut rng, &params, &pk, &m).unwrap();
    let ct_zero = try_encrypt(&mut rng, &params, &pk, &zero).unwrap();

    let ct_sum = try_hom_add(&params, &ct_m, &ct_zero).unwrap();
    let dec = try_decrypt(&params, &sk, &ct_sum).unwrap();
    assert_eq!(dec, m, "ct + Enc(0) should decrypt to original plaintext");
}

#[test]
fn hom_add_chain_noise_growth() {
    // 7 회 연속 HomAdd (t=8 → 1+7 = 8 ≡ 0 으로 한 바퀴 wrap) — noise 누적이 복호화를 깨지 않는지.
    let params = BfvParams::toy_n4();
    let mut rng = ChaCha20Rng::from_seed([0xA3; 32]);
    let (sk, pk) = keygen(&mut rng, &params);

    let m = vec![1u64, 0, 0, 0];
    let mut ct_acc = try_encrypt(&mut rng, &params, &pk, &m).unwrap();
    let ct_one = try_encrypt(&mut rng, &params, &pk, &m).unwrap();

    for i in 1..=7 {
        ct_acc = try_hom_add(&params, &ct_acc, &ct_one).unwrap();
        let dec = try_decrypt(&params, &sk, &ct_acc).unwrap();
        let expected = (i + 1) % params.t();
        assert_eq!(dec[0], expected, "after {} adds, expected {} got {}", i, expected, dec[0]);
    }
}

#[test]
fn cross_key_decryption_fails() {
    // Encrypt under pk_A, attempt decrypt with sk_B → should not produce m.
    // n=1024, t=2: 잘못된 키 복호화가 우연히 m 과 일치할 확률 ≈ 2^-1024.
    // (이전 n=4, t=8 은 8^-4 = 1/4096 로 seed 를 바꾸면 flaky 할 수 있었음 — REVIEW R-24.)
    let params = BfvParams::toy_n1024();
    let mut rng = ChaCha20Rng::from_seed([0xA4; 32]);
    let (sk_a, pk_a) = keygen(&mut rng, &params);
    let (sk_b, _pk_b) = keygen(&mut rng, &params);

    let m: Vec<u64> = (0..params.n() as u64).map(|i| (i * 7 + 3) % params.t()).collect();
    let ct = try_encrypt(&mut rng, &params, &pk_a, &m).unwrap();

    // Correct key
    let dec_a = try_decrypt(&params, &sk_a, &ct).unwrap();
    assert_eq!(dec_a, m);

    // Wrong key
    let dec_b = try_decrypt(&params, &sk_b, &ct).unwrap();
    assert_ne!(dec_b, m, "wrong sk should not decrypt to original (would be a key-binding bug)");
}

#[test]
fn hom_mul_constant_at_different_positions() {
    // Verify mul by polynomials of degree > 0 (not just constant).
    let params = BfvParams::toy_n4();
    let mut rng = ChaCha20Rng::from_seed([0xA5; 32]);
    let (sk, pk) = keygen(&mut rng, &params);

    // X^2 * X = X^3
    let m1 = vec![0u64, 0, 1, 0];
    let m2 = vec![0u64, 1, 0, 0];
    let ct1 = try_encrypt(&mut rng, &params, &pk, &m1).unwrap();
    let ct2 = try_encrypt(&mut rng, &params, &pk, &m2).unwrap();
    let ct_prod = try_hom_mul(&params, &ct1, &ct2).unwrap();
    let dec = try_decrypt(&params, &sk, &ct_prod).unwrap();
    assert_eq!(dec, vec![0, 0, 0, 1]); // X^3
}

#[test]
fn hom_add_commutativity() {
    let params = BfvParams::toy_n4();
    let mut rng = ChaCha20Rng::from_seed([0xA6; 32]);
    let (sk, pk) = keygen(&mut rng, &params);

    let m1 = vec![3, 1, 4, 1];
    let m2 = vec![5, 7, 2, 6]; // all < t=8
    let ct1 = try_encrypt(&mut rng, &params, &pk, &m1).unwrap();
    let ct2 = try_encrypt(&mut rng, &params, &pk, &m2).unwrap();

    let ct_ab = try_hom_add(&params, &ct1, &ct2).unwrap();
    let ct_ba = try_hom_add(&params, &ct2, &ct1).unwrap();

    let dec_ab = try_decrypt(&params, &sk, &ct_ab).unwrap();
    let dec_ba = try_decrypt(&params, &sk, &ct_ba).unwrap();
    assert_eq!(dec_ab, dec_ba);
}

#[test]
fn hom_mul_commutativity() {
    let params = BfvParams::toy_n4();
    let mut rng = ChaCha20Rng::from_seed([0xA7; 32]);
    let (sk, pk) = keygen(&mut rng, &params);

    let m1 = vec![2u64, 1, 0, 0];
    let m2 = vec![3u64, 0, 1, 0];
    let ct1 = try_encrypt(&mut rng, &params, &pk, &m1).unwrap();
    let ct2 = try_encrypt(&mut rng, &params, &pk, &m2).unwrap();

    let ct_ab = try_hom_mul(&params, &ct1, &ct2).unwrap();
    let ct_ba = try_hom_mul(&params, &ct2, &ct1).unwrap();

    let dec_ab = try_decrypt(&params, &sk, &ct_ab).unwrap();
    let dec_ba = try_decrypt(&params, &sk, &ct_ba).unwrap();
    assert_eq!(dec_ab, dec_ba, "HomMul commutativity");
}

#[test]
fn n1024_random_roundtrip_many() {
    let params = BfvParams::toy_n1024();
    let mut rng = ChaCha20Rng::from_seed([0xA8; 32]);
    let (sk, pk) = keygen(&mut rng, &params);

    let mut lcg = Lcg64::new(0xCAFE);
    for _ in 0..5 {
        let m = lcg.vec_below(params.n(), 2); // t=2 binary
        let ct = try_encrypt(&mut rng, &params, &pk, &m).unwrap();
        let dec = try_decrypt(&params, &sk, &ct).unwrap();
        assert_eq!(dec, m);
    }
}
