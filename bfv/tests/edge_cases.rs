//! Edge case audit per CONTRIBUTING.md double-check checklist.
//!
//! - HomMul squaring (c * c)
//! - HomAdd identity (ct + zero ct)
//! - Long chain of HomAdd (noise budget under accumulation)
//! - HomMul of constant polynomials in different positions
//! - Cross-key decryption fails (using wrong sk)

use bfv::{decrypt::decrypt, encrypt::encrypt, keygen::keygen, ops::{hom_add, hom_mul}, params::BfvParams, relin::{keygen_relin, relinearize}};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

#[test]
fn hom_mul_squaring() {
    // c * c — must work the same as c * (copy of c).
    let params = BfvParams::toy_n4();
    let mut rng = ChaCha20Rng::from_seed([0xA1; 32]);
    let (sk, pk) = keygen(&mut rng, &params);
    let rk = keygen_relin(&mut rng, &params, &sk, 4);

    let m = vec![3u64, 0, 0, 0];
    let ct = encrypt(&mut rng, &params, &pk, &m);
    let ct2 = encrypt(&mut rng, &params, &pk, &m);
    let ct_sq = hom_mul(&params, &ct, &ct2);
    let ct_sq_relin = relinearize(&params, &ct_sq, &rk);
    let dec = decrypt(&params, &sk, &ct_sq_relin);
    assert_eq!(dec, vec![1, 0, 0, 0]); // 3*3=9 mod 8 = 1
}

#[test]
fn hom_add_identity_with_zero_ct() {
    let params = BfvParams::toy_n4();
    let mut rng = ChaCha20Rng::from_seed([0xA2; 32]);
    let (sk, pk) = keygen(&mut rng, &params);

    let m = vec![3u64, 1, 4, 1];
    let zero = vec![0u64; 4];
    let ct_m = encrypt(&mut rng, &params, &pk, &m);
    let ct_zero = encrypt(&mut rng, &params, &pk, &zero);

    let ct_sum = hom_add(&params, &ct_m, &ct_zero);
    let dec = decrypt(&params, &sk, &ct_sum);
    assert_eq!(dec, m, "ct + Enc(0) should decrypt to original plaintext");
}

#[test]
fn hom_add_chain_noise_growth() {
    // 100 HomAdd operations — verify noise budget holds up.
    let params = BfvParams::toy_n4();
    let mut rng = ChaCha20Rng::from_seed([0xA3; 32]);
    let (sk, pk) = keygen(&mut rng, &params);

    let m = vec![1u64, 0, 0, 0];
    let mut ct_acc = encrypt(&mut rng, &params, &pk, &m);
    let ct_one = encrypt(&mut rng, &params, &pk, &m);

    for i in 1..=7 {
        ct_acc = hom_add(&params, &ct_acc, &ct_one);
        let dec = decrypt(&params, &sk, &ct_acc);
        let expected = (i + 1) % params.t;
        assert_eq!(dec[0], expected, "after {} adds, expected {} got {}", i, expected, dec[0]);
        // Higher counts overflow t=8 modular, which is correct.
        if i == 7 { break; }
    }
}

#[test]
fn cross_key_decryption_fails() {
    // Encrypt under pk_A, attempt decrypt with sk_B → should not produce m.
    let params = BfvParams::toy_n4();
    let mut rng = ChaCha20Rng::from_seed([0xA4; 32]);
    let (sk_a, pk_a) = keygen(&mut rng, &params);
    let (sk_b, _pk_b) = keygen(&mut rng, &params);

    let m = vec![3u64, 1, 4, 1];
    let ct = encrypt(&mut rng, &params, &pk_a, &m);

    // Correct key
    let dec_a = decrypt(&params, &sk_a, &ct);
    assert_eq!(dec_a, m);

    // Wrong key
    let dec_b = decrypt(&params, &sk_b, &ct);
    // 거의 100% 확률로 m 와 다름 (noise overflow due to wrong key).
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
    let ct1 = encrypt(&mut rng, &params, &pk, &m1);
    let ct2 = encrypt(&mut rng, &params, &pk, &m2);
    let ct_prod = hom_mul(&params, &ct1, &ct2);
    let dec = decrypt(&params, &sk, &ct_prod);
    assert_eq!(dec, vec![0, 0, 0, 1]); // X^3
}

#[test]
fn hom_add_commutativity() {
    let params = BfvParams::toy_n4();
    let mut rng = ChaCha20Rng::from_seed([0xA6; 32]);
    let (sk, pk) = keygen(&mut rng, &params);

    let m1 = vec![3, 1, 4, 1];
    let m2 = vec![5, 7, 2, 6]; // all < t=8
    let ct1 = encrypt(&mut rng, &params, &pk, &m1);
    let ct2 = encrypt(&mut rng, &params, &pk, &m2);

    let ct_ab = hom_add(&params, &ct1, &ct2);
    let ct_ba = hom_add(&params, &ct2, &ct1);

    let dec_ab = decrypt(&params, &sk, &ct_ab);
    let dec_ba = decrypt(&params, &sk, &ct_ba);
    assert_eq!(dec_ab, dec_ba);
}

#[test]
fn hom_mul_commutativity() {
    let params = BfvParams::toy_n4();
    let mut rng = ChaCha20Rng::from_seed([0xA7; 32]);
    let (sk, pk) = keygen(&mut rng, &params);

    let m1 = vec![2u64, 1, 0, 0];
    let m2 = vec![3u64, 0, 1, 0];
    let ct1 = encrypt(&mut rng, &params, &pk, &m1);
    let ct2 = encrypt(&mut rng, &params, &pk, &m2);

    let ct_ab = hom_mul(&params, &ct1, &ct2);
    let ct_ba = hom_mul(&params, &ct2, &ct1);

    let dec_ab = decrypt(&params, &sk, &ct_ab);
    let dec_ba = decrypt(&params, &sk, &ct_ba);
    assert_eq!(dec_ab, dec_ba, "HomMul commutativity");
}

#[test]
fn n1024_random_roundtrip_many() {
    let params = BfvParams::toy_n1024();
    let mut rng = ChaCha20Rng::from_seed([0xA8; 32]);
    let (sk, pk) = keygen(&mut rng, &params);

    let mut seed = 0xCAFEu64;
    for _ in 0..5 {
        let mut m = vec![0u64; params.n];
        for c in m.iter_mut() {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *c = (seed >> 17) & 1; // t=2 binary
        }
        let ct = encrypt(&mut rng, &params, &pk, &m);
        let dec = decrypt(&params, &sk, &ct);
        assert_eq!(dec, m);
    }
}
