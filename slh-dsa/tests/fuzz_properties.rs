//! Track 1 Phase 12.1 — fuzz 성질 테스트 (stable, 결정적).
//!
//! plan 은 `cargo-fuzz` (libFuzzer, nightly) 였지만 이 환경에선 nightly / cargo-fuzz 설치가 막혀 있어,
//! 같은 성질을 **ChaCha 로 시드한 무작위 입력**으로 stable 테스트 스위트 안에서 검사한다. 재현 가능하고 CI 에서
//! 매번 돈다. 커버리지 유도 (coverage-guided) 탐색은 아님 — 그건 cargo-fuzz 를 붙일 때의 몫.
//!
//! 성질:
//! 1. 무작위 시드·메시지·ctx → keygen → hedged sign → verify(self) **반드시 true**.
//! 2. 서명의 임의 1 bit 뒤집기 / 메시지·ctx 1 bit 뒤집기 → verify **반드시 false**.
//! 3. 공격자 입력 (임의 길이 / 임의 바이트 서명, 공개키, ctx) → verify 는 **panic 없이 false**.
//!
//! 비용을 위해 SHA2-128f (가장 빠름) 와 SHAKE-128f 만 반복하고, 나머지 변종은 성질 1·2 를 1 회씩.

use rand_chacha::rand_core::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use slh_dsa::params::*;
use slh_dsa::{SigningKey, VerifyingKey};

fn random_bytes(rng: &mut ChaCha20Rng, max_len: usize) -> Vec<u8> {
    let len = (rng.next_u32() as usize) % (max_len + 1);
    let mut v = vec![0u8; len];
    rng.fill_bytes(&mut v);
    v
}

/// 성질 1 + 2 를 `iters` 회.
fn sign_verify_flip<P: SlhParam>(seed: u8, iters: usize) {
    let mut rng = ChaCha20Rng::from_seed([seed; 32]);
    for it in 0..iters {
        let sk = SigningKey::<P>::generate(&mut rng);
        let vk = sk.verifying_key();
        let msg = random_bytes(&mut rng, 300);
        let ctx = random_bytes(&mut rng, 255);
        let sig = sk.sign(&mut rng, &msg, &ctx).expect("ctx ≤ 255");
        assert!(vk.verify(&msg, &ctx, &sig), "self-verify failed at iteration {it}");

        // 서명 bit flip — 위치는 R / FORS / HT 어디든.
        for _ in 0..4 {
            let bit = (rng.next_u64() as usize) % (sig.len() * 8);
            let mut bad = sig.clone();
            bad[bit / 8] ^= 1 << (bit % 8);
            assert!(!vk.verify(&msg, &ctx, &bad), "flipped sig bit {bit} verified (it {it})");
        }
        // 메시지 / ctx flip.
        if !msg.is_empty() {
            let mut m2 = msg.clone();
            let bit = (rng.next_u64() as usize) % (m2.len() * 8);
            m2[bit / 8] ^= 1 << (bit % 8);
            assert!(!vk.verify(&m2, &ctx, &sig), "flipped msg bit verified (it {it})");
        }
        if !ctx.is_empty() {
            let mut c2 = ctx.clone();
            c2[0] ^= 0x80;
            assert!(!vk.verify(&msg, &c2, &sig), "flipped ctx verified (it {it})");
        }
        // 길이 ±1 / 0.
        assert!(!vk.verify(&msg, &ctx, &sig[..sig.len() - 1]));
        let mut longer = sig.clone();
        longer.push(0);
        assert!(!vk.verify(&msg, &ctx, &longer));
        assert!(!vk.verify(&msg, &ctx, &[]));
    }
}

#[test]
fn fuzz_sign_verify_sha2_128f() {
    sign_verify_flip::<SlhDsaSha2_128f>(1, 24);
}

#[test]
fn fuzz_sign_verify_shake_128f() {
    sign_verify_flip::<SlhDsaShake128f>(2, 6);
}

#[test]
fn fuzz_sign_verify_other_fast_variants_once() {
    sign_verify_flip::<SlhDsaSha2_192f>(3, 1);
    sign_verify_flip::<SlhDsaSha2_256f>(4, 1);
    sign_verify_flip::<SlhDsaShake192f>(5, 1);
    sign_verify_flip::<SlhDsaShake256f>(6, 1);
}

/// 성질 3: verify 는 공격자 입력에 대해 panic 하지 않는다 — 길이가 맞는 무작위 서명 포함.
#[test]
fn fuzz_verify_never_panics_on_arbitrary_input() {
    fn run<P: SlhParam>(seed: u8, iters: usize) {
        let mut rng = ChaCha20Rng::from_seed([seed; 32]);
        let honest = SigningKey::<P>::generate(&mut rng).verifying_key();
        let sig_len = P::sig_bytes();
        for _ in 0..iters {
            // 공개키: 정상 / 무작위 2N / 무작위 길이 (from_bytes 가 거부해야 함).
            let pk_bytes = random_bytes(&mut rng, 3 * P::N);
            match VerifyingKey::<P>::from_bytes(&pk_bytes) {
                Ok(vk) => assert_eq!(pk_bytes.len(), P::PK_BYTES, "{vk:?}"),
                Err(_) => assert_ne!(pk_bytes.len(), P::PK_BYTES),
            }
            let mut rand_pk = vec![0u8; P::PK_BYTES];
            rng.fill_bytes(&mut rand_pk);
            let rand_vk = VerifyingKey::<P>::from_bytes(&rand_pk).unwrap();

            // 서명: 정확한 길이의 무작위 바이트 (모든 내부 경로를 지남) / 무작위 길이.
            let mut sig = vec![0u8; sig_len];
            rng.fill_bytes(&mut sig);
            let msg = random_bytes(&mut rng, 64);
            let ctx = random_bytes(&mut rng, 300); // > 255 도 포함 → false
            assert!(!honest.verify(&msg, &ctx, &sig));
            assert!(!rand_vk.verify(&msg, &ctx, &sig));
            let short = random_bytes(&mut rng, 2 * P::N);
            assert!(!honest.verify(&msg, &ctx, &short));
        }
    }
    run::<SlhDsaSha2_128f>(7, 40);
    run::<SlhDsaShake128f>(8, 10);
    run::<SlhDsaSha2_256s>(9, 3);
}
