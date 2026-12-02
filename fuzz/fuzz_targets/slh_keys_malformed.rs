//! 타입 API (`slh_dsa::keys`) 와 hazmat 검증의 **잘못된 입력 처리** — 길이가 틀린 키 / 시드 / opt_rand / ctx,
//! 일관되지 않은 직렬화 SK, 실패하는 RNG. panic 없이 문서화된 `Error` 가 나오고, 일관되지 않은 키로는 서명이
//! 절대 밖으로 나오지 않는다 (verify-before-release). 12 파라미터 셋 (서명이 실제로 도는 경로는 f 변종 6 셋).
//!
//! 입력: `set (1) ‖ op (1) ‖ 나머지`. `set % 12`, `op % 5`:
//!
//! - 0: 길이 — `SigningKey::from_bytes` / `VerifyingKey::from_bytes` / `hazmat::split_sk` 는 길이가 정확할 때만
//!   Ok, `from_seeds` 는 세 시드가 모두 N 일 때만 Ok (`InvalidLength`). 나머지 = `la lb lc ‖ bytes`.
//! - 1: 일관되지 않은 SK (f 변종) — 임의 `SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root` 를 `from_bytes` 로 읽어 서명:
//!   `PK.root` 가 시드에서 나온 값이면 Ok + 검증, 아니면 반드시 `FaultDetected`. 나머지 = `flag ‖ 4N ‖ msg`
//!   (`flag` bit 0 = `PK.root` 를 올바른 값으로 교체, bit 1 = 그 뒤 `flag ≫ 2` 번째 bit 를 뒤집음).
//! - 2: `sign_with_randomness` 의 오류 우선순위 — opt_rand 길이 ≠ N → `InvalidLength`, 아니면 ctx > 255 →
//!   `ContextTooLong`, 아니면 Ok (f 변종만 실제 서명). 나머지 = `rand_len ‖ ctx_len (2, LE) ‖ bytes`.
//! - 3: hazmat `slh_verify` / `slh_verify_internal` 에 임의 길이의 `PK.seed` / `PK.root` — 길이가 틀리면 false
//!   (panic 없음), true 는 정확히 정상 입력일 때뿐. 나머지 = `ls lr ‖ bytes`.
//! - 4: RNG — 실패하는 RNG 에 `try_generate` / `try_sign` 은 `Err(Rng)`; 정상 RNG (입력에서 seed) 의 hedged
//!   `sign` 은 같은 stream 의 첫 N bytes 를 opt_rand 로 준 `sign_with_randomness` 와 같다 (f 변종).
#![no_main]

#[macro_use]
#[path = "slh_common.rs"]
mod common;

use common::Cur;
use libfuzzer_sys::fuzz_target;
use rand_chacha::rand_core::{self, CryptoRng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use slh_dsa::hazmat;
use slh_dsa::params::SlhParam;
use slh_dsa::{Error, SigningKey, VerifyingKey};
use std::sync::OnceLock;

/// f 변종 (id < 6) 의 정상 (SK bytes, `b"fuzz"` / 빈 ctx 서명) — process 당 한 번.
static HONEST: [OnceLock<(Vec<u8>, Vec<u8>)>; 6] = [const { OnceLock::new() }; 6];

fn honest<P: SlhParam>(id: usize) -> (SigningKey<P>, &'static [u8]) {
    let (sk, sig) = HONEST[id].get_or_init(|| {
        let n = P::N;
        let sk = SigningKey::<P>::from_seeds(&vec![1; n], &vec![2; n], &vec![3; n]).unwrap();
        let sig = sk.sign_deterministic(b"fuzz", b"").unwrap();
        (sk.to_bytes().to_vec(), sig)
    });
    (SigningKey::<P>::from_bytes(sk).unwrap(), sig)
}

/// `try_fill_bytes` 가 실패하는 RNG (`fill_bytes` 는 panic — rand_core 관례).
struct BrokenRng;
impl RngCore for BrokenRng {
    fn next_u32(&mut self) -> u32 {
        panic!("broken rng")
    }
    fn next_u64(&mut self) -> u64 {
        panic!("broken rng")
    }
    fn fill_bytes(&mut self, _: &mut [u8]) {
        panic!("broken rng")
    }
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), rand_core::Error> {
        Err(core::num::NonZeroU32::new(rand_core::Error::CUSTOM_START).unwrap().into())
    }
}
impl CryptoRng for BrokenRng {}

fn run<P: SlhParam>(id: usize, op: u8, rest: &[u8]) {
    let name = common::SET_NAMES[id];
    let n = P::N;
    let fast = id < 6; // f 변종 — keygen / 서명을 실제로 돌려도 되는 셋
    match op % 5 {
        0 => {
            assert_eq!(SigningKey::<P>::from_bytes(rest).is_ok(), rest.len() == 4 * n, "{name}: SK length check");
            assert_eq!(VerifyingKey::<P>::from_bytes(rest).is_ok(), rest.len() == 2 * n, "{name}: PK length check");
            match hazmat::split_sk::<P>(rest) {
                Some(p) => {
                    assert_eq!(rest.len(), 4 * n);
                    assert_eq!([p.sk_seed, p.sk_prf, p.pk_seed, p.pk_root].concat(), rest, "{name}: split_sk");
                }
                None => assert_ne!(rest.len(), 4 * n, "{name}: split_sk rejected a 4N-byte key"),
            }
            if let Ok(vk) = VerifyingKey::<P>::from_bytes(rest) {
                assert_eq!(vk.as_bytes(), rest);
                // 임의 공개키 + 빈 서명 / 0 서명 → false.
                assert!(!vk.verify(b"m", b"", &[]));
            }
            if rest.len() >= 3 {
                let mut c = Cur::new(&rest[3..]);
                let lens = [rest[0] as usize % 40, rest[1] as usize % 40, rest[2] as usize % 40];
                let all_n = lens.iter().all(|&l| l == n);
                // s 변종의 Ok 경로는 keygen 이 느려 건너뛴다 (`slh_verify_arbitrary` 가 s 변종 keygen 을 한 번 돈다).
                if !all_n || fast {
                    let (a, b, d) = (c.vec(lens[0]), c.vec(lens[1]), c.vec(lens[2]));
                    match SigningKey::<P>::from_seeds(&a, &b, &d) {
                        Ok(sk) => {
                            assert!(all_n, "{name}: from_seeds accepted lengths {lens:?}");
                            let bytes = sk.to_bytes();
                            assert_eq!(bytes.len(), 4 * n);
                            assert_eq!(&bytes[..3 * n], [a, b, d].concat(), "{name}: SK layout");
                            assert_eq!(sk.verifying_key().as_bytes(), &bytes[2 * n..]);
                            assert_eq!(format!("{sk:?}"), "SigningKey(<redacted>)");
                        }
                        Err(e) => {
                            assert!(!all_n, "{name}: from_seeds rejected N-byte seeds");
                            assert_eq!(e, Error::InvalidLength);
                        }
                    }
                }
            }
        }
        1 => {
            if !fast || rest.is_empty() {
                return;
            }
            let flag = rest[0];
            let mut c = Cur::new(&rest[1..]);
            let mut sk_bytes = c.vec(4 * n);
            let msg = c.vec(rest.len().saturating_sub(1 + 4 * n).min(64));
            let good = SigningKey::<P>::from_seeds(&sk_bytes[..n], &sk_bytes[n..2 * n], &sk_bytes[2 * n..3 * n]).unwrap();
            let good_bytes = good.to_bytes();
            if flag & 1 == 1 {
                sk_bytes[3 * n..].copy_from_slice(&good_bytes[3 * n..]);
                if flag & 2 == 2 {
                    let bit = (flag >> 2) as usize % (8 * n);
                    sk_bytes[3 * n + bit / 8] ^= 1 << (bit % 8);
                }
            }
            let consistent = sk_bytes[..] == good_bytes[..];
            let sk = SigningKey::<P>::from_bytes(&sk_bytes).expect("4N bytes");
            match sk.sign_deterministic(&msg, b"ctx") {
                Ok(sig) => {
                    assert!(consistent, "{name}: a signature was released under an inconsistent PK.root");
                    assert!(sk.verifying_key().verify(&msg, b"ctx", &sig));
                    assert_eq!(sig, good.sign_deterministic(&msg, b"ctx").unwrap());
                }
                Err(e) => {
                    assert!(!consistent, "{name}: consistent key failed to sign ({e:?})");
                    assert_eq!(e, Error::FaultDetected);
                }
            }
        }
        2 => {
            if rest.len() < 3 {
                return;
            }
            let rand_len = rest[0] as usize % 40;
            let ctx_len = u16::from_le_bytes([rest[1], rest[2]]) as usize % 300;
            let will_sign = rand_len == n && ctx_len <= 255;
            if will_sign && !fast {
                return;
            }
            let mut c = Cur::new(&rest[3..]);
            let (opt_rand, ctx) = (c.vec(rand_len), c.vec(ctx_len));
            // s 변종은 오류 경로만 — 키는 길이만 맞는 임의 bytes 로 충분하다 (검사는 서명 계산 전).
            let sk = if fast { honest::<P>(id).0 } else { SigningKey::<P>::from_bytes(&c.vec(4 * n)).unwrap() };
            let res = sk.sign_with_randomness(b"fuzz", &ctx, &opt_rand);
            if rand_len != n {
                assert_eq!(res, Err(Error::InvalidLength), "{name}: opt_rand length {rand_len}");
            } else if ctx_len > 255 {
                assert_eq!(res, Err(Error::ContextTooLong), "{name}: ctx length {ctx_len}");
            } else {
                let sig = res.expect("honest key, valid lengths → must sign");
                let vk = sk.verifying_key();
                assert!(vk.verify(b"fuzz", &ctx, &sig), "{name}: honest signature rejected");
            }
            // 같은 ctx 를 검증 쪽에 주면: > 255 는 항상 false.
            if ctx_len > 255 && fast {
                let (sk, sig) = honest::<P>(id);
                assert!(!sk.verifying_key().verify(b"fuzz", &ctx, sig));
                assert_eq!(sk.verifying_key().verify_strict(b"fuzz", &ctx, sig), Err(Error::InvalidSignature));
            }
        }
        3 => {
            if rest.len() < 2 {
                return;
            }
            let (ls, lr) = (rest[0] as usize % 40, rest[1] as usize % 40);
            let mut c = Cur::new(&rest[2..]);
            // 서명: f 변종은 정상 서명 (키 조각이 정상 값이면 true 가 되는 유일한 경우), s 변종은 길이만 맞는 bytes.
            let (sig, honest_pk): (Vec<u8>, Option<Vec<u8>>) = if fast {
                let (sk, sig) = honest::<P>(id);
                (sig.to_vec(), Some(sk.verifying_key().as_bytes().to_vec()))
            } else {
                (c.vec(P::sig_bytes()), None)
            };
            let (mut pk_seed, mut pk_root) = (c.vec(ls), c.vec(lr));
            // bytes 가 없으면 (길이만 준 입력) 정상 키 조각을 길이에 맞춰 잘라 / 늘려 쓴다 — true 경로도 밟게.
            if rest.len() == 2 {
                if let Some(pk) = &honest_pk {
                    pk_seed = pk[..n].iter().copied().cycle().take(ls).collect();
                    pk_root = pk[n..].iter().copied().cycle().take(lr).collect();
                }
            }
            let ok = hazmat::slh_verify::<P::Hash, P>(b"fuzz", b"", &sig, &pk_seed, &pk_root);
            let is_honest = honest_pk.as_deref() == Some(&[pk_seed.clone(), pk_root.clone()].concat()[..]);
            assert_eq!(ok, is_honest, "{name}: hazmat slh_verify with |PK.seed| = {ls}, |PK.root| = {lr}");
            // internal 판: M' 을 직접 준다 (`0x00 ‖ |ctx| ‖ ctx ‖ M`).
            let ok = hazmat::slh_verify_internal::<P::Hash, P>(b"\x00\x00fuzz", &sig, &pk_seed, &pk_root);
            assert_eq!(ok, is_honest, "{name}: hazmat slh_verify_internal");
            assert_eq!(hazmat::pk_eq(&pk_seed, &pk_root), pk_seed == pk_root);
        }
        _ => {
            assert_eq!(SigningKey::<P>::try_generate(&mut BrokenRng).err(), Some(Error::Rng), "{name}: try_generate");
            if !fast {
                return;
            }
            let (sk, _) = honest::<P>(id);
            assert_eq!(sk.try_sign(&mut BrokenRng, rest, b""), Err(Error::Rng), "{name}: try_sign");
            let mut seed = [0u8; 32];
            Cur::new(rest).fill(&mut seed);
            let mut rng = ChaCha20Rng::from_seed(seed);
            let sig = if rest.len() % 2 == 0 { sk.sign(&mut rng, rest, b"rng") } else { sk.try_sign(&mut rng, rest, b"rng") }
                .expect("honest key → must sign");
            let mut opt_rand = vec![0u8; n];
            ChaCha20Rng::from_seed(seed).fill_bytes(&mut opt_rand);
            assert_eq!(
                sk.sign_with_randomness(rest, b"rng", &opt_rand).unwrap(),
                sig,
                "{name}: hedged signature ≠ sign_with_randomness with the RNG's first N bytes"
            );
            assert!(sk.verifying_key().verify(rest, b"rng", &sig));
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    with_set!(data[0] as usize % 12, run(data[1], &data[2..]));
});
