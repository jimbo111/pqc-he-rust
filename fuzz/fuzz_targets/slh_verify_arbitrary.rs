//! SLH-DSA verify 는 공격자 입력 (공개키, 서명, 메시지, ctx 모두) 에 대해 panic 하지 않고 false 를 낸다.
//! 정상 키의 정상 서명 근처 (길이 맞음) 를 많이 시도하도록 첫 바이트로 모드를 고른다.
#![no_main]

use libfuzzer_sys::fuzz_target;
use slh_dsa::params::{SlhDsaSha2_128f, SlhParam};
use slh_dsa::{SigningKey, VerifyingKey};
use std::sync::OnceLock;

type P = SlhDsaSha2_128f;

fn honest() -> &'static (VerifyingKey<P>, Vec<u8>) {
    static H: OnceLock<(VerifyingKey<P>, Vec<u8>)> = OnceLock::new();
    H.get_or_init(|| {
        let sk = SigningKey::<P>::from_seeds(&[1; 16], &[2; 16], &[3; 16]).unwrap();
        let sig = sk.sign_deterministic(b"fuzz", b"").unwrap();
        (sk.verifying_key(), sig)
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else { return };
    let (vk, sig) = honest();
    match mode % 3 {
        // 정상 서명을 입력으로 XOR 변형 (길이 유지) → 정상 메시지로는 원본과 같을 때만 true.
        0 => {
            let mut s = sig.clone();
            for (i, b) in rest.iter().enumerate().take(s.len()) {
                let len = s.len();
                s[(i * 977) % len] ^= b;
            }
            let ok = vk.verify(b"fuzz", b"", &s);
            assert_eq!(ok, s == *sig, "modified signature verified");
        }
        // 임의 공개키 / 서명 / 메시지 / ctx — panic 만 없으면 됨.
        1 => {
            let pk_len = P::PK_BYTES.min(rest.len());
            if let Ok(rvk) = VerifyingKey::<P>::from_bytes(&rest[..pk_len]) {
                let tail = &rest[pk_len..];
                let cut = tail.len() / 2;
                let _ = rvk.verify(&tail[..cut.min(8)], &tail[cut.min(8)..cut], &tail[cut..]);
            }
        }
        // 임의 길이 서명 + 임의 ctx (> 255 포함).
        _ => {
            let cut = rest.len().min(300);
            assert!(!vk.verify(b"fuzz", &rest[..cut], &rest[cut..]) || rest[cut..] == sig[..]);
        }
    }
});
