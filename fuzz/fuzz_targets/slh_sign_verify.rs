//! 임의 시드·opt_rand·메시지·ctx → 서명은 반드시 검증되고 (verify-before-release 가 Err 를 내면 안 됨),
//! 입력에서 고른 1 bit 를 뒤집으면 반드시 거부된다. 서명 1 회 ≈ 9 ms 라 exec/s 는 낮다.
#![no_main]

use libfuzzer_sys::fuzz_target;
use slh_dsa::params::SlhDsaSha2_128f;
use slh_dsa::SigningKey;

fuzz_target!(|data: &[u8]| {
    if data.len() < 64 + 2 {
        return;
    }
    let (seeds, rest) = data.split_at(48);
    let (opt_rand, rest) = rest.split_at(16);
    let (flip, rest) = rest.split_at(2);
    let ctx_len = (rest.first().copied().unwrap_or(0) as usize).min(rest.len());
    let (ctx, msg) = rest.split_at(ctx_len);
    let sk = SigningKey::<SlhDsaSha2_128f>::from_seeds(&seeds[..16], &seeds[16..32], &seeds[32..]).unwrap();
    let sig = sk.sign_with_randomness(msg, ctx, opt_rand).expect("ctx ≤ 255, honest key → must sign");
    let vk = sk.verifying_key();
    assert!(vk.verify(msg, ctx, &sig));
    let bit = u16::from_le_bytes([flip[0], flip[1]]) as usize % (sig.len() * 8);
    let mut bad = sig;
    bad[bit / 8] ^= 1 << (bit % 8);
    assert!(!vk.verify(msg, ctx, &bad), "bit {bit} flip verified");
});
