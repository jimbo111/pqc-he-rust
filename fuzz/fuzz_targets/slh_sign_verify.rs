//! 임의 시드·opt_rand·메시지·ctx → 서명은 반드시 검증되고 (verify-before-release 가 Err 를 내면 안 됨),
//! 입력에서 고른 1 bit 를 뒤집거나 메시지 / ctx 를 바꾸면 반드시 거부된다 — **f 변종 6 셋**
//! (SHA2-128f/192f/256f, SHAKE-128f/192f/256f; s 변종 서명은 fuzz 하기엔 느려 `slh_verify_arbitrary` 가 맡는다).
//!
//! 입력: `set (1) ‖ SK.seed (N) ‖ SK.prf (N) ‖ PK.seed (N) ‖ opt_rand (N) ‖ flip (3, LE) ‖ extra (1) ‖
//! ctx_len (1) ‖ ctx ‖ msg`. `set % 6` = 파라미터 셋 (`slh_common.rs` 표).
//!
//! 2026-12 변경: 이전 판은 SHA2-128f 고정에 `seeds (48) ‖ opt_rand (16) ‖ flip (2) ‖ ctx_len ‖ …` 였다 —
//! 앞에 `set` byte, flip 이 3 bytes (256f 서명은 398,848 bit), `extra` byte 가 생겼다. 이전 corpus 는 버릴 것.
#![no_main]

#[macro_use]
#[path = "slh_common.rs"]
mod common;

use libfuzzer_sys::fuzz_target;
use slh_dsa::hazmat;
use slh_dsa::params::SlhParam;
use slh_dsa::SigningKey;

fn run<P: SlhParam>(id: usize, data: &[u8]) {
    let n = P::N;
    let name = common::SET_NAMES[id];
    if data.len() < 4 * n + 5 {
        return;
    }
    let (seeds, rest) = data.split_at(3 * n);
    let (opt_rand, rest) = rest.split_at(n);
    let (flip, rest) = rest.split_at(3);
    let (extra, rest) = (rest[0], &rest[1..]);
    let ctx_len = (rest[0] as usize).min(rest.len() - 1);
    let (ctx, msg) = rest[1..].split_at(ctx_len);

    let sk = SigningKey::<P>::from_seeds(&seeds[..n], &seeds[n..2 * n], &seeds[2 * n..]).unwrap();
    let sig = sk.sign_with_randomness(msg, ctx, opt_rand).expect("ctx ≤ 255, honest key → must sign");
    assert_eq!(sig.len(), P::sig_bytes(), "{name}: signature length");
    let vk = sk.verifying_key();
    assert!(vk.verify(msg, ctx, &sig), "{name}: honest signature rejected");
    assert_eq!(vk.verify_strict(msg, ctx, &sig), Ok(()), "{name}: verify_strict rejected honest signature");

    // 직렬화 왕복 + 저수준 (hazmat) 층과의 일치.
    let sk_bytes = sk.to_bytes();
    let parts = hazmat::split_sk::<P>(&sk_bytes).expect("SK_BYTES");
    assert_eq!(parts.sk_seed, &seeds[..n]);
    assert_eq!([parts.pk_seed, parts.pk_root].concat(), vk.as_bytes(), "{name}: SK / PK layout");
    assert!(
        hazmat::slh_verify::<P::Hash, P>(msg, ctx, &sig, parts.pk_seed, parts.pk_root),
        "{name}: hazmat verify rejected typed-API signature"
    );
    // 4 번에 1 번: 저수준 서명을 한 번 더 만들어 byte 단위 비교 — 서명이 결정적이고 (batched 경로에 호출 간
    // 상태가 남지 않음), verify-before-release 가 서명을 바꾸지 않음을 본다. 서명 비용이 2 배라 가끔만.
    if extra % 4 == 0 {
        let again = hazmat::slh_sign::<P::Hash, P>(
            msg,
            ctx,
            parts.sk_seed,
            parts.sk_prf,
            parts.pk_seed,
            parts.pk_root,
            Some(opt_rand),
        )
        .expect("ctx ≤ 255");
        assert_eq!(again, sig, "{name}: typed-API signature ≠ hazmat signature (non-deterministic?)");
    }

    // 1 bit flip → 거부.
    let bit = u32::from_le_bytes([flip[0], flip[1], flip[2], 0]) as usize % (sig.len() * 8);
    let mut bad = sig.clone();
    bad[bit / 8] ^= 1 << (bit % 8);
    assert!(!vk.verify(msg, ctx, &bad), "{name}: bit {bit} flip verified");
    // 다른 메시지 / 다른 ctx → 거부.
    let mut msg2 = msg.to_vec();
    msg2.push(extra);
    assert!(!vk.verify(&msg2, ctx, &sig), "{name}: signature verified for a longer message");
    if ctx.len() < 255 {
        let mut ctx2 = ctx.to_vec();
        ctx2.push(extra);
        assert!(!vk.verify(msg, &ctx2, &sig), "{name}: signature verified under a different context");
    }
    // ctx 와 msg 의 경계를 옮긴 것 (M' 의 길이 prefix 가 막아야 한다).
    if !ctx.is_empty() {
        let moved_msg = [&ctx[ctx.len() - 1..], msg].concat();
        assert!(!vk.verify(&moved_msg, &ctx[..ctx.len() - 1], &sig), "{name}: ctx / msg boundary is malleable");
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&set, rest)) = data.split_first() else { return };
    with_set!(set as usize % 6, run(rest));
});
