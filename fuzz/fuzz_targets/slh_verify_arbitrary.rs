//! SLH-DSA verify 는 공격자 입력 (공개키, 서명, 메시지, ctx 모두) 에 대해 panic 하지 않고 false 를 낸다.
//! 첫 바이트로 모드를 고른다. 모드 0 / 1 은 서명 길이가 항상 맞아 **깊은 검증 경로** (FORS / hypertree
//! 재계산) 까지 들어가고, 모드 2 / 3 은 길이 · ctx 검사 같은 얕은 거부 경로를 본다.
//!
//! 이전 판의 모드 1 은 17,088-byte 꼬리가 있어야 깊은 경로에 닿았는데 libFuzzer 기본 `max_len` 은 4096 이고,
//! 모드 2 는 `cut = min(len, 300)` 이라 서명이 비거나 ctx 가 255 를 넘어 항상 얕게 거부되었다 (audit SLH-6).
//! 모드 2 가 길이 맞는 서명을 만들 수 있게 `-max_len=20000` 으로 돌릴 것 (fuzz/README.md).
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

/// 정상 서명 XOR (`mask` 를 순환 반복) — 길이는 항상 맞다. `mask` 가 비면 정상 서명 그대로.
fn masked_signature(sig: &[u8], mask: &[u8]) -> Vec<u8> {
    let mut s = sig.to_vec();
    if !mask.is_empty() {
        for (b, m) in s.iter_mut().zip(mask.iter().cycle()) {
            *b ^= m;
        }
    }
    s
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else { return };
    let (vk, sig) = honest();
    match mode % 4 {
        // 정상 키 · 정상 메시지, 정상 서명의 흩어진 위치를 입력으로 XOR (길이 유지) → 원본과 같을 때만 true.
        0 => {
            let mut s = sig.clone();
            for (i, b) in rest.iter().enumerate().take(s.len()) {
                let len = s.len();
                s[(i * 977) % len] ^= b;
            }
            let ok = vk.verify(b"fuzz", b"", &s);
            assert_eq!(ok, s == *sig, "modified signature verified");
        }
        // 임의 공개키 / ctx / 메시지 + 길이 맞는 서명 (정상 서명 XOR 순환 mask) — 깊은 검증 경로.
        // 레이아웃: pk (32) ‖ ctx_len (1) ‖ ctx ‖ 나머지를 반으로 나눠 msg ‖ mask.
        1 => {
            if rest.len() < P::PK_BYTES + 1 {
                return;
            }
            let (pk, tail) = rest.split_at(P::PK_BYTES);
            let rvk = VerifyingKey::<P>::from_bytes(pk).expect("length is PK_BYTES");
            let ctx_len = (tail[0] as usize).min(tail.len() - 1);
            let (ctx, tail) = tail[1..].split_at(ctx_len);
            let (msg, mask) = tail.split_at(tail.len() / 2);
            let s = masked_signature(sig, mask);
            let ok = rvk.verify(msg, ctx, &s);
            // true 가 될 수 있는 것은 입력이 정확히 정상 (키, 메시지, ctx, 서명) 일 때뿐.
            let honest_input = rvk == *vk && msg == b"fuzz" && ctx.is_empty() && s == *sig;
            assert_eq!(ok, honest_input, "forgery accepted (or honest input rejected)");
        }
        // 임의 ctx (≤ 255) + 임의 길이 서명 — 길이 검사. 첫 바이트가 ctx / 서명 경계를 고른다
        // (입력이 17,088 + ctx bytes 면 길이 맞는 임의 서명 → 깊은 경로; `-max_len=20000` 필요).
        2 => {
            let Some(&sel) = rest.first() else { return };
            let cut = sel as usize % (rest.len() + 1);
            let (ctx, s) = rest.split_at(cut);
            let ok = vk.verify(b"fuzz", ctx, s);
            assert!(!ok || (ctx.is_empty() && s == &sig[..]), "arbitrary signature verified");
        }
        // ctx > 255 bytes 는 서명이 정상이어도 거부.
        _ => {
            let mut ctx = rest.to_vec();
            ctx.resize(rest.len().max(256), 0xA5);
            assert!(!vk.verify(b"fuzz", &ctx, sig), "context longer than 255 bytes accepted");
        }
    }
});
