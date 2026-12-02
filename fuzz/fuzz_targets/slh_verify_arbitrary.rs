//! SLH-DSA verify 는 공격자 입력 (공개키, 서명, 메시지, ctx 모두) 에 대해 panic 하지 않고 false 를 낸다 —
//! FIPS 205 의 **12 파라미터 셋 전부** (s 변종 포함: 검증은 싸다).
//!
//! 입력: `set (1) ‖ mode (1) ‖ 나머지`. `set % 12` = 파라미터 셋 (`slh_common.rs` 표), `mode % 5`:
//! 모드 0 / 1 / 4 는 서명 길이가 항상 맞아 **깊은 검증 경로** (FORS / hypertree 재계산) 까지 들어가고,
//! 모드 2 / 3 은 길이 · ctx 검사 같은 얕은 거부 경로를 본다 (모드 2 는 입력이 서명 길이와 같으면 깊은 경로).
//!
//! 2026-12 변경: 이전 판은 `mode (1) ‖ 나머지` 에 SHA2-128f 고정이었다 — 앞에 `set` byte 가 생겼고 모드 4
//! (구조 인식 변형) 가 추가되었다. 이전 corpus 는 버릴 것 (dir/fuzz-campaign-2026-12.md).
//!
//! 정상 (키, 서명) 은 셋마다 process 당 한 번 만든다 (s 변종은 ASan 에서 수 초).
#![no_main]

#[macro_use]
#[path = "slh_common.rs"]
mod common;

use libfuzzer_sys::fuzz_target;
use slh_dsa::params::SlhParam;
use slh_dsa::{SigningKey, VerifyingKey};
use std::sync::OnceLock;

/// 셋별 정상 (검증 키, `b"fuzz"` / 빈 ctx 의 deterministic 서명). generic fn 안의 static 은 monomorphization
/// 사이에 공유되므로 셋 번호로 index 한다.
static HONEST: [OnceLock<(Vec<u8>, Vec<u8>)>; 12] = [const { OnceLock::new() }; 12];

fn honest<P: SlhParam>(id: usize) -> (VerifyingKey<P>, &'static [u8]) {
    let (pk, sig) = HONEST[id].get_or_init(|| {
        let n = P::N;
        let sk = SigningKey::<P>::from_seeds(&vec![1; n], &vec![2; n], &vec![3; n]).unwrap();
        let sig = sk.sign_deterministic(b"fuzz", b"").unwrap();
        assert_eq!(sig.len(), P::sig_bytes());
        (sk.verifying_key().as_bytes().to_vec(), sig)
    });
    (VerifyingKey::<P>::from_bytes(pk).unwrap(), sig)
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

fn run<P: SlhParam>(id: usize, mode: u8, rest: &[u8]) {
    let (vk, sig) = honest::<P>(id);
    let name = common::SET_NAMES[id];
    match mode % 5 {
        // 정상 키 · 정상 메시지, 정상 서명의 흩어진 위치를 입력으로 XOR (길이 유지) → 원본과 같을 때만 true.
        0 => {
            let mut s = sig.to_vec();
            for (i, b) in rest.iter().enumerate().take(s.len()) {
                let len = s.len();
                s[(i * 977) % len] ^= b;
            }
            let ok = vk.verify(b"fuzz", b"", &s);
            assert_eq!(ok, s == sig, "{name}: modified signature verified");
        }
        // 임의 공개키 / ctx / 메시지 + 길이 맞는 서명 (정상 서명 XOR 순환 mask) — 깊은 검증 경로.
        // 레이아웃: pk (2N) ‖ ctx_len (1) ‖ ctx ‖ 나머지를 반으로 나눠 msg ‖ mask.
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
            let honest_input = rvk == vk && msg == b"fuzz" && ctx.is_empty() && s == sig;
            assert_eq!(ok, honest_input, "{name}: forgery accepted (or honest input rejected)");
            assert_eq!(rvk.verify_strict(msg, ctx, &s).is_ok(), ok, "{name}: verify_strict ≠ verify");
        }
        // 임의 ctx (≤ 255) + 임의 길이 서명 — 길이 검사. 첫 바이트가 ctx / 서명 경계를 고른다
        // (입력이 sig_bytes + ctx bytes 면 길이 맞는 임의 서명 → 깊은 경로; `-max_len` 이 서명보다 커야 한다).
        2 => {
            let Some(&sel) = rest.first() else { return };
            let cut = sel as usize % (rest.len() + 1);
            let (ctx, s) = rest.split_at(cut);
            let ok = vk.verify(b"fuzz", ctx, s);
            assert!(!ok || (ctx.is_empty() && s == sig), "{name}: arbitrary signature verified");
        }
        // ctx > 255 bytes 는 서명이 정상이어도 거부.
        3 => {
            let mut ctx = rest.to_vec();
            ctx.resize(rest.len().max(256), 0xA5);
            assert!(!vk.verify(b"fuzz", &ctx, sig), "{name}: context longer than 255 bytes accepted");
        }
        // 구조 인식 변형: 서명을 N-byte 원소 (R, FORS secret leaf / auth node, WOTS+ chain 원소, XMSS auth node)
        // 의 열로 보고 원소 하나를 바꾼다. 레이아웃: kind (1) ‖ index (3, LE) ‖ arg (1) ‖ bytes.
        _ => {
            if rest.len() < 5 {
                return;
            }
            let n = P::N;
            let count = sig.len() / n;
            let e = (u32::from_le_bytes([rest[1], rest[2], rest[3], 0]) as usize) % count;
            let other = (e + 1 + rest[4] as usize) % count;
            let bytes = &rest[5..];
            let mut s = sig.to_vec();
            match rest[0] % 5 {
                // 원소 e 를 입력 bytes 로 교체 (모자라면 순환, 없으면 0).
                0 => {
                    let mut c = common::Cur::new(bytes);
                    c.fill(&mut s[e * n..(e + 1) * n]);
                }
                // 원소 e 와 다른 원소를 맞바꿈 (예: auth path 순서, 이웃 chain).
                1 => {
                    for k in 0..n {
                        s.swap(e * n + k, other * n + k);
                    }
                }
                // 다른 원소를 e 에 복사.
                2 => s.copy_within(other * n..(other + 1) * n, e * n),
                // 원소 e 부터 입력 길이만큼을 입력 bytes 로 (여러 원소에 걸친 넓은 영역).
                3 => {
                    let mut c = common::Cur::new(bytes);
                    let end = (e * n + bytes.len().max(1)).min(s.len());
                    c.fill(&mut s[e * n..end]);
                }
                // 길이 변경 (1..=2N bytes 잘라내거나 붙임) — 항상 거부.
                _ => {
                    let k = 1 + rest[4] as usize % (2 * n);
                    if rest[1] & 1 == 0 {
                        s.truncate(s.len() - k);
                    } else {
                        s.resize(s.len() + k, rest[4]);
                    }
                }
            }
            let ok = vk.verify(b"fuzz", b"", &s);
            assert_eq!(ok, s == sig, "{name}: structurally modified signature verified");
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    with_set!(data[0] as usize % 12, run(data[1], &data[2..]));
});
