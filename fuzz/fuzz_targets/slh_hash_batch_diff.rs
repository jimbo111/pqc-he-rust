//! Differential: `HashFns` 의 batched / 제자리 메서드 (`prf_many`, `f_many`, `chains_inplace`, `chain_inplace`,
//! `*_into`) 는 scalar 메서드 (`prf`, `f`, `h`, `t_l` — 일반 sponge / 일반 압축 경로) 를 원소마다 부른 것과
//! byte 단위로 같다. SHAKE 는 4-way Keccak (`hash/keccak_x4.rs`, `shake_fixed_x4` / `shake_chains_x4`) 대
//! scalar `shake256_into`, SHA-2 는 midstate 재사용 chain 대 `f` 반복 — 6 hash 인스턴스 전부.
//!
//! 기준 (reference) 쪽은 `Vec` 을 돌려주는 scalar 메서드만 쓴다: 그 경로는 lane template / 4-way 코드를 전혀
//! 거치지 않고, NIST ACVP · liboqs cross-check 가 고정하는 경로다.
//!
//! 입력 (순환 cursor — `slh_common.rs` `Cur`): `hash (1) ‖ shape (1) ‖ count (1) ‖ flags (1) ‖ PK.seed (N) ‖
//! SK.seed (N) ‖ base ADRS (32) ‖ 원소별 (ADRS 변형, x, start, steps) …`.
//!
//! - `hash % 6`: 0–2 = `Sha2Hash<16/24/32>`, 3–5 = `ShakeHash<16/24/32>`.
//! - `shape % 4`: 0 = 원소 0..=9 개 (4-way 묶음 경계 · `MIN_WAYS` 미만 꼬리), 1 = 30..=70 개, 2 = WOTS+ 의
//!   35 / 51 / 67 개, 3 = 0..=9 개에 chain 길이 · 시작 위치가 u8 전 범위 (hash address ≥ 256 까지).
//! - `flags`: bit 0 = 원소별 ADRS 를 전부 임의로 (아니면 base + chain address — WOTS+ 모양), bit 1–2 = chain 모양
//!   (0 임의 `start, steps < 16`, 1 pkgen `(0, 15)`, 2 verify `(d, 15 − d)`, 3 sign `(0, d)`).
#![no_main]

#[path = "slh_common.rs"]
mod common;

use common::Cur;
use libfuzzer_sys::fuzz_target;
use slh_dsa::adrs::Adrs;
use slh_dsa::hash::{sha2::Sha2Hash, shake::ShakeHash, HashFns};

/// 기준 chain — `f` (scalar, `Vec`) 를 hash address 를 바꿔 가며 반복.
fn ref_chain<H: HashFns>(ctx: &H::Ctx, adrs: &Adrs, x: &[u8], start: u32, steps: u32) -> Vec<u8> {
    let mut cur = x.to_vec();
    let mut a = *adrs;
    for j in start..start + steps {
        a.set_hash_address(j);
        cur = H::f(ctx, &a, &cur);
    }
    cur
}

fn run<H: HashFns>(name: &str, c: &mut Cur) {
    let n = H::N;
    let shape = c.u8() % 4;
    let count_byte = c.u8() as usize;
    let flags = c.u8();
    let count = match shape {
        0 | 3 => count_byte % 10,
        1 => 30 + count_byte % 41,
        _ => [35, 51, 67][count_byte % 3],
    };
    let pk_seed = c.vec(n);
    let sk_seed = c.vec(n);
    let ctx = H::ctx(&pk_seed);
    let mut base = Adrs::new();
    c.fill(&mut base.0);

    let mut adrs = Vec::with_capacity(count);
    let mut start = Vec::with_capacity(count);
    let mut steps = Vec::with_capacity(count);
    for i in 0..count {
        let mut a = base;
        if flags & 1 == 1 {
            c.fill(&mut a.0);
        } else {
            a.set_chain_address(i as u32);
        }
        adrs.push(a);
        let (s, t) = (c.u8(), c.u8());
        let (s, t) = if shape == 3 {
            (s, t)
        } else {
            match (flags >> 1) & 3 {
                0 => (s % 16, t % 16),
                1 => (0, 15),
                2 => (s % 16, 15 - s % 16),
                _ => (0, s % 16),
            }
        };
        start.push(s);
        steps.push(t);
    }
    let x0 = c.vec(count * n);

    // PRF: prf_many (SHAKE: 4-way, 공유 SK.seed) 대 prf.
    let mut got = vec![0xEEu8; count * n];
    H::prf_many(&ctx, &sk_seed, &adrs, &mut got);
    let want: Vec<u8> = adrs.iter().flat_map(|a| H::prf(&ctx, &sk_seed, a)).collect();
    assert_eq!(got, want, "{name}: prf_many ≠ prf (count {count})");
    if let Some(a) = adrs.first() {
        let mut one = vec![0x11u8; n];
        H::prf_into(&ctx, &sk_seed, a, &mut one);
        assert_eq!(one, want[..n], "{name}: prf_into ≠ prf");
    }

    // F: f_many (제자리) 대 f, f_into.
    let mut got = x0.clone();
    H::f_many(&ctx, &adrs, &mut got);
    let want: Vec<u8> = adrs.iter().zip(x0.chunks(n)).flat_map(|(a, x)| H::f(&ctx, a, x)).collect();
    assert_eq!(got, want, "{name}: f_many ≠ f (count {count})");
    if let Some(a) = adrs.first() {
        let mut one = vec![0x22u8; n];
        H::f_into(&ctx, a, &x0[..n], &mut one);
        assert_eq!(one, want[..n], "{name}: f_into ≠ f");
    }

    // chain: chains_inplace (SHAKE: way 재적재 scheduler) 대 f 반복, chain_inplace (단일) 대 f 반복.
    let mut got = x0.clone();
    H::chains_inplace(&ctx, &adrs, &mut got, &start, &steps);
    let mut want = Vec::with_capacity(count * n);
    for (i, a) in adrs.iter().enumerate() {
        want.extend(ref_chain::<H>(&ctx, a, &x0[i * n..(i + 1) * n], start[i] as u32, steps[i] as u32));
    }
    assert_eq!(got, want, "{name}: chains_inplace ≠ repeated f (start {start:?} steps {steps:?})");
    if let Some(a) = adrs.first() {
        let mut one = x0[..n].to_vec();
        H::chain_inplace(&ctx, a, &mut one, start[0] as u32, steps[0] as u32);
        assert_eq!(one, want[..n], "{name}: chain_inplace ≠ repeated f");
    }
    // chains_inplace 는 ADRS 의 hash address 필드를 무시한다 (step 마다 덮어씀) — 뒤집어도 같은 결과.
    if count > 0 {
        let mut adrs2 = adrs.clone();
        for a in &mut adrs2 {
            a.0[28..32].iter_mut().for_each(|b| *b = !*b);
        }
        let mut got2 = x0.clone();
        H::chains_inplace(&ctx, &adrs2, &mut got2, &start, &steps);
        // steps = 0 인 chain 은 손대지 않으므로 그대로 같다.
        assert_eq!(got2, want, "{name}: chains_inplace depends on the caller's hash address field");
    }

    // H / T_l: `_into` 대 `Vec` — 임의 길이 M (T_l 은 0..=600 bytes: sponge / 압축 블록 경계를 여러 번 넘는다).
    let m_len = c.u8() as usize * 3 % 601;
    let m = c.vec(m_len);
    let mut out = vec![0x33u8; n];
    H::t_l_into(&ctx, &base, &m, &mut out);
    assert_eq!(out, H::t_l(&ctx, &base, &m), "{name}: t_l_into ≠ t_l (len {m_len})");
    let (l, r) = (c.vec(n), c.vec(n));
    H::h_into(&ctx, &base, &l, &r, &mut out);
    let h = H::h(&ctx, &base, &l, &r);
    assert_eq!(out, h, "{name}: h_into ≠ h");
    // H(l, r) = T_l(l ‖ r) — FIPS 205 §11 에서 둘은 같은 함수의 길이만 다른 호출이다 (두 계열 모두).
    assert_eq!(h, H::t_l(&ctx, &base, &[l, r].concat()), "{name}: h ≠ t_l over l ‖ r");
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else { return };
    let mut c = Cur::new(rest);
    match sel % 6 {
        0 => run::<Sha2Hash<16>>("Sha2Hash<16>", &mut c),
        1 => run::<Sha2Hash<24>>("Sha2Hash<24>", &mut c),
        2 => run::<Sha2Hash<32>>("Sha2Hash<32>", &mut c),
        3 => run::<ShakeHash<16>>("ShakeHash<16>", &mut c),
        4 => run::<ShakeHash<24>>("ShakeHash<24>", &mut c),
        _ => run::<ShakeHash<32>>("ShakeHash<32>", &mut c),
    }
});
