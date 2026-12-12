//! Differential: WOTS+ / FORS 층 (batched `prf_many` / `f_many` / `chains_inplace` 를 쓰는 실제 호출 모양) 대
//! 이 파일 안의 **scalar 기준 구현** (FIPS 205 Alg 4–8, 14–17 을 `HashFns::{prf, f, h, t_l}` 만으로 다시 쓴 것).
//! 12 파라미터 셋 전부 (WOTS+ / FORS node 는 s 변종도 싸다; FORS 서명 전체는 A ≤ 9 인 f 변종만).
//!
//! `slh_hash_batch_diff` 가 hash 메서드 단위라면 이쪽은 그 위 층의 ADRS 구성 · digit 계산 · 묶음 경계
//! (`LEAF_BATCH_HEIGHT` subtree, 35 / 51 / 67 chain) 를 본다.
//!
//! 입력 (순환 cursor): `set (1) ‖ op (1) ‖ PK.seed (N) ‖ SK.seed (N) ‖ ADRS (32) ‖ op 별 인자`.
//! `set % 12`, `op % 4`:
//!
//! - 0: WOTS+ `msg (N)` — `wots_sign` / `wots_pkgen` / `wots_pk_from_sig(sign(msg))` 가 기준과 같고 서로 맞는다.
//! - 1: WOTS+ 임의 서명 `sig (LEN·N) ‖ msg (N)` — `wots_pk_from_sig` (verify 모양 chain `(d, 15 − d)`) 대 기준.
//! - 2: FORS `fors_node(i, z)` (`z ≤ 4`, `i` 는 범위 안 임의) 대 기준 재귀 — 높이 2 묶음 경로 포함.
//! - 3: FORS `md` — `fors_sign` 의 secret leaf · auth path (트리 0, 높이 ≤ 4) 가 기준과 같고,
//!   `fors_pk_from_sig(fors_sign(md))` = `T_k(roots)`, 1 byte 바꾸면 달라진다. A ≤ 9 인 셋만 (아니면 op 2 로).
#![no_main]

#[macro_use]
#[path = "slh_common.rs"]
mod common;

use common::Cur;
use libfuzzer_sys::fuzz_target;
use slh_dsa::adrs::{Adrs, AdrsType};
use slh_dsa::hash::HashFns;
use slh_dsa::params::SlhParam;
use slh_dsa::hazmat::{fors, wots};

type Ctx<P> = <<P as SlhParam>::Hash as HashFns>::Ctx;

/// `kp` 의 keypair address 를 유지한 채 type 을 바꾼 ADRS.
fn typed(kp: &Adrs, ty: AdrsType) -> Adrs {
    let mut a = *kp;
    a.set_type_and_clear(ty);
    a.set_keypair_address(kp.keypair_address());
    a
}

/// 기준 WOTS+ digit (FIPS 205 Alg 7 line 1–7, w = 16): nibble (big-endian) + 12-bit checksum.
fn ref_digits(msg: &[u8]) -> Vec<u8> {
    let mut d: Vec<u8> = msg.iter().flat_map(|b| [b >> 4, b & 15]).collect();
    let csum: u32 = d.iter().map(|&x| 15 - x as u32).sum();
    d.extend([(csum >> 8) as u8 & 15, (csum >> 4) as u8 & 15, csum as u8 & 15]);
    d
}

/// 기준 chain (Alg 5).
fn ref_chain<P: SlhParam>(ctx: &Ctx<P>, adrs: &Adrs, x: &[u8], start: u32, steps: u32) -> Vec<u8> {
    let mut cur = x.to_vec();
    let mut a = *adrs;
    for j in start..start + steps {
        a.set_hash_address(j);
        cur = P::Hash::f(ctx, &a, &cur);
    }
    cur
}

/// 기준 WOTS+: chain `i` 의 (secret 원소, WotsHash ADRS).
fn ref_wots_sk<P: SlhParam>(ctx: &Ctx<P>, sk_seed: &[u8], kp: &Adrs, i: usize) -> (Vec<u8>, Adrs) {
    let mut prf_adrs = typed(kp, AdrsType::WotsPrf);
    prf_adrs.set_chain_address(i as u32);
    let mut hash_adrs = typed(kp, AdrsType::WotsHash);
    hash_adrs.set_chain_address(i as u32);
    (P::Hash::prf(ctx, sk_seed, &prf_adrs), hash_adrs)
}

/// 기준 FORS tree ADRS.
fn fors_tree_adrs(kp: &Adrs, height: u32, index: u32) -> Adrs {
    let mut a = typed(kp, AdrsType::ForsTree);
    a.set_tree_height(height);
    a.set_tree_index(index);
    a
}

/// 기준 FORS secret leaf (Alg 14).
fn ref_fors_sk<P: SlhParam>(ctx: &Ctx<P>, sk_seed: &[u8], kp: &Adrs, idx: u32) -> Vec<u8> {
    let mut a = typed(kp, AdrsType::ForsPrf);
    a.set_tree_index(idx);
    P::Hash::prf(ctx, sk_seed, &a)
}

/// 기준 FORS node (Alg 15) — 묶음 없는 순수 재귀.
fn ref_fors_node<P: SlhParam>(ctx: &Ctx<P>, sk_seed: &[u8], kp: &Adrs, i: u32, z: u32) -> Vec<u8> {
    if z == 0 {
        let sk = ref_fors_sk::<P>(ctx, sk_seed, kp, i);
        P::Hash::f(ctx, &fors_tree_adrs(kp, 0, i), &sk)
    } else {
        let l = ref_fors_node::<P>(ctx, sk_seed, kp, 2 * i, z - 1);
        let r = ref_fors_node::<P>(ctx, sk_seed, kp, 2 * i + 1, z - 1);
        P::Hash::h(ctx, &fors_tree_adrs(kp, z, i), &l, &r)
    }
}

/// 기준 `base_2^b` (Alg 4) — big-endian bit 열에서 `b` bit 씩.
fn ref_base_2b(x: &[u8], b: usize, count: usize) -> Vec<u32> {
    (0..count)
        .map(|k| (0..b).fold(0u32, |acc, t| {
            let bit = k * b + t;
            (acc << 1) | ((x[bit / 8] >> (7 - bit % 8)) & 1) as u32
        }))
        .collect()
}

fn run<P: SlhParam>(id: usize, c: &mut Cur) {
    let name = common::SET_NAMES[id];
    let n = P::N;
    let mut op = c.u8() % 4;
    if op == 3 && P::A > 9 {
        op = 2;
    }
    let pk_seed = c.vec(n);
    let sk_seed = c.vec(n);
    let ctx = P::Hash::ctx(&pk_seed);
    let mut kp = Adrs::new();
    c.fill(&mut kp.0);

    match op {
        0 => {
            let msg = c.vec(n);
            let digits = ref_digits(&msg);
            assert_eq!(digits.len(), P::LEN);
            assert_eq!(wots::msg_to_chain_digits::<P>(&msg), digits, "{name}: WOTS+ digits");
            let (mut want_sig, mut want_pk_chains) = (Vec::new(), Vec::new());
            for (i, &d) in digits.iter().enumerate() {
                let (sk, a) = ref_wots_sk::<P>(&ctx, &sk_seed, &kp, i);
                let s = ref_chain::<P>(&ctx, &a, &sk, 0, d as u32);
                want_pk_chains.extend(ref_chain::<P>(&ctx, &a, &s, d as u32, 15 - d as u32));
                want_sig.extend(s);
            }
            let want_pk = P::Hash::t_l(&ctx, &typed(&kp, AdrsType::WotsPk), &want_pk_chains);
            let sig = wots::wots_sign::<P::Hash, P>(&msg, &sk_seed, &ctx, &kp);
            assert_eq!(sig, want_sig, "{name}: wots_sign ≠ scalar reference");
            let pk = wots::wots_pkgen::<P::Hash, P>(&sk_seed, &ctx, &kp);
            assert_eq!(pk, want_pk, "{name}: wots_pkgen ≠ scalar reference");
            let pk2 = wots::wots_pk_from_sig::<P::Hash, P>(&sig, &msg, &ctx, &kp);
            assert_eq!(pk2, want_pk, "{name}: wots_pk_from_sig(wots_sign) ≠ wots_pkgen");
        }
        1 => {
            let sig = c.vec(P::LEN * n);
            let msg = c.vec(n);
            let digits = ref_digits(&msg);
            let mut chains = Vec::new();
            for (i, &d) in digits.iter().enumerate() {
                let mut a = typed(&kp, AdrsType::WotsHash);
                a.set_chain_address(i as u32);
                chains.extend(ref_chain::<P>(&ctx, &a, &sig[i * n..(i + 1) * n], d as u32, 15 - d as u32));
            }
            let want = P::Hash::t_l(&ctx, &typed(&kp, AdrsType::WotsPk), &chains);
            let got = wots::wots_pk_from_sig::<P::Hash, P>(&sig, &msg, &ctx, &kp);
            assert_eq!(got, want, "{name}: wots_pk_from_sig ≠ scalar reference on an arbitrary signature");
        }
        2 => {
            let z = (c.u8() as u32 % 5).min(P::A as u32);
            // 높이 z 의 node 는 K · 2^(A − z) 개 (K 트리 통합 index).
            let i = c.u32() % ((P::K as u32) << (P::A as u32 - z));
            let got = fors::fors_node::<P::Hash, P>(&sk_seed, i, z, &ctx, &kp);
            let want = ref_fors_node::<P>(&ctx, &sk_seed, &kp, i, z);
            assert_eq!(got, want, "{name}: fors_node(i = {i}, z = {z}) ≠ scalar recursion");
        }
        _ => {
            let (k, a) = (P::K, P::A);
            let md = c.vec((k * a).div_ceil(8));
            let indices = ref_base_2b(&md, a, k);
            assert_eq!(fors::fors_msg_to_indices::<P>(&md), indices, "{name}: FORS indices");
            let sig = fors::fors_sign::<P::Hash, P>(&md, &sk_seed, &ctx, &kp);
            assert_eq!(sig.len(), k * (a + 1) * n);
            // secret leaf 는 모든 트리, auth path 는 입력이 고른 트리의 낮은 층 (≤ 4) 을 기준과 비교.
            let t = c.u8() as usize % k;
            for (i, (&idx, tree_sig)) in indices.iter().zip(sig.chunks((a + 1) * n)).enumerate() {
                let leaf = ((i as u32) << a) + idx;
                assert_eq!(&tree_sig[..n], ref_fors_sk::<P>(&ctx, &sk_seed, &kp, leaf), "{name}: FORS sk tree {i}");
                if i == t {
                    for j in 0..a.min(5) {
                        let sibling = ((i as u32) << (a - j)) + ((idx >> j) ^ 1);
                        let want = ref_fors_node::<P>(&ctx, &sk_seed, &kp, sibling, j as u32);
                        assert_eq!(&tree_sig[(1 + j) * n..(2 + j) * n], want, "{name}: FORS auth tree {i} height {j}");
                    }
                }
            }
            // 공개키: 각 트리의 root (A ≤ 6 은 기준 재귀, 그 위는 op 2 가 낮은 층을 확인한 `fors_node`) 를 T_k 로.
            let mut roots = Vec::with_capacity(k * n);
            for i in 0..k as u32 {
                if a <= 6 {
                    roots.extend(ref_fors_node::<P>(&ctx, &sk_seed, &kp, i, a as u32));
                } else {
                    roots.extend(fors::fors_node::<P::Hash, P>(&sk_seed, i, a as u32, &ctx, &kp));
                }
            }
            let want_pk = P::Hash::t_l(&ctx, &typed(&kp, AdrsType::ForsRoots), &roots);
            let pk = fors::fors_pk_from_sig::<P::Hash, P>(&sig, &md, &ctx, &kp);
            assert_eq!(pk, want_pk, "{name}: fors_pk_from_sig(fors_sign) ≠ T_k(roots)");
            // 서명 1 byte 변조 → 다른 공개키.
            let mut bad = sig;
            let pos = c.u32() as usize % bad.len();
            bad[pos] ^= 1 | c.u8();
            let pk_bad = fors::fors_pk_from_sig::<P::Hash, P>(&bad, &md, &ctx, &kp);
            assert_ne!(pk_bad, want_pk, "{name}: tampered FORS signature (byte {pos}) gives the same public key");
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&set, rest)) = data.split_first() else { return };
    let mut c = Cur::new(rest);
    with_set!(set as usize % 12, run(&mut c));
});
