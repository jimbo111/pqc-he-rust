//! FIPS 205 §7 — Hypertree (HT). XMSS tree 의 d-layer 연쇄.
//!
//! 각 layer 의 XMSS root 가 다음 layer 의 WOTS+ 로 서명. 최상위 root = `PK.root`.
//!
//! 주요 함수:
//! - [`ht_sign`] (FIPS 205 Alg 12) — d 개 XMSS sig 의 concatenation.
//! - [`ht_verify`] (Alg 13) — 모든 layer 의 root 재구성 → 최상위 = `PK.root` 검증.

use alloc::vec::Vec;

use crate::adrs::Adrs;
use crate::hash::HashFns;
use crate::params::SlhParam;
use crate::xmss::{xmss_pk_from_sig, xmss_sign};

/// FIPS 205 Algorithm 12 — `ht_sign`.
///
/// Input: `msg` (n bytes — 보통 FORS pk root), seeds, 초기 `idx_tree` (layer-0 tree),
///   `idx_leaf` (layer-0 leaf).
/// Output: HT signature = `D * (LEN + HP) * N` bytes.
pub fn ht_sign<H, P>(
    msg: &[u8],
    sk_seed: &[u8],
    pk_seed: &H::Ctx,
    mut idx_tree: u64,
    mut idx_leaf: u32,
) -> Vec<u8>
where
    H: HashFns,
    P: SlhParam,
{
    let mut sig_ht = Vec::with_capacity(P::D * (P::LEN + P::HP) * P::N);

    // Layer 0 — initial.
    let mut adrs = Adrs::new();
    adrs.set_layer_address(0);
    adrs.set_tree_address(idx_tree);

    let mut sig_layer = xmss_sign::<H, P>(msg, sk_seed, idx_leaf, pk_seed, &adrs);
    sig_ht.extend_from_slice(&sig_layer);

    // Layer 0 root for layer-1 signing.
    let mut current_root = xmss_pk_from_sig::<H, P>(idx_leaf, &sig_layer, msg, pk_seed, &adrs);

    // Layers 1..D.
    for j in 1..P::D {
        // Climb: 하위 h' bits → 새 idx_leaf, 나머지 → idx_tree.
        idx_leaf = (idx_tree & ((1u64 << P::HP) - 1)) as u32;
        idx_tree >>= P::HP;

        adrs = Adrs::new();
        adrs.set_layer_address(j as u32);
        adrs.set_tree_address(idx_tree);

        sig_layer = xmss_sign::<H, P>(&current_root, sk_seed, idx_leaf, pk_seed, &adrs);
        sig_ht.extend_from_slice(&sig_layer);

        // 마지막 layer 다음에는 root 필요 없음.
        if j < P::D - 1 {
            current_root =
                xmss_pk_from_sig::<H, P>(idx_leaf, &sig_layer, &current_root, pk_seed, &adrs);
        }
    }

    debug_assert_eq!(sig_ht.len(), P::D * (P::LEN + P::HP) * P::N);
    sig_ht
}

/// FIPS 205 Algorithm 13 — `ht_verify`. 모든 layer 의 root 재구성 → 최상위 = `expected_pk_root` 비교.
pub fn ht_verify<H, P>(
    msg: &[u8],
    sig_ht: &[u8],
    pk_seed: &H::Ctx,
    mut idx_tree: u64,
    mut idx_leaf: u32,
    expected_pk_root: &[u8],
) -> bool
where
    H: HashFns,
    P: SlhParam,
{
    if sig_ht.len() != P::D * (P::LEN + P::HP) * P::N {
        return false;
    }
    let single_xmss_sig_len = (P::LEN + P::HP) * P::N;

    let mut adrs = Adrs::new();
    adrs.set_layer_address(0);
    adrs.set_tree_address(idx_tree);

    // Layer 0.
    let sig_layer = &sig_ht[..single_xmss_sig_len];
    let mut current_node = xmss_pk_from_sig::<H, P>(idx_leaf, sig_layer, msg, pk_seed, &adrs);

    // Layers 1..D.
    for j in 1..P::D {
        idx_leaf = (idx_tree & ((1u64 << P::HP) - 1)) as u32;
        idx_tree >>= P::HP;

        adrs = Adrs::new();
        adrs.set_layer_address(j as u32);
        adrs.set_tree_address(idx_tree);

        let sig_layer = &sig_ht[j * single_xmss_sig_len..(j + 1) * single_xmss_sig_len];
        current_node = xmss_pk_from_sig::<H, P>(idx_leaf, sig_layer, &current_node, pk_seed, &adrs);
    }

    use subtle::ConstantTimeEq;
    current_node.ct_eq(expected_pk_root).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::shake::ShakeHash;
    use crate::params::SlhDsaShake128f;
    use crate::xmss::xmss_node;

    // SHAKE-128f: D=22, HP=3, LEN=35, N=16. HT sig = 22 * 38 * 16 = 13376 bytes.

    #[test]
    fn ht_sig_size_shake_128f() {
        let sk_seed = [0x11u8; 16];
        let pk_seed = [0x22u8; 16];
        let msg = [0x33u8; 16];
        let sig = ht_sign::<ShakeHash<16>, SlhDsaShake128f>(&msg, &sk_seed, &ShakeHash::<16>::ctx(&pk_seed), 0, 0);
        assert_eq!(sig.len(), 13_376);
    }

    /// HT 의 최상위 root = top-layer XMSS tree 의 treehash root.
    /// 본 함수는 `ht_sign + ht_verify` 가 일관되는지 검증할 때 expected_pk_root 로 사용.
    fn compute_top_root<H, P>(sk_seed: &[u8], pk_seed: &H::Ctx) -> Vec<u8>
    where
        H: HashFns,
        P: SlhParam,
    {
        let mut adrs = Adrs::new();
        adrs.set_layer_address((P::D - 1) as u32);
        adrs.set_tree_address(0);
        xmss_node::<H, P>(sk_seed, 0, P::HP as u32, pk_seed, &adrs)
    }

    #[test]
    fn ht_roundtrip_shake_128f_idx_zero() {
        let sk_seed = [0xAAu8; 16];
        let pk_seed = [0xBBu8; 16];
        let msg = [0xCCu8; 16];

        let top_root = compute_top_root::<ShakeHash<16>, SlhDsaShake128f>(&sk_seed, &ShakeHash::<16>::ctx(&pk_seed));
        let sig = ht_sign::<ShakeHash<16>, SlhDsaShake128f>(&msg, &sk_seed, &ShakeHash::<16>::ctx(&pk_seed), 0, 0);
        let ok = ht_verify::<ShakeHash<16>, SlhDsaShake128f>(
            &msg, &sig, &ShakeHash::<16>::ctx(&pk_seed), 0, 0, &top_root,
        );
        assert!(ok, "HT roundtrip 실패 — idx_tree=0, idx_leaf=0");
    }

    #[test]
    fn ht_roundtrip_shake_128f_various_indices() {
        let sk_seed = [0xAAu8; 16];
        let pk_seed = [0xBBu8; 16];
        let msg = [0xCCu8; 16];
        let top_root = compute_top_root::<ShakeHash<16>, SlhDsaShake128f>(&sk_seed, &ShakeHash::<16>::ctx(&pk_seed));

        // D=22, HP=3 — full h=66 bits. idx 는 64-bit 안에서 자유.
        // 임의 위치 3개 검증.
        for (idx_tree, idx_leaf) in [(0u64, 0u32), (1, 0), (42, 5), (0xABCDEF, 7)] {
            let sig = ht_sign::<ShakeHash<16>, SlhDsaShake128f>(
                &msg, &sk_seed, &ShakeHash::<16>::ctx(&pk_seed), idx_tree, idx_leaf,
            );
            let ok = ht_verify::<ShakeHash<16>, SlhDsaShake128f>(
                &msg, &sig, &ShakeHash::<16>::ctx(&pk_seed), idx_tree, idx_leaf, &top_root,
            );
            assert!(ok, "HT roundtrip 실패 — idx_tree={}, idx_leaf={}", idx_tree, idx_leaf);
        }
    }

    #[test]
    fn ht_tamper_detection() {
        let sk_seed = [0xAAu8; 16];
        let pk_seed = [0xBBu8; 16];
        let msg = [0xCCu8; 16];
        let top_root = compute_top_root::<ShakeHash<16>, SlhDsaShake128f>(&sk_seed, &ShakeHash::<16>::ctx(&pk_seed));

        let mut sig = ht_sign::<ShakeHash<16>, SlhDsaShake128f>(&msg, &sk_seed, &ShakeHash::<16>::ctx(&pk_seed), 0, 0);
        sig[100] ^= 1;
        let ok = ht_verify::<ShakeHash<16>, SlhDsaShake128f>(
            &msg, &sig, &ShakeHash::<16>::ctx(&pk_seed), 0, 0, &top_root,
        );
        assert!(!ok, "변조된 HT sig 가 verify 통과하면 안됨");
    }

    #[test]
    fn ht_wrong_msg_fails_verify() {
        let sk_seed = [0xAAu8; 16];
        let pk_seed = [0xBBu8; 16];
        let msg = [0xCCu8; 16];
        let other_msg = [0xDDu8; 16];
        let top_root = compute_top_root::<ShakeHash<16>, SlhDsaShake128f>(&sk_seed, &ShakeHash::<16>::ctx(&pk_seed));

        let sig = ht_sign::<ShakeHash<16>, SlhDsaShake128f>(&msg, &sk_seed, &ShakeHash::<16>::ctx(&pk_seed), 0, 0);
        let ok = ht_verify::<ShakeHash<16>, SlhDsaShake128f>(
            &other_msg, &sig, &ShakeHash::<16>::ctx(&pk_seed), 0, 0, &top_root,
        );
        assert!(!ok);
    }
}
