//! FIPS 205 §6 — XMSS (eXtended Merkle Signature Scheme), single-tree.
//!
//! WOTS+ leaves 를 Merkle tree 로 묶음. Hypertree 의 한 layer 가 하나의 XMSS tree.
//!
//! 주요 알고리즘:
//! - [`xmss_node`] (FIPS 205 Alg 9) — treehash 재귀.
//! - [`xmss_sign`] (Alg 10) — WOTS+ sig + auth path.
//! - [`xmss_pk_from_sig`] (Alg 11) — auth path 로 root 복구 (verify path).

use alloc::vec::Vec;

use crate::adrs::{Adrs, AdrsType};
use crate::hash::HashFns;
use crate::params::SlhParam;
use crate::wots::{wots_pk_from_sig, wots_pkgen, wots_sign};

/// FIPS 205 Algorithm 9 — `xmss_node`. 재귀 treehash 로 노드 계산.
///
/// `i` = target node 의 horizontal index at height `z`.
/// `z` = target height (0 = leaf = WOTS+ pk).
///
/// `adrs` 는 XMSS tree 외부 context (layer + tree address 설정됨).
pub fn xmss_node<H, P>(sk_seed: &[u8], i: u32, z: u32, pk_seed: &H::Ctx, adrs: &Adrs) -> Vec<u8>
where
    H: HashFns,
    P: SlhParam,
{
    if z == 0 {
        // Leaf — WOTS+ public key.
        let mut leaf_adrs = *adrs;
        leaf_adrs.set_type_and_clear(AdrsType::WotsHash);
        leaf_adrs.set_keypair_address(i);
        wots_pkgen::<H, P>(sk_seed, pk_seed, &leaf_adrs)
    } else {
        // Internal — H(left, right).
        let lnode = xmss_node::<H, P>(sk_seed, 2 * i, z - 1, pk_seed, adrs);
        let rnode = xmss_node::<H, P>(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs);
        let mut node_adrs = *adrs;
        node_adrs.set_type_and_clear(AdrsType::Tree);
        node_adrs.set_tree_height(z);
        node_adrs.set_tree_index(i);
        H::h(pk_seed, &node_adrs, &lnode, &rnode)
    }
}

/// FIPS 205 Algorithm 10 — `xmss_sign`. WOTS+ sig + h'-element auth path.
///
/// Output length = `(LEN + HP) * N` bytes (WOTS+ sig 35*n + auth path h'*n).
pub fn xmss_sign<H, P>(
    msg: &[u8],
    sk_seed: &[u8],
    idx: u32,
    pk_seed: &H::Ctx,
    adrs: &Adrs,
) -> Vec<u8>
where
    H: HashFns,
    P: SlhParam,
{
    let hp = P::HP as u32;

    // 1) auth path: for z in 0..h', AUTH[z] = xmss_node(k, z) where k = floor(idx/2^z) XOR 1
    let mut auth = Vec::with_capacity(P::HP * P::N);
    for z in 0..hp {
        let k = (idx >> z) ^ 1;
        let node = xmss_node::<H, P>(sk_seed, k, z, pk_seed, adrs);
        auth.extend_from_slice(&node);
    }

    // 2) WOTS+ sig at leaf idx.
    let mut wots_adrs = *adrs;
    wots_adrs.set_type_and_clear(AdrsType::WotsHash);
    wots_adrs.set_keypair_address(idx);
    let sig_wots = wots_sign::<H, P>(msg, sk_seed, pk_seed, &wots_adrs);

    let mut sig = Vec::with_capacity(P::LEN * P::N + P::HP * P::N);
    sig.extend_from_slice(&sig_wots);
    sig.extend_from_slice(&auth);
    sig
}

/// FIPS 205 Algorithm 11 — `xmss_pk_from_sig`. Verify path 의 root 복구.
///
/// Input `sig_xmss` length = `(LEN + HP) * N`.
pub fn xmss_pk_from_sig<H, P>(
    idx: u32,
    sig_xmss: &[u8],
    msg: &[u8],
    pk_seed: &H::Ctx,
    adrs: &Adrs,
) -> Vec<u8>
where
    H: HashFns,
    P: SlhParam,
{
    debug_assert_eq!(sig_xmss.len(), (P::LEN + P::HP) * P::N);

    let sig_wots_len = P::LEN * P::N;
    let sig_wots = &sig_xmss[..sig_wots_len];
    let auth = &sig_xmss[sig_wots_len..];

    // 1) Leaf node from WOTS+ pk recovery.
    let mut wots_adrs = *adrs;
    wots_adrs.set_type_and_clear(AdrsType::WotsHash);
    wots_adrs.set_keypair_address(idx);
    let mut node_0 = wots_pk_from_sig::<H, P>(sig_wots, msg, pk_seed, &wots_adrs);

    // 2) Climb tree.
    let mut tree_adrs = *adrs;
    tree_adrs.set_type_and_clear(AdrsType::Tree);
    tree_adrs.set_tree_index(idx);

    for k in 0..P::HP as u32 {
        tree_adrs.set_tree_height(k + 1);
        let auth_k = &auth[(k as usize) * P::N..((k as usize) + 1) * P::N];
        let current_index = tree_adrs.get_tree_index();
        // (idx / 2^k) 의 패리티 — 짝수면 node_0 가 왼쪽, 홀수면 오른쪽.
        if (idx >> k) & 1 == 0 {
            tree_adrs.set_tree_index(current_index / 2);
            node_0 = H::h(pk_seed, &tree_adrs, &node_0, auth_k);
        } else {
            tree_adrs.set_tree_index((current_index - 1) / 2);
            node_0 = H::h(pk_seed, &tree_adrs, auth_k, &node_0);
        }
    }

    node_0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::shake::ShakeHash;
    use crate::params::SlhDsaShake128f;

    // SHAKE-128f: HP=3 (8 leaves), LEN=35, N=16.
    // XMSS sig = 35*16 + 3*16 = 560 + 48 = 608 bytes.

    fn fresh_adrs() -> Adrs {
        let mut a = Adrs::new();
        a.set_layer_address(0);
        a.set_tree_address(0);
        a
    }

    #[test]
    fn xmss_node_leaf_equals_wots_pkgen() {
        let sk_seed = [0x11u8; 16];
        let pk_seed = [0x22u8; 16];
        let adrs = fresh_adrs();

        let leaf_via_node = xmss_node::<ShakeHash<16>, SlhDsaShake128f>(&sk_seed, 5, 0, &ShakeHash::<16>::ctx(&pk_seed), &adrs);

        let mut wots_adrs = adrs;
        wots_adrs.set_type_and_clear(AdrsType::WotsHash);
        wots_adrs.set_keypair_address(5);
        let leaf_direct = wots_pkgen::<ShakeHash<16>, SlhDsaShake128f>(&sk_seed, &ShakeHash::<16>::ctx(&pk_seed), &wots_adrs);

        assert_eq!(leaf_via_node, leaf_direct, "z=0 인 xmss_node 는 wots_pkgen 과 같아야");
    }

    #[test]
    fn xmss_node_height1_equals_h_of_two_leaves() {
        let sk_seed = [0x11u8; 16];
        let pk_seed = [0x22u8; 16];
        let adrs = fresh_adrs();

        let node_z1_i0 = xmss_node::<ShakeHash<16>, SlhDsaShake128f>(&sk_seed, 0, 1, &ShakeHash::<16>::ctx(&pk_seed), &adrs);

        // 수동 verify:
        let leaf_0 = xmss_node::<ShakeHash<16>, SlhDsaShake128f>(&sk_seed, 0, 0, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        let leaf_1 = xmss_node::<ShakeHash<16>, SlhDsaShake128f>(&sk_seed, 1, 0, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        let mut h_adrs = adrs;
        h_adrs.set_type_and_clear(AdrsType::Tree);
        h_adrs.set_tree_height(1);
        h_adrs.set_tree_index(0);
        let expected = ShakeHash::<16>::h(&ShakeHash::<16>::ctx(&pk_seed), &h_adrs, &leaf_0, &leaf_1);

        assert_eq!(node_z1_i0, expected);
    }

    #[test]
    fn xmss_sign_size_shake_128f() {
        // HP=3, LEN=35, N=16 → (35+3)*16 = 608 bytes
        let sk_seed = [0x11u8; 16];
        let pk_seed = [0x22u8; 16];
        let msg = [0x33u8; 16];
        let adrs = fresh_adrs();

        let sig = xmss_sign::<ShakeHash<16>, SlhDsaShake128f>(&msg, &sk_seed, 0, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        assert_eq!(sig.len(), 608);
    }

    #[test]
    fn xmss_roundtrip_all_8_leaves_shake_128f() {
        // HP=3 → 2^3 = 8 leaves. 각 leaf 에서 sign → verify → root 일치.
        let sk_seed = [0xAAu8; 16];
        let pk_seed = [0xBBu8; 16];
        let msg = [0xCCu8; 16];
        let adrs = fresh_adrs();

        // Root from treehash directly.
        let expected_root = xmss_node::<ShakeHash<16>, SlhDsaShake128f>(&sk_seed, 0, 3, &ShakeHash::<16>::ctx(&pk_seed), &adrs);

        for idx in 0..8u32 {
            let sig = xmss_sign::<ShakeHash<16>, SlhDsaShake128f>(&msg, &sk_seed, idx, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
            let recovered_root = xmss_pk_from_sig::<ShakeHash<16>, SlhDsaShake128f>(
                idx, &sig, &msg, &ShakeHash::<16>::ctx(&pk_seed), &adrs,
            );
            assert_eq!(recovered_root, expected_root, "idx {} root 복구 실패", idx);
        }
    }

    #[test]
    fn xmss_tamper_in_wots_sig_breaks_verify() {
        let sk_seed = [0xAAu8; 16];
        let pk_seed = [0xBBu8; 16];
        let msg = [0xCCu8; 16];
        let adrs = fresh_adrs();

        let expected_root = xmss_node::<ShakeHash<16>, SlhDsaShake128f>(&sk_seed, 0, 3, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        let mut sig = xmss_sign::<ShakeHash<16>, SlhDsaShake128f>(&msg, &sk_seed, 0, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        sig[0] ^= 1; // flip first byte of WOTS+ sig

        let recovered = xmss_pk_from_sig::<ShakeHash<16>, SlhDsaShake128f>(
            0, &sig, &msg, &ShakeHash::<16>::ctx(&pk_seed), &adrs,
        );
        assert_ne!(recovered, expected_root);
    }

    #[test]
    fn xmss_tamper_in_auth_path_breaks_verify() {
        let sk_seed = [0xAAu8; 16];
        let pk_seed = [0xBBu8; 16];
        let msg = [0xCCu8; 16];
        let adrs = fresh_adrs();

        let expected_root = xmss_node::<ShakeHash<16>, SlhDsaShake128f>(&sk_seed, 0, 3, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        let mut sig = xmss_sign::<ShakeHash<16>, SlhDsaShake128f>(&msg, &sk_seed, 0, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        // auth path 시작 위치 = LEN*N = 560
        sig[560] ^= 1;

        let recovered = xmss_pk_from_sig::<ShakeHash<16>, SlhDsaShake128f>(
            0, &sig, &msg, &ShakeHash::<16>::ctx(&pk_seed), &adrs,
        );
        assert_ne!(recovered, expected_root);
    }
}
