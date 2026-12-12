//! FIPS 205 §7 — Hypertree (HT). XMSS tree 의 d-layer 연쇄.
//!
//! 각 layer 의 XMSS root 가 다음 layer 의 WOTS+ 로 서명. 최상위 root = `PK.root`.
//!
//! 주요 함수:
//! - [`ht_sign`] (FIPS 205 Alg 12) — d 개 XMSS sig 의 concatenation.
//! - [`ht_verify`] (Alg 13) — 모든 layer 의 root 재구성 → 최상위 = `PK.root` 검증.
//!
//! [`ht_sign_into`] 가 본체 (heap 할당 없음, 최종 서명 버퍼에 직접) — [`crate::wots`] 모듈 doc 의 버퍼 규율 참조.


use crate::adrs::Adrs;
use crate::hash::HashFns;
use crate::params::SlhParam;
use crate::xmss::{xmss_pk_from_sig_into, xmss_sign_into};

/// FIPS 205 Algorithm 12 — `ht_sign`. HT 서명 (`D * (LEN + HP) * N` bytes) 을 `out` 에 직접 쓴다.
///
/// Input: `msg` (n bytes — 보통 FORS pk root), seeds, 초기 `idx_tree` (layer-0 tree),
///   `idx_leaf` (layer-0 leaf).
pub fn ht_sign_into<H, P>(
    msg: &[u8],
    sk_seed: &[u8],
    pk_seed: &H::Ctx,
    mut idx_tree: u64,
    mut idx_leaf: u32,
    out: &mut [u8],
) where
    H: HashFns,
    P: SlhParam,
{
    let n = P::N;
    let xmss_len = (P::LEN + P::HP) * n;
    assert_eq!(msg.len(), n);
    assert_eq!(out.len(), P::D * xmss_len);

    // 각 layer 가 서명할 값: layer 0 은 msg, 그 위는 아래 layer 의 XMSS root.
    let mut root = [0u8; 32];
    root[..n].copy_from_slice(msg);
    for (j, sig_layer) in out.chunks_exact_mut(xmss_len).enumerate() {
        if j > 0 {
            // Climb: 하위 h' bits → 새 idx_leaf, 나머지 → idx_tree.
            idx_leaf = (idx_tree & ((1u64 << P::HP) - 1)) as u32;
            idx_tree >>= P::HP;
        }
        let mut adrs = Adrs::new();
        adrs.set_layer_address(j as u32);
        adrs.set_tree_address(idx_tree);
        xmss_sign_into::<H, P>(&root[..n], sk_seed, idx_leaf, pk_seed, &adrs, sig_layer);
        // 마지막 layer 다음에는 root 필요 없음.
        if j < P::D - 1 {
            let mut next = [0u8; 32];
            xmss_pk_from_sig_into::<H, P>(idx_leaf, sig_layer, &root[..n], pk_seed, &adrs, &mut next[..n]);
            root = next;
        }
    }
}

/// [`ht_sign_into`] 의 `Vec` wrapper.
pub fn ht_sign<H, P>(msg: &[u8], sk_seed: &[u8], pk_seed: &H::Ctx, idx_tree: u64, idx_leaf: u32) -> Vec<u8>
where
    H: HashFns,
    P: SlhParam,
{
    let mut sig_ht = vec![0u8; P::D * (P::LEN + P::HP) * P::N];
    ht_sign_into::<H, P>(msg, sk_seed, pk_seed, idx_tree, idx_leaf, &mut sig_ht);
    sig_ht
}

/// FIPS 205 Algorithm 13 — `ht_verify`. 모든 layer 의 root 재구성 → 최상위 = `expected_pk_root` 비교.
#[must_use = "a discarded verification result means the signature was never checked"]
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
    let n = P::N;
    let xmss_len = (P::LEN + P::HP) * n;
    if H::N != n || sig_ht.len() != P::D * xmss_len || msg.len() != n {
        return false;
    }

    let mut node = [0u8; 32];
    node[..n].copy_from_slice(msg);
    for (j, sig_layer) in sig_ht.chunks_exact(xmss_len).enumerate() {
        if j > 0 {
            idx_leaf = (idx_tree & ((1u64 << P::HP) - 1)) as u32;
            idx_tree >>= P::HP;
        }
        let mut adrs = Adrs::new();
        adrs.set_layer_address(j as u32);
        adrs.set_tree_address(idx_tree);
        let mut next = [0u8; 32];
        xmss_pk_from_sig_into::<H, P>(idx_leaf, sig_layer, &node[..n], pk_seed, &adrs, &mut next[..n]);
        node = next;
    }

    use subtle::ConstantTimeEq;
    node[..n].ct_eq(expected_pk_root).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::shake::ShakeHash;
    use crate::params::SlhDsaShake128f;
    use crate::xmss::xmss_node;

    /// A hash family whose `N` differs from the parameter set's cannot verify anything: `false`, not a
    /// panic deep inside the chain code.
    #[test]
    fn ht_verify_with_mismatched_hash_family_is_false() {
        let sig = vec![0u8; SlhDsaShake128f::D * (SlhDsaShake128f::LEN + SlhDsaShake128f::HP) * SlhDsaShake128f::N];
        let ctx = ShakeHash::<32>::ctx(&[0x22u8; 32]);
        assert!(!ht_verify::<ShakeHash<32>, SlhDsaShake128f>(&[0x33u8; 16], &sig, &ctx, 0, 0, &[0u8; 16]));
    }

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
