//! FIPS 205 §8 — FORS (Forest of Random Subsets).
//!
//! `k` 개 Merkle subtree (각 높이 `a`) 의 leaf 를 message digest 가 선택한 인덱스로 공개.
//! Few-Time Signature — 한 keypair 가 ~2^k 번까지 안전. SLH-DSA 안에서 XMSS leaf 에 하나씩.
//!
//! ⚠️ **FIPS 205 의 치명적 변경** (round-3 와 silent breaking incompatibility):
//! 1. FORS index 추출은 **big-endian bit accumulation** ([`base_2_b`]).
//!    Round-3 reference C 의 `message_to_indices()` 는 little-endian — 베끼지 말 것.
//! 2. Secret leaf 유도는 **`ForsPrf` (type=6)** ADRS. Round-3 는 다른 type 재사용.
//!
//! `*_into` 함수가 본체 (heap 할당 없음, 결과를 호출자 버퍼에 직접) — [`crate::wots`] 모듈 doc 의 버퍼 규율 참조.

use zeroize::Zeroize;

use crate::adrs::{Adrs, AdrsType};
use crate::hash::HashFns;
use crate::params::SlhParam;

/// FORS tree 개수 `K` 의 최대값 (FIPS 205 Table 2: SLH-DSA-*-256f).
pub(crate) const MAX_FORS_K: usize = 35;

/// FIPS 205 Algorithm 4 — `base_2^b`. **Big-endian** bit accumulation, 호출자 버퍼에 (heap 할당 없음).
///
/// `x[0]` 의 MSB 가 첫 출력의 MSB. 즉 bit position `0` = `(x[0] >> 7) & 1`.
///
/// `out.len() * b ≤ 8 * x.len()` 과 `b ≤ 32` 필요 (위반 시 panic — 조용히 틀린 값을 내지 않는다).
pub fn base_2_b_into(x: &[u8], b: u32, out: &mut [u32]) {
    assert!(b <= 32, "base_2^b digit must fit in u32");
    let mut in_bit: usize = 0;
    for o in out.iter_mut() {
        let mut total: u32 = 0;
        for _ in 0..b {
            let byte = x[in_bit / 8];
            let bit = (byte >> (7 - (in_bit % 8))) & 1;
            total = (total << 1) | (bit as u32);
            in_bit += 1;
        }
        *o = total;
    }
}

/// [`base_2_b_into`] 의 `Vec` wrapper (테스트 / KAT 용).
pub fn base_2_b(x: &[u8], b: u32, out_len: usize) -> Vec<u32> {
    let mut out = vec![0u32; out_len];
    base_2_b_into(x, b, &mut out);
    out
}

/// FORS digest → k indices (각 A bits, big-endian) 를 `out` (`K` 원소) 에 — heap 할당 없음.
pub fn fors_msg_to_indices_into<P: SlhParam>(md: &[u8], out: &mut [u32]) {
    assert_eq!(out.len(), P::K, "FORS index buffer must hold K indices");
    base_2_b_into(md, P::A as u32, out);
}

/// [`fors_msg_to_indices_into`] 의 `Vec` wrapper (테스트 / KAT 용 — 서명 / 검증 경로는 stack 버퍼를 쓴다).
pub fn fors_msg_to_indices<P: SlhParam>(md: &[u8]) -> Vec<u32> {
    let mut out = vec![0u32; P::K];
    fors_msg_to_indices_into::<P>(md, &mut out);
    out
}

/// FORS root 전체 (`K · N` bytes) 의 최대 크기 — FIPS 205 Table 2 에서 K ≤ 35, N ≤ 32.
const MAX_FORS_ROOTS_BYTES: usize = MAX_FORS_K * 32;

/// [`fors_node_into`] 가 leaf 를 묶어 계산하는 subtree 높이 — 2^2 = 4 leaf (4-way Keccak 의 way 수).
const LEAF_BATCH_HEIGHT: u32 = 2;

/// FORS tree ADRS (type = FORS_TREE, keypair 유지) — height / index 는 호출자가 설정.
#[inline]
fn tree_address(adrs: &Adrs, height: u32, index: u32) -> Adrs {
    let mut a = *adrs;
    a.set_type_and_clear(AdrsType::ForsTree);
    a.set_keypair_address(adrs.keypair_address());
    a.set_tree_height(height);
    a.set_tree_index(index);
    a
}

/// FIPS 205 Algorithm 12 — `fors_skGen`. 한 FORS leaf 의 secret value (`n` bytes) 를 `out` 에.
///
/// ⚠️ `ForsPrf` (type=6) ADRS 사용 (FIPS 205 신규).
pub fn fors_sk_gen_into<H: HashFns>(sk_seed: &[u8], pk_seed: &H::Ctx, adrs: &Adrs, idx: u32, out: &mut [u8]) {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(AdrsType::ForsPrf);
    sk_adrs.set_keypair_address(adrs.keypair_address());
    sk_adrs.set_tree_index(idx);
    H::prf_into(pk_seed, sk_seed, &sk_adrs, out);
}

/// [`fors_sk_gen_into`] 의 `Vec` wrapper — 반환값은 secret, **caller 가 zeroize**.
pub fn fors_sk_gen<H: HashFns>(sk_seed: &[u8], pk_seed: &H::Ctx, adrs: &Adrs, idx: u32) -> Vec<u8> {
    let mut out = vec![0u8; H::N];
    fors_sk_gen_into::<H>(sk_seed, pk_seed, adrs, idx, &mut out);
    out
}

/// FIPS 205 Algorithm 13 — `fors_node`. FORS subtree 의 재귀 treehash, 노드 (`n` bytes) 를 `out` 에.
///
/// `i` = node horizontal index at height `z`. Leaves = `2^a`.
/// `z = 0` 의 leaf 값 = `F(PK.seed, ADRS, fors_sk_gen(i))`.
pub fn fors_node_into<H, P>(sk_seed: &[u8], i: u32, z: u32, pk_seed: &H::Ctx, adrs: &Adrs, out: &mut [u8])
where
    H: HashFns,
    P: SlhParam,
{
    let n = P::N;
    if z == 0 {
        // Leaf — F(sk). auth-path 계산용 leaf 의 secret 은 서명에 노출되지 않음 — stack 에 두고 즉시 zeroize.
        let mut sk = [0u8; 32];
        fors_sk_gen_into::<H>(sk_seed, pk_seed, adrs, i, &mut sk[..n]);
        H::f_into(pk_seed, &tree_address(adrs, 0, i), &sk[..n], out);
        sk.zeroize();
    } else if z == LEAF_BATCH_HEIGHT {
        // 높이 2 의 subtree = leaf 4 개 (4i .. 4i+3). leaf 들은 서로 독립 — PRF 4 개, F 4 개를 hash 구현이
        // 묶어서 계산한다 (SHAKE: 4-way Keccak). 결과는 재귀 (아래 else) 와 byte 단위로 같다.
        let mut leaves = [0u8; 4 * 32];
        let leaves = &mut leaves[..4 * n];
        let mut leaf_adrs = [Adrs::new(); 4];
        for (k, a) in leaf_adrs.iter_mut().enumerate() {
            *a = *adrs;
            a.set_type_and_clear(AdrsType::ForsPrf);
            a.set_keypair_address(adrs.keypair_address());
            a.set_tree_index(4 * i + k as u32);
        }
        H::prf_many(pk_seed, sk_seed, &leaf_adrs, leaves);
        for (k, a) in leaf_adrs.iter_mut().enumerate() {
            *a = tree_address(adrs, 0, 4 * i + k as u32);
        }
        H::f_many(pk_seed, &leaf_adrs, leaves);
        // 이제 leaves 는 공개 노드 (F(sk)) — secret leaf 는 제자리에서 덮였다.
        let (mut lnode, mut rnode) = ([0u8; 32], [0u8; 32]);
        H::h_into(pk_seed, &tree_address(adrs, 1, 2 * i), &leaves[..n], &leaves[n..2 * n], &mut lnode[..n]);
        H::h_into(pk_seed, &tree_address(adrs, 1, 2 * i + 1), &leaves[2 * n..3 * n], &leaves[3 * n..], &mut rnode[..n]);
        H::h_into(pk_seed, &tree_address(adrs, 2, i), &lnode[..n], &rnode[..n], out);
    } else {
        let (mut lnode, mut rnode) = ([0u8; 32], [0u8; 32]);
        fors_node_into::<H, P>(sk_seed, 2 * i, z - 1, pk_seed, adrs, &mut lnode[..n]);
        fors_node_into::<H, P>(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs, &mut rnode[..n]);
        H::h_into(pk_seed, &tree_address(adrs, z, i), &lnode[..n], &rnode[..n], out);
    }
}

/// [`fors_node_into`] 의 `Vec` wrapper.
pub fn fors_node<H, P>(sk_seed: &[u8], i: u32, z: u32, pk_seed: &H::Ctx, adrs: &Adrs) -> Vec<u8>
where
    H: HashFns,
    P: SlhParam,
{
    let mut out = vec![0u8; P::N];
    fors_node_into::<H, P>(sk_seed, i, z, pk_seed, adrs, &mut out);
    out
}

/// FIPS 205 Algorithm 14 — `fors_sign`. k 개 tree 각각: sk leaf || auth path. `out` 에 직접 쓴다.
///
/// `out.len()` = `K * (A + 1) * N` bytes.
pub fn fors_sign_into<H, P>(md: &[u8], sk_seed: &[u8], pk_seed: &H::Ctx, adrs: &Adrs, out: &mut [u8])
where
    H: HashFns,
    P: SlhParam,
{
    let n = P::N;
    assert_eq!(out.len(), P::K * (P::A + 1) * n);
    let mut index_buf = [0u32; MAX_FORS_K];
    let indices = &mut index_buf[..P::K];
    fors_msg_to_indices_into::<P>(md, indices);
    let tree_size = 1u32 << P::A;

    for ((i, &idx_i), tree_sig) in indices.iter().enumerate().zip(out.chunks_exact_mut((P::A + 1) * n)) {
        let (sk_slot, auth) = tree_sig.split_at_mut(n);
        // 1) secret leaf for tree i, leaf indices[i] (global leaf = i*2^a + indices[i]) — 서명 slot 에 직접.
        let global_leaf = (i as u32) * tree_size + idx_i;
        fors_sk_gen_into::<H>(sk_seed, pk_seed, adrs, global_leaf, sk_slot);

        // 2) auth path (a nodes).
        for (j, slot) in auth.chunks_exact_mut(n).enumerate() {
            let s = (idx_i >> j) ^ 1;
            // global index at height j inside tree i:
            //   tree i's range at height j is [i * 2^(a-j), (i+1) * 2^(a-j))
            //   node s at height j in tree i has global index = i * 2^(a-j) + s
            let global_idx = (i as u32) * (tree_size >> j) + s;
            fors_node_into::<H, P>(sk_seed, global_idx, j as u32, pk_seed, adrs, slot);
        }
    }
}

/// [`fors_sign_into`] 의 `Vec` wrapper.
pub fn fors_sign<H, P>(md: &[u8], sk_seed: &[u8], pk_seed: &H::Ctx, adrs: &Adrs) -> Vec<u8>
where
    H: HashFns,
    P: SlhParam,
{
    let mut sig = vec![0u8; P::K * (P::A + 1) * P::N];
    fors_sign_into::<H, P>(md, sk_seed, pk_seed, adrs, &mut sig);
    sig
}

/// FIPS 205 Algorithm 15 — `fors_pk_from_sig`. Auth path 로 FORS public key (`n` bytes) 를 복구해 `out` 에.
///
/// = `T_k(PK.seed, FORS_ROOTS ADRS, root_0 || ... || root_{k-1})`.
pub fn fors_pk_from_sig_into<H, P>(sig_fors: &[u8], md: &[u8], pk_seed: &H::Ctx, adrs: &Adrs, out: &mut [u8])
where
    H: HashFns,
    P: SlhParam,
{
    let n = P::N;
    assert_eq!(sig_fors.len(), P::K * (P::A + 1) * n);
    assert_eq!(out.len(), n);

    let mut index_buf = [0u32; MAX_FORS_K];
    let indices = &mut index_buf[..P::K];
    fors_msg_to_indices_into::<P>(md, indices);
    let tree_size = 1u32 << P::A;
    let mut roots_buf = [0u8; MAX_FORS_ROOTS_BYTES];
    let roots = &mut roots_buf[..P::K * n];

    for (((i, &idx_i), tree_sig), root) in
        indices.iter().enumerate().zip(sig_fors.chunks_exact((P::A + 1) * n)).zip(roots.chunks_exact_mut(n))
    {
        let (sk_i, auth) = tree_sig.split_at(n);

        // Leaf node = F(sk).
        let global_leaf = (i as u32) * tree_size + idx_i;
        let (mut node, mut next) = ([0u8; 32], [0u8; 32]);
        H::f_into(pk_seed, &tree_address(adrs, 0, global_leaf), sk_i, &mut node[..n]);

        // Climb tree.
        let mut current_index = global_leaf;
        for (j, auth_j) in auth.chunks_exact(n).enumerate() {
            if (idx_i >> j) & 1 == 0 {
                current_index /= 2;
                H::h_into(pk_seed, &tree_address(adrs, j as u32 + 1, current_index), &node[..n], auth_j, &mut next[..n]);
            } else {
                current_index = (current_index - 1) / 2;
                H::h_into(pk_seed, &tree_address(adrs, j as u32 + 1, current_index), auth_j, &node[..n], &mut next[..n]);
            }
            node = next;
        }
        root.copy_from_slice(&node[..n]);
    }

    // FORS_ROOTS 압축으로 단일 FORS public key 도출.
    let mut fors_pk_adrs = *adrs;
    fors_pk_adrs.set_type_and_clear(AdrsType::ForsRoots);
    fors_pk_adrs.set_keypair_address(adrs.keypair_address());
    H::t_l_into(pk_seed, &fors_pk_adrs, roots, out);
}

/// [`fors_pk_from_sig_into`] 의 `Vec` wrapper.
pub fn fors_pk_from_sig<H, P>(sig_fors: &[u8], md: &[u8], pk_seed: &H::Ctx, adrs: &Adrs) -> Vec<u8>
where
    H: HashFns,
    P: SlhParam,
{
    let mut out = vec![0u8; P::N];
    fors_pk_from_sig_into::<H, P>(sig_fors, md, pk_seed, adrs, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::shake::ShakeHash;
    use crate::params::SlhDsaShake128f;

    // === base_2_b — endianness 핵심 검증 ===

    #[test]
    fn base_2_b_msb_first_bit_order() {
        // x = 0b10110100 = 0xB4
        // base_2^1 (single bits) → [1, 0, 1, 1, 0, 1, 0, 0]
        let bits = base_2_b(&[0xB4], 1, 8);
        assert_eq!(bits, vec![1, 0, 1, 1, 0, 1, 0, 0]);
    }

    #[test]
    fn base_2_b_six_bit_groups_shake_128f() {
        // SHAKE-128f 의 A=6. 두 byte 0xFF, 0x00 → bits [1...1, 0...0] (8+8 = 16 bits)
        // base_2^6 first 6 bits = 0b111111 = 63
        // base_2^6 next  6 bits = 0b110000 = 48 (low 2 bits of 0xFF + high 4 bits of 0x00)
        let v = base_2_b(&[0xFF, 0x00], 6, 2);
        assert_eq!(v, vec![63, 48]);
    }

    #[test]
    fn base_2_b_matches_fips205_round3_difference() {
        // Round-3 little-endian 추출은 같은 byte 에서 다른 값을 냈을 것.
        // 이 test 는 NIST KAT 와 일치 검증의 surrogate.
        // x = 0x0F. base_2^4 (1 출력) — FIPS 205 (big-endian): high nibble = 0.
        // Round-3 little-endian: low nibble = 0xF = 15.
        let v = base_2_b(&[0x0F], 4, 1);
        assert_eq!(v[0], 0, "FIPS 205 base_2^b 는 MSB 부터 추출 — 0x0F 의 첫 4 bit = 0");
    }

    // === fors_msg_to_indices ===

    #[test]
    fn fors_indices_count_shake_128f() {
        // K=33, A=6. md length ≥ K*A/8 = 198/8 = 25 bytes.
        let md = [0u8; 32];
        let indices = fors_msg_to_indices::<SlhDsaShake128f>(&md);
        assert_eq!(indices.len(), 33);
        // 모두 6-bit 값.
        for i in &indices {
            assert!(*i < 64, "FORS index 가 2^A = 64 미만이어야");
        }
    }

    #[test]
    fn fors_indices_all_zero_md() {
        let md = [0u8; 32];
        let indices = fors_msg_to_indices::<SlhDsaShake128f>(&md);
        assert!(indices.iter().all(|&i| i == 0));
    }

    #[test]
    fn fors_indices_all_max_md() {
        let md = [0xFFu8; 32];
        let indices = fors_msg_to_indices::<SlhDsaShake128f>(&md);
        assert!(indices.iter().all(|&i| i == 63));
    }

    // === fors_sign + verify roundtrip ===

    fn fresh_fors_adrs() -> Adrs {
        let mut a = Adrs::new();
        a.set_layer_address(0);
        a.set_tree_address(0);
        a.set_type_and_clear(AdrsType::ForsTree);
        a.set_keypair_address(42);
        a
    }

    #[test]
    fn fors_sig_size_shake_128f() {
        // K=33, A=6, N=16 → 33 * 7 * 16 = 3696 bytes.
        let sk_seed = [0x11u8; 16];
        let pk_seed = [0x22u8; 16];
        let md = [0x33u8; 32];
        let adrs = fresh_fors_adrs();
        let sig = fors_sign::<ShakeHash<16>, SlhDsaShake128f>(&md, &sk_seed, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        assert_eq!(sig.len(), 3696);
    }

    #[test]
    fn fors_roundtrip_shake_128f() {
        let sk_seed = [0xAAu8; 16];
        let pk_seed = [0xBBu8; 16];
        let md = [0xCCu8; 32];
        let adrs = fresh_fors_adrs();

        let sig = fors_sign::<ShakeHash<16>, SlhDsaShake128f>(&md, &sk_seed, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        let pk1 = fors_pk_from_sig::<ShakeHash<16>, SlhDsaShake128f>(&sig, &md, &ShakeHash::<16>::ctx(&pk_seed), &adrs);

        // 같은 (sk_seed, pk_seed, md, adrs) 두 번 → 같은 pk.
        let sig2 = fors_sign::<ShakeHash<16>, SlhDsaShake128f>(&md, &sk_seed, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        let pk2 = fors_pk_from_sig::<ShakeHash<16>, SlhDsaShake128f>(&sig2, &md, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        assert_eq!(pk1, pk2);
        assert_eq!(sig, sig2);
    }

    #[test]
    fn fors_different_md_different_sig() {
        let sk_seed = [0xAAu8; 16];
        let pk_seed = [0xBBu8; 16];
        let adrs = fresh_fors_adrs();

        let sig1 = fors_sign::<ShakeHash<16>, SlhDsaShake128f>(&[0x11; 32], &sk_seed, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        let sig2 = fors_sign::<ShakeHash<16>, SlhDsaShake128f>(&[0x12; 32], &sk_seed, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        assert_ne!(sig1, sig2);
    }

    #[test]
    fn fors_tamper_breaks_recovery() {
        let sk_seed = [0xAAu8; 16];
        let pk_seed = [0xBBu8; 16];
        let md = [0xCCu8; 32];
        let adrs = fresh_fors_adrs();

        let mut sig = fors_sign::<ShakeHash<16>, SlhDsaShake128f>(&md, &sk_seed, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        let original_pk = fors_pk_from_sig::<ShakeHash<16>, SlhDsaShake128f>(&sig, &md, &ShakeHash::<16>::ctx(&pk_seed), &adrs);

        // 변조 — secret leaf (첫 N byte)
        sig[0] ^= 1;
        let tampered_pk = fors_pk_from_sig::<ShakeHash<16>, SlhDsaShake128f>(&sig, &md, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        assert_ne!(original_pk, tampered_pk);

        // 변조 복원, auth path 변조
        sig[0] ^= 1;
        sig[16] ^= 1; // first auth path node
        let tampered_pk2 = fors_pk_from_sig::<ShakeHash<16>, SlhDsaShake128f>(&sig, &md, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        assert_ne!(original_pk, tampered_pk2);
    }

    #[test]
    fn fors_different_keypair_address_different_pk() {
        let sk_seed = [0xAAu8; 16];
        let pk_seed = [0xBBu8; 16];
        let md = [0xCCu8; 32];

        let mut adrs1 = Adrs::new();
        adrs1.set_layer_address(0);
        adrs1.set_tree_address(0);
        adrs1.set_type_and_clear(AdrsType::ForsTree);
        adrs1.set_keypair_address(0);

        let mut adrs2 = adrs1;
        adrs2.set_keypair_address(1);

        let sig1 = fors_sign::<ShakeHash<16>, SlhDsaShake128f>(&md, &sk_seed, &ShakeHash::<16>::ctx(&pk_seed), &adrs1);
        let sig2 = fors_sign::<ShakeHash<16>, SlhDsaShake128f>(&md, &sk_seed, &ShakeHash::<16>::ctx(&pk_seed), &adrs2);
        assert_ne!(sig1, sig2);

        let pk1 = fors_pk_from_sig::<ShakeHash<16>, SlhDsaShake128f>(&sig1, &md, &ShakeHash::<16>::ctx(&pk_seed), &adrs1);
        let pk2 = fors_pk_from_sig::<ShakeHash<16>, SlhDsaShake128f>(&sig2, &md, &ShakeHash::<16>::ctx(&pk_seed), &adrs2);
        assert_ne!(pk1, pk2);
    }
}
