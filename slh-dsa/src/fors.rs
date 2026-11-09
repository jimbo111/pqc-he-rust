//! FIPS 205 §8 — FORS (Forest of Random Subsets).
//!
//! `k` 개 Merkle subtree (각 높이 `a`) 의 leaf 를 message digest 가 선택한 인덱스로 공개.
//! Few-Time Signature — 한 keypair 가 ~2^k 번까지 안전. SLH-DSA 안에서 XMSS leaf 에 하나씩.
//!
//! ⚠️ **FIPS 205 의 치명적 변경** (round-3 와 silent breaking incompatibility):
//! 1. FORS index 추출은 **big-endian bit accumulation** ([`base_2_b`]).
//!    Round-3 reference C 의 `message_to_indices()` 는 little-endian — 베끼지 말 것.
//! 2. Secret leaf 유도는 **`ForsPrf` (type=6)** ADRS. Round-3 는 다른 type 재사용.

use alloc::vec::Vec;
use zeroize::Zeroize;

use crate::adrs::{Adrs, AdrsType};
use crate::hash::HashFns;
use crate::params::SlhParam;

/// FIPS 205 Algorithm 4 — `base_2^b`. **Big-endian** bit accumulation.
///
/// `x[0]` 의 MSB 가 첫 출력의 MSB. 즉 bit position `0` = `(x[0] >> 7) & 1`.
///
/// `out_len * b ≤ 8 * x.len()` 필요.
pub fn base_2_b(x: &[u8], b: u32, out_len: usize) -> Vec<u32> {
    let mut in_bit: usize = 0;
    let mut out = Vec::with_capacity(out_len);
    for _ in 0..out_len {
        let mut total: u32 = 0;
        for _ in 0..b {
            let byte = x[in_bit / 8];
            let bit = (byte >> (7 - (in_bit % 8))) & 1;
            total = (total << 1) | (bit as u32);
            in_bit += 1;
        }
        out.push(total);
    }
    out
}

/// FORS digest → k indices (각 A bits, big-endian).
pub fn fors_msg_to_indices<P: SlhParam>(md: &[u8]) -> Vec<u32> {
    base_2_b(md, P::A as u32, P::K)
}

/// FIPS 205 Algorithm 12 — `fors_skGen`. 한 FORS leaf 의 secret value.
///
/// ⚠️ `ForsPrf` (type=6) ADRS 사용 (FIPS 205 신규).
pub fn fors_sk_gen<H: HashFns>(
    sk_seed: &[u8],
    pk_seed: &H::Ctx,
    adrs: &Adrs,
    idx: u32,
) -> Vec<u8> {
    let mut sk_adrs = *adrs;
    let kp = u32::from_be_bytes(adrs.0[20..24].try_into().unwrap());
    sk_adrs.set_type_and_clear(AdrsType::ForsPrf);
    sk_adrs.set_keypair_address(kp);
    sk_adrs.set_tree_index(idx);
    H::prf(pk_seed, sk_seed, &sk_adrs)
}

/// FIPS 205 Algorithm 13 — `fors_node`. FORS subtree 의 재귀 treehash.
///
/// `i` = node horizontal index at height `z`. Leaves = `2^a`.
/// `z = 0` 의 leaf 값 = `F(PK.seed, ADRS, fors_sk_gen(i))`.
pub fn fors_node<H, P>(sk_seed: &[u8], i: u32, z: u32, pk_seed: &H::Ctx, adrs: &Adrs) -> Vec<u8>
where
    H: HashFns,
    P: SlhParam,
{
    if z == 0 {
        // Leaf — F(sk).
        let mut sk = fors_sk_gen::<H>(sk_seed, pk_seed, adrs, i);
        let mut leaf_adrs = *adrs;
        let kp = u32::from_be_bytes(adrs.0[20..24].try_into().unwrap());
        leaf_adrs.set_type_and_clear(AdrsType::ForsTree);
        leaf_adrs.set_keypair_address(kp);
        leaf_adrs.set_tree_height(0);
        leaf_adrs.set_tree_index(i);
        let leaf = H::f(pk_seed, &leaf_adrs, &sk);
        // auth-path 계산용 leaf 의 secret 은 서명에 노출되지 않음 — 즉시 zeroize.
        sk.zeroize();
        leaf
    } else {
        let lnode = fors_node::<H, P>(sk_seed, 2 * i, z - 1, pk_seed, adrs);
        let rnode = fors_node::<H, P>(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs);
        let mut node_adrs = *adrs;
        let kp = u32::from_be_bytes(adrs.0[20..24].try_into().unwrap());
        node_adrs.set_type_and_clear(AdrsType::ForsTree);
        node_adrs.set_keypair_address(kp);
        node_adrs.set_tree_height(z);
        node_adrs.set_tree_index(i);
        H::h(pk_seed, &node_adrs, &lnode, &rnode)
    }
}

/// FIPS 205 Algorithm 14 — `fors_sign`. k 개 tree 각각: sk leaf || auth path.
///
/// Output length = `K * (A + 1) * N` bytes.
pub fn fors_sign<H, P>(md: &[u8], sk_seed: &[u8], pk_seed: &H::Ctx, adrs: &Adrs) -> Vec<u8>
where
    H: HashFns,
    P: SlhParam,
{
    let indices = fors_msg_to_indices::<P>(md);
    let mut sig = Vec::with_capacity(P::K * (P::A + 1) * P::N);
    let tree_size = 1u32 << P::A;

    for (i, &idx_i) in indices.iter().enumerate() {
        // 1) secret leaf for tree i, leaf indices[i] (global leaf = i*2^a + indices[i]).
        let global_leaf = (i as u32) * tree_size + idx_i;
        let sk_i = fors_sk_gen::<H>(sk_seed, pk_seed, adrs, global_leaf);
        sig.extend_from_slice(&sk_i);

        // 2) auth path (a nodes).
        for j in 0..P::A as u32 {
            let s = (idx_i >> j) ^ 1;
            // global index at height j inside tree i:
            //   tree i's range at height j is [i * 2^(a-j), (i+1) * 2^(a-j))
            //   node s at height j in tree i has global index = i * 2^(a-j) + s
            let global_idx = (i as u32) * (tree_size >> j) + s;
            let auth_node = fors_node::<H, P>(sk_seed, global_idx, j, pk_seed, adrs);
            sig.extend_from_slice(&auth_node);
        }
    }

    debug_assert_eq!(sig.len(), P::K * (P::A + 1) * P::N);
    sig
}

/// FIPS 205 Algorithm 15 — `fors_pk_from_sig`. Auth path 로 FORS public key 복구.
///
/// Output = `T_k(PK.seed, FORS_ROOTS ADRS, root_0 || ... || root_{k-1})` (N bytes).
pub fn fors_pk_from_sig<H, P>(sig_fors: &[u8], md: &[u8], pk_seed: &H::Ctx, adrs: &Adrs) -> Vec<u8>
where
    H: HashFns,
    P: SlhParam,
{
    debug_assert_eq!(sig_fors.len(), P::K * (P::A + 1) * P::N);
    let indices = fors_msg_to_indices::<P>(md);
    let kp = u32::from_be_bytes(adrs.0[20..24].try_into().unwrap());
    let tree_size = 1u32 << P::A;

    let mut roots = Vec::with_capacity(P::K * P::N);
    let single_tree_sig_len = (P::A + 1) * P::N;

    for (i, &idx_i) in indices.iter().enumerate() {
        let tree_sig = &sig_fors[i * single_tree_sig_len..(i + 1) * single_tree_sig_len];
        let sk_i = &tree_sig[..P::N];

        // Leaf node = F(sk).
        let mut leaf_adrs = *adrs;
        leaf_adrs.set_type_and_clear(AdrsType::ForsTree);
        leaf_adrs.set_keypair_address(kp);
        leaf_adrs.set_tree_height(0);
        let global_leaf = (i as u32) * tree_size + idx_i;
        leaf_adrs.set_tree_index(global_leaf);
        let mut node_0 = H::f(pk_seed, &leaf_adrs, sk_i);

        // Climb tree.
        let mut tree_adrs = *adrs;
        tree_adrs.set_type_and_clear(AdrsType::ForsTree);
        tree_adrs.set_keypair_address(kp);
        let mut current_index = global_leaf;
        for j in 0..P::A as u32 {
            let auth_j = &tree_sig[((j as usize) + 1) * P::N..((j as usize) + 2) * P::N];
            tree_adrs.set_tree_height(j + 1);
            if (idx_i >> j) & 1 == 0 {
                current_index /= 2;
                tree_adrs.set_tree_index(current_index);
                node_0 = H::h(pk_seed, &tree_adrs, &node_0, auth_j);
            } else {
                current_index = (current_index - 1) / 2;
                tree_adrs.set_tree_index(current_index);
                node_0 = H::h(pk_seed, &tree_adrs, auth_j, &node_0);
            }
        }
        roots.extend_from_slice(&node_0);
    }

    // FORS_ROOTS 압축으로 단일 FORS public key 도출.
    let mut fors_pk_adrs = *adrs;
    fors_pk_adrs.set_type_and_clear(AdrsType::ForsRoots);
    fors_pk_adrs.set_keypair_address(kp);
    H::t_l(pk_seed, &fors_pk_adrs, &roots)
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
