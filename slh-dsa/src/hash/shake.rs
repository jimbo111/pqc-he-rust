//! FIPS 205 §11.1 — SHAKE256 변종.
//!
//! 6 함수 모두 `SHAKE256(input, 8n bits)` 로 통일 (PRF_msg, H_msg 의 output 은 다른 길이).
//! ADRS 는 32-byte raw (compressed 아님).

use alloc::vec::Vec;
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};

use super::HashFns;
use crate::adrs::Adrs;

/// SHAKE256 기반 hash 함수 — N=16/24/32 generic.
///
/// `ShakeHash<16>` = SHA-2 의 SHAKE-128 변종에 대응 (보안 128-bit).
pub struct ShakeHash<const N: usize>;

/// 내부 SHAKE256 호출 — 가변 input parts 를 합쳐 squeeze.
fn shake256(out_bytes: usize, parts: &[&[u8]]) -> Vec<u8> {
    let mut hasher = Shake256::default();
    for p in parts {
        hasher.update(p);
    }
    let mut reader = hasher.finalize_xof();
    let mut out = alloc::vec![0u8; out_bytes];
    reader.read(&mut out);
    out
}

impl<const N: usize> HashFns for ShakeHash<N> {
    const N: usize = N;
    /// SHAKE 는 `PK.seed` 바이트 그대로 — 16–32 byte 흡수는 permutation 을 일으키지 않아,
    /// 흡수 상태 (200 + 136 bytes) 를 복제하는 것보다 다시 흡수하는 쪽이 빠르다 (실측).
    type Ctx = [u8; N];

    fn ctx(pk_seed: &[u8]) -> [u8; N] {
        pk_seed.try_into().expect("PK.seed must be N bytes")
    }

    fn f(ctx: &[u8; N], adrs: &Adrs, m_1: &[u8]) -> Vec<u8> {
        shake256(N, &[ctx, adrs.as_bytes(), m_1])
    }

    fn f_into(ctx: &[u8; N], adrs: &Adrs, m_1: &[u8], out: &mut [u8]) {
        let mut hasher = Shake256::default();
        hasher.update(ctx);
        hasher.update(adrs.as_bytes());
        hasher.update(m_1);
        hasher.finalize_xof().read(out);
    }

    fn h(ctx: &[u8; N], adrs: &Adrs, m_left: &[u8], m_right: &[u8]) -> Vec<u8> {
        shake256(N, &[ctx, adrs.as_bytes(), m_left, m_right])
    }

    fn t_l(ctx: &[u8; N], adrs: &Adrs, m: &[u8]) -> Vec<u8> {
        shake256(N, &[ctx, adrs.as_bytes(), m])
    }

    fn prf(ctx: &[u8; N], sk_seed: &[u8], adrs: &Adrs) -> Vec<u8> {
        // FIPS 205 §11.1: PRF(PK.seed, SK.seed, ADRS) = SHAKE256(PK.seed || ADRS || SK.seed, 8n)
        shake256(N, &[ctx, adrs.as_bytes(), sk_seed])
    }

    fn prf_msg(sk_prf: &[u8], opt_rand: &[u8], msg: &[u8]) -> Vec<u8> {
        // FIPS 205 §11.1: PRF_msg(SK.prf, opt_rand, M) = SHAKE256(SK.prf || opt_rand || M, 8n)
        shake256(N, &[sk_prf, opt_rand, msg])
    }

    fn h_msg(r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg: &[u8], out_bytes: usize) -> Vec<u8> {
        // FIPS 205 §11.1: H_msg(R, PK.seed, PK.root, M) = SHAKE256(R || PK.seed || PK.root || M, 8m)
        shake256(out_bytes, &[r, pk_seed, pk_root, msg])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cross_test_harness::hex;
    use crate::adrs::AdrsType;

    // === Output length 검증 ===

    #[test]
    fn f_output_length_n16() {
        let pk = [0u8; 16];
        let adrs = Adrs::new();
        let m = [0u8; 16];
        assert_eq!(ShakeHash::<16>::f(&ShakeHash::<16>::ctx(&pk), &adrs, &m).len(), 16);
    }

    #[test]
    fn f_output_length_n24() {
        let pk = [0u8; 24];
        let adrs = Adrs::new();
        let m = [0u8; 24];
        assert_eq!(ShakeHash::<24>::f(&ShakeHash::<24>::ctx(&pk), &adrs, &m).len(), 24);
    }

    #[test]
    fn f_output_length_n32() {
        let pk = [0u8; 32];
        let adrs = Adrs::new();
        let m = [0u8; 32];
        assert_eq!(ShakeHash::<32>::f(&ShakeHash::<32>::ctx(&pk), &adrs, &m).len(), 32);
    }

    #[test]
    fn h_msg_arbitrary_length() {
        let r = [1u8; 16];
        let pk_seed = [2u8; 16];
        let pk_root = [3u8; 16];
        let msg = [4u8; 64];
        // Phase 3 에서 m 임의 — 실제 사용은 h_msg_out_bytes() 결과.
        let out = ShakeHash::<16>::h_msg(&r, &pk_seed, &pk_root, &msg, 34);
        assert_eq!(out.len(), 34);
    }

    // === Determinism ===

    #[test]
    fn f_deterministic() {
        let pk = [0xAAu8; 16];
        let mut adrs = Adrs::new();
        adrs.set_layer_address(1);
        let m = [0xBBu8; 16];
        let h1 = ShakeHash::<16>::f(&ShakeHash::<16>::ctx(&pk), &adrs, &m);
        let h2 = ShakeHash::<16>::f(&ShakeHash::<16>::ctx(&pk), &adrs, &m);
        assert_eq!(h1, h2);
    }

    // === Context separation — different ADRS → different output ===

    #[test]
    fn different_adrs_different_output() {
        let pk = [0x11u8; 16];
        let m = [0x22u8; 16];

        let mut a1 = Adrs::new();
        a1.set_type_and_clear(AdrsType::WotsHash);
        let mut a2 = Adrs::new();
        a2.set_type_and_clear(AdrsType::WotsPrf);

        let h1 = ShakeHash::<16>::f(&ShakeHash::<16>::ctx(&pk), &a1, &m);
        let h2 = ShakeHash::<16>::f(&ShakeHash::<16>::ctx(&pk), &a2, &m);
        assert_ne!(h1, h2, "WotsHash vs WotsPrf 의 ADRS 가 같은 hash 를 내면 안됨");
    }

    #[test]
    fn different_pk_seed_different_output() {
        let pk1 = [0x11u8; 16];
        let pk2 = [0x22u8; 16];
        let adrs = Adrs::new();
        let m = [0x33u8; 16];

        let h1 = ShakeHash::<16>::f(&ShakeHash::<16>::ctx(&pk1), &adrs, &m);
        let h2 = ShakeHash::<16>::f(&ShakeHash::<16>::ctx(&pk2), &adrs, &m);
        assert_ne!(h1, h2);
    }

    #[test]
    fn different_chain_address_different_output() {
        let pk = [0xAAu8; 16];
        let m = [0xBBu8; 16];

        let mut a1 = Adrs::new();
        a1.set_chain_address(0);
        let mut a2 = Adrs::new();
        a2.set_chain_address(1);

        let h1 = ShakeHash::<16>::f(&ShakeHash::<16>::ctx(&pk), &a1, &m);
        let h2 = ShakeHash::<16>::f(&ShakeHash::<16>::ctx(&pk), &a2, &m);
        assert_ne!(h1, h2);
    }

    // === F vs H — 입력 길이 다름에도 같은 SHAKE256 primitive ===

    #[test]
    fn h_two_input_concat() {
        // H(pk, adrs, m1, m2) 는 SHAKE256(pk || adrs || m1 || m2) 와 같아야 함.
        // 즉 F(pk, adrs, m1||m2) 와 결과 일치 (concat 동일 시).
        let pk = [0x11u8; 16];
        let adrs = Adrs::new();
        let m_left = [0xAAu8; 16];
        let m_right = [0xBBu8; 16];

        let h_result = ShakeHash::<16>::h(&ShakeHash::<16>::ctx(&pk), &adrs, &m_left, &m_right);

        let mut concat = alloc::vec::Vec::with_capacity(32);
        concat.extend_from_slice(&m_left);
        concat.extend_from_slice(&m_right);
        let f_result = ShakeHash::<16>::f(&ShakeHash::<16>::ctx(&pk), &adrs, &concat);

        assert_eq!(h_result, f_result, "H 와 F (concat input) 가 같은 SHAKE 호출이어야");
    }

    // === PRF_msg, H_msg domain separation ===

    #[test]
    fn prf_msg_uses_sk_prf_not_pk_seed() {
        let sk_prf = [0x55u8; 16];
        let opt = [0xAAu8; 16];
        let msg = [0xFFu8; 64];

        let out = ShakeHash::<16>::prf_msg(&sk_prf, &opt, &msg);
        assert_eq!(out.len(), 16);

        // sk_prf 변경 시 다른 output
        let sk_prf2 = [0x66u8; 16];
        let out2 = ShakeHash::<16>::prf_msg(&sk_prf2, &opt, &msg);
        assert_ne!(out, out2);
    }

    #[test]
    fn h_msg_uses_pk_root() {
        // pk_root 변경 시 H_msg output 변경.
        let r = [0x11u8; 16];
        let pk_seed = [0x22u8; 16];
        let pk_root1 = [0x33u8; 16];
        let pk_root2 = [0x44u8; 16];
        let msg = [0x55u8; 16];

        let h1 = ShakeHash::<16>::h_msg(&r, &pk_seed, &pk_root1, &msg, 34);
        let h2 = ShakeHash::<16>::h_msg(&r, &pk_seed, &pk_root2, &msg, 34);
        assert_ne!(h1, h2);
    }

    // === Known SHAKE256 test vector — sanity check the underlying primitive ===

    #[test]
    fn shake256_empty_input_known_vector() {
        // NIST SHAKE256 KAT: SHAKE256("", 32 bytes) =
        // 46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f
        // (from sha3 reference test vectors)
        let out = shake256(32, &[]);
        let expected = hex::decode(
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        );
        assert_eq!(out, expected);
    }

}
