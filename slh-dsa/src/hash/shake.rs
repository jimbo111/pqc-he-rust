//! FIPS 205 §11.1 — SHAKE256 변종.
//!
//! 6 함수 모두 `SHAKE256(input, 8n bits)` 로 통일 (PRF_msg, H_msg 의 output 은 다른 길이).
//! ADRS 는 32-byte raw (compressed 아님).
//!
//! ## ⚠️ 빌드 플래그 hazard — AVX-512 (audit PERF-10)
//!
//! SHAKE 변종의 비용은 사실상 `keccak::f1600` 호출 수다. `keccak` 0.1 의 portable 구현은 AVX-512 가 켜진
//! target 으로 컴파일하면 LLVM 이 round 를 512-bit vector 로 "자동 벡터화" 해 **2.2× 느려진다** —
//! AVX-512 Xeon 실측 (`f1600` 1 회): 기본 x86-64 387 ns, `-C target-cpu=x86-64-v3` 308 ns,
//! `-C target-cpu=native` (= AVX-512) **846 ns**. 즉 "최적화하려고" `target-cpu=native` 나 `x86-64-v4` 를
//! 주면 AVX-512 머신에서 SHAKE 서명 / 검증이 2 배 이상 느려진다. SHAKE 변종을 쓰는 배포는 기본 target
//! 또는 `x86-64-v3` 로 빌드하고, 플래그를 바꿨으면 서명 시간을 다시 잴 것. (SHA-2 변종은 Keccak 을 쓰지 않는다 —
//! SHA-NI 는 runtime 감지라 target 플래그와 무관.) 4-way batched Keccak 은 구현하지 않았다 (CONTRIBUTING.md "알려진 gap" 6).

use alloc::vec::Vec;
use zeroize::Zeroize;

use super::HashFns;
use crate::adrs::Adrs;

/// SHAKE256 기반 hash 함수 — N=16/24/32 generic.
///
/// `ShakeHash<16>` = SHA-2 의 SHAKE-128 변종에 대응 (보안 128-bit).
pub struct ShakeHash<const N: usize>;

/// SHAKE256 rate (bytes) = 1600/8 − 2·256/8.
const RATE: usize = 136;

/// SHAKE256 sponge 를 `keccak::f1600` 위에 직접 구현 (FIPS 202) — `out` 길이만큼 squeeze.
///
/// `sha3::Shake256` (hasher + XOF reader) 대비 F/H/PRF (입력 < 136 B, permutation 1 회) 에서 **2.1× 빠르다**
/// (실측 700 → 335 ns, 거의 bare `f1600` 341 ns) — SHAKE 변종 서명은 이 호출이 지배적 (REVIEW R-28 후속).
/// 같은 permutation 구현 (RustCrypto `keccak`) 을 쓰고, 결과는 `sha3` 와 byte 단위로 같다
/// (테스트 `direct_sponge_matches_sha3_for_all_lengths` + ACVP).
///
/// 입력은 136-byte 블록 버퍼를 거치지 않고 `[u64; 25]` lane 에 **직접 XOR** 한다 (audit PERF-7): 버퍼 복사와
/// 그 버퍼의 byte 단위 zeroize 가 없어지고, secret (`PRF` 의 `SK.seed`) 이 머무는 곳은 state 하나뿐 —
/// 사용 후 zeroize (이전 `sha3` hasher 는 drop 시 지우지 않았다, REVIEW R-14).
fn shake256_into(parts: &[&[u8]], out: &mut [u8]) {
    let mut st = [0u64; 25];
    // rate 안의 byte 위치 (0..RATE). lane = pos / 8, lane 안 byte = pos % 8 (little-endian).
    let mut pos = 0usize;
    for part in parts {
        let mut data: &[u8] = part;
        // ① lane 경계까지 (또는 남은 입력이 8 bytes 미만이면 끝까지) byte 단위.
        while !data.is_empty() && (pos % 8 != 0 || data.len() < 8) {
            st[pos / 8] ^= (data[0] as u64) << (8 * (pos % 8));
            pos += 1;
            data = &data[1..];
            if pos == RATE {
                keccak::f1600(&mut st);
                pos = 0;
            }
        }
        // ② lane 단위 (RATE 는 8 의 배수라 permutation 뒤에도 정렬 유지).
        while data.len() >= 8 {
            st[pos / 8] ^= u64::from_le_bytes(data[..8].try_into().expect("8 bytes"));
            pos += 8;
            data = &data[8..];
            if pos == RATE {
                keccak::f1600(&mut st);
                pos = 0;
            }
        }
        // ③ 꼬리 (< 8 bytes, lane 경계에서 시작 → RATE 에 닿지 않는다).
        for &b in data {
            st[pos / 8] ^= (b as u64) << (8 * (pos % 8));
            pos += 1;
        }
    }
    // SHAKE 도메인 분리 0x1F + pad10*1.
    st[pos / 8] ^= 0x1Fu64 << (8 * (pos % 8));
    st[RATE / 8 - 1] ^= 0x80u64 << 56;
    keccak::f1600(&mut st);
    let mut written = 0;
    loop {
        for (i, byte) in out[written..].iter_mut().take(RATE).enumerate() {
            *byte = (st[i / 8] >> (8 * (i % 8))) as u8;
        }
        written = (written + RATE).min(out.len());
        if written == out.len() {
            break;
        }
        keccak::f1600(&mut st);
    }
    st.zeroize();
}

/// WOTS+ chain (audit PERF-7): `x ← F^steps(x)`, `F = SHAKE256(PK.seed ‖ ADRS ‖ M)[..N]`.
///
/// 입력 `PK.seed ‖ ADRS ‖ M` 은 2N + 32 ≤ 96 bytes < rate — 항상 permutation 1 회. N 이 8 의 배수이면
/// 모든 필드가 lane 에 정렬되므로, padding 까지 넣은 **lane template** 을 chain 당 한 번 만들고 step 마다
///
/// - hash address (ADRS[28..32] = 절대 byte N+28..N+32 → lane `(N+24)/8` 의 상위 32 bit, big-endian 값) 와
/// - `M` (lane `(N+32)/8` 부터 `N/8` 개)
///
/// 만 채워 permutation 한다. 출력의 앞 N bytes = lane `0..N/8` 이 다음 step 의 `M`. byte ↔ lane 변환은
/// chain 의 처음과 끝에만 있다. 중간값 (WOTS+ secret 파생) 은 chain 끝에서 한 번 zeroize.
fn shake_chain<const N: usize>(ctx: &[u8; N], adrs: &Adrs, x: &mut [u8], start: u32, steps: u32) {
    if N % 8 != 0 || N > 32 || x.len() != N {
        // FIPS 205 의 N (16 / 24 / 32) 밖 — lane 정렬 가정이 깨지므로 기준 구현으로.
        return super::chain_by_f::<ShakeHash<N>>(ctx, adrs, x, start, steps);
    }
    let lanes = N / 8;
    let le = |b: &[u8]| u64::from_le_bytes(b.try_into().expect("8 bytes"));
    let mut tmpl = [0u64; 25];
    for (lane, c) in tmpl.iter_mut().zip(ctx.chunks_exact(8)) {
        *lane = le(c);
    }
    for (lane, c) in tmpl[lanes..].iter_mut().zip(adrs.as_bytes().chunks_exact(8)) {
        *lane = le(c);
    }
    let ha = (N + 24) / 8; // hash address 가 든 lane
    let m0 = (N + 32) / 8; // M 의 첫 lane
    tmpl[ha] &= 0xFFFF_FFFF; // hash address 자리 비움 (step 마다 채움)
    tmpl[m0 + lanes] = 0x1F; // 절대 byte 2N+32 — SHAKE 도메인 분리
    tmpl[RATE / 8 - 1] ^= 0x80u64 << 56; // pad10*1 의 마지막 bit

    let mut cur = [0u64; 4];
    for (lane, c) in cur.iter_mut().zip(x.chunks_exact(8)) {
        *lane = le(c);
    }
    let mut st = [0u64; 25];
    for j in start..start + steps {
        st = tmpl;
        st[ha] |= (j.swap_bytes() as u64) << 32;
        st[m0..m0 + lanes].copy_from_slice(&cur[..lanes]);
        keccak::f1600(&mut st);
        cur[..lanes].copy_from_slice(&st[..lanes]);
    }
    for (c, lane) in x.chunks_exact_mut(8).zip(&cur) {
        c.copy_from_slice(&lane.to_le_bytes());
    }
    st.zeroize();
    cur.zeroize();
}

/// 내부 SHAKE256 호출 — 가변 input parts 를 합쳐 `out_bytes` squeeze.
fn shake256(out_bytes: usize, parts: &[&[u8]]) -> Vec<u8> {
    let mut out = alloc::vec![0u8; out_bytes];
    shake256_into(parts, &mut out);
    out
}

impl<const N: usize> super::sealed::Sealed for ShakeHash<N> {}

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
        shake256_into(&[ctx, adrs.as_bytes(), m_1], out);
    }

    fn chain_inplace(ctx: &[u8; N], adrs: &Adrs, x: &mut [u8], start: u32, steps: u32) {
        shake_chain::<N>(ctx, adrs, x, start, steps);
    }

    fn h(ctx: &[u8; N], adrs: &Adrs, m_left: &[u8], m_right: &[u8]) -> Vec<u8> {
        shake256(N, &[ctx, adrs.as_bytes(), m_left, m_right])
    }

    fn h_into(ctx: &[u8; N], adrs: &Adrs, m_left: &[u8], m_right: &[u8], out: &mut [u8]) {
        shake256_into(&[ctx, adrs.as_bytes(), m_left, m_right], out);
    }

    fn t_l(ctx: &[u8; N], adrs: &Adrs, m: &[u8]) -> Vec<u8> {
        shake256(N, &[ctx, adrs.as_bytes(), m])
    }

    fn t_l_into(ctx: &[u8; N], adrs: &Adrs, m: &[u8], out: &mut [u8]) {
        shake256_into(&[ctx, adrs.as_bytes(), m], out);
    }

    fn prf_into(ctx: &[u8; N], sk_seed: &[u8], adrs: &Adrs, out: &mut [u8]) {
        shake256_into(&[ctx, adrs.as_bytes(), sk_seed], out);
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


    /// 직접 구현한 sponge 가 RustCrypto `sha3::Shake256` 과 byte 단위로 같다 — 입력 0..=700 B (rate 136 의
    /// 경계 ±1, 여러 조각), 출력 1..=300 B (squeeze 경계).
    #[test]
    fn direct_sponge_matches_sha3_for_all_lengths() {
        use sha3::digest::{ExtendableOutput, Update, XofReader};
        let data: Vec<u8> = (0..700u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        let reference = |parts: &[&[u8]], out_len: usize| {
            let mut h = sha3::Shake256::default();
            for p in parts {
                h.update(p);
            }
            let mut out = alloc::vec![0u8; out_len];
            h.finalize_xof().read(&mut out);
            out
        };
        let mut lens: Vec<usize> = (0..=300).collect();
        lens.extend([407, 408, 409, 543, 544, 545, 680, 700]);
        for &len in &lens {
            let msg = &data[..len];
            let split = len / 3;
            for out_len in [1usize, 16, 32, 135, 136, 137, 300] {
                let got = shake256(out_len, &[&msg[..split], &msg[split..]]);
                assert_eq!(got, reference(&[msg], out_len), "len {len} out {out_len}");
            }
        }
    }

    /// lane 직접 흡수의 세 경로 (byte 단위 선두 / lane 단위 / 꼬리) 가 조각 경계 위치와 무관하게 맞다 —
    /// 모든 (첫 조각 길이 0..=17, 둘째 조각 길이 0..=17) 조합 + 나머지, rate 경계를 넘는 총 길이 포함.
    #[test]
    fn direct_sponge_matches_sha3_for_all_part_alignments() {
        use sha3::digest::{ExtendableOutput, Update, XofReader};
        let data: Vec<u8> = (0..300u32).map(|i| (i.wrapping_mul(40503) >> 7) as u8).collect();
        for total in [0usize, 5, 31, 64, 127, 135, 136, 137, 150, 271, 272, 273, 300] {
            let msg = &data[..total];
            let mut h = sha3::Shake256::default();
            h.update(msg);
            let mut want = [0u8; 48];
            h.finalize_xof().read(&mut want);
            for a in 0..=17usize.min(total) {
                for b in 0..=17usize.min(total - a) {
                    let got = shake256(48, &[&msg[..a], &msg[a..a + b], &[], &msg[a + b..]]);
                    assert_eq!(got, want, "total {total} parts {a}/{b}");
                }
            }
        }
    }
}
