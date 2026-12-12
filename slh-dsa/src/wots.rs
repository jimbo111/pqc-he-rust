//! FIPS 205 §5 — WOTS+ (Winternitz One-Time Signature Plus).
//!
//! 단일 message 를 서명. SLH-DSA 내부에서 XMSS 의 각 leaf 에 인스턴스화됨.
//!
//! 주요 함수:
//! - [`base_w`] — message bytes → base-w digit 시퀀스 (big-endian).
//! - [`chain`] — F 를 i..i+s 번 반복 적용.
//! - [`wots_pkgen`] — sk_seed 로부터 public key 생성.
//! - [`wots_sign`] / [`wots_pk_from_sig`] — sign + verify path public-key 복구.
//!
//! ⚠️ FIPS 205 변경: secret key 유도에 **`WotsPrf` (type=5) ADRS** 사용. Round-3 는 `WotsHash` 재사용.
//!
//! ## 버퍼 규율 (audit SLH-2)
//!
//! `*_into` 함수가 본체다 — 결과를 호출자가 준 `&mut [u8]` (최종 서명 버퍼의 sub-slice) 에 직접 쓰고,
//! 임시값은 stack 배열에 두고 사용 후 zeroize 한다. heap 할당이 없으므로 서명 원소의 사본이 해제된 heap
//! 블록에 남지 않는다 (verify-before-release 가 서명을 폐기할 때 `sig.zeroize()` 하나로 충분).
//! `Vec` 을 반환하는 같은 이름의 함수는 테스트 / KAT 용 얇은 wrapper.

use zeroize::Zeroize;

use crate::adrs::{Adrs, AdrsType};
use crate::hash::HashFns;
use crate::params::SlhParam;

/// WOTS+ chain 값 전체 (`LEN · N` bytes) 의 최대 크기 — FIPS 205 Table 2 에서 LEN ≤ 67, N ≤ 32.
pub(crate) const MAX_WOTS_BYTES: usize = MAX_WOTS_LEN * 32;

/// WOTS+ chain 개수 `LEN` 의 최대값 (FIPS 205 Table 2: N = 32 → LEN1 = 64, LEN2 = 3).
pub(crate) const MAX_WOTS_LEN: usize = 67;

/// FIPS 205 Algorithm 1 — `base_w`. `x` (byte slice) → `out.len()` digits in base `w`, **big-endian**,
/// 호출자 버퍼에 (heap 할당 없음).
///
/// w=16 의 경우 nibble 단위 추출. `x.len() ≥ ceil(out.len() * log2(w) / 8)` 필요.
///
/// Only `w ∈ {2, 4, 16, 256}` (a power of two whose bit width divides 8) is supported: a byte is
/// consumed whole, so any other `w` would leave the bit counter misaligned. Panics otherwise.
pub fn base_w_into(x: &[u8], w: usize, out: &mut [u8]) {
    assert!(matches!(w, 2 | 4 | 16 | 256), "base_w supports only w in {{2, 4, 16, 256}}");
    let log_w = (w as u32).trailing_zeros() as usize; // w=16 → 4
    let mut total: u32 = 0;
    let mut bits: usize = 0;
    let mut consumed_in: usize = 0;
    for o in out.iter_mut() {
        if bits == 0 {
            total = x[consumed_in] as u32;
            consumed_in += 1;
            bits = 8;
        }
        bits -= log_w;
        *o = ((total >> bits) & (w as u32 - 1)) as u8;
    }
}

/// [`base_w_into`] 의 `Vec` wrapper (테스트 / KAT 용).
pub fn base_w(x: &[u8], w: usize, out_len: usize) -> Vec<u8> {
    let mut out = vec![0u8; out_len];
    base_w_into(x, w, &mut out);
    out
}

/// WOTS+ message digits + checksum digits (총 `LEN` 개) 를 `out` (`LEN` 원소) 에 — heap 할당 없음.
///
/// FIPS 205 §5.3 — checksum = `Σ(w-1 - msg[i])`, left-shifted, then base_w over LEN2 digits.
pub fn msg_to_chain_digits_into<P: SlhParam>(msg: &[u8], out: &mut [u8]) {
    assert_eq!(msg.len(), P::N, "WOTS+ message length must equal n");
    assert_eq!(out.len(), P::LEN, "WOTS+ digit buffer must hold LEN digits");
    let (digits, csum_digits) = out.split_at_mut(P::LEN1);
    base_w_into(msg, P::W, digits);

    // Checksum
    let mut csum: u64 = 0;
    for d in digits.iter() {
        csum += (P::W as u64 - 1) - (*d as u64);
    }
    // Left-shift so checksum fits in LEN2 base-w digits = LEN2 * log2(w) bits.
    // FIPS 205: csum << ((8 - ((LEN2 * lg_w) % 8)) % 8).
    let lg_w = (P::W as u32).trailing_zeros() as usize;
    let shift = (8 - ((P::LEN2 * lg_w) % 8)) % 8;
    csum <<= shift;
    let csum_bytes_len = (P::LEN2 * lg_w).div_ceil(8);
    let csum_be = csum.to_be_bytes();
    // Take last `csum_bytes_len` bytes of u64 big-endian repr.
    base_w_into(&csum_be[8 - csum_bytes_len..], P::W, csum_digits);
}

/// [`msg_to_chain_digits_into`] 의 `Vec` wrapper (테스트 / KAT 용 — 서명 / 검증 경로는 stack 버퍼를 쓴다).
pub fn msg_to_chain_digits<P: SlhParam>(msg: &[u8]) -> Vec<u8> {
    let mut digits = vec![0u8; P::LEN];
    msg_to_chain_digits_into::<P>(msg, &mut digits);
    digits
}

/// FIPS 205 Algorithm 5 — chain function. `x_in` 에서 시작해 F 를 `s` 번 적용 (`i..i+s`).
///
/// 각 iteration 마다 `adrs.set_hash_address(j)` 로 chain 내 위치 명시.
/// 테스트 / KAT 용 wrapper — 내부 경로는 [`HashFns::chain_inplace`] 를 서명 버퍼 위에서 직접 부른다.
pub fn chain<H: HashFns>(x_in: &[u8], i: u32, s: u32, pk_seed: &H::Ctx, adrs: &Adrs) -> Vec<u8> {
    let mut out = x_in.to_vec();
    H::chain_inplace(pk_seed, adrs, &mut out, i, s);
    out
}

/// keypair context `kp` 의 chain `0..LEN` 각각의 ADRS — `ty` = `WotsPrf` (secret 원소 유도, FIPS 205 신규) 또는
/// `WotsHash` (chain). keypair_address 는 유지, chain address = `i`.
#[inline]
fn chain_addresses(kp: &Adrs, ty: AdrsType, out: &mut [Adrs]) {
    let mut base = *kp;
    base.set_type_and_clear(ty);
    copy_keypair_address(kp, &mut base);
    for (i, a) in out.iter_mut().enumerate() {
        *a = base;
        a.set_chain_address(i as u32);
    }
}

/// WotsPk type ADRS (T_len 압축용).
#[inline]
fn pk_address(kp: &Adrs) -> Adrs {
    let mut a = *kp;
    a.set_type_and_clear(AdrsType::WotsPk);
    copy_keypair_address(kp, &mut a);
    a
}

/// FIPS 205 Algorithm 6 — `wots_pkGen`. WOTS+ keypair 의 public key (`n` bytes) 를 `out` 에.
///
/// Input: `sk_seed`, `pk_seed`, `adrs` (WOTS+ keypair context — type/keypair_address 설정).
pub fn wots_pkgen_into<H, P>(sk_seed: &[u8], pk_seed: &H::Ctx, adrs: &Adrs, out: &mut [u8])
where
    H: HashFns,
    P: SlhParam,
{
    let n = P::N;
    assert_eq!(out.len(), n);
    let mut buf = [0u8; MAX_WOTS_BYTES];
    let tmp = &mut buf[..P::LEN * n];
    let mut adrs_buf = [Adrs::new(); MAX_WOTS_LEN];
    let chain_adrs = &mut adrs_buf[..P::LEN];
    // 1) secret element LEN 개를 tmp 에 직접 (WotsPrf ADRS) — 서로 독립이라 hash 구현이 묶어서 계산한다.
    chain_addresses(adrs, AdrsType::WotsPrf, chain_adrs);
    H::prf_many(pk_seed, sk_seed, chain_adrs, tmp);
    // 2) 그 자리에서 각각 w−1 회 chain (WotsHash ADRS) — 별도 사본 없음.
    chain_addresses(adrs, AdrsType::WotsHash, chain_adrs);
    H::chains_inplace(pk_seed, chain_adrs, tmp, &[0u8; MAX_WOTS_LEN][..P::LEN], &[(P::W - 1) as u8; MAX_WOTS_LEN][..P::LEN]);
    // 3) WotsPk type 으로 T_len 압축.
    H::t_l_into(pk_seed, &pk_address(adrs), tmp, out);
    tmp.zeroize();
}

/// [`wots_pkgen_into`] 의 `Vec` wrapper.
pub fn wots_pkgen<H, P>(sk_seed: &[u8], pk_seed: &H::Ctx, adrs: &Adrs) -> Vec<u8>
where
    H: HashFns,
    P: SlhParam,
{
    let mut out = vec![0u8; P::N];
    wots_pkgen_into::<H, P>(sk_seed, pk_seed, adrs, &mut out);
    out
}

/// FIPS 205 Algorithm 7 — `wots_sign`. WOTS+ 서명 (`LEN * N` bytes) 을 `out` 에 직접 쓴다.
///
/// Input: `msg` (n bytes), `sk_seed`, `pk_seed`, `adrs` (WOTS+ keypair context).
pub fn wots_sign_into<H, P>(msg: &[u8], sk_seed: &[u8], pk_seed: &H::Ctx, adrs: &Adrs, out: &mut [u8])
where
    H: HashFns,
    P: SlhParam,
{
    let n = P::N;
    assert_eq!(out.len(), P::LEN * n);
    let mut digit_buf = [0u8; MAX_WOTS_LEN];
    let digits = &mut digit_buf[..P::LEN];
    msg_to_chain_digits_into::<P>(msg, digits);
    let mut adrs_buf = [Adrs::new(); MAX_WOTS_LEN];
    let chain_adrs = &mut adrs_buf[..P::LEN];
    // sk_i = PRF(WotsPrf ADRS) 를 서명 slot 에 받고 그 자리에서 d_i 회 chain (d_i = 0 이면 sk_i 가 곧 서명 원소).
    chain_addresses(adrs, AdrsType::WotsPrf, chain_adrs);
    H::prf_many(pk_seed, sk_seed, chain_adrs, out);
    chain_addresses(adrs, AdrsType::WotsHash, chain_adrs);
    H::chains_inplace(pk_seed, chain_adrs, out, &[0u8; MAX_WOTS_LEN][..P::LEN], digits);
}

/// [`wots_sign_into`] 의 `Vec` wrapper.
pub fn wots_sign<H, P>(msg: &[u8], sk_seed: &[u8], pk_seed: &H::Ctx, adrs: &Adrs) -> Vec<u8>
where
    H: HashFns,
    P: SlhParam,
{
    let mut sig = vec![0u8; P::LEN * P::N];
    wots_sign_into::<H, P>(msg, sk_seed, pk_seed, adrs, &mut sig);
    sig
}

/// FIPS 205 Algorithm 8 — `wots_pkFromSig`. Verify path 의 public key (`n` bytes) 를 `out` 에.
///
/// 각 chain 을 `(w-1 - d_i)` 만큼 추가 적용 → T_len 압축.
pub fn wots_pk_from_sig_into<H, P>(sig: &[u8], msg: &[u8], pk_seed: &H::Ctx, adrs: &Adrs, out: &mut [u8])
where
    H: HashFns,
    P: SlhParam,
{
    let n = P::N;
    assert_eq!(sig.len(), P::LEN * n);
    assert_eq!(out.len(), n);
    let mut digit_buf = [0u8; MAX_WOTS_LEN];
    let digits = &mut digit_buf[..P::LEN];
    msg_to_chain_digits_into::<P>(msg, digits);
    let mut buf = [0u8; MAX_WOTS_BYTES];
    let tmp = &mut buf[..P::LEN * n];
    tmp.copy_from_slice(sig);
    let mut adrs_buf = [Adrs::new(); MAX_WOTS_LEN];
    let chain_adrs = &mut adrs_buf[..P::LEN];
    chain_addresses(adrs, AdrsType::WotsHash, chain_adrs);
    // chain i: hash index d_i 에서 시작해 (w−1 − d_i) 회 더.
    let mut steps_buf = [0u8; MAX_WOTS_LEN];
    let steps = &mut steps_buf[..P::LEN];
    for (s, &d) in steps.iter_mut().zip(digits.iter()) {
        *s = (P::W - 1) as u8 - d;
    }
    H::chains_inplace(pk_seed, chain_adrs, tmp, digits, steps);
    H::t_l_into(pk_seed, &pk_address(adrs), tmp, out);
    // d = w−1 인 원소는 서명 bytes 그대로다 — 자체 검증이 폐기할 서명의 사본을 stack 에 남기지 않는다.
    tmp.zeroize();
}

/// [`wots_pk_from_sig_into`] 의 `Vec` wrapper.
pub fn wots_pk_from_sig<H, P>(sig: &[u8], msg: &[u8], pk_seed: &H::Ctx, adrs: &Adrs) -> Vec<u8>
where
    H: HashFns,
    P: SlhParam,
{
    let mut out = vec![0u8; P::N];
    wots_pk_from_sig_into::<H, P>(sig, msg, pk_seed, adrs, &mut out);
    out
}

/// keypair_address 필드만 src → dst 복사 (set_type_and_clear 가 클리어한 후 재설정).
#[inline]
fn copy_keypair_address(src: &Adrs, dst: &mut Adrs) {
    dst.set_keypair_address(src.keypair_address());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::shake::ShakeHash;
    use crate::params::SlhDsaShake128f;

    // === base_w 단위 테스트 ===

    #[test]
    fn base_w_w16_nibble_extraction() {
        // 0xAB → high nibble first (big-endian)
        assert_eq!(base_w(&[0xAB], 16, 2), vec![0xA, 0xB]);
        assert_eq!(base_w(&[0x12, 0x34], 16, 4), vec![0x1, 0x2, 0x3, 0x4]);
    }

    #[test]
    fn base_w_partial_consumption() {
        // 3 digits from 2 bytes → only consumes top 12 bits of input.
        assert_eq!(base_w(&[0xAB, 0xCD], 16, 3), vec![0xA, 0xB, 0xC]);
    }

    /// A digit width that does not divide 8 used to underflow the bit counter (panic in debug,
    /// silently wrong digits in release). Unsupported `w` is rejected up front.
    #[test]
    fn base_w_rejects_unsupported_w() {
        for w in [0usize, 1, 3, 8, 32, 64, 512] {
            let r = std::panic::catch_unwind(|| base_w(&[0xFF; 3], w, 3));
            let msg = *r.expect_err("unsupported w must panic").downcast::<&str>().expect("static message");
            assert!(msg.contains("base_w supports only"), "w={w}: unexpected panic: {msg}");
        }
        assert_eq!(base_w(&[0xB4], 2, 8), vec![1, 0, 1, 1, 0, 1, 0, 0]);
        assert_eq!(base_w(&[0xB4], 4, 4), vec![2, 3, 1, 0]);
        assert_eq!(base_w(&[0xB4, 0x01], 256, 2), vec![0xB4, 0x01]);
    }

    // === msg_to_chain_digits === SHAKE-128f: LEN1=32, LEN2=3, LEN=35.

    #[test]
    fn msg_digits_total_len_shake_128f() {
        let msg = [0u8; 16];
        let d = msg_to_chain_digits::<SlhDsaShake128f>(&msg);
        assert_eq!(d.len(), 35);
    }

    #[test]
    fn msg_digits_all_zero_msg_has_max_checksum() {
        // M = 0 → all msg digits = 0 → csum = LEN1 * (w-1) = 32 * 15 = 480 = 0x1E0.
        // shift = (8 - (LEN2*4) % 8) % 8 = (8 - 12%8) % 8 = (8 - 4) % 8 = 4.
        // 480 << 4 = 7680 = 0x1E00. csum_bytes_len = ceil(LEN2*4/8) = ceil(12/8) = 2 bytes.
        // 0x1E00 last 2 bytes big-endian = [0x1E, 0x00]. base_w → [0x1, 0xE, 0x0].
        let msg = [0u8; 16];
        let d = msg_to_chain_digits::<SlhDsaShake128f>(&msg);
        let csum_digits = &d[32..35];
        assert_eq!(csum_digits, &[0x1, 0xE, 0x0]);
    }

    #[test]
    fn msg_digits_max_msg_has_zero_checksum() {
        // M = 0xFF.. → all msg digits = 0xF → csum = 0. → csum digits = [0,0,0].
        let msg = [0xFFu8; 16];
        let d = msg_to_chain_digits::<SlhDsaShake128f>(&msg);
        let csum_digits = &d[32..35];
        assert_eq!(csum_digits, &[0, 0, 0]);
    }

    // === chain ===

    #[test]
    fn chain_zero_iterations_returns_input() {
        let x = [0xAAu8; 16];
        let pk_seed = [0xBBu8; 16];
        let adrs = Adrs::new();
        let out = chain::<ShakeHash<16>>(&x, 0, 0, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        assert_eq!(out, x);
    }

    #[test]
    fn chain_one_iteration_equals_f() {
        let x = [0xAAu8; 16];
        let pk_seed = [0xBBu8; 16];
        let mut adrs = Adrs::new();
        adrs.set_hash_address(7);     // initial value 무시되어야 (chain 이 i 로 재설정)
        let chained = chain::<ShakeHash<16>>(&x, 5, 1, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        // chain(i=5, s=1) → set_hash_address(5), F(pk, adrs, x).
        let mut expected_adrs = adrs;
        expected_adrs.set_hash_address(5);
        let expected = ShakeHash::<16>::f(&ShakeHash::<16>::ctx(&pk_seed), &expected_adrs, &x);
        assert_eq!(chained, expected);
    }

    #[test]
    fn chain_two_iterations() {
        let x = [0xAAu8; 16];
        let pk_seed = [0xBBu8; 16];
        let adrs = Adrs::new();
        let chained = chain::<ShakeHash<16>>(&x, 0, 2, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        // 수동 verify: chain(0, 2) = F(set(1), F(set(0), x))
        let mut a0 = adrs;
        a0.set_hash_address(0);
        let h0 = ShakeHash::<16>::f(&ShakeHash::<16>::ctx(&pk_seed), &a0, &x);
        let mut a1 = adrs;
        a1.set_hash_address(1);
        let h1 = ShakeHash::<16>::f(&ShakeHash::<16>::ctx(&pk_seed), &a1, &h0);
        assert_eq!(chained, h1);
    }

    // === wots_pkgen + sign + verify roundtrip ===

    fn shake_128f_wots_adrs(layer: u32, tree: u64, kp: u32) -> Adrs {
        let mut a = Adrs::new();
        a.set_layer_address(layer);
        a.set_tree_address(tree);
        a.set_type_and_clear(AdrsType::WotsHash);
        a.set_keypair_address(kp);
        a
    }

    #[test]
    fn wots_roundtrip_shake_128f() {
        let sk_seed = [0x11u8; 16];
        let pk_seed = [0x22u8; 16];
        let msg = [0x33u8; 16];
        let adrs = shake_128f_wots_adrs(0, 0, 0);

        // pkgen → pk
        let pk = wots_pkgen::<ShakeHash<16>, SlhDsaShake128f>(&sk_seed, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        assert_eq!(pk.len(), 16);

        // sign → sig
        let sig = wots_sign::<ShakeHash<16>, SlhDsaShake128f>(&msg, &sk_seed, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        assert_eq!(sig.len(), 35 * 16); // LEN * N

        // verify: pk_from_sig(sig, msg) == pk
        let pk_recovered = wots_pk_from_sig::<ShakeHash<16>, SlhDsaShake128f>(&sig, &msg, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        assert_eq!(pk_recovered, pk, "WOTS+ verify: pk_from_sig 가 pkgen 과 일치해야");
    }

    #[test]
    fn wots_different_msg_different_sig() {
        let sk_seed = [0x11u8; 16];
        let pk_seed = [0x22u8; 16];
        let adrs = shake_128f_wots_adrs(0, 0, 0);
        let msg1 = [0x33u8; 16];
        let msg2 = [0x34u8; 16];

        let sig1 = wots_sign::<ShakeHash<16>, SlhDsaShake128f>(&msg1, &sk_seed, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        let sig2 = wots_sign::<ShakeHash<16>, SlhDsaShake128f>(&msg2, &sk_seed, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        assert_ne!(sig1, sig2);
    }

    #[test]
    fn wots_tamper_detection() {
        let sk_seed = [0x11u8; 16];
        let pk_seed = [0x22u8; 16];
        let msg = [0x33u8; 16];
        let adrs = shake_128f_wots_adrs(0, 0, 0);

        let pk = wots_pkgen::<ShakeHash<16>, SlhDsaShake128f>(&sk_seed, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        let mut sig = wots_sign::<ShakeHash<16>, SlhDsaShake128f>(&msg, &sk_seed, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        sig[0] ^= 1; // flip 1 bit

        let pk_recovered = wots_pk_from_sig::<ShakeHash<16>, SlhDsaShake128f>(&sig, &msg, &ShakeHash::<16>::ctx(&pk_seed), &adrs);
        assert_ne!(pk_recovered, pk, "변조된 sig 는 다른 pk 로 복구되어야");
    }

    #[test]
    fn wots_different_keypair_address_different_pk() {
        let sk_seed = [0x11u8; 16];
        let pk_seed = [0x22u8; 16];
        let a0 = shake_128f_wots_adrs(0, 0, 0);
        let a1 = shake_128f_wots_adrs(0, 0, 1);

        let pk0 = wots_pkgen::<ShakeHash<16>, SlhDsaShake128f>(&sk_seed, &ShakeHash::<16>::ctx(&pk_seed), &a0);
        let pk1 = wots_pkgen::<ShakeHash<16>, SlhDsaShake128f>(&sk_seed, &ShakeHash::<16>::ctx(&pk_seed), &a1);
        assert_ne!(pk0, pk1, "다른 keypair_address → 다른 WOTS+ pk");
    }
}
