//! FIPS 205 §11.2 — SHA-2 변종.
//!
//! Hash function 분기 (FIPS 205 §11.2 + pq-code-package/slhdsa-c 참조):
//! - n=16: F/H/T_l/PRF 모두 SHA-256, PRF_msg = HMAC-SHA-256, H_msg = MGF1-SHA-256
//! - n=24, 32: F **와 PRF** 만 SHA-256. H/T_l 는 SHA-512.
//!   PRF_msg = HMAC-SHA-512, H_msg = MGF1-SHA-512
//!
//! ⚠️ **PRF 는 모든 n 에서 SHA-256** — round-3 / round-4 후속 spec 에서 흔히 헷갈리는 부분.
//! 참조: pq-code-package/slhdsa-c slh_sha2.c 의 `slh_dsa_sha2_192f` 등 param 표.
//!
//! ADRS 는 22-byte compressed (`Adrs::compressed_22()`).
//!
//! CSP 메모: HMAC 의 `K'`/ipad/opad stack 버퍼는 zeroize 한다. 다만 `sha2` 0.10 hasher 의
//! 내부 state (SK.seed / SK.prf 흡수 후) 는 drop 시 zeroize 를 보장하지 않는다 — 라이브러리 한계.
//!
//! Padding: SHA 압축 함수의 block size 만큼 zero-pad — SHA-256: 64 bytes, SHA-512: 128 bytes.

use alloc::vec::Vec;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroize;

use super::HashFns;
use crate::adrs::Adrs;

/// FIPS 205 의 SHA-2 변종 — N=16/24/32 generic.
///
/// 내부 분기는 const fn 으로 컴파일 타임 결정.
pub struct Sha2Hash<const N: usize>;

const SHA256_BLOCK: usize = 64;
const SHA512_BLOCK: usize = 128;

/// SHA-256 zero-pad 후 hash, n bytes 잘라 반환.
fn sha256_trunc(parts: &[&[u8]], pk_seed_len: usize, n: usize) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(parts[0]); // PK.seed
    // toByte(0, BlockSize - n) zero padding — SHA-256 block = 64 bytes
    let pad = SHA256_BLOCK - pk_seed_len;
    h.update(alloc::vec![0u8; pad]);
    for p in &parts[1..] {
        h.update(p);
    }
    h.finalize()[..n].to_vec()
}

/// SHA-512 zero-pad 후 hash, n bytes 잘라 반환.
fn sha512_trunc(parts: &[&[u8]], pk_seed_len: usize, n: usize) -> Vec<u8> {
    let mut h = Sha512::new();
    h.update(parts[0]); // PK.seed
    let pad = SHA512_BLOCK - pk_seed_len;
    h.update(alloc::vec![0u8; pad]);
    for p in &parts[1..] {
        h.update(p);
    }
    h.finalize()[..n].to_vec()
}

/// HMAC-SHA-256, output n bytes 절단.
fn hmac_sha256_trunc(key: &[u8], parts: &[&[u8]], n: usize) -> Vec<u8> {
    use sha2::Sha256;
    // RFC 2104: HMAC(K, M) = H((K' xor opad) || H((K' xor ipad) || M))
    // K' = K (if len ≤ block) else H(K). 16-byte K 는 block(64) 이하 → 그대로.
    let block_size = 64usize;
    let mut k_prime = [0u8; 64];
    if key.len() <= block_size {
        k_prime[..key.len()].copy_from_slice(key);
    } else {
        let kh = Sha256::digest(key);
        k_prime[..kh.len()].copy_from_slice(&kh);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..block_size {
        ipad[i] ^= k_prime[i];
        opad[i] ^= k_prime[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad.as_slice()); // by-value 는 key 블록 stack 사본을 만듦
    for p in parts {
        inner.update(p);
    }
    let inner_h = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad.as_slice());
    outer.update(inner_h);
    // K' = SK.prf 를 담은 stack 버퍼 — 사용 후 즉시 zeroize (REVIEW R-14).
    k_prime.zeroize();
    ipad.zeroize();
    opad.zeroize();
    outer.finalize()[..n].to_vec()
}

/// HMAC-SHA-512, output n bytes 절단.
fn hmac_sha512_trunc(key: &[u8], parts: &[&[u8]], n: usize) -> Vec<u8> {
    let block_size = 128usize;
    let mut k_prime = [0u8; 128];
    if key.len() <= block_size {
        k_prime[..key.len()].copy_from_slice(key);
    } else {
        let kh = Sha512::digest(key);
        k_prime[..kh.len()].copy_from_slice(&kh);
    }
    let mut ipad = [0x36u8; 128];
    let mut opad = [0x5cu8; 128];
    for i in 0..block_size {
        ipad[i] ^= k_prime[i];
        opad[i] ^= k_prime[i];
    }
    let mut inner = Sha512::new();
    inner.update(ipad.as_slice()); // by-value 는 key 블록 stack 사본을 만듦
    for p in parts {
        inner.update(p);
    }
    let inner_h = inner.finalize();
    let mut outer = Sha512::new();
    outer.update(opad.as_slice());
    outer.update(inner_h);
    // K' = SK.prf 를 담은 stack 버퍼 — 사용 후 즉시 zeroize (REVIEW R-14).
    k_prime.zeroize();
    ipad.zeroize();
    opad.zeroize();
    outer.finalize()[..n].to_vec()
}

/// MGF1 with SHA-256 — RFC 8017 §B.2.1. 출력 `out_len` bytes.
fn mgf1_sha256(seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut counter: u32 = 0;
    while out.len() < out_len {
        let mut h = Sha256::new();
        h.update(seed);
        h.update(counter.to_be_bytes());
        out.extend_from_slice(&h.finalize());
        counter += 1;
    }
    out.truncate(out_len);
    out
}

/// MGF1 with SHA-512.
fn mgf1_sha512(seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut counter: u32 = 0;
    while out.len() < out_len {
        let mut h = Sha512::new();
        h.update(seed);
        h.update(counter.to_be_bytes());
        out.extend_from_slice(&h.finalize());
        counter += 1;
    }
    out.truncate(out_len);
    out
}

// ===========================================================================
// N=16 변종 (SHA2-128): F/H/T_l/PRF 모두 SHA-256
// ===========================================================================

impl HashFns for Sha2Hash<16> {
    const N: usize = 16;

    fn f(pk_seed: &[u8], adrs: &Adrs, m_1: &[u8]) -> Vec<u8> {
        let c = adrs.compressed_22();
        sha256_trunc(&[pk_seed, &c, m_1], 16, 16)
    }
    fn h(pk_seed: &[u8], adrs: &Adrs, m_left: &[u8], m_right: &[u8]) -> Vec<u8> {
        let c = adrs.compressed_22();
        sha256_trunc(&[pk_seed, &c, m_left, m_right], 16, 16)
    }
    fn t_l(pk_seed: &[u8], adrs: &Adrs, m: &[u8]) -> Vec<u8> {
        let c = adrs.compressed_22();
        sha256_trunc(&[pk_seed, &c, m], 16, 16)
    }
    fn prf(pk_seed: &[u8], sk_seed: &[u8], adrs: &Adrs) -> Vec<u8> {
        let c = adrs.compressed_22();
        sha256_trunc(&[pk_seed, &c, sk_seed], 16, 16)
    }
    fn prf_msg(sk_prf: &[u8], opt_rand: &[u8], msg: &[u8]) -> Vec<u8> {
        hmac_sha256_trunc(sk_prf, &[opt_rand, msg], 16)
    }
    fn h_msg(r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg: &[u8], out_bytes: usize) -> Vec<u8> {
        // FIPS 205 §11.2.1: H_msg(R, PK.seed, PK.root, M) =
        //   MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), m)
        let mut inner = Sha256::new();
        inner.update(r);
        inner.update(pk_seed);
        inner.update(pk_root);
        inner.update(msg);
        let inner_h = inner.finalize();
        let mut seed = Vec::with_capacity(r.len() + pk_seed.len() + inner_h.len());
        seed.extend_from_slice(r);
        seed.extend_from_slice(pk_seed);
        seed.extend_from_slice(&inner_h);
        mgf1_sha256(&seed, out_bytes)
    }
}

// ===========================================================================
// N=24 변종 (SHA2-192): F 만 SHA-256, 나머지 SHA-512
// ===========================================================================

impl HashFns for Sha2Hash<24> {
    const N: usize = 24;

    fn f(pk_seed: &[u8], adrs: &Adrs, m_1: &[u8]) -> Vec<u8> {
        // F always SHA-256 — even for n≥24 (FIPS 205 §11.2.2).
        let c = adrs.compressed_22();
        sha256_trunc(&[pk_seed, &c, m_1], 24, 24)
    }
    fn h(pk_seed: &[u8], adrs: &Adrs, m_left: &[u8], m_right: &[u8]) -> Vec<u8> {
        let c = adrs.compressed_22();
        sha512_trunc(&[pk_seed, &c, m_left, m_right], 24, 24)
    }
    fn t_l(pk_seed: &[u8], adrs: &Adrs, m: &[u8]) -> Vec<u8> {
        let c = adrs.compressed_22();
        sha512_trunc(&[pk_seed, &c, m], 24, 24)
    }
    fn prf(pk_seed: &[u8], sk_seed: &[u8], adrs: &Adrs) -> Vec<u8> {
        // PRF always SHA-256 — same as F, regardless of n (FIPS 205 §11.2.2 + slhdsa-c).
        let c = adrs.compressed_22();
        sha256_trunc(&[pk_seed, &c, sk_seed], 24, 24)
    }
    fn prf_msg(sk_prf: &[u8], opt_rand: &[u8], msg: &[u8]) -> Vec<u8> {
        hmac_sha512_trunc(sk_prf, &[opt_rand, msg], 24)
    }
    fn h_msg(r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg: &[u8], out_bytes: usize) -> Vec<u8> {
        let mut inner = Sha512::new();
        inner.update(r);
        inner.update(pk_seed);
        inner.update(pk_root);
        inner.update(msg);
        let inner_h = inner.finalize();
        let mut seed = Vec::with_capacity(r.len() + pk_seed.len() + inner_h.len());
        seed.extend_from_slice(r);
        seed.extend_from_slice(pk_seed);
        seed.extend_from_slice(&inner_h);
        mgf1_sha512(&seed, out_bytes)
    }
}

// ===========================================================================
// N=32 변종 (SHA2-256): F 만 SHA-256, 나머지 SHA-512 — N=24 와 같은 분기
// ===========================================================================

impl HashFns for Sha2Hash<32> {
    const N: usize = 32;

    fn f(pk_seed: &[u8], adrs: &Adrs, m_1: &[u8]) -> Vec<u8> {
        let c = adrs.compressed_22();
        sha256_trunc(&[pk_seed, &c, m_1], 32, 32)
    }
    fn h(pk_seed: &[u8], adrs: &Adrs, m_left: &[u8], m_right: &[u8]) -> Vec<u8> {
        let c = adrs.compressed_22();
        sha512_trunc(&[pk_seed, &c, m_left, m_right], 32, 32)
    }
    fn t_l(pk_seed: &[u8], adrs: &Adrs, m: &[u8]) -> Vec<u8> {
        let c = adrs.compressed_22();
        sha512_trunc(&[pk_seed, &c, m], 32, 32)
    }
    fn prf(pk_seed: &[u8], sk_seed: &[u8], adrs: &Adrs) -> Vec<u8> {
        // PRF always SHA-256 — same as F.
        let c = adrs.compressed_22();
        sha256_trunc(&[pk_seed, &c, sk_seed], 32, 32)
    }
    fn prf_msg(sk_prf: &[u8], opt_rand: &[u8], msg: &[u8]) -> Vec<u8> {
        hmac_sha512_trunc(sk_prf, &[opt_rand, msg], 32)
    }
    fn h_msg(r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg: &[u8], out_bytes: usize) -> Vec<u8> {
        let mut inner = Sha512::new();
        inner.update(r);
        inner.update(pk_seed);
        inner.update(pk_root);
        inner.update(msg);
        let inner_h = inner.finalize();
        let mut seed = Vec::with_capacity(r.len() + pk_seed.len() + inner_h.len());
        seed.extend_from_slice(r);
        seed.extend_from_slice(pk_seed);
        seed.extend_from_slice(&inner_h);
        mgf1_sha512(&seed, out_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha2_n16_output_lengths() {
        let pk = [0u8; 16];
        let adrs = Adrs::new();
        let m = [0u8; 16];
        assert_eq!(Sha2Hash::<16>::f(&pk, &adrs, &m).len(), 16);
        assert_eq!(Sha2Hash::<16>::h(&pk, &adrs, &m, &m).len(), 16);
        assert_eq!(Sha2Hash::<16>::t_l(&pk, &adrs, &m).len(), 16);
        assert_eq!(Sha2Hash::<16>::prf(&pk, &m, &adrs).len(), 16);
        assert_eq!(Sha2Hash::<16>::prf_msg(&m, &m, &m).len(), 16);
        assert_eq!(Sha2Hash::<16>::h_msg(&m, &pk, &pk, &m, 34).len(), 34);
    }

    #[test]
    fn sha2_n24_output_lengths() {
        let pk = [0u8; 24];
        let adrs = Adrs::new();
        let m = [0u8; 24];
        assert_eq!(Sha2Hash::<24>::f(&pk, &adrs, &m).len(), 24);
        assert_eq!(Sha2Hash::<24>::h(&pk, &adrs, &m, &m).len(), 24);
        assert_eq!(Sha2Hash::<24>::t_l(&pk, &adrs, &m).len(), 24);
        assert_eq!(Sha2Hash::<24>::prf(&pk, &m, &adrs).len(), 24);
        assert_eq!(Sha2Hash::<24>::prf_msg(&m, &m, &m).len(), 24);
        assert_eq!(Sha2Hash::<24>::h_msg(&m, &pk, &pk, &m, 40).len(), 40);
    }

    #[test]
    fn sha2_n32_output_lengths() {
        let pk = [0u8; 32];
        let adrs = Adrs::new();
        let m = [0u8; 32];
        assert_eq!(Sha2Hash::<32>::f(&pk, &adrs, &m).len(), 32);
        assert_eq!(Sha2Hash::<32>::h(&pk, &adrs, &m, &m).len(), 32);
        assert_eq!(Sha2Hash::<32>::t_l(&pk, &adrs, &m).len(), 32);
        assert_eq!(Sha2Hash::<32>::prf(&pk, &m, &adrs).len(), 32);
        assert_eq!(Sha2Hash::<32>::prf_msg(&m, &m, &m).len(), 32);
        assert_eq!(Sha2Hash::<32>::h_msg(&m, &pk, &pk, &m, 49).len(), 49);
    }

    // === F 가 모든 n 에서 SHA-256 사용 (n≥24 에서 H 와 다른 hash 결과) ===
    #[test]
    fn sha2_n24_f_vs_h_use_different_primitives() {
        // F = SHA-256(...), H = SHA-512(...) — 같은 input concat 이어도 결과 다름.
        let pk = [0xAAu8; 24];
        let adrs = Adrs::new();
        let m = [0xBBu8; 24];

        let f_out = Sha2Hash::<24>::f(&pk, &adrs, &m);
        // H 의 2-입력 == concat 으로 호출 시
        let h_out = Sha2Hash::<24>::h(&pk, &adrs, &m, &[]);
        assert_ne!(f_out, h_out, "F(SHA-256) vs H(SHA-512) 가 같은 결과면 안됨");
    }

    // === Determinism ===
    #[test]
    fn sha2_n16_deterministic() {
        let pk = [0x11u8; 16];
        let adrs = Adrs::new();
        let m = [0x22u8; 16];
        assert_eq!(
            Sha2Hash::<16>::f(&pk, &adrs, &m),
            Sha2Hash::<16>::f(&pk, &adrs, &m)
        );
    }

    // === HMAC-SHA-256 known KAT — RFC 4231 Test Case 1 ===
    #[test]
    fn hmac_sha256_rfc4231_tc1() {
        let key = [0x0bu8; 20];
        let msg = b"Hi There";
        let out = hmac_sha256_trunc(&key, &[msg.as_slice()], 32);
        let expected = hex_to_bytes(
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(out, expected);
    }

    // === HMAC-SHA-512 known KAT — RFC 4231 Test Case 1 ===
    #[test]
    fn hmac_sha512_rfc4231_tc1() {
        let key = [0x0bu8; 20];
        let msg = b"Hi There";
        let out = hmac_sha512_trunc(&key, &[msg.as_slice()], 64);
        let expected = hex_to_bytes(
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
        );
        assert_eq!(out, expected);
    }

    fn hex_to_bytes(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}
