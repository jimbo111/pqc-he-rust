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
//! ## 압축 함수 직접 호출 (audit SLH-1 / PERF-1)
//!
//! 이 모듈의 모든 해시 (F / H / T_l / PRF, HMAC, MGF1) 는 RustCrypto hasher 객체 (`Sha256::clone()` + `update` + `finalize`) 가 아니라
//! `sha2::compress256` / `compress512` 를 **raw word state** 위에서 직접 부른다:
//!
//! - hasher 는 64-byte 블록 버퍼 (`ADRSc ‖ SK.seed`) 와 digest 임시값을 stack 에 남기고 drop 시 지우지
//!   않는다 — SHA2-128f 서명 직후 호출자 frame 아래에서 `SK.seed` 가 그대로 발견되었다 (stack probe,
//!   회귀 테스트 `tests/stack_residue.rs`). 여기서는 블록·state 가 우리 소유의 배열이라 secret 이
//!   들어간 부분을 사용 직후 zeroize 한다.
//! - F / PRF 의 입력 `ADRSc ‖ M` 은 22 + n ≤ 54 bytes — padding (0x80, 길이 8 bytes) 까지 정확히
//!   1 block. midstate (`PK.seed ‖ 0^(64−n)` 흡수 후) 위에서 **압축 1 회**, 길이 필드는
//!   `(64 + 22 + n)·8` bit big-endian 으로 손으로 채운다.
//! - WOTS+ chain 은 블록을 chain 당 한 번 만들고 step 마다 hash address 4 bytes 와 M 만 덮어쓴다
//!   ([`HashFns::chain_inplace`]).
//! - HMAC (`PRF_msg`) 의 inner / outer midstate 는 `SK.prf` 와 동등한 값이다 — 같은 엔진 위에서 state 와
//!   key 블록을 zeroize 하고, 압축 함수가 자기 frame 에 남긴 입력 state 사본은 `scrub_stack` 으로 덮는다
//!   (audit SLH-3). RustCrypto `sha2` / `hmac` hasher 는 test oracle 로만 쓴다.
//!
//! 한계: `compress256` / `compress512` 내부 frame 은 우리 소유가 아니다. x86-64 에서 실측한 바로는
//! SHA-NI 와 software (`sha2/force-soft`) SHA-256 모두 블록 사본 (원형 · word byte-swap 형) 을 남기지
//! 않았고, AVX2 SHA-512 는 입력 state 를 남겨 HMAC 뒤에 `scrub_stack` 으로 덮는다. 다른 backend / 컴파일러
//! 에서는 다를 수 있다 — `tests/stack_residue.rs` 가 release 빌드에서 확인한다.
//!
//! Padding: SHA 압축 함수의 block size 만큼 zero-pad — SHA-256: 64 bytes, SHA-512: 128 bytes.

use alloc::vec::Vec;
use sha2::digest::generic_array::typenum::{U128, U64};
use sha2::digest::generic_array::GenericArray;
use zeroize::Zeroize;

use super::HashFns;
use crate::adrs::Adrs;

/// FIPS 205 의 SHA-2 변종 — N=16/24/32 generic.
///
/// n = 16 은 전부 SHA-256, n ≥ 24 는 H / T_l / PRF_msg / H_msg 가 SHA-512 (컴파일 타임 분기).
pub struct Sha2Hash<const N: usize>;

const SHA256_BLOCK: usize = 64;
const SHA512_BLOCK: usize = 128;
/// compressed ADRS 길이.
const ADRSC: usize = 22;

/// SHA-256 / SHA-512 공통 엔진 — raw word state + 블록 버퍼를 우리가 소유해 zeroize 할 수 있게 한다.
macro_rules! sha2_engine {
    ($modname:ident, $word:ty, $block:expr, $lenbytes:expr, $blk_ty:ty, $compress:path, $iv:expr) => {
        mod $modname {
            use super::*;

            pub(super) type State = [$word; 8];
            const WORD: usize = core::mem::size_of::<$word>();
            const BLOCK: usize = $block;
            /// digest 길이 (bytes).
            const OUT: usize = 8 * WORD;
            /// FIPS 180-4 초기값.
            pub(super) const IV: State = $iv;

            /// 블록 1 개 압축. `block.len() == BLOCK` (아니면 panic).
            #[inline(always)]
            pub(super) fn compress(st: &mut State, block: &[u8]) {
                $compress(st, core::slice::from_ref(GenericArray::<u8, $blk_ty>::from_slice(block)));
            }

            /// state word 를 big-endian 으로 `out` 에 (절단 허용 — digest 전체의 임시 사본을 만들지 않는다).
            #[inline(always)]
            pub(super) fn write_be(st: &State, out: &mut [u8]) {
                debug_assert!(out.len() <= 8 * WORD);
                for (c, w) in out.chunks_mut(WORD).zip(st) {
                    c.copy_from_slice(&w.to_be_bytes()[..c.len()]);
                }
            }

            /// 스트리밍 해시 (FIPS 180-4 padding). drop 시 state 와 블록 버퍼를 zeroize.
            pub(super) struct Stream {
                st: State,
                block: [u8; BLOCK],
                pos: usize,
                total: u64,
            }

            impl Stream {
                /// `mid` = 이미 `absorbed` bytes (블록 배수) 를 흡수한 state 에서 이어서.
                pub(super) fn resume(mid: &State, absorbed: u64) -> Self {
                    debug_assert_eq!(absorbed % BLOCK as u64, 0);
                    Self { st: *mid, block: [0u8; BLOCK], pos: 0, total: absorbed }
                }

                pub(super) fn update(&mut self, mut data: &[u8]) {
                    self.total += data.len() as u64;
                    if self.pos > 0 {
                        let take = (BLOCK - self.pos).min(data.len());
                        self.block[self.pos..self.pos + take].copy_from_slice(&data[..take]);
                        self.pos += take;
                        data = &data[take..];
                        if self.pos < BLOCK {
                            return;
                        }
                        compress(&mut self.st, &self.block);
                        self.pos = 0;
                    }
                    // 온전한 블록은 버퍼로 복사하지 않고 입력에서 바로 압축.
                    let mut chunks = data.chunks_exact(BLOCK);
                    for c in &mut chunks {
                        compress(&mut self.st, c);
                    }
                    let rem = chunks.remainder();
                    self.block[..rem.len()].copy_from_slice(rem);
                    self.pos = rem.len();
                }

                /// padding + 마지막 압축, digest 의 앞 `out.len()` bytes 를 기록. 호출 후 재사용 불가.
                pub(super) fn finish(&mut self, out: &mut [u8]) {
                    self.block[self.pos] = 0x80;
                    self.block[self.pos + 1..].fill(0);
                    if self.pos + 1 > BLOCK - $lenbytes {
                        compress(&mut self.st, &self.block);
                        self.block.fill(0);
                    }
                    let bits = (self.total as u128) * 8;
                    self.block[BLOCK - $lenbytes..].copy_from_slice(&bits.to_be_bytes()[16 - $lenbytes..]);
                    compress(&mut self.st, &self.block);
                    write_be(&self.st, out);
                }
            }

            impl Drop for Stream {
                fn drop(&mut self) {
                    self.st.zeroize();
                    self.block.zeroize();
                }
            }

            /// HMAC (RFC 2104) — `HMAC(K, parts…)` 의 앞 `out.len()` bytes.
            ///
            /// `K' ⊕ ipad` / `K' ⊕ opad` 를 흡수한 inner / outer **midstate 는 key 와 동등**하다 (그것만으로
            /// 임의 메시지의 MAC 을 계산할 수 있다). RustCrypto hasher 로 만들면 두 midstate 가 stack 에
            /// 남았다 (audit SLH-3). 여기서는 state 가 [`Stream`] 안의 word 배열이고 drop 시 zeroize 되며,
            /// key 블록은 버퍼 복사 없이 바로 압축된다. inner digest 와 key 블록도 지운다 (REVIEW R-14).
            pub(super) fn hmac_into(key: &[u8], parts: &[&[u8]], out: &mut [u8]) {
                // K' = K (len ≤ block) 또는 H(K).
                let mut kblock = [0u8; BLOCK];
                if key.len() <= BLOCK {
                    kblock[..key.len()].copy_from_slice(key);
                } else {
                    let mut s = Stream::resume(&IV, 0);
                    s.update(key);
                    s.finish(&mut kblock[..OUT]);
                }
                for b in kblock.iter_mut() {
                    *b ^= 0x36;
                }
                let mut inner_h = [0u8; OUT];
                {
                    let mut inner = Stream::resume(&IV, 0);
                    inner.update(&kblock);
                    for p in parts {
                        inner.update(p);
                    }
                    inner.finish(&mut inner_h);
                }
                for b in kblock.iter_mut() {
                    *b ^= 0x36 ^ 0x5c;
                }
                {
                    let mut outer = Stream::resume(&IV, 0);
                    outer.update(&kblock);
                    outer.update(&inner_h);
                    outer.finish(out);
                }
                kblock.zeroize();
                inner_h.zeroize();
                // 압축 함수 내부 frame: AVX2 SHA-512 backend 는 입력 state (= outer midstate) 를 stack 에
                // spill 한 채 반환한다 (stack probe 로 확인). 그 영역을 덮는다 — 서명당 1 회, 4 KiB.
                crate::hash::scrub_stack::<512>();
            }

            /// MGF1 (RFC 8017 §B.2.1) — seed = `seed_parts` 의 연접. 출력 `out_len` bytes.
            pub(super) fn mgf1(seed_parts: &[&[u8]], out_len: usize) -> Vec<u8> {
                let mut out = alloc::vec![0u8; out_len];
                for (counter, chunk) in out.chunks_mut(OUT).enumerate() {
                    let mut s = Stream::resume(&IV, 0);
                    for p in seed_parts {
                        s.update(p);
                    }
                    s.update(&(counter as u32).to_be_bytes());
                    s.finish(chunk);
                }
                out
            }

            /// `H_msg` (FIPS 205 §11.2): `MGF1(R ‖ PK.seed ‖ Hash(R ‖ PK.seed ‖ PK.root ‖ M), m)`.
            pub(super) fn h_msg(r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg: &[u8], out_bytes: usize) -> Vec<u8> {
                let mut inner_h = [0u8; OUT];
                let mut s = Stream::resume(&IV, 0);
                for p in [r, pk_seed, pk_root, msg] {
                    s.update(p);
                }
                s.finish(&mut inner_h);
                mgf1(&[r, pk_seed, &inner_h], out_bytes)
            }

            /// `mid` (블록 1 개 흡수 후) 에서 이어서 `parts` 를 해시, 앞 `out.len()` bytes.
            pub(super) fn mid_into(mid: &State, parts: &[&[u8]], out: &mut [u8]) {
                let mut s = Stream::resume(mid, BLOCK as u64);
                for p in parts {
                    s.update(p);
                }
                s.finish(out);
            }
        }
    };
}

sha2_engine!(
    s256, u32, 64, 8, U64, sha2::compress256,
    [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
);
sha2_engine!(
    s512, u64, 128, 16, U128, sha2::compress512,
    [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ]
);

/// `PK.seed ‖ 0^(64−n)` / `PK.seed ‖ 0^(128−n)` 를 압축해 둔 SHA-256 / SHA-512 midstate (REVIEW R-28).
///
/// raw word state — 공개값 (`PK.seed` 만의 함수) 이라 zeroize 대상이 아니다.
#[derive(Clone)]
pub struct Sha2Ctx {
    s256: s256::State,
    s512: s512::State,
}

impl Sha2Ctx {
    fn new(pk_seed: &[u8]) -> Self {
        assert!(pk_seed.len() <= SHA256_BLOCK, "PK.seed longer than one SHA-256 block");
        let mut block = [0u8; SHA512_BLOCK];
        block[..pk_seed.len()].copy_from_slice(pk_seed);
        let mut s256 = s256::IV;
        s256::compress(&mut s256, &block[..SHA256_BLOCK]);
        let mut s512 = s512::IV;
        s512::compress(&mut s512, &block);
        Self { s256, s512 }
    }
}

/// F / PRF 의 단일 블록 `ADRSc ‖ M ‖ 0x80 ‖ 0… ‖ bitlen` 을 `block` 에 채운다.
#[inline(always)]
fn fill_one_block(block: &mut [u8; SHA256_BLOCK], adrs: &Adrs, m: &[u8]) {
    let n = m.len();
    // 22 + n + 1 (0x80) ≤ 56 이어야 길이 필드와 겹치지 않는다. FIPS 205 는 n ≤ 32.
    assert!(n <= 32, "F/PRF input longer than 32 bytes");
    block[..ADRSC].copy_from_slice(&adrs.compressed_22());
    block[ADRSC..ADRSC + n].copy_from_slice(m);
    block[ADRSC + n] = 0x80;
    block[56..].copy_from_slice(&(((SHA256_BLOCK + ADRSC + n) as u64) * 8).to_be_bytes());
}

/// F 와 PRF (모든 n 에서 SHA-256): `SHA-256(PK.seed ‖ 0^(64−n) ‖ ADRSc ‖ M)` 의 앞 `out.len()` bytes 를
/// midstate 위 **압축 1 회**로. `M` 은 secret 일 수 있어 (PRF 의 `SK.seed`, FORS leaf 의 sk) state 와
/// 블록의 `M` 영역을 지운다 — 나머지 블록 내용 (ADRSc, padding, 길이) 은 공개값.
#[inline]
fn sha256_one_block_into(ctx: &Sha2Ctx, adrs: &Adrs, m: &[u8], out: &mut [u8]) {
    let mut block = [0u8; SHA256_BLOCK];
    fill_one_block(&mut block, adrs, m);
    let mut st = ctx.s256;
    s256::compress(&mut st, &block);
    s256::write_be(&st, out);
    st.zeroize();
    block[ADRSC..ADRSC + m.len()].zeroize();
}

/// WOTS+ chain: `x ← F^steps(x)` (hash address = `start..start+steps`). 블록을 한 번 만들고 step 마다
/// hash address (ADRSc[18..22]) 와 `M` 만 덮어쓴다 — step 당 압축 1 회, 복사 n bytes.
/// 중간값은 WOTS+ secret 에서 파생된 값이라 chain 끝에서 **한 번** 지운다 (step 마다 byte 단위로 지우면
/// 서명이 ~10 % 느려진다 — 실측).
fn sha256_chain(ctx: &Sha2Ctx, adrs: &Adrs, x: &mut [u8], start: u32, steps: u32) {
    let n = x.len();
    let mut block = [0u8; SHA256_BLOCK];
    fill_one_block(&mut block, adrs, x);
    let mut st = ctx.s256;
    for j in start..start + steps {
        block[18..ADRSC].copy_from_slice(&j.to_be_bytes());
        st = ctx.s256;
        s256::compress(&mut st, &block);
        s256::write_be(&st, &mut block[ADRSC..ADRSC + n]);
    }
    x.copy_from_slice(&block[ADRSC..ADRSC + n]);
    st.zeroize();
    block[ADRSC..ADRSC + n].zeroize();
}

/// HMAC-SHA-256, output n bytes 절단.
fn hmac_sha256_trunc(key: &[u8], parts: &[&[u8]], n: usize) -> Vec<u8> {
    let mut out = alloc::vec![0u8; n];
    s256::hmac_into(key, parts, &mut out);
    out
}

/// HMAC-SHA-512, output n bytes 절단.
fn hmac_sha512_trunc(key: &[u8], parts: &[&[u8]], n: usize) -> Vec<u8> {
    let mut out = alloc::vec![0u8; n];
    s512::hmac_into(key, parts, &mut out);
    out
}

// ===========================================================================
// N = 16 (SHA2-128): 전부 SHA-256.  N = 24 / 32 (SHA2-192 / 256): F 와 PRF 만 SHA-256, 나머지 SHA-512.
// ===========================================================================

impl<const N: usize> Sha2Hash<N> {
    /// n ≥ 24 → H / T_l / PRF_msg / H_msg 는 SHA-512 계열 (FIPS 205 §11.2.2).
    const WIDE: bool = N > 16;
}

impl<const N: usize> super::sealed::Sealed for Sha2Hash<N> {}

impl<const N: usize> HashFns for Sha2Hash<N> {
    const N: usize = N;
    type Ctx = Sha2Ctx;

    fn ctx(pk_seed: &[u8]) -> Sha2Ctx {
        Sha2Ctx::new(pk_seed)
    }

    fn f(ctx: &Sha2Ctx, adrs: &Adrs, m_1: &[u8]) -> Vec<u8> {
        // F always SHA-256 — even for n≥24 (FIPS 205 §11.2.2).
        let mut out = alloc::vec![0u8; N];
        sha256_one_block_into(ctx, adrs, m_1, &mut out);
        out
    }

    fn f_into(ctx: &Sha2Ctx, adrs: &Adrs, m_1: &[u8], out: &mut [u8]) {
        sha256_one_block_into(ctx, adrs, m_1, out);
    }

    fn chain_inplace(ctx: &Sha2Ctx, adrs: &Adrs, x: &mut [u8], start: u32, steps: u32) {
        sha256_chain(ctx, adrs, x, start, steps);
    }

    fn h(ctx: &Sha2Ctx, adrs: &Adrs, m_left: &[u8], m_right: &[u8]) -> Vec<u8> {
        let mut out = alloc::vec![0u8; N];
        Self::h_into(ctx, adrs, m_left, m_right, &mut out);
        out
    }

    fn h_into(ctx: &Sha2Ctx, adrs: &Adrs, m_left: &[u8], m_right: &[u8], out: &mut [u8]) {
        let c = adrs.compressed_22();
        if Self::WIDE {
            s512::mid_into(&ctx.s512, &[&c, m_left, m_right], out);
        } else {
            s256::mid_into(&ctx.s256, &[&c, m_left, m_right], out);
        }
    }

    fn t_l(ctx: &Sha2Ctx, adrs: &Adrs, m: &[u8]) -> Vec<u8> {
        let mut out = alloc::vec![0u8; N];
        Self::t_l_into(ctx, adrs, m, &mut out);
        out
    }

    fn t_l_into(ctx: &Sha2Ctx, adrs: &Adrs, m: &[u8], out: &mut [u8]) {
        let c = adrs.compressed_22();
        if Self::WIDE {
            s512::mid_into(&ctx.s512, &[&c, m], out);
        } else {
            s256::mid_into(&ctx.s256, &[&c, m], out);
        }
    }

    fn prf(ctx: &Sha2Ctx, sk_seed: &[u8], adrs: &Adrs) -> Vec<u8> {
        let mut out = alloc::vec![0u8; N];
        sha256_one_block_into(ctx, adrs, sk_seed, &mut out);
        out
    }

    fn prf_into(ctx: &Sha2Ctx, sk_seed: &[u8], adrs: &Adrs, out: &mut [u8]) {
        // PRF always SHA-256 — same as F, regardless of n (FIPS 205 §11.2.2 + slhdsa-c).
        sha256_one_block_into(ctx, adrs, sk_seed, out);
    }

    fn prf_msg(sk_prf: &[u8], opt_rand: &[u8], msg: &[u8]) -> Vec<u8> {
        if Self::WIDE {
            hmac_sha512_trunc(sk_prf, &[opt_rand, msg], N)
        } else {
            hmac_sha256_trunc(sk_prf, &[opt_rand, msg], N)
        }
    }

    fn h_msg(r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg: &[u8], out_bytes: usize) -> Vec<u8> {
        if Self::WIDE {
            s512::h_msg(r, pk_seed, pk_root, msg, out_bytes)
        } else {
            s256::h_msg(r, pk_seed, pk_root, msg, out_bytes)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cross_test_harness::hex;
    use sha2::{Digest, Sha256, Sha512};

    #[test]
    fn sha2_n16_output_lengths() {
        let pk = [0u8; 16];
        let adrs = Adrs::new();
        let m = [0u8; 16];
        assert_eq!(Sha2Hash::<16>::f(&crate::hash::sha2::Sha2Hash::<16>::ctx(&pk), &adrs, &m).len(), 16);
        assert_eq!(Sha2Hash::<16>::h(&crate::hash::sha2::Sha2Hash::<16>::ctx(&pk), &adrs, &m, &m).len(), 16);
        assert_eq!(Sha2Hash::<16>::t_l(&crate::hash::sha2::Sha2Hash::<16>::ctx(&pk), &adrs, &m).len(), 16);
        assert_eq!(Sha2Hash::<16>::prf(&crate::hash::sha2::Sha2Hash::<16>::ctx(&pk), &m, &adrs).len(), 16);
        assert_eq!(Sha2Hash::<16>::prf_msg(&m, &m, &m).len(), 16);
        assert_eq!(Sha2Hash::<16>::h_msg(&m, &pk, &pk, &m, 34).len(), 34);
    }

    #[test]
    fn sha2_n24_output_lengths() {
        let pk = [0u8; 24];
        let adrs = Adrs::new();
        let m = [0u8; 24];
        assert_eq!(Sha2Hash::<24>::f(&crate::hash::sha2::Sha2Hash::<16>::ctx(&pk), &adrs, &m).len(), 24);
        assert_eq!(Sha2Hash::<24>::h(&crate::hash::sha2::Sha2Hash::<16>::ctx(&pk), &adrs, &m, &m).len(), 24);
        assert_eq!(Sha2Hash::<24>::t_l(&crate::hash::sha2::Sha2Hash::<16>::ctx(&pk), &adrs, &m).len(), 24);
        assert_eq!(Sha2Hash::<24>::prf(&crate::hash::sha2::Sha2Hash::<16>::ctx(&pk), &m, &adrs).len(), 24);
        assert_eq!(Sha2Hash::<24>::prf_msg(&m, &m, &m).len(), 24);
        assert_eq!(Sha2Hash::<24>::h_msg(&m, &pk, &pk, &m, 40).len(), 40);
    }

    #[test]
    fn sha2_n32_output_lengths() {
        let pk = [0u8; 32];
        let adrs = Adrs::new();
        let m = [0u8; 32];
        assert_eq!(Sha2Hash::<32>::f(&crate::hash::sha2::Sha2Hash::<16>::ctx(&pk), &adrs, &m).len(), 32);
        assert_eq!(Sha2Hash::<32>::h(&crate::hash::sha2::Sha2Hash::<16>::ctx(&pk), &adrs, &m, &m).len(), 32);
        assert_eq!(Sha2Hash::<32>::t_l(&crate::hash::sha2::Sha2Hash::<16>::ctx(&pk), &adrs, &m).len(), 32);
        assert_eq!(Sha2Hash::<32>::prf(&crate::hash::sha2::Sha2Hash::<16>::ctx(&pk), &m, &adrs).len(), 32);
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

        let f_out = Sha2Hash::<24>::f(&crate::hash::sha2::Sha2Hash::<16>::ctx(&pk), &adrs, &m);
        // H 의 2-입력 == concat 으로 호출 시
        let h_out = Sha2Hash::<24>::h(&crate::hash::sha2::Sha2Hash::<16>::ctx(&pk), &adrs, &m, &[]);
        assert_ne!(f_out, h_out, "F(SHA-256) vs H(SHA-512) 가 같은 결과면 안됨");
    }

    // === Determinism ===
    #[test]
    fn sha2_n16_deterministic() {
        let pk = [0x11u8; 16];
        let adrs = Adrs::new();
        let m = [0x22u8; 16];
        assert_eq!(
            Sha2Hash::<16>::f(&crate::hash::sha2::Sha2Hash::<16>::ctx(&pk), &adrs, &m),
            Sha2Hash::<16>::f(&crate::hash::sha2::Sha2Hash::<16>::ctx(&pk), &adrs, &m)
        );
    }

    // === HMAC-SHA-256 known KAT — RFC 4231 Test Case 1 ===
    #[test]
    fn hmac_sha256_rfc4231_tc1() {
        let key = [0x0bu8; 20];
        let msg = b"Hi There";
        let out = hmac_sha256_trunc(&key, &[msg.as_slice()], 32);
        let expected = hex::decode(
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(out, expected);
    }

    /// 우리 HMAC 를 RustCrypto `hmac` 0.12 (audited) 와 대조 — 키 길이 0 / 16 / 64 / 65 / 128 / 129 / 200
    /// (block 경계와 `K' = H(K)` 경로 포함), 메시지 여러 조각. REVIEW R-28 ③: crate 로 **교체하지 않는** 이유는
    /// hmac 0.12 의 `new_from_slice` 가 `K' ⊕ opad` 블록을 zeroize 하지 않기 때문 (우리 구현은 함, R-14).
    #[test]
    fn hmac_matches_rustcrypto_hmac_oracle() {
        use hmac::{Hmac, Mac};
        let mut seed = 0x1234_5678_9ABC_DEF0u64;
        let mut bytes = |len: usize| -> Vec<u8> {
            (0..len)
                .map(|_| {
                    seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    (seed >> 56) as u8
                })
                .collect()
        };
        for key_len in [0usize, 16, 32, 64, 65, 128, 129, 200] {
            let key = bytes(key_len);
            let (a, b) = (bytes(17), bytes(300));
            let mut m256 = Hmac::<Sha256>::new_from_slice(&key).unwrap();
            m256.update(&a);
            m256.update(&b);
            assert_eq!(hmac_sha256_trunc(&key, &[&a, &b], 32), m256.finalize().into_bytes().to_vec(), "256 k={key_len}");
            let mut m512 = Hmac::<Sha512>::new_from_slice(&key).unwrap();
            m512.update(&a);
            m512.update(&b);
            assert_eq!(hmac_sha512_trunc(&key, &[&a, &b], 64), m512.finalize().into_bytes().to_vec(), "512 k={key_len}");
        }
    }

    // === HMAC-SHA-512 known KAT — RFC 4231 Test Case 1 ===
    #[test]
    fn hmac_sha512_rfc4231_tc1() {
        let key = [0x0bu8; 20];
        let msg = b"Hi There";
        let out = hmac_sha512_trunc(&key, &[msg.as_slice()], 64);
        let expected = hex::decode(
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
        );
        assert_eq!(out, expected);
    }

    fn lcg_bytes(seed: &mut u64, len: usize) -> Vec<u8> {
        (0..len)
            .map(|_| {
                *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                (*seed >> 56) as u8
            })
            .collect()
    }

    /// 직접 구현한 스트리밍 (padding, 길이 필드, 블록 경계) 이 RustCrypto `Sha256` / `Sha512` 와 byte 단위로
    /// 같다 — IV 에서 시작, 길이 0..=300 (55/56/64, 111/112/128 경계 포함), 세 조각으로 분할, 절단 출력.
    #[test]
    fn stream_matches_rustcrypto_sha2_for_all_lengths() {
        let mut seed = 0xDEAD_BEEF_0BAD_F00Du64;
        let data = lcg_bytes(&mut seed, 300);
        for len in 0..=300usize {
            let msg = &data[..len];
            let (a, b) = (len / 3, len - len / 4);
            let mut s = s256::Stream::resume(&s256::IV, 0);
            for p in [&msg[..a], &msg[a..b], &msg[b..]] {
                s.update(p);
            }
            let mut out = [0u8; 32];
            s.finish(&mut out);
            assert_eq!(out[..], Sha256::digest(msg)[..], "sha256 len {len}");

            let mut s = s512::Stream::resume(&s512::IV, 0);
            for p in [&msg[..a], &msg[a..b], &msg[b..]] {
                s.update(p);
            }
            let mut out = [0u8; 64];
            s.finish(&mut out);
            assert_eq!(out[..], Sha512::digest(msg)[..], "sha512 len {len}");
            // 절단 출력은 digest 의 prefix.
            let mut s = s512::Stream::resume(&s512::IV, 0);
            s.update(msg);
            let mut t = [0u8; 24];
            s.finish(&mut t);
            assert_eq!(t[..], Sha512::digest(msg)[..24]);
        }
    }

    /// F / PRF (압축 1 회, 손으로 채운 padding) / H / T_l (midstate 스트리밍) 이 정의식
    /// `SHA-X(PK.seed ‖ 0^(B−n) ‖ ADRSc ‖ M…)[..n]` 을 RustCrypto hasher 로 통째로 계산한 값과 같다.
    #[test]
    fn tweakable_hashes_match_definition_with_rustcrypto_oracle() {
        fn check<const N: usize>(seed: &mut u64) {
            let pk_seed = lcg_bytes(seed, N);
            let ctx = Sha2Hash::<N>::ctx(&pk_seed);
            let mut adrs = Adrs::new();
            adrs.0.copy_from_slice(&lcg_bytes(seed, 32));
            let c = adrs.compressed_22();
            let (m1, m2) = (lcg_bytes(seed, N), lcg_bytes(seed, N));
            let long = lcg_bytes(seed, 67 * N);
            let sha256 = |parts: &[&[u8]]| {
                let mut h = Sha256::new();
                h.update(&pk_seed);
                h.update(&[0u8; 64][..64 - N]);
                h.update(c);
                parts.iter().for_each(|p| h.update(p));
                h.finalize()[..N].to_vec()
            };
            let sha512 = |parts: &[&[u8]]| {
                let mut h = Sha512::new();
                h.update(&pk_seed);
                h.update(&[0u8; 128][..128 - N]);
                h.update(c);
                parts.iter().for_each(|p| h.update(p));
                h.finalize()[..N].to_vec()
            };
            let wide = |parts: &[&[u8]]| if N > 16 { sha512(parts) } else { sha256(parts) };
            assert_eq!(Sha2Hash::<N>::f(&ctx, &adrs, &m1), sha256(&[&m1]), "F n={N}");
            let mut out = [0u8; 32];
            Sha2Hash::<N>::f_into(&ctx, &adrs, &m1, &mut out[..N]);
            assert_eq!(out[..N], sha256(&[&m1])[..], "f_into n={N}");
            assert_eq!(Sha2Hash::<N>::prf(&ctx, &m2, &adrs), sha256(&[&m2]), "PRF n={N}");
            assert_eq!(Sha2Hash::<N>::h(&ctx, &adrs, &m1, &m2), wide(&[&m1, &m2]), "H n={N}");
            for l in [1usize, 14, 33, 35, 51, 67] {
                assert_eq!(Sha2Hash::<N>::t_l(&ctx, &adrs, &long[..l * N]), wide(&[&long[..l * N]]), "T_{l} n={N}");
            }
        }
        let mut seed = 0x0123_4567_89AB_CDEFu64;
        check::<16>(&mut seed);
        check::<24>(&mut seed);
        check::<32>(&mut seed);
    }

    /// MGF1 / H_msg 가 RustCrypto hasher 로 정의식을 그대로 계산한 값과 같다 (출력 길이가 digest 배수가
    /// 아닌 경우, counter ≥ 1 포함).
    #[test]
    fn mgf1_and_h_msg_match_rustcrypto_oracle() {
        let mut seed = 0x0F0E_0D0C_0B0A_0908u64;
        let (r, pk_seed, pk_root) = (lcg_bytes(&mut seed, 32), lcg_bytes(&mut seed, 32), lcg_bytes(&mut seed, 32));
        let msg = lcg_bytes(&mut seed, 333);
        fn mgf1_ref<D: Digest>(mgf_seed: &[u8], len: usize) -> Vec<u8> {
            let mut out = Vec::new();
            let mut counter = 0u32;
            while out.len() < len {
                let mut h = D::new();
                h.update(mgf_seed);
                h.update(counter.to_be_bytes());
                out.extend_from_slice(&h.finalize());
                counter += 1;
            }
            out.truncate(len);
            out
        }
        fn h_msg_ref<D: Digest>(r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg: &[u8], len: usize) -> Vec<u8> {
            let mut h = D::new();
            for p in [r, pk_seed, pk_root, msg] {
                h.update(p);
            }
            let mut mgf_seed = [r, pk_seed].concat();
            mgf_seed.extend_from_slice(&h.finalize());
            mgf1_ref::<D>(&mgf_seed, len)
        }
        for len in [0usize, 1, 30, 32, 33, 34, 47, 49, 64, 65, 100, 200] {
            assert_eq!(s256::mgf1(&[&msg[..7], &msg[7..50]], len), mgf1_ref::<Sha256>(&msg[..50], len), "mgf1-256 {len}");
            assert_eq!(s512::mgf1(&[&msg[..7], &msg[7..50]], len), mgf1_ref::<Sha512>(&msg[..50], len), "mgf1-512 {len}");
        }
        for (n, m) in [(16usize, 30usize), (16, 34), (24, 39), (24, 42), (32, 47), (32, 49)] {
            let (r, s, t) = (&r[..n], &pk_seed[..n], &pk_root[..n]);
            let got = match n {
                16 => Sha2Hash::<16>::h_msg(r, s, t, &msg, m),
                24 => Sha2Hash::<24>::h_msg(r, s, t, &msg, m),
                _ => Sha2Hash::<32>::h_msg(r, s, t, &msg, m),
            };
            let want = if n == 16 { h_msg_ref::<Sha256>(r, s, t, &msg, m) } else { h_msg_ref::<Sha512>(r, s, t, &msg, m) };
            assert_eq!(got, want, "H_msg n={n} m={m}");
        }
    }
}
