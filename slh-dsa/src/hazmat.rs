//! ⚠️ **Hazardous materials** — FIPS 205 §9 / §10 의 저수준 positional 함수. 응용 코드는 [`crate::keys`] 를 쓸 것.
//!
//! - [`slh_keygen_internal`] (Algorithm 18)
//! - [`slh_sign_internal`] (Algorithm 19)
//! - [`slh_verify_internal`] (Algorithm 20)
//! - external (pure) [`slh_sign`] (Algorithm 22) / [`slh_verify`] (Algorithm 24)
//!
//! 이 모듈이 "hazmat" 인 이유 — [`crate::keys`] 의 타입 API 가 막아 주는 것을 여기서는 호출자가 책임진다:
//!
//! 1. **verify-before-release 없음.** `slh_sign*` 는 계산한 서명을 검증 없이 반환한다. 계산 중 fault 로
//!    같은 WOTS+ 키가 두 값에 서명한 결과가 그대로 밖으로 나갈 수 있다 ([`crate::keys::SigningKey`] 는
//!    스스로 검증하고 실패 시 폐기).
//! 2. **deterministic 이 기본값처럼 쓰인다.** `addrnd = None` 이면 `opt_rand = PK.seed` — hedged 가 아니다.
//! 3. **키 조각이 전부 `&[u8]`.** `sk_seed, sk_prf, pk_seed, pk_root` 의 순서를 바꿔도 컴파일·실행된다.
//!    hash 계열 `H` 와 파라미터 `P` 도 따로 받는다 (N 불일치는 `assert`).
//! 4. **zeroize 는 호출자 책임.** 반환된 SK `Vec<u8>` 는 drop 시 지워지지 않는다.
//!
//! 쓰는 곳: ACVP / KAT 재현 (`tests/acvp_*`), liboqs interop, 그리고 [`crate::keys`] 의 구현.
//! crate root 에서 re-export 하지 않는다 (audit SLH-5) — `slh_dsa::hazmat::…` 로만 접근.
//!
//! SK 구조: `SK.seed || SK.prf || PK.seed || PK.root` (4N bytes)
//! PK 구조: `PK.seed || PK.root` (2N bytes)
//! Sig 구조: `R || SIG_FORS || SIG_HT` (sig_bytes())
//!
//! ## CSP 처리 (2026-09-15 리뷰 반영)
//!
//! - 저수준 함수는 SK 를 `Vec<u8>` / `&[u8]` 로 다룬다 — `slh_keygen_internal` 이 반환한 SK 의
//!   zeroize 는 **caller 책임**. 타입 API [`crate::keys::SigningKey`] 는 drop 시 zeroize (B4).
//! - WOTS+ / FORS 내부의 임시 secret (`PRF` 출력, chain 중간값) 은 사용 직후 zeroize 된다
//!   (`wots.rs`, `fors.rs`). RustCrypto hasher 내부 state 는 zeroize 대상 아님.
//! - FIPS 205 Algorithm 21 (RBG 호출 keygen) 은 [`crate::keys::SigningKey::generate`].

use subtle::ConstantTimeEq;

/// WOTS+ (FIPS 205 §5) building blocks, reachable only through `hazmat`.
///
/// **One-time primitive.** `wots_sign` signs whatever it is given under a caller-chosen `ADRS` and keeps
/// no state. Two different messages signed under the same `(SK.seed, ADRS)` reveal enough chain values
/// to forge. Only [`slh_sign_internal`] (or the typed API in [`crate::keys`]) derives the address from
/// the message digest.
///
/// ```
/// use slh_dsa::hazmat::wots::wots_sign;
/// ```
///
/// The crate-root path does not exist:
///
/// ```compile_fail
/// use slh_dsa::wots::wots_sign;
/// ```
pub mod wots {
    pub use crate::wots::*;
}

/// XMSS (FIPS 205 §6) building blocks. `xmss_sign` takes a caller-chosen leaf index: signing two
/// different messages at the same `(ADRS, idx)` reuses a WOTS+ key (see [`wots`]).
///
/// ```compile_fail
/// use slh_dsa::xmss::xmss_sign;
/// ```
pub mod xmss {
    pub use crate::xmss::*;
}

/// FORS (FIPS 205 §8) building blocks. Few-time primitive: every signature under the same
/// `(SK.seed, ADRS)` reveals `K` more secret leaves.
///
/// ```compile_fail
/// use slh_dsa::fors::fors_sign;
/// ```
pub mod fors {
    pub use crate::fors::*;
}

/// Hypertree (FIPS 205 §7) building blocks. `ht_sign` takes caller-chosen `(idx_tree, idx_leaf)`:
/// signing two different messages at the same position reuses a WOTS+ key (see [`wots`]).
///
/// ```compile_fail
/// use slh_dsa::ht::ht_sign;
/// ```
pub mod ht {
    pub use crate::ht::*;
}

use crate::adrs::{Adrs, AdrsType};
use crate::fors::{fors_pk_from_sig_into, fors_sign_into};
use crate::hash::{h_msg_out_bytes, HashFns};
use crate::ht::{ht_sign_into, ht_verify};
use crate::params::SlhParam;
use crate::xmss::xmss_node_into;
use zeroize::Zeroize;

/// FIPS 205 Algorithm 18 — `slh_keygen_internal`.
///
/// Input: 3 seed values (`sk_seed`, `sk_prf`, `pk_seed`), 각 `N` bytes.
/// Output: `(sk, pk)`.
pub fn slh_keygen_internal<H, P>(
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
) -> (Vec<u8>, Vec<u8>)
where
    H: HashFns,
    P: SlhParam,
{
    assert_eq!(H::N, P::N, "hash family N ≠ parameter set N (use P::Hash)");
    // release 에서도 검사 — 이전 debug_assert 는 15-byte seed 로 63-byte SK 를 조용히 만들었다 (REVIEW R-05).
    assert_eq!(sk_seed.len(), P::N, "SK.seed must be N bytes");
    assert_eq!(sk_prf.len(), P::N, "SK.prf must be N bytes");
    assert_eq!(pk_seed.len(), P::N, "PK.seed must be N bytes");

    // PK.root = xmss_node 의 top-layer single tree root.
    let mut adrs = Adrs::new();
    adrs.set_layer_address((P::D - 1) as u32);
    adrs.set_tree_address(0);
    let mut root_buf = [0u8; 32];
    let pk_root = &mut root_buf[..P::N];
    xmss_node_into::<H, P>(sk_seed, 0, P::HP as u32, &H::ctx(pk_seed), &adrs, pk_root);

    // SK = SK.seed || SK.prf || PK.seed || PK.root
    let mut sk = Vec::with_capacity(P::SK_BYTES);
    sk.extend_from_slice(sk_seed);
    sk.extend_from_slice(sk_prf);
    sk.extend_from_slice(pk_seed);
    sk.extend_from_slice(pk_root);

    // PK = PK.seed || PK.root
    let mut pk = Vec::with_capacity(P::PK_BYTES);
    pk.extend_from_slice(pk_seed);
    pk.extend_from_slice(pk_root);

    (sk, pk)
}

/// FIPS 205 Algorithm 19 — `slh_sign_internal`.
///
/// ⚠️ 자체 검증 없이 서명을 반환한다 (모듈 doc 1 번). 응용 코드는 [`crate::keys::SigningKey`].
///
/// `addrnd` = optional message randomizer (N bytes). `None` → deterministic mode 사용 = `PK.seed`.
pub fn slh_sign_internal<H, P>(
    msg: &[u8],
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
    pk_root: &[u8],
    addrnd: Option<&[u8]>,
) -> Vec<u8>
where
    H: HashFns,
    P: SlhParam,
{
    assert_eq!(H::N, P::N, "hash family N ≠ parameter set N (use P::Hash)");
    assert_eq!(sk_seed.len(), P::N, "SK.seed must be N bytes");
    assert_eq!(sk_prf.len(), P::N, "SK.prf must be N bytes");
    assert_eq!(pk_seed.len(), P::N, "PK.seed must be N bytes");
    assert_eq!(pk_root.len(), P::N, "PK.root must be N bytes");
    if let Some(r) = addrnd {
        // FIPS 205 Alg 19: opt_rand ∈ B^n. 다른 길이도 서명/검증은 "성공" 하지만 비표준 R 이 됨.
        assert_eq!(r.len(), P::N, "addrnd (opt_rand) must be N bytes");
    }
    let opt_rand: &[u8] = addrnd.unwrap_or(pk_seed);

    // 서명 전체를 담을 **유일한** heap 버퍼. FORS / HT / XMSS / WOTS+ 각 층은 이 버퍼의 sub-slice 에 직접
    // 쓴다 — 중간 `Vec` 이 없으므로, 호출자가 (verify-before-release 실패 시) `sig.zeroize()` 하면 서명
    // bytes 의 사본이 heap 어디에도 남지 않는다 (audit SLH-2, 회귀 테스트 tests/fault_heap_residue.rs).
    let n = P::N;
    let fors_sig_len = P::K * (P::A + 1) * n;
    let mut sig = vec![0u8; P::sig_bytes()];
    let (r, rest) = sig.split_at_mut(n);
    let (sig_fors, sig_ht) = rest.split_at_mut(fors_sig_len);

    // R = PRF_msg(SK.prf, opt_rand, M)
    let mut r_tmp = H::prf_msg(sk_prf, opt_rand, msg);
    r.copy_from_slice(&r_tmp);
    r_tmp.zeroize();

    // digest = H_msg(R, PK.seed, PK.root, M, m_bytes)
    let m_bytes = h_msg_out_bytes(P::K, P::A, P::H, P::D);
    let digest = H::h_msg(r, pk_seed, pk_root, msg, m_bytes);

    // Split digest → md, idx_tree, idx_leaf
    let (md, idx_tree, idx_leaf) = split_digest::<P>(&digest);

    // FORS sign — ADRS at (layer=0, tree_address=idx_tree, type=FORS_TREE, keypair_address=idx_leaf)
    let mut adrs = Adrs::new();
    adrs.set_layer_address(0);
    adrs.set_tree_address(idx_tree);
    adrs.set_type_and_clear(AdrsType::ForsTree);
    adrs.set_keypair_address(idx_leaf);

    let ctx = H::ctx(pk_seed);
    fors_sign_into::<H, P>(md, sk_seed, &ctx, &adrs, sig_fors);
    let mut pk_fors = [0u8; 32];
    fors_pk_from_sig_into::<H, P>(sig_fors, md, &ctx, &adrs, &mut pk_fors[..n]);

    // HT sign on PK_FORS
    ht_sign_into::<H, P>(&pk_fors[..n], sk_seed, &ctx, idx_tree, idx_leaf, sig_ht);
    sig
}

/// FIPS 205 Algorithm 20 — `slh_verify_internal`.
#[must_use = "a discarded verification result means the signature was never checked"]
pub fn slh_verify_internal<H, P>(msg: &[u8], sig: &[u8], pk_seed: &[u8], pk_root: &[u8]) -> bool
where
    H: HashFns,
    P: SlhParam,
{
    // H/P 조합은 공격자 입력이 아니라 프로그래머 선택 → assert.
    assert_eq!(H::N, P::N, "hash family N ≠ parameter set N (use P::Hash)");
    // 검증은 공격자 입력을 받으므로 panic 대신 false (잘못된 길이의 공개키 포함).
    if sig.len() != P::sig_bytes() || pk_seed.len() != P::N || pk_root.len() != P::N {
        return false;
    }

    let r = &sig[..P::N];
    let fors_sig_len = P::K * (P::A + 1) * P::N;
    let sig_fors = &sig[P::N..P::N + fors_sig_len];
    let sig_ht = &sig[P::N + fors_sig_len..];

    // digest = H_msg(R, PK.seed, PK.root, M, m_bytes)
    let m_bytes = h_msg_out_bytes(P::K, P::A, P::H, P::D);
    let digest = H::h_msg(r, pk_seed, pk_root, msg, m_bytes);
    let (md, idx_tree, idx_leaf) = split_digest::<P>(&digest);

    // FORS pk recovery
    let mut adrs = Adrs::new();
    adrs.set_layer_address(0);
    adrs.set_tree_address(idx_tree);
    adrs.set_type_and_clear(AdrsType::ForsTree);
    adrs.set_keypair_address(idx_leaf);
    let ctx = H::ctx(pk_seed);
    let mut pk_fors = [0u8; 32];
    fors_pk_from_sig_into::<H, P>(sig_fors, md, &ctx, &adrs, &mut pk_fors[..P::N]);

    // HT verify with PK.root
    ht_verify::<H, P>(&pk_fors[..P::N], sig_ht, &ctx, idx_tree, idx_leaf, pk_root)
}

/// FIPS 205 §10.2 — H_msg digest 의 split.
///
/// Returns `(md, idx_tree, idx_leaf)`. `md` 는 FORS 입력, 인덱스는 HT 의 시작 위치.
fn split_digest<P: SlhParam>(digest: &[u8]) -> (&[u8], u64, u32) {
    let md_bytes = (P::K * P::A).div_ceil(8);
    let tree_bits = P::H - P::H / P::D;
    let tree_bytes = tree_bits.div_ceil(8);
    let leaf_bits = P::H / P::D;
    let leaf_bytes = leaf_bits.div_ceil(8);

    let md = &digest[..md_bytes];
    let tmp_tree = &digest[md_bytes..md_bytes + tree_bytes];
    let tmp_leaf = &digest[md_bytes + tree_bytes..md_bytes + tree_bytes + leaf_bytes];

    let raw_tree = to_u64_be(tmp_tree);
    let raw_leaf = to_u64_be(tmp_leaf);

    // Mask to keep only bit-count many low bits — `1u64 << 64` overflow 회피.
    let tree_mask: u64 = if tree_bits == 64 { u64::MAX } else { (1u64 << tree_bits) - 1 };
    let leaf_mask: u64 = if leaf_bits == 64 { u64::MAX } else { (1u64 << leaf_bits) - 1 };

    let idx_tree = raw_tree & tree_mask;
    let idx_leaf = (raw_leaf & leaf_mask) as u32;

    (md, idx_tree, idx_leaf)
}

/// Up to 8-byte big-endian byte slice → u64 (zero-pad on left if shorter).
fn to_u64_be(bytes: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    let n = bytes.len().min(8);
    buf[8 - n..].copy_from_slice(&bytes[..n]);
    u64::from_be_bytes(buf)
}

/// 직렬화된 SK 의 네 조각 (각 N bytes) — [`split_sk`] 의 결과.
///
/// 이름 있는 field 라 꺼낼 때는 순서를 틀릴 수 없다. 다만 이 모듈의 함수에 넘길 때는 여전히 같은 타입
/// `&[u8]` 의 positional 인자다 (모듈 doc 3 번) — 응용 코드는 [`crate::keys::SigningKey::from_bytes`].
#[derive(Clone, Copy)]
pub struct SkParts<'a> {
    /// `SK.seed` — WOTS+ / FORS secret 유도 시드 (**secret**).
    pub sk_seed: &'a [u8],
    /// `SK.prf` — message randomizer `R` 유도 키 (**secret**).
    pub sk_prf: &'a [u8],
    /// `PK.seed` (공개).
    pub pk_seed: &'a [u8],
    /// `PK.root` (공개).
    pub pk_root: &'a [u8],
}

/// 직렬화된 SK (`SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`, 4N bytes) 를 네 조각으로 나눈다.
/// 길이가 `P::SK_BYTES` 가 아니면 `None`. SK layout 을 아는 유일한 곳이다.
pub fn split_sk<P: SlhParam>(sk: &[u8]) -> Option<SkParts<'_>> {
    if sk.len() != P::SK_BYTES {
        return None;
    }
    let (sk_seed, rest) = sk.split_at(P::N);
    let (sk_prf, rest) = rest.split_at(P::N);
    let (pk_seed, pk_root) = rest.split_at(P::N);
    Some(SkParts { sk_seed, sk_prf, pk_seed, pk_root })
}

/// PK byte-exact 비교 (constant-time).
#[must_use = "a discarded comparison result means the keys were never compared"]
pub fn pk_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

// ===========================================================================
// FIPS 205 §10.2 — external (pure) API with context prefix.
//
// M' = 0x00 || toByte(|ctx|, 1) || ctx || M
//
// Algorithm 22 slh_sign / Algorithm 24 slh_verify wrappers.
// ===========================================================================

/// `M' = 0x00 ‖ |ctx| ‖ ctx ‖ M` (FIPS 205 Alg 22/24 line 1–3). `|ctx| > 255` 이면 `None`.
pub(crate) fn external_message(msg: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
    if ctx.len() > 255 {
        return None;
    }
    let mut m_prime = Vec::with_capacity(2 + ctx.len() + msg.len());
    m_prime.push(0x00);
    m_prime.push(ctx.len() as u8);
    m_prime.extend_from_slice(ctx);
    m_prime.extend_from_slice(msg);
    Some(m_prime)
}

/// FIPS 205 Algorithm 22 — `slh_sign` ("pure" mode). `ctx` length ≤ 255 bytes.
///
/// **저수준** (positional `&[u8]` — ACVP/KAT 용). 응용 코드는 [`crate::keys::SigningKey`] 를 쓸 것:
/// 타입 키, hedged 기본, verify-before-release (REVIEW R-36, R-11).
///
/// Output `None` if `ctx.len() > 255`. `addrnd` semantics same as [`slh_sign_internal`].
pub fn slh_sign<H, P>(
    msg: &[u8],
    ctx: &[u8],
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
    pk_root: &[u8],
    addrnd: Option<&[u8]>,
) -> Option<Vec<u8>>
where
    H: HashFns,
    P: SlhParam,
{
    let m_prime = external_message(msg, ctx)?;
    Some(slh_sign_internal::<H, P>(
        &m_prime, sk_seed, sk_prf, pk_seed, pk_root, addrnd,
    ))
}

/// FIPS 205 Algorithm 24 — `slh_verify` ("pure" mode).
#[must_use = "a discarded verification result means the signature was never checked"]
pub fn slh_verify<H, P>(msg: &[u8], ctx: &[u8], sig: &[u8], pk_seed: &[u8], pk_root: &[u8]) -> bool
where
    H: HashFns,
    P: SlhParam,
{
    // 공격자가 고르는 값 중 싼 검사 (길이) 를 먼저 — 틀린 길이의 서명에 메시지 전체를 복사하지 않는다
    // (audit SLH-7a). 길이는 공개 정보라 조기 반환이 누설하는 것은 없다.
    if sig.len() != P::sig_bytes() {
        return false;
    }
    match external_message(msg, ctx) {
        Some(m_prime) => slh_verify_internal::<H, P>(&m_prime, sig, pk_seed, pk_root),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cross_test_harness::hex;
    use crate::hash::shake::ShakeHash;
    use crate::params::SlhDsaShake128f;


    // ===========================================================================
    // 🎯 ACVP KAT GATE — NIST ACVP-Server tcId 31 (SLH-DSA-SHAKE-128f keyGen)
    //
    // 이 test 가 PASS 하면 hash + ADRS + WOTS+ + XMSS + ADRS encoding + endianness 모두
    // FIPS 205 와 일치한다는 강한 증거 — pk_root 는 hypertree 전체 traversal 결과.
    //
    // FAIL 시 검토 순서:
    // 1. WOTS+ ADRS type 이 WotsPrf=5 / WotsHash=0 / WotsPk=1 모두 올바른가
    // 2. XMSS tree_height / tree_index 가 correct
    // 3. base_w big-endian + LEN2=3 checksum digit
    // 4. SHAKE256 input 순서: pk_seed || ADRS(32) || data
    // ===========================================================================

    #[test]
    fn acvp_slh_dsa_shake_128f_keygen_tc31() {
        // ACVP-Server v1.1.0.37, SLH-DSA-keyGen-FIPS205, tgId=4 (SHAKE-128f), tcId=31.
        let sk_seed = hex::decode("3956AB391B4D22FC907AF0740326D061");
        let sk_prf = hex::decode("AB0EB206436F2B86EBE086D77739B3E4");
        let pk_seed = hex::decode("56505C229F4E7FA6B201714C7DCC9DA3");
        let expected_pk_root = hex::decode("66578F1F24C3FE371C97C14CE0E79CDC");
        let expected_sk = hex::decode(
            "3956AB391B4D22FC907AF0740326D061\
             AB0EB206436F2B86EBE086D77739B3E4\
             56505C229F4E7FA6B201714C7DCC9DA3\
             66578F1F24C3FE371C97C14CE0E79CDC",
        );
        let expected_pk = hex::decode(
            "56505C229F4E7FA6B201714C7DCC9DA3\
             66578F1F24C3FE371C97C14CE0E79CDC",
        );

        let (sk, pk) = slh_keygen_internal::<ShakeHash<16>, SlhDsaShake128f>(
            &sk_seed, &sk_prf, &pk_seed,
        );

        // The 핵심 assertion — 우리가 계산한 pk_root 가 ACVP expected 와 byte-exact 일치해야.
        let our_pk_root = &pk[16..];
        assert_eq!(
            our_pk_root, &expected_pk_root[..],
            "❌ ACVP pk_root 불일치 — FIPS 205 spec 와 우리 구현 diverge"
        );
        assert_eq!(sk, expected_sk, "SK byte layout 검증");
        assert_eq!(pk, expected_pk, "PK byte layout 검증");
    }

    // === Self-roundtrip — 빠른 sanity ===

    #[test]
    fn slh_dsa_shake_128f_sign_verify_roundtrip() {
        let sk_seed = [0xAAu8; 16];
        let sk_prf = [0xBBu8; 16];
        let pk_seed = [0xCCu8; 16];
        let (sk, pk) = slh_keygen_internal::<ShakeHash<16>, SlhDsaShake128f>(
            &sk_seed, &sk_prf, &pk_seed,
        );
        let pk_root = &pk[16..];

        let msg = b"hello slh-dsa";
        let addrnd = [0xDDu8; 16];
        let sig = slh_sign_internal::<ShakeHash<16>, SlhDsaShake128f>(
            msg, &sk[..16], &sk[16..32], &sk[32..48], pk_root, Some(&addrnd),
        );
        assert_eq!(sig.len(), SlhDsaShake128f::sig_bytes());
        assert_eq!(sig.len(), 17_088);

        assert!(slh_verify_internal::<ShakeHash<16>, SlhDsaShake128f>(
            msg, &sig, &pk[..16], pk_root
        ));
    }

    #[test]
    fn slh_dsa_shake_128f_deterministic_when_addrnd_none() {
        let sk_seed = [0xAAu8; 16];
        let sk_prf = [0xBBu8; 16];
        let pk_seed = [0xCCu8; 16];
        let (sk, pk) = slh_keygen_internal::<ShakeHash<16>, SlhDsaShake128f>(
            &sk_seed, &sk_prf, &pk_seed,
        );
        let pk_root = &pk[16..];
        let msg = b"deterministic";

        let s1 = slh_sign_internal::<ShakeHash<16>, SlhDsaShake128f>(
            msg, &sk[..16], &sk[16..32], &sk[32..48], pk_root, None,
        );
        let s2 = slh_sign_internal::<ShakeHash<16>, SlhDsaShake128f>(
            msg, &sk[..16], &sk[16..32], &sk[32..48], pk_root, None,
        );
        assert_eq!(s1, s2, "addrnd=None 은 deterministic (PK.seed fallback) 이어야");
    }

    #[test]
    fn slh_dsa_shake_128f_tamper_breaks_verify() {
        let sk_seed = [0xAAu8; 16];
        let sk_prf = [0xBBu8; 16];
        let pk_seed = [0xCCu8; 16];
        let (sk, pk) = slh_keygen_internal::<ShakeHash<16>, SlhDsaShake128f>(
            &sk_seed, &sk_prf, &pk_seed,
        );
        let pk_root = &pk[16..];
        let msg = b"tamper test";

        let mut sig = slh_sign_internal::<ShakeHash<16>, SlhDsaShake128f>(
            msg, &sk[..16], &sk[16..32], &sk[32..48], pk_root, None,
        );
        sig[12345] ^= 1;
        assert!(!slh_verify_internal::<ShakeHash<16>, SlhDsaShake128f>(
            msg, &sig, &pk[..16], pk_root
        ));
    }

    #[test]
    fn slh_dsa_shake_128f_wrong_msg_fails_verify() {
        let sk_seed = [0xAAu8; 16];
        let sk_prf = [0xBBu8; 16];
        let pk_seed = [0xCCu8; 16];
        let (sk, pk) = slh_keygen_internal::<ShakeHash<16>, SlhDsaShake128f>(
            &sk_seed, &sk_prf, &pk_seed,
        );
        let pk_root = &pk[16..];

        let sig = slh_sign_internal::<ShakeHash<16>, SlhDsaShake128f>(
            b"msg A", &sk[..16], &sk[16..32], &sk[32..48], pk_root, None,
        );
        assert!(!slh_verify_internal::<ShakeHash<16>, SlhDsaShake128f>(
            b"msg B", &sig, &pk[..16], pk_root
        ));
    }
}
