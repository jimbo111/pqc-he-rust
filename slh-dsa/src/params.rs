//! FIPS 205 Table 2 — 12 parameter set 정의.
//!
//! Trait-based associated const 패턴 — zero runtime cost.
//!
//! 명명 컨벤션: `SlhDsa<Hash><Level><Speed>` — `Hash` ∈ {Shake, Sha2}, `Level` ∈ {128, 192, 256}, `Speed` ∈ {s, f}.

use crate::hash::{sha2::Sha2Hash, shake::ShakeHash, HashFns};

mod sealed {
    /// [`super::SlhParam`] 의 private supertrait — 외부 구현 차단.
    pub trait Sealed {}
}

/// 12 parameter set 공통 trait. 모든 const 는 FIPS 205 Table 2 정의 그대로.
///
/// `sig_bytes()` 식의 분해:
/// - `N` bytes: message randomizer `R`
/// - `K * (A + 1) * N` bytes: FORS signature (K 트리 × (1 secret leaf + A auth-path nodes) × N)
/// - `D * (HP + LEN) * N` bytes: hypertree signature (D layer × (HP auth-path + LEN WOTS+ chain) × N)
///
/// **Sealed** — 이 crate 밖에서는 구현할 수 없다 (audit SLH-5). 구현은 FIPS 205 Table 2 의 12 셋뿐이고,
/// 내부 코드가 그 범위에 의존한다: stack 버퍼는 `N ≤ 32`, `LEN ≤ 67`, `K ≤ 35` 로 잡혀 있고 (넘으면 panic),
/// `LEN2 = 3` 은 `W = 16` 에서만 맞다 (다른 `W` 는 checksum 이 조용히 틀린다).
///
/// ```compile_fail
/// use slh_dsa::params::SlhParam;
/// struct Mine;
/// impl SlhParam for Mine {
///     type Hash = slh_dsa::hash::shake::ShakeHash<16>;
///     const N: usize = 16;
///     const H: usize = 63;
///     const D: usize = 7;
///     const A: usize = 12;
///     const K: usize = 14;
/// }
/// ```
pub trait SlhParam: sealed::Sealed {
    /// 이 파라미터 셋의 hash 계열 (FIPS 205 §11) — `ShakeHash<N>` 또는 `Sha2Hash<N>`.
    ///
    /// 타입 API ([`crate::keys`]) 가 `P` 하나로 hash 를 결정하게 해, `ShakeHash<16>` 를
    /// `SlhDsaShake256f` 와 섞는 식의 조합을 컴파일 단계에서 막는다 (REVIEW R-36).
    type Hash: HashFns;
    /// 보안 파라미터 / hash 출력 길이 (bytes).
    const N: usize;
    /// 전체 hypertree 높이.
    const H: usize;
    /// hypertree layer 개수.
    const D: usize;
    /// FORS 트리 높이 (각 트리 = 2^A leaves).
    const A: usize;
    /// FORS 트리 개수.
    const K: usize;
    /// Winternitz parameter. FIPS 205 의 모든 param 에서 16 고정.
    const W: usize = 16;

    /// WOTS+ message digit 개수 = `8 * N / log2(W)`. w=16 → `2 * N`.
    const LEN1: usize = (8 * Self::N) / 4;
    /// WOTS+ checksum digit 개수 = `floor(log2(LEN1*(W-1)) / log2(W)) + 1`. w=16 에서 모든 param 에서 3.
    const LEN2: usize = 3;
    /// WOTS+ 전체 chain 개수.
    const LEN: usize = Self::LEN1 + Self::LEN2;
    /// 각 XMSS 트리의 높이 = H / D.
    const HP: usize = Self::H / Self::D;

    /// Public key 크기 (bytes) = `PK.seed || PK.root` = 2N.
    const PK_BYTES: usize = 2 * Self::N;
    /// Secret key 크기 (bytes) = `SK.seed || SK.prf || PK.seed || PK.root` = 4N.
    const SK_BYTES: usize = 4 * Self::N;

    /// Signature 크기 (bytes). FIPS 205 §11.1 분해.
    fn sig_bytes() -> usize {
        Self::N                                                     // R
            + Self::K * (Self::A + 1) * Self::N                     // FORS
            + Self::D * (Self::HP + Self::LEN) * Self::N            // HT
    }
}

// ===========================================================================
// SHAKE 변종 6 — Hash = SHAKE256, ADRS 32-byte raw.
// ===========================================================================

/// SLH-DSA-SHAKE-128s (FIPS 205 Table 2).
pub struct SlhDsaShake128s;
impl sealed::Sealed for SlhDsaShake128s {}
impl SlhParam for SlhDsaShake128s {
    type Hash = ShakeHash<16>;
    const N: usize = 16;
    const H: usize = 63;
    const D: usize = 7;
    const A: usize = 12;
    const K: usize = 14;
}

/// SLH-DSA-SHAKE-128f.
pub struct SlhDsaShake128f;
impl sealed::Sealed for SlhDsaShake128f {}
impl SlhParam for SlhDsaShake128f {
    type Hash = ShakeHash<16>;
    const N: usize = 16;
    const H: usize = 66;
    const D: usize = 22;
    const A: usize = 6;
    const K: usize = 33;
}

/// SLH-DSA-SHAKE-192s.
pub struct SlhDsaShake192s;
impl sealed::Sealed for SlhDsaShake192s {}
impl SlhParam for SlhDsaShake192s {
    type Hash = ShakeHash<24>;
    const N: usize = 24;
    const H: usize = 63;
    const D: usize = 7;
    const A: usize = 14;
    const K: usize = 17;
}

/// SLH-DSA-SHAKE-192f.
pub struct SlhDsaShake192f;
impl sealed::Sealed for SlhDsaShake192f {}
impl SlhParam for SlhDsaShake192f {
    type Hash = ShakeHash<24>;
    const N: usize = 24;
    const H: usize = 66;
    const D: usize = 22;
    const A: usize = 8;
    const K: usize = 33;
}

/// SLH-DSA-SHAKE-256s.
pub struct SlhDsaShake256s;
impl sealed::Sealed for SlhDsaShake256s {}
impl SlhParam for SlhDsaShake256s {
    type Hash = ShakeHash<32>;
    const N: usize = 32;
    const H: usize = 64;
    const D: usize = 8;
    const A: usize = 14;
    const K: usize = 22;
}

/// SLH-DSA-SHAKE-256f.
pub struct SlhDsaShake256f;
impl sealed::Sealed for SlhDsaShake256f {}
impl SlhParam for SlhDsaShake256f {
    type Hash = ShakeHash<32>;
    const N: usize = 32;
    const H: usize = 68;
    const D: usize = 17;
    const A: usize = 9;
    const K: usize = 35;
}

// ===========================================================================
// SHA-2 변종 6 — Hash = SHA-256 (n=16) 또는 SHA-512 (n=24,32), ADRS 22-byte compressed.
// 구조 파라미터는 같은 (level, s/f) 의 SHAKE 변종과 동일.
// ===========================================================================

/// SLH-DSA-SHA2-128s.
#[allow(non_camel_case_types)]
pub struct SlhDsaSha2_128s;
impl sealed::Sealed for SlhDsaSha2_128s {}
impl SlhParam for SlhDsaSha2_128s {
    type Hash = Sha2Hash<16>;
    const N: usize = 16;
    const H: usize = 63;
    const D: usize = 7;
    const A: usize = 12;
    const K: usize = 14;
}

/// SLH-DSA-SHA2-128f.
#[allow(non_camel_case_types)]
pub struct SlhDsaSha2_128f;
impl sealed::Sealed for SlhDsaSha2_128f {}
impl SlhParam for SlhDsaSha2_128f {
    type Hash = Sha2Hash<16>;
    const N: usize = 16;
    const H: usize = 66;
    const D: usize = 22;
    const A: usize = 6;
    const K: usize = 33;
}

/// SLH-DSA-SHA2-192s.
#[allow(non_camel_case_types)]
pub struct SlhDsaSha2_192s;
impl sealed::Sealed for SlhDsaSha2_192s {}
impl SlhParam for SlhDsaSha2_192s {
    type Hash = Sha2Hash<24>;
    const N: usize = 24;
    const H: usize = 63;
    const D: usize = 7;
    const A: usize = 14;
    const K: usize = 17;
}

/// SLH-DSA-SHA2-192f.
#[allow(non_camel_case_types)]
pub struct SlhDsaSha2_192f;
impl sealed::Sealed for SlhDsaSha2_192f {}
impl SlhParam for SlhDsaSha2_192f {
    type Hash = Sha2Hash<24>;
    const N: usize = 24;
    const H: usize = 66;
    const D: usize = 22;
    const A: usize = 8;
    const K: usize = 33;
}

/// SLH-DSA-SHA2-256s.
#[allow(non_camel_case_types)]
pub struct SlhDsaSha2_256s;
impl sealed::Sealed for SlhDsaSha2_256s {}
impl SlhParam for SlhDsaSha2_256s {
    type Hash = Sha2Hash<32>;
    const N: usize = 32;
    const H: usize = 64;
    const D: usize = 8;
    const A: usize = 14;
    const K: usize = 22;
}

/// SLH-DSA-SHA2-256f.
#[allow(non_camel_case_types)]
pub struct SlhDsaSha2_256f;
impl sealed::Sealed for SlhDsaSha2_256f {}
impl SlhParam for SlhDsaSha2_256f {
    type Hash = Sha2Hash<32>;
    const N: usize = 32;
    const H: usize = 68;
    const D: usize = 17;
    const A: usize = 9;
    const K: usize = 35;
}

/// 내부 코드가 전제하는 범위를 **컴파일 타임**에 확인 — 12 셋 각각에 대해 아래 `const _` 에서 평가된다.
///
/// 서명 / 검증 경로의 고정 크기 stack 버퍼와 정수 폭이 이 범위에 기대고 있다. 하나라도 어긋나는 파라미터
/// 셋을 추가하면 (런타임 panic 이나 조용한 절단이 아니라) 빌드가 실패한다.
// rustc 1.85 (MSRV) 의 dead-code 분석은 `const _` 안의 호출을 "사용" 으로 세지 않는다 (평가는 한다).
#[allow(dead_code)]
const fn assert_supported<P: SlhParam>() {
    // hash 출력 / 노드 버퍼 `[u8; 32]`.
    assert!(P::N == 16 || P::N == 24 || P::N == 32);
    // `LEN2 = 3` 과 checksum shift 는 `W = 16` 에서만 맞다: 3 = ⌊log2(LEN1·15) / 4⌋ + 1 ⇔ 2^8 ≤ LEN1·15 < 2^12.
    assert!(P::W == 16 && P::LEN2 == 3 && P::LEN1 * 15 >= 1 << 8 && P::LEN1 * 15 < 1 << 12);
    // WOTS+ digit / chain 버퍼.
    assert!(P::LEN <= crate::wots::MAX_WOTS_LEN);
    // FORS index / root 버퍼, `base_2^b` 의 digit 폭, tree 내 global index (`K · 2^A`) 가 u32.
    assert!(P::K <= crate::fors::MAX_FORS_K && P::A >= 1 && P::A <= 24);
    assert!((P::K as u64) << P::A <= u32::MAX as u64);
    // hypertree: `H = D · h'`, tree index 는 u64, leaf index 는 u32 (`1 << h'` 가 넘치지 않음).
    assert!(P::D >= 1 && P::H == P::D * P::HP && P::HP >= 1 && P::HP <= 31);
    assert!(P::H - P::HP <= 64);
}

const _: () = {
    assert_supported::<SlhDsaShake128s>();
    assert_supported::<SlhDsaShake128f>();
    assert_supported::<SlhDsaShake192s>();
    assert_supported::<SlhDsaShake192f>();
    assert_supported::<SlhDsaShake256s>();
    assert_supported::<SlhDsaShake256f>();
    assert_supported::<SlhDsaSha2_128s>();
    assert_supported::<SlhDsaSha2_128f>();
    assert_supported::<SlhDsaSha2_192s>();
    assert_supported::<SlhDsaSha2_192f>();
    assert_supported::<SlhDsaSha2_256s>();
    assert_supported::<SlhDsaSha2_256f>();
};

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS 205 Table 2 의 `m` (H_msg 출력 길이) 과 digest 분할 폭 — 12 셋 전부.
    /// 검증 경로의 index 추출 (`hazmat::split_digest`) 이 기대는 값이다: tree index ≤ 64 bit, leaf index ≤ 9 bit.
    #[test]
    fn digest_length_and_index_widths_match_fips205_table2() {
        fn check<P: SlhParam>(m: usize, md_bytes: usize, tree_bits: usize, leaf_bits: usize) {
            let name = core::any::type_name::<P>();
            assert_eq!(crate::hash::h_msg_out_bytes(P::K, P::A, P::H, P::D), m, "{name}: m");
            assert_eq!((P::K * P::A).div_ceil(8), md_bytes, "{name}: FORS digest bytes");
            assert_eq!(P::H - P::HP, tree_bits, "{name}: tree index bits");
            assert_eq!(P::HP, leaf_bits, "{name}: leaf index bits");
            assert_eq!(md_bytes + tree_bits.div_ceil(8) + leaf_bits.div_ceil(8), m, "{name}: split covers digest");
        }
        check::<SlhDsaShake128s>(30, 21, 54, 9);
        check::<SlhDsaSha2_128s>(30, 21, 54, 9);
        check::<SlhDsaShake128f>(34, 25, 63, 3);
        check::<SlhDsaSha2_128f>(34, 25, 63, 3);
        check::<SlhDsaShake192s>(39, 30, 54, 9);
        check::<SlhDsaSha2_192s>(39, 30, 54, 9);
        check::<SlhDsaShake192f>(42, 33, 63, 3);
        check::<SlhDsaSha2_192f>(42, 33, 63, 3);
        check::<SlhDsaShake256s>(47, 39, 56, 8);
        check::<SlhDsaSha2_256s>(47, 39, 56, 8);
        check::<SlhDsaShake256f>(49, 40, 64, 4);
        check::<SlhDsaSha2_256f>(49, 40, 64, 4);
    }

    // FIPS 205 Table 2 — signature size assertions.
    #[test]
    fn shake_128f_sig_size() {
        assert_eq!(SlhDsaShake128f::sig_bytes(), 17_088);
    }

    #[test]
    fn shake_128s_sig_size() {
        assert_eq!(SlhDsaShake128s::sig_bytes(), 7_856);
    }

    #[test]
    fn shake_192f_sig_size() {
        assert_eq!(SlhDsaShake192f::sig_bytes(), 35_664);
    }

    #[test]
    fn shake_192s_sig_size() {
        assert_eq!(SlhDsaShake192s::sig_bytes(), 16_224);
    }

    #[test]
    fn shake_256f_sig_size() {
        assert_eq!(SlhDsaShake256f::sig_bytes(), 49_856);
    }

    #[test]
    fn shake_256s_sig_size() {
        assert_eq!(SlhDsaShake256s::sig_bytes(), 29_792);
    }

    #[test]
    fn sha2_128f_sig_size() {
        assert_eq!(SlhDsaSha2_128f::sig_bytes(), 17_088);
    }

    #[test]
    fn sha2_128s_sig_size() {
        assert_eq!(SlhDsaSha2_128s::sig_bytes(), 7_856);
    }

    #[test]
    fn sha2_192f_sig_size() {
        assert_eq!(SlhDsaSha2_192f::sig_bytes(), 35_664);
    }

    #[test]
    fn sha2_192s_sig_size() {
        assert_eq!(SlhDsaSha2_192s::sig_bytes(), 16_224);
    }

    #[test]
    fn sha2_256f_sig_size() {
        assert_eq!(SlhDsaSha2_256f::sig_bytes(), 49_856);
    }

    #[test]
    fn sha2_256s_sig_size() {
        assert_eq!(SlhDsaSha2_256s::sig_bytes(), 29_792);
    }

    // PK / SK size 도 동일 검증.
    #[test]
    fn pk_sk_sizes_shake_128f() {
        assert_eq!(SlhDsaShake128f::PK_BYTES, 32);
        assert_eq!(SlhDsaShake128f::SK_BYTES, 64);
    }

    #[test]
    fn pk_sk_sizes_shake_192f() {
        assert_eq!(SlhDsaShake192f::PK_BYTES, 48);
        assert_eq!(SlhDsaShake192f::SK_BYTES, 96);
    }

    #[test]
    fn pk_sk_sizes_shake_256f() {
        assert_eq!(SlhDsaShake256f::PK_BYTES, 64);
        assert_eq!(SlhDsaShake256f::SK_BYTES, 128);
    }

    // WOTS+ chain count invariant: len1 + len2 = len, len2 = 3 for all w=16 params.
    #[test]
    fn wots_len_invariants() {
        assert_eq!(SlhDsaShake128f::LEN1, 32);   // 8*16/4
        assert_eq!(SlhDsaShake128f::LEN2, 3);
        assert_eq!(SlhDsaShake128f::LEN, 35);

        assert_eq!(SlhDsaShake192f::LEN1, 48);   // 8*24/4
        assert_eq!(SlhDsaShake192f::LEN, 51);

        assert_eq!(SlhDsaShake256f::LEN1, 64);   // 8*32/4
        assert_eq!(SlhDsaShake256f::LEN, 67);
    }

    // h' = h/d invariant.
    #[test]
    fn hypertree_height_split() {
        assert_eq!(SlhDsaShake128s::HP, 9);    // 63/7
        assert_eq!(SlhDsaShake128f::HP, 3);    // 66/22
        assert_eq!(SlhDsaShake256s::HP, 8);    // 64/8
        assert_eq!(SlhDsaShake256f::HP, 4);    // 68/17
    }
}
