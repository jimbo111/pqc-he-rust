//! FIPS 205 §11 — hash function tweaks.
//!
//! 6 함수: F, H, T_l, PRF, PRF_msg, H_msg.
//!
//! - **SHAKE 변종** (§11.1): 모든 호출이 `SHAKE256(input, 8n bits)` 의 단일 primitive.
//! - **SHA-2 변종** (§11.2): SHA-256 + SHA-512 분기. 22-byte compressed ADRS 사용.
//!
//! 구현: [`shake::ShakeHash`] (`keccak::f1600` 위 직접 sponge) 와 [`sha2::Sha2Hash`] (`compress256` /
//! `compress512` 위 직접 구동). 파라미터 셋이 어느 쪽을 쓰는지는 [`crate::params::SlhParam::Hash`] 가 정한다.

use crate::adrs::Adrs;

mod keccak_x4;
pub mod shake;
pub mod sha2;

mod sealed {
    /// [`super::HashFns`] 의 private supertrait — 외부 구현 차단.
    pub trait Sealed {}
}

/// FIPS 205 §11 의 6 hash 함수 trait.
///
/// 모든 구현체는 `N` (security parameter, hash output bytes) 을 associated const 로 노출.
///
/// **Sealed** — 이 crate 밖에서는 구현할 수 없다. 구현은 FIPS 205 §11 의 두 계열
/// ([`shake::ShakeHash`], [`sha2::Sha2Hash`]) 뿐이고, 내부 코드가 구현체의 성질에 의존한다:
///
/// - `*_into` 가 secret (`PRF` 출력, chain 중간값) 을 호출자 버퍼에만 쓰고 자기 임시값을 지운다는 것
///   (기본 구현은 `Vec` 을 거친다 — 두 구현체는 전부 override). 외부 구현이 이를 어기면
///   `tests/stack_residue.rs` / `fault_heap_residue.rs` 가 지키는 보장이 조용히 깨진다.
/// - `N ≤ 32` (stack 버퍼 크기), 출력 길이 = `N`.
/// - [`crate::params::SlhParam`] 도 sealed 라 `SlhParam::Hash` 로 쓰일 타입은 어차피 이 둘뿐이다.
///
/// ```compile_fail,E0277
/// use slh_dsa::adrs::Adrs;
/// use slh_dsa::hash::{shake::ShakeHash, HashFns};
/// type Inner = ShakeHash<16>;
/// struct Mine;
/// impl HashFns for Mine {   // error[E0277]: `Mine: Sealed` is not satisfied
///     const N: usize = 16;
///     type Ctx = <Inner as HashFns>::Ctx;
///     fn ctx(pk_seed: &[u8]) -> Self::Ctx { Inner::ctx(pk_seed) }
///     fn f(c: &Self::Ctx, a: &Adrs, m: &[u8]) -> Vec<u8> { Inner::f(c, a, m) }
///     fn h(c: &Self::Ctx, a: &Adrs, l: &[u8], r: &[u8]) -> Vec<u8> { Inner::h(c, a, l, r) }
///     fn t_l(c: &Self::Ctx, a: &Adrs, m: &[u8]) -> Vec<u8> { Inner::t_l(c, a, m) }
///     fn prf(c: &Self::Ctx, sk_seed: &[u8], a: &Adrs) -> Vec<u8> { Inner::prf(c, sk_seed, a) }
///     fn prf_msg(sk_prf: &[u8], opt_rand: &[u8], msg: &[u8]) -> Vec<u8> { Inner::prf_msg(sk_prf, opt_rand, msg) }
///     fn h_msg(r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg: &[u8], out: usize) -> Vec<u8> {
///         Inner::h_msg(r, pk_seed, pk_root, msg, out)
///     }
/// }
/// ```
pub trait HashFns: sealed::Sealed {
    /// 보안 파라미터 / hash output 길이 (bytes). 16/24/32 중 하나.
    const N: usize;

    /// `PK.seed` 에 대한 사전계산 context (REVIEW R-28).
    ///
    /// F/H/T_l/PRF 의 입력은 항상 `PK.seed` 로 시작한다. SHA-2 는 `PK.seed ‖ 0^(64−n)` 이 정확히
    /// SHA-256 1 block (SHA-512 는 128-byte block) 이라 키당 1 회 압축한 midstate 를 복제하면 호출당
    /// 압축이 1 회 줄어든다 (F 는 2 → 1) — SPHINCS+ 참조 구현의 표준 최적화. SHAKE 는 흡수 상태를 복제.
    type Ctx;

    /// `PK.seed` → context. 서명 / 검증 / keygen 1 회당 1 번.
    fn ctx(pk_seed: &[u8]) -> Self::Ctx;

    /// `F(PK.seed, ADRS, M_1)` — WOTS+ chain step.
    /// SHAKE: `SHAKE256(PK.seed || ADRS || M_1, 8n)`.
    /// SHA-2: `SHA-256(PK.seed || toByte(0, 64-n) || ADRSc || M_1) [trunc n]` (모든 n 에서 SHA-256).
    fn f(ctx: &Self::Ctx, adrs: &Adrs, m_1: &[u8]) -> Vec<u8>;

    /// [`Self::f`] 를 `out` (N bytes) 에 할당 없이 기록 — WOTS+ chain hot loop 용 (REVIEW R-28).
    /// `m_1` 과 `out` 은 겹치면 안 된다 (borrow 규칙이 보장).
    fn f_into(ctx: &Self::Ctx, adrs: &Adrs, m_1: &[u8], out: &mut [u8]) {
        out.copy_from_slice(&Self::f(ctx, adrs, m_1));
    }

    /// WOTS+ chain (FIPS 205 Alg 5) 을 제자리에서: `x ← F^steps(x)`, step `k` 의 hash address 는
    /// `start + k`. `adrs` 의 hash address 필드는 무시된다 (step 마다 덮어씀).
    ///
    /// 기본 구현은 [`Self::f_into`] 반복. SHA-2 / SHAKE 구현은 입력 블록을 chain 당 한 번만 만들고
    /// hash address 와 `M` 만 갈아끼우도록 override 한다 (audit PERF-1 / PERF-7).
    fn chain_inplace(ctx: &Self::Ctx, adrs: &Adrs, x: &mut [u8], start: u32, steps: u32) {
        chain_by_f::<Self>(ctx, adrs, x, start, steps);
    }

    /// `H(PK.seed, ADRS, M_1, M_2)` — tree node (2-input).
    fn h(ctx: &Self::Ctx, adrs: &Adrs, m_left: &[u8], m_right: &[u8]) -> Vec<u8>;

    /// [`Self::h`] 를 `out` (N bytes) 에 할당 없이 기록 — treehash / auth path climb 용 (audit SLH-2).
    fn h_into(ctx: &Self::Ctx, adrs: &Adrs, m_left: &[u8], m_right: &[u8], out: &mut [u8]) {
        out.copy_from_slice(&Self::h(ctx, adrs, m_left, m_right));
    }

    /// `T_l(PK.seed, ADRS, M)` — l-input tweak. M 은 가변 길이.
    /// WOTS+ PK 압축 (len*n bytes), FORS roots 압축 (k*n bytes) 에서 사용.
    fn t_l(ctx: &Self::Ctx, adrs: &Adrs, m: &[u8]) -> Vec<u8>;

    /// [`Self::t_l`] 을 `out` (N bytes) 에 할당 없이 기록.
    fn t_l_into(ctx: &Self::Ctx, adrs: &Adrs, m: &[u8], out: &mut [u8]) {
        out.copy_from_slice(&Self::t_l(ctx, adrs, m));
    }

    /// `PRF(PK.seed, SK.seed, ADRS)` — 비밀 원소 유도.
    /// ADRS 의 type 은 WOTS_PRF (5) 또는 FORS_PRF (6) — caller 가 설정.
    fn prf(ctx: &Self::Ctx, sk_seed: &[u8], adrs: &Adrs) -> Vec<u8>;

    /// [`Self::prf`] 를 `out` (N bytes) 에 할당 없이 기록 — secret 원소를 서명 버퍼 / stack slot 에 직접
    /// 받아, 그 값을 담은 `Vec` 이 heap 에 생겼다 해제되는 일이 없게 한다 (audit SLH-2).
    fn prf_into(ctx: &Self::Ctx, sk_seed: &[u8], adrs: &Adrs, out: &mut [u8]) {
        let mut v = Self::prf(ctx, sk_seed, adrs);
        out.copy_from_slice(&v);
        zeroize::Zeroize::zeroize(&mut v);
    }

    /// 독립인 PRF 여러 개: `out` 의 `i` 번째 `N`-byte 조각 ← `PRF(PK.seed, SK.seed, adrs[i])`.
    ///
    /// `out.len() == adrs.len() · N`. 기본 구현은 [`Self::prf_into`] 반복; SHAKE 는 4 개씩 묶어 4-way
    /// Keccak 으로 계산한다 (결과는 byte 단위로 같다). WOTS+ secret 원소 / FORS secret leaf 유도용.
    fn prf_many(ctx: &Self::Ctx, sk_seed: &[u8], adrs: &[Adrs], out: &mut [u8]) {
        prf_many_by_prf::<Self>(ctx, sk_seed, adrs, out);
    }

    /// 독립인 F 여러 개를 제자리에서: `buf` 의 `i` 번째 `N`-byte 조각 `x_i ← F(PK.seed, adrs[i], x_i)`.
    ///
    /// `buf.len() == adrs.len() · N`. 기본 구현은 [`Self::f_into`] 반복. FORS leaf (`F(sk)`) 용.
    fn f_many(ctx: &Self::Ctx, adrs: &[Adrs], buf: &mut [u8]) {
        f_many_by_f::<Self>(ctx, adrs, buf);
    }

    /// 독립인 WOTS+ chain 여러 개를 제자리에서: `buf` 의 `i` 번째 `N`-byte 조각
    /// `x_i ← F^{steps[i]}(x_i)` (hash address `start[i] ..`, ADRS = `adrs[i]`, hash address 필드는 무시).
    ///
    /// `buf.len() == adrs.len() · N`, `start.len() == steps.len() == adrs.len()`. 기본 구현은
    /// [`Self::chain_inplace`] 반복. SHAKE 는 chain 4 개를 4-way Keccak 의 way 에 하나씩 싣고, 끝난 way 에
    /// 다음 chain 을 채운다 — chain 길이 (`steps`) 에 따라 실행 순서가 달라지지만 길이는 지금도 반복 횟수로
    /// 드러나는 **공개값** 이다 (pkgen: 상수 `w − 1`, sign / verify: 서명 대상 digest 의 base-w digit —
    /// 검증자가 서명에서 계산하는 값).
    fn chains_inplace(ctx: &Self::Ctx, adrs: &[Adrs], buf: &mut [u8], start: &[u8], steps: &[u8]) {
        chains_by_chain::<Self>(ctx, adrs, buf, start, steps);
    }

    /// `PRF_msg(SK.prf, opt_rand, M)` — message randomizer `R`.
    /// SHAKE: `SHAKE256(SK.prf || opt_rand || M, 8n)`.
    /// SHA-2: `HMAC-SHA-256/512(SK.prf, opt_rand || M) [trunc n]`.
    fn prf_msg(sk_prf: &[u8], opt_rand: &[u8], msg: &[u8]) -> Vec<u8>;

    /// `H_msg(R, PK.seed, PK.root, M)` — message digest. `out_bytes` 만큼 출력.
    /// SHAKE: `SHAKE256(R || PK.seed || PK.root || M, 8m)`.
    /// SHA-2: `MGF1-SHA-256/512(R || PK.seed || SHA(R || PK.seed || PK.root || M), m)`.
    fn h_msg(r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg: &[u8], out_bytes: usize) -> Vec<u8>;
}

/// Exclusive end `start + steps` of a chain's hash-address range. FIPS 205 Alg 5 only ever uses
/// `start + steps ≤ w − 1`; a range past `u32::MAX` is a caller bug and panics in every build profile
/// (unchecked `+` wrapped to an empty range in release and returned the input unchanged).
#[inline]
pub(crate) fn chain_end(start: u32, steps: u32) -> u32 {
    match start.checked_add(steps) {
        Some(end) => end,
        None => panic!("chain hash address overflows u32"),
    }
}

/// [`HashFns::chain_inplace`] 의 기준 구현 — `f_into` 를 hash address 를 바꿔 가며 반복.
pub(crate) fn chain_by_f<H: HashFns + ?Sized>(ctx: &H::Ctx, adrs: &Adrs, x: &mut [u8], start: u32, steps: u32) {
    let n = x.len();
    let mut tmp = [0u8; 32];
    let mut a = *adrs;
    for j in start..chain_end(start, steps) {
        a.set_hash_address(j);
        H::f_into(ctx, &a, x, &mut tmp[..n]);
        x.copy_from_slice(&tmp[..n]);
    }
    // chain 중간값은 WOTS+ secret 에서 파생 — 지운다.
    zeroize::Zeroize::zeroize(&mut tmp);
}

/// [`HashFns::prf_many`] 의 기준 구현 — `prf_into` 반복.
pub(crate) fn prf_many_by_prf<H: HashFns + ?Sized>(ctx: &H::Ctx, sk_seed: &[u8], adrs: &[Adrs], out: &mut [u8]) {
    assert_eq!(out.len(), adrs.len() * H::N);
    for (a, slot) in adrs.iter().zip(out.chunks_exact_mut(H::N)) {
        H::prf_into(ctx, sk_seed, a, slot);
    }
}

/// [`HashFns::f_many`] 의 기준 구현 — `f_into` 반복 (입력 사본은 stack 에 두고 지운다).
pub(crate) fn f_many_by_f<H: HashFns + ?Sized>(ctx: &H::Ctx, adrs: &[Adrs], buf: &mut [u8]) {
    let n = H::N;
    assert_eq!(buf.len(), adrs.len() * n);
    let mut tmp = [0u8; 32];
    for (a, slot) in adrs.iter().zip(buf.chunks_exact_mut(n)) {
        tmp[..n].copy_from_slice(slot);
        H::f_into(ctx, a, &tmp[..n], slot);
    }
    // FORS 에서 입력은 secret leaf — 지운다.
    zeroize::Zeroize::zeroize(&mut tmp);
}

/// [`HashFns::chains_inplace`] 의 기준 구현 — `chain_inplace` 반복.
pub(crate) fn chains_by_chain<H: HashFns + ?Sized>(
    ctx: &H::Ctx,
    adrs: &[Adrs],
    buf: &mut [u8],
    start: &[u8],
    steps: &[u8],
) {
    assert_eq!(buf.len(), adrs.len() * H::N);
    assert!(start.len() == adrs.len() && steps.len() == adrs.len());
    for (((a, slot), &s), &t) in adrs.iter().zip(buf.chunks_exact_mut(H::N)).zip(start).zip(steps) {
        H::chain_inplace(ctx, a, slot, s as u32, t as u32);
    }
}

/// 현재 frame **아래** stack `8·W` bytes 를 0 으로 덮는다 (volatile write).
///
/// `sha2::compress256` / `compress512` 같은 외부 함수가 자기 frame 에 spill 한 값 (입력 state 의 사본,
/// software fallback 의 message schedule) 은 우리가 직접 지울 수 없다. 그 함수들이 반환한 직후 같은 깊이에서
/// 이 함수를 부르면 같은 stack 영역이 이 함수의 `pad` 로 재사용되어 덮인다 — libsodium `sodium_stackzero`
/// 와 같은 기법. `W` 는 지우려는 callee frame 들의 합보다 넉넉하게 잡는다. best-effort: callee 가 caller 에
/// inline 되면 그 지역 변수는 caller frame 에 있어 덮이지 않는다 (target-feature 함수는 inline 되지 않는다).
#[inline(never)]
pub(crate) fn scrub_stack<const W: usize>() {
    let mut pad = [0u64; W];
    zeroize::Zeroize::zeroize(&mut pad);
    core::hint::black_box(&pad);
}

/// `H_msg` 출력 길이 계산 (FIPS 205 §10.2 의 m 값).
///
/// `m = ⌈(K*A + 7) / 8⌉ + ⌈((H - H/D) + 7) / 8⌉ + ⌈(H/D + 7) / 8⌉`
///
/// 분해: FORS md (`K*A` bits) + tree_idx (`H - H/D` bits) + leaf_idx (`H/D` bits).
pub const fn h_msg_out_bytes(k: usize, a: usize, h: usize, d: usize) -> usize {
    let md_bits = k * a;
    let tree_bits = h - h / d;
    let leaf_bits = h / d;
    md_bits.div_ceil(8) + tree_bits.div_ceil(8) + leaf_bits.div_ceil(8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::*;

    /// `chain_inplace` (hash 계열별 fast path) 는 `f` 를 hash address 를 바꿔 가며 반복한 것과 같다 —
    /// 6 hash 인스턴스, 모든 (start, steps) 조합 (start + steps ≤ 15), `adrs` 의 hash address 는 무시.
    #[test]
    fn chain_inplace_equals_repeated_f() {
        fn check<H: HashFns>() {
            let n = H::N;
            let pk_seed: Vec<u8> = (0..n as u8).map(|i| i.wrapping_mul(37) ^ 0x5A).collect();
            let ctx = H::ctx(&pk_seed);
            let mut adrs = Adrs::new();
            for (i, b) in adrs.0.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(29) ^ 0xC3;
            }
            let x0: Vec<u8> = (0..n as u8).map(|i| i.wrapping_mul(101) ^ 0x17).collect();
            for start in 0..=15u32 {
                for steps in 0..=(15 - start) {
                    let mut want = x0.clone();
                    let mut a = adrs;
                    for j in start..start + steps {
                        a.set_hash_address(j);
                        want = H::f(&ctx, &a, &want);
                    }
                    let mut got = x0.clone();
                    H::chain_inplace(&ctx, &adrs, &mut got, start, steps);
                    assert_eq!(got, want, "n={n} start={start} steps={steps}");
                }
            }
        }
        check::<shake::ShakeHash<16>>();
        check::<shake::ShakeHash<24>>();
        check::<shake::ShakeHash<32>>();
        check::<sha2::Sha2Hash<16>>();
        check::<sha2::Sha2Hash<24>>();
        check::<sha2::Sha2Hash<32>>();
    }

    /// `start + steps` past `u32::MAX` used to wrap in release (empty range, input returned unchanged) and
    /// hit the arithmetic-overflow panic only in debug. All chain implementations now reject it the same way.
    #[test]
    fn chain_rejects_hash_address_overflow() {
        fn check<H: HashFns>() {
            let ctx = H::ctx(&vec![1u8; H::N]);
            let fast = std::panic::catch_unwind(|| {
                let mut x = vec![7u8; H::N];
                H::chain_inplace(&H::ctx(&vec![1u8; H::N]), &Adrs::new(), &mut x, u32::MAX, 2);
            });
            let reference = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut x = vec![7u8; H::N];
                chain_by_f::<H>(&ctx, &Adrs::new(), &mut x, u32::MAX - 1, 2);
            }));
            for r in [fast, reference] {
                let msg = *r.expect_err("overflowing chain must panic").downcast::<&str>().expect("static message");
                assert!(msg.contains("hash address overflows u32"), "n={}: unexpected panic: {msg}", H::N);
            }
            // The last representable address is still usable.
            let mut x = vec![7u8; H::N];
            H::chain_inplace(&ctx, &Adrs::new(), &mut x, u32::MAX - 1, 1);
            let mut a = Adrs::new();
            a.set_hash_address(u32::MAX - 1);
            assert_eq!(x, H::f(&ctx, &a, &vec![7u8; H::N]));
        }
        check::<shake::ShakeHash<16>>();
        check::<shake::ShakeHash<32>>();
        check::<sha2::Sha2Hash<16>>();
        check::<sha2::Sha2Hash<32>>();
    }

    /// `prf_many` / `f_many` / `chains_inplace` (SHAKE 는 4-way Keccak) 는 scalar 메서드를 원소마다 부른 것과
    /// byte 단위로 같다 — 6 hash 인스턴스, 원소 수 0..=9 와 WOTS+ 의 35 / 51 / 67, chain 길이는 뒤섞인 값
    /// (0 포함 — 끝난 way 에 다음 chain 을 채우는 경로) 과 전부 같은 값 (pkgen 모양) 둘 다.
    #[test]
    fn batched_methods_equal_scalar_methods() {
        fn check<H: HashFns>() {
            let n = H::N;
            let pk_seed: Vec<u8> = (0..n as u8).map(|i| i.wrapping_mul(41) ^ 0x6B).collect();
            let sk_seed: Vec<u8> = (0..n as u8).map(|i| i.wrapping_mul(59) ^ 0x2D).collect();
            let ctx = H::ctx(&pk_seed);
            for count in (0..=9usize).chain([35, 51, 67]) {
                let adrs: Vec<Adrs> = (0..count)
                    .map(|i| {
                        let mut a = Adrs::new();
                        for (j, b) in a.0.iter_mut().enumerate() {
                            *b = (j as u8).wrapping_mul(29).wrapping_add(i as u8 * 3) ^ 0xC3;
                        }
                        a
                    })
                    .collect();
                let x0: Vec<u8> = (0..count * n).map(|i| (i as u8).wrapping_mul(101) ^ (i >> 8) as u8 ^ 0x17).collect();

                // PRF
                let mut got = vec![0xEEu8; count * n];
                H::prf_many(&ctx, &sk_seed, &adrs, &mut got);
                let want: Vec<u8> = adrs.iter().flat_map(|a| H::prf(&ctx, &sk_seed, a)).collect();
                assert_eq!(got, want, "prf_many n={n} count={count}");

                // F
                let mut got = x0.clone();
                H::f_many(&ctx, &adrs, &mut got);
                let want: Vec<u8> = adrs.iter().zip(x0.chunks(n)).flat_map(|(a, x)| H::f(&ctx, a, x)).collect();
                assert_eq!(got, want, "f_many n={n} count={count}");

                // chain — (start, steps) 세 가지 모양.
                let shapes: [Vec<(u8, u8)>; 3] = [
                    (0..count).map(|i| ((i * 7 % 16) as u8, (15 - i * 7 % 16) as u8)).collect(),
                    (0..count).map(|i| (0u8, (i * 5 % 16) as u8)).collect(),
                    (0..count).map(|_| (0u8, 15u8)).collect(),
                ];
                for shape in &shapes {
                    let start: Vec<u8> = shape.iter().map(|s| s.0).collect();
                    let steps: Vec<u8> = shape.iter().map(|s| s.1).collect();
                    let mut got = x0.clone();
                    H::chains_inplace(&ctx, &adrs, &mut got, &start, &steps);
                    let mut want = x0.clone();
                    for ((a, x), s) in adrs.iter().zip(want.chunks_mut(n)).zip(shape) {
                        let mut cur = x.to_vec();
                        let mut a = *a;
                        for j in s.0 as u32..s.0 as u32 + s.1 as u32 {
                            a.set_hash_address(j);
                            cur = H::f(&ctx, &a, &cur);
                        }
                        x.copy_from_slice(&cur);
                    }
                    assert_eq!(got, want, "chains_inplace n={n} count={count} steps={steps:?}");
                }
            }
        }
        check::<shake::ShakeHash<16>>();
        check::<shake::ShakeHash<24>>();
        check::<shake::ShakeHash<32>>();
        check::<sha2::Sha2Hash<16>>();
        check::<sha2::Sha2Hash<24>>();
        check::<sha2::Sha2Hash<32>>();
    }

    #[test]
    fn h_msg_out_bytes_shake_128f() {
        // K=33, A=6, H=66, D=22 → md=33*6/8=24.75→25, tree=63/8=7.875→8, leaf=3/8=0.375→1
        // 총 = 25 + 8 + 1 = 34
        let m = h_msg_out_bytes(
            SlhDsaShake128f::K,
            SlhDsaShake128f::A,
            SlhDsaShake128f::H,
            SlhDsaShake128f::D,
        );
        assert_eq!(m, 34);
    }

    #[test]
    fn h_msg_out_bytes_shake_128s() {
        // K=14, A=12, H=63, D=7 → md=168/8=21, tree=54/8=7, leaf=9/8=2
        // 총 = 21 + 7 + 2 = 30
        let m = h_msg_out_bytes(
            SlhDsaShake128s::K,
            SlhDsaShake128s::A,
            SlhDsaShake128s::H,
            SlhDsaShake128s::D,
        );
        assert_eq!(m, 30);
    }

    #[test]
    fn h_msg_out_bytes_shake_256f() {
        // K=35, A=9, H=68, D=17 → md=315/8=40, tree=64/8=8, leaf=4/8=1
        // 총 = 40 + 8 + 1 = 49
        let m = h_msg_out_bytes(
            SlhDsaShake256f::K,
            SlhDsaShake256f::A,
            SlhDsaShake256f::H,
            SlhDsaShake256f::D,
        );
        assert_eq!(m, 49);
    }
}
