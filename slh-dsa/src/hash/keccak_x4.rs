//! N-way (batched) Keccak-f[1600] — 독립인 state `W` 개를 한 번에 permutation (CONTRIBUTING.md "알려진 gap" 5).
//!
//! `#![forbid(unsafe_code)]` + stable + MSRV 1.85 라 `core::arch` intrinsic 도 `std::simd` 도 쓸 수 없다. 대신
//! state 를 **lane 우선** 배치 `[[u64; W]; 25]` (`st[lane][way]`) 로 두고, round 하나를 "way `k` 에 대한 scalar
//! round" 를 본문으로 하는 `for k in 0..W` loop 로 쓴다. 본문이 커서 (≈ 230 연산) LLVM 은 이 loop 를 완전히
//! 펼치지 않고 **loop vectorizer** 로 넘긴다 — way 방향이 stride 1 이라 lane 하나가 vector register 하나가 된다:
//!
//! | target | `W = 4` 의 생성 코드 (asm 확인) | state 당 시간 (AVX-512 Xeon 실측, scalar `keccak::f1600` 대비) |
//! |---|---|---|
//! | 기본 x86-64 (SSE2) | 128-bit × 2 반복 — `pxor` / `pandn` / `psllq`+`psrlq`+`por` | ≈ 280 ns vs 405 ns (1.45×) |
//! | `x86-64-v3` (AVX2) | 256-bit × 1 — `vpxor` / `vpandn` / `vpsllq`+`vpsrlq`+`vpor` | ≈ 160 ns vs 305 ns (1.9×) |
//! | `x86-64-v4` / `native` (AVX-512VL) | 256-bit × 1 — `vprolq` / `vpternlogq` | ≈ 72 ns vs 860 ns (12×) |
//!
//! (scalar 가 AVX-512 target 에서 느린 것은 `hash::shake` 모듈 doc 의 PERF-10.)
//!
//! ⚠️ 이 모양을 바꾸면 벡터화가 조용히 깨진다 — 실측한 것:
//!
//! - lane 연산을 `[u64; W]` 값의 helper (`xor(a, b)`, `rot(a, n)`) 로 쪼개 조합하면 작은 loop 가 전부 펼쳐진 뒤
//!   SLP vectorizer 가 일부만 묶고 회전은 scalar 로 꺼낸다 (`pshufd` + `movq` + `rolq`) — scalar 보다 **1.7× 느림**.
//! - `W = 2` 는 loop 가 펼쳐져 같은 이유로 scalar 보다 느리다. `W = 8` 은 `W = 4` 보다 빠르지 않다.
//!
//! 그래서 호출부 ([`super::shake`]) 는 `W = 4` 만 쓴다. 바꾼 뒤엔 `tests/perf_shake.rs` 로 다시 잴 것.
//!
//! **상수 시간**: 본문은 XOR / AND-NOT / 상수 회전 / 고정 index 의 load · store 뿐 — 분기도 data 의존 index 도
//! 없다. **잔류**: 결과는 `st` 에, 직전 round 의 state 는 호출자가 준 `scratch` 에 남는다 (둘 다 호출자가
//! zeroize). vector register 가 16 개라 중간값 일부는 이 함수의 stack frame 에 spill 된다 (실측 184 bytes (SSE2) –
//! 1384 bytes (AVX2)) — 호출자가 같은 깊이에서 [`super::scrub_stack`] 으로 덮는다.

/// Keccak round 상수 (FIPS 202 §3.2.5 ι).
const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// `W` 개 state 의 lane 우선 배치: `st[lane][way]`.
pub(crate) type State<const W: usize> = [[u64; W]; 25];

/// Keccak round 1 회: `b ← Round(a)`, way 마다 독립. lane index 는 FIPS 202 의 `x + 5y`.
#[inline(always)]
fn round<const W: usize>(a: &State<W>, b: &mut State<W>, rc: u64) {
    for k in 0..W {
        // θ — column parity.
        let c0 = a[0][k] ^ a[5][k] ^ a[10][k] ^ a[15][k] ^ a[20][k];
        let c1 = a[1][k] ^ a[6][k] ^ a[11][k] ^ a[16][k] ^ a[21][k];
        let c2 = a[2][k] ^ a[7][k] ^ a[12][k] ^ a[17][k] ^ a[22][k];
        let c3 = a[3][k] ^ a[8][k] ^ a[13][k] ^ a[18][k] ^ a[23][k];
        let c4 = a[4][k] ^ a[9][k] ^ a[14][k] ^ a[19][k] ^ a[24][k];
        let d0 = c4 ^ c1.rotate_left(1);
        let d1 = c0 ^ c2.rotate_left(1);
        let d2 = c1 ^ c3.rotate_left(1);
        let d3 = c2 ^ c4.rotate_left(1);
        let d4 = c3 ^ c0.rotate_left(1);
        // θ 적용 + ρ (lane 별 회전) + π (자리 이동): t[y + 5·((2x + 3y) mod 5)] = rot(a[x + 5y] ^ d[x], r[x][y]).
        let t0 = a[0][k] ^ d0;
        let t16 = (a[5][k] ^ d0).rotate_left(36);
        let t7 = (a[10][k] ^ d0).rotate_left(3);
        let t23 = (a[15][k] ^ d0).rotate_left(41);
        let t14 = (a[20][k] ^ d0).rotate_left(18);
        let t10 = (a[1][k] ^ d1).rotate_left(1);
        let t1 = (a[6][k] ^ d1).rotate_left(44);
        let t17 = (a[11][k] ^ d1).rotate_left(10);
        let t8 = (a[16][k] ^ d1).rotate_left(45);
        let t24 = (a[21][k] ^ d1).rotate_left(2);
        let t20 = (a[2][k] ^ d2).rotate_left(62);
        let t11 = (a[7][k] ^ d2).rotate_left(6);
        let t2 = (a[12][k] ^ d2).rotate_left(43);
        let t18 = (a[17][k] ^ d2).rotate_left(15);
        let t9 = (a[22][k] ^ d2).rotate_left(61);
        let t5 = (a[3][k] ^ d3).rotate_left(28);
        let t21 = (a[8][k] ^ d3).rotate_left(55);
        let t12 = (a[13][k] ^ d3).rotate_left(25);
        let t3 = (a[18][k] ^ d3).rotate_left(21);
        let t19 = (a[23][k] ^ d3).rotate_left(56);
        let t15 = (a[4][k] ^ d4).rotate_left(27);
        let t6 = (a[9][k] ^ d4).rotate_left(20);
        let t22 = (a[14][k] ^ d4).rotate_left(39);
        let t13 = (a[19][k] ^ d4).rotate_left(8);
        let t4 = (a[24][k] ^ d4).rotate_left(14);
        // χ (+ ι 는 lane 0 에만).
        b[0][k] = t0 ^ (!t1 & t2) ^ rc;
        b[1][k] = t1 ^ (!t2 & t3);
        b[2][k] = t2 ^ (!t3 & t4);
        b[3][k] = t3 ^ (!t4 & t0);
        b[4][k] = t4 ^ (!t0 & t1);
        b[5][k] = t5 ^ (!t6 & t7);
        b[6][k] = t6 ^ (!t7 & t8);
        b[7][k] = t7 ^ (!t8 & t9);
        b[8][k] = t8 ^ (!t9 & t5);
        b[9][k] = t9 ^ (!t5 & t6);
        b[10][k] = t10 ^ (!t11 & t12);
        b[11][k] = t11 ^ (!t12 & t13);
        b[12][k] = t12 ^ (!t13 & t14);
        b[13][k] = t13 ^ (!t14 & t10);
        b[14][k] = t14 ^ (!t10 & t11);
        b[15][k] = t15 ^ (!t16 & t17);
        b[16][k] = t16 ^ (!t17 & t18);
        b[17][k] = t17 ^ (!t18 & t19);
        b[18][k] = t18 ^ (!t19 & t15);
        b[19][k] = t19 ^ (!t15 & t16);
        b[20][k] = t20 ^ (!t21 & t22);
        b[21][k] = t21 ^ (!t22 & t23);
        b[22][k] = t22 ^ (!t23 & t24);
        b[23][k] = t23 ^ (!t24 & t20);
        b[24][k] = t24 ^ (!t20 & t21);
    }
}

/// Keccak-f[1600] 을 `W` 개 state 에 동시에. 결과는 `st`, `scratch` 에는 23 번째 round 뒤의 state 가 남는다.
#[inline(always)]
fn permute<const W: usize>(st: &mut State<W>, scratch: &mut State<W>) {
    for pair in RC.chunks_exact(2) {
        round(st, scratch, pair[0]);
        round(scratch, st, pair[1]);
    }
}

/// 4-way Keccak-f[1600] — way `k` 의 state 는 `st[0..25][k]`. `scratch` 는 작업 공간 (내용 무관, 덮어씀).
///
/// `inline(never)`: spill 이 이 함수의 frame 에만 있어야 호출자의 `scrub_stack` 이 덮을 수 있다.
#[inline(never)]
pub(crate) fn f1600_x4(st: &mut State<4>, scratch: &mut State<4>) {
    permute(st, scratch);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xorshift(seed: &mut u64) -> u64 {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *seed
    }

    /// `W`-way permutation 의 way `k` = 같은 state 에 scalar `keccak::f1600` — 무작위 state 200 개 + 전부 0.
    fn check<const W: usize>() {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64 ^ W as u64;
        for trial in 0..=200 {
            let mut st = [[0u64; W]; 25];
            if trial > 0 {
                for v in st.iter_mut().flatten() {
                    *v = xorshift(&mut seed);
                }
            }
            let mut want = [[0u64; 25]; W];
            for (k, w) in want.iter_mut().enumerate() {
                for (lane, v) in w.iter_mut().enumerate() {
                    *v = st[lane][k];
                }
                keccak::f1600(w);
            }
            // scratch 의 초기 내용은 결과에 영향이 없어야 한다.
            let mut scratch = [[xorshift(&mut seed); W]; 25];
            permute(&mut st, &mut scratch);
            for (k, w) in want.iter().enumerate() {
                for (lane, v) in w.iter().enumerate() {
                    assert_eq!(st[lane][k], *v, "W={W} trial {trial} way {k} lane {lane}");
                }
            }
        }
    }

    #[test]
    fn n_way_permutation_equals_scalar_f1600() {
        check::<1>();
        check::<2>();
        check::<3>();
        check::<4>();
        check::<8>();
    }

    /// 실제로 쓰는 진입점 (`f1600_x4`) — way 4 개가 서로 섞이지 않는다 (한 way 만 바꾸면 그 way 만 바뀐다).
    #[test]
    fn f1600_x4_equals_scalar_and_ways_are_independent() {
        let mut seed = 0xD1B5_4A32_D192_ED03u64;
        let mut st = [[0u64; 4]; 25];
        for v in st.iter_mut().flatten() {
            *v = xorshift(&mut seed);
        }
        let mut other = st;
        for lane in other.iter_mut() {
            lane[2] ^= 1;
        }
        let mut want = [[0u64; 25]; 4];
        for (k, w) in want.iter_mut().enumerate() {
            for (lane, v) in w.iter_mut().enumerate() {
                *v = st[lane][k];
            }
            keccak::f1600(w);
        }
        let mut scratch = [[0u64; 4]; 25];
        f1600_x4(&mut st, &mut scratch);
        f1600_x4(&mut other, &mut scratch);
        for lane in 0..25 {
            for k in 0..4 {
                assert_eq!(st[lane][k], want[k][lane]);
                assert_eq!(st[lane][k] == other[lane][k], k != 2, "way {k} lane {lane}");
            }
        }
    }
}
