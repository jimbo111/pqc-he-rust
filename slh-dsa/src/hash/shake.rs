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
//! `-C target-cpu=native` (= AVX-512) **846 ns**. 4-way 경로 (아래) 가 없던 때에는 `target-cpu=native` 나
//! `x86-64-v4` 로 빌드하면 SHAKE 서명 / 검증 전체가 2 배 이상 느려졌다. 지금은 scalar 로 남은 호출 (`T_len`,
//! tree node `H`, `H_msg` / `PRF_msg` — permutation 의 ≈ 5 %) 과, 4-way 경로를 켜지 않는 target (x86-64 밖)
//! 에만 해당한다. 플래그를 바꿨으면 `tests/perf_shake.rs` 로 서명 시간을 다시 잴 것. (SHA-2 변종은 Keccak 을
//! 쓰지 않는다 — SHA-NI 는 runtime 감지라 target 플래그와 무관.)
//!
//! ## 4-way batched Keccak (CONTRIBUTING.md "알려진 gap" 5)
//!
//! 서로 독립인 호출 — WOTS+ 의 chain 35 / 51 / 67 개, 그 secret 원소의 PRF, FORS leaf 의 PRF · F — 는
//! `hash/keccak_x4.rs` 의 4-way permutation 에 way 하나씩 실어 계산한다 ([`HashFns::chains_inplace`] /
//! [`HashFns::prf_many`] / [`HashFns::f_many`]). 출력은 scalar 경로와 byte 단위로 같다. permutation 호출의
//! ≈ 95 % 가 여기에 해당한다 (나머지: `T_len`, tree node `H`, `H_msg` / `PRF_msg` — scalar 그대로).
//!
//! - 4-way 경로는 **x86-64 에서만** 켠다 (`BATCH`) — safe Rust 의 자동 벡터화에 기대는 코드라 측정한
//!   target 에서만 쓴다 (기본 SSE2 1.45×, AVX2 1.9×, AVX-512VL 12× / state). aarch64 (NEON) 등은 측정하지
//!   못해 scalar 경로 그대로다.
//! - 위 AVX-512 hazard 는 4-way 경로에는 해당하지 않는다 (`vprolq` / `vpternlogq` 로 오히려 가장 빠르다) —
//!   다만 scalar 로 남은 ≈ 5 % 는 여전히 느려진다.

use zeroize::Zeroize;

use super::keccak_x4::{f1600_x4, State};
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
    for j in start..super::chain_end(start, steps) {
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

/// 4-way 경로를 쓸지 — 벡터화와 속도를 실측한 target (x86-64) 에서만. 그 밖에서는 scalar 기준 구현.
const BATCH: bool = cfg!(target_arch = "x86_64");

/// 이보다 적은 수의 호출은 4-way 로 묶지 않는다: 4-way 1 회 ≈ scalar 2.1–2.8 회 (AVX2 – SSE2).
const MIN_WAYS: usize = 3;

/// `f1600_x4` 의 stack frame 을 덮는 `scrub_stack` 크기 (u64 단위, 2 KiB). frame 실측 (asm 의 `subq …, %rsp`):
/// 기본 SSE2 184 bytes, `x86-64-v3` **1384 bytes** (ymm spill), `x86-64-v4` 520 bytes.
const X4_SCRUB_WORDS: usize = 256;

/// `scrub_stack` size (u64 units, 2 KiB) after a scalar SHAKE call whose **output** is secret (`PRF`).
/// `shake256_into` wipes its own state, but `keccak::f1600` spills lanes of the final state into its own
/// frame — measured on aarch64: 1 output lane (n = 16) or 2 (n = 24 / 32) per call. Same size as
/// [`X4_SCRUB_WORDS`]; the scalar frame on x86-64 has not been measured.
const SCALAR_SCRUB_WORDS: usize = 256;

#[inline(always)]
fn le64(b: &[u8]) -> u64 {
    u64::from_le_bytes(b.try_into().expect("8 bytes"))
}

/// `PK.seed ‖ ADRS ‖ M` (2N + 32 bytes, N 은 8 의 배수) 입력의 4-way lane template — `PK.seed` 와 padding 만
/// 채운 것. ADRS (lane `N/8 ..`, 4 개) 와 `M` (lane `(N+32)/8 ..`, `N/8` 개) 은 way 별로 채운다.
fn x4_template<const N: usize>(ctx: &[u8; N]) -> State<4> {
    let lanes = N / 8;
    let mut tmpl = [[0u64; 4]; 25];
    for (lane, c) in tmpl.iter_mut().zip(ctx.chunks_exact(8)) {
        *lane = [le64(c); 4];
    }
    tmpl[(N + 32) / 8 + lanes] = [0x1F; 4]; // 절대 byte 2N+32 — SHAKE 도메인 분리
    tmpl[RATE / 8 - 1] = [0x80u64 << 56; 4]; // pad10*1 의 마지막 bit (2N+32 < RATE − 8 이라 겹치지 않는다)
    tmpl
}

/// way `k` 의 ADRS lane 4 개를 채운다.
#[inline(always)]
fn x4_set_adrs(st: &mut State<4>, k: usize, lanes: usize, adrs: &Adrs) {
    for (lane, c) in st[lanes..lanes + 4].iter_mut().zip(adrs.as_bytes().chunks_exact(8)) {
        lane[k] = le64(c);
    }
}

/// 독립인 고정 길이 호출 여러 개 (4-way): `buf` 의 `i` 번째 조각 ← `SHAKE256(PK.seed ‖ adrs[i] ‖ M_i)[..N]`.
///
/// `M_i` = `shared` (PRF: 모든 호출이 같은 `SK.seed`) 또는, `None` 이면 `buf` 의 `i` 번째 조각 자신 (F, 제자리).
/// 4 개씩 묶고, 마지막 묶음이 [`MIN_WAYS`] 미만이면 scalar. secret (`SK.seed`, FORS secret leaf) 이 들어가는
/// lane state 와 작업 공간은 끝에서 zeroize, permutation 의 frame 은 `scrub_stack`.
fn shake_fixed_x4<const N: usize>(ctx: &[u8; N], adrs: &[Adrs], shared: Option<&[u8]>, buf: &mut [u8]) {
    assert_eq!(buf.len(), adrs.len() * N);
    let lanes = N / 8;
    let m0 = (N + 32) / 8;
    let tmpl = x4_template::<N>(ctx);
    let mut st = [[0u64; 4]; 25];
    let mut scratch = [[0u64; 4]; 25];
    let mut tmp = [0u8; 32];
    for (group_adrs, group) in adrs.chunks(4).zip(buf.chunks_mut(4 * N)) {
        if group_adrs.len() < MIN_WAYS {
            for (a, slot) in group_adrs.iter().zip(group.chunks_exact_mut(N)) {
                match shared {
                    Some(m) => shake256_into(&[ctx, a.as_bytes(), m], slot),
                    None => {
                        tmp[..N].copy_from_slice(slot);
                        shake256_into(&[ctx, a.as_bytes(), &tmp[..N]], slot);
                    }
                }
            }
            continue;
        }
        st = tmpl;
        // 묶음이 3 개면 way 3 은 ADRS / M 이 0 인 채로 돈다 (결과는 버림).
        for (k, (a, slot)) in group_adrs.iter().zip(group.chunks_exact(N)).enumerate() {
            x4_set_adrs(&mut st, k, lanes, a);
            let m = shared.unwrap_or(slot);
            for (lane, c) in st[m0..m0 + lanes].iter_mut().zip(m.chunks_exact(8)) {
                lane[k] = le64(c);
            }
        }
        f1600_x4(&mut st, &mut scratch);
        for (k, slot) in group.chunks_exact_mut(N).enumerate() {
            for (c, lane) in slot.chunks_exact_mut(8).zip(&st) {
                c.copy_from_slice(&lane[k].to_le_bytes());
            }
        }
    }
    st.zeroize();
    scratch.zeroize();
    tmp.zeroize();
    super::scrub_stack::<X4_SCRUB_WORDS>();
}

/// 독립인 WOTS+ chain 여러 개 (4-way) — [`HashFns::chains_inplace`] 의 SHAKE 구현.
///
/// way 마다 chain 하나 (자기 ADRS template, 현재 hash address `j`, 끝 `end`, 현재 값 `cur`). 한 번에 "살아
/// 있는 way 들의 남은 step 중 최솟값" 만큼 4-way step 을 돌리고, 끝난 way 의 값을 `buf` 에 쓴 뒤 그 way 에
/// 다음 chain 을 싣는다. 남은 chain 이 [`MIN_WAYS`] 미만이 되면 scalar [`shake_chain`] 으로 마무리.
///
/// 분기 · index 는 chain 길이 (`start`, `steps` — 공개값, [`HashFns::chains_inplace`] doc) 에만 의존한다.
/// chain 값 (WOTS+ secret 파생) 은 lane 연산으로만 다루고, `cur` / lane state / 작업 공간은 끝에서 zeroize.
fn shake_chains_x4<const N: usize>(ctx: &[u8; N], adrs: &[Adrs], buf: &mut [u8], start: &[u8], steps: &[u8]) {
    const IDLE: usize = usize::MAX;
    let count = adrs.len();
    assert_eq!(buf.len(), count * N);
    assert!(start.len() == count && steps.len() == count);
    let lanes = N / 8;
    let ha = lanes + 3; // hash address 가 든 lane (ADRS 의 넷째 lane) — 상위 32 bit, big-endian 값
    let m0 = (N + 32) / 8; // M 의 첫 lane

    let mut tmpl = x4_template::<N>(ctx);
    let mut st = [[0u64; 4]; 25];
    let mut scratch = [[0u64; 4]; 25];
    let mut cur = [[0u64; 4]; 4]; // cur[lane][way]
    let mut idx = [IDLE; 4]; // way 에 실린 chain 번호
    let mut j = [0u32; 4];
    let mut end = [0u32; 4];
    let mut next = 0usize;

    loop {
        // ① 빈 way 에 다음 chain 을 싣는다 (steps = 0 인 chain 은 건드릴 것이 없다).
        let mut active = 0;
        for k in 0..4 {
            if idx[k] == IDLE {
                while next < count && steps[next] == 0 {
                    next += 1;
                }
                if next < count {
                    x4_set_adrs(&mut tmpl, k, lanes, &adrs[next]);
                    tmpl[ha][k] &= 0xFFFF_FFFF; // hash address 자리 비움 (step 마다 채움)
                    for (lane, c) in cur.iter_mut().zip(buf[next * N..(next + 1) * N].chunks_exact(8)) {
                        lane[k] = le64(c);
                    }
                    j[k] = start[next] as u32;
                    end[k] = j[k] + steps[next] as u32;
                    idx[k] = next;
                    next += 1;
                }
            }
            active += usize::from(idx[k] != IDLE);
        }
        if active < MIN_WAYS {
            break;
        }
        // ② 살아 있는 way 가 모두 남아 있는 만큼 (≥ 1) 4-way step. 빈 way 는 의미 없는 값으로 같이 돈다.
        let run = (0..4).filter(|&k| idx[k] != IDLE).map(|k| end[k] - j[k]).min().unwrap_or(0);
        for _ in 0..run {
            st = tmpl;
            for k in 0..4 {
                st[ha][k] |= (j[k].swap_bytes() as u64) << 32;
                j[k] = j[k].wrapping_add(1);
            }
            st[m0..m0 + lanes].copy_from_slice(&cur[..lanes]);
            f1600_x4(&mut st, &mut scratch);
            cur[..lanes].copy_from_slice(&st[..lanes]);
        }
        // ③ 끝난 way 의 결과를 내보낸다.
        for k in 0..4 {
            if idx[k] != IDLE && j[k] == end[k] {
                for (c, lane) in buf[idx[k] * N..(idx[k] + 1) * N].chunks_exact_mut(8).zip(&cur) {
                    c.copy_from_slice(&lane[k].to_le_bytes());
                }
                idx[k] = IDLE;
            }
        }
    }
    // ④ 꼬리 (chain < MIN_WAYS 개) — 현재 값을 내려놓고 scalar 로 마무리.
    for k in 0..4 {
        if idx[k] != IDLE {
            let slot = &mut buf[idx[k] * N..(idx[k] + 1) * N];
            for (c, lane) in slot.chunks_exact_mut(8).zip(&cur) {
                c.copy_from_slice(&lane[k].to_le_bytes());
            }
            shake_chain::<N>(ctx, &adrs[idx[k]], slot, j[k], end[k] - j[k]);
        }
    }
    st.zeroize();
    scratch.zeroize();
    cur.zeroize();
    super::scrub_stack::<X4_SCRUB_WORDS>();
}

/// 내부 SHAKE256 호출 — 가변 input parts 를 합쳐 `out_bytes` squeeze.
fn shake256(out_bytes: usize, parts: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![0u8; out_bytes];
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

    fn chains_inplace(ctx: &[u8; N], adrs: &[Adrs], buf: &mut [u8], start: &[u8], steps: &[u8]) {
        if BATCH && N % 8 == 0 && N <= 32 {
            shake_chains_x4::<N>(ctx, adrs, buf, start, steps);
        } else {
            super::chains_by_chain::<Self>(ctx, adrs, buf, start, steps);
        }
    }

    fn f_many(ctx: &[u8; N], adrs: &[Adrs], buf: &mut [u8]) {
        if BATCH && N % 8 == 0 && N <= 32 {
            shake_fixed_x4::<N>(ctx, adrs, None, buf);
        } else {
            super::f_many_by_f::<Self>(ctx, adrs, buf);
        }
    }

    fn prf_many(ctx: &[u8; N], sk_seed: &[u8], adrs: &[Adrs], out: &mut [u8]) {
        if BATCH && N % 8 == 0 && N <= 32 && sk_seed.len() == N {
            shake_fixed_x4::<N>(ctx, adrs, Some(sk_seed), out);
        } else {
            // Same as `prf_many_by_prf`, with one scrub for the whole batch instead of one per element.
            assert_eq!(out.len(), adrs.len() * N);
            for (a, slot) in adrs.iter().zip(out.chunks_exact_mut(N)) {
                shake256_into(&[ctx, a.as_bytes(), sk_seed], slot);
            }
            super::scrub_stack::<SCALAR_SCRUB_WORDS>();
        }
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
        super::scrub_stack::<SCALAR_SCRUB_WORDS>();
    }

    fn prf(ctx: &[u8; N], sk_seed: &[u8], adrs: &Adrs) -> Vec<u8> {
        // FIPS 205 §11.1: PRF(PK.seed, SK.seed, ADRS) = SHAKE256(PK.seed || ADRS || SK.seed, 8n)
        let out = shake256(N, &[ctx, adrs.as_bytes(), sk_seed]);
        super::scrub_stack::<SCALAR_SCRUB_WORDS>();
        out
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

        let mut concat = Vec::with_capacity(32);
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
            let mut out = vec![0u8; out_len];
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

    /// The 4-way scheduler (`shake_chains_x4`) and the 4-way fixed-length path (`shake_fixed_x4`) called
    /// directly, so they are exercised on every target — through `HashFns` they only run where `BATCH`
    /// is set (x86-64), and elsewhere the trait-level differential test compares scalar with scalar.
    /// Reference: `chain_by_f` over `f_into` and plain `shake256_into`.
    #[test]
    fn x4_paths_match_scalar_on_every_target() {
        fn bytes(lcg: &mut cross_test_harness::Lcg64, len: usize) -> Vec<u8> {
            (0..len).map(|_| (lcg.next_u64() >> 33) as u8).collect()
        }
        fn check<const N: usize>(seed: u64) {
            let mut lcg = cross_test_harness::Lcg64::new(seed);
            let ctx: [u8; N] = bytes(&mut lcg, N).try_into().unwrap();
            let sk = bytes(&mut lcg, N);
            for count in (0..=12).chain([34, 35, 51, 66, 67]) {
                let adrs: Vec<Adrs> = (0..count)
                    .map(|_| {
                        let mut a = Adrs::new();
                        a.0.copy_from_slice(&bytes(&mut lcg, 32));
                        a
                    })
                    .collect();
                let x0 = bytes(&mut lcg, count * N);
                // (start, steps): pkgen shape, in-range mixed lengths (with zeros), and the full u8 range.
                let pkgen = (vec![0u8; count], vec![15u8; count]);
                let start: Vec<u8> = bytes(&mut lcg, count).iter().map(|b| b % 16).collect();
                let steps: Vec<u8> = start.iter().zip(bytes(&mut lcg, count)).map(|(s, r)| r % (16 - s)).collect();
                let mut shapes = vec![pkgen, (start, steps)];
                if count % 4 == 3 {
                    shapes.push((bytes(&mut lcg, count), bytes(&mut lcg, count)));
                }
                for (start, steps) in &shapes {
                    let mut got = x0.clone();
                    shake_chains_x4::<N>(&ctx, &adrs, &mut got, start, steps);
                    let mut want = x0.clone();
                    for (i, slot) in want.chunks_exact_mut(N).enumerate() {
                        crate::hash::chain_by_f::<ShakeHash<N>>(&ctx, &adrs[i], slot, start[i] as u32, steps[i] as u32);
                    }
                    assert_eq!(got, want, "chains: n={N} count={count}");
                }

                let mut got = vec![0u8; count * N];
                shake_fixed_x4::<N>(&ctx, &adrs, Some(&sk), &mut got);
                let mut want = vec![0u8; count * N];
                for (a, slot) in adrs.iter().zip(want.chunks_exact_mut(N)) {
                    shake256_into(&[&ctx, a.as_bytes(), &sk], slot);
                }
                assert_eq!(got, want, "prf: n={N} count={count}");

                let mut got = x0.clone();
                shake_fixed_x4::<N>(&ctx, &adrs, None, &mut got);
                let mut want = vec![0u8; count * N];
                for ((a, m), slot) in adrs.iter().zip(x0.chunks_exact(N)).zip(want.chunks_exact_mut(N)) {
                    shake256_into(&[&ctx, a.as_bytes(), m], slot);
                }
                assert_eq!(got, want, "f: n={N} count={count}");
            }
        }
        check::<16>(0x5148_0001);
        check::<24>(0x5148_0002);
        check::<32>(0x5148_0003);
    }
}
