//! Negacyclic NTT over `Z_q[X] / (X^N + 1)`.
//!
//! Uses Harvey's Cooley-Tukey forward / Gentleman-Sande inverse butterflies with
//! precomputed bit-reversed powers of `ψ` (primitive `2N`-th root of unity mod q).
//!
//! 핵심 invariants:
//! - `ψ^N ≡ -1 (mod q)` — verify when building tables.
//! - 결과 array 는 bit-reversed order (실제 사용은 pointwise mul + INTT 후 정상화).
//! - INTT 의 final `1/N` 스칼라 곱은 normalize 단계.
//!
//! # Lazy reduction (REVIEW R-27, 결정 B6)
//!
//! twiddle 마다 Shoup 상수 `w' = ⌊w·2^64/q⌋` 를 저장하고 butterfly 는 나눗셈·분기 없이:
//! - forward (CT): 값은 `[0, 4q)` 에 머문다. `X ← X mod 2q` (보정 1 회), `T = W·Y ∈ [0, 2q)` (Shoup lazy),
//!   `X' = X + T`, `Y' = X − T + 2q`. 마지막에 `[0, 4q) → [0, q)`.
//! - inverse (GS): 값은 `[0, 2q)`. `X' = (X + Y) mod 2q`, `Y' = W·(X − Y + 2q) ∈ [0, 2q)`.
//!   마지막 stage 에 `N⁻¹` 을 병합 (`X' = (X + Y)·N⁻¹`, `Y' = (X − Y)·(W·N⁻¹)`, strict Shoup) 해 `[0, q)` 로.
//! - forward 의 최종 `[0, 4q) → [0, q)` 보정도 마지막 stage (t = 1) 에 병합 — 두 방향 모두 별도 pass 없음 (PERF-6).
//!
//! `4q < 2^64` 이 필요 → `Modulus::new` 의 q < 2^62 (R-01). 입력은 `[0, q)`, 출력도 `[0, q)` —
//! 외부 계약은 이전 strict 판과 같다 (bit-exact, 테스트 `lazy_ntt_matches_strict_reference`).


use crate::mod_arith::{csub, Modulus};

/// 미리 계산된 NTT 테이블 (한 prime q + 한 N 에 대해).
#[derive(Clone, Debug)]
pub struct NttTables {
    // 아래 field 는 crate 밖에서 바꿀 수 없다 (REF-11): 서로, 그리고 private Shoup 표와 짝이 맞아야 한다.
    // 읽기는 getter ([`Self::n`], [`Self::modulus`], [`Self::psi_powers`], [`Self::psi_inv_powers`], [`Self::n_inv`]).
    /// N — 다항식 차수 (power of 2).
    pub(crate) n: usize,
    /// q — 소수, `q ≡ 1 (mod 2N)` 필수.
    pub(crate) modulus: Modulus,
    /// `psi_powers[i] = ψ^(bit_reverse(i, log2 N))` for i ∈ [0, N). butterfly 는 이 표와 `psi_powers_shoup` 를 짝으로 쓴다.
    pub(crate) psi_powers: Vec<u64>,
    /// `psi_inv_powers[i] = ψ^{-1 * bit_reverse(i, log2 N)}` for i ∈ [0, N).
    pub(crate) psi_inv_powers: Vec<u64>,
    /// `N^{-1} mod q` (INTT 후 final 스케일).
    pub(crate) n_inv: u64,
    /// `psi_powers` 의 Shoup 상수.
    psi_powers_shoup: Vec<u64>,
    /// `psi_inv_powers` 의 Shoup 상수.
    psi_inv_powers_shoup: Vec<u64>,
    /// `n_inv` 의 Shoup 상수.
    n_inv_shoup: u64,
    /// `psi_inv_powers[1] · N⁻¹` — inverse 의 마지막 stage 에 `N⁻¹` 을 병합하기 위한 twiddle.
    last_inv_w: u64,
    /// `last_inv_w` 의 Shoup 상수.
    last_inv_w_shoup: u64,
}

impl NttTables {
    /// Build tables for `(n, q, psi)`. ψ 는 primitive 2N-th root 검증.
    pub fn build(n: usize, q: u64, psi: u64) -> Self {
        assert!(n.is_power_of_two(), "N must be power of 2");
        assert!(n >= 2, "N must be ≥ 2");
        // q 소수 + 2N | q−1 이어야 ψ^N ≡ −1 검사가 "primitive 2N-th root" 를 보장 (REVIEW R-02).
        assert!(crate::primes::is_prime_u64(q), "NTT modulus q = {q} is not prime");
        assert_eq!((q - 1) % (2 * n as u64), 0, "q = {q}: 2N = {} must divide q − 1", 2 * n);
        let m = Modulus::new(q);
        // ψ^N ≡ -1 (mod q) 검증.
        assert_eq!(
            m.pow(psi, n as u64),
            q - 1,
            "ψ^N must equal -1 mod q (i.e. ψ is primitive 2N-th root)"
        );
        let log_n = n.trailing_zeros() as usize;
        let psi_inv = m.inv(psi);

        // `table[i] = ψ^{br(i)}` ⇔ `table[br(e)] = ψ^e` (bit-reversal 은 involution) — 지수 e 오름차순의
        // running product 를 bit-reversed 위치에 쓴다. 항목마다 `pow` (O(log q) 곱) 를 하던 이전 판과 같은
        // 표, 곱셈은 항목당 1 번 (PERF-9: n = 32768 에서 prime 당 ~9.4 ms → ~1 ms).
        let psi = psi % q;
        let mut psi_powers = vec![0u64; n];
        let mut psi_inv_powers = vec![0u64; n];
        let (mut cur, mut cur_inv) = (1u64, 1u64);
        for e in 0..n {
            let br = bit_reverse(e as u32, log_n) as usize;
            psi_powers[br] = cur;
            psi_inv_powers[br] = cur_inv;
            cur = m.mul(cur, psi);
            cur_inv = m.mul(cur_inv, psi_inv);
        }

        let n_inv = m.inv(n as u64);
        let psi_powers_shoup = psi_powers.iter().map(|&w| m.shoup(w)).collect();
        let psi_inv_powers_shoup = psi_inv_powers.iter().map(|&w| m.shoup(w)).collect();
        let n_inv_shoup = m.shoup(n_inv);
        let last_inv_w = m.mul(psi_inv_powers[1], n_inv);
        let last_inv_w_shoup = m.shoup(last_inv_w);
        Self {
            n,
            modulus: m,
            psi_powers,
            psi_inv_powers,
            n_inv,
            psi_powers_shoup,
            psi_inv_powers_shoup,
            n_inv_shoup,
            last_inv_w,
            last_inv_w_shoup,
        }
    }

    /// N — 다항식 차수 (power of 2).
    #[inline]
    pub fn n(&self) -> usize {
        self.n
    }

    /// 이 표의 modulus (`q` 소수, `q ≡ 1 (mod 2N)`).
    #[inline]
    pub fn modulus(&self) -> &Modulus {
        &self.modulus
    }

    /// `psi_powers()[i] = ψ^(bit_reverse(i, log2 N))`, 길이 N.
    #[inline]
    pub fn psi_powers(&self) -> &[u64] {
        &self.psi_powers
    }

    /// `psi_inv_powers()[i] = ψ^(−bit_reverse(i, log2 N))`, 길이 N.
    #[inline]
    pub fn psi_inv_powers(&self) -> &[u64] {
        &self.psi_inv_powers
    }

    /// `N⁻¹ mod q`.
    #[inline]
    pub fn n_inv(&self) -> u64 {
        self.n_inv
    }
}

/// Forward NTT (Cooley-Tukey, in-place, output in bit-reversed order). 입력·출력 ∈ [0, q).
///
/// stage 별 twiddle 은 `psi_powers[len..2·len]` 의 연속 구간 — block (`chunks_exact_mut`) 과 zip 해서 인덱스
/// 계산·경계 검사를 없앤다. block 폭 4 (t = 2) / 2 (t = 1) 는 안쪽 loop 없이 펼친 전용 loop 이고, 마지막
/// stage (t = 1) 가 최종 `[0, 4q) → [0, q)` 보정까지 한다 (별도 pass 없음). 보정은 모두 [`ct_mask`]
/// (`csub`) — 값 의존 분기 없음.
///
/// [`ct_mask`]: crate::mod_arith::ct_mask
pub fn ntt_forward(a: &mut [u64], tab: &NttTables) {
    assert_eq!(a.len(), tab.n);
    let q = tab.modulus.q;
    debug_assert!(a.iter().all(|&x| x < q), "ntt_forward input must be reduced");
    let two_q = 2 * q;
    let m = &tab.modulus;

    let mut t = tab.n / 2;
    let mut len = 1;
    while t >= 1 {
        let tw = tab.psi_powers[len..2 * len].iter().zip(&tab.psi_powers_shoup[len..2 * len]);
        if t == 1 {
            // 마지막 stage + 최종 보정.
            for (c, (&w, &w_shoup)) in a.chunks_exact_mut(2).zip(tw) {
                let u = csub(c[0], two_q); // [0, 4q) → [0, 2q)
                let v = m.mul_shoup_lazy(c[1], w, w_shoup); // [0, 2q)
                c[0] = csub(csub(u + v, two_q), q);
                c[1] = csub(csub(u + two_q - v, two_q), q);
            }
        } else if t == 2 {
            for (c, (&w, &w_shoup)) in a.chunks_exact_mut(4).zip(tw) {
                let u0 = csub(c[0], two_q);
                let v0 = m.mul_shoup_lazy(c[2], w, w_shoup);
                let u1 = csub(c[1], two_q);
                let v1 = m.mul_shoup_lazy(c[3], w, w_shoup);
                c[0] = u0 + v0;
                c[2] = u0 + two_q - v0;
                c[1] = u1 + v1;
                c[3] = u1 + two_q - v1;
            }
        } else {
            for (blk, (&w, &w_shoup)) in a.chunks_exact_mut(2 * t).zip(tw) {
                let (lo, hi) = blk.split_at_mut(t);
                for (x, y) in lo.iter_mut().zip(hi.iter_mut()) {
                    let u = csub(*x, two_q); // [0, 4q) → [0, 2q)
                    let v = m.mul_shoup_lazy(*y, w, w_shoup); // [0, 2q)
                    *x = u + v; // [0, 4q)
                    *y = u + two_q - v; // (0, 4q)
                }
            }
        }
        len *= 2;
        t /= 2;
    }
}

/// Inverse NTT (Gentleman-Sande, in-place, output in natural order, `N⁻¹` 포함). 입력·출력 ∈ [0, q).
///
/// 구조는 [`ntt_forward`] 와 같다 (zip, t = 1 / t = 2 전용 loop). **마지막 stage (len = 1) 에 `N⁻¹` 을 병합**:
/// `x' = (u + v)·N⁻¹`, `y' = (u − v)·(w·N⁻¹)` — `w·N⁻¹` 과 그 Shoup 상수는 테이블에 미리 계산. 별도의
/// 정규화 pass 가 없어진다. Shoup 곱은 임의의 u64 입력 (`u + v < 4q`) 에 정확하므로 결과는 이전과 bit-exact.
pub fn ntt_inverse(a: &mut [u64], tab: &NttTables) {
    assert_eq!(a.len(), tab.n);
    let q = tab.modulus.q;
    debug_assert!(a.iter().all(|&x| x < q), "ntt_inverse input must be reduced");
    let two_q = 2 * q;
    let m = &tab.modulus;

    let mut t = 1;
    let mut len = tab.n / 2;
    while len >= 1 {
        let tw = tab.psi_inv_powers[len..2 * len].iter().zip(&tab.psi_inv_powers_shoup[len..2 * len]);
        if len == 1 {
            // 마지막 stage + N⁻¹ → [0, q). (N = 2 이면 t = 1 이기도 하므로 이 분기가 먼저.)
            let (lo, hi) = a.split_at_mut(t);
            for (x, y) in lo.iter_mut().zip(hi.iter_mut()) {
                let (u, v) = (*x, *y); // [0, 2q)
                *x = m.mul_shoup(u + v, tab.n_inv, tab.n_inv_shoup);
                *y = m.mul_shoup(u + two_q - v, tab.last_inv_w, tab.last_inv_w_shoup);
            }
        } else if t == 1 {
            for (c, (&w, &w_shoup)) in a.chunks_exact_mut(2).zip(tw) {
                let (u, v) = (c[0], c[1]);
                c[0] = csub(u + v, two_q);
                c[1] = m.mul_shoup_lazy(u + two_q - v, w, w_shoup);
            }
        } else if t == 2 {
            for (c, (&w, &w_shoup)) in a.chunks_exact_mut(4).zip(tw) {
                let (u0, v0, u1, v1) = (c[0], c[2], c[1], c[3]);
                c[0] = csub(u0 + v0, two_q);
                c[2] = m.mul_shoup_lazy(u0 + two_q - v0, w, w_shoup);
                c[1] = csub(u1 + v1, two_q);
                c[3] = m.mul_shoup_lazy(u1 + two_q - v1, w, w_shoup);
            }
        } else {
            for (blk, (&w, &w_shoup)) in a.chunks_exact_mut(2 * t).zip(tw) {
                let (lo, hi) = blk.split_at_mut(t);
                for (x, y) in lo.iter_mut().zip(hi.iter_mut()) {
                    let (u, v) = (*x, *y); // [0, 2q)
                    *x = csub(u + v, two_q);
                    *y = m.mul_shoup_lazy(u + two_q - v, w, w_shoup);
                }
            }
        }
        t *= 2;
        len /= 2;
    }
}

/// `bit_reverse(x, log_n)` — log_n 비트 reversal (`log_n ≤ 32`, `x < 2^log_n`).
#[inline]
fn bit_reverse(x: u32, log_n: usize) -> u32 {
    // log_n = 0 이면 shift 가 32 → checked_shr 로 0.
    x.reverse_bits().checked_shr(32 - log_n as u32).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poly::Poly;
    use cross_test_harness::Lcg64;
    use crate::primes::{find_primitive_2n_root, TOY_N4_PSI, TOY_N4_Q};

    /// The transforms assume inputs in `[0, q)`; larger inputs give out-of-range output without any
    /// error (forward: beyond `4q`). Debug builds check the precondition.
    #[cfg(debug_assertions)]
    #[test]
    fn transforms_check_their_input_range_in_debug_builds() {
        let (n, q) = (16usize, 12289u64);
        let tab = NttTables::build(n, q, find_primitive_2n_root(n, q));
        type Transform = fn(&mut [u64], &NttTables);
        let transforms: [(&str, Transform); 2] = [("ntt_forward", ntt_forward), ("ntt_inverse", ntt_inverse)];
        for (name, f) in transforms {
            let mut ok = vec![q - 1; n];
            f(&mut ok, &tab);
            assert!(ok.iter().all(|&x| x < q));
            for bad in [q, 1000 * q + 3, u64::MAX] {
                let r = std::panic::catch_unwind(|| {
                    let mut a = vec![1u64; n];
                    a[n - 1] = bad;
                    f(&mut a, &tab);
                });
                let msg = *r.expect_err("unreduced input must panic in debug").downcast::<&str>().expect("message");
                assert!(msg.contains("input must be reduced"), "{name}({bad}): {msg}");
            }
        }
    }

    /// running-product 로 채운 표가 이전의 항목별 `pow` 구성 (`ψ^{br(i)}`, `ψ^{−br(i)}`) 과 같은지 +
    /// 파생 상수 (Shoup, `N⁻¹`, 마지막 stage twiddle).
    #[test]
    fn tables_match_pow_based_construction() {
        fn bit_reverse_loop(mut x: u32, log_n: usize) -> u32 {
            let mut r = 0u32;
            for _ in 0..log_n {
                r = (r << 1) | (x & 1);
                x >>= 1;
            }
            r
        }
        for log_n in 1..=12usize {
            let n = 1usize << log_n;
            let step = 2 * n as u64;
            for start in [Modulus::MAX_Q - 1, (1u64 << 36) - 1, 1 << 16] {
                let mut q = start / step * step + 1;
                while !crate::primes::is_prime_u64(q) {
                    q -= step;
                }
                let psi = find_primitive_2n_root(n, q);
                let tab = NttTables::build(n, q, psi);
                let m = Modulus::new(q);
                let psi_inv = m.inv(psi);
                for i in 0..n {
                    let br = bit_reverse_loop(i as u32, log_n);
                    assert_eq!(bit_reverse(i as u32, log_n), br);
                    assert_eq!(tab.psi_powers[i], m.pow(psi, br as u64), "n={n} q={q} i={i}");
                    assert_eq!(tab.psi_inv_powers[i], m.pow(psi_inv, br as u64), "n={n} q={q} i={i}");
                    assert_eq!(tab.psi_powers_shoup[i], m.shoup(tab.psi_powers[i]));
                    assert_eq!(tab.psi_inv_powers_shoup[i], m.shoup(tab.psi_inv_powers[i]));
                }
                assert_eq!(m.mul(tab.n_inv, n as u64 % q), 1);
                assert_eq!(tab.last_inv_w, m.mul(m.pow(psi_inv, (n / 2) as u64), tab.n_inv));
                assert_eq!(tab.last_inv_w_shoup, m.shoup(tab.last_inv_w));
            }
        }
        // ψ 를 미정규화 (ψ + q) 로 넘겨도 같은 표.
        let (n, q) = (8usize, 7681u64);
        let psi = find_primitive_2n_root(n, q);
        assert_eq!(NttTables::build(n, q, psi + q).psi_powers, NttTables::build(n, q, psi).psi_powers);
    }

    /// strict inverse (butterfly 마다 `% q`, 끝에 `N⁻¹` 곱) — lazy 판과 bit-exact 비교용.
    fn ntt_inverse_strict(a: &mut [u64], tab: &NttTables) {
        let (q, m) = (tab.modulus.q, &tab.modulus);
        let (mut t, mut len) = (1, tab.n / 2);
        while len >= 1 {
            let mut k = 0;
            for i in 0..len {
                let zeta = tab.psi_inv_powers[len + i];
                for j in k..(k + t) {
                    let (u, v) = (a[j], a[j + t]);
                    a[j] = (u + v) % q;
                    a[j + t] = m.mul((u + q - v) % q, zeta);
                }
                k += 2 * t;
            }
            t *= 2;
            len /= 2;
        }
        for c in a.iter_mut() {
            *c = m.mul(*c, tab.n_inv);
        }
    }

    /// 모든 크기 (전용 loop 가 겹치는 N = 2, 4, 8 포함) 에서 forward / inverse 가 strict reference 와 같은지.
    #[test]
    fn lazy_ntt_matches_strict_reference_all_sizes() {
        for log_n in 1..=11u32 {
            let n = 1usize << log_n;
            let step = 2 * n as u64;
            // 2^62 바로 아래 / 36-bit / 작은 prime.
            let mut qs = Vec::new();
            for start in [Modulus::MAX_Q - 1, (1u64 << 36) - 1, 1 << 16] {
                let mut q = start / step * step + 1;
                while !crate::primes::is_prime_u64(q) {
                    q -= step;
                }
                qs.push(q);
            }
            for q in qs {
                let tab = NttTables::build(n, q, find_primitive_2n_root(n, q));
                let mut lcg = Lcg64::new(q ^ n as u64);
                for case in 0..5 {
                    let orig: Vec<u64> = (0..n)
                        .map(|i| match case {
                            0 => q - 1,
                            1 => 0,
                            2 => if i % 2 == 0 { q - 1 } else { 0 },
                            _ => lcg.below(q),
                        })
                        .collect();
                    let (mut f, mut fs) = (orig.clone(), orig.clone());
                    ntt_forward(&mut f, &tab);
                    ntt_forward_strict(&mut fs, &tab);
                    assert_eq!(f, fs, "forward n={n} q={q} case={case}");
                    // inverse 는 임의의 [0, q) 입력 (orig 자체) 에도 strict 와 같아야 한다.
                    let (mut i1, mut i2) = (orig.clone(), orig.clone());
                    ntt_inverse(&mut i1, &tab);
                    ntt_inverse_strict(&mut i2, &tab);
                    assert_eq!(i1, i2, "inverse n={n} q={q} case={case}");
                    ntt_inverse(&mut f, &tab);
                    assert_eq!(f, orig, "round trip n={n} q={q} case={case}");
                }
            }
        }
    }

    /// 이전 strict 판 (butterfly 마다 `% q`) — lazy 판과 bit-exact 비교용.
    fn ntt_forward_strict(a: &mut [u64], tab: &NttTables) {
        let (q, m) = (tab.modulus.q, &tab.modulus);
        let (mut t, mut len) = (tab.n / 2, 1);
        while t >= 1 {
            let mut k = 0;
            for i in 0..len {
                let zeta = tab.psi_powers[len + i];
                for j in k..(k + t) {
                    let (u, v) = (a[j], m.mul(a[j + t], zeta));
                    a[j] = (u + v) % q;
                    a[j + t] = (u + q - v) % q;
                }
                k += 2 * t;
            }
            len *= 2;
            t /= 2;
        }
    }

    #[test]
    fn lazy_ntt_matches_strict_reference() {
        // 2^62 바로 아래의 NTT-friendly prime 에서 [0, 4q) 범위가 u64 를 넘지 않는지까지 확인.
        let n = 1024usize;
        let step = 2 * n as u64;
        let mut q = (Modulus::MAX_Q - 1) / step * step + 1;
        while !crate::primes::is_prime_u64(q) {
            q -= step;
        }
        for &q in &[q, 0xFFFFEE001u64, 12289] {
            let tab = NttTables::build(n, q, find_primitive_2n_root(n, q));
            let mut lcg = Lcg64::new(q);
            for case in 0..4 {
                let orig: Vec<u64> = (0..n)
                    .map(|i| match case {
                        0 => q - 1, // 최댓값만
                        1 => if i % 2 == 0 { q - 1 } else { 0 },
                        _ => lcg.next_u64() % q,
                    })
                    .collect();
                let (mut lazy, mut strict) = (orig.clone(), orig.clone());
                ntt_forward(&mut lazy, &tab);
                ntt_forward_strict(&mut strict, &tab);
                assert_eq!(lazy, strict, "forward q={q} case={case}");
                assert!(lazy.iter().all(|&c| c < q));
                ntt_inverse(&mut lazy, &tab);
                assert_eq!(lazy, orig, "round trip q={q} case={case}");
            }
        }
    }

    fn toy_tables() -> NttTables {
        NttTables::build(4, TOY_N4_Q, TOY_N4_PSI)
    }

    #[test]
    fn build_verifies_primitive_2n_root() {
        let tab = toy_tables();
        assert_eq!(tab.n(), 4);
        assert_eq!(tab.modulus().q(), TOY_N4_Q);
        assert_eq!(tab.psi_powers().len(), 4);
        // getter 는 field 와 같은 데이터를 본다 (field 는 곧 private — REF-11).
        let m = *tab.modulus();
        assert_eq!(tab.psi_powers()[0], 1);
        assert_eq!(tab.psi_powers()[1], m.pow(TOY_N4_PSI, 2), "index 1 = bit_reverse(1, 2) = 2");
        for (&w, &w_inv) in tab.psi_powers().iter().zip(tab.psi_inv_powers()) {
            assert_eq!(m.mul(w, w_inv), 1);
        }
        assert_eq!(m.mul(tab.n_inv(), 4), 1);
    }

    #[test]
    #[should_panic(expected = "is not prime")]
    fn build_rejects_composite_modulus() {
        // 697 = 17·41 ≡ 1 (mod 8), ψ = 161 은 ψ^4 ≡ −1 을 만족 — 이전엔 통과 후 round-trip 이 틀렸음.
        let _ = NttTables::build(4, 697, 161);
    }

    #[test]
    #[should_panic(expected = "primitive 2N-th root")]
    fn build_rejects_non_primitive_root() {
        // ψ = 1 is not a primitive 2N-th root.
        let _ = NttTables::build(4, TOY_N4_Q, 1);
    }

    #[test]
    fn forward_then_inverse_round_trip() {
        let tab = toy_tables();
        let original = vec![1u64, 2, 3, 4];
        let mut a = original.clone();
        ntt_forward(&mut a, &tab);
        ntt_inverse(&mut a, &tab);
        assert_eq!(a, original, "NTT round-trip must restore input");
    }

    #[test]
    fn round_trip_random_seeds() {
        let tab = toy_tables();
        let mut lcg = Lcg64::new(0x12345678);
        for _ in 0..100 {
            let mut original = vec![0u64; 4];
            for c in original.iter_mut() {
                *c = (lcg.next_u64() >> 17) % TOY_N4_Q;
            }
            let mut a = original.clone();
            ntt_forward(&mut a, &tab);
            ntt_inverse(&mut a, &tab);
            assert_eq!(a, original);
        }
    }

    #[test]
    fn ntt_mul_matches_schoolbook_toy() {
        let tab = toy_tables();
        let m = Modulus::new(TOY_N4_Q);
        // 여러 ad-hoc pair 에 대해 cross-check.
        let cases: &[(Vec<u64>, Vec<u64>)] = &[
            (vec![1, 2, 3, 4], vec![5, 6, 7, 8]),
            (vec![1, 1, 0, 0], vec![1, TOY_N4_Q - 1, 0, 0]), // (1+X)(1-X)
            (vec![0, 1, 0, 0], vec![0, 0, 0, 1]),             // X * X³ = -1
            (vec![0, 0, 1, 0], vec![0, 0, 1, 0]),             // X² * X² = -1
            (vec![7680, 7680, 7680, 7680], vec![1, 1, 1, 1]),
        ];

        for (a_coeffs, b_coeffs) in cases {
            let expected = Poly::from_coeffs(a_coeffs.clone())
                .mul_schoolbook(&Poly::from_coeffs(b_coeffs.clone()), &m);

            let mut a = a_coeffs.clone();
            let mut b = b_coeffs.clone();
            ntt_forward(&mut a, &tab);
            ntt_forward(&mut b, &tab);
            // Pointwise.
            for i in 0..4 {
                a[i] = m.mul(a[i], b[i]);
            }
            ntt_inverse(&mut a, &tab);

            assert_eq!(
                a, expected.coeffs,
                "NTT mul != schoolbook for {:?} * {:?}",
                a_coeffs, b_coeffs
            );
        }
    }

    #[test]
    fn ntt_mul_matches_schoolbook_random_seeds() {
        let tab = toy_tables();
        let m = Modulus::new(TOY_N4_Q);
        let mut lcg = Lcg64::new(0xDEAD_BEEF_CAFE);
        for _ in 0..200 {
            let mut a_coeffs = vec![0u64; 4];
            let mut b_coeffs = vec![0u64; 4];
            for c in a_coeffs.iter_mut() {
                *c = (lcg.next_u64() >> 17) % TOY_N4_Q;
            }
            for c in b_coeffs.iter_mut() {
                *c = (lcg.next_u64() >> 17) % TOY_N4_Q;
            }

            let expected = Poly::from_coeffs(a_coeffs.clone())
                .mul_schoolbook(&Poly::from_coeffs(b_coeffs.clone()), &m);

            let mut a = a_coeffs.clone();
            let mut b = b_coeffs.clone();
            ntt_forward(&mut a, &tab);
            ntt_forward(&mut b, &tab);
            for i in 0..4 {
                a[i] = m.mul(a[i], b[i]);
            }
            ntt_inverse(&mut a, &tab);

            assert_eq!(a, expected.coeffs);
        }
    }

    // === Larger N — SEAL-style prime q ≡ 1 (mod 2N) for N=1024 ===

    #[test]
    fn larger_n_round_trip() {
        // n=8, q=17 (17 ≡ 1 mod 16, smallest 8-NTT-friendly prime).
        let n = 8;
        let q = 17u64;
        let psi = find_primitive_2n_root(n, q);
        let tab = NttTables::build(n, q, psi);
        let original = vec![1u64, 2, 3, 4, 5, 6, 7, 8];
        let mut a = original.clone();
        ntt_forward(&mut a, &tab);
        ntt_inverse(&mut a, &tab);
        assert_eq!(a, original);
    }

    #[test]
    fn larger_n_mul_matches_schoolbook() {
        let n = 8;
        let q = 17u64;
        let psi = find_primitive_2n_root(n, q);
        let tab = NttTables::build(n, q, psi);
        let m = Modulus::new(q);

        let a_coeffs = vec![1u64, 2, 3, 4, 5, 6, 7, 8];
        let b_coeffs = vec![8u64, 7, 6, 5, 4, 3, 2, 1];
        let expected = Poly::from_coeffs(a_coeffs.clone())
            .mul_schoolbook(&Poly::from_coeffs(b_coeffs.clone()), &m);

        let mut a = a_coeffs.clone();
        let mut b = b_coeffs.clone();
        ntt_forward(&mut a, &tab);
        ntt_forward(&mut b, &tab);
        for i in 0..n {
            a[i] = m.mul(a[i], b[i]);
        }
        ntt_inverse(&mut a, &tab);
        assert_eq!(a, expected.coeffs);
    }

    // === Production size — SEAL BFVDefault(4096) primes (REVIEW R-16) ===

    /// 음순환 convolution 의 k 번째 계수를 직접 계산 (O(N)): c_k = Σ_{i+j=k} a_i b_j − Σ_{i+j=k+N} a_i b_j.
    fn negacyclic_coeff(a: &[u64], b: &[u64], k: usize, m: &Modulus) -> u64 {
        let n = a.len();
        let mut acc = 0u64;
        for i in 0..n {
            if i <= k {
                acc = m.add(acc, m.mul(a[i], b[k - i]));
            } else {
                acc = m.sub(acc, m.mul(a[i], b[k + n - i]));
            }
        }
        acc
    }

    #[test]
    fn seal_primes_n4096_round_trip_and_mul() {
        use crate::primes::SEAL_N4096_Q_PRIMES;
        let n = 4096;
        for (pi, &q) in SEAL_N4096_Q_PRIMES.iter().enumerate() {
            let tab = NttTables::build(n, q, find_primitive_2n_root(n, q));
            let m = Modulus::new(q);
            let mut lcg = Lcg64::new(0x5EA1_0000 + pi as u64);
            let mut rnd = || lcg.below(q);
            let a: Vec<u64> = (0..n).map(|_| rnd()).collect();
            let b: Vec<u64> = (0..n).map(|_| rnd()).collect();

            let mut x = a.clone();
            ntt_forward(&mut x, &tab);
            ntt_inverse(&mut x, &tab);
            assert_eq!(x, a, "round-trip q={q:#x}");

            let (mut ah, mut bh) = (a.clone(), b.clone());
            ntt_forward(&mut ah, &tab);
            ntt_forward(&mut bh, &tab);
            for i in 0..n {
                ah[i] = m.mul(ah[i], bh[i]);
            }
            ntt_inverse(&mut ah, &tab);
            // 경계 (0, N−1) 와 내부 몇 개 계수를 직접 계산값과 비교 — wrap-around 부호 포함.
            for k in [0, 1, 2047, 2048, 4094, n - 1] {
                assert_eq!(ah[k], negacyclic_coeff(&a, &b, k, &m), "q={q:#x} coeff {k}");
            }
        }
    }

    #[test]
    fn bit_reverse_basics() {
        assert_eq!(bit_reverse(0, 2), 0);
        assert_eq!(bit_reverse(1, 2), 2);
        assert_eq!(bit_reverse(2, 2), 1);
        assert_eq!(bit_reverse(3, 2), 3);
        assert_eq!(bit_reverse(0b101, 3), 0b101);
        assert_eq!(bit_reverse(0b001, 3), 0b100);
    }
}
