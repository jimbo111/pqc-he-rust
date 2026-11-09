//! Ternary `{-1, 0, 1}` sampling.
//!
//! - [`sample_ternary_uniform_signed`] / [`sample_ternary_uniform`]: 각 계수 독립 균등 {−1, 0, 1}.
//!   HE Standard 보안 표와 SEAL 이 전제하는 분포 (결정 B11 기본값). **constant-time** —
//!   byte 를 뽑아 255 를 버리고 (확률 1/256, 출력과 독립) `mod 3` 후 branchless 매핑.
//! - [`sample_ternary_hw`]: 정확히 h 개만 ±1 인 sparse 벡터 (Fisher-Yates). ⚠️ 위치가 secret
//!   의존 메모리 접근 → variable-time. HE Standard 표가 적용되지 않음. opt-in 전용.

use alloc::vec;
use alloc::vec::Vec;
use rand_core::RngCore;

extern crate alloc;

/// 균등 ternary `s ∈ {−1, 0, +1}^n`, signed. Constant-time (값 의존 분기·인덱스 없음).
pub fn sample_ternary_uniform_signed<R: RngCore>(rng: &mut R, n: usize) -> Vec<i64> {
    let mut out = vec![0i64; n];
    let mut buf = [0u8; 64];
    let mut pos = buf.len();
    for c in out.iter_mut() {
        // 255 거부 → 0..=254 는 3 의 배수 (255 개) → mod 3 이 정확히 균등.
        let byte = loop {
            if pos == buf.len() {
                rng.fill_bytes(&mut buf);
                pos = 0;
            }
            let b = buf[pos];
            pos += 1;
            if b != 255 {
                break b;
            }
        };
        // r ∈ {0,1,2} → {0, 1, −1}: r − 3·(r == 2), branchless.
        let r = (byte % 3) as i64;
        let is_two = ((r ^ 2) - 1) >> 63 & 1; // r == 2 → 1, else 0
        *c = r - 3 * is_two;
    }
    buf.fill(0);
    out
}

/// 균등 ternary, `[0, q)` 표현 (`−1 → q − 1`). Constant-time.
pub fn sample_ternary_uniform<R: RngCore>(rng: &mut R, n: usize, q: u64) -> Vec<u64> {
    let mut signed = sample_ternary_uniform_signed(rng, n);
    let out = signed.iter().map(|&x| crate::sampler::signed_to_mod(x, q)).collect();
    signed.fill(0);
    out
}

/// Ternary `s ∈ {-1, 0, +1}^N` with exactly `h` non-zero positions. Returned in mod-q form.
///
/// ⚠️ variable-time (secret 위치 의존) — opt-in sparse secret 전용.
pub fn sample_ternary_hw<R: RngCore>(rng: &mut R, n: usize, h: usize, q: u64) -> Vec<u64> {
    assert!(h <= n, "hamming weight {} exceeds polynomial degree {}", h, n);
    let mut s = vec![0u64; n];

    // Fisher-Yates shuffle 으로 h 개 위치 선택.
    let mut positions: Vec<usize> = (0..n).collect();
    for i in 0..h {
        let r_byte = rng.next_u32() as usize;
        let pick = i + (r_byte % (n - i));
        positions.swap(i, pick);
    }

    // 첫 h positions 에 ±1 할당 (random sign).
    for i in 0..h {
        let bit = (rng.next_u32() & 1) as u64;
        s[positions[i]] = if bit == 1 { 1 } else { q - 1 };
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn uniform_ternary_values_and_balance() {
        let mut rng = ChaCha20Rng::from_seed([9u8; 32]);
        let s = sample_ternary_uniform_signed(&mut rng, 30_000);
        let count = |v: i64| s.iter().filter(|&&x| x == v).count() as f64;
        assert_eq!(count(-1) + count(0) + count(1), 30_000.0, "only {{-1,0,1}}");
        for v in [-1, 0, 1] {
            // 기대 10_000, σ ≈ 82 → ±5σ.
            assert!((count(v) - 10_000.0).abs() < 410.0, "value {v}: {}", count(v));
        }
        let q = 7681u64;
        let m = sample_ternary_uniform(&mut ChaCha20Rng::from_seed([9u8; 32]), 30_000, q);
        for (x, y) in s.iter().zip(&m) {
            assert_eq!(crate::sampler::signed_to_mod(*x, q), *y);
        }
    }

    #[test]
    fn exact_hamming_weight() {
        let mut rng = ChaCha20Rng::from_seed([0u8; 32]);
        let q = 7681u64;
        for h in [0, 1, 4, 32, 64, 100] {
            let s = sample_ternary_hw(&mut rng, 256, h, q);
            let nonzero = s.iter().filter(|&&v| v != 0).count();
            assert_eq!(nonzero, h, "h={}", h);
        }
    }

    #[test]
    fn only_ternary_values() {
        let mut rng = ChaCha20Rng::from_seed([0u8; 32]);
        let q = 7681u64;
        let s = sample_ternary_hw(&mut rng, 1024, 256, q);
        for &v in &s {
            assert!(v == 0 || v == 1 || v == q - 1, "non-ternary value {}", v);
        }
    }

    #[test]
    fn balanced_signs_approximately() {
        let mut rng = ChaCha20Rng::from_seed([0x55; 32]);
        let q = 7681u64;
        let n = 4096;
        let h = 2000;
        let s = sample_ternary_hw(&mut rng, n, h, q);
        let pos = s.iter().filter(|&&v| v == 1).count();
        let neg = s.iter().filter(|&&v| v == q - 1).count();
        // ~50% 비율 (3σ ≈ 67 deviation 허용)
        assert!((pos as i64 - neg as i64).abs() < 200, "imbalanced: {} vs {}", pos, neg);
    }
}
