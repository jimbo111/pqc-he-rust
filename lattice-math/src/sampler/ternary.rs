//! Ternary `{-1, 0, 1}` sampling with exact hamming weight `h` (Fisher-Yates).
//!
//! ⚠️ Variable-time in `h`. For long-lived keys (offline keygen) acceptable.
//! Returns coefficients in `[0, q)`: `-1 → q-1`.

use alloc::vec;
use alloc::vec::Vec;
use rand_core::RngCore;

extern crate alloc;

/// Ternary `s ∈ {-1, 0, +1}^N` with exactly `h` non-zero positions. Returned in mod-q form.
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
