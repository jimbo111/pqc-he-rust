//! CRT batching encoder — pack `N` plaintext slots (each ∈ Z_t) into a single ciphertext.
//!
//! Requires `t` prime, `t ≡ 1 (mod 2N)`. Then `R_t = Z_t[X]/(X^N + 1) ≅ Z_t^N` (CRT).
//!
//! 두 가지 slot 배치:
//! - [`BatchEncoder::encode`] / [`BatchEncoder::decode`]: raw — `encode(slots) = INTT_t(slots)` (slot i = NTT 출력
//!   위치 i, bit-reversed 평가점 순서).
//! - [`BatchEncoder::encode_matrix`] / [`BatchEncoder::decode_matrix`]: **SEAL `BatchEncoder` 와 같은 배치**
//!   (2 × N/2 행렬). slot `i` (행 0) 는 평가점 `ψ^{3^i}`, slot `N/2 + i` (행 1) 는 `ψ^{−3^i}` — 생성원 3 의
//!   거듭제곱 순서라 Galois 자기동형 `X → X^3` 이 각 행을 한 칸 회전시킨다 (SEAL 의 `rotate_rows`).
//!   2026-11-10 SEAL 4.3.2 cross-check 에서 raw 배치가 SEAL 과 다른 permutation 임을 확인하고 추가 —
//!   `encode_matrix` 는 SEAL 과 **계수 단위로 같다** (`bfv/tests/cross_check_seal.rs` 시나리오 5).
//!
//! 두 encoding 모두 같은 CRT 분해라 slot 별 덧셈·곱셈은 어느 배치든 성립한다.

use alloc::vec::Vec;
use lattice_math::ntt::{ntt_forward, ntt_inverse, NttTables};

extern crate alloc;

/// Batching encoder over Z_t.
#[derive(Clone, Debug)]
pub struct BatchEncoder {
    /// Polynomial degree N.
    pub n: usize,
    /// Plaintext modulus t (prime, t ≡ 1 mod 2N).
    pub t: u64,
    /// NTT tables over Z_t.
    pub tables: NttTables,
    /// SEAL 행렬 배치: `matrix_index[i]` = slot i 가 놓이는 NTT 출력 위치.
    matrix_index: Vec<usize>,
}

/// `x` 의 하위 `bits` bit 를 뒤집는다.
fn reverse_bits(x: usize, bits: u32) -> usize {
    if bits == 0 { 0 } else { x.reverse_bits() >> (usize::BITS - bits) }
}

/// SEAL `BatchEncoder::populate_matrix_reps_index_map` 과 같은 표. 우리 NTT 출력 위치 j (bit-reversed) 는
/// 평가점 `ψ^{2·br(j)+1}` 이므로, slot 의 평가점 지수 e = 3^i (또는 −3^i) mod 2N 을 위치 br((e−1)/2) 로 보낸다.
fn matrix_index_map(n: usize) -> Vec<usize> {
    let log_n = n.trailing_zeros();
    let m = 2 * n;
    let row = n / 2;
    let mut map = vec![0usize; n];
    let mut pos = 1usize;
    for i in 0..row {
        map[i] = reverse_bits((pos - 1) >> 1, log_n);
        map[row + i] = reverse_bits((m - pos - 1) >> 1, log_n);
        pos = (pos * 3) & (m - 1);
    }
    map
}

impl BatchEncoder {
    /// Build encoder. Requires `t` prime + `t ≡ 1 (mod 2n)` + `psi_t` primitive 2n-th root mod t.
    pub fn new(n: usize, t: u64, psi_t: u64) -> Self {
        assert_eq!((t - 1) % (2 * n as u64), 0, "t-1 must be divisible by 2n for batching");
        let tables = NttTables::build(n, t, psi_t);
        Self { n, t, tables, matrix_index: matrix_index_map(n) }
    }

    /// SEAL 배치 encode (2 × N/2 행렬, 행 0 = slot 0..N/2, 행 1 = N/2..N). ψ_t 는 최소 primitive root
    /// (`find_primitive_2n_root` — SEAL 과 같은 선택) 여야 SEAL 과 계수 단위로 같다.
    pub fn encode_matrix(&self, slots: &[u64]) -> Vec<u64> {
        assert_eq!(slots.len(), self.n);
        let mut ntt_order = vec![0u64; self.n];
        for (i, &v) in slots.iter().enumerate() {
            assert!(v < self.t, "slot value {v} ≥ t={}", self.t);
            ntt_order[self.matrix_index[i]] = v;
        }
        ntt_inverse(&mut ntt_order, &self.tables);
        ntt_order
    }

    /// [`Self::encode_matrix`] 의 역.
    pub fn decode_matrix(&self, poly: &[u64]) -> Vec<u64> {
        let ntt_order = self.decode(poly);
        self.matrix_index.iter().map(|&j| ntt_order[j]).collect()
    }

    /// Encode `n` slot values → plaintext polynomial (coefficient domain, each ∈ [0, t)).
    pub fn encode(&self, slots: &[u64]) -> Vec<u64> {
        assert_eq!(slots.len(), self.n);
        for &s in slots {
            assert!(s < self.t, "slot value {} ≥ t={}", s, self.t);
        }
        // INTT_t(slots) — interpret slots as NTT-domain, recover coeff-domain poly.
        let mut tmp = slots.to_vec();
        ntt_inverse(&mut tmp, &self.tables);
        tmp
    }

    /// Decode plaintext polynomial → slot vector.
    pub fn decode(&self, poly: &[u64]) -> Vec<u64> {
        assert_eq!(poly.len(), self.n);
        let mut tmp = poly.to_vec();
        ntt_forward(&mut tmp, &self.tables);
        tmp
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decrypt::decrypt;
    use crate::encrypt::encrypt;
    use crate::keygen::keygen;
    use crate::ops::hom_mul;
    use crate::params::BfvParams;
    use crate::relin::{keygen_relin, relinearize};
    use lattice_math::mod_arith::Modulus;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn n4_t17_encoder() -> BatchEncoder {
        // n=4, t=17 (17 ≡ 1 mod 8). ψ_t = 9 (primitive 8-th root mod 17).
        BatchEncoder::new(4, 17, 9)
    }

    #[test]
    fn encode_decode_round_trip() {
        let enc = n4_t17_encoder();
        let cases: &[Vec<u64>] = &[
            vec![0, 0, 0, 0],
            vec![1, 0, 0, 0],
            vec![1, 2, 3, 4],
            vec![16, 15, 14, 13],
            vec![5, 10, 15, 7],
        ];
        for s in cases {
            let p = enc.encode(s);
            let s_dec = enc.decode(&p);
            assert_eq!(&s_dec, s, "round-trip failed for {:?}", s);
        }
    }

    #[test]
    fn encode_decode_random() {
        let enc = n4_t17_encoder();
        let mut seed = 0xCAFEu64;
        for _ in 0..50 {
            let mut s = vec![0u64; 4];
            for c in s.iter_mut() {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *c = (seed >> 17) % 17;
            }
            let p = enc.encode(&s);
            let s_dec = enc.decode(&p);
            assert_eq!(s_dec, s);
        }
    }

    /// SIMD multiplication: pointwise slot mul corresponds to polynomial mul.
    #[test]
    fn batched_hom_mul_simd_n4() {
        // BFV n=4 with batched t=17. Need larger q for noise budget — q=65537 (Fermat prime).
        // 65537 ≡ 1 mod 8 ✓. gcd(17, 65537) = 1 ✓.
        let q = 65537u64;
        let params = BfvParams::new_auto_psi(4, q, 17, crate::SecretDist::UniformTernary, 1);
        let plain_mod = Modulus::new(params.t);
        let encoder = n4_t17_encoder();
        let mut rng = ChaCha20Rng::from_seed([0xAB; 32]);
        let (sk, pk) = keygen(&mut rng, &params);
        let rk = keygen_relin(&mut rng, &params, &sk, 4);

        // 4 slots: (1, 2, 3, 4) × (5, 6, 7, 8) → (5, 12, 21, 32) mod 17 = (5, 12, 4, 15)
        let slots_a = vec![1u64, 2, 3, 4];
        let slots_b = vec![5u64, 6, 7, 8];
        let pa = encoder.encode(&slots_a);
        let pb = encoder.encode(&slots_b);
        let ct_a = encrypt(&mut rng, &params, &pk, &pa);
        let ct_b = encrypt(&mut rng, &params, &pk, &pb);
        let ct_prod = hom_mul(&params, &ct_a, &ct_b);
        let ct_relin = relinearize(&params, &ct_prod, &rk);
        let dec_poly = decrypt(&params, &sk, &ct_relin);
        let slots_dec = encoder.decode(&dec_poly);

        let expected: Vec<u64> = slots_a
            .iter()
            .zip(&slots_b)
            .map(|(a, b)| plain_mod.mul(*a, *b))
            .collect();
        assert_eq!(slots_dec, expected, "SIMD slot mul mismatch");
    }

    #[test]
    fn matrix_layout_round_trips_and_is_a_permutation_of_raw() {
        let t = 65537u64;
        let n = 64usize;
        let enc = BatchEncoder::new(n, t, lattice_math::primes::find_primitive_2n_root(n, t));
        let slots: Vec<u64> = (0..n as u64).map(|i| (i * 7919 + 3) % t).collect();
        let poly = enc.encode_matrix(&slots);
        assert_eq!(enc.decode_matrix(&poly), slots);
        let mut map = matrix_index_map(n);
        map.sort_unstable();
        assert_eq!(map, (0..n).collect::<Vec<_>>(), "index map must be a permutation");
    }

    /// 행렬 배치의 의미: Galois 자기동형 X → X^3 (평문 다항식에 적용) 은 각 행을 왼쪽으로 한 칸 회전.
    #[test]
    fn matrix_layout_rotates_rows_under_x_to_x3() {
        let t = 65537u64;
        let n = 16usize;
        let enc = BatchEncoder::new(n, t, lattice_math::primes::find_primitive_2n_root(n, t));
        let slots: Vec<u64> = (0..n as u64).map(|i| i + 1).collect();
        let poly = enc.encode_matrix(&slots);
        // σ_3: a(X) → a(X^3) mod (X^n + 1, t).
        let mut rotated = vec![0u64; n];
        for (j, &c) in poly.iter().enumerate() {
            let e = (3 * j) % (2 * n);
            if e < n {
                rotated[e] = (rotated[e] + c) % t;
            } else {
                rotated[e - n] = (rotated[e - n] + t - c) % t;
            }
        }
        let got = enc.decode_matrix(&rotated);
        let row = n / 2;
        let want: Vec<u64> = (0..n).map(|i| slots[(i / row) * row + (i % row + 1) % row]).collect();
        assert_eq!(got, want, "X → X^3 must rotate each row by one");
    }
}
