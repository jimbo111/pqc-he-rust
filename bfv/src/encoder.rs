//! CRT batching encoder — pack `N` plaintext slots (each ∈ Z_t) into a single ciphertext.
//!
//! Requires `t` prime, `t ≡ 1 (mod 2N)`. Then `R_t = Z_t[X]/(X^N + 1) ≅ Z_t^N` (CRT).
//!
//! 두 가지 slot 배치:
//! - [`BatchEncoder::try_encode`] / [`BatchEncoder::try_decode`]: raw — `encode(slots) = INTT_t(slots)` (slot i = NTT 출력
//!   위치 i, bit-reversed 평가점 순서).
//! - [`BatchEncoder::try_encode_matrix`] / [`BatchEncoder::try_decode_matrix`]: **SEAL `BatchEncoder` 와 같은 배치**
//!   (2 × N/2 행렬). slot `i` (행 0) 는 평가점 `ψ^{3^i}`, slot `N/2 + i` (행 1) 는 `ψ^{−3^i}` — 생성원 3 의
//!   거듭제곱 순서라 Galois 자기동형 `X → X^3` 이 각 행을 한 칸 회전시킨다 (SEAL 의 `rotate_rows`).
//!   2026-11-10 SEAL 4.3.2 cross-check 에서 raw 배치가 SEAL 과 다른 permutation 임을 확인하고 추가 —
//!   `encode_matrix` 는 SEAL 과 **계수 단위로 같다** (`bfv/tests/cross_check_seal.rs` 시나리오 5).
//!
//! 두 encoding 모두 같은 CRT 분해라 slot 별 덧셈·곱셈은 어느 배치든 성립한다.

use alloc::vec::Vec;
use lattice_math::mod_arith::Modulus;
use lattice_math::ntt::{ntt_forward, ntt_inverse, NttTables};
use lattice_math::primes::is_prime_u64;

use crate::error::{Error, ParamError};

extern crate alloc;

/// Batching encoder over Z_t. 필드는 비공개 (REF-6 — `n` / `t` 만 바꾸면 table 과 어긋난다); 읽기는 getter.
#[derive(Clone, Debug)]
pub struct BatchEncoder {
    /// Polynomial degree N.
    n: usize,
    /// Plaintext modulus t (prime, t ≡ 1 mod 2N).
    t: u64,
    /// NTT tables over Z_t.
    tables: NttTables,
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
    /// Polynomial degree N (= slot 수).
    pub fn n(&self) -> usize {
        self.n
    }

    /// Plaintext modulus t (소수, `t ≡ 1 mod 2N`).
    pub fn t(&self) -> u64 {
        self.t
    }

    /// Z_t 위의 NTT table.
    pub fn ntt_tables(&self) -> &NttTables {
        &self.tables
    }

    /// Build encoder. Requires `t` prime + `t ≡ 1 (mod 2n)` + `psi_t` primitive 2n-th root mod t —
    /// [`Self::try_new`] 가 `Err` 면 그 메시지로 panic.
    #[deprecated(since = "0.2.0", note = "use try_new: returns bfv::ParamError instead of panicking on invalid input")]
    pub fn new(n: usize, t: u64, psi_t: u64) -> Self {
        Self::try_new(n, t, psi_t).unwrap_or_else(|e| panic!("BatchEncoder: {e}"))
    }

    /// 검증 후 생성 (BFV-2 — 이전 `new(n, 0, _)` 는 `t − 1` underflow, 합성수 t 는 `NttTables` assert).
    /// - N 이 2 의 거듭제곱이 아님 → [`ParamError::DegreeNotPowerOfTwo`], N > 2^17 → [`ParamError::DegreeTooLarge`]
    /// - t 가 소수가 아니거나 `[3, 2^62)` 밖 → [`ParamError::BadPlaintextModulus`]
    /// - `2N ∤ t − 1` → [`ParamError::NotNttFriendly`] (batching 불가)
    /// - `psi_t^N ≢ −1 (mod t)` → [`ParamError::NotPrimitiveRoot`]
    pub fn try_new(n: usize, t: u64, psi_t: u64) -> Result<Self, ParamError> {
        if n < 2 || !n.is_power_of_two() {
            return Err(ParamError::DegreeNotPowerOfTwo(n));
        }
        if n > crate::error::MAX_DEGREE {
            return Err(ParamError::DegreeTooLarge(n));
        }
        if !(3..Modulus::MAX_Q).contains(&t) || !is_prime_u64(t) {
            return Err(ParamError::BadPlaintextModulus(t));
        }
        if (t - 1) % (2 * n as u64) != 0 {
            return Err(ParamError::NotNttFriendly { q: t, n });
        }
        if Modulus::new(t).pow(psi_t, n as u64) != t - 1 {
            return Err(ParamError::NotPrimitiveRoot { q: t, psi: psi_t });
        }
        let tables = NttTables::build(n, t, psi_t);
        Ok(Self { n, t, tables, matrix_index: matrix_index_map(n) })
    }

    /// 길이 N 이고 모든 값이 `< t` 인지. The values are plaintext (slots to encode / a decrypted
    /// polynomial), so the scan does not stop at the first bad position — same rule as the plaintext
    /// check in `rns_bfv::encrypt`: one pass over everything, one branch on the result.
    fn check(&self, what: &'static str, values: &[u64]) -> Result<(), Error> {
        if values.len() != self.n {
            return Err(Error::Dimension { what, expected: self.n, got: values.len() });
        }
        if values.iter().fold(false, |bad, &v| bad | (v >= self.t)) {
            return Err(Error::PlaintextRange);
        }
        Ok(())
    }

    /// SEAL 배치 encode (2 × N/2 행렬, 행 0 = slot 0..N/2, 행 1 = N/2..N). ψ_t 는 최소 primitive root
    /// (`find_primitive_2n_root` — SEAL 과 같은 선택) 여야 SEAL 과 계수 단위로 같다.
    ///
    /// slot 수 ≠ N → [`Error::Dimension`], slot 값 ≥ t → [`Error::PlaintextRange`].
    pub fn try_encode_matrix(&self, slots: &[u64]) -> Result<Vec<u64>, Error> {
        self.check("batch slots", slots)?;
        let mut ntt_order = vec![0u64; self.n];
        for (i, &v) in slots.iter().enumerate() {
            ntt_order[self.matrix_index[i]] = v;
        }
        ntt_inverse(&mut ntt_order, &self.tables);
        Ok(ntt_order)
    }

    /// [`Self::try_encode_matrix`] 의 panic 판 — 입력이 틀리면 그 오류 메시지로 panic.
    #[deprecated(since = "0.2.0", note = "use try_encode_matrix: returns bfv::Error instead of panicking on invalid input")]
    pub fn encode_matrix(&self, slots: &[u64]) -> Vec<u64> {
        self.try_encode_matrix(slots).unwrap_or_else(|e| panic!("BatchEncoder::encode_matrix: {e}"))
    }

    /// [`Self::try_encode_matrix`] 의 역. 계수 수 ≠ N → [`Error::Dimension`], 계수 ≥ t → [`Error::PlaintextRange`].
    pub fn try_decode_matrix(&self, poly: &[u64]) -> Result<Vec<u64>, Error> {
        let ntt_order = self.try_decode(poly)?;
        Ok(self.matrix_index.iter().map(|&j| ntt_order[j]).collect())
    }

    /// [`Self::try_decode_matrix`] 의 panic 판.
    #[deprecated(since = "0.2.0", note = "use try_decode_matrix: returns bfv::Error instead of panicking on invalid input")]
    pub fn decode_matrix(&self, poly: &[u64]) -> Vec<u64> {
        self.try_decode_matrix(poly).unwrap_or_else(|e| panic!("BatchEncoder::decode_matrix: {e}"))
    }

    /// Encode `n` slot values → plaintext polynomial (coefficient domain, each ∈ [0, t)).
    ///
    /// slot 수 ≠ N → [`Error::Dimension`], slot 값 ≥ t → [`Error::PlaintextRange`].
    pub fn try_encode(&self, slots: &[u64]) -> Result<Vec<u64>, Error> {
        self.check("batch slots", slots)?;
        // INTT_t(slots) — interpret slots as NTT-domain, recover coeff-domain poly.
        let mut tmp = slots.to_vec();
        ntt_inverse(&mut tmp, &self.tables);
        Ok(tmp)
    }

    /// [`Self::try_encode`] 의 panic 판.
    #[deprecated(since = "0.2.0", note = "use try_encode: returns bfv::Error instead of panicking on invalid input")]
    pub fn encode(&self, slots: &[u64]) -> Vec<u64> {
        self.try_encode(slots).unwrap_or_else(|e| panic!("BatchEncoder::encode: {e}"))
    }

    /// Decode plaintext polynomial → slot vector.
    ///
    /// 계수 수 ≠ N → [`Error::Dimension`], 계수 ≥ t → [`Error::PlaintextRange`] (이전 `decode` 는 범위를 검사하지
    /// 않아 `t` 이상인 계수가 NTT 로 그대로 들어갔다).
    pub fn try_decode(&self, poly: &[u64]) -> Result<Vec<u64>, Error> {
        self.check("plaintext polynomial", poly)?;
        let mut tmp = poly.to_vec();
        ntt_forward(&mut tmp, &self.tables);
        Ok(tmp)
    }

    /// [`Self::try_decode`] 의 panic 판.
    #[deprecated(since = "0.2.0", note = "use try_decode: returns bfv::Error instead of panicking on invalid input")]
    pub fn decode(&self, poly: &[u64]) -> Vec<u64> {
        self.try_decode(poly).unwrap_or_else(|e| panic!("BatchEncoder::decode: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decrypt::try_decrypt;
    use crate::encrypt::try_encrypt;
    use crate::keygen::keygen;
    use crate::ops::try_hom_mul;
    use crate::params::BfvParams;
    use crate::relin::{try_keygen_relin, try_relinearize};
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    /// The range check reports an out-of-range value wherever it sits (first, middle, last, several) —
    /// it scans the whole input instead of stopping at the first hit.
    #[test]
    fn range_check_rejects_a_bad_value_at_any_position() {
        let (n, t) = (8usize, 17u64);
        let enc = BatchEncoder::try_new(n, t, lattice_math::primes::find_primitive_2n_root(n, t)).unwrap();
        let good: Vec<u64> = (0..n as u64).collect();
        assert!(enc.try_encode(&good).is_ok());
        for bad_positions in [&[0usize][..], &[3], &[n - 1], &[0, n - 1], &[1, 2, 5]] {
            let mut v = good.clone();
            for &i in bad_positions {
                v[i] = t + i as u64;
            }
            assert_eq!(enc.try_encode(&v), Err(Error::PlaintextRange), "{bad_positions:?}");
            assert_eq!(enc.try_encode_matrix(&v), Err(Error::PlaintextRange), "{bad_positions:?}");
            assert_eq!(enc.try_decode(&v), Err(Error::PlaintextRange), "{bad_positions:?}");
            assert_eq!(enc.try_decode_matrix(&v), Err(Error::PlaintextRange), "{bad_positions:?}");
        }
    }

    /// BFV-2 회귀: 잘못된 (n, t, ψ) 는 underflow / 하위 assert 대신 `Err`.
    // deprecated panic wrapper 의 동작 (같은 검증 + panic) 을 고정하는 테스트 — 결정 A3.
    #[allow(deprecated)]
    #[test]
    fn try_new_validates_instead_of_panicking() {
        use crate::error::ParamError as E;
        let err = |n, t, psi| BatchEncoder::try_new(n, t, psi).err();
        assert_eq!(err(4, 0, 1), Some(E::BadPlaintextModulus(0)), "t − 1 underflowed before");
        assert_eq!(err(4, 1, 1), Some(E::BadPlaintextModulus(1)));
        assert_eq!(err(4, 25, 2), Some(E::BadPlaintextModulus(25)), "composite t ≡ 1 mod 8");
        assert_eq!(err(4, u64::MAX, 2), Some(E::BadPlaintextModulus(u64::MAX)));
        assert_eq!(err(4, 13, 2), Some(E::NotNttFriendly { q: 13, n: 4 }));
        assert_eq!(err(4, 17, 1), Some(E::NotPrimitiveRoot { q: 17, psi: 1 }));
        assert_eq!(err(4, 17, 4), Some(E::NotPrimitiveRoot { q: 17, psi: 4 }), "4 has order 4, not 8");
        assert_eq!(err(6, 13, 2), Some(E::DegreeNotPowerOfTwo(6)));
        assert_eq!(err(0, 17, 9), Some(E::DegreeNotPowerOfTwo(0)));
        assert_eq!(err(1usize << 63, 17, 9), Some(E::DegreeTooLarge(1usize << 63)));
        assert!(BatchEncoder::try_new(4, 17, 9).is_ok());
        assert!(std::panic::catch_unwind(|| BatchEncoder::new(4, 0, 1)).is_err());
    }

    fn n4_t17_encoder() -> BatchEncoder {
        // n=4, t=17 (17 ≡ 1 mod 8). ψ_t = 9 (primitive 8-th root mod 17).
        BatchEncoder::try_new(4, 17, 9).unwrap()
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
            let p = enc.try_encode(s).unwrap();
            let s_dec = enc.try_decode(&p).unwrap();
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
            let p = enc.try_encode(&s).unwrap();
            let s_dec = enc.try_decode(&p).unwrap();
            assert_eq!(s_dec, s);
        }
    }

    /// SIMD multiplication: pointwise slot mul corresponds to polynomial mul.
    #[test]
    fn batched_hom_mul_simd_n4() {
        // BFV n=4 with batched t=17. Need larger q for noise budget — q=65537 (Fermat prime).
        // 65537 ≡ 1 mod 8 ✓. gcd(17, 65537) = 1 ✓.
        let q = 65537u64;
        let params = BfvParams::try_new_auto_psi(4, q, 17, crate::SecretDist::UniformTernary, 1).unwrap();
        let plain_mod = Modulus::new(params.t());
        let encoder = n4_t17_encoder();
        let mut rng = ChaCha20Rng::from_seed([0xAB; 32]);
        let (sk, pk) = keygen(&mut rng, &params);
        let rk = try_keygen_relin(&mut rng, &params, &sk, 4).unwrap();

        // 4 slots: (1, 2, 3, 4) × (5, 6, 7, 8) → (5, 12, 21, 32) mod 17 = (5, 12, 4, 15)
        let slots_a = vec![1u64, 2, 3, 4];
        let slots_b = vec![5u64, 6, 7, 8];
        let pa = encoder.try_encode(&slots_a).unwrap();
        let pb = encoder.try_encode(&slots_b).unwrap();
        let ct_a = try_encrypt(&mut rng, &params, &pk, &pa).unwrap();
        let ct_b = try_encrypt(&mut rng, &params, &pk, &pb).unwrap();
        let ct_prod = try_hom_mul(&params, &ct_a, &ct_b).unwrap();
        let ct_relin = try_relinearize(&params, &ct_prod, &rk).unwrap();
        let dec_poly = try_decrypt(&params, &sk, &ct_relin).unwrap();
        let slots_dec = encoder.try_decode(&dec_poly).unwrap();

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
        let enc = BatchEncoder::try_new(n, t, lattice_math::primes::find_primitive_2n_root(n, t)).unwrap();
        let slots: Vec<u64> = (0..n as u64).map(|i| (i * 7919 + 3) % t).collect();
        let poly = enc.try_encode_matrix(&slots).unwrap();
        assert_eq!(enc.try_decode_matrix(&poly).unwrap(), slots);
        let mut map = matrix_index_map(n);
        map.sort_unstable();
        assert_eq!(map, (0..n).collect::<Vec<_>>(), "index map must be a permutation");
    }

    /// 행렬 배치의 의미: Galois 자기동형 X → X^3 (평문 다항식에 적용) 은 각 행을 왼쪽으로 한 칸 회전.
    #[test]
    fn matrix_layout_rotates_rows_under_x_to_x3() {
        let t = 65537u64;
        let n = 16usize;
        let enc = BatchEncoder::try_new(n, t, lattice_math::primes::find_primitive_2n_root(n, t)).unwrap();
        let slots: Vec<u64> = (0..n as u64).map(|i| i + 1).collect();
        let poly = enc.try_encode_matrix(&slots).unwrap();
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
        let got = enc.try_decode_matrix(&rotated).unwrap();
        let row = n / 2;
        let want: Vec<u64> = (0..n).map(|i| slots[(i / row) * row + (i % row + 1) % row]).collect();
        assert_eq!(got, want, "X → X^3 must rotate each row by one");
    }
}
