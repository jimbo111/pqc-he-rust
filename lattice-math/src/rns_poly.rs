//! Multi-prime polynomial in residue number system.
//!
//! `RnsPoly` 는 각 prime q_i 에 대한 polynomial residue 를 저장: `residues[i][j]` = poly coefficient j mod q_i.
//! NTT 변환은 prime 별 독립적으로.
//!
//! HomAdd / pointwise mul 등 trivially RNS (per-prime).
//! Reconstruction to lifted integer requires CRT (제공: u128 for Q < 2^127 — `RnsBasis::q_total` 이 `Some` 일 때만).

use zeroize::Zeroize;

use crate::ntt::{ntt_forward, ntt_inverse, NttTables};
use crate::rns::RnsBasis;

/// 다항식 in `R_Q = Z_Q[X]/(X^N+1)` represented in RNS form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RnsPoly {
    /// `residues[i][j]` = poly coefficient j mod prime i.
    pub residues: Vec<Vec<u64>>,
}

impl RnsPoly {
    /// All-zero RnsPoly. `n` = polynomial degree, `k` = number of RNS primes.
    pub fn zero(n: usize, k: usize) -> Self {
        Self { residues: vec![vec![0u64; n]; k] }
    }

    /// Polynomial degree N (0 when there are no residue rows).
    pub fn n(&self) -> usize {
        self.residues.first().map_or(0, Vec::len)
    }

    /// Number of RNS primes k.
    pub fn k(&self) -> usize {
        self.residues.len()
    }

    /// k 개 prime 의 residue 벡터 전체 (`residues[i][j]` = 계수 j mod prime i) 로부터 생성.
    ///
    /// 호출자가 보장할 것: 모든 벡터의 길이가 같고 (N), `residues[i][j] < basis.primes[i]`.
    pub fn from_residues(residues: Vec<Vec<u64>>) -> Self {
        debug_assert!(residues.windows(2).all(|w| w[0].len() == w[1].len()), "residue vectors must share length N");
        Self { residues }
    }

    /// [`Self::from_residues`] 의 옛 이름. 이름과 달리 "단일 prime 다항식" 이 아니라 k 개 residue 벡터 전체를 받는다.
    #[deprecated(note = "misleading name — use `RnsPoly::from_residues` (same behaviour)")]
    pub fn from_single_prime(coeffs_per_prime: Vec<Vec<u64>>) -> Self {
        Self::from_residues(coeffs_per_prime)
    }

    /// Lift each coefficient from RNS to u128 via exact CRT. **Q < 2^127 전용** (`basis.q_total` 이 `Some`).
    /// Output length = N, each value ∈ [0, Q).
    ///
    /// **테스트 reference 전용** — 문서에서 숨긴다 (variable-time u128 `%`, 큰 Q 에서 panic). `bfv` 의 lifted
    /// reference 테스트가 쓰므로 feature 로 가리지는 않는다.
    #[doc(hidden)]
    pub fn to_lifted_u128(&self, basis: &RnsBasis) -> Vec<u128> {
        let n = self.n();
        assert_eq!(self.k(), basis.primes.len());
        (0..n)
            .map(|j| {
                let residues: Vec<u64> = (0..self.k()).map(|i| self.residues[i][j]).collect();
                basis.from_rns_u128(&residues)
            })
            .collect()
    }

    /// Construct RnsPoly from lifted u128 coefficients (each ∈ [0, Q)).
    ///
    /// **테스트 reference 전용** — 문서에서 숨긴다 ([`Self::to_lifted_u128`] 의 짝).
    #[doc(hidden)]
    pub fn from_lifted_u128(lifted: &[u128], basis: &RnsBasis) -> Self {
        let n = lifted.len();
        let k = basis.primes.len();
        let mut residues = vec![vec![0u64; n]; k];
        for (j, &x) in lifted.iter().enumerate() {
            for (i, &p) in basis.primes.iter().enumerate() {
                residues[i][j] = (x % p as u128) as u64;
            }
        }
        Self { residues }
    }

    /// `self += other` (per-prime pointwise).
    pub fn add_assign(&mut self, other: &Self, basis: &RnsBasis) {
        assert_eq!(self.k(), basis.primes.len());
        assert_eq!(self.k(), other.k());
        assert_eq!(self.n(), other.n());
        for ((xs, ys), m) in self.residues.iter_mut().zip(&other.residues).zip(&basis.moduli) {
            // zip 은 짧은 쪽에서 멈추므로 행 길이도 확인 (조용한 truncation 방지).
            assert_eq!(xs.len(), ys.len());
            for (x, &y) in xs.iter_mut().zip(ys) {
                *x = m.add(*x, y);
            }
        }
    }

    /// `self -= other`. 길이 (k, N) 가 다르면 panic — 이전엔 더 긴 `other` 가 조용히 잘렸다 (REVIEW REF-11).
    pub fn sub_assign(&mut self, other: &Self, basis: &RnsBasis) {
        assert_eq!(self.k(), basis.primes.len());
        assert_eq!(self.k(), other.k());
        assert_eq!(self.n(), other.n());
        for ((xs, ys), m) in self.residues.iter_mut().zip(&other.residues).zip(&basis.moduli) {
            // zip 은 짧은 쪽에서 멈추므로 행 길이도 확인 (조용한 truncation 방지).
            assert_eq!(xs.len(), ys.len());
            for (x, &y) in xs.iter_mut().zip(ys) {
                *x = m.sub(*x, y);
            }
        }
    }

    /// Pointwise mul (assumes both already in NTT domain per prime). 길이 (k, N) 가 다르면 panic.
    pub fn pointwise_mul_assign(&mut self, other: &Self, basis: &RnsBasis) {
        assert_eq!(self.k(), basis.primes.len());
        assert_eq!(self.k(), other.k());
        assert_eq!(self.n(), other.n());
        for ((xs, ys), m) in self.residues.iter_mut().zip(&other.residues).zip(&basis.moduli) {
            // zip 은 짧은 쪽에서 멈추므로 행 길이도 확인 (조용한 truncation 방지).
            assert_eq!(xs.len(), ys.len());
            for (x, &y) in xs.iter_mut().zip(ys) {
                *x = m.mul(*x, y);
            }
        }
    }

    /// Negate self per-prime. `k` 가 basis 와 다르면 panic.
    pub fn neg_assign(&mut self, basis: &RnsBasis) {
        assert_eq!(self.k(), basis.primes.len());
        for (xs, m) in self.residues.iter_mut().zip(&basis.moduli) {
            for x in xs.iter_mut() {
                *x = m.neg(*x);
            }
        }
    }

    /// 계수 도메인 사본: NTT 도메인인 `self` 는 그대로 두고 prime 별 INTT 한 새 다항식 (REF-16 —
    /// 곳곳에 있던 `let mut c = p.clone(); c.ntt_inverse_assign(tables);` 의 이름).
    #[must_use = "returns the coefficient-domain copy; `self` is not modified"]
    pub fn to_coeff(&self, tables: &[NttTables]) -> Self {
        let mut out = self.clone();
        out.ntt_inverse_assign(tables);
        out
    }

    /// 계수 도메인인 `self` 를 소비해 NTT 도메인으로 ([`Self::to_coeff`] 의 역방향).
    #[must_use = "returns the NTT-domain polynomial"]
    pub fn into_ntt(mut self, tables: &[NttTables]) -> Self {
        self.ntt_forward_assign(tables);
        self
    }

    /// Forward NTT per prime.
    pub fn ntt_forward_assign(&mut self, tables: &[NttTables]) {
        assert_eq!(self.k(), tables.len());
        for (r, tab) in self.residues.iter_mut().zip(tables) {
            ntt_forward(r, tab);
        }
    }

    /// Inverse NTT per prime.
    pub fn ntt_inverse_assign(&mut self, tables: &[NttTables]) {
        assert_eq!(self.k(), tables.len());
        for (r, tab) in self.residues.iter_mut().zip(tables) {
            ntt_inverse(r, tab);
        }
    }
}

impl Zeroize for RnsPoly {
    fn zeroize(&mut self) {
        for r in &mut self.residues {
            r.zeroize();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cross_test_harness::Lcg64;

    /// A polynomial with no residue rows has degree 0 (it used to index row 0 and panic).
    #[test]
    fn n_of_a_poly_without_rows_is_zero() {
        assert_eq!((RnsPoly::zero(4, 0).k(), RnsPoly::zero(4, 0).n()), (0, 0));
        assert_eq!(RnsPoly::from_residues(vec![]).n(), 0);
        assert_eq!(RnsPoly::zero(4, 2).n(), 4);
    }

    fn small_basis() -> RnsBasis {
        RnsBasis::new(vec![113, 127, 131])
    }

    #[test]
    fn round_trip_via_lifted() {
        let basis = small_basis();
        let lifted: Vec<u128> = vec![0, 1, 100, 1000, 12345, basis.q_total.unwrap() - 1];
        let n = lifted.len();
        let poly = RnsPoly::from_lifted_u128(&lifted, &basis);
        assert_eq!(poly.n(), n);
        assert_eq!(poly.k(), 3);
        let back = poly.to_lifted_u128(&basis);
        assert_eq!(back, lifted);
    }

    #[test]
    fn add_per_prime() {
        let basis = small_basis();
        let a = RnsPoly::from_lifted_u128(&[100u128, 200, 300, 400], &basis);
        let b = RnsPoly::from_lifted_u128(&[1u128, 2, 3, 4], &basis);
        let mut c = a.clone();
        c.add_assign(&b, &basis);
        let lifted = c.to_lifted_u128(&basis);
        assert_eq!(lifted, vec![101u128, 202, 303, 404]);
    }

    /// 회귀 (REF-11): 더 긴 `other` (N 또는 k) 는 조용히 잘리지 않고 panic 해야 한다.
    #[test]
    fn length_mismatch_panics_in_every_binary_op() {
        use std::panic::{catch_unwind, AssertUnwindSafe};
        let basis = small_basis();
        let k = basis.primes.len();
        let short = RnsPoly::zero(4, k);
        let longer_n = RnsPoly::zero(8, k);
        let more_k = RnsPoly::zero(4, k + 1);
        type Op = fn(&mut RnsPoly, &RnsPoly, &RnsBasis);
        let ops: [(&str, Op); 3] = [
            ("add", RnsPoly::add_assign),
            ("sub", RnsPoly::sub_assign),
            ("mul", RnsPoly::pointwise_mul_assign),
        ];
        for (name, op) in ops {
            for other in [&longer_n, &more_k] {
                let mut a = short.clone();
                let r = catch_unwind(AssertUnwindSafe(|| op(&mut a, other, &basis)));
                assert!(r.is_err(), "{name}: longer other must panic, not be truncated");
            }
            // self 가 basis 보다 prime 이 적은 경우도.
            let mut a = RnsPoly::zero(4, k - 1);
            let other = a.clone();
            assert!(catch_unwind(AssertUnwindSafe(|| op(&mut a, &other, &basis))).is_err(), "{name}: k < basis");
        }
        let mut a = RnsPoly::zero(4, k - 1);
        assert!(catch_unwind(AssertUnwindSafe(|| a.neg_assign(&basis))).is_err(), "neg: k < basis");
    }

    /// zip 판 pointwise 연산이 계수별 `Modulus` 연산과 같은지 (무작위 + 경계값).
    #[test]
    fn pointwise_ops_match_scalar_modulus_ops() {
        let basis = RnsBasis::new(vec![0xFFFFEE001, 0xFFFFC4001, 113]);
        let n = 67usize;
        let mut lcg = Lcg64::new(0xD1B5_4A32_D192_ED03);
        let mut rnd = |q: u64, j: usize| match j {
            0 => 0,
            1 => q - 1,
            _ => lcg.below(q),
        };
        let a = RnsPoly::from_residues(basis.primes.iter().map(|&q| (0..n).map(|j| rnd(q, j)).collect()).collect());
        let b = RnsPoly::from_residues(basis.primes.iter().map(|&q| (0..n).map(|j| rnd(q, j % 5)).collect()).collect());
        let (mut add, mut sub, mut mul, mut neg) = (a.clone(), a.clone(), a.clone(), a.clone());
        add.add_assign(&b, &basis);
        sub.sub_assign(&b, &basis);
        mul.pointwise_mul_assign(&b, &basis);
        neg.neg_assign(&basis);
        for (i, &q) in basis.primes.iter().enumerate() {
            for j in 0..n {
                let (x, y) = (a.residues[i][j] as u128, b.residues[i][j] as u128);
                let q = q as u128;
                assert_eq!(add.residues[i][j] as u128, (x + y) % q);
                assert_eq!(sub.residues[i][j] as u128, (x + q - y) % q);
                assert_eq!(mul.residues[i][j] as u128, x * y % q);
                assert_eq!(neg.residues[i][j] as u128, (q - x) % q);
            }
        }
        // 행 길이가 어긋난 (ragged) other 도 panic.
        let mut ragged = b.clone();
        ragged.residues[2].push(0);
        let mut c = a.clone();
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| c.add_assign(&ragged, &basis))).is_err());
    }

    #[test]
    #[allow(deprecated)] // alias 가 여전히 같은 값을 내는지 확인하는 테스트
    fn from_residues_and_legacy_alias_agree() {
        let r = vec![vec![1u64, 2], vec![3, 4], vec![5, 6]];
        assert_eq!(RnsPoly::from_residues(r.clone()), RnsPoly::from_single_prime(r.clone()));
        assert_eq!(RnsPoly::from_residues(r.clone()).residues, r);
    }

    #[test]
    fn sub_with_underflow() {
        let basis = small_basis();
        let a = RnsPoly::from_lifted_u128(&[5u128, 10], &basis);
        let b = RnsPoly::from_lifted_u128(&[10u128, 5], &basis);
        let mut c = a.clone();
        c.sub_assign(&b, &basis);
        let lifted = c.to_lifted_u128(&basis);
        // 5-10 mod Q = Q-5
        assert_eq!(lifted[0], basis.q_total.unwrap() - 5);
        assert_eq!(lifted[1], 5);
    }
}
