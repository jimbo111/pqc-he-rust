//! Polynomial in `R_q = Z_q[X] / (X^N + 1)` — negacyclic ring.
//!
//! Coefficient 표현. NTT 변환 전 raw / 후 NTT-domain 둘 다 같은 타입 (call-site 의식).
//!
//! Phase 2 — schoolbook negacyclic mul. Phase 3 의 NTT 와 cross-check.

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::mod_arith::Modulus;

/// 다항식 ∈ R_q. coeffs.len() = N (degree).
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Poly {
    /// 계수 array, length N. 각 ∈ [0, q).
    pub coeffs: Vec<u64>,
}

impl Poly {
    /// 0 다항식.
    pub fn zero(n: usize) -> Self {
        Self { coeffs: vec![0u64; n] }
    }

    /// 계수 벡터를 그대로 감싼다 (길이 = N). **검사 없음** — 길이가 차수와 맞는지, 각 계수가 `[0, q)` 인지는
    /// 호출자 책임 (이 타입은 `n` / `q` 를 모른다).
    pub fn from_coeffs(coeffs: Vec<u64>) -> Self {
        Self { coeffs }
    }

    /// 다항식 길이 (degree N).
    #[inline]
    pub fn len(&self) -> usize {
        self.coeffs.len()
    }

    /// 계수가 하나도 없는지 (N = 0). 정상 파라미터에선 항상 false.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.coeffs.is_empty()
    }

    /// `self += other` (점별 add mod q).
    pub fn add_assign(&mut self, other: &Self, m: &Modulus) {
        assert_eq!(self.len(), other.len());
        for i in 0..self.coeffs.len() {
            self.coeffs[i] = m.add(self.coeffs[i], other.coeffs[i]);
        }
    }

    /// `self -= other`.
    pub fn sub_assign(&mut self, other: &Self, m: &Modulus) {
        assert_eq!(self.len(), other.len());
        for i in 0..self.coeffs.len() {
            self.coeffs[i] = m.sub(self.coeffs[i], other.coeffs[i]);
        }
    }

    /// 점별 (NTT-domain) 곱셈 → self. 입력 둘 다 NTT 도메인 가정.
    pub fn pointwise_mul_assign(&mut self, other: &Self, m: &Modulus) {
        assert_eq!(self.len(), other.len());
        for i in 0..self.coeffs.len() {
            self.coeffs[i] = m.mul(self.coeffs[i], other.coeffs[i]);
        }
    }

    /// Schoolbook negacyclic multiply: `(a * b) mod (X^N + 1, q)`. O(N²).
    /// Phase 3 NTT 와 cross-check 용 reference.
    #[must_use = "returns the product as a new Poly; `self` is not modified (unlike the `*_assign` methods)"]
    pub fn mul_schoolbook(&self, other: &Self, m: &Modulus) -> Self {
        assert_eq!(self.len(), other.len());
        let n = self.len();
        let mut out = vec![0u64; n];
        for i in 0..n {
            for j in 0..n {
                let prod = m.mul(self.coeffs[i], other.coeffs[j]);
                let k = i + j;
                if k < n {
                    out[k] = m.add(out[k], prod);
                } else {
                    // X^N = -1 → coefficient (k - N) gets `-prod`.
                    out[k - n] = m.sub(out[k - n], prod);
                }
            }
        }
        Self { coeffs: out }
    }

    /// 스칼라 곱: `self *= s` (모든 계수).
    pub fn scalar_mul_assign(&mut self, s: u64, m: &Modulus) {
        for c in self.coeffs.iter_mut() {
            *c = m.mul(*c, s);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const Q: u64 = 7681;

    fn poly_from(c: &[u64]) -> Poly {
        Poly::from_coeffs(c.to_vec())
    }

    #[test]
    fn zero_poly_has_correct_len() {
        let p = Poly::zero(4);
        assert_eq!(p.len(), 4);
        assert!(p.coeffs.iter().all(|&c| c == 0));
    }

    #[test]
    fn add_simple() {
        let m = Modulus::new(Q);
        let mut a = poly_from(&[1, 2, 3, 4]);
        let b = poly_from(&[10, 20, 30, 40]);
        a.add_assign(&b, &m);
        assert_eq!(a.coeffs, vec![11, 22, 33, 44]);
    }

    #[test]
    fn add_with_wraparound() {
        let m = Modulus::new(Q);
        let mut a = poly_from(&[Q - 1, Q - 2, 0, 0]);
        let b = poly_from(&[1, 5, 0, 0]);
        a.add_assign(&b, &m);
        assert_eq!(a.coeffs, vec![0, 3, 0, 0]);
    }

    #[test]
    fn sub_simple() {
        let m = Modulus::new(Q);
        let mut a = poly_from(&[10, 20, 30, 40]);
        let b = poly_from(&[1, 2, 3, 4]);
        a.sub_assign(&b, &m);
        assert_eq!(a.coeffs, vec![9, 18, 27, 36]);
    }

    #[test]
    fn sub_underflow() {
        let m = Modulus::new(Q);
        let mut a = poly_from(&[3, 0, 0, 0]);
        let b = poly_from(&[5, 0, 0, 0]);
        a.sub_assign(&b, &m);
        assert_eq!(a.coeffs[0], Q - 2);
    }

    /// (1 + X)(1 - X) = 1 - X² (cyclic) but negacyclic: X^4 = -1, so just 1 - X².
    /// For N=4: (1, 1, 0, 0) * (1, -1, 0, 0) mod (X^4+1)
    ///        = 1 - X² → coeffs [1, 0, -1, 0] = [1, 0, Q-1, 0]
    #[test]
    fn schoolbook_diff_of_squares() {
        let m = Modulus::new(Q);
        let a = poly_from(&[1, 1, 0, 0]);
        let b = poly_from(&[1, Q - 1, 0, 0]); // 1 - X
        let c = a.mul_schoolbook(&b, &m);
        assert_eq!(c.coeffs, vec![1, 0, Q - 1, 0]);
    }

    /// X * X^3 mod (X^4 + 1) = X^4 = -1, so result = [-1, 0, 0, 0] = [Q-1, 0, 0, 0].
    #[test]
    fn schoolbook_wraparound() {
        let m = Modulus::new(Q);
        let a = poly_from(&[0, 1, 0, 0]); // X
        let b = poly_from(&[0, 0, 0, 1]); // X^3
        let c = a.mul_schoolbook(&b, &m);
        assert_eq!(c.coeffs, vec![Q - 1, 0, 0, 0]);
    }

    /// X² * X² = X^4 = -1.
    #[test]
    fn schoolbook_x2_squared() {
        let m = Modulus::new(Q);
        let a = poly_from(&[0, 0, 1, 0]); // X²
        let b = poly_from(&[0, 0, 1, 0]);
        let c = a.mul_schoolbook(&b, &m);
        assert_eq!(c.coeffs, vec![Q - 1, 0, 0, 0]);
    }

    /// Distributive: a*(b+c) = a*b + a*c.
    #[test]
    fn schoolbook_distributive() {
        let m = Modulus::new(Q);
        let a = poly_from(&[3, 1, 4, 1]);
        let b = poly_from(&[5, 9, 2, 6]);
        let c = poly_from(&[2, 7, 1, 8]);

        let mut bc = b.clone();
        bc.add_assign(&c, &m);
        let lhs = a.mul_schoolbook(&bc, &m);

        let mut ab = a.mul_schoolbook(&b, &m);
        let ac = a.mul_schoolbook(&c, &m);
        ab.add_assign(&ac, &m);

        assert_eq!(lhs.coeffs, ab.coeffs);
    }

    #[test]
    fn scalar_mul() {
        let m = Modulus::new(Q);
        let mut p = poly_from(&[1, 2, 3, 4]);
        p.scalar_mul_assign(10, &m);
        assert_eq!(p.coeffs, vec![10, 20, 30, 40]);
    }

    #[test]
    fn pointwise_mul() {
        let m = Modulus::new(Q);
        let mut a = poly_from(&[2, 3, 4, 5]);
        let b = poly_from(&[10, 20, 30, 40]);
        a.pointwise_mul_assign(&b, &m);
        assert_eq!(a.coeffs, vec![20, 60, 120, 200]);
    }
}
