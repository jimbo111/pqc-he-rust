//! BFV parameter container — single-prime variant.
//!
//! 추후 multi-prime RNS 확장 시 별도 `RnsParams` 또는 `q` 를 `RnsBasis` 로 교체.

use alloc::sync::Arc;
use lattice_math::mod_arith::Modulus;
use lattice_math::ntt::NttTables;
use lattice_math::primes::find_primitive_2n_root;

extern crate alloc;

/// BFV parameter set (single-prime).
#[derive(Clone, Debug)]
pub struct BfvParams {
    /// Polynomial degree N (power of 2).
    pub n: usize,
    /// Ciphertext modulus q (single 64-bit prime, q ≡ 1 mod 2N).
    pub q: u64,
    /// Plaintext modulus t (must be coprime with q).
    pub t: u64,
    /// Δ = ⌊q / t⌋ — encryption scale-up factor.
    pub delta: u64,
    /// Secret hamming weight.
    pub hamming_weight: usize,
    /// CBD parameter for error sampler (variance η/2; σ ≈ √(η/2)).
    pub cbd_eta: usize,
    /// NTT tables.
    pub ntt: Arc<NttTables>,
    /// Modular arithmetic context.
    pub modulus: Modulus,
}

impl BfvParams {
    /// 생성자. `q ≡ 1 mod 2N` + `gcd(t, q) = 1` assert.
    pub fn new(
        n: usize,
        q: u64,
        t: u64,
        psi: u64,
        hamming_weight: usize,
        cbd_eta: usize,
    ) -> Self {
        assert!(n.is_power_of_two(), "N must be power of 2");
        assert!(q > 1 && t > 1, "q and t must be > 1");
        // q ≡ 1 mod 2N — NTT prerequisite.
        assert_eq!(
            (q - 1) % (2 * n as u64),
            0,
            "q-1 must be divisible by 2N for NTT"
        );
        // gcd(t, q) = 1
        let mut a = q;
        let mut b = t;
        while b != 0 {
            let tmp = b;
            b = a % b;
            a = tmp;
        }
        assert_eq!(a, 1, "gcd(t, q) must be 1");
        // Δ = ⌊q/t⌋ ≥ 2 — t ≥ q 이면 Δ = 0 이 되어 모든 평문이 0 으로 복호화됨 (REVIEW R-04).
        // (실사용 하한은 noise 를 고려하면 훨씬 크다 — noise budget 으로 별도 확인.)
        assert!(q / t >= 2, "t = {t} too large for q = {q}: Δ = ⌊q/t⌋ must be ≥ 2");
        // signed 오차 [−η, η] 를 [0, q) 로 옮길 때 양쪽이 겹치지 않아야 함.
        assert!(2 * (cbd_eta as u64) < q, "CBD η = {cbd_eta} too large for q = {q}");

        let delta = q / t;
        let ntt = Arc::new(NttTables::build(n, q, psi));
        let modulus = Modulus::new(q);
        Self { n, q, t, delta, hamming_weight, cbd_eta, ntt, modulus }
    }

    /// 토이 parameter set — n=4, q=7681, t=8. correctness 테스트용.
    pub fn toy_n4() -> Self {
        Self::new(4, 7681, 8, 1925, 2, 1)
    }

    /// Auto-search primitive 2n-th root variant of `new`.
    pub fn new_auto_psi(n: usize, q: u64, t: u64, hw: usize, eta: usize) -> Self {
        let psi = find_primitive_2n_root(n, q);
        Self::new(n, q, t, psi, hw, eta)
    }

    /// 작은 production-style parameter — n=1024, q=12289 (14-bit), t=2 (binary plaintext).
    /// 보안 안전하지 않음 — correctness 검증용.
    pub fn toy_n1024() -> Self {
        Self::new(1024, 12289, 2, find_primitive_2n_root(1024, 12289), 64, 20)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "Δ = ⌊q/t⌋ must be ≥ 2")]
    fn rejects_t_not_smaller_than_q() {
        // 이전엔 Δ = 0 으로 조용히 생성됨.
        let _ = BfvParams::new_auto_psi(4, 17, 101, 2, 1);
    }

    #[test]
    fn toy_n4_params_valid() {
        let p = BfvParams::toy_n4();
        assert_eq!(p.n, 4);
        assert_eq!(p.q, 7681);
        assert_eq!(p.t, 8);
        assert_eq!(p.delta, 960); // 7681/8
    }

    #[test]
    fn toy_n1024_params_valid() {
        let p = BfvParams::toy_n1024();
        assert_eq!(p.n, 1024);
        assert_eq!(p.q, 12289);
        assert_eq!(p.t, 2);
        // ψ^1024 ≡ -1, ψ^2048 ≡ 1 (mod 12289) — NttTables::build 도 assert 하지만 명시 재검증.
        let psi = find_primitive_2n_root(1024, 12289);
        assert_eq!(p.modulus.pow(psi, 1024), 12289 - 1);
        assert_eq!(p.modulus.pow(psi, 2048), 1);
    }
}
