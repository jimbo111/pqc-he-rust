//! BFV parameter container — single-prime variant.
//!
//! 추후 multi-prime RNS 확장 시 별도 `RnsParams` 또는 `q` 를 `RnsBasis` 로 교체.

use alloc::sync::Arc;
use lattice_math::mod_arith::Modulus;
use lattice_math::ntt::NttTables;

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
        // ψ for q=12289 with n=1024 = primitive 2048-th root of unity mod 12289.
        // 12289 - 1 = 12288 = 2^12 * 3. The 2048-th root = g^(12288/2048) = g^6 where g is primitive.
        // Known primitive root: 11. So ψ = 11^6 mod 12289 = ?
        // 11^2 = 121, 11^4 = 14641 mod 12289 = 2352, 11^6 = 11^4 * 11^2 = 2352 * 121 = 284592 mod 12289.
        // 284592 / 12289 ≈ 23.16. 23 * 12289 = 282647. 284592 - 282647 = 1945. So ψ = 1945? Verify ψ^1024 == -1 (mod q).
        // Skip hand verification — Self::new will assert.
        Self::new(1024, 12289, 2, find_primitive_2n_root(1024, 12289), 64, 20)
    }
}

/// 작은 q, n 에 대한 primitive 2n-th root 찾기 (개발용).
fn find_primitive_2n_root(n: usize, q: u64) -> u64 {
    let m = Modulus::new(q);
    for candidate in 2u64..q {
        if m.pow(candidate, n as u64) == q - 1 {
            return candidate;
        }
    }
    panic!("no primitive 2n-th root found");
}

#[cfg(test)]
mod tests {
    use super::*;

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
