//! Multi-prime BFV parameters.

use alloc::sync::Arc;
use alloc::vec::Vec;
use lattice_math::ntt::NttTables;
use lattice_math::rns::RnsBasis;

use super::hps::HpsContext;
use crate::error::ParamError;
use crate::secret::SecretDist;

extern crate alloc;

/// Multi-prime BFV parameters.
#[derive(Clone, Debug)]
pub struct RnsBfvParams {
    /// Polynomial degree N (power of 2).
    pub n: usize,
    /// RNS basis for ciphertext modulus Q = ∏ q_i.
    pub basis: Arc<RnsBasis>,
    /// NTT tables per prime.
    pub ntt_tables: Arc<Vec<NttTables>>,
    /// Primitive 2N-th root ψ_i per prime (`ntt_tables[i]` 의 생성 인자). 하위 level params 재구성용.
    pub psis: Vec<u64>,
    /// Plaintext modulus t.
    pub t: u64,
    /// Δ = ⌊Q / t⌋ — encoded as RNS (Δ mod each q_i).
    pub delta_rns: Vec<u64>,
    /// secret `s` / ephemeral `u` 분포 (기본 uniform ternary — 결정 B11).
    pub secret_dist: SecretDist,
    /// CBD η for error sampler.
    pub cbd_eta: usize,
    /// HPS 곱셈 / RNS-native decrypt 사전계산 (보조 basis P 포함).
    pub hps: Arc<HpsContext>,
}

impl RnsBfvParams {
    /// 검증 후 생성 — 실패하면 [`ParamError`] (결정 A3). 소수성, 중복, `2N | q_i − 1`, ψ_i primitive,
    /// Q < 2^127, 소수 ≤ 16 개, gcd(t, q_i) = 1, Δ ≥ 2, 2η < min q_i 를 미리 검사.
    pub fn try_new(
        n: usize,
        primes: Vec<u64>,
        psis: Vec<u64>,
        t: u64,
        secret_dist: SecretDist,
        eta: usize,
    ) -> Result<Self, ParamError> {
        crate::error::validate(n, &primes, Some(&psis), t, secret_dist, eta)?;
        Ok(Self::build(n, primes, psis, t, secret_dist, eta))
    }

    /// [`Self::try_new`] + ψ_i 자동 탐색 (각 소수의 최소 primitive root).
    pub fn try_new_auto_psi(
        n: usize,
        primes: Vec<u64>,
        t: u64,
        secret_dist: SecretDist,
        eta: usize,
    ) -> Result<Self, ParamError> {
        let psis = crate::error::validate(n, &primes, None, t, secret_dist, eta)?;
        Ok(Self::build(n, primes, psis, t, secret_dist, eta))
    }

    /// Build params from RNS primes + their primitive 2n-th roots — [`Self::try_new`] 가 `Err` 면 panic.
    pub fn new(n: usize, primes: Vec<u64>, psis: Vec<u64>, t: u64, secret_dist: SecretDist, eta: usize) -> Self {
        Self::try_new(n, primes, psis, t, secret_dist, eta).unwrap_or_else(|e| panic!("RnsBfvParams: {e}"))
    }

    fn build(n: usize, primes: Vec<u64>, psis: Vec<u64>, t: u64, secret_dist: SecretDist, eta: usize) -> Self {
        let basis = Arc::new(RnsBasis::new(primes.clone()));
        let ntt_tables: Vec<NttTables> = primes
            .iter()
            .zip(&psis)
            .map(|(&q, &psi)| NttTables::build(n, q, psi))
            .collect();

        // Δ = floor(Q / t). For RNS: compute as integer, then RNS.
        // Δ ≥ 2, 2η < min q_i 는 validate 가 보장 (signed 오차를 각 prime 으로 옮길 때 표현이 겹치지 않도록).
        let delta_int = basis.q_total / t as u128;
        let delta_rns: Vec<u64> = primes
            .iter()
            .map(|&q| (delta_int % q as u128) as u64)
            .collect();

        let hps = Arc::new(HpsContext::new(n, &primes, t));
        Self {
            n,
            basis,
            ntt_tables: Arc::new(ntt_tables),
            psis,
            t,
            delta_rns,
            secret_dist,
            cbd_eta: eta,
            hps,
        }
    }

    /// Auto-search primitive 2n-th roots per prime — [`Self::try_new_auto_psi`] 가 `Err` 면 panic.
    pub fn new_auto_psi(n: usize, primes: Vec<u64>, t: u64, secret_dist: SecretDist, eta: usize) -> Self {
        Self::try_new_auto_psi(n, primes, t, secret_dist, eta).unwrap_or_else(|e| panic!("RnsBfvParams: {e}"))
    }

    /// HE Standard 표로 주장 가능한 보안 수준 (128/192/256), 없으면 `None` — [`crate::security`].
    pub fn security_level(&self) -> Option<u32> {
        let bits = crate::security::total_bit_count(&self.basis.primes);
        crate::security::he_standard_level(self.n, bits, self.secret_dist, self.cbd_eta)
    }

    /// k = number of RNS primes.
    pub fn k(&self) -> usize {
        self.basis.primes.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "must be ≥ 2")]
    fn rejects_t_not_smaller_than_q() {
        let _ = RnsBfvParams::new_auto_psi(4, vec![17, 41], 1000, crate::SecretDist::UniformTernary, 1);
    }

    #[test]
    fn try_new_reports_basis_errors() {
        use crate::error::ParamError as E;
        let u = crate::SecretDist::UniformTernary;
        assert_eq!(RnsBfvParams::try_new_auto_psi(4, vec![17, 17], 2, u, 1).err(), Some(E::DuplicatePrime(17)));
        assert_eq!(RnsBfvParams::try_new(4, vec![17, 41], vec![3], 2, u, 1).err(), Some(E::LengthMismatch));
        assert_eq!(RnsBfvParams::try_new_auto_psi(4, vec![], 2, u, 1).err(), Some(E::PrimeCount(0)));
        // SEAL 3 prime (≈ 2^109) × 0x3FFFFFFFFC001 (50 bit) > 2^127.
        let mut big = lattice_math::primes::SEAL_N4096_Q_PRIMES.to_vec();
        big.push(lattice_math::primes::N1024_Q50);
        assert_eq!(RnsBfvParams::try_new_auto_psi(1024, big, 2, u, 1).err(), Some(E::ProductTooLarge));
        assert!(RnsBfvParams::try_new_auto_psi(4, vec![17, 41], 8, u, 1).is_ok());
    }

    #[test]
    #[should_panic(expected = "too large for smallest prime")]
    fn rejects_eta_too_large_for_smallest_prime() {
        let _ = RnsBfvParams::new_auto_psi(4, vec![17, 7681], 3, crate::SecretDist::UniformTernary, 9);
    }

    #[test]
    fn build_two_prime_basis() {
        // n=4, primes both ≡ 1 mod 8. 17 and 41 both qualify (17-1=16=2^4, 41-1=40=8*5).
        let params = RnsBfvParams::new_auto_psi(4, vec![17, 41], 8, crate::SecretDist::UniformTernary, 1);
        assert_eq!(params.n, 4);
        assert_eq!(params.k(), 2);
        assert_eq!(params.basis.q_total, 17 * 41);
        // Δ should equal floor(697 / 8) = 87. In RNS: 87 mod 17, 87 mod 41.
        assert_eq!(params.delta_rns, vec![87 % 17, 87 % 41]);
    }

    #[test]
    fn build_three_prime_basis_for_n4096() {
        // n=4 with 3 small primes for testing RNS structure.
        let primes = vec![17u64, 41, 73]; // all ≡ 1 mod 8
        let params = RnsBfvParams::new_auto_psi(4, primes, 8, crate::SecretDist::UniformTernary, 1);
        assert_eq!(params.k(), 3);
    }
}
