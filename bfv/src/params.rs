//! BFV parameter container — single-prime variant.
//!
//! 추후 multi-prime RNS 확장 시 별도 `RnsParams` 또는 `q` 를 `RnsBasis` 로 교체.

use alloc::sync::Arc;
use lattice_math::mod_arith::Modulus;
use lattice_math::ntt::NttTables;
use lattice_math::primes::find_primitive_2n_root;

use crate::rns_bfv::hps::HpsContext;
use crate::secret::SecretDist;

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
    /// secret `s` / ephemeral `u` 분포 (기본 uniform ternary — 결정 B11).
    pub secret_dist: SecretDist,
    /// CBD parameter for error sampler (variance η/2; σ ≈ √(η/2)).
    pub cbd_eta: usize,
    /// NTT tables.
    pub ntt: Arc<NttTables>,
    /// Modular arithmetic context.
    pub modulus: Modulus,
    /// HPS 곱셈 사전계산 (k = 1 인 RNS 로 취급 — [`crate::rns_bfv::hps`]).
    pub hps: Arc<HpsContext>,
}

impl BfvParams {
    /// 생성자. `q ≡ 1 mod 2N` + `gcd(t, q) = 1` assert.
    pub fn new(
        n: usize,
        q: u64,
        t: u64,
        psi: u64,
        secret_dist: SecretDist,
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
        let hps = Arc::new(HpsContext::new(n, &[q], t));
        Self { n, q, t, delta, secret_dist, cbd_eta, ntt, modulus, hps }
    }

    /// HE Standard 표로 주장 가능한 보안 수준 (128/192/256), 없으면 `None` — [`crate::security`].
    pub fn security_level(&self) -> Option<u32> {
        let bits = crate::security::total_bit_count(&[self.q]);
        crate::security::he_standard_level(self.n, bits, self.secret_dist, self.cbd_eta)
    }

    /// 토이 parameter set — n=4, q=7681, t=8. correctness 테스트용. **보안 없음** (`security_level() == None`).
    pub fn toy_n4() -> Self {
        Self::new(4, 7681, 8, 1925, SecretDist::UniformTernary, 1)
    }

    /// Auto-search primitive 2n-th root variant of `new`.
    pub fn new_auto_psi(n: usize, q: u64, t: u64, secret_dist: SecretDist, eta: usize) -> Self {
        let psi = find_primitive_2n_root(n, q);
        Self::new(n, q, t, psi, secret_dist, eta)
    }

    /// n=1024, q=12289 (14-bit), t=2 (binary plaintext), uniform ternary, CBD η = 21 (결정 B5).
    /// HE Standard 표상 **256-bit** (n=1024 에서 log q ≤ 14) — 다만 아래처럼 곱셈 여유가 없다.
    ///
    /// ⚠️ **곱셈 불가**: fresh noise budget ≈ 5 bit, HomMul 1 회 후 0 (REVIEW R-18,
    /// 테스트 `toy_n1024_has_no_room_for_a_multiplication`). 덧셈 / round-trip 전용.
    /// 곱셈이 필요하면 [`BfvParams::toy_n1024_q50`].
    pub fn toy_n1024() -> Self {
        Self::new(1024, 12289, 2, find_primitive_2n_root(1024, 12289), SecretDist::UniformTernary, 21)
    }

    /// n=1024, q = 50-bit prime, t=2 — **곱셈 depth 실험용** (REVIEW R-18).
    ///
    /// 측정 (uniform ternary 기본, relin base 2^16): budget 39 → 24 → 15 → 6 → 0 → depth **3**.
    /// `SecretDist::SparseTernary(64)` + relin base 2^4 면 depth 5 (보안 표 미적용).
    /// 자세한 표는 `dir/noise-notes.md` §3.
    ///
    /// ⚠️ **보안 없음**: HE Standard 는 n=1024 에 log q ≤ 27 (128-bit) 만 허용. depth 를 얻으려고
    /// q 를 키웠으므로 correctness / noise 실험에만 쓸 것.
    pub fn toy_n1024_q50() -> Self {
        let q = lattice_math::primes::N1024_Q50;
        Self::new(1024, q, 2, find_primitive_2n_root(1024, q), SecretDist::UniformTernary, 21)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toy_n1024_q50_supports_depth_three() {
        use crate::{decrypt::decrypt, encrypt::encrypt, keygen::keygen, ops::hom_mul, relin::*};
        use rand_chacha::rand_core::SeedableRng;
        let p = BfvParams::toy_n1024_q50();
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x18; 32]);
        let (sk, pk) = keygen(&mut rng, &p);
        let rk = keygen_relin(&mut rng, &p, &sk, 16);
        let mut x = vec![0u64; p.n];
        x[0] = 1;
        x[1] = 1; // 1 + X → (1 + X)^4 mod (X^1024 + 1, 2) = 1 + X^4  (C(4,k) 홀수: k = 0, 4)
        let mut ct = encrypt(&mut rng, &p, &pk, &x);
        for _ in 0..3 {
            let f = encrypt(&mut rng, &p, &pk, &x);
            ct = relinearize(&p, &hom_mul(&p, &ct, &f), &rk);
        }
        let mut want = vec![0u64; p.n];
        for k in [0, 4] {
            want[k] = 1;
        }
        assert_eq!(decrypt(&p, &sk, &ct), want);
    }

    #[test]
    fn preset_security_levels() {
        // n=4 는 표 밖, q50 은 n=1024 에서 log q > 27 → 보안 주장 불가.
        assert_eq!(BfvParams::toy_n4().security_level(), None);
        assert_eq!(BfvParams::toy_n1024_q50().security_level(), None);
        // toy_n1024: q = 12289 (14 bit ≤ 14), uniform, η = 21 → 256-bit (B5 이후).
        assert_eq!(BfvParams::toy_n1024().security_level(), Some(256));
        // 같은 파라미터라도 η = 20 (σ ≈ 3.16 < 3.19) 이면 표 적용 불가.
        let p = BfvParams::new_auto_psi(1024, 12289, 2, SecretDist::UniformTernary, 20);
        assert_eq!(p.security_level(), None);
    }

    #[test]
    #[should_panic(expected = "Δ = ⌊q/t⌋ must be ≥ 2")]
    fn rejects_t_not_smaller_than_q() {
        // 이전엔 Δ = 0 으로 조용히 생성됨.
        let _ = BfvParams::new_auto_psi(4, 17, 101, SecretDist::UniformTernary, 1);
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
