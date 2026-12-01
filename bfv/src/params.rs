//! BFV parameter container — single-prime variant.
//!
//! 추후 multi-prime RNS 확장 시 별도 `RnsParams` 또는 `q` 를 `RnsBasis` 로 교체.

use alloc::sync::Arc;
use lattice_math::mod_arith::Modulus;
use lattice_math::ntt::NttTables;
use lattice_math::primes::find_primitive_2n_root;

use crate::error::ParamError;
use crate::rns_bfv::hps::{HpsContext, QTables};
use crate::secret::SecretDist;

extern crate alloc;

/// BFV parameter set (single-prime).
///
/// 필드는 비공개 (REF-6): 이전엔 전부 `pub` 이라 생성 뒤에 `params.secret_dist = SparseTernary(N + 1)` 처럼
/// 검증을 우회하거나 `params.t` 만 바꿔 `delta` / HPS 사전계산과 어긋나게 할 수 있었다. 읽기는 getter 로,
/// 바꾸기는 다시 검증하는 생성자 ([`Self::with_secret_dist`], `try_new*`) 로만.
#[derive(Clone, Debug)]
pub struct BfvParams {
    /// Polynomial degree N (power of 2).
    pub(crate) n: usize,
    /// Ciphertext modulus q (single 64-bit prime, q ≡ 1 mod 2N).
    pub(crate) q: u64,
    /// Plaintext modulus t (must be coprime with q).
    pub(crate) t: u64,
    /// Δ = ⌊q / t⌋ — encryption scale-up factor.
    pub(crate) delta: u64,
    /// 장기 secret `s` 의 분포 (기본 uniform ternary — 결정 B11). ephemeral `u` 는 항상 uniform (BFV-6).
    pub(crate) secret_dist: SecretDist,
    /// CBD parameter for error sampler (variance η/2; σ ≈ √(η/2)).
    pub(crate) cbd_eta: usize,
    /// NTT tables.
    pub(crate) ntt: Arc<NttTables>,
    /// Modular arithmetic context.
    pub(crate) modulus: Modulus,
    /// HPS 곱셈 사전계산 (k = 1 인 RNS 로 취급 — [`crate::rns_bfv::hps`]).
    pub(crate) hps: Arc<HpsContext>,
}

impl BfvParams {
    /// Polynomial degree N (power of 2).
    pub fn n(&self) -> usize {
        self.n
    }

    /// Ciphertext modulus q (소수, `q ≡ 1 mod 2N`).
    pub fn q(&self) -> u64 {
        self.q
    }

    /// Plaintext modulus t.
    pub fn t(&self) -> u64 {
        self.t
    }

    /// Δ = ⌊q / t⌋ — encryption scale-up factor.
    pub fn delta(&self) -> u64 {
        self.delta
    }

    /// 장기 secret `s` 의 분포. ephemeral `u` 는 항상 uniform (BFV-6).
    pub fn secret_dist(&self) -> SecretDist {
        self.secret_dist
    }

    /// CBD η (error 분산 η/2).
    pub fn cbd_eta(&self) -> usize {
        self.cbd_eta
    }

    /// q 위의 negacyclic NTT table.
    pub fn ntt_tables(&self) -> &NttTables {
        &self.ntt
    }

    /// q 의 modular 산술 context.
    pub fn modulus(&self) -> &Modulus {
        &self.modulus
    }

    /// HPS 곱셈 / decrypt 사전계산 (저수준 — [`HpsContext`] doc).
    pub fn hps(&self) -> &HpsContext {
        &self.hps
    }

    /// secret 분포만 바꾼 사본 — **다시 검증한다** (`SparseTernary(h)` 의 h 범위 등). table 은 공유.
    /// 필드를 직접 고치던 `params.secret_dist = …` 의 대체.
    pub fn with_secret_dist(mut self, secret_dist: SecretDist) -> Result<Self, ParamError> {
        crate::error::validate_secret_dist(self.n, secret_dist)?;
        self.secret_dist = secret_dist;
        Ok(self)
    }

    /// 검증 후 생성 — 실패하면 [`ParamError`] (결정 A3). 하위 계층 (NTT, `Modulus`, HPS) 의 assert 조건을
    /// 모두 미리 검사한다: N 2 의 거듭제곱, q 소수 ∈ [3, 2^62), `2N | q − 1`, ψ primitive, gcd(t, q) = 1,
    /// Δ = ⌊q/t⌋ ≥ 2, 2η < q, sparse weight, fresh 복호 조건 `2·(t·B + (t − 1)²) < q`
    /// ([`crate::error::fresh_noise_bound`]).
    pub fn try_new(
        n: usize,
        q: u64,
        t: u64,
        psi: u64,
        secret_dist: SecretDist,
        cbd_eta: usize,
    ) -> Result<Self, ParamError> {
        crate::error::validate(n, &[q], Some(&[psi]), t, secret_dist, cbd_eta)?;
        Ok(Self::build(n, q, t, psi, secret_dist, cbd_eta))
    }

    /// [`Self::try_new`] + ψ 자동 탐색 (최소 primitive root).
    pub fn try_new_auto_psi(n: usize, q: u64, t: u64, secret_dist: SecretDist, eta: usize) -> Result<Self, ParamError> {
        let psi = crate::error::validate(n, &[q], None, t, secret_dist, eta)?[0];
        Ok(Self::build(n, q, t, psi, secret_dist, eta))
    }

    /// 생성자 — [`Self::try_new`] 가 `Err` 면 그 메시지로 panic.
    pub fn new(
        n: usize,
        q: u64,
        t: u64,
        psi: u64,
        secret_dist: SecretDist,
        cbd_eta: usize,
    ) -> Self {
        Self::try_new(n, q, t, psi, secret_dist, cbd_eta).unwrap_or_else(|e| panic!("BfvParams: {e}"))
    }

    fn build(n: usize, q: u64, t: u64, psi: u64, secret_dist: SecretDist, cbd_eta: usize) -> Self {
        let delta = q / t;
        let ntt = Arc::new(NttTables::build(n, q, psi));
        let modulus = Modulus::new(q);
        let hps = Arc::new(HpsContext::with_tables(n, &[q], t, QTables::Single(ntt.clone()), None));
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
        Self::try_new_auto_psi(n, q, t, secret_dist, eta).unwrap_or_else(|e| panic!("BfvParams: {e}"))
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
    fn try_new_reports_errors_instead_of_panicking() {
        use crate::error::ParamError as E;
        let u = SecretDist::UniformTernary;
        assert_eq!(BfvParams::try_new_auto_psi(6, 7681, 8, u, 1).err(), Some(E::DegreeNotPowerOfTwo(6)));
        assert_eq!(BfvParams::try_new_auto_psi(4, 697, 8, u, 1).err(), Some(E::BadModulus(697))); // 17·41
        assert_eq!(BfvParams::try_new_auto_psi(4, 13, 2, u, 1).err(), Some(E::NotNttFriendly { q: 13, n: 4 }));
        assert_eq!(BfvParams::try_new(4, 7681, 8, 1, u, 1).err(), Some(E::NotPrimitiveRoot { q: 7681, psi: 1 }));
        assert_eq!(BfvParams::try_new_auto_psi(4, 17, 17, u, 1).err(), Some(E::BadPlaintextModulus(17)));
        assert_eq!(BfvParams::try_new_auto_psi(4, 17, 9, u, 1).err(), Some(E::DeltaTooSmall { t: 9 }));
        assert_eq!(BfvParams::try_new_auto_psi(4, 17, 2, u, 9).err(), Some(E::EtaOutOfRange { eta: 9, min_q: 17 }));
        assert_eq!(
            BfvParams::try_new_auto_psi(4, 7681, 8, SecretDist::SparseTernary(5), 1).err(),
            Some(E::SparseWeight(5))
        );
        assert_eq!(BfvParams::try_new_auto_psi(1 << 2, 0xFFFF_FFFF_FFFF_FFC5, 2, u, 1).err(), Some(E::BadModulus(0xFFFF_FFFF_FFFF_FFC5)));
        assert!(BfvParams::try_new_auto_psi(4, 7681, 8, u, 1).is_ok());
        // BFV-6: sparse weight 하한 — N ≥ 64 이면 h ≥ 64, 그보다 작은 차수는 h = N 만.
        let q = lattice_math::primes::N1024_Q50;
        for h in [0usize, 1, 8, 63, 1025] {
            let r = BfvParams::try_new_auto_psi(1024, q, 2, SecretDist::SparseTernary(h), 21);
            assert_eq!(r.err(), Some(E::SparseWeight(h)), "h = {h}");
            let r = crate::rns_bfv::RnsBfvParams::try_new_auto_psi(1024, vec![q], 2, SecretDist::SparseTernary(h), 21);
            assert_eq!(r.err(), Some(E::SparseWeight(h)), "rns h = {h}");
        }
        assert!(BfvParams::try_new_auto_psi(1024, q, 2, SecretDist::SparseTernary(64), 21).is_ok());
        assert!(BfvParams::try_new_auto_psi(1024, q, 2, SecretDist::SparseTernary(1024), 21).is_ok());
        assert_eq!(
            BfvParams::try_new_auto_psi(4, 7681, 8, SecretDist::SparseTernary(3), 1).err(),
            Some(E::SparseWeight(3))
        );
        assert!(BfvParams::try_new_auto_psi(4, 7681, 8, SecretDist::SparseTernary(4), 1).is_ok());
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
