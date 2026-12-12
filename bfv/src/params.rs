//! BFV parameter container — single-prime variant.
//!
//! single-prime BFV 는 **k = 1 인 RNS BFV** 다 (REF-13): [`BfvParams`] 는 data prime 하나짜리
//! [`RnsBfvParams`] 를 감싼 얇은 층이고, 검증 · `Δ` · NTT table · HPS 사전계산은 전부 RNS 쪽의 한 구현이 만든다.
//! 다른 점은 key switching 뿐이다 — single-prime 변종은 base-2^w relin ([`crate::relin`]) 을 쓰므로 안쪽 view 에는
//! special prime 이 없다 (`RnsBfvParams::try_single_prime`).

use lattice_math::mod_arith::Modulus;
use lattice_math::ntt::NttTables;

use crate::error::ParamError;
use crate::error_dist::ErrorDist;
use crate::rns_bfv::hps::HpsContext;
use crate::rns_bfv::RnsBfvParams;
use crate::secret::SecretDist;

/// BFV parameter set (single-prime).
///
/// 필드는 비공개 (REF-6): 이전엔 전부 `pub` 이라 생성 뒤에 `params.secret_dist() = SparseTernary(N + 1)` 처럼
/// 검증을 우회하거나 `params.t()` 만 바꿔 `delta` / HPS 사전계산과 어긋나게 할 수 있었다. 읽기는 getter 로,
/// 바꾸기는 다시 검증하는 생성자 ([`Self::with_secret_dist`], `try_new*`) 로만.
#[derive(Clone, Debug)]
pub struct BfvParams {
    /// 같은 파라미터의 k = 1 RNS view (special prime 없음) — 모든 값과 사전계산이 여기 있다.
    rns: RnsBfvParams,
}

impl BfvParams {
    /// Polynomial degree N (power of 2).
    pub fn n(&self) -> usize {
        self.rns.n()
    }

    /// Ciphertext modulus q (소수, `q ≡ 1 mod 2N`).
    pub fn q(&self) -> u64 {
        self.rns.primes()[0]
    }

    /// Primitive 2N-th root ψ the NTT table was built from.
    pub fn psi(&self) -> u64 {
        self.rns.psis()[0]
    }

    /// Plaintext modulus t.
    pub fn t(&self) -> u64 {
        self.rns.t()
    }

    /// Δ = ⌊q / t⌋ — encryption scale-up factor.
    pub fn delta(&self) -> u64 {
        // k = 1 이면 `Δ mod q` = Δ (Δ = ⌊q/t⌋ < q).
        self.rns.delta_rns()[0]
    }

    /// 장기 secret `s` 의 분포. ephemeral `u` 는 항상 uniform (BFV-6).
    pub fn secret_dist(&self) -> SecretDist {
        self.rns.secret_dist()
    }

    /// CBD η (error 분산 η/2). 오차 분포가 Gaussian ([`Self::with_error_dist`]) 이면 분산이 그 이상인 가장 작은
    /// CBD 의 η = `⌈2σ²⌉` (σ = 3.19 → 21; [`ErrorDist::equivalent_cbd_eta`]) — 실제 분포는 [`Self::error_dist`].
    pub fn cbd_eta(&self) -> usize {
        self.rns.cbd_eta()
    }

    /// 오차 분포 — keygen `e`, 암호화 `e1` / `e2`, relin key 의 오차가 모두 이것으로 뽑힌다.
    pub fn error_dist(&self) -> &ErrorDist {
        self.rns.error_dist()
    }

    /// 오차 분포만 바꾼 사본 — **다시 검증한다** (`2·max|e| < q`, fresh 복호 조건). table 은 공유.
    /// 자세한 것은 [`RnsBfvParams::with_error_dist`].
    pub fn with_error_dist(self, error_dist: ErrorDist) -> Result<Self, ParamError> {
        Ok(Self { rns: self.rns.with_error_dist(error_dist)? })
    }

    /// q 위의 negacyclic NTT table.
    pub fn ntt_tables(&self) -> &NttTables {
        &self.rns.ntt_tables()[0]
    }

    /// q 의 modular 산술 context.
    pub fn modulus(&self) -> &Modulus {
        &self.rns.basis().moduli()[0]
    }

    /// HPS 곱셈 / decrypt 사전계산 (저수준 — [`HpsContext`] doc).
    pub fn hps(&self) -> &HpsContext {
        self.rns.hps()
    }

    /// k = 1 RNS view — single-prime 연산이 [`crate::rns_bfv`] 의 구현으로 위임할 때 쓴다. special prime 이 없으므로
    /// crate 밖으로 내주지 않는다.
    pub(crate) fn rns(&self) -> &RnsBfvParams {
        &self.rns
    }

    /// secret 분포만 바꾼 사본 — **다시 검증한다** (`SparseTernary(h)` 의 h 범위 등). table 은 공유.
    /// 필드를 직접 고치던 `params.secret_dist() = …` 의 대체.
    pub fn with_secret_dist(self, secret_dist: SecretDist) -> Result<Self, ParamError> {
        Ok(Self { rns: self.rns.with_secret_dist(secret_dist)? })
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
        Ok(Self { rns: RnsBfvParams::try_single_prime(n, q, Some(psi), t, secret_dist, cbd_eta)? })
    }

    /// [`Self::try_new`] + ψ 자동 탐색 (최소 primitive root).
    pub fn try_new_auto_psi(n: usize, q: u64, t: u64, secret_dist: SecretDist, eta: usize) -> Result<Self, ParamError> {
        Ok(Self { rns: RnsBfvParams::try_single_prime(n, q, None, t, secret_dist, eta)? })
    }

    /// 생성자 — [`Self::try_new`] 가 `Err` 면 그 메시지로 panic.
    #[deprecated(since = "0.2.0", note = "use try_new: returns bfv::ParamError instead of panicking on invalid input")]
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

    /// HE Standard 표로 주장 가능한 보안 수준 (128/192/256), 없으면 `None` — [`crate::security`].
    ///
    /// modulus 는 **q 하나** 로 판정한다: single-prime 변종의 relin key ([`crate::relin`], base 2^w) 는 `R_q` 위의
    /// 표본이라 special prime 이 없다 (RNS 변종은 `Q·P` — [`RnsBfvParams::security_level`]).
    pub fn security_level(&self) -> Option<u32> {
        let bits = crate::security::total_bit_count(&[self.q()]);
        crate::security::he_standard_level_for(self.n(), bits, self.secret_dist(), self.error_dist())
    }

    /// 토이 parameter set — n=4, q=7681, t=8. correctness 테스트용. **보안 없음** (`security_level() == None`).
    pub fn toy_n4() -> Self {
        Self::try_new(4, 7681, 8, 1925, SecretDist::UniformTernary, 1).expect("preset parameters are valid")
    }

    /// Auto-search primitive 2n-th root variant of `new`.
    #[deprecated(since = "0.2.0", note = "use try_new_auto_psi: returns bfv::ParamError instead of panicking on invalid input")]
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
        Self::try_new_auto_psi(1024, 12289, 2, SecretDist::UniformTernary, 21).expect("preset parameters are valid")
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
        Self::try_new_auto_psi(1024, q, 2, SecretDist::UniformTernary, 21).expect("preset parameters are valid")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toy_n1024_q50_supports_depth_three() {
        use crate::{decrypt::try_decrypt, encrypt::try_encrypt, keygen::keygen, ops::try_hom_mul, relin::*};
        use rand_chacha::rand_core::SeedableRng;
        let p = BfvParams::toy_n1024_q50();
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x18; 32]);
        let (sk, pk) = keygen(&mut rng, &p);
        let rk = try_keygen_relin(&mut rng, &p, &sk, 16).unwrap();
        let mut x = vec![0u64; p.n()];
        x[0] = 1;
        x[1] = 1; // 1 + X → (1 + X)^4 mod (X^1024 + 1, 2) = 1 + X^4  (C(4,k) 홀수: k = 0, 4)
        let mut ct = try_encrypt(&mut rng, &p, &pk, &x).unwrap();
        for _ in 0..3 {
            let f = try_encrypt(&mut rng, &p, &pk, &x).unwrap();
            ct = try_relinearize(&p, &try_hom_mul(&p, &ct, &f).unwrap(), &rk).unwrap();
        }
        let mut want = vec![0u64; p.n()];
        for k in [0, 4] {
            want[k] = 1;
        }
        assert_eq!(try_decrypt(&p, &sk, &ct).unwrap(), want);
    }

    #[test]
    fn preset_security_levels() {
        // n=4 는 표 밖, q50 은 n=1024 에서 log q > 27 → 보안 주장 불가.
        assert_eq!(BfvParams::toy_n4().security_level(), None);
        assert_eq!(BfvParams::toy_n1024_q50().security_level(), None);
        // toy_n1024: q = 12289 (14 bit ≤ 14), uniform, η = 21 → 256-bit (B5 이후).
        assert_eq!(BfvParams::toy_n1024().security_level(), Some(256));
        // 같은 파라미터라도 η = 20 (σ ≈ 3.16 < 3.19) 이면 표 적용 불가.
        let p = BfvParams::try_new_auto_psi(1024, 12289, 2, SecretDist::UniformTernary, 20).unwrap();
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

    // deprecated panic wrapper 의 동작 (같은 검증 + panic) 을 고정하는 테스트 — 결정 A3.
    #[allow(deprecated)]
    #[test]
    #[should_panic(expected = "Δ = ⌊q/t⌋ must be ≥ 2")]
    fn rejects_t_not_smaller_than_q() {
        // 이전엔 Δ = 0 으로 조용히 생성됨.
        let _ = BfvParams::new_auto_psi(4, 17, 101, SecretDist::UniformTernary, 1);
    }

    #[test]
    fn toy_n4_params_valid() {
        let p = BfvParams::toy_n4();
        assert_eq!(p.n(), 4);
        assert_eq!(p.q(), 7681);
        assert_eq!(p.t(), 8);
        assert_eq!(p.delta(), 960); // 7681/8
    }

    #[test]
    fn toy_n1024_params_valid() {
        let p = BfvParams::toy_n1024();
        assert_eq!(p.n(), 1024);
        assert_eq!(p.q(), 12289);
        assert_eq!(p.t(), 2);
        // ψ^1024 ≡ -1, ψ^2048 ≡ 1 (mod 12289) — NttTables::build 도 assert 하지만 명시 재검증.
        let psi = lattice_math::primes::find_primitive_2n_root(1024, 12289);
        assert_eq!(p.modulus().pow(psi, 1024), 12289 - 1);
        assert_eq!(p.modulus().pow(psi, 2048), 1);
    }
}
