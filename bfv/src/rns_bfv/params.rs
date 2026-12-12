//! Multi-prime BFV parameters.

use alloc::sync::Arc;
use alloc::vec::Vec;
use lattice_math::ntt::NttTables;
use lattice_math::primes::find_primitive_2n_root;
use lattice_math::rns::RnsBasis;

use super::hps::HpsContext;
use crate::error::ParamError;
use crate::error_dist::ErrorDist;
use crate::secret::SecretDist;

extern crate alloc;

/// Multi-prime BFV parameters.
///
/// # Special prime (key-switching modulus)
///
/// relin / Galois key 는 `R_{Q·P}` 위의 RLWE 표본이다 ([`super::relin`]). 공격자가 보는 가장 큰 modulus 가
/// `Q·P` 이므로 **P 는 파라미터의 일부**이고 [`Self::security_level`] 에 포함된다 (SEAL 의
/// `coeff_modulus` 마지막 소수와 같은 역할). 고르는 방법:
///
/// - [`Self::try_from_coeff_modulus`] — SEAL 방식: 마지막 소수가 P, 나머지가 data level.
/// - [`Self::try_with_special_prime`] — data prime 과 P 를 따로.
/// - [`Self::try_new`] / [`Self::try_new_auto_psi`] — P 자동: `2^61` 아래 가장 큰 NTT 소수 중 Q 에 없는 것
///   (key-switch 잡음 ≤ 1 bit). **61 bit 가 보안 예산에 더해진다**는 점에 주의.
///
/// # 필드는 비공개 (REF-6)
///
/// 이전엔 대부분 `pub` 이라 생성 뒤에 `params.secret_dist = SparseTernary(N + 1)` 로 검증을 우회하거나 `params.t`
/// 만 바꿔 `delta_rns` / HPS 사전계산과 어긋나게 할 수 있었다. 읽기는 getter ([`Self::n`], [`Self::t`],
/// [`Self::basis`] / [`Self::primes`], [`Self::ntt_tables`], …), 바꾸기는 다시 검증하는 생성자
/// ([`Self::with_secret_dist`], `try_*`) 로만 한다.
#[derive(Clone, Debug)]
pub struct RnsBfvParams {
    /// Polynomial degree N (power of 2).
    pub(crate) n: usize,
    /// RNS basis for ciphertext modulus Q = ∏ q_i.
    pub(crate) basis: Arc<RnsBasis>,
    /// NTT tables per prime — **최상위 level 의 것 전체**를 하위 level 과 공유한다 (PERF-9). 이 level 은 앞
    /// `k()` 개만 쓴다: 읽기는 [`Self::ntt_tables`] 로만.
    ntt_all: Arc<Vec<NttTables>>,
    /// Primitive 2N-th root ψ_i per prime (`ntt_tables[i]` 의 생성 인자). 하위 level params 재구성용.
    pub(crate) psis: Vec<u64>,
    /// Plaintext modulus t.
    pub(crate) t: u64,
    /// Δ = ⌊Q / t⌋ — encoded as RNS (Δ mod each q_i).
    pub(crate) delta_rns: Vec<u64>,
    /// 장기 secret `s` 의 분포 (기본 uniform ternary — 결정 B11). ephemeral `u` 는 항상 uniform (BFV-6).
    pub(crate) secret_dist: SecretDist,
    /// 오차 분포 (기본 CBD(η) — 생성자의 `eta`; [`Self::with_error_dist`] 로 Gaussian). 키 · 암호문 · key-switching
    /// key 의 모든 오차 표본이 이것을 쓴다.
    pub(crate) error_dist: ErrorDist,
    /// HPS 곱셈 / RNS-native decrypt 사전계산 (보조 basis P 포함).
    pub(crate) hps: Arc<HpsContext>,
    /// key-switching modulus — 생성자만 정할 수 있다 (검증 우회 방지로 비공개, [`Self::special_prime`]).
    /// 모든 **공개** 생성자는 `Some` 을 만든다. `None` 은 single-prime [`crate::BfvParams`] 안의 k = 1 view
    /// ([`Self::try_single_prime`]) 뿐이다 — 그 params 는 crate 밖으로 나가지 않고, key switching (special-prime
    /// relin / Galois / level 이동) 에 쓰이지 않는다.
    key_switch: Option<KeySwitchModulus>,
}

/// key-switching special prime P 와 그 NTT table.
#[derive(Clone, Debug)]
struct KeySwitchModulus {
    /// special prime P.
    prime: u64,
    /// P 의 NTT table — 모든 key-switching key 와 하위 level params 가 공유 (키마다 다시 만들지 않음).
    ntt: Arc<NttTables>,
}

impl RnsBfvParams {
    /// 검증 후 생성 — 실패하면 [`ParamError`] (결정 A3). 소수성, 중복, `2N | q_i − 1`, ψ_i primitive,
    /// 소수 개수, gcd(t, q_i) = 1, Δ ≥ 2, 2η < min q_i (오차 = CBD(η); Gaussian 은 [`Self::with_error_dist`]), fresh 복호 조건 `2·(t·B + (t − 1)²) < Q`
    /// ([`crate::error::fresh_noise_bound`]) 를 미리 검사. special prime 은 자동 (타입 doc).
    pub fn try_new(
        n: usize,
        primes: Vec<u64>,
        psis: Vec<u64>,
        t: u64,
        secret_dist: SecretDist,
        eta: usize,
    ) -> Result<Self, ParamError> {
        crate::error::validate(n, &primes, Some(&psis), t, secret_dist, &ErrorDist::cbd(eta))?;
        let special = crate::error::choose_special_prime(n, &primes);
        Ok(Self::build(n, primes, psis, t, secret_dist, ErrorDist::cbd(eta), Some(special), None))
    }

    /// [`Self::try_new`] + ψ_i 자동 탐색 (각 소수의 최소 primitive root).
    pub fn try_new_auto_psi(
        n: usize,
        primes: Vec<u64>,
        t: u64,
        secret_dist: SecretDist,
        eta: usize,
    ) -> Result<Self, ParamError> {
        let psis = crate::error::validate(n, &primes, None, t, secret_dist, &ErrorDist::cbd(eta))?;
        let special = crate::error::choose_special_prime(n, &primes);
        Ok(Self::build(n, primes, psis, t, secret_dist, ErrorDist::cbd(eta), Some(special), None))
    }

    /// data prime 과 key-switching special prime 을 따로 지정 (ψ 자동). `special_prime` 은 소수,
    /// `[3, 2^62)`, `≡ 1 mod 2N`, data prime 과 달라야 한다 — 아니면 [`ParamError::BadSpecialPrime`].
    ///
    /// `q_i < P` 는 요구하지 않는다 (정확성엔 무관). P 가 data prime 보다 작으면 key-switch 잡음이
    /// 그만큼 (`≈ log₂(q_max / P)` bit) 커진다 — `dir/noise-notes.md` §3.5.
    pub fn try_with_special_prime(
        n: usize,
        data_primes: Vec<u64>,
        special_prime: u64,
        t: u64,
        secret_dist: SecretDist,
        eta: usize,
    ) -> Result<Self, ParamError> {
        let psis = crate::error::validate(n, &data_primes, None, t, secret_dist, &ErrorDist::cbd(eta))?;
        crate::error::validate_special_prime(n, &data_primes, special_prime, &ErrorDist::cbd(eta))?;
        Ok(Self::build(n, data_primes, psis, t, secret_dist, ErrorDist::cbd(eta), Some(special_prime), None))
    }

    /// [`Self::try_with_special_prime`] 가 `Err` 면 panic.
    #[deprecated(since = "0.2.0", note = "use try_with_special_prime: returns bfv::ParamError instead of panicking on invalid input")]
    pub fn new_with_special_prime(
        n: usize,
        data_primes: Vec<u64>,
        special_prime: u64,
        t: u64,
        secret_dist: SecretDist,
        eta: usize,
    ) -> Self {
        Self::try_with_special_prime(n, data_primes, special_prime, t, secret_dist, eta)
            .unwrap_or_else(|e| panic!("RnsBfvParams: {e}"))
    }

    /// SEAL 방식: `coeff_modulus` 전체를 받아 **마지막 소수 = special prime**, 나머지 = data level.
    /// SEAL `BFVDefault(N)` 의 소수 목록을 그대로 넣으면 SEAL 과 같은 구조 (암호문은 data level, eval key 는
    /// 전체 modulus) 가 되고, `security_level()` 이 SEAL 의 `sec_level_type::tc128` 판정과 같은 합을 본다.
    /// 소수가 2 개 미만이면 [`ParamError::PrimeCount`].
    pub fn try_from_coeff_modulus(
        n: usize,
        mut coeff_modulus: Vec<u64>,
        t: u64,
        secret_dist: SecretDist,
        eta: usize,
    ) -> Result<Self, ParamError> {
        if coeff_modulus.len() < 2 {
            return Err(ParamError::PrimeCount(coeff_modulus.len()));
        }
        let special = coeff_modulus.pop().expect("len ≥ 2");
        Self::try_with_special_prime(n, coeff_modulus, special, t, secret_dist, eta)
    }

    /// [`Self::try_from_coeff_modulus`] 가 `Err` 면 panic.
    #[deprecated(since = "0.2.0", note = "use try_from_coeff_modulus: returns bfv::ParamError instead of panicking on invalid input")]
    pub fn from_coeff_modulus(n: usize, coeff_modulus: Vec<u64>, t: u64, secret_dist: SecretDist, eta: usize) -> Self {
        Self::try_from_coeff_modulus(n, coeff_modulus, t, secret_dist, eta)
            .unwrap_or_else(|e| panic!("RnsBfvParams: {e}"))
    }

    /// Build params from RNS primes + their primitive 2n-th roots — [`Self::try_new`] 가 `Err` 면 panic.
    #[deprecated(since = "0.2.0", note = "use try_new: returns bfv::ParamError instead of panicking on invalid input")]
    pub fn new(n: usize, primes: Vec<u64>, psis: Vec<u64>, t: u64, secret_dist: SecretDist, eta: usize) -> Self {
        Self::try_new(n, primes, psis, t, secret_dist, eta).unwrap_or_else(|e| panic!("RnsBfvParams: {e}"))
    }

    /// 하위 level 용: data prime 의 앞 `k` 개 + **같은** special prime. 검증 포함.
    ///
    /// NTT table (data prime · special prime · HPS 보조 소수) 은 다시 만들지 않고 이 params 의 것을 `Arc` 로 공유한다
    /// (PERF-9 — 이전엔 level 마다 전부 다시 만들어 n = 8192 에서 `mod_switch` 한 번보다 오래 걸렸다). 새로 계산하는
    /// 것은 level 에 따라 달라지는 상수뿐: `Δ mod q_i`, CRT / base-conversion 상수.
    pub(crate) fn try_lower_level(&self, k: usize) -> Result<Self, ParamError> {
        let primes = self.basis.primes()[..k].to_vec();
        let psis = self.psis[..k].to_vec();
        crate::error::validate(self.n, &primes, Some(&psis), self.t, self.secret_dist, &self.error_dist)?;
        let error_dist = self.error_dist.clone(); // 하위 level 도 같은 오차 분포
        Ok(Self::build(self.n, primes, psis, self.t, self.secret_dist, error_dist, Some(self.special_prime()), Some(self)))
    }

    /// single-prime BFV ([`crate::BfvParams`]) 가 감싸는 **k = 1 view** — data prime 하나, key-switching modulus
    /// 없음 (REF-13). single-prime 변종은 base-2^w relin ([`crate::relin`]) 을 쓰므로 special prime 이 필요 없다:
    /// 61-bit P 를 고르고 그 NTT table 을 만드는 일도, P 가 보안 판정 (`Q·P`) 에 끼어드는 일도 없다.
    ///
    /// 검증은 공개 생성자와 같은 [`crate::error::validate`] (`psi = None` 이면 최소 primitive root).
    /// 이 params 로는 [`Self::special_prime`] 을 쓰는 연산 (`rns_bfv::relin`, `galois`, `mod_switch`) 을 부르지 말 것 —
    /// crate 안에서만 만들 수 있고 [`crate::BfvParams`] 는 이것을 밖으로 내주지 않는다.
    pub(crate) fn try_single_prime(
        n: usize,
        q: u64,
        psi: Option<u64>,
        t: u64,
        secret_dist: SecretDist,
        eta: usize,
    ) -> Result<Self, ParamError> {
        let error_dist = ErrorDist::cbd(eta);
        let psis = crate::error::validate(n, &[q], psi.as_ref().map(core::slice::from_ref), t, secret_dist, &error_dist)?;
        Ok(Self::build(n, alloc::vec![q], psis, t, secret_dist, error_dist, None, None))
    }

    /// `parent` = 같은 체인의 상위 level (소수 · ψ 가 그 prefix) — table 을 공유한다.
    /// `special_prime = None` 은 [`Self::try_single_prime`] 전용.
    #[allow(clippy::too_many_arguments)]
    fn build(
        n: usize,
        primes: Vec<u64>,
        psis: Vec<u64>,
        t: u64,
        secret_dist: SecretDist,
        error_dist: ErrorDist,
        special_prime: Option<u64>,
        parent: Option<&Self>,
    ) -> Self {
        let ntt_all = match parent {
            Some(top) => top.ntt_all.clone(),
            None => Arc::new(primes.iter().zip(&psis).map(|(&q, &psi)| NttTables::build(n, q, psi)).collect()),
        };
        let key_switch = special_prime.map(|prime| KeySwitchModulus {
            prime,
            ntt: match parent {
                Some(top) => top.key_switch().ntt.clone(),
                None => Arc::new(NttTables::build(n, prime, find_primitive_2n_root(n, prime))),
            },
        });
        let hps = Arc::new(HpsContext::with_tables(n, &primes, t, ntt_all.clone(), parent.map(|p| &*p.hps)));

        // Δ = ⌊Q/t⌋ 를 큰 정수 없이: Q = Δ·t + r (r = Q mod t) → Δ ≡ −r · t⁻¹ (mod q_i) (gcd(t, q_i) = 1).
        // Q 크기 제한 없음 (이전엔 u128 나눗셈이라 Q < 2^127). Δ ≥ 2, 2η < min q_i 는 validate 가 보장.
        // `Q mod t`, `t mod q_i` 는 HPS context 가 이미 갖고 있다 (REF-19).
        let basis = Arc::new(RnsBasis::new(primes));
        let r = hps.q_mod_t();
        let delta_rns: Vec<u64> = basis
            .moduli()
            .iter()
            .zip(hps.t_mod_q())
            .map(|(m, &t_i)| m.neg(m.mul(r % m.q(), m.inv(t_i))))
            .collect();

        Self { n, basis, ntt_all, psis, t, delta_rns, secret_dist, error_dist, hps, key_switch }
    }

    /// Auto-search primitive 2n-th roots per prime — [`Self::try_new_auto_psi`] 가 `Err` 면 panic.
    #[deprecated(since = "0.2.0", note = "use try_new_auto_psi: returns bfv::ParamError instead of panicking on invalid input")]
    pub fn new_auto_psi(n: usize, primes: Vec<u64>, t: u64, secret_dist: SecretDist, eta: usize) -> Self {
        Self::try_new_auto_psi(n, primes, t, secret_dist, eta).unwrap_or_else(|e| panic!("RnsBfvParams: {e}"))
    }

    /// key-switching special prime P (relin / Galois key 의 추가 modulus).
    pub fn special_prime(&self) -> u64 {
        self.key_switch().prime
    }

    /// key-switching modulus. 공개 생성자로 만든 params 에는 항상 있다 — 없는 것은 [`Self::try_single_prime`] 의
    /// crate 내부 view 뿐이고, 그것으로 여기에 오는 것은 crate 의 버그다.
    fn key_switch(&self) -> &KeySwitchModulus {
        self.key_switch.as_ref().expect("internal: the single-prime k = 1 view has no key-switching modulus")
    }

    /// Polynomial degree N (power of 2).
    pub fn n(&self) -> usize {
        self.n
    }

    /// Plaintext modulus t.
    pub fn t(&self) -> u64 {
        self.t
    }

    /// data level 의 RNS basis (`Q = ∏ q_i`; `basis().primes`, `basis().q_bits()` 등).
    pub fn basis(&self) -> &RnsBasis {
        &self.basis
    }

    /// data prime `q_0, …, q_{k−1}` (`basis().primes` 와 같음).
    pub fn primes(&self) -> &[u64] {
        self.basis.primes()
    }

    /// 소수별 NTT table (`ntt_tables()[i]` ↔ `primes()[i]`).
    pub fn ntt_tables(&self) -> &[NttTables] {
        &self.ntt_all[..self.basis.primes().len()]
    }

    /// 소수별 primitive 2N-th root ψ_i (NTT table 의 생성 인자).
    pub fn psis(&self) -> &[u64] {
        &self.psis
    }

    /// `Δ mod q_i` (Δ = ⌊Q / t⌋).
    pub fn delta_rns(&self) -> &[u64] {
        &self.delta_rns
    }

    /// 장기 secret `s` 의 분포. ephemeral `u` 는 항상 uniform (BFV-6).
    pub fn secret_dist(&self) -> SecretDist {
        self.secret_dist
    }

    /// CBD η (error 분산 η/2). 오차 분포가 Gaussian ([`Self::with_error_dist`]) 이면 **분산이 그 이상인 가장 작은
    /// CBD 의 η = `⌈2σ²⌉`** (σ = 3.19 → 21) 를 돌려준다 ([`ErrorDist::equivalent_cbd_eta`]) — noise 어림용.
    /// 실제 분포 · 최악값은 [`Self::error_dist`].
    pub fn cbd_eta(&self) -> usize {
        self.error_dist.equivalent_cbd_eta()
    }

    /// 오차 분포 — keygen `e`, 암호화 `e1` / `e2`, key-switching key 의 오차가 모두 이것으로 뽑힌다.
    pub fn error_dist(&self) -> &ErrorDist {
        &self.error_dist
    }

    /// HPS 곱셈 / decrypt 사전계산 (저수준 — [`HpsContext`] doc).
    pub fn hps(&self) -> &HpsContext {
        &self.hps
    }

    /// secret 분포만 바꾼 사본 — **다시 검증한다** (`SparseTernary(h)` 의 h 범위, and the fresh-decryption
    /// condition with the new distribution's noise bound — it grows for `h > 2N/3`). table 은 공유.
    /// 필드를 직접 고치던 `params.secret_dist = …` 의 대체.
    pub fn with_secret_dist(mut self, secret_dist: SecretDist) -> Result<Self, ParamError> {
        crate::error::validate(self.n, self.basis.primes(), Some(&self.psis), self.t, secret_dist, &self.error_dist)?;
        self.secret_dist = secret_dist;
        Ok(self)
    }

    /// 오차 분포만 바꾼 사본 — **다시 검증한다**: `2·max|e| < q_i` (모든 data prime 과 special prime; CBD 는
    /// η ∈ [1, 32]), fresh 복호 조건 `2·(t·B + (t − 1)²) < Q` 를 새 분포의 `B`
    /// ([`ErrorDist::fresh_noise_bound`]) 로. table 은 공유. 실패하면 [`ParamError::EtaOutOfRange`] /
    /// [`ParamError::ErrorBoundTooLarge`] / [`ParamError::PlaintextModulusTooLarge`].
    ///
    /// 이미 만든 키 · 암호문은 그대로 쓸 수 있다 (분포는 **새로 뽑는** 오차에만 영향) — 다만 `security_level()`
    /// 은 새 분포 기준이므로, 좁은 분포로 만든 키가 공개돼 있으면 실제 보안은 그 키의 분포가 정한다.
    /// 하위 level (`next_level_params`) 은 이 분포를 이어받는다.
    pub fn with_error_dist(mut self, error_dist: ErrorDist) -> Result<Self, ParamError> {
        crate::error::validate(self.n, self.basis.primes(), Some(&self.psis), self.t, self.secret_dist, &error_dist)?;
        if let Some(ks) = &self.key_switch {
            error_dist.validate(ks.prime)?;
        }
        self.error_dist = error_dist;
        Ok(self)
    }

    /// 행이 `rows` 개인 공개키가 **key level** (`Q·P`: data prime `k` 행 + special prime 행) 이면 P 의 NTT table.
    /// `rows == k` (data level 공개키) 이거나 key-switching modulus 가 없는 params (single-prime view) 면 `None`.
    pub(crate) fn key_level_table(&self, rows: usize) -> Option<&NttTables> {
        self.key_switch.as_ref().filter(|_| rows == self.k() + 1).map(|ks| &*ks.ntt)
    }

    /// P 의 NTT table (key switching 전용).
    pub(crate) fn special_ntt(&self) -> &NttTables {
        &self.key_switch().ntt
    }

    /// 보안 판정에 쓰는 modulus 크기: data prime 비트 수의 합 **+ special prime 비트 수**
    /// (SEAL `total_coeff_modulus_bit_count` 와 같은 정의 — eval key 가 사는 `Q·P`).
    pub fn total_modulus_bits(&self) -> u32 {
        crate::security::total_bit_count(self.basis.primes()) + crate::security::total_bit_count(&[self.special_prime()])
    }

    /// HE Standard 표로 주장 가능한 보안 수준 (128/192/256), 없으면 `None` — [`crate::security`].
    ///
    /// **항상 key-switching modulus `Q·P` 기준** ([`Self::total_modulus_bits`]): relin / Galois key 는
    /// `R_{Q·P}` 위의 RLWE 표본이라 공개되는 순간 그 modulus 가 공격 표면이다 (HE Standard / SEAL 도 special
    /// prime 을 포함한 전체 `coeff_modulus` 로 판정). eval key 를 전혀 만들지 않는 응용에는 보수적인 값이다.
    /// 하위 level (`next_level_params`) 도 같은 P 를 유지하므로 `bits(Q') + bits(P)` 로 판정한다 — 단, 상위
    /// level 에서 만든 키가 공개돼 있으면 실제 보안은 그 상위 level 의 값이다.
    pub fn security_level(&self) -> Option<u32> {
        crate::security::he_standard_level_for(self.n, self.total_modulus_bits(), self.secret_dist, &self.error_dist)
    }

    /// k = number of RNS primes.
    pub fn k(&self) -> usize {
        self.basis.primes().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REF-13: single-prime 용 k = 1 view 는 공개 생성자로 만든 k = 1 params 와 같은 상수 (소수 · ψ · Δ · HPS 보조
    /// basis) 를 갖고, key-switching modulus 만 없다 (special prime 탐색 · NTT table 생성 없음).
    #[test]
    fn single_prime_view_is_the_k1_params_without_a_key_switching_modulus() {
        let u = crate::SecretDist::UniformTernary;
        let q = lattice_math::primes::N1024_Q50;
        let view = RnsBfvParams::try_single_prime(1024, q, None, 257, u, 21).unwrap();
        let full = RnsBfvParams::try_new_auto_psi(1024, vec![q], 257, u, 21).unwrap();
        assert!(view.key_switch.is_none() && full.key_switch.is_some());
        assert_eq!((view.k(), view.primes(), view.psis(), view.delta_rns()), (1, full.primes(), full.psis(), full.delta_rns()));
        assert_eq!(view.hps().aux_primes(), full.hps().aux_primes());
        assert_eq!(view.delta_rns()[0], q / 257);
        // ψ 를 직접 주는 경로와 검증 오류는 공개 생성자와 같다.
        let psi = full.psis()[0];
        assert_eq!(RnsBfvParams::try_single_prime(1024, q, Some(psi), 257, u, 21).unwrap().psis(), [psi]);
        assert_eq!(
            RnsBfvParams::try_single_prime(1024, q, Some(1), 257, u, 21).err(),
            Some(ParamError::NotPrimitiveRoot { q, psi: 1 })
        );
    }

    /// PERF-9: 하위 level params 는 상위 level 의 NTT table 을 공유하고 (다시 만들지 않음), 처음부터 만든 같은
    /// level 의 params 와 같은 상수 · 같은 연산 결과를 낸다. 61-bit 최상위 NTT 소수가 data prime 이라 level 마다
    /// HPS 보조 소수 목록이 달라지는 경우 포함.
    #[test]
    fn lower_level_shares_tables_and_matches_a_fresh_build() {
        use crate::rns_bfv::{encrypt::try_encrypt, keygen, mod_switch::try_next_level_params, ops::try_hom_mul};
        use rand_chacha::rand_core::SeedableRng;
        let u = crate::SecretDist::UniformTernary;
        let n = 64;
        let top61: Vec<u64> = lattice_math::primes::ntt_primes_below(61, n).take(4).collect();
        let small: Vec<u64> = lattice_math::primes::ntt_primes_below(40, n).take(4).collect();
        // (b): 마지막 data prime 이 61-bit 최상위 소수 → 하위 level 에서는 그 소수가 HPS 보조 basis 로 들어간다.
        for primes in [small.clone(), vec![small[0], small[1], top61[1], top61[0]]] {
            let top = RnsBfvParams::try_new_auto_psi(n, primes.clone(), 257, u, 21).unwrap();
            let mut level = top.clone();
            while level.k() > 1 {
                let low = try_next_level_params(&level).unwrap();
                let k = low.k();
                let fresh = RnsBfvParams::try_with_special_prime(n, primes[..k].to_vec(), top.special_prime(), 257, u, 21).unwrap();
                assert!(Arc::ptr_eq(&low.ntt_all, &top.ntt_all), "data-prime tables are shared");
                assert!(Arc::ptr_eq(&low.key_switch().ntt, &top.key_switch().ntt));
                assert_eq!(low.ntt_tables().len(), k);
                assert_eq!((low.primes(), low.psis(), low.delta_rns()), (fresh.primes(), fresh.psis(), fresh.delta_rns()));
                assert_eq!(low.hps().aux_primes(), fresh.hps().aux_primes());
                assert_eq!(low.total_modulus_bits(), fresh.total_modulus_bits());
                // 같은 seed → 같은 키 · 암호문 · 곱.
                let run = |p: &RnsBfvParams| {
                    let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x61; 32]);
                    let (_, pk) = keygen(&mut rng, p);
                    let ct = try_encrypt(&mut rng, p, &pk, &vec![3u64; n]).unwrap();
                    try_hom_mul(p, &ct, &ct).unwrap()
                };
                assert_eq!(run(&low), run(&fresh), "k = {k}");
                level = low;
            }
        }
    }

    // deprecated panic wrapper 의 동작 (같은 검증 + panic) 을 고정하는 테스트 — 결정 A3.
    #[allow(deprecated)]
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
        // Q > 2^127 도 이제 허용 (SEAL 3 prime ≈ 2^109 × 50-bit prime ≈ 2^159).
        let mut big = lattice_math::primes::SEAL_N4096_Q_PRIMES.to_vec();
        big.push(lattice_math::primes::N1024_Q50);
        let p = RnsBfvParams::try_new_auto_psi(1024, big, 2, u, 1).expect("Q ≈ 2^159 accepted");
        assert!(p.basis.q_total().is_none() && p.basis.q_bits() > 127);
        assert!(RnsBfvParams::try_new_auto_psi(4, vec![17, 41], 8, u, 1).is_ok());
    }

    /// BFV-2 회귀: `try_new*` 가 `Ok` 면 하위 계층 assert 가 걸리지 않고, 걸릴 입력은 `Err` 다.
    #[test]
    fn try_new_contract_holds_at_the_extremes() {
        use crate::error::{ParamError as E, MAX_DEGREE};
        let u = crate::SecretDist::UniformTernary;
        // (1) n = 2^63: `2·n` 이 0 으로 wrap → `% 0` panic 이었다.
        for n in [1usize << 63, 1usize << 18, MAX_DEGREE << 1] {
            assert_eq!(RnsBfvParams::try_new_auto_psi(n, vec![12289], 2, u, 21).err(), Some(E::DegreeTooLarge(n)));
            assert_eq!(RnsBfvParams::try_new(n, vec![12289], vec![3], 2, u, 21).err(), Some(E::DegreeTooLarge(n)));
            assert_eq!(crate::BfvParams::try_new(n, 12289, 2, 3, u, 21).err(), Some(E::DegreeTooLarge(n)));
            assert_eq!(crate::BfvParams::try_new_auto_psi(n, 12289, 2, u, 21).err(), Some(E::DegreeTooLarge(n)));
            assert_eq!(
                RnsBfvParams::try_with_special_prime(n, vec![12289], 40961, 2, u, 21).err(),
                Some(E::DegreeTooLarge(n))
            );
        }
        // (2) 62-bit 소수 62 개 이상: HPS 보조 basis 가 64 개를 넘어 `BaseConverter::new` 가 assert 였다.
        let primes: Vec<u64> = lattice_math::primes::ntt_primes_below(62, 2).take(64).collect();
        for k in [62usize, 63, 64] {
            let r = RnsBfvParams::try_new_auto_psi(2, primes[..k].to_vec(), 3, u, 1);
            assert_eq!(r.err(), Some(E::PrimeCount(k)), "k = {k}");
        }
        // 61 개는 보조 소수 정확히 64 개 → 생성되고 실제로 동작.
        let p = RnsBfvParams::try_new_auto_psi(2, primes[..61].to_vec(), 3, u, 1).expect("k = 61 fits");
        assert_eq!(p.hps.aux_primes().len(), 64);
        use rand_chacha::rand_core::SeedableRng;
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x62; 32]);
        let (sk, pk) = crate::rns_bfv::keygen(&mut rng, &p);
        let rk = crate::rns_bfv::relin::try_keygen_relin(&mut rng, &p, &sk).unwrap();
        let ct = crate::rns_bfv::encrypt::try_encrypt(&mut rng, &p, &pk, &[2, 1]).unwrap();
        let sq = crate::rns_bfv::relin::try_relinearize(&p, &crate::rns_bfv::ops::try_hom_mul(&p, &ct, &ct).unwrap(), &rk).unwrap();
        // (2 + X)² = 4 + 4X + X² ≡ 1 + X − 1 = X (mod X² + 1, 3)
        assert_eq!(crate::rns_bfv::decrypt::try_decrypt(&p, &sk, &sq).unwrap(), vec![0, 1]);
        // 65 개는 여전히 개수 자체로 거부.
        let mut too_many = primes.clone();
        too_many.push(5);
        assert_eq!(RnsBfvParams::try_new_auto_psi(2, too_many, 3, u, 1).err(), Some(E::PrimeCount(65)));
        // (3) 가장 큰 차수도 생성 가능 (작은 소수 1 개로 — table 만 만든다).
        let q = {
            let step = 2 * MAX_DEGREE as u64;
            let mut c = (1u64 << 30) / step * step + 1;
            while !lattice_math::primes::is_prime_u64(c) {
                c += step;
            }
            c
        };
        assert!(RnsBfvParams::try_new_auto_psi(MAX_DEGREE, vec![q], 2, u, 21).is_ok());
    }

    /// BFV-1: special prime 은 params 의 일부이고 검증된다.
    #[test]
    fn special_prime_constructors_and_validation() {
        use crate::error::ParamError as E;
        let u = crate::SecretDist::UniformTernary;
        // n = 4 (2N = 8): 17, 41, 73, 97 은 ≡ 1 mod 8.
        let p = RnsBfvParams::try_with_special_prime(4, vec![17, 41], 97, 2, u, 1).unwrap();
        assert_eq!((p.k(), p.special_prime()), (2, 97));
        assert_eq!(p.total_modulus_bits(), 5 + 6 + 7);
        let q = RnsBfvParams::try_from_coeff_modulus(4, vec![17, 41, 97], 2, u, 1).unwrap();
        assert_eq!((q.basis.primes().to_vec(), q.special_prime()), (vec![17, 41], 97));
        // 기본 생성자: 61-bit 최대 NTT 소수.
        let auto = RnsBfvParams::try_new_auto_psi(4, vec![17, 41], 2, u, 1).unwrap();
        let sp = auto.special_prime();
        assert!(sp >> 60 == 1 && sp % 8 == 1 && lattice_math::primes::is_prime_u64(sp));
        assert_eq!(auto.total_modulus_bits(), 5 + 6 + 61);

        let bad = |sp: u64| RnsBfvParams::try_with_special_prime(4, vec![17, 41], sp, 2, u, 1).err();
        assert_eq!(bad(17), Some(E::BadSpecialPrime(17)), "duplicate of a data prime");
        assert_eq!(bad(13), Some(E::BadSpecialPrime(13)), "13 ≢ 1 mod 8");
        assert_eq!(bad(25), Some(E::BadSpecialPrime(25)), "composite");
        assert_eq!(bad(0), Some(E::BadSpecialPrime(0)));
        assert_eq!(bad(u64::MAX), Some(E::BadSpecialPrime(u64::MAX)), "≥ 2^62");
        assert_eq!(
            RnsBfvParams::try_with_special_prime(4, vec![7681, 12289], 17, 2, u, 9).err(),
            Some(E::EtaOutOfRange { eta: 9, min_q: 17 }),
            "2η must stay below P as well"
        );
        assert_eq!(RnsBfvParams::try_from_coeff_modulus(4, vec![17], 2, u, 1).err(), Some(E::PrimeCount(1)));
        assert_eq!(RnsBfvParams::try_from_coeff_modulus(4, vec![], 2, u, 1).err(), Some(E::PrimeCount(0)));
    }

    /// 큰 t 회귀: `Δ ≥ 2` 만으로는 fresh 암호문도 복호할 수 없는 파라미터가 생성됐다 (fuzz: t ≈ 2^61.5, Q ≈ 2^89 —
    /// `(Q mod t)·m` 항이 Q/2 를 넘는다). 수정 전엔 아래 `try_*` 가 전부 `Ok` 였다.
    #[test]
    fn rejects_plaintext_modulus_too_large_to_decrypt() {
        use crate::error::{fresh_noise_bound, ParamError as E};
        let u = crate::SecretDist::UniformTernary;
        let ntt_primes = |n: usize, bits: u32, count: usize| -> Vec<u64> {
            lattice_math::primes::ntt_primes_below(bits, n).take(count).collect()
        };
        // (1) fuzz 가 찾은 모양: Q ≈ 2^89 (45 + 45 bit), t ≈ 2^61.5 → Δ ≈ 2^27.5 ≥ 2 인데 t² ≈ 2^123 ≫ Q.
        let t = (3_037_000_499u64 * 1_000_000_007) | 1; // ≈ 2^61.4, 홀수
        assert!(t > 1 << 61);
        let q89 = ntt_primes(8, 45, 2);
        assert_eq!(
            RnsBfvParams::try_new_auto_psi(8, q89.clone(), t, u, 1).err(),
            Some(E::PlaintextModulusTooLarge { t })
        );
        assert_eq!(
            RnsBfvParams::try_with_special_prime(8, q89.clone(), ntt_primes(8, 50, 1)[0], t, u, 1).err(),
            Some(E::PlaintextModulusTooLarge { t })
        );
        let q50 = ntt_primes(8, 50, 1)[0];
        let t40 = (1u64 << 40) + 15;
        assert_eq!(crate::BfvParams::try_new_auto_psi(8, q50, t40, u, 1).err(), Some(E::PlaintextModulusTooLarge { t: t40 }));
        // 같은 t 도 Q 가 충분하면 (≈ 2^135 > 2·t²) 통과하고 실제로 복호된다 — 최대 평문 t − 1 포함.
        let big = RnsBfvParams::try_new_auto_psi(8, ntt_primes(8, 45, 3), t, u, 1).expect("Q ≈ 2^135 fits t ≈ 2^61.4");
        use rand_chacha::rand_core::SeedableRng;
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x7A; 32]);
        let (sk, pk) = crate::rns_bfv::keygen(&mut rng, &big);
        let m: Vec<u64> = (0..8u64).map(|i| t - 1 - i).collect();
        let ct = crate::rns_bfv::encrypt::try_encrypt(&mut rng, &big, &pk, &m).unwrap();
        assert_eq!(crate::rns_bfv::decrypt::try_decrypt(&big, &sk, &ct).unwrap(), m);

        // (2) 경계가 정확히 `2·(t·B + (t − 1)²) < Q`: n = 4, η = 1 → B = 9, t = 8 → 242. 241 은 거부, 257 은 통과.
        assert_eq!(fresh_noise_bound(4, 1), 9);
        assert_eq!(fresh_noise_bound(1024, 21), 8 * 120); // ⌊√(21·4099/6)⌋ = 119
        assert_eq!(fresh_noise_bound(32768, 32), 8 * 837);
        assert_eq!(crate::BfvParams::try_new_auto_psi(4, 241, 8, u, 1).err(), Some(E::PlaintextModulusTooLarge { t: 8 }));
        assert_eq!(RnsBfvParams::try_new_auto_psi(4, vec![241], 8, u, 1).err(), Some(E::PlaintextModulusTooLarge { t: 8 }));
        // (3) 통과한 경계 파라미터 (q = 257: B 가 최악 상한이라 **항상** 맞아야 한다) 에서 fresh 복호 500 회.
        let edge = crate::BfvParams::try_new_auto_psi(4, 257, 8, u, 1).expect("242 < 257");
        let (sk, pk) = crate::keygen(&mut rng, &edge);
        for trial in 0..500u64 {
            let m: Vec<u64> = (0..4).map(|i| if trial % 2 == 0 { 7 } else { (trial * 5 + i) % 8 }).collect();
            let ct = crate::encrypt::try_encrypt(&mut rng, &edge, &pk, &m).unwrap();
            assert_eq!(crate::decrypt::try_decrypt(&edge, &sk, &ct).unwrap(), m, "trial {trial}");
        }
    }

    // deprecated panic wrapper 의 동작 (같은 검증 + panic) 을 고정하는 테스트 — 결정 A3.
    #[allow(deprecated)]
    #[test]
    #[should_panic(expected = "too large for smallest prime")]
    fn rejects_eta_too_large_for_smallest_prime() {
        let _ = RnsBfvParams::new_auto_psi(4, vec![17, 7681], 3, crate::SecretDist::UniformTernary, 9);
    }

    #[test]
    fn build_two_prime_basis() {
        // n=4, primes both ≡ 1 mod 8. 17 and 41 both qualify (17-1=16=2^4, 41-1=40=8*5).
        let params = RnsBfvParams::try_new_auto_psi(4, vec![17, 41], 8, crate::SecretDist::UniformTernary, 1).unwrap();
        assert_eq!(params.n, 4);
        assert_eq!(params.k(), 2);
        assert_eq!(params.basis.q_total(), Some(17 * 41));
        // Δ should equal floor(697 / 8) = 87. In RNS: 87 mod 17, 87 mod 41.
        assert_eq!(params.delta_rns, vec![87 % 17, 87 % 41]);
    }

    #[test]
    fn build_three_prime_basis_for_n4096() {
        // n=4 with 3 small primes for testing RNS structure.
        let primes = vec![17u64, 41, 73]; // all ≡ 1 mod 8
        let params = RnsBfvParams::try_new_auto_psi(4, primes, 8, crate::SecretDist::UniformTernary, 1).unwrap();
        assert_eq!(params.k(), 3);
    }
}
