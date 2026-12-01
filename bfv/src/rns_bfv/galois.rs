//! Galois 자기동형 — batching slot 회전 (SEAL `rotate_rows` / `rotate_columns` 와 같은 의미).
//!
//! `σ_g : a(X) → a(X^g) mod (X^N + 1)` (g 홀수) 는 평문의 slot 을 permute 한다. [`crate::encoder::BatchEncoder`]
//! 의 행렬 배치 (`encode_matrix`, SEAL 과 같음) 에서:
//! - `g = 3^k mod 2N` → 각 행을 **왼쪽으로 k 칸** 회전 (k < 0 이면 `3^{N/2 + k}` = 오른쪽).
//! - `g = 2N − 1` → 두 행 교환 (`rotate_columns`).
//!
//! 암호문에 σ_g 를 성분별로 적용하면 `c0(X^g) + c1(X^g)·s(X^g)` — 비밀이 `s(X^g)` 로 바뀐다. 그래서
//! `c1(X^g)` 를 `s(X^g) → s` key-switching key ([`super::relin::KeySwitchKey`], relin 과 같은 special-prime
//! hybrid 방식) 로 바꿔 `(c0(X^g) + δ_b, δ_a)` 를 만든다. 잡음 비용: special prime 이 61 bit 면 ≤ 1 bit,
//! SEAL 구조 (P ≈ q_i) 면 fresh 암호문에서 ≈ 3 bit (SEAL 과 동일 — `dir/noise-notes.md` §3.5).
//!
//! 2026-11-10: SEAL 4.3.2 `rotate_rows` / `rotate_columns` 와 대조 (`bfv/tests/cross_check_seal.rs` 시나리오 7).

use alloc::vec::Vec;
use lattice_math::rns_poly::RnsPoly;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use super::ciphertext::RnsCiphertext;
use super::keygen::RnsSecretKey;
use super::params::RnsBfvParams;
use super::relin::{key_switch, keyswitch_keygen, secret_signed, KeySwitchKey, KsSource};
use crate::error::{Error, ParamError};

extern crate alloc;

/// SEAL `GaloisTool::get_elt_from_step` 와 같은 규칙: step 0 → `2N − 1` (열 교환), 그 외 행 회전.
///
/// `n` 은 2 의 거듭제곱 (2 ≤ N ≤ [`crate::error::MAX_DEGREE`]), `|step| < N/2` — 아니면 panic
/// (`Result` 판은 [`try_galois_elt_from_step`]).
/// `3^k mod 2N` 은 square-and-multiply (O(log N)). 이전 구현은 `step.abs()` (release 에서 `i64::MIN` 이
/// 그대로 음수) 와 k 번 반복 곱이라 `step = i64::MIN` 에서 ~2^63 회 loop 로 멈췄다 (BFV-2).
#[deprecated(since = "0.2.0", note = "use try_galois_elt_from_step: returns bfv::Error instead of panicking on invalid input")]
pub fn galois_elt_from_step(n: usize, step: i64) -> u64 {
    try_galois_elt_from_step(n, step).unwrap_or_else(|e| panic!("galois_elt_from_step: {e}"))
}

/// [`galois_elt_from_step`] 의 `Result` 판: N 이 2 의 거듭제곱이 아니면 [`ParamError::DegreeNotPowerOfTwo`],
/// N > 2^17 이면 [`ParamError::DegreeTooLarge`], `|step| ≥ N/2` 이면 [`Error::InvalidRotation`].
pub fn try_galois_elt_from_step(n: usize, step: i64) -> Result<u64, Error> {
    if n < 2 || !n.is_power_of_two() {
        return Err(ParamError::DegreeNotPowerOfTwo(n).into());
    }
    if n > crate::error::MAX_DEGREE {
        return Err(ParamError::DegreeTooLarge(n).into());
    }
    let m = 2 * n as u64;
    if step == 0 {
        return Ok(m - 1);
    }
    let half = (n / 2) as u64;
    if step.unsigned_abs() >= half {
        return Err(Error::InvalidRotation(step));
    }
    // step < 0 → 3^(N/2 − |step|) (3 의 위수가 N/2).
    let mut k = if step < 0 { half - step.unsigned_abs() } else { step as u64 };
    // m ≤ 2^18 → 곱이 2^36 미만.
    let (mut base, mut acc) = (3 % m, 1u64);
    while k != 0 {
        if k & 1 == 1 {
            acc = acc * base % m;
        }
        base = base * base % m;
        k >>= 1;
    }
    Ok(acc)
}

/// g 가 `X → X^g` 자기동형의 지수로 유효한지: 홀수, `1 ≤ g < 2N`. (짝수 g 는 permutation 이 아니라 계수가
/// 겹쳐 조용히 틀린 다항식이 된다.)
fn check_galois_element(n: usize, g: u64) -> Result<(), Error> {
    if g % 2 == 1 && g < 2 * n as u64 {
        Ok(())
    } else {
        Err(Error::InvalidGaloisElement(g))
    }
}

/// 계수 벡터에 σ_g 적용 (부호 있는 permutation): 계수 j → 위치 `j·g mod 2N` (≥ N 이면 −).
fn apply_galois_coeffs<T: Copy>(src: &[T], g: u64, neg: impl Fn(T) -> T, zero: T) -> Vec<T> {
    let n = src.len();
    let m = 2 * n as u64;
    let mut out = alloc::vec![zero; n];
    for (j, &c) in src.iter().enumerate() {
        let e = (j as u64 * g) % m;
        if e < n as u64 {
            out[e as usize] = c;
        } else {
            out[(e - n as u64) as usize] = neg(c);
        }
    }
    out
}

/// σ_g 의 **NTT 도메인** permutation 표 (PERF-4): `NTT(a(X^g))[i] = NTT(a)[perm[i]]`.
///
/// 이 crate 의 forward NTT ([`lattice_math::ntt::ntt_forward`], bit-reversed 출력) 는 index i 에 평가값
/// `a(ψ^{2·br(i)+1})` 을 둔다. `a(X^g)` 를 같은 점에서 평가하면 `a(ψ^{g·(2·br(i)+1)})` — 지수
/// `g·(2·br(i)+1) mod 2N` 은 다시 홀수 `2·e + 1` 이므로 원래 NTT 의 index `br(e)` 에 있는 값이다. 부호 처리도,
/// modulus 도 필요 없고 (모든 prime 에 같은 표), 계수 도메인판 (INTT → 부호 있는 permutation → NTT) 과
/// bit-exact — 테스트 `ntt_domain_permutation_matches_coefficient_domain`.
fn galois_ntt_permutation(n: usize, g: u64) -> Vec<u32> {
    debug_assert!(n.is_power_of_two() && (2..=crate::error::MAX_DEGREE).contains(&n) && g % 2 == 1);
    let log_n = n.trailing_zeros();
    let br = |x: u32| x.reverse_bits() >> (32 - log_n);
    let mask = 2 * n as u64 - 1;
    // 2N ≤ 2^18, g < 2N → 곱이 2^36 미만.
    (0..n as u32).map(|i| br(((((2 * br(i) as u64 + 1) * g) & mask) >> 1) as u32)).collect()
}

/// 다항식 (NTT 도메인) 에 σ_g 적용 — slot permutation 만 (INTT / NTT 없음, 이전엔 다항식마다 2k 회).
fn apply_galois_poly(p: &RnsPoly, perm: &[u32]) -> RnsPoly {
    RnsPoly { residues: p.residues.iter().map(|r| perm.iter().map(|&src| r[src as usize]).collect()).collect() }
}

/// Galois key 집합 — Galois 원소 g 마다 `s(X^g) → s` key-switching key.
///
/// 만드는 길은 [`keygen_galois`] 와, 외부에서 받은 키를 검증하는 [`GaloisKeys::try_from_parts`] 뿐이다.
/// `Debug` 는 원소 목록과 키의 모양만 출력한다.
#[derive(Clone)]
pub struct GaloisKeys {
    keys: Vec<(u64, KeySwitchKey)>,
    /// `perms[i]` = `keys[i]` 의 원소 g 에 대한 NTT 도메인 permutation 표 ([`galois_ntt_permutation`]) —
    /// 회전마다 다시 만들지 않는다. 공개값 (g 와 N 만의 함수).
    perms: Vec<Vec<u32>>,
}

impl core::fmt::Debug for GaloisKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GaloisKeys").field("keys", &self.keys).finish()
    }
}

impl GaloisKeys {
    /// 외부에서 받은 `(Galois 원소, key)` 목록으로 생성 — `params` 는 키를 만든 level 의 것.
    /// [`Self::validate`] 를 통과해야 한다.
    pub fn try_from_parts(params: &RnsBfvParams, keys: Vec<(u64, KeySwitchKey)>) -> Result<Self, Error> {
        let mut gk = Self { keys, perms: Vec::new() };
        gk.validate(params)?;
        gk.perms = gk.keys.iter().map(|(g, _)| galois_ntt_permutation(params.n, *g)).collect();
        Ok(gk)
    }

    /// 검증 (BFV-3): 원소마다 홀수 · `< 2N` · 중복 없음 ([`Error::InvalidGaloisElement`]), 각 key 는
    /// [`KeySwitchKey::validate`]. `params` 는 키 생성 level 또는 그 하위 level.
    pub fn validate(&self, params: &RnsBfvParams) -> Result<(), Error> {
        for (i, (g, key)) in self.keys.iter().enumerate() {
            check_galois_element(params.n, *g)?;
            if self.keys[..i].iter().any(|(e, _)| e == g) {
                return Err(Error::InvalidGaloisElement(*g));
            }
            key.validate(params)?;
        }
        Ok(())
    }

    /// Galois 원소 g 의 key (없으면 `None` — 이전의 내부 `get` 은 panic 했다).
    pub fn get(&self, g: u64) -> Option<&KeySwitchKey> {
        self.keys.iter().find(|(e, _)| *e == g).map(|(_, k)| k)
    }

    /// 원소 g 의 key 와 NTT 도메인 permutation 표.
    fn get_with_permutation(&self, g: u64) -> Option<(&KeySwitchKey, &[u32])> {
        let i = self.keys.iter().position(|(e, _)| *e == g)?;
        Some((&self.keys[i].1, &self.perms[i]))
    }

    /// 키가 있는 Galois 원소들.
    pub fn elements(&self) -> Vec<u64> {
        self.keys.iter().map(|(e, _)| *e).collect()
    }
}

/// 주어진 회전 step 들 (0 = 열 교환) 에 대한 Galois key 생성. step 이 범위 밖이거나 `sk` 가 다른 level 의 것이면
/// panic — `Result` 판은 [`try_keygen_galois`].
#[deprecated(since = "0.2.0", note = "use try_keygen_galois: returns bfv::Error instead of panicking on invalid input")]
pub fn keygen_galois<R: RngCore + CryptoRng>(rng: &mut R, params: &RnsBfvParams, sk: &RnsSecretKey, steps: &[i64]) -> GaloisKeys {
    try_keygen_galois(rng, params, sk, steps).unwrap_or_else(|e| panic!("rns_bfv::keygen_galois: {e}"))
}

/// [`keygen_galois`] 의 `Result` 판. 같은 Galois 원소가 되는 step 이 여러 번 나오면 key 는 한 번만 만든다.
/// 모든 step 을 먼저 검사하므로 `Err` 면 RNG 를 쓰지 않는다.
pub fn try_keygen_galois<R: RngCore + CryptoRng>(
    rng: &mut R,
    params: &RnsBfvParams,
    sk: &RnsSecretKey,
    steps: &[i64],
) -> Result<GaloisKeys, Error> {
    sk.check_shape(params)?;
    let mut elements: Vec<u64> = Vec::with_capacity(steps.len());
    for &step in steps {
        let g = try_galois_elt_from_step(params.n, step)?;
        if !elements.contains(&g) {
            elements.push(g);
        }
    }
    // s 의 signed 계수는 한 번만 복원해 모든 원소의 키에 쓴다.
    let s_signed = secret_signed(params, sk);
    let keys: Vec<(u64, KeySwitchKey)> = elements
        .into_iter()
        .map(|g| {
            // s(X^g) — ternary 계수의 부호 있는 permutation.
            let s_g: Zeroizing<Vec<i64>> = Zeroizing::new(apply_galois_coeffs(&s_signed, g, |x| -x, 0i64));
            (g, keyswitch_keygen(rng, params, &s_signed, KsSource::Signed(&s_g)))
        })
        .collect();
    let perms = keys.iter().map(|(g, _)| galois_ntt_permutation(params.n, *g)).collect();
    Ok(GaloisKeys { keys, perms })
}

/// 2 성분 암호문에 σ_g 적용 + key switch. 입력이 틀리면 panic — `Result` 판은 [`try_apply_galois`].
#[deprecated(since = "0.2.0", note = "use try_apply_galois: returns bfv::Error instead of panicking on invalid input")]
pub fn apply_galois(params: &RnsBfvParams, ct: &RnsCiphertext, g: u64, gk: &GaloisKeys) -> RnsCiphertext {
    try_apply_galois(params, ct, g, gk).unwrap_or_else(|e| panic!("rns_bfv::apply_galois: {e}"))
}

/// [`apply_galois`] 의 `Result` 판 (BFV-3): 암호문은 정확히 2 성분 + [`RnsCiphertext::validate`], g 는 홀수 ·
/// `< 2N` ([`Error::InvalidGaloisElement`]), g 의 key 가 있어야 하고 ([`Error::MissingGaloisKey`]) params 와
/// 호환돼야 한다 ([`Error::KeyMismatch`]).
pub fn try_apply_galois(
    params: &RnsBfvParams,
    ct: &RnsCiphertext,
    g: u64,
    gk: &GaloisKeys,
) -> Result<RnsCiphertext, Error> {
    ct.validate_dim(params, 2)?;
    check_galois_element(params.n, g)?;
    let (key, perm) = gk.get_with_permutation(g).ok_or(Error::MissingGaloisKey(g))?;
    key.check_compat(params)?;
    let c0 = apply_galois_poly(&ct.components[0], perm);
    let c1 = apply_galois_poly(&ct.components[1], perm);
    let (delta_b, delta_a) = key_switch(params, &c1, key)?;
    let mut c0 = c0;
    c0.add_assign(&delta_b, &params.basis);
    Ok(RnsCiphertext { components: alloc::vec![c0, delta_a] })
}

/// 행 회전 (SEAL `rotate_rows`): step > 0 왼쪽, < 0 오른쪽. `|step| < N/2`, step ≠ 0. 입력이 틀리면 panic —
/// `Result` 판은 [`try_rotate_rows`].
#[deprecated(since = "0.2.0", note = "use try_rotate_rows: returns bfv::Error instead of panicking on invalid input")]
pub fn rotate_rows(params: &RnsBfvParams, ct: &RnsCiphertext, step: i64, gk: &GaloisKeys) -> RnsCiphertext {
    try_rotate_rows(params, ct, step, gk).unwrap_or_else(|e| panic!("rns_bfv::rotate_rows: {e}"))
}

/// [`rotate_rows`] 의 `Result` 판: step = 0 (행 교환은 [`try_rotate_columns`]) 또는 `|step| ≥ N/2` 이면
/// [`Error::InvalidRotation`], 나머지는 [`try_apply_galois`] 와 같다.
pub fn try_rotate_rows(
    params: &RnsBfvParams,
    ct: &RnsCiphertext,
    step: i64,
    gk: &GaloisKeys,
) -> Result<RnsCiphertext, Error> {
    if step == 0 {
        return Err(Error::InvalidRotation(0));
    }
    try_apply_galois(params, ct, try_galois_elt_from_step(params.n, step)?, gk)
}

/// 두 행 교환 (SEAL `rotate_columns`). 입력이 틀리면 panic — `Result` 판은 [`try_rotate_columns`].
#[deprecated(since = "0.2.0", note = "use try_rotate_columns: returns bfv::Error instead of panicking on invalid input")]
pub fn rotate_columns(params: &RnsBfvParams, ct: &RnsCiphertext, gk: &GaloisKeys) -> RnsCiphertext {
    try_rotate_columns(params, ct, gk).unwrap_or_else(|e| panic!("rns_bfv::rotate_columns: {e}"))
}

/// [`rotate_columns`] 의 `Result` 판 ([`try_apply_galois`] 와 같은 오류).
pub fn try_rotate_columns(params: &RnsBfvParams, ct: &RnsCiphertext, gk: &GaloisKeys) -> Result<RnsCiphertext, Error> {
    try_apply_galois(params, ct, try_galois_elt_from_step(params.n, 0)?, gk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoder::BatchEncoder;
    use crate::rns_bfv::decrypt::{try_decrypt, try_invariant_noise_budget};
    use crate::rns_bfv::encrypt::try_encrypt;
    use crate::rns_bfv::keygen::keygen;
    use lattice_math::primes::find_primitive_2n_root;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn rotations_permute_matrix_slots_like_seal() {
        let (n, t) = (1024usize, 65537u64);
        let p = RnsBfvParams::try_new_auto_psi(n, vec![0x3FFFFFFFFC001, 0x3FFFFFFF000001], t, crate::SecretDist::UniformTernary, 21).unwrap();
        let enc = BatchEncoder::try_new(n, t, find_primitive_2n_root(n, t)).unwrap();
        let mut rng = ChaCha20Rng::from_seed([0x9A; 32]);
        let (sk, pk) = keygen(&mut rng, &p);
        let gk = try_keygen_galois(&mut rng, &p, &sk, &[1, 5, -3, 0]).unwrap();
        let slots: Vec<u64> = (0..n as u64).map(|i| i * 31 + 7).collect();
        let ct = try_encrypt(&mut rng, &p, &pk, &enc.try_encode_matrix(&slots).unwrap()).unwrap();
        let row = n / 2;
        let before = try_invariant_noise_budget(&p, &sk, &ct).unwrap();
        for step in [1i64, 5, -3] {
            let r = try_rotate_rows(&p, &ct, step, &gk).unwrap();
            let got = enc.try_decode_matrix(&try_decrypt(&p, &sk, &r).unwrap()).unwrap();
            let want: Vec<u64> = (0..n)
                .map(|i| slots[(i / row) * row + ((i % row) as i64 + step).rem_euclid(row as i64) as usize])
                .collect();
            assert_eq!(got, want, "rotate_rows({step})");
            assert!(before - try_invariant_noise_budget(&p, &sk, &r).unwrap() <= 1, "rotation must cost ≤ 1 bit");
        }
        let sw = enc.try_decode_matrix(&try_decrypt(&p, &sk, &try_rotate_columns(&p, &ct, &gk).unwrap()).unwrap()).unwrap();
        let want: Vec<u64> = (0..n).map(|i| slots[(i + row) % n]).collect();
        assert_eq!(sw, want, "rotate_columns swaps the rows");
    }

    /// PERF-4: NTT 도메인 permutation 이 계수 도메인판 (INTT → 부호 있는 permutation → NTT — 이전 구현) 과
    /// bit-exact. 모든 홀수 g (작은 N) 와 회전에 쓰는 g (큰 N), 서로 다른 소수에서.
    #[test]
    fn ntt_domain_permutation_matches_coefficient_domain() {
        use lattice_math::sampler::sample_uniform_poly;
        let u = crate::SecretDist::UniformTernary;
        let mut rng = ChaCha20Rng::from_seed([0x9B; 32]);
        let coefficient_domain = |params: &RnsBfvParams, p: &RnsPoly, g: u64| -> RnsPoly {
            let residues = p
                .to_coeff(params.ntt_tables())
                .residues
                .iter()
                .zip(params.basis.moduli())
                .map(|(r, m)| apply_galois_coeffs(r, g, |x| m.neg(x), 0u64))
                .collect();
            RnsPoly { residues }.into_ntt(params.ntt_tables())
        };
        let small = [
            RnsBfvParams::try_new_auto_psi(2, vec![17, 41], 2, u, 1).unwrap(),
            RnsBfvParams::try_new_auto_psi(4, vec![17, 41], 2, u, 1).unwrap(),
            RnsBfvParams::try_new_auto_psi(16, vec![7681, 65537, 12289], 8, u, 1).unwrap(),
        ];
        for p in &small {
            let poly = RnsPoly { residues: p.basis.primes().iter().map(|&q| sample_uniform_poly(&mut rng, p.n, q)).collect() };
            for g in (1..2 * p.n as u64).step_by(2) {
                let perm = galois_ntt_permutation(p.n, g);
                assert_eq!(apply_galois_poly(&poly, &perm), coefficient_domain(p, &poly, g), "n={} g={g}", p.n);
            }
        }
        let big = RnsBfvParams::try_new_auto_psi(1024, vec![0x3FFFFFFFFC001, 0x3FFFFFFF000001], 65537, u, 21).unwrap();
        let poly = RnsPoly { residues: big.basis.primes().iter().map(|&q| sample_uniform_poly(&mut rng, big.n, q)).collect() };
        for step in [0i64, 1, -1, 5, 511, -511] {
            let g = try_galois_elt_from_step(big.n, step).unwrap();
            let perm = galois_ntt_permutation(big.n, g);
            // permutation 이어야 한다 (모든 index 가 정확히 한 번).
            let mut seen = vec![false; big.n];
            perm.iter().for_each(|&i| seen[i as usize] = true);
            assert!(seen.iter().all(|&b| b));
            assert_eq!(apply_galois_poly(&poly, &perm), coefficient_domain(&big, &poly, g), "step {step}");
        }
    }

    /// BFV-2 회귀: 극단 step 이 hang / wrap 없이 즉시 panic, 정상 step 은 이전 (반복 곱) 구현과 같은 값.
    // deprecated panic wrapper 의 동작 (같은 검증 + panic) 을 고정하는 테스트 — 결정 A3.
    #[allow(deprecated)]
    #[test]
    fn galois_elt_from_step_handles_extreme_steps() {
        for step in [i64::MIN, i64::MIN + 1, i64::MAX, 2048, -2048] {
            assert!(std::panic::catch_unwind(|| galois_elt_from_step(4096, step)).is_err(), "step {step}");
        }
        assert!(std::panic::catch_unwind(|| galois_elt_from_step(1usize << 63, 1)).is_err());
        assert!(std::panic::catch_unwind(|| galois_elt_from_step(12, 1)).is_err());
        for n in [4usize, 16, 4096] {
            let (m, half) = (2 * n as u64, (n / 2) as i64);
            for step in (1 - half)..half {
                if step == 0 {
                    continue;
                }
                let k = if step < 0 { half + step } else { step } as u64;
                let naive = (0..k).fold(1u64, |acc, _| acc * 3 % m);
                assert_eq!(try_galois_elt_from_step(n, step).unwrap(), naive, "n={n} step={step}");
            }
        }
        assert_eq!(try_galois_elt_from_step(2, 0).unwrap(), 3);
    }

    #[test]
    fn galois_elements_match_seal_rule() {
        assert_eq!(try_galois_elt_from_step(4096, 0).unwrap(), 8191);
        assert_eq!(try_galois_elt_from_step(4096, 1).unwrap(), 3);
        assert_eq!(try_galois_elt_from_step(4096, 2).unwrap(), 9);
        // −1 → 3^(N/2 − 1) mod 2N; 3^(N/2) ≡ 1 (mod 2N) 이므로 3^(−1).
        let g = try_galois_elt_from_step(4096, -1).unwrap();
        assert_eq!(g * 3 % 8192, 1);
    }
}
