//! Multi-prime relinearization — **hybrid key switching with a special prime** (SEAL 방식).
//! REVIEW R-21, 결정 B8.
//!
//! # 구성
//!
//! 특수 소수 `P` (`≡ 1 mod 2N`, Q 의 소수와 다름) 는 **파라미터의 일부** ([`RnsBfvParams::special_prime`]) —
//! 키마다 고르지 않는다. 키가 `R_{Q·P}` 위의 RLWE 표본이므로 `security_level()` 이 P 까지 센다 (BFV-1).
//! 기본 생성자는 61-bit 최대 NTT 소수를, `from_coeff_modulus` 는 SEAL 처럼 마지막 소수를 쓴다.
//! `ε_i` = Q 의 CRT idempotent (`≡ 1 mod q_i`, `≡ 0 mod q_j (j≠i)`).
//!
//! ```text
//! rk_i = (b_i, a_i) ∈ R_{QP}²,   b_i = −a_i·s + e_i + P·ε_i·s²
//!        RNS 로는: q_i 성분에만 (P mod q_i)·s² 를 더하고, 나머지 q_j·P 성분은 −a_i·s + e_i.
//!
//! relin(c0, c1, c2):
//!   d_i = [c2]_{q_i}  (계수 도메인 residue, 0 ≤ d_i < q_i — 작은 정수로 보고 QP 전체로 그대로 옮김)
//!   (B, A) = Σ_i d_i · rk_i            (mod QP)
//!          → B + A·s = P·c2·s² + Σ d_i·e_i        (Σ d_i ε_i ≡ c2 mod Q 이므로 P·Σ d_i ε_i ≡ P·c2 mod QP)
//!   (c0', c1') = (c0, c1) + ModDown_P(B, A)       (ModDown = round(·/P), mod_switch 와 같은 RNS 식)
//! ```
//!
//! key-switch 잡음 `Σ d_i·e_i ≈ k·q_max·N·σ` 가 `P` 로 나뉘고 (`P ≈ 2^61 ≥ q_max` 면 사라진다), ModDown 의 반올림
//! `≈ ½(1 + ‖s‖₁)` 만 남는다. single-prime base-2^w relin (`crate::relin`) 은 digit 크기 2^w 만큼의 잡음을
//! 그대로 남긴다 (`dir/noise-notes.md` §3.2) — 이것이 SEAL 이 special prime 을 두는 이유다.
//!
//! **하위 level**: `rk_i` 의 `q_0..q_{ℓ−1}, P` 성분만 쓰면 Q' = q_0⋯q_{ℓ−1} 의 idempotent 를 encode 한
//! 키가 된다 (P 성분에는 s² 항이 없으므로). → top-level 키 하나로 mod switch 이후에도 relin 가능.

use alloc::vec;
use alloc::vec::Vec;
use lattice_math::mod_arith::ct_mask;
use lattice_math::ntt::{ntt_forward, ntt_inverse, NttTables};
use lattice_math::rns_poly::RnsPoly;
use lattice_math::sampler::sample_uniform_poly;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use super::ciphertext::RnsCiphertext;
use super::keygen::RnsSecretKey;
use super::mod_switch::divide_round_by_prime;
use super::params::RnsBfvParams;
use crate::error::{check_rows, Error};

extern crate alloc;

/// Special-prime key-switching key `s_from → s` — `k` 개의 `(b_i, a_i)`, 각 성분은 `q_0..q_{k−1}, P` 위의
/// NTT 도메인 residue. relin (`s_from = s²`) 과 Galois 회전 (`s_from = s(X^g)`, [`super::galois`]) 이 공유.
///
/// 필드는 비공개 (BFV-3): 만드는 길은 keygen ([`keygen_relin`], [`super::galois::keygen_galois`]) 과, 외부에서
/// 받은 키를 검증하는 [`KeySwitchKey::try_from_parts`] 뿐이다 — 그래서 "모양이 맞고 residue 가 범위 안" 은 타입의
/// 불변식이고, 연산은 params 와의 호환 (level · basis · special prime · N) 만 다시 확인한다.
/// `Debug` 는 모양만 출력한다 (derive 는 n = 1024, k = 2 에서도 ≈ 16 만 자를 찍었다).
#[derive(Clone)]
pub struct KeySwitchKey {
    /// 키를 만든 params 의 특수 소수 P (`key_switch` 가 params 의 P 와 같은지 확인).
    special_prime: u64,
    /// 키를 만든 level 의 Q 소수들 (하위 level 은 이 prefix 여야 함).
    q_primes: Vec<u64>,
    /// ψ_i of the key's level, one per data prime: the residues are NTT-domain values under these roots
    /// (lower levels must be a prefix). P's root is always the least primitive root, so it needs no entry.
    psis: Vec<u64>,
    /// `keys[i] = (b_i, a_i)`; residues 순서 `[q_0, …, q_{k−1}, P]`.
    keys: Vec<(RnsPoly, RnsPoly)>,
}

impl core::fmt::Debug for KeySwitchKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeySwitchKey")
            .field("k", &self.keys.len())
            .field("n", &self.n())
            .field("special_prime", &self.special_prime)
            .finish()
    }
}

impl KeySwitchKey {
    /// 외부에서 받은 성분으로 생성 — `params` 는 **키를 만든 level** 의 것. `keys[i] = (b_i, a_i)`, 각 다항식은
    /// `[q_0, …, q_{k−1}, P]` 순서의 `k + 1` 행 (NTT 도메인). [`Self::validate`] 와 같은 검사를 한다.
    pub fn try_from_parts(params: &RnsBfvParams, keys: Vec<(RnsPoly, RnsPoly)>) -> Result<Self, Error> {
        let key = Self {
            special_prime: params.special_prime(),
            q_primes: params.basis.primes().to_vec(),
            psis: params.psis.clone(),
            keys,
        };
        if key.keys.len() != params.k() {
            return Err(Error::Dimension { what: "key-switching key components", expected: params.k(), got: key.keys.len() });
        }
        key.validate(params)?;
        Ok(key)
    }

    /// 전체 검증 (BFV-3) — `params` 는 키 생성 level 또는 그 하위 level:
    /// - params 와의 호환 (`params.k() ≤` 키 level, 소수 prefix, special prime, N),
    /// - 성분 수 = 키 level 의 소수 수, 각 `(b_i, a_i)` 가 `k_key + 1` 행 (마지막 = P 행) × N,
    /// - 모든 residue 가 해당 modulus 미만.
    pub fn validate(&self, params: &RnsBfvParams) -> Result<(), Error> {
        self.check_compat(params)?;
        if self.keys.len() != self.q_primes.len() {
            return Err(Error::Dimension {
                what: "key-switching key components",
                expected: self.q_primes.len(),
                got: self.keys.len(),
            });
        }
        let moduli: Vec<u64> = self.q_primes.iter().copied().chain([self.special_prime]).collect();
        for (b, a) in &self.keys {
            check_rows("key-switching key b", &b.residues, &moduli, params.n)?;
            check_rows("key-switching key a", &a.residues, &moduli, params.n)?;
        }
        Ok(())
    }

    /// params 와의 호환만 (O(k)): `params.k() ≤` 키 level, `params` 의 소수가 키 소수의 prefix, special prime
    /// 과 N 이 같음. 모양·범위는 생성 시 보장된 불변식이라 연산마다 다시 훑지 않는다.
    pub(crate) fn check_compat(&self, params: &RnsBfvParams) -> Result<(), Error> {
        let l = params.k();
        if l > self.keys.len() || l > self.q_primes.len() {
            return Err(Error::KeyMismatch("ciphertext level above the key-switching key level"));
        }
        if self.q_primes[..l] != params.basis.primes()[..] {
            return Err(Error::KeyMismatch("key was made for a different basis"));
        }
        if self.special_prime != params.special_prime() {
            return Err(Error::KeyMismatch("key was made for a different special prime"));
        }
        if self.n() != params.n {
            return Err(Error::Dimension { what: "key-switching key", expected: params.n, got: self.n() });
        }
        // Same primes, other ψ: the NTT-domain residues would be read under the wrong table.
        if self.psis.get(..l) != Some(&params.psis[..]) {
            return Err(Error::KeyMismatch("key was made for a different NTT root"));
        }
        Ok(())
    }

    /// 다항식 차수 N (첫 성분 첫 행의 길이).
    fn n(&self) -> usize {
        self.keys.first().and_then(|(b, _)| b.residues.first()).map_or(0, Vec::len)
    }

    /// 키를 만든 params 의 special prime P.
    pub fn special_prime(&self) -> u64 {
        self.special_prime
    }

    /// 키를 만든 level 의 data prime 들 (하위 level 은 이 prefix).
    pub fn level_primes(&self) -> &[u64] {
        &self.q_primes
    }

    /// `keys[i] = (b_i, a_i)`; 각 다항식의 residue 행 순서는 `[q_0, …, q_{k−1}, P]` (NTT 도메인).
    pub fn keys(&self) -> &[(RnsPoly, RnsPoly)] {
        &self.keys
    }
}

/// RNS relinearization key (`s² → s`).
pub type RnsRelinKey = KeySwitchKey;

/// `sk` 의 signed 계수 (|s_j| ≤ 1) — q_0 residue 에서 복원. secret → `Zeroizing`.
///
/// secret 계수에 분기하지 않는다 (BFV-8): `c > q_0/2` 비교 결과를 [`ct_mask`] (optimizer 에 불투명) 로 mask 화해
/// `c − (q_0 & mask)` 를 계산한다. 이전의 `if c > q0 / 2 { … } else { … }` 는 secret 의존 분기였다.
pub(crate) fn secret_signed(params: &RnsBfvParams, sk: &RnsSecretKey) -> Zeroizing<Vec<i64>> {
    let q0 = params.basis.primes()[0];
    let half = q0 / 2;
    Zeroizing::new(
        sk.s_coeff.residues[0].iter().map(|&c| c.wrapping_sub(q0 & ct_mask(c > half)) as i64).collect(),
    )
}

/// `Q·P` 위의 modulus / NTT table 묶음: `q_0, …, q_{k−1}` (params 의 level) 다음에 special prime `P`.
/// key-switching key 의 residue 행 순서와 같다. (REF-15 — 이전엔 keygen / Galois keygen 이 각자 조립했다.)
struct QpBasis<'a> {
    /// `[q_0 … q_{k−1}, P]` 의 table (modulus 는 `tab.modulus()`).
    tables: Vec<&'a NttTables>,
}

impl<'a> QpBasis<'a> {
    fn new(params: &'a RnsBfvParams) -> Self {
        Self { tables: params.ntt_tables().iter().chain([params.special_ntt()]).collect() }
    }

    /// signed 작은 계수 다항식 → QP 각 modulus 의 NTT residue. secret (s, s(X^g), e) 용 → `Zeroizing`.
    fn signed_to_ntt(&self, x: &[i64]) -> Zeroizing<Vec<Vec<u64>>> {
        let mut out = Zeroizing::new(Vec::with_capacity(self.tables.len()));
        for tab in &self.tables {
            out.push(crate::kernel::signed_to_ntt(x, tab));
        }
        out
    }
}

/// key switching 으로 없앨 비밀 `s_from` — 키가 encode 하는 대상.
pub(crate) enum KsSource<'a> {
    /// `s²` (relinearization).
    Square,
    /// signed 계수로 주어진 다항식 (Galois: `s(X^g)`).
    Signed(&'a [i64]),
}

/// Key-switching key `s_from → s` 생성. `s_signed` = [`secret_signed`] 의 결과 (호출자가 한 번 계산해 여러 키에
/// 재사용 — Galois keygen), `source` = 바꿀 대상 비밀.
///
/// RNG 를 쓰는 순서 (성분 i 마다: `e_i`, 그 다음 modulus 별 `a_i`) 는 키의 bit-exact 재현성의 일부다.
pub(crate) fn keyswitch_keygen<R: RngCore + CryptoRng>(
    rng: &mut R,
    params: &RnsBfvParams,
    s_signed: &[i64],
    source: KsSource<'_>,
) -> KeySwitchKey {
    let n = params.n;
    let k = params.k();
    // P 는 params 가 정한다 (검증 완료, table 공유). q_i < P 는 필요 없음 — `p % q_l` 로 줄여 쓴다.
    let p = params.special_prime();
    let qp = QpBasis::new(params);

    let s_qp = qp.signed_to_ntt(s_signed);
    let target: Zeroizing<Vec<Vec<u64>>> = match source {
        KsSource::Square => Zeroizing::new(
            s_qp.iter().zip(&qp.tables).map(|(r, tab)| r.iter().map(|&x| tab.modulus().mul(x, x)).collect()).collect(),
        ),
        KsSource::Signed(x) => qp.signed_to_ntt(x),
    };

    let keys = (0..k)
        .map(|i| {
            // e_i 노출 = s 노출 → zeroize (REVIEW R-07).
            let e = params.error_dist.sample_signed(rng, n);
            let mut b = Vec::with_capacity(k + 1);
            let mut a = Vec::with_capacity(k + 1);
            for (l, tab) in qp.tables.iter().enumerate() {
                let m = tab.modulus();
                // b_l = −a_l·s + e — 공개키와 같은 prime 별 kernel.
                let (mut b_l, a_l) = crate::kernel::public_key_row(sample_uniform_poly(rng, n, m.q()), &s_qp[l], &e, tab);
                if l == i {
                    // q_i 성분에만 (P mod q_i)·s_from 을 더한다 (l < k).
                    let p_mod_ql = p % m.q();
                    for (x, &tv) in b_l.iter_mut().zip(&target[l]) {
                        *x = m.add(*x, m.mul(p_mod_ql, tv));
                    }
                }
                b.push(b_l);
                a.push(a_l);
            }
            (RnsPoly { residues: b }, RnsPoly { residues: a })
        })
        .collect();

    KeySwitchKey { special_prime: p, q_primes: params.basis.primes().to_vec(), psis: params.psis.clone(), keys }
}

/// Relin key 생성 (top-level `params`) — `s² → s`. `sk` 가 다른 level 의 것이면 panic ([`try_keygen_relin`]).
#[deprecated(since = "0.2.0", note = "use try_keygen_relin: returns bfv::Error instead of panicking on invalid input")]
pub fn keygen_relin<R: RngCore + CryptoRng>(rng: &mut R, params: &RnsBfvParams, sk: &RnsSecretKey) -> RnsRelinKey {
    try_keygen_relin(rng, params, sk).unwrap_or_else(|e| panic!("rns_bfv::keygen_relin: {e}"))
}

/// [`keygen_relin`] 의 `Result` 판 — `sk` 의 level 이 `params` 와 다르면 [`Error::Level`].
pub fn try_keygen_relin<R: RngCore + CryptoRng>(
    rng: &mut R,
    params: &RnsBfvParams,
    sk: &RnsSecretKey,
) -> Result<RnsRelinKey, Error> {
    sk.check_shape(params)?;
    Ok(keyswitch_keygen(rng, params, &secret_signed(params, sk), KsSource::Square))
}

/// Key switching: NTT 도메인 다항식 `c` (s_from 의 계수) → `(δ_b, δ_a)` with `δ_b + δ_a·s ≈ c·s_from`.
/// `params` 는 키 생성 level 또는 그 하위 level. `c_ntt` 는 검증된 암호문의 성분이어야 한다 (k 행 × N, 범위 안).
pub(crate) fn key_switch(
    params: &RnsBfvParams,
    c_ntt: &RnsPoly,
    key: &KeySwitchKey,
) -> Result<(RnsPoly, RnsPoly), Error> {
    key.check_compat(params)?;
    let n = params.n;
    let l = params.k();
    let p = params.special_prime();
    let special_ntt: &NttTables = params.special_ntt();
    let k_key = key.keys.len();
    let q_tables: &[NttTables] = params.ntt_tables();

    // d_i = [c]_{q_i} (계수 도메인).
    let c = c_ntt.to_coeff(q_tables);

    // 대상 modulus j (q_0..q_{l−1}, P) 를 바깥 loop 로 (PERF-3):
    // - `Σ_i d_i·key_i` 를 u128 에 지연 누적하고 계수당 Barrett 1 회 (이전: 항마다 Barrett 곱 + add);
    // - i == j 인 digit 의 NTT 는 입력 `c_ntt.residues[j]` 그 자체 → NTT l 회 생략.
    let mut acc_b: Vec<Vec<u64>> = Vec::with_capacity(l + 1);
    let mut acc_a: Vec<Vec<u64>> = Vec::with_capacity(l + 1);
    let mut sum_b = vec![0u128; n];
    let mut sum_a = vec![0u128; n];
    let mut d = vec![0u64; n];
    for (j, tab) in q_tables.iter().chain([special_ntt]).enumerate() {
        // 키 residue index: j (< l) 그대로, P 는 k_key.
        let key_row = if j < l { j } else { k_key };
        let m = tab.modulus();
        let one_shoup = m.shoup(1);
        sum_b.fill(0);
        sum_a.fill(0);
        for (i, d_i) in c.residues.iter().enumerate() {
            let (key_b, key_a) = &key.keys[i];
            let (kb, ka) = (&key_b.residues[key_row], &key_a.residues[key_row]);
            let d_ntt: &[u64] = if i == j {
                &c_ntt.residues[j]
            } else {
                // d_i < q_i: 작은 정수 → modulus j 로 reduce (Shoup w = 1 — 임의의 u64 에 정확) 후 NTT.
                for (o, &x) in d.iter_mut().zip(d_i) {
                    *o = m.mul_shoup(x, 1, one_shoup);
                }
                ntt_forward(&mut d, tab);
                &d
            };
            for ((((sb, sa), &dv), &kbv), &kav) in sum_b.iter_mut().zip(sum_a.iter_mut()).zip(d_ntt).zip(kb).zip(ka) {
                *sb += dv as u128 * kbv as u128;
                *sa += dv as u128 * kav as u128;
            }
            // 항 < 2^124 → LAZY_TERMS 항 + 직전 나머지 (< 2^62) < 2^128. 그 전에 한 번 접는다 (l > 15 일 때만 실행).
            if i % LAZY_TERMS == LAZY_TERMS - 1 && i + 1 < l {
                for s in sum_b.iter_mut().chain(sum_a.iter_mut()) {
                    *s = m.reduce_u128(*s) as u128;
                }
            }
        }
        acc_b.push(sum_b.iter().map(|&x| m.reduce_u128(x)).collect());
        acc_a.push(sum_a.iter().map(|&x| m.reduce_u128(x)).collect());
    }

    // ModDown: round(x / P) mod q_j = (x_j − [x]_P) · P⁻¹  (NTT 도메인에서 선형) — mod switch 와 같은 helper.
    let mod_down = |mut acc: Vec<Vec<u64>>| -> Vec<Vec<u64>> {
        let mut x_p = acc.pop().expect("P residue");
        ntt_inverse(&mut x_p, special_ntt);
        divide_round_by_prime(&x_p, p, &acc, q_tables)
    };
    Ok((RnsPoly { residues: mod_down(acc_b) }, RnsPoly { residues: mod_down(acc_a) }))
}

/// [`key_switch`] 의 지연 누적에서 중간 reduce 없이 더할 수 있는 항 수: 각 항 `d·key < 2^124`
/// (둘 다 `< 2^62`) 이므로 15 항 + 직전 나머지 (`< 2^62`) 가 u128 에 들어간다.
const LAZY_TERMS: usize = 15;

/// 3 성분 → 2 성분. `params` 는 키 생성 level 또는 그 하위 level (`next_level_params` 로 만든 것).
///
/// 입력이 3 성분이 아니거나, 암호문이 검증을 통과하지 못하거나, 키가 params 와 맞지 않으면 panic —
/// `Result` 판은 [`try_relinearize`].
#[deprecated(since = "0.2.0", note = "use try_relinearize: returns bfv::Error instead of panicking on invalid input")]
pub fn relinearize(params: &RnsBfvParams, ct: &RnsCiphertext, rk: &RnsRelinKey) -> RnsCiphertext {
    try_relinearize(params, ct, rk).unwrap_or_else(|e| panic!("rns_bfv::relinearize: {e}"))
}

/// [`relinearize`] 의 `Result` 판 (BFV-3): 암호문은 정확히 3 성분 + [`RnsCiphertext::validate`] (잘린 `c2` 는
/// 이전에 NTT 안쪽에서 panic), 키는 level · basis · special prime 호환 ([`Error::KeyMismatch`]).
pub fn try_relinearize(params: &RnsBfvParams, ct: &RnsCiphertext, rk: &RnsRelinKey) -> Result<RnsCiphertext, Error> {
    ct.validate_dim(params, 3)?;
    let (delta_b, delta_a) = key_switch(params, &ct.components[2], rk)?;
    let mut c0 = ct.components[0].clone();
    let mut c1 = ct.components[1].clone();
    c0.add_assign(&delta_b, &params.basis);
    c1.add_assign(&delta_a, &params.basis);
    Ok(RnsCiphertext { components: vec![c0, c1] })
}

#[cfg(test)]
mod tests {
    use super::*;
    use lattice_math::mod_arith::Modulus;
    use crate::rns_bfv::decrypt::{try_decrypt, try_invariant_noise_budget};
    use crate::rns_bfv::encrypt::try_encrypt;
    use crate::rns_bfv::keygen::keygen;
    use crate::rns_bfv::ops::try_hom_mul;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn params() -> RnsBfvParams {
        // n = 1024, 2 × 50-bit-ish NTT primes, t = 2.
        RnsBfvParams::try_new_auto_psi(1024, vec![0x3FFFFFFFFC001, 0x3FFFFFFF000001], 2, crate::SecretDist::UniformTernary, 21).unwrap()
    }

    #[test]
    fn relin_is_almost_free_and_enables_depth() {
        let p = params();
        let mut rng = ChaCha20Rng::from_seed([0x21; 32]);
        let (sk, pk) = keygen(&mut rng, &p);
        let rk = try_keygen_relin(&mut rng, &p, &sk).unwrap();

        // m = 1 + X → 제곱 반복: (1+X)^(2^d)  (t = 2 에서 Frobenius: 1 + X^(2^d)).
        let mut m = vec![0u64; p.n];
        m[0] = 1;
        m[1] = 1;
        let mut ct = try_encrypt(&mut rng, &p, &pk, &m).unwrap();
        let mut budgets = vec![try_invariant_noise_budget(&p, &sk, &ct).unwrap()];
        for d in 1..=4 {
            let prod = try_hom_mul(&p, &ct, &ct).unwrap();
            let before = try_invariant_noise_budget(&p, &sk, &prod).unwrap();
            ct = try_relinearize(&p, &prod, &rk).unwrap();
            let after = try_invariant_noise_budget(&p, &sk, &ct).unwrap();
            assert_eq!(ct.dim(), 2);
            assert!(before - after <= 1, "relin cost {} bits at depth {d}", before - after);
            let mut expect = vec![0u64; p.n];
            expect[0] = 1;
            expect[1 << d] = 1;
            assert_eq!(try_decrypt(&p, &sk, &ct).unwrap(), expect, "depth {d}");
            budgets.push(after);
        }
        assert!(budgets.windows(2).all(|w| w[0] > w[1]), "budgets {budgets:?}");
    }

    /// `2^bits` 미만의 NTT 소수 `count` 개 (큰 것부터).
    fn ntt_primes_below(n: usize, bits: u32, count: usize) -> Vec<u64> {
        lattice_math::primes::ntt_primes_below(bits, n).take(count).collect()
    }

    /// `ct·ct` (m = 1 + X, t = 2) 를 relin 한 뒤 복호가 맞는지 + relin 이 먹은 budget (bit).
    fn relin_cost(p: &RnsBfvParams, seed: u8) -> u32 {
        let mut rng = ChaCha20Rng::from_seed([seed; 32]);
        let (sk, pk) = keygen(&mut rng, p);
        let rk = try_keygen_relin(&mut rng, p, &sk).unwrap();
        assert_eq!(rk.special_prime, p.special_prime());
        let mut m = vec![0u64; p.n];
        m[0] = 1;
        m[1] = 1;
        let ct = try_encrypt(&mut rng, p, &pk, &m).unwrap();
        let prod = try_hom_mul(p, &ct, &ct).unwrap();
        let out = try_relinearize(p, &prod, &rk).unwrap();
        let mut want = vec![0u64; p.n];
        want[0] = 1;
        want[2] = 1;
        assert_eq!(try_decrypt(p, &sk, &out).unwrap(), want);
        try_invariant_noise_budget(p, &sk, &prod).unwrap() - try_invariant_noise_budget(p, &sk, &out).unwrap()
    }

    /// BFV-1 / BFV-2: data prime 이 special prime **이상**이어도 (이전엔 `keygen_relin` 이 assert 로 panic —
    /// `try_new` 는 `Ok` 였다) key switching 은 정확하다. 잡음은 `q_max / P` 만큼 커진다.
    #[test]
    fn data_primes_at_or_above_the_special_prime_still_relinearize() {
        let n = 1024;
        let u = crate::SecretDist::UniformTernary;
        let top61 = ntt_primes_below(n, 61, 2);
        let top62 = ntt_primes_below(n, 62, 1);
        // (a) 가장 큰 61-bit NTT 소수가 data prime → 자동 P 는 그 다음 것 (q_0 > P).
        let a = RnsBfvParams::try_new_auto_psi(n, vec![top61[0]], 2, u, 21).unwrap();
        assert_eq!(a.special_prime(), top61[1]);
        // (b) 62-bit data prime → q_0 ≈ 2·P.
        let b = RnsBfvParams::try_new_auto_psi(n, top62.clone(), 2, u, 21).unwrap();
        assert!(b.basis.primes()[0] > b.special_prime());
        // (c) 50-bit data prime 2 개에 30-bit special prime — P ≪ q_i.
        let small_p = ntt_primes_below(n, 30, 1)[0];
        let data = vec![0x3FFFFFFFFC001, 0x3FFFFFFF000001];
        let c = RnsBfvParams::try_with_special_prime(n, data.clone(), small_p, 2, u, 21).unwrap();
        let reference = RnsBfvParams::try_new_auto_psi(n, data, 2, u, 21).unwrap();
        let costs = [relin_cost(&a, 0x31), relin_cost(&b, 0x32), relin_cost(&c, 0x33), relin_cost(&reference, 0x33)];
        std::eprintln!("relin cost (bits): q0>P {} / q0≈2P {} / 30-bit P under 50-bit q {} / 61-bit P {}", costs[0], costs[1], costs[2], costs[3]);
        assert!(costs[0] <= 2 && costs[1] <= 3, "costs {costs:?}");
        assert!(costs[3] <= 1, "61-bit P over 50-bit primes is (almost) free");
        assert!(costs[2] > costs[3], "a special prime below the data primes must cost noise");
    }

    /// BFV-8: mask 산술판 `secret_signed` 가 이전 분기판과 같은 값 (uniform / sparse, 작은 q_0 포함).
    #[test]
    fn secret_signed_matches_the_branching_reference() {
        let u = crate::SecretDist::UniformTernary;
        let cases = [
            RnsBfvParams::try_new_auto_psi(4, vec![17, 41], 2, u, 1).unwrap(),
            params(),
            RnsBfvParams::try_new_auto_psi(1024, vec![0x3FFFFFFFFC001], 2, crate::SecretDist::SparseTernary(64), 21).unwrap(),
            RnsBfvParams::try_new_auto_psi(1024, ntt_primes_below(1024, 62, 1), 2, u, 21).unwrap(),
        ];
        let mut rng = ChaCha20Rng::from_seed([0x35; 32]);
        for p in &cases {
            for _ in 0..4 {
                let (sk, _) = keygen(&mut rng, p);
                let q0 = p.basis.primes()[0];
                let reference: Vec<i64> = sk.s_coeff.residues[0]
                    .iter()
                    .map(|&c| if c > q0 / 2 { c as i64 - q0 as i64 } else { c as i64 })
                    .collect();
                let got = secret_signed(p, &sk);
                assert_eq!(*got, reference);
                assert!(got.iter().all(|x| (-1..=1).contains(x)));
            }
        }
    }

    /// 이전 (PERF-3 전) key switching — 항마다 Barrett 곱 + add, 모든 digit 을 NTT, ModDown 은 `%` 와 분기.
    /// 지연 누적 · NTT 생략 · [`divide_round_by_prime`] 판과의 bit-exact 대조용 reference.
    fn key_switch_strict_reference(params: &RnsBfvParams, c_ntt: &RnsPoly, key: &KeySwitchKey) -> (RnsPoly, RnsPoly) {
        let (n, l, p) = (params.n, params.k(), params.special_prime());
        let moduli: Vec<Modulus> = params.basis.moduli().iter().copied().chain([Modulus::new(p)]).collect();
        let tables: Vec<&NttTables> = params.ntt_tables().iter().chain([params.special_ntt()]).collect();
        let key_index = |j: usize| if j < l { j } else { key.keys.len() };
        let c = c_ntt.to_coeff(params.ntt_tables());
        let mut acc_b = vec![vec![0u64; n]; l + 1];
        let mut acc_a = vec![vec![0u64; n]; l + 1];
        for (i, d_i) in c.residues.iter().enumerate() {
            for (j, (m, tab)) in moduli.iter().zip(&tables).enumerate() {
                let mut d: Vec<u64> = d_i.iter().map(|&x| x % m.q()).collect();
                ntt_forward(&mut d, tab);
                let (kb, ka) = (&key.keys[i].0.residues[key_index(j)], &key.keys[i].1.residues[key_index(j)]);
                for c in 0..n {
                    acc_b[j][c] = m.add(acc_b[j][c], m.mul(d[c], kb[c]));
                    acc_a[j][c] = m.add(acc_a[j][c], m.mul(d[c], ka[c]));
                }
            }
        }
        let mod_down = |mut acc: Vec<Vec<u64>>| -> Vec<Vec<u64>> {
            let mut x_p = acc.pop().unwrap();
            ntt_inverse(&mut x_p, params.special_ntt());
            acc.iter()
                .enumerate()
                .map(|(j, x_j)| {
                    let m = &params.basis.moduli()[j];
                    let mut r: Vec<u64> =
                        x_p.iter().map(|&c| if c > p / 2 { m.sub(c % m.q(), p % m.q()) } else { c % m.q() }).collect();
                    ntt_forward(&mut r, &params.ntt_tables()[j]);
                    x_j.iter().zip(&r).map(|(&x, &ri)| m.mul(m.sub(x, ri), m.inv(p % m.q()))).collect()
                })
                .collect()
        };
        (RnsPoly { residues: mod_down(acc_b) }, RnsPoly { residues: mod_down(acc_a) })
    }

    /// PERF-3: 새 key switching 이 이전 구현과 bit-exact. 62-bit 소수 17 개 (항 `d·key` 가 2^124 에 가깝고
    /// 지연 누적의 중간 reduce 가 실제로 도는 l > 15) 와 special prime 이 data prime 보다 작은 경우 포함.
    #[test]
    fn key_switch_matches_the_strict_reference() {
        let u = crate::SecretDist::UniformTernary;
        let big = ntt_primes_below(8, 62, 33);
        let cases = [
            params(),
            RnsBfvParams::try_new_auto_psi(8, big[..17].to_vec(), 2, u, 1).unwrap(),
            RnsBfvParams::try_new_auto_psi(8, big[..16].to_vec(), 2, u, 1).unwrap(),
            RnsBfvParams::try_new_auto_psi(8, big.clone(), 2, u, 1).unwrap(),
            RnsBfvParams::try_with_special_prime(1024, vec![0x3FFFFFFFFC001, 0x3FFFFFFF000001], ntt_primes_below(1024, 30, 1)[0], 2, u, 21).unwrap(),
        ];
        let mut rng = ChaCha20Rng::from_seed([0x36; 32]);
        for p in &cases {
            let (sk, _) = keygen(&mut rng, p);
            let rk = try_keygen_relin(&mut rng, p, &sk).unwrap();
            // 임의의 (범위 안) NTT 도메인 다항식 — key switching 은 입력 분포와 무관한 산술.
            let c = RnsPoly {
                residues: p.basis.primes().iter().map(|&q| sample_uniform_poly(&mut rng, p.n, q)).collect(),
            };
            assert_eq!(key_switch(p, &c, &rk).unwrap(), key_switch_strict_reference(p, &c, &rk), "k = {}", p.k());
        }
        // 하위 level (키 level 보다 낮은 l) 도 같은 식.
        let low = crate::rns_bfv::mod_switch::try_next_level_params(&cases[0]).unwrap();
        let (sk, _) = keygen(&mut rng, &cases[0]);
        let rk = try_keygen_relin(&mut rng, &cases[0], &sk).unwrap();
        let c = RnsPoly { residues: vec![sample_uniform_poly(&mut rng, low.n, low.basis.primes()[0])] };
        assert_eq!(key_switch(&low, &c, &rk).unwrap(), key_switch_strict_reference(&low, &c, &rk));
    }

    #[test]
    #[should_panic(expected = "different special prime")]
    fn key_switch_rejects_a_key_made_for_another_special_prime() {
        let n = 1024;
        let u = crate::SecretDist::UniformTernary;
        let data = vec![0x3FFFFFFFFC001, 0x3FFFFFFF000001];
        let other_p = ntt_primes_below(n, 60, 1)[0];
        let (p1, p2) = (params(), RnsBfvParams::try_with_special_prime(n, data, other_p, 2, u, 21).unwrap());
        let mut rng = ChaCha20Rng::from_seed([0x34; 32]);
        let (sk, pk) = keygen(&mut rng, &p1);
        let rk = try_keygen_relin(&mut rng, &p1, &sk).unwrap();
        let ct = try_encrypt(&mut rng, &p1, &pk, &vec![1u64; n]).unwrap();
        let _ = try_relinearize(&p2, &try_hom_mul(&p2, &ct, &ct).unwrap(), &rk).unwrap();
    }

    #[test]
    fn top_level_key_works_after_mod_switch() {
        use crate::rns_bfv::mod_switch::{try_mod_switch, try_next_level_params};
        let top = params();
        let low = try_next_level_params(&top).unwrap();
        let mut rng = ChaCha20Rng::from_seed([0x22; 32]);
        let (sk, pk) = keygen(&mut rng, &top);
        let rk = try_keygen_relin(&mut rng, &top, &sk).unwrap();
        let sk_low = sk.at_level(&low).unwrap();

        let m: Vec<u64> = (0..top.n as u64).map(|i| (i * i + 1) % 2).collect();
        let ct = try_mod_switch(&top, &low, &try_encrypt(&mut rng, &top, &pk, &m).unwrap()).unwrap();
        let one = {
            let mut one = vec![0u64; top.n];
            one[0] = 1;
            try_mod_switch(&top, &low, &try_encrypt(&mut rng, &top, &pk, &one).unwrap()).unwrap()
        };
        let out = try_relinearize(&low, &try_hom_mul(&low, &ct, &one).unwrap(), &rk).unwrap();
        assert_eq!(out.dim(), 2);
        assert_eq!(try_decrypt(&low, &sk_low, &out).unwrap(), m);
    }
}
