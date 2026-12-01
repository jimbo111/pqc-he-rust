//! Multi-prime BFV keygen.

use alloc::vec::Vec;
use lattice_math::mod_arith::ct_mask;
use lattice_math::rns_poly::RnsPoly;
use lattice_math::rns::RnsBasis;
use lattice_math::sampler::{sample_uniform_poly, signed_to_mod};
use rand_core::{CryptoRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::params::RnsBfvParams;
use crate::error::Error;

extern crate alloc;

/// Multi-prime BFV 비밀키 — sparse ternary `s`, RNS 표현 (coefficient + NTT cache). Drop 시 zeroize.
/// `Debug` 는 redacted (REVIEW R-08).
///
/// 필드는 비공개 (REF-7): `s_coeff` 와 NTT cache `s_ntt` 가 따로 `pub` 이면 한쪽만 바꿔 어긋나게 할 수 있었다.
/// 외부 계수는 [`Self::from_coeff_residues`] 로만 들어오고 (ternary · 소수 간 일관성 검증), 하위 level 키는
/// [`Self::at_level`] 로 만든다. 키는 자신을 만든 params 의 소수와 ψ (공개값) 를 기억해, 다른 basis / level 의
/// params 와 함께 쓰이면 `try_*` 가 [`Error`] 를 낸다.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RnsSecretKey {
    /// Coefficient-domain ternary key (mod q_i per prime).
    pub(crate) s_coeff: RnsPoly,
    /// NTT-domain cache.
    pub(crate) s_ntt: RnsPoly,
    /// 이 키의 level 의 data prime 들 (공개값).
    primes: Vec<u64>,
    /// 소수별 ψ_i — `s_ntt` 가 어느 NTT table 기준인지 (공개값).
    psis: Vec<u64>,
}

impl core::fmt::Debug for RnsSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RnsSecretKey(<redacted>)")
    }
}

/// Multi-prime BFV 공개키 `(b, a)` — 둘 다 RNS NTT 도메인. 필드는 공개 (공개 데이터, 직렬화는 호출자 몫) —
/// 외부에서 온 키는 [`RnsPublicKey::validate`] 로 확인된다 (`encrypt` / `try_encrypt` 가 진입부에서 부른다).
///
/// # 행 구성 — key level (`Q·P`)
///
/// [`keygen`] 이 만드는 키는 **`k + 1` 행**: data prime `q_0 … q_{k−1}` 의 행 뒤에 special prime `P` 의 행이 하나
/// 더 있다 (SEAL 의 공개키가 전체 `coeff_modulus` 위에 있는 것과 같다). 암호화가 `Q·P` 에서 한 뒤 P 를 나눠 떼어
/// fresh 잡음을 `1/P` 로 줄이는 데 쓴다 ([`super::encrypt::encrypt`]). 공개키는 `R_{Q·P}` 위의 RLWE 표본이 되지만
/// [`RnsBfvParams::security_level`] 은 원래 `Q·P` 기준이다 (relin / Galois key 와 같은 modulus).
///
/// `k` 행짜리 키 (data level — 앞 `k` 행만 남긴 것, 이전 형식) 도 유효하다: 암호화가 `Q` 에서 바로 하고 잡음만 크다.
/// 하위 level params 로 암호화하려면 그 level 의 data 행 (+ 원하면 마지막 P 행) 만 남긴 키를 쓴다.
#[derive(Clone, Debug)]
pub struct RnsPublicKey {
    /// b = -(a·s) + e.
    pub b_ntt: RnsPoly,
    /// a ← U(R_Q).
    pub a_ntt: RnsPoly,
}

impl RnsPublicKey {
    /// 모양·범위 검증 (BFV-3): `b`, `a` 둘 다 `params.k() + 1` 행 (key level — 마지막 행은 special prime) 또는
    /// 둘 다 `params.k()` 행 (data level) × N, residue `<` 그 행의 소수.
    pub fn validate(&self, params: &RnsBfvParams) -> Result<(), Error> {
        super::encrypt::check_public_key_rows(params, &self.b_ntt.residues, &self.a_ntt.residues).map(|_| ())
    }
}

/// `c` 가 mod `q` 의 ternary 표현 ({0, 1, q − 1}) 이 **아니면** 0 이 아닌 값. secret 에 분기하지 않는다
/// (비교 결과를 [`ct_mask`] 로 mask 화).
fn not_ternary(c: u64, q: u64) -> u64 {
    !(ct_mask(c == 0) | ct_mask(c == 1) | ct_mask(c == q - 1))
}

impl RnsSecretKey {
    pub(crate) fn from_polys(params: &RnsBfvParams, s_coeff: RnsPoly, s_ntt: RnsPoly) -> Self {
        Self { s_coeff, s_ntt, primes: params.basis.primes().to_vec(), psis: params.psis.clone() }
    }

    /// 외부 계수로부터 생성 — `residues[i][j]` = 계수 j 의 mod `q_i` 표현 (coefficient 도메인; SEAL 에서 export
    /// 한 키 등). NTT cache 는 여기서 만든다. 검증:
    /// - 행 수 = `params.k()` ([`Error::Level`]), 각 행 길이 N ([`Error::Dimension`]);
    /// - 모든 계수가 ternary 이고 **모든 소수에서 같은 값** (`0`, `1`, `q_i − 1` 중 같은 것) —
    ///   아니면 [`Error::InvalidSecretKey`]. 어느 계수가 틀렸는지는 알리지 않는다: 전체를 mask 산술로 훑은 뒤
    ///   결과 하나만 분기한다 (secret 값에 분기하지 않음).
    ///
    /// `params.secret_dist()` (weight) 와는 대조하지 않는다 — 외부 키의 분포는 호출자 책임.
    /// 입력 벡터는 키로 이동하거나 (오류 시) zeroize 된다.
    pub fn from_coeff_residues(params: &RnsBfvParams, residues: Vec<Vec<u64>>) -> Result<Self, Error> {
        let residues = Zeroizing::new(residues);
        let (n, k) = (params.n, params.k());
        if residues.len() != k {
            return Err(Error::Level { what: "secret key", expected: k, got: residues.len() });
        }
        if let Some(row) = residues.iter().find(|r| r.len() != n) {
            return Err(Error::Dimension { what: "secret key", expected: n, got: row.len() });
        }
        let primes = params.basis.primes();
        let q0 = primes[0];
        let mut bad = 0u64;
        for j in 0..n {
            let r0 = residues[0][j];
            let (is_one, is_neg) = (ct_mask(r0 == 1), ct_mask(r0 == q0 - 1));
            bad |= not_ternary(r0, q0);
            for (row, &q) in residues.iter().zip(primes).skip(1) {
                // 같은 계수의 mod q 표현: 1 → 1, −1 → q − 1, 0 → 0.
                let expected = (1 & is_one) | ((q - 1) & is_neg);
                bad |= row[j] ^ expected;
            }
        }
        if bad != 0 {
            return Err(Error::InvalidSecretKey);
        }
        let s_coeff = RnsPoly::from_residues(residues.to_vec());
        let s_ntt = s_coeff.clone().into_ntt(params.ntt_tables());
        Ok(Self::from_polys(params, s_coeff, s_ntt))
    }

    /// k = 1 키의 `(s_coeff, s_ntt)` 행을 꺼낸다 — single-prime [`crate::SecretKey`] 로 옮길 때 (REF-13).
    /// 복사하지 않는다: 행을 `take` 하고 (남는 것은 빈 벡터), 받는 쪽이 zeroize 책임을 이어받는다.
    pub(crate) fn into_single_rows(mut self) -> (Vec<u64>, Vec<u64>) {
        let take = |p: &mut RnsPoly| crate::kernel::only_row(core::mem::take(&mut p.residues));
        (take(&mut self.s_coeff), take(&mut self.s_ntt))
    }

    /// coefficient 도메인 residue 의 사본 (`[i][j]` = 계수 j mod `q_i`) — drop 시 zeroize.
    /// 직렬화 / 외부 oracle (SEAL) 로 넘길 때.
    pub fn coeff_residues(&self) -> Zeroizing<Vec<Vec<u64>>> {
        Zeroizing::new(self.s_coeff.residues.clone())
    }

    /// 이 키의 RNS 소수 개수 (level).
    pub fn k(&self) -> usize {
        self.primes.len()
    }

    /// 다항식 차수 N.
    pub fn n(&self) -> usize {
        self.s_coeff.residues.first().map_or(0, Vec::len)
    }

    /// 하위 level `to` 의 키 — 앞 `to.k()` 개 소수의 residue 만 남긴다. `s_ntt` 는 **다시 NTT 하지 않고 잘라낸다**
    /// (소수별 NTT 는 독립이고 `to` 의 ψ 가 같음을 확인하므로 같은 값).
    ///
    /// `to` 가 이 키의 params 체인의 (같거나) 아래 level 이 아니면 — 소수 / ψ 가 prefix 가 아니거나 N 이 다르면 —
    /// [`Error::KeyMismatch`] / [`Error::Level`] / [`Error::Dimension`].
    pub fn at_level(&self, to: &RnsBfvParams) -> Result<Self, Error> {
        let k = to.k();
        if k > self.k() {
            return Err(Error::Level { what: "secret key", expected: k, got: self.k() });
        }
        if self.n() != to.n {
            return Err(Error::Dimension { what: "secret key", expected: to.n, got: self.n() });
        }
        if self.primes[..k] != to.basis.primes()[..] || self.psis[..k] != to.psis[..] {
            return Err(Error::KeyMismatch("secret key was made for a different basis"));
        }
        let trim = |p: &RnsPoly| RnsPoly::from_residues(p.residues[..k].to_vec());
        Ok(Self::from_polys(to, trim(&self.s_coeff), trim(&self.s_ntt)))
    }

    /// 이 params (level) 의 키인지 — 공개값 (소수 · ψ · 길이) 만 본다 (값은 secret 이라 분기하지 않는다).
    /// 다른 level 의 키로 복호하면 이전엔 `RnsPoly` 의 assert 가 panic 했다.
    pub(crate) fn check_shape(&self, params: &RnsBfvParams) -> Result<(), Error> {
        if self.k() != params.k() {
            return Err(Error::Level { what: "secret key", expected: params.k(), got: self.k() });
        }
        if self.n() != params.n {
            return Err(Error::Dimension { what: "secret key", expected: params.n, got: self.n() });
        }
        if self.primes[..] != params.basis.primes()[..] || self.psis[..] != params.psis[..] {
            return Err(Error::KeyMismatch("secret key was made for a different basis"));
        }
        Ok(())
    }
}

/// signed 작은 계수 → 각 prime residue (branchless). `|x| < min q_i` 는 params 가 보장.
pub(crate) fn signed_to_rns(x: &[i64], basis: &RnsBasis) -> RnsPoly {
    RnsPoly {
        residues: basis.primes().iter().map(|&q| x.iter().map(|&v| signed_to_mod(v, q)).collect()).collect(),
    }
}

/// BFV keygen (multi-prime). 공개키는 key level (`k + 1` 행 — [`RnsPublicKey`] doc).
pub fn keygen<R: RngCore + CryptoRng>(rng: &mut R, params: &RnsBfvParams) -> (RnsSecretKey, RnsPublicKey) {
    let n = params.n;
    let k = params.k();
    let basis = &params.basis;

    // 1. s ← params.secret_dist, signed → 각 prime 으로 branchless 매핑 (REVIEW R-09).
    //    이전엔 가장 작은 prime 기준으로 뽑은 뒤 `match` 로 secret 값에 분기했다.
    let s_signed = params.secret_dist.sample_signed(rng, n);
    let s_coeff = signed_to_rns(&s_signed, basis);
    let s_ntt = s_coeff.clone().into_ntt(params.ntt_tables()); // s_coeff·s_ntt 는 RnsSecretKey 로 이동 → ZeroizeOnDrop

    // 2. a ← uniform R_Q, per-prime (계수 도메인 — NTT 는 kernel 이).
    let a_coeff: Vec<Vec<u64>> = basis.primes().iter().map(|&q| sample_uniform_poly(rng, n, q)).collect();

    // 3. e ← params 의 오차 분포 (CBD / Gaussian). e 노출 = s 노출 (b = −a·s + e) → `Zeroizing` (REVIEW R-07).
    let e_signed = params.error_dist.sample_signed(rng, n);

    // 4. b = -(a*s) + e — prime 별 kernel (single-prime 판은 이 함수를 k = 1 로 부른다).
    let mut b_rows = Vec::with_capacity(k);
    let mut a_rows = Vec::with_capacity(k);
    for ((a, s), tab) in a_coeff.into_iter().zip(&s_ntt.residues).zip(params.ntt_tables().iter()) {
        let (b, a) = crate::kernel::public_key_row(a, s, &e_signed, tab);
        b_rows.push(b);
        a_rows.push(a);
    }
    // 5. special prime 행 (key level 공개키 — 타입 doc): 같은 `s`, `e` 로 `b_P = −a_P·s + e mod P`. `a_P` 는 **맨 뒤에**
    //    뽑는다 — data 행은 이 행이 없던 때와 같은 seed 에서 bit 단위로 같다. key-switching modulus 가 없는
    //    single-prime view 에는 이 행이 없다.
    if let Some(tab) = params.key_level_table(k + 1) {
        let a = sample_uniform_poly(rng, n, tab.modulus().q());
        let s_p = Zeroizing::new(crate::kernel::signed_to_ntt(&s_signed, tab));
        let (b, a) = crate::kernel::public_key_row(a, &s_p, &e_signed, tab);
        b_rows.push(b);
        a_rows.push(a);
    }
    let (b_ntt, a_ntt) = (RnsPoly { residues: b_rows }, RnsPoly { residues: a_rows });

    (RnsSecretKey::from_polys(params, s_coeff, s_ntt), RnsPublicKey { b_ntt, a_ntt })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn test_params() -> RnsBfvParams {
        RnsBfvParams::try_new_auto_psi(4, vec![17, 41], 8, crate::SecretDist::UniformTernary, 1).unwrap()
    }

    #[test]
    fn secret_key_debug_is_redacted() {
        let mut rng = ChaCha20Rng::from_seed([2u8; 32]);
        let (sk, _) = keygen(&mut rng, &test_params());
        assert_eq!(format!("{:?}", sk), "RnsSecretKey(<redacted>)");
    }

    #[test]
    fn keygen_produces_correct_sizes() {
        let params = test_params();
        let mut rng = ChaCha20Rng::from_seed([0; 32]);
        let (sk, pk) = keygen(&mut rng, &params);
        assert_eq!(sk.s_coeff.n(), 4);
        assert_eq!(sk.s_coeff.k(), 2);
        assert_eq!(pk.b_ntt.n(), 4);
        // key level 공개키: data prime 2 행 + special prime 1 행.
        assert_eq!((pk.b_ntt.k(), pk.a_ntt.k()), (3, 3));
        assert_eq!(pk.validate(&params), Ok(()));
        let p = params.special_prime();
        assert!(pk.b_ntt.residues[2].iter().chain(&pk.a_ntt.residues[2]).all(|&x| x < p));
    }

    #[test]
    fn pk_b_plus_as_is_small() {
        let params = test_params();
        let mut rng = ChaCha20Rng::from_seed([0xAA; 32]);
        let (sk, pk) = keygen(&mut rng, &params);

        // special prime 행도 같은 `s`, 같은 `e` 의 RLWE 표본: (b_P + a_P·s) 의 계수가 data 행의 오차와 같다.
        let tab = params.special_ntt();
        let (mp, q0) = (tab.modulus(), params.basis.primes()[0]);
        let s_p: Vec<i64> = sk.s_coeff.residues[0].iter().map(|&c| if c > q0 / 2 { c as i64 - q0 as i64 } else { c as i64 }).collect();
        let s_p = crate::kernel::signed_to_ntt(&s_p, tab);
        let mut e_p: Vec<u64> =
            pk.b_ntt.residues[2].iter().zip(&pk.a_ntt.residues[2]).zip(&s_p).map(|((&b, &a), &s)| mp.add(b, mp.mul(a, s))).collect();
        lattice_math::ntt::ntt_inverse(&mut e_p, tab);

        // Compute (b + a*s) in NTT, then INTT, then check small. (data 행)
        let data = |p: &RnsPoly| RnsPoly::from_residues(p.residues[..2].to_vec());
        let mut t = data(&pk.b_ntt);
        let mut as_term = data(&pk.a_ntt);
        as_term.pointwise_mul_assign(&sk.s_ntt, &params.basis);
        t.add_assign(&as_term, &params.basis);
        t.ntt_inverse_assign(params.ntt_tables());
        // After inverse, each prime's residues represent e mod q_i.
        // The smallest prime should have e in [-η, η] range (centered).
        let q0 = params.basis.primes()[0];
        for j in 0..params.n {
            let v = t.residues[0][j];
            // Centered: |v| ≤ η, so v ∈ [0, η] ∪ [q-η, q-1]
            let abs = if v > q0 / 2 { q0 - v } else { v };
            assert!(abs <= params.error_dist.max_abs(), "noise too big: {}", abs);
        }
        // special prime 행은 같은 오차의 mod P 표현이다.
        let want: Vec<u64> = t.residues[0].iter().map(|&v| if v > q0 / 2 { mp.q() - (q0 - v) } else { v }).collect();
        assert_eq!(e_p, want, "special-prime row carries the same error");
    }
}
