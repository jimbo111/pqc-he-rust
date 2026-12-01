//! Multi-prime BFV encrypt.

use rand_core::{CryptoRng, RngCore};

use super::ciphertext::RnsCiphertext;
use super::keygen::RnsPublicKey;
use super::params::RnsBfvParams;
use crate::error::{check_rows, Error};
use crate::secret::SecretDist;

extern crate alloc;

/// Encrypt a plaintext polynomial `m ∈ R_t` (coefficient domain, each ∈ [0, t)).
///
/// 평문 항은 `round(Q·m/t)` (SEAL 과 같은 scaling). 공개키가 **key level** (`keygen` 의 출력: data prime 행 +
/// special prime 행) 이면 SEAL 처럼 `Q·P` 에서 암호화한 뒤 P 로 나눠 반올림한다 — fresh 잡음이 `1/P` 로 줄고 남는
/// 것은 반올림 항뿐이다 (`dir/noise-notes.md` §3.7: `BFVDefault(4096)`, t = 65537 에서 fresh budget 39 → 49 = SEAL).
/// data level 공개키 (`k` 행) 면 `Q` 에서 바로 암호화한다 (잡음 `e·u + e1 + e2·s` 그대로). 출력은 어느 쪽이든
/// data level 의 2 성분 암호문.
///
/// 입력이 틀리면 (평문 길이 / 범위, 공개키 모양) panic — `Result` 판은 [`try_encrypt`].
#[deprecated(since = "0.2.0", note = "use try_encrypt: returns bfv::Error instead of panicking on invalid input")]
pub fn encrypt<R: RngCore + CryptoRng>(
    rng: &mut R,
    params: &RnsBfvParams,
    pk: &RnsPublicKey,
    m_coeff: &[u64],
) -> RnsCiphertext {
    try_encrypt(rng, params, pk, m_coeff).unwrap_or_else(|e| panic!("rns_bfv::encrypt: {e}"))
}

/// [`encrypt`] 의 `Result` 판 (BFV-3): 평문 길이 ≠ N → [`Error::Dimension`], 계수 ≥ t →
/// [`Error::PlaintextRange`], 공개키 → [`RnsPublicKey::validate`] 의 오류. 오류면 RNG 를 쓰지 않는다.
pub fn try_encrypt<R: RngCore + CryptoRng>(
    rng: &mut R,
    params: &RnsBfvParams,
    pk: &RnsPublicKey,
    m_coeff: &[u64],
) -> Result<RnsCiphertext, Error> {
    let [c0, c1] = encrypt_rows(rng, params, &pk.b_ntt.residues, &pk.a_ntt.residues, m_coeff)?;
    Ok(RnsCiphertext::from_rows([c0, c1]))
}

/// 평문 검증: 길이 N, 모든 계수 `< t`. 평문은 secret 이므로 **위치에 따라 일찍 끝내지 않는다** (전체를 훑어
/// 결과 하나만 분기).
fn check_plaintext(m_coeff: &[u64], n: usize, t: u64) -> Result<(), Error> {
    if m_coeff.len() != n {
        return Err(Error::Dimension { what: "plaintext", expected: n, got: m_coeff.len() });
    }
    if m_coeff.iter().fold(false, |bad, &c| bad | (c >= t)) {
        return Err(Error::PlaintextRange);
    }
    Ok(())
}

/// 공개키 행 검증 (BFV-3) — [`RnsPublicKey::validate`] 와 암호화가 공유한다. 받는 모양은 두 가지:
///
/// - **key level** — `k + 1` 행: data prime `k` 행 + special prime `P` 행 (`keygen` 이 만드는 모양). `Some(P 의 table)`.
/// - **data level** — `k` 행 (이전 형식, 직접 조립한 키, single-prime). `None`.
///
/// `b` 의 행 수가 모양을 정하고 `a` 는 같은 모양이어야 한다. 행 수 → [`Error::Level`], 행 길이 → [`Error::Dimension`],
/// residue `≥` 그 행의 소수 → [`Error::ResidueOutOfRange`].
pub(crate) fn check_public_key_rows<'a>(
    params: &'a RnsBfvParams,
    pk_b: &[Vec<u64>],
    pk_a: &[Vec<u64>],
) -> Result<Option<&'a lattice_math::ntt::NttTables>, Error> {
    let special = params.key_level_table(pk_b.len());
    let mut moduli = params.basis.primes().to_vec();
    moduli.extend(special.map(|tab| tab.modulus().q()));
    check_rows("public key b", pk_b, &moduli, params.n)?;
    check_rows("public key a", pk_a, &moduli, params.n)?;
    Ok(special)
}

/// 암호화의 본체 — 검증 (평문, 공개키 행) + 표본 + prime 별 kernel. 출력 `[c0, c1]`, 각각 `[prime][계수]` (NTT).
/// RNS 와 single-prime (k = 1 view: `pk_b` / `pk_a` 가 한 행짜리 slice) 이 공유한다 (REF-13). 오류면 RNG 를 쓰지
/// 않는다.
pub(crate) fn encrypt_rows<R: RngCore + CryptoRng>(
    rng: &mut R,
    params: &RnsBfvParams,
    pk_b: &[Vec<u64>],
    pk_a: &[Vec<u64>],
    m_coeff: &[u64],
) -> Result<[Vec<Vec<u64>>; 2], Error> {
    check_plaintext(m_coeff, params.n, params.t)?;
    let special_tab = check_public_key_rows(params, pk_b, pk_a)?;
    let n = params.n;
    let k = params.k();

    // u ← uniform ternary, e1, e2 ← params 의 오차 분포 (CBD / Gaussian) — signed 로 한 번 뽑아 각 prime 으로 branchless 매핑.
    // ephemeral secret (u 노출 → 이 암호문 복호화 가능) → drop 시 zeroize (REVIEW R-07).
    // u 는 `params.secret_dist` (장기 secret s 전용) 와 무관하게 항상 uniform (BFV-6 — `crate::secret` doc).
    let u_signed = SecretDist::UniformTernary.sample_signed(rng, n);
    let e1_signed = params.error_dist.sample_signed(rng, n);
    let e2_signed = params.error_dist.sample_signed(rng, n);

    // key level 공개키 (k + 1 행) 면 Q·P 에서 암호화하고 P 로 나눈다 (SEAL 방식 — fresh 잡음 / P): P 행을 먼저 만든다.
    let special =
        special_tab.map(|tab| crate::kernel::special_prime_row(&u_signed, &e1_signed, &e2_signed, &pk_b[k], &pk_a[k], tab));

    // 평문 scaling 의 반올림 항 (prime 과 무관): round(Q·m/t) = Δ·m + fix. 평문에서 나온 값 → zeroize.
    let fix = crate::kernel::plain_rounding_fix(m_coeff, params.t, params.hps.q_mod_t());

    // c0 = b*u + e1 + round(Q·m/t), c1 = a*u + e2 (NTT; key level 이면 둘 다 round(·/P) 뒤) — prime 별 kernel
    // (single-prime 판은 이 함수를 k = 1 로 부른다).
    let mut c0 = Vec::with_capacity(k);
    let mut c1 = Vec::with_capacity(k);
    for (i, tab) in params.ntt_tables().iter().enumerate() {
        let (r0, r1) = crate::kernel::encrypt_row(
            &u_signed,
            &e1_signed,
            &e2_signed,
            m_coeff,
            &fix,
            params.t,
            params.delta_rns[i],
            &pk_b[i],
            &pk_a[i],
            tab,
            special.as_ref(),
        );
        c0.push(r0);
        c1.push(r1);
    }
    Ok([c0, c1])
}

#[cfg(test)]
mod tests {
    use super::*;
    use lattice_math::rns_poly::RnsPoly;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    /// BFV-6 회귀 (RNS): pk = (B, 0) → `c0 = B·u + e1`, 첫 residue 에서 `u` 를 복원해 weight 를 본다.
    #[test]
    fn ephemeral_u_is_uniform_even_for_sparse_secret_params() {
        let n = 1024;
        let primes = vec![0x3FFFFFFFFC001, 0x3FFFFFFF000001];
        let p = RnsBfvParams::try_new_auto_psi(n, primes, 2, SecretDist::SparseTernary(64), 21).unwrap();
        let big = 1u64 << 20;
        let pk = RnsPublicKey {
            b_ntt: RnsPoly { residues: vec![vec![big; n]; 2] },
            a_ntt: RnsPoly { residues: vec![vec![0; n]; 2] },
        };
        let mut rng = ChaCha20Rng::from_seed([0x67; 32]);
        let ct = try_encrypt(&mut rng, &p, &pk, &vec![0u64; n]).unwrap();
        let mut c0 = ct.components[0].clone();
        c0.ntt_inverse_assign(p.ntt_tables());
        let q0 = p.basis.primes()[0];
        let weight = c0.residues[0]
            .iter()
            .filter(|&&c| {
                let centered = if c > q0 / 2 { c as i64 - q0 as i64 } else { c as i64 };
                (centered + (big as i64) / 2).div_euclid(big as i64) != 0
            })
            .count();
        assert!((weight as i64 - 683).abs() < 90, "ephemeral weight {weight} (sparse would be 64)");
    }

    /// key level 암호화 (공개키 k + 1 행) 는 "`Q·P` 에서 암호화한 뒤 P 를 mod switch 로 뗀 것" 과 **bit 단위로 같다**
    /// (SEAL `encrypt_zero_internal` 의 구조). 참조: 같은 소수를 전부 data prime 으로 둔 params 에서 같은 seed 로
    /// (data level 경로로) 암호화 → `try_mod_switch`. P 가 data prime 보다 큰 경우 / 작은 경우 / 61 bit.
    /// 평문 항은 그 뒤에 더해진다: 같은 seed 의 0 평문 암호문과의 차가 data level 암호화의 평문 항과 같다.
    #[test]
    fn key_level_encryption_equals_encrypt_at_qp_then_mod_switch() {
        use crate::rns_bfv::ciphertext::RnsCiphertext;
        use crate::rns_bfv::decrypt::try_decrypt;
        use crate::rns_bfv::keygen::keygen;
        use crate::rns_bfv::mod_switch::{try_mod_switch, try_next_level_params};
        use lattice_math::primes::ntt_primes_below;
        let n = 64;
        let u = SecretDist::UniformTernary;
        let data: Vec<u64> = ntt_primes_below(40, n).take(2).collect();
        let specials = [
            ntt_primes_below(45, n).next().unwrap(),
            ntt_primes_below(30, n).next().unwrap(),
            ntt_primes_below(61, n).next().unwrap(),
            ntt_primes_below(40, n).nth(2).unwrap(),
        ];
        for (case, special) in specials.into_iter().enumerate() {
            let t = 65537;
            let p = RnsBfvParams::try_with_special_prime(n, data.clone(), special, t, u, 21).unwrap();
            let wide = RnsBfvParams::try_new_auto_psi(n, data.iter().copied().chain([special]).collect(), t, u, 21).unwrap();
            let low = try_next_level_params(&wide).unwrap();
            assert_eq!((low.primes(), low.psis()), (p.primes(), p.psis()));
            let (sk, pk) = keygen(&mut ChaCha20Rng::from_seed([0x71 + case as u8; 32]), &p);
            assert_eq!((pk.b_ntt.k(), pk.validate(&p)), (3, Ok(())));
            let zero = vec![0u64; n];
            let m: Vec<u64> = (0..n as u64).map(|i| (i * i * 31 + 5) % t).collect();
            let seeded = || ChaCha20Rng::from_seed([0x7A; 32]);

            // 참조: Q·P 에서 (k + 1 행 = wide 의 data level) 암호화 → P 를 뗀다.
            let at_qp = encrypt_rows(&mut seeded(), &wide, &pk.b_ntt.residues, &pk.a_ntt.residues, &zero).unwrap();
            let reference = try_mod_switch(&wide, &low, &RnsCiphertext::from_rows(at_qp)).unwrap();
            let ct_zero = try_encrypt(&mut seeded(), &p, &pk, &zero).unwrap();
            assert_eq!(ct_zero, reference, "special prime {special}");

            // 평문 항: data level 경로가 더하는 것과 같은 값.
            let zero_pk = vec![vec![0u64; n]; 2];
            let [with_m, _] = encrypt_rows(&mut seeded(), &p, &zero_pk, &zero_pk, &m).unwrap();
            let [without, _] = encrypt_rows(&mut seeded(), &p, &zero_pk, &zero_pk, &zero).unwrap();
            let ct = try_encrypt(&mut seeded(), &p, &pk, &m).unwrap();
            assert_eq!(ct.components[1], ct_zero.components[1]);
            for (i, md) in p.basis.moduli().iter().enumerate() {
                for j in 0..n {
                    let got = md.sub(ct.components[0].residues[i][j], ct_zero.components[0].residues[i][j]);
                    assert_eq!(got, md.sub(with_m[i][j], without[i][j]), "prime {i} point {j}");
                }
            }
            assert_eq!(try_decrypt(&p, &sk, &ct), Ok(m.clone()));

            // data level 공개키 (P 행을 뗀 것) 도 같은 평문으로 복호된다.
            let mut pk_data = pk.clone();
            pk_data.b_ntt.residues.truncate(2);
            pk_data.a_ntt.residues.truncate(2);
            assert_eq!(pk_data.validate(&p), Ok(()));
            let ct_data = try_encrypt(&mut seeded(), &p, &pk_data, &m).unwrap();
            assert_ne!(ct_data, ct);
            assert_eq!(try_decrypt(&p, &sk, &ct_data), Ok(m));
        }
    }

    /// key-switching modulus 가 없는 single-prime view 는 한 행짜리 공개키만 받는다 (key level 경로 없음).
    #[test]
    fn single_prime_view_has_no_key_level_public_key() {
        let p = RnsBfvParams::try_single_prime(64, 12289, None, 2, SecretDist::UniformTernary, 3).unwrap();
        let two_rows = vec![vec![0u64; 64]; 2];
        let mut rng = ChaCha20Rng::from_seed([0x7B; 32]);
        assert_eq!(
            encrypt_rows(&mut rng, &p, &two_rows, &two_rows, &[0u64; 64]).err(),
            Some(Error::Level { what: "public key b", expected: 1, got: 2 })
        );
    }
}
