//! BFV-3: 신뢰할 수 없는 암호문 · 키 · 평문에 대해 `try_*` API 는 **절대 panic 하지 않고** `Ok` / `Err` 를 낸다.
//!
//! 정상 fixture (RNS n = 16 / 3 소수, single-prime n = 16) 의 암호문 · 공개키 · 평가 키 성분을 입력 byte 로
//! 변형한다 — 성분 추가/삭제, residue 행 추가/삭제/길이 변경, 값 덮어쓰기 (`q_i`, `q_i − 1`, `u64::MAX`, 임의).
//! 그리고 모든 `try_*` 를 부른다. fixture 는 오차 분포별로 3 벌 ([`POOLS`]: CBD(1), Gaussian σ = 3.19, Gaussian σ = 8)
//! — pool = `(first ≫ 2) % 3`, 즉 첫 byte 의 **bit 2–7 전부** 가 고른다 (2026-12 campaign 에서 추가; 이전 입력은
//! `(first ≫ 2) % 3 = 0` 일 때만 이전과 같은 CBD fixture 로 해석된다). 성질:
//!
//! 1. 어떤 입력에도 panic · hang 없음 (libFuzzer 가 panic 을 crash 로 잡는다).
//! 2. `validate` 가 `Err` 인 입력을 받은 `try_*` 는 `Err` (조용히 계산하지 않는다).
//! 3. `validate` 가 `Ok` 이고 성분 수가 맞으면 `try_*` 는 `Ok` 이고, **결과도 `validate` 를 통과**한다 (범위가
//!    닫혀 있다 — 오염된 residue 가 생기지 않는다). 이때는 기존 panic API 도 panic 하지 않고 같은 값을 낸다.
//! 4. 외부 성분으로 키를 만드는 `try_from_parts` / `RnsSecretKey::from_coeff_residues` / `SecretKey::from_coeffs`
//!    가 `Ok` 면 그 키로 하는 연산은 panic 하지 않는다. 비밀키는 ternary · 소수 간 일관성이 맞을 때만 `Ok`.
//!
//! 5. (2026-12 campaign) **공개키의 두 모양**: `k + 1` 행 (key level — 마지막 행은 special prime `P` 의 residue) 과
//!    `k` 행 (data level) 을 모두 출발점으로 삼고, 행 수를 `k − 1 / k / k + 1 / k + 2` 로 (b 와 a 따로) 바꾸고, P 행
//!    값을 `P`, `P − 1`, `u64::MAX` 로 덮어쓴다 — 모든 level 의 params 에서. `validate` / `try_encrypt` 의 판정은
//!    하니스가 따로 쓴 참조 검사 ([`pk_reference_ok`]) 와 같아야 하고 (P 행은 **P 로** 범위 검사), `Ok` 면 암호문이
//!    `validate` 를 통과한다 — P 행이 전부 `P − 1` 같은 극단값이어도. 변형되지 않은 키면 복호가 평문과 같다.
//!
//! 입력 인코딩은 `fuzz/README.md` (공개키 부분은 `dir/fuzz-campaign-bfv-2026-12.md` §3 — 이 campaign 에서 바뀜).
#![no_main]

use bfv::rns_bfv::{
    ciphertext::RnsCiphertext,
    decrypt::{try_decrypt, try_invariant_noise_budget},
    encrypt::try_encrypt,
    galois::{
        try_apply_galois, try_galois_elt_from_step, try_keygen_galois, try_rotate_columns, try_rotate_rows, GaloisKeys,
    },
    keygen::{keygen, RnsPublicKey, RnsSecretKey},
    mod_switch::{try_mod_switch, try_next_level_params},
    ops::{try_hom_add, try_hom_mul},
    params::RnsBfvParams,
    relin::{try_keygen_relin, try_relinearize, KeySwitchKey, RnsRelinKey},
};
// deprecated panic wrapper (결정 A3) — 성질 3 ("검증을 통과한 입력에서는 panic 판도 panic 없이 같은 값") 을 보려고
// 일부러 부른다. 호출 자리마다 `#[allow(deprecated)]` 를 단 `let` 으로만 쓴다.
#[allow(deprecated)]
use bfv::rns_bfv::{decrypt::decrypt, encrypt::encrypt, ops::hom_add, relin::relinearize};
use bfv::{BfvParams, Ciphertext, ErrorDist, SecretDist};
use lattice_math::rns_poly::RnsPoly;
use libfuzzer_sys::fuzz_target;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

const N: usize = 16;
/// 모두 ≡ 1 mod 32.
const PRIMES: [u64; 3] = [12289, 40961, 65537];
const T: u64 = 17;
/// single-prime: 2^30 아래 ≡ 1 mod 32 인 소수.
const Q1: u64 = 1073741441;

struct Rns {
    /// level 별 params: [top (k = 3), k = 2, k = 1].
    levels: [RnsBfvParams; 3],
    /// 다른 special prime / 다른 N — 키 불일치용.
    other_special: RnsBfvParams,
    other_n: RnsBfvParams,
    sks: [RnsSecretKey; 3],
    pk: RnsPublicKey,
    rk: RnsRelinKey,
    gk: GaloisKeys,
    m: Vec<u64>,
    ct: RnsCiphertext,
    ct3: RnsCiphertext,
}

struct Single {
    p: BfvParams,
    sk: bfv::SecretKey,
    pk: bfv::PublicKey,
    rk: bfv::relin::RelinKey,
    m: Vec<u64>,
    ct: Ciphertext,
    ct3: Ciphertext,
}

/// fixture 의 오차 분포 pool: CBD(1) (이전 fixture 그대로), HE Standard Gaussian (σ = 3.19, |e| ≤ 44),
/// 넓은 Gaussian (σ = 8, |e| ≤ 108 — 가장 작은 level `q = 12289` 의 fresh 복호 조건을 겨우 채운다).
fn pool_dist(i: usize) -> Option<ErrorDist> {
    match i {
        0 => None,
        1 => Some(ErrorDist::gaussian_he_standard()),
        _ => Some(ErrorDist::try_gaussian(32, 4).unwrap()),
    }
}

const POOL: usize = 3;

struct Pools {
    rns: [Rns; POOL],
    single: [Single; POOL],
}

fn build_rns(pool: usize) -> Rns {
    {
        let u = SecretDist::UniformTernary;
        let top = RnsBfvParams::try_new_auto_psi(N, PRIMES.to_vec(), T, u, 1).unwrap();
        let top = match pool_dist(pool) {
            None => top,
            Some(d) => top.with_error_dist(d).unwrap(),
        };
        let other = |p: RnsBfvParams| match pool_dist(pool) {
            None => p,
            Some(d) => p.with_error_dist(d).unwrap(),
        };
        let mid = try_next_level_params(&top).unwrap();
        let low = try_next_level_params(&mid).unwrap();
        // 하위 level 은 상위의 오차 분포를 이어받는다.
        assert_eq!(low.error_dist(), top.error_dist());
        let mut rng = ChaCha20Rng::from_seed([0xF3 ^ pool as u8; 32]);
        let (sk, pk) = keygen(&mut rng, &top);
        let sk_mid = sk.at_level(&mid).unwrap();
        let sk_low = sk_mid.at_level(&low).unwrap();
        let rk = try_keygen_relin(&mut rng, &top, &sk).unwrap();
        let gk = try_keygen_galois(&mut rng, &top, &sk, &[1, -2, 0]).unwrap();
        let m: Vec<u64> = (0..N as u64).map(|i| (i * 7 + 1) % T).collect();
        let ct = try_encrypt(&mut rng, &top, &pk, &m).unwrap();
        let ct3 = try_hom_mul(&top, &ct, &ct).unwrap();
        Rns {
            other_special: other(RnsBfvParams::try_with_special_prime(N, PRIMES.to_vec(), 786433, T, u, 1).unwrap()),
            other_n: other(
                RnsBfvParams::try_with_special_prime(N / 2, PRIMES.to_vec(), top.special_prime(), T, u, 1).unwrap(),
            ),
            levels: [top, mid, low],
            sks: [sk, sk_mid, sk_low],
            pk,
            rk,
            gk,
            m,
            ct,
            ct3,
        }
    }
}

fn build_single(pool: usize) -> Single {
    {
        let p = BfvParams::try_new_auto_psi(N, Q1, T, SecretDist::UniformTernary, 1).unwrap();
        let p = match pool_dist(pool) {
            None => p,
            Some(d) => p.with_error_dist(d).unwrap(),
        };
        let mut rng = ChaCha20Rng::from_seed([0xF4 ^ pool as u8; 32]);
        let (sk, pk) = bfv::keygen(&mut rng, &p);
        let rk = bfv::relin::try_keygen_relin(&mut rng, &p, &sk, 8).unwrap();
        let m: Vec<u64> = (0..N as u64).map(|i| (i * 3 + 2) % T).collect();
        let ct = bfv::encrypt::try_encrypt(&mut rng, &p, &pk, &m).unwrap();
        let ct3 = bfv::ops::try_hom_mul(&p, &ct, &ct).unwrap();
        Single { p, sk, pk, rk, m, ct, ct3 }
    }
}

thread_local! {
    static POOLS: Pools = Pools { rns: core::array::from_fn(build_rns), single: core::array::from_fn(build_single) };
}

/// 입력 byte 를 순서대로 소비 (끝나면 0).
struct Bytes<'a>(&'a [u8]);

impl Bytes<'_> {
    fn u8(&mut self) -> u8 {
        match self.0.split_first() {
            Some((b, rest)) => {
                self.0 = rest;
                *b
            }
            None => 0,
        }
    }
    fn u64(&mut self) -> u64 {
        let mut v = 0u64;
        for i in 0..8 {
            v |= (self.u8() as u64) << (8 * i);
        }
        v
    }
    fn idx(&mut self, len: usize) -> usize {
        if len == 0 { 0 } else { self.u8() as usize % len }
    }
    fn empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// 덮어쓸 값: modulus 경계와 극단.
fn pick_value(b: &mut Bytes, q: u64) -> u64 {
    match b.u8() % 6 {
        0 => q,
        1 => q - 1,
        2 => u64::MAX,
        3 => 0,
        4 => q + (b.u8() as u64),
        _ => b.u64(),
    }
}

/// 다항식 목록 (각 = residue 행 목록) 을 변형. `moduli[i]` = i 번째 행의 modulus (범위 밖 행은 마지막 것).
fn mutate_polys(b: &mut Bytes, polys: &mut Vec<Vec<Vec<u64>>>, moduli: &[u64], steps: usize) {
    for _ in 0..steps {
        if b.empty() {
            return;
        }
        let op = b.u8() % 10;
        let c = b.idx(polys.len());
        match op {
            // 값 하나 덮어쓰기
            0 | 1 | 2 => {
                if let Some(poly) = polys.get_mut(c) {
                    let i = b.idx(poly.len());
                    let q = moduli.get(i).or(moduli.last()).copied().unwrap_or(3);
                    if let Some(row) = poly.get_mut(i) {
                        let j = b.idx(row.len());
                        let v = pick_value(b, q);
                        if let Some(x) = row.get_mut(j) {
                            *x = v;
                        }
                    }
                }
            }
            // 행 길이 변경
            3 => {
                if let Some(poly) = polys.get_mut(c) {
                    let i = b.idx(poly.len());
                    let len = b.u8() as usize % (2 * N + 2);
                    if let Some(row) = poly.get_mut(i) {
                        row.resize(len, 1);
                    }
                }
            }
            // 행 삭제 / 추가
            4 => {
                if let Some(poly) = polys.get_mut(c) {
                    if !poly.is_empty() {
                        let i = b.idx(poly.len());
                        poly.remove(i);
                    }
                }
            }
            5 => {
                if let Some(poly) = polys.get_mut(c) {
                    if poly.len() < 6 {
                        let len = if b.u8() & 1 == 0 { N } else { b.u8() as usize % (N + 2) };
                        poly.push(vec![0; len]);
                    }
                }
            }
            // 성분 삭제 / 복제 / 빈 성분 추가
            6 => {
                if !polys.is_empty() {
                    polys.remove(c);
                }
            }
            7 => {
                if polys.len() < 6 {
                    if let Some(p) = polys.get(c).cloned() {
                        polys.push(p);
                    }
                }
            }
            8 => {
                if polys.len() < 6 {
                    polys.push(Vec::new());
                }
            }
            // 전부 지우기
            _ => polys.clear(),
        }
    }
}

/// 공개키 행의 참조 검사 (라이브러리의 `check_public_key_rows` 와 **따로** 쓴 것): `b`, `a` 가 같은 행 수 —
/// `k` (data level) 또는 `k + 1` (key level) — 이고, 각 행 길이 N, 값 `<` 그 행의 modulus (data 행은 `data[i]`,
/// `k + 1` 번째 행은 special prime).
fn pk_reference_ok(b: &[Vec<u64>], a: &[Vec<u64>], data: &[u64], special: u64) -> bool {
    let k = data.len();
    let rows_ok = |rows: &[Vec<u64>]| {
        rows.iter().enumerate().all(|(i, row)| {
            let q = data.get(i).copied().unwrap_or(special);
            row.len() == N && row.iter().all(|&x| x < q)
        })
    };
    (b.len() == k || b.len() == k + 1) && a.len() == b.len() && rows_ok(b) && rows_ok(a)
}

/// Reference check for a ciphertext, written independently of the library's `validate` (which is otherwise
/// the oracle for every property below — a dropped range check there would go unnoticed, because
/// out-of-range residues come back reduced from the arithmetic): 2 or 3 components, each with one row per
/// modulus, every row of length N, every value below its row's modulus.
fn ct_reference_ok(polys: &[Vec<Vec<u64>>], moduli: &[u64]) -> bool {
    (2..=3).contains(&polys.len())
        && polys.iter().all(|c| {
            c.len() == moduli.len() && c.iter().zip(moduli).all(|(row, &q)| row.len() == N && row.iter().all(|&x| x < q))
        })
}

fn to_polys(ct: &RnsCiphertext) -> Vec<Vec<Vec<u64>>> {
    ct.components.iter().map(|c| c.residues.clone()).collect()
}

fn from_polys(polys: Vec<Vec<Vec<u64>>>) -> RnsCiphertext {
    // `RnsPoly` 의 필드는 공개 — `from_residues` 의 debug_assert (행 길이) 를 거치지 않고 임의 모양을 만든다.
    RnsCiphertext { components: polys.into_iter().map(|residues| RnsPoly { residues }).collect() }
}

fn rns_case(b: &mut Bytes, f: &Rns) {
    {
        let level = b.idx(3);
        let p = &f.levels[level];
        let sk = &f.sks[level];
        let moduli = &PRIMES[..3 - level];
        // 그 level 의 정상 암호문 (2 성분 / 3 성분) 에서 출발.
        let down = |ct: &RnsCiphertext| -> RnsCiphertext {
            let mut c = ct.clone();
            for l in 0..level {
                c = try_mod_switch(&f.levels[l], &f.levels[l + 1], &c).expect("valid fixture");
            }
            c
        };
        let (good2, good3) = (down(&f.ct), down(&f.ct3));
        let base = if b.u8() & 1 == 0 { &good2 } else { &good3 };
        let mut polys = to_polys(base);
        let steps = b.u8() as usize % 5;
        mutate_polys(b, &mut polys, moduli, steps);
        let reference_ok = ct_reference_ok(&polys, moduli);
        let bad = from_polys(polys);
        let _ = (bad.dim(), bad.n(), bad.k()); // 접근자도 panic 하지 않는다
        let valid = bad.validate(p).is_ok();
        assert_eq!(valid, reference_ok, "RnsCiphertext::validate vs reference check");
        let dim = bad.dim();

        // --- decrypt / budget
        let dec = try_decrypt(p, sk, &bad);
        assert_eq!(dec.is_ok(), valid, "try_decrypt vs validate");
        assert_eq!(try_invariant_noise_budget(p, sk, &bad).is_ok(), valid);
        if valid {
            #[allow(deprecated)] // 성질 3: panic 판과 대조
            let panicking = decrypt(p, sk, &bad);
            assert_eq!(panicking, dec.unwrap(), "panicking decrypt must agree");
        }
        // 다른 level 의 sk 는 항상 Err.
        assert!(try_decrypt(p, &f.sks[(level + 1) % 3], &bad).is_err());

        // --- HomAdd (양쪽)
        for (x, y) in [(&bad, &good2), (&good3, &bad), (&bad, &bad)] {
            let r = try_hom_add(p, x, y);
            assert_eq!(r.is_ok(), valid, "try_hom_add vs validate");
            if let Ok(sum) = r {
                assert!(sum.validate(p).is_ok(), "hom_add output out of range");
                #[allow(deprecated)] // 성질 3: panic 판과 대조
                let panicking = hom_add(p, x, y);
                assert_eq!(panicking, sum);
            }
        }
        // --- HomMul
        for (x, y) in [(&bad, &good2), (&good2, &bad)] {
            let r = try_hom_mul(p, x, y);
            assert_eq!(r.is_ok(), valid && dim == 2, "try_hom_mul vs validate");
            if let Ok(prod) = r {
                assert!(prod.validate(p).is_ok() && prod.dim() == 3, "hom_mul output invalid");
            }
        }
        // --- relin (top-level 키는 모든 level 에서 유효)
        let r = try_relinearize(p, &bad, &f.rk);
        assert_eq!(r.is_ok(), valid && dim == 3, "try_relinearize vs validate");
        if let Ok(out) = r {
            assert!(out.validate(p).is_ok() && out.dim() == 2);
            #[allow(deprecated)] // 성질 3: panic 판과 대조
            let panicking = relinearize(p, &bad, &f.rk);
            assert_eq!(panicking, out);
        }
        // --- Galois: 임의 원소 / step
        let g = match b.u8() % 4 {
            0 => 3,
            1 => 2 * N as u64 - 1,
            2 => b.u8() as u64,
            _ => b.u64(),
        };
        let has_key = f.gk.get(g).is_some();
        let r = try_apply_galois(p, &bad, g, &f.gk);
        assert_eq!(r.is_ok(), valid && dim == 2 && has_key, "try_apply_galois (g = {g})");
        if let Ok(out) = r {
            assert!(out.validate(p).is_ok() && out.dim() == 2);
        }
        let step = match b.u8() % 4 {
            0 => 1,
            1 => -2,
            2 => b.u8() as i8 as i64,
            _ => b.u64() as i64,
        };
        // step 6 은 −2 와, −7 은 1 과 같은 원소 (3 의 위수 N/2 = 8) — 원소로 판정한다.
        let step_has_key =
            step != 0 && try_galois_elt_from_step(N, step).is_ok_and(|g| f.gk.get(g).is_some());
        let r = try_rotate_rows(p, &bad, step, &f.gk);
        assert_eq!(r.is_ok(), valid && dim == 2 && step_has_key, "try_rotate_rows (step = {step})");
        assert_eq!(try_rotate_columns(p, &bad, &f.gk).is_ok(), valid && dim == 2);
        let _ = try_galois_elt_from_step(b.u64() as usize, step);
        // 다른 special prime / 다른 N 의 params 로는 키가 맞지 않는다.
        assert!(try_relinearize(&f.other_special, &bad, &f.rk).is_err());
        assert!(try_rotate_columns(&f.other_n, &bad, &f.gk).is_err());

        // --- mod switch: (from, to) 임의 쌍
        let (from, to) = (b.idx(5), b.idx(5));
        let pick = |i: usize| match i {
            0..=2 => &f.levels[i],
            3 => &f.other_special,
            _ => &f.other_n,
        };
        let r = try_mod_switch(pick(from), pick(to), &bad);
        // 변형으로 행이 하나 빠지면 아래 level 의 정상 모양이 될 수 있다 → `from` 기준으로 판정.
        let neighbours = from < 2 && to == from + 1;
        assert_eq!(r.is_ok(), neighbours && bad.validate(pick(from)).is_ok(), "try_mod_switch {from} → {to}");
        if let Ok(out) = r {
            assert!(out.validate(pick(to)).is_ok());
        }
    }
}

fn rns_key_case(b: &mut Bytes, f: &Rns) {
    {
        let top = &f.levels[0];
        let qp: Vec<u64> = PRIMES.iter().copied().chain([top.special_prime()]).collect();
        // --- 공개키 + 평문 (성질 5). level 을 고르고, 그 level 의 key level (k + 1 행) / data level (k 행) 키에서 출발.
        let pk_level = b.idx(3);
        let lp = &f.levels[pk_level];
        let kl = 3 - pk_level;
        let sp = top.special_prime();
        let level_moduli: Vec<u64> = PRIMES[..kl].iter().copied().chain([sp]).collect();
        let shape = b.u8();
        let start = |p: &RnsPoly| -> Vec<Vec<u64>> {
            let mut rows = p.residues[..kl].to_vec();
            if shape & 1 == 0 {
                rows.push(p.residues[3].clone());
            }
            rows
        };
        let (b0, a0) = (start(&f.pk.b_ntt), start(&f.pk.a_ntt));
        let mut pk_polys = vec![b0.clone(), a0.clone()];
        // 행 수: b 와 a 를 따로 k − 1 / k / k + 1 / k + 2 로 (0 = 그대로). 늘릴 때 P 자리 (index k) 에는 진짜 P 행을,
        // 그 밖에는 0 행을 넣는다 — data level 키를 key level 로 "올린" 것은 유효한 키다.
        let row_counts = [((shape >> 1) % 5, &f.pk.b_ntt), ((shape >> 4) % 5, &f.pk.a_ntt)];
        for (poly, (sel, src)) in pk_polys.iter_mut().zip(row_counts) {
            if sel == 0 {
                continue;
            }
            let want = kl - 1 + (sel as usize - 1);
            poly.truncate(want);
            while poly.len() < want {
                poly.push(if poly.len() == kl { src.residues[3].clone() } else { vec![0; N] });
            }
        }
        // P 행 (index k) / 마지막 행의 값: P, P − 1, u64::MAX, … — 한 칸 또는 행 전체.
        for _ in 0..b.u8() % 4 {
            let sel = b.u8();
            let poly = &mut pk_polys[(sel & 1) as usize];
            let row_idx = if sel & 2 == 0 { kl } else { poly.len().saturating_sub(1) };
            let j = b.idx(N);
            let v = match (sel >> 2) % 6 {
                0 => sp,
                1 => sp - 1,
                2 => u64::MAX,
                3 => 0,
                4 => sp + 1 + b.u8() as u64,
                _ => PRIMES[kl - 1], // 그 level 의 마지막 data prime — P 행에서는 (P 보다 작으니) 유효한 값
            };
            if let Some(row) = poly.get_mut(row_idx) {
                if sel & 0x80 != 0 {
                    row.fill(v);
                } else if let Some(x) = row.get_mut(j) {
                    *x = v;
                }
            }
        }
        let steps = b.u8() as usize % 3;
        mutate_polys(b, &mut pk_polys, &level_moduli, steps);
        let mut m = f.m.clone();
        match b.u8() % 5 {
            0 => m[b.idx(N)] = T,
            1 => m[b.idx(N)] = b.u64(),
            2 => m.truncate(b.idx(N + 1)),
            3 => m.push(0),
            _ => {}
        }
        let seed = b.u64();
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        if pk_polys.len() == 2 {
            let untouched = pk_polys[0] == b0 && pk_polys[1] == a0;
            let reference_ok = pk_reference_ok(&pk_polys[0], &pk_polys[1], &PRIMES[..kl], sp);
            assert!(!untouched || reference_ok, "the fixture key (both shapes, every level) is valid");
            let a = RnsPoly { residues: pk_polys.pop().unwrap() };
            let pk = RnsPublicKey { b_ntt: RnsPoly { residues: pk_polys.pop().unwrap() }, a_ntt: a };
            assert_eq!(pk.validate(lp).is_ok(), reference_ok, "RnsPublicKey::validate vs reference check");
            let m_ok = m.len() == N && m.iter().all(|&c| c < T);
            let r = try_encrypt(&mut rng, lp, &pk, &m);
            assert_eq!(r.is_ok(), m_ok && reference_ok, "try_encrypt vs reference check");
            if let Ok(ct) = r {
                assert!(ct.validate(lp).is_ok(), "encryption output out of range");
                assert_eq!((ct.dim(), ct.k(), ct.n()), (2, kl, N));
                // 검증을 통과한 (임의의) 키로 만든 암호문도 복호 · budget 은 panic 없이 돈다; 진짜 키면 평문이 나온다.
                let dec = try_decrypt(lp, &f.sks[pk_level], &ct).expect("valid ciphertext");
                try_invariant_noise_budget(lp, &f.sks[pk_level], &ct).expect("valid ciphertext");
                if untouched {
                    assert_eq!(dec, m, "fixture key (shape bit {}) at level {pk_level}", shape & 1);
                }
                #[allow(deprecated)] // 성질 3: panic 판 (같은 seed) 과 대조
                let panicking = encrypt(&mut ChaCha20Rng::seed_from_u64(seed), lp, &pk, &m);
                assert_eq!(panicking, ct);
            }
            // 다른 N 의 params 로는 항상 Err.
            assert!(try_encrypt(&mut rng, &f.other_n, &pk, &m).is_err());
        }

        // --- key-switching key 성분
        let mut parts: Vec<Vec<Vec<u64>>> =
            f.rk.keys().iter().flat_map(|(kb, ka)| [kb.residues.clone(), ka.residues.clone()]).collect();
        let steps = b.u8() as usize % 3;
        mutate_polys(b, &mut parts, &qp, steps);
        if parts.len() % 2 == 0 {
            let mut it = parts.into_iter();
            let mut keys = Vec::new();
            while let (Some(kb), Some(ka)) = (it.next(), it.next()) {
                keys.push((RnsPoly { residues: kb }, RnsPoly { residues: ka }));
            }
            // 어느 level 의 params 로 만들든 panic 없음. `Ok` 면 그 키로 relin 이 돌아간다.
            let level = b.idx(3);
            if let Ok(key) = KeySwitchKey::try_from_parts(&f.levels[level], keys.clone()) {
                assert!(key.validate(&f.levels[level]).is_ok());
                let mut ct3 = f.ct3.clone();
                for l in 0..level {
                    ct3 = try_mod_switch(&f.levels[l], &f.levels[l + 1], &ct3).unwrap();
                }
                let out = try_relinearize(&f.levels[level], &ct3, &key).expect("validated key must work");
                assert!(out.validate(&f.levels[level]).is_ok());
                // 상위 level 에서는 level 불일치로 Err (panic 아님).
                if level > 0 {
                    assert!(try_relinearize(top, &f.ct3, &key).is_err());
                }
                // Galois key 집합: 임의 원소 번호.
                let g = if b.u8() & 1 == 0 { 3 } else { b.u64() };
                let mut list = vec![(g, key.clone())];
                if b.u8() & 1 == 0 {
                    list.push((if b.u8() & 1 == 0 { g } else { 5 }, key));
                }
                if let Ok(gk) = GaloisKeys::try_from_parts(&f.levels[level], list) {
                    assert!(gk.validate(&f.levels[level]).is_ok());
                    for e in gk.elements() {
                        let ct = (0..level).fold(f.ct.clone(), |c, l| {
                            try_mod_switch(&f.levels[l], &f.levels[l + 1], &c).unwrap()
                        });
                        try_apply_galois(&f.levels[level], &ct, e, &gk).expect("validated Galois key must work");
                    }
                }
            }
            let _ = KeySwitchKey::try_from_parts(&f.other_n, keys);
        }
        // --- 비밀키 계수 (REF-7): 변형한 residue 로 `from_coeff_residues`.
        let level = b.idx(3);
        let lp = &f.levels[level];
        let mut sk_rows = vec![f.sks[level].coeff_residues().to_vec()];
        let steps = b.u8() as usize % 3;
        mutate_polys(b, &mut sk_rows, &PRIMES[..3 - level], steps);
        if let Some(rows) = sk_rows.pop() {
            let consistent = rows.len() == 3 - level
                && rows.iter().all(|r| r.len() == N)
                && (0..N).all(|j| {
                    let r0 = rows[0][j];
                    let q0 = PRIMES[0];
                    (r0 == 0 || r0 == 1 || r0 == q0 - 1)
                        && rows.iter().zip(PRIMES).all(|(r, q)| r[j] == if r0 == q0 - 1 { q - 1 } else { r0 })
                });
            let r = RnsSecretKey::from_coeff_residues(lp, rows.clone());
            assert_eq!(r.is_ok(), consistent, "from_coeff_residues vs reference check");
            if let Ok(sk) = r {
                assert_eq!(*sk.coeff_residues(), rows);
                let ct = (0..level).fold(f.ct.clone(), |c, l| try_mod_switch(&f.levels[l], &f.levels[l + 1], &c).unwrap());
                try_decrypt(lp, &sk, &ct).expect("validated secret key must decrypt without panicking");
                for (l, to) in f.levels.iter().enumerate() {
                    assert_eq!(sk.at_level(to).is_ok(), l >= level, "at_level {level} → {l}");
                }
                assert!(sk.at_level(&f.other_n).is_err());
            }
            // 다른 params 로는 모양부터 맞지 않는다.
            let _ = RnsSecretKey::from_coeff_residues(&f.other_n, rows);
        }

        // step 목록 (범위 밖 포함) 으로 keygen.
        let steps: Vec<i64> = (0..b.u8() % 4).map(|_| b.u8() as i8 as i64).collect();
        let r = try_keygen_galois(&mut rng, top, &f.sks[0], &steps);
        assert_eq!(r.is_ok(), steps.iter().all(|s| s.unsigned_abs() < N as u64 / 2));
        assert!(try_keygen_galois(&mut rng, top, &f.sks[1], &[1]).is_err(), "sk of another level");
    }
}

fn single_case(b: &mut Bytes, f: &Single) {
    use bfv::decrypt::{try_decrypt, try_invariant_noise_budget};
    use bfv::encrypt::try_encrypt;
    use bfv::ops::{try_hom_add, try_hom_mul};
    use bfv::relin::{try_keygen_relin, try_relinearize, RelinKey};
    {
        let p = &f.p;
        let base = if b.u8() & 1 == 0 { &f.ct } else { &f.ct3 };
        // single-prime 성분 = 행 1 개짜리 다항식으로 보고 같은 변형기를 쓴다 (행 추가/삭제는 성분 길이 변형이 된다).
        let mut polys: Vec<Vec<Vec<u64>>> = base.components_ntt.iter().map(|c| vec![c.clone()]).collect();
        let steps = b.u8() as usize % 5;
        mutate_polys(b, &mut polys, &[Q1], steps);
        let bad = Ciphertext { components_ntt: polys.into_iter().map(|p| p.concat()).collect() };
        let _ = (bad.dim(), bad.n());
        let valid = bad.validate(p).is_ok();
        // single-prime: each (concatenated) component is the one row mod Q1.
        let rows: Vec<Vec<Vec<u64>>> = bad.components_ntt.iter().map(|c| vec![c.clone()]).collect();
        assert_eq!(valid, ct_reference_ok(&rows, &[Q1]), "Ciphertext::validate vs reference check");
        let dim = bad.dim();
        assert_eq!(try_decrypt(p, &f.sk, &bad).is_ok(), valid);
        assert_eq!(try_invariant_noise_budget(p, &f.sk, &bad).is_ok(), valid);
        for (x, y) in [(&bad, &f.ct), (&f.ct3, &bad)] {
            let r = try_hom_add(p, x, y);
            assert_eq!(r.is_ok(), valid);
            if let Ok(sum) = r {
                assert!(sum.validate(p).is_ok(), "single hom_add output out of range");
            }
        }
        let r = try_hom_mul(p, &bad, &f.ct);
        assert_eq!(r.is_ok(), valid && dim == 2);
        if let Ok(prod) = r {
            assert!(prod.validate(p).is_ok());
        }
        let r = try_relinearize(p, &bad, &f.rk);
        assert_eq!(r.is_ok(), valid && dim == 3);
        if let Ok(out) = r {
            assert!(out.validate(p).is_ok());
        }

        // relin key 성분 + base_bits.
        let mut parts: Vec<Vec<Vec<u64>>> = f.rk.keys().iter().map(|(kb, ka)| vec![kb.clone(), ka.clone()]).collect();
        let steps = b.u8() as usize % 3;
        mutate_polys(b, &mut parts, &[Q1, Q1], steps);
        let base_bits = match b.u8() % 4 {
            0 => 8,
            1 => b.u8() as u32,
            2 => 64,
            _ => b.u64() as u32,
        };
        if parts.iter().all(|pair| pair.len() == 2) {
            let keys: Vec<(Vec<u64>, Vec<u64>)> = parts
                .into_iter()
                .map(|mut pair| {
                    let ka = pair.pop().unwrap();
                    (pair.pop().unwrap(), ka)
                })
                .collect();
            if let Ok(rk) = RelinKey::try_from_parts(p, base_bits, keys) {
                assert!(rk.validate(p).is_ok());
                let out = try_relinearize(p, &f.ct3, &rk).expect("validated relin key must work");
                assert!(out.validate(p).is_ok());
            }
        }
        let mut rng = ChaCha20Rng::seed_from_u64(b.u64());
        assert_eq!(try_keygen_relin(&mut rng, p, &f.sk, base_bits).is_ok(), (1..=32).contains(&base_bits));

        // 공개키 + 평문.
        let mut pk = f.pk.clone();
        let mut m = f.m.clone();
        match b.u8() % 6 {
            0 => pk.a_ntt[b.idx(N)] = Q1,
            1 => pk.b_ntt.truncate(b.idx(N + 1)),
            2 => m[b.idx(N)] = T + b.u8() as u64,
            3 => m.truncate(b.idx(N + 1)),
            4 => pk.a_ntt.push(0),
            _ => {}
        }
        let m_ok = m.len() == N && m.iter().all(|&c| c < T);
        let r = try_encrypt(&mut rng, p, &pk, &m);
        assert_eq!(r.is_ok(), m_ok && pk.validate(p).is_ok());

        // 비밀키 계수 (REF-7).
        let mut coeffs = f.sk.coeffs().to_vec();
        match b.u8() % 5 {
            0 => coeffs[b.idx(N)] = pick_value(b, Q1),
            1 => coeffs.truncate(b.idx(N + 1)),
            2 => coeffs.push(1),
            3 => coeffs[b.idx(N)] = 2,
            _ => {}
        }
        let ternary = coeffs.len() == N && coeffs.iter().all(|&c| c == 0 || c == 1 || c == Q1 - 1);
        let r = bfv::SecretKey::from_coeffs(p, coeffs);
        assert_eq!(r.is_ok(), ternary, "from_coeffs vs reference check");
        if let Ok(sk) = r {
            try_decrypt(p, &sk, &f.ct).expect("validated secret key must decrypt without panicking");
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut b = Bytes(data);
    // 첫 byte: bit 0–1 = 경우, fixture pool (오차 분포) = (bit 2–7) % 3.
    let first = b.u8();
    let pool = (first as usize >> 2) % POOL;
    POOLS.with(|pools| match first % 4 {
        0 | 1 => rns_case(&mut b, &pools.rns[pool]),
        2 => rns_key_case(&mut b, &pools.rns[pool]),
        _ => single_case(&mut b, &pools.single[pool]),
    });
});
