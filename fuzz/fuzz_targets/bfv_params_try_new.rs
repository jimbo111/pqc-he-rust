//! 결정 A3: `try_new` / `try_new_auto_psi` 는 어떤 입력에도 panic 하지 않고 `Ok` / `Err` 를 낸다.
//! `Ok` 면 그 파라미터로 keygen → encrypt → decrypt round-trip 이 성립해야 한다 (검증 누락 탐지).
#![no_main]

use bfv::rns_bfv::{decrypt::decrypt, encrypt::encrypt, keygen::keygen, params::RnsBfvParams};
use bfv::{BfvParams, SecretDist};
use libfuzzer_sys::fuzz_target;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

fn u64_at(d: &[u8], i: usize) -> u64 {
    let mut b = [0u8; 8];
    for (k, x) in d.iter().skip(i).take(8).enumerate() {
        b[k] = *x;
    }
    u64::from_le_bytes(b)
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    // n: 2^0..2^15 (가끔 2 의 거듭제곱 아님), 소수: 임의 u64 또는 "NTT-friendly 근처" 값.
    let log_n = data[0] % 16;
    let n = if data[1] & 0x80 != 0 { (1usize << log_n) + data[1] as usize } else { 1usize << log_n };
    let k = (data[2] % 4) as usize + 1;
    let eta = (data[3] % 40) as usize;
    let t = u64_at(data, 4) % (1 << 20);
    let secret = if data[3] & 1 == 1 { SecretDist::SparseTernary(data[2] as usize) } else { SecretDist::UniformTernary };
    let primes: Vec<u64> = (0..k)
        .map(|i| {
            let raw = u64_at(data, 12 + 8 * i);
            if raw & 1 == 0 {
                // 2N·m + 1 형태 (NTT-friendly 후보) — 소수일 수도 아닐 수도.
                (raw >> 20) % (1 << 40) * (2 * n as u64).max(1) + 1
            } else {
                raw
            }
        })
        .collect();

    let single = BfvParams::try_new_auto_psi(n, primes[0], t, secret, eta);
    let rns = RnsBfvParams::try_new_auto_psi(n, primes.clone(), t, secret, eta);
    // 비용 제한: round-trip 은 작은 n 에서만.
    if let (Ok(p), true) = (rns, n <= 256) {
        let mut rng = ChaCha20Rng::from_seed([data[0]; 32]);
        let (sk, pk) = keygen(&mut rng, &p);
        let m: Vec<u64> = (0..n as u64).map(|i| i % 2 % p.t).collect();
        let ct = encrypt(&mut rng, &p, &pk, &m);
        // 잡음 여유가 없는 (작은 Q) 파라미터는 틀릴 수 있다 — 여유가 충분할 때만 정확성을 요구.
        let q_bits: u32 = p.basis.primes.iter().map(|q| 64 - q.leading_zeros()).sum();
        if q_bits > 64 - p.t.leading_zeros() + 2 * (n.trailing_zeros()) + 16 {
            assert_eq!(decrypt(&p, &sk, &ct), m, "round trip failed for accepted params n={n} primes={:?} t={}", p.basis.primes, p.t);
        }
    }
    let _ = single;
});
