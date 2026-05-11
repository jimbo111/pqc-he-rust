//! Modulus switching — drop a prime from the RNS basis to reduce ciphertext modulus.
//!
//! ⚠️ **단일-prime BFV (현재 impl)** 에서는 modulus switching 이 의미 없음 — drop 할 prime 이 없음.
//! 본 모듈은 multi-prime RNS BFV (Phase 10 SEAL 후속) 완성 시 활성화.
//!
//! 알고리즘 (RNS version):
//! 1. 입력: ct in basis Q = {q_1, q_2, ..., q_k}
//! 2. 가장 큰 prime q_k 제거 → basis Q' = {q_1, ..., q_{k-1}}
//! 3. 각 ciphertext component:
//!    - 분해: c_i = c_i' (mod Q') + q_k · α (where α ∈ [0, Q/q_k))
//!    - 결과: new_c_i = round(c_i · 1/q_k) in basis Q'
//! 4. 평균 noise 는 약 σ_keys 만큼 추가, ciphertext size 는 절감.
//!
//! Single-prime variant: ct 의 modulus q 를 q'(< q) 로 변경. round(c_i · q'/q) mod q'.
//! 이는 noise를 감소시키나 plaintext 도 함께 영향 받음 — 결정적이지 않음.

use crate::ciphertext::Ciphertext;
use crate::params::BfvParams;

/// Modulus switching stub.
///
/// **현재**: identity (single-prime impl 에서 no-op). RNS BFV 도입 시 본격 구현.
pub fn mod_switch_next_level(_params: &BfvParams, ct: &Ciphertext) -> Ciphertext {
    // TODO Phase 10+: drop highest prime from RNS basis.
    // For now: no-op (single-prime BFV has no level to drop to).
    ct.clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decrypt::decrypt;
    use crate::encrypt::encrypt;
    use crate::keygen::keygen;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn mod_switch_identity_preserves_correctness() {
        let params = BfvParams::toy_n4();
        let mut rng = ChaCha20Rng::from_seed([0; 32]);
        let (sk, pk) = keygen(&mut rng, &params);
        let m = vec![3u64, 1, 4, 1];
        let ct = encrypt(&mut rng, &params, &pk, &m);
        let ct_switched = mod_switch_next_level(&params, &ct);
        let dec = decrypt(&params, &sk, &ct_switched);
        assert_eq!(dec, m);
    }
}
