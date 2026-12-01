//! 타입 SLH-DSA API — `SigningKey<P>` / `VerifyingKey<P>` (REVIEW R-36, R-11; 결정 B4, B12).
//!
//! 저수준 [`crate::hazmat`] 함수는 `sk_seed, sk_prf, pk_seed, pk_root` 를 같은 타입 `&[u8]` 로 연달아 받아,
//! 순서를 바꿔도 (길이도 같아서) 컴파일·실행된다. 여기서는:
//!
//! - **키가 타입**이다. 파라미터 셋 `P` 가 hash 계열 (`P::Hash`) 까지 결정 — `ShakeHash<16>` 를
//!   `SlhDsaShake256f` 와 섞는 조합도 불가.
//! - [`SigningKey`] 는 drop 시 zeroize (`Zeroizing`), `Debug` 는 redacted.
//! - **hedged 서명이 기본** ([`SigningKey::sign`] 이 RNG 를 요구). deterministic 은
//!   [`SigningKey::sign_deterministic`] 라는 명시 이름으로만. FIPS 205 §9.2 권고와 같다.
//! - **verify-before-release**: 모든 서명 함수는 서명을 내보내기 전에 스스로 검증하고, 실패하면
//!   서명을 지우고 [`Error::FaultDetected`] 를 반환한다. hypertree 계산 중 fault (glitch, rowhammer)
//!   로 같은 WOTS+ 키가 두 메시지에 쓰인 "grafted" 서명이 밖으로 나가는 것을 막는 표준 대책
//!   (Castelnovi–Martinelli–Prest 2018). 비용은 서명 시간의 ≤ 6 % (f 변종), s 변종은 0.1 %.
//! - 길이 오류는 panic 이 아니라 [`Error`].
//!
//! ```
//! use slh_dsa::keys::{SigningKey, VerifyingKey};
//! use slh_dsa::params::SlhDsaSha2_128f;
//! # use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
//! # let mut rng = ChaCha20Rng::from_seed([7; 32]);
//! let sk = SigningKey::<SlhDsaSha2_128f>::generate(&mut rng);
//! let vk: VerifyingKey<SlhDsaSha2_128f> = sk.verifying_key();
//! let sig = sk.sign(&mut rng, b"message", b"ctx").unwrap();
//! assert!(vk.verify(b"message", b"ctx", &sig));
//! ```

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;

use rand_core::{CryptoRng, RngCore};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::hazmat::{external_message, slh_keygen_internal, slh_sign_internal, slh_verify_internal};
use crate::params::SlhParam;

/// 타입 API 의 오류.
///
/// `#[non_exhaustive]` — variant 가 추가될 수 있으므로 외부 `match` 는 `_` arm 이 필요하다.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// context 문자열이 255 bytes 초과 (FIPS 205 Alg 22).
    ContextTooLong,
    /// 키 / 시드 / randomness 길이가 파라미터 셋과 맞지 않음.
    InvalidLength,
    /// 서명 직후 자체 검증 실패 — 계산 중 fault 가능성. 서명은 폐기되었다.
    FaultDetected,
    /// 서명 검증 실패 ([`VerifyingKey::verify_strict`]) — 서명 / 메시지 / context / 키 중 무엇이 틀렸는지는
    /// 구분하지 않는다.
    InvalidSignature,
    /// RNG 가 난수를 내지 못했다 ([`SigningKey::try_generate`] / [`SigningKey::try_sign`]).
    /// 키 / 서명은 만들어지지 않았다.
    Rng,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::ContextTooLong => "SLH-DSA context string longer than 255 bytes",
            Error::InvalidLength => "SLH-DSA key, seed or randomness has the wrong length",
            Error::FaultDetected => "SLH-DSA signature failed self-verification (possible fault); discarded",
            Error::InvalidSignature => "SLH-DSA signature verification failed",
            Error::Rng => "random number generator failed; no SLH-DSA key or signature was produced",
        })
    }
}

impl core::error::Error for Error {}

/// SLH-DSA 서명 키 `SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root` (4N bytes). Drop 시 zeroize.
pub struct SigningKey<P: SlhParam> {
    bytes: Zeroizing<Vec<u8>>,
    _p: PhantomData<P>,
}

/// SLH-DSA 검증 키 `PK.seed ‖ PK.root` (2N bytes).
pub struct VerifyingKey<P: SlhParam> {
    bytes: Vec<u8>,
    _p: PhantomData<P>,
}

impl<P: SlhParam> SigningKey<P> {
    /// FIPS 205 Algorithm 18 — 세 시드 (각 N bytes) 로부터.
    pub fn from_seeds(sk_seed: &[u8], sk_prf: &[u8], pk_seed: &[u8]) -> Result<Self, Error> {
        if sk_seed.len() != P::N || sk_prf.len() != P::N || pk_seed.len() != P::N {
            return Err(Error::InvalidLength);
        }
        let (sk, _pk) = slh_keygen_internal::<P::Hash, P>(sk_seed, sk_prf, pk_seed);
        Ok(Self { bytes: Zeroizing::new(sk), _p: PhantomData })
    }

    /// FIPS 205 Algorithm 21 — CSPRNG 로 키 생성. 3N bytes 를 한 번에 뽑아 순차 split (NIST KAT 관례).
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut seeds = Zeroizing::new(vec![0u8; 3 * P::N]);
        rng.fill_bytes(&mut seeds);
        let (sk_seed, rest) = seeds.split_at(P::N);
        let (sk_prf, pk_seed) = rest.split_at(P::N);
        Self::from_seeds(sk_seed, sk_prf, pk_seed).expect("seed lengths are N by construction")
    }

    /// [`Self::generate`] 의 fallible 판 — RNG 실패 (`try_fill_bytes` 의 `Err`: OS entropy 고갈, HSM 오류 등)
    /// 를 panic 대신 [`Error::Rng`] 로 돌려준다 (audit SLH-7b). RNG 가 성공하면 `generate` 와 같은 키.
    pub fn try_generate<R: RngCore + CryptoRng>(rng: &mut R) -> Result<Self, Error> {
        let mut seeds = Zeroizing::new(vec![0u8; 3 * P::N]);
        rng.try_fill_bytes(&mut seeds).map_err(|_| Error::Rng)?;
        let (sk_seed, rest) = seeds.split_at(P::N);
        let (sk_prf, pk_seed) = rest.split_at(P::N);
        Self::from_seeds(sk_seed, sk_prf, pk_seed)
    }

    /// 직렬화된 SK (4N bytes) 로부터. 길이만 검사한다 — `PK.root` 가 시드와 일치하는지는 재계산하지
    /// 않는다 (keygen 비용). 불일치하면 서명이 verify-before-release 에서 [`Error::FaultDetected`] 가 된다.
    pub fn from_bytes(sk: &[u8]) -> Result<Self, Error> {
        if sk.len() != P::SK_BYTES {
            return Err(Error::InvalidLength);
        }
        Ok(Self { bytes: Zeroizing::new(sk.to_vec()), _p: PhantomData })
    }

    /// 직렬화 (4N bytes, **secret**) — 반환값도 drop 시 zeroize.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.bytes.to_vec())
    }

    /// 대응하는 검증 키.
    pub fn verifying_key(&self) -> VerifyingKey<P> {
        VerifyingKey { bytes: self.bytes[2 * P::N..].to_vec(), _p: PhantomData }
    }

    fn parts(&self) -> (&[u8], &[u8], &[u8], &[u8]) {
        let n = P::N;
        (&self.bytes[..n], &self.bytes[n..2 * n], &self.bytes[2 * n..3 * n], &self.bytes[3 * n..])
    }

    /// **Hedged** 서명 (기본) — `opt_rand` 를 매번 RNG 에서 새로 뽑는다. verify-before-release.
    pub fn sign<R: RngCore + CryptoRng>(&self, rng: &mut R, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
        let mut opt_rand = Zeroizing::new(vec![0u8; P::N]);
        rng.fill_bytes(&mut opt_rand);
        self.sign_with_randomness(msg, ctx, &opt_rand)
    }

    /// [`Self::sign`] 의 fallible 판 — RNG 실패를 panic 대신 [`Error::Rng`] 로 (audit SLH-7b).
    /// deterministic 으로 **조용히 대체하지 않는다**: hedged 를 요청했는데 난수가 없으면 오류다.
    pub fn try_sign<R: RngCore + CryptoRng>(&self, rng: &mut R, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
        let mut opt_rand = Zeroizing::new(vec![0u8; P::N]);
        rng.try_fill_bytes(&mut opt_rand).map_err(|_| Error::Rng)?;
        self.sign_with_randomness(msg, ctx, &opt_rand)
    }

    /// **Deterministic** 서명 (`opt_rand = PK.seed`). RNG 가 없을 때만 — 같은 메시지 재서명이 같은 경로를
    /// 밟아 fault 실험을 재현하기 쉽다 (B12). verify-before-release.
    pub fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
        let pk_seed = self.parts().2.to_vec();
        self.sign_with_randomness(msg, ctx, &pk_seed)
    }

    /// 주어진 `opt_rand` (N bytes) 로 서명 — KAT / ACVP 재현용. verify-before-release.
    pub fn sign_with_randomness(&self, msg: &[u8], ctx: &[u8], opt_rand: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign_checked(msg, ctx, opt_rand, |_| {})
    }

    /// 서명 + 자체 검증. `fault` 는 테스트용 주입 지점 (서명 계산과 검증 사이).
    fn sign_checked(
        &self,
        msg: &[u8],
        ctx: &[u8],
        opt_rand: &[u8],
        fault: impl FnOnce(&mut [u8]),
    ) -> Result<Vec<u8>, Error> {
        if opt_rand.len() != P::N {
            return Err(Error::InvalidLength);
        }
        let m_prime = external_message(msg, ctx).ok_or(Error::ContextTooLong)?;
        let (sk_seed, sk_prf, pk_seed, pk_root) = self.parts();
        let mut sig = slh_sign_internal::<P::Hash, P>(&m_prime, sk_seed, sk_prf, pk_seed, pk_root, Some(opt_rand));
        fault(&mut sig);
        if slh_verify_internal::<P::Hash, P>(&m_prime, &sig, pk_seed, pk_root) {
            Ok(sig)
        } else {
            // 잘못된 서명은 WOTS+/FORS secret 값을 담고 있을 수 있다 → 지우고 버린다.
            sig.zeroize();
            Err(Error::FaultDetected)
        }
    }
}

impl<P: SlhParam> Clone for SigningKey<P> {
    fn clone(&self) -> Self {
        Self { bytes: self.bytes.clone(), _p: PhantomData }
    }
}

impl<P: SlhParam> fmt::Debug for SigningKey<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningKey(<redacted>)")
    }
}

impl<P: SlhParam> Zeroize for SigningKey<P> {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

/// `bytes` 가 `Zeroizing` 이라 drop 시 zeroize 된다.
impl<P: SlhParam> ZeroizeOnDrop for SigningKey<P> {}

impl<P: SlhParam> VerifyingKey<P> {
    /// 직렬화된 PK (2N bytes) 로부터.
    pub fn from_bytes(pk: &[u8]) -> Result<Self, Error> {
        if pk.len() != P::PK_BYTES {
            return Err(Error::InvalidLength);
        }
        Ok(Self { bytes: pk.to_vec(), _p: PhantomData })
    }

    /// 직렬화 (2N bytes).
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// FIPS 205 Algorithm 24 (pure). 잘못된 길이 / ctx 는 `false` (panic 없음).
    ///
    /// 반환값을 **반드시 확인**할 것 — `#[must_use]` 라 버리면 경고가 난다 (audit SLH-4). `bool` 을 깜빡하기
    /// 쉬운 호출부에서는 `?` 로 전파되는 [`Self::verify_strict`] 를 쓴다.
    ///
    /// ```compile_fail
    /// #![deny(unused_must_use)]
    /// use slh_dsa::keys::VerifyingKey;
    /// use slh_dsa::params::SlhDsaSha2_128f;
    /// let vk = VerifyingKey::<SlhDsaSha2_128f>::from_bytes(&[0u8; 32]).unwrap();
    /// vk.verify(b"msg", b"", &[0u8; 17_088]); // 결과를 버림 → unused_must_use 로 컴파일 실패
    /// ```
    ///
    /// 같은 코드가 결과를 쓰면 컴파일된다:
    ///
    /// ```
    /// #![deny(unused_must_use)]
    /// use slh_dsa::keys::VerifyingKey;
    /// use slh_dsa::params::SlhDsaSha2_128f;
    /// let vk = VerifyingKey::<SlhDsaSha2_128f>::from_bytes(&[0u8; 32]).unwrap();
    /// assert!(!vk.verify(b"msg", b"", &[0u8; 17_088]));
    /// ```
    #[must_use = "a discarded verification result means the signature was never checked"]
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        // 서명 길이를 먼저 — 틀린 길이에 `M'` (메시지 전체 사본) 을 만들지 않는다 (audit SLH-7a).
        if sig.len() != P::sig_bytes() {
            return false;
        }
        match external_message(msg, ctx) {
            Some(m_prime) => {
                slh_verify_internal::<P::Hash, P>(&m_prime, sig, &self.bytes[..P::N], &self.bytes[P::N..])
            }
            None => false,
        }
    }
}

impl<P: SlhParam> VerifyingKey<P> {
    /// [`Self::verify`] 의 `Result` 판 — 실패는 [`Error::InvalidSignature`]. `?` 로 전파할 수 있어
    /// "검증을 불렀지만 결과를 보지 않은" 버그가 타입 단계에서 드러난다 (audit SLH-4).
    ///
    /// ```
    /// use slh_dsa::keys::{Error, SigningKey};
    /// use slh_dsa::params::SlhDsaSha2_128f;
    /// let sk = SigningKey::<SlhDsaSha2_128f>::from_seeds(&[1; 16], &[2; 16], &[3; 16]).unwrap();
    /// let vk = sk.verifying_key();
    /// let sig = sk.sign_deterministic(b"msg", b"").unwrap();
    /// assert_eq!(vk.verify_strict(b"msg", b"", &sig), Ok(()));
    /// assert_eq!(vk.verify_strict(b"other", b"", &sig), Err(Error::InvalidSignature));
    /// ```
    pub fn verify_strict(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), Error> {
        if self.verify(msg, ctx, sig) {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }
}

impl<P: SlhParam> Clone for VerifyingKey<P> {
    fn clone(&self) -> Self {
        Self { bytes: self.bytes.clone(), _p: PhantomData }
    }
}

impl<P: SlhParam> fmt::Debug for VerifyingKey<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyingKey").field("bytes", &self.bytes).finish()
    }
}

/// constant-time 비교.
impl<P: SlhParam> PartialEq for VerifyingKey<P> {
    fn eq(&self, other: &Self) -> bool {
        self.bytes.ct_eq(&other.bytes).into()
    }
}

impl<P: SlhParam> Eq for VerifyingKey<P> {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hazmat::slh_sign;
    use crate::params::{SlhDsaSha2_128f, SlhDsaShake128f};
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    type P = SlhDsaShake128f;

    fn key() -> SigningKey<P> {
        SigningKey::from_seeds(&[0xAA; 16], &[0xBB; 16], &[0xCC; 16]).unwrap()
    }

    #[test]
    fn hedged_sign_verifies_and_differs_each_time() {
        let mut rng = ChaCha20Rng::from_seed([1; 32]);
        let sk = SigningKey::<SlhDsaSha2_128f>::generate(&mut rng);
        let vk = sk.verifying_key();
        let s1 = sk.sign(&mut rng, b"m", b"ctx").unwrap();
        let s2 = sk.sign(&mut rng, b"m", b"ctx").unwrap();
        assert_ne!(s1, s2, "hedged: fresh opt_rand per signature");
        assert!(vk.verify(b"m", b"ctx", &s1) && vk.verify(b"m", b"ctx", &s2));
        assert!(!vk.verify(b"m", b"other ctx", &s1));
        assert!(!vk.verify(b"m2", b"ctx", &s1));
    }

    #[test]
    fn typed_api_is_byte_exact_with_low_level_api() {
        let sk = key();
        let bytes = sk.to_bytes();
        let (s, p) = (&bytes[..], 16);
        let low = |addrnd: Option<&[u8]>| {
            slh_sign::<<P as SlhParam>::Hash, P>(b"msg", b"c", &s[..p], &s[p..2 * p], &s[2 * p..3 * p], &s[3 * p..], addrnd)
                .unwrap()
        };
        assert_eq!(sk.sign_deterministic(b"msg", b"c").unwrap(), low(None));
        assert_eq!(sk.sign_with_randomness(b"msg", b"c", &[0x5A; 16]).unwrap(), low(Some(&[0x5A; 16])));
    }

    #[test]
    fn fault_between_sign_and_release_is_caught() {
        let sk = key();
        for bit in [0usize, 8 * 16 + 3, 8 * 5000, 8 * 17_087 + 7] {
            let r = sk.sign_checked(b"msg", b"", &[1; 16], |sig| sig[bit / 8] ^= 1 << (bit % 8));
            assert_eq!(r, Err(Error::FaultDetected), "bit {bit}");
        }
        // 주입 없음 → 정상.
        assert!(sk.sign_checked(b"msg", b"", &[1; 16], |_| {}).is_ok());
    }

    #[test]
    fn inconsistent_serialized_key_never_releases_a_signature() {
        // PK.root 를 바꾼 SK: from_bytes 는 길이만 보므로 받아들이지만, 서명은 자체 검증에서 거부된다.
        let mut bytes = key().to_bytes();
        bytes[60] ^= 1;
        let sk = SigningKey::<P>::from_bytes(&bytes).unwrap();
        assert_eq!(sk.sign_deterministic(b"m", b""), Err(Error::FaultDetected));
    }

    #[test]
    fn length_and_context_errors_are_errors_not_panics() {
        assert_eq!(SigningKey::<P>::from_seeds(&[0; 15], &[0; 16], &[0; 16]).err(), Some(Error::InvalidLength));
        assert_eq!(SigningKey::<P>::from_bytes(&[0; 63]).err(), Some(Error::InvalidLength));
        assert_eq!(VerifyingKey::<P>::from_bytes(&[0; 33]).err(), Some(Error::InvalidLength));
        let sk = key();
        assert_eq!(sk.sign_deterministic(b"m", &[0; 256]), Err(Error::ContextTooLong));
        assert_eq!(sk.sign_with_randomness(b"m", b"", &[0; 15]), Err(Error::InvalidLength));
        assert!(!sk.verifying_key().verify(b"m", &[0; 256], &[0; 17_088]));
    }

    #[test]
    fn verify_strict_maps_every_failure_to_invalid_signature() {
        let sk = key();
        let vk = sk.verifying_key();
        let sig = sk.sign_deterministic(b"m", b"c").unwrap();
        assert_eq!(vk.verify_strict(b"m", b"c", &sig), Ok(()));
        let mut bad = sig.clone();
        bad[100] ^= 1;
        for (msg, ctx, s) in [
            (&b"m"[..], &b"c"[..], &bad[..]),
            (b"x", b"c", &sig),
            (b"m", b"d", &sig),
            (b"m", b"c", &sig[..sig.len() - 1]),
            (b"m", &[0u8; 256], &sig),
        ] {
            assert_eq!(vk.verify_strict(msg, ctx, s), Err(Error::InvalidSignature));
        }
        assert_eq!(format!("{}", Error::InvalidSignature), "SLH-DSA signature verification failed");
    }

    /// `try_fill_bytes` 가 실패하는 RNG (`fill_bytes` 는 panic — rand_core 관례).
    struct BrokenRng;
    impl RngCore for BrokenRng {
        fn next_u32(&mut self) -> u32 {
            panic!("broken rng")
        }
        fn next_u64(&mut self) -> u64 {
            panic!("broken rng")
        }
        fn fill_bytes(&mut self, _: &mut [u8]) {
            panic!("broken rng")
        }
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), rand_core::Error> {
            Err(core::num::NonZeroU32::new(rand_core::Error::CUSTOM_START).unwrap().into())
        }
    }
    impl CryptoRng for BrokenRng {}

    #[test]
    fn try_generate_and_try_sign_report_rng_failure_and_match_infallible_versions() {
        assert_eq!(SigningKey::<P>::try_generate(&mut BrokenRng).err(), Some(Error::Rng));
        let sk = key();
        assert_eq!(sk.try_sign(&mut BrokenRng, b"m", b""), Err(Error::Rng));
        // 정상 RNG: 같은 seed 면 infallible 판과 같은 키 / 서명.
        let (mut a, mut b) = (ChaCha20Rng::from_seed([9; 32]), ChaCha20Rng::from_seed([9; 32]));
        let (k1, k2) = (SigningKey::<P>::generate(&mut a), SigningKey::<P>::try_generate(&mut b).unwrap());
        assert_eq!(k1.to_bytes(), k2.to_bytes());
        assert_eq!(k1.sign(&mut a, b"m", b"c").unwrap(), k2.try_sign(&mut b, b"m", b"c").unwrap());
    }

    #[test]
    fn wrong_length_signature_is_rejected_before_anything_else() {
        let sk = key();
        let vk = sk.verifying_key();
        let sig = sk.sign_deterministic(b"m", b"").unwrap();
        assert!(vk.verify(b"m", b"", &sig));
        let mut long = sig.clone();
        long.push(0);
        for s in [&sig[..sig.len() - 1], &long[..], &[][..]] {
            assert!(!vk.verify(b"m", b"", s));
            let (pk_seed, pk_root) = vk.as_bytes().split_at(16);
            assert!(!crate::hazmat::slh_verify::<<P as SlhParam>::Hash, P>(b"m", b"", s, pk_seed, pk_root));
        }
    }

    #[test]
    fn round_trip_through_bytes_and_redacted_debug() {
        let sk = key();
        let sk2 = SigningKey::<P>::from_bytes(&sk.to_bytes()).unwrap();
        let vk = VerifyingKey::<P>::from_bytes(sk.verifying_key().as_bytes()).unwrap();
        assert_eq!(vk, sk2.verifying_key());
        let sig = sk2.sign_deterministic(b"x", b"").unwrap();
        assert!(vk.verify(b"x", b"", &sig));
        assert_eq!(format!("{sk:?}"), "SigningKey(<redacted>)");
    }
}
