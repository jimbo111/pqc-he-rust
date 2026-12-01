//! 외부 oracle cross-check 용 공용 test helper (REVIEW R-25, 결정 B9).
//!
//! 각 crate 의 `[dev-dependencies]` 로만 쓴다 — 라이브러리 코드는 이 crate 에 의존하지 않는다.
//!
//! - [`hex`]: hex ↔ bytes (이전에 slh-dsa 안에 5 벌 중복).
//! - [`Lcg64`]: 테스트용 결정적 PRNG. 이전에 테스트마다 손으로 쓰던 `seed.wrapping_mul(…)` LCG 와 같은 상수 ·
//!   같은 수열 (REF-17 — lattice-math / slh-dsa / bfv 테스트가 모두 이것을 쓴다). 새 테스트도 이것을 쓸 것.
//! - [`dudect`]: 상수 시간 smoke test (Welch t-test, 양성 대조군 포함) — Track 1 Phase 12.2.
//! - `acvp` 모듈 (feature `acvp`): NIST ACVP-Server curated JSON vector 타입 + loader.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod dudect;

/// Hex 인코딩 / 디코딩.
pub mod hex {
    /// 대소문자 무관 hex 문자열 → bytes. 홀수 길이나 hex 아닌 문자는 panic (테스트 벡터 오류는 즉시 드러나야 함).
    pub fn decode(s: &str) -> Vec<u8> {
        let s = s.trim();
        assert!(s.len() % 2 == 0, "hex string has odd length {}", s.len());
        (0..s.len())
            .step_by(2)
            .map(|i| {
                u8::from_str_radix(&s[i..i + 2], 16)
                    .unwrap_or_else(|_| panic!("invalid hex at offset {i}: {:?}", &s[i..i + 2]))
            })
            .collect()
    }

    /// bytes → 대문자 hex (ACVP JSON 과 같은 표기).
    pub fn encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02X}")).collect()
    }
}

/// 테스트용 64-bit LCG (Knuth MMIX 상수). **암호학적 난수 아님** — 재현 가능한 테스트 입력 전용.
#[derive(Clone, Debug)]
pub struct Lcg64(u64);

impl Lcg64 {
    /// seed 로 초기화.
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    /// 다음 64-bit 값 (상위 비트가 하위 비트보다 품질이 좋으므로 `>> 1` 등으로 쓸 것).
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0
    }

    /// `[0, bound)` 근사 균등 값 (bound ≪ 2^63 가정, 테스트용 modulo bias 허용).
    pub fn below(&mut self, bound: u64) -> u64 {
        (self.next_u64() >> 1) % bound
    }

    /// 길이 `n`, 각 원소 `[0, bound)` 인 벡터.
    pub fn vec_below(&mut self, n: usize, bound: u64) -> Vec<u64> {
        (0..n).map(|_| self.below(bound)).collect()
    }
}

/// NIST ACVP-Server curated JSON vector (SLH-DSA FIPS 205).
///
/// repo 에는 ACVP-Server `gen-val/json-files/SLH-DSA-*-FIPS205/` 의 prompt + expectedResults 를
/// 합쳐 평탄화한 curated 배열만 둔다. 필드명은 ACVP 원본 그대로 (camelCase).
#[cfg(feature = "acvp")]
pub mod acvp {
    use serde::de::DeserializeOwned;
    use serde::Deserialize;

    /// keyGen case: `(skSeed, skPrf, pkSeed) → (sk, pk)`.
    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct KeyGenCase {
        /// e.g. `"SLH-DSA-SHAKE-128f"`.
        pub parameter_set: String,
        /// ACVP test case id.
        pub tc_id: u32,
        /// hex.
        pub sk_seed: String,
        /// hex.
        pub sk_prf: String,
        /// hex.
        pub pk_seed: String,
        /// hex, expected.
        pub sk: String,
        /// hex, expected.
        pub pk: String,
    }

    /// sigGen case. 옛 curated 파일은 interface 관련 필드가 없음 → internal + deterministic 으로 해석.
    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SigGenCase {
        /// e.g. `"SLH-DSA-SHA2-128f"`.
        pub parameter_set: String,
        /// ACVP test case id.
        pub tc_id: u32,
        /// `"internal"` (FIPS 205 Alg 19) 또는 `"external"` (Alg 22, ctx prefix). 기본 internal.
        #[serde(default = "internal")]
        pub signature_interface: String,
        /// true 면 opt_rand = PK.seed. 기본 true.
        #[serde(default = "yes")]
        pub deterministic: bool,
        /// hex — hedged 일 때 opt_rand (n bytes).
        #[serde(default)]
        pub additional_randomness: Option<String>,
        /// hex — external interface 의 context (≤ 255 bytes).
        #[serde(default)]
        pub context: Option<String>,
        /// hex, 4n bytes.
        pub sk: String,
        /// hex.
        pub message: String,
        /// hex, expected.
        pub signature: String,
    }

    /// sigVer case: `testPassed` 가 기대 결과 (negative case 포함).
    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SigVerCase {
        /// e.g. `"SLH-DSA-SHAKE-128f"`.
        pub parameter_set: String,
        /// ACVP test case id.
        pub tc_id: u32,
        /// `"internal"` 또는 `"external"`. 기본 internal.
        #[serde(default = "internal")]
        pub signature_interface: String,
        /// hex — external 의 context.
        #[serde(default)]
        pub context: Option<String>,
        /// hex, 2n bytes.
        pub pk: String,
        /// hex.
        pub message: String,
        /// hex.
        pub signature: String,
        /// 기대 verify 결과.
        pub test_passed: bool,
        /// ACVP 의 변조 사유 (예: "modified signature - R"). 실패 메시지용.
        #[serde(default)]
        pub reason: Option<String>,
    }

    fn internal() -> String {
        "internal".into()
    }
    fn yes() -> bool {
        true
    }

    /// curated JSON 배열 → case 목록. 파싱 실패는 panic (벡터 파일 오류).
    pub fn load<T: DeserializeOwned>(json: &str) -> Vec<T> {
        serde_json::from_str(json).unwrap_or_else(|e| panic!("ACVP curated JSON parse error: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip() {
        let b = hex::decode("00ff10aBcD");
        assert_eq!(b, vec![0x00, 0xFF, 0x10, 0xAB, 0xCD]);
        assert_eq!(hex::encode(&b), "00FF10ABCD");
    }

    #[test]
    #[should_panic(expected = "odd length")]
    fn hex_rejects_odd_length() {
        let _ = hex::decode("abc");
    }

    #[test]
    #[should_panic(expected = "invalid hex")]
    fn hex_rejects_non_hex() {
        let _ = hex::decode("zz");
    }

    #[test]
    fn lcg_is_deterministic_and_bounded() {
        let (mut a, mut b) = (Lcg64::new(7), Lcg64::new(7));
        let va = a.vec_below(100, 17);
        assert_eq!(va, b.vec_below(100, 17));
        assert!(va.iter().all(|&x| x < 17));
    }
}
