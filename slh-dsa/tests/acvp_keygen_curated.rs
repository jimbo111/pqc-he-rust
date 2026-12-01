//! 🎯 Phase 10 — NIST ACVP keyGen cross-validation across all 6 fast variants.
//!
//! Source: NIST ACVP-Server gen-val/json-files/SLH-DSA-keyGen-FIPS205/{prompt,expectedResults}.json
//! Curated subset — one tcId per fast parameter set. byte-exact match required.
//!
//! 의의:
//! - 6 fast 변종이 모두 spec 일치 검증
//! - SHA-2 변종은 처음 검증 — `compressed_22` ADRS + SHA-256 (n=16) / SHA-512 (n≥24) 분기
//! - SHAKE 변종은 32-byte raw ADRS + SHAKE256
//!
//! **`nist-acvp` feature 로 gate 하지 않는다** (형제 `acvp_siggen_curated` / `acvp_external_curated` 와 다름).
//! 그쪽은 `tests/vectors/*.json` (서명 벡터) 을 `include_str!` 해 파싱하는 테스트라 feature 뒤에 있다.
//! 이 파일의 벡터는 아래에 inline 된 hex (case 당 seed 3 개 + PK) 뿐이고 `f` 변종 keygen 은 ms 단위라, 외부
//! oracle 과의 byte-exact 검증 하나가 feature 없는 기본 `cargo test` 에 항상 들어 있도록 일부러 열어 둔다.

use cross_test_harness::hex;
use slh_dsa::hazmat::slh_keygen_internal;
use slh_dsa::params::*;

/// 공통 keygen check — sk_seed/sk_prf/pk_seed → expected pk byte-exact 일치.
fn check_keygen<P: SlhParam>(sk_seed_hex: &str, sk_prf_hex: &str, pk_seed_hex: &str, expected_pk_hex: &str) {
    let sk_seed = hex::decode(sk_seed_hex);
    let sk_prf = hex::decode(sk_prf_hex);
    let pk_seed = hex::decode(pk_seed_hex);
    let expected_pk = hex::decode(expected_pk_hex);

    assert_eq!(sk_seed.len(), P::N);
    assert_eq!(sk_prf.len(), P::N);
    assert_eq!(pk_seed.len(), P::N);
    assert_eq!(expected_pk.len(), P::PK_BYTES);

    let (_sk, pk) = slh_keygen_internal::<P::Hash, P>(&sk_seed, &sk_prf, &pk_seed);
    assert_eq!(
        pk, expected_pk,
        "ACVP pk byte-exact mismatch for {}",
        core::any::type_name::<P>()
    );
}

// === SHAKE 변종 ===

#[test]
fn acvp_shake_128f_tc31() {
    check_keygen::<SlhDsaShake128f>(
        "3956AB391B4D22FC907AF0740326D061",
        "AB0EB206436F2B86EBE086D77739B3E4",
        "56505C229F4E7FA6B201714C7DCC9DA3",
        "56505C229F4E7FA6B201714C7DCC9DA366578F1F24C3FE371C97C14CE0E79CDC",
    );
}

#[test]
fn acvp_shake_192f_tc71() {
    check_keygen::<SlhDsaShake192f>(
        "FB7A2C2C75CE6C96B5F4328E0AB300476FC6F864CB5B0B99",
        "990ECB726CA822A4E3652DD92EC0AAB7637EA41C0482AE28",
        "68DCC671E3534F81A352C275B6A25F906D2ED0FF62B8B4E3",
        "68DCC671E3534F81A352C275B6A25F906D2ED0FF62B8B4E398F1A9876CB082A48E9AE2C862B289486A3925CEFC6FF4BE",
    );
}

#[test]
fn acvp_shake_256f_tc111() {
    check_keygen::<SlhDsaShake256f>(
        "2AC9403858D186B172EDD8DF9C78A11449893681487D3AF0DAD0EC341E8ACA48",
        "AFA2771BAE6C17DD6F77B4E3808B05F56F31B8F4128DF2CCB677F0283CFB18DA",
        "559BC883105E8BA0264648B532626155F87EDB4BEDCFC12A24204D3B696D5370",
        "559BC883105E8BA0264648B532626155F87EDB4BEDCFC12A24204D3B696D53707A158FF5D30E3428183A3B3A96A0E4A341A2A16E5A6226AF374D1EFB39A35DF6",
    );
}

// === SHA-2 변종 — compressed_22 ADRS + SHA-256/SHA-512 분기 ===

#[test]
fn acvp_sha2_128f_tc21() {
    check_keygen::<SlhDsaSha2_128f>(
        "C42BCB3B5A6F331F5CCE899253C6D9E2",
        "9FF2B7EAD7A04BAB1794DB8CC659C3B4",
        "A868F1BD5DEBC12D4C9FAD66AABD0A94",
        "A868F1BD5DEBC12D4C9FAD66AABD0A94B546DF247BE4C457F3D467CDFCFABD39",
    );
}

#[test]
fn acvp_sha2_192f_tc61() {
    check_keygen::<SlhDsaSha2_192f>(
        "A021B4B9D6DEE168722BC10225E50A946642AF630C3C7C7D",
        "69E3A40BA09DF2AC165B792A07F064AC5FC28D8C99A580F4",
        "EE4823D09E79854706DAA80AE3179B5BC8C2E9409D6328A3",
        "EE4823D09E79854706DAA80AE3179B5BC8C2E9409D6328A33577FD584BC0784C559CDB2437A46F7F753C336369419ACF",
    );
}

#[test]
fn acvp_sha2_256f_tc101() {
    check_keygen::<SlhDsaSha2_256f>(
        "18523702A0FE2C9E488948B127185BAB93D3F02C3D7C23A1B379F762DE0509E5",
        "6AB0D9F93540BD809D1D2E8A050440AA81E853750470E2B00C959DBD3BE40E2B",
        "D7125F5D00BA47F1FC8D4C32C2F57C444BD384D7CE770BC50DD5980C1D1264D0",
        "D7125F5D00BA47F1FC8D4C32C2F57C444BD384D7CE770BC50DD5980C1D1264D00AD5197FFCBAAFE11B1E413F26ADB1504CE1C3F5C40C1DCDA14E99FD126D5B81",
    );
}
