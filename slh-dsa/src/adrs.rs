//! FIPS 205 §4.2 — ADRS (Address) 구조.
//!
//! 32-byte hash-input tweak. Hash 호출 시 PK.seed 와 함께 prefix 되어 cross-context separation 보장.
//!
//! Layout (32-byte raw, SHAKE 변종):
//! ```text
//! offset  field
//! 0..4    layer_address           (u32 big-endian)
//! 4..16   tree_address            (12 bytes big-endian; 상위 4 = 0 in current params)
//! 16..20  type                    (u32 big-endian — AdrsType)
//! 20..32  type-dependent payload  (keypair/chain/hash or tree_height/index)
//! ```
//!
//! ⚠️ FIPS 205 변경 (round-3 대비):
//! - `WotsPrf = 5` 신규 — secret key 유도 전용 (구 코드는 `WotsHash` 재사용)
//! - `ForsPrf = 6` 신규 — FORS secret leaf 유도 전용
//!
//! 참조: pq-code-package/slhdsa-c 의 `slh_adrs.h` 의 `ADRS_*` 매크로 (FIPS 205 reference C impl).
//!
//! SHA-2 변종은 별도 22-byte compressed ADRS 사용 — `compressed_22()` 참조 (§11.2.1).

use core::convert::TryInto;

/// 32-byte ADRS struct. zero-initialized 가 default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Adrs(pub [u8; 32]);

/// FIPS 205 §4.2 — ADRS type field (offset 16..20, u32 big-endian).
///
/// 7 정의된 값 (pq-code-package/slhdsa-c `slh_adrs.h` 의 `ADRS_*` 매크로와 일치).
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdrsType {
    /// WOTS+ chain hash node.
    WotsHash = 0,
    /// WOTS+ public key compression (T_len call).
    WotsPk = 1,
    /// XMSS tree node (H call).
    Tree = 2,
    /// FORS tree node (treehash inside FORS).
    ForsTree = 3,
    /// FORS roots compression (T_k over k FORS roots).
    ForsRoots = 4,
    /// WOTS+ secret key PRF call. **FIPS 205 신규** (round-3 와 다름).
    WotsPrf = 5,
    /// FORS secret leaf PRF call. **FIPS 205 신규**.
    ForsPrf = 6,
}

impl Adrs {
    /// Zero-initialized ADRS.
    pub const fn new() -> Self {
        Self([0u8; 32])
    }

    // === Common fields (모든 type 에서 사용) ===

    /// `bytes[0..4]` — Hypertree layer index (top layer = D-1).
    pub fn set_layer_address(&mut self, layer: u32) {
        self.0[0..4].copy_from_slice(&layer.to_be_bytes());
    }

    /// `bytes[4..16]` — 12-byte tree address (big-endian).
    /// 상위 4 byte 는 0 (현재 모든 FIPS 205 param 은 64-bit tree index 만 사용).
    pub fn set_tree_address(&mut self, tree: u64) {
        self.0[4..8].fill(0);
        self.0[8..16].copy_from_slice(&tree.to_be_bytes());
    }

    /// `bytes[16..20]` — Type field. **이 함수 호출 후 last 12 byte 는 caller 가 재설정**해야 함
    /// (FIPS 205 §4.2: type 변경 시 type-dependent payload 자동 클리어).
    pub fn set_type_and_clear(&mut self, ty: AdrsType) {
        self.0[16..20].copy_from_slice(&(ty as u32).to_be_bytes());
        self.0[20..32].fill(0);
    }

    // === WOTS+ / FORS keypair-mode (type ∈ {WotsHash, WotsPk, WotsPrf, ForsTree, ForsPrf, ForsRoots}) ===

    /// `bytes[20..24]` — Keypair address (WOTS+/FORS keypair index within a tree).
    pub fn set_keypair_address(&mut self, kp: u32) {
        self.0[20..24].copy_from_slice(&kp.to_be_bytes());
    }

    /// `bytes[24..28]` — Chain address (WOTS+ chain index, 0..LEN).
    pub fn set_chain_address(&mut self, chain: u32) {
        self.0[24..28].copy_from_slice(&chain.to_be_bytes());
    }

    /// `bytes[28..32]` — Hash address (WOTS+ chain의 hash count, 0..W-1).
    pub fn set_hash_address(&mut self, hash: u32) {
        self.0[28..32].copy_from_slice(&hash.to_be_bytes());
    }

    // === Tree-mode (type ∈ {Tree, ForsTree}) — 24..28, 28..32 의미 다름 ===

    /// `bytes[24..28]` — Tree height (현재 node 의 layer, treehash 도중).
    /// `set_chain_address` 와 같은 byte 위치, type 에 따라 의미 다름.
    pub fn set_tree_height(&mut self, h: u32) {
        self.0[24..28].copy_from_slice(&h.to_be_bytes());
    }

    /// `bytes[28..32]` — Tree index (현재 node 의 horizontal index).
    pub fn set_tree_index(&mut self, idx: u32) {
        self.0[28..32].copy_from_slice(&idx.to_be_bytes());
    }

    // === Getter (verify 시 필요) ===

    /// `bytes[28..32]` 를 u32 big-endian 으로 읽음 (hash_address 또는 tree_index).
    pub fn get_tree_index(&self) -> u32 {
        u32::from_be_bytes(self.0[28..32].try_into().unwrap())
    }

    /// `bytes[24..28]` 을 u32 big-endian 으로 읽음.
    pub fn get_tree_height(&self) -> u32 {
        u32::from_be_bytes(self.0[24..28].try_into().unwrap())
    }

    /// `bytes[20..24]` — keypair address (WOTS+/FORS keypair index). type 을 바꾼 뒤 keypair 를 유지할 때 읽는다.
    pub fn keypair_address(&self) -> u32 {
        u32::from_be_bytes(self.0[20..24].try_into().unwrap())
    }

    /// `bytes[16..20]` type field 의 raw u32.
    pub fn get_type_raw(&self) -> u32 {
        u32::from_be_bytes(self.0[16..20].try_into().unwrap())
    }

    /// 전체 32-byte 슬라이스.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// SHA-2 변종용 22-byte compressed ADRS (FIPS 205 §11.2.1).
    ///
    /// ```text
    /// offset  source (in 32-byte ADRS)
    /// 0       byte 3   (layer_address LSB)
    /// 1..9    bytes 8..16  (tree_address 의 low 8 bytes)
    /// 9       byte 19  (type LSB)
    /// 10..22  bytes 20..32 (type-dependent payload, 12 bytes)
    /// ```
    pub fn compressed_22(&self) -> [u8; 22] {
        let mut out = [0u8; 22];
        out[0] = self.0[3];
        out[1..9].copy_from_slice(&self.0[8..16]);
        out[9] = self.0[19];
        out[10..22].copy_from_slice(&self.0[20..32]);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // === Type field encoding — round-3 → FIPS 205 변경 검증 ===

    #[test]
    fn type_wots_hash_is_zero() {
        let mut a = Adrs::new();
        a.set_type_and_clear(AdrsType::WotsHash);
        assert_eq!(&a.0[16..20], &[0, 0, 0, 0]);
    }

    #[test]
    fn type_wots_prf_is_five_fips205_new() {
        // ⚠️ round-3 코드는 이걸 WotsHash(=0) 으로 재사용. FIPS 205 는 5 분리.
        let mut a = Adrs::new();
        a.set_type_and_clear(AdrsType::WotsPrf);
        assert_eq!(&a.0[16..20], &[0, 0, 0, 5]);
    }

    #[test]
    fn type_fors_prf_is_six_fips205_new() {
        // ⚠️ round-3 코드는 이걸 별도 분리 없음. FIPS 205 는 6 분리.
        let mut a = Adrs::new();
        a.set_type_and_clear(AdrsType::ForsPrf);
        assert_eq!(&a.0[16..20], &[0, 0, 0, 6]);
    }

    #[test]
    fn all_seven_types_encode_correctly() {
        for (ty, expected) in [
            (AdrsType::WotsHash, 0u32),
            (AdrsType::WotsPk, 1),
            (AdrsType::Tree, 2),
            (AdrsType::ForsTree, 3),
            (AdrsType::ForsRoots, 4),
            (AdrsType::WotsPrf, 5),
            (AdrsType::ForsPrf, 6),
        ] {
            let mut a = Adrs::new();
            a.set_type_and_clear(ty);
            assert_eq!(a.get_type_raw(), expected, "type {:?}", ty);
        }
    }

    // === Endianness — big-endian 검증 (KAT-breaker landmine) ===

    #[test]
    fn layer_address_big_endian() {
        let mut a = Adrs::new();
        a.set_layer_address(0xDEADBEEF);
        assert_eq!(&a.0[0..4], &[0xDE, 0xAD, 0xBE, 0xEF]);
    }

    #[test]
    fn tree_address_lower_8_big_endian() {
        let mut a = Adrs::new();
        a.set_tree_address(0x0123_4567_89AB_CDEF);
        // 상위 4 byte = 0
        assert_eq!(&a.0[4..8], &[0, 0, 0, 0]);
        // 하위 8 byte = big-endian
        assert_eq!(&a.0[8..16], &[0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF]);
    }

    #[test]
    fn keypair_address_big_endian() {
        let mut a = Adrs::new();
        a.set_keypair_address(0xCAFEBABE);
        assert_eq!(&a.0[20..24], &[0xCA, 0xFE, 0xBA, 0xBE]);
        // getter symmetry — type 변경이 payload 를 지운 뒤에는 0.
        assert_eq!(a.keypair_address(), 0xCAFEBABE);
        a.set_type_and_clear(AdrsType::WotsPk);
        assert_eq!(a.keypair_address(), 0);
    }

    #[test]
    fn chain_and_hash_address_big_endian() {
        let mut a = Adrs::new();
        a.set_chain_address(0x11223344);
        a.set_hash_address(0x55667788);
        assert_eq!(&a.0[24..28], &[0x11, 0x22, 0x33, 0x44]);
        assert_eq!(&a.0[28..32], &[0x55, 0x66, 0x77, 0x88]);
    }

    #[test]
    fn tree_height_and_index_alias_chain_hash_bytes() {
        let mut a = Adrs::new();
        a.set_tree_height(0x12345678);
        a.set_tree_index(0xABCDEF01);
        assert_eq!(&a.0[24..28], &[0x12, 0x34, 0x56, 0x78]);
        assert_eq!(&a.0[28..32], &[0xAB, 0xCD, 0xEF, 0x01]);
        // getter symmetry
        assert_eq!(a.get_tree_height(), 0x12345678);
        assert_eq!(a.get_tree_index(), 0xABCDEF01);
    }

    // === set_type_and_clear 의 payload 클리어 동작 ===

    #[test]
    fn set_type_clears_payload() {
        let mut a = Adrs::new();
        a.set_keypair_address(0xFFFFFFFF);
        a.set_chain_address(0xFFFFFFFF);
        a.set_hash_address(0xFFFFFFFF);
        a.set_type_and_clear(AdrsType::WotsPrf);
        // type 은 셋팅, 하위 12 byte 는 모두 0
        assert_eq!(&a.0[16..20], &[0, 0, 0, 5]);
        assert_eq!(&a.0[20..32], &[0u8; 12]);
    }

    #[test]
    fn set_type_preserves_upper_fields() {
        let mut a = Adrs::new();
        a.set_layer_address(0xAAAAAAAA);
        a.set_tree_address(0xBBBB_BBBB_BBBB_BBBB);
        a.set_type_and_clear(AdrsType::WotsHash);
        // upper 16 byte 는 보존
        assert_eq!(&a.0[0..4], &[0xAA, 0xAA, 0xAA, 0xAA]);
        assert_eq!(&a.0[8..16], &[0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB]);
    }

    // === 22-byte compressed ADRS (SHA-2 변종) ===

    #[test]
    fn compressed_22_layout_matches_fips205() {
        let mut a = Adrs::new();
        a.set_layer_address(0x000000AB);          // LSB = 0xAB
        a.set_tree_address(0x0011_2233_4455_6677); // low 8 bytes 만 사용
        a.set_type_and_clear(AdrsType::ForsPrf);   // type byte = 0x06
        a.set_keypair_address(0xAAAAAAAA);
        a.set_tree_index(0xBBBBBBBB);
        let c = a.compressed_22();
        // byte 0 = layer LSB
        assert_eq!(c[0], 0xAB);
        // bytes 1..9 = tree_address low 8 bytes
        assert_eq!(&c[1..9], &[0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]);
        // byte 9 = type LSB
        assert_eq!(c[9], 0x06);
        // bytes 10..22 = last 12 bytes (keypair[4] || chain/height[4] || hash/index[4])
        assert_eq!(&c[10..14], &[0xAA, 0xAA, 0xAA, 0xAA]);
        assert_eq!(&c[14..18], &[0, 0, 0, 0]);  // chain/height 미설정 → 0 (set_type 으로 클리어됨)
        assert_eq!(&c[18..22], &[0xBB, 0xBB, 0xBB, 0xBB]);
    }

    #[test]
    fn compressed_22_total_size() {
        let a = Adrs::new();
        let c = a.compressed_22();
        assert_eq!(c.len(), 22);
    }

    // === Default / equality ===

    #[test]
    fn default_is_all_zero() {
        let a = Adrs::default();
        assert_eq!(a.0, [0u8; 32]);
    }

    #[test]
    fn clone_preserves_bytes() {
        let mut a = Adrs::new();
        a.set_layer_address(42);
        a.set_tree_index(99);
        let b = a;
        assert_eq!(a, b);
    }
}
