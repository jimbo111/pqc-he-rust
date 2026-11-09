//! Phase 3 — NTT-friendly prime constants.

/// Toy prime — n=4 NTT KAT (eprint 2024/585 "Complete Beginner Guide to the NTT" 의 예제).
pub const TOY_N4_Q: u64 = 7681;
/// Primitive 2n-th root of unity mod TOY_N4_Q, for n=4 (so 8-th root).
pub const TOY_N4_PSI: u64 = 1925;

/// SEAL BFV n=4096 default coefficient modulus primes (36+36+37 bits ≈ 109 bits total).
/// 각 prime ≡ 1 mod 2n=8192.
pub const SEAL_N4096_Q_PRIMES: [u64; 3] = [
    0xFFFFEE001,  // 36-bit (68_719_403_009)
    0xFFFFC4001,  // 36-bit (68_719_230_977)
    0x1FFFFE0001, // 37-bit (137_438_822_401)
];
