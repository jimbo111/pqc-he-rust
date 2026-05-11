//! Phase 3 — NTT-friendly prime constants.

/// Toy prime — n=4 KAT (FIPS 205 reference example).
pub const TOY_N4_Q: u64 = 7681;
/// Primitive 2n-th root of unity mod TOY_N4_Q, for n=4 (so 8-th root).
pub const TOY_N4_PSI: u64 = 1925;

/// SEAL BFV n=4096 default coefficient modulus primes (36+36+37 bits ≈ 109 bits total).
/// 각 prime ≡ 1 mod 2n=8192.
pub const SEAL_N4096_Q_PRIMES: [u64; 3] = [
    0xFFFFEE001, // 36-bit (1099507101697)
    0xFFFFC4001, // 36-bit (1099490324481)
    0x1FFFFE0001, // 37-bit (137438691329)
];
