//! Lattice math foundation — `R_q = Z_q[X]/(X^n+1)` 산술, negacyclic NTT, RNS + exact base conversion (HPS), samplers.
//!
//! Samplers: uniform (rejection), ternary fixed-HW (Fisher-Yates, **variable-time**),
//! CBD(η) Gaussian 근사 (per-sample constant-time), CDT discrete Gaussian σ = 3.19 (128-bit 표, constant-time —
//! [`sampler::cdt`]).
//! `Modulus` 산술은 Barrett (일반 곱) + Shoup (고정 상수 곱) + branchless 보정; NTT 는 Harvey lazy butterfly.
//!
//! Track 2 (BFV) 의 기반 crate. CKKS / Falcon 등 다른 lattice scheme 으로 재사용 설계.
//!
//! Phase 진행 상태는 [`../../dir/README.md`](../../dir/README.md) 참조.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod mod_arith;
pub mod poly;
pub mod ntt;
pub mod primes;
pub mod rns;
pub mod rns_poly;
pub mod sampler;
